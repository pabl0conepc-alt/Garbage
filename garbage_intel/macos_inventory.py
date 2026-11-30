"""Offline, stdlib-only parsers for exported macOS inventory artifacts.

Scope: ideas G-0226 to G-0250 of the macOS artifact catalog. The module reads
material that an operator already exported (text dumps, JSON, plists or raw
bytes). It never runs a system tool, never opens a network connection, never
reads files from disk and never writes to disk.

Non-goals, enforced by the API itself:

* no person is identified, profiled or attributed. User names, e-mail
  addresses, home directories and user principals are redacted; personal
  identifiers in certificates and CUPS records are replaced by a fixed marker;
* no statement about unrecorded activity is produced. G-0248 keeps conclusions
  backed by evidence separate from hypotheses based on the absence of a log;
* no cryptographic material is exposed. VPN secrets, keys and tokens are
  replaced by ``[REDACTED]`` before a record is returned;
* no decryption or mounting is attempted. APFS snapshot readability is derived
  only from fields present in an export (G-0242).

Every parser is tolerant of missing fields: absent values become ``None``,
empty lists or documented sentinel labels. Truncation and malformed input are
reported through ``warnings``/``truncated``. Ordering is deterministic and
input objects are never mutated.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import re
import struct
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

__all__ = [
    "REDACTED",
    "MAX_ITEMS",
    "APPLEDOUBLE_ENTRY_NAMES",
    "XATTR_ORIGINS",
    "TCC_AUTH_LABELS",
    "ROSETTA_MARKERS",
    "CPU_TYPE_NAMES",
    "APFS_VOLUME_ROLES",
    "MACOS_ARTIFACT_MATRIX",
    "KNOWN_MACOS_VERSIONS",
    "PARSER_SUPPORT",
    "safe_path",
    "redact_secrets",
    "compare_firmware_inventories",
    "parse_appledouble",
    "classify_metadata_name",
    "parse_xattr_export",
    "parse_nfsv4_acl",
    "parse_network_export",
    "parse_wifi_diagnostic",
    "parse_vpn_configs",
    "parse_browser_extensions",
    "parse_tcc_export",
    "compare_tcc_snapshots",
    "parse_login_items",
    "detect_rosetta_artifacts",
    "parse_macho_architectures",
    "parse_signature_report",
    "compare_code_signatures",
    "parse_apfs_volumes",
    "parse_apfs_snapshots",
    "analyze_boot_indicators",
    "parse_mdm_inventory",
    "compare_file_sharing",
    "parse_cups_records",
    "artifact_completeness_profile",
    "classify_findings",
    "SYNTHETIC_FIXTURES",
    "synthetic_fixture",
    "fixture_manifest",
    "validate_synthetic_fixtures",
    "parser_compatibility_report",
]

REDACTED = "[REDACTED]"
MAX_ITEMS = 10_000
MAX_WARNINGS = 20

# ---------------------------------------------------------------------------
# Shared helpers (no I/O, no mutation of caller data)


def _as_text(data: str | bytes | bytearray | memoryview) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data).decode("utf-8", errors="replace")
    raise TypeError("expected str or bytes")


def _first(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return None


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        token = value.strip()
        if not token:
            return None
        try:
            return int(token, 16 if token.lower().startswith("0x") else 10)
        except ValueError:
            return None
    return None


def _bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if _int(value) in (0, 1):
        return bool(_int(value))
    if isinstance(value, str):
        token = value.strip().casefold()
        if token in {"yes", "true", "on", "enabled", "1"}:
            return True
        if token in {"no", "false", "off", "disabled", "0"}:
            return False
    return None


def _warn(result: dict[str, Any], message: str) -> None:
    warnings = result.setdefault("warnings", [])
    if len(warnings) < MAX_WARNINGS:
        warnings.append(message)


def _base(fmt: str = "empty") -> dict[str, Any]:
    return {"format": fmt, "truncated": False, "warnings": []}


_HOME_RE = re.compile(r"(?i)(/(?:Users|home)/)[^/]+")
_EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@([A-Z0-9.-]+)\b")


def safe_path(value: Any) -> str | None:
    """Return a path with home-directory owner names and e-mail ids masked."""
    text = _text(value)
    if text is None:
        return None
    def mask_home(match: re.Match[str]) -> str:
        owner = match.group(0).rsplit("/", 1)[-1]
        return match.group(0) if owner.casefold() == "shared" else match.group(1) + "<redacted>"

    text = _HOME_RE.sub(mask_home, text)
    return _EMAIL_RE.sub(lambda match: "<redacted>@" + match.group(1), text)


def _mask_identity(value: Any) -> str | None:
    text = safe_path(value)
    if text is None:
        return None
    return _EMAIL_RE.sub(lambda match: "<redacted>@" + match.group(1), text)


def _mask_mac(value: Any) -> str | None:
    text = _text(value)
    if text is None:
        return None
    return re.sub(
        r"(?i)\b([0-9a-f]{2}(?::[0-9a-f]{2}){2})(?::[0-9a-f]{2}){3}\b",
        lambda match: match.group(1) + ":**:**:**",
        text,
    )


def _mask_serial(value: Any) -> str | None:
    text = _text(value)
    if text is None or len(text) <= 4:
        return REDACTED if text else None
    return "*" * (len(text) - 4) + text[-4:]


_SECRET_HINTS = (
    "password", "passphrase", "passwd", "secret", "preshared", "sharedkey",
    "privatekey", "apikey", "secretkey", "encryptionkey", "token", "credential",
    "authorization", "cookie", "sessionkey", "pincode", "otp",
    # Dotted and suffixed names (com.example.key, authkey, caCert) also carry
    # secret material; matching the token alone would silently return it.
    "key", "cert",
)
_SECRET_EXACT = frozenset(
    {
        "psk", "pin", "cert", "certificate", "identity", "privatekey",
        "publickey", "keychain", "pass", "pwd", "key", "keydata",
    }
)


def _is_secret_key(key: Any) -> bool:
    token = re.sub(r"[^a-z0-9]", "", str(key).casefold())
    return token in _SECRET_EXACT or any(hint in token for hint in _SECRET_HINTS)


def redact_secrets(value: Any, *, removed: list[str] | None = None) -> Any:
    """Deep-copy *value*, replacing secret-looking fields with ``[REDACTED]``."""
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if _is_secret_key(key):
                result[str(key)] = REDACTED
                if removed is not None:
                    removed.append(str(key))
            else:
                result[str(key)] = redact_secrets(item, removed=removed)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item, removed=removed) for item in value]
    return value


def _records(
    source: Any, *, max_items: int = MAX_ITEMS
) -> tuple[list[dict[str, Any]], str, bool, list[str]]:
    """Normalize JSON/JSON-lines/plist/text input into mappings.

    Returns ``(records, format, truncated, warnings)``. Text lines that are not
    JSON become ``{"line": text}`` records, keeping mixed exports usable.
    """
    warnings: list[str] = []
    limit = max(0, int(max_items))
    records: list[dict[str, Any]] = []
    truncated = False

    def add(item: Any) -> None:
        nonlocal truncated
        if len(records) >= limit:
            truncated = True
            return
        if isinstance(item, Mapping):
            records.append(dict(item))
        else:
            warnings.append("non-object record skipped")
            records.append({"line": _text(item) or ""})

    container_keys = frozenset(
        {
            "items", "records", "entries", "devices", "extensions", "volumes",
            "snapshots", "applications", "firmware", "results", "data",
        }
    )

    def unwrap(document: Any) -> list[Any]:
        if isinstance(document, list):
            return document
        if isinstance(document, Mapping):
            for key, value in document.items():
                if str(key).casefold() in container_keys and isinstance(value, list):
                    return value
            return [document]
        return [document]

    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        is_plist = raw.startswith(b"bplist00") or raw.lstrip().startswith(b"<?xml")
        if is_plist:
            try:
                document = plistlib.loads(raw)
            except Exception as exc:  # plistlib raises several exception types
                warnings.append(f"invalid plist: {exc}")
                return [], "plist", False, warnings
            for item in unwrap(document):
                add(item)
            return records, "plist", truncated, warnings
        text = _as_text(raw)
    elif isinstance(source, str):
        text = source
    elif isinstance(source, Mapping):
        for item in unwrap(source):
            add(item)
        return records, "mapping", truncated, warnings
    elif isinstance(source, (list, tuple)):
        for item in source:
            add(item)
        return records, "list", truncated, warnings
    else:
        raise TypeError("expected str, bytes or a mapping/list")

    if not text.strip():
        return records, "empty", False, warnings
    stripped = text.strip()
    if stripped[0] in "[{":
        try:
            document = json.loads(stripped)
        except ValueError:
            document = None
        if isinstance(document, (list, Mapping)):
            for item in unwrap(document):
                add(item)
            return records, "json", truncated, warnings
    found_formats: set[str] = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        candidate = line.lstrip()
        if candidate.startswith("{"):
            try:
                item = json.loads(line)
            except ValueError:
                found_formats.add("text")
                add({"line": line})
                continue
            found_formats.add("json")
            for sub_item in unwrap(item):
                add(sub_item)
        else:
            found_formats.add("text")
            add({"line": line})
    fmt = "mixed" if len(found_formats) > 1 else next(iter(found_formats), "empty")
    return records, fmt, truncated, warnings


def _version_parts(value: str) -> list[tuple[int, Any]]:
    parts: list[tuple[int, Any]] = []
    for token in re.split(r"[._\-+ ]+", value):
        if token.isdigit():
            parts.append((0, int(token)))
        elif token:
            parts.append((1, token.casefold()))
    return parts


def _compare_versions(left: str, right: str) -> int:
    """Compare version strings numerically, falling back to casefold tokens."""
    a, b = _version_parts(left), _version_parts(right)
    for index in range(max(len(a), len(b))):
        first = a[index] if index < len(a) else (0, 0)
        second = b[index] if index < len(b) else (0, 0)
        if first[0] != second[0]:
            return -1 if first[0] < second[0] else 1
        if first[1] == second[1]:
            continue
        return -1 if first[1] < second[1] else 1
    return 0


# ---------------------------------------------------------------------------
# G-0226: firmware versions in hardware inventories


def _firmware_from_records(records: Iterable[Mapping[str, Any]], result: dict[str, Any]) -> dict[str, str]:
    found: dict[str, str] = {}
    for record in records:
        if "line" in record and len(record) == 1:
            line = str(record["line"])
            if ":" not in line and "=" not in line:
                continue
            match = re.match(r"^\s*([^:=]+?)\s*[:=]\s*(.+?)\s*$", line)
            if match is None:
                continue
            key, value = match.group(1), match.group(2)
            if re.search(r"(?i)firmware|boot rom|bootrom|rev", key + " " + value):
                found[key.strip()] = value.strip()
            continue
        key = _text(_first(record, "component", "name", "device", "key", "item"))
        value = _text(_first(record, "version", "value", "firmware", "revision", "rev"))
        if key and value and re.search(r"(?i)firmware|boot rom|bootrom|rom|controller|rev", key + " " + value):
            found[key] = value
        else:
            for name, raw in record.items():
                if re.search(r"(?i)firmware|bootrom|boot rom", str(name)):
                    text = _text(raw)
                    if text:
                        found[str(name)] = text
    return found


def compare_firmware_inventories(
    before: Any, after: Any, *, max_items: int = MAX_ITEMS
) -> dict[str, Any]:
    """Compare firmware versions reported by two exported hardware inventories.

    Both inputs accept text lines (``Boot ROM Version: 1.2.3``), JSON/JSONL or
    plist records. Only reported versions are compared: no hardware lookup and
    no version recency claim beyond an ordinal numeric compare.
    """
    result = _base("firmware")
    left_records, _, left_trunc, left_warnings = _records(before, max_items=max_items)
    right_records, _, right_trunc, right_warnings = _records(after, max_items=max_items)
    result["truncated"] = left_trunc or right_trunc
    for note in left_warnings + right_warnings:
        _warn(result, note)
    left = _firmware_from_records(left_records, result)
    right = _firmware_from_records(right_records, result)
    changed: list[dict[str, Any]] = []
    for key in sorted(set(left) & set(right), key=str.casefold):
        if left[key] == right[key]:
            continue
        order = _compare_versions(right[key], left[key])
        changed.append(
            {
                "component": key,
                "before": left[key],
                "after": right[key],
                "direction": "upgrade" if order > 0 else "downgrade" if order < 0 else "changed",
            }
        )
    added = [{"component": key, "version": right[key]} for key in sorted(set(right) - set(left), key=str.casefold)]
    removed = [{"component": key, "version": left[key]} for key in sorted(set(left) - set(right), key=str.casefold)]
    result.update(
        {
            "before": left,
            "after": right,
            "changed": changed,
            "added": added,
            "removed": removed,
            "unchanged": sorted(key for key in set(left) & set(right) if left[key] == right[key]),
            "summary": {
                "changed": len(changed), "added": len(added), "removed": len(removed),
            },
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0227: AppleDouble / resource fork metadata


APPLEDOUBLE_ENTRY_NAMES: dict[int, str] = {
    1: "data_fork",
    2: "resource_fork",
    3: "real_name",
    4: "comment",
    5: "icon_bw",
    6: "icon_color",
    7: "file_dates",
    8: "finder_info",
    9: "macintosh_info",
    10: "prodos_info",
    11: "msdos_info",
    12: "afp_info",
    13: "directory_id",
    14: "extended_attributes",
}

_APPLEDOUBLE_MAGIC = b"\x00\x05\x16\x07"


def parse_appledouble(data: bytes, *, max_entries: int = 256) -> dict[str, Any]:
    """Decode an AppleDouble v2 container or a resource fork header in memory.

    Byte strings are never returned: only lengths, offsets and a summary of the
    embedded resource fork. Bounds are checked before every read.
    """
    result = _base("unknown")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("expected bytes")
    raw = bytes(data)
    if len(raw) < 10 or raw[:4] != _APPLEDOUBLE_MAGIC:
        _warn(result, "AppleDouble magic not present")
        return result
    version = struct.unpack_from(">I", raw, 4)[0]
    kind = "resource_fork" if version == 0x00010000 else "appledouble" if version == 0x00020000 else "unknown"
    result["format"] = kind
    result["version"] = f"0x{version:08X}"
    if len(raw) < 26:
        _warn(result, "truncated AppleDouble header")
        return result
    count = struct.unpack_from(">H", raw, 24)[0]
    limit = min(count, max(0, int(max_entries)))
    if limit < count:
        result["truncated"] = True
        _warn(result, "entry count exceeds limit")
    if 26 + limit * 12 > len(raw):
        _warn(result, "entry table extends past buffer")
        limit = max(0, (len(raw) - 26) // 12)
    entries: list[dict[str, Any]] = []
    for index in range(limit):
        entry_id, offset, length = struct.unpack_from(">III", raw, 26 + index * 12)
        entries.append(
            {
                "id": entry_id,
                "name": APPLEDOUBLE_ENTRY_NAMES.get(entry_id, "unknown"),
                "offset": offset,
                "length": length,
                "complete": offset + length <= len(raw),
            }
        )
        if offset + length > len(raw):
            _warn(result, f"entry {index} data extends past buffer")
    result["entries"] = entries
    resource = next((item for item in entries if item["id"] == 2), None)
    result["resource_fork"] = (
        {"offset": resource["offset"], "length": resource["length"], "complete": resource["complete"]}
        if resource is not None
        else None
    )
    return result


def classify_metadata_name(path: Any) -> dict[str, Any]:
    """Classify a metadata sidecar by name only; bytes must be checked separately."""
    text = safe_path(path)
    if text is None:
        raise TypeError("expected a path string")
    name = text.rsplit("/", 1)[-1]
    if name.startswith("._") and len(name) > 2:
        return {"path": text, "kind": "appledouble", "confirmation": "name-only"}
    if name == ".rsrc" or text.endswith("/.rsrc") or text.endswith("/..namedfork/rsrc"):
        return {"path": text, "kind": "resource_fork", "confirmation": "name-only"}
    if name.endswith(".rsrc") or name.endswith(".appledouble"):
        return {"path": text, "kind": "resource_fork", "confirmation": "name-only"}
    return {"path": text, "kind": "unclassified", "confirmation": "none"}


# ---------------------------------------------------------------------------
# G-0228: xattrs and their recorded origin


XATTR_ORIGINS: dict[str, tuple[str, str]] = {
    "com.apple.quarantine": ("Quarantine service", "quarantine attribute assigned by the system"),
    "com.apple.provenance": ("System provenance", "provenance attribute assigned on import"),
    "com.apple.metadata:kMDItemWhereFroms": ("Spotlight metadata", "origin recorded in a metadata attribute"),
    "com.apple.FinderInfo": ("Finder", "Finder info attribute"),
    "com.apple.cs.CodeDirectory": ("Code signing", "signature metadata attached to the file"),
    "com.apple.cs.CodeSignature": ("Code signing", "signature metadata attached to the file"),
    "com.apple.rootless": ("System integrity protection", "restriction recorded by the system"),
    "com.apple.TextEncoding": ("Application", "text encoding hint stored with the file"),
    "user.mime_type": ("User space", "attribute set outside system services"),
}


def parse_xattr_export(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """List reported xattrs with the subsystem that defines each attribute key.

    Accepted input: JSON/plist records with ``path``/``key``/``value`` fields,
    tab-separated ``path<TAB>key<TAB>value`` lines, or ``path: key = value``.
    Values are kept only when short and non-secret; origins are a key-to-system
    mapping, never an inference about who set the attribute.
    """
    result = _base("xattr")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    attributes: list[dict[str, Any]] = []
    for record in records:
        if "line" in record and len(record) == 1:
            line = str(record["line"]).strip()
            parts = [part.strip() for part in line.split("\t")]
            if len(parts) >= 3:
                path, key, value = parts[0], parts[1], "\t".join(parts[2:])
            else:
                match = re.match(r"^\s*(.+?)\s*:\s*([^=]+?)\s*=\s*(.*?)\s*$", line)
                if match is None:
                    _warn(result, "unrecognized xattr line")
                    continue
                path, key, value = match.group(1), match.group(2), match.group(3)
        else:
            path = _first(record, "path", "file", "name")
            key = _first(record, "key", "name", "attribute", "xattr")
            value = _first(record, "value", "data")
        key_text = _text(key)
        if not key_text:
            _warn(result, "xattr record has no key")
            continue
        origin, detail = XATTR_ORIGINS.get(key_text, ("unclassified", "no origin mapping for this key"))
        secret_keys: list[str] = []
        key_is_secret = _is_secret_key(key_text) or bool(
            re.search(r"(?i)(^|[._-])(key|secret|password|token|credential)([._-]|$)", key_text)
        )
        safe_value = _text(value)
        if key_is_secret:
            secret_keys.append(key_text)
            safe_value = REDACTED
        else:
            safe_value = redact_secrets({"value": safe_value}, removed=secret_keys)["value"]
        if isinstance(safe_value, str) and len(safe_value) > 200:
            safe_value = safe_value[:200] + "..."
        attributes.append(
            {
                "path": safe_path(path),
                "key": key_text,
                "value": safe_value,
                "value_redacted": bool(secret_keys),
                "origin": origin,
                "origin_basis": detail,
            }
        )
    result["attributes"] = attributes
    result["by_origin"] = {
        origin: sum(1 for item in attributes if item["origin"] == origin)
        for origin in sorted({item["origin"] for item in attributes})
    }
    return result


# ---------------------------------------------------------------------------
# G-0229: NFSv4 ACLs


_ACL_LINE_RE = re.compile(
    r"^\s*(?P<index>\d+)\s*:\s*(?P<principal>[^\s]+)\s+"
    r"(?P<type>allow|deny)\s+(?P<permissions>[^\s:]+)"
    r"(?:\s*:\s*(?P<flags>[^\s]+))?\s*$",
    re.IGNORECASE,
)


def parse_nfsv4_acl(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Interpret exported NFSv4 ACL entries without resolving principals.

    User principals are replaced by ``[REDACTED]``; group and special
    principals are kept because they describe configuration, not a person.
    Only ACE type, permissions and inheritance flags are interpreted.
    """
    result = _base("nfsv4-acl")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    aces: list[dict[str, Any]] = []
    for record in records:
        line = str(record.get("line", "")).strip()
        if not line:
            principal = _text(_first(record, "principal", "who", "name"))
            ace_type = _text(_first(record, "type", "ace_type", "access"))
            permissions = _first(record, "permissions", "rights", "access")
            flags = _first(record, "flags", "inheritance")
        else:
            match = _ACL_LINE_RE.match(line)
            if match is None:
                _warn(result, "unrecognized ACL entry")
                continue
            groups = match.groupdict()
            principal = groups["principal"]
            ace_type = groups["type"]
            permissions = groups["permissions"]
            flags = groups["flags"]
        principal_text = _text(principal) or ""
        kind = principal_text.split(":", 1)[0].casefold().rstrip("@") if ":" in principal_text else principal_text.casefold().rstrip("@")
        if kind not in {"user", "group", "everyone", "guest"}:
            kind = "special"
        if kind == "user" and ":" in principal_text:
            shown = "user:" + REDACTED
        elif kind == "group" and ":" in principal_text:
            group = principal_text.split(":", 1)[1]
            shown = f"group:{_mask_identity(group) or REDACTED}"
        else:
            shown = _mask_identity(principal_text) or REDACTED
        permission_list = sorted(
            {part.strip() for part in _as_text(permissions).split(",") if part.strip()},
            key=str.casefold,
        )
        flag_list = sorted(
            {part.strip() for part in _as_text(flags or "").split(",") if part.strip()},
            key=str.casefold,
        )
        aces.append(
            {
                "principal_type": kind,
                "principal": shown,
                "type": "allow" if str(ace_type).strip().casefold() == "allow" else "deny",
                "permissions": permission_list,
                "flags": flag_list,
                "inherits_to_children": any(
                    "inherit" in flag.casefold() and not flag.casefold().startswith("no_")
                    for flag in flag_list
                ),
                "inherited": any("inherit" in flag.casefold() for flag in flag_list),
            }
        )
    result["aces"] = aces
    result["summary"] = {
        "allow": sum(1 for ace in aces if ace["type"] == "allow"),
        "deny": sum(1 for ace in aces if ace["type"] == "deny"),
        "inherited": sum(1 for ace in aces if ace["inherited"]),
    }
    return result


# ---------------------------------------------------------------------------
# G-0230: network data from exports (never a live query)


_IFACE_RE = re.compile(r"^\s*(?P<name>[A-Za-z0-9_.-]+):\s+flags=")
_ADDR_RE = re.compile(
    r"\b(?P<family>inet6|inet)\s+(?P<address>[0-9A-Fa-f:.]+)"
    r"(?:\s+netmask\s+(?P<mask>0x[0-9a-fA-F]+|[0-9.]+))?",
    re.IGNORECASE,
)
_LISTEN_RE = re.compile(
    r"\b(?P<protocol>tcp4|tcp6|tcp|udp4|udp6|udp)\s+\S+:(?P<port>\d+|\*)\s+.*?\bLISTEN\b",
    re.IGNORECASE,
)
_ROUTE_RE = re.compile(
    r"^\s*(?P<destination>default|0\.0\.0\.0/0|[0-9./:a-fA-F]+)\s+"
    r"via\s+(?P<gateway>[0-9A-Fa-f:.]+)\s+dev\s+(?P<interface>\S+)",
    re.IGNORECASE,
)
_STAT_RE = re.compile(r"^\s*(?P<label>[A-Za-z][^:]{1,80}):\s+(?P<value>\d+)\s*$")


def parse_network_export(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Parse exported interface, listener, route and counter data.

    This function never resolves a host, opens a socket or starts a process.
    Addresses are reported as recorded; they are configuration, not identities.
    """
    result = _base("network-export")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    interfaces: dict[str, dict[str, Any]] = {}
    listeners: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    stats: dict[str, int] = {}
    current: str | None = None

    def interface(name: str) -> dict[str, Any]:
        return interfaces.setdefault(name, {"name": name, "addresses": [], "flags": None})

    for record in records:
        line = str(record.get("line", ""))
        if line:
            match = _IFACE_RE.match(line)
            if match:
                current = match.group("name")
                interface(current)["flags"] = re.search(r"flags=(\S+)", line, re.I).group(1)
                continue
            match = _ADDR_RE.search(line)
            if match and current:
                interface(current)["addresses"].append(
                    {
                        "family": match.group("family").casefold(),
                        "address": match.group("address"),
                        "netmask": match.group("mask"),
                    }
                )
                continue
            match = _LISTEN_RE.search(line)
            if match:
                listeners.append(
                    {
                        "protocol": match.group("protocol").casefold(),
                        "port": match.group("port"),
                        "state": "listen",
                    }
                )
                continue
            match = _ROUTE_RE.match(line)
            if match:
                routes.append(match.groupdict())
                continue
            match = _STAT_RE.match(line)
            if match:
                stats[match.group("label").strip().casefold()] = int(match.group("value"))
                continue
            continue
        iface = _text(_first(record, "interface", "iface", "device", "name"))
        if iface and _first(record, "address", "inet", "ip") is not None:
            interface(iface)["addresses"].append(
                {
                    "family": _text(_first(record, "family")) or "inet",
                    "address": _text(_first(record, "address", "inet", "ip")),
                    "netmask": _text(_first(record, "netmask", "mask")),
                }
            )
        elif iface:
            interface(iface)
        if _text(_first(record, "state", "status", "flag")) and _first(record, "port") is not None:
            listeners.append(
                {
                    "protocol": _text(_first(record, "protocol", "proto")) or "unknown",
                    "port": _text(_first(record, "port")),
                    "state": _text(_first(record, "state", "status")) or "unknown",
                }
            )
        if _first(record, "gateway") is not None:
            routes.append(
                {
                    "destination": _text(_first(record, "destination", "dest")) or "default",
                    "gateway": _text(_first(record, "gateway")),
                    "interface": _text(_first(record, "interface", "dev")) or iface,
                }
            )
        for key, value in record.items():
            if isinstance(value, int) and not isinstance(value, bool):
                stats[str(key).casefold()] = value
    result.update(
        {
            "interfaces": [interfaces[key] for key in sorted(interfaces)],
            "listeners": listeners,
            "routes": routes,
            "stats": stats,
            "connections_initiated": 0,
            "note": "parsed from an export; no socket or system tool was used",
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0231: user-created Wi-Fi diagnostics


_WIFI_KEYS: dict[str, tuple[str, ...]] = {
    "interface": ("Interface", "interface", "device"),
    "status": ("Status", "Link Status", "state"),
    "ssid": ("SSID", "Network Name", "Current Network"),
    "security": ("Security", "Security Mode", "securityMode"),
    "channel": ("Channel", "Channel Number", "channelNumber"),
    "band": ("Band", "Band"),
    "signal": ("Signal", "Signal Level", "RSSI", "rssi"),
    "country": ("Country Code", "Country", "countryCode"),
    "mode": ("Mode", "PHY Mode", "phyMode"),
}


def parse_wifi_diagnostic(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Import a Wi-Fi diagnostic report exported by the equipment operator.

    BSSIDs and e-mail-like SSIDs are masked. The report describes configuration
    as recorded; no location, presence or person is inferred.
    """
    result = _base("wifi-diagnostic")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    report: dict[str, Any] = {}
    networks: list[dict[str, Any]] = []
    in_known = False
    for record in records:
        line = str(record.get("line", "")).strip()
        if not line:
            label = _text(_first(record, "label", "key", "field"))
            value = _first(record, "value", "data")
            if label and label.casefold() in {"bssid", "mac address", "bssid_masked"}:
                report["bssid_masked"] = _mask_mac(value)
                continue
            for field, aliases in _WIFI_KEYS.items():
                if label and label.casefold() == field:
                    report[field] = _mask_identity(_text(value))
                    break
            continue
        if line.casefold().startswith("known networks"):
            in_known = True
            continue
        if in_known and line.startswith(("-", "*")):
            networks.append(
                {
                    "ssid": _mask_mac(_mask_identity(line.lstrip("-* ").strip())),
                    "source": "known-networks",
                }
            )
            continue
        if ":" not in line:
            continue
        label, _, value = line.partition(":")
        value = value.strip()
        matched = False
        for field, aliases in _WIFI_KEYS.items():
            if label.strip().casefold() in {alias.casefold() for alias in aliases}:
                report[field] = _mask_mac(_mask_identity(value))
                matched = True
                break
        if not matched and label.strip().casefold() in {"bssid", "mac address"}:
            report["bssid_masked"] = _mask_mac(value)
    result.update(
        {
            "report": report,
            "networks": networks,
            "note": "values are transcribed from the export; no activity is inferred",
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0232: VPN configurations with secrets hidden


def parse_vpn_configs(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Catalog exported VPN configurations, removing all secret material."""
    result = _base("vpn-config")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    configs: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            section = re.match(r"^\[\s*(?P<name>.+?)\s*\]\s*$", line) or re.match(
                r"^(?i:vpn)\s+(?P<name>.+?)\s*:\s*$", line
            )
            if section:
                if current is not None:
                    configs.append(current)
                current = {"name": _mask_identity(section.group("name")), "fields": {}}
                continue
            if "=" in line or ":" in line:
                match = re.match(r"^\s*([^=:]+?)\s*[:=]\s*(.*?)\s*$", line)
                if match and current is not None:
                    key, value = match.group(1), match.group(2)
                    if _is_secret_key(key):
                        current.setdefault("secrets_removed", []).append(key)
                        current["fields"][key] = REDACTED
                    else:
                        current["fields"][key] = _mask_identity(value)
                continue
            continue
        if current is not None:
            configs.append(current)
            current = None
        removed: list[str] = []
        fields = redact_secrets(dict(record), removed=removed)
        name = _text(_first(record, "name", "configuration", "label", "displayName"))
        configs.append(
            {
                "name": _mask_identity(name) or REDACTED,
                "type": _text(_first(record, "type", "kind", "vpnType")) or "unknown",
                "server": _mask_identity(
                    _first(record, "server", "serverAddress", "host", "hostname", "remote")
                ),
                "fields": fields,
                "secrets_removed": sorted(set(removed)),
            }
        )
    if current is not None:
        configs.append(current)
    for config in configs:
        config.setdefault("secrets_removed", [])
        config.setdefault("fields", {})
        config.setdefault("type", "unknown")
        if not config.get("server"):
            config["server"] = _mask_identity(
                _first(config["fields"], "server", "serverAddress", "host", "hostname", "remote")
            )
        if config["type"] == "unknown":
            config["type"] = _text(
                _first(config["fields"], "type", "kind", "vpnType", "protocol")
            ) or "unknown"
    result["configs"] = configs
    result["secret_count"] = sum(len(config["secrets_removed"]) for config in configs)
    return result


# ---------------------------------------------------------------------------
# G-0233: browser extensions per local profile


def parse_browser_extensions(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Inventory browser extensions recorded for each local browser profile."""
    result = _base("browser-extensions")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    extensions: list[dict[str, Any]] = []
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            parts = [part.strip() for part in line.split("\t")]
            if len(parts) < 3:
                _warn(result, "unrecognized extension line")
                continue
            browser, profile, extension_id = parts[0], parts[1], parts[2]
            name = parts[3] if len(parts) > 3 else None
            version = parts[4] if len(parts) > 4 else None
            enabled = _bool(parts[5]) if len(parts) > 5 else None
        else:
            browser = _text(_first(record, "browser", "application"))
            profile = _text(_first(record, "profile", "profileName"))
            extension_id = _text(_first(record, "id", "extensionId", "identifier"))
            name = _text(_first(record, "name", "displayName"))
            version = _text(_first(record, "version"))
            enabled = _bool(_first(record, "enabled", "state", "active"))
        if not extension_id:
            _warn(result, "extension record has no identifier")
            continue
        permissions = _first(record, "permissions", "grantedPermissions")
        if isinstance(permissions, str):
            permissions = [part.strip() for part in re.split(r"[,;\s]+", permissions) if part.strip()]
        extensions.append(
            {
                "browser": browser or "unknown",
                "profile": _mask_identity(profile) or "default",
                "id": extension_id,
                "name": _mask_identity(name),
                "version": version,
                "enabled": enabled,
                "permissions": sorted({str(item) for item in permissions or ()}, key=str.casefold),
            }
        )
    by_profile: dict[str, int] = {}
    for item in extensions:
        key = f"{item['browser']}/{item['profile']}"
        by_profile[key] = by_profile.get(key, 0) + 1
    result["extensions"] = extensions
    result["by_profile"] = dict(sorted(by_profile.items(), key=lambda pair: pair[0].casefold()))
    return result


# ---------------------------------------------------------------------------
# G-0234/G-0235: TCC state and snapshot comparison


TCC_AUTH_LABELS: dict[int, str] = {
    0: "denied",
    1: "unknown",
    2: "allowed",
    3: "limited",
    4: "unknown",
}


def _tcc_auth(value: Any) -> tuple[int | str | None, str]:
    numeric = _int(value)
    if isinstance(value, str):
        token = value.strip().casefold()
        for name, number in (("denied", 0), ("unknown", 1), ("allowed", 2), ("limited", 3)):
            if token == name:
                # Keep the textual value exactly as exported; the label is the
                # normalized view, not a replacement for the recorded value.
                return value.strip(), name
    if numeric in TCC_AUTH_LABELS:
        return numeric, TCC_AUTH_LABELS[numeric]
    return numeric, _text(value) or "unknown"


def parse_tcc_export(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Read exported TCC configuration rows, recording state only.

    ``allowed`` means the recorded authorization value, never that an activity
    happened. User identity fields are ignored entirely.
    """
    result = _base("tcc")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    entries: list[dict[str, Any]] = []
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            parts = [part.strip() for part in re.split(r"\s*\|\s*|\t+", line)]
            if len(parts) < 2:
                _warn(result, "unrecognized TCC line")
                continue
            service, client, auth = parts[0], parts[1], parts[2] if len(parts) > 2 else None
            timestamp = parts[3] if len(parts) > 3 else None
        else:
            service = _first(record, "service", "serviceName", "category")
            client = _first(record, "client", "clientName", "bundle_id", "bundleID", "binary")
            auth = _first(record, "auth_value", "authValue", "auth", "value", "state")
            timestamp = _first(record, "timestamp", "modified", "lastModified", "date")
        service_text = _text(service)
        client_text = _mask_identity(client)
        if not service_text or not client_text:
            _warn(result, "TCC record missing service or client")
            continue
        auth_value, auth_label = _tcc_auth(auth)
        entries.append(
            {
                "service": service_text,
                "client": client_text,
                "auth_value": auth_value,
                "auth_label": auth_label,
                "timestamp": _text(timestamp),
            }
        )
    result["entries"] = entries
    result["by_service"] = {
        service: sum(1 for item in entries if item["service"] == service)
        for service in sorted({item["service"] for item in entries}, key=str.casefold)
    }
    result["note"] = "authorization values are reported as recorded; no activity is inferred"
    return result


def compare_tcc_snapshots(
    before: Any, after: Any, *, max_items: int = MAX_ITEMS
) -> dict[str, Any]:
    """Compare TCC authorization values between two exported snapshots."""
    result = _base("tcc-comparison")
    left = parse_tcc_export(before, max_items=max_items)
    right = parse_tcc_export(after, max_items=max_items)
    for note in left["warnings"] + right["warnings"]:
        _warn(result, note)
    result["truncated"] = left["truncated"] or right["truncated"]

    def index(entries: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
        indexed: dict[tuple[str, str], dict[str, Any]] = {}
        for entry in entries:
            indexed.setdefault((entry["service"], entry["client"]), entry)
        return indexed

    old, new = index(left["entries"]), index(right["entries"])
    added = [
        {"service": key[0], "client": key[1], "auth_label": new[key]["auth_label"]}
        for key in sorted(new, key=lambda pair: (pair[0].casefold(), pair[1].casefold()))
        if key not in old
    ]
    removed = [
        {"service": key[0], "client": key[1], "auth_label": old[key]["auth_label"]}
        for key in sorted(old, key=lambda pair: (pair[0].casefold(), pair[1].casefold()))
        if key not in new
    ]
    changed = [
        {
            "service": key[0], "client": key[1],
            "before": old[key]["auth_label"], "after": new[key]["auth_label"],
        }
        for key in sorted(set(old) & set(new), key=lambda pair: (pair[0].casefold(), pair[1].casefold()))
        if (old[key]["auth_value"], old[key]["auth_label"]) != (new[key]["auth_value"], new[key]["auth_label"])
    ]
    result.update(
        {
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged": sum(
                1 for key in set(old) & set(new)
                if (old[key]["auth_value"], old[key]["auth_label"]) == (new[key]["auth_value"], new[key]["auth_label"])
            ),
            "summary": {"added": len(added), "removed": len(removed), "changed": len(changed)},
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0236: login items and helper services


_LOGIN_LINE_RE = re.compile(
    r"^\s*(?P<kind>login item|launch agent|launch daemon|helper service|helper)\s*:\s*"
    r"(?P<label>[^=]+?)(?:\s*=\s*(?P<path>.+?))?\s*$",
    re.IGNORECASE,
)


def parse_login_items(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Interpret exported login items and auxiliary (launchd) services."""
    result = _base("login-items")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    items: list[dict[str, Any]] = []
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            match = _LOGIN_LINE_RE.match(line)
            if match is None:
                _warn(result, "unrecognized login item line")
                continue
            kind = match.group("kind").casefold().replace(" ", "_").replace("service", "")
            label, path = match.group("label").strip(), match.group("path")
            enabled = None
            run_at_load = None
        else:
            kind = str(
                _first(record, "type", "kind", "domain", "scope") or "login_item"
            ).casefold().replace(" ", "_")
            label = _text(_first(record, "label", "name", "identifier"))
            path = _first(record, "program", "programArguments", "executable", "path")
            enabled = _bool(_first(record, "enabled", "isEnabled"))
            disabled = _bool(_first(record, "disabled", "isDisabled"))
            if enabled is None and disabled is not None:
                enabled = not disabled
            run_at_load = _bool(_first(record, "runAtLoad", "run_at_load"))
        if isinstance(path, (list, tuple)):
            path = path[0] if path else None
        if not label:
            _warn(result, "login item without a label")
            continue
        items.append(
            {
                "type": kind.rstrip("_"),
                "label": _mask_identity(label),
                "program": safe_path(path),
                "enabled": enabled,
                "run_at_load": run_at_load,
                "keep_alive": _bool(record.get("keepAlive")) if "line" not in record else None,
            }
        )
    result["items"] = items
    result["by_type"] = {
        kind: sum(1 for item in items if item["type"] == kind)
        for kind in sorted({item["type"] for item in items})
    }
    return result


# ---------------------------------------------------------------------------
# G-0237: Rosetta 2 inventory artifacts


ROSETTA_MARKERS: tuple[str, ...] = (
    "com.apple.rosetta",
    "rosetta 2",
    "rosetta",
    "/library/apple/usr/libexec/oah",
    "oahd",
)


def _walk_strings(value: Any, path: str = "$"):
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from _walk_strings(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{path}[{index}]")
    else:
        text = _text(value)
        if text is not None:
            yield path, text


def detect_rosetta_artifacts(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Report Rosetta markers found in a software inventory export.

    A marker is an inventory entry, not proof that any binary was translated or
    executed. Only marker names and field paths are returned.
    """
    result = _base("rosetta")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    matches: list[dict[str, Any]] = []
    for record in records:
        for field, text in _walk_strings(record):
            lowered = text.casefold()
            found = [marker for marker in ROSETTA_MARKERS if marker in lowered]
            # Keep the most specific marker per field: "rosetta" inside
            # "rosetta 2" is one artifact, not two.
            chosen = [
                marker for marker in found
                if not any(marker != other and marker in other for other in found)
            ]
            matches.extend({"marker": marker, "field": field} for marker in chosen)
    result["matches"] = matches
    result["present"] = bool(matches)
    result["count"] = len(matches)
    result["note"] = "inventory marker only; execution is not inferred"
    return result


# ---------------------------------------------------------------------------
# G-0238: universal binaries and Mach-O architectures


_FAT_MAGICS: dict[bytes, tuple[str, bool]] = {
    b"\xca\xfe\xba\xbe": (">", False),
    b"\xca\xfe\xba\xbf": (">", True),
    b"\xbe\xba\xfe\xca": ("<", False),
    b"\xbf\xba\xfe\xca": ("<", True),
}
_THIN_MAGICS: dict[bytes, tuple[str, int]] = {
    b"\xfe\xed\xfa\xce": (">", 32),
    b"\xce\xfa\xed\xfe": ("<", 32),
    b"\xfe\xed\xfa\xcf": (">", 64),
    b"\xcf\xfa\xed\xfe": ("<", 64),
}
CPU_TYPE_NAMES: dict[int, str] = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    18: "ppc",
    0x01000012: "ppc64",
}


def _cpu_name(cputype: int, subtype: int) -> str:
    base = CPU_TYPE_NAMES.get(cputype, "unknown")
    low = subtype & 0x00FFFFFF
    if cputype == 0x01000007 and low == 3:
        return "x86_64h"
    if cputype == 0x0100000C:
        return {1: "arm64e", 2: "arm64_32"}.get(low, "arm64")
    return base


def _arch(cputype: int, subtype: int, *, offset: int | None = None, size: int | None = None) -> dict[str, Any]:
    return {
        "cputype": cputype,
        "cpusubtype": subtype,
        "cpu": _cpu_name(cputype, subtype),
        "name": _cpu_name(cputype, subtype),
        "bits": 64 if cputype & 0x01000000 else 32,
        "slice_offset": offset,
        "slice_size": size,
    }


def parse_macho_architectures(data: bytes, *, max_archs: int = 64) -> dict[str, Any]:
    """List Mach-O architectures in a thin or universal binary, in memory.

    The fat magic is shared with Java class files: an implausible architecture
    count is reported as ambiguous instead of being decoded blindly.
    """
    result = _base("unknown")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("expected bytes")
    raw = bytes(data)
    if len(raw) < 8:
        _warn(result, "buffer too short for a Mach-O header")
        return result
    magic = raw[:4]
    if magic in _FAT_MAGICS:
        endian, is_64 = _FAT_MAGICS[magic]
        count = struct.unpack_from(endian + "I", raw, 4)[0]
        if count == 0 or count > max(1, len(raw) // 16):
            _warn(result, "fat architecture count is implausible (ambiguous magic)")
            return result
        entry_size = 32 if is_64 else 20
        limit = min(count, max(0, int(max_archs)))
        if limit < count:
            result["truncated"] = True
            _warn(result, "architecture count exceeds limit")
        if 8 + limit * entry_size > len(raw):
            _warn(result, "fat architecture table extends past buffer")
            limit = max(0, (len(raw) - 8) // entry_size)
        architectures: list[dict[str, Any]] = []
        for index in range(limit):
            position = 8 + index * entry_size
            cputype, subtype = struct.unpack_from(endian + "II", raw, position)
            if is_64:
                offset, size = struct.unpack_from(endian + "QQ", raw, position + 8)
            else:
                offset, size = struct.unpack_from(endian + "II", raw, position + 8)
            item = _arch(cputype, subtype, offset=offset, size=size)
            if offset + size > len(raw):
                _warn(result, f"slice {index} extends past buffer")
            architectures.append(item)
        result.update(
            {
                "format": "fat",
                "universal": True,
                "bits": 64 if is_64 else 32,
                "architectures": architectures,
                "architecture_count": len(architectures),
            }
        )
        return result
    if magic in _THIN_MAGICS:
        endian, bits = _THIN_MAGICS[magic]
        cputype, subtype = struct.unpack_from(endian + "II", raw, 4)
        item = _arch(cputype, subtype)
        result.update(
            {
                "format": "thin",
                "universal": False,
                "bits": bits,
                "architectures": [item],
                "architecture_count": 1,
            }
        )
        return result
    _warn(result, "not a Mach-O magic")
    return result


# ---------------------------------------------------------------------------
# G-0239/G-0240: code signature reports


_AUTHORITY_RE = re.compile(r"(?i)^\s*Authority\s*=\s*(?P<value>.+?)\s*$")
_TEAM_RE = re.compile(r"\((?P<team>[A-Z0-9]{10})\)")
_FIELD_MAP = {
    "executable": "path",
    "identifier": "identifier",
    "format": "format",
    "teamidentifier": "team_identifier",
    "teamid": "team_identifier",
    "signature": "signature",
    "codedirectory": "code_directory",
    "flags": "flags",
}
_SIGNATURE_FIELDS = (
    "identifier", "team_identifier", "signature_format", "signature", "code_directory",
)


def _authority(value: str) -> dict[str, Any]:
    text = value.strip()
    team = _TEAM_RE.search(text)
    role = re.split(r"\s*[:(]", text, maxsplit=1)[0].strip()
    if not role:
        role = "unclassified"
    return {
        "role": role,
        "team_id": team.group("team") if team else None,
        "display": f"{role}: {REDACTED}" + (f" ({team.group('team')})" if team else ""),
    }


def parse_signature_report(source: Any, *, tool: str | None = None) -> dict[str, Any]:
    """Import ``codesign`` or ``spctl`` output already saved by the operator.

    Authority names (which may contain personal names) are replaced with a
    fixed marker while the role and team identifier are preserved. The function
    never invokes either tool.
    """
    result = _base("signature")
    result["tool"] = "unknown"
    text = _as_text(source)
    if not text.strip():
        return result
    detected = (tool or "").strip().casefold()
    if not detected:
        lowered = text.casefold()
        detected = "spctl" if "spctl" in lowered or "assessment" in lowered or "notariz" in lowered else "codesign"
    result["format"] = detected
    result["tool"] = detected
    path: str | None = None
    identifier: str | None = None
    team_identifier: str | None = None
    signature_format: str | None = None
    signature: str | None = None
    code_directory: str | None = None
    authorities: list[dict[str, Any]] = []
    assessment: dict[str, Any] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = _AUTHORITY_RE.match(stripped)
        if match:
            authorities.append(_authority(match.group("value")))
            continue
        if "=" in stripped:
            key, _, value = stripped.partition("=")
            key = key.strip().casefold()
            field = _FIELD_MAP.get(key)
            if field == "path":
                path = safe_path(value.strip())
            elif field == "identifier":
                identifier = value.strip()
            elif field == "team_identifier":
                team_identifier = value.strip()
            elif field == "format":
                signature_format = value.strip()
            elif field == "signature":
                signature = value.strip()
            elif field == "code_directory":
                code_directory = value.strip()
            continue
        match = re.match(r"^(?P<path>.+?):\s*(?P<status>accepted|rejected)(?:\s*,\s*source=(?P<source>.+?))?\s*$", stripped, re.I)
        if match:
            path = safe_path(match.group("path"))
            assessment = {
                "status": match.group("status").casefold(),
                "source": _text(match.group("source")),
            }
    if detected == "spctl" and assessment is None:
        assessment = {"status": "unknown", "source": None}
    result.update(
        {
            "path": path,
            "identifier": identifier,
            "team_identifier": team_identifier,
            "signature_format": signature_format,
            "signature": signature,
            "code_directory": code_directory,
            "authorities": authorities,
            "assessment": assessment,
            "note": "authority names are redacted; signature hashes are kept as reported",
        }
    )
    return result


def compare_code_signatures(left: Any, right: Any) -> dict[str, Any]:
    """Compare signature metadata reported for two copies of an application."""
    result = _base("signature-comparison")
    first = parse_signature_report(left)
    second = parse_signature_report(right)
    for label, report in (("before", first), ("after", second)):
        if report.get("tool") == "spctl":
            _warn(result, f"{label} looks like spctl output; compare codesign fields where possible")
    differences: list[dict[str, Any]] = []
    for field in _SIGNATURE_FIELDS:
        if first.get(field) != second.get(field):
            differences.append({"field": field, "before": first.get(field), "after": second.get(field)})
    before_authorities = [item["display"] for item in first.get("authorities", [])]
    after_authorities = [item["display"] for item in second.get("authorities", [])]
    if before_authorities != after_authorities:
        differences.append({"field": "authorities", "before": before_authorities, "after": after_authorities})
    if first.get("assessment") != second.get("assessment"):
        differences.append({"field": "assessment", "before": first["assessment"], "after": second["assessment"]})
    result.update(
        {
            "differences": differences,
            "changed_fields": sorted({item["field"] for item in differences}),
            "verdict": "same" if not differences else "different",
            "paths_compared": [first.get("path"), second.get("path")],
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0241/G-0242: APFS volumes and snapshots


APFS_VOLUME_ROLES: frozenset[str] = frozenset(
    {"system", "data", "preboot", "recovery", "vm", "update", "backup", "reserved", "unmounted"}
)
_VOLUME_RE = re.compile(r"^\s*(?:\+[-->]+\s*)?Volume\s+(?P<name>\S+)(?:\s+(?P<rest>.*))?$")
_ROLE_RE = re.compile(r"^\s*Role:\s*(?P<value>.+?)\s*$", re.IGNORECASE)
_FILEVAULT_RE = re.compile(
    r"^\s*FileVault:\s*(?P<state>Yes|No)(?:\s*\((?P<detail>[^)]+)\))?\s*$", re.IGNORECASE
)
_ENCRYPTED_RE = re.compile(r"^\s*Encrypted:\s*(?P<value>Yes|No)\s*$", re.IGNORECASE)
_UUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")


def _volume_record(name: str) -> dict[str, Any]:
    device = re.search(r"disk\d+s\d+", name)
    return {
        "device": device.group(0) if device else name,
        "name": name,
        "roles": [],
        "mount_point": None,
        "filevault": {"enabled": None, "locked": None},
        "encrypted": None,
    }


def _apply_volume_field(volume: dict[str, Any], line: str) -> bool:
    match = _ROLE_RE.match(line)
    if match:
        role = match.group("value").strip().casefold()
        if role in APFS_VOLUME_ROLES and role not in volume["roles"]:
            volume["roles"].append(role)
        elif role not in volume["roles"]:
            volume["roles"].append(role)
        return True
    match = _FILEVAULT_RE.match(line)
    if match:
        volume["filevault"]["enabled"] = match.group("state").casefold() == "yes"
        detail = (match.group("detail") or "").casefold()
        volume["filevault"]["locked"] = True if "locked" in detail else False if detail else None
        return True
    match = _ENCRYPTED_RE.match(line)
    if match:
        volume["encrypted"] = match.group("value").casefold() == "yes"
        return True
    if line.strip().casefold().startswith("mount point:"):
        volume["mount_point"] = safe_path(line.split(":", 1)[1].strip())
        return True
    return False


def parse_apfs_volumes(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Interpret APFS volume roles reported in an exported image inventory."""
    result = _base("apfs-volumes")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    container = {"name": None, "volumes": []}
    current: dict[str, Any] | None = None
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            match = _VOLUME_RE.match(line)
            if match:
                if current is not None:
                    container["volumes"].append(current)
                current = _volume_record(match.group("name"))
                if "container" in (match.group("rest") or "").casefold():
                    container["name"] = match.group("name")
                continue
            if current is not None:
                _apply_volume_field(current, line)
            continue
        volume = _volume_record(_text(_first(record, "device", "name", "volume")) or "unknown")
        roles = _first(record, "roles", "role", "volumeRoles") or ()
        if isinstance(roles, str):
            roles = [part.strip() for part in re.split(r"[,;|]+", roles) if part.strip()]
        for name in roles:
            role = str(name).casefold()
            if role not in volume["roles"]:
                volume["roles"].append(role)
        volume["mount_point"] = safe_path(_first(record, "mountPoint", "mount_point"))
        volume["encrypted"] = _bool(_first(record, "encrypted", "isEncrypted"))
        filevault = _first(record, "fileVault", "filevault")
        if isinstance(filevault, Mapping):
            volume["filevault"] = {
                "enabled": _bool(_first(filevault, "enabled", "isEnabled")),
                "locked": _bool(_first(filevault, "locked", "isLocked")),
            }
        else:
            volume["filevault"] = {
                "enabled": _bool(filevault),
                "locked": _bool(_first(record, "locked", "isLocked")),
            }
        container["volumes"].append(volume)
    if current is not None:
        container["volumes"].append(current)
    result["containers"] = [container]
    result["volume_count"] = len(container["volumes"])
    return result


def parse_apfs_snapshots(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """List local APFS snapshots and state read barriers from exported fields.

    ``readable`` is ``True`` only when the export records a non-locked,
    unencrypted snapshot; it is ``False`` for an explicitly locked one and
    ``None`` when the encryption state is absent. No volume is mounted.
    """
    result = _base("apfs-snapshots")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    volume: str | None = None
    snapshots: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            volume_match = re.match(r"^(?i:Snapshots for|Volume)\s+(?P<name>\S+)", line)
            if volume_match and _UUID_RE.search(line) is None:
                volume = volume_match.group("name").rstrip(":")
                continue
            uuid_match = _UUID_RE.search(line)
            if uuid_match:
                if current is not None:
                    snapshots.append(current)
                current = {
                    "uuid": uuid_match.group(0).casefold(),
                    "name": None, "timestamp": None, "xid": None,
                    "encrypted": None, "locked": None,
                }
                continue
            if current is not None:
                for key, pattern in (
                    ("name", r"^\s*Name:\s*(.+?)\s*$"),
                    ("xid", r"^\s*XID:\s*(\d+)\s*$"),
                    ("timestamp", r"^\s*(?:Timestamp|Creation Date):\s*(.+?)\s*$"),
                ):
                    match = re.match(pattern, line, re.IGNORECASE)
                    if match:
                        current[key] = match.group(1)
                        break
                encrypted = _ENCRYPTED_RE.match(line)
                if encrypted:
                    current["encrypted"] = encrypted.group("value").casefold() == "yes"
                locked = re.match(r"^\s*Locked:\s*(Yes|No)\s*$", line, re.IGNORECASE)
                if locked:
                    current["locked"] = locked.group(1).casefold() == "yes"
            continue
        candidate = {
            "uuid": _text(_first(record, "uuid", "id")) or "",
            "name": _text(_first(record, "name")),
            "timestamp": _text(_first(record, "timestamp", "date", "creationDate")),
            "xid": _text(_first(record, "xid")),
            "encrypted": _bool(_first(record, "encrypted", "isEncrypted")),
            "locked": _bool(_first(record, "locked", "isLocked")),
        }
        if not candidate["uuid"]:
            _warn(result, "snapshot without UUID")
            continue
        snapshots.append(candidate)
    if current is not None:
        snapshots.append(current)
    for snapshot in snapshots:
        if snapshot["locked"] is True:
            snapshot["readable"] = False
            snapshot["read_limitation"] = "snapshot explicitly recorded as locked"
        elif snapshot["encrypted"] is False and snapshot["locked"] is False:
            snapshot["readable"] = True
            snapshot["read_limitation"] = None
        else:
            snapshot["readable"] = None
            snapshot["read_limitation"] = "encryption/lock state not fully recorded in export"
    result["volume"] = volume
    result["snapshots"] = snapshots
    result["snapshot_count"] = len(snapshots)
    result["note"] = "no snapshot was mounted or decrypted; readability uses exported flags only"
    return result


# ---------------------------------------------------------------------------
# G-0243: external boot indicators in preserved logs


_BOOT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bbooting?\s+from\s+(?P<value>[^\n,;]+)"), "boot_from"),
    (re.compile(r"(?i)\bexternal\s+(?:boot|device|disk)\b"), "external_device"),
    (re.compile(r"(?i)\broot\s+device\s*[:=]\s*(?P<value>\S+)"), "root_device"),
    (re.compile(r"(?i)\bboot-args\s*[:=]?\s*(?P<value>[^\n]+)"), "boot_args"),
    (re.compile(r"(?i)\b(?:USB|Thunderbolt|FireWire)\s+(?:boot|device)\b"), "external_bus"),
    (re.compile(r"(?i)\bboot\s+device\s*[:=]\s*(?P<value>[^\n]+)"), "boot_device"),
)


def analyze_boot_indicators(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Report boot indicators present in a preserved log export.

    Indicators are labelled evidence lines, not conclusions. Absence of an
    indicator is reported as such and is never turned into a positive claim.
    """
    result = _base("boot-indicators")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    indicators: list[dict[str, Any]] = []
    limit = max(0, int(max_items))
    for number, record in enumerate(records, 1):
        text = str(record.get("line", ""))
        if not text:
            text = " ".join(f"{key}={value}" for key, value in record.items() if _text(value))
        for pattern, label in _BOOT_RULES:
            if len(indicators) >= limit:
                result["truncated"] = True
                break
            match = pattern.search(text)
            if match:
                excerpt = safe_path(match.group(0))
                indicators.append(
                    {
                        "label": label,
                        "line": number,
                        "excerpt": (excerpt or "")[:120],
                    }
                )
    result["indicators"] = indicators
    result["by_label"] = {
        label: sum(1 for item in indicators if item["label"] == label)
        for label in sorted({item["label"] for item in indicators})
    }
    result["conclusion"] = None
    result["note"] = "indicators only; no conclusion is drawn from absence of log lines"
    return result


# ---------------------------------------------------------------------------
# G-0244: MDM inventory reports


_USER_KEY_RE = re.compile(
    r"(?i)(username|user_name|useremail|user_email|email|e_mail|displayname|display_name"
    r"|fullname|full_name|firstname|lastname|givenname|familyname|principalname"
    r"|userprincipalname|owner|manager|userid|user_id)"
)
_DEVICE_KEY_RE = re.compile(
    r"(?i)(deviceid|device_id|udid|serialnumber|serial_number|\bserial\b|\bid\b)"
)


def _clean_mdm_fields(value: Any, removed: set[str]) -> Any:
    """Deep-copy MDM fields, dropping identity data at any nesting depth.

    User, secret and device-identifier keys are never emitted verbatim: the
    first two are discarded (and recorded in *removed*), the last are masked
    so correlation by suffix remains possible without exposing a full id.
    """
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _USER_KEY_RE.search(name) or _is_secret_key(key):
                removed.add(name)
                continue
            if _DEVICE_KEY_RE.search(name):
                cleaned[name] = _mask_serial(_text(item))
                continue
            cleaned[name] = _clean_mdm_fields(item, removed)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_clean_mdm_fields(item, removed) for item in value]
    return value


def parse_mdm_inventory(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Import an MDM inventory supplied by an authorized administrator.

    User-related fields are dropped and replaced by a fixed list of redacted
    key names. Device identifiers are masked, leaving only a short suffix for
    correlation; nothing is resolved to a person.
    """
    result = _base("mdm-inventory")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    devices: list[dict[str, Any]] = []
    redacted_fields: set[str] = set()
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            if "=" in line or ":" in line:
                match = re.match(r"^\s*([^=:]+?)\s*[:=]\s*(.*?)\s*$", line)
                if match is None:
                    _warn(result, "unrecognized MDM line")
                    continue
                record = {match.group(1): match.group(2)}
            else:
                _warn(result, "unrecognized MDM line")
                continue
        device_id = _text(_first(record, "deviceId", "device_id", "udid", "id"))
        serial = _text(_first(record, "serialNumber", "serial_number", "serial"))
        fields = _clean_mdm_fields(record, redacted_fields)
        devices.append(
            {
                "device_id": _mask_serial(device_id),
                "serial": _mask_serial(serial),
                "model": _text(_first(fields, "model", "modelName", "hardwareModel")),
                "os_version": _text(_first(fields, "osVersion", "os_version", "softwareVersion")),
                "enrolled": _bool(_first(fields, "enrolled", "isEnrolled", "supervised")),
                "fields": fields,
            }
        )
    result["devices"] = devices
    result["redacted_fields"] = sorted(redacted_fields, key=str.casefold)
    return result


# ---------------------------------------------------------------------------
# G-0245: File Sharing settings comparison


def _sharing_state(source: Any) -> tuple[dict[str, Any], list[str], bool]:
    records, _, truncated, warnings = _records(source)
    services: dict[str, bool | None] = {"afp": None, "smb": None, "guest": None}
    folders: dict[str, str | None] = {}
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            match = re.match(r"^\s*([^:=]+?)\s*[:=]\s*(.*?)\s*$", line)
            if match is None:
                continue
            pairs = [(match.group(1).strip().casefold(), match.group(2).strip())]
        else:
            pairs = [(str(key).casefold(), value) for key, value in record.items()]
        for key, value in pairs:
            if "afp" in key:
                services["afp"] = _bool(value)
            elif "smb" in key or "windows file" in key:
                services["smb"] = _bool(value)
            elif "guest" in key:
                services["guest"] = _bool(value)
            elif "sharedfolder" in key and isinstance(value, Mapping):
                for path, access in value.items():
                    folders[safe_path(path) or str(path)] = _text(access)
            elif "share" in key or "folder" in key or "path" in key:
                for part in re.split(r"[,;]+", _text(value) or ""):
                    path = safe_path(part.strip())
                    if path:
                        folders[path] = _text(value) if "access" in key else "reported"
    return {"services": services, "shared_folders": folders}, warnings, truncated


def compare_file_sharing(before: Any, after: Any) -> dict[str, Any]:
    """Compare exported File Sharing settings between two states."""
    result = _base("file-sharing-comparison")
    left, left_warnings, left_trunc = _sharing_state(before)
    right, right_warnings, right_trunc = _sharing_state(after)
    result["truncated"] = left_trunc or right_trunc
    for note in left_warnings + right_warnings:
        _warn(result, note)
    changes: list[dict[str, Any]] = []
    for key in ("afp", "smb", "guest"):
        if left["services"][key] != right["services"][key]:
            changes.append(
                {"setting": key, "before": left["services"][key], "after": right["services"][key]}
            )
    for path in sorted(set(left["shared_folders"]) | set(right["shared_folders"]), key=str.casefold):
        old, new = left["shared_folders"].get(path), right["shared_folders"].get(path)
        if old != new:
            changes.append({"setting": f"folder:{path}", "before": old, "after": new})
    result.update({"before": left, "after": right, "changes": changes, "summary": {"changed": len(changes)}})
    return result


# ---------------------------------------------------------------------------
# G-0246: CUPS print records


_CUPS_LINE_RE = re.compile(
    r"^\s*(?P<printer>\S+)\s+(?P<user>\S+)\s+(?P<job>\d+)\s+"
    r"(?P<timestamp>\[[^\]]+\]|\S+)\s+(?P<pages>\d+)\s*$"
)


def parse_cups_records(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Normalize preserved CUPS page/access log entries.

    The user column is replaced by ``[REDACTED]``; no document content or
    person is inferred from a print job.
    """
    result = _base("cups")
    records, fmt, truncated, warnings = _records(source, max_items=max_items)
    result["format"] = fmt
    result["truncated"] = truncated
    for note in warnings:
        _warn(result, note)
    jobs: list[dict[str, Any]] = []
    for record in records:
        line = str(record.get("line", "")).strip()
        if line:
            match = _CUPS_LINE_RE.match(line)
            if match is None:
                _warn(result, "unrecognized CUPS line")
                continue
            printer = match.group("printer")
            job = match.group("job")
            timestamp = match.group("timestamp")
            pages = int(match.group("pages"))
            status = None
        else:
            printer = _text(_first(record, "printer", "printerName", "device"))
            job = _text(_first(record, "job", "jobId", "id"))
            timestamp = _text(_first(record, "timestamp", "time", "date"))
            pages = _int(_first(record, "pages", "pageCount", "copies"))
            status = _text(_first(record, "status", "result"))
        if not printer:
            _warn(result, "CUPS record without printer")
            continue
        jobs.append(
            {
                "printer": _mask_identity(printer),
                "user": REDACTED,
                "job_id": job,
                "timestamp": timestamp,
                "pages": pages,
                "status": status,
            }
        )
    by_printer: dict[str, int] = {}
    for job in jobs:
        by_printer[job["printer"]] = by_printer.get(job["printer"], 0) + 1
    result.update(
        {
            "jobs": jobs,
            "totals": {"jobs": len(jobs), "pages": sum(job["pages"] or 0 for job in jobs)},
            "by_printer": dict(sorted(by_printer.items(), key=lambda pair: pair[0].casefold())),
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0247: artifact completeness per macOS major version


MACOS_ARTIFACT_MATRIX: dict[str, tuple[str, ...]] = {
    "10.15": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots"),
    "11": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots", "rosetta"),
    "12": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots", "rosetta"),
    "13": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots", "rosetta"),
    "14": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots", "rosetta"),
    "15": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots", "rosetta"),
    "26": ("unified_log", "fsevents", "quarantine", "tcc", "codesign", "apfs_snapshots", "rosetta"),
}
KNOWN_MACOS_VERSIONS: tuple[str, ...] = tuple(MACOS_ARTIFACT_MATRIX)


def artifact_completeness_profile(
    observed: Any, *, version: str | None = None, max_items: int = MAX_ITEMS
) -> dict[str, Any]:
    """Profile which declared artifact types were supplied for a version.

    ``not_observed`` means no artifact was provided for classification, not that
    the artifact is absent from the system under examination (G-0248).
    """
    result = _base("completeness-profile")
    if version is None:
        version = "15"
    version = str(version)
    if version not in MACOS_ARTIFACT_MATRIX:
        _warn(result, f"unknown macOS version {version!r}; using declared table anyway")
    expected = MACOS_ARTIFACT_MATRIX.get(version, ())
    counts: dict[str, int] = {}
    if isinstance(observed, Mapping):
        source = observed.items()
    elif isinstance(observed, str):
        source = [(part.strip(), 1) for part in re.split(r"[,;\s]+", observed) if part.strip()]
    else:
        source = [(item, 1) for item in observed or ()]
    for key, value in source:
        name = _text(key)
        if not name:
            continue
        count = _int(value) if isinstance(value, int) or (isinstance(value, str) and value.strip().isdigit()) else 1
        count = count if count is not None else 1
        name = str(name).casefold().replace("-", "_").replace(" ", "_")
        if len(counts) < max_items:
            counts[name] = counts.get(name, 0) + max(0, count)
        else:
            result["truncated"] = True
    by_artifact = [
        {
            "artifact": artifact,
            "status": "observed" if counts.get(artifact) else "not_observed",
            "count": counts.get(artifact, 0),
        }
        for artifact in expected
    ]
    result.update(
        {
            "version": version,
            "expected": list(expected),
            "observed": sorted(name for name in counts if counts[name] > 0),
            "missing": [item["artifact"] for item in by_artifact if item["status"] == "not_observed"],
            "extra": sorted(name for name in counts if name not in expected),
            "by_artifact": by_artifact,
            "coverage": (
                round(sum(1 for item in by_artifact if item["status"] == "observed") / len(by_artifact), 3)
                if by_artifact
                else 0.0
            ),
            "note": "status reflects supplied artifacts only; not_observed is not an absence conclusion",
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0248: conclusions versus absence-based hypotheses


def classify_findings(findings: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Split evidence-backed conclusions from hypotheses based on absent logs."""
    result = _base("finding-classification")
    conclusions: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    if isinstance(findings, (str, Mapping)):
        items: list[Any] = [findings]
    else:
        items = list(findings or ())
    for item in items[: max(0, int(max_items))]:
        if len(items) > max_items:
            result["truncated"] = True
        if isinstance(item, str):
            hypotheses.append(
                {
                    "statement": item,
                    "reason": "no evidence supplied with the finding",
                    "evidence": [],
                }
            )
            continue
        if not isinstance(item, Mapping):
            _warn(result, "finding is neither text nor a mapping")
            continue
        statement = _text(_first(item, "statement", "finding", "claim", "description")) or ""
        kind = str(_first(item, "kind", "basis", "type") or "").casefold()
        evidence = _first(item, "evidence", "log", "records")
        if isinstance(evidence, str):
            evidence_list = [evidence] if evidence.strip() else []
        elif isinstance(evidence, (list, tuple)):
            evidence_list = [str(value) for value in evidence if _text(value)]
        else:
            evidence_list = []
        absence = kind in {"absence", "missing", "no_log", "no-log", "not_recorded"}
        if absence or not evidence_list:
            reason = _text(_first(item, "reason", "note"))
            if not reason:
                reason = "no log record for this statement" if absence else "no evidence supplied with the finding"
            hypotheses.append({"statement": statement, "reason": reason, "evidence": []})
        else:
            conclusions.append({"statement": statement, "evidence": evidence_list})
    result.update(
        {
            "conclusions": conclusions,
            "hypotheses": hypotheses,
            "counts": {"conclusions": len(conclusions), "hypotheses": len(hypotheses)},
            "note": "absence of a log never produces a conclusion",
        }
    )
    return result


# ---------------------------------------------------------------------------
# G-0249: public synthetic fixtures (generated in memory)


_PLIST_FIXTURE = plistlib.dumps(
    {
        "StartDate": datetime(2025, 2, 3, 10, 11, 12),
        "EndDate": datetime(2025, 2, 3, 10, 12, 12),
        "Subsystem": "com.example.demo",
        "Version": "1.0",
    },
    fmt=plistlib.FMT_XML,
    sort_keys=True,
)
_FSEVENTS_FIXTURE = (
    "1001 | 2025-02-03 10:11:12Z | ItemCreated|ItemIsDir | /Volumes/Data/Observed\n"
    "1002 | 2025-02-03 10:11:13Z | ItemRemoved|ItemIsFile | /Volumes/Data/Observed/sample.txt\n"
).encode("utf-8")
_UNIFIED_LOG_FIXTURE = "\n".join(
    [
        json.dumps(
            {
                "timestamp": "2025-02-03 10:11:12.123456+0000",
                "message": "synthetic startup event",
                "subsystem": "com.example.demo",
                "category": "lifecycle",
                "process": "demo",
                "pid": 42,
            }
        ),
        json.dumps({"timestamp": "2025-02-03 10:11:13Z", "message": "synthetic shutdown event"}),
    ]
).encode("utf-8")

SYNTHETIC_FIXTURES: dict[str, tuple[str, bytes, str]] = {
    "plist": (
        "xml plist with UTC dates",
        _PLIST_FIXTURE,
        "dates and values are invented; no device or person is represented",
    ),
    "fsevents": (
        "documented FSEvents text dump",
        _FSEVENTS_FIXTURE,
        "paths and event ids are invented; no image is sampled",
    ),
    "unified_log": (
        "Unified Logging JSON-lines export",
        _UNIFIED_LOG_FIXTURE,
        "messages and process names are invented; no host log is sampled",
    ),
}


def synthetic_fixture(name: str) -> bytes:
    """Return a fixed in-memory synthetic fixture (never reads from disk)."""
    key = str(name).casefold()
    if key not in SYNTHETIC_FIXTURES:
        raise KeyError(f"unknown synthetic fixture: {name}")
    return bytes(SYNTHETIC_FIXTURES[key][1])


def fixture_manifest() -> dict[str, Any]:
    """Describe the synthetic fixtures with format, size and SHA-256 hash."""
    return {
        name: {
            "format": description,
            "synthetic": True,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "note": note,
        }
        for name, (description, data, note) in sorted(SYNTHETIC_FIXTURES.items())
    }


def validate_synthetic_fixtures() -> dict[str, Any]:
    """Check that every synthetic fixture still parses with stdlib only."""
    checks: dict[str, str] = {}
    try:
        loaded = plistlib.loads(synthetic_fixture("plist"))
        checks["plist"] = "ok" if isinstance(loaded, Mapping) and "StartDate" in loaded else "invalid"
    except Exception as exc:  # pragma: no cover - only on corrupted constants
        checks["plist"] = f"invalid: {exc}"
    lines = [line for line in synthetic_fixture("fsevents").decode("utf-8").splitlines() if line.strip()]
    checks["fsevents"] = "ok" if len(lines) == 2 and all("|" in line for line in lines) else "invalid"
    try:
        events = [json.loads(line) for line in synthetic_fixture("unified_log").decode("utf-8").splitlines() if line.strip()]
        checks["unified_log"] = "ok" if len(events) == 2 else "invalid"
    except ValueError as exc:  # pragma: no cover - only on corrupted constants
        checks["unified_log"] = f"invalid: {exc}"
    return {"checks": checks, "all_ok": all(value == "ok" for value in checks.values())}


# ---------------------------------------------------------------------------
# G-0250: static parser compatibility report


PARSER_SUPPORT: dict[str, dict[str, str]] = {
    "unified_log": {version: "supported" for version in KNOWN_MACOS_VERSIONS},
    "fsevents": {version: "supported" for version in KNOWN_MACOS_VERSIONS},
    "plist": {version: "supported" for version in KNOWN_MACOS_VERSIONS},
    "quarantine": {version: "supported" for version in KNOWN_MACOS_VERSIONS},
    "tcc": {version: "supported" for version in KNOWN_MACOS_VERSIONS},
    "codesign": {version: "supported" for version in KNOWN_MACOS_VERSIONS},
    "apfs_snapshots": {
        "10.15": "supported", "11": "supported", "12": "supported", "13": "supported",
        "14": "supported", "15": "supported", "26": "supported",
    },
    "rosetta": {
        "10.15": "not_applicable", "11": "supported", "12": "supported", "13": "supported",
        "14": "supported", "15": "supported", "26": "supported",
    },
}


def parser_compatibility_report(
    versions: Iterable[str] | None = None, *, parsers: Iterable[str] | None = None
) -> dict[str, Any]:
    """Return a compatibility matrix from the declared, static support table.

    This is documentation generated from :data:`PARSER_SUPPORT`, not a runtime
    probe: no operating system is detected and no parser is executed.
    """
    result = _base("compatibility-report")
    selected_versions = [str(item) for item in versions] if versions is not None else list(KNOWN_MACOS_VERSIONS)
    selected_parsers = [str(item) for item in parsers] if parsers is not None else sorted(PARSER_SUPPORT)
    for version in selected_versions:
        if version not in KNOWN_MACOS_VERSIONS:
            _warn(result, f"undeclared macOS version {version!r}")
    # Undeclared versions are reported as warnings but never enter the matrix.
    declared_versions = [version for version in selected_versions if version in KNOWN_MACOS_VERSIONS]
    matrix: list[dict[str, Any]] = []
    for parser in selected_parsers:
        if parser not in PARSER_SUPPORT:
            _warn(result, f"undeclared parser {parser!r}")
            continue
        cells: dict[str, dict[str, str]] = {}
        for version in declared_versions:
            status = PARSER_SUPPORT[parser].get(version, "unknown")
            cells[version] = {
                "status": status,
                "note": {
                    "supported": "export format declared for this version",
                    "limited": "partial coverage declared for this version",
                    "not_applicable": "artifact not declared for this version",
                    "unknown": "no declaration in the support table",
                }.get(status, "no declaration in the support table"),
            }
        matrix.append({"parser": parser, "versions": cells})
    summary: dict[str, int] = {}
    for row in matrix:
        for cell in row["versions"].values():
            summary[cell["status"]] = summary.get(cell["status"], 0) + 1
    result.update(
        {
            "versions": declared_versions,
            "parsers": [row["parser"] for row in matrix],
            "matrix": matrix,
            "summary": dict(sorted(summary.items())),
            "note": "static declarations only; no OS detection or parser execution",
        }
    )
    return result
