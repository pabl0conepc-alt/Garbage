"""Offline analysis of authorized mobile backups (area 07, G-0326..G-0350).

This module is a sibling of :mod:`garbage_intel.mobile_artifacts`; it does not
change any existing API.  Every helper is deterministic, uses only the Python
standard library, performs no network I/O and never writes to disk or to a
device.  Inputs are exports the operator already holds: backup directories,
manifest plists, MDM logs, network/SIM reports and mobileconfig profiles.

Non-goals (deliberately not implemented):

* locating, identifying or profiling an individual, including GPS tracking;
* reading personal content (messages, contacts, photos, browsing history);
* applying configuration profiles, restoring a backup or writing to a device;
* executing SQL, macros, scripts or any code contained in an artifact;
* OCR of physical SIM images and extraction of private key material.

Coordinates, subscriber identifiers and keys are either ignored or replaced by
a bounded mask.  Functions return plain JSON-ready dictionaries so callers can
serialize them directly.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import plistlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .errors import ValidationError

REDACTED = "[redacted]"
SCHEMA_VERSION = "w3-07b/1"

MAX_TEXT_CHARS = 2_000_000
MAX_LINES = 20_000
MAX_ITEMS = 2_000
MAX_VALUE_LENGTH = 300
MAX_PATH_LENGTH = 4096
MAX_FILES = 10_000
MAX_HASH_BYTES = 8 * 1024 * 1024
MAX_CERTIFICATE_BYTES = 64 * 1024
MAX_TIMESTAMPS = 2_000
MASK_LENGTH = 8

_PLIST_HEADER = re.compile(r"^\s*(<\?xml|bplist00|<plist\b)", re.IGNORECASE)
_PACKAGE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_BCP47 = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$")
_KV_TOKEN = re.compile(
    r"(?P<key>[A-Za-z][A-Za-z0-9_.-]{0,59})\s*[:=]\s*"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;]+)"
)
_NUMERIC_OFFSET = re.compile(r"^(?P<sign>[+-])(?P<hours>\d{1,2})(?::?(?P<minutes>\d{2}))?$")
_PEM_BLOCK = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 ]+)-----(?P<body>.*?)-----END (?P=label)-----", re.DOTALL
)

# G-0326/G-0346/G-0347: values that may single out a person or a physical
# device.  Only field *names* are reported for these; their values are masked
# or discarded.
_IDENTIFIER_WORDS = frozenset(
    {
        "imei", "meid", "udid", "uuid", "serial", "serialnumber", "iccid", "imsi",
        "subscriberid", "subscriber", "deviceid", "identifierforvendor", "idfa",
        "macaddress", "phonenumber", "phone", "msisdn", "email", "address",
        "latitude", "longitude", "location", "contact", "owner", "username",
        "password", "passwd", "token", "secret", "credential", "apikey", "pin",
    }
)
_DEVICE_FIELDS = {
    "model": ("model", "devicemodel", "producttype", "hardwaremodel", "machine"),
    "firmware": ("firmware", "firmwareversion", "baseband", "bootloader"),
    "os_version": ("osversion", "iosversion", "androidversion", "systemversion", "productversion"),
    "build": ("build", "buildid", "productbuildversion", "buildnumber"),
    "board": ("board", "hardware", "platform"),
}
# G-0344: documented capabilities and limitations, never auto-detected guesses.
FORMAT_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "ios-backup-directory",
        "family": "iOS",
        "recognized_inputs": ("Manifest.plist", "Info.plist", "Status.plist", "Manifest.db"),
        "operations": ("parse_backup_info", "inspect_sqlite_bundle", "classify_access"),
        "limitations": (
            "encrypted backups expose only metadata until an authorized export is supplied",
            "keychain records are never decrypted",
            "file contents are hashed but never interpreted as personal data",
        ),
    },
    {
        "id": "ios-mobileconfig",
        "family": "iOS",
        "recognized_inputs": ("*.mobileconfig", "plist payloads"),
        "operations": ("validate_mobileconfig", "inventory_system_extensions", "inventory_vpn_profiles"),
        "limitations": (
            "profiles are validated, never installed or applied",
            "server hostnames and credentials are not reported",
            "signature verification requires external trust material and is out of scope",
        ),
    },
    {
        "id": "android-adb-backup",
        "family": "Android",
        "recognized_inputs": ("backup tar index", "apps", "shared pref files"),
        "operations": ("parse_backup_info", "parse_installation_records", "parse_network_config"),
        "limitations": (
            "password-protected archives are reported as unavailable, not cracked",
            "no adb connection is opened and nothing is restored to the device",
        ),
    },
    {
        "id": "android-bugreport",
        "family": "Android",
        "recognized_inputs": ("bugreport ZIP index", "dumpsys text", "pm list packages"),
        "operations": ("parse_connectivity_report", "parse_app_inventory", "parse_sim_report"),
        "limitations": (
            "members are indexed, never extracted by this module",
            "SIM data comes only from a supplied report, never from OCR or a device query",
        ),
    },
)


# ---------------------------------------------------------------------------
# Shared, bounded helpers
# ---------------------------------------------------------------------------

def _text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if len(value) > MAX_TEXT_CHARS:
        raise ValidationError(f"{field} is too large")
    return value


def _bounded(value: object, limit: int = MAX_VALUE_LENGTH) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text if len(text) <= limit else text[:limit] + " [truncated]"


def _key(value: object) -> str:
    text = re.sub(r"[^A-Za-z0-9]+", "_", str(value)).strip("_").lower()
    return text or "field"


def _plain(value: Any, depth: int = 0) -> Any:
    """Convert plist values (bytes, datetime) to JSON-ready primitives."""
    if depth > 12:
        return "[truncated]"
    if isinstance(value, dict):
        return {_key(k): _plain(v, depth + 1) for k, v in sorted(value.items(), key=lambda i: str(i[0]))}
    if isinstance(value, (list, tuple)):
        return [_plain(item, depth + 1) for item in value[:MAX_ITEMS]]
    if isinstance(value, bytes):
        return _bounded("bytes:" + binascii.hexlify(value[:8]).decode("ascii"))
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return _bounded(value)


def _flatten(data: Mapping[str, Any], prefix: str = "", depth: int = 0) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if depth > 10:
        return result
    for raw_key, value in sorted(data.items(), key=lambda item: str(item[0])):
        key = _key(raw_key)
        path = f"{prefix}/{key}" if prefix else key
        if isinstance(value, Mapping):
            result.update(_flatten(value, path, depth + 1))
        elif not isinstance(value, (list, tuple)):
            result[path] = value
        elif len(value) <= 8 and all(not isinstance(v, (list, tuple, Mapping)) for v in value):
            result[path] = value
    return result


def _sensitive(key: str) -> bool:
    lowered = key.lower()
    words = set(re.split(r"[^a-z0-9]+", lowered))
    if words & _IDENTIFIER_WORDS:
        return True
    # Compound names (e.g. emailAddress, userId, deviceSerialNumber) are
    # common in MDM exports, so also look for embedded fragments.
    fragments = (
        "email", "address", "phone", "subscriber", "serial", "iccid", "imsi",
        "token", "secret", "password", "credential", "latitude", "longitude",
        "location", "contact", "owner", "username", "user", "fullname",
    )
    return any(fragment in lowered for fragment in fragments)


def _safe_pair(key: str, value: Any) -> Any:
    if _sensitive(_key(key)):
        return REDACTED
    return _bounded(value)


def _parse_kv_text(text: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for line in text.splitlines()[:MAX_LINES]:
        for match in _KV_TOKEN.finditer(line):
            key = _key(match.group("key"))
            value = match.group("value").strip("'\"")
            data[key] = value
    return data


def _as_data(data: Any, field: str = "data") -> dict[str, Any]:
    """Normalize a mapping, a plist (bytes/str) or key=value text to a dict."""
    if isinstance(data, Mapping):
        return _plain(data)
    if isinstance(data, bytes):
        if len(data) > MAX_TEXT_CHARS:
            raise ValidationError(f"{field} is too large")
        try:
            loaded = plistlib.loads(data)
        except Exception:
            raise ValidationError("invalid property list") from None
        if not isinstance(loaded, dict):
            raise ValidationError("property list root must be a dictionary")
        return _plain(loaded)
    text = _text(data, field)
    if _PLIST_HEADER.match(text):
        try:
            loaded = plistlib.loads(text.encode("utf-8"))
        except Exception:
            raise ValidationError("invalid property list") from None
        if not isinstance(loaded, dict):
            raise ValidationError("property list root must be a dictionary")
        return _plain(loaded)
    return _parse_kv_text(text)


def _index_files(index: Any) -> dict[str, dict[str, Any]]:
    """Accept either an index result or a plain path -> record mapping."""
    if isinstance(index, Mapping) and "files" in index and isinstance(index["files"], Mapping):
        files = index["files"]
    elif isinstance(index, Mapping):
        files = index
    else:
        raise ValidationError("index must be a backup index or a file mapping")
    result: dict[str, dict[str, Any]] = {}
    for raw_path, record in files.items():
        path = str(raw_path)
        if not path or len(path) > MAX_PATH_LENGTH:
            continue
        result[path] = record if isinstance(record, Mapping) else {"size": record}
    return result


# ---------------------------------------------------------------------------
# G-0326 / G-0343: version metadata, masked identifiers and parser checkpoint
# ---------------------------------------------------------------------------

def mask_identifier(value: object) -> str:
    """Return a bounded, non-reversible mask of an identifier.

    Only two leading and two trailing characters survive; the middle is
    replaced by a fixed number of asterisks.  Short values are fully masked.
    """
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise ValidationError("identifier must be a string")
    compact = re.sub(r"\s+", "", str(value))[:MAX_VALUE_LENGTH]
    if len(compact) <= 4:
        return "*" * MASK_LENGTH
    return compact[:2] + "*" * MASK_LENGTH + compact[-2:]


def parse_backup_info(data: Any) -> dict[str, Any]:
    """Interpret backup version metadata without copying device identifiers.

    ``data`` may be a plist (XML/binary), key=value text or a mapping.  The
    result records the backup format, OS version/build, model/firmware,
    encryption flag, timezone/locale and *masked* identifier values.  No
    parser is executed here: call :func:`prepare_parser_context` afterwards.
    """
    source = _as_data(data, "backup_info")
    flat = _flatten(source)

    format_name = "unknown"
    joined = " ".join(_key(k) for k in flat) + " " + " ".join(
        str(v) for v in flat.values() if isinstance(v, str)
    )[:2000]
    lowered = joined.lower()
    if "android" in lowered:
        format_name = "android"
    elif any(word in lowered for word in ("ios", "iphone", "ipad", "ipod")):
        format_name = "ios"

    def first(names: Sequence[str]) -> str | None:
        for name in names:
            for key, value in flat.items():
                if key.split("/")[-1] == name or key == name:
                    if value is not None and str(value).strip():
                        return _bounded(value)
        return None

    def first_bool(names: Sequence[str]) -> bool | None:
        raw = first(names)
        if raw is None:
            return None
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    masked: dict[str, str] = {}
    ignored: list[str] = []
    for key, value in flat.items():
        leaf = key.split("/")[-1]
        if _sensitive(leaf):
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                masked[leaf] = mask_identifier(value)
            ignored.append(leaf)

    os_version = first(_DEVICE_FIELDS["os_version"])
    build = first(_DEVICE_FIELDS["build"])
    return {
        "format": format_name,
        "format_version": first(("version", "backupversion", "formatversion", "archiveversion")),
        "os_version": os_version,
        "build": build,
        "device_model": first(_DEVICE_FIELDS["model"]),
        "firmware": first(_DEVICE_FIELDS["firmware"]),
        "backup_kind": first(("kind", "backupkind", "incremental", "backuptype")),
        "encrypted": first_bool(("encrypted", "isencrypted", "encryptedbackup")),
        "timezone": first(("timezone", "timezoneid", "tz")),
        "locale": first(("locale", "language", "localeidentifier")),
        "masked_identifiers": masked,
        "identifier_fields_ignored": sorted(set(ignored)),
        "source_fields": sorted(flat)[:MAX_ITEMS],
        "read_only": True,
    }


def prepare_parser_context(
    context: Mapping[str, Any], parsers: Sequence[str] | None = None
) -> dict[str, Any]:
    """G-0343: snapshot format/OS before parsers run and order those parsers."""
    if not isinstance(context, Mapping):
        raise ValidationError("context must be a mapping")
    format_name = _key(context.get("format", "unknown"))
    if format_name not in ("ios", "android", "unknown"):
        format_name = "unknown"
    available = {
        "ios": (
            "backup_info", "sqlite_bundle", "mobileconfig", "certificates",
            "installation_records", "notification_metadata", "app_inventory",
        ),
        "android": (
            "backup_info", "sqlite_bundle", "connectivity", "network_config",
            "installation_records", "app_inventory", "sim_report",
        ),
        "unknown": ("backup_info", "sqlite_bundle"),
    }[format_name]
    requested = list(parsers) if parsers is not None else list(available)
    if any(not isinstance(item, str) for item in requested):
        raise ValidationError("parser names must be strings")
    ordered = [name for name in available if name in requested]
    unsupported = sorted(set(requested) - set(available))
    return {
        "format": format_name,
        "format_version": _bounded(context.get("format_version"))
        if context.get("format_version") is not None
        else None,
        "os_version": _bounded(context.get("os_version"))
        if context.get("os_version") is not None
        else None,
        "build": _bounded(context.get("build")) if context.get("build") is not None else None,
        "encrypted": context.get("encrypted"),
        "parser_order": ordered,
        "unsupported_parsers": unsupported,
        "read_only": True,
        "device_writes": 0,
    }


# ---------------------------------------------------------------------------
# G-0327 / G-0342: read-only indexing and backup comparison
# ---------------------------------------------------------------------------

def index_backup_files(root: str | Path) -> dict[str, Any]:
    """Index an authorized backup directory without modifying anything.

    Only regular files are considered; symlinks are skipped so a path cannot
    escape the backup root.  Content is hashed in bounded chunks and the first
    16 bytes are kept as a magic signature (used by the SQLite parser).
    """
    if not isinstance(root, (str, Path)):
        raise ValidationError("root must be a path")
    directory = Path(root)
    if directory.is_symlink() or not directory.is_dir():
        raise ValidationError("backup root must be a directory")
    files: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    truncated_files = 0
    try:
        candidates = sorted(directory.rglob("*"), key=lambda item: str(item))
        for entry in candidates:
            if entry.is_symlink() or not entry.is_file() or len(files) >= MAX_FILES:
                if entry.is_file() and not entry.is_symlink() and len(files) >= MAX_FILES:
                    truncated_files += 1
                continue
            relative = entry.relative_to(directory).as_posix()
            if not relative or len(relative) > MAX_PATH_LENGTH or ".." in relative.split("/"):
                continue
            digest = hashlib.sha256()
            with entry.open("rb") as handle:
                magic = handle.read(16)
                digest.update(magic)
                remaining = MAX_HASH_BYTES - len(magic)
                while remaining > 0:
                    chunk = handle.read(min(65536, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    remaining -= len(chunk)
                hash_truncated = entry.stat().st_size > MAX_HASH_BYTES
            size = entry.stat().st_size
            total_bytes += size
            files[relative] = {
                "size": size,
                "sha256": digest.hexdigest(),
                "magic": binascii.hexlify(magic).decode("ascii"),
                "hash_truncated": hash_truncated,
            }
    except (OSError, ValueError):
        raise ValidationError("cannot read backup directory") from None
    return {
        "source": directory.name,
        "file_count": len(files),
        "total_bytes": total_bytes,
        "truncated_files": truncated_files,
        "files": files,
        "read_only": True,
    }


def import_backup_readonly(root: str | Path) -> dict[str, Any]:
    """G-0342: import mode that never writes back to the device or backup.

    This function only reads the supplied directory.  It exposes a stable
    counter so callers can assert that no write operation was requested.
    """
    index = index_backup_files(root)
    return {
        "source": index["source"],
        "index": index,
        "file_count": index["file_count"],
        "total_bytes": index["total_bytes"],
        "read_only": True,
        "device_write_operations": 0,
        "network_operations": 0,
    }


def compare_backups(left: Any, right: Any) -> dict[str, Any]:
    """G-0327: diff two authorized backup indexes by path, size and hash.

    Only indexed metadata is compared: no file content is read and no device or
    network endpoint is contacted.
    """
    old, new = _index_files(left), _index_files(right)
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed: list[dict[str, Any]] = []
    unchanged = 0
    for path in sorted(set(old) & set(new)):
        before, after = old[path], new[path]
        if (before.get("size"), before.get("sha256")) != (after.get("size"), after.get("sha256")):
            changed.append(
                {
                    "path": path,
                    "before": {"size": before.get("size"), "sha256": before.get("sha256")},
                    "after": {"size": after.get("size"), "sha256": after.get("sha256")},
                }
            )
        else:
            unchanged += 1
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": unchanged,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "left_count": len(old),
        "right_count": len(new),
        "content_read": False,
        "read_only": True,
    }


# ---------------------------------------------------------------------------
# G-0328: SQLite + WAL relationships (no SQL execution)
# ---------------------------------------------------------------------------

_SQLITE_MAGIC = "53514c69746520666f726d6174203300"
_WAL_MAGICS = frozenset({"377f0682", "377f0683"})
_JOURNAL_MAGIC = "d9d505f920a163d7"
_AUXILIARY_SUFFIXES = ("-wal", "-shm", "-journal")


def inspect_sqlite_bundle(index: Any) -> dict[str, Any]:
    """Recognize SQLite databases and their WAL/shm/journal companions.

    Classification uses only the magic bytes and sizes captured by
    :func:`index_backup_files`.  No database is opened and no SQL is executed.
    """
    files = _index_files(index)
    databases: list[dict[str, Any]] = []
    paired: set[str] = set()
    for path in sorted(files):
        record = files[path]
        if str(record.get("magic", "")).lower().startswith(_SQLITE_MAGIC):
            companions: dict[str, str | None] = {"wal": None, "shm": None, "journal": None}
            for suffix, role in zip(_AUXILIARY_SUFFIXES, ("wal", "shm", "journal")):
                candidate = path + suffix
                if candidate in files:
                    companions[role] = candidate
                    paired.add(candidate)
            database = {
                "path": path,
                "size": record.get("size"),
                "sha256": record.get("sha256"),
                "companions": companions,
                "wal_valid": bool(
                    companions["wal"]
                    and str(files[companions["wal"]].get("magic", "")).lower()[:8] in _WAL_MAGICS
                ),
                "journal_valid": bool(
                    companions["journal"]
                    and str(files[companions["journal"]].get("magic", "")).lower().startswith(_JOURNAL_MAGIC)
                ),
                "internal_paths": [path] + [p for p in companions.values() if p],
            }
            databases.append(database)
    unpaired = sorted(
        path
        for path in files
        if any(path.endswith(suffix) for suffix in _AUXILIARY_SUFFIXES) and path not in paired
    )
    return {
        "databases": databases,
        "database_count": len(databases),
        "wal_count": sum(1 for item in databases if item["companions"]["wal"]),
        "unpaired_auxiliaries": unpaired,
        "sql_executed": False,
        "read_only": True,
    }


# ---------------------------------------------------------------------------
# G-0329 / G-0330: connectivity and MDM exports
# ---------------------------------------------------------------------------

_SECTION_ALIASES = {"wi_fi": "wifi", "wlan": "wifi", "mobile": "cellular"}

_CONNECTIVITY_FIELDS = frozenset(
    {
        "state", "status", "technology", "radio", "band", "frequency", "signal",
        "rsrp", "rsrq", "link_speed", "mtu", "ipv4", "ipv6", "packet_loss",
        "latency_ms", "network_type", "roaming", "vpn", "airplane_mode", "dns",
    }
)
_PING_LOSS = re.compile(r"(\d+(?:\.\d+)?)\s*%\s*packet\s+loss", re.IGNORECASE)
_PING_LATENCY = re.compile(
    r"(?:avg|mean)[^0-9]{0,20}(\d+(?:\.\d+)?)(?:\s*ms)?", re.IGNORECASE
)


def parse_connectivity_report(text: str) -> dict[str, Any]:
    """G-0329: import an owner-supplied connectivity diagnostic export.

    Only technical statuses and measurements are kept.  Addresses, SSIDs,
    hostnames and identifiers are never returned (their field names are
    counted as ignored).
    """
    text = _text(text, "text")
    entries: list[dict[str, str]] = []
    ignored_fields: set[str] = set()
    section = "general"
    for line in text.splitlines()[:MAX_LINES]:
        stripped = line.strip()
        if not stripped:
            continue
        if not line[0].isspace() and stripped.endswith(":") and len(stripped) <= 80:
            section = _key(stripped[:-1])
            section = _SECTION_ALIASES.get(section, section)
            continue
        for match in _KV_TOKEN.finditer(stripped):
            key = _key(match.group("key"))
            value = match.group("value").strip("'\"")
            if key in _CONNECTIVITY_FIELDS:
                if key in ("ipv4", "ipv6", "dns"):
                    value = "configured" if value else "none"
                if len(entries) < MAX_ITEMS:
                    entries.append({"section": section, "field": key, "value": _bounded(value, 80)})
            elif any(word in key for word in ("address", "ip", "ssid", "bssid", "host", "gateway")):
                ignored_fields.add(key)
        loss = _PING_LOSS.search(stripped)
        if loss and len(entries) < MAX_ITEMS:
            entries.append({"section": section, "field": "packet_loss", "value": loss.group(1)})
        latency = _PING_LATENCY.search(stripped)
        if latency and len(entries) < MAX_ITEMS:
            entries.append({"section": section, "field": "latency_ms", "value": latency.group(1)})
    return {
        "entries": entries,
        "entry_count": len(entries),
        "sections": sorted({item["section"] for item in entries}),
        "ignored_fields": sorted(ignored_fields),
        "addresses_returned": False,
        "read_only": True,
    }


_BRACKET_EVENT = re.compile(r"\[([^\]\r\n]{1,80})\]")
_MDM_LINE = re.compile(
    r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[T ][^\s]+)?\s*"
    r"(?P<level>INFO|WARN|WARNING|ERROR|DEBUG)?\s*"
    r"(?P<event>[A-Za-z][\w.-]{2,60})\s*:?\s*(?P<rest>.*)$",
    re.IGNORECASE,
)
_MDM_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ][^\s]+")
_MDM_LEVEL = re.compile(r"\b(INFO|WARN|WARNING|ERROR|DEBUG)\b", re.IGNORECASE)


def parse_mdm_log(text: str) -> dict[str, Any]:
    """G-0330: analyze an administrator-exported MDM log.

    Event names, levels and technical attributes are counted.  Values of
    person- or device-identifying fields are masked; log lines containing
    personal content are never echoed verbatim.
    """
    text = _text(text, "text")
    entries: list[dict[str, Any]] = []
    event_counts: dict[str, int] = {}
    level_counts: dict[str, int] = {}
    redacted_count = 0
    for line in text.splitlines()[:MAX_LINES]:
        if not line.strip():
            continue
        bracket = _BRACKET_EVENT.search(line)
        if bracket is not None:
            event = _key(bracket.group(1))
            prefix, rest = line[: bracket.start()], line[bracket.end() :]
        else:
            match = _MDM_LINE.match(line)
            if not match:
                continue
            event = _key(match.group("event").strip("[]: "))
            prefix, rest = line[: match.start("event")], line[match.start("rest") :]
        timestamp_match = _MDM_TIMESTAMP.search(prefix)
        level_match = _MDM_LEVEL.search(prefix)
        level = (level_match.group(1) if level_match else "INFO").upper()
        level = "WARN" if level == "WARNING" else level
        fields: dict[str, Any] = {}
        for kv in _KV_TOKEN.finditer(rest):
            key = _key(kv.group("key"))
            value = kv.group("value").strip("'\"")
            if _sensitive(key):
                fields[key] = REDACTED
                redacted_count += 1
            else:
                fields[key] = _bounded(value, 80)
        if len(entries) < MAX_ITEMS:
            entries.append(
                {
                    "timestamp": _bounded(timestamp_match.group() if timestamp_match else "", 40),
                    "level": level,
                    "event": event,
                    "fields": fields,
                }
            )
        event_counts[event] = event_counts.get(event, 0) + 1
        level_counts[level] = level_counts.get(level, 0) + 1
    return {
        "entries": entries,
        "entry_count": sum(event_counts.values()),
        "event_counts": dict(sorted(event_counts.items())),
        "level_counts": dict(sorted(level_counts.items())),
        "redacted_count": redacted_count,
        "read_only": True,
    }


# ---------------------------------------------------------------------------
# G-0331 / G-0332: application inventory and policy comparison
# ---------------------------------------------------------------------------

def parse_app_inventory(data: Any) -> dict[str, Any]:
    """G-0331: interpret managed/unmanaged app inventories when separated.

    Only package identifiers and versions are returned: personal content is
    never inferred from an inventory entry.
    """
    if isinstance(data, str):
        stripped = data.strip()
        if stripped.startswith(("[", "{")):
            try:
                data = json.loads(stripped)
            except (ValueError, TypeError):
                pass  # malformed JSON is treated as plain text below
    text = data if isinstance(data, str) else None
    groups: dict[str, list[dict[str, Any]]] = {"managed": [], "unmanaged": [], "unknown": []}
    current = "unknown"

    def add(raw: str) -> None:
        parts = raw.split()
        package = ""
        version: str | None = None
        for kv in _KV_TOKEN.finditer(raw):
            key = _key(kv.group("key"))
            if key in ("package", "bundleid", "bundleidentifier", "name", "id"):
                package = kv.group("value").strip("'\"")
            elif key in ("version", "versioncode", "shortversion"):
                version = kv.group("value").strip("'\"")
        if not package and parts:
            package = parts[0].strip(",;")
        if not version and len(parts) > 1 and not "=" in parts[1]:
            version = parts[1].strip(",;")
        if _PACKAGE_NAME.match(package) and len(groups[current]) < MAX_ITEMS:
            groups[current].append({"package": package, "version": _bounded(version) if version else None})

    if isinstance(data, Mapping):
        for key, value in data.items():
            bucket = _key(key)
            if bucket not in groups:
                bucket = "unmanaged" if "unmanaged" in bucket else "managed" if "managed" in bucket else "unknown"
            if isinstance(value, (list, tuple)):
                for item in value:
                    if isinstance(item, str):
                        current = bucket
                        add(item)
                    elif isinstance(item, Mapping):
                        package = str(
                            item.get("package") or item.get("bundleId") or item.get("bundleIdentifier") or ""
                        )
                        if _PACKAGE_NAME.match(package) and len(groups[bucket]) < MAX_ITEMS:
                            groups[bucket].append(
                                {
                                    "package": package,
                                    "version": _bounded(item.get("version")) if item.get("version") else None,
                                }
                            )
    elif text is not None:
        lines = text.splitlines()[:MAX_LINES]
        dialect_sample = "\n".join(lines[:5])
        if "," in dialect_sample and any("," in line for line in lines[:2]):
            reader = csv.reader(io.StringIO(text))
            for row in reader:
                if not row or not row[0].strip():
                    continue
                cells = [cell.strip() for cell in row]
                bucket = "unknown"
                for cell in cells:
                    lowered = cell.lower()
                    if lowered in ("managed", "yes", "true"):
                        bucket = "managed"
                        break
                    if lowered in ("unmanaged", "no", "false"):
                        bucket = "unmanaged"
                        break
                for cell in cells:
                    if _PACKAGE_NAME.match(cell) and len(groups[bucket]) < MAX_ITEMS:
                        groups[bucket].append({"package": cell, "version": None})
        else:
            for line in lines:
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped.endswith(":") and len(stripped) <= 60:
                    lowered = stripped[:-1].lower()
                    current = "unmanaged" if "unmanaged" in lowered else "managed" if "managed" in lowered else "unknown"
                    continue
                add(stripped)
    else:
        raise ValidationError("inventory must be text or a mapping")

    return {
        "managed": groups["managed"],
        "unmanaged": groups["unmanaged"],
        "unknown": groups["unknown"],
        "managed_count": len(groups["managed"]),
        "unmanaged_count": len(groups["unmanaged"]),
        "package_count": sum(len(group) for group in groups.values()),
        "personal_content_returned": False,
        "read_only": True,
    }


def _policy_leaves(data: Any) -> dict[str, Any]:
    if isinstance(data, (str, bytes)):
        source = _as_data(data, "policy")
    elif isinstance(data, Mapping):
        source = _plain(data)
    else:
        raise ValidationError("policy must be text, plist bytes or a mapping")
    flat = _flatten(source)
    return {path: _safe_pair(path.split("/")[-1], value) for path, value in flat.items()}


def compare_mdm_policies(older: Any, newer: Any) -> dict[str, Any]:
    """G-0332: compare declared MDM policies between two export dates.

    Only declared values are diffed: no policy is applied, installed or
    enforced on a device.
    """
    before, after = _policy_leaves(older), _policy_leaves(newer)
    added, removed, changed = [], [], []
    for path in sorted(set(before) | set(after)):
        if path not in before:
            added.append({"path": path, "value": after[path]})
        elif path not in after:
            removed.append({"path": path, "value": before[path]})
        elif before[path] != after[path]:
            changed.append({"path": path, "before": before[path], "after": after[path]})
    return {
        "added": added[:MAX_ITEMS],
        "removed": removed[:MAX_ITEMS],
        "changed": changed[:MAX_ITEMS],
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "unchanged_count": len(set(before) & set(after)) - len(changed),
        "older_leaf_count": len(before),
        "newer_leaf_count": len(after),
        "policies_applied": False,
        "read_only": True,
    }


# ---------------------------------------------------------------------------
# G-0333 / G-0334: mobileconfig validation and system component inventory
# ---------------------------------------------------------------------------

_KNOWN_PAYLOAD_TYPES = frozenset(
    {
        "configuration", "certificates", "vpn", "wifi", "passcode",
        "restrictions", "systemextension", "applicationextension",
        "com.apple.systemextension", "com.apple.vpn.managed",
    }
)


def _profiles(data: Any) -> list[dict[str, Any]]:
    source = _as_data(data, "profile")
    candidates = [source]
    content = source.get("payloadcontent")
    if isinstance(content, list):
        candidates.extend(item for item in content if isinstance(item, Mapping))
    return [_plain(item) for item in candidates[:MAX_ITEMS]]


def validate_mobileconfig(data: Any) -> dict[str, Any]:
    """G-0333: validate an iOS mobileconfig structure without applying it.

    The profile is parsed as a plist only.  Signatures are not verified, no
    profile is installed and no URL is contacted.
    """
    source = _as_data(data, "profile")
    errors: list[str] = []
    warnings: list[str] = []
    payloads = source.get("payloadcontent")
    if not isinstance(payloads, list):
        errors.append("PayloadContent must be a list")
        payloads = []
    version = source.get("payloadversion")
    if version not in (1, 2, "1", "2"):
        errors.append("unsupported PayloadVersion")
    if not source.get("payloadtype"):
        errors.append("missing PayloadType")
    for index, payload in enumerate(payloads[:MAX_ITEMS]):
        if not isinstance(payload, Mapping):
            errors.append(f"payload {index} is not a dictionary")
            continue
        normalized = _key(payload.get("payloadtype", ""))
        if not payload.get("payloadtype"):
            errors.append(f"payload {index} has no PayloadType")
        elif normalized not in _KNOWN_PAYLOAD_TYPES and "systemextension" not in normalized:
            warnings.append(f"payload {index} has an unrecognized type")
        if not payload.get("payloadidentifier"):
            warnings.append(f"payload {index} has no PayloadIdentifier")
    identifier = source.get("payloadidentifier")
    identifier_digest = (
        hashlib.sha256(str(identifier).encode("utf-8")).hexdigest()[:12] if identifier else None
    )
    return {
        "valid": not errors,
        "errors": errors[:MAX_ITEMS],
        "warnings": warnings[:MAX_ITEMS],
        "profile_type": _key(source.get("payloadtype")) if source.get("payloadtype") else None,
        "version": str(version) if version is not None else None,
        "payload_count": len(payloads),
        "payload_types": sorted(
            {_key(item.get("payloadtype")) for item in payloads if isinstance(item, Mapping) and item.get("payloadtype")}
        ),
        "identifier_digest": identifier_digest,
        "signed": bool(source.get("signature")),
        # Presence of a signature blob is not cryptographic verification: the
        # documented non-goal is that no external trust material is consulted.
        "signature_verified": False,
        "removal_disallowed": bool(source.get("payloadremovaldisallowed", False)),
        "certificate_payload_count": sum(
            1 for item in payloads if isinstance(item, Mapping) and "certificate" in _key(item.get("payloadtype"))
        ),
        "applied": False,
    }


def inventory_system_extensions(data: Any) -> dict[str, Any]:
    """G-0334: inventory system extensions in an administrative export."""
    extensions: list[dict[str, Any]] = []
    for payload in _profiles(data):
        normalized = _key(payload.get("payloadtype", ""))
        declared = payload.get("systemextensiontypes")
        if "systemextension" not in normalized and not declared:
            continue
        identifier = payload.get("payloadidentifier")
        extensions.append(
            {
                "extension_type": normalized or "systemextension",
                "identifier_digest": hashlib.sha256(str(identifier).encode("utf-8")).hexdigest()[:12],
                "disabled": bool(payload.get("isenabled") is False or payload.get("disabled")),
                "declared_types": (
                    [_bounded(item) for item in declared[:20]] if isinstance(declared, list) else []
                ),
            }
        )
    return {
        "extensions": extensions[:MAX_ITEMS],
        "extension_count": len(extensions),
        "source": "administrative_export",
        "applied": False,
    }


def inventory_vpn_profiles(data: Any) -> dict[str, Any]:
    """G-0334: inventory VPN profiles without reporting server hostnames."""
    profiles: list[dict[str, Any]] = []
    for payload in _profiles(data):
        normalized = _key(payload.get("payloadtype", ""))
        if "vpn" not in normalized and not payload.get("vpn"):
            continue
        configuration = payload.get("vpn") if isinstance(payload.get("vpn"), Mapping) else payload
        domains = configuration.get("ondemandmatchdomains")
        profiles.append(
            {
                "vpn_type": _key(configuration.get("vpntype") or payload.get("vpntype") or "unknown"),
                "on_demand": bool(configuration.get("ondemandenabled", False)),
                "domain_count": len(domains) if isinstance(domains, (list, tuple)) else 0,
                "server_configured": bool(configuration.get("server")),
                "identifier_digest": hashlib.sha256(
                    str(payload.get("payloadidentifier", "")).encode("utf-8")
                ).hexdigest()[:12],
            }
        )
    return {
        "profiles": profiles[:MAX_ITEMS],
        "profile_count": len(profiles),
        "server_hostnames_returned": False,
        "applied": False,
    }


# ---------------------------------------------------------------------------
# G-0335: certificate metadata without key material
# ---------------------------------------------------------------------------

_OID_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.3.101.112": "Ed25519",
}


def _tlv(data: bytes, offset: int) -> tuple[int, int, int, int] | None:
    """Return (tag, value_start, value_length, next_offset) for one DER TLV."""
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    position = offset + 1
    first = data[position]
    position += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or position + count > len(data):
            return None
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    end = position + length
    if end > len(data):
        return None
    return tag, position, length, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    children: list[tuple[int, int, int, int]] = []
    offset = start
    while offset < end and len(children) < 32:
        item = _tlv(data, offset)
        if item is None:
            break
        children.append(item)
        if item[3] <= offset:
            break
        offset = item[3]
    return children


def _oids(data: bytes, start: int, length: int) -> list[str]:
    result: list[str] = []
    for tag, value_start, value_length, _ in _children(data, start, start + length):
        if tag != 0x06:
            continue
        raw = data[value_start : value_start + value_length]
        if not raw:
            continue
        first = raw[0]
        numbers = [first // 40, first % 40]
        current = 0
        for byte in raw[1:]:
            current = (current << 7) | (byte & 0x7F)
            if not byte & 0x80:
                numbers.append(current)
                current = 0
        result.append(".".join(str(number) for number in numbers[:16]))
    return result


def _asn1_time(raw: bytes) -> str | None:
    text = raw.decode("ascii", "ignore").strip().rstrip("Z")
    try:
        if len(text) == 12:  # UTCTime: YYMMDDHHMMSS
            text = ("20" if int(text[:2]) < 50 else "19") + text
        if len(text) != 14:  # GeneralizedTime: YYYYMMDDHHMMSS
            return None
        return datetime.strptime(text, "%Y%m%d%H%M%S").strftime("%Y-%m-%d")
    except ValueError:
        return None


def _certificate_metadata(der: bytes) -> dict[str, Any]:
    outer = _tlv(der, 0)
    if outer is None or outer[0] != 0x30:
        return {"well_formed": False, "sha256": hashlib.sha256(der).hexdigest()}
    top = _children(der, outer[1], outer[3])
    if not top or top[0][0] != 0x30:
        return {"well_formed": False, "sha256": hashlib.sha256(der).hexdigest()}
    tbs_start, tbs_length = top[0][1], top[0][2]
    fields = _children(der, tbs_start, tbs_start + tbs_length)
    index = 0
    if fields and fields[0][0] & 0xE0 == 0xA0:
        index += 1  # explicit version
    serial_length = 0
    signature_oids: list[str] = []
    validity: list[str | None] = []
    public_key_oids: list[str] = []
    public_key_bytes = 0
    if index < len(fields) and fields[index][0] == 0x02:
        serial_length = fields[index][2]
        index += 1
    if index < len(fields) and fields[index][0] == 0x30:
        signature_oids = _oids(der, fields[index][1], fields[index][2])
        index += 1
    index += 1  # issuer (not reported: can contain a person's name)
    if index < len(fields) and fields[index][0] == 0x30:
        times = _children(der, fields[index][1], fields[index][1] + fields[index][2])
        validity = [
            _asn1_time(der[item[1] : item[1] + item[2]]) for item in times[:2] if item[0] in (0x17, 0x18)
        ]
        index += 1
    index += 1  # subject (not reported)
    if index < len(fields) and fields[index][0] == 0x30:
        spki = _children(der, fields[index][1], fields[index][1] + fields[index][2])
        if spki and spki[0][0] == 0x30:
            public_key_oids = _oids(der, spki[0][1], spki[0][2])
        if len(spki) > 1 and spki[1][0] == 0x03:
            public_key_bytes = max(0, spki[1][2] - 1)
    oid_name = lambda items: _OID_NAMES.get(items[0], items[0] if items else "unknown")
    return {
        "well_formed": True,
        "sha256": hashlib.sha256(der).hexdigest(),
        "der_bytes": len(der),
        "signature_algorithm": oid_name(signature_oids),
        "public_key_algorithm": oid_name(public_key_oids),
        "public_key_bytes": public_key_bytes,
        "serial_number_length": serial_length,
        "not_before": validity[0] if len(validity) > 0 else None,
        "not_after": validity[1] if len(validity) > 1 else None,
        "subject_or_issuer_names_returned": False,
    }


def _der_from_pem(body: str) -> bytes:
    encoded = "".join(re.findall(r"[A-Za-z0-9+/=]", body))
    try:
        return base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return b""


def inventory_certificates(data: Any) -> dict[str, Any]:
    """G-0335: extract certificate metadata, never private key material.

    Accepts PEM text, DER bytes or a plist with certificate payloads.  Only
    hashes, algorithm names, validity dates and sizes are returned.
    """
    if isinstance(data, bytes) and (
        data.startswith(b"bplist") or data.lstrip().startswith(b"<?xml")
    ):
        data = _as_data(data, "certificates")
    if isinstance(data, Mapping):
        # Keep raw DER bytes: _as_data/plain conversion would turn them into
        # a printable hex preview, which is not a parseable certificate.
        if isinstance(data.get("PayloadContent"), list):
            payloads = [item for item in data["PayloadContent"] if isinstance(item, Mapping)]
        else:
            payloads = [data]
        blobs = [
            item.get("PayloadCertificate")
            or item.get("payloadcertificate")
            for item in payloads
            if isinstance(item.get("PayloadCertificate") or item.get("payloadcertificate"), (bytes, str))
        ]
        pem_text = ""
        private_blocks = 0
    elif isinstance(data, bytes):
        blobs = [data] if data[:1] == b"\x30" else []
        pem_text = data.decode("utf-8", "ignore") if b"-----BEGIN" in data else ""
        private_blocks = 0
    else:
        pem_text = _text(data, "certificates")
        blobs = []
        private_blocks = 0
    for match in _PEM_BLOCK.finditer(pem_text):
        label = match.group("label").upper()
        if "PRIVATE KEY" in label:
            private_blocks += 1
            continue
        if "CERTIFICATE" in label:
            blobs.append(_der_from_pem(match.group("body")))
    certificates: list[dict[str, Any]] = []
    for blob in blobs[:MAX_ITEMS]:
        if isinstance(blob, str):
            blob = blob.encode("utf-8", "ignore")
        if not isinstance(blob, bytes) or not blob or len(blob) > MAX_CERTIFICATE_BYTES:
            continue
        if b"-----BEGIN" in blob:
            for match in _PEM_BLOCK.finditer(blob.decode("utf-8", "ignore")):
                if "PRIVATE KEY" in match.group("label").upper():
                    private_blocks += 1
                elif "CERTIFICATE" in match.group("label").upper():
                    der = _der_from_pem(match.group("body"))
                    if der:
                        certificates.append(_certificate_metadata(der))
            continue
        certificates.append(_certificate_metadata(blob))
    return {
        "certificates": certificates,
        "certificate_count": len(certificates),
        "private_key_blocks_ignored": private_blocks,
        "key_material_returned": False,
        "read_only": True,
    }


# ---------------------------------------------------------------------------
# G-0336 / G-0337 / G-0339: installation, notification and location metadata
# ---------------------------------------------------------------------------

def parse_installation_records(data: Any) -> dict[str, Any]:
    """G-0336: recognize app installation records in a compatible backup."""
    source = _as_data(data, "installation_records") if not isinstance(data, str) else None
    records: list[dict[str, Any]] = []
    ignored = 0

    def add(package: str, version: Any, date: Any, source_name: Any, path: Any) -> None:
        nonlocal ignored
        if not _PACKAGE_NAME.match(package):
            ignored += 1
            return
        if len(records) >= MAX_ITEMS:
            ignored += 1
            return
        records.append(
            {
                "package": package,
                "version": _bounded(version) if version else None,
                "install_date": _bounded(date, 40) if date else None,
                "source": _key(source_name) if source_name else None,
                "internal_path": _bounded(path, MAX_PATH_LENGTH) if path else None,
            }
        )

    if source is not None:
        for key, value in source.items():
            if key in ("applications", "installedapplications", "apps") and isinstance(value, list):
                for item in value[:MAX_ITEMS]:
                    if isinstance(item, Mapping):
                        add(
                            str(item.get("bundleid") or item.get("package") or ""),
                            item.get("version") or item.get("versionname"),
                            item.get("installdate"),
                            item.get("source"),
                            item.get("path"),
                        )
            elif _PACKAGE_NAME.match(key):
                add(key, None, None, None, None)
    else:
        for line in _text(data, "installation_records").splitlines()[:MAX_LINES]:
            if not line.strip():
                continue
            fields = {_key(m.group("key")): m.group("value").strip("'\"") for m in _KV_TOKEN.finditer(line)}
            package = fields.get("bundleid") or fields.get("bundleidentifier") or fields.get("package") or ""
            if not package and line.strip().endswith(":"):
                continue
            add(
                package,
                fields.get("version") or fields.get("versionname"),
                fields.get("installdate") or fields.get("date"),
                fields.get("source") or fields.get("installer"),
                fields.get("path"),
            )
    return {
        "records": records,
        "record_count": len(records),
        "ignored_records": ignored,
        "read_only": True,
    }


def catalog_notifications(data: Any, authorized: bool = False) -> dict[str, Any]:
    """G-0337: catalog notification *metadata* only with explicit authorization.

    Notification bodies, contacts and people are never returned.  Without
    ``authorized=True`` the result is empty and states why.
    """
    if not authorized:
        return {
            "authorized": False,
            "status": "not_available",
            "reason": "access_not_granted",
            "records": [],
            "count": 0,
            "access_level": "not_authorized",
        }
    if isinstance(data, str):
        source: dict[str, Any] = {}
        for line in data.splitlines()[:MAX_LINES]:
            fields = {_key(m.group("key")): m.group("value").strip("'\"") for m in _KV_TOKEN.finditer(line)}
            if fields:
                source[f"record{len(source)}"] = fields
    else:
        source = _as_data(data, "notifications")
    records: list[dict[str, Any]] = []
    for key, value in source.items():
        if isinstance(value, Mapping):
            fields = value
        elif isinstance(value, (list, tuple)):
            fields = {}
        else:
            fields = {key: value}
        bundle = str(fields.get("bundleid") or fields.get("bundleidentifier") or fields.get("package") or "")
        if not _PACKAGE_NAME.match(bundle) or len(records) >= MAX_ITEMS:
            continue
        records.append(
            {
                "bundle_identifier": bundle,
                "category": _key(fields.get("category")) if fields.get("category") else None,
                "count": int(fields["count"]) if str(fields.get("count", "")).isdigit() else 1,
                "has_timestamp": bool(fields.get("timestamp") or fields.get("date")),
                "internal_path": _bounded(fields.get("path"), MAX_PATH_LENGTH) if fields.get("path") else None,
            }
        )
    return {
        "authorized": True,
        "status": "available",
        "records": records,
        "count": len(records),
        "access_level": "metadata_only",
        "content_returned": False,
    }


_LOCATION_FIELDS = frozenset(
    {
        "latitude", "longitude", "altitude", "horizontalaccuracy", "verticalaccuracy",
        "course", "speed", "timestamp", "accuracy", "altitudeaccuracy",
    }
)


def summarize_location_metadata(data: Any, authorized: bool = False) -> dict[str, Any]:
    """G-0339: report only the presence of location metadata fields.

    No coordinate, place name or timestamp value is returned, and locating an
    individual is explicitly out of scope.  Without ``authorized=True`` no
    metadata is inspected at all.
    """
    if not authorized:
        return {
            "authorized": False,
            "status": "not_available",
            "record_count": 0,
            "field_counts": {},
            "coordinates_returned": False,
            "individual_tracking": False,
        }
    text = data if isinstance(data, str) else json.dumps(_as_data(data, "location"), default=str)
    counts: dict[str, int] = {}
    records = 0
    for line in _text(text, "location").splitlines()[:MAX_LINES]:
        matches = [_key(m.group("key")) for m in _KV_TOKEN.finditer(line)]
        found = [key for key in matches if key in _LOCATION_FIELDS]
        if found:
            records += 1
            for key in found:
                counts[key] = counts.get(key, 0) + 1
    return {
        "authorized": True,
        "status": "presence_only",
        "record_count": records,
        "field_counts": dict(sorted(counts.items())),
        "coordinates_returned": False,
        "individual_tracking": False,
        "note": "field names and counts only; no values, places or coordinates",
    }


# ---------------------------------------------------------------------------
# G-0338: timezone/locale consistency with timestamps
# ---------------------------------------------------------------------------

def _declared_offset(value: Any) -> tuple[int | None, str]:
    if not isinstance(value, str) or not value.strip():
        return None, "absent"
    text = value.strip()
    if text.upper() in ("UTC", "GMT", "Z", "ETC/UTC"):
        return 0, "fixed"
    match = _NUMERIC_OFFSET.match(text)
    if match:
        minutes = int(match.group("hours")) * 60 + int(match.group("minutes") or 0)
        return (-minutes if match.group("sign") == "-" else minutes), "fixed"
    try:
        from zoneinfo import ZoneInfo  # stdlib, but tzdata may be absent offline

        offset = datetime(2024, 1, 1, tzinfo=ZoneInfo(text)).utcoffset()
        if offset is not None:
            return int(offset.total_seconds() // 60), "named"
    except Exception:
        pass
    return None, "unresolved"


def analyze_locale_timezone(
    context: Mapping[str, Any], timestamps: Iterable[Any] = ()
) -> dict[str, Any]:
    """G-0338: compare declared timezone/locale with timestamp offsets.

    A named timezone is resolved with :mod:`zoneinfo` when available; if the
    system has no tzdata, the check is reported as unresolved rather than
    guessed.  No geographic inference is made from locale or timezone.
    """
    if not isinstance(context, Mapping):
        raise ValidationError("context must be a mapping")
    raw_timezone = context.get("timezone")
    raw_locale = context.get("locale")
    locale = str(raw_locale).replace("_", "-") if raw_locale else None
    locale_valid = bool(locale and _BCP47.match(locale))
    offset, resolution = _declared_offset(raw_timezone)
    seen = with_offset = mismatches = 0
    for value in list(timestamps)[:MAX_TIMESTAMPS]:
        seen += 1
        parsed: datetime | None = None
        if isinstance(value, str):
            candidate = value.strip().replace("Z", "+00:00")
            try:
                parsed = datetime.fromisoformat(candidate)
            except ValueError:
                parsed = None
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            try:
                parsed = datetime.fromtimestamp(value, timezone.utc)
            except (OverflowError, OSError, ValueError):
                parsed = None
        if parsed is None or parsed.tzinfo is None:
            continue
        with_offset += 1
        actual = int(parsed.utcoffset().total_seconds() // 60)
        if offset is not None and actual != offset:
            mismatches += 1
    return {
        "timezone": _bounded(raw_timezone, 80) if raw_timezone else None,
        "locale": locale if locale_valid else None,
        "declared_offset_minutes": offset,
        "offset_resolution": resolution,
        "timestamps_seen": seen,
        "timestamps_with_offset": with_offset,
        "offset_mismatches": mismatches,
        "flagged": bool(mismatches or not locale_valid or resolution == "unresolved"),
        "geographic_inference": False,
    }


# ---------------------------------------------------------------------------
# G-0340 / G-0341: access classification and coverage
# ---------------------------------------------------------------------------

_METADATA_NAMES = frozenset(
    {"manifest.plist", "info.plist", "status.plist", "manifest.db", "manifest.json"}
)
_ENCRYPTED_MARKERS = ("keychain", ".encrypted", "encryptedkey")


def classify_access(index: Any, encrypted_paths: Iterable[str] = ()) -> dict[str, Any]:
    """G-0341: split artifacts into recovered, metadata and encrypted-only."""
    files = _index_files(index)
    explicit = {str(path) for path in encrypted_paths}
    recovered: list[str] = []
    metadata: list[str] = []
    inaccessible: list[str] = []
    for path in sorted(files):
        record = files[path]
        lowered = path.lower()
        if (
            path in explicit
            or record.get("encrypted") is True
            or any(marker in lowered for marker in _ENCRYPTED_MARKERS)
        ):
            inaccessible.append(path)
        elif Path(path).name.lower() in _METADATA_NAMES or lowered.endswith((".plist", ".xml")):
            metadata.append(path)
        else:
            recovered.append(path)
    return {
        "recovered": recovered,
        "metadata": metadata,
        "encrypted_unavailable": inaccessible,
        "recovered_count": len(recovered),
        "metadata_count": len(metadata),
        "encrypted_unavailable_count": len(inaccessible),
        "total": len(files),
        "decryption_attempted": False,
    }


def backup_coverage_report(results: Any) -> dict[str, Any]:
    """G-0340: coverage by artifact type and level of access obtained."""
    if isinstance(results, Mapping):
        pairs = [(str(name), value) for name, value in sorted(results.items())]
    elif isinstance(results, Sequence) and not isinstance(results, (str, bytes)):
        pairs = []
        for item in results:
            if not isinstance(item, Mapping) or "artifact_type" not in item:
                raise ValidationError("result items need an artifact_type")
            pairs.append((str(item["artifact_type"]), item))
    else:
        raise ValidationError("results must be a mapping or a sequence")

    rows: list[dict[str, Any]] = []
    summary: dict[str, int] = {}
    for name, result in pairs:
        if not isinstance(result, Mapping):
            raise ValidationError("each result must be a mapping")
        declared = result.get("access_level")
        if declared in ("recovered", "metadata_only", "encrypted_unavailable", "not_authorized"):
            level = declared
        elif result.get("authorized") is False or result.get("status") == "not_available":
            level = "not_authorized"
        elif result.get("encrypted_unavailable_count"):
            level = "metadata_only"
        else:
            count = result.get("entry_count", result.get("record_count", result.get("file_count", 0)))
            level = "recovered" if isinstance(count, int) and count > 0 else "metadata_only"
        count = result.get("entry_count", result.get("record_count", result.get("file_count", 0)))
        item_count = count if isinstance(count, int) else 0
        rows.append(
            {
                "artifact_type": name,
                "access_level": level,
                "item_count": item_count,
                "present": item_count > 0 or level == "recovered",
            }
        )
        summary[level] = summary.get(level, 0) + 1
    return {
        "rows": rows,
        "summary": dict(sorted(summary.items())),
        "artifact_types": len(rows),
        "read_only": True,
    }
coverage_report = backup_coverage_report  # W8-FIX-01: compat alias for the pre-disambiguation name


# ---------------------------------------------------------------------------
# G-0344: documented format catalog
# ---------------------------------------------------------------------------

def supported_formats() -> dict[str, Any]:
    """Return the documented format catalog and its explicit limitations."""
    return {
        "schema": SCHEMA_VERSION,
        "formats": [dict(item) for item in FORMAT_CATALOG],
        "format_count": len(FORMAT_CATALOG),
        "network_access": False,
        "device_access": "read_only_none",
    }


# ---------------------------------------------------------------------------
# G-0345 / G-0346 / G-0347: user-supplied network, SIM and device reports
# ---------------------------------------------------------------------------

_NETWORK_FIELDS = frozenset(
    {
        "name", "apn", "mcc", "mnc", "authtype", "protocol", "roamingprotocol",
        "roaming", "isdefault", "type", "carrier",
    }
)


def parse_network_config(text: str) -> dict[str, Any]:
    """G-0345: parse a mobile network configuration exported by the user."""
    text = _text(text, "network_config")
    profiles: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    ignored: set[str] = set()

    def flush() -> None:
        nonlocal current
        if current and len(profiles) < MAX_ITEMS:
            profiles.append(current)
        current = {}

    for line in text.splitlines()[:MAX_LINES]:
        stripped = line.strip()
        if not stripped:
            flush()
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            flush()
            current = {"name": _bounded(stripped[1:-1], 80)}
            continue
        if stripped.lower().startswith(("apn:", "network:", "profile:")) and ":" in stripped:
            flush()
            current = {"name": _bounded(stripped.split(":", 1)[1], 80)}
            continue
        fields = {_key(m.group("key")): m.group("value").strip("'\"") for m in _KV_TOKEN.finditer(stripped)}
        if not fields:
            continue
        for key, value in fields.items():
            if key in _NETWORK_FIELDS:
                current[key] = _bounded(value, 80)
            else:
                ignored.add(key)
    flush()
    return {
        "profiles": profiles,
        "profile_count": len(profiles),
        "ignored_fields": sorted(ignored),
        "credentials_returned": False,
        "network_operations": 0,
    }


def parse_sim_report(text: str) -> dict[str, Any]:
    """G-0346: read SIM metadata from a supplied physical/report summary.

    No OCR and no device query is performed.  Subscriber identifiers are
    masked; phone numbers, SMS and contacts are never returned.
    """
    text = _text(text, "sim_report")
    records: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines()[:MAX_LINES]:
        header = re.match(r"^\s*(?:SIM|slot)\s*(\d{1,2})\s*[:\-]?\s*(.*)$", line, re.IGNORECASE)
        if header:
            if current and len(records) < MAX_ITEMS:
                records.append(current)
            state = header.group(2).strip()
            current = {
                "slot": int(header.group(1)),
                "state": _key(state) if state else None,
                "iccid_masked": None,
                "imsi_masked": None,
                "operator_present": False,
            }
            continue
        fields = {_key(m.group("key")): m.group("value").strip("'\"") for m in _KV_TOKEN.finditer(line)}
        if not fields:
            continue
        if current is None:
            current = {"slot": None, "state": None, "iccid_masked": None, "imsi_masked": None, "operator_present": False}
        for key, value in fields.items():
            if key in ("iccid", "imsi", "subscriberid", "subscriber"):
                current["iccid_masked" if key == "iccid" else "imsi_masked"] = mask_identifier(value)
            elif key in ("state", "status"):
                current["state"] = _key(value)
            elif key in ("operator", "carrier", "network"):
                current["operator_present"] = True
    if current and len(records) < MAX_ITEMS:
        records.append(current)
    return {
        "records": records,
        "record_count": len(records),
        "source": "supplied_report",
        "ocr_performed": False,
        "subscriber_identifiers_masked": True,
        "phone_numbers_returned": False,
    }


def parse_device_identity(data: Any) -> dict[str, Any]:
    """G-0347: keep device model and firmware, discard unnecessary identifiers."""
    source = _as_data(data, "device_identity")
    flat = _flatten(source)
    result: dict[str, Any] = {}
    ignored: set[str] = set()
    for path, value in flat.items():
        leaf = path.split("/")[-1]
        if _sensitive(leaf):
            ignored.add(leaf)
            continue
        for field, aliases in _DEVICE_FIELDS.items():
            if leaf in aliases and field not in result:
                result[field] = _bounded(value, 120)
    return {
        "identity": result,
        "ignored_fields": sorted(ignored),
        "unnecessary_identifiers_collected": False,
        "read_only": True,
    }


# ---------------------------------------------------------------------------
# G-0349 / G-0350: sharing masks and JSON export with backup path references
# ---------------------------------------------------------------------------

_PACKAGE_TOKEN = re.compile(r"\b[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+\b")
_UNIX_PATH_TOKEN = re.compile(r"/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*")
_WIN_PATH_TOKEN = re.compile(r"[A-Za-z]:\\(?:[^\s\\]+\\)*[^\s\\]*")
_LONG_ID_TOKEN = re.compile(r"\b\d{8,}\b")


def mask_report(
    report: Any,
    *,
    mask_packages: bool = True,
    mask_paths: bool = True,
    mask_identifiers: bool = True,
) -> Any:
    """G-0349: mask package names, paths and long identifiers for sharing.

    Assignments are stable within one call, so a masked path in one section
    still refers to the same placeholder in another.  The input is not
    modified and no entropy or mapping table is exposed.
    """
    packages: dict[str, str] = {}
    paths: dict[str, str] = {}
    identifiers: dict[str, str] = {}

    def token(mapping: dict[str, str], prefix: str, value: str) -> str:
        if value not in mapping:
            mapping[value] = f"<{prefix}:{len(mapping) + 1}>"
        return mapping[value]

    def scrub(text: str) -> str:
        # Paths first: a placeholder inserted by the package mask would
        # otherwise break the path pattern (it contains '<' and ':').
        if mask_paths:
            text = _WIN_PATH_TOKEN.sub(lambda m: token(paths, "path", m.group()), text)
            text = _UNIX_PATH_TOKEN.sub(lambda m: token(paths, "path", m.group()), text)
        if mask_packages:
            text = _PACKAGE_TOKEN.sub(lambda m: token(packages, "package", m.group()), text)
        if mask_identifiers:
            text = _LONG_ID_TOKEN.sub(lambda m: token(identifiers, "id", m.group()), text)
        return text

    def walk(value: Any, depth: int = 0) -> Any:
        if depth > 20:
            return "[truncated]"
        if isinstance(value, str):
            return scrub(value)
        if mask_identifiers and isinstance(value, int) and not isinstance(value, bool) and len(str(value)) >= 8:
            return token(identifiers, "id", str(value))
        if isinstance(value, Mapping):
            return {walk(k, depth + 1): walk(v, depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [walk(item, depth + 1) for item in value]
        if isinstance(value, set):
            return sorted(walk(item, depth + 1) for item in value)
        return value

    return walk(report)


_INTERNAL_PATH = re.compile(r"^(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+$")
_BACKUP_FILENAME = re.compile(
    r"^[A-Za-z0-9_.-]+\.(?:sqlite|db|plist|txt|json|xml|dat)(?:-wal|-shm|-journal)?$",
    re.IGNORECASE,
)


def _is_internal_path(value: str) -> bool:
    return len(value) <= MAX_PATH_LENGTH and (
        bool(_INTERNAL_PATH.match(value)) or bool(_BACKUP_FILENAME.match(value))
    )


def _collect_paths(value: Any, found: set[str], depth: int = 0) -> None:
    if depth > 20:
        return
    if isinstance(value, str):
        if _is_internal_path(value):
            found.add(value)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and _is_internal_path(key):
                found.add(key)
            _collect_paths(item, found, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_paths(item, found, depth + 1)


def export_mobile_results(
    results: Mapping[str, Any], *, mask: bool = False, paths: Iterable[str] = ()
) -> str:
    """G-0350: export mobile results as JSON with internal backup references.

    Returns a JSON string; it never writes a file.  When ``mask=True``,
    :func:`mask_report` is applied first (G-0349).
    """
    if not isinstance(results, Mapping):
        raise ValidationError("results must be a mapping")
    # Result dictionaries already contain JSON-ready keys: do not normalize
    # them with _key(), or internal backup paths would be rewritten.
    payload = mask_report(results) if mask else results
    collected: set[str] = set()
    _collect_paths(payload, collected)
    for item in paths:
        if isinstance(item, str) and _is_internal_path(item):
            collected.add(item)
    output = {
        "schema": SCHEMA_VERSION,
        "read_only": True,
        "artifact_count": len(payload),
        "artifacts": payload,
        "path_references": sorted(collected)[:MAX_ITEMS],
        "device_writes": 0,
    }
    return json.dumps(output, ensure_ascii=False, sort_keys=True, indent=2)
