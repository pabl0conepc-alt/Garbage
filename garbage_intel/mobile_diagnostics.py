"""Offline analysis of mobile artifacts supplied by the device owner (G-0304..G-0325).

This module is deliberately self-contained: it uses only the Python standard
library, performs no network access, never installs or executes an application,
never bypasses encryption and never writes back to a device or backup.  Inputs
are text dumps, archives and SQLite indexes that the owner or administrator
already handed to the operator.

Every helper returns a plain ``dict`` with **technical device metadata only**:
package names, version strings, permission names, build fingerprints, hashes,
counts and statuses.  Personal records, messages, contacts, coordinates,
account identifiers and private file contents are not read or returned.  Values
that could carry such data are replaced by ``[redacted]``; file paths are never
copied into a result.  Archives are opened read-only and their members are
indexed from headers only.

The 22 helpers map one-to-one to catalogue IDs:G-0304 manifest comparison,
G-0305 static manifest parsing, G-0306 dangerous permissions, G-0307 split APK
grouping, G-0308/G-0309 Android backup validation and indexing, G-0310 update
logs, G-0311/G-0312 crash reports, G-0313 security logs, G-0314 certificate
inventory, G-0315 work profiles, G-0316 permission snapshots, G-0317 bootloader
state, G-0318/G-0319 OTA packages, G-0320 sysdiagnose, G-0321 iOS analytics,
G-0322..G-0325 iOS local backups.
"""

from __future__ import annotations

import hashlib
import io
import json
import plistlib
import re
import sqlite3
import tarfile
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree as ET
from zipfile import BadZipFile, ZipFile

from .errors import ValidationError

# Hard bounds: a hostile dump must not create an unbounded result or exhaust
# memory.  Exceeding a limit never raises an exception with the input text.
MAX_TEXT_CHARS = 2_000_000
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
MAX_PLIST_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_ITEMS = 2000
MAX_ELEMENTS = 5000
MAX_VALUE = 300
MAX_LINES = 5000
REDACTED = "[redacted]"

_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")
_PERMISSION = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_TOKEN = re.compile(r"^[@A-Za-z0-9][A-Za-z0-9._/:+@=-]{0,199}$")
_FINGERPRINT = re.compile(r"^[A-Za-z0-9._/+:=-]{1,200}$")
_HEX256 = re.compile(r"^[0-9A-Fa-f]{64}$")
_MODEL = re.compile(r"^(?:iPhone|iPad|iPod|AppleTV)\d+,\d+$")
_DOMAIN = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_COORD = re.compile(r"-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}")
_PHONE = re.compile(r"(?<!\d)(?:\+?\d[\d .()\-]{8,}\d)(?!\d)")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_HOME = re.compile(r"(?:/(?:Users|home)/[^/\s]+|C:\\\\Users\\\\[^\\\s]+)", re.IGNORECASE)
_LONG_DIGITS = re.compile(r"\b\d{12,19}\b")

# Android permissions in the "dangerous" protection group.  This is a static
# technical list from the platform, not a judgement about the device owner.
_DANGEROUS = frozenset(
    "android.permission." + name
    for name in (
        "READ_CALENDAR", "WRITE_CALENDAR", "READ_CONTACTS", "WRITE_CONTACTS",
        "GET_ACCOUNTS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO", "CAMERA",
        "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE",
        "ANSWER_PHONE_CALLS", "READ_CALL_LOG", "WRITE_CALL_LOG",
        "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS",
        "ACCEPT_HANDOVER", "BODY_SENSORS", "BODY_SENSORS_BACKGROUND",
        "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "WRITE_SMS",
        "RECEIVE_WAP_PUSH", "RECEIVE_MMS", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "ACCESS_MEDIA_LOCATION",
        "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
        "READ_MEDIA_VISUAL_USER_SELECTED", "POST_NOTIFICATIONS",
        "ACTIVITY_RECOGNITION", "NEARBY_DEVICES", "BLUETOOTH_CONNECT",
        "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE",
    )
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if len(value) > MAX_TEXT_CHARS:
        raise ValidationError(f"{field} is too large")
    return value


def _bounded(value: object, limit: int = MAX_VALUE) -> str:
    text = str(value).strip()
    return text if len(text) <= limit else text[:limit] + " [truncated]"


def _scrub(value: object, limit: int = MAX_VALUE) -> str:
    """Remove person/location-shaped fragments from a technical value."""
    text = _bounded(value, limit)
    for pattern in (_EMAIL, _COORD, _PHONE, _IPV4, _MAC, _HOME, _LONG_DIGITS):
        text = pattern.sub(REDACTED, text)
    return text


def _token(value: object) -> str | None:
    text = str(value).strip()
    return text if _TOKEN.fullmatch(text) else REDACTED


def _basename(name: object) -> str | None:
    if not isinstance(name, str) or not name or len(name) > 255:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return None
    if "/" in name or "\\" in name or ":" in name:
        return None
    cleaned = name.strip()
    if not cleaned or cleaned in (".", "..") or cleaned.startswith("."):
        return None
    return cleaned


def _member_name(name: object) -> tuple[str, str | None]:
    """Normalize an archive member name; reject anything that can escape."""
    if not isinstance(name, str) or not name or len(name) > 4096:
        return "", "invalid name"
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return "", "control character"
    if re.match(r"^[A-Za-z]:", name) or name.startswith(("/", "\\")):
        return "", "absolute path"
    parts = [part for part in re.split(r"[\\/]+", name) if part]
    if not parts or ".." in parts or any(not part.strip(". ") for part in parts):
        return "", "unsafe path"
    return "/".join(parts), None


def _area(name: str) -> str:
    first = name.split("/", 1)[0]
    return first if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,40}", first) else "other"


def _category(name: str) -> str:
    suffix = Path(name).suffix.lower().lstrip(".")
    return suffix if suffix in {"db", "xml", "json", "plist", "pref", "bin", "log"} else "other"


def _read_source(source: object, field: str, *, suffixes: tuple[str, ...] = ()) -> bytes:
    if isinstance(source, Path) or (
        isinstance(source, str) and "\n" not in source and "<" not in source
        and len(source) < 4096 and Path(source).suffix.lower() in suffixes
        and Path(source).is_file()
    ):
        path = Path(source)
        if not path.is_file():
            raise ValidationError(f"{field} is not a file")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValidationError(f"{field} is too large")
        return path.read_bytes()
    if isinstance(source, bytes):
        data = source
    elif isinstance(source, str):
        data = source.encode("utf-8")
    else:
        raise ValidationError(f"{field} must be text, bytes or a path")
    if len(data) > MAX_TEXT_CHARS:
        raise ValidationError(f"{field} is too large")
    return data


def _decode(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _json_lines(text: str) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip() or len(values) >= MAX_ITEMS:
            continue
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict):
            values.append(item)
    return values


def _permission_set(value: object) -> set[str]:
    if isinstance(value, dict):
        items = value.get("permissions") or value.get("declared") or []
    elif isinstance(value, str):
        items = re.findall(r"[\w.]+", value)
    elif isinstance(value, Iterable):
        items = list(value)
    else:
        return set()
    result: set[str] = set()
    for item in items[:MAX_ITEMS] if isinstance(items, list) else items:
        if isinstance(item, dict):
            item = item.get("name", "")
        if isinstance(item, str) and _PERMISSION.fullmatch(item.strip()):
            result.add(item.strip())
    return result


# ---------------------------------------------------------------------------
# G-0305: static AndroidManifest.xml parsing
# ---------------------------------------------------------------------------

def _attribute(element: ET.Element, name: str) -> str | None:
    for key, value in element.attrib.items():
        if key.split("}")[-1] == name:
            return value
    return None


def _local_tag(element: ET.Element) -> str:
    return element.tag.split("}")[-1] if isinstance(element.tag, str) else ""


def _manifest_document(source: object) -> tuple[str, bytes | None]:
    """Return (kind, raw XML).  ``kind`` is 'xml', 'binary_axml' or 'apk'."""
    if isinstance(source, Path) or (
        isinstance(source, str) and "\n" not in source and "<" not in source
        and len(source) < 4096 and Path(source).suffix.lower() in (".xml", ".apk")
        and Path(source).is_file()
    ):
        path = Path(source)
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValidationError("manifest file is too large")
        if path.suffix.lower() == ".apk":
            try:
                with ZipFile(path) as archive:
                    info = archive.getinfo("AndroidManifest.xml")
                    if info.file_size > MAX_FILE_BYTES:
                        raise ValidationError("manifest member is too large")
                    return "apk", archive.read(info)
            except (OSError, BadZipFile, KeyError, ValueError):
                raise ValidationError("cannot read AndroidManifest.xml from APK") from None
        return "xml", path.read_bytes()
    data = _read_source(source, "source")
    return "xml", data


def parse_android_manifest(source: object) -> dict[str, Any]:
    """Read ``AndroidManifest.xml`` statically; never install or run the APK.

    ``source`` may be XML text, bytes, a path to an XML file, or a path to an
    APK (the central directory is read and the manifest member is parsed in
    memory).  Binary AXML is detected and reported as unsupported: this module
    does not guess its contents.

    Returns technical fields only: ``package``, ``version_code``,
    ``version_name``, ``sdk``, ``permissions``, ``features``, ``components``,
    ``application``, ``format``, ``supported``, ``element_count`` and
    ``truncated``.
    """
    kind, data = _manifest_document(source)
    result: dict[str, Any] = {
        "format": kind,
        "supported": True,
        "package": None,
        "version_code": None,
        "version_name": None,
        "sdk": {"min": None, "target": None, "compile": None},
        "permissions": [],
        "features": [],
        "components": {},
        "application": {},
        "element_count": 0,
        "truncated": False,
        "unsupported_reason": None,
    }
    if data.startswith(b"\x03\x00\x08\x00"):
        result.update(
            format="binary_axml",
            supported=False,
            unsupported_reason="binary AXML requires an external decoder; nothing was parsed",
        )
        return result

    text = _decode(data)
    if "<!DOCTYPE" in text.upper():
        raise ValidationError("DOCTYPE declarations are not accepted")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise ValidationError("cannot parse AndroidManifest.xml") from None

    def add(target: list[str], value: str | None, pattern: re.Pattern[str]) -> None:
        if value is None:
            return
        clean = value.strip()
        if pattern.fullmatch(clean) and clean not in target and len(target) < MAX_ITEMS:
            target.append(clean)

    count = 0
    for element in root.iter():
        count += 1
        if count > MAX_ELEMENTS:
            result["truncated"] = True
            break
        tag = _local_tag(element)
        if tag == "manifest":
            package = _attribute(element, "package")
            if package and _PACKAGE.fullmatch(package.strip()):
                result["package"] = package.strip()
            for key, field in (("versionCode", "version_code"), ("versionName", "version_name")):
                value = _attribute(element, key)
                if value is None:
                    value = element.attrib.get(_ANDROID_NS + key)
                if value is None:
                    continue
                if field == "version_code":
                    digits = re.search(r"\d+", value)
                    result[field] = int(digits.group()) if digits else None
                else:
                    result[field] = _token(value)
        elif tag == "uses-sdk":
            for key, field in (("minSdkVersion", "min"), ("targetSdkVersion", "target"),
                               ("compileSdkVersion", "compile")):
                value = _attribute(element, key) or element.attrib.get(_ANDROID_NS + key)
                if value and value.strip().isdigit():
                    result["sdk"][field] = int(value.strip())
        elif tag == "uses-permission":
            add(result["permissions"], _attribute(element, "name"), _PERMISSION)
        elif tag == "uses-feature":
            add(result["features"], _attribute(element, "name"), _TOKEN)
        elif tag in ("activity", "service", "receiver", "provider"):
            target = result["components"].setdefault(tag, [])
            add(target, _attribute(element, "name"), _PACKAGE)
        elif tag == "application":
            for key, field in (("debuggable", "debuggable"), ("allowBackup", "allow_backup"),
                               ("testOnly", "test_only"), ("usesCleartextTraffic", "cleartext")):
                value = _attribute(element, key) or element.attrib.get(_ANDROID_NS + key)
                if value is not None:
                    result["application"][field] = value.strip().lower() in ("true", "1")
            config = _attribute(element, "networkSecurityConfig")
            if config is not None:
                result["application"]["network_security_config"] = _token(config)

    result["element_count"] = count
    return result


# ---------------------------------------------------------------------------
# G-0304: compare APK manifests with owner-supplied package metadata
# ---------------------------------------------------------------------------

_COMPARE_FIELDS = ("version_code", "version_name", "min_sdk", "target_sdk", "permissions")


def _as_manifest(value: object) -> dict[str, Any]:
    if isinstance(value, dict) and "format" in value and "supported" in value:
        return value
    return parse_android_manifest(value)


def compare_apk_manifests(manifests: object, reference: object) -> dict[str, Any]:
    """Compare parsed APK manifests with known package metadata.

    ``reference`` is supplied by the owner/administrator: a mapping
    ``{package: {field: value}}`` or a list of such mappings with a ``package``
    key.  Only the whitelisted fields ``version_code``, ``version_name``,
    ``min_sdk``, ``target_sdk`` and ``permissions`` are compared; a field that
    is absent or ``None`` in the reference is ignored.  Permission sets are
    compared as sets, so order is irrelevant.

    Returns ``compared``, ``matches``, ``mismatches``, ``missing_reference``,
    ``missing_manifests``, ``duplicates`` and ``truncated``.
    """
    if isinstance(manifests, (dict, str, bytes, Path)):
        manifests = [manifests]
    if not isinstance(manifests, (list, tuple)):
        raise ValidationError("manifests must be a manifest or a list of manifests")
    if isinstance(reference, dict) and "package" not in reference:
        known = {str(key): value for key, value in reference.items()}
    elif isinstance(reference, (list, tuple)):
        known = {}
        for item in reference:
            if isinstance(item, dict) and isinstance(item.get("package"), str):
                known.setdefault(item["package"], item)
    elif isinstance(reference, dict):
        known = {str(reference["package"]): reference}
    else:
        raise ValidationError("reference must be a mapping or a list of mappings")

    seen: dict[str, dict[str, Any]] = {}
    duplicates = 0
    truncated = False
    for raw in manifests[:MAX_ITEMS]:
        manifest = _as_manifest(raw)
        package = manifest.get("package")
        if not isinstance(package, str) or not package:
            continue
        if package in seen:
            duplicates += 1
            continue
        seen[package] = manifest
    if len(manifests) > MAX_ITEMS:
        truncated = True

    def observed(manifest: dict[str, Any], field: str) -> Any:
        if field == "min_sdk":
            return manifest.get("sdk", {}).get("min")
        if field == "target_sdk":
            return manifest.get("sdk", {}).get("target")
        if field == "permissions":
            return sorted(_permission_set(manifest.get("permissions", [])))
        return manifest.get(field)

    def expected(item: dict[str, Any], field: str) -> Any:
        if field in ("min_sdk", "target_sdk"):
            sdk = item.get("sdk") or {}
            value = item.get(field, sdk.get("min" if field == "min_sdk" else "target"))
            return int(value) if str(value).isdigit() else None
        if field == "permissions":
            if item.get("permissions") is None:
                return None
            return sorted(_permission_set(item["permissions"]))
        return item.get(field)

    mismatches: list[dict[str, Any]] = []
    matches: list[str] = []
    compared = 0
    for package, manifest in seen.items():
        item = known.get(package)
        if not isinstance(item, dict):
            continue
        compared += 1
        differences: list[dict[str, Any]] = []
        for field in _COMPARE_FIELDS:
            want = expected(item, field)
            if want is None:
                continue
            have = observed(manifest, field)
            if have != want:
                differences.append({"field": field, "observed": _bounded(have), "expected": _bounded(want)})
        if differences:
            mismatches.append({"package": package, "differences": differences})
        else:
            matches.append(package)

    return {
        "compared": compared,
        "matches": matches,
        "mismatches": mismatches,
        "missing_reference": sorted(set(seen) - set(known)),
        "missing_manifests": sorted(set(known) - set(seen)),
        "duplicates": duplicates,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# G-0306: dangerous permissions, declaration versus grant
# ---------------------------------------------------------------------------

def audit_dangerous_permissions(declared: object, granted: object | None = None) -> dict[str, Any]:
    """Separate dangerous permissions *declared* in an APK from real grants.

    ``declared`` may be a permission list, a parsed manifest, parsed ``pm``
    output, or a mapping/package list of those.  ``granted`` uses the same
    shapes and may be omitted when the grant state is unknown.  Only permission
    names and counts are returned.
    """
    def pairs(value: object) -> list[tuple[str | None, set[str]]]:
        if value is None:
            return []
        if isinstance(value, dict):
            if "package" in value or "permissions" in value or "declared" in value:
                return [(_bounded(value.get("package")) if value.get("package") else None,
                         _permission_set(value))]
            return [(key, _permission_set(item)) for key, item in value.items()][:MAX_ITEMS]
        if isinstance(value, (list, tuple)):
            result: list[tuple[str | None, set[str]]] = []
            for item in value[:MAX_ITEMS]:
                if isinstance(item, dict):
                    result.append((_bounded(item.get("package")) if item.get("package") else None,
                                   _permission_set(item)))
                elif isinstance(item, str):
                    result.append((None, _permission_set(item)))
            return result
        return [(None, _permission_set(value))]

    declared_pairs = pairs(declared)
    granted_pairs = pairs(granted)
    other_declared: set[str] = set()
    if declared_pairs and all(name is None for name, _ in declared_pairs) and len(declared_pairs) == 1:
        declared_set = declared_pairs[0][1]
        granted_set = set().union(*(perms for _, perms in granted_pairs)) if granted_pairs else set()
        declared_pairs = [(None, declared_set)]
        granted_map: dict[str | None, set[str]] = {None: granted_set}
    else:
        granted_map = {}
        for name, perms in granted_pairs:
            granted_map.setdefault(name, set()).update(perms)
        if None in granted_map and len(granted_map) > 1:
            common = granted_map.pop(None)
            for perms in granted_map.values():
                perms.update(common)

    packages: list[dict[str, Any]] = []
    for name, perms in declared_pairs:
        dangerous = perms & _DANGEROUS
        actual = granted_map.get(name, set()) & _DANGEROUS if granted is not None else set()
        packages.append(
            {
                "package": name,
                "dangerous_declared": sorted(dangerous),
                "dangerous_granted": sorted(actual),
                "declared_not_granted": sorted(dangerous - actual),
                "granted_without_declaration": sorted(actual - perms),
                "grant_state_known": granted is not None,
            }
        )

    for _, perms in declared_pairs:
        other_declared.update(perms - _DANGEROUS)

    return {
        "packages": packages,
        "package_count": len(packages),
        "dangerous_declared_count": sum(len(p["dangerous_declared"]) for p in packages),
        "dangerous_granted_count": sum(len(p["dangerous_granted"]) for p in packages),
        "other_declared_permissions": sorted(other_declared)[:50],
        "truncated": len(packages) >= MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0307: split APK grouping
# ---------------------------------------------------------------------------

_SPLIT_NAME = re.compile(r"^(?:split[_-]?|config[._-])(?P<label>[A-Za-z0-9._-]{1,80})\.apk$", re.IGNORECASE)


def group_split_apks(entries: object) -> dict[str, Any]:
    """Group split APK components by package identifier.

    Each entry is a mapping with ``name`` (file name), optional ``package``,
    optional ``manifest`` (parsed or raw) and optional ``size``/``sha256``.
    Nothing is installed and no archive is extracted.  Only file names are
    inspected; results never contain paths.
    """
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, (list, tuple)):
        raise ValidationError("entries must be a list of APK descriptions")
    groups: dict[str, dict[str, Any]] = {}
    unclassified: list[dict[str, str]] = []
    rejected: list[dict[str, str]] = []
    truncated = False

    for entry in entries[:MAX_ITEMS]:
        if not isinstance(entry, dict):
            rejected.append({"reason": "entry is not a mapping"})
            continue
        name = _basename(entry.get("name"))
        if name is None:
            rejected.append({"reason": "invalid file name"})
            continue
        manifest = _as_manifest(entry["manifest"]) if entry.get("manifest") is not None else None
        package = entry.get("package") or (manifest or {}).get("package")
        if not isinstance(package, str) or not _PACKAGE.fullmatch(package):
            unclassified.append({"name": name, "reason": "package not declared"})
            continue
        group = groups.setdefault(
            package, {"package": package, "base": None, "splits": [], "split_count": 0, "warnings": []}
        )
        split = _SPLIT_NAME.fullmatch(name)
        item = {
            "name": name,
            "split_name": split.group("label") if split else None,
            "size": int(entry["size"]) if str(entry.get("size", "")).isdigit() else None,
            "sha256": entry.get("sha256") if isinstance(entry.get("sha256"), str)
            and _HEX256.fullmatch(entry["sha256"].strip()) else None,
        }
        if split:
            group["splits"].append(item)
            group["split_count"] += 1
        elif group["base"] is None and (name.lower() == "base.apk" or not group["splits"]):
            group["base"] = name
        else:
            group["warnings"].append("additional unsplit APK")
    if len(entries) > MAX_ITEMS:
        truncated = True

    return {
        "groups": [groups[key] for key in sorted(groups)],
        "group_count": len(groups),
        "split_groups": sum(1 for group in groups.values() if group["split_count"]),
        "unclassified": unclassified,
        "rejected": rejected,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# G-0308 / G-0309: Android backup validation and indexing
# ---------------------------------------------------------------------------

def _read_backup(path: object) -> dict[str, Any]:
    """Validate an owner-exported ``.ab``/``.tar`` backup without extracting it."""
    if not isinstance(path, (str, Path)):
        raise ValidationError("path must be a path")
    target = Path(path)
    if not target.is_file():
        raise ValidationError("backup file not found")
    size = target.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValidationError("backup file is too large")

    result: dict[str, Any] = {
        "source": target.name,
        "format": "unsupported",
        "version": None,
        "compressed": False,
        "encrypted": False,
        "sha256": None,
        "size": size,
        "header_valid": False,
        "integrity": "unsupported",
        "entries": [],
        "issues": [],
        "truncated_entries": False,
        "supported": False,
    }
    header: list[bytes] = []
    decompressor: zlib.decompressobj | None = None
    payload = bytearray()
    payload_truncated = False
    digest = hashlib.sha256()

    with open(target, "rb") as handle:
        first = handle.readline(128)
        header.append(first)
        if first.rstrip(b"\r\n") == b"ANDROID BACKUP":
            result.update(format="android_ab", header_valid=True, supported=True)
            version_raw = handle.readline(64)
            compressed_raw = handle.readline(64)
            encryption_raw = handle.readline(64)
            header.extend((version_raw, compressed_raw, encryption_raw))
            version = version_raw.strip()
            compressed = compressed_raw.strip()
            encryption = encryption_raw.strip()
            if version.isdigit() and 1 <= int(version) <= 5:
                result["version"] = int(version)
            else:
                result["issues"].append("invalid backup version")
            result["compressed"] = compressed == b"1"
            result["encrypted"] = encryption not in (b"0", b"")
            if result["compressed"] and not result["encrypted"]:
                decompressor = zlib.decompressobj()
        else:
            handle.seek(0)
            header = []
            digest = hashlib.sha256()
            if target.suffix.lower() == ".tar":
                result.update(format="tar", header_valid=True, supported=True)
            else:
                result["issues"].append("unrecognized backup header")

        for line in header:
            digest.update(line)
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            if result["encrypted"] or not result["supported"]:
                continue
            if payload_truncated:
                continue
            if decompressor is not None:
                room = MAX_PAYLOAD_BYTES - len(payload) + 1
                out = decompressor.decompress(chunk, max(1, room))
                payload.extend(out[: max(0, MAX_PAYLOAD_BYTES - len(payload))])
                if len(out) > room or decompressor.unconsumed_tail:
                    payload_truncated = True
            else:
                room = MAX_PAYLOAD_BYTES - len(payload)
                if len(chunk) > room:
                    payload.extend(chunk[:room])
                    payload_truncated = True
                else:
                    payload.extend(chunk)

    result["sha256"] = digest.hexdigest()
    if result["encrypted"]:
        result["integrity"] = "encrypted_not_checked"
        return result
    if not result["supported"]:
        return result
    if payload_truncated:
        result["issues"].append("payload size limit reached")
        result["integrity"] = "partially_checked"
    if not payload:
        result["issues"].append("empty payload")
        result["integrity"] = "invalid"
        return result
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            for member in archive:
                if len(result["entries"]) >= MAX_ENTRIES:
                    result["truncated_entries"] = True
                    break
                path_name, reason = _member_name(member.name)
                if reason is not None:
                    if len(result["issues"]) < 20:
                        result["issues"].append("unsafe member name rejected")
                    continue
                result["entries"].append(
                    {
                        "path": path_name,
                        "size": max(0, int(member.size)),
                        "is_dir": member.isdir(),
                        "area": _area(path_name),
                        "type": _category(path_name),
                    }
                )
    except (tarfile.TarError, OSError, EOFError, ValueError):
        result["issues"].append("payload is not a complete tar archive")
        result["integrity"] = "invalid"
        return result
    if result["integrity"] == "unsupported" or result["integrity"] == "partially_checked":
        if result["integrity"] == "unsupported":
            result["integrity"] = "ok"
    return result


def validate_android_backup(path: str | Path) -> dict[str, Any]:
    """Check the header, hash and tar structure of an Android backup.

    Encrypted exports are reported as ``encrypted_not_checked``: this module
    never tries to recover a key or decrypt content.  Results contain counts,
    hashes and statuses only -- no member paths and no file bytes.
    """
    data = _read_backup(path)
    entries = data["entries"]
    return {
        "source": data["source"],
        "format": data["format"],
        "version": data["version"],
        "compressed": data["compressed"],
        "encrypted": data["encrypted"],
        "sha256": data["sha256"],
        "size": data["size"],
        "header_valid": data["header_valid"],
        "integrity": data["integrity"],
        "supported": data["supported"],
        "entry_count": len(entries),
        "file_count": sum(1 for item in entries if not item["is_dir"]),
        "directory_count": sum(1 for item in entries if item["is_dir"]),
        "total_bytes": sum(item["size"] for item in entries),
        "issues": data["issues"],
        "truncated": data["truncated_entries"],
    }


def inspect_android_backup(path: str | Path) -> dict[str, Any]:
    """Index an exported Android backup by technical area and file type.

    Only archive headers are read.  Private file names are not copied to the
    result: each member contributes a bounded ``area`` and a file-type bucket,
    and encrypted backups yield an empty index with ``unexamined=True``.
    """
    data = _read_backup(path)
    entries = data["entries"]
    areas: dict[str, int] = {}
    types: dict[str, int] = {}
    for item in entries:
        areas[item["area"]] = areas.get(item["area"], 0) + 1
        types[item["type"]] = types.get(item["type"], 0) + 1
    return {
        "source": data["source"],
        "format": data["format"],
        "encrypted": data["encrypted"],
        "sha256": data["sha256"],
        "formats_supported": ["ab_unencrypted", "ab_compressed", "tar"],
        "unexamined": data["encrypted"] or not data["supported"] or not entries,
        "entry_count": len(entries),
        "total_bytes": sum(item["size"] for item in entries),
        "entries_by_area": dict(sorted(areas.items())),
        "entries_by_type": dict(sorted(types.items())),
        "issues": data["issues"],
        "truncated": data["truncated_entries"],
    }


# ---------------------------------------------------------------------------
# G-0310: Android system update logs
# ---------------------------------------------------------------------------

_UPDATE_LINE = re.compile(r"update_engine|UpdateEngine|\bOTA\b|otapackage|system_update", re.IGNORECASE)
_UPDATE_VERSION = re.compile(
    r"\b(?:build|version|incremental|fingerprint)\b\s*[:=]\s*([A-Za-z0-9._/+:=-]{1,120})", re.IGNORECASE
)
_UPDATE_SLOT = re.compile(r"\b(?:slot|partition)\s*[:=]\s*([ab])\b", re.IGNORECASE)
_UPDATE_CODE = re.compile(r"\b(?:error|status)\s*(?:code)?\s*[:=]\s*(-?\d{1,6})", re.IGNORECASE)
_UPDATE_EVENTS = (
    ("success", re.compile(r"update successfully applied|update installed|successfully flashed|ota complete", re.I)),
    ("finalize", re.compile(r"\bfinaliz(?:e|ing|ed)\b", re.I)),
    ("reboot", re.compile(r"reboot(?:ing)? (?:now|after|pending)|\bshutdown\b", re.I)),
    ("verification", re.compile(r"verif(?:y|ying|ied)|checking for update", re.I)),
    ("download", re.compile(r"download(?:ing|ed)?|fetching payload", re.I)),
    ("error", re.compile(r"\berror\b|\bfailed\b|\bfailure\b", re.I)),
)


def parse_android_update_log(text: str) -> dict[str, Any]:
    """Interpret an owner-supplied Android OTA/update_engine log.

    Only lines mentioning an update component are examined.  The result has
    ``events`` (``index``, ``event``, ``detail`` -- scrubbed and bounded),
    ``status``, ``versions``, ``slots``, ``error_codes``, ``line_count``,
    ``unrecognized_lines`` and ``truncated``.
    """
    text = _text(text, "text")
    events: list[dict[str, Any]] = []
    versions: list[str] = []
    slots: list[str] = []
    codes: list[int] = []
    unrecognized = 0
    status = "unknown"
    lines = text.splitlines()

    for index, line in enumerate(lines[:MAX_LINES]):
        if not _UPDATE_LINE.search(line):
            continue
        detail = _scrub(line.strip())
        event = "other"
        for label, pattern in _UPDATE_EVENTS:
            if pattern.search(line):
                event = label
                break
        if event in ("success", "error", "finalize", "reboot"):
            status = event
        for match in _UPDATE_VERSION.finditer(line):
            value = match.group(1)
            if value not in versions and len(versions) < MAX_ITEMS:
                versions.append(_bounded(value, 120))
        for match in _UPDATE_SLOT.finditer(line):
            if match.group(1) not in slots:
                slots.append(match.group(1))
        for match in _UPDATE_CODE.finditer(line):
            code = int(match.group(1))
            if code not in codes and len(codes) < MAX_ITEMS:
                codes.append(code)
        if event != "other" or versions or slots or codes:
            if len(events) < MAX_ITEMS:
                events.append({"index": index, "event": event, "detail": detail})
        else:
            unrecognized += 1

    return {
        "events": events,
        "event_count": len(events),
        "status": status,
        "versions": versions,
        "slots": slots,
        "error_codes": codes,
        "line_count": min(len(lines), MAX_LINES),
        "unrecognized_lines": unrecognized,
        "truncated": len(lines) > MAX_LINES or len(events) >= MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0311 / G-0312: ANR, tombstones and crash grouping
# ---------------------------------------------------------------------------

_ANR_REASON = re.compile(r"^\s*(?:Reason|ANR reason)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_TOMB_SIGNAL = re.compile(r"\bsignal\s+\d+\s*\(([^)]{1,60})\)", re.IGNORECASE)
_CAUSE = re.compile(r"^\s*(?:Cause|reason)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_PROCESS = re.compile(r"^\s*(?:Cmd line|Process)\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_FINGERPRINT_LINE = re.compile(
    r"(?:Build[ /]?fingerprint|fingerprint)\s*[:=]\s*'?([A-Za-z0-9._/+:=-]{1,200})'?", re.IGNORECASE
)
_VERSION_LINE = re.compile(r"\bversionName\s*[:=]\s*([A-Za-z0-9._+:-]{1,80})", re.IGNORECASE)
_FRAME = re.compile(r"^\s*#\d+\s+(?:pc\s+)?[0-9a-fA-Fx]+\s+(\S+)", re.MULTILINE)


def parse_android_crash_report(text: str) -> dict[str, Any]:
    """Parse an exported ANR or tombstone into technical crash metadata.

    Returns ``kind``, ``reason``, ``process`` (only when it is a package name),
    ``fingerprint``, ``app_version``, ``frames`` (symbol names only),
    ``line_count``, ``truncated`` and ``redacted_count``.  Narrative text is
    never copied into the result.
    """
    text = _text(text, "text")
    lines = text.splitlines()
    lowered = text.lower()
    if "tombstone" in lowered or "backtrace:" in lowered or re.search(r"signal \d+ \(", text):
        kind = "tombstone"
    elif "anr" in lowered[:2000] or "cmd line:" in lowered[:2000]:
        kind = "anr"
    else:
        kind = "unknown"

    reason = ""
    patterns = (_TOMB_SIGNAL, _CAUSE, _ANR_REASON) if kind == "tombstone" else (_ANR_REASON, _CAUSE, _TOMB_SIGNAL)
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            reason = _bounded(match.group(1).strip("'\" "), 160)
            break

    process = None
    match = _PROCESS.search(text)
    if match:
        candidate = _basename(match.group(1)) or ""
        process = candidate if _PACKAGE.fullmatch(candidate) else REDACTED

    fingerprint = None
    match = _FINGERPRINT_LINE.search(text)
    if match and _FINGERPRINT.fullmatch(match.group(1)):
        fingerprint = match.group(1)

    version = None
    match = _VERSION_LINE.search(text)
    if match:
        version = _token(match.group(1))

    frames: list[str] = []
    for match in _FRAME.finditer(text):
        raw = match.group(1).split("(", 1)[0]
        symbol = re.split(r"[\\/]", raw)[-1].strip()
        if not _TOKEN.fullmatch(symbol):
            symbol = REDACTED
        if symbol not in frames and len(frames) < 40:
            frames.append(symbol)

    redacted = int(process == REDACTED) + sum(frame == REDACTED for frame in frames)
    return {
        "kind": kind,
        "reason": _scrub(reason, 160) if reason else None,
        "process": process,
        "fingerprint": fingerprint,
        "app_version": version,
        "frames": frames,
        "line_count": min(len(lines), MAX_LINES),
        "truncated": len(lines) > MAX_LINES,
        "redacted_count": redacted,
    }


def group_crashes(reports: object) -> dict[str, Any]:
    """Group Android crash reports by build fingerprint and application version."""
    if isinstance(reports, (str, dict)):
        reports = [reports]
    if not isinstance(reports, (list, tuple)):
        raise ValidationError("reports must be a crash report or a list of reports")
    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    ungrouped = 0
    for raw in reports[:MAX_ITEMS]:
        report = parse_android_crash_report(raw) if isinstance(raw, str) else raw
        if not isinstance(report, dict):
            ungrouped += 1
            continue
        fingerprint = report.get("fingerprint") if isinstance(report.get("fingerprint"), str) else "unknown"
        version = report.get("app_version") if isinstance(report.get("app_version"), str) else "unknown"
        key = (_bounded(fingerprint, 120), _bounded(version, 80))
        bucket = buckets.setdefault(
            key,
            {"fingerprint": key[0], "app_version": key[1], "count": 0, "kinds": {}, "reasons": []},
        )
        bucket["count"] += 1
        kind = report.get("kind") if isinstance(report.get("kind"), str) else "unknown"
        bucket["kinds"][kind] = bucket["kinds"].get(kind, 0) + 1
        reason = report.get("reason")
        if isinstance(reason, str) and reason and reason not in bucket["reasons"] and len(bucket["reasons"]) < 20:
            bucket["reasons"].append(reason)

    groups = sorted(buckets.values(), key=lambda item: (-item["count"], item["fingerprint"]))[:MAX_ITEMS]
    return {
        "groups": groups,
        "group_count": len(groups),
        "report_count": sum(item["count"] for item in groups),
        "ungrouped": ungrouped,
        "truncated": len(reports) > MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0313: Android security log (logcat)
# ---------------------------------------------------------------------------

_LOGCAT = re.compile(
    r"^(?P<date>\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<uid>\d+)\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<tag>[A-Za-z][\w./-]{0,40})\s*:\s*(?P<message>.*)$"
)
_SECURITY_TAGS = frozenset(
    {"auditd", "avc", "selinux", "kernel", "update_engine", "devicepolicy", "deviceadmin",
     "keystore", "keychain", "packagemanager", "activitymanager", "zygote", "init",
     "system_server", "netd", "vold", "installd", "locksettings"}
)
_SECURITY_EVENTS = (
    ("denied", re.compile(r"\bdenied\b|\bdenial\b", re.IGNORECASE)),
    ("policy", re.compile(r"\bpolicy\b|\badmin\b|\bmanaged\b", re.IGNORECASE)),
    ("package", re.compile(r"\binstall\b|\buninstall\b|\bpackage\b", re.IGNORECASE)),
    ("credential", re.compile(r"\bkey(?:store|chain)?\b|\bpassword\b|\bunlock\b", re.IGNORECASE)),
    ("mount", re.compile(r"\bmount\b|\bvolume\b|\bencrypted\b", re.IGNORECASE)),
)


def parse_security_log(text: str) -> dict[str, Any]:
    """Index an authorized Android security-log collection.

    Only technical logcat tags are accepted.  Messages are scrubbed and
    bounded; account, location and identifier-shaped fragments become
    ``[redacted]``.  Returns ``events``, ``event_counts``, ``skipped_tags``,
    ``redacted_count``, ``line_count`` and ``truncated``.
    """
    text = _text(text, "text")
    events: list[dict[str, Any]] = []
    skipped: dict[str, int] = {}
    redacted = 0
    lines = text.splitlines()

    for line in lines[:MAX_LINES]:
        match = _LOGCAT.match(line)
        if match is None:
            continue
        tag = match.group("tag")
        if tag.lower() not in _SECURITY_TAGS:
            skipped[tag] = skipped.get(tag, 0) + 1
            continue
        message = match.group("message")
        detail = _scrub(message, 240)
        redacted += detail.count(REDACTED)
        event_type = "other"
        for label, pattern in _SECURITY_EVENTS:
            if pattern.search(message):
                event_type = label
                break
        if len(events) < MAX_ITEMS:
            events.append(
                {
                    "timestamp": match.group("date") + " " + match.group("time"),
                    "uid": int(match.group("uid")),
                    "pid": int(match.group("pid")),
                    "tag": tag,
                    "event_type": event_type,
                    "detail": detail,
                }
            )

    counts: dict[str, int] = {}
    for event in events:
        counts[event["event_type"]] = counts.get(event["event_type"], 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "event_counts": dict(sorted(counts.items())),
        "skipped_tags": dict(sorted(skipped.items())),
        "redacted_count": redacted,
        "line_count": min(len(lines), MAX_LINES),
        "truncated": len(lines) > MAX_LINES or len(events) >= MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0314: certificate inventory without private keys
# ---------------------------------------------------------------------------

_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----")
_PEM_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]{1,30} )?PRIVATE KEY-----")
# Distinct name: the crash-report parser already owns ``_FINGERPRINT_LINE``.
# Reusing that name here silently shadowed the build-fingerprint pattern and
# made ``parse_android_crash_report`` always return ``fingerprint=None``.
_CERT_FINGERPRINT_LINE = re.compile(
    r"\b(?:SHA-?256|SHA-?1|SHA1|fingerprint)\b\s*[:=]?\s*([0-9A-Fa-f: ]{16,160})", re.IGNORECASE
)
_VALIDITY_LINE = re.compile(r"\bValid (?:from|until)\s*[:\s]\s*([A-Za-z0-9 :,+/-]{4,80})", re.IGNORECASE)
_ALGORITHM_LINE = re.compile(r"Signature algorithm name\s*[:=]\s*([A-Za-z0-9_.-]{2,60})", re.IGNORECASE)


def audit_certificate_inventory(text: str) -> dict[str, Any]:
    """Inventory certificates from an owner-supplied dump, never keys.

    PEM private-key blocks are counted and discarded; subjects, owners and
    aliases (which can name people) are never captured.  Returns only counts,
    hexadecimal fingerprints, validity strings and algorithm names.
    """
    text = _text(text, "text")
    fingerprints: list[str] = []
    validity: list[str] = []
    algorithms: dict[str, int] = {}
    for match in _CERT_FINGERPRINT_LINE.finditer(text):
        hex_value = re.sub(r"[^0-9A-Fa-f]", "", match.group(1))
        if len(hex_value) >= 16 and hex_value not in fingerprints and len(fingerprints) < MAX_ITEMS:
            fingerprints.append(hex_value[:128])
    for match in _VALIDITY_LINE.finditer(text):
        value = _bounded(match.group(1), 80)
        if value not in validity and len(validity) < MAX_ITEMS:
            validity.append(value)
    for match in _ALGORITHM_LINE.finditer(text):
        name = match.group(1)
        algorithms[name] = algorithms.get(name, 0) + 1

    return {
        "certificate_blocks": len(_PEM_CERT.findall(text)),
        "private_key_blocks_ignored": len(_PEM_KEY.findall(text)),
        "fingerprints": fingerprints,
        "fingerprint_count": len(fingerprints),
        "validity": validity,
        "algorithms": dict(sorted(algorithms.items())),
        "truncated": len(text) > MAX_TEXT_CHARS,
    }


# ---------------------------------------------------------------------------
# G-0315: Android work-profile metadata and policies
# ---------------------------------------------------------------------------

_WORK_KEY = re.compile(
    r"(?:user|profile)[_-]?id|owner|component|policy|password|passcode|lock|screen|"
    r"disallow|allow|require|encrypt|install|camera|airdrop|screenshot|backup|usb|"
    r"debug|manage|max_|min_|timeout|managed", re.IGNORECASE
)
_KV = re.compile(r"^\s*(?P<key>[A-Za-z][\w.-]{0,60})\s*[:=]\s*(?P<value>\S.*?)\s*$")
_COMPONENT = re.compile(r"^[A-Za-z][\w.]*(?:\.[A-Za-z0-9_]+)*/?[\w.]*$")


def parse_work_profile(text: str) -> dict[str, Any]:
    """Catalog Android work-profile metadata and applied policies.

    Only whitelisted technical policy keys are kept.  Owner names, accounts
    and free-form descriptions are discarded; component names must look like
    a package/class identifier or they are redacted.
    """
    text = _text(text, "text")
    profiles: list[dict[str, Any]] = []
    policies: dict[str, str] = {}
    ignored = 0
    redacted = 0

    for line in text.splitlines()[:MAX_LINES]:
        match = _KV.match(line)
        if match is None:
            continue
        key, value = match.group("key"), match.group("value").strip()
        lowered = key.lower()
        if not _WORK_KEY.search(lowered):
            ignored += 1
            continue
        if ("owner" in lowered and "component" not in lowered) or (
            "component" in lowered and not _COMPONENT.fullmatch(value)
        ):
            value = REDACTED  # an owner name is a person, even when it looks like a token
            redacted += 1
        else:
            value = _scrub(value, 120)
        if re.fullmatch(r"(?:true|false|yes|no|\d+|none|null)", value, re.IGNORECASE):
            policies[key.lower()] = value.lower()
        elif _TOKEN.fullmatch(value):
            policies[key.lower()] = value
        else:
            policies[key.lower()] = REDACTED
            redacted += 1

    profile_ids = re.findall(r"\b(?:userId|profileId|user|profile)\s*[:=]?\s*(\d{1,6})\b", text, re.IGNORECASE)
    for identifier in dict.fromkeys(profile_ids):
        profiles.append({"id": int(identifier), "policies": len(policies)})
    if not profiles and policies:
        profiles.append({"id": None, "policies": len(policies)})

    return {
        "profiles": profiles[:MAX_ITEMS],
        "profile_count": min(len(profiles), MAX_ITEMS),
        "policies": policies,
        "policy_count": len(policies),
        "ignored_keys": ignored,
        "redacted_count": redacted,
        "truncated": len(text.splitlines()) > MAX_LINES,
    }


# ---------------------------------------------------------------------------
# G-0316: permission snapshots
# ---------------------------------------------------------------------------

_PM_PACKAGE = re.compile(r"^package:\s*(?:[^=\s]+=)?(?P<package>[A-Za-z][\w.]*)", re.IGNORECASE)
_PM_USES = re.compile(r"uses-permission:\s*name\s*=\s*['\"]?([\w.]+)", re.IGNORECASE)
_PM_PERMISSION_LINE = re.compile(r"^\s+(?:android\.)?permission\.[A-Za-z0-9_.]+$")


def _permission_snapshot(source: object) -> dict[str, set[str]]:
    if isinstance(source, dict) and "packages" in source:
        items = source["packages"]
        return {
            str(item["package"]): _permission_set(item)
            for item in items[:MAX_ITEMS]
            if isinstance(item, dict) and item.get("package")
        }
    if isinstance(source, dict) and "permissions" in source:
        package = source.get("package")
        return {str(package) if package else "unknown": _permission_set(source)}
    if isinstance(source, str):
        snapshot: dict[str, set[str]] = {}
        current: str | None = None
        permission_mode = False
        for line in source.splitlines()[:MAX_LINES]:
            match = _PM_PACKAGE.match(line)
            if match:
                current = match.group("package")
                snapshot.setdefault(current, set())
                permission_mode = False
                continue
            match = _PM_USES.search(line)
            if match:
                if current is None:
                    snapshot["unknown"] = snapshot.get("unknown", set())
                    current = "unknown"
                snapshot[current].add(match.group(1))
                continue
            if re.match(r"^\s*(?:requested|declared|granted)?\s*permissions\s*:\s*$", line, re.IGNORECASE):
                permission_mode = current is not None
                continue
            if permission_mode and _PM_PERMISSION_LINE.match(line) and current:
                name = line.strip()
                if not name.startswith("android.permission."):
                    name = "android.permission." + name
                if _PERMISSION.fullmatch(name):
                    snapshot[current].add(name)
                continue
            if line and not line[0].isspace():
                permission_mode = False
        return snapshot
    return {}


def compare_permission_snapshots(snapshot_a: object, snapshot_b: object) -> dict[str, Any]:
    """Diff application permissions between two administrative snapshots."""
    before = _permission_snapshot(snapshot_a)
    after = _permission_snapshot(snapshot_b)
    added_packages = sorted(set(after) - set(before))
    removed_packages = sorted(set(before) - set(after))
    changes: list[dict[str, Any]] = []
    unchanged = 0
    for package in sorted(set(before) & set(after)):
        gained = sorted(after[package] - before[package])
        lost = sorted(before[package] - after[package])
        if gained or lost:
            changes.append({"package": package, "added": gained, "removed": lost})
        else:
            unchanged += 1
    return {
        "packages_added": added_packages,
        "packages_removed": removed_packages,
        "changes": changes[:MAX_ITEMS],
        "change_count": min(len(changes), MAX_ITEMS),
        "unchanged_count": unchanged,
        "truncated": len(changes) > MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0317: bootloader indicators present in the supplied report
# ---------------------------------------------------------------------------

_BOOT_INDICATORS = (
    ("verified_boot_state", re.compile(r"(?:ro\.boot\.)?verifiedbootstate\s*[:=]\s*(green|yellow|orange|red)", re.I)),
    ("flashing_locked", re.compile(r"\bflashing\s+locked\s*[:=]\s*(yes|no|true|false)\b", re.I)),
    ("bootloader_unlocked", re.compile(r"\bbootloader\s+(?:unlocked|locked)\b", re.I)),
    ("oem_unlocked", re.compile(r"\boem\s+unlock(?:ed|ing)?\s*[:=]?\s*(yes|no|true|false)?\b", re.I)),
)


def assess_bootloader_state(text: str) -> dict[str, Any]:
    """Report bootloader indicators only when explicitly present in the input.

    No state is inferred from the device model, package list or filename.
    ``state`` is ``locked``, ``unlocked``, ``conflicting`` or ``unknown``.
    """
    text = _text(text, "text")
    indicators: list[dict[str, str]] = []
    unlocked = locked = False
    for label, pattern in _BOOT_INDICATORS:
        for match in pattern.finditer(text[:MAX_TEXT_CHARS]):
            value = (match.group(1) if match.lastindex else "").lower()
            indicators.append({"indicator": label, "value": value or "present"})
            if label == "verified_boot_state":
                unlocked |= value in ("orange", "red")
                locked |= value == "green"
            elif label == "flashing_locked":
                unlocked |= value in ("no", "false")
                locked |= value in ("yes", "true")
            elif label == "bootloader_unlocked":
                word = match.group(0).lower()
                unlocked |= "unlocked" in word
                locked |= "locked" in word and "unlocked" not in word
            elif label == "oem_unlocked":
                unlocked |= value in ("yes", "true", "")
                locked |= value in ("no", "false")
            if len(indicators) >= MAX_ITEMS:
                break
        if len(indicators) >= MAX_ITEMS:
            break
    if unlocked and locked:
        state = "conflicting"
    elif unlocked:
        state = "unlocked"
    elif locked:
        state = "locked"
    else:
        state = "unknown"
    return {
        "state": state,
        "indicators": indicators,
        "indicator_count": len(indicators),
        "source_contains_indicators": bool(indicators),
    }


# ---------------------------------------------------------------------------
# G-0318 / G-0319: OTA packages and vendor manifests
# ---------------------------------------------------------------------------

_OTA_METADATA_PATH = "META-INF/com/android/metadata"
_OTA_KEYS = frozenset(
    {"ota-type", "pre-build", "post-build", "post-build-incremental", "pre-build-incremental",
     "pre-device", "post-timestamp", "fw-version", "wipe", "decremental", "split"}
)


def inspect_ota_package(path: str | Path) -> dict[str, Any]:
    """Inspect an owner-downloaded OTA ZIP without extracting or flashing it.

    Central-directory metadata and the small ``META-INF/com/android/metadata``
    member are read; the payload is never unpacked.  Returns ``source``,
    ``sha256``, ``size``, ``member_count``, ``payload``, ``metadata``,
    ``rejected``, ``warnings`` and ``truncated``.
    """
    if not isinstance(path, (str, Path)):
        raise ValidationError("path must be a path")
    target = Path(path)
    if not target.is_file():
        raise ValidationError("OTA package not found")
    size = target.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValidationError("OTA package is too large")
    digest = hashlib.sha256()
    with open(target, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)

    members: list[dict[str, Any]] = []
    metadata: dict[str, str] = {}
    rejected: list[dict[str, str]] = []
    warnings: list[str] = []
    truncated = False
    try:
        with ZipFile(target) as archive:
            infos = archive.infolist()
            for info in infos[:MAX_ENTRIES]:
                normalized, reason = _member_name(info.filename)
                if reason is not None:
                    rejected.append({"reason": reason})
                    continue
                if normalized == _OTA_METADATA_PATH:
                    if info.file_size <= MAX_PLIST_BYTES:
                        content = _decode(archive.read(info))
                        for line in content.splitlines()[:MAX_ITEMS]:
                            if "=" not in line:
                                continue
                            key, value = line.split("=", 1)
                            key, value = key.strip(), value.strip()
                            if key in _OTA_KEYS and _TOKEN.fullmatch(value):
                                metadata[key] = _bounded(value, 200)
                    else:
                        warnings.append("OTA metadata member too large")
                members.append(
                    {"name": _basename(normalized) or REDACTED,
                     "size": max(0, int(info.file_size))}
                )
            truncated = len(infos) > MAX_ENTRIES
    except (OSError, BadZipFile, ValueError):
        raise ValidationError("cannot read OTA ZIP") from None

    payload = next((item for item in members if item["name"] == "payload.bin"), None)
    return {
        "source": target.name,
        "sha256": digest.hexdigest(),
        "size": size,
        "member_count": len(members),
        "payload": payload,
        "metadata": metadata,
        "rejected": rejected,
        "warnings": warnings,
        "truncated": truncated,
    }


def _manifest_entries(manifest: object) -> tuple[list[tuple[str, str]], int]:
    """Normalize a vendor manifest to ``[(file name, sha256)]``."""
    text = ""
    document: object = None
    if isinstance(manifest, (dict, list, tuple)):
        document = manifest
    elif isinstance(manifest, (str, Path)):
        path = Path(manifest)
        if path.is_file():
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValidationError("manifest file is too large")
            text = path.read_text(encoding="utf-8", errors="replace")
        else:
            text = _text(manifest, "manifest")
        try:
            document = json.loads(text)
        except ValueError:
            document = None
    else:
        raise ValidationError("manifest must be text, a path or a mapping")
    entries: list[tuple[str, str]] = []
    invalid = 0
    if isinstance(document, dict):
        raw = document.get("files", document)
        if isinstance(raw, dict):
            pairs = list(raw.items())
        elif isinstance(raw, list):
            pairs = [(item.get("name", ""), item.get("sha256", "")) for item in raw
                     if isinstance(item, dict)]
        else:
            pairs = []
    elif isinstance(document, (list, tuple)):
        pairs = [
            (item.get("name", ""), item.get("sha256", ""))
            for item in document[:MAX_ITEMS]
            if isinstance(item, dict)
        ]
    else:
        pairs = []
        for line in text.splitlines()[:MAX_ITEMS]:
            parts = line.split()
            if len(parts) == 2:
                pairs.append((parts[1], parts[0]))
            elif "=" in line:
                name, value = line.split("=", 1)
                pairs.append((name.strip(), value.strip()))
    for name, value in pairs[:MAX_ITEMS]:
        filename = _basename(name)
        checksum = str(value).strip() if isinstance(value, (str, int)) else ""
        if filename is None or not _HEX256.fullmatch(checksum):
            invalid += 1
            continue
        entries.append((filename, checksum.lower()))
    return entries, invalid


def verify_ota_manifest(path: str | Path, manifest: object, base_dir: str | Path | None = None) -> dict[str, Any]:
    """Verify published SHA-256 values against local OTA files, offline.

    ``manifest`` is vendor-supplied JSON (``{name: sha256}``), a JSON
    ``files`` list, or ``sha256  filename`` lines.  Only bare file names under
    ``base_dir`` are accepted; traversal and symlinks are rejected.  No
    signature chain or network lookup is performed.
    """
    if not isinstance(path, (str, Path)):
        raise ValidationError("path must be a path")
    base = Path(base_dir) if base_dir is not None else Path(path).parent
    if not base.is_dir():
        raise ValidationError("base_dir is not a directory")
    resolved_base = base.resolve()
    entries, invalid = _manifest_entries(manifest)
    matched: list[str] = []
    mismatched: list[str] = []
    missing: list[str] = []
    for name, checksum in entries:
        candidate = base / name
        try:
            target = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            missing.append(name)
            continue
        if target.parent != resolved_base or candidate.is_symlink() or not target.is_file():
            missing.append(name)
            continue
        if target.stat().st_size > MAX_FILE_BYTES:
            invalid += 1
            continue
        digest = hashlib.sha256()
        with open(target, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        (matched if digest.hexdigest() == checksum else mismatched).append(name)

    return {
        "checked": len(entries),
        "matched": matched,
        "mismatched": mismatched,
        "missing": missing,
        "invalid_entries": invalid,
        "all_match": bool(entries) and not mismatched and not missing and not invalid,
        "truncated": len(entries) >= MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0320: iOS sysdiagnose index
# ---------------------------------------------------------------------------

def index_sysdiagnose(path: str | Path) -> dict[str, Any]:
    """Index an owner-supplied sysdiagnose archive by subsystem.

    ``.tar``, ``.tar.gz`` and ``.tgz`` are supported.  Only tar headers are
    read: no member is extracted and no member content is opened.  The result
    contains group names, counts and byte totals -- never member paths.
    """
    if not isinstance(path, (str, Path)):
        raise ValidationError("path must be a path")
    target = Path(path)
    if not target.is_file():
        raise ValidationError("sysdiagnose archive not found")
    if target.stat().st_size > MAX_FILE_BYTES:
        raise ValidationError("sysdiagnose archive is too large")
    groups: dict[str, dict[str, Any]] = {}
    rejected = 0
    total = 0
    truncated = False
    try:
        with tarfile.open(target, mode="r:*") as archive:
            for member in archive:
                total += 1
                if sum(group["entry_count"] for group in groups.values()) >= MAX_ENTRIES:
                    truncated = True
                    break
                normalized, reason = _member_name(member.name)
                if reason is not None:
                    rejected += 1
                    continue
                parts = normalized.split("/")
                if len(parts) > 1 and parts[0].lower().startswith("sysdiag"):
                    subsystem = _area("/".join(parts[1:]))
                else:
                    subsystem = _area(normalized)
                group = groups.setdefault(
                    subsystem, {"subsystem": subsystem, "entry_count": 0, "bytes": 0}
                )
                group["entry_count"] += 1
                group["bytes"] += max(0, int(member.size))
    except (tarfile.TarError, OSError, EOFError, ValueError):
        raise ValidationError("cannot read sysdiagnose archive") from None

    return {
        "source": target.name,
        "total_entries": total,
        "indexed_entries": sum(group["entry_count"] for group in groups.values()),
        "rejected_entries": rejected,
        "groups": [groups[key] for key in sorted(groups)],
        "group_count": len(groups),
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# G-0321: iOS analytics logs
# ---------------------------------------------------------------------------

_IPS_FIELDS = frozenset(
    {"app_name", "app_version", "build", "os_version", "bug_type", "exception_type",
     "signal", "termination_reason", "product", "slice_arch", "build_version"}
)
_PRIVATE_KEYS = frozenset(
    {"name", "email", "phone", "phonenumber", "address", "location", "latitude",
     "longitude", "coordinate", "contact", "user", "username", "account", "token",
     "secret", "password", "passcode", "ssid", "bssid", "imei", "udid", "idfa",
     "serial", "subscriber", "devicename", "ownername", "guid", "uuid", "incidentid",
     "userguid", "path", "url", "uri", "identifier"}
)


def _walk_fields(value: object, fields: dict[str, Any], stats: dict[str, int], depth: int = 0) -> None:
    if depth > 6 or len(fields) >= MAX_ITEMS:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            lowered = key.lower()
            if lowered in _IPS_FIELDS:
                target = "exception_type" if key == "type" and lowered == "type" else key
                if isinstance(item, (str, int, float, bool)):
                    fields[target] = _bounded(item, 160)
                continue
            if lowered in _PRIVATE_KEYS or "identif" in lowered or "coord" in lowered:
                stats["ignored"] += 1
                continue
            _walk_fields(item, fields, stats, depth + 1)
    elif isinstance(value, list):
        for item in value[:20]:
            _walk_fields(item, fields, stats, depth + 1)


def parse_ios_analytics(text: str) -> dict[str, Any]:
    """Read user-supplied iOS analytics (``.ips`` JSON lines) with privacy guards.

    Only a whitelist of technical fields is returned.  Private keys and
    person/location-shaped values are dropped; identifiers are not emitted.
    Returns ``events``, ``event_count``, ``event_types``, ``ignored_fields``,
    ``parse_errors`` and ``truncated``.
    """
    text = _text(text, "text")
    events: list[dict[str, Any]] = []
    ignored = 0
    errors = 0
    lines = text.splitlines()[:MAX_LINES]
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            document = json.loads(line)
        except ValueError:
            errors += 1
            continue
        if not isinstance(document, dict):
            errors += 1
            continue
        fields: dict[str, Any] = {}
        stats = {"ignored": 0}
        _walk_fields(document, fields, stats)
        ignored += stats["ignored"]
        exception = document.get("exception")
        if isinstance(exception, dict):
            for key in ("type", "signal", "subtype"):
                value = exception.get(key)
                if isinstance(value, str) and key in ("type", "signal"):
                    fields.setdefault("exception_type" if key == "type" else "signal", _bounded(value, 120))
        bug_type = document.get("bug_type")
        events.append(
            {
                "index": index,
                "bug_type": _token(bug_type) if bug_type is not None else None,
                "app_name": fields.get("app_name"),
                "app_version": fields.get("app_version"),
                "os_version": fields.get("os_version"),
                "exception_type": fields.get("exception_type"),
                "signal": fields.get("signal"),
                "fields": fields,
            }
        )
        if len(events) >= MAX_ITEMS:
            break

    types: dict[str, int] = {}
    for event in events:
        key = str(event["bug_type"] or "unknown")
        types[key] = types.get(key, 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "event_types": dict(sorted(types.items())),
        "ignored_fields": ignored,
        "parse_errors": errors,
        "truncated": len(lines) >= MAX_LINES or len(events) >= MAX_ITEMS,
    }


# ---------------------------------------------------------------------------
# G-0322..G-0325: iOS local backups (read-only, no decryption)
# ---------------------------------------------------------------------------

def _backup_path(path: object) -> Path:
    if not isinstance(path, (str, Path)):
        raise ValidationError("path must be a path")
    target = Path(path)
    if not target.exists():
        raise ValidationError("backup path not found")
    return target


def _open_manifest(path: object) -> sqlite3.Connection:
    if not isinstance(path, (str, Path)):
        raise ValidationError("path must be a path")
    target = Path(path)
    if not target.is_file():
        raise ValidationError("Manifest.db not found")
    if target.stat().st_size > MAX_FILE_BYTES:
        raise ValidationError("Manifest.db is too large")
    try:
        connection = sqlite3.connect(target.resolve().as_uri() + "?mode=ro", uri=True)
        connection.execute("PRAGMA query_only=ON")
        return connection
    except sqlite3.Error:
        raise ValidationError("cannot open Manifest.db") from None


def _domain_label(value: object) -> str:
    text = _bounded(value, 120)
    return text if _DOMAIN.fullmatch(text) else REDACTED


def _query_rows(
    connection: sqlite3.Connection, sql: str, params: tuple[object, ...] = ()
) -> list[tuple[Any, ...]]:
    """Run a read-only query; an unusable schema yields no rows, never an exception."""
    try:
        return list(connection.execute(sql, params))
    except sqlite3.Error:
        return []


def _manifest_summary(connection: sqlite3.Connection) -> dict[str, Any]:
    files_rows = _query_rows(connection, "SELECT COUNT(*) FROM Files")
    domain_rows = _query_rows(connection, "SELECT COUNT(*) FROM Domains")
    flags_rows = _query_rows(connection, "SELECT flags FROM Files LIMIT ?", (MAX_ENTRIES,))
    encrypted = sum(1 for (flags,) in flags_rows if isinstance(flags, int) and flags & 0x2)
    return {
        "files": int(files_rows[0][0]) if files_rows else 0,
        "domains": int(domain_rows[0][0]) if domain_rows else 0,
        "encrypted_items": encrypted,
        "readable": bool(files_rows),
    }


def _load_plist(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.stat().st_size > MAX_PLIST_BYTES:
        return {}
    try:
        with open(path, "rb") as handle:
            value = plistlib.load(handle)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, plistlib.InvalidFileException):
        return {}


def inspect_local_ios_backup(path: str | Path) -> dict[str, Any]:
    """Index a local Finder/iTunes backup folder without decryption.

    Only plist metadata and the structural counts of ``Manifest.db`` are
    read.  Device names, file names and protected content are not accessed;
    the ``source`` label is a short hash of the path instead of a name.
    Encrypted items are counted as unexamined.
    """
    target = _backup_path(path)
    if not target.is_dir():
        raise ValidationError("backup path is not a directory")
    manifest = target / "Manifest.db"
    info = _load_plist(target / "Info.plist")
    status = _load_plist(target / "Status.plist")
    keybag = _load_plist(target / "Manifest.plist")

    def pick(source: dict[str, Any], *names: str) -> Any:
        for name in names:
            if name in source:
                return source[name]
        return None

    version = pick(info, "Version")
    os_version = pick(info, "ProductVersion", keybag.get("ProductVersion"))
    model = pick(info, "ProductType", keybag.get("ProductType"))
    encrypted = bool(pick(status, "IsEncrypted", "Encrypted", info.get("IsEncrypted")))
    warnings: list[str] = []
    summary: dict[str, Any] = {
        "files": 0, "domains": 0, "encrypted_items": 0, "readable": False
    }
    if manifest.is_file():
        try:
            with closing(_open_manifest(manifest)) as connection:
                summary = _manifest_summary(connection)
        except ValidationError:
            warnings.append("Manifest.db could not be read")
        else:
            if not summary["readable"]:
                warnings.append("Manifest.db has no readable Files table")
    else:
        warnings.append("Manifest.db is missing")

    return {
        "source": hashlib.sha256(str(target.resolve()).encode("utf-8")).hexdigest()[:16],
        "format": "ios_local_backup",
        "version": int(version) if str(version).isdigit() else None,
        "os_version": _token(os_version) if os_version is not None else None,
        "device_model": model if isinstance(model, str) and _MODEL.fullmatch(model) else None,
        "encrypted": encrypted,
        "keybag_present": "BackupKeyBag" in keybag,
        "files": summary["files"],
        "domains": summary["domains"],
        "encrypted_items": summary["encrypted_items"],
        "unexamined": encrypted or bool(summary["encrypted_items"]),
        "warnings": warnings,
    }


def check_manifest_db(path: str | Path) -> dict[str, Any]:
    """Check the structural integrity of an iOS ``Manifest.db``.

    Uses SQLite read-only mode and ``PRAGMA integrity_check``.  Only schema
    facts and row counts are returned; no row content is read.
    """
    target = _backup_path(path)
    if target.is_dir():
        target = target / "Manifest.db"
    issues: list[str] = []
    with closing(_open_manifest(target)) as connection:
        try:
            integrity = [row[0] for row in connection.execute("PRAGMA integrity_check")]
        except sqlite3.Error:
            raise ValidationError("cannot check Manifest.db") from None
        if integrity != ["ok"]:
            issues.extend(str(item)[:120] for item in integrity[:10])
        columns = {
            "Files": {"fileid", "domain", "relativepath", "flags"},
            "Domains": {"domain"},
        }
        schema: dict[str, dict[str, Any]] = {}
        for table, required in columns.items():
            try:
                present = {
                    str(row[1]).lower()
                    for row in connection.execute(f"PRAGMA table_info({table})")
                }
            except sqlite3.Error:
                present = set()
            missing = sorted(required - present)
            if missing:
                issues.append(f"{table} missing columns")
            try:
                rows = int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            except sqlite3.Error:
                rows = 0
                issues.append(f"{table} is missing")
            schema[table] = {"columns": len(present), "missing_columns": missing, "rows": rows}
        try:
            pages = int(connection.execute("PRAGMA page_count").fetchone()[0])
        except sqlite3.Error:
            pages = 0

    return {
        "source": target.name,
        "integrity": "ok" if integrity == ["ok"] and not issues else "failed",
        "issues": issues,
        "schema": schema,
        "page_count": pages,
        "byte_size": target.stat().st_size,
    }


def find_encrypted_backup_items(path: str | Path) -> dict[str, Any]:
    """Count iOS backup items flagged as encrypted, grouped by technical domain.

    The ``relativePath`` column is never selected: only the domain label and
    the ``flags`` bit that marks protected content are read.  No decryption is
    attempted, so these items are reported as unexamined.
    """
    target = _backup_path(path)
    if target.is_dir():
        target = target / "Manifest.db"
    by_domain: dict[str, dict[str, int]] = {}
    total = 0
    encrypted = 0
    with closing(_open_manifest(target)) as connection:
        rows = _query_rows(connection, "SELECT domain, flags FROM Files LIMIT ?", (MAX_ENTRIES,))
    for domain, flags in rows:
        total += 1
        label = _domain_label(domain)
        bucket = by_domain.setdefault(label, {"files": 0, "encrypted": 0})
        bucket["files"] += 1
        if isinstance(flags, int) and flags & 0x2:
            bucket["encrypted"] += 1
            encrypted += 1

    return {
        "total_files": total,
        "encrypted_count": encrypted,
        "unexamined_count": encrypted,
        "by_domain": dict(sorted(by_domain.items())),
        "truncated": total >= MAX_ENTRIES,
    }


def catalog_backup_domains(path: str | Path) -> dict[str, Any]:
    """List technical domains in ``Manifest.db`` with file counts.

    Domain descriptions and every ``relativePath`` are ignored by default:
    only domain labels and counts are returned, so private file names are
    never exposed in a shared report.
    """
    target = _backup_path(path)
    if target.is_dir():
        target = target / "Manifest.db"
    domains: dict[str, int] = {}
    with closing(_open_manifest(target)) as connection:
        domain_rows = _query_rows(
            connection, "SELECT domain FROM Domains LIMIT ?", (MAX_ENTRIES,)
        )
        file_rows = _query_rows(
            connection,
            "SELECT domain, COUNT(*) FROM Files GROUP BY domain LIMIT ?",
            (MAX_ENTRIES,),
        )
    for (domain,) in domain_rows:
        domains.setdefault(_domain_label(domain), 0)
    for domain, count in file_rows:
        label = _domain_label(domain)
        domains[label] = domains.get(label, 0) + int(count)

    result = [
        {"domain": label, "file_count": count}
        for label, count in sorted(domains.items(), key=lambda item: (-item[1], item[0]))
    ]
    return {
        "domains": result[:MAX_ITEMS],
        "domain_count": min(len(result), MAX_ITEMS),
        "total_files": sum(item["file_count"] for item in result),
        "truncated": len(result) > MAX_ITEMS,
    }
