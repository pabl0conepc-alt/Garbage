"""Offline parsing of Android device diagnostics supplied by the device owner.

Three independent helpers (no network, no third-party packages):

* :func:`organize_bugreport` indexes the members of a bugreport ZIP by
  subsystem (first path component) and rejects unsafe member names. Nothing is
  extracted and no member bytes are read.
* :func:`parse_dumpsys` splits a ``dumpsys`` text dump into sections and reads
  ``key: value`` / ``key=value`` fields from them. Sections about people or
  location are not parsed and sensitive values are redacted.
* :func:`parse_pm_packages` reads ``pm list packages`` lines and
  ``dumpsys package`` blocks: package, versionCode, UID and the permissions
  declared/requested by the package.

The result of every helper is a plain dictionary containing technical device
metadata only: no archive contents, personal records, messages, contacts or
geographic coordinates are returned.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from zipfile import BadZipFile, ZipFile

from .errors import ValidationError

# Bounds keep a hostile dump from producing an unbounded result.
MAX_ENTRIES = 50_000
MAX_NAME_LENGTH = 4096
MAX_SECTIONS = 120
MAX_FIELDS_PER_SECTION = 400
MAX_VALUE_LENGTH = 500
MAX_PACKAGES = 2000
MAX_PERMISSIONS_PER_PACKAGE = 500

ROOT_GROUP = "root"
REDACTED = "[redacted]"

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")
_SPLIT_PATH = re.compile(r"[\\/]+")

_DUMP_HEADER = re.compile(
    r"^(?:[-=]{2,}\s*)?DUMP OF SERVICE\s+(?P<name>[^:\r\n]+?)\s*:\s*$", re.IGNORECASE
)
_BANNER_HEADER = re.compile(r"^\s*=+\s*(?P<name>[A-Za-z][^=\r\n]{1,79}?)\s*=+\s*$")
_TITLE_HEADER = re.compile(r"^(?P<name>[A-Za-z][^\r\n:]{0,79}?)\s*:\s*$")
_FIELD_COLON = re.compile(r"^\s*(?P<key>[^:\r\n]{1,80}?)\s*:\s*(?P<value>.*?)\s*$")
_FIELD_EQUAL = re.compile(
    r"^\s*(?P<key>[A-Za-z_][\w.\[\]-]{1,60})\s*=\s*(?P<value>.*?)\s*$"
)

# Device sections that can carry a person's whereabouts, contacts or messages.
_SENSITIVE_SECTIONS = frozenset(
    {
        "location", "gps", "gnss", "geofence", "account", "notification",
        "status_bar", "contact", "sms", "mms", "browser", "clipboard",
        "autofill", "voice", "search", "history", "camera",
    }
)

# Field fragments whose value is not copied to the result.
_SENSITIVE_WORDS = frozenset(
    {
        "password", "passwd", "passphrase", "secret", "token", "credential",
        "credentials", "private", "pin", "ssid", "bssid", "subscriber",
        "imsi", "iccid", "imei", "meid", "serial", "phone", "number",
        "email", "address", "latitude", "longitude", "location", "contact",
        "account", "username", "owner",
    }
)
_ALIASES = {
    "wi_fi": "wifi",
    "wlan": "wifi",
    "activity_manager": "activity",
    "package_manager": "package",
    "power_manager": "power",
    "power_manager_service": "power",
    "connectivity_service": "connectivity",
    "network_management_service": "network",
    "battery_service": "battery",
    "meminfo": "memory",
}

_PACKAGE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$")
_PERMISSION_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_KV_TOKEN = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_-]*)\s*[:=]\s*(?P<value>'[^']*'|\"[^\"]*\"|[^\s,;]+)"
)
_PACKAGE_HEADER = re.compile(
    r"^\s*Package\s+(?:\[(?P<bracket>[^\]]+)\]|(?P<plain>[A-Za-z][\w.]*))"
    r"\s*(?:\([^)]*\))?\s*:?\s*$",
    re.IGNORECASE,
)
_PERMISSION_MODE = re.compile(
    r"^\s*(?:requested|declared|uses|granted)?\s*permissions?\s*:\s*$", re.IGNORECASE
)
_PERMISSION_LINE = re.compile(
    r"^\s*(?:uses-permission:\s*)?(?:name\s*=\s*['\"]?)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)"
    r"['\"]?\s*(?:\||;|,)?\s*(?:#.*)?$"
)


def _text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    return value


def _bounded(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit] + " [truncated]"


# ---------------------------------------------------------------------------
# G-0301: bugreport ZIP organization
# ---------------------------------------------------------------------------

def _safe_member(name: object) -> tuple[str, str | None]:
    """Normalize a ZIP member name, or explain why it is unsafe.

    Both ``/`` and ``\\`` are treated as separators so that a name crafted for
    Windows is rejected on every platform. Parent components, absolute paths,
    drive letters and control characters are rejected. The returned path is
    relative, separator-normalized and cannot escape an extraction root.
    """
    if not isinstance(name, str) or not name:
        return "", "empty name"
    if len(name) > MAX_NAME_LENGTH:
        return "", "name too long"
    if any(ord(character) < 32 or ord(character) == 127 for character in name):
        return "", "control character in name"
    if _DRIVE_PREFIX.match(name) or name.startswith(("/", "\\")):
        return "", "absolute path"
    parts = [part for part in _SPLIT_PATH.split(name) if part]
    if not parts or any(part == ".." for part in parts):
        return "", "parent traversal"
    if any(part.strip(". ") == "" for part in parts):
        return "", "unsafe path component"
    return "/".join(parts), None


def organize_bugreport(zip_path: str | Path) -> dict[str, Any]:
    """Index a bugreport ZIP by subsystem with no extraction.

    The first path component of each safe member is its subsystem; top-level
    files go to the ``root`` group. Unsafe names are reported in ``rejected``
    and never become groups or paths. The result has:

    ``source`` (file name only), ``total_entries``, ``accepted_entries``,
    ``rejected_entries``, ``total_bytes``, ``truncated``, ``groups``
    (``{subsystem: {entry_count, bytes, entries}}``) and ``rejected``
    (``{name, reason}``). Each entry has ``path``, ``size``,
    ``compressed_size`` and ``is_dir``.

    Only the ZIP central directory is read; member contents are never opened.
    """
    if not isinstance(zip_path, (str, Path)):
        raise ValidationError("zip_path must be a path")
    source = Path(zip_path).name
    groups: dict[str, dict[str, Any]] = {}
    rejected: list[dict[str, str]] = []
    total_entries = 0
    accepted_entries = 0
    total_bytes = 0
    truncated = False

    try:
        with ZipFile(zip_path) as archive:
            infos = archive.infolist()
            total_entries = len(infos)
            for info in infos[:MAX_ENTRIES]:
                path, reason = _safe_member(info.filename)
                if reason is not None:
                    rejected.append(
                        {"name": _bounded(info.filename, MAX_NAME_LENGTH), "reason": reason}
                    )
                    continue
                if "/" in path:
                    subsystem = path.split("/", 1)[0]
                elif info.is_dir():
                    subsystem = path  # a top-level directory names its subsystem
                else:
                    subsystem = ROOT_GROUP
                group = groups.setdefault(
                    subsystem, {"entry_count": 0, "bytes": 0, "entries": []}
                )
                size = max(0, int(info.file_size))
                group["entry_count"] += 1
                group["bytes"] += size
                group["entries"].append(
                    {
                        "path": path,
                        "size": size,
                        "compressed_size": max(0, int(info.compress_size)),
                        "is_dir": bool(info.is_dir()),
                    }
                )
                accepted_entries += 1
                total_bytes += size
            truncated = len(infos) > MAX_ENTRIES
    except (OSError, BadZipFile, ValueError):
        # Do not include the exception text: it can contain the owner's paths.
        raise ValidationError("cannot read bugreport ZIP") from None

    return {
        "source": source,
        "total_entries": total_entries,
        "accepted_entries": accepted_entries,
        "rejected_entries": len(rejected),
        "total_bytes": total_bytes,
        "truncated": truncated,
        "groups": groups,
        "rejected": rejected,
    }


# ---------------------------------------------------------------------------
# G-0302: dumpsys sections
# ---------------------------------------------------------------------------

def _normalize_section(raw: str) -> str:
    name = re.sub(r"^(?:current|dump of service)\s+", "", raw.strip(), flags=re.IGNORECASE)
    name = re.sub(r"\s+(?:service\s+)?states?$", "", name, flags=re.IGNORECASE)
    name = re.sub(r"\s+service$", "", name, flags=re.IGNORECASE)
    name = re.sub(r"[^A-Za-z0-9]+", "_", name.strip(" :-=[]()"))
    name = name.strip("_").lower()
    return _ALIASES.get(name, name) or "unsectioned"


def _is_sensitive_section(name: str) -> bool:
    return any(name == word or name.startswith(word + "_") for word in _SENSITIVE_SECTIONS)


def _redacts(key: str) -> bool:
    parts = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()
    parts = re.sub(r"[^a-z0-9]+", "_", parts).strip("_")
    words = set(parts.split("_"))
    return bool(words & _SENSITIVE_WORDS) or "api_key" in parts


def _section_header(line: str, following: str | None) -> str | None:
    if not line or line[0].isspace():
        return None
    stripped = line.rstrip()
    match = _DUMP_HEADER.match(stripped)
    if match:
        return match.group("name")
    match = _BANNER_HEADER.match(stripped)
    if match:
        return match.group("name")
    match = _TITLE_HEADER.match(stripped)
    if match and following is not None and (
        not following.strip() or following[0].isspace()
    ):
        return match.group("name")
    return None


def _field(line: str) -> tuple[str, str] | None:
    for pattern in (_FIELD_COLON, _FIELD_EQUAL):
        match = pattern.match(line)
        if match:
            key = match.group("key").strip()
            if key and not key.endswith(("=", ":")):
                return key, match.group("value").strip()
    return None


def parse_dumpsys(text: str) -> dict[str, Any]:
    """Parse technical ``dumpsys`` text into sections of key/value fields.

    Recognizes ``DUMP OF SERVICE <name>:`` markers, banner headers and plain
    titles (a non-indented line ending in ``:`` followed by indented lines).
    Repeated names are merged, so a ``DUMP OF SERVICE battery:`` block and its
    ``Current Battery Service state:`` title end up in the same section.

    Sections about location, accounts, notifications, contacts and messages
    are skipped; their names are listed in ``skipped`` but their content is
    discarded. Field values whose key looks sensitive (SSID, serial, phone,
    tokens, coordinates...) are replaced by ``[redacted]``.

    Returns ``sections`` (``{name: {header, fields, line_count, field_count,
    truncated}}``), ``section_names``, ``skipped``, ``field_count`` and
    ``redacted_count``. If no header is found, the whole dump is parsed as one
    ``unsectioned`` section.
    """
    text = _text(text, "text")
    sections: dict[str, dict[str, Any]] = {}
    names: list[str] = []
    skipped: list[dict[str, str]] = []
    skipped_names: set[str] = set()
    field_count = 0
    redacted_count = 0
    current: dict[str, Any] | None = None
    lines = text.splitlines()

    for index, line in enumerate(lines):
        following = lines[index + 1] if index + 1 < len(lines) else None
        header = _section_header(line, following)
        if header is not None:
            name = _normalize_section(header)
            if _is_sensitive_section(name):
                if name not in skipped_names:
                    skipped_names.add(name)
                    skipped.append({"name": name, "header": _bounded(line.strip(), MAX_VALUE_LENGTH)})
                current = None
                continue
            if name in sections:
                current = sections[name]
                if not current["header"]:
                    current["header"] = _bounded(line.strip(), MAX_VALUE_LENGTH)
            elif len(sections) < MAX_SECTIONS:
                current = {
                    "header": _bounded(line.strip(), MAX_VALUE_LENGTH),
                    "fields": {},
                    "line_count": 0,
                    "field_count": 0,
                    "truncated": False,
                }
                sections[name] = current
                names.append(name)
            else:
                current = None
            continue
        if current is None or not line.strip():
            continue
        current["line_count"] += 1
        parsed = _field(line)
        if parsed is None:
            continue
        key, value = parsed
        if len(current["fields"]) >= MAX_FIELDS_PER_SECTION:
            current["truncated"] = True
            continue
        if _redacts(key):
            value = REDACTED
            redacted_count += 1
        current["fields"][key] = _bounded(value, MAX_VALUE_LENGTH)
        current["field_count"] = len(current["fields"])
        field_count += 1

    if not sections and not skipped and text.strip():
        current = {
            "header": "",
            "fields": {},
            "line_count": 0,
            "field_count": 0,
            "truncated": False,
        }
        for line in lines:
            if not line.strip():
                continue
            current["line_count"] += 1
            parsed = _field(line)
            if parsed is None:
                continue
            key, value = parsed
            if len(current["fields"]) >= MAX_FIELDS_PER_SECTION:
                current["truncated"] = True
                break
            if _redacts(key):
                value = REDACTED
                redacted_count += 1
            current["fields"][key] = _bounded(value, MAX_VALUE_LENGTH)
            field_count += 1
        current["field_count"] = len(current["fields"])
        sections["unsectioned"] = current
        names.append("unsectioned")

    return {
        "sections": sections,
        "section_names": names,
        "skipped": skipped,
        "field_count": field_count,
        "redacted_count": redacted_count,
    }


# ---------------------------------------------------------------------------
# G-0303: package manager inventory
# ---------------------------------------------------------------------------

def _new_package(name: str) -> dict[str, Any]:
    return {
        "package": name,
        "version_code": None,
        "version_name": None,
        "uid": None,
        "installer": None,
        "source_path": None,
        "enabled": None,
        "system": None,
        "permissions": [],
    }


def _integer(value: object) -> int | None:
    match = re.search(r"\d+", str(value).strip("'\" "))
    return int(match.group()) if match else None


_ANDROID_UID = re.compile(r"u(?P<user>\d+)_a(?P<app>\d+)")


def _uid(value: object) -> int | None:
    """Decode a numeric or symbolic Android UID.

    ``pm`` may print ``u0_a123``; that means app 123 of user 0, i.e. UID
    100000 + 100 * 0 + 123 = 100123. Taking the first digit group would
    report 0 (root) instead.
    """
    text = str(value).strip("'\" ")
    match = _ANDROID_UID.fullmatch(text)
    if match:
        return 100000 + 100 * int(match.group("user")) + int(match.group("app"))
    return _integer(text)


def _set_field(package: dict[str, Any], key: str, value: str) -> None:
    key = key.lower().replace("-", "_")
    if key in ("versioncode", "version_code"):
        if package["version_code"] is None:
            package["version_code"] = _integer(value)
    elif key in ("versionname", "version_name"):
        if package["version_name"] is None:
            package["version_name"] = value.strip("'\" ")
    elif key in ("uid", "userid", "user_id", "muid"):
        if package["uid"] is None:
            package["uid"] = _uid(value)
    elif key == "installer":
        if package["installer"] is None:
            package["installer"] = value.strip("'\" ")
    elif key == "enabled":
        if package["enabled"] is None:
            package["enabled"] = value.strip("'\" ").lower() in ("true", "1", "yes")
    elif key == "system":
        if package["system"] is None:
            package["system"] = value.strip("'\" ").lower() in ("true", "1", "yes")


def _add_permission(package: dict[str, Any], candidate: str) -> bool:
    name = candidate.strip("'\" ,;|")
    if not _PERMISSION_NAME.match(name):
        return False
    if name not in package["permissions"] and len(package["permissions"]) < MAX_PERMISSIONS_PER_PACKAGE:
        package["permissions"].append(name)
    return True


def parse_pm_packages(text: str) -> dict[str, Any]:
    """Parse a package inventory from ``pm``/``dumpsys package`` output.

    Accepts ``pm list packages`` lines (with ``-f``, ``-U``, ``-i`` or
    ``--show-versioncode``), ``dumpsys package`` blocks with their
    ``requested permissions:`` lists, and ``aapt dump permissions`` lines.
    Repeated packages are merged in first-seen order; the first non-empty
    value for each field wins. Permissions are de-duplicated, preserving
    order.

    Returns ``packages`` (each with ``package``, ``version_code``,
    ``version_name``, ``uid``, ``installer``, ``source_path``, ``enabled``,
    ``system`` and ``permissions``), ``package_names``, ``package_count``,
    ``permission_count``, ``ignored_lines`` and ``truncated``.
    """
    text = _text(text, "text")
    packages: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    current: dict[str, Any] | None = None
    permission_mode = False
    ignored_lines = 0
    truncated = False

    def package_for(name: str) -> dict[str, Any] | None:
        nonlocal truncated
        if not _PACKAGE_NAME.match(name):
            return None
        if name not in packages:
            if len(packages) >= MAX_PACKAGES:
                truncated = True
                return None
            packages[name] = _new_package(name)
            order.append(name)
        return packages[name]

    def consume_list_line(body: str) -> None:
        """Consume the part after ``package:`` of a ``pm list packages`` line."""
        nonlocal current
        body = body.strip()
        if not body:
            return
        name_match = re.search(r"\bname\s*=\s*['\"]?([A-Za-z][\w.]*)", body)
        source_path = None
        if name_match:
            name = name_match.group(1)
        else:
            name = ""
            # ``pm list packages -f`` writes ``<apk path>=<package>``; extra
            # key/value tokens may follow. Walk the equals signs right to left
            # until the right-hand side starts with a package name.
            for position in range(len(body) - 1, -1, -1):
                if body[position] != "=":
                    continue
                left, right = body[:position], body[position + 1 :]
                candidate = right.split()[0] if right.split() else ""
                if _PACKAGE_NAME.match(candidate):
                    name, source_path = candidate, left.strip()
                    break
            if not name and body.split():
                name = body.split()[0]
        found = package_for(name)
        if found is None:
            return
        if source_path and found["source_path"] is None:
            found["source_path"] = source_path
        for match in _KV_TOKEN.finditer(body):
            key = match.group("key")
            if key.lower().replace("-", "_") in ("name", "package"):
                continue
            _set_field(found, key, match.group("value"))
        current = found

    for line in text.splitlines():
        stripped = line.strip()
        header = _PACKAGE_HEADER.match(line)
        if header:
            name = (header.group("bracket") or header.group("plain")).strip()
            current = package_for(name)
            permission_mode = False
            continue
        lowered = stripped.lower()
        if lowered.startswith("package:"):
            consume_list_line(stripped[len("package:") :])
            permission_mode = False
            continue
        if not stripped:
            continue
        uses = re.search(r"uses-permission:\s*name\s*=\s*['\"]?([\w.]+)", stripped, re.IGNORECASE)
        if uses:
            if current is not None:
                _add_permission(current, uses.group(1))
            else:
                ignored_lines += 1
            continue
        if _PERMISSION_MODE.match(line):
            permission_mode = current is not None
            continue
        if permission_mode:
            if not line[0].isspace():
                permission_mode = False
            else:
                candidate = _PERMISSION_LINE.match(line)
                if candidate and current is not None:
                    _add_permission(current, candidate.group("name"))
                    continue
        if current is not None:
            key_value = re.match(r"^\s*([\w.-]+)\s*[:=]\s*(\S+)", line)
            if key_value:
                _set_field(current, key_value.group(1), key_value.group(2))
                continue
        ignored_lines += 1

    return {
        "packages": [packages[name] for name in order],
        "package_names": order,
        "package_count": len(order),
        "permission_count": sum(len(item["permissions"]) for item in packages.values()),
        "ignored_lines": ignored_lines,
        "truncated": truncated,
    }
