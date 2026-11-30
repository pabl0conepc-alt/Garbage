"""Offline interpretation of Windows execution and servicing artifacts.

Covers catalogue items G-0118 through G-0134 (area 03). Every function works
only on data already loaded in memory by the caller: registry exports, task
XML, converted logs and exported event records. Nothing is executed, no file,
device, registry or socket is opened, and no network access happens.

Data minimisation is deliberate. These readers never resolve account names,
user identities or owners: profile/SID portions of a registry key are treated
as opaque labels, identity fields in event exports are dropped, command text
and script block text are stored only as SHA-256 digests unless the caller
explicitly opts in. Presence of an artifact is not treated as proof of an
action by a person, and absence is never treated as proof of absence of
activity (logs can be disabled, truncated or rotated).
"""

from __future__ import annotations

import codecs
import hashlib
import json
import re
import struct
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

__all__ = [
    "parse_reg_export",
    "parse_userassist",
    "parse_bam_dam",
    "compare_service_image_paths",
    "parse_task_definition",
    "compare_task_definitions",
    "inspect_wmi_repository",
    "parse_powershell_operational",
    "parse_psreadline_history",
    "compare_execution_policies",
    "parse_msi_install_log",
    "parse_converted_etl",
    "parse_cbs_log",
    "parse_setupapi_log",
    "inspect_usb_devices",
    "correlate_usb_drive_letters",
    "parse_rdp_sessions",
    "group_process_events",
]

MAX_TEXT_CHARS = 8_000_000
MAX_LINES = 50_000
MAX_ITEMS = 20_000

_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[, ]*[0-9A-Fa-f]{2})*$")
_DATE_RE = re.compile(
    r"^(?P<date>\d{4}[-/]\d{2}[-/]\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)
_IDENTITY_KEYS = frozenset(
    {
        "user", "username", "user_name", "account", "accountname", "account_name",
        "targetusername", "subjectusername", "logonaccount", "author", "owner",
        "sid", "usersid", "targetsid", "subjectuser sid", "email", "address",
    }
)
_POLICY_ORDER = ("MachinePolicy", "UserPolicy", "Process", "CurrentUser", "LocalMachine")
_SID_RE = re.compile(r"S-\d+(?:-\d+)+", re.IGNORECASE)
_USER_SETTINGS_RE = re.compile(r"^(.*\\(?:bam|dam)\\State\\UserSettings)(?:\\.*)?$", re.IGNORECASE)


def _redact_profile_label(key: Any) -> str | None:
    """Remove SID/profile parts from a registry label without resolving them."""
    text = _clean(key, 512)
    if not text:
        return None
    match = _USER_SETTINGS_RE.match(text)
    if match:
        return f"{match.group(1)}\\{{opaque-profile}}"
    return _SID_RE.sub("{opaque-sid}", text)


# ---------------------------------------------------------------------------
# Shared, defensive helpers


def _note(notes: list[str], message: str) -> None:
    if message not in notes:
        notes.append(message)


def _as_text(data: Any) -> str:
    """Accept only in-memory str/bytes; reject paths and file-like objects."""
    if isinstance(data, str):
        return data.lstrip("\ufeff")
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        if raw.startswith(b"\xff\xfe"):
            return raw.decode("utf-16-le", "replace").lstrip("\ufeff")
        if raw.startswith(b"\xfe\xff"):
            return raw.decode("utf-16-be", "replace").lstrip("\ufeff")
        return raw.decode("utf-8", "replace").lstrip("\ufeff")
    raise TypeError("data must be str or bytes already loaded in memory")


def _lines(text: str, notes: list[str]) -> list[str]:
    if len(text) > MAX_TEXT_CHARS:
        _note(notes, f"input truncated to {MAX_TEXT_CHARS} characters")
        text = text[:MAX_TEXT_CHARS]
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        _note(notes, f"only the first {MAX_LINES} lines were read")
        lines = lines[:MAX_LINES]
    return lines


def _records(values: Any, notes: list[str], label: str) -> list[Mapping[str, Any]]:
    """Normalise an iterable of exported records, dropping malformed items."""
    if isinstance(values, (str, bytes, bytearray)) or hasattr(values, "read"):
        raise TypeError(f"{label} must be an iterable of mappings, not text or a file")
    if isinstance(values, Mapping):
        candidates: list[Any] = [values]
    else:
        try:
            candidates = list(values)
        except TypeError as exc:
            raise TypeError(f"{label} must be an iterable of mappings") from exc
    if len(candidates) > MAX_ITEMS:
        _note(notes, f"only the first {MAX_ITEMS} {label} records were read")
        candidates = candidates[:MAX_ITEMS]
    output: list[Mapping[str, Any]] = []
    for item in candidates:
        if isinstance(item, Mapping):
            output.append(item)
        else:
            _note(notes, f"{label}: non-mapping item ignored")
    return output


def _get(record: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    folded = {str(key).lower(): value for key, value in record.items()}
    for key in keys:
        value = folded.get(key.lower())
        if value is not None:
            return value
    return None


def _clean(value: Any, limit: int = 512) -> str | None:
    if value is None:
        return None
    text = str(value)
    text = "".join(" " if char in "\r\n\t" else char for char in text)
    text = "".join(char for char in text if char >= " " or char == "\x7f")
    text = text.replace("\x7f", "").strip()
    return text[:limit] if text else None


def _sha256(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return hashlib.sha256(bytes(value)).hexdigest()
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def _u16(raw: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 2 > len(raw):
        return None
    return struct.unpack_from("<H", raw, offset)[0]


def _u32(raw: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(raw):
        return None
    return struct.unpack_from("<I", raw, offset)[0]


def _u64(raw: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 8 > len(raw):
        return None
    return struct.unpack_from("<Q", raw, offset)[0]


def _filetime(value: Any) -> str | None:
    number = _int(value)
    if not number or number >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        moment = _EPOCH_1601 + timedelta(microseconds=number // 10)
    except (OverflowError, ValueError):
        return None
    if not 1980 <= moment.year <= 2200:
        return None
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    text = _clean(value, 80)
    if not text:
        return None
    match = _DATE_RE.match(text)
    if match:
        stamp = f"{match.group('date').replace('/', '-')}T{match.group('time').replace(',', '.')}"
        zone = match.group("tz")
        if zone == "Z":
            stamp += "+00:00"
        elif zone:
            stamp += zone.replace(":", "")
    else:
        stamp = text.replace("Z", "+00:00").replace(",", ".")
    try:
        return datetime.fromisoformat(stamp)
    except ValueError:
        return None


def _iso_dt(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    timespec = "microseconds" if moment.microsecond else "seconds"
    if moment.tzinfo is None:
        return moment.isoformat(timespec=timespec)
    return moment.astimezone(timezone.utc).isoformat(timespec=timespec).replace("+00:00", "Z")


def _timestamp(value: Any) -> str | None:
    return _iso_dt(_parse_dt(value)) or _clean(value, 80)


def _parse_us_datetime(value: Any) -> datetime | None:
    """Parse the MM/DD/YYYY HH:MM:SS convention used by SetupAPI logs."""
    match = re.match(
        r"(\d{2})/(\d{2})/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?",
        str(value or ""),
    )
    if not match:
        return None
    try:
        month, day, year, hour, minute, second = (int(part) for part in match.groups()[:6])
        microsecond = int((match.group(7) or "0").ljust(6, "0")[:6])
        return datetime(year, month, day, hour, minute, second, microsecond)
    except ValueError:
        return None


def _payload_bytes(value: Any) -> bytes | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower().startswith("hex:"):
        text = text[4:]
    compact = re.sub(r"[^0-9A-Fa-f]", "", text)
    if len(compact) % 2 or not compact:
        return None
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return None


def _value_text(value: Any) -> str | None:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if b"\x00" in raw:
            try:
                return raw.decode("utf-16-le", "replace").rstrip("\x00")
            except UnicodeError:
                pass
        return raw.decode("utf-8", "replace").rstrip("\x00")
    return _clean(value, 1024)


def _local_name(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _child(node: ET.Element, name: str) -> ET.Element | None:
    for item in node.iter():
        if _local_name(item.tag) == name:
            return item
    return None


def _child_text(node: ET.Element | None, name: str) -> str | None:
    if node is None:
        return None
    found = _child(node, name)
    if found is None:
        return None
    return _clean("".join(found.itertext()))


def _task_name(value: Any) -> str:
    text = _clean(value, 512) or ""
    return text.replace("/", "\\").lstrip("\\").casefold()


def _usb_tokens(text: str) -> list[str]:
    return [item.rstrip(".,;:") for item in re.findall(r"(?:USBSTOR|USB)\\[^\s,;\"'<>]+", text, re.IGNORECASE)]


def _usb_vendor_product(token: str) -> tuple[str | None, str | None]:
    match = re.search(r"VID_([0-9A-Fa-f]{4}).*?PID_([0-9A-Fa-f]{4})", token, re.IGNORECASE)
    if not match:
        return None, None
    return match.group(1).upper(), match.group(2).upper()


def _usb_class_label(token: Any) -> str | None:
    """Keep the stable USB class/VID-PID label; drop the unique instance suffix."""
    text = _clean(token, 1024)
    if not text:
        return None
    parts = [part for part in text.split("\\") if part]
    return "\\".join(parts[:2])[:256] or None


# ---------------------------------------------------------------------------
# G-0118/G-0119/G-0120/G-0126: registry exports


_REG_SECTION_RE = re.compile(r"^\[([^\]]+)\]$")
_REG_VALUE_RE = re.compile(
    r'^(?:"((?:\\.|[^"\\])*)"|@)='
    r'(?:(?P<type>[A-Za-z0-9_()]+):(?P<data>.*)|(?P<quoted>"(?:\\.|[^"\\])*"))$'
)
_HIVE_ALIASES = {
    "HKEY_CURRENT_USER": "HKCU",
    "HKCU": "HKCU",
    "HKEY_LOCAL_MACHINE": "HKLM",
    "HKLM": "HKLM",
    "HKEY_CLASSES_ROOT": "HKCR",
    "HKCR": "HKCR",
    "HKEY_USERS": "HKU",
    "HKU": "HKU",
}


def parse_reg_export(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Read a ``regedit`` text export into normalised values (G-0118 helper).

    Only the text export is interpreted; no live hive is opened. Hex values
    become ``bytes``, dword values become ``int`` and string values become
    ``str``. Values are also exposed under ``value`` as an alias.
    """
    notes: list[str] = []
    values: list[dict[str, Any]] = []
    hive = ""
    key = ""
    pending: dict[str, Any] | None = None
    continuing = False

    def flush() -> None:
        nonlocal pending
        if pending is None:
            return
        raw = pending["raw"].replace("\\\n", "").replace("\\", "") if pending["kind"].startswith("hex") else pending["raw"]
        kind = pending["kind"]
        data_value: Any
        if kind.startswith("hex"):
            compact = re.sub(r"[^0-9A-Fa-f]", "", raw)
            data_value = bytes.fromhex(compact) if compact and len(compact) % 2 == 0 else None
            if data_value is None:
                _note(notes, f"invalid hex value {pending['name']!r} ignored")
        elif kind == "dword":
            try:
                data_value = int(raw.strip(), 16)
            except ValueError:
                data_value = None
            if data_value is None:
                _note(notes, f"invalid dword value {pending['name']!r} ignored")
        elif kind == "qword":
            try:
                data_value = int(raw.strip(), 16)
            except ValueError:
                data_value = None
            if data_value is None:
                _note(notes, f"invalid qword value {pending['name']!r} ignored")
        else:
            data_value = raw.replace('\\"', '"').replace("\\\\", "\\")
        if data_value is not None:
            values.append(
                {
                    "hive": pending["hive"],
                    "key": pending["key"],
                    "name": pending["name"],
                    "type": kind,
                    "data": data_value,
                    "value": data_value,
                }
            )
        pending = None

    for line in _lines(_as_text(data), notes):
        stripped = line.strip()
        if continuing and pending is not None:
            pending["raw"] += stripped
            continuing = stripped.endswith("\\")
            continue
        if not stripped or stripped.startswith(";") or stripped.lower().startswith("windows registry editor"):
            continue
        section = _REG_SECTION_RE.match(stripped)
        if section:
            flush()
            full = section.group(1)
            parts = full.split("\\", 1)
            hive = _HIVE_ALIASES.get(parts[0].upper(), parts[0])
            key = full
            continue
        match = _REG_VALUE_RE.match(stripped)
        if not match or not key:
            _note(notes, f"unrecognised registry export line ignored: {stripped[:80]}")
            continue
        flush()
        name = match.group(1)
        name = name.replace('\\"', '"').replace("\\\\", "\\") if name else "(Default)"
        kind = match.group("type") or "string"
        raw = match.group("data") if kind != "string" else (match.group("quoted") or "")
        if kind == "string" and raw.startswith('"') and raw.endswith('"'):
            raw = raw[1:-1]
        continuing = raw.endswith("\\")
        pending = {"hive": hive, "key": key, "name": name, "kind": kind, "raw": raw}
    flush()
    _note(notes, "registry export text is an offline snapshot; hive last-write times are not inferred")
    return {"artifact": "registry_export", "source": source, "values": values, "count": len(values), "notes": notes}


def parse_userassist(values: Any, *, source: str | None = None) -> dict[str, Any]:
    """Interpret UserAssist values from an offline registry export (G-0118).

    Value names are ROT13-obfuscated; the data blob has a FILETIME at offset 4
    and an execution/focus count at offset 12. Times are kept in UTC ISO form
    but the Windows field is commonly recorded in local time, so no claim of
    exact UTC instant is made. No user identity is resolved from the hive path.
    """
    notes: list[str] = []
    entries: list[dict[str, Any]] = []
    for item in _records(values, notes, "UserAssist"):
        name = _clean(_get(item, "name", "value_name", "valueName"), 1024)
        blob = _payload_bytes(_get(item, "data", "value", "raw"))
        if not name or blob is None or len(blob) < 16:
            _note(notes, "UserAssist entry without a name or a 16-byte value blob was ignored")
            continue
        decoded = codecs.encode(name, "rot_13")
        if decoded.startswith("UEME_"):
            decoded_name: str | None = decoded
        else:
            decoded_name = None
            _note(notes, "value name did not decode to a UEME_ prefix; the raw name was kept")
        key = _clean(_get(item, "key", "path", "key_path"), 512)
        guid = _GUID_RE.search(key or "")
        timestamp = _filetime(_u64(blob, 4))
        sessions = _u32(blob, 16) if len(blob) >= 20 else None
        entries.append(
            {
                "encoded_name": name,
                "decoded_name": decoded_name,
                "category": decoded_name.split(":", 1)[0] if decoded_name else None,
                "hive": _clean(_get(item, "hive"), 64),
                "key": key,
                "guid": guid.group(0) if guid else None,
                "execution_count": _u32(blob, 12),
                "last_execution": timestamp,
                "last_execution_filetime": _u64(blob, 4),
                "session_count": sessions,
                "value_last_write": _filetime(_get(item, "last_write", "last_write_filetime")),
                "source": _clean(_get(item, "source", "file"), 256) or _clean(source, 256),
            }
        )
    _note(notes, "ROT13 is reversible obfuscation, not encryption; the decoded name is not proof of execution")
    _note(notes, "UserAssist FILETIME values are commonly local time; no timezone conversion is asserted")
    _note(notes, "execution counters record focus/activation and cannot establish who acted")
    return {"artifact": "userassist", "source": source, "entries": entries, "count": len(entries), "notes": notes}


def parse_bam_dam(values: Any, *, source: str | None = None) -> dict[str, Any]:
    """Read BAM/DAM registry values as activity hints (G-0119).

    Both artifacts are registry value blobs whose layout varies by Windows
    version: the FILETIME is normally at offset 8, with offset 4 used by some
    variants. The chosen offset is reported per entry. Neither artifact proves
    an execution by itself, and profile parts of the key are not resolved.
    """
    notes: list[str] = []
    entries: list[dict[str, Any]] = []
    for item in _records(values, notes, "BAM/DAM"):
        key = _clean(_get(item, "key", "path", "key_path"), 512) or ""
        kind = _clean(_get(item, "kind"), 16)
        if kind not in ("bam", "dam"):
            kind = "dam" if re.search(r"\\dam\\", key, re.IGNORECASE) else "bam"
        blob = _payload_bytes(_get(item, "data", "value", "raw"))
        path = _clean(_get(item, "name", "value_name", "path"), 1024)
        if blob is None or len(blob) < 12 or not path:
            _note(notes, "BAM/DAM entry without a path or a 12-byte value blob was ignored")
            continue
        stamp = _u64(blob, 8)
        timestamp = _filetime(stamp)
        offset = 8
        if stamp is None or timestamp is None:
            stamp = _u64(blob, 4)
            timestamp = _filetime(stamp)
            offset = 4
            if timestamp is not None:
                _note(notes, "alternate FILETIME offset 4 used; the BAM/DAM layout varies by version")
        entries.append(
            {
                "kind": kind,
                "path": path,
                "version": _u32(blob, 0),
                "timestamp": timestamp,
                "timestamp_filetime": stamp if timestamp else None,
                "timestamp_offset": offset if timestamp else None,
                "key": _redact_profile_label(key),
                "source": _clean(_get(item, "source", "file"), 256),
            }
        )
    by_kind: dict[str, int] = {}
    for entry in entries:
        by_kind[entry["kind"]] = by_kind.get(entry["kind"], 0) + 1
    _note(notes, "BAM/DAM records are activity hints only; they do not prove execution by a person")
    _note(notes, "timestamps are recorded local FILETIME values and are not converted to UTC")
    _note(notes, "profile/SID parts of BAM/DAM keys are redacted; they are opaque labels")
    return {
        "artifact": "bam_dam",
        "source": source,
        "entries": entries,
        "by_kind": by_kind,
        "count": len(entries),
        "notes": notes,
    }


def _service_records(values: Any, notes: list[str], label: str) -> list[dict[str, Any]]:
    services: list[dict[str, Any]] = []
    for item in _records(values, notes, label):
        key = _clean(_get(item, "key", "path", "key_path"), 512) or ""
        name = _clean(_get(item, "service", "service_name"), 256)
        value_name = _clean(_get(item, "name", "value_name"), 128)
        if "\\services\\" in key.lower():
            tail = re.split(r"\\services\\", key, flags=re.IGNORECASE, maxsplit=1)[1].strip("\\")
            if "\\" in tail:
                continue  # Parameters/Security subkey, not a service definition
            name = name or tail
            if value_name and value_name.casefold() != "imagepath":
                continue
        raw = _get(item, "image_path", "ImagePath", "data", "value")
        image = _value_text(raw)
        if not name or image is None:
            continue
        executable_match = re.match(r'^"([^"]+)"|(\S+)', image)
        executable = (executable_match.group(1) or executable_match.group(2)) if executable_match else image
        arguments = image[executable_match.end():].strip() if executable_match else None
        services.append(
            {
                "service": name,
                "image_path": image[:1024],
                "executable": executable[:1024],
                "arguments": arguments[:512] if arguments else None,
                "normalized": re.sub(r"\s+", " ", image).strip('"').casefold(),
                "key": key or None,
            }
        )
    return services


def compare_service_image_paths(
    baseline: Any, current: Any, *, source: str | None = None
) -> dict[str, Any]:
    """Compare ImagePath values between two acquired versions (G-0120)."""
    notes: list[str] = []
    before = _service_records(baseline, notes, "baseline services")
    after = _service_records(current, notes, "current services")
    old = {item["service"].casefold(): item for item in before}
    new = {item["service"].casefold(): item for item in after}
    added = [new[key] for key in new if key not in old]
    removed = [old[key] for key in old if key not in new]
    changed = [
        {
            "service": new[key]["service"],
            "before": old[key]["image_path"],
            "after": new[key]["image_path"],
            "executable_changed": old[key]["executable"].casefold() != new[key]["executable"].casefold(),
        }
        for key in new
        if key in old and old[key]["normalized"] != new[key]["normalized"]
    ]
    _note(notes, "ImagePath may name an executable, a driver or a command line; file presence is not verified")
    return {
        "artifact": "service_imagepath_diff",
        "source": source,
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": len([key for key in new if key in old and old[key]["normalized"] == new[key]["normalized"]]),
        "counts": {"baseline": len(before), "current": len(after)},
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0121/G-0122: scheduled tasks


def parse_task_definition(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Extract declared triggers and actions from Task Scheduler XML (G-0121).

    DTDs and entity declarations are refused before parsing. Identity fields
    (UserId, Author) and free-text bodies (Email/MessageBox) are deliberately
    not returned. The XML is a declaration, not evidence that it ran.
    """
    notes: list[str] = []
    result: dict[str, Any] = {
        "artifact": "task_definition",
        "source": source,
        "triggers": [],
        "actions": [],
        "settings": {},
        "principal": {},
        "notes": notes,
    }
    text = _as_text(data)
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        _note(notes, "DTD/entity declarations are refused; the XML was not parsed")
        return result
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        _note(notes, f"invalid task XML: {exc}")
        return result

    triggers_node = _child(root, "Triggers")
    if triggers_node is not None:
        for node in triggers_node:
            if not isinstance(node.tag, str):
                continue
            repetition = _child(node, "Repetition")
            result["triggers"].append(
                {
                    "type": _local_name(node.tag),
                    "enabled": _child_text(node, "Enabled"),
                    "start_boundary": _child_text(node, "StartBoundary"),
                    "end_boundary": _child_text(node, "EndBoundary"),
                    "interval": _child_text(repetition, "Interval"),
                    "subscription": _child_text(node, "Subscription"),
                    "delay": _child_text(node, "Delay"),
                }
            )

    actions_node = _child(root, "Actions")
    if actions_node is not None:
        for node in actions_node:
            if not isinstance(node.tag, str):
                continue
            kind = _local_name(node.tag)
            action: dict[str, Any] = {"type": kind}
            if kind == "Exec":
                action["command"] = _child_text(node, "Command")
                action["arguments"] = _child_text(node, "Arguments")
                action["working_directory"] = _child_text(node, "WorkingDirectory")
            elif kind == "ComHandler":
                action["class_id"] = _child_text(node, "ClassId")
            else:
                _note(notes, f"{kind} action body was omitted (free text may contain personal data)")
            result["actions"].append(action)

    settings_node = _child(root, "Settings")
    if settings_node is not None:
        for node in settings_node:
            if isinstance(node.tag, str) and _local_name(node.tag) != "AllowStartOnDemand":
                value = _clean(node.text, 256)
                if value is not None:
                    result["settings"][_local_name(node.tag)] = value

    principal_node = _child(root, "Principal")
    if principal_node is not None:
        for field in ("LogonType", "RunLevel", "PrincipalSource"):
            value = _child_text(principal_node, field)
            if value is not None:
                result["principal"][field] = value
    _note(notes, "declared triggers/actions do not prove that the task ever ran")
    _note(notes, "UserId and Author fields were omitted; no identity is inferred")
    return result


def compare_task_definitions(
    registered: Any, on_disk: Any, *, source: str | None = None
) -> dict[str, Any]:
    """Compare registered tasks with preserved XML files (G-0122)."""
    notes: list[str] = []

    def index(values: Any, label: str) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for item in _records(values, notes, label):
            name = _task_name(_get(item, "name", "task_name", "path", "key", "TaskName"))
            if not name:
                _note(notes, f"{label}: task without a name was ignored")
                continue
            body = _get(item, "xml", "content", "data")
            digest = _clean(_get(item, "xml_sha256", "sha256", "hash"), 64)
            if body is not None:
                digest = _sha256(_as_text(body))
            result[name] = {
                "name": _clean(_get(item, "name", "task_name", "path", "key", "TaskName"), 512),
                "xml_sha256": digest,
                "enabled": _clean(_get(item, "enabled"), 16),
                "key": _clean(_get(item, "key", "path"), 512),
            }
        return result

    old = index(registered, "registered tasks")
    new = index(on_disk, "task XML files")
    if any(item["xml_sha256"] is None for item in list(old.values()) + list(new.values())):
        _note(notes, "some tasks had neither XML bytes nor a digest; they were compared by name only")
    common = old.keys() & new.keys()
    differences = [
        {
            "name": old[key]["name"],
            "registered_sha256": old[key]["xml_sha256"],
            "disk_sha256": new[key]["xml_sha256"],
            "comparable": old[key]["xml_sha256"] is not None and new[key]["xml_sha256"] is not None,
        }
        for key in sorted(common)
        if old[key]["xml_sha256"] != new[key]["xml_sha256"]
    ]
    _note(notes, "an XML file on disk does not prove the task was registered, or vice versa")
    return {
        "artifact": "task_definition_diff",
        "source": source,
        "only_registered": [old[key] for key in sorted(old.keys() - new.keys())],
        "only_on_disk": [new[key] for key in sorted(new.keys() - old.keys())],
        "differences": differences,
        "matched_count": len(common) - len(differences),
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0123: WMI repository as data only


_MOF_CLASS_RE = re.compile(r"^\s*class\s+([A-Za-z_][\w]*)\s*(?::\s*([A-Za-z_][\w]*))?\s*\{")
_MOF_INSTANCE_RE = re.compile(r"^\s*instance\s+of\s+([A-Za-z_][\w]*)")
_MOF_PROPERTY_RE = re.compile(r"^\s*(?:[A-Za-z_][\w]*\s+)?([A-Za-z_][\w]*)\s*=\s*(.+?);\s*$")
_MOF_DECL_RE = re.compile(
    r"^\s*(?:\[[^\]]*\]\s*)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?;\s*$"
)


def _mof_declared_kind(type_name: str) -> str:
    name = type_name.casefold()
    if name == "boolean":
        return "bool"
    if name.startswith(("uint", "sint")):
        return "int"
    if "array" in name:
        return "array"
    return "str"


_MOF_PROPERTY_TYPES = frozenset(
    {"string", "uint8", "uint16", "uint32", "uint64", "sint8", "sint16", "sint32", "sint64",
     "boolean", "datetime", "real32", "real64", "ref", "object", "uint16array", "stringarray"}
)


def inspect_wmi_repository(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Describe an exported WMI repository; never execute a WMI query (G-0123)."""
    notes: list[str] = []
    entries: list[dict[str, Any]] = []
    classes_seen: set[str] = set()
    namespaces_seen: set[str] = set()
    declared: dict[str, list[dict[str, str]]] = {}

    def property_kind(value: Any) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "bool"
        if isinstance(value, int):
            return "int"
        if isinstance(value, (list, tuple)):
            return f"array[{len(value)}]"
        if isinstance(value, Mapping):
            return "object"
        return "str"

    def add(class_name: str | None, namespace: str | None, properties: list[dict[str, str]]) -> None:
        if class_name:
            classes_seen.add(class_name)
        if namespace:
            namespaces_seen.add(namespace)
        entries.append(
            {
                "class": class_name,
                "namespace": namespace,
                "properties": properties,
                "property_count": len(properties),
            }
        )

    if isinstance(data, (str, bytes, bytearray)):
        current_class: str | None = None
        current_instance: str | None = None
        current_decl_class: str | None = None
        namespace: str | None = None
        properties: list[dict[str, str]] = []
        for line in _lines(_as_text(data), notes):
            match = re.search(r"#pragma\s+namespace\s*\(\s*[\"']([^\"']+)", line, re.IGNORECASE)
            if match:
                namespace = _clean(match.group(1), 256)
                if namespace:
                    namespaces_seen.add(namespace)
            class_match = _MOF_CLASS_RE.match(line)
            if class_match:
                current_class = class_match.group(1)
                current_decl_class = current_class
                classes_seen.add(current_class)
                declared.setdefault(current_class, [])
                continue
            instance_match = _MOF_INSTANCE_RE.match(line)
            if instance_match:
                if properties:
                    add(current_class or current_instance, namespace, properties)
                    properties = []
                current_instance = instance_match.group(1)
                current_decl_class = None
                continue
            decl_match = _MOF_DECL_RE.match(line) if current_decl_class else None
            if decl_match:
                name = decl_match.group(2)
                if name.casefold() not in _IDENTITY_KEYS and all(
                    item["name"] != name for item in declared[current_decl_class]
                ):
                    declared[current_decl_class].append(
                        {"name": name, "kind": _mof_declared_kind(decl_match.group(1))}
                    )
                continue
            prop_match = _MOF_PROPERTY_RE.match(line)
            if prop_match and current_instance:
                name, raw = prop_match.group(1), prop_match.group(2).strip()
                if name.casefold() in _IDENTITY_KEYS:
                    continue
                kind = "array" if raw.startswith("{") else (
                    "ref" if raw.endswith(")") and "ref" in raw.lower() else
                    "bool" if raw.casefold() in ("true", "false") else
                    "int" if re.fullmatch(r"[+-]?\d+", raw) else "str"
                )
                properties.append({"name": name, "kind": kind})
        if properties:
            add(current_class or current_instance, namespace, properties)
    else:
        for item in _records(data, notes, "WMI objects"):
            raw_props = _get(item, "properties", "props", "Values")
            properties = []
            if isinstance(raw_props, Mapping):
                for name, value in raw_props.items():
                    if str(name).casefold() in _IDENTITY_KEYS:
                        continue
                    properties.append({"name": str(name), "kind": property_kind(value)})
            elif raw_props is not None:
                _note(notes, "non-mapping property set ignored")
            add(
                _clean(_get(item, "class", "class_name", "ClassName"), 256),
                _clean(_get(item, "namespace"), 256),
                properties,
            )

    classes = sorted(classes_seen)
    namespaces = sorted(namespaces_seen)
    _note(notes, "no WMI query was executed: this is exported structure only")
    _note(notes, "property values are omitted; missing classes do not prove missing activity")
    _note(notes, "class declarations are described structurally, without values or a WMI query")
    return {
        "artifact": "wmi_repository",
        "source": source,
        "entries": entries,
        "classes": classes,
        "namespaces": namespaces,
        "declared_properties": declared,
        "count": len(entries),
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0124/G-0125/G-0126: PowerShell


_PS_IDS = {
    400: "engine_start",
    403: "engine_stop",
    4103: "module_logging",
    4104: "script_block_logging",
    4105: "script_block_start",
    4106: "script_block_stop",
    800: "pipeline_start",
    801: "pipeline_stop",
}


def parse_powershell_operational(
    events: Any, *, include_script_text: bool = False, source: str | None = None
) -> dict[str, Any]:
    """Interpret exported PowerShell operational events, including 4104 (G-0124).

    Script text is hashed by default because it can contain secrets; the
    opt-in flag includes it verbatim. Event 4104 fragments are grouped by
    ScriptBlockId and ordered by MessageNumber, but never concatenated unless
    text inclusion was requested. Identity fields are dropped.
    """
    notes: list[str] = []
    parsed: list[dict[str, Any]] = []
    ignored = 0
    for item in _records(events, notes, "PowerShell events"):
        event_id = _int(_get(item, "event_id", "EventID", "Id"))
        if event_id not in _PS_IDS:
            ignored += 1
            continue
        text = _value_text(_get(item, "script_block_text", "ScriptBlockText", "message", "Message"))
        fragment: dict[str, Any] = {
            "event_id": event_id,
            "label": _PS_IDS[event_id],
            "timestamp": _timestamp(_get(item, "timestamp", "time_created")),
            "event_record_id": _int(_get(item, "event_record_id", "EventRecordID", "record_id")),
            "script_block_id": _clean(_get(item, "script_block_id", "ScriptBlockId", "ScriptBlockGUID"), 128),
            "message_number": _int(_get(item, "message_number", "MessageNumber")),
            "level": _clean(_get(item, "level", "Level"), 32),
            "path": _clean(_get(item, "path", "Path", "ScriptName"), 512),
            "text_length": len(text) if text else 0,
            "text_sha256": _sha256(text) if text else None,
            "provider": _clean(_get(item, "provider", "Provider"), 128),
        }
        if include_script_text and text:
            fragment["text"] = text
        parsed.append(fragment)


    blocks: dict[str, list[dict[str, Any]]] = {}
    for fragment in parsed:
        if fragment["event_id"] == 4104 and fragment["script_block_id"]:
            blocks.setdefault(fragment["script_block_id"], []).append(fragment)
    script_blocks = []
    for block_id, fragments in blocks.items():
        fragments.sort(key=lambda item: item["message_number"] or 0)
        entry: dict[str, Any] = {
            "script_block_id": block_id,
            "fragment_count": len(fragments),
            "combined_length": sum(item["text_length"] for item in fragments),
            "timestamps": [item["timestamp"] for item in fragments if item["timestamp"]],
            "digests": [item["text_sha256"] for item in fragments if item["text_sha256"]],
        }
        if include_script_text:
            entry["text"] = "\n".join(
                item["text"] for item in fragments if item.get("text")
            )
        script_blocks.append(entry)

    by_event_id: dict[str, int] = {}
    for fragment in parsed:
        key = str(fragment["event_id"])
        by_event_id[key] = by_event_id.get(key, 0) + 1
    if ignored:
        _note(notes, f"{ignored} event(s) had no recognised PowerShell Event ID and were ignored")
    _note(notes, "Script Block Logging and Module Logging can be disabled: absence is not absence of activity")
    _note(notes, "identity fields in event exports were dropped; no identity is inferred")
    if not include_script_text:
        _note(notes, "script text is omitted by default because it may contain secrets; only digests are kept")
    return {
        "artifact": "powershell_operational",
        "source": source,
        "events": parsed,
        "script_blocks": script_blocks,
        "by_event_id": by_event_id,
        "recognized_count": len(parsed),
        "ignored_count": ignored,
        "notes": notes,
    }


def parse_psreadline_history(
    data: Any, *, profile: str | None = None, source: str | None = None,
    include_command_text: bool = False,
) -> dict[str, Any]:
    """Import PSReadLine history as a local artifact (G-0125).

    ``profile`` and ``source`` are opaque labels supplied by the caller. The
    file carries no timestamps, only order. Command text is hashed unless the
    caller explicitly requests it because histories routinely contain secrets.
    """
    notes: list[str] = []
    commands: list[dict[str, Any]] = []
    for index, line in enumerate(_lines(_as_text(data), notes), start=1):
        command = line.strip()
        if not command:
            continue
        entry: dict[str, Any] = {
            "index": index,
            "length": len(command),
            "sha256": _sha256(command),
        }
        if include_command_text:
            entry["text"] = command[:4096]
        commands.append(entry)
    _note(notes, "PSReadLine history has no timestamps; only relative order is available")
    _note(notes, "command text is omitted by default because it may contain secrets")
    _note(notes, "the file is written per PowerShell process and may be incomplete or rotated")
    _note(notes, "profile and source are opaque labels; no user identity is resolved from them")
    return {
        "artifact": "psreadline_history",
        "source": source,
        "profile": _clean(profile, 256),
        "commands": commands,
        "count": len(commands),
        "notes": notes,
    }


def _policy_scope(entry: Mapping[str, Any]) -> str | None:
    explicit = _clean(_get(entry, "scope"), 64)
    if explicit:
        return explicit
    key = _clean(_get(entry, "key", "path", "key_path"), 512) or ""
    hive = str(_get(entry, "hive", "")).upper()
    if "POLICIES" in key.upper() or "GROUPPOLICY" in key.upper():
        return "MachinePolicy" if "MACHINE" in hive or "HKLM" in hive else "UserPolicy"
    if "SHELLIDS" in key.upper() or "POWERSHELL" in key.upper():
        return "CurrentUser" if "CURRENT_USER" in hive or "HKCU" in hive else "LocalMachine"
    return None


def _policy_value(entry: Mapping[str, Any]) -> str | None:
    raw = _get(entry, "value", "data", "policy")
    text = _value_text(raw)
    if not text:
        return None
    text = text.strip().casefold()
    for name in ("Undefined", "Restricted", "AllSigned", "RemoteSigned", "Unrestricted", "Bypass"):
        if text.startswith(name.casefold()):
            return name
    return text[:64]


def _policy_map(values: Any, notes: list[str], label: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in _records(values, notes, label):
        scope = _policy_scope(item)
        value = _policy_value(item)
        if not scope or not value:
            _note(notes, f"{label}: entry without a scope or policy value was ignored")
            continue
        result[scope] = value
    return result


def compare_execution_policies(
    declarations: Any, registered: Any, *, source: str | None = None
) -> dict[str, Any]:
    """Compare declared vs registered PowerShell execution policies (G-0126)."""
    notes: list[str] = []
    declared = _policy_map(declarations, notes, "declared policies")
    registered_map = _policy_map(registered, notes, "registered policies")
    scopes = sorted(set(declared) | set(registered_map), key=lambda item: (
        _POLICY_ORDER.index(item) if item in _POLICY_ORDER else len(_POLICY_ORDER)
    ))
    mismatches = [
        {
            "scope": scope,
            "declared": declared.get(scope),
            "registered": registered_map.get(scope),
        }
        for scope in scopes
        if declared.get(scope) != registered_map.get(scope)
    ]
    effective = None
    for scope in _POLICY_ORDER:
        value = registered_map.get(scope)
        if value and value.casefold() != "undefined":
            effective = {"scope": scope, "value": value}
            break
    _note(notes, "declared policy may not have been applied; registry values do not prove session-effective policy")
    _note(notes, "effective value follows MachinePolicy > UserPolicy > Process > CurrentUser > LocalMachine")
    return {
        "artifact": "execution_policy_diff",
        "source": source,
        "declared": declared,
        "registered": registered_map,
        "mismatches": mismatches,
        "effective_from_registry": effective,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0127/G-0128/G-0129/G-0130: installation and servicing logs


_MSI_ACTION_START = re.compile(r"Action start\s+(\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?)\s*:\s*(.+?)\s*$", re.IGNORECASE)
_MSI_ACTION_END = re.compile(
    r"Action ended\s+(\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?)\s*:\s*(.*?)\.\s*Return value\s*(\d+)\s*\.",
    re.IGNORECASE,
)
_MSI_PRODUCT = re.compile(r"PRODUCT:\s*(.+?)\s+--\s+(.+?)\s*$", re.IGNORECASE)
_MSI_PROPERTY = re.compile(
    r"Property\([^)]*\)\s*:\s*(ProductName|ProductVersion|ProductCode|UpgradeCode)\s*=\s*(.+?)\s*$",
    re.IGNORECASE,
)


def parse_msi_install_log(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Reconstruct a package sequence from an MSI verbose log (G-0127)."""
    notes: list[str] = []
    actions: list[dict[str, Any]] = []
    packages: list[dict[str, Any]] = []
    open_actions: dict[str, dict[str, Any]] = {}
    by_product: dict[str, dict[str, Any]] = {}
    install_open: dict[str, Any] | None = None

    def close_install() -> None:
        nonlocal install_open
        if install_open is not None and install_open.get("product") is None:
            install_open["product"] = None
            _note(notes, "an INSTALL action had no PRODUCT line; the package name is unknown")
        install_open = None

    for line in _lines(_as_text(data), notes):
        start = _MSI_ACTION_START.search(line)
        if start:
            name = _clean(start.group(2), 256)
            if name:
                name = name.rstrip(".")
            entry = {"name": name, "start": _clean(start.group(1), 32), "end": None, "return_value": None}
            actions.append(entry)
            open_actions[name.casefold()] = entry
            if name and name.casefold() == "install":
                if install_open is None:
                    install_open = {"product": None, "version": None, "code": None, "start": entry["start"],
                                    "end": None, "return_value": None, "result": None, "action_count": 0}
                    packages.append(install_open)
                else:
                    _note(notes, "overlapping INSTALL actions were found; the sequence may be interleaved")
            if install_open is not None:
                install_open["action_count"] += 1
            continue
        end = _MSI_ACTION_END.search(line)
        if end:
            name = _clean(end.group(2), 256)
            entry = open_actions.pop(name.casefold(), None)
            if entry is None:
                entry = {"name": name, "start": None, "end": None, "return_value": None}
                actions.append(entry)
            entry["end"] = _clean(end.group(1), 32)
            entry["return_value"] = _int(end.group(3))
            if name and name.casefold() == "install" and install_open is not None:
                install_open["end"] = entry["end"]
                install_open["return_value"] = entry["return_value"]
                close_install()
            continue
        product = _MSI_PRODUCT.search(line)
        if product:
            name = _clean(product.group(1), 512)
            result = _clean(product.group(2), 256)
            package = install_open
            if package is None:
                package = by_product.get(name or "")
            if package is None:
                package = {"product": name, "version": None, "code": None, "start": None,
                           "end": None, "return_value": None, "result": result, "action_count": 0}
                packages.append(package)
            package["product"] = name
            package["result"] = result
            if name:
                by_product[name] = package
            continue
        prop = _MSI_PROPERTY.search(line)
        if prop:
            field, value = _clean(prop.group(1), 64), _clean(prop.group(2), 256)
            target = install_open
            if target is None:
                target = {"product": None, "version": None, "code": None, "start": None,
                          "end": None, "return_value": None, "result": None, "action_count": 0}
                packages.append(target)
                install_open = target
            key = {"ProductName": "product", "ProductVersion": "version", "ProductCode": "code",
                   "UpgradeCode": "code"}[field or "ProductName"]
            if key == "code" and target.get("code"):
                continue
            target[key] = value
            by_product[value or ""] = target

    for index, action in enumerate(actions, start=1):
        action["sequence"] = index
    for package in packages:
        package["success"] = package["return_value"] == 0 if package["return_value"] is not None else None
    _note(notes, "MSI log times have no date or timezone; values are kept as recorded")
    _note(notes, "a package result is taken from the log only; installation state was not verified")
    return {
        "artifact": "msi_install_log",
        "source": source,
        "packages": packages,
        "actions": actions,
        "counts": {"packages": len(packages), "actions": len(actions)},
        "notes": notes,
    }


def parse_converted_etl(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Read Windows Update ETL already converted by an appropriate tool (G-0128).

    Binary ETL is not interpreted here. Input is JSON Lines or exported event
    mappings. Free-text payloads are reduced to a digest and a small set of
    documented update keywords; no message text is stored by default.
    """
    notes: list[str] = []
    events: list[dict[str, Any]] = []
    _KEYWORDS = ("download", "install", "scan", "reboot", "pending", "failed", "succeeded", "search")

    def add(item: Mapping[str, Any]) -> None:
        message = _value_text(_get(item, "message", "Message", "text", "description"))
        lowered = message.casefold() if message else ""
        keywords = [word for word in _KEYWORDS if word in lowered]
        events.append(
            {
                "timestamp": _timestamp(_get(item, "timestamp", "time_created", "TimeCreated")),
                "provider": _clean(_get(item, "provider", "Provider", "provider_name"), 256),
                "event_id": _int(_get(item, "event_id", "EventID", "Id")),
                "task": _clean(_get(item, "task", "Task", "opcode", "activity_id"), 128),
                "keywords": keywords,
                "message_sha256": _sha256(message) if message else None,
                "message_length": len(message) if message else 0,
            }
        )

    if isinstance(data, (str, bytes, bytearray)):
        for line in _lines(_as_text(data), notes):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                decoded = json.loads(stripped)
            except (ValueError, TypeError):
                _note(notes, "non-JSON line ignored; provide ETL output converted to JSON Lines")
                continue
            if isinstance(decoded, Mapping):
                add(decoded)
            else:
                _note(notes, "JSON line was not an object and was ignored")
    else:
        for item in _records(data, notes, "converted ETL events"):
            add(item)

    by_provider: dict[str, int] = {}
    by_event_id: dict[str, int] = {}
    for event in events:
        key = event["provider"] or "unknown"
        by_provider[key] = by_provider.get(key, 0) + 1
        id_key = str(event["event_id"]) if event["event_id"] is not None else "unknown"
        by_event_id[id_key] = by_event_id.get(id_key, 0) + 1
    _note(notes, "binary ETL is not parsed; a prior conversion by appropriate tooling is required")
    _note(notes, "conversion may drop fields; keywords are hints from converted text, not results")
    _note(notes, "a converted export can be partial: missing events are not absence of update activity")
    return {
        "artifact": "converted_windows_update_etl",
        "source": source,
        "events": events,
        "by_provider": by_provider,
        "by_event_id": by_event_id,
        "count": len(events),
        "notes": notes,
    }


_CBS_LINE_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?),\s*"
    r"(?P<level>[A-Za-z]+)\s+(?P<component>\S+)\s+(?P<message>.*)$"
)
_CBS_OPERATION_RE = re.compile(r"operation\s+'([^']+)'", re.IGNORECASE)
_CBS_PACKAGE_RE = re.compile(r"(Package_for_[\w.~-]+|KB\d+)", re.IGNORECASE)


def parse_cbs_log(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Group servicing/update operations from a CBS.log copy (G-0129)."""
    notes: list[str] = []
    operations: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    unmatched_lines = 0
    error_count = 0
    warning_count = 0
    for line in _lines(_as_text(data), notes):
        match = _CBS_LINE_RE.match(line)
        if not match:
            continue
        level = match.group("level").casefold()
        message = match.group("message")
        stamp = _timestamp(match.group("time"))
        if level == "error":
            error_count += 1
        elif level == "warning":
            warning_count += 1
        operation = _CBS_OPERATION_RE.search(message)
        if operation:
            name = operation.group(1)
            completed = bool(re.search(r"completed|finished|ended", message, re.IGNORECASE))
            if current is None or current["name"].casefold() != name.casefold():
                if completed:
                    unmatched_lines += 1
                    continue
                current = {
                    "name": name, "start": stamp, "end": None, "line_count": 0,
                    "packages": [], "kb_numbers": [], "errors": 0, "completed": False,
                }
                operations.append(current)
            if completed:
                current["end"] = stamp
                current["completed"] = True
                current = None
        if current is None:
            continue
        current["line_count"] += 1
        if level == "error":
            current["errors"] += 1
        for token in _CBS_PACKAGE_RE.findall(message):
            bucket = "kb_numbers" if token.upper().startswith("KB") else "packages"
            if token not in current[bucket]:
                current[bucket].append(token[:256])

    _note(notes, "CBS timestamps are local system time; no timezone conversion is asserted")
    _note(notes, "operation grouping is heuristic and may split overlapping servicing sessions")
    _note(notes, f"{unmatched_lines} completion line(s) had no matching open operation")
    _note(notes, "CBS.log can be rotated or truncated; missing operations are not proof that no servicing occurred")
    return {
        "artifact": "cbs_log",
        "source": source,
        "operations": operations,
        "counts": {
            "operations": len(operations),
            "completed": len([item for item in operations if item["completed"]]),
            "errors": error_count,
            "warnings": warning_count,
        },
        "notes": notes,
    }


_SETUP_SECTION_RE = re.compile(r"^\s*>>>\s+\[(?P<title>[^\]]+)\]", re.IGNORECASE)
_SETUP_DATE_RE = re.compile(r"(?P<date>\d{2}/\d{2}/\d{4})\s+(?P<time>\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)")
_SETUP_INF_RE = re.compile(r"['\"]([A-Za-z]:\\[^'\"]+\.inf)['\"]", re.IGNORECASE)
_SETUP_VERSION_RE = re.compile(r"Driver Version\s*:\s*(\S+)", re.IGNORECASE)
_SETUP_DATE_VALUE_RE = re.compile(r"Driver Date\s*:\s*(\S+)", re.IGNORECASE)
_SETUP_STATUS_RE = re.compile(r"Exit status\s*:\s*([^\s\]]+)", re.IGNORECASE)


def parse_setupapi_log(data: Any, *, source: str | None = None) -> dict[str, Any]:
    """Reconstruct driver installation history from SetupAPI.dev.log (G-0130)."""
    notes: list[str] = []
    installs: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(_as_text(data), notes):
        section = _SETUP_SECTION_RE.match(line)
        if section:
            title = _clean(section.group("title"), 512) or ""
            device_match = re.search(r"\s-\s(\S+)\s*$", title)
            device_id = device_match.group(1).rstrip("]") if device_match else None
            header_date = _SETUP_DATE_RE.search(title)
            current = {
                "section": title,
                "device_id": device_id,
                "timestamp": _iso_dt(_parse_us_datetime(header_date.group(0))) if header_date else None,
                "inf_files": [],
                "driver_version": None,
                "driver_date": None,
                "exit_status": None,
                "line_count": 0,
            }
            installs.append(current)
            continue
        if current is None:
            continue
        current["line_count"] += 1
        if current["timestamp"] is None:
            stamp_match = _SETUP_DATE_RE.search(line)
            if stamp_match:
                current["timestamp"] = _iso_dt(_parse_us_datetime(stamp_match.group(0)))
        for inf in _SETUP_INF_RE.findall(line):
            if inf not in current["inf_files"]:
                current["inf_files"].append(inf[:512])
        version = _SETUP_VERSION_RE.search(line)
        if version:
            current["driver_version"] = _clean(version.group(1), 64)
        driver_date = _SETUP_DATE_VALUE_RE.search(line)
        if driver_date:
            current["driver_date"] = _clean(driver_date.group(1), 64)
        status = _SETUP_STATUS_RE.search(line)
        if status:
            current["exit_status"] = _clean(status.group(1), 64)
        if current["device_id"] is None:
            for token in _usb_tokens(line):
                current["device_id"] = token
                break
    for install in installs:
        install["success"] = (
            install["exit_status"].casefold().startswith("0x0") if install["exit_status"] else None
        )
    _note(notes, "SetupAPI logs are rotated; a missing entry does not prove that no driver was installed")
    _note(notes, "timestamps without a timezone are kept as recorded, not converted to UTC")
    return {
        "artifact": "setupapi_dev_log",
        "source": source,
        "installs": installs,
        "count": len(installs),
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0131/G-0132: USB inventory and drive-letter correlation


def _usb_from_values(values: Any, notes: list[str], label: str) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    for item in _records(values, notes, label):
        key = _clean(_get(item, "key", "path", "key_path"), 1024) or ""
        name = _clean(_get(item, "name", "value_name"), 256)
        if name and name.casefold() not in ("friendlyname", "devicedesc", "service", "(default)"):
            continue
        match = re.search(r"\\(?:enum\\)?(USBSTOR|USB)\\", key, re.IGNORECASE)
        if not match:
            continue
        prefix = match.group(1).upper()
        tail = [part for part in key[match.end():].split("\\") if part]
        if not tail:
            continue
        token = "\\".join([prefix, *tail[:2]]).casefold()
        if not token.strip("\\"):
            continue
        description = _value_text(_get(item, "data", "value"))
        vendor, product = _usb_vendor_product(token)
        devices.append(
            {
                "instance_hash": _sha256(token),
                "device_class": _usb_class_label(token),
                "vendor_id": vendor,
                "product_id": product,
                "description": description[:256] if description and name and name.casefold() in ("friendlyname", "devicedesc") else None,
                "first_seen": _filetime(_get(item, "last_write", "last_write_filetime")),
                "evidence": ["registry"],
            }
        )
    return devices


def inspect_usb_devices(
    reg_values: Any = None, logs: Any = None, *, source: str | None = None
) -> dict[str, Any]:
    """Inventory USB devices from registry exports and/or acquired logs (G-0131).

    Unique instance suffixes are hashed rather than copied. No owner or user
    is inferred from a hive path, and a missing record is not proof that a
    device was never connected.
    """
    notes: list[str] = []
    devices: list[dict[str, Any]] = []
    seen: dict[str, dict[str, Any]] = {}

    def merge(device: dict[str, Any]) -> None:
        key = device["instance_hash"]
        if key in seen:
            target = seen[key]
            if device.get("description") and not target.get("description"):
                target["description"] = device["description"]
            if device.get("first_seen") and (not target.get("first_seen") or device["first_seen"] < target["first_seen"]):
                target["first_seen"] = device["first_seen"]
            target["evidence"] = sorted(set(target["evidence"]) | set(device["evidence"]))
            return
        seen[key] = device
        devices.append(device)

    if reg_values is not None:
        for device in _usb_from_values(reg_values, notes, "USB registry values"):
            merge(device)
    if logs is not None:
        if isinstance(logs, (str, bytes, bytearray)):
            lines = _lines(_as_text(logs), notes)
        else:
            lines = []
            for item in _records(logs, notes, "USB log records"):
                lines.append(str(_get(item, "message", "text", "device_id", "data") or ""))
        for line in lines:
            stamp_match = _SETUP_DATE_RE.search(line)
            stamp = _iso_dt(_parse_us_datetime(stamp_match.group(0))) if stamp_match else None
            for token in _usb_tokens(line):
                normalised = token.casefold()
                vendor, product = _usb_vendor_product(normalised)
                merge(
                    {
                        "instance_hash": _sha256(normalised),
                        "device_class": _usb_class_label(normalised),
                        "vendor_id": vendor,
                        "product_id": product,
                        "description": None,
                        "first_seen": stamp,
                        "evidence": ["log"],
                    }
                )

    by_vendor: dict[str, int] = {}
    for device in devices:
        if device["vendor_id"]:
            by_vendor[device["vendor_id"]] = by_vendor.get(device["vendor_id"], 0) + 1
    _note(notes, "unique instance suffixes are hashed; device_class keeps only the stable class/VID-PID label")
    _note(notes, "no owner is inferred and no serial number is recorded")
    _note(notes, "an absent registry key or log line is not proof that a device was never connected")
    return {
        "artifact": "usb_inventory",
        "source": source,
        "devices": devices,
        "by_vendor": by_vendor,
        "count": len(devices),
        "notes": notes,
    }


def correlate_usb_drive_letters(
    usb_devices: Any, mounted_devices: Any, *, source: str | None = None
) -> dict[str, Any]:
    """Relate USB instances to drive letters from MountedDevices (G-0132)."""
    notes: list[str] = []
    by_hash: dict[str, dict[str, Any]] = {}
    if isinstance(usb_devices, Mapping) and "devices" in usb_devices:
        usb_devices = usb_devices["devices"]
    for item in _records(usb_devices, notes, "USB devices"):
        instance = _clean(_get(item, "instance_id", "device_id", "token"), 1024)
        digest = _clean(_get(item, "instance_hash", "sha256"), 64)
        if instance:
            digest = _sha256(instance.casefold())
        if digest:
            by_hash.setdefault(digest.casefold(), item)

    matches: list[dict[str, Any]] = []
    unmatched_mappings: list[dict[str, Any]] = []
    for item in _records(mounted_devices, notes, "mounted devices"):
        name = _clean(_get(item, "name", "value_name", "key"), 512) or ""
        letter_match = re.search(r"\\DosDevices\\([A-Za-z]:)", name, re.IGNORECASE)
        if not letter_match:
            continue
        raw = _get(item, "data", "value")
        if isinstance(raw, (bytes, bytearray)):
            raw_bytes = bytes(raw)
            try:
                text = raw_bytes.decode("utf-16-le", "replace")
            except UnicodeError:
                text = raw_bytes.decode("utf-8", "replace")
        else:
            text = str(raw or "")
        text = re.sub(r"[\x00-\x1f]", " ", text)
        tokens = _usb_tokens(text)
        if not tokens:
            unmatched_mappings.append({"drive_letter": letter_match.group(1).upper(), "reason": "no USB instance in value"})
            continue
        digest = _sha256(tokens[0].casefold())
        device = by_hash.get(digest)
        entry = {
            "drive_letter": letter_match.group(1).upper(),
            "instance_hash": digest,
            "matched": device is not None,
            "device_class": _usb_class_label(_get(device or {}, "device_class")),
            "evidence": "MountedDevices",
        }
        (matches if device is not None else unmatched_mappings).append(entry)
    _note(notes, "drive letters can be reused and MountedDevices entries can be stale")
    _note(notes, "matching uses hashed instance identifiers; no owner or person is inferred")
    _note(notes, "an unmapped device is not proof it was never connected; no drive letter is not absence of use")
    return {
        "artifact": "usb_drive_letters",
        "source": source,
        "matches": matches,
        "unmatched_mappings": unmatched_mappings,
        "matched_count": len(matches),
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0133/G-0134: session and process event grouping


_RDP_IDS = {
    21: "session_logon",
    22: "shell_start",
    23: "session_logoff",
    24: "session_disconnect",
    25: "session_reconnect",
    1149: "remote_authentication",
    4778: "session_reconnected_audit",
    4779: "session_disconnected_audit",
}


def parse_rdp_sessions(events: Any, *, source: str | None = None) -> dict[str, Any]:
    """Group exported RDP/session events without inferring identity (G-0133)."""
    notes: list[str] = []
    parsed: list[dict[str, Any]] = []
    ignored = 0
    for item in _records(events, notes, "RDP events"):
        event_id = _int(_get(item, "event_id", "EventID", "Id"))
        if event_id not in _RDP_IDS:
            ignored += 1
            continue
        parsed.append(
            {
                "event_id": event_id,
                "label": _RDP_IDS[event_id],
                "timestamp": _timestamp(_get(item, "timestamp", "time_created")),
                "event_record_id": _int(_get(item, "event_record_id", "EventRecordID", "record_id")),
                "session_id": _int(_get(item, "session_id", "SessionID", "SessionId")),
                "channel": _clean(_get(item, "channel", "Channel"), 128),
                "provider": _clean(_get(item, "provider", "Provider"), 128),
                "address": _clean(_get(item, "address", "IpAddress", "ip_address"), 64),
            }
        )

    sessions: dict[str, dict[str, Any]] = {}
    for event in parsed:
        key = f"{event['channel'] or 'unknown'}:{event['session_id'] if event['session_id'] is not None else 'none'}"
        session = sessions.setdefault(
            key,
            {
                "key": key,
                "session_id": event["session_id"],
                "channel": event["channel"],
                "events": [],
                "first": event["timestamp"],
                "last": event["timestamp"],
                "addresses": [],
                "disconnected": False,
            },
        )
        session["events"].append(event["event_id"])
        if event["timestamp"]:
            if session["first"] is None:
                session["first"] = event["timestamp"]
            session["last"] = event["timestamp"]
        if event["address"] and event["address"] not in session["addresses"]:
            session["addresses"].append(event["address"])
        if event["event_id"] in (24, 4779):
            session["disconnected"] = True

    if ignored:
        _note(notes, f"{ignored} event(s) had no recognised session Event ID and were ignored")
    _note(notes, "identity fields are dropped; no user is inferred from an event or session ID")
    _note(notes, "a recorded address can be NAT/proxy and does not identify a person")
    _note(notes, "operational channels can be disabled: missing events are not missing connections")
    return {
        "artifact": "rdp_sessions",
        "source": source,
        "events": parsed,
        "sessions": list(sessions.values()),
        "recognized_count": len(parsed),
        "ignored_count": ignored,
        "notes": notes,
    }


_PROCESS_IDS = {4688: "process_created", 4689: "process_terminated", 1: "process_created_sysmon", 5: "process_terminated_sysmon"}


def group_process_events(events: Any, *, source: str | None = None) -> dict[str, Any]:
    """Pair process creation and termination events when auditing was on (G-0134).

    Pairing is heuristic: PID values are reused and channels may be disabled.
    Command lines are hashed, never copied. Identity fields are dropped.
    """
    notes: list[str] = []
    parsed: list[dict[str, Any]] = []
    ignored = 0
    for item in _records(events, notes, "process events"):
        event_id = _int(_get(item, "event_id", "EventID", "Id"))
        if event_id not in _PROCESS_IDS:
            ignored += 1
            continue
        command = _value_text(_get(item, "command_line", "CommandLine"))
        moment = _parse_dt(_get(item, "timestamp", "time_created"))
        parsed.append(
            {
                "event_id": event_id,
                "label": _PROCESS_IDS[event_id],
                "timestamp": _iso_dt(moment) or _clean(_get(item, "timestamp"), 80),
                "moment": moment,
                "event_record_id": _int(_get(item, "event_record_id", "EventRecordID", "record_id")),
                "process_id": _int(_get(item, "process_id", "ProcessId", "ProcessID")),
                "parent_process_id": _int(_get(item, "parent_process_id", "ParentProcessId")),
                "image": _clean(_get(item, "image", "NewProcessName", "Image"), 512),
                "command_line_sha256": _sha256(command) if command else None,
                "channel": _clean(_get(item, "channel", "Channel"), 128),
            }
        )

    groups: dict[str, dict[str, Any]] = {}
    for event in parsed:
        key = str(event["process_id"]) if event["process_id"] is not None else "none"
        group = groups.setdefault(
            key,
            {
                "key": key,
                "process_id": event["process_id"],
                "channel": event["channel"],
                "image": event["image"],
                "creations": [],
                "terminations": [],
                "duration_seconds": None,
                "ambiguous": False,
            },
        )
        bucket = "creations" if "created" in event["label"] else "terminations"
        group[bucket].append(event)
        if event["image"] and not group["image"]:
            group["image"] = event["image"]

    for group in groups.values():
        group["ambiguous"] = len(group["creations"]) > 1 or len(group["terminations"]) > 1
        if group["creations"] and group["terminations"] and not group["ambiguous"]:
            start = group["creations"][0]["moment"]
            end = group["terminations"][0]["moment"]
            if start is not None and end is not None and end >= start:
                group["duration_seconds"] = (end - start).total_seconds()

    for group in groups.values():
        group.pop("moment", None)
        for bucket in ("creations", "terminations"):
            for event in group[bucket]:
                event.pop("moment", None)

    _note(notes, "process audit and Sysmon can be disabled: missing events are not missing processes")
    _note(notes, "PID reuse makes pairs heuristic; ambiguous groups are flagged")
    _note(notes, "command lines are stored only as digests; identity fields were dropped")
    if ignored:
        _note(notes, f"{ignored} event(s) had no recognised process Event ID and were ignored")
    return {
        "artifact": "process_event_groups",
        "source": source,
        "groups": list(groups.values()),
        "unmatched_creations": sum(len(group["creations"]) for group in groups.values() if not group["terminations"]),
        "unmatched_terminations": sum(len(group["terminations"]) for group in groups.values() if not group["creations"]),
        "recognized_count": len(parsed),
        "ignored_count": ignored,
        "notes": notes,
    }
