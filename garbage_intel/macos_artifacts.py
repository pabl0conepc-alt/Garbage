"""Offline parsers for macOS forensic artifacts.

The module consumes material an analyst has already exported: Unified Logging
exports (JSON lines or ``log show --style syslog`` text), plists describing a
logarchive, and documented/synthetic dumps of FSEvents records. It never runs
system tools, never uses the network and never writes to disk. Timestamps are
kept in the form supplied by the source: strings are preserved verbatim and
plist dates are rendered as ISO 8601 with ``Z`` for UTC, without conversion to
local time.

Every parser is tolerant of missing fields. Optional values become ``None``
(or an empty list) instead of raising, and unreadable records are reported in
the ``skipped``/``warnings`` fields of the result.
"""

from __future__ import annotations

import json
import plistlib
import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

__all__ = [
    "UNKNOWN_SUBSYSTEM",
    "FSEVENT_FLAGS",
    "ITEM_FLAGS",
    "STREAM_FLAGS",
    "parse_log_export",
    "group_by_subsystem",
    "summarize_subsystems",
    "parse_logarchive_plist",
    "read_logarchive_metadata",
    "decode_flags",
    "parse_fsevents",
    "directory_changes",
]

UNKNOWN_SUBSYSTEM = "(unknown)"

MAX_WARNINGS = 20
DEFAULT_MAX_EVENTS = 100_000

# FSEvents bit values from Apple's FSEvents.h. Stream flags occupy the low
# byte; item flags start at bit 8. Without an item-kind bit, a numeric value
# alone does not say whether the dump used file-event semantics.
STREAM_FLAGS: dict[str, int] = {
    "MustScanSubDirs": 0x00000001,
    "UserDropped": 0x00000002,
    "KernelDropped": 0x00000004,
    "EventIdsWrapped": 0x00000008,
    "HistoryDone": 0x00000010,
    "RootChanged": 0x00000020,
    "Mount": 0x00000040,
    "Unmount": 0x00000080,
}

ITEM_FLAGS: dict[str, int] = {
    "ItemCreated": 0x00000100,
    "ItemRemoved": 0x00000200,
    "ItemInodeMetaMod": 0x00000400,
    "ItemRenamed": 0x00000800,
    "ItemModified": 0x00001000,
    "ItemFinderInfoMod": 0x00002000,
    "ItemChangeOwner": 0x00004000,
    "ItemXattrMod": 0x00008000,
    "ItemIsFile": 0x00010000,
    "ItemIsDir": 0x00020000,
    "ItemIsSymlink": 0x00040000,
    "OwnEvent": 0x00080000,
    "ItemIsHardlink": 0x00100000,
    "ItemIsLastHardlink": 0x00200000,
    "ItemCloned": 0x00400000,
}

FSEVENT_FLAGS: dict[str, int] = {**STREAM_FLAGS, **ITEM_FLAGS}

# Bits that switch numeric flags into the item-flag table. ItemCloned is an
# item marker too; leaving it out made decode_flags(0x00400000) return [].
_ITEM_MARKER_MASK = sum(
    ITEM_FLAGS[name]
    for name in (
        "ItemIsFile", "ItemIsDir", "ItemIsSymlink", "OwnEvent",
        "ItemIsHardlink", "ItemIsLastHardlink", "ItemCloned",
    )
)

# Canonical order used both for flag rendering and for choosing one primary
# action per directory event.
_ACTION_PRIORITY = (
    "created",
    "removed",
    "renamed",
    "rescan",
    "root_changed",
    "mount",
    "unmount",
    "modified",
    "metadata",
    "cloned",
    "own_event",
    "observed",
)
_ACTION_BY_FLAG = {
    "ItemCreated": "created",
    "ItemRemoved": "removed",
    "ItemRenamed": "renamed",
    "MustScanSubDirs": "rescan",
    "RootChanged": "root_changed",
    "Mount": "mount",
    "Unmount": "unmount",
    "ItemModified": "modified",
    "ItemInodeMetaMod": "metadata",
    "ItemFinderInfoMod": "metadata",
    "ItemChangeOwner": "metadata",
    "ItemXattrMod": "metadata",
    "ItemCloned": "cloned",
    "OwnEvent": "own_event",
}

_SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d{1,9})?(?:\s?(?:Z|[+-]\d{2}:?\d{2}))?)"
    r"\s+(?:(?P<host>[^\s:]+)\s+)?"
    r"(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?:\((?P<library>[^)]*)\)\s*)?"
    r"(?:\[(?P<subsystem>[^\]]+?)(?::(?P<category>[^\]]+))?\]\s*)?"
    r"(?P<message>.*)$"
)

_FS_FIELD_SEPARATOR = re.compile(r"\s+\|\s+")


def _split_fs_fields(line: str) -> dict[str, str] | None:
    """Split a documented text dump line on *spaced* pipes.

    Requiring whitespace around the separator keeps a flag list such as
    ``ItemRemoved|ItemIsDir`` in a single field.
    """
    fields = [part.strip() for part in _FS_FIELD_SEPARATOR.split(line.strip())]
    if len(fields) == 4 and fields[0].isdigit():
        return {
            "eventId": fields[0],
            "timestamp": fields[1],
            "flags": fields[2],
            "path": fields[3],
        }
    if len(fields) == 3:
        return {
            "eventId": None,
            "timestamp": fields[0],
            "flags": fields[1],
            "path": fields[2],
        }
    return None


_PLIST_NAMES = (
    "Info.plist",
    "Metadata.plist",
    "manifest.plist",
    "Manifest.plist",
)

_TIMESTAMP_LABELS: dict[str, tuple[str, ...]] = {
    "start": ("StartDate", "StartTime", "FirstEventDate", "EarliestEvent", "start", "start_date"),
    "end": ("EndDate", "EndTime", "LastEventDate", "LatestEvent", "end", "end_date"),
    "created": ("CreationDate", "Created", "creation_date", "created_at"),
    "modified": ("ModificationDate", "LastModifiedDate", "modified", "modified_at"),
    "timezone": ("TimeZone", "time_zone"),
}


# ---------------------------------------------------------------------------
# Small conversion helpers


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


def _text_value(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _parse_int(value: Any) -> int | None:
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


def _warn(result: dict[str, Any], message: str) -> None:
    warnings = result["warnings"]
    if len(warnings) < MAX_WARNINGS:
        warnings.append(message)


def _base_result(fmt: str) -> dict[str, Any]:
    return {
        "format": fmt,
        "events": [],
        "lines": 0,
        "parsed": 0,
        "skipped": 0,
        "fallback": 0,
        "truncated": False,
        "warnings": [],
    }


def _finish(result: dict[str, Any], formats: set[str]) -> dict[str, Any]:
    result["format"] = "mixed" if len(formats) > 1 else next(iter(formats), "empty")
    result["parsed"] = len(result["events"])
    return result


# ---------------------------------------------------------------------------
# G-0201: Unified Logging export


def _normalize_log_event(item: Mapping[str, Any], raw: Any, source: str) -> dict[str, Any]:
    """Return a stable record for one JSON object or one syslog line."""
    library = _text_value(_first(item, "library", "libraryPath", "imageName", "source"))
    return {
        "timestamp": _text_value(_first(item, "timestamp", "time", "date", "eventTime")),
        "message": _text_value(
            _first(item, "message", "eventMessage", "composedMessage", "msg")
        )
        or "",
        "subsystem": _text_value(
            _first(item, "subsystem", "subSystem", "subsystemName")
        ),
        "category": _text_value(_first(item, "category", "subsystemCategory")),
        "level": _text_value(_first(item, "level", "logLevel")),
        "event_type": _text_value(_first(item, "eventType", "type", "logType")),
        "process": _text_value(_first(item, "process", "processName", "processImagePath")),
        "pid": _parse_int(_first(item, "pid", "processID", "processId")),
        "thread_id": _parse_int(_first(item, "threadID", "threadId", "tid")),
        "event_id": _parse_int(_first(item, "eventID", "eventId", "id")),
        "activity_id": _parse_int(_first(item, "activityID", "activityId")),
        "library": library,
        "source": source,
        "raw": raw,
    }


def _normalize_syslog_line(line: str) -> tuple[dict[str, Any], bool]:
    match = _SYSLOG_RE.match(line)
    if match is None:
        fallback = _normalize_log_event({}, line, "syslog")
        fallback["message"] = line
        return fallback, True
    groups = match.groupdict()
    return (
        _normalize_log_event(
            {
                "timestamp": groups["timestamp"],
                "process": groups["process"],
                "pid": groups["pid"],
                "library": groups["library"],
                "subsystem": groups["subsystem"],
                "category": groups["category"],
                "message": groups["message"],
            },
            line,
            "syslog",
        ),
        False,
    )


def parse_log_export(
    source: str | bytes, *, max_events: int = DEFAULT_MAX_EVENTS
) -> dict[str, Any]:
    """Parse a Unified Logging export in JSON-lines, JSON or syslog text form.

    The format is detected per record, so a mixed export is accepted. Each
    returned event uses the same key set; absent source fields are ``None``.
    ``raw`` keeps the original JSON object or syslog line for provenance.
    """
    text = _as_text(source)
    result = _base_result("empty")
    if not text.strip():
        return result
    limit = max(0, int(max_events))
    result["lines"] = sum(1 for line in text.splitlines() if line.strip())
    formats: set[str] = set()
    events: list[dict[str, Any]] = result["events"]

    def add(item: Mapping[str, Any], raw: Any) -> bool:
        if len(events) >= limit:
            result["truncated"] = True
            return False
        events.append(_normalize_log_event(item, raw, "json"))
        return True

    stripped = text.strip()
    if stripped[0] in "[{":
        # Also accept a whole JSON array/object, including pretty-printed ones.
        try:
            document = json.loads(stripped)
        except ValueError:
            document = None
        if isinstance(document, (list, dict)):
            items = document if isinstance(document, list) else [document]
            for item in items:
                if isinstance(item, Mapping):
                    if not add(item, dict(item)):
                        break
                else:
                    result["skipped"] += 1
                    _warn(result, "JSON document item is not an object")
            formats.add("json")
            return _finish(result, formats)

    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(events) >= limit:
            result["truncated"] = True
            break
        candidate = line.lstrip()
        if candidate.startswith("{") or candidate.startswith("["):
            try:
                item = json.loads(line)
            except ValueError:
                result["skipped"] += 1
                _warn(result, f"line {number}: invalid JSON")
                continue
            formats.add("json")
            if isinstance(item, list):
                for sub_item in item:
                    if isinstance(sub_item, Mapping):
                        if not add(sub_item, dict(sub_item)):
                            break
                    else:
                        result["skipped"] += 1
                        _warn(result, f"line {number}: JSON array item is not an object")
            elif isinstance(item, Mapping):
                add(item, dict(item))
            else:
                result["skipped"] += 1
                _warn(result, f"line {number}: JSON value is not an object")
        else:
            event, is_fallback = _normalize_syslog_line(line)
            events.append(event)
            if is_fallback:
                result["fallback"] += 1
                _warn(result, f"line {number}: unrecognized syslog line kept as message")
            formats.add("syslog")
    return _finish(result, formats)


def group_by_subsystem(
    events: Iterable[Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Group parsed log events by subsystem; missing values use a sentinel.

    Keys are sorted case-insensitively so the output is deterministic. Input
    events are copied, never modified. Non-mapping items are ignored.
    """
    grouped: dict[str, list[dict[str, Any]]] = {}
    for event in events or ():
        if not isinstance(event, Mapping):
            continue
        value = event.get("subsystem")
        key = str(value) if value not in (None, "") else UNKNOWN_SUBSYSTEM
        grouped.setdefault(key, []).append(dict(event))
    return dict(sorted(grouped.items(), key=lambda pair: (pair[0].casefold(), pair[0])))


def summarize_subsystems(events: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Return one event count per subsystem, using the same grouping rules."""
    return {key: len(items) for key, items in group_by_subsystem(events).items()}


# ---------------------------------------------------------------------------
# G-0202: logarchive metadata


def _plist_timestamp(value: datetime) -> str:
    """Render a plist date without shifting it to another timezone.

    Plist dates are UTC by definition. plistlib may return them as naive
    datetimes; in that case ``Z`` is restored rather than assuming local time.
    """
    text = value.isoformat()
    if text.endswith("+00:00"):
        return text[:-6] + "Z"
    if value.tzinfo is None:
        return text + "Z"
    return text


def _normalize_plist_value(value: Any, depth: int = 0) -> Any:
    if depth > 64:
        return None
    if isinstance(value, datetime):
        return _plist_timestamp(value)
    if isinstance(value, bytes):
        return {"__data_hex__": value.hex()}
    if isinstance(value, Mapping):
        return {str(key): _normalize_plist_value(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_plist_value(item, depth + 1) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def parse_logarchive_plist(data: bytes) -> dict[str, Any]:
    """Read one XML or binary plist and expose its timestamps as source text.

    ``properties`` preserves string values exactly. ``timestamps`` maps the
    usual roles (start/end/created/modified/timezone) to the original value,
    and ``timestamp_keys`` records which source key supplied each one. For
    XML plists ``raw_timestamp_values`` keeps the exact ``<date>`` text, which
    is useful when the original precision differs from plistlib's rendering.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("expected plist bytes")
    raw = bytes(data)
    fmt = "binary" if raw.startswith(b"bplist00") else "xml"
    try:
        loaded = plistlib.loads(raw)
    except Exception as exc:  # malformed XML/binary plists raise several types
        raise ValueError(f"invalid plist: {exc}") from exc
    if not isinstance(loaded, Mapping):
        raise ValueError("plist root is not a dictionary")

    properties = _normalize_plist_value(loaded)
    timestamps: dict[str, Any] = {}
    timestamp_keys: dict[str, str] = {}
    for label, candidates in _TIMESTAMP_LABELS.items():
        for key in candidates:
            if key in properties:
                timestamps[label] = properties[key]
                timestamp_keys[label] = key
                break

    raw_timestamp_values: dict[str, str] = {}
    if fmt == "xml":
        pattern = re.compile(rb"<key>\s*(.*?)\s*</key>\s*<date>\s*(.*?)\s*</date>", re.S)
        for match in pattern.finditer(raw):
            key = match.group(1).decode("utf-8", errors="replace")
            raw_timestamp_values[key] = match.group(2).decode("utf-8", errors="replace").strip()

    return {
        "source": "<memory>",
        "source_plist": None,
        "plist_format": fmt,
        "properties": properties,
        "timestamps": timestamps,
        "timestamp_keys": timestamp_keys,
        "raw_timestamp_values": raw_timestamp_values,
        "warnings": [],
    }


def read_logarchive_metadata(path: str | Path) -> dict[str, Any]:
    """Read metadata plists from a ``.logarchive`` directory or a single plist.

    Files are parsed in a fixed order (``Info.plist`` first). When the same
    property appears in more than one plist the first value wins. Broken
    plists in a directory are skipped with a warning; a broken file passed
    directly raises ``ValueError``.
    """
    target = Path(path).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"logarchive path does not exist: {target}")

    warning_list: list[str] = []
    sources: list[dict[str, Any]] = []
    if target.is_dir():
        candidates = [target / name for name in _PLIST_NAMES if (target / name).is_file()]
        if not candidates:
            candidates = sorted(
                (item for item in target.glob("*.plist") if item.is_file()),
                key=lambda item: item.name,
            )[:20]
        for candidate in candidates:
            try:
                parsed = parse_logarchive_plist(candidate.read_bytes())
            except (OSError, ValueError) as exc:
                warning_list.append(f"could not read {candidate.name}: {exc}")
                continue
            parsed["source_plist"] = candidate.name
            sources.append(parsed)
    elif target.is_file():
        sources.append(parse_logarchive_plist(target.read_bytes()))
        sources[0]["source_plist"] = target.name
    else:
        raise ValueError(f"not a regular file or directory: {target}")

    merged: dict[str, Any] = {
        "source": str(target.absolute()),
        "source_plist": sources[0]["source_plist"] if sources else None,
        "sources": [item["source_plist"] for item in sources],
        "plist_format": sources[0]["plist_format"] if sources else None,
        "properties": {},
        "timestamps": {},
        "timestamp_keys": {},
        "raw_timestamp_values": {},
        "warnings": warning_list,
    }
    for parsed in sources:
        for field in ("properties", "timestamps", "timestamp_keys", "raw_timestamp_values"):
            for key, value in parsed[field].items():
                merged[field].setdefault(key, value)
    if target.is_dir() and not sources and not warning_list:
        warning_list.append("no plist found in logarchive directory")
    return merged


# ---------------------------------------------------------------------------
# G-0203: FSEvents


def _flag_token(token: str) -> str:
    return re.sub(r"^kFSEventStreamEventFlag", "", token.strip(), flags=re.IGNORECASE)


def decode_flags(flags: Any, *, file_events: bool = False) -> list[str]:
    """Decode numeric, textual or list-style FSEvents flags into names.

    Item flags are decoded when ``file_events`` is true, an item-kind bit is
    set, or an item flag name was supplied explicitly; otherwise the numeric
    value is decoded with the stream flag table.
    """
    numeric = 0
    tokens: list[str] = []
    if isinstance(flags, bool):
        return []
    if isinstance(flags, int):
        numeric = flags
    elif isinstance(flags, str):
        token = flags.strip()
        parsed = _parse_int(token)
        if parsed is not None:
            numeric = parsed
        else:
            tokens = [_flag_token(part) for part in re.split(r"[|,+;\s]+", token) if part.strip()]
    elif isinstance(flags, (list, tuple, set, frozenset)):
        for item in flags:
            if isinstance(item, bool):
                continue
            parsed = _parse_int(item) if isinstance(item, int) or isinstance(item, str) else None
            if parsed is not None:
                numeric |= parsed
            elif isinstance(item, str):
                tokens.append(_flag_token(item))
    else:
        return []

    use_item = (
        file_events
        or bool(numeric & _ITEM_MARKER_MASK)
        or any(token in ITEM_FLAGS for token in tokens)
    )
    table = ITEM_FLAGS if use_item else STREAM_FLAGS
    names = [name for name, bit in table.items() if numeric & bit]
    for token in tokens:
        if token and token not in names:
            names.append(token)
    order = {name: index for index, name in enumerate(FSEVENT_FLAGS)}
    names.sort(key=lambda name: order.get(name, len(order)))
    return names


def _numeric_flags(flags: Any) -> int | None:
    if isinstance(flags, (list, tuple, set, frozenset)):
        values = [_numeric_flags(item) for item in flags]
        if not values or any(value is None for value in values):
            return None
        combined = 0
        for value in values:
            combined |= value
        return combined
    return _parse_int(flags)


def _normalize_fs_event(item: Mapping[str, Any], raw: Any, *, file_events: bool) -> dict[str, Any]:
    flag_value = _first(item, "flags", "Flags", "flag", "flagNames", "types")
    flag_names = decode_flags(flag_value, file_events=file_events) if flag_value is not None else []
    explicit_dir = _first(item, "isDir", "is_dir", "isDirectory", "directory")
    if isinstance(explicit_dir, bool):
        is_dir: bool | None = explicit_dir
    elif isinstance(explicit_dir, str):
        is_dir = explicit_dir.strip().lower() in {"1", "true", "yes", "dir", "directory"}
    elif isinstance(explicit_dir, int):
        is_dir = bool(explicit_dir)
    elif "ItemIsDir" in flag_names:
        is_dir = True
    elif "ItemIsFile" in flag_names or "ItemIsSymlink" in flag_names:
        is_dir = False
    else:
        is_dir = None
    return {
        "event_id": _parse_int(_first(item, "eventId", "event_id", "EventID", "id")),
        "timestamp": _text_value(_first(item, "timestamp", "time", "date", "Date", "Time")),
        "path": _text_value(_first(item, "path", "Path", "filePath", "filename", "name")) or None,
        "flags": _numeric_flags(flag_value),
        "flag_names": flag_names,
        "is_dir": is_dir,
        "inode": _parse_int(_first(item, "inode", "inodeNumber", "ino")),
        "destination": _text_value(
            _first(item, "destination", "newPath", "new_path", "target", "to")
        ),
        "raw": raw,
    }


def parse_fsevents(
    source: str | bytes,
    *,
    file_events: bool = False,
    max_events: int = DEFAULT_MAX_EVENTS,
) -> dict[str, Any]:
    """Parse a documented FSEvents JSON/text dump into normalized records.

    Accepted records are JSON objects (JSON lines or one JSON array), or text
    lines ``event_id | timestamp | flags | path`` and ``timestamp | flags |
    path``. ``flags`` may be a hexadecimal/decimal number, a pipe/comma/plus
    separated list of names, or a JSON list.
    """
    text = _as_text(source)
    result = _base_result("empty")
    if not text.strip():
        return result
    limit = max(0, int(max_events))
    result["lines"] = sum(1 for line in text.splitlines() if line.strip())
    formats: set[str] = set()
    events: list[dict[str, Any]] = result["events"]

    def add(item: Mapping[str, Any], raw: Any) -> bool:
        if len(events) >= limit:
            result["truncated"] = True
            return False
        events.append(_normalize_fs_event(item, raw, file_events=file_events))
        return True

    stripped = text.strip()
    if stripped[0] in "[{":
        try:
            document = json.loads(stripped)
        except ValueError:
            document = None
        if isinstance(document, (list, dict)):
            for item in document if isinstance(document, list) else [document]:
                if isinstance(item, Mapping):
                    if not add(item, dict(item)):
                        break
                else:
                    result["skipped"] += 1
                    _warn(result, "JSON document item is not an object")
            formats.add("json")
            return _finish(result, formats)

    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(events) >= limit:
            result["truncated"] = True
            break
        if line.lstrip().startswith("{"):
            try:
                item = json.loads(line)
            except ValueError:
                result["skipped"] += 1
                _warn(result, f"line {number}: invalid JSON")
                continue
            formats.add("json")
            if isinstance(item, Mapping):
                add(item, dict(item))
            else:
                result["skipped"] += 1
                _warn(result, f"line {number}: JSON value is not an object")
            continue

        item = _split_fs_fields(line)
        if item is None:
            result["skipped"] += 1
            _warn(result, f"line {number}: unrecognized FSEvents record")
            continue
        add(item, line)
        formats.add("text")
    return _finish(result, formats)


def directory_changes(
    events: Iterable[Mapping[str, Any]] | Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Return directory-scoped FSEvents changes in deterministic order.

    Accepts either the result of :func:`parse_fsevents` or a bare iterable of
    events. Records without a confirmed directory target are skipped. The
    primary ``action`` follows the priority in ``_ACTION_PRIORITY``; ``actions``
    keeps every decoded action. Paths are POSIX-style, as in FSEvents itself.
    """
    if isinstance(events, Mapping) and "events" in events:
        events = events["events"]
    changes: list[dict[str, Any]] = []
    for event in events or ():
        if not isinstance(event, Mapping):
            continue
        flag_names = [str(name) for name in (event.get("flag_names") or [])]
        if event.get("is_dir") is not True and "ItemIsDir" not in flag_names:
            continue
        path = _text_value(event.get("path"))
        if not path:
            continue
        actions = sorted(
            {
                _ACTION_BY_FLAG[name]
                for name in flag_names
                if name in _ACTION_BY_FLAG
            },
            key=_ACTION_PRIORITY.index,
        )
        changes.append(
            {
                "action": actions[0] if actions else "observed",
                "actions": actions,
                "path": path,
                "parent": str(PurePosixPath(path).parent),
                "timestamp": _text_value(event.get("timestamp")),
                "event_id": _parse_int(event.get("event_id")),
                "flags": _parse_int(event.get("flags")),
                "flag_names": flag_names,
                "inode": _parse_int(event.get("inode")),
                "destination": _text_value(event.get("destination")),
                "raw": event.get("raw"),
            }
        )
    changes.sort(
        key=lambda change: (
            0 if change["timestamp"] else 1,
            change["timestamp"] or "",
            change["event_id"] or 0,
            change["path"],
        )
    )
    return changes
