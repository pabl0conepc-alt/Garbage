"""Offline readers for Windows forensic artifacts (G-0104 -- G-0117).

The first three ideas of the area (G-0101 -- G-0103) already live in
:mod:`garbage_intel.windows_artifacts`; this module deliberately starts at
G-0104. Everything here consumes bytes or text that the caller already holds
in memory. No sample is executed, no system tool or WMI query is run, no file
is opened and no network request is made. Only the Python standard library is
used.

Two rules are applied throughout:

* values that are not actually present are never invented -- missing data is
  ``None``/empty and explained in ``notes``;
* an artifact's presence is described, never promoted to proof of execution.
  Registry and jump-list entries record state, not necessarily activity.

BinXML EVTX payloads and ESE databases (SRUM) are not implemented; callers
must supply records/rows from a trusted exporter. That boundary is explicit in
the returned ``notes``.
"""

from __future__ import annotations

import csv
import io
import json
import re
import struct
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

__all__ = [
    "ArtifactFormatError",
    "LOG_CLEAR_EVENT_IDS",
    "DEFENDER_EVENT_CATEGORIES",
    "detect_record_gaps",
    "analyse_log_clearing",
    "categorise_defender_events",
    "parse_firewall_w3c",
    "summarize_firewall",
    "parse_prefetch",
    "compare_prefetch_inventory",
    "read_hive",
    "parse_amcache",
    "parse_appcompat_cache",
    "parse_srum_export",
    "summarize_srum",
    "parse_destlist",
    "parse_custom_destinations",
    "parse_jump_list",
    "parse_lnk",
    "parse_shell_item_list",
    "reconstruct_shellbags",
    "parse_shellbags_from_hive",
    "compare_hive_snapshots",
    "list_run_keys",
]

MAX_ITEMS = 20_000
MAX_NOTES = 40
_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)


class ArtifactFormatError(ValueError):
    """A binary artifact violates its documented structure."""


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ArtifactFormatError("truncated input")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ArtifactFormatError("truncated input")
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise ArtifactFormatError("truncated input")
    return struct.unpack_from("<Q", data, offset)[0]


def _i32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ArtifactFormatError("truncated input")
    return struct.unpack_from("<i", data, offset)[0]


def _filetime(value: int | None) -> str | None:
    """Render a Windows FILETIME as UTC ISO-8601, or ``None`` when invalid."""
    if not isinstance(value, int) or isinstance(value, bool) or not value:
        return None
    if value >= 0x7FFF_FFFF_FFFF_FFFF:
        return None
    try:
        moment = _EPOCH_1601 + timedelta(microseconds=value // 10)
    except (OverflowError, ValueError):
        return None
    if not 1980 <= moment.year <= 2200:
        return None
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _coerce_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _get(record: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def _notes(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(note for note in items if note))[:MAX_NOTES]


def _records_from(source: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Accept an iterable of mappings, a JSON array or JSON Lines text."""
    notes: list[str] = []
    if isinstance(source, (str, bytes)):
        text = source.decode("utf-8", "replace") if isinstance(source, bytes) else source
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)], notes
        records: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                item = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                notes.append("a JSON line was ignored because it is not valid JSON")
                continue
            if isinstance(item, dict):
                records.append(item)
            elif isinstance(item, list):
                records.extend(entry for entry in item if isinstance(entry, dict))
        if not records and not notes:
            notes.append("no JSON records found in the supplied text")
        return records, notes
    if isinstance(source, Mapping):
        return [dict(source)], notes
    try:
        return [item for item in source if isinstance(item, Mapping)], notes
    except TypeError:
        notes.append("input is not an iterable of records")
        return [], notes


# ---------------------------------------------------------------------------
# G-0104 -- EventRecordID gaps
# ---------------------------------------------------------------------------


def detect_record_gaps(
    records: Any, *, channel: str | None = None, max_ids: int = 10
) -> dict[str, Any]:
    """Find missing ``EventRecordID`` values inside each EVTX channel.

    ``channel`` overrides the per-record channel when the caller already knows
    which file/channel produced the records. Records without an ID are skipped.
    Gaps are reported as observations only: partial exports, circular logging
    and record-ID wrap are all legitimate reasons for a missing number.
    """
    decoded, notes = _records_from(records)
    grouped: dict[str, set[int]] = defaultdict(set)
    skipped = 0
    for record in decoded:
        record_id = _coerce_int(_get(record, "event_record_id", "EventRecordID", "record_id"))
        if record_id is None or record_id < 0:
            skipped += 1
            continue
        name = channel if channel is not None else _get(record, "channel", "Channel")
        key = str(name) if name is not None else "(unspecified)"
        grouped[key].add(record_id)

    gaps: list[dict[str, Any]] = []
    channels: dict[str, dict[str, Any]] = {}
    for name in sorted(grouped):
        ordered = sorted(grouped[name])
        channels[name] = {
            "record_count": len(ordered),
            "min_event_record_id": ordered[0],
            "max_event_record_id": ordered[-1],
        }
        for before, after in zip(ordered, ordered[1:]):
            missing = after - before - 1
            if missing <= 0:
                continue
            if missing > 0x7FFF_FFFF_FFFF:
                notes.append(f"{name}: large ID jump may be a 64-bit wrap-around, not a gap")
                continue
            shown = [before + index for index in range(1, min(missing, max(0, max_ids)) + 1)]
            gaps.append(
                {
                    "channel": name,
                    "after_event_record_id": before,
                    "before_event_record_id": after,
                    "missing_count": missing,
                    "first_missing_ids": shown,
                    "truncated": len(shown) < missing,
                }
            )
    if skipped:
        notes.append(f"{skipped} record(s) had no usable EventRecordID and were skipped")
    if not gaps:
        notes.append("no EventRecordID gap detected in the supplied records")
    notes.append("a gap is not proof of log clearing; partial exports can produce the same pattern")
    return {
        "gaps": gaps,
        "channels": channels,
        "gap_count": len(gaps),
        "records_seen": len(decoded),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0105 -- log clearing records
# ---------------------------------------------------------------------------

LOG_CLEAR_EVENT_IDS: dict[int, tuple[str, str]] = {
    104: ("EventLog", "log_cleared"),
    1102: ("Security", "audit_log_cleared"),
}


def analyse_log_clearing(records: Any) -> dict[str, Any]:
    """Collect the documented log-clear event IDs without inferring absence.

    104 is the classic "log file was cleared" event and 1102 the Security
    audit-log clear. The likely channel is a hint from the event ID; a channel
    present on the record takes precedence.
    """
    decoded, notes = _records_from(records)
    events: list[dict[str, Any]] = []
    ignored = 0
    for record in decoded:
        event_id = _coerce_int(_get(record, "event_id", "EventID", "Id"))
        if event_id not in LOG_CLEAR_EVENT_IDS:
            ignored += 1
            continue
        expected_channel, label = LOG_CLEAR_EVENT_IDS[event_id]
        channel = _get(record, "channel", "Channel") or expected_channel
        events.append(
            {
                "event_id": event_id,
                "label": label,
                "channel": channel,
                "expected_channel": expected_channel,
                "event_record_id": _coerce_int(
                    _get(record, "event_record_id", "EventRecordID", "record_id")
                ),
                "timestamp": _get(record, "timestamp", "time_created", "TimeCreated"),
                "provider": _get(record, "provider", "Provider"),
            }
        )
    events.sort(key=lambda item: (item["event_record_id"] or 0, str(item["timestamp"] or "")))
    by_channel: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        by_channel[str(event["channel"])].append(event)
    if ignored:
        notes.append(f"{ignored} record(s) had no known log-clear Event ID and were ignored")
    if not events:
        notes.append("no log-clear record present")
    notes.append("absence of a clear record does not prove logs were never cleared")
    notes.append("clearing can also remove the evidence of clearing; correlate with other sources")
    return {
        "clear_events": events,
        "by_channel": dict(by_channel),
        "count": len(events),
        "known_event_ids": sorted(LOG_CLEAR_EVENT_IDS),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0106 -- Windows Defender event categories
# ---------------------------------------------------------------------------

# Indicative grouping of documented Defender/Operational IDs. A channel build
# may use a different ID; the mapping is a hint for triage, never a verdict.
DEFENDER_EVENT_CATEGORIES: dict[int, str] = {
    1002: "detection",
    1005: "remediation",
    1006: "remediation",
    1015: "detection",
    1016: "detection",
    1116: "detection",
    1117: "remediation",
    1118: "remediation_error",
    1119: "error",
    1120: "error",
    1121: "quarantine",
    1122: "quarantine",
    1123: "remediation",
    2000: "scan",
    2001: "scan",
    2010: "scan",
    2011: "scan",
    5000: "signature_update",
    5001: "signature_update",
    5002: "signature_update",
    5004: "signature_update",
}


def categorise_defender_events(records: Any) -> dict[str, Any]:
    """Group exported Defender events by documented category."""
    decoded, notes = _records_from(records)
    by_category: dict[str, list[dict[str, Any]]] = defaultdict(list)
    uncategorized: list[dict[str, Any]] = []
    for record in decoded:
        event_id = _coerce_int(_get(record, "event_id", "EventID", "Id"))
        category = DEFENDER_EVENT_CATEGORIES.get(event_id) if event_id is not None else None
        item = {
            "event_id": event_id,
            "category": category,
            "event_record_id": _coerce_int(
                _get(record, "event_record_id", "EventRecordID", "record_id")
            ),
            "timestamp": _get(record, "timestamp", "time_created", "TimeCreated"),
            "channel": _get(record, "channel", "Channel"),
            "provider": _get(record, "provider", "Provider"),
        }
        if category:
            by_category[category].append(item)
        else:
            uncategorized.append(item)
    for items in by_category.values():
        items.sort(key=lambda item: (item["event_record_id"] or 0, str(item["timestamp"] or "")))
    if uncategorized:
        notes.append(
            f"{len(uncategorized)} event(s) had no documented category and were left uncategorized"
        )
    notes.append("category labels are indicative; confirm IDs against the Defender build in use")
    return {
        "by_category": dict(by_category),
        "uncategorized": uncategorized,
        "category_counts": {name: len(items) for name, items in sorted(by_category.items())},
        "event_count": len(decoded),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0107 -- Windows Firewall logs in W3C extended format
# ---------------------------------------------------------------------------

_W3C_ROW_RE = re.compile(r'"[^"]*"|\S+')
_NUMERIC_FIELDS = {"src-port", "dst-port", "size", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode"}


def parse_firewall_w3c(text: str | bytes) -> dict[str, Any]:
    """Read a W3C extended log export from Windows Firewall.

    ``#Fields:`` drives the mapping; rows whose value count differs are kept
    out of ``entries`` and counted in ``skipped`` rather than being guessed at.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    fields: list[str] = []
    metadata: dict[str, str] = {}
    entries: list[dict[str, Any]] = []
    skipped = 0
    notes: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            directive, separator, value = stripped[1:].partition(":")
            directive = directive.strip()
            value = value.strip()
            if separator and directive.lower() == "fields":
                fields = [field.strip() for field in value.replace("\t", " ").split() if field.strip()]
            elif directive:
                metadata[directive] = value
            continue
        if not fields:
            skipped += 1
            continue
        values = [value.strip('"') for value in _W3C_ROW_RE.findall(stripped)]
        if len(values) != len(fields):
            skipped += 1
            continue
        entry = dict(zip(fields, values))
        date = entry.get("date")
        time = entry.get("time")
        if date and time:
            entry["timestamp"] = f"{date}T{time}Z" if "T" not in time else f"{date}T{time}"
        for name in _NUMERIC_FIELDS:
            if name in entry and entry[name].lstrip("-").isdigit():
                entry[name] = int(entry[name])
        if "action" in entry:
            entry["action"] = entry["action"].lower()
        if "protocol" in entry:
            entry["protocol"] = entry["protocol"].upper()
        entries.append(entry)
    if not fields:
        notes.append("no #Fields directive found; no rows could be mapped")
    if skipped:
        notes.append(f"{skipped} row(s) skipped because the value count did not match #Fields")
    notes.append("log rows describe observed network traffic decisions, not by themselves an infection")
    return {
        "format": "w3c",
        "fields": fields,
        "metadata": metadata,
        "entries": entries,
        "entry_count": len(entries),
        "skipped": skipped,
        "notes": _notes(notes),
    }


def summarize_firewall(entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Count parsed firewall rows by action, protocol and pair."""
    by_action: Counter[str] = Counter()
    by_protocol: Counter[str] = Counter()
    by_pair: Counter[tuple[str, str]] = Counter()
    for entry in entries:
        action = str(entry.get("action", "(unknown)")).lower()
        protocol = str(entry.get("protocol", "(unknown)")).upper()
        by_action[action] += 1
        by_protocol[protocol] += 1
        by_pair[(action, protocol)] += 1
    notes = [
        "counts describe only the rows supplied; missing log rows are not known traffic",
        "action/protocol labels are observed decisions, not by themselves proof of compromise",
    ]
    if by_action.get("(unknown)") or by_protocol.get("(unknown)"):
        notes.append("rows without action or protocol were grouped under (unknown)")
    return {
        "by_action": dict(sorted(by_action.items())),
        "by_protocol": dict(sorted(by_protocol.items())),
        "by_action_protocol": {
            f"{action}/{protocol}": count for (action, protocol), count in sorted(by_pair.items())
        },
        "entry_count": sum(by_action.values()),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0108 / G-0109 -- Prefetch files and executable inventory comparison
# ---------------------------------------------------------------------------

_PREFETCH_VERSIONS = {17: 0x54, 23: 0x60, 26: 0x60, 28: 0x60, 30: 0x60, 31: 0xE0}
_PREFETCH_RUN_TABLES = {17: (0x38, 1), 23: (0x60, 8), 26: (0x60, 8), 28: (0x60, 8), 30: (0x60, 8)}
_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_PRINTABLE_RE = re.compile(r"^[\x20-\x7e]+$")


def _utf16_strings(data: bytes, *, min_chars: int = 3, max_chars: int = 2048) -> list[str]:
    """Collect printable UTF-16LE strings without interpreting their meaning."""
    found: list[str] = []
    seen: set[str] = set()
    for start in range(0, max(0, len(data) - 1)):
        unit = data[start : start + 2]
        if unit == b"\x00\x00" or not _PRINTABLE_RE.match(unit.decode("utf-16-le", "replace")):
            continue
        chars: list[str] = []
        for position in range(start, min(len(data) - 1, start + 2 * max_chars), 2):
            pair = data[position : position + 2]
            if pair == b"\x00\x00":
                break
            character = pair.decode("utf-16-le", "replace")
            if not _PRINTABLE_RE.match(character):
                break
            chars.append(character)
        if len(chars) >= min_chars:
            value = "".join(chars)
            if value not in seen:
                seen.add(value)
                found.append(value)
    return found


def _path_candidates(data: bytes) -> list[str]:
    return [value for value in _utf16_strings(data) if _PATH_RE.match(value)]


def _decode_utf16_field(data: bytes, offset: int, chars: int, limit: int = 1024) -> str | None:
    if offset <= 0 or not 0 < chars <= limit or offset + 2 * chars > len(data):
        return None
    value = data[offset : offset + 2 * chars].decode("utf-16-le", "replace").rstrip("\x00")
    return value or None


def parse_prefetch(data: bytes, *, name: str | None = None) -> dict[str, Any]:
    """Read the documented header fields and available times from a Prefetch file.

    MAM-compressed sections are not expanded. Paths are taken from the header
    offsets when they validate, otherwise from printable UTF-16LE strings and
    clearly marked as a heuristic. Run times are FILETIMEs from the version's
    documented run table; they are file contents, not independent proof that a
    program was launched by a person.
    """
    if len(data) < 84:
        raise ArtifactFormatError("truncated Prefetch file")
    version = _u32(data, 0)
    signature_ok = data[4:8] == b"MAM\x04"
    notes: list[str] = []
    if not signature_ok:
        notes.append("missing MAM signature; treat the result as unverified")
    if version not in _PREFETCH_VERSIONS:
        notes.append(f"unrecognised Prefetch version {version}; offsets may be wrong")

    executable: dict[str, Any] = {"path": None, "source": None}
    header_path = _decode_utf16_field(data, _u32(data, 0x10), _u32(data, 0x14))
    if header_path and _PATH_RE.match(header_path):
        executable = {"path": header_path, "source": "header"}
    else:
        candidates = _path_candidates(data)
        if candidates:
            executable = {"path": candidates[0], "source": "heuristic_utf16"}
            notes.append("executable path came from a string scan, not from a validated header offset")

    references: list[dict[str, Any]] = []
    ref_offset = _u32(data, 0x18)
    ref_count = _u32(data, 0x1C)
    if ref_count > MAX_ITEMS:
        notes.append("file reference count exceeds the reader limit and was capped")
        ref_count = MAX_ITEMS
    for index in range(ref_count):
        entry = ref_offset + index * (8 if version >= 23 else 4)
        if entry + 4 > len(data):
            notes.append(f"file reference {index} is outside the file")
            break
        if version >= 23:
            string_offset, chars = _u32(data, entry), _u32(data, entry + 4)
            path = _decode_utf16_field(data, string_offset, chars)
        else:
            string_offset = _u32(data, entry)
            path = _decode_utf16_field(data, string_offset, 512) if string_offset else None
        if path:
            references.append({"path": path, "source": "header"})

    run_times: list[dict[str, Any]] = []
    if version == 31:
        # Recent builds moved the run table; choose the plausible table rather
        # than guessing one, and record which table was used.
        tables = [(0xE0, 8), (0x60, 8)]
    else:
        tables = [_PREFETCH_RUN_TABLES.get(version, (0, 0))]
    for offset, count in tables:
        if not offset or offset + 8 * count > len(data):
            continue
        candidates = []
        for index in range(count):
            value = _u64(data, offset + 8 * index)
            rendered = _filetime(value)
            if rendered:
                candidates.append(
                    {
                        "timestamp": rendered,
                        "timestamp_filetime": value,
                        "offset": offset + 8 * index,
                        "source": f"run_table_0x{offset:X}",
                    }
                )
        if len(candidates) > len(run_times):
            run_times = candidates
    seen_times: set[int] = set()
    run_times = [
        item
        for item in run_times
        if not (item["timestamp_filetime"] in seen_times or seen_times.add(item["timestamp_filetime"]))
    ]
    notes.append("MAM-compressed content is not expanded; references may be incomplete")
    notes.append("Prefetch timestamps describe file state, not proof of who ran an application")
    return {
        "format": "prefetch",
        "file_name": name,
        "version": version,
        "signature_ok": signature_ok,
        "executable": executable,
        "references": references,
        "run_times": run_times,
        "notes": _notes(notes),
    }


def _normalize_windows_path(value: Any) -> str:
    text = str(value).strip().strip('"').replace("/", "\\")
    if text.lower().startswith("\\\\?\\"):
        text = text[4:]
    parts = [part for part in re.split(r"\\+", text) if part]
    return "\\".join(parts).casefold()


def _iter_paths(source: Any) -> list[str]:
    if isinstance(source, (str, bytes)):
        return [source.decode("utf-8", "replace") if isinstance(source, bytes) else source]
    if isinstance(source, Mapping):
        source = [source]
    result: list[str] = []
    try:
        for item in source:
            if isinstance(item, (str, bytes)):
                result.append(item.decode("utf-8", "replace") if isinstance(item, bytes) else item)
            elif isinstance(item, Mapping):
                path = _get(item, "path", "executable", "name", "file_path")
                if isinstance(path, Mapping):
                    path = _get(path, "path", "name")
                if path is not None:
                    result.append(str(path))
    except TypeError:
        return result
    return result


def compare_prefetch_inventory(prefetch: Any, executables: Any) -> dict[str, Any]:
    """Compare Prefetch paths with an executable inventory from the same image.

    Full normalized paths are a strong match; a matching file name alone is
    weak and labelled as such. The result never asserts that a program ran.
    """
    entries = [_iter_paths(item) for item in _iter_paths(prefetch)] if not isinstance(prefetch, Mapping) else [_iter_paths(prefetch)]
    inventory = {_normalize_windows_path(path): path for path in _iter_paths(executables) if path}
    basenames: dict[str, list[str]] = defaultdict(list)
    for normalized, original in inventory.items():
        basenames[normalized.rsplit("\\", 1)[-1]].append(original)

    matched: list[dict[str, Any]] = []
    prefetch_only: list[dict[str, Any]] = []
    for paths in entries:
        if not paths:
            continue
        path = paths[0]
        normalized = _normalize_windows_path(path)
        if normalized in inventory:
            matched.append({"prefetch_path": path, "inventory_path": inventory[normalized], "match_type": "path"})
            continue
        base = normalized.rsplit("\\", 1)[-1]
        weak = basenames.get(base, [])
        if len(weak) == 1:
            matched.append({"prefetch_path": path, "inventory_path": weak[0], "match_type": "basename"})
        else:
            prefetch_only.append({"prefetch_path": path, "candidates": weak})
    matched_paths = {_normalize_windows_path(item["prefetch_path"]) for item in matched}
    inventory_only = [
        original for normalized, original in inventory.items() if normalized not in matched_paths
    ]
    notes = [
        "comparison is path-based only; it does not establish execution or file identity",
        "basename matches are weak and must be reviewed before being treated as the same file",
    ]
    return {
        "matched": matched,
        "prefetch_only": prefetch_only,
        "inventory_only": inventory_only,
        "counts": {
            "matched": len(matched),
            "prefetch_only": len(prefetch_only),
            "inventory_only": len(inventory_only),
        },
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# Offline registry hive reader (foundation for G-0110, G-0116 and G-0117)
# ---------------------------------------------------------------------------

_HIVE_BASE = 0x1000
_VALUE_TYPES = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    11: "REG_QWORD",
}


def _hive_cell(data: bytes, offset: int) -> bytes:
    if offset <= 0 or offset + 4 > len(data) - _HIVE_BASE:
        raise ArtifactFormatError("registry cell offset outside hive")
    position = _HIVE_BASE + offset
    size = _i32(data, position)
    if size >= -4 or size == -0x8000_0000:
        raise ArtifactFormatError("registry cell is free or has an invalid size")
    length = -size - 4
    if position + 4 + length > len(data):
        raise ArtifactFormatError("registry cell extends past the end of the hive")
    return data[position + 4 : position + 4 + length]


def _decode_value_data(raw: bytes, value_type: int) -> Any:
    if value_type in (1, 2, 6):
        return raw.decode("utf-16-le", "replace").rstrip("\x00")
    if value_type == 7:
        return [part for part in raw.decode("utf-16-le", "replace").split("\x00") if part]
    if value_type == 4 and len(raw) >= 4:
        return int.from_bytes(raw[:4], "little")
    if value_type == 5 and len(raw) >= 4:
        return int.from_bytes(raw[:4], "big")
    if value_type == 11 and len(raw) >= 8:
        return int.from_bytes(raw[:8], "little")
    return raw.hex()


def read_hive(data: bytes, *, hive_name: str | None = None) -> dict[str, Any]:
    """Read keys and values from a ``regf`` hive supplied as bytes.

    Stable keys and values are stored as a path -> metadata mapping (keys are
    case-insensitive like the registry itself). Volatile cells are not present
    in a hive file. Unsupported subkey lists or corrupt cells become notes;
    the rest of the hive is still returned.
    """
    if len(data) < _HIVE_BASE + 32 or data[:4] != b"regf":
        raise ArtifactFormatError("not a regf hive")
    notes: list[str] = []
    major, minor = _u16(data, 0x14), _u16(data, 0x18)
    header_last_write = _filetime(_u64(data, 0x0C))
    root_offset = _u32(data, 0x24)
    keys: dict[str, dict[str, Any]] = {}
    key_count = 0

    def parse_value(cell_offset: int, owner: str) -> dict[str, Any] | None:
        try:
            raw = _hive_cell(data, cell_offset)
            if raw[:2] != b"vk" or len(raw) < 0x14:
                notes.append(f"{owner}: value cell is not a vk record")
                return None
            name_length = _u16(raw, 2)
            data_size = _u32(raw, 4)
            data_offset = _u32(raw, 8)
            value_type = _u32(raw, 0x0C)
            name = raw[0x14 : 0x14 + name_length].decode("ascii", "replace")
            if data_size <= 4:
                raw_data = struct.pack("<I", data_offset)[:data_size]
            else:
                try:
                    block = _hive_cell(data, data_offset)
                except ArtifactFormatError:
                    notes.append(f"{owner}: value {name!r} points outside the hive")
                    return None
                if data_size > 0x4000 and block[:2] == b"db":
                    segment_count = min(_u32(block, 4), 256)
                    raw_data = b"".join(
                        _hive_cell(data, _u32(block, 8 + 4 * index))[:0x4000]
                        for index in range(segment_count)
                        if 8 + 4 * index + 4 <= len(block)
                    )[:data_size]
                else:
                    raw_data = block[:data_size]
            return {
                "name": name,
                "type": _VALUE_TYPES.get(value_type, f"REG_UNKNOWN_{value_type}"),
                "type_id": value_type,
                "data": _decode_value_data(raw_data, value_type),
                "data_size": data_size,
                "raw_hex": raw_data.hex(),
            }
        except ArtifactFormatError:
            notes.append(f"{owner}: unreadable value cell")
            return None

    def subkey_offsets(list_offset: int) -> list[int]:
        offsets: list[int] = []
        pending = [(list_offset, 0)]
        visited: set[int] = set()
        while pending and len(offsets) < MAX_ITEMS:
            offset, depth = pending.pop()
            if offset in visited or depth > 16:
                continue
            visited.add(offset)
            try:
                raw = _hive_cell(data, offset)
            except ArtifactFormatError:
                notes.append("subkey list offset is outside the hive")
                continue
            signature = raw[:2]
            if signature in (b"lf", b"lh"):
                count = min(_u16(raw, 2), MAX_ITEMS - len(offsets))
                offsets.extend(_u32(raw, 4 + 8 * index) for index in range(count) if 4 + 8 * index + 8 <= len(raw))
            elif signature == b"li":
                count = min(_u16(raw, 2), MAX_ITEMS - len(offsets))
                offsets.extend(_u32(raw, 4 + 4 * index) for index in range(count) if 4 + 4 * index + 4 <= len(raw))
            elif signature == b"ri":
                count = min(_u16(raw, 2), 1024)
                pending.extend((_u32(raw, 4 + 4 * index), depth + 1) for index in range(count) if 4 + 4 * index + 4 <= len(raw))
            else:
                notes.append(f"unsupported subkey list signature {signature!r}")
        return offsets

    def parse_key(cell_offset: int, parent_path: str, depth: int) -> None:
        nonlocal key_count
        if depth > 64 or key_count >= MAX_ITEMS:
            if key_count >= MAX_ITEMS:
                notes.append(f"key limit {MAX_ITEMS} reached; remaining keys were not read")
            return
        try:
            raw = _hive_cell(data, cell_offset)
        except ArtifactFormatError:
            notes.append("key cell offset is outside the hive")
            return
        if raw[:2] != b"nk" or len(raw) < 0x4C:
            notes.append("key cell is not an nk record")
            return
        name_length = _u16(raw, 0x48)
        name = raw[0x4C : 0x4C + name_length].decode("utf-16-le", "replace").rstrip("\x00")
        # The root cell has an empty name; children of the root are addressed
        # by their own name only, exactly as in a registry path.
        path = f"{parent_path}\\{name}" if parent_path else name
        storage_path = path or "(root)"
        last_write = _filetime(_u64(raw, 4))
        values: dict[str, dict[str, Any]] = {}
        value_count = _u32(raw, 0x24)
        value_list = _u32(raw, 0x28)
        if 0 < value_count <= MAX_ITEMS and value_list:
            try:
                list_cell = _hive_cell(data, value_list)
                for index in range(value_count):
                    if 4 * index + 4 > len(list_cell):
                        notes.append(f"{path}: value list is shorter than the declared count")
                        break
                    value = parse_value(_u32(list_cell, 4 * index), path)
                    if value is not None:
                        values[value["name"].casefold()] = value
            except ArtifactFormatError:
                notes.append(f"{path}: value list offset is outside the hive")
        keys[storage_path.casefold()] = {
            "path": storage_path,
            "last_written": last_write,
            "values": values,
            "depth": depth,
        }
        key_count += 1
        subkey_count = _u32(raw, 0x14)
        subkey_list = _u32(raw, 0x1C)
        if subkey_count and subkey_list:
            for child in subkey_offsets(subkey_list):
                parse_key(child, path, depth + 1)

    parse_key(root_offset, "", 0)
    for key in keys.values():
        key["values"] = dict(sorted(key["values"].items()))
    return {
        "format": "regf",
        "hive": hive_name,
        "version": f"{major}.{minor}",
        "last_written": header_last_write,
        "keys": dict(sorted(keys.items())),
        "key_count": len(keys),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0110 -- Amcache historical application inventory
# ---------------------------------------------------------------------------

_AMCACHE_FIELDS = {
    "01": "path",
    "02": "file_name",
    "03": "extension",
    "04": "file_size",
    "05": "company",
    "06": "file_description",
    "07": "file_version",
    "0b": "last_modified_filetime",
    "0c": "last_modified_filetime_2",
    "0f": "sha1",
}
_AMCACHE_TIMES = {"0b", "0c"}


def _hive_source(source: Any) -> dict[str, Any]:
    if isinstance(source, bytes):
        return read_hive(source)
    if isinstance(source, Mapping) and source.get("format") == "regf" and "keys" in source:
        return dict(source)
    raise ArtifactFormatError("expected regf bytes or the result of read_hive()")


def parse_amcache(source: Any, *, hive_name: str | None = "Amcache.hve") -> dict[str, Any]:
    """Read Amcache ``Root\\File`` subkeys as a historical inventory.

    Value names are the documented two-character identifiers; the mapping to
    friendly labels is indicative and the raw names are kept alongside it.
    An entry says the file was known to Amcache at some point, not that it
    exists now or that anybody executed it.
    """
    hive = _hive_source(source)
    entries: list[dict[str, Any]] = []
    for key in hive["keys"].values():
        path = key["path"].casefold()
        if path == "root\\file" or "\\root\\file\\" not in f"\\{path}":
            continue
        fields: dict[str, Any] = {}
        raw_names: list[str] = []
        for name, value in key["values"].items():
            raw_names.append(value["name"])
            field = _AMCACHE_FIELDS.get(name, name)
            data = value["data"]
            filetime_value: int | None = None
            if isinstance(data, int):
                filetime_value = data
            elif value["type_id"] == 3 and isinstance(data, str) and len(data) == 16:
                try:
                    filetime_value = int.from_bytes(bytes.fromhex(data), "little")
                except ValueError:
                    filetime_value = None
            if name in _AMCACHE_TIMES and filetime_value is not None:
                fields[field] = {
                    "filetime": filetime_value,
                    "timestamp": _filetime(filetime_value),
                }
            else:
                fields[field] = data
        path_value = fields.get("path")
        entries.append(
            {
                "key_path": key["path"],
                "path": path_value,
                "fields": fields,
                "raw_value_names": sorted(raw_names),
                "last_written": key["last_written"],
            }
        )
    entries.sort(key=lambda item: item["key_path"].casefold())
    notes = [
        "Amcache entries are historical inventory records, not proof of execution or current presence",
        "value-name labels are indicative; raw value names are preserved in raw_value_names",
    ]
    return {
        "format": "amcache",
        "hive": hive_name,
        "entries": entries,
        "count": len(entries),
        "notes": _notes(hive["notes"] + notes),
    }


# ---------------------------------------------------------------------------
# G-0111 -- AppCompatCache with explicit evidentiary limits
# ---------------------------------------------------------------------------


def _appcompat_entry(data: bytes, offset: int) -> dict[str, Any]:
    paths = [value for value in _utf16_strings(data) if _PATH_RE.match(value)]
    path = max(paths, key=len) if paths else None
    times: list[dict[str, Any]] = []
    for position in range(0, max(0, len(data) - 7), 2):
        rendered = _filetime(_u64(data, position))
        if rendered:
            times.append({"timestamp": rendered, "offset": offset + position})
        if len(times) >= 4:
            break
    return {
        "offset": offset,
        "length": len(data),
        "path": path,
        "path_source": "utf16_scan" if path else None,
        "candidate_filetimes": times,
    }


def parse_appcompat_cache(data: bytes) -> dict[str, Any]:
    """Read the two common AppCompatCache layouts without claiming execution.

    Entries are cache state copied from file metadata. Paths and timestamps
    are marked as scanned candidates where the binary layout is ambiguous, so
    a caller cannot mistake them for a validated execution record.
    """
    if len(data) < 8:
        raise ArtifactFormatError("truncated AppCompatCache value")
    version = _u32(data, 0)
    declared = _u32(data, 4)
    entries: list[dict[str, Any]] = []
    notes: list[str] = []
    if version in (2, 3, 4, 5, 6, 7) and 0 < declared <= MAX_ITEMS:
        format_hint = "win8plus"
        position = 8
        for index in range(declared):
            if position + 2 > len(data):
                notes.append("AppCompatCache ends before all declared entries")
                break
            size = _u16(data, position)
            if size < 8 or position + size > len(data):
                notes.append(f"entry {index} has an invalid length and was skipped")
                break
            entries.append(_appcompat_entry(data[position : position + size], position))
            position += size
    else:
        format_hint = "win7_or_unknown"
        count = version if 0 < version <= MAX_ITEMS else 0
        position = 128 if len(data) >= 128 else 0
        entry_size = 392
        for index in range(count):
            start = position + index * entry_size
            if start + entry_size > len(data):
                notes.append("fixed-size entry table is truncated")
                break
            entries.append(_appcompat_entry(data[start : start + entry_size], start))
    notes.append("AppCompatCache is not standalone proof of execution; correlate with other artifacts")
    notes.append("timestamps may be copied from target file metadata, not from program execution")
    return {
        "format": "appcompat_cache",
        "format_hint": format_hint,
        "declared_entries": declared if format_hint == "win8plus" else version,
        "entries": entries,
        "count": len(entries),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0112 -- SRUM exports grouped by application and period
# ---------------------------------------------------------------------------

_SRUM_ALIASES = {
    "application": "application",
    "exe_name": "application",
    "executable": "application",
    "process": "application",
    "resource": "resource",
    "resource_id": "resource",
    "timestamp": "timestamp",
    "time": "timestamp",
    "start_time": "timestamp",
    "cpu_time": "cpu_time",
    "duration": "duration",
    "bytes_sent": "bytes_sent",
    "bytes_received": "bytes_received",
}
_SRUM_NUMERIC_RE = re.compile(r"^[+-]?\d+(?:[.,]\d+)?$")


def _srum_number(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    text = str(value).strip().replace(",", "")
    if not _SRUM_NUMERIC_RE.match(str(value).strip()):
        return None
    number = float(text) if "." in text else int(text)
    return number


def parse_srum_export(text: str | bytes, *, delimiter: str | None = None) -> dict[str, Any]:
    """Read a tabular SRUM export produced by a trusted offline tool.

    The ESE database itself is not parsed here. Rows may use the field names
    from the exporter plus the common aliases in ``_SRUM_ALIASES``; numeric
    values are converted when they look numeric and otherwise kept verbatim.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    first = next((line for line in text.splitlines() if line.strip()), "")
    if delimiter is None:
        delimiter = "\t" if "\t" in first else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    columns = [column.strip() for column in (reader.fieldnames or [])]
    rows: list[dict[str, Any]] = []
    skipped = 0
    for raw in reader:
        row: dict[str, Any] = {}
        for key, value in raw.items():
            if key is None:
                continue
            name = _SRUM_ALIASES.get(str(key).strip().lower(), str(key).strip().lower().replace(" ", "_"))
            converted = _srum_number(value) if value is not None else None
            row[name] = converted if converted is not None else (value or None)
        if not any(value is not None and value != "" for value in row.values()):
            skipped += 1
            continue
        rows.append(row)
    notes = [
        "SRUM ESE databases are not parsed; supply rows from a trusted offline exporter",
        "numeric-looking fields were converted; other values are kept as exported text",
    ]
    if skipped:
        notes.append(f"{skipped} empty row(s) were skipped")
    return {
        "format": "srum_export",
        "columns": columns,
        "rows": rows,
        "row_count": len(rows),
        "skipped": skipped,
        "notes": _notes(notes),
    }


def summarize_srum(rows: Iterable[Mapping[str, Any]], *, period: str = "day") -> dict[str, Any]:
    """Aggregate exported SRUM rows by application and calendar period."""
    width = {"hour": 13, "day": 10, "month": 7, "all": 0}.get(period)
    if width is None:
        raise ValueError("period must be one of: hour, day, month, all")
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    numeric_fields: set[str] = set()
    for row in rows:
        application = str(row.get("application") or row.get("exe_name") or "(unknown)")
        stamp = str(row.get("timestamp") or row.get("time") or "")
        bucket = stamp[:width] if width else "all"
        key = (application, bucket)
        group = groups.setdefault(
            key, {"application": application, "period": bucket, "sessions": 0, "totals": defaultdict(float)}
        )
        group["sessions"] += 1
        for name, value in row.items():
            number = _srum_number(value)
            if number is None:
                continue
            numeric_fields.add(name)
            group["totals"][name] += number
    result = []
    for key in sorted(groups):
        group = groups[key]
        totals = dict(group["totals"])
        totals = {
            name: int(value) if float(value).is_integer() else value for name, value in totals.items()
        }
        result.append({**group, "totals": totals})
    return {
        "groups": result,
        "group_count": len(result),
        "period": period,
        "numeric_fields": sorted(numeric_fields),
        "notes": _notes(
            ["totals describe only the exported rows; missing rows are not zero consumption"]
        ),
    }


# ---------------------------------------------------------------------------
# G-0113 -- Jump Lists (DestList and custom destinations)
# ---------------------------------------------------------------------------


def _utf16_occurrences(data: bytes, *, min_chars: int = 3, max_chars: int = 2048) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for start in range(0, max(0, len(data) - 1)):
        pair = data[start : start + 2]
        if pair == b"\x00\x00" or not _PRINTABLE_RE.match(pair.decode("utf-16-le", "replace")):
            continue
        chars: list[str] = []
        for position in range(start, min(len(data) - 1, start + 2 * max_chars), 2):
            pair = data[position : position + 2]
            character = pair.decode("utf-16-le", "replace")
            if pair == b"\x00\x00" or not _PRINTABLE_RE.match(character):
                break
            chars.append(character)
        if len(chars) >= min_chars:
            found.append((start, "".join(chars)))
    return found


def _destinations(data: bytes) -> list[dict[str, Any]]:
    destinations: list[dict[str, Any]] = []
    for offset, value in _utf16_occurrences(data):
        if not _PATH_RE.match(value):
            continue
        times: list[dict[str, Any]] = []
        end = min(len(data) - 7, offset + 2 * len(value) + 512)
        for position in range(max(0, offset - 256), end + 1, 2):
            rendered = _filetime(_u64(data, position))
            if rendered:
                times.append({"timestamp": rendered, "offset": position})
            if len(times) >= 4:
                break
        destinations.append({"offset": offset, "path": value, "candidate_filetimes": times})
    return destinations


def parse_destlist(data: bytes, *, stream_name: str | None = None) -> dict[str, Any]:
    """Read path-like strings and nearby FILETIMEs from a ``DestList`` stream.

    The exact entry structure varies between Windows releases. Values are
    reported as candidates with their byte offsets rather than being forced
    into one layout; ``stream_name`` is the only source for the list kind.
    """
    if len(data) < 8:
        raise ArtifactFormatError("truncated DestList stream")
    version = _u32(data, 0)
    declared = _u32(data, 4)
    kind = "automatic" if stream_name and "destlist" in stream_name.casefold() else "unspecified"
    notes = [
        "destinations were found by scanning UTF-16LE strings, not by a release-specific entry parser",
        "FILETIMEs are candidates near each string and need corroboration",
        "a jump-list entry records a destination, not proof that a person opened it",
    ]
    if declared > MAX_ITEMS:
        notes.append("declared entry count is implausible and was not used to limit the scan")
    return {
        "format": "destlist",
        "stream_name": stream_name,
        "kind": kind,
        "version": version,
        "declared_entries": declared,
        "destinations": _destinations(data),
        "notes": _notes(notes),
    }


def parse_custom_destinations(data: bytes, *, stream_name: str | None = None) -> dict[str, Any]:
    """Read a custom-destinations stream without decoding its section table."""
    parsed = parse_destlist(data, stream_name=stream_name or "customDestinations")
    parsed["format"] = "custom_destinations"
    parsed["kind"] = "custom"
    return parsed


def _read_cfb_streams(data: bytes) -> dict[str, bytes] | None:
    """Minimal read-only CFB/OLE stream extractor for jump-list containers."""
    if len(data) < 512 or data[:8] != bytes.fromhex("d0cf11e0a1b11ae1"):
        return None
    sector_shift = _u16(data, 0x1E)
    if sector_shift not in (9, 12):
        return None
    sector_size = 1 << sector_shift
    mini_size = 1 << _u16(data, 0x20)
    fat_count = _u32(data, 0x2C)
    directory_start = _u32(data, 0x30)
    cutoff = _u32(data, 0x38)
    mini_fat_start, mini_fat_count = _u32(data, 0x3C), _u32(data, 0x40)

    def sector_bytes(identifier: int) -> bytes | None:
        position = (identifier + 1) * sector_size if sector_shift == 12 else 512 + identifier * sector_size
        if position < 0 or position + sector_size > len(data):
            return None
        return data[position : position + sector_size]

    fat_sectors = [_u32(data, 0x4C + 4 * index) for index in range(109)]
    fat_sectors = [identifier for identifier in fat_sectors if identifier < 0xFFFF_FFFA][:fat_count]
    fat: list[int] = []
    for identifier in fat_sectors:
        block = sector_bytes(identifier)
        if block is None:
            break
        fat.extend(struct.unpack_from(f"<{sector_size // 4}I", block, 0))

    def chain(start: int, table: list[int]) -> list[int]:
        result: list[int] = []
        current = start
        while 0 <= current < 0xFFFF_FFFA and len(result) < MAX_ITEMS:
            if current >= len(table):
                break
            result.append(current)
            current = table[current]
        return result

    directory = b"".join(
        block for identifier in chain(directory_start, fat) if (block := sector_bytes(identifier)) is not None
    )
    entries: list[dict[str, Any]] = []
    for index in range(len(directory) // 128):
        item = directory[index * 128 : (index + 1) * 128]
        name_length = _u16(item, 0x40)
        name = item[: max(0, min(name_length - 2, 64))].decode("utf-16-le", "replace")
        size = _u64(item, 0x78) if sector_shift == 12 else _u32(item, 0x78)
        entries.append(
            {
                "name": name,
                "type": item[0x42],
                "left": _u32(item, 0x44),
                "right": _u32(item, 0x48),
                "child": _u32(item, 0x4C),
                "start": _u32(item, 0x74),
                "size": size,
            }
        )
    if not entries:
        return None

    def read_stream(entry: dict[str, Any]) -> bytes:
        size = entry["size"]
        if not size:
            return b""
        if size < cutoff:
            mini_fat: list[int] = []
            for identifier in chain(mini_fat_start, fat)[:mini_fat_count]:
                block = sector_bytes(identifier)
                if block is None:
                    break
                mini_fat.extend(struct.unpack_from(f"<{sector_size // 4}I", block, 0))
            container = b"".join(
                block for identifier in chain(entries[0]["start"], fat) if (block := sector_bytes(identifier)) is not None
            )
            return b"".join(
                container[index * mini_size : (index + 1) * mini_size]
                for index in chain(entry["start"], mini_fat)
            )[:size]
        return b"".join(
            block for identifier in chain(entry["start"], fat) if (block := sector_bytes(identifier)) is not None
        )[:size]

    streams: dict[str, bytes] = {}
    pending = [entries[0]["child"]]
    seen: set[int] = set()
    while pending and len(streams) < 512:
        index = pending.pop()
        if index in seen or index >= len(entries):
            continue
        seen.add(index)
        entry = entries[index]
        pending.extend((entry["left"], entry["right"], entry["child"]))
        if entry["type"] == 2 and entry["name"]:
            streams[entry["name"]] = read_stream(entry)
    return streams


def parse_jump_list(data: bytes, *, stream_name: str | None = None) -> dict[str, Any]:
    """Read automatic and custom Jump List streams from acquired profiles.

    Accepts either a raw stream (with ``stream_name`` describing it) or a CFB
    container holding ``DestList``/``customDestinations`` streams. Nothing is
    launched and no profile path is resolved on disk.
    """
    streams = _read_cfb_streams(data)
    if streams is None:
        text = data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)
        raw = data if isinstance(data, bytes) else text.encode("utf-8", "replace")
        name = stream_name or ""
        if "custom" in name.casefold():
            parsed = parse_custom_destinations(raw, stream_name=name)
        else:
            parsed = parse_destlist(raw, stream_name=name)
        return {**parsed, "container": "raw_stream"}
    results: list[dict[str, Any]] = []
    for name, content in sorted(streams.items()):
        if "destlist" in name.casefold():
            results.append(parse_destlist(content, stream_name=name))
        elif "custom" in name.casefold():
            results.append(parse_custom_destinations(content, stream_name=name))
    notes = ["streams without a recognised Jump List name were ignored"]
    if not results:
        notes.append("no DestList or customDestinations stream found in the container")
    return {
        "format": "jumplist",
        "container": "cfb",
        "streams": results,
        "stream_count": len(results),
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0114 -- LNK targets and timestamps
# ---------------------------------------------------------------------------

_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_LNK_FLAGS = {
    0x00000001: "has_link_target_id_list",
    0x00000002: "has_link_info",
    0x00000004: "has_name",
    0x00000008: "has_relative_path",
    0x00000010: "has_working_dir",
    0x00000020: "has_arguments",
    0x00000040: "has_icon_location",
    0x00000080: "is_unicode",
    0x00000200: "has_exp_string",
    0x00000100: "force_no_link_info",
    0x00002000: "run_as_user",
    0x00040000: "force_no_link_track",
}
_LNK_STRINGS = (
    (0x00000004, "name"),
    (0x00000008, "relative_path"),
    (0x00000010, "working_directory"),
    (0x00000020, "arguments"),
    (0x00000040, "icon_location"),
)


def _read_cstring(data: bytes, offset: int) -> str | None:
    if offset <= 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset)
    raw = data[offset : end if end >= 0 else len(data)]
    return raw.decode("cp1252", "replace") or None


def parse_lnk(data: bytes) -> dict[str, Any]:
    """Extract declared LNK targets, timestamps and extra-block signatures.

    Timestamps and paths are values stored in the shortcut itself. They are
    not validated against the target and are never presented as proof that the
    target was opened or that a particular person created the shortcut.
    """
    if len(data) < 0x4C or _u32(data, 0) != 0x4C or data[4:20] != _LNK_CLSID:
        raise ArtifactFormatError("not a shell link (LNK) file")
    flags = _u32(data, 0x14)
    unicode_strings = bool(flags & 0x00000080)
    notes: list[str] = []
    target: dict[str, Any] = {"local_path": None, "network_path": None, "relative_path": None}
    position = 0x4C
    if flags & 0x00000001:
        if position + 2 > len(data):
            notes.append("LinkTargetIDList size field is truncated")
        else:
            size = _u16(data, position)
            position += 2 + size
            if position > len(data):
                notes.append("LinkTargetIDList extends past the end of the file")
                position = len(data)

    if flags & 0x00000002 and not flags & 0x00000100 and position + 4 <= len(data):
        link_info_size = _u32(data, position)
        end = position + link_info_size if 0 < link_info_size <= len(data) - position else len(data)
        info = data[position:end]
        if link_info_size and end == len(data) and link_info_size > len(data) - position:
            notes.append("LinkInfo size exceeds the data present; scanning the available bytes")
        if len(info) >= 0x18:
            info_flags = _u32(info, 4)
            local_offset = _u32(info, 8)
            network_offset = _u32(info, 0x10)
            if info_flags & 0x00000001:
                target["local_path"] = _read_cstring(info, local_offset)
            if info_flags & 0x00000002:
                target["network_path"] = _read_cstring(info, network_offset)
        position = end

    strings: dict[str, Any] = {}
    for bit, label in _LNK_STRINGS:
        if not flags & bit:
            continue
        if position + 2 > len(data):
            notes.append(f"string field {label} is truncated")
            break
        count = _u16(data, position)
        width = 2 if unicode_strings else 1
        start = position + 2
        end = start + count * width
        if end > len(data):
            notes.append(f"string field {label} extends past the end of the file")
            break
        raw = data[start:end]
        strings[label] = raw.decode("utf-16-le" if unicode_strings else "cp1252", "replace").rstrip("\x00")
        if label == "relative_path":
            target["relative_path"] = strings[label]
        position = end

    extra_blocks: list[dict[str, Any]] = []
    while position + 8 <= len(data):
        size = _u32(data, position)
        if size == 0:
            break
        if size < 8 or position + size > len(data):
            notes.append("invalid extra-data block size; remaining blocks were not read")
            break
        signature = _u32(data, position + 4)
        block = {"signature": f"0x{signature:08X}", "size": size, "offset": position}
        if signature == 0xA0000003 and size >= 0x1C:
            machine = data[position + 0x0C : position + 0x1C].split(b"\x00", 1)[0]
            block["tracker_machine_id"] = machine.decode("ascii", "replace") or None
            block["kind"] = "tracker_data_block"
        extra_blocks.append(block)
        position += size

    notes.append("LNK timestamps and paths are shortcut metadata, not proof of target execution")
    return {
        "format": "lnk",
        "flags": [name for bit, name in _LNK_FLAGS.items() if flags & bit],
        "flag_bits": flags,
        "target": target,
        "strings": strings,
        "timestamps": {
            "creation": _filetime(_u64(data, 0x1C)),
            "access": _filetime(_u64(data, 0x24)),
            "write": _filetime(_u64(data, 0x2C)),
        },
        "file_size": _u32(data, 0x34),
        "extra_blocks": extra_blocks,
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0115 -- Shellbags / BagMRU paths
# ---------------------------------------------------------------------------

_SHELL_KINDS = {
    0x1F: "folder",
    0x2E: "folder",
    0x2F: "folder",
    0x30: "folder",
    0x31: "drive",
    0x32: "folder",
    0x33: "folder",
    0x34: "folder",
    0x35: "folder",
    0x36: "folder",
    0x3A: "control_panel",
    0x40: "network",
    0x61: "libraries",
}
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{2,}")


def _shell_name(item: bytes) -> tuple[str | None, str | None]:
    type_code = item[2] if len(item) > 2 else -1
    if type_code == 0x31 and len(item) > 0x10 and item[0x0F : 0x10].isalpha():
        return f"{item[0x0F:0x10].decode('ascii')}:\\", "drive_letter"
    for candidate in _ASCII_RUN_RE.findall(item[2:]):
        text = candidate.decode("ascii", "replace").strip()
        if not text or text.isdigit() or len(text) > 128:
            continue
        return text, "ascii"
    unicode_names = [value for value in _utf16_strings(item, min_chars=2) if not value.isdigit()]
    if unicode_names:
        return unicode_names[0], "utf16"
    return None, None


def parse_shell_item_list(data: bytes) -> dict[str, Any]:
    """Walk the item-ID chain stored in a BagMRU binary value."""
    if isinstance(data, str):
        try:
            data = bytes.fromhex(data)
        except ValueError:
            return {"segments": [], "count": 0, "notes": ["BagMRU value is not valid hex data"]}
    segments: list[dict[str, Any]] = []
    notes: list[str] = []
    position = 0
    while position + 4 <= len(data) and len(segments) < 256:
        size = _u16(data, position)
        if size == 0:
            break
        if size < 4 or position + size > len(data):
            notes.append(f"invalid shell item size at offset 0x{position:X}; chain stopped")
            break
        item = data[position : position + size]
        type_code = item[2]
        name, source = _shell_name(item)
        segments.append(
            {
                "offset": position,
                "size": size,
                "type_code": f"0x{type_code:02X}",
                "kind": _SHELL_KINDS.get(type_code, "unspecified"),
                "name": name,
                "name_source": source,
            }
        )
        position += size
    notes.append("shellbags record persisted view state, not access times or proof of browsing")
    return {"segments": segments, "count": len(segments), "notes": _notes(notes)}


def reconstruct_shellbags(
    bagmru: Mapping[str, Any], *, last_written: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Join BagMRU item chains into the folder paths whose view state persisted."""
    paths: list[dict[str, Any]] = []
    notes: list[str] = []

    def sort_key(name: str) -> tuple[int, ...] | tuple[int, str]:
        numbers = tuple(int(part) for part in re.findall(r"\d+", name))
        return (0, *numbers) if numbers else (1, name.casefold())

    for key in sorted(bagmru, key=sort_key):
        item_list = parse_shell_item_list(bagmru[key])
        names = [segment["name"] for segment in item_list["segments"] if segment["name"]]
        paths.append(
            {
                "key_path": key,
                "path": "\\".join(names) or None,
                "segments": item_list["segments"],
                "last_written": (last_written or {}).get(key),
                "notes": item_list["notes"],
            }
        )
        if not names:
            notes.append(f"{key}: no usable shell item name was recovered")
    notes.append("shellbags record persisted view state, not access times or proof of browsing")
    return {"paths": paths, "count": len(paths), "notes": _notes(notes)}


def parse_shellbags_from_hive(source: Any) -> dict[str, Any]:
    """Collect BagMRU values from a SOFTWARE hive and rebuild folder paths."""
    hive = _hive_source(source)
    values: dict[str, Any] = {}
    timestamps: dict[str, Any] = {}
    for key in hive["keys"].values():
        lowered = key["path"].casefold()
        if "bagmru" not in lowered:
            continue
        marker = lowered.find("bagmru") + len("bagmru")
        relative = key["path"][marker:].strip("\\")
        for value in key["values"].values():
            if value["name"].isdigit() and value["type_id"] == 3:
                label = f"{relative}\\{value['name']}" if relative else value["name"]
                values[label] = value["data"]
                timestamps[label] = key["last_written"]
    if not values:
        return {
            "format": "shellbags",
            "paths": [],
            "count": 0,
            "notes": _notes(hive["notes"] + ["no BagMRU binary values found in the hive"]),
        }
    result = reconstruct_shellbags(values, last_written=timestamps)
    return {
        "format": "shellbags",
        "paths": result["paths"],
        "count": result["count"],
        "notes": _notes(hive["notes"] + result["notes"]),
    }


# ---------------------------------------------------------------------------
# G-0116 -- comparison of two authorized hive copies
# ---------------------------------------------------------------------------


def _hive_keys(source: Any) -> dict[str, dict[str, Any]]:
    return _hive_source(source)["keys"]


def compare_hive_snapshots(
    before: Any, after: Any, *, hive_name: str | None = None, max_changes: int = 2000
) -> dict[str, Any]:
    """Diff two authorized copies of the same registry hive.

    Only stable keys stored in the hive are compared. Differences in last
    write times and value data are reported side by side; nothing is inferred
    about which process caused them.
    """
    old = _hive_keys(before)
    new = _hive_keys(after)
    added_keys: list[dict[str, Any]] = []
    removed_keys: list[dict[str, Any]] = []
    changed_keys: list[dict[str, Any]] = []
    value_changes: list[dict[str, Any]] = []
    truncated = False
    for key in sorted(set(old) | set(new)):
        if len(added_keys) + len(removed_keys) + len(changed_keys) + len(value_changes) >= max_changes:
            truncated = True
            break
        if key not in old:
            added_keys.append({"path": new[key]["path"], "last_written": new[key]["last_written"]})
            continue
        if key not in new:
            removed_keys.append({"path": old[key]["path"], "last_written": old[key]["last_written"]})
            continue
        older, newer = old[key], new[key]
        if older["last_written"] != newer["last_written"]:
            changed_keys.append(
                {
                    "path": newer["path"],
                    "before": older["last_written"],
                    "after": newer["last_written"],
                }
            )
        for name in sorted(set(older["values"]) | set(newer["values"])):
            previous = older["values"].get(name)
            current = newer["values"].get(name)
            if previous == current:
                continue
            value_changes.append(
                {
                    "path": newer["path"],
                    "value_name": (current or previous)["name"],
                    "before": previous["data"] if previous else None,
                    "after": current["data"] if current else None,
                    "before_type": previous["type"] if previous else None,
                    "after_type": current["type"] if current else None,
                }
            )
    notes = [
        "compare only two authorized copies of the same host and hive",
        "volatile keys are not stored in hive files and cannot be compared here",
        "a changed value or timestamp does not identify the process that changed it",
    ]
    if truncated:
        notes.append(f"change limit {max_changes} reached; the remaining keys were not compared")
    return {
        "format": "hive_comparison",
        "hive": hive_name,
        "added_keys": added_keys,
        "removed_keys": removed_keys,
        "changed_keys": changed_keys,
        "value_changes": value_changes,
        "counts": {
            "added": len(added_keys),
            "removed": len(removed_keys),
            "changed": len(changed_keys),
            "values_changed": len(value_changes),
        },
        "notes": _notes(notes),
    }


# ---------------------------------------------------------------------------
# G-0117 -- Run and RunOnce keys
# ---------------------------------------------------------------------------

_RUN_SUFFIXES = (
    "software\\microsoft\\windows\\currentversion\\run",
    "software\\microsoft\\windows\\currentversion\\runonce",
)


def list_run_keys(hives: Any, *, include_empty: bool = False) -> dict[str, Any]:
    """List Run/RunOnce values with their path, hive and last-write time.

    ``hives`` is a mapping of hive labels to regf bytes (or to the result of
    :func:`read_hive`). A single hive source is also accepted. Values are
    reported as configuration; their presence is not proof of execution.
    """
    if isinstance(hives, Mapping) and hives.get("format") != "regf":
        sources = dict(hives)
    else:
        sources = {"(unspecified)": hives}
    entries: list[dict[str, Any]] = []
    notes: list[str] = []
    for label, source in sources.items():
        hive = _hive_source(source)
        label = label or hive["hive"] or "(unspecified)"
        found = 0
        for key in hive["keys"].values():
            path = key["path"].casefold()
            if not any(path.endswith(suffix) for suffix in _RUN_SUFFIXES):
                continue
            for value in key["values"].values():
                command = value["data"]
                if isinstance(command, (bytes, bytearray)):
                    command = command.hex()
                if not command and not include_empty:
                    continue
                entries.append(
                    {
                        "hive": label,
                        "key_path": key["path"],
                        "value_name": value["name"],
                        "command": command,
                        "value_type": value["type"],
                        "last_written": key["last_written"],
                        "source": "registry",
                    }
                )
                found += 1
        if not found:
            notes.append(f"{label}: no Run/RunOnce value was found")
        notes.extend(hive["notes"])
    entries.sort(key=lambda item: (str(item["hive"]), item["key_path"].casefold(), item["value_name"].casefold()))
    notes.append("Run/RunOnce entries are autostart configuration, not proof that the program ran")
    notes.append("Wow6432Node variants are reported when present in the supplied hive")
    return {"entries": entries, "count": len(entries), "notes": _notes(notes)}
