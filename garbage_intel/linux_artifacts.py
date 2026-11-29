"""Offline readers for Linux login/boot artifacts: journal export, wtmp, btmp
and lastlog.

Everything in this module works on bytes or text that the caller already has
in memory. No command is executed, no device or log file is opened and no
network access happens. The parsers are deliberately tolerant: malformed or
truncated records are skipped with a note instead of aborting the whole read,
which is what you want when working with a copied file or a crash dump.

The binary layouts mirror glibc on x86-64 (little endian): ``struct utmp`` is
384 bytes and ``struct lastlog`` is 292 bytes. Both are checked against the
system headers; a different ABI can be handled by passing ``record_size`` to
:func:`read_utmp_records`. Times are microseconds since the Unix epoch and are
rendered as UTC ISO-8601 strings ending in ``Z``.
"""

from __future__ import annotations

import ipaddress
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

__all__ = [
    "UNASSIGNED_BOOT",
    "UTMP_TYPES",
    "JournalParseResult",
    "UtmpResult",
    "LastlogResult",
    "parse_journal_export",
    "group_by_boot",
    "summarize_boot",
    "read_utmp_records",
    "parse_wtmp",
    "parse_btmp",
    "parse_lastlog",
    "utmp_type_name",
    "reconstruct_boots",
]

UNASSIGNED_BOOT = "unassigned"

# Values from <utmp.h> on Linux (glibc).
UTMP_TYPES = {
    0: "EMPTY",
    1: "RUN_LVL",
    2: "BOOT_TIME",
    3: "NEW_TIME",
    4: "OLD_TIME",
    5: "INIT_PROCESS",
    6: "LOGIN_PROCESS",
    7: "USER_PROCESS",
    8: "DEAD_PROCESS",
    9: "ACCOUNTING",
}

# <h2x i 32s 4s 32s 256s 2h i i i 16s 20s> == 384 bytes on glibc x86-64.
# Explicit padding (2x) keeps the layout independent of the host compiler.
_UTMP_STRUCT = struct.Struct("<h2xi32s4s32s256s2hiii16s20s")
_UTMP_RECORD_SIZE = _UTMP_STRUCT.size  # 384

# struct lastlog { int32 ll_time; char ll_line[32]; char ll_host[256]; }
_LASTLOG_STRUCT = struct.Struct("<i32s256s")
_LASTLOG_RECORD_SIZE = _LASTLOG_STRUCT.size  # 292

_MAX_RECORDS = 100_000
_DEFAULT_MATCH_WINDOW_US = 300_000_000  # five minutes
_DEFAULT_TAIL_GRACE_US = 86_400_000_000  # one day after the last journal event
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_FIELD_RE = re.compile(r"^([A-Za-z0-9_]+)=(.*)$")
_ESCAPE_RE = re.compile(r"\\([nrtvfbas\\]|x[0-9A-Fa-f]{1,2}|[0-7]{1,3})")
_ESCAPE_MAP = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "f": "\f",
    "b": "\b",
    "a": "\a",
    "s": " ",
    "\\": "\\",
}


# ---------------------------------------------------------------------------
# Small shared helpers


def _iso_from_us(epoch_us: int | None) -> str | None:
    """Render microseconds since the epoch as a UTC ISO-8601 string."""
    if epoch_us is None:
        return None
    try:
        moment = _EPOCH + timedelta(microseconds=int(epoch_us))
    except (OverflowError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _int_field(value: str | None) -> int | None:
    """Parse a decimal integer field, returning None on junk/overflow."""
    if value is None:
        return None
    value = value.strip()
    if not value or not value.lstrip("+-").isdigit():
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _c_string(raw: bytes) -> str:
    """Decode a NUL-padded C string without keeping the padding."""
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace").strip()


def _decode_value(value: str) -> str:
    """Decode the C-style escapes used by ``journalctl -o export``."""
    def replace(match: re.Match[str]) -> str:
        token = match.group(1)
        if token.startswith("x"):
            try:
                return chr(int(token[1:], 16))
            except ValueError:
                return match.group(0)
        if token[0] in "01234567":
            try:
                return chr(int(token, 8))
            except ValueError:
                return match.group(0)
        return _ESCAPE_MAP.get(token, match.group(0))

    return _ESCAPE_RE.sub(replace, value)


def _as_bytes(data: Any, name: str) -> bytes:
    """Accept bytes-like input and refuse paths/streams explicitly."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be bytes-like data already in memory")


def _in_window(value: int | None, start: int | None, end: int | None) -> bool:
    if value is None:
        return False
    if start is None:
        # A boot with no known start cannot be assigned a timed record.
        return False
    if value < start:
        return False
    if end is not None and value > end:
        return False
    return True


# ---------------------------------------------------------------------------
# G-0151: journal export (offline parser)


@dataclass
class JournalParseResult:
    """Parsed journal entries plus non-fatal parsing notes."""

    entries: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"entries": self.entries, "notes": list(self.notes)}


def parse_journal_export(
    data: str | bytes | bytearray,
    *,
    encoding: str = "utf-8",
    max_entries: int = _MAX_RECORDS,
) -> JournalParseResult:
    """Parse the ``journalctl -o export`` format into flat dictionaries.

    Entries are separated by blank lines. Repeated fields (notably multi-line
    ``MESSAGE`` values) are joined with a newline. A ``__REALTIME_TIMESTAMP``
    in microseconds is exposed both as ``realtime_us`` and as ``timestamp``
    (UTC ISO-8601). Bad numbers and stray lines are recorded in ``notes``;
    they never stop the parser.
    """
    if isinstance(data, str):
        text = data
    elif isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode(encoding, "replace")
    else:
        raise TypeError("journal export must be text or bytes already in memory")

    result = JournalParseResult()
    current: dict[str, list[str]] = {}
    current_line = 0

    def flush() -> None:
        if not current:
            return
        if len(result.entries) >= max_entries:
            if not any("entry limit" in note for note in result.notes):
                result.notes.append(f"entry limit of {max_entries} reached")
            current.clear()
            return
        entry = _build_journal_entry(current, current_line, result.notes)
        result.entries.append(entry)
        current.clear()

    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.rstrip("\r")
        if not line.strip():
            flush()
            continue
        if not current:
            current_line = line_number
        match = _FIELD_RE.match(line)
        if match is None:
            if not any("unrecognised line" in note for note in result.notes):
                result.notes.append(f"unrecognised line {line_number} ignored")
            continue
        name, value = match.group(1), _decode_value(match.group(2))
        current.setdefault(name, []).append(value)
    flush()
    return result


def _build_journal_entry(
    fields: dict[str, list[str]], line_number: int, notes: list[str]
) -> dict[str, Any]:
    """Turn one block of export fields into a normalized entry."""
    entry: dict[str, Any] = {
        "line": line_number,
        "boot_id": (fields.get("_BOOT_ID", [""])[-1].strip().lower() or None),
        "realtime_us": None,
        "monotonic_us": None,
        "timestamp": None,
        "message": "\n".join(fields.get("MESSAGE", [])),
        "priority": fields.get("PRIORITY", [None])[-1],
        "unit": fields.get("_SYSTEMD_UNIT", [None])[-1],
        "hostname": fields.get("_HOSTNAME", [None])[-1],
        "comm": fields.get("_COMM", [None])[-1],
        "pid": fields.get("_PID", [None])[-1],
        "uid": fields.get("_UID", [None])[-1],
        "notes": [],
        "fields": {name: "\n".join(values) for name, values in fields.items()},
    }
    realtime = _int_field(
        fields.get("__REALTIME_TIMESTAMP", [None])[-1]
        or fields.get("_SOURCE_REALTIME_TIMESTAMP", [None])[-1]
    )
    if realtime is None and (fields.get("__REALTIME_TIMESTAMP") or fields.get("_SOURCE_REALTIME_TIMESTAMP")):
        entry["notes"].append("invalid realtime timestamp")
    entry["realtime_us"] = realtime
    entry["timestamp"] = _iso_from_us(realtime)
    monotonic = _int_field(fields.get("__MONOTONIC_TIMESTAMP", [None])[-1])
    if monotonic is None and fields.get("__MONOTONIC_TIMESTAMP"):
        entry["notes"].append("invalid monotonic timestamp")
    entry["monotonic_us"] = monotonic
    if entry["notes"]:
        notes.append(f"entry at line {line_number}: {'; '.join(entry['notes'])}")
    return entry


# ---------------------------------------------------------------------------
# G-0152: grouping by boot ID


def group_by_boot(
    entries: Iterable[Mapping[str, Any]],
    *,
    include_unassigned: bool = True,
) -> dict[str, list[dict[str, Any]]]:
    """Group journal entries by their ``_BOOT_ID`` (case-insensitive).

    Entries without a boot ID go to the ``UNASSIGNED_BOOT`` bucket unless
    ``include_unassigned`` is False. Input order is preserved inside each
    bucket, and buckets are ordered by first appearance.
    """
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        boot_id = str(entry.get("boot_id") or "").strip().lower() or UNASSIGNED_BOOT
        if boot_id == UNASSIGNED_BOOT and not include_unassigned:
            continue
        grouped.setdefault(boot_id, []).append(dict(entry))
    return grouped


def summarize_boot(entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Small per-boot summary: event count, time span, units and samples."""
    items = list(entries)
    times = [item.get("realtime_us") for item in items if isinstance(item.get("realtime_us"), int)]
    units: dict[str, int] = {}
    for item in items:
        unit = item.get("unit")
        if unit:
            units[unit] = units.get(unit, 0) + 1
    start = min(times) if times else None
    end = max(times) if times else None
    return {
        "event_count": len(items),
        "first_us": start,
        "last_us": end,
        "first": _iso_from_us(start),
        "last": _iso_from_us(end),
        "units": dict(sorted(units.items(), key=lambda pair: (-pair[1], pair[0]))),
        "sample_messages": [str(item.get("message") or "") for item in items[:5]],
    }


# ---------------------------------------------------------------------------
# G-0153: structured utmp/wtmp/btmp/lastlog readers


def utmp_type_name(value: int) -> str:
    """Return the symbolic utmp record type, or ``TYPE_<n>`` when unknown."""
    return UTMP_TYPES.get(value, f"TYPE_{value}")


@dataclass
class UtmpResult:
    """Records from one utmp-family file and any truncation notes."""

    records: list[dict[str, Any]] = field(default_factory=list)
    kind: str = "wtmp"
    record_size: int = _UTMP_RECORD_SIZE
    total_bytes: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "record_size": self.record_size,
            "total_bytes": self.total_bytes,
            "records": self.records,
            "notes": list(self.notes),
        }


def read_utmp_records(
    data: bytes | bytearray | memoryview,
    *,
    kind: str = "wtmp",
    record_size: int | None = None,
    max_records: int = _MAX_RECORDS,
) -> UtmpResult:
    """Read fixed-size utmp records from wtmp/btmp/utmp bytes.

    A short trailing fragment (for example a partially flushed record after a
    crash) is ignored and reported in ``notes``. Pass ``record_size`` if the
    source used a non-glibc ABI; the default 384 matches glibc on x86-64.
    """
    raw = _as_bytes(data, "utmp data")
    size = record_size if record_size is not None else _UTMP_RECORD_SIZE
    if size < 1:
        raise ValueError("record_size must be positive")
    result = UtmpResult(kind=kind, record_size=size, total_bytes=len(raw))
    if size != _UTMP_RECORD_SIZE:
        result.notes.append(
            f"non-default record size {size}: fields are only decoded for the glibc x86-64 layout"
        )
    count = min(len(raw) // size, max_records)
    # A larger stride is safe: the glibc fields fit inside each record, so the
    # known offsets cannot read into the next one. A smaller stride is not:
    # unpacking would cross a record boundary, so report the stride and leave
    # the records undecoded instead of guessing a field layout.
    if size >= _UTMP_STRUCT.size:
        for index in range(count):
            offset = index * size
            values = _UTMP_STRUCT.unpack_from(raw, offset)
            result.records.append(_build_utmp_record(values, offset, kind, size))
    tail = len(raw) % size
    if tail:
        result.notes.append(f"{tail} trailing bytes are not a complete {size}-byte record")
    if len(raw) // size > max_records:
        result.notes.append(f"record limit of {max_records} reached")
    return result


def _build_utmp_record(
    values: tuple[Any, ...], offset: int, kind: str, size: int
) -> dict[str, Any]:
    """Normalize one unpacked utmp record into a JSON-friendly dictionary."""
    (
        ut_type,
        ut_pid,
        ut_line,
        ut_id,
        ut_user,
        ut_host,
        termination,
        exit_code,
        session,
        tv_sec,
        tv_usec,
        ut_addr,
        _unused,
    ) = values

    epoch_us = None
    if isinstance(tv_sec, int) and isinstance(tv_usec, int) and tv_sec > 0:
        fraction = tv_usec if 0 <= tv_usec < 1_000_000 else 0
        epoch_us = tv_sec * 1_000_000 + fraction

    address = None
    if any(ut_addr):
        try:
            parsed = ipaddress.IPv6Address(bytes(ut_addr))
            address = str(parsed.ipv4_mapped) if parsed.ipv4_mapped else parsed.compressed
        except ValueError:
            address = None

    return {
        "kind": kind,
        "offset": offset,
        "type": ut_type,
        "type_name": utmp_type_name(ut_type),
        "pid": ut_pid if ut_pid > 0 else None,
        "line": _c_string(ut_line),
        "id": _c_string(ut_id),
        "user": _c_string(ut_user),
        "host": _c_string(ut_host),
        "exit_status": {"termination": termination, "exit": exit_code},
        "session": session if session > 0 else None,
        "epoch_us": epoch_us,
        "epoch_seconds": tv_sec,
        "timestamp": _iso_from_us(epoch_us),
        "address": address,
    }


def parse_wtmp(data: bytes | bytearray | memoryview) -> UtmpResult:
    """Read login/logout/boot records from a wtmp image."""
    return read_utmp_records(data, kind="wtmp")


def parse_btmp(data: bytes | bytearray | memoryview) -> UtmpResult:
    """Read failed-login records from a btmp image."""
    return read_utmp_records(data, kind="btmp")


@dataclass
class LastlogResult:
    """lastlog records indexed by UID, with non-fatal notes."""

    records: list[dict[str, Any]] = field(default_factory=list)
    first_uid: int = 0
    record_size: int = _LASTLOG_RECORD_SIZE
    total_bytes: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "first_uid": self.first_uid,
            "record_size": self.record_size,
            "total_bytes": self.total_bytes,
            "records": self.records,
            "notes": list(self.notes),
        }


def parse_lastlog(
    data: bytes | bytearray | memoryview,
    *,
    first_uid: int = 0,
    uid: int | None = None,
    include_never: bool = False,
    max_records: int = _MAX_RECORDS,
) -> LastlogResult:
    """Read ``struct lastlog`` records (292 bytes each on glibc x86-64).

    With ``uid`` set, ``data`` is treated as a single record for that UID.
    Otherwise records are read consecutively starting at ``first_uid``. A
    zero timestamp means "never logged in" and is skipped unless
    ``include_never`` is True, which keeps sparse images small in memory.
    """
    raw = _as_bytes(data, "lastlog data")
    size = _LASTLOG_RECORD_SIZE
    result = LastlogResult(first_uid=first_uid, total_bytes=len(raw))
    if uid is not None:
        if uid < 0:
            raise ValueError("uid must be non-negative")
        if len(raw) < size:
            result.notes.append(f"data is shorter than one {size}-byte lastlog record")
            return result
        values = _LASTLOG_STRUCT.unpack_from(raw, 0)
        record = _build_lastlog_record(values, uid)
        if record["epoch_seconds"] or include_never:
            record["offset"] = 0
            result.records.append(record)
        if len(raw) > size:
            result.notes.append(f"{len(raw) - size} extra bytes ignored for single-uid read")
        return result

    count = min(len(raw) // size, max_records)
    for index in range(count):
        values = _LASTLOG_STRUCT.unpack_from(raw, index * size)
        record = _build_lastlog_record(values, first_uid + index)
        if record["epoch_seconds"] or include_never:
            record["offset"] = index * size
            result.records.append(record)
    tail = len(raw) % size
    if tail:
        result.notes.append(f"{tail} trailing bytes are not a complete {size}-byte record")
    if len(raw) // size > max_records:
        result.notes.append(f"record limit of {max_records} reached")
    return result


def _build_lastlog_record(values: tuple[Any, ...], uid: int) -> dict[str, Any]:
    seconds, line, host = values
    epoch_us = seconds * 1_000_000 if seconds > 0 else None
    return {
        "uid": uid,
        "user": None,
        "epoch_seconds": seconds,
        "epoch_us": epoch_us,
        "timestamp": _iso_from_us(epoch_us),
        "tty": _c_string(line),
        "host": _c_string(host),
        "offset": None,
    }


# ---------------------------------------------------------------------------
# Cross-source reconstruction


def _coerce_records(
    value: Any,
    name: str,
    parser: Any,
    *,
    text_too: bool = False,
) -> list[dict[str, Any]]:
    """Accept raw bytes/text or an already parsed list of records."""
    if value is None:
        return []
    if isinstance(value, JournalParseResult):
        return [dict(item) for item in value.entries]
    if isinstance(value, (bytes, bytearray, memoryview)) or (text_too and isinstance(value, str)):
        parsed = parser(value)
        if hasattr(parsed, "records"):
            return list(parsed.records)
        if hasattr(parsed, "entries"):
            return [dict(item) for item in parsed.entries]
        return list(parsed)
    if isinstance(value, (UtmpResult, LastlogResult)):
        return list(value.records)
    if isinstance(value, Mapping) and "records" in value:
        return list(value["records"])
    if isinstance(value, (list, tuple)):
        return [dict(item) if isinstance(item, Mapping) else item for item in value]
    raise TypeError(f"{name} must be raw bytes, parsed records, or None")


def _journal_result(value: Any) -> JournalParseResult:
    if isinstance(value, JournalParseResult):
        return value
    return parse_journal_export(value)


def reconstruct_boots(
    journal_entries: Any = None,
    wtmp_records: Any = None,
    btmp_records: Any = None,
    lastlog_records: Any = None,
    *,
    match_window_us: int = _DEFAULT_MATCH_WINDOW_US,
    tail_grace_us: int = _DEFAULT_TAIL_GRACE_US,
    uid_map: Mapping[int, str] | None = None,
    max_samples: int = 5,
) -> list[dict[str, Any]]:
    """Correlate journal boot IDs with wtmp/btmp/lastlog into boot sessions.

    Each argument accepts either raw in-memory data (bytes, or text for the
    journal) or the records returned by the matching parser. Journal boot IDs
    are authoritative; ``BOOT_TIME`` records from wtmp within
    ``match_window_us`` are merged into the same boot. Sessions, failed
    logins and last-logins are placed in the boot window that contains their
    timestamp, capped by the next boot's start. Records outside every window
    are reported in a final ``source="unmatched"`` entry.
    """
    if match_window_us < 0 or tail_grace_us < 0:
        raise ValueError("time windows must be non-negative")

    journal = _coerce_records(journal_entries, "journal_entries", _journal_result, text_too=True)
    wtmp = _coerce_records(wtmp_records, "wtmp_records", parse_wtmp)
    btmp = _coerce_records(btmp_records, "btmp_records", parse_btmp)
    lastlog = _coerce_records(lastlog_records, "lastlog_records", parse_lastlog)

    # 1. Boot anchors: one per journal boot ID, plus wtmp BOOT_TIME records.
    anchors: list[dict[str, Any]] = []
    for boot_id, entries in group_by_boot(journal).items():
        times = [item["realtime_us"] for item in entries if isinstance(item.get("realtime_us"), int)]
        anchors.append(
            {
                "boot_id": None if boot_id == UNASSIGNED_BOOT else boot_id,
                "source": "journal",
                "start_us": min(times) if times else None,
                "entries": entries,
            }
        )
    for record in wtmp:
        if record.get("type") == 2 and isinstance(record.get("epoch_us"), int):
            anchors.append(
                {
                    "boot_id": None,
                    "source": "wtmp",
                    "start_us": record["epoch_us"],
                    "entries": [],
                    "record": record,
                }
            )

    timed = [anchor for anchor in anchors if anchor["start_us"] is not None]
    untimed = [anchor for anchor in anchors if anchor["start_us"] is None]
    timed.sort(key=lambda anchor: anchor["start_us"])

    merged: list[dict[str, Any]] = []
    for anchor in timed:
        if merged and anchor["start_us"] - merged[-1]["start_us"] <= match_window_us:
            target = merged[-1]
            if target["boot_id"] is None and anchor["boot_id"] is not None:
                target["boot_id"] = anchor["boot_id"]
            if target["source"] == "wtmp" and anchor["source"] == "journal":
                target["source"] = "journal"
            target["anchors"].append(anchor)
        else:
            merged.append(
                {
                    "boot_id": anchor["boot_id"],
                    "source": anchor["source"],
                    "start_us": anchor["start_us"],
                    "anchors": [anchor],
                }
            )
    for anchor in untimed:
        merged.append(
            {
                "boot_id": anchor["boot_id"],
                "source": anchor["source"],
                "start_us": None,
                "anchors": [anchor],
            }
        )

    # 2. Windows: each boot runs until the next boot starts.
    windows: list[tuple[int | None, int | None]] = []
    starts = [item["start_us"] for item in merged]
    for index, item in enumerate(merged):
        start = item["start_us"]
        next_start = starts[index + 1] if index + 1 < len(starts) else None
        end = (next_start - 1) if next_start is not None else None
        windows.append((start, end))

    boots: list[dict[str, Any]] = []
    for item, (start, end) in zip(merged, windows):
        journal_here = [
            entry
            for anchor in item["anchors"]
            for entry in anchor["entries"]
        ]
        journal_times = [
            entry["realtime_us"] for entry in journal_here
            if isinstance(entry.get("realtime_us"), int) and _in_window(entry["realtime_us"], start, end)
        ]
        # A session may continue after the last journal event of its boot.
        soft_end = None
        if end is None and journal_times:
            soft_end = max(journal_times) + tail_grace_us
        event_times = [
            value for value in (
                [record.get("epoch_us") for record in wtmp]
                + [record.get("epoch_us") for record in btmp]
                + [record.get("epoch_us") for record in lastlog]
            )
            if isinstance(value, int) and _in_window(value, start, soft_end if soft_end is not None else end)
        ]
        all_times = journal_times + event_times
        end_us = max(all_times) if all_times else start

        boot: dict[str, Any] = {
            "boot_id": item["boot_id"],
            "source": item["source"],
            "start_us": start,
            "end_us": end_us,
            "start": _iso_from_us(start),
            "end": _iso_from_us(end_us),
            "journal": summarize_boot(journal_here),
            "sessions": [],
            "failed_logins": [],
            "last_logins": [],
            "runlevel_changes": [],
            "clock_changes": [],
            "notes": [],
        }
        boot["journal"]["sample_messages"] = boot["journal"]["sample_messages"][:max_samples]
        boots.append(boot)

    def boot_index(value: int | None) -> int | None:
        if value is None:
            return None
        effective_end = None
        # The last boot gets a grace period after its final journal event.
        if boots and windows[-1][1] is None and boots[-1]["journal"].get("last_us") is not None:
            effective_end = boots[-1]["journal"]["last_us"] + tail_grace_us
        for index, (start, end) in enumerate(windows):
            limit = effective_end if index == len(windows) - 1 and end is None else end
            if _in_window(value, start, limit):
                return index
        return None

    names = dict(uid_map or {})
    users_by_line: dict[tuple[int, str], str] = {}
    unmatched: dict[str, list[dict[str, Any]]] = {
        "wtmp": [], "btmp": [], "lastlog": []
    }

    # 3. Sessions from wtmp; DEAD_PROCESS closes a matching open session.
    open_sessions: dict[tuple[int, str, str], dict[str, Any]] = {}
    for record in wtmp:
        index = boot_index(record.get("epoch_us"))
        kind = record.get("type")
        if index is None:
            if kind in (7, 8, 1, 3, 4):
                unmatched["wtmp"].append(record)
            continue
        boot = boots[index]
        if kind in (7, 6):  # USER_PROCESS / LOGIN_PROCESS
            session = {
                "user": record.get("user") or None,
                "tty": record.get("line") or None,
                "host": record.get("host") or None,
                "pid": record.get("pid"),
                "session": record.get("session"),
                "type": record.get("type_name"),
                "login_us": record.get("epoch_us"),
                "logout_us": None,
                "login": record.get("timestamp"),
                "logout": None,
            }
            boot["sessions"].append(session)
            if kind == 7 and record.get("line"):
                users_by_line[(index, record["line"])] = record.get("user") or ""
                open_sessions[(index, record["line"], record.get("id") or "")] = session
        elif kind == 8:  # DEAD_PROCESS
            candidates = [
                session for (boot_no, line, _id), session in open_sessions.items()
                if boot_no == index and line == record.get("line")
            ]
            if candidates:
                session = candidates[-1]
                session["logout_us"] = record.get("epoch_us")
                session["logout"] = record.get("timestamp")
                for key in list(open_sessions):
                    if open_sessions[key] is session:
                        del open_sessions[key]
        elif kind == 1:  # RUN_LVL
            boot["runlevel_changes"].append(
                {
                    "runlevel": record.get("id") or None,
                    "time_us": record.get("epoch_us"),
                    "time": record.get("timestamp"),
                }
            )
        elif kind in (3, 4):  # NEW_TIME / OLD_TIME
            boot["clock_changes"].append(
                {
                    "type": record.get("type_name"),
                    "time_us": record.get("epoch_us"),
                    "time": record.get("timestamp"),
                }
            )

    # 4. Failed logins from btmp.
    for record in btmp:
        index = boot_index(record.get("epoch_us"))
        if index is None:
            unmatched["btmp"].append(record)
            continue
        boots[index]["failed_logins"].append(
            {
                "user": record.get("user") or None,
                "tty": record.get("line") or None,
                "host": record.get("host") or None,
                "address": record.get("address"),
                "attempt_us": record.get("epoch_us"),
                "attempt": record.get("timestamp"),
            }
        )

    # 5. Last logins. lastlog has no username, so enrich from the UID map
    #    and, failing that, from the wtmp user seen on the same terminal.
    for record in lastlog:
        index = boot_index(record.get("epoch_us"))
        if index is None:
            unmatched["lastlog"].append(record)
            continue
        uid = record.get("uid")
        user = names.get(uid)
        if not user:
            user = users_by_line.get((index, record.get("tty") or "")) or None
        boots[index]["last_logins"].append(
            {
                "uid": uid,
                "user": user,
                "tty": record.get("tty") or None,
                "host": record.get("host") or None,
                "time_us": record.get("epoch_us"),
                "time": record.get("timestamp"),
            }
        )

    if any(unmatched.values()):
        leftover = {name: items for name, items in unmatched.items() if items}
        boots.append(
            {
                "boot_id": None,
                "source": "unmatched",
                "start_us": None,
                "end_us": None,
                "start": None,
                "end": None,
                "journal": summarize_boot([]),
                "unmatched": leftover,
                "sessions": [],
                "failed_logins": [],
                "last_logins": [],
                "runlevel_changes": [],
                "clock_changes": [],
                "notes": ["records did not fall inside any reconstructed boot window"],
            }
        )
    return boots
