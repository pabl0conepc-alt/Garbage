"""Offline temporal-hunting helpers for imported events (G-0918..G-0934).

Everything here works on JSON-like data the caller already has in memory:
no database is opened, no command or parser binary is executed, no log file is
read from disk and no network access happens.  The functions never attribute
behaviour to a person -- they only describe events, their declared provenance
and the temporal relations the caller declared (or failed to declare).

Conventions
-----------
* An "event" is a mapping.  Timestamps are read from ``timestamp``,
  ``@timestamp``, ``time``, ``datetime``, ``date`` or ``ts``.  Naive values are
  treated as UTC for ordering only; the original value stays in ``raw``.
* Every result is deterministic for a given input (no wall-clock timestamps),
  capped in size, and returns a plain dict so it can be exported as JSON.
* Imported timelines keep their own provenance.  Helpers that compare two
  timelines never merge their fields or overwrite their declared origin.
* Missing data is reported as a gap or as ``unknown``.  Nothing is inferred
  from installed parser versions, host settings or external sources.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

try:  # zoneinfo is stdlib, but a minimal image may have no tz database.
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover - depends on the host image
    ZoneInfo = None  # type: ignore[assignment]

__all__ = [
    "ANNOTATION_CATEGORIES",
    "PLASO_PRESETS",
    "WINDOWS_LOGON_TYPES",
    "detect_frequency_shifts",
    "compare_task_periodicity",
    "group_auth_events",
    "compare_windows_logons",
    "authentication_sequence",
    "build_execution_chain",
    "telemetry_gaps",
    "temporal_pivot",
    "import_plaso_timeline",
    "compare_timelines",
    "import_timesketch_results",
    "filter_plaso",
    "record_parser_versions",
    "annotate_event",
    "review_timezone_divergence",
    "detect_event_duplicates",
    "group_by_temporal_signature",
]

# Bounded results keep a hostile or accidental input from exhausting memory.
_MAX_EVENTS = 20_000
_MAX_ITEMS = 2_000
_MAX_TEXT = 240
_MAX_CANONICAL = 8_192

_TIME_KEYS = (
    "timestamp", "@timestamp", "time", "datetime", "date", "ts",
    "Timestamp", "DateTime", "Time", "realtime",
)
_TZ_KEYS = (
    "timezone", "declared_timezone", "time_zone", "tz", "tz_offset",
    "utc_offset", "offset",
)
_SOURCE_KEYS = (
    "source", "source_name", "channel", "provider", "data_type", "parser",
    "system", "origin",
)
_ID_KEYS = ("event_id", "native_id", "record_id", "id", "guid", "uuid")
_RAW_KEYS = ("raw", "raw_content", "message", "data", "body", "payload", "fields")
_KIND_KEYS = ("kind", "type", "category", "event_type", "data_type", "source", "channel", "parser")
_PROCESS_KEYS = ("process_guid", "process_id", "pid", "ProcessId", "process_pid")
_PARENT_KEYS = (
    "parent_process_guid", "parent_guid", "parent_pid", "parent_id",
    "ppid", "parent", "parent_ref",
)
_CHILD_KEYS = ("child_process_guid", "child_guid", "child_pid", "child_id", "child", "child_ref")

# Windows LogonType values (they are event data, never used to identify people).
WINDOWS_LOGON_TYPES = {
    0: "system",
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    6: "proxy",
    7: "unlock",
    8: "network_cleartext",
    9: "new_credentials",
    10: "remote_interactive",
    11: "cached_interactive",
}
_INTERACTIVE_TYPES = frozenset({2, 7, 10, 11})
_NON_INTERACTIVE_TYPES = frozenset({3, 4, 5, 6, 8, 9})

# Parser presets are names only: no parser is launched and no version guessed.
PLASO_PRESETS = {
    "all": frozenset(),  # empty set means "no parser restriction"
    "execution": frozenset({
        "winexec", "shimcache", "prefetch", "amcache", "shellitems",
        "windows_event_log", "sudo", "bash", "shell_history",
    }),
    "filesystem": frozenset({"filestat", "ntfs", "usnjrnl", "lnk", "mft", "ext4"}),
    "authentication": frozenset({
        "windows_event_log", "sshd", "authlog", "utmp", "wtmp", "lastlog",
    }),
    "network": frozenset({"netstat", "netflow", "pcap", "dns", "apache", "iis"}),
    "registry": frozenset({"registry", "regip", "winreg"}),
}

ANNOTATION_CATEGORIES = frozenset({
    "context", "correlation", "false_positive", "review",
    "suspicious", "telemetry_gap",
})

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_OFFSET_RE = re.compile(r"([+-])(\d{2}):?(\d{2})$")
_EXTRA_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
_ISO_DATE_FALLBACKS = (
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
    "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S",
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _text(value: object, limit: int = _MAX_TEXT) -> str:
    """Stable, length-bounded text for a JSON-like value."""
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, Mapping):
        try:
            text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        except (TypeError, ValueError):  # pragma: no cover - defensive
            text = str(value)
    else:
        text = str(value)
    text = text.strip()
    return text[:limit] if limit > 0 else ""


def _field(event: Mapping[str, Any], keys: Iterable[str]) -> object | None:
    """First non-empty declared field, without guessing alternatives."""
    for key in keys:
        if key in event:
            value = event[key]
            if value is not None and value != "":
                return value
    return None


def _records(value: object) -> list[dict[str, Any]]:
    """Coerce JSON text, JSON lines, a mapping or a sequence into records.

    Non-mapping entries and lines that are not valid JSON are skipped: a
    partially damaged export is still useful, and each function reports how
    many entries it consumed.
    """
    if isinstance(value, (str, bytes, bytearray)):
        text = value.decode("utf-8", "replace") if not isinstance(value, str) else value
        text = text.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            records: list[dict[str, Any]] = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if isinstance(item, Mapping):
                    records.append(dict(item))
                if len(records) >= _MAX_EVENTS:
                    break
            return records
        return _records(parsed)

    if isinstance(value, Mapping):
        for key in ("events", "records", "objects", "results", "hits", "items", "data"):
            nested = value.get(key)
            if isinstance(nested, (list, tuple)):
                return _records(nested)
        return [dict(value)]

    if isinstance(value, (list, tuple)):
        result: list[dict[str, Any]] = []
        for item in value:
            if isinstance(item, Mapping):
                result.append(dict(item))
            if len(result) >= _MAX_EVENTS:
                break
        return result

    raise TypeError("events must be a mapping, a sequence of mappings or JSON text")


def _parse_time(value: object) -> datetime | None:
    """Parse a declared timestamp into an aware UTC datetime, or None."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = _text(value, 80)
    if not text:
        return None
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    text = _EXTRA_FRACTION_RE.sub(r"\1", text)
    moment: datetime | None = None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        for fmt in _ISO_DATE_FALLBACKS:
            try:
                moment = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if moment is None:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def _moment(event: Mapping[str, Any]) -> datetime | None:
    return _parse_time(_field(event, _TIME_KEYS))


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _timestamp_offset_minutes(value: object) -> int | None:
    """Offset written in the timestamp itself (e.g. ``-03:00``), if any."""
    text = _text(value, 80)
    if not text:
        return None
    if text[-1:] in ("Z", "z"):
        return 0
    match = _OFFSET_RE.search(text)
    if match is None:
        return None
    hours, minutes = int(match.group(2)), int(match.group(3))
    if hours > 23 or minutes > 59:
        return None
    total = hours * 60 + minutes
    return -total if match.group(1) == "-" else total


def _declared_offset_minutes(value: object, reference: datetime) -> int | None:
    """Resolve a declared timezone to minutes east of UTC; None if unknown."""
    text = _text(value, 80)
    if not text:
        return None
    upper = text.upper()
    if upper in ("UTC", "GMT", "Z", "ZULU", "UT", "+0000", "+00:00", "+00"):
        return 0
    match = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d{2}))?", upper)
    if match:
        hours, minutes = int(match.group(2)), int(match.group(3) or 0)
        if hours > 23 or minutes > 59:
            return None
        total = hours * 60 + minutes
        return -total if match.group(1) == "-" else total
    if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        return int(round(float(text) * 60))
    if ZoneInfo is not None and ("/" in text or upper in ("EST", "MST", "HST")):
        try:
            offset = reference.astimezone(ZoneInfo(text)).utcoffset()
            return int(offset.total_seconds() // 60) if offset else None
        except Exception:  # no tz database or unknown key: never guess
            return None
    return None


def _indexed(value: object) -> list[tuple[int, dict[str, Any]]]:
    records = _records(value)
    return list(enumerate(records[:_MAX_EVENTS]))


def _sorted_indexed(value: object) -> list[tuple[int, dict[str, Any]]]:
    late = datetime.max.replace(tzinfo=timezone.utc)
    return sorted(_indexed(value), key=lambda pair: (_moment(pair[1]) or late, pair[0]))


def _event_id(event: Mapping[str, Any], index: int) -> str:
    native = _field(event, _ID_KEYS)
    return _text(native, 120) if native is not None else f"row-{index:04d}"


def _source(event: Mapping[str, Any]) -> str:
    return _text(_field(event, _SOURCE_KEYS)) or "unassigned"


def _kind(event: Mapping[str, Any]) -> str:
    return _text(_field(event, _KIND_KEYS)).lower()


def _canonical_hash(content: object) -> str:
    """Digest of declared content, canonicalised for key order."""
    try:
        canonical = json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        canonical = str(content)
    canonical = canonical[:_MAX_CANONICAL]
    return hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest()


def _content_hash(event: Mapping[str, Any]) -> str:
    """Digest of the declared raw content of one event."""
    raw = _field(event, _RAW_KEYS)
    return _canonical_hash(raw if raw is not None else event)


def _comparison_hash(event: Mapping[str, Any]) -> str:
    """Digest of the first declared comparable field, excluding provenance.

    Different exporters declare different content keys, so the first non-empty
    one wins; timestamps are compared separately with a tolerance.
    """
    for key in ("message", "display_name", "data_type", "timestamp_desc"):
        value = event.get(key)
        if value not in (None, ""):
            return _canonical_hash({key: _text(value, 2000)})
    raw = _field(event, _RAW_KEYS)
    if isinstance(raw, Mapping):
        return _comparison_hash(raw)
    return _content_hash(event)


def _declared_origin(event: Mapping[str, Any], fallback: str) -> str:
    """Origin explicitly declared by the caller, never derived from content."""
    provenance = event.get("provenance")
    if isinstance(provenance, Mapping):
        declared = _field(provenance, ("system", "source", "origin"))
        if declared is not None:
            return _text(declared, 120)
    other = _field(event, ("origin", "system"))
    return _text(other, 120) if other is not None else fallback


def _positive_int(value: object, name: str, *, minimum: int = 1, maximum: int = 86_400) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _positive_float(value: object, name: str, *, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or number < minimum:
        raise ValueError(f"{name} must be a finite number >= {minimum}")
    return number


def _outcome(event: Mapping[str, Any]) -> str:
    raw = _field(event, ("result", "outcome", "status", "success", "verdict"))
    text = _text(raw, 60).lower()
    if text in ("0", "true", "success", "succeeded", "successful", "accepted", "ok", "allow", "allowed", "pass"):
        return "success"
    if text in ("1", "false", "fail", "failed", "failure", "denied", "deny", "rejected", "error", "block"):
        return "failure"
    if text in ("unknown", "undefined", "n/a"):
        return "unknown"
    if raw is None:
        # Some Windows-style exports encode the outcome in the event id.
        event_id = _text(_field(event, ("event_id", "native_id", "id")), 20)
        if event_id in ("4624", "4768", "4769", "4771"):
            return "success"
        if event_id in ("4625", "4648"):
            return "failure"
    return "unknown"


def _logon_type(event: Mapping[str, Any]) -> tuple[str, str]:
    """Return (class, declared type) for a logon event."""
    raw = _field(event, ("logon_type", "logontype", "type_id", "mechanism_id", "mechanism"))
    text = _text(raw, 60)
    number: int | None = None
    if isinstance(raw, int) and not isinstance(raw, bool):
        number = raw
    elif text.isdigit():
        number = int(text)
    name = WINDOWS_LOGON_TYPES.get(number, "") if number is not None else ""
    lowered = text.lower()
    if not name:
        if lowered in ("2", "interactive", "logon", "console"):
            name = "interactive"
            number = 2
        elif lowered in ("3", "network"):
            name = "network"
            number = 3
        elif lowered in ("4", "batch"):
            name = "batch"
            number = 4
        elif lowered in ("5", "service"):
            name = "service"
            number = 5
        elif lowered in ("10", "remoteinteractive", "rdp"):
            name = "remote_interactive"
            number = 10
    if number in _INTERACTIVE_TYPES:
        return "interactive", name or text or "unknown"
    if number in _NON_INTERACTIVE_TYPES:
        return "non_interactive", name or text or "unknown"
    return "unknown", name or text or "unknown"


def _is_auth(event: Mapping[str, Any]) -> bool:
    probe = " ".join((
        _kind(event),
        _text(_field(event, ("event_id", "native_id", "id")), 20),
        _text(_field(event, ("message", "display_name", "data_type")), 120).lower(),
    ))
    return any(
        token in probe
        for token in ("auth", "logon", "login", "sshd", "kerberos", "4624", "4625", "4648", "4768", "4769")
    )


def _is_task(event: Mapping[str, Any]) -> bool:
    probe = " ".join((
        _kind(event),
        _text(_field(event, ("task", "task_name", "name", "job")), 120).lower(),
        _text(_field(event, ("message", "display_name")), 120).lower(),
    ))
    return any(token in probe for token in ("task", "sched", "cron", "schtasks", "job"))


def _is_process(event: Mapping[str, Any]) -> bool:
    probe = _kind(event)
    if any(token in probe for token in ("process", "winexe", "sysmon", "exec", "shell", "command")):
        return True
    return _field(event, _PROCESS_KEYS) is not None and any(
        key in event for key in _PARENT_KEYS + _CHILD_KEYS + ("children",)
    )


def _process_nodes(value: object) -> dict[str, dict[str, Any]]:
    """Collect declared process nodes and resolve explicit parent references."""
    nodes: dict[str, dict[str, Any]] = {}
    for index, event in _sorted_indexed(value):
        if not _is_process(event):
            continue
        pid = _text(_field(event, _PROCESS_KEYS), 120)
        guid = _text(_field(event, ("process_guid", "guid", "uuid")), 120)
        key = guid or (f"pid:{pid}" if pid else "")
        if not key:
            key = _event_id(event, index)
        if key in nodes:
            key = f"{key}@{index}"
        moment = _moment(event)
        children = []
        for child_key in _CHILD_KEYS:
            child = _field(event, (child_key,))
            if child is not None:
                children.append(_text(child, 120))
        declared = _field(event, ("children",))
        if isinstance(declared, (list, tuple)):
            children.extend(_text(item, 120) for item in declared[:50])
        nodes[key] = {
            "key": key,
            "event_id": _event_id(event, index),
            "pid": pid,
            "index": index,
            "time": _iso(moment),
            "moment": moment,
            "parent_raw": _text(_field(event, _PARENT_KEYS), 120) or None,
            "parent": None,
            "parent_reason": "",
            "children_declared": children,
            "provenance": _text(_field(event, ("provenance", "origin")), 120),
        }

    by_pid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes.values():
        if node["pid"]:
            by_pid[node["pid"]].append(node)

    for node in nodes.values():
        raw = node["parent_raw"]
        if raw is None:
            node["parent_reason"] = "missing_parent_reference"
            continue
        if (raw == node["key"] or raw == node["pid"]
                or (node["pid"] and raw == f"pid:{node['pid']}")):
            node["parent_reason"] = "self_parent"
            continue
        if raw in nodes:
            node["parent"] = raw
            continue
        candidates = [
            candidate for candidate in by_pid.get(raw, [])
            if candidate["key"] != node["key"]
            and (candidate["moment"] is None or node["moment"] is None or candidate["moment"] <= node["moment"])
        ]
        if candidates:
            candidates.sort(key=lambda item: (item["moment"] or _EPOCH, item["index"]))
            node["parent"] = candidates[-1]["key"]
            continue
        node["parent_reason"] = "parent_not_observed"
    return nodes


# ---------------------------------------------------------------------------
# G-0918 .. G-0925 -- frequency, periodicity, authentication, process chains
# ---------------------------------------------------------------------------


def detect_frequency_shifts(
    events: object,
    *,
    bucket_seconds: int = 3600,
    window: int = 3,
    threshold: float = 2.0,
    min_count: int = 3,
) -> dict[str, Any]:
    """G-0918: flag abrupt count changes between adjacent time buckets."""
    bucket_seconds = _positive_int(bucket_seconds, "bucket_seconds", maximum=604_800)
    window = _positive_int(window, "window", maximum=30)
    min_count = _positive_int(min_count, "min_count", maximum=1_000)
    threshold = _positive_float(threshold, "threshold", minimum=1.0)

    counts: Counter[str] = Counter()
    examples: dict[str, list[str]] = defaultdict(list)
    undated = 0
    total = 0
    for index, event in _indexed(events):
        total += 1
        moment = _moment(event)
        if moment is None:
            undated += 1
            continue
        seconds = int(moment.timestamp()) // bucket_seconds * bucket_seconds
        try:
            bucket = _iso(datetime.fromtimestamp(seconds, timezone.utc))
        except (OverflowError, OSError, ValueError):  # pragma: no cover - defensive
            undated += 1
            continue
        if bucket is not None:
            counts[bucket] += 1
            if len(examples[bucket]) < 10:
                examples[bucket].append(_event_id(event, index))

    buckets = sorted(counts)
    shifts = []
    for position, bucket in enumerate(buckets):
        if position < window:
            continue
        previous = buckets[position - window:position]
        baseline = sum(counts[item] for item in previous) / window
        current = counts[bucket]
        if baseline < min_count:
            continue
        ratio = current / baseline
        if current >= min_count and ratio >= threshold:
            direction = "spike"
        elif ratio <= 1 / threshold:
            # A drop to zero is also a change; min_count guards the baseline.
            direction = "drop"
        else:
            continue
        shifts.append({
            "bucket": bucket,
            "count": current,
            "baseline": round(baseline, 3),
            "ratio": round(ratio, 3),
            "direction": direction,
            "event_ids": examples[bucket],
        })
        if len(shifts) >= _MAX_ITEMS:
            break
    return {
        "analysis": "frequency_shifts",
        "config": {
            "bucket_seconds": bucket_seconds,
            "window": window,
            "threshold": threshold,
            "min_count": min_count,
        },
        "buckets": [{"bucket": item, "count": counts[item]} for item in buckets[:_MAX_ITEMS]],
        "buckets_total": len(buckets),
        "shifts": shifts,
        "totals": {"events": total, "undated": undated, "shifts": len(shifts)},
        "notes": ["Counts only; no cause, identity or behaviour is inferred."],
    }


def compare_task_periodicity(
    events: object,
    *,
    min_occurrences: int = 3,
    change_ratio: float = 0.5,
) -> dict[str, Any]:
    """G-0919: compare scheduled-task cadence in the first and second half."""
    min_occurrences = _positive_int(min_occurrences, "min_occurrences", maximum=1_000)
    change_ratio = _positive_float(change_ratio, "change_ratio")
    grouped: dict[str, list[datetime]] = defaultdict(list)
    for _, event in _sorted_indexed(events):
        if not _is_task(event):
            continue
        name = _text(_field(event, ("task", "task_name", "job", "name")), 120)
        moment = _moment(event)
        if not name or moment is None:
            continue
        grouped[name].append(moment)
        if len(grouped) >= _MAX_ITEMS:
            break

    tasks = []
    skipped = 0
    for name in sorted(grouped):
        moments = sorted(grouped[name])
        intervals = [
            (later - earlier).total_seconds()
            for earlier, later in zip(moments, moments[1:])
        ]
        if len(intervals) + 1 < min_occurrences:
            skipped += 1
            continue
        middle = len(intervals) // 2
        baseline = statistics.median(intervals[:middle]) if middle else 0.0
        recent = statistics.median(intervals[middle:]) if intervals[middle:] else 0.0
        delta = abs(recent - baseline) / baseline if baseline > 0 else 0.0
        tasks.append({
            "task": name,
            "occurrences": len(moments),
            "median_interval_seconds": round(statistics.median(intervals), 3),
            "baseline_interval_seconds": round(baseline, 3),
            "recent_interval_seconds": round(recent, 3),
            "change_ratio": round(delta, 3),
            "changed": bool(baseline > 0 and delta >= change_ratio),
            "intervals_seconds": [round(value, 3) for value in intervals[:20]],
        })
        if len(tasks) >= _MAX_ITEMS:
            break
    return {
        "analysis": "task_periodicity",
        "config": {"min_occurrences": min_occurrences, "change_ratio": change_ratio},
        "tasks": tasks,
        "totals": {
            "tasks_seen": len(grouped),
            "tasks_compared": len(tasks),
            "changed": sum(1 for item in tasks if item["changed"]),
            "insufficient_occurrences": skipped,
        },
        "notes": ["Cadence is a property of the scheduled task, not of an operator."],
    }


def group_auth_events(events: object) -> dict[str, Any]:
    """G-0920: group authentication events by declared result and mechanism."""
    grouped: dict[tuple[str, str], list[str]] = defaultdict(list)
    seen = 0
    for index, event in _indexed(events):
        if not _is_auth(event):
            continue
        seen += 1
        mechanism = _text(_field(event, (
            "mechanism", "auth_mechanism", "auth_package", "logon_type",
            "method", "protocol", "scheme",
        )), 120) or "unassigned"
        key = (_outcome(event), mechanism)
        if len(grouped[key]) < 10:
            grouped[key].append(_event_id(event, index))
    groups = [
        {"result": result, "mechanism": mechanism, "count": len(ids), "event_ids": ids}
        for (result, mechanism), ids in sorted(grouped.items())
    ][:_MAX_ITEMS]
    return {
        "analysis": "auth_groups",
        "groups": groups,
        "totals": {"auth_events": seen, "groups": len(groups)},
        "notes": ["Undefined results stay 'unknown'; no outcome is reconstructed from prose."],
    }


def compare_windows_logons(events: object) -> dict[str, Any]:
    """G-0921: compare interactive and non-interactive Windows logon records."""
    classes: dict[str, dict[str, Any]] = {
        "interactive": {"count": 0, "results": Counter(), "types": Counter(), "event_ids": []},
        "non_interactive": {"count": 0, "results": Counter(), "types": Counter(), "event_ids": []},
        "unknown": {"count": 0, "results": Counter(), "types": Counter(), "event_ids": []},
    }
    windows = 0
    for index, event in _indexed(events):
        channel = _kind(event) + " " + _text(_field(event, ("message", "display_name")), 120).lower()
        event_id = _text(_field(event, ("event_id", "native_id", "id")), 20)
        looks_windows = any(token in channel for token in ("windows", "security", "evtx", "winlogon", "eventlog"))
        if not (looks_windows or event_id in ("4624", "4625", "4634", "4648")):
            continue
        if not _is_auth(event) and event_id not in ("4624", "4625", "4634", "4648"):
            continue
        windows += 1
        classification, declared = _logon_type(event)
        entry = classes[classification]
        entry["count"] += 1
        entry["results"][_outcome(event)] += 1
        entry["types"][declared] += 1
        if len(entry["event_ids"]) < 10:
            entry["event_ids"].append(_event_id(event, index))
    total = sum(item["count"] for item in classes.values())
    comparison = []
    for name, entry in classes.items():
        comparison.append({
            "class": name,
            "count": entry["count"],
            "share": round(entry["count"] / total, 4) if total else 0.0,
            "results": dict(sorted(entry["results"].items())),
            "declared_types": dict(sorted(entry["types"].items())),
            "event_ids": entry["event_ids"],
        })
    return {
        "analysis": "windows_logons",
        "comparison": comparison,
        "totals": {"windows_logon_events": windows, "interactive": classes["interactive"]["count"],
                   "non_interactive": classes["non_interactive"]["count"],
                   "unclassified": classes["unknown"]["count"]},
        "notes": ["LogonType is taken from the record; absent types remain unclassified."],
    }


def authentication_sequence(events: object, *, max_steps: int = 200) -> dict[str, Any]:
    """G-0922: render compatible authentication logs as ordered sequences."""
    max_steps = _positive_int(max_steps, "max_steps", maximum=_MAX_ITEMS)
    sessions: dict[str, list[tuple[datetime | None, int, dict[str, Any]]]] = defaultdict(list)
    for index, event in _sorted_indexed(events):
        if not _is_auth(event):
            continue
        session = _text(_field(event, (
            "session_id", "session", "logon_id", "target_host", "computer", "host",
        )), 120) or "unassigned"
        moment = _moment(event)
        step = {
            "event_id": _event_id(event, index),
            "time": _iso(moment),
            "result": _outcome(event),
            "mechanism": _text(_field(event, (
                "mechanism", "auth_mechanism", "auth_package", "logon_type", "method",
            )), 120) or "unassigned",
        }
        sessions[session].append((moment, index, step))
        if len(sessions) >= _MAX_ITEMS:
            break

    sequences = []
    for session in sorted(sessions):
        entries = sorted(sessions[session], key=lambda item: (item[0] or _EPOCH, item[1]))[:max_steps]
        previous: datetime | None = None
        steps = []
        for _, _, step in entries:
            moment = _parse_time(step["time"])
            step = dict(step)
            step["gap_seconds"] = round((moment - previous).total_seconds(), 3) if moment and previous else None
            steps.append(step)
            if moment is not None:
                previous = moment
        moments = [_parse_time(item["time"]) for item in steps]
        moments = [item for item in moments if item is not None]
        duration = (max(moments) - min(moments)).total_seconds() if len(moments) > 1 else 0.0
        sequences.append({
            "session": session,
            "steps": steps,
            "order": " -> ".join(item["result"] for item in steps),
            "duration_seconds": round(duration, 3),
        })
    return {
        "analysis": "authentication_sequence",
        "sequences": sequences,
        "totals": {"sessions": len(sequences), "steps": sum(len(item["steps"]) for item in sequences)},
        "notes": ["Session keys come from declared fields; 'unassigned' is not a session."],
    }


def _cycle_nodes(children: dict[str, list[str]], nodes: dict[str, dict[str, Any]]) -> set[str]:
    """Find nodes lying on a declared parent-child cycle (iterative DFS).

    Only a back edge into the current DFS path counts: a node merely
    downstream of a cycle is not itself part of one.  The traversal is
    iterative so a long declared chain cannot hit the recursion limit.
    """
    white, gray, black = 0, 1, 2
    color = {key: white for key in nodes}
    parent: dict[str, str] = {}
    found: set[str] = set()
    for start in sorted(nodes, key=lambda key: nodes[key]["index"]):
        if color[start] != white:
            continue
        color[start] = gray
        stack = [(start, iter(sorted(children.get(start, []),
                                     key=lambda key: nodes[key]["index"])))]
        while stack:
            key, pending = stack[-1]
            descended = False
            for child in pending:
                if color[child] == gray:
                    found.add(child)
                    node = key
                    walked: set[str] = set()
                    while node != child and node not in walked:
                        walked.add(node)
                        found.add(node)
                        node = parent[node]
                elif color[child] == white:
                    color[child] = gray
                    parent[child] = key
                    stack.append((child, iter(sorted(children.get(child, []),
                                                     key=lambda k: nodes[k]["index"]))))
                    descended = True
                    break
            if not descended:
                color[key] = black
                stack.pop()
    return found


def build_execution_chain(events: object) -> dict[str, Any]:
    """G-0923: build process chains from explicit parent-child declarations."""
    nodes = _process_nodes(events)
    children: dict[str, list[str]] = defaultdict(list)
    links = []
    for key, node in nodes.items():
        parent = node["parent"]
        if parent and parent in nodes:
            children[parent].append(key)
            links.append({
                "parent": parent,
                "child": key,
                "parent_event_id": nodes[parent]["event_id"],
                "child_event_id": node["event_id"],
                "declared_via": "parent_reference",
            })
    for key, node in nodes.items():
        for raw in node["children_declared"]:
            target = raw if raw in nodes else next(
                (candidate for candidate, item in nodes.items() if item["pid"] == raw), None
            )
            if target is None or target == key:
                continue
            edge = {"parent": key, "child": target, "parent_event_id": node["event_id"],
                    "child_event_id": nodes[target]["event_id"], "declared_via": "child_reference"}
            if edge not in links:
                links.append(edge)
                children[key].append(target)

    cycles = sorted(_cycle_nodes(children, nodes))
    roots = [key for key, node in nodes.items() if not node["parent"]]
    chains = []
    seen: set[str] = set()
    for root in sorted(roots, key=lambda key: (nodes[key]["index"])):
        chain: list[str] = []
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            key, depth = stack.pop()
            if depth > 100 or len(chain) >= _MAX_ITEMS:
                break
            if key in chain:
                continue
            chain.append(key)
            seen.add(key)
            kids = sorted(children.get(key, []), key=lambda item: nodes[item]["index"])
            for child in reversed(kids):
                if child not in chain and child not in seen:
                    stack.append((child, depth + 1))
        if chain:
            chains.append({
                "root": root,
                "nodes": chain,
                "depth": len(chain) - 1,
                "event_ids": [nodes[key]["event_id"] for key in chain],
            })
    for key in sorted(nodes):
        if key not in seen:
            chains.append({
                "root": key, "nodes": [key], "depth": 0,
                "event_ids": [nodes[key]["event_id"]],
            })
    return {
        "analysis": "execution_chain",
        "chains": chains[:_MAX_ITEMS],
        "links": sorted(links, key=lambda item: (item["parent"], item["child"]))[:_MAX_ITEMS],
        "cycles": sorted(set(cycles))[:_MAX_ITEMS],
        "totals": {"process_events": len(nodes), "links": len(links), "chains": len(chains)},
        "notes": ["Only explicitly declared parent-child relations are linked."],
    }


def telemetry_gaps(events: object) -> dict[str, Any]:
    """G-0924: report processes with missing or unresolved parent telemetry."""
    nodes = _process_nodes(events)
    gaps = []
    for key in sorted(nodes, key=lambda item: nodes[item]["index"]):
        node = nodes[key]
        reason = node["parent_reason"]
        if not reason:
            continue
        gaps.append({
            "process": key,
            "event_id": node["event_id"],
            "time": node["time"],
            "pid": node["pid"],
            "declared_parent": node["parent_raw"],
            "reason": reason,
        })
        if len(gaps) >= _MAX_ITEMS:
            break
    known = sum(1 for node in nodes.values() if not node["parent_reason"])
    return {
        "analysis": "telemetry_gaps",
        "gaps": gaps,
        "totals": {
            "process_events": len(nodes),
            "known_parent": known,
            "unknown_parent": len(nodes) - known,
            "coverage": round(known / len(nodes), 4) if nodes else 0.0,
        },
        "notes": ["A gap is a statement about collection, not about malicious activity."],
    }


def temporal_pivot(events: object, *, tolerance_seconds: int = 300) -> dict[str, Any]:
    """G-0925: pivot from alerts to nearby host events and network flows."""
    tolerance_seconds = _positive_int(tolerance_seconds, "tolerance_seconds", maximum=86_400)
    alerts = []
    neighbours = []
    for index, event in _sorted_indexed(events):
        moment = _moment(event)
        if moment is None:
            continue
        kind = _kind(event)
        label = {
            "event_id": _event_id(event, index),
            "time": _iso(moment),
            "kind": kind,
            "moment": moment,
            "source": _source(event),
        }
        if any(token in kind for token in ("alert", "detection", "sigma", "finding")):
            alerts.append(label)
        elif any(token in kind for token in ("network", "flow", "dns", "http", "connection", "netflow")):
            label["domain"] = "network"
            neighbours.append(label)
        elif any(token in kind for token in ("host", "process", "file", "registry", "evtx", "winevent")):
            label["domain"] = "host"
            neighbours.append(label)

    pivots = []
    for anchor in alerts[:_MAX_ITEMS]:
        matches = []
        for item in neighbours:
            delta = abs((item["moment"] - anchor["moment"]).total_seconds())
            if delta > tolerance_seconds:
                continue
            matches.append({
                "event_id": item["event_id"],
                "time": item["time"],
                "domain": item["domain"],
                "source": item["source"],
                "delta_seconds": round(delta, 3),
            })
            if len(matches) >= 50:
                break
        matches.sort(key=lambda item: (item["delta_seconds"], item["event_id"]))
        pivots.append({
            "alert": anchor["event_id"],
            "time": anchor["time"],
            "matches": matches,
            "domains": sorted(set(item["domain"] for item in matches)),
        })
    return {
        "analysis": "temporal_pivot",
        "config": {"tolerance_seconds": tolerance_seconds},
        "pivots": pivots,
        "totals": {"alerts": len(alerts), "candidates": len(neighbours), "pivots": len(pivots)},
        "notes": ["Temporal proximity is not causality; provenance of each match is kept."],
    }


# ---------------------------------------------------------------------------
# G-0926 .. G-0934 -- imported timelines, annotations and grouping
# ---------------------------------------------------------------------------


def _normalize_plaso(event: Mapping[str, Any], index: int) -> dict[str, Any]:
    moment = _moment(event)
    parser = _text(_field(event, ("parser", "parser_name", "plugin")), 120) or "unknown"
    parser_version = _text(_field(event, ("parser_version", "plugin_version")), 120) or "unknown"
    source_version = _text(_field(event, (
        "source_version", "source_tool_version", "tool_version", "version",
    )), 120) or "unknown"
    return {
        "id": _event_id(event, index),
        "timestamp": _iso(moment),
        "timestamp_desc": _text(_field(event, ("timestamp_desc", "description")), 240),
        "data_type": _text(_field(event, ("data_type", "type")), 120),
        "parser": parser,
        "parser_version": parser_version,
        "source_version": source_version,
        "display_name": _text(_field(event, ("display_name", "filename", "path")), 240),
        "message": _text(_field(event, ("message", "string", "value")), 2000),
        "declared_timezone": _text(_field(event, _TZ_KEYS), 80) or None,
        "provenance": {
            "system": "plaso",
            "parser": parser,
            "parser_version": parser_version,
            "source_version": source_version,
        },
        "raw": dict(event),
    }


def import_plaso_timeline(payload: object) -> dict[str, Any]:
    """G-0926: read a Plaso/psort JSON or JSONL export without running Plaso."""
    records = _records(payload)
    events = []
    skipped = 0
    for index, record in enumerate(records[:_MAX_EVENTS]):
        if _moment(record) is None:
            skipped += 1
            continue
        events.append(_normalize_plaso(record, index))
    return {
        "analysis": "plaso_import",
        "source": "plaso",
        "events": events,
        "totals": {"input_entries": len(records), "imported": len(events), "skipped": skipped},
        "notes": [
            "Parser and source versions are kept exactly as declared; 'unknown' means not declared.",
            "No Plaso binary, plugin or file is executed or opened.",
        ],
    }


def compare_timelines(
    plaso_events: object,
    internal_events: object,
    *,
    tolerance_seconds: int = 60,
) -> dict[str, Any]:
    """G-0927: compare two timelines while keeping provenance strictly apart."""
    tolerance_seconds = _positive_int(tolerance_seconds, "tolerance_seconds", maximum=86_400)
    sides: dict[str, list[dict[str, Any]]] = {}
    for origin_name, source in (("plaso", plaso_events), ("internal", internal_events)):
        entries: list[dict[str, Any]] = []
        for index, event in _indexed(source):
            declared = _declared_origin(event, origin_name)
            moment = _moment(event)
            if moment is None:
                continue
            entries.append({
                "origin": declared,
                "id": _event_id(event, index),
                "time": _iso(moment),
                "moment": moment,
                "hash": _comparison_hash(event),
                "provenance": event.get("provenance"),
            })
        sides[origin_name] = sorted(entries, key=lambda item: (item["moment"], item["id"]))

    left, right = sides["plaso"], sides["internal"]
    used_left: set[int] = set()
    used_right: set[int] = set()
    matches = []
    right_start = 0
    for left_index, item in enumerate(left):
        while (right_start < len(right)
               and (right[right_start]["moment"] - item["moment"]).total_seconds() < -tolerance_seconds):
            right_start += 1
        best: int | None = None
        best_key: tuple[float, str] | None = None
        for right_index in range(right_start, len(right)):
            candidate = right[right_index]
            delta = (candidate["moment"] - item["moment"]).total_seconds()
            if delta > tolerance_seconds:
                break
            if right_index in used_right or candidate["hash"] != item["hash"]:
                continue
            key = (delta, candidate["id"])
            if best_key is None or key < best_key:
                best, best_key = right_index, key
        if best is None or best_key is None:
            continue
        used_left.add(left_index)
        used_right.add(best)
        other = right[best]

        def view(entry: dict[str, Any]) -> dict[str, Any]:
            return {
                "id": entry["id"], "time": entry["time"],
                "origin": entry["origin"], "provenance": entry["provenance"],
            }

        matches.append({
            "plaso": view(item),
            "internal": view(other),
            "delta_seconds": round(best_key[0], 3),
        })
        if len(matches) >= _MAX_ITEMS:
            break

    def unmatched(items: list[dict[str, Any]], used: set[int]) -> list[dict[str, Any]]:
        result = []
        for position, item in enumerate(items):
            if position in used:
                continue
            result.append({
                "id": item["id"], "time": item["time"],
                "origin": item["origin"], "provenance": item["provenance"],
            })
            if len(result) >= _MAX_ITEMS:
                break
        return result

    return {
        "analysis": "timeline_comparison",
        "config": {"tolerance_seconds": tolerance_seconds},
        "matches": matches,
        "plaso_only": unmatched(left, used_left),
        "internal_only": unmatched(right, used_right),
        "provenance_separate": True,
        "totals": {"plaso_events": len(left), "internal_events": len(right), "matches": len(matches)},
        "notes": ["Fields are never merged and declared origins are never rewritten."],
    }


def import_timesketch_results(payload: object, *, case_id: object = None) -> dict[str, Any]:
    """G-0928: import Timesketch results and declare an external annotation."""
    case = _text(case_id, 120) or "unassigned"
    events = []
    annotations = []
    for index, record in enumerate(_records(payload)[:_MAX_EVENTS]):
        moment = _moment(record)
        if moment is None:
            continue
        event_id = _event_id(record, index)
        sketch = _text(_field(record, ("sketch_id", "sketch", "timeline_id")), 120) or "unassigned"
        labels = _field(record, ("labels", "tags", "label", "tag"))
        if isinstance(labels, (list, tuple)):
            tag_list = [_text(item, 80) for item in labels[:50]]
        elif labels is not None:
            tag_list = [_text(labels, 80)]
        else:
            tag_list = []
        note = _text(_field(record, ("comment", "note", "annotation", "description")), 2000)
        provenance = {"system": "timesketch", "sketch_id": sketch, "event_id": event_id}
        events.append({
            "id": event_id,
            "timestamp": _iso(moment),
            "message": _text(_field(record, ("message", "text", "data")), 2000),
            "labels": tag_list,
            "provenance": provenance,
            "raw": dict(record),
        })
        if tag_list or note:
            annotations.append({
                "case_id": case,
                "event_id": event_id,
                "external_ref": f"timesketch:{sketch}/{event_id}",
                "labels": tag_list,
                "note": note,
                "provenance": dict(provenance),
            })
    return {
        "analysis": "timesketch_import",
        "source": "timesketch",
        "case_id": case,
        "events": events,
        "annotations": annotations[:_MAX_ITEMS],
        "totals": {"events": len(events), "annotations": len(annotations)},
        "notes": [
            "Annotations are declarations in the result, not writes to a case database.",
            "Author fields are never used for grouping; raw entries stay verbatim.",
        ],
    }


def filter_plaso(
    events: object,
    *,
    preset: str | None = None,
    parsers: object = None,
    start: object = None,
    end: object = None,
) -> dict[str, Any]:
    """G-0929: filter imported Plaso events by parser preset and time interval."""
    if preset is not None and (not isinstance(preset, str) or preset not in PLASO_PRESETS):
        raise ValueError(f"preset must be one of: {', '.join(sorted(PLASO_PRESETS))}")
    allowed = PLASO_PRESETS.get(preset or "all", frozenset())
    explicit: set[str] = set()
    if parsers is not None:
        if isinstance(parsers, str):
            explicit.add(parsers.strip().lower())
        elif isinstance(parsers, (list, tuple, set, frozenset)):
            explicit.update(_text(item, 120).lower() for item in parsers)
        else:
            raise ValueError("parsers must be a name or a sequence of names")
    start_moment = _parse_time(start) if start is not None else None
    end_moment = _parse_time(end) if end is not None else None
    if start is not None and start_moment is None:
        raise ValueError("start must be a parseable timestamp")
    if end is not None and end_moment is None:
        raise ValueError("end must be a parseable timestamp")
    if start_moment and end_moment and start_moment > end_moment:
        raise ValueError("start must not be after end")

    matched = []
    skipped_undated = 0
    total = 0
    for index, event in _indexed(events):
        total += 1
        moment = _moment(event)
        if moment is None:
            skipped_undated += 1
            continue
        declared = _text(_field(event, ("parser", "parser_name", "plugin")), 120).lower() or "unknown"
        if allowed and declared not in allowed:
            continue
        if explicit and declared not in explicit:
            continue
        if start_moment and moment < start_moment:
            continue
        if end_moment and moment > end_moment:
            continue
        matched.append({
            "id": _event_id(event, index),
            "time": _iso(moment),
            "parser": declared,
            "data_type": _text(_field(event, ("data_type", "type")), 120),
            "message": _text(_field(event, ("message", "display_name", "string")), 2000),
            "provenance": event.get("provenance"),
            "raw": dict(event),
        })
        if len(matched) >= _MAX_ITEMS:
            break
    return {
        "analysis": "plaso_filter",
        "filter": {
            "preset": preset or "all",
            "parsers": sorted(explicit),
            "start": _iso(start_moment),
            "end": _iso(end_moment),
        },
        "events": matched,
        "totals": {"input_events": total, "matched": len(matched), "undated": skipped_undated},
        "notes": ["Declared parser names are matched literally; no parser is executed."],
    }


def record_parser_versions(events: object) -> dict[str, Any]:
    """G-0930: record declared Plaso parser versions used for a timeline."""
    versions: dict[str, set[str]] = defaultdict(set)
    counts: Counter[str] = Counter()
    for _, event in _indexed(events):
        provenance = event.get("provenance")
        source = provenance if isinstance(provenance, Mapping) else event
        parser = _text(_field(source, ("parser", "parser_name", "plugin")), 120) or "unassigned"
        version = _text(_field(source, ("parser_version", "plugin_version")), 120) or "unknown"
        versions[parser].add(version)
        counts[parser] += 1
    parsers = []
    for name in sorted(versions):
        parsers.append({
            "parser": name,
            "versions": sorted(versions[name]),
            "events": counts[name],
            "version_declared": versions[name] != {"unknown"},
        })
    return {
        "analysis": "parser_versions",
        "parsers": parsers[:_MAX_ITEMS],
        "totals": {
            "events": sum(counts.values()),
            "parsers": len(parsers),
            "without_declared_version": sum(1 for item in parsers if not item["version_declared"]),
        },
        "notes": ["Only versions declared in the data are recorded; none are read from the host."],
    }


def annotate_event(
    event: Mapping[str, Any],
    *,
    category: str,
    reason: str,
    evidence_ref: object = None,
    annotated_at: object = None,
) -> dict[str, Any]:
    """G-0931: attach a category, reason and evidence reference to an event."""
    if not isinstance(event, Mapping):
        raise TypeError("event must be a mapping")
    if category not in ANNOTATION_CATEGORIES:
        raise ValueError(f"category must be one of: {', '.join(sorted(ANNOTATION_CATEGORIES))}")
    text = _text(reason, 2000)
    if not text:
        raise ValueError("reason must not be empty")
    reference = _text(evidence_ref, 500)
    if not reference:
        raise ValueError("evidence_ref must not be empty")
    declaration = dict(event)
    native = _field(event, _ID_KEYS)
    identifier = _text(native, 120) if native is not None else f"sha256:{_content_hash(event)[:16]}"
    return {
        "analysis": "event_annotation",
        "event_id": identifier,
        "event": declaration,
        "annotation": {
            "category": category,
            "reason": text,
            "evidence_ref": reference,
            "annotated_at": _text(annotated_at, 80) or None,
            "event_provenance": event.get("provenance"),
        },
        "totals": {"events": 1, "annotations": 1},
        "notes": ["The evidence reference is an opaque declaration; no file is opened or verified."],
    }


def review_timezone_divergence(events: object, *, source: object = None) -> dict[str, Any]:
    """G-0932: review conflicting declared timezones for the same source."""
    wanted = _text(source, 120)
    groups: dict[str, list[tuple[int, dict[str, Any]]]] = defaultdict(list)
    for index, event in _indexed(events):
        name = _source(event)
        if wanted and name != wanted:
            continue
        groups[name].append((index, event))

    divergences = []
    unresolved = []
    for name in sorted(groups):
        values: set[str] = set()
        offsets: dict[str, int] = {}
        for index, event in groups[name]:
            reference = _moment(event) or _EPOCH
            raw = _field(event, _TZ_KEYS)
            if raw is None:
                continue
            label = _text(raw, 80)
            values.add(label)
            offset = _declared_offset_minutes(raw, reference)
            if offset is not None:
                offsets[label] = offset
            else:
                unresolved.append({"source": name, "event_id": _event_id(event, index),
                                   "declared_timezone": label})
        if not values:
            continue
        resolved = sorted(set(offsets.values()))
        timestamp_offsets = {
            offset for _, event in groups[name]
            if (offset := _timestamp_offset_minutes(_field(event, _TIME_KEYS))) is not None
        }
        all_offsets = sorted(set(resolved) | timestamp_offsets)
        if len(all_offsets) < 2:
            continue
        divergences.append({
            "source": name,
            "declared_timezones": sorted(values),
            "offsets_minutes": all_offsets,
            "difference_minutes": all_offsets[-1] - all_offsets[0],
            "event_ids": [_event_id(event, index) for index, event in groups[name][:10]],
            "requires_review": True,
        })
        if len(divergences) >= _MAX_ITEMS:
            break
    return {
        "analysis": "timezone_divergence",
        "reviewed_sources": len(groups),
        "divergences": divergences,
        "unresolved": unresolved[:_MAX_ITEMS],
        "totals": {"sources": len(groups), "divergences": len(divergences),
                   "unresolved_declarations": len(unresolved)},
        "notes": ["Conflicts are flagged for review; no timestamp is silently rewritten."],
    }


def detect_event_duplicates(events: object, *, include_content: bool = True) -> dict[str, Any]:
    """G-0933: detect duplicates by native identifier and by raw content."""
    if not isinstance(include_content, bool):
        raise ValueError("include_content must be a boolean")
    native: dict[str, list[dict[str, Any]]] = defaultdict(list)
    content: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for index, event in _indexed(events):
        reference = {"id": _event_id(event, index), "index": index}
        declared = _field(event, _ID_KEYS)
        if declared is not None:
            native[_text(declared, 120)].append(reference)
        if include_content:
            content[_content_hash(event)].append(reference)

    def report(index: dict[str, list[dict[str, Any]]], key_name: str) -> list[dict[str, Any]]:
        groups = []
        for key in sorted(index):
            members = index[key]
            if len(members) < 2:
                continue
            groups.append({
                key_name: key,
                "count": len(members),
                "event_ids": [item["id"] for item in members[:20]],
                "indexes": [item["index"] for item in members[:20]],
            })
            if len(groups) >= _MAX_ITEMS:
                break
        return groups

    native_groups = report(native, "native_id")
    content_groups = report(content, "content_sha256")
    native_ids = {event_id for group in native_groups for event_id in group["event_ids"]}
    content_ids = {event_id for group in content_groups for event_id in group["event_ids"]}
    overlapping = sorted(native_ids & content_ids)
    return {
        "analysis": "event_duplicates",
        "by_native_id": native_groups,
        "by_raw_content": content_groups,
        "overlapping_event_ids": overlapping[:_MAX_ITEMS],
        "totals": {
            "events": len(_records(events)),
            "native_id_groups": len(native_groups),
            "content_groups": len(content_groups),
        },
        "notes": ["Detection only: no event is discarded and no duplicate is resolved automatically."],
    }


def group_by_temporal_signature(
    events: object,
    *,
    tolerance_seconds: int = 60,
    signature_fields: object = ("kind", "data_type"),
    min_members: int = 2,
) -> dict[str, Any]:
    """G-0934: cluster events sharing a signature and an approximate time."""
    tolerance_seconds = _positive_int(tolerance_seconds, "tolerance_seconds", maximum=86_400)
    min_members = _positive_int(min_members, "min_members", maximum=1_000)
    if isinstance(signature_fields, str):
        fields = (signature_fields,)
    elif isinstance(signature_fields, (list, tuple)):
        fields = tuple(_text(item, 80) for item in signature_fields)
    else:
        raise ValueError("signature_fields must be a field name or a sequence of names")
    if not fields:
        raise ValueError("at least one signature field is required")

    entries = []
    undated = 0
    for index, event in _sorted_indexed(events):
        moment = _moment(event)
        if moment is None:
            undated += 1
            continue
        signature = tuple(_text(event.get(field), 80) for field in fields)
        entries.append({
            "id": _event_id(event, index),
            "moment": moment,
            "time": _iso(moment),
            "signature": signature,
            "source": _source(event),
            "provenance": _text(event.get("provenance"), 120) or None,
        })

    groups = []
    cluster: list[dict[str, Any]] = []
    for entry in entries:
        if not cluster:
            cluster = [entry]
            continue
        gap = (entry["moment"] - cluster[-1]["moment"]).total_seconds()
        if entry["signature"] != cluster[0]["signature"] or gap > tolerance_seconds:
            if len(cluster) >= min_members:
                groups.append(_signature_group(cluster))
            cluster = [entry]
        else:
            cluster.append(entry)
        if len(groups) >= _MAX_ITEMS:
            break
    if len(cluster) >= min_members and len(groups) < _MAX_ITEMS:
        groups.append(_signature_group(cluster))
    return {
        "analysis": "temporal_signature_groups",
        "config": {
            "tolerance_seconds": tolerance_seconds,
            "signature_fields": list(fields),
            "min_members": min_members,
        },
        "groups": groups,
        "totals": {"events": len(entries), "undated": undated, "groups": len(groups)},
        "notes": ["Clusters keep member provenance; approximate time is not proof of a relation."],
    }


def _signature_group(members: list[dict[str, Any]]) -> dict[str, Any]:
    """Build one cluster summary for :func:`group_by_temporal_signature`."""
    moments = [item["moment"] for item in members]
    return {
        "signature": list(members[0]["signature"]),
        "start": _iso(min(moments)),
        "end": _iso(max(moments)),
        "span_seconds": round((max(moments) - min(moments)).total_seconds(), 3),
        "members": [item["id"] for item in members[:50]],
        "size": len(members),
        "sources": sorted(set(item["source"] for item in members)),
        "provenance": sorted(set(item["provenance"] or "unassigned" for item in members)),
    }
