"""Temporal threat hunting over in-memory events (G-0904 to G-0917).

Complements :mod:`garbage_intel.hunt_notebook`, which already covers G-0901 to
G-0903. This module works only with events supplied by the operator; it reads
no files, opens no process and makes no network request. Every verdict is
derived from the data handed in, and a missing identifier or an unknown source
coverage is reported as such instead of being filled in by a guess.

Correlated event pairs, source coverage and the meaning of an evidence item
are operator inputs: the module never infers that two events are the "same"
moment, never assumes a log was collected, and never classifies a person.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone as dt_timezone
from statistics import median
from typing import Any, Callable, Iterable, Sequence

VERSION = 1

PRECISION_SECONDS: dict[str, float] = {
    "ns": 1e-9,
    "us": 1e-6,
    "ms": 1e-3,
    "second": 1.0,
    "minute": 60.0,
    "hour": 3600.0,
    "day": 86400.0,
}
CONTEXT_FIELDS: dict[str, str] = {
    "boot": "boot_id",
    "session": "session_id",
    "process": "pid",
    "flow": "flow_id",
}
NETWORK_FIELDS = ("flow_id", "src_ip", "dst_ip", "src_port", "dst_port", "bytes_sent")
PROCESS_FIELDS = ("pid", "parent_pid", "image", "exe", "command")
START_MARKERS = frozenset(("process_start", "start", "create", "spawn"))

MAX_EVENTS = 5000
MAX_TEXT = 500
MAX_FIELDS = 64
MAX_EVIDENCE = 500
MAX_WINDOWS = 1000
MAX_GROUPS = 1000
MAX_REPORTS = 1000

Predicate = Callable[["TimelineEvent"], bool]


def _text(value: Any, label: str, *, limit: int = MAX_TEXT, required: bool = True) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = value.strip()
    if required and not result:
        raise ValueError(f"{label} is required")
    if len(result) > limit:
        raise ValueError(f"{label} exceeds {limit} characters")
    return result


def _number(value: Any, label: str, *, positive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{label} must be a number")
    result = float(value)
    if not math.isfinite(result) or (positive and result <= 0):
        raise ValueError(f"{label} must be finite and {'positive' if positive else 'numeric'}")
    return result


def _int(value: Any, label: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{label} must be an integer >= {minimum}")
    return value


def _precision(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError("precision must be a string")
    result = value.strip().lower()
    if result and result not in PRECISION_SECONDS:
        raise ValueError(f"unknown precision: {value!r}")
    return result


def _iso(moment: datetime) -> str:
    return moment.astimezone(dt_timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _iso_epoch(epoch: float) -> str:
    return _iso(datetime.fromtimestamp(epoch, tz=dt_timezone.utc))


_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def _offset_from_label(label: str) -> dt_timezone | None:
    name = label.strip().upper()
    if name in ("Z", "UTC", "GMT"):
        return dt_timezone.utc
    match = _OFFSET_RE.fullmatch(label.strip())
    if match is None:
        return None
    hours, minutes = int(match.group(2)), int(match.group(3))
    if hours > 23 or minutes > 59:
        return None
    delta = timedelta(hours=hours, minutes=minutes)
    return dt_timezone(delta if match.group(1) == "+" else -delta)


def _offset_label(delta: timedelta | None) -> str:
    if delta is None:
        return ""
    seconds = int(delta.total_seconds())
    if seconds == 0:
        return "Z"
    sign = "+" if seconds > 0 else "-"
    seconds = abs(seconds)
    return f"{sign}{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}"


_DATETIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S,%f",
    "%Y-%m-%dT%H:%M:%S,%f",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M",
    "%Y-%m-%d",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
)


def _parse_datetime(text: str) -> datetime:
    candidate = re.sub(r"(?<=\d),(?=\d)", ".", text.strip())
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    # Python 3.10 accepts only 3 or 6 fractional digits; nanosecond stamps are
    # truncated to microseconds, as 3.11+ does (precision is judged elsewhere
    # from the original text).
    candidate = re.sub(r"(?<=:\d{2})\.(\d+)", lambda match: "." + match.group(1)[:6].ljust(6, "0"), candidate, count=1)
    try:
        return datetime.fromisoformat(candidate)
    except ValueError:
        pass
    for fmt in _DATETIME_FORMATS:
        try:
            return datetime.strptime(text.strip(), fmt)
        except ValueError:
            continue
    raise ValueError(f"unsupported timestamp: {text!r}")


def _numeric_precision(value: int | float) -> str:
    """Precision of a numeric epoch, independent of ``repr`` formatting.

    ``repr(1700000000)`` ends in digits while ``repr(1700000000.0)`` ends in
    ``.0``; deriving precision from those strings made the float look like a
    millisecond timestamp.  Only meaningful fractional digits count.
    """
    if isinstance(value, int):
        return "second"
    text = repr(value)
    if "." not in text or "e" in text.lower():
        return "second"
    fraction = text.split(".", 1)[1].rstrip("0")
    if not fraction:
        return "second"
    return _derive_precision("0." + fraction)


def _derive_precision(text: str) -> str:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return "day"
    fraction = re.search(r"[.,](\d+)", text)
    if fraction is not None:
        digits = len(fraction.group(1))
        return "ms" if digits <= 3 else "us" if digits <= 6 else "ns"
    core = re.sub(r"(?:Z|z|[+-]\d{2}:?\d{2})$", "", text)
    if re.search(r"(?<!:)\d{2}:\d{2}$", core):
        return "minute"
    return "second"


@dataclass(frozen=True)
class TimelineEvent:
    """One local event. ``timestamp`` is preserved exactly as supplied."""

    event_id: str
    source: str
    timestamp: str | int | float
    precision: str = ""
    timezone: str = ""
    fields: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "event_id", _text(self.event_id, "event_id"))
        object.__setattr__(self, "source", _text(self.source, "source"))
        if isinstance(self.timestamp, bool) or not isinstance(self.timestamp, (str, int, float)):
            raise TypeError("timestamp must be a string or a number")
        if isinstance(self.timestamp, str):
            _text(self.timestamp, "timestamp")
        object.__setattr__(self, "precision", _precision(self.precision))
        object.__setattr__(self, "timezone", _text(self.timezone, "timezone", required=False))
        if not isinstance(self.fields, dict):
            raise TypeError("fields must be a dict")
        if len(self.fields) > MAX_FIELDS:
            raise ValueError(f"fields exceeds {MAX_FIELDS} entries")
        for key, value in self.fields.items():
            _text(key, "field name")
            if not isinstance(value, (str, int, float, bool, type(None))):
                raise TypeError(f"field {key!r} must be a scalar")
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"field {key!r} must be finite")
        object.__setattr__(self, "fields", dict(self.fields))


def event(
    event_id: str,
    source: str,
    timestamp: str | int | float,
    *,
    precision: str = "",
    timezone: str = "",
    **fields: Any,
) -> TimelineEvent:
    """Build a :class:`TimelineEvent`; extra keyword arguments become flat fields."""
    return TimelineEvent(event_id, source, timestamp, precision=precision, timezone=timezone, fields=fields)


def coerce_events(values: Iterable[Any]) -> list[TimelineEvent]:
    """Accept ``TimelineEvent`` instances or plain dicts with the same keys."""
    if not isinstance(values, Iterable):
        raise TypeError("events must be an iterable")
    result: list[TimelineEvent] = []
    for item in values:
        if isinstance(item, TimelineEvent):
            result.append(item)
        elif isinstance(item, dict):
            rest = dict(item)
            timezone_value = rest.pop("timezone", rest.pop("original_timezone", ""))
            result.append(
                event(
                    rest.pop("event_id", None),
                    rest.pop("source", None),
                    rest.pop("timestamp", None),
                    precision=rest.pop("precision", ""),
                    timezone=timezone_value,
                    **rest,
                )
            )
        else:
            raise TypeError("event entries must be TimelineEvent instances or dicts")
        if len(result) > MAX_EVENTS:
            raise ValueError(f"dataset exceeds {MAX_EVENTS} events")
    return result


@dataclass(frozen=True)
class TimestampInfo:
    """Parsed timestamp: normalized UTC plus the untouched original value."""

    original: str | int | float
    original_timezone: str
    timezone_known: bool
    utc: str
    epoch: float
    precision: str
    notes: tuple[str, ...] = ()


def parse_timestamp(
    value: str | int | float,
    *,
    precision: str = "",
    timezone: str = "",
) -> TimestampInfo:
    """Normalize a timestamp to UTC without discarding its original value/zone.

    Naive timestamps are ordered as UTC but flagged ``timezone_known=False``;
    the module never silently assigns an IANA zone to them.
    """
    chosen = _precision(precision)
    label = _text(timezone, "timezone", required=False)
    notes: list[str] = []

    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise TypeError("timestamp must be a string or a number")
    if isinstance(value, (int, float)):
        epoch = float(value)
        chosen = chosen or _numeric_precision(value)
        try:
            moment = datetime.fromtimestamp(epoch, tz=dt_timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"numeric timestamp out of range: {value!r}") from exc
        return TimestampInfo(value, label or "Z", True, _iso(moment), epoch, chosen, tuple(notes))

    text = value.strip()
    moment = _parse_datetime(text)
    if moment.tzinfo is None:
        declared = _offset_from_label(label)
        if declared is not None:
            moment = moment.replace(tzinfo=declared)
            notes.append(f"naive timestamp interpreted with declared timezone {label!r}")
        else:
            moment = moment.replace(tzinfo=dt_timezone.utc)
            notes.append("timestamp has no timezone; UTC assumed for ordering only")
        known = declared is not None
    else:
        known = True
        declared = _offset_from_label(label)
        if declared is not None and declared.utcoffset(None) != moment.utcoffset():
            notes.append("declared timezone disagrees with timestamp offset; timestamp offset used")
    utc_moment = moment.astimezone(dt_timezone.utc)
    return TimestampInfo(
        value,
        label or _offset_label(moment.utcoffset()),
        known,
        _iso(utc_moment),
        utc_moment.timestamp(),
        chosen or _derive_precision(text),
        tuple(notes),
    )


def parse_event(item: TimelineEvent | dict[str, Any]) -> TimestampInfo:
    """Parse the timestamp of one event or dict."""
    if isinstance(item, dict):
        item = coerce_events([item])[0]
    if not isinstance(item, TimelineEvent):
        raise TypeError("expected a TimelineEvent or a dict")
    return parse_timestamp(item.timestamp, precision=item.precision, timezone=item.timezone)


def _display(moment: datetime, precision: str) -> str:
    if precision == "day":
        return moment.strftime("%Y-%m-%d")
    if precision == "hour":
        return moment.strftime("%Y-%m-%dT%H:00Z")
    if precision == "minute":
        return moment.strftime("%Y-%m-%dT%H:%MZ")
    if precision == "second":
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    digits = {"ms": 3, "us": 6, "ns": 9}[precision]
    base = moment.strftime("%Y-%m-%dT%H:%M:%S.")
    fraction = f"{moment.microsecond:06d}"
    # datetime resolves microseconds only; nanosecond display pads the remainder.
    return base + (fraction + "000" if precision == "ns" else fraction[:digits]) + "Z"


def normalize_utc(item: TimelineEvent | dict[str, Any]) -> dict[str, Any]:
    """G-0908: UTC value alongside the original value and timezone."""
    if isinstance(item, dict):
        item = coerce_events([item])[0]
    if not isinstance(item, TimelineEvent):
        raise TypeError("expected a TimelineEvent or a dict")
    info = parse_timestamp(item.timestamp, precision=item.precision, timezone=item.timezone)
    return {
        "event_id": item.event_id,
        "source": item.source,
        "original": info.original,
        "original_timezone": info.original_timezone,
        "timezone_known": info.timezone_known,
        "utc": info.utc,
        "epoch": info.epoch,
        "precision": info.precision,
        "notes": list(info.notes),
    }


def uncertainty_interval(item: TimelineEvent | dict[str, Any]) -> dict[str, Any]:
    """G-0911: half-open interval implied by the real timestamp precision."""
    if isinstance(item, dict):
        item = coerce_events([item])[0]
    if not isinstance(item, TimelineEvent):
        raise TypeError("expected a TimelineEvent or a dict")
    info = parse_timestamp(item.timestamp, precision=item.precision, timezone=item.timezone)
    width = PRECISION_SECONDS[info.precision]
    end = _iso_epoch(info.epoch + width)
    result: dict[str, Any] = {
        "event_id": item.event_id,
        "precision": info.precision,
        "start": info.utc,
        "end": end,
        "width_seconds": width,
        "inclusive_end": False,
        "note": f"event occurred in [{info.utc}, {end}); precision {info.precision}",
    }
    if end == info.utc:
        result["note"] += "; interval is narrower than datetime microsecond resolution"
    return result


@dataclass(frozen=True)
class OffsetLayer:
    """Reversible display-only time correction; originals remain in ``entries``."""

    label: str
    offsets: dict[str, float]
    entries: tuple[dict[str, Any], ...]


def create_offset_layer(
    events: Iterable[Any],
    offsets: dict[str, float],
    *,
    label: str = "",
) -> OffsetLayer:
    """G-0910: build a reversible offset layer keyed by source."""
    if not isinstance(offsets, dict):
        raise TypeError("offsets must be a dict of source -> seconds")
    clean: dict[str, float] = {}
    for source, value in offsets.items():
        clean[_text(source, "offset source")] = _number(value, "offset")
    entries: list[dict[str, Any]] = []
    for item in coerce_events(events):
        info = parse_event(item)
        offset = clean.get(item.source, 0.0)
        shifted = info.epoch + offset
        interval = uncertainty_interval(item)
        entries.append(
            {
                "event_id": item.event_id,
                "source": item.source,
                "original": info.original,
                "original_timezone": info.original_timezone,
                "timezone_known": info.timezone_known,
                "utc": info.utc,
                "display_utc": _iso_epoch(shifted),
                "display": _display(datetime.fromtimestamp(shifted, tz=dt_timezone.utc), info.precision),
                "offset_seconds": offset,
                "interval_start": _iso_epoch(info.epoch + offset),
                "interval_end": _iso_epoch(info.epoch + offset + PRECISION_SECONDS[info.precision]),
                "precision": info.precision,
                "interval_width_seconds": interval["width_seconds"],
                "fields": dict(item.fields),
            }
        )
    return OffsetLayer(label=_text(label, "label", required=False), offsets=clean, entries=tuple(entries))


def revert_offset_layer(layer: OffsetLayer) -> list[dict[str, Any]]:
    """Undo a layer by returning entries whose display time is the original UTC."""
    if not isinstance(layer, OffsetLayer):
        raise TypeError("layer must be an OffsetLayer")
    reverted: list[dict[str, Any]] = []
    for entry in layer.entries:
        copy = dict(entry)
        copy["display_utc"] = copy["utc"]
        copy["display"] = _display(
            datetime.fromtimestamp(parse_timestamp(copy["utc"]).epoch, tz=dt_timezone.utc),
            copy["precision"],
        )
        copy["offset_seconds"] = 0.0
        copy["interval_start"] = copy["utc"]
        copy["interval_end"] = _iso_epoch(
            parse_timestamp(copy["utc"]).epoch + PRECISION_SECONDS[copy["precision"]]
        )
        copy["reverted"] = True
        reverted.append(copy)
    return reverted


def render_timeline(events: Iterable[Any], *, layer: OffsetLayer | None = None) -> dict[str, Any]:
    """G-0907: timeline showing each source's real precision and declared zone."""
    items = coerce_events(events)
    corrected: dict[str, dict[str, Any]] = {}
    if layer is not None:
        if not isinstance(layer, OffsetLayer):
            raise TypeError("layer must be an OffsetLayer")
        corrected = {entry["event_id"]: entry for entry in layer.entries}

    entries: list[dict[str, Any]] = []
    sources: dict[str, dict[str, Any]] = {}
    for item in items:
        info = parse_event(item)
        interval = uncertainty_interval(item)
        display_entry = corrected.get(item.event_id)
        # The offset layer is display-only, but every display field must agree
        # with it: showing an unshifted ``display`` next to a shifted
        # ``display_utc`` made a single entry claim two different times.
        # The rendered order also follows the corrected epoch (G-0907).
        display_epoch = info.epoch + (
            display_entry["offset_seconds"] if display_entry else 0.0
        )
        display = _display(
            datetime.fromtimestamp(info.epoch, tz=dt_timezone.utc), info.precision
        )
        interval_start, interval_end = interval["start"], interval["end"]
        if display_entry is not None:
            display = display_entry["display"]
            interval_start = display_entry["interval_start"]
            interval_end = display_entry["interval_end"]
        entry = {
            "event_id": item.event_id,
            "source": item.source,
            "original": info.original,
            "original_timezone": info.original_timezone,
            "timezone_known": info.timezone_known,
            "utc": info.utc,
            "display": display,
            "precision": info.precision,
            "interval": {
                "start": interval_start,
                "end": interval_end,
                "width_seconds": interval["width_seconds"],
            },
            "offset_applied": display_entry is not None,
            "display_utc": display_entry["display_utc"] if display_entry else info.utc,
            "offset_seconds": display_entry["offset_seconds"] if display_entry else 0.0,
            "fields": dict(item.fields),
        }
        entries.append((display_epoch, item.event_id, entry))
        summary = sources.setdefault(
            item.source,
            {
                "count": 0,
                "precision_counts": Counter(),
                "timezones": set(),
                "timezone_known": True,
                "earliest_utc": info.utc,
                "latest_utc": info.utc,
                "earliest_epoch": info.epoch,
                "latest_epoch": info.epoch,
            },
        )
        summary["count"] += 1
        summary["precision_counts"][info.precision] += 1
        summary["timezones"].add(info.original_timezone or "unknown")
        summary["timezone_known"] = summary["timezone_known"] and info.timezone_known
        if info.epoch < summary["earliest_epoch"]:
            summary["earliest_epoch"] = info.epoch
            summary["earliest_utc"] = info.utc
        if info.epoch > summary["latest_epoch"]:
            summary["latest_epoch"] = info.epoch
            summary["latest_utc"] = info.utc

    entries.sort(key=lambda row: (row[0], row[1]))
    rendered: dict[str, dict[str, Any]] = {}
    for source, values in sources.items():
        rendered[source] = {
            "count": values["count"],
            "precision_counts": dict(sorted(values["precision_counts"].items())),
            "timezones": sorted(values["timezones"]),
            "timezone_known": values["timezone_known"],
            "earliest_utc": values["earliest_utc"],
            "latest_utc": values["latest_utc"],
        }
    return {
        "version": VERSION,
        "count": len(entries),
        "events": [row[2] for row in entries],
        "sources": rendered,
        "offset_layer": layer.label if layer is not None else None,
    }


def group_by_context(
    events: Iterable[Any],
    dimensions: Sequence[str] = ("boot", "session", "process", "flow"),
) -> dict[str, Any]:
    """G-0906: group by identifiers that are actually present in the events."""
    items = coerce_events(events)
    unknown = [name for name in dimensions if name not in CONTEXT_FIELDS]
    if unknown:
        raise ValueError(f"unknown context dimensions: {', '.join(unknown)}")
    result: dict[str, Any] = {}
    for dimension in dimensions:
        field_name = CONTEXT_FIELDS[dimension]
        buckets: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for item in items:
            value = item.fields.get(field_name)
            if value is None or value == "":
                missing.append(item.event_id)
                continue
            key = str(value)
            bucket = buckets.setdefault(key, {"event_ids": [], "sources": set()})
            bucket["event_ids"].append(item.event_id)
            bucket["sources"].add(item.source)
        groups = {
            key: {
                "count": len(value["event_ids"]),
                "event_ids": tuple(value["event_ids"]),
                "sources": sorted(value["sources"]),
            }
            for key, value in sorted(buckets.items())
        }
        if len(groups) > MAX_GROUPS:
            raise ValueError(f"{dimension} groups exceed {MAX_GROUPS}")
        result[dimension] = {
            "field": field_name,
            "group_count": len(groups),
            "groups": groups,
            "missing_event_ids": tuple(missing),
        }
    return result


def detect_clock_skew(
    events: Iterable[Any],
    pairs: Iterable[tuple[str, str]],
    *,
    min_pairs: int = 2,
    min_offset_seconds: float = 1.0,
) -> dict[str, Any]:
    """G-0909: estimate relative clock offsets from operator-correlated pairs."""
    items = coerce_events(events)
    by_id: dict[str, TimelineEvent] = {}
    for item in items:
        by_id.setdefault(item.event_id, item)
    limit = _int(min_pairs, "min_pairs", minimum=2)
    threshold = _number(min_offset_seconds, "min_offset_seconds")

    observations: dict[tuple[str, str], list[tuple[float, float]]] = {}
    pair_records: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise ValueError("each correlated pair must contain two event ids")
        left_id, right_id = pair
        left, right = by_id.get(left_id), by_id.get(right_id)
        if left is None or right is None:
            raise ValueError(f"correlated event not found: {left_id if left is None else right_id}")
        left_info, right_info = parse_event(left), parse_event(right)
        if not left_info.timezone_known or not right_info.timezone_known:
            unknown_id = left_id if not left_info.timezone_known else right_id
            skipped.append(
                {
                    "event_id": left_id,
                    "unknown_event_id": unknown_id,
                    "reason": "timestamp timezone unknown",
                }
            )
            continue
        first, second = sorted((left.source, right.source))
        delta = left_info.epoch - right_info.epoch
        if left.source != first:
            delta = -delta
        uncertainty = PRECISION_SECONDS[left_info.precision] + PRECISION_SECONDS[right_info.precision]
        observations.setdefault((first, second), []).append((delta, uncertainty))
        pair_records.append(
            {
                "a": left_id,
                "b": right_id,
                "sources": [first, second],
                "delta_seconds": delta,
                "uncertainty_seconds": uncertainty,
            }
        )

    estimates: list[dict[str, Any]] = []
    skewed: list[list[str]] = []
    for sources, values in sorted(observations.items()):
        offsets = [value[0] for value in values]
        uncertainty = max(value[1] for value in values)
        spread = max(offsets) - min(offsets)
        offset = median(offsets)
        strong = (
            len(offsets) >= limit
            and abs(offset) > max(threshold, uncertainty)
            and spread <= max(abs(offset) * 0.5, uncertainty * 2)
        )
        if strong:
            skewed.append(list(sources))
        estimates.append(
            {
                "sources": list(sources),
                "pair_count": len(offsets),
                "relative_offset_seconds": offset,
                "spread_seconds": spread,
                "uncertainty_seconds": uncertainty,
                "skewed": strong,
                "reason": (
                    f"{sources[0]!r} timestamps are {abs(offset):g}s "
                    f"{'ahead of' if offset > 0 else 'behind'} {sources[1]!r}; "
                    "relative only, the incorrect clock is not inferred"
                    if strong
                    else "not enough consistent correlatable pairs to declare skew"
                ),
            }
        )
    return {
        "pairs": pair_records,
        "estimates": estimates,
        "skewed_source_pairs": skewed,
        "skipped": skipped,
        "min_pairs": limit,
        "min_offset_seconds": threshold,
    }


@dataclass(frozen=True)
class ProcessInstance:
    """One process lifetime: a PID inside one boot/session context."""

    instance_id: str
    source: str
    pid: str
    parent_pid: str | None
    first_seen: str
    last_seen: str
    event_ids: tuple[str, ...]
    boot_id: str | None = None
    session_id: str | None = None
    split_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _field_value(fields: dict[str, Any], key: str) -> str | None:
    value = fields.get(key)
    return str(value) if value is not None and value != "" else None


def _process_groups(
    items: Sequence[TimelineEvent],
    pid_key: str,
) -> list[tuple[tuple[str, str, str, str], list[tuple[float, TimelineEvent]]]]:
    groups: dict[tuple[str, str, str, str], list[tuple[float, TimelineEvent]]] = {}
    for item in items:
        pid = _field_value(item.fields, pid_key)
        if pid is None:
            continue
        key = (
            item.source,
            pid,
            _field_value(item.fields, "boot_id") or "",
            _field_value(item.fields, "session_id") or "",
        )
        groups.setdefault(key, []).append((parse_event(item).epoch, item))
    if len(groups) > MAX_GROUPS:
        raise ValueError(f"process groups exceed {MAX_GROUPS}")
    for values in groups.values():
        values.sort(key=lambda row: (row[0], row[1].event_id))
    return sorted(groups.items(), key=lambda row: row[0])


def _instance_id(source: str, pid: str, index: int) -> str:
    return f"process:{source}:{pid}#{index:03d}"


def _instance_from_rows(
    source: str,
    pid: str,
    rows: list[tuple[float, TimelineEvent]],
    index: int,
    parent_key: str = "parent_pid",
    reasons: tuple[str, ...] = (),
) -> ProcessInstance:
    first = rows[0][1].fields
    return ProcessInstance(
        instance_id=_instance_id(source, pid, index),
        source=source,
        pid=pid,
        parent_pid=_field_value(first, parent_key),
        first_seen=_iso_epoch(rows[0][0]),
        last_seen=_iso_epoch(rows[-1][0]),
        event_ids=tuple(row[1].event_id for row in rows),
        boot_id=_field_value(first, "boot_id"),
        session_id=_field_value(first, "session_id"),
        split_reasons=reasons,
    )


def process_sequences(
    events: Iterable[Any],
    *,
    pid_key: str = "pid",
    parent_key: str = "parent_pid",
) -> list[ProcessInstance]:
    """G-0912: chronological event sequence per (source, boot, session, PID)."""
    _text(pid_key, "pid_key")
    _text(parent_key, "parent_key")
    items = coerce_events(events)
    result: list[ProcessInstance] = []
    index = 0
    for (source, pid, _boot, _session), rows in _process_groups(items, pid_key):
        result.append(_instance_from_rows(source, pid, rows, index, parent_key))
        index += 1
    if len(result) > MAX_GROUPS:
        raise ValueError(f"process instances exceed {MAX_GROUPS}")
    return result


def split_process_instances(
    events: Iterable[Any],
    *,
    gap_seconds: float = 300.0,
    pid_key: str = "pid",
    parent_key: str = "parent_pid",
) -> list[ProcessInstance]:
    """G-0913: split a reused PID into lifetimes by context, parent, gap or start marker."""
    gap = _number(gap_seconds, "gap_seconds", positive=True)
    _text(pid_key, "pid_key")
    _text(parent_key, "parent_key")
    items = coerce_events(events)
    result: list[ProcessInstance] = []
    index = 0
    for (source, pid, _boot, _session), rows in _process_groups(items, pid_key):
        chunks: list[tuple[list[tuple[float, TimelineEvent]], list[str]]] = []
        for row in rows:
            item = row[1]
            parent_value = _field_value(item.fields, parent_key)
            kind = str(item.fields.get("event_type") or item.fields.get("kind") or "").lower()
            start_marker = kind in START_MARKERS or item.fields.get("start") is True
            if chunks:
                previous = chunks[-1][0][-1][1]
                why: list[str] = []
                if row[0] - chunks[-1][0][-1][0] > gap:
                    why.append("time_gap")
                if (
                    _field_value(item.fields, "boot_id") != _field_value(previous.fields, "boot_id")
                    or _field_value(item.fields, "session_id")
                    != _field_value(previous.fields, "session_id")
                ):
                    why.append("context_change")
                if parent_value != _field_value(previous.fields, parent_key):
                    why.append("parent_change")
                if start_marker:
                    why.append("start_marker")
                if why:
                    chunks.append(([row], why))
                    continue
            if not chunks:
                chunks.append(([row], ["first_seen"]))
            else:
                chunks[-1][0].append(row)
        for chunk, why in chunks:
            result.append(
                _instance_from_rows(source, pid, chunk, index, parent_key, tuple(dict.fromkeys(why)))
            )
            index += 1
    if len(result) > MAX_GROUPS:
        raise ValueError(f"process instances exceed {MAX_GROUPS}")
    return result


def _kind_of(item: TimelineEvent) -> str | None:
    kind = str(item.fields.get("kind") or item.fields.get("event_type") or "").strip().lower()
    if kind in ("network", "net", "connection", "flow"):
        return "network"
    if kind in ("process", "proc"):
        return "process"
    if any(name in item.fields for name in NETWORK_FIELDS):
        return "network"
    if any(name in item.fields for name in PROCESS_FIELDS):
        return "process"
    return None


def _match_keys(item: TimelineEvent) -> list[str]:
    fields = item.fields
    host = str(fields.get("host") or fields.get("hostname") or "")
    keys: list[str] = []
    if fields.get("flow_id") not in (None, ""):
        keys.append(f"flow|{host}|{fields['flow_id']}")
    if fields.get("pid") not in (None, ""):
        keys.append(f"pid|{host}|{fields['pid']}")
    return keys


def correlate_network_process(
    events: Iterable[Any],
    *,
    tolerance_seconds: float = 2.0,
    max_groups: int = MAX_GROUPS,
) -> dict[str, Any]:
    """G-0914: join process and network events by shared identifiers and time."""
    tolerance = _number(tolerance_seconds, "tolerance_seconds", positive=True)
    limit = _int(max_groups, "max_groups", minimum=1)
    items = coerce_events(events)
    by_id: dict[str, TimelineEvent] = {}
    epochs: dict[str, float] = {}
    kinds: dict[str, str] = {}
    for item in items:
        by_id.setdefault(item.event_id, item)
        epochs[item.event_id] = parse_event(item).epoch
        kinds[item.event_id] = _kind_of(item) or ""

    parent: dict[str, str] = {}

    def find(node: str) -> str:
        while parent.get(node, node) != node:
            parent[node] = parent.get(parent[node], parent[node])
            node = parent[node]
        return node

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[b] = a

    buckets: dict[str, dict[str, list[str]]] = {}
    for item in items:
        kind = kinds[item.event_id]
        if kind not in ("network", "process"):
            continue
        parent.setdefault(item.event_id, item.event_id)
        for key in _match_keys(item):
            entry = buckets.setdefault(key, {"network": [], "process": []})
            entry[kind].append(item.event_id)
    matches: list[tuple[str, str, str]] = []
    for key, entry in buckets.items():
        networks = sorted(entry["network"], key=lambda node: epochs[node])
        processes = sorted(entry["process"], key=lambda node: epochs[node])
        for process in processes:
            for network in networks:
                if abs(epochs[network] - epochs[process]) > tolerance:
                    continue
                union(process, network)
                matches.append((key, process, network))

    # A later bucket can merge two components, changing their root. Attribute
    # every match only after all unions so no key is stranded under an old root.
    matched_on: dict[str, set[str]] = {}
    for key, process, _network in matches:
        matched_on.setdefault(find(process), set()).add(key)

    groups: dict[str, dict[str, Any]] = {}
    for root in {find(node) for node in parent}:
        members = [node for node in parent if find(node) == root]
        if len(members) < 2:
            continue
        network_ids = [node for node in members if kinds[node] == "network"]
        process_ids = [node for node in members if kinds[node] == "process"]
        if not process_ids or not network_ids:
            continue
        times = [epochs[node] for node in members]
        groups[root] = {
            "group_id": root,
            "matched_on": sorted(matched_on.get(root, set())),
            "process_event_ids": tuple(sorted(process_ids)),
            "network_event_ids": tuple(sorted(network_ids)),
            "time_window": [_iso_epoch(min(times)), _iso_epoch(max(times))],
            "sources": sorted({by_id[node].source for node in members}),
        }
    ordered = sorted(groups.values(), key=lambda group: group["time_window"][0])
    return {
        "count": len(ordered),
        "truncated": len(ordered) > limit,
        "groups": ordered[:limit],
        "tolerance_seconds": tolerance,
    }


@dataclass(frozen=True)
class SourceCoverage:
    """Declared collection window for one source; absence needs full coverage."""

    source: str
    start: str
    end: str
    complete: bool
    gaps: tuple[tuple[str, str], ...] = ()
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "source", _text(self.source, "source"))
        for name in ("start", "end"):
            _text(getattr(self, name), name)
        start = parse_timestamp(self.start).epoch
        end = parse_timestamp(self.end).epoch
        if start > end:
            raise ValueError("coverage start must not be after end")
        if not isinstance(self.complete, bool):
            raise TypeError("complete must be a bool")
        gaps: list[tuple[str, str]] = []
        for gap in self.gaps:
            if not isinstance(gap, (tuple, list)) or len(gap) != 2:
                raise ValueError("each gap must be a (start, end) pair")
            gap_start, gap_end = parse_timestamp(gap[0]).epoch, parse_timestamp(gap[1]).epoch
            if gap_start > gap_end or gap_start < start or gap_end > end:
                raise ValueError("coverage gap must lie inside the coverage window")
            gaps.append((str(gap[0]), str(gap[1])))
        gaps.sort(key=lambda item: parse_timestamp(item[0]).epoch)
        object.__setattr__(self, "gaps", tuple(gaps))
        object.__setattr__(self, "note", _text(self.note, "note", required=False))


def _coverage_bounds(coverage: SourceCoverage) -> tuple[float, float, list[tuple[float, float]]]:
    start = parse_timestamp(coverage.start).epoch
    end = parse_timestamp(coverage.end).epoch
    gaps = [(parse_timestamp(a).epoch, parse_timestamp(b).epoch) for a, b in coverage.gaps]
    return start, end, gaps


def _coverage_digest(coverage: SourceCoverage) -> str:
    payload = {
        "source": coverage.source,
        "start": coverage.start,
        "end": coverage.end,
        "complete": coverage.complete,
        "gaps": [list(gap) for gap in coverage.gaps],
        "note": coverage.note,
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _window_epochs(window: Sequence[Any]) -> tuple[float, float]:
    if not isinstance(window, (tuple, list)) or len(window) != 2:
        raise ValueError("window must be a (start, end) pair")
    start, end = parse_timestamp(window[0]).epoch, parse_timestamp(window[1]).epoch
    if start > end:
        raise ValueError("window start must not be after end")
    return start, end


def _classify_window(
    events: Sequence[TimelineEvent],
    coverage: SourceCoverage,
    window: Sequence[Any],
    predicate: Predicate,
) -> dict[str, Any]:
    if not callable(predicate):
        raise TypeError("predicate must be a callable supplied by the operator")
    start, end = _window_epochs(window)
    cov_start, cov_end, gaps = _coverage_bounds(coverage)
    inside = start >= cov_start and end <= cov_end
    overlap = [gap for gap in gaps if start < gap[1] and end > gap[0]]
    matches: list[str] = []
    for item in events:
        if item.source != coverage.source:
            continue
        if start <= parse_event(item).epoch < end and predicate(item):
            matches.append(item.event_id)
    if matches:
        event_state, reason = "observed", "matching events exist in the window"
    elif not inside or overlap:
        event_state, reason = "unknown", "window is outside coverage or overlaps a declared gap"
    elif coverage.complete:
        event_state, reason = "not_observed", "source coverage is declared complete for this window"
    else:
        event_state, reason = "indeterminate", "source coverage is not declared complete"
    if not inside or overlap:
        data_state = "partial" if matches else "not_collected"
    else:
        data_state = "collected"
    return {
        "source": coverage.source,
        "window": {"start": str(window[0]), "end": str(window[1])},
        "data_state": data_state,
        "event_state": event_state,
        "coverage_complete": coverage.complete,
        "matched_event_ids": tuple(sorted(matches)),
        "reason": reason,
    }


def absence_query(
    events: Iterable[Any],
    coverage: SourceCoverage,
    window: Sequence[Any],
    predicate: Predicate,
    *,
    statement: str = "",
) -> dict[str, Any]:
    """G-0915: absence is reported only under declared source coverage.

    The predicate is supplied by the operator; it is never built from query
    text. ``allowed`` is False unless the whole window is covered and complete.
    """
    if not isinstance(coverage, SourceCoverage):
        raise TypeError("coverage must be a SourceCoverage")
    items = coerce_events(events)
    classification = _classify_window(items, coverage, window, predicate)
    allowed = classification["data_state"] == "collected" and coverage.complete
    name = getattr(predicate, "__name__", type(predicate).__name__)
    text = _text(statement, "statement", required=False) or (
        f"absence of {name} in {coverage.source} between {window[0]} and {window[1]}"
    )
    return {
        "statement": text,
        "predicate": name,
        "coverage_digest": _coverage_digest(coverage),
        "allowed": allowed,
        "classification": classification["event_state"],
        "data_state": classification["data_state"],
        "matched_event_ids": classification["matched_event_ids"],
        "explanation": classification["reason"]
        if allowed
        else "absence cannot be concluded: " + classification["reason"],
    }


def coverage_gap_report(
    events: Iterable[Any],
    coverages: Iterable[SourceCoverage],
    windows: Iterable[Sequence[Any]],
    predicate: Predicate,
    *,
    max_reports: int = MAX_REPORTS,
) -> dict[str, Any]:
    """G-0916: separate "not collected" from "collected but not observed"."""
    limit = _int(max_reports, "max_reports", minimum=1)
    items = coerce_events(events)
    reports: list[dict[str, Any]] = []
    truncated = False
    for coverage in coverages:
        if not isinstance(coverage, SourceCoverage):
            raise TypeError("coverages must contain SourceCoverage instances")
        for window in windows:
            if len(reports) >= limit:
                truncated = True
                break
            reports.append(_classify_window(items, coverage, window, predicate))
        if truncated:
            break
    return {
        "count": len(reports),
        "truncated": truncated,
        "reports": reports,
        "legend": {
            "not_collected": "the source did not cover this window; nothing can be concluded",
            "not_observed": "the source covered the window and no matching event was found",
            "observed": "matching events were found in the covered window",
            "indeterminate": "coverage is incomplete; absence must not be claimed",
        },
    }


def sliding_window_counts(
    events: Iterable[Any],
    *,
    window_seconds: float,
    step_seconds: float | None = None,
    key: str | None = None,
    sources: Iterable[str] | None = None,
    start: str | int | float | None = None,
    end: str | int | float | None = None,
    max_windows: int = MAX_WINDOWS,
) -> dict[str, Any]:
    """G-0917: event counts over bounded sliding windows (queue-based, no O(n^2))."""
    width = _number(window_seconds, "window_seconds", positive=True)
    step = width if step_seconds is None else _number(step_seconds, "step_seconds", positive=True)
    limit = _int(max_windows, "max_windows", minimum=1)
    if key is not None:
        _text(key, "key")
    allowed_sources = None if sources is None else {_text(source, "source") for source in sources}
    items = [
        item
        for item in coerce_events(events)
        if allowed_sources is None or item.source in allowed_sources
    ]
    parsed = sorted(((parse_event(item).epoch, item) for item in items), key=lambda row: (row[0], row[1].event_id))
    if not parsed:
        return {
            "window_seconds": width,
            "step_seconds": step,
            "key": key,
            "count": 0,
            "truncated": False,
            "windows": [],
        }
    start_epoch = parse_timestamp(start).epoch if start is not None else parsed[0][0]
    end_epoch = parse_timestamp(end).epoch if end is not None else parsed[-1][0]
    if start_epoch > end_epoch:
        raise ValueError("start must not be after end")

    queue: deque[tuple[float, TimelineEvent]] = deque()
    per_source: Counter[str] = Counter()
    per_key: Counter[str] = Counter()
    right = 0
    windows: list[dict[str, Any]] = []
    truncated = False
    index = 0
    while start_epoch + index * step <= end_epoch:
        if len(windows) >= limit:
            truncated = True
            break
        window_start = start_epoch + index * step
        window_end = window_start + width
        while right < len(parsed) and parsed[right][0] < window_end:
            epoch, item = parsed[right]
            queue.append((epoch, item))
            per_source[item.source] += 1
            bucket = str(item.fields.get(key, "<missing>")) if key else "<all>"
            per_key[bucket] += 1
            right += 1
        while queue and queue[0][0] < window_start:
            epoch, item = queue.popleft()
            per_source[item.source] -= 1
            per_key[str(item.fields.get(key, "<missing>")) if key else "<all>"] -= 1
        windows.append(
            {
                "start": _iso_epoch(window_start),
                "end": _iso_epoch(window_end),
                "count": len(queue),
                "per_source": {name: value for name, value in sorted(per_source.items()) if value},
                "per_key": {name: value for name, value in sorted(per_key.items()) if value},
            }
        )
        index += 1
    return {
        "window_seconds": width,
        "step_seconds": step,
        "key": key,
        "count": len(windows),
        "truncated": truncated,
        "windows": windows,
    }


@dataclass(frozen=True)
class Evidence:
    """One operator-provided observation with an explicit direction."""

    text: str
    direction: str
    reference: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "text", _text(self.text, "evidence text"))
        direction = _text(self.direction, "direction").lower()
        if direction not in ("supports", "contradicts", "neutral"):
            raise ValueError("direction must be supports, contradicts or neutral")
        object.__setattr__(self, "direction", direction)
        object.__setattr__(self, "reference", _text(self.reference, "reference", required=False))


def _evidence_dict(item: Evidence) -> dict[str, str]:
    return {"text": item.text, "direction": item.direction, "reference": item.reference}


def compare_hypothesis(
    hypothesis: str,
    evidence: Iterable[Evidence],
    *,
    conclusion: str = "",
    session_id: str = "",
) -> dict[str, Any]:
    """G-0904/G-0905: compare the initial hypothesis with final evidence.

    ``contradicting_evidence`` is an explicit field even when empty, so a
    disconfirming observation can never be folded into a neutral note.
    """
    initial = _text(hypothesis, "hypothesis", limit=8000)
    items = list(evidence)
    if len(items) > MAX_EVIDENCE:
        raise ValueError(f"evidence exceeds {MAX_EVIDENCE} items")
    for item in items:
        if not isinstance(item, Evidence):
            raise TypeError("evidence entries must be Evidence instances")
    supporting = [_evidence_dict(item) for item in items if item.direction == "supports"]
    contradicting = [_evidence_dict(item) for item in items if item.direction == "contradicts"]
    neutral = [_evidence_dict(item) for item in items if item.direction == "neutral"]
    if supporting and contradicting:
        verdict = "mixed"
    elif contradicting:
        verdict = "contradicted"
    elif supporting:
        verdict = "supported"
    else:
        verdict = "undetermined"
    notes = {
        "mixed": "supporting and contradicting evidence were both recorded",
        "contradicted": "only contradicting evidence was recorded",
        "supported": "only supporting evidence was recorded",
        "undetermined": "no directional evidence was recorded",
    }
    return {
        "session_id": _text(session_id, "session_id", required=False),
        "hypothesis": initial,
        "conclusion": _text(conclusion, "conclusion", limit=20000, required=False),
        "supporting_evidence": supporting,
        "contradicting_evidence": contradicting,
        "neutral_evidence": neutral,
        "verdict": verdict,
        "rationale": notes[verdict],
        "note": "the conclusion is carried unchanged; it does not override evidence direction",
    }


def compare_session(session: Any, *, evidence: Iterable[Evidence] = ()) -> dict[str, Any]:
    """Build a comparison from a hunt notebook without mutating that notebook."""
    from . import hunt_notebook as hn  # local, optional coupling; no I/O here

    if not isinstance(session, hn.HuntSession):
        raise TypeError("session must be a hunt_notebook.HuntSession")
    collected = list(evidence)
    for replay in session.replays:
        detail = json.dumps(replay.result, sort_keys=True, ensure_ascii=False)[:200] if replay.result is not None else ""
        collected.append(
            Evidence(
                text=(
                    f"replay {replay.query_id}: ok={replay.ok}, same_dataset={replay.same_dataset}"
                    + (f", result={detail}" if detail else "")
                ),
                direction="neutral",
                reference=f"replay:{replay.query_id}",
            )
        )
    return compare_hypothesis(
        session.hypothesis,
        collected,
        conclusion=session.conclusion,
        session_id=session.session_id,
    )



__all__ = [
    "VERSION",
    "PRECISION_SECONDS",
    "CONTEXT_FIELDS",
    "TimelineEvent",
    "TimestampInfo",
    "OffsetLayer",
    "ProcessInstance",
    "SourceCoverage",
    "Evidence",
    "event",
    "coerce_events",
    "parse_timestamp",
    "parse_event",
    "normalize_utc",
    "uncertainty_interval",
    "create_offset_layer",
    "revert_offset_layer",
    "render_timeline",
    "group_by_context",
    "detect_clock_skew",
    "process_sequences",
    "split_process_instances",
    "correlate_network_process",
    "absence_query",
    "coverage_gap_report",
    "sliding_window_counts",
    "compare_hypothesis",
    "compare_session",
]
