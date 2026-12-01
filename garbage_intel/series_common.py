"""Shared, offline primitives for the time-series anomaly modules (ETAPA 003/T001).

This module is the foundation imported by every ``series_*`` capability. It is
pure standard library, synchronous and offline: no network, no subprocess, no
database, no file write and no execution of caller-supplied data. An event
source is supplied in memory as a list, as a ``{"events": [...]}`` wrapper, or
as JSON text/bytes; every record is copied defensively before being normalised.

Three rules are enforced everywhere:

* caller input is never mutated (mappings and byte payloads are copied);
* malformed *data* becomes a stable reason-coded issue in a :class:`Result`,
  while malformed *arguments* fail closed with ``TypeError``/``ValueError``;
* output is deterministic and bounded (counts, text and canonical forms have
  hard ceilings), so reports cannot depend on locale, wall clock or input size.

Timestamps are normalised to ISO-8601 UTC strings; a naive value is treated as
UTC for ordering only, and a declared offset is converted (never silently
rewritten in the caller's data). No person, username or attribution field is
read, synthesised or inferred. Events describe observations, not people.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .errors import PayloadTooLargeError
from .errors import ValidationError  # pinned shared class (do not subclass)

# Hard ceilings for every series capability. They are module-level constants so
# that the API, CLI, reports and tests quote the same numbers.
MAX_EVENTS = 20_000
MAX_SERIES = 500
MAX_TEXT = 100_000
MAX_INDEX_BYTES = 10_485_760

# Secondary bounds shared by the downstream modules. MAX_FIELD_TEXT is for
# short human-facing summaries; MAX_EXPORT_ITEMS/MAX_HISTORY/MAX_DIFF bound
# reports and watch state without touching this module's raw records.
MAX_FIELD_TEXT = 240
MAX_EXPORT_ITEMS = 2_000
MAX_HISTORY = 50
MAX_DIFF = 500
MAX_TIMESTAMP_TEXT = 128
MAX_CANONICAL_DEPTH = 64
MAX_CANONICAL_BYTES = 4 * MAX_INDEX_BYTES

_JSON_SEPARATORS = (",", ":")
_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
# A caller-supplied mapping key that starts with this prefix is escaped before
# serialisation, so it can never forge the internal tag used for byte payloads.
_RESERVED_PREFIX = "__series_common"
_BYTES_TAG = _RESERVED_PREFIX + "_bytes__"
_TIME_KEYS = frozenset(
    {
        "timestamp", "@timestamp", "time", "datetime", "date", "ts",
        "Timestamp", "DateTime", "Time", "realtime",
    }
)
_EXTRA_FRACTION_RE = re.compile(r"(\.\d{6})\d+")
_DATE_FALLBACKS = (
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
    "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S",
)

__all__ = [
    "MAX_EVENTS",
    "MAX_SERIES",
    "MAX_TEXT",
    "MAX_INDEX_BYTES",
    "MAX_FIELD_TEXT",
    "MAX_EXPORT_ITEMS",
    "MAX_HISTORY",
    "MAX_DIFF",
    "ValidationError",
    "SeriesLimitError",
    "Result",
    "issue",
    "reason",
    "bounds_check",
    "check_limits",
    "normalise_timestamp",
    "canonical",
    "canonical_record",
    "canonical_events",
    "event_digest",
    "series_key",
    "series_id",
    "stable_id",
    "coerce_events",
    "validate_events",
    "event_totals",
]


class SeriesLimitError(PayloadTooLargeError):
    """An input exceeds a documented series bound (a ``ValueError`` subclass).

    ``kind`` is ``events``, ``series``, ``text_bytes``, ``index_bytes``,
    ``bytes``, ``depth`` or ``canonical_bytes``; ``value`` is what was observed
    and ``limit`` the ceiling. All three stay as attributes so callers can
    build a stable reason code without parsing the message.
    """

    code = "SERIES_LIMIT_EXCEEDED"

    def __init__(self, kind: str, value: int, limit: int, detail: str = "") -> None:
        if not isinstance(kind, str) or not kind:
            raise TypeError("kind must be a non-empty string")
        self.kind = kind
        self.value = value
        self.limit = limit
        self.detail = detail
        message = f"{kind} limit exceeded: {value} > {limit}"
        if detail:
            message = f"{message} ({detail})"
        super().__init__(message)


@dataclass
class Result:
    """Deterministic result contract shared by the series verbs.

    ``issues`` use :func:`issue` reason codes; ``notes`` carry bounded context
    that did not invalidate the result; ``totals`` holds counts, byte sizes and
    the boolean ``truncated`` flag required by the shared acceptance criteria.
    """

    valid: bool = True
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """Return a fresh, JSON-ready copy; nested values are not shared."""

        return {
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": copy.deepcopy(self.totals),
        }


def issue(code: str, detail: str = "") -> str:
    """Build a stable ``CODE: detail`` issue or note string.

    Codes are upper snake case (letters, digits and underscores, starting with
    a letter). Keeping the code first lets downstream modules count and filter
    findings without locale-dependent message parsing.
    """

    if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        raise ValueError("code must start with a letter and contain only letters, digits and underscores")
    if not isinstance(detail, str):
        raise TypeError("detail must be a string")
    return f"{code}: {detail}" if detail else code


def reason(text: str) -> str:
    """Return the reason code of an :func:`issue` string, or ``""``."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    head = text.split(":", 1)[0]
    return head if _CODE_RE.fullmatch(head) else ""


def bounds_check(
    events: int = 0,
    series: int = 0,
    text_bytes: int = 0,
    index_bytes: int = 0,
) -> None:
    """Reject event, series, text or index counts above their shared ceilings."""

    for name, count, limit in (
        ("events", events, MAX_EVENTS),
        ("series", series, MAX_SERIES),
        ("text_bytes", text_bytes, MAX_TEXT),
        ("index_bytes", index_bytes, MAX_INDEX_BYTES),
    ):
        if isinstance(count, bool) or not isinstance(count, int):
            raise TypeError(f"{name} must be an integer")
        if count < 0:
            raise ValueError(f"{name} must not be negative")
        if count > limit:
            raise SeriesLimitError(name, count, limit)


def check_limits(
    events: int = 0,
    series: int = 0,
    text_bytes: int = 0,
    index_bytes: int = 0,
) -> None:
    """Alias of :func:`bounds_check` for callers using the Git-style name."""

    bounds_check(events, series, text_bytes, index_bytes)


# ---------------------------------------------------------------------------
# Timestamp and canonical form
# ---------------------------------------------------------------------------


def _parse_moment(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        raise TypeError("timestamp must not be a boolean")
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            raise ValidationError(issue("TIMESTAMP_INVALID", "non-finite epoch value"))
        try:
            return datetime.fromtimestamp(number, timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValidationError(issue("TIMESTAMP_INVALID", "epoch out of range")) from exc
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        text = value if isinstance(value, str) else bytes(value).decode("utf-8", "replace")
        text = text.strip()
        if not text:
            return None
        if len(text) > MAX_TIMESTAMP_TEXT:
            raise ValidationError(issue("TIMESTAMP_INVALID", "timestamp text too long"))
        if text[-1:] in ("Z", "z"):
            text = text[:-1] + "+00:00"
        text = _EXTRA_FRACTION_RE.sub(r"\1", text)
        moment: datetime | None = None
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            for fmt in _DATE_FALLBACKS:
                try:
                    moment = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if moment is None:
            raise ValidationError(issue("TIMESTAMP_INVALID", text[:MAX_FIELD_TEXT]))
        return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    raise TypeError("timestamp must be a string, bytes, number, datetime or None")


def _iso(moment: datetime | None) -> str:
    if moment is None:
        return ""
    try:
        return moment.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError) as exc:
        # An extreme declared offset can push a valid datetime outside the
        # representable UTC range; report it like any other bad timestamp.
        raise ValidationError(issue("TIMESTAMP_INVALID", "datetime out of range")) from exc


def normalise_timestamp(value: Any) -> str:
    """Return an ISO-8601 UTC string for a declared timestamp.

    Strings (including ``Z`` and numeric offsets), bytes, epoch numbers and
    ``datetime`` values are accepted. A naive moment is treated as UTC for
    ordering purposes. ``None`` and empty text return ``""`` (undeclared); an
    unparseable non-empty value raises :class:`ValidationError` with the stable
    ``TIMESTAMP_INVALID`` code, and an unsupported argument type raises
    ``TypeError``. No wall-clock value is ever introduced.
    """

    return _iso(_parse_moment(value))


def _normalize(value: Any, depth: int, seen: set[int]) -> Any:
    if depth > MAX_CANONICAL_DEPTH:
        raise SeriesLimitError("depth", depth, MAX_CANONICAL_DEPTH)
    if isinstance(value, Mapping):
        marker = id(value)
        if marker in seen:
            raise ValueError("canonical does not support cyclic mappings")
        seen.add(marker)
        result = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("canonical mapping keys must be strings")
            # Escape reserved keys: without this, {"__series_common_bytes__":
            # "00"} would canonicalise exactly like b"\x00" and collide in
            # event_digest/series_key. The escape is injective and leaves all
            # ordinary keys untouched.
            safe_key = "_" + key if key.startswith(_RESERVED_PREFIX) else key
            result[safe_key] = _normalize(item, depth + 1, seen)
        seen.discard(marker)
        return result
    if isinstance(value, (list, tuple)):
        marker = id(value)
        if marker in seen:
            raise ValueError("canonical does not support cyclic sequences")
        seen.add(marker)
        result = [_normalize(item, depth + 1, seen) for item in value]
        seen.discard(marker)
        return result
    if isinstance(value, (set, frozenset)):
        items = [_normalize(item, depth + 1, seen) for item in value]
        return sorted(items, key=lambda item: json.dumps(
            item, sort_keys=True, separators=_JSON_SEPARATORS, ensure_ascii=True, default=str,
        ))
    if isinstance(value, datetime):
        return _iso(_parse_moment(value))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {_BYTES_TAG: bytes(value).hex()}
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("canonical does not support non-finite floats")
        return value
    if isinstance(value, str):
        if len(value) > MAX_TEXT:
            raise SeriesLimitError("text_bytes", len(value), MAX_TEXT)
        return value
    raise TypeError(f"canonical does not support {type(value).__name__}")


def canonical(value: Any) -> str:
    """Return a deterministic, space-free JSON string for ``value``.

    Mapping keys are sorted recursively; bytes are hex-tagged so a byte string
    can never collide with a text string; sets are sorted by their canonical
    form and datetimes become ISO-8601 UTC strings. Input is read only: nested
    containers are rebuilt, not changed.
    """

    try:
        normalized = _normalize(value, 0, set())
        text = json.dumps(
            normalized,
            sort_keys=True,
            separators=_JSON_SEPARATORS,
            ensure_ascii=True,
            allow_nan=False,
        )
    except RecursionError as exc:
        raise SeriesLimitError("depth", MAX_CANONICAL_DEPTH + 1, MAX_CANONICAL_DEPTH) from exc
    if len(text) > MAX_CANONICAL_BYTES:
        raise SeriesLimitError("canonical_bytes", len(text), MAX_CANONICAL_BYTES)
    return text


# ---------------------------------------------------------------------------
# Event coercion
# ---------------------------------------------------------------------------


def _sorted(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _sorted(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_sorted(item) for item in value]
    return value


def _clip(value: Any, key: str, index: int, issues: list[str]) -> Any:
    """Clip one field, reporting a stable code when data was changed."""

    if key in _TIME_KEYS and isinstance(value, (str, bytes, bytearray, memoryview, int, float, datetime)) \
            and not isinstance(value, bool):
        try:
            normalised = normalise_timestamp(value)
        except ValidationError:
            issues.append(issue("TIMESTAMP_INVALID", f"index {index}: {key}"))
            if isinstance(value, float) and not math.isfinite(value):
                # Keep the event canonicalisable: JSON (and canonical()) cannot
                # represent NaN/Inf, so store the stable text form instead.
                return str(value)
        else:
            if normalised:
                return normalised
    if isinstance(value, float) and not math.isfinite(value):
        issues.append(issue("NON_FINITE_FLOAT", f"index {index}: {key}"))
        return str(value)
    if isinstance(value, str) and len(value) > MAX_TEXT:
        issues.append(issue("TEXT_TRUNCATED", f"index {index}: {key}"))
        return value[:MAX_TEXT]
    if isinstance(value, (bytes, bytearray, memoryview)) and len(bytes(value)) > MAX_TEXT:
        issues.append(issue("TEXT_TRUNCATED", f"index {index}: {key}"))
        return bytes(value)[:MAX_TEXT]
    return value


def _canonical_fields(value: Any, index: int, issues: list[str], depth: int = 0) -> Any:
    if depth > MAX_CANONICAL_DEPTH:
        raise SeriesLimitError("depth", depth, MAX_CANONICAL_DEPTH)
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValidationError(issue("EVENT_KEY_INVALID", f"index {index}: {type(key).__name__}"))
            result[key] = _canonical_fields(_clip(item, key, index, issues), index, issues, depth + 1)
        return _sorted(result)
    if isinstance(value, (list, tuple)):
        return [_canonical_fields(_clip(item, "", index, issues), index, issues, depth + 1)
                for item in value]
    return _clip(value, "", index, issues)


def canonical_record(
    event: Mapping[str, Any],
    *,
    issues: list[str] | None = None,
    index: int = 0,
) -> dict[str, Any]:
    """Return a detached, bounded, deterministic copy of one event.

    A non-mapping entry or a non-string field name is a malformed record and
    raises :class:`ValidationError`; timestamps are normalised and over-long
    text is clipped, with stable reason codes appended to ``issues`` when the
    caller supplies a list. The caller's mapping is never changed.
    """

    if not isinstance(event, Mapping):
        raise ValidationError(issue("EVENT_NOT_MAPPING", f"index {index}: {type(event).__name__}"))
    for key in event:
        if not isinstance(key, str):
            raise ValidationError(issue("EVENT_KEY_INVALID", f"index {index}: {type(key).__name__}"))
    try:
        duplicated = copy.deepcopy(dict(event))
    except Exception as exc:  # a hostile object must not break the batch
        raise ValidationError(issue("EVENT_COPY_FAILED", f"index {index}: {type(exc).__name__}")) from exc
    collected: list[str] = []
    record = _canonical_fields(duplicated, index, collected)
    if issues is not None:
        issues.extend(collected)
    return record


def _entries(source: Any, issues: list[str], totals: dict[str, Any]) -> list[Any]:
    """Extract raw entries from a supported source without consuming it."""

    if isinstance(source, (list, tuple)):
        totals["input_entries"] = len(source)
        return list(source)
    if isinstance(source, Mapping):
        if "events" not in source:
            raise ValidationError(issue("WRAPPER_INVALID", "events key is required"))
        nested = source["events"]
        if isinstance(nested, Mapping):
            totals["input_entries"] = 1
            return [nested]
        if isinstance(nested, (list, tuple, str, bytes, bytearray, memoryview)):
            return _entries(nested, issues, totals)
        raise ValidationError(issue("WRAPPER_INVALID", "events must be a sequence, mapping or JSON text"))
    if isinstance(source, (str, bytes, bytearray, memoryview)):
        raw = source if isinstance(source, str) else bytes(source).decode("utf-8", "replace")
        totals["source_bytes"] = len(source.encode("utf-8")) if isinstance(source, str) else len(bytes(source))
        if not raw.strip():
            totals["input_entries"] = 0
            return []
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            entries: list[Any] = []
            lines = 0
            for line_no, line in enumerate(raw.splitlines(), 1):
                if not line.strip():
                    continue
                lines += 1
                try:
                    entries.append(json.loads(line))
                except (ValueError, TypeError):
                    issues.append(issue("LINE_INVALID", f"line {line_no}"))
                    totals["skipped"] += 1
            totals["input_entries"] = lines
            if not entries:
                issues.append(issue("JSON_INVALID", "no valid JSON document or JSON line"))
            return entries
        if isinstance(parsed, Mapping) and "events" in parsed:
            nested = parsed["events"]
            if isinstance(nested, Mapping):
                totals["input_entries"] = 1
                return [nested]
            if isinstance(nested, (list, tuple, str, bytes, bytearray, memoryview)):
                return _entries(nested, issues, totals)
            raise ValidationError(issue("WRAPPER_INVALID", "events must be a sequence, mapping or JSON text"))
        if isinstance(parsed, list):
            totals["input_entries"] = len(parsed)
            return parsed
        if isinstance(parsed, Mapping):
            raise ValidationError(issue("WRAPPER_INVALID", "events key is required"))
        raise ValidationError(issue("JSON_ROOT_INVALID", type(parsed).__name__))
    raise TypeError("source must be a list, a mapping with 'events', JSON text or bytes")


def _coerce_with_report(source: Any) -> tuple[list[dict[str, Any]], list[str], list[str], dict[str, Any]]:
    """Single coercion path shared by :func:`coerce_events` and reporting."""

    issues: list[str] = []
    notes: list[str] = []
    totals: dict[str, Any] = {
        "input_entries": 0,
        "events": 0,
        "skipped": 0,
        "truncated": False,
        "truncated_events": 0,
        "text_truncated": 0,
        "timestamp_invalid": 0,
        "source_bytes": 0,
    }
    entries = _entries(source, issues, totals)
    records: list[dict[str, Any]] = []
    for index, raw in enumerate(entries[:MAX_EVENTS]):
        local: list[str] = []
        try:
            record = canonical_record(raw, issues=local, index=index)
        except (ValidationError, TypeError, ValueError, RecursionError) as exc:
            issues.append(issue("EVENT_INVALID", f"index {index}: {type(exc).__name__}"))
            totals["skipped"] += 1
            continue
        for text in local:
            code = reason(text)
            if code == "TIMESTAMP_INVALID":
                totals["timestamp_invalid"] += 1
            elif code == "TEXT_TRUNCATED":
                totals["text_truncated"] += 1
            issues.append(text)
        records.append(record)
    if len(entries) > MAX_EVENTS:
        totals["truncated"] = True
        totals["truncated_events"] = len(entries) - MAX_EVENTS
        notes.append(issue("TRUNCATED", f"{totals['truncated_events']} entries beyond MAX_EVENTS ignored"))
    totals["events"] = len(records)
    notes.append("Offline only: no network, subprocess or execution of caller data.")
    notes.append("No people, username or attribution field is inferred from events.")
    return records, issues, notes, totals


def coerce_events(source: Any) -> list[dict[str, Any]]:
    """Normalise a list, ``{"events": ...}`` wrapper, JSON text or bytes.

    Returns a new list of detached canonical records. Malformed entries are
    skipped (see :func:`validate_events` for counts and reason codes); a wrong
    *source* type raises ``TypeError`` and a malformed wrapper or JSON root
    raises :class:`ValidationError`. No input is mutated.
    """

    records, _, _, _ = _coerce_with_report(source)
    return records


def validate_events(source: Any) -> Result:
    """Describe coercion problems as issues instead of raising.

    Wrong source types still raise ``TypeError`` and malformed wrapper/JSON
    roots still raise :class:`ValidationError`; everything else becomes a
    reason-coded issue in the returned :class:`Result`. Oversized input is
    truncated and reported in ``totals['truncated']``, not failed closed.
    """

    records, issues, notes, totals = _coerce_with_report(source)
    return Result(valid=not issues, issues=issues, notes=notes, totals=totals)


def event_totals(source: Any) -> dict[str, Any]:
    """Return bounded numeric totals (and the truncation flag) for a source."""

    return validate_events(source).totals


# ---------------------------------------------------------------------------
# Stable identity
# ---------------------------------------------------------------------------


def canonical_events(events: Any) -> str:
    """Canonical JSON for a whole series, independent of record order.

    Each canonical record is serialised with sorted keys and the resulting
    strings are sorted before joining: two logically identical series supplied
    in different orders therefore share one canonical form.
    """

    return "[" + ",".join(sorted(canonical(record) for record in coerce_events(events))) + "]"


def event_digest(event: Any) -> str:
    """Return the SHA-256 hex digest of one canonical event."""

    return hashlib.sha256(canonical(event).encode("utf-8")).hexdigest()


def series_key(events: Any) -> str:
    """Return the stable SHA-256 hex digest of :func:`canonical_events`."""

    return hashlib.sha256(canonical_events(events).encode("utf-8")).hexdigest()


def series_id(events: Any) -> str:
    """Alias of :func:`series_key` for catalog and index callers."""

    return series_key(events)


stable_id = series_key
