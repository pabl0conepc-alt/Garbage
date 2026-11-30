"""Offline schema validation for analyst-supplied event series.

This module closes the **validar** verb for time series. It validates every
record of a series against a small, explicit schema and reports findings with
stable reason codes instead of raising on malformed *data*. Wrong argument
*types* fail closed with ``TypeError``/``ValueError`` (or the shared
``ValidationError``/``SeriesLimitError`` from :mod:`series_common`).

The whole module is pure standard library and offline: it never opens a
socket, starts a process, reads a file, executes caller data or writes back to
the caller's input. Timestamp declarations are normalised with the shared
``series_common.normalise_timestamp`` primitive, and declared timezones are
cross-checked **read-only** with ``temporal_hunt.review_timezone_divergence``.
Nothing is inferred about people, identity or external truth.

The shared contract (``Result``, ``ValidationError``, ``SeriesLimitError``,
``MAX_EVENTS``, ``coerce_events``, ``normalise_timestamp``) comes from
:mod:`garbage_intel.series_common`. A contract-faithful in-memory fallback is
used only while that module is not yet on disk during parallel development;
when it lands, the real primitives are used without changing this file.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from typing import Any

from . import temporal_hunt
from .errors import PayloadTooLargeError
from .validation import clean_text, json_records

try:  # owned by the shared-primitives package (T001)
    from . import series_common as _common
except ImportError:  # pragma: no cover - only during parallel development
    _common = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Shared contract, with a minimal fallback while T001 is not on disk
# ---------------------------------------------------------------------------


class _FallbackValidationError(ValueError):
    """Validation error used only when the shared class is unavailable."""

    code = "SERIES_VALIDATION_ERROR"


class _FallbackSeriesLimitError(PayloadTooLargeError):
    """Bound error used only when the shared class is unavailable."""

    code = "SERIES_LIMIT_EXCEEDED"


@dataclass
class _FallbackResult:
    """Result-shaped fallback matching the documented shared contract."""

    valid: bool = True
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
        }


ValidationError = getattr(_common, "ValidationError", _FallbackValidationError)
SeriesLimitError = getattr(_common, "SeriesLimitError", _FallbackSeriesLimitError)
Result = getattr(_common, "Result", _FallbackResult)


def _shared_attr(name: str, default: Any = None) -> Any:
    return getattr(_common, name, default) if _common is not None else default


MAX_EVENTS = int(_shared_attr("MAX_EVENTS", 20_000))
if not isinstance(MAX_EVENTS, int) or isinstance(MAX_EVENTS, bool) or MAX_EVENTS <= 0:
    MAX_EVENTS = 20_000

MAX_ISSUES = 500
MAX_NOTES = 16
MAX_TEXT = 160

# ---------------------------------------------------------------------------
# Stable reason codes and default schema
# ---------------------------------------------------------------------------

# Schema findings (per record or per series). These are the codes that callers,
# reports and the API can count without parsing English prose.
INVALID_TIMESTAMP = "invalid_timestamp"
MISSING_REQUIRED_FIELD = "missing_required_field"
UNKNOWN_FIELD = "unknown_field"
DUPLICATE_ID = "duplicate_id"
RECORD_TYPE_INVALID = "record_type_invalid"
FIELD_TYPE_INVALID = "field_type_invalid"
CONFLICTING_TIMESTAMP = "conflicting_timestamp"
INPUT_TRUNCATED = "input_truncated"

# Timezone review findings. They are review flags: the declaration is reported
# verbatim (clipped), never rewritten and never used to infer a person or site.
TIMEZONE_DIVERGENCE = "timezone_divergence"
TIMEZONE_UNRESOLVED = "timezone_unresolved"
TIMEZONE_REVIEW_FAILED = "timezone_review_failed"
ISSUE_LIMIT_REACHED = "issue_limit_reached"

SCHEMA_REASONS = frozenset(
    {
        INVALID_TIMESTAMP,
        MISSING_REQUIRED_FIELD,
        UNKNOWN_FIELD,
        DUPLICATE_ID,
        RECORD_TYPE_INVALID,
        FIELD_TYPE_INVALID,
        CONFLICTING_TIMESTAMP,
        INPUT_TRUNCATED,
    }
)
TIMEZONE_REASONS = frozenset(
    {TIMEZONE_DIVERGENCE, TIMEZONE_UNRESOLVED, TIMEZONE_REVIEW_FAILED}
)
REASON_CODES = frozenset(SCHEMA_REASONS | TIMEZONE_REASONS | {ISSUE_LIMIT_REACHED})

TIMESTAMP_FIELDS: tuple[str, ...] = (
    "timestamp",
    "@timestamp",
    "time",
    "datetime",
    "date",
    "ts",
    "Timestamp",
    "DateTime",
    "Time",
    "realtime",
)
ID_FIELDS: tuple[str, ...] = (
    "event_id",
    "native_id",
    "record_id",
    "id",
    "guid",
    "uuid",
)
SOURCE_FIELDS: tuple[str, ...] = (
    "source",
    "source_name",
    "channel",
    "provider",
    "system",
    "origin",
    "parser",
    "data_type",
)
TIMEZONE_FIELDS: tuple[str, ...] = (
    "timezone",
    "declared_timezone",
    "time_zone",
    "tz",
    "tz_offset",
    "utc_offset",
    "offset",
)
OPTIONAL_FIELDS: tuple[str, ...] = (
    "raw",
    "raw_content",
    "message",
    "data",
    "body",
    "payload",
    "fields",
    "provenance",
    "kind",
    "type",
    "category",
    "event_type",
    "raw_timestamp",
    "duration",
    "notes",
    "tags",
    "references",
    "metadata",
    "attributes",
)

# Logical required names. Each is satisfied by the first non-empty alias in
# TIMESTAMP_FIELDS / ID_FIELDS; a caller can override the aliases with `schema`.
REQUIRED_FIELDS: tuple[str, ...] = ("timestamp", "event_id")
DEFAULT_ALLOWED_FIELDS: frozenset[str] = frozenset(
    TIMESTAMP_FIELDS
    + ID_FIELDS
    + SOURCE_FIELDS
    + TIMEZONE_FIELDS
    + OPTIONAL_FIELDS
)
DEFAULT_SCHEMA: dict[str, Any] = {
    "required": REQUIRED_FIELDS,
    "allowed": tuple(sorted(DEFAULT_ALLOWED_FIELDS)),
    "timestamp_fields": TIMESTAMP_FIELDS,
    "id_fields": ID_FIELDS,
}

SCHEMA_NOTE = "Schema validation checks structure only; it does not establish authenticity."
OFFLINE_NOTE = "Offline: no network, no subprocess and no execution of supplied data."
TIMEZONE_NOTE = (
    "Declared timezones are reviewed read-only with review_timezone_divergence; "
    "no timestamp is silently rewritten."
)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_WRAPPER_KEYS = ("events", "records", "items", "data", "results", "hits", "objects")
_SCHEMA_KEYS = frozenset(
    {"required", "allowed", "timestamp_fields", "id_fields"}
)

__all__ = [
    "MAX_EVENTS",
    "MAX_ISSUES",
    "ValidationError",
    "SeriesLimitError",
    "Result",
    "REASON_CODES",
    "SCHEMA_REASONS",
    "TIMEZONE_REASONS",
    "REQUIRED_FIELDS",
    "DEFAULT_ALLOWED_FIELDS",
    "DEFAULT_SCHEMA",
    "SchemaReport",
    "validate_series",
    "series_schema_report",
    "assert_parseable_series",
    "schema_report_json",
]


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------


def _clip(value: object, limit: int = MAX_TEXT) -> str:
    """Return a short, single-line, printable representation of ``value``."""
    if isinstance(value, str):
        raw = value
    else:
        try:
            raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:  # a malformed caller object must never abort validation
            try:
                raw = str(value)
            except Exception:
                raw = f"<unserialisable:{type(value).__name__}>"
    raw = _CONTROL_RE.sub("?", raw).replace("\r", " ").replace("\n", " ")
    try:
        # Shared helper so clipping behaves like the rest of the codebase.
        return clean_text(raw, "series value", max_length=max(1, limit))
    except Exception:  # pragma: no cover - defensive, malformed detail text
        return raw[: limit - 1] + "…" if len(raw) > limit else raw


def _issue(scope: str, key: object, reason: str, detail: object = "") -> str:
    line = f"{scope}[{_clip(key, 120)}]: reason={reason}"
    if detail not in ("", None):
        line += f" detail={_clip(detail)}"
    return line


def _note(reason: str, detail: object = "") -> str:
    line = f"reason={reason}"
    if detail not in ("", None):
        line += f" detail={_clip(detail)}"
    return line


def _reason(text: str) -> str:
    # The code is the FIRST "reason=" token: issue details are caller-controlled
    # and may themselves contain "reason=...", which must never be misread as a
    # second finding (e.g. a key named "x reason=evil").
    match = re.search(r"reason=([A-Za-z][A-Za-z0-9_]*)", text)
    return match.group(1) if match else ""


class _Collector:
    """Bounded, deterministic issue/note collector."""

    def __init__(self, max_issues: int = MAX_ISSUES) -> None:
        self.issues: list[str] = []
        self.notes: list[str] = []
        self._max_issues = max_issues
        self._issue_limit_hit = False

    def issue(self, text: str) -> None:
        if len(self.issues) < self._max_issues:
            self.issues.append(text)
        else:
            self._issue_limit_hit = True

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < MAX_NOTES:
            self.notes.append(text)

    def finish(self) -> None:
        if self._issue_limit_hit:
            self.note(
                _note(
                    ISSUE_LIMIT_REACHED,
                    f"only the first {self._max_issues} issues are reported",
                )
            )


def _string_tuple(value: object, name: str) -> tuple[str, ...]:
    """Validate an iterable of non-empty strings and return it as a tuple."""
    if isinstance(value, (str, bytes, bytearray, Mapping)) or not isinstance(
        value, Iterable
    ):
        raise TypeError(f"schema[{name!r}] must be an iterable of field names")
    result = tuple(value)
    for item in result:
        if not isinstance(item, str) or not item:
            raise ValueError(f"schema[{name!r}] must contain non-empty strings")
    return result


def _normalise_schema(schema: object) -> dict[str, Any]:
    if schema is None:
        return {key: tuple(value) for key, value in DEFAULT_SCHEMA.items()}
    if not isinstance(schema, Mapping):
        raise TypeError("schema must be a mapping or None")
    unknown = sorted(str(key) for key in schema if key not in _SCHEMA_KEYS)
    if unknown:
        raise ValidationError(
            "unsupported schema fields: " + ", ".join(unknown)
        )
    normalised = {key: tuple(value) for key, value in DEFAULT_SCHEMA.items()}
    for key in ("required", "allowed", "timestamp_fields", "id_fields"):
        if key in schema:
            normalised[key] = _string_tuple(schema[key], key)
    if not normalised["timestamp_fields"] or not normalised["id_fields"]:
        raise ValueError("schema timestamp_fields and id_fields must not be empty")
    return normalised


def _validate_source(source: object) -> str | None:
    if source is None:
        return None
    if not isinstance(source, str):
        raise TypeError("source must be a string or None")
    if not source.strip():
        raise ValueError("source must not be empty")
    return source.strip()


def _validate_max_issues(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("max_issues must be an integer")
    if value <= 0:
        raise ValueError("max_issues must be positive")
    return min(value, MAX_ISSUES)


def _first_present(record: Mapping[str, Any], names: Iterable[str]) -> object | None:
    for name in names:
        if name in record:
            value = record[name]
            if value is not None and value != "":
                return value
    return None


# ---------------------------------------------------------------------------
# Input coercion (argument types fail closed, malformed records become issues)
# ---------------------------------------------------------------------------


def _unpack(value: object) -> list[Any]:
    """Return the raw entry list without mutating the caller's container."""
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, Mapping):
        for key in _WRAPPER_KEYS:
            nested = value.get(key)
            if isinstance(nested, (list, tuple)):
                return list(nested)
        return [value]
    if isinstance(value, (str, bytes, bytearray)):
        text = (
            value
            if isinstance(value, str)
            else bytes(value).decode("utf-8", "replace")
        )
        text = text.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            entries: list[Any] = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except (TypeError, ValueError):
                    # Keep the raw line so validation can report it as malformed.
                    entries.append(line)
            return entries
        return _unpack(parsed)
    raise TypeError(
        "events must be a mapping, a sequence, JSON text or bytes"
    )


def _raw_entries(events: object) -> tuple[list[Any], int, int]:
    """Return ``(entries, received, truncated)`` bounded at ``MAX_EVENTS``."""
    entries = _unpack(events)
    received = len(entries)
    truncated = received - MAX_EVENTS if received > MAX_EVENTS else 0
    return entries[:MAX_EVENTS], received, truncated


def _fallback_normalise(value: object) -> str:
    """Normalise a declared timestamp to an ISO-8601 UTC string."""
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, bool):
        raise ValueError("boolean is not a timestamp")
    if isinstance(value, (int, float)):
        moment = datetime.fromtimestamp(float(value), timezone.utc)
        return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if not isinstance(value, str):
        raise TypeError("timestamp must be text, a number or a datetime")
    text = value.strip()
    if not text:
        raise ValueError("timestamp must not be empty")
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%d",
            "%Y/%m/%d %H:%M:%S",
        ):
            try:
                moment = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"unparseable timestamp: {_clip(text, 80)}")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _normalise_timestamp(value: object) -> str:
    """Delegate to the shared primitive when it is available."""
    shared = _shared_attr("normalise_timestamp")
    normalise = shared if callable(shared) else _fallback_normalise
    result = normalise(value)
    if not isinstance(result, str) or not result:
        raise ValueError("normalise_timestamp must return a non-empty string")
    return result


def _canonical_records(events: object, raw: list[Any]) -> list[dict[str, Any]]:
    """Records handed to the read-only timezone reviewer.

    The shared ``coerce_events`` primitive normalises the input when available;
    if it is absent or returns a different shape, the raw mapping entries are
    copied instead. This view is *only* used for timezone review — schema
    findings are produced from the raw entries so malformed records survive.
    """
    canonical: list[dict[str, Any]] = []
    coerce = _shared_attr("coerce_events")
    if callable(coerce):
        try:
            coerced = coerce(events)
        except (TypeError, ValueError):
            coerced = None
        if isinstance(coerced, Mapping):
            nested = coerced.get("events")
            if isinstance(nested, (list, tuple)):
                coerced = nested
        if hasattr(coerced, "events") and not isinstance(coerced, (list, tuple)):
            nested = getattr(coerced, "events")
            if isinstance(nested, (list, tuple)):
                coerced = nested
        if isinstance(coerced, (list, tuple)):
            canonical = [dict(item) for item in coerced if isinstance(item, Mapping)]
    if not canonical:
        canonical = [dict(item) for item in raw if isinstance(item, Mapping)]
    return canonical[:MAX_EVENTS]


# ---------------------------------------------------------------------------
# Core validation
# ---------------------------------------------------------------------------


@dataclass
class SchemaReport:
    """Deterministic, JSON-ready aggregate of a ``validate_series`` result."""

    valid: bool
    reason_counts: dict[str, int]
    totals: dict[str, Any]
    records: dict[str, int]
    issues: list[str]
    notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": bool(self.valid),
            "reason_counts": dict(sorted(self.reason_counts.items())),
            "totals": dict(sorted(self.totals.items())),
            "records": dict(sorted(self.records.items())),
            "issues": list(self.issues),
            "notes": list(self.notes),
        }

    def as_dict(self) -> dict[str, Any]:
        return self.to_dict()


def schema_report_json(report: SchemaReport) -> str:
    """Serialise a report with the shared deterministic JSON helper."""
    if not isinstance(report, SchemaReport):
        raise TypeError("report must be a SchemaReport")
    return json_records(report, (SchemaReport,), "series schema report", indent=None)


def _is_report(value: object) -> bool:
    return all(hasattr(value, name) for name in ("valid", "issues", "notes", "totals"))


def validate_series(
    events: object,
    *,
    source: str | None = None,
    schema: Mapping[str, Any] | None = None,
    max_issues: int = MAX_ISSUES,
) -> Any:
    """Validate each record of a series without raising on malformed data.

    ``events`` may be a sequence of mappings, a mapping with an ``events`` (or
    sibling) wrapper, JSON text or bytes. Its argument type is checked up front:
    unsupported types raise ``TypeError``. Malformed records inside a supported
    container are reported as ``record_type_invalid`` issues; they never raise.

    Each issue is a stable, single-line string::

        record[<index>]: reason=<code> detail=<clipped detail>

    Reason codes are exported in ``REASON_CODES`` and documented in
    ``docs/SERIES_VALIDATION.md``. Input is never mutated. Results are bounded
    and deterministic for a given input.
    """
    wanted = _validate_source(source)
    active_schema = _normalise_schema(schema)
    limit = _validate_max_issues(max_issues)
    collector = _Collector(limit)

    entries, received, dropped = _raw_entries(events)
    if dropped:
        collector.issue(
            _issue(
                "series",
                "events",
                INPUT_TRUNCATED,
                f"{dropped} records omitted beyond the {MAX_EVENTS}-event limit",
            )
        )

    allowed = frozenset(active_schema["allowed"])
    ts_fields = active_schema["timestamp_fields"]
    id_fields = active_schema["id_fields"]
    required = active_schema["required"]

    seen_ids: set[str] = set()
    invalid_indexes: set[int] = set()

    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            collector.issue(
                _issue("record", index, RECORD_TYPE_INVALID, type(entry).__name__)
            )
            invalid_indexes.add(index)
            continue
        record = dict(entry)  # shallow copy; caller data is never mutated

        for key in sorted(record, key=lambda item: (_clip(type(item).__name__, 60), _clip(item, 120))):
            if not isinstance(key, str) or key not in allowed:
                collector.issue(_issue("record", index, UNKNOWN_FIELD, key))
                invalid_indexes.add(index)

        timestamps: list[tuple[str, str]] = []
        for logical in required:
            if logical == "timestamp":
                names = ts_fields
            elif logical == "event_id":
                names = id_fields
            else:
                names = (logical,)
            value = _first_present(record, names)
            if value is None:
                collector.issue(
                    _issue("record", index, MISSING_REQUIRED_FIELD, logical)
                )
                invalid_indexes.add(index)
                continue
            if logical == "timestamp":
                # Every declared timestamp field is parsed: conflicting values
                # in one record are reported instead of silently choosing one.
                for name in names:
                    declared = record.get(name)
                    if declared is None or declared == "":
                        continue
                    try:
                        normalised = _normalise_timestamp(declared)
                    except Exception:  # malformed data must never escape
                        collector.issue(
                            _issue("record", index, INVALID_TIMESTAMP, declared)
                        )
                        invalid_indexes.add(index)
                    else:
                        timestamps.append((str(declared), normalised))
            elif logical == "event_id":
                identifier = _clip(value, 200).strip()
                if not identifier:
                    collector.issue(
                        _issue("record", index, MISSING_REQUIRED_FIELD, logical)
                    )
                    invalid_indexes.add(index)
                elif identifier in seen_ids:
                    collector.issue(_issue("record", index, DUPLICATE_ID, identifier))
                    invalid_indexes.add(index)
                else:
                    seen_ids.add(identifier)

        distinct = sorted({normalised for _, normalised in timestamps})
        if len(distinct) > 1:
            collector.issue(
                _issue("record", index, CONFLICTING_TIMESTAMP, ", ".join(distinct))
            )
            invalid_indexes.add(index)

    canonical = _canonical_records(events, entries)
    timezone_sources = 0
    timezone_divergences = 0
    timezone_unresolved = 0
    try:
        review = temporal_hunt.review_timezone_divergence(canonical, source=wanted)
        if not isinstance(review, Mapping):
            raise TypeError("timezone review did not return a mapping")
        timezone_sources = int(review.get("reviewed_sources", 0) or 0)
        divergences = review.get("divergences", []) or []
        unresolved = review.get("unresolved", []) or []
        if not isinstance(divergences, (list, tuple)) or not isinstance(
            unresolved, (list, tuple)
        ):
            raise TypeError("timezone review findings must be sequences")
        timezone_divergences = len(divergences)
        timezone_unresolved = len(unresolved)
        for divergence in divergences:
            if not isinstance(divergence, Mapping):
                continue
            collector.issue(
                _issue(
                    "timezone",
                    divergence.get("source", "unassigned"),
                    TIMEZONE_DIVERGENCE,
                    "offsets_minutes="
                    + ",".join(str(item) for item in divergence.get("offsets_minutes", []) or []),
                )
            )
        for item in unresolved:
            if not isinstance(item, Mapping):
                continue
            collector.issue(
                _issue(
                    "timezone",
                    item.get("event_id", "unknown"),
                    TIMEZONE_UNRESOLVED,
                    item.get("declared_timezone", ""),
                )
            )
    except Exception as exc:  # malformed data/reviewer output must never escape
        collector.note(_note(TIMEZONE_REVIEW_FAILED, exc))

    collector.note(SCHEMA_NOTE)
    collector.note(OFFLINE_NOTE)
    collector.note(TIMEZONE_NOTE)
    collector.finish()

    validated = len(entries)
    totals: dict[str, Any] = {
        "received": received,
        "validated": validated,
        "truncated": dropped,
        "malformed": sum(1 for item in entries if not isinstance(item, Mapping)),
        "records_valid": validated - len(invalid_indexes),
        "records_invalid": len(invalid_indexes),
        "issues": len(collector.issues),
        "timezone_sources": timezone_sources,
        "timezone_divergences": timezone_divergences,
        "timezone_unresolved": timezone_unresolved,
    }
    return Result(
        valid=not collector.issues,
        issues=list(collector.issues),
        notes=list(collector.notes),
        totals=totals,
    )


def series_schema_report(
    events: object | Any = None,
    *,
    source: str | None = None,
    schema: Mapping[str, Any] | None = None,
    max_issues: int = MAX_ISSUES,
    report: Any = None,
) -> dict[str, Any]:
    """Aggregate schema findings into a deterministic, JSON-ready mapping.

    Accepts raw ``events`` (validated on the spot) or an existing ``Result`` as
    the sole positional argument. ``reason_counts`` includes every reason code
    observed, sorted by code; absent codes are omitted so the output is stable
    for a given input. ``by_reason`` is an identical alias for convenience.
    """
    if report is None:
        if _is_report(events):
            report = events
        else:
            report = validate_series(
                events, source=source, schema=schema, max_issues=max_issues
            )
    elif _is_report(report):
        pass
    else:
        raise TypeError("report must be a Result-shaped object or None")
    if not _is_report(report):
        raise TypeError("report must be a Result-shaped object")

    counts = Counter(_reason(text) for text in report.issues)
    counts.pop("", None)
    reason_counts = {code: counts[code] for code in sorted(counts)}
    totals = dict(report.totals)
    received = int(totals.get("received", totals.get("validated", 0)))
    validated = int(totals.get("validated", 0))
    invalid = int(totals.get("records_invalid", 0))
    records = {
        "received": received,
        "validated": validated,
        "valid": int(totals.get("records_valid", validated - invalid)),
        "invalid": invalid,
        "truncated": int(totals.get("truncated", 0)),
    }
    payload = SchemaReport(
        valid=bool(report.valid),
        reason_counts=reason_counts,
        totals=totals,
        records=records,
        issues=list(report.issues),
        notes=list(report.notes),
    )
    data = payload.to_dict()
    data["by_reason"] = dict(reason_counts)
    return data


def assert_parseable_series(
    events: object | Any = None,
    *,
    source: str | None = None,
    schema: Mapping[str, Any] | None = None,
    max_issues: int = MAX_ISSUES,
    report: Any = None,
) -> Any:
    """Fail closed: raise ``ValidationError`` when the series is not valid.

    Accepts raw ``events`` or an existing ``Result``/report object. Returns the
    ``Result`` unchanged on success. Argument type errors still surface as
    ``TypeError``/``ValueError``; schema findings are reported by the exception
    message and never raised as a different exception type.
    """
    if report is None:
        if _is_report(events):
            result = events
        else:
            result = validate_series(
                events, source=source, schema=schema, max_issues=max_issues
            )
    else:
        result = report
    if not _is_report(result):
        raise TypeError("report must be a Result-shaped object or None")
    if not result.valid:
        first = result.issues[0] if result.issues else "no detail"
        raise ValidationError(
            f"series is not parseable: {len(result.issues)} issue(s); first: {first}"
        )
    return result
