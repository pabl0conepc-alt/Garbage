"""Deterministic, stdlib-only rule-based classifier for temporal series.

This module closes the ``classificar`` capability of the *Anomalias — séries
temporais* domain (ETAPA 003 / T006).  It assigns one of six stable labels to
an analyst-supplied series:

``flat``, ``rising``, ``falling``, ``spiky``, ``gappy``, ``insufficient``.

The rules are deliberately simple and auditable.  Bucket counts are computed
from declared event timestamps; abrupt changes reuse the existing offline
primitive :func:`temporal_hunt.detect_frequency_shifts`; silent intervals are
detected from missing buckets.  Every label carries reason codes and evidence
counts so a human can check the conclusion against the source data.

Scope and non-goals
-------------------
* The label is a **lead for review, not attribution**.  Nothing here identifies
  a person, assigns intent, claims a cause or verifies an external truth.
* Standard library only.  ``scikit-learn`` (and any other ML package) is
  neither imported nor required; there is no fitted model or training step.
* Pure and offline: no socket, no subprocess, no database, no file read or
  write and no wall-clock value in the result.  Input is copied, never
  mutated, and identical input produces byte-identical output.

During staged integration the shared contract module may not exist on disk
yet.  The bindings below use it when present and fall back to minimal
equivalents otherwise, so this module can be tested in isolation without
weakening the contract once the sibling modules land.
"""

from __future__ import annotations

import hashlib
import json
import math
import statistics
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

try:  # pragma: no cover - branch depends on staged integration timing
    from . import series_common as _common
except ImportError:  # pragma: no cover
    _common = None

try:  # pragma: no cover
    from . import temporal_hunt as _temporal
except ImportError:  # pragma: no cover
    _temporal = None

try:  # pragma: no cover
    from . import series_catalog as _catalog
except ImportError:  # pragma: no cover
    _catalog = None


# ---------------------------------------------------------------------------
# Shared contract bindings (series_common / temporal_hunt).
# ---------------------------------------------------------------------------

MAX_EVENTS = getattr(_common, "MAX_EVENTS", 20_000)
MAX_SERIES = getattr(_common, "MAX_SERIES", 500)
MAX_TEXT = getattr(_common, "MAX_TEXT", 100_000)

coerce_events = getattr(_common, "coerce_events", None)
validate_events = getattr(_common, "validate_events", None)
series_id = getattr(_common, "series_id", None) or getattr(_common, "series_key", None)
Result = getattr(_common, "Result", None)


class ValidationError(ValueError):
    """Fallback for ``series_common.ValidationError`` before integration."""


class SeriesLimitError(ValidationError):
    """Fallback for ``series_common.SeriesLimitError`` before integration."""


_ContractValidationError = getattr(_common, "ValidationError", None)
_ContractLimitError = getattr(_common, "SeriesLimitError", None)
if _ContractValidationError is not None:  # pragma: no cover
    ValidationError = _ContractValidationError  # type: ignore[misc]
if _ContractLimitError is not None:  # pragma: no cover
    SeriesLimitError = _ContractLimitError  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Stable vocabulary.
# ---------------------------------------------------------------------------

#: Ordered by decision precedence (first match wins).
CLASSES = ("insufficient", "gappy", "spiky", "falling", "rising", "flat")

#: Reason codes are stable strings; see docs/SERIES_CLASSIFIER.md.
REASON_CODES = (
    "TOO_FEW_SAMPLES",
    "TOO_FEW_BUCKETS",
    "GAP_EXCEEDS_FACTOR",
    "SPIKE_ABOVE_THRESHOLD",
    "DROP_BELOW_THRESHOLD",
    "RISING_COUNT_TREND",
    "COUNTS_WITHIN_THRESHOLD",
    "UNDATED_EVENTS",
    "MALFORMED_ENTRY_SKIPPED",
    "INPUT_TRUNCATED",
    "SERIES_LIMIT_REACHED",
)

_TIME_KEYS = (
    "timestamp", "@timestamp", "time", "datetime", "date", "ts",
    "Timestamp", "DateTime", "Time", "realtime",
)
_NESTED_KEYS = ("events", "records", "series", "items", "data", "hits", "results")
_MAX_BUCKETS_OUT = 200
_MAX_GAPS_OUT = 100
_MAX_SHIFT_EXAMPLES = 5

_NOTES = (
    "Lead for review, not attribution: no cause, identity, intent or behaviour is inferred.",
    "Counts use declared event timestamps and a fixed operator-supplied bucket size.",
    "Standard-library only: scikit-learn and any other ML package are not used or required.",
)


# ---------------------------------------------------------------------------
# Fallbacks for the shared contract (used only before integration).
# ---------------------------------------------------------------------------


def _fallback_coerce_events(value: Any) -> list[dict[str, Any]]:
    """Accept the documented list/wrapper/JSON/bytes shapes without touching disk."""
    if isinstance(value, (str, bytes, bytearray)):
        text = value.decode("utf-8", "replace") if not isinstance(value, str) else value
        text = text.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            records: list[dict[str, Any]] = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except (TypeError, ValueError):
                    continue
                if isinstance(item, Mapping):
                    records.append(dict(item))
                if len(records) >= MAX_EVENTS:
                    break
            return records
        return _fallback_coerce_events(parsed)

    if isinstance(value, Mapping):
        for key in _NESTED_KEYS:
            nested = value.get(key)
            if isinstance(nested, (list, tuple)):
                return _fallback_coerce_events(nested)
        return [dict(value)]

    if isinstance(value, (list, tuple)):
        records = []
        for item in value:
            if isinstance(item, Mapping):
                records.append(dict(item))
            if len(records) >= MAX_EVENTS:
                break
        return records

    raise TypeError("events must be a mapping, a sequence of mappings or JSON text")


def _canonical(value: Any) -> Any:
    """Normalise JSON-like data for order-independent hashing."""
    if isinstance(value, Mapping):
        return {str(key): _canonical(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _fallback_series_id(events: Any) -> str:
    payload = json.dumps(
        [_canonical(item) for item in _fallback_coerce_events(events)],
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


if coerce_events is None:  # pragma: no cover
    coerce_events = _fallback_coerce_events
if series_id is None:  # pragma: no cover
    series_id = _fallback_series_id


def _stable_id(events: Any) -> str:
    """Call the shared ``series_id`` contract with a safe fallback."""
    try:
        value = series_id(events)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        value = _fallback_series_id(events)
    return str(value)


def as_contract_result(report: Mapping[str, Any]) -> Any:
    """Best-effort conversion of a report into ``series_common.Result``.

    The shared ``Result`` vocabulary is ``valid``/``issues``/``notes``/
    ``totals``/``as_dict()`` and is stable across stages; if it is not loaded
    yet the report itself is returned (it honours the same vocabulary).
    """
    if isinstance(report, SeriesReport):
        return report.to_result()
    if Result is None:  # pragma: no cover
        return report
    try:  # pragma: no cover - defensive
        return Result(
            valid=bool(report.get("valid", True)),
            issues=list(report.get("issues", [])),
            notes=list(report.get("notes", [])),
            totals=dict(report.get("totals", {})),
        )
    except (TypeError, ValueError):  # pragma: no cover
        return report


# ---------------------------------------------------------------------------
# Small deterministic helpers.
# ---------------------------------------------------------------------------


def _positive_int(value: Any, name: str, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not 1 <= value <= maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}")
    return value


def _positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f"{name} must be a finite number > 0")
    return number


def _field(event: Mapping[str, Any], keys: Iterable[str]) -> Any | None:
    for key in keys:
        if key in event:
            value = event[key]
            if value is not None and value != "":
                return value
    return None


def _parse_moment(value: Any) -> datetime | None:
    """Parse a declared timestamp into an aware UTC datetime, or ``None``."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):
            return None
        if abs(number) > 1e11:  # millisecond epoch
            number /= 1000.0
        try:
            return datetime.fromtimestamp(number, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()[:120]
    if not text:
        return None
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    moment: datetime | None = None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y/%m/%d %H:%M:%S"):
            try:
                moment = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if moment is None:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def _moment(event: Mapping[str, Any]) -> datetime | None:
    return _parse_moment(_field(event, _TIME_KEYS))


def _iso(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _issue(code: str, detail: str) -> str:
    return f"{code}: {detail}"[:MAX_TEXT]


def _reason(code: str) -> str:
    return code


class SeriesReport(dict):
    """JSON-ready classification report with ``Result``-style attributes."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def as_dict(self) -> dict[str, Any]:
        """Return a fresh, JSON-normalised copy of the public report."""
        public = {key: value for key, value in self.items() if not str(key).startswith("_")}
        return json.loads(json.dumps(public, sort_keys=True, default=str))

    def to_result(self) -> Any:
        """Best-effort conversion to the shared ``series_common.Result``."""
        if Result is None:
            return self
        try:
            return Result(
                valid=bool(self["valid"]),
                issues=list(self["issues"]),
                notes=list(self["notes"]),
                totals=dict(self["totals"]),
            )
        except (TypeError, ValueError):  # pragma: no cover - defensive
            return self


def _new_report(**fields: Any) -> SeriesReport:
    """Build a report carrying the shared Result vocabulary plus payload."""
    payload: dict[str, Any] = {
        "valid": True,
        "issues": [],
        "notes": list(_NOTES),
        "totals": {},
    }
    payload.update(fields)
    return SeriesReport(payload)


def _finalise(report: SeriesReport) -> SeriesReport:
    """Attach aliases used by downstream consumers and recompute totals."""
    if "classification" in report:
        classification = report["classification"]
        report["class"] = classification
        report["category"] = classification
    if "evidence" in report:
        report["evidence_counts"] = dict(report["evidence"])
    report["valid"] = all(not str(item).startswith("MALFORMED") for item in report["issues"])
    totals = dict(report.get("totals") or {})
    if "classification" in report:
        totals.setdefault("classified", 1)
        totals.setdefault("events", report["evidence"].get("events", 0))
        totals.setdefault("dated", report["evidence"].get("dated", 0))
        totals.setdefault("undated", report["evidence"].get("undated", 0))
    else:
        totals.setdefault("classified", len(report.get("series", [])))
    report["totals"] = totals
    return report


# ---------------------------------------------------------------------------
# Verb: classificar (one series)
# ---------------------------------------------------------------------------


def classify_series(
    events: Any,
    *,
    bucket_seconds: int = 3600,
    window: int = 3,
    threshold: float = 2.0,
    min_count: int = 1,
    min_samples: int = 4,
    gap_factor: float = 3.0,
    series_id_value: str | None = None,
) -> SeriesReport:
    """Classify one series as flat, rising, falling, spiky, gappy or insufficient.

    Parameters
    ----------
    events
        The documented series shapes accepted by ``series_common.coerce_events``:
        a list of mappings, ``{"events": [...]}``, JSON text or UTF-8 bytes.
    bucket_seconds, window, threshold
        Bucket size, baseline width and change ratio.  Each must be > 0;
        non-positive values raise :class:`ValueError`.
    min_count
        Minimum events in a bucket/shift baseline (default 1).
    min_samples
        Minimum dated events required before a class is asserted (default 4).
    gap_factor
        A bucket spacing above ``gap_factor`` times the typical spacing is a
        gap (default 3.0).

    The result is a :class:`SeriesReport` (a ``dict`` subclass with
    ``as_dict()`` and ``to_result()``).  It never attributes the pattern to a
    cause or an identity: it is a lead for human review only.
    """
    bucket_seconds = _positive_int(bucket_seconds, "bucket_seconds", maximum=604_800)
    window = _positive_int(window, "window", maximum=30)
    threshold = _positive_float(threshold, "threshold")
    min_count = _positive_int(min_count, "min_count", maximum=1_000)
    min_samples = _positive_int(min_samples, "min_samples", maximum=MAX_EVENTS)
    gap_factor = _positive_float(gap_factor, "gap_factor")

    records = coerce_events(events)
    if not isinstance(records, list):  # pragma: no cover - defensive
        records = list(records)

    issues: list[str] = []
    notes = list(_NOTES)
    declared_total = 0
    skipped = 0
    truncated = False
    # The shared validator reports input_entries/skipped/truncated for every
    # documented source shape, including JSON text and bytes. Deriving them
    # from the Python source type alone under-reports (or mislabels) records
    # skipped/truncated during coercion on those paths.
    if validate_events is not None:
        try:
            report = validate_events(events)
        except (ValidationError, SeriesLimitError, TypeError, ValueError):
            report = None
        totals = getattr(report, "totals", None) if report is not None else None
        if isinstance(totals, Mapping):
            observed = totals.get("input_entries", 0)
            counted = totals.get("skipped", 0)
            if isinstance(observed, int) and not isinstance(observed, bool):
                declared_total = observed
            if isinstance(counted, int) and not isinstance(counted, bool):
                skipped = counted
            truncated = bool(totals.get("truncated"))
    if not declared_total:
        if isinstance(events, (list, tuple)):
            declared_total = len(events)
        elif isinstance(events, Mapping):
            for key in _NESTED_KEYS:
                nested = events.get(key)
                if isinstance(nested, (list, tuple)):
                    declared_total = len(nested)
                    break
            else:
                declared_total = 1
        if not skipped:
            skipped = max(0, declared_total - len(records))
    if skipped:
        issues.append(
            _issue("MALFORMED_ENTRY_SKIPPED", f"{skipped} non-mapping entry/entries skipped")
        )
    if truncated or declared_total > MAX_EVENTS:
        issues.append(
            _issue("INPUT_TRUNCATED", f"{declared_total} entries reduced to {len(records)}")
        )

    moments: list[tuple[int, datetime]] = []
    undated = 0
    for record in records:
        moment = _moment(record)
        if moment is None:
            undated += 1
            continue
        moments.append((int(moment.timestamp()) // bucket_seconds * bucket_seconds, moment))
    if undated:
        notes.append(_issue("UNDATED_EVENTS", f"{undated} event(s) have no usable timestamp; excluded from buckets"))

    evidence: dict[str, int] = {
        "events": len(records),
        "dated": len(moments),
        "undated": undated,
        "skipped": skipped,
        "buckets": 0,
        "spikes": 0,
        "drops": 0,
        "gaps": 0,
        "rise_steps": 0,
        "fall_steps": 0,
    }
    config = {
        "bucket_seconds": bucket_seconds,
        "window": window,
        "threshold": threshold,
        "min_count": min_count,
        "min_samples": min_samples,
        "gap_factor": gap_factor,
    }

    if undated:
        reason_codes = ["UNDATED_EVENTS"]
    else:
        reason_codes = []

    # Evidence from the existing offline frequency-shift primitive.  The
    # primitive requires threshold >= 1; sub-unit values are clamped for the
    # call while the declared value is recorded verbatim in ``config``.
    shifts: list[dict[str, Any]] = []
    if _temporal is not None:
        shifts_payload = _temporal.detect_frequency_shifts(
            records,
            bucket_seconds=bucket_seconds,
            window=window,
            threshold=max(threshold, 1.0),
            min_count=min_count,
        )
        shifts = list(shifts_payload.get("shifts", []))

    bucket_counts: dict[int, int] = {}
    for bucket, _ in moments:
        bucket_counts[bucket] = bucket_counts.get(bucket, 0) + 1
    buckets = sorted(bucket_counts)
    evidence["buckets"] = len(buckets)
    counts = [bucket_counts[bucket] for bucket in buckets]
    evidence["rise_steps"] = sum(1 for earlier, later in zip(counts, counts[1:]) if later > earlier)
    evidence["fall_steps"] = sum(1 for earlier, later in zip(counts, counts[1:]) if later < earlier)

    spikes = [shift for shift in shifts if shift.get("direction") == "spike"]
    drops = [shift for shift in shifts if shift.get("direction") == "drop"]
    evidence["spikes"] = len(spikes)
    evidence["drops"] = len(drops)

    # Silent intervals: compare consecutive occupied buckets.  A gap must
    # have at least one occupied bucket on each side (three buckets total).
    gaps: list[dict[str, Any]] = []
    if len(buckets) >= 3:
        spacings = [later - earlier for earlier, later in zip(buckets, buckets[1:])]
        typical = statistics.median(spacings) if spacings else float(bucket_seconds)
        gap_limit = max(float(bucket_seconds), typical * gap_factor)
        for position, spacing in enumerate(spacings):
            if spacing > gap_limit:
                gaps.append(
                    {
                        "from": _iso(buckets[position]),
                        "to": _iso(buckets[position + 1]),
                        "seconds": spacing,
                        "ratio": round(spacing / typical, 3),
                        "missing_buckets": max(0, spacing // bucket_seconds - 1),
                    }
                )
    evidence["gaps"] = len(gaps)

    # Decision precedence is documented in docs/SERIES_CLASSIFIER.md.
    if len(moments) < min_samples:
        classification = "insufficient"
        if "TOO_FEW_SAMPLES" not in reason_codes:
            reason_codes.append("TOO_FEW_SAMPLES")
    elif len(buckets) < 2:
        classification = "insufficient"
        if "TOO_FEW_BUCKETS" not in reason_codes:
            reason_codes.append("TOO_FEW_BUCKETS")
    elif gaps:
        classification = "gappy"
        reason_codes.append("GAP_EXCEEDS_FACTOR")
    elif spikes:
        classification = "spiky"
        reason_codes.append("SPIKE_ABOVE_THRESHOLD")
    elif drops:
        classification = "falling"
        reason_codes.append("DROP_BELOW_THRESHOLD")
    elif (
        evidence["rise_steps"] >= min(window, max(1, len(counts) - 1))
        and counts
        and counts[-1] >= threshold * counts[0]
        and counts[-1] > counts[0]
    ):
        classification = "rising"
        reason_codes.append("RISING_COUNT_TREND")
    else:
        classification = "flat"
        reason_codes.append("COUNTS_WITHIN_THRESHOLD")

    report = _new_report(
        analysis="series_classifier",
        version=1,
        classification=classification,
        reason_codes=sorted(set(reason_codes)),
        evidence=evidence,
        config=config,
        series_id=series_id_value if isinstance(series_id_value, str) and series_id_value else _stable_id(records),
        buckets=[
            {"bucket": _iso(bucket), "count": bucket_counts[bucket]}
            for bucket in buckets[:_MAX_BUCKETS_OUT]
        ],
        buckets_total=len(buckets),
        shifts=[
            {
                "bucket": shift.get("bucket"),
                "count": shift.get("count"),
                "baseline": shift.get("baseline"),
                "ratio": shift.get("ratio"),
                "direction": shift.get("direction"),
                "event_ids": list(shift.get("event_ids", []))[:_MAX_SHIFT_EXAMPLES],
            }
            for shift in shifts[:_MAX_SHIFT_EXAMPLES]
        ],
        gaps=gaps[:_MAX_GAPS_OUT],
        issues=issues,
        notes=notes,
        totals={
            "events": len(records),
            "dated": len(moments),
            "undated": undated,
            "buckets": len(buckets),
            "shifts": len(shifts),
            "gaps": len(gaps),
        },
    )
    return _finalise(report)


# ---------------------------------------------------------------------------
# Verb: classificar (many series)
# ---------------------------------------------------------------------------


def _as_series_entries(value: Any) -> list[tuple[str | None, Any]]:
    """Normalise catalog/list/mapping shapes into ``(declared_id, events)``."""
    if isinstance(value, SeriesReport) or (isinstance(value, Mapping) and "series" in value):
        container = value["series"] if isinstance(value, Mapping) else value.series
        if isinstance(container, Mapping):
            return [(str(key), item) for key, item in sorted(container.items(), key=lambda pair: str(pair[0]))]
        if isinstance(container, (list, tuple)):
            return [(None, item) for item in container]
        return []
    if isinstance(value, Mapping) and "catalog" in value and isinstance(value["catalog"], (list, tuple)):
        return [(None, item) for item in value["catalog"]]
    if isinstance(value, Mapping):
        return [(str(key), item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))]
    if isinstance(value, (list, tuple)):
        return [(None, item) for item in value]
    return [(None, value)]


def _entry_events(entry: Any) -> Any:
    if isinstance(entry, Mapping):
        for key in ("events", "records", "items"):
            nested = entry.get(key)
            if isinstance(nested, (list, tuple, str, bytes, bytearray)):
                return nested
    return entry


def _entry_id(entry: Any, events: Any) -> str:
    if isinstance(entry, Mapping):
        for key in ("series_id", "key", "id"):
            declared = entry.get(key)
            if isinstance(declared, str) and declared:
                return declared[:MAX_TEXT]
    return _stable_id(events)


def classify_series_set(value: Any, **kwargs: Any) -> SeriesReport:
    """Classify each series in a catalog-like collection, deterministically.

    Accepted shapes: a ``series_catalog`` inventory report, a mapping of
    ``series_id -> events``, a list of series entries or a single series.  The
    result holds one row per series sorted by ``series_id`` plus a count for
    every class in :data:`CLASSES` (including zeroes).
    """
    entries = _as_series_entries(value)
    issues: list[str] = []
    if len(entries) > MAX_SERIES:
        issues.append(_issue("SERIES_LIMIT_REACHED", f"{len(entries)} series reduced to {MAX_SERIES}"))
        entries = entries[:MAX_SERIES]

    rows: list[dict[str, Any]] = []
    for declared, entry in entries:
        events = _entry_events(entry)
        identifier = declared if isinstance(declared, str) and declared else _entry_id(entry, events)
        report = classify_series(events, series_id_value=identifier, **kwargs)
        rows.append(
            {
                "series_id": identifier,
                "classification": report["classification"],
                "reason_codes": list(report["reason_codes"]),
                "evidence": dict(report["evidence"]),
            }
        )
    rows.sort(key=lambda row: row["series_id"])

    counts = {name: 0 for name in CLASSES}
    for row in rows:
        counts[row["classification"]] = counts.get(row["classification"], 0) + 1

    notes = list(_NOTES)
    notes.append(_issue("CLASSIFIED_SERIES_SET", f"{len(rows)} series classified with documented rules"))
    report = _new_report(
        analysis="series_classifier_set",
        version=1,
        series=rows,
        counts=counts,
        issues=issues,
        notes=notes,
        totals={
            "series": len(rows),
            "events": sum(row["evidence"].get("events", 0) for row in rows),
            "classes_present": sum(1 for count in counts.values() if count),
        },
    )
    return _finalise(report)


__all__ = [
    "CLASSES",
    "REASON_CODES",
    "SeriesReport",
    "SeriesLimitError",
    "ValidationError",
    "as_contract_result",
    "classify_series",
    "classify_series_set",
    "coerce_events",
    "series_id",
]
