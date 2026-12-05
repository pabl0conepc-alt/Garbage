"""Persistent sidecar index for imported series.

This module closes the **indexar** verb for the Anomalias / séries temporais
domain. It builds a deterministic, JSON-serialisable sidecar document from
operator-supplied events and persists that document to an explicit,
operator-supplied path. It is a pure, standard-library-only implementation:

* no database connection, no SQL and no schema change;
* no network, subprocess, ``eval``/``exec`` or other execution of input;
* caller data is never mutated.

The shared ``series_common`` contract supplies ``coerce_events``, ``series_id``,
``Result``, ``ValidationError``/``SeriesLimitError`` and ``MAX_INDEX_BYTES``.
When that module is available (the normal case) its primitives and limits are
used directly. A small, behaviour-compatible fallback keeps this module usable
in isolation while sibling modules are being developed; it never replaces the
contract when the contract is importable.

Persistence is deliberately *explicit*: every read and write takes both a
caller-supplied directory and a path, and any path resolving outside that
directory is refused. Writes are atomic (temporary file in the same directory
followed by ``os.replace``). The index is a derived sidecar: losing it never
loses source data, and rebuilding it from the same events yields identical
bytes.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any

try:  # the shared series contract owns these primitives and bounds
    from . import series_common as _common
except ImportError:  # pragma: no cover - only during parallel development
    _common = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Contract imports (with isolated-execution fallbacks)
# ---------------------------------------------------------------------------


class _FallbackValidationError(ValueError):
    """Raised when an index document or persisted file is not valid."""


class _FallbackSeriesLimitError(_FallbackValidationError):
    """Raised when an index exceeds a bounded size or count."""


ValidationError = getattr(_common, "ValidationError", _FallbackValidationError)
SeriesLimitError = getattr(_common, "SeriesLimitError", _FallbackSeriesLimitError)
if not isinstance(ValidationError, type) or not issubclass(ValidationError, Exception):
    ValidationError = _FallbackValidationError  # pragma: no cover - defensive
if not isinstance(SeriesLimitError, type) or not issubclass(SeriesLimitError, ValidationError):
    # Oversize data must always surface as a ValidationError for callers.
    SeriesLimitError = ValidationError  # type: ignore[assignment]

MAX_INDEX_BYTES = int(getattr(_common, "MAX_INDEX_BYTES", 10_485_760))
MAX_EVENTS = int(getattr(_common, "MAX_EVENTS", 20_000))
MAX_SERIES = int(getattr(_common, "MAX_SERIES", 500))
_coerce_events = getattr(_common, "coerce_events", None)
_event_totals = getattr(_common, "event_totals", None)
_normalise_contract = getattr(_common, "normalise_timestamp", None)
_series_id = getattr(_common, "series_id", None)
_ResultBase = getattr(_common, "Result", None)
if not isinstance(_ResultBase, type):
    _ResultBase = object


def _make_index_result() -> type:
    """Build the verb result class, inheriting the contract ``Result`` if it
    is a compatible type. The fallback mirrors its public shape exactly."""

    try:

        @dataclass
        class ResultImpl(_ResultBase):  # type: ignore[misc,valid-type]
            value: Any = None
            valid: bool = True
            issues: list[str] = field(default_factory=list)
            notes: list[str] = field(default_factory=list)
            totals: dict[str, Any] = field(default_factory=dict)

    except Exception:  # pragma: no cover - defensive against contract shape

        @dataclass
        class ResultImpl:  # type: ignore[no-redef]
            value: Any = None
            valid: bool = True
            issues: list[str] = field(default_factory=list)
            notes: list[str] = field(default_factory=list)
            totals: dict[str, Any] = field(default_factory=dict)

    def as_dict(self: Any) -> dict[str, Any]:
        return {
            "value": copy.deepcopy(self.value),
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": copy.deepcopy(self.totals),
        }

    def __len__(self: Any) -> int:
        try:
            return len(self.value)
        except TypeError:
            return 0

    def __iter__(self: Any):  # type: ignore[no-untyped-def]
        return iter(self.value) if isinstance(self.value, (list, tuple)) else iter(())

    ResultImpl.as_dict = as_dict  # type: ignore[attr-defined]
    ResultImpl.__len__ = __len__  # type: ignore[attr-defined]
    ResultImpl.__iter__ = __iter__  # type: ignore[attr-defined]
    ResultImpl.__doc__ = (
        "Deterministic verb result derived from the shared ``Result`` contract. "
        "``value`` carries the payload (index document, entry list or stored "
        "path); ``issues``, ``notes`` and ``totals`` mirror the contract. "
        "``__len__``/``__iter__`` delegate to a list/tuple value."
    )
    return ResultImpl


IndexResult = _make_index_result()


__all__ = [
    "DEFAULT_QUERY_LIMIT",
    "INDEX_SCHEMA",
    "IndexResult",
    "MAX_INDEX_BYTES",
    "MAX_QUERY_LIMIT",
    "SeriesLimitError",
    "ValidationError",
    "build_series_index",
    "canonical_index_bytes",
    "query_series_index",
    "read_index",
    "write_index",
]

INDEX_SCHEMA = "series-index/v1"
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 1000
MAX_ISSUES = 100
MAX_NOTES = 16
MAX_PROVENANCE = 256
MAX_TEXT_CHARS = 512
MAX_KEY_CHARS = 256
MAX_DEPTH = 8
_COERCE_BYTES = 4 * MAX_INDEX_BYTES

_META_KEYS = frozenset(
    {
        "provenance",
        "source_system",
        "system",
        "source",
        "origin",
        "timestamp",
        "time",
        "ts",
        "datetime",
        "observed_at",
        "native_id",
        "id",
        "event_id",
        "uid",
        "payload",
        "data",
        "record",
        "event",
    }
)
_PROVENANCE_KEYS = ("provenance", "source_system", "system", "source", "origin")
# Keys *inside* a declared provenance mapping. This is the same non-person
# allowlist as ``series_catalog._PROVENANCE_KEYS`` (debug-01 #7): only these
# fields are ever read from a provenance mapping. Exact membership also drops
# padded, case-aliased and zero-width spellings of person/account keys.
_PROVENANCE_FIELDS = frozenset(
    {
        "system",
        "source",
        "source_name",
        "channel",
        "provider",
        "parser",
        "origin",
        "data_type",
    }
)
_PROVENANCE_DECLARATION_KEYS = frozenset(_PROVENANCE_KEYS) | _PROVENANCE_FIELDS
_TIMESTAMP_KEYS = ("timestamp", "time", "ts", "datetime", "observed_at")
_NATIVE_ID_KEYS = ("native_id", "id", "event_id", "uid")
_PAYLOAD_KEYS = ("payload", "data", "record", "event")
_DOC_KEYS = frozenset({"schema", "series", "totals"})
_ENTRY_KEYS = frozenset(
    {"series_id", "signature", "provenance", "first_seen", "last_seen", "event_count"}
)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _limit_error(kind: str, value: int, limit: int, detail: str = "") -> None:
    """Raise the shared limit error (its constructor signature is not pinned)."""

    message = f"{kind} limit exceeded: {value} > {limit}"
    if detail:
        message = f"{message} ({detail})"
    try:
        raise SeriesLimitError(message)  # type: ignore[misc]
    except TypeError:  # pragma: no cover - depends on the shared constructor
        raise SeriesLimitError(kind, value, limit, detail) from None  # type: ignore[misc]


def _issue(issues: list[str], text: str) -> None:
    if len(issues) < MAX_ISSUES:
        issues.append(text)


def _note(notes: list[str], text: str) -> None:
    if text not in notes and len(notes) < MAX_NOTES:
        notes.append(text)


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def _safe_text(value: Any, limit: int) -> str:
    """Stable text view of a caller object; malformed objects cannot escape."""

    try:
        return str(value)[:limit]
    except Exception:  # malformed caller object with a broken __str__/__repr__
        return f"<unserialisable:{type(value).__name__}>"[:limit]


def _json_safe(value: Any, depth: int = 0) -> Any:
    """Return a bounded, JSON-serialisable copy of ``value``."""

    if depth > MAX_DEPTH:
        return "<depth-limit>"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= 2**63 - 1 else str(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value[:MAX_TEXT_CHARS]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()[: MAX_TEXT_CHARS * 2]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        keyed = [(_safe_text(key, MAX_KEY_CHARS), item) for key, item in value.items()]
        keyed.sort(key=lambda pair: pair[0])
        return {name: _json_safe(item, depth + 1) for name, item in keyed}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        if isinstance(value, (set, frozenset)):
            # Set iteration order is hash-randomised. Sorting by the canonical
            # form keeps the signature - and therefore the whole index - byte
            # identical across rebuilds and across separate processes.
            items.sort(key=lambda item: _canonical_bytes(_json_safe(item)))
        return [_json_safe(item, depth + 1) for item in items]
    return _safe_text(value, MAX_TEXT_CHARS)


def _filtered_provenance(value: Any) -> Any:
    """Project a provenance declaration onto the catalog's non-person fields.

    Every mapping anywhere in the declaration - nested mappings and items of
    lists/sets included - is read only through ``_PROVENANCE_FIELDS``. Person and
    account fields (including padded, aliased and zero-width spellings) are
    neither emitted into the index nor used to compute a signature.
    """

    if isinstance(value, Mapping):
        projected: dict[str, Any] = {}
        for key, item in value.items():
            name = _safe_text(key, MAX_KEY_CHARS)
            if name in _PROVENANCE_FIELDS:
                projected[name] = _filtered_provenance(item)
        return {name: projected[name] for name in sorted(projected)}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_filtered_provenance(item) for item in value]
        if isinstance(value, (set, frozenset)):
            items.sort(key=lambda item: _canonical_bytes(_json_safe(item)))
        return items
    return value


def _first_field(event: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in event and event[key] not in (None, ""):
            return event[key]
    return None


def _normalise_timestamp(value: Any) -> str | None:
    """Normalise a supported timestamp to UTC ISO-8601 (``None`` if unusable)."""

    if value is None or isinstance(value, bool) or value == "":
        return None
    if _normalise_contract is not None:
        try:
            return _normalise_contract(value) or None
        except (ValidationError, TypeError, ValueError):
            return None
    moment: datetime | None = None
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, (int, float)):
        try:
            moment = datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            try:
                moment = datetime.combine(
                    date.fromisoformat(text), time.min, tzinfo=timezone.utc
                )
            except ValueError:
                return None
    else:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


def _provenance_text(value: Any) -> str | None:
    """Return a stable, bounded text view of a declared provenance value.

    A mapping is never stringified wholesale: nested person/account fields are
    projected out first with the catalog's non-person provenance allowlist.
    """

    if isinstance(value, bool) or value is None:
        return None
    projected = _filtered_provenance(value)
    if isinstance(projected, (Mapping, list, tuple, set, frozenset)):
        return _canonical_bytes(_json_safe(projected)).decode("utf-8")[:MAX_TEXT_CHARS]
    return _safe_text(projected, MAX_TEXT_CHARS)


def _normalise_event(event: Any, issues: list[str], index: int) -> dict[str, Any] | None:
    """Extract payload, provenance, timestamp and native id from one event."""

    if not isinstance(event, Mapping):
        _issue(issues, f"event[{index}]: reason=field_type_invalid detail=event")
        return None

    source: Mapping[str, Any] = event
    for key in _PAYLOAD_KEYS:
        if isinstance(event.get(key), Mapping):
            source = event[key]
            break

    payload: dict[str, Any] = {}
    for key, value in source.items():
        name = _safe_text(key, MAX_KEY_CHARS)
        if name in _META_KEYS and source is event:
            continue
        payload[name] = _json_safe(value)

    provenance = _provenance_text(
        _filtered_provenance(_first_field(event, _PROVENANCE_DECLARATION_KEYS))
    )
    timestamp = _normalise_timestamp(_first_field(event, _TIMESTAMP_KEYS))
    native_value = _first_field(event, _NATIVE_ID_KEYS)
    native_id = (
        _safe_text(native_value, MAX_TEXT_CHARS)
        if isinstance(native_value, (str, int)) and not isinstance(native_value, bool)
        else None
    )
    return {
        "payload": payload,
        "provenance": provenance,
        "timestamp": timestamp,
        "native_id": native_id,
    }


def _local_coerce(payload: Any) -> tuple[list[Any], int, bool]:
    """Bounded fallback coercion for list/dict/JSON inputs."""

    raw = payload
    if isinstance(raw, (bytes, bytearray, memoryview)):
        data = bytes(raw)
        if len(data) > _COERCE_BYTES:
            _limit_error("bytes", len(data), _COERCE_BYTES, "events")
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeError, ValueError):
            raise ValidationError("events: reason=json_invalid") from None
    elif isinstance(raw, str):
        if len(raw.encode("utf-8")) > _COERCE_BYTES:
            _limit_error("bytes", len(raw.encode("utf-8")), _COERCE_BYTES, "events")
        try:
            raw = json.loads(raw)
        except ValueError:
            raise ValidationError("events: reason=json_invalid") from None

    if isinstance(raw, Mapping) and "events" in raw:
        raw = raw["events"]
    if isinstance(raw, (str, bytes, bytearray, memoryview)) or not isinstance(
        raw, (list, tuple)
    ):
        raise TypeError("events must be a sequence or a mapping with 'events'")

    events = list(raw)
    truncated = len(events) > MAX_EVENTS
    if truncated:
        events = events[:MAX_EVENTS]
    return events, 0, truncated


def _coerce(payload: Any, issues: list[str], notes: list[str]) -> tuple[list[Any], int, bool]:
    """Coerce input through the contract when available, then normalise."""

    if _coerce_events is None:
        events, skipped, truncated = _local_coerce(payload)
    else:
        try:
            coerced = _coerce_events(payload)
        except (TypeError, ValidationError):
            raise
        except Exception as exc:  # pragma: no cover - defensive around a shared helper
            raise ValidationError(f"coerce_events failed: {exc}") from exc

        if isinstance(coerced, (list, tuple)):
            events = list(coerced)
        elif isinstance(coerced, Mapping) and "events" in coerced:
            events = list(coerced["events"])
        elif hasattr(coerced, "events"):
            events = list(coerced.events)
        else:
            raise TypeError("coerce_events did not return canonical event records")

        skipped = 0
        truncated = len(events) > MAX_EVENTS
        if _event_totals is not None:
            try:
                totals = _event_totals(payload)
            except Exception:  # pragma: no cover - defensive around a shared helper
                totals = None
            if isinstance(totals, Mapping):
                skipped = int(totals.get("skipped", 0) or 0)
                truncated = truncated or bool(totals.get("truncated", False))
        if len(events) > MAX_EVENTS:
            events = events[:MAX_EVENTS]

    if truncated:
        _note(notes, f"events truncated to {MAX_EVENTS} records")
    return events, skipped, truncated


def _signature(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _stable_series_id(signature: str, records: list[dict[str, Any]]) -> str:
    """Use the contract's order-independent series key when available."""

    descriptor = {"signature": signature}
    if _series_id is not None:
        try:
            candidate = _series_id(records)
        except Exception:  # pragma: no cover - defensive against contract shape
            candidate = None
        if isinstance(candidate, str) and candidate:
            return candidate
    return hashlib.sha256(_canonical_bytes(descriptor)).hexdigest()


def _validate_document(document: Any) -> dict[str, Any]:
    """Validate a parsed index document and return it unchanged."""

    if not isinstance(document, Mapping):
        raise ValidationError("index: reason=document_type_invalid")
    if set(document) != _DOC_KEYS:
        raise ValidationError("index: reason=document_fields_invalid")
    if document.get("schema") != INDEX_SCHEMA:
        raise ValidationError("index: reason=schema_invalid")

    series = document.get("series")
    if not isinstance(series, list):
        raise ValidationError("index: reason=series_type_invalid")
    if len(series) > MAX_SERIES:
        _limit_error("series", len(series), MAX_SERIES, "index")

    seen: set[str] = set()
    for position, entry in enumerate(series):
        label = f"series[{position}]"
        if not isinstance(entry, Mapping) or set(entry) != _ENTRY_KEYS:
            raise ValidationError(f"{label}: reason=entry_fields_invalid")
        for key in ("series_id", "signature"):
            if not isinstance(entry[key], str) or not entry[key]:
                raise ValidationError(f"{label}: reason={key}_invalid")
        if entry["series_id"] in seen:
            raise ValidationError(f"{label}: reason=duplicate_series_id")
        seen.add(entry["series_id"])
        provenance = entry["provenance"]
        if not isinstance(provenance, list) or len(provenance) > MAX_PROVENANCE:
            raise ValidationError(f"{label}: reason=provenance_invalid")
        if any(not isinstance(item, str) for item in provenance):
            raise ValidationError(f"{label}: reason=provenance_invalid")
        normalised_seen: list[str | None] = []
        for key in ("first_seen", "last_seen"):
            declared = entry[key]
            normalised = (
                _normalise_timestamp(declared)
                if isinstance(declared, str)
                else None
            )
            if declared is not None and normalised is None:
                raise ValidationError(f"{label}: reason={key}_invalid")
            normalised_seen.append(normalised)
        first, last = normalised_seen
        if first is not None and last is not None and first > last:
            raise ValidationError(f"{label}: reason=timestamp_order_invalid")
        count = entry["event_count"]
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValidationError(f"{label}: reason=event_count_invalid")

    totals = document.get("totals")
    if not isinstance(totals, Mapping) or set(totals) != {"events", "series", "skipped", "truncated"}:
        raise ValidationError("index: reason=totals_fields_invalid")
    for key in ("events", "series", "skipped"):
        value = totals[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"totals[{key}]: reason=total_invalid")
    if not isinstance(totals["truncated"], bool):
        raise ValidationError("totals[truncated]: reason=total_invalid")
    return dict(document)


def _coerce_document(index: Any) -> dict[str, Any]:
    """Accept a built document, a verb result, JSON text or JSON bytes."""

    if isinstance(index, IndexResult):
        index = index.value
    if isinstance(index, (bytes, bytearray, memoryview)):
        try:
            index = json.loads(bytes(index).decode("utf-8"))
        except (UnicodeError, ValueError):
            raise ValidationError("index: reason=json_invalid") from None
    elif isinstance(index, str):
        try:
            index = json.loads(index)
        except ValueError:
            raise ValidationError("index: reason=json_invalid") from None
    return _validate_document(index)


def canonical_index_bytes(document: Any) -> bytes:
    """Serialise a validated document to deterministic, bounded UTF-8 bytes."""

    validated = _coerce_document(document)
    ordered = {
        "schema": INDEX_SCHEMA,
        "series": sorted(validated["series"], key=lambda item: item["series_id"]),
        "totals": validated["totals"],
    }
    payload = _canonical_bytes(ordered)
    if len(payload) > MAX_INDEX_BYTES:
        _limit_error("index_bytes", len(payload), MAX_INDEX_BYTES, "index")
    return payload


def _safe_path(directory: Any, path: Any) -> Path:
    """Resolve ``path`` inside the caller-supplied ``directory``."""

    if not isinstance(directory, (str, os.PathLike)) or not isinstance(path, (str, os.PathLike)):
        raise TypeError("directory and path must be path-like")
    if not str(directory) or not str(path):
        raise ValidationError("index: reason=path_empty")
    if "\x00" in os.fspath(directory) or "\x00" in os.fspath(path):
        # POSIX resolve() rejects NUL below, Windows' does not and the byte
        # would only fail later in os.replace with a bare ValueError.
        raise ValidationError("index: reason=path_invalid detail=embedded null byte")
    try:
        base = Path(directory).expanduser().resolve()
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            candidate = base / candidate
        resolved = candidate.resolve()
    except (ValueError, OSError, RuntimeError) as exc:
        # Embedded NUL bytes, symlink loops and similar hostile paths must fail
        # closed with the documented ValidationError, not a raw OS exception.
        raise ValidationError(f"index: reason=path_invalid detail={_safe_text(exc, MAX_TEXT_CHARS)}") from None
    if resolved == base or base not in resolved.parents:
        raise ValidationError("index: reason=path_outside_directory")
    return resolved


def _path_has_symlink(directory: Any, path: Any) -> bool:
    """Return whether any path component up to ``directory`` is a symlink."""

    raw_base = Path(directory).expanduser()
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = raw_base / candidate
    stop = (raw_base, raw_base.resolve())
    for part in (candidate, *candidate.parents):
        if part in stop:
            break
        try:
            if part.is_symlink():
                return True
        except OSError:  # pragma: no cover - hostile or broken path component
            break
    return False


# ---------------------------------------------------------------------------
# Public verbs
# ---------------------------------------------------------------------------


def build_series_index(events: Any) -> IndexResult:
    """Build a deterministic sidecar index from operator-supplied events.

    Logically identical payloads are grouped into one series regardless of
    input order; provenance is kept as a separate sorted list of systems.
    The returned ``IndexResult.value`` is a JSON-ready document whose
    ``json.dumps(sort_keys=True)`` form is byte-identical on every rebuild.
    """

    issues: list[str] = []
    notes: list[str] = []
    raw_events, skipped, truncated = _coerce(events, issues, notes)

    groups: dict[str, dict[str, Any]] = {}
    for position, raw_event in enumerate(raw_events):
        try:
            record = _normalise_event(raw_event, issues, position)
        except Exception:
            # A hostile mapping (broken __str__, cyclic values, ...) is malformed
            # data: count it as skipped instead of aborting the whole batch.
            record = None
            _issue(issues, f"event[{position}]: reason=normalisation_failed")
        if record is None:
            skipped += 1
            continue
        signature = _signature(record["payload"])
        group = groups.get(signature)
        if group is None:
            if len(groups) >= MAX_SERIES:
                _note(notes, f"series capped at {MAX_SERIES} entries")
                truncated = True
                break
            group = {
                "signature": signature,
                "series_id": "",
                "provenance": set(),
                "first_seen": None,
                "last_seen": None,
                "event_count": 0,
                "payloads": [],
            }
            groups[signature] = group
        # The stable id comes from the normalised payload only: provenance and
        # native ids are attribution, not content identity, and must not change
        # the identity of a series that carries the same content.
        group["payloads"].append(record["payload"])
        group["event_count"] += 1
        if record["provenance"] is not None:
            if len(group["provenance"]) < MAX_PROVENANCE:
                group["provenance"].add(record["provenance"])
            else:
                _note(notes, "provenance list capped")
        timestamp = record["timestamp"]
        if timestamp is not None:
            if group["first_seen"] is None or timestamp < group["first_seen"]:
                group["first_seen"] = timestamp
            if group["last_seen"] is None or timestamp > group["last_seen"]:
                group["last_seen"] = timestamp

    entries = [
        {
            "series_id": _stable_series_id(group["signature"], group["payloads"]),
            "signature": group["signature"],
            "provenance": sorted(group["provenance"]),
            "first_seen": group["first_seen"],
            "last_seen": group["last_seen"],
            "event_count": group["event_count"],
        }
        for group in groups.values()
    ]
    entries.sort(key=lambda item: item["series_id"])
    document = {
        "schema": INDEX_SCHEMA,
        "series": entries,
        "totals": {
            "events": len(raw_events),
            "series": len(entries),
            "skipped": skipped,
            "truncated": bool(truncated),
        },
    }
    canonical_index_bytes(document)  # enforce the shared byte bound early
    return IndexResult(
        value=document,
        valid=not issues,
        issues=issues,
        notes=notes,
        totals=copy.deepcopy(document["totals"]),
    )


def query_series_index(
    index: Any,
    *,
    signature: str | None = None,
    provenance: str | list[str] | tuple[str, ...] | None = None,
    since: Any = None,
    until: Any = None,
    limit: int = DEFAULT_QUERY_LIMIT,
) -> IndexResult:
    """Return matching index entries, sorted by ``series_id`` and bounded.

    ``signature`` is an exact match. ``provenance`` matches a series carrying
    any of the supplied systems. ``since``/``until`` accept ISO text, epoch
    numbers or ``datetime`` values and keep series whose observed range
    overlaps the window; undated series are excluded when a time filter is
    used. ``limit`` is clamped to ``MAX_QUERY_LIMIT`` and must be a positive
    integer.
    """

    document = _coerce_document(index)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("query: reason=limit_invalid")
    if signature is not None and not isinstance(signature, str):
        raise ValidationError("query: reason=signature_invalid")
    effective_limit = min(limit, MAX_QUERY_LIMIT)

    wanted_provenance: set[str] | None = None
    if provenance is not None:
        if isinstance(provenance, str):
            wanted_provenance = {provenance}
        elif isinstance(provenance, (list, tuple)) and all(
            isinstance(item, str) for item in provenance
        ):
            wanted_provenance = set(provenance)
        else:
            raise ValidationError("query: reason=provenance_invalid")

    start = _normalise_timestamp(since) if since is not None else None
    end = _normalise_timestamp(until) if until is not None else None
    if since is not None and start is None:
        raise ValidationError("query: reason=since_invalid")
    if until is not None and end is None:
        raise ValidationError("query: reason=until_invalid")
    if start is not None and end is not None and start > end:
        raise ValidationError("query: reason=window_invalid")

    selected: list[dict[str, Any]] = []
    for entry in document["series"]:
        if signature is not None and entry["signature"] != signature:
            continue
        if wanted_provenance is not None and not wanted_provenance.intersection(
            entry["provenance"]
        ):
            continue
        if start is not None or end is not None:
            # Compare canonical UTC strings: a hand-written index may declare a
            # valid but non-canonical form (e.g. "+00:00" instead of "Z"), which
            # must not be compared lexicographically with the normalized window.
            first = (
                _normalise_timestamp(entry["first_seen"])
                if entry["first_seen"] is not None
                else None
            )
            last = (
                _normalise_timestamp(entry["last_seen"])
                if entry["last_seen"] is not None
                else None
            )
            if first is None or last is None:
                continue
            if start is not None and last < start:
                continue
            if end is not None and first > end:
                continue
        selected.append(copy.deepcopy(entry))

    selected.sort(key=lambda item: item["series_id"])
    returned = selected[:effective_limit]
    return IndexResult(
        value=returned,
        valid=True,
        issues=[],
        notes=[],
        totals={
            "matched": len(selected),
            "returned": len(returned),
            "limit": effective_limit,
            "series": document["totals"]["series"],
        },
    )


def write_index(index: Any, path: Any, directory: Any) -> IndexResult:
    """Atomically persist ``index`` at ``path`` inside ``directory``.

    ``directory`` is the operator-supplied containment root. The target is
    written through a temporary file in the same directory and promoted with
    ``os.replace``; a path resolving outside the directory is refused.
    """

    payload = canonical_index_bytes(index)
    target = _safe_path(directory, path)
    base = target.parent
    base.mkdir(parents=True, exist_ok=True)

    descriptor, temporary = tempfile.mkstemp(
        dir=base, prefix=".series-index-", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise

    return IndexResult(
        value=str(target),
        valid=True,
        issues=[],
        notes=[],
        totals={
            "bytes": len(payload),
            "series": len(_validate_document(_coerce_document(index))["series"]),
        },
    )


def read_index(path: Any, directory: Any) -> IndexResult:
    """Read and validate a persisted sidecar index inside ``directory``.

    Files larger than ``MAX_INDEX_BYTES``, non-UTF-8 data, invalid JSON and
    documents that do not match the index schema raise ``ValidationError``.
    """

    # `_safe_path` resolves symlinks, so checking `target.is_symlink()` there
    # would be dead code: inspect the unresolved path components instead.
    if _path_has_symlink(directory, path):
        raise ValidationError("index: reason=path_symlink")
    target = _safe_path(directory, path)
    if not target.is_file():
        raise ValidationError("index: reason=file_missing")

    size = target.stat().st_size
    if size > MAX_INDEX_BYTES:
        _limit_error("index_bytes", size, MAX_INDEX_BYTES, "index")
    try:
        raw = target.read_bytes()
    except OSError:
        raise ValidationError("index: reason=file_unreadable") from None
    if len(raw) > MAX_INDEX_BYTES:
        _limit_error("index_bytes", len(raw), MAX_INDEX_BYTES, "index")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise ValidationError("index: reason=json_invalid") from None

    validated = _validate_document(document)
    # Re-serialisation must stay within the same bound (guards against malformed
    # documents whose text form is small but canonical form is not).
    canonical_size = len(_canonical_bytes(validated))
    if canonical_size > MAX_INDEX_BYTES:
        _limit_error("index_bytes", canonical_size, MAX_INDEX_BYTES, "index")
    return IndexResult(
        value=validated,
        valid=True,
        issues=[],
        notes=[],
        totals={"bytes": len(raw), "series": len(validated["series"])},
    )
