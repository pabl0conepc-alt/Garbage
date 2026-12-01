"""Offline series inventory and catalogue (ETAPA 003 / T002).

This module closes the *inventariar* capability for anomaly/time series.  It
groups imported, already-in-memory events into stable, deduplicated series
while keeping every provenance system in its own entry.  It is deliberately
pure: standard library only, no network, no subprocess, no file or database
write, no execution of caller-supplied bytes and no mutation of the input.

Design rules
------------
* Only an explicit allowlist of non-person fields is read (time, native event
  identifier, provenance, kind and raw content).  Person/account fields are
  never consulted and never copied into the result.
* Input order never affects a ``series_id`` or the catalog JSON: every emitted
  list is sorted by a deterministic value and no source index is retained.
* Events without a usable timestamp are counted and listed in a separate
  ``undated`` section.  They are never fused into a dated series, and they
  never inherit a timestamp from another event.
* Duplicate native identifiers and duplicate raw contents are reported as
  issues and structured duplicates.  No event is silently discarded; only the
  identity of a series is computed over deduplicated representatives.
* Provenance is part of the grouping key.  Two otherwise identical events
  from different declared systems stay in separate catalogue entries.

During staged integration the shared ``series_common`` module may not be on
disk yet.  The imports below bind to the documented contract when it is
present and fall back to minimal local equivalents otherwise, so this module
can be tested in isolation without weakening the contract once it lands.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Mapping

__all__ = [
    "CATALOG_VERSION",
    "MAX_EVENTS",
    "MAX_INDEX_BYTES",
    "MAX_SERIES",
    "MAX_TEXT",
    "SeriesCatalog",
    "SeriesLimitError",
    "ValidationError",
    "as_contract_result",
    "catalog_series",
    "inventory_series",
]

# ---------------------------------------------------------------------------
# Shared contract bindings (series_common).
# ---------------------------------------------------------------------------

try:  # pragma: no cover - branch depends on staged integration timing
    from . import series_common as _common
except ImportError:  # pragma: no cover
    _common = None

MAX_EVENTS = getattr(_common, "MAX_EVENTS", 20000)
MAX_SERIES = getattr(_common, "MAX_SERIES", 500)
MAX_TEXT = getattr(_common, "MAX_TEXT", 100000)
MAX_INDEX_BYTES = getattr(_common, "MAX_INDEX_BYTES", 10485760)

_COERCE_EVENTS = getattr(_common, "coerce_events", None)
_NORMALISE_TIMESTAMP = getattr(_common, "normalise_timestamp", None)
_CONTRACT_SERIES_ID = getattr(_common, "series_id", None)
_CONTRACT_SERIES_KEY = getattr(_common, "series_key", None)
_CONTRACT_ISSUE = getattr(_common, "issue", None)
_CONTRACT_RESULT = getattr(_common, "Result", None)
_CONTRACT_VALIDATION_ERROR = getattr(_common, "ValidationError", None)
_CONTRACT_LIMIT_ERROR = getattr(_common, "SeriesLimitError", None)


class ValidationError(ValueError):
    """Fallback for ``series_common.ValidationError`` before integration."""


class SeriesLimitError(ValidationError):
    """Fallback for ``series_common.SeriesLimitError`` before integration."""


if _CONTRACT_VALIDATION_ERROR is not None:  # pragma: no cover
    ValidationError = _CONTRACT_VALIDATION_ERROR  # type: ignore[misc]
if _CONTRACT_LIMIT_ERROR is not None:  # pragma: no cover
    SeriesLimitError = _CONTRACT_LIMIT_ERROR  # type: ignore[misc]


CATALOG_VERSION = 1
_LIST_CAP = 100

# Allowlists: these are the *only* keys this module reads.
_TIME_KEYS = (
    "timestamp", "@timestamp", "time", "datetime", "date", "ts",
    "Timestamp", "DateTime", "Time", "realtime",
)
_ID_KEYS = ("event_id", "native_id", "record_id", "id", "guid", "uuid")
_PROVENANCE_KEYS = (
    "system", "source", "source_name", "channel", "provider", "parser",
    "origin", "data_type",
)
_KIND_KEYS = ("kind", "type", "category", "event_type", "data_type", "source", "channel", "parser")
_CONTENT_KEYS = ("raw", "raw_content", "message", "data", "body", "payload", "content", "text", "value")

# ---------------------------------------------------------------------------
# Small deterministic helpers and pre-integration fallbacks.
# ---------------------------------------------------------------------------


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in sorted(value.items(), key=lambda row: str(row[0]))}
    if isinstance(value, (set, frozenset)):
        # Sets iterate in hash-seed order: sort by canonical text so content
        # hashes and series ids stay identical across processes.
        return [_jsonable(item) for item in sorted(value, key=lambda item: _canonical_text(item))]
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _canonical_text(value: Any) -> str:
    return json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _digest(value: Any) -> str:
    """Stable SHA-256 over a canonical JSON projection."""
    return hashlib.sha256(_canonical_text(value).encode("utf-8")).hexdigest()


def _safe_text(value: Any, limit: int = MAX_TEXT) -> str:
    """Bounded text for an allowlisted field, without interpreting it."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value).hex()
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, Mapping) or isinstance(value, (list, tuple, set, frozenset)):
        text = _canonical_text(value)
    else:
        text = str(value)
    text = text.strip()
    return text[:limit] if limit > 0 else ""


def _first(event: Mapping[str, Any], keys: tuple[str, ...]) -> Any | None:
    """First declared, non-empty allowlisted field (no guessing)."""
    for key in keys:
        if key in event:
            value = event[key]
            if value is not None and value != "":
                return value
    return None


def _coded(code: str, subject: str, message: str) -> str:
    """Build a contract-shaped ``CODE: detail`` issue or note string."""
    detail = f"{subject}: {message}" if subject else message
    if _CONTRACT_ISSUE is not None:
        try:
            return str(_CONTRACT_ISSUE(code, detail[:MAX_TEXT]))
        except (TypeError, ValueError):  # pragma: no cover - defensive
            pass
    return f"{code}: {detail}"[:MAX_TEXT]


def _issue(code: str, subject: str, message: str, *, severity: str = "warning") -> str:
    # ``severity`` is informational here; the shared contract stores codes as
    # plain strings, so the detail keeps the subject and explanation together.
    return _coded(code, subject, f"[{severity}] {message}")


def _note(code: str, subject: str, message: str) -> str:
    return _coded(code, subject, message)


def _sort_records(records: list[dict[str, Any]], keys: tuple[str, ...]) -> list[dict[str, Any]]:
    return sorted(records, key=lambda row: tuple(_safe_text(row.get(key), 200) for key in keys))


def _raise_limit(kind: str, value: int, limit: int, detail: str = "") -> None:
    message = f"{kind} limit exceeded: {value} > {limit}"
    if detail:
        message = f"{message} ({detail})"
    try:  # the shared exception signature is not part of the contract
        raise SeriesLimitError(message)
    except TypeError:  # pragma: no cover - depends on the shared constructor
        raise SeriesLimitError(kind, value, limit, detail) from None


def _fallback_normalise_timestamp(value: Any) -> str:
    """Minimal contract-equivalent normaliser, used only before integration."""
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    elif isinstance(value, bool) or value is None:
        raise ValueError("timestamp is not a date/time value")
    elif isinstance(value, (int, float)):
        moment = datetime.fromtimestamp(float(value), timezone.utc)
    else:
        text = str(value).strip()
        if not text:
            raise ValueError("timestamp is empty")
        if text[-1:] in ("Z", "z"):
            text = text[:-1] + "+00:00"
        moment = datetime.fromisoformat(text)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat()


def _normalise_timestamp(value: Any) -> str:
    if _NORMALISE_TIMESTAMP is not None:
        return str(_NORMALISE_TIMESTAMP(value))
    return _fallback_normalise_timestamp(value)


def _fallback_coerce_events(value: Any) -> list[dict[str, Any]]:
    """Contract-shaped coercion used only while ``series_common`` is absent."""
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        text = value if isinstance(value, str) else bytes(value).decode("utf-8", "replace")
        text = text.strip()
        if not text:
            return []
        try:
            return _fallback_coerce_events(json.loads(text))
        except ValueError:
            records: list[dict[str, Any]] = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, Mapping):
                    records.append(dict(item))
                if len(records) >= MAX_EVENTS:
                    break
            return records

    if isinstance(value, Mapping):
        for key in ("events", "records", "objects", "results", "items", "data"):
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

    raise TypeError("events must be a mapping, a sequence of mappings or JSON text/bytes")


def _unwrap_events(value: Any) -> list[Any]:
    """Accept a plain list or a Result-like wrapper from coerce_events."""
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, Mapping):
        for key in ("events", "records", "canonical", "data"):
            nested = value.get(key)
            if isinstance(nested, (list, tuple)):
                return list(nested)
        events_attr = getattr(value, "events", None)
        if isinstance(events_attr, (list, tuple)):
            return list(events_attr)
        return []
    events_attr = getattr(value, "events", None)
    if isinstance(events_attr, (list, tuple)):
        return list(events_attr)
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        try:
            return _unwrap_events(as_dict())
        except Exception:
            pass
    return []


def _source_size(value: Any) -> int:
    """Best-effort count of source entries, used for skipped/truncated totals."""
    if isinstance(value, (list, tuple)):
        return len(value)
    if isinstance(value, Mapping):
        for key in ("events", "records", "objects", "results", "items", "data"):
            nested = value.get(key)
            if isinstance(nested, (list, tuple)):
                return len(nested)
            if isinstance(nested, (str, bytes, bytearray, memoryview)):
                # A wrapper may carry JSON text/bytes; count its entries so
                # truncation above MAX_EVENTS is still reported.
                return _source_size(nested)
        return 1
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        text = value if isinstance(value, str) else bytes(value).decode("utf-8", "replace")
        try:
            parsed = json.loads(text)
        except ValueError:
            # JSON Lines: mirror coerce_events' input_entries (every non-empty
            # line counts, including malformed ones that become issues).
            return sum(1 for line in text.splitlines() if line.strip())
        return _source_size(parsed)
    return 0


def _coerce_events(value: Any) -> tuple[list[dict[str, Any]], int, bool]:
    """Return ``(events, skipped, truncated)`` without touching the caller."""
    if _COERCE_EVENTS is None:
        raw_events = _fallback_coerce_events(value)
    else:
        try:
            coerced = _COERCE_EVENTS(value)
        except (TypeError, ValidationError):
            raise
        except Exception as exc:  # pragma: no cover - defensive around a shared helper
            raise ValidationError(f"coerce_events failed: {exc}") from exc
        raw_events = _unwrap_events(coerced)
        if not raw_events and coerced not in (None, [], (), {}):
            raise TypeError("coerce_events did not return canonical event records")

    events = [dict(item) for item in raw_events if isinstance(item, Mapping)]
    source_size = _source_size(value)
    truncated = source_size > MAX_EVENTS or len(raw_events) > MAX_EVENTS
    if len(events) > MAX_EVENTS:
        events = events[:MAX_EVENTS]
    skipped = max(0, source_size - len(events))
    return events, skipped, truncated


# ---------------------------------------------------------------------------
# Result surface.
# ---------------------------------------------------------------------------


class SeriesCatalog(dict):
    """JSON-ready result with attribute access and :meth:`as_dict`.

    It is a plain ``dict`` subclass, so ``json.dumps(report)`` works directly
    and callers expecting a mapping need no adapter.  The attributes mirror
    the shared ``Result`` vocabulary (``valid``, ``issues``, ``notes``,
    ``totals``) plus the inventory-specific payload.
    """

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def as_dict(self) -> dict[str, Any]:
        """Return a detached, deterministic, JSON-normalised copy."""
        public = {key: value for key, value in self.items() if not str(key).startswith("_")}
        return json.loads(json.dumps(public, sort_keys=True, default=str))

    def to_result(self) -> Any:
        """Convert to ``series_common.Result`` when the contract is loaded."""
        return as_contract_result(self)


def as_contract_result(report: Mapping[str, Any]) -> Any:
    """Best-effort conversion of a report into ``series_common.Result``.

    The shared contract fixes ``valid``, ``issues``, ``notes``, ``totals`` and
    ``as_dict()`` but not the data-slot name, so several spellings are tried
    and the inventory payload is attached afterwards when possible.
    """
    if _CONTRACT_RESULT is None:
        return report
    valid = bool(report.get("valid", True))
    issues = list(report.get("issues", []))
    notes = list(report.get("notes", []))
    totals = dict(report.get("totals", {}))
    data = dict(report)
    base = {"valid": valid, "issues": issues, "notes": notes, "totals": totals}

    result = None
    for extra in ({"data": data}, {"payload": data}, {"result": data}, {}):
        try:
            result = _CONTRACT_RESULT(**dict(base, **extra))
            break
        except TypeError:
            continue
    if result is None:
        try:
            result = _CONTRACT_RESULT(valid, issues, notes, totals)
        except Exception:
            return report
    for key, value in data.items():
        try:
            setattr(result, key, value)
        except Exception:
            setter = getattr(result, "__setitem__", None)
            if setter is not None:
                try:
                    result[key] = value  # type: ignore[index]
                except Exception:
                    pass
    return result


# ---------------------------------------------------------------------------
# Event projection.
# ---------------------------------------------------------------------------


def _content_sha256(event: Mapping[str, Any]) -> str:
    """Hash only declared raw-content fields (canonicalised, key-sorted)."""
    parts: list[tuple[str, str]] = []
    for key in _CONTENT_KEYS:
        if key in event and event[key] not in (None, ""):
            parts.append((key, _safe_text(event[key])))
    if not parts:
        # Exact duplicates of a content-less event are still detectable via
        # the other allowlisted fields; no person field is consulted here.
        for key in _KIND_KEYS:
            if key in event and event[key] not in (None, ""):
                parts.append((key, _safe_text(event[key])))
    return _digest(parts)


def _provenance(event: Mapping[str, Any]) -> dict[str, str]:
    """Read only provenance declarations; never infer an origin."""
    fields: dict[str, str] = {}
    declared = event.get("provenance")
    if isinstance(declared, Mapping):
        # Only the same allowlist used for top-level declarations is read:
        # an arbitrary nested mapping must not carry person fields into the
        # catalog. Undeclared/other keys are ignored, never inferred.
        for key in _PROVENANCE_KEYS:
            if key in declared and declared[key] not in (None, ""):
                fields[f"provenance.{key}"] = _safe_text(declared[key], 240)
    elif declared not in (None, ""):
        fields["provenance"] = _safe_text(declared, 240)
    for key in _PROVENANCE_KEYS:
        if key in event and event[key] not in (None, ""):
            fields[key] = _safe_text(event[key], 240)
    return dict(sorted(fields.items()))


def _project_event(
    event: Mapping[str, Any], issues: list[str]
) -> dict[str, Any]:
    """Build the allowlisted projection used for grouping and identity."""
    raw_time = _first(event, _TIME_KEYS)
    timestamp: str | None = None
    if raw_time is None:
        undated = True
    else:
        try:
            timestamp = _normalise_timestamp(raw_time)
            undated = not bool(timestamp)
        except Exception as exc:  # malformed declared data is reported, never raised
            issues.append(
                _issue("TIMESTAMP_INVALID", _safe_text(raw_time, 120), f"timestamp could not be normalised: {exc}")
            )
            undated = True

    provenance = _provenance(event)
    native = _first(event, _ID_KEYS)
    native_id = _safe_text(native, 240) if native is not None else ""
    signature = _safe_text(_first(event, _KIND_KEYS), 120) or "unknown"
    content = _content_sha256(event)
    projection = {
        "content_sha256": content,
        "native_id": native_id,
        "timestamp": timestamp,
        "provenance": provenance,
        "provenance_id": _digest(provenance) if provenance else "unknown",
        "signature": signature,
        "undated": undated,
        "dated": not undated,
    }
    projection["representative"] = (
        timestamp or "",
        native_id,
        content,
        _digest(
            {
                "content_sha256": content,
                "native_id": native_id,
                "timestamp": timestamp,
                "provenance": provenance,
                "signature": signature,
            }
        ),
    )
    return projection


def _identity_events(members: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Stable, order-independent identity material for one catalogue entry."""
    return _sort_records(
        [
            {
                "content_sha256": row["content_sha256"],
                "native_id": row["native_id"] or None,
                "timestamp": row["timestamp"],
                "provenance": row["provenance"],
                "provenance_id": row["provenance_id"],
                "signature": row["signature"],
                "dated": row["dated"],
            }
            for row in members
        ],
        ("content_sha256", "native_id", "timestamp"),
    )


def _series_key(identity: list[dict[str, Any]]) -> str:
    """Return the shared-contract series key, or a local SHA-256 fallback."""
    for helper in (_CONTRACT_SERIES_KEY, _CONTRACT_SERIES_ID):
        if helper is None:
            continue
        try:
            value = helper(identity)
        except Exception:
            continue
        text = _safe_text(value, 200)
        if text:
            return text
    return _digest(identity)


# ---------------------------------------------------------------------------
# Grouping, deduplication and duplicate reporting.
# ---------------------------------------------------------------------------


def _build_entries(
    groups: dict[tuple[bool, str, str], list[dict[str, Any]]]
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for key in sorted(groups, key=lambda item: (not item[0], item[1], item[2])):
        dated, provenance_id, signature = key
        members = groups[key]

        by_content: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in members:
            by_content[row["content_sha256"]].append(row)
        representatives = [min(group, key=lambda row: row["representative"]) for group in by_content.values()]

        by_native: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in representatives:
            if row["native_id"]:
                by_native[row["native_id"]].append(row)
        unique = [min(group, key=lambda row: row["representative"]) for group in by_native.values()]
        unique.extend(row for row in representatives if not row["native_id"])
        unique.sort(key=lambda row: row["representative"])

        identity = _identity_events(unique)
        series_id = _digest(identity)
        entry_id = series_id
        timestamps = sorted({row["timestamp"] for row in unique if row["timestamp"]})
        native_ids = sorted({row["native_id"] for row in unique if row["native_id"]})[:_LIST_CAP]
        content_hashes = sorted({row["content_sha256"] for row in unique})
        provenance = members[0]["provenance"]
        reason_codes = ["DATED_SERIES" if dated else "UNDATED_ENTRY"]
        if len(by_content) < len(members):
            reason_codes.append("RAW_CONTENT_DEDUPLICATED")
        if any(len(group) > 1 for group in by_native.values()):
            reason_codes.append("NATIVE_ID_DEDUPLICATED")
        entry = {
            "entry_id": entry_id,
            "series_id": series_id if dated else None,
            "dated": dated,
            "kind": "series" if dated else "undated",
            "provenance": provenance,
            "provenance_id": provenance_id,
            "signature": signature,
            "event_count": len(unique),
            "native_ids": native_ids,
            "content_hashes": content_hashes[:_LIST_CAP],
            "timestamps": timestamps[:_LIST_CAP],
            "first_timestamp": timestamps[0] if timestamps else None,
            "last_timestamp": timestamps[-1] if timestamps else None,
            "series_key": _series_key(identity),
            "reason_codes": sorted(set(reason_codes)),
        }
        entry["identity"] = _digest(
            {
                "entry_id": entry_id,
                "provenance": provenance,
                "signature": signature,
                "event_count": len(unique),
                "content_hashes": content_hashes,
            }
        )
        for row in members:
            row["entry_id"] = entry_id
        entries.append(entry)
    return entries


def _report_duplicates(
    projections: list[dict[str, Any]], issues: list[str]
) -> dict[str, Any]:
    """Report duplicates by native id and by raw content without dropping any.

    ``duplicate_events`` counts events beyond the first in each connected
    duplicate cluster. A pair that shares both its native id and its raw
    content is counted once, not once per overlapping group.
    """
    by_native: dict[str, list[int]] = defaultdict(list)
    by_content: dict[str, list[int]] = defaultdict(list)
    for index, row in enumerate(projections):
        if row["native_id"]:
            by_native[row["native_id"]].append(index)
        by_content[row["content_sha256"]].append(index)

    parent = list(range(len(projections)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[max(root_left, root_right)] = min(root_left, root_right)

    duplicate_indices: set[int] = set()

    native_rows: list[dict[str, Any]] = []
    for native_id in sorted(by_native):
        members = by_native[native_id]
        if len(members) < 2:
            continue
        duplicate_indices.update(members)
        for index in members[1:]:
            union(members[0], index)
        rows = [projections[index] for index in members]
        hashes = sorted({row["content_sha256"] for row in rows})
        native_rows.append(
            {
                "native_id": native_id,
                "count": len(members),
                "content_hashes": hashes,
                "entry_ids": sorted({row["entry_id"] for row in rows}),
                "provenance_ids": sorted({row["provenance_id"] for row in rows}),
            }
        )
        issues.append(
            _issue(
                "DUPLICATE_NATIVE_ID",
                native_id,
                f"{len(members)} events declare this native id; sources kept in separate entries",
            )
        )
        if len(hashes) > 1:
            issues.append(
                _issue(
                    "NATIVE_ID_CONFLICT",
                    native_id,
                    f"the same native id carries {len(hashes)} different raw contents",
                )
            )

    content_rows: list[dict[str, Any]] = []
    for content_hash in sorted(by_content):
        members = by_content[content_hash]
        if len(members) < 2:
            continue
        duplicate_indices.update(members)
        for index in members[1:]:
            union(members[0], index)
        rows = [projections[index] for index in members]
        content_rows.append(
            {
                "content_sha256": content_hash,
                "count": len(members),
                "native_ids": sorted({row["native_id"] for row in rows if row["native_id"]}),
                "entry_ids": sorted({row["entry_id"] for row in rows}),
                "provenance_ids": sorted({row["provenance_id"] for row in rows}),
            }
        )
        issues.append(
            _issue(
                "DUPLICATE_RAW_CONTENT",
                content_hash,
                f"{len(members)} events share this raw content; none was discarded",
            )
        )

    clusters: dict[int, int] = defaultdict(int)
    for index in duplicate_indices:
        clusters[find(index)] += 1
    duplicate_events = sum(size - 1 for size in clusters.values() if size > 1)
    return {
        "by_native_id": native_rows,
        "by_raw_content": content_rows,
        "duplicate_events": duplicate_events,
    }


# ---------------------------------------------------------------------------
# Public verb: inventariar.
# ---------------------------------------------------------------------------


def inventory_series(events: Any) -> SeriesCatalog:
    """Build a stable, deduplicated catalogue of imported event series.

    ``events`` may be a list of mappings, a mapping with an ``events`` key,
    JSON text or bytes.  The caller's data is never mutated.  Every emitted
    list is sorted, so two logically identical series supplied in different
    orders produce the same ``series_id`` and the same :meth:`as_dict` output.
    """
    canonical, skipped, truncated = _coerce_events(events)
    issues: list[str] = []
    notes: list[str] = []

    projections = [_project_event(row, issues) for row in canonical]

    groups: dict[tuple[bool, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in projections:
        groups[(row["dated"], row["provenance_id"], row["signature"])].append(row)

    dated_entries = _build_entries({key: rows for key, rows in groups.items() if key[0]})
    undated_entries = _build_entries({key: rows for key, rows in groups.items() if not key[0]})
    dated_entries.sort(key=lambda row: row["entry_id"])
    undated_entries.sort(key=lambda row: row["entry_id"])
    if len(dated_entries) + len(undated_entries) > MAX_SERIES:
        _raise_limit("series", len(dated_entries) + len(undated_entries), MAX_SERIES, "catalog")

    duplicates = _report_duplicates(projections, issues)

    undated_count = sum(1 for row in projections if row["undated"])
    if undated_count:
        notes.append(
            _note("UNDATED_NOT_FUSED", "events", f"{undated_count} undated event(s) counted, never fused into a dated series")
        )
    provenance_ids = sorted({row["provenance_id"] for row in projections})
    if len(provenance_ids) > 1:
        notes.append(
            _note("PROVENANCE_NOT_FUSED", "events", f"{len(provenance_ids)} provenance system(s) kept in separate entries")
        )
    notes.append(_note("DEDUPLICATED_FOR_IDENTITY", "catalog", "identity uses deduplicated representatives; no event is discarded"))
    notes.append(_note("NO_PEOPLE_FIELDS", "events", "only event, time, provenance and raw-content fields are read"))
    if skipped:
        notes.append(_note("EVENTS_SKIPPED", "events", f"{skipped} non-event entry/entries skipped during coercion"))
    if truncated:
        notes.append(_note("INPUT_TRUNCATED", "events", f"input exceeds {MAX_EVENTS} events; counts reflect the coerce bound"))

    catalog = sorted(dated_entries + undated_entries, key=lambda row: row["entry_id"])
    issues = sorted(set(issues))
    notes = sorted(set(notes))
    by_id = {row["series_id"]: row for row in dated_entries if row["series_id"]}

    totals = {
        "events": len(projections),
        "dated_events": sum(1 for row in projections if row["dated"]),
        "undated_events": undated_count,
        "series": len(dated_entries),
        "undated_entries": len(undated_entries),
        "catalog_entries": len(catalog),
        "provenance_systems": len(provenance_ids),
        "duplicate_native_id_groups": len(duplicates["by_native_id"]),
        "duplicate_raw_content_groups": len(duplicates["by_raw_content"]),
        "duplicate_events": duplicates["duplicate_events"],
        "skipped": skipped,
        "issues": len(issues),
        "notes": len(notes),
        "truncated": truncated,
    }
    return SeriesCatalog(
        version=CATALOG_VERSION,
        valid=not issues,
        issues=issues,
        notes=notes,
        totals=totals,
        series=dated_entries,
        undated=undated_entries,
        catalog=catalog,
        by_id=by_id,
        duplicates=duplicates,
        provenance_systems=_unique_provenance(dated_entries + undated_entries),
    )


def _unique_provenance(entries: list[dict[str, Any]]) -> list[dict[str, str]]:
    seen: dict[str, dict[str, str]] = {}
    for row in entries:
        provenance = row["provenance"]
        key = _canonical_text(provenance)
        seen[key] = provenance
    return [seen[key] for key in sorted(seen)]


# Convenient alias for callers that think in terms of "catalogar".
catalog_series = inventory_series
