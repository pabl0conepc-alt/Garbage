"""Offline ingestion, normalisation and analytic-query workbench (G-1076..G-1100).

This module is deliberately self-contained: Python standard library only, no
network, no people data, no services and no changes to the public API, the web
layer or the application database. Every helper operates on caller-supplied
records, files or connections and returns JSON-serialisable reports.

Catalog coverage (catalog area 22):

* G-1076 exact deduplication vs. approximate grouping;
* G-1077 composite dedup keys per dataset type;
* G-1078 external identifier collisions between sources;
* G-1079 nested JSON field queries with depth/item limits;
* G-1080 explicit-timezone time-range filters;
* G-1081 time-window x technical-dimension aggregations;
* G-1082 saved read-only SQL over registered data copies;
* G-1083 mutation blocking for an embedded SQL console;
* G-1084 SQLite query-plan explanations with an optional time budget;
* G-1085 approval-gated on-demand indexes;
* G-1086 estimated cardinality of recurring filter fields;
* G-1087 identifier-aware tokenisation and prefix search;
* G-1088 editable technical synonym dictionary;
* G-1089 regex queries bounded by input size, pattern size and step budget;
* G-1090 small query language for typed event records;
* G-1091 static validation before execution;
* G-1092 result export bundled with query definition and version;
* G-1093 per-dataset quality report;
* G-1094/G-1095 schema snapshots, diffs and drift alerts (never auto-fix);
* G-1096 ingestion cost ledger by parser, file and line count;
* G-1097 memory budget with cooperative cancellation;
* G-1098 small batches with persisted progress;
* G-1099 internal parser contract with input/output limits;
* G-1100 generated field documentation for parsers.

See ``docs/W3_22B.md`` for the design notes and examples.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
import sqlite3
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, time as _time, timedelta, timezone
from pathlib import Path
from typing import Any

try:  # Zone info is local data; keep the module usable without a tz database.
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover - Python >= 3.9 always provides it
    ZoneInfo = None  # type: ignore[assignment]

FORMAT_VERSION = 1

MAX_NESTED_DEPTH = 8
MAX_NESTED_ITEMS = 256
MAX_SQL_ROWS = 200
MAX_EVENT_ITEMS = 512
MAX_FIELDS = 128

MISSING = object()
"""Sentinel returned by :func:`nested_lookup` when a path is absent."""

_UTC = timezone.utc
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TIME_WINDOW_RE = re.compile(r"^(\d+)(s|m|h|d)$")
_SQL_NUMBER_WORDS = frozenset({"and", "or", "not", "in", "like", "between", "is", "null", "select", "from", "where", "group", "order", "by", "as", "on", "join", "limit"})


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


_MUTATION_KEYWORDS = frozenset(
    {
        "insert", "update", "delete", "replace", "create", "drop", "alter",
        "attach", "detach", "vacuum", "reindex", "analyze",
    }
)

def _utc_now() -> str:
    return datetime.now(_UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _bounded_int(value: object, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _records(records: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    result = list(records)
    for index, record in enumerate(result):
        if not isinstance(record, Mapping):
            raise TypeError(f"record {index} must be a mapping")
    return result


def _display(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    return _canonical(value)


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, (list, tuple)):
        return "list"
    if isinstance(value, Mapping):
        return "dict"
    return type(value).__name__


def _atomic_write(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------------
# G-1076 / G-1077 - exact deduplication, approximate grouping, composite keys
# ---------------------------------------------------------------------------


class DedupKeyPolicy:
    """Composite dedup keys indexed by dataset type (G-1077).

    The policy is purely declarative; it never rewrites records. Field paths
    use dotted notation and are resolved through :func:`nested_lookup`.
    """

    def __init__(self, defaults: Mapping[str, Sequence[str]] | None = None) -> None:
        self._keys: dict[str, tuple[str, ...]] = {}
        for name, paths in (defaults or {}).items():
            self.set(name, paths)

    def set(self, dataset_type: str, paths: Sequence[str]) -> tuple[str, ...]:
        if not isinstance(dataset_type, str) or not dataset_type.strip():
            raise ValueError("dataset_type must be a non-empty string")
        if isinstance(paths, str) or not isinstance(paths, Sequence) or not paths:
            raise ValueError("paths must be a non-empty sequence of field paths")
        key = tuple(path if isinstance(path, str) else str(path) for path in paths)
        if any(not path.strip() for path in key):
            raise ValueError("field paths must be non-empty strings")
        self._keys[dataset_type] = key
        return key

    def remove(self, dataset_type: str) -> bool:
        return self._keys.pop(dataset_type, None) is not None

    def get(self, dataset_type: str) -> tuple[str, ...] | None:
        return self._keys.get(dataset_type)

    def to_dict(self) -> dict[str, list[str]]:
        return {name: list(paths) for name, paths in sorted(self._keys.items())}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DedupKeyPolicy":
        return cls(data)


def _key_tuple(record: Mapping[str, Any], paths: Sequence[str], *, max_depth: int, max_items: int) -> tuple[str, ...]:
    parts: list[str] = []
    for path in paths:
        value = nested_lookup(record, path, max_depth=max_depth, max_items=max_items)
        parts.append("~" if value is MISSING else _canonical(value))
    return tuple(parts)


def exact_groups(
    records: Iterable[Mapping[str, Any]],
    *,
    key_fields: Sequence[str] | None = None,
    dataset_type: str | None = None,
    policy: DedupKeyPolicy | None = None,
) -> dict[str, Any]:
    """Group records with an identical key (G-1076, exact mode).

    When ``key_fields`` is omitted the composite key for ``dataset_type`` is
    used; without a matching policy the whole canonical record is the key.
    Nothing is deleted or merged - the report only points at duplicates.
    """

    items = _records(records)
    if policy is not None and dataset_type is not None and key_fields is None:
        key_fields = policy.get(dataset_type)
    fields = tuple(key_fields or ())
    buckets: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for index, record in enumerate(items):
        if fields:
            key = _key_tuple(record, fields, max_depth=MAX_NESTED_DEPTH, max_items=MAX_NESTED_ITEMS)
        else:
            key = (_canonical(record),)
        buckets[key].append(index)
    groups = [
        {
            "key": [part if part != "~" else None for part in key],
            "indices": indices,
            "size": len(indices),
        }
        for key, indices in sorted(buckets.items(), key=lambda pair: pair[1][0])
        if len(indices) > 1
    ]
    return {
        "method": "exact",
        "record_count": len(items),
        "key_fields": list(fields),
        "dataset_type": dataset_type,
        "groups": groups,
        "duplicate_records": sum(group["size"] - 1 for group in groups),
    }


def approximate_groups(
    records: Iterable[Mapping[str, Any]],
    *,
    fields: Sequence[str],
    threshold: float = 0.8,
    max_pairs: int = 100_000,
) -> dict[str, Any]:
    """Group near-duplicate records with token-set similarity (G-1076).

    Similarity is the Dice coefficient of normalised token sets. Candidate
    pairs are restricted to records sharing at least one rare token, which
    keeps the comparison quadratic only inside small buckets. Union-find
    produces transitive groups; no record content is modified.
    """

    items = _records(records)
    if isinstance(fields, str) or not isinstance(fields, Sequence) or not fields:
        raise ValueError("fields must be a non-empty sequence")
    threshold = float(threshold)
    if not 0.0 < threshold <= 1.0:
        raise ValueError("threshold must be in (0, 1]")
    max_pairs = _bounded_int(max_pairs, "max_pairs", 1, 1_000_000)

    token_sets: list[frozenset[str]] = []
    for record in items:
        tokens: set[str] = set()
        for name in fields:
            for value in nested_values(record, name, max_depth=MAX_NESTED_DEPTH):
                tokens.update(tokenize_identifier(_display(value))["normalized"])
        token_sets.append(frozenset(tokens))

    inverted: dict[str, list[int]] = defaultdict(list)
    for index, tokens in enumerate(token_sets):
        for token in tokens:
            inverted[token].append(index)

    parent = list(range(len(items)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[max(a, b)] = min(a, b)

    compared: set[tuple[int, int]] = set()
    comparisons = 0
    for indices in inverted.values():
        if len(indices) > max_pairs:  # skip a pathological common token
            continue
        for left, right in itertools.combinations(sorted(indices), 2):
            pair = (left, right)
            if pair in compared or comparisons >= max_pairs:
                continue
            compared.add(pair)
            comparisons += 1
            a, b = token_sets[left], token_sets[right]
            if not a or not b:
                continue
            score = 2 * len(a & b) / (len(a) + len(b))
            if score >= threshold:
                union(left, right)

    buckets: dict[int, list[int]] = defaultdict(list)
    for index in range(len(items)):
        buckets[find(index)].append(index)
    groups = [
        {"indices": indices, "size": len(indices)}
        for indices in sorted(buckets.values())
        if len(indices) > 1
    ]
    return {
        "method": "approximate",
        "record_count": len(items),
        "fields": list(fields),
        "threshold": threshold,
        "comparisons": comparisons,
        "groups": groups,
        "duplicate_records": sum(group["size"] - 1 for group in groups),
    }


def deduplicate(
    records: Iterable[Mapping[str, Any]],
    *,
    mode: str = "exact",
    **options: Any,
) -> dict[str, Any]:
    """Dispatch to exact or approximate grouping (G-1076)."""

    if mode == "exact":
        return exact_groups(records, **options)
    if mode == "approximate":
        return approximate_groups(records, **options)
    raise ValueError("mode must be 'exact' or 'approximate'")


def external_id_collisions(
    left: Iterable[Mapping[str, Any]],
    right: Iterable[Mapping[str, Any]],
    *,
    id_field: str = "external_id",
    namespace_field: str | None = None,
    payload_fields: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Detect external identifiers reused across two different sources (G-1078).

    A collision is reported when the same (namespace, identifier) pair appears
    in both sources. ``content_conflict`` marks colliding records whose
    canonical payload differs, so identical shared references can be separated
    from genuine ambiguity.
    """

    left_items, right_items = _records(left), _records(right)

    def index(records: list[Mapping[str, Any]], source: str) -> dict[tuple[str, str], list[dict[str, Any]]]:
        result: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for position, record in enumerate(records):
            value = nested_lookup(record, id_field)
            if value is MISSING or value is None:
                continue
            identifier = _display(value).strip()
            if not identifier:
                continue
            namespace = ""
            if namespace_field:
                raw = nested_lookup(record, namespace_field)
                namespace = "" if raw is MISSING else _display(raw).strip()
            payload = (
                _key_tuple(record, payload_fields, max_depth=MAX_NESTED_DEPTH, max_items=MAX_NESTED_ITEMS)
                if payload_fields
                else (_canonical(record),)
            )
            result[(namespace, identifier.casefold())].append(
                {
                    "source": source,
                    "position": position,
                    "identifier": identifier,
                    "namespace": namespace,
                    "payload_digest": _digest(payload),
                }
            )
        return result

    a, b = index(left_items, "left"), index(right_items, "right")
    collisions = []
    for key in sorted(set(a) & set(b)):
        left_rows, right_rows = a[key], b[key]
        fingerprints = {row["payload_digest"] for row in left_rows + right_rows}
        collisions.append(
            {
                "identifier": left_rows[0]["identifier"],
                "namespace": key[0],
                "left": left_rows,
                "right": right_rows,
                "content_conflict": len(fingerprints) > 1,
            }
        )
    return {
        "id_field": id_field,
        "namespace_field": namespace_field,
        "collision_count": len(collisions),
        "content_conflicts": sum(1 for item in collisions if item["content_conflict"]),
        "collisions": collisions,
    }


# ---------------------------------------------------------------------------
# G-1079 / G-1080 / G-1081 - nested fields, time ranges, windows
# ---------------------------------------------------------------------------


class TraversalLimit(ValueError):
    """A nested-field walk exceeded its depth or item budget (G-1079)."""

    def __init__(self, kind: str, value: int, limit: int) -> None:
        self.kind = kind
        self.value = value
        self.limit = limit
        super().__init__(f"{kind} limit exceeded: {value} > {limit}")


def _split_path(path: str) -> tuple[str, ...]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    parts = tuple(part for part in path.strip().split(".") if part)
    if not parts:
        raise ValueError("path must contain at least one field name")
    return parts


def _walk(
    value: Any,
    parts: Sequence[str],
    *,
    depth: int,
    max_depth: int,
    max_items: int,
    counter: list[int],
) -> list[Any]:
    if depth > max_depth:
        raise TraversalLimit("depth", depth, max_depth)
    if not parts:
        return [value]
    part = parts[0]
    if isinstance(value, Mapping):
        if part not in value:
            return []
        return _walk(
            value[part],
            parts[1:],
            depth=depth + 1,
            max_depth=max_depth,
            max_items=max_items,
            counter=counter,
        )
    if isinstance(value, (list, tuple)):
        if part.isdigit():
            position = int(part)
            if position >= len(value):
                return []
            return _walk(
                value[position],
                parts[1:],
                depth=depth + 1,
                max_depth=max_depth,
                max_items=max_items,
                counter=counter,
            )
        output: list[Any] = []
        for item in value[:max_items]:
            counter[0] += 1
            if counter[0] > max_items:
                raise TraversalLimit("items", counter[0], max_items)
            output.extend(
                _walk(
                    item,
                    parts,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_items=max_items,
                    counter=counter,
                )
            )
        return output
    return []


def nested_values(
    record: Mapping[str, Any],
    path: str,
    *,
    max_depth: int = MAX_NESTED_DEPTH,
    max_items: int = MAX_NESTED_ITEMS,
) -> list[Any]:
    """Return every value at ``path`` without ever following unbounded data."""

    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")
    max_depth = _bounded_int(max_depth, "max_depth", 0, 32)
    max_items = _bounded_int(max_items, "max_items", 1, 100_000)
    return _walk(
        record,
        _split_path(path),
        depth=0,
        max_depth=max_depth,
        max_items=max_items,
        counter=[0],
    )


def nested_lookup(
    record: Mapping[str, Any],
    path: str,
    *,
    max_depth: int = MAX_NESTED_DEPTH,
    max_items: int = MAX_NESTED_ITEMS,
) -> Any:
    """Return the first value at ``path`` or :data:`MISSING` (G-1079)."""

    values = nested_values(record, path, max_depth=max_depth, max_items=max_items)
    return values[0] if values else MISSING


def query_nested(
    records: Iterable[Mapping[str, Any]],
    path: str,
    *,
    equals: Any = MISSING,
    contains: str | None = None,
    exists: bool = False,
    max_depth: int = MAX_NESTED_DEPTH,
    max_items: int = MAX_NESTED_ITEMS,
    limit: int | None = None,
) -> dict[str, Any]:
    """Query a nested JSON field with explicit traversal limits (G-1079)."""

    items = _records(records)
    limit = len(items) if limit is None else _bounded_int(limit, "limit", 0, 100_000)
    matches: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for index, record in enumerate(items):
        if len(matches) >= limit:
            break
        try:
            values = nested_values(record, path, max_depth=max_depth, max_items=max_items)
        except TraversalLimit as exc:
            skipped.append({"index": index, "reason": f"{exc.kind}_limit"})
            continue
        if exists and values:
            matches.append({"index": index, "values": values[:max_items]})
            continue
        for value in values:
            if equals is not MISSING and _canonical(value) == _canonical(equals):
                matches.append({"index": index, "value": value})
                break
            if contains is not None and contains.casefold() in _display(value).casefold():
                matches.append({"index": index, "value": value})
                break
    return {
        "path": path,
        "max_depth": max_depth,
        "max_items": max_items,
        "match_count": len(matches),
        "matches": matches,
        "skipped": skipped,
    }


def resolve_timezone(name: str | timezone | None) -> timezone | Any:
    """Resolve an explicit timezone from a fixed offset, UTC or local tzdata."""

    if name is None or (isinstance(name, str) and name.upper() in {"UTC", "Z", "GMT"}):
        return _UTC
    if isinstance(name, timezone):
        return name
    if not isinstance(name, str) or not name.strip():
        raise ValueError("timezone must be an explicit name or offset")
    offset = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", name.strip())
    if offset:
        sign = 1 if offset.group(1) == "+" else -1
        delta = timedelta(hours=int(offset.group(2)), minutes=int(offset.group(3)))
        if delta > timedelta(hours=23, minutes=59):
            raise ValueError("timezone offset out of range")
        return timezone(sign * delta)
    if ZoneInfo is not None:
        try:
            return ZoneInfo(name)
        except Exception as exc:  # missing tzdata stays a local, clear error
            raise ValueError(f"unknown timezone: {name}") from exc
    raise ValueError(f"unknown timezone: {name}")


def parse_timestamp(value: Any, tz: Any = _UTC) -> datetime:
    """Parse a timestamp into UTC, attaching ``tz`` to naive inputs."""

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, bool):
        raise ValueError("boolean is not a timestamp")
    elif isinstance(value, (int, float)):
        parsed = datetime.fromtimestamp(float(value), tz=_UTC)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty timestamp")
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            try:
                parsed = datetime.combine(date.fromisoformat(text), _time.min)
            except ValueError as exc:
                raise ValueError(f"unsupported timestamp: {value!r}") from exc
    else:
        raise ValueError(f"unsupported timestamp type: {_type_name(value)}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz)
    return parsed.astimezone(_UTC)


def parse_time_range(
    start: Any,
    end: Any,
    *,
    tz: str | timezone | None = "UTC",
) -> tuple[datetime, datetime]:
    """Return an inclusive UTC interval with an explicitly resolved zone (G-1080)."""

    zone = resolve_timezone(tz)
    start_dt, end_dt = parse_timestamp(start, zone), parse_timestamp(end, zone)
    if start_dt > end_dt:
        raise ValueError("start must not be after end")
    return start_dt, end_dt


def filter_by_time(
    records: Iterable[Mapping[str, Any]],
    path: str,
    *,
    start: Any,
    end: Any,
    tz: str | timezone | None = "UTC",
    limit: int | None = None,
) -> dict[str, Any]:
    """Filter records whose ``path`` timestamp lies in an explicit interval."""

    items = _records(records)
    start_dt, end_dt = parse_time_range(start, end, tz=tz)
    zone = resolve_timezone(tz)
    limit = len(items) if limit is None else _bounded_int(limit, "limit", 0, 100_000)
    kept: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for index, record in enumerate(items):
        if len(kept) >= limit:
            break
        try:
            values = nested_values(record, path)
        except TraversalLimit as exc:
            skipped.append({"index": index, "reason": f"{exc.kind}_limit"})
            continue
        if not values:
            skipped.append({"index": index, "reason": "missing_field"})
            continue
        try:
            stamps = [parse_timestamp(value, zone) for value in values]
        except ValueError:
            skipped.append({"index": index, "reason": "invalid_timestamp"})
            continue
        if any(start_dt <= stamp <= end_dt for stamp in stamps):
            kept.append({"index": index, "record": record})
    return {
        "path": path,
        "timezone": str(tz),
        "start": start_dt.isoformat().replace("+00:00", "Z"),
        "end": end_dt.isoformat().replace("+00:00", "Z"),
        "kept_count": len(kept),
        "kept": kept,
        "skipped": skipped,
    }


def time_window_aggregation(
    records: Iterable[Mapping[str, Any]],
    *,
    time_field: str,
    dimension_field: str,
    window: str = "1h",
    tz: str | timezone | None = "UTC",
) -> dict[str, Any]:
    """Aggregate counts by floor(time window) and a technical dimension (G-1081)."""

    items = _records(records)
    match = _TIME_WINDOW_RE.fullmatch(window)
    if not match:
        raise ValueError("window must look like '15m', '1h' or '7d'")
    seconds = int(match.group(1)) * {
        "s": 1,
        "m": 60,
        "h": 3600,
        "d": 86400,
    }[match.group(2)]
    if seconds <= 0:
        raise ValueError("window must be positive")
    zone = resolve_timezone(tz)
    buckets: dict[tuple[int, str], int] = Counter()
    skipped = 0
    for record in items:
        stamp_value = nested_lookup(record, time_field)
        dimension = nested_lookup(record, dimension_field)
        if stamp_value is MISSING or dimension is MISSING:
            skipped += 1
            continue
        try:
            stamp = parse_timestamp(stamp_value, zone)
        except ValueError:
            skipped += 1
            continue
        bucket = int(stamp.timestamp()) // seconds * seconds
        buckets[(bucket, _display(dimension))] += 1
    rows = [
        {
            "window_start": datetime.fromtimestamp(bucket, _UTC).isoformat().replace("+00:00", "Z"),
            "window_end": datetime.fromtimestamp(bucket + seconds, _UTC).isoformat().replace("+00:00", "Z"),
            "dimension": dimension,
            "count": count,
        }
        for (bucket, dimension), count in sorted(buckets.items())
    ]
    return {
        "time_field": time_field,
        "dimension_field": dimension_field,
        "window": window,
        "window_seconds": seconds,
        "timezone": str(tz),
        "skipped": skipped,
        "row_count": len(rows),
        "rows": rows,
    }


# ---------------------------------------------------------------------------
# G-1082 / G-1083 / G-1084 / G-1091 - read-only SQL console helpers
# ---------------------------------------------------------------------------

_SQL_ACTION_NAMES = {
    value: name
    for name, value in vars(sqlite3).items()
    if name.startswith("SQLITE_") and isinstance(value, int)
}
_DENY_SQL_ACTIONS = frozenset(
    getattr(sqlite3, name)
    for name in (
        "SQLITE_INSERT",
        "SQLITE_UPDATE",
        "SQLITE_DELETE",
        "SQLITE_CREATE_INDEX",
        "SQLITE_CREATE_TABLE",
        "SQLITE_CREATE_TEMP_INDEX",
        "SQLITE_CREATE_TEMP_TABLE",
        "SQLITE_CREATE_TEMP_TRIGGER",
        "SQLITE_CREATE_TEMP_VIEW",
        "SQLITE_CREATE_TRIGGER",
        "SQLITE_CREATE_VIEW",
        "SQLITE_CREATE_VTABLE",
        "SQLITE_DROP_INDEX",
        "SQLITE_DROP_TABLE",
        "SQLITE_DROP_TEMP_INDEX",
        "SQLITE_DROP_TEMP_TABLE",
        "SQLITE_DROP_TEMP_TRIGGER",
        "SQLITE_DROP_TEMP_VIEW",
        "SQLITE_DROP_TRIGGER",
        "SQLITE_DROP_VIEW",
        "SQLITE_DROP_VTABLE",
        "SQLITE_ALTER_TABLE",
        "SQLITE_ATTACH",
        "SQLITE_DETACH",
        "SQLITE_TRANSACTION",
        "SQLITE_SAVEPOINT",
        "SQLITE_ANALYZE",
        "SQLITE_REINDEX",
        "SQLITE_COPY",
    )
    if hasattr(sqlite3, name)
)
_SAFE_PRAGMAS = frozenset(
    {
        "compile_options",
        "database_list",
        "foreign_key_list",
        "index_info",
        "index_list",
        "index_xinfo",
        "integrity_check",
        "quick_check",
        "table_info",
        "table_list",
        "table_xinfo",
    }
)
_SAFE_FUNCTIONS = frozenset(
    {
        "abs",
        "avg",
        "cast",
        "ceil",
        "coalesce",
        "count",
        "date",
        "datetime",
        "floor",
        "group_concat",
        "hex",
        "ifnull",
        "instr",
        "julianday",
        "length",
        "lower",
        "ltrim",
        "max",
        "min",
        "nullif",
        "printf",
        "random",
        "replace",
        "round",
        "rtrim",
        "strftime",
        "substr",
        "sum",
        "trim",
        "typeof",
        "unicode",
        "upper",
        "zeroblob",
        "json",
        "json_array",
        "json_extract",
        "json_insert",
        "json_object",
        "json_patch",
        "json_remove",
        "json_replace",
        "json_set",
        "json_type",
        "json_valid",
    }
)


@dataclass(frozen=True)
class SqlSafety:
    """Result of a static SQL safety classification (G-1083)."""

    allowed: bool
    statement: str
    kind: str
    actions: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "statement": self.statement,
            "kind": self.kind,
            "actions": list(self.actions),
            "reasons": list(self.reasons),
        }


def _mask_sql(sql: str) -> str:
    """Blank comments and quoted literals while preserving offsets."""

    if not isinstance(sql, str):
        raise TypeError("sql must be a string")
    chars = list(sql)
    index = 0
    while index < len(sql):
        if sql.startswith("--", index):
            end = sql.find("\n", index)
            end = len(sql) if end < 0 else end
            for position in range(index, end):
                chars[position] = " "
            index = end
        elif sql.startswith("/*", index):
            end = sql.find("*/", index + 2)
            end = len(sql) if end < 0 else end + 2
            for position in range(index, end):
                if chars[position] != "\n":
                    chars[position] = " "
            index = end
        elif sql[index] in "'\"`[]":
            quote = sql[index]
            closing = "]" if quote == "[" else quote
            index += 1
            while index < len(sql):
                chars[index] = " "
                if sql[index] == closing:
                    if closing != "]" and index + 1 < len(sql) and sql[index + 1] == closing:
                        chars[index + 1] = " "
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
        else:
            index += 1
    return "".join(chars)


def split_sql_statements(sql: str) -> list[str]:
    """Split SQL on top-level semicolons, ignoring delimited strings."""

    masked = _mask_sql(sql)
    statements: list[str] = []
    start = 0
    for index, char in enumerate(masked):
        if char == ";":
            statement = sql[start:index].strip()
            if statement:
                statements.append(statement)
            start = index + 1
    tail = sql[start:].strip()
    if tail:
        statements.append(tail)
    return statements


def _read_only_authorizer() -> tuple[Callable[..., int], list[str]]:
    actions: list[str] = []
    denied: list[str] = []

    def authorize(action: int, arg1: str | None, arg2: str | None, database: str | None, source: str | None) -> int:
        name = _SQL_ACTION_NAMES.get(action, str(action))
        actions.append(name)
        if action in _DENY_SQL_ACTIONS:
            denied.append(name)
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_PRAGMA and (arg1 or "").lower() not in _SAFE_PRAGMAS:
            denied.append(f"pragma:{arg1}")
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() not in _SAFE_FUNCTIONS:
            denied.append(f"function:{arg2}")
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    authorize.denied = denied  # type: ignore[attr-defined]
    return authorize, actions


def classify_sql(sql: str) -> SqlSafety:
    """Statically reject anything that could write, attach or call out (G-1083).

    The statement is compiled (not executed) against a throwaway in-memory
    database with an authorizer that denies mutations, transactions and unknown
    functions. Multiple statements are always rejected.
    """

    statements = split_sql_statements(sql)
    if len(statements) != 1:
        return SqlSafety(
            False,
            sql,
            "unknown",
            reasons=("exactly_one_statement_required",),
        )
    statement = statements[0]
    masked_statement = _mask_sql(statement)
    match = re.match(r"([A-Za-z_]+)", statement)
    keyword = match.group(1).upper() if match else ""
    reasons: list[str] = []
    # A leading SELECT/WITH is not enough: SQLite allows CTEs to introduce a
    # write (e.g. ``WITH x AS (...) INSERT INTO ...``), which an EXPLAIN on an
    # empty scratch database does not always expose to the authorizer.
    if any(re.search(rf"\b{word}\b", masked_statement, re.IGNORECASE) for word in _MUTATION_KEYWORDS):
        reasons.append("mutation_blocked")
    if keyword not in {"SELECT", "WITH", "VALUES", "PRAGMA", "EXPLAIN"}:
        reasons.append(f"statement_type_not_allowed:{keyword or 'empty'}")
    if keyword == "PRAGMA" and not re.match(
        r"PRAGMA\s+(" + "|".join(sorted(_SAFE_PRAGMAS)) + r")\b",
        statement,
        re.IGNORECASE,
    ):
        reasons.append("pragma_not_allowed")

    compile_target = re.sub(r"^EXPLAIN\s+(QUERY\s+PLAN\s+)?", "", statement, flags=re.IGNORECASE)
    authorize, actions = _read_only_authorizer()
    connection = sqlite3.connect(":memory:")
    try:
        connection.set_authorizer(authorize)
        connection.execute("EXPLAIN " + compile_target).fetchall()
    except sqlite3.Error as exc:
        message = str(exc).lower()
        if getattr(authorize, "denied", []):
            reasons.append("authorizer_denied")
        elif "not authorized" in message:
            reasons.append("authorizer_denied")
        elif not any(
            marker in message
            for marker in ("no such table", "no such column", "has no column", "ambiguous column", "no such function")
        ):
            reasons.append(f"compile_error:{type(exc).__name__}")
    finally:
        connection.set_authorizer(None)
        connection.close()
    return SqlSafety(
        not reasons,
        statement,
        keyword or "unknown",
        actions=tuple(dict.fromkeys(actions)),
        reasons=tuple(dict.fromkeys(reasons)),
    )


def _sql_params(params: Sequence[Any] | Mapping[str, Any]) -> Sequence[Any] | Mapping[str, Any]:
    """Keep named parameters as a mapping; positional ones as a tuple."""

    if isinstance(params, Mapping):
        return dict(params)
    return tuple(params)


def _connect_read_only(database: str | Path) -> sqlite3.Connection:
    path = Path(database)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {database}")
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    authorizer, _ = _read_only_authorizer()
    connection.set_authorizer(authorizer)
    return connection


def _execute_read_only(
    database: str | Path,
    sql: str,
    *,
    params: Sequence[Any] | Mapping[str, Any] = (),
    max_rows: int = MAX_SQL_ROWS,
    budget_ms: int = 1000,
) -> dict[str, Any]:
    safety = classify_sql(sql)
    if not safety.allowed:
        return {"allowed": False, "reasons": list(safety.reasons), "columns": [], "rows": []}
    try:
        connection = _connect_read_only(database)
    except (OSError, sqlite3.Error) as exc:
        return {"allowed": True, "error": f"{type(exc).__name__}: {exc}", "columns": [], "rows": []}
    deadline = time.monotonic() + max(1, budget_ms) / 1000.0
    connection.set_progress_handler(lambda: 1 if time.monotonic() >= deadline else 0, 1000)
    try:
        cursor = connection.execute(safety.statement, _sql_params(params))
        columns = [description[0] for description in (cursor.description or [])]
        fetched = cursor.fetchmany(max_rows + 1)
        truncated = len(fetched) > max_rows
        rows = [dict(row) for row in fetched[:max_rows]]
        return {
            "allowed": True,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": truncated,
            "interrupted": False,
        }
    except sqlite3.Error as exc:
        return {
            "allowed": True,
            "error": f"{type(exc).__name__}: {exc}",
            "interrupted": "interrupt" in str(exc).lower(),
            "columns": [],
            "rows": [],
        }
    finally:
        connection.set_progress_handler(None, 0)
        connection.close()


def explain_query(
    database: str | Path,
    sql: str,
    *,
    params: Sequence[Any] | Mapping[str, Any] = (),
    max_plan_rows: int = 50,
    max_rows: int = MAX_SQL_ROWS,
    budget_ms: int = 1000,
    execute: bool = False,
) -> dict[str, Any]:
    """Explain (and optionally time) a read-only SQLite query (G-1084)."""

    safety = classify_sql(sql)
    if not safety.allowed:
        return {"allowed": False, "reasons": list(safety.reasons), "plan": [], "rows": []}
    try:
        connection = _connect_read_only(database)
    except (OSError, sqlite3.Error) as exc:
        return {"allowed": True, "error": f"{type(exc).__name__}: {exc}", "plan": [], "rows": []}
    plan: list[dict[str, Any]] = []
    try:
        cursor = connection.execute("EXPLAIN QUERY PLAN " + safety.statement, _sql_params(params))
        for row in cursor.fetchmany(max_plan_rows):
            plan.append(
                {
                    "id": row["id"],
                    "parent": row["parent"],
                    "notused": row["notused"],
                    "detail": row["detail"],
                }
            )
    except sqlite3.Error as exc:
        return {"allowed": True, "error": f"plan:{type(exc).__name__}: {exc}", "plan": [], "rows": []}
    finally:
        connection.close()

    report: dict[str, Any] = {
        "allowed": True,
        "statement": safety.statement,
        "plan": plan,
        "plan_text": "\n".join(f"- {row['detail']}" for row in plan),
        "executed": False,
        "rows": [],
        "elapsed_ms": None,
        "slow": False,
    }
    if execute:
        started = time.monotonic()
        result = _execute_read_only(database, safety.statement, params=params, max_rows=max_rows, budget_ms=budget_ms)
        elapsed = (time.monotonic() - started) * 1000.0
        report.update(
            {
                "executed": True,
                "elapsed_ms": round(elapsed, 3),
                "slow": elapsed >= budget_ms,
                "columns": result.get("columns", []),
                "rows": result.get("rows", []),
                "row_count": result.get("row_count", 0),
                "truncated": result.get("truncated", False),
                "interrupted": result.get("interrupted", False),
                "error": result.get("error"),
            }
        )
    return report


class DatasetRegistry:
    """Allow-list of authorised *copies* of data for SQL queries (G-1082).

    Only paths registered here can be opened, optionally under a fixed root and
    with an expected SHA-256. Registration never copies or modifies a file.
    """

    def __init__(self, *, allow_root: str | Path | None = None) -> None:
        self.allow_root = Path(allow_root).resolve() if allow_root else None
        self._entries: dict[str, dict[str, Any]] = {}

    def register(
        self,
        name: str,
        path: str | Path,
        *,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        resolved = Path(path).resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"dataset not found: {path}")
        if self.allow_root is not None and not resolved.is_relative_to(self.allow_root):
            raise ValueError("dataset path escapes the allowed root")
        entry: dict[str, Any] = {
            "name": name,
            "path": str(resolved),
            "expected_sha256": expected_sha256,
        }
        self._entries[name] = entry
        return dict(entry)

    def unregister(self, name: str) -> bool:
        return self._entries.pop(name, None) is not None

    def get(self, name: str) -> dict[str, Any]:
        if name not in self._entries:
            raise KeyError(f"unregistered dataset: {name}")
        return dict(self._entries[name])

    def list(self) -> list[dict[str, Any]]:
        return [self.get(name) for name in sorted(self._entries)]

    def verify(self, name: str) -> bool:
        entry = self.get(name)
        expected = entry.get("expected_sha256")
        if not expected:
            return True
        actual = hashlib.sha256(Path(entry["path"]).read_bytes()).hexdigest()
        return actual == expected

    def path(self, name: str) -> Path:
        entry = self.get(name)
        if not self.verify(name):
            raise ValueError(f"dataset digest mismatch: {name}")
        return Path(entry["path"])

    def open(self, name: str) -> sqlite3.Connection:
        return _connect_read_only(self.path(name))


class SavedQueryStore:
    """Persist versioned, read-only query definitions in memory (G-1082)."""

    def __init__(self, registry: DatasetRegistry | None = None) -> None:
        self.registry = registry or DatasetRegistry()
        self._queries: dict[str, dict[str, Any]] = {}

    def save(
        self,
        name: str,
        sql: str,
        dataset: str,
        *,
        version: int = 1,
        description: str = "",
    ) -> dict[str, Any]:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        safety = classify_sql(sql)
        if not safety.allowed:
            raise ValueError(f"query rejected: {', '.join(safety.reasons)}")
        if dataset not in self.registry._entries:
            raise ValueError(f"unregistered dataset: {dataset}")
        definition = {
            "name": name,
            "sql": safety.statement,
            "dataset": dataset,
            "version": _bounded_int(version, "version", 1, 1_000_000),
            "description": description,
            "sha256": _digest(safety.statement),
        }
        self._queries[name] = definition
        return dict(definition)

    def get(self, name: str) -> dict[str, Any]:
        if name not in self._queries:
            raise KeyError(f"unknown saved query: {name}")
        return dict(self._queries[name])

    def list(self) -> list[dict[str, Any]]:
        return [self.get(name) for name in sorted(self._queries)]

    def remove(self, name: str) -> bool:
        return self._queries.pop(name, None) is not None

    def run(
        self,
        name: str,
        *,
        params: Sequence[Any] | Mapping[str, Any] = (),
        max_rows: int = MAX_SQL_ROWS,
        budget_ms: int = 1000,
    ) -> dict[str, Any]:
        definition = self.get(name)
        result = _execute_read_only(
            self.registry.path(definition["dataset"]),
            definition["sql"],
            params=params,
            max_rows=max_rows,
            budget_ms=budget_ms,
        )
        result["definition"] = definition
        return result

    def to_dict(self) -> dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "queries": [self.get(name) for name in sorted(self._queries)]}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], registry: DatasetRegistry | None = None) -> "SavedQueryStore":
        store = cls(registry)
        for definition in data.get("queries", []):
            store.save(
                definition["name"],
                definition["sql"],
                definition["dataset"],
                version=definition.get("version", 1),
                description=definition.get("description", ""),
            )
        return store


class IndexRequestBoard:
    """Approval gate for on-demand indexes (G-1085).

    Requests are inert: the board never touches a database until an operator
    calls :meth:`approve` with a connection they own. A request approved without
    a connection yields the exact SQL for an external, reviewed execution.
    """

    def __init__(self) -> None:
        self._requests: dict[str, dict[str, Any]] = {}
        self._sequence = itertools.count(1)

    def request(
        self,
        database: str | Path,
        table: str,
        columns: Sequence[str],
        *,
        name: str | None = None,
        unique: bool = False,
        rationale: str = "",
    ) -> dict[str, Any]:
        for identifier in (table, *(columns if isinstance(columns, Sequence) else ())):
            if not isinstance(identifier, str) or not _IDENTIFIER_RE.fullmatch(identifier):
                raise ValueError(f"invalid SQL identifier: {identifier!r}")
        if isinstance(columns, str) or not isinstance(columns, Sequence) or not columns:
            raise ValueError("columns must be a non-empty sequence")
        index_name = name or f"idx_{table}_" + "_".join(columns)
        if not _IDENTIFIER_RE.fullmatch(index_name):
            raise ValueError("invalid index name")
        identifier = "ir-" + hashlib.sha256(
            f"{database}|{index_name}|{next(self._sequence)}".encode("utf-8")
        ).hexdigest()[:12]
        quoted_columns = ", ".join(f'"{column}"' for column in columns)
        sql = (
            f"CREATE {'UNIQUE ' if unique else ''}INDEX IF NOT EXISTS "
            f'"{index_name}" ON "{table}" ({quoted_columns})'
        )
        request = {
            "id": identifier,
            "database": str(database),
            "table": table,
            "columns": list(columns),
            "index_name": index_name,
            "unique": bool(unique),
            "rationale": rationale,
            "sql": sql,
            "status": "pending",
            "created_at": _utc_now(),
        }
        self._requests[identifier] = request
        return dict(request)

    def get(self, identifier: str) -> dict[str, Any]:
        if identifier not in self._requests:
            raise KeyError(f"unknown index request: {identifier}")
        return dict(self._requests[identifier])

    def pending(self) -> list[dict[str, Any]]:
        return [dict(request) for request in self._requests.values() if request["status"] == "pending"]

    def reject(self, identifier: str) -> dict[str, Any]:
        request = self._requests[identifier]
        request["status"] = "rejected"
        return dict(request)

    def approve(self, identifier: str, connection: sqlite3.Connection | None = None) -> dict[str, Any]:
        request = self.get(identifier)
        if request["status"] != "pending":
            return {"approved": False, "reason": "not_pending", "sql": request["sql"]}
        if connection is None:
            return {"approved": False, "reason": "connection_required", "sql": request["sql"]}
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("connection must be a sqlite3.Connection")
        connection.execute(request["sql"])
        self._requests[identifier]["status"] = "approved"
        return {
            "approved": True,
            "sql": request["sql"],
            "commit_required_by_caller": not connection.in_transaction,
        }


def field_cardinality(
    records: Iterable[Mapping[str, Any]],
    fields: Sequence[str],
    *,
    top: int = 3,
    max_examples: int = 1000,
) -> dict[str, Any]:
    """Estimate distinct-value cardinality and selectivity of filter fields (G-1086)."""

    items = _records(records)
    if isinstance(fields, str) or not isinstance(fields, Sequence) or not fields:
        raise ValueError("fields must be a non-empty sequence")
    top = _bounded_int(top, "top", 0, 20)
    report: list[dict[str, Any]] = []
    for path in fields:
        values: list[Any] = []
        nulls = 0
        for record in items:
            try:
                found = nested_values(record, path)
            except TraversalLimit:
                continue
            if not found:
                continue
            for value in found[:max_examples]:
                values.append(value)
                if value is None:
                    nulls += 1
        distinct = {_canonical(value) for value in values}
        counter = Counter(_display(value) for value in values if value is not None)
        report.append(
            {
                "field": path,
                "total": len(items),
                "populated": len(values),
                "nulls": nulls,
                "distinct": len(distinct),
                "selectivity": round(len(distinct) / len(values), 6) if values else 0.0,
                "top_values": [{"value": value, "count": count} for value, count in counter.most_common(top)],
            }
        )
    return {"field_count": len(report), "fields": report}


def recurring_filter_fields(queries: Iterable[str], *, min_uses: int = 1) -> dict[str, Any]:
    """Extract field names used in recurring SQL filter clauses (G-1086)."""

    pattern = re.compile(
        r"\b([A-Za-z_][A-Za-z0-9_.]*)\s*(?:=|>=|<=|!=|>|<|\bLIKE\b|\bIN\b|\bBETWEEN\b)",
        re.IGNORECASE,
    )
    collected = list(queries)
    counter: Counter[str] = Counter()
    for query in collected:
        masked = _mask_sql(query)
        for name in pattern.findall(masked):
            if name.lower() not in _SQL_NUMBER_WORDS:
                counter[name] += 1
    fields = sorted(name for name, uses in counter.items() if uses >= min_uses)
    return {"query_count": len(collected), "fields": fields, "uses": dict(counter)}


def validate_sql(
    sql: str,
    *,
    schema: Mapping[str, Sequence[str]] | None = None,
    params: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """Static validation before any query execution (G-1091)."""

    safety = classify_sql(sql)
    errors = [f"sql:{reason}" for reason in safety.reasons]
    warnings: list[str] = []
    masked = _mask_sql(sql)
    tables = re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)", masked, re.IGNORECASE)
    if schema is not None:
        for table in tables:
            if table.lower() not in {name.lower() for name in schema}:
                errors.append(f"unknown_table:{table}")
        for qualified in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)", masked):
            table, column = qualified
            known = next((value for name, value in schema.items() if name.lower() == table.lower()), None)
            if known is not None and column.lower() not in {item.lower() for item in known}:
                errors.append(f"unknown_column:{table}.{column}")
    if re.search(r"\bSELECT\s+\*", masked, re.IGNORECASE):
        warnings.append("select_star")
    if safety.kind == "SELECT" and not re.search(r"\bLIMIT\b", masked, re.IGNORECASE):
        warnings.append("missing_limit")
    placeholders = masked.count("?") + len(set(re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", sql)))
    if params is not None and placeholders != len(params):
        errors.append(f"parameter_count:{placeholders}!={len(params)}")
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "tables": tables,
        "statement": safety.statement,
    }


def export_query_result(
    rows: Sequence[Mapping[str, Any]] | Sequence[Sequence[Any]],
    definition: Mapping[str, Any],
    *,
    version: int = 1,
    path: str | Path | None = None,
    columns: Sequence[str] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Bundle rows with the query definition and version for export (G-1092)."""

    normalised = [dict(row) if isinstance(row, Mapping) else list(row) for row in rows]
    query = {
        "name": definition.get("name", "unnamed"),
        "text": definition.get("sql", definition.get("text", "")),
        "version": definition.get("version", version),
        "sha256": definition.get("sha256") or _digest(definition.get("sql", definition.get("text", ""))),
    }
    envelope: dict[str, Any] = {
        "format": "garbage-intel-query-result",
        "format_version": FORMAT_VERSION,
        "query": query,
        "generated_at": generated_at or _utc_now(),
        "columns": list(columns or (normalised[0].keys() if normalised and isinstance(normalised[0], dict) else [])),
        "row_count": len(normalised),
        "rows_sha256": _digest(normalised),
        "rows": normalised,
    }
    if path is not None:
        _atomic_write(Path(path), json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        envelope["path"] = str(Path(path).resolve())
    return envelope


# ---------------------------------------------------------------------------
# G-1087 / G-1088 / G-1089 - identifiers, synonyms and bounded regex
# ---------------------------------------------------------------------------


def tokenize_identifier(
    value: Any,
    *,
    min_length: int = 2,
    max_prefix_length: int = 16,
    max_prefixes: int = 32,
) -> dict[str, Any]:
    """Split a technical identifier into meaningful tokens and prefixes (G-1087)."""

    min_length = _bounded_int(min_length, "min_length", 1, 8)
    raw = _display(value)
    tokens = [token for token in re.split(r"[^0-9A-Za-z]+", raw) if token]
    normalised = list(dict.fromkeys(token.casefold() for token in tokens if len(token) >= min_length))
    prefixes: set[str] = set()
    for token in normalised:
        for size in range(min_length, min(len(token), max_prefix_length) + 1):
            prefixes.add(token[:size])
            if len(prefixes) >= max_prefixes:
                break
        if len(prefixes) >= max_prefixes:
            break
    return {
        "raw": raw,
        "tokens": tokens,
        "normalized": normalised,
        "prefixes": sorted(prefixes),
    }


def build_prefix_index(
    records: Iterable[Mapping[str, Any]],
    fields: Sequence[str],
    *,
    max_prefix_length: int = 8,
) -> dict[str, Any]:
    """Build a bounded token-prefix index over selected fields (G-1087)."""

    items = _records(records)
    index: dict[str, list[int]] = defaultdict(list)
    if isinstance(fields, str) or not isinstance(fields, Sequence):
        raise ValueError("fields must be a sequence")
    for position, record in enumerate(items):
        prefixes: set[str] = set()
        for name in fields:
            for value in nested_values(record, name):
                tokens = tokenize_identifier(value, max_prefix_length=max_prefix_length)["normalized"]
                for token in tokens:
                    for size in range(2, min(len(token), max_prefix_length) + 1):
                        prefixes.add(token[:size])
        for prefix in sorted(prefixes):
            if position not in index[prefix]:
                index[prefix].append(position)
    return {
        "fields": list(fields),
        "prefix_count": len(index),
        "index": {key: value for key, value in sorted(index.items())},
    }


def prefix_search(
    records: Iterable[Mapping[str, Any]],
    path: str,
    query: str,
    *,
    limit: int = 50,
    max_depth: int = MAX_NESTED_DEPTH,
) -> dict[str, Any]:
    """Search identifiers by token prefix, with bounded input and output (G-1087)."""

    items = _records(records)
    limit = _bounded_int(limit, "limit", 0, 10_000)
    if not isinstance(query, str) or not query.strip():
        raise ValueError("query must be a non-empty string")
    needle = query.strip().casefold()
    matches: list[dict[str, Any]] = []
    for index, record in enumerate(items):
        if len(matches) >= limit:
            break
        try:
            values = nested_values(record, path, max_depth=max_depth)
        except TraversalLimit:
            continue
        matched: list[dict[str, Any]] = []
        for value in values:
            info = tokenize_identifier(value)
            hits = [token for token in info["normalized"] if token.startswith(needle)]
            if hits:
                matched.append({"value": _display(value), "tokens": hits[:8]})
        if matched:
            matches.append({"index": index, "matches": matched})
    return {"path": path, "query": query, "match_count": len(matches), "matches": matches}


class SynonymDictionary:
    """Administrator-editable technical synonym map (G-1088).

    Terms are case-folded and stored in an undirected graph. ``canonical`` and
    ``expand`` walk the connected component with a hop limit, so even a cyclic
    or malformed import cannot cause an infinite loop.
    """

    def __init__(self) -> None:
        self._groups: dict[str, set[str]] = {}
        self._preferred: dict[str, str] = {}

    @staticmethod
    def _normal(term: Any) -> str:
        if not isinstance(term, str) or not term.strip():
            raise ValueError("term must be a non-empty string")
        return term.strip().casefold()

    def add(self, term: str, *synonyms: str, preferred: str | None = None) -> list[str]:
        names = {self._normal(term), *(self._normal(item) for item in synonyms)}
        merged = set(names)
        for name in names:
            merged.update(self._groups.get(name, set()))
        for name in merged:
            self._groups[name] = set(merged)
        if preferred is not None:
            chosen = self._normal(preferred)
            if chosen not in merged:
                raise ValueError("preferred term must belong to the synonym group")
            for name in merged:
                self._preferred[name] = chosen
        return sorted(merged)

    def remove(self, term: str, synonym: str | None = None) -> bool:
        name = self._normal(term)
        if name not in self._groups:
            return False
        if synonym is None:
            for member in self._groups[name]:
                self._groups.pop(member, None)
                self._preferred.pop(member, None)
            return True
        other = self._normal(synonym)
        for member in self._groups.get(name, set()):
            members = self._groups.get(member, set())
            if other in members:
                members.discard(other)
        self._groups.pop(other, None)
        self._preferred.pop(other, None)
        return True

    def component(self, term: str) -> list[str]:
        name = self._normal(term)
        return sorted(self._groups.get(name, {name}))

    def canonical(self, term: str) -> str:
        name = self._normal(term)
        members = self.component(name)
        preferred = self._preferred.get(name)
        if preferred in members:
            return preferred
        return members[0]

    def expand(self, term: str, *, max_hops: int = 4) -> dict[str, Any]:
        name = self._normal(term)
        max_hops = _bounded_int(max_hops, "max_hops", 0, 32)
        frontier = {name}
        reached = {name}
        for _ in range(max_hops):
            frontier = set().union(*(self._groups.get(item, set()) for item in frontier)) if frontier else set()
            new = frontier - reached
            if not new:
                break
            reached.update(new)
        return {"term": name, "canonical": self.canonical(name), "synonyms": sorted(reached - {name}), "hops": max_hops}

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": FORMAT_VERSION,
            "groups": {key: sorted(value) for key, value in sorted(self._groups.items())},
            "preferred": dict(sorted(self._preferred.items())),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SynonymDictionary":
        dictionary = cls()
        for name, members in data.get("groups", {}).items():
            dictionary._groups[name] = set(members)
        dictionary._preferred.update(data.get("preferred", {}))
        return dictionary


class RegexLimit(ValueError):
    """A bounded regex exceeded its pattern, input or step budget (G-1089)."""

    def __init__(self, kind: str, value: int, limit: int) -> None:
        self.kind = kind
        self.value = value
        self.limit = limit
        super().__init__(f"regex {kind} limit exceeded: {value} > {limit}")


MAX_REGEX_INPUT_BYTES = 8 * 1024
MAX_REGEX_PATTERN_CHARS = 256
MAX_REGEX_STEPS = 200_000
MAX_REGEX_STATES = 2_000
MAX_REGEX_REPEAT = 64


def _char_pred(chars: str, *, negate: bool = False, ignore_case: bool = False) -> Callable[[str], bool]:
    allowed = set(chars)
    folded = {char.casefold() for char in allowed}
    if ignore_case:

        def predicate(char: str) -> bool:
            return (char in allowed or char.casefold() in folded) != negate

    else:

        def predicate(char: str) -> bool:
            return (char in allowed) != negate

    return predicate


def _class_pred(kind: str, *, ignore_case: bool = False) -> Callable[[str], bool]:
    if kind == "d":
        return lambda char: char.isdigit()
    if kind == "D":
        return lambda char: not char.isdigit()
    if kind == "w":
        return lambda char: char.isalnum() or char == "_"
    if kind == "W":
        return lambda char: not (char.isalnum() or char == "_")
    if kind == "s":
        return lambda char: char.isspace()
    if kind == "S":
        return lambda char: not char.isspace()
    raise RegexLimit("pattern", 0, MAX_REGEX_PATTERN_CHARS)


class _RegexParser:
    def __init__(self, pattern: str, flags: str) -> None:
        self.pattern = pattern
        self.index = 0
        self.ignore_case = "i" in flags
        self.dotall = "s" in flags
        self.multiline = "m" in flags
        self.escape_map = {
            "n": "\n",
            "t": "\t",
            "r": "\r",
            "f": "\f",
            "v": "\v",
        }

    def peek(self) -> str | None:
        return self.pattern[self.index] if self.index < len(self.pattern) else None

    def parse(self) -> tuple:
        node = self.alternation()
        if self.index != len(self.pattern):
            raise RegexLimit("pattern", self.index, len(self.pattern))
        return node

    def alternation(self) -> tuple:
        node = self.sequence()
        while self.peek() == "|":
            self.index += 1
            node = ("alt", node, self.sequence())
        return node

    def sequence(self) -> tuple:
        node: tuple = ("empty",)
        while self.index < len(self.pattern) and self.peek() not in ("|", ")"):
            node = ("concat", node, self.repetition())
        return node

    def repetition(self) -> tuple:
        atom = self.atom()
        char = self.peek()
        if char == "*":
            self.index += 1
            minimum, maximum = 0, None
        elif char == "+":
            self.index += 1
            minimum, maximum = 1, None
        elif char == "?":
            self.index += 1
            minimum, maximum = 0, 1
        elif char == "{":
            match = re.match(r"\{(\d+)(,(\d*)?)?\}", self.pattern[self.index :])
            if not match:
                return atom
            self.index += match.end()
            minimum = int(match.group(1))
            if match.group(2) is None:
                maximum = minimum
            elif match.group(3):
                maximum = int(match.group(3))
            else:
                maximum = None
            if minimum > MAX_REGEX_REPEAT or (maximum is not None and maximum > MAX_REGEX_REPEAT):
                raise RegexLimit("repeat", max(minimum, maximum or minimum), MAX_REGEX_REPEAT)
            if maximum is not None and minimum > maximum:
                raise RegexLimit("pattern", self.index, len(self.pattern))
        else:
            return atom
        if self.peek() == "?":  # lazy marker: existence semantics are identical
            self.index += 1
        return ("repeat", atom, minimum, maximum)

    def atom(self) -> tuple:
        char = self.peek()
        if char is None:
            raise RegexLimit("pattern", self.index, len(self.pattern))
        if char == "(":
            self.index += 1
            if self.pattern[self.index : self.index + 2] == "?:":
                self.index += 2
            node = self.alternation()
            if self.peek() != ")":
                raise RegexLimit("pattern", self.index, len(self.pattern))
            self.index += 1
            return node
        if char == "[":
            return self.character_class()
        if char in ("^", "$"):
            self.index += 1
            return ("anchor", "bos" if char == "^" else "eos")
        if char == ".":
            self.index += 1
            if self.dotall:
                return ("char", lambda current: True)
            return ("char", lambda current: current != "\n")
        if char == "\\":
            return self.escape()
        if char in ("*", "+", "?"):
            raise RegexLimit("pattern", self.index, len(self.pattern))
        self.index += 1
        return ("char", _char_pred(char, ignore_case=self.ignore_case))

    def escape(self) -> tuple:
        self.index += 1
        char = self.peek()
        if char is None:
            raise RegexLimit("pattern", self.index, len(self.pattern))
        self.index += 1
        if char in "dDwWsS":
            return ("char", _class_pred(char))
        if char in self.escape_map:
            return ("char", _char_pred(self.escape_map[char]))
        if char == "b":
            return ("assert", "word")
        if char == "B":
            return ("assert", "not_word")
        if char.isalpha() or char.isdigit():
            # Unknown escapes (e.g. backreferences) must fail closed, not
            # silently match the bare character.
            raise RegexLimit("pattern", self.index - 1, len(self.pattern))
        return ("char", _char_pred(char, ignore_case=self.ignore_case))

    def character_class(self) -> tuple:
        self.index += 1
        negate = False
        if self.peek() == "^":
            negate = True
            self.index += 1
        predicates: list[Callable[[str], bool]] = []
        seen = 0
        while self.index < len(self.pattern) and not (
            self.peek() == "]" and seen > 0
        ):
            if self.peek() == "\\":
                self.index += 1
                char = self.peek()
                if char is None:
                    raise RegexLimit("pattern", self.index, len(self.pattern))
                self.index += 1
                if char in "dDwWsS":
                    predicates.append(_class_pred(char))
                elif char in self.escape_map:
                    predicates.append(_char_pred(self.escape_map[char]))
                elif char.isalpha() or char.isdigit():
                    raise RegexLimit("pattern", self.index - 1, len(self.pattern))
                else:
                    predicates.append(_char_pred(char, ignore_case=self.ignore_case))
            else:
                start = self.pattern[self.index]
                self.index += 1
                if (
                    self.peek() == "-"
                    and self.index + 1 < len(self.pattern)
                    and self.pattern[self.index + 1] != "]"
                ):
                    self.index += 1
                    end = self.pattern[self.index]
                    self.index += 1
                    values = "".join(chr(code) for code in range(ord(start), ord(end) + 1))
                    predicates.append(_char_pred(values, ignore_case=self.ignore_case))
                else:
                    predicates.append(_char_pred(start, ignore_case=self.ignore_case))
            seen += 1
            if seen > MAX_REGEX_PATTERN_CHARS:
                raise RegexLimit("pattern", seen, MAX_REGEX_PATTERN_CHARS)
        if self.peek() != "]":
            raise RegexLimit("pattern", self.index, len(self.pattern))
        self.index += 1

        def predicate(char: str) -> bool:
            return any(item(char) for item in predicates) != negate

        return ("char", predicate)


class _RegexProgram:
    def __init__(self) -> None:
        self.states: list[list[tuple]] = []

    def new_state(self) -> int:
        if len(self.states) >= MAX_REGEX_STATES:
            raise RegexLimit("states", len(self.states), MAX_REGEX_STATES)
        self.states.append([])
        return len(self.states) - 1

    def compile(self, node: tuple) -> tuple[int, int]:
        kind = node[0]
        if kind == "empty":
            state = self.new_state()
            return state, state
        if kind == "char":
            start, end = self.new_state(), self.new_state()
            self.states[start].append(("char", node[1], end))
            return start, end
        if kind == "anchor":
            start, end = self.new_state(), self.new_state()
            self.states[start].append((node[1], None, end))
            return start, end
        if kind == "assert":
            start, end = self.new_state(), self.new_state()
            self.states[start].append(("assert", node[1], end))
            return start, end
        if kind == "concat":
            left_start, left_end = self.compile(node[1])
            right_start, right_end = self.compile(node[2])
            self.states[left_end].append(("eps", None, right_start))
            return left_start, right_end
        if kind == "alt":
            start, end = self.new_state(), self.new_state()
            left_start, left_end = self.compile(node[1])
            right_start, right_end = self.compile(node[2])
            self.states[start].extend((("eps", None, left_start), ("eps", None, right_start)))
            self.states[left_end].append(("eps", None, end))
            self.states[right_end].append(("eps", None, end))
            return start, end
        if kind == "repeat":
            _, child, minimum, maximum = node
            start = self.new_state()
            cursor = start
            for _ in range(minimum):
                child_start, child_end = self.compile(child)
                self.states[cursor].append(("eps", None, child_start))
                cursor = child_end
            if maximum is None:
                child_start, child_end = self.compile(child)
                end = self.new_state()
                self.states[cursor].extend((("eps", None, child_start), ("eps", None, end)))
                self.states[child_end].extend((("eps", None, child_start), ("eps", None, end)))
                return start, end
            for _ in range(maximum - minimum):
                child_start, child_end = self.compile(child)
                end = self.new_state()
                self.states[cursor].extend((("eps", None, child_start), ("eps", None, end)))
                self.states[child_end].append(("eps", None, end))
                cursor = end
            return start, cursor
        raise RegexLimit("pattern", 0, MAX_REGEX_PATTERN_CHARS)


def _assertion_ok(kind: str, text: str, position: int) -> bool:
    before = position > 0 and (text[position - 1].isalnum() or text[position - 1] == "_")
    after = position < len(text) and (text[position].isalnum() or text[position] == "_")
    boundary = before != after
    return boundary if kind == "word" else not boundary


def _bounded_match(
    program: _RegexProgram,
    start_state: int,
    end_state: int,
    text: str,
    start: int,
    *,
    full: bool,
    budget: int,
    multiline: bool = False,
) -> tuple[bool | None, int, int]:
    """Return ``(matched, end_position, steps)``; ``matched=None`` means budget hit."""

    frontier: set[tuple[int, int]] = {(start_state, start)}
    steps = 0
    while frontier:
        seen = set(frontier)
        work = list(frontier)
        frontier = set()
        while work:
            state, position = work.pop()
            if state == end_state and (not full or position == len(text)):
                return True, position, steps
            for edge in program.states[state]:
                # G-1089: refuse the step that would exceed the budget *before*
                # counting it, so a ceiling reports exactly ``budget`` steps
                # instead of ``budget + 1``.  The number of edges actually
                # evaluated is unchanged.
                if steps >= budget:
                    return None, position, steps
                steps += 1
                kind, value, target = edge
                if kind == "eps":
                    candidate = (target, position)
                    if candidate not in seen:
                        seen.add(candidate)
                        work.append(candidate)
                elif kind == "char":
                    if position < len(text) and value(text[position]):
                        frontier.add((target, position + 1))
                elif kind == "bos":
                    if position == 0 or (
                        multiline and position > 0 and text[position - 1] == "\n"
                    ):
                        candidate = (target, position)
                        if candidate not in seen:
                            seen.add(candidate)
                            work.append(candidate)
                elif kind == "eos":
                    if position == len(text) or (
                        multiline and position < len(text) and text[position] == "\n"
                    ):
                        candidate = (target, position)
                        if candidate not in seen:
                            seen.add(candidate)
                            work.append(candidate)
                elif kind == "assert":
                    if _assertion_ok(value, text, position):
                        candidate = (target, position)
                        if candidate not in seen:
                            seen.add(candidate)
                            work.append(candidate)
    return False, start, steps


def regex_search(
    text: str,
    pattern: str,
    *,
    flags: str = "",
    mode: str = "search",
    max_input_bytes: int = MAX_REGEX_INPUT_BYTES,
    max_pattern_chars: int = MAX_REGEX_PATTERN_CHARS,
    max_steps: int = MAX_REGEX_STEPS,
) -> dict[str, Any]:
    """Run a regex under hard input, pattern and step budgets (G-1089).

    A small Thompson-NFA engine is used instead of :mod:`re` so a step ceiling
    is enforceable: pathological backtracking patterns cannot hang the caller.
    Unsupported syntax fails closed with ``reason='syntax'``.
    """

    if not isinstance(text, str) or not isinstance(pattern, str):
        raise TypeError("text and pattern must be strings")
    if mode not in {"search", "match", "fullmatch"}:
        raise ValueError("mode must be search, match or fullmatch")
    max_input_bytes = _bounded_int(max_input_bytes, "max_input_bytes", 1, 1_000_000)
    max_pattern_chars = _bounded_int(max_pattern_chars, "max_pattern_chars", 1, MAX_REGEX_PATTERN_CHARS)
    max_steps = _bounded_int(max_steps, "max_steps", 1, 10_000_000)
    report: dict[str, Any] = {
        "matched": False,
        "span": None,
        "limited": False,
        "reason": None,
        "steps": 0,
        "engine": "bounded-nfa",
    }
    if not isinstance(flags, str) or any(flag not in "ims" for flag in flags):
        report.update({"limited": True, "reason": "unsupported_flag"})
        return report
    raw_bytes = len(text.encode("utf-8"))
    if raw_bytes > max_input_bytes:
        report.update({"limited": True, "reason": "input_bytes"})
        return report
    if len(pattern) > max_pattern_chars:
        report.update({"limited": True, "reason": "pattern_chars"})
        return report
    try:
        tree = _RegexParser(pattern, flags).parse()
        program = _RegexProgram()
        start_state, end_state = program.compile(tree)
    except RegexLimit as exc:
        report.update({"limited": True, "reason": f"{exc.kind}_limit"})
        return report
    starts = range(len(text) + 1) if mode == "search" else (0,)
    # G-1089: the ceiling is global.  A fresh per-position budget allowed an
    # 8 KiB input multiplied by max_steps, and ``steps`` reported only the last
    # position.  Share one budget and accumulate the count across positions.
    steps_total = 0
    for start in starts:
        remaining = max_steps - steps_total
        if remaining <= 0:
            report.update({"limited": True, "reason": "step_budget"})
            return report
        matched, end, steps = _bounded_match(
            program,
            start_state,
            end_state,
            text,
            start,
            full=(mode == "fullmatch"),
            budget=remaining,
            multiline="m" in flags,
        )
        steps_total += steps
        report["steps"] = steps_total
        if matched:
            report.update({"matched": True, "span": [start, end]})
            return report
        if matched is None:
            report.update({"limited": True, "reason": "step_budget"})
            return report
    return report


# ---------------------------------------------------------------------------
# G-1090 / G-1091 - small query language for typed event records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QuerySyntaxError(ValueError):
    """Syntax problem in an event query, with a character offset."""

    message: str
    position: int

    def __str__(self) -> str:
        return f"{self.message} at offset {self.position}"


_EVENT_TOKEN_RE = re.compile(
    r"\s*(?:(?P<quote>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|(?P<op>>=|<=|!=|=~|>|<|=|~)"
    r"|(?P<paren>[()])"
    r"|(?P<word>[^\s()><=!~]+))"
)
_EVENT_LOGICAL = frozenset({"AND", "OR", "NOT"})
_EVENT_COMPARISONS = frozenset({"=", "!=", "~", "=~", ">", ">=", "<", "<="})


def _unquote_token(token: str) -> str:
    if token.startswith('"'):
        try:
            return json.loads(token)
        except ValueError:
            return token[1:-1]
    return token[1:-1].replace("\\'", "'").replace("\\\\", "\\")


def _coerce_value(raw: str) -> Any:
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return float(raw)
    if raw.casefold() in {"true", "false"}:
        return raw.casefold() == "true"
    return raw


def _lex_event_query(text: str) -> list[tuple[str, str, int]]:
    if not isinstance(text, str):
        raise TypeError("query must be a string")
    tokens: list[tuple[str, str, int]] = []
    position = 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _EVENT_TOKEN_RE.match(text, position)
        if not match or match.end() == position:
            raise QuerySyntaxError("unexpected character", position)
        kind = match.lastgroup or "word"
        value = match.group(kind)
        tokens.append((kind, value, match.start(kind)))
        position = match.end()
    return tokens


class _EventQueryParser:
    def __init__(self, tokens: list[tuple[str, str, int]]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self, offset: int = 0) -> tuple[str, str, int] | None:
        position = self.index + offset
        return self.tokens[position] if position < len(self.tokens) else None

    def take(self) -> tuple[str, str, int]:
        token = self.peek()
        if token is None:
            raise QuerySyntaxError("unexpected end of query", len(self.tokens))
        self.index += 1
        return token

    def word_is(self, keyword: str, offset: int = 0) -> bool:
        token = self.peek(offset)
        return bool(token and token[0] == "word" and token[1].upper() == keyword)

    def parse(self) -> tuple:
        if not self.tokens:
            raise QuerySyntaxError("empty query", 0)
        node = self.or_expression()
        if self.peek() is not None:
            token = self.peek()
            assert token is not None
            raise QuerySyntaxError(f"unexpected token {token[1]!r}", token[2])
        return node

    def or_expression(self) -> tuple:
        node = self.and_expression()
        while self.word_is("OR"):
            self.take()
            node = ("or", node, self.and_expression())
        return node

    def and_expression(self) -> tuple:
        node = self.not_expression()
        while self.word_is("AND"):
            self.take()
            node = ("and", node, self.not_expression())
        return node

    def not_expression(self) -> tuple:
        if self.word_is("NOT"):
            self.take()
            return ("not", self.not_expression())
        return self.primary()

    def primary(self) -> tuple:
        token = self.peek()
        if token is None:
            raise QuerySyntaxError("expected expression", len(self.tokens))
        if token[0] == "paren":
            if token[1] != "(":
                raise QuerySyntaxError("unexpected ')'", token[2])
            self.take()
            node = self.or_expression()
            following = self.take()
            if following[1] != ")":
                raise QuerySyntaxError("expected ')'", following[2])
            return node
        if token[0] == "word" and token[1].upper() in _EVENT_LOGICAL:
            raise QuerySyntaxError(f"misplaced {token[1]!r}", token[2])
        field = self.take()
        operator = self.peek()
        if operator and operator[0] == "op":
            if operator[1] not in _EVENT_COMPARISONS:
                raise QuerySyntaxError(f"unsupported operator {operator[1]!r}", operator[2])
            self.take()
            value = self.peek()
            if value is None or value[0] == "paren":
                raise QuerySyntaxError("expected comparison value", operator[2])
            if value[0] == "word" and value[1].upper() in _EVENT_LOGICAL:
                raise QuerySyntaxError(f"reserved word as value: {value[1]!r}", value[2])
            self.take()
            literal = _unquote_token(value[1]) if value[0] == "quote" else _coerce_value(value[1])
            return ("cmp", field[1], operator[1], literal, field[2])
        return ("term", _coerce_value(field[1]) if field[0] == "word" else _unquote_token(field[1]), field[2])


def parse_event_query(text: str) -> tuple:
    """Parse a small boolean event query into an immutable AST (G-1090)."""

    return _EventQueryParser(_lex_event_query(text)).parse()


def _compare_values(actual: Any, operator: str, expected: Any) -> bool:
    if isinstance(actual, (list, tuple)):
        items = actual[:MAX_EVENT_ITEMS]
        if operator == "!=":
            # Inequality is the negation of equality over the whole field, not
            # "some element differs" (which matched lists containing the value).
            return not any(_compare_values(item, "=", expected) for item in items)
        return any(_compare_values(item, operator, expected) for item in items)
    if actual is None:
        return False
    left, right = actual, expected
    if isinstance(left, str) and re.match(r"^\d{4}-\d{2}-\d{2}", left):
        try:
            left, right = parse_timestamp(left), parse_timestamp(right)
        except ValueError:
            return False
    elif isinstance(right, (int, float)) and not isinstance(right, bool):
        try:
            left = float(left)
        except (TypeError, ValueError):
            return False
    if operator == "=":
        if isinstance(left, str) and isinstance(right, str):
            return left.casefold() == right.casefold()
        return left == right
    if operator == "!=":
        return not _compare_values(actual, "=", expected)
    if operator == "~":
        return str(right).casefold() in str(left).casefold()
    if operator == "=~":
        return bool(regex_search(str(left), str(right))["matched"])
    try:
        if operator == ">":
            return left > right
        if operator == ">=":
            return left >= right
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
    except TypeError:
        return False
    return False


def _record_text(record: Mapping[str, Any]) -> str:
    return _canonical(record)[:MAX_REGEX_INPUT_BYTES].casefold()


def evaluate_event_query(node: tuple, record: Mapping[str, Any]) -> bool:
    """Evaluate a parsed event-query AST against one record (G-1090)."""

    kind = node[0]
    if kind == "and":
        return evaluate_event_query(node[1], record) and evaluate_event_query(node[2], record)
    if kind == "or":
        return evaluate_event_query(node[1], record) or evaluate_event_query(node[2], record)
    if kind == "not":
        return not evaluate_event_query(node[1], record)
    if kind == "term":
        return _display(node[1]).casefold() in _record_text(record)
    _, path, operator, expected, _ = node
    try:
        values = nested_values(record, path)
    except TraversalLimit:
        return False
    return any(_compare_values(value, operator, expected) for value in values)


def run_event_query(
    records: Iterable[Mapping[str, Any]],
    query: str,
    *,
    limit: int | None = None,
) -> dict[str, Any]:
    """Run a typed event query without eval/exec or external services (G-1090)."""

    tree = parse_event_query(query)
    items = _records(records)
    limit = len(items) if limit is None else _bounded_int(limit, "limit", 0, 100_000)
    matches = [
        {"index": index, "record": record}
        for index, record in enumerate(items)
        if evaluate_event_query(tree, record)
    ][:limit]
    return {
        "query": query,
        "match_count": len(matches),
        "matches": matches,
        "supported_operators": sorted(_EVENT_COMPARISONS),
    }


def validate_event_query(query: str) -> dict[str, Any]:
    """Statically validate an event query and report offsets (G-1091)."""

    try:
        tree = parse_event_query(query)
    except QuerySyntaxError as exc:
        return {"ok": False, "errors": [{"message": exc.message, "position": exc.position}], "warnings": [], "normalized": query.strip()}
    warnings: list[str] = []
    if not any(node[0] == "cmp" for node in _ast_nodes(tree)):
        warnings.append("no_field_comparison")
    return {"ok": True, "errors": [], "warnings": warnings, "normalized": query.strip()}


def _ast_nodes(node: tuple) -> Iterator[tuple]:
    yield node
    if node[0] in {"and", "or"}:
        yield from _ast_nodes(node[1])
        yield from _ast_nodes(node[2])
    elif node[0] == "not":
        yield from _ast_nodes(node[1])


def validate_query(query: str, *, kind: str = "event", **options: Any) -> dict[str, Any]:
    """Dispatch static validation by query language (G-1091)."""

    if kind == "event":
        return validate_event_query(query)
    if kind == "sql":
        return validate_sql(query, **options)
    raise ValueError("kind must be 'event' or 'sql'")


# ---------------------------------------------------------------------------
# G-1093 / G-1094 / G-1095 - quality, schema snapshots and drift alerts
# ---------------------------------------------------------------------------


def _discover_fields(records: Sequence[Mapping[str, Any]], *, max_depth: int = 3) -> list[str]:
    found: set[str] = set()

    def visit(value: Any, prefix: str, depth: int) -> None:
        if depth > max_depth or len(found) >= MAX_FIELDS:
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                if not isinstance(key, str) or not key:
                    continue
                path = f"{prefix}.{key}" if prefix else key
                found.add(path)
                visit(item, path, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value[:MAX_NESTED_ITEMS]:
                visit(item, prefix, depth + 1)

    for record in records:
        visit(record, "", 0)
    return sorted(found)


def dataset_quality(
    records: Iterable[Mapping[str, Any]],
    *,
    dataset: str = "default",
    fields: Sequence[str] | None = None,
    time_field: str | None = None,
    key_fields: Sequence[str] | None = None,
    max_age_seconds: int | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Per-dataset nullability, duplication, type and freshness report (G-1093)."""

    items = _records(records)
    names = list(fields) if fields is not None else _discover_fields(items)
    field_reports: list[dict[str, Any]] = []
    for name in names[:MAX_FIELDS]:
        collected: list[Any] = []
        present_records = 0
        nulls = 0
        for record in items:
            try:
                found = nested_values(record, name)
            except TraversalLimit:
                continue
            if not found:
                continue
            present_records += 1
            collected.extend(found[:MAX_NESTED_ITEMS])
            nulls += sum(1 for value in found if value is None)
        types = Counter(_type_name(value) for value in collected if value is not None)
        distinct = {_canonical(value) for value in collected if value is not None}
        field_reports.append(
            {
                "field": name,
                "present": present_records,
                "value_count": len(collected),
                "missing": len(items) - present_records,
                "nulls": nulls,
                "null_ratio": round(nulls / len(collected), 6) if collected else 0.0,
                "distinct": len(distinct),
                "types": dict(sorted(types.items())),
                "type_count": len(types),
            }
        )

    duplicates = exact_groups(items, key_fields=key_fields) if key_fields else exact_groups(items)
    freshness: dict[str, Any] = {"available": False}
    if time_field:
        stamps: list[datetime] = []
        for record in items:
            value = nested_lookup(record, time_field)
            if value is MISSING:
                continue
            try:
                stamps.append(parse_timestamp(value))
            except ValueError:
                continue
        if stamps:
            reference = parse_timestamp(now) if now else datetime.now(_UTC)
            minimum, maximum = min(stamps), max(stamps)
            age = max(0, int((reference - maximum).total_seconds()))
            freshness = {
                "available": True,
                "field": time_field,
                "oldest": minimum.isoformat().replace("+00:00", "Z"),
                "newest": maximum.isoformat().replace("+00:00", "Z"),
                "age_seconds": age,
                "stale": max_age_seconds is not None and age > max_age_seconds,
            }

    issues: list[str] = []
    for report in field_reports:
        if report["null_ratio"] > 0.5:
            issues.append(f"high_null_ratio:{report['field']}")
        if report["type_count"] > 1:
            issues.append(f"mixed_types:{report['field']}")
    if duplicates["duplicate_records"]:
        issues.append("duplicate_records")
    if freshness.get("stale"):
        issues.append("stale_dataset")
    return {
        "dataset": dataset,
        "record_count": len(items),
        "fields": field_reports,
        "duplicates": {
            "method": duplicates["method"],
            "group_count": len(duplicates["groups"]),
            "duplicate_records": duplicates["duplicate_records"],
        },
        "freshness": freshness,
        "issue_count": len(issues),
        "issues": issues,
    }


def schema_snapshot(
    records: Iterable[Mapping[str, Any]],
    *,
    source: str = "default",
    max_depth: int = 4,
    max_items: int = 64,
) -> dict[str, Any]:
    """Infer a schema fingerprint for one import of a source (G-1094)."""

    items = _records(records)
    max_depth = _bounded_int(max_depth, "max_depth", 0, 16)
    fields: dict[str, dict[str, Any]] = {}

    def visit(value: Any, path: str, depth: int) -> None:
        if depth > max_depth or len(fields) >= MAX_FIELDS or not path:
            return
        entry = fields.setdefault(
            path,
            {"types": set(), "present": 0, "nulls": 0, "depth": depth},
        )
        entry["present"] += 1
        entry["types"].add(_type_name(value))
        if value is None:
            entry["nulls"] += 1
        if isinstance(value, Mapping):
            for key, item in value.items():
                if isinstance(key, str) and key:
                    visit(item, f"{path}.{key}", depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value[:max_items]:
                visit(item, f"{path}[]", depth + 1)

    for record in items:
        visit(record, "root", 0)
    normalised = {
        name: {
            "types": sorted(value["types"]),
            "present": value["present"],
            "nulls": value["nulls"],
            "depth": value["depth"],
        }
        for name, value in sorted(fields.items())
    }
    snapshot = {
        "format_version": FORMAT_VERSION,
        "source": source,
        "record_count": len(items),
        "captured_at": _utc_now(),
        "fields": normalised,
    }
    snapshot["sha256"] = _digest(
        {"source": source, "fields": normalised, "record_count": len(items)}
    )
    return snapshot


def schema_diff(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    """Compare two snapshots without changing either import (G-1094)."""

    left = before.get("fields", {})
    right = after.get("fields", {})
    added = sorted(set(right) - set(left))
    removed = sorted(set(left) - set(right))
    type_changes: list[dict[str, Any]] = []
    nullability_changes: list[dict[str, Any]] = []
    for name in sorted(set(left) & set(right)):
        old_types, new_types = set(left[name].get("types", [])), set(right[name].get("types", []))
        if old_types != new_types:
            type_changes.append({"path": name, "before": sorted(old_types), "after": sorted(new_types)})
        old_nulls, new_nulls = left[name].get("nulls", 0), right[name].get("nulls", 0)
        if (old_nulls > 0) != (new_nulls > 0):
            nullability_changes.append({"path": name, "before": old_nulls, "after": new_nulls})
    return {
        "source_before": before.get("source"),
        "source_after": after.get("source"),
        "changed": bool(added or removed or type_changes or nullability_changes),
        "added_fields": added,
        "removed_fields": removed,
        "type_changes": type_changes,
        "nullability_changes": nullability_changes,
    }


class DriftMonitor:
    """Schema-drift alerts that never silently correct data (G-1095)."""

    def __init__(self) -> None:
        self._baselines: dict[str, dict[str, Any]] = {}
        self._alerts: list[dict[str, Any]] = []
        self._sequence = itertools.count(1)

    def baseline(self, source: str, records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
        snapshot = schema_snapshot(records, source=source)
        self._baselines[source] = snapshot
        return snapshot

    def observe(self, source: str, records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
        if source not in self._baselines:
            self.baseline(source, [])
        current = schema_snapshot(records, source=source)
        diff = schema_diff(self._baselines[source], current)
        alerts: list[dict[str, Any]] = []
        for kind, items in (
            ("added_field", diff["added_fields"]),
            ("removed_field", diff["removed_fields"]),
        ):
            for path in items:
                alerts.append(self._alert(source, kind, path))
        for change in diff["type_changes"]:
            alerts.append(self._alert(source, "type_change", change["path"], before=change["before"], after=change["after"]))
        for change in diff["nullability_changes"]:
            alerts.append(self._alert(source, "nullability_change", change["path"], before=change["before"], after=change["after"]))
        return {
            "source": source,
            "changed": diff["changed"],
            "diff": diff,
            "alerts": alerts,
            "data_corrected": False,
        }

    def _alert(self, source: str, kind: str, path: str, **extra: Any) -> dict[str, Any]:
        severity = "warning" if kind in {"removed_field", "type_change"} else "info"
        alert = {
            "id": f"drift-{next(self._sequence):06d}",
            "source": source,
            "kind": kind,
            "path": path,
            "severity": severity,
            "detected_at": _utc_now(),
            "acknowledged": False,
            "auto_corrected": False,
        }
        alert.update(extra)
        self._alerts.append(alert)
        return dict(alert)

    def alerts(self, *, source: str | None = None, acknowledged: bool | None = None) -> list[dict[str, Any]]:
        return [
            dict(alert)
            for alert in self._alerts
            if (source is None or alert["source"] == source)
            and (acknowledged is None or alert["acknowledged"] == acknowledged)
        ]

    def acknowledge(self, identifier: str) -> dict[str, Any]:
        for alert in self._alerts:
            if alert["id"] == identifier:
                alert["acknowledged"] = True
                return dict(alert)
        raise KeyError(f"unknown drift alert: {identifier}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": FORMAT_VERSION,
            "baselines": {key: dict(value) for key, value in self._baselines.items()},
            "alerts": [dict(alert) for alert in self._alerts],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DriftMonitor":
        monitor = cls()
        monitor._baselines.update(data.get("baselines", {}))
        monitor._alerts.extend(data.get("alerts", []))
        highest = 0
        for alert in monitor._alerts:
            match = re.match(r"drift-(\d+)", alert.get("id", ""))
            if match:
                highest = max(highest, int(match.group(1)))
        monitor._sequence = itertools.count(highest + 1)
        return monitor


# ---------------------------------------------------------------------------
# G-1096 / G-1097 / G-1098 - cost, memory budgets and resumable batches
# ---------------------------------------------------------------------------


class IngestionCostTracker:
    """Ledger of ingestion cost by parser, file and line count (G-1096)."""

    def __init__(self, *, cost_per_mb: float = 0.0, cost_per_1k_lines: float = 0.0) -> None:
        self.cost_per_mb = float(cost_per_mb)
        self.cost_per_1k_lines = float(cost_per_1k_lines)
        self._entries: list[dict[str, Any]] = []

    def record(
        self,
        parser: str,
        source_file: str,
        *,
        lines: int,
        bytes_: int = 0,
        duration_ms: float = 0.0,
        accepted: int | None = None,
        rejected: int = 0,
        errors: int = 0,
    ) -> dict[str, Any]:
        if not isinstance(parser, str) or not parser or not isinstance(source_file, str) or not source_file:
            raise ValueError("parser and source_file must be non-empty strings")
        for name, value in (("lines", lines), ("bytes_", bytes_), ("rejected", rejected), ("errors", errors)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        entry = {
            "parser": parser,
            "source_file": source_file,
            "lines": lines,
            "bytes": bytes_,
            "duration_ms": round(float(duration_ms), 3),
            "accepted": lines - rejected if accepted is None else accepted,
            "rejected": rejected,
            "errors": errors,
            "cost_units": self._cost(lines, bytes_),
            "recorded_at": _utc_now(),
        }
        self._entries.append(entry)
        return dict(entry)

    def _cost(self, lines: int, bytes_: int) -> float:
        return round(bytes_ / 1_048_576 * self.cost_per_mb + lines / 1000.0 * self.cost_per_1k_lines, 6)

    def report(self, *, top: int = 10) -> dict[str, Any]:
        top = _bounded_int(top, "top", 1, 50)
        by_parser: dict[str, dict[str, Any]] = defaultdict(lambda: {"jobs": 0, "lines": 0, "bytes": 0, "duration_ms": 0.0, "cost_units": 0.0})
        by_file: dict[str, dict[str, Any]] = defaultdict(lambda: {"jobs": 0, "lines": 0, "bytes": 0, "duration_ms": 0.0, "cost_units": 0.0})
        for entry in self._entries:
            for mapping, key in ((by_parser, entry["parser"]), (by_file, entry["source_file"])):
                row = mapping[key]
                row["jobs"] += 1
                row["lines"] += entry["lines"]
                row["bytes"] += entry["bytes"]
                row["duration_ms"] += entry["duration_ms"]
                row["cost_units"] += entry["cost_units"]
        totals = {
            "jobs": len(self._entries),
            "lines": sum(entry["lines"] for entry in self._entries),
            "bytes": sum(entry["bytes"] for entry in self._entries),
            "duration_ms": round(sum(entry["duration_ms"] for entry in self._entries), 3),
            "cost_units": round(sum(entry["cost_units"] for entry in self._entries), 6),
        }

        def ranked(mapping: dict[str, dict[str, Any]], label: str) -> list[dict[str, Any]]:
            rows = []
            for key, values in mapping.items():
                row = {label: key, **values}
                row["duration_ms"] = round(row["duration_ms"], 3)
                row["cost_units"] = round(row["cost_units"], 6)
                rows.append(row)
            return sorted(rows, key=lambda row: (-row["cost_units"], -row["lines"], str(row[label])))[:top]

        return {"totals": totals, "by_parser": ranked(by_parser, "parser"), "by_file": ranked(by_file, "source_file")}


class MemoryLimitExceeded(Exception):
    """A job reported more bytes than its memory budget allows (G-1097)."""

    def __init__(self, used: int, limit: int) -> None:
        self.used = used
        self.limit = limit
        super().__init__(f"memory budget exceeded: {used} > {limit}")


class JobCancelled(Exception):
    """Cooperative cancellation requested for an ingestion job (G-1097)."""


class MemoryBudget:
    """Accounting-only byte budget; it never allocates or frees memory."""

    def __init__(self, limit_bytes: int = 64 * 1024 * 1024, *, warn_ratio: float = 0.8) -> None:
        self.limit_bytes = _bounded_int(limit_bytes, "limit_bytes", 1, 1 << 40)
        self.warn_ratio = float(warn_ratio)
        if not 0.0 <= self.warn_ratio <= 1.0:
            raise ValueError("warn_ratio must be in [0, 1]")
        self.used_bytes = 0
        self.peak_bytes = 0
        self.warnings: list[int] = []

    @property
    def remaining(self) -> int:
        return max(0, self.limit_bytes - self.used_bytes)

    def consume(self, size: int) -> int:
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("size must be a non-negative integer")
        total = self.used_bytes + size
        if total > self.limit_bytes:
            # The offending allocation was never retained, so it is not charged.
            raise MemoryLimitExceeded(total, self.limit_bytes)
        self.used_bytes = total
        self.peak_bytes = max(self.peak_bytes, self.used_bytes)
        if self.used_bytes >= self.limit_bytes * self.warn_ratio and not self.warnings:
            self.warnings.append(self.used_bytes)
        return self.used_bytes

    def release(self, size: int) -> int:
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("size must be a non-negative integer")
        self.used_bytes = max(0, self.used_bytes - size)
        return self.used_bytes


class IngestionJob:
    """Cancellable ingestion job with a :class:`MemoryBudget` guard."""

    def __init__(self, name: str, *, budget: MemoryBudget | None = None) -> None:
        if not isinstance(name, str) or not name:
            raise ValueError("name must be a non-empty string")
        self.name = name
        self.budget = budget or MemoryBudget()
        self.cancelled = False
        self.cancel_reason: str | None = None

    def cancel(self, reason: str = "operator") -> None:
        """Request cooperative cancellation; running work stops at a checkpoint."""

        self.cancelled = True
        self.cancel_reason = reason

    def checkpoint(self) -> None:
        if self.cancelled:
            raise JobCancelled(self.cancel_reason or "operator")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cancelled": self.cancelled,
            "cancel_reason": self.cancel_reason,
            "used_bytes": self.budget.used_bytes,
            "peak_bytes": self.budget.peak_bytes,
            "limit_bytes": self.budget.limit_bytes,
        }


def run_ingestion_job(
    job: IngestionJob,
    items: Iterable[Any],
    *,
    handler: Callable[[Any, IngestionJob], Any] | None = None,
    size_of: Callable[[Any], int] | None = None,
    max_items: int | None = None,
) -> dict[str, Any]:
    """Process items until cancellation; no thread is killed (G-1097)."""

    processed = 0
    failed = 0
    if max_items is None and isinstance(items, (list, tuple)):
        max_items = len(items)
    for item in items:
        if max_items is not None and processed + failed >= max_items:
            break
        try:
            job.checkpoint()
            if size_of is not None:
                job.budget.consume(size_of(item))
            if handler is not None:
                handler(item, job)
            job.checkpoint()
            processed += 1
        except JobCancelled:
            break
        except MemoryLimitExceeded as exc:
            job.cancel(f"memory_budget:{exc.used}>{exc.limit}")
            break
        except Exception:
            failed += 1
    return {
        "job": job.name,
        "processed": processed,
        "failed": failed,
        "cancelled": job.cancelled,
        "cancel_reason": job.cancel_reason,
        "used_bytes": job.budget.used_bytes,
        "peak_bytes": job.budget.peak_bytes,
    }


class BatchRunner:
    """Run a parser in small batches with atomically persisted progress (G-1098)."""

    def __init__(
        self,
        state_path: str | Path,
        *,
        parser_name: str = "parser",
        version: int = 1,
        batch_size: int = 100,
    ) -> None:
        self.state_path = Path(state_path)
        self.parser_name = parser_name
        self.version = _bounded_int(version, "version", 1, 1_000_000)
        self.batch_size = _bounded_int(batch_size, "batch_size", 1, 100_000)

    def progress(self) -> dict[str, Any]:
        state = self.load()
        if state is None:
            return {"started": False, "processed": 0, "batches": 0, "percent": 0.0}
        total = state.get("total") or 0
        processed = state.get("processed", 0)
        return {
            "started": True,
            "processed": processed,
            "batches": len(state.get("batches", [])),
            "percent": round(processed / total * 100, 2) if total else 0.0,
        }

    def load(self) -> dict[str, Any] | None:
        state = _read_json(self.state_path)
        if not state or state.get("format_version") != FORMAT_VERSION:
            return None
        supplied = state.pop("sha256", None)
        if supplied != _digest(state):
            return None
        if state.get("parser_name") != self.parser_name or state.get("version") != self.version:
            return None
        return state

    def save(self, state: dict[str, Any]) -> None:
        payload = dict(state)
        payload["format_version"] = FORMAT_VERSION
        payload["parser_name"] = self.parser_name
        payload["version"] = self.version
        payload["updated_at"] = _utc_now()
        payload["sha256"] = _digest(payload)
        _atomic_write(self.state_path, json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")

    def run(
        self,
        items: Sequence[Any],
        parse: Callable[[list[Any]], Any],
        *,
        resume: bool = True,
        total: int | None = None,
    ) -> dict[str, Any]:
        state = self.load() if resume else None
        offset = state.get("offset", 0) if state else 0
        batches = list(state.get("batches", [])) if state else []
        processed = state.get("processed", 0) if state else 0
        failed = state.get("failed", 0) if state else 0
        warnings: list[str] = []
        if state is None and resume and self.state_path.exists():
            warnings.append("state_ignored")
        overall = total if total is not None else len(items)
        outputs: list[Any] = []
        for start in range(offset, len(items), self.batch_size):
            # Derive the number from the offset so a resumed run cannot reuse
            # batch numbers already persisted for earlier chunks.
            batch_index = start // self.batch_size
            chunk = list(items[start : start + self.batch_size])
            try:
                result = parse(chunk)
                outputs.append(result)
                batches.append(
                    {
                        "batch": batch_index,
                        "start": start,
                        "end": start + len(chunk),
                        "sha256": _digest(result),
                    }
                )
                processed += len(chunk)
            except Exception as exc:
                failed += len(chunk)
                batches.append(
                    {
                        "batch": batch_index,
                        "start": start,
                        "end": start + len(chunk),
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
            checkpoint = {
                "offset": start + len(chunk),
                "processed": processed,
                "failed": failed,
                "total": overall,
                "batches": batches,
            }
            self.save(checkpoint)
        final = self.load() or {
            "offset": len(items),
            "processed": processed,
            "failed": failed,
            "total": overall,
            "batches": batches,
        }
        return {
            "parser_name": self.parser_name,
            "resumed_from": offset,
            "batch_count": len(batches),
            "processed": final.get("processed", 0),
            "failed": final.get("failed", 0),
            "outputs": outputs,
            "warnings": warnings,
            "state": final,
        }


# ---------------------------------------------------------------------------
# G-1099 / G-1100 - parser contract and generated field documentation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParserContract:
    """Declared input/output contract and limits for an internal parser (G-1099)."""

    name: str
    version: str
    accepts: str
    output_fields: Mapping[str, str]
    max_input_bytes: int = 8 * 1024 * 1024
    max_output_items: int = 100_000
    max_depth: int = 16
    description: str = ""

    def __post_init__(self) -> None:
        if not self.name or not self.version or not self.accepts:
            raise ValueError("name, version and accepts must be non-empty strings")
        if self.accepts not in {"bytes", "text", "json", "mapping"}:
            raise ValueError("accepts must be bytes, text, json or mapping")
        if not isinstance(self.output_fields, Mapping) or not self.output_fields:
            raise ValueError("output_fields must be a non-empty mapping")
        for key, value in self.output_fields.items():
            if not isinstance(key, str) or not key or not isinstance(value, str) or not value:
                raise ValueError("field names and types must be non-empty strings")
        for attribute in ("max_input_bytes", "max_output_items", "max_depth"):
            value = getattr(self, attribute)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{attribute} must be a positive integer")

    def validate_input(self, data: Any) -> list[str]:
        errors: list[str] = []
        if self.accepts == "bytes":
            if not isinstance(data, (bytes, bytearray, memoryview)):
                errors.append("expected_bytes")
            else:
                size = len(bytes(data))
                if size > self.max_input_bytes:
                    errors.append(f"input_bytes:{size}>{self.max_input_bytes}")
        elif self.accepts == "text":
            if not isinstance(data, str):
                errors.append("expected_text")
            elif len(data.encode("utf-8")) > self.max_input_bytes:
                errors.append("input_bytes_exceeded")
        elif self.accepts == "json":
            if isinstance(data, (bytes, bytearray, memoryview)):
                if len(bytes(data)) > self.max_input_bytes:
                    errors.append("input_bytes_exceeded")
            elif not isinstance(data, (str, Mapping, list, tuple, int, float, bool)) and data is not None:
                errors.append("expected_json")
        elif not isinstance(data, Mapping):
            errors.append("expected_mapping")
        return errors

    def validate_output(self, output: Any) -> tuple[list[str], list[str]]:
        errors: list[str] = []
        warnings: list[str] = []
        rows = output if isinstance(output, list) else [output]
        if len(rows) > self.max_output_items:
            errors.append(f"output_items:{len(rows)}>{self.max_output_items}")
        for position, row in enumerate(rows):
            if not isinstance(row, Mapping):
                errors.append(f"row_{position}_not_mapping")
                continue
            for name, declared in self.output_fields.items():
                if name not in row:
                    if declared != "optional":
                        errors.append(f"row_{position}_missing:{name}")
                    continue
                actual = _type_name(row[name])
                if declared not in {actual, "any", "optional"}:
                    errors.append(f"row_{position}_type:{name}:{actual}!={declared}")
            for extra in row.keys() - self.output_fields.keys():
                warnings.append(f"row_{position}_unknown_field:{extra}")
        return errors, warnings

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": FORMAT_VERSION,
            "name": self.name,
            "version": self.version,
            "accepts": self.accepts,
            "output_fields": dict(self.output_fields),
            "max_input_bytes": self.max_input_bytes,
            "max_output_items": self.max_output_items,
            "max_depth": self.max_depth,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ParserContract":
        return cls(
            name=data["name"],
            version=data["version"],
            accepts=data["accepts"],
            output_fields=data["output_fields"],
            max_input_bytes=data.get("max_input_bytes", 8 * 1024 * 1024),
            max_output_items=data.get("max_output_items", 100_000),
            max_depth=data.get("max_depth", 16),
            description=data.get("description", ""),
        )


@dataclass
class ParserResult:
    """Outcome of one contract-checked parser invocation (G-1099)."""

    contract: str
    version: str
    status: str
    output: Any = None
    diagnostics: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract": self.contract,
            "version": self.version,
            "status": self.status,
            "output": self.output,
            "diagnostics": list(self.diagnostics),
            "elapsed_ms": self.elapsed_ms,
        }


def invoke_parser(
    parser: Callable[[Any], Any],
    data: Any,
    contract: ParserContract,
) -> ParserResult:
    """Call a parser only through its declared contract; capture all failures."""

    started = time.monotonic()
    input_errors = contract.validate_input(data)
    if input_errors:
        return ParserResult(contract.name, contract.version, "rejected_input", diagnostics=input_errors, elapsed_ms=round((time.monotonic() - started) * 1000, 3))
    try:
        output = parser(data)
    except Exception as exc:
        return ParserResult(
            contract.name,
            contract.version,
            "error",
            diagnostics=[f"{type(exc).__name__}: {exc}"],
            elapsed_ms=round((time.monotonic() - started) * 1000, 3),
        )
    errors, warnings = contract.validate_output(output)
    status = "ok" if not errors else "invalid_output"
    return ParserResult(
        contract.name,
        contract.version,
        status,
        output=output,
        diagnostics=errors + warnings,
        elapsed_ms=round((time.monotonic() - started) * 1000, 3),
    )


def document_parser(
    contract: ParserContract,
    *,
    sample: Any = None,
    generated_at: str | None = None,
) -> str:
    """Generate Markdown field documentation from a parser contract (G-1100)."""

    lines = [
        f"# {contract.name} v{contract.version}",
        "",
        contract.description or "Parser de artefatos (documentação gerada automaticamente).",
        "",
        "## Contrato de entrada",
        "",
        f"- Formato aceito: `{contract.accepts}`",
        f"- Tamanho máximo de entrada: {contract.max_input_bytes} bytes",
        f"- Profundidade máxima: {contract.max_depth}",
        "",
        "## Campos produzidos",
        "",
        "| Campo | Tipo | Obrigatório |",
        "| --- | --- | --- |",
    ]
    for name, kind in sorted(contract.output_fields.items()):
        lines.append(f"| `{name}` | `{kind}` | {'não' if kind == 'optional' else 'sim'} |")
    lines.extend(
        [
            "",
            "## Limites",
            "",
            f"- Itens máximos na saída: {contract.max_output_items}",
            f"- Campos declarados: {len(contract.output_fields)}",
            "- Campos não declarados são sinalizados como aviso, nunca descartados silenciosamente.",
            "",
            "## Exemplo de saída",
            "",
            "```json",
            json.dumps(sample if sample is not None else {name: "<exemplo>" for name in sorted(contract.output_fields)}, ensure_ascii=False, indent=2, sort_keys=True),
            "```",
            "",
        ]
    )
    if generated_at:
        lines.extend([f"_Gerado em {generated_at}._", ""])
    return "\n".join(lines)


def document_parsers(
    contracts: Iterable[ParserContract],
    *,
    samples: Mapping[str, Any] | None = None,
    generated_at: str | None = None,
) -> str:
    """Generate a combined Markdown reference for several parsers (G-1100)."""

    collection = list(contracts)
    header = [
        "# Catálogo de campos dos parsers",
        "",
        "Documentação gerada a partir dos contratos internos; nenhum dado é alterado.",
        "",
    ]
    if generated_at:
        header.extend([f"_Gerado em {generated_at}._", ""])
    header.append("")
    sections = [
        document_parser(contract, sample=(samples or {}).get(contract.name), generated_at=None)
        for contract in sorted(collection, key=lambda item: item.name)
    ]
    return "\n---\n\n".join(["\n".join(header), *sections])
