"""Offline observability helpers over analyst-supplied logs and metrics.

No collector, agent or socket lives here: every function reads a list of
records that the analyst already exported. A record is a mapping with
``timestamp`` (ISO-8601 text or epoch seconds), ``source``, ``service`` and
``kind`` (``log``/``metric``/``trace``); a metric also carries ``metric``
and a finite numeric ``value``. Optional fields are ``severity``,
``message``.

* ``inventory_telemetry`` counts records by source, service, kind and
  severity and reports the observed time range.
* ``validate_telemetry`` checks each record and returns every problem at
  once instead of aborting on the first one.
* ``verify_telemetry_integrity`` flags duplicates and out-of-order
  timestamps and hashes the normalised content.
* ``index_telemetry`` builds deterministic indexes by service and severity.
* ``correlate_telemetry`` pairs metrics with the nearest log of the same
  service inside a time window.
* ``detect_telemetry_changes`` compares two exports by stable key.
* ``telemetry_report`` joins inventory, integrity and a short summary.

All inputs are bounded (``MAX_TELEMETRY_RECORDS``, ``MAX_TEXT_CHARS``) and
every output is deterministic: mappings are sorted and lists keep a stable
order.
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import io
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Mapping

from .errors import ValidationError

MAX_TELEMETRY_RECORDS = 100_000
MAX_TEXT_CHARS = 4096
MAX_WINDOW_SECONDS = 86400.0
KINDS = ("log", "metric", "trace")
# Range representable by datetime (years 1..9999); keeps fromtimestamp safe.
MIN_TIMESTAMP = -62135596800.0
MAX_TIMESTAMP = 253402300799.0


def _as_records(value: Any) -> list[Any]:
    if not isinstance(value, (list, tuple)):
        raise ValidationError("records must be a list of objects")
    if len(value) > MAX_TELEMETRY_RECORDS:
        raise ValidationError(f"records exceed {MAX_TELEMETRY_RECORDS} entries")
    return list(value)


def _text(value: Any, label: str, *, required: bool = True) -> str:
    if value is None:
        if required:
            raise ValidationError(f"{label} is required")
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be text")
    text = value.strip()
    if any("\ud800" <= char <= "\udfff" for char in text):
        raise ValidationError(f"{label} must not contain surrogate code points")
    if len(text) > MAX_TEXT_CHARS:
        raise ValidationError(f"{label} exceeds {MAX_TEXT_CHARS} characters")
    return text


def _timestamp(value: Any) -> float:
    if isinstance(value, bool):
        raise ValidationError("timestamp must be ISO-8601 text or epoch seconds")
    if isinstance(value, (int, float)):
        try:
            moment = float(value)
        except OverflowError as exc:
            raise ValidationError("timestamp is out of range") from exc
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"timestamp is not ISO-8601 text: {text[:40]}") from exc
        # A timestamp without an offset is UTC, never the host's local time.
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        moment = parsed.timestamp()
    else:
        raise ValidationError("timestamp is required (ISO-8601 text or epoch seconds)")
    if not math.isfinite(moment):
        raise ValidationError("timestamp must be finite")
    if not MIN_TIMESTAMP <= moment <= MAX_TIMESTAMP:
        raise ValidationError("timestamp is out of range")
    return moment


def _stamp(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        return value.strip()
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError) as exc:
        raise ValidationError("timestamp is out of range for this platform") from exc


def _record(value: Any, index: int) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"records[{index}] must be an object")
    kind = _text(value.get("kind"), f"records[{index}].kind")
    if kind not in KINDS:
        raise ValidationError(
            f"records[{index}].kind must be one of: {', '.join(KINDS)}"
        )
    try:
        moment = _timestamp(value.get("timestamp"))
    except ValidationError as exc:
        raise ValidationError(f"records[{index}]: {exc}") from exc
    item: dict[str, Any] = {
        "timestamp": moment,
        "stamp": _stamp(value.get("timestamp")),
        "source": _text(value.get("source"), f"records[{index}].source"),
        "service": _text(value.get("service"), f"records[{index}].service"),
        "kind": kind,
        "severity": _text(
            value.get("severity"), f"records[{index}].severity", required=False
        ).lower()
        or None,
        "message": _text(
            value.get("message"), f"records[{index}].message", required=False
        )
        or None,
        "metric": _text(
            value.get("metric"), f"records[{index}].metric", required=False
        )
        or None,
        "value": None,
    }
    if kind == "metric":
        if item["metric"] is None:
            raise ValidationError(f"records[{index}].metric is required for a metric")
        number = value.get("value")
        if (
            isinstance(number, bool)
            or not isinstance(number, (int, float))
            or not math.isfinite(float(number))
        ):
            raise ValidationError(
                f"records[{index}].value must be a finite number for a metric"
            )
        item["value"] = float(number)
    return item


def _parsed(records: Any) -> list[dict[str, Any]]:
    return [_record(item, index) for index, item in enumerate(_as_records(records))]


def _sorted_counts(values: Any) -> dict[str, int]:
    return dict(sorted(Counter(values).items()))


def _key(item: Mapping[str, Any]) -> tuple:
    return (
        item["source"],
        item["service"],
        item["kind"],
        item["metric"] or "",
        item["message"] or "",
        item["severity"] or "",
        item["timestamp"],
        item["value"] if item["value"] is not None else "",
    )


def _identity(item: Mapping[str, Any]) -> tuple:
    """Stable identity for change detection: value and severity may change."""
    return (
        item["source"],
        item["service"],
        item["kind"],
        item["metric"] or "",
        item["message"] or "",
        item["timestamp"],
    )


def inventory_telemetry(records: Any) -> dict[str, Any]:
    """Count records by source, service, kind and severity, plus the time range."""
    return _inventory(_parsed(records))


def _inventory(items: list[dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(items, key=lambda item: (item["timestamp"], _key(item)))
    return {
        "records": len(items),
        "by_source": _sorted_counts(item["source"] for item in items),
        "by_service": _sorted_counts(item["service"] for item in items),
        "by_kind": _sorted_counts(item["kind"] for item in items),
        "by_severity": _sorted_counts(
            item["severity"] for item in items if item["severity"]
        ),
        "time_range": [ordered[0]["stamp"], ordered[-1]["stamp"]] if ordered else None,
    }


def validate_telemetry(records: Any) -> dict[str, Any]:
    """Check every record and return all problems at once (never aborts on one)."""
    raw = _as_records(records)
    problems: list[str] = []
    logs = metrics = 0
    for index, value in enumerate(raw):
        try:
            item = _record(value, index)
        except ValidationError as exc:
            problems.append(str(exc))
            continue
        if item["kind"] == "log":
            logs += 1
        elif item["kind"] == "metric":
            metrics += 1
    return {
        "valid": not problems,
        "problems": problems,
        "counts": {"records": len(raw), "logs": logs, "metrics": metrics},
    }


def verify_telemetry_integrity(records: Any) -> dict[str, Any]:
    """Flag duplicate records and out-of-order timestamps; hash the content."""
    return _integrity(_parsed(records))


def _integrity(items: list[dict[str, Any]]) -> dict[str, Any]:
    issues: list[str] = []
    seen: set[tuple] = set()
    previous: float | None = None
    for index, item in enumerate(items):
        key = _key(item)
        if key in seen:
            issues.append(f"records[{index}]: duplicate record")
        seen.add(key)
        if previous is not None and item["timestamp"] < previous:
            issues.append(f"records[{index}]: timestamp out of order")
        previous = item["timestamp"]
    canonical = sorted(
        json.dumps(item, sort_keys=True, ensure_ascii=False) for item in items
    )
    digest = hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()
    return {"valid": not issues, "issues": issues, "digest": digest}


def index_telemetry(records: Any) -> dict[str, Any]:
    """Deterministic indexes: chronological order, by service and by severity."""
    items = _parsed(records)
    by_service: dict[str, list[int]] = defaultdict(list)
    by_severity: dict[str, list[int]] = defaultdict(list)
    for index, item in enumerate(items):
        by_service[item["service"]].append(index)
        if item["severity"]:
            by_severity[item["severity"]].append(index)
    return {
        "ordered": sorted(range(len(items)), key=lambda index: (items[index]["timestamp"], index)),
        "by_service": {key: by_service[key] for key in sorted(by_service)},
        "by_severity": {key: by_severity[key] for key in sorted(by_severity)},
    }


class _Unused:
    """Union-find over sorted positions: nearest unused slot on each side.

    ``take`` retires a slot in O(alpha); ``nearest`` returns the closest
    remaining slot to the left and to the right (``-1``/``size`` when none).
    """

    def __init__(self, size: int) -> None:
        self.size = size
        self._left = list(range(size))
        self._right = list(range(size))

    @staticmethod
    def _find(parent: list[int], index: int) -> int:
        root = index
        while 0 <= root < len(parent) and parent[root] != root:
            root = parent[root]
        while 0 <= index < len(parent) and parent[index] != root:
            parent[index], index = root, parent[index]
        return root

    def take(self, index: int) -> None:
        self._left[index] = index - 1
        self._right[index] = index + 1

    def nearest(self, position: int) -> tuple[int, int]:
        if self.size == 0:
            return -1, -1
        left = self._find(self._left, min(position, self.size - 1))
        right = self._find(self._right, position) if position < self.size else -1
        return left, right


def correlate_telemetry(
    logs: Any, metrics: Any, *, window_seconds: float = 60.0
) -> dict[str, Any]:
    """Pair each metric with the nearest unused log of the same service.

    A pair exists only when both records share ``service`` and the absolute
    time difference is at most ``window_seconds``. Metrics are processed in
    chronological order and logs are matched through a per-service union-find,
    so the cost is O((metrics + logs) log logs) instead of a quadratic scan.
    """
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
        raise ValidationError("window_seconds must be a positive number")
    window = float(window_seconds)
    if not math.isfinite(window) or not 0 < window <= MAX_WINDOW_SECONDS:
        raise ValidationError(f"window_seconds must be between 0 and {MAX_WINDOW_SECONDS:g}")
    log_items = _parsed(logs)
    metric_items = _parsed(metrics)

    logs_by_service: dict[str, list[tuple[float, int]]] = defaultdict(list)
    for index, log in enumerate(log_items):
        logs_by_service[log["service"]].append((log["timestamp"], index))
    for bucket in logs_by_service.values():
        bucket.sort()
    unused = {service: _Unused(len(bucket)) for service, bucket in logs_by_service.items()}

    pairs: list[dict[str, Any]] = []
    unpaired_metrics: list[int] = []
    used_indexes: set[int] = set()
    for metric_index in sorted(
        range(len(metric_items)),
        key=lambda index: (metric_items[index]["timestamp"], index),
    ):
        metric = metric_items[metric_index]
        bucket = logs_by_service.get(metric["service"], [])
        if not bucket:
            unpaired_metrics.append(metric_index)
            continue
        position = bisect.bisect_left(bucket, (metric["timestamp"], -1))
        left, right = unused[metric["service"]].nearest(position)
        candidates = []
        if left >= 0:
            candidates.append(
                (abs(bucket[left][0] - metric["timestamp"]), bucket[left][1], left)
            )
        if right < len(bucket) and right != left:
            candidates.append(
                (abs(bucket[right][0] - metric["timestamp"]), bucket[right][1], right)
            )
        if not candidates or min(candidates)[0] > window:
            unpaired_metrics.append(metric_index)
            continue
        delta, log_index, slot = min(candidates)
        unused[metric["service"]].take(slot)
        used_indexes.add(log_index)
        pairs.append(
            {
                "metric": metric["metric"],
                "service": metric["service"],
                "value": metric["value"],
                "log": log_items[bucket[slot][1]]["message"] or log_items[bucket[slot][1]]["stamp"],
                "delta_seconds": delta,
            }
        )
    return {
        "pairs": pairs,
        "unpaired_metrics": unpaired_metrics,
        "unpaired_logs": [index for index in range(len(log_items)) if index not in used_indexes],
        "counts": {
            "pairs": len(pairs),
            "unpaired_metrics": len(unpaired_metrics),
            "unpaired_logs": len(log_items) - len(used_indexes),
        },
    }


def detect_telemetry_changes(before: Any, after: Any) -> dict[str, Any]:
    """Compare two exports by stable key: added, removed and changed records.

    Duplicate identities collapse to the last record of each export.
    """
    old = {_identity(item): item for item in _parsed(before)}
    new = {_identity(item): item for item in _parsed(after)}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = []
    for key in sorted(set(old) & set(new)):
        fields = [
            field
            for field in ("severity", "message", "value")
            if old[key][field] != new[key][field]
        ]
        if fields:
            changed.append({"key": list(key), "fields": fields})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


def _partition(records: Any) -> tuple[list[Any], list[dict[str, Any]], list[str]]:
    raw = _as_records(records)
    items: list[dict[str, Any]] = []
    problems: list[str] = []
    for index, value in enumerate(raw):
        try:
            items.append(_record(value, index))
        except ValidationError as exc:
            problems.append(str(exc))
    return raw, items, problems


def telemetry_report(records: Any) -> dict[str, Any]:
    """Join inventory, integrity and a summary into one deterministic report.

    Invalid records are reported in ``lines``/``reason_codes`` instead of
    aborting the whole report: the valid ones are still summarised.
    """
    raw, items, problems = _partition(records)
    inventory = _inventory(items)
    integrity = _integrity(items)
    kinds = inventory["by_kind"]
    reason_codes = set()
    if kinds.get("log"):
        reason_codes.add("logs_present")
    if kinds.get("metric"):
        reason_codes.add("metrics_present")
    if kinds.get("trace"):
        reason_codes.add("traces_present")
    if any("duplicate" in issue for issue in integrity["issues"]):
        reason_codes.add("duplicate_records")
    if any("out of order" in issue for issue in integrity["issues"]):
        reason_codes.add("out_of_order")
    if problems:
        reason_codes.add("invalid_records")
    summary = (
        f"{len(raw)} record(s) from {len(inventory['by_source'])} source(s): "
        f"{kinds.get('log', 0)} log(s), {kinds.get('metric', 0)} metric(s), "
        f"{kinds.get('trace', 0)} trace(s)."
    )
    if problems:
        summary += f" {len(problems)} invalid record(s)."
    lines = [
        f"range: {inventory['time_range']}",
        f"services: {', '.join(inventory['by_service']) or 'none'}",
        f"digest: {integrity['digest']}",
    ]
    lines.extend(f"issue: {issue}" for issue in integrity["issues"])
    lines.extend(f"problem: {problem}" for problem in problems)
    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "records": len(raw),
            "kind": kinds,
            "service": inventory["by_service"],
            "time_range": inventory["time_range"],
            "digest": integrity["digest"],
            "valid": integrity["valid"] and not problems,
        },
        "reason_codes": sorted(reason_codes),
    }


EXPORT_FIELDS = (
    "timestamp", "source", "service", "kind", "severity", "message", "metric", "value",
)


def compare_telemetry(left: Any, right: Any) -> dict[str, Any]:
    """Compare two exports: per-metric means (regressions/improvements) and log counts.

    A metric is keyed by ``service:metric``. ``delta`` is the right mean minus
    the left mean; ``regression`` is true only when a metric got worse (a
    higher mean), which is a lead for review, not a verdict.
    """
    left_items = _parsed(left)
    right_items = _parsed(right)

    def numbers(items: list[dict[str, Any]], service: str, metric: str) -> list[float]:
        return [
            item["value"]
            for item in items
            if item["kind"] == "metric"
            and item["service"] == service
            and item["metric"] == metric
            and item["value"] is not None
        ]

    keys = sorted(
        {
            (item["service"], item["metric"])
            for item in left_items + right_items
            if item["kind"] == "metric" and item["metric"]
        }
    )
    metrics: dict[str, Any] = {}
    regressions = improvements = 0
    for service, metric in keys:
        left_values = numbers(left_items, service, metric)
        right_values = numbers(right_items, service, metric)
        left_mean = sum(left_values) / len(left_values) if left_values else None
        right_mean = sum(right_values) / len(right_values) if right_values else None
        delta = (
            right_mean - left_mean
            if left_mean is not None and right_mean is not None
            else None
        )
        regression = delta is not None and delta > 0
        regressions += 1 if regression else 0
        improvements += 1 if delta is not None and delta < 0 else 0
        metrics[f"{service}:{metric}"] = {
            "left_count": len(left_values),
            "right_count": len(right_values),
            "left_mean": left_mean,
            "right_mean": right_mean,
            "delta": delta,
            "regression": regression,
        }
    services = sorted({item["service"] for item in left_items + right_items})
    logs = {
        service: {
            "left": sum(1 for item in left_items if item["service"] == service and item["kind"] == "log"),
            "right": sum(1 for item in right_items if item["service"] == service and item["kind"] == "log"),
        }
        for service in services
    }
    reason_codes = set()
    if regressions:
        reason_codes.add("metric_regressions")
    if improvements:
        reason_codes.add("metric_improvements")
    if not metrics:
        reason_codes.add("no_metrics")
    return {
        "metrics": metrics,
        "logs": logs,
        "counts": {
            "metrics": len(metrics),
            "regressions": regressions,
            "improvements": improvements,
        },
        "reason_codes": sorted(reason_codes),
    }


def export_telemetry(records: Any, *, fmt: str = "json") -> str:
    """Export records as deterministic ``json``, ``jsonl``, ``csv`` or ``text``.

    Only normalised fields are written; nothing is sent anywhere.
    """
    if fmt not in ("json", "jsonl", "csv", "text"):
        raise ValidationError("fmt must be one of: json, jsonl, csv, text")
    rows = [
        {
            "timestamp": item["stamp"],
            "source": item["source"],
            "service": item["service"],
            "kind": item["kind"],
            "severity": item["severity"] or "",
            "message": item["message"] or "",
            "metric": item["metric"] or "",
            "value": "" if item["value"] is None else item["value"],
        }
        for item in _parsed(records)
    ]
    if fmt == "json":
        return json.dumps(rows, sort_keys=True, ensure_ascii=False, indent=1)
    if fmt == "jsonl":
        return "\n".join(
            json.dumps(row, sort_keys=True, ensure_ascii=False) for row in rows
        )
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(EXPORT_FIELDS), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        return buffer.getvalue().rstrip("\n")
    kinds = Counter(row["kind"] for row in rows)
    lines = [
        f"records: {len(rows)}",
        f"services: {', '.join(sorted({row['service'] for row in rows}))}",
        "kinds: " + ", ".join(f"{key}={kinds[key]}" for key in sorted(kinds)),
    ]
    return "\n".join(lines)
