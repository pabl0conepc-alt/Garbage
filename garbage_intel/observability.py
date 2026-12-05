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

import hashlib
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
    if len(text) > MAX_TEXT_CHARS:
        raise ValidationError(f"{label} exceeds {MAX_TEXT_CHARS} characters")
    return text


def _timestamp(value: Any) -> float:
    if isinstance(value, bool):
        raise ValidationError("timestamp must be ISO-8601 text or epoch seconds")
    if isinstance(value, (int, float)):
        moment = float(value)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError as exc:
            raise ValidationError(f"timestamp is not ISO-8601 text: {text[:40]}") from exc
    else:
        raise ValidationError("timestamp is required (ISO-8601 text or epoch seconds)")
    if not math.isfinite(moment):
        raise ValidationError("timestamp must be finite")
    return moment


def _stamp(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    items = _parsed(records)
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
    items = _parsed(records)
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


def correlate_telemetry(
    logs: Any, metrics: Any, *, window_seconds: float = 60.0
) -> dict[str, Any]:
    """Pair each metric with the nearest unused log of the same service.

    A pair exists only when both records share ``service`` and the absolute
    time difference is at most ``window_seconds``. Metrics are processed in
    chronological order, so the same input always yields the same pairs.
    """
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
        raise ValidationError("window_seconds must be a positive number")
    window = float(window_seconds)
    if not math.isfinite(window) or not 0 < window <= MAX_WINDOW_SECONDS:
        raise ValidationError(f"window_seconds must be between 0 and {MAX_WINDOW_SECONDS:g}")
    log_items = _parsed(logs)
    metric_items = _parsed(metrics)
    used: set[int] = set()
    pairs: list[dict[str, Any]] = []
    unpaired_metrics: list[int] = []
    for metric_index in sorted(
        range(len(metric_items)),
        key=lambda index: (metric_items[index]["timestamp"], index),
    ):
        metric = metric_items[metric_index]
        best: tuple[float, int] | None = None
        for log_index, log in enumerate(log_items):
            if log_index in used or log["service"] != metric["service"]:
                continue
            delta = abs(log["timestamp"] - metric["timestamp"])
            if delta > window:
                continue
            if best is None or (delta, log_index) < best:
                best = (delta, log_index)
        if best is None:
            unpaired_metrics.append(metric_index)
            continue
        used.add(best[1])
        pairs.append(
            {
                "metric": metric["metric"],
                "service": metric["service"],
                "value": metric["value"],
                "log": log_items[best[1]]["message"] or log_items[best[1]]["stamp"],
                "delta_seconds": best[0],
            }
        )
    return {
        "pairs": pairs,
        "unpaired_metrics": unpaired_metrics,
        "unpaired_logs": [index for index in range(len(log_items)) if index not in used],
        "counts": {
            "pairs": len(pairs),
            "unpaired_metrics": len(unpaired_metrics),
            "unpaired_logs": len(log_items) - len(used),
        },
    }


def detect_telemetry_changes(before: Any, after: Any) -> dict[str, Any]:
    """Compare two exports by stable key: added, removed and changed records."""
    old = {_identity(item): item for item in _parsed(before)}
    new = {_identity(item): item for item in _parsed(after)}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = []
    for key in sorted(set(old) & set(new)):
        fields = [
            field
            for field in ("timestamp", "severity", "message", "value")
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


def telemetry_report(records: Any) -> dict[str, Any]:
    """Join inventory, validation and integrity into one deterministic report."""
    inventory = inventory_telemetry(records)
    validation = validate_telemetry(records)
    integrity = verify_telemetry_integrity(records)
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
    if not validation["valid"]:
        reason_codes.add("invalid_records")
    summary = (
        f"{inventory['records']} record(s) from {len(inventory['by_source'])} source(s): "
        f"{kinds.get('log', 0)} log(s), {kinds.get('metric', 0)} metric(s), "
        f"{kinds.get('trace', 0)} trace(s)."
    )
    lines = [
        f"range: {inventory['time_range']}",
        f"services: {', '.join(inventory['by_service']) or 'none'}",
        f"digest: {integrity['digest']}",
    ]
    lines.extend(f"issue: {issue}" for issue in integrity["issues"])
    lines.extend(f"problem: {problem}" for problem in validation["problems"])
    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "records": inventory["records"],
            "kind": kinds,
            "service": inventory["by_service"],
            "time_range": inventory["time_range"],
            "digest": integrity["digest"],
            "valid": integrity["valid"] and validation["valid"],
        },
        "reason_codes": sorted(reason_codes),
    }
