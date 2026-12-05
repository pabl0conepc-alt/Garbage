"""Offline secure-configuration baselines (capability "Configuração segura").

The analyst supplies a JSON document already exported from their tooling::

    {"baseline": [{"id": str, "target": str, "check": str,
                   "expected": str, "actual": str,
                   "severity": "low|medium|high|critical"}, ...]}

Everything here is pure and in-memory: the document is parsed, bounded,
normalised and compared, and nothing opens a socket, executes supplied content
or writes a file.  Results are plain dictionaries with deterministic ordering,
so the same input always produces the same report and the integrity digest is
stable across runs.

Limits are explicit: at most :data:`MAX_BASELINE_ENTRIES` records, at most
:data:`MAX_STRING_LENGTH` characters per field and at most
:data:`MAX_DOCUMENT_BYTES` bytes of JSON text.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from .errors import ValidationError
from typing import Any

MAX_BASELINE_ENTRIES = 100_000
"""Maximum number of records accepted in ``baseline``."""

MAX_STRING_LENGTH = 4096
"""Maximum length of a single baseline string field."""

MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
"""Maximum size of a JSON document supplied as text or bytes."""

BASELINE_FIELDS = ("id", "target", "check", "expected", "actual", "severity")
"""Canonical fields of a baseline record, in output order."""

SEVERITIES = ("low", "medium", "high", "critical")
"""Accepted severity values, from least to most severe."""

_REQUIRED_NON_EMPTY = ("id", "target", "check")


# ---------------------------------------------------------------------------
# Parsing and normalisation
# ---------------------------------------------------------------------------

def _load(document: Any) -> dict[str, Any]:
    """Accept a mapping or JSON text/bytes and return the top-level object."""
    if isinstance(document, Mapping):
        return dict(document)
    if isinstance(document, (bytes, bytearray, memoryview)):
        data = bytes(document)
        if len(data) > MAX_DOCUMENT_BYTES:
            raise ValidationError(f"baseline document exceeds {MAX_DOCUMENT_BYTES} bytes")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("baseline document bytes must be UTF-8 JSON") from exc
    elif isinstance(document, str):
        text = document
        if len(text) > MAX_DOCUMENT_BYTES:
            raise ValidationError(f"baseline document exceeds {MAX_DOCUMENT_BYTES} characters")
    else:
        raise ValidationError("baseline document must be a JSON object, text or bytes")
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValidationError("baseline document must be valid JSON") from exc
    if not isinstance(value, Mapping):
        raise ValidationError("baseline document must be a JSON object")
    return dict(value)


def _entries(document: Any) -> list[Mapping[str, Any]]:
    """Return the bounded ``baseline`` list; malformed document shape raises."""
    raw = _load(document)
    entries = raw.get("baseline")
    if not isinstance(entries, (list, tuple)):
        raise ValidationError("document.baseline must be a list")
    if len(entries) > MAX_BASELINE_ENTRIES:
        raise ValidationError(f"document.baseline exceeds {MAX_BASELINE_ENTRIES} entries")
    result: list[Mapping[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise ValidationError(f"baseline[{index}] must be an object")
        result.append(entry)
    return result


def _record_problems(entry: Mapping[str, Any], index: int) -> list[str]:
    """Structural problems of one record, in field order."""
    problems: list[str] = []
    for field in BASELINE_FIELDS:
        value = entry.get(field)
        if not isinstance(value, str):
            problems.append(f"baseline[{index}].{field}: must be a string")
            continue
        text = value.strip()
        if len(text) > MAX_STRING_LENGTH:
            problems.append(
                f"baseline[{index}].{field}: exceeds {MAX_STRING_LENGTH} characters"
            )
        if field in _REQUIRED_NON_EMPTY and not text:
            problems.append(f"baseline[{index}].{field}: must not be empty")
        if field == "severity" and text.lower() not in SEVERITIES:
            problems.append(
                f"baseline[{index}].severity: must be one of {', '.join(SEVERITIES)}"
            )
    return problems


def _record(entry: Mapping[str, Any], index: int, *, allow_empty: bool = False) -> dict[str, str]:
    """Normalise one record or raise ``ValidationError`` on structural problems."""
    problems = _record_problems(entry, index)
    if allow_empty:
        problems = [problem for problem in problems if not problem.endswith("must not be empty")]
    if problems:
        raise ValidationError(problems[0])
    record = {field: str(entry[field]).strip() for field in BASELINE_FIELDS}
    record["severity"] = record["severity"].lower()
    return record


def _records(document: Any, *, allow_empty: bool = False) -> list[dict[str, str]]:
    return [
        _record(entry, index, allow_empty=allow_empty)
        for index, entry in enumerate(_entries(document))
    ]


def _sort_key(record: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(record[field] for field in BASELINE_FIELDS)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _canonical_record(record: Mapping[str, str]) -> dict[str, str]:
    return {field: record[field] for field in BASELINE_FIELDS}


def _normalized_document(records: list[dict[str, str]]) -> dict[str, Any]:
    return {"baseline": [_canonical_record(record) for record in sorted(records, key=_sort_key)]}


def _digest(records: list[dict[str, str]]) -> str:
    payload = _canonical_json(_normalized_document(records)).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _one_line(value: str) -> str:
    return value.replace("\r", "\\r").replace("\n", "\\n")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def inventory_baselines(document: Any) -> dict[str, Any]:
    """Inventory baseline records by target and severity.

    Returns ``total``, ``by_target`` (sorted), ``by_severity`` (all four
    severities, in :data:`SEVERITIES` order) and ``items`` sorted by
    ``(id, target, check, expected, actual, severity)``.  Duplicate ids are
    kept: this is an inventory, not an index.
    """
    records = _records(document)
    by_target: dict[str, int] = {}
    by_severity = {severity: 0 for severity in SEVERITIES}
    for record in records:
        by_target[record["target"]] = by_target.get(record["target"], 0) + 1
        by_severity[record["severity"]] += 1
    return {
        "total": len(records),
        "by_target": {target: by_target[target] for target in sorted(by_target)},
        "by_severity": by_severity,
        "items": [_canonical_record(record) for record in sorted(records, key=_sort_key)],
    }


def validate_baselines(document: Any) -> dict[str, Any]:
    """Validate the structure of a baseline document.

    A document that is not an object with a ``baseline`` list of objects
    raises :class:`ValidationError`.  Problems inside a record (missing or
    mistyped fields, empty identifiers, unknown severity, oversized strings)
    are reported in ``problems`` instead, so every record can be checked in
    one pass.  ``counts`` has ``entries``, ``valid``, ``invalid`` and
    ``by_severity`` (valid records only).
    """
    entries = _entries(document)
    problems: list[str] = []
    valid = 0
    by_severity = {severity: 0 for severity in SEVERITIES}
    for index, entry in enumerate(entries):
        found = _record_problems(entry, index)
        problems.extend(found)
        if not found:
            valid += 1
            by_severity[str(entry["severity"]).strip().lower()] += 1
    return {
        "valid": not problems,
        "problems": problems,
        "counts": {
            "entries": len(entries),
            "valid": valid,
            "invalid": len(entries) - valid,
            "by_severity": by_severity,
        },
    }


def verify_baselines_integrity(document: Any) -> dict[str, Any]:
    """Check duplicate ids, empty fields and expected/actual drift.

    Returns ``valid`` (no issues), ``issues`` (duplicate ids first, sorted;
    then per-record issues in document order) and ``digest``: the SHA-256 of
    the normalised document as ``sha256:<hex>``.  Normalisation strips
    surrounding whitespace, lowercases the severity, keeps only the six
    canonical fields and sorts records, so reordering the input does not
    change the digest while duplicates still do.
    """
    records = _records(document, allow_empty=True)
    positions: dict[str, list[int]] = {}
    for index, record in enumerate(records):
        positions.setdefault(record["id"], []).append(index)
    issues = [
        f"duplicate id: {identifier} ({len(indexes)} occurrences at {indexes})"
        for identifier, indexes in sorted(positions.items())
        if len(indexes) > 1
    ]
    for index, record in enumerate(records):
        for field in BASELINE_FIELDS:
            if not record[field]:
                issues.append(f"baseline[{index}].{field}: empty field")
        if record["expected"] != record["actual"]:
            issues.append(
                f"baseline[{index}] id={record['id']}: drift "
                f"(expected={record['expected']!r}, actual={record['actual']!r})"
            )
    return {"valid": not issues, "issues": issues, "digest": _digest(records)}


def index_baselines(document: Any) -> dict[str, Any]:
    """Index records by id, keeping every position.

    ``by_id`` is sorted by id.  Each entry has ``position`` (first
    occurrence), ``positions`` (all occurrences, in document order),
    ``record`` (the first record) and ``duplicate``.  ``duplicates`` lists the
    repeated ids, sorted.
    """
    records = _records(document)
    by_id: dict[str, dict[str, Any]] = {}
    for position, record in enumerate(records):
        entry = by_id.get(record["id"])
        if entry is None:
            by_id[record["id"]] = {
                "position": position,
                "positions": [position],
                "record": _canonical_record(record),
                "duplicate": False,
            }
        else:
            entry["positions"].append(position)
            entry["duplicate"] = True
    duplicates = sorted(key for key, entry in by_id.items() if entry["duplicate"])
    return {
        "count": len(records),
        "unique": len(by_id),
        "duplicates": duplicates,
        "by_id": {identifier: by_id[identifier] for identifier in sorted(by_id)},
    }


def _grouped(records: list[dict[str, str]]) -> dict[tuple[str, str], list[dict[str, str]]]:
    groups: dict[tuple[str, str], list[dict[str, str]]] = {}
    for record in records:
        groups.setdefault((record["target"], record["check"]), []).append(record)
    for items in groups.values():
        items.sort(key=_sort_key)
    return groups


def correlate_baselines(left: Any, right: Any) -> dict[str, Any]:
    """Correlate two baseline documents by ``(target, check)``.

    Records sharing a key are paired in sorted order; leftovers become
    ``missing`` (only in ``left``) or ``extra`` (only in ``right``).  Returns
    the paired records, both leftovers, ``counts`` and human-readable
    ``problems``.
    """
    left_records = _records(left)
    right_records = _records(right)
    left_groups = _grouped(left_records)
    right_groups = _grouped(right_records)
    matched: list[dict[str, Any]] = []
    missing: list[dict[str, str]] = []
    extra: list[dict[str, str]] = []
    for key in sorted(set(left_groups) | set(right_groups)):
        left_items = left_groups.get(key, [])
        right_items = right_groups.get(key, [])
        for first, second in zip(left_items, right_items):
            matched.append(
                {
                    "target": key[0],
                    "check": key[1],
                    "left": _canonical_record(first),
                    "right": _canonical_record(second),
                }
            )
        missing.extend(_canonical_record(item) for item in left_items[len(right_items):])
        extra.extend(_canonical_record(item) for item in right_items[len(left_items):])
    problems: list[str] = []
    if missing:
        problems.append(f"{len(missing)} left record(s) missing from right")
    if extra:
        problems.append(f"{len(extra)} right record(s) not present in left")
    return {
        "matched": matched,
        "missing": missing,
        "extra": extra,
        "counts": {
            "left": len(left_records),
            "right": len(right_records),
            "matched": len(matched),
            "missing": len(missing),
            "extra": len(extra),
        },
        "problems": problems,
    }


def _first_by_id(records: list[dict[str, str]]) -> tuple[dict[str, dict[str, str]], set[str]]:
    first: dict[str, dict[str, str]] = {}
    duplicates: set[str] = set()
    for record in records:
        if record["id"] in first:
            duplicates.add(record["id"])
        else:
            first[record["id"]] = record
    return first, duplicates


def detect_baseline_changes(before: Any, after: Any) -> dict[str, Any]:
    """Detect added, removed and changed records between two documents.

    Records are compared per id using the first occurrence of each id;
    repeated ids are reported in ``problems``.  ``changed`` carries the
    differing fields as ``{"field": {"before": ..., "after": ...}}``.
    """
    before_first, before_duplicates = _first_by_id(_records(before))
    after_first, after_duplicates = _first_by_id(_records(after))
    added = [
        _canonical_record(after_first[identifier])
        for identifier in sorted(after_first)
        if identifier not in before_first
    ]
    removed = [
        _canonical_record(before_first[identifier])
        for identifier in sorted(before_first)
        if identifier not in after_first
    ]
    changed: list[dict[str, Any]] = []
    unchanged: list[str] = []
    for identifier in sorted(set(before_first) & set(after_first)):
        old, new = before_first[identifier], after_first[identifier]
        fields = {
            field: {"before": old[field], "after": new[field]}
            for field in BASELINE_FIELDS
            if old[field] != new[field]
        }
        if fields:
            changed.append(
                {
                    "id": identifier,
                    "fields": fields,
                    "before": _canonical_record(old),
                    "after": _canonical_record(new),
                }
            )
        else:
            unchanged.append(identifier)
    problems = [
        f"duplicate id ignored after first occurrence: {identifier}"
        for identifier in sorted(before_duplicates | after_duplicates)
    ]
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "counts": {
            "before": len(before_first),
            "after": len(after_first),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(unchanged),
        },
        "problems": problems,
    }


def export_baselines(document: Any, *, fmt: str = "json") -> str:
    """Export the normalised baseline as deterministic JSON or JSON Lines.

    ``fmt="json"`` returns one compact object ``{"baseline": [...]}``;
    ``fmt="jsonl"`` returns one record per line (sorted by id) with a trailing
    newline.  Any other format raises :class:`ValidationError`.
    """
    if fmt not in ("json", "jsonl"):
        raise ValidationError("fmt must be 'json' or 'jsonl'")
    records = sorted(_records(document), key=_sort_key)
    if fmt == "json":
        return _canonical_json(
            {"baseline": [_canonical_record(record) for record in records]}
        )
    return "".join(_canonical_json(_canonical_record(record)) + "\n" for record in records)


def baseline_report(document: Any) -> dict[str, Any]:
    """Summarise a baseline document as deterministic lines and counts.

    Structural problems (from :func:`validate_baselines`) are reported without
    raising; when the document is structurally valid, integrity issues and the
    SHA-256 digest are added.  ``digest`` is ``None`` when the records cannot be
    normalised.  ``valid`` is true only when there are no problems.
    """
    validation = validate_baselines(document)
    problems = list(validation["problems"])
    digest: str | None = None
    by_target: dict[str, int] = {}
    by_severity = dict(validation["counts"]["by_severity"])
    duplicate_ids = 0
    drifts = 0
    if validation["valid"]:
        integrity = verify_baselines_integrity(document)
        digest = integrity["digest"]
        problems.extend(integrity["issues"])
        inventory = inventory_baselines(document)
        by_target = dict(inventory["by_target"])
        by_severity = dict(inventory["by_severity"])
        records = _records(document)
        duplicate_ids = len(index_baselines(document)["duplicates"])
        drifts = sum(1 for record in records if record["expected"] != record["actual"])

    counts = {
        "entries": validation["counts"]["entries"],
        "valid": validation["counts"]["valid"],
        "invalid": validation["counts"]["invalid"],
        "by_severity": by_severity,
        "by_target": by_target,
        "duplicate_ids": duplicate_ids,
        "drifts": drifts,
    }
    lines = [
        f"entries: {counts['entries']} ({counts['valid']} valid, {counts['invalid']} invalid)",
        "severity: " + ", ".join(f"{severity}={by_severity[severity]}" for severity in SEVERITIES),
    ]
    lines.extend(f"target {_one_line(target)}: {by_target[target]}" for target in by_target)
    lines.append(f"duplicate ids: {duplicate_ids}")
    lines.append(f"drift: {drifts}")
    lines.append(f"digest: {digest or 'unavailable'}")
    lines.extend(f"problem: {_one_line(problem)}" for problem in problems)
    summary = (
        f"{counts['entries']} baseline entries: {counts['valid']} valid, "
        f"{counts['invalid']} invalid; "
        + ", ".join(f"{severity}={by_severity[severity]}" for severity in SEVERITIES)
        + f"; {duplicate_ids} duplicate id(s), {drifts} drift(s); "
        f"digest={digest or 'unavailable'}."
    )
    return {
        "valid": not problems,
        "summary": summary,
        "lines": lines,
        "counts": counts,
        "problems": problems,
        "digest": digest,
    }


__all__ = [
    "BASELINE_FIELDS",
    "MAX_BASELINE_ENTRIES",
    "MAX_DOCUMENT_BYTES",
    "MAX_STRING_LENGTH",
    "SEVERITIES",
    "baseline_report",
    "correlate_baselines",
    "detect_baseline_changes",
    "export_baselines",
    "index_baselines",
    "inventory_baselines",
    "validate_baselines",
    "verify_baselines_integrity",
]
