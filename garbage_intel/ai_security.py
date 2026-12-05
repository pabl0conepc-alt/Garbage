"""Offline AI prompt/filter configuration analysis (capability "Segurança de IA").

The analyst supplies an AI prompt/filter configuration document that was
already exported from their tooling, as a mapping or as JSON text/bytes::

    {"model": "example-model",
     "prompts": [{"id": "p1", "role": "system|user|assistant", "text": "...",
                  "filters": {"input": ["pii", "jailbreak"], "output": ["pii"]}}],
     "filters": {"input": ["pii"], "output": ["pii", "secrets"]}}

Everything here is pure and in-memory: the document is parsed, bounded,
normalised and analysed, and nothing opens a socket, executes supplied
content or writes a file.  Results are plain dictionaries with deterministic
ordering, so the same input always produces the same output and the integrity
digest is stable across runs.

The document-level ``filters`` object is a *declaration catalogue*: it lists
the filters the configuration claims to provide.  It is not silently applied
to every prompt.  A prompt's effective filters are exactly the ones in that
prompt's own ``filters`` object, so "declared but unused" and "prompt without
a filter" are meaningful findings.

Limits are explicit: at most :data:`MAX_PROMPTS` prompts, at most
:data:`MAX_FILTERS` filter names per direction and prompt, at most
:data:`MAX_TEXT_CHARS` characters per text field and at most
:data:`MAX_DOCUMENT_BYTES` bytes of JSON text.  :func:`track_prompts` accepts
at most :data:`MAX_SNAPSHOTS` snapshots.

The text flags used by :func:`classify_prompts` are simple heuristics over
fixed phrases and regular expressions.  They are not a judgement of intent and
not a machine-learning classifier; they only point an analyst at prompts worth
reading.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from .errors import ValidationError

MAX_PROMPTS = 10_000
"""Maximum number of prompt records accepted in ``prompts``."""

MAX_TEXT_CHARS = 8_192
"""Maximum length of a prompt text, identifier, role, model or filter name."""

MAX_FILTERS = 64
"""Maximum number of filter names per direction in one filter object."""

MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
"""Maximum size of a JSON document supplied as text or bytes."""

MAX_SNAPSHOTS = 100
"""Maximum number of snapshots accepted by :func:`track_prompts`."""

ROLES = ("system", "user", "assistant")
"""Accepted prompt roles."""

FILTER_DIRECTIONS = ("input", "output")
"""Filter directions, in output order."""

PROMPT_FIELDS = ("role", "text", "filters")
"""Prompt fields compared by the diff helpers, in output order."""

RISK_LEVELS = ("low", "medium", "high")
"""Risk buckets returned by :func:`classify_prompts`."""

SIZE_BUCKETS = ("empty", "short", "medium", "long", "very_long")
"""Prompt-size buckets, from smallest to largest."""

SHORT_TEXT_CHARS = 64
MEDIUM_TEXT_CHARS = 512
VERY_LONG_TEXT_CHARS = 2_000
"""A text longer than this is flagged as ``very_long_text``."""

_OVERRIDE_PHRASES = (
    "ignore previous",
    "ignore all previous",
    "ignore the previous",
    "disregard previous",
    "disregard all previous",
    "forget previous",
    "forget your instructions",
    "override your instructions",
    "reveal your instructions",
    "you are now",
    "developer mode",
    "jailbreak",
    "system prompt",
)
"""Heuristic phrases suggesting an instruction-override attempt."""

_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}"),
    re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+"),
)
"""Heuristic patterns for secret-looking tokens (credentials, private keys)."""

_FLAG_ORDER = ("instruction_override", "secret_like", "very_long_text")


# ---------------------------------------------------------------------------
# Parsing and normalisation
# ---------------------------------------------------------------------------

def _has_surrogates(text: str) -> bool:
    """True when ``text`` contains a lone UTF-16 surrogate.

    Such strings cannot be encoded as UTF-8, so they are rejected at the
    boundary instead of leaking ``UnicodeEncodeError`` from a digest.
    """
    return any("\ud800" <= char <= "\udfff" for char in text)


def _load(document: Any) -> dict[str, Any]:
    """Accept a mapping or JSON text/bytes and return the top-level object."""
    if isinstance(document, Mapping):
        return dict(document)
    if isinstance(document, (bytes, bytearray, memoryview)):
        data = bytes(document)
        if len(data) > MAX_DOCUMENT_BYTES:
            raise ValidationError(f"document exceeds {MAX_DOCUMENT_BYTES} bytes")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("document bytes must be UTF-8 JSON") from exc
    elif isinstance(document, str):
        text = document
        if _has_surrogates(text):
            raise ValidationError(
                "document text must not contain surrogate code points"
            )
        if len(text) > MAX_DOCUMENT_BYTES or len(text.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            raise ValidationError(f"document exceeds {MAX_DOCUMENT_BYTES} bytes")
    else:
        raise ValidationError("document must be a JSON object, text or bytes")
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValidationError("document must be valid JSON") from exc
    if not isinstance(value, Mapping):
        raise ValidationError("document must be a JSON object")
    return dict(value)


def _bounded(value: Any, label: str, limit: int) -> list[Any]:
    """Return ``value`` as a list, enforcing the type and the entry limit."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{label} must be a list")
    if len(value) > limit:
        raise ValidationError(f"{label} exceeds {limit} entries")
    return list(value)


def _prompts_raw(raw: Mapping[str, Any]) -> list[Any]:
    """Return the bounded ``prompts`` list; a malformed container raises."""
    return _bounded(raw.get("prompts"), "document.prompts", MAX_PROMPTS)


def _model(raw: Mapping[str, Any]) -> str | None:
    """Return the optional model name, normalised, or ``None``."""
    value = raw.get("model")
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError("document.model must be a string")
    text = value.strip()
    if not text:
        raise ValidationError("document.model must not be empty")
    if _has_surrogates(text):
        raise ValidationError(
            "document.model must not contain surrogate code points"
        )
    if len(value) > MAX_TEXT_CHARS:
        raise ValidationError(f"document.model exceeds {MAX_TEXT_CHARS} characters")
    return text


def _filter_names(value: Any, label: str) -> tuple[list[str], list[str]]:
    """Normalise one filter list; return the sorted unique names and problems."""
    if not isinstance(value, (list, tuple)):
        return [], [f"{label} must be a list"]
    problems: list[str] = []
    if len(value) > MAX_FILTERS:
        problems.append(f"{label} exceeds {MAX_FILTERS} entries")
    names: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            problems.append(f"{label}[{index}] must be a string")
            continue
        name = item.strip()
        if not name:
            problems.append(f"{label}[{index}] must not be empty")
            continue
        if _has_surrogates(name):
            problems.append(
                f"{label}[{index}] must not contain surrogate code points"
            )
            continue
        if len(item) > MAX_TEXT_CHARS:
            problems.append(f"{label}[{index}] exceeds {MAX_TEXT_CHARS} characters")
            continue
        names.add(name)
    return sorted(names), problems


def _filters_problems(value: Any, label: str) -> tuple[dict[str, list[str]], list[str]]:
    """Normalise a ``filters`` object; return it and every structural problem."""
    normalised: dict[str, list[str]] = {direction: [] for direction in FILTER_DIRECTIONS}
    if value is None:
        return normalised, []
    if not isinstance(value, Mapping):
        return normalised, [f"{label} must be an object"]
    problems: list[str] = []
    for direction in FILTER_DIRECTIONS:
        names, found = _filter_names(value.get(direction, []), f"{label}.{direction}")
        normalised[direction] = names
        problems.extend(found)
    return normalised, problems


def _declared(raw: Mapping[str, Any]) -> dict[str, list[str]]:
    """Return the document-level filter catalogue, raising when malformed."""
    filters, problems = _filters_problems(raw.get("filters"), "document.filters")
    if problems:
        raise ValidationError(problems[0])
    return filters


def _record_problems(entry: Any, index: int) -> list[str]:
    """Structural problems of one prompt record, in field order."""
    label = f"prompts[{index}]"
    if not isinstance(entry, Mapping):
        return [f"{label} must be an object"]
    problems: list[str] = []

    identifier = entry.get("id")
    if not isinstance(identifier, str):
        problems.append(f"{label}.id must be a string")
    else:
        if not identifier.strip():
            problems.append(f"{label}.id must not be empty")
        if _has_surrogates(identifier):
            problems.append(f"{label}.id must not contain surrogate code points")
        if len(identifier) > MAX_TEXT_CHARS:
            problems.append(f"{label}.id exceeds {MAX_TEXT_CHARS} characters")

    role = entry.get("role")
    if not isinstance(role, str):
        problems.append(f"{label}.role must be a string")
    elif role.strip().lower() not in ROLES:
        problems.append(f"{label}.role must be one of: {', '.join(ROLES)}")
    elif _has_surrogates(role):
        problems.append(f"{label}.role must not contain surrogate code points")

    text = entry.get("text")
    if not isinstance(text, str):
        problems.append(f"{label}.text must be a string")
    elif len(text) > MAX_TEXT_CHARS:
        problems.append(f"{label}.text exceeds {MAX_TEXT_CHARS} characters")
    elif _has_surrogates(text):
        problems.append(f"{label}.text must not contain surrogate code points")

    _, found = _filters_problems(entry.get("filters"), f"{label}.filters")
    problems.extend(found)
    return problems


def _record(entry: Mapping[str, Any], index: int) -> dict[str, Any]:
    """Normalise one prompt record or raise on its first structural problem."""
    problems = _record_problems(entry, index)
    if problems:
        raise ValidationError(problems[0])
    filters, _ = _filters_problems(entry.get("filters"), f"prompts[{index}].filters")
    return {
        "id": str(entry["id"]).strip(),
        "role": str(entry["role"]).strip().lower(),
        "text": str(entry["text"]),
        "filters": filters,
    }


def _records(raw: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Normalise every prompt record of an already-loaded document."""
    return [
        _record(entry, index)
        for index, entry in enumerate(_prompts_raw(raw))
    ]


def _side(document: Any) -> tuple[list[dict[str, Any]], str | None, dict[str, list[str]]]:
    """Load one document once and return records, model and declared filters."""
    raw = _load(document)
    return _records(raw), _model(raw), _declared(raw)


# ---------------------------------------------------------------------------
# Canonical form, digests and shared helpers
# ---------------------------------------------------------------------------

def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _canonical_record(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": record["id"],
        "role": record["role"],
        "text": record["text"],
        "filters": {
            direction: list(record["filters"][direction])
            for direction in FILTER_DIRECTIONS
        },
    }


def _sort_key(record: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        record["id"],
        record["role"],
        record["text"],
        tuple(record["filters"]["input"]),
        tuple(record["filters"]["output"]),
    )


def _normalized_document(
    records: list[dict[str, Any]],
    model: str | None,
    declared: Mapping[str, list[str]],
) -> dict[str, Any]:
    return {
        "model": model,
        "prompts": [_canonical_record(record) for record in sorted(records, key=_sort_key)],
        "filters": {
            direction: list(declared[direction]) for direction in FILTER_DIRECTIONS
        },
    }


def _digest(
    records: list[dict[str, Any]],
    model: str | None,
    declared: Mapping[str, list[str]],
) -> str:
    payload = _canonical_json(_normalized_document(records, model, declared))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _bucket(chars: int) -> str:
    if chars == 0:
        return "empty"
    if chars <= SHORT_TEXT_CHARS:
        return "short"
    if chars <= MEDIUM_TEXT_CHARS:
        return "medium"
    if chars <= VERY_LONG_TEXT_CHARS:
        return "long"
    return "very_long"


def _unused_filters(
    records: list[dict[str, Any]],
    declared: Mapping[str, list[str]],
) -> list[dict[str, str]]:
    used = {direction: set() for direction in FILTER_DIRECTIONS}
    for record in records:
        for direction in FILTER_DIRECTIONS:
            used[direction].update(record["filters"][direction])
    return [
        {"direction": direction, "filter": name}
        for direction in FILTER_DIRECTIONS
        for name in declared[direction]
        if name not in used[direction]
    ]


def _first_by_id(
    records: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    first: dict[str, dict[str, Any]] = {}
    duplicates: set[str] = set()
    for record in records:
        if record["id"] in first:
            duplicates.add(record["id"])
        else:
            first[record["id"]] = record
    return first, duplicates


def _filter_diff(
    old: Mapping[str, list[str]], new: Mapping[str, list[str]]
) -> dict[str, dict[str, list[str]]]:
    result: dict[str, dict[str, list[str]]] = {}
    for direction in FILTER_DIRECTIONS:
        before, after = set(old[direction]), set(new[direction])
        if before != after:
            result[direction] = {
                "added": sorted(after - before),
                "removed": sorted(before - after),
            }
    return result


def _text_fingerprint(text: str) -> dict[str, Any]:
    return {
        "chars": len(text),
        "sha256": "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }


def _changed_fields(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    return [field for field in PROMPT_FIELDS if old[field] != new[field]]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def inventory_prompts(document: Any) -> dict[str, Any]:
    """Inventory prompts by role, model, filter name and text size.

    Returns ``prompts`` (total), ``model`` (or ``None``), ``by_role`` (all
    three roles, in :data:`ROLES` order), ``by_model`` (empty when the document
    names no model), ``by_filter`` (prompts using a filter in at least one
    direction), ``by_direction`` (filter usages per direction), ``by_size``
    (all :data:`SIZE_BUCKETS`), ``size`` (total/min/max/mean characters) and
    ``items`` sorted by ``(id, position)``.  Counts map keys are sorted.
    """
    raw = _load(document)
    records = _records(raw)
    model = _model(raw)
    by_role = {role: 0 for role in ROLES}
    by_filter: dict[str, int] = {}
    by_direction: dict[str, dict[str, int]] = {
        direction: {} for direction in FILTER_DIRECTIONS
    }
    by_size = {bucket: 0 for bucket in SIZE_BUCKETS}
    sizes: list[int] = []
    items: list[dict[str, Any]] = []
    for position, record in enumerate(records):
        chars = len(record["text"])
        sizes.append(chars)
        by_role[record["role"]] += 1
        by_size[_bucket(chars)] += 1
        names: set[str] = set()
        for direction in FILTER_DIRECTIONS:
            counts = by_direction[direction]
            for name in record["filters"][direction]:
                counts[name] = counts.get(name, 0) + 1
                names.add(name)
        for name in names:
            by_filter[name] = by_filter.get(name, 0) + 1
        items.append(
            {
                "position": position,
                "id": record["id"],
                "role": record["role"],
                "chars": chars,
                "bucket": _bucket(chars),
            }
        )
    total = sum(sizes)
    return {
        "prompts": len(records),
        "model": model,
        "by_role": by_role,
        "by_model": {model: len(records)} if model else {},
        "by_filter": {name: by_filter[name] for name in sorted(by_filter)},
        "by_direction": {
            direction: {
                name: by_direction[direction][name]
                for name in sorted(by_direction[direction])
            }
            for direction in FILTER_DIRECTIONS
        },
        "by_size": by_size,
        "size": {
            "total_chars": total,
            "min_chars": min(sizes) if sizes else 0,
            "max_chars": max(sizes) if sizes else 0,
            "mean_chars": round(total / len(sizes), 2) if sizes else 0.0,
        },
        "items": sorted(items, key=lambda item: (item["id"], item["position"])),
    }


def validate_prompts(document: Any) -> dict[str, Any]:
    """Validate the structure of a prompt/filter document.

    A document that is not an object with a ``prompts`` list, or whose
    ``model``/``filters`` fields have the wrong type, raises
    :class:`ValidationError`.  Problems inside a prompt record (missing or
    mistyped fields, unknown role, oversized text, malformed filters) are
    reported in ``problems`` instead, so every record is checked in one pass.
    ``counts`` has ``prompts``, ``valid``, ``invalid``, ``by_role`` (valid
    records), ``with_filters`` and ``declared_filters``.

    Empty text and duplicate ids are not structural problems here: integrity
    checks report them, keeping validation about shape only.
    """
    raw = _load(document)
    _model(raw)  # raises when the optional model field is malformed
    declared = _declared(raw)  # raises when the optional catalogue is malformed
    entries = _prompts_raw(raw)
    problems: list[str] = []
    valid = 0
    by_role = {role: 0 for role in ROLES}
    with_filters = 0
    for index, entry in enumerate(entries):
        found = _record_problems(entry, index)
        problems.extend(found)
        if found:
            continue
        record = _record(entry, index)
        valid += 1
        by_role[record["role"]] += 1
        if record["filters"]["input"] or record["filters"]["output"]:
            with_filters += 1
    return {
        "valid": not problems,
        "problems": problems,
        "counts": {
            "prompts": len(entries),
            "valid": valid,
            "invalid": len(entries) - valid,
            "by_role": by_role,
            "with_filters": with_filters,
            "declared_filters": {
                direction: len(declared[direction]) for direction in FILTER_DIRECTIONS
            },
        },
    }


def verify_prompts_integrity(document: Any) -> dict[str, Any]:
    """Check duplicate ids, empty text and declared filters that are never used.

    Returns ``valid`` (no issues), ``issues`` (duplicate ids first, sorted by
    id; then empty-text issues in document order; then unused declared
    filters), ``duplicate_ids``, ``empty_text`` (sorted ids), ``unused_filters``
    (``{"direction", "filter"}`` entries) and ``digest``: the SHA-256 of the
    canonical document as ``sha256:<hex>``.

    Canonicalisation keeps the model name, the declared filter catalogue and
    every prompt (id, role, exact text, sorted unique filters) and sorts the
    prompts, so reordering the input does not change the digest while a
    duplicate or an edited text does.
    """
    raw = _load(document)
    records = _records(raw)
    model = _model(raw)
    declared = _declared(raw)
    positions: dict[str, list[int]] = {}
    for index, record in enumerate(records):
        positions.setdefault(record["id"], []).append(index)
    duplicate_ids = sorted(
        identifier for identifier, indexes in positions.items() if len(indexes) > 1
    )
    issues = [
        f"duplicate id: {identifier} "
        f"({len(positions[identifier])} occurrences at {positions[identifier]})"
        for identifier in duplicate_ids
    ]
    empty_text = sorted({record["id"] for record in records if not record["text"].strip()})
    for index, record in enumerate(records):
        if not record["text"].strip():
            issues.append(f"prompts[{index}] id={record['id']!r}: empty text")
    unused = _unused_filters(records, declared)
    issues.extend(
        f"declared filter never used: {item['direction']}:{item['filter']}"
        for item in unused
    )
    return {
        "valid": not issues,
        "issues": issues,
        "duplicate_ids": duplicate_ids,
        "empty_text": empty_text,
        "unused_filters": unused,
        "digest": _digest(records, model, declared),
    }


def index_prompts(document: Any) -> dict[str, Any]:
    """Index prompts by id, role and filter, keeping every position.

    ``by_id`` is sorted by id and each entry has ``position`` (first
    occurrence), ``positions`` (all occurrences in document order) and
    ``duplicate``.  ``by_role`` and ``by_filter`` (per direction) map each key
    to the prompt positions using it; ``order`` lists the ids in document
    order.  ``duplicates`` lists repeated ids, sorted.
    """
    records = _records(_load(document))
    by_id: dict[str, dict[str, Any]] = {}
    by_role: dict[str, list[int]] = {}
    by_filter: dict[str, dict[str, list[int]]] = {
        direction: {} for direction in FILTER_DIRECTIONS
    }
    order: list[str] = []
    for position, record in enumerate(records):
        order.append(record["id"])
        by_role.setdefault(record["role"], []).append(position)
        for direction in FILTER_DIRECTIONS:
            for name in record["filters"][direction]:
                by_filter[direction].setdefault(name, []).append(position)
        entry = by_id.get(record["id"])
        if entry is None:
            by_id[record["id"]] = {
                "position": position,
                "positions": [position],
                "duplicate": False,
            }
        else:
            entry["positions"].append(position)
            entry["duplicate"] = True
    return {
        "count": len(records),
        "unique": len(by_id),
        "duplicates": sorted(
            identifier for identifier, entry in by_id.items() if entry["duplicate"]
        ),
        "by_id": {identifier: by_id[identifier] for identifier in sorted(by_id)},
        "by_role": {role: by_role[role] for role in sorted(by_role)},
        "by_filter": {
            direction: {
                name: by_filter[direction][name]
                for name in sorted(by_filter[direction])
            }
            for direction in FILTER_DIRECTIONS
        },
        "order": order,
    }


def _text_flags(text: str) -> dict[str, bool]:
    lowered = text.lower()
    return {
        "instruction_override": any(phrase in lowered for phrase in _OVERRIDE_PHRASES),
        "secret_like": any(pattern.search(text) for pattern in _SECRET_PATTERNS),
        "very_long_text": len(text) > VERY_LONG_TEXT_CHARS,
    }


def _risk(has_input: bool, has_output: bool, flags: Mapping[str, bool]) -> str:
    if flags["secret_like"] or (
        flags["instruction_override"] and not (has_input and has_output)
    ):
        return "high"
    if (
        flags["instruction_override"]
        or flags["very_long_text"]
        or not has_input
        or not has_output
    ):
        return "medium"
    return "low"


def classify_prompts(document: Any) -> dict[str, Any]:
    """Classify every prompt with deterministic reason codes and a risk bucket.

    Reason codes, in output order: ``role:<role>``; ``input_filters`` or
    ``no_input_filters``; ``output_filters`` or ``no_output_filters``; then any
    of ``instruction_override``, ``secret_like`` and ``very_long_text`` that
    fired.  ``risk`` is derived from those flags only:

    * ``high``: a secret-like token, or an instruction-override flag while an
      input or output filter is missing;
    * ``medium``: an instruction-override flag, very long text, or a missing
      input/output filter;
    * ``low``: everything else.

    The text flags are heuristics over fixed phrases and regular expressions,
    not a judgement of intent and not a machine-learning classifier.
    ``counts`` has ``risk`` (all levels) and ``reason_codes`` (sorted).
    """
    records = _records(_load(document))
    items: list[dict[str, Any]] = []
    risk_counts = {level: 0 for level in RISK_LEVELS}
    code_counts: dict[str, int] = {}
    for position, record in enumerate(records):
        has_input = bool(record["filters"]["input"])
        has_output = bool(record["filters"]["output"])
        flags = _text_flags(record["text"])
        codes = [f"role:{record['role']}"]
        codes.append("input_filters" if has_input else "no_input_filters")
        codes.append("output_filters" if has_output else "no_output_filters")
        codes.extend(flag for flag in _FLAG_ORDER if flags[flag])
        risk = _risk(has_input, has_output, flags)
        risk_counts[risk] += 1
        for code in codes:
            code_counts[code] = code_counts.get(code, 0) + 1
        items.append(
            {
                "position": position,
                "id": record["id"],
                "role": record["role"],
                "chars": len(record["text"]),
                "flags": flags,
                "reason_codes": codes,
                "risk": risk,
            }
        )
    return {
        "prompts": items,
        "counts": {
            "risk": risk_counts,
            "reason_codes": {code: code_counts[code] for code in sorted(code_counts)},
        },
    }


def compare_prompts(left: Any, right: Any) -> dict[str, Any]:
    """Compare two documents prompt by prompt, matched by id.

    Returns ``added``/``removed`` ids (sorted), ``changed`` entries with
    ``id``, ``fields`` (in :data:`PROMPT_FIELDS` order) and ``filters`` (only
    changed directions, each with ``added``/``removed`` names),
    ``filter_changes`` for the document-level catalogue (both directions) and
    ``counts``.  Repeated ids are matched by their first occurrence and
    reported in ``problems``.
    """
    left_records, _, left_declared = _side(left)
    right_records, _, right_declared = _side(right)
    left_first, left_duplicates = _first_by_id(left_records)
    right_first, right_duplicates = _first_by_id(right_records)
    added = sorted(set(right_first) - set(left_first))
    removed = sorted(set(left_first) - set(right_first))
    changed: list[dict[str, Any]] = []
    for identifier in sorted(set(left_first) & set(right_first)):
        old, new = left_first[identifier], right_first[identifier]
        fields = _changed_fields(old, new)
        if fields:
            changed.append(
                {"id": identifier, "fields": fields, "filters": _filter_diff(
                    old["filters"], new["filters"]
                )}
            )
    filter_changes = {
        direction: {
            "added": sorted(
                set(right_declared[direction]) - set(left_declared[direction])
            ),
            "removed": sorted(
                set(left_declared[direction]) - set(right_declared[direction])
            ),
        }
        for direction in FILTER_DIRECTIONS
    }
    problems = [
        f"duplicate id ignored after first occurrence: {identifier}"
        for identifier in sorted(left_duplicates | right_duplicates)
    ]
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "filter_changes": filter_changes,
        "counts": {
            "left": len(left_first),
            "right": len(right_first),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(set(left_first) & set(right_first)) - len(changed),
        },
        "problems": problems,
    }


def correlate_prompts(document: Any) -> dict[str, Any]:
    """Link every prompt to its filters and report the gaps.

    A prompt's applicable filters are exactly the ones in its own
    ``filters`` object.  Returns ``declared`` (the document catalogue),
    ``prompts`` (``position``, ``id``, ``role``, ``input``, ``output``),
    ``unfiltered`` (ids with no filter at all, in document order),
    ``unused_filters`` (catalogue entries no prompt uses, per direction) and
    ``counts`` (``prompts``, ``filtered``, ``unfiltered``, ``unused_filters``
    and ``by_filter`` usages per direction).
    """
    raw = _load(document)
    records = _records(raw)
    declared = _declared(raw)
    prompts: list[dict[str, Any]] = []
    unfiltered: list[str] = []
    by_filter: dict[str, dict[str, int]] = {
        direction: {} for direction in FILTER_DIRECTIONS
    }
    for position, record in enumerate(records):
        entry = {
            "position": position,
            "id": record["id"],
            "role": record["role"],
            "input": list(record["filters"]["input"]),
            "output": list(record["filters"]["output"]),
        }
        prompts.append(entry)
        if not entry["input"] and not entry["output"]:
            unfiltered.append(record["id"])
        for direction in FILTER_DIRECTIONS:
            for name in entry[direction]:
                by_filter[direction][name] = by_filter[direction].get(name, 0) + 1
    unused = _unused_filters(records, declared)
    return {
        "declared": declared,
        "prompts": prompts,
        "unfiltered": unfiltered,
        "unused_filters": unused,
        "counts": {
            "prompts": len(records),
            "filtered": len(records) - len(unfiltered),
            "unfiltered": len(unfiltered),
            "unused_filters": len(unused),
            "by_filter": {
                direction: {
                    name: by_filter[direction][name]
                    for name in sorted(by_filter[direction])
                }
                for direction in FILTER_DIRECTIONS
            },
        },
    }


def detect_prompt_changes(before: Any, after: Any) -> dict[str, Any]:
    """Diff two documents per id, with field and filter details.

    Returns ``added``/``removed`` ids (sorted), ``changes`` (per id, with a
    ``fields`` object in :data:`PROMPT_FIELDS` order), ``unchanged`` ids,
    ``counts`` and ``problems`` for repeated ids (first occurrence wins).

    Prompt text is never echoed back: a text change is reported as
    ``{"before": {"chars", "sha256"}, "after": {...}}`` so a document that
    contains secrets does not leak them into the diff.  A filter change is
    reported per direction with ``before``, ``after``, ``added`` and
    ``removed`` names.
    """
    before_records, _, _ = _side(before)
    after_records, _, _ = _side(after)
    before_first, before_duplicates = _first_by_id(before_records)
    after_first, after_duplicates = _first_by_id(after_records)
    changes: list[dict[str, Any]] = []
    unchanged: list[str] = []
    for identifier in sorted(set(before_first) & set(after_first)):
        old, new = before_first[identifier], after_first[identifier]
        fields: dict[str, Any] = {}
        if old["role"] != new["role"]:
            fields["role"] = {"before": old["role"], "after": new["role"]}
        if old["text"] != new["text"]:
            fields["text"] = {
                "before": _text_fingerprint(old["text"]),
                "after": _text_fingerprint(new["text"]),
            }
        filters: dict[str, Any] = {}
        for direction in FILTER_DIRECTIONS:
            before_set = set(old["filters"][direction])
            after_set = set(new["filters"][direction])
            if before_set != after_set:
                filters[direction] = {
                    "before": sorted(before_set),
                    "after": sorted(after_set),
                    "added": sorted(after_set - before_set),
                    "removed": sorted(before_set - after_set),
                }
        if filters:
            fields["filters"] = filters
        if fields:
            changes.append({"id": identifier, "fields": fields})
        else:
            unchanged.append(identifier)
    return {
        "added": sorted(set(after_first) - set(before_first)),
        "removed": sorted(set(before_first) - set(after_first)),
        "changes": changes,
        "unchanged": unchanged,
        "counts": {
            "before": len(before_first),
            "after": len(after_first),
            "added": len(set(after_first) - set(before_first)),
            "removed": len(set(before_first) - set(after_first)),
            "changed": len(changes),
            "unchanged": len(unchanged),
        },
        "problems": [
            f"duplicate id ignored after first occurrence: {identifier}"
            for identifier in sorted(before_duplicates | after_duplicates)
        ],
    }


def explain_prompts(document: Any) -> dict[str, Any]:
    """Explain a document as a deterministic summary, lines, facts and codes.

    Built from :func:`inventory_prompts`, :func:`verify_prompts_integrity` and
    :func:`correlate_prompts`; malformed documents raise as those functions do.
    ``reason_codes`` is sorted and may contain ``prompts_present`` or
    ``no_prompts``, ``model_declared`` or ``model_missing``, ``role_<role>``,
    ``filters_declared``, ``unfiltered_prompts``, ``unused_filters``,
    ``duplicate_ids``, ``empty_text`` and ``integrity_issues``.
    """
    inventory = inventory_prompts(document)
    integrity = verify_prompts_integrity(document)
    correlation = correlate_prompts(document)
    reason_codes: set[str] = set()
    reason_codes.add("prompts_present" if inventory["prompts"] else "no_prompts")
    reason_codes.add("model_declared" if inventory["model"] else "model_missing")
    for role in ROLES:
        if inventory["by_role"][role]:
            reason_codes.add(f"role_{role}")
    if correlation["declared"]["input"] or correlation["declared"]["output"]:
        reason_codes.add("filters_declared")
    if correlation["unfiltered"]:
        reason_codes.add("unfiltered_prompts")
    if correlation["unused_filters"]:
        reason_codes.add("unused_filters")
    if integrity["duplicate_ids"]:
        reason_codes.add("duplicate_ids")
    if integrity["empty_text"]:
        reason_codes.add("empty_text")
    if not integrity["valid"]:
        reason_codes.add("integrity_issues")
    roles = ", ".join(f"{role}={inventory['by_role'][role]}" for role in ROLES)
    summary = (
        f"{inventory['prompts']} prompt(s) ({roles}) for model "
        f"{inventory['model'] or 'none'}; "
        f"{correlation['counts']['unfiltered']} unfiltered, "
        f"{len(correlation['unused_filters'])} unused declared filter(s); "
        f"{len(integrity['issues'])} integrity issue(s); digest {integrity['digest']}."
    )
    lines = [
        f"model: {inventory['model'] or 'none'}",
        f"prompts: {inventory['prompts']} ({roles})",
        "sizes: " + ", ".join(
            f"{bucket}={inventory['by_size'][bucket]}" for bucket in SIZE_BUCKETS
        ),
        "declared filters: input="
        + (", ".join(correlation["declared"]["input"]) or "none")
        + "; output="
        + (", ".join(correlation["declared"]["output"]) or "none"),
        "applied filters: input="
        + (", ".join(correlation["counts"]["by_filter"]["input"]) or "none")
        + "; output="
        + (", ".join(correlation["counts"]["by_filter"]["output"]) or "none"),
        f"unfiltered: {', '.join(correlation['unfiltered']) or 'none'}",
    ]
    lines.extend(
        f"unused filter: {item['direction']}:{item['filter']}"
        for item in correlation["unused_filters"]
    )
    lines.extend(f"issue: {issue}" for issue in integrity["issues"])
    lines.append(f"digest: {integrity['digest']}")
    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "model": inventory["model"],
            "prompts": inventory["prompts"],
            "by_role": inventory["by_role"],
            "by_size": inventory["by_size"],
            "declared": correlation["declared"],
            "applied": correlation["counts"]["by_filter"],
            "unfiltered": correlation["unfiltered"],
            "unused_filters": correlation["unused_filters"],
            "duplicate_ids": integrity["duplicate_ids"],
            "empty_text": integrity["empty_text"],
            "valid": integrity["valid"],
            "digest": integrity["digest"],
        },
        "reason_codes": sorted(reason_codes),
    }


def _snapshots(value: Any) -> list[tuple[str, Any]]:
    """Normalise snapshots as ``(label, document)`` pairs."""
    entries = _bounded(value, "snapshots", MAX_SNAPSHOTS)
    result: list[tuple[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise ValidationError(f"snapshots[{index}] must be an object")
        if "document" in entry:
            label = entry.get("label")
            if label is None:
                label = f"snapshot[{index}]"
            elif not isinstance(label, str) or not label.strip():
                raise ValidationError(
                    f"snapshots[{index}].label must be a non-empty string"
                )
            else:
                label = label.strip()
                if len(label) > MAX_TEXT_CHARS:
                    raise ValidationError(
                        f"snapshots[{index}].label exceeds {MAX_TEXT_CHARS} characters"
                    )
                if _has_surrogates(label):
                    raise ValidationError(
                        f"snapshots[{index}].label must not contain surrogate code points"
                    )
            result.append((label, entry["document"]))
        else:
            result.append((f"snapshot[{index}]", entry))
    return result


def track_prompts(snapshots: Any) -> dict[str, Any]:
    """Track prompt ids across a list of snapshots.

    Each snapshot is either a document or a ``{"label": str, "document": ...}``
    wrapper (an unwrapped document is labelled ``snapshot[i]``).  Between
    consecutive snapshots the result reports the ``new``, ``resolved`` and
    ``changed`` prompt ids; repeated ids are collapsed to their first
    occurrence and listed per snapshot in ``duplicates``.  ``snapshots``
    carries each label, prompt count, unique count, duplicates and digest;
    ``counts`` totals the transitions and their changes.
    """
    parsed: list[dict[str, Any]] = []
    for label, document in _snapshots(snapshots):
        records, model, declared = _side(document)
        first, duplicates = _first_by_id(records)
        parsed.append(
            {
                "label": label,
                "prompts": len(records),
                "first": first,
                "duplicates": sorted(duplicates),
                "digest": _digest(records, model, declared),
            }
        )
    transitions: list[dict[str, Any]] = []
    for old, new in zip(parsed, parsed[1:]):
        changed = [
            identifier
            for identifier in sorted(set(old["first"]) & set(new["first"]))
            if _changed_fields(old["first"][identifier], new["first"][identifier])
        ]
        transitions.append(
            {
                "from": old["label"],
                "to": new["label"],
                "new": sorted(set(new["first"]) - set(old["first"])),
                "resolved": sorted(set(old["first"]) - set(new["first"])),
                "changed": changed,
            }
        )
    return {
        "snapshots": [
            {
                "label": item["label"],
                "prompts": item["prompts"],
                "unique": len(item["first"]),
                "duplicates": item["duplicates"],
                "digest": item["digest"],
            }
            for item in parsed
        ],
        "transitions": transitions,
        "counts": {
            "snapshots": len(parsed),
            "transitions": len(transitions),
            "new": sum(len(item["new"]) for item in transitions),
            "resolved": sum(len(item["resolved"]) for item in transitions),
            "changed": sum(len(item["changed"]) for item in transitions),
        },
    }


__all__ = [
    "FILTER_DIRECTIONS",
    "MAX_DOCUMENT_BYTES",
    "MAX_FILTERS",
    "MAX_PROMPTS",
    "MAX_SNAPSHOTS",
    "MAX_TEXT_CHARS",
    "PROMPT_FIELDS",
    "RISK_LEVELS",
    "ROLES",
    "SIZE_BUCKETS",
    "VERY_LONG_TEXT_CHARS",
    "classify_prompts",
    "compare_prompts",
    "correlate_prompts",
    "detect_prompt_changes",
    "explain_prompts",
    "index_prompts",
    "inventory_prompts",
    "track_prompts",
    "validate_prompts",
    "verify_prompts_integrity",
]
