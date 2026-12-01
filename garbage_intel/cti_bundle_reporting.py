"""Offline explanation, export, reporting and tracking for CTI bundles.

This module closes the ``explicar``, ``exportar``, ``gerar relatorio`` and
``acompanhar`` verbs of the CTI-bundle domain (ETAPA 004/T006). It composes the
sibling work packages; it does not reimplement their analysis:

* ``cti_bundle_model``      - ``coerce_bundle`` / ``stable_id`` / ``Result``
* ``cti_bundle_inventory``  - ``inventory_cti`` / ``classify_cti`` / ``index_cti``
* ``cti_bundle_compare``    - ``compare_cti_bundles`` / ``detect_cti_changes``
                              / ``correlate_cti_records``
* ``cti_bundle_integrity``  - ``validate_cti`` / ``verify_cti_integrity``

Those packages are owned by other work packages and may not be on disk when
this file is written. Imports are therefore optional: the module imports
cleanly before integration and each entry point derives an equivalent, bounded
view directly from the caller-supplied snapshot when a hook is absent. Tests
inject contract-shaped stand-ins so the composition logic can be verified
independently. Verification against the real implementations is awaited at
integration time where they have not landed.

The four entry points share one tolerant *snapshot* shape - a mapping with any
of these optional keys::

    objects        list of CTI object mappings (STIX/MISP/OpenCTI records)
    relationships  list of relationship/correlation mappings
    issues         list of mappings with ``code``/``reason_code``, ``subject``
                   and ``detail``
    totals         mapping of counter name -> number
    notes          list of strings recorded by upstream analysis
    valid          boolean validation outcome
    digest         declared digest string for tamper evidence
    changes        list of change mappings (used by :func:`explain_cti`)

A ``Result`` from ``validate_cti`` or ``verify_cti_integrity`` (which exposes
``as_dict()``) is accepted directly, as is a plain list of CTI records.

Rules enforced here
-------------------
* Every statement carries a reason code (why it exists) and provenance (which
  supplied artifact and field it came from). Statements are descriptive: they
  never assert that one thing caused another, and no person or account field is
  copied into any output.
* Caller input is deep-copied before use. Output is bounded and deterministic:
  no wall-clock values, no locale, no hash-seed or input-order dependence, and
  no execution of caller data.
* Export is pure: a renderer returns text inside a result object. Nothing is
  written to a file, no stream or handle is returned, and no external process,
  scheduler or network resource is consulted.

See ``docs/CTI_BUNDLE_REPORTING.md`` for the output schema.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import html
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from io import StringIO
from itertools import islice
from typing import Any

# ---------------------------------------------------------------------------
# Shared contract (with staged-integration fallbacks)
# ---------------------------------------------------------------------------


class _FallbackValidationError(ValueError):
    """Invalid request (bad format, unknown section, bad limit, bad input)."""


class _FallbackCtiLimitError(ValueError):
    """A configured bound would be exceeded (``kind/value/limit``)."""

    def __init__(self, kind: str, value: int, limit: int, detail: str = "") -> None:
        self.kind, self.value, self.limit, self.detail = kind, value, limit, detail
        message = f"{kind} limit exceeded: {value} > {limit}"
        super().__init__(message + (f" ({detail})" if detail else ""))


class _FallbackResult:
    """Minimal local equivalent of the shared ``Result`` contract."""

    def __init__(
        self,
        valid: bool = True,
        issues: list[str] | None = None,
        notes: list[str] | None = None,
        totals: dict[str, Any] | None = None,
    ) -> None:
        self.valid = bool(valid)
        self.issues = list(issues or [])
        self.notes = list(notes or [])
        self.totals = dict(totals or {})

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
        }


def _local_stable_id(value: Any) -> str:
    """Stable SHA-256 over a canonical copy of any JSON-like value."""
    encoded = json.dumps(
        _canonical(value), ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _local_coerce_bundle(value: Any) -> Any:
    """Local fallback for ``coerce_bundle``: detach and extract records."""
    if value is None:
        return []
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return []
    if isinstance(value, Mapping) and "objects" in value:
        value = value["objects"]
    if isinstance(value, Mapping):
        # A mapping of id -> record is a bundle of records, not one record.
        records = list(value.values())
        if records and all(isinstance(item, Mapping) for item in records):
            return [copy.deepcopy(dict(item)) for item in records]
        return [copy.deepcopy(dict(value))]
    if isinstance(value, (list, tuple)):
        return [copy.deepcopy(dict(item)) for item in value if isinstance(item, Mapping)]
    return []


try:  # pragma: no cover - the branch depends on integration timing
    from . import cti_bundle_model as _model
except Exception:  # pragma: no cover - used until cti_bundle_model is integrated
    _model = None

ValidationError = getattr(_model, "ValidationError", None) or _FallbackValidationError
CtiLimitError = (
    getattr(_model, "CtiLimitError", None)
    or getattr(_model, "BundleLimitError", None)
    or _FallbackCtiLimitError
)
Result = getattr(_model, "Result", None) or _FallbackResult
coerce_bundle = getattr(_model, "coerce_bundle", None) or _local_coerce_bundle
stable_id = getattr(_model, "stable_id", None) or _local_stable_id


def _optional_import(module_name: str, *names: str) -> tuple[Any, ...]:
    """Import ``names`` from a sibling package, tolerating absence."""
    try:  # pragma: no cover - present after integration
        imported = __import__(module_name, fromlist=list(names))
    except Exception:  # pragma: no cover - integration not complete
        return tuple(None for _ in names)
    return tuple(getattr(imported, name, None) for name in names)


(inventory_cti, classify_cti, index_cti) = _optional_import(
    "garbage_intel.cti_bundle_inventory", "inventory_cti", "classify_cti", "index_cti"
)
(compare_cti_bundles, detect_cti_changes, correlate_cti_records) = _optional_import(
    "garbage_intel.cti_bundle_compare",
    "compare_cti_bundles", "detect_cti_changes", "correlate_cti_records",
)
(validate_cti, verify_cti_integrity) = _optional_import(
    "garbage_intel.cti_bundle_integrity", "validate_cti", "verify_cti_integrity"
)


# ---------------------------------------------------------------------------
# Constants and documented reason codes
# ---------------------------------------------------------------------------

FORMAT_VERSION = 1
FORMAT_EXPLANATION = "cti-explanation"
FORMAT_EXPORT = "cti-export"
FORMAT_REPORT = "cti-report"
FORMAT_TRACK = "cti-tracking"

SECTIONS = (
    "summary",
    "inventory",
    "classification",
    "index",
    "validation",
    "integrity",
    "correlation",
    "explanation",
    "methodology",
    "limitations",
)
FORMATS = ("json", "jsonl", "csv", "markdown", "stix")
REPORT_FORMATS = ("json", "jsonl", "csv", "markdown")
_FORMAT_ALIASES = {"md": "markdown", "jsonlines": "jsonl", "json-lines": "jsonl"}

MAX_STATEMENTS = 200
MAX_ROWS = 500
MAX_COLUMNS = 64
MAX_ITEMS = 256
MAX_SECTION_ITEMS = 100
MAX_TEXT_CHARS = 2000
MAX_CHANGES = 500
MAX_DEPTH = 8

TRUNCATION_MARK = "… [truncated]"
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,79}$")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\ufeff]")
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
_JSON_SEPARATORS = (",", ":")

# Only these reason codes are ever emitted by this module. Each explains *why*
# a statement exists, never what produced the supplied data.
REASON_CODES = {
    "RECORD_PRESENT": "A CTI record was present in the supplied bundle.",
    "FIELD_MISSING": "A record lacked an expected type or identifier field.",
    "PROVENANCE_RECORDED": "A record carried a declared provenance reference.",
    "RELATIONSHIP_PRESENT": "A relationship between supplied records was read.",
    "ISSUE_RECORDED": "An issue was recorded in the supplied bundle.",
    "TOTAL_RECORDED": "A counter was recorded in the supplied bundle.",
    "VALIDATION_PASSED": "A validation outcome reported valid=true.",
    "VALIDATION_FAILED": "A validation outcome reported valid=false.",
    "INTEGRITY_VERIFIED": "An integrity check reported a matching digest.",
    "INTEGRITY_MISMATCH": "An integrity check reported a first mismatch.",
    "CLASSIFICATION_RECORDED": "A rule-based classification lead was recorded.",
    "INDEX_BUILT": "A serializable index entry was recorded for a supplied record.",
    "UPSTREAM_RESULT": "A value was composed from an upstream work package.",
    "CHANGE_OBSERVED": "A difference was observed between supplied snapshots.",
    "NO_CAUSAL_INFERENCE": "Statements are descriptive; no causal relationship is inferred.",
    "PEOPLE_FIELDS_OMITTED": "People and account fields were omitted from the output.",
    "NO_PEOPLE_CORRELATION": "Correlations join only declared object references, never people.",
    "METHOD_FROM_SUPPLIED_DATA": "Method text was generated only from supplied data.",
    "OUTPUT_BOUNDED": "Output was bounded to a configured limit.",
    "MALFORMED_INPUT": "A malformed entry was recorded as an issue instead of being executed.",
    "MISSING_DEPENDENCY": "A sibling work package was not available; a local view was derived.",
}

# Causal vocabulary must never appear in an explanatory statement. The list is
# kept here (and asserted by the tests) to document the contract.
_CAUSAL_WORDS = (
    "caused", "because", "led to", "leads to", "due to", "triggered",
    "resulted", "therefore", "consequently", "as a result", "implies",
)
_CAUSAL_RE = re.compile(
    "|".join(re.escape(word) for word in sorted(_CAUSAL_WORDS, key=len, reverse=True)),
    re.IGNORECASE,
)
_CAUSAL_NEUTRAL = "declared alongside"

_FORMULA_PREFIXES = ("=", "+", "-", "@")

# Names that identify people or accounts. CTI exports are machine artefacts;
# enriched bundles must not leak a name under a padded or compound key either.
_PEOPLE_FIELDS = frozenset({
    "author", "creator", "committer", "tagger", "name", "fullname", "full_name",
    "display_name", "nickname", "email", "e_mail", "email_address", "mail",
    "user", "username", "user_name", "user_id", "login", "actor", "actor_name",
    "owner", "owner_id", "owner_name", "who", "contact", "person", "profile",
    "account", "created_by", "updated_by", "modified_by", "password", "token",
    "api_key", "reputation", "identity_name",
    # Compound spellings used by enriched exports; normalised matching also
    # covers padding, case and zero-width separators.
    "author_name", "author_email", "creator_name", "creator_email",
    "committer_name", "committer_email", "tagger_name", "tagger_email",
    "user_email", "contact_name", "contact_email", "person_name",
    # Additional identity spellings found in enriched/exported bundles. These
    # identify a person even though they are not literally named "*_name".
    "authors", "analyst", "analyst_name", "reporter", "reported_by",
    "reporter_name", "submitter", "submitted_by", "investigator",
    "investigator_name", "reviewer", "reviewed_by", "assignee",
    "assigned_to",
})


def _people_key(name: Any) -> str:
    """Normalise a field name (zero-width, padding, case) for blocklisting."""
    return _NON_WORD_RE.sub("", _ZERO_WIDTH_RE.sub("", str(name)).casefold())


_PEOPLE_KEYS = frozenset(_people_key(name) for name in _PEOPLE_FIELDS)


def _is_people_field(name: Any) -> bool:
    return _people_key(name) in _PEOPLE_KEYS


__all__ = [
    "FORMAT_VERSION", "FORMAT_EXPLANATION", "FORMAT_EXPORT", "FORMAT_REPORT",
    "FORMAT_TRACK", "SECTIONS", "FORMATS", "REPORT_FORMATS", "REASON_CODES",
    "MAX_STATEMENTS", "MAX_ROWS", "MAX_ITEMS", "MAX_SECTION_ITEMS",
    "MAX_CHANGES", "ValidationError", "CtiLimitError", "Result",
    "coerce_bundle", "stable_id", "canonical", "parse_sections", "parse_format",
    "validate_format", "explain_cti", "explicar_cti", "export_cti",
    "exportar_cti", "cti_report_sections", "render_cti_report",
    "report_manifest", "track_cti", "acompanhar_cti",
]


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------


def _canonical(value: Any, depth: int = 0) -> Any:
    """Return a JSON-canonical copy (sorted mapping keys, sorted sets)."""
    if depth > MAX_DEPTH:
        return TRUNCATION_MARK
    if isinstance(value, Mapping):
        return {str(k): _canonical(value[k], depth + 1) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_canonical(item, depth + 1) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_canonical(item, depth + 1) for item in value]
        return sorted(items, key=lambda item: _canonical_text(item))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    # A stable type token avoids a memory address or people data in repr().
    return {"__type__": type(value).__name__}


def canonical(value: Any) -> Any:
    """Public canonical form; deterministic and independent of input order."""
    return _canonical(value)


def _canonical_text(value: Any) -> str:
    return json.dumps(
        _canonical(value), ensure_ascii=False, sort_keys=True,
        separators=_JSON_SEPARATORS, default=str,
    )


def _ordered(values: Any) -> list[Any]:
    """Deterministically order a set/frozenset by canonical JSON text."""
    return sorted(values, key=_canonical_text)


def _clean_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    if isinstance(value, (set, frozenset)):
        value = _canonical_text(value)
    text = "" if value is None else str(value)
    text = _CONTROL_CHARS.sub(" ", text)
    if len(text) > limit:
        return text[:limit] + TRUNCATION_MARK
    return text


def _neutral_causal(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    """Caller-derived text with attribution vocabulary neutralised."""
    return _CAUSAL_RE.sub(_CAUSAL_NEUTRAL, _clean_text(value, limit))


def _neutral_tree(value: Any) -> Any:
    """Recursively neutralise causal vocabulary in a JSON-like value.

    ``_scrub`` removes people fields and control characters but deliberately
    preserves data verbatim for export. Explanatory output must additionally
    neutralise attribution language, including text nested in values and in
    mapping keys (e.g. a declared total named ``"caused by X"``).
    """
    if isinstance(value, Mapping):
        return {
            _neutral_causal(str(key)): _neutral_tree(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_neutral_tree(item) for item in value]
    if isinstance(value, str):
        return _neutral_causal(value)
    return value


def _scrub(value: Any, depth: int = 0) -> Any:
    """Return a bounded, people-free, JSON-ready copy of caller data."""
    if depth > MAX_DEPTH:
        return TRUNCATION_MARK
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value, key=str):
            name = str(key)
            if _is_people_field(name):
                continue
            result[name] = _scrub(value[key], depth + 1)
            if len(result) >= MAX_ITEMS:
                break
        return result
    if isinstance(value, (list, tuple)):
        return [_scrub(item, depth + 1) for item in list(value)[:MAX_ITEMS]]
    if isinstance(value, (set, frozenset)):
        return [_scrub(item, depth + 1) for item in _ordered(value)[:MAX_ITEMS]]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, str):
        return _clean_text(value)
    if value is None or isinstance(value, (int, bool)):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    return _clean_text(f"<{type(value).__name__}>")


def _bounded_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if value < low or value > high:
        raise ValidationError(f"{name} must be between {low} and {high}")
    return value


def _report_scrub(value: Any) -> Any:
    """Like :func:`_scrub` but HTML-escapes strings for safe rendering."""
    cleaned = _scrub(value)
    if isinstance(cleaned, str):
        return html.escape(cleaned, quote=True)
    if isinstance(cleaned, Mapping):
        return {key: _report_scrub(item) for key, item in cleaned.items()}
    if isinstance(cleaned, list):
        return [_report_scrub(item) for item in cleaned]
    return cleaned


def _bounded(items: Sequence[Any], limit: int) -> tuple[list[Any], bool]:
    items = list(items)
    if len(items) <= limit:
        return items, False
    return items[:limit], True


def _as_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        try:
            converted = as_dict()
            if isinstance(converted, Mapping):
                return dict(converted)
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        return {key: val for key, val in vars(value).items() if not key.startswith("_")}
    return {}


def _record_list(value: Any) -> list[dict[str, Any]]:
    """Accept a record, a list of records, a Result or a bundle mapping."""
    if value is None:
        return []
    if hasattr(value, "as_dict") and not isinstance(value, Mapping):
        converted = _as_mapping(value)
        nested = _record_list(converted)
        if nested:
            return nested
    if isinstance(value, Mapping):
        for key in ("objects", "records", "entries", "items", "bundles", "data"):
            nested_value = value.get(key)
            if isinstance(nested_value, (list, tuple)):
                return [item for item in nested_value if isinstance(item, Mapping)]
            if isinstance(nested_value, Mapping):
                inner = _record_list(nested_value)
                if inner:
                    return inner
        # A mapping of id -> record is a bundle of records, not one record.
        values = list(value.values())
        if values and all(isinstance(item, Mapping) for item in values):
            return [copy.deepcopy(dict(item)) for item in values]
        return [copy.deepcopy(dict(value))] if value else []
    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, Mapping)]
    return []


def _coerce(value: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Detach ``value`` once, then normalise it through ``coerce_bundle``."""
    if value is None:
        return {}, []
    detached = copy.deepcopy(value) if isinstance(value, (Mapping, list, tuple)) else value
    data = _as_mapping(detached)
    if not data and isinstance(detached, (list, tuple)):
        data = {"objects": list(detached)}
    try:
        records = _record_list(coerce_bundle(detached))
    except (TypeError, ValueError, RecursionError):
        records = []
    if not records and "objects" in data:
        records = _record_list(data["objects"])
    return data, records


def _objects(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = data.get("objects")
    if isinstance(raw, Mapping):
        raw = list(raw.values())
    if not isinstance(raw, (list, tuple)):
        return []
    return [item for item in raw if isinstance(item, Mapping)]


def _relations(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = data.get("relationships", data.get("correlations", []))
    if isinstance(raw, Mapping):
        raw = list(raw.values())
    if not isinstance(raw, (list, tuple)):
        return []
    return [item for item in raw if isinstance(item, Mapping)]


def _issues(data: Mapping[str, Any]) -> list[Any]:
    raw = data.get("issues", [])
    return list(raw) if isinstance(raw, (list, tuple)) else []


def _notes(data: Mapping[str, Any]) -> list[str]:
    raw = data.get("notes", [])
    if not isinstance(raw, (list, tuple)):
        return []
    return [_neutral_causal(item, 400) for item in raw if isinstance(item, (str, int, float))]


def _totals(data: Mapping[str, Any]) -> dict[str, Any]:
    raw = data.get("totals", {})
    return {str(k): _scrub(v) for k, v in raw.items()} if isinstance(raw, Mapping) else {}


def _changes(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = data.get("changes", [])
    if not isinstance(raw, (list, tuple)):
        return []
    return [item for item in raw if isinstance(item, Mapping)]


def _record_sort_key(record: Mapping[str, Any]) -> str:
    return stable_id(record)


def _record_id(record: Mapping[str, Any]) -> str:
    for key in ("id", "object_id", "stable_id", "uuid", "guid"):
        value = record.get(key)
        if value not in (None, ""):
            return _clean_text(value, 200)
    return ""


def _record_type(record: Mapping[str, Any]) -> str:
    for key in ("type", "object_type", "stix_type", "kind"):
        value = record.get(key)
        if value not in (None, ""):
            return _clean_text(value, 120)
    return ""


def _issue(code: str, subject: Any, detail: str = "") -> dict[str, str]:
    code = _clean_text(code, 120) or "MALFORMED_INPUT"
    if code not in REASON_CODES:
        code = "MALFORMED_INPUT"
    return {
        "reason_code": code,
        "subject": stable_id(subject),
        "detail": _clean_text(detail, 400),
    }


def _invoke(name: str, function: Any, *args: Any) -> Any:
    """Call a work package, converting a configured limit into a bounded dict."""
    if function is None:
        return None
    try:
        return function(*args)
    except CtiLimitError as exc:
        return {
            "valid": False,
            "issues": [{"code": "OUTPUT_BOUNDED", "detail": _clean_text(str(exc), 400)}],
            "notes": ["The work package stopped at its configured limit."],
            "totals": {"truncated": True},
            "truncated": True,
        }
    except (TypeError, ValueError, RecursionError):
        return None


def _invoke_flexible(name: str, function: Any, *arg_sets: Sequence[Any]) -> Any:
    """Call a work package trying several documented argument shapes."""
    if function is None:
        return None
    for args in arg_sets:
        try:
            return function(*args)
        except CtiLimitError as exc:
            return {
                "valid": False,
                "issues": [{"code": "OUTPUT_BOUNDED", "detail": _clean_text(str(exc), 400)}],
                "notes": ["The work package stopped at its configured limit."],
                "totals": {"truncated": True},
                "truncated": True,
            }
        except (TypeError, ValueError, RecursionError):
            continue
    return None


def _split_source(snapshot: Any, source: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    data, records = _coerce(snapshot if snapshot is not None else source)
    if snapshot is not None and source is not None:
        extra, extra_records = _coerce(source)
        merged = dict(extra)
        merged.update(data)
        data = merged
        known = {_record_sort_key(record) for record in records}
        records = records + [record for record in extra_records
                             if _record_sort_key(record) not in known]
    return data, records


# ---------------------------------------------------------------------------
# explicar - provenance statements with reason codes and no inferred causality
# ---------------------------------------------------------------------------


def _statement(
    kind: str,
    text: str,
    subject: str,
    predicate: str,
    value: Any,
    reason_codes: Sequence[str],
    provenance: Mapping[str, Any],
) -> dict[str, Any]:
    codes = sorted({code for code in reason_codes if code in REASON_CODES})
    if not codes:
        codes = ["MALFORMED_INPUT"]
    return {
        "kind": kind,
        "text": _neutral_causal(text),
        "subject": stable_id(subject),
        "predicate": predicate,
        "value": _neutral_tree(_scrub(value)),
        "reason_codes": codes,
        "provenance": {
            "artifact": _neutral_causal(provenance.get("artifact", ""), 120),
            "field": _neutral_causal(provenance.get("field", ""), 120),
            "stable_id": stable_id(provenance.get("stable_id", subject)),
        },
    }


def explain_cti(
    snapshot: Any = None,
    *,
    source: Any = None,
    max_statements: int = MAX_STATEMENTS,
) -> dict[str, Any]:
    """Explain a supplied CTI bundle without inferring cause or identity.

    Every statement is descriptive, cites one or more reason codes and carries
    provenance pointing at the artifact/field it was read from. Raw object
    identifiers and people/account fields are never copied; stable ids are used
    instead. Malformed entries become issues, never exceptions or execution of
    caller data.
    """
    max_statements = _bounded_int(max_statements, "max_statements", 1, MAX_STATEMENTS)
    data, records = _split_source(snapshot, source)
    statements: list[dict[str, Any]] = []
    issues: list[dict[str, str]] = []

    def add(statement: dict[str, Any]) -> None:
        if len(statements) < max_statements:
            statements.append(statement)
        else:
            issues.append(_issue("OUTPUT_BOUNDED", "statements", "statement limit reached"))

    for record in sorted(records, key=_record_sort_key)[:MAX_ITEMS]:
        sid = stable_id(record)
        kind = _record_type(record) or "unlabelled"
        declared = _record_id(record)
        codes = ["RECORD_PRESENT"]
        if not kind or kind == "unlabelled" or not declared:
            codes.append("FIELD_MISSING")
        for code in _record_codes(record):
            if code in REASON_CODES:
                codes.append(code)
        if record.get("provenance") not in (None, "", {}):
            codes.append("PROVENANCE_RECORDED")
        value: dict[str, Any] = {
            "object": sid,
            "type": _neutral_causal(kind, 80),
            "declared_id": stable_id(declared),
        }
        if record.get("provenance") not in (None, "", {}):
            value["provenance"] = record["provenance"]
        add(_statement(
            "observation",
            f"A CTI object of type {_neutral_causal(kind, 80)} with stable id {sid[:12]} was supplied.",
            sid, "was_supplied", value, codes,
            {"artifact": "objects", "field": _neutral_causal(kind, 80), "stable_id": record},
        ))

    for relation in sorted(_relations(data), key=_record_sort_key)[:MAX_ITEMS]:
        sid = stable_id(relation)
        rel_kind = _neutral_causal(
            relation.get("relationship_type") or relation.get("type") or "reference", 80
        )
        add(_statement(
            "observation",
            f"A declared relationship of type {rel_kind} was supplied.",
            sid, "was_supplied",
            {"relationship": sid, "type": rel_kind,
             "source": stable_id(relation.get("source_ref", "")),
             "target": stable_id(relation.get("target_ref", ""))},
            ["RELATIONSHIP_PRESENT", "NO_PEOPLE_CORRELATION"],
            {"artifact": "relationships", "field": rel_kind, "stable_id": relation},
        ))

    for item in _issues(data)[:MAX_ITEMS]:
        if not isinstance(item, Mapping):
            issues.append(_issue("MALFORMED_INPUT", item, "issue entry was not a mapping"))
            continue
        code = str(item.get("code") or item.get("reason_code") or "MALFORMED_INPUT")
        subject = _neutral_causal(item.get("subject", ""), 200)
        detail = _neutral_causal(item.get("detail", ""), 400)
        resolved = code if code in REASON_CODES else "MALFORMED_INPUT"
        add(_statement(
            "observation",
            f"Issue {resolved} was recorded on {subject or 'an unlabelled subject'}.",
            subject or resolved, "was_recorded", {"code": resolved, "detail": detail},
            [resolved, "ISSUE_RECORDED"],
            {"artifact": "issues", "field": resolved, "stable_id": item},
        ))

    if isinstance(data.get("valid"), bool):
        valid = data["valid"]
        code = "VALIDATION_PASSED" if valid else "VALIDATION_FAILED"
        add(_statement(
            "observation",
            f"A validation outcome reported valid={str(valid).lower()}.",
            "validation", "was_reported", {"valid": valid}, [code],
            {"artifact": "validation", "field": "valid", "stable_id": valid},
        ))

    totals = _totals(data)
    for key in sorted(totals)[:MAX_ITEMS]:
        value = totals[key]
        add(_statement(
            "observation",
            f"Total {_neutral_causal(key, 80)} was recorded as {_clean_text(value, 80)}.",
            f"totals:{key}", "was_recorded", {str(key): _scrub(value)},
            ["TOTAL_RECORDED"],
            {"artifact": "totals", "field": str(key), "stable_id": {str(key): value}},
        ))

    for item in _changes(data)[:MAX_ITEMS]:
        kind = _neutral_causal(item.get("kind", "change"), 80)
        subject = _neutral_causal(item.get("subject", ""), 200)
        add(_statement(
            "observation",
            f"Change {kind} was observed on {subject or 'an unlabelled subject'}.",
            subject or kind, "was_observed",
            {"kind": kind, "artifact": _clean_text(item.get("artifact", ""), 80),
             "subject": stable_id(subject)},
            ["CHANGE_OBSERVED"],
            {"artifact": item.get("artifact") or "changes", "field": kind, "stable_id": item},
        ))

    # Optional upstream leads are reported with their own reason codes; they
    # are leads for review, never attributions.
    classification = _invoke("classify_cti", classify_cti, records)
    if isinstance(classification, Mapping):
        label = _neutral_causal(
            classification.get("class") or classification.get("label")
            or classification.get("classification") or "unlabelled", 120
        )
        codes = ["CLASSIFICATION_RECORDED", "UPSTREAM_RESULT"]
        add(_statement(
            "observation",
            f"A rule-based classifier lead of {label} was reported for review.",
            label, "was_reported", {"label": label}, codes,
            {"artifact": "cti_bundle_inventory.classify_cti", "field": "class", "stable_id": label},
        ))

    validation = _invoke_flexible(
        "validate_cti", validate_cti, (records,), (data,), ()
    )
    if isinstance(validation, Mapping) and isinstance(validation.get("valid"), bool):
        valid = validation["valid"]
        code = "VALIDATION_PASSED" if valid else "VALIDATION_FAILED"
        add(_statement(
            "observation",
            f"An upstream validation outcome reported valid={str(valid).lower()}.",
            "validation", "was_reported", {"valid": valid}, [code, "UPSTREAM_RESULT"],
            {"artifact": "cti_bundle_integrity.validate_cti", "field": "valid",
             "stable_id": stable_id(validation)},
        ))

    integrity = _invoke_flexible(
        "verify_cti_integrity", verify_cti_integrity,
        (records, data.get("digest")), (records,), (data,), (),
    )
    if isinstance(integrity, Mapping) and isinstance(integrity.get("valid"), bool):
        valid = integrity["valid"]
        code = "INTEGRITY_VERIFIED" if valid else "INTEGRITY_MISMATCH"
        add(_statement(
            "observation",
            f"An upstream integrity check reported valid={str(valid).lower()}.",
            "integrity", "was_reported", {"valid": valid}, [code, "UPSTREAM_RESULT"],
            {"artifact": "cti_bundle_integrity.verify_cti_integrity", "field": "valid",
             "stable_id": stable_id(integrity)},
        ))

    add(_statement(
        "limitation",
        "Statements describe the supplied data only; no causal relationship is inferred.",
        "explanation", "no_causal_inference", None, ["NO_CAUSAL_INFERENCE"],
        {"artifact": "method", "field": "policy", "stable_id": "NO_CAUSAL_INFERENCE"},
    ))
    add(_statement(
        "limitation",
        "People and account fields were omitted from the explanation.",
        "explanation", "people_fields_omitted", None, ["PEOPLE_FIELDS_OMITTED"],
        {"artifact": "method", "field": "policy", "stable_id": "PEOPLE_FIELDS_OMITTED"},
    ))
    add(_statement(
        "limitation",
        "Correlations join declared object references only, never people.",
        "explanation", "no_people_correlation", None, ["NO_PEOPLE_CORRELATION"],
        {"artifact": "method", "field": "policy", "stable_id": "NO_PEOPLE_CORRELATION"},
    ))

    used_codes = sorted({code for statement in statements for code in statement["reason_codes"]})
    used_codes = sorted(set(used_codes) | {issue["reason_code"] for issue in issues})
    return {
        "format": FORMAT_EXPLANATION,
        "format_version": FORMAT_VERSION,
        "bundle_id": stable_id(records),
        "statement_count": len(statements),
        "statements": statements,
        "reason_codes": used_codes,
        "issues": issues,
        "limitations": [statement["text"] for statement in statements
                        if statement["kind"] == "limitation"],
        "notes": [_neutral_causal(note) for note in _notes(data)]
        + ["No network access, scheduling or execution of input occurred."],
    }


def _record_codes(record: Mapping[str, Any]) -> list[str]:
    """Read a declared reason-code list from a supplied record."""
    raw = record.get("reason_codes", record.get("reasons", []))
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(code) for code in raw]


# ---------------------------------------------------------------------------
# exportar - bounded, escaped, deterministic interchange formats
# ---------------------------------------------------------------------------


def validate_format(format: Any) -> str:
    """Normalise an export format name; unknown names raise ``ValidationError``."""
    if not isinstance(format, str):
        raise ValidationError("format must be a string")
    name = format.strip().casefold()
    name = _FORMAT_ALIASES.get(name, name)
    if name not in FORMATS:
        raise ValidationError(f"unknown export format: {format}")
    return name


def _csv_safe_cell(value: Any) -> str:
    """Guard spreadsheet formula injection without changing ordinary values."""
    text = _clean_text(value)
    if text[:1] in ("\t", "\r"):
        return "'" + text
    # Spreadsheet apps may ignore any leading whitespace (including NBSP and
    # Unicode line separators) before interpreting a cell as a formula.
    if text.lstrip()[:1] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _md_cell(value: Any) -> str:
    text = _clean_text(value).replace("\\", "\\\\")
    for char in ("|", "`", "*", "_", "<", ">", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text.replace("\r", " ").replace("\n", "<br>")


_STIX_TYPES = frozenset({
    "indicator", "observed-data", "domain-name", "ipv4-addr", "ipv6-addr",
    "url", "file", "email-addr", "malware", "tool", "attack-pattern",
    "campaign", "threat-actor", "identity", "relationship", "report",
    "note", "marking-definition", "vulnerability", "x-misp-event",
    "x-opencti-entity",
})


def _stix_uuid(digest: str) -> str:
    return str(uuid.UUID(hex=digest[:32]))


def _stix_pattern(value: Any) -> str:
    text = _clean_text(value, 400).replace("\\", "\\\\").replace("'", "\\'")
    return f"[domain-name:value = '{text}']"


def _stix_object(row: Mapping[str, Any]) -> dict[str, Any]:
    declared = row.get("type") or row.get("object_type") or "indicator"
    stix_type = _clean_text(declared, 80).strip().casefold().replace(" ", "-")
    if stix_type not in _STIX_TYPES:
        stix_type = "indicator"
    digest = stable_id(row)
    obj: dict[str, Any] = {
        "type": stix_type,
        "id": f"{stix_type}--{_stix_uuid(digest)}",
    }
    for key in sorted(row, key=str):
        if str(key).casefold() in ("type", "object_type", "id") or _is_people_field(key):
            continue
        if key in ("created", "modified"):
            # Deterministic export: only a declared timestamp is copied.
            if isinstance(row[key], str):
                obj[key] = _clean_text(row[key], 80)
            continue
        obj[key] = row[key]
    if stix_type == "indicator" and "pattern" not in obj:
        value = row.get("value", row.get("pattern", ""))
        if value not in (None, ""):
            obj["pattern"] = _stix_pattern(value)
    return obj


def _stix_bundle(rows: list[dict[str, Any]], columns: Sequence[str]) -> str:
    objects = sorted((_stix_object(row) for row in rows), key=lambda obj: obj["id"])
    bundle: dict[str, Any] = {
        "type": "bundle",
        "id": f"bundle--{_stix_uuid(stable_id(objects))}",
        "objects": objects,
        "spec_version": "2.1",
    }
    return json.dumps(bundle, ensure_ascii=True, sort_keys=True, indent=2) + "\n"


def export_cti(
    records: Any,
    *,
    format: str = "json",
    columns: Sequence[str] | None = None,
    max_rows: int = MAX_ROWS,
    max_columns: int = MAX_COLUMNS,
    max_text: int = MAX_TEXT_CHARS,
) -> dict[str, Any]:
    """Render supplied CTI records in a bounded, escaped, deterministic format.

    Supported formats are ``json``, ``jsonl``, ``csv``, ``markdown`` (``md``)
    and ``stix``. CSV cells are formula-safe; Markdown escapes control and table
    characters; JSON/STIX use sorted keys. Rows and columns are deterministically
    ordered, people/account fields are omitted and over-long lists/strings are
    truncated. The rendered ``content`` is text only - no file or handle.
    """
    fmt = validate_format(format)
    max_rows = _bounded_int(max_rows, "max_rows", 1, MAX_ROWS)
    max_columns = _bounded_int(max_columns, "max_columns", 1, MAX_COLUMNS)
    max_text = _bounded_int(max_text, "max_text", 1, MAX_TEXT_CHARS)

    source_rows = _record_list(records)
    rows: list[dict[str, Any]] = []
    for index, record in enumerate(source_rows[:max_rows]):
        if isinstance(record, Mapping):
            rows.append({
                str(key): _scrub(record[key])
                for key in sorted(record, key=str)
                if not _is_people_field(key)
            })
        else:  # defensive: _record_list normally filters these out
            rows.append({"index": index, "value": _scrub(record)})
    row_truncated = len(source_rows) > max_rows

    if columns is None:
        seen: set[str] = set()
        for row in rows:
            seen.update(row.keys())
        all_columns = sorted(seen)
        columns = all_columns[:max_columns]
        column_truncated = len(all_columns) > max_columns
    else:
        if isinstance(columns, (str, bytes)) or not isinstance(columns, Sequence):
            raise ValidationError("columns must be a sequence of names")
        requested = [str(name) for name in columns]
        column_truncated = len(requested) > max_columns
        columns = [
            name for name in requested[:max_columns]
            if not _is_people_field(name)
        ]
    # Dropping columns is a real bound and must be reported just like rows.
    truncated = row_truncated or column_truncated
    columns = list(dict.fromkeys(columns))
    rows.sort(key=_record_sort_key)
    rows = [{name: row.get(name) for name in columns} for row in rows]

    stringified = [
        ["" if row.get(name) is None else _clean_text(row.get(name), max_text) for name in columns]
        for row in rows
    ]

    if fmt == "json":
        content = json.dumps(
            {
                "format": FORMAT_EXPORT, "format_version": FORMAT_VERSION,
                "columns": columns, "row_count": len(rows), "rows": rows,
                "truncated": truncated,
            },
            ensure_ascii=False, sort_keys=True, indent=2,
        ) + "\n"
    elif fmt == "jsonl":
        content = "".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True,
                       separators=_JSON_SEPARATORS) + "\n"
            for row in rows
        )
    elif fmt == "csv":
        buffer = StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow([_csv_safe_cell(name) for name in columns])
        for row in stringified:
            writer.writerow([_csv_safe_cell(cell) for cell in row])
        content = buffer.getvalue()
    elif fmt == "markdown":
        lines = ["| " + " | ".join(_md_cell(name) for name in columns) + " |"]
        lines.append("| " + " | ".join("---" for _ in columns) + " |")
        for row in stringified:
            lines.append("| " + " | ".join(_md_cell(cell) for cell in row) + " |")
        content = "\n".join(lines) + "\n"
    else:  # stix
        content = _stix_bundle(rows, columns)

    reason_codes = ["PEOPLE_FIELDS_OMITTED"]
    if truncated:
        reason_codes.append("OUTPUT_BOUNDED")
    return {
        "format": fmt,
        "format_version": FORMAT_VERSION,
        "content": content,
        "columns": columns,
        "row_count": len(rows),
        "truncated": truncated,
        "reason_codes": sorted(reason_codes),
    }


# ---------------------------------------------------------------------------
# gerar relatorio - validated sections composed from supplied data
# ---------------------------------------------------------------------------


def parse_sections(raw: Any = None) -> tuple[str, ...]:
    """Validate a section selection and return it in canonical order."""
    if raw in (None, "", "all"):
        return SECTIONS
    if isinstance(raw, (str, bytes, bytearray, Mapping)):
        names = [part.strip() for part in str(raw).split(",") if part.strip()]
    else:
        try:
            names = [
                str(part).strip()
                for part in islice(iter(raw), MAX_ITEMS)
                if str(part).strip()
            ]
        except TypeError as exc:
            raise ValidationError("sections must be a name or an iterable of names") from exc
    unknown = [name for name in names if name not in SECTIONS]
    if unknown:
        raise ValidationError(f"unknown CTI report sections: {', '.join(unknown)}")
    return tuple(name for name in SECTIONS if name in names)


def parse_format(raw: Any = None) -> str:
    """Validate a report renderer format; aliases are normalised."""
    name = "json" if raw in (None, "") else str(raw).strip().casefold()
    name = _FORMAT_ALIASES.get(name, name)
    if name not in REPORT_FORMATS:
        raise ValidationError(f"unknown CTI report format: {name}")
    return name


def _issue_rows(value: Any, *, max_items: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    raw = value if isinstance(value, (list, tuple)) else []
    for item in raw[:max_items]:
        if isinstance(item, Mapping):
            code = str(item.get("code") or item.get("reason_code") or "MALFORMED_INPUT")
            subject = _clean_text(item.get("subject", ""), 200)
            detail = _neutral_causal(item.get("detail", ""), 400)
            # Upstream validators own their stable reason codes; keep a clean
            # declared code verbatim instead of flattening it to a local one.
            resolved = code if _CODE_RE.fullmatch(code) else "MALFORMED_INPUT"
            rows.append({
                "reason_code": resolved,
                "subject": stable_id(subject),
                "detail": html.escape(detail, quote=True),
            })
        elif isinstance(item, str):
            rows.append(_issue("MALFORMED_INPUT", item, item))
        else:
            rows.append(_issue("MALFORMED_INPUT", item))
    return rows


def _note_list(value: Any, *, max_items: int) -> list[str]:
    raw = value if isinstance(value, (list, tuple)) else []
    return [_neutral_causal(item, 400) for item in raw[:max_items] if isinstance(item, str)]


def _method_statement(
    data: Mapping[str, Any], records: Sequence[Mapping[str, Any]], chosen: Sequence[str]
) -> str:
    """Generate a method statement from the records actually processed."""
    valid = data.get("valid")
    validity = "was not reported" if not isinstance(valid, bool) else (
        "was reported as valid" if valid else "was reported as not valid"
    )
    parts = [
        "This report was generated from the supplied offline CTI bundle only.",
        f"{len(records)} CTI records and {len(_relations(data))} relationships were supplied.",
        f"{len(_issues(data))} issues were recorded and validation {validity}.",
        "No network access, scheduling, polling or execution of input occurred.",
        "Statements are descriptive; no causal relationship is asserted.",
        f"Sections included: {', '.join(chosen)}.",
    ]
    return " ".join(parts)


def cti_report_sections(
    snapshot: Any = None,
    sections: Any = None,
    *,
    source: Any = None,
    max_items: int = MAX_SECTION_ITEMS,
) -> dict[str, Any]:
    """Compose the selected CTI report sections from caller-supplied data.

    ``sections`` accepts ``None``/``"all"``, a comma-separated string or an
    iterable of names. Unknown names raise ``ValidationError``; results are
    always ordered by :data:`SECTIONS`, so output does not depend on the order
    in which a caller listed them. Each section is bounded and people-free.
    """
    chosen = parse_sections(sections)
    max_items = _bounded_int(max_items, "max_items", 1, MAX_SECTION_ITEMS)
    data, records = _split_source(snapshot, source)
    sorted_records = sorted(records, key=_record_sort_key)

    # inventory -------------------------------------------------------------
    inventory = _invoke("inventory_cti", inventory_cti, sorted_records)
    inventory_map = _as_mapping(inventory)
    raw_items = inventory_map.get("items", inventory_map.get("objects", inventory_map.get("entries", [])))
    if not isinstance(raw_items, (list, tuple)) or not raw_items:
        raw_items = sorted_records
    inv_items, inv_truncated = _bounded(raw_items, max_items)
    inventory_rows: list[dict[str, Any]] = []
    for record in inv_items:
        if isinstance(record, Mapping):
            row = _scrub(record)
            row.setdefault("object", stable_id(record))
            row.setdefault("type", _record_type(record) or "unlabelled")
            row.setdefault("declared_id", stable_id(_record_id(record)))
        else:
            row = {"object": stable_id(record), "value": _clean_text(record)}
        inventory_rows.append(row)

    # classification --------------------------------------------------------
    classification = _invoke("classify_cti", classify_cti, sorted_records)
    classification_map = _as_mapping(classification)
    label = str(
        classification_map.get("class") or classification_map.get("classification")
        or classification_map.get("label") or "unlabelled"
    )
    class_codes = [
        code for code in (classification_map.get("reason_codes")
                          or classification_map.get("reasons") or [])
        if isinstance(code, str) and _CODE_RE.fullmatch(code)
    ]
    if classification is None:
        class_codes = ["CLASSIFICATION_RECORDED"]
    else:
        class_codes = sorted(set(class_codes) | {"CLASSIFICATION_RECORDED"})

    # index -----------------------------------------------------------------
    index = _invoke("index_cti", index_cti, sorted_records)
    index_map = _as_mapping(index)
    raw_index = index_map.get("index", index_map.get("entries", index_map.get("items", {})))
    if isinstance(raw_index, (Mapping, list, tuple)):
        idx_truncated = len(raw_index) > max_items
    else:
        idx_truncated = len(sorted_records) > max_items
    if isinstance(raw_index, Mapping):
        index_rows = {str(k): _scrub(v) for k, v in sorted(raw_index.items(), key=lambda p: str(p[0]))[:max_items]}
    elif isinstance(raw_index, (list, tuple)):
        index_rows = [_scrub(item) for item in raw_index[:max_items]]
    else:
        index_rows = [_record_sort_key(record) for record in sorted_records[:max_items]]

    # validation ------------------------------------------------------------
    validation = _invoke_flexible("validate_cti", validate_cti, (sorted_records,), (data,), ())
    validation_map = _as_mapping(validation)
    raw_issues = validation_map.get("issues", validation_map.get("errors", _issues(data)))
    validation_issues = _issue_rows(raw_issues, max_items=max_items)
    valid = validation_map.get("valid", data.get("valid"))
    # Reason codes are stable tokens, not free text from an upstream hook.
    upstream_raw = validation_map.get("reason_codes") or []
    upstream_codes = upstream_raw if isinstance(upstream_raw, (list, tuple)) else [upstream_raw]
    valid_upstream = {
        code for code in upstream_codes
        if isinstance(code, str) and _CODE_RE.fullmatch(code)
    }
    validation_codes = sorted({
        issue_row["reason_code"] for issue_row in validation_issues
    } | valid_upstream | ({"MALFORMED_INPUT"} if len(valid_upstream) != len(upstream_codes) else set()))

    # integrity -------------------------------------------------------------
    integrity = _invoke_flexible(
        "verify_cti_integrity", verify_cti_integrity,
        (sorted_records, data.get("digest")), (sorted_records,), (data,), (),
    )
    integrity_map = _as_mapping(integrity)
    integrity_valid = integrity_map.get("valid")
    mismatch = integrity_map.get("first_mismatch_index", integrity_map.get("first_mismatch"))
    if isinstance(mismatch, bool) or not isinstance(mismatch, int):
        mismatch = None
    integrity_notes = _note_list(integrity_map.get("notes", []), max_items=max_items)
    signature_note = (
        "This digest is tamper evidence only: not a digital signature and not a trusted timestamp."
    )
    if signature_note not in integrity_notes:
        integrity_notes.append(signature_note)

    # correlation -----------------------------------------------------------
    correlation = _invoke_flexible(
        "correlate_cti_records", correlate_cti_records,
        (sorted_records,), (data,), (),
    )
    correlation_map = _as_mapping(correlation)
    raw_links = correlation_map.get("links", correlation_map.get("relations",
                                correlation_map.get("relationships", _relations(data))))
    links, corr_truncated = _bounded(raw_links if isinstance(raw_links, (list, tuple)) else [], max_items)
    correlation_rows = []
    for link in links:
        if isinstance(link, Mapping):
            correlation_rows.append({
                "reason_code": str(link.get("reason_code", "RELATIONSHIP_PRESENT")),
                "type": _neutral_causal(link.get("relationship_type", link.get("type", "reference")), 80),
                "source": stable_id(link.get("source_ref", link.get("source", ""))),
                "target": stable_id(link.get("target_ref", link.get("target", ""))),
            })
        else:
            correlation_rows.append({"reason_code": "RELATIONSHIP_PRESENT",
                                     "subject": stable_id(link)})

    # explanation -----------------------------------------------------------
    explanation = explain_cti(sorted_records)
    explanation_map = _as_mapping(explanation)
    raw_statements = explanation_map.get("statements", [])
    statements, exp_truncated = _bounded(
        raw_statements if isinstance(raw_statements, (list, tuple)) else [], max_items
    )

    method = _method_statement(data, sorted_records, chosen)
    payloads: dict[str, Any] = {
        "summary": {
            "object_count": len(inventory_rows),
            "relationship_count": len(_relations(data)),
            "issue_count": len(validation_issues),
            "valid": valid if isinstance(valid, bool) else None,
            "bundle_id": stable_id(sorted_records),
            "totals": _totals(data),
        },
        "inventory": {"items": inventory_rows, "truncated": inv_truncated,
                      "reason_codes": ["RECORD_PRESENT"]},
        "classification": {
            "label": _neutral_causal(label, 120),
            "reason_codes": class_codes,
            "provenance": _scrub(classification_map.get("evidence", classification_map.get("evidence_counts", {}))),
        },
        "index": {"items": index_rows, "truncated": idx_truncated},
        "validation": {
            "valid": valid if isinstance(valid, bool) else None,
            "issues": validation_issues,
            "reason_codes": validation_codes,
        },
        "integrity": {
            "digest": _clean_text(data.get("digest", integrity_map.get("digest", "")), 200),
            "valid": integrity_valid if isinstance(integrity_valid, bool) else None,
            "first_mismatch_index": mismatch,
            "notes": integrity_notes,
        },
        "correlation": {
            "items": correlation_rows,
            "truncated": corr_truncated,
            "reason_codes": ["RELATIONSHIP_PRESENT", "NO_PEOPLE_CORRELATION"],
        },
        "explanation": {
            "statements": _report_scrub(statements),
            "reasons": sorted({
                str(code) for statement in statements if isinstance(statement, Mapping)
                for code in (statement.get("reason_codes") or []) if isinstance(code, str)
            }),
            "truncated": exp_truncated,
            "reason_codes": ["NO_CAUSAL_INFERENCE"],
        },
        "methodology": {
            "statement": method,
            "steps": [
                "Coerced the supplied CTI bundle without mutating it.",
                "Composed only the selected work packages.",
                "Scrubbed, escaped and bounded every supplied value.",
                "Generated this method text from the records actually processed.",
            ],
            "reason_codes": ["METHOD_FROM_SUPPLIED_DATA", "NO_CAUSAL_INFERENCE"],
        },
        "limitations": {
            "items": [
                "Statements describe the supplied data only; no causal relationship is inferred.",
                "People and account fields were omitted from this report.",
                "Correlations join declared object references only, never people.",
                "No digest in this report is a digital signature or a trusted timestamp.",
            ],
            "reason_codes": ["NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED",
                             "NO_PEOPLE_CORRELATION"],
        },
    }

    # Only selected sections are part of the returned report. A cap reached
    # while composing an unselected section must not mark this report as
    # truncated or add that section's reason codes.
    selected = {name: payloads[name] for name in chosen}
    selected_issues = selected.get("validation", {}).get("issues", [])
    truncated = any(bool(payload.get("truncated")) for payload in selected.values())
    reason_codes = sorted({
        "METHOD_FROM_SUPPLIED_DATA", "NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED",
        "NO_PEOPLE_CORRELATION",
        *(code for payload in selected.values() for code in payload.get("reason_codes", [])),
        *(issue_row["reason_code"] for issue_row in selected_issues),
        *(["OUTPUT_BOUNDED"] if truncated else []),
    })
    return {
        "format": FORMAT_REPORT,
        "format_version": FORMAT_VERSION,
        "bundle_id": stable_id(sorted_records),
        "section_count": len(chosen),
        "order": list(chosen),
        "sections": {name: _neutral_tree(payloads[name]) for name in chosen},
        "method_statement": method,
        "reason_codes": reason_codes,
        "truncated": truncated,
    }


def report_manifest(report: Any = None, *, format: Any = None, fmt: Any = None) -> dict[str, Any]:
    """Return a bounded manifest describing an already composed report."""
    chosen_format = parse_format(fmt if fmt is not None else format)
    data = _as_mapping(report)
    order = [name for name in data.get("order", []) if name in SECTIONS] \
        if isinstance(data.get("order"), (list, tuple)) else []
    return {
        "format": FORMAT_REPORT,
        "render_format": chosen_format,
        "format_version": FORMAT_VERSION,
        "bundle_id": _clean_text(data.get("bundle_id", ""), 200),
        "section_count": len(order),
        "order": order,
        "method_statement": _clean_text(data.get("method_statement", "")),
        "bounds": {
            "max_items": MAX_SECTION_ITEMS,
            "max_rows": MAX_ROWS,
            "max_columns": MAX_COLUMNS,
            "max_changes": MAX_CHANGES,
        },
        "truncated": bool(data.get("truncated")),
        "reason_codes": sorted({
            _neutral_causal(code, 120) for code in (data.get("reason_codes") or [])
            if isinstance(code, str)
        }),
    }


def _report_order(payload: Mapping[str, Any], sections: Mapping[str, Any]) -> list[str]:
    """Return only allowlisted section names that exist in the report.

    A caller-supplied ``report`` is opaque data: its ``order`` must not be able
    to introduce sections outside :data:`SECTIONS` or duplicate headings.
    """
    raw = payload.get("order", [])
    if not isinstance(raw, (list, tuple)):
        return []
    names: list[str] = []
    for name in raw:
        if isinstance(name, str) and name in SECTIONS and name in sections and name not in names:
            names.append(name)
    return names


def _report_rows(report: Mapping[str, Any]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    sections = _as_mapping(report.get("sections"))
    order = _report_order(report, sections)
    for name in order:
        section = _as_mapping(sections.get(name))
        for key in sorted(section, key=str):
            value = section[key]
            if isinstance(value, Mapping):
                entries = [(str(k), value[k]) for k in sorted(value, key=str)]
            elif isinstance(value, (list, tuple)):
                entries = [(f"[{index}]", item) for index, item in enumerate(value)]
            else:
                entries = [("", value)]
            for suffix, item in entries[:MAX_ITEMS]:
                rendered = json.dumps(_canonical(item), ensure_ascii=True, sort_keys=True) \
                    if isinstance(item, (Mapping, list, tuple, set, frozenset)) else item
                rows.append({
                    "section": _csv_safe_cell(name),
                    "key": _csv_safe_cell(f"{key}{suffix}"),
                    "value": _csv_safe_cell(html.escape(_clean_text(rendered), quote=True)),
                })
            if len(entries) > MAX_ITEMS:
                rows.append({"section": _csv_safe_cell(name),
                             "key": _csv_safe_cell(key),
                             "value": TRUNCATION_MARK})
            if len(rows) >= MAX_ROWS:
                return rows[:MAX_ROWS]
    return rows[:MAX_ROWS]


def render_cti_report(
    snapshot: Any = None,
    *,
    sections: Any = None,
    format: Any = "json",
    report: Any = None,
    source: Any = None,
    max_items: int = MAX_SECTION_ITEMS,
) -> str:
    """Render a CTI report with a validated section and format selection.

    Unknown sections or formats raise ``ValidationError``. Rendering is a pure
    in-process operation: the text is returned to the caller and nothing is
    written or transmitted.
    """
    fmt = parse_format(format)  # fail fast before composing any section
    composed = (
        _as_mapping(report)
        if report is not None
        else cti_report_sections(snapshot, sections, source=source, max_items=max_items)
    )
    # Even a caller-supplied ``report`` is opaque data: every renderer must
    # expose only allowlisted sections in canonical order.
    sections_map = _as_mapping(composed.get("sections"))
    order = _report_order(composed, sections_map)
    payload = dict(composed)
    payload["sections"] = {name: sections_map[name] for name in order}
    payload["order"] = order
    payload["section_count"] = len(order)
    if fmt == "json":
        return json.dumps(_canonical(payload), ensure_ascii=True, sort_keys=True,
                          separators=_JSON_SEPARATORS) + "\n"
    if fmt == "jsonl":
        lines = [json.dumps({"section": name, "section_data": _as_mapping(
            sections_map.get(name))},
            ensure_ascii=True, sort_keys=True, separators=_JSON_SEPARATORS)
            for name in order]
        return "".join(line + "\n" for line in lines)
    if fmt == "csv":
        buffer = StringIO()
        writer = csv.DictWriter(buffer, fieldnames=("section", "key", "value"))
        writer.writeheader()
        for row in _report_rows(payload):
            writer.writerow(row)
        return buffer.getvalue()
    # Newlines are never allowed to become real Markdown lines: a heading or
    # bullet can only come from the template and the allowlisted section name.
    def inline(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
        return _clean_text(value, limit).replace("\r", " ").replace("\n", " ")

    lines = ["# CTI bundle report", "",
             f"bundle_id: `{inline(payload.get('bundle_id', ''), 200)}`", "",
             f"Method: {inline(payload.get('method_statement', ''))}", ""]
    for name in order:
        lines.append(f"## {inline(name, 120)}")
        lines.append("")
        section = _as_mapping(sections_map.get(name))
        for key in sorted(section, key=str):
            value = section[key]
            if isinstance(value, (Mapping, list, tuple)):
                value = json.dumps(_canonical(value), sort_keys=True, default=str)
            lines.append(f"- {inline(key, 120)}: {inline(value)}".replace("|", "&#124;"))
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# acompanhar - offline comparison of supplied snapshots only
# ---------------------------------------------------------------------------


def _diff_pairs(
    before: Mapping[str, Any], after: Mapping[str, Any], artifact: str, check: int
) -> list[dict[str, Any]]:
    """Diff objects by declared identity first, exact-content fingerprint second.

    A record that keeps its declared ``id`` but changes content is a *changed*
    record. Records without a declared identifier are matched only by exact
    content fingerprint; no fuzzy or guessed identity is ever used.
    """
    changes: list[dict[str, Any]] = []
    before_records = _objects(before)
    after_records = _objects(after)
    declared_before = {_record_id(record): record for record in before_records if _record_id(record)}
    declared_after = {_record_id(record): record for record in after_records if _record_id(record)}

    for declared in sorted(set(declared_before) - set(declared_after)):
        subject = stable_id(declared_before[declared])
        changes.append({
            "kind": "removed", "artifact": artifact, "subject": subject,
            "reason_code": "CHANGE_OBSERVED",
            "provenance": {"check": check, "artifact": artifact, "field": subject},
        })
    for declared in sorted(set(declared_after) - set(declared_before)):
        subject = stable_id(declared_after[declared])
        changes.append({
            "kind": "added", "artifact": artifact, "subject": subject,
            "reason_code": "CHANGE_OBSERVED",
            "provenance": {"check": check, "artifact": artifact, "field": subject},
        })
    for declared in sorted(set(declared_before) & set(declared_after)):
        old, new = declared_before[declared], declared_after[declared]
        if _canonical(old) != _canonical(new):
            changes.append({
                "kind": "changed", "artifact": artifact, "subject": stable_id(declared),
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": check, "artifact": artifact, "field": stable_id(declared)},
            })

    # Anonymous records are compared only by exact content fingerprint.
    anon_before = [record for record in before_records if not _record_id(record)]
    anon_after = [record for record in after_records if not _record_id(record)]
    fingerprints_before = {_record_sort_key(record): record for record in anon_before}
    fingerprints_after = {_record_sort_key(record): record for record in anon_after}
    for subject in sorted(set(fingerprints_before) - set(fingerprints_after)):
        changes.append({
            "kind": "removed", "artifact": artifact, "subject": subject,
            "reason_code": "CHANGE_OBSERVED",
            "provenance": {"check": check, "artifact": artifact, "field": subject},
        })
    for subject in sorted(set(fingerprints_after) - set(fingerprints_before)):
        changes.append({
            "kind": "added", "artifact": artifact, "subject": subject,
            "reason_code": "CHANGE_OBSERVED",
            "provenance": {"check": check, "artifact": artifact, "field": subject},
        })
    return changes


def _issue_ids(data: Mapping[str, Any]) -> set[str]:
    return {stable_id(item) for item in _issues(data) if isinstance(item, Mapping)}


def track_cti(
    snapshots: Any,
    *,
    max_changes: int = MAX_CHANGES,
    notes: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compare supplied snapshots in order (no scheduler, polling or network).

    Consecutive snapshots are diffed by object, relationship and issue identity.
    No wall-clock timestamps are produced and nothing outside the caller's
    snapshots is consulted. Upstream comparison hooks enrich the verdict when
    they are available; their absence never triggers a fetch.
    """
    max_changes = _bounded_int(max_changes, "max_changes", 1, MAX_CHANGES)
    if isinstance(snapshots, Mapping):
        sequence = [snapshots]
    elif isinstance(snapshots, (list, tuple)):
        sequence = list(snapshots)
    else:
        raise ValidationError("snapshots must be a mapping or a sequence of mappings")
    extra_notes = [_clean_text(note, 400) for note in (notes or []) if isinstance(note, str)]
    if len(sequence) < 2:
        return {
            "format": FORMAT_TRACK,
            "format_version": FORMAT_VERSION,
            "check_count": 0,
            "checks": [],
            "changes": [],
            "reason_codes": [],
            "notes": ["At least two snapshots are required for a comparison."] + extra_notes,
        }

    normalised: list[dict[str, Any]] = []
    for item in sequence:
        data, records = _coerce(item)
        enriched = dict(data)
        # Always use the coerced record list: a mapping of id -> record is a
        # valid input shape but must be diffed by record identity, not by key.
        if "objects" in enriched or records:
            enriched["objects"] = records
        normalised.append(enriched)
    checks: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    any_truncated = False
    for index, (before, after) in enumerate(zip(normalised, normalised[1:])):
        check_changes: list[dict[str, Any]] = []
        check_changes.extend(_diff_pairs(before, after, "objects", index))
        before_relations = {_record_sort_key(item) for item in _relations(before)}
        after_relations = {_record_sort_key(item) for item in _relations(after)}
        for subject in sorted(before_relations - after_relations):
            check_changes.append({
                "kind": "removed", "artifact": "relationships", "subject": subject,
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": index, "artifact": "relationships", "field": subject},
            })
        for subject in sorted(after_relations - before_relations):
            check_changes.append({
                "kind": "added", "artifact": "relationships", "subject": subject,
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": index, "artifact": "relationships", "field": subject},
            })
        for subject in sorted(_issue_ids(before) - _issue_ids(after)):
            check_changes.append({
                "kind": "resolved", "artifact": "issues", "subject": subject,
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": index, "artifact": "issues", "field": subject},
            })
        for subject in sorted(_issue_ids(after) - _issue_ids(before)):
            check_changes.append({
                "kind": "recorded", "artifact": "issues", "subject": subject,
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": index, "artifact": "issues", "field": subject},
            })

        # Optional upstream verdicts are recorded as leads, not as truth.
        for name, function in (("compare_cti_bundles", compare_cti_bundles),
                               ("detect_cti_changes", detect_cti_changes)):
            outcome = _invoke_flexible(name, function, (before, after), (before,), ())
            if isinstance(outcome, Mapping):
                for raw in (outcome.get("changes", outcome.get("added", [])),
                            outcome.get("removed", [])):
                    if not isinstance(raw, (list, tuple)):
                        continue
                    for item in raw[:MAX_ITEMS]:
                        if not isinstance(item, Mapping):
                            continue
                        kind = _neutral_causal(item.get("kind", "changed"), 80)
                        subject = str(item.get("subject", item.get("id", "")))
                        check_changes.append({
                            "kind": kind, "artifact": name, "subject": stable_id(subject),
                            "reason_code": "CHANGE_OBSERVED",
                            "provenance": {"check": index, "artifact": name, "field": stable_id(subject)},
                        })

        check_changes.sort(key=lambda change: (
            change["artifact"], change["kind"], change["subject"]
        ))
        room = max_changes - len(changes)
        kept, truncated = _bounded(check_changes, max(room, 0))
        changes.extend(kept)
        if truncated:
            any_truncated = True
        checks.append({
            "check": index,
            "before": stable_id(before),
            "after": stable_id(after),
            "change_count": len(kept),
            "truncated": truncated,
        })
        if truncated:
            break

    return {
        "format": FORMAT_TRACK,
        "format_version": FORMAT_VERSION,
        "check_count": len(checks),
        "checks": checks,
        "changes": changes,
        "truncated": any_truncated,
        "reason_codes": ["CHANGE_OBSERVED"] if changes else [],
        "notes": [
            "Offline comparison of supplied snapshots only; no scheduler, polling or network access.",
            "No cause is inferred for any recorded difference.",
            "Correlations join declared object references only, never people.",
        ] + extra_notes,
    }


# English/Portuguese aliases used by callers that prefer the domain verb.
explicar_cti = explain_cti
exportar_cti = export_cti
acompanhar_cti = track_cti
render_report = render_cti_report
