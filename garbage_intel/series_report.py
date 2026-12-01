"""Series-specific report generation: a validated section selector plus
offline, deterministic renderers ("gerar relatório").

This module composes the series work packages without reimplementing them:

* ``series_common``       - ``coerce_events`` / ``series_id`` / shared errors
* ``series_catalog``      - ``inventory_series``
* ``series_validation``   - ``validate_series``
* ``series_classifier``   - ``classify_series``
* ``series_explain``      - ``explain_series``
* ``series_integrity``    - ``series_digest`` / ``verify_series_seal``
* ``series_export``       - ``export_series_json/csv/markdown`` / formats

The work packages are owned by other agents and may not be on disk when this
file is written.  Imports are therefore optional: the module imports cleanly
before integration, and each section raises a clear ``RuntimeError`` naming the
missing callable only if that section is actually requested.  Verification
against the real implementations is awaited at integration time; the unit
tests inject contract-shaped stand-ins so the selector/render logic can be
verified independently.

Limits of this module (stated in docs/SERIES_REPORT.md):

* records come only from caller-supplied data; nothing is fetched, written or
  executed, and no network, scheduler or push delivery is used;
* all record content is scrubbed (control characters removed, people fields
  dropped, HTML-escaped and length-bounded) before it reaches a renderer;
* the method statement is generated from the records actually processed. It
  describes what ran; it never asserts causality, attribution or external
  truth. A classification is a lead for review, not an attribution.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import html
import inspect
import io
import itertools
import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any, Callable

from .errors import ValidationError

# ---------------------------------------------------------------------------
# Contract imports (optional until the sibling series modules land)
# ---------------------------------------------------------------------------

try:  # pragma: no cover - present after integration
    from .series_common import (
        MAX_EVENTS,
        Result,
        SeriesLimitError,
        coerce_events,
        series_id,
    )
except ImportError:  # pragma: no cover - integration not complete
    MAX_EVENTS = 20_000

    class SeriesLimitError(Exception):
        """Fallback shape used only when series_common is not importable."""

    class Result:  # minimal stand-in exposing the documented contract
        def __init__(self, valid, issues=None, notes=None, totals=None):
            self.valid = valid
            self.issues = issues or []
            self.notes = notes or []
            self.totals = totals or {}

        def as_dict(self) -> dict[str, Any]:
            return {
                "valid": self.valid,
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": dict(self.totals),
            }

    coerce_events = None  # type: ignore[assignment]
    series_id = None  # type: ignore[assignment]


def _optional_import(module: str, *names: str) -> tuple[Any, ...]:
    """Import ``names`` from a sibling series module, tolerating absence."""
    try:  # pragma: no cover - present after integration
        imported = __import__(module, fromlist=list(names))
    except ImportError:
        return tuple(None for _ in names)
    return tuple(getattr(imported, name, None) for name in names)


(inventory_series, _catalog_summary) = _optional_import(
    "garbage_intel.series_catalog", "inventory_series", "catalog_summary"
)
(validate_series, _series_schema_report) = _optional_import(
    "garbage_intel.series_validation", "validate_series", "series_schema_report"
)
(classify_series, _classify_series_set) = _optional_import(
    "garbage_intel.series_classifier", "classify_series", "classify_series_set"
)
(explain_series,) = _optional_import(
    "garbage_intel.series_explain", "explain_series"
)
(series_digest, verify_series_seal) = _optional_import(
    "garbage_intel.series_integrity", "series_digest", "verify_series_seal"
)
(
    export_series_json,
    export_series_csv,
    export_series_markdown,
    SUPPORTED_FORMATS,
) = _optional_import(
    "garbage_intel.series_export",
    "export_series_json",
    "export_series_csv",
    "export_series_markdown",
    "SUPPORTED_FORMATS",
)

# ---------------------------------------------------------------------------
# Constants and documented reason codes
# ---------------------------------------------------------------------------

FORMAT_VERSION = 1
FORMAT = "series-report"

SECTIONS = (
    "inventory",
    "validation",
    "classification",
    "explanation",
    "integrity",
    "methodology",
)
FORMATS = ("json", "csv", "markdown")

MAX_ITEMS = 100
MAX_TEXT = 2000
MAX_DEPTH = 8
MAX_CSV_ROWS = 500
TRUNCATION_MARK = "… [truncated]"
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FORMULA_PREFIXES = ("=", "+", "-", "@")

# People/username keys are never read into a report.  Series records are
# supposed to be machine telemetry; if an operator supplies an enriched
# export, those fields are dropped rather than copied into the output.
_PEOPLE_FIELDS = frozenset({
    "author", "author_name", "author_email", "committer", "committer_name",
    "committer_email", "tagger", "name", "full_name", "display_name",
    "email", "e_mail", "user", "username", "user_name", "login", "actor",
    "owner", "who", "contact", "person", "profile", "reputation", "account",
    "password", "token", "api_key",
})
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\ufeff]")


def _is_people_field(name: Any) -> bool:
    """Compare a normalised key against the people-field blocklist.

    Enriched exports use padded, mixed-case and compound spellings such as
    ``" author "`` or ``"Author Name"``.  Normalising first keeps those keys
    out of a report instead of leaking the value under a mangled field name.
    """
    key = _ZERO_WIDTH_RE.sub("", str(name)).casefold()
    key = _NON_WORD_RE.sub("_", key).strip("_")
    return key in _PEOPLE_FIELDS

REASON_CODES = {
    "INVENTORY_READ": "A series inventory was composed from the supplied records.",
    "VALIDATION_RESULT": "A validation result was composed from the supplied records.",
    "CLASSIFICATION_RESULT": "A rule-based classification lead was composed.",
    "EXPLANATION_RESULT": "An explanation carried its own source references.",
    "INTEGRITY_RESULT": "A digest/seal result was composed from the supplied records.",
    "METHOD_FROM_SUPPLIED_DATA": "Method text was generated only from processed records.",
    "NO_CAUSAL_INFERENCE": "Statements are descriptive; no causal relationship is asserted.",
    "PEOPLE_FIELDS_OMITTED": "People and username fields were omitted from the output.",
    "OUTPUT_BOUNDED": "Output was bounded to the configured limits.",
    "MALFORMED_INPUT": "A malformed entry was recorded as an issue instead of being executed.",
    "SERIES_LIMIT": "A series work package reported its configured limit.",
    "MISSING_DEPENDENCY": "A sibling series work package was not importable.",
}

__all__ = [
    "FORMAT", "FORMAT_VERSION", "SECTIONS", "FORMATS", "REASON_CODES",
    "MAX_ITEMS", "MAX_TEXT", "MAX_EVENTS", "Result", "ValidationError",
    "SeriesLimitError", "SUPPORTED_FORMATS", "parse_sections", "parse_format",
    "series_report_sections", "render_series_report", "report_manifest",
]


# ---------------------------------------------------------------------------
# Small shared helpers (pure, bounded, deterministic)
# ---------------------------------------------------------------------------


def _safe_text(value: Any, limit: int = MAX_TEXT) -> str:
    """Strip control characters, HTML-escape and bound any record text."""
    text = "" if value is None else str(value)
    text = _CONTROL_CHARS.sub(" ", text)
    text = html.escape(text, quote=True)
    if len(text) > limit:
        return text[:limit] + TRUNCATION_MARK
    return text


def _bound_text(value: Any, limit: int = MAX_TEXT) -> str:
    """Bound already-escaped text without escaping it a second time."""
    text = "" if value is None else str(value)
    if len(text) > limit:
        return text[:limit] + TRUNCATION_MARK
    return text


def _single_line(value: Any) -> str:
    """Flatten line breaks so one record value cannot become several lines."""
    text = "" if value is None else str(value)
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _stable_id(value: Any) -> str:
    """Deterministic SHA-256 over a canonical copy of a JSON-like value."""
    encoded = json.dumps(
        _canonical(value), ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _canonical(value: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        return TRUNCATION_MARK
    if isinstance(value, Mapping):
        return {str(k): _canonical(value[k], depth + 1) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_canonical(item, depth + 1) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_canonical(item, depth + 1) for item in value), key=lambda x: json.dumps(x, sort_keys=True, default=str))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    # ``repr`` of an arbitrary object may embed a memory address (or people
    # data), which would make digests and set ordering nondeterministic.
    return {"__type__": type(value).__name__}


def _scrub(value: Any, *, max_items: int = MAX_ITEMS, depth: int = 0,
           tracker: dict[str, bool] | None = None) -> Any:
    """Return a bounded, escaped, people-free copy of caller-supplied data."""
    if depth > MAX_DEPTH:
        if tracker is not None:
            tracker["truncated"] = True
        return TRUNCATION_MARK
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value, key=str):
            name = str(key)
            if _is_people_field(name):
                continue
            result[_safe_text(name, 120)] = _scrub(
                value[key], max_items=max_items, depth=depth + 1, tracker=tracker
            )
        return result
    if isinstance(value, (list, tuple)):
        items = list(value)
        if len(items) > max_items and tracker is not None:
            tracker["truncated"] = True
        return [
            _scrub(item, max_items=max_items, depth=depth + 1, tracker=tracker)
            for item in items[:max_items]
        ]
    if isinstance(value, (set, frozenset)):
        ordered = sorted(value, key=lambda item: _stable_id(item))
        if len(ordered) > max_items and tracker is not None:
            tracker["truncated"] = True
        return [_scrub(item, max_items=max_items, depth=depth + 1, tracker=tracker)
                for item in ordered[:max_items]]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, str):
        return _safe_text(value)
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    # A stable type token keeps output deterministic and avoids copying an
    # arbitrary object's repr (which can carry addresses or people data).
    return _safe_text(f"<{type(value).__name__}>")


def _as_dict(value: Any) -> dict[str, Any]:
    """Normalise a work-package ``Result``/mapping to a plain dict."""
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
        return {k: v for k, v in vars(value).items() if not k.startswith("_")}
    return {}


def _bounded_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < low or value > high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def _first(data: Mapping[str, Any], names: Sequence[str], default: Any = None) -> Any:
    for name in names:
        if name in data and data[name] is not None:
            return data[name]
    return default


def _list_of(value: Any) -> list[Any]:
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return []


def _note_list(value: Any, *, max_items: int) -> list[str]:
    return [_safe_text(item) for item in _list_of(value)[:max_items]]


def _issue_rows(value: Any, *, max_items: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in _list_of(value)[:max_items]:
        entry = _as_dict(item)
        if isinstance(item, str) and not entry:
            # Work packages use stable issue strings such as
            # "record[0]: reason=unknown_field detail=value".
            prefix, separator, rest = item.partition(": ")
            match = re.search(r"reason=([A-Za-z0-9_]+)", rest)
            entry = {
                "code": (match.group(1).upper() if match else prefix) if separator else "MALFORMED_INPUT",
                "subject": prefix if separator else "",
                "detail": rest if separator else item,
            }
        elif not entry and item is not None:
            entry = {"code": "MALFORMED_INPUT", "detail": item}
        code = _first(entry, ("code", "reason_code", "reason"), "MALFORMED_INPUT")
        subject = _first(entry, ("subject", "field", "record_id", "series_id"), "")
        detail = _first(entry, ("detail", "message", "note"), "")
        rows.append({
            "code": _safe_text(code, 120),
            "subject": _safe_text(subject, 200),
            "detail": _safe_text(detail, 400),
        })
    return rows


def _require(name: str, function: Callable[..., Any] | None) -> Callable[..., Any]:
    if function is None:
        raise RuntimeError(
            f"series report dependency unavailable: {name} "
            "(sibling series work package not integrated yet)"
        )
    return function


def _invoke(name: str, function: Callable[..., Any] | None, *args: Any) -> Any:
    """Call a work package, converting a configured limit into an issue row."""
    target = _require(name, function)
    try:
        return target(*args)
    except SeriesLimitError as exc:
        return {
            "valid": False,
            "issues": [{"code": "SERIES_LIMIT", "detail": str(exc)}],
            "notes": ["The work package stopped at its configured limit."],
            "totals": {"truncated": True},
            "truncated": True,
        }


def _accepts_two_positional(function: Callable[..., Any]) -> bool:
    """Whether ``function`` can take ``(events, digest)`` positionally."""
    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):
        return True
    positional = 0
    for parameter in signature.parameters.values():
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional += 1
        elif parameter.kind is inspect.Parameter.VAR_POSITIONAL:
            return True
    return positional >= 2


def _canonical_events(events: Any) -> list[Any]:
    """Coerce caller data once without ever mutating the caller's object."""
    frozen = copy.deepcopy(events) if not isinstance(events, (str, bytes, bytearray)) else events
    if coerce_events is not None:
        return _invoke("coerce_events", coerce_events, frozen)
    # Small fallback so the selector can be exercised before integration.
    if isinstance(frozen, (str, bytes, bytearray)):
        text = frozen.decode("utf-8") if isinstance(frozen, (bytes, bytearray)) else frozen
        frozen = json.loads(text)
    if isinstance(frozen, Mapping):
        frozen = frozen.get("events", [])
    if not isinstance(frozen, (list, tuple)):
        raise TypeError("events must be a list, mapping, JSON text or bytes")
    return list(frozen)


# ---------------------------------------------------------------------------
# gerar relatorio - section selector
# ---------------------------------------------------------------------------


def parse_sections(raw: Any = None) -> tuple[str, ...]:
    """Validate a section selection and return it in canonical order."""
    if raw in (None, "", "all"):
        return SECTIONS
    if isinstance(raw, (str, bytes, bytearray, Mapping)):
        names = [part.strip() for part in str(raw).split(",") if part.strip()]
    else:
        # Any iterable of names is accepted (generators included), but the
        # scan is bounded so an unbounded iterator cannot hang the selector.
        try:
            names = [
                str(part).strip()
                for part in itertools.islice(iter(raw), MAX_ITEMS)
                if str(part).strip()
            ]
        except TypeError as exc:
            raise ValidationError("sections must be a name or an iterable of names") from exc
    unknown = [name for name in names if name not in SECTIONS]
    if unknown:
        raise ValidationError(f"unknown series report sections: {', '.join(unknown)}")
    return tuple(name for name in SECTIONS if name in names)


def parse_format(raw: Any = None) -> str:
    """Validate a renderer format; unknown formats are a ``ValidationError``."""
    name = "json" if raw in (None, "") else str(raw).strip().lower()
    if name not in FORMATS:
        raise ValidationError(f"unknown series report format: {name}")
    return name


def _inventory_section(canonical: list[Any], *, max_items: int) -> dict[str, Any]:
    result = _as_dict(_invoke("inventory_series", inventory_series, canonical))
    tracker: dict[str, bool] = {}
    raw_items = _first(result, ("catalog", "series", "items", "entries", "groups"), [])
    items: list[dict[str, Any]] = []
    for entry in _list_of(raw_items)[:max_items]:
        if isinstance(entry, Mapping):
            row = _scrub(entry, max_items=max_items, tracker=tracker)
            if "series_id" not in row:
                candidate = _first(entry, ("series_id", "id"), entry)
                row["series_id"] = _stable_id(candidate)
        else:
            row = {"series_id": _stable_id(entry), "value": _safe_text(entry)}
        items.append(row)
    if len(_list_of(raw_items)) > max_items:
        tracker["truncated"] = True
    issues = _issue_rows(_first(result, ("issues", "errors"), []), max_items=max_items)
    return {
        "items": items,
        "totals": _scrub(_first(result, ("totals",), {}), max_items=max_items, tracker=tracker),
        "issues": issues,
        "notes": _note_list(_first(result, ("notes",), []), max_items=max_items),
        "valid": result.get("valid") if isinstance(result.get("valid"), bool) else None,
        "truncated": bool(tracker.get("truncated") or result.get("truncated")),
        "reason_codes": ["INVENTORY_READ"],
    }


def _validation_section(canonical: list[Any], *, max_items: int) -> dict[str, Any]:
    result = _as_dict(_invoke("validate_series", validate_series, canonical))
    tracker: dict[str, bool] = {}
    issues = _issue_rows(_first(result, ("issues", "errors"), []), max_items=max_items)
    codes = {issue["code"] for issue in issues}
    for code in _list_of(_first(result, ("reason_codes",), [])):
        codes.add(_safe_text(code, 120))
    return {
        "valid": result.get("valid") if isinstance(result.get("valid"), bool) else None,
        "issues": issues,
        "reason_codes": sorted(codes),
        "totals": _scrub(_first(result, ("totals",), {}), max_items=max_items, tracker=tracker),
        "notes": _note_list(_first(result, ("notes",), []), max_items=max_items),
        "truncated": bool(tracker.get("truncated") or result.get("truncated")),
    }


def _classification_section(canonical: list[Any], *, max_items: int) -> dict[str, Any]:
    result = _as_dict(_invoke("classify_series", classify_series, canonical))
    tracker: dict[str, bool] = {}
    label = _first(result, ("class", "classification", "label", "category", "kind"), "unknown")
    codes = sorted({
        _safe_text(code, 120)
        for code in _list_of(_first(result, ("reason_codes", "reasons"), []))
    })
    return {
        "label": _safe_text(label, 120),
        "reason_codes": codes,
        "evidence": _scrub(
            _first(result, ("evidence", "evidence_counts", "counts"), {}),
            max_items=max_items, tracker=tracker,
        ),
        "totals": _scrub(_first(result, ("totals",), {}), max_items=max_items, tracker=tracker),
        "notes": _note_list(_first(result, ("notes",), []), max_items=max_items),
        "truncated": bool(tracker.get("truncated") or result.get("truncated")),
    }


def _explanation_section(canonical: list[Any], *, max_items: int) -> dict[str, Any]:
    result = _as_dict(_invoke("explain_series", explain_series, canonical))
    tracker: dict[str, bool] = {}
    raw_statements = _first(result, ("statements", "annotations", "reasons"), [])
    statements: list[dict[str, Any]] = []
    for entry in _list_of(raw_statements)[:max_items]:
        if isinstance(entry, Mapping):
            statements.append(_scrub(entry, max_items=max_items, tracker=tracker))
        else:
            statements.append({"text": _safe_text(entry)})
    if len(_list_of(raw_statements)) > max_items:
        tracker["truncated"] = True
    refs = _list_of(_first(result, ("evidence_refs", "references"), []))
    return {
        "statements": statements,
        "reasons": sorted({
            _safe_text(code, 120)
            for code in _list_of(_first(result, ("reasons", "reason_codes"), []))
        }),
        "evidence_refs": [_scrub(ref, max_items=max_items, tracker=tracker)
                          for ref in refs[:max_items]],
        "totals": _scrub(_first(result, ("totals",), {}), max_items=max_items, tracker=tracker),
        "notes": _note_list(_first(result, ("notes",), []), max_items=max_items),
        "truncated": bool(tracker.get("truncated") or result.get("truncated")),
    }


def _integrity_section(canonical: list[Any], *, max_items: int) -> dict[str, Any]:
    digest_value = _invoke("series_digest", series_digest, canonical)
    digest = _safe_text(digest_value, 200)
    verified: Any = None
    if verify_series_seal is not None:
        target = _require("verify_series_seal", verify_series_seal)
        if _accepts_two_positional(target):
            verified = _invoke("verify_series_seal", target, canonical, digest_value)
        else:
            verified = _invoke("verify_series_seal", target, canonical)
    result = _as_dict(verified)
    tracker: dict[str, bool] = {}
    notes = _note_list(_first(result, ("notes",), []), max_items=max_items)
    note = "This seal is tamper evidence only: not a digital signature and not a trusted timestamp."
    if note not in notes:
        notes.append(note)
    mismatch = _first(result, ("first_mismatch_index",), None)
    if isinstance(mismatch, bool) or not isinstance(mismatch, int):
        mismatch = None
    return {
        "digest": digest,
        "valid": result.get("valid") if isinstance(result.get("valid"), bool) else None,
        "first_mismatch_index": mismatch,
        "issues": _issue_rows(_first(result, ("issues", "errors"), []), max_items=max_items),
        "notes": notes,
        "truncated": bool(tracker.get("truncated") or result.get("truncated")),
        "reason_codes": ["INTEGRITY_RESULT"],
    }


def _method_statement(sections: Mapping[str, Any], chosen: Sequence[str]) -> str:
    """Generate a method statement from the records actually processed."""
    inventory = sections.get("inventory", {})
    validation = sections.get("validation", {})
    classification = sections.get("classification", {})
    explanation = sections.get("explanation", {})
    integrity = sections.get("integrity", {})
    series_count = len(_list_of(inventory.get("items", [])))
    issue_count = len(_list_of(validation.get("issues", [])))
    statement_count = len(_list_of(explanation.get("statements", [])))
    label = classification.get("label") or "not reported"
    valid = integrity.get("valid")
    verdict = "was not reported" if valid is None else (
        "was reported as valid" if valid else "was reported as not valid"
    )
    parts = [
        "This report was generated in-process from caller-supplied series records only.",
        f"{series_count} series were inventoried.",
        f"{issue_count} validation issues were recorded.",
        f"The classification lead was {_safe_text(_single_line(label), 120)} for review, not attribution.",
        f"{statement_count} explanations were carried with their sources.",
        f"The integrity check {verdict}.",
        f"Sections included: {', '.join(chosen)}.",
        "No network access, file write, scheduling or execution of input occurred.",
        "Statements are descriptive; no causal relationship is asserted.",
    ]
    return " ".join(parts)


def series_report_sections(
    events: Any = None,
    sections: Any = None,
    *,
    max_items: int = MAX_ITEMS,
) -> dict[str, Any]:
    """Compose the selected series report sections from caller-supplied data.

    ``sections`` accepts ``None``/``"all"`` for every known section, a comma
    separated string or an iterable of names. Unknown names raise
    ``ValidationError``; results are always ordered by :data:`SECTIONS`, so the
    output does not depend on the order in which a caller listed them.
    """
    chosen = parse_sections(sections)
    max_items = _bounded_int(max_items, "max_items", 1, MAX_ITEMS)
    canonical = _canonical_events(events)
    stable_id = series_id(canonical) if series_id is not None else _stable_id(canonical)

    builders: dict[str, Callable[[], dict[str, Any]]] = {
        "inventory": lambda: _inventory_section(canonical, max_items=max_items),
        "validation": lambda: _validation_section(canonical, max_items=max_items),
        "classification": lambda: _classification_section(canonical, max_items=max_items),
        "explanation": lambda: _explanation_section(canonical, max_items=max_items),
        "integrity": lambda: _integrity_section(canonical, max_items=max_items),
    }
    payloads = {
        name: builders[name]() for name in chosen if name in builders
    }
    method = _method_statement(payloads, chosen)
    payloads["methodology"] = {
        "statement": method,
        "steps": [
            "Coerced the caller-supplied records without mutating them.",
            "Composed only the selected series work packages.",
            "Scrubbed, escaped and bounded every record value.",
            "Generated this method text from the records actually processed.",
        ],
        "reason_codes": ["METHOD_FROM_SUPPLIED_DATA", "NO_CAUSAL_INFERENCE"],
        "notes": [
            "A classification is a lead for review, not an attribution.",
            "No external truth or causal relationship was verified.",
        ],
    }

    totals = {
        name: _scrub(payload.get("totals", {}), max_items=max_items)
        for name, payload in payloads.items()
        if isinstance(payload.get("totals"), (Mapping, list, tuple))
    }
    truncated = any(bool(payload.get("truncated")) for payload in payloads.values())
    reason_codes = sorted({
        "METHOD_FROM_SUPPLIED_DATA", "NO_CAUSAL_INFERENCE", "PEOPLE_FIELDS_OMITTED",
        *(code for payload in payloads.values() for code in _list_of(payload.get("reason_codes", []))),
        *([ "OUTPUT_BOUNDED" ] if truncated else []),
    })
    return {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "series_id": _safe_text(stable_id, 200),
        "section_count": len(chosen),
        "order": list(chosen),
        "sections": {name: payloads[name] for name in chosen},
        "method_statement": method,
        "totals": totals,
        "truncated": truncated,
        "reason_codes": reason_codes,
    }


def report_manifest(
    report: Any = None, *, format: Any = None, fmt: Any = None
) -> dict[str, Any]:
    """Return a bounded manifest describing an already composed report."""
    fmt = parse_format(fmt if fmt is not None else format)
    data = _as_dict(report)
    order = [name for name in _list_of(data.get("order", [])) if name in SECTIONS]
    sections = _as_dict(data.get("sections", {}))
    statement = data.get("method_statement")
    return {
        "format": FORMAT,
        "render_format": fmt,
        "format_version": FORMAT_VERSION,
        "series_id": _safe_text(data.get("series_id", ""), 200),
        "section_count": len(order),
        "order": order,
        "method_statement": _safe_text(statement) if statement is not None else "",
        "bounds": {
            "max_items": MAX_ITEMS,
            "max_text": MAX_TEXT,
            "max_events": MAX_EVENTS,
            "max_csv_rows": MAX_CSV_ROWS,
        },
        "truncated": bool(data.get("truncated")),
        "reason_codes": sorted(
            {_safe_text(code, 120) for code in _list_of(data.get("reason_codes", []))}
        ),
    }


# ---------------------------------------------------------------------------
# Renderers - in-process only; no file or network writes
# ---------------------------------------------------------------------------


def _exported(function: Callable[..., Any] | None, payload: Any, *args: Any) -> str | None:
    """Prefer a sibling export serializer; tolerate dict-shaped responses."""
    if function is None:
        return None
    try:
        rendered = function(payload, *args)
    except Exception:
        return None
    if isinstance(rendered, bytes):
        return rendered.decode("utf-8", "replace")
    if isinstance(rendered, str):
        return rendered
    content = _as_dict(rendered).get("content")
    if isinstance(content, bytes):
        return content.decode("utf-8", "replace")
    return content if isinstance(content, str) else None


def _render_json(report: Mapping[str, Any]) -> str:
    # ``export_series`` serialises *record* collections into its own table
    # shape; a report is already a composed document. When a dedicated
    # report-capable serializer is not available, serialise the report itself.
    rendered = _exported(export_series_json, report)
    if rendered is not None:
        return rendered
    return json.dumps(
        _canonical(report), ensure_ascii=True, sort_keys=True,
        separators=(",", ":"),
    )


def _csv_cell(value: Any) -> str:
    # Report values are already scrubbed; re-escaping would double-encode them.
    text = _bound_text(value, 400).replace("|", "&#124;")
    # Spreadsheet formulas survive leading whitespace (and tabs are not
    # control characters), so guard the first non-blank character as well.
    if text.lstrip(" \t\r\n")[:1] in _FORMULA_PREFIXES:
        text = "'" + text
    return text


def _report_rows(report: Mapping[str, Any]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for section_name in report.get("order", []):
        section = _as_dict(_as_dict(report.get("sections", {})).get(section_name, {}))
        for key in sorted(section, key=str):
            value = section[key]
            if isinstance(value, Mapping):
                entries = [(str(k), value[k]) for k in sorted(value, key=str)]
            elif isinstance(value, (list, tuple)):
                entries = [(f"[{index}]", item) for index, item in enumerate(value)]
            else:
                entries = [("", value)]
            for suffix, item in entries[:MAX_ITEMS]:
                rows.append({
                    "section": _csv_cell(section_name),
                    "key": _csv_cell(f"{key}{suffix}"),
                    "value": _csv_cell(item),
                })
            if len(entries) > MAX_ITEMS:
                rows.append({
                    "section": _csv_cell(section_name),
                    "key": _csv_cell(key),
                    "value": TRUNCATION_MARK,
                })
            if len(rows) >= MAX_CSV_ROWS:
                return rows[:MAX_CSV_ROWS]
    return rows[:MAX_CSV_ROWS]


def _render_csv(report: Mapping[str, Any]) -> str:
    rows = _report_rows(report)
    rendered = _exported(export_series_csv, rows)
    if rendered is not None:
        return rendered
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=("section", "key", "value"))
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return output.getvalue()


def _render_markdown(report: Mapping[str, Any]) -> str:
    rendered = _exported(export_series_markdown, report)
    if rendered is not None:
        return rendered
    lines = [
        "# Series report",
        "",
        f"series_id: `{_single_line(_bound_text(report.get('series_id', ''), 200))}`",
        "",
        f"Method: {_single_line(_bound_text(report.get('method_statement', '')))}",
        "",
    ]
    sections = _as_dict(report.get("sections", {}))
    for name in report.get("order", []):
        lines.append(f"## {_single_line(_bound_text(name, 120))}")
        lines.append("")
        section = _as_dict(sections.get(name, {}))
        for key in sorted(section, key=str):
            value = section[key]
            if isinstance(value, (Mapping, list, tuple)):
                value = json.dumps(_canonical(value), sort_keys=True, default=str)
            value = _single_line(_bound_text(value))
            lines.append(
                f"- {_single_line(_bound_text(key, 120))}: {value}".replace("|", "&#124;")
            )
        lines.append("")
    return "\n".join(lines)


def render_series_report(
    events: Any = None,
    *,
    sections: Any = None,
    format: Any = "json",
    report: Any = None,
    max_items: int = MAX_ITEMS,
) -> str | bytes:
    """Render a series report with a validated section and format selection.

    Unknown sections or formats raise :class:`ValidationError`. Rendering is a
    pure in-process operation: the output string/bytes is returned to the
    caller and nothing is written to disk or sent anywhere.
    """
    fmt = parse_format(format)  # fail fast before composing any section
    payload = (
        _as_dict(report)
        if report is not None
        else series_report_sections(events, sections=sections, max_items=max_items)
    )
    if fmt == "json":
        return _render_json(payload)
    if fmt == "csv":
        return _render_csv(payload)
    return _render_markdown(payload)
