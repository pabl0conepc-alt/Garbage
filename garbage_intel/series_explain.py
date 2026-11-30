"""Unified, provenance-carrying explanations for imported event series.

This module closes the ``explicar`` verb of the series domain (ETAPA 003/T007).
It composes three existing, offline primitives into one explanation flow:

* ``temporal_hunt.annotate_event`` -- attach a declared category, reason and
  evidence reference to one event;
* ``temporal_hunt.review_timezone_divergence`` -- report conflicting declared
  offsets without rewriting any timestamp;
* ``temporal_hunt.detect_frequency_shifts`` -- report count changes between
  adjacent time buckets.

The shared series contract from :mod:`garbage_intel.series_common` supplies
``coerce_events``, ``series_id``, ``ValidationError``, ``SeriesLimitError``,
``Result`` and the ``issue()``/``reason()`` helpers. Local equivalents keep the
module importable before that dependency is integrated.

Rules enforced here
-------------------
* Caller input is copied with :func:`copy.deepcopy` before coercion. Every
  annotated event is a detached copy; mutating the output cannot change the
  caller's events or annotations.
* Every statement carries a ``source`` (the primitive that produced it) and a
  ``provenance`` mapping (artifact, field, stable id). Reasons and evidence
  references travel with the statement, never as anonymous free text.
* Statements are *descriptive*. Temporal proximity is reported as an
  observation, never as a cause, intention or identity. Each explanation
  includes explicit limitation statements saying so.
* Unknown annotation categories are rejected with ``ValidationError``. Output
  is bounded and deterministic: no wall-clock values, no locale and no input
  order dependence in the serialised result.

Nothing here opens a file, runs a subprocess, touches the database or performs
network access. See ``docs/SERIES_EXPLAIN.md`` for the output schema.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import temporal_hunt

try:  # Prefer the shared contract when it is on disk; fall back standalone.
    from .series_common import (  # type: ignore
        MAX_EVENTS,
        MAX_FIELD_TEXT,
        Result,
        SeriesLimitError,
        ValidationError,
        coerce_events,
        issue,
        reason,
        series_id,
        validate_events,
    )
except Exception:  # pragma: no cover - used until series_common is integrated
    from .errors import PayloadTooLargeError
    from .errors import ValidationError  # pinned shared class (do not subclass)

    MAX_EVENTS = 20_000
    MAX_FIELD_TEXT = 240

    class SeriesLimitError(PayloadTooLargeError):  # type: ignore[no-redef]
        code = "SERIES_LIMIT_EXCEEDED"

        def __init__(self, kind: str, value: int, limit: int, detail: str = "") -> None:
            self.kind, self.value, self.limit, self.detail = kind, value, limit, detail
            message = f"{kind} limit exceeded: {value} > {limit}"
            super().__init__(message + (f" ({detail})" if detail else ""))

    @dataclass
    class Result:  # type: ignore[no-redef]
        valid: bool = True
        issues: list[str] = field(default_factory=list)
        notes: list[str] = field(default_factory=list)
        totals: dict[str, Any] = field(default_factory=dict)

        def as_dict(self) -> dict[str, Any]:
            return {
                "valid": bool(self.valid),
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": copy.deepcopy(self.totals),
            }

    def issue(code: str, detail: str = "") -> str:  # type: ignore[misc]
        return f"{code}: {detail}" if detail else code

    def reason(text: str) -> str:  # type: ignore[misc]
        return text.split(":", 1)[0] if isinstance(text, str) else ""

    def coerce_events(source: Any) -> list[dict[str, Any]]:  # type: ignore[misc]
        if isinstance(source, Mapping):
            source = source.get("events", [])
        if isinstance(source, (str, bytes, bytearray)):
            text = source if isinstance(source, str) else bytes(source).decode("utf-8", "replace")
            try:
                source = json.loads(text)
            except (TypeError, ValueError):
                source = []
        if not isinstance(source, (list, tuple)):
            raise TypeError("events must be a list, a mapping with 'events', JSON text or bytes")
        return [copy.deepcopy(dict(item)) for item in source[:MAX_EVENTS]
                if isinstance(item, Mapping)]

    def validate_events(source: Any) -> Result:  # type: ignore[misc]
        records = coerce_events(source)
        return Result(notes=["Offline only: no network, subprocess or execution of caller data."],
                      totals={"events": len(records), "skipped": 0, "truncated": False})

    def series_id(events: Any) -> str:  # type: ignore[misc]
        digest = hashlib.sha256()
        parts = sorted(json.dumps(record, sort_keys=True, ensure_ascii=True, default=str)
                       for record in coerce_events(events))
        digest.update(("\n".join(parts)).encode("utf-8"))
        return digest.hexdigest()


__all__ = [
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "REASON_CODES",
    "REASON_SOURCES",
    "MAX_ANNOTATIONS",
    "MAX_STATEMENTS",
    "MAX_EVIDENCE_REFS",
    "ValidationError",
    "SeriesLimitError",
    "Result",
    "ExplanationResult",
    "explicar",
    "explain_series",
]

FORMAT_NAME = "series-explanation"
FORMAT_VERSION = 1

# Secondary bounds for the explanation itself (the shared module bounds the
# raw events). Every emitted collection is capped before it is returned.
MAX_ANNOTATIONS = 2_000
MAX_STATEMENTS = 300
MAX_EVIDENCE_REFS = 500
MAX_TEXT = 1_000
MAX_NOTE_STATEMENTS = 100

# Descriptive reason codes. Each states *why* a statement exists, never what
# produced the observed data. The source map below guarantees that every
# statement can name the primitive or policy that declared it.
REASON_SOURCES = {
    "SERIES_IDENTIFIED": "series_common.series_id",
    "EVENTS_COERCED": "series_common.coerce_events",
    "ANNOTATION_ATTACHED": "temporal_hunt.annotate_event",
    "TIMEZONE_DIVERGENCE_OBSERVED": "temporal_hunt.review_timezone_divergence",
    "TIMEZONE_UNRESOLVED": "temporal_hunt.review_timezone_divergence",
    "FREQUENCY_SHIFT_OBSERVED": "temporal_hunt.detect_frequency_shifts",
    "CLASSIFICATION_RECORDED": "series_classifier",
    "CLASSIFIER_UNAVAILABLE": "series_explain:policy",
    "NO_CAUSAL_INFERENCE": "series_explain:policy",
    "NO_TIMESTAMP_REWRITE": "series_explain:policy",
    "EVIDENCE_OPAQUE": "series_explain:policy",
    "EVENT_NOT_FOUND": "series_explain:validation",
    "OUTPUT_BOUNDED": "series_explain:limits",
    "MALFORMED_ANNOTATION": "series_explain:validation",
    "COERCION_ISSUE": "series_common.validate_events",
}
REASON_CODES = frozenset(REASON_SOURCES)

REASON_TEXTS = {
    "SERIES_IDENTIFIED": "A stable identifier was computed from the supplied events.",
    "EVENTS_COERCED": "Events were copied and normalised without changing the caller's data.",
    "ANNOTATION_ATTACHED": "A declared annotation was attached to a detached copy of one event.",
    "TIMEZONE_DIVERGENCE_OBSERVED": "Different declared offsets were reported for one source.",
    "TIMEZONE_UNRESOLVED": "A declared timezone could not be resolved to an offset.",
    "FREQUENCY_SHIFT_OBSERVED": "A count difference between adjacent time buckets was reported.",
    "CLASSIFICATION_RECORDED": "A rule-based classification was reported by the classifier.",
    "CLASSIFIER_UNAVAILABLE": "No classifier was available, so none was invoked.",
    "NO_CAUSAL_INFERENCE": "Statements are descriptive; proximity alone is not treated as a cause.",
    "NO_TIMESTAMP_REWRITE": "Declared timestamps and offsets were left untouched.",
    "EVIDENCE_OPAQUE": "Evidence references are opaque declarations; no artifact was opened.",
    "EVENT_NOT_FOUND": "An annotation named an event that was not present in the series.",
    "OUTPUT_BOUNDED": "Output was bounded to a configured ceiling.",
    "MALFORMED_ANNOTATION": "An annotation entry was rejected by validation.",
    "COERCION_ISSUE": "Coercion recorded a problem with one supplied entry.",
}

_ID_KEYS = ("event_id", "native_id", "record_id", "id", "guid", "uuid")
_CAUSAL_PHRASES = (
    "caused by", "caused the", "led to", "triggered by", "triggered the",
    "because of", "responsible for", "as a result of", "proves that",
)
# Caller-declared text (an event id in an issue detail, for example) must never
# turn a statement into an attribution. Longest phrases first so overlapping
# matches are neutralised once.
_CAUSAL_RE = re.compile(
    "|".join(re.escape(phrase) for phrase in sorted(_CAUSAL_PHRASES, key=len, reverse=True)),
    re.IGNORECASE,
)
_CAUSAL_NEUTRAL = "declared alongside"

# Names that identify people or accounts. Copied events and attached
# annotations never carry these fields into the explanation payload.
_PEOPLE_FIELDS = frozenset({
    "author", "committer", "tagger", "name", "full_name", "fullname",
    "display_name", "nickname", "email", "e_mail", "email_address", "mail",
    "user", "username", "user_name", "user_id", "login", "actor",
    "actor_name", "owner", "owner_id", "who", "contact", "author_name",
    "author_email", "author_id", "committer_name", "committer_email",
    "created_by", "updated_by", "modified_by", "password", "token", "api_key",
})


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    """Stable, length-bounded text for a JSON-like value."""
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bool, int, float)):
        text = str(value)
    elif isinstance(value, (Mapping, list, tuple, set, frozenset)):
        try:
            # Normalise sets/bytes first: ``default=str`` would otherwise
            # serialise a set in hash-seed-dependent iteration order.
            text = json.dumps(_json_ready(value), sort_keys=True, ensure_ascii=True,
                              default=str, separators=(",", ":"))
        except (TypeError, ValueError):  # pragma: no cover - defensive
            text = str(value)
    else:
        text = str(value)
    text = " ".join(text.split())
    return text[:limit] if limit > 0 else ""


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(issue("INVALID_ARGUMENT", f"{name} must be an integer"))
    if not minimum <= value <= maximum:
        raise ValidationError(issue("INVALID_ARGUMENT",
                                    f"{name} must be between {minimum} and {maximum}"))
    return value


def _bounded_float(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(issue("INVALID_ARGUMENT", f"{name} must be a number"))
    result = float(value)
    if not result == result or result in (float("inf"), float("-inf")):
        raise ValidationError(issue("INVALID_ARGUMENT", f"{name} must be finite"))
    if not minimum <= result <= maximum:
        raise ValidationError(issue("INVALID_ARGUMENT",
                                    f"{name} must be between {minimum} and {maximum}"))
    return result


def _stable_hash(value: Any) -> str:
    try:
        text = json.dumps(_json_ready(value), sort_keys=True, ensure_ascii=True,
                          default=str, separators=(",", ":"))
    except (TypeError, ValueError):  # pragma: no cover - defensive
        text = repr(value)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _neutralise_causal(value: Any) -> str:
    """Return caller-derived text without attribution vocabulary."""
    return _CAUSAL_RE.sub(_CAUSAL_NEUTRAL, _text(value))


def _people_key(name: Any) -> str:
    """Normalise a field name so ``EmailAddress`` matches ``email_address``."""
    return re.sub(r"[^a-z0-9]", "", str(name).casefold())


_PEOPLE_KEYS = frozenset(_people_key(name) for name in _PEOPLE_FIELDS)


def _json_ready(value: Any) -> Any:
    """Detached, deterministic, JSON-ready copy with people fields removed.

    ``series_common.coerce_events`` preserves sets and byte strings in event
    fields; neither is JSON-serialisable and set ordering depends on the hash
    seed. Normalising at the explanation boundary keeps ``as_dict()`` round
    trippable and makes the output independent of ``PYTHONHASHSEED``.
    """
    if isinstance(value, Mapping):
        return {
            str(key): _json_ready(item)
            for key, item in value.items()
            if _people_key(key) not in _PEOPLE_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_json_ready(item) for item in value]
        return sorted(items, key=lambda item: _text(item))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__series_common_bytes__": bytes(value).hex()}
    if isinstance(value, (str, bool, int)) or value is None:
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    return _text(value)


def _field(event: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        value = event.get(key)
        if value is not None and value != "":
            return value
    return None


def _ref_list(values: Any) -> list[str]:
    """Normalise one or more evidence references into sorted unique strings."""
    if values is None:
        return []
    if isinstance(values, (list, tuple, set, frozenset)):
        refs = [_text(item, MAX_FIELD_TEXT) for item in values]
    else:
        refs = [_text(values, MAX_FIELD_TEXT)]
    return sorted({item for item in refs if item})


def _statement(
    reason_code: str,
    text: str,
    subject: str,
    evidence_refs: Any,
    provenance: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a statement that always names its source and provenance."""
    code = reason_code if reason_code in REASON_CODES else "MALFORMED_ANNOTATION"
    source = REASON_SOURCES[code]
    artifact = _text(provenance.get("artifact") or source, MAX_FIELD_TEXT)
    field_name = _text(provenance.get("field") or subject or source, MAX_FIELD_TEXT)
    stable = _text(provenance.get("stable_id") or _stable_hash({"subject": subject, "code": code}), 200)
    return {
        "kind": "limitation" if code in {
            "NO_CAUSAL_INFERENCE", "NO_TIMESTAMP_REWRITE", "EVIDENCE_OPAQUE",
            "CLASSIFIER_UNAVAILABLE",
        } else "observation",
        "text": _neutralise_causal(text),
        "subject": _text(subject, MAX_FIELD_TEXT) or source,
        "reason_code": code,
        "source": source,
        "evidence_refs": _ref_list(evidence_refs),
        "provenance": {
            "artifact": artifact,
            "field": field_name,
            "stable_id": stable,
        },
    }


# ---------------------------------------------------------------------------
# Result with the extra explanation fields
# ---------------------------------------------------------------------------


class ExplanationResult(Result):
    """A :class:`Result` extended with the explanation's structured fields.

    The shared contract fields (``valid``, ``issues``, ``notes``, ``totals``)
    keep their documented types; ``as_dict()`` adds ``series_id``, ``reasons``,
    ``evidence_refs``, ``statements`` and ``annotated_events`` so the whole
    explanation survives a JSON round trip.
    """

    def __init__(
        self,
        *,
        valid: bool = True,
        issues: list[str] | None = None,
        notes: list[str] | None = None,
        totals: dict[str, Any] | None = None,
        series_id_value: str = "",
        reasons: list[dict[str, Any]] | None = None,
        evidence_refs: list[str] | None = None,
        statements: list[dict[str, Any]] | None = None,
        annotated_events: list[dict[str, Any]] | None = None,
        truncated: bool = False,
    ) -> None:
        super().__init__(
            valid=bool(valid),
            issues=list(issues or []),
            notes=list(notes or []),
            totals=dict(totals or {}),
        )
        # ``object.__setattr__`` also works if the shared Result is frozen.
        object.__setattr__(self, "series_id", series_id_value)
        object.__setattr__(self, "reasons", list(reasons or []))
        object.__setattr__(self, "evidence_refs", list(evidence_refs or []))
        object.__setattr__(self, "statements", list(statements or []))
        object.__setattr__(self, "annotated_events", copy.deepcopy(list(annotated_events or [])))
        object.__setattr__(self, "truncated", bool(truncated))

    def as_dict(self) -> dict[str, Any]:
        payload = super().as_dict()
        payload.update({
            "format": FORMAT_NAME,
            "format_version": FORMAT_VERSION,
            "series_id": self.series_id,
            "reasons": copy.deepcopy(self.reasons),
            "evidence_refs": list(self.evidence_refs),
            "statements": copy.deepcopy(self.statements),
            "annotated_events": copy.deepcopy(self.annotated_events),
            "truncated": bool(self.truncated),
        })
        return payload


# ---------------------------------------------------------------------------
# Annotation validation
# ---------------------------------------------------------------------------


def _annotation_entries(annotations: Any, annotated_at: Any) -> list[dict[str, Any]]:
    """Validate and copy annotation declarations before any primitive runs."""
    if annotations is None:
        return []
    if isinstance(annotations, Mapping):
        entries: list[Any] = [annotations]
    elif isinstance(annotations, (list, tuple)):
        entries = list(annotations)
    else:
        raise ValidationError(issue("MALFORMED_ANNOTATION", "annotations must be a mapping or a sequence"))
    if len(entries) > MAX_ANNOTATIONS:
        raise SeriesLimitError("annotations", len(entries), MAX_ANNOTATIONS)

    prepared: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise ValidationError(issue("MALFORMED_ANNOTATION", f"index {index} is not a mapping"))
        item = copy.deepcopy(dict(entry))
        category = _text(item.get("category"), MAX_FIELD_TEXT)
        allowed = sorted(temporal_hunt.ANNOTATION_CATEGORIES)
        if category not in temporal_hunt.ANNOTATION_CATEGORIES:
            raise ValidationError(issue(
                "MALFORMED_ANNOTATION",
                f"index {index}: unknown annotation category {category or '<empty>'!r}; "
                f"expected one of {', '.join(allowed)}",
            ))
        reason_text = _text(item.get("reason"))
        if not reason_text:
            raise ValidationError(issue("MALFORMED_ANNOTATION", f"index {index}: reason must not be empty"))
        refs = _ref_list(item.get("evidence_ref") if item.get("evidence_ref") is not None
                         else item.get("evidence_refs"))
        if not refs:
            raise ValidationError(issue("MALFORMED_ANNOTATION",
                                        f"index {index}: evidence_ref must not be empty"))
        declared_at = _text(item.get("annotated_at") if item.get("annotated_at") is not None
                            else annotated_at, 80) or None
        prepared.append({
            "event_id": _text(_field(item, _ID_KEYS), MAX_FIELD_TEXT),
            "event": copy.deepcopy(item.get("event")) if isinstance(item.get("event"), Mapping) else None,
            "category": category,
            "reason": reason_text,
            "evidence_ref": refs[0],
            "evidence_refs": refs,
            "annotated_at": declared_at,
            "provenance": _json_ready(item.get("provenance"))
            if isinstance(item.get("provenance"), Mapping) else {},
        })
    return prepared


def _find_event(records: list[dict[str, Any]], event_id: str) -> dict[str, Any] | None:
    if not event_id:
        return None
    for record in records:
        declared = _text(_field(record, _ID_KEYS), MAX_FIELD_TEXT)
        if declared == event_id:
            return record
    return None


# ---------------------------------------------------------------------------
# Optional classifier hook (never required for the core explanation)
# ---------------------------------------------------------------------------


def _classification_label(outcome: Any) -> str:
    """Pick a short, stable label from a classifier report."""
    if isinstance(outcome, Mapping):
        for key in ("classification", "class", "category", "label"):
            value = outcome.get(key)
            if value not in (None, ""):
                return _text(value, MAX_FIELD_TEXT)
        codes = outcome.get("reason_codes") or outcome.get("reasons")
        if isinstance(codes, (list, tuple)) and codes:
            return _text(sorted({_text(code, 80) for code in codes if _text(code, 80)})[:3],
                         MAX_FIELD_TEXT)
    return _text(outcome, MAX_FIELD_TEXT) or "unclassified"


def _classify_hint(
    records: list[dict[str, Any]],
    *,
    bucket_seconds: int,
    window: int,
    threshold: float,
) -> tuple[Any, str | None]:
    """Return an optional classification and its source, or ``(None, None)``."""
    try:
        from . import series_classifier  # type: ignore
    except Exception:  # pragma: no cover - classifier lands in a later task
        return None, None
    for name in ("classify_series", "classify", "explicar_classificacao"):
        candidate = getattr(series_classifier, name, None)
        if not callable(candidate):
            continue
        kwargs: dict[str, Any] = {}
        try:
            parameters = inspect.signature(candidate).parameters
        except (TypeError, ValueError):  # pragma: no cover - builtins
            parameters = {}
        for key, value in (("bucket_seconds", bucket_seconds), ("window", window),
                           ("threshold", threshold)):
            parameter = parameters.get(key)
            if parameter is not None and parameter.kind in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY,
            ):
                kwargs[key] = value
        try:
            outcome = candidate(records, **kwargs)
        except Exception:  # an incompatible signature must not break explicar
            continue
        return outcome, f"series_classifier.{name}"
    return None, None


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------


def explicar(
    events: Any,
    *,
    annotations: Any = None,
    source: Any = None,
    bucket_seconds: int = 3600,
    window: int = 3,
    threshold: float = 2.0,
    annotated_at: Any = None,
    max_statements: int = MAX_STATEMENTS,
    max_evidence_refs: int = MAX_EVIDENCE_REFS,
) -> ExplanationResult:
    """Explain a supplied series without inferring cause or identity.

    ``events`` accepts everything :func:`series_common.coerce_events` accepts:
    a list, a ``{"events": [...]}`` wrapper, or JSON text/bytes. ``annotations``
    is a mapping or a sequence of mappings with ``category`` (one of the
    ``temporal_hunt.ANNOTATION_CATEGORIES``), ``reason``, ``evidence_ref`` and
    optionally ``event_id``/``event``, ``annotated_at`` and ``provenance``.

    The returned :class:`ExplanationResult` carries ``notes`` (sourced text),
    ``reasons`` (code + source + evidence), ``evidence_refs``, ``totals`` and
    provenance-carrying ``statements``. Input is deep-copied first and is never
    changed. An unknown category raises ``ValidationError`` before any
    primitive runs.
    """
    bucket_seconds = _bounded_int(bucket_seconds, "bucket_seconds", 1, 604_800)
    window = _bounded_int(window, "window", 1, 30)
    threshold = _bounded_float(threshold, "threshold", 1.0, 1000.0)
    max_statements = _bounded_int(max_statements, "max_statements", 1, MAX_STATEMENTS)
    max_evidence_refs = _bounded_int(max_evidence_refs, "max_evidence_refs", 1, MAX_EVIDENCE_REFS)
    prepared = _annotation_entries(annotations, annotated_at)

    # Detach every caller object *before* any primitive sees it.
    detached_events = copy.deepcopy(events)
    records = [copy.deepcopy(record) for record in coerce_events(detached_events)]
    report = validate_events(detached_events)
    if not records:
        try:
            records = [copy.deepcopy(record) for record in coerce_events(detached_events)]
        except Exception:  # pragma: no cover - defensive for partial contracts
            records = []

    try:
        sid = _text(series_id(records), 200)
    except SeriesLimitError:
        raise
    except Exception:  # pragma: no cover - older contract without series_id
        sid = "sha256:" + _stable_hash(records)
    if not sid:
        sid = "sha256:" + _stable_hash(records)

    statements: list[dict[str, Any]] = []
    issues: list[str] = list(report.issues)
    notes: list[str] = []
    annotated_events: list[dict[str, Any]] = []

    def add(reason_code: str, text: str, subject: str, refs: Any,
            provenance: Mapping[str, Any]) -> None:
        statements.append(_statement(reason_code, text, subject, refs, provenance))

    add(
        "SERIES_IDENTIFIED",
        f"The supplied series was assigned stable identifier {sid}.",
        sid, [sid],
        {"artifact": "series", "field": "series_id", "stable_id": sid},
    )
    add(
        "EVENTS_COERCED",
        f"{len(records)} events were copied and normalised for analysis; "
        f"{report.totals.get('skipped', 0)} entries were skipped by coercion.",
        sid, [sid],
        {"artifact": "series", "field": "events", "stable_id": sid},
    )

    # Annotations: each call receives a detached event, and the whole result is
    # copied again before it is stored or exported.
    for item in sorted(
        prepared,
        key=lambda a: (
            a["event_id"], a["category"], a["reason"], a["evidence_ref"],
            _stable_hash({"provenance": a["provenance"], "annotated_at": a["annotated_at"]}),
        ),
    ):
        target = _find_event(records, item["event_id"])
        if target is None and item["event"] is not None:
            target = copy.deepcopy(item["event"])
        if target is None:
            issues.append(issue("EVENT_NOT_FOUND",
                                f"event_id {_neutralise_causal(item['event_id']) or '<missing>'}"))
            continue
        annotation_id = _stable_hash({
            "event_id": item["event_id"],
            "category": item["category"],
            "reason": item["reason"],
            "evidence_ref": item["evidence_ref"],
        })[:16]
        try:
            annotated = temporal_hunt.annotate_event(
                copy.deepcopy(target),
                category=item["category"],
                reason=item["reason"],
                evidence_ref=item["evidence_ref"],
                annotated_at=item["annotated_at"],
            )
        except (TypeError, ValueError) as exc:  # already pre-validated; defensive
            issues.append(issue("MALFORMED_ANNOTATION", f"{annotation_id}: {type(exc).__name__}"))
            continue
        annotated = _json_ready(copy.deepcopy(annotated))
        annotated["event"] = _json_ready(copy.deepcopy(target))
        annotated_events.append(annotated)
        refs = list(dict.fromkeys(item["evidence_refs"] + [item["event_id"], annotation_id]))
        add(
            "ANNOTATION_ATTACHED",
            f"Event {item['event_id'] or annotation_id} carried a {item['category']} "
            f"annotation with a declared evidence reference.",
            item["event_id"] or annotation_id,
            refs,
            {
                "artifact": item["provenance"].get("artifact") or "annotations",
                "field": item["provenance"].get("field") or item["event_id"] or annotation_id,
                "stable_id": annotation_id,
            },
        )

    # Timezone review: conflicting declarations are reported, never resolved.
    wanted = _text(source, MAX_FIELD_TEXT) or None
    try:
        timezone = temporal_hunt.review_timezone_divergence(records, source=wanted)
    except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
        timezone = {"divergences": [], "unresolved": [], "notes": [], "totals": {}}
        issues.append(issue("MALFORMED_ANNOTATION", f"timezone review: {type(exc).__name__}"))
    for divergence in sorted(timezone.get("divergences") or [], key=lambda d: _text(d.get("source"))):
        name = _text(divergence.get("source"), MAX_FIELD_TEXT)
        difference = divergence.get("difference_minutes", 0)
        add(
            "TIMEZONE_DIVERGENCE_OBSERVED",
            f"Source {name} declared offsets differing by {difference} minutes; "
            f"the declared values were kept unchanged.",
            name,
            divergence.get("event_ids") or [],
            {
                "artifact": "temporal_hunt.review_timezone_divergence",
                "field": name,
                "stable_id": _stable_hash(divergence)[:16],
            },
        )
    for unresolved in sorted(timezone.get("unresolved") or [],
                             key=lambda u: (_text(u.get("source")), _text(u.get("event_id")))):
        name = _text(unresolved.get("source"), MAX_FIELD_TEXT)
        event_id = _text(unresolved.get("event_id"), MAX_FIELD_TEXT)
        add(
            "TIMEZONE_UNRESOLVED",
            f"Source {name} declared an offset that could not be resolved for event {event_id}.",
            event_id or name,
            [event_id, name],
            {
                "artifact": "temporal_hunt.review_timezone_divergence",
                "field": name,
                "stable_id": _stable_hash(unresolved)[:16],
            },
        )
    for note in timezone.get("notes") or []:
        notes.append(f"[{REASON_SOURCES['TIMEZONE_DIVERGENCE_OBSERVED']}] {_text(note)}")

    # Frequency shifts: a count change is an observation, not an attribution.
    try:
        frequency = temporal_hunt.detect_frequency_shifts(
            records,
            bucket_seconds=bucket_seconds,
            window=window,
            threshold=threshold,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
        frequency = {"shifts": [], "notes": [], "totals": {}}
        issues.append(issue("MALFORMED_ANNOTATION", f"frequency review: {type(exc).__name__}"))
    for shift in sorted(frequency.get("shifts") or [], key=lambda s: _text(s.get("bucket"))):
        bucket = _text(shift.get("bucket"), MAX_FIELD_TEXT)
        add(
            "FREQUENCY_SHIFT_OBSERVED",
            f"Bucket {bucket} held {shift.get('count', 0)} events against a baseline of "
            f"{shift.get('baseline', 0)}; this count change carries no attributed cause.",
            bucket,
            shift.get("event_ids") or [],
            {
                "artifact": "temporal_hunt.detect_frequency_shifts",
                "field": bucket,
                "stable_id": _stable_hash(shift)[:16],
            },
        )
    for note in frequency.get("notes") or []:
        notes.append(f"[{REASON_SOURCES['FREQUENCY_SHIFT_OBSERVED']}] {_text(note)}")

    for text in report.notes:
        notes.append(f"[{REASON_SOURCES['COERCION_ISSUE']}] {_text(text)}")

    for text in issues:
        code = reason(text) or "MALFORMED_ANNOTATION"
        if code in {"EVENT_NOT_FOUND", "MALFORMED_ANNOTATION"}:
            add(code, _text(text), code, [],
                {"artifact": "series_explain", "field": "annotations", "stable_id": code})

    # Optional classification is a lead for review, never an attribution.
    classification, classifier_source = _classify_hint(
        records, bucket_seconds=bucket_seconds, window=window, threshold=threshold,
    )
    if classification is not None:
        label = _classification_label(classification)
        add(
            "CLASSIFICATION_RECORDED",
            f"A rule-based classifier reported {label} for review only.",
            label or "classification",
            [sid],
            {"artifact": classifier_source or "series_classifier", "field": "class", "stable_id": sid},
        )
    else:
        add(
            "CLASSIFIER_UNAVAILABLE",
            "No rule-based classifier was available; none was invoked.",
            "classification", [sid],
            {"artifact": "series_explain", "field": "policy", "stable_id": "CLASSIFIER_UNAVAILABLE"},
        )

    add(
        "NO_CAUSAL_INFERENCE",
        "Statements describe the supplied data only; temporal proximity is not a cause.",
        "explanation", [sid],
        {"artifact": "series_explain", "field": "policy", "stable_id": "NO_CAUSAL_INFERENCE"},
    )
    add(
        "NO_TIMESTAMP_REWRITE",
        "Declared timestamps and offsets were not rewritten by this flow.",
        "explanation", [sid],
        {"artifact": "series_explain", "field": "policy", "stable_id": "NO_TIMESTAMP_REWRITE"},
    )
    add(
        "EVIDENCE_OPAQUE",
        "Evidence references are opaque declarations; no file, host or network target was opened.",
        "explanation", [sid],
        {"artifact": "series_explain", "field": "policy", "stable_id": "EVIDENCE_OPAQUE"},
    )

    statements.sort(key=lambda s: (s["kind"], s["source"], s["reason_code"],
                                   s["subject"], s["text"]))
    truncated = False
    if len(statements) > max_statements:
        statements = statements[:max_statements]
        issues.append(issue("OUTPUT_BOUNDED", f"statements limited to {max_statements}"))
        truncated = True

    all_refs: set[str] = {sid}
    for statement in statements:
        all_refs.update(statement["evidence_refs"])
    for annotated in annotated_events:
        all_refs.update(_ref_list(annotated.get("annotation", {}).get("evidence_ref")))
    evidence_refs = sorted(all_refs)
    if len(evidence_refs) > max_evidence_refs:
        evidence_refs = evidence_refs[:max_evidence_refs]
        issues.append(issue("OUTPUT_BOUNDED", f"evidence_refs limited to {max_evidence_refs}"))
        truncated = True

    if len(notes) > MAX_NOTE_STATEMENTS:
        notes = notes[:MAX_NOTE_STATEMENTS]
        issues.append(issue("OUTPUT_BOUNDED", f"notes limited to {MAX_NOTE_STATEMENTS}"))
        truncated = True
    # Caller-supplied details are opaque declarations; neutralise any
    # attribution vocabulary before they become part of the result.
    notes = [_neutralise_causal(note) for note in notes]
    issues = [_neutralise_causal(item) for item in issues]

    # Reasons are derived after every bound has been applied, so an
    # OUTPUT_BOUNDED issue raised by the evidence cap is also registered.
    used_codes = sorted({s["reason_code"] for s in statements} | {reason(i) for i in issues})
    reasons: list[dict[str, Any]] = []
    for code in used_codes:
        if code not in REASON_CODES:
            continue
        reasons.append({
            "code": code,
            "text": REASON_TEXTS[code],
            "source": REASON_SOURCES[code],
            "evidence_refs": sorted({ref for s in statements
                                     if s["reason_code"] == code for ref in s["evidence_refs"]}),
        })

    totals: dict[str, Any] = {
        "events": len(records),
        "input_entries": int(report.totals.get("input_entries", len(records))),
        "skipped": int(report.totals.get("skipped", 0)),
        "timestamp_invalid": int(report.totals.get("timestamp_invalid", 0)),
        "text_truncated": int(report.totals.get("text_truncated", 0)),
        "annotations": len(annotated_events),
        "timezone_divergences": len(timezone.get("divergences") or []),
        "unresolved_timezones": len(timezone.get("unresolved") or []),
        "frequency_shifts": len(frequency.get("shifts") or []),
        "statements": len(statements),
        "reasons": len(reasons),
        "evidence_refs": len(evidence_refs),
        "issues": len(issues),
        "truncated": bool(truncated or report.totals.get("truncated", False)),
    }

    return ExplanationResult(
        valid=not issues,
        issues=issues,
        notes=notes,
        totals=totals,
        series_id_value=sid,
        reasons=reasons,
        evidence_refs=evidence_refs,
        statements=statements,
        annotated_events=annotated_events,
        truncated=bool(totals["truncated"]),
    )


#: English alias used by callers that prefer an ASCII verb.
explain_series = explicar
