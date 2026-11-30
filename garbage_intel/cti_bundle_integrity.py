"""Offline validation and tamper evidence for CTI bundles (ETAPA 004 / T005).

This module closes the **validar** and **verificar integridade** verbs for
imported cyber-threat-intelligence bundles (STIX 2.1, MISP and OpenCTI exports
normalised by the shared bundle model). It is pure standard library,
synchronous and offline: no socket, no subprocess, no database, no file write
and no execution of caller-supplied data.

Two rules are enforced everywhere:

* malformed *data* becomes a stable, reason-coded issue in a ``Result``-shaped
  report, never an exception; unsupported *argument types* fail closed with
  ``TypeError``/``ValueError``;
* caller input is never mutated, and output is bounded and deterministic.

The seal produced here is **tamper evidence, not a signature**. It is a SHA-256
hash chain over the canonical records of a bundle. It detects later changes to
those records; it proves no identity, time or external truth. Every result
repeats that limitation in its ``notes``.

The shared contract (``CtiBundle``, ``coerce_bundle``, ``stable_id``, ``Result``,
``ValidationError`` and ``CtiLimitError``) is owned by
:mod:`garbage_intel.cti_bundle_model`. A contract-faithful in-memory fallback is
used only while that module is not yet on disk during parallel development;
when it lands, its primitives are used unchanged.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .errors import PayloadTooLargeError

try:  # shared contract owned by T001; fall back only until it lands
    from . import cti_bundle_model as _model
except ImportError:  # pragma: no cover - exercised only before integration
    _model = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Shared contract with a minimal fallback
# ---------------------------------------------------------------------------


class _FallbackValidationError(ValueError):
    """Validation error used only when the shared class is unavailable."""

    code = "CTI_VALIDATION_ERROR"


class _FallbackCtiLimitError(PayloadTooLargeError):
    """Bound error used only when the shared class is unavailable."""

    code = "CTI_LIMIT_EXCEEDED"

    def __init__(self, kind: str, value: int, limit: int, detail: str = "") -> None:
        self.kind = kind
        self.value = value
        self.limit = limit
        self.detail = detail
        message = f"{kind} limit exceeded: {value} > {limit}"
        if detail:
            message = f"{message} ({detail})"
        super().__init__(message)


@dataclass
class _FallbackResult:
    """Result-shaped fallback matching the documented shared contract."""

    valid: bool = True
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
        }


ValidationError = getattr(_model, "ValidationError", _FallbackValidationError)
CtiLimitError = getattr(_model, "CtiLimitError", _FallbackCtiLimitError)
Result = getattr(_model, "Result", _FallbackResult)
CtiBundle = getattr(_model, "CtiBundle", None)
_coerce_bundle = getattr(_model, "coerce_bundle", None)
_stable_id = getattr(_model, "stable_id", None)


def _bound(name: str, default: int) -> int:
    """Read a positive integer bound from the shared module, if present."""
    for attr in (name, "MAX_OBJECTS", "MAX_RECORDS", "MAX_EVENTS"):
        value = getattr(_model, attr, None)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return default


MAX_RECORDS = _bound("MAX_BUNDLE_OBJECTS", 20_000)
MAX_ISSUES = 500
MAX_NOTES = 16
MAX_TEXT = 240
MAX_DEPTH = 64
MAX_ISSUE_TEXT = 240
MAX_REASON_CODES = 200

# ---------------------------------------------------------------------------
# Stable reason codes and documented limitations
# ---------------------------------------------------------------------------

# Schema findings, one per record where applicable.
INPUT_TRUNCATED = "INPUT_TRUNCATED"
BUNDLE_COERCION_FAILED = "BUNDLE_COERCION_FAILED"
RECORD_TYPE_INVALID = "RECORD_TYPE_INVALID"
MISSING_REQUIRED_FIELD = "MISSING_REQUIRED_FIELD"
FIELD_TYPE_INVALID = "FIELD_TYPE_INVALID"
INVALID_ID = "INVALID_ID"
INVALID_TIMESTAMP = "INVALID_TIMESTAMP"
DUPLICATE_ID = "DUPLICATE_ID"
INVALID_SPEC_VERSION = "INVALID_SPEC_VERSION"
UNKNOWN_FIELD = "UNKNOWN_FIELD"
PERSONAL_FIELD = "PERSONAL_FIELD"
RELATIONSHIP_CYCLE = "RELATIONSHIP_CYCLE"
ISSUE_LIMIT_REACHED = "ISSUE_LIMIT_REACHED"

# Integrity findings. Declared digests are data; none of these ever raise.
ALGORITHM_INVALID = "ALGORITHM_INVALID"
HEAD_INVALID = "HEAD_INVALID"
HEAD_MISMATCH = "HEAD_MISMATCH"
DECLARED_DIGEST_INVALID = "DECLARED_DIGEST_INVALID"
CHAIN_INVALID = "CHAIN_INVALID"
CHAIN_MISMATCH = "CHAIN_MISMATCH"
RECORD_MISSING = "RECORD_MISSING"
RECORD_ADDED = "RECORD_ADDED"
COUNT_INVALID = "COUNT_INVALID"
COUNT_MISMATCH = "COUNT_MISMATCH"
BUNDLE_ID_INVALID = "BUNDLE_ID_INVALID"
BUNDLE_ID_MISMATCH = "BUNDLE_ID_MISMATCH"
RECORD_SKIPPED = "RECORD_SKIPPED"
RECORDS_TRUNCATED = "RECORDS_TRUNCATED"

SCHEMA_REASON_CODES = frozenset(
    {
        INPUT_TRUNCATED,
        BUNDLE_COERCION_FAILED,
        RECORD_TYPE_INVALID,
        MISSING_REQUIRED_FIELD,
        FIELD_TYPE_INVALID,
        INVALID_ID,
        INVALID_TIMESTAMP,
        DUPLICATE_ID,
        INVALID_SPEC_VERSION,
        UNKNOWN_FIELD,
        PERSONAL_FIELD,
        RELATIONSHIP_CYCLE,
        ISSUE_LIMIT_REACHED,
    }
)

INTEGRITY_REASON_CODES = frozenset(
    {
        ALGORITHM_INVALID,
        HEAD_INVALID,
        HEAD_MISMATCH,
        DECLARED_DIGEST_INVALID,
        CHAIN_INVALID,
        CHAIN_MISMATCH,
        RECORD_MISSING,
        RECORD_ADDED,
        COUNT_INVALID,
        COUNT_MISMATCH,
        BUNDLE_ID_INVALID,
        BUNDLE_ID_MISMATCH,
        RECORD_SKIPPED,
        RECORDS_TRUNCATED,
        INPUT_TRUNCATED,
        BUNDLE_COERCION_FAILED,
    }
)

REASON_CODES = frozenset(SCHEMA_REASON_CODES | INTEGRITY_REASON_CODES)

TAMPER_NOTE = (
    "Tamper evidence, not a signature: SHA-256 over canonical bundle records "
    "detects changes to the supplied data."
)
NO_SIGNATURE_NOTE = (
    "This is not a digital signature: no key, identity or non-repudiation "
    "is involved."
)
NO_TIMESTAMP_NOTE = (
    "This is not a trusted timestamp: no external clock or timestamp "
    "authority is consulted."
)
OFFLINE_NOTE = "Offline: no network, no file writes and no execution of supplied data."
CHAIN_NOTE = (
    "A mismatch at index i invalidates that record and every later chain entry; "
    "the reported first_mismatch is the first divergence only."
)
SCHEMA_NOTE = (
    "Schema validation checks structure only; it does not establish authenticity."
)
INTEGRITY_NOTES = (
    TAMPER_NOTE,
    NO_SIGNATURE_NOTE,
    NO_TIMESTAMP_NOTE,
    OFFLINE_NOTE,
    CHAIN_NOTE,
)
SCHEMA_NOTES = (SCHEMA_NOTE, OFFLINE_NOTE)

_ALGORITHM = "sha256"
_DOMAIN = b"garbage-cti-bundle-integrity-v1\x00"
_DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$", re.IGNORECASE)
_REASON_RE = re.compile(r"reason=([A-Z][A-Z0-9_]*)")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_WRAPPER_KEYS = (
    "objects",
    "records",
    "items",
    "bundle",
    "data",
    "results",
    "canonical",
)
_RECORD_ATTRS = ("objects", "records", "items", "canonical", "entries", "data")
_ID_FIELDS = ("id", "uuid", "native_id", "object_id")
_TYPE_FIELDS = ("type", "data_type", "kind")
_TIME_FIELDS = (
    "created",
    "modified",
    "timestamp",
    "@timestamp",
    "date",
    "valid_from",
    "valid_until",
    "first_seen",
    "last_seen",
)
REF_FIELDS = ("source_ref", "target_ref", "created_by_ref", "object_refs", "sample_refs")
PERSONAL_KEYS = frozenset(
    {"person", "username", "user_name", "profile", "analyst", "operator"}
)
DEFAULT_REQUIRED = ("id", "type")
DEFAULT_SCHEMA: dict[str, Any] = {
    "required": DEFAULT_REQUIRED,
    "allowed": None,  # permissive by default; opt in with an explicit tuple
    "id_fields": _ID_FIELDS,
    "type_fields": _TYPE_FIELDS,
    "time_fields": _TIME_FIELDS,
}
_SCHEMA_KEYS = frozenset(DEFAULT_SCHEMA)

__all__ = [
    "ALGORITHM_INVALID",
    "BUNDLE_COERCION_FAILED",
    "BUNDLE_ID_INVALID",
    "BUNDLE_ID_MISMATCH",
    "CHAIN_INVALID",
    "CHAIN_MISMATCH",
    "CHAIN_NOTE",
    "COUNT_INVALID",
    "COUNT_MISMATCH",
    "CtiBundle",
    "CtiIntegrityResult",
    "CtiLimitError",
    "CtiValidationResult",
    "DECLARED_DIGEST_INVALID",
    "DEFAULT_REQUIRED",
    "DEFAULT_SCHEMA",
    "FIELD_TYPE_INVALID",
    "HEAD_INVALID",
    "HEAD_MISMATCH",
    "INTEGRITY_NOTES",
    "INTEGRITY_REASON_CODES",
    "INPUT_TRUNCATED",
    "INVALID_ID",
    "INVALID_SPEC_VERSION",
    "INVALID_TIMESTAMP",
    "ISSUE_LIMIT_REACHED",
    "MAX_RECORDS",
    "MISSING_REQUIRED_FIELD",
    "NO_SIGNATURE_NOTE",
    "NO_TIMESTAMP_NOTE",
    "OFFLINE_NOTE",
    "PERSONAL_FIELD",
    "RECORD_ADDED",
    "RECORD_MISSING",
    "RECORD_SKIPPED",
    "RECORD_TYPE_INVALID",
    "RECORDS_TRUNCATED",
    "REASON_CODES",
    "RELATIONSHIP_CYCLE",
    "Result",
    "SCHEMA_NOTES",
    "SCHEMA_REASON_CODES",
    "TAMPER_NOTE",
    "UNKNOWN_FIELD",
    "ValidationError",
    "cti_bundle_digest",
    "cti_digest",
    "reason",
    "reason_counts",
    "seal_cti",
    "seal_cti_bundle",
    "validate_cti",
    "validate_cti_bundle",
    "verify_cti_bundle_integrity",
    "verify_cti_integrity",
]


# ---------------------------------------------------------------------------
# Bounded, deterministic helpers
# ---------------------------------------------------------------------------


def _clip(value: object, limit: int = MAX_ISSUE_TEXT) -> str:
    """Return a short, single-line, printable representation of ``value``."""
    if isinstance(value, str):
        raw = value
    else:
        try:
            raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:  # a malformed caller object must never abort a verb
            try:
                raw = str(value)
            except Exception:
                raw = f"<unserialisable:{type(value).__name__}>"
    raw = _CONTROL_RE.sub("?", raw).replace("\r", " ").replace("\n", " ")
    return raw if len(raw) <= limit else raw[: limit - 1] + "…"


def _issue(scope: str, key: object, code: str, detail: object = "") -> str:
    line = f"{scope}[{_clip(key, 120)}]: reason={code}"
    if detail not in ("", None):
        line += f" detail={_clip(detail)}"
    return line


def reason(text: str) -> str:
    """Return the stable upper-snake-case code in an issue, or ``""``."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    match = _REASON_RE.search(text)
    return match.group(1) if match else ""


def reason_counts(issues: Any) -> dict[str, int]:
    """Count stable reason codes in issues; deterministic and bounded."""
    if isinstance(issues, (str, bytes)) or not hasattr(issues, "__iter__"):
        raise TypeError("issues must be an iterable of strings")
    counts: Counter[str] = Counter()
    for text in issues:
        code = reason(str(text))
        if code and code in REASON_CODES and len(counts) < MAX_REASON_CODES:
            counts[code] += 1
    return dict(sorted(counts.items()))


class _Collector:
    """Bounded collector of issues and notes."""

    def __init__(self, max_issues: int = MAX_ISSUES, notes: tuple[str, ...] = ()) -> None:
        self.issues: list[str] = []
        self.notes: list[str] = []
        self._max_issues = max_issues
        self._issue_limit_hit = False
        self._notes = notes

    def issue(self, text: str) -> None:
        if len(self.issues) < self._max_issues:
            self.issues.append(text)
        else:
            self._issue_limit_hit = True

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < MAX_NOTES:
            self.notes.append(text)

    def finish(self) -> None:
        for text in self._notes:
            self.note(text)
        if self._issue_limit_hit:
            self.note(
                f"reason={ISSUE_LIMIT_REACHED} detail=only the first "
                f"{self._max_issues} issues are reported"
            )


def _validate_kwargs(schema: object, max_issues: object) -> tuple[dict[str, Any], int]:
    """Validate optional keyword arguments; bad argument types fail closed."""
    active = {key: tuple(value) if isinstance(value, (list, tuple)) else value
              for key, value in DEFAULT_SCHEMA.items()}
    if schema is not None:
        if not isinstance(schema, Mapping):
            raise TypeError("schema must be a mapping or None")
        unknown = sorted(str(key) for key in schema if key not in _SCHEMA_KEYS)
        if unknown:
            raise ValidationError("unsupported schema fields: " + ", ".join(unknown))
        for key in _SCHEMA_KEYS:
            if key in schema:
                value = schema[key]
                if key == "allowed":
                    if value is not None:
                        if isinstance(value, (str, bytes, bytearray, Mapping)) or not hasattr(
                            value, "__iter__"
                        ):
                            raise TypeError("schema['allowed'] must be a sequence or None")
                        value = tuple(value)
                        if any(not isinstance(item, str) or not item for item in value):
                            raise ValueError("schema['allowed'] must contain non-empty strings")
                elif not isinstance(value, (str, bytes, bytearray, Mapping)) and hasattr(
                    value, "__iter__"
                ):
                    value = tuple(value)
                if key in ("required", "id_fields", "type_fields", "time_fields"):
                    if isinstance(value, (str, bytes, bytearray, Mapping)) or not hasattr(
                        value, "__iter__"
                    ):
                        raise TypeError(f"schema[{key!r}] must be a sequence of field names")
                    value = tuple(value)
                    if any(not isinstance(item, str) or not item for item in value):
                        raise ValueError(f"schema[{key!r}] must contain non-empty strings")
                active[key] = value
    if isinstance(max_issues, bool) or not isinstance(max_issues, int):
        raise TypeError("max_issues must be an integer")
    if max_issues <= 0:
        raise ValueError("max_issues must be positive")
    return active, min(max_issues, MAX_ISSUES)


# ---------------------------------------------------------------------------
# Input coercion: supported containers in, copied records out
# ---------------------------------------------------------------------------


def _unpack(value: object, depth: int = 0) -> list[Any]:
    """Return a fresh shallow list of raw entries without mutating the input."""
    if depth > MAX_DEPTH:
        raise ValueError("bundle nesting is too deep")
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, Mapping):
        for key in _WRAPPER_KEYS:
            if key not in value:
                continue
            nested = value[key]
            if isinstance(nested, (list, tuple)):
                return list(nested)
            if isinstance(nested, Mapping):
                return _unpack(nested, depth + 1)
        return [dict(value)]
    if isinstance(value, os.PathLike):
        path = os.fspath(value)
        if not isinstance(path, str) or not os.path.isfile(path):
            raise TypeError("bundle path must name a readable regular file")
        if os.path.getsize(path) > 10 * 1024 * 1024:
            raise ValueError("bundle file exceeds the read-only size bound")
        with open(path, "r", encoding="utf-8") as stream:
            text = stream.read().strip()
        return _unpack(text, depth + 1)
    if isinstance(value, (str, bytes, bytearray)):
        text = (
            value
            if isinstance(value, str)
            else bytes(value).decode("utf-8", "replace")
        ).strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            entries: list[Any] = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except (TypeError, ValueError):
                    # Keep the raw line: validation reports it as malformed data.
                    entries.append(line)
            return entries
        return _unpack(parsed, depth + 1)
    raise TypeError(
        "bundle must be a CtiBundle, mapping, sequence, JSON text/bytes "
        "or a readable path"
    )


def _extract_records(value: Any, depth: int = 0) -> list[Any] | None:
    """Adapt a shared coercion result to a plain copied record list."""
    if value is None or depth > MAX_DEPTH:
        return None
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, Mapping):
        for key in _WRAPPER_KEYS:
            if key in value:
                nested = value[key]
                if isinstance(nested, (list, tuple)):
                    return list(nested)
                if isinstance(nested, Mapping):
                    found = _extract_records(nested, depth + 1)
                    if found is not None:
                        return found
        return [dict(value)]
    for attr in _RECORD_ATTRS:
        candidate = getattr(value, attr, None)
        if callable(candidate):
            try:
                candidate = candidate()
            except Exception:
                continue
        if isinstance(candidate, (list, tuple)):
            return list(candidate)
        if isinstance(candidate, Mapping):
            found = _extract_records(candidate, depth + 1)
            if found is not None:
                return found
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        try:
            return _extract_records(as_dict(), depth + 1)
        except Exception:
            pass
    return None


def _count(data: Any, name: str) -> int:
    totals = getattr(data, "totals", None)
    if totals is None and isinstance(data, Mapping):
        totals = data.get("totals")
    if isinstance(totals, Mapping):
        value = totals.get(name, 0)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return 0


def _is_supported(value: object) -> bool:
    return isinstance(
        value, (Mapping, list, tuple, str, bytes, bytearray, os.PathLike)
    ) or (CtiBundle is not None and isinstance(value, CtiBundle))


def _records(
    bundle: object, collector: _Collector, *, for_validation: bool
) -> tuple[list[Any], int, bool]:
    """Return ``(records, skipped, truncated)`` as detached copies.

    The shared ``coerce_bundle`` supplies the canonical records and its own
    counters. A local read-only fallback keeps verbs working on shapes the
    shared model does not accept (for example a raw STIX bundle wrapper). For
    validation, raw entries from the original container are used when possible
    so malformed records remain visible as per-record issues.
    """
    if not _is_supported(bundle):
        raise TypeError(
            "bundle must be a CtiBundle, mapping, sequence, JSON text/bytes "
            "or a readable path"
        )

    coerced: Any = None
    shared_failure: str | None = None
    if callable(_coerce_bundle):
        try:
            coerced = _coerce_bundle(bundle)
        except CtiLimitError as exc:
            # Count/byte bounds are a fail-closed contract violation. A depth
            # limit means the *data* is pathological (e.g. a cycle); read it
            # locally instead of raising on malformed content.
            if getattr(exc, "kind", "depth") in {"objects", "collections", "digests", "bytes"}:
                raise
            shared_failure = _clip(exc)
        except (ValidationError, ValueError, TypeError, OSError) as exc:
            shared_failure = _clip(exc)
        except Exception as exc:  # a malformed shared result must never escape
            shared_failure = _clip(exc)

    shared_records = _extract_records(coerced)
    skipped = _count(coerced, "skipped")
    truncated = bool(getattr(coerced, "truncated", False)) or bool(
        _count(coerced, "truncated")
    )

    raw: list[Any] | None = None
    try:
        raw = _unpack(bundle)
    except (TypeError, ValueError, OSError):
        raw = None
    except Exception:  # malformed data must never escape
        raw = None

    if for_validation and raw is not None:
        records = raw
    elif shared_records is not None:
        records = shared_records
    elif raw is not None:
        records = raw
    else:
        if shared_failure is not None:
            collector.issue(
                _issue("bundle", "input", BUNDLE_COERCION_FAILED, shared_failure)
            )
        collector.issue(
            _issue("bundle", "input", BUNDLE_COERCION_FAILED, "no records could be read")
        )
        records = []

    if shared_failure is not None:
        if raw is None and shared_records is None:
            pass  # already reported as an issue above
        elif any(not isinstance(item, Mapping) for item in records):
            collector.issue(
                _issue("bundle", "input", BUNDLE_COERCION_FAILED, shared_failure)
            )
        else:
            collector.note(
                f"reason={BUNDLE_COERCION_FAILED} detail=shared coercion unavailable; "
                f"read {len(records)} records directly ({shared_failure})"
            )
    if len(records) > MAX_RECORDS:
        truncated = True
        records = records[:MAX_RECORDS]
    if skipped:
        collector.issue(
            _issue("bundle", "input", RECORD_SKIPPED, f"count={skipped}")
        )
    if truncated:
        collector.issue(
            _issue(
                "bundle", "input", RECORDS_TRUNCATED, f"limit={MAX_RECORDS}"
            )
        )
    return [dict(item) if isinstance(item, Mapping) else item for item in records], skipped, truncated


# ---------------------------------------------------------------------------
# Canonical bytes, stable id and hash chain
# ---------------------------------------------------------------------------


def _normalise(value: Any, depth: int = 0, seen: set[int] | None = None) -> Any:
    """Canonicalise JSON-like data without mutating it or looping on cycles."""
    if seen is None:
        seen = set()
    if depth > MAX_DEPTH:
        return "<depth-limit>"
    if isinstance(value, Mapping):
        marker = id(value)
        if marker in seen:
            return "<cycle>"
        seen.add(marker)
        try:
            return {
                str(key): _normalise(item, depth + 1, seen)
                for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
            }
        finally:
            seen.discard(marker)
    if isinstance(value, (list, tuple)):
        return [_normalise(item, depth + 1, seen) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_normalise(item, depth + 1, seen) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, default=str))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "bytes:" + bytes(value).hex()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _canonical_bytes(value: Any) -> bytes:
    """Deterministic bytes for one record, independent of dict key order."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    text = json.dumps(
        _normalise(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return text.encode("utf-8")


def _chain(records: list[Any]) -> tuple[str, list[str], int]:
    """Return ``(head, per_record_digests, bytes_hashed)``."""
    state = hashlib.sha256(_DOMAIN).digest()
    chain: list[str] = []
    bytes_hashed = len(_DOMAIN)
    for record in records:
        raw = _canonical_bytes(record)
        state = hashlib.sha256(state + len(raw).to_bytes(8, "big") + raw).digest()
        chain.append(f"sha256:{state.hex()}")
        bytes_hashed += len(raw)
    return f"sha256:{state.hex()}", chain, bytes_hashed


def _parse_digest(value: object) -> str | None:
    """Normalise a declared digest, or return ``None`` for invalid data."""
    if not isinstance(value, str):
        return None
    match = _DIGEST_RE.fullmatch(value.strip())
    return match.group(1).lower() if match else None


def _bundle_id_for(bundle: object, records: list[Any]) -> str:
    """Shared stable id with an equivalent local computation if unavailable."""
    if callable(_stable_id):
        for candidate in (bundle, records):
            try:
                value = _stable_id(candidate)
            except Exception:
                continue
            if isinstance(value, str) and value:
                return value
    parts = sorted(_canonical_bytes(record) for record in records)
    digest = hashlib.sha256()
    for raw in parts:
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
    return "sha256:" + digest.hexdigest()


# ---------------------------------------------------------------------------
# Result classes
# ---------------------------------------------------------------------------


try:

    @dataclass
    class CtiValidationResult(Result):  # type: ignore[misc, valid-type]
        """Result of :func:`validate_cti` with deterministic aggregates."""

        reason_counts: dict[str, int] = field(default_factory=dict)
        records: int = 0
        bundle_id: str = ""

        def as_dict(self) -> dict[str, Any]:
            data = dict(super().as_dict())
            data.update(
                {
                    "reason_counts": dict(self.reason_counts),
                    "records": self.records,
                    "bundle_id": self.bundle_id,
                }
            )
            return data

except Exception:  # frozen or non-dataclass Result: keep the same shape locally

    @dataclass
    class CtiValidationResult:  # type: ignore[no-redef]
        """Standalone ``Result``-shaped validation result."""

        valid: bool = True
        issues: list[str] = field(default_factory=list)
        notes: list[str] = field(default_factory=list)
        totals: dict[str, Any] = field(default_factory=dict)
        reason_counts: dict[str, int] = field(default_factory=dict)
        records: int = 0
        bundle_id: str = ""

        def as_dict(self) -> dict[str, Any]:
            return {
                "valid": bool(self.valid),
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": dict(self.totals),
                "reason_counts": dict(self.reason_counts),
                "records": self.records,
                "bundle_id": self.bundle_id,
            }


try:

    @dataclass
    class CtiIntegrityResult(Result):  # type: ignore[misc, valid-type]
        """Seal/verification result; adds digests and the first mismatch."""

        head: str = ""
        chain: list[str] = field(default_factory=list)
        algorithm: str = _ALGORITHM
        bundle_id: str = ""
        count: int = 0
        first_mismatch: int | None = None
        first_mismatch_index: int | None = None

        def as_dict(self) -> dict[str, Any]:
            data = dict(super().as_dict())
            data.update(
                {
                    "head": self.head,
                    "chain": list(self.chain),
                    "algorithm": self.algorithm,
                    "bundle_id": self.bundle_id,
                    "count": self.count,
                    "first_mismatch": self.first_mismatch,
                    "first_mismatch_index": self.first_mismatch_index,
                }
            )
            return data

except Exception:  # frozen or non-dataclass Result: keep the same shape locally

    @dataclass
    class CtiIntegrityResult:  # type: ignore[no-redef]
        """Standalone ``Result``-shaped integrity result."""

        valid: bool = True
        issues: list[str] = field(default_factory=list)
        notes: list[str] = field(default_factory=list)
        totals: dict[str, Any] = field(default_factory=dict)
        head: str = ""
        chain: list[str] = field(default_factory=list)
        algorithm: str = _ALGORITHM
        bundle_id: str = ""
        count: int = 0
        first_mismatch: int | None = None
        first_mismatch_index: int | None = None

        def as_dict(self) -> dict[str, Any]:
            return {
                "valid": bool(self.valid),
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": dict(self.totals),
                "head": self.head,
                "chain": list(self.chain),
                "algorithm": self.algorithm,
                "bundle_id": self.bundle_id,
                "count": self.count,
                "first_mismatch": self.first_mismatch,
                "first_mismatch_index": self.first_mismatch_index,
            }


def _integrity_result(
    collector: _Collector,
    totals: dict[str, Any],
    *,
    head: str = "",
    chain: list[str] | None = None,
    bundle_id: str = "",
    count: int = 0,
    first_mismatch: int | None = None,
) -> CtiIntegrityResult:
    totals = dict(totals)
    totals["issues"] = len(collector.issues)
    totals["first_mismatch"] = first_mismatch
    return CtiIntegrityResult(
        valid=not collector.issues,
        issues=list(collector.issues),
        notes=list(collector.notes),
        totals=totals,
        head=head,
        chain=list(chain or []),
        algorithm=_ALGORITHM,
        bundle_id=bundle_id,
        count=count,
        first_mismatch=first_mismatch,
        first_mismatch_index=first_mismatch,
    )


# ---------------------------------------------------------------------------
# Schema validation
# ---------------------------------------------------------------------------


def _first_present(record: Mapping[str, Any], names: tuple[str, ...]) -> object:
    for name in names:
        value = record.get(name)
        if value is not None and value != "":
            return value
    return None


def _valid_timestamp(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return False
    if isinstance(value, (int, float)):
        return True
    text = value.strip()
    if not text:
        return False
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        datetime.fromisoformat(text)
        return True
    except ValueError:
        return False


def _reference_cycle(entries: list[Any]) -> list[str] | None:
    """Find the first cycle in declared ``source_ref -> target_ref`` edges."""
    graph: dict[str, list[str]] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        source = entry.get("source_ref")
        target = entry.get("target_ref")
        if not isinstance(source, str) or not isinstance(target, str):
            continue
        graph.setdefault(source, []).append(target)
        graph.setdefault(target, [])
    state: dict[str, int] = {}
    stack: list[tuple[str, int]] = []
    for root in sorted(graph):
        if state.get(root):
            continue
        state[root] = 1
        stack = [(root, 0)]
        while stack:
            node, position = stack[-1]
            neighbours = graph.get(node, [])
            if position >= len(neighbours):
                state[node] = 2
                stack.pop()
                continue
            stack[-1] = (node, position + 1)
            child = neighbours[position]
            status = state.get(child, 0)
            if status == 1:
                start = next(
                    (i for i, (item, _) in enumerate(stack) if item == child), 0
                )
                return [item for item, _ in stack[start:]] + [child]
            if status == 0:
                state[child] = 1
                stack.append((child, 0))
    return None


def validate_cti(
    bundle: object,
    *,
    schema: Mapping[str, Any] | None = None,
    max_issues: int = MAX_ISSUES,
    source: str | None = None,
    **_extra: Any,
) -> CtiValidationResult:
    """Validate every record of a CTI bundle without raising on malformed data.

    ``bundle`` may be a shared ``CtiBundle``, a mapping/sequence of records, a
    ``{"objects": [...]}`` wrapper, JSON text/bytes or a readable path. Its
    argument type is checked up front (unsupported types raise ``TypeError``);
    malformed records inside a supported container are reported as stable,
    reason-coded issues and never raise.

    Issues use the form ``record[<index>]: reason=<CODE> detail=<clipped detail>``;
    codes are listed in :data:`REASON_CODES`. Input is never mutated and the
    result is bounded and deterministic for a given input. ``source`` is an
    optional provenance label; it is reported verbatim as a note and never
    opens a file.
    """
    if source is not None:
        if not isinstance(source, str):
            raise TypeError("source must be a string or None")
        if not source.strip():
            raise ValueError("source must not be empty")
    active, limit = _validate_kwargs(schema, max_issues)
    collector = _Collector(limit, SCHEMA_NOTES)
    if source:
        collector.note(f"provenance={_clip(source, 120)}")
    records, _, _ = _records(bundle, collector, for_validation=True)

    if isinstance(bundle, Mapping):
        declared_version = bundle.get("spec_version")
        if declared_version is not None and declared_version not in ("2.0", "2.1"):
            collector.issue(
                _issue("bundle", "spec_version", INVALID_SPEC_VERSION, declared_version)
            )

    allowed = active["allowed"]
    required = active["required"]
    id_fields = active["id_fields"]
    type_fields = active["type_fields"]
    time_fields = active["time_fields"]

    seen_ids: set[str] = set()
    invalid_indexes: set[int] = set()
    known_ids: set[str] = set()
    unresolved = 0

    for index, entry in enumerate(records):
        try:
            if not isinstance(entry, Mapping):
                collector.issue(
                    _issue("record", index, RECORD_TYPE_INVALID, type(entry).__name__)
                )
                invalid_indexes.add(index)
                continue
            record = dict(entry)  # shallow copy; caller data is never mutated

            identifier = _first_present(record, id_fields)
            if identifier is None:
                collector.issue(
                    _issue("record", index, MISSING_REQUIRED_FIELD, "id")
                )
                invalid_indexes.add(index)
            elif not isinstance(identifier, str) or not identifier.strip():
                collector.issue(
                    _issue("record", index, FIELD_TYPE_INVALID, "id")
                )
                invalid_indexes.add(index)
            else:
                clean_id = identifier.strip()
                if len(clean_id) > MAX_TEXT or _CONTROL_RE.search(clean_id):
                    collector.issue(_issue("record", index, INVALID_ID, clean_id))
                    invalid_indexes.add(index)
                else:
                    known_ids.add(clean_id)
                    if clean_id in seen_ids:
                        collector.issue(
                            _issue("record", index, DUPLICATE_ID, clean_id)
                        )
                        invalid_indexes.add(index)
                    else:
                        seen_ids.add(clean_id)
                    if "--" in clean_id and isinstance(record.get("type"), str):
                        prefix = clean_id.split("--", 1)[0]
                        if prefix != record["type"]:
                            collector.issue(
                                _issue(
                                    "record",
                                    index,
                                    INVALID_ID,
                                    f"id prefix={prefix} type={record['type']}",
                                )
                            )
                            invalid_indexes.add(index)

            if "type" in required:
                kind = _first_present(record, type_fields)
                if kind is None:
                    collector.issue(
                        _issue("record", index, MISSING_REQUIRED_FIELD, "type")
                    )
                    invalid_indexes.add(index)
                elif not isinstance(kind, str) or not kind.strip():
                    collector.issue(
                        _issue("record", index, FIELD_TYPE_INVALID, "type")
                    )
                    invalid_indexes.add(index)

            for key in sorted(record, key=lambda item: str(item)):
                if not isinstance(key, str) or not key:
                    collector.issue(
                        _issue("record", index, FIELD_TYPE_INVALID, f"key={_clip(key)}")
                    )
                    invalid_indexes.add(index)
                    continue
                if key.lower() in PERSONAL_KEYS:
                    collector.issue(_issue("record", index, PERSONAL_FIELD, key))
                    invalid_indexes.add(index)
                if allowed is not None and key not in allowed:
                    collector.issue(_issue("record", index, UNKNOWN_FIELD, key))
                    invalid_indexes.add(index)

            for field_name in time_fields:
                value = record.get(field_name)
                if value is None or value == "":
                    continue
                try:
                    valid = _valid_timestamp(value)
                except Exception:  # malformed data must never escape
                    valid = False
                if not valid:
                    collector.issue(
                        _issue("record", index, INVALID_TIMESTAMP, value)
                    )
                    invalid_indexes.add(index)

            for field_name in REF_FIELDS:
                refs = record.get(field_name)
                if refs is None:
                    continue
                if isinstance(refs, str):
                    refs = [refs]
                if not isinstance(refs, (list, tuple)):
                    collector.issue(
                        _issue("record", index, FIELD_TYPE_INVALID, field_name)
                    )
                    invalid_indexes.add(index)
                    continue
                for ref in refs:
                    if not isinstance(ref, str) or not ref:
                        collector.issue(
                            _issue("record", index, FIELD_TYPE_INVALID, field_name)
                        )
                        invalid_indexes.add(index)
        except Exception as exc:  # one broken record must not abort the report
            collector.issue(
                _issue("record", index, RECORD_TYPE_INVALID, _clip(exc))
            )
            invalid_indexes.add(index)

    # Reference resolution is order independent: a relationship may precede the
    # objects it points at. Count unresolved refs against every declared id in
    # the bundle, not just the ids seen so far.
    if known_ids:
        for entry in records:
            if not isinstance(entry, Mapping):
                continue
            for field_name in REF_FIELDS:
                refs = entry.get(field_name)
                if isinstance(refs, str):
                    refs = [refs]
                if not isinstance(refs, (list, tuple)):
                    continue
                for ref in refs:
                    if isinstance(ref, str) and ref and ref not in known_ids:
                        unresolved += 1

    cycle = None
    try:
        cycle = _reference_cycle(records)
    except Exception:  # malformed relationship data must never escape
        cycle = None
    if cycle:
        collector.issue(
            _issue("bundle", "relationships", RELATIONSHIP_CYCLE, " -> ".join(cycle))
        )

    collector.finish()
    counts = reason_counts(collector.issues)
    sid = _bundle_id_for(bundle, records)
    totals = {
        "records": len(records),
        "invalid_records": len(invalid_indexes),
        "valid_records": len(records) - len(invalid_indexes),
        "unresolved_references": unresolved,
        "bundle_id": sid,
    }
    return CtiValidationResult(
        valid=not collector.issues,
        issues=list(collector.issues),
        notes=list(collector.notes),
        totals=totals,
        reason_counts=counts,
        records=len(records),
        bundle_id=sid,
    )


# ---------------------------------------------------------------------------
# Sealing and verification
# ---------------------------------------------------------------------------


def _check_algorithm(algorithm: object) -> None:
    if not isinstance(algorithm, str):
        raise TypeError("algorithm must be a string")
    if algorithm != _ALGORITHM:
        raise ValueError(f"algorithm must be '{_ALGORITHM}'")


def cti_digest(bundle: object, *, algorithm: str = _ALGORITHM) -> str:
    """Return the SHA-256 chain head for ``bundle``.

    The same records with a different dict key order yield the same head.
    Unsupported argument types raise ``TypeError``; malformed content is a data
    issue surfaced by :func:`seal_cti`, never an exception here.
    """
    _check_algorithm(algorithm)
    collector = _Collector()
    records, _, _ = _records(bundle, collector, for_validation=False)
    return _chain(records)[0]


def seal_cti(bundle: object, *, algorithm: str = _ALGORITHM) -> CtiIntegrityResult:
    """Seal a bundle: return the chain head plus one digest per record.

    The seal is a ``Result``-shaped object whose ``as_dict()`` is JSON-ready.
    Unsupported argument types raise ``TypeError``/``ValueError``; skipped or
    truncated records become issues. The input is never mutated.
    """
    _check_algorithm(algorithm)
    collector = _Collector(notes=INTEGRITY_NOTES)
    records, skipped, truncated = _records(bundle, collector, for_validation=False)
    head, chain, bytes_hashed = _chain(records)
    sid = _bundle_id_for(bundle, records)
    collector.finish()
    totals = {
        "records": len(records),
        "skipped": skipped,
        "truncated": int(truncated),
        "chain_entries": len(chain),
        "bytes_hashed": bytes_hashed,
    }
    return _integrity_result(
        collector, totals, head=head, chain=chain, bundle_id=sid, count=len(records)
    )


def _seal_field(seal: Any, name: str) -> Any:
    if isinstance(seal, Mapping):
        return seal.get(name)
    return getattr(seal, name, None)


_HEAD_LABELS = frozenset({"head", "sha256", "digest", "hash", "checksum"})
_SEAL_FIELDS = frozenset(
    {"head", "digest", "chain", "count", "records", "algorithm", "bundle_id", "stable_id"}
)


def _bundle_declarations(bundle: object) -> dict[str, str]:
    """Read the shared ``declared_digests`` map without mutating the input."""
    raw: Any
    if isinstance(bundle, Mapping):
        raw = bundle.get("declared_digests")
    else:
        raw = getattr(bundle, "declared_digests", None)
    if not isinstance(raw, Mapping):
        return {}
    result: dict[str, str] = {}
    for key, value in sorted(raw.items(), key=lambda pair: str(pair[0])):
        if isinstance(key, str) and isinstance(value, str):
            result[key] = value
    return result


def _object_digests(records: list[Any]) -> list[str]:
    """One shared stable digest per record, normalised to ``sha256:<hex>``."""
    digests: list[str] = []
    for record in records:
        value: Any = None
        if callable(_stable_id):
            try:
                value = _stable_id(record)
            except Exception:
                value = None
        if value is None:
            value = hashlib.sha256(_canonical_bytes(record)).hexdigest()
        parsed = _parse_digest(value)
        digests.append(f"sha256:{parsed}" if parsed else str(value))
    return digests


def _digests_from_mapping(
    value: Mapping[str, Any], collector: _Collector, *, head_labels: bool = False
) -> tuple[str | None, list[tuple[str, str]]]:
    """Split a label -> digest map into an optional head and ordered digests."""
    expected_head: str | None = None
    ordered: list[tuple[str, str]] = []
    for key, item in sorted(value.items(), key=lambda pair: str(pair[0])):
        label = str(key)
        parsed = _parse_digest(item)
        if parsed is None:
            collector.issue(
                _issue("seal", label, HEAD_INVALID if head_labels else CHAIN_INVALID, item)
            )
            continue
        digest = f"sha256:{parsed}"
        if head_labels and label.lower() in _HEAD_LABELS:
            if expected_head is None:
                expected_head = digest
            continue
        ordered.append((label, digest))
    return expected_head, ordered


def _read_seal(
    seal: Any, collector: _Collector
) -> tuple[
    str | None,
    list[str] | None,
    int | None,
    str | None,
    list[tuple[str, str]],
]:
    """Read declared seal fields as data; never raise on a bad declaration.

    Besides a seal result or mapping, a plain map of ``declared_digests``
    labels is accepted: labels ``head``/``sha256``/``digest`` declare the head,
    and the remaining labels are compared with per-object stable digests.
    """
    empty: tuple[None, None, None, None, list[tuple[str, str]]] = (None, None, None, None, [])

    if isinstance(seal, str):
        parsed = _parse_digest(seal)
        if parsed is None:
            collector.issue(_issue("seal", "head", HEAD_INVALID, _clip(seal)))
            return empty
        return f"sha256:{parsed}", None, None, None, []

    if seal is None:
        collector.issue(
            _issue("seal", "head", HEAD_INVALID, "missing declared head")
        )
        return empty

    if not isinstance(seal, Mapping) and not hasattr(seal, "head"):
        raise TypeError("seal must be a seal result, a mapping or a digest string")

    if isinstance(seal, Mapping) and seal and not _SEAL_FIELDS.intersection(
        {str(key).lower() for key in seal}
    ):
        declared_head, declared_objects = _digests_from_mapping(
            seal, collector, head_labels=True
        )
        if declared_head is None and not declared_objects:
            collector.issue(
                _issue("seal", "head", HEAD_INVALID, "no declared digests")
            )
        return declared_head, None, None, None, declared_objects

    algorithm = _seal_field(seal, "algorithm")
    if algorithm is None:
        algorithm = _ALGORITHM
    if not isinstance(algorithm, str) or algorithm != _ALGORITHM:
        collector.issue(
            _issue("seal", "algorithm", ALGORITHM_INVALID, _clip(algorithm))
        )

    head_raw = _seal_field(seal, "head")
    if head_raw is None:
        head_raw = _seal_field(seal, "digest")
    parsed_head = _parse_digest(head_raw)
    expected_head = f"sha256:{parsed_head}" if parsed_head else None
    if head_raw is None:
        collector.issue(
            _issue("seal", "head", HEAD_INVALID, "missing declared head")
        )
    elif parsed_head is None:
        collector.issue(_issue("seal", "head", HEAD_INVALID, _clip(head_raw)))

    chain_raw = _seal_field(seal, "chain")
    if chain_raw is None:
        chain_raw = _seal_field(seal, "digests")
    chain: list[str] | None = None
    declared_objects: list[tuple[str, str]] = []
    if chain_raw is not None:
        if isinstance(chain_raw, Mapping):
            chain = []
            for index, item in enumerate(chain_raw.values()):
                parsed = _parse_digest(item)
                if parsed is None:
                    collector.issue(
                        _issue("seal", f"chain[{index}]", CHAIN_INVALID, _clip(item))
                    )
                    chain = None
                    break
                chain.append(f"sha256:{parsed}")
        elif isinstance(chain_raw, (str, bytes)) or not isinstance(
            chain_raw, (list, tuple)
        ):
            collector.issue(
                _issue("seal", "chain", CHAIN_INVALID, type(chain_raw).__name__)
            )
        else:
            chain = []
            for index, item in enumerate(chain_raw):
                parsed = _parse_digest(item)
                if parsed is None:
                    collector.issue(
                        _issue("seal", f"chain[{index}]", CHAIN_INVALID, _clip(item))
                    )
                    chain = None
                    break
                chain.append(f"sha256:{parsed}")

    nested_declarations = _seal_field(seal, "declared_digests")
    if isinstance(nested_declarations, Mapping):
        nested_head, declared_objects = _digests_from_mapping(
            nested_declarations, collector, head_labels=True
        )
        if expected_head is None and nested_head is not None:
            expected_head = nested_head

    count_raw = _seal_field(seal, "count")
    if count_raw is None:
        count_raw = _seal_field(seal, "records")
    count: int | None = None
    if count_raw is not None:
        if isinstance(count_raw, bool) or not isinstance(count_raw, int):
            collector.issue(_issue("seal", "count", COUNT_INVALID, _clip(count_raw)))
        else:
            count = count_raw

    sid_raw = _seal_field(seal, "bundle_id")
    if sid_raw is None:
        sid_raw = _seal_field(seal, "stable_id")
    sid: str | None = None
    if sid_raw is not None:
        if isinstance(sid_raw, str):
            sid = sid_raw
        else:
            collector.issue(
                _issue("seal", "bundle_id", BUNDLE_ID_INVALID, _clip(sid_raw))
            )

    return expected_head, chain, count, sid, declared_objects


def _compare_objects(
    declared: list[tuple[str, str]],
    records: list[Any],
    collector: _Collector,
) -> int | None:
    """Compare declared per-object digests with shared stable object digests."""
    if not declared:
        return None
    computed = _object_digests(records)
    labels = [label for label, _ in declared]
    values = [value for _, value in declared]
    if all(label.isdigit() for label in labels):
        # Numeric labels are declared record positions.
        ordered = sorted(zip((int(label) for label in labels), values), key=lambda pair: pair[0])
        values = [value for _, value in ordered]
    else:
        # Non-numeric labels are matched to records by their shared stable id,
        # even when the declared and supplied counts differ. Only fall back to
        # positional matching when that is not possible.
        by_label = {label: index for index, label in enumerate(labels)}
        try:
            record_labels = [str(_stable_id(record)) for record in records]
        except Exception:
            record_labels = []
        if record_labels and all(label in by_label for label in record_labels):
            order = [by_label[label] for label in record_labels]
            used = set(order)
            values = [values[index] for index in order] + [
                values[index] for index in range(len(values)) if index not in used
            ]
        elif len(declared) == len(computed):
            try:
                order = [labels.index(str(_stable_id(record))) for record in records]
            except Exception:
                order = list(range(len(computed)))
            values = [values[index] for index in order]
    for index in range(max(len(values), len(computed))):
        expected = values[index] if index < len(values) else None
        actual = computed[index] if index < len(computed) else None
        if expected == actual:
            continue
        if actual is None:
            code = RECORD_MISSING
        elif expected is None:
            code = RECORD_ADDED
        else:
            code = CHAIN_MISMATCH
        collector.issue(
            _issue(
                "object",
                index,
                code,
                f"expected={expected or '-'} actual={actual or '-'}",
            )
        )
        return index
    return None


def verify_cti_integrity(
    bundle: object,
    seal: Any = None,
    *,
    declared_digest: str | None = None,
    declared_digests: Any = None,
    declared_hashes: Any = None,
    algorithm: str = _ALGORITHM,
    **_extra: Any,
) -> CtiIntegrityResult:
    """Recompute the chain and compare it with a declared seal.

    ``seal`` may be the object returned by :func:`seal_cti`, its ``as_dict()``
    mapping (so JSON round-trips work), or a bare digest string for head-only
    verification. ``declared_digest`` optionally overrides the declared head;
    ``declared_digests``/``declared_hashes`` accept the shared label-to-digest
    mapping (or a digest list) directly, as the read-only API does. When no
    seal is supplied, the bundle's own ``declared_digests`` are used.

    A mismatched or malformed declaration is an *issue*, not an exception:
    ``valid`` becomes ``False`` and ``first_mismatch`` points at the first
    divergent record (a missing or added record at the boundary is reported
    too). Every result states that the check is tamper evidence, not a
    signature. The input is never mutated.
    """
    _check_algorithm(algorithm)
    collector = _Collector(notes=INTEGRITY_NOTES)
    records, skipped, truncated = _records(bundle, collector, for_validation=False)

    declarations: dict[str, Any] = {}
    for supplied in (declared_digests, declared_hashes):
        if isinstance(supplied, Mapping):
            declarations.update(dict(supplied))
        elif isinstance(supplied, (list, tuple)):
            declarations.setdefault("chain", list(supplied))
        elif supplied is not None:
            declarations.setdefault("head", supplied)
    if seal is None:
        seal = dict(declarations) if declarations else _bundle_declarations(bundle) or None
    elif declarations and isinstance(seal, Mapping):
        merged = dict(seal)
        merged.setdefault("declared_digests", declarations)
        seal = merged
    expected_head, seal_chain, declared_count, declared_sid, declared_objects = (
        _read_seal(seal, collector)
    )

    if declared_digest is not None:
        override = _parse_digest(declared_digest)
        if override is None:
            collector.issue(
                _issue(
                    "declared",
                    "digest",
                    DECLARED_DIGEST_INVALID,
                    _clip(declared_digest),
                )
            )
        else:
            expected_head = f"sha256:{override}"

    head, chain, bytes_hashed = _chain(records)
    sid = _bundle_id_for(bundle, records)
    first_mismatch: int | None = None

    # ``_records`` already reports skipped and truncated records; do not repeat
    # those issues here (the seal path reports them exactly once).
    # Declared digests are plain data: a bad ``algorithm`` field is already an
    # issue but must not hide record tampering. Compare independently so the
    # first_mismatch stays meaningful even with a malformed declaration.
    if expected_head is not None and expected_head != head:
        collector.issue(
            _issue(
                "seal", "head", HEAD_MISMATCH, f"expected={expected_head} actual={head}"
            )
        )
    if declared_count is not None and declared_count != len(records):
        collector.issue(
            _issue(
                "seal",
                "count",
                COUNT_MISMATCH,
                f"expected={declared_count} actual={len(records)}",
            )
        )
    if declared_sid is not None and declared_sid != sid:
        collector.issue(
            _issue(
                "seal",
                "bundle_id",
                BUNDLE_ID_MISMATCH,
                f"expected={declared_sid} actual={sid}",
            )
        )
    if seal_chain is not None:
        for index in range(max(len(seal_chain), len(chain))):
            expected = seal_chain[index] if index < len(seal_chain) else None
            actual = chain[index] if index < len(chain) else None
            if expected == actual:
                continue
            if actual is None:
                code = RECORD_MISSING
            elif expected is None:
                code = RECORD_ADDED
            else:
                code = CHAIN_MISMATCH
            first_mismatch = index
            collector.issue(
                _issue(
                    "record",
                    index,
                    code,
                    f"expected={expected or '-'} actual={actual or '-'}",
                )
            )
            break

    object_mismatch = _compare_objects(declared_objects, records, collector)
    if object_mismatch is not None and first_mismatch is None:
        first_mismatch = object_mismatch

    collector.finish()
    totals = {
        "records": len(records),
        "skipped": skipped,
        "truncated": int(truncated),
        "chain_entries": len(chain),
        "bytes_hashed": bytes_hashed,
        "head": head,
        "records_verified": len(chain) if first_mismatch is None else first_mismatch,
    }
    return _integrity_result(
        collector,
        totals,
        head=head,
        chain=chain,
        bundle_id=sid,
        count=len(records),
        first_mismatch=first_mismatch,
    )


# Additive aliases for callers using the longer ``cti_bundle_*`` spelling.
validate_cti_bundle = validate_cti
seal_cti_bundle = seal_cti
cti_bundle_digest = cti_digest
verify_cti_bundle_integrity = verify_cti_integrity
