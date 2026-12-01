"""Series-level tamper evidence: SHA-256 digests and a per-record hash chain.

This module closes the ``verificar integridade`` verb for analyst-supplied time
series. It is pure standard library, synchronous and offline: it never opens a
socket, never writes a file and never executes supplied data. Events are
coerced into copies through the shared ``series_common`` contract, so a caller's
lists and dictionaries are never mutated.

Three verbs are exposed:

* :func:`series_digest` returns the chain head for an event sequence.
* :func:`seal_series` returns a deterministic, JSON-ready seal (head plus the
  digest of every record) in a ``Result``-shaped object.
* :func:`verify_series_seal` recomputes the chain from events and compares it
  with a declared seal. The first divergent record index is reported explicitly.

A seal is *tamper evidence*, not a signature and not a trusted timestamp. A
matching head only shows that the supplied events still hash to the declared
value; it does not prove who produced them, when, or why. Declared digests are
data only: a mismatch is reported as a stable reason-coded issue, never raised.

Invalid *arguments* fail closed with ``TypeError``/``ValueError`` (or the shared
``ValidationError``/``SeriesLimitError``); malformed *content* becomes an issue.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

try:  # the shared contract is owned by T001; fall back only until it lands
    from .series_common import (  # type: ignore[assignment]
        MAX_EVENTS,
        MAX_SERIES,
        MAX_TEXT,
        Result,
        SeriesLimitError,
        ValidationError,
        coerce_events,
        series_id,
        validate_events,
    )
except ImportError:  # pragma: no cover - exercised only before integration
    MAX_EVENTS = 20_000
    MAX_SERIES = 500
    MAX_TEXT = 512

    class ValidationError(ValueError):
        """Fallback for the shared series validation error."""

        code = "SERIES_VALIDATION_ERROR"

    class SeriesLimitError(ValidationError):
        """Fallback for a shared series bound violation."""

        code = "SERIES_LIMIT_EXCEEDED"

        def __init__(
            self, kind: str, value: int, limit: int, detail: str = ""
        ) -> None:
            self.kind = kind
            self.value = value
            self.limit = limit
            self.detail = detail
            message = f"{kind} limit exceeded: {value} > {limit}"
            if detail:
                message = f"{message} ({detail})"
            super().__init__(message)

    @dataclass
    class Result:  # type: ignore[no-redef]
        """Fallback ``Result`` contract shared by the series verbs."""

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

    @dataclass
    class _Coerced:  # type: ignore[no-redef]
        """Minimal contract-faithful result of the fallback coercion."""

        records: list[Any] = field(default_factory=list)
        totals: dict[str, int] = field(default_factory=dict)
        truncated: bool = False

    def coerce_events(value: Any) -> _Coerced:  # type: ignore[no-redef]
        """Fallback coercion: list, ``{"events": ...}``, JSON text or bytes."""
        if isinstance(value, (str, bytes, bytearray)):
            try:
                text = (
                    bytes(value).decode("utf-8")
                    if isinstance(value, (bytes, bytearray))
                    else value
                )
                parsed = json.loads(text)
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValidationError("events must be valid UTF-8 JSON") from exc
            return coerce_events(parsed)
        if isinstance(value, Mapping) and "events" in value:
            return coerce_events(value["events"])
        if isinstance(value, Mapping):
            value = [value]
        if not isinstance(value, (list, tuple)):
            raise TypeError("events must be a list, mapping, JSON text or bytes")
        records: list[Any] = []
        skipped = 0
        for item in value[:MAX_EVENTS]:
            if isinstance(item, Mapping):
                records.append(dict(item))
            else:
                skipped += 1
        return _Coerced(
            records=records,
            totals={"skipped": skipped},
            truncated=len(value) > MAX_EVENTS,
        )

    def series_id(records: Any) -> str:  # type: ignore[no-redef]
        """Fallback stable series id over canonically serialised records."""
        parts = sorted(_canonical_bytes(record) for record in records)
        digest = hashlib.sha256()
        for raw in parts:
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
        return "sha256:" + digest.hexdigest()

    validate_events = None  # type: ignore[assignment]


__all__ = [
    "CHAIN_NOTE",
    "INTEGRITY_NOTES",
    "NO_SIGNATURE_NOTE",
    "NO_TIMESTAMP_NOTE",
    "OFFLINE_NOTE",
    "REASON_CODES",
    "TAMPER_NOTE",
    "IntegrityResult",
    "MAX_EVENTS",
    "Result",
    "SeriesLimitError",
    "ValidationError",
    "coerce_events",
    "seal_series",
    "series_digest",
    "series_id",
    "verify_series_seal",
]

TAMPER_NOTE = (
    "Tamper evidence only: SHA-256 over a canonical per-record hash chain "
    "detects changes to the supplied events; it does not prove who created them."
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
    "the reported first_mismatch_index is the first divergence."
)
INTEGRITY_NOTES = (
    TAMPER_NOTE,
    NO_SIGNATURE_NOTE,
    NO_TIMESTAMP_NOTE,
    OFFLINE_NOTE,
    CHAIN_NOTE,
)

_ALGORITHM = "sha256"
_DOMAIN = b"garbage-series-integrity-v1\x00"
_DIGEST_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$", re.IGNORECASE)

MAX_ISSUES = 100
MAX_NOTES = 16
MAX_ISSUE_TEXT = 240

REASON_CODES = frozenset(
    {
        "EVENTS_TRUNCATED",
        "RECORD_SKIPPED",
        "EVENTS_COERCION_FAILED",
        "ALGORITHM_INVALID",
        "HEAD_INVALID",
        "HEAD_MISMATCH",
        "DECLARED_DIGEST_INVALID",
        "CHAIN_INVALID",
        "CHAIN_MISMATCH",
        "RECORD_MISSING",
        "RECORD_ADDED",
        "COUNT_INVALID",
        "COUNT_MISMATCH",
        "SERIES_ID_INVALID",
        "SERIES_ID_MISMATCH",
    }
)


class _Collector:
    """Bounded, deterministic collection of issues and notes."""

    def __init__(self) -> None:
        self.issues: list[str] = []
        self.notes: list[str] = []
        self._issue_limit_hit = False

    def issue(self, text: str) -> None:
        if len(self.issues) < MAX_ISSUES:
            self.issues.append(text)
        else:
            self._issue_limit_hit = True

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < MAX_NOTES:
            self.notes.append(text)

    def finish(self) -> None:
        for text in INTEGRITY_NOTES:
            self.note(text)
        if self._issue_limit_hit:
            self.note(
                f"issue_limit_reached: only the first {MAX_ISSUES} issues are reported"
            )


def _clip(text: object, limit: int = MAX_ISSUE_TEXT) -> str:
    raw = str(text).replace("\r", " ").replace("\n", " ")
    return raw if len(raw) <= limit else raw[: limit - 1] + "…"


def _issue(scope: str, key: object, reason: str, detail: object = "") -> str:
    line = f"{scope}[{_clip(key, 120)}]: reason={reason}"
    if detail != "" and detail is not None:
        line += f" detail={_clip(detail)}"
    return line


def _normalise(value: Any) -> Any:
    """Canonicalise JSON-like data without mutating it."""
    if isinstance(value, Mapping):
        return {
            str(key): _normalise(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_normalise(item) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_normalise(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, default=str))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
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
    """Return ``(head, per_record_digests, bytes_hashed)`` for a record list."""
    state = hashlib.sha256(_DOMAIN).digest()
    chain: list[str] = []
    bytes_hashed = len(_DOMAIN)
    for record in records:
        raw = _canonical_bytes(record)
        state = hashlib.sha256(
            state + len(raw).to_bytes(8, "big") + raw
        ).digest()
        chain.append(f"sha256:{state.hex()}")
        bytes_hashed += len(raw)
    return f"sha256:{state.hex()}", chain, bytes_hashed


def _parse_digest(value: object) -> str | None:
    """Return a normalised hex digest, or ``None`` for an invalid declaration."""
    if not isinstance(value, str):
        return None
    match = _DIGEST_RE.fullmatch(value.strip())
    return match.group(1).lower() if match else None


def _extract_records(value: Any) -> list[Any] | None:
    """Adapt ``series_common.coerce_events`` output to a plain record list."""
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, Mapping):
        for key in ("records", "events", "canonical", "items"):
            candidate = value.get(key)
            if isinstance(candidate, (list, tuple)):
                return list(candidate)
        return None
    for attr in ("records", "events", "canonical", "items", "as_dict"):
        candidate = getattr(value, attr, None)
        if callable(candidate):
            try:
                candidate = candidate()
            except Exception:  # malformed shared result: use local coercion
                continue
        if isinstance(candidate, (list, tuple)):
            return list(candidate)
        if isinstance(candidate, Mapping):
            for key in ("records", "events", "canonical", "items"):
                nested = candidate.get(key)
                if isinstance(nested, (list, tuple)):
                    return list(nested)
    return None


def _coerce(events: Any, collector: _Collector) -> tuple[list[Any], int, bool]:
    """Coerce events into copied records, reporting data problems as issues.

    ``series_common.coerce_events`` supplies the canonical records; the shared
    ``validate_events`` result supplies ``totals['skipped']``,
    ``totals['truncated']`` and reason-coded issues. When only the older
    contract is available, counts are derived from the coercion result itself.
    """
    data: Any = None
    try:
        data = coerce_events(events)
    except (ValidationError, SeriesLimitError, ValueError, TypeError) as exc:
        collector.issue(
            _issue("events", "input", "EVENTS_COERCION_FAILED", _clip(exc))
        )
    records = _extract_records(data) if data is not None else None
    if records is None:
        # Also covers a shared contract whose result shape is not recognised.
        records = _local_coerce(events, collector)
        skipped = _count(data, "skipped") if data is not None else 0
        truncated = False
    else:
        skipped = _count(data, "skipped") if data is not None else 0
        truncated = bool(getattr(data, "truncated", False)) or bool(
            _count(data, "truncated")
        )

    if validate_events is not None:
        try:
            report = validate_events(events)
        except (ValidationError, SeriesLimitError, ValueError, TypeError) as exc:
            collector.issue(
                _issue("events", "input", "EVENTS_COERCION_FAILED", _clip(exc))
            )
        else:
            skipped = _count(report, "skipped")
            totals = getattr(report, "totals", None)
            truncated = bool(isinstance(totals, Mapping) and totals.get("truncated"))
            for text in getattr(report, "issues", []):
                collector.issue(str(text))

    if len(records) > MAX_EVENTS:
        records = records[:MAX_EVENTS]
        truncated = True
    return records, skipped, truncated


def _count(data: Any, name: str) -> int:
    totals = getattr(data, "totals", None)
    if totals is None and isinstance(data, Mapping):
        totals = data.get("totals")
    if isinstance(totals, Mapping):
        value = totals.get(name, 0)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return 0


def _local_coerce(events: Any, collector: _Collector) -> list[Any]:
    """Last-resort coercion used when the shared result has an unknown shape."""
    if isinstance(events, (str, bytes, bytearray)):
        try:
            text = (
                bytes(events).decode("utf-8")
                if isinstance(events, (bytes, bytearray))
                else events
            )
            events = json.loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            collector.issue(
                _issue("events", "input", "EVENTS_COERCION_FAILED", _clip(exc))
            )
            return []
    if isinstance(events, Mapping) and "events" in events:
        events = events["events"]
    elif isinstance(events, Mapping):
        events = [events]
    if not isinstance(events, (list, tuple)):
        raise TypeError("events must be a list, mapping, JSON text or bytes")
    records: list[Any] = []
    for item in events[:MAX_EVENTS]:
        if isinstance(item, Mapping):
            records.append(dict(item))
        else:
            collector.issue(_issue("record", len(records), "RECORD_SKIPPED", type(item).__name__))
    if len(events) > MAX_EVENTS:
        collector.issue(
            _issue("events", "input", "EVENTS_TRUNCATED", f"limit={MAX_EVENTS}")
        )
    return records


def _series_id_for(records: list[Any]) -> str:
    """Shared stable id, with an equivalent local computation if unavailable."""
    try:
        value = series_id(list(records))
        if isinstance(value, str) and value:
            return value
    except Exception:  # a malformed record must never abort the verb
        pass
    parts = sorted(_canonical_bytes(record) for record in records)
    digest = hashlib.sha256()
    for raw in parts:
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
    return "sha256:" + digest.hexdigest()


def _make_result_class() -> type:
    """Subclass the shared ``Result`` without changing its four-field surface."""

    @dataclass
    class _IntegrityResult(Result):  # type: ignore[misc, valid-type]
        head: str = ""
        chain: list[str] = field(default_factory=list)
        algorithm: str = _ALGORITHM
        series_id: str = ""
        count: int = 0
        first_mismatch_index: int | None = None

        def as_dict(self) -> dict[str, Any]:
            data = dict(super().as_dict())
            data.update(
                {
                    "head": self.head,
                    "chain": list(self.chain),
                    "algorithm": self.algorithm,
                    "series_id": self.series_id,
                    "count": self.count,
                    "first_mismatch_index": self.first_mismatch_index,
                }
            )
            return data

    _IntegrityResult(valid=True, issues=[], notes=[], totals={})
    return _IntegrityResult


try:
    IntegrityResult = _make_result_class()
except Exception:  # frozen or non-dataclass Result: keep the same shape locally

    @dataclass
    class IntegrityResult:  # type: ignore[no-redef]
        """Standalone ``Result``-shaped result with seal fields."""

        valid: bool = True
        issues: list[str] = field(default_factory=list)
        notes: list[str] = field(default_factory=list)
        totals: dict[str, Any] = field(default_factory=dict)
        head: str = ""
        chain: list[str] = field(default_factory=list)
        algorithm: str = _ALGORITHM
        series_id: str = ""
        count: int = 0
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
                "series_id": self.series_id,
                "count": self.count,
                "first_mismatch_index": self.first_mismatch_index,
            }


def _build_result(
    collector: _Collector,
    totals: dict[str, Any],
    *,
    head: str = "",
    chain: list[str] | None = None,
    series_id_value: str = "",
    count: int = 0,
    first_mismatch_index: int | None = None,
) -> IntegrityResult:
    totals = dict(totals)
    totals["issues"] = len(collector.issues)
    totals["first_mismatch_index"] = first_mismatch_index
    return IntegrityResult(
        valid=not collector.issues,
        issues=list(collector.issues),
        notes=list(collector.notes),
        totals=totals,
        head=head,
        chain=list(chain or []),
        algorithm=_ALGORITHM,
        series_id=series_id_value,
        count=count,
        first_mismatch_index=first_mismatch_index,
    )


def _check_algorithm(algorithm: str) -> None:
    if not isinstance(algorithm, str):
        raise TypeError("algorithm must be a string")
    if algorithm != _ALGORITHM:
        raise ValueError(f"algorithm must be '{_ALGORITHM}'")


def series_digest(events: Any, *, algorithm: str = _ALGORITHM) -> str:
    """Return the SHA-256 chain head for ``events``.

    The same sequence of events with a different dict key order yields the same
    head. Unsupported argument types raise ``TypeError``; malformed JSON text
    and malformed records are data issues (surfaced by :func:`seal_series`),
    never exceptions from this function. Use :func:`seal_series` when a result
    with issues and notes is preferred.
    """
    _check_algorithm(algorithm)
    collector = _Collector()
    records, _, _ = _coerce(events, collector)
    return _chain(records)[0]


def seal_series(events: Any, *, algorithm: str = _ALGORITHM) -> IntegrityResult:
    """Seal a series and return the head plus one digest per record.

    The seal is a ``Result``-shaped object; ``as_dict()`` is JSON-ready. Invalid
    argument types raise ``TypeError``/``ValueError``; skipped or truncated
    records become issues. The input is never mutated.
    """
    _check_algorithm(algorithm)
    collector = _Collector()
    records, skipped, truncated = _coerce(events, collector)
    head, chain, bytes_hashed = _chain(records)
    sid = _series_id_for(records)

    if truncated:
        collector.issue(
            _issue("events", "input", "EVENTS_TRUNCATED", f"limit={MAX_EVENTS}")
        )
    if skipped:
        collector.issue(
            _issue("events", "input", "RECORD_SKIPPED", f"count={skipped}")
        )

    totals = {
        "events": len(records),
        "skipped": skipped,
        "truncated": int(truncated),
        "chain_entries": len(chain),
        "bytes_hashed": bytes_hashed,
    }
    collector.finish()
    return _build_result(
        collector,
        totals,
        head=head,
        chain=chain,
        series_id_value=sid,
        count=len(records),
    )


def _seal_field(seal: Any, name: str) -> Any:
    if isinstance(seal, Mapping):
        return seal.get(name)
    return getattr(seal, name, None)


def _read_seal(
    seal: Any, collector: _Collector
) -> tuple[str | None, list[str] | None, int | None, str | None, bool]:
    """Read declared seal fields as data; never raise on a bad declaration."""
    if isinstance(seal, str):
        parsed = _parse_digest(seal)
        if parsed is None:
            collector.issue(_issue("seal", "head", "HEAD_INVALID", _clip(seal)))
            return None, None, None, None, True
        return f"sha256:{parsed}", None, None, None, True

    if not isinstance(seal, Mapping) and not hasattr(seal, "head"):
        raise TypeError("seal must be a seal result, a mapping or a digest string")

    algorithm = _seal_field(seal, "algorithm")
    if algorithm is None:
        algorithm = _ALGORITHM
    if not isinstance(algorithm, str) or algorithm != _ALGORITHM:
        collector.issue(
            _issue("seal", "algorithm", "ALGORITHM_INVALID", _clip(algorithm))
        )
        algorithm_ok = False
    else:
        algorithm_ok = True

    head_raw = _seal_field(seal, "head")
    if head_raw is None:
        head_raw = _seal_field(seal, "digest")
    parsed_head = _parse_digest(head_raw)
    expected_head = f"sha256:{parsed_head}" if parsed_head else None
    if head_raw is None:
        # A headless declaration cannot be checked at all; fail closed instead
        # of accepting any series as verified.
        collector.issue(_issue("seal", "head", "HEAD_INVALID", "missing declared head"))
    elif parsed_head is None:
        collector.issue(_issue("seal", "head", "HEAD_INVALID", _clip(head_raw)))

    chain_raw = _seal_field(seal, "chain")
    chain: list[str] | None = None
    if chain_raw is not None:
        if isinstance(chain_raw, (str, bytes)) or not isinstance(
            chain_raw, (list, tuple)
        ):
            collector.issue(
                _issue("seal", "chain", "CHAIN_INVALID", type(chain_raw).__name__)
            )
        else:
            chain = []
            for index, item in enumerate(chain_raw):
                parsed = _parse_digest(item)
                if parsed is None:
                    collector.issue(
                        _issue("seal", f"chain[{index}]", "CHAIN_INVALID", _clip(item))
                    )
                    chain = None
                    break
                chain.append(f"sha256:{parsed}")

    count_raw = _seal_field(seal, "count")
    count: int | None = None
    if count_raw is not None:
        if isinstance(count_raw, bool) or not isinstance(count_raw, int):
            collector.issue(
                _issue("seal", "count", "COUNT_INVALID", _clip(count_raw))
            )
        else:
            count = count_raw

    sid_raw = _seal_field(seal, "series_id")
    sid: str | None = None
    if sid_raw is not None:
        if isinstance(sid_raw, str):
            sid = sid_raw
        else:
            collector.issue(
                _issue("seal", "series_id", "SERIES_ID_INVALID", _clip(sid_raw))
            )

    return expected_head, chain, count, sid, algorithm_ok


def verify_series_seal(
    events: Any, seal: Any, *, declared_digest: str | None = None
) -> IntegrityResult:
    """Recompute the chain and compare it with a declared seal.

    ``seal`` may be the object returned by :func:`seal_series`, its ``as_dict()``
    mapping, or a bare digest string. ``declared_digest`` optionally overrides
    the declared head. A mismatched or malformed declaration is an *issue*, not
    an exception: ``valid`` becomes ``False`` and ``first_mismatch_index`` points
    at the first divergent record (a missing or added record at the boundary is
    reported as well). The input is never mutated.
    """
    collector = _Collector()
    records, skipped, truncated = _coerce(events, collector)
    expected_head, seal_chain, declared_count, declared_sid, _algorithm_ok = (
        _read_seal(seal, collector)
    )

    if declared_digest is not None:
        override = _parse_digest(declared_digest)
        if override is None:
            collector.issue(
                _issue(
                    "declared",
                    "digest",
                    "DECLARED_DIGEST_INVALID",
                    _clip(declared_digest),
                )
            )
        else:
            expected_head = f"sha256:{override}"

    head, chain, bytes_hashed = _chain(records)
    sid = _series_id_for(records)
    first_mismatch_index: int | None = None

    if truncated:
        collector.issue(
            _issue("events", "input", "EVENTS_TRUNCATED", f"limit={MAX_EVENTS}")
        )
    if skipped:
        collector.issue(
            _issue("events", "input", "RECORD_SKIPPED", f"count={skipped}")
        )

    # The declared digests are plain data: a bad ``algorithm`` field is already
    # an ALGORITHM_INVALID issue, but it must not hide actual record tampering.
    # Compare the chain/count/id independently so first_mismatch_index stays
    # meaningful even when the declaration is otherwise malformed.
    if expected_head is not None and expected_head != head:
        collector.issue(
            _issue(
                "seal", "head", "HEAD_MISMATCH", f"expected={expected_head} actual={head}"
            )
        )
    if declared_count is not None and declared_count != len(records):
        collector.issue(
            _issue(
                "seal",
                "count",
                "COUNT_MISMATCH",
                f"expected={declared_count} actual={len(records)}",
            )
        )
    if declared_sid is not None and declared_sid != sid:
        collector.issue(
            _issue(
                "seal", "series_id", "SERIES_ID_MISMATCH", f"expected={declared_sid} actual={sid}"
            )
        )
    if seal_chain is not None:
        for index in range(max(len(seal_chain), len(chain))):
            expected = seal_chain[index] if index < len(seal_chain) else None
            actual = chain[index] if index < len(chain) else None
            if expected == actual:
                continue
            if actual is None:
                reason = "RECORD_MISSING"
            elif expected is None:
                reason = "RECORD_ADDED"
            else:
                reason = "CHAIN_MISMATCH"
            first_mismatch_index = index
            collector.issue(
                _issue(
                    "record",
                    index,
                    reason,
                    f"expected={expected or '-'} actual={actual or '-'}",
                )
            )
            break
    collector.finish()

    totals = {
        "events": len(records),
        "skipped": skipped,
        "truncated": int(truncated),
        "chain_entries": len(chain),
        "bytes_hashed": bytes_hashed,
        "head": head,
        "records_verified": len(chain) if first_mismatch_index is None else first_mismatch_index,
    }
    return _build_result(
        collector,
        totals,
        head=head,
        chain=chain,
        series_id_value=sid,
        count=len(records),
        first_mismatch_index=first_mismatch_index,
    )
