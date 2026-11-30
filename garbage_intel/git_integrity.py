"""Offline Git schema validation and tamper-evidence verification.

This module closes two verbs over an analyst-supplied Git source:

* ``validate_git`` reports per-record schema errors with stable reason codes.
* ``verify_git_integrity`` recomputes digests from supplied object bytes,
  compares them with the declared object ids and with any operator-supplied
  hash declarations, and checks that loose/packed refs point to objects that
  are present. The first mismatch is reported explicitly.

Both verbs are pure over the source: hashing, bounded zlib decompression via
the shared object reader, and text parsing are used. No subprocess, network
access, ``eval``/``exec`` or other execution of supplied data takes place.
Nothing is written back to the source. Findings are bounded and deterministically
ordered.

The result is *tamper evidence*, not a signature and not an external trust
anchor. A matching digest proves only that the bytes still hash to the declared
value; it does not prove who produced them, when, or why.

The shared ``git_model`` contract supplies ``GitSource``, ``coerce_source``,
``Result``, ``stable_id``, the limit constants and the typed errors. Compressed
loose objects (as loaded from a real ``.git`` directory) are inflated by
``git_objects.read_loose_object``, the shared bounded inflater; already-decoded
object bytes are hashed directly. Bytes-like values (``bytes``, ``bytearray``,
``memoryview``) are accepted without mutating the caller's data.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .git_model import (
    MAX_BYTES,
    MAX_OBJECTS,
    MAX_REFS,
    GitLimitError,
    GitSource,
    Result,
    ValidationError,
    coerce_source,
    stable_id,
)

try:  # the shared bounded inflater is owned by the object layer
    from .git_objects import read_loose_object
except ImportError:  # pragma: no cover - only during parallel development
    read_loose_object = None  # type: ignore[assignment]

__all__ = [
    "INTEGRITY_NOTE",
    "REASON_CODES",
    "IntegrityResult",
    "validate_git",
    "verify_git_integrity",
]

INTEGRITY_NOTE = (
    "Tamper evidence only: hashes recomputed from operator-supplied bytes detect "
    "changes to that data; this is not a signature, not an external trust anchor, "
    "and does not prove authenticity, identity or provenance."
)
SCHEMA_NOTE = (
    "Schema validation checks structure only; it does not establish authenticity."
)
NO_EXECUTION_NOTE = "Offline: no network, no subprocess and no execution of supplied data."

_ALGORITHMS = {"sha1": 40, "sha256": 64}
_OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_HEADER_RE = re.compile(r"^(?:blob|tree|commit|tag) (?:0|[1-9][0-9]*)$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

MAX_ISSUES = 100
MAX_NOTES = 16
MAX_REF_NAME_CHARS = 512
MAX_KEY_CHARS = 256
MAX_LINE_CHARS = 1024
MAX_TEXT_CHARS = 160

SCHEMA_REASONS = frozenset(
    {
        "source_coercion_failed",
        "field_missing",
        "field_type_invalid",
        "object_count_exceeded",
        "object_id_invalid",
        "object_value_invalid",
        "object_bytes_exceeded",
        "total_bytes_exceeded",
        "ref_count_exceeded",
        "ref_name_invalid",
        "ref_target_invalid",
        "packed_refs_type_invalid",
        "packed_refs_line_invalid",
        "packed_refs_count_exceeded",
        "pack_id_invalid",
        "pack_value_invalid",
        "declared_hashes_type_invalid",
        "declared_hash_key_invalid",
    }
)
INTEGRITY_REASONS = frozenset(
    {
        "digest_mismatch",
        "object_size_mismatch",
        "declared_hash_invalid",
        "declared_hash_mismatch",
        "declared_hash_missing",
        "ref_target_missing",
        "object_decode_failed",
    }
)
REASON_CODES = frozenset(SCHEMA_REASONS | INTEGRITY_REASONS)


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
        if self._issue_limit_hit:
            self.note(
                "issue_limit_reached: only the first "
                f"{MAX_ISSUES} issues are reported"
            )


@dataclass
class _Data:
    objects: dict[str, bytes] = field(default_factory=dict)
    refs: dict[str, str] = field(default_factory=dict)
    packed_refs: list[tuple[str, str]] = field(default_factory=list)
    packs: dict[str, bytes] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)


_EMPTY_SOURCE: dict[str, Any] = {
    "objects": {},
    "refs": {},
    "packed_refs": None,
    "packs": {},
}


def _clip(text: object, limit: int = MAX_TEXT_CHARS) -> str:
    """Return a short, single-line, printable representation."""
    raw = str(text)
    raw = raw.replace("\r", " ").replace("\n", " ")
    raw = _CONTROL_RE.sub("?", raw)
    return raw if len(raw) <= limit else raw[: limit - 1] + "…"


def _locator(scope: str, key: object) -> str:
    return f"{scope}[{_clip(key, 120)}]"


def _issue(scope: str, key: object, reason: str, detail: object = "") -> str:
    line = f"{_locator(scope, key)}: reason={reason}"
    if detail != "" and detail is not None:
        line += f" detail={_clip(detail)}"
    return line


def _as_payload(value: Any) -> bytes | None:
    """Copy a bytes-like payload, or return ``None`` for an invalid type."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    return None


def _sort_key(key: Any) -> tuple[str, str, str]:
    """Deterministic key order, even when clipped text ties.

    ``stable_id`` uses the shared canonicalisation of the *whole* key, so two
    distinct long keys that share a clipped prefix still have a fixed order
    independent of dict insertion order.
    """
    clipped = _clip(key, MAX_KEY_CHARS)
    try:
        fingerprint = stable_id(key)
    except Exception:  # malformed keys must still be reportable, never fatal
        fingerprint = _clip(repr(key), 120)
    return (type(key).__name__, clipped, fingerprint)


def _reason_code(text: object) -> str:
    """Return the uppercase reason code of a shared ``CODE: detail`` string."""
    head = str(text).split(":", 1)[0].strip()
    return head if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", head) else ""


def _looks_compressed(value: bytes) -> bool:
    """Recognise a zlib stream by its header without decompressing it.

    Git object headers start with a type letter (``blob``, ``tree``, ``commit``
    or ``tag``), whose low nibble is never the 8 required by zlib's deflate
    method, so decoded objects cannot be mistaken for compressed ones.
    """
    if len(value) < 2:
        return False
    cmf, flg = value[0], value[1]
    return (cmf & 0x0F) == 8 and (cmf >> 4) <= 7 and ((cmf << 8) | flg) % 31 == 0


def _is_oid(value: object) -> bool:
    return isinstance(value, str) and bool(_OID_RE.fullmatch(value))


def _valid_ref_name(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if len(value) > MAX_REF_NAME_CHARS or _CONTROL_RE.search(value):
        return False
    if value.startswith("/") or value.endswith("/") or "//" in value:
        return False
    if any(part.startswith(".") or part.endswith(".lock") for part in value.split("/")):
        return False
    return True


def _valid_ref_target(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if value.startswith("ref: "):
        return _valid_ref_name(value[5:])
    return _is_oid(value)


def _safe_len(value: object) -> int:
    try:
        return len(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _sorted_items(value: Mapping[Any, Any]) -> list[tuple[Any, Any]]:
    """Deterministic order even when keys have mixed or invalid types."""
    return sorted(value.items(), key=lambda item: _sort_key(item[0]))


def _field(raw: Any, name: str) -> Any:
    if isinstance(raw, Mapping):
        return raw.get(name)
    return getattr(raw, name, None)


def _coerce(source: Any, collector: _Collector) -> Any:
    """Return a source-like object, reporting (not raising) coercion problems."""
    if isinstance(source, (str, os.PathLike)):
        try:
            return coerce_source(source)
        except (ValidationError, GitLimitError, ValueError, TypeError, OSError) as exc:
            collector.issue(
                _issue("source", _clip(os.fspath(source), 120), "source_coercion_failed", exc)
            )
            return _EMPTY_SOURCE
    if isinstance(source, (GitSource, Mapping)):
        return source
    raise TypeError("source must be a GitSource, a mapping or a filesystem path")


def _validate_fields(raw: Any, collector: _Collector) -> _Data:
    """Normalise fields into safe values, recording stable schema reason codes."""
    data = _Data()

    objects = _field(raw, "objects")
    refs = _field(raw, "refs")
    packed_refs = _field(raw, "packed_refs")
    packs = _field(raw, "packs")

    if objects is None:
        collector.issue(_issue("source", "objects", "field_missing"))
        objects = {}
    if refs is None:
        collector.issue(_issue("source", "refs", "field_missing"))
        refs = {}

    if not isinstance(objects, Mapping):
        collector.issue(_issue("source", "objects", "field_type_invalid", type(objects).__name__))
        objects = {}
    if not isinstance(refs, Mapping):
        collector.issue(_issue("source", "refs", "field_type_invalid", type(refs).__name__))
        refs = {}
    if packed_refs is not None and not isinstance(packed_refs, str):
        collector.issue(
            _issue("source", "packed_refs", "packed_refs_type_invalid", type(packed_refs).__name__)
        )
        packed_refs = None
    if packs is not None and not isinstance(packs, Mapping):
        collector.issue(_issue("source", "packs", "field_type_invalid", type(packs).__name__))
        packs = {}

    object_total = _safe_len(objects)
    ref_total = _safe_len(refs)
    pack_total = _safe_len(packs)
    invalid = 0

    if object_total > MAX_OBJECTS:
        collector.issue(
            _issue("source", "objects", "object_count_exceeded", f"{object_total} > {MAX_OBJECTS}")
        )
    if ref_total > MAX_REFS:
        collector.issue(
            _issue("source", "refs", "ref_count_exceeded", f"{ref_total} > {MAX_REFS}")
        )

    total_bytes = 0
    for oid, value in _sorted_items(objects):
        if not _is_oid(oid):
            collector.issue(_issue("object", oid, "object_id_invalid"))
            invalid += 1
            continue
        payload = _as_payload(value)
        if payload is None:
            collector.issue(
                _issue("object", oid, "object_value_invalid", type(value).__name__)
            )
            invalid += 1
            continue
        if len(payload) > MAX_BYTES:
            collector.issue(
                _issue("object", oid, "object_bytes_exceeded", f"{len(payload)} > {MAX_BYTES}")
            )
            invalid += 1
            continue
        total_bytes += len(payload)
        data.objects[oid] = payload
    if total_bytes > MAX_BYTES:
        collector.issue(
            _issue("source", "objects", "total_bytes_exceeded", f"{total_bytes} > {MAX_BYTES}")
        )

    for name, target in _sorted_items(refs):
        if not _valid_ref_name(name):
            collector.issue(_issue("ref", name, "ref_name_invalid"))
            invalid += 1
            continue
        if not _valid_ref_target(target):
            collector.issue(_issue("ref", name, "ref_target_invalid", target))
            invalid += 1
            continue
        data.refs[name] = target

    if isinstance(packed_refs, str):
        lines = packed_refs.splitlines()
        if len(lines) > MAX_REFS:
            collector.issue(
                _issue(
                    "source",
                    "packed_refs",
                    "packed_refs_count_exceeded",
                    f"{len(lines)} > {MAX_REFS}",
                )
            )
        for number, line in enumerate(lines[:MAX_REFS], 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "^")):
                continue
            if len(line) > MAX_LINE_CHARS:
                collector.issue(_issue("packed_refs", f"line {number}", "packed_refs_line_invalid"))
                invalid += 1
                continue
            parts = stripped.split()
            if len(parts) != 2 or not _is_oid(parts[0]) or not _valid_ref_name(parts[1]):
                collector.issue(
                    _issue("packed_refs", f"line {number}", "packed_refs_line_invalid", stripped)
                )
                invalid += 1
                continue
            data.packed_refs.append((parts[0], parts[1]))

    if isinstance(packs, Mapping):
        for name, value in _sorted_items(packs):
            if (
                not isinstance(name, str)
                or not name
                or len(name) > MAX_KEY_CHARS
                or _CONTROL_RE.search(name)
                or "/" in name
                or "\\" in name
            ):
                collector.issue(_issue("pack", name, "pack_id_invalid"))
                invalid += 1
                continue
            payload = _as_payload(value)
            if payload is None:
                collector.issue(
                    _issue("pack", name, "pack_value_invalid", type(value).__name__)
                )
                invalid += 1
                continue
            if len(payload) > MAX_BYTES:
                collector.issue(
                    _issue("pack", name, "object_bytes_exceeded", f"{len(payload)} > {MAX_BYTES}")
                )
                invalid += 1
                continue
            data.packs[name] = payload

    data.counts.update(
        {
            "objects_total": object_total,
            "objects_valid": len(data.objects),
            "refs_total": ref_total,
            "refs_valid": len(data.refs),
            "packs_total": pack_total,
            "packs_valid": len(data.packs),
            "packed_ref_lines_valid": len(data.packed_refs),
            "invalid_records": invalid,
            "bytes_total": total_bytes,
        }
    )
    return data


def _algorithm_for_oid(oid: str) -> str | None:
    return {40: "sha1", 64: "sha256"}.get(len(oid))


def _parse_declared(
    declared_hashes: Mapping[Any, Any] | None, collector: _Collector
) -> dict[str, tuple[str, str]]:
    """Return ``{object_id: (algorithm, expected_hex)}`` from a declaration."""
    if declared_hashes is None:
        return {}
    if not isinstance(declared_hashes, Mapping):
        collector.issue(
            _issue(
                "declared",
                "declared_hashes",
                "declared_hashes_type_invalid",
                type(declared_hashes).__name__,
            )
        )
        return {}
    parsed: dict[str, tuple[str, str]] = {}
    for key, value in _sorted_items(declared_hashes):
        if not _is_oid(key):
            collector.issue(_issue("declared", key, "declared_hash_key_invalid"))
            continue
        algorithm = None
        raw_value = value
        if isinstance(raw_value, (bytearray, memoryview)):
            try:
                raw_value = bytes(raw_value).decode("ascii")
            except UnicodeDecodeError:
                raw_value = ""
        expected = raw_value.strip() if isinstance(raw_value, str) else ""
        if ":" in expected:
            prefix, _, remainder = expected.partition(":")
            algorithm = prefix.lower()
            expected = remainder.lower()
        else:
            expected = expected.lower()
        if algorithm is None:
            algorithm = {40: "sha1", 64: "sha256"}.get(len(expected))
        if algorithm not in _ALGORITHMS or not _HEX_RE.fullmatch(expected):
            collector.issue(_issue("declared", key, "declared_hash_invalid", value))
            continue
        if len(expected) != _ALGORITHMS[algorithm]:
            collector.issue(_issue("declared", key, "declared_hash_invalid", value))
            continue
        parsed[key] = (algorithm, expected)
    return parsed


def _make_result_class() -> type:
    """Result subclass carrying ``first_mismatch`` without changing the contract."""

    @dataclass
    class _IntegrityResult(Result):  # type: ignore[misc, valid-type]
        first_mismatch: dict[str, str] | None = None

        def as_dict(self) -> dict[str, Any]:
            data = dict(super().as_dict())
            data["first_mismatch"] = (
                dict(self.first_mismatch) if self.first_mismatch else None
            )
            data["totals"] = dict(self.totals)
            return data

    return _IntegrityResult


try:
    IntegrityResult = _make_result_class()
except TypeError:  # a frozen Result base requires a frozen subclass
    @dataclass(frozen=True)
    class IntegrityResult(Result):  # type: ignore[misc, no-redef]
        first_mismatch: dict[str, str] | None = None

        def as_dict(self) -> dict[str, Any]:
            data = dict(super().as_dict())
            data["first_mismatch"] = (
                dict(self.first_mismatch) if self.first_mismatch else None
            )
            data["totals"] = dict(self.totals)
            return data


def _build_result(
    collector: _Collector,
    totals: dict[str, Any],
    first: dict[str, str] | None,
) -> IntegrityResult:
    totals = dict(totals)
    totals["issues"] = len(collector.issues)
    totals["first_mismatch"] = dict(first) if first else None
    return IntegrityResult(
        valid=not collector.issues,
        issues=list(collector.issues),
        notes=list(collector.notes),
        totals=totals,
        first_mismatch=dict(first) if first else None,
    )


def validate_git(source: Any) -> Result:
    """Validate the schema of a Git source without raising on malformed data.

    ``source`` may be a ``GitSource``, a mapping with the shared field names,
    or a filesystem path handed to ``coerce_source``. An unsupported argument
    type raises ``TypeError``; malformed content is returned as issues.

    Each issue has the form ``scope[key]: reason=<code>`` with an optional
    ``detail=`` suffix. Reason codes are stable and are listed in
    ``SCHEMA_REASONS``. Input is never mutated.
    """
    collector: _Collector = _Collector()
    raw = _coerce(source, collector)
    data = _validate_fields(raw, collector)
    collector.note(SCHEMA_NOTE)
    collector.note(INTEGRITY_NOTE)
    collector.note(NO_EXECUTION_NOTE)
    collector.finish()
    totals = dict(data.counts)
    return Result(
        valid=not collector.issues,
        issues=list(collector.issues),
        notes=list(collector.notes),
        totals=totals,
    )


def verify_git_integrity(
    source: Any,
    declared_hashes: Mapping[str, str] | None = None,
    *,
    algorithm: str | None = None,
) -> IntegrityResult:
    """Recompute object digests and check refs and declared hashes.

    ``declared_hashes`` maps an object id to a lowercase hex digest, optionally
    prefixed with ``sha1:`` or ``sha256:``. Bare digests choose their algorithm
    by length (40 or 64 hex characters). It is data only: it is never executed
    or used as a command.

    ``algorithm`` forces the digest algorithm for object-id comparison;
    otherwise it is inferred from each object id's length. Invalid values raise
    ``ValueError``. Malformed source data is reported as issues, not raised.

    The returned ``IntegrityResult`` is a ``Result`` with one extra field,
    ``first_mismatch``: ``{"scope", "key", "reason", "expected", "actual"}``
    for the first deterministic mismatch, or ``None``. It is also present in
    ``totals["first_mismatch"]`` and in ``as_dict()``.
    """
    if algorithm is not None and algorithm not in _ALGORITHMS:
        raise ValueError("algorithm must be 'sha1', 'sha256' or None")

    collector: _Collector = _Collector()
    raw = _coerce(source, collector)
    data = _validate_fields(raw, collector)
    declared = _parse_declared(declared_hashes, collector)

    first: dict[str, str] | None = None

    def record(scope: str, key: object, reason: str, expected: str = "", actual: str = "") -> None:
        nonlocal first
        collector.issue(_issue(scope, key, reason, f"expected={expected} actual={actual}"))
        if first is None:
            first = {
                "scope": scope,
                "key": _clip(key, 120),
                "reason": reason,
                "expected": expected,
                "actual": actual,
            }

    objects_verified = 0
    objects_mismatched = 0
    declared_verified = 0
    declared_mismatched = 0
    bytes_hashed = 0

    for oid in sorted(data.objects):
        value = data.objects[oid]
        chosen = algorithm or _algorithm_for_oid(oid)
        if chosen is None:  # already reported as object_id_invalid by _validate_fields
            continue

        # Filesystem sources store loose objects as zlib streams. Decode them
        # with the shared bounded inflater; already-decoded bytes are hashed
        # directly. Either way the digest is over the *uncompressed* object.
        plain = value
        digest = ""
        decode_issues: list[str] = []
        decoded: Any = None
        if _looks_compressed(value):
            if read_loose_object is None:  # pragma: no cover - parallel development
                decode_issues.append("OBJECT_DECODE_FAILED: inflater unavailable")
                plain = b""
            else:
                try:
                    decoded = read_loose_object(oid, value)
                except (GitLimitError, ValueError, TypeError) as exc:
                    decode_issues.append(
                        f"{_reason_code(exc) or 'OBJECT_DECODE_FAILED'}: {_clip(exc)}"
                    )
                else:
                    digest = decoded.computed_oid or ""
                    if decoded.kind is not None and decoded.size is not None:
                        plain = (
                            f"{decoded.kind} {decoded.size}\0".encode("ascii")
                            + decoded.body
                        )
                    else:
                        plain = b""
                    decode_issues = list(decoded.issues)
        else:
            digest = hashlib.new(chosen, value).hexdigest()

        bytes_hashed += len(plain) if plain else len(value)

        if decode_issues:
            objects_mismatched += 1
            for shared in decode_issues:
                code = _reason_code(shared)
                if code == "HASH_MISMATCH":
                    record("object", oid, "digest_mismatch", oid, digest)
                elif code == "SIZE_MISMATCH":
                    record(
                        "object",
                        oid,
                        "object_size_mismatch",
                        str(decoded.size) if decoded is not None and decoded.size is not None else "",
                        str(len(decoded.body)) if decoded is not None else "",
                    )
                else:
                    record("object", oid, "object_decode_failed", shared, "")
        elif digest == oid:
            objects_verified += 1
            if not _looks_compressed(value):
                header, separator, payload = value.partition(b"\0")
                if separator and _HEADER_RE.fullmatch(header.decode("ascii", "replace")):
                    declared_size = header.rsplit(b" ", 1)[-1]
                    if declared_size.isdigit() and int(declared_size) != len(payload):
                        record(
                            "object",
                            oid,
                            "object_size_mismatch",
                            declared_size.decode("ascii"),
                            str(len(payload)),
                        )
        else:
            objects_mismatched += 1
            record("object", oid, "digest_mismatch", oid, digest)

        if oid in declared and plain:
            declared_algorithm, expected = declared[oid]
            computed = hashlib.new(declared_algorithm, plain).hexdigest()
            if computed == expected:
                declared_verified += 1
            else:
                declared_mismatched += 1
                record("declared", oid, "declared_hash_mismatch", expected, computed)

    for oid in sorted(declared):
        if oid not in data.objects:
            record("declared", oid, "declared_hash_missing", declared[oid][1], "")

    refs_verified = 0
    refs_symbolic = 0
    refs_missing = 0
    checked_targets: list[tuple[str, str, str]] = [
        ("ref", name, target) for name, target in data.refs.items()
    ]
    checked_targets.extend(
        ("packed_ref", name, oid) for oid, name in data.packed_refs
    )
    for scope, name, target in sorted(
        checked_targets, key=lambda item: (item[0], *_sort_key(item[1]))
    ):
        if target.startswith("ref: "):
            refs_symbolic += 1
            continue
        if target in data.objects:
            refs_verified += 1
        else:
            refs_missing += 1
            record(scope, name, "ref_target_missing", target, "")

    collector.note(INTEGRITY_NOTE)
    collector.note(NO_EXECUTION_NOTE)
    collector.finish()

    totals: dict[str, Any] = dict(data.counts)
    totals.update(
        {
            "objects_verified": objects_verified,
            "objects_mismatched": objects_mismatched,
            "declared_total": len(declared),
            "declared_verified": declared_verified,
            "declared_mismatched": declared_mismatched,
            "refs_verified": refs_verified,
            "refs_symbolic": refs_symbolic,
            "refs_missing": refs_missing,
            "bytes_hashed": bytes_hashed,
        }
    )
    return _build_result(collector, totals, first)
