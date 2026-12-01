"""Offline comparison, change detection and correlation of CTI bundles.

This module closes the ``comparar``, ``detectar alterações`` and
``correlacionar`` verbs over CTI bundles built from operator-supplied STIX 2.1,
MISP and OpenCTI exports. It reads only the two sources the analyst supplies
(coerced by :func:`cti_bundle_model.coerce_bundle`): no socket is opened, no
external tool is invoked and no bytes from an input are executed.

Everything here is *structural*. Records are matched across snapshots only by
an explicitly declared identifier (a STIX id, a MISP uuid or an OpenCTI
``standard_id``/``id``) or, when no identifier is declared, by the exact
content fingerprint from the shared ``stable_id`` helper. No fuzzy match,
no "same value, therefore same entity" guess and no person-based identity is
ever made. Correlation links only CTI objects to other CTI objects; person,
user and identity records are excluded and person-related fields are never
read into a link.

Outputs are deterministic, bounded and never mutate their inputs. They are
plain mappings with a ``Result``-shaped ``valid``/``issues``/``notes``/
``totals`` surface and an ``as_dict()`` method, so they can be handed directly
to a JSON encoder or to the reporting layer.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping

try:  # the shared contract is owned by T001; fall back only until it lands
    from .cti_bundle_model import (  # type: ignore[assignment]
        MAX_BYTES,
        MAX_NESTING,
        MAX_OBJECTS,
        CtiBundle,
        CtiLimitError,
        ValidationError,
        canonical,
        coerce_bundle,
        stable_id,
    )
except ImportError:  # pragma: no cover - exercised only before integration
    MAX_OBJECTS = 20_000
    MAX_BYTES = 10_485_760
    MAX_NESTING = 32

    class ValidationError(ValueError):
        """Fallback for the shared validation error."""

    class CtiLimitError(ValueError):
        """Fallback for the shared bound error."""

    @dataclass
    class CtiBundle:  # type: ignore[no-redef]
        """Fallback mirror of the shared bundle dataclass."""

        source: str | None = None
        objects: list[dict[str, Any]] = field(default_factory=list)
        collections: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
        declared_digests: dict[str, str] = field(default_factory=dict)

    @dataclass
    class Result:  # type: ignore[no-redef]
        """Fallback mirror of the shared result dataclass."""

        valid: bool = True
        issues: list[dict[str, str]] = field(default_factory=list)
        notes: list[str] = field(default_factory=list)
        totals: dict[str, int] = field(default_factory=dict)

        def as_dict(self) -> dict[str, Any]:
            return json.loads(json.dumps(self, sort_keys=True, default=str))

    def canonical(obj: Any) -> str:
        """Fallback canonical form: sorted keys, compact separators."""

        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)

    def stable_id(obj: Any) -> str:  # type: ignore[no-redef]
        """Fallback stable identity: SHA-256 of the canonical form."""

        return hashlib.sha256(canonical(obj).encode("utf-8", "replace")).hexdigest()

    def _check_depth(value: Any, level: int = 0) -> None:
        if level > MAX_NESTING:
            raise CtiLimitError("nesting", level, MAX_NESTING)
        if isinstance(value, Mapping):
            for item in value.values():
                _check_depth(item, level + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _check_depth(item, level + 1)

    def coerce_bundle(source: Any) -> CtiBundle:  # type: ignore[no-redef]
        """Fallback coercion for bundles, mappings, JSON text/bytes and paths."""

        if isinstance(source, CtiBundle):
            return CtiBundle(
                source=source.source,
                objects=copy.deepcopy(source.objects),
                collections=copy.deepcopy(source.collections),
                declared_digests=copy.deepcopy(source.declared_digests),
            )
        data: Any = source
        if isinstance(source, (str, bytes, bytearray)):
            is_path = isinstance(source, str) and os.path.isfile(source)
            if is_path:
                if os.path.getsize(source) > MAX_BYTES:
                    raise CtiLimitError("bytes", os.path.getsize(source), MAX_BYTES)
                with open(source, "rb") as handle:  # read-only, no writes
                    raw = handle.read(MAX_BYTES + 1)
            else:
                raw = bytes(source) if isinstance(source, (bytes, bytearray)) else source.encode("utf-8", "replace")
            if len(raw) > MAX_BYTES:
                raise CtiLimitError("bytes", len(raw), MAX_BYTES)
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
            except json.JSONDecodeError as exc:
                raise ValueError("source is not valid JSON") from exc
        if not isinstance(data, Mapping):
            raise TypeError("source must be a CtiBundle, mapping, JSON text/bytes or a path")
        _check_depth(data)

        objects = data.get("objects") or []
        if not isinstance(objects, (list, tuple)):
            raise TypeError("objects must be a list")
        for item in objects:
            if not isinstance(item, Mapping):
                raise TypeError("each object must be a mapping")

        raw_collections = data.get("collections") or {}
        if not isinstance(raw_collections, Mapping):
            raise TypeError("collections must be a mapping")
        collections: dict[str, list[dict[str, Any]]] = {}
        total = len(objects)
        for name, items in raw_collections.items():
            if not isinstance(name, str) or not name:
                raise ValueError("collection names must be non-empty strings")
            if not isinstance(items, (list, tuple)):
                raise TypeError("each collection must hold a list")
            for item in items:
                if not isinstance(item, Mapping):
                    raise TypeError("each collection object must be a mapping")
            total += len(items)
            collections[name] = copy.deepcopy(list(items))
        if total > MAX_OBJECTS:
            raise CtiLimitError("objects", total, MAX_OBJECTS)

        digests = data.get("declared_digests") or {}
        if not isinstance(digests, Mapping):
            raise TypeError("declared_digests must be a mapping")
        source_name = data.get("source")
        if source_name is not None and not isinstance(source_name, str):
            raise TypeError("source must be a string or None")
        return CtiBundle(
            source=source_name,
            objects=copy.deepcopy(list(objects)),
            collections=collections,
            declared_digests=copy.deepcopy(dict(digests)),
        )


try:  # readers are owned by T002; they are optional at import time
    from . import cti_bundle_reader as _reader  # type: ignore[assignment]
except ImportError:  # pragma: no cover - before integration
    _reader = None

_READERS: dict[str, Any] = {}
if _reader is not None:
    for _name in ("read_stix_bundle", "read_misp_export", "read_opencti_export"):
        _function = getattr(_reader, _name, None)
        if callable(_function):
            _READERS[_name] = _function


__all__ = [
    "MAX_COMPARE_ENTRIES",
    "MAX_CORRELATION_LINKS",
    "CtiCompareResult",
    "compare_cti_bundles",
    "detect_cti_changes",
    "correlate_cti_records",
]

# Hard ceilings on *reported* entries. Source bounds (MAX_OBJECTS, MAX_BYTES,
# MAX_NESTING) come from the shared model; these keep produced payloads small.
MAX_COMPARE_ENTRIES = 1_000
MAX_CORRELATION_LINKS = 2_000

MAX_FIELD_LENGTH = 160
MAX_DETAIL_LENGTH = 300
MAX_REF_LENGTH = 256

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_STIX_ID_RE = re.compile(
    r"^([a-z][a-z0-9-]{1,40})--([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)

# Object types that carry, or may carry, a person. They are never endpoints of
# a correlation edge and their fields are never copied into a result.
_PERSON_TYPES = frozenset(
    {"person", "username", "profile", "user", "individual", "identity", "actor"}
)
_PERSON_FIELDS = frozenset(
    {
        "author", "committer", "email", "e-mail", "username", "user",
        "creator", "owner", "created_by", "first_name", "last_name",
        "full_name", "phone", "password",
    }
)

# Plain diffs are findings, not validity failures. Malformed content and
# truncated correlation output make a result invalid.
_MISSING_REASONS = frozenset(
    {
        "STIX_RELATIONSHIP_SOURCE_MISSING",
        "STIX_RELATIONSHIP_TARGET_MISSING",
        "STIX_REF_MISSING",
        "MISP_EVENT_ATTRIBUTE_MISSING",
        "MISP_EVENT_OBJECT_MISSING",
        "MISP_RELATED_EVENT_MISSING",
        "OPENCTI_LINK_MISSING",
    }
)
_INVALID_REASONS = frozenset(
    {
        "OBJECT_INVALID",
        "OBJECT_DUPLICATE_ID",
        "COLLECTION_INVALID",
        "REF_INVALID",
        "READER_FAILED",
        "CORRELATION_TRUNCATED",
    }
) | _MISSING_REASONS

_NO_IDENTITY_NOTE = (
    "Records are matched only by a declared STIX, MISP or OpenCTI identifier or "
    "by an exact content fingerprint; no fuzzy, value-based or people-based "
    "identity is guessed."
)
_NO_HISTORY_NOTE = (
    "Only the two supplied exports were read; no history was fetched, no TAXII "
    "or API request was made and no external tool was invoked."
)
_NO_CAUSALITY_NOTE = (
    "Links are direct edges declared by the supplied records; no traversal, "
    "identity fusion, motive or causal relationship is inferred."
)
_NO_PEOPLE_NOTE = (
    "Correlation is between CTI objects only: person, user and identity "
    "records are excluded and person-related fields are never copied."
)


class CtiCompareResult(dict):
    """A JSON-ready result with the shared ``Result`` access surface.

    Behavioural parity with ``Result`` is intentional: callers may use either
    ``result["issues"]`` or ``result.issues``, call ``as_dict()``, or convert
    with ``to_result()``.
    """

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    @property
    def valid(self) -> bool:
        return bool(self.get("valid", True))

    @property
    def issues(self) -> list[dict[str, str]]:
        return list(self.get("issues", []))

    @property
    def notes(self) -> list[str]:
        return list(self.get("notes", []))

    @property
    def totals(self) -> dict[str, int]:
        return dict(self.get("totals", {}))

    def as_dict(self) -> dict[str, Any]:
        """Return a detached, deterministic, JSON-serialisable copy."""

        return json.loads(json.dumps(self, sort_keys=True, default=str))

    def to_result(self) -> Any:
        """Convert to the shared ``Result`` while keeping the verb payload."""

        try:
            from .cti_bundle_model import Result
        except ImportError:  # pragma: no cover - before integration
            return self
        payload = self.as_dict()
        result = Result(
            valid=bool(payload["valid"]),
            issues=list(payload["issues"]),
            notes=list(payload["notes"]),
            totals=dict(payload["totals"]),
        )
        for key, value in payload.items():
            try:
                setattr(result, key, value)
            except (AttributeError, TypeError):
                pass
        return result


# ---------------------------------------------------------------------------
# Small shared helpers


def _issue(reason: str, field: str = "", detail: str = "") -> dict[str, str]:
    """Build one stable, reason-coded issue."""

    subject, message = _text(field), _text(detail, MAX_DETAIL_LENGTH)
    return {
        "code": reason,
        "reason": reason,
        "reason_code": reason,
        "subject": subject,
        "message": message,
        "field": subject,
        "detail": message,
        "severity": "error",
    }


def _text(value: Any, limit: int = MAX_FIELD_LENGTH) -> str:
    """Bound and sanitise text before it enters a report."""

    text = str(value)[:limit]
    return "".join(char if char.isprintable() else " " for char in text)


def _attr(source: Any, name: str, default: Any) -> Any:
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def _check_int(name: str, value: Any, ceiling: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < 1 or value > ceiling:
        raise ValueError(f"{name} must be between 1 and {ceiling}")
    return value


def _finalise(
    payload: dict[str, Any], issues: list[dict[str, str]], notes: list[str]
) -> CtiCompareResult:
    payload["issues"] = issues
    payload["notes"] = notes
    payload["valid"] = not any(issue["reason"] in _INVALID_REASONS for issue in issues)
    return CtiCompareResult(payload)


# ---------------------------------------------------------------------------
# Input loading and record identity


def _detect_raw_format(data: Any) -> str | None:
    """Name a reader for a clearly marked raw export, if one is available."""

    if not isinstance(data, Mapping):
        return None
    if data.get("type") == "bundle" and isinstance(data.get("objects"), list):
        return "read_stix_bundle"
    if "Event" in data or (
        isinstance(data.get("response"), list) and data.get("response")
    ):
        return "read_misp_export"
    if isinstance(data.get("data"), Mapping):
        return "read_opencti_export"
    return None


def _coerce_converted(converted: Any) -> Any:
    """Best-effort coercion of a reader's output into a bundle."""

    if converted is None:
        return None
    payload: Any = converted
    if not isinstance(payload, Mapping):
        if hasattr(converted, "objects"):
            payload = {
                "source": getattr(converted, "source", None),
                "objects": getattr(converted, "objects", []),
                "collections": getattr(converted, "collections", {}),
                "declared_digests": getattr(converted, "declared_digests", {}),
            }
        elif hasattr(converted, "as_dict"):
            payload = converted.as_dict()
        else:
            return None
    try:
        return coerce_bundle(payload)
    except (TypeError, ValueError):
        return None


def _plain_bundle_view(source: Any) -> dict[str, Any] | None:
    """Return only the shared fields of a bundle-like object with extras.

    Reader results subclass ``CtiBundle`` but add provenance, issues and
    totals fields that ``coerce_bundle`` rejects as unknown. Stripping those
    extras is safe: the reader's own records are already plain mappings.
    """

    if not isinstance(source, CtiBundle):
        return None
    return {
        "source": getattr(source, "source", None),
        "objects": copy.deepcopy(list(getattr(source, "objects", []) or [])),
        "collections": copy.deepcopy(dict(getattr(source, "collections", {}) or {})),
        "declared_digests": copy.deepcopy(dict(getattr(source, "declared_digests", {}) or {})),
    }


def _coerce_with_extras_stripped(source: Any) -> Any:
    """Coerce directly, retrying a bundle-like object without its extra fields."""

    try:
        return coerce_bundle(source)
    except (TypeError, ValueError):
        plain = _plain_bundle_view(source)
        if plain is None:
            raise
        return coerce_bundle(plain)


def _reader_provenance(result: Any) -> dict[str, Any]:
    """Return a reader's per-record provenance paths when it exposes them."""

    provenance = _attr(result, "provenance", None)
    if isinstance(provenance, Mapping):
        return dict(provenance)
    if isinstance(result, Mapping):
        embedded = result.get("provenance")
        if isinstance(embedded, Mapping):
            return dict(embedded)
    return {}


def _load_bundle(
    source: Any, label: str, issues: list[dict[str, str]]
) -> tuple[Any, dict[str, Any]]:
    """Coerce a source and keep any reader-supplied per-field provenance."""

    data: Any = source
    provenance = _reader_provenance(source)
    if isinstance(source, (str, bytes, bytearray)) and not (
        isinstance(source, str) and os.path.isfile(source)
    ):
        try:
            text = bytes(source).decode("utf-8", "replace") if isinstance(source, (bytes, bytearray)) else source
            data = json.loads(text)
        except (ValueError, UnicodeDecodeError):
            data = None

    reader = _READERS.get(_detect_raw_format(data) or "") if _READERS else None
    if reader is not None:
        try:
            result = reader(data)
            provenance = _reader_provenance(result) or provenance
            converted = _coerce_converted(result)
        except (TypeError, ValueError) as exc:
            issues.append(_issue("READER_FAILED", label, str(exc)))
            converted = None
        if converted is not None:
            return converted, provenance
    return _coerce_with_extras_stripped(source), provenance


def _format_of(record: Any) -> str:
    """Classify a record without trusting its declared type alone."""

    if not isinstance(record, Mapping):
        return "unknown"
    marker = record.get("_cti_format")
    if marker in ("stix", "misp", "opencti"):
        return str(marker)
    if isinstance(record.get("Event"), Mapping):
        return "misp"
    # Readers flatten MISP events into records carrying ``event_uuid``.
    if record.get("type") in ("misp-event", "misp-attribute", "misp-object") or "event_uuid" in record:
        return "misp"
    if record.get("standard_id") or (record.get("entity_type") and record.get("id")):
        return "opencti"
    declared = record.get("id")
    if isinstance(declared, str) and _STIX_ID_RE.match(declared.strip()):
        return "stix"
    return "unknown"


def _declared_values(record: Any) -> list[str]:
    """Collect explicitly declared identifiers from a record."""

    if not isinstance(record, Mapping):
        return []
    values: list[str] = []
    for name in ("standard_id", "id", "uuid"):
        value = record.get(name)
        if isinstance(value, str) and value.strip():
            values.append(value.strip())
    if _format_of(record) == "misp":
        for wrapper in ("Event", "Attribute", "Object"):
            inner = record.get(wrapper)
            if isinstance(inner, Mapping):
                value = inner.get("uuid")
                if isinstance(value, str) and value.strip():
                    values.append(value.strip())
    return values


def _identity(record: Any) -> tuple[str, str | None, str]:
    """Return ``(key, declared_id, identity_kind)`` for one record.

    A declared STIX/MISP/OpenCTI id wins. Otherwise the *exact* content
    fingerprint is used, labelled ``content`` so a caller never mistakes it
    for a declared identity.
    """

    fmt = _format_of(record)
    candidates: list[tuple[str, str, str]] = []
    for value in _declared_values(record):
        if _STIX_ID_RE.match(value):
            candidates.append(("stix:" + value.lower(), value, "declared"))
        elif _UUID_RE.match(value):
            if fmt == "misp":
                prefix = "misp"
            elif fmt == "opencti":
                prefix = "opencti"
            else:
                prefix = "uuid"
            candidates.append((prefix + ":" + value.lower(), value, "declared"))
    if candidates:
        key, declared, kind = sorted(candidates)[0]
        return key, declared, kind
    try:
        fingerprint = str(stable_id(record))
    except (TypeError, ValueError):
        fingerprint = hashlib.sha256(repr(record).encode("utf-8", "replace")).hexdigest()
    return "content:" + fingerprint, None, "content"


def _is_person(record: Any) -> bool:
    """Whether a record describes a person (or may identify one)."""

    if not isinstance(record, Mapping):
        return False
    role = record.get("_cti_role")
    if isinstance(role, str) and role.lower() in _PERSON_TYPES:
        return True
    for name in ("type", "entity_type", "entityType"):
        value = record.get(name)
        if isinstance(value, str) and value.strip().lower().replace("_", "-") in _PERSON_TYPES:
            return True
    return False


def _iter_records(bundle: Any) -> Iterator[tuple[str, Any, str]]:
    """Yield ``(scope, record, path)`` for every top-level record in a bundle."""

    objects = _attr(bundle, "objects", []) or []
    for index, record in enumerate(objects):
        yield "objects", record, f"objects[{index}]"
    collections = _attr(bundle, "collections", {}) or {}
    if isinstance(collections, Mapping):
        for name in sorted(collections):
            items = collections.get(name) or []
            for index, record in enumerate(items):
                yield str(name), record, f"collections.{name}[{index}]"


def _snapshot(source: Any, label: str, issues: list[dict[str, str]]) -> dict[str, Any]:
    """Coerce one source into bounded record metadata plus internal raw records."""

    bundle, reader_provenance = _load_bundle(source, label, issues)
    records: dict[str, dict[str, Any]] = {}
    raw: dict[str, Any] = {}
    by_scope: dict[str, dict[str, dict[str, Any]]] = {}

    for scope, record, path in _iter_records(bundle):
        if not isinstance(record, Mapping):
            issues.append(_issue("OBJECT_INVALID", f"{label}.{scope}", "record is not an object"))
            continue
        key, declared, kind = _identity(record)
        provenance: dict[str, Any] = {
            "source": _attr(bundle, "source", None) or scope,
            "scope": scope,
            "key": key,
            "identity": kind,
        }
        reader_fields = reader_provenance.get(path)
        if isinstance(reader_fields, Mapping):
            provenance["reader_fields"] = dict(reader_fields)
        entry = {
            "key": key,
            "id": declared,
            "identity": kind,
            "scope": scope,
            "format": _format_of(record),
            "fingerprint": str(stable_id(record)),
            "provenance": provenance,
        }
        # A reader may place the same entity in both ``objects`` and a typed
        # collection. That is one identity in two scopes, not a duplicate.
        if key in records and key in by_scope.get(scope, {}):
            issues.append(_issue("OBJECT_DUPLICATE_ID", f"{label}.{scope}.{key}", "duplicate declared or content identity"))
            continue
        records.setdefault(key, entry)
        raw.setdefault(key, record)
        by_scope.setdefault(scope, {})[key] = entry

    return {"bundle": bundle, "records": records, "raw": raw, "by_scope": by_scope}


# ---------------------------------------------------------------------------
# Diffing helpers


def _diff_records(
    before: Mapping[str, dict[str, Any]],
    after: Mapping[str, dict[str, Any]],
    prefix: str,
    max_entries: int,
    issues: list[dict[str, str]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Diff two record maps by stable key, then bound each group."""

    groups: dict[str, list[dict[str, Any]]] = {"added": [], "removed": [], "changed": []}
    counts = {"added": 0, "removed": 0, "changed": 0}
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old is None:
            kind, reason, chosen = "added", f"{prefix}_ADDED", new
        elif new is None:
            kind, reason, chosen = "removed", f"{prefix}_REMOVED", old
        elif old["fingerprint"] != new["fingerprint"]:
            kind, reason, chosen = "changed", f"{prefix}_CHANGED", new
        else:
            continue
        counts[kind] += 1
        groups[kind].append(
            {
                "key": key,
                "id": chosen["id"],
                "identity": chosen["identity"],
                "reason": reason,
                "before": old["fingerprint"] if old else None,
                "after": new["fingerprint"] if new else None,
                "provenance": chosen["provenance"],
            }
        )
    for kind, entries in groups.items():
        if len(entries) > max_entries:
            dropped = len(entries) - max_entries
            groups[kind] = entries[:max_entries]
            issues.append(_issue("COMPARE_TRUNCATED", prefix.lower(), f"{dropped} {kind} entries omitted"))
    return groups, counts


def _verdicts(
    before: Mapping[str, dict[str, Any]],
    after: Mapping[str, dict[str, Any]],
    category: str,
    prefix: str,
) -> list[dict[str, Any]]:
    """Build one before/after verdict per stable key in either snapshot."""

    verdicts: list[dict[str, Any]] = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        chosen = new or old
        if old is None:
            verdict, reason = "added", f"{prefix}_ADDED"
        elif new is None:
            verdict, reason = "removed", f"{prefix}_REMOVED"
        elif old["fingerprint"] != new["fingerprint"]:
            verdict, reason = "changed", f"{prefix}_CHANGED"
        else:
            verdict, reason = "unchanged", f"{prefix}_UNCHANGED"
        verdicts.append(
            {
                "category": category,
                "key": key,
                "id": chosen["id"],
                "identity": chosen["identity"],
                "before": old["fingerprint"] if old else None,
                "after": new["fingerprint"] if new else None,
                "verdict": verdict,
                "reason": reason,
                "provenance": chosen["provenance"],
            }
        )
    return verdicts


def _category_verdict(verdicts: list[dict[str, Any]]) -> str:
    return "changed" if any(item["verdict"] != "unchanged" for item in verdicts) else "unchanged"


# ---------------------------------------------------------------------------
# Public verbs


def compare_cti_bundles(
    before: Any, after: Any, *, max_entries: int = MAX_COMPARE_ENTRIES
) -> CtiCompareResult:
    """Compare two supplied CTI exports by stable record identity.

    Top-level ``objects`` and each named collection are diffed independently.
    Every ``added``/``removed``/``changed`` entry carries the stable ``key``,
    the declared ``id`` (or ``None`` for an exact-content identity), the
    ``identity`` scheme, reason code and before/after *fingerprints*. Raw
    record content is never echoed and no identity is guessed: a record is
    matched across snapshots only by a declared identifier or an exact content
    fingerprint.

    Invalid argument types raise ``TypeError``/``ValueError``; oversized
    sources raise ``CtiLimitError`` from the shared model.
    """

    limit = _check_int("max_entries", max_entries, MAX_COMPARE_ENTRIES)
    if before is None or after is None:
        raise TypeError("both before and after sources are required")
    issues: list[dict[str, str]] = []
    first = _snapshot(before, "before", issues)
    second = _snapshot(after, "after", issues)

    objects, object_counts = _diff_records(
        first["by_scope"].get("objects", {}),
        second["by_scope"].get("objects", {}),
        "OBJECT",
        limit,
        issues,
    )

    collections: dict[str, dict[str, list[dict[str, Any]]]] = {}
    collection_counts = {"added": 0, "removed": 0, "changed": 0}
    names = sorted(
        name for name in set(first["by_scope"]) | set(second["by_scope"]) if name != "objects"
    )
    for name in names:
        groups, counts = _diff_records(
            first["by_scope"].get(name, {}),
            second["by_scope"].get(name, {}),
            "COLLECTION",
            limit,
            issues,
        )
        collections[name] = groups
        for kind in collection_counts:
            collection_counts[kind] += counts[kind]

    changed = any(count for counts in (object_counts, collection_counts) for count in counts.values())
    payload: dict[str, Any] = {
        "objects": objects,
        "collections": collections,
        "summary": {"verdict": "changed" if changed else "unchanged"},
        "totals": {
            "objects_added": object_counts["added"],
            "objects_removed": object_counts["removed"],
            "objects_changed": object_counts["changed"],
            "collections_added": collection_counts["added"],
            "collections_removed": collection_counts["removed"],
            "collections_changed": collection_counts["changed"],
            "entries_reported": sum(
                len(group)
                for groups in [objects, *collections.values()]
                for group in groups.values()
            ),
        },
    }
    return _finalise(payload, issues, [_NO_IDENTITY_NOTE, _NO_HISTORY_NOTE])


def detect_cti_changes(
    before: Any, after: Any, *, max_entries: int = MAX_COMPARE_ENTRIES
) -> CtiCompareResult:
    """Return bounded before/after verdicts for every stable key.

    Unlike :func:`compare_cti_bundles`, which groups a diff, this function
    emits a flat ``changes`` list with one verdict per top-level object and per
    collection record. Changed keys are reported first so a large unchanged
    snapshot cannot hide a move, and totals are computed from the full data
    before the output cap.

    Verdicts are derived only from declared identifiers or exact content
    fingerprints; no removed record is ever "matched" to an added one by a
    guessed identity.
    """

    limit = _check_int("max_entries", max_entries, MAX_COMPARE_ENTRIES)
    if before is None or after is None:
        raise TypeError("both before and after sources are required")
    issues: list[dict[str, str]] = []
    first = _snapshot(before, "before", issues)
    second = _snapshot(after, "after", issues)

    groups: dict[str, list[dict[str, Any]]] = {
        "objects": _verdicts(
            first["by_scope"].get("objects", {}),
            second["by_scope"].get("objects", {}),
            "object",
            "OBJECT",
        )
    }
    names = sorted(
        name for name in set(first["by_scope"]) | set(second["by_scope"]) if name != "objects"
    )
    collection_verdicts: list[dict[str, Any]] = []
    for name in names:
        collection_verdicts.extend(
            _verdicts(
                first["by_scope"].get(name, {}),
                second["by_scope"].get(name, {}),
                "collection",
                "COLLECTION",
            )
        )
    groups["collections"] = collection_verdicts

    verdicts = {
        "objects": _category_verdict(groups["objects"]),
        "collections": _category_verdict(groups["collections"]),
    }
    verdicts["overall"] = (
        "changed" if any(value == "changed" for value in verdicts.values()) else "unchanged"
    )

    changed = [item for group in groups.values() for item in group if item["verdict"] != "unchanged"]
    unchanged = [item for group in groups.values() for item in group if item["verdict"] == "unchanged"]
    ordered = changed + unchanged
    reported = ordered[:limit]
    if len(ordered) > limit:
        issues.append(_issue("DETECTION_TRUNCATED", "changes", f"{len(ordered) - limit} verdicts omitted"))

    counts = {name: 0 for name in ("added", "removed", "changed", "unchanged")}
    for group in groups.values():
        for item in group:
            counts[item["verdict"]] += 1
    payload: dict[str, Any] = {
        "changes": reported,
        "verdicts": verdicts,
        "totals": {
            **counts,
            "verdicts_reported": len(reported),
            "verdicts_truncated": len(ordered) - len(reported),
        },
    }
    return _finalise(payload, issues, [_NO_IDENTITY_NOTE, _NO_HISTORY_NOTE])


# ---------------------------------------------------------------------------
# Correlation


def _correlation_index(
    snap: dict[str, Any], issues: list[dict[str, str]]
) -> tuple[dict[str, str], set[str], dict[str, int]]:
    """Build raw-id -> stable-key aliases and the set of person keys."""

    aliases: dict[str, str] = {}
    people: set[str] = set()
    skipped = 0
    for key in sorted(snap["records"]):
        record = snap["raw"][key]
        aliases.setdefault(key.lower(), key)
        for value in _declared_values(record):
            aliases.setdefault(value.lower(), key)
        if _format_of(record) == "misp":
            event = record.get("Event")
            if isinstance(event, Mapping):
                for list_field in ("Attribute", "Object", "RelatedEvent"):
                    items = event.get(list_field) or []
                    if not isinstance(items, list):
                        continue
                    for item in items:
                        if not isinstance(item, Mapping):
                            issues.append(_issue("REF_INVALID", f"{key}.{list_field}", "MISP list item is not an object"))
                            continue
                        uuid = item.get("uuid")
                        if not isinstance(uuid, str) or not _UUID_RE.match(uuid.strip()):
                            continue
                        synthetic = f"misp:{list_field.lower()}:{uuid.strip().lower()}"
                        aliases.setdefault(uuid.strip().lower(), synthetic)
                        aliases.setdefault(synthetic, synthetic)
                        if _is_person(item):
                            people.add(synthetic)
        if _is_person(record):
            people.add(key)
            skipped += 1
    return aliases, people, {"person_records": skipped}


def _resolve(value: Any, aliases: Mapping[str, str], people: set[str]) -> tuple[str | None, str | None, str]:
    """Resolve a declared reference: ``(key, text, status)``."""

    if not isinstance(value, str) or not value.strip():
        return None, None, "invalid"
    text = _text(value.strip(), MAX_REF_LENGTH)
    key = aliases.get(value.strip().lower())
    if key is None:
        # An unresolved value is only a dangling *declared identifier* when it
        # has a declared identifier's shape. Anything else (for example a name
        # or an e-mail address placed in a ref field) is malformed data: it is
        # rejected as REF_INVALID and its raw text is never copied to an edge.
        if not (_STIX_ID_RE.match(text) or _UUID_RE.match(text)):
            return None, None, "invalid"
        return None, text, "missing"
    if key in people:
        return None, None, "person"
    return key, text, "resolved"


def _edge(
    source: str,
    target: str,
    kind: str,
    field_name: str,
    entry: dict[str, Any],
    reason: str,
    **extra: Any,
) -> dict[str, Any]:
    """Build one provenance-carrying correlation edge."""

    provenance = {
        "source": _attr(entry["provenance"], "source", "") if isinstance(entry["provenance"], Mapping) else "",
        "scope": entry["scope"],
        "key": entry["key"],
        "field": field_name,
        "format": entry["format"],
        "identity": entry["identity"],
    }
    reader_fields = _attr(entry["provenance"], "reader_fields", None)
    if isinstance(reader_fields, Mapping):
        provenance["reader_fields"] = dict(reader_fields)
    edge = {
        "from": source,
        "to": target,
        "kind": kind,
        "field": field_name,
        "provenance": provenance,
        "reason": reason,
    }
    edge.update(extra)
    return edge


def correlate_cti_records(
    source: Any, *, max_links: int = MAX_CORRELATION_LINKS
) -> CtiCompareResult:
    """Link STIX relationships, MISP events and OpenCTI entities directly.

    Edge kinds produced:

    * ``stix_relationship`` from ``source_ref`` to ``target_ref`` (with the
      declared ``relationship_type``), plus ``stix_ref`` edges for sightings
      and ``object_refs``;
    * ``misp_event_attribute`` / ``misp_event_object`` / ``misp_related_event``
      from a MISP ``Event`` to its declared children;
    * ``opencti_link`` from OpenCTI ``from``/``to``, ``source_ref``/
      ``target_ref`` and ``objects`` edges.

    Every edge carries ``field`` and a ``provenance`` mapping naming the
    source scope, record key, field and CTI format it came from. Edges are
    direct only: no transitive traversal, identity fusion or causal claim is
    made. Person, user and identity records are never endpoints, and
    person-related fields are never read into an edge.
    """

    limit = _check_int("max_links", max_links, MAX_CORRELATION_LINKS)
    if source is None:
        raise TypeError("a source is required")
    issues: list[dict[str, str]] = []
    snap = _snapshot(source, "source", issues)
    aliases, people, index_totals = _correlation_index(snap, issues)

    links: list[dict[str, Any]] = []
    dangling = 0
    person_skipped = index_totals["person_records"]

    def add(
        entry: dict[str, Any],
        value: Any,
        kind: str,
        field_name: str,
        present: str,
        missing: str,
        *,
        reverse: bool = False,
        **extra: Any,
    ) -> None:
        nonlocal dangling, person_skipped
        key, text, status = _resolve(value, aliases, people)
        if status == "person":
            person_skipped += 1
            return
        if status == "invalid":
            issues.append(_issue("REF_INVALID", f"{entry['key']}.{field_name}", "reference is not a declared identifier"))
            return
        if status == "missing":
            dangling += 1
            issues.append(_issue(missing, f"{entry['key']}.{field_name}", "referenced record is not in the supplied export"))
        other = key if key is not None else (text or "")
        source, destination = (other, entry["key"]) if reverse else (entry["key"], other)
        links.append(_edge(source, destination, kind, field_name, entry, present if status == "resolved" else missing, **extra))

    for key in sorted(snap["records"]):
        if key in people:
            continue
        record = snap["raw"][key]
        entry = snap["records"][key]
        fmt = entry["format"]

        if fmt == "stix" or (isinstance(record.get("id"), str) and _STIX_ID_RE.match(record["id"].strip())):
            if record.get("type") == "relationship":
                source_key, source_text, source_status = _resolve(record.get("source_ref"), aliases, people)
                target_key, target_text, target_status = _resolve(record.get("target_ref"), aliases, people)
                if "person" in (source_status, target_status):
                    person_skipped += 1
                    continue
                if "invalid" in (source_status, target_status):
                    issues.append(_issue("REF_INVALID", f"{key}.relationship", "relationship endpoint is not a declared identifier"))
                    continue
                reason = "STIX_RELATIONSHIP_PRESENT"
                if source_status == "missing":
                    reason = "STIX_RELATIONSHIP_SOURCE_MISSING"
                elif target_status == "missing":
                    reason = "STIX_RELATIONSHIP_TARGET_MISSING"
                if reason.endswith("MISSING"):
                    dangling += 1
                    issues.append(_issue(reason, f"{key}.relationship", "relationship endpoint is not in the supplied export"))
                destination = target_key if target_key is not None else (target_text or "")
                links.append(
                    _edge(
                        source_key if source_key is not None else (source_text or ""),
                        destination,
                        "stix_relationship",
                        "relationship.source_ref->target_ref",
                        entry,
                        reason,
                        relationship_type=_text(record.get("relationship_type") or "", MAX_FIELD_LENGTH),
                    )
                )
            for field_name in ("object_refs", "sighting_of_ref", "observed_data_refs", "where_sighted_refs"):
                value = record.get(field_name)
                if value is None:
                    continue
                values = value if isinstance(value, list) else [value]
                for index, item in enumerate(values):
                    add(entry, item, "stix_ref", f"{field_name}[{index}]", "STIX_REF_PRESENT", "STIX_REF_MISSING")
            # created_by_ref / created_by are deliberately not read: they name people.

        elif fmt == "misp":
            event = record.get("Event")
            if isinstance(event, Mapping):
                for field_name, kind, present, missing in (
                    ("Attribute", "misp_event_attribute", "MISP_EVENT_ATTRIBUTE_PRESENT", "MISP_EVENT_ATTRIBUTE_MISSING"),
                    ("Object", "misp_event_object", "MISP_EVENT_OBJECT_PRESENT", "MISP_EVENT_OBJECT_MISSING"),
                    ("RelatedEvent", "misp_related_event", "MISP_RELATED_EVENT_PRESENT", "MISP_RELATED_EVENT_MISSING"),
                ):
                    items = event.get(field_name) or []
                    if not isinstance(items, list):
                        continue
                    for index, item in enumerate(items):
                        if not isinstance(item, Mapping):
                            issues.append(_issue("REF_INVALID", f"{key}.Event.{field_name}[{index}]", "MISP item is not an object"))
                            continue
                        uuid = item.get("uuid")
                        if not isinstance(uuid, str) or not _UUID_RE.match(uuid.strip()):
                            issues.append(_issue("REF_INVALID", f"{key}.Event.{field_name}[{index}]", "MISP item has no declared uuid"))
                            continue
                        add(entry, uuid, kind, f"Event.{field_name}[{index}].uuid", present, missing)
            # Readers flatten events/attributes/objects into separate records
            # that still declare their parent through ``event_uuid``.
            role = record.get("type")
            if role in ("misp-attribute", "misp-object") and record.get("event_uuid"):
                kind = "misp_event_attribute" if role == "misp-attribute" else "misp_event_object"
                present = "MISP_EVENT_ATTRIBUTE_PRESENT" if role == "misp-attribute" else "MISP_EVENT_OBJECT_PRESENT"
                missing = "MISP_EVENT_ATTRIBUTE_MISSING" if role == "misp-attribute" else "MISP_EVENT_OBJECT_MISSING"
                add(entry, record["event_uuid"], kind, "event_uuid", present, missing, reverse=True)
            for field_name in ("referenced_uuid", "RelatedEvent"):
                value = record.get(field_name)
                if value is None:
                    continue
                values = value if isinstance(value, list) else [value]
                for index, item in enumerate(values):
                    if isinstance(item, Mapping):
                        item = item.get("uuid")
                    add(entry, item, "misp_object_reference", f"{field_name}[{index}]", "OPENCTI_LINK_PRESENT", "OPENCTI_LINK_MISSING")

        elif fmt == "opencti":
            for field_name in ("from", "to", "fromId", "toId", "source_ref", "target_ref"):
                value = record.get(field_name)
                if value is None:
                    continue
                if isinstance(value, Mapping):
                    value = value.get("standard_id") or value.get("id")
                add(entry, value, "opencti_link", field_name, "OPENCTI_LINK_PRESENT", "OPENCTI_LINK_MISSING")
            objects = record.get("objects")
            if isinstance(objects, list):
                for index, item in enumerate(objects):
                    if isinstance(item, Mapping):
                        value = item.get("node", item)
                        if isinstance(value, Mapping):
                            value = value.get("standard_id") or value.get("id")
                    else:
                        value = item
                    add(entry, value, "opencti_link", f"objects[{index}]", "OPENCTI_LINK_PRESENT", "OPENCTI_LINK_MISSING")
            # OpenCTI entities declare the STIX ids they are known by. Those
            # are explicit references, not a guessed identity.
            stix_ids = record.get("x_opencti_stix_ids")
            if isinstance(stix_ids, list):
                for index, value in enumerate(stix_ids):
                    add(entry, value, "opencti_link", f"x_opencti_stix_ids[{index}]", "OPENCTI_LINK_PRESENT", "OPENCTI_LINK_MISSING")

    links.sort(key=lambda item: (item["kind"], item["from"], item["to"], item["field"]))
    reported = links[:limit]
    if len(links) > limit:
        issues.append(_issue("CORRELATION_TRUNCATED", "links", f"{len(links) - limit} links omitted"))

    by_kind: dict[str, int] = {}
    by_field: dict[str, int] = {}
    for item in links:
        by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
        by_field[item["field"].split("[", 1)[0]] = by_field.get(item["field"].split("[", 1)[0], 0) + 1
    payload: dict[str, Any] = {
        "links": reported,
        "totals": {
            "records": len(snap["records"]),
            "links": len(reported),
            "links_total": len(links),
            "links_truncated": len(links) - len(reported),
            "dangling": dangling,
            "person_records": index_totals["person_records"],
            "person_links_skipped": person_skipped - index_totals["person_records"],
            "links_by_kind": by_kind,
            "links_by_field": by_field,
        },
    }
    return _finalise(payload, issues, [_NO_CAUSALITY_NOTE, _NO_PEOPLE_NOTE, _NO_IDENTITY_NOTE])
