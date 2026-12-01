"""Offline Git inventory, classification and index (ETAPA 002 / T004).

Three read-only verbs close the ``inventariar`` / ``classificar`` / ``indexar``
gap over an analyst-supplied Git source:

* :func:`inventory_git` -- a stable, deduplicated catalogue of objects, refs
  and packs.  Every catalogued field carries a provenance string saying which
  part of the supplied source produced it.
* :func:`classify_git` -- deterministic categories (``commit``, ``tree``,
  ``blob``, ``tag``, ``pack``, ``ref`` and ``unknown`` for malformed records)
  with reason codes and no inferred identities.
* :func:`index_git` -- a JSON-ready, queryable index keyed by record key, OID,
  ref name, category and provenance source.  Pure dictionaries: no SQL, no
  ``db.py`` import, no schema change.

Inputs are coerced through ``git_model.coerce_source``; the object/refs/pack
readers from ``git_objects`` and ``git_refs`` are used opportunistically as
enrichment, never as a requirement.  Nothing here opens a socket, invokes a
subprocess, executes input bytes, writes to disk or mutates the caller's data.
Malformed content is reported as an issue with a stable reason code; invalid
argument types raise ``TypeError``/``ValueError`` and oversized input raises
``GitLimitError``.

During staged integration the shared modules may not exist on disk yet.  The
imports below bind to them when present and fall back to minimal equivalents
otherwise, so this module can be tested in isolation without weakening the
contract once the sibling modules land.
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

__all__ = [
    "CATEGORIES",
    "GIT_INDEX_VERSION",
    "GitReport",
    "as_contract_result",
    "classify_git",
    "index_git",
    "inventory_git",
    "query_git_index",
]

# ---------------------------------------------------------------------------
# Shared contract bindings (git_model / git_objects / git_refs).
# ---------------------------------------------------------------------------

try:  # pragma: no cover - branch depends on staged integration timing
    from . import git_model as _model
except ImportError:  # pragma: no cover
    _model = None

MAX_OBJECTS = getattr(_model, "MAX_OBJECTS", 20000)
MAX_BYTES = getattr(_model, "MAX_BYTES", 10485760)
MAX_REFS = getattr(_model, "MAX_REFS", 5000)
coerce_source = getattr(_model, "coerce_source", None)
canonical = getattr(_model, "canonical", None)
stable_id = getattr(_model, "stable_id", None)
Result = getattr(_model, "Result", None)
_ContractValidationError = getattr(_model, "ValidationError", None)
_ContractLimitError = getattr(_model, "GitLimitError", None)


class ValidationError(ValueError):
    """Fallback for ``git_model.ValidationError`` before integration."""


class GitLimitError(ValidationError):
    """Fallback for ``git_model.GitLimitError`` before integration."""


if _ContractValidationError is not None:
    ValidationError = _ContractValidationError  # type: ignore[misc]
if _ContractLimitError is not None:
    GitLimitError = _ContractLimitError  # type: ignore[misc]


@dataclass(frozen=True)
class _SourceShim:
    """Minimal stand-in for ``GitSource`` until ``git_model`` is available."""

    root: Any
    objects: Mapping[str, Any]
    refs: Mapping[str, Any]
    packed_refs: Any
    packs: Mapping[str, Any]


def _fallback_coerce_source(source: Any) -> Any:
    """Accept the documented dict/GitSource shapes without touching disk."""
    if source is None or isinstance(source, (str, bytes)):
        raise ValidationError("filesystem Git sources require git_model.coerce_source")
    if all(hasattr(source, name) for name in ("objects", "refs", "packed_refs", "packs")):
        return source
    if isinstance(source, Mapping):
        return _SourceShim(
            root=source.get("root"),
            objects=source.get("objects") or {},
            refs=source.get("refs") or {},
            packed_refs=source.get("packed_refs"),
            packs=source.get("packs") or {},
        )
    raise TypeError("source must be a GitSource, a mapping or a filesystem path")


if coerce_source is None:
    coerce_source = _fallback_coerce_source

try:  # pragma: no cover
    from . import git_objects as _git_objects
except ImportError:  # pragma: no cover
    _git_objects = None
try:  # pragma: no cover
    from . import git_refs as _git_refs
except ImportError:  # pragma: no cover
    _git_refs = None

_READ_LOOSE = getattr(_git_objects, "read_loose_object", None)
_READ_PACK_INDEX = getattr(_git_objects, "read_pack_index", None)
_READ_REFS = getattr(_git_refs, "read_refs", None)

# ---------------------------------------------------------------------------
# Small deterministic helpers.
# ---------------------------------------------------------------------------

GIT_INDEX_VERSION = 1
OBJECT_TYPES = ("blob", "commit", "tag", "tree")
CATEGORIES = ("blob", "commit", "pack", "ref", "tag", "tree", "unknown")
_OBJECT_TYPE_SET = frozenset(OBJECT_TYPES)
_HEADER_RE = re.compile(rb"^([a-zA-Z]+) ([0-9]+)\x00")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_SYMBOLIC_PREFIX = "ref: "


class GitReport(dict):
    """JSON-ready report with attribute access and :meth:`as_dict`.

    It is a plain ``dict`` subclass, so ``json.dumps(report)`` works directly
    and callers that expect mappings (API/CLI layers) need no adapter.  The
    attributes mirror the shared ``Result`` vocabulary (``valid``, ``issues``,
    ``notes``, ``totals``) plus the verb-specific payload.
    """

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def as_dict(self) -> dict[str, Any]:
        """Return a plain, JSON-normalised copy of the report.

        Private keys (prefixed with ``_``) are internal handles to the
        originating source and never appear in exported output.
        """
        public = {key: value for key, value in self.items() if not str(key).startswith("_")}
        return json.loads(json.dumps(public, sort_keys=True, default=str))

    def to_result(self) -> Any:
        """Convert to ``git_model.Result`` when the contract module is loaded."""
        return as_contract_result(self)


def as_contract_result(report: Mapping[str, Any]) -> Any:
    """Best-effort conversion of a report into ``git_model.Result``.

    The shared ``Result`` contract exposes ``valid``, ``issues``, ``notes``,
    ``totals`` and ``as_dict()``; its data-slot name is not part of the
    contract, so several common spellings are attempted and the full report
    is attached afterwards when the object allows it.
    """
    if Result is None:
        return report
    valid = bool(report.get("valid", True))
    issues = list(report.get("issues", []))
    notes = list(report.get("notes", []))
    totals = dict(report.get("totals", {}))
    data = dict(report)
    base = {"valid": valid, "issues": issues, "notes": notes, "totals": totals}

    result = None
    for extra in ({"data": data}, {"payload": data}, {"result": data}, {}):
        try:
            result = Result(**dict(base, **extra))
            break
        except TypeError:
            continue
    if result is None:
        try:
            result = Result(valid, issues, notes, totals)
        except Exception:
            return report
    for key, value in data.items():
        try:
            setattr(result, key, value)
        except Exception:
            setter = getattr(result, "__setitem__", None)
            if setter is not None:
                try:
                    result[key] = value  # type: ignore[index]
                except Exception:
                    pass
    return result


def _raise_limit(kind: str, value: int, limit: int, detail: str = "") -> None:
    """Raise ``GitLimitError`` across plausible constructor signatures.

    ``git_model`` owns the exception type; the shared contract does not fix
    its ``__init__`` signature, so a message-first attempt is tried before the
    structured ``(kind, value, limit)`` form used by the current model.
    """
    message = f"{kind} limit exceeded: {value} > {limit}"
    if detail:
        message = f"{message} ({detail})"
    try:
        raise GitLimitError(message)
    except TypeError:
        raise GitLimitError(kind, value, limit, detail) from None


def _issue(code: str, subject: str, message: str, *, severity: str = "error") -> dict[str, str]:
    return {"code": code, "subject": str(subject), "message": message, "severity": severity}


def _note(code: str, subject: str, message: str) -> dict[str, str]:
    return {"code": code, "subject": str(subject), "message": message}


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _identity(payload: Mapping[str, Any]) -> str:
    """Stable identity of a small record projection.

    Prefers the shared ``stable_id``/``canonical`` helpers; falls back to a
    local SHA-256 over canonical JSON so output is deterministic either way.
    """
    normalised = _jsonable(payload)
    try:
        if stable_id is not None:
            return str(stable_id(normalised))
    except Exception:
        pass
    try:
        if canonical is not None:
            return hashlib.sha256(str(canonical(normalised)).encode("utf-8")).hexdigest()
    except Exception:
        pass
    text = json.dumps(normalised, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reader_call(fn: Callable[..., Any] | None, attempts: Iterable[tuple[tuple, dict]]) -> Any:
    """Call an optional reader with several contract-compatible signatures.

    Reader failures are returned as ``None`` so the caller can record a
    reason code instead of raising on malformed analyst-supplied data.
    ``GitLimitError`` is never swallowed.
    """
    if fn is None:
        return None
    for args, kwargs in attempts:
        try:
            value = fn(*args, **kwargs)
        except GitLimitError:
            raise
        except Exception:
            continue
        if value is not None:
            return value
    return None


def _extract_oids(value: Any, limit: int = MAX_OBJECTS) -> list[str]:
    """Pull sorted, deduplicated object ids from an opaque reader result."""
    if value is None:
        return []
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        try:
            value = as_dict()
        except Exception:
            return []
    entries = getattr(value, "entries", None)
    if entries is not None and not isinstance(value, (Mapping, list, tuple, set)):
        value = entries
    candidates: list[Any]
    if isinstance(value, Mapping):
        for key in ("oids", "object_ids", "objects", "ids", "entries", "pack_index"):
            if key in value:
                candidates = _extract_oids(value[key], limit)
                return candidates[:limit]
        candidates = list(value.keys())
    elif isinstance(value, (list, tuple, set)):
        candidates = list(value)
    else:
        text = str(value)
        candidates = [text] if _HEX_RE.fullmatch(text) else []

    oids: set[str] = set()
    for item in candidates:
        oid = ""
        if isinstance(item, str):
            oid = item
        elif isinstance(item, (bytes, bytearray)):
            oid = bytes(item).hex()
        elif isinstance(item, Mapping):
            for key in ("oid", "id", "sha", "object_id", "object"):
                if key in item:
                    oid = _extract_oids(item[key], 1)[0] if isinstance(item[key], (str, bytes, bytearray)) else ""
                    break
        if _HEX_RE.fullmatch(oid):
            oids.add(oid.lower())
    return sorted(oids)[:limit]


def _decode_object(raw: Any, oid: str) -> dict[str, Any]:
    """Read the ``<type> <size>\\0<payload>`` header without executing input.

    Loose object bytes are zlib-compressed; some exports already contain the
    decompressed framing.  Both forms are accepted.  The payload is never
    retained in the report (it may contain author/committer identities).
    """
    issues: list[dict[str, str]] = []
    notes: list[dict[str, str]] = []
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        issues.append(_issue("OBJECT_NOT_BYTES", oid, "object payload is not bytes"))
        return {
            "object_type": "unknown",
            "size": None,
            "payload_size": None,
            "decoded_from": "none",
            "issues": issues,
            "notes": notes,
        }

    data = bytes(raw)
    if len(data) > MAX_BYTES:
        _raise_limit("bytes", len(data), MAX_BYTES, f"object {oid}")

    body = data
    decoded_from = "plain"
    try:
        inflater = zlib.decompressobj()
        out = inflater.decompress(data, MAX_BYTES + 1)
        if len(out) > MAX_BYTES:
            _raise_limit("bytes", len(out), MAX_BYTES, f"object {oid} expanded")
        if inflater.eof:
            body = out
            decoded_from = "zlib"
            if inflater.unused_data:
                notes.append(_note("ZLIB_TRAILING_BYTES", oid, "trailing bytes after zlib stream"))
    except zlib.error:
        pass

    match = _HEADER_RE.match(body)
    if match is None:
        issues.append(_issue("OBJECT_HEADER_MALFORMED", oid, "object header is missing or malformed"))
        return {
            "object_type": "unknown",
            "size": None,
            "payload_size": len(body),
            "decoded_from": decoded_from,
            "issues": issues,
            "notes": notes,
        }

    object_type = match.group(1).decode("ascii", "replace")
    declared = int(match.group(2))
    payload_size = len(body) - match.end()
    if object_type not in _OBJECT_TYPE_SET:
        issues.append(_issue("OBJECT_TYPE_UNKNOWN", oid, f"unsupported object type {object_type!r}"))
        object_type = "unknown"
    if declared != payload_size:
        issues.append(
            _issue(
                "OBJECT_SIZE_MISMATCH",
                oid,
                f"header declares {declared} bytes, body has {payload_size}",
            )
        )
    return {
        "object_type": object_type,
        "size": declared,
        "payload_size": payload_size,
        "decoded_from": decoded_from,
        "issues": issues,
        "notes": notes,
    }


def _source_mapping(value: Any, label: str, issues: list[dict[str, str]]) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        issues.append(_issue("SOURCE_FIELD_INVALID", label, f"{label} must be a mapping"))
        return {}
    return value


def _parse_packed_refs(value: Any, issues: list[dict[str, str]]) -> list[tuple[str, Any]]:
    """Normalise ``packed-refs`` bytes/text/mapping into ``(name, target)``."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [(str(name), target) for name, target in value.items()]
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value).decode("utf-8", "replace")
    if isinstance(value, str):
        rows: list[tuple[str, Any]] = []
        for line in value.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("^"):
                continue
            parts = line.split()
            if len(parts) < 2:
                issues.append(_issue("PACKED_REF_LINE_MALFORMED", "packed-refs", line[:120]))
                continue
            rows.append((parts[1], parts[0]))
        if len(rows) > MAX_REFS:
            _raise_limit("refs", len(rows), MAX_REFS, "packed-refs")
        return rows
    issues.append(_issue("SOURCE_FIELD_INVALID", "packed-refs", "packed_refs has an unsupported type"))
    return []


def _record(key: str, kind: str, label: str, provenance: Mapping[str, str], **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {"key": key, "kind": kind, "label": label}
    record.update(fields)
    record["provenance"] = dict(sorted(provenance.items()))
    identity_source = {
        "key": key,
        "kind": kind,
        "label": label,
        "oid": fields.get("oid"),
        "name": fields.get("name"),
        "object_type": fields.get("object_type"),
        "size": fields.get("size"),
    }
    record["identity"] = _identity(identity_source)
    return _jsonable(record)


def _enrich_object(raw: Any, oid: str, source: Any, issues: list, notes: list) -> tuple[dict[str, Any], Mapping[str, str]]:
    """Optional reader enrichment of a locally decoded object."""
    info = _decode_object(raw, oid)
    issues.extend(info["issues"])
    notes.extend(info["notes"])
    extra: dict[str, str] = {}
    if _READ_LOOSE is None:
        return info, extra
    result = _reader_call(
        _READ_LOOSE,
        (
            ((oid, raw), {}),
            ((raw, oid), {}),
            ((source, oid), {}),
            ((oid,), {}),
        ),
    )
    if not isinstance(result, Mapping):
        as_dict = getattr(result, "as_dict", None)
        if not callable(as_dict):
            return info, extra
        try:
            result = as_dict()
        except Exception:
            return info, extra
    if not isinstance(result, Mapping):
        return info, extra
    for type_key in ("type", "object_type", "kind"):
        value = result.get(type_key)
        if isinstance(value, str) and value in _OBJECT_TYPE_SET:
            if info["object_type"] == "unknown":
                info["object_type"] = value
                notes.append(_note("OBJECT_TYPE_FROM_READER", oid, "type recovered by read_loose_object"))
            extra["type"] = "read_loose_object"
            break
    size = result.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
        if info["size"] is None:
            info["size"] = size
        extra["size"] = "read_loose_object"
    reader_issues = result.get("issues")
    if isinstance(reader_issues, (list, tuple)):
        for item in reader_issues:
            if isinstance(item, Mapping):
                code = str(item.get("code", "READER_OBJECT_ISSUE"))
            elif isinstance(item, str):
                code = item.split(" ", 1)[0].split(":", 1)[0] or "READER_OBJECT_ISSUE"
            else:
                code = "READER_OBJECT_ISSUE"
            issues.append(_issue(code.upper(), oid, "read_loose_object reported a problem"))
    return info, extra


# ---------------------------------------------------------------------------
# Verb 1: inventariar
# ---------------------------------------------------------------------------


def inventory_git(source: Any) -> GitReport:
    """Build a stable, deduplicated catalogue of Git objects, refs and packs.

    Each record has an ``identity`` (stable across input dict order), a
    ``provenance`` mapping with one entry per catalogued field, and a list of
    reason codes.  Duplicate refs from loose and packed storage are merged
    into one record with provenance for both sources; conflicting targets are
    kept as an issue and never silently resolved by guessing.
    """
    # Type validation is delegated to coerce_source, which also owns the
    # read-only filesystem path branch of the shared contract.
    src = coerce_source(source)
    issues: list[dict[str, str]] = []
    notes: list[dict[str, str]] = []

    objects = _source_mapping(getattr(src, "objects", None), "objects", issues)
    refs_map = _source_mapping(getattr(src, "refs", None), "refs", issues)
    packs = _source_mapping(getattr(src, "packs", None), "packs", issues)
    if len(objects) > MAX_OBJECTS:
        _raise_limit("objects", len(objects), MAX_OBJECTS, "source")
    if len(refs_map) > MAX_REFS:
        _raise_limit("refs", len(refs_map), MAX_REFS, "source")
    if len(packs) > MAX_OBJECTS:
        _raise_limit("packs", len(packs), MAX_OBJECTS, "source")

    object_records: dict[str, dict[str, Any]] = {}
    for oid in sorted(objects, key=str):
        oid_text = str(oid)
        info, extra = _enrich_object(objects[oid], oid_text, src, issues, notes)
        provenance = {
            "oid": f"objects[{oid_text}]",
            "object_type": extra.get("type", f"objects[{oid_text}]:header"),
            "size": extra.get("size", f"objects[{oid_text}]:header"),
            "payload_size": f"objects[{oid_text}]:body",
        }
        reason_codes = [
            "OBJECT_TYPE_HEADER" if info["object_type"] in _OBJECT_TYPE_SET else "OBJECT_TYPE_UNKNOWN"
        ]
        reason_codes.extend(item["code"] for item in info["issues"])
        record = _record(
            f"object:{oid_text}",
            "object",
            oid_text,
            provenance,
            oid=oid_text,
            object_type=info["object_type"],
            size=info["size"],
            payload_size=info["payload_size"],
            decoded_from=info["decoded_from"],
            sources=["objects"],
            reason_codes=sorted(set(reason_codes)),
        )
        object_records[record["key"]] = record

    ref_records: dict[str, dict[str, Any]] = {}

    def add_ref(name: Any, target: Any, source_label: str, field: str) -> None:
        ref_name = str(name)
        key = f"ref:{ref_name}"
        target_text = str(target) if isinstance(target, str) else ""
        symbolic = target_text.startswith(_SYMBOLIC_PREFIX)
        if key not in ref_records:
            provenance = {field: source_label, "target": source_label}
            reason = (
                "REF_SYMBOLIC_TARGET" if symbolic
                else "REF_HEAD" if ref_name == "HEAD"
                else "REF_TAG_NAMESPACE" if ref_name.startswith("refs/tags/")
                else "REF_REMOTE_NAMESPACE" if ref_name.startswith("refs/remotes/")
                else "REF_NAMESPACE"
            )
            ref_records[key] = _record(
                key,
                "ref",
                ref_name,
                provenance,
                name=ref_name,
                target=target_text,
                targets=[target_text],
                symbolic=symbolic,
                sources=[source_label],
                reason_codes=[reason],
            )
            if not isinstance(target, str):
                issues.append(_issue("REF_INVALID_TARGET", ref_name, "ref target is not a string"))
            return

        record = ref_records[key]
        record["sources"].append(source_label)
        record["provenance"][field] = source_label
        record["sources"] = sorted(set(record["sources"]))
        if target_text not in record["targets"]:
            record["targets"] = sorted(set(record["targets"] + [target_text]))
        if record["target"] == target_text:
            notes.append(_note("REF_DUPLICATE_SOURCE", ref_name, f"same target also in {source_label}"))
        else:
            issues.append(
                _issue(
                    "REF_CONFLICTING_TARGETS",
                    ref_name,
                    f"loose and packed storage disagree; keeping {record['sources'][0]} target",
                )
            )
            record["reason_codes"] = sorted(set(record["reason_codes"] + ["LOOSE_REF_WINS"]))

    for name in sorted(refs_map, key=str):
        add_ref(name, refs_map[name], "refs", f"refs[{name}]")

    packed_rows = _parse_packed_refs(getattr(src, "packed_refs", None), issues)
    for name, target in sorted(packed_rows, key=lambda row: str(row[0])):
        add_ref(name, target, "packed-refs", "packed-refs")

    if _READ_REFS is not None:
        reader_result = _reader_call(_READ_REFS, (((src,), {}),))
        reader_rows: list[tuple[Any, Any]] = []
        refs_of = getattr(_git_refs, "refs_of", None)
        if callable(refs_of):
            try:
                reader_rows = [
                    (item.name, item.oid)
                    for item in refs_of(reader_result)
                    if getattr(item, "name", None) is not None
                ]
            except Exception:
                reader_rows = []
        if not reader_rows and isinstance(reader_result, Mapping):
            reader_rows = list(reader_result.items())
        elif not reader_rows and isinstance(reader_result, (list, tuple)):
            for item in reader_result:
                if isinstance(item, Mapping) and "name" in item:
                    reader_rows.append((item["name"], item.get("target", item.get("oid"))))
        if not reader_rows and reader_result is not None:
            notes_view = getattr(reader_result, "notes", None)
            if isinstance(notes_view, (list, tuple)):
                for item in notes_view:
                    if isinstance(item, Mapping) and item.get("type") == "ref" and "name" in item:
                        reader_rows.append((item["name"], item.get("oid")))
        for name, target in reader_rows:
            key = f"ref:{name}"
            if key in ref_records:
                ref_records[key]["provenance"]["read_refs"] = "read_refs"
                ref_records[key]["reason_codes"] = sorted(set(ref_records[key]["reason_codes"] + ["REF_READER_CONFIRMED"]))

    pack_records: dict[str, dict[str, Any]] = {}
    for name in sorted(packs, key=str):
        pack_name = str(name)
        data = packs[name]
        size = len(data) if isinstance(data, (bytes, bytearray, memoryview)) else None
        if size is None:
            issues.append(_issue("PACK_NOT_BYTES", pack_name, "pack payload is not bytes"))
        index_result = _reader_call(
            _READ_PACK_INDEX,
            (((data,), {}), ((src, pack_name), {}), ((pack_name, data), {})),
        )
        oids = _extract_oids(index_result) if index_result is not None else []
        if oids:
            reason = "PACK_INDEX_READ"
            source_label = f"read_pack_index(packs[{pack_name}])"
            notes.append(_note("PACK_OBJECTS_ENUMERATED", pack_name, f"{len(oids)} object ids from pack index"))
        else:
            reason = "PACK_INDEX_UNAVAILABLE"
            source_label = "not enumerated"
        record = _record(
            f"pack:{pack_name}",
            "pack",
            pack_name,
            {
                "name": "packs",
                "size": f"packs[{pack_name}]",
                "object_ids": source_label,
            },
            name=pack_name,
            size=size,
            object_ids=oids,
            sources=["packs"],
            reason_codes=[reason],
        )
        pack_records[record["key"]] = record
        for oid in oids:
            linked = object_records.get(f"object:{oid}")
            if linked is None:
                notes.append(_note("PACK_OBJECT_NOT_EXPORTED", oid, f"indexed in {pack_name} only"))
                continue
            linked["provenance"][f"pack:{pack_name}"] = source_label
            linked["sources"] = sorted(set(linked["sources"] + ["packs"]))
            linked["reason_codes"] = sorted(set(linked["reason_codes"] + ["OBJECT_IN_PACK"]))

    catalog = sorted(
        list(object_records.values()) + list(pack_records.values()) + list(ref_records.values()),
        key=lambda record: record["key"],
    )
    notes.append(
        _note(
            "INTEGRITY_DEFERRED",
            "source",
            "object digests are not re-verified here; use verify_git_integrity for tamper evidence",
        )
    )
    notes.append(_note("SOURCE_COERCED", "source", "input was read through coerce_source without mutation"))

    totals = {
        "objects": len(object_records),
        "refs": len(ref_records),
        "packs": len(pack_records),
        "records": len(catalog),
        "issues": len(issues),
        "notes": len(notes),
        "object_bytes": sum(record["size"] or 0 for record in object_records.values()),
        "packed_object_ids": sum(len(record["object_ids"]) for record in pack_records.values()),
    }
    return GitReport(
        version=1,
        valid=not issues,
        issues=issues,
        notes=notes,
        totals=totals,
        catalog=catalog,
        objects=[record for record in catalog if record["kind"] == "object"],
        refs=[record for record in catalog if record["kind"] == "ref"],
        packs=[record for record in catalog if record["kind"] == "pack"],
    )


# ---------------------------------------------------------------------------
# Verb 2: classificar
# ---------------------------------------------------------------------------


def _as_inventory(value: Any) -> GitReport:
    """Accept a source, an inventory report or a classification report."""
    if isinstance(value, GitReport) and "catalog" in value:
        return value
    if isinstance(value, Mapping):
        attached = value.get("_inventory")
        if isinstance(attached, Mapping) and "catalog" in attached:
            return attached if isinstance(attached, GitReport) else GitReport(attached)
        if "catalog" in value:
            return GitReport(value)
    return inventory_git(value)


def classify_git(value: Any) -> GitReport:
    """Assign a deterministic category and reason code to every catalogued record.

    Object categories come from the decoded header (``commit``/``tree``/
    ``blob``/``tag``); packs and refs are categorised by record kind.  Ref
    subtypes are reported in ``detail`` only, so a ``refs/tags/*`` ref stays a
    ``ref`` and an annotated tag object stays a ``tag``.  Malformed objects
    get ``unknown`` with a reason code; nothing is inferred from content.
    """
    inventory = _as_inventory(value)
    rows: list[dict[str, Any]] = []
    for record in inventory["catalog"]:
        kind = record.get("kind")
        if kind == "object":
            object_type = record.get("object_type")
            if object_type in _OBJECT_TYPE_SET:
                category, reason, detail = object_type, "OBJECT_TYPE_HEADER", object_type
            else:
                category, reason, detail = "unknown", "OBJECT_TYPE_UNKNOWN", "unreadable object header"
        elif kind == "pack":
            category, reason = "pack", "PACK_RECORD"
            detail = f"{len(record.get('object_ids', []))} indexed object id(s)"
        elif kind == "ref":
            category = "ref"
            name = record.get("name", "")
            if record.get("symbolic"):
                reason, detail = "REF_SYMBOLIC_TARGET", "symbolic"
            elif name == "HEAD":
                reason, detail = "REF_HEAD", "head"
            elif name.startswith("refs/tags/"):
                reason, detail = "REF_TAG_NAMESPACE", "tag"
            elif name.startswith("refs/remotes/"):
                reason, detail = "REF_REMOTE_NAMESPACE", "remote"
            else:
                reason, detail = "REF_NAMESPACE", "branch"
        else:
            category, reason, detail = "unknown", "RECORD_KIND_UNKNOWN", str(kind)

        rows.append(
            {
                "key": record["key"],
                "kind": kind,
                "category": category,
                "reason_code": reason,
                "reason_codes": sorted(set(list(record.get("reason_codes", [])) + [reason])),
                "detail": detail,
                "oid": record.get("oid"),
                "ref": record.get("name"),
                "identity": record.get("identity"),
                "provenance": dict(record.get("provenance", {})),
            }
        )
    rows.sort(key=lambda row: row["key"])
    counts = {category: 0 for category in CATEGORIES}
    for row in rows:
        counts[row["category"]] = counts.get(row["category"], 0) + 1
    by_category = {
        category: [row["key"] for row in rows if row["category"] == category]
        for category in CATEGORIES
    }
    notes = list(inventory.get("notes", []))
    notes.append(_note("CLASSIFIED_FROM_INVENTORY", "catalog", f"{len(rows)} record(s) classified"))
    totals = dict(inventory.get("totals", {}))
    totals.update({"classified": len(rows), "categories_present": sum(1 for value in counts.values() if value)})
    return GitReport(
        version=1,
        valid=bool(inventory.get("valid", True)),
        issues=list(inventory.get("issues", [])),
        notes=notes,
        totals=totals,
        categories=rows,
        counts=counts,
        by_category=by_category,
        _inventory=inventory,
    )


# ---------------------------------------------------------------------------
# Verb 3: indexar
# ---------------------------------------------------------------------------


def index_git(value: Any) -> GitReport:
    """Build a serialisable, queryable index over an inventory or a source.

    The index is a nested mapping of plain JSON values: ``by_key``, ``by_oid``,
    ``by_ref``, ``by_category`` and ``by_source``.  OIDs index both object
    records (as the object itself) and ref records (as their target), which is
    what makes object-to-ref correlation possible without a database.
    """
    inventory = _as_inventory(value)
    classification = classify_git(inventory)
    category_by_key = {row["key"]: row["category"] for row in classification["categories"]}
    keys = sorted(record["key"] for record in inventory["catalog"])
    records: dict[str, Any] = {}
    by_oid: dict[str, list[str]] = {}
    by_ref: dict[str, list[str]] = {}
    by_category: dict[str, list[str]] = {category: [] for category in CATEGORIES}
    by_source: dict[str, list[str]] = {}

    for key in keys:
        record = next(item for item in inventory["catalog"] if item["key"] == key)
        projected = {
            "key": key,
            "kind": record.get("kind"),
            "category": category_by_key.get(key, "unknown"),
            "oid": record.get("oid"),
            "name": record.get("name"),
            "target": record.get("target"),
            "object_type": record.get("object_type"),
            "size": record.get("size"),
            "identity": record.get("identity"),
            "provenance": dict(record.get("provenance", {})),
            "reason_codes": list(record.get("reason_codes", [])),
        }
        records[key] = _jsonable(projected)
        by_category[projected["category"]].append(key)

        oid = projected.get("oid")
        if isinstance(oid, str) and oid:
            by_oid.setdefault(oid.lower(), []).append(key)
        if projected["kind"] == "ref":
            target = projected.get("target")
            if isinstance(target, str) and _HEX_RE.fullmatch(target):
                by_oid.setdefault(target.lower(), []).append(key)
            name = projected.get("name")
            if isinstance(name, str):
                by_ref.setdefault(name, []).append(key)
                if isinstance(target, str) and _HEX_RE.fullmatch(target):
                    by_ref[name].append(f"object:{target.lower()}")
        for source in sorted(set(projected["provenance"].values())):
            by_source.setdefault(source, []).append(key)

    index = {
        "version": GIT_INDEX_VERSION,
        "keys": keys,
        "by_key": {key: records[key] for key in keys},
        "by_oid": {oid: sorted(set(keys_)) for oid, keys_ in sorted(by_oid.items())},
        "by_ref": {name: sorted(set(keys_)) for name, keys_ in sorted(by_ref.items())},
        "by_category": {category: keys_ for category, keys_ in sorted(by_category.items())},
        "by_source": {source: sorted(set(keys_)) for source, keys_ in sorted(by_source.items())},
    }
    notes = list(classification.get("notes", []))
    notes.append(_note("INDEX_BUILT", "catalog", f"{len(keys)} key(s) indexed without SQL"))
    totals = dict(classification.get("totals", {}))
    totals.update(
        {
            "indexed": len(keys),
            "oid_keys": len(index["by_oid"]),
            "ref_keys": len(index["by_ref"]),
            "source_keys": len(index["by_source"]),
        }
    )
    return GitReport(
        version=GIT_INDEX_VERSION,
        valid=bool(classification.get("valid", True)),
        issues=list(classification.get("issues", [])),
        notes=notes,
        totals=totals,
        index=index,
    )


def query_git_index(
    index: Any,
    *,
    key: str | None = None,
    oid: str | None = None,
    ref: str | None = None,
    category: str | None = None,
    source: str | None = None,
) -> list[dict[str, Any]]:
    """Query an :func:`index_git` result with AND semantics.

    ``index`` may be the full report or its inner ``index`` mapping.  All
    filters are optional; with none, every indexed record is returned sorted
    by key.  No SQL is involved and the supplied index is not mutated.
    """
    if isinstance(index, GitReport) and "index" in index:
        index = index["index"]
    if not isinstance(index, Mapping) or "by_key" not in index:
        raise TypeError("index must be the result of index_git")
    by_key = index["by_key"]
    if not isinstance(by_key, Mapping):
        raise TypeError("index.by_key must be a mapping")

    selected: set[str] | None = None

    def intersect(values: Iterable[Any]) -> None:
        nonlocal selected
        found = {str(value) for value in values}
        selected = found if selected is None else selected & found

    if key is not None:
        intersect([key])
    if oid is not None:
        if not isinstance(oid, str):
            raise TypeError("oid must be a string")
        intersect(index.get("by_oid", {}).get(oid.lower(), []))
    if ref is not None:
        if not isinstance(ref, str):
            raise TypeError("ref must be a string")
        name = ref[4:] if ref.startswith("ref:") else ref
        intersect(index.get("by_ref", {}).get(name, []))
    if category is not None:
        if not isinstance(category, str):
            raise TypeError("category must be a string")
        intersect(index.get("by_category", {}).get(category, []))
    if source is not None:
        if not isinstance(source, str):
            raise TypeError("source must be a string")
        intersect(index.get("by_source", {}).get(source, []))

    keys = sorted(selected) if selected is not None else sorted(by_key)
    return [dict(by_key[name]) for name in keys if name in by_key]
