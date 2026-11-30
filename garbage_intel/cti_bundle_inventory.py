"""Offline CTI inventory, classification and index (ETAPA 004 / T003).

This module closes the *inventariar*, *classificar* and *indexar* verbs for
imported CTI objects (STIX 2.1 bundles, MISP events and OpenCTI exports) after
they have been read into the shared :mod:`garbage_intel.cti_bundle_model`
contract. It is deliberately pure and standard-library only:

* no SQL, no ``db.py`` import and no schema change anywhere in this module;
* no network, subprocess, ``eval``/``exec`` or execution of caller data;
* caller input is copied, never mutated, and every emitted list is sorted;
* only non-person fields are read, and no people/username field is emitted;
* classification is a deterministic label for review, never attribution.

The shared contract owns ``CtiBundle``, ``coerce_bundle``, ``canonical``,
``stable_id``, ``Result``, ``ValidationError`` and ``CtiLimitError``. Small,
behaviour-compatible fallbacks keep this module testable in isolation while
sibling modules are landing; they never replace the contract once it is
importable. ``cti_bundle_reader`` is optional: when present its readers are used
as a best-effort adapter for raw STIX/MISP/OpenCTI documents.

Verification: ``python3 -m unittest tests.test_cti_bundle_inventory -v``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import tempfile
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field as dc_field, fields
from pathlib import Path
from typing import Any

try:  # pragma: no cover - branch depends on staged integration timing
    from . import cti_bundle_model as _model
except ImportError:  # pragma: no cover
    _model = None

try:  # pragma: no cover - the reader is an optional adapter
    from . import cti_bundle_reader as _reader
except ImportError:  # pragma: no cover
    _reader = None


# ---------------------------------------------------------------------------
# Contract bindings (with isolated-execution fallbacks).
# ---------------------------------------------------------------------------


class _FallbackValidationError(ValueError):
    """Fallback for ``cti_bundle_model.ValidationError`` before integration."""


class _FallbackCtiLimitError(_FallbackValidationError):
    """Fallback for ``cti_bundle_model.CtiLimitError`` before integration."""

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


ValidationError = getattr(_model, "ValidationError", _FallbackValidationError)
CtiLimitError = getattr(_model, "CtiLimitError", _FallbackCtiLimitError)
if not isinstance(ValidationError, type) or not issubclass(ValidationError, Exception):
    ValidationError = _FallbackValidationError  # pragma: no cover - defensive
if not isinstance(CtiLimitError, type) or not issubclass(CtiLimitError, Exception):
    CtiLimitError = _FallbackCtiLimitError  # pragma: no cover - defensive

MAX_OBJECTS = int(getattr(_model, "MAX_OBJECTS", 20_000))
MAX_BYTES = int(getattr(_model, "MAX_BYTES", 10_485_760))
MAX_NESTING = int(getattr(_model, "MAX_NESTING", 32))
MAX_INDEX_BYTES = MAX_BYTES

_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_BUNDLE_FIELDS = ("source", "objects", "collections", "declared_digests")


def _fallback_issue(code: str, detail: str = "") -> str:
    if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        raise ValueError("code must start with a letter and contain only letters, digits and underscores")
    if not isinstance(detail, str):
        raise TypeError("detail must be a string")
    return f"{code}: {detail}" if detail else code


def _fallback_reason(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    head = text.split(":", 1)[0]
    return head if _CODE_RE.fullmatch(head) else ""


issue = getattr(_model, "issue", None) or _fallback_issue
reason = getattr(_model, "reason", None) or _fallback_reason


def _jsonable(value: Any, depth: int = 0, *, drop_person_keys: bool = False) -> Any:
    """Return a bounded JSON-ready copy.

    With ``drop_person_keys`` the filter is applied at *every* nesting level:
    an allowlisted container such as ``extensions`` or ``external_references``
    must not become a back door for ``username``/``e-mail`` aliases.
    """
    if depth > MAX_NESTING:
        _raise_limit("depth", depth, MAX_NESTING, "projection")
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, Mapping):
        return {
            str(key): _jsonable(item, depth + 1, drop_person_keys=drop_person_keys)
            for key, item in sorted(value.items(), key=lambda row: str(row[0]))
            if not (drop_person_keys and _is_person_key(key))
        }
    if isinstance(value, (set, frozenset)):
        return sorted(
            (_jsonable(item, depth + 1, drop_person_keys=drop_person_keys) for item in value),
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str),
        )
    if isinstance(value, (list, tuple)):
        return [_jsonable(item, depth + 1, drop_person_keys=drop_person_keys) for item in value]
    return str(value)


def _fallback_canonical(obj: Any) -> str:
    return json.dumps(
        _jsonable(obj), sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False, default=str,
    )


def _fallback_stable_id(obj: Any) -> str:
    return hashlib.sha256(_fallback_canonical(obj).encode("utf-8")).hexdigest()


canonical = getattr(_model, "canonical", None) or _fallback_canonical
stable_id = getattr(_model, "stable_id", None) or _fallback_stable_id
_contract_coerce = getattr(_model, "coerce_bundle", None)
_ResultBase = getattr(_model, "Result", None)
if not isinstance(_ResultBase, type):
    _ResultBase = None


def _raise_limit(kind: str, value: int, limit: int, detail: str = "") -> None:
    """Raise the shared limit error without depending on its constructor."""
    try:
        error = CtiLimitError(kind, value, limit, detail)  # type: ignore[call-arg]
    except TypeError:  # pragma: no cover - defensive against contract shape
        error = CtiLimitError(f"{kind} limit exceeded: {value} > {limit}")
    raise error


@dataclass
class _FallbackCtiBundle:
    """Minimal stand-in for the shared ``CtiBundle`` during isolation."""

    source: str | None = None
    objects: list[dict] = dc_field(default_factory=list)
    collections: dict[str, list[dict]] = dc_field(default_factory=dict)
    declared_digests: dict[str, str] = dc_field(default_factory=dict)


def _fallback_coerce_bundle(source: Any) -> Any:
    """Accept the documented in-memory/JSON/path shapes without any writes."""
    if isinstance(source, (_FallbackCtiBundle, Mapping)) or (
        _model is not None
        and hasattr(_model, "CtiBundle")
        and isinstance(source, _model.CtiBundle)
    ):
        if isinstance(source, Mapping):
            data = dict(source)
        else:
            data = {item.name: getattr(source, item.name) for item in fields(source)}
        objects = data.get("objects", [])
        collections = data.get("collections", {})
        digests = data.get("declared_digests", {})
        if not isinstance(objects, (list, tuple)) or not isinstance(collections, Mapping) or not isinstance(digests, Mapping):
            raise TypeError("objects, collections and declared_digests have invalid types")
        copied_objects = [_jsonable(item) for item in objects]
        if not all(isinstance(item, dict) for item in copied_objects):
            raise TypeError("objects must contain mappings")
        return _FallbackCtiBundle(
            source=data.get("source"),
            objects=copied_objects,
            collections={str(name): [_jsonable(item) for item in items] for name, items in sorted(collections.items(), key=lambda row: str(row[0]))},
            declared_digests={str(key): str(value) for key, value in sorted(digests.items(), key=lambda row: str(row[0]))},
        )
    if isinstance(source, (bytes, bytearray, memoryview, os.PathLike)):
        if isinstance(source, os.PathLike):
            source = os.fspath(source)
        else:
            source = bytes(source)
    if isinstance(source, str):
        raw: Any = source
        if len(source.encode("utf-8", errors="replace")) > MAX_BYTES:
            _raise_limit("bytes", len(source.encode("utf-8", errors="replace")), MAX_BYTES, "bundle JSON")
        if not Path(source).is_file():
            raw = source.encode("utf-8")
        else:
            raw = Path(source).read_bytes()
    else:
        raw = source
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_BYTES:
            _raise_limit("bytes", len(raw), MAX_BYTES, "bundle JSON")
        try:
            raw = json.loads(bytes(raw))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(issue("INVALID_JSON", "bundle JSON")) from exc
    if isinstance(raw, list):
        raw = {"objects": raw}
    if not isinstance(raw, Mapping):
        raise ValidationError(issue("NOT_OBJECT", "bundle JSON"))
    return _fallback_coerce_bundle(raw)


coerce_bundle = _contract_coerce or _fallback_coerce_bundle


def _make_index_result() -> type:
    """Build a verb result inheriting the contract ``Result`` when compatible."""

    base = _ResultBase if _ResultBase is not None else object

    def as_dict(self: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {"value": copy.deepcopy(self.value)}
        try:
            inherited = super(base, self).as_dict()  # type: ignore[misc]
        except Exception:  # pragma: no cover - defensive
            inherited = {}
        if not isinstance(inherited, dict):
            inherited = {}
        payload.update(
            {
                "valid": bool(self.valid),
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": copy.deepcopy(self.totals),
            }
        )
        for key, value in inherited.items():
            payload.setdefault(key, value)
        return payload

    def __len__(self: Any) -> int:
        if isinstance(self.value, Mapping) and isinstance(self.value.get("objects"), (list, tuple)):
            return len(self.value["objects"])
        try:
            return len(self.value)
        except TypeError:
            return 0

    def __iter__(self: Any) -> Any:
        if isinstance(self.value, Mapping) and isinstance(self.value.get("objects"), (list, tuple)):
            return iter(self.value["objects"])
        return iter(self.value) if isinstance(self.value, (list, tuple)) else iter(())

    try:

        @dataclass
        class ResultImpl(base):  # type: ignore[misc,valid-type]
            value: Any = None
            valid: bool = True
            issues: list[str] = dc_field(default_factory=list)
            notes: list[str] = dc_field(default_factory=list)
            totals: dict[str, Any] = dc_field(default_factory=dict)

    except Exception:  # pragma: no cover - defensive against contract shape

        @dataclass
        class ResultImpl:  # type: ignore[no-redef]
            value: Any = None
            valid: bool = True
            issues: list[str] = dc_field(default_factory=list)
            notes: list[str] = dc_field(default_factory=list)
            totals: dict[str, Any] = dc_field(default_factory=dict)

    ResultImpl.as_dict = as_dict  # type: ignore[attr-defined]
    ResultImpl.__len__ = __len__  # type: ignore[attr-defined]
    ResultImpl.__iter__ = __iter__  # type: ignore[attr-defined]
    ResultImpl.__doc__ = (
        "Deterministic CTI verb result derived from the shared ``Result`` "
        "contract. ``value`` carries the index document or query matches; "
        "``issues``, ``notes`` and ``totals`` mirror the contract."
    )
    return ResultImpl


IndexResult = _make_index_result()

__all__ = [
    "CtiInventory",
    "CtiLimitError",
    "CtiReport",
    "DEFAULT_QUERY_LIMIT",
    "INDEX_SCHEMA",
    "IndexResult",
    "MAX_BYTES",
    "MAX_INDEX_BYTES",
    "MAX_NESTING",
    "MAX_OBJECTS",
    "MAX_QUERY_LIMIT",
    "REASON_CODES",
    "ValidationError",
    "canonical_index_bytes",
    "classify_cti",
    "index_cti",
    "inventory_cti",
    "query_cti_index",
    "read_cti_index",
    "stable_id",
    "write_cti_index",
]

# Stable vocabulary shared by the three verbs (see docs/CTI_BUNDLE_INVENTORY.md).
REASON_CODES = (
    "INVALID_OBJECT",
    "PERSON_OBJECT_SKIPPED",
    "DUPLICATE_OBJECT_ID",
    "DUPLICATE_CONTENT",
    "OBJECT_ID_COLLISION",
    "ID_CONFLICT",
    "CONTENT_DUPLICATE_IDS",
    "EMPTY_SOURCE",
    "NO_PEOPLE_FIELDS",
    "DEDUPLICATED_BY_ID",
    "PROVENANCE_BY_FIELD",
    "STIX_TYPE_DECLARED",
    "STIX_SDO_TYPE",
    "STIX_SCO_TYPE",
    "STIX_SRO_TYPE",
    "STIX_MARKING_TYPE",
    "STIX_BUNDLE_TYPE",
    "STIX_OBSERVED_DATA_TYPE",
    "STIX_CUSTOM_TYPE",
    "STIX_REFERENCE_FIELDS",
    "STIX_PATTERN_FIELD",
    "STIX_EXTERNAL_REF",
    "MISP_EVENT_STRUCTURE",
    "MISP_ATTRIBUTE_FIELDS",
    "MISP_ATTRIBUTE_TYPE",
    "MISP_TAG_STRUCTURE",
    "MISP_GALAXY_STRUCTURE",
    "MISP_OBJECT_STRUCTURE",
    "MISP_STRUCTURE_DECLARED",
    "MISP_NORMALISED_TYPE",
    "OPENCTI_NORMALISED_TYPE",
    "OPENCTI_EXTENSION_DECLARED",
    "OPENCTI_ENTITY_TYPE",
    "OPENCTI_SOURCE_LABEL",
    "TYPE_MISSING",
    "UNRECOGNISED_TYPE",
    "SOURCE_LABEL_DECLARED",
    "CLASSIFICATION_NOT_ATTRIBUTION",
    "FIELD_INDEX_TRUNCATED",
    "QUERY_TRUNCATED",
    "QUERY_NO_MATCH",
    "INDEX_SCHEMA_INVALID",
    "INDEX_TOO_LARGE",
    "UNKNOWN_QUERY_FIELD",
    "INVALID_QUERY_VALUE",
    "INPUT_TRUNCATED",
    # Coercion and sidecar persistence also emit contract-shaped issue codes;
    # keep the vocabulary complete so downstream consumers can count them.
    "INVALID_FILE_TYPE",
    "INVALID_JSON",
    "INVALID_SOURCE",
    "NOT_OBJECT",
    "PATH_ESCAPE",
    "UNKNOWN_FIELD",
    "UNREADABLE_FILE",
)

INDEX_SCHEMA = "cti-index/v1"
INVENTORY_SCHEMA = "cti-inventory/v1"
CLASSIFICATION_SCHEMA = "cti-classification/v1"
VERSION = 1
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 1000
MAX_TEXT_CHARS = 512
MAX_FIELD_VALUES = 64
MAX_LABELS = 64
_MAX_ITEMS_OUT = 200

# Only these non-person fields are ever read from a CTI object. Custom ``x_*``
# fields are accepted unless their name carries a person marker.
_FIELD_ALLOWLIST = frozenset(
    {
        # STIX common
        "id", "type", "spec_version", "created", "modified", "created_by_ref",
        "object_marking_refs", "granular_markings", "revoked", "deprecated",
        "confidence", "lang", "labels", "external_references", "description",
        "name", "pattern", "pattern_type", "pattern_version", "valid_from",
        "valid_until", "indicator_types", "kill_chain_phases", "objective",
        "action", "resource_level", "tactic", "technique", "identity_class",
        "sector", "relationship_type", "source_ref", "target_ref",
        "start_time", "stop_time", "observed_at", "first_seen", "last_seen",
        "content", "abstract", "published", "report_types", "opinion",
        "rating", "sighting_of_ref", "where_sighted_refs", "count",
        "definition_type", "definition", "tlp", "object_refs", "value",
        "values", "hashes", "size", "mime_type", "filename", "paths",
        "extensions", "ipv4", "ipv6", "domain", "url", "protocol", "port",
        "bytes", "binary_ref", "parent_ref", "child_refs", "resolved_refs",
        "marking_ref", "service", "destination_ref", "source_port",
        "destination_port", "protocols", "x509", "parent_directory_ref",
        # MISP
        "uuid", "event_id", "category", "to_ids", "distribution",
        "threat_level_id", "analysis", "date", "info", "Attribute",
        "attributes", "Tag", "tags", "Galaxy", "galaxy", "Object", "objects",
        "comment", "value1", "value2", "timestamp", "sharing_group_id",
        "extends_uuid", "disable_correlation", "deleted", "flags", "org",
        # OpenCTI
        "standard_id", "x_opencti_id", "x_opencti_type", "x_opencti_score",
        "x_opencti_labels", "x_opencti_created_by_ref", "x_opencti_graph_data",
        "x_opencti_workflow_id", "x_opencti_stix_ids", "x_opencti_modified_at",
        "x_opencti_additional_names", "x_opencti_aliases", "x_opencti_reliability",
        "x_opencti_description", "x_opencti_external_references",
        "x_opencti_defensive_coverage", "objectOrganization", "objectLabel",
        "objectMarking", "entity_type", "entity_id", "observable",
        # Shared model / provenance
        "source", "origin", "provenance", "collection", "digest", "sha256",
        "md5", "sha1", "stable_id", "rule", "signature",
        "attribute_type", "event_uuid", "format", "source_label",
        "collection_name", "object_path", "path",
    }
)

_PERSON_MARKERS = (
    "username", "user_id", "full_name", "first_name", "last_name", "email",
    "phone", "mobile", "password", "passport", "credential", "ssn",
    "birthdate", "contact_information", "contact_info", "account_login",
    "national_id", "social_security", "surname", "given_name", "login",
)
_PERSON_KEYS = frozenset(
    {"user", "person", "profile", "owner", "author", "creator", "updater", "account", "individual"}
)
_PERSON_TYPES = frozenset(
    {"person", "user-account", "user", "profile", "individual", "identity-individual"}
)
# Identity declarations are excluded from the *content* digest so the same
# record under two declared ids is still recognised as one content.
_IDENTITY_FIELDS = frozenset({"id", "uuid", "standard_id", "stable_id", "x_opencti_id"})

STIX_SDO_TYPES = frozenset(
    {
        "indicator", "malware", "malware-analysis", "threat-actor", "campaign",
        "incident", "intrusion-set", "attack-pattern", "course-of-action",
        "tool", "vulnerability", "report", "identity", "grouping", "note",
        "opinion", "sighting", "language-content", "x-mitre-tactic",
    }
)
STIX_SCO_TYPES = frozenset(
    {
        "ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr",
        "email-message", "file", "directory", "mutex", "process", "software",
        "network-traffic", "artifact", "autonomous-system", "x509-certificate",
        "windows-registry-key", "windows-process", "windows-file-system",
    }
)
STIX_SRO_TYPES = frozenset({"relationship", "sighting"})
MISP_ATTRIBUTE_TYPES = frozenset(
    {
        "ip-dst", "ip-src", "domain", "domain|ip", "url", "email", "email-src",
        "email-dst", "md5", "sha1", "sha256", "sha512", "filename",
        "filename|md5", "filename|sha1", "filename|sha256", "ssdeep", "tlsh",
        "reg-key", "mutex", "user-agent", "http-method", "ja3", "ja3s", "x509",
        "text", "other", "phone-number", "ip-dst|port", "ip-src|port", "uri",
    }
)
MISP_STRUCTURE_KEYS = ("Event", "Attribute", "attributes", "Tag", "Galaxy", "Object")
_OPENCTI_MARKER = re.compile(r"^x_opencti_", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Small deterministic helpers.
# ---------------------------------------------------------------------------


def _safe_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "")
    return text[:limit]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _canonical_text(value: Any) -> str:
    try:
        return canonical(_jsonable(value))
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _stable_value(obj: Any, fallback: Any) -> str:
    try:
        return str(stable_id(obj))
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return _digest(_canonical_text(fallback))


_SEPARATOR_RE = re.compile(r"[^a-z0-9]+")


def _is_person_key(key: Any) -> bool:
    """Detect person fields, including aliased separators and camelCase.

    ``e-mail``/``e_mail``, ``user_name``, ``firstName`` and ``birth_date`` are
    all person aliases. Comparing only a hyphen-to-underscore form misses them
    (``e-mail`` became ``e_mail``, which no marker matches), so both a compact
    alphanumeric form and the individual tokens are checked.
    """
    text = str(key).lower()
    compact = _SEPARATOR_RE.sub("", text)
    tokens = tuple(token for token in _SEPARATOR_RE.split(text) if token)
    candidates = {compact, *tokens}
    for marker in _PERSON_MARKERS:
        needle = _SEPARATOR_RE.sub("", marker.lower())
        if any(needle in candidate for candidate in candidates):
            return True
    for person_key in _PERSON_KEYS:
        if any(person_key in candidate for candidate in candidates):
            return True
    return False


def _is_person_object(record: Mapping[str, Any]) -> bool:
    declared = _safe_text(_first(record, ("type", "entity_type", "data_type")), 120).lower()
    if declared in _PERSON_TYPES:
        return True
    if declared == "identity" and _safe_text(record.get("identity_class"), 120).lower() in ("individual", "person"):
        return True
    return False


def _first(record: Mapping[str, Any], keys: tuple[str, ...]) -> Any | None:
    for key in keys:
        value = record.get(key)
        if value is not None and value != "":
            return value
    return None


def _limit_list(items: list[Any]) -> list[Any]:
    return sorted(items, key=lambda item: str(item))[:_MAX_ITEMS_OUT]


def _dedupe_sorted(items: list[Any]) -> list[Any]:
    return sorted({str(item) for item in items})


# ---------------------------------------------------------------------------
# Result surfaces (dict subclasses with the shared Result vocabulary).
# ---------------------------------------------------------------------------


class _ResultMapping(dict):
    """JSON-ready mapping with attribute access and ``as_dict``/``to_result``."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def as_dict(self) -> dict[str, Any]:
        public = {key: value for key, value in self.items() if not str(key).startswith("_")}
        return json.loads(json.dumps(public, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str))

    def to_result(self) -> Any:
        if _ResultBase is None:
            return self
        try:
            return _ResultBase(
                valid=bool(self.get("valid", True)),
                issues=list(self.get("issues", [])),
                notes=list(self.get("notes", [])),
                totals=dict(self.get("totals", {})),
            )
        except (TypeError, ValueError):  # pragma: no cover - defensive
            return self


class CtiInventory(_ResultMapping):
    """Stable, deduplicated catalogue with per-field provenance."""


class CtiReport(_ResultMapping):
    """Deterministic classification report with reason codes."""


# ---------------------------------------------------------------------------
# Coercion into the shared bundle contract.
# ---------------------------------------------------------------------------


def _bundle_from_mapping(data: Mapping[str, Any]) -> Any:
    """Extract only the four contract fields from a mapping or result wrapper."""
    selected = {key: data[key] for key in _BUNDLE_FIELDS if key in data}
    if not selected and data:
        return None
    return coerce_bundle(selected)


def _reader_adapter(source: Any, depth: int) -> Any | None:
    """Best-effort conversion of a raw export through the optional reader."""
    if _reader is None or depth > 3 or not isinstance(source, Mapping):
        return None
    lower = {str(key).lower(): value for key, value in source.items()}
    parse = None
    if "event" in lower:
        parse = getattr(_reader, "read_misp_export", None)
    elif lower.get("type") == "bundle" or "objects" in lower:
        parse = getattr(_reader, "read_stix_bundle", None)
    elif any(key in lower for key in ("entities", "container", "x_opencti_id")):
        parse = getattr(_reader, "read_opencti_export", None)
    if parse is None:
        return None
    try:
        parsed = parse(source)
    except Exception:  # pragma: no cover - adapter must never weaken the verb
        return None
    if parsed is None:
        return None
    if hasattr(parsed, "value") and not hasattr(parsed, "objects"):
        parsed = parsed.value
    if isinstance(parsed, Mapping):
        return _bundle_from_mapping(parsed)
    return parsed


def _path_sort(text: Any) -> tuple[tuple[int, Any], ...]:
    """Sort reader JSON paths by their natural (segment, index) order."""
    parts = re.findall(r"\d+|\D+", str(text))
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in parts)


def _reader_result_data(source: Any) -> dict[str, Any] | None:
    """Unwrap ``cti_bundle_reader.BundleReadResult`` into shared-model data.

    The reader keeps field provenance keyed by object path. It is injected into
    a copy of each object (never the caller's object) so the inventory can keep
    it per field; positional tokens are normalised before emission.
    """
    if isinstance(source, (Mapping, str, bytes, bytearray, memoryview, os.PathLike)):
        return None
    if not hasattr(source, "objects") or not hasattr(source, "provenance"):
        return None
    if not hasattr(source, "__dataclass_fields__"):
        return None
    data = {item.name: getattr(source, item.name) for item in fields(source)}
    objects = data.get("objects") or []
    collections = data.get("collections") or {}
    digests = data.get("declared_digests") or {}
    provenance = data.get("provenance") or {}
    if not isinstance(provenance, Mapping):
        provenance = {}
    items: list[tuple[dict[str, Any], str | None]] = []
    for obj in objects:
        if isinstance(obj, Mapping):
            items.append((dict(obj), None))
    for name in sorted(collections, key=str):
        for obj in collections[name]:
            if isinstance(obj, Mapping):
                items.append((dict(obj), str(name)))
    keys = sorted(provenance, key=_path_sort)
    if len(keys) == len(items):
        for (obj, _), key in zip(items, keys):
            declarations = provenance[key]
            if isinstance(declarations, Mapping):
                obj["provenance"] = {
                    str(name): _stable_provenance_text(value)
                    for name, value in sorted(declarations.items(), key=lambda row: str(row[0]))
                }
    label = data.get("source_label") or data.get("source") or data.get("format")
    bundle = coerce_bundle({
        "source": str(label) if label is not None else None,
        "objects": [obj for obj, collection in items if collection is None],
        "collections": {
            name: [obj for obj, coll in items if coll == name]
            for name in sorted({coll for _, coll in items if coll is not None})
        },
        "declared_digests": {str(key): str(value) for key, value in sorted(digests.items(), key=lambda row: str(row[0]))},
    })
    return {
        "bundle": bundle,
        "items": items,
        "issues": [str(item) for item in data.get("issues", [])],
        "notes": [str(item) for item in data.get("notes", [])],
    }


def _coerce_source(source: Any, depth: int = 0) -> Any:
    """Coerce any documented input (or a result wrapper) into a CtiBundle."""
    if depth > 3:  # pragma: no cover - defensive against recursive wrappers
        raise ValidationError(issue("INVALID_SOURCE", "wrapper is too deeply nested"))
    reader_data = _reader_result_data(source)
    if reader_data is not None:
        return reader_data["bundle"]
    if hasattr(source, "value") and not hasattr(source, "objects") and not isinstance(source, Mapping):
        source = source.value
    if isinstance(source, Mapping):
        bundle = _bundle_from_mapping(source)
        if bundle is not None:
            return bundle
        adapted = _reader_adapter(source, depth)
        if adapted is not None:
            return _coerce_source(adapted, depth + 1)
        raise ValidationError(issue("UNKNOWN_FIELD", "no CTI bundle fields declared"))
    if isinstance(source, (str, bytes, bytearray, memoryview)):
        raw: Any
        if isinstance(source, str):
            try:
                is_file = Path(source).is_file()
            except (OSError, ValueError):
                is_file = False
            if is_file:
                return coerce_bundle(source)
            raw = source.encode("utf-8")
        else:
            raw = bytes(source)
        if len(raw) > MAX_BYTES:
            _raise_limit("bytes", len(raw), MAX_BYTES, "CTI source")
        try:
            parsed = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            try:
                return coerce_bundle(source)
            except (ValidationError, TypeError):
                raise ValidationError(issue("INVALID_JSON", "CTI source")) from exc
        return _coerce_source(parsed, depth + 1)
    return coerce_bundle(source)


def _records(source: Any) -> tuple[Any, list[tuple[Mapping[str, Any], str | None]], list[str], list[str]]:
    """Return ``(bundle, records, issues, notes)`` for a coercible bundle."""
    issues: list[str] = []
    notes: list[str] = []
    reader_data = _reader_result_data(source)
    if reader_data is not None:
        bundle = reader_data["bundle"]
        items = reader_data["items"]
        issues.extend(reader_data["issues"])
        notes.extend(reader_data["notes"])
        if not items:
            notes.append(issue("EMPTY_SOURCE", "bundle declared no objects"))
        return bundle, items, issues, notes
    bundle = _coerce_source(source)
    items: list[tuple[Mapping[str, Any], str | None]] = []
    collections = getattr(bundle, "collections", {}) or {}
    for name in sorted(collections, key=str):
        for obj in collections[name]:
            items.append((obj, str(name)))
    for obj in getattr(bundle, "objects", []) or []:
        items.append((obj, None))
    if not items:
        notes.append(issue("EMPTY_SOURCE", "bundle declared no objects"))
    return bundle, items, issues, notes


def _catalog_entries(source: Any) -> list[dict[str, Any]] | None:
    """Return ready catalogue entries when ``source`` is a derived report.

    This keeps the three verbs composable: an inventory, classification or
    index already produced by this module can be handed to any of them again
    without re-reading raw object fields through an allowlist a second time.
    """
    if isinstance(source, IndexResult):
        source = source.value
    if not isinstance(source, Mapping):
        return None
    schema = str(source.get("schema", ""))
    if schema == INVENTORY_SCHEMA or "catalog" in source:
        entries = source.get("catalog")
        if isinstance(entries, (list, tuple)):
            return [dict(entry) for entry in entries if isinstance(entry, Mapping)]
    if schema == CLASSIFICATION_SCHEMA or "classification" in source:
        entries = source.get("classification")
        if isinstance(entries, (list, tuple)):
            return [_catalog_from_classification(entry) for entry in entries if isinstance(entry, Mapping)]
    if schema.startswith(INDEX_SCHEMA) or "by_object_type" in source:
        entries = source.get("objects")
        if isinstance(entries, (list, tuple)):
            return [_catalog_from_index(entry) for entry in entries if isinstance(entry, Mapping)]
    return None


def _catalog_from_classification(entry: Mapping[str, Any]) -> dict[str, Any]:
    fields = entry.get("fields")
    return {
        "entry_id": _safe_text(entry.get("object_id"), 240),
        "object_id": _safe_text(entry.get("object_id"), 240),
        "declared_id": None,
        "declared_type": _safe_text(entry.get("declared_type"), 120),
        "stable_id": _safe_text(entry.get("stable_id"), 120),
        "digest": _safe_text(entry.get("digest"), 120),
        "fields": dict(fields) if isinstance(fields, Mapping) else {},
        "field_provenance": {},
        "provenance": [str(item) for item in entry.get("provenance", [])],
        "collections": [],
        "stable_ids": [],
        "digests": [],
        "occurrences": 1,
        "reason_codes": [str(item) for item in entry.get("reason_codes", [])],
        "identity": _digest(_canonical_text(entry.get("object_id"))),
    }


def _catalog_from_index(entry: Mapping[str, Any]) -> dict[str, Any]:
    fields = entry.get("fields")
    return {
        "entry_id": _safe_text(entry.get("object_id"), 240),
        "object_id": _safe_text(entry.get("object_id"), 240),
        "declared_id": None,
        "declared_type": _safe_text(entry.get("declared_type"), 120),
        "stable_id": _safe_text(entry.get("stable_id"), 120),
        "digest": _safe_text(entry.get("digest"), 120),
        "fields": dict(fields) if isinstance(fields, Mapping) else {},
        "field_provenance": {},
        "provenance": [str(item) for item in entry.get("provenance", [])],
        "collections": [str(item) for item in entry.get("collections", [])],
        "stable_ids": [],
        "digests": [],
        "occurrences": 1,
        "reason_codes": [str(item) for item in entry.get("reason_codes", [])],
        "identity": _digest(_canonical_text(entry.get("object_id"))),
    }


# ---------------------------------------------------------------------------
# Projection: allowlisted fields, per-field provenance and stable identity.
# ---------------------------------------------------------------------------


def _provenance_labels(
    record: Mapping[str, Any], collection: str | None, bundle_source: str | None
) -> list[str]:
    labels: list[str] = []
    for key in ("source", "origin", "provenance", "provenance_system", "x_opencti_source"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            labels.append(f"{key}:{_safe_text(value.strip(), 120)}")
        elif isinstance(value, Mapping):
            for inner in ("source", "system", "origin", "format", "name"):
                item = value.get(inner)
                if isinstance(item, str) and item.strip():
                    labels.append(f"{key}.{inner}:{_safe_text(item.strip(), 120)}")
    if collection is not None:
        labels.append(f"collection:{_safe_text(collection, 120)}")
    if isinstance(bundle_source, str) and bundle_source.strip():
        labels.append(f"bundle:{_safe_text(bundle_source.strip(), 120)}")
    return _dedupe_sorted(labels)[:MAX_LABELS] or ["undeclared"]


def _stable_provenance_text(value: Any) -> str:
    """Remove positional tokens so provenance stays stable across input order.

    Readers attach JSON paths such as ``$.objects[3].type``; retaining the index
    would make the catalogue depend on the order of the operator-supplied
    export. Positions are replaced by ``*`` and the declaration is bounded.
    """
    text = _safe_text(value, 120).strip()
    text = re.sub(r"\[\d+\]", "[*]", text)
    text = re.sub(r"(?<=\.)\d+", "*", text)
    return text


def _declared_field_provenance(record: Mapping[str, Any], field_name: str) -> list[str]:
    declared = record.get("provenance")
    if not isinstance(declared, Mapping):
        return []
    value = declared.get(field_name)
    if isinstance(value, str) and value.strip():
        return [f"declared:{_stable_provenance_text(value)}"]
    if isinstance(value, Mapping):
        return [
            f"declared.{_stable_provenance_text(key)}:{_stable_provenance_text(item)}"
            for key, item in sorted(value.items(), key=lambda row: str(row[0]))
            if isinstance(item, (str, int, float)) and not isinstance(item, bool)
            and not _is_person_key(key)
        ][:MAX_LABELS]
    return []


def _project_record(
    record: Any,
    collection: str | None,
    bundle_source: str | None,
    issues: list[str],
    notes: list[str],
) -> dict[str, Any] | None:
    if not isinstance(record, Mapping):
        issues.append(issue("INVALID_OBJECT", "non-mapping CTI record skipped"))
        return None
    if _is_person_object(record):
        notes.append(issue("PERSON_OBJECT_SKIPPED", "person/account object excluded"))
        return None

    fields: dict[str, Any] = {}
    for key, value in sorted(record.items(), key=lambda row: str(row[0])):
        name = str(key)
        if _is_person_key(name):
            continue
        if name not in _FIELD_ALLOWLIST and not _OPENCTI_MARKER.match(name):
            continue
        safe = _jsonable(value, drop_person_keys=True)
        if name == "provenance":
            if isinstance(safe, dict):
                safe = {
                    str(key): _stable_provenance_text(item) if isinstance(item, str) else item
                    for key, item in sorted(safe.items(), key=lambda row: str(row[0]))
                }
            elif isinstance(safe, str):
                safe = _stable_provenance_text(safe)
        text = _canonical_text(safe)
        if len(text) > MAX_BYTES:  # pragma: no cover - defensive, model bounds first
            _raise_limit("bytes", len(text), MAX_BYTES, "CTI field")
        fields[name] = safe

    labels = _provenance_labels(record, collection, bundle_source)
    field_provenance = {
        name: _dedupe_sorted(labels + _declared_field_provenance(record, name))
        for name in sorted(fields)
    }
    content_digest = _digest(_canonical_text({
        name: value for name, value in fields.items() if name not in _IDENTITY_FIELDS
    }))
    digest = _digest(_canonical_text(fields))
    declared_id = _first(record, ("id", "standard_id", "stable_id", "uuid", "x_opencti_id"))
    declared_type = _first(record, ("type", "entity_type", "data_type", "category"))
    # An id made only of stripped characters (e.g. NUL bytes) must not become
    # an empty object_id: treat it exactly like an undeclared id.
    safe_declared_id = _safe_text(declared_id, 240) if declared_id is not None else ""
    return {
        "object_id": safe_declared_id or digest,
        "declared_id": safe_declared_id or None,
        "stable_id": _stable_value(record, fields),
        "digest": digest,
        "content_digest": content_digest,
        "declared_type": _safe_text(declared_type, 120) if declared_type is not None else "",
        "fields": fields,
        "field_provenance": field_provenance,
        "provenance": labels,
        "collection": _safe_text(collection, 120) if collection is not None else None,
        "occurrences": 1,
    }


# ---------------------------------------------------------------------------
# Verb: inventariar.
# ---------------------------------------------------------------------------


def inventory_cti(source: Any) -> CtiInventory:
    """Build a stable, deduplicated catalogue with per-field provenance.

    ``source`` is any input accepted by ``cti_bundle_model.coerce_bundle`` (a
    ``CtiBundle``, a mapping, JSON text/bytes or a read-only path), optionally
    wrapped in a result-like object. An existing inventory/index report can also
    be passed to rebuild the catalogue from its entries. Input is never mutated
    and two logically identical bundles in different orders emit identical
    ``as_dict()`` output.
    """
    if isinstance(source, IndexResult):
        source = source.value
    derived = _catalog_entries(source)
    if derived is not None:
        entries = sorted(derived, key=lambda row: str(row.get("object_id", "")))
        if len(entries) > MAX_OBJECTS:
            _raise_limit("objects", len(entries), MAX_OBJECTS, "cti inventory")
        issues = _dedupe_sorted([str(item) for item in source.get("issues", [])] if isinstance(source, Mapping) else [])
        notes: list[str] = []
        notes = _dedupe_sorted([
            issue("NO_PEOPLE_FIELDS", "only non-person CTI fields are read and emitted"),
            issue("DEDUPLICATED_BY_ID", "identity uses declared ids, or content digests when no id is declared"),
            issue("PROVENANCE_BY_FIELD", "each field keeps the source labels that declared it"),
        ])
        return CtiInventory(
            version=VERSION, schema=INVENTORY_SCHEMA, valid=not issues,
            issues=issues, notes=notes,
            totals={"objects_in": len(entries), "objects_out": len(entries),
                    "collections": 0, "duplicates": 0, "id_conflicts": 0,
                    "skipped": 0, "issues": len(issues), "notes": len(notes)},
            catalog=entries,
            by_id={str(row["object_id"]): row for row in entries},
            by_type={
                key: sorted(str(row["object_id"]) for row in entries
                            if (row.get("declared_type") or "unknown") == key)
                for key in sorted({(row.get("declared_type") or "unknown") for row in entries})
            },
            duplicates=[], value=entries,
        )

    bundle, items, issues, notes = _records(source)
    bundle_source = getattr(bundle, "source", None)
    projections = [
        projected
        for record, collection in items
        if (projected := _project_record(record, collection, bundle_source, issues, notes)) is not None
    ]

    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in projections:
        key = ("id", row["declared_id"]) if row["declared_id"] else ("content", row["content_digest"])
        groups[key].append(row)

    entries: list[dict[str, Any]] = []
    by_digest: dict[str, set[str]] = defaultdict(set)
    used_ids: set[str] = set()
    for key in sorted(groups, key=lambda row: (row[0], row[1])):
        members = sorted(
            groups[key],
            key=lambda row: (row["content_digest"], row["digest"], row["stable_id"]),
        )
        representative = members[0]
        declared_object_id = representative["object_id"]
        object_id = declared_object_id
        if object_id in used_ids:
            # A declared id may equal the content digest of an id-less object.
            # Without a deterministic tie-break the two groups share one
            # object_id, silently losing an entry from ``by_id`` and doubling
            # query hits. Disambiguate with a hash of the *group key*, never
            # with the input position.
            discriminator = _digest(_canonical_text({"kind": key[0], "id": key[1]}))[:16]
            object_id = f"{declared_object_id}#{discriminator}"
            while object_id in used_ids:
                discriminator = _digest(discriminator)[:16]
                object_id = f"{declared_object_id}#{discriminator}"
        used_ids.add(object_id)
        reason_codes: set[str] = set()
        if object_id != declared_object_id:
            reason_codes.add("OBJECT_ID_COLLISION")
            issues.append(issue("OBJECT_ID_COLLISION", f"{declared_object_id} -> {object_id}"))
        if len(members) > 1:
            if key[0] == "id":
                reason_codes.add("DUPLICATE_OBJECT_ID")
                issues.append(issue("DUPLICATE_OBJECT_ID", object_id))
            else:
                reason_codes.add("DUPLICATE_CONTENT")
                issues.append(issue("DUPLICATE_CONTENT", representative["content_digest"][:16]))
        digests = _dedupe_sorted([row["digest"] for row in members])
        if len(digests) > 1:
            reason_codes.add("ID_CONFLICT")
            issues.append(issue("ID_CONFLICT", object_id))

        provenance: set[str] = set()
        field_provenance: dict[str, set[str]] = defaultdict(set)
        collections: set[str] = set()
        stable_ids: set[str] = set()
        for row in members:
            provenance.update(row["provenance"])
            for name, labels in row["field_provenance"].items():
                field_provenance[name].update(labels)
            if row["collection"]:
                collections.add(row["collection"])
            stable_ids.add(row["stable_id"])
            by_digest[row["content_digest"]].add(object_id)

        entry = {
            "entry_id": object_id,
            "object_id": object_id,
            "declared_id": representative["declared_id"],
            "declared_type": representative["declared_type"],
            "stable_id": representative["stable_id"],
            "digest": representative["digest"],
            "content_digest": representative["content_digest"],
            "fields": representative["fields"],
            "provenance": _dedupe_sorted(provenance)[:MAX_LABELS],
            "field_provenance": {name: _dedupe_sorted(labels)[:MAX_LABELS] for name, labels in sorted(field_provenance.items())},
            "collections": _dedupe_sorted(collections),
            "stable_ids": _dedupe_sorted(stable_ids),
            "digests": digests,
            "occurrences": len(members),
            "reason_codes": _dedupe_sorted(reason_codes),
        }
        entry["identity"] = _digest(_canonical_text({
            "object_id": object_id, "stable_id": representative["stable_id"],
            "content_digest": representative["content_digest"],
            "fields": representative["fields"],
        }))
        entries.append(entry)

    for content_digest, ids in sorted(by_digest.items()):
        ids = _dedupe_sorted(ids)
        if len(ids) > 1:
            issues.append(issue("CONTENT_DUPLICATE_IDS", f"{content_digest[:16]}: {', '.join(ids[:8])}"))

    entries.sort(key=lambda row: row["object_id"])
    issues = _dedupe_sorted(issues)
    notes = _dedupe_sorted(notes)
    notes.extend([
        issue("NO_PEOPLE_FIELDS", "only non-person CTI fields are read and emitted"),
        issue("DEDUPLICATED_BY_ID", "identity uses declared ids, or content digests when no id is declared"),
        issue("PROVENANCE_BY_FIELD", "each field keeps the source labels that declared it"),
    ])
    notes = _dedupe_sorted(notes)

    by_id = {row["object_id"]: row for row in entries}
    by_type: dict[str, list[str]] = defaultdict(list)
    for row in entries:
        by_type[row["declared_type"] or "unknown"].append(row["object_id"])
    totals = {
        "objects_in": len(items),
        "objects_out": len(entries),
        "collections": len(getattr(bundle, "collections", {}) or {}),
        "duplicates": sum(max(0, row["occurrences"] - 1) for row in entries),
        "id_conflicts": sum(1 for row in entries if "ID_CONFLICT" in row["reason_codes"]),
        "skipped": len(items) - len(projections),
        "issues": len(issues),
        "notes": len(notes),
    }
    return CtiInventory(
        version=VERSION,
        schema=INVENTORY_SCHEMA,
        valid=not issues,
        issues=issues,
        notes=notes,
        totals=totals,
        catalog=entries,
        by_id=by_id,
        by_type={key: sorted(value) for key, value in sorted(by_type.items())},
        duplicates=[
            {"object_id": row["object_id"], "occurrences": row["occurrences"]}
            for row in entries if row["occurrences"] > 1
        ],
        value=entries,
    )


catalog_cti = inventory_cti


# ---------------------------------------------------------------------------
# Verb: classificar.
# ---------------------------------------------------------------------------


def classify_one( record: Mapping[str, Any], provenance: list[str] | None = None) -> dict[str, Any]:
    """Assign one deterministic STIX/MISP/OpenCTI label to a CTI record.

    The decision uses only declared field names and declared type strings. It
    never inspects values for meaning, never attributes an actor and never reads
    a person field; the result is a lead for human review.
    """
    fields = record.get("fields") if isinstance(record.get("fields"), Mapping) else record
    if not isinstance(fields, Mapping):
        raise ValidationError(issue("INVALID_OBJECT", "classification needs a CTI record"))
    declared = _safe_text(_first(fields, ("type", "entity_type", "data_type", "category")), 120)
    lowered = declared.lower()
    codes: set[str] = set()
    evidence: set[str] = set()
    family = "unknown"
    object_type = "unknown"

    opencti_fields = [name for name in fields if _OPENCTI_MARKER.match(str(name))]
    if lowered.startswith("opencti-"):
        family = "opencti"
        object_type = lowered
        codes.update({"OPENCTI_NORMALISED_TYPE", "CLASSIFICATION_NOT_ATTRIBUTION"})
        evidence.add("type")
    elif lowered.startswith("misp-"):
        family = "misp"
        object_type = lowered
        codes.add("MISP_NORMALISED_TYPE")
        evidence.add("type")
        if lowered == "misp-attribute" and "attribute_type" in fields:
            codes.add("MISP_ATTRIBUTE_TYPE")
            evidence.add("attribute_type")
    elif opencti_fields or "standard_id" in fields:
        family = "opencti"
        object_type = f"opencti:{lowered or 'entity'}"
        codes.update({"OPENCTI_EXTENSION_DECLARED", "OPENCTI_ENTITY_TYPE" if "entity_type" in fields else "CLASSIFICATION_NOT_ATTRIBUTION"})
        evidence.update(sorted(str(name) for name in opencti_fields) + ["standard_id"] if "standard_id" in fields else sorted(str(name) for name in opencti_fields))
    elif any(name in fields for name in MISP_STRUCTURE_KEYS):
        family = "misp"
        for name, code, label in (
            ("Event", "MISP_EVENT_STRUCTURE", "misp-event"),
            ("Tag", "MISP_TAG_STRUCTURE", "misp-tag"),
            ("Galaxy", "MISP_GALAXY_STRUCTURE", "misp-galaxy"),
            ("Object", "MISP_OBJECT_STRUCTURE", "misp-object"),
        ):
            if name in fields:
                codes.add(code)
                evidence.add(name)
                object_type = label
                break
        if object_type == "unknown":
            object_type = "misp-entity"
            codes.add("MISP_STRUCTURE_DECLARED")
    elif lowered in MISP_ATTRIBUTE_TYPES or ("event_id" in fields and ("value" in fields or "category" in fields)):
        family = "misp"
        object_type = "misp-attribute"
        codes.add("MISP_ATTRIBUTE_FIELDS")
        evidence.update(name for name in ("event_id", "category", "value") if name in fields)
        if lowered in MISP_ATTRIBUTE_TYPES:
            codes.add("MISP_ATTRIBUTE_TYPE")
            evidence.add("type")
    elif declared:
        family = "stix"
        object_type = lowered
        codes.add("STIX_TYPE_DECLARED")
        evidence.add("type")
        if lowered in STIX_SCO_TYPES:
            codes.add("STIX_SCO_TYPE")
        elif lowered in STIX_SRO_TYPES:
            codes.add("STIX_SRO_TYPE")
        elif lowered == "marking-definition":
            codes.add("STIX_MARKING_TYPE")
        elif lowered == "bundle":
            codes.add("STIX_BUNDLE_TYPE")
        elif lowered == "observed-data":
            codes.add("STIX_OBSERVED_DATA_TYPE")
        elif lowered.startswith("x-"):
            codes.add("STIX_CUSTOM_TYPE")
        else:
            codes.add("STIX_SDO_TYPE")
        for name, code in (
            ("source_ref", "STIX_REFERENCE_FIELDS"),
            ("target_ref", "STIX_REFERENCE_FIELDS"),
            ("pattern", "STIX_PATTERN_FIELD"),
            ("external_references", "STIX_EXTERNAL_REF"),
        ):
            if name in fields:
                codes.add(code)
                evidence.add(name)
    else:
        codes.add("TYPE_MISSING")
        source_labels = [str(label).lower() for label in (provenance or [])]
        for candidate in ("opencti", "misp", "stix"):
            if any(candidate in label for label in source_labels):
                family = candidate
                object_type = f"{candidate}:unknown"
                codes.add({"opencti": "OPENCTI_SOURCE_LABEL", "misp": "SOURCE_LABEL_DECLARED", "stix": "SOURCE_LABEL_DECLARED"}[candidate])
                break
        else:
            codes.add("UNRECOGNISED_TYPE")
    codes.add("CLASSIFICATION_NOT_ATTRIBUTION")
    carried = record.get("fields")
    return {
        "object_id": _safe_text(_first(record, ("object_id", "id", "stable_id")), 240),
        "declared_type": declared,
        "family": family,
        "object_type": object_type,
        "reason_codes": _dedupe_sorted(codes),
        "evidence": _dedupe_sorted(evidence),
        "provenance": _dedupe_sorted(provenance or [])[:MAX_LABELS],
        "fields": {
            str(name): _jsonable(value, drop_person_keys=True)
            for name, value in sorted(carried.items(), key=lambda pair: str(pair[0]))
            if isinstance(carried, Mapping) and not _is_person_key(name)
        } if isinstance(carried, Mapping) else {},
        "digest": _safe_text(record.get("digest"), 120) if record.get("digest") is not None else "",
        "stable_id": _safe_text(record.get("stable_id"), 120) if record.get("stable_id") is not None else "",
    }


def classify_cti(source: Any) -> CtiReport:
    """Assign deterministic STIX/MISP/OpenCTI types with reason codes."""
    inventory = source if isinstance(source, CtiInventory) else inventory_cti(source)
    entries = [
        classify_one(row, row.get("provenance", []))
        for row in inventory.get("catalog", [])
    ]
    entries.sort(key=lambda row: (row["object_id"], row["object_type"]))
    by_family: dict[str, list[str]] = defaultdict(list)
    by_type: dict[str, list[str]] = defaultdict(list)
    by_id: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = defaultdict(int)
    for row in entries:
        by_family[row["family"]].append(row["object_id"])
        by_type[row["object_type"]].append(row["object_id"])
        by_id[row["object_id"]] = row
        for code in row["reason_codes"]:
            counts[code] += 1
    issues = _dedupe_sorted(list(inventory.get("issues", [])))
    notes = _dedupe_sorted(list(inventory.get("notes", [])) + [issue("CLASSIFICATION_NOT_ATTRIBUTION", "declared types only; no cause, authorship or intent")])
    return CtiReport(
        version=VERSION,
        schema=CLASSIFICATION_SCHEMA,
        valid=not issues,
        issues=issues,
        notes=notes,
        totals={
            "objects": len(entries),
            "by_family": {key: len(value) for key, value in sorted(by_family.items())},
            "issues": len(issues),
            "notes": len(notes),
        },
        classification=entries,
        classes=entries,
        by_family={key: sorted(value) for key, value in sorted(by_family.items())},
        by_type={key: sorted(value) for key, value in sorted(by_type.items())},
        by_id=by_id,
        reason_codes={key: counts[key] for key in sorted(counts)},
        value=entries,
    )


# ---------------------------------------------------------------------------
# Verb: indexar (pure JSON sidecar; no SQL and no schema change).
# ---------------------------------------------------------------------------


def _index_entry(row: Mapping[str, Any]) -> dict[str, Any]:
    classification = classify_one(row, row.get("provenance", []))
    raw_fields = row.get("fields", {})
    fields = {
        str(name): _jsonable(value, drop_person_keys=True)
        for name, value in sorted(raw_fields.items(), key=lambda pair: str(pair[0]))
        if not _is_person_key(name)
    }
    return {
        "object_id": row["object_id"],
        "stable_id": row.get("stable_id", ""),
        "digest": row.get("digest", ""),
        "declared_type": row.get("declared_type", ""),
        "family": classification["family"],
        "object_type": classification["object_type"],
        "reason_codes": classification["reason_codes"],
        "provenance": row.get("provenance", []),
        "collections": row.get("collections", []),
        "occurrences": int(row.get("occurrences", 1)),
        "fields": fields,
    }


def _document_without_digest(document: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in document.items() if key != "digest"}


def index_cti(source: Any) -> IndexResult:
    """Build a deterministic, serialisable, queryable CTI index document.

    The index is a derived in-memory sidecar: no database is opened, no SQL is
    issued and no application schema is touched. ``index_cti(...).value`` is a
    plain JSON-ready mapping; :func:`query_cti_index` filters it without SQL.
    """
    inventory = source if isinstance(source, CtiInventory) else inventory_cti(source)
    issues = _dedupe_sorted(list(inventory.get("issues", [])))
    notes = _dedupe_sorted(list(inventory.get("notes", [])))
    entries = [_index_entry(row) for row in inventory.get("catalog", [])]
    entries.sort(key=lambda row: row["object_id"])
    if len(entries) > MAX_OBJECTS:
        _raise_limit("objects", len(entries), MAX_OBJECTS, "cti index")

    by_id: dict[str, Any] = {}
    by_type: dict[str, list[str]] = defaultdict(list)
    by_object_type: dict[str, list[str]] = defaultdict(list)
    by_family: dict[str, list[str]] = defaultdict(list)
    by_source: dict[str, list[str]] = defaultdict(list)
    by_field: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))

    for row in entries:
        object_id = row["object_id"]
        by_id[object_id] = {
            "type": row["declared_type"] or "unknown",
            "family": row["family"],
            "object_type": row["object_type"],
            "stable_id": row["stable_id"],
            "digest": row["digest"],
        }
        by_type[row["declared_type"] or "unknown"].append(object_id)
        by_object_type[row["object_type"]].append(object_id)
        by_family[row["family"]].append(object_id)
        for label in row["provenance"]:
            by_source[label].append(object_id)
        for name, raw_value in sorted(row["fields"].items(), key=lambda pair: str(pair[0])):
            value = _safe_text(_canonical_text(raw_value), MAX_TEXT_CHARS)
            value_map = by_field[name]
            if value not in value_map and len(value_map) >= MAX_FIELD_VALUES:
                notes.append(issue("FIELD_INDEX_TRUNCATED", f"{name}: {MAX_FIELD_VALUES} values"))
                continue
            value_map.setdefault(value, []).append(object_id)

    document: dict[str, Any] = {
        "schema": INDEX_SCHEMA,
        "version": VERSION,
        "source": None,
        "objects": entries,
        "by_id": dict(sorted(by_id.items())),
        "by_type": {key: sorted(set(value)) for key, value in sorted(by_type.items())},
        "by_object_type": {key: sorted(set(value)) for key, value in sorted(by_object_type.items())},
        "by_family": {key: sorted(set(value)) for key, value in sorted(by_family.items())},
        "by_source": {key: _limit_list(set(value)) for key, value in sorted(by_source.items())},
        "by_field": {
            key: {value: sorted(set(ids)) for value, ids in sorted(values.items())}
            for key, values in sorted(by_field.items())
        },
        "totals": {
            "objects": len(entries),
            "fields": len(by_field),
            "families": len(by_family),
            "issues": len(issues),
            "notes": len(notes),
        },
        "issues": issues,
        "notes": _dedupe_sorted(notes),
    }
    document["digest"] = _digest(_canonical_text(_document_without_digest(document)))
    size = len(_canonical_text(document))
    if size > MAX_INDEX_BYTES:
        _raise_limit("bytes", size, MAX_INDEX_BYTES, "cti index")
    return IndexResult(
        value=document,
        valid=not issues,
        issues=issues,
        notes=_dedupe_sorted(notes),
        totals=dict(document["totals"]),
    )


def canonical_index_bytes(index: Any) -> bytes:
    """Return the canonical bytes of an index document (stable across input order)."""
    return _canonical_text(_coerce_document(index)).encode("utf-8")


def _coerce_document(index: Any) -> Mapping[str, Any]:
    if isinstance(index, IndexResult):
        index = index.value
    if isinstance(index, (str, bytes, bytearray, memoryview)):
        raw = bytes(index) if not isinstance(index, str) else index.encode("utf-8")
        if len(raw) > MAX_INDEX_BYTES:
            _raise_limit("bytes", len(raw), MAX_INDEX_BYTES, "cti index")
        try:
            index = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(issue("INDEX_SCHEMA_INVALID", "invalid JSON")) from exc
    if not isinstance(index, Mapping):
        raise ValidationError(issue("INDEX_SCHEMA_INVALID", "index must be a mapping"))
    return index


def _validate_document(index: Any) -> dict[str, Any]:
    document = dict(_coerce_document(index))
    if document.get("schema") != INDEX_SCHEMA or not isinstance(document.get("objects"), (list, tuple)):
        raise ValidationError(issue("INDEX_SCHEMA_INVALID", "expected cti-index/v1 with objects"))
    if len(document["objects"]) > MAX_OBJECTS:
        _raise_limit("objects", len(document["objects"]), MAX_OBJECTS, "cti index")
    size = len(_canonical_text(document))
    if size > MAX_INDEX_BYTES:
        _raise_limit("bytes", size, MAX_INDEX_BYTES, "cti index")
    return document


def query_cti_index(
    index: Any,
    *,
    object_id: str | None = None,
    stable_id: str | None = None,
    type: str | None = None,
    family: str | None = None,
    source: str | None = None,
    field: str | None = None,
    value: str | None = None,
    reason_code: str | None = None,
    limit: int = DEFAULT_QUERY_LIMIT,
    **extra: Any,
) -> IndexResult:
    """Query a CTI index with equality filters; no SQL and no schema change.

    Each criteria value may be a string or an iterable of strings (OR). The
    ``field``/``value`` pair matches declared non-person fields. Unknown query
    fields fail closed with ``ValidationError``.
    """
    for key in sorted(extra):
        raise ValidationError(issue("UNKNOWN_QUERY_FIELD", key))
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_QUERY_LIMIT:
        raise ValidationError(issue("INVALID_QUERY_VALUE", "limit must be an integer between 1 and 1000"))

    document = _validate_document(index)
    issues: list[str] = list(document.get("issues", []))
    notes: list[str] = list(document.get("notes", []))
    wanted = {
        "object_id": object_id, "stable_id": stable_id, "type": type,
        "family": family, "source": source, "field": field,
        "value": value, "reason_code": reason_code,
    }
    filters: dict[str, set[str]] = {}
    for name, criterion in wanted.items():
        if criterion is None:
            continue
        if isinstance(criterion, str):
            items = [criterion]
        elif isinstance(criterion, (list, tuple, set, frozenset)):
            items = [str(item) for item in criterion]
        else:
            raise ValidationError(issue("INVALID_QUERY_VALUE", name))
        if name == "value":
            expanded: set[str] = set()
            for item in items:
                expanded.add(item)
                expanded.add(_safe_text(_canonical_text(item), MAX_TEXT_CHARS))
                try:
                    parsed = json.loads(item)
                except (ValueError, TypeError):
                    parsed = None
                if parsed is not None:
                    expanded.add(_safe_text(_canonical_text(parsed), MAX_TEXT_CHARS))
            filters[name] = expanded
        else:
            filters[name] = set(items)

    matches: list[dict[str, Any]] = []
    for entry in document["objects"]:
        if not isinstance(entry, Mapping):
            issues.append(issue("INDEX_SCHEMA_INVALID", "object entry is not a mapping"))
            continue
        if not _query_matches(entry, filters):
            continue
        matches.append(copy.deepcopy(dict(entry)))
    matches.sort(key=lambda row: str(row.get("object_id", "")))
    total = len(matches)
    if total > limit:
        notes.append(issue("QUERY_TRUNCATED", f"{total} matches, returning {limit}"))
        matches = matches[:limit]
    if not matches:
        notes.append(issue("QUERY_NO_MATCH", "no CTI object matched the criteria"))
    return IndexResult(
        value=matches,
        valid=not issues,
        issues=_dedupe_sorted(issues),
        notes=_dedupe_sorted(notes),
        totals={"matches": total, "returned": len(matches), "limit": limit},
    )


def _query_matches(entry: Mapping[str, Any], filters: dict[str, set[str]]) -> bool:
    if "object_id" in filters and str(entry.get("object_id", "")) not in filters["object_id"]:
        return False
    if "stable_id" in filters and str(entry.get("stable_id", "")) not in filters["stable_id"]:
        return False
    if "type" in filters and not ({str(entry.get("declared_type", "")), str(entry.get("object_type", ""))} & filters["type"]):
        return False
    if "family" in filters and str(entry.get("family", "")) not in filters["family"]:
        return False
    if "source" in filters and not (set(str(item) for item in entry.get("provenance", [])) & filters["source"]):
        return False
    if "reason_code" in filters and not (set(str(item) for item in entry.get("reason_codes", [])) & filters["reason_code"]):
        return False
    fields = entry.get("fields", {})
    if not isinstance(fields, Mapping):
        return False
    field_names = filters.get("field")
    if field_names is not None and not ({str(name) for name in fields} & field_names):
        return False
    if "value" in filters:
        # ``field`` narrows *which* cells are compared with ``value``. Without
        # this coupling, ``field="pattern", value="AAA"`` also matches an
        # object whose unrelated ``value`` field is ``AAA``.
        cells = [
            raw for name, raw in fields.items()
            if field_names is None or str(name) in field_names
        ]
        values = {str(raw) for raw in cells}
        values |= {_safe_text(_canonical_text(raw), MAX_TEXT_CHARS) for raw in cells}
        if not (values & filters["value"]):
            return False
    return True


# ---------------------------------------------------------------------------
# Explicit, read-only persistence of the derived sidecar (no db, no SQL).
# ---------------------------------------------------------------------------


def _safe_path(directory: Any, path: Any) -> tuple[Path, Path]:
    supplied = Path(os.fspath(path))
    base = Path(os.path.realpath(os.fspath(directory)))
    target = Path(os.path.realpath(os.fspath(path)))
    try:
        inside = os.path.commonpath([str(base), str(target)]) == str(base)
    except ValueError:  # pragma: no cover - different drives
        inside = False
    if not inside:
        raise ValidationError(issue("PATH_ESCAPE", str(target)))
    if target == base:
        raise ValidationError(issue("INVALID_FILE_TYPE", str(target)))
    # ``target`` is already resolved, so its own ``is_symlink()`` is always
    # False. Check the path the analyst actually supplied, otherwise the
    # INVALID_FILE_TYPE rejection is dead code and a symlink is silently
    # followed (read) or replaced through (write).
    if supplied.is_symlink() or target.is_symlink():
        raise ValidationError(issue("INVALID_FILE_TYPE", str(target)))
    return base, target


def write_cti_index(index: Any, path: Any, directory: Any) -> IndexResult:
    """Atomically write a derived index to an explicit path inside ``directory``."""
    document = _validate_document(index)
    base, target = _safe_path(directory, path)
    payload = json.dumps(_jsonable(document), sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    if len(payload.encode("utf-8")) > MAX_INDEX_BYTES:
        _raise_limit("bytes", len(payload.encode("utf-8")), MAX_INDEX_BYTES, "cti index file")
    base.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".cti-index-", suffix=".json", dir=str(base))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
        os.replace(temporary, target)
    except Exception:  # pragma: no cover - cleanup must never leak temp files
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return IndexResult(
        value=str(target), valid=True, issues=[], notes=[],
        totals={"bytes": len(payload.encode("utf-8")), "objects": len(document["objects"])},
    )


def read_cti_index(path: Any, directory: Any) -> IndexResult:
    """Read back an index written by :func:`write_cti_index` (never infers data)."""
    _, target = _safe_path(directory, path)
    if not target.is_file():
        raise ValidationError(issue("INVALID_FILE_TYPE", str(target)))
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise ValidationError(issue("UNREADABLE_FILE", str(target))) from exc
    if len(raw) > MAX_INDEX_BYTES:
        _raise_limit("bytes", len(raw), MAX_INDEX_BYTES, "cti index file")
    document = _validate_document(raw)
    return IndexResult(
        value=document, valid=True, issues=[], notes=[],
        totals={"bytes": len(raw), "objects": len(document["objects"])},
    )
