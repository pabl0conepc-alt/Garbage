"""Local ingestion, validation and normalization pipeline (catalogue area 22).

Implements G-1054 to G-1075, the part of area 22 not already covered by
``garbage_intel.bulk_import`` (G-1051..G-1053):

* G-1054: text encoding detection with the chosen encoding recorded;
* G-1055: original bytes preserved when decoding produces replacements;
* G-1056: catalogue of input schemas with semantic versions;
* G-1057: JSON Schema validation before an import starts;
* G-1058: CSV validation with per-column rules and nullability;
* G-1059: duplicate CSV headers require an explicit positional mapping;
* G-1060: saved mappings between external columns and internal fields;
* G-1061: bounded sample preview of a dataset;
* G-1062: accepted / rejected / ignored counts;
* G-1063: per-line error report with validation reasons;
* G-1064: resume from the last confirmed batch;
* G-1065: idempotent repeats do not duplicate records;
* G-1066: stable batch identifier derived from a source manifest;
* G-1067: parser and schema version recorded per normalized field;
* G-1068: reference to the raw source fragment of every record;
* G-1069: unknown fields kept in a separate object store;
* G-1070: warnings when a parser discards unknown fields;
* G-1071: quarantine queue for structurally invalid records;
* G-1072: quarantine inspection helper;
* G-1073: remap and reprocess only the affected quarantined records;
* G-1074: versioned normalization transforms with result comparison;
* G-1075: canonical hash of normalized data without overwriting raw data.

Everything is local, synchronous and standard-library only. The module never
opens a socket, never imports a third-party package, never reads or writes the
application database and does not change any public API, ``api.py`` or the web
layer. Input files are read-only; all artifacts (state, errors, quarantine,
mapping/schema catalogues, unknown objects and raw fragments) are explicit
local files chosen by the caller. See ``docs/W3_22A.md`` for limits and usage.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import re
import unicodedata
import uuid
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .errors import ValidationError

__all__ = [
    "IngestError",
    "EncodingError",
    "SchemaError",
    "DuplicateHeaderError",
    "MappingError",
    "QuarantineError",
    "ResumeError",
    "Violation",
    "canonical_json",
    "canonical_hash",
    "stable_batch_id",
    "parse_semver",
    "validate_schema_document",
    "validate_json_schema",
    "SchemaDefinition",
    "SchemaCatalog",
    "EncodingInfo",
    "detect_encoding",
    "decode_bytes",
    "DecodedLine",
    "iter_decoded_lines",
    "decoded_line",
    "detect_format",
    "CsvHeader",
    "read_csv_header",
    "ColumnMapping",
    "identity_mapping",
    "positional_key",
    "resolve_mapping",
    "MappingResult",
    "map_record",
    "MappingStore",
    "Transform",
    "TransformRegistry",
    "BUILTIN_TRANSFORMS",
    "compare_transforms",
    "RawFragment",
    "RawFragmentStore",
    "QuarantineEntry",
    "Quarantine",
    "inspect_quarantine",
    "reprocess_quarantine",
    "UnknownStore",
    "RecordCandidate",
    "iter_raw_records",
    "Preview",
    "preview_dataset",
    "PreflightReport",
    "preflight_dataset",
    "NormalizedRecord",
    "ImportReport",
    "write_error_report",
    "ImportPipeline",
]

PARSER_VERSION = "1.0.0"
STATE_VERSION = 1
DEFAULT_MAX_LINE_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024 * 1024
DEFAULT_BATCH_SIZE = 100
DEFAULT_SAMPLE_BYTES = 64 * 1024
DEFAULT_PREVIEW_RECORDS = 8
DEFAULT_MAX_VIOLATIONS = 200
DEFAULT_QUARANTINE_LIMIT = 50
MAX_TEXT = 500
MAX_PREVIEW_CHARS = 200
MAX_SCHEMA_DEPTH = 24
MAX_PATTERN_CHARS = 256
MAX_FIELD_NAME_CHARS = 200

_SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\Z")
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}\Z")
_BOMS = (
    (b"\xef\xbb\xbf", "utf-8-sig", "UTF-8 BOM"),
    (b"\xff\xfe\x00\x00", "utf-32-le", "UTF-32 LE BOM"),
    (b"\x00\x00\xfe\xff", "utf-32-be", "UTF-32 BE BOM"),
    (b"\xff\xfe", "utf-16-le", "UTF-16 LE BOM"),
    (b"\xfe\xff", "utf-16-be", "UTF-16 BE BOM"),
)

_JSON_TYPES = {
    "null",
    "boolean",
    "object",
    "array",
    "string",
    "number",
    "integer",
}
_SCHEMA_KEYS = {
    "$schema",
    "title",
    "description",
    "default",
    "type",
    "properties",
    "required",
    "items",
    "additionalProperties",
    "enum",
    "const",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "pattern",
    "minItems",
    "maxItems",
    "uniqueItems",
    "anyOf",
    "oneOf",
    "format",
    # Local extensions used by the CSV/JSONL mappers.
    "nullable",
    "field",
}
_FORMATS = {"date", "date-time", "email", "uuid"}


class IngestError(ValidationError):
    """A local ingestion failure with a stable, displayable error code."""

    code = "INGEST_ERROR"


class EncodingError(IngestError):
    """Text could not be decoded with the declared encoding."""


class SchemaError(IngestError):
    """A schema definition or a validated document is invalid."""


class DuplicateHeaderError(IngestError):
    """A CSV has duplicate headers without an explicit positional mapping."""


class MappingError(IngestError):
    """A saved mapping cannot be applied to a source/schema pair."""


class QuarantineError(IngestError):
    """A quarantined entry is malformed or cannot be reprocessed."""


class ResumeError(IngestError):
    """A checkpoint belongs to a different source manifest."""


# ---------------------------------------------------------------------------
# Small, shared helpers


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise IngestError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise IngestError(f"{name} must be between {minimum} and {maximum}")
    return value


def _text(value: Any, name: str, max_length: int = MAX_TEXT) -> str:
    if not isinstance(value, str):
        raise IngestError(f"{name} must be a string")
    if not value.strip():
        raise IngestError(f"{name} must not be empty")
    if len(value) > max_length:
        raise IngestError(f"{name} exceeds {max_length} characters")
    return value


def _field_name(value: Any, name: str) -> str:
    text = _text(value, name, MAX_FIELD_NAME_CHARS)
    if "$" in text or "." in text:
        raise IngestError(f"{name} must not contain '$' or '.'")
    return text


def _path(value: Any, name: str) -> Path:
    if isinstance(value, Path):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        raise IngestError(f"{name} must be a string or Path")
    if not text.strip() or len(text) > 4096:
        raise IngestError(f"{name} must be a non-empty path of at most 4096 chars")
    return Path(text).expanduser()


def _atomic_write(path: Path, payload: dict[str, Any] | list[Any]) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    temporary = parent / f".{path.name}.{os.getpid()}.tmp"
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as error:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise IngestError(f"cannot write {path}: {error}") from error


def _append_jsonl(path: Path, payload: Mapping[str, Any]) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    try:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        raise IngestError(f"cannot append to {path}: {error}") from error


def _write_jsonl(path: Path, records: Sequence[Mapping[str, Any]]) -> None:
    """Atomically write JSONL records (one object per line) to a local file."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    temporary = parent / f".{path.name}.{os.getpid()}.tmp"
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as handle:
            for record in records:
                handle.write(
                    json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
                )
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as error:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise IngestError(f"cannot write {path}: {error}") from error


def _read_jsonl(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if limit is not None and number > limit:
                break
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as error:
                raise IngestError(f"invalid JSON on line {number} of {path}: {error}") from error
            if not isinstance(value, dict):
                raise IngestError(f"line {number} of {path} is not an object")
            yield value


def canonical_json(value: Any) -> str:
    """Return a deterministic JSON text for a JSON-compatible value. (G-1075)"""
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )
    except (TypeError, ValueError) as error:
        raise IngestError(f"value cannot be canonically encoded: {error}") from error


def canonical_hash(value: Any) -> str:
    """SHA-256 of :func:`canonical_json`; never mutates or stores the input. (G-1075)"""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def stable_batch_id(manifest: Mapping[str, Any]) -> str:
    """Stable ingest-batch identifier derived only from a source manifest. (G-1066)"""
    if not isinstance(manifest, Mapping) or not manifest:
        raise IngestError("manifest must be a non-empty mapping")
    return canonical_hash(dict(manifest))


def parse_semver(value: Any, label: str = "version") -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH version used by schemas/mappings (G-1056)."""
    text = _text(value, label, 64)
    match = _SEMVER.fullmatch(text)
    if match is None:
        raise IngestError(f"{label} must be a semantic version X.Y.Z")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def _semver_sort(value: str) -> tuple[int, int, int]:
    return parse_semver(value)


# ---------------------------------------------------------------------------
# JSON Schema validation (bounded subset)


@dataclass(frozen=True)
class Violation:
    """One validation failure with a JSON path and a stable reason code. (G-1057)"""

    path: str
    code: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _json_kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    return "unknown"


def validate_schema_document(schema: Any, *, _depth: int = 0) -> None:
    """Reject unsupported or malformed JSON Schema documents early. (G-1056)"""
    if _depth > MAX_SCHEMA_DEPTH:
        raise SchemaError("schema document is nested too deeply")
    if not isinstance(schema, dict):
        raise SchemaError("schema must be an object")
    unknown = sorted(set(schema) - _SCHEMA_KEYS)
    if unknown:
        raise SchemaError(f"unsupported schema keyword(s): {', '.join(unknown)}")
    if "$ref" in schema:
        raise SchemaError("$ref is not supported by the local validator")
    kind = schema.get("type")
    if kind is not None:
        kinds = [kind] if isinstance(kind, str) else kind
        if not isinstance(kinds, list) or not kinds or any(
            not isinstance(item, str) or item not in _JSON_TYPES for item in kinds
        ):
            raise SchemaError("schema type must name a supported JSON type")
    for key in ("required", "enum"):
        if key in schema:
            value = schema[key]
            if not isinstance(value, list):
                raise SchemaError(f"schema {key} must be a list")
            if key == "required" and any(not isinstance(i, str) for i in value):
                raise SchemaError("schema required must contain field names")
            if key == "enum" and not value:
                raise SchemaError("schema enum must not be empty")
    if "const" in schema:
        canonical_json(schema["const"])
    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        if key in schema:
            _bounded_int(schema[key], key, 0, 2**31 - 1)
    if "minLength" in schema and "maxLength" in schema:
        if schema["minLength"] > schema["maxLength"]:
            raise SchemaError("minLength is greater than maxLength")
    if "minItems" in schema and "maxItems" in schema:
        if schema["minItems"] > schema["maxItems"]:
            raise SchemaError("minItems is greater than maxItems")
    for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if key in schema and (
            isinstance(schema[key], bool)
            or not isinstance(schema[key], (int, float))
        ):
            raise SchemaError(f"schema {key} must be a number")
    if "pattern" in schema:
        pattern = schema["pattern"]
        if not isinstance(pattern, str) or len(pattern) > MAX_PATTERN_CHARS:
            raise SchemaError(f"pattern must be a string of at most {MAX_PATTERN_CHARS} chars")
        try:
            re.compile(pattern)
        except re.error as error:
            raise SchemaError(f"invalid pattern: {error}") from error
    if "format" in schema and schema["format"] not in _FORMATS:
        raise SchemaError(f"unsupported format: {schema['format']!r}")
    if "additionalProperties" in schema:
        extra = schema["additionalProperties"]
        if not isinstance(extra, bool) and not isinstance(extra, dict):
            raise SchemaError("additionalProperties must be a boolean or schema")
    if "properties" in schema:
        properties = schema["properties"]
        if not isinstance(properties, dict):
            raise SchemaError("schema properties must be an object")
        for name, child in properties.items():
            _field_name(name, "property name")
            validate_schema_document(child, _depth=_depth + 1)
    if "items" in schema:
        items = schema["items"]
        if isinstance(items, dict):
            validate_schema_document(items, _depth=_depth + 1)
        elif isinstance(items, list):
            for child in items:
                validate_schema_document(child, _depth=_depth + 1)
        else:
            raise SchemaError("schema items must be a schema or list of schemas")
    for key in ("anyOf", "oneOf"):
        if key in schema:
            branches = schema[key]
            if not isinstance(branches, list) or not branches:
                raise SchemaError(f"schema {key} must be a non-empty list")
            for child in branches:
                validate_schema_document(child, _depth=_depth + 1)


def _add_violation(
    violations: list[Violation], budget: dict[str, int], path: str, code: str, message: str
) -> None:
    if budget["left"] <= 0:
        return
    violations.append(Violation(path=path, code=code, message=message))
    budget["left"] -= 1


def _check_format(value: str, fmt: str) -> bool:
    if fmt == "email":
        return _EMAIL.fullmatch(value) is not None
    if fmt == "uuid":
        try:
            uuid.UUID(value)
        except (ValueError, AttributeError, TypeError):
            return False
        return True
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        if fmt == "date":
            date.fromisoformat(value)
        else:
            datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return True


def _validate_node(
    value: Any,
    schema: dict[str, Any],
    path: str,
    violations: list[Violation],
    budget: dict[str, int],
    depth: int,
) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        _add_violation(violations, budget, path, "depth", "value is nested too deeply")
        return
    kinds = schema.get("type")
    if kinds is not None:
        allowed = [kinds] if isinstance(kinds, str) else kinds
        actual = _json_kind(value)
        if actual not in allowed and not (
            actual == "integer" and "number" in allowed
        ):
            _add_violation(
                violations,
                budget,
                path,
                "type",
                f"expected {'/'.join(allowed)}, got {actual}",
            )
            return
    if "enum" in schema and all(
        canonical_hash(value) != canonical_hash(option) for option in schema["enum"]
    ):
        _add_violation(violations, budget, path, "enum", "value is not in the allowed set")
    if "const" in schema and canonical_hash(value) != canonical_hash(schema["const"]):
        _add_violation(violations, budget, path, "const", "value differs from const")

    kind = _json_kind(value)
    if kind == "object":
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                _add_violation(
                    violations, budget, f"{path}.{name}", "required", "field is required"
                )
        for name, child in value.items():
            child_path = f"{path}.{name}"
            if name in properties:
                _validate_node(child, properties[name], child_path, violations, budget, depth + 1)
            elif "additionalProperties" in schema:
                extra = schema["additionalProperties"]
                if extra is False:
                    _add_violation(
                        violations, budget, child_path, "additionalProperties", "unexpected field"
                    )
                elif isinstance(extra, dict):
                    _validate_node(child, extra, child_path, violations, budget, depth + 1)
    elif kind == "array":
        items = schema.get("items")
        if isinstance(items, dict):
            for index, child in enumerate(value):
                _validate_node(
                    child, items, f"{path}[{index}]", violations, budget, depth + 1
                )
        elif isinstance(items, list):
            for index, child in enumerate(value):
                if index < len(items):
                    _validate_node(
                        child, items[index], f"{path}[{index}]", violations, budget, depth + 1
                    )
        if "minItems" in schema and len(value) < schema["minItems"]:
            _add_violation(violations, budget, path, "minItems", "array is too short")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            _add_violation(violations, budget, path, "maxItems", "array is too long")
        if schema.get("uniqueItems") is True:
            digests = [canonical_hash(child) for child in value]
            if len(set(digests)) != len(digests):
                _add_violation(violations, budget, path, "uniqueItems", "array has duplicates")
    elif kind == "string":
        if "minLength" in schema and len(value) < schema["minLength"]:
            _add_violation(violations, budget, path, "minLength", "string is too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            _add_violation(violations, budget, path, "maxLength", "string is too long")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            _add_violation(violations, budget, path, "pattern", "string does not match pattern")
        if "format" in schema and not _check_format(value, schema["format"]):
            _add_violation(violations, budget, path, "format", "string has an invalid format")
    elif kind in ("integer", "number"):
        for key, code, ok in (
            ("minimum", "minimum", lambda v, b: v >= b),
            ("maximum", "maximum", lambda v, b: v <= b),
            ("exclusiveMinimum", "exclusiveMinimum", lambda v, b: v > b),
            ("exclusiveMaximum", "exclusiveMaximum", lambda v, b: v < b),
        ):
            if key in schema and not ok(value, schema[key]):
                _add_violation(violations, budget, path, code, f"number violates {key}")

    for key in ("anyOf", "oneOf"):
        if key not in schema:
            continue
        passes = 0
        for branch in schema[key]:
            branch_violations: list[Violation] = []
            _validate_node(
                value,
                branch,
                path,
                branch_violations,
                {"left": DEFAULT_MAX_VIOLATIONS},
                depth + 1,
            )
            passes += int(not branch_violations)
        if key == "anyOf" and passes == 0:
            _add_violation(violations, budget, path, "anyOf", "no branch validated")
        if key == "oneOf" and passes != 1:
            _add_violation(
                violations, budget, path, "oneOf", f"{passes} branches validated (expected 1)"
            )


def validate_json_schema(
    value: Any, schema: Mapping[str, Any], *, max_violations: int = DEFAULT_MAX_VIOLATIONS
) -> list[Violation]:
    """Validate ``value`` against a bounded JSON Schema subset. (G-1057)

    Supported keywords: type, required, properties, items, additionalProperties,
    enum, const, numeric bounds, string bounds, pattern, format (date,
    date-time, email, uuid), min/max/uniqueItems, anyOf, oneOf and the local
    ``nullable`` extension (handled by the mappers, ignored here). ``$ref`` and
    remote schemas are deliberately unsupported.
    """
    validate_schema_document(dict(schema))
    budget = {
        "left": _bounded_int(max_violations, "max_violations", 1, 100_000)
    }
    violations: list[Violation] = []
    _validate_node(value, dict(schema), "$", violations, budget, 0)
    return violations


# ---------------------------------------------------------------------------
# Versioned schema catalogue (G-1056)


@dataclass(frozen=True)
class SchemaDefinition:
    """An input schema identified by name and semantic version. (G-1056)"""

    name: str
    version: str
    document: dict[str, Any]
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _field_name(self.name, "schema name"))
        object.__setattr__(self, "version", _text(self.version, "schema version", 64))
        parse_semver(self.version, "schema version")
        if not isinstance(self.document, dict):
            raise SchemaError("schema document must be an object")
        validate_schema_document(self.document)
        if self.document.get("type") not in (None, "object"):
            raise SchemaError("input schemas must describe objects")
        object.__setattr__(self, "description", str(self.description)[:MAX_TEXT])
        object.__setattr__(self, "document", json.loads(canonical_json(self.document)))

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"

    @property
    def fingerprint(self) -> str:
        return canonical_hash(
            {"name": self.name, "version": self.version, "document": self.document}
        )

    @property
    def fields(self) -> dict[str, Any]:
        properties = self.document.get("properties", {})
        return properties if isinstance(properties, dict) else {}

    @property
    def required(self) -> frozenset[str]:
        return frozenset(self.document.get("required", []))

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "document": self.document,
            "description": self.description,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> SchemaDefinition:
        if not isinstance(payload, Mapping):
            raise SchemaError("schema entry must be an object")
        return cls(
            name=payload.get("name"),
            version=payload.get("version"),
            document=payload.get("document"),
            description=payload.get("description", ""),
        )


class SchemaCatalog:
    """Local, JSON-backed catalogue of versioned input schemas. (G-1056)"""

    def __init__(self, state_path: str | Path | None = None) -> None:
        self.state_path = _path(state_path, "state_path") if state_path is not None else None
        self._schemas: dict[str, dict[str, SchemaDefinition]] = {}
        if self.state_path is not None and self.state_path.exists():
            self._load()

    def _load(self) -> None:
        assert self.state_path is not None
        try:
            if self.state_path.stat().st_size > 16 * 1024 * 1024:
                raise SchemaError("schema catalogue is too large")
            with self.state_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as error:
            raise SchemaError(f"cannot load schema catalogue: {error}") from error
        if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
            raise SchemaError("unsupported schema catalogue version")
        entries = payload.get("schemas")
        if not isinstance(entries, dict):
            raise SchemaError("schema catalogue has no schemas map")
        for name, versions in entries.items():
            if not isinstance(versions, dict):
                raise SchemaError("invalid schema versions entry")
            for version, raw in versions.items():
                definition = SchemaDefinition.from_dict(raw)
                if definition.name != name or definition.version != version:
                    raise SchemaError("schema catalogue entry has inconsistent identity")
                self._schemas.setdefault(name, {})[version] = definition

    def _save(self) -> None:
        if self.state_path is None:
            return
        payload = {
            "version": STATE_VERSION,
            "schemas": {
                name: {version: item.as_dict() for version, item in versions.items()}
                for name, versions in self._schemas.items()
            },
        }
        _atomic_write(self.state_path, payload)

    def register(self, definition: SchemaDefinition, *, replace: bool = False) -> None:
        if not isinstance(definition, SchemaDefinition):
            raise SchemaError("definition must be a SchemaDefinition")
        versions = self._schemas.setdefault(definition.name, {})
        existing = versions.get(definition.version)
        if existing is not None and not replace:
            if existing.fingerprint != definition.fingerprint:
                raise SchemaError(
                    f"{definition.label} already exists with a different definition"
                )
            return
        versions[definition.version] = definition
        self._save()

    def get(self, name: str, version: str) -> SchemaDefinition:
        definition = self._schemas.get(_text(name, "name"), {}).get(
            _text(version, "version")
        )
        if definition is None:
            raise SchemaError(f"schema {name}@{version} is not registered")
        return definition

    def resolve(self, name: str, constraint: str = "latest") -> SchemaDefinition:
        versions = self._schemas.get(_text(name, "name"))
        if not versions:
            raise SchemaError(f"schema {name} is not registered")
        if constraint == "latest":
            version = max(versions, key=_semver_sort)
        else:
            text = _text(constraint, "constraint", 64)
            wanted = parse_semver(text) if _SEMVER.fullmatch(text) else None
            if wanted is not None:
                version = next((v for v in versions if _semver_sort(v) == wanted), None)
            else:
                parts = text.split(".")
                if len(parts) > 3 or any(not part.isdigit() for part in parts):
                    raise SchemaError(f"unsupported version constraint: {text}")
                matches = [
                    v for v in versions if _semver_sort(v)[: len(parts)] == tuple(
                        int(part) for part in parts
                    )
                ]
                version = max(matches, key=_semver_sort) if matches else None
            if version is None:
                raise SchemaError(f"schema {name} has no version matching {constraint}")
        return versions[version]

    def list(self) -> list[str]:
        return sorted(
            f"{name}@{version}"
            for name, versions in self._schemas.items()
            for version in versions
        )


# ---------------------------------------------------------------------------
# Text encoding detection and raw-line preservation (G-1054, G-1055)


@dataclass(frozen=True)
class EncodingInfo:
    """Encoding chosen for one source, with the reason and confidence. (G-1054)"""

    encoding: str
    source: str
    bom: str | None
    confidence: str
    sample_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


_BOM_BYTES = {label: raw for raw, _encoding, label in _BOMS}


def detect_encoding(
    path: str | Path, *, sample_bytes: int = DEFAULT_SAMPLE_BYTES
) -> EncodingInfo:
    """Detect a local text encoding from BOM, strict UTF-8 or NUL layout.

    The sample is bounded. With no BOM and no valid UTF-8, a strong NUL layout
    selects UTF-16; otherwise cp1252 is a documented low-confidence fallback.
    The chosen encoding is always returned so it can be recorded with the
    import (G-1054).
    """
    budget = _bounded_int(sample_bytes, "sample_bytes", 16, 8 * 1024 * 1024)
    target = _path(path, "path")
    with target.open("rb") as handle:
        prefix = handle.read(budget)
    if not prefix:
        return EncodingInfo("utf-8", "empty", None, "high", 0)
    for raw, encoding, label in _BOMS:
        if prefix.startswith(raw):
            return EncodingInfo(encoding, "bom", label, "high", len(prefix))
    # UTF-16 without a BOM is valid UTF-8 when its text is ASCII, so the NUL
    # layout must be checked before the strict UTF-8 attempt.
    head = prefix[:4096]
    if len(head) >= 8 and len(head) % 2 == 0:
        even, odd = head[0::2], head[1::2]
        even_null = even.count(0) / len(even)
        odd_null = odd.count(0) / len(odd)
        if even_null > 0.3 and odd_null < 0.1:
            return EncodingInfo("utf-16-be", "nul-layout", None, "medium", len(prefix))
        if odd_null > 0.3 and even_null < 0.1:
            return EncodingInfo("utf-16-le", "nul-layout", None, "medium", len(prefix))
    try:
        prefix.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        pass
    else:
        return EncodingInfo("utf-8", "strict-utf8", None, "high", len(prefix))
    return EncodingInfo("cp1252", "fallback", None, "low", len(prefix))


def decode_bytes(raw: bytes, info: EncodingInfo) -> tuple[str, int, bytes | None]:
    """Decode bytes and keep the originals when replacements occur (G-1055).

    Returns ``(text, replacement_count, preserved_bytes)``. ``preserved_bytes``
    is a copy of the input bytes when U+FFFD substitutions were needed, and
    ``None`` otherwise, so a lossy conversion never discards the source bytes.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise EncodingError("raw input must be bytes")
    if not isinstance(info, EncodingInfo):
        raise EncodingError("info must be an EncodingInfo")
    payload = bytes(raw)
    if info.bom is not None:
        bom = _BOM_BYTES.get(info.bom)
        if bom is not None and payload.startswith(bom):
            payload = payload[len(bom) :]
    try:
        text = payload.decode(info.encoding, errors="replace")
    except LookupError as error:
        raise EncodingError(f"unknown encoding {info.encoding!r}: {error}") from error
    replacements = text.count("\ufffd")
    return text, replacements, bytes(raw) if replacements else None


@dataclass(frozen=True)
class DecodedLine:
    """One physical source line, decoded, with its byte-level location. (G-1055)"""

    number: int
    offset: int
    length: int
    text: str
    raw: bytes
    replacements: int
    encoding: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    @property
    def end_offset(self) -> int:
        return self.offset + self.length

    def as_ref(self) -> dict[str, Any]:
        return {
            "line": self.number,
            "offset": self.offset,
            "length": self.length,
            "sha256": self.digest,
            "encoding": self.encoding,
            "replacements": self.replacements,
        }


def _decode_physical(
    raw: bytes,
    info: EncodingInfo,
    *,
    number: int,
    offset: int,
    strip_bom: bool = False,
) -> DecodedLine:
    payload = raw
    if strip_bom and info.bom is not None:
        bom = _BOM_BYTES.get(info.bom)
        if bom is not None and payload.startswith(bom):
            payload = payload[len(bom) :]
    text, replacements, _preserved = decode_bytes(payload, info)
    if text.endswith("\n"):
        text = text[:-1]
    if text.endswith("\r"):
        text = text[:-1]
    return DecodedLine(
        number=number,
        offset=offset,
        length=len(raw),
        text=text,
        raw=bytes(raw),
        replacements=replacements,
        encoding=info.encoding,
    )


def _newline_token(encoding: str) -> bytes:
    """Encoded newline bytes for the encodings this module detects."""
    return {
        "utf-16-le": b"\n\x00",
        "utf-16-be": b"\x00\n",
        "utf-32-le": b"\n\x00\x00\x00",
        "utf-32-be": b"\x00\x00\x00\n",
    }.get(encoding, b"\n")


def iter_decoded_lines(
    path: str | Path,
    info: EncodingInfo,
    *,
    start_offset: int = 0,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    line_number_base: int = 0,
) -> Iterator[DecodedLine]:
    """Stream decoded physical lines without decoding the whole file at once. (G-1055)

    Line splitting uses the *encoded* newline token, so UTF-16/UTF-32 files
    without a BOM stay aligned. The read buffer is bounded by the byte budget.
    """
    budget = _bounded_int(max_line_bytes, "max_line_bytes", 1, MAX_LINE_BYTES)
    offset_start = _bounded_int(start_offset, "start_offset", 0, 2**63 - 1)
    base = _bounded_int(line_number_base, "line_number_base", 0, 2**63 - 1)
    target = _path(path, "path")
    token = _newline_token(info.encoding)
    unit = len(token)
    maximum = budget * unit + unit
    chunk_size = max(min(maximum, 64 * 1024), 4096)
    with target.open("rb") as handle:
        handle.seek(offset_start)
        offset = offset_start
        number = base
        buffer = bytearray()
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            buffer.extend(chunk)
            while True:
                index = buffer.find(token)
                if index < 0:
                    break
                raw = bytes(buffer[: index + unit])
                del buffer[: index + unit]
                if len(raw) - unit > budget:
                    raise IngestError(
                        f"line {number + 1} exceeds {budget} bytes"
                    )
                number += 1
                first = offset_start == 0 and number == 1
                yield _decode_physical(
                    raw, info, number=number, offset=offset, strip_bom=first
                )
                offset += len(raw)
            if len(buffer) > maximum:
                raise IngestError(
                    f"line {number + 1} exceeds {budget} bytes"
                )
        if buffer:
            number += 1
            first = offset_start == 0 and number == 1
            yield _decode_physical(
                bytes(buffer), info, number=number, offset=offset, strip_bom=first
            )


def decoded_line(
    raw: bytes,
    encoding: str | EncodingInfo,
    *,
    number: int = 1,
    offset: int = 0,
) -> DecodedLine:
    """Decode one in-memory fragment, used when reprocessing quarantined rows. (G-1055)"""
    info = (
        encoding
        if isinstance(encoding, EncodingInfo)
        else EncodingInfo(str(encoding), "caller", None, "high", len(raw))
    )
    return _decode_physical(
        bytes(raw), info, number=_bounded_int(number, "number", 1, 2**63 - 1), offset=offset
    )


def detect_format(
    path: str | Path,
    info: EncodingInfo | None = None,
    *,
    sample_bytes: int = DEFAULT_SAMPLE_BYTES,
) -> str:
    """Return ``"jsonl"`` or ``"csv"`` from a suffix or a bounded sample. (G-1054)"""
    target = _path(path, "path")
    suffix = target.suffix.lower()
    if suffix in {".jsonl", ".ndjson", ".jsonlines"}:
        return "jsonl"
    if suffix in {".csv", ".tsv"}:
        return "csv"
    chosen = info or detect_encoding(target, sample_bytes=sample_bytes)
    for line in iter_decoded_lines(target, chosen, max_line_bytes=sample_bytes):
        if line.text.strip():
            return "jsonl" if line.text.lstrip().startswith(("{", "[")) else "csv"
    return "jsonl"


@dataclass(frozen=True)
class CsvHeader:
    """First CSV record, its duplicates and the byte offset after it. (G-1059)"""

    headers: tuple[str, ...]
    duplicates: dict[str, int]
    offset: int
    line_number: int
    line: DecodedLine | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "headers": list(self.headers),
            "duplicates": dict(self.duplicates),
            "offset": self.offset,
            "line_number": self.line_number,
        }


def _delimiter(value: Any) -> str:
    text = _text(value, "delimiter", 4)
    if len(text) != 1 or text in "\r\n":
        raise IngestError("delimiter must be a single character other than CR/LF")
    return text


def read_csv_header(
    path: str | Path,
    info: EncodingInfo | None = None,
    *,
    delimiter: str = ",",
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> CsvHeader:
    """Parse the first non-blank CSV line and count duplicate headers (G-1059)."""
    chosen = info or detect_encoding(path)
    sep = _delimiter(delimiter)
    target = _path(path, "path")
    for line in iter_decoded_lines(target, chosen, max_line_bytes=max_line_bytes):
        if not line.text.strip():
            continue
        try:
            headers = tuple(next(csv.reader([line.text], delimiter=sep)))
        except (csv.Error, StopIteration) as error:
            raise IngestError(f"cannot parse CSV header on line {line.number}: {error}") from error
        duplicates = {
            name: count for name, count in Counter(headers).items() if count > 1
        }
        return CsvHeader(headers, duplicates, line.end_offset, line.number, line)
    return CsvHeader((), {}, 0, 0, None)


# ---------------------------------------------------------------------------
# Saved column mappings (G-1058, G-1059, G-1060)


def positional_key(name: str, index: int) -> str:
    """External key used to map one occurrence of a duplicated header. (G-1059)"""
    return f"{_text(name, 'name', MAX_FIELD_NAME_CHARS)}[{_bounded_int(index, 'index', 0, 100000)}]"


@dataclass(frozen=True)
class ColumnMapping:
    """Saved mapping from external column names to internal schema fields. (G-1060)"""

    name: str
    schema_name: str
    schema_version: str
    field_map: dict[str, str]
    version: str = "1.0.0"

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _field_name(self.name, "mapping name"))
        object.__setattr__(self, "schema_name", _field_name(self.schema_name, "schema_name"))
        object.__setattr__(
            self, "schema_version", _text(self.schema_version, "schema_version", 64)
        )
        object.__setattr__(self, "version", _text(self.version, "mapping version", 64))
        parse_semver(self.version, "mapping version")
        parse_semver(self.schema_version, "schema_version")
        if not isinstance(self.field_map, Mapping) or not self.field_map:
            raise MappingError("field_map must be a non-empty mapping")
        normalized: dict[str, str] = {}
        for external, internal in self.field_map.items():
            normalized[_text(external, "external column", MAX_FIELD_NAME_CHARS * 2)] = (
                _field_name(internal, "internal field")
            )
        if len(normalized) != len(set(normalized.values())):
            raise MappingError("two external columns cannot map to the same internal field")
        object.__setattr__(self, "field_map", normalized)

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"

    @property
    def fingerprint(self) -> str:
        return canonical_hash(
            {
                "name": self.name,
                "schema": f"{self.schema_name}@{self.schema_version}",
                "fields": self.field_map,
            }
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "schema_name": self.schema_name,
            "schema_version": self.schema_version,
            "field_map": dict(self.field_map),
            "version": self.version,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> ColumnMapping:
        if not isinstance(payload, Mapping):
            raise MappingError("mapping entry must be an object")
        return cls(
            name=payload.get("name"),
            schema_name=payload.get("schema_name"),
            schema_version=payload.get("schema_version"),
            field_map=payload.get("field_map"),
            version=payload.get("version", "1.0.0"),
        )


def identity_mapping(schema: SchemaDefinition) -> ColumnMapping:
    """Mapping that uses the schema's own field names as external names. (G-1060)"""
    return ColumnMapping(
        name="identity",
        schema_name=schema.name,
        schema_version=schema.version,
        field_map={name: name for name in schema.fields},
    )


def resolve_mapping(
    headers: Sequence[str], mapping: ColumnMapping, schema: SchemaDefinition
) -> dict[int, str]:
    """Resolve CSV column positions to internal fields.

    A duplicated header is only accepted when *every* occurrence has an
    explicit ``name[index]`` key in the saved mapping (G-1059).
    """
    names = list(headers)
    if not isinstance(mapping, ColumnMapping) or not isinstance(schema, SchemaDefinition):
        raise MappingError("mapping and schema are required")
    counts = Counter(names)
    result: dict[int, str] = {}
    for index, name in enumerate(names):
        duplicate = counts[name] > 1
        if duplicate:
            key = positional_key(name, index)
            if key not in mapping.field_map:
                raise DuplicateHeaderError(
                    f"duplicate header {name!r} at column {index} needs an explicit "
                    f"mapping for {key!r}"
                )
        else:
            key = name
        internal = mapping.field_map.get(key)
        if internal is None:
            continue
        if internal not in schema.fields:
            raise MappingError(
                f"mapping field {internal!r} is not in schema {schema.label}"
            )
        result[index] = internal
    return result


@dataclass(frozen=True)
class MappingResult:
    """Internal fields, discarded fields and validation reasons for a record. (G-1058)"""

    data: dict[str, Any]
    unknown: list[tuple[str, Any]]
    violations: list[Violation]


def _coerce_value(
    value: Any, rule: Mapping[str, Any], path: str, violations: list[Violation]
) -> Any:
    kind = rule.get("type", "string")
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped == "" or lowered_null(stripped):
            return None
        if kind == "integer":
            if stripped == "":
                return None
            try:
                return int(stripped)
            except ValueError:
                _add_violation(violations, {"left": 1}, path, "type", "expected an integer")
                return value
        if kind == "number":
            if stripped == "":
                return None
            try:
                return float(stripped)
            except ValueError:
                _add_violation(violations, {"left": 1}, path, "type", "expected a number")
                return value
        if kind == "boolean":
            lowered = stripped.lower()
            if lowered in {"true", "1", "yes"}:
                return True
            if lowered in {"false", "0", "no"}:
                return False
            _add_violation(violations, {"left": 1}, path, "type", "expected a boolean")
            return value
        if kind == "string":
            return value
    expected = {
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "string": lambda v: isinstance(v, str),
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "null": lambda v: v is None,
    }.get(kind)
    if expected is not None and not expected(value):
        _add_violation(violations, {"left": 1}, path, "type", f"expected {kind}")
    return value


def lowered_null(text: str) -> bool:
    """Recognise the CSV/JSON spellings of null used by the mapper."""
    return text.lower() in {"", "null", "none", "na", "n/a"}


def _validation_document(
    schema: SchemaDefinition, data: Mapping[str, Any]
) -> dict[str, Any]:
    """Build a schema that permits explicit nulls on nullable fields."""
    document = dict(schema.document)
    properties: dict[str, Any] = {}
    for name, rule in schema.fields.items():
        child = dict(rule)
        if name in data and data[name] is None:
            kind = child.get("type")
            if isinstance(kind, str):
                child["type"] = [kind, "null"]
            elif isinstance(kind, list) and "null" not in kind:
                child["type"] = list(kind) + ["null"]
        properties[name] = child
    document["properties"] = properties
    return document


def map_record(
    value: Any,
    headers: Sequence[str] | None,
    mapping: ColumnMapping,
    schema: SchemaDefinition,
) -> MappingResult:
    """Apply a saved mapping and per-column rules, including nullability. (G-1058)"""
    if not isinstance(mapping, ColumnMapping) or not isinstance(schema, SchemaDefinition):
        raise MappingError("mapping and schema are required")
    data: dict[str, Any] = {}
    unknown: list[tuple[str, Any]] = []
    violations: list[Violation] = []
    if isinstance(value, dict):
        for external, raw in value.items():
            internal = mapping.field_map.get(str(external))
            if internal is None or internal not in schema.fields:
                unknown.append((str(external), raw))
            elif internal in data:
                _add_violation(
                    violations, {"left": DEFAULT_MAX_VIOLATIONS}, f"$.{internal}",
                    "duplicate_mapping", "two external fields map to the same internal field",
                )
            else:
                data[internal] = raw
    elif isinstance(value, (list, tuple)) and headers is not None:
        resolved = resolve_mapping(headers, mapping, schema)
        if len(value) != len(headers):
            _add_violation(
                violations, {"left": DEFAULT_MAX_VIOLATIONS}, "$", "column_count",
                f"expected {len(headers)} columns, got {len(value)}",
            )
        for index, raw in enumerate(value):
            internal = resolved.get(index)
            if internal is None:
                if index < len(headers):
                    unknown.append((headers[index], raw))
                continue
            if internal in data:
                _add_violation(
                    violations, {"left": DEFAULT_MAX_VIOLATIONS}, f"$.{internal}",
                    "duplicate_mapping", "two columns map to the same internal field",
                )
            else:
                data[internal] = raw
    else:
        _add_violation(
            violations, {"left": DEFAULT_MAX_VIOLATIONS}, "$", "record_type",
            "record must be an object or a CSV row",
        )

    for name, raw in list(data.items()):
        rule = schema.fields[name]
        data[name] = _coerce_value(raw, rule, f"$.{name}", violations)
    for name, rule in schema.fields.items():
        nullable = rule.get("nullable", True)
        if name in data and data[name] is None and nullable is False:
            _add_violation(
                violations, {"left": DEFAULT_MAX_VIOLATIONS}, f"$.{name}", "null",
                "field is not nullable",
            )
        if name not in data and name in schema.required:
            _add_violation(
                violations, {"left": DEFAULT_MAX_VIOLATIONS}, f"$.{name}", "required",
                "field is required",
            )
    violations.extend(
        validate_json_schema(
            data, _validation_document(schema, data),
            max_violations=DEFAULT_MAX_VIOLATIONS,
        )
    )
    # A required field absent from the input is reported once by the mapper.
    return MappingResult(data, unknown, _dedupe_violations(violations))


def _dedupe_violations(violations: Sequence[Violation]) -> list[Violation]:
    seen: set[tuple[str, str, str]] = set()
    result: list[Violation] = []
    for item in violations:
        key = (item.path, item.code, item.message)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


class MappingStore:
    """Local catalogue of saved column mappings (G-1060)."""

    def __init__(self, state_path: str | Path | None = None) -> None:
        self.state_path = _path(state_path, "state_path") if state_path is not None else None
        self._mappings: dict[str, dict[str, ColumnMapping]] = {}
        if self.state_path is not None and self.state_path.exists():
            self._load()

    def _load(self) -> None:
        assert self.state_path is not None
        try:
            if self.state_path.stat().st_size > 16 * 1024 * 1024:
                raise MappingError("mapping catalogue is too large")
            with self.state_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as error:
            raise MappingError(f"cannot load mapping catalogue: {error}") from error
        if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
            raise MappingError("unsupported mapping catalogue version")
        entries = payload.get("mappings")
        if not isinstance(entries, dict):
            raise MappingError("mapping catalogue has no mappings map")
        for name, versions in entries.items():
            if not isinstance(versions, dict):
                raise MappingError("invalid mapping versions entry")
            for version, raw in versions.items():
                mapping = ColumnMapping.from_dict(raw)
                if mapping.name != name or mapping.version != version:
                    raise MappingError("mapping entry has inconsistent identity")
                self._mappings.setdefault(name, {})[version] = mapping

    def _save(self) -> None:
        if self.state_path is None:
            return
        _atomic_write(
            self.state_path,
            {
                "version": STATE_VERSION,
                "mappings": {
                    name: {version: item.as_dict() for version, item in versions.items()}
                    for name, versions in self._mappings.items()
                },
            },
        )

    def save(self, mapping: ColumnMapping, *, replace: bool = False) -> None:
        if not isinstance(mapping, ColumnMapping):
            raise MappingError("mapping must be a ColumnMapping")
        versions = self._mappings.setdefault(mapping.name, {})
        existing = versions.get(mapping.version)
        if existing is not None and not replace:
            if existing.fingerprint != mapping.fingerprint:
                raise MappingError(f"{mapping.label} already exists with a different definition")
            return
        versions[mapping.version] = mapping
        self._save()

    def get(self, name: str, version: str) -> ColumnMapping:
        mapping = self._mappings.get(_text(name, "name"), {}).get(_text(version, "version"))
        if mapping is None:
            raise MappingError(f"mapping {name}@{version} is not saved")
        return mapping

    def resolve(self, name: str, constraint: str = "latest") -> ColumnMapping:
        versions = self._mappings.get(_text(name, "name"))
        if not versions:
            raise MappingError(f"mapping {name} is not saved")
        if constraint == "latest":
            version = max(versions, key=_semver_sort)
        elif constraint in versions:
            version = constraint
        else:
            raise MappingError(f"mapping {name} has no version {constraint}")
        return versions[version]

    def list(self) -> list[str]:
        return sorted(
            f"{name}@{version}"
            for name, versions in self._mappings.items()
            for version in versions
        )


# ---------------------------------------------------------------------------
# Versioned normalization transforms (G-1074)


@dataclass(frozen=True)
class Transform:
    """A pure, versioned function applied to string fields. (G-1074)"""

    name: str
    version: str
    fn: Callable[[Any], Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _field_name(self.name, "transform name"))
        object.__setattr__(self, "version", _text(self.version, "transform version", 64))
        parse_semver(self.version, "transform version")
        if not callable(self.fn):
            raise IngestError("transform fn must be callable")

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"


def _trim(value: Any) -> Any:
    return value.strip() if isinstance(value, str) else value


def _collapse_ws(value: Any) -> Any:
    return re.sub(r"\s+", " ", value.strip()) if isinstance(value, str) else value


BUILTIN_TRANSFORMS = (
    Transform("trim", "1.0.0", _trim),
    Transform("lower", "1.0.0", lambda v: v.lower() if isinstance(v, str) else v),
    Transform("upper", "1.0.0", lambda v: v.upper() if isinstance(v, str) else v),
    Transform("collapse_ws", "1.0.0", _collapse_ws),
    Transform("nfkc", "1.0.0", lambda v: unicodedata.normalize("NFKC", v) if isinstance(v, str) else v),
)


class TransformRegistry:
    """Named, versioned transforms with deterministic application order. (G-1074)"""

    def __init__(self, transforms: Sequence[Transform] | None = None) -> None:
        self._transforms: dict[str, dict[str, Transform]] = {}
        for builtin in BUILTIN_TRANSFORMS:
            self.register(builtin)
        for item in transforms or ():
            self.register(item)

    def register(self, transform: Transform, *, replace: bool = False) -> None:
        if not isinstance(transform, Transform):
            raise IngestError("transform must be a Transform")
        versions = self._transforms.setdefault(transform.name, {})
        if transform.version in versions and not replace:
            raise IngestError(f"transform {transform.label} is already registered")
        versions[transform.version] = transform

    def get(self, name: str, version: str | None = None) -> Transform:
        versions = self._transforms.get(_field_name(name, "transform name"))
        if not versions:
            raise IngestError(f"transform {name} is not registered")
        if version is None:
            return versions[max(versions, key=_semver_sort)]
        chosen = versions.get(_text(version, "transform version", 64))
        if chosen is None:
            raise IngestError(f"transform {name}@{version} is not registered")
        return chosen

    def resolve(self, label: str) -> Transform:
        text = _text(label, "transform label", 128)
        if "@" in text:
            name, version = text.rsplit("@", 1)
            return self.get(name, version)
        return self.get(text)

    def labels(self) -> list[str]:
        return sorted(
            f"{name}@{version}"
            for name, versions in self._transforms.items()
            for version in versions
        )

    def apply_chain(
        self, labels: Sequence[str] | None, data: Mapping[str, Any]
    ) -> tuple[dict[str, Any], dict[str, str | None]]:
        """Apply transforms to every string field, in the given order.

        Returns the new data and a per-field label of the last transform that
        actually ran on it (``None`` for non-string values).
        """
        result = dict(data)
        applied: dict[str, str | None] = {}
        for label in labels or ():
            transform = self.resolve(label)
            for name, value in list(result.items()):
                if not isinstance(value, str):
                    applied.setdefault(name, None)
                    continue
                try:
                    result[name] = transform.fn(value)
                except Exception as error:
                    raise IngestError(
                        f"transform {transform.label} failed on field {name!r}: {error}"
                    ) from error
                applied[name] = transform.label
        for name in result:
            applied.setdefault(name, None)
        return result, applied


def compare_transforms(
    data: Mapping[str, Any],
    registry: TransformRegistry,
    left: Sequence[str] | None,
    right: Sequence[str] | None,
) -> dict[str, Any]:
    """Compare two versioned transform chains on the same data (G-1074)."""
    left_data, _ = registry.apply_chain(left, data)
    right_data, _ = registry.apply_chain(right, data)
    changed = sorted(
        name for name in set(left_data) | set(right_data)
        if canonical_hash(left_data.get(name)) != canonical_hash(right_data.get(name))
    )
    return {
        "left": left_data,
        "right": right_data,
        "left_hash": canonical_hash(left_data),
        "right_hash": canonical_hash(right_data),
        "equal": changed == [],
        "changed_fields": changed,
    }


# ---------------------------------------------------------------------------
# Raw fragments and unknown-object storage (G-1055, G-1068, G-1069)


@dataclass(frozen=True)
class RawFragment:
    """Byte-level reference to the source fragment behind a record. (G-1055, G-1068)"""

    first_line: int
    last_line: int
    offset: int
    length: int
    sha256: str
    raw: bytes
    replacements: int
    encoding: str

    @classmethod
    def from_lines(cls, lines: Sequence[DecodedLine]) -> RawFragment:
        if not lines:
            raise IngestError("cannot build a raw fragment without lines")
        first, last = lines[0], lines[-1]
        raw = b"".join(line.raw for line in lines)
        return cls(
            first_line=first.number,
            last_line=last.number,
            offset=first.offset,
            length=last.end_offset - first.offset,
            sha256=hashlib.sha256(raw).hexdigest(),
            raw=raw,
            replacements=sum(line.replacements for line in lines),
            encoding=first.encoding,
        )

    @property
    def end_offset(self) -> int:
        return self.offset + self.length

    def as_ref(self) -> dict[str, Any]:
        return {
            "first_line": self.first_line,
            "last_line": self.last_line,
            "offset": self.offset,
            "length": self.length,
            "sha256": self.sha256,
            "encoding": self.encoding,
            "replacements": self.replacements,
            "ref": f"{self.sha256}:{self.offset}:{self.length}",
        }

    def as_record(self, reason: str) -> dict[str, Any]:
        payload = self.as_ref()
        payload["reason"] = reason
        payload["raw_base64"] = base64.b64encode(self.raw).decode("ascii")
        return payload

    @classmethod
    def from_record(cls, payload: Mapping[str, Any]) -> RawFragment:
        try:
            raw = base64.b64decode(payload["raw_base64"], validate=True)
        except (KeyError, ValueError) as error:
            raise IngestError(f"invalid raw fragment record: {error}") from error
        return cls(
            first_line=int(payload["first_line"]),
            last_line=int(payload["last_line"]),
            offset=int(payload["offset"]),
            length=int(payload["length"]),
            sha256=str(payload["sha256"]),
            raw=raw,
            replacements=int(payload["replacements"]),
            encoding=str(payload["encoding"]),
        )


class RawFragmentStore:
    """Append-only local copies of raw bytes that need preservation. (G-1055, G-1068)"""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = _path(path, "path") if path is not None else None
        self._entries: dict[str, dict[str, Any]] = {}
        if self.path is not None and self.path.exists():
            for entry in _read_jsonl(self.path):
                fragment = RawFragment.from_record(entry)
                self._entries[fragment.sha256] = entry

    def add(self, fragment: RawFragment, *, reason: str) -> None:
        if not isinstance(fragment, RawFragment):
            raise IngestError("fragment must be a RawFragment")
        record = fragment.as_record(reason)
        self._entries[fragment.sha256] = record
        if self.path is not None:
            _append_jsonl(self.path, record)

    def get(self, digest: str) -> dict[str, Any] | None:
        return self._entries.get(_text(digest, "digest", 128))

    def entries(self) -> list[dict[str, Any]]:
        return [self._entries[key] for key in sorted(self._entries)]

    def __len__(self) -> int:
        return len(self._entries)


class UnknownStore:
    """Separate store for fields a schema does not recognise (G-1069)."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = _path(path, "path") if path is not None else None
        self._entries: list[dict[str, Any]] = []
        if self.path is not None and self.path.exists():
            self._entries = list(_read_jsonl(self.path))

    def add(
        self, *, line: int, fragment: str, field: str, value: Any, reason: str
    ) -> None:
        entry = {
            "line": _bounded_int(line, "line", 1, 2**63 - 1),
            "fragment": _text(fragment, "fragment", 128),
            "field": _text(field, "field", MAX_FIELD_NAME_CHARS * 2),
            "value": value,
            "reason": _text(reason, "reason", 128),
        }
        canonical_json(entry)  # fail early on non-JSON values
        self._entries.append(entry)
        if self.path is not None:
            _append_jsonl(self.path, entry)

    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)


# ---------------------------------------------------------------------------
# Record iteration, preview and pre-flight validation (G-1057, G-1061)


@dataclass(frozen=True)
class RecordCandidate:
    """One parsed (or unparsable) record with its raw fragment. (G-1055)"""

    fragment: RawFragment
    value: Any
    headers: tuple[str, ...] | None
    blank: bool = False
    error: str | None = None


class _CsvLineFeed:
    """Feed decoded lines to ``csv.reader`` and remember each row's lines."""

    def __init__(self, lines: Iterator[DecodedLine]) -> None:
        self._lines = lines
        self.current: list[DecodedLine] = []

    def __iter__(self) -> _CsvLineFeed:
        return self

    def __next__(self) -> str:
        line = next(self._lines)
        self.current.append(line)
        # csv.reader joins physical lines itself; restore the separator that
        # iter_decoded_lines removed so quoted multi-line fields keep it.
        return line.text + "\n"

    def consume(self) -> list[DecodedLine]:
        used, self.current = self.current, []
        return used


def iter_raw_records(
    path: str | Path,
    fmt: str,
    info: EncodingInfo,
    *,
    headers: Sequence[str] | None = None,
    delimiter: str = ",",
    start_offset: int = 0,
    line_number_base: int = 0,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> Iterator[RecordCandidate]:
    """Yield records from a local JSONL or CSV file, with raw byte references. (G-1055)"""
    if fmt not in ("jsonl", "csv"):
        raise IngestError(f"unsupported format {fmt!r}")
    sep = _delimiter(delimiter)
    target = _path(path, "path")
    header_tuple: tuple[str, ...] | None = tuple(headers) if headers is not None else None
    offset = _bounded_int(start_offset, "start_offset", 0, 2**63 - 1)
    base = _bounded_int(line_number_base, "line_number_base", 0, 2**63 - 1)
    if fmt == "csv" and header_tuple is None:
        parsed = read_csv_header(target, info, delimiter=sep, max_line_bytes=max_line_bytes)
        header_tuple = parsed.headers
        offset = max(offset, parsed.offset)

    if fmt == "jsonl":
        for line in iter_decoded_lines(
            target, info, start_offset=offset, max_line_bytes=max_line_bytes,
            line_number_base=base,
        ):
            fragment = RawFragment.from_lines([line])
            if not line.text.strip():
                yield RecordCandidate(fragment, None, None, blank=True)
                continue
            try:
                value = json.loads(line.text)
            except json.JSONDecodeError as error:
                yield RecordCandidate(
                    fragment, None, None, error=f"invalid_json: {error}"
                )
            else:
                yield RecordCandidate(fragment, value, None)
        return

    feed = _CsvLineFeed(
        iter_decoded_lines(
            target, info, start_offset=offset, max_line_bytes=max_line_bytes,
            line_number_base=base,
        )
    )
    reader = csv.reader(feed, delimiter=sep)
    while True:
        try:
            row = next(reader)
        except StopIteration:
            break
        except csv.Error as error:
            used = feed.consume()
            if used:
                yield RecordCandidate(
                    RawFragment.from_lines(used), None, header_tuple,
                    error=f"invalid_csv: {error}",
                )
            break
        used = feed.consume() or [decoded_line(b"", info.encoding)]
        fragment = RawFragment.from_lines(used)
        if not any(cell.strip() for cell in row):
            yield RecordCandidate(fragment, None, header_tuple, blank=True)
        else:
            yield RecordCandidate(fragment, list(row), header_tuple)


def _preview_value(value: Any, limit: int) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


@dataclass(frozen=True)
class Preview:
    """Bounded sample of a dataset, produced without writing anything. (G-1061)"""

    path: str
    format: str
    encoding: EncodingInfo
    header: tuple[str, ...]
    duplicates: dict[str, int]
    sample: list[dict[str, Any]]
    accepted: int
    rejected: int
    ignored: int
    truncated: bool

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["encoding"] = self.encoding.as_dict()
        payload["header"] = list(self.header)
        return payload


def preview_dataset(
    path: str | Path,
    *,
    schema: SchemaDefinition | None = None,
    mapping: ColumnMapping | None = None,
    fmt: str | None = None,
    info: EncodingInfo | None = None,
    delimiter: str = ",",
    max_records: int = DEFAULT_PREVIEW_RECORDS,
    max_preview_chars: int = MAX_PREVIEW_CHARS,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> Preview:
    """Read a small sample and report how it would be mapped (G-1061)."""
    budget = _bounded_int(max_records, "max_records", 1, 10_000)
    chars = _bounded_int(max_preview_chars, "max_preview_chars", 20, 10_000)
    target = _path(path, "path")
    chosen = info or detect_encoding(target)
    chosen_fmt = fmt or detect_format(target, chosen)
    sep = _delimiter(delimiter)
    header = (
        read_csv_header(target, chosen, delimiter=sep, max_line_bytes=max_line_bytes)
        if chosen_fmt == "csv"
        else CsvHeader((), {}, 0, 0, None)
    )
    active = mapping or (identity_mapping(schema) if schema is not None else None)
    if active is not None and schema is None:
        raise IngestError("preview mapping requires a schema")
    sample: list[dict[str, Any]] = []
    accepted = rejected = ignored = 0
    truncated = False
    candidates = iter_raw_records(
        target,
        chosen_fmt,
        chosen,
        headers=header.headers if chosen_fmt == "csv" else None,
        delimiter=sep,
        start_offset=header.offset,
        line_number_base=header.line_number,
        max_line_bytes=max_line_bytes,
    )
    for candidate in candidates:
        if len(sample) >= budget:
            truncated = True
            break
        if candidate.blank:
            ignored += 1
            continue
        entry: dict[str, Any] = {
            "line": candidate.fragment.first_line,
            "offset": candidate.fragment.offset,
            "sha256": candidate.fragment.sha256,
            "encoding": chosen.encoding,
            "replacements": candidate.fragment.replacements,
            "valid": candidate.error is None,
            "fields": {},
            "unknown_fields": [],
            "violations": [],
            "error": candidate.error,
        }
        if candidate.error is None:
            if active is not None and schema is not None:
                result = map_record(candidate.value, candidate.headers, active, schema)
                entry["fields"] = {
                    name: _preview_value(value, chars)
                    for name, value in result.data.items()
                }
                entry["unknown_fields"] = [name for name, _ in result.unknown]
                entry["violations"] = [item.as_dict() for item in result.violations]
                entry["valid"] = not result.violations
            elif isinstance(candidate.value, dict):
                entry["fields"] = {
                    str(name): _preview_value(value, chars)
                    for name, value in candidate.value.items()
                }
            else:
                entry["fields"] = {"row": _preview_value(candidate.value, chars)}
        if entry["valid"]:
            accepted += 1
        else:
            rejected += 1
        sample.append(entry)
    return Preview(
        path=str(target),
        format=chosen_fmt,
        encoding=chosen,
        header=header.headers,
        duplicates=dict(header.duplicates),
        sample=sample,
        accepted=accepted,
        rejected=rejected,
        ignored=ignored,
        truncated=truncated,
    )


@dataclass(frozen=True)
class PreflightReport:
    """Result of validating a whole source before any import begins. (G-1057)"""

    format: str
    encoding: EncodingInfo
    schema_label: str
    accepted: int
    rejected: int
    ignored: int
    violations: list[Violation]

    @property
    def valid(self) -> bool:
        return self.rejected == 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "encoding": self.encoding.as_dict(),
            "schema": self.schema_label,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "ignored": self.ignored,
            "valid": self.valid,
            "violations": [item.as_dict() for item in self.violations],
        }


def preflight_dataset(
    path: str | Path,
    *,
    schema: SchemaDefinition,
    mapping: ColumnMapping | None = None,
    fmt: str | None = None,
    info: EncodingInfo | None = None,
    delimiter: str = ",",
    max_violations: int = DEFAULT_MAX_VIOLATIONS,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
) -> PreflightReport:
    """Validate every record against a JSON Schema before importing (G-1057)."""
    if not isinstance(schema, SchemaDefinition):
        raise SchemaError("schema must be a SchemaDefinition")
    budget = _bounded_int(max_violations, "max_violations", 1, 100_000)
    target = _path(path, "path")
    chosen = info or detect_encoding(target)
    chosen_fmt = fmt or detect_format(target, chosen)
    sep = _delimiter(delimiter)
    header = (
        read_csv_header(target, chosen, delimiter=sep, max_line_bytes=max_line_bytes)
        if chosen_fmt == "csv"
        else CsvHeader((), {}, 0, 0, None)
    )
    active = mapping or identity_mapping(schema)
    violations: list[Violation] = []
    accepted = rejected = ignored = 0
    for candidate in iter_raw_records(
        target,
        chosen_fmt,
        chosen,
        headers=header.headers if chosen_fmt == "csv" else None,
        delimiter=sep,
        start_offset=header.offset,
        line_number_base=header.line_number,
        max_line_bytes=max_line_bytes,
    ):
        if candidate.blank:
            ignored += 1
            continue
        if candidate.error is not None:
            rejected += 1
            if len(violations) < budget:
                violations.append(Violation("$", "parse", candidate.error))
            continue
        result = map_record(candidate.value, candidate.headers, active, schema)
        if result.violations:
            rejected += 1
            if len(violations) < budget:
                violations.extend(result.violations[: budget - len(violations)])
        else:
            accepted += 1
    return PreflightReport(
        format=chosen_fmt, encoding=chosen, schema_label=schema.label,
        accepted=accepted, rejected=rejected, ignored=ignored, violations=violations,
    )


# ---------------------------------------------------------------------------
# Quarantine, inspection and targeted reprocessing (G-1071..G-1073)


@dataclass(frozen=True)
class QuarantineEntry:
    """A rejected record with enough local information to reprocess it. (G-1071)"""

    batch_id: str
    line: int
    offset: int
    digest: str
    encoding: str
    format: str
    raw_base64: str
    reasons: list[dict[str, str]]
    schema_label: str
    schema_fingerprint: str
    mapping_label: str
    mapping_fingerprint: str
    value_preview: str
    headers: tuple[str, ...] = ()
    delimiter: str = ","

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["headers"] = list(self.headers)
        return payload

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> QuarantineEntry:
        if not isinstance(payload, Mapping):
            raise QuarantineError("quarantine entry must be an object")
        try:
            return cls(
                batch_id=str(payload["batch_id"]),
                line=int(payload["line"]),
                offset=int(payload["offset"]),
                digest=str(payload["digest"]),
                encoding=str(payload["encoding"]),
                format=str(payload["format"]),
                raw_base64=str(payload["raw_base64"]),
                reasons=[dict(item) for item in payload["reasons"]],
                schema_label=str(payload["schema_label"]),
                schema_fingerprint=str(payload["schema_fingerprint"]),
                mapping_label=str(payload["mapping_label"]),
                mapping_fingerprint=str(payload["mapping_fingerprint"]),
                value_preview=str(payload["value_preview"]),
                headers=tuple(payload.get("headers", ())),
                delimiter=str(payload.get("delimiter", ",")),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise QuarantineError(f"invalid quarantine entry: {error}") from error


class Quarantine:
    """Append-only local quarantine queue with an inspection helper. (G-1071)"""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = _path(path, "path") if path is not None else None
        self._entries: list[QuarantineEntry] = []
        if self.path is not None and self.path.exists():
            self._entries = [
                QuarantineEntry.from_dict(item) for item in _read_jsonl(self.path)
            ]

    def add(self, entry: QuarantineEntry) -> None:
        if not isinstance(entry, QuarantineEntry):
            raise QuarantineError("entry must be a QuarantineEntry")
        self._entries.append(entry)
        if self.path is not None:
            _append_jsonl(self.path, entry.as_dict())

    def entries(self) -> list[QuarantineEntry]:
        return list(self._entries)

    def inspect(
        self, *, code: str | None = None, line: int | None = None,
        limit: int = DEFAULT_QUARANTINE_LIMIT,
    ) -> list[dict[str, Any]]:
        """Filter quarantined records by reason code or line (G-1072)."""
        budget = _bounded_int(limit, "limit", 1, 10_000)
        result: list[dict[str, Any]] = []
        for entry in self.entries():
            if line is not None and entry.line != line:
                continue
            if code is not None and not any(
                item.get("code") == code for item in entry.reasons
            ):
                continue
            result.append(entry.as_dict())
            if len(result) >= budget:
                break
        return result

    def affected(
        self, mapping: ColumnMapping, schema: SchemaDefinition
    ) -> list[QuarantineEntry]:
        return [
            entry for entry in self.entries()
            if entry.mapping_fingerprint != mapping.fingerprint
            or entry.schema_fingerprint != schema.fingerprint
        ]

    def replace_entries(self, entries: Sequence[QuarantineEntry]) -> None:
        """Atomically replace the queue, used after a targeted reprocess."""
        self._entries = list(entries)
        if self.path is not None:
            _write_jsonl(self.path, [entry.as_dict() for entry in self.entries()])

    def __len__(self) -> int:
        return len(self._entries)


def inspect_quarantine(
    path: str | Path, *, code: str | None = None, line: int | None = None,
    limit: int = DEFAULT_QUARANTINE_LIMIT,
) -> list[dict[str, Any]]:
    """Convenience wrapper for :meth:`Quarantine.inspect` on a local file. (G-1072)"""
    return Quarantine(path).inspect(code=code, line=line, limit=limit)


@dataclass(frozen=True)
class NormalizedRecord:
    """Normalized data plus provenance, raw reference and canonical hash. (G-1067, G-1068, G-1069, G-1070)"""

    data: dict[str, Any]
    provenance: dict[str, dict[str, Any]]
    fragment: dict[str, Any]
    unknown: list[dict[str, Any]]
    warnings: list[dict[str, Any]]
    canonical_hash: str
    line: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_candidate(
    candidate: RecordCandidate,
    *,
    mapping: ColumnMapping,
    schema: SchemaDefinition,
    registry: TransformRegistry,
    transform_labels: Sequence[str] | None,
    parser_version: str,
) -> tuple[NormalizedRecord | None, list[Violation], list[tuple[str, Any]]]:
    result = map_record(candidate.value, candidate.headers, mapping, schema)
    if result.violations:
        return None, result.violations, result.unknown
    data, applied = registry.apply_chain(transform_labels, result.data)
    post = validate_json_schema(data, _validation_document(schema, data))
    if post:
        return None, post, result.unknown
    provenance = {
        name: {
            "schema": schema.label,
            "schema_fingerprint": schema.fingerprint,
            "parser": parser_version,
            "transform": applied.get(name),
        }
        for name in data
    }
    unknown = [
        {"field": name, "value": value, "reason": "field_not_in_schema"}
        for name, value in result.unknown[:DEFAULT_MAX_VIOLATIONS]
    ]
    warnings = [
        {
            "code": "UNKNOWN_FIELD_DISCARDED",
            "line": candidate.fragment.first_line,
            "field": name,
        }
        for name, _ in result.unknown[:DEFAULT_MAX_VIOLATIONS]
    ]
    record = NormalizedRecord(
        data=data,
        provenance=provenance,
        fragment=candidate.fragment.as_ref(),
        unknown=unknown,
        warnings=warnings,
        canonical_hash=canonical_hash(data),
        line=candidate.fragment.first_line,
    )
    return record, [], result.unknown


def _entry_from_candidate(
    candidate: RecordCandidate,
    reasons: Sequence[Violation | dict[str, str]],
    *,
    batch_id: str,
    mapping: ColumnMapping,
    schema: SchemaDefinition,
    fmt: str = "jsonl",
) -> QuarantineEntry:
    formatted: list[dict[str, str]] = []
    for item in reasons:
        formatted.append(item.as_dict() if isinstance(item, Violation) else dict(item))
    value = candidate.value
    preview = (
        _preview_value(value, MAX_PREVIEW_CHARS)
        if not candidate.error
        else candidate.error
    )
    return QuarantineEntry(
        batch_id=batch_id,
        line=candidate.fragment.first_line,
        offset=candidate.fragment.offset,
        digest=candidate.fragment.sha256,
        encoding=candidate.fragment.encoding,
        format=fmt,
        raw_base64=base64.b64encode(candidate.fragment.raw).decode("ascii"),
        reasons=formatted,
        schema_label=schema.label,
        schema_fingerprint=schema.fingerprint,
        mapping_label=mapping.label,
        mapping_fingerprint=mapping.fingerprint,
        value_preview=preview[:MAX_PREVIEW_CHARS],
        headers=tuple(candidate.headers or ()),
    )


def reprocess_quarantine(
    path: str | Path,
    *,
    schema: SchemaDefinition,
    mapping: ColumnMapping,
    registry: TransformRegistry | None = None,
    transform_labels: Sequence[str] | None = None,
    parser_version: str = PARSER_VERSION,
    output_path: str | Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Re-run only quarantined rows affected by a new mapping/schema (G-1073).

    Unaffected rows are untouched. Accepted rows leave the queue; rows that
    still fail are written back with their new reasons when ``output_path`` is
    supplied. The original queue is never modified unless ``output_path``
    explicitly points at it.
    """
    if not isinstance(schema, SchemaDefinition) or not isinstance(mapping, ColumnMapping):
        raise QuarantineError("schema and mapping are required")
    queue = Quarantine(path)
    chosen = registry or TransformRegistry()
    selected = queue.entries() if force else queue.affected(mapping, schema)
    selected_ids = {
        (entry.batch_id, entry.line, entry.offset, entry.digest)
        for entry in selected
    }
    selected_lines = {entry.line for entry in selected}
    accepted_records: list[NormalizedRecord] = []
    rejected_entries: list[QuarantineEntry] = []
    newly_accepted: list[int] = []
    newly_rejected: list[int] = []
    for entry in selected:
        fragment = decoded_line(
            base64.b64decode(entry.raw_base64, validate=True),
            entry.encoding,
            number=entry.line,
            offset=entry.offset,
        )
        if entry.format == "jsonl":
            try:
                value = json.loads(fragment.text)
            except json.JSONDecodeError as error:
                value = None
                reasons: list[Violation] = [Violation("$", "invalid_json", str(error))]
            else:
                reasons = []
        else:
            try:
                value = next(csv.reader([fragment.text], delimiter=_delimiter(entry.delimiter)))
            except (csv.Error, StopIteration) as error:
                value = None
                reasons = [Violation("$", "invalid_csv", str(error))]
            else:
                reasons = []
        candidate = RecordCandidate(
            RawFragment.from_lines([fragment]), value, tuple(entry.headers) or None
        )
        if not reasons:
            record, reasons, _unknown = _normalize_candidate(
                candidate,
                mapping=mapping,
                schema=schema,
                registry=chosen,
                transform_labels=transform_labels,
                parser_version=parser_version,
            )
            if record is not None:
                accepted_records.append(record)
                newly_accepted.append(entry.line)
                continue
        rejected_entries.append(
            _entry_from_candidate(
                candidate, reasons, batch_id=entry.batch_id,
                mapping=mapping, schema=schema, fmt=entry.format,
            )
        )
        newly_rejected.append(entry.line)
    remaining = [
        entry for entry in queue.entries()
        if (entry.batch_id, entry.line, entry.offset, entry.digest) not in selected_ids
    ] + rejected_entries
    if output_path is not None:
        Quarantine(output_path).replace_entries(remaining)
    return {
        "affected": sorted(selected_lines),
        "unaffected": len(queue) - len(selected),
        "accepted": len(accepted_records),
        "rejected": len(rejected_entries),
        "records": [item.as_dict() for item in accepted_records],
        "accepted_lines": sorted(newly_accepted),
        "rejected_lines": sorted(newly_rejected),
        "remaining": len(remaining),
        "output": str(output_path) if output_path is not None else None,
    }


# ---------------------------------------------------------------------------
# Import pipeline: counts, errors, resume, idempotency and batch IDs


@dataclass(frozen=True)
class ImportReport:
    """Summary of one import run (G-1062, G-1063)."""

    source_id: str
    batch_id: str
    status: str
    format: str
    encoding: dict[str, Any]
    accepted: int
    rejected: int
    ignored: int
    batch_count: int
    resumed_from: int
    warnings: list[dict[str, Any]]
    errors: list[dict[str, Any]]
    normalized: list[NormalizedRecord]
    quarantine_count: int
    unknown_count: int

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["normalized"] = [item.as_dict() for item in self.normalized]
        return payload


def write_error_report(path: str | Path, entries: Sequence[Mapping[str, Any]]) -> Path:
    """Write one JSONL error per rejected line, with its reason (G-1063)."""
    target = _path(path, "error_report")
    records: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise IngestError("error entries must be mappings")
        record = dict(entry)
        for key in ("line", "code", "message"):
            if key not in record:
                raise IngestError(f"error entry is missing {key!r}")
        canonical_json(record)
        records.append(record)
    _write_jsonl(target, records)
    return target


class ImportPipeline:
    """Local ingestion engine with restartable, idempotent batches. (G-1062, G-1064, G-1065)

    All artifacts are explicit local paths passed to the constructor. When a
    path is omitted the corresponding state stays in memory only, so the same
    pipeline can be used without any filesystem writes besides reading the
    source file.
    """

    def __init__(
        self,
        *,
        state_path: str | Path | None = None,
        errors_path: str | Path | None = None,
        quarantine_path: str | Path | None = None,
        unknown_path: str | Path | None = None,
        fragments_path: str | Path | None = None,
        batches_path: str | Path | None = None,
        parser_version: str = PARSER_VERSION,
        transforms: TransformRegistry | None = None,
    ) -> None:
        self.state_path = _path(state_path, "state_path") if state_path is not None else None
        self.errors_path = _path(errors_path, "errors_path") if errors_path is not None else None
        self.batches_path = (
            _path(batches_path, "batches_path") if batches_path is not None else None
        )
        self.parser_version = _text(parser_version, "parser_version", 64)
        parse_semver(self.parser_version, "parser_version")
        self.transforms = transforms or TransformRegistry()
        self.quarantine = Quarantine(quarantine_path)
        self.unknown = UnknownStore(unknown_path)
        self.fragments = RawFragmentStore(fragments_path)
        self._batches: list[dict[str, Any]] = []
        if self.batches_path is not None and self.batches_path.exists():
            self._batches = list(_read_jsonl(self.batches_path))
        self._state: dict[str, dict[str, Any]] = {}
        if self.state_path is not None and self.state_path.exists():
            self._load_state()

    def _load_state(self) -> None:
        assert self.state_path is not None
        try:
            if self.state_path.stat().st_size > 64 * 1024 * 1024:
                raise ResumeError("ingestion state file is too large")
            with self.state_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as error:
            raise ResumeError(f"cannot load ingestion state: {error}") from error
        if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
            raise ResumeError("unsupported ingestion state version")
        jobs = payload.get("jobs")
        if not isinstance(jobs, dict):
            raise ResumeError("ingestion state has no jobs map")
        for name, job in jobs.items():
            if not isinstance(name, str) or not isinstance(job, dict):
                raise ResumeError("invalid ingestion state entry")
            required = (
                "batch_id", "manifest", "offset", "line_number", "status",
                "hashes", "batches", "accepted", "rejected", "ignored",
            )
            if any(key not in job for key in required):
                raise ResumeError("ingestion state entry has missing fields")
            if not isinstance(job["hashes"], list) or not isinstance(job["batches"], list):
                raise ResumeError("invalid ingestion state counters")
            self._state[name] = job

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        _atomic_write(
            self.state_path,
            {"version": STATE_VERSION, "jobs": self._state},
        )

    def snapshot(self, source_id: str) -> dict[str, Any] | None:
        """Return a copy of the checkpoint for one source, if present. (G-1064)"""
        job = self._state.get(_field_name(source_id, "source_id"))
        return json.loads(canonical_json(job)) if job is not None else None

    def reset(self, source_id: str | None = None) -> None:
        """Forget one source or all sources after an explicit decision."""
        if source_id is None:
            self._state.clear()
        else:
            self._state.pop(_field_name(source_id, "source_id"), None)
        self._save_state()

    def manifest(
        self,
        path: str | Path,
        *,
        source_id: str,
        schema: SchemaDefinition,
        mapping: ColumnMapping | None = None,
        fmt: str | None = None,
        info: EncodingInfo | None = None,
        delimiter: str = ",",
        transform_labels: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Describe the source inputs that determine a stable batch ID (G-1066)."""
        if not isinstance(schema, SchemaDefinition):
            raise SchemaError("schema must be a SchemaDefinition")
        name = _field_name(source_id, "source_id")
        active = mapping or identity_mapping(schema)
        sep = _delimiter(delimiter)
        target = _path(path, "path")
        chosen = info or detect_encoding(target)
        chosen_fmt = fmt or detect_format(target, chosen)
        digest = hashlib.sha256()
        size = 0
        with target.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
        header = (
            read_csv_header(target, chosen, delimiter=sep).headers
            if chosen_fmt == "csv"
            else ()
        )
        return {
            "source": name,
            "sha256": digest.hexdigest(),
            "size_bytes": size,
            "format": chosen_fmt,
            "encoding": chosen.encoding,
            "encoding_source": chosen.source,
            "delimiter": sep,
            "header": list(header),
            "schema": schema.label,
            "schema_fingerprint": schema.fingerprint,
            "mapping": active.label,
            "mapping_fingerprint": active.fingerprint,
            "parser_version": self.parser_version,
            "transforms": list(transform_labels or ()),
        }

    def run(
        self,
        path: str | Path,
        *,
        source_id: str,
        schema: SchemaDefinition,
        mapping: ColumnMapping | None = None,
        fmt: str | None = None,
        info: EncodingInfo | None = None,
        delimiter: str = ",",
        transform_labels: Sequence[str] | None = None,
        preflight: bool = False,
        strict_preflight: bool = True,
        resume: bool = True,
        max_records: int | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        keep_raw: bool = False,
    ) -> ImportReport:
        """Import a local source with confirmed batches and deduplication. (G-1062, G-1064, G-1065)"""
        if not isinstance(schema, SchemaDefinition):
            raise SchemaError("schema must be a SchemaDefinition")
        name = _field_name(source_id, "source_id")
        active = mapping or identity_mapping(schema)
        sep = _delimiter(delimiter)
        size_limit = (
            None if max_records is None
            else _bounded_int(max_records, "max_records", 1, 2**31 - 1)
        )
        batches = _bounded_int(batch_size, "batch_size", 1, 1_000_000)
        line_budget = _bounded_int(max_line_bytes, "max_line_bytes", 1, MAX_LINE_BYTES)
        target = _path(path, "path")
        chosen = info or detect_encoding(target)
        chosen_fmt = fmt or detect_format(target, chosen)
        header = (
            read_csv_header(target, chosen, delimiter=sep, max_line_bytes=line_budget)
            if chosen_fmt == "csv"
            else CsvHeader((), {}, 0, 0, None)
        )
        manifest = self.manifest(
            target, source_id=name, schema=schema, mapping=active, fmt=chosen_fmt,
            info=chosen, delimiter=sep, transform_labels=transform_labels,
        )
        batch_id = stable_batch_id(manifest)

        if preflight:
            checked = preflight_dataset(
                target, schema=schema, mapping=active, fmt=chosen_fmt, info=chosen,
                delimiter=sep, max_line_bytes=line_budget,
            )
            if strict_preflight and not checked.valid:
                first = checked.violations[0].as_dict() if checked.violations else {}
                raise SchemaError(
                    f"pre-flight rejected {checked.rejected} record(s); "
                    f"first reason: {first}"
                )

        state = self._state.get(name)
        previous_hashes: list[str] = []
        if state is not None and not resume:
            # A full re-read still keeps the accepted hashes so repeating an
            # import cannot duplicate records (G-1065).
            previous_hashes = list(state["hashes"])
            self._state.pop(name, None)
            state = None
        if state is not None and state["batch_id"] != batch_id:
            raise ResumeError(
                f"source {name} has a checkpoint for a different manifest; "
                "use a new source_id or call reset() first"
            )
        if state is not None and state["status"] == "completed":
            return ImportReport(
                source_id=name, batch_id=batch_id, status="completed",
                format=chosen_fmt, encoding=chosen.as_dict(), accepted=0,
                rejected=0, ignored=0, batch_count=len(state["batches"]),
                resumed_from=state["offset"], warnings=[], errors=[],
                normalized=[], quarantine_count=len(self.quarantine),
                unknown_count=len(self.unknown),
            )

        if state is None:
            offset = header.offset if chosen_fmt == "csv" else 0
            line_number = header.line_number
            state = {
                "batch_id": batch_id,
                "manifest": manifest,
                "offset": offset,
                "line_number": line_number,
                "status": "interrupted",
                "hashes": list(previous_hashes),
                "batches": [],
                "accepted": 0,
                "rejected": 0,
                "ignored": 0,
            }
            self._state[name] = state
        else:
            offset = state["offset"]
            line_number = state["line_number"]
        resumed_from = offset

        accepted = rejected = ignored = processed = 0
        warnings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        normalized: list[NormalizedRecord] = []
        pending: list[NormalizedRecord] = []
        pending_hashes: set[str] = set()
        seen = set(state["hashes"]) | set(previous_hashes)
        cursor_offset, cursor_line = int(state["offset"]), int(state["line_number"])
        status = "completed"
        confirmed_batches = len(state["batches"])

        def commit() -> None:
            nonlocal confirmed_batches
            batch = {
                "index": confirmed_batches,
                "batch_id": batch_id,
                "offset": cursor_offset,
                "line_number": cursor_line,
                "accepted": len(pending),
                "hashes": sorted(pending_hashes),
            }
            if self.batches_path is not None:
                _append_jsonl(self.batches_path, batch)
            self._batches.append(batch)
            state["batches"].append(batch)
            state["offset"] = cursor_offset
            state["line_number"] = cursor_line
            state["hashes"].extend(sorted(pending_hashes))
            state["accepted"] += len(pending)
            confirmed_batches += 1
            pending.clear()
            pending_hashes.clear()
            self._save_state()

        iterator = iter_raw_records(
            target, chosen_fmt, chosen,
            headers=header.headers if chosen_fmt == "csv" else None,
            delimiter=sep, start_offset=offset,
            line_number_base=state["line_number"], max_line_bytes=line_budget,
        )
        try:
            while True:
                if size_limit is not None and processed >= size_limit:
                    status = "interrupted"
                    break
                try:
                    candidate = next(iterator)
                except StopIteration:
                    break
                processed += 1
                cursor_offset = candidate.fragment.end_offset
                cursor_line = candidate.fragment.last_line
                if candidate.blank:
                    ignored += 1
                    continue
                if candidate.error is not None:
                    reasons = [Violation("$", "parse", candidate.error)]
                    entry = _entry_from_candidate(
                        candidate, reasons, batch_id=batch_id,
                        mapping=active, schema=schema, fmt=chosen_fmt,
                    )
                    self.quarantine.add(entry)
                    rejected += 1
                    errors.append({
                        "line": entry.line, "offset": entry.offset,
                        "batch_id": batch_id, "code": "parse",
                        "message": candidate.error, "sha256": entry.digest,
                    })
                    continue
                record, violations, unknown = _normalize_candidate(
                    candidate, mapping=active, schema=schema, registry=self.transforms,
                    transform_labels=transform_labels, parser_version=self.parser_version,
                )
                if record is None:
                    rejected += 1
                    error_items: list[dict[str, str]] = []
                    for violation in violations:
                        error_items.append(violation.as_dict())
                        errors.append({
                            "line": candidate.fragment.first_line,
                            "offset": candidate.fragment.offset,
                            "batch_id": batch_id,
                            "code": violation.code,
                            "message": violation.message,
                            "path": violation.path,
                            "sha256": candidate.fragment.sha256,
                        })
                    self.quarantine.add(_entry_from_candidate(
                        candidate, error_items, batch_id=batch_id,
                        mapping=active, schema=schema, fmt=chosen_fmt,
                    ))
                    continue
                if candidate.fragment.replacements or keep_raw:
                    self.fragments.add(
                        candidate.fragment,
                        reason="decoding_replacements" if candidate.fragment.replacements else "caller",
                    )
                for item in unknown:
                    self.unknown.add(
                        line=record.line, fragment=record.fragment["ref"],
                        field=item[0], value=item[1], reason="field_not_in_schema",
                    )
                warnings.extend(record.warnings)
                if record.canonical_hash in seen:
                    ignored += 1
                    continue
                seen.add(record.canonical_hash)
                pending_hashes.add(record.canonical_hash)
                pending.append(record)
                normalized.append(record)
                accepted += 1
                if len(pending) >= batches:
                    commit()
            if pending or cursor_offset != state["offset"]:
                commit()
        except Exception:
            state["status"] = "interrupted"
            self._save_state()
            raise

        state["status"] = status
        state["rejected"] += rejected
        state["ignored"] += ignored
        self._save_state()
        report = ImportReport(
            source_id=name, batch_id=batch_id, status=status, format=chosen_fmt,
            encoding=chosen.as_dict(), accepted=accepted, rejected=rejected,
            ignored=ignored, batch_count=confirmed_batches,
            resumed_from=resumed_from, warnings=warnings, errors=errors,
            normalized=normalized, quarantine_count=len(self.quarantine),
            unknown_count=len(self.unknown),
        )
        if self.errors_path is not None and errors:
            write_error_report(self.errors_path, errors)
        return report


