"""Offline readers for STIX 2.1 bundles, MISP events and OpenCTI exports (ETAPA 004/T002).

This module turns *operator-supplied* CTI JSON into the shared
:class:`~garbage_intel.cti_bundle_model.CtiBundle` model while carrying a
per-field provenance map: every normalised field points back to the exact
location in the caller's document it came from.  A declared origin is never
guessed and a value is never rewritten in the caller's data.

Design rules
------------
* Standard library only.  No network, no PyMISP, no subprocess, no SQL, no
  file write and no execution of caller-supplied data.  A filesystem path is
  opened read-only, as a regular file, after its size is checked.
* The input is never mutated.  Mappings, byte payloads and nested values are
  copied before normalisation; provenance paths are built from the copy.
* Malformed *data* becomes a stable reason-coded issue or note in the result;
  malformed *arguments* fail closed with ``TypeError``/``ValueError``.
  Source-level size, nesting and object-count ceilings raise ``CtiLimitError``.
* Only an allowlist of non-person CTI fields is read.  Person, username and
  account-owner fields are never copied into an emitted object, at any depth.
  Correlation uses declared CTI references only; no identity is inferred.
* Output is deterministic: fields are emitted in a fixed order, lists of
  issues/notes/catalogue keys are bounded and sorted, and the result JSON is
  stable across key order in the caller's document.

During staged integration ``cti_bundle_model`` may not be on disk yet.  The
imports below bind to the documented contract when it is present and fall back
to minimal local equivalents otherwise, so this module can be tested in
isolation without weakening the contract once it lands.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import stat
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "MAX_OBJECTS",
    "MAX_BYTES",
    "MAX_NESTING",
    "MAX_FIELD_TEXT",
    "MAX_LIST_ITEMS",
    "MAX_MESSAGES",
    "MAX_PATH_TEXT",
    "REASON_CODES",
    "ValidationError",
    "CtiLimitError",
    "CtiBundle",
    "Result",
    "BundleReadResult",
    "canonical",
    "stable_id",
    "detect_format",
    "read_bundle",
    "read_stix_bundle",
    "read_misp_export",
    "read_opencti_export",
    "read_stix",
    "read_misp",
    "read_opencti",
]

# ---------------------------------------------------------------------------
# Shared contract bindings (cti_bundle_model).
# ---------------------------------------------------------------------------

try:  # pragma: no cover - branch depends on staged integration timing
    from . import cti_bundle_model as _model
except ImportError:  # pragma: no cover
    _model = None

MAX_OBJECTS = int(getattr(_model, "MAX_OBJECTS", 20_000))
MAX_BYTES = int(getattr(_model, "MAX_BYTES", 10_485_760))
MAX_NESTING = int(getattr(_model, "MAX_NESTING", 32))

# Secondary ceilings, local to the reader. They bound provenance strings and
# human-facing text so a hostile document cannot turn a small object count
# into an unbounded report.
MAX_FIELD_TEXT = 100_000
MAX_LIST_ITEMS = 1_000
MAX_MESSAGES = 500
MAX_PATH_TEXT = 512


class ValidationError(ValueError):
    """Fallback for ``cti_bundle_model.ValidationError`` before integration."""


class CtiLimitError(ValidationError):
    """Fallback for ``cti_bundle_model.CtiLimitError`` before integration."""


if _model is not None:  # pragma: no cover - depends on staged integration
    _contract_validation = getattr(_model, "ValidationError", None)
    _contract_limit = getattr(_model, "CtiLimitError", None)
    if isinstance(_contract_validation, type) and issubclass(_contract_validation, BaseException):
        ValidationError = _contract_validation  # type: ignore[misc]
    if isinstance(_contract_limit, type) and issubclass(_contract_limit, BaseException):
        CtiLimitError = _contract_limit  # type: ignore[misc]


@dataclass
class CtiBundle:
    """Fallback for the shared bundle dataclass before integration."""

    source: str | None = None
    objects: list[dict[str, Any]] = field(default_factory=list)
    collections: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    declared_digests: dict[str, str] = field(default_factory=dict)


if _model is not None and isinstance(getattr(_model, "CtiBundle", None), type):  # pragma: no cover
    CtiBundle = _model.CtiBundle  # type: ignore[misc]


@dataclass
class Result:
    """Fallback for the shared Result contract before integration."""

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


if _model is not None and isinstance(getattr(_model, "Result", None), type):  # pragma: no cover
    Result = _model.Result  # type: ignore[misc]


def _canonical_text(value: Any) -> str:
    return json.dumps(
        _jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def canonical(obj: Any) -> str:
    """Contract ``canonical`` helper, with a local stable fallback."""

    helper = getattr(_model, "canonical", None) if _model is not None else None
    if callable(helper):
        return str(helper(obj))
    return _canonical_text(obj)


def stable_id(obj: Any) -> str:
    """Contract ``stable_id`` helper, with a local SHA-256 fallback."""

    helper = getattr(_model, "stable_id", None) if _model is not None else None
    if callable(helper):
        return str(helper(obj))
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


_COERCE_BUNDLE = getattr(_model, "coerce_bundle", None) if _model is not None else None

# Stable reason codes emitted by this module. Downstream verbs filter on the
# code at the start of a ``CODE: detail`` string, never on message text.
REASON_CODES = frozenset(
    {
        "JSON_INVALID",
        "SOURCE_PATH_INVALID",
        "SOURCE_ENCODING_INVALID",
        "SOURCE_TYPE_INVALID",
        "BUNDLE_COERCION_FAILED",
        "FORMAT_INFERRED",
        "FORMAT_MISMATCH",
        "SPEC_VERSION_MISSING",
        "STIX_BUNDLE_EXPECTED",
        "OBJECTS_INVALID",
        "OBJECT_NOT_MAPPING",
        "FIELD_MISSING",
        "FIELD_TYPE_INVALID",
        "FIELD_TEXT_CLIPPED",
        "FIELD_IGNORED",
        "PERSON_FIELD_DROPPED",
        "UNKNOWN_STIX_TYPE",
        "CUSTOM_STIX_TYPE",
        "RELATIONSHIP_REF_MISSING",
        "RELATIONSHIP_TARGET_UNRESOLVED",
        "RELATIONSHIP_CYCLE_DETECTED",
        "EVENT_INVALID",
        "ATTRIBUTE_INVALID",
        "OBJECT_RECORD_INVALID",
        "TAG_INVALID",
        "ENTITY_INVALID",
        "ENTITY_TYPE_MISSING",
        "DIGEST_TYPE_INVALID",
        "COLLECTION_INVALID",
        "REPORT_TRUNCATED",
        "OPENCTI_STIX_BUNDLE",
    }
)

_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_SIMPLE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
# Person/account keys are withheld at every nesting depth. The alias set and
# normalisation are the same as in ``cti_bundle_model`` so a padded, zero-width
# or camelCase variant of a known alias cannot bypass the allowlist. STIX
# ``created_by_ref`` and CTI observable keys are object references, not people.
_PERSON_ALIASES = frozenset(
    {
        "user", "usr", "username", "usrname", "user_name", "user_id",
        "author", "auth", "author_name", "author_email",
        "owner", "owner_id", "owner_name",
        "creator", "created_by", "updater", "updated_by", "modifier", "modified_by",
        "analyst", "contact", "contact_email", "contact_information",
        "person", "personal", "profile", "individual",
        "account", "account_id", "account_login",
        "email", "e_mail", "email_address", "mail",
        "first_name", "last_name", "full_name", "fullname", "display_name",
        "phone", "mobile", "telephone",
        "password", "passwd", "passphrase", "passport", "secret", "credential",
        "credentials", "ssn", "birthdate", "birth_date", "national_id",
        "social_security",
    }
)
_NON_PERSON_KEYS = frozenset(
    {
        "created_by_ref",
        "x_opencti_created_by_ref",
        "user_account",
        "email_addr",
        "email_message",
    }
)


def _normalise_key_text(key: Any) -> str:
    """Fold a mapping key to stable, separator-free lower-case tokens."""

    text = unicodedata.normalize("NFKC", str(key))
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    chars: list[str] = []
    for char in text:
        category = unicodedata.category(char)
        if category == "Cf":  # zero-width space and other invisible format chars
            continue
        if char.isspace() or category.startswith("P"):
            chars.append("_")
        else:
            chars.append(char.lower())
    return re.sub(r"_+", "_", "".join(chars)).strip("_")


def _is_person_key(key: Any) -> bool:
    """Whether a declared key names a person, account or contact detail."""

    text = _normalise_key_text(key)
    if not text or text in _NON_PERSON_KEYS:
        return False
    tokens = set(text.split("_"))
    for alias in _PERSON_ALIASES:
        if "_" not in alias:
            if alias in tokens:
                return True
        elif f"_{alias}_" in f"_{text}_":
            return True
    return False


# Prefer the shared model's predicate when it is available; the local copy
# above keeps this module usable before the model is integrated.
if _model is not None and callable(getattr(_model, "_is_person_key", None)):
    _is_person_key = _model._is_person_key  # type: ignore[assignment]


# Only these fields are read from a STIX object. Everything else is ignored,
# never guessed. Complex values are scrubbed recursively before being kept.
_STIX_KINDS = {
    "type": "id",
    "id": "id",
    "spec_version": "text",
    "created": "text",
    "modified": "text",
    "created_by_ref": "id",
    "revoked": "bool",
    "object_marking_refs": "list-text",
    "labels": "list-text",
    "confidence": "number",
    "lang": "text",
    "name": "text",
    "description": "text",
    "value": "value",
    "pattern": "text",
    "pattern_type": "text",
    "pattern_version": "text",
    "indicator_types": "list-text",
    "kill_chain_phases": "any",
    "source_ref": "id",
    "target_ref": "id",
    "relationship_type": "text",
    "identity_class": "text",
    "valid_from": "text",
    "valid_until": "text",
    "defanged": "bool",
    "external_references": "any",
    "extensions": "any",
    "granular_markings": "any",
    "observable": "any",
    "x_opencti_id": "id",
    "x_opencti_score": "number",
    "x_misp_event_uuid": "id",
    "x_misp_attribute_uuid": "id",
}
_STIX_TYPES = frozenset(
    {
        "artifact",
        "attack-pattern",
        "autonomous-system",
        "campaign",
        "course-of-action",
        "directory",
        "domain-name",
        "email-addr",
        "email-message",
        "file",
        "identity",
        "indicator",
        "intrusion-set",
        "ipv4-addr",
        "ipv6-addr",
        "language-content",
        "malware",
        "malware-analysis",
        "mutex",
        "network-traffic",
        "note",
        "observed-data",
        "opinion",
        "process",
        "relationship",
        "report",
        "sighting",
        "software",
        "threat-actor",
        "tool",
        "url",
        "user-account",
        "vulnerability",
        "windows-registry-key",
        "x509-certificate",
    }
)

_OPENCTI_KINDS = {
    "entity_type": "text",
    "standard_id": "id",
    "x_opencti_id": "id",
    "id": "text",
    "name": "text",
    "description": "text",
    "created": "text",
    "modified": "text",
    "confidence": "number",
    "revoked": "bool",
    "x_opencti_score": "number",
    "x_opencti_detection": "bool",
    "x_opencti_stix_ids": "list-text",
    "x_opencti_workflow_id": "text",
    "indicator_types": "list-text",
    "pattern": "text",
    "value": "value",
}
_OPENCTI_TYPE_KEYS = ("entity_type", "x_opencti_type", "type")
_OPENCTI_ID_KEYS = ("standard_id", "x_opencti_id", "id")

_DIGEST_KEYS = ("sha256", "sha512", "md5", "digest", "hash", "checksum")
_MISP_EVENT_FIELDS = ("info", "date", "threat_level_id", "analysis", "distribution")
_MISP_ATTRIBUTE_FIELDS = ("uuid", "type", "category", "value", "to_ids", "timestamp", "distribution")
_MISP_OBJECT_FIELDS = ("uuid", "name", "template_uuid", "category")


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------


def _jsonable(value: Any, depth: int = 0, *, drop_people: bool = True) -> Any:
    """JSON-ready copy with person keys removed at every depth."""

    if depth > MAX_NESTING:
        return "[depth-limit]"
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value, key=lambda item: str(item)):
            name = str(key)
            if drop_people and _is_person_key(name):
                continue
            result[name] = _jsonable(value[key], depth + 1, drop_people=drop_people)
        return result
    if isinstance(value, (set, frozenset)):
        items = [_jsonable(item, depth + 1, drop_people=drop_people) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, default=str))
    if isinstance(value, (list, tuple)):
        return [_jsonable(item, depth + 1, drop_people=drop_people) for item in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _person_key_names(
    value: Any, depth: int = 0, seen: set[int] | None = None
) -> set[str]:
    """Collect person aliases declared inside a complex field value.

    Used only for diagnostics: the values are still withheld by ``_jsonable``.
    Both depth and the number of reported names are bounded so a hostile
    nested document cannot inflate the issue/note stream.
    """

    found: set[str] = set()
    if depth > MAX_NESTING:
        return found
    if seen is None:
        seen = set()
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        marker = id(value)
        if marker in seen:
            return found
        seen.add(marker)
    if isinstance(value, Mapping):
        for key, item in value.items():
            name = str(key)
            if _is_person_key(name):
                found.add(name)
            found.update(_person_key_names(item, depth + 1, seen))
            if len(found) >= MAX_LIST_ITEMS:
                break
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            found.update(_person_key_names(item, depth + 1, seen))
            if len(found) >= MAX_LIST_ITEMS:
                break
    return found


def _clip_text(value: str, limit: int = MAX_FIELD_TEXT) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def _join(path: str, key: Any) -> str:
    """Append a mapping key or list index to a JSON-path-like provenance string."""

    if isinstance(key, int) and not isinstance(key, bool):
        path = f"{path}[{key}]"
    else:
        name = str(key)
        path = f"{path}.{name}" if _SIMPLE_KEY_RE.fullmatch(name) else f"{path}[{json.dumps(name, ensure_ascii=False)}]"
    if len(path) > MAX_PATH_TEXT:
        path = path[: MAX_PATH_TEXT - 3] + "..."
    return path


def _index(path: str, key: str, index: int) -> str:
    """Append a named list member: ``$.Event.Attribute[0]``."""

    return _join(_join(path, key), index)


def _note_person_fields(source: Mapping[str, Any], path: str, diag: _Diagnostics) -> None:
    """Report declared person/username fields that the allowlist withholds."""

    present = sorted(
        str(key)
        for key in source
        if isinstance(key, str) and _is_person_key(key)
    )
    if present:
        diag.note(
            "PERSON_FIELD_DROPPED",
            path,
            "withheld: " + ", ".join(present[:MAX_LIST_ITEMS]),
        )


def _issue(code: str, subject: str, message: str) -> str:
    if code not in REASON_CODES or not _CODE_RE.fullmatch(code):
        raise ValueError(f"unsupported reason code: {code}")
    detail = f"{subject}: {message}" if subject else message
    text = f"{code}: {detail}"
    return text[:MAX_FIELD_TEXT]


class _Diagnostics:
    """Bounded, deterministic collector for reason-coded issues and notes."""

    def __init__(self) -> None:
        self.issues: list[str] = []
        self.notes: list[str] = []
        self.truncated = False

    def _add(self, bucket: list[str], text: str) -> None:
        if len(bucket) < MAX_MESSAGES:
            bucket.append(text)
        else:
            self.truncated = True

    def issue(self, code: str, subject: str, message: str) -> None:
        self._add(self.issues, _issue(code, subject, message))

    def note(self, code: str, subject: str, message: str) -> None:
        self._add(self.notes, _issue(code, subject, message))

    def finish(self) -> None:
        if self.truncated:
            self.notes.append(_issue("REPORT_TRUNCATED", "", "issue/note list capped"))
            self.truncated = False


def _raise_limit(kind: str, value: int, limit: int, detail: str = "") -> None:
    """Raise the contract limit error across both known constructor shapes."""

    message = f"{kind} limit exceeded: {value} > {limit}"
    if detail:
        message = f"{message} ({detail})"
    try:
        raise CtiLimitError(message)
    except TypeError:  # pragma: no cover - depends on the shared constructor
        raise CtiLimitError(kind, value, limit, detail) from None


def _raise_invalid(message: str) -> None:
    raise ValidationError(message)


def _copy_field(
    record: dict[str, Any],
    provenance: dict[str, str],
    source: Mapping[str, Any],
    key: str,
    path: str,
    diag: _Diagnostics,
    kind: str,
    *,
    required: bool = False,
) -> None:
    """Copy one allowlisted field and record where it came from."""

    if key not in source:
        if required:
            diag.issue("FIELD_MISSING", path, f"{key} is required")
        return
    value = source[key]
    child = _join(path, key)
    if value is None:
        return

    if kind == "id":
        if not isinstance(value, str) or not value.strip():
            diag.issue("FIELD_TYPE_INVALID", child, f"{key} must be a non-empty string")
            return
        record[key] = value
    elif kind == "text":
        if isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, (int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                diag.issue("FIELD_TYPE_INVALID", child, f"{key} must be finite")
                return
            text = str(value)
        elif isinstance(value, str):
            text = value
        else:
            diag.issue("FIELD_TYPE_INVALID", child, f"{key} must be text")
            return
        text, clipped = _clip_text(text)
        if clipped:
            diag.note("FIELD_TEXT_CLIPPED", child, f"{key} clipped")
        record[key] = text
    elif kind == "bool":
        if not isinstance(value, bool):
            diag.issue("FIELD_TYPE_INVALID", child, f"{key} must be a boolean")
            return
        record[key] = value
    elif kind == "number":
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or (isinstance(value, float) and not math.isfinite(value))
        ):
            diag.issue("FIELD_TYPE_INVALID", child, f"{key} must be a finite number")
            return
        record[key] = value
    elif kind == "list-text":
        if not isinstance(value, (list, tuple)):
            diag.issue("FIELD_TYPE_INVALID", child, f"{key} must be a list of strings")
            return
        items: list[str] = []
        for index, item in enumerate(value[:MAX_LIST_ITEMS]):
            if isinstance(item, str):
                items.append(_clip_text(item, 1_024)[0])
            else:
                diag.issue("FIELD_TYPE_INVALID", _join(child, index), f"{key} item must be a string")
        if len(value) > MAX_LIST_ITEMS:
            diag.note("FIELD_TEXT_CLIPPED", child, f"{key} list capped")
        record[key] = items
    elif kind == "value":
        dropped = _person_key_names(value)
        if dropped:
            diag.note(
                "PERSON_FIELD_DROPPED",
                child,
                "withheld: " + ", ".join(sorted(dropped)[:MAX_LIST_ITEMS]),
            )
        if isinstance(value, str):
            text, clipped = _clip_text(value)
            if clipped:
                diag.note("FIELD_TEXT_CLIPPED", child, f"{key} clipped")
            record[key] = text
        elif isinstance(value, (list, tuple)):
            items = []
            for index, item in enumerate(value[:MAX_LIST_ITEMS]):
                if isinstance(item, str):
                    items.append(_clip_text(item, 1_024)[0])
                else:
                    items.append(_jsonable(item))
            if len(value) > MAX_LIST_ITEMS:
                diag.note("FIELD_TEXT_CLIPPED", child, f"{key} list capped")
            record[key] = items
        else:
            record[key] = _jsonable(value)
    elif kind == "any":
        dropped = _person_key_names(value)
        if dropped:
            diag.note(
                "PERSON_FIELD_DROPPED",
                child,
                "withheld: " + ", ".join(sorted(dropped)[:MAX_LIST_ITEMS]),
            )
        record[key] = _jsonable(value)
    else:  # pragma: no cover - internal programming error
        raise ValueError(f"unsupported field kind: {kind}")
    provenance[key] = child


def _map_of(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


# ---------------------------------------------------------------------------
# Source loading and hard bounds
# ---------------------------------------------------------------------------


def _read_path(path: Any) -> tuple[Any, str]:
    try:
        text_path = os.fspath(path)
    except TypeError:
        raise TypeError("path must be a string or os.PathLike") from None
    if not isinstance(text_path, str):
        raise TypeError("path must resolve to a string")
    if len(text_path) > 4_096 or "\x00" in text_path or "\n" in text_path:
        _raise_invalid("SOURCE_PATH_INVALID: unsafe path")
    if not os.path.isfile(text_path) or os.path.islink(text_path):
        _raise_invalid(f"SOURCE_PATH_INVALID: {text_path}")
    try:
        size = os.path.getsize(text_path)
    except OSError as exc:  # pragma: no cover - defensive
        _raise_invalid(f"SOURCE_PATH_INVALID: {exc}")
    if size > MAX_BYTES:
        _raise_limit("bytes", size, MAX_BYTES, "source file")
    # Re-check the opened descriptor: a path validated above can be swapped
    # for a symlink before it is opened. O_NOFOLLOW plus fstat keeps the read
    # confined to the original regular file even under that race.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(text_path, flags)
    except OSError as exc:
        _raise_invalid(f"SOURCE_PATH_INVALID: {exc}")
    try:
        with os.fdopen(fd, "rb") as handle:  # read-only, never written
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                _raise_invalid(f"SOURCE_PATH_INVALID: {text_path}")
            if info.st_size > MAX_BYTES:
                _raise_limit("bytes", info.st_size, MAX_BYTES, "source file")
            payload = handle.read(MAX_BYTES + 1)
    except OSError as exc:  # pragma: no cover - defensive
        _raise_invalid(f"SOURCE_PATH_INVALID: {exc}")
    if len(payload) > MAX_BYTES:
        _raise_limit("bytes", len(payload), MAX_BYTES, "source file")
    label = os.path.basename(text_path) or text_path
    return _decode_json(payload, label), label


def _decode_json(payload: bytes, label: str) -> Any:
    if len(payload) > MAX_BYTES:
        _raise_limit("bytes", len(payload), MAX_BYTES, label)
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        # Decoding failure is malformed *data*, reported as an issue; the caller
        # still receives an empty, well-formed bundle and a reason code.
        return None
    try:
        return json.loads(text)
    except RecursionError:
        _raise_limit("nesting", MAX_NESTING + 1, MAX_NESTING, label)
    except (ValueError, TypeError):
        return None


def _safe_copy(value: Any, depth: int = 0, seen: set[int] | None = None) -> Any:
    """Copy caller data without invoking caller-defined ``__deepcopy__`` hooks.

    Only container iteration and scalar construction are used, so an
    operator-supplied object can never run its own code during the copy.
    Nesting and reference cycles fail closed like any other source bound.
    """

    if depth > MAX_NESTING:
        _raise_limit("nesting", depth, MAX_NESTING, "source document")
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if seen is None:
        seen = set()
    marker = id(value)
    if marker in seen:
        _raise_invalid("SOURCE_TYPE_INVALID: circular reference")
    if isinstance(value, Mapping):
        seen.add(marker)
        try:
            return {
                key: _safe_copy(item, depth + 1, seen)
                for key, item in value.items()
            }
        finally:
            seen.discard(marker)
    if isinstance(value, (list, tuple, set, frozenset)):
        seen.add(marker)
        try:
            items = [_safe_copy(item, depth + 1, seen) for item in value]
        finally:
            seen.discard(marker)
        if isinstance(value, frozenset):
            return frozenset(items)
        if isinstance(value, set):
            return set(items)
        return items
    return str(value)


def _load_source(source: Any, label: str | None = None) -> tuple[Any, str]:
    """Return a private copy of the parsed document and a short source label."""

    if isinstance(source, CtiBundle) or (
        hasattr(source, "objects") and hasattr(source, "collections") and hasattr(source, "declared_digests")
    ):
        raw = {
            "type": "bundle",
            "objects": _safe_copy(list(source.objects)),
            "collections": _safe_copy(dict(source.collections)),
            "declared_digests": _safe_copy(dict(source.declared_digests)),
        }
        return raw, label or str(getattr(source, "source", None) or "bundle")

    if isinstance(source, Mapping):
        raw = _safe_copy(source)
        return raw, label or "memory"

    if isinstance(source, (list, tuple)):
        return _wrap_list(_safe_copy(source)), label or "memory"

    if isinstance(source, os.PathLike):
        loaded, detected = _read_path(source)
        return _wrap_list(loaded), label or detected

    if isinstance(source, (bytes, bytearray, memoryview)):
        payload = bytes(source)
        if len(payload) > MAX_BYTES:
            _raise_limit("bytes", len(payload), MAX_BYTES, label or "json-bytes")
        return _wrap_list(_decode_json(payload, label or "json-bytes")), label or "json-bytes"

    if isinstance(source, str):
        looks_like_path = (
            len(source) <= 4_096
            and "\n" not in source
            and "\r" not in source
            and "\x00" not in source
        )
        if looks_like_path and os.path.isfile(source):
            loaded, detected = _read_path(source)
            return _wrap_list(loaded), label or detected
        payload = source.encode("utf-8")
        if len(payload) > MAX_BYTES:
            _raise_limit("bytes", len(payload), MAX_BYTES, label or "json-text")
        return _wrap_list(_decode_json(payload, label or "json-text")), label or "json-text"

    raise TypeError("source must be a CtiBundle, mapping, JSON text/bytes or a filesystem path")


def _wrap_list(value: Any) -> Any:
    """Give a top-level JSON array a stable objects container before reading."""

    return {"objects": value} if isinstance(value, (list, tuple)) else value


def _is_container(value: Any) -> bool:
    """Whether a value holds nested containers for bounds accounting."""

    return isinstance(value, (Mapping, Sequence, set, frozenset)) and not isinstance(
        value, (str, bytes, bytearray, memoryview)
    )


def _depth(value: Any) -> int:
    """Iterative maximum container depth; never recurses into caller data."""

    stack: list[tuple[Any, int]] = [(value, 1)]
    deepest = 0
    while stack:
        current, level = stack.pop()
        if level > deepest:
            deepest = level
        if level > MAX_NESTING:
            return level
        if isinstance(current, Mapping):
            children = current.values()
        elif isinstance(current, (list, tuple, set, frozenset)):
            children = current
        else:
            children = ()
        for item in children:
            if _is_container(item):
                stack.append((item, level + 1))
    return deepest


def _estimated_bytes(value: Any) -> int:
    """Upper-bound estimate without serialising the whole document."""

    total = 0
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if total > MAX_BYTES:
            return total
        if isinstance(current, Mapping):
            for key, item in current.items():
                total += len(str(key).encode("utf-8", "replace")) + 8
                stack.append(item)
        elif isinstance(current, (list, tuple, set, frozenset)):
            total += 8 * len(current)
            stack.extend(current)
        elif isinstance(current, str):
            total += len(current.encode("utf-8", "replace"))
        elif isinstance(current, (bytes, bytearray, memoryview)):
            total += len(bytes(current))
        else:
            total += 32
    return total


def _check_source_bounds(raw: Any) -> None:
    depth = _depth(raw)
    if depth > MAX_NESTING:
        _raise_limit("nesting", depth, MAX_NESTING, "source document")
    size = _estimated_bytes(raw)
    if size > MAX_BYTES:
        _raise_limit("bytes", size, MAX_BYTES, "source document")


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def _looks_like_misp(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    if "Event" in value or "events" in value:
        return True
    return any(key in value for key in ("Attribute", "threat_level_id", "info", "event_uuid"))


def _looks_like_opencti(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    if any(str(key).startswith("x_opencti_") for key in value):
        return True
    if "standard_id" in value and "entity_type" in value:
        return True
    data = value.get("data")
    if isinstance(data, Mapping):
        for container in data.values():
            if isinstance(container, Mapping):
                for key in ("edges", "nodes"):
                    if key in container:
                        return True
            elif isinstance(container, (list, tuple)):
                return True
    return False


def _detect_raw(raw: Any) -> str:
    if not isinstance(raw, Mapping):
        return "stix"
    if _looks_like_misp(raw):
        return "misp"
    if _looks_like_opencti(raw):
        return "opencti"
    objects = raw.get("objects")
    if isinstance(objects, (list, tuple)):
        for item in objects[:50]:
            if _looks_like_misp(item):
                return "misp"
            if _looks_like_opencti(item):
                return "opencti"
    return "stix"


def detect_format(source: Any) -> str:
    """Return ``"stix"``, ``"misp"`` or ``"opencti"`` for a supplied source."""

    raw, _ = _load_source(source)
    _check_source_bounds(raw)
    return _detect_raw(raw)


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass
class BundleReadResult(CtiBundle):
    """A shared bundle plus provenance, issues, notes and bounded totals.

    It *is* a :class:`CtiBundle` (the dataclass is subclassed when the shared
    model is available), so downstream verbs can use ``result.objects``
    directly while still reaching ``result.provenance`` and ``result.issues``.
    ``result.bundle`` points back to the same object for callers that prefer a
    wrapper-shaped API.
    """

    provenance: dict[str, dict[str, str]] = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)
    valid: bool = True
    format: str = ""
    source_label: str = ""

    @property
    def bundle(self) -> CtiBundle:
        """Return the shared-model view of this result (itself)."""

        return self

    @property
    def reason_codes(self) -> list[str]:
        codes = {_issue_code(text) for text in self.issues + self.notes}
        return sorted(code for code in codes if code)

    def __getitem__(self, key: str) -> Any:
        mapping = self.as_dict()
        if key not in mapping:
            raise KeyError(key)
        return mapping[key]

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key in self.as_dict()

    def as_dict(self) -> dict[str, Any]:
        """Fresh, JSON-ready copy; nothing is shared with the caller's input."""

        return {
            "valid": bool(self.valid),
            "format": self.format,
            "source": self.source,
            "bundle": {
                "source": self.source,
                "objects": copy.deepcopy(list(self.objects)),
                "collections": copy.deepcopy(dict(self.collections)),
                "declared_digests": copy.deepcopy(dict(self.declared_digests)),
            },
            "objects": copy.deepcopy(list(self.objects)),
            "collections": copy.deepcopy(dict(self.collections)),
            "declared_digests": copy.deepcopy(dict(self.declared_digests)),
            "provenance": copy.deepcopy(dict(self.provenance)),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": copy.deepcopy(dict(self.totals)),
            "reason_codes": self.reason_codes,
        }


def _issue_code(text: str) -> str:
    if not isinstance(text, str):
        return ""
    head = text.split(":", 1)[0]
    return head if _CODE_RE.fullmatch(head) else ""


# ---------------------------------------------------------------------------
# STIX 2.1 normalisation
# ---------------------------------------------------------------------------


def _normalise_stix_object(
    item: Any, path: str, diag: _Diagnostics
) -> tuple[dict[str, Any], dict[str, str]] | None:
    if not isinstance(item, Mapping):
        diag.issue("OBJECT_NOT_MAPPING", path, "STIX object must be a mapping")
        return None
    record: dict[str, Any] = {}
    provenance: dict[str, str] = {}
    _note_person_fields(item, path, diag)
    if "type" not in item or item["type"] in (None, ""):
        diag.issue("FIELD_MISSING", path, "type is required")
        return None
    if not isinstance(item["type"], str):
        diag.issue("FIELD_TYPE_INVALID", _join(path, "type"), "type must be a string")
        return None

    for key in ("type", "id", "spec_version", "created", "modified", "created_by_ref", "revoked"):
        _copy_field(record, provenance, item, key, path, diag, _STIX_KINDS[key], required=key in ("type", "id"))
    for key in (
        "object_marking_refs",
        "labels",
        "confidence",
        "lang",
        "name",
        "description",
        "value",
        "pattern",
        "pattern_type",
        "pattern_version",
        "indicator_types",
        "kill_chain_phases",
        "source_ref",
        "target_ref",
        "relationship_type",
        "identity_class",
        "valid_from",
        "valid_until",
        "defanged",
        "external_references",
        "extensions",
        "granular_markings",
        "observable",
    ):
        _copy_field(record, provenance, item, key, path, diag, _STIX_KINDS[key])

    for key in ("x_opencti_id", "x_opencti_score", "x_misp_event_uuid", "x_misp_attribute_uuid"):
        if key in item:
            _copy_field(record, provenance, item, key, path, diag, _STIX_KINDS[key])

    object_type = record.get("type", "")
    if object_type in _STIX_TYPES:
        pass
    elif object_type.startswith("x-"):
        diag.note("CUSTOM_STIX_TYPE", _join(path, "type"), object_type)
    else:
        diag.note("UNKNOWN_STIX_TYPE", _join(path, "type"), object_type)

    if object_type == "identity" and record.get("identity_class") == "individual":
        dropped = record.pop("name", None)
        if dropped is not None:
            provenance.pop("name", None)
            diag.note("PERSON_FIELD_DROPPED", path, "individual identity name withheld")
    return record, provenance


def _check_relationships(records: list[dict[str, Any]], diag: _Diagnostics) -> None:
    known_ids = {row["id"] for row in records if isinstance(row.get("id"), str) and row["id"]}
    relationships = [row for row in records if row.get("type") == "relationship"]
    for record in relationships:
        for key in ("source_ref", "target_ref"):
            ref = record.get(key)
            if not ref:
                diag.issue("RELATIONSHIP_REF_MISSING", stable_id(record), f"{key} is required")
            elif ref not in known_ids:
                diag.note("RELATIONSHIP_TARGET_UNRESOLVED", stable_id(record), f"{key} {ref} not declared")

    # Bounded iterative cycle detection over declared references only. It
    # reports, never rewrites and never follows a reference into caller input.
    adjacency: dict[str, list[str]] = {}
    for record in relationships:
        source = record.get("source_ref")
        target = record.get("target_ref")
        if isinstance(source, str) and isinstance(target, str):
            adjacency.setdefault(source, []).append(target)
    colors: dict[str, int] = {}
    for start in sorted(adjacency)[:MAX_LIST_ITEMS]:
        if colors.get(start):
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        while stack:
            node, index = stack.pop()
            if index == 0:
                colors[node] = 1
            neighbours = adjacency.get(node, [])
            if index >= len(neighbours):
                colors[node] = 2
                continue
            stack.append((node, index + 1))
            neighbour = neighbours[index]
            if colors.get(neighbour) == 1:
                diag.note("RELATIONSHIP_CYCLE_DETECTED", _join("$", start), "declared relationship cycle")
                return
            if not colors.get(neighbour):
                stack.append((neighbour, 0))


def _normalise_stix(
    raw: Any, diag: _Diagnostics, *, label: str
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, dict[str, str]]]:
    mapping = _map_of(raw)
    if mapping is None:
        diag.issue("STIX_BUNDLE_EXPECTED", label, "bundle root must be a mapping")
        mapping = {}
    objects = mapping.get("objects", [])
    if not isinstance(objects, (list, tuple)):
        diag.issue("OBJECTS_INVALID", _join("$", "objects"), "objects must be a list")
        objects = []
    if len(objects) > MAX_OBJECTS:
        _raise_limit("objects", len(objects), MAX_OBJECTS, "STIX bundle")

    provenance: dict[str, dict[str, str]] = {}
    records: list[dict[str, Any]] = []
    for index, item in enumerate(objects[:MAX_OBJECTS]):
        path = _join("$.objects", index)
        normalised = _normalise_stix_object(item, path, diag)
        if normalised is None:
            continue
        records.append(normalised[0])
        provenance[f"objects[{index}]"] = normalised[1]

    collections: dict[str, list[dict[str, Any]]] = {}
    declared = mapping.get("collections")
    if isinstance(declared, Mapping):
        for name in sorted(declared, key=str):
            members = declared[name]
            if not isinstance(members, (list, tuple)):
                diag.issue("COLLECTION_INVALID", _join("$.collections", name), "collection must be a list")
                continue
            bucket: list[dict[str, Any]] = []
            for index, item in enumerate(members[:MAX_OBJECTS]):
                path = _join(_join("$.collections", name), index)
                normalised = _normalise_stix_object(item, path, diag)
                if normalised is None:
                    continue
                bucket.append(normalised[0])
                provenance[f"collections.{name}[{index}]"] = normalised[1]
                records.append(normalised[0])
            collections[str(name)] = bucket
    elif declared is not None:
        diag.issue("COLLECTION_INVALID", "$.collections", "collections must be a mapping")

    if "spec_version" not in mapping:
        diag.note("SPEC_VERSION_MISSING", "$", "bundle did not declare spec_version")
    _check_relationships(records, diag)
    return records, collections, provenance


# ---------------------------------------------------------------------------
# MISP normalisation
# ---------------------------------------------------------------------------


def _misp_events(raw: Any) -> list[tuple[Mapping[str, Any], str]]:
    mapping = _map_of(raw)
    if mapping is None:
        return []
    if "Event" in mapping:
        event = _map_of(mapping["Event"])
        return [(event, "$.Event")] if event is not None else []
    found: list[tuple[Mapping[str, Any], str]] = []
    for key in ("events", "objects"):
        if key in mapping:
            items = mapping[key]
            if not isinstance(items, (list, tuple)):
                continue
            for index, item in enumerate(items[:MAX_OBJECTS]):
                path = _index("$", key, index)
                if isinstance(item, Mapping) and "Event" in item:
                    event = _map_of(item["Event"])
                    if event is not None:
                        found.append((event, _join(path, "Event")))
                else:
                    event = _map_of(item)
                    if event is not None:
                        found.append((event, path))
            if found:
                return found
    if _looks_like_misp(mapping):
        return [(mapping, "$")]
    return found


def _normalise_misp(
    raw: Any, diag: _Diagnostics, *, label: str
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, dict[str, str]]]:
    events = _misp_events(raw)
    if not events:
        diag.issue("EVENT_INVALID", label, "no MISP Event object was declared")

    provenance: dict[str, dict[str, str]] = {}
    records: list[dict[str, Any]] = []
    for event_index, (event, path) in enumerate(events[:MAX_OBJECTS]):
        _note_person_fields(event, path, diag)
        record: dict[str, Any] = {"type": "misp-event"}
        prov: dict[str, str] = {"type": path}
        for key in ("uuid", "id"):
            _copy_field(record, prov, event, key, path, diag, "text")
        for key in _MISP_EVENT_FIELDS:
            _copy_field(record, prov, event, key, path, diag, "text")
        _copy_field(record, prov, event, "published", path, diag, "bool")
        _copy_field(record, prov, event, "timestamp", path, diag, "text")
        if not record.get("uuid") and not record.get("id"):
            diag.issue("FIELD_MISSING", path, "Event.uuid or Event.id is required")
        records.append(record)
        provenance[f"events[{event_index}]"] = prov
        event_uuid = record.get("uuid", "")
        event_uuid_path = prov.get("uuid", _join(path, "uuid"))

        attributes = event.get("Attribute")
        if isinstance(attributes, (list, tuple)):
            for index, item in enumerate(attributes[:MAX_OBJECTS]):
                child = _index(path, "Attribute", index)
                normalised = _normalise_misp_attribute(
                    item, child, diag, event_uuid, "", event_uuid_path, ""
                )
                if normalised is None:
                    continue
                records.append(normalised[0])
                provenance[f"events[{event_index}].attributes[{index}]"] = normalised[1]

        objects = event.get("Object")
        if isinstance(objects, (list, tuple)):
            for index, item in enumerate(objects[:MAX_OBJECTS]):
                child = _index(path, "Object", index)
                obj, obj_prov, object_uuid, object_uuid_path = _normalise_misp_object(
                    item, child, diag, event_uuid, event_uuid_path
                )
                if obj is None:
                    continue
                records.append(obj)
                provenance[f"events[{event_index}].objects[{index}]"] = obj_prov
                inner = _map_of(item)
                nested = inner.get("Attribute") if inner is not None else None
                if isinstance(nested, (list, tuple)):
                    for attr_index, attr in enumerate(nested[:MAX_OBJECTS]):
                        attr_path = _index(child, "Attribute", attr_index)
                        normalised = _normalise_misp_attribute(
                            attr, attr_path, diag, event_uuid, object_uuid,
                            event_uuid_path, object_uuid_path,
                        )
                        if normalised is None:
                            continue
                        records.append(normalised[0])
                        provenance[
                            f"events[{event_index}].objects[{index}].attributes[{attr_index}]"
                        ] = normalised[1]

        tags = event.get("Tag")
        if isinstance(tags, (list, tuple)):
            for index, item in enumerate(tags[:MAX_OBJECTS]):
                child = _index(path, "Tag", index)
                if not isinstance(item, Mapping):
                    diag.issue("TAG_INVALID", child, "tag must be a mapping")
                    continue
                tag = {"type": "misp-tag"}
                tag_prov: dict[str, str] = {"type": child}
                _copy_field(tag, tag_prov, item, "id", child, diag, "text")
                _copy_field(tag, tag_prov, item, "name", child, diag, "text")
                records.append(tag)
                provenance[f"events[{event_index}].tags[{index}]"] = tag_prov

        if len(records) > MAX_OBJECTS:
            _raise_limit("objects", len(records), MAX_OBJECTS, "MISP export")

    return records, {}, provenance


def _normalise_misp_attribute(
    item: Any,
    path: str,
    diag: _Diagnostics,
    event_uuid: str,
    object_uuid: str,
    event_uuid_path: str = "",
    object_uuid_path: str = "",
) -> tuple[dict[str, Any], dict[str, str]] | None:
    if not isinstance(item, Mapping):
        diag.issue("ATTRIBUTE_INVALID", path, "attribute must be a mapping")
        return None
    _note_person_fields(item, path, diag)
    record: dict[str, Any] = {"type": "misp-attribute"}
    provenance: dict[str, str] = {"type": path}
    for key in _MISP_ATTRIBUTE_FIELDS:
        if key == "type":
            # Preserve the declared MISP attribute kind without overwriting the
            # normalized object type used by every downstream CTI verb.
            _copy_field(record, provenance, item, key, path, diag, "text", required=True)
            if "type" in record:
                record["attribute_type"] = record.pop("type")
                provenance["attribute_type"] = provenance.pop("type")
            record["type"] = "misp-attribute"
            provenance["type"] = path
            continue
        _copy_field(
            record,
            provenance,
            item,
            key,
            path,
            diag,
            "id" if key == "uuid" else "bool" if key == "to_ids" else "value" if key == "value" else "text",
        )
    if not record.get("uuid") and not record.get("value"):
        diag.issue("FIELD_MISSING", path, "Attribute.uuid or Attribute.value is required")
    if record.get("uuid"):
        record["id"] = record["uuid"]
        provenance["id"] = provenance["uuid"]
    if event_uuid:
        record["event_uuid"] = event_uuid
        provenance["event_uuid"] = event_uuid_path or _join(path, "event_uuid")
    if object_uuid:
        record["object_uuid"] = object_uuid
        provenance["object_uuid"] = object_uuid_path or _join(path, "object_uuid")
    return record, provenance


def _normalise_misp_object(
    item: Any, path: str, diag: _Diagnostics, event_uuid: str, event_uuid_path: str = ""
) -> tuple[dict[str, Any] | None, dict[str, str], str, str]:
    provenance: dict[str, str] = {}
    if not isinstance(item, Mapping):
        diag.issue("OBJECT_RECORD_INVALID", path, "MISP object must be a mapping")
        return None, provenance, "", ""
    _note_person_fields(item, path, diag)
    record: dict[str, Any] = {"type": "misp-object"}
    provenance["type"] = path
    for key in _MISP_OBJECT_FIELDS:
        _copy_field(record, provenance, item, key, path, diag, "id" if key == "uuid" else "text")
    if record.get("uuid"):
        record["id"] = record["uuid"]
        provenance["id"] = provenance["uuid"]
    if event_uuid:
        record["event_uuid"] = event_uuid
        provenance["event_uuid"] = event_uuid_path or _join(path, "event_uuid")
    object_uuid = record.get("uuid", "")
    if not object_uuid:
        diag.issue("FIELD_MISSING", path, "Object.uuid is required")
    return record, provenance, object_uuid, provenance.get("uuid", "")


# ---------------------------------------------------------------------------
# OpenCTI normalisation
# ---------------------------------------------------------------------------


def _opencti_nodes(raw: Any) -> list[tuple[Mapping[str, Any], str]]:
    mapping = _map_of(raw)
    if mapping is None:
        return []
    if "type" in mapping and mapping.get("type") == "bundle" and "objects" in mapping:
        return []

    if isinstance(mapping.get("data"), Mapping):
        nodes: list[tuple[Mapping[str, Any], str]] = []
        data = mapping["data"]
        for name in sorted(data, key=str):
            container = data[name]
            base = _join("$.data", name)
            if isinstance(container, Mapping):
                before = len(nodes)
                for key in ("edges", "nodes"):
                    items = container.get(key)
                    if not isinstance(items, (list, tuple)):
                        continue
                    for index, edge in enumerate(items[:MAX_OBJECTS]):
                        node = edge.get("node") if isinstance(edge, Mapping) and "node" in edge else edge
                        node = _map_of(node)
                        if node is not None:
                            node_path = _join(_join(base, key), index)
                            if isinstance(edge, Mapping) and "node" in edge:
                                node_path = _join(node_path, "node")
                            nodes.append((node, node_path))
                if len(nodes) == before and any(
                    key in container for key in _OPENCTI_TYPE_KEYS
                ):
                    nodes.append((container, base))
            elif isinstance(container, (list, tuple)):
                for index, item in enumerate(container[:MAX_OBJECTS]):
                    node = _map_of(item)
                    if node is not None:
                        nodes.append((node, _join(base, index)))
        if nodes:
            return nodes

    objects = mapping.get("objects")
    if isinstance(objects, (list, tuple)):
        nodes = []
        for index, item in enumerate(objects[:MAX_OBJECTS]):
            node = _map_of(item)
            if node is not None and any(key in node for key in _OPENCTI_TYPE_KEYS):
                nodes.append((node, _join("$.objects", index)))
        if nodes:
            return nodes

    if any(key in mapping for key in _OPENCTI_TYPE_KEYS):
        return [(mapping, "$")]
    return []


def _normalise_opencti_entity(
    item: Mapping[str, Any], path: str, diag: _Diagnostics
) -> tuple[dict[str, Any], dict[str, str], str] | None:
    _note_person_fields(item, path, diag)
    entity_type_key = next((key for key in _OPENCTI_TYPE_KEYS if key in item), "")
    if not entity_type_key or not isinstance(item[entity_type_key], str) or not item[entity_type_key]:
        diag.issue("ENTITY_TYPE_MISSING", path, "OpenCTI entity_type is required")
        return None
    id_key = next((key for key in _OPENCTI_ID_KEYS if isinstance(item.get(key), str) and item.get(key)), "")

    record: dict[str, Any] = {"type": item[entity_type_key]}
    provenance: dict[str, str] = {"type": _join(path, entity_type_key)}
    for key in ("type", "standard_id", "x_opencti_id", "id"):
        if key in item and key != entity_type_key:
            _copy_field(record, provenance, item, key, path, diag, _OPENCTI_KINDS[key])
    for key in _OPENCTI_KINDS:
        if key in ("type", "standard_id", "x_opencti_id", "id", "entity_type"):
            continue
        if key in item:
            _copy_field(record, provenance, item, key, path, diag, _OPENCTI_KINDS[key])
    if id_key:
        value = item[id_key]
        text = value if isinstance(value, str) else str(value)
        record["id"], _ = _clip_text(text)
        provenance["id"] = _join(path, id_key)
    else:
        diag.issue("FIELD_MISSING", path, "standard_id, x_opencti_id or id is required")
    return record, provenance, record["type"]


def _normalise_opencti(
    raw: Any, diag: _Diagnostics, *, label: str
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, dict[str, str]], bool]:
    mapping = _map_of(raw)
    stix_bundle = bool(
        mapping is not None and mapping.get("type") == "bundle" and "objects" in mapping
    )
    if stix_bundle:
        diag.note("OPENCTI_STIX_BUNDLE", label, "OpenCTI STIX bundle read with the STIX normaliser")
        records, collections, provenance = _normalise_stix(raw, diag, label=label)
        return records, collections, provenance, True

    nodes = _opencti_nodes(raw)
    if not nodes:
        diag.issue("ENTITY_INVALID", label, "no OpenCTI entity was declared")

    provenance: dict[str, dict[str, str]] = {}
    records: list[dict[str, Any]] = []
    collections: dict[str, list[dict[str, Any]]] = {}
    for index, (node, path) in enumerate(nodes[:MAX_OBJECTS]):
        normalised = _normalise_opencti_entity(node, path, diag)
        if normalised is None:
            continue
        record, prov, entity_type = normalised
        records.append(record)
        provenance[f"entities[{index}]"] = prov
        collections.setdefault(str(entity_type), []).append(record)
    _check_relationships(records, diag)
    return records, collections, provenance, False


# ---------------------------------------------------------------------------
# Digests and orchestration
# ---------------------------------------------------------------------------


def _extract_digests(
    raw: Any, diag: _Diagnostics
) -> tuple[dict[str, str], dict[str, str]]:
    mapping = _map_of(raw)
    if mapping is None:
        return {}, {}
    digests: dict[str, str] = {}
    provenance: dict[str, str] = {}
    if "declared_digests" in mapping:
        declared = mapping["declared_digests"]
        if isinstance(declared, Mapping):
            for name in sorted(declared, key=str):
                value = declared[name]
                if not isinstance(value, str):
                    diag.issue("DIGEST_TYPE_INVALID", _join("$.declared_digests", name), "digest must be a string")
                    continue
                digests[str(name)] = _clip_text(value, 512)[0]
                provenance[str(name)] = _join("$.declared_digests", name)
        elif declared is not None:
            diag.issue("DIGEST_TYPE_INVALID", "$.declared_digests", "declared_digests must be a mapping")
    for key in _DIGEST_KEYS:
        if key not in mapping or mapping[key] is None:
            continue
        value = mapping[key]
        if not isinstance(value, str):
            diag.issue("DIGEST_TYPE_INVALID", _join("$", key), "digest must be a string")
            continue
        digests[key] = _clip_text(value, 512)[0]
        provenance[key] = _join("$", key)
    return dict(sorted(digests.items())), dict(sorted(provenance.items()))


def _make_bundle(
    records: list[dict[str, Any]],
    collections: dict[str, list[dict[str, Any]]],
    digests: dict[str, str],
    label: str,
    diag: _Diagnostics,
) -> tuple[Any, bool]:
    """Build the contract CtiBundle, falling back to the local dataclass."""

    payload = {
        "source": label,
        "objects": records,
        "collections": collections,
        "declared_digests": digests,
    }
    if callable(_COERCE_BUNDLE):
        try:
            bundle = _COERCE_BUNDLE(payload)
        except CtiLimitError:
            raise
        except (TypeError, ValueError) as exc:
            diag.issue("BUNDLE_COERCION_FAILED", label, str(exc)[:MAX_FIELD_TEXT])
        else:
            if isinstance(bundle, CtiBundle):
                return bundle, True
            try:
                return (
                    CtiBundle(
                        source=getattr(bundle, "source", label),
                        objects=list(getattr(bundle, "objects", records)),
                        collections=dict(getattr(bundle, "collections", collections)),
                        declared_digests=dict(getattr(bundle, "declared_digests", digests)),
                    ),
                    True,
                )
            except (TypeError, ValueError):  # pragma: no cover - defensive
                pass
    return (
        CtiBundle(
            source=label,
            objects=list(records),
            collections=dict(collections),
            declared_digests=dict(digests),
        ),
        False,
    )


def _read(source: Any, expected: str | None, label: str | None) -> BundleReadResult:
    raw, source_label = _load_source(source, label)
    diag = _Diagnostics()
    if raw is None:
        diag.issue("JSON_INVALID", source_label, "source is not valid UTF-8 JSON")
        raw = {}
    _check_source_bounds(raw)

    detected = _detect_raw(raw)
    fmt = expected or detected
    if expected and detected != expected:
        diag.note("FORMAT_MISMATCH", source_label, f"declared {expected}, detected {detected}")
    if not expected and detected != "stix":
        diag.note("FORMAT_INFERRED", source_label, detected)

    if fmt == "misp":
        records, collections, provenance = _normalise_misp(raw, diag, label=source_label)
    elif fmt == "opencti":
        records, collections, provenance, _ = _normalise_opencti(raw, diag, label=source_label)
    else:
        records, collections, provenance = _normalise_stix(raw, diag, label=source_label)

    # Collection members are also present in ``objects``; count each emitted
    # object once so the hard ceiling describes real output volume.
    if len(records) > MAX_OBJECTS:
        _raise_limit("objects", len(records), MAX_OBJECTS, f"{fmt} export")

    digests, digest_provenance = _extract_digests(raw, diag)
    if digest_provenance:
        provenance["declared_digests"] = digest_provenance

    bundle, contract_used = _make_bundle(records, collections, digests, source_label, diag)
    truncated = diag.truncated
    diag.finish()
    notes = list(diag.notes)
    totals = {
        "objects": len(bundle.objects),
        "collections": len(bundle.collections),
        "collection_objects": sum(len(items) for items in bundle.collections.values()),
        "declared_digests": len(bundle.declared_digests),
        "issues": len(diag.issues),
        "notes": len(notes),
        "provenance_fields": sum(len(fields) for fields in provenance.values()),
        "format": fmt,
        "source_bytes": _estimated_bytes(raw),
        "truncated": bool(truncated),
        "contract_model": contract_used,
    }
    return BundleReadResult(
        source=str(bundle.source) if bundle.source is not None else source_label,
        objects=list(bundle.objects),
        collections=dict(bundle.collections),
        declared_digests=dict(bundle.declared_digests),
        provenance={key: dict(fields) for key, fields in sorted(provenance.items())},
        issues=list(diag.issues),
        notes=notes,
        totals=totals,
        valid=not diag.issues,
        format=fmt,
        source_label=source_label,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def read_bundle(source: Any, *, format: str | None = None, label: str | None = None) -> BundleReadResult:
    """Read any supported export, optionally forcing one of the three formats."""

    if format is not None and format not in ("stix", "misp", "opencti"):
        raise ValueError("format must be stix, misp or opencti")
    return _read(source, format, label)


def read_stix_bundle(source: Any, *, label: str | None = None) -> BundleReadResult:
    """Read a STIX 2.1 bundle (or a TAXII collection dump of STIX objects)."""

    return _read(source, "stix", label)


def read_misp_export(source: Any, *, label: str | None = None) -> BundleReadResult:
    """Read a MISP event JSON export. PyMISP is neither needed nor imported."""

    return _read(source, "misp", label)


def read_opencti_export(source: Any, *, label: str | None = None) -> BundleReadResult:
    """Read a native OpenCTI export or an OpenCTI-produced STIX bundle."""

    return _read(source, "opencti", label)


# Short aliases for callers that prefer verb-style names.
read_stix = read_stix_bundle
read_misp = read_misp_export
read_opencti = read_opencti_export
