"""Shared, offline model for analyst-supplied CTI bundles.

This module is the foundation imported by every CTI capability (STIX/TAXII,
MISP and OpenCTI). It is pure standard library, synchronous and offline: there
is no subprocess, no network, no database and no execution of caller data. A
bundle can be handed in as a :class:`CtiBundle`, as a plain mapping, as JSON
text/bytes, or as the path to an on-disk JSON export. The filesystem path form
is strictly read-only.

Three rules are enforced everywhere:

* caller input is never mutated (mappings and nested containers are copied);
* oversized input fails closed with :class:`CtiLimitError`;
* wrong argument types fail closed with ``TypeError``/``ValueError``.

Malformed *content* (as opposed to a malformed argument) is described with
``CODE: detail`` strings built by :func:`issue` so that reason codes stay stable
across CLI, API and reports. This module deliberately does not guess identities,
people or ownership: its records contain no person, username or e-mail fields.
Correlation is only ever between CTI objects, never between people.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import math
import os
import re
import stat
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from typing import Any

from .errors import PayloadTooLargeError
from .errors import ValidationError as _AppValidationError

# Hard ceilings for every CTI capability. They are intentionally module-level
# constants so the API, CLI and reports quote the same numbers.
MAX_OBJECTS = 20_000
MAX_BYTES = 10_485_760
MAX_NESTING = 32

# Secondary bounds. ``canonical`` expands bytes to hex, so its text can be up
# to roughly twice the payload; 4x leaves room for JSON structure.
MAX_CANONICAL_BYTES = 4 * MAX_BYTES
MAX_PATH_DEPTH = 8

_BYTES_TAG = "__cti_bundle_model_bytes__"
_SET_TAG = "__cti_bundle_model_set__"
_RESERVED_TAGS = frozenset({_BYTES_TAG, _SET_TAG})
_KEY_ESCAPE = "~"
_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_ALLOWED_FIELDS = frozenset(
    {"source", "objects", "collections", "declared_digests"}
)
_JSON_SEPARATORS = (",", ":")

# Person/account keys are never recorded in a bundle. Keys are normalised
# before matching so padded, zero-width, camelCase and separator variants of
# the same alias cannot slip through the filter. The reader applies the same
# rule to nested allowlisted values.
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
# STIX/OpenCTI keys that declare an object reference or a CTI observable type
# are not person fields and must survive the filter.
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


__all__ = [
    "MAX_OBJECTS",
    "MAX_BYTES",
    "MAX_NESTING",
    "ValidationError",
    "CtiLimitError",
    "CtiBundle",
    "Result",
    "issue",
    "reason",
    "check_bytes",
    "check_counts",
    "check_limits",
    "coerce_bundle",
    "canonical",
    "stable_id",
    "bundle_totals",
    "validate_bundle",
]


class ValidationError(_AppValidationError):
    """A bad CTI argument or unsupported field (a ``ValueError`` subclass)."""

    code = "CTI_VALIDATION_ERROR"


class CtiLimitError(PayloadTooLargeError):
    """An input exceeds a documented CTI bound (a ``ValueError`` subclass).

    ``kind`` is ``objects``, ``collections``, ``digests``, ``bytes``, ``depth``
    or ``canonical_bytes``; ``value`` is what was observed and ``limit`` the
    ceiling. All three are retained as attributes so callers can build a stable
    reason code without parsing the message.
    """

    code = "CTI_LIMIT_EXCEEDED"

    def __init__(
        self, kind: str, value: int, limit: int, detail: str = ""
    ) -> None:
        if not isinstance(kind, str) or not kind:
            raise TypeError("kind must be a non-empty string")
        self.kind = kind
        self.value = value
        self.limit = limit
        self.detail = detail
        message = f"{kind} limit exceeded: {value} > {limit}"
        if detail:
            message = f"{message} ({detail})"
        super().__init__(message)


def issue(code: str, detail: str = "") -> str:
    """Build a stable ``CODE: detail`` issue or note string.

    Codes are conventionally upper snake case (letters, digits and
    underscores, starting with a letter). Keeping the code first lets
    downstream modules count and filter findings without locale-dependent
    message parsing. ``detail`` is free-form but must be a string.
    """

    if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        raise ValueError(
            "code must start with a letter and contain only letters, digits and underscores"
        )
    if not isinstance(detail, str):
        raise TypeError("detail must be a string")
    return f"{code}: {detail}" if detail else code


def reason(text: str) -> str:
    """Return the reason code of an ``issue()`` string, or ``""``."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")
    head = text.split(":", 1)[0]
    return head if _CODE_RE.fullmatch(head) else ""


@dataclass
class CtiBundle:
    """A bounded, in-memory view of one operator-supplied CTI export.

    ``source`` is provenance metadata (a label, never an instruction to open
    anything). ``objects`` holds the primary CTI records, ``collections`` maps
    a declared collection name to its records, and ``declared_digests`` maps a
    label to a digest the operator supplied. There are no people fields: no
    author, owner, username or e-mail is recorded here.
    """

    source: str | None = None
    objects: list[dict] = field(default_factory=list)
    collections: dict[str, list[dict]] = field(default_factory=dict)
    declared_digests: dict[str, str] = field(default_factory=dict)


@dataclass
class Result:
    """Deterministic result contract shared by the CTI verbs.

    ``issues`` use :func:`issue` reason codes; ``notes`` carry bounded context
    that did not invalidate the result; ``totals`` holds numeric counts and
    byte measurements only.
    """

    valid: bool = True
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """Return a fresh, JSON-ready copy; nested values are not shared."""

        return {
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": copy.deepcopy(self.totals),
        }


# ---------------------------------------------------------------------------
# Bounds and argument coercion
# ---------------------------------------------------------------------------


def check_bytes(size: int, label: str = "bytes") -> None:
    """Reject a cumulative byte count above :data:`MAX_BYTES`."""

    if isinstance(size, bool) or not isinstance(size, int):
        raise TypeError("size must be an integer")
    if size < 0:
        raise ValueError("size must not be negative")
    if not isinstance(label, str):
        raise TypeError("label must be a string")
    if size > MAX_BYTES:
        raise CtiLimitError("bytes", size, MAX_BYTES, label)


def check_counts(objects: int, collections: int = 0, digests: int = 0) -> None:
    """Reject object, collection or digest counts above their shared ceiling."""

    for name, count in (
        ("objects", objects),
        ("collections", collections),
        ("digests", digests),
    ):
        if isinstance(count, bool) or not isinstance(count, int):
            raise TypeError(f"{name} must be an integer")
        if count < 0:
            raise ValueError(f"{name} must not be negative")
        if count > MAX_OBJECTS:
            raise CtiLimitError(name, count, MAX_OBJECTS)


def _bundle_mapping(bundle: Any) -> dict[str, Any]:
    """Return a shallow mapping view of a CtiBundle or mapping input."""

    if isinstance(bundle, CtiBundle):
        return {item.name: getattr(bundle, item.name) for item in fields(bundle)}
    if isinstance(bundle, Mapping):
        return dict(bundle)
    raise TypeError("bundle must be a CtiBundle or a mapping")


def _plain_copy(
    value: Any,
    depth: int = 0,
    label: str = "value",
    *,
    drop_people: bool = False,
) -> Any:
    """Copy a JSON-compatible value without invoking caller-defined hooks.

    Only immutable scalars, byte-like values, mappings and sequences are
    accepted. Nesting is bounded by :data:`MAX_NESTING` before any copy is
    made, so a pathological structure cannot exhaust the interpreter stack.
    With ``drop_people`` every person/account key is withheld at every depth.
    """

    if depth > MAX_NESTING:
        raise CtiLimitError("depth", depth, MAX_NESTING, label)
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{label} does not support non-finite floats")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{label} keys must be strings")
            if drop_people and _is_person_key(key):
                continue
            result[key] = _plain_copy(
                item, depth + 1, f"{label}.{key}", drop_people=drop_people
            )
        return result
    if isinstance(value, (list, tuple)):
        return [
            _plain_copy(item, depth + 1, f"{label}[{index}]", drop_people=drop_people)
            for index, item in enumerate(value)
        ]
    raise TypeError(f"{label} has unsupported type {type(value).__name__}")


def _copy_objects(value: Any, label: str) -> list[dict]:
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{label} must be a list")
    result: list[dict] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise TypeError(f"{label}[{index}] must be a mapping")
        result.append(_plain_copy(item, 0, f"{label}[{index}]", drop_people=True))
    return result


def _copy_collections(value: Any) -> dict[str, list[dict]]:
    if not isinstance(value, Mapping):
        raise TypeError("collections must be a mapping")
    result: dict[str, list[dict]] = {}
    for name, items in value.items():
        if not isinstance(name, str):
            raise TypeError("collection names must be strings")
        result[name] = _copy_objects(items, f"collections[{name!r}]")
    return result


def _copy_digests(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise TypeError("declared_digests must be a mapping")
    result: dict[str, str] = {}
    for label, digest in value.items():
        if not isinstance(label, str) or not isinstance(digest, str):
            raise TypeError("declared_digests labels and values must be strings")
        result[label] = digest
    return result


def check_limits(bundle: Any) -> None:
    """Validate the shared bounds of a CtiBundle or mapping.

    Values are inspected, never copied or changed. Type errors in the fields
    are reported as ``TypeError`` so callers fail closed before parsing. Byte
    accounting uses :func:`canonical` so measured sizes are deterministic and
    the same for a model, a mapping and the JSON text that produced it.
    """

    data = _bundle_mapping(bundle)
    objects = data.get("objects", [])
    collections = data.get("collections", {})
    digests = data.get("declared_digests", {})
    source = data.get("source")

    if not isinstance(objects, (list, tuple)):
        raise TypeError("objects must be a list")
    if not isinstance(collections, Mapping):
        raise TypeError("collections must be a mapping")
    if not isinstance(digests, Mapping):
        raise TypeError("declared_digests must be a mapping")
    if source is not None and not isinstance(source, str):
        raise TypeError("source must be a string or None")
    for index, item in enumerate(objects):
        if not isinstance(item, Mapping):
            raise TypeError(f"objects[{index}] must be a mapping")

    collection_items: list[list[dict]] = []
    for name, items in collections.items():
        if not isinstance(name, str):
            raise TypeError("collection names must be strings")
        if not isinstance(items, (list, tuple)):
            raise TypeError("each collection must be a list")
        for index, item in enumerate(items):
            if not isinstance(item, Mapping):
                raise TypeError(f"collections[{name!r}][{index}] must be a mapping")
        collection_items.append(items)
    for label, digest in digests.items():
        if not isinstance(label, str) or not isinstance(digest, str):
            raise TypeError("declared_digests labels and values must be strings")

    check_counts(
        len(objects) + sum(len(items) for items in collection_items),
        len(collections),
        len(digests),
    )

    used = 0

    def charge(size: int) -> None:
        nonlocal used
        check_bytes(used + size, "bundle payload")
        used += size

    if source:
        charge(len(source.encode("utf-8")))
    for name in collections:
        charge(len(name.encode("utf-8")))
    for item in list(objects) + [obj for items in collection_items for obj in items]:
        charge(len(canonical(item)))
    for label, digest in digests.items():
        charge(len(label.encode("utf-8")))
        charge(len(digest.encode("utf-8")))


def _from_mapping(data: dict[str, Any]) -> CtiBundle:
    for key in data:
        if not isinstance(key, str):
            raise TypeError("bundle keys must be strings")
        if key not in _ALLOWED_FIELDS:
            raise ValidationError(issue("UNKNOWN_FIELD", key))

    raw_source = data.get("source")
    if raw_source is not None:
        if isinstance(raw_source, os.PathLike):
            raw_source = os.fspath(raw_source)
        if not isinstance(raw_source, str):
            raise TypeError("source must be a string or None")
    source = raw_source or None

    bundle = CtiBundle(
        source=source,
        objects=_copy_objects(data.get("objects", []), "objects"),
        collections=_copy_collections(data.get("collections", {})),
        declared_digests=_copy_digests(data.get("declared_digests", {})),
    )
    check_limits(bundle)
    return bundle


def _from_parsed(data: Any, label: str) -> CtiBundle:
    if isinstance(data, CtiBundle):  # pragma: no cover - json never builds one
        return _from_mapping(_bundle_mapping(data))
    if isinstance(data, Mapping):
        return _from_mapping(dict(data))
    if isinstance(data, list):
        # A bare array is a convenient shorthand for ``{"objects": [...]}``.
        return _from_mapping({"objects": data})
    raise ValidationError(issue("NOT_OBJECT", label))


def _from_json_bytes(raw: bytes, label: str) -> CtiBundle:
    check_bytes(len(raw), label)
    try:
        data = json.loads(raw)
    except RecursionError:
        raise CtiLimitError("depth", MAX_NESTING + 1, MAX_NESTING, label) from None
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationError(issue("INVALID_JSON", label)) from exc
    return _from_parsed(data, label)


def _within_boundary(path: str, boundary: str) -> bool:
    """Return whether ``path`` is the boundary itself or one of its children."""

    resolved = os.path.realpath(path)
    try:
        return os.path.commonpath([boundary, resolved]) == boundary
    except ValueError:
        # Different drives (or mixed absolute/relative paths) never confine.
        return False


def _assert_within(path: str, boundary: str, label: str) -> str:
    """Fail closed with a stable code when ``path`` escapes ``boundary``."""

    resolved = os.path.realpath(path)
    if not _within_boundary(resolved, boundary):
        raise ValidationError(issue("PATH_ESCAPE", f"{label}: {resolved}"))
    return resolved


def _walk_json_files(base: str, prefix: str = "", depth: int = 0) -> list[tuple[str, str]]:
    """Yield ``(relative_posix_path, absolute_path)`` of ``.json`` files.

    Symlinks and special files are skipped: they are not CTI payloads and
    following them could read outside the analyst-supplied source.
    """

    if depth > MAX_PATH_DEPTH:
        raise CtiLimitError("depth", depth, MAX_PATH_DEPTH, "filesystem path")
    try:
        with os.scandir(base) as entries:
            ordered = sorted(entries, key=lambda entry: entry.name)
    except OSError:
        raise ValidationError(issue("UNREADABLE_DIR", base)) from None
    found: list[tuple[str, str]] = []
    for entry in ordered:
        relative = f"{prefix}/{entry.name}" if prefix else entry.name
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
            is_file = entry.is_file(follow_symlinks=False)
        except OSError:
            continue
        if is_dir:
            found.extend(_walk_json_files(entry.path, relative, depth + 1))
        elif is_file and entry.name.lower().endswith(".json"):
            found.append((relative, entry.path))
    return found


def _file_size(path: str) -> int:
    try:
        info = os.lstat(path)
    except OSError:
        raise ValidationError(issue("UNREADABLE_FILE", path)) from None
    if not stat.S_ISREG(info.st_mode):
        raise ValidationError(issue("INVALID_FILE_TYPE", path))
    return info.st_size


def _read_file(path: str) -> bytes:
    """Read a regular file read-only, with no symlink following."""

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise ValidationError(issue("UNREADABLE_FILE", path)) from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError(issue("INVALID_FILE_TYPE", path))
        declared = info.st_size
        check_bytes(declared, "bundle file")
        data = stream.read(declared + 1)
    if len(data) != declared:
        raise ValidationError(issue("FILE_CHANGED", path))
    return data


def _from_directory(path: str, boundary: str) -> CtiBundle:
    """Load a directory of JSON exports as declared collections.

    A file named ``bundle.json`` supplies the base bundle (provenance,
    ``objects`` and ``declared_digests``); every other JSON file becomes a
    collection named after its relative path without the extension. Entries
    are sorted, bounded and read with :func:`_read_file`.
    """

    files = _walk_json_files(path)
    check_counts(0, len(files))
    declared = 0
    for _, full in files:
        declared += _file_size(full)
    check_bytes(declared, "filesystem source")

    used = 0
    base_data: dict[str, Any] = {}
    collections: dict[str, list[dict]] = {}
    for relative, full in files:
        _assert_within(full, boundary, relative)
        raw = _read_file(full)
        used += len(raw)
        check_bytes(used, "filesystem source")
        stem = relative[:-5] if relative.lower().endswith(".json") else relative
        try:
            parsed = json.loads(raw)
        except RecursionError:
            raise CtiLimitError("depth", MAX_NESTING + 1, MAX_NESTING, relative) from None
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(issue("INVALID_JSON", relative)) from exc
        if stem == "bundle" and isinstance(parsed, Mapping):
            base_data = dict(parsed)
            base_data.pop("collections", None)
            continue
        if isinstance(parsed, Mapping):
            items = parsed.get("objects", [])
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise ValidationError(issue("NOT_OBJECT", relative))
        collections[stem] = _copy_objects(items, f"collections[{stem!r}]")

    base_data["collections"] = collections
    base_data["source"] = base_data.get("source") or os.path.realpath(path)
    return _from_mapping(base_data)


def _from_path(path: Any) -> CtiBundle:
    try:
        raw_path = os.fspath(path)
    except TypeError:
        raise TypeError("path must be a str or os.PathLike") from None
    if not isinstance(raw_path, str):
        raise TypeError("path must be a str or os.PathLike")
    supplied = os.path.abspath(raw_path)
    # The supplied file authorises the directory that contains it; a supplied
    # directory authorises itself. Both are resolved before any containment
    # check so ``..`` segments and symlinks cannot step outside that tree.
    boundary = os.path.realpath(
        os.path.dirname(supplied) if not os.path.isdir(supplied) else supplied
    )

    if os.path.isdir(supplied):
        _assert_within(supplied, boundary, "bundle directory")
        return _from_directory(supplied, boundary)

    try:
        os.lstat(supplied)
    except OSError:
        raise ValidationError(issue("BUNDLE_NOT_FOUND", raw_path)) from None
    _assert_within(supplied, boundary, "bundle file")
    return _from_json_bytes(_read_file(supplied), raw_path)


def coerce_bundle(source: Any) -> CtiBundle:
    """Normalise a CtiBundle, mapping, JSON text/bytes or a read-only path.

    A mapping or model is pure in-memory data: its ``source`` is provenance
    only and no file is opened. A string that names an existing file (or any
    :class:`os.PathLike`) reads a JSON export without ever writing to it;
    otherwise a string/bytes argument is parsed as JSON text. Only targets
    inside the supplied tree are accepted for directory mode. Every returned
    bundle is a fresh, bounded copy; the input is untouched.
    """

    if isinstance(source, (CtiBundle, Mapping)):
        return _from_mapping(_bundle_mapping(source))
    if isinstance(source, (bytes, bytearray, memoryview, os.PathLike)):
        if isinstance(source, os.PathLike):
            return _from_path(source)
        check_bytes(len(bytes(source)), "bundle JSON")
        return _from_json_bytes(bytes(source), "bundle JSON")
    if isinstance(source, str):
        size = len(source.encode("utf-8", errors="replace"))
        check_bytes(size, "bundle JSON")
        try:
            is_path = os.path.isfile(source) or os.path.isdir(source)
        except (OSError, ValueError):
            is_path = False
        if is_path:
            return _from_path(source)
        try:
            parsed = json.loads(source)
        except RecursionError:
            raise CtiLimitError(
                "depth", MAX_NESTING + 1, MAX_NESTING, "bundle JSON"
            ) from None
        except (ValueError, UnicodeDecodeError) as exc:
            if (
                os.path.isabs(source)
                or os.sep in source
                or (os.altsep and os.altsep in source)
                or source.endswith(".json")
            ):
                raise ValidationError(issue("BUNDLE_NOT_FOUND", source)) from exc
            raise ValidationError(issue("INVALID_JSON", "bundle JSON")) from exc
        return _from_parsed(parsed, "bundle JSON")
    raise TypeError(
        "source must be a CtiBundle, a mapping, JSON text/bytes or a filesystem path"
    )


# ---------------------------------------------------------------------------
# Deterministic canonicalisation and stable ids
# ---------------------------------------------------------------------------


def _escape_key(key: str) -> str:
    """Make caller-supplied mapping keys unable to forge a bytes/set tag.

    Bytes and sets are encoded as tagged mappings. Without escaping, a caller
    could supply ``{_BYTES_TAG: "..."}`` and obtain the very same canonical
    text (and therefore the same :func:`stable_id`) as a real byte string.
    Reserved keys and keys already starting with the escape character get one
    escape prefix; the mapping is injective because every escaped key starts
    with ``~`` while an unescaped key never does.
    """

    if key in _RESERVED_TAGS or key.startswith(_KEY_ESCAPE):
        return _KEY_ESCAPE + key
    return key


def _normalize(obj: Any, depth: int, seen: set[int]) -> Any:
    if depth > MAX_NESTING:
        raise CtiLimitError("depth", depth, MAX_NESTING)
    if obj is None or isinstance(obj, (str, bool, int)):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("canonical does not support non-finite floats")
        return obj
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return {_BYTES_TAG: bytes(obj).hex()}

    marker = id(obj)
    if marker in seen:
        raise ValueError("canonical does not support circular references")
    if isinstance(obj, Mapping):
        seen.add(marker)
        try:
            result: dict[str, Any] = {}
            for key, value in obj.items():
                if not isinstance(key, str):
                    raise TypeError("canonical mapping keys must be strings")
                result[_escape_key(key)] = _normalize(value, depth + 1, seen)
            return result
        finally:
            seen.discard(marker)
    if isinstance(obj, (list, tuple)):
        seen.add(marker)
        try:
            return [_normalize(value, depth + 1, seen) for value in obj]
        finally:
            seen.discard(marker)
    if isinstance(obj, (set, frozenset)):
        seen.add(marker)
        try:
            encoded = [
                json.dumps(
                    _normalize(value, depth + 1, seen),
                    sort_keys=True,
                    separators=_JSON_SEPARATORS,
                    ensure_ascii=True,
                    allow_nan=False,
                )
                for value in obj
            ]
            return {_SET_TAG: sorted(encoded)}
        finally:
            seen.discard(marker)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        if marker in seen:
            raise ValueError("canonical does not support circular references")
        seen.add(marker)
        try:
            return _normalize(
                {item.name: getattr(obj, item.name) for item in dataclasses.fields(obj)},
                depth + 1,
                seen,
            )
        finally:
            seen.discard(marker)
    raise TypeError(f"canonical does not support {type(obj).__name__}")


def canonical(obj: Any) -> str:
    """Return a deterministic, space-free JSON string for ``obj``.

    Mapping keys are sorted recursively, bytes are hex-tagged so a byte string
    can never collide with a text string, and dataclasses are expanded by field
    name. Input is read only; nested containers are rebuilt, not changed.
    """

    normalized = _normalize(obj, 0, set())
    text = json.dumps(
        normalized,
        sort_keys=True,
        separators=_JSON_SEPARATORS,
        ensure_ascii=True,
        allow_nan=False,
    )
    if len(text) > MAX_CANONICAL_BYTES:
        raise CtiLimitError("canonical_bytes", len(text), MAX_CANONICAL_BYTES)
    return text


def stable_id(obj: Any) -> str:
    """Return the sha256 hex digest of :func:`canonical`."""

    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Small reporting helpers shared by the verbs
# ---------------------------------------------------------------------------


def bundle_totals(bundle: Any) -> dict[str, int]:
    """Return bounded numeric totals for a coercible bundle."""

    value = coerce_bundle(bundle)
    collection_objects = sum(len(items) for items in value.collections.values())
    object_bytes = sum(len(canonical(item)) for item in value.objects)
    collection_bytes = sum(
        len(canonical(item))
        for items in value.collections.values()
        for item in items
    )
    digest_bytes = sum(
        len(k.encode("utf-8")) + len(v.encode("utf-8"))
        for k, v in value.declared_digests.items()
    )
    return {
        "objects": len(value.objects),
        "collections": len(value.collections),
        "collection_objects": collection_objects,
        "total_objects": len(value.objects) + collection_objects,
        "declared_digests": len(value.declared_digests),
        "source_bytes": len(value.source.encode("utf-8")) if value.source else 0,
        "object_bytes": object_bytes,
        "collection_bytes": collection_bytes,
        "total_bytes": object_bytes + collection_bytes + digest_bytes,
    }


def validate_bundle(source: Any) -> Result:
    """Describe argument-level problems as issues instead of raising.

    Wrong argument *types* still raise ``TypeError`` (they are programming
    errors); oversized input still raises :class:`CtiLimitError` so it fails
    closed. Everything else becomes a reason-coded issue in the result.
    """

    try:
        value = coerce_bundle(source)
    except ValidationError as exc:
        return Result(valid=False, issues=[str(exc)], notes=[], totals={})
    return Result(valid=True, issues=[], notes=[], totals=bundle_totals(value))
