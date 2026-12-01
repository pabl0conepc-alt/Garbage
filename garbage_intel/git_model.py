"""Shared, offline model for analyst-supplied Git sources.

This module is the foundation imported by every other Git capability. It is
pure standard library, synchronous and offline: there is no subprocess, no
network, no database and no execution of caller data. A source can be handed
in as a :class:`GitSource`, as a plain mapping, or as a path to an on-disk
``.git`` directory. The filesystem path form is strictly read-only.

Three rules are enforced everywhere:

* caller input is never mutated (mappings and byte payloads are copied);
* oversized input fails closed with :class:`GitLimitError`;
* wrong argument types fail closed with ``TypeError``/``ValueError``.

Malformed *content* (as opposed to a malformed argument) is described by the
other Git modules with ``CODE: detail`` strings built by :func:`issue` so that
reason codes stay stable across CLI, API and reports. This module deliberately
does not guess identities, people or authorship: its records contain no
person, username or e-mail fields.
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
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from typing import Any

from .errors import PayloadTooLargeError
from .errors import ValidationError as _AppValidationError

# Hard ceilings for every Git capability. They are intentionally module-level
# constants so the API, CLI and reports quote the same numbers.
MAX_OBJECTS = 20_000
MAX_BYTES = 10_485_760
MAX_REFS = 5_000

# Secondary bounds. ``canonical`` expands bytes to hex, so its text can be up
# to roughly twice the payload; 4x leaves room for JSON structure.
MAX_CANONICAL_BYTES = 4 * MAX_BYTES
MAX_CANONICAL_DEPTH = 64
MAX_PATH_DEPTH = 16
MAX_POINTER_BYTES = 4_096

_BYTES_TAG = "__git_model_bytes__"
_SET_TAG = "__git_model_set__"
_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_HEX2_RE = re.compile(r"^[0-9a-f]{2}$")
_HEX38_RE = re.compile(r"^[0-9a-f]{38}$")
_ALLOWED_FIELDS = frozenset(
    {"root", "objects", "refs", "packed_refs", "packs"}
)
_JSON_SEPARATORS = (",", ":")

__all__ = [
    "MAX_OBJECTS",
    "MAX_BYTES",
    "MAX_REFS",
    "ValidationError",
    "GitLimitError",
    "GitSource",
    "Result",
    "issue",
    "reason",
    "check_bytes",
    "check_counts",
    "check_limits",
    "coerce_source",
    "canonical",
    "stable_id",
    "source_totals",
    "validate_source",
]


class ValidationError(_AppValidationError):
    """A bad Git argument or unsupported field (a ``ValueError`` subclass)."""

    code = "GIT_VALIDATION_ERROR"


class GitLimitError(PayloadTooLargeError):
    """An input exceeds a documented Git bound (a ``ValueError`` subclass).

    ``kind`` is ``objects``, ``refs``, ``packs``, ``bytes``, ``depth`` or
    ``canonical_bytes``; ``value`` is what was observed and ``limit`` the
    ceiling. All three are retained as attributes so callers can build a
    stable reason code without parsing the message.
    """

    code = "GIT_LIMIT_EXCEEDED"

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
    underscores, starting with a letter). Keeping the code first
    lets downstream modules count and filter findings without locale-dependent
    message parsing. ``detail`` is free-form but must be a string.
    """

    if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        raise ValueError("code must start with a letter and contain only letters, digits and underscores")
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
class GitSource:
    """A bounded, in-memory view of one analyst-supplied Git source.

    ``root`` is provenance metadata: in filesystem mode it is the resolved
    (``realpath``) gitdir actually read, never a stale pointer path. It is not
    an instruction to open anything. ``objects`` maps object ids to raw byte
    payloads, ``refs`` maps ref names to their declared values, ``packed_refs``
    is the raw text of ``packed-refs`` when present, and ``packs`` maps pack
    file names (including ``.idx`` and ``.pack``) to raw bytes. There are no
    people fields: no author, committer, username or e-mail is recorded here.
    """

    root: str | None = None
    objects: dict[str, bytes] = field(default_factory=dict)
    refs: dict[str, str] = field(default_factory=dict)
    packed_refs: str | None = None
    packs: dict[str, bytes] = field(default_factory=dict)


@dataclass
class Result:
    """Deterministic result contract shared by the Git verbs.

    ``issues`` use :func:`issue` reason codes; ``notes`` carry bounded
    context that did not invalidate the result; ``totals`` holds numeric
    counts and byte measurements only.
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
        raise GitLimitError("bytes", size, MAX_BYTES, label)


def check_counts(objects: int, refs: int, packs: int = 0) -> None:
    """Reject object, ref or pack counts above their shared ceilings."""

    for name, count, limit in (
        ("objects", objects, MAX_OBJECTS),
        ("refs", refs, MAX_REFS),
        ("packs", packs, MAX_OBJECTS),
    ):
        if isinstance(count, bool) or not isinstance(count, int):
            raise TypeError(f"{name} must be an integer")
        if count < 0:
            raise ValueError(f"{name} must not be negative")
        if count > limit:
            raise GitLimitError(name, count, limit)


def _source_mapping(source: Any) -> dict[str, Any]:
    """Return a shallow mapping view of a GitSource or mapping input."""

    if isinstance(source, GitSource):
        return {item.name: getattr(source, item.name) for item in fields(source)}
    if isinstance(source, Mapping):
        return dict(source)
    raise TypeError("source must be a GitSource, a mapping or a filesystem path")


def _as_bytes(value: Any, label: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{label} must be bytes")


def _copy_payload(value: Any, label: str) -> dict[str, bytes]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be a mapping")
    result: dict[str, bytes] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise TypeError(f"{label} keys must be strings")
        result[key] = _as_bytes(item, f"{label}[{key!r}]")
    return result


def _copy_refs(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise TypeError("refs must be a mapping")
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise TypeError("refs keys and values must be strings")
        result[key] = item
    return result


def check_limits(source: Any) -> None:
    """Validate the shared bounds of a GitSource or mapping.

    Values are inspected, never copied or changed. Type errors in the fields
    are reported as ``TypeError`` so callers fail closed before parsing.
    """

    data = _source_mapping(source)
    objects = data["objects"] if "objects" in data else {}
    refs = data["refs"] if "refs" in data else {}
    packs = data["packs"] if "packs" in data else {}
    if not isinstance(objects, Mapping):
        raise TypeError("objects must be a mapping")
    if not isinstance(refs, Mapping):
        raise TypeError("refs must be a mapping")
    if not isinstance(packs, Mapping):
        raise TypeError("packs must be a mapping")
    check_counts(len(objects), len(refs), len(packs))
    total = 0
    for label, mapping in (("objects", objects), ("packs", packs)):
        for key, value in mapping.items():
            if not isinstance(key, str):
                raise TypeError(f"{label} keys must be strings")
            total += len(_as_bytes(value, f"{label}[{key!r}]"))
    packed_refs = data.get("packed_refs")
    if packed_refs is not None and not isinstance(packed_refs, str):
        raise TypeError("packed_refs must be a string or None")
    if packed_refs:
        total += len(packed_refs.encode("utf-8"))
    check_bytes(total, "source payload")


def _from_mapping(data: dict[str, Any]) -> GitSource:
    for key in data:
        if not isinstance(key, str):
            raise TypeError("source keys must be strings")
        if key not in _ALLOWED_FIELDS:
            raise ValidationError(issue("UNKNOWN_FIELD", key))

    raw_root = data.get("root")
    if raw_root is not None:
        if isinstance(raw_root, os.PathLike):
            raw_root = os.fspath(raw_root)
        if not isinstance(raw_root, str):
            raise TypeError("root must be a string or None")
    root = raw_root or None

    packed_refs = data.get("packed_refs")
    if packed_refs is not None and not isinstance(packed_refs, str):
        raise TypeError("packed_refs must be a string or None")

    source = GitSource(
        root=root,
        objects=_copy_payload(data.get("objects", {}), "objects"),
        refs=_copy_refs(data.get("refs", {})),
        packed_refs=packed_refs,
        packs=_copy_payload(data.get("packs", {}), "packs"),
    )
    check_limits(source)
    return source


def coerce_source(source: Any) -> GitSource:
    """Normalise a GitSource, mapping or read-only filesystem path.

    A mapping is pure in-memory data: its ``root`` is provenance only and no
    file is opened. A string/:class:`os.PathLike` argument instead reads a
    ``.git`` directory (or a worktree pointing at one) without ever writing.
    Only targets inside the supplied tree are accepted: escaping ``gitdir:``
    pointers and symlinked paths are refused with ``GITDIR_ESCAPE``. In
    filesystem mode ``root`` records the resolved gitdir. Every returned
    source is a fresh, bounded copy; the input is untouched.
    """

    if isinstance(source, (GitSource, Mapping)):
        return _from_mapping(_source_mapping(source))
    if isinstance(source, (str, os.PathLike)):
        return _from_path(source)
    raise TypeError("source must be a GitSource, a mapping, a str or an os.PathLike")


# ---------------------------------------------------------------------------
# Read-only filesystem mode
# ---------------------------------------------------------------------------


def _within_boundary(path: str, boundary: str) -> bool:
    """Return whether ``path`` is the boundary itself or one of its children.

    Both paths are resolved first, so ``..`` segments and symlinks cannot be
    used to step outside the operator-supplied subtree.
    """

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
        raise ValidationError(issue("GITDIR_ESCAPE", f"{label}: {resolved}"))
    return resolved


def _read_pointer(path: str, base: str, boundary: str) -> str:
    """Read a confined ``gitdir:`` pointer file without following symlinks."""

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise ValidationError(issue("UNREADABLE_POINTER", path)) from None
    with os.fdopen(fd, "rb") as stream:
        text = stream.read(MAX_POINTER_BYTES + 1).decode("utf-8", errors="replace")
    if len(text) > MAX_POINTER_BYTES:
        raise GitLimitError("bytes", len(text), MAX_POINTER_BYTES, "gitdir pointer")
    line = text.strip().splitlines()
    if not line or not line[0].startswith("gitdir:"):
        raise ValidationError(issue("INVALID_GITDIR_POINTER", path))
    target = line[0][len("gitdir:") :].strip()
    if not target:
        raise ValidationError(issue("INVALID_GITDIR_POINTER", path))
    resolved = os.path.abspath(os.path.join(base, target))
    # An absolute target replaces ``base`` in os.path.join; realpath also
    # collapses ``..`` and symlinks before the containment check.
    return _assert_within(resolved, boundary, "gitdir target")


def _locate_git_dir(root: str, boundary: str) -> str:
    if os.path.isfile(root):
        candidate = _read_pointer(root, os.path.dirname(root), boundary)
    elif os.path.isdir(root):
        if os.path.isdir(os.path.join(root, "objects")):
            candidate = _assert_within(root, boundary, "gitdir")
        else:
            nested = os.path.join(root, ".git")
            if os.path.isdir(nested):
                candidate = _assert_within(nested, boundary, "gitdir")
            elif os.path.isfile(nested):
                candidate = _read_pointer(nested, root, boundary)
            else:
                raise ValidationError(issue("ROOT_NOT_GIT", root))
    else:
        raise ValidationError(issue("ROOT_NOT_FOUND", root))
    if not os.path.isdir(os.path.join(candidate, "objects")):
        raise ValidationError(issue("ROOT_NOT_GIT", candidate))
    return candidate


def _walk_files(base: str, prefix: str, depth: int = 0):
    """Yield ``(relative_posix_path, absolute_path)`` in sorted order.

    Symlinks and special files are skipped: they are not Git payloads and
    following them could read outside the analyst-supplied source.
    """

    if depth > MAX_PATH_DEPTH:
        raise GitLimitError("depth", depth, MAX_PATH_DEPTH)
    try:
        with os.scandir(base) as entries:
            ordered = sorted(entries, key=lambda entry: entry.name)
    except OSError:
        raise ValidationError(issue("UNREADABLE_DIR", base)) from None
    for entry in ordered:
        relative = f"{prefix}/{entry.name}" if prefix else entry.name
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
            is_file = entry.is_file(follow_symlinks=False)
        except OSError:
            continue
        if is_dir:
            yield from _walk_files(entry.path, relative, depth + 1)
        elif is_file:
            yield relative, entry.path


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
        data = stream.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise ValidationError(issue("FILE_CHANGED", path))
    return data


def _loose_key(relative: str) -> str:
    """Use the 40-hex object id when possible, else the relative path."""

    parts = relative.split("/")
    if len(parts) == 2 and _HEX2_RE.fullmatch(parts[0]) and _HEX38_RE.fullmatch(parts[1]):
        return parts[0] + parts[1]
    return relative


def _from_path(path: Any) -> GitSource:
    try:
        raw_path = os.fspath(path)
    except TypeError:
        raise TypeError("path must be a str or os.PathLike") from None
    if not isinstance(raw_path, str):
        raise TypeError("path must be a str or os.PathLike")
    supplied = os.path.abspath(raw_path)
    # A pointer file authorises only the directory that contains it; a
    # directory root authorises that directory (and its nested .git).
    boundary = os.path.realpath(
        os.path.dirname(supplied) if os.path.isfile(supplied) else supplied
    )
    git_dir = _locate_git_dir(supplied, boundary)
    objects_dir = os.path.join(git_dir, "objects")
    refs_dir = os.path.join(git_dir, "refs")
    head_path = os.path.join(git_dir, "HEAD")
    packed_refs_path = os.path.join(git_dir, "packed-refs")
    # Defence in depth: even a resolved gitdir must not read through a
    # symlinked objects/, refs/, HEAD or packed-refs outside the same tree.
    for label, target in (
        ("objects", objects_dir),
        ("refs", refs_dir),
        ("HEAD", head_path),
        ("packed-refs", packed_refs_path),
    ):
        if os.path.lexists(target):
            _assert_within(target, boundary, label)

    loose: list[tuple[str, str]] = []
    packs: list[tuple[str, str]] = []
    if os.path.isdir(objects_dir):
        for relative, full in _walk_files(objects_dir, ""):
            parts = relative.split("/")
            if (
                len(parts) == 2
                and parts[0] == "pack"
                and parts[1].endswith((".idx", ".pack"))
            ):
                packs.append((relative, full))
            else:
                loose.append((relative, full))

    named_refs: list[tuple[str, str]] = []
    if os.path.isdir(refs_dir):
        for relative, full in _walk_files(refs_dir, ""):
            named_refs.append((f"refs/{relative}", full))
    if os.path.isfile(head_path):
        named_refs.append(("HEAD", head_path))
    named_refs.sort(key=lambda item: item[0])

    check_counts(len(loose), len(named_refs), len(packs))
    declared = 0
    for _, full in loose + packs + named_refs:
        declared += _file_size(full)
    if os.path.isfile(packed_refs_path):
        declared += _file_size(packed_refs_path)
    check_bytes(declared, "filesystem source")

    used = 0

    def charge(size: int) -> None:
        nonlocal used
        check_bytes(used + size, "filesystem source")
        used += size

    loaded_objects: dict[str, bytes] = {}
    for relative, full in loose:
        data = _read_file(full)
        charge(len(data))
        loaded_objects[_loose_key(relative)] = data
    loaded_packs: dict[str, bytes] = {}
    for relative, full in packs:
        data = _read_file(full)
        charge(len(data))
        loaded_packs[relative] = data
    loaded_refs: dict[str, str] = {}
    for name, full in named_refs:
        data = _read_file(full)
        charge(len(data))
        loaded_refs[name] = data.decode("utf-8", errors="replace").strip()
    loaded_packed_refs: str | None = None
    if os.path.isfile(packed_refs_path):
        data = _read_file(packed_refs_path)
        charge(len(data))
        loaded_packed_refs = data.decode("utf-8", errors="replace")

    # Provenance points at the authoritative, resolved gitdir, not at the
    # pointer file that merely directed us here.
    return GitSource(
        root=git_dir,
        objects=loaded_objects,
        refs=loaded_refs,
        packed_refs=loaded_packed_refs,
        packs=loaded_packs,
    )


# ---------------------------------------------------------------------------
# Deterministic canonicalisation and stable ids
# ---------------------------------------------------------------------------


def _normalize(obj: Any, depth: int, seen: set[int]) -> Any:
    if depth > MAX_CANONICAL_DEPTH:
        raise GitLimitError("depth", depth, MAX_CANONICAL_DEPTH)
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
                result[key] = _normalize(value, depth + 1, seen)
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
        return _normalize(
            {item.name: getattr(obj, item.name) for item in dataclasses.fields(obj)},
            depth + 1,
            seen,
        )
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
        raise GitLimitError("canonical_bytes", len(text), MAX_CANONICAL_BYTES)
    return text


def stable_id(obj: Any) -> str:
    """Return the sha256 hex digest of :func:`canonical`."""

    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Small reporting helpers shared by the verbs
# ---------------------------------------------------------------------------


def source_totals(source: Any) -> dict[str, int]:
    """Return bounded numeric totals for a coercible source."""

    value = coerce_source(source)
    object_bytes = sum(len(item) for item in value.objects.values())
    pack_bytes = sum(len(item) for item in value.packs.values())
    packed_bytes = len(value.packed_refs.encode("utf-8")) if value.packed_refs else 0
    return {
        "objects": len(value.objects),
        "refs": len(value.refs),
        "packs": len(value.packs),
        "object_bytes": object_bytes,
        "pack_bytes": pack_bytes,
        "packed_refs_bytes": packed_bytes,
        "total_bytes": object_bytes + pack_bytes + packed_bytes,
    }


def validate_source(source: Any) -> Result:
    """Describe argument-level problems as issues instead of raising.

    Wrong argument *types* still raise ``TypeError`` (they are programming
    errors); oversized input still raises :class:`GitLimitError` so it fails
    closed. Everything else becomes a reason-coded issue in the result.
    """

    try:
        value = coerce_source(source)
    except ValidationError as exc:
        return Result(valid=False, issues=[str(exc)], notes=[], totals={})
    return Result(valid=True, issues=[], notes=[], totals=source_totals(value))
