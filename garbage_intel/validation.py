"""Shared, dependency-free input validation helpers.

The HTTP API and the CLI use the same helpers, so the same bad input produces
the same actionable error in both front ends.  Every helper raises
:class:`~garbage_intel.errors.ValidationError` (or a subclass carrying a stable
error code) rather than returning a silently accepted value.

The original helpers (:func:`clean_text`, :func:`choice`,
:func:`optional_choice`, :func:`safe_reference`, :func:`search_pattern` and
:func:`bounded_int`) keep their signatures and messages.  Everything below
them is additive and stdlib-only.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import (
    InvalidIdentifierError,
    InvalidPathError,
    PayloadTooLargeError,
    ValidationError,
)

# Shared limits.  They are intentionally explicit: a caller that needs a
# different bound passes it as a keyword argument instead of hard-coding a
# magic number in one front end.
MAX_TEXT_LENGTH = 20_000
MAX_REFERENCE_LENGTH = 2_000
MAX_QUERY_LENGTH = 200
MAX_IDENTIFIER_LENGTH = 200
MAX_NAME_LENGTH = 200
MAX_PATH_LENGTH = 4_096
MAX_LIST_ITEMS = 1_000
MAX_PAYLOAD_BYTES = 10 * 1024 * 1024
MAX_PAGE_SIZE = 200

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
_SAFE_SCHEMES = frozenset({"http", "https", "file", "note"})
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")


# ---------------------------------------------------------------------------
# Original helpers (unchanged contracts)
# ---------------------------------------------------------------------------


def clean_text(
    value: object,
    field: str,
    *,
    max_length: int = MAX_TEXT_LENGTH,
    required: bool = False,
    default: str = "",
) -> str:
    if value is None:
        text = default
    elif isinstance(value, str):
        text = value
    else:
        raise ValidationError(f"{field} must be a string")
    if _CONTROL_CHARS.search(text):
        raise ValidationError(f"{field} contains unsupported control characters")
    text = text.strip()
    if required and not text:
        raise ValidationError(f"{field} must not be empty")
    if len(text) > max_length:
        raise ValidationError(f"{field} exceeds {max_length} characters")
    return text


def choice(value: object, allowed: tuple[str, ...], field: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValidationError(f"{field} must be one of: {', '.join(allowed)}")
    return value


def optional_choice(
    value: object, allowed: tuple[str, ...], field: str, default: str
) -> str:
    if value is None:
        return default
    return choice(value, allowed, field)


def safe_reference(
    value: object,
    field: str = "source reference",
    *,
    max_length: int = MAX_REFERENCE_LENGTH,
    required: bool = False,
) -> str:
    text = clean_text(
        value, field, max_length=max_length, required=required, default=""
    )
    if not text:
        return text
    match = _SCHEME.match(text)
    if match and match.group(1).lower() not in _SAFE_SCHEMES:
        raise ValidationError(
            f"{field} must use an http, https, file or note reference"
        )
    return text


def search_pattern(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return f"%{escaped}%"


def bounded_int(
    value: object, field: str, minimum: int, maximum: int, default: int
) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be between {minimum} and {maximum}")
    return value


# ---------------------------------------------------------------------------
# Shared primitives for API and CLI validation
# ---------------------------------------------------------------------------


def _human_size(size: int) -> str:
    """Render a byte count as a short, actionable limit label."""
    if size >= 1024 * 1024:
        amount = size / (1024 * 1024)
        return f"{amount:g} MiB"
    if size >= 1024:
        amount = size / 1024
        return f"{amount:g} KiB"
    return f"{size} byte{'s' if size != 1 else ''}"


def require_string(
    value: object, field: str, *, max_length: int = MAX_TEXT_LENGTH
) -> str:
    """Validate a string field without changing its whitespace.

    ``clean_text`` is for text that will be stored or searched (it strips);
    this helper is for values that must be preserved verbatim, such as request
    bodies.  Both enforce the same type and length rules.
    """
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if len(value) > max_length:
        raise ValidationError(
            f"{field} exceeds {max_length} characters (received {len(value)})"
        )
    return value


def parse_integer(
    value: object,
    field: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    default: int | None = None,
    allow_blank: bool = True,
) -> int:
    """Parse an integer from an ``int`` or a decimal string.

    This is the single parsing rule used by API query parameters and CLI
    numeric options, so ``limit=abc`` fails identically in both.  Booleans are
    rejected even though ``bool`` is an ``int`` subclass.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        if allow_blank and default is not None:
            return default
        raise ValidationError(f"{field} is required")
    if isinstance(value, bool):
        raise ValidationError(f"{field} must be an integer, not a boolean")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        try:
            number = int(value.strip(), 10)
        except ValueError as exc:
            raise ValidationError(f"{field} must be an integer") from exc
    else:
        raise ValidationError(f"{field} must be an integer")
    if minimum is not None and maximum is not None and not minimum <= number <= maximum:
        raise ValidationError(
            f"{field} must be between {minimum} and {maximum} (received {number})"
        )
    if minimum is not None and maximum is None and number < minimum:
        raise ValidationError(
            f"{field} must be at least {minimum} (received {number})"
        )
    if maximum is not None and minimum is None and number > maximum:
        raise ValidationError(
            f"{field} must be at most {maximum} (received {number})"
        )
    return number


def boolean_value(
    value: object, field: str, *, default: bool | None = None
) -> bool:
    """Parse a boolean from native values or common textual representations."""
    if value is None:
        if default is None:
            raise ValidationError(f"{field} is required")
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off"}:
            return False
    raise ValidationError(f"{field} must be true or false (received {value!r})")


def bounded_bytes(
    value: object,
    field: str,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    min_bytes: int = 0,
) -> int:
    """Return the byte size of a payload, enforcing documented limits.

    An ``int`` input is treated as an already-measured byte count (useful for
    file metadata); strings are measured as UTF-8.
    """
    if isinstance(value, str):
        size = len(value.encode("utf-8"))
    elif isinstance(value, (bytes, bytearray, memoryview)):
        size = len(bytes(value))
    elif isinstance(value, int) and not isinstance(value, bool):
        size = value
    else:
        raise ValidationError(f"{field} must be bytes, UTF-8 text or a byte count")
    if size > max_bytes:
        raise PayloadTooLargeError(
            f"{field} exceeds the {_human_size(max_bytes)} limit "
            f"(received {_human_size(size)})",
            field=field,
        )
    if size < min_bytes:
        raise ValidationError(
            f"{field} must be at least {_human_size(min_bytes)} "
            f"(received {_human_size(size)})"
        )
    return size


def bounded_list(
    value: object,
    field: str,
    *,
    max_items: int = MAX_LIST_ITEMS,
    item_type: type | tuple[type, ...] | None = None,
    required: bool = False,
) -> list[Any]:
    """Validate a bounded, non-mapping sequence and return a fresh list."""
    if value is None and not required:
        return []
    if isinstance(value, (str, bytes, bytearray, Mapping)) or not isinstance(
        value, Sequence
    ):
        raise ValidationError(f"{field} must be a list")
    items = list(value)
    if not items and required:
        raise ValidationError(f"{field} must not be empty")
    if len(items) > max_items:
        raise ValidationError(
            f"{field} exceeds the {max_items}-item limit (received {len(items)})"
        )
    if item_type is not None:
        for index, item in enumerate(items):
            if isinstance(item, bool) and item_type is int:
                raise ValidationError(f"{field}[{index}] must be an integer")
            if not isinstance(item, item_type):
                raise ValidationError(
                    f"{field}[{index}] must be a {getattr(item_type, '__name__', 'allowed type')}"
                )
    return items


def reject_unknown_fields(
    payload: Mapping[str, Any],
    allowed: Sequence[str],
    field: str = "fields",
) -> None:
    """Fail fast on typo'd or unsupported request/CLI fields."""
    unknown = set(payload) - set(allowed)
    if unknown:
        raise ValidationError(
            f"unsupported {field}: {', '.join(sorted(str(name) for name in unknown))}"
        )


def identifier(
    value: object,
    field: str,
    *,
    max_length: int = MAX_IDENTIFIER_LENGTH,
    required: bool = True,
    pattern: str | re.Pattern[str] | None = None,
) -> str:
    """Validate a route/record identifier as a short, safe token.

    Identifiers are compared and logged, never interpreted as paths or URLs, so
    whitespace, control characters, path separators and ``..`` are refused.
    """
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise InvalidIdentifierError(f"{field} must be a string", field=field)
    text = value.strip()
    if not text:
        if required:
            raise InvalidIdentifierError(
                f"{field} must not be empty", field=field
            )
        return ""
    if _CONTROL_CHARS.search(text) or any(char.isspace() for char in text):
        raise InvalidIdentifierError(
            f"{field} must not contain whitespace or control characters",
            field=field,
        )
    if len(text) > max_length:
        raise InvalidIdentifierError(
            f"{field} exceeds {max_length} characters (received {len(text)})",
            field=field,
        )
    if "/" in text or "\\" in text or ".." in text:
        raise InvalidIdentifierError(
            f"{field} must not contain path separators or '..'", field=field
        )
    matcher = pattern if pattern is not None else _IDENTIFIER
    if not re.fullmatch(matcher, text):
        raise InvalidIdentifierError(
            f"{field} must contain only letters, digits, '.', '_', ':' or '-' "
            f"(received {text!r})",
            field=field,
        )
    return text


def uuid_identifier(value: object, field: str, *, required: bool = True) -> str:
    """Validate a canonical, hyphenated UUID and return it lower-cased.

    Compact/braced UUID forms are deliberately refused: records are created
    with ``db.new_id()``, which emits the canonical form, so accepting other
    spellings would make lookups inconsistent between the API and the CLI.
    """
    if value is None and not required:
        return ""
    if isinstance(value, uuid.UUID):
        return str(value)
    if not isinstance(value, str):
        raise InvalidIdentifierError(f"{field} must be a UUID string", field=field)
    text = value.strip()
    if not text:
        if required:
            raise InvalidIdentifierError(
                f"{field} must not be empty", field=field
            )
        return ""
    try:
        parsed = uuid.UUID(text)
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidIdentifierError(
            f"{field} must be a UUID (36 characters, e.g. "
            "550e8400-e29b-41d4-a716-446655440000)",
            field=field,
        ) from exc
    if str(parsed) != text.lower():
        raise InvalidIdentifierError(
            f"{field} must be a canonical hyphenated UUID", field=field
        )
    return str(parsed)


def safe_path(
    value: object,
    field: str,
    *,
    base: str | os.PathLike[str] | None = None,
    must_exist: bool = False,
    expect_file: bool | None = None,
    allow_symlink: bool = False,
    max_length: int = MAX_PATH_LENGTH,
) -> Path:
    """Return a normalised :class:`~pathlib.Path` after safety checks.

    ``base`` confines the result to a directory (blocking ``..`` traversal and
    absolute-path escapes).  Symlinks are refused by default, and ``expect_file``
    can require a regular file (``True``) or directory (``False``).  Paths are
    never opened or created here; the caller still owns I/O and TOCTOU checks.
    """
    if isinstance(value, str) and not value.strip():
        raise InvalidPathError(f"{field} must not be empty", field=field)
    if isinstance(value, (str, os.PathLike)):
        candidate = Path(value)
    else:
        raise InvalidPathError(
            f"{field} must be a filesystem path (string or Path)", field=field
        )
    text = os.fspath(candidate)
    if not isinstance(text, str):
        raise InvalidPathError(
            f"{field} must be a text filesystem path (string or Path)", field=field
        )
    if not text.strip():
        raise InvalidPathError(f"{field} must not be empty", field=field)
    if "\x00" in text:
        raise InvalidPathError(f"{field} must not contain NUL bytes", field=field)
    if _CONTROL_CHARS.search(text):
        raise InvalidPathError(
            f"{field} contains unsupported control characters", field=field
        )
    if len(text) > max_length:
        raise InvalidPathError(
            f"{field} exceeds {max_length} characters (received {len(text)})",
            field=field,
        )
    if not allow_symlink and candidate.is_symlink():
        raise InvalidPathError(f"{field} must not be a symbolic link", field=field)
    if base is not None:
        root = Path(base).resolve()
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError) as exc:
            raise InvalidPathError(
                f"{field} could not be resolved", field=field
            ) from exc
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise InvalidPathError(
                f"{field} must stay inside {root} (path traversal is not allowed)",
                field=field,
            ) from exc
        candidate = resolved
    else:
        candidate = Path(os.path.normpath(candidate))
    if must_exist and not candidate.exists():
        raise InvalidPathError(f"{field} must exist: {candidate}", field=field)
    if expect_file is True and not candidate.is_file():
        raise InvalidPathError(
            f"{field} must be an existing regular file", field=field
        )
    if expect_file is False and not candidate.is_dir():
        raise InvalidPathError(
            f"{field} must be an existing directory", field=field
        )
    return candidate


def existing_file(
    value: object,
    field: str,
    *,
    base: str | os.PathLike[str] | None = None,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    allow_symlink: bool = False,
) -> Path:
    """Validate a readable regular file and enforce a maximum file size."""
    path = safe_path(
        value,
        field,
        base=base,
        must_exist=True,
        expect_file=True,
        allow_symlink=allow_symlink,
    )
    bounded_bytes(path.stat().st_size, field, max_bytes=max_bytes)
    return path


# ---------------------------------------------------------------------------
# Deterministic serialisation (W10-GAP-20B / W8-FIX-01 / W5-09 R1-R2)
# ---------------------------------------------------------------------------


def json_records(
    value: object,
    records: tuple[type, ...],
    label: str,
    *,
    indent: int | None = 2,
) -> str:
    """Serialise one record from an explicit allowlist to deterministic JSON.

    The record type check stays in the caller's wrapper through ``records`` and
    ``label``; the serialisation itself is shared so the acquisition, workflow
    and incident families cannot drift apart.
    """
    if not isinstance(value, records):
        raise ValidationError(f"unsupported {label}")
    return json.dumps(
        value.to_dict(), ensure_ascii=False, sort_keys=True, indent=indent
    )


class JsonRecordMixin:
    """Deterministic compact ``to_json`` for records exposing ``to_dict``."""

    def to_json(self) -> str:
        return json_payload(self.to_dict(), indent=None)


def json_payload(payload: object, *, indent: int | None = 2) -> str:
    """Serialise a JSON-ready mapping with stable key and text ordering.

    ``indent=None`` selects the compact form used by incident records; the
    default keeps the indented form used by notebook/workbench exports.
    """
    if not isinstance(payload, Mapping):
        raise ValidationError("JSON payload must be a mapping")
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=indent)


__all__ = [
    "MAX_IDENTIFIER_LENGTH",
    "MAX_LIST_ITEMS",
    "MAX_NAME_LENGTH",
    "MAX_PAGE_SIZE",
    "MAX_PATH_LENGTH",
    "MAX_PAYLOAD_BYTES",
    "MAX_QUERY_LENGTH",
    "MAX_REFERENCE_LENGTH",
    "MAX_TEXT_LENGTH",
    "bounded_bytes",
    "bounded_int",
    "bounded_list",
    "boolean_value",
    "choice",
    "clean_text",
    "existing_file",
    "identifier",
    "JsonRecordMixin",
    "json_payload",
    "json_records",
    "optional_choice",
    "parse_integer",
    "reject_unknown_fields",
    "safe_path",
    "safe_reference",
    "search_pattern",
    "uuid_identifier",
]
