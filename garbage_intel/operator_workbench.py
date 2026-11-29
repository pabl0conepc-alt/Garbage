"""Operator workbench: local support logic for catalogue items G-1101..G-1117.

This module is deliberately inert.  It compares bytes, lines and JSON values,
and keeps small in-memory models for bookmarks, navigation, tabs and layouts.
It opens no file, starts no process, contacts no network, writes no database
and imports no UI framework: callers own the bytes, the paths and the storage.
The public functions return plain JSON-ready dictionaries (or frozen dataclasses
with ``to_dict``/``to_json`` helpers) so the wiring layer can expose them as it
sees fit.

Already covered elsewhere in this repository and therefore not duplicated
here: G-1111/G-1112 (``web/hexview.js``), G-1113/G-1114/G-1115
(``web/tools.js``) and the shared form validation in ``web/forms.js``.

Limits are hard caps.  Anything larger is rejected with ``ValidationError`` or
``PayloadTooLargeError``; truncated diff/list results always carry a
``truncated`` flag instead of silently dropping information.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any, Mapping, Sequence

from .errors import PayloadTooLargeError, ValidationError
from .validation import bounded_int, clean_text, safe_reference

VERSION = 1

MAX_COMPARE_BYTES = 8 * 1024 * 1024
MAX_BLOCK_BYTES = 4096
MAX_TEXT_CHARS = 20_000
MAX_DIFF_LINES = 2_000
MAX_DIFF_HUNKS = 500
MAX_CONTEXT = 50
MAX_BOOKMARKS = 500
MAX_RECENT = 200
MAX_HISTORY = 200
MAX_TABS = 2
MAX_LAYOUTS = 50
MAX_PANELS = 40
MAX_CASE_ITEMS = 2_000
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_JSON_DIFFS = 1_000
MAX_NOTE_CHARS = 20_000
MAX_MD_BLOCKS = 500
MAX_STATE_BYTES = 20_000

_ENCODINGS = frozenset({"utf-8", "ascii", "latin-1", "cp1252"})
_SIDES = ("left", "right", "bottom", "center")
_KINDS = ("evidence", "source", "result")
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
_LIST_ITEM = re.compile(r"^\s*([-*+]|\d+\.)\s+(.*)$")
_INLINE_CODE = re.compile(r"`([^`\n]+)`")
_LINK = re.compile(r"\[([^\]\n]*)\]\(([^)\n]+)\)")
_BOLD = re.compile(r"\*\*([^*\n]+)\*\*")
_ITALIC = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)|(?<!_)_([^_\n]+)_(?!_)")
_RAW_HTML = re.compile(r"</?[A-Za-z][^>]*>")


# ---------------------------------------------------------------------------
# Shared primitives
# ---------------------------------------------------------------------------


def utc_now() -> str:
    """Current UTC time as a stable ISO-8601 string (usable as a default)."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value: Any, field: str, *, limit: int, required: bool = False) -> str:
    result = clean_text(value, field, max_length=limit, required=required)
    _reject_personal(result, field)
    return result


def _token(value: Any, field: str, *, limit: int = 200) -> str:
    text = clean_text(value, field, max_length=limit, required=True)
    if not _TOKEN.fullmatch(text):
        raise ValidationError(f"{field} must use letters, digits, '.', '_', ':', '/' or '-'")
    return text


def _reject_personal(value: str, field: str) -> None:
    """Keep operator-authored metadata free of e-mails and CPF-like numbers."""
    if _EMAIL.search(value) or _CPF.search(value):
        raise ValidationError(f"{field} must not contain e-mail or CPF-like data")


def _timestamp(value: Any, field: str) -> str:
    text = clean_text(value, field, max_length=64, required=True)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValidationError(f"{field} must include a UTC offset")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _time(value: Any, field: str) -> str:
    return utc_now() if value is None else _timestamp(value, field)


def _digest(value: Any, field: str) -> str:
    text = clean_text(value, field, max_length=64)
    if not text:
        return ""
    if not _HEX64.fullmatch(text):
        raise ValidationError(f"{field} must be a SHA-256 hex digest")
    return text.lower()


def _offset(value: Any, field: str, *, maximum: int = 2**63 - 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        raise ValidationError(f"{field} must be a non-negative integer")
    return value


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{label} must be an object")
    return dict(value)


def _sequence(value: Any, label: str) -> list[Any]:
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{label} must be a list")
    return list(value)


def _dumps(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _loads(raw: str | bytes | bytearray) -> dict[str, Any]:
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("payload must be UTF-8 JSON") from exc
    if not isinstance(raw, str):
        raise ValidationError("payload must be a JSON string")
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ValidationError("invalid JSON payload") from exc
    return _mapping(parsed, "payload")


def _bytes(value: Any, field: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise ValidationError(f"{field} must be bytes")


def _hex_preview(data: bytes, limit: int) -> str:
    shown = " ".join(f"{byte:02X}" for byte in data[:limit])
    return shown + (" …" if len(data) > limit else "")


# ---------------------------------------------------------------------------
# G-1101 — side-by-side comparison of two binary artifacts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BinaryHunk:
    """One aligned row of a binary comparison; offsets are absolute bytes."""

    kind: str  # equal, changed, left_only, right_only
    left_offset: int
    right_offset: int
    left_length: int
    right_length: int
    left_preview: str
    right_preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "left_offset": self.left_offset,
            "right_offset": self.right_offset,
            "left_length": self.left_length,
            "right_length": self.right_length,
            "left_preview": self.left_preview,
            "right_preview": self.right_preview,
        }


def compare_binary(
    left: Any,
    right: Any,
    *,
    block_bytes: int = 256,
    preview_bytes: int = 16,
) -> dict[str, Any]:
    """Compare two byte strings in fixed blocks, preserving both alignments.

    Blocks are matched by their SHA-256 digests with ``SequenceMatcher``; a
    changed block is refined by stripping its common leading/trailing bytes, so
    the reported offsets are byte-exact at the block boundaries.  The result is
    a list of side-by-side hunks suitable for two aligned hex panes plus SHA-256
    digests of each complete input.
    """
    left_data, right_data = _bytes(left, "left"), _bytes(right, "right")
    if len(left_data) > MAX_COMPARE_BYTES or len(right_data) > MAX_COMPARE_BYTES:
        raise PayloadTooLargeError(f"binary input exceeds {MAX_COMPARE_BYTES} bytes")
    block_bytes = bounded_int(block_bytes, "block_bytes", 1, MAX_BLOCK_BYTES, 256)
    preview_bytes = bounded_int(preview_bytes, "preview_bytes", 1, 64, 16)

    def blocks(data: bytes) -> list[tuple[bytes, int]]:
        return [
            (hashlib.sha256(data[offset:offset + block_bytes]).digest(), len(data[offset:offset + block_bytes]))
            for offset in range(0, len(data), block_bytes)
        ]

    left_blocks, right_blocks = blocks(left_data), blocks(right_data)
    matcher = SequenceMatcher(None, [item[0] for item in left_blocks], [item[0] for item in right_blocks], autojunk=False)
    hunks: list[BinaryHunk] = []
    counts = {"equal": 0, "changed": 0, "left_only": 0, "right_only": 0}
    truncated = False

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if len(hunks) >= MAX_DIFF_HUNKS:
            truncated = True
            break
        left_start, left_end = i1 * block_bytes, min(i2 * block_bytes, len(left_data))
        right_start, right_end = j1 * block_bytes, min(j2 * block_bytes, len(right_data))
        left_part, right_part = left_data[left_start:left_end], right_data[right_start:right_end]
        if tag == "equal":
            kind, l_offset, r_offset = "equal", left_start, right_start
        elif tag == "replace":
            kind = "changed"
            prefix = 0
            while prefix < min(len(left_part), len(right_part)) and left_part[prefix] == right_part[prefix]:
                prefix += 1
            suffix = 0
            while (suffix < min(len(left_part), len(right_part)) - prefix
                   and left_part[-1 - suffix] == right_part[-1 - suffix]):
                suffix += 1
            l_offset, r_offset = left_start + prefix, right_start + prefix
            left_part = left_part[prefix:len(left_part) - suffix if suffix else len(left_part)]
            right_part = right_part[prefix:len(right_part) - suffix if suffix else len(right_part)]
        elif tag == "delete":
            kind, l_offset, r_offset = "left_only", left_start, right_start
        else:
            kind, l_offset, r_offset = "right_only", left_start, right_start
        counts[kind] += 1
        hunks.append(BinaryHunk(
            kind=kind,
            left_offset=l_offset,
            right_offset=r_offset,
            left_length=len(left_part),
            right_length=len(right_part),
            left_preview=_hex_preview(left_part, preview_bytes),
            right_preview=_hex_preview(right_part, preview_bytes),
        ))

    return {
        "equal": left_data == right_data,
        "left_size": len(left_data),
        "right_size": len(right_data),
        "left_sha256": hashlib.sha256(left_data).hexdigest(),
        "right_sha256": hashlib.sha256(right_data).hexdigest(),
        "block_bytes": block_bytes,
        "hunks": [hunk.to_dict() for hunk in hunks],
        "counts": counts,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# G-1102 — textual differences with line numbers and byte offsets
# ---------------------------------------------------------------------------


def _split_lines(text: str, encoding: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    offset = 0
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        try:
            size = len(line.encode(encoding))
        except UnicodeEncodeError as exc:
            raise ValidationError(f"text cannot be encoded as {encoding}") from exc
        result.append({"number": number, "offset": offset, "text": line.rstrip("\r\n")})
        offset += size
    return result


def diff_text(
    left_text: Any,
    right_text: Any,
    *,
    context: int = 3,
    encoding: str = "utf-8",
) -> dict[str, Any]:
    """Line diff with configurable context and byte offsets per side.

    Arrays of lines are never reordered: an equal line is only paired when it
    really occurs at the corresponding position in both inputs.  ``offset`` is
    the byte position of the line in the chosen single-byte-or-UTF-8 encoding,
    starting at zero.
    """
    # Evidence text is arbitrary: it may contain e-mails, CPFs or any other
    # value.  It is never treated as operator identity metadata.
    for value, field in ((left_text, "left text"), (right_text, "right text")):
        if isinstance(value, str) and len(value) > MAX_TEXT_CHARS:
            raise PayloadTooLargeError(f"{field} exceeds {MAX_TEXT_CHARS} characters")
    left = clean_text(left_text, "left text", max_length=MAX_TEXT_CHARS)
    right = clean_text(right_text, "right text", max_length=MAX_TEXT_CHARS)
    context = bounded_int(context, "context", 0, MAX_CONTEXT, 3)
    if encoding not in _ENCODINGS:
        raise ValidationError(f"encoding must be one of: {', '.join(sorted(_ENCODINGS))}")
    left_lines, right_lines = _split_lines(left, encoding), _split_lines(right, encoding)

    entries: list[tuple[str, dict[str, Any] | None, dict[str, Any] | None]] = []
    matcher = SequenceMatcher(
        None,
        [item["text"] for item in left_lines],
        [item["text"] for item in right_lines],
        autojunk=False,
    )
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for position in range(i2 - i1):
                entries.append(("equal", left_lines[i1 + position], right_lines[j1 + position]))
        else:
            for position in range(i1, i2):
                entries.append(("left", left_lines[position], None))
            for position in range(j1, j2):
                entries.append(("right", None, right_lines[position]))

    groups: list[list[tuple[str, dict[str, Any] | None, dict[str, Any] | None]]] = []
    current: list[tuple[str, dict[str, Any] | None, dict[str, Any] | None]] | None = None
    tail_left = 0
    for index, entry in enumerate(entries):
        if entry[0] == "equal":
            if current is not None:
                if tail_left > 0:
                    current.append(entry)
                    tail_left -= 1
                if tail_left <= 0:
                    groups.append(current)
                    current = None
            continue
        if current is None:
            current = list(entries[max(0, index - context):index])
            tail_left = 0
        current.append(entry)
        tail_left = context
    if current is not None:
        groups.append(current)

    hunks: list[dict[str, Any]] = []
    emitted = 0
    truncated = False
    for group in groups:
        changed = [item for item in group if item[0] != "equal"]
        if not changed:
            continue
        if len(hunks) >= MAX_DIFF_HUNKS or emitted + len(group) > MAX_DIFF_LINES:
            truncated = True
            break
        left_side = [item[1] for item in group if item[1] is not None]
        right_side = [item[2] for item in group if item[2] is not None]
        has_left = any(item[0] == "left" for item in changed)
        has_right = any(item[0] == "right" for item in changed)
        kind = "changed" if has_left and has_right else "left_only" if has_left else "right_only"
        first_left = next((item[1] for item in changed if item[1] is not None), None)
        first_right = next((item[2] for item in changed if item[2] is not None), None)
        left_anchor = first_left or (left_side[0] if left_side else None)
        right_anchor = first_right or (right_side[0] if right_side else None)
        hunks.append({
            "kind": kind,
            "left_offset": left_anchor["offset"] if left_anchor else None,
            "right_offset": right_anchor["offset"] if right_anchor else None,
            "left_start": left_anchor["number"] if left_anchor else None,
            "right_start": right_anchor["number"] if right_anchor else None,
            "left_lines": [item for item in left_side],
            "right_lines": [item for item in right_side],
        })
        emitted += len(group)

    return {
        "encoding": encoding,
        "context": context,
        "left_lines": len(left_lines),
        "right_lines": len(right_lines),
        "hunks": hunks,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# G-1103 / G-1104 — bookmarks and case-scoped collections
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Bookmark:
    """A labelled note anchored to a byte range of one evidence reference."""

    id: str
    case_id: str
    label: str
    note: str
    module: str
    evidence_ref: str
    start_offset: int
    end_offset: int
    digest: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "label": self.label,
            "note": self.note,
            "module": self.module,
            "evidence_ref": self.evidence_ref,
            "start_offset": self.start_offset,
            "end_offset": self.end_offset,
            "digest": self.digest,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, value: Any) -> "Bookmark":
        item = _mapping(value, "bookmark")
        start = _offset(item.get("start_offset"), "start_offset")
        end = _offset(item.get("end_offset"), "end_offset")
        if end < start:
            raise ValidationError("end_offset must not be smaller than start_offset")
        return cls(
            id=_token(item.get("id"), "id"),
            case_id=_token(item.get("case_id"), "case_id"),
            label=_text(item.get("label"), "label", limit=200, required=True),
            note=_text(item.get("note"), "note", limit=4_000),
            module=_token(item.get("module"), "module"),
            evidence_ref=safe_reference(item.get("evidence_ref"), "evidence_ref", required=True),
            start_offset=start,
            end_offset=end,
            digest=_digest(item.get("digest"), "digest"),
            created_at=_timestamp(item.get("created_at"), "created_at"),
        )


def make_bookmark(
    *,
    case_id: Any,
    evidence_ref: Any,
    label: Any,
    note: Any = "",
    module: Any = "evidence",
    start_offset: Any = 0,
    end_offset: Any = 0,
    digest: Any = "",
    at: Any = None,
    identifier: Any = None,
) -> Bookmark:
    """Validate operator input and build one bookmark (no storage involved)."""
    start = _offset(start_offset, "start_offset")
    end = _offset(end_offset, "end_offset")
    if end < start:
        raise ValidationError("end_offset must not be smaller than start_offset")
    return Bookmark(
        id=_token(identifier, "id") if identifier is not None else secrets.token_hex(8),
        case_id=_token(case_id, "case_id"),
        label=_text(label, "label", limit=200, required=True),
        note=_text(note, "note", limit=4_000),
        module=_token(module, "module"),
        evidence_ref=safe_reference(evidence_ref, "evidence_ref", required=True),
        start_offset=start,
        end_offset=end,
        digest=_digest(digest, "digest"),
        created_at=_time(at, "created_at"),
    )


class BookmarkCollection:
    """Bookmarks for exactly one case; imports from other cases are refused."""

    def __init__(self, case_id: Any) -> None:
        self.case_id = _token(case_id, "case_id")
        self._items: dict[str, Bookmark] = {}

    def add(self, bookmark: Bookmark) -> Bookmark:
        if not isinstance(bookmark, Bookmark):
            raise ValidationError("bookmark must be a Bookmark")
        if bookmark.case_id != self.case_id:
            raise ValidationError("bookmark belongs to another case")
        if len(self._items) >= MAX_BOOKMARKS and bookmark.id not in self._items:
            raise PayloadTooLargeError(f"collection exceeds {MAX_BOOKMARKS} bookmarks")
        self._items[bookmark.id] = bookmark
        return bookmark

    def create(self, **kwargs: Any) -> Bookmark:
        """Build and insert a bookmark; ``case_id`` comes from the collection."""
        kwargs.setdefault("case_id", self.case_id)
        return self.add(make_bookmark(**kwargs))

    def get(self, identifier: str) -> Bookmark | None:
        return self._items.get(identifier)

    def remove(self, identifier: str) -> bool:
        return self._items.pop(identifier, None) is not None

    def list(self, *, module: str | None = None, evidence_ref: str | None = None) -> list[dict[str, Any]]:
        items = self._items.values()
        if module is not None:
            items = [item for item in items if item.module == module]
        if evidence_ref is not None:
            items = [item for item in items if item.evidence_ref == evidence_ref]
        return [item.to_dict() for item in sorted(items, key=lambda item: (item.created_at, item.id))]

    def overlapping(self, evidence_ref: str, start: Any, end: Any) -> list[dict[str, Any]]:
        """Bookmarks whose byte range intersects ``[start, end]``."""
        first, last = _offset(start, "start"), _offset(end, "end")
        if last < first:
            raise ValidationError("end must not be smaller than start")
        return [
            item.to_dict() for item in sorted(self._items.values(), key=lambda item: (item.start_offset, item.id))
            if item.evidence_ref == evidence_ref and item.start_offset <= last and item.end_offset >= first
        ]

    def to_json(self) -> str:
        return _dumps({"version": VERSION, "case_id": self.case_id, "bookmarks": [item.to_dict() for item in self._items.values()]})

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> "BookmarkCollection":
        payload = _loads(raw)
        collection = cls(payload.get("case_id"))
        for item in _sequence(payload.get("bookmarks", []), "bookmarks"):
            collection.add(Bookmark.from_dict(item))
        return collection


def merge_bookmark_collections(collections: Sequence[BookmarkCollection]) -> BookmarkCollection:
    """Merge collections only when every one belongs to the same case."""
    if not collections:
        raise ValidationError("at least one collection is required")
    case_id = collections[0].case_id
    merged = BookmarkCollection(case_id)
    for collection in collections:
        if collection.case_id != case_id:
            raise ValidationError("refusing to mix bookmarks from different cases")
        for bookmark in collection._items.values():
            merged.add(bookmark)
    return merged


# ---------------------------------------------------------------------------
# G-1105 — recently examined items, filterable by module
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RecentItem:
    ref: str
    module: str
    label: str
    case_id: str
    examined_at: str
    visits: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "module": self.module,
            "label": self.label,
            "case_id": self.case_id,
            "examined_at": self.examined_at,
            "visits": self.visits,
        }

    @classmethod
    def from_dict(cls, value: Any) -> "RecentItem":
        item = _mapping(value, "recent item")
        visits = bounded_int(item.get("visits", 1), "visits", 1, 10**9, 1)
        return cls(
            ref=safe_reference(item.get("ref"), "ref", required=True),
            module=_token(item.get("module"), "module"),
            label=_text(item.get("label"), "label", limit=200, required=True),
            case_id=_token(item.get("case_id", ""), "case_id") if item.get("case_id") else "",
            examined_at=_timestamp(item.get("examined_at"), "examined_at"),
            visits=visits,
        )


class RecentExaminations:
    """Bounded, deduplicated 'recently examined' list (newest first)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], RecentItem] = {}

    def record(
        self,
        *,
        ref: Any,
        module: Any,
        label: Any,
        case_id: Any = "",
        at: Any = None,
    ) -> RecentItem:
        key = (
            _token(module, "module"),
            safe_reference(ref, "ref", required=True),
        )
        previous = self._items.get(key)
        item = RecentItem(
            ref=key[1],
            module=key[0],
            label=_text(label, "label", limit=200, required=True),
            case_id=_token(case_id, "case_id") if case_id else "",
            examined_at=_time(at, "examined_at"),
            visits=previous.visits + 1 if previous else 1,
        )
        self._items[key] = item
        if len(self._items) > MAX_RECENT:
            oldest = min(self._items.values(), key=lambda value: (value.examined_at, value.ref))
            self._items.pop((oldest.module, oldest.ref), None)
        return item

    def list(self, *, module: str | None = None, case_id: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        count = bounded_int(limit, "limit", 1, MAX_RECENT, 20)
        items = self._items.values()
        if module is not None:
            items = [item for item in items if item.module == module]
        if case_id is not None:
            items = [item for item in items if item.case_id == case_id]
        ordered = sorted(items, key=lambda item: (item.examined_at, item.ref), reverse=True)
        return [item.to_dict() for item in ordered[:count]]

    def clear(self, *, module: str | None = None) -> int:
        if module is None:
            removed, self._items = len(self._items), {}
            return removed
        keys = [key for key in self._items if key[0] == module]
        for key in keys:
            self._items.pop(key)
        return len(keys)

    def to_json(self) -> str:
        return _dumps({"version": VERSION, "items": [item.to_dict() for item in self._items.values()]})

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> "RecentExaminations":
        result = cls()
        for value in _sequence(_loads(raw).get("items", []), "items"):
            item = RecentItem.from_dict(value)
            result._items[(item.module, item.ref)] = item
        return result


# ---------------------------------------------------------------------------
# G-1106 — local navigation history with back/forward cursors
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HistoryEntry:
    kind: str
    ref: str
    label: str
    module: str
    visited_at: str

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "ref": self.ref, "label": self.label, "module": self.module, "visited_at": self.visited_at}

    @classmethod
    def from_dict(cls, value: Any) -> "HistoryEntry":
        item = _mapping(value, "history entry")
        kind = clean_text(item.get("kind"), "kind", max_length=40, required=True)
        if kind not in _KINDS:
            raise ValidationError(f"kind must be one of: {', '.join(_KINDS)}")
        return cls(
            kind=kind,
            ref=safe_reference(item.get("ref"), "ref", required=True),
            label=_text(item.get("label"), "label", limit=200, required=True),
            module=_token(item.get("module"), "module"),
            visited_at=_timestamp(item.get("visited_at"), "visited_at"),
        )


class NavigationHistory:
    """A private browser-like trail over evidence, sources and results."""

    def __init__(self) -> None:
        self._entries: list[HistoryEntry] = []
        self._cursor = -1

    def visit(
        self,
        *,
        kind: Any,
        ref: Any,
        label: Any,
        module: Any = "workspace",
        at: Any = None,
    ) -> HistoryEntry:
        kind_text = clean_text(kind, "kind", max_length=40, required=True)
        if kind_text not in _KINDS:
            raise ValidationError(f"kind must be one of: {', '.join(_KINDS)}")
        entry = HistoryEntry(
            kind=kind_text,
            ref=safe_reference(ref, "ref", required=True),
            label=_text(label, "label", limit=200, required=True),
            module=_token(module, "module"),
            visited_at=_time(at, "visited_at"),
        )
        self._entries = self._entries[:self._cursor + 1]
        self._entries.append(entry)
        self._cursor = len(self._entries) - 1
        if len(self._entries) > MAX_HISTORY:
            self._entries = self._entries[-MAX_HISTORY:]
            self._cursor = len(self._entries) - 1
        return entry

    def current(self) -> dict[str, Any] | None:
        if self._cursor < 0:
            return None
        return self._entries[self._cursor].to_dict()

    def back(self) -> dict[str, Any] | None:
        if self._cursor <= 0:
            return None
        self._cursor -= 1
        return self._entries[self._cursor].to_dict()

    def forward(self) -> dict[str, Any] | None:
        if self._cursor < 0 or self._cursor >= len(self._entries) - 1:
            return None
        self._cursor += 1
        return self._entries[self._cursor].to_dict()

    def entries(self, *, limit: int = 50) -> list[dict[str, Any]]:
        count = bounded_int(limit, "limit", 1, MAX_HISTORY, 50)
        return [entry.to_dict() for entry in self._entries[:count]]

    def state(self) -> dict[str, Any]:
        return {
            "cursor": self._cursor,
            "can_back": self._cursor > 0,
            "can_forward": 0 <= self._cursor < len(self._entries) - 1,
            "current": self.current(),
        }

    def to_json(self) -> str:
        return _dumps({"version": VERSION, "cursor": self._cursor, "entries": [item.to_dict() for item in self._entries]})

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> "NavigationHistory":
        payload = _loads(raw)
        result = cls()
        result._entries = [HistoryEntry.from_dict(item) for item in _sequence(payload.get("entries", []), "entries")]
        cursor = bounded_int(payload.get("cursor", -1), "cursor", -1, len(result._entries) - 1, -1)
        result._cursor = cursor
        return result


# ---------------------------------------------------------------------------
# G-1107 — two independent internal investigation tabs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InvestigationTab:
    id: str
    investigation_id: str
    label: str
    view: str
    filters: dict[str, Any]
    selection: tuple[str, ...]
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "investigation_id": self.investigation_id,
            "label": self.label,
            "view": self.view,
            "filters": dict(self.filters),
            "selection": list(self.selection),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, value: Any) -> "InvestigationTab":
        item = _mapping(value, "tab")
        return cls(
            id=_token(item.get("id"), "id"),
            investigation_id=_token(item.get("investigation_id"), "investigation_id"),
            label=_text(item.get("label"), "label", limit=200),
            view=_token(item.get("view", "overview"), "view"),
            filters=_state_map(item.get("filters", {}), "filters"),
            selection=tuple(_token(entry, "selection") for entry in _sequence(item.get("selection", []), "selection")[:200]),
            created_at=_timestamp(item.get("created_at"), "created_at"),
            updated_at=_timestamp(item.get("updated_at"), "updated_at"),
        )


def _state_map(value: Any, field: str) -> dict[str, Any]:
    result = _mapping(value, field)
    if len(result) > 100 or len(_dumps(result)) > MAX_STATE_BYTES:
        raise PayloadTooLargeError(f"{field} exceeds {MAX_STATE_BYTES} bytes")
    return result


class TabWorkspace:
    """At most two investigation tabs, each with its own view and filters."""

    def __init__(self) -> None:
        self._tabs: dict[str, InvestigationTab] = {}
        self._active: str | None = None

    def open(
        self,
        investigation_id: Any,
        *,
        label: Any = "",
        view: Any = "overview",
        at: Any = None,
    ) -> InvestigationTab:
        identifier = _token(investigation_id, "investigation_id")
        for existing in self._tabs.values():
            if existing.investigation_id == identifier:
                self._active = existing.id
                return existing
        if len(self._tabs) >= MAX_TABS:
            raise ValidationError(f"at most {MAX_TABS} investigation tabs may be open")
        stamp = _time(at, "created_at")
        tab = InvestigationTab(
            id=secrets.token_hex(6),
            investigation_id=identifier,
            label=_text(label, "label", limit=200),
            view=_token(view, "view"),
            filters={},
            selection=(),
            created_at=stamp,
            updated_at=stamp,
        )
        self._tabs[tab.id] = tab
        self._active = tab.id
        return tab

    def get(self, tab_id: str) -> InvestigationTab | None:
        return self._tabs.get(tab_id)

    def switch(self, tab_id: str) -> InvestigationTab:
        if tab_id not in self._tabs:
            raise ValidationError("unknown tab")
        self._active = tab_id
        return self._tabs[tab_id]

    def close(self, tab_id: str) -> bool:
        if self._tabs.pop(tab_id, None) is None:
            return False
        if self._active == tab_id:
            remaining = sorted(self._tabs, key=lambda key: (self._tabs[key].updated_at, key))
            self._active = remaining[-1] if remaining else None
        return True

    def set_state(
        self,
        tab_id: str,
        *,
        view: Any = None,
        filters: Any = None,
        selection: Any = None,
        at: Any = None,
    ) -> InvestigationTab:
        tab = self._tabs.get(tab_id)
        if tab is None:
            raise ValidationError("unknown tab")
        self._tabs[tab_id] = InvestigationTab(
            id=tab.id,
            investigation_id=tab.investigation_id,
            label=tab.label,
            view=_token(view, "view") if view is not None else tab.view,
            filters=_state_map(filters, "filters") if filters is not None else tab.filters,
            selection=tuple(_token(entry, "selection") for entry in _sequence(selection, "selection")[:200]) if selection is not None else tab.selection,
            created_at=tab.created_at,
            updated_at=_time(at, "updated_at"),
        )
        return self._tabs[tab_id]

    def active(self) -> dict[str, Any] | None:
        if self._active is None:
            return None
        return self._tabs[self._active].to_dict()

    def list(self) -> list[dict[str, Any]]:
        return [tab.to_dict() for tab in sorted(self._tabs.values(), key=lambda tab: (tab.created_at, tab.id))]

    def to_json(self) -> str:
        return _dumps({"version": VERSION, "active": self._active, "tabs": [tab.to_dict() for tab in self._tabs.values()]})

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> "TabWorkspace":
        payload = _loads(raw)
        result = cls()
        for value in _sequence(payload.get("tabs", []), "tabs"):
            tab = InvestigationTab.from_dict(value)
            if len(result._tabs) >= MAX_TABS:
                raise PayloadTooLargeError(f"payload exceeds {MAX_TABS} tabs")
            result._tabs[tab.id] = tab
        active = payload.get("active")
        if active is not None:
            if active not in result._tabs:
                raise ValidationError("active tab is not in payload")
            result._active = active
        return result


# ---------------------------------------------------------------------------
# G-1108 — case comparison: shared and exclusive entities/evidence
# ---------------------------------------------------------------------------


def _entity_key(value: Any, label: str) -> str:
    if isinstance(value, str):
        key = value
    elif isinstance(value, Mapping):
        key = value.get("id") or value.get("name") or ""
    else:
        key = ""
    key = clean_text(key, label, max_length=500, required=True)
    return key


def _evidence_key(value: Any, label: str) -> str:
    if isinstance(value, str):
        key = value
    elif isinstance(value, Mapping):
        digest = clean_text(value.get("sha256"), label, max_length=64)
        if digest:
            if not _HEX64.fullmatch(digest):
                raise ValidationError(f"{label} has an invalid sha256")
            key = "sha256:" + digest.lower()
        else:
            key = clean_text(value.get("id") or value.get("path"), label, max_length=1_000, required=True)
    else:
        key = ""
    return key


def compare_cases(case_a: Any, case_b: Any) -> dict[str, Any]:
    """Compare two case snapshots supplied by the caller.

    A snapshot is ``{"id": ..., "name": ..., "entities": [...], "evidence": [...]}``.
    Entities are matched by id/name; evidence by SHA-256 when present, otherwise
    by id/path.  "Exclusive" means only absent from the *other supplied set*,
    never absent from the world or from all other cases.
    """
    a, b = _mapping(case_a, "case_a"), _mapping(case_b, "case_b")
    a_id = _token(a.get("id"), "case_a.id")
    b_id = _token(b.get("id"), "case_b.id")
    if a_id == b_id:
        raise ValidationError("choose two different cases")

    def extract(case: dict[str, Any], key: str, builder: Any) -> set[str]:
        values = _sequence(case.get(key, []), key)
        if len(values) > MAX_CASE_ITEMS:
            raise PayloadTooLargeError(f"{key} exceeds {MAX_CASE_ITEMS} items")
        return {builder(value, key) for value in values}

    a_entities, b_entities = extract(a, "entities", _entity_key), extract(b, "entities", _entity_key)
    a_evidence, b_evidence = extract(a, "evidence", _evidence_key), extract(b, "evidence", _evidence_key)
    return {
        "case_a": a_id,
        "case_b": b_id,
        "shared_entities": sorted(a_entities & b_entities),
        "exclusive_a_entities": sorted(a_entities - b_entities),
        "exclusive_b_entities": sorted(b_entities - a_entities),
        "shared_evidence": sorted(a_evidence & b_evidence),
        "exclusive_a_evidence": sorted(a_evidence - b_evidence),
        "exclusive_b_evidence": sorted(b_evidence - a_evidence),
        "counts": {
            "shared_entities": len(a_entities & b_entities),
            "exclusive_a_entities": len(a_entities - b_entities),
            "exclusive_b_entities": len(b_entities - a_entities),
            "shared_evidence": len(a_evidence & b_evidence),
            "exclusive_a_evidence": len(a_evidence - b_evidence),
            "exclusive_b_evidence": len(b_evidence - a_evidence),
        },
        "note": "Exclusivity is relative to the two supplied snapshots; it is not a claim about other cases.",
    }


# ---------------------------------------------------------------------------
# G-1109 / G-1110 — saved layouts and per-workspace pinned panels
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PanelState:
    name: str
    pinned: bool
    side: str
    order: int
    width: int | None
    height: int | None

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "pinned": self.pinned, "side": self.side, "order": self.order, "width": self.width, "height": self.height}

    @classmethod
    def from_dict(cls, value: Any) -> "PanelState":
        item = _mapping(value, "panel")
        side = clean_text(item.get("side", "left"), "side", max_length=20)
        if side not in _SIDES:
            raise ValidationError(f"side must be one of: {', '.join(_SIDES)}")
        width = item.get("width")
        height = item.get("height")
        return cls(
            name=_token(item.get("name"), "name"),
            pinned=bool(item.get("pinned", False)),
            side=side,
            order=bounded_int(item.get("order", 0), "order", 0, 100, 0),
            width=None if width in (None, "") else bounded_int(width, "width", 120, 2000, 240),
            height=None if height in (None, "") else bounded_int(height, "height", 120, 2000, 240),
        )


def _panels(value: Any) -> tuple[PanelState, ...]:
    items = _sequence(value, "panels")
    if len(items) > MAX_PANELS:
        raise PayloadTooLargeError(f"panels exceeds {MAX_PANELS} items")
    result = tuple(PanelState.from_dict(item) for item in items)
    names = [panel.name for panel in result]
    if len(set(names)) != len(names):
        raise ValidationError("panel names must be unique")
    return result


@dataclass(frozen=True)
class SavedLayout:
    name: str
    task: str
    panels: tuple[PanelState, ...]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "task": self.task,
            "panels": [panel.to_dict() for panel in self.panels],
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, value: Any) -> "SavedLayout":
        item = _mapping(value, "layout")
        return cls(
            name=_text(item.get("name"), "name", limit=200, required=True),
            task=_text(item.get("task"), "task", limit=200, required=True),
            panels=_panels(item.get("panels", [])),
            created_at=_timestamp(item.get("created_at"), "created_at"),
        )


class LayoutLibrary:
    """Named panel layouts, indexed by analysis task."""

    def __init__(self) -> None:
        self._items: dict[str, SavedLayout] = {}

    def save(self, *, name: Any, task: Any, panels: Any, at: Any = None) -> SavedLayout:
        key = _text(name, "name", limit=200, required=True)
        if len(self._items) >= MAX_LAYOUTS and key not in self._items:
            raise PayloadTooLargeError(f"library exceeds {MAX_LAYOUTS} layouts")
        layout = SavedLayout(
            name=key,
            task=_text(task, "task", limit=200, required=True),
            panels=_panels(panels),
            created_at=_time(at, "created_at"),
        )
        self._items[key] = layout
        return layout

    def get(self, name: str) -> SavedLayout | None:
        return self._items.get(name)

    def list(self, *, task: str | None = None) -> list[dict[str, Any]]:
        items = self._items.values()
        if task is not None:
            items = [item for item in items if item.task == task]
        return [item.to_dict() for item in sorted(items, key=lambda item: (item.task, item.name))]

    def delete(self, name: str) -> bool:
        return self._items.pop(name, None) is not None

    def to_json(self) -> str:
        return _dumps({"version": VERSION, "layouts": [item.to_dict() for item in self._items.values()]})

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> "LayoutLibrary":
        result = cls()
        for value in _sequence(_loads(raw).get("layouts", []), "layouts"):
            layout = SavedLayout.from_dict(value)
            result._items[layout.name] = layout
        return result


class WorkspacePanels:
    """Pinned/moved panels kept per workspace and restorable from a layout."""

    def __init__(self) -> None:
        self._workspaces: dict[str, dict[str, PanelState]] = {}

    def _workspace(self, workspace_id: Any) -> dict[str, PanelState]:
        key = _token(workspace_id, "workspace_id")
        if key not in self._workspaces:
            if len(self._workspaces) >= MAX_LAYOUTS:
                raise PayloadTooLargeError(f"exceeds {MAX_LAYOUTS} workspaces")
            self._workspaces[key] = {}
        return self._workspaces[key]

    def pin(self, workspace_id: Any, panel: Any, *, pinned: bool = True) -> dict[str, Any]:
        panels = self._workspace(workspace_id)
        name = _token(panel, "panel")
        previous = panels.get(name, PanelState(name=name, pinned=False, side="left", order=0, width=None, height=None))
        panels[name] = PanelState(name, bool(pinned), previous.side, previous.order, previous.width, previous.height)
        return panels[name].to_dict()

    def move(
        self,
        workspace_id: Any,
        panel: Any,
        *,
        side: Any = None,
        order: Any = None,
        width: Any = None,
        height: Any = None,
    ) -> dict[str, Any]:
        panels = self._workspace(workspace_id)
        name = _token(panel, "panel")
        previous = panels.get(name, PanelState(name=name, pinned=False, side="left", order=0, width=None, height=None))
        next_side = clean_text(side, "side", max_length=20) if side is not None else previous.side
        if next_side not in _SIDES:
            raise ValidationError(f"side must be one of: {', '.join(_SIDES)}")
        panels[name] = PanelState(
            name=name,
            pinned=previous.pinned,
            side=next_side,
            order=bounded_int(order, "order", 0, 100, previous.order) if order is not None else previous.order,
            width=bounded_int(width, "width", 120, 2000, previous.width or 240) if width is not None else previous.width,
            height=bounded_int(height, "height", 120, 2000, previous.height or 240) if height is not None else previous.height,
        )
        return panels[name].to_dict()

    def restore(self, workspace_id: Any, library: LayoutLibrary, layout_name: str) -> list[dict[str, Any]]:
        layout = library.get(layout_name)
        if layout is None:
            raise ValidationError("unknown layout")
        panels = self._workspace(workspace_id)
        panels.clear()
        for panel in layout.panels:
            panels[panel.name] = panel
        return self.state(workspace_id)

    def state(self, workspace_id: Any) -> list[dict[str, Any]]:
        key = _token(workspace_id, "workspace_id")
        panels = self._workspaces.get(key, {})
        return [panel.to_dict() for panel in sorted(panels.values(), key=lambda panel: (panel.side, panel.order, panel.name))]

    def to_json(self) -> str:
        return _dumps({"version": VERSION, "workspaces": {key: [panel.to_dict() for panel in value.values()] for key, value in self._workspaces.items()}})

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> "WorkspacePanels":
        payload = _loads(raw)
        result = cls()
        for key, values in _mapping(payload.get("workspaces", {}), "workspaces").items():
            panels = result._workspace(key)
            for panel in _sequence(values, "workspaces"):
                state = PanelState.from_dict(panel)
                if state.name in panels:
                    raise ValidationError("duplicate panel in workspace")
                panels[state.name] = state
        return result


# ---------------------------------------------------------------------------
# G-1116 — structural JSON comparison, arrays kept in their original order
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class JsonDifference:
    path: str
    kind: str  # added, removed, value_changed, type_changed, array_length
    left: Any
    right: Any

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "kind": self.kind, "left": self.left, "right": self.right}


def _path(parent: str, key: Any) -> str:
    if isinstance(key, int):
        return f"{parent}[{key}]"
    if not isinstance(key, str):
        return f"{parent}[{json.dumps(key, ensure_ascii=False, default=str)}]"
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", key):
        return f"{parent}.{key}"
    return f"{parent}[{json.dumps(key, ensure_ascii=False)}]"


def _json_value(value: Any) -> Any:
    """Keep previews JSON-safe and deterministic without changing their type."""
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError("JSON input must be serializable and finite") from exc
    return value


def compare_json(left: Any, right: Any) -> dict[str, Any]:
    """Recursive structural diff; arrays are indexed, never sorted.

    Object keys are visited in insertion order (right-only keys afterwards), so
    a reordering of object members is visible in the output order while sets of
    keys are still compared correctly.  A swapped array pair is reported as two
    value changes at their original indexes, not as a silent reorder.
    """
    _json_value(left)
    _json_value(right)
    differences: list[JsonDifference] = []
    nodes = 0
    truncated = False

    def add(path: str, kind: str, a: Any, b: Any) -> None:
        if len(differences) < MAX_JSON_DIFFS:
            differences.append(JsonDifference(path, kind, a, b))
        else:
            flags[0] = True

    flags = [False]

    def walk(a: Any, b: Any, path: str, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
            flags[0] = True
            return
        if type(a) is not type(b):
            add(path, "type_changed", a, b)
            return
        if isinstance(a, dict):
            for key in a:
                if key in b:
                    walk(a[key], b[key], _path(path, key), depth + 1)
                else:
                    add(_path(path, key), "removed", a[key], None)
            for key in b:
                if key not in a:
                    add(_path(path, key), "added", None, b[key])
        elif isinstance(a, list):
            if len(a) != len(b):
                add(path, "array_length", len(a), len(b))
            for index in range(min(len(a), len(b))):
                walk(a[index], b[index], f"{path}[{index}]", depth + 1)
        elif a != b:
            add(path, "value_changed", a, b)

    walk(left, right, "$", 0)
    return {
        "equal": not differences and not flags[0],
        "differences": [item.to_dict() for item in differences],
        "stats": {
            "nodes": nodes,
            "differences": len(differences),
            "depth": MAX_JSON_DEPTH,
        },
        "truncated": flags[0],
    }


# ---------------------------------------------------------------------------
# G-1117 — Markdown notes with a local, dependency-free preview
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MarkdownPreview:
    html: str
    blocks: int
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"html": self.html, "blocks": self.blocks, "warnings": list(self.warnings)}


def _inline(text: str, warnings: list[str]) -> str:
    """Escape first, then support a small inert markup subset via placeholders."""
    store: dict[str, str] = {}

    def stash(piece: str) -> str:
        key = f"\x00{len(store)}\x00"
        store[key] = piece
        return key

    escaped = html.escape(text, quote=True)

    def code(match: re.Match[str]) -> str:
        return stash("<code>" + match.group(1) + "</code>")

    escaped = _INLINE_CODE.sub(code, escaped)

    def emphasis(match: re.Match[str], tag: str) -> str:
        inner = match.group(1) if match.group(1) is not None else match.group(2)
        return stash(f"<{tag}>{inner}</{tag}>")

    escaped = _BOLD.sub(lambda match: emphasis(match, "strong"), escaped)
    escaped = _ITALIC.sub(lambda match: emphasis(match, "em"), escaped)

    def link(match: re.Match[str]) -> str:
        label, url = match.group(1), html.unescape(match.group(2))
        try:
            safe = html.escape(safe_reference(url, "link", max_length=2_000, required=True), quote=True)
        except ValidationError:
            warnings.append("um link com destino não seguro foi exibido como texto")
            return match.group(0)
        return stash(f'<a href="{safe}" rel="noopener noreferrer">{label}</a>')

    escaped = _LINK.sub(link, escaped)
    for key, piece in store.items():
        escaped = escaped.replace(key, piece)
    return escaped


def render_markdown(text: Any) -> MarkdownPreview:
    """Render a small, safe Markdown subset to HTML without external packages.

    Headings, lists, blockquotes, fenced code, horizontal rules, paragraphs,
    inline code, emphasis and http/https/file/note links are supported.  Raw
    HTML is escaped and shown as text; images, scripts and data/javascript URLs
    are never emitted.  No file is read and no network request is made.
    """
    if not isinstance(text, str):
        raise ValidationError("note must be a string")
    if len(text) > MAX_NOTE_CHARS:
        raise PayloadTooLargeError(f"note exceeds {MAX_NOTE_CHARS} characters")
    warnings: list[str] = []
    if _RAW_HTML.search(text):
        warnings.append("HTML bruto foi exibido como texto")
    lines = text.splitlines()
    blocks: list[str] = []
    index = 0
    while index < len(lines):
        if len(blocks) >= MAX_MD_BLOCKS:
            warnings.append(f"prévia limitada a {MAX_MD_BLOCKS} blocos")
            break
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            index += 1
            continue
        if line.lstrip().startswith("```"):
            language = clean_text(line.strip()[3:], "language", max_length=40)
            if language and not re.fullmatch(r"[A-Za-z0-9_+-]+", language):
                warnings.append("idioma de bloco de código ignorado")
                language = ""
            body: list[str] = []
            index += 1
            while index < len(lines) and not lines[index].lstrip().startswith("```"):
                body.append(lines[index])
                index += 1
            index += 1
            class_attr = f' class="language-{html.escape(language, quote=True)}"' if language else ""
            blocks.append("<pre><code" + class_attr + ">" + html.escape("\n".join(body), quote=True) + "</code></pre>")
            continue
        heading = _HEADING.match(line)
        if heading:
            level = len(heading.group(1))
            blocks.append(f"<h{level}>{_inline(heading.group(2), warnings)}</h{level}>")
            index += 1
            continue
        if re.fullmatch(r"-{3,}|\*{3,}|_{3,}", stripped):
            blocks.append("<hr>")
            index += 1
            continue
        if line.startswith(">"):
            quoted: list[str] = []
            while index < len(lines) and lines[index].startswith(">"):
                quoted.append(lines[index].lstrip(">").strip())
                index += 1
            blocks.append("<blockquote><p>" + _inline(" ".join(quoted), warnings) + "</p></blockquote>")
            continue
        item = _LIST_ITEM.match(line)
        if item:
            ordered = item.group(1)[0].isdigit()
            items: list[str] = []
            while index < len(lines):
                match = _LIST_ITEM.match(lines[index])
                if not match or match.group(1)[0].isdigit() != ordered:
                    break
                items.append("<li>" + _inline(match.group(2), warnings) + "</li>")
                index += 1
            tag = "ol" if ordered else "ul"
            blocks.append(f"<{tag}>" + "".join(items) + f"</{tag}>")
            continue
        paragraph: list[str] = []
        while index < len(lines):
            candidate = lines[index]
            if (not candidate.strip() or candidate.lstrip().startswith("```")
                    or _HEADING.match(candidate) or _LIST_ITEM.match(candidate)
                    or candidate.startswith(">") or re.fullmatch(r"-{3,}|\*{3,}|_{3,}", candidate.strip())):
                break
            paragraph.append(candidate.strip())
            index += 1
        if paragraph:
            blocks.append("<p>" + "<br>".join(_inline(part, warnings) for part in paragraph) + "</p>")

    return MarkdownPreview(html="\n".join(blocks), blocks=len(blocks), warnings=tuple(warnings))


@dataclass(frozen=True)
class MarkdownNote:
    """An operator-authored note; the preview is generated locally on demand."""

    body: str
    updated_at: str

    def preview(self) -> MarkdownPreview:
        return render_markdown(self.body)

    def to_dict(self) -> dict[str, Any]:
        return {"body": self.body, "updated_at": self.updated_at, "preview": self.preview().to_dict()}

    @classmethod
    def from_dict(cls, value: Any) -> "MarkdownNote":
        item = _mapping(value, "note")
        body = clean_text(item.get("body"), "body", max_length=MAX_NOTE_CHARS)
        return cls(body=body, updated_at=_time(item.get("updated_at"), "updated_at"))


__all__ = [
    "VERSION",
    "BinaryHunk",
    "Bookmark",
    "BookmarkCollection",
    "HistoryEntry",
    "InvestigationTab",
    "JsonDifference",
    "LayoutLibrary",
    "MarkdownNote",
    "MarkdownPreview",
    "NavigationHistory",
    "PanelState",
    "RecentExaminations",
    "RecentItem",
    "SavedLayout",
    "TabWorkspace",
    "WorkspacePanels",
    "compare_binary",
    "compare_cases",
    "compare_json",
    "diff_text",
    "make_bookmark",
    "merge_bookmark_collections",
    "render_markdown",
    "utc_now",
]
