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

Unified offline implementations from:
- w3_23b
Headless operator workbench: analysis productivity primitives.

Covers catalog area 23, range G-1118..G-1133, at the *logic* layer:

* G-1118 - analysis snippets with variables and required fields
* G-1119 - report templates keyed by technical exam type
* G-1120 - resizable result panes with saved dimensions
* G-1121 - focus mode that hides secondary navigation without losing context
* G-1127 - font scale independent from interface density
* G-1128 - operator-configurable result columns
* G-1129 - filters and sorts saved per table/artifact type
* G-1130 - comparison of active filters across two screens
* G-1131 - multi-row selection with common-field summary
* G-1132 - cell copy with configurable format and source indication
* G-1133 - table export restricted to visible columns

The ideas G-1122..G-1126 and G-1134 are already implemented in the frontend
(``web/app.js``, ``web/keyboard.js``, ``web/a11y.js``/``a11y.css``,
``web/print.css``) and are deliberately not duplicated here.

This module is a pure, offline, standard-library-only layer. It opens no
network connection, starts no process, imports no application module, reads no
case database and contains no personal data. Persistence is an explicit JSON
file chosen by the caller; nothing is written implicitly. It does not render
UI, define colors or change any public API: callers may use the returned
values to drive an interface, but the module itself is inert data processing.

Non-goals: evaluating operator-supplied expressions (snippet variables are
substituted as text, never executed), inferring identities, contacting
services, rewriting the existing frontend, and drawing or styling controls.
- w3_23c
Bancada local do operador: visualizadores, auxílios e recuperação de layout.

Este módulo concentra o que é possível fazer **sem tocar na interface web**:
descrições JSON-serializáveis (speeds) que uma view pode consumir, funções de
conversão e pequenos geradores de SVG em Python puro. Ele não abre rede, não
lê arquivos, não escreve banco, não inicia processos e não guarda estado global.

Cobertura do catálogo (área 23): G-1135 a G-1148 e G-1150. G-1149 já está
implementado em ``web/a11y.js`` e portanto não é repetido aqui.

Não-objetivos explícitos: reconhecimento facial, identificação de pessoas,
análise de relações entre pessoas, geocodificação, download de tiles,
tradução automática de conteúdo e envio de dados para fora da máquina.
Comparações de imagem são diferenças numéricas de pixels; nunca tentam
reconhecer rostos. Coordenadas são convertidas com fórmulas locais, sem
consultas a serviços externos."""

from __future__ import annotations

import copy
import csv
import hashlib
import html
import json
import math
import os
import re
import secrets
import tempfile

from .errors import PayloadTooLargeError, ValidationError
from .validation import bounded_int, clean_text, safe_reference
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from difflib import SequenceMatcher
from html import escape
from io import StringIO
from pathlib import Path
from typing import Any, Mapping, Sequence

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
    """(G-1101) One aligned row of a binary comparison; offsets are absolute bytes."""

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
    """(G-1101) Compare two byte strings in fixed blocks, preserving both alignments.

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
    """(G-1102) Line diff with configurable context and byte offsets per side.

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
    """(G-1103) A labelled note anchored to a byte range of one evidence reference."""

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
    """(G-1103) Validate operator input and build one bookmark (no storage involved)."""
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
    """(G-1103/G-1104) Bookmarks for exactly one case; imports from other cases are refused."""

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
    """(G-1104) Merge collections only when every one belongs to the same case."""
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
    """(G-1105) One bounded, deduplicated 'recently examined' entry."""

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
    """(G-1105) Bounded, deduplicated 'recently examined' list (newest first)."""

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
        values = _sequence(_loads(raw).get("items", []), "items")
        if len(values) > MAX_RECENT:
            raise PayloadTooLargeError(f"payload exceeds {MAX_RECENT} recent items")
        for value in values:
            item = RecentItem.from_dict(value)
            result._items[(item.module, item.ref)] = item
        return result



# ---------------------------------------------------------------------------
# G-1106 — local navigation history with back/forward cursors
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HistoryEntry:
    """(G-1106) One local navigation-history entry (evidence, source or result)."""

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
    """(G-1106) A private browser-like trail over evidence, sources and results."""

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
        values = _sequence(payload.get("entries", []), "entries")
        if len(values) > MAX_HISTORY:
            raise PayloadTooLargeError(f"payload exceeds {MAX_HISTORY} history entries")
        result._entries = [HistoryEntry.from_dict(item) for item in values]
        cursor = bounded_int(payload.get("cursor", -1), "cursor", -1, len(result._entries) - 1, -1)
        result._cursor = cursor
        return result



# ---------------------------------------------------------------------------
# G-1107 — two independent internal investigation tabs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InvestigationTab:
    """(G-1107) One independent investigation tab with its own view and state."""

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
    """(G-1107) At most two investigation tabs, each with its own view and filters."""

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
            if any(existing.investigation_id == tab.investigation_id for existing in result._tabs.values()):
                raise ValidationError("payload contains duplicate investigations")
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
    """(G-1108) Compare two case snapshots supplied by the caller.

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
    """(G-1109/G-1110) Position, side and dimensions of one workbench panel."""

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
    """(G-1109) A saved, task-indexed layout of panel positions."""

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
    """(G-1109) Named panel layouts, indexed by analysis task."""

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
        values = _sequence(_loads(raw).get("layouts", []), "layouts")
        if len(values) > MAX_LAYOUTS:
            raise PayloadTooLargeError(f"payload exceeds {MAX_LAYOUTS} layouts")
        for value in values:
            layout = SavedLayout.from_dict(value)
            result._items[layout.name] = layout
        return result

class WorkspacePanels:
    """(G-1110) Pinned/moved panels kept per workspace and restorable from a layout."""

    def __init__(self) -> None:
        self._workspaces: dict[str, dict[str, PanelState]] = {}

    def _workspace(self, workspace_id: Any) -> dict[str, PanelState]:
        key = _token(workspace_id, "workspace_id")
        if key not in self._workspaces:
            if len(self._workspaces) >= MAX_LAYOUTS:
                raise PayloadTooLargeError(f"exceeds {MAX_LAYOUTS} workspaces")
            self._workspaces[key] = {}
        return self._workspaces[key]

    @staticmethod
    def _check_panel_capacity(panels: dict[str, PanelState], name: str) -> None:
        if name not in panels and len(panels) >= MAX_PANELS:
            raise PayloadTooLargeError(f"workspace exceeds {MAX_PANELS} panels")

    def pin(self, workspace_id: Any, panel: Any, *, pinned: bool = True) -> dict[str, Any]:
        panels = self._workspace(workspace_id)
        name = _token(panel, "panel")
        self._check_panel_capacity(panels, name)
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
        self._check_panel_capacity(panels, name)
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
            payload_panels = _sequence(values, "workspaces")
            if len(payload_panels) > MAX_PANELS:
                raise PayloadTooLargeError(f"payload exceeds {MAX_PANELS} panels")
            for panel in payload_panels:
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
    """(G-1116) One ordered structural difference between two JSON values."""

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
    """(G-1116) Recursive structural diff; arrays are indexed, never sorted.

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
    """(G-1117) Inert HTML preview generated locally from a Markdown note."""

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

    # G-1117: NUL bytes are the internal placeholder delimiter.  html.escape
    # leaves them untouched, so user text containing the same marker would be
    # replaced by a stashed fragment and duplicate content.  Fold them first.
    escaped = html.escape(text, quote=True).replace("\x00", "\ufffd")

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
    """(G-1117) Render a small, safe Markdown subset to HTML without external packages.

    Headings, lists, blockquotes, fenced code, horizontal rules, paragraphs,
    inline code, emphasis and http/https/file/note links are supported.  Raw
    HTML is escaped and shown as text; images, scripts and data/javascript URLs
    are never emitted.  Control characters are rejected so an operator cannot
    forge the internal placeholders used for safe inline markup.  No file is
    read and no network request is made.
    """
    if not isinstance(text, str):
        raise ValidationError("note must be a string")
    if len(text) > MAX_NOTE_CHARS:
        raise PayloadTooLargeError(f"note exceeds {MAX_NOTE_CHARS} characters")
    note = clean_text(text, "note", max_length=MAX_NOTE_CHARS)
    warnings: list[str] = []
    if _RAW_HTML.search(note):
        warnings.append("HTML bruto foi exibido como texto")
    lines = note.splitlines()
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
    """(G-1117) An operator-authored note; the preview is generated locally on demand."""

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

VERSION__w3_23b = "1.0.0"

STATE_VERSION = 1

MAX_TEXT = 20_000

MAX_CELL = 4_000

MAX_LABEL = 200

MAX_ROWS = 5_000

MAX_COLUMNS = 100

MAX_FILE_BYTES = 1_000_000

MIN_PANE_SHARE = 50  # 50 thousandths = 5% of the available width

FONT_SCALES = (85, 100, 115, 130, 150)

DENSITIES = ("comfortable", "compact")

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_VARIABLE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")

_FILTER_OPS = (
    "eq", "ne", "contains", "startswith", "endswith", "gt", "gte", "lt", "lte", "in",
)

_ROLES = ("navigation", "content", "context", "status")

_COPY_FORMATS = ("raw", "json", "tsv", "quoted", "markdown")



# ---------------------------------------------------------------------------
# Small shared primitives (validation, canonical digests, local JSON files)
# ---------------------------------------------------------------------------

def _text__w3_23b(value: Any, label: str, *, limit: int = MAX_TEXT, required: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = _CONTROL.sub(" ", value).strip()
    if required and not result:
        raise ValueError(f"{label} is required")
    if len(result) > limit:
        raise ValueError(f"{label} exceeds {limit} characters")
    return result

def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = value.strip()
    if not _ID.fullmatch(result):
        raise ValueError(f"{label} must be a short identifier (letters, digits, . _ -)")
    return result

def _canonical(payload: Any) -> str:
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
    )

def _digest__w3_23b(payload: Any) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()

def _as_text(value: Any) -> str:
    """Render a scalar as inert text; containers become canonical JSON."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return _canonical(value)

def _integer(value: Any, label: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}")
    return value

def _tuple_of(value: Any, label: str, convert: Any) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise TypeError(f"{label} must be a sequence")
    return tuple(convert(item) for item in value)

def _write_state(path: str | Path, kind: str, body: dict[str, Any]) -> None:
    """Atomically write a versioned, digest-sealed local JSON state file."""
    target = Path(path)
    if target.is_dir():
        raise ValueError("state path must name a file")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {"version": STATE_VERSION, "kind": kind, **body}
    payload["digest"] = _digest__w3_23b(payload)
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    handle_fd, temporary = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def _read_state(path: str | Path, kind: str) -> dict[str, Any] | None:
    """Read a state file; corrupt/foreign/oversized files are treated as absent."""
    target = Path(path)
    try:
        if not target.is_file() or target.stat().st_size > MAX_FILE_BYTES:
            return None
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("version") != STATE_VERSION or payload.get("kind") != kind:
        return None
    unsigned = {key: value for key, value in payload.items() if key != "digest"}
    if _digest__w3_23b(unsigned) != payload.get("digest"):
        return None
    return payload



# ---------------------------------------------------------------------------
# G-1118 - analysis snippets with variables and required fields
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SnippetVariable:
    """One declared ``{{name}}`` placeholder of an analysis snippet."""

    name: str
    label: str = ""
    required: bool = True
    default: str = ""
    allowed: tuple[str, ...] = ()
    max_chars: int = MAX_CELL

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _identifier(self.name, "variable name"))
        label = _text__w3_23b(self.label, "label", limit=MAX_LABEL) or self.name
        object.__setattr__(self, "label", label)
        if not isinstance(self.required, bool):
            raise TypeError("required must be a boolean")
        limit = _integer(self.max_chars, "max_chars", minimum=1, maximum=MAX_TEXT)
        object.__setattr__(self, "max_chars", limit)
        default = _text__w3_23b(self.default, "default", limit=limit)
        if self.required and default:
            raise ValueError("a required variable cannot have a default value")
        object.__setattr__(self, "default", default)
        allowed = _tuple_of(self.allowed, "allowed", lambda item: _text__w3_23b(item, "allowed value", limit=limit, required=True))
        if len(set(allowed)) != len(allowed):
            raise ValueError("allowed values must be unique")
        object.__setattr__(self, "allowed", allowed)
        if allowed and default and default not in allowed:
            raise ValueError("default must be one of the allowed values")

@dataclass(frozen=True)
class AnalysisSnippet:
    """Inert text template; ``{{name}}`` placeholders are declared variables."""

    id: str
    title: str
    body: str
    variables: tuple[SnippetVariable, ...] = ()
    exam_types: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "snippet id"))
        object.__setattr__(self, "title", _text__w3_23b(self.title, "title", limit=MAX_LABEL, required=True))
        object.__setattr__(self, "body", _text__w3_23b(self.body, "body", required=True))
        variables = _tuple_of(self.variables, "variables", lambda item: item)
        if any(not isinstance(item, SnippetVariable) for item in variables):
            raise TypeError("variables must contain SnippetVariable instances")
        names = [variable.name for variable in variables]
        if len(set(names)) != len(names):
            raise ValueError("variable names must be unique")
        object.__setattr__(self, "variables", variables)
        exam_types = _tuple_of(self.exam_types, "exam_types", lambda item: _identifier(item, "exam type"))
        object.__setattr__(self, "exam_types", tuple(dict.fromkeys(exam_types)))

def snippet_placeholders(snippet: AnalysisSnippet) -> tuple[str, ...]:
    """Return placeholder names in order of first appearance."""
    return tuple(dict.fromkeys(_VARIABLE.findall(snippet.body)))

def validate_snippet(snippet: AnalysisSnippet) -> tuple[str, ...]:
    """Report cross-reference problems that construction alone cannot see."""
    if not isinstance(snippet, AnalysisSnippet):
        raise TypeError("snippet must be an AnalysisSnippet")
    issues: list[str] = []
    placeholders = set(snippet_placeholders(snippet))
    declared = {variable.name for variable in snippet.variables}
    for name in sorted(placeholders - declared):
        issues.append(f"undeclared variable: {name}")
    for name in sorted(declared - placeholders):
        issues.append(f"unused variable: {name}")
    for variable in snippet.variables:
        if variable.allowed and variable.default and variable.default not in variable.allowed:
            issues.append(f"invalid default for {variable.name}")
    return tuple(issues)

@dataclass(frozen=True)
class RenderedSnippet:
    snippet_id: str
    text: str
    used: dict[str, str] = field(default_factory=dict)
    missing: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()
    digest: str = ""

    def annotated(self) -> str:
        return f"[source: snippet:{self.snippet_id}] {self.text}"

def render_snippet(
    snippet: AnalysisSnippet,
    values: Mapping[str, Any],
    *,
    strict: bool = False,
) -> RenderedSnippet:
    """Substitute declared variables as text; never evaluate their content."""
    if not isinstance(snippet, AnalysisSnippet):
        raise TypeError("snippet must be an AnalysisSnippet")
    if not isinstance(values, Mapping):
        raise TypeError("values must be a mapping")
    declared = {variable.name for variable in snippet.variables}
    unknown = tuple(sorted(str(key) for key in values if key not in declared))
    used: dict[str, str] = {}
    missing: list[str] = []
    for variable in snippet.variables:
        raw = _as_text(values.get(variable.name))
        value = _text__w3_23b(raw, variable.name, limit=variable.max_chars) or variable.default
        if variable.allowed and value and value not in variable.allowed:
            raise ValueError(f"{variable.name} must be one of {', '.join(variable.allowed)}")
        if not value and variable.required:
            missing.append(variable.name)
            continue
        used[variable.name] = value
    if strict and missing:
        raise ValueError("missing required fields: " + ", ".join(missing))
    text = _VARIABLE.sub(lambda match: used.get(match.group(1), match.group(0)), snippet.body)
    return RenderedSnippet(
        snippet_id=snippet.id,
        text=text,
        used=used,
        missing=tuple(missing),
        unknown=unknown,
        digest=_digest__w3_23b({"snippet": snippet.id, "used": used, "text": text}),
    )

class SnippetLibrary:
    """In-memory registry of snippets; no file or network access."""

    def __init__(self, snippets: Sequence[AnalysisSnippet] = ()) -> None:
        self._items: dict[str, AnalysisSnippet] = {}
        for snippet in snippets:
            self.add(snippet)

    def add(self, snippet: AnalysisSnippet) -> None:
        issues = validate_snippet(snippet)
        if issues:
            raise ValueError("; ".join(issues))
        if snippet.id in self._items:
            raise ValueError(f"duplicate snippet id: {snippet.id}")
        self._items[snippet.id] = snippet

    def get(self, snippet_id: str) -> AnalysisSnippet | None:
        return self._items.get(snippet_id)

    def list(self) -> tuple[AnalysisSnippet, ...]:
        return tuple(sorted(self._items.values(), key=lambda item: item.id))

    def for_exam(self, exam_type: str) -> tuple[AnalysisSnippet, ...]:
        wanted = _identifier(exam_type, "exam type")
        return tuple(
            snippet for snippet in self.list()
            if not snippet.exam_types or wanted in snippet.exam_types
        )

    def render(self, snippet_id: str, values: Mapping[str, Any], *, strict: bool = False) -> RenderedSnippet:
        snippet = self.get(snippet_id)
        if snippet is None:
            raise KeyError(f"unknown snippet: {snippet_id}")
        return render_snippet(snippet, values, strict=strict)

    def validate_all(self) -> dict[str, tuple[str, ...]]:
        return {key: validate_snippet(value) for key, value in sorted(self._items.items())}

BUILTIN_SNIPPETS = (
    AnalysisSnippet(
        id="hash-summary",
        title="Resumo de hash",
        body=(
            "Artefato: {{artifact}}\n"
            "SHA-256: {{sha256}}\n"
            "Tamanho: {{size}} bytes\n"
            "Origem: {{source}}"
        ),
        variables=(
            SnippetVariable("artifact", "Artefato"),
            SnippetVariable("sha256", "SHA-256"),
            SnippetVariable("size", "Tamanho"),
            SnippetVariable("source", "Origem"),
        ),
        exam_types=("file-hash", "memory-image", "mobile-backup", "document-metadata"),
    ),
    AnalysisSnippet(
        id="timeline-note",
        title="Nota de intervalo",
        body=(
            "Intervalo: {{window}}\n"
            "Fonte: {{source}}\n"
            "Achado: {{finding}}\n"
            "Limitacao: {{limitation}}"
        ),
        variables=(
            SnippetVariable("window", "Intervalo"),
            SnippetVariable("source", "Fonte"),
            SnippetVariable("finding", "Achado"),
            SnippetVariable("limitation", "Limitação", required=False, default="nao declarada"),
        ),
        exam_types=("windows-event-log", "network-capture"),
    ),
    AnalysisSnippet(
        id="exam-conclusion",
        title="Conclusão de exame",
        body=(
            "Exame {{exam_type}} sobre {{artifact}}.\n"
            "Resultado: {{result}}.\n"
            "Limitacoes: {{limitations}}."
        ),
        variables=(
            SnippetVariable("exam_type", "Tipo de exame"),
            SnippetVariable("artifact", "Artefato"),
            SnippetVariable("result", "Resultado"),
            SnippetVariable("limitations", "Limitações", required=False, default="ver secao propria"),
        ),
    ),
)



# ---------------------------------------------------------------------------
# G-1119 - report templates by technical exam type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReportSectionSpec:
    id: str
    heading: str
    fields: tuple[str, ...] = ()
    snippet_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "section id"))
        object.__setattr__(self, "heading", _text__w3_23b(self.heading, "heading", limit=MAX_LABEL, required=True))
        fields = _tuple_of(self.fields, "fields", lambda item: _identifier(item, "field"))
        if len(set(fields)) != len(fields):
            raise ValueError("section fields must be unique")
        object.__setattr__(self, "fields", fields)
        snippet_id = self.snippet_id
        if snippet_id is not None:
            snippet_id = _identifier(snippet_id, "snippet id")
        object.__setattr__(self, "snippet_id", snippet_id)

@dataclass(frozen=True)
class ExamTemplate:
    id: str
    exam_type: str
    title: str
    sections: tuple[ReportSectionSpec, ...]
    required_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "template id"))
        object.__setattr__(self, "exam_type", _identifier(self.exam_type, "exam type"))
        object.__setattr__(self, "title", _text__w3_23b(self.title, "title", limit=MAX_LABEL, required=True))
        sections = _tuple_of(self.sections, "sections", lambda item: item)
        if not sections:
            raise ValueError("a template needs at least one section")
        if any(not isinstance(item, ReportSectionSpec) for item in sections):
            raise TypeError("sections must contain ReportSectionSpec instances")
        ids = [section.id for section in sections]
        if len(set(ids)) != len(ids):
            raise ValueError("section ids must be unique")
        object.__setattr__(self, "sections", sections)
        required = _tuple_of(self.required_fields, "required_fields", lambda item: _identifier(item, "required field"))
        object.__setattr__(self, "required_fields", tuple(dict.fromkeys(required)))

def validate_template(template: ExamTemplate, snippets: SnippetLibrary | None = None) -> tuple[str, ...]:
    if not isinstance(template, ExamTemplate):
        raise TypeError("template must be an ExamTemplate")
    issues: list[str] = []
    known = {name for section in template.sections for name in section.fields}
    if snippets is not None:
        for section in template.sections:
            if section.snippet_id and snippets.get(section.snippet_id) is None:
                issues.append(f"unknown snippet: {section.snippet_id}")
            if section.snippet_id and snippets.get(section.snippet_id) is not None:
                known.update(variable.name for variable in snippets.get(section.snippet_id).variables)
    for name in template.required_fields:
        if name not in known:
            issues.append(f"required field never rendered: {name}")
    return tuple(issues)

def _inline__w3_23b(value: Any) -> str:
    return _as_text(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()

@dataclass(frozen=True)
class ExamReport:
    template_id: str
    exam_type: str
    title: str
    lines: tuple[str, ...]
    markdown: str
    missing: tuple[str, ...]
    digest: str = ""

def render_exam_report(
    template: ExamTemplate,
    values: Mapping[str, Any],
    *,
    snippets: SnippetLibrary | None = None,
    strict: bool = False,
) -> ExamReport:
    """Render one deterministic Markdown report for a technical exam type."""
    if not isinstance(template, ExamTemplate):
        raise TypeError("template must be an ExamTemplate")
    if not isinstance(values, Mapping):
        raise TypeError("values must be a mapping")
    missing = [
        name for name in template.required_fields
        if not _text__w3_23b(_as_text(values.get(name)), name, limit=MAX_CELL)
    ]
    if strict and missing:
        raise ValueError("missing required fields: " + ", ".join(missing))
    lines: list[str] = [f"# {template.title}", ""]
    for section in template.sections:
        lines.append(f"## {section.heading}")
        for name in section.fields:
            raw = _text__w3_23b(_as_text(values.get(name)), name, limit=MAX_CELL)
            lines.append(f"- {name}: {_inline__w3_23b(raw) if raw else '(not recorded)'}")
        if section.snippet_id and snippets is not None:
            snippet = snippets.get(section.snippet_id)
            if snippet is not None:
                # Snippet values are report text: flatten newlines and escape
                # pipes before substitution so a value cannot add Markdown
                # structure that the section fields already refuse.
                snippet_values = {
                    key: _inline__w3_23b(_as_text(value)) for key, value in values.items()
                }
                rendered = render_snippet(snippet, snippet_values)
                if rendered.text:
                    lines.extend(("", rendered.text))
                for name in rendered.missing:
                    if name not in missing:
                        missing.append(name)
        lines.append("")
    markdown = "\n".join(lines).rstrip() + "\n"
    return ExamReport(
        template_id=template.id,
        exam_type=template.exam_type,
        title=template.title,
        lines=tuple(lines),
        markdown=markdown,
        missing=tuple(missing),
        digest=_digest__w3_23b({"template": template.id, "values": _canonical(values), "markdown": markdown}),
    )

BUILTIN_EXAM_TEMPLATES = (
    ExamTemplate(
        id="exam-file-hash", exam_type="file-hash", title="Exame de hash de arquivo",
        required_fields=("artifact", "sha256"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source", "method")),
            ReportSectionSpec("result", "Resultado", ("sha256", "size")),
            ReportSectionSpec("limits", "Limitações", ("limitations",), "hash-summary"),
        ),
    ),
    ExamTemplate(
        id="exam-windows-event", exam_type="windows-event-log", title="Exame de eventos do Windows",
        required_fields=("source", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("source", "window", "channel")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("limitation",), "timeline-note"),
        ),
    ),
    ExamTemplate(
        id="exam-network-capture", exam_type="network-capture", title="Exame de captura de rede",
        required_fields=("source", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("source", "window", "protocol")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("limitation",), "timeline-note"),
        ),
    ),
    ExamTemplate(
        id="exam-memory-image", exam_type="memory-image", title="Exame de imagem de memória",
        required_fields=("artifact", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source", "method")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("result",), "exam-conclusion"),
        ),
    ),
    ExamTemplate(
        id="exam-mobile-backup", exam_type="mobile-backup", title="Exame de backup móvel",
        required_fields=("artifact", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("result",), "exam-conclusion"),
        ),
    ),
    ExamTemplate(
        id="exam-document-metadata", exam_type="document-metadata", title="Exame de metadados de documento",
        required_fields=("artifact", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("result",), "exam-conclusion"),
        ),
    ),
)

DEFAULT_SNIPPETS = SnippetLibrary(BUILTIN_SNIPPETS)

def list_exam_templates() -> tuple[ExamTemplate, ...]:
    return tuple(sorted(BUILTIN_EXAM_TEMPLATES, key=lambda item: item.exam_type))

def template_for_exam(exam_type: str) -> ExamTemplate | None:
    wanted = _identifier(exam_type, "exam type").casefold()
    for template in BUILTIN_EXAM_TEMPLATES:
        if template.exam_type.casefold() == wanted:
            return template
    return None



# ---------------------------------------------------------------------------
# G-1120 - resizable panes with saved dimensions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PaneSpec:
    id: str
    share: int
    min_share: int = MIN_PANE_SHARE

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "pane id"))
        minimum = _integer(self.min_share, "min_share", minimum=1, maximum=500)
        share = _integer(self.share, "share", minimum=minimum, maximum=1000)
        object.__setattr__(self, "min_share", minimum)
        object.__setattr__(self, "share", share)

def _normalize_shares(shares: Sequence[int], minimums: Sequence[int]) -> list[int]:
    total = sum(shares)
    if total <= 0:
        raise ValueError("pane shares must sum to a positive number")
    if sum(minimums) > 1000:
        raise ValueError("minimum shares exceed the available space")
    result = [max(minimums[index], 1000 * share // total) for index, share in enumerate(shares)]
    difference = 1000 - sum(result)
    while difference > 0:
        candidates = [index for index in range(len(result)) if result[index] > minimums[index]]
        if not candidates:
            break
        index = max(candidates, key=lambda item: (shares[item], -item))
        result[index] += 1
        difference -= 1
    while difference < 0:
        candidates = [index for index in range(len(result)) if result[index] > minimums[index]]
        if not candidates:
            break
        index = max(candidates, key=lambda item: (result[item], shares[item], -item))
        result[index] -= 1
        difference += 1
    return result

@dataclass(frozen=True)
class PaneLayout:
    panes: tuple[PaneSpec, ...]
    gap_px: int = 4

    def __post_init__(self) -> None:
        panes = _tuple_of(self.panes, "panes", lambda item: item)
        if not 2 <= len(panes) <= 8:
            raise ValueError("a pane layout needs between 2 and 8 panes")
        if any(not isinstance(item, PaneSpec) for item in panes):
            raise TypeError("panes must contain PaneSpec instances")
        ids = [pane.id for pane in panes]
        if len(set(ids)) != len(ids):
            raise ValueError("pane ids must be unique")
        gap = _integer(self.gap_px, "gap_px", minimum=0, maximum=64)
        shares = _normalize_shares([pane.share for pane in panes], [pane.min_share for pane in panes])
        panes = tuple(
            PaneSpec(pane.id, share, pane.min_share)
            for pane, share in zip(panes, shares)
        )
        object.__setattr__(self, "panes", panes)
        object.__setattr__(self, "gap_px", gap)

    def as_dict(self) -> dict[str, Any]:
        return {
            "gap_px": self.gap_px,
            "panes": [
                {"id": pane.id, "share": pane.share, "min_share": pane.min_share}
                for pane in self.panes
            ],
        }

def new_pane_layout(
    pane_ids: Sequence[str],
    *,
    shares: Sequence[int] | None = None,
    min_share: int = MIN_PANE_SHARE,
    gap_px: int = 4,
) -> PaneLayout:
    ids = _tuple_of(pane_ids, "pane_ids", lambda item: _identifier(item, "pane id"))
    if not ids:
        raise ValueError("pane_ids cannot be empty")
    values = list(shares) if shares is not None else [1000 // len(ids)] * len(ids)
    if len(values) != len(ids):
        raise ValueError("shares must have the same length as pane_ids")
    return PaneLayout(
        tuple(PaneSpec(identifier, share, min_share) for identifier, share in zip(ids, values)),
        gap_px=gap_px,
    )

def resize_pane(
    layout: PaneLayout,
    pane_id: str,
    share: int,
    *,
    neighbor_id: str | None = None,
) -> PaneLayout:
    """Resize one pane against a neighbor, conserving the 1000-share total."""
    if not isinstance(layout, PaneLayout):
        raise TypeError("layout must be a PaneLayout")
    ids = [pane.id for pane in layout.panes]
    if pane_id not in ids:
        raise KeyError(f"unknown pane: {pane_id}")
    index = ids.index(pane_id)
    if neighbor_id is None:
        neighbor_index = index + 1 if index + 1 < len(ids) else index - 1
    else:
        if neighbor_id not in ids or neighbor_id == pane_id:
            raise ValueError("neighbor_id must name a different existing pane")
        neighbor_index = ids.index(neighbor_id)
    target = layout.panes[index]
    neighbor = layout.panes[neighbor_index]
    upper = 1000 - sum(
        pane.min_share for pane in layout.panes if pane.id not in (target.id, neighbor.id)
    ) - neighbor.min_share
    requested = _integer(share, "share", minimum=0, maximum=10_000)
    desired = min(max(requested, target.min_share), upper)
    new_shares = [pane.share for pane in layout.panes]
    new_shares[index] = desired
    new_shares[neighbor_index] = max(neighbor.min_share, neighbor.share - (desired - target.share))
    return PaneLayout(
        tuple(
            PaneSpec(pane.id, new_shares[position], pane.min_share)
            for position, pane in enumerate(layout.panes)
        ),
        gap_px=layout.gap_px,
    )

def pane_pixels(layout: PaneLayout, total_px: int) -> dict[str, int]:
    """Distribute an available width deterministically, gaps included."""
    if not isinstance(layout, PaneLayout):
        raise TypeError("layout must be a PaneLayout")
    total = _integer(total_px, "total_px", minimum=0, maximum=100_000)
    count = len(layout.panes)
    usable = max(0, total - layout.gap_px * (count - 1))
    pixels = [usable * pane.share // 1000 for pane in layout.panes]
    for index in range(usable - sum(pixels)):
        pixels[index % count] += 1
    return {pane.id: pixels[index] for index, pane in enumerate(layout.panes)}

def save_pane_layout(path: str | Path, layout: PaneLayout) -> None:
    if not isinstance(layout, PaneLayout):
        raise TypeError("layout must be a PaneLayout")
    _write_state(path, "pane-layout", layout.as_dict())

def load_pane_layout(path: str | Path) -> PaneLayout | None:
    payload = _read_state(path, "pane-layout")
    if payload is None:
        return None
    try:
        panes = _tuple_of(payload.get("panes", ()), "panes", lambda item: item)
        specs = tuple(
            PaneSpec(item["id"], item["share"], item["min_share"]) for item in panes
        )
        return PaneLayout(specs, gap_px=payload.get("gap_px", 4))
    except (KeyError, TypeError, ValueError):
        return None



# ---------------------------------------------------------------------------
# G-1121 - focus mode without loss of context
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FocusRegion:
    id: str
    label: str
    role: str = "content"
    essential: bool = False
    parent: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "region id"))
        object.__setattr__(self, "label", _text__w3_23b(self.label, "label", limit=MAX_LABEL, required=True))
        if self.role not in _ROLES:
            raise ValueError(f"role must be one of {', '.join(_ROLES)}")
        if not isinstance(self.essential, bool):
            raise TypeError("essential must be a boolean")
        parent = self.parent
        if parent is not None:
            parent = _identifier(parent, "parent")
        object.__setattr__(self, "parent", parent)

@dataclass(frozen=True)
class FocusPlan:
    active: str
    enabled: bool
    visible: tuple[str, ...]
    hidden: tuple[str, ...]
    context: tuple[str, ...]
    announcement: str

def focus_plan(
    regions: Sequence[FocusRegion],
    active_id: str,
    *,
    enabled: bool = True,
) -> FocusPlan:
    """Hide secondary regions but keep ancestors, status and essential context."""
    items = _tuple_of(regions, "regions", lambda item: item)
    if any(not isinstance(item, FocusRegion) for item in items):
        raise TypeError("regions must contain FocusRegion instances")
    by_id = {item.id: item for item in items}
    if len(by_id) != len(items):
        raise ValueError("region ids must be unique")
    active = _identifier(active_id, "active_id")
    if active not in by_id:
        raise KeyError(f"unknown region: {active}")
    if not isinstance(enabled, bool):
        raise TypeError("enabled must be a boolean")
    if not enabled:
        return FocusPlan(
            active=active, enabled=False,
            visible=tuple(item.id for item in items), hidden=(),
            context=(), announcement="Focus mode off. All regions visible.",
        )
    chain: list[str] = []
    cursor: FocusRegion | None = by_id[active]
    seen: set[str] = set()
    while cursor is not None and cursor.id not in seen:
        seen.add(cursor.id)
        chain.append(cursor.id)
        cursor = by_id.get(cursor.parent) if cursor.parent else None
    chain.reverse()
    chain_set = set(chain)
    visible = [
        item.id for item in items
        if item.id in chain_set or item.essential or item.role in ("context", "status")
    ]
    hidden = tuple(item.id for item in items if item.id not in visible)
    context = tuple(
        dict.fromkeys(
            [by_id[name].label for name in chain if by_id[name].role != "navigation"]
            + [item.label for item in items if item.essential and item.role in ("context", "status")]
        )
    )
    announcement = "Focus mode on. Active: " + by_id[active].label + "."
    if context:
        announcement += " Context kept: " + ", ".join(context) + "."
    return FocusPlan(active=active, enabled=True, visible=tuple(visible), hidden=hidden,
                     context=context, announcement=announcement)



# ---------------------------------------------------------------------------
# G-1127 - font scale independent from interface density
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Typography:
    scale: int
    density: str
    body_px: float
    small_px: float
    mono_px: float
    line_height: float
    spacing_px: int

def resolve_typography(scale: int, density: str, *, base_px: float = 14.0) -> Typography:
    """Scale changes glyph sizes only; density changes spacing only."""
    if isinstance(scale, bool) or scale not in FONT_SCALES:
        raise ValueError(f"scale must be one of {', '.join(str(item) for item in FONT_SCALES)}")
    if density not in DENSITIES:
        raise ValueError(f"density must be one of {', '.join(DENSITIES)}")
    if isinstance(base_px, bool) or not isinstance(base_px, (int, float)):
        raise TypeError("base_px must be a number")
    if not 8 <= base_px <= 32:
        raise ValueError("base_px must be between 8 and 32")
    factor = scale / 100
    return Typography(
        scale=scale,
        density=density,
        body_px=round(base_px * factor, 2),
        small_px=round(base_px * factor * 0.85, 2),
        mono_px=round(base_px * factor * 0.95, 2),
        line_height=1.5,
        spacing_px=8 if density == "comfortable" else 4,
    )

def typography_css(typography: Typography) -> dict[str, str]:
    """Monochrome, unit-only custom properties; no colors and no theme values."""
    if not isinstance(typography, Typography):
        raise TypeError("typography must be a Typography")
    return {
        "--g-font-scale": f"{typography.scale / 100:.2f}",
        "--g-font-body": f"{typography.body_px:g}px",
        "--g-font-small": f"{typography.small_px:g}px",
        "--g-font-mono": f"{typography.mono_px:g}px",
        "--g-line-height": f"{typography.line_height:g}",
        "--g-space-unit": f"{typography.spacing_px}px",
    }

def cycle_font_scale(current: int, direction: int) -> int:
    if isinstance(direction, bool) or not isinstance(direction, int):
        raise TypeError("direction must be -1 or 1")
    if direction not in (-1, 1):
        raise ValueError("direction must be -1 or 1")
    if current not in FONT_SCALES:
        raise ValueError("current scale is not supported")
    index = FONT_SCALES.index(current)
    return FONT_SCALES[max(0, min(len(FONT_SCALES) - 1, index + direction))]

def typography_changes(before: Typography, after: Typography) -> dict[str, Any]:
    font_keys = ("body_px", "small_px", "mono_px")
    return {
        "font_changed": any(getattr(before, key) != getattr(after, key) for key in font_keys),
        "density_changed": before.density != after.density,
        "scale_changed": before.scale != after.scale,
        "spacing_changed": before.spacing_px != after.spacing_px,
    }



# ---------------------------------------------------------------------------
# G-1128 - operator-configurable result columns
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ColumnSpec:
    key: str
    label: str = ""
    visible: bool = True
    width: int = 120
    align: str = "left"
    kind: str = "text"
    source: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "key", _identifier(self.key, "column key"))
        object.__setattr__(self, "label", _text__w3_23b(self.label, "label", limit=MAX_LABEL) or self.key)
        if not isinstance(self.visible, bool):
            raise TypeError("visible must be a boolean")
        object.__setattr__(self, "width", _integer(self.width, "width", minimum=40, maximum=800))
        if self.align not in ("left", "center", "right"):
            raise ValueError("align must be left, center or right")
        if self.kind not in ("text", "number", "hash", "datetime", "bool"):
            raise ValueError("unsupported column kind")
        object.__setattr__(self, "source", _text__w3_23b(self.source, "source", limit=MAX_LABEL))

def configure_columns(
    columns: Sequence[ColumnSpec],
    *,
    show: Sequence[str] = (),
    hide: Sequence[str] = (),
    order: Sequence[str] | None = None,
    widths: Mapping[str, int] | None = None,
) -> tuple[ColumnSpec, ...]:
    """Return a new column configuration; the input is never mutated."""
    items = _tuple_of(columns, "columns", lambda item: item)
    if any(not isinstance(item, ColumnSpec) for item in items):
        raise TypeError("columns must contain ColumnSpec instances")
    if len(items) > MAX_COLUMNS:
        raise ValueError(f"at most {MAX_COLUMNS} columns are supported")
    by_key = {item.key: item for item in items}
    if len(by_key) != len(items):
        raise ValueError("column keys must be unique")
    show_keys = set(_tuple_of(show, "show", lambda item: _identifier(item, "show")))
    hide_keys = set(_tuple_of(hide, "hide", lambda item: _identifier(item, "hide")))
    if show_keys & hide_keys:
        raise ValueError("a column cannot be shown and hidden at once")
    for key in show_keys | hide_keys:
        if key not in by_key:
            raise KeyError(f"unknown column: {key}")
    if order is not None:
        ordered = _tuple_of(order, "order", lambda item: _identifier(item, "order"))
        if set(ordered) != set(by_key) or len(set(ordered)) != len(ordered):
            raise ValueError("order must list every column key exactly once")
    else:
        ordered = tuple(item.key for item in items)
    widths = widths or {}
    result: list[ColumnSpec] = []
    for key in ordered:
        base = by_key[key]
        visible = base.visible or key in show_keys
        if key in hide_keys:
            visible = False
        width = widths.get(key, base.width)
        result.append(
            ColumnSpec(base.key, base.label, visible, width, base.align, base.kind, base.source)
        )
    if not any(column.visible for column in result):
        raise ValueError("at least one column must stay visible")
    return tuple(result)

def _cell_text(value: Any, kind: str = "text") -> str:
    text = _as_text(value)
    text = _CONTROL.sub(" ", text).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if kind == "bool" and isinstance(value, bool):
        text = "true" if value else "false"
    if len(text) > MAX_CELL:
        text = text[: MAX_CELL - 1] + "…"
    return text.strip()

@dataclass(frozen=True)
class ProjectedRows:
    columns: tuple[ColumnSpec, ...]
    rows: tuple[tuple[str, ...], ...]
    row_count: int
    total_rows: int
    truncated: bool

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(column.key for column in self.columns)

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(column.label for column in self.columns)

def project_rows(
    rows: Sequence[Mapping[str, Any]],
    columns: Sequence[ColumnSpec],
    *,
    max_rows: int = MAX_ROWS,
) -> ProjectedRows:
    """Project rows onto the visible columns, in the configured order."""
    items = _tuple_of(columns, "columns", lambda item: item)
    if any(not isinstance(item, ColumnSpec) for item in items):
        raise TypeError("columns must contain ColumnSpec instances")
    limit = _integer(max_rows, "max_rows", minimum=1, maximum=100_000)
    visible = tuple(item for item in items if item.visible)
    if not visible:
        raise ValueError("at least one column must be visible")
    selected = list(rows[:limit])
    projected = tuple(
        tuple(_cell_text(row.get(column.key), column.kind) for column in visible)
        for row in selected
        if isinstance(row, Mapping)
    )
    return ProjectedRows(
        columns=visible, rows=projected, row_count=len(projected),
        total_rows=len(rows), truncated=len(rows) > limit,
    )



# ---------------------------------------------------------------------------
# G-1129 - filters and sorts saved per table/artifact type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Filter:
    field: str
    op: str
    value: str | tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "field", _identifier(self.field, "filter field"))
        if self.op not in _FILTER_OPS:
            raise ValueError(f"op must be one of {', '.join(_FILTER_OPS)}")
        if self.op == "in":
            if isinstance(self.value, str):
                values = tuple(part.strip() for part in self.value.split(",") if part.strip())
            elif isinstance(self.value, (list, tuple)):
                values = tuple(_text__w3_23b(_as_text(item), "filter value", limit=MAX_CELL, required=True) for item in self.value)
            else:
                raise TypeError("in filters need a sequence of values")
            if not values:
                raise ValueError("in filters need at least one value")
            object.__setattr__(self, "value", values)
        else:
            object.__setattr__(self, "value", _text__w3_23b(_as_text(self.value), "filter value", limit=MAX_CELL))

    def token(self) -> str:
        value = self.value if isinstance(self.value, str) else "|".join(self.value)
        return f"{self.field}:{self.op}={value}"

@dataclass(frozen=True)
class SortKey:
    field: str
    direction: str = "asc"

    def __post_init__(self) -> None:
        object.__setattr__(self, "field", _identifier(self.field, "sort field"))
        if self.direction not in ("asc", "desc"):
            raise ValueError("direction must be asc or desc")

    def token(self) -> str:
        return f"{self.field}:{self.direction}"

@dataclass(frozen=True)
class TableQuery:
    table: str
    artifact_type: str
    filters: tuple[Filter, ...] = ()
    sorts: tuple[SortKey, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "table", _identifier(self.table, "table"))
        object.__setattr__(self, "artifact_type", _identifier(self.artifact_type, "artifact_type"))
        filters = _tuple_of(self.filters, "filters", lambda item: item)
        sorts = _tuple_of(self.sorts, "sorts", lambda item: item)
        if any(not isinstance(item, Filter) for item in filters):
            raise TypeError("filters must contain Filter instances")
        if any(not isinstance(item, SortKey) for item in sorts):
            raise TypeError("sorts must contain SortKey instances")
        if len({item.token() for item in filters}) != len(filters):
            raise ValueError("duplicate filters are not allowed")
        if len({item.field for item in sorts}) != len(sorts):
            raise ValueError("a field can only be sorted once")
        object.__setattr__(self, "filters", filters)
        object.__setattr__(self, "sorts", sorts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "table": self.table,
            "artifact_type": self.artifact_type,
            "filters": [
                {"field": item.field, "op": item.op, "value": item.value} for item in self.filters
            ],
            "sorts": [{"field": item.field, "direction": item.direction} for item in self.sorts],
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "TableQuery":
        if not isinstance(payload, Mapping):
            raise TypeError("query payload must be a mapping")
        try:
            return cls(
                payload["table"],
                payload["artifact_type"],
                tuple(Filter(item["field"], item["op"], item["value"]) for item in payload.get("filters", ())),
                tuple(SortKey(item["field"], item.get("direction", "asc")) for item in payload.get("sorts", ())),
            )
        except (KeyError, TypeError) as error:
            raise ValueError("invalid saved query") from error

    def digest(self) -> str:
        return _digest__w3_23b(self.as_dict())

def _numeric(value: str) -> float | None:
    try:
        return float(value)
    except ValueError:
        return None

def matches_filter(cell: Any, filter_: Filter) -> bool:
    raw = _text__w3_23b(_as_text(cell), "cell", limit=MAX_CELL)
    expected = filter_.value
    op = filter_.op
    if op == "eq":
        return raw == expected
    if op == "ne":
        return raw != expected
    if op == "contains":
        return expected.casefold() in raw.casefold()
    if op == "startswith":
        return raw.casefold().startswith(expected.casefold())
    if op == "endswith":
        return raw.casefold().endswith(expected.casefold())
    if op == "in":
        return raw.casefold() in {item.casefold() for item in expected}
    left_number, right_number = _numeric(raw), _numeric(expected)
    if left_number is None or right_number is None:
        left, right = raw.casefold(), expected.casefold()
    else:
        left, right = left_number, right_number
    if op == "gt":
        return left > right
    if op == "gte":
        return left >= right
    if op == "lt":
        return left < right
    return left <= right

def apply_query(
    rows: Sequence[Mapping[str, Any]], query: TableQuery,
) -> tuple[dict[str, Any], ...]:
    """Apply saved filters and stable multi-key sorts without mutating rows."""
    if not isinstance(query, TableQuery):
        raise TypeError("query must be a TableQuery")
    selected = [
        dict(row) for row in rows
        if isinstance(row, Mapping) and all(matches_filter(row.get(item.field), item) for item in query.filters)
    ]
    if query.sorts:
        def present(row: Mapping[str, Any]) -> bool:
            return all(_text__w3_23b(_as_text(row.get(key.field)), key.field, limit=MAX_CELL) for key in query.sorts)

        ordered = [row for row in selected if present(row)]
        trailing = [row for row in selected if not present(row)]
        for key in reversed(query.sorts):
            def sort_value(row: Mapping[str, Any], field: str = key.field) -> tuple[int, float, str]:
                value = _text__w3_23b(_as_text(row.get(field)), field, limit=MAX_CELL)
                number = _numeric(value)
                if number is not None:
                    return (0, number, "")
                return (1, 0.0, value.casefold())

            ordered.sort(key=sort_value, reverse=key.direction == "desc")
        selected = ordered + trailing
    return tuple(selected)

class QueryStore:
    """Local JSON store of one saved query per (table, artifact_type)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        payload = _read_state(self.path, "table-queries")
        self.issues: tuple[str, ...] = ()
        if payload is None and self.path.exists():
            self.issues = ("saved queries were unreadable and were ignored",)
        self._items: dict[tuple[str, str], TableQuery] = {}
        if payload is not None:
            for raw in payload.get("queries", ()):
                try:
                    item = TableQuery.from_dict(raw)
                    self._items[(item.table, item.artifact_type)] = item
                except ValueError:
                    self.issues = (*self.issues, "one saved query was invalid and was ignored")

    def _flush(self) -> None:
        body = {"queries": [item.as_dict() for item in self.list()]}
        _write_state(self.path, "table-queries", body)
        self.issues = ()

    def save(self, query: TableQuery) -> None:
        if not isinstance(query, TableQuery):
            raise TypeError("query must be a TableQuery")
        self._items[(query.table, query.artifact_type)] = query
        self._flush()

    def get(self, table: str, artifact_type: str) -> TableQuery | None:
        return self._items.get((_identifier(table, "table"), _identifier(artifact_type, "artifact_type")))

    def list(self) -> tuple[TableQuery, ...]:
        return tuple(sorted(self._items.values(), key=lambda item: (item.table, item.artifact_type)))

    def remove(self, table: str, artifact_type: str) -> bool:
        key = (_identifier(table, "table"), _identifier(artifact_type, "artifact_type"))
        if key not in self._items:
            return False
        del self._items[key]
        self._flush()
        return True



# ---------------------------------------------------------------------------
# G-1130 - comparison of active filters between two screens
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FilterComparison:
    same_scope: bool
    equivalent: bool
    only_left: tuple[str, ...]
    only_right: tuple[str, ...]
    shared: tuple[str, ...]
    conflicting: tuple[str, ...]
    sorts_only_left: tuple[str, ...]
    sorts_only_right: tuple[str, ...]
    sorts_shared: tuple[str, ...]

    def summary(self) -> tuple[str, ...]:
        lines = [
            "Same table and artifact type" if self.same_scope else "Different table or artifact type",
            "Filters are equivalent" if self.equivalent else "Filters differ",
            f"Only on left: {', '.join(self.only_left) or 'none'}",
            f"Only on right: {', '.join(self.only_right) or 'none'}",
            f"Shared: {', '.join(self.shared) or 'none'}",
            f"Conflicting: {', '.join(self.conflicting) or 'none'}",
            f"Sorts only on left: {', '.join(self.sorts_only_left) or 'none'}",
            f"Sorts only on right: {', '.join(self.sorts_only_right) or 'none'}",
        ]
        return tuple(lines)

def compare_queries(left: TableQuery, right: TableQuery) -> FilterComparison:
    if not isinstance(left, TableQuery) or not isinstance(right, TableQuery):
        raise TypeError("both arguments must be TableQuery instances")
    left_filters = {item.token(): item for item in left.filters}
    right_filters = {item.token(): item for item in right.filters}
    left_sorts = {item.token() for item in left.sorts}
    right_sorts = {item.token() for item in right.sorts}
    left_by_field: dict[str, list[str]] = {}
    right_by_field: dict[str, list[str]] = {}
    for token, item in left_filters.items():
        left_by_field.setdefault(item.field, []).append(token)
    for token, item in right_filters.items():
        right_by_field.setdefault(item.field, []).append(token)
    conflicts: list[str] = []
    for field in sorted(set(left_by_field) & set(right_by_field)):
        left_tokens = sorted(left_by_field[field])
        right_tokens = sorted(right_by_field[field])
        if left_tokens != right_tokens:
            conflicts.append(f"{field}: {' | '.join(left_tokens)} vs {' | '.join(right_tokens)}")
    conflicting = tuple(conflicts)
    return FilterComparison(
        same_scope=(left.table, left.artifact_type) == (right.table, right.artifact_type),
        equivalent=(set(left_filters) == set(right_filters) and left_sorts == right_sorts),
        only_left=tuple(sorted(set(left_filters) - set(right_filters))),
        only_right=tuple(sorted(set(right_filters) - set(left_filters))),
        shared=tuple(sorted(set(left_filters) & set(right_filters))),
        conflicting=conflicting,
        sorts_only_left=tuple(sorted(left_sorts - right_sorts)),
        sorts_only_right=tuple(sorted(right_sorts - left_sorts)),
        sorts_shared=tuple(sorted(left_sorts & right_sorts)),
    )



# ---------------------------------------------------------------------------
# G-1131 - multi-row selection with common-field summary
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SelectionSummary:
    count: int
    ids: tuple[str, ...]
    common: dict[str, str]
    differing: tuple[str, ...]
    missing: tuple[str, ...]
    digest: str = ""

def selection_summary(
    rows: Sequence[Mapping[str, Any]],
    ids: Sequence[Any],
    fields: Sequence[str] | None = None,
    *,
    id_field: str = "id",
    max_rows: int = 500,
    max_fields: int = MAX_COLUMNS,
) -> SelectionSummary:
    """Summarize fields shared by every selected row and fields that differ."""
    limit = _integer(max_rows, "max_rows", minimum=1, maximum=10_000)
    field_limit = _integer(max_fields, "max_fields", minimum=1, maximum=MAX_COLUMNS)
    keys = _tuple_of(ids, "ids", lambda item: _text__w3_23b(_as_text(item), "id", limit=MAX_LABEL, required=True))
    if len(set(keys)) != len(keys):
        raise ValueError("selection ids must be unique")
    if len(keys) > limit:
        raise ValueError(f"at most {limit} rows can be summarized")
    by_id = {
        _text__w3_23b(_as_text(row.get(id_field)), id_field, limit=MAX_LABEL): row
        for row in rows if isinstance(row, Mapping)
    }
    missing_ids = [key for key in keys if key not in by_id]
    if missing_ids:
        raise KeyError("unknown ids: " + ", ".join(missing_ids))
    selected = [by_id[key] for key in keys]
    if fields is None:
        available: set[str] = set()
        for row in selected:
            available.update(str(name) for name in row)
        names = tuple(sorted(name for name in available if name != id_field))[:field_limit]
    else:
        names = _tuple_of(fields, "fields", lambda item: _identifier(item, "field"))[:field_limit]
    common: dict[str, str] = {}
    differing: list[str] = []
    absent: list[str] = []
    for name in names:
        values = [_text__w3_23b(_as_text(row.get(name)), name, limit=MAX_CELL) for row in selected]
        if any(not value for value in values):
            absent.append(name)
        elif len(set(values)) == 1:
            common[name] = values[0]
        else:
            differing.append(name)
    return SelectionSummary(
        count=len(selected), ids=keys, common=common,
        differing=tuple(differing), missing=tuple(absent),
        digest=_digest__w3_23b({"ids": keys, "common": common, "differing": differing, "missing": absent}),
    )



# ---------------------------------------------------------------------------
# G-1132 - cell copy with configurable format and source indication
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ClipboardPayload:
    text: str
    origin: str
    fmt: str
    mime: str = "text/plain"
    truncated: bool = False
    digest: str = ""

    def annotated(self) -> str:
        return f"[source: {self.origin}] {self.text}"

def copy_cell(
    value: Any,
    column: ColumnSpec | str,
    *,
    fmt: str = "raw",
    origin: str = "",
    row_id: str = "",
    max_chars: int = MAX_CELL,
) -> ClipboardPayload:
    """Build an inert clipboard payload; the caller performs any actual copy."""
    if fmt not in _COPY_FORMATS:
        raise ValueError(f"fmt must be one of {', '.join(_COPY_FORMATS)}")
    limit = _integer(max_chars, "max_chars", minimum=1, maximum=MAX_TEXT)
    key = column.key if isinstance(column, ColumnSpec) else _identifier(column, "column")
    label = column.label if isinstance(column, ColumnSpec) else key
    if isinstance(column, ColumnSpec):
        raw = _cell_text(value, column.kind)
    else:
        raw = _cell_text(value)
    if fmt == "json":
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    elif fmt == "tsv":
        original = _CONTROL.sub(" ", _as_text(value))
        text = original.replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
    elif fmt == "quoted":
        text = '"' + raw.replace('"', '""') + '"'
    elif fmt == "markdown":
        text = raw.replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    else:
        text = raw
    text = _CONTROL.sub(" ", text)
    truncated = len(text) > limit
    if truncated:
        text = text[: limit - 1] + "…"
    parts = [
        _text__w3_23b(origin, "origin", limit=MAX_LABEL),
        _text__w3_23b(row_id, "row_id", limit=MAX_LABEL),
        label,
    ]
    provenance = " / ".join(part for part in parts if part) or "(unknown source)"
    return ClipboardPayload(
        text=text, origin=provenance, fmt=fmt, truncated=truncated,
        digest=_digest__w3_23b({"text": text, "origin": provenance, "fmt": fmt}),
    )



# ---------------------------------------------------------------------------
# G-1133 - export only the visible columns of a table
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExportResult:
    text: str
    fmt: str
    columns: tuple[str, ...]
    labels: tuple[str, ...]
    row_count: int
    total_rows: int
    truncated: bool
    digest: str = ""

_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _export_csv_cell(value: object) -> str:
    """Keep a CSV/TSV cell inert when a spreadsheet opens the export."""
    text = str(value)
    return "'" + text if text.lstrip()[:1] in _FORMULA_PREFIXES else text


def _export_truncate(text: str, size_limit: int) -> str:
    """Cut at a complete line boundary so the remaining CSV/TSV stays valid."""
    if len(text) <= size_limit:
        return text
    cut = text[: size_limit - 1]
    boundary = cut.rfind("\n")
    return (cut[: boundary + 1] if boundary >= 0 else cut) + "…"


def export_table(
    rows: Sequence[Mapping[str, Any]],
    columns: Sequence[ColumnSpec],
    *,
    fmt: str = "csv",
    max_rows: int = MAX_ROWS,
    max_chars: int = 2_000_000,
) -> ExportResult:
    """Export visible columns only; hidden data never enters the payload."""
    if fmt not in ("csv", "tsv", "json"):
        raise ValueError("fmt must be csv, tsv or json")
    limit = _integer(max_rows, "max_rows", minimum=1, maximum=100_000)
    size_limit = _integer(max_chars, "max_chars", minimum=100, maximum=20_000_000)
    items = _tuple_of(columns, "columns", lambda item: item)
    if any(not isinstance(item, ColumnSpec) for item in items):
        raise TypeError("columns must contain ColumnSpec instances")
    visible = tuple(item for item in items if item.visible)
    if not visible:
        raise ValueError("at least one column must be visible")
    selected = list(rows[:limit])
    truncated = len(rows) > limit
    if fmt in ("csv", "tsv"):
        buffer = StringIO(newline="")
        writer = csv.writer(
            buffer, delimiter="," if fmt == "csv" else "\t",
            lineterminator="\n", quoting=csv.QUOTE_MINIMAL,
        )
        writer.writerow([_export_csv_cell(column.label) for column in visible])
        for row in selected:
            if isinstance(row, Mapping):
                writer.writerow([
                    _export_csv_cell(_cell_text(row.get(column.key), column.kind))
                    for column in visible
                ])
        text = buffer.getvalue()
    else:
        payload = [
            {
                column.key: _cell_text(row.get(column.key), column.kind)
                for column in visible
            }
            for row in selected if isinstance(row, Mapping)
        ]
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if len(text) > size_limit:
        text = _export_truncate(text, size_limit)
        truncated = True
    columns = tuple(column.key for column in visible)
    row_count = min(len(selected), limit)
    return ExportResult(
        text=text, fmt=fmt,
        columns=columns,
        labels=tuple(column.label for column in visible),
        row_count=row_count, total_rows=len(rows), truncated=truncated,
        digest=_digest__w3_23b({
            "columns": columns, "fmt": fmt, "row_count": row_count,
            "truncated": truncated, "text": text,
        }),
    )

def write_export(result: ExportResult, path: str | Path) -> None:
    """Write a previously built export to a local file, atomically."""
    if not isinstance(result, ExportResult):
        raise TypeError("result must be an ExportResult")
    target = Path(path)
    if target.is_dir():
        raise ValueError("export path must name a file")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    handle_fd, temporary = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(result.text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

MODULE = "operator_workbench"

IDEAS = (
    "G-1135", "G-1136", "G-1137", "G-1138", "G-1139", "G-1140", "G-1141",
    "G-1142", "G-1143", "G-1144", "G-1145", "G-1146", "G-1147", "G-1148",
    "G-1150",
)

MAX_GRID_CELLS = 40_000

MAX_GRID_TICKS = 200

MAX_DIFF_PIXELS = 250_000

MAX_DIFF_CELLS = 2_000

MAX_MAP_LINES = 120

MAX_TIMELINE_EVENTS = 2_000

MAX_MASK_RULES = 50

MAX_MASK_PATTERN = 200

MAX_REPORT_PAGES = 200

MAX_REPORT_CHARS = 2_000_000

MAX_SNAPSHOT_CHARS = 8_192

MASK_CHAR = "•"

_REF_PATTERN = re.compile(r"\[ref:([A-Za-z0-9_.:-]+)\]")

_ISO_Z = re.compile(r"Z$")


# ---------------------------------------------------------------------------
# Validação compartilhada
# ---------------------------------------------------------------------------


def _number(value: Any, label: str, *, minimum: float | None = None,
            maximum: float | None = None, integer: bool = False) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{label} must be a number", field=label)
    number = float(value)
    if not math.isfinite(number):
        raise ValidationError(f"{label} must be finite", field=label)
    if minimum is not None and number < minimum:
        raise ValidationError(f"{label} must be >= {minimum}", field=label)
    if maximum is not None and number > maximum:
        raise ValidationError(f"{label} must be <= {maximum}", field=label)
    return int(number) if integer else number

def _text__w3_23c(value: Any, label: str, *, limit: int = 200,
          required: bool = True) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string", field=label)
    result = value.strip()
    if required and not result:
        raise ValidationError(f"{label} is required", field=label)
    if len(result) > limit:
        raise ValidationError(f"{label} exceeds {limit} characters", field=label)
    if any(ord(char) < 32 and char != "\t" for char in result):
        raise ValidationError(f"{label} contains control characters", field=label)
    return result

def _mapping__w3_23c(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{label} must be an object", field=label)
    return dict(value)

def _sequence__w3_23c(value: Any, label: str) -> list[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise ValidationError(f"{label} must be a list", field=label)
    return list(value)

def _svg(value: Any) -> str:
    """Texto seguro para atributos/conteúdo de SVG gerado localmente."""
    return escape(str(value), quote=True)

def _round(value: float, digits: int = 6) -> float:
    result = round(float(value), digits)
    return 0.0 if result == 0 else result



# G-1135 --------------------------------------------------------------------


def grid_readout(x: float, y: float, width: int, height: int, *, cell: int = 16,
                 origin: str = "top-left") -> dict[str, Any]:
    """Converte posição do ponteiro em cela da grade (sem ler pixels)."""
    width = int(_number(width, "width", minimum=1, maximum=2000, integer=True))
    height = int(_number(height, "height", minimum=1, maximum=2000, integer=True))
    cell = int(_number(cell, "cell", minimum=1, maximum=64, integer=True))
    if origin not in ("top-left", "bottom-left"):
        raise ValidationError("origin must be 'top-left' or 'bottom-left'", field="origin")
    px = _number(x, "x", minimum=0)
    py = _number(y, "y", minimum=0)
    col = min(width - 1, int(math.floor(px / cell)))
    row = min(height - 1, int(math.floor(py / cell)))
    label_row = height - 1 - row if origin == "bottom-left" else row
    return {
        "column": col,
        "row": label_row,
        "label": f"x={col}, y={label_row}",
        "inside": px < width * cell and py < height * cell,
    }

def pixel_grid_spec(width: int, height: int, *, cell: int = 16, step: int = 10,
                    origin: str = "top-left",
                    highlight: Mapping[str, int] | None = None) -> dict[str, Any]:
    """Especificação de grade de pixels com réguas e coordenadas (G-1135)."""
    width = int(_number(width, "width", minimum=1, maximum=2000, integer=True))
    height = int(_number(height, "height", minimum=1, maximum=2000, integer=True))
    cell = int(_number(cell, "cell", minimum=1, maximum=64, integer=True))
    step = int(_number(step, "step", minimum=1, maximum=200, integer=True))
    if width * height > MAX_GRID_CELLS:
        raise ValidationError(f"image exceeds {MAX_GRID_CELLS} grid cells", field="image")
    if origin not in ("top-left", "bottom-left"):
        raise ValidationError("origin must be 'top-left' or 'bottom-left'", field="origin")

    def ticks(total: int) -> list[int]:
        values = list(range(0, total, step))
        if total - 1 not in values:
            values.append(total - 1)
        if len(values) > MAX_GRID_TICKS:
            stride = math.ceil(len(values) / MAX_GRID_TICKS)
            values = values[::stride]
            if total - 1 not in values:
                values.append(total - 1)
        return values

    columns, rows = ticks(width), ticks(height)
    grid_lines: list[str] = []
    svg_width, svg_height = width * cell, height * cell
    for col in columns:
        x = col * cell
        grid_lines.append(f"M{x} 0V{svg_height}")
    for row in rows:
        y = row * cell
        grid_lines.append(f"M0 {y}H{svg_width}")
    marked = None
    if highlight is not None:
        data = _mapping__w3_23c(highlight, "highlight")
        readout = grid_readout(
            data.get("x", 0), data.get("y", 0), width, height,
            cell=cell, origin=origin,
        )
        marked = {
            "x": readout["column"] * cell,
            "y": (height - 1 - readout["row"]) * cell if origin == "bottom-left"
            else readout["row"] * cell,
            "cell": cell,
            "label": readout["label"],
        }
    return {
        "kind": "pixel-grid",
        "width": width,
        "height": height,
        "cell": cell,
        "step": step,
        "origin": origin,
        "svg_size": {"width": svg_width, "height": svg_height},
        "columns": [{"cell": col, "x": col * cell, "label": str(col)} for col in columns],
        "rows": [
            {"cell": row, "y": row * cell,
             "label": str(height - 1 - row if origin == "bottom-left" else row)}
            for row in rows
        ],
        "grid_lines": grid_lines,
        "highlight": marked,
        "facial_analysis": False,
        "network": False,
    }

def render_pixel_grid_svg(spec: Mapping[str, Any]) -> str:
    """SVG da grade; a imagem em si é fornecida pela view, não por aqui."""
    data = _mapping__w3_23c(spec, "spec")
    size = _mapping__w3_23c(data.get("svg_size", {}), "svg_size")
    width = int(_number(size.get("width", 0), "svg_size.width", minimum=1, integer=True))
    height = int(_number(size.get("height", 0), "svg_size.height", minimum=1, integer=True))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Grade de pixels com coordenadas">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="none" stroke="#000"/>',
    ]
    for line in _sequence__w3_23c(data.get("grid_lines", []), "grid_lines"):
        parts.append(f'<path d="{_svg(line)}" stroke="#777" stroke-width="0.5" fill="none"/>')
    for tick in _sequence__w3_23c(data.get("columns", []), "columns"):
        item = _mapping__w3_23c(tick, "tick")
        parts.append(
            f'<text x="{int(_number(item.get("x", 0), "x", minimum=0, integer=True)) + 2}" '
            f'y="10" font-size="9" fill="#000">{_svg(item.get("label", ""))}</text>'
        )
    for tick in _sequence__w3_23c(data.get("rows", []), "rows"):
        item = _mapping__w3_23c(tick, "tick")
        parts.append(
            f'<text x="2" y="{int(_number(item.get("y", 0), "y", minimum=0, integer=True)) + 9}" '
            f'font-size="9" fill="#000">{_svg(item.get("label", ""))}</text>'
        )
    marked = data.get("highlight")
    if marked:
        item = _mapping__w3_23c(marked, "highlight")
        parts.append(
            f'<rect x="{item.get("x", 0)}" y="{item.get("y", 0)}" '
            f'width="{item.get("cell", 1)}" height="{item.get("cell", 1)}" '
            f'fill="none" stroke="#000" stroke-width="2"><title>{_svg(item.get("label", ""))}</title></rect>'
        )
    parts.append("</svg>")
    return "".join(parts)



# G-1136 --------------------------------------------------------------------


def _normalize_pixels(pixels: Any, width: int, height: int,
                      label: str) -> list[tuple[int, int, int, int]]:
    expected = width * height
    result: list[tuple[int, int, int, int]] = []
    if isinstance(pixels, (bytes, bytearray)):
        if len(pixels) != expected * 4:
            raise ValidationError(f"{label} must hold {expected} RGBA pixels", field=label)
        for offset in range(0, len(pixels), 4):
            result.append(tuple(int(part) for part in pixels[offset:offset + 4]))
        return result
    items = _sequence__w3_23c(pixels, label)
    if len(items) != expected:
        raise ValidationError(f"{label} must hold {expected} pixels", field=label)
    for index, item in enumerate(items):
        channels = _sequence__w3_23c(item, f"{label}[{index}]")
        if len(channels) not in (3, 4):
            raise ValidationError(f"{label}[{index}] must have 3 or 4 channels", field=label)
        values = [int(_number(channel, f"{label}[{index}] channel", minimum=0, maximum=255,
                              integer=True)) for channel in channels]
        result.append((*values, 255) if len(values) == 3 else (values[0], values[1], values[2], values[3]))  # noqa: E501
    return result

def image_diff_spec(width: int, height: int, first: Any, second: Any, *,
                    threshold: int = 8, max_cells: int = MAX_DIFF_CELLS) -> dict[str, Any]:
    """Diferença visual de duas imagens de mesmo tamanho (G-1136).

    ``first``/``second`` são sequências de pixels RGB(A) já decodificados pela
    view (uma lista de tuplas ou bytes RGBA). Não há redimensionamento, busca
    de rostos nem qualquer inferência sobre o conteúdo.
    """
    width = int(_number(width, "width", minimum=1, maximum=2000, integer=True))
    height = int(_number(height, "height", minimum=1, maximum=2000, integer=True))
    if width * height > MAX_DIFF_PIXELS:
        raise ValidationError(f"image exceeds {MAX_DIFF_PIXELS} pixels", field="image")
    threshold = int(_number(threshold, "threshold", minimum=0, maximum=255, integer=True))
    max_cells = int(_number(max_cells, "max_cells", minimum=1, maximum=MAX_DIFF_CELLS, integer=True))
    left = _normalize_pixels(first, width, height, "first")
    right = _normalize_pixels(second, width, height, "second")

    changed = 0
    total_delta = 0
    min_x, min_y = width, height
    max_x, max_y = -1, -1
    cells: list[dict[str, Any]] = []
    for index, (a, b) in enumerate(zip(left, right)):
        delta = max(abs(a[channel] - b[channel]) for channel in range(4))
        if delta <= threshold:
            continue
        changed += 1
        total_delta += delta
        x, y = index % width, index // width
        min_x, min_y = min(min_x, x), min(min_y, y)
        max_x, max_y = max(max_x, x), max(max_y, y)
        if len(cells) < max_cells:
            cells.append({"x": x, "y": y, "delta": delta})
    total = width * height
    return {
        "kind": "image-diff",
        "facial_analysis": False,
        "network": False,
        "width": width,
        "height": height,
        "threshold": threshold,
        "changed": changed,
        "total": total,
        "ratio": _round(changed / total, 6),
        "mean_delta": _round(total_delta / changed, 3) if changed else 0.0,
        "region": None if changed == 0 else {
            "x": min_x, "y": min_y,
            "width": max_x - min_x + 1, "height": max_y - min_y + 1,
        },
        "cells": cells,
        "truncated": changed > len(cells),
    }

def render_diff_svg(spec: Mapping[str, Any], *, cell: int = 8) -> str:
    data = _mapping__w3_23c(spec, "spec")
    width = int(_number(data.get("width", 0), "width", minimum=1, integer=True))
    height = int(_number(data.get("height", 0), "height", minimum=1, integer=True))
    cell = int(_number(cell, "cell", minimum=1, maximum=64, integer=True))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width * cell} {height * cell}" '
        'role="img" aria-label="Diferença visual entre imagens">',
        f'<rect x="0" y="0" width="{width * cell}" height="{height * cell}" fill="#fff"/>',
    ]
    for item in _sequence__w3_23c(data.get("cells", []), "cells"):
        cell_data = _mapping__w3_23c(item, "cell")
        x = int(_number(cell_data.get("x", 0), "x", minimum=0, integer=True)) * cell
        y = int(_number(cell_data.get("y", 0), "y", minimum=0, integer=True)) * cell
        parts.append(f'<rect x="{x}" y="{y}" width="{cell}" height="{cell}" fill="#000" opacity="0.75"/>')
    parts.append("</svg>")
    return "".join(parts)



# G-1137 --------------------------------------------------------------------


def _nice_step(raw: float, choices: Sequence[float] = (0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 45, 90)) -> float:
    for choice in choices:
        if choice >= raw:
            return float(choice)
    return 90.0

def _nice_distance(raw: float) -> float:
    if raw <= 0:
        return 0.0
    exponent = math.floor(math.log10(raw))
    base = 10.0 ** exponent
    for multiplier in (1, 2, 5, 10):
        candidate = multiplier * base
        if candidate >= raw:
            return candidate
    return 10 * base

def _distance_label(meters: float) -> str:
    if meters >= 1000:
        value = meters / 1000
        return f"{value:g} km"
    return f"{meters:g} m"

def map_overlay_spec(west: float, south: float, east: float, north: float, *,
                     width_px: int = 800, height_px: int = 400,
                     scale_px: float = 120, grid_step: float | None = None) -> dict[str, Any]:
    """Sobreposição local de grade geográfica e escala gráfica (G-1137).

    A projeção de referência é equiretangular para a janela visível; a barra
    de escala usa o metro por pixel da Mercator esférica na latitude central.
    Nenhum tile é buscado e a saída não contém dados de pessoas.
    """
    west = _number(west, "west", minimum=-180, maximum=180)
    east = _number(east, "east", minimum=-180, maximum=180)
    south = _number(south, "south", minimum=-85.05112878, maximum=85.05112878)
    north = _number(north, "north", minimum=-85.05112878, maximum=85.05112878)
    if west >= east or south >= north:
        raise ValidationError("bounds must satisfy west < east and south < north", field="bounds")
    width_px = int(_number(width_px, "width_px", minimum=16, maximum=4000, integer=True))
    height_px = int(_number(height_px, "height_px", minimum=16, maximum=4000, integer=True))
    scale_px = _number(scale_px, "scale_px", minimum=8, maximum=width_px)
    step = _nice_step((east - west) / (width_px / 120)) if grid_step is None else _number(
        grid_step, "grid_step", minimum=0.01, maximum=90,
    )

    def location(lon: float, lat: float) -> dict[str, Any]:
        return {
            "longitude": _round(lon),
            "latitude": _round(lat),
            "x": _round((lon - west) / (east - west) * width_px, 3),
            "y": _round((north - lat) / (north - south) * height_px, 3),
        }

    meridians: list[dict[str, Any]] = []
    parallels: list[dict[str, Any]] = []
    lon = math.ceil(west / step) * step
    while lon <= east and len(meridians) < MAX_MAP_LINES:
        position = location(lon, (south + north) / 2)
        meridians.append({**position, "label": f"{_round(lon, 4)}°"})
        lon += step
    lat = math.ceil(south / step) * step
    while lat <= north and len(parallels) < MAX_MAP_LINES:
        position = location((west + east) / 2, lat)
        parallels.append({**position, "label": f"{_round(lat, 4)}°"})
        lat += step

    center_lat = (south + north) / 2
    meters_per_px = (math.radians(east - west) * 6_378_137.0
                     * math.cos(math.radians(center_lat))) / width_px
    distance = _nice_distance(meters_per_px * scale_px)
    bar_px = _round(min(distance / meters_per_px, width_px), 3) if meters_per_px > 0 else 0.0
    return {
        "kind": "map-overlay",
        "bounds": {"west": west, "south": south, "east": east, "north": north},
        "svg_size": {"width": width_px, "height": height_px},
        "projection": "equirectangular window; local metric scale at center latitude",
        "grid_step": step,
        "meridians": meridians,
        "parallels": parallels,
        "scale_bar": {
            "meters": _round(distance, 3),
            "label": _distance_label(distance),
            "pixels": bar_px,
            "meters_per_pixel": _round(meters_per_px, 6),
            "latitude": _round(center_lat),
        },
        "network": False,
        "geocoding": False,
        "grid_truncated": len(meridians) >= MAX_MAP_LINES or len(parallels) >= MAX_MAP_LINES,
    }

def render_map_overlay_svg(spec: Mapping[str, Any]) -> str:
    data = _mapping__w3_23c(spec, "spec")
    size = _mapping__w3_23c(data.get("svg_size", {}), "svg_size")
    width = int(_number(size.get("width", 0), "width", minimum=1, integer=True))
    height = int(_number(size.get("height", 0), "height", minimum=1, integer=True))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Mapa com grade e escala locais">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="none" stroke="#000"/>',
    ]
    for meridian in _sequence__w3_23c(data.get("meridians", []), "meridians"):
        item = _mapping__w3_23c(meridian, "meridian")
        parts.append(
            f'<path d="M{item.get("x", 0)} 0V{height}" stroke="#888" stroke-width="0.5" fill="none"/>'
            f'<text x="{_round(float(item.get("x", 0)) + 3, 3)}" y="12" font-size="10" fill="#000">'
            f'{_svg(item.get("label", ""))}</text>'
        )
    for parallel in _sequence__w3_23c(data.get("parallels", []), "parallels"):
        item = _mapping__w3_23c(parallel, "parallel")
        parts.append(
            f'<path d="M0 {item.get("y", 0)}H{width}" stroke="#888" stroke-width="0.5" fill="none"/>'
            f'<text x="3" y="{_round(float(item.get("y", 0)) - 3, 3)}" font-size="10" fill="#000">'
            f'{_svg(item.get("label", ""))}</text>'
        )
    bar = _mapping__w3_23c(data.get("scale_bar", {}), "scale_bar")
    bar_width = float(bar.get("pixels", 0))
    if bar_width > 0:
        y = height - 18
        parts.append(
            f'<path d="M12 {y}v6h{bar_width}v-6" stroke="#000" stroke-width="2" fill="none"/>'
            f'<text x="12" y="{y - 4}" font-size="11" fill="#000">{_svg(bar.get("label", ""))}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)



# G-1138 --------------------------------------------------------------------

_WGS84_A = 6_378_137.0

_WGS84_F = 1 / 298.257223563

_WGS84_E2 = _WGS84_F * (2 - _WGS84_F)

_WGS84_E12 = _WGS84_E2 / (1 - _WGS84_E2)

_UTM_K0 = 0.9996

_WEB_MERCATOR_MAX_LAT = 85.05112878

COORDINATE_SYSTEMS = ("geographic", "web_mercator", "utm")

def _utm_forward(latitude: float, longitude: float) -> dict[str, Any]:
    zone = int(math.floor((longitude + 180) / 6)) + 1
    zone = min(60, max(1, zone))
    phi, lam = math.radians(latitude), math.radians(longitude)
    lam0 = math.radians(-183 + 6 * zone)
    sin_phi, cos_phi = math.sin(phi), math.cos(phi)
    tan_phi = math.tan(phi)
    radius = _WGS84_A / math.sqrt(1 - _WGS84_E2 * sin_phi ** 2)
    t = tan_phi ** 2
    c = _WGS84_E12 * cos_phi ** 2
    big_a = cos_phi * (lam - lam0)
    meridional = _WGS84_A * (
        (1 - _WGS84_E2 / 4 - 3 * _WGS84_E2 ** 2 / 64 - 5 * _WGS84_E2 ** 3 / 256) * phi
        - (3 * _WGS84_E2 / 8 + 3 * _WGS84_E2 ** 2 / 32 + 45 * _WGS84_E2 ** 3 / 1024) * math.sin(2 * phi)
        + (15 * _WGS84_E2 ** 2 / 256 + 45 * _WGS84_E2 ** 3 / 1024) * math.sin(4 * phi)
        - (35 * _WGS84_E2 ** 3 / 3072) * math.sin(6 * phi)
    )
    easting = _UTM_K0 * radius * (
        big_a + (1 - t + c) * big_a ** 3 / 6
        + (5 - 18 * t + t ** 2 + 72 * c - 58 * _WGS84_E12) * big_a ** 5 / 120
    ) + 500_000
    northing = _UTM_K0 * (
        meridional + radius * tan_phi * (
            big_a ** 2 / 2
            + (5 - t + 9 * c + 4 * c ** 2) * big_a ** 4 / 24
            + (61 - 58 * t + t ** 2 + 600 * c - 330 * _WGS84_E12) * big_a ** 6 / 720
        )
    )
    hemisphere = "N" if latitude >= 0 else "S"
    if hemisphere == "S":
        northing += 10_000_000
    return {
        "easting": _round(easting, 6), "northing": _round(northing, 6),
        "zone": zone, "hemisphere": hemisphere,
    }

def _utm_inverse(easting: float, northing: float, zone: int,
                 hemisphere: str) -> dict[str, float]:
    x = easting - 500_000
    y = northing - (10_000_000 if hemisphere == "S" else 0)
    meridional = y / _UTM_K0
    mu = meridional / (
        _WGS84_A * (1 - _WGS84_E2 / 4 - 3 * _WGS84_E2 ** 2 / 64 - 5 * _WGS84_E2 ** 3 / 256)
    )
    eccentricity = (1 - math.sqrt(1 - _WGS84_E2)) / (1 + math.sqrt(1 - _WGS84_E2))
    phi1 = (
        mu + (3 * eccentricity / 2 - 27 * eccentricity ** 3 / 32) * math.sin(2 * mu)
        + (21 * eccentricity ** 2 / 16 - 55 * eccentricity ** 4 / 32) * math.sin(4 * mu)
        + (151 * eccentricity ** 3 / 96) * math.sin(6 * mu)
        + (1097 * eccentricity ** 4 / 512) * math.sin(8 * mu)
    )
    sin_phi1 = math.sin(phi1)
    cos_phi1 = math.cos(phi1)
    t1 = math.tan(phi1) ** 2
    c1 = _WGS84_E12 * cos_phi1 ** 2
    radius1 = _WGS84_A / math.sqrt(1 - _WGS84_E2 * sin_phi1 ** 2)
    radius_m1 = _WGS84_A * (1 - _WGS84_E2) / (1 - _WGS84_E2 * sin_phi1 ** 2) ** 1.5
    d = x / (radius1 * _UTM_K0)
    phi = phi1 - (radius1 * math.tan(phi1) / radius_m1) * d ** 2 / 2 * (
        1 + (5 + 3 * t1 + 10 * c1 - 4 * c1 ** 2 - 9 * _WGS84_E12) * d ** 2 / 24
        + (61 + 90 * t1 + 298 * c1 + 45 * t1 ** 2 - 252 * _WGS84_E12 - 3 * c1 ** 2)
        * d ** 4 / 720
    )
    lam0 = math.radians(-183 + 6 * zone)
    lam = lam0 + (
        d - (1 + 2 * t1 + c1) * d ** 3 / 6
        + (5 - 2 * c1 + 28 * t1 - 3 * t1 ** 2 + 8 * _WGS84_E12 + 24 * _WGS84_E12 * t1)
        * d ** 5 / 120
    ) / cos_phi1
    return {"latitude": _round(math.degrees(phi)), "longitude": _round(math.degrees(lam))}

def convert_coordinates(value: Mapping[str, Any], source: str,
                        target: str) -> dict[str, Any]:
    """Conversão explícita entre coordenadas geográficas e sistemas comuns (G-1138).

    Sistemas: ``geographic`` (graus WGS84), ``web_mercator`` (metros, EPSG:3857)
    e ``utm`` (WGS84, fuso 1–60, hemisfério N/S). Nunca há geocodificação.
    UTM usa as séries truncadas de Snyder: a ida e a volta concordam dentro de
    ~1e-5 graus no Interior do fuso, o que é suficiente para exibição e
    conferência local, não para geodesia de precisão.
    """
    value = _mapping__w3_23c(value, "value")
    source = _text__w3_23c(source, "source", limit=40).lower()
    target = _text__w3_23c(target, "target", limit=40).lower()
    if source not in COORDINATE_SYSTEMS:
        raise ValidationError(f"unknown source system: {source}", field="source")
    if target not in COORDINATE_SYSTEMS:
        raise ValidationError(f"unknown target system: {target}", field="target")

    warnings: list[str] = []
    geographic: dict[str, float] | None = None
    if source == "geographic":
        latitude = _number(value.get("latitude"), "latitude", minimum=-90, maximum=90)
        longitude = _number(value.get("longitude"), "longitude", minimum=-180, maximum=180)
        geographic = {"latitude": latitude, "longitude": longitude}
        if abs(latitude) > _WEB_MERCATOR_MAX_LAT:
            warnings.append("latitude outside Web Mercator domain")
    elif source == "web_mercator":
        x = _number(value.get("easting", value.get("x")), "easting", minimum=-20_037_508, maximum=20_037_508)
        y = _number(value.get("northing", value.get("y")), "northing", minimum=-20_037_508, maximum=20_037_508)
        longitude = math.degrees(x / _WGS84_A)
        latitude = math.degrees(2 * math.atan(math.exp(y / _WGS84_A)) - math.pi / 2)
        geographic = {"latitude": latitude, "longitude": longitude}
    else:
        easting = _number(value.get("easting"), "easting", minimum=0, maximum=1_000_000)
        northing = _number(value.get("northing"), "northing", minimum=0, maximum=10_000_000)
        zone = int(_number(value.get("zone"), "zone", minimum=1, maximum=60, integer=True))
        hemisphere = _text__w3_23c(value.get("hemisphere", "N"), "hemisphere", limit=1).upper()
        if hemisphere not in ("N", "S"):
            raise ValidationError("hemisphere must be 'N' or 'S'", field="hemisphere")
        geographic = _utm_inverse(easting, northing, zone, hemisphere)
        warnings.append("UTM inverse is valid only near the chosen central meridian")

    if target == "geographic":
        result = {**geographic}
        display = f"{_round(result['latitude'], 5)}, {_round(result['longitude'], 5)}"
    elif target == "web_mercator":
        phi = math.radians(geographic["latitude"])
        result = {
            "easting": _round(_WGS84_A * math.radians(geographic["longitude"]), 3),
            "northing": _round(_WGS84_A * math.log(math.tan(math.pi / 4 + phi / 2)), 3),
        }
        display = f"EPSG:3857 x={result['easting']} y={result['northing']}"
    elif source == "utm":
        result = {
            "easting": _round(float(value.get("easting", 0)), 3),
            "northing": _round(float(value.get("northing", 0)), 3),
            "zone": int(value.get("zone", 1)),
            "hemisphere": str(value.get("hemisphere", "N")).upper(),
        }
        display = f"UTM {result['zone']}{result['hemisphere']} {result['easting']} {result['northing']}"
    else:
        result = _utm_forward(geographic["latitude"], geographic["longitude"])
        display = (
            f"UTM {result['zone']}{result['hemisphere']} "
            f"{result['easting']} {result['northing']}"
        )
    return {
        "source": source, "target": target, "value": result, "display": display,
        "warnings": warnings, "geocoding": False, "network": False,
    }



# G-1139 --------------------------------------------------------------------


def _parse_time(value: Any, label: str) -> float:
    if isinstance(value, bool):
        raise ValidationError(f"{label} must be a timestamp", field=label)
    if isinstance(value, (int, float)):
        return _number(value, label)
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a timestamp", field=label)
    text = _text__w3_23c(value, label, limit=60)
    try:
        parsed = datetime.fromisoformat(_ISO_Z.sub("+00:00", text))
    except ValueError as exc:
        raise ValidationError(f"{label} is not an ISO-8601 timestamp", field=label) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()

def _iso_time(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")

def timeline_view(events: Sequence[Mapping[str, Any]], *, domain_start: Any = None,
                  domain_end: Any = None, viewport_start: Any = None,
                  viewport_end: Any = None, max_markers: int = 200,
                  tick_count: int = 6) -> dict[str, Any]:
    """Trilha temporal com zoom horizontal e marcadores (G-1139)."""
    items = _sequence__w3_23c(events, "events")
    if len(items) > MAX_TIMELINE_EVENTS:
        raise ValidationError(f"events exceeds {MAX_TIMELINE_EVENTS} items", field="events")
    max_markers = int(_number(max_markers, "max_markers", minimum=1, maximum=MAX_TIMELINE_EVENTS, integer=True))
    tick_count = int(_number(tick_count, "tick_count", minimum=2, maximum=24, integer=True))
    parsed: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        record = _mapping__w3_23c(item, f"events[{index}]")
        parsed.append({
            "at": _parse_time(record.get("at"), f"events[{index}].at"),
            "label": _text__w3_23c(record.get("label", ""), f"events[{index}].label", limit=200, required=False),
            "kind": _text__w3_23c(record.get("kind", "event"), f"events[{index}].kind", limit=40) or "event",
        })
    times = [item["at"] for item in parsed]
    start = _parse_time(domain_start, "domain_start") if domain_start is not None else (min(times) if times else 0.0)
    end = _parse_time(domain_end, "domain_end") if domain_end is not None else (max(times) if times else 3600.0)
    if end <= start:
        end = start + 60.0
    view_start = _parse_time(viewport_start, "viewport_start") if viewport_start is not None else start
    view_end = _parse_time(viewport_end, "viewport_end") if viewport_end is not None else end
    view_start = min(max(view_start, start), end)
    view_end = min(max(view_end, view_start + 1e-6), end)
    span = view_end - view_start

    lanes = {kind: index for index, kind in enumerate(sorted({item["kind"] for item in parsed}))}
    visible = [item for item in parsed if view_start <= item["at"] <= view_end]
    markers = [
        {
            "at": _iso_time(item["at"]),
            "label": item["label"],
            "kind": item["kind"],
            "lane": lanes[item["kind"]],
            "x_percent": _round((item["at"] - view_start) / span * 100, 4),
        }
        for item in visible[:max_markers]
    ]
    ticks = [
        {
            "at": _iso_time(view_start + span * index / tick_count),
            "x_percent": _round(index / tick_count * 100, 4),
        }
        for index in range(tick_count + 1)
    ]
    return {
        "kind": "timeline",
        "domain": {"start": start, "end": end, "start_iso": _iso_time(start), "end_iso": _iso_time(end)},
        "viewport": {
            "start": view_start, "end": view_end, "span_seconds": span,
            "start_iso": _iso_time(view_start), "end_iso": _iso_time(view_end),
            "zoom": _round((end - start) / span, 4),
        },
        "ticks": ticks,
        "markers": markers,
        "visible": len(visible),
        "hidden": len(parsed) - len(visible),
        "truncated": len(visible) > len(markers),
        "network": False,
    }

def timeline_window(view: Mapping[str, Any], factor: float, *,
                    anchor_percent: float = 50) -> dict[str, Any]:
    """Novo viewport para zoom/pan; a view recalcula os marcadores depois."""
    data = _mapping__w3_23c(view, "view")
    domain = _mapping__w3_23c(data.get("domain", {}), "domain")
    viewport = _mapping__w3_23c(data.get("viewport", {}), "viewport")
    domain_start = _number(domain.get("start"), "domain.start")
    domain_end = _number(domain.get("end"), "domain.end")
    start = _number(viewport.get("start"), "viewport.start")
    end = _number(viewport.get("end"), "viewport.end")
    factor = _number(factor, "factor", minimum=0.01, maximum=1000)
    anchor = _number(anchor_percent, "anchor_percent", minimum=0, maximum=100)
    domain_span = domain_end - domain_start
    span = max((end - start) / factor, max(domain_span / 1000, 1e-6))
    span = min(span, domain_span)
    anchor_time = start + (end - start) * anchor / 100
    new_start = min(max(anchor_time - span * anchor / 100, domain_start), domain_end - span)
    new_end = new_start + span
    return {
        "start": new_start, "end": new_end,
        "start_iso": _iso_time(new_start), "end_iso": _iso_time(new_end),
        "span_seconds": span, "zoom": _round(domain_span / span, 4),
    }



# G-1140 --------------------------------------------------------------------


@dataclass(frozen=True)
class PrivateNote:
    """Anotação do operador: nunca entra em exportação compartilhável."""

    id: str
    text: str
    created_at: str = ""

@dataclass(frozen=True)
class CaseFact:
    """Fato do caso: pode ser compartilhado, com fonte local explícita."""

    id: str
    text: str
    source: str = ""
    created_at: str = ""

def note_boundary(notes: Sequence[Any], facts: Sequence[Any]) -> dict[str, Any]:
    """Separa anotações privadas de fatos compartilháveis (G-1140)."""
    private: list[dict[str, Any]] = []
    for index, item in enumerate(_sequence__w3_23c(notes, "notes")):
        note = item if isinstance(item, PrivateNote) else (
            PrivateNote(
                id=_text__w3_23c(_mapping__w3_23c(item, f"notes[{index}]").get("id", f"note-{index + 1}"), "id", limit=80),
                text=_text__w3_23c(_mapping__w3_23c(item, f"notes[{index}]").get("text"), "text", limit=4000),
                created_at=str(_mapping__w3_23c(item, f"notes[{index}]").get("created_at", "")),
            )
        )
        private.append({
            "id": note.id, "text": note.text, "created_at": note.created_at,
            "visibility": "operator-private", "exportable": False,
            "preview": note.text[:120] + ("…" if len(note.text) > 120 else ""),
        })
    shared: list[dict[str, Any]] = []
    for index, item in enumerate(_sequence__w3_23c(facts, "facts")):
        fact = item if isinstance(item, CaseFact) else (
            CaseFact(
                id=_text__w3_23c(_mapping__w3_23c(item, f"facts[{index}]").get("id", f"fact-{index + 1}"), "id", limit=80),
                text=_text__w3_23c(_mapping__w3_23c(item, f"facts[{index}]").get("text"), "text", limit=4000),
                source=str(_mapping__w3_23c(item, f"facts[{index}]").get("source", "")),
                created_at=str(_mapping__w3_23c(item, f"facts[{index}]").get("created_at", "")),
            )
        )
        shared.append({
            "id": fact.id, "text": fact.text, "source": fact.source,
            "created_at": fact.created_at, "visibility": "case", "exportable": True,
        })
    return {
        "private_notes": private, "case_facts": shared,
        "counts": {"private_notes": len(private), "case_facts": len(shared)},
        "rule": "private notes are never included in shareable payloads",
    }

def shareable_case_payload(facts: Sequence[Any]) -> dict[str, Any]:
    """Payload de caso: só recebe fatos; não aceita anotações privadas."""
    boundary = note_boundary([], facts)
    return {
        "kind": "case-facts",
        "facts": [
            {key: value for key, value in fact.items() if key != "visibility"}
            for fact in boundary["case_facts"]
        ],
        "includes_private_notes": False,
    }



# G-1141 --------------------------------------------------------------------


def _path_value(record: Mapping[str, Any], path: str) -> Any:
    current: Any = record
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current

def _set_path_value(record: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    current = record
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = value

def apply_field_masks(record: Mapping[str, Any],
                      rules: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aplica máscaras locais e devolve o indicador do que foi ocultado (G-1141)."""
    original = _mapping__w3_23c(record, "record")
    items = _sequence__w3_23c(rules, "rules")
    if len(items) > MAX_MASK_RULES:
        raise ValidationError(f"rules exceeds {MAX_MASK_RULES} items", field="rules")
    masked_record = copy.deepcopy(dict(original))
    masked_fields: list[dict[str, Any]] = []
    prepared: list[tuple[str, str, int, re.Pattern[str] | None]] = []
    for index, item in enumerate(items):
        rule = _mapping__w3_23c(item, f"rules[{index}]")
        field = _text__w3_23c(rule.get("field"), f"rules[{index}].field", limit=200)
        mode = _text__w3_23c(rule.get("mode", "all"), f"rules[{index}].mode", limit=20).lower()
        if mode not in ("all", "prefix", "pattern"):
            raise ValidationError(f"rules[{index}].mode must be all, prefix or pattern", field="mode")
        keep = int(_number(rule.get("keep", 0), f"rules[{index}].keep", minimum=0, maximum=100, integer=True))
        pattern = None
        if mode == "pattern":
            expression = _text__w3_23c(rule.get("pattern"), f"rules[{index}].pattern", limit=MAX_MASK_PATTERN)
            try:
                pattern = re.compile(expression)
            except re.error as exc:
                raise ValidationError(f"rules[{index}].pattern is not valid regex", field="pattern") from exc
        prepared.append((field, mode, keep, pattern))
    for field, mode, keep, pattern in prepared:
        # G-1141/G-1144: read the *current* masked copy, never the original.
        # Repeated rules for one field must only ever lose information, so a
        # later prefix rule cannot restore characters hidden by an earlier one.
        value = _path_value(masked_record, field)
        if value is None or not isinstance(value, (str, int, float)):
            continue
        text_value = str(value)
        if mode == "all":
            hidden = len(text_value)
            masked_value = MASK_CHAR * min(hidden, 64)
        elif mode == "prefix":
            hidden = max(0, len(text_value) - keep)
            masked_value = text_value[:keep] + MASK_CHAR * min(hidden, 64)
        else:
            assert pattern is not None
            matches = list(pattern.finditer(text_value))[:100]
            if not matches:
                continue
            parts: list[str] = []
            cursor = 0
            for match in matches:
                parts.append(text_value[cursor:match.start()])
                parts.append(MASK_CHAR * min(len(match.group(0)), 64))
                cursor = match.end()
            parts.append(text_value[cursor:])
            masked_value = "".join(parts)
            hidden = sum(len(match.group(0)) for match in matches)
        if hidden <= 0:
            continue
        _set_path_value(masked_record, field, masked_value)
        masked_fields.append({
            "field": field, "mode": mode, "characters_hidden": hidden,
            "reason": "masked by operator policy",
        })
    # G-1144: ``characters_hidden`` counts distinct hidden *original*
    # characters, not the sum of every rule that touched the field.  Two rules
    # over 15 characters (``all`` then ``prefix keep=2``) used to report
    # 15 + 13 = 28.  Compare the original to the final mask once per field and
    # attribute the total to the first entry; later rules only lose
    # information, so they add no newly hidden characters.
    final_hidden: dict[str, int] = {}
    for entry in masked_fields:
        field = entry["field"]
        if field in final_hidden:
            continue
        original_value = _path_value(original, field)
        masked_value = _path_value(masked_record, field)
        if original_value is None or masked_value is None:
            final_hidden[field] = 0
            continue
        original_text = str(original_value)
        masked_text = str(masked_value).ljust(len(original_text), MASK_CHAR)
        final_hidden[field] = sum(
            1 for before, after in zip(original_text, masked_text)
            if after == MASK_CHAR
        )
    seen_fields: set[str] = set()
    for entry in masked_fields:
        field = entry["field"]
        if field in seen_fields:
            entry["characters_hidden"] = 0
        else:
            entry["characters_hidden"] = final_hidden.get(field, 0)
            seen_fields.add(field)
    return {
        "value": masked_record,
        "masked_fields": masked_fields,
        "indicator": {
            "masked": bool(masked_fields),
            "count": len(masked_fields),
            "fields": [item["field"] for item in masked_fields],
            "label": f"{len(masked_fields)} campo(s) mascarado(s)",
        },
    }



# G-1142 --------------------------------------------------------------------


def report_preview(pages: Sequence[Mapping[str, Any]], *,
                   max_chars_per_page: int = 3000,
                   max_table_rows: int = 20) -> dict[str, Any]:
    """Prévia local com alertas de página vazia e tabela cortada (G-1142)."""
    items = _sequence__w3_23c(pages, "pages")
    if len(items) > MAX_REPORT_PAGES:
        raise ValidationError(f"pages exceeds {MAX_REPORT_PAGES}", field="pages")
    max_chars_per_page = int(_number(max_chars_per_page, "max_chars_per_page", minimum=100, maximum=100_000, integer=True))
    max_table_rows = int(_number(max_table_rows, "max_table_rows", minimum=1, maximum=1000, integer=True))
    summaries: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    total_chars = 0
    for index, item in enumerate(items):
        page = _mapping__w3_23c(item, f"pages[{index}]")
        title = _text__w3_23c(page.get("title", f"Página {index + 1}"), f"pages[{index}].title", limit=200)
        blocks = _sequence__w3_23c(page.get("blocks", []), f"pages[{index}].blocks")
        chars = 0
        visible = 0
        overflow_tables: list[str] = []
        for block_index, raw_block in enumerate(blocks):
            block = _mapping__w3_23c(raw_block, f"pages[{index}].blocks[{block_index}]")
            kind = _text__w3_23c(block.get("type", "paragraph"), "type", limit=40)
            if kind == "table":
                rows = _sequence__w3_23c(block.get("rows", []), "rows")
                columns = _sequence__w3_23c(block.get("columns", []), "columns")
                chars += sum(len(str(cell)) for row in rows for cell in _sequence__w3_23c(row, "row"))
                chars += sum(len(str(column)) for column in columns)
                if len(rows) > max_table_rows:
                    label = _text__w3_23c(block.get("label", f"tabela {block_index + 1}"), "label", limit=100)
                    overflow_tables.append(label)
                    alerts.append({
                        "code": "table_cut", "page": index + 1,
                        "severity": "high",
                        "message": f"A tabela '{label}' tem {len(rows)} linhas e excede o limite de {max_table_rows}.",
                        "hint": "Divida a tabela em páginas ou reduza o número de linhas visíveis.",
                    })
                visible += 1
            elif kind == "image":
                if not _text__w3_23c(block.get("alt", ""), "alt", limit=200, required=False):
                    alerts.append({
                        "code": "image_without_alt", "page": index + 1,
                        "severity": "medium",
                        "message": "Imagem sem texto alternativo nesta página.",
                        "hint": "Descreva a imagem com alt ou marque-a como decorativa.",
                    })
                visible += 1
            else:
                chars += len(_text__w3_23c(block.get("text", ""), "text", limit=20_000, required=False))
                visible += 1
        total_chars += chars
        if visible == 0:
            alerts.append({
                "code": "empty_page", "page": index + 1, "severity": "high",
                "message": f"A página '{title}' não tem blocos visíveis.",
                "hint": "Remova a página ou inclua conteúdo antes da exportação.",
            })
        if chars > max_chars_per_page:
            alerts.append({
                "code": "page_overflow", "page": index + 1, "severity": "medium",
                "message": f"A página '{title}' tem ~{chars} caracteres, acima do limite local de {max_chars_per_page}.",
                "hint": "Distribua o texto em mais páginas ou reduza tabelas.",
            })
        summaries.append({
            "index": index + 1, "title": title, "blocks": visible,
            "estimated_chars": chars, "overflow_tables": overflow_tables,
        })
    if total_chars > MAX_REPORT_CHARS:
        alerts.append({
            "code": "report_too_large", "page": 0, "severity": "high",
            "message": f"O relatório excede o limite local de {MAX_REPORT_CHARS} caracteres.",
            "hint": "Selecione menos seções antes de gerar a prévia.",
        })
    return {
        "kind": "report-preview", "pages": summaries, "alerts": alerts,
        "ok": not alerts, "estimated_chars": total_chars,
    }



# G-1143 --------------------------------------------------------------------


def reference_index(pages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Índice de citações ``[ref:id]`` dentro do próprio relatório (G-1143)."""
    items = _sequence__w3_23c(pages, "pages")
    definitions: dict[str, dict[str, Any]] = {}
    occurrences: dict[str, list[dict[str, Any]]] = {}
    for page_index, raw_page in enumerate(items):
        page = _mapping__w3_23c(raw_page, f"pages[{page_index}]")
        for block_index, raw_block in enumerate(_sequence__w3_23c(page.get("blocks", []), "blocks")):
            block = _mapping__w3_23c(raw_block, "block")
            if block.get("type") == "reference":
                ref_id = _text__w3_23c(block.get("id"), "reference.id", limit=120)
                definitions[ref_id] = {
                    "id": ref_id,
                    "label": _text__w3_23c(block.get("label", ref_id), "reference.label", limit=200),
                    "page": page_index + 1, "block": block_index + 1,
                }
            for key in ("text", "label", "alt"):
                content = block.get(key, "")
                if not isinstance(content, str):
                    continue
                for match in _REF_PATTERN.finditer(content):
                    ref_id = match.group(1)
                    occurrences.setdefault(ref_id, []).append({
                        "page": page_index + 1, "block": block_index + 1,
                        "offset": match.start(), "field": key,
                    })
    ids = sorted(set(definitions) | set(occurrences))
    references = [
        {
            "id": ref_id,
            "label": definitions.get(ref_id, {}).get("label", ref_id),
            "defined": ref_id in definitions,
            "definition_page": definitions.get(ref_id, {}).get("page"),
            "occurrences": occurrences.get(ref_id, []),
        }
        for ref_id in ids
    ]
    navigation = {
        ref_id: {
            "previous": ids[index - 1] if index > 0 else None,
            "next": ids[index + 1] if index + 1 < len(ids) else None,
        }
        for index, ref_id in enumerate(ids)
    }
    return {
        "kind": "reference-index", "references": references, "navigation": navigation,
        "unresolved": [ref_id for ref_id in ids if ref_id not in definitions],
        "total_occurrences": sum(len(value) for value in occurrences.values()),
    }

def adjacent_reference(index: Mapping[str, Any], ref_id: str,
                       direction: str = "next") -> str | None:
    """Próxima/anterior referência citada, para navegação dentro do relatório."""
    ref_id = _text__w3_23c(ref_id, "ref_id", limit=120)
    direction = _text__w3_23c(direction, "direction", limit=10).lower()
    if direction not in ("next", "previous"):
        raise ValidationError("direction must be 'next' or 'previous'", field="direction")
    navigation = _mapping__w3_23c(index.get("navigation", {}), "navigation")
    entry = _mapping__w3_23c(navigation.get(ref_id, {}), "reference")
    target = entry.get(direction)
    return str(target) if target else None



# G-1144 --------------------------------------------------------------------


def presentation_spec(slides: Sequence[Mapping[str, Any]], *,
                      allowed_fields: Sequence[str],
                      mask_rules: Sequence[Mapping[str, Any]] | None = None,
                      title: str = "") -> dict[str, Any]:
    """Slides com campos previamente selecionados e mascarados (G-1144)."""
    items = _sequence__w3_23c(slides, "slides")
    fields = _sequence__w3_23c(allowed_fields, "allowed_fields")
    if not fields:
        raise ValidationError("allowed_fields is required", field="allowed_fields")
    allowed = [_text__w3_23c(field, "allowed_fields item", limit=200) for field in fields]
    if len(set(allowed)) != len(allowed):
        raise ValidationError("allowed_fields contains duplicates", field="allowed_fields")
    rules = [] if mask_rules is None else _sequence__w3_23c(mask_rules, "mask_rules")
    rendered: list[dict[str, Any]] = []
    masked_summary: list[dict[str, Any]] = []
    for index, raw_slide in enumerate(items):
        slide = _mapping__w3_23c(raw_slide, f"slides[{index}]")
        selected = _mapping__w3_23c(slide.get("fields", {}), f"slides[{index}].fields")
        safe = {key: copy.deepcopy(value) for key, value in selected.items() if key in allowed}
        masked = apply_field_masks(safe, rules)
        for item in masked["masked_fields"]:
            masked_summary.append({"slide": index + 1, **item})
        rendered.append({
            "index": index + 1,
            "title": _text__w3_23c(slide.get("title", f"Slide {index + 1}"), "title", limit=200),
            "fields": masked["value"],
            "masked_fields": masked["masked_fields"],
        })
    return {
        "kind": "presentation", "title": _text__w3_23c(title, "title", limit=200, required=False),
        "slides": rendered, "allowed_fields": allowed, "masked_summary": masked_summary,
        "excluded_private_notes": True,
        "warning": "A apresentação mostra apenas campos listados em allowed_fields.",
        "network": False,
    }

def presentation_safety_report(spec: Mapping[str, Any],
                               private_notes: Sequence[Any]) -> dict[str, Any]:
    """Confere que nenhuma anotação privada aparece no conteúdo dos slides."""
    boundary = note_boundary(private_notes, [])
    serialized = json.dumps(spec, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    leaked = [
        note["id"] for note in boundary["private_notes"]
        if note["text"] and note["text"] in serialized
    ]
    return {
        "safe": not leaked, "leaked_note_ids": leaked,
        "checked_notes": len(boundary["private_notes"]),
    }



# G-1145 --------------------------------------------------------------------

DEMO_DATASET: dict[str, Any] = {
    "case": {
        "id": "DEMO-0001",
        "name": "Caso fictício Aurora",
        "warning": "Dataset fictício, uso exclusivo em demonstração offline.",
        "created_at": "2026-01-05T08:00:00Z",
    },
    "artifacts": [
        {
            "id": "A-1", "kind": "file", "name": "amostra.bin",
            "sha256": hashlib.sha256(b"fictitious sample one").hexdigest(), "size": 4096,
            "observed_at": "2026-01-05T10:00:00Z",
        },
        {
            "id": "A-2", "kind": "file", "name": "registro.bin",
            "sha256": hashlib.sha256(b"fictitious sample two").hexdigest(), "size": 2048,
            "observed_at": "2026-01-05T10:35:00Z",
        },
    ],
    "events": [
        {"at": "2026-01-05T10:00:00Z", "label": "Amostra A-1 registrada", "kind": "coleta"},
        {"at": "2026-01-05T10:35:00Z", "label": "Amostra A-2 registrada", "kind": "coleta"},
        {"at": "2026-01-05T11:00:00Z", "label": "Comparação concluída", "kind": "analise"},
    ],
    "facts": [
        {"id": "F-1", "text": "A amostra A-1 foi registrada antes da A-2.", "source": "DEMO-0001"},
        {"id": "F-2", "text": "As duas amostras têm hashes distintos.", "source": "DEMO-0001"},
    ],
    "notes": [
        {"id": "N-1", "text": "Hipótese interna: conferir ordem dos registros.", "created_at": "2026-01-05T11:10:00Z"},
    ],
}

def walkthrough_steps(dataset: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Passos de demonstração offline com pontos de verificação (G-1145)."""
    data = DEMO_DATASET if dataset is None else _mapping__w3_23c(dataset, "dataset")
    case = _mapping__w3_23c(data.get("case", {}), "case")
    artifacts = _sequence__w3_23c(data.get("artifacts", []), "artifacts")
    first = _mapping__w3_23c(artifacts[0], "artifacts[0]") if artifacts else {}
    return [
        {
            "id": "intro", "title": "Abrir caso fictício", "screen": "casos",
            "instruction": f"Selecione {case.get('id', 'DEMO-0001')} e leia o aviso de dataset fictício.",
            "checkpoint": str(case.get("warning", "")), "ideas": ["G-1145"],
        },
        {
            "id": "hashes", "title": "Conferir hashes", "screen": "evidências",
            "instruction": "Localize a amostra A-1 e copie o SHA-256 exibido.",
            "checkpoint": str(first.get("sha256", "")), "ideas": ["G-1135", "G-1147"],
        },
        {
            "id": "timeline", "title": "Usar a trilha temporal", "screen": "linha-do-tempo",
            "instruction": "Aplique zoom horizontal e abra o marcador de análise.",
            "checkpoint": "11:00:00Z", "ideas": ["G-1139"],
        },
        {
            "id": "masks", "title": "Ver campos mascarados", "screen": "visualização",
            "instruction": "Ative a máscara de demonstração e leia o indicador.",
            "checkpoint": "1 campo(s) mascarado(s)", "ideas": ["G-1141", "G-1144"],
        },
        {
            "id": "notes", "title": "Separar notas e fatos", "screen": "caderno",
            "instruction": "Compare a anotação privada com os fatos compartilháveis.",
            "checkpoint": "0 anotações no payload compartilhável", "ideas": ["G-1140"],
        },
        {
            "id": "help", "title": "Abrir ajuda local", "screen": "ajuda",
            "instruction": "Consulte o tópico do módulo e o glossário de campos.",
            "checkpoint": "docs/W3_23C.md", "ideas": ["G-1147", "G-1148"],
        },
    ]

def walkthrough_progress(completed: Sequence[str], *,
                         steps: Sequence[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Progresso do walkthrough; ids desconhecidos são recusados."""
    planned = walkthrough_steps() if steps is None else _sequence__w3_23c(steps, "steps")
    known = [_text__w3_23c(_mapping__w3_23c(item, "step").get("id", ""), "id", limit=80) for item in planned]
    done = [_text__w3_23c(item, "completed item", limit=80) for item in _sequence__w3_23c(completed, "completed")]
    unknown = [item for item in done if item not in known]
    if unknown:
        raise ValidationError(f"unknown walkthrough steps: {', '.join(unknown)}", field="completed")
    unique = [item for item in known if item in done]
    next_id = next((item for item in known if item not in done), None)
    return {
        "completed": len(unique), "total": len(known),
        "percent": int(round(len(unique) / len(known) * 100)) if known else 0,
        "next": next_id, "done": len(unique) == len(known),
    }



# G-1146 --------------------------------------------------------------------

UI_LOCALES = ("pt-BR", "en")

_PHRASES: dict[str, dict[str, str]] = {
    "masked_fields": {"pt-BR": "Campo(s) mascarado(s)", "en": "Masked field(s)"},
    "private_note": {"pt-BR": "Anotação privada", "en": "Private note"},
    "presentation": {"pt-BR": "Apresentação", "en": "Presentation"},
    "help": {"pt-BR": "Ajuda local", "en": "Local help"},
    "walkthrough": {"pt-BR": "Demonstração offline", "en": "Offline walkthrough"},
    "no_translation": {
        "pt-BR": "O conteúdo analisado não é traduzido pela ferramenta.",
        "en": "Analysed content is not translated by the tool.",
    },
}

def ui_text(locale: str, key: str) -> str:
    """Texto da interface; nunca traduz o conteúdo analisado."""
    locale = _text__w3_23c(locale, "locale", limit=20)
    key = _text__w3_23c(key, "key", limit=60)
    if locale not in UI_LOCALES:
        raise ValidationError(f"unsupported UI locale: {locale}", field="locale")
    entry = _PHRASES.get(key)
    if entry is None:
        raise ValidationError(f"unknown UI phrase: {key}", field="key")
    return entry[locale]

def language_settings(ui_locale: str, content_locale: str, *,
                      available_ui: Sequence[str] = UI_LOCALES) -> dict[str, Any]:
    """Idioma da interface e idioma do conteúdo, independentes (G-1146)."""
    ui_locale = _text__w3_23c(ui_locale, "ui_locale", limit=20)
    content_locale = _text__w3_23c(content_locale, "content_locale", limit=40)
    if ui_locale not in available_ui or ui_locale not in UI_LOCALES:
        raise ValidationError(f"unsupported UI locale: {ui_locale}", field="ui_locale")
    return {
        "kind": "language-settings",
        "ui_locale": ui_locale,
        "content_locale": content_locale,
        "labels": {key: ui_text(ui_locale, key) for key in _PHRASES},
        "content_translated": False,
        "note": ui_text(ui_locale, "no_translation"),
        "network": False,
    }

def with_content_language(record: Mapping[str, Any], content_locale: str) -> dict[str, Any]:
    """Anexa metadado de idioma ao conteúdo sem alterar nenhum texto."""
    data = _mapping__w3_23c(record, "record")
    locale = _text__w3_23c(content_locale, "content_locale", limit=40)
    return {
        "content_language": locale, "content": copy.deepcopy(data),
        "translated_by_tool": False,
    }



# G-1147 --------------------------------------------------------------------

GLOSSARY: dict[str, dict[str, str]] = {
    "sha256": {
        "term": "SHA-256", "definition": "Resumo criptográfico de 256 bits que identifica bytes exatos; não prova autoria.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "evidence, source_reference",
    },
    "source_reference": {
        "term": "Referência de fonte", "definition": "Origem local ou textual registrada para uma observação; sem consulta remota.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "observed_at, sha256",
    },
    "observed_at": {
        "term": "Observado em", "definition": "Instante em que o fenômeno foi visto, conforme a fonte; distinto do instante do registro.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "recorded_at",
    },
    "recorded_at": {
        "term": "Registrado em", "definition": "Instante em que o dado entrou neste workspace, gerado localmente.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "observed_at",
    },
    "latitude": {
        "term": "Latitude", "definition": "Ângulo norte-sul em graus WGS84, de -90 a 90.",
        "reference": "docs/WORLD_MAP_TOOL.md", "see_also": "longitude, northing",
    },
    "longitude": {
        "term": "Longitude", "definition": "Ângulo leste-oeste em graus WGS84, de -180 a 180.",
        "reference": "docs/WORLD_MAP_TOOL.md", "see_also": "latitude, easting",
    },
    "easting": {
        "term": "Easting", "definition": "Coordenada horizontal em metros em um sistema projetado (UTM ou Web Mercator).",
        "reference": "docs/W3_23C.md", "see_also": "northing, longitude",
    },
    "northing": {
        "term": "Northing", "definition": "Coordenada vertical em metros em um sistema projetado.",
        "reference": "docs/W3_23C.md", "see_also": "easting, latitude",
    },
    "threshold": {
        "term": "Limiar de diferença", "definition": "Maior variação por canal de cor ainda considerada igual na comparação de pixels.",
        "reference": "docs/W3_23C.md", "see_also": "pixel, mask",
    },
    "pixel": {
        "term": "Pixel", "definition": "Menor célula endereçável de uma imagem; nesta bancada é identificado por x e y.",
        "reference": "docs/W3_23C.md", "see_also": "threshold",
    },
    "mask": {
        "term": "Máscara", "definition": "Substituição local de caracteres por marcador, sem apagar o campo ou o motivo.",
        "reference": "docs/W3_23C.md", "see_also": "threshold, private_note",
    },
    "private_note": {
        "term": "Anotação privada", "definition": "Texto do operador, marcado como não exportável e separado dos fatos do caso.",
        "reference": "docs/W3_23C.md", "see_also": "case_fact",
    },
    "case_fact": {
        "term": "Fato do caso", "definition": "Afirmação com fonte local, compartilhável dentro do relatório.",
        "reference": "docs/W3_23C.md", "see_also": "private_note, source_reference",
    },
    "reference": {
        "term": "Referência citada", "definition": "Identificador ``[ref:id]`` resolvido dentro do próprio relatório.",
        "reference": "docs/W3_23C.md", "see_also": "case_fact",
    },
    "empty_page": {
        "term": "Página vazia", "definition": "Página sem blocos visíveis na prévia local do relatório.",
        "reference": "docs/W3_23C.md", "see_also": "table_cut",
    },
    "table_cut": {
        "term": "Tabela cortada", "definition": "Tabela com mais linhas do que a prévia consegue mostrar em uma página.",
        "reference": "docs/W3_23C.md", "see_also": "empty_page",
    },
    "ui_locale": {
        "term": "Idioma da interface", "definition": "Idioma dos rótulos da ferramenta; não altera nem traduz o conteúdo analisado.",
        "reference": "docs/UI_I18N.md", "see_also": "content_locale",
    },
    "content_locale": {
        "term": "Idioma do conteúdo", "definition": "Idioma declarado do material analisado, preservado como metadado.",
        "reference": "docs/UI_I18N.md", "see_also": "ui_locale",
    },
    "accessibility_issue": {
        "term": "Falha de acessibilidade", "definition": "Problema medido localmente em uma tela, sem envio de dados para fora.",
        "reference": "docs/ACCESSIBILITY.md", "see_also": "ui_locale",
    },
}

def field_glossary(fields: Sequence[str]) -> dict[str, Any]:
    """Definições locais para campos técnicos (G-1147)."""
    names = [_text__w3_23c(field, "field", limit=120) for field in _sequence__w3_23c(fields, "fields")]
    entries: list[dict[str, Any]] = []
    unknown: list[str] = []
    for name in sorted(dict.fromkeys(names)):
        item = GLOSSARY.get(name)
        if item is None:
            unknown.append(name)
            continue
        entries.append({"field": name, **item})
    return {"kind": "glossary", "entries": entries, "unknown": unknown, "count": len(entries)}

def glossary_markdown(index: Mapping[str, Any]) -> str:
    lines = ["# Glossário local", "", "| Campo | Termo | Definição | Referência |", "| --- | --- | --- | --- |"]
    for item in _sequence__w3_23c(index.get("entries", []), "entries"):
        entry = _mapping__w3_23c(item, "entry")
        cells = [
            str(entry.get("field", "")), str(entry.get("term", "")),
            str(entry.get("definition", "")), str(entry.get("reference", "")),
        ]
        lines.append("| " + " | ".join(value.replace("|", "\\|") for value in cells) + " |")
    return "\n".join(lines) + "\n"



# G-1148 --------------------------------------------------------------------

HELP_TOPICS: dict[str, dict[str, str]] = {
    "pixel-grid": {
        "title": "Grade de pixels", "summary": "Coordenadas x/y sobre a imagem, sem inferência de conteúdo.",
        "doc": "docs/W3_23C.md", "function": "pixel_grid_spec",
    },
    "image-diff": {
        "title": "Diferença visual", "summary": "Comparação numérica de pixels; nenhum reconhecimento facial.",
        "doc": "docs/W3_23C.md", "function": "image_diff_spec",
    },
    "map-scale": {
        "title": "Escala e grade do mapa", "summary": "Grade local e barra de escala, sem tiles remotos.",
        "doc": "docs/W3_23C.md", "function": "map_overlay_spec",
    },
    "coordinates": {
        "title": "Conversão de coordenadas", "summary": "Geográfico, Web Mercator e UTM, calculados localmente.",
        "doc": "docs/W3_23C.md", "function": "convert_coordinates",
    },
    "timeline": {
        "title": "Trilha temporal", "summary": "Zoom horizontal e marcadores de eventos registrados.",
        "doc": "docs/W3_23C.md", "function": "timeline_view",
    },
    "private-notes": {
        "title": "Notas e fatos", "summary": "Anotações privadas nunca entram na exportação do caso.",
        "doc": "docs/W3_23C.md", "function": "note_boundary",
    },
    "masks": {
        "title": "Campos mascarados", "summary": "Indicador local dos campos ocultados na visualização.",
        "doc": "docs/W3_23C.md", "function": "apply_field_masks",
    },
    "report-preview": {
        "title": "Prévia do relatório", "summary": "Alertas de páginas vazias e tabelas cortadas antes da exportação.",
        "doc": "docs/W3_23C.md", "function": "report_preview",
    },
    "references": {
        "title": "Referências citadas", "summary": "Navegação entre citações dentro do relatório.",
        "doc": "docs/W3_23C.md", "function": "reference_index",
    },
    "presentation": {
        "title": "Modo apresentação", "summary": "Somente campos selecionados e mascarados.",
        "doc": "docs/W3_23C.md", "function": "presentation_spec",
    },
    "walkthrough": {
        "title": "Demonstração offline", "summary": "Dataset fictício e passos verificáveis, sem rede.",
        "doc": "docs/W3_23C.md", "function": "walkthrough_steps",
    },
    "languages": {
        "title": "Idiomas", "summary": "Idioma da interface e do conteúdo são independentes.",
        "doc": "docs/W3_23C.md", "function": "language_settings",
    },
    "glossary": {
        "title": "Glossário", "summary": "Definições locais e referências para campos técnicos.",
        "doc": "docs/W3_23C.md", "function": "field_glossary",
    },
    "a11y-panel": {
        "title": "Painel de acessibilidade", "summary": "Falhas medidas por tela, sem envio externo.",
        "doc": "docs/ACCESSIBILITY.md", "function": "G.a11y.audit",
    },
    "layout-restore": {
        "title": "Restauração de layout", "summary": "Recuperação do estado local após falha da interface.",
        "doc": "docs/W3_23C.md", "function": "restore_layout",
    },
}

SCREEN_HELP = {
    "imagens": ("pixel-grid", "image-diff"),
    "mapa": ("map-scale", "coordinates"),
    "linha-do-tempo": ("timeline",),
    "caderno": ("private-notes", "masks"),
    "relatorio": ("report-preview", "references"),
    "apresentacao": ("presentation", "masks"),
    "ajuda": ("walkthrough", "glossary", "languages"),
    "acessibilidade": ("a11y-panel",),
    "sistema": ("layout-restore",),
}

def _local_doc(path: str) -> str:
    value = _text__w3_23c(path, "doc", limit=160)
    if value.startswith("/") or ".." in value.split("/") or "\\" in value:
        raise ValidationError("doc must be a relative repository path", field="doc")
    return value

def contextual_help(topic: str) -> dict[str, Any]:
    """Ajuda contextual apontando para documentação local (G-1148)."""
    key = _text__w3_23c(topic, "topic", limit=80)
    entry = HELP_TOPICS.get(key)
    if entry is None:
        raise ValidationError(f"unknown help topic: {key}", field="topic")
    return {
        "kind": "contextual-help", "topic": key, "title": entry["title"],
        "summary": entry["summary"], "doc": _local_doc(entry["doc"]),
        "module": MODULE if entry["function"] != "G.a11y.audit" else "web/a11y.js",
        "function": entry["function"], "url": None, "network": False,
    }

def help_for_screen(screen: str) -> list[dict[str, Any]]:
    key = _text__w3_23c(screen, "screen", limit=80)
    topics = SCREEN_HELP.get(key)
    if topics is None:
        raise ValidationError(f"unknown screen: {key}", field="screen")
    return [contextual_help(topic) for topic in topics]



# G-1150 --------------------------------------------------------------------

LAYOUT_VERSION = 1

LAYOUT_DEFAULTS: dict[str, Any] = {
    "active_view": "overview",
    "rail_width": 260,
    "panel_width": 340,
    "density": "comfortable",
}

LAYOUT_VIEWS = (
    "overview", "cases", "evidence", "graph", "map", "timeline",
    "report", "settings",
)

LAYOUT_DENSITIES = ("compact", "comfortable")

_LAYOUT_RANGES = {"rail_width": (180, 480), "panel_width": (240, 720)}

def _sanitize_layout(state: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    result = dict(LAYOUT_DEFAULTS)
    for key in ("rail_width", "panel_width"):
        if key not in state:
            continue
        value = state[key]
        low, high = _LAYOUT_RANGES[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            issues.append(f"{key}_invalid")
            continue
        number = int(value)
        result[key] = min(high, max(low, number))
        if number != result[key]:
            issues.append(f"{key}_clamped")
    view = state.get("active_view")
    if view is not None:
        if view in LAYOUT_VIEWS:
            result["active_view"] = view
        else:
            issues.append("active_view_unknown")
    density = state.get("density")
    if density is not None:
        if density in LAYOUT_DENSITIES:
            result["density"] = density
        else:
            issues.append("density_unknown")
    return result, issues

def layout_snapshot(state: Mapping[str, Any], *, version: int = LAYOUT_VERSION) -> dict[str, Any]:
    """Snapshot canônico e com checksum de um estado de layout (G-1150)."""
    version = int(_number(version, "version", minimum=1, maximum=1000, integer=True))
    clean, _ = _sanitize_layout(_mapping__w3_23c(state, "state"))
    payload = json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return {
        "kind": "layout-snapshot", "version": version, "state": clean,
        "checksum": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "bytes": len(payload.encode("utf-8")),
    }

def restore_layout(raw: Any, *, current_version: int = LAYOUT_VERSION) -> dict[str, Any]:
    """Restaura layout após falha; dados corrompidos caem nos padrões locais.

    Aceita um objeto ou uma string JSON. Nunca lança para conteúdo inválido
    dentro do snapshot: cada campo é validado e substituído isoladamente.
    """
    current_version = int(_number(current_version, "current_version", minimum=1, maximum=1000, integer=True))
    issues: list[str] = []
    snapshot: Any = raw
    if isinstance(raw, str):
        if len(raw) > MAX_SNAPSHOT_CHARS:
            return {
                "state": dict(LAYOUT_DEFAULTS), "restored": False,
                "fallback_used": True, "issues": ["snapshot_too_large"],
            }
        try:
            snapshot = json.loads(raw)
        except (ValueError, TypeError):
            return {
                "state": dict(LAYOUT_DEFAULTS), "restored": False,
                "fallback_used": True, "issues": ["invalid_json"],
            }
    if not isinstance(snapshot, Mapping):
        return {
            "state": dict(LAYOUT_DEFAULTS), "restored": False,
            "fallback_used": True, "issues": ["invalid_snapshot"],
        }
    version = snapshot.get("version")
    if version != current_version:
        issues.append("version_mismatch")
    state_value = snapshot.get("state", {})
    if not isinstance(state_value, Mapping):
        issues.append("invalid_state")
        state_value = {}
    clean, field_issues = _sanitize_layout(state_value)
    issues.extend(field_issues)
    checksum = snapshot.get("checksum")
    expected = layout_snapshot(dict(state_value) if isinstance(state_value, Mapping) else {})["checksum"]
    if not isinstance(checksum, str) or checksum != expected:
        issues.append("checksum_mismatch")
    trusted = not issues
    return {
        "state": clean if trusted else dict(LAYOUT_DEFAULTS),
        "restored": trusted,
        "fallback_used": not trusted,
        "issues": issues,
    }

__all__ = [
    'VERSION',
    'BinaryHunk',
    'Bookmark',
    'BookmarkCollection',
    'HistoryEntry',
    'InvestigationTab',
    'JsonDifference',
    'LayoutLibrary',
    'MarkdownNote',
    'MarkdownPreview',
    'NavigationHistory',
    'PanelState',
    'RecentExaminations',
    'RecentItem',
    'SavedLayout',
    'TabWorkspace',
    'WorkspacePanels',
    'compare_binary',
    'compare_cases',
    'compare_json',
    'diff_text',
    'make_bookmark',
    'merge_bookmark_collections',
    'render_markdown',
    'utc_now',
    # G-1135..G-1150 (w3-23c): the original module had no __all__, so every
    # public name was star-importable. Keep that API after the unification.
    'COORDINATE_SYSTEMS',
    'CaseFact',
    'DEMO_DATASET',
    'GLOSSARY',
    'HELP_TOPICS',
    'IDEAS',
    'LAYOUT_DEFAULTS',
    'LAYOUT_DENSITIES',
    'LAYOUT_VERSION',
    'LAYOUT_VIEWS',
    'MASK_CHAR',
    'MAX_DIFF_CELLS',
    'MAX_DIFF_PIXELS',
    'MAX_GRID_CELLS',
    'MAX_GRID_TICKS',
    'MAX_MAP_LINES',
    'MAX_MASK_PATTERN',
    'MAX_MASK_RULES',
    'MAX_REPORT_CHARS',
    'MAX_REPORT_PAGES',
    'MAX_SNAPSHOT_CHARS',
    'MAX_TIMELINE_EVENTS',
    'MODULE',
    'PrivateNote',
    'SCREEN_HELP',
    'UI_LOCALES',
    'adjacent_reference',
    'apply_field_masks',
    'contextual_help',
    'convert_coordinates',
    'field_glossary',
    'glossary_markdown',
    'grid_readout',
    'help_for_screen',
    'image_diff_spec',
    'language_settings',
    'layout_snapshot',
    'map_overlay_spec',
    'note_boundary',
    'pixel_grid_spec',
    'presentation_safety_report',
    'presentation_spec',
    'reference_index',
    'render_diff_svg',
    'render_map_overlay_svg',
    'render_pixel_grid_svg',
    'report_preview',
    'restore_layout',
    'shareable_case_payload',
    'timeline_view',
    'timeline_window',
    'ui_text',
    'walkthrough_progress',
    'walkthrough_steps',
    'with_content_language',
]
