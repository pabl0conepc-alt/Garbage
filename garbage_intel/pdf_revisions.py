"""Read-only inspection of PDF revision chains and incremental updates.

The module parses bytes in memory with the standard library only. It locates
``startxref``/``%%EOF`` markers, reads classic xref tables and xref streams,
follows ``/Prev`` (and hybrid ``/XRefStm``) links, checks offsets and object
counts, and reports which objects changed between adjacent revisions.

The input bytes are never modified. See ``docs/PDF_REVISIONS.md`` for the
public shapes and for the documented parsing limits.
"""

from __future__ import annotations

import base64
import hashlib
import re
import zlib
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from .errors import ValidationError

_MAX_CANDIDATES = 256
_MAX_SECTIONS = 64
_MAX_ENTRIES = 200_000
_MAX_DECODED = 8 * 1024 * 1024
_MAX_OBJECT_SCAN = 1024 * 1024
_MAX_OUTPUT_IDS = 1000
_OFFSET_WINDOW = 32
_SECTION_WINDOW = 2 * 1024 * 1024

_WS = frozenset(b"\x00\t\n\x0c\r ")
_DELIMS = frozenset(b"()<>[]{}/%")
_NAME_BYTES = re.compile(rb"[A-Za-z0-9]")
_NUMBER_RE = re.compile(rb"[+-]?(?:\d+\.\d*|\.\d+|\d+)")
_OBJ_HEADER_RE = re.compile(
    rb"(?<![0-9])(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+obj(?![A-Za-z0-9])"
)
_ENDOBJ_RE = re.compile(rb"(?<![A-Za-z0-9])endobj(?![A-Za-z0-9])")
_STARTXREF_RE = re.compile(
    rb"(?<![A-Za-z])startxref[\x00\t\n\x0c\r ]+(\d{1,12})[\x00\t\n\x0c\r ]+%%EOF"
)
_SUBSECTION_RE = re.compile(rb"(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,10})")
_ENTRY_RE = re.compile(rb"(\d{1,10})[ ]+(\d{1,5})[ ]+([nf])")

_LIMITATIONS = (
    "Apenas xref clássica e xref streams com FlateDecode, ASCIIHexDecode e "
    "ASCII85Decode são interpretados; LZWDecode, JPXDecode, Crypt e arquivos "
    "cifrados são reportados como limite, sem tentar decodificar.",
    "Objetos dentro de object streams (/Type /ObjStm) não são descompactados: "
    "a mudança é detectada pela troca de stream/índice, não pelo conteúdo interno.",
    "A impressão digital compara os bytes brutos entre o cabeçalho 'obj' e o "
    "marcador 'endobj'; conteúdo semanticamente igual com bytes diferentes conta como mudança.",
    "Marcadores startxref/%%EOF dentro de streams são ignorados quando o offset "
    "não aponta para uma seção xref válida; um offset com erro pequeno é corrigido e sinalizado.",
    "Listas de IDs são limitadas a 1000 itens por campo (com flag truncated).",
    "Preditores PNG 10-15 são aplicados; outros esquemas (por exemplo TIFF "
    "Predictor 2) são reportados como limite, sem decodificação silenciosa.",
)


class Ref(NamedTuple):
    """A PDF indirect reference (object number, generation)."""

    num: int
    gen: int


@dataclass
class _Section:
    offset: int
    kind: str
    entries: dict[int, dict[str, Any]] = field(default_factory=dict)
    trailer: dict[str, Any] = field(default_factory=dict)
    prev: int | None = None
    xref_stm: int | None = None
    issues: list[str] = field(default_factory=list)
    offset_errors: list[dict[str, Any]] = field(default_factory=list)
    count_errors: list[dict[str, Any]] = field(default_factory=list)
    offset_corrected: bool = False


@dataclass
class _Revision:
    startxref: int
    eof_offset: int
    section: _Section | None
    chain: list[_Section]
    objects: dict[int, dict[str, Any]]
    issues: list[str] = field(default_factory=list)
    offset_corrected: bool = False
    index: int = 0


def _coerce(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise ValidationError("PDF data must be bytes-like")


def _skip_space(data: bytes, pos: int, end: int) -> int:
    while pos < end:
        char = data[pos]
        if char in _WS:
            pos += 1
        elif char == 0x25:  # PDF comment
            while pos < end and data[pos] not in (0x0A, 0x0D):
                pos += 1
        else:
            break
    return pos


def _parse_name(data: bytes, pos: int, end: int) -> tuple[str, int]:
    pos += 1
    out = bytearray()
    while pos < end and data[pos] not in _WS and data[pos] not in _DELIMS:
        if data[pos] == 0x23 and pos + 2 < end:  # #xx escape
            try:
                out.append(int(data[pos + 1 : pos + 3], 16))
                pos += 3
                continue
            except ValueError:
                pass
        out.append(data[pos])
        pos += 1
    return out.decode("latin-1"), pos


def _parse_literal_string(data: bytes, pos: int, end: int) -> tuple[bytes, int]:
    pos += 1
    depth = 1
    out = bytearray()
    escapes = {
        0x6E: 0x0A,
        0x72: 0x0D,
        0x74: 0x09,
        0x62: 0x08,
        0x66: 0x0C,
    }
    while pos < end and depth:
        char = data[pos]
        if char == 0x5C:
            pos += 1
            if pos >= end:
                break
            escaped = data[pos]
            pos += 1
            if escaped in escapes:
                out.append(escapes[escaped])
            elif 0x30 <= escaped <= 0x37:
                digits = bytearray([escaped])
                while len(digits) < 3 and pos < end and 0x30 <= data[pos] <= 0x37:
                    digits.append(data[pos])
                    pos += 1
                out.append(int(digits.decode("ascii"), 8) & 0xFF)
            elif escaped == 0x0D:
                if pos < end and data[pos] == 0x0A:
                    pos += 1
            elif escaped != 0x0A:
                out.append(escaped)
        elif char == 0x28:
            depth += 1
            out.append(char)
            pos += 1
        elif char == 0x29:
            depth -= 1
            pos += 1
            if depth:
                out.append(0x29)
        else:
            out.append(char)
            pos += 1
    return bytes(out), pos


def _parse_hex_string(data: bytes, pos: int, end: int) -> tuple[bytes, int]:
    pos += 1
    digits = bytearray()
    while pos < end and data[pos] != 0x3E:
        if data[pos] in _WS:
            pos += 1
        elif data[pos] in b"0123456789abcdefABCDEF":
            digits.append(data[pos])
            pos += 1
        else:
            pos += 1
    if pos < end:
        pos += 1
    if len(digits) % 2:
        digits.append(0x30)
    try:
        return bytes.fromhex(digits.decode("ascii")), pos
    except ValueError:
        return b"", pos


def _parse_object(
    data: bytes, pos: int, end: int, depth: int = 0
) -> tuple[Any, int]:
    """Parse a small subset of PDF object syntax, enough for trailers."""
    pos = _skip_space(data, pos, end)
    if pos >= end or depth > 24:
        return None, pos
    char = data[pos]

    if data.startswith(b"<<", pos):
        pos += 2
        result: dict[str, Any] = {}
        while pos < end:
            pos = _skip_space(data, pos, end)
            if pos >= end:
                break
            if data.startswith(b">>", pos):
                pos += 2
                break
            if data[pos : pos + 1] != b"/":
                _, pos = _parse_object(data, pos, end, depth + 1)
                continue
            key, pos = _parse_name(data, pos, end)
            value, pos = _parse_object(data, pos, end, depth + 1)
            result[key] = value
        return result, pos

    if char == 0x5B:  # [
        pos += 1
        result_list: list[Any] = []
        while pos < end:
            pos = _skip_space(data, pos, end)
            if pos >= end:
                break
            if data[pos] == 0x5D:
                pos += 1
                break
            value, next_pos = _parse_object(data, pos, end, depth + 1)
            result_list.append(value)
            if next_pos <= pos:
                pos += 1
            else:
                pos = next_pos
        return result_list, pos

    if char == 0x2F:
        return _parse_name(data, pos, end)
    if char == 0x28:
        return _parse_literal_string(data, pos, end)
    if char == 0x3C:
        return _parse_hex_string(data, pos, end)

    if char in b"+-.0123456789":
        match = _NUMBER_RE.match(data, pos, end)
        if match:
            token = match.group()
            pos = match.end()
            value: Any
            if b"." in token:
                try:
                    value = float(token)
                except ValueError:
                    value = token.decode("latin-1")
            else:
                value = int(token)
                probe = _skip_space(data, pos, end)
                second = _NUMBER_RE.match(data, probe, end)
                if second and b"." not in second.group():
                    after = _skip_space(data, second.end(), end)
                    if (
                        data[after : after + 1] == b"R"
                        and (
                            after + 1 >= end
                            or data[after + 1] in _WS
                            or data[after + 1] in _DELIMS
                        )
                    ):
                        return Ref(value, int(second.group())), after + 1
            return value, pos

    start = pos
    while pos < end and data[pos] not in _WS and data[pos] not in _DELIMS:
        pos += 1
    token = data[start:pos].decode("latin-1")
    if token == "true":
        return True, pos
    if token == "false":
        return False, pos
    if token == "null":
        return None, pos
    return token, pos


def _public_value(value: Any) -> Any:
    if isinstance(value, Ref):
        return f"{value.num} {value.gen} R"
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return [_public_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _public_value(item) for key, item in value.items()}
    return value


def _read_line(data: bytes, pos: int, end: int) -> tuple[bytes, int]:
    if pos >= end:
        return b"", end
    cr = data.find(b"\r", pos, end)
    lf = data.find(b"\n", pos, end)
    found = [item for item in (cr, lf) if item != -1]
    if not found:
        return data[pos:end].strip(), end
    stop = min(found)
    nxt = stop + 1
    if data[stop : stop + 1] == b"\r" and data[nxt : nxt + 1] == b"\n":
        nxt += 1
    return data[pos:stop].strip(), nxt


def _object_header_at(data: bytes, offset: int, obj: int, gen: int) -> bool:
    if offset < 0 or offset >= len(data):
        return False
    for shift in (0, 1, 2):
        pos = offset + shift
        if pos >= len(data):
            break
        if shift and data[pos] not in _WS:
            break
        match = _OBJ_HEADER_RE.match(data, pos)
        if match:
            return (int(match.group(1)), int(match.group(2))) == (obj, gen)
    return False


def _check_offsets(
    data: bytes, entries: dict[int, dict[str, Any]]
) -> list[dict[str, Any]]:
    errors = []
    for obj in sorted(entries):
        entry = entries[obj]
        if entry["type"] != "n":
            continue
        offset = entry["offset"]
        if not _object_header_at(data, offset, obj, entry["generation"]):
            errors.append(
                {
                    "object": obj,
                    "offset": offset,
                    "reason": "offset does not point to the expected object header",
                }
            )
    return errors


def _locate_section(data: bytes, offset: int) -> tuple[int, str] | None:
    if offset < 0 or offset >= len(data):
        return None
    if data.startswith(b"xref", offset):
        return offset, "table"
    if _OBJ_HEADER_RE.match(data, offset):
        return offset, "stream"
    low = max(0, offset - _OFFSET_WINDOW)
    high = min(len(data), offset + _OFFSET_WINDOW + 1)
    index = data.find(b"xref", low, high)
    while index != -1:
        before = data[index - 1 : index]
        after = data[index + 4 : index + 5]
        if (not before or not _NAME_BYTES.fullmatch(before)) and (
            not after or after[0] in _WS or after[0] in _DELIMS
        ):
            return index, "table"
        index = data.find(b"xref", index + 1, high)
    for match in _OBJ_HEADER_RE.finditer(data, low, high):
        return match.start(), "stream"
    return None


def _parse_table(data: bytes, offset: int) -> _Section:
    section = _Section(offset=offset, kind="table")
    end = data.find(b"startxref", offset + 4)
    if end == -1:
        end = len(data)
    end = min(len(data), end, offset + _SECTION_WINDOW)
    pos = _skip_space(data, offset + 4, end)
    if pos < end and data[pos] in (0x0A, 0x0D):
        pos = _read_line(data, pos, end)[1]
    subsection_count = 0
    while pos < end and subsection_count < _MAX_SECTIONS:
        probe = _skip_space(data, pos, end)
        if data.startswith(b"trailer", probe):
            trailer, _ = _parse_object(data, probe + 7, end)
            if isinstance(trailer, dict):
                section.trailer = trailer
            else:
                section.issues.append("xref table has no trailer dictionary")
            break
        line, next_pos = _read_line(data, pos, end)
        pos = next_pos
        if not line:
            continue
        header = _SUBSECTION_RE.fullmatch(line)
        if not header:
            section.issues.append("unexpected line in xref table")
            break
        subsection_count += 1
        start = int(header.group(1))
        declared = int(header.group(2))
        count = declared
        if count > _MAX_ENTRIES:
            section.issues.append("xref subsection exceeds entry limit")
            count = _MAX_ENTRIES
        parsed = 0
        for _index in range(count):
            if pos >= end:
                break
            entry_line, pos = _read_line(data, pos, end)
            entry = _ENTRY_RE.fullmatch(entry_line)
            if not entry:
                break
            obj = start + parsed
            if obj > 0:
                if entry.group(3) == b"n":
                    section.entries[obj] = {
                        "type": "n",
                        "offset": int(entry.group(1)),
                        "generation": int(entry.group(2)),
                        "objstm": None,
                        "index": None,
                    }
                else:
                    section.entries[obj] = {
                        "type": "f",
                        "offset": None,
                        "generation": int(entry.group(2)),
                        "objstm": None,
                        "index": None,
                    }
            parsed += 1
        if parsed != declared:
            section.count_errors.append(
                {
                    "section_start": start,
                    "declared_count": declared,
                    "parsed_count": parsed,
                    "reason": "xref subsection entry count does not match its header",
                }
            )
    else:
        if not section.trailer:
            section.issues.append("xref table has no trailer dictionary")
    section.prev = _as_offset(section.trailer.get("Prev"))
    section.xref_stm = _as_offset(section.trailer.get("XRefStm"))
    section.offset_errors = _check_offsets(data, section.entries)
    return section


def _as_offset(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _inflate(raw: bytes, issues: list[str]) -> bytes:
    try:
        decoder = zlib.decompressobj()
        out = decoder.decompress(raw, _MAX_DECODED + 1)
        if len(out) > _MAX_DECODED or not decoder.eof:
            issues.append("FlateDecode data exceeds limit or is incomplete")
            return b""
        out += decoder.flush(_MAX_DECODED - len(out) + 1)
        return out
    except zlib.error:
        issues.append("invalid FlateDecode data")
        return b""


def _ascii_hex(raw: bytes, issues: list[str]) -> bytes:
    stop = raw.find(b">")
    if stop != -1:
        raw = raw[:stop]
    digits = bytes(char for char in raw if char in b"0123456789abcdefABCDEF")
    if len(digits) % 2:
        digits += b"0"
    try:
        return bytes.fromhex(digits.decode("ascii"))
    except ValueError:
        issues.append("invalid ASCIIHexDecode data")
        return b""


def _ascii_85(raw: bytes, issues: list[str]) -> bytes:
    clean = bytes(char for char in raw if char not in _WS)
    if clean.startswith(b"<~"):
        clean = clean[2:]
    if clean.endswith(b"~>"):
        clean = clean[:-2]
    try:
        return base64.a85decode(clean, adobe=False)
    except (ValueError, base64.binascii.Error):
        issues.append("invalid ASCII85Decode data")
        return b""


def _undo_predictor(raw: bytes, parms: Any, issues: list[str]) -> bytes:
    if isinstance(parms, (list, tuple)):
        parms = parms[0] if parms else {}
    if not isinstance(parms, dict):
        return raw
    predictor = _as_offset(parms.get("Predictor")) or 1
    if predictor == 1:
        return raw
    colors = _as_offset(parms.get("Colors")) or 1
    columns = _as_offset(parms.get("Columns")) or 1
    bits = _as_offset(parms.get("BitsPerComponent")) or 8
    # Only PNG predictors 10-15 use the per-row filter byte layout below.
    # TIFF predictor 2 (and any other value) must not be decoded as PNG: doing
    # so silently shifts every row and yields a wrong, "valid" xref.
    if predictor < 10 or predictor > 15 or bits != 8 or columns < 1 or colors < 1:
        issues.append("unsupported xref stream predictor")
        return raw
    row_length = columns * colors
    out = bytearray()
    previous = bytearray(row_length)
    pos = 0
    while pos + row_length < len(raw):
        mode = raw[pos]
        row = bytearray(raw[pos + 1 : pos + 1 + row_length])
        if mode == 1:
            for i in range(colors, row_length):
                row[i] = (row[i] + row[i - colors]) & 0xFF
        elif mode == 2:
            for i in range(row_length):
                row[i] = (row[i] + previous[i]) & 0xFF
        elif mode == 3:
            for i in range(row_length):
                left = row[i - colors] if i >= colors else 0
                row[i] = (row[i] + ((left + previous[i]) // 2)) & 0xFF
        elif mode == 4:
            for i in range(row_length):
                left = row[i - colors] if i >= colors else 0
                up = previous[i]
                up_left = previous[i - colors] if i >= colors else 0
                estimate = left + up - up_left
                distances = (
                    abs(estimate - left),
                    abs(estimate - up),
                    abs(estimate - up_left),
                )
                best = (left, up, up_left)[distances.index(min(distances))]
                row[i] = (row[i] + best) & 0xFF
        elif mode != 0:
            issues.append("unsupported PNG predictor mode in xref stream")
            return raw
        out.extend(row)
        previous = row
        pos += row_length + 1
    return bytes(out)


def _decode_stream(raw: bytes, dictionary: dict[str, Any], issues: list[str]) -> bytes:
    filters = dictionary.get("Filter")
    if filters is None:
        names: list[str] = []
    elif isinstance(filters, str):
        names = [filters]
    elif isinstance(filters, (list, tuple)):
        names = [item if isinstance(item, str) else "" for item in filters]
    else:
        issues.append("invalid xref stream /Filter")
        return b""
    parms = dictionary.get("DecodeParms")
    if isinstance(parms, dict):
        parms_list: list[Any] = [parms]
    elif isinstance(parms, (list, tuple)):
        parms_list = list(parms)
    else:
        parms_list = []
    for index, name in enumerate(names):
        if name == "FlateDecode":
            raw = _inflate(raw, issues)
            if index < len(parms_list):
                raw = _undo_predictor(raw, parms_list[index], issues)
        elif name == "ASCIIHexDecode":
            raw = _ascii_hex(raw, issues)
        elif name == "ASCII85Decode":
            raw = _ascii_85(raw, issues)
        else:
            issues.append(f"unsupported xref stream filter: {name}")
            return b""
        if not raw and issues:
            return b""
    return raw


def _stream_entries(
    data: bytes, dictionary: dict[str, Any], issues: list[str]
) -> tuple[dict[int, dict[str, Any]], list[dict[str, Any]]]:
    entries: dict[int, dict[str, Any]] = {}
    errors: list[dict[str, Any]] = []
    widths = dictionary.get("W")
    if (
        not isinstance(widths, (list, tuple))
        or len(widths) < 3
        or not all(_as_offset(value) is not None for value in widths[:3])
    ):
        issues.append("xref stream has an invalid /W array")
        return entries, errors
    fields = [_as_offset(value) or 0 for value in widths[:3]]
    row_length = sum(fields)
    if row_length < 1:
        issues.append("xref stream /W fields sum to zero")
        return entries, errors
    index = dictionary.get("Index")
    if index is None:
        size = _as_offset(dictionary.get("Size")) or 0
        pairs = [(0, size)]
    elif isinstance(index, (list, tuple)) and len(index) % 2 == 0:
        pairs = [
            (_as_offset(index[i]) or 0, _as_offset(index[i + 1]) or 0)
            for i in range(0, len(index), 2)
        ]
    else:
        issues.append("xref stream has an invalid /Index array")
        return entries, errors
    declared = sum(count for _, count in pairs)
    parsed_count = len(data) // row_length
    if len(data) % row_length:
        errors.append(
            {
                "section_start": None,
                "declared_count": declared,
                "parsed_count": parsed_count,
                "reason": "xref stream length is not a multiple of the /W field sum",
            }
        )
    pos = 0
    total = 0
    for start, count in pairs:
        for offset_in_section in range(count):
            if total >= _MAX_ENTRIES:
                issues.append("xref stream exceeds entry limit")
                return entries, errors
            if pos + row_length > len(data):
                errors.append(
                    {
                        "section_start": start,
                        "declared_count": declared,
                        "parsed_count": total,
                        "reason": "/Index declares more entries than the stream contains",
                    }
                )
                return entries, errors
            values = []
            for width in fields:
                if width:
                    values.append(int.from_bytes(data[pos : pos + width], "big"))
                else:
                    values.append(0)
                pos += width
            obj = start + offset_in_section
            kind = values[0] if fields[0] else 1
            if kind == 0:
                entries[obj] = {
                    "type": "f",
                    "offset": None,
                    "generation": values[2],
                    "objstm": None,
                    "index": None,
                }
            elif kind == 1:
                entries[obj] = {
                    "type": "n",
                    "offset": values[1],
                    "generation": values[2],
                    "objstm": None,
                    "index": None,
                }
            elif kind == 2:
                entries[obj] = {
                    "type": "c",
                    "offset": None,
                    "generation": 0,
                    "objstm": values[1],
                    "index": values[2],
                }
            else:
                issues.append(f"unknown xref stream entry type: {kind}")
            total += 1
    if total != parsed_count:
        errors.append(
            {
                "section_start": None,
                "declared_count": declared,
                "parsed_count": total,
                "reason": "/Index does not cover every entry in the xref stream",
            }
        )
    return entries, errors


def _parse_stream(data: bytes, offset: int) -> _Section:
    section = _Section(offset=offset, kind="stream")
    match = _OBJ_HEADER_RE.match(data, offset)
    if not match:
        section.issues.append("startxref offset does not point to an xref stream")
        return section
    end = min(len(data), offset + _SECTION_WINDOW)
    pos = _skip_space(data, match.end(), end)
    dictionary, pos = _parse_object(data, pos, end)
    if not isinstance(dictionary, dict):
        section.issues.append("xref stream has no dictionary")
        return section
    section.trailer = dictionary
    section.prev = _as_offset(dictionary.get("Prev"))
    pos = _skip_space(data, pos, end)
    if not data.startswith(b"stream", pos):
        section.issues.append("xref stream has no stream keyword")
        return section
    pos += 6
    if data[pos : pos + 2] == b"\r\n":
        pos += 2
    elif data[pos : pos + 1] in (b"\r", b"\n"):
        pos += 1
    length = _as_offset(dictionary.get("Length"))
    if length is not None and length <= _MAX_DECODED and pos + length <= len(data):
        raw = data[pos : pos + length]
    else:
        stop = data.find(b"endstream", pos, min(len(data), pos + _SECTION_WINDOW))
        if stop == -1:
            section.issues.append("xref stream has no endstream marker")
            return section
        raw = data[pos:stop]
        if length is None or length != len(raw):
            section.issues.append("xref stream /Length does not match the data")
    decoded = _decode_stream(raw, dictionary, section.issues)
    section.entries, section.count_errors = _stream_entries(
        decoded, dictionary, section.issues
    )
    section.offset_errors = _check_offsets(data, section.entries)
    return section


def _parse_section_at(data: bytes, offset: int) -> _Section:
    located = _locate_section(data, offset)
    if located is None:
        section = _Section(offset=max(0, offset), kind="unknown")
        section.issues.append("startxref offset does not point to an xref section")
        return section
    actual, kind = located
    section = _parse_table(data, actual) if kind == "table" else _parse_stream(data, actual)
    if actual != offset:
        section.offset_corrected = True
        section.issues.append(
            f"startxref offset {offset} corrected to {actual}"
        )
    return section


def _add_hybrid_entries(data: bytes, section: _Section, cache: dict[int, _Section]) -> None:
    if section.xref_stm is None:
        return
    stream = cache.get(section.xref_stm)
    if stream is None:
        stream = _parse_section_at(data, section.xref_stm)
        cache[section.xref_stm] = stream
    section.entries.update(stream.entries)


def _analyze(data: bytes) -> list[_Revision]:
    candidates = list(_STARTXREF_RE.finditer(data))[:_MAX_CANDIDATES]
    if not candidates:
        return []
    cache: dict[int, _Section] = {}
    found: dict[int, _Revision] = {}
    for match in candidates:
        declared = int(match.group(1))
        section = cache.get(declared)
        if section is None:
            section = _parse_section_at(data, declared)
            cache[declared] = section
        _add_hybrid_entries(data, section, cache)
        chain: list[_Section] = []
        seen: set[int] = set()
        current: _Section | None = section
        while current is not None and len(chain) < _MAX_SECTIONS:
            if current.offset in seen:
                break
            seen.add(current.offset)
            chain.append(current)
            if current.prev is None:
                break
            following = cache.get(current.prev)
            if following is None:
                following = _parse_section_at(data, current.prev)
                cache[current.prev] = following
            current = following
        issues: list[str] = []
        if len(chain) == _MAX_SECTIONS and chain[-1].prev is not None:
            issues.append("xref /Prev chain truncated at section limit")
        objects: dict[int, dict[str, Any]] = {}
        for item in reversed(chain):
            for obj, entry in item.entries.items():
                objects[obj] = dict(entry)
        key = section.offset
        found[key] = _Revision(
            startxref=declared,
            eof_offset=match.end() - 4,
            section=section,
            chain=chain,
            objects=objects,
            issues=issues,
            offset_corrected=section.offset_corrected,
        )
    revisions = sorted(found.values(), key=lambda item: item.eof_offset)
    for index, revision in enumerate(revisions):
        revision.index = index
    return revisions


def _bounded_ids(values: Any) -> tuple[list[int], bool]:
    ordered = sorted(values)
    return ordered[:_MAX_OUTPUT_IDS], len(ordered) > _MAX_OUTPUT_IDS


def _public_revision(revision: _Revision) -> dict[str, Any]:
    section = revision.section
    count_errors: list[dict[str, Any]] = []
    for item in revision.chain:
        count_errors.extend(dict(error) for error in item.count_errors)
    offset_errors = []
    for item in revision.chain:
        offset_errors.extend(dict(error) for error in item.offset_errors)
    live_ids = [
        obj for obj, entry in revision.objects.items() if entry["type"] != "f"
    ]
    size = section.trailer.get("Size") if section else None
    if isinstance(size, int) and not isinstance(size, bool) and live_ids and max(live_ids) + 1 > size:
        count_errors.append(
            {
                "section_start": section.offset if section else None,
                "declared_count": size,
                "parsed_count": max(live_ids) + 1,
                "reason": "/Size is smaller than the highest object number + 1",
            }
        )
    issues: list[str] = []
    for item in revision.chain:
        for issue in item.issues:
            if issue not in issues:
                issues.append(issue)
    for issue in revision.issues:
        if issue not in issues:
            issues.append(issue)
    object_ids, truncated = _bounded_ids(live_ids)
    own_section = revision.section
    own_in_use = sum(
        1 for entry in own_section.entries.values() if entry["type"] != "f"
    ) if own_section else 0
    return {
        "index": revision.index,
        "revision": revision.index + 1,
        "startxref": revision.startxref,
        "xref_offset": section.offset if section else None,
        "eof_offset": revision.eof_offset,
        "xref_type": section.kind if section else "unknown",
        "prev": section.prev if section else None,
        "size": _public_value(size) if size is not None else None,
        "root": _public_value(section.trailer.get("Root")) if section else None,
        "chain": [item.offset for item in revision.chain],
        "object_count": len(live_ids),
        "new_object_count": own_in_use,
        "object_ids": object_ids,
        "objects_truncated": truncated,
        "offset_errors": offset_errors,
        "count_errors": count_errors,
        "issues": issues,
        "offset_corrected": revision.offset_corrected,
        "valid": bool(
            section is not None
            and section.kind != "unknown"
            and not offset_errors
            and not count_errors
            and not issues
        ),
    }


def _fingerprint(data: bytes, entry: dict[str, Any]) -> Any:
    kind = entry["type"]
    if kind == "f":
        return None
    if kind == "c":
        return ("compressed", entry["objstm"], entry["index"])
    offset = entry["offset"]
    generation = entry["generation"]
    match = _OBJ_HEADER_RE.match(data, offset) if offset is not None and offset < len(data) else None
    if not match:
        for shift in (1, 2):
            if offset is not None and offset + shift < len(data) and data[offset + shift] in _WS:
                match = _OBJ_HEADER_RE.match(data, offset + shift)
                if match:
                    break
    if not match:
        return ("bad-offset", offset, generation)
    start = match.end()
    stop = min(len(data), start + _MAX_OBJECT_SCAN)
    end_match = _ENDOBJ_RE.search(data, start, stop)
    body = data[start : end_match.start()] if end_match else data[start:stop]
    return ("object", generation, hashlib.sha256(body).hexdigest())


def list_revisions(data: bytes | bytearray | memoryview) -> list[dict[str, Any]]:
    """Return one dictionary per ``startxref``/``%%EOF`` pair, in file order.

    The newest revision is last. Objects are resolved through the whole
    ``/Prev`` chain so ``object_count`` reflects the effective document.
    """
    return [_public_revision(item) for item in _analyze(_coerce(data))]


def diff_revisions(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Compare each revision with the previous one by object number.

    ``added``/``removed`` are sets of object numbers that appear/disappear;
    ``changed`` are live objects whose fingerprint differs (new offset with
    different bytes, object stream relocation, or generation change).
    """
    raw = _coerce(data)
    revisions = _analyze(raw)
    steps: list[dict[str, Any]] = []
    for index in range(1, len(revisions)):
        previous = revisions[index - 1]
        current = revisions[index]
        before = {
            obj: _fingerprint(raw, entry)
            for obj, entry in previous.objects.items()
            if entry["type"] != "f"
        }
        after = {
            obj: _fingerprint(raw, entry)
            for obj, entry in current.objects.items()
            if entry["type"] != "f"
        }
        added_ids, added_truncated = _bounded_ids(set(after) - set(before))
        removed_ids, removed_truncated = _bounded_ids(set(before) - set(after))
        common = set(before) & set(after)
        changed_set = {obj for obj in common if before[obj] != after[obj]}
        changed_ids, changed_truncated = _bounded_ids(changed_set)
        steps.append(
            {
                "from": previous.index + 1,
                "to": current.index + 1,
                "added": added_ids,
                "removed": removed_ids,
                "changed": changed_ids,
                "unchanged_count": len(common) - len(changed_set),
                "added_truncated": added_truncated,
                "removed_truncated": removed_truncated,
                "changed_truncated": changed_truncated,
            }
        )
    def union(key: str) -> list[int]:
        return sorted({obj for step in steps for obj in step[key]})

    return {
        "revision_count": len(revisions),
        "steps": steps,
        "added": union("added"),
        "removed": union("removed"),
        "changed": union("changed"),
        "limitations": list(_LIMITATIONS),
    }
