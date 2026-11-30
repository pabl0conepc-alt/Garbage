"""Read-only structural inspection of document containers (G-0354..G-0375).

The module inspects PDF objects and ZIP-based Office/OpenDocument packages with
the Python standard library only.  It never writes files, never opens network
connections and never executes JavaScript, macros, embedded programs or
external targets.  No author/person identities are reconstructed.

G-0351..G-0353 are implemented in :mod:`garbage_intel.pdf_revisions`; this
module starts at G-0354.  See ``docs/W3_08A.md`` for the public shapes, the
security limits and the documented limitations.
"""

from __future__ import annotations

import hashlib
import io
import re
import zlib
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, NamedTuple
from xml.etree import ElementTree as ET

from .errors import ValidationError
from .pdf_revisions import list_revisions as _list_revisions

_MAX_INPUT = 64 * 1024 * 1024
_MAX_OBJECTS = 20_000
_MAX_SCAN = 1024 * 1024
_MAX_STREAM = 4 * 1024 * 1024
_MAX_ZIP_ENTRIES = 1024
_MAX_UNCOMPRESSED = 4 * 1024 * 1024
_MAX_ZIP_TOTAL = 16 * 1024 * 1024
_MAX_XML = 2 * 1024 * 1024
_MAX_OUTPUT = 1000
_MAX_NODES = 500
_MAX_DEPTH = 12
_MAX_DER_DEPTH = 24
_MAX_DER_NODES = 20_000

_WS = frozenset(b"\x00\t\n\x0c\r ")
_DELIMS = frozenset(b"()<>[]{}/%")
_NAME_CHARS = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    b"$&'*+-.=?@^_`|~:"
)
_NUMBER_RE = re.compile(rb"[+-]?(?:\d+\.\d*|\.\d+|\d+)")
_OBJ_HEADER_RE = re.compile(
    rb"(?m)^[\x00\t ]*(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})"
    rb"[\x00\t\n\x0c\r ]+obj(?![A-Za-z0-9])"
)
_ENDOBJ_RE = re.compile(rb"(?<![A-Za-z0-9])endobj(?![A-Za-z0-9])")

_SIGNING_TIME_OID = "1.2.840.113549.1.9.5"
_TSTINFO_OID = "1.2.840.113549.1.9.16.1.4"
_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}

_PDF_LIMITATIONS = (
    "Análise puramente estrutural: JavaScript, ações automáticas, anexos, "
    "macros e destinos externos nunca são executados ou acessados.",
    "Os bytes de entrada não são alterados; nenhum arquivo é gravado em disco.",
    "Objetos dentro de object streams (/ObjStm) não são expandidos; sua "
    "presença é contada como stream comprimido.",
    "Certificados são exibidos por metadados técnicos (serial, validade, DN e "
    "SHA-256); não há verificação criptográfica nem atribuição de pessoas.",
)

_ZIP_LIMITATIONS = (
    "Conteúdo de pacotes ZIP é lido apenas em memória, com limites de tamanho; "
    "nenhum destino externo é acessado e nenhum recurso é extraído para disco.",
    "Nomes de autores de comentários/revisões não são reconstruídos.",
)


class Name(str):
    """A PDF name object (``/Name``), distinct from a literal string."""


class Keyword(str):
    """An unparsed PDF keyword token."""


class Ref(NamedTuple):
    """A PDF indirect reference."""

    num: int
    gen: int


@dataclass
class _PdfObject:
    number: int
    generation: int
    offset: int
    dictionary: dict[str, Any]
    dict_end: int
    stream: bytes | None
    body_end: int


@dataclass
class _Pdf:
    data: bytes
    objects: dict[int, _PdfObject]
    instances: list[_PdfObject]
    trailer: dict[str, Any]
    revisions: list[dict[str, Any]]
    issues: list[str] = field(default_factory=list)


@dataclass
class _DerNode:
    tag: int
    value: bytes
    children: list["_DerNode"]
    start: int
    end: int


@dataclass
class _Zip:
    names: list[str]
    data: dict[str, bytes | None]
    compressed: dict[str, bool]
    issues: list[str] = field(default_factory=list)


def _coerce(data: Any) -> bytes:
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, (bytearray, memoryview)):
        raw = bytes(data)
    else:
        raise ValidationError("Document data must be bytes-like")
    if len(raw) > _MAX_INPUT:
        raise ValidationError("Document data exceeds the 64 MiB limit")
    return raw


def _bounded(values: list[Any] | set[Any]) -> tuple[list[Any], bool]:
    ordered = sorted(values, key=str)
    return ordered[:_MAX_OUTPUT], len(ordered) > _MAX_OUTPUT


def _skip_ws(data: bytes, pos: int, end: int) -> int:
    while pos < end:
        byte = data[pos]
        if byte in _WS:
            pos += 1
        elif byte == 0x25:  # % comment
            while pos < end and data[pos] not in (10, 13):
                pos += 1
        else:
            break
    return pos


def _read_name(data: bytes, pos: int, end: int) -> tuple[Name, int]:
    pos += 1
    start = pos
    while pos < end and data[pos] not in _WS and data[pos] not in _DELIMS:
        pos += 1
    raw = data[start:pos]
    out = bytearray()
    index = 0
    while index < len(raw):
        if raw[index] == 0x23 and index + 2 < len(raw):
            try:
                out.append(int(raw[index + 1 : index + 3], 16))
                index += 3
                continue
            except ValueError:
                pass
        out.append(raw[index])
        index += 1
    return Name(out.decode("latin-1")), pos


def _read_literal(data: bytes, pos: int, end: int) -> tuple[bytes, int]:
    pos += 1
    level = 1
    out = bytearray()
    escapes = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}
    while pos < end and level:
        byte = data[pos]
        if byte == 0x5C:
            pos += 1
            if pos >= end:
                break
            byte = data[pos]
            if byte in escapes:
                out.append(escapes[byte])
                pos += 1
            elif 0x30 <= byte <= 0x37:
                digits = bytearray()
                while (
                    pos < end
                    and len(digits) < 3
                    and 0x30 <= data[pos] <= 0x37
                ):
                    digits.append(data[pos])
                    pos += 1
                out.append(int(digits, 8) & 0xFF)
            elif byte == 10:
                pos += 1
            elif byte == 13:
                pos += 1
                if pos < end and data[pos] == 10:
                    pos += 1
            else:
                out.append(byte)
                pos += 1
        elif byte == 0x28:
            level += 1
            out.append(byte)
            pos += 1
        elif byte == 0x29:
            level -= 1
            pos += 1
            if level:
                out.append(byte)
        else:
            out.append(byte)
            pos += 1
    return bytes(out), pos


def _read_hex(data: bytes, pos: int, end: int) -> tuple[bytes, int]:
    pos += 1
    digits = bytearray()
    while pos < end and data[pos] != 0x3E:
        byte = data[pos]
        if byte in _WS:
            pos += 1
            continue
        if chr(byte) in "0123456789abcdefABCDEF":
            digits.append(byte)
        pos += 1
    if len(digits) % 2:
        digits.append(0x30)
    try:
        value = bytes.fromhex(digits.decode("ascii"))
    except ValueError:
        value = b""
    return value, min(pos + 1, end)


def _read_dict(data: bytes, pos: int, end: int, depth: int = 0) -> tuple[dict[str, Any], int]:
    pos += 2
    out: dict[str, Any] = {}
    while pos < end and depth <= _MAX_DEPTH:
        pos = _skip_ws(data, pos, end)
        if pos + 1 < end and data[pos] == 0x3E and data[pos + 1] == 0x3E:
            return out, pos + 2
        if pos >= end:
            break
        if data[pos] != 0x2F:
            pos += 1
            continue
        key, pos = _read_name(data, pos, end)
        value, pos = _read_value(data, pos, end, depth + 1)
        out[str(key)] = value
    return out, pos


def _read_value(data: bytes, pos: int, end: int, depth: int = 0) -> tuple[Any, int]:
    pos = _skip_ws(data, pos, end)
    if pos >= end or depth > _MAX_DEPTH:
        return None, pos
    byte = data[pos]
    if byte == 0x2F:
        return _read_name(data, pos, end)
    if byte == 0x28:
        return _read_literal(data, pos, end)
    if byte == 0x3C:
        if pos + 1 < end and data[pos + 1] == 0x3C:
            return _read_dict(data, pos, end, depth + 1)
        return _read_hex(data, pos, end)
    if byte == 0x5B:  # [
        values: list[Any] = []
        pos += 1
        while pos < end and len(values) <= _MAX_OUTPUT:
            pos = _skip_ws(data, pos, end)
            if pos >= end:
                break
            if data[pos] == 0x5D:
                pos += 1
                break
            before = pos
            value, pos = _read_value(data, pos, end, depth + 1)
            if value is not None:
                values.append(value)
            elif pos <= before:
                pos += 1
        return values, pos
    if byte in b"+-.0123456789":
        match = _NUMBER_RE.match(data, pos, end)
        if match:
            token = match.group(0)
            try:
                number: Any = (
                    float(token)
                    if b"." in token or b"e" in token.lower()
                    else int(token)
                )
            except ValueError:
                number = None
            after = match.end()
            probe = _skip_ws(data, after, end)
            second = _NUMBER_RE.match(data, probe, end)
            if second is not None and number is not None:
                tail = _skip_ws(data, second.end(), end)
                if (
                    tail < end
                    and data[tail] == 0x52
                    and (tail + 1 >= end or data[tail + 1] not in _NAME_CHARS)
                ):
                    try:
                        return Ref(int(number), int(second.group(0))), tail + 1
                    except ValueError:
                        pass
            return number, after
    start = pos
    while pos < end and data[pos] not in _WS and data[pos] not in _DELIMS:
        pos += 1
    token = data[start:pos]
    if token == b"true":
        return True, pos
    if token == b"false":
        return False, pos
    if token == b"null":
        return None, pos
    return Keyword(token.decode("latin-1", "replace")), pos


def _scan_objects(data: bytes) -> tuple[dict[int, _PdfObject], list[_PdfObject], list[str]]:
    latest: dict[int, _PdfObject] = {}
    instances: list[_PdfObject] = []
    issues: list[str] = []
    for match in _OBJ_HEADER_RE.finditer(data):
        if len(instances) >= _MAX_OBJECTS:
            issues.append(f"object scan stopped at {_MAX_OBJECTS} instances")
            break
        number = int(match.group(1))
        generation = int(match.group(2))
        start = match.end()
        limit = min(len(data), start + _MAX_SCAN)
        end_match = _ENDOBJ_RE.search(data, start, limit)
        if end_match is None:
            continue
        body_end = end_match.start()
        dict_pos = _skip_ws(data, start, body_end)
        dictionary: dict[str, Any] = {}
        dict_end = dict_pos
        if (
            dict_pos + 1 < body_end
            and data[dict_pos] == 0x3C
            and data[dict_pos + 1] == 0x3C
        ):
            dictionary, dict_end = _read_dict(data, dict_pos, body_end)
        stream_pos = _skip_ws(data, dict_end, body_end)
        stream: bytes | None = None
        if data[stream_pos : stream_pos + 6] == b"stream":
            cursor = stream_pos + 6
            if data[cursor : cursor + 2] == b"\r\n":
                cursor += 2
            elif cursor < body_end and data[cursor] in (10, 13):
                cursor += 1
            stop = data.find(b"endstream", cursor, body_end)
            if stop == -1:
                stop = body_end
                issues.append(f"object {number}: endstream not found")
            stream = data[cursor:stop]
            if len(stream) > _MAX_STREAM:
                stream = stream[:_MAX_STREAM]
                issues.append(f"object {number}: stream truncated")
        obj = _PdfObject(
            number, generation, match.start(), dictionary, dict_end, stream, body_end
        )
        instances.append(obj)
        latest[number] = obj
    return latest, instances, issues


def _name_of(value: Any) -> str | None:
    if isinstance(value, Name):
        return str(value)
    if isinstance(value, (list, tuple)):
        for item in value:
            name = _name_of(item)
            if name is not None:
                return name
    return None


def _find_trailer(data: bytes, objects: dict[int, _PdfObject]) -> dict[str, Any]:
    position = data.rfind(b"trailer")
    if position != -1:
        cursor = _skip_ws(data, position + 7, len(data))
        if data[cursor : cursor + 2] == b"<<":
            dictionary, _ = _read_dict(data, cursor, len(data))
            if dictionary:
                return dictionary
    for obj in sorted(objects.values(), key=lambda item: item.offset, reverse=True):
        if _name_of(obj.dictionary.get("Type")) == "XRef":
            return dict(obj.dictionary)
    return {}


def _analyze_pdf(data: bytes) -> _Pdf:
    objects, instances, issues = _scan_objects(data)
    revisions = _list_revisions(data)
    trailer = _find_trailer(data, objects)
    return _Pdf(data, objects, instances, trailer, revisions, issues)


def _deref(pdf: _Pdf, value: Any) -> Any:
    if isinstance(value, Ref):
        obj = pdf.objects.get(value.num)
        return obj.dictionary if obj is not None else None
    return value


def _walk_refs(
    pdf: _Pdf,
    value: Any,
    visited: set[int],
    truncated: list[bool],
    depth: int = 0,
) -> None:
    if depth > _MAX_DEPTH or len(visited) >= _MAX_NODES:
        truncated[0] = True
        return
    if isinstance(value, Ref):
        if value.num in visited:
            return
        visited.add(value.num)
        obj = pdf.objects.get(value.num)
        if obj is not None:
            _walk_refs(pdf, obj.dictionary, visited, truncated, depth + 1)
    elif isinstance(value, dict):
        for item in value.values():
            _walk_refs(pdf, item, visited, truncated, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _walk_refs(pdf, item, visited, truncated, depth + 1)


def _pdf_date(raw: Any) -> dict[str, Any]:
    if isinstance(raw, bytes):
        text = raw.decode("latin-1", "replace")
    elif isinstance(raw, str):
        text = raw
    else:
        return {"raw": None, "iso": None, "warning": "no date value"}
    text = text.strip()
    if text.startswith("D:"):
        text = text[2:]
    match = re.match(
        r"^(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
        r"([Zz+-]?)(\d{2})?'?(\d{2})?'?",
        text,
    )
    if match is None:
        return {"raw": text, "iso": None, "warning": "unparsable PDF date"}
    year, month, day, hour, minute, second = (
        int(match.group(index) or ("01" if index in (2, 3) else "00"))
        for index in range(1, 7)
    )
    zone = match.group(7)
    tzinfo: timezone | None = None
    if zone in ("Z", "z"):
        tzinfo = timezone.utc
    elif zone in ("+", "-"):
        try:
            delta = timedelta(
                hours=int(match.group(8) or "0"),
                minutes=int(match.group(9) or "0"),
            )
            tzinfo = timezone(delta if zone == "+" else -delta)
        except ValueError:
            tzinfo = None
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=tzinfo)
        return {
            "raw": text,
            "iso": moment.isoformat(),
            "epoch": int(moment.timestamp()),
        }
    except ValueError:
        return {"raw": text, "iso": None, "warning": "invalid calendar date"}


def _der_read(blob: bytes, pos: int, end: int, depth: int = 0) -> _DerNode | None:
    if pos >= end or depth > _MAX_DER_DEPTH:
        return None
    tag = blob[pos]
    if tag & 0x1F == 0x1F:
        return None
    cursor = pos + 1
    if cursor >= end:
        return None
    length = blob[cursor]
    cursor += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or cursor + count > end:
            return None
        length = int.from_bytes(blob[cursor : cursor + count], "big")
        cursor += count
    if length < 0 or cursor + length > end:
        return None
    value_start = cursor
    value_end = cursor + length
    children: list[_DerNode] = []
    if tag & 0x20:
        inner = value_start
        while inner < value_end and len(children) < _MAX_DER_NODES:
            child = _der_read(blob, inner, value_end, depth + 1)
            if child is None:
                break
            children.append(child)
            inner = child.end
    return _DerNode(tag, blob[value_start:value_end], children, pos, value_end)


def _der_walk(
    node: _DerNode | None, parent: _DerNode | None = None, index: int = 0
) -> Iterator[tuple[_DerNode, _DerNode | None, int]]:
    if node is None:
        return
    yield node, parent, index
    for position, child in enumerate(node.children):
        yield from _der_walk(child, node, position)


def _der_oid(node: _DerNode) -> str | None:
    if node.tag != 0x06 or not node.value:
        return None
    values: list[int] = []
    current = 0
    for byte in node.value:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(current)
            current = 0
    if not values:
        return None
    first = values.pop(0)
    major = min(first // 40, 2)
    return ".".join(str(value) for value in [major, first - major * 40] + values)


def _der_time(node: _DerNode) -> str | None:
    if node.tag not in (0x17, 0x18):
        return None
    text = node.value.decode("ascii", "replace")
    try:
        if node.tag == 0x17:
            moment = datetime.strptime(text[:12], "%y%m%d%H%M%S")
        else:
            moment = datetime.strptime(text[:14], "%Y%m%d%H%M%S")
        return moment.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return None


def _der_name(node: _DerNode) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for rdn in node.children:
        for attribute in rdn.children:
            if len(attribute.children) < 2:
                continue
            oid = _der_oid(attribute.children[0])
            text = attribute.children[1].value.decode("utf-8", "replace").strip()
            key = _OID_NAMES.get(oid or "", oid or "?")
            result.setdefault(key, []).append(text[:120])
    return result


def _cert_summary(node: _DerNode, blob: bytes) -> dict[str, Any] | None:
    if not node.children or not node.children[0].children:
        return None
    parts = node.children[0].children
    index = 0
    if parts and parts[0].tag == 0xA0:
        index += 1
    if len(parts) < index + 4:
        return None
    serial = parts[index]
    issuer = parts[index + 2]
    validity = parts[index + 3]
    subject = parts[index + 4] if len(parts) > index + 4 else None
    if serial.tag != 0x02 or issuer.tag != 0x30 or validity.tag != 0x30:
        return None
    times = [
        _der_time(child)
        for child in validity.children
        if child.tag in (0x17, 0x18)
    ]
    return {
        "serial": serial.value.hex()[:64] or None,
        "subject": _der_name(subject) if subject is not None else {},
        "issuer": _der_name(issuer),
        "not_before": times[0] if times else None,
        "not_after": times[1] if len(times) > 1 else None,
        "sha256": hashlib.sha256(blob[node.start : node.end]).hexdigest(),
    }


def _extract_certificates(blob: bytes) -> list[dict[str, Any]]:
    certificates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in list(re.finditer(rb"\x30[\x81\x82\x83]", blob))[:64]:
        node = _der_read(blob, match.start(), len(blob))
        if node is None:
            continue
        summary = _cert_summary(node, blob)
        if summary is None or summary["sha256"] in seen:
            continue
        seen.add(summary["sha256"])
        certificates.append(summary)
    return certificates


def _order_certificate_chain(
    certificates: list[dict[str, Any]],
) -> tuple[list[str], int]:
    """Order embedded certificates by matching issuer DN to subject DN."""
    if not certificates:
        return [], 0

    def identity(name: dict[str, list[str]]) -> tuple[Any, ...]:
        return tuple(sorted((key, tuple(value)) for key, value in name.items()))

    issuer_index: dict[tuple[Any, ...], dict[str, Any]] = {}
    for item in certificates:
        issuer_index.setdefault(identity(item["issuer"]), item)
    issued_subjects = {
        identity(item["issuer"])
        for item in certificates
        if identity(item["issuer"]) != identity(item["subject"])
    }
    roots = [
        item
        for item in certificates
        if identity(item["subject"]) not in issued_subjects
    ]
    ordered = list(roots or certificates[:1])
    seen = {item["sha256"] for item in ordered}
    links = 0
    for _ in range(len(certificates) - len(ordered)):
        last = ordered[-1]
        child = issuer_index.get(identity(last["subject"]))
        if child is None or child["sha256"] in seen:
            break
        ordered.append(child)
        seen.add(child["sha256"])
        links += 1
    return [item["sha256"] for item in ordered], links


def _signature_times(blob: bytes) -> dict[str, Any]:
    root = _der_read(blob, 0, len(blob))
    if root is None:
        return {"signing_time": None, "timestamp_token_time": None, "warning": "no DER structure"}
    signing_time: str | None = None
    token_time: str | None = None
    for node, parent, index in _der_walk(root):
        if node.tag != 0x06:
            continue
        oid = _der_oid(node)
        if parent is None or index + 1 >= len(parent.children):
            continue
        following = parent.children[index + 1]
        if oid == _SIGNING_TIME_OID:
            for candidate, _, _ in _der_walk(following):
                value = _der_time(candidate)
                if value is not None:
                    signing_time = value
                    break
        elif oid == _TSTINFO_OID:
            inner = _der_read(following.value, 0, len(following.value))
            for candidate, _, _ in _der_walk(inner):
                value = _der_time(candidate)
                if value is not None:
                    token_time = value
                    break
    return {"signing_time": signing_time, "timestamp_token_time": token_time}


def _compare_times(
    declared: dict[str, Any], signing: str | None, token: str | None
) -> dict[str, Any]:
    def epoch(value: str | None) -> int | None:
        if value is None:
            return None
        try:
            return int(datetime.fromisoformat(value).timestamp())
        except ValueError:
            return None

    declared_epoch = declared.get("epoch")
    signing_epoch = epoch(signing)
    token_epoch = epoch(token)
    deltas: dict[str, Any] = {}
    if isinstance(declared_epoch, int) and signing_epoch is not None:
        deltas["signing_minus_declared_seconds"] = signing_epoch - declared_epoch
    if isinstance(declared_epoch, int) and token_epoch is not None:
        deltas["token_minus_declared_seconds"] = token_epoch - declared_epoch
    if signing_epoch is not None and token_epoch is not None:
        deltas["token_minus_signing_seconds"] = token_epoch - signing_epoch
    known = [value for value in (declared_epoch, signing_epoch, token_epoch) if value is not None]
    consistent = bool(known) and (max(known) - min(known) <= 60)
    return {
        "declared": declared,
        "signing_time": signing,
        "timestamp_token_time": token,
        "deltas_seconds": deltas,
        "consistent_within_60s": consistent if len(known) > 1 else None,
    }


def _open_zip(raw: bytes) -> _Zip:
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ValidationError(f"Not a readable ZIP container: {type(exc).__name__}") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > _MAX_ZIP_ENTRIES:
            raise ValidationError(f"ZIP has more than {_MAX_ZIP_ENTRIES} entries")
        names: list[str] = []
        contents: dict[str, bytes | None] = {}
        compressed: dict[str, bool] = {}
        issues: list[str] = []
        total = 0
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            names.append(name)
            compressed[name] = info.compress_type != zipfile.ZIP_STORED
            if info.file_size > _MAX_UNCOMPRESSED:
                contents[name] = None
                issues.append(f"entry exceeds {_MAX_UNCOMPRESSED} bytes, skipped: {name}")
                continue
            try:
                with archive.open(info) as handle:
                    chunk = handle.read(_MAX_UNCOMPRESSED + 1)
            except Exception as exc:  # zip CRC/encryption errors are data, not code
                contents[name] = None
                issues.append(f"cannot read {name}: {type(exc).__name__}")
                continue
            if len(chunk) > _MAX_UNCOMPRESSED:
                contents[name] = None
                issues.append(f"entry exceeds {_MAX_UNCOMPRESSED} bytes, skipped: {name}")
                continue
            total += len(chunk)
            if total > _MAX_ZIP_TOTAL:
                issues.append("total uncompressed read limit reached")
                break
            contents[name] = chunk
    return _Zip(names, contents, compressed, issues)


def _parse_xml(container: _Zip, name: str) -> ET.Element | None:
    payload = container.data.get(name)
    if not isinstance(payload, bytes) or len(payload) > _MAX_XML:
        return None
    try:
        return ET.fromstring(payload)
    except ET.ParseError:
        return None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _attribute(element: ET.Element, local_name: str) -> str | None:
    for key, value in element.attrib.items():
        if _local(key) == local_name:
            return value
    return None


def _iter_local(root: ET.Element, local_name: str) -> Iterator[ET.Element]:
    for element in root.iter():
        if _local(element.tag) == local_name:
            yield element


def _text(element: ET.Element | None) -> str:
    if element is None:
        return ""
    return "".join(element.itertext()).strip()[:500]


def _full_text(element: ET.Element | None) -> str:
    if element is None:
        return ""
    return "".join(element.itertext()).strip()


def _cfb_stream_names(data: bytes) -> list[str]:
    """Return stream names from a Compound File Binary directory (no decoding)."""
    if data[:8] != bytes.fromhex("d0cf11e0a1b11ae1"):
        return []
    sector_size = 1 << int.from_bytes(data[30:32], "little")
    first_directory = int.from_bytes(data[48:52], "little")
    first_fat = int.from_bytes(data[76:80], "little")
    if sector_size < 512 or sector_size > 4096:
        return []
    fat: list[int] = []
    cursor = (first_fat + 1) * sector_size
    for _ in range(256):
        if cursor + sector_size > len(data):
            break
        fat.extend(
            int.from_bytes(data[offset : offset + 4], "little")
            for offset in range(cursor, cursor + sector_size, 4)
        )
        cursor += sector_size
    names: list[str] = []
    seen: set[int] = set()
    sector = first_directory
    for _ in range(256):
        if sector in seen or sector >= 0xFFFFFFFA:
            break
        seen.add(sector)
        start = (sector + 1) * sector_size
        if start + sector_size > len(data):
            break
        for offset in range(start, start + sector_size, 128):
            entry = data[offset : offset + 128]
            if len(entry) < 128:
                break
            name_length = int.from_bytes(entry[64:66], "little")
            kind = entry[66]
            if kind != 2 or name_length < 2 or name_length > 64:
                continue
            try:
                name = entry[: name_length - 2].decode("utf-16-le")
            except UnicodeDecodeError:
                continue
            if name:
                names.append(name[:200])
        if sector >= len(fat):
            break
        sector = fat[sector]
    return names


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


# --------------------------------------------------------------------------
# PDF: G-0354 and G-0366 -- object graph, orphans and bounded tree viewer
# --------------------------------------------------------------------------


def pdf_orphan_objects(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0354: objects present in the file but absent from the final xref."""
    pdf = _analyze_pdf(_coerce(data))
    live = set(pdf.revisions[-1]["object_ids"]) if pdf.revisions else set()
    physical = set(pdf.objects)
    # Sem cadeia de xref válida não há conjunto de objetos vivos confiável:
    # afirmar que todo objeto físico é órfão seria uma conclusão infundada.
    orphans = sorted(physical - live) if pdf.revisions else []
    reached: set[int] = set()
    truncated = [False]
    root = _deref(pdf, pdf.trailer.get("Root"))
    _walk_refs(pdf, root, reached, truncated)
    unreachable = sorted(physical - reached)
    orphan_ids, orphan_truncated = _bounded(orphans)
    unreachable_ids, unreachable_truncated = _bounded(unreachable)
    issues = list(pdf.issues)
    if not pdf.revisions:
        issues.append("no valid xref chain; orphan objects are not asserted")
    return {
        "revision_count": len(pdf.revisions),
        "final_xref_found": bool(pdf.revisions),
        "physical_object_count": len(physical),
        "live_object_count": len(live),
        "orphan_objects": orphan_ids,
        "orphan_count": len(orphans),
        "orphans_truncated": orphan_truncated,
        "unreachable_from_catalog": unreachable_ids,
        "unreachable_count": len(unreachable),
        "unreachable_truncated": unreachable_truncated,
        "traversal_truncated": truncated[0],
        "issues": issues,
        "limitations": [
            "Objetos comprimidos em /ObjStm não são contados como objetos físicos.",
            "Um PDF sem xref válida produz final_xref_found=false; nenhum órfão é afirmado.",
        ],
    }


def pdf_object_tree(
    data: bytes | bytearray | memoryview,
    *,
    max_depth: int = 6,
    max_nodes: int = 200,
) -> dict[str, Any]:
    """G-0366: bounded object tree rooted at the document catalog."""
    pdf = _analyze_pdf(_coerce(data))
    depth_limit = max(0, min(int(max_depth), _MAX_DEPTH))
    node_limit = max(1, min(int(max_nodes), _MAX_NODES))
    counter = [0]
    truncated = [False]
    seen: set[int] = set()

    def build(value: Any, depth: int) -> dict[str, Any] | None:
        if depth > depth_limit or counter[0] >= node_limit:
            truncated[0] = True
            return None
        if isinstance(value, Ref):
            if value.num in seen:
                return None
            seen.add(value.num)
            counter[0] += 1
            obj = pdf.objects.get(value.num)
            children = []
            if obj is not None:
                for key, item in obj.dictionary.items():
                    child = build(item, depth + 1)
                    if child is not None:
                        children.append({"key": key, **child})
            return {
                "object": value.num,
                "type": _name_of(obj.dictionary.get("Type")) if obj else None,
                "depth": depth,
                "children": children,
            }
        if isinstance(value, dict):
            children = []
            for key, item in value.items():
                child = build(item, depth + 1)
                if child is not None:
                    children.append({"key": key, **child})
            return {"object": None, "type": None, "depth": depth, "children": children}
        if isinstance(value, (list, tuple)):
            children = []
            for position, item in enumerate(value):
                child = build(item, depth + 1)
                if child is not None:
                    children.append({"key": str(position), **child})
            return {"object": None, "type": None, "depth": depth, "children": children}
        return None

    root = build(pdf.trailer.get("Root"), 0)
    return {
        "root": root,
        "max_depth": depth_limit,
        "max_nodes": node_limit,
        "nodes_rendered": counter[0],
        "truncated": truncated[0],
        "limitations": [
            "A árvore é limitada por profundidade e número de nós; ciclos são cortados.",
            "Apenas referências indiretas presentes em objetos físicos são exibidas.",
        ],
    }


def pdf_object_tree_text(
    data: bytes | bytearray | memoryview,
    *,
    max_depth: int = 6,
    max_nodes: int = 200,
) -> str:
    """Render :func:`pdf_object_tree` as an ASCII tree with depth limits."""
    tree = pdf_object_tree(data, max_depth=max_depth, max_nodes=max_nodes)
    lines: list[str] = []

    def render(node: dict[str, Any] | None, prefix: str = "", last: bool = True) -> None:
        if node is None:
            return
        label = f"obj {node['object']}" if node["object"] is not None else "inline"
        if node["type"]:
            label += f" /{node['type']}"
        lines.append(prefix + ("└── " if last else "├── ") + label)
        children = [child for child in node["children"] if isinstance(child, dict)]
        for position, child in enumerate(children):
            render(child, prefix + ("    " if last else "│   "), position == len(children) - 1)

    render(tree["root"], "", True)
    if tree["truncated"]:
        lines.append("... (limit reached)")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# PDF: G-0355..G-0357 -- actions, AcroForm and XFA
# --------------------------------------------------------------------------


def pdf_actions(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0355: catalogue automatic actions without triggering any of them."""
    pdf = _analyze_pdf(_coerce(data))
    triggers = ("OpenAction", "AA", "A", "Next", "O", "C", "PV", "PI", "PC")
    actions: list[dict[str, Any]] = []
    for obj in pdf.instances:
        for key in triggers:
            container = _deref(pdf, obj.dictionary.get(key))
            candidates: list[Any] = []
            if isinstance(container, dict):
                if key != "AA":
                    candidates.append(container)
                for action_key, action in container.items():
                    if key == "AA" or isinstance(action_key, Name):
                        candidates.append(action)
            elif isinstance(container, (list, tuple)):
                candidates.extend(container)
            elif container is not None and key != "AA":
                candidates.append(container)
            for candidate in candidates:
                action = _deref(pdf, candidate)
                if not isinstance(action, dict):
                    continue
                kind = _name_of(action.get("S"))
                if kind is None and not any(
                    isinstance(name, Name) for name in action
                ):
                    continue
                detail: dict[str, Any] = {}
                uri = action.get("URI")
                if isinstance(uri, (bytes, str, Name)):
                    detail["uri"] = (
                        uri.decode("latin-1", "replace")
                        if isinstance(uri, bytes)
                        else str(uri)
                    )[:500]
                javascript = action.get("JS")
                if javascript is not None:
                    raw_js = (
                        javascript
                        if isinstance(javascript, bytes)
                        else str(javascript).encode("utf-8", "replace")
                    )
                    detail["javascript_sha256"] = _sha256(raw_js)
                    detail["javascript_length"] = len(raw_js)
                destination = action.get("D")
                if isinstance(destination, (bytes, str, Name)):
                    detail["destination"] = str(destination)[:200]
                file_spec = _deref(pdf, action.get("F"))
                if isinstance(file_spec, dict):
                    filename = file_spec.get("F") or file_spec.get("UF")
                    if isinstance(filename, (bytes, str, Name)):
                        detail["filename"] = str(filename)[:200]
                actions.append(
                    {
                        "object": obj.number,
                        "trigger": key,
                        "action_type": kind,
                        "details": detail,
                    }
                )
                if len(actions) >= _MAX_OUTPUT:
                    break
            if len(actions) >= _MAX_OUTPUT:
                break
    counts: dict[str, int] = {}
    for action in actions:
        name = action["action_type"] or "unknown"
        counts[name] = counts.get(name, 0) + 1
    return {
        "actions": actions,
        "action_count": len(actions),
        "counts_by_type": counts,
        "high_risk_types": [
            name
            for name in counts
            if name
            in {"JavaScript", "Launch", "GoToR", "SubmitForm", "ImportData", "URI"}
        ],
        "triggered": False,
        "limitations": list(_PDF_LIMITATIONS),
    }


def pdf_acroform(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0356: inventory AcroForm fields by technical name and field type."""
    pdf = _analyze_pdf(_coerce(data))
    catalog = _deref(pdf, pdf.trailer.get("Root"))
    form = _deref(pdf, catalog.get("AcroForm")) if isinstance(catalog, dict) else None
    if form is None:
        for obj in pdf.instances:
            if isinstance(obj.dictionary.get("Fields"), (list, Ref)):
                form = obj.dictionary
                break
    fields: list[dict[str, Any]] = []
    truncated = [False]

    def visit(value: Any, parent: str = "", depth: int = 0) -> None:
        if depth > _MAX_DEPTH or len(fields) >= _MAX_OUTPUT:
            truncated[0] = True
            return
        field = _deref(pdf, value)
        if not isinstance(field, dict):
            return
        technical = field.get("T")
        if isinstance(technical, bytes):
            technical = technical.decode("latin-1", "replace")
        name = str(technical) if technical is not None else ""
        full_name = f"{parent}.{name}" if parent and name else (name or parent)
        field_type = _name_of(field.get("FT"))
        if field_type is None and isinstance(field.get("Kids"), (list, Ref)):
            field_type = "parent"
        fields.append(
            {
                "name": full_name[:300],
                "type": field_type or "unspecified",
                "flags": field.get("Ff") if isinstance(field.get("Ff"), int) else 0,
                "object": value.num if isinstance(value, Ref) else None,
                "has_value": "V" in field,
                "kid_count": len(field["Kids"]) if isinstance(field.get("Kids"), list) else 0,
            }
        )
        kids = field.get("Kids")
        if isinstance(kids, Ref):
            kids = _deref(pdf, kids)
        if isinstance(kids, (list, tuple)):
            for kid in kids:
                visit(kid, full_name, depth + 1)

    if isinstance(form, dict):
        roots = form.get("Fields")
        if isinstance(roots, Ref):
            roots = _deref(pdf, roots)
        if isinstance(roots, (list, tuple)):
            for root in roots:
                visit(root)
    counts: dict[str, int] = {}
    for field in fields:
        counts[field["type"]] = counts.get(field["type"], 0) + 1
    return {
        "present": isinstance(form, dict),
        "need_appearances": bool(form.get("NeedAppearances")) if isinstance(form, dict) else False,
        "fields": fields,
        "field_count": len(fields),
        "counts_by_type": counts,
        "truncated": truncated[0],
        "limitations": [
            "Valores de campos não são relatados; apenas nomes técnicos e tipos.",
            "Nenhum formulário é preenchido, renderizado ou enviado.",
        ],
    }


def pdf_xfa(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0357: detect XFA packets and state the rendering limitations."""
    pdf = _analyze_pdf(_coerce(data))
    catalog = _deref(pdf, pdf.trailer.get("Root"))
    form = _deref(pdf, catalog.get("AcroForm")) if isinstance(catalog, dict) else None
    xfa = form.get("XFA") if isinstance(form, dict) else None
    streams: list[dict[str, Any]] = []
    packets: list[str] = []
    candidates = xfa if isinstance(xfa, (list, tuple)) else [xfa]
    for candidate in candidates:
        value = _deref(pdf, candidate)
        obj = pdf.objects.get(candidate.num) if isinstance(candidate, Ref) else None
        payload = obj.stream if obj is not None else None
        if payload and len(payload) <= _MAX_XML:
            try:
                root = ET.fromstring(payload)
                packets.append(_local(root.tag))
            except ET.ParseError:
                packets.append("unparsable")
        if payload is not None:
            streams.append(
                {
                    "object": candidate.num if isinstance(candidate, Ref) else None,
                    "size": len(payload),
                    "sha256": _sha256(payload),
                }
            )
        elif isinstance(value, Name):
            streams.append({"object": None, "name": str(value)})
    return {
        "present": xfa is not None,
        "stream_count": len(streams),
        "packets": sorted(set(packets)),
        "streams": streams[:_MAX_OUTPUT],
        "rendered": False,
        "limitations": [
            "XFA dinâmico exige motor de layout proprietário: o conteúdo não é renderizado.",
            "Somente o nome do elemento raiz de cada packet XML é registrado.",
            "Nenhum dado de formulário é processado ou atribuído a pessoas.",
        ],
    }


# --------------------------------------------------------------------------
# PDF: G-0358..G-0360 -- signatures, certificates and timestamps
# --------------------------------------------------------------------------


def pdf_signatures(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0358, G-0359, G-0360: signature inventory, byte ranges, certs and time."""
    raw = _coerce(data)
    pdf = _analyze_pdf(raw)
    signatures: list[dict[str, Any]] = []
    for obj in pdf.instances:
        dictionary = obj.dictionary
        if _name_of(dictionary.get("Type")) != "Sig" and "ByteRange" not in dictionary:
            continue
        byte_range = _deref(pdf, dictionary.get("ByteRange"))
        ranges = (
            [item for item in byte_range if isinstance(item, int) and not isinstance(item, bool)]
            if isinstance(byte_range, (list, tuple))
            else []
        )
        contents = dictionary.get("Contents")
        blob = b""
        if isinstance(contents, bytes):
            blob = contents
        elif isinstance(contents, Ref):
            target = pdf.objects.get(contents.num)
            if target is not None and target.stream is not None:
                blob = target.stream
        reasons: list[str] = []
        if len(ranges) != 4:
            reasons.append("ByteRange must contain exactly four integers")
        else:
            start_a, length_a, start_b, length_b = ranges
            if start_a != 0:
                reasons.append("first ByteRange offset is not zero")
            if length_a <= 0 or length_b <= 0:
                reasons.append("ByteRange length is not positive")
            if start_b <= start_a + length_a:
                reasons.append("ByteRange intervals overlap or are out of order")
            gap = raw[start_a + length_a : start_b]
            if b"<" not in gap or b">" not in gap:
                reasons.append("gap between ByteRange intervals lacks the /Contents hex placeholder")
            elif isinstance(contents, bytes) and blob:
                # O intervalo excluído deve conter o próprio /Contents, não
                # apenas qualquer par de colchetes (ex.: um dicionário).
                compact = re.sub(rb"\s+", b"", gap).lower()
                head = blob[:64].hex().encode("ascii")
                tail = blob[-64:].hex().encode("ascii")
                if head not in compact or tail not in compact:
                    reasons.append("gap does not contain the /Contents hex string")
            if start_b + length_b > len(raw):
                reasons.append("ByteRange extends past end of file")
            if any(value < 0 for value in ranges):
                reasons.append("negative ByteRange value")
        declared = _pdf_date(dictionary.get("M"))
        times = _signature_times(blob)
        certificates = _extract_certificates(blob)
        chain, chain_links = _order_certificate_chain(certificates)
        signed_hash = None
        if len(ranges) == 4 and not reasons:
            signed_bytes = raw[ranges[0] : ranges[0] + ranges[1]]
            signed_bytes += raw[ranges[2] : ranges[2] + ranges[3]]
            signed_hash = _sha256(signed_bytes)
        signatures.append(
            {
                "object": obj.number,
                "filter": _name_of(dictionary.get("Filter")),
                "subfilter": _name_of(dictionary.get("SubFilter")),
                "byte_range": ranges,
                "byte_range_valid": not reasons,
                "byte_range_issues": reasons,
                "contents_length": len(blob),
                "contents_sha256": _sha256(blob) if blob else None,
                "signed_bytes_sha256": signed_hash,
                "declared_time": declared,
                "time_comparison": _compare_times(
                    declared, times["signing_time"], times["timestamp_token_time"]
                ),
                "certificates": certificates,
                "certificate_count": len(certificates),
                "certificate_chain": chain,
                "chain_links_by_dn": chain_links,
            }
        )
        if len(signatures) >= _MAX_OUTPUT:
            break
    return {
        "signature_count": len(signatures),
        "signatures": signatures,
        "cryptographically_verified": False,
        "limitations": [
            "A validação criptográfica/PKCS#7 não é realizada; a cadeia é ordenada por "
            "correspondência de DN, sem verificação de assinatura.",
            "Carimbos do tempo são comparados por valor declarado, não por validade "
            "de autoridade de carimbagem.",
            "Atributos de identidade de signatário (/Name) não são relatados.",
            "OIDs com tag alta e estruturas DER não convencionais não são interpretados.",
        ]
        + list(_PDF_LIMITATIONS[1:3]),
    }


# --------------------------------------------------------------------------
# PDF: G-0361..G-0365 -- attachments, hybrid structures, layers, fonts, obfuscation
# --------------------------------------------------------------------------


def _embedded_file_payload(pdf: _Pdf, value: Any) -> tuple[bytes | None, Any]:
    if isinstance(value, Ref):
        obj = pdf.objects.get(value.num)
        if obj is not None and obj.stream is not None:
            return obj.stream, obj.dictionary.get("Filter")
        value = obj.dictionary if obj is not None else None
    target = _deref(pdf, value)
    if isinstance(target, dict):
        for key in ("F", "UF", "DOS", "Mac", "Unix"):
            if key in target:
                return _embedded_file_payload(pdf, target[key])
    return None, None


def pdf_embedded_files(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0361: inventory embedded files and hash their raw bytes in memory."""
    pdf = _analyze_pdf(_coerce(data))
    files: list[dict[str, Any]] = []
    seen: set[str] = set()
    for obj in pdf.instances:
        dictionary = obj.dictionary
        is_spec = _name_of(dictionary.get("Type")) == "Filespec" or (
            "EF" in dictionary and ("F" in dictionary or "UF" in dictionary)
        )
        if not is_spec:
            continue
        filename = dictionary.get("UF") or dictionary.get("F") or dictionary.get("DOS")
        if isinstance(filename, bytes):
            filename = filename.decode("latin-1", "replace")
        payload, filters = _embedded_file_payload(pdf, dictionary.get("EF"))
        if payload is None:
            continue
        digest = _sha256(payload)
        if digest in seen:
            continue
        seen.add(digest)
        files.append(
            {
                "object": obj.number,
                "filename": str(filename)[:300] if filename is not None else None,
                "size": len(payload),
                "sha256": digest,
                "filters": [
                    _name_of(item) for item in (filters if isinstance(filters, list) else [filters])
                ],
                "extracted_to_disk": False,
            }
        )
        if len(files) >= _MAX_OUTPUT:
            break
    return {
        "embedded_file_count": len(files),
        "embedded_files": files,
        "limitations": [
            "O hash é calculado sobre os bytes brutos do stream, sem decodificação de filtros.",
            "Nenhum anexo é extraído para disco ou executado.",
        ],
    }


def pdf_hybrid_structures(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0362: detect hybrid xref and alternative attached-content structures."""
    pdf = _analyze_pdf(_coerce(data))
    markers: dict[str, list[int]] = {
        "hybrid_xref": [],
        "embedded_files": [],
        "associated_files": [],
        "collection": [],
        "xfa": [],
        "object_streams": [],
    }
    if pdf.trailer.get("XRefStm") is not None:
        markers["hybrid_xref"].append(-1)
    for obj in pdf.instances:
        dictionary = obj.dictionary
        if _name_of(dictionary.get("Type")) == "XRef":
            markers["hybrid_xref"].append(obj.number)
        if _name_of(dictionary.get("Type")) == "Filespec" or "EF" in dictionary:
            markers["embedded_files"].append(obj.number)
        if "AF" in dictionary:
            markers["associated_files"].append(obj.number)
        if "Collection" in dictionary:
            markers["collection"].append(obj.number)
        if dictionary.get("XFA") is not None:
            markers["xfa"].append(obj.number)
        if _name_of(dictionary.get("Type")) == "ObjStm":
            markers["object_streams"].append(obj.number)
    present = [name for name, values in markers.items() if values]
    return {
        "markers": {name: sorted(set(values))[:_MAX_OUTPUT] for name, values in markers.items()},
        "present_structures": present,
        "hybrid": bool(markers["hybrid_xref"]) or len(present) >= 2,
        "limitations": [
            "-1 em hybrid_xref representa /XRefStm no trailer, sem objeto associado.",
            "Estruturas alternativas são apenas listadas; nenhum conteúdo é aberto.",
        ],
    }


def pdf_optional_layers(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0363: list optional content groups by technical name."""
    pdf = _analyze_pdf(_coerce(data))
    properties: dict[str, Any] | None = None
    for obj in pdf.instances:
        if isinstance(obj.dictionary.get("OCProperties"), dict):
            properties = obj.dictionary["OCProperties"]
            break
        value = _deref(pdf, obj.dictionary.get("OCProperties"))
        if isinstance(value, dict):
            properties = value
            break
    layers: list[dict[str, Any]] = []
    order: list[Any] = []
    default_state: str | None = None
    off: list[Any] = []
    if isinstance(properties, dict):
        groups = _deref(pdf, properties.get("OCGs"))
        for candidate in groups if isinstance(groups, (list, tuple)) else []:
            group = _deref(pdf, candidate)
            if not isinstance(group, dict):
                continue
            name = group.get("Name")
            if isinstance(name, bytes):
                name = name.decode("latin-1", "replace")
            layers.append(
                {
                    "object": candidate.num if isinstance(candidate, Ref) else None,
                    "name": str(name)[:300] if name is not None else None,
                    "type": _name_of(group.get("Type")),
                    "intent": _name_of(group.get("Intent")),
                }
            )
        default = _deref(pdf, properties.get("D"))
        if isinstance(default, dict):
            state = _name_of(default.get("BaseState"))
            default_state = str(state) if state else None
            raw_order = _deref(pdf, default.get("Order"))
            order = [
                item.num if isinstance(item, Ref) else _name_of(item)
                for item in raw_order
                if isinstance(raw_order, (list, tuple))
            ]
            off = [item.num for item in _deref(pdf, default.get("OFF")) or [] if isinstance(item, Ref)]
    return {
        "present": properties is not None,
        "layer_count": len(layers),
        "layers": layers[:_MAX_OUTPUT],
        "order": order[:_MAX_OUTPUT],
        "default_state": default_state,
        "default_off_objects": off[:_MAX_OUTPUT],
        "limitations": ["Nomes técnicos são registrados como declarados, sem tradução."],
    }


def pdf_fonts(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0364: list embedded fonts and whether they are complete or subset."""
    pdf = _analyze_pdf(_coerce(data))
    fonts: list[dict[str, Any]] = []
    for obj in pdf.instances:
        dictionary = obj.dictionary
        if _name_of(dictionary.get("Type")) != "Font" and "BaseFont" not in dictionary:
            continue
        base = dictionary.get("BaseFont")
        base_name = str(base)[:200] if base is not None else None
        descriptor = _deref(pdf, dictionary.get("FontDescriptor"))
        font_files = []
        if isinstance(descriptor, dict):
            for key in ("FontFile", "FontFile2", "FontFile3"):
                if descriptor.get(key) is not None:
                    font_files.append(key)
        subset = "+" in (base_name or "")
        embedded = bool(font_files)
        fonts.append(
            {
                "object": obj.number,
                "subtype": _name_of(dictionary.get("Subtype")),
                "base_font": base_name,
                "embedded": embedded,
                "font_files": font_files,
                "subset": subset,
                "status": "subset" if subset and embedded else ("embedded" if embedded else "not_embedded"),
                "flags": descriptor.get("Flags")
                if isinstance(descriptor, dict) and isinstance(descriptor.get("Flags"), int)
                else None,
            }
        )
        if len(fonts) >= _MAX_OUTPUT:
            break
    summary: dict[str, int] = {}
    for font in fonts:
        summary[font["status"]] = summary.get(font["status"], 0) + 1
    return {
        "font_count": len(fonts),
        "fonts": fonts,
        "summary": summary,
        "limitations": [
            "Subconjunto é inferido pelo prefixo '+' em /BaseFont, conforme a especificação PDF.",
            "Fontes não embutidas são sinalizadas, mas não são buscadas no sistema.",
        ],
    }


def pdf_obfuscation(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0365: structural obfuscation patterns via chained filters/compression."""
    pdf = _analyze_pdf(_coerce(data))
    patterns: list[dict[str, Any]] = []

    def add(obj: _PdfObject, pattern: str, detail: str, severity: str) -> None:
        if len(patterns) < _MAX_OUTPUT:
            patterns.append(
                {
                    "object": obj.number,
                    "pattern": pattern,
                    "detail": detail[:200],
                    "severity": severity,
                }
            )

    for obj in pdf.instances:
        dictionary = obj.dictionary
        filters = dictionary.get("Filter")
        names = [
            str(_name_of(item))
            for item in (filters if isinstance(filters, list) else [filters])
            if _name_of(item) is not None
        ]
        if len(names) > 1:
            add(obj, "chained_filters", " -> ".join(names), "medium")
        if "Crypt" in names:
            add(obj, "crypt_filter", "filter /Crypt", "high")
        if _name_of(dictionary.get("Type")) == "ObjStm":
            add(obj, "compressed_object_stream", "objects packed in /ObjStm", "low")
        if obj.stream is not None:
            raw_size = len(obj.stream)
            if names == ["FlateDecode"] and raw_size > 1024:
                try:
                    probe = zlib.decompressobj()
                    decoded = probe.decompress(obj.stream[: min(raw_size, 64 * 1024)], _MAX_STREAM)
                    ratio = raw_size / max(len(decoded), 1)
                    if ratio > 50:
                        add(
                            obj,
                            "high_compression_ratio",
                            f"compressed stream ratio about {ratio:.0f}:1",
                            "low",
                        )
                except Exception:
                    pass
    counts: dict[str, int] = {}
    for pattern in patterns:
        counts[pattern["pattern"]] = counts.get(pattern["pattern"], 0) + 1
    return {
        "pattern_count": len(patterns),
        "patterns": patterns,
        "counts_by_pattern": counts,
        "limitations": [
            "Filtros desconhecidos não são decodificados; apenas seus nomes são relatados.",
            "A taxa de compressão é estimada com no máximo 64 KiB por stream.",
            "Padrões são indícios estruturais, não prova de intenção maliciosa.",
        ],
    }


# --------------------------------------------------------------------------
# PDF: G-0367 -- XMP versus Info metadata
# --------------------------------------------------------------------------


def pdf_metadata_compare(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0367: compare XMP properties with the PDF Info dictionary."""
    pdf = _analyze_pdf(_coerce(data))
    info_ref = pdf.trailer.get("Info")
    info = _deref(pdf, info_ref) if info_ref is not None else None
    if not isinstance(info, dict):
        info = {}
    xmp_payload: bytes | None = None
    for obj in pdf.instances:
        if _name_of(obj.dictionary.get("Type")) == "Metadata" or obj.dictionary.get("Metadata"):
            if obj.stream is not None:
                xmp_payload = obj.stream
                break
    xmp: dict[str, str] = {}
    if xmp_payload and len(xmp_payload) <= _MAX_XML:
        try:
            root = ET.fromstring(xmp_payload)
        except ET.ParseError:
            root = None
        if root is not None:
            for element in root.iter():
                key = _local(element.tag)
                if key in {
                    "title",
                    "description",
                    "subject",
                    "Keywords",
                    "CreatorTool",
                    "Producer",
                    "CreateDate",
                    "ModifyDate",
                }:
                    value = _text(element)
                    if value and key not in xmp:
                        xmp[key] = value

    def normalize(value: Any) -> str:
        if isinstance(value, bytes):
            text = value.decode("latin-1", "replace")
        else:
            text = str(value) if value is not None else ""
        text = text.strip()
        if "D:" in text or re.match(r"^\d{4}-\d{2}-\d{2}T", text):
            parsed = _pdf_date(text)
            if parsed.get("iso"):
                return parsed["iso"][:19]
            return text[:19]
        return re.sub(r"\s+", " ", text).casefold()

    pairs = (
        ("Title", "title"),
        ("Subject", "description"),
        ("Keywords", "Keywords"),
        ("Creator", "CreatorTool"),
        ("Producer", "Producer"),
        ("CreationDate", "CreateDate"),
        ("ModDate", "ModifyDate"),
    )
    fields: list[dict[str, Any]] = []
    for info_key, xmp_key in pairs:
        info_value = info.get(info_key)
        xmp_value = xmp.get(xmp_key)
        if info_value is None and xmp_value is None:
            continue
        info_text = (
            info_value.decode("latin-1", "replace")
            if isinstance(info_value, bytes)
            else str(info_value) if info_value is not None else None
        )
        fields.append(
            {
                "field": info_key,
                "info": info_text,
                "xmp": xmp_value,
                "exact_match": info_text == xmp_value,
                "normalized_match": (
                    normalize(info_value) == normalize(xmp_value)
                    if info_value is not None and xmp_value is not None
                    else None
                ),
            }
        )
    mismatches = [field["field"] for field in fields if field["normalized_match"] is False]
    return {
        "info_present": bool(info),
        "xmp_present": bool(xmp_payload),
        "fields": fields[:_MAX_OUTPUT],
        "mismatches": mismatches,
        "limitations": [
            "Campos de autoria (/Author, dc:creator) são deliberadamente ignorados.",
            "Comparação de datas usa normalização para ISO sem fuso horário; "
            "diferenças de fuso podem gerar divergência.",
        ],
    }


# --------------------------------------------------------------------------
# G-0368 -- declared MIME versus magic bytes and extension
# --------------------------------------------------------------------------

_MAGIC: tuple[tuple[bytes, str, str], ...] = (
    (b"%PDF-", "pdf", "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"\xff\xd8\xff", "jpeg", "image/jpeg"),
    (b"GIF87a", "gif", "image/gif"),
    (b"GIF89a", "gif", "image/gif"),
    (b"PK\x03\x04", "zip", "application/zip"),
    (b"PK\x05\x06", "zip", "application/zip"),
    (b"7z\xbc\xaf'\x1c", "7z", "application/x-7z-compressed"),
    (b"Rar!\x1a\x07", "rar", "application/vnd.rar"),
    (b"\x1f\x8b", "gzip", "application/gzip"),
    (b"MZ", "pe", "application/x-dosexec"),
    (b"\x7fELF", "elf", "application/x-elf"),
    (bytes.fromhex("d0cf11e0a1b11ae1"), "ole", "application/x-ole-storage"),
    (b"{\\rtf", "rtf", "application/rtf"),
    (b"SQLite format 3\x00", "sqlite", "application/vnd.sqlite3"),
    (b"<?xml", "xml", "application/xml"),
    (b"OggS", "ogg", "application/ogg"),
    (b"ID3", "mp3", "audio/mpeg"),
)
_EXTENSION_MIME = {
    ".pdf": "application/pdf",
    ".zip": "application/zip",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".odp": "application/vnd.oasis.opendocument.presentation",
    ".epub": "application/epub+zip",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".rtf": "application/rtf",
    ".txt": "text/plain",
    ".xml": "application/xml",
    ".gz": "application/gzip",
    ".7z": "application/x-7z-compressed",
    ".bin": "application/octet-stream",
    ".exe": "application/x-dosexec",
}


def classify_bytes(
    data: bytes | bytearray | memoryview,
    *,
    declared_mime: str | None = None,
    filename: str | None = None,
) -> dict[str, Any]:
    """G-0368: compare declared MIME, magic signature and file extension."""
    raw = _coerce(data)
    kind = "unknown"
    detected = "application/octet-stream"
    for magic, detected_kind, mime in _MAGIC:
        if raw.startswith(magic):
            kind, detected = detected_kind, mime
            break
    if kind == "zip":
        try:
            container = _open_zip(raw)
        except ValidationError:
            container = None
        if container is not None:
            names = set(container.names)
            mimetype = container.data.get("mimetype")
            if isinstance(mimetype, bytes):
                text = mimetype.decode("latin-1", "replace").strip()
                if text.startswith("application/vnd.oasis.opendocument"):
                    kind, detected = "odf", text
                elif text == "application/epub+zip":
                    kind, detected = "epub", text
            elif "[Content_Types].xml" in names and "_rels/.rels" in names:
                kind, detected = "ooxml", "application/vnd.openxmlformats-officedocument"
            elif "META-INF/MANIFEST.MF" in names:
                kind, detected = "jar", "application/java-archive"
    extension = None
    expected = None
    if filename:
        lowered = filename.lower()
        for candidate in sorted(_EXTENSION_MIME, key=len, reverse=True):
            if lowered.endswith(candidate):
                extension = candidate
                expected = _EXTENSION_MIME[candidate]
                break
    issues: list[str] = []
    if detected == "application/octet-stream":
        issues.append("magic signature not recognized")

    def compatible(candidate: str | None) -> bool:
        if not candidate:
            return False
        base = candidate.split(";", 1)[0].strip().lower()
        if base == detected:
            return True
        # Uma assinatura OOXML genérica cobre os MIME types específicos do
        # Office; ODF e EPUB, por outro lado, exigem correspondência exata.
        return (
            kind == "ooxml"
            and detected == "application/vnd.openxmlformats-officedocument"
            and base.startswith(detected + ".")
        )

    if declared_mime and not compatible(declared_mime):
        issues.append("declared MIME differs from signature")
    if extension and expected and not compatible(expected):
        issues.append("extension differs from signature")
    if kind == "zip" and extension == ".zip":
        issues.append("ZIP signature with generic .zip extension may hide an Office/ODF package")
    return {
        "kind": kind,
        "detected_mime": detected,
        "declared_mime": declared_mime,
        "extension": extension,
        "extension_mime": expected,
        "consistent": not issues,
        "issues": issues,
        "limitations": [
            "Detecção é baseada em assinaturas de bytes e nomes de entradas ZIP; "
            "não há inspeção de conteúdo semântico.",
        ],
    }


# --------------------------------------------------------------------------
# OOXML: G-0369..G-0373
# --------------------------------------------------------------------------


def _external_target(target: str) -> bool:
    lowered = target.lower()
    return (
        "://" in target
        or target.startswith("\\\\")
        or lowered.startswith(("mailto:", "file:", "ftp:", "http:", "https:"))
    )


def ooxml_relationships(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0369: list OOXML relationships and external targets (never accessed)."""
    container = _open_zip(_coerce(data))
    relationships: list[dict[str, Any]] = []
    for name in container.names:
        if not name.endswith(".rels"):
            continue
        root = _parse_xml(container, name)
        if root is None:
            continue
        for element in _iter_local(root, "Relationship"):
            target = _attribute(element, "Target") or ""
            mode = _attribute(element, "TargetMode") or "Internal"
            relationship_type = _attribute(element, "Type") or ""
            relationships.append(
                {
                    "part": name,
                    "id": _attribute(element, "Id"),
                    "type": relationship_type.rsplit("/", 1)[-1],
                    "target": target[:500],
                    "target_mode": mode,
                    "external": mode.lower() == "external" or _external_target(target),
                    "traversal": ".." in target.split("/"),
                }
            )
            if len(relationships) >= _MAX_OUTPUT:
                break
        if len(relationships) >= _MAX_OUTPUT:
            break
    external = sorted({item["target"] for item in relationships if item["external"]})
    return {
        "relationship_count": len(relationships),
        "relationships": relationships,
        "external_targets": external[:_MAX_OUTPUT],
        "external_target_count": len(external),
        "accessed_targets": False,
        "issues": list(container.issues),
        "limitations": list(_ZIP_LIMITATIONS),
    }


def ooxml_revisions(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0370: count comments and tracked revisions without naming authors."""
    container = _open_zip(_coerce(data))
    comment_names = [
        name
        for name in container.names
        if re.search(r"(comments?|commentExtended)\d*\.xml$", name, re.IGNORECASE)
        and name.startswith(("word/", "xl/", "ppt/"))
    ]
    revision_names = [
        name
        for name in container.names
        if name.startswith(("word/", "xl/", "ppt/")) and name.endswith(".xml")
    ]
    comments = 0
    comment_lengths: list[int] = []
    for name in comment_names:
        root = _parse_xml(container, name)
        if root is None:
            continue
        for element in root.iter():
            if _local(element.tag) in {"comment", "cm"}:
                comments += 1
                comment_lengths.append(len(_text(element)))
    revision_kinds: dict[str, int] = {}
    dates: set[str] = set()
    tracked = {
        "ins",
        "del",
        "moveFrom",
        "moveTo",
        "rPrChange",
        "pPrChange",
        "tblPrChange",
        "sectPrChange",
        "cellIns",
        "cellDel",
    }
    for name in revision_names:
        root = _parse_xml(container, name)
        if root is None:
            continue
        for element in root.iter():
            local = _local(element.tag)
            if local in tracked:
                revision_kinds[local] = revision_kinds.get(local, 0) + 1
            if local == "date" and _text(element):
                dates.add(_text(element)[:60])
    return {
        "comment_count": comments,
        "comment_text_lengths": comment_lengths[:_MAX_OUTPUT],
        "revision_count": sum(revision_kinds.values()),
        "revisions_by_kind": revision_kinds,
        "dates": sorted(dates)[:_MAX_OUTPUT],
        "authors_reconstructed": False,
        "issues": list(container.issues),
        "limitations": list(_ZIP_LIMITATIONS),
    }


def ooxml_remote_references(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0371: find remote model/template references without fetching them."""
    container = _open_zip(_coerce(data))
    references: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in ooxml_relationships(data)["relationships"]:
        if item["external"]:
            key = ("relationship", item["target"])
            if key not in seen:
                seen.add(key)
                references.append(
                    {
                        "part": item["part"],
                        "kind": "relationship_target_mode_external",
                        "value": item["target"],
                    }
                )
    url_pattern = re.compile(
        rb"https?://[^\s\"'<>]{4,500}|ftp://[^\s\"'<>]{4,500}|"
        rb"\\\\\\[^\s\"'<>]{3,500}",
        re.IGNORECASE,
    )
    for name in container.names:
        if not name.endswith((".xml", ".rels")):
            continue
        payload = container.data.get(name)
        if not isinstance(payload, bytes) or len(payload) > _MAX_XML:
            continue
        for match in url_pattern.finditer(payload):
            value = match.group(0).decode("utf-8", "replace")
            key = (name, value)
            if key in seen:
                continue
            seen.add(key)
            references.append({"part": name, "kind": "embedded_url_or_unc", "value": value})
            if len(references) >= _MAX_OUTPUT:
                break
        if len(references) >= _MAX_OUTPUT:
            break
    return {
        "reference_count": len(references),
        "references": references,
        "accessed": False,
        "issues": list(container.issues),
        "limitations": list(_ZIP_LIMITATIONS),
    }


def ooxml_ole_objects(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0372: list embedded OLE objects by declared type and SHA-256."""
    container = _open_zip(_coerce(data))
    types: dict[str, str] = {}
    for item in ooxml_relationships(data)["relationships"]:
        target = item["target"].split("/")[-1]
        if target:
            types[target] = item["type"]
    objects: list[dict[str, Any]] = []
    for name in container.names:
        if "/embeddings/" not in name and "/oleObject" not in name:
            continue
        payload = container.data.get(name)
        if not isinstance(payload, bytes):
            objects.append(
                {
                    "part": name,
                    "declared_type": types.get(name.split("/")[-1]),
                    "size": None,
                    "sha256": None,
                    "ole_signature": False,
                    "stream_names": [],
                }
            )
            continue
        objects.append(
            {
                "part": name,
                "declared_type": types.get(name.split("/")[-1])
                or name.rsplit(".", 1)[-1].lower(),
                "size": len(payload),
                "sha256": _sha256(payload),
                "ole_signature": payload[:8] == bytes.fromhex("d0cf11e0a1b11ae1"),
                "stream_names": _cfb_stream_names(payload)[:_MAX_OUTPUT],
            }
        )
        if len(objects) >= _MAX_OUTPUT:
            break
    return {
        "object_count": len(objects),
        "objects": objects,
        "issues": list(container.issues),
        "limitations": [
            "Objetos OLE não são abertos, decodificados ou executados.",
            "Tipos declarados vêm das relações ou da extensão da parte.",
        ]
        + list(_ZIP_LIMITATIONS[:1]),
    }


def ooxml_signatures(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0373: inspect OOXML digital signature structure without verifying it."""
    container = _open_zip(_coerce(data))
    names = {
        name.rsplit("/", 1)[-1]: name
        for name in container.names
        if "_xmlsignatures/" in name and name.endswith(".xml")
    }
    origins = names.get("origins.xml")
    signatures: list[dict[str, Any]] = []
    for name in sorted(names.values()):
        if name == origins:
            continue
        root = _parse_xml(container, name)
        if root is None:
            continue
        for signature in _iter_local(root, "Signature"):
            algorithm: str | None = None
            digest: str | None = None
            canon: str | None = None
            for element in _iter_local(signature, "SignatureMethod"):
                algorithm = _attribute(element, "Algorithm")
            for element in _iter_local(signature, "CanonicalizationMethod"):
                canon = _attribute(element, "Algorithm")
            references: list[dict[str, Any]] = []
            for element in _iter_local(signature, "Reference"):
                uri = _attribute(element, "URI") or ""
                digest_method = None
                digest_value = None
                for child in element.iter():
                    if _local(child.tag) == "DigestMethod":
                        digest_method = _attribute(child, "Algorithm")
                    elif _local(child.tag) == "DigestValue":
                        digest_value = (_text(child) or "")[:64]
                references.append(
                    {
                        "uri": uri[:500],
                        "exists_in_package": uri.lstrip("/") in container.names,
                        "digest_method": digest_method,
                        "digest_value_prefix": digest_value,
                    }
                )
            certificates: list[dict[str, Any]] = []
            for element in _iter_local(signature, "X509Certificate"):
                encoded = _full_text(element)
                try:
                    import base64

                    blob = base64.b64decode(encoded, validate=True)
                except Exception:
                    continue
                for summary in _extract_certificates(blob):
                    if summary not in certificates:
                        certificates.append(summary)
            digest = references[0]["digest_method"] if references else None
            signatures.append(
                {
                    "part": name,
                    "id": _attribute(signature, "Id"),
                    "signature_method": algorithm,
                    "canonicalization_method": canon,
                    "digest_method": digest,
                    "references": references[:_MAX_OUTPUT],
                    "certificates": certificates[:_MAX_OUTPUT],
                    "certificate_count": len(certificates),
                }
            )
            if len(signatures) >= _MAX_OUTPUT:
                break
    return {
        "signature_count": len(signatures),
        "signatures": signatures,
        "origin_signatures_present": origins is not None,
        "cryptographically_verified": False,
        "issues": list(container.issues),
        "limitations": [
            "A validade criptográfica, a cadeia de confiança e a integridade dos "
            "resumos não são verificadas.",
            "URIs de referência são comparados com entradas do ZIP; fragmentos e "
            "canonicalização não são avaliados.",
        ]
        + list(_ZIP_LIMITATIONS[:1]),
    }


# --------------------------------------------------------------------------
# OpenDocument: G-0374 and G-0375
# --------------------------------------------------------------------------

_ODF_MEDIA_TYPES = {
    ".xml": "text/xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
    ".pdf": "application/pdf",
    ".bin": "application/octet-stream",
}


def odf_manifest(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0375: compare manifest.xml paths with ZIP entries."""
    container = _open_zip(_coerce(data))
    root = _parse_xml(container, "META-INF/manifest.xml")
    declared: list[dict[str, Any]] = []
    if root is not None:
        for element in _iter_local(root, "file-entry"):
            declared.append(
                {
                    "path": _attribute(element, "full-path") or "",
                    "media_type": _attribute(element, "media-type"),
                    "size": _attribute(element, "size"),
                    "version": _attribute(element, "version"),
                }
            )
    declared_paths = [item["path"] for item in declared]
    zip_paths = set(container.names)
    duplicates = sorted(
        {path for path in declared_paths if declared_paths.count(path) > 1}
    )
    missing = sorted(
        {
            path
            for path in declared_paths
            if path and path not in zip_paths and not path.endswith("/")
        }
    )
    undeclared = sorted(
        name
        for name in container.names
        if name not in {"META-INF/manifest.xml", "mimetype"}
        and name not in declared_paths
    )
    mismatches: list[dict[str, Any]] = []
    for item in declared:
        path = item["path"]
        extension = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
        expected = _ODF_MEDIA_TYPES.get(extension)
        media_type = item["media_type"]
        if expected and media_type and media_type != expected and not path.endswith("/"):
            mismatches.append(
                {
                    "path": path,
                    "declared": media_type,
                    "expected_for_extension": expected,
                }
            )
    return {
        "present": root is not None,
        "declared_entries": declared[:_MAX_OUTPUT],
        "declared_count": len(declared),
        "zip_entries": sorted(container.names)[:_MAX_OUTPUT],
        "missing_from_zip": missing[:_MAX_OUTPUT],
        "undeclared_entries": undeclared[:_MAX_OUTPUT],
        "duplicate_declarations": duplicates[:_MAX_OUTPUT],
        "media_type_mismatches": mismatches[:_MAX_OUTPUT],
        "issues": list(container.issues),
        "limitations": [
            "Diretórios declarados com '/' final não são exigidos como entradas ZIP.",
            "A tabela de media types cobre apenas extensões ODF comuns.",
        ]
        + list(_ZIP_LIMITATIONS[:1]),
    }


def odf_package_checks(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """G-0374: validate ODF relationships, required parts and content types."""
    container = _open_zip(_coerce(data))
    manifest = odf_manifest(data)
    mimetype = container.data.get("mimetype")
    mimetype_text = (
        mimetype.decode("latin-1", "replace").strip()
        if isinstance(mimetype, bytes)
        else None
    )
    root_media = None
    encryption_entries: list[dict[str, Any]] = []
    for item in manifest["declared_entries"]:
        media_type = item.get("media_type") or ""
        if item.get("path") == "/":
            root_media = media_type
        if media_type.startswith("application/vnd.oasis.opendocument.") and not item.get("path"):
            encryption_entries.append(item)
    required = ["content.xml", "styles.xml", "meta.xml", "META-INF/manifest.xml"]
    missing_required = [name for name in required if name not in container.names]
    issues: list[str] = []
    if manifest["missing_from_zip"]:
        issues.append("manifest declares paths missing from the ZIP")
    if manifest["undeclared_entries"]:
        issues.append("ZIP has entries not declared in the manifest")
    if manifest["duplicate_declarations"]:
        issues.append("manifest has duplicate full-path entries")
    if manifest["media_type_mismatches"]:
        issues.append("manifest media types disagree with known extensions")
    if mimetype_text is None:
        issues.append("mimetype entry is missing")
    else:
        if "mimetype" in container.names and container.compressed.get("mimetype") is not False:
            issues.append("mimetype entry is not stored uncompressed")
        if root_media and mimetype_text != root_media:
            issues.append("mimetype entry differs from manifest root media type")
    if missing_required:
        issues.append("required ODF parts are missing")
    return {
        "mimetype": mimetype_text,
        "mimetype_stored": container.compressed.get("mimetype") is False
        if "mimetype" in container.names
        else None,
        "root_media_type": root_media,
        "required_parts": required,
        "missing_required_parts": missing_required,
        "encryption_entries": encryption_entries[:_MAX_OUTPUT],
        "manifest_summary": {
            "present": manifest["present"],
            "declared_count": manifest["declared_count"],
            "missing_from_zip": manifest["missing_from_zip"],
            "undeclared_entries": manifest["undeclared_entries"],
            "duplicate_declarations": manifest["duplicate_declarations"],
            "media_type_mismatches": manifest["media_type_mismatches"],
        },
        "valid": not issues,
        "issues": issues + list(container.issues),
        "limitations": [
            "ODF não usa arquivos .rels: as 'relações' são validadas via "
            "META-INF/manifest.xml e entradas obrigatórias.",
            "Conteúdo criptografado é apenas sinalizado, nunca decodificado.",
        ]
        + list(_ZIP_LIMITATIONS[:1]),
    }


__all__ = [
    "classify_bytes",
    "odf_manifest",
    "odf_package_checks",
    "ooxml_ole_objects",
    "ooxml_remote_references",
    "ooxml_relationships",
    "ooxml_revisions",
    "ooxml_signatures",
    "pdf_acroform",
    "pdf_actions",
    "pdf_embedded_files",
    "pdf_fonts",
    "pdf_hybrid_structures",
    "pdf_metadata_compare",
    "pdf_object_tree",
    "pdf_object_tree_text",
    "pdf_obfuscation",
    "pdf_optional_layers",
    "pdf_orphan_objects",
    "pdf_signatures",
    "pdf_xfa",
]
