"""Desempacotamento e reconstrução (lote E05, grupo E).

Funções puras e offline: reconstrução de um PE a partir de um dump de
memória (realinhamento das seções), candidatos a OEP por heurística,
extração do archive PyInstaller (incluindo o PYZ interno) e leitura do
archive asar do Electron.

Nada é executado nem escrito em disco; os dados extraídos ficam em
memória, com tetos de tamanho.
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
import zlib
from collections import Counter
from typing import Any

from ..errors import ValidationError

__all__ = [
    "reconstruct_pe_from_dump",
    "find_oep_candidates",
    "extract_pyinstaller_archive",
    "extract_asar_archive",
]

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SECTIONS = 96
MAX_ENTRIES = 10_000
MAX_ENTRY_BYTES = 16 * 1024 * 1024


def _as_bytes(data: Any, label: str = "data") -> bytes:
    """Valida bytes de entrada dentro do teto de tamanho."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{label} deve ser bytes")
    if not data:
        raise ValidationError(f"{label} não pode estar vazio")
    if len(data) > MAX_FILE_BYTES:
        raise ValidationError(f"{label} excede {MAX_FILE_BYTES} bytes")
    return data


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ValidationError("cabeçalho PE truncado")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValidationError("cabeçalho PE truncado")
    return struct.unpack_from("<I", data, offset)[0]


def _entropy(data: bytes) -> float:
    """Entropia de Shannon de um bloco de bytes (0 a 8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _align(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return (value + alignment - 1) // alignment * alignment


def _parse_pe(data: bytes) -> dict[str, Any]:
    """Lê cabeçalhos PE e devolve offsets, secções e entry point."""
    data = _as_bytes(data)
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValidationError("não é um executável PE (assinatura MZ ausente)")
    pe_offset = _u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValidationError("assinatura PE ausente ou fora dos bytes")
    section_count = _u16(data, pe_offset + 6)
    optional_size = _u16(data, pe_offset + 20)
    optional_offset = pe_offset + 24
    if optional_offset + optional_size > len(data):
        raise ValidationError("optional header PE truncado")
    magic = _u16(data, optional_offset)
    if magic == 0x10B:
        is64 = False
    elif magic == 0x20B:
        is64 = True
    else:
        raise ValidationError(f"magic do optional header desconhecido: 0x{magic:04x}")
    entry_rva = _u32(data, optional_offset + 16)
    image_base = int.from_bytes(data[optional_offset + 24:optional_offset + (32 if is64 else 28)], "little")
    section_alignment = _u32(data, optional_offset + 32)
    file_alignment = _u32(data, optional_offset + 36)
    size_of_image = _u32(data, optional_offset + 56)
    size_of_headers = _u32(data, optional_offset + 60)
    section_offset = optional_offset + optional_size
    if section_count > MAX_SECTIONS:
        raise ValidationError(f"PE declara {section_count} seções (teto {MAX_SECTIONS})")
    if section_offset + section_count * 40 > len(data):
        raise ValidationError("tabela de seções PE truncada")
    sections: list[dict[str, Any]] = []
    for index in range(section_count):
        base = section_offset + index * 40
        name = data[base:base + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        sections.append({
            "name": name,
            "virtual_size": _u32(data, base + 8),
            "virtual_address": _u32(data, base + 12),
            "raw_size": _u32(data, base + 16),
            "raw_pointer": _u32(data, base + 20),
            "characteristics": _u32(data, base + 36),
            "header_offset": base,
        })
    return {
        "pe_offset": pe_offset,
        "section_count": section_count,
        "optional_offset": optional_offset,
        "optional_size": optional_size,
        "is64": is64,
        "entry_rva": entry_rva,
        "image_base": image_base,
        "section_alignment": section_alignment or 0x1000,
        "file_alignment": file_alignment or 0x200,
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "section_offset": section_offset,
        "sections": sections,
    }


def _section_at(sections: list[dict[str, Any]], rva: int) -> dict[str, Any] | None:
    for section in sections:
        start = section["virtual_address"]
        size = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + max(1, size):
            return section
    return None


# ---------------------------------------------------------------------------
# Reconstrução de PE a partir de dump
# ---------------------------------------------------------------------------


def reconstruct_pe_from_dump(data: bytes) -> dict[str, Any]:
    """Reconstrói um PE a partir de dump de memória.

    Num dump, as secções estão mapeadas nos seus endereços virtuais
    (RVA), não nos offsets de ficheiro. A reconstrução copia os
    cabeçalhos (``SizeOfHeaders``), copia cada secção do seu RVA para um
    offset de ficheiro alinhado a ``FileAlignment`` e corrige
    ``PointerToRawData`` e ``SizeOfRawData`` na tabela de secções.
    Secções fora do dump ou com tamanho zero são assinaladas em ``notes``.
    Devolve os bytes reconstruídos em ``pe_bytes``.
    """
    dump = _as_bytes(data)
    info = _parse_pe(dump)
    file_alignment = info["file_alignment"]
    size_of_headers = info["size_of_headers"] or info["section_offset"] + info["section_count"] * 40
    if size_of_headers > len(dump):
        raise ValidationError("dump mais curto que SizeOfHeaders")
    out = bytearray(dump[:size_of_headers])
    notes: list[str] = []
    fixed: list[dict[str, Any]] = []
    cursor = _align(len(out), file_alignment)
    for section in info["sections"]:
        raw_size = _align(section["virtual_size"], file_alignment)
        if raw_size == 0:
            raw_size = _align(section["raw_size"], file_alignment)
        start = section["virtual_address"]
        available = max(0, len(dump) - start)
        chunk = dump[start:start + min(raw_size, available)]
        if len(chunk) < raw_size:
            notes.append(f"secção {section['name'] or '?'} truncada no dump ({len(chunk)}/{raw_size} bytes)")
            chunk = chunk + b"\x00" * (raw_size - len(chunk))
        if cursor > len(out):
            out += b"\x00" * (cursor - len(out))
        out += chunk
        header_off = section["header_offset"]
        struct.pack_into("<I", out, header_off + 16, raw_size)
        struct.pack_into("<I", out, header_off + 20, cursor)
        fixed.append({
            "name": section["name"],
            "virtual_address": section["virtual_address"],
            "virtual_size": section["virtual_size"],
            "raw_size": raw_size,
            "raw_pointer": cursor,
        })
        cursor += raw_size
    return {
        "pe_bytes": bytes(out),
        "size_bytes": len(out),
        "section_count": len(fixed),
        "sections": fixed,
        "size_of_headers": size_of_headers,
        "entry_rva": info["entry_rva"],
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Candidatos a OEP
# ---------------------------------------------------------------------------


def find_oep_candidates(data: bytes, *, max_candidates: int = 10) -> dict[str, Any]:
    """Lista candidatos a OEP (entry point original) por heurística.

    Heurísticas: o entry point declarado; o início de cada secção
    executável; saltos/chamadas relativos (``E9``/``E8``) dentro da secção
    de entrada cujo destino cai noutra secção (típico de desempacotador a
    saltar para o código original); e a entropia das secções (secções de
    alta entropia são provavelmente dados empacotados, não código
    original). Cada candidato tem ``rva``, ``section``, ``reason`` e
    ``score``; não é prova de que seja o OEP.
    """
    payload = _as_bytes(data)
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or not 1 <= max_candidates <= 50:
        raise ValidationError("max_candidates deve ser um inteiro entre 1 e 50")
    info = _parse_pe(payload)
    sections = info["sections"]
    candidates: dict[int, dict[str, Any]] = {}

    def add(rva: int, reason: str, score: int) -> None:
        section = _section_at(sections, rva)
        if section is None:
            return
        entry = candidates.setdefault(rva, {
            "rva": rva,
            "file_offset": section["raw_pointer"] + (rva - section["virtual_address"]),
            "section": section["name"],
            "reasons": [],
            "score": 0,
        })
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)
        entry["score"] = max(entry["score"], score)

    entry_section = _section_at(sections, info["entry_rva"])
    add(info["entry_rva"], "entry point declarado", 50)
    for section in sections:
        executable = bool(section["characteristics"] & 0x20000000)
        raw = payload[section["raw_pointer"]:section["raw_pointer"] + min(section["raw_size"], 1 << 20)] \
            if section["raw_pointer"] < len(payload) else b""
        entropy = _entropy(raw) if raw else 0.0
        if executable:
            score = 60 if entropy < 7.0 else 35
            add(section["virtual_address"], "início de secção executável", score)
        if section is entry_section and section["raw_pointer"] < len(payload):
            base = section["raw_pointer"]
            limit = min(section["raw_size"], len(payload) - base)
            for offset in range(0, max(0, limit - 5)):
                opcode = payload[base + offset]
                if opcode not in (0xE8, 0xE9):
                    continue
                rel = struct.unpack_from("<i", payload, base + offset + 1)[0]
                target_rva = section["virtual_address"] + offset + 5 + rel
                target = _section_at(sections, target_rva)
                if target is not None and target is not section:
                    verb = "jmp" if opcode == 0xE9 else "call"
                    add(target_rva, f"{verb} relativo a partir da secção de entrada", 80)
    ordered = sorted(candidates.values(), key=lambda item: -item["score"])[:max_candidates]
    for item in ordered:
        item["reason"] = "; ".join(item.pop("reasons"))
    return {
        "entry_rva": info["entry_rva"],
        "entry_section": entry_section["name"] if entry_section else None,
        "candidates": ordered,
        "candidate_count": len(ordered),
    }


# ---------------------------------------------------------------------------
# PyInstaller
# ---------------------------------------------------------------------------

_PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_PYZ_MAGIC = b"PYZ\x00"


def _pyz_modules(blob: bytes) -> list[str]:
    """Lista os nomes de módulos de um PYZ interno (TOC do PyInstaller)."""
    if len(blob) < 12 or blob[:4] != _PYZ_MAGIC:
        return []
    toc_offset = struct.unpack_from("<i", blob, 8)[0]
    if toc_offset <= 0 or toc_offset >= len(blob):
        return []
    names: list[str] = []
    position = toc_offset
    while position + 13 <= len(blob) and len(names) < MAX_ENTRIES:
        entry_len = struct.unpack_from("<i", blob, position)[0]
        if entry_len < 14 or position + entry_len > len(blob):
            break
        name = blob[position + 13:position + entry_len].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        if name:
            names.append(name)
        position += entry_len
    return names


def extract_pyinstaller_archive(data: bytes) -> dict[str, Any]:
    """Extrai o archive PyInstaller (PYZ e módulos).

    Localiza o cookie no fim do ficheiro (magic ``MEI\\x0c\\x0b\\x0a\\x0b\\x0e``),
    lê o TOC e extrai cada entrada, descompactando com zlib quando o flag
    indica compressão. Entradas do tipo ``z`` são archives PYZ: os nomes
    dos módulos internos são listados em ``pyz_modules``. Os dados ficam
    em memória, com teto por entrada.
    """
    payload = _as_bytes(data)
    magic_at = payload.rfind(_PYI_MAGIC)
    if magic_at < 0 or magic_at + 88 > len(payload):
        raise ValidationError("cookie PyInstaller (MEI) não encontrado no fim do ficheiro")
    cookie = payload[magic_at:magic_at + 88]
    _length_of_package, toc_offset, toc_length, _py_version = struct.unpack_from("<iiii", cookie, 8)
    python_lib = cookie[24:88].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    if toc_offset < 0 or toc_length <= 0 or toc_offset + toc_length > len(payload):
        raise ValidationError("TOC PyInstaller fora dos limites do ficheiro")
    entries: list[dict[str, Any]] = []
    position = toc_offset
    end = toc_offset + toc_length
    while position + 18 <= end and len(entries) < MAX_ENTRIES:
        entry_len = struct.unpack_from("<i", payload, position)[0]
        if entry_len < 18 or position + entry_len > end:
            break
        offset, comp_len, uncomp_len = struct.unpack_from("<iii", payload, position + 4)
        flag = payload[position + 16]
        type_code = payload[position + 17:position + 18].decode("latin-1", errors="replace")
        name = payload[position + 18:position + entry_len].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        raw = payload[offset:offset + comp_len] if 0 <= offset and offset + comp_len <= len(payload) else b""
        blob = raw
        decompressed = False
        if flag == 1 and raw:
            try:
                blob = zlib.decompress(raw)
                decompressed = True
            except zlib.error:
                blob = raw
        if len(blob) > MAX_ENTRY_BYTES:
            blob = blob[:MAX_ENTRY_BYTES]
        entry: dict[str, Any] = {
            "name": name,
            "type": type_code,
            "offset": offset,
            "compressed_size": comp_len,
            "size": uncomp_len,
            "compressed": flag == 1,
            "decompressed": decompressed,
            "sha256": hashlib.sha256(blob).hexdigest(),
            "data": blob,
        }
        if type_code == "z":
            entry["pyz_modules"] = _pyz_modules(blob)
        entries.append(entry)
        position += entry_len
    return {
        "format": "pyinstaller",
        "cookie_offset": magic_at,
        "python_lib": python_lib,
        "toc_offset": toc_offset,
        "toc_length": toc_length,
        "entries": entries,
        "entry_count": len(entries),
    }


# ---------------------------------------------------------------------------
# asar (Electron)
# ---------------------------------------------------------------------------


def _asar_header(payload: bytes) -> tuple[dict[str, Any], int]:
    """Lê o cabeçalho JSON do asar; devolve (header, data_offset)."""
    if len(payload) < 8:
        raise ValidationError("ficheiro asar demasiado curto")
    size = struct.unpack_from("<I", payload, 0)[0]
    for start in (4, 8):
        end = start + size
        if end > len(payload) or size == 0:
            continue
        try:
            header = json.loads(payload[start:end].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(header, dict) and isinstance(header.get("files"), dict):
            return header, end
    raise ValidationError("cabeçalho JSON do asar não encontrado")


def _walk_asar(node: dict[str, Any], prefix: str, out: list[dict[str, Any]], payload: bytes, data_offset: int) -> None:
    files = node.get("files")
    if not isinstance(files, dict):
        return
    for name, child in files.items():
        if not isinstance(child, dict):
            continue
        path = f"{prefix}{name}"
        if isinstance(child.get("files"), dict):
            _walk_asar(child, path + "/", out, payload, data_offset)
            continue
        size = child.get("size")
        offset = child.get("offset")
        if not isinstance(size, int) or not isinstance(offset, int):
            continue
        try:
            offset = int(offset)
            size = int(size)
        except (TypeError, ValueError):
            continue
        start = data_offset + offset
        blob = payload[start:start + size] if 0 <= start and start + size <= len(payload) else b""
        out.append({
            "path": path,
            "offset": offset,
            "size": size,
            "executable": bool(child.get("executable")),
            "unpacked": bool(child.get("unpacked")),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "data": blob[:MAX_ENTRY_BYTES],
            "truncated": len(blob) > MAX_ENTRY_BYTES,
        })


def extract_asar_archive(data: bytes) -> dict[str, Any]:
    """Lê o archive asar do Electron (arquivos e metadados).

    O asar começa com o tamanho do cabeçalho (uint32 LE) seguido do
    cabeçalho JSON com a árvore de ficheiros; cada ficheiro tem ``offset``
    (relativo ao início dos dados) e ``size``. Devolve a lista de
    ficheiros com caminho, metadados, sha256 e conteúdo em memória.
    """
    payload = _as_bytes(data)
    header, data_offset = _asar_header(payload)
    files: list[dict[str, Any]] = []
    _walk_asar(header, "", files, payload, data_offset)
    if len(files) > MAX_ENTRIES:
        files = files[:MAX_ENTRIES]
    return {
        "format": "asar",
        "header_size": data_offset - 4 if data_offset >= 4 else data_offset,
        "data_offset": data_offset,
        "files": files,
        "file_count": len(files),
    }
