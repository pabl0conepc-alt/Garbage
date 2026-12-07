"""Carving de executável PE embutido.

Procura assinaturas ``MZ`` em qualquer offset, valida o cabeçalho DOS
(``e_lfanew`` apontando para ``PE\\0\\0``), lê o cabeçalho COFF e o
opcional, e extrai o PE completo quando o tamanho pode ser determinado
(``SizeOfImage`` ou soma das seções). Só lista e extrai bytes já
presentes no arquivo fornecido; nada é executado.
"""

from __future__ import annotations

import struct
from typing import Any

from ..errors import ValidationError

__all__ = ["extract_embedded_pe"]

MAX_BYTES = 512 * 1024 * 1024
MAX_PE_SIZE = 256 * 1024 * 1024


def extract_embedded_pe(data: bytes, max_results: int = 10) -> dict[str, Any]:
    """Extrai um PE embutido a partir de qualquer offset do arquivo.

    Varre os bytes por ``MZ``, valida ``e_lfanew`` e a assinatura
    ``PE\\0\\0``, parseia COFF/opcional e as seções, e devolve cada PE
    encontrado com offset, tamanho, máquina, características, seções e
    os bytes extraídos. Candidatos com cabeçalho inválido são
    descartados com o motivo registrado em ``skipped``.
    """
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError("data deve ser bytes")
    if len(data) > MAX_BYTES:
        raise ValidationError(f"data excede {MAX_BYTES} bytes")
    if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
        raise ValidationError("max_results deve ser inteiro >= 1")
    found: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    start = 0
    while len(found) < max_results:
        offset = data.find(b"MZ", start)
        if offset == -1:
            break
        start = offset + 1
        if offset + 64 > len(data):
            skipped.append({"offset": offset, "reason": "dos_header_incompleto"})
            continue
        e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
        pe_offset = offset + e_lfanew
        if e_lfanew < 64 or pe_offset + 24 > len(data):
            skipped.append({"offset": offset, "reason": "e_lfanew_invalido"})
            continue
        if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            skipped.append({"offset": offset, "reason": "assinatura_pe_ausente"})
            continue
        machine, num_sections, _timestamp, _symtab, _nsyms, opt_size, characteristics = \
            struct.unpack_from("<HHIIIHH", data, pe_offset + 4)
        if num_sections > 96:
            skipped.append({"offset": offset, "reason": "muitas_secoes"})
            continue
        opt_offset = pe_offset + 24
        if opt_offset + opt_size > len(data):
            skipped.append({"offset": offset, "reason": "optional_header_incompleto"})
            continue
        size_of_image = None
        if opt_size >= 56:
            magic = struct.unpack_from("<H", data, opt_offset)[0]
            if magic == 0x10B:  # PE32
                size_of_image = struct.unpack_from("<I", data, opt_offset + 56)[0]
            elif magic == 0x20B:  # PE32+
                size_of_image = struct.unpack_from("<I", data, opt_offset + 56)[0]
        section_offset = opt_offset + opt_size
        sections: list[dict[str, Any]] = []
        sections_ok = True
        for index in range(num_sections):
            entry = section_offset + index * 40
            if entry + 40 > len(data):
                sections_ok = False
                break
            name = data[entry:entry + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, entry + 8)
            sections.append({"name": name, "virtual_size": vsize,
                             "virtual_address": vaddr, "raw_size": raw_size,
                             "raw_pointer": raw_ptr})
        if not sections_ok:
            skipped.append({"offset": offset, "reason": "tabela_secoes_incompleta"})
            continue
        end_by_sections = 0
        for section in sections:
            end = section["raw_pointer"] + section["raw_size"]
            end_by_sections = max(end_by_sections, end)
        size = size_of_image or 0
        if size <= 0 or size > MAX_PE_SIZE:
            size = end_by_sections
        if size <= 0:
            size = min(len(data) - offset, 4096)
        size = min(size, len(data) - offset)
        if size < 64:
            skipped.append({"offset": offset, "reason": "pe_muito_pequeno"})
            continue
        found.append({
            "offset": offset,
            "size": size,
            "machine": hex(machine),
            "num_sections": num_sections,
            "characteristics": hex(characteristics),
            "size_of_image": size_of_image,
            "sections": sections,
            "data": data[offset:offset + size],
        })
    return {"pes": found, "count": len(found), "skipped": skipped}
