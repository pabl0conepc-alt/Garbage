"""Hashes estruturais de PE (lote E05, grupo E — malware e engenharia reversa).

Funções puras e offline sobre os bytes de um executável PE: Rich header
(fingerprint da toolchain), imphash (Mandiant), pehash estrutural
(Wicherski, com imports) e authentihash (Microsoft Authenticode), além da
identificação do tipo de um hash por formato e tamanho.

Nada aqui executa a amostra nem resolve nada na rede; os parsers lêem só
os bytes fornecidos, com limites de tamanho e de tabela.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "rich_header_hash",
    "compute_imphash",
    "compute_pehash",
    "compute_authentihash",
    "identify_hash_type",
]

MAX_PE_BYTES = 64 * 1024 * 1024
MAX_SECTIONS = 96
MAX_IMPORTS = 512


def _as_bytes(data: Any, label: str = "data") -> bytes:
    """Valida bytes de entrada dentro do teto de tamanho."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{label} deve ser bytes")
    if not data:
        raise ValidationError(f"{label} não pode estar vazio")
    if len(data) > MAX_PE_BYTES:
        raise ValidationError(f"{label} excede {MAX_PE_BYTES} bytes")
    return data


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ValidationError("cabeçalho PE truncado")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValidationError("cabeçalho PE truncado")
    return struct.unpack_from("<I", data, offset)[0]


def _parse_pe(data: bytes) -> dict[str, Any]:
    """Lê os cabeçalhos PE e a tabela de imports (só leitura, sem executar).

    Devolve offsets úteis (checksum, entrada do diretório de certificados),
    os campos dos cabeçalhos COFF/optional, as seções e os imports
    ``[{"dll": ..., "functions": [...]}]``.
    """
    data = _as_bytes(data)
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValidationError("não é um executável PE (assinatura MZ ausente)")
    pe_offset = _u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValidationError("assinatura PE ausente ou fora dos bytes")
    machine = _u16(data, pe_offset + 4)
    section_count = _u16(data, pe_offset + 6)
    timestamp = _u32(data, pe_offset + 8)
    optional_size = _u16(data, pe_offset + 20)
    characteristics = _u16(data, pe_offset + 22)
    optional_offset = pe_offset + 24
    if optional_offset + optional_size > len(data):
        raise ValidationError("optional header PE truncado")
    magic = _u16(data, optional_offset)
    if magic == 0x10B:
        bits, is64 = 32, False
    elif magic == 0x20B:
        bits, is64 = 64, True
    else:
        raise ValidationError(f"magic do optional header desconhecido: 0x{magic:04x}")
    checksum_offset = optional_offset + 64
    # Entrada 4 do diretório de dados: tabela de certificados (Authenticode).
    dir_base = optional_offset + (96 if not is64 else 112)
    cert_entry_offset = dir_base + 4 * 8
    cert_offset = _u32(data, cert_entry_offset) if cert_entry_offset + 8 <= len(data) else 0
    cert_size = _u32(data, cert_entry_offset + 4) if cert_entry_offset + 8 <= len(data) else 0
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
        })

    def rva_to_offset(rva: int) -> int | None:
        for section in sections:
            start = section["virtual_address"]
            size = max(section["virtual_size"], section["raw_size"])
            if start <= rva < start + max(1, size):
                return section["raw_pointer"] + (rva - start)
        return None

    imports: list[dict[str, Any]] = []
    if optional_size >= (96 if not is64 else 112):
        import_rva = _u32(data, dir_base)
        import_offset = rva_to_offset(import_rva) if import_rva else None
        if import_offset is not None:
            for index in range(128):
                base = import_offset + index * 20
                if base + 20 > len(data):
                    break
                name_rva = _u32(data, base + 12)
                first_thunk = _u32(data, base + 16)
                original_thunk = _u32(data, base)
                if not name_rva and not first_thunk and not original_thunk:
                    break
                if not name_rva:
                    continue
                name_offset = rva_to_offset(name_rva)
                if name_offset is None or name_offset >= len(data):
                    continue
                dll = data[name_offset:].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                functions: list[str] = []
                thunk_rva = original_thunk or first_thunk
                thunk_offset = rva_to_offset(thunk_rva) if thunk_rva else None
                if thunk_offset is not None:
                    step = 8 if is64 else 4
                    for thunk_index in range(4096):
                        entry = thunk_offset + thunk_index * step
                        if entry + step > len(data):
                            break
                        value = int.from_bytes(data[entry:entry + step], "little")
                        if value == 0:
                            break
                        if value >> (step * 8 - 1):
                            continue  # import por ordinal, sem nome
                        hint_offset = rva_to_offset(value)
                        if hint_offset is None or hint_offset + 2 >= len(data):
                            continue
                        func = data[hint_offset + 2:].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                        if func:
                            functions.append(func)
                imports.append({"dll": dll, "functions": functions})
                if len(imports) >= MAX_IMPORTS:
                    break
    return {
        "pe_offset": pe_offset,
        "machine": machine,
        "section_count": section_count,
        "timestamp": timestamp,
        "optional_size": optional_size,
        "characteristics": characteristics,
        "optional_offset": optional_offset,
        "bits": bits,
        "is64": is64,
        "magic": magic,
        "checksum_offset": checksum_offset,
        "cert_entry_offset": cert_entry_offset,
        "cert_offset": cert_offset,
        "cert_size": cert_size,
        "sections": sections,
        "imports": imports,
    }


def rich_header_hash(data: bytes) -> dict[str, Any]:
    """Calcula o hash do Rich header (fingerprint da toolchain).

    O Rich header fica entre o stub DOS e a assinatura PE, cifrado por XOR
    com uma chave de 32 bits que segue o marcador ``Rich`` em claro. A
    região decifrada começa com ``DanS`` e contém registros de 8 bytes
    (produto/build e contagem de uso). Devolve os hashes MD5 e SHA-256 dos
    bytes decifrados e os registros interpretados. Sem Rich header,
    devolve ``found`` falso.
    """
    payload = _as_bytes(data)
    if len(payload) < 64 or payload[:2] != b"MZ":
        raise ValidationError("não é um executável PE (assinatura MZ ausente)")
    rich_at = payload.find(b"Rich")
    if rich_at < 0 or rich_at + 8 > len(payload):
        return {"found": False, "md5": None, "sha256": None, "entries": [], "offset": None}
    key = struct.unpack_from("<I", payload, rich_at + 4)[0]
    if key == 0:
        return {"found": False, "md5": None, "sha256": None, "entries": [], "offset": None}
    # Desfaz o XOR de 4 em 4 bytes, do marcador para trás, até achar "DanS".
    start: int | None = None
    decrypted = bytearray()
    position = rich_at - 4
    while position >= 64:
        word = struct.unpack_from("<I", payload, position)[0] ^ key
        chunk = struct.pack("<I", word)
        decrypted[:0] = chunk
        if chunk == b"DanS":
            start = position
            break
        position -= 4
    if start is None:
        return {"found": False, "md5": None, "sha256": None, "entries": [], "offset": None}
    rich_bytes = bytes(decrypted)
    entries: list[dict[str, Any]] = []
    body = rich_bytes[4:]
    for index in range(0, len(body) - len(body) % 8, 8):
        first, count = struct.unpack_from("<II", body, index)
        entries.append({
            "product_id": first & 0xFFFF,
            "build": (first >> 16) & 0xFFFF,
            "count": count,
        })
    return {
        "found": True,
        "offset": start,
        "size_bytes": len(rich_bytes),
        "md5": hashlib.md5(rich_bytes).hexdigest(),
        "sha256": hashlib.sha256(rich_bytes).hexdigest(),
        "entries": entries,
        "entry_count": len(entries),
    }


def compute_imphash(data: bytes) -> dict[str, Any]:
    """Calcula o imphash (MD5 dos imports normalizados, Mandiant).

    Normalização: nomes de DLL e de função em minúsculas, sem caminho,
    na ordem da tabela de imports, no formato
    ``dll.funcao,dll.funcao,...``. Sem imports, o imphash é o MD5 da
    string vazia. Devolve também a lista de imports usada.
    """
    payload = _as_bytes(data)
    info = _parse_pe(payload)
    parts: list[str] = []
    flat: list[str] = []
    for entry in info["imports"]:
        dll = entry["dll"].rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
        if not dll:
            continue
        for func in entry["functions"]:
            label = f"{dll}.{func.lower()}"
            parts.append(label)
            flat.append(label)
        if not entry["functions"]:
            flat.append(dll)
    normalized = ",".join(parts)
    return {
        "imphash": hashlib.md5(normalized.encode("ascii", errors="replace")).hexdigest(),
        "imports": flat,
        "import_count": len(flat),
        "dll_count": len({entry["dll"].lower() for entry in info["imports"] if entry["dll"]}),
        "normalized": normalized,
    }


def compute_pehash(data: bytes) -> dict[str, Any]:
    """Calcula o pehash (hash estrutural, Wicherski, com imports).

    SHA-1 sobre os campos estruturais do PE: cabeçalho COFF, campos
    selecionados do optional header, descritores de cada seção (nome,
    tamanhos, endereços e características) e os nomes normalizados dos
    imports. Dois binários com a mesma estrutura (mesmo compilador e
    mesmas seções/imports) tendem ao mesmo pehash mesmo com o código
    alterado; não é prova de identidade.
    """
    payload = _as_bytes(data)
    info = _parse_pe(payload)
    optional = info["optional_offset"]
    blob = bytearray()
    # Cabeçalho COFF: machine, seções, timestamp, símbolos, optional size, flags.
    blob += struct.pack(
        "<HHIIIHH",
        info["machine"], info["section_count"], info["timestamp"],
        _u32(payload, info["pe_offset"] + 12), _u32(payload, info["pe_offset"] + 16),
        info["optional_size"], info["characteristics"],
    )
    # Optional header: campos que descrevem o binário, não o código.
    # O CheckSum (offset 64) fica de fora: ele muda a cada rebuild e não
    # descreve a estrutura.
    for offset, size in (
        (0, 2), (2, 1), (3, 1), (4, 4), (8, 4), (12, 4), (16, 4),
        (20, 4), (24, 8 if info["is64"] else 4), (28, 4), (32, 4),
        (36, 2), (38, 2), (40, 2), (42, 2), (44, 2), (46, 2),
        (48, 4), (52, 4), (56, 4), (60, 4),
        (68, 2), (70, 2),
    ):
        field_off = optional + offset
        if field_off + size <= len(payload):
            blob += payload[field_off:field_off + size]
    for section in info["sections"]:
        blob += section["name"].encode("latin-1", errors="replace").ljust(8, b"\x00")[:8]
        blob += struct.pack(
            "<IIIII",
            section["virtual_size"], section["virtual_address"],
            section["raw_size"], section["raw_pointer"], section["characteristics"],
        )
    import_names = sorted({
        entry["dll"].rsplit("\\", 1)[-1].lower()
        for entry in info["imports"] if entry["dll"]
    })
    for name in import_names:
        blob += name.encode("ascii", errors="replace") + b"\x00"
    return {
        "pehash": hashlib.sha1(bytes(blob)).hexdigest(),
        "section_count": len(info["sections"]),
        "import_dll_count": len(import_names),
        "bits": info["bits"],
    }


def compute_authentihash(data: bytes, algorithm: str = "sha256") -> dict[str, Any]:
    """Calcula o authentihash (hash do PE excluindo assinatura e checksum).

    Segue a definição da Microsoft para Authenticode: o hash cobre todo o
    ficheiro exceto o campo CheckSum do optional header, a entrada da
    tabela de certificados no diretório de dados e o próprio blob de
    certificados (que fica no overlay). ``algorithm`` pode ser
    ``md5``, ``sha1``, ``sha256``, ``sha384`` ou ``sha512``.
    """
    payload = _as_bytes(data)
    if not isinstance(algorithm, str) or algorithm.lower() not in {"md5", "sha1", "sha256", "sha384", "sha512"}:
        raise ValidationError("algorithm deve ser md5, sha1, sha256, sha384 ou sha512")
    info = _parse_pe(payload)
    digest = hashlib.new(algorithm.lower())
    checksum_off = info["checksum_offset"]
    cert_entry_off = info["cert_entry_offset"]
    # Fim do hash: início do blob de certificados, ou fim do ficheiro.
    cert_off = info["cert_offset"]
    end = cert_off if cert_off and cert_off <= len(payload) else len(payload)
    ranges = [
        (0, checksum_off),
        (checksum_off + 4, cert_entry_off),
        (cert_entry_off + 8, end),
    ]
    for start, stop in ranges:
        if stop > start:
            digest.update(payload[start:stop])
    return {
        "authentihash": digest.hexdigest(),
        "algorithm": algorithm.lower(),
        "checksum_excluded": True,
        "certificate_excluded": bool(cert_off),
        "certificate_offset": cert_off or None,
        "certificate_size": info["cert_size"] or None,
        "hashed_bytes": sum(max(0, stop - start) for start, stop in ranges),
    }


_HASH_SPECS: tuple[tuple[int, str, str], ...] = (
    (32, "md5", "MD5 (ou NTLM/MD4 — mesmo formato, indistinguível sem contexto)"),
    (40, "sha1", "SHA-1"),
    (56, "sha224", "SHA-224"),
    (64, "sha256", "SHA-256 (ou SHA3-256)"),
    (96, "sha384", "SHA-384"),
    (128, "sha512", "SHA-512 (ou SHA3-512)"),
)
_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_KNOWN_PREFIXES: tuple[tuple[str, str, str], ...] = (
    ("$2a$", "bcrypt", "bcrypt ($2a$)"),
    ("$2b$", "bcrypt", "bcrypt ($2b$)"),
    ("$2y$", "bcrypt", "bcrypt ($2y$)"),
    ("$argon2i$", "argon2", "Argon2i"),
    ("$argon2d$", "argon2", "Argon2d"),
    ("$argon2id$", "argon2", "Argon2id"),
    ("$1$", "md5crypt", "MD5-crypt ($1$)"),
    ("$5$", "sha256crypt", "SHA-256-crypt ($5$)"),
    ("$6$", "sha512crypt", "SHA-512-crypt ($6$)"),
    ("$7$", "scrypt", "scrypt ($7$)"),
    ("$y$", "yescrypt", "yescrypt ($y$)"),
    ("$pbkdf2", "pbkdf2", "PBKDF2"),
    ("$scrypt$", "scrypt", "scrypt"),
)


def identify_hash_type(value: str) -> dict[str, Any]:
    """Identifica o tipo de hash por formato e tamanho.

    Reconhece hashes hexadecimais (MD5, SHA-1/224/256/384/512), formatos
    com prefixo (bcrypt, Argon2, *-crypt, scrypt, PBKDF2) e o formato
    ssdeep (dois ``:``). Um mesmo formato pode ter vários algoritmos
    (ex.: 32 hex pode ser MD5 ou NTLM); nesses casos devolve todos os
    candidatos com uma nota de ambiguidade.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("value deve ser uma string não vazia")
    text = value.strip()
    candidates: list[dict[str, Any]] = []
    notes: list[str] = []
    for prefix, kind, label in _KNOWN_PREFIXES:
        if text.startswith(prefix):
            candidates.append({"type": kind, "label": label, "confidence": "alta"})
            break
    if not candidates and text.count(":") == 2 and len(text) >= 7:
        head, _, _ = text.partition(":")
        if head.isdigit():
            candidates.append({
                "type": "ssdeep", "label": "ssdeep (fuzzy hash)", "confidence": "alta",
            })
    if not candidates and _HEX_RE.match(text):
        length = len(text)
        for size, kind, label in _HASH_SPECS:
            if length == size:
                confidence = "alta" if kind not in {"md5", "sha256", "sha512"} else "média"
                candidates.append({"type": kind, "label": label, "confidence": confidence})
        if not candidates:
            if length == 8:
                candidates.append({"type": "crc32", "label": "CRC32 (8 hex)", "confidence": "baixa"})
            else:
                notes.append(f"hexadecimal de {length} caracteres sem tipo conhecido")
    if not candidates:
        notes.append("formato não reconhecido como hash conhecido")
    return {
        "value": text,
        "length": len(text),
        "is_hex": bool(_HEX_RE.match(text)),
        "candidates": candidates,
        "identified": bool(candidates),
        "ambiguous": len(candidates) > 1 or any(c["type"] in {"md5"} for c in candidates),
        "notes": notes,
    }
