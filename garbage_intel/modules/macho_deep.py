"""Parsers profundos de Mach-O — lote E02, grupo E.

Parsers offline e somente leitura de binários Mach-O (32/64 bits e
universais/fat): load commands, dyld info, bind opcodes, chained
fixups, function starts, data in code, encryption info, LC_MAIN,
versões de build, assinatura de código (superblob e CodeDirectory),
dylibs, tabela de símbolos, export trie e proteções de segmento.
Também extrai Info.plist de app bundle.

Tudo aqui trabalha sobre bytes fornecidos pelo operador. Nenhuma
função executa o binário, acessa disco ou rede, burla autenticação
ou coleta dado pessoal: identificadores de time/desenvolvedor
(Team ID) aparecem só quando já estão no material fornecido, e a
verificação de hashes de assinatura é estrutural — não valida
confiança na cadeia de certificados da Apple.

Limitação LGPD: Team ID, bundle id e caminhos podem identificar
uma pessoa ou organização. As funções tratam apenas o material
que o operador forneceu no âmbito de uma investigação legítima;
nada aqui faz doxxing e nenhum dado restrito é acessado. Os testes
usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import hashlib
import plistlib
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_macho_load_commands",
    "parse_macho_dyld_info",
    "parse_macho_bind_opcodes",
    "parse_macho_chained_fixups",
    "parse_macho_function_starts",
    "parse_macho_data_in_code",
    "parse_macho_encryption_info",
    "parse_macho_main",
    "parse_macho_build_version",
    "parse_macho_source_version",
    "parse_macho_code_signature_superblob",
    "parse_macho_code_directory",
    "verify_macho_signature_hashes",
    "parse_macho_dylib_versions",
    "list_macho_architectures",
    "parse_macho_exports_trie",
    "parse_macho_symbol_table",
    "detect_macho_ad_hoc_signature",
    "parse_macho_segment_protections",
    "extract_macho_bundle_info",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x18
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x8000001F
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_LOAD_UPWARD_DYLIB = 0x23
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_FUNCTION_STARTS = 0x26
LC_DYLD_ENVIRONMENT = 0x27
LC_MAIN = 0x80000028
LC_DATA_IN_CODE = 0x29
LC_SOURCE_VERSION = 0x2A
LC_ENCRYPTION_INFO_64 = 0x2C
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x33
LC_DYLD_CHAINED_FIXUPS = 0x34
LC_LOAD_WEAK_DYLIB_2 = 0x80000018

LC_NAMES = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG", 0x4: "LC_THREAD",
    0x5: "LC_UNIXTHREAD", 0x6: "LC_LOADFVMLIB", 0x7: "LC_IDFVMLIB",
    0x8: "LC_IDENT", 0x9: "LC_FVMFILE", 0xA: "LC_PREPAGE",
    0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB", 0xD: "LC_ID_DYLIB",
    0xE: "LC_LOAD_DYLINKER", 0xF: "LC_ID_DYLINKER", 0x10: "LC_PREBOUND_DYLIB",
    0x11: "LC_ROUTINES", 0x12: "LC_SUB_FRAMEWORK", 0x13: "LC_SUB_UMBRELLA",
    0x14: "LC_SUB_CLIENT", 0x15: "LC_SUB_LIBRARY", 0x16: "LC_TWOLEVEL_HINTS",
    0x17: "LC_PREBIND_CKSUM", 0x18: "LC_LOAD_WEAK_DYLIB", 0x19: "LC_SEGMENT_64",
    0x1A: "LC_ROUTINES_64", 0x1B: "LC_UUID", 0x8000001C: "LC_RPATH",
    0x1D: "LC_CODE_SIGNATURE", 0x1E: "LC_SEGMENT_SPLIT_INFO",
    0x8000001F: "LC_REEXPORT_DYLIB", 0x20: "LC_DYLIB_CODE_SIGN_DRS",
    0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO",
    0x80000022: "LC_DYLD_INFO_ONLY", 0x23: "LC_LOAD_UPWARD_DYLIB",
    0x24: "LC_VERSION_MIN_MACOSX", 0x25: "LC_VERSION_MIN_IPHONEOS",
    0x26: "LC_FUNCTION_STARTS", 0x27: "LC_DYLD_ENVIRONMENT",
    0x80000028: "LC_MAIN", 0x29: "LC_DATA_IN_CODE", 0x2A: "LC_SOURCE_VERSION",
    0x2B: "LC_DYLIB_CODE_SIGN_DRS", 0x2C: "LC_ENCRYPTION_INFO_64",
    0x2E: "LC_LINKER_OPTIMIZATION_HINT", 0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS", 0x31: "LC_NOTE", 0x32: "LC_BUILD_VERSION",
    0x33: "LC_DYLD_EXPORTS_TRIE", 0x34: "LC_DYLD_CHAINED_FIXUPS",
    0x35: "LC_DYLD_FIXUPS",
}

CPU_NAMES = {
    0x7: "x86", 0x1000007: "x86_64", 0xC: "arm", 0x100000C: "arm64",
    0x100000D: "arm64_32", 0x9: "ppc", 0x1000009: "ppc64", 0x12: "armv7",
    0xB: "armv6", 0x1000002: "m68k",
}
FILETYPE_NAMES = {
    0x1: "MH_OBJECT", 0x2: "MH_EXECUTE", 0x3: "MH_FVMLIB", 0x4: "MH_CORE",
    0x5: "MH_PRELOAD", 0x6: "MH_DYLIB", 0x7: "MH_DYLINKER", 0x8: "MH_BUNDLE",
    0x9: "MH_DYLIB_STUB", 0xA: "MH_DSYM", 0xB: "MH_KEXT_BUNDLE",
}

CSMAGIC_REQUIREMENT = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CS_ADHOC = 0x2
CS_SLOT_CODEDIRECTORY = 0
CS_SLOT_ENTITLEMENTS = 5
CS_SLOT_DER_ENTITLEMENTS = 7

SLOT_NAMES = {
    0: "code directory", 1: "Info.plist", 2: "requirements",
    3: "resource directory", 4: "application specific",
    5: "entitlements", 6: "representative", 7: "DER entitlements",
    8: "launch constraint (self)", 9: "launch constraint (responsible)",
    10: "launch constraint (trusted)",
}

HASH_TYPES = {1: "SHA-1", 2: "SHA-256", 3: "SHA-256-truncated", 4: "SHA-384"}

DATA_IN_CODE_KINDS = {
    1: "DATA", 2: "JUMP_TABLE8", 3: "JUMP_TABLE16",
    4: "JUMP_TABLE32", 5: "ABS_JUMP_TABLE32",
}

PLATFORM_NAMES = {
    1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS",
    6: "iOSMac", 7: "iOS Simulator", 8: "tvOS Simulator",
    9: "watchOS Simulator", 10: "DriverKit",
}


def _check_bytes(data: Any) -> bytes:
    """Valida o material de entrada (bytes não vazios, dentro do limite)."""
    if data is None or not isinstance(data, bytes):
        raise ValidationError("data deve ser bytes.")
    if not data:
        raise ValidationError("data vazia.")
    if len(data) > MAX_INPUT_BYTES:
        raise ValidationError("data excede o limite de 64 MiB.")
    return data


def _need(data: bytes, offset: int, size: int, what: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ValidationError(f"{what} fora dos limites do arquivo.")


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _cstr(data: bytes, offset: int, limit: int | None = None) -> str:
    end = offset
    stop = len(data) if limit is None else min(len(data), offset + limit)
    while end < stop and data[end] != 0:
        end += 1
    return data[offset:end].decode("utf-8", "replace")


def _uleb(data: bytes, offset: int) -> tuple[int, int]:
    """Lê um inteiro ULEB128; devolve (valor, próximo offset)."""
    result = 0
    shift = 0
    pos = offset
    while True:
        if pos >= len(data):
            raise ValidationError("ULEB128 truncado.")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
        if shift > 63:
            raise ValidationError("ULEB128 muito longo.")
    return result, pos


def _sleb(data: bytes, offset: int) -> tuple[int, int]:
    """Lê um inteiro SLEB128; devolve (valor, próximo offset)."""
    result = 0
    shift = 0
    pos = offset
    while True:
        if pos >= len(data):
            raise ValidationError("SLEB128 truncado.")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            break
        if shift > 63:
            raise ValidationError("SLEB128 muito longo.")
    return result, pos


def _parse_header(data: bytes) -> dict[str, Any]:
    """Parseia o mach_header/mach_header_64; devolve campos e endianness."""
    _need(data, 0, 4, "cabeçalho Mach-O")
    magic = _u32(data, 0)
    if magic in (MH_MAGIC, MH_CIGAM):
        is64 = False
        endian = "<" if magic == MH_MAGIC else ">"
    elif magic in (MH_MAGIC_64, MH_CIGAM_64):
        is64 = True
        endian = "<" if magic == MH_MAGIC_64 else ">"
    else:
        raise ValidationError("magic Mach-O inválido (não é MH_MAGIC/MH_MAGIC_64).")
    size = 32 if is64 else 28
    _need(data, 0, size, "cabeçalho Mach-O")
    fields = struct.unpack_from(endian + "7I" + ("I" if is64 else ""), data, 0)
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = fields[1:7]
    return {
        "magic": magic, "is64": is64, "endian": endian,
        "cputype": cputype, "cpu": CPU_NAMES.get(cputype, f"cpu_{cputype}"),
        "cpusubtype": cpusubtype, "filetype": filetype,
        "filetype_name": FILETYPE_NAMES.get(filetype, f"filetype_{filetype}"),
        "ncmds": ncmds, "sizeofcmds": sizeofcmds, "flags": flags,
        "header_size": size, "reserved": fields[7] if is64 else None,
    }


def _iter_load_commands(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parseia o cabeçalho e itera os load commands brutos."""
    header = _parse_header(data)
    endian = header["endian"]
    offset = header["header_size"]
    commands: list[dict[str, Any]] = []
    for index in range(header["ncmds"]):
        _need(data, offset, 8, f"load command {index}")
        cmd, cmdsize = struct.unpack_from(endian + "II", data, offset)
        if cmdsize < 8:
            raise ValidationError(f"load command {index} com cmdsize inválido ({cmdsize}).")
        _need(data, offset, cmdsize, f"load command {index}")
        commands.append({
            "index": index, "cmd": cmd,
            "cmd_name": LC_NAMES.get(cmd, f"LC_UNKNOWN_0x{cmd:X}"),
            "cmdsize": cmdsize, "offset": offset,
            "data": data[offset:offset + cmdsize],
        })
        offset += cmdsize
    return header, commands


def _find_commands(data: bytes, wanted: set[int]) -> list[dict[str, Any]]:
    """Devolve os load commands cujo cmd está em ``wanted``."""
    _, commands = _iter_load_commands(data)
    return [cmd for cmd in commands if cmd["cmd"] in wanted]


def _version_str(value: int) -> str:
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def parse_macho_load_commands(data: bytes) -> list[dict[str, Any]]:
    """Parseia todos os load commands com tipo, tamanho e dados.

    Devolve uma lista ordenada com índice, ``cmd``, nome do comando,
    ``cmdsize``, offset e os bytes do comando em hexadecimal.
    """
    data = _check_bytes(data)
    _, commands = _iter_load_commands(data)
    return [
        {
            "index": cmd["index"], "cmd": cmd["cmd"], "cmd_name": cmd["cmd_name"],
            "cmdsize": cmd["cmdsize"], "offset": cmd["offset"],
            "data_hex": cmd["data"].hex(),
        }
        for cmd in commands
    ]


def parse_macho_dyld_info(data: bytes) -> dict[str, Any]:
    """Parseia LC_DYLD_INFO(_ONLY) (rebase, bind, lazy bind, weak bind, exports).

    Devolve os offsets e tamanhos de cada stream; se não houver o
    comando, devolve ``present: False``.
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_DYLD_INFO, LC_DYLD_INFO_ONLY})
    if not found:
        return {"present": False, "cmd_name": None, "streams": {}}
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    _need(raw, 0, 48, "LC_DYLD_INFO")
    values = struct.unpack_from(endian + "10I", raw, 8)
    names = ["rebase_off", "rebase_size", "bind_off", "bind_size",
             "weak_bind_off", "weak_bind_size", "lazy_bind_off", "lazy_bind_size",
             "export_off", "export_size"]
    streams = dict(zip(names, values))
    return {
        "present": True, "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
        "streams": streams,
    }


# Opcoes de bind: opcode (alto nibble) -> (nome, formato do operando).
_BIND_OPCODES = {
    0x00: ("BIND_OPCODE_DONE", "none"),
    0x10: ("BIND_OPCODE_SET_DYLIB_ORDINAL_IMM", "imm"),
    0x20: ("BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB", "uleb"),
    0x30: ("BIND_OPCODE_SET_DYLIB_SPECIAL_IMM", "imm"),
    0x40: ("BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM", "string"),
    0x50: ("BIND_OPCODE_SET_TYPE_IMM", "imm"),
    0x60: ("BIND_OPCODE_SET_ADDEND_SLEB", "sleb"),
    0x70: ("BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB", "uleb"),
    0x80: ("BIND_OPCODE_ADD_ADDR_ULEB", "uleb"),
    0x90: ("BIND_OPCODE_DO_BIND", "none"),
    0xA0: ("BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB", "uleb"),
    0xB0: ("BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED", "imm"),
    0xC0: ("BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB", "uleb2"),
}


def _decode_bind_stream(blob: bytes, base_offset: int = 0) -> list[dict[str, Any]]:
    """Decodifica um stream de bind opcodes em operações."""
    ops: list[dict[str, Any]] = []
    pos = 0
    while pos < len(blob):
        byte = blob[pos]
        op_offset = base_offset + pos
        pos += 1
        opcode = byte & 0xF0
        imm = byte & 0x0F
        name, kind = _BIND_OPCODES.get(opcode, (f"BIND_OPCODE_UNKNOWN_0x{opcode:X}", "none"))
        op: dict[str, Any] = {"offset": op_offset, "opcode": opcode, "name": name, "immediate": imm}
        if kind == "uleb":
            value, pos = _uleb(blob, pos)
            op["value"] = value
        elif kind == "sleb":
            value, pos = _sleb(blob, pos)
            op["value"] = value
        elif kind == "string":
            end = blob.find(b"\x00", pos)
            if end == -1:
                raise ValidationError("string de símbolo sem terminador no bind stream.")
            op["symbol"] = blob[pos:end].decode("utf-8", "replace")
            op["flags"] = imm
            pos = end + 1
        elif kind == "uleb2":
            first, pos = _uleb(blob, pos)
            second, pos = _uleb(blob, pos)
            op["count"] = first
            op["skip"] = second
        ops.append(op)
        if opcode == 0x00:
            break
    return ops


def parse_macho_bind_opcodes(data: bytes, stream: str = "bind") -> list[dict[str, Any]]:
    """Decodifica os bind opcodes (BIND_OPCODE_SET_SYMBOL, DO_BIND...).

    ``stream`` escolhe qual stream do LC_DYLD_INFO(_ONLY) decodificar:
    ``bind``, ``weak_bind`` ou ``lazy_bind``.
    """
    data = _check_bytes(data)
    info = parse_macho_dyld_info(data)
    if not info["present"]:
        raise ValidationError("LC_DYLD_INFO(_ONLY) ausente.")
    streams = info["streams"]
    key = {"bind": ("bind_off", "bind_size"),
           "weak_bind": ("weak_bind_off", "weak_bind_size"),
           "lazy_bind": ("lazy_bind_off", "lazy_bind_size")}.get(stream)
    if key is None:
        raise ValidationError(f"stream de bind inválido: {stream!r}.")
    off, size = streams[key[0]], streams[key[1]]
    if size == 0:
        return []
    _need(data, off, size, f"stream {stream}")
    return _decode_bind_stream(data[off:off + size], base_offset=off)


def parse_macho_chained_fixups(data: bytes) -> dict[str, Any]:
    """Parseia LC_DYLD_CHAINED_FIXUPS (fixups encadeados).

    Devolve o cabeçalho do fixups e, por segmento, o formato de
    ponteiro e os offsets de início de página.
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_DYLD_CHAINED_FIXUPS})
    if not found:
        return {"present": False, "segments": []}
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    _need(raw, 0, 12, "LC_DYLD_CHAINED_FIXUPS")
    dataoff, datasize = struct.unpack_from(endian + "II", raw, 8)
    _need(data, dataoff, 28, "dyld_chained_fixups_header")
    header_vals = struct.unpack_from(endian + "7I", data, dataoff)
    result: dict[str, Any] = {
        "present": True, "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
        "dataoff": dataoff, "datasize": datasize,
        "fixups_version": header_vals[0], "starts_offset": header_vals[1],
        "imports_offset": header_vals[2], "symbols_offset": header_vals[3],
        "imports_count": header_vals[4], "imports_format": header_vals[5],
        "symbols_format": header_vals[6], "segments": [],
    }
    starts_off = dataoff + header_vals[1]
    _need(data, starts_off, 4, "dyld_chained_starts_in_image")
    seg_count = _u32(data, starts_off)
    for i in range(seg_count):
        entry_off = starts_off + 4 + i * 4
        _need(data, entry_off, 4, "entrada de segmento chained fixups")
        seg_info_off = _u32(data, entry_off)
        if seg_info_off == 0:
            result["segments"].append({"index": i, "present": False})
            continue
        seg_off = starts_off + seg_info_off
        _need(data, seg_off, 22, "dyld_chained_starts_in_segment")
        size, page_size, pointer_format = struct.unpack_from(endian + "IHH", data, seg_off)
        segment_offset, max_valid_pointer = struct.unpack_from(endian + "QI", data, seg_off + 8)
        page_count = struct.unpack_from(endian + "H", data, seg_off + 20)[0]
        _need(data, seg_off + 22, page_count * 2, "page_start do segmento")
        page_start = list(struct.unpack_from(f"{endian}{page_count}H", data, seg_off + 22)) if page_count else []
        result["segments"].append({
            "index": i, "present": True, "size": size, "page_size": page_size,
            "pointer_format": pointer_format, "segment_offset": segment_offset,
            "max_valid_pointer": max_valid_pointer, "page_count": page_count,
            "page_start": page_start,
        })
    return result


def parse_macho_function_starts(data: bytes) -> list[int]:
    """Parseia LC_FUNCTION_STARTS (endereços de início de função).

    Decodifica a lista ULEB128 de deltas acumulados; devolve os
    endereços absolutos (relativos à base do __TEXT).
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_FUNCTION_STARTS})
    if not found:
        return []
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    dataoff, datasize = struct.unpack_from(endian + "II", raw, 8)
    if datasize == 0:
        return []
    _need(data, dataoff, datasize, "LC_FUNCTION_STARTS")
    blob = data[dataoff:dataoff + datasize]
    addresses: list[int] = []
    current = 0
    pos = 0
    while pos < len(blob):
        delta, pos = _uleb(blob, pos)
        if delta == 0:
            break
        current += delta
        addresses.append(current)
    return addresses


def parse_macho_data_in_code(data: bytes) -> list[dict[str, Any]]:
    """Parseia LC_DATA_IN_CODE (dados embutidos em regiões de código).

    Cada entrada tem offset, tamanho e tipo (DATA ou jump table).
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_DATA_IN_CODE})
    if not found:
        return []
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    dataoff, datasize = struct.unpack_from(endian + "II", raw, 8)
    if datasize == 0:
        return []
    _need(data, dataoff, datasize, "LC_DATA_IN_CODE")
    entries: list[dict[str, Any]] = []
    for i in range(datasize // 8):
        off, length, kind = struct.unpack_from(endian + "IHH", data, dataoff + i * 8)
        entries.append({
            "index": i, "offset": off, "length": length, "kind": kind,
            "kind_name": DATA_IN_CODE_KINDS.get(kind, f"UNKNOWN_{kind}"),
        })
    return entries


def parse_macho_encryption_info(data: bytes) -> dict[str, Any]:
    """Parseia LC_ENCRYPTION_INFO (FairPlay: offset e tamanho cifrados).

    Devolve cryptoff, cryptsize e cryptid (0 = sem criptografia,
    1 = cifrado). Ausente quando o binário não tem o comando.
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64})
    if not found:
        return {"present": False, "encrypted": False}
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    cryptoff, cryptsize, cryptid = struct.unpack_from(endian + "III", raw, 8)
    return {
        "present": True, "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
        "cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid,
        "encrypted": cryptid != 0,
    }


def parse_macho_main(data: bytes) -> dict[str, Any]:
    """Parseia LC_MAIN (entryoff e stacksize).

    Devolve o offset do ponto de entrada (relativo ao __TEXT) e o
    tamanho inicial da pilha; ausente em dylibs e bundles.
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_MAIN})
    if not found:
        return {"present": False}
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    entryoff, stacksize = struct.unpack_from(endian + "QQ", raw, 8)
    return {
        "present": True, "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
        "entryoff": entryoff, "stacksize": stacksize,
    }


def parse_macho_build_version(data: bytes) -> list[dict[str, Any]]:
    """Parseia LC_BUILD_VERSION e LC_VERSION_MIN_* (SDK e versão mínima).

    Devolve uma entrada por comando, com plataforma, versão mínima,
    SDK e ferramentas de build.
    """
    data = _check_bytes(data)
    header = _parse_header(data)
    endian = header["endian"]
    _, commands = _iter_load_commands(data)
    results: list[dict[str, Any]] = []
    for cmd in commands:
        raw = cmd["data"]
        if cmd["cmd"] == LC_BUILD_VERSION:
            _need(raw, 0, 24, "LC_BUILD_VERSION")
            platform, minos, sdk, ntools = struct.unpack_from(endian + "IIII", raw, 8)
            tools = []
            pos = 24
            for _ in range(ntools):
                if pos + 8 > len(raw):
                    break
                tool, version = struct.unpack_from(endian + "II", raw, pos)
                tools.append({"tool": tool, "version": _version_str(version)})
                pos += 8
            results.append({
                "cmd_name": "LC_BUILD_VERSION", "offset": cmd["offset"],
                "platform": platform, "platform_name": PLATFORM_NAMES.get(platform, f"platform_{platform}"),
                "minos": _version_str(minos), "sdk": _version_str(sdk), "tools": tools,
            })
        elif cmd["cmd"] in (LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS,
                            LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS):
            _need(raw, 0, 16, "LC_VERSION_MIN_*")
            version, sdk = struct.unpack_from(endian + "II", raw, 8)
            results.append({
                "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
                "platform": None, "platform_name": cmd["cmd_name"].replace("LC_VERSION_MIN_", ""),
                "minos": _version_str(version), "sdk": _version_str(sdk), "tools": [],
            })
    return results


def parse_macho_source_version(data: bytes) -> dict[str, Any]:
    """Parseia LC_SOURCE_VERSION (versão do código-fonte).

    Decodifica o inteiro de 64 bits em cinco componentes
    (major.minor.patch...); ausente quando o binário não tem o comando.
    """
    data = _check_bytes(data)
    found = _find_commands(data, {LC_SOURCE_VERSION})
    if not found:
        return {"present": False}
    cmd = found[0]
    raw = cmd["data"]
    endian = _parse_header(data)["endian"]
    version = struct.unpack_from(endian + "Q", raw, 8)[0]
    parts = [
        (version >> 40) & 0xFFFFFF,
        (version >> 30) & 0x3FF,
        (version >> 20) & 0x3FF,
        (version >> 10) & 0x3FF,
        version & 0x3FF,
    ]
    return {
        "present": True, "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
        "raw": version, "version": ".".join(str(p) for p in parts),
        "components": parts,
    }


def _find_code_signature(data: bytes) -> tuple[int, int]:
    """Localiza LC_CODE_SIGNATURE; devolve (dataoff, datasize)."""
    found = _find_commands(data, {LC_CODE_SIGNATURE})
    if not found:
        raise ValidationError("LC_CODE_SIGNATURE ausente.")
    raw = found[0]["data"]
    endian = _parse_header(data)["endian"]
    dataoff, datasize = struct.unpack_from(endian + "II", raw, 8)
    _need(data, dataoff, datasize, "assinatura de código")
    return dataoff, datasize


def parse_macho_code_signature_superblob(data: bytes) -> dict[str, Any]:
    """Parseia o superblob de assinatura (CodeDirectory, requirements, entitlements).

    Devolve magic, tamanho, contagem e o índice de blobs com tipo,
    nome e offset de cada entrada.
    """
    data = _check_bytes(data)
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == CSMAGIC_EMBEDDED_SIGNATURE:
        base, blob = 0, data
    else:
        dataoff, datasize = _find_code_signature(data)
        base, blob = dataoff, data[dataoff:dataoff + datasize]
    _need(blob, 0, 12, "superblob")
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValidationError("magic do superblob inválido.")
    _need(blob, 0, length, "superblob")
    entries: list[dict[str, Any]] = []
    for i in range(count):
        pos = 12 + i * 8
        _need(blob, pos, 8, "índice do superblob")
        blob_type, blob_off = struct.unpack_from(">II", blob, pos)
        entries.append({
            "index": i, "type": blob_type,
            "type_name": SLOT_NAMES.get(blob_type, f"slot_{blob_type}"),
            "offset": base + blob_off, "relative_offset": blob_off,
        })
    return {
        "magic": magic, "length": length, "count": count,
        "offset": base, "entries": entries,
    }


def _parse_code_directory_blob(blob: bytes, base: int) -> dict[str, Any]:
    """Parseia um blob CodeDirectory a partir do seu offset."""
    _need(blob, 0, 44, "CodeDirectory")
    magic, length, version = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_CODEDIRECTORY:
        raise ValidationError("magic do CodeDirectory inválido.")
    _need(blob, 0, length, "CodeDirectory")
    flags, hash_offset, ident_offset, n_special, n_code, code_limit = struct.unpack_from(">IIIIII", blob, 12)
    hash_size, hash_type, platform, page_size = struct.unpack_from(">BBBB", blob, 36)
    team_offset = 0
    if version >= 0x20100 and length >= 52:
        team_offset = struct.unpack_from(">I", blob, 48)[0]
    identifier = ""
    if 0 < ident_offset < length:
        identifier = _cstr(blob, ident_offset, length - ident_offset)
    team_id = ""
    if 0 < team_offset < length:
        team_id = _cstr(blob, team_offset, length - team_offset)
    hashes: list[str] = []
    for i in range(n_code):
        pos = hash_offset + i * hash_size
        if pos + hash_size > len(blob):
            break
        hashes.append(blob[pos:pos + hash_size].hex())
    return {
        "magic": magic, "length": length, "version": hex(version),
        "flags": flags, "flags_hex": f"0x{flags:08x}",
        "ad_hoc": bool(flags & CS_ADHOC),
        "hash_offset": hash_offset, "ident_offset": ident_offset,
        "n_special_slots": n_special, "n_code_slots": n_code,
        "code_limit": code_limit, "hash_size": hash_size,
        "hash_type": hash_type, "hash_name": HASH_TYPES.get(hash_type, f"hash_{hash_type}"),
        "platform": platform, "page_size_log": page_size,
        "page_size": 1 << page_size if page_size < 31 else 0,
        "identifier": identifier, "team_id": team_id,
        "team_offset": team_offset, "hashes": hashes, "offset": base,
    }


def parse_macho_code_directory(data: bytes) -> dict[str, Any]:
    """Parseia o CodeDirectory (hashes por página, flags, Team ID).

    Aceita o binário Mach-O completo, o superblob ou o blob do
    CodeDirectory isolado.
    """
    data = _check_bytes(data)
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == CSMAGIC_CODEDIRECTORY:
        return _parse_code_directory_blob(data, 0)
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == CSMAGIC_EMBEDDED_SIGNATURE:
        superblob = parse_macho_code_signature_superblob(data)
        entry = next((e for e in superblob["entries"] if e["type"] == CS_SLOT_CODEDIRECTORY), None)
        if entry is None:
            raise ValidationError("CodeDirectory ausente no superblob.")
        return _parse_code_directory_blob(data[entry["relative_offset"]:], entry["relative_offset"])
    dataoff, datasize = _find_code_signature(data)
    blob = data[dataoff:dataoff + datasize]
    superblob = parse_macho_code_signature_superblob(blob)
    entry = next((e for e in superblob["entries"] if e["type"] == CS_SLOT_CODEDIRECTORY), None)
    if entry is None:
        raise ValidationError("CodeDirectory ausente no superblob.")
    return _parse_code_directory_blob(
        blob[entry["relative_offset"]:], dataoff + entry["relative_offset"])


def verify_macho_signature_hashes(data: bytes) -> dict[str, Any]:
    """Verifica os hashes de páginas da assinatura contra o conteúdo (offline, sem trust).

    Recalcula o hash de cada página de código (até codeLimit) e
    compara com o CodeDirectory. Não valida a cadeia de confiança
    nem a assinatura CMS — apenas a integridade das páginas.
    """
    data = _check_bytes(data)
    cd = parse_macho_code_directory(data)
    hash_name = cd["hash_name"]
    if hash_name == "SHA-1":
        new_hash = lambda b: hashlib.sha1(b).digest()  # noqa: S324
    elif hash_name == "SHA-256":
        new_hash = lambda b: hashlib.sha256(b).digest()
    elif hash_name == "SHA-384":
        new_hash = lambda b: hashlib.sha384(b).digest()
    else:
        raise ValidationError(f"tipo de hash não suportado: {hash_name}.")
    page_size = cd["page_size"]
    if not page_size:
        raise ValidationError("page_size inválido no CodeDirectory.")
    sig_off, sig_size = _find_code_signature(data)
    mismatches: list[int] = []
    checked = 0
    for i, expected_hex in enumerate(cd["hashes"]):
        start = i * page_size
        end = min(start + page_size, cd["code_limit"])
        if start >= len(data) or end <= start:
            break
        page = bytearray(data[start:end])
        # A região da assinatura é zerada no cálculo do hash.
        overlap_start = max(start, sig_off)
        overlap_end = min(end, sig_off + sig_size)
        if overlap_start < overlap_end:
            for j in range(overlap_start - start, overlap_end - start):
                page[j] = 0
        actual = new_hash(bytes(page)).hex()
        checked += 1
        if actual != expected_hex:
            mismatches.append(i)
    return {
        "verified": checked > 0 and not mismatches,
        "hash_name": hash_name, "pages_checked": checked,
        "pages_total": len(cd["hashes"]),
        "mismatches": mismatches, "code_limit": cd["code_limit"],
        "identifier": cd["identifier"], "team_id": cd["team_id"],
    }


def parse_macho_dylib_versions(data: bytes) -> list[dict[str, Any]]:
    """Lista dylibs vinculadas com versões de compatibilidade e corrente.

    Cobre LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB e LC_LOAD_UPWARD_DYLIB.
    """
    data = _check_bytes(data)
    header = _parse_header(data)
    endian = header["endian"]
    wanted = {LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB,
              LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB}
    found = _find_commands(data, wanted)
    results: list[dict[str, Any]] = []
    for cmd in found:
        raw = cmd["data"]
        _need(raw, 0, 24, "comando de dylib")
        name_off, timestamp, current, compat = struct.unpack_from(endian + "IIII", raw, 8)
        name = _cstr(raw, name_off) if 0 < name_off < len(raw) else ""
        results.append({
            "cmd_name": cmd["cmd_name"], "offset": cmd["offset"], "name": name,
            "timestamp": timestamp, "current_version": _version_str(current),
            "compatibility_version": _version_str(compat),
        })
    return results


def list_macho_architectures(data: bytes) -> list[dict[str, Any]]:
    """Lista as arquiteturas de um binário universal (fat).

    Para um binário thin, devolve uma única entrada com a
    arquitetura do cabeçalho.
    """
    data = _check_bytes(data)
    magic = _u32(data, 0)
    if magic in (FAT_MAGIC, FAT_CIGAM):
        _need(data, 0, 8, "fat header")
        nfat = struct.unpack_from(">I", data, 4)[0]
        results: list[dict[str, Any]] = []
        for i in range(nfat):
            pos = 8 + i * 20
            _need(data, pos, 20, "fat_arch")
            cputype, cpusubtype, offset, size, align = struct.unpack_from(">IIIII", data, pos)
            results.append({
                "index": i, "cputype": cputype,
                "cpu": CPU_NAMES.get(cputype, f"cpu_{cputype}"),
                "cpusubtype": cpusubtype, "offset": offset, "size": size,
                "align": align,
            })
        return results
    if magic in (FAT_MAGIC_64, FAT_CIGAM_64):
        _need(data, 0, 8, "fat header")
        nfat = struct.unpack_from(">I", data, 4)[0]
        results = []
        for i in range(nfat):
            pos = 8 + i * 32
            _need(data, pos, 32, "fat_arch_64")
            cputype, cpusubtype = struct.unpack_from(">II", data, pos)
            offset, size, align = struct.unpack_from(">QQI", data, pos + 8)
            results.append({
                "index": i, "cputype": cputype,
                "cpu": CPU_NAMES.get(cputype, f"cpu_{cputype}"),
                "cpusubtype": cpusubtype, "offset": offset, "size": size,
                "align": align,
            })
        return results
    header = _parse_header(data)
    return [{
        "index": 0, "cputype": header["cputype"], "cpu": header["cpu"],
        "cpusubtype": header["cpusubtype"], "offset": 0, "size": len(data),
        "align": 0,
    }]


def parse_macho_exports_trie(data: bytes) -> list[dict[str, Any]]:
    """Parseia a export trie (LC_DYLD_EXPORTS_TRIE).

    Percorre a trie e devolve cada símbolo exportado com flags,
    endereço e nome completo.
    """
    data = _check_bytes(data)
    info = parse_macho_dyld_info(data)
    if not info["present"]:
        raise ValidationError("LC_DYLD_INFO(_ONLY) ausente.")
    off = info["streams"]["export_off"]
    size = info["streams"]["export_size"]
    if size == 0:
        return []
    _need(data, off, size, "export trie")
    blob = data[off:off + size]

    exports: list[dict[str, Any]] = []

    def walk(node_off: int, prefix: str, depth: int) -> None:
        if depth > 64:
            raise ValidationError("export trie muito profunda.")
        if node_off >= len(blob):
            raise ValidationError("nó da export trie fora dos limites.")
        pos = node_off
        terminal_size, pos = _uleb(blob, pos)
        if terminal_size:
            end = pos + terminal_size
            if end > len(blob):
                raise ValidationError("terminal da export trie truncado.")
            flags, p2 = _uleb(blob, pos)
            address, _ = _uleb(blob, p2)
            exports.append({"symbol": prefix, "flags": flags, "address": address})
            pos = end
        if pos >= len(blob):
            return
        child_count = blob[pos]
        pos += 1
        for _ in range(child_count):
            end = blob.find(b"\x00", pos)
            if end == -1:
                raise ValidationError("aresta da export trie sem terminador.")
            label = blob[pos:end].decode("utf-8", "replace")
            child_off, pos2 = _uleb(blob, end + 1)
            walk(child_off, prefix + label, depth + 1)
            pos = pos2

    walk(0, "", 0)
    return exports


def parse_macho_symbol_table(data: bytes) -> list[dict[str, Any]]:
    """Parseia LC_SYMTAB (tabela de símbolos nlist).

    Devolve cada símbolo com nome, tipo, seção, descrição e valor.
    """
    data = _check_bytes(data)
    header = _parse_header(data)
    endian = header["endian"]
    found = _find_commands(data, {LC_SYMTAB})
    if not found:
        return []
    cmd = found[0]
    raw = cmd["data"]
    symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", raw, 8)
    _need(data, stroff, strsize, "string table")
    strtab = data[stroff:stroff + strsize]
    entry_size = 16 if header["is64"] else 12
    symbols: list[dict[str, Any]] = []
    for i in range(nsyms):
        pos = symoff + i * entry_size
        _need(data, pos, entry_size, "entrada nlist")
        if header["is64"]:
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(endian + "IBBHQ", data, pos)
        else:
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(endian + "IBBHI", data, pos)
        name = ""
        if 0 < n_strx < len(strtab):
            name = _cstr(strtab, n_strx)
        symbols.append({
            "index": i, "name": name, "strx": n_strx, "type": n_type,
            "type_hex": f"0x{n_type:02x}", "section": n_sect,
            "desc": n_desc, "value": n_value,
        })
    return symbols


def detect_macho_ad_hoc_signature(data: bytes) -> dict[str, Any]:
    """Detecta assinatura ad-hoc (sem identidade de desenvolvedor).

    Considera ad-hoc quando a flag CS_ADHOC está presente no
    CodeDirectory ou o identificador é ``-`` e não há Team ID.
    """
    data = _check_bytes(data)
    try:
        cd = parse_macho_code_directory(data)
    except ValidationError:
        return {
            "present": False, "ad_hoc": False, "identifier": "",
            "team_id": "", "flags_hex": "",
            "note": "Sem CodeDirectory: binário sem assinatura de código.",
        }
    ad_hoc = cd["ad_hoc"] or (cd["identifier"] == "-" and not cd["team_id"])
    return {
        "present": True, "ad_hoc": ad_hoc,
        "identifier": cd["identifier"], "team_id": cd["team_id"],
        "flags": cd["flags"], "flags_hex": cd["flags_hex"],
        "note": (
            "Assinatura ad-hoc não prova autoria nem confiança; indica "
            "apenas ausência de identidade de desenvolvedor."
        ),
    }


def parse_macho_segment_protections(data: bytes) -> list[dict[str, Any]]:
    """Lista proteções de segmentos (maxprot/initprot, segmentos RWX).

    Devolve cada segmento com nome, proteções e sinalização de
    segmento executável e gravável ao mesmo tempo (RWX).
    """
    data = _check_bytes(data)
    header = _parse_header(data)
    endian = header["endian"]
    found = _find_commands(data, {LC_SEGMENT, LC_SEGMENT_64})
    results: list[dict[str, Any]] = []
    for cmd in found:
        raw = cmd["data"]
        is64 = cmd["cmd"] == LC_SEGMENT_64
        name = raw[8:24].split(b"\x00", 1)[0].decode("utf-8", "replace")
        if is64:
            _need(raw, 0, 72, "LC_SEGMENT_64")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = struct.unpack_from(endian + "QQQQIIII", raw, 24)
        else:
            _need(raw, 0, 56, "LC_SEGMENT")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = struct.unpack_from(endian + "IIIIIIII", raw, 24)

        def prot_bits(value: int) -> list[str]:
            bits = []
            if value & 1:
                bits.append("R")
            if value & 2:
                bits.append("W")
            if value & 4:
                bits.append("X")
            return bits

        results.append({
            "cmd_name": cmd["cmd_name"], "offset": cmd["offset"],
            "segname": name, "vmaddr": vmaddr, "vmsize": vmsize,
            "fileoff": fileoff, "filesize": filesize,
            "maxprot": maxprot, "maxprot_str": "".join(prot_bits(maxprot)),
            "initprot": initprot, "initprot_str": "".join(prot_bits(initprot)),
            "nsects": nsects, "flags": flags,
            "rwx": bool((initprot & 0x7) == 0x7),
        })
    return results


def extract_macho_bundle_info(data: bytes | str) -> dict[str, Any]:
    """Extrai Info.plist de app bundle (bundle id, versão, executável).

    Recebe o conteúdo do Info.plist (XML ou binário) como bytes ou
    str e devolve os campos principais do bundle.
    """
    if data is None or not isinstance(data, (bytes, str)):
        raise ValidationError("data deve ser bytes ou str com um plist.")
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    if not raw:
        raise ValidationError("data vazia.")
    if len(raw) > MAX_INPUT_BYTES:
        raise ValidationError("data excede o limite de 64 MiB.")
    try:
        plist = plistlib.loads(raw)
    except Exception as exc:
        raise ValidationError(f"Info.plist inválido: {exc}") from exc
    if not isinstance(plist, dict):
        raise ValidationError("Info.plist deve ser um dicionário.")
    return {
        "bundle_id": plist.get("CFBundleIdentifier"),
        "name": plist.get("CFBundleName"),
        "display_name": plist.get("CFBundleDisplayName"),
        "version": plist.get("CFBundleShortVersionString"),
        "build": plist.get("CFBundleVersion"),
        "executable": plist.get("CFBundleExecutable"),
        "minimum_os": plist.get("LSMinimumSystemVersion"),
        "package_type": plist.get("CFBundlePackageType"),
    }
