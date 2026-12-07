"""Análise profunda de PE/COFF — lote E03, grupo E (malware e engenharia reversa).

Parser offline, somente leitura, de executáveis PE (DOS MZ, COFF, Optional
Header PE32/PE32+): Rich header, TLS callbacks, load config, bound imports,
diretório de debug, PDB, checksum, DOS stub, export forwarding, imports por
ordinal, entry point, características de seções, código em seções de dados,
version info, manifesto e anomalias da tabela de imports.

Tudo trabalha sobre bytes já fornecidos pelo operador; nada aqui executa
o binário, acessa a rede ou dado restrito. Os resultados são indicadores
de triagem, nunca provas definitivas.
"""

from __future__ import annotations

import math
import re
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_rich_header",
    "parse_tls_callbacks",
    "parse_load_config",
    "parse_bound_imports",
    "parse_debug_directory",
    "extract_pdb_path",
    "validate_pe_checksum",
    "analyze_dos_stub",
    "detect_export_forwarding",
    "list_ordinal_only_imports",
    "detect_entry_point_anomalies",
    "analyze_section_characteristics",
    "detect_code_in_data_sections",
    "detect_version_info_spoofing",
    "detect_manifest_anomalies",
    "detect_import_table_anomalies",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024

_DIR_NAMES = {
    0: "EXPORT", 1: "IMPORT", 2: "RESOURCE", 3: "EXCEPTION", 4: "SECURITY",
    5: "BASERELOC", 6: "DEBUG", 7: "ARCHITECTURE", 8: "GLOBALPTR",
    9: "TLS", 10: "LOAD_CONFIG", 11: "BOUND_IMPORT", 12: "IAT",
    13: "DELAY_IMPORT", 14: "COM_DESCRIPTOR", 15: "RESERVED",
}
_DEBUG_TYPES = {
    0: "UNKNOWN", 1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC",
    5: "EXCEPTION", 6: "FIXUP", 7: "OMAP_TO_SRC", 8: "OMAP_FROM_SRC",
    9: "BORLAND", 10: "RESERVED10", 11: "CLSID", 12: "VC_FEATURE",
    13: "POGO", 14: "ILTCG", 15: "MPX", 16: "REPRO",
    17: "EX_DLLCHARACTERISTICS", 20: "BTF",
}
_STD_DOS_MESSAGE = b"This program cannot be run in DOS mode"
_SUSPICIOUS_SECTION_NAMES = {
    ".vmp0", ".vmp1", ".vmp2", ".themida", ".winlice", ".aspack",
    ".adata", ".pec1", ".pec2", ".mpress1", ".mpress2", ".enigma",
    ".obsidium", ".pelock", ".molebox", ".nsp0", ".nsp1", ".upx0",
    ".upx1", ".upx2", ".rlpack", ".kkrunchy", ".xdata",
}
_PROLOGUES = (
    b"\x55\x8b\xec", b"\x55\x89\xe5", b"\x48\x89\x5c\x24", b"\x48\x83\xec",
    b"\x53\x56\x57", b"\x40\x53\x48\x83\xec", b"\x48\x89\x4c\x24",
    b"\x55\x48\x89\xe5", b"\x56\x57\x55\x53",
)


def _checked(data: Any) -> bytes:
    """Valida bytes de entrada; levanta ValidationError se inválidos."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError("data deve ser bytes", field="data")
    raw = bytes(data)
    if not raw:
        raise ValidationError("data vazia", field="data")
    if len(raw) > MAX_INPUT_BYTES:
        raise ValidationError(f"data excede {MAX_INPUT_BYTES} bytes", field="data")
    return raw


def _u16(data: bytes, off: int) -> int | None:
    return struct.unpack_from("<H", data, off)[0] if 0 <= off and off + 2 <= len(data) else None


def _u32(data: bytes, off: int) -> int | None:
    return struct.unpack_from("<I", data, off)[0] if 0 <= off and off + 4 <= len(data) else None


def _u64(data: bytes, off: int) -> int | None:
    return struct.unpack_from("<Q", data, off)[0] if 0 <= off and off + 8 <= len(data) else None


def _cstring(data: bytes, off: int, limit: int = 4096) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = [0] * 256
    for byte in sample:
        counts[byte] += 1
    total = len(sample)
    value = 0.0
    for count in counts:
        if count:
            p = count / total
            value -= p * math.log2(p)
    return value


def _parse_pe(data: bytes) -> dict[str, Any]:
    """Parseia DOS header, COFF header, Optional Header e seções de um PE."""
    raw = _checked(data)
    if len(raw) < 64 or raw[:2] != b"MZ":
        raise ValidationError("não é um arquivo PE (magic MZ ausente)", field="data")
    e_lfanew = _u32(raw, 0x3C)
    if e_lfanew is None or e_lfanew + 6 > len(raw) or raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValidationError("assinatura PE ausente ou e_lfanew inválido", field="data")
    coff = e_lfanew + 4
    if coff + 20 > len(raw):
        raise ValidationError("COFF header truncado", field="data")
    machine, n_sections, _ts, _symtab, _nsyms, opt_size, characteristics = struct.unpack_from("<HHIIIHH", raw, coff)
    opt = coff + 20
    if opt + 2 > len(raw):
        raise ValidationError("Optional Header truncado", field="data")
    magic = _u16(raw, opt)
    is64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise ValidationError(f"Optional Header magic inválido: 0x{magic:x}", field="data")
    if is64:
        entry_rva = _u32(raw, opt + 16)
        image_base = _u64(raw, opt + 24)
        size_of_image = _u32(raw, opt + 56)
        size_of_headers = _u32(raw, opt + 60)
        checksum = _u32(raw, opt + 64)
        num_dirs = _u32(raw, opt + 108)
        dirs_off = opt + 112
    else:
        entry_rva = _u32(raw, opt + 16)
        image_base = _u32(raw, opt + 28)
        size_of_image = _u32(raw, opt + 56)
        size_of_headers = _u32(raw, opt + 60)
        checksum = _u32(raw, opt + 64)
        num_dirs = _u32(raw, opt + 92)
        dirs_off = opt + 96
    directories: list[dict[str, Any]] = []
    for i in range(min(num_dirs or 0, 16)):
        rva = _u32(raw, dirs_off + i * 8)
        size = _u32(raw, dirs_off + i * 8 + 4)
        if rva is None or size is None:
            break
        directories.append({"index": i, "name": _DIR_NAMES.get(i, f"DIR{i}"), "rva": rva, "size": size})
    sec_off = opt + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(n_sections):
        off = sec_off + i * 40
        if off + 40 > len(raw):
            break
        name = raw[off : off + 8].rstrip(b"\x00").decode("utf-8", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", raw, off + 8)
        characteristics_s = _u32(raw, off + 36) or 0
        sections.append({
            "index": i, "name": name, "virtual_size": vsize, "virtual_address": vaddr,
            "raw_size": raw_size, "raw_ptr": raw_ptr, "characteristics": characteristics_s,
            "executable": bool(characteristics_s & 0x20000000),
            "readable": bool(characteristics_s & 0x40000000),
            "writable": bool(characteristics_s & 0x80000000),
            "initialized": bool(characteristics_s & 0x40),
            "uninitialized": bool(characteristics_s & 0x80),
        })
    return {
        "raw": raw, "e_lfanew": e_lfanew, "machine": machine,
        "num_sections": n_sections, "characteristics": characteristics,
        "is64": is64, "entry_rva": entry_rva or 0, "image_base": image_base or 0,
        "size_of_image": size_of_image or 0, "size_of_headers": size_of_headers or 0,
        "checksum": checksum or 0, "directories": directories, "sections": sections,
        "optional_offset": opt, "coff_offset": coff,
    }


def _directory(pe: dict[str, Any], name: str) -> dict[str, Any] | None:
    for directory in pe["directories"]:
        if directory["name"] == name:
            return directory
    return None


def _rva_to_offset(pe: dict[str, Any], rva: int) -> int | None:
    if rva < pe["size_of_headers"]:
        return rva
    for section in pe["sections"]:
        vaddr, vsize = section["virtual_address"], max(section["virtual_size"], section["raw_size"])
        if vaddr <= rva < vaddr + vsize:
            return section["raw_ptr"] + (rva - vaddr)
    return None


def _section_at_rva(pe: dict[str, Any], rva: int) -> dict[str, Any] | None:
    for section in pe["sections"]:
        vaddr, vsize = section["virtual_address"], max(section["virtual_size"], section["raw_size"])
        if vaddr <= rva < vaddr + vsize:
            return section
    return None


def _pe_checksum(raw: bytes, checksum_field_off: int) -> int:
    """Checksum PE oficial (soma de words com carry, como no algoritmo da MS)."""
    total = 0
    size = len(raw)
    limit = size - (size % 2)
    for off in range(0, limit, 2):
        if off == checksum_field_off:
            continue
        total += struct.unpack_from("<H", raw, off)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if size % 2:
        total += raw[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total += size
    return total & 0xFFFFFFFF


def parse_rich_header(data: bytes) -> dict[str, Any]:
    """Parseia o Rich header (records xor com checksum, produtos/compiladores).

    O Rich header fica entre o DOS stub e o PE header; cada dword é xor
    com a chave presente no campo ``Rich``. Cada record traz (prodid, build,
    count) — prodid identifica o componente do toolchain da Microsoft.
    """
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    rich_off = raw.find(b"Rich", 0, pe["e_lfanew"])
    if rich_off < 0:
        return {"present": False, "records": [], "key": None, "checksum": None}
    key = _u32(raw, rich_off + 4)
    if key is None:
        return {"present": False, "records": [], "key": None, "checksum": None}
    dans_off = raw.find(b"DanS", 0, rich_off)
    if dans_off < 0:
        return {"present": True, "records": [], "key": key, "checksum": None}
    checksum = _u32(raw, dans_off + 4)
    if checksum is not None:
        checksum ^= key
    records: list[dict[str, Any]] = []
    pos = dans_off + 8
    while pos + 8 <= rich_off:
        value = _u32(raw, pos)
        count = _u32(raw, pos + 4)
        if value is None or count is None:
            break
        value ^= key
        count ^= key
        records.append({"prodid": value >> 16, "build": value & 0xFFFF, "count": count,
                        "raw": value})
        pos += 8
    return {"present": True, "records": records, "key": key, "checksum": checksum,
            "record_count": len(records)}


def parse_tls_callbacks(data: bytes) -> dict[str, Any]:
    """Lista callbacks TLS do diretório TLS (executados antes do entry point)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    directory = _directory(pe, "TLS")
    if directory is None or directory["rva"] == 0:
        return {"present": False, "callbacks": [], "count": 0}
    off = _rva_to_offset(pe, directory["rva"])
    if off is None:
        return {"present": True, "callbacks": [], "count": 0, "error": "TLS RVA fora de seção"}
    is64 = pe["is64"]
    addr_size = 8 if is64 else 4
    cb_off = off + (24 if is64 else 12)
    cb_rva = _u64(raw, cb_off) if is64 else _u32(raw, cb_off)
    callbacks: list[dict[str, Any]] = []
    if cb_rva:
        va = cb_rva - pe["image_base"]
        cb_file_off = _rva_to_offset(pe, va)
        if cb_file_off is not None:
            for i in range(64):
                value = _u64(raw, cb_file_off + i * 8) if is64 else _u32(raw, cb_file_off + i * 4)
                if value is None or value == 0:
                    break
                callbacks.append({"index": i, "address": value, "rva": value - pe["image_base"]})
    return {"present": True, "callbacks": callbacks, "count": len(callbacks),
            "tls_rva": directory["rva"], "tls_size": directory["size"]}


def parse_load_config(data: bytes) -> dict[str, Any]:
    """Parseia o load config directory (Guard CF, SEH, CHPE, GS)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    directory = _directory(pe, "LOAD_CONFIG")
    if directory is None or directory["rva"] == 0:
        return {"present": False, "fields": {}}
    off = _rva_to_offset(pe, directory["rva"])
    if off is None:
        return {"present": True, "fields": {}, "error": "LOAD_CONFIG RVA fora de seção"}
    size = _u32(raw, off) or 0
    is64 = pe["is64"]
    fields: dict[str, Any] = {"size": size}
    fmt_ptr = "<Q" if is64 else "<I"
    ptr_size = 8 if is64 else 4

    def _ptr(pos: int) -> int | None:
        return struct.unpack_from(fmt_ptr, raw, pos)[0] if pos + ptr_size <= len(raw) else None

    # Offsets do IMAGE_LOAD_CONFIG_DIRECTORY (PE32+: ponteiros de 8 bytes;
    # PE32: ponteiros de 4 bytes). SecurityCookie fica após EditList.
    cookie_off = (0x58 if is64 else 0x3C)
    fields["security_cookie"] = _ptr(off + cookie_off)
    fields["se_handler_table"] = _ptr(off + cookie_off + ptr_size)
    fields["se_handler_count"] = _u64(raw, off + cookie_off + 2 * ptr_size) if is64 else _u32(raw, off + cookie_off + 2 * ptr_size)
    fields["guard_cf_check_function_pointer"] = _ptr(off + cookie_off + 3 * ptr_size)
    fields["guard_cf_dispatch_function_pointer"] = _ptr(off + cookie_off + 4 * ptr_size)
    fields["guard_cf_function_table"] = _ptr(off + cookie_off + 5 * ptr_size)
    fields["guard_cf_function_count"] = _u64(raw, off + cookie_off + 6 * ptr_size) if is64 else _u32(raw, off + cookie_off + 6 * ptr_size)
    guard_flags_off = off + cookie_off + 7 * ptr_size
    fields["guard_flags"] = _u32(raw, guard_flags_off)
    fields["guard_cf_enabled"] = bool((fields["guard_flags"] or 0) & 0x100)
    fields["guard_flags_value"] = fields["guard_flags"]
    return {"present": True, "fields": fields, "directory_size": directory["size"]}


def parse_bound_imports(data: bytes) -> dict[str, Any]:
    """Parseia bound imports (DLLs com timestamp e endereço vinculado)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    directory = _directory(pe, "BOUND_IMPORT")
    if directory is None or directory["rva"] == 0:
        return {"present": False, "imports": []}
    off = _rva_to_offset(pe, directory["rva"])
    if off is None:
        return {"present": True, "imports": [], "error": "BOUND_IMPORT RVA fora de seção"}
    imports: list[dict[str, Any]] = []
    pos = off
    limit = off + directory["size"]
    for _ in range(256):
        if pos + 8 > min(limit, len(raw)):
            break
        timestamp, name_off, num_forwards = struct.unpack_from("<IHH", raw, pos)
        if name_off == 0 and timestamp == 0 and num_forwards == 0:
            break
        name = _cstring(raw, off + name_off)
        forwards: list[dict[str, Any]] = []
        fpos = pos + 8
        for _ in range(num_forwards):
            if fpos + 8 > min(limit, len(raw)):
                break
            fts, fname_off, _fnum = struct.unpack_from("<IHH", raw, fpos)
            forwards.append({"timestamp": fts, "module": _cstring(raw, off + fname_off)})
            fpos += 8
        imports.append({"timestamp": timestamp, "module": name, "forwards": forwards})
        pos = fpos if num_forwards else pos + 8
        if num_forwards == 0 and timestamp == 0:
            break
    return {"present": True, "imports": imports, "count": len(imports)}


def parse_debug_directory(data: bytes) -> dict[str, Any]:
    """Parseia o diretório de debug (entradas CodeView, PDB, timestamps)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    directory = _directory(pe, "DEBUG")
    if directory is None or directory["rva"] == 0:
        return {"present": False, "entries": []}
    off = _rva_to_offset(pe, directory["rva"])
    if off is None:
        return {"present": True, "entries": [], "error": "DEBUG RVA fora de seção"}
    entries: list[dict[str, Any]] = []
    count = directory["size"] // 28
    for i in range(min(count, 64)):
        pos = off + i * 28
        if pos + 28 > len(raw):
            break
        _char, timestamp, _maj, _min, dtype, size_data, addr_data, ptr_data = struct.unpack_from("<IIHHIIII", raw, pos)
        data_off = ptr_data if ptr_data and ptr_data < len(raw) else _rva_to_offset(pe, addr_data)
        blob = raw[data_off : data_off + size_data] if data_off is not None and size_data else b""
        entries.append({"index": i, "type": dtype, "type_name": _DEBUG_TYPES.get(dtype, f"UNKNOWN({dtype})"),
                        "timestamp": timestamp, "size_of_data": size_data,
                        "address_of_raw_data": addr_data, "pointer_to_raw_data": ptr_data,
                        "data_preview": blob[:32].hex()})
    return {"present": True, "entries": entries, "count": len(entries)}


def extract_pdb_path(data: bytes) -> dict[str, Any]:
    """Extrai o caminho PDB (CodeView) com GUID e idade."""
    debug = parse_debug_directory(data)
    raw = _checked(data)
    pe = _parse_pe(raw)
    for entry in debug.get("entries", []):
        if entry["type_name"] != "CODEVIEW":
            continue
        data_off = entry["pointer_to_raw_data"]
        if not data_off or data_off + 4 > len(raw):
            continue
        sig = raw[data_off : data_off + 4]
        if sig == b"RSDS" and data_off + 24 <= len(raw):
            guid = raw[data_off + 4 : data_off + 20].hex()
            (age,) = struct.unpack_from("<I", raw, data_off + 20)
            path = _cstring(raw, data_off + 24)
            return {"present": True, "format": "RSDS", "guid": guid, "age": age, "path": path}
        if sig == b"NB10" and data_off + 16 <= len(raw):
            _off, _ts, age = struct.unpack_from("<III", raw, data_off + 4)
            path = _cstring(raw, data_off + 16)
            return {"present": True, "format": "NB10", "guid": None, "age": age, "path": path}
    return {"present": False, "format": None, "guid": None, "age": None, "path": None}


def validate_pe_checksum(data: bytes) -> dict[str, Any]:
    """Valida o checksum do cabeçalho PE contra o calculado."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    checksum_off = pe["optional_offset"] + 64
    calculated = _pe_checksum(raw, checksum_off)
    stored = pe["checksum"]
    return {"stored": stored, "calculated": calculated, "valid": stored == calculated,
            "stored_hex": f"0x{stored:08x}", "calculated_hex": f"0x{calculated:08x}"}


def analyze_dos_stub(data: bytes) -> dict[str, Any]:
    """Analisa o DOS stub (mensagem padrão vs. customizada, tamanho)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    stub = raw[64 : pe["e_lfanew"]]
    has_standard = _STD_DOS_MESSAGE in stub
    text = stub.rstrip(b"\x00")
    printable = re.sub(rb"[^\x20-\x7e]+", b" ", text).decode("ascii", "replace").strip()
    return {"size": len(stub), "is_standard": has_standard,
            "custom": not has_standard and len(printable) > 0,
            "message": printable[:200],
            "e_lfanew": pe["e_lfanew"]}


def detect_export_forwarding(data: bytes) -> dict[str, Any]:
    """Detecta exports encaminhados para outra DLL (forwarders)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    directory = _directory(pe, "EXPORT")
    if directory is None or directory["rva"] == 0:
        return {"present": False, "forwarders": [], "count": 0}
    off = _rva_to_offset(pe, directory["rva"])
    if off is None or off + 40 > len(raw):
        return {"present": True, "forwarders": [], "count": 0, "error": "EXPORT RVA fora de seção"}
    _char, _ts, _maj, _min, _name_rva, _base, n_funcs, n_names, addr_funcs, addr_names, addr_ord = struct.unpack_from("<IIHHIIIIIII", raw, off)
    forwarders: list[dict[str, Any]] = []
    funcs_off = _rva_to_offset(pe, addr_funcs)
    names_off = _rva_to_offset(pe, addr_names)
    ords_off = _rva_to_offset(pe, addr_ord)
    if funcs_off is None:
        return {"present": True, "forwarders": [], "count": 0}
    name_by_ordinal: dict[int, str] = {}
    if names_off is not None and ords_off is not None:
        for i in range(min(n_names, 4096)):
            name_rva = _u32(raw, names_off + i * 4)
            ordinal = _u16(raw, ords_off + i * 2)
            if name_rva is None or ordinal is None:
                continue
            name_off = _rva_to_offset(pe, name_rva)
            if name_off is not None:
                name_by_ordinal[ordinal] = _cstring(raw, name_off)
    for i in range(min(n_funcs, 4096)):
        func_rva = _u32(raw, funcs_off + i * 4)
        if func_rva is None:
            continue
        if directory["rva"] <= func_rva < directory["rva"] + directory["size"]:
            target_off = _rva_to_offset(pe, func_rva)
            target = _cstring(raw, target_off) if target_off is not None else ""
            forwarders.append({"ordinal": i, "name": name_by_ordinal.get(i, ""),
                               "forwarder": target})
    return {"present": True, "forwarders": forwarders, "count": len(forwarders),
            "export_count": n_funcs}


def _parse_imports(pe: dict[str, Any]) -> list[dict[str, Any]]:
    """Parseia a tabela de imports (DLL, thunks, nomes/ordinais)."""
    raw: bytes = pe["raw"]
    directory = _directory(pe, "IMPORT")
    if directory is None or directory["rva"] == 0:
        return []
    off = _rva_to_offset(pe, directory["rva"])
    if off is None:
        return []
    is64 = pe["is64"]
    thunk_size = 8 if is64 else 4
    ordinal_flag = 0x8000000000000000 if is64 else 0x80000000
    imports: list[dict[str, Any]] = []
    for i in range(256):
        pos = off + i * 20
        if pos + 20 > len(raw):
            break
        orig_first, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", raw, pos)
        if orig_first == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = _rva_to_offset(pe, name_rva)
        dll = _cstring(raw, name_off) if name_off is not None else ""
        thunk_rva = orig_first or first_thunk
        thunk_off = _rva_to_offset(pe, thunk_rva)
        functions: list[dict[str, Any]] = []
        if thunk_off is not None:
            for j in range(4096):
                value = _u64(raw, thunk_off + j * thunk_size) if is64 else _u32(raw, thunk_off + j * thunk_size)
                if value is None or value == 0:
                    break
                if value & ordinal_flag:
                    functions.append({"ordinal": value & 0xFFFF, "name": None, "by_ordinal": True})
                else:
                    hint_off = _rva_to_offset(pe, value & 0x7FFFFFFF)
                    name = ""
                    if hint_off is not None:
                        name = _cstring(raw, hint_off + 2)
                    functions.append({"ordinal": None, "name": name, "by_ordinal": False,
                                      "hint": _u16(raw, hint_off) if hint_off is not None else None})
        imports.append({"dll": dll, "functions": functions, "function_count": len(functions)})
    return imports


def list_ordinal_only_imports(data: bytes) -> dict[str, Any]:
    """Lista imports feitos só por ordinal (sem nome de função)."""
    pe = _parse_pe(_checked(data))
    ordinal_only: list[dict[str, Any]] = []
    for imp in _parse_imports(pe):
        for func in imp["functions"]:
            if func["by_ordinal"]:
                ordinal_only.append({"dll": imp["dll"], "ordinal": func["ordinal"]})
    return {"ordinal_only": ordinal_only, "count": len(ordinal_only)}


def detect_entry_point_anomalies(data: bytes) -> dict[str, Any]:
    """Detecta anomalias no entry point (fora de seção, seção não executável, EP em overlay)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    entry = pe["entry_rva"]
    anomalies: list[str] = []
    section = _section_at_rva(pe, entry)
    if entry == 0:
        anomalies.append("entry point é zero")
    if section is None:
        if entry >= len(raw):
            anomalies.append("entry point em overlay (além do fim do arquivo mapeado)")
        else:
            anomalies.append("entry point fora de qualquer seção")
    elif not section["executable"]:
        anomalies.append(f"entry point na seção não executável {section['name']}")
    if section is not None and section["name"] in (".rsrc", ".rdata"):
        anomalies.append(f"entry point em seção de dados/recursos {section['name']}")
    return {"entry_rva": entry, "entry_hex": f"0x{entry:x}",
            "section": section["name"] if section else None,
            "executable": bool(section and section["executable"]),
            "anomalies": anomalies, "has_anomalies": bool(anomalies)}


def analyze_section_characteristics(data: bytes) -> dict[str, Any]:
    """Detecta anomalias em características de seções (WX, nomes suspeitos, raw/virtual discrepantes)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    anomalies: list[dict[str, Any]] = []
    for section in pe["sections"]:
        issues: list[str] = []
        if section["executable"] and section["writable"]:
            issues.append("seção WX (executável e gravável)")
        if section["name"].lower() in _SUSPICIOUS_SECTION_NAMES or section["name"].startswith("."):
            if section["name"].lower() in _SUSPICIOUS_SECTION_NAMES:
                issues.append("nome de seção associado a packer/proteção")
        if section["raw_size"] == 0 and section["virtual_size"] > 0x1000:
            issues.append("raw_size zero com virtual_size grande")
        if section["virtual_size"] and section["raw_size"] > section["virtual_size"] * 4 \
                and section["raw_size"] - section["virtual_size"] > 0x1000:
            issues.append("raw_size muito maior que virtual_size")
        if section["raw_ptr"] + section["raw_size"] > len(raw) and section["raw_size"]:
            issues.append("seção ultrapassa o fim do arquivo")
        if section["name"] == "":
            issues.append("nome de seção vazio")
        if section["name"] in (".text", ".code") and not section["executable"]:
            issues.append("seção de código sem flag executável")
        if issues:
            anomalies.append({"section": section["name"], "issues": issues,
                              "characteristics": f"0x{section['characteristics']:08x}"})
    return {"sections": pe["sections"], "anomalies": anomalies,
            "has_anomalies": bool(anomalies)}


def detect_code_in_data_sections(data: bytes) -> dict[str, Any]:
    """Detecta bytes de código provável dentro de seções de dados (heurística).

    Conta prólogos de função x86/x86-64 e sequências de opcodes comuns em
    seções não executáveis; é heurística, não prova de código embutido.
    """
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    findings: list[dict[str, Any]] = []
    for section in pe["sections"]:
        if section["executable"] or section["raw_size"] == 0:
            continue
        blob = raw[section["raw_ptr"] : section["raw_ptr"] + section["raw_size"]]
        hits = sum(blob.count(p) for p in _PROLOGUES)
        density = hits / max(1, len(blob) // 1024)
        if hits >= 3:
            findings.append({"section": section["name"], "prologue_hits": hits,
                             "hits_per_kb": round(density, 2),
                             "entropy": round(_entropy(blob), 2)})
    return {"findings": findings, "has_code_in_data": bool(findings)}


def detect_version_info_spoofing(data: bytes) -> dict[str, Any]:
    """Detecta version info falsificado ou copiado de software legítimo.

    Localiza o bloco VS_VERSIONINFO (assinatura 0xFEEF04BD) e compara os
    campos de string entre si: FileDescription, InternalName e
    OriginalFilename divergentes, campos vazios e menções a fornecedores
    conhecidos em binário sem outras evidências são sinalizados.
    """
    raw = _checked(data)
    _parse_pe(raw)
    indicators: list[str] = []
    fields: dict[str, str] = {}
    sig = b"\xbd\x04\xef\xbe"
    pos = raw.find(sig)
    if pos < 0:
        return {"present": False, "fields": {}, "indicators": [], "suspicious": False}
    blob = raw[pos : pos + 8192]
    for key in ("FileDescription", "InternalName", "OriginalFilename",
                "CompanyName", "ProductName", "FileVersion", "ProductVersion"):
        key_utf16 = key.encode("utf-16-le")
        idx = blob.find(key_utf16)
        if idx < 0:
            continue
        start = idx + len(key_utf16) + 2  # terminador NUL UTF-16LE da chave
        # O terminador é b"\x00\x00" alinhado a unidades UTF-16LE a partir
        # de start (o byte alto do último caractere também é 0x00).
        end = start
        while end + 1 < len(blob) and blob[end : end + 2] != b"\x00\x00":
            end += 2
        if end + 1 >= len(blob):
            continue
        try:
            value = blob[start:end].decode("utf-16-le", "replace").strip("\x00").strip()
        except UnicodeDecodeError:
            continue
        if value:
            fields[key] = value
    desc, internal, original = fields.get("FileDescription", ""), fields.get("InternalName", ""), fields.get("OriginalFilename", "")
    if internal and original and internal.lower() not in original.lower() and original.lower() not in internal.lower():
        indicators.append("InternalName diverge de OriginalFilename")
    if desc and internal and desc.lower() not in internal.lower() and internal.lower() not in desc.lower():
        indicators.append("FileDescription diverge de InternalName")
    if fields and not fields.get("CompanyName"):
        indicators.append("CompanyName ausente")
    if fields and not fields.get("FileVersion"):
        indicators.append("FileVersion ausente")
    known_vendors = ("Microsoft Corporation", "Google LLC", "Adobe", "Apple Inc.")
    if any(v in fields.get("CompanyName", "") for v in known_vendors) and not fields.get("OriginalFilename", "").lower().endswith((".exe", ".dll")):
        indicators.append("CompanyName de fornecedor conhecido sem OriginalFilename típico")
    return {"present": True, "fields": fields, "indicators": indicators,
            "suspicious": bool(indicators)}


def detect_manifest_anomalies(data: bytes) -> dict[str, Any]:
    """Detecta anomalias no manifesto (nível de execução, UAC, compatibilidade)."""
    raw = _checked(data)
    pe = _parse_pe(raw)
    anomalies: list[str] = []
    manifest: str | None = None
    # Manifesto costuma viver no recurso tipo 24; procurar XML de assembly no arquivo.
    for match in re.finditer(rb"<\?xml[^>]*\?>\s*<assembly", raw, re.IGNORECASE | re.DOTALL):
        start = match.start()
        end = raw.find(b"</assembly>", start)
        if end > 0:
            manifest = raw[start : end + len(b"</assembly>")].decode("utf-8", "replace")
            break
    if manifest is None:
        return {"present": False, "anomalies": [], "execution_level": None, "ui_access": None}
    level = re.search(r'requestedExecutionLevel[^>]*level="([^"]+)"', manifest)
    ui_access = re.search(r'requestedExecutionLevel[^>]*uiAccess="([^"]+)"', manifest)
    execution_level = level.group(1) if level else None
    if execution_level == "requireAdministrator":
        anomalies.append("manifesto pede requireAdministrator (elevação de privilégio)")
    if ui_access and ui_access.group(1).lower() == "true":
        anomalies.append("manifesto pede uiAccess=true")
    if "compatibility" not in manifest:
        anomalies.append("manifesto sem seção de compatibilidade (Windows version)")
    if "requestedPrivileges" not in manifest:
        anomalies.append("manifesto sem requestedPrivileges")
    if re.search(r"<assemblyIdentity[^>]*processorArchitecture=\"\*\"", manifest):
        anomalies.append("assemblyIdentity com processorArchitecture='*'")
    return {"present": True, "anomalies": anomalies, "execution_level": execution_level,
            "ui_access": ui_access.group(1) if ui_access else None,
            "has_anomalies": bool(anomalies)}


def detect_import_table_anomalies(data: bytes) -> dict[str, Any]:
    """Detecta anomalias na tabela de imports (IAT vazia, zerada ou fora de seção)."""
    pe = _parse_pe(_checked(data))
    raw: bytes = pe["raw"]
    anomalies: list[str] = []
    directory = _directory(pe, "IMPORT")
    iat = _directory(pe, "IAT")
    if directory is None or directory["rva"] == 0 or directory["size"] == 0:
        anomalies.append("tabela de imports ausente (RVA/size zero)")
        return {"anomalies": anomalies, "has_anomalies": True, "import_count": 0,
                "dll_count": 0, "iat_present": bool(iat and iat["rva"])}
    if _rva_to_offset(pe, directory["rva"]) is None:
        anomalies.append("tabela de imports fora de qualquer seção")
    imports = _parse_imports(pe)
    total_funcs = sum(i["function_count"] for i in imports)
    if not imports:
        anomalies.append("tabela de imports vazia (nenhuma DLL)")
    if total_funcs == 0 and imports:
        anomalies.append("imports sem nenhuma função (IAT zerada)")
    dll_names = [i["dll"].lower() for i in imports]
    if len(dll_names) != len(set(dll_names)):
        anomalies.append("DLLs duplicadas na tabela de imports")
    if iat is not None and iat["rva"] and _rva_to_offset(pe, iat["rva"]) is None:
        anomalies.append("IAT fora de qualquer seção")
    if iat is not None and iat["rva"] == 0:
        anomalies.append("IAT ausente (RVA zero)")
    return {"anomalies": anomalies, "has_anomalies": bool(anomalies),
            "import_count": total_funcs, "dll_count": len(imports),
            "iat_present": bool(iat and iat["rva"]),
            "dlls": [i["dll"] for i in imports]}
