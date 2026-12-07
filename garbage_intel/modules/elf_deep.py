"""Análise profunda de ELF — lote E03, grupo E (malware e engenharia reversa).

Parser offline, somente leitura, de binários ELF 32/64 bits (little e
big-endian): tabelas de símbolos, GOT/PLT, construtores, versionamento,
tabelas de hash, interpretador, RPATH, Build ID, program headers,
empacotamento, relocações, strings por seção, debug, TLS, atributos GNU,
linkagem estática e SONAME.

Tudo trabalha sobre bytes já fornecidos pelo operador; nada aqui executa
o binário, acessa a rede ou dado restrito. Os resultados são indicadores
de triagem, nunca provas definitivas.
"""

from __future__ import annotations

import math
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_elf_symbol_table",
    "parse_elf_dynamic_symbols",
    "analyze_elf_got_plt",
    "list_elf_constructors",
    "parse_elf_version_info",
    "parse_elf_hash_tables",
    "detect_stripped_elf",
    "parse_elf_interpreter",
    "parse_elf_rpath",
    "parse_elf_build_id",
    "analyze_elf_program_headers",
    "detect_elf_packed_sections",
    "relocation_type_profile",
    "extract_elf_strings_by_section",
    "detect_elf_debug_info",
    "analyze_elf_tls",
    "parse_elf_gnu_attributes",
    "detect_elf_static_linking",
    "extract_elf_soname",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024

_SHT = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
    5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
    10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
    16: "PREINIT_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX",
    19: "RELR", 0x6FFFFFF5: "GNU_ATTRIBUTES", 0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFD: "GNU_verdef", 0x6FFFFFFE: "GNU_verneed",
    0x6FFFFFFF: "GNU_versym",
    0x70000000: "LOPROC", 0x7FFFFFFF: "HIPROC",
    0x80000000: "LOUSER", 0xFFFFFFFF: "HIUSER",
}
_STB = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE", 13: "LOOS", 15: "HIOS"}
_STT = {
    0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
    5: "COMMON", 6: "TLS", 10: "GNU_IFUNC",
}
_PT = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE",
    5: "SHLIB", 6: "PHDR", 7: "TLS", 0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY", 0x6474E554: "GNU_SFRAME",
}
_DT = {
    0: "NULL", 1: "NEEDED", 2: "PLTRELSZ", 3: "PLTGOT", 4: "HASH",
    5: "STRTAB", 6: "SYMTAB", 7: "RELA", 8: "RELASZ", 9: "RELAENT",
    10: "STRSZ", 11: "SYMENT", 12: "INIT", 13: "FINI", 14: "SONAME",
    15: "RPATH", 16: "SYMBOLIC", 17: "REL", 18: "RELSZ", 19: "RELENT",
    20: "PLTREL", 21: "DEBUG", 22: "TEXTREL", 23: "JMPREL",
    24: "BIND_NOW", 25: "INIT_ARRAY", 26: "FINI_ARRAY",
    27: "INIT_ARRAYSZ", 28: "FINI_ARRAYSZ", 29: "RUNPATH",
    30: "FLAGS", 32: "PREINIT_ARRAY", 33: "PREINIT_ARRAYSZ",
    34: "SYMTAB_SHNDX", 0x6FFFFEF5: "GNU_HASH", 0x6FFFFDF5: "GNU_PRELINKED",
    0x6FFFFDF6: "GNU_CONFLICTSZ", 0x6FFFFDF7: "GNU_LIBLISTSZ",
    0x6FFFFDF8: "GNU_CONFLICT", 0x6FFFFDF9: "GNU_LIBLIST",
    0x6FFFFEFE: "GNU_DEBUG", 0x6FFFFFF0: "VERSYM",
    0x6FFFFFFC: "VERDEF", 0x6FFFFFFD: "VERDEFNUM",
    0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERNEEDNUM",
    0x6FFFFFF9: "RELACOUNT", 0x6FFFFFFA: "RELCOUNT",
    0x6FFFFFFB: "FLAGS_STATIC_TLS",
}
_RELOC_X86_64 = {
    0: "NONE", 1: "64", 2: "PC32", 3: "GOT32", 4: "PLT32", 5: "COPY",
    6: "GLOB_DAT", 7: "JUMP_SLOT", 8: "RELATIVE", 9: "GOTPCREL",
    10: "32", 11: "32S", 12: "16", 13: "PC16", 14: "8", 15: "PC8",
    16: "DTPMOD64", 17: "DTPOFF64", 18: "TPOFF64", 19: "TLSGD",
    20: "TLSLD", 21: "DTPOFF32", 22: "GOTTPOFF", 23: "TPOFF32",
    24: "PC64", 25: "GOTOFF64", 26: "GOTPC32", 27: "GOT64",
    28: "GOTPCREL64", 29: "GOTPC64", 30: "GOTPLT64", 31: "PLTOFF64",
    32: "SIZE32", 33: "SIZE64", 34: "GOTPC32_TLSDESC",
    35: "TLSDESC_CALL", 36: "TLSDESC", 37: "IRELATIVE",
    38: "RELATIVE64", 41: "GOTPCRELX", 42: "REX_GOTPCRELX",
    43: "CODE_4_GOTPCRELX", 44: "CODE_4_GOTPCINDEX",
    45: "CODE_4_GOTPCREL", 46: "CODE_5_GOTPCRELX",
    47: "CODE_5_GOTPCINDEX", 48: "CODE_5_GOTPCREL",
    49: "CODE_6_GOTPCRELX", 50: "CODE_6_GOTPCINDEX",
    51: "CODE_6_GOTPCREL",
}
_RELOC_I386 = {
    0: "NONE", 1: "32", 2: "PC32", 3: "GOT32", 4: "PLT32", 5: "COPY",
    6: "GLOB_DAT", 7: "JUMP_SLOT", 8: "RELATIVE", 9: "GOTPC",
    10: "32PLT", 11: "TLS_TPOFF", 12: "TLS_IE", 13: "TLS_GOTIE",
    14: "TLS_LE", 15: "TLS_GD", 16: "TLS_LDM", 17: "16", 18: "PC16",
    19: "8", 20: "PC8", 21: "TLS_GD_32", 22: "TLS_GD_PUSH",
    23: "TLS_GD_CALL", 24: "TLS_GD_POP", 25: "TLS_LDM_32",
    26: "TLS_LDM_PUSH", 27: "TLS_LDM_CALL", 28: "TLS_LDM_POP",
    29: "TLS_LDO_32", 30: "TLS_IE_32", 31: "TLS_LE_32",
    32: "TLS_DTPMOD32", 33: "TLS_DTPOFF32", 34: "TLS_TPOFF32",
    35: "SIZE32", 36: "TLS_GOTDESC", 37: "TLS_DESC_CALL",
    38: "TLS_DESC", 39: "IRELATIVE", 40: "GOT32X",
}
_DEBUG_SECTIONS = {
    ".debug_info", ".debug_line", ".debug_abbrev", ".debug_str",
    ".debug_ranges", ".debug_loc", ".debug_frame", ".debug_aranges",
    ".debug_types", ".debug_pubnames", ".debug_pubtypes",
    ".debug_macro", ".debug_addr", ".debug_str_offsets",
    ".debug_line_str", ".debug_rnglists", ".debug_loclists",
    ".zdebug_info", ".zdebug_line", ".gdb_index", ".comment",
}
_UPX_SECTION_NAMES = {"UPX0", "UPX1", "UPX2", ".upx0", ".upx1", ".upx2"}
_GNU_ATTR_TAGS = {
    4: "Tag_GNU_MIPS_ABI_FP", 5: "Tag_GNU_MIPS_ABI_MSA",
    8: "Tag_GNU_MIPS_ABI_FP_OLD", 9: "Tag_GNU_MIPS_ABI_FP_64",
    10: "Tag_GNU_MIPS_ABI_FP_64A", 11: "Tag_GNU_x86_ISA_1_USED",
    12: "Tag_GNU_x86_ISA_1_NEEDED", 13: "Tag_GNU_x86_FEATURE_1_USED",
    14: "Tag_GNU_x86_FEATURE_1_NEEDED", 15: "Tag_GNU_x86_FEATURE_2_USED",
    16: "Tag_GNU_x86_FEATURE_2_NEEDED", 32: "Tag_GNU_SFrame",
    64: "Tag_ABI_FP_16bit",
}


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


def _u(data: bytes, offset: int, size: int, endian: str) -> int | None:
    if offset < 0 or offset + size > len(data):
        return None
    return int.from_bytes(data[offset : offset + size], endian)


def _cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("utf-8", "replace")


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


def _parse_elf(data: bytes) -> dict[str, Any]:
    """Parseia cabeçalho ELF, program headers e section headers."""
    raw = _checked(data)
    if len(raw) < 16 or raw[:4] != b"\x7fELF":
        raise ValidationError("não é um arquivo ELF (magic inválido)", field="data")
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class not in (1, 2):
        raise ValidationError(f"classe ELF inválida: {ei_class}", field="data")
    if ei_data not in (1, 2):
        raise ValidationError(f"encoding ELF inválido: {ei_data}", field="data")
    is64 = ei_class == 2
    endian = "little" if ei_data == 1 else "big"
    if is64:
        if len(raw) < 64:
            raise ValidationError("ELF64 truncado", field="data")
        fmt = ("<" if endian == "little" else ">") + "HHIQQQIHHHHHH"
        vals = struct.unpack_from(fmt, raw, 16)
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = vals
        ph_fmt = ("<" if endian == "little" else ">") + "IIQQQQQQ"
        ph_size, sh_size = 56, 64
    else:
        if len(raw) < 52:
            raise ValidationError("ELF32 truncado", field="data")
        fmt = ("<" if endian == "little" else ">") + "HHIIIIIHHHHHH"
        vals = struct.unpack_from(fmt, raw, 16)
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = vals
        ph_fmt = ("<" if endian == "little" else ">") + "IIIIIIII"
        ph_size, sh_size = 32, 40
    phdrs: list[dict[str, Any]] = []
    for i in range(e_phnum):
        off = e_phoff + i * (e_phentsize or ph_size)
        if off + ph_size > len(raw):
            break
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = struct.unpack_from(ph_fmt, raw, off)
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(ph_fmt, raw, off)
        phdrs.append({
            "index": i, "type": p_type, "type_name": _PT.get(p_type, f"UNKNOWN({p_type})"),
            "flags": p_flags, "offset": p_offset, "vaddr": p_vaddr,
            "filesz": p_filesz, "memsz": p_memsz, "align": p_align,
            "readable": bool(p_flags & 4), "writable": bool(p_flags & 2),
            "executable": bool(p_flags & 1),
        })
    sections: list[dict[str, Any]] = []
    raw_sections: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * (e_shentsize or sh_size)
        if off + sh_size > len(raw):
            break
        if is64:
            vals = struct.unpack_from(("<" if endian == "little" else ">") + "IIQQQQIIQQ", raw, off)
        else:
            vals = struct.unpack_from(("<" if endian == "little" else ">") + "IIIIIIIIII", raw, off)
        raw_sections.append(vals)  # type: ignore[arg-type]
    shstr: bytes = b""
    if 0 <= e_shstrndx < len(raw_sections):
        _n, _t, _f, _a, shstr_off, shstr_size = raw_sections[e_shstrndx][:6]
        shstr = raw[shstr_off : shstr_off + shstr_size] if shstr_off + shstr_size <= len(raw) else b""
    for i, vals in enumerate(raw_sections):
        name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size_v, sh_link, sh_info, sh_align, sh_entsize = vals
        name = ""
        if shstr and name_off < len(shstr):
            end = shstr.find(b"\x00", name_off)
            name = shstr[name_off : end if end >= 0 else len(shstr)].decode("utf-8", "replace")
        sections.append({
            "index": i, "name": name, "type": sh_type,
            "type_name": _SHT.get(sh_type, f"UNKNOWN({sh_type})"),
            "flags": sh_flags, "addr": sh_addr, "offset": sh_offset,
            "size": sh_size_v, "link": sh_link, "info": sh_info,
            "align": sh_align, "entsize": sh_entsize,
        })
    return {
        "is64": is64, "endian": endian, "type": e_type, "machine": e_machine,
        "entry": e_entry, "phoff": e_phoff, "shoff": e_shoff,
        "phnum": e_phnum, "shnum": e_shnum, "phdrs": phdrs,
        "sections": sections, "raw": raw,
    }


def _section(elf: dict[str, Any], name: str) -> dict[str, Any] | None:
    for section in elf["sections"]:
        if section["name"] == name:
            return section
    return None


def _section_data(elf: dict[str, Any], section: dict[str, Any] | None) -> bytes:
    if section is None:
        return b""
    raw: bytes = elf["raw"]
    off, size = section["offset"], section["size"]
    if section["type_name"] == "NOBITS" or off + size > len(raw):
        return b""
    return raw[off : off + size]


def _parse_symbols(elf: dict[str, Any], sym_section: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Parseia uma tabela de símbolos (SYMTAB ou DYNSYM)."""
    if sym_section is None:
        return []
    raw: bytes = elf["raw"]
    is64, endian = elf["is64"], elf["endian"]
    link = sym_section["link"]
    strtab = elf["sections"][link] if 0 <= link < len(elf["sections"]) else None
    str_data = _section_data(elf, strtab)
    data = _section_data(elf, sym_section)
    entsize = sym_section["entsize"] or (24 if is64 else 16)
    symbols: list[dict[str, Any]] = []
    if entsize == 0:
        return symbols
    for i in range(len(data) // entsize):
        chunk = data[i * entsize : (i + 1) * entsize]
        if is64:
            name_off, info, other, shndx, value, size = struct.unpack(("<" if endian == "little" else ">") + "IBBHQQ", chunk[:24])
        else:
            name_off, value, size, info, other, shndx = struct.unpack(("<" if endian == "little" else ">") + "IIIBBH", chunk[:16])
        name = ""
        if str_data and name_off < len(str_data):
            end = str_data.find(b"\x00", name_off)
            name = str_data[name_off : end if end >= 0 else len(str_data)].decode("utf-8", "replace")
        symbols.append({
            "index": i, "name": name, "info": info,
            "bind": info >> 4, "bind_name": _STB.get(info >> 4, f"UNKNOWN({info >> 4})"),
            "type": info & 0xF, "type_name": _STT.get(info & 0xF, f"UNKNOWN({info & 0xF})"),
            "other": other, "shndx": shndx, "value": value, "size": size,
        })
    return symbols


def _parse_dynamic(elf: dict[str, Any]) -> list[dict[str, Any]]:
    """Parseia o segmento dinâmico (PT_DYNAMIC) em entradas tag/valor."""
    raw: bytes = elf["raw"]
    is64, endian = elf["is64"], elf["endian"]
    entries: list[dict[str, Any]] = []
    found_dynamic = False
    for phdr in elf["phdrs"]:
        if phdr["type_name"] != "DYNAMIC":
            continue
        found_dynamic = True
        size = 16 if is64 else 8
        fmt = ("<" if endian == "little" else ">") + ("qQ" if is64 else "iI")
        for off in range(phdr["offset"], min(phdr["offset"] + phdr["filesz"], len(raw)), size):
            tag, val = struct.unpack_from(fmt, raw, off)
            entries.append({"tag": tag, "tag_name": _DT.get(tag, f"UNKNOWN({tag})"), "value": val})
            if tag == 0:
                break
    if not found_dynamic:
        # Fallback: seção .dynamic (binários sem PT_DYNAMIC explícito).
        section = _section(elf, ".dynamic")
        blob = _section_data(elf, section)
        size = 16 if is64 else 8
        fmt = ("<" if endian == "little" else ">") + ("qQ" if is64 else "iI")
        for off in range(0, len(blob), size):
            tag, val = struct.unpack_from(fmt, blob, off)
            entries.append({"tag": tag, "tag_name": _DT.get(tag, f"UNKNOWN({tag})"), "value": val})
            if tag == 0:
                break
    return entries


def _dynstr(elf: dict[str, Any], entries: list[dict[str, Any]]) -> bytes:
    strtab_addr = None
    for entry in entries:
        if entry["tag_name"] == "STRTAB":
            strtab_addr = entry["value"]
    if strtab_addr is None:
        sec = _section(elf, ".dynstr")
        return _section_data(elf, sec)
    for phdr in elf["phdrs"]:
        if phdr["type_name"] == "LOAD" and phdr["vaddr"] <= strtab_addr < phdr["vaddr"] + phdr["memsz"]:
            off = phdr["offset"] + (strtab_addr - phdr["vaddr"])
            strsz = next((e["value"] for e in entries if e["tag_name"] == "STRSZ"), 0)
            return elf["raw"][off : off + strsz] if strsz else elf["raw"][off:]
    sec = _section(elf, ".dynstr")
    return _section_data(elf, sec)


def _parse_relocations(elf: dict[str, Any]) -> list[dict[str, Any]]:
    """Parseia todas as seções REL/RELA com nome do símbolo quando possível."""
    raw: bytes = elf["raw"]
    is64, endian = elf["is64"], elf["endian"]
    reloc_map = _RELOC_X86_64 if elf["machine"] in (62, 3) and is64 else _RELOC_I386
    out: list[dict[str, Any]] = []
    dynsym = _parse_symbols(elf, _section(elf, ".dynsym"))
    for section in elf["sections"]:
        if section["type_name"] not in ("REL", "RELA"):
            continue
        data = _section_data(elf, section)
        is_rela = section["type_name"] == "RELA"
        entsize = section["entsize"] or ((24 if is64 else 12) if is_rela else (16 if is64 else 8))
        if entsize == 0:
            continue
        for i in range(len(data) // entsize):
            chunk = data[i * entsize : (i + 1) * entsize]
            try:
                if is64:
                    offset, info = struct.unpack(("<" if endian == "little" else ">") + "QQ", chunk[:16])
                    addend = struct.unpack(("<" if endian == "little" else ">") + "q", chunk[16:24])[0] if is_rela else None
                    sym, rtype = info >> 32, info & 0xFFFFFFFF
                else:
                    offset, info = struct.unpack(("<" if endian == "little" else ">") + "II", chunk[:8])
                    addend = struct.unpack(("<" if endian == "little" else ">") + "i", chunk[8:12])[0] if is_rela else None
                    sym, rtype = info >> 8, info & 0xFF
            except struct.error:
                continue
            sym_name = dynsym[sym]["name"] if 0 <= sym < len(dynsym) else ""
            out.append({
                "section": section["name"], "offset": offset, "symbol_index": sym,
                "symbol": sym_name, "type": rtype,
                "type_name": reloc_map.get(rtype, f"UNKNOWN({rtype})"),
                "addend": addend,
            })
    return out


def parse_elf_symbol_table(data: bytes) -> dict[str, Any]:
    """Parseia a tabela de símbolos .symtab (nomes, tipos, binds).

    Retorna ``{"present": bool, "symbols": [...], "count": int}``; quando o
    binário não tem .symtab, ``present`` é False e a lista vem vazia.
    """
    elf = _parse_elf(_checked(data))
    section = _section(elf, ".symtab")
    symbols = _parse_symbols(elf, section)
    return {"present": section is not None, "section": ".symtab",
            "symbols": symbols, "count": len(symbols)}


def parse_elf_dynamic_symbols(data: bytes) -> dict[str, Any]:
    """Parseia a tabela de símbolos dinâmicos .dynsym."""
    elf = _parse_elf(_checked(data))
    section = _section(elf, ".dynsym")
    symbols = _parse_symbols(elf, section)
    return {"present": section is not None, "section": ".dynsym",
            "symbols": symbols, "count": len(symbols)}


def analyze_elf_got_plt(data: bytes) -> dict[str, Any]:
    """Analisa GOT/PLT (entradas, relocações e funções resolvidas).

    Cruza as relocações JUMP_SLOT/GLOB_DAT de .rela.plt/.rela.dyn com os
    nomes de .dynsym e lista as seções .got, .got.plt e .plt presentes.
    """
    elf = _parse_elf(_checked(data))
    relocs = _parse_relocations(elf)
    plt_relocs = [r for r in relocs if r["section"] in (".rela.plt", ".rel.plt", ".rela.iplt", ".rel.iplt")]
    got_relocs = [r for r in relocs if r["type_name"] in ("GLOB_DAT", "RELATIVE", "COPY")]
    got_sections = [s["name"] for s in elf["sections"] if s["name"] in (".got", ".got.plt", ".got.plt.sec", ".plt", ".plt.sec", ".plt.got")]
    resolved = [{"address": r["offset"], "symbol": r["symbol"], "type": r["type_name"]}
                for r in plt_relocs if r["symbol"]]
    return {"got_sections": got_sections,
            "plt_relocations": plt_relocs, "plt_relocation_count": len(plt_relocs),
            "got_relocations": got_relocs, "got_relocation_count": len(got_relocs),
            "resolved_functions": resolved,
            "has_plt": any(s["name"] in (".plt", ".plt.sec") for s in elf["sections"]),
            "has_got": any(s["name"].startswith(".got") for s in elf["sections"])}


def list_elf_constructors(data: bytes) -> dict[str, Any]:
    """Lista construtores/destrutores (.init_array, .preinit_array, .fini_array)."""
    elf = _parse_elf(_checked(data))
    raw: bytes = elf["raw"]
    is64, endian = elf["is64"], elf["endian"]
    result: dict[str, Any] = {"constructors": [], "destructors": [], "preinit": []}
    for name, key in ((".init_array", "constructors"), (".fini_array", "destructors"),
                      (".preinit_array", "preinit")):
        section = _section(elf, name)
        if section is None:
            continue
        blob = _section_data(elf, section)
        size = 8 if is64 else 4
        fmt = ("<" if endian == "little" else ">") + ("Q" if is64 else "I")
        for i in range(len(blob) // size):
            addr = struct.unpack_from(fmt, blob, i * size)[0]
            result[key].append({"index": i, "address": addr, "section": name})
    result["count"] = len(result["constructors"]) + len(result["destructors"]) + len(result["preinit"])
    return result


def parse_elf_version_info(data: bytes) -> dict[str, Any]:
    """Parseia versionamento de símbolos (.gnu.version, .gnu.version_d, .gnu.version_r)."""
    elf = _parse_elf(_checked(data))
    raw: bytes = elf["raw"]
    endian = elf["endian"]
    prefix = "<" if endian == "little" else ">"
    versym: list[int] = []
    sec = _section(elf, ".gnu.version")
    if sec is not None:
        blob = _section_data(elf, sec)
        versym = [struct.unpack_from(prefix + "H", blob, i * 2)[0] for i in range(len(blob) // 2)]
    definitions: list[dict[str, Any]] = []
    sec = _section(elf, ".gnu.version_d")
    if sec is not None:
        blob = _section_data(elf, sec)
        dynstr = _section_data(elf, _section(elf, ".dynstr"))
        off = 0
        while off + 20 <= len(blob):
            vd_version, vd_flags, vd_ndx, vd_cnt, vd_hash, vd_aux, vd_next = struct.unpack_from(prefix + "HHHHIII", blob, off)
            aux_off = off + vd_aux
            names: list[str] = []
            while aux_off + 8 <= len(blob):
                vda_name, vda_next = struct.unpack_from(prefix + "II", blob, aux_off)
                if dynstr and vda_name < len(dynstr):
                    end = dynstr.find(b"\x00", vda_name)
                    names.append(dynstr[vda_name : end if end >= 0 else len(dynstr)].decode("utf-8", "replace"))
                if vda_next == 0:
                    break
                aux_off += vda_next
            definitions.append({"version": vd_version, "flags": vd_flags, "index": vd_ndx,
                                "count": vd_cnt, "hash": vd_hash, "names": names})
            if vd_next == 0:
                break
            off += vd_next
    requirements: list[dict[str, Any]] = []
    sec = _section(elf, ".gnu.version_r")
    if sec is not None:
        blob = _section_data(elf, sec)
        dynstr = _section_data(elf, _section(elf, ".dynstr"))
        off = 0
        while off + 16 <= len(blob):
            vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from(prefix + "HHIII", blob, off)
            file_name = ""
            if dynstr and vn_file < len(dynstr):
                end = dynstr.find(b"\x00", vn_file)
                file_name = dynstr[vn_file : end if end >= 0 else len(dynstr)].decode("utf-8", "replace")
            aux_off = off + vn_aux
            versions: list[dict[str, Any]] = []
            for _ in range(vn_cnt):
                if aux_off + 16 > len(blob):
                    break
                vna_hash, vna_flags, vna_other, vna_name, vna_next = struct.unpack_from(prefix + "IHHII", blob, aux_off)
                name = ""
                if dynstr and vna_name < len(dynstr):
                    end = dynstr.find(b"\x00", vna_name)
                    name = dynstr[vna_name : end if end >= 0 else len(dynstr)].decode("utf-8", "replace")
                versions.append({"hash": vna_hash, "flags": vna_flags, "other": vna_other, "name": name})
                if vna_next == 0:
                    break
                aux_off += vna_next
            requirements.append({"version": vn_version, "file": file_name, "versions": versions})
            if vn_next == 0:
                break
            off += vn_next
    return {"present": bool(versym or definitions or requirements),
            "versym": versym, "definitions": definitions, "requirements": requirements}


def parse_elf_hash_tables(data: bytes) -> dict[str, Any]:
    """Parseia tabelas de hash de símbolos (.hash SysV e .gnu.hash)."""
    elf = _parse_elf(_checked(data))
    raw: bytes = elf["raw"]
    endian = elf["endian"]
    prefix = "<" if endian == "little" else ">"
    result: dict[str, Any] = {"sysv": None, "gnu_hash": None}
    sec = _section(elf, ".hash")
    if sec is not None:
        blob = _section_data(elf, sec)
        if len(blob) >= 8:
            nbucket, nchain = struct.unpack_from(prefix + "II", blob, 0)
            buckets = [struct.unpack_from(prefix + "I", blob, 8 + i * 4)[0]
                       for i in range(min(nbucket, (len(blob) - 8) // 4))]
            result["sysv"] = {"nbucket": nbucket, "nchain": nchain, "buckets": buckets,
                              "non_empty_buckets": sum(1 for b in buckets if b)}
    sec = _section(elf, ".gnu.hash")
    if sec is not None:
        blob = _section_data(elf, sec)
        if len(blob) >= 16:
            nbuckets, symoffset, bloom_size, bloom_shift = struct.unpack_from(prefix + "IIII", blob, 0)
            word = 8 if elf["is64"] else 4
            fmt = prefix + ("Q" if elf["is64"] else "I")
            bloom = [struct.unpack_from(fmt, blob, 16 + i * word)[0]
                     for i in range(min(bloom_size, max(0, (len(blob) - 16) // word)))]
            base = 16 + bloom_size * word
            buckets = [struct.unpack_from(prefix + "I", blob, base + i * 4)[0]
                       for i in range(min(nbuckets, max(0, (len(blob) - base) // 4)))]
            result["gnu_hash"] = {"nbuckets": nbuckets, "symoffset": symoffset,
                                  "bloom_size": bloom_size, "bloom_shift": bloom_shift,
                                  "bloom": bloom, "buckets": buckets,
                                  "non_empty_buckets": sum(1 for b in buckets if b)}
    result["present"] = result["sysv"] is not None or result["gnu_hash"] is not None
    return result


def detect_stripped_elf(data: bytes) -> dict[str, Any]:
    """Detecta ELF stripado (ausência de .symtab e de seções de debug)."""
    elf = _parse_elf(_checked(data))
    names = {s["name"] for s in elf["sections"]}
    has_symtab = ".symtab" in names
    debug_sections = sorted(names & _DEBUG_SECTIONS - {".comment"})
    has_debug = bool(debug_sections)
    stripped = not has_symtab and not has_debug
    return {"stripped": stripped, "has_symtab": has_symtab,
            "has_debug_sections": has_debug, "debug_sections": debug_sections,
            "section_count": len(elf["sections"]),
            "reason": "sem .symtab e sem seções de debug" if stripped else
                      ".symtab presente" if has_symtab else "seções de debug presentes"}


def parse_elf_interpreter(data: bytes) -> dict[str, Any]:
    """Extrai o interpretador PT_INTERP (loader dinâmico)."""
    elf = _parse_elf(_checked(data))
    raw: bytes = elf["raw"]
    for phdr in elf["phdrs"]:
        if phdr["type_name"] == "INTERP":
            off, size = phdr["offset"], phdr["filesz"]
            text = raw[off : off + size].rstrip(b"\x00").decode("utf-8", "replace") if off + size <= len(raw) else ""
            return {"present": True, "interpreter": text}
    return {"present": False, "interpreter": None}


def parse_elf_rpath(data: bytes) -> dict[str, Any]:
    """Extrai RPATH/RUNPATH do segmento dinâmico."""
    elf = _parse_elf(_checked(data))
    entries = _parse_dynamic(elf)
    dynstr = _dynstr(elf, entries)
    result: dict[str, Any] = {"rpath": None, "runpath": None}
    for entry in entries:
        if entry["tag_name"] in ("RPATH", "RUNPATH"):
            off = entry["value"]
            text = _cstring(dynstr, off) if dynstr else ""
            result["rpath" if entry["tag_name"] == "RPATH" else "runpath"] = text
    result["present"] = result["rpath"] is not None or result["runpath"] is not None
    return result


def parse_elf_build_id(data: bytes) -> dict[str, Any]:
    """Extrai o Build ID da nota GNU."""
    elf = _parse_elf(_checked(data))
    raw: bytes = elf["raw"]
    endian = elf["endian"]
    prefix = "<" if endian == "little" else ">"
    for phdr in elf["phdrs"]:
        if phdr["type_name"] != "NOTE":
            continue
        off, end = phdr["offset"], phdr["offset"] + phdr["filesz"]
        while off + 12 <= min(end, len(raw)):
            namesz, descsz, ntype = struct.unpack_from(prefix + "III", raw, off)
            name_off = off + 12
            name = raw[name_off : name_off + namesz].rstrip(b"\x00")
            desc_off = name_off + ((namesz + 3) & ~3)
            desc = raw[desc_off : desc_off + descsz]
            if name == b"GNU" and ntype == 3:
                return {"present": True, "build_id": desc.hex(), "style": "sha1" if len(desc) == 20 else "md5" if len(desc) == 16 else f"{len(desc)}-bytes"}
            off = desc_off + ((descsz + 3) & ~3)
    for section in elf["sections"]:
        if section["name"] == ".note.gnu.build-id":
            blob = _section_data(elf, section)
            if len(blob) >= 12:
                namesz, descsz, ntype = struct.unpack_from(prefix + "III", blob, 0)
                desc_off = 12 + ((namesz + 3) & ~3)
                desc = blob[desc_off : desc_off + descsz]
                if ntype == 3:
                    return {"present": True, "build_id": desc.hex(), "style": "sha1" if len(desc) == 20 else f"{len(desc)}-bytes"}
    return {"present": False, "build_id": None, "style": None}


def analyze_elf_program_headers(data: bytes) -> dict[str, Any]:
    """Detecta anomalias em program headers (segmentos sobrepostos, RWX, PT_LOAD estranhos)."""
    elf = _parse_elf(_checked(data))
    raw_len = len(elf["raw"])
    anomalies: list[str] = []
    loads: list[dict[str, Any]] = []
    for phdr in elf["phdrs"]:
        if phdr["type_name"] == "LOAD":
            loads.append(phdr)
            if phdr["readable"] and phdr["writable"] and phdr["executable"]:
                anomalies.append(f"PT_LOAD RWX em vaddr 0x{phdr['vaddr']:x}")
            if phdr["offset"] + phdr["filesz"] > raw_len:
                anomalies.append(f"PT_LOAD ultrapassa o fim do arquivo (vaddr 0x{phdr['vaddr']:x})")
            if phdr["filesz"] > phdr["memsz"]:
                anomalies.append(f"PT_LOAD com filesz > memsz (vaddr 0x{phdr['vaddr']:x})")
            if phdr["memsz"] == 0:
                anomalies.append(f"PT_LOAD vazio (vaddr 0x{phdr['vaddr']:x})")
        if phdr["type_name"].startswith("UNKNOWN"):
            anomalies.append(f"tipo de program header desconhecido: {phdr['type']}")
    for i in range(len(loads)):
        for j in range(i + 1, len(loads)):
            a, b = loads[i], loads[j]
            a_end, b_end = a["offset"] + a["filesz"], b["offset"] + b["filesz"]
            if a["filesz"] and b["filesz"] and a["offset"] < b_end and b["offset"] < a_end:
                anomalies.append(f"PT_LOAD sobrepostos em arquivo: 0x{a['vaddr']:x} e 0x{b['vaddr']:x}")
            va_end, vb_end = a["vaddr"] + a["memsz"], b["vaddr"] + b["memsz"]
            if a["memsz"] and b["memsz"] and a["vaddr"] < vb_end and b["vaddr"] < va_end:
                anomalies.append(f"PT_LOAD sobrepostos em memória: 0x{a['vaddr']:x} e 0x{b['vaddr']:x}")
    entry = elf["entry"]
    in_load = any(p["vaddr"] <= entry < p["vaddr"] + p["memsz"] for p in loads)
    if loads and not in_load:
        anomalies.append(f"entry point 0x{entry:x} fora de qualquer PT_LOAD")
    return {"program_headers": elf["phdrs"], "count": len(elf["phdrs"]),
            "load_count": len(loads), "anomalies": anomalies,
            "has_anomalies": bool(anomalies)}


def detect_elf_packed_sections(data: bytes) -> dict[str, Any]:
    """Detecta seções ELF empacotadas (UPX ELF, seções comprimidas)."""
    elf = _parse_elf(_checked(data))
    packed: list[dict[str, Any]] = []
    for section in elf["sections"]:
        blob = _section_data(elf, section)
        reasons: list[str] = []
        if section["name"] in _UPX_SECTION_NAMES or section["name"].startswith(".upx"):
            reasons.append("nome de seção UPX")
        if blob and len(blob) >= 256 and _entropy(blob) > 7.5:
            reasons.append(f"entropia alta ({_entropy(blob):.2f})")
        if section["name"] in (".text",) and blob and _entropy(blob) > 7.8:
            reasons.append("seção .text com entropia de dados comprimidos/cifrados")
        if reasons:
            packed.append({"section": section["name"], "size": section["size"],
                           "entropy": round(_entropy(blob), 2) if blob else 0.0, "reasons": reasons})
    raw: bytes = elf["raw"]
    has_upx_marker = b"UPX!" in raw or b"$Id: UPX" in raw
    return {"packed": bool(packed) or has_upx_marker, "sections": packed,
            "upx_marker": has_upx_marker,
            "upx_sections": [s["section"] for s in packed if "nome de seção UPX" in s["reasons"]]}


def relocation_type_profile(data: bytes) -> dict[str, Any]:
    """Calcula o perfil de tipos de relocação (JUMP_SLOT, GLOB_DAT, RELATIVE...)."""
    elf = _parse_elf(_checked(data))
    relocs = _parse_relocations(elf)
    counts: dict[str, int] = {}
    by_section: dict[str, dict[str, int]] = {}
    for reloc in relocs:
        counts[reloc["type_name"]] = counts.get(reloc["type_name"], 0) + 1
        by_section.setdefault(reloc["section"], {}).setdefault(reloc["type_name"], 0)
        by_section[reloc["section"]][reloc["type_name"]] += 1
    total = len(relocs)
    return {"total": total, "by_type": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
            "by_section": by_section,
            "percentages": {k: round(v * 100 / total, 1) for k, v in counts.items()} if total else {},
            "has_irelative": "IRELATIVE" in counts}


def extract_elf_strings_by_section(data: bytes, min_length: int = 4) -> dict[str, Any]:
    """Extrai strings separadas por seção ELF."""
    if not isinstance(min_length, int) or min_length < 1:
        raise ValidationError("min_length deve ser inteiro >= 1", field="min_length")
    elf = _parse_elf(_checked(data))
    import re as _re
    pattern = _re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    result: dict[str, list[str]] = {}
    total = 0
    for section in elf["sections"]:
        blob = _section_data(elf, section)
        if not blob:
            continue
        strings = [m.group().decode("ascii") for m in pattern.finditer(blob)]
        if strings:
            result[section["name"] or f"section_{section['index']}"] = strings
            total += len(strings)
    return {"sections": result, "total": total, "min_length": min_length}


def detect_elf_debug_info(data: bytes) -> dict[str, Any]:
    """Detecta presença de informações de debug (compilado com -g)."""
    elf = _parse_elf(_checked(data))
    names = {s["name"] for s in elf["sections"]}
    debug_sections = sorted(names & _DEBUG_SECTIONS)
    has_dwarf = any(s.startswith(".debug_") or s.startswith(".zdebug_") for s in names)
    has_symtab = ".symtab" in names
    return {"has_debug_info": bool(debug_sections), "debug_sections": debug_sections,
            "has_dwarf": has_dwarf, "has_symtab": has_symtab,
            "has_gdb_index": ".gdb_index" in names,
            "compiled_with_debug": has_dwarf or ".gdb_index" in names}


def analyze_elf_tls(data: bytes) -> dict[str, Any]:
    """Analisa o segmento TLS (PT_TLS) e variáveis thread-local."""
    elf = _parse_elf(_checked(data))
    tls_phdr = next((p for p in elf["phdrs"] if p["type_name"] == "TLS"), None)
    tls_sections = [s for s in elf["sections"] if s["name"] in (".tdata", ".tbss")]
    symbols = _parse_symbols(elf, _section(elf, ".symtab")) or _parse_symbols(elf, _section(elf, ".dynsym"))
    tls_symbols = [s for s in symbols if s["type_name"] == "TLS"]
    result: dict[str, Any] = {
        "present": tls_phdr is not None or bool(tls_sections),
        "segment": tls_phdr,
        "sections": [{"name": s["name"], "addr": s["addr"], "size": s["size"]} for s in tls_sections],
        "tls_symbols": tls_symbols, "tls_symbol_count": len(tls_symbols),
    }
    if tls_phdr is not None:
        result["memsz"] = tls_phdr["memsz"]
        result["filesz"] = tls_phdr["filesz"]
        result["align"] = tls_phdr["align"]
    return result


def parse_elf_gnu_attributes(data: bytes) -> dict[str, Any]:
    """Parseia .gnu.attributes (ABI, versão mínima, arquitetura)."""
    elf = _parse_elf(_checked(data))
    section = _section(elf, ".gnu.attributes")
    if section is None:
        return {"present": False, "tags": [], "vendor": None}
    blob = _section_data(elf, section)
    tags: list[dict[str, Any]] = []
    vendor = None
    if blob and blob[0:1] == b"A":
        off = 1
        while off + 4 <= len(blob):
            (length,) = struct.unpack_from("<I", blob, off)
            if length < 4 or off + length > len(blob):
                break
            sub = blob[off + 4 : off + length]
            end = sub.find(b"\x00")
            vendor = sub[:end].decode("utf-8", "replace") if end >= 0 else ""
            pos = (end + 1) if end >= 0 else 0
            while pos < len(sub):
                tag, pos = _uleb(sub, pos)
                if tag is None:
                    break
                if tag in (32, 33):  # tags com tamanho explícito
                    if pos + 4 > len(sub):
                        break
                    (size,) = struct.unpack_from("<I", sub, pos)
                    value = sub[pos + 4 : pos + 4 + size]
                    tags.append({"tag": tag, "tag_name": _GNU_ATTR_TAGS.get(tag, f"Tag_{tag}"),
                                 "value": value.hex(), "vendor": vendor})
                    pos += 4 + size
                else:
                    value, pos = _uleb(sub, pos)
                    if value is None:
                        break
                    tags.append({"tag": tag, "tag_name": _GNU_ATTR_TAGS.get(tag, f"Tag_{tag}"),
                                 "value": value, "vendor": vendor})
            off += length
    return {"present": True, "tags": tags, "vendor": vendor}


def _uleb(blob: bytes, pos: int) -> tuple[int | None, int]:
    result = 0
    shift = 0
    while pos < len(blob) and shift <= 63:
        byte = blob[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    return None, pos


def detect_elf_static_linking(data: bytes) -> dict[str, Any]:
    """Detecta ELF estaticamente linkado (ausência de PT_INTERP/PT_DYNAMIC)."""
    elf = _parse_elf(_checked(data))
    types = {p["type_name"] for p in elf["phdrs"]}
    has_interp = "INTERP" in types
    has_dynamic = "DYNAMIC" in types
    static = not has_interp and not has_dynamic
    needed = [e for e in _parse_dynamic(elf) if e["tag_name"] == "NEEDED"]
    return {"statically_linked": static, "has_interp": has_interp,
            "has_dynamic": has_dynamic, "needed_libraries": [],
            "reason": "sem PT_INTERP e sem PT_DYNAMIC" if static else
                      "PT_INTERP presente" if has_interp else "PT_DYNAMIC presente"}


def extract_elf_soname(data: bytes) -> dict[str, Any]:
    """Extrai o SONAME de bibliotecas compartilhadas."""
    elf = _parse_elf(_checked(data))
    entries = _parse_dynamic(elf)
    dynstr = _dynstr(elf, entries)
    for entry in entries:
        if entry["tag_name"] == "SONAME":
            return {"present": True, "soname": _cstring(dynstr, entry["value"]) if dynstr else ""}
    return {"present": False, "soname": None}
