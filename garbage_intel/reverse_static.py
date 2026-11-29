"""Deep offline inspection of executable container structures (G-0768..G-0784).

The functions here read bytes supplied by the analyst. They never execute a
sample, never resolve a path from a load command, never open a network socket
and never verify a cryptographic signature: they only report the structure
that is declared inside PE, Mach-O and DWARF data. Every result is a plain,
JSON-serializable mapping with bounded lists and explicit ``errors`` notes, so
a truncated or hostile file produces a small report instead of an exception.

Coverage (catalog area 16):

======================  ======================================================
Function                Idea
======================  ======================================================
``analyze_authenticode``  G-0768 certificate table and embedded timestamp
``compare_pe_imports``    G-0769 import directory by name and by ordinal
``pe_delay_imports``      G-0770 PE delay-load import descriptors
``pe_relocations``        G-0771 PE base relocation blocks and invalid entries
``pe_resources``          G-0772 PE resource tree by type, language and size
``pe_manifests``          G-0773 embedded XML manifests without executing PE
``pe_subsystem_consistency`` G-0774 subsystem versus application metadata
``macho_segments``        G-0775 expanded segments and load commands
``macho_fat_compare``     G-0776 fat binary slices compared by architecture
``macho_entitlements``    G-0777 entitlements declared in signed Mach-O
``macho_code_signature``  G-0778 LC_CODE_SIGNATURE blob structures
``macho_libraries``       G-0779 referenced frameworks and dylibs
``macho_rpaths``          G-0780 rpaths and declared load paths
``compare_debug_uuid``    G-0781 binary versus dSYM debug UUIDs
``import_dwarf_symbols``  G-0782 DWARF symbols with source lines
``index_strings``         G-0783 strings indexed by section and offset
``entropy_windows``       G-0784 configurable sliding-window entropy
======================  ======================================================
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

SCHEMA = "garbage-reverse-static/1"

_MAX_SECTIONS = 512
_MAX_COMMANDS = 512
_MAX_IMPORTS = 20_000
_MAX_RESOURCES = 4_000
_MAX_ENTRIES = 20_000
_MAX_BLOBS = 128
_MAX_STRINGS = 20_000
_MAX_STRING_PREVIEW = 240
_MAX_DER_NODES = 20_000
_MAX_DWARF_UNITS = 256
_MAX_DWARF_ROWS = 50_000
_MAX_DWARF_SYMBOLS = 20_000
_MAX_XML_CHARS = 8_192
_MAX_ENTROPY_WINDOWS = 20_000
_MAX_INPUT_BYTES = 64 * 1024 * 1024

_KNOWN_RELOC_TYPES = {0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW", 4: "HIGHADJ", 10: "DIR64"}

_PE_SUBSYSTEMS = {
    0: "unknown",
    1: "native",
    2: "windows_gui",
    3: "windows_console",
    5: "os2_cui",
    7: "posix_cui",
    8: "windows_ce_gui",
    9: "windows_ce_console",
    10: "efi_application",
    11: "efi_boot_service_driver",
    12: "efi_runtime_driver",
    13: "efi_rom",
    14: "boot_application",
    16: "windows_boot_application",
}

_MACHO_COMMANDS = {
    0x1: "LC_SEGMENT",
    0x2: "LC_SYMTAB",
    0x3: "LC_SYMSEG",
    0x4: "LC_THREAD",
    0x5: "LC_UNIXTHREAD",
    0x6: "LC_LOADFVMLIB",
    0x7: "LC_IDFVMLIB",
    0x8: "LC_IDENT",
    0x9: "LC_FVMFILE",
    0xA: "LC_PREPAGE",
    0xB: "LC_DYSYMTAB",
    0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB",
    0xE: "LC_LOAD_DYLINKER",
    0xF: "LC_ID_DYLINKER",
    0x10: "LC_PREBOUND_DYLIB",
    0x11: "LC_ROUTINES",
    0x12: "LC_SUB_FRAMEWORK",
    0x13: "LC_SUB_UMBRELLA",
    0x14: "LC_SUB_CLIENT",
    0x15: "LC_SUB_LIBRARY",
    0x16: "LC_TWOLEVEL_HINTS",
    0x17: "LC_PREBIND_CKSUM",
    0x18: "LC_LOAD_WEAK_DYLIB",
    0x19: "LC_SEGMENT_64",
    0x1A: "LC_ROUTINES_64",
    0x1B: "LC_UUID",
    0x1C: "LC_RPATH",
    0x1D: "LC_CODE_SIGNATURE",
    0x1E: "LC_SEGMENT_SPLIT_INFO",
    0x1F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB",
    0x21: "LC_ENCRYPTION_INFO",
    0x22: "LC_DYLD_INFO",
    0x23: "LC_LOAD_UPWARD_DYLIB",
    0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS",
    0x26: "LC_FUNCTION_STARTS",
    0x27: "LC_DYLD_ENVIRONMENT",
    0x28: "LC_MAIN",
    0x29: "LC_DATA_IN_CODE",
    0x2A: "LC_SOURCE_VERSION",
    0x2B: "LC_DYLIB_CODE_SIGN_DRS",
    0x2C: "LC_ENCRYPTION_INFO_64",
    0x2D: "LC_LINKER_OPTION",
    0x2E: "LC_LINKER_OPTIMIZATION_HINT",
    0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS",
    0x31: "LC_NOTE",
    0x32: "LC_BUILD_VERSION",
    0x33: "LC_DYLD_EXPORTS_TRIE",
    0x34: "LC_DYLD_CHAINED_FIXUPS",
    0x80000022: "LC_DYLD_INFO_ONLY",
    0x8000001C: "LC_RPATH_ALT",
    0x80000028: "LC_MAIN_ALT",
}

_DYLIB_COMMANDS = {
    0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB",
    0x10: "LC_PREBOUND_DYLIB",
    0x18: "LC_LOAD_WEAK_DYLIB",
    0x1F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB",
    0x23: "LC_LOAD_UPWARD_DYLIB",
}

_CS_MAGICS = {
    0xFADE0CC0: "embedded_signature",
    0xFADE0CC1: "detached_signature",
    0xFADE0B01: "blob_wrapper",
    0xFADE0C00: "requirement",
    0xFADE0C01: "requirements",
    0xFADE0C02: "code_directory",
    0xFADE0C03: "entitlements",
    0xFADE0C04: "der_entitlements",
}

_CS_SLOTS = {
    0: "CodeDirectory",
    1: "Signature",
    2: "Entitlements",
    3: "Requirements",
    4: "ResourceDir",
    5: "AlternateCodeDirectory",
    6: "AlternateSignature",
    7: "AlternateEntitlements",
    8: "AlternateRequirements",
    0x1000: "main CodeDirectory",
    0x1001: "main Signature",
    0x1002: "main Entitlements",
    0x1003: "main Requirements",
    0x1004: "main ResourceDir",
}

_ENTITLEMENT_MAGICS = {0xFADE0C03: "xml", 0xFADE0C04: "der"}

_DER_OID_SIGNING_TIME = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05"
_DER_OID_COUNTERSIGNATURE = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06"
_DER_OID_SIGNED_DATA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"

_GUI_DLLS = {"user32.dll", "gdi32.dll", "shell32.dll", "comctl32.dll", "comdlg32.dll", "winmm.dll"}


class _Truncated(Exception):
    """A declared structure reaches past the available bytes."""


def _check_input(data: bytes) -> None:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")


def _u8(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 1 > len(data):
        raise _Truncated
    return data[offset]


def _u16(data: bytes, offset: int, endian: str = "<") -> int:
    if offset < 0 or offset + 2 > len(data):
        raise _Truncated
    return int.from_bytes(data[offset : offset + 2], "little" if endian == "<" else "big")


def _u32(data: bytes, offset: int, endian: str = "<") -> int:
    if offset < 0 or offset + 4 > len(data):
        raise _Truncated
    return int.from_bytes(data[offset : offset + 4], "little" if endian == "<" else "big")


def _u64(data: bytes, offset: int, endian: str = "<") -> int:
    if offset < 0 or offset + 8 > len(data):
        raise _Truncated
    return int.from_bytes(data[offset : offset + 8], "little" if endian == "<" else "big")


def _int8(data: bytes, offset: int) -> int:
    value = _u8(data, offset)
    return value - 256 if value >= 128 else value


def _cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        raise _Truncated
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        raise _Truncated
    return data[offset:end].decode("latin-1", errors="replace")


def _short(value: object, limit: int = 300) -> str:
    return str(value)[:limit]


def _pe_layout_strict(data: bytes) -> dict[str, Any]:
    _check_input(data)
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not a PE image")
    pe_offset = _u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    section_count = _u16(data, pe_offset + 6)
    optional_size = _u16(data, pe_offset + 20)
    optional_offset = pe_offset + 24
    if optional_offset + optional_size > len(data):
        raise _Truncated
    magic = _u16(data, optional_offset)
    bits = 32 if magic == 0x10B else 64 if magic == 0x20B else 0
    if not bits:
        raise ValueError("unknown PE optional header magic")
    directory_offset = optional_offset + (96 if bits == 32 else 112)
    directory_count = _u32(data, optional_offset + (92 if bits == 32 else 108))
    directory_count = min(directory_count, 64)
    directories: list[tuple[int, int]] = []
    for index in range(directory_count):
        base = directory_offset + index * 8
        if base + 8 > optional_offset + optional_size:
            break
        directories.append((_u32(data, base), _u32(data, base + 4)))
    sections: list[dict[str, Any]] = []
    section_offset = optional_offset + optional_size
    for index in range(min(section_count, _MAX_SECTIONS)):
        base = section_offset + index * 40
        if base + 40 > len(data):
            break
        sections.append(
            {
                "name": data[base : base + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace"),
                "virtual_size": _u32(data, base + 8),
                "virtual_address": _u32(data, base + 12),
                "raw_size": _u32(data, base + 16),
                "raw_pointer": _u32(data, base + 20),
            }
        )
    return {
        "pe_offset": pe_offset,
        "optional_offset": optional_offset,
        "bits": bits,
        "machine": _u16(data, pe_offset + 4),
        "characteristics": _u16(data, pe_offset + 22),
        "subsystem": _u16(data, optional_offset + 68),
        "entry_rva": _u32(data, optional_offset + 16),
        "directory_offset": directory_offset,
        "directories": directories,
        "sections": sections,
    }


def _pe_layout(data: bytes) -> dict[str, Any]:
    """Parse a PE layout, returning an ``error`` note instead of raising."""
    try:
        return _pe_layout_strict(data)
    except (ValueError, _Truncated, IndexError) as exc:
        return {
            "error": _short(exc, 160),
            "pe_offset": 0,
            "optional_offset": 0,
            "bits": 0,
            "machine": 0,
            "characteristics": 0,
            "subsystem": 0,
            "entry_rva": 0,
            "directory_offset": 0,
            "directories": [],
            "sections": [],
        }


def _directory(layout: Mapping[str, Any], index: int) -> tuple[int, int]:
    directories = layout["directories"]
    return directories[index] if index < len(directories) else (0, 0)


def _rva_offset(data: bytes, layout: Mapping[str, Any], rva: int, size: int = 0) -> int | None:
    """Translate a PE RVA to a file offset inside a section and the buffer."""
    if rva <= 0:
        return None
    for section in layout["sections"]:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + max(1, span):
            offset = section["raw_pointer"] + (rva - start)
            if offset < 0 or offset >= len(data):
                return None
            if offset + max(1, size) > min(len(data), section["raw_pointer"] + section["raw_size"]):
                return None
            return offset
    return None


def _pe_thunks(data: bytes, layout: Mapping[str, Any], rva: int, limit: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Read one PE thunk array (ILT/IAT); returns entries and error notes."""
    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    if not rva:
        return entries, errors
    step = 8 if layout["bits"] == 64 else 4
    ordinal_flag = 1 << (step * 8 - 1)
    offset = _rva_offset(data, layout, rva, step)
    if offset is None:
        return entries, [f"thunk array at RVA 0x{rva:x} is outside the file"]
    for index in range(limit):
        position = offset + index * step
        if position + step > len(data):
            errors.append("thunk array truncated at end of file")
            break
        value = _u64(data, position) if step == 8 else _u32(data, position)
        if value == 0:
            break
        if value & ordinal_flag:
            entries.append({"kind": "ordinal", "ordinal": value & 0xFFFF, "hint": 0, "name": ""})
            continue
        name_offset = _rva_offset(data, layout, value, 2)
        if name_offset is None:
            errors.append(f"hint/name entry at RVA 0x{value:x} is outside the file")
            continue
        hint = _u16(data, name_offset)
        try:
            name = _cstring(data, name_offset + 2)
        except _Truncated:
            errors.append(f"name at RVA 0x{value:x} is not terminated")
            continue
        entries.append({"kind": "name", "ordinal": 0, "hint": hint, "name": name[:200]})
    return entries, errors


def _pe_import_descriptors(data: bytes, layout: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    rva, size = _directory(layout, 1)
    if not rva:
        return [], []
    offset = _rva_offset(data, layout, rva, 20)
    if offset is None:
        return [], [f"import directory at RVA 0x{rva:x} is outside the file"]
    descriptors: list[dict[str, Any]] = []
    errors: list[str] = []
    for index in range(_MAX_ENTRIES):
        base = offset + index * 20
        if base + 20 > len(data):
            errors.append("import descriptor table truncated")
            break
        original = _u32(data, base)
        timestamp = _u32(data, base + 4)
        name_rva = _u32(data, base + 12)
        first = _u32(data, base + 16)
        if not original and not name_rva and not first:
            break
        dll = ""
        name_offset = _rva_offset(data, layout, name_rva) if name_rva else None
        if name_rva and name_offset is None:
            errors.append(f"import DLL name at RVA 0x{name_rva:x} is outside the file")
        elif name_offset is not None:
            try:
                dll = _cstring(data, name_offset)
            except _Truncated:
                errors.append(f"import DLL name at RVA 0x{name_rva:x} is not terminated")
        entries, notes = _pe_thunks(data, layout, original or first, 4096)
        errors.extend(notes)
        descriptors.append(
            {
                "dll": dll[:200],
                "timestamp": timestamp,
                "original_first_thunk_rva": original,
                "first_thunk_rva": first,
                "entries": entries,
            }
        )
        if len(descriptors) >= 1024:
            errors.append("import descriptor limit reached")
            break
    return descriptors, errors


def _import_sets(descriptors: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_name: set[str] = set()
    by_ordinal: set[str] = set()
    dlls: set[str] = set()
    for descriptor in descriptors:
        dll = str(descriptor.get("dll", ""))
        if dll:
            dlls.add(dll)
        for entry in descriptor.get("entries", []):
            if entry.get("kind") == "ordinal":
                by_ordinal.add(f"{dll}#{entry.get('ordinal', 0)}")
            elif entry.get("name"):
                by_name.add(f"{dll}!{entry['name']}")
    return {
        "by_name": sorted(by_name),
        "by_ordinal": sorted(by_ordinal),
        "dlls": sorted(dlls),
    }


def pe_imports(data: bytes) -> dict[str, Any]:
    """Normalize a PE import directory by name and by ordinal (offline)."""
    layout = _pe_layout(data)
    descriptors, errors = _pe_import_descriptors(data, layout)
    if layout.get("error"):
        errors.insert(0, layout["error"])
    parsed = _import_sets(descriptors)
    return {
        "schema": SCHEMA,
        "descriptors": descriptors,
        **parsed,
        "counts": {
            "by_name": len(parsed["by_name"]),
            "by_ordinal": len(parsed["by_ordinal"]),
            "dlls": len(parsed["dlls"]),
        },
        "errors": errors,
    }


def compare_pe_imports(first: bytes | Mapping[str, Any], second: bytes | Mapping[str, Any]) -> dict[str, Any]:
    """G-0769: compare two PE import directories, split by name and ordinal."""

    def normalize(value: bytes | Mapping[str, Any]) -> dict[str, Any]:
        if isinstance(value, Mapping):
            return {
                "by_name": list(value.get("by_name", [])),
                "by_ordinal": list(value.get("by_ordinal", [])),
                "dlls": list(value.get("dlls", [])),
                "errors": list(value.get("errors", [])),
            }
        return pe_imports(value)

    left = normalize(first)
    right = normalize(second)
    result: dict[str, Any] = {"schema": SCHEMA, "errors": []}
    for field in ("by_name", "by_ordinal", "dlls"):
        a = set(left[field])
        b = set(right[field])
        result[f"first_{field}"] = sorted(a)
        result[f"second_{field}"] = sorted(b)
        result[f"added_{field}"] = sorted(b - a)
        result[f"removed_{field}"] = sorted(a - b)
    result["summary"] = {
        "added_by_name": len(result["added_by_name"]),
        "removed_by_name": len(result["removed_by_name"]),
        "added_by_ordinal": len(result["added_by_ordinal"]),
        "removed_by_ordinal": len(result["removed_by_ordinal"]),
        "dlls_added": len(result["added_dlls"]),
        "dlls_removed": len(result["removed_dlls"]),
    }
    result["errors"] = [f"first: {note}" for note in left["errors"]] + [
        f"second: {note}" for note in right["errors"]
    ]
    return result


def analyze_authenticode(data: bytes) -> dict[str, Any]:
    """G-0768: validate the PE certificate table and any embedded timestamp.

    This is a structural read only. It does not verify hashes, chains or
    revocation and it never treats a signature as trusted.
    """
    layout = _pe_layout(data)
    rva, size = _directory(layout, 4)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "certificate_table_present": bool(rva and size),
        "table_offset": rva,
        "table_size": size,
        "entries": [],
        "timestamps": [],
        "structure_valid": True,
        "errors": [],
    }
    if layout.get("error"):
        result["errors"].append(layout["error"])
        result["structure_valid"] = False
    if not rva or not size:
        result["structure_valid"] = False
        result["errors"].append("no Authenticode certificate table declared")
        return result
    if rva + size > len(data):
        result["structure_valid"] = False
        result["errors"].append("certificate table extends past end of file")
        size = max(0, len(data) - rva)
    cursor = rva
    end = rva + size
    while cursor + 8 <= end:
        length = _u32(data, cursor)
        revision = _u16(data, cursor + 4)
        cert_type = _u16(data, cursor + 6)
        if length < 8:
            result["structure_valid"] = False
            result["errors"].append(f"invalid WIN_CERTIFICATE length {length} at {cursor}")
            break
        if cursor + length > end:
            result["structure_valid"] = False
            result["errors"].append(f"WIN_CERTIFICATE at {cursor} exceeds table")
            break
        if length % 8:
            result["structure_valid"] = False
            result["errors"].append(f"WIN_CERTIFICATE at {cursor} is not 8-byte aligned")
        payload = data[cursor + 8 : cursor + length]
        # WIN_CERTIFICATE.dwLength includes 0-7 bytes of alignment padding,
        # which are not part of the encoded PKCS#7 blob.
        padding = len(payload) - len(payload.rstrip(b"\x00"))
        der = _der_summary(payload[: len(payload) - padding])
        entry = {
            "offset": cursor,
            "length": length,
            "revision": f"0x{revision:04x}",
            "certificate_type": cert_type,
            "kind": "pkcs7_signed_data" if cert_type == 2 else "other",
            "der_nodes": der["nodes"],
            "der_signed_data": der["signed_data"],
            "oid_summary": der["oids"],
            "well_formed": der["well_formed"],
        }
        result["entries"].append(entry)
        if not der["well_formed"]:
            result["structure_valid"] = False
            result["errors"].append(f"PKCS#7 blob at {cursor} has malformed DER nodes")
        for stamp in der["timestamps"]:
            result["timestamps"].append({"entry_offset": cursor, **stamp})
        if len(result["entries"]) >= _MAX_BLOBS:
            result["errors"].append("certificate entry limit reached")
            break
        cursor += length
    return result


def _der_summary(data: bytes) -> dict[str, Any]:
    """Walk DER TLVs iteratively and extract signingTime/countersignature."""
    nodes: list[tuple[int, int, int, int, int]] = []  # tag, start, value_start, value_end, parent_group
    errors: list[str] = []
    stack: list[tuple[int, int, int]] = [(0, len(data), -1)]  # cursor, end, group
    group = -1
    while stack and len(nodes) < _MAX_DER_NODES:
        cursor, end, group = stack.pop()
        while cursor < end and len(nodes) < _MAX_DER_NODES:
            start = cursor
            try:
                tag = _u8(data, cursor)
                cursor += 1
                if tag & 0x1F == 0x1F:
                    while True:
                        part = _u8(data, cursor)
                        cursor += 1
                        if not part & 0x80:
                            break
                length = _u8(data, cursor)
                cursor += 1
                if length & 0x80:
                    count = length & 0x7F
                    if count == 0 or count > 4:
                        errors.append(f"unsupported DER length form at {start}")
                        break
                    length = int.from_bytes(data[cursor : cursor + count], "big")
                    cursor += count
            except _Truncated:
                errors.append(f"truncated DER header at {start}")
                break
            value_end = cursor + length
            if length == 0x7FFFFFFF or value_end > end:
                errors.append(f"DER length at {start} exceeds its container")
                break
            nodes.append((tag, start, cursor, value_end, group))
            if tag & 0x20:
                stack.append((cursor, value_end, len(nodes) - 1))
            cursor = value_end
    oid_counts: Counter[str] = Counter()
    signed_data = False
    timestamps: list[dict[str, str]] = []
    for index, (tag, _start, value_start, value_end, _group) in enumerate(nodes):
        if tag != 0x06:
            continue
        value = data[value_start:value_end]
        if value == _DER_OID_SIGNED_DATA:
            signed_data = True
        name = {
            _DER_OID_SIGNING_TIME: "signingTime",
            _DER_OID_COUNTERSIGNATURE: "countersignature",
        }.get(value)
        if name:
            oid_counts[name] += 1
            for next_tag, _ns, vs, ve, _ng in nodes[index + 1 : index + 4]:
                if next_tag in (0x17, 0x18):
                    raw = data[vs:ve].decode("ascii", errors="replace")
                    parsed = _parse_der_time(raw)
                    timestamps.append({"source": name, "raw": raw[:64], "normalized": parsed})
                    break
    return {
        "nodes": len(nodes),
        "oids": dict(sorted(oid_counts.items())),
        "signed_data": signed_data,
        "timestamps": timestamps,
        "well_formed": not errors,
        "errors": errors[:20],
    }


def _parse_der_time(raw: str) -> str:
    if len(raw) >= 13 and raw.endswith("Z") and raw[:12].isdigit():
        year = int(raw[:2])
        full_year = 2000 + year if year < 50 else 1900 + year
        return f"{full_year:04d}-{raw[2:4]}-{raw[4:6]}T{raw[6:8]}:{raw[8:10]}:{raw[10:12]}Z"
    if len(raw) >= 15 and raw.endswith("Z") and raw[:14].isdigit():
        return f"{raw[:4]}-{raw[4:6]}-{raw[6:8]}T{raw[8:10]}:{raw[10:12]}:{raw[12:14]}Z"
    return ""


def pe_delay_imports(data: bytes) -> dict[str, Any]:
    """G-0770: list PE delay-load import descriptors and their libraries."""
    layout = _pe_layout(data)
    rva, size = _directory(layout, 13)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "directory_present": bool(rva and size),
        "directory_rva": rva,
        "directory_size": size,
        "descriptors": [],
        "libraries": [],
        "errors": [layout["error"]] if layout.get("error") else [],
    }
    if not rva:
        return result
    offset = _rva_offset(data, layout, rva, 32)
    if offset is None:
        result["errors"].append(f"delay import directory at RVA 0x{rva:x} is outside the file")
        return result
    for index in range(1024):
        base = offset + index * 32
        if base + 32 > len(data):
            result["errors"].append("delay import descriptor table truncated")
            break
        attributes = _u32(data, base)
        name_rva = _u32(data, base + 4)
        iat_rva = _u32(data, base + 12)
        int_rva = _u32(data, base + 16)
        if not name_rva and not iat_rva and not int_rva:
            break
        dll = ""
        name_offset = _rva_offset(data, layout, name_rva) if name_rva else None
        if name_rva and name_offset is None:
            result["errors"].append(f"delay DLL name at RVA 0x{name_rva:x} is outside the file")
        elif name_offset is not None:
            try:
                dll = _cstring(data, name_offset)
            except _Truncated:
                result["errors"].append(f"delay DLL name at RVA 0x{name_rva:x} is not terminated")
        entries, notes = _pe_thunks(data, layout, int_rva or iat_rva, 4096)
        result["errors"].extend(notes)
        result["descriptors"].append(
            {
                "dll": dll[:200],
                "attributes": attributes,
                "rva_based": bool(attributes & 1),
                "iat_rva": iat_rva,
                "import_name_table_rva": int_rva,
                "entries": entries,
            }
        )
        if dll and dll not in result["libraries"]:
            result["libraries"].append(dll[:200])
    return result


def pe_relocations(data: bytes) -> dict[str, Any]:
    """G-0771: parse base relocations and report structurally invalid entries."""
    layout = _pe_layout(data)
    rva, size = _directory(layout, 5)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "directory_present": bool(rva and size),
        "directory_rva": rva,
        "directory_size": size,
        "blocks": [],
        "entry_count": 0,
        "invalid": [],
        "errors": [layout["error"]] if layout.get("error") else [],
    }
    if not rva or not size:
        return result
    offset = _rva_offset(data, layout, rva, 8)
    if offset is None:
        result["errors"].append(f"relocation directory at RVA 0x{rva:x} is outside the file")
        return result
    end = min(len(data), offset + size)
    cursor = offset
    while cursor + 8 <= end:
        page_rva = _u32(data, cursor)
        block_size = _u32(data, cursor + 4)
        block = {"page_rva": page_rva, "block_size": block_size, "entries": []}
        if block_size < 8 or cursor + block_size > end:
            result["invalid"].append({"offset": cursor, "reason": "invalid block size", "value": block_size})
            result["errors"].append(f"relocation block at {cursor} has invalid size {block_size}")
            break
        if block_size % 2:
            result["invalid"].append({"offset": cursor, "reason": "odd block size", "value": block_size})
        for position in range(cursor + 8, cursor + block_size, 2):
            entry = _u16(data, position)
            rel_type = entry >> 12
            low = entry & 0x0FFF
            item = {
                "offset": position,
                "rva": page_rva + low,
                "type": rel_type,
                "type_name": _KNOWN_RELOC_TYPES.get(rel_type, "unknown"),
            }
            block["entries"].append(item)
            result["entry_count"] += 1
            if rel_type not in _KNOWN_RELOC_TYPES:
                result["invalid"].append({"offset": position, "reason": "unknown relocation type", "value": rel_type})
            if rel_type != 0 and _rva_offset(data, layout, page_rva + low) is None:
                result["invalid"].append({"offset": position, "reason": "RVA outside sections", "value": item["rva"]})
            if len(block["entries"]) >= _MAX_ENTRIES:
                result["errors"].append("relocation entry limit reached")
                break
        result["blocks"].append(block)
        if len(result["blocks"]) >= _MAX_ENTRIES:
            result["errors"].append("relocation block limit reached")
            break
        cursor += block_size
    return result


def _resource_name(data: bytes, base: int, raw: int) -> tuple[str | int, str]:
    if raw & 0x80000000:
        position = base + (raw & 0x7FFFFFFF)
        if position + 2 > len(data):
            raise _Truncated
        length = _u16(data, position)
        if position + 2 + length * 2 > len(data):
            raise _Truncated
        return data[position + 2 : position + 2 + length * 2].decode("utf-16-le", errors="replace"), "string"
    return raw & 0xFFFFFFFF, "id"


def pe_resources(data: bytes) -> dict[str, Any]:
    """G-0772: walk the PE resource tree and group leaves by type/language."""
    layout = _pe_layout(data)
    rva, size = _directory(layout, 2)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "directory_present": bool(rva and size),
        "directory_rva": rva,
        "directory_size": size,
        "resources": [],
        "by_type": {},
        "by_language": {},
        "by_type_size": {},
        "errors": [layout["error"]] if layout.get("error") else [],
    }
    if not rva:
        return result
    base = _rva_offset(data, layout, rva, 16)
    if base is None:
        result["errors"].append(f"resource directory at RVA 0x{rva:x} is outside the file")
        return result
    stack: list[tuple[int, int, int, Any, Any, Any]] = [
        (base, 0, 0, None, None, None)
    ]  # directory offset, depth, level, type, name, language
    while stack and len(result["resources"]) < _MAX_RESOURCES:
        directory_offset, depth, level, res_type, res_name, language = stack.pop()
        if directory_offset + 16 > len(data):
            result["errors"].append(f"resource directory at {directory_offset} is truncated")
            continue
        named = _u16(data, directory_offset + 12)
        identified = _u16(data, directory_offset + 14)
        count = min(named + identified, 2048)
        if depth > 4:
            result["errors"].append("resource tree depth limit reached")
            continue
        for index in range(count):
            entry_offset = directory_offset + 16 + index * 8
            if entry_offset + 8 > len(data):
                result["errors"].append("resource directory entry truncated")
                break
            raw_name = _u32(data, entry_offset)
            raw_target = _u32(data, entry_offset + 4)
            try:
                label, _kind = _resource_name(data, base, raw_name)
            except _Truncated:
                result["errors"].append(f"resource name at {entry_offset} is truncated")
                continue
            level_value = label if level == 0 else (label if isinstance(label, str) else int(label))
            if level == 0:
                next_type, next_name, next_lang = level_value, None, None
            elif level == 1:
                next_type, next_name, next_lang = res_type, level_value, None
            else:
                next_type, next_name, next_lang = res_type, res_name, level_value
            if raw_target & 0x80000000:
                child = base + (raw_target & 0x7FFFFFFF)
                if child + 16 <= len(data):
                    stack.append((child, depth + 1, level + 1, next_type, next_name, next_lang))
                else:
                    result["errors"].append(f"resource subdirectory at {child} is truncated")
                continue
            leaf = base + raw_target
            if leaf + 16 > len(data):
                result["errors"].append(f"resource data entry at {leaf} is truncated")
                continue
            data_rva = _u32(data, leaf)
            data_size = _u32(data, leaf + 4)
            code_page = _u32(data, leaf + 8)
            file_offset = _rva_offset(data, layout, data_rva, 0)
            result["resources"].append(
                {
                    "type": next_type,
                    "name": next_name,
                    "language": next_lang,
                    "size": data_size,
                    "code_page": code_page,
                    "rva": data_rva,
                    "file_offset": file_offset,
                    "available_bytes": len(data) - file_offset if file_offset is not None else 0,
                    "directory_depth": depth,
                }
            )
            type_key = str(next_type)
            lang_key = str(next_lang)
            result["by_type"][type_key] = result["by_type"].get(type_key, 0) + 1
            result["by_language"][lang_key] = result["by_language"].get(lang_key, 0) + 1
            if len(result["resources"]) >= _MAX_RESOURCES:
                result["errors"].append("resource limit reached")
                break
    # ``by_type_size`` is built in a second pass to stay correct on every path.
    sizes: dict[str, int] = {}
    for resource in result["resources"]:
        key = str(resource["type"])
        sizes[key] = sizes.get(key, 0) + int(resource["size"])
    result["by_type_size"] = sizes
    return result


def pe_manifests(data: bytes) -> dict[str, Any]:
    """G-0773: extract embedded XML manifests without instantiating the PE."""
    resources = pe_resources(data)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "manifests": [],
        "resource_errors": resources["errors"],
        "errors": [],
    }
    for resource in resources["resources"]:
        if str(resource["type"]) not in {"24", "MANIFEST", "RT_MANIFEST"}:
            continue
        offset = resource["file_offset"]
        size = min(int(resource["size"]), _MAX_XML_CHARS * 4)
        if offset is None or offset >= len(data):
            result["errors"].append("manifest resource points outside the file")
            continue
        raw = data[offset : min(len(data), offset + size)]
        text = _decode_xml(raw)
        result["manifests"].append(
            {
                "source": "resource",
                "file_offset": offset,
                "declared_size": resource["size"],
                "language": resource["language"],
                **_manifest_facts(text),
                "excerpt": text[:_MAX_XML_CHARS],
            }
        )
    if not result["manifests"]:
        for match in re.finditer(rb"<\?xml[^>]{0,256}\?>\s*<assembly\b.{0,65536}?</assembly\s*>", data, re.S):
            text = _decode_xml(match.group())
            result["manifests"].append(
                {
                    "source": "raw_scan",
                    "file_offset": match.start(),
                    "declared_size": len(match.group()),
                    "language": None,
                    **_manifest_facts(text),
                    "excerpt": text[:_MAX_XML_CHARS],
                }
            )
            if len(result["manifests"]) >= 16:
                result["errors"].append("manifest limit reached")
                break
    return result


def _decode_xml(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw[:4] in (b"\x00\x00\x00\x3c", b"\x3c\x00\x00\x00"):
        return raw.decode("utf-32", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _manifest_facts(text: str) -> dict[str, Any]:
    head = re.search(r"<assembly\b([^>]*)>", text, re.I)
    attributes: dict[str, str] = {}
    if head:
        for key, value in re.findall(r'([\w:.-]+)\s*=\s*["\']([^"\']{0,200})["\']', head.group(1)):
            attributes[key] = value
    level = re.search(r"<requestedExecutionLevel\b([^>]*)/?>", text, re.I)
    level_attrs: dict[str, str] = {}
    if level:
        for key, value in re.findall(r'([\w:.-]+)\s*=\s*["\']([^"\']{0,200})["\']', level.group(1)):
            level_attrs[key] = value
    return {
        "manifest_version": attributes.get("manifestVersion", ""),
        "identity": {
            key: attributes.get(key, "")
            for key in ("name", "version", "processorArchitecture", "language", "publicKeyToken")
            if attributes.get(key)
        },
        "requested_execution_level": level_attrs,
        "xml_declaration": bool(re.match(r"\s*<\?xml", text, re.I)),
    }


def pe_subsystem_consistency(data: bytes) -> dict[str, Any]:
    """G-0774: compare the declared PE subsystem with application metadata."""
    layout = _pe_layout(data)
    imports = pe_imports(data)
    resources = pe_resources(data)
    subsystem = int(layout["subsystem"])
    characteristics = int(layout["characteristics"])
    findings: list[dict[str, str]] = []
    gui_dlls = sorted(
        {dll.lower() for dll in imports["dlls"] if dll.lower() in _GUI_DLLS}
    )
    if subsystem == 2:
        if not gui_dlls:
            findings.append(
                {"kind": "gui_without_gui_imports", "detail": "GUI subsystem declared without common GUI DLL imports."}
            )
    elif subsystem == 3:
        if gui_dlls:
            findings.append(
                {
                    "kind": "console_with_gui_imports",
                    "detail": "Console subsystem declared together with GUI DLL imports: " + ", ".join(gui_dlls),
                }
            )
    else:
        findings.append(
            {"kind": "uncommon_subsystem", "detail": f"Subsystem value {subsystem} is not a common GUI/console value."}
        )
    if characteristics & 0x2000 and subsystem == 3:
        findings.append({"kind": "console_dll", "detail": "DLL declares a console subsystem."})
    versions = [
        resource
        for resource in resources["resources"]
        if str(resource["type"]) in {"16", "VERSION", "RT_VERSION"}
    ]
    if versions and subsystem in (2, 3):
        findings.append(
            {"kind": "version_resource_present", "detail": f"{len(versions)} version resource(s) declared."}
        )
    return {
        "schema": SCHEMA,
        "subsystem": subsystem,
        "subsystem_name": _PE_SUBSYSTEMS.get(subsystem, f"unknown ({subsystem})"),
        "is_dll": bool(characteristics & 0x2000),
        "is_executable": bool(characteristics & 0x0002),
        "entry_rva": layout["entry_rva"],
        "gui_imports": gui_dlls,
        "version_resources": len(versions),
        "consistent": not findings,
        "findings": findings,
        "errors": ([layout["error"]] if layout.get("error") else []) + imports["errors"] + resources["errors"],
    }


def _macho_endian(data: bytes) -> tuple[str, int, int] | None:
    if len(data) < 4:
        return None
    little = int.from_bytes(data[:4], "little")
    big = int.from_bytes(data[:4], "big")
    if little in (0xFEEDFACE, 0xFEEDFACF):
        return "<", 32 if little == 0xFEEDFACE else 64, little
    if big in (0xFEEDFACE, 0xFEEDFACF):
        return ">", 32 if big == 0xFEEDFACE else 64, big
    return None


def _empty_macho_header(offset: int = 0) -> dict[str, Any]:
    return {
        "bits": 0,
        "endian": "little",
        "cpu": 0,
        "file_type": 0,
        "declared_commands": 0,
        "declared_command_bytes": 0,
        "header_offset": offset,
    }


def _macho_lcs(data: bytes, *, offset: int = 0, limit: int | None = None) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    detected = _macho_endian(data[offset:])
    if detected is None:
        return [], _empty_macho_header(offset), ["not a Mach-O binary"]
    endian, bits, _magic = detected
    base = offset
    try:
        cpu = _u32(data, base + 4, endian)
        file_type = _u32(data, base + 12, endian)
        command_count = _u32(data, base + 16, endian)
        command_bytes = _u32(data, base + 20, endian)
    except _Truncated:
        return [], _empty_macho_header(offset), ["Mach-O header truncated"]
    cursor = base + (32 if bits == 64 else 28)
    commands: list[dict[str, Any]] = []
    errors: list[str] = []
    max_commands = limit if limit is not None else min(command_count, _MAX_COMMANDS)
    for index in range(min(max_commands, _MAX_COMMANDS)):
        if cursor + 8 > len(data):
            errors.append("load command header truncated")
            break
        command = _u32(data, cursor, endian)
        size = _u32(data, cursor + 4, endian)
        if size < 8 or cursor + size > len(data):
            errors.append(f"load command {index} has invalid size {size}")
            break
        commands.append({"index": index, "command": command, "name": _MACHO_COMMANDS.get(command, f"0x{command:08x}"), "size": size, "offset": cursor})
        cursor += size
    if len(commands) < min(command_count, _MAX_COMMANDS) and not errors:
        errors.append("load command list truncated")
    return commands, {
        "bits": bits,
        "endian": "little" if endian == "<" else "big",
        "cpu": cpu,
        "file_type": file_type,
        "declared_commands": command_count,
        "declared_command_bytes": command_bytes,
        "header_offset": base,
    }, errors


def _lc_string(data: bytes, command: Mapping[str, Any], string_offset: int, endian: str) -> str:
    start = command["offset"] + string_offset
    if string_offset < 8 or string_offset >= command["size"] or start >= len(data):
        raise _Truncated
    return _cstring(data, start, command["size"] - string_offset)


def _fat_slices(data: bytes) -> list[dict[str, Any]]:
    _check_input(data)
    if len(data) < 8:
        raise ValueError("not a fat Mach-O binary")
    magic = int.from_bytes(data[:4], "big")
    if magic not in (0xCAFEBABE, 0xCAFEBABF):
        raise ValueError("not a fat Mach-O binary")
    is_64 = magic == 0xCAFEBABF
    count = _u32(data, 4, ">")
    stride = 32 if is_64 else 20
    slices: list[dict[str, Any]] = []
    for index in range(min(count, 64)):
        base = 8 + index * stride
        if base + stride > len(data):
            break
        cpu = _u32(data, base, ">")
        subcpu = _u32(data, base + 4, ">")
        offset = _u32(data, base + 8, ">")
        size = _u32(data, base + 12, ">")
        align = _u32(data, base + 16, ">")
        slices.append(
            {
                "index": index,
                "cpu": cpu,
                "cpu_subtype": subcpu,
                "offset": offset,
                "size": size,
                "align": align,
                "data": data[offset : offset + size] if offset < len(data) else b"",
            }
        )
    return slices


def macho_segments(data: bytes) -> dict[str, Any]:
    """G-0775: expand Mach-O segments, sections and every load command."""
    commands, header, errors = _macho_lcs(data)
    endian = "<" if header["endian"] == "little" else ">"
    bits = header["bits"]
    segments: list[dict[str, Any]] = []
    for command in commands:
        if command["command"] not in (0x1, 0x19):
            continue
        offset = command["offset"]
        base_size = 72 if bits == 64 else 56
        section_size = 80 if bits == 64 else 68
        if command["size"] < base_size:
            errors.append(f"segment command {command['index']} is too small")
            continue
        name = data[offset + 8 : offset + 24].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        if bits == 64:
            values = {
                "vm_address": _u64(data, offset + 24, endian),
                "vm_size": _u64(data, offset + 32, endian),
                "file_offset": _u64(data, offset + 40, endian),
                "file_size": _u64(data, offset + 48, endian),
            }
        else:
            values = {
                "vm_address": _u32(data, offset + 24, endian),
                "vm_size": _u32(data, offset + 28, endian),
                "file_offset": _u32(data, offset + 32, endian),
                "file_size": _u32(data, offset + 36, endian),
            }
        section_count = _u32(data, offset + (64 if bits == 64 else 48), endian)
        sections: list[dict[str, Any]] = []
        section_cursor = offset + base_size
        for index in range(min(section_count, _MAX_SECTIONS)):
            if section_cursor + section_size > offset + command["size"]:
                errors.append(f"section {index} of segment {name} is truncated")
                break
            sectname = data[section_cursor : section_cursor + 16].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            segname = data[section_cursor + 16 : section_cursor + 32].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            if bits == 64:
                address = _u64(data, section_cursor + 32, endian)
                size = _u64(data, section_cursor + 40, endian)
                section_offset = _u32(data, section_cursor + 48, endian)
                align = _u32(data, section_cursor + 52, endian)
                reloff = _u32(data, section_cursor + 56, endian)
                nreloc = _u32(data, section_cursor + 60, endian)
                flags = _u32(data, section_cursor + 64, endian)
            else:
                address = _u32(data, section_cursor + 32, endian)
                size = _u32(data, section_cursor + 36, endian)
                section_offset = _u32(data, section_cursor + 40, endian)
                align = _u32(data, section_cursor + 44, endian)
                reloff = _u32(data, section_cursor + 48, endian)
                nreloc = _u32(data, section_cursor + 52, endian)
                flags = _u32(data, section_cursor + 56, endian)
            sections.append(
                {
                    "sectname": sectname,
                    "segname": segname,
                    "address": address,
                    "size": size,
                    "file_offset": section_offset,
                    "align": align,
                    "relocations_offset": reloff,
                    "relocation_count": nreloc,
                    "flags": flags,
                }
            )
            section_cursor += section_size
        segments.append(
            {
                "name": name,
                **values,
                "max_protection": _u32(data, offset + (56 if bits == 64 else 40), endian),
                "init_protection": _u32(data, offset + (60 if bits == 64 else 44), endian),
                "section_count": section_count,
                "flags": _u32(data, offset + (68 if bits == 64 else 52), endian),
                "sections": sections,
            }
        )
    return {
        "schema": SCHEMA,
        "header": header,
        "commands": commands,
        "segments": segments,
        "section_total": sum(len(segment["sections"]) for segment in segments),
        "errors": errors,
    }


def _macho_uuids(data: bytes) -> list[str]:
    commands, _header, _errors = _macho_lcs(data)
    uuids: list[str] = []
    for command in commands:
        if command["command"] == 0x1B and command["size"] >= 24:
            start = command["offset"] + 8
            uuids.append(data[start : start + 16].hex())
    return uuids


def _format_uuid(value: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(cleaned) != 32:
        return cleaned[:32]
    return "-".join((cleaned[:8], cleaned[8:12], cleaned[12:16], cleaned[16:20], cleaned[20:]))


def macho_fat_compare(data: bytes) -> dict[str, Any]:
    """G-0776: parse a fat Mach-O and compare its slices by architecture."""
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "fat": True,
        "slice_count": 0,
        "slices": [],
        "differences": [],
        "errors": [],
    }
    try:
        slices = _fat_slices(data)
    except (ValueError, _Truncated) as exc:
        result["errors"].append(_short(exc, 160))
        return result
    result["slice_count"] = len(slices)
    for entry in slices:
        item = {
            "index": entry["index"],
            "cpu": f"0x{entry['cpu']:08x}",
            "cpu_subtype": f"0x{entry['cpu_subtype']:08x}",
            "offset": entry["offset"],
            "size": entry["size"],
            "align": entry["align"],
            "uuids": [],
            "errors": [],
        }
        if not entry["data"]:
            item["errors"].append("slice is outside the file")
        else:
            try:
                commands, header, errors = _macho_lcs(entry["data"])
                endian = "<" if header["endian"] == "little" else ">"
                item.update(
                    {
                        "bits": header["bits"],
                        "endian": header["endian"],
                        "file_type": header["file_type"],
                        "declared_commands": header["declared_commands"],
                        "parsed_commands": len(commands),
                        "segment_names": [
                            entry["data"][command["offset"] + 8 : command["offset"] + 24]
                            .split(b"\x00", 1)[0]
                            .decode("latin-1", errors="replace")
                            for command in commands
                            if command["command"] in (0x1, 0x19) and command["offset"] + 24 <= len(entry["data"])
                        ],
                        "uuids": [
                            entry["data"][command["offset"] + 8 : command["offset"] + 24].hex()
                            for command in commands
                            if command["command"] == 0x1B and command["offset"] + 24 <= len(entry["data"])
                        ],
                    }
                )
                item["errors"].extend(errors)
            except (ValueError, _Truncated) as exc:
                item["errors"].append(_short(exc))
        result["slices"].append(item)
    fields = ("bits", "endian", "file_type", "declared_commands", "uuids", "segment_names")
    for field in fields:
        values = {str(item.get(field)) for item in result["slices"] if field in item}
        if len(values) > 1:
            result["differences"].append({"field": field, "values": sorted(values)})
    return result


def _signature_blob(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Return the LC_CODE_SIGNATURE range and the SuperBlob entries.

    CSSM blob headers are always big-endian, independently of the Mach-O
    slice's own byte order.
    """
    commands, _header, errors = _macho_lcs(data)
    endian = "<" if _header["endian"] == "little" else ">"
    command = next((item for item in commands if item["command"] == 0x1D), None)
    blob: dict[str, Any] = {"present": command is not None, "offset": 0, "size": 0, "errors": list(errors)}
    if command is None:
        return blob, []
    if command["size"] < 16:
        blob["errors"].append("LC_CODE_SIGNATURE command is too small")
        return blob, []
    offset = _u32(data, command["offset"] + 8, endian)
    size = _u32(data, command["offset"] + 12, endian)
    blob.update({"offset": offset, "size": size})
    if offset >= len(data) or offset + 8 > len(data) or size < 8:
        blob["errors"].append("LC_CODE_SIGNATURE data range is invalid")
        return blob, []
    end = min(len(data), offset + size)
    magic = _u32(data, offset, ">")
    blob["magic"] = f"0x{magic:08x}"
    blob["magic_name"] = _CS_MAGICS.get(magic, "unknown")
    if magic not in _CS_MAGICS:
        blob["errors"].append("unknown code signature blob magic")
        return blob, []
    length = _u32(data, offset + 4, ">")
    count = _u32(data, offset + 8, ">") if offset + 12 <= end else 0
    blob["declared_length"] = length
    blob["blob_count"] = count
    if length > size or offset + length > len(data):
        blob["errors"].append("superblob length exceeds the declared range")
    blobs: list[dict[str, Any]] = []
    for index in range(min(count, _MAX_BLOBS)):
        entry_offset = offset + 12 + index * 8
        if entry_offset + 8 > end:
            blob["errors"].append("superblob index truncated")
            break
        slot = _u32(data, entry_offset, ">")
        blob_offset = _u32(data, entry_offset + 4, ">")
        absolute = offset + blob_offset
        item: dict[str, Any] = {
            "slot": slot,
            "slot_name": _CS_SLOTS.get(slot, f"slot {slot}"),
            "relative_offset": blob_offset,
            "offset": absolute,
            "magic": 0,
            "magic_name": "unknown",
            "length": 0,
            "errors": [],
        }
        if absolute + 8 > len(data):
            item["errors"].append("blob header is outside the file")
        else:
            item["magic"] = _u32(data, absolute, ">")
            item["magic_name"] = _CS_MAGICS.get(item["magic"], f"0x{item['magic']:08x}")
            item["length"] = _u32(data, absolute + 4, ">")
            if item["length"] < 8 or absolute + item["length"] > len(data):
                item["errors"].append("blob length is invalid")
            elif item["magic"] == 0xFADE0C02:
                item.update(_code_directory_facts(data, absolute, item["length"]))
        blobs.append(item)
    return blob, blobs


def _code_directory_facts(data: bytes, offset: int, length: int) -> dict[str, Any]:
    if length < 48:
        return {"errors": ["CodeDirectory is too small"]}
    version = _u32(data, offset + 8, ">")
    flags = _u32(data, offset + 12, ">")
    hash_offset = _u32(data, offset + 16, ">")
    ident_offset = _u32(data, offset + 20, ">")
    special_slots = _u32(data, offset + 24, ">")
    code_slots = _u32(data, offset + 28, ">")
    code_limit = _u32(data, offset + 32, ">")
    hash_size = data[offset + 36]
    hash_type = data[offset + 37]
    identity = ""
    if offset + ident_offset < len(data):
        identity = _cstring(data, offset + ident_offset, min(512, max(1, length - ident_offset)))
    return {
        "code_directory": {
            "version": version,
            "flags": flags,
            "hash_offset": hash_offset,
            "identity": identity[:200],
            "special_slots": special_slots,
            "code_slots": code_slots,
            "code_limit": code_limit,
            "hash_size": hash_size,
            "hash_type": hash_type,
        }
    }


def macho_code_signature(data: bytes) -> dict[str, Any]:
    """G-0778: describe LC_CODE_SIGNATURE and its SuperBlob structures."""
    blob, blobs = _signature_blob(data)
    return {
        "schema": SCHEMA,
        "superblob": blob,
        "blobs": blobs,
        "structure_valid": blob["present"] and bool(blobs) and not blob["errors"]
        and not any(item["errors"] for item in blobs),
        "errors": blob["errors"],
    }


def macho_entitlements(data: bytes) -> dict[str, Any]:
    """G-0777: list entitlements declared in a signed Mach-O, read-only."""
    blob, blobs = _signature_blob(data)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "signature_present": blob["present"],
        "entitlements_present": False,
        "entitlements": [],
        "raw_excerpt": "",
        "errors": list(blob["errors"]),
    }
    for item in blobs:
        if item["magic"] not in _ENTITLEMENT_MAGICS:
            continue
        result["entitlements_present"] = True
        start = item["offset"] + 8
        end = min(len(data), item["offset"] + max(8, item["length"]))
        raw = data[start:end]
        text = raw.decode("utf-8", errors="replace")
        result["raw_excerpt"] = text[:_MAX_XML_CHARS]
        parsed = _parse_entitlements(raw, item["magic"])
        result["entitlements"] = parsed["items"]
        result["errors"].extend(parsed["errors"])
        break
    return result


def _parse_entitlements(raw: bytes, magic: int) -> dict[str, Any]:
    import plistlib  # stdlib only; no subprocess and no network

    errors: list[str] = []
    items: list[dict[str, str]] = []
    try:
        loaded = plistlib.loads(raw)
        if isinstance(loaded, dict):
            for key, value in loaded.items():
                items.append({"key": _short(key, 200), "type": type(value).__name__, "value": _short(value, 200)})
    except Exception as exc:  # malformed entitlements are a report, not a crash
        errors.append(f"entitlement plist not decoded: {_short(exc, 120)}")
        for match in re.finditer(rb"<key>([\x20-\x7e]{1,200})</key>\s*<(string|true|false|integer|array|dict)[^>]*>(.{0,200}?)</\2>", raw, re.S):
            items.append(
                {
                    "key": match.group(1).decode("latin-1"),
                    "type": match.group(2).decode("latin-1"),
                    "value": match.group(3).decode("utf-8", errors="replace")[:200],
                }
            )
    return {"items": items, "errors": errors}


def macho_libraries(data: bytes) -> dict[str, Any]:
    """G-0779: recognize referenced frameworks and dylibs in a Mach-O."""
    commands, header, errors = _macho_lcs(data)
    endian = "<" if header["endian"] == "little" else ">"
    libraries: list[dict[str, Any]] = []
    for command in commands:
        if command["command"] not in _DYLIB_COMMANDS:
            continue
        if command["size"] < 24:
            errors.append(f"dylib load command {command['index']} is too small")
            continue
        try:
            path = _lc_string(data, command, _u32(data, command["offset"] + 8, endian), endian)
        except _Truncated:
            errors.append(f"dylib path in command {command['index']} is not terminated")
            continue
        timestamp = _u32(data, command["offset"] + 12, endian)
        current = _u32(data, command["offset"] + 16, endian)
        compatibility = _u32(data, command["offset"] + 20, endian)
        lowered = path.lower()
        if ".framework/" in lowered:
            kind = "framework"
        elif path.startswith("@rpath/"):
            kind = "rpath_dylib"
        elif path.startswith("/usr/lib/") or path.startswith("/System/Library/"):
            kind = "system_dylib"
        else:
            kind = "dylib"
        libraries.append(
            {
                "path": path[:300],
                "name": path.rsplit("/", 1)[-1][:200],
                "command": command["name"],
                "kind": kind,
                "timestamp": timestamp,
                "current_version": current,
                "compatibility_version": compatibility,
                "is_weak": command["command"] == 0x18,
            }
        )
    return {
        "schema": SCHEMA,
        "libraries": libraries,
        "frameworks": [item["path"] for item in libraries if item["kind"] == "framework"],
        "dylibs": [item["path"] for item in libraries if item["kind"] != "framework"],
        "errors": errors,
    }


def macho_rpaths(data: bytes) -> dict[str, Any]:
    """G-0780: list declared rpaths and classify load path prefixes."""
    commands, header, errors = _macho_lcs(data)
    endian = "<" if header["endian"] == "little" else ">"
    rpaths: list[dict[str, Any]] = []
    load_paths: list[dict[str, str]] = []
    for command in commands:
        if command["command"] in (0x1C, 0x8000001C):
            try:
                path = _lc_string(data, command, _u32(data, command["offset"] + 8, endian), endian)
            except _Truncated:
                errors.append(f"rpath in command {command['index']} is not terminated")
                continue
            rpaths.append({"command": command["name"], "path": path[:300], "offset": command["offset"]})
        elif command["command"] in _DYLIB_COMMANDS and command["size"] >= 12:
            try:
                path = _lc_string(data, command, _u32(data, command["offset"] + 8, endian), endian)
            except _Truncated:
                continue
            if path.startswith("@executable_path"):
                prefix = "@executable_path"
            elif path.startswith("@loader_path"):
                prefix = "@loader_path"
            elif path.startswith("@rpath"):
                prefix = "@rpath"
            elif path.startswith("/"):
                prefix = "absolute"
            else:
                prefix = "relative"
            load_paths.append({"path": path[:300], "prefix": prefix})
    return {
        "schema": SCHEMA,
        "rpaths": rpaths,
        "load_paths": load_paths,
        "errors": errors,
    }


def compare_debug_uuid(binary: bytes | Mapping[str, Any], dsym: bytes | Mapping[str, Any]) -> dict[str, Any]:
    """G-0781: compare debug UUIDs of a Mach-O binary and a supplied dSYM."""

    def collect(value: bytes | Mapping[str, Any], label: str) -> tuple[list[str], list[str]]:
        errors: list[str] = []
        if isinstance(value, Mapping):
            raw = value.get("uuid") or value.get("debug_uuid")
            if raw is None:
                raw = value.get(label)
            if isinstance(raw, (bytes, bytearray)):
                return [bytes(raw).hex()], errors
            if isinstance(raw, str):
                return [re.sub(r"[^0-9a-fA-F]", "", raw).lower()], errors
            if isinstance(raw, Sequence):
                return [re.sub(r"[^0-9a-fA-F]", "", str(item)).lower() for item in raw], errors
            errors.append(f"{label}: mapping has no uuid field")
            return [], errors
        _check_input(value)
        try:
            slices = _fat_slices(value)
        except ValueError:
            return _macho_uuids(value), errors
        result: list[str] = []
        for entry in slices:
            if entry["data"]:
                result.extend(_macho_uuids(entry["data"]))
        return result, errors

    binary_uuids, first_errors = collect(binary, "binary")
    dsym_uuids, second_errors = collect(dsym, "dsym")
    matched = sorted(binary_uuids) == sorted(dsym_uuids)
    return {
        "schema": SCHEMA,
        "binary_uuids": [_format_uuid(item) for item in binary_uuids],
        "dsym_uuids": [_format_uuid(item) for item in dsym_uuids],
        "matched": matched,
        "binary_count": len(binary_uuids),
        "dsym_count": len(dsym_uuids),
        "errors": first_errors + second_errors,
    }


# ---------------------------------------------------------------------------
# DWARF (G-0782)
# ---------------------------------------------------------------------------

_DW_TAG_SUBPROGRAM = 0x2E
_DW_AT_NAME = 0x03
_DW_AT_LOW_PC = 0x11
_DW_AT_HIGH_PC = 0x12
_DW_AT_COMP_DIR = 0x1B


def _uleb(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
    raise _Truncated


def _sleb(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, offset
    raise _Truncated


def _dwarf_unit_length(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (unit_length, header_offset, is_64)."""
    if offset + 4 > len(data):
        raise _Truncated
    length = _u32(data, offset)
    if length == 0xFFFFFFFF:
        if offset + 12 > len(data):
            raise _Truncated
        return _u64(data, offset + 4), offset + 12, True
    if length >= 0xFFFFFFF0:
        raise ValueError("reserved DWARF unit length")
    return length, offset + 4, False


def _dwarf_strings(data: bytes) -> list[str]:
    names: list[str] = []
    cursor = 0
    while cursor < len(data) and len(names) < _MAX_ENTRIES:
        end = data.find(b"\x00", cursor)
        if end < 0:
            break
        if end > cursor:
            names.append(data[cursor:end].decode("utf-8", errors="replace"))
        cursor = end + 1
    return names


def _dwarf_line_table(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """Decode a DWARF v2-v4 .debug_line program into address/file/line rows."""
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    offset = 0
    while offset + 4 <= len(data) and len(rows) < _MAX_DWARF_ROWS:
        try:
            length, cursor, is_64 = _dwarf_unit_length(data, offset)
        except (_Truncated, ValueError) as exc:
            errors.append(f"line unit header at {offset}: {_short(exc, 80)}")
            break
        unit_end = min(len(data), cursor + length)
        if length <= 0 or unit_end <= cursor:
            errors.append(f"line unit at {offset} has invalid length {length}")
            break
        try:
            version = _u16(data, cursor)
            if version not in (2, 3, 4):
                errors.append(f"unsupported DWARF line version {version}")
                break
            header_length = _u64(data, cursor + 2) if is_64 else _u32(data, cursor + 2)
            program_start = cursor + (10 if is_64 else 6) + header_length
            position = cursor + (10 if is_64 else 6)
            min_instruction = _u8(data, position)
            if version == 4:  # DWARF 4 adds maximum_operations_per_instruction
                max_ops = _u8(data, position + 1)
                flags_offset = position + 2
            else:
                max_ops = 1
                flags_offset = position + 1
            default_is_stmt = bool(_u8(data, flags_offset))
            line_base = _int8(data, flags_offset + 1)
            line_range = _u8(data, flags_offset + 2)
            opcode_base = _u8(data, flags_offset + 3)
            position = flags_offset + 4
            if not min_instruction or not line_range or not opcode_base:
                raise _Truncated
            standard_lengths = list(data[position : position + opcode_base - 1])
            position += opcode_base - 1
            directories: list[str] = []
            while position < unit_end:
                end = data.find(b"\x00", position, unit_end)
                if end < 0:
                    raise _Truncated
                if end == position:
                    position += 1
                    break
                directories.append(data[position:end].decode("utf-8", errors="replace"))
                position = end + 1
                if len(directories) >= _MAX_ENTRIES:
                    break
            files: list[dict[str, Any]] = []
            while position < unit_end:
                end = data.find(b"\x00", position, unit_end)
                if end < 0:
                    raise _Truncated
                if end == position:
                    position += 1
                    break
                name = data[position:end].decode("utf-8", errors="replace")
                position = end + 1
                dir_index, position = _uleb(data, position)
                mtime, position = _uleb(data, position)
                file_size, position = _uleb(data, position)
                files.append({"name": name, "directory_index": dir_index, "mtime": mtime, "size": file_size})
                if len(files) >= _MAX_ENTRIES:
                    break
            position = program_start
        except (_Truncated, IndexError) as exc:
            errors.append(f"line header at {offset} is truncated: {_short(exc, 80)}")
            break
        address = 0
        op_index = 0
        line = 1
        file_index = 1
        is_stmt = default_is_stmt
        end_sequence = False
        while position < unit_end and len(rows) < _MAX_DWARF_ROWS:
            opcode = data[position]
            position += 1
            try:
                if opcode == 0:
                    extended_length, position = _uleb(data, position)
                    extended_end = min(unit_end, position + extended_length)
                    sub = data[position] if extended_end > position else -1
                    if sub == 1 or extended_length == 0:  # DW_LNE_end_sequence
                        end_sequence = True
                        rows.append(_line_row(address, file_index, line, is_stmt, end_sequence, files, directories))
                        address = 0
                        op_index = 0
                        line = 1
                        file_index = 1
                        is_stmt = default_is_stmt
                    elif sub == 2:  # DW_LNE_set_address; operand size gives 4/8 bytes
                        width = min(8, max(0, extended_length - 1))
                        address = int.from_bytes(data[position + 1 : position + 1 + width], "little")
                    elif sub == 4:  # DW_LNE_set_discriminator
                        _discriminator, _ = _uleb(data, position + 1)
                    position = extended_end
                elif opcode < opcode_base:
                    if opcode == 1:
                        rows.append(_line_row(address, file_index, line, is_stmt, False, files, directories))
                    elif opcode == 2:
                        advance, position = _uleb(data, position)
                        address += advance * min_instruction
                    elif opcode == 3:
                        advance, position = _sleb(data, position)
                        line += advance
                    elif opcode == 4:
                        file_index, position = _uleb(data, position)
                    elif opcode == 5:
                        _column, position = _uleb(data, position)
                    elif opcode == 6:
                        is_stmt = not is_stmt
                    elif opcode == 8:
                        address += ((255 - opcode_base) // line_range) * min_instruction
                    elif opcode == 9:
                        address += _u16(data, position)
                        position += 2
                    elif opcode < len(standard_lengths):
                        for _ in range(standard_lengths[opcode]):
                            _value, position = _uleb(data, position)
                    else:
                        errors.append(f"unknown standard opcode {opcode} in line program")
                        break
                else:
                    # Special opcodes emit a row after advancing address/line.
                    adjusted = opcode - opcode_base
                    address += (adjusted // line_range) * min_instruction
                    line += line_base + (adjusted % line_range)
                    rows.append(_line_row(address, file_index, line, is_stmt, False, files, directories))
                if max_ops:
                    op_index = 0
            except (_Truncated, IndexError):
                errors.append(f"line program at {position} is truncated")
                break
        offset = unit_end
    return rows, errors


def _line_row(
    address: int,
    file_index: int,
    line: int,
    is_stmt: bool,
    end_sequence: bool,
    files: Sequence[Mapping[str, Any]],
    directories: Sequence[str],
) -> dict[str, Any]:
    name = ""
    directory = ""
    if 0 < file_index <= len(files):
        entry = files[file_index - 1]
        name = entry["name"]
        dir_index = entry["directory_index"]
        if 0 < dir_index <= len(directories):
            directory = directories[dir_index - 1]
    return {
        "address": address,
        "file": name,
        "directory": directory,
        "line": line,
        "is_stmt": is_stmt,
        "end_sequence": end_sequence,
    }


def _dwarf_abbrev(data: bytes) -> dict[int, dict[str, Any]]:
    table: dict[int, dict[str, Any]] = {}
    offset = 0
    while offset < len(data) and len(table) < _MAX_ENTRIES:
        try:
            code, offset = _uleb(data, offset)
            if code == 0:
                continue
            tag, offset = _uleb(data, offset)
            has_children = bool(_u8(data, offset))
            offset += 1
            attributes: list[tuple[int, int]] = []
            while offset < len(data):
                name, offset = _uleb(data, offset)
                form, offset = _uleb(data, offset)
                if name == 0 and form == 0:
                    break
                attributes.append((name, form))
            table[code] = {"tag": tag, "has_children": has_children, "attributes": attributes}
        except _Truncated:
            break
    return table


def _skip_form(data: bytes, offset: int, form: int, address_size: int) -> tuple[Any, int]:
    """Read one DWARF attribute value; unsupported forms stop the DIE walk."""
    if form == 0x01:  # addr
        if offset + address_size > len(data):
            raise _Truncated
        return int.from_bytes(data[offset : offset + address_size], "little"), offset + address_size
    if form in (0x03, 0x04):  # block2 / block4
        size = _u16(data, offset) if form == 0x03 else _u32(data, offset)
        offset += 2 if form == 0x03 else 4
        if offset + size > len(data):
            raise _Truncated
        return f"block:{size}", offset + size
    if form == 0x05:
        return _u16(data, offset), offset + 2
    if form == 0x06:
        return _u32(data, offset), offset + 4
    if form == 0x07:
        return _u64(data, offset), offset + 8
    if form == 0x08:
        value = _cstring(data, offset, 4096)
        return value, offset + len(value.encode("latin-1")) + 1
    if form in (0x0B, 0x0C, 0x19):  # data1 / flag / flag_present
        return _u8(data, offset), offset + 1
    if form == 0x0D:
        return _sleb(data, offset)
    if form == 0x0F:
        return _uleb(data, offset)
    if form == 0x0E:  # strp
        value = _u32(data, offset)
        return ("strp", value), offset + 4
    if form in (0x09, 0x18):  # block / exprloc
        size, offset = _uleb(data, offset)
        if offset + size > len(data):
            raise _Truncated
        return f"block:{size}", offset + size
    if form == 0x0A:  # block1
        size = _u8(data, offset)
        offset += 1
        if offset + size > len(data):
            raise _Truncated
        return f"block:{size}", offset + size
    if form in (0x11, 0x12, 0x13, 0x14):  # ref1/ref2/ref4/ref8
        size = {0x11: 1, 0x12: 2, 0x13: 4, 0x14: 8}[form]
        return int.from_bytes(data[offset : offset + size], "little"), offset + size
    raise ValueError(f"unsupported DWARF form 0x{form:x}")


def _dwarf_symbols(info: bytes, abbrev: bytes, strings: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    table = _dwarf_abbrev(abbrev)
    symbols: list[dict[str, Any]] = []
    errors: list[str] = []
    offset = 0
    units = 0
    while offset + 4 <= len(info) and len(symbols) < _MAX_DWARF_SYMBOLS and units < _MAX_DWARF_UNITS:
        try:
            length, cursor, is_64 = _dwarf_unit_length(info, offset)
        except (_Truncated, ValueError) as exc:
            errors.append(f"info unit at {offset}: {_short(exc, 80)}")
            break
        unit_end = min(len(info), cursor + length)
        if length <= 0 or unit_end <= cursor:
            errors.append(f"info unit at {offset} has invalid length")
            break
        units += 1
        try:
            _version = _u16(info, cursor)
            abbrev_offset = _u64(info, cursor + 2) if is_64 else _u32(info, cursor + 2)
            address_size = _u8(info, cursor + (10 if is_64 else 6))
            position = cursor + (11 if is_64 else 7)
        except _Truncated:
            errors.append(f"info header at {offset} is truncated")
            break
        depth = 0
        while position < unit_end and len(symbols) < _MAX_DWARF_SYMBOLS:
            try:
                code, position = _uleb(info, position)
            except _Truncated:
                errors.append("DIE abbreviation code truncated")
                break
            if code == 0:
                if depth > 0:
                    depth -= 1
                    continue
                break
            entry = table.get(code)
            if entry is None:
                errors.append(f"unknown abbreviation code {code}")
                break
            values: dict[int, Any] = {}
            forms: dict[int, int] = {}
            try:
                for attribute, form in entry["attributes"]:
                    value, position = _skip_form(info, position, form, address_size)
                    values[attribute] = value
                    forms[attribute] = form
            except (_Truncated, ValueError) as exc:
                errors.append(f"DIE at {position}: {_short(exc, 80)}")
                break
            if entry["tag"] == _DW_TAG_SUBPROGRAM:
                name = values.get(_DW_AT_NAME, "")
                if isinstance(name, tuple) and name[0] == "strp":
                    index = name[1]
                    if 0 <= index < len(strings):
                        end = strings.find(b"\x00", index)
                        name = strings[index : end if end >= 0 else len(strings)].decode("utf-8", errors="replace")
                    else:
                        name = ""
                low = values.get(_DW_AT_LOW_PC)
                high = values.get(_DW_AT_HIGH_PC)
                if isinstance(low, int) and isinstance(high, int):
                    # DW_FORM_addr is an absolute address; data forms are
                    # offsets relative to low_pc (DWARF 3/4).
                    size = high - low if forms.get(_DW_AT_HIGH_PC) == 0x01 else high
                    size = max(0, size)
                    symbols.append(
                        {
                            "name": _short(name, 200),
                            "low_pc": low,
                            "high_pc": low + size,
                            "size": size,
                        }
                    )
            if entry["has_children"]:
                depth += 1
        offset = unit_end
    return symbols, errors


def _section_map(source: bytes | Mapping[str, bytes]) -> dict[str, bytes]:
    if isinstance(source, Mapping):
        return {str(name): bytes(value) for name, value in source.items() if isinstance(value, (bytes, bytearray, memoryview))}
    _check_input(source)
    sections: dict[str, bytes] = {}
    if source[:4] == b"\x7fELF":
        bits = 64 if len(source) > 4 and source[4] == 2 else 32
        little = source[5] == 1 if len(source) > 5 else True
        endian = "<" if little else ">"
        if bits == 64:
            shoff = _u64(source, 40, endian)
            shentsize = _u16(source, 58, endian)
            shnum = _u16(source, 60, endian)
            shstrndx = _u16(source, 62, endian)
        else:
            shoff = _u32(source, 32, endian)
            shentsize = _u16(source, 46, endian)
            shnum = _u16(source, 48, endian)
            shstrndx = _u16(source, 50, endian)
        if shoff and shentsize >= (64 if bits == 64 else 40):
            header_size = 64 if bits == 64 else 40
            str_base = shoff + shstrndx * shentsize
            if str_base + header_size <= len(source):
                str_offset = _u64(source, str_base + 24, endian) if bits == 64 else _u32(source, str_base + 16, endian)
                str_size = _u64(source, str_base + 32, endian) if bits == 64 else _u32(source, str_base + 20, endian)
                strtab = source[str_offset : str_offset + str_size]
            else:
                strtab = b""
            for index in range(min(shnum, _MAX_SECTIONS)):
                base = shoff + index * shentsize
                if base + header_size > len(source):
                    break
                name_offset = _u32(source, base, endian)
                kind = _u32(source, base + 4, endian)
                if kind == 8:  # SHT_NOBITS
                    continue
                offset = _u64(source, base + 24, endian) if bits == 64 else _u32(source, base + 16, endian)
                size = _u64(source, base + 32, endian) if bits == 64 else _u32(source, base + 20, endian)
                if offset + size > len(source):
                    continue
                name = strtab[name_offset : strtab.find(b"\x00", name_offset)].decode("latin-1", errors="replace") if name_offset < len(strtab) else ""
                if name.startswith(".debug") or name.startswith(".zdebug"):
                    sections[name] = source[offset : offset + size]
        return sections
    try:
        parsed = macho_segments(source)
    except (ValueError, _Truncated):
        return sections
    for segment in parsed["segments"]:
        for section in segment["sections"]:
            name = section["sectname"]
            if name.startswith("__debug"):
                offset = section["file_offset"]
                size = section["size"]
                if offset < len(source):
                    sections[name] = source[offset : min(len(source), offset + size)]
    return sections


def import_dwarf_symbols(
    source: bytes | Mapping[str, bytes],
    *,
    max_symbols: int = _MAX_DWARF_SYMBOLS,
) -> dict[str, Any]:
    """G-0782: import DWARF symbols and attach source lines when available.

    ``source`` is either raw ELF/Mach-O bytes or an explicit mapping of DWARF
    section names to bytes (for example an externally exported dSYM bundle).
    """
    if isinstance(max_symbols, bool) or not isinstance(max_symbols, int) or max_symbols < 0:
        raise ValueError("max_symbols must be a non-negative integer")
    sections = _section_map(source)
    info = next((value for name, value in sections.items() if name in (".debug_info", "__debug_info")), b"")
    abbrev = next((value for name, value in sections.items() if name in (".debug_abbrev", "__debug_abbrev")), b"")
    strings = next((value for name, value in sections.items() if name in (".debug_str", "__debug_str")), b"")
    line = next((value for name, value in sections.items() if name in (".debug_line", "__debug_line")), b"")
    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    if line:
        rows, line_errors = _dwarf_line_table(line)
        errors.extend(line_errors)
    symbols: list[dict[str, Any]] = []
    if info and abbrev:
        symbols, symbol_errors = _dwarf_symbols(info, abbrev, strings)
        errors.extend(symbol_errors)
    elif not info:
        errors.append("no DWARF .debug_info section supplied")
    elif not abbrev:
        errors.append("no DWARF .debug_abbrev section supplied")
    for symbol in symbols:
        address = symbol["low_pc"]
        candidates = [row for row in rows if not row["end_sequence"] and row["address"] <= address]
        if candidates:
            closest = max(candidates, key=lambda row: row["address"])
            symbol["source_file"] = closest["file"]
            symbol["source_directory"] = closest["directory"]
            symbol["source_line"] = closest["line"]
        else:
            symbol["source_file"] = ""
            symbol["source_directory"] = ""
            symbol["source_line"] = 0
    truncated = len(symbols) > max_symbols
    return {
        "schema": SCHEMA,
        "sections": sorted(sections),
        "line_row_count": len(rows),
        "symbol_count": min(len(symbols), max_symbols),
        "symbols": symbols[:max_symbols],
        "truncated": truncated,
        "errors": errors[:50],
    }


# ---------------------------------------------------------------------------
# String index and entropy (G-0783, G-0784)
# ---------------------------------------------------------------------------

def _normalize_sections(sections: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for section in sections or []:
        start = section.get("file_offset", section.get("raw_pointer", section.get("start")))
        if start is None:
            continue
        size = section.get("raw_size", section.get("size", section.get("virtual_size", 0)))
        try:
            start = int(start)
            size = int(size)
        except (TypeError, ValueError):
            continue
        if start < 0 or size <= 0:
            continue
        result.append({"name": str(section.get("name", "?")), "offset": start, "size": size})
    return result


def _derived_sections(data: bytes) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    try:
        layout = _pe_layout(data)
        sections = _normalize_sections(layout["sections"])
    except (ValueError, _Truncated):
        pass
    if sections:
        return sections
    try:
        parsed = macho_segments(data)
        raw = [
            {"name": f"{section['segname']},{section['sectname']}", "file_offset": section["file_offset"], "raw_size": section["size"]}
            for segment in parsed["segments"]
            for section in segment["sections"]
        ]
        return _normalize_sections(raw)
    except (ValueError, _Truncated):
        return []


def index_strings(
    data: bytes,
    *,
    sections: Sequence[Mapping[str, Any]] | None = None,
    min_length: int = 4,
    max_strings: int = _MAX_STRINGS,
) -> dict[str, Any]:
    """G-0783: index strings by section and file offset (not by sample value)."""
    _check_input(data)
    if isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < 1:
        raise ValueError("min_length must be a positive integer")
    if isinstance(max_strings, bool) or not isinstance(max_strings, int) or max_strings < 0:
        raise ValueError("max_strings must be a non-negative integer")
    spans = _normalize_sections(sections) if sections is not None else _derived_sections(data)

    def locate(offset: int) -> str:
        for span in spans:
            if span["offset"] <= offset < span["offset"] + span["size"]:
                return span["name"]
        return "<unmapped>"

    items: list[dict[str, Any]] = []
    by_section: dict[str, int] = {}
    truncated = False
    pattern_ascii = rb"[\x20-\x7e]{%d,}" % min_length
    for match in re.finditer(pattern_ascii, data):
        if len(items) >= max_strings:
            truncated = True
            break
        value = match.group().decode("latin-1")
        section = locate(match.start())
        items.append(
            {
                "section": section,
                "offset": match.start(),
                "length": len(value),
                "encoding": "ascii",
                "preview": value[:_MAX_STRING_PREVIEW],
            }
        )
        by_section[section] = by_section.get(section, 0) + 1
    if len(items) < max_strings:
        pattern_utf16 = rb"(?:[\x20-\x7e]\x00){%d,}" % min_length
        for match in re.finditer(pattern_utf16, data):
            if len(items) >= max_strings:
                truncated = True
                break
            value = match.group().decode("utf-16-le", errors="replace")
            section = locate(match.start())
            items.append(
                {
                    "section": section,
                    "offset": match.start(),
                    "length": len(value),
                    "encoding": "utf-16le",
                    "preview": value[:_MAX_STRING_PREVIEW],
                }
            )
            by_section[section] = by_section.get(section, 0) + 1
    items.sort(key=lambda item: (item["offset"], item["encoding"]))
    return {
        "schema": SCHEMA,
        "indexed": len(items),
        "truncated": truncated,
        "sections": spans,
        "by_section": dict(sorted(by_section.items())),
        "items": items,
    }


def entropy_windows(
    data: bytes,
    *,
    window_size: int = 256,
    step: int | None = None,
    top: int = 5,
) -> dict[str, Any]:
    """G-0784: Shannon entropy over a configurable sliding byte window."""
    _check_input(data)
    if isinstance(window_size, bool) or not isinstance(window_size, int) or not 1 <= window_size <= 65536:
        raise ValueError("window_size must be an integer between 1 and 65536")
    stride = window_size if step is None else step
    if isinstance(stride, bool) or not isinstance(stride, int) or stride < 1:
        raise ValueError("step must be a positive integer")
    if isinstance(top, bool) or not isinstance(top, int) or top < 0:
        raise ValueError("top must be a non-negative integer")
    if len(data) > _MAX_INPUT_BYTES:
        raise ValueError("input is too large for windowed entropy")
    windows: list[dict[str, Any]] = []
    total = 0.0
    minimum = 8.0
    maximum = 0.0
    minimum_offset = 0
    maximum_offset = 0
    count = 0
    for offset in range(0, max(0, len(data) - window_size + 1), stride):
        if count >= _MAX_ENTROPY_WINDOWS:
            break
        window = data[offset : offset + window_size]
        histogram = Counter(window)
        entropy = -sum((amount / window_size) * math.log2(amount / window_size) for amount in histogram.values())
        windows.append({"offset": offset, "entropy": round(entropy, 6), "distinct_bytes": len(histogram)})
        total += entropy
        if entropy < minimum:
            minimum, minimum_offset = entropy, offset
        if entropy > maximum:
            maximum, maximum_offset = entropy, offset
        count += 1
    peaks = sorted(windows, key=lambda item: item["entropy"], reverse=True)[:top]
    return {
        "schema": SCHEMA,
        "window_size": window_size,
        "step": stride,
        "window_count": count,
        "truncated": count >= _MAX_ENTROPY_WINDOWS,
        "mean_entropy": round(total / count, 6) if count else 0.0,
        "min_entropy": round(minimum, 6) if count else 0.0,
        "min_entropy_offset": minimum_offset,
        "max_entropy": round(maximum, 6) if count else 0.0,
        "max_entropy_offset": maximum_offset,
        "peaks": peaks,
        "windows": windows,
    }
