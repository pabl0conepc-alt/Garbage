"""Offline static reverse-engineering helpers (catalog area 16, G-0754..G-0767).

This module complements :mod:`garbage_intel.reverse_export` (which already
covers G-0751..G-0753). It only interprets bytes and reports that an analyst
supplied voluntarily:

* cross references, annotations, function maps and binary diffs exported by
  an external disassembler;
* symbol indexes, import tables, ELF relocations, dynamic entries, security
  notes, program-header anomalies and Authenticode directory structure.

It is standard-library only, read-only and purely descriptive. It never
executes or unpacks a sample, never resolves a network address, never loads a
certificate chain as trusted and never infers activity that is not present in
the supplied data. Malformed data yields an empty result plus ``notes``
instead of an exception; invalid argument *types* still raise
``TypeError``/``ValueError``.

Unified offline implementations from:
- w3_16b
Deep offline inspection of executable container structures (G-0768..G-0784).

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
- w3_16c
Deep static binary inspection helpers (catalog area 16, G-0785..G-0800).

This module is the *static* companion of :mod:`garbage_intel.reverse_export`.
It reads byte buffers that the analyst already has and returns JSON-ready
descriptions of what is present in those buffers. It never executes a sample,
never spawns a disassembler, never extracts an archive to disk and never opens
a network connection. Only the Python standard library is used.

The public functions are grouped by catalog id:

* G-0785 ``entropy_regions`` -- high-entropy windows mapped to file sections;
* G-0786 ``pe_overlays`` -- data past the last mapped PE section;
* G-0787 ``abnormal_padding`` -- suspicious gaps between declared structures;
* G-0788 ``compare_toolchains`` -- compiler/toolchain metadata comparison;
* G-0789 ``wasm_sections`` -- WebAssembly magic, sections, imports and exports;
* G-0790 ``validate_wasm`` -- structural validation without instantiation;
* G-0791 ``java_class`` -- Java class constant pool, fields and methods;
* G-0792 ``dex_header`` -- DEX header, classes and methods;
* G-0793 ``dotnet_metadata`` -- CLI header and managed assembly metadata;
* G-0794 ``msi_tables`` -- MSI/OLE compound file streams and summary metadata;
* G-0795 ``apk_package`` -- APK ZIP layout, manifest and signature blocks;
* G-0796 ``compare_apk_signatures`` -- signing-block comparison across versions;
* G-0797 ``architecture_report`` -- declared vs observed architecture;
* G-0798 ``parser_provenance`` -- explicit record of parsers and versions;
* G-0799 ``build_analysis_project`` -- exportable offsets/hashes/references;
* G-0800 ``validate_corpus`` -- synthetic benign-corpus smoke validation.

Every parser is deliberately defensive: malformed input yields an ``issues``
list instead of an exception, declared sizes are checked before any buffer is
sliced, and all output collections are capped. Recognizers report *what they
saw*; they do not label a buffer benign or malicious.
"""


from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import platform
import zipfile
import re
import struct
from collections import Counter, defaultdict
from typing import Any, Mapping, Sequence

from .reverse_export import import_ghidra_csv, import_ghidra_json, map_functions_to_offsets


SCHEMA = "garbage-static-reverse/1"

MAX_RECORDS = 20_000
MAX_SECTIONS = 512
MAX_SEGMENTS = 512
MAX_SYMBOLS = 20_000
MAX_RELOCATIONS = 20_000
MAX_NOTES = 512
MAX_DYNAMIC = 4_096
MAX_DIRECTORIES = 16
MAX_CERTIFICATES = 64
MAX_DER_NODES = 4_096
MAX_DEPTH = 6
MAX_TEXT = 300
MAX_OVERLAPS = 256

LIMITATION = (
    "Somente estruturas fornecidas foram lidas; nada foi executado, "
    "nenhuma rede foi usada e nenhuma conclusão de confiança é inferida."
)

# ELF constants -------------------------------------------------------------

ELF_CLASS = {1: 32, 2: 64}
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553

_SECTION_TYPES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    16: "PREINIT_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFF8: "GNU_PROPERTY",
    0x6FFFFFFA: "GNU_VERSION_D",
    0x6FFFFFFB: "GNU_VERSION_R",
    0x6FFFFFFD: "GNU_VERDEF",
    0x6FFFFFFE: "GNU_VERNEED",
}

_PROGRAM_TYPES = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    5: "SHLIB",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    PT_GNU_STACK: "GNU_STACK",
    PT_GNU_RELRO: "GNU_RELRO",
    PT_GNU_PROPERTY: "GNU_PROPERTY",
}

_DYNAMIC_TAGS = {
    0: "NULL",
    1: "NEEDED",
    2: "PLTRELSZ",
    3: "PLTGOT",
    4: "HASH",
    5: "STRTAB",
    6: "SYMTAB",
    7: "RELA",
    8: "RELASZ",
    9: "RELAENT",
    10: "STRSZ",
    11: "SYMENT",
    14: "SONAME",
    15: "RPATH",
    16: "SYMBOLIC",
    17: "REL",
    18: "RELSZ",
    19: "RELENT",
    20: "PLTREL",
    21: "DEBUG",
    22: "TEXTREL",
    23: "JMPREL",
    24: "BIND_NOW",
    25: "INIT_ARRAY",
    26: "FINI_ARRAY",
    27: "INIT_ARRAYSZ",
    28: "FINI_ARRAYSZ",
    29: "RUNPATH",
    30: "FLAGS",
    32: "PREINIT_ARRAY",
    33: "PREINIT_ARRAYSZ",
    0x6FFFFFFB: "FLAGS_1",
    0x6FFFFFFE: "VERNEED",
    0x6FFFFFFF: "VERNEEDNUM",
    0x6FFFFFF0: "VERSYM",
    0x6FFFFFFC: "VERDEF",
    0x6FFFFFFD: "VERDEFNUM",
}

_DT_FLAGS = {1: "ORIGIN", 2: "SYMBOLIC", 4: "TEXTREL", 8: "BIND_NOW", 16: "STATIC_TLS"}
_DT_FLAGS_1 = {
    0x1: "NOW",
    0x2: "GLOBAL",
    0x4: "GROUP",
    0x8: "ORIGIN",
    0x10: "NODEFLIB",
    0x20: "INTERPOSE",
    0x40: "DIRECT",
    0x80: "INTERFACE",
    0x100: "IGNORE_MULTIPLE",
    0x200: "IGNORE_VERSIONS",
    0x400: "INIT_FIRST",
    0x800: "LOAD_FILTER",
    0x1000: "SINGLETON",
    0x2000: "CONFALT",
    0x4000: "ENDFILTEE",
    0x8000: "DISPRELDNE",
    0x10000: "DISPRELIM",
    0x20000: "NODIRECTPLT",
    0x40000: "PIE",
}

_NOTE_TYPES = {
    "GNU": {1: "GNU_ABI_TAG", 2: "GNU_HWCAP", 3: "GNU_BUILD_ID", 4: "GNU_GOLD_VERSION"},
    "Linux": {0: "LINUX_ABI_TAG"},
}

_X86_PROPERTY_FEATURES = {0x1: "IBT", 0x2: "SHSTK"}
_AARCH64_PROPERTY_FEATURES = {0x1: "BTI", 0x2: "PAC"}
_PROPERTY_TYPES = {
    0xC0000000: "AARCH64_FEATURE_1_AND",
    0xC0000002: "X86_FEATURE_1_AND",
    0x40000000: "AND",
    0x40000001: "OR",
}

# PE constants --------------------------------------------------------------

_DIRECTORY_NAMES = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASE_RELOCATION",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBAL_PTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
    "RESERVED",
)

_CERTIFICATE_TYPES = {
    0x0001: "X509",
    0x0002: "PKCS_SIGNED_DATA",
    0x0003: "RESERVED_1",
    0x0004: "TS_STACK_SIGNED",
}

_DER_OIDS = {
    "1.2.840.113549.1.7.2": "signedData",
    "1.2.840.113549.1.7.1": "data",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}


# Generic helpers -----------------------------------------------------------


def _raw(data: Any) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return bytes(data)


def _uint(data: bytes, offset: int, size: int, endian: str = "<") -> int | None:
    if offset < 0 or size <= 0 or offset + size > len(data):
        return None
    byteorder = "little" if endian == "<" else "big" if endian == ">" else endian
    return int.from_bytes(data[offset : offset + size], byteorder)


def _int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, Mapping):
        for key in ("value", "address", "offset", "rva", "v", "start"):
            found = _int(value.get(key))
            if found is not None:
                return found
        return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if re.fullmatch(r"[+-]?[0-9a-fA-F]+h", text):
            sign = -1 if text.startswith("-") else 1
            return sign * int(text.lstrip("+-")[:-1], 16)
        if text.lower().lstrip("+-").startswith("0x"):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        return None


def _size(value: Any) -> int | None:
    number = _int(value)
    return number if number is not None and number >= 0 else None


def _text(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _first(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value is not None and value != "":
                return value
    return None


def _label(value: Any) -> str:
    if isinstance(value, Mapping):
        return _text(_first(value, ("name", "label", "symbol", "function", "text", "value")))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return ""
    return _text(value)


def _cstring(data: bytes, offset: int | None, limit: int = 256) -> str:
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("utf-8", errors="replace").strip()


def _hex(value: int | None) -> str | None:
    return None if value is None else f"0x{value:x}"


def _bounded_offsets(offset: int, count: int, entry_size: int, length: int) -> list[int]:
    if offset < 0 or entry_size <= 0 or count <= 0:
        return []
    return [offset + index * entry_size for index in range(min(count, MAX_RECORDS))
            if offset + (index + 1) * entry_size <= length]


def _as_mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


# External reports (G-0754..G-0758) ----------------------------------------


def _csv_dicts(text: str, fields: Sequence[str]) -> list[dict[str, Any]]:
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = [row for row in csv.reader(io.StringIO(text), dialect) if any(cell.strip() for cell in row)]
    if not rows:
        return []
    header = [re.sub(r"[^a-z0-9]", "", cell.strip().lower()) for cell in rows[0]]
    named = [slug in {re.sub(r"[^a-z0-9]", "", field.lower()) for field in fields} for slug in header]
    if any(named):
        roles = header
        data_rows = rows[1:]
    else:
        roles = list(fields)[: len(rows[0])]
        data_rows = rows
    result: list[dict[str, Any]] = []
    for row in data_rows[:MAX_RECORDS]:
        result.append({role: row[index] for index, role in enumerate(roles) if index < len(row)})
    return result


def _records(data: Any, list_keys: Sequence[str], fields: Sequence[str]) -> list[dict[str, Any]]:
    """Flatten a JSON/CSV export into a bounded list of candidate records."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data).decode("utf-8", errors="replace")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (ValueError, TypeError):
            return _csv_dicts(data, fields)
    return _collect_records(data, list_keys, fields, 0)


def _collect_records(value: Any, list_keys: Sequence[str], fields: Sequence[str], depth: int) -> list[dict[str, Any]]:
    if depth > MAX_DEPTH:
        return []
    if isinstance(value, Mapping):
        for key in list_keys:
            candidate = value.get(key)
            if isinstance(candidate, (list, tuple, Mapping)):
                found = _collect_records(candidate, list_keys, fields, depth + 1)
                if found:
                    return found
        flat = {re.sub(r"[^a-z0-9]", "", key.lower()): item for key, item in value.items()}
        if any(field.lower() in flat for field in fields):
            return [value]
        found: list[dict[str, Any]] = []
        for candidate in value.values():
            if isinstance(candidate, (list, tuple, Mapping)):
                found.extend(_collect_records(candidate, list_keys, fields, depth + 1))
                if len(found) >= MAX_RECORDS:
                    break
        return found[:MAX_RECORDS]
    if isinstance(value, (list, tuple)):
        found: list[dict[str, Any]] = []
        for item in value[:MAX_RECORDS]:
            if isinstance(item, Mapping):
                found.append(item)
            elif isinstance(item, (list, tuple)):
                found.extend(_collect_records(item, list_keys, fields, depth + 1))
            if len(found) >= MAX_RECORDS:
                break
        return found[:MAX_RECORDS]
    return []


def import_xrefs(data: Any, functions: Any = None) -> dict[str, Any]:
    """G-0754 — normalize cross references exported by an external tool.

    ``data`` may be JSON/CSV text, bytes, a mapping or a list. Both flat
    records (``source``/``target``) and function records carrying a
    ``references`` list are accepted. Addresses are copied, never guessed;
    when ``functions`` is supplied, exact address matches gain a function
    name for display.
    """
    fields = ("source", "target", "kind", "from", "to")
    records = _records(
        data,
        ("xrefs", "cross_references", "crossReferences", "references", "refs", "calls"),
        fields,
    )
    names = _function_names(functions)
    xrefs: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for record in records:
        source = _first(record, ("source", "from", "caller", "src", "origin", "parent", "referrer"))
        target = _first(record, ("target", "to", "callee", "dst", "destination", "child", "referenced"))
        site = _int(_first(record, ("address", "at", "instruction", "site", "location")))
        kind = _text(_first(record, ("kind", "type", "reference_type"))) or "reference"
        if source is None and "references" in record:
            source = _first(record, ("function", "address", "name", "entry"))
        if target is None and "references" in record:
            references = record.get("references")
            if isinstance(references, (list, tuple)) and references:
                target = references[0]
        source_name, source_address = _endpoint(source, names)
        target_name, target_address = _endpoint(target, names)
        if not source_name and source_address is None:
            continue
        if not target_name and target_address is None:
            continue
        key = (source_address, target_address, source_name, target_name, site, kind)
        if key in seen:
            continue
        seen.add(key)
        xrefs.append(
            {
                "source": source_name or _hex(source_address),
                "target": target_name or _hex(target_address),
                "source_address": source_address,
                "target_address": target_address,
                "site": site,
                "kind": kind[:40],
            }
        )
        if len(xrefs) >= MAX_RECORDS:
            break
    return {"schema": SCHEMA, "count": len(xrefs), "xrefs": xrefs, "notes": [LIMITATION]}


def _endpoint(value: Any, names: Mapping[int, str]) -> tuple[str, int | None]:
    """Resolve a numeric endpoint to a supplied function name when possible."""
    address = _int(value)
    label = _label(value)
    if address is not None and not isinstance(value, Mapping):
        label = names.get(address, "") or label
    return label, address


def _function_names(functions: Any) -> dict[int, str]:
    normalized = _normalize_functions(functions)
    return {item["address"]: item["name"] for item in normalized if item.get("name")}


def xrefs_for_function(xrefs: Any, address: Any = None, function: str = "", *, as_target: bool = False) -> list[dict[str, Any]]:
    """G-0754 — show references from one function, or to it with ``as_target=True``."""
    source = _as_public_list(xrefs, "xrefs")
    wanted_address = _int(address)
    wanted_name = _text(function)
    result: list[dict[str, Any]] = []
    for item in source:
        if not isinstance(item, Mapping):
            continue
        side = "target" if as_target else "source"
        if wanted_address is not None and _int(item.get(f"{side}_address")) != wanted_address:
            continue
        if wanted_name and _text(item.get(side)) != wanted_name:
            continue
        result.append(dict(item))
    return result


def _as_public_list(value: Any, key: str) -> list[Any]:
    if isinstance(value, Mapping):
        candidate = value.get(key)
        return list(candidate) if isinstance(candidate, (list, tuple)) else []
    return list(value) if isinstance(value, (list, tuple)) else []


def import_annotations(data: Any) -> dict[str, Any]:
    """G-0755 — read technical labels and comments from a RE project export.

    Only the label/comment text, its address and its scope are copied. Author
    or identity fields are deliberately ignored: this module does not profile
    people. An entry without an address is skipped instead of being attached
    to a guessed location.
    """
    fields = ("text", "label", "comment", "address", "kind")
    records = _records(data, ("annotations", "labels", "comments", "marks", "notes"), fields)
    annotations: list[dict[str, Any]] = []
    for record in records:
        text = _text(_first(record, ("text", "comment", "label", "name", "value", "description")))
        address = _int(_first(record, ("address", "addr", "offset", "location", "at")))
        if not text or address is None:
            continue
        kind = _text(_first(record, ("kind", "type", "category"))).lower()
        if not kind:
            lowered = " ".join(str(key).lower() for key in record)
            kind = "label" if "label" in lowered or "symbol" in lowered else "comment"
        scope = _text(_first(record, ("scope", "level", "target"))) or "address"
        annotations.append(
            {
                "kind": kind[:40],
                "address": address,
                "address_hex": _hex(address),
                "text": text[:MAX_TEXT],
                "scope": scope[:60],
            }
        )
        if len(annotations) >= MAX_RECORDS:
            break
    return {"schema": SCHEMA, "count": len(annotations), "annotations": annotations, "notes": [LIMITATION]}


def _normalize_functions(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, (bytes, bytearray, memoryview, str)):
        try:
            return import_ghidra_json(value)
        except ValueError:
            try:
                return import_ghidra_csv(value)
            except (TypeError, ValueError):
                return []
    if isinstance(value, Mapping) and not any(key in value for key in ("name", "function", "symbol", "label")):
        for key in ("functions", "functionList", "function_list", "symbols"):
            if key in value:
                return _normalize_functions(value[key])
    return import_ghidra_json(value) if value is not None else []


def _mapped_functions(functions: Any, sections: Any) -> list[dict[str, Any]]:
    if not sections:
        result: list[dict[str, Any]] = []
        for item in _normalize_functions(functions):
            enriched = dict(item)
            enriched["file_offset"] = _size(_first(item, ("file_offset", "offset")))
            result.append(enriched)
        return result
    return map_functions_to_offsets(_normalize_functions(functions), sections)


def _match_index(functions: list[dict[str, Any]], name: str, address: int | None,
                 offset: int | None, used: set[int], match_by: str) -> tuple[int | None, str]:
    candidates = [
        index for index, item in enumerate(functions)
        if index not in used and item.get("name") == name and name
    ]
    if candidates:
        candidates.sort(key=lambda index: abs((functions[index].get("address") or 0) - (address or 0)))
        return candidates[0], "name"
    if "offset" in match_by and offset is not None:
        for index, item in enumerate(functions):
            if index not in used and item.get("file_offset") == offset:
                return index, "file_offset"
    if "address" in match_by and address is not None:
        for index, item in enumerate(functions):
            if index not in used and item.get("address") == address:
                return index, "address"
    return None, ""


def compare_function_maps(old: Any, new: Any, *, sections_old: Any = None,
                          sections_new: Any = None,
                          match_by: str = "name-offset") -> dict[str, Any]:
    """G-0756/G-0757 — compare two function maps of the same declared program.

    Functions are paired by exact name, then by mapped file offset (and by
    address only when requested in ``match_by``). Every entry states how the
    pair was matched, the size/offset/address deltas and a neutral status.
    ``file_offset`` requires a section table; without one it stays null and
    no offset change is claimed.
    """
    if match_by not in ("name-offset", "name-address", "name-offset-address", "name"):
        raise ValueError("match_by must be one of name-offset, name-address, name-offset-address, name")
    before = _mapped_functions(old, sections_old)
    after = _mapped_functions(new, sections_new)
    used: set[int] = set()
    functions: list[dict[str, Any]] = []
    for item in before:
        index, reason = _match_index(
            after, _text(item.get("name")), _int(item.get("address")),
            _size(item.get("file_offset")), used, match_by,
        )
        if index is None:
            functions.append(
                {"name": _text(item.get("name")), "status": "removed", "matched_by": "",
                 "old": dict(item), "new": None, "size_delta": None,
                 "file_offset_delta": None, "address_delta": None}
            )
            continue
        used.add(index)
        other = after[index]
        size_delta = (_size(other.get("size")) or 0) - (_size(item.get("size")) or 0)
        old_offset = _size(item.get("file_offset"))
        new_offset = _size(other.get("file_offset"))
        offset_delta = None if old_offset is None or new_offset is None else new_offset - old_offset
        address_delta = (_int(other.get("address")) or 0) - (_int(item.get("address")) or 0)
        if size_delta and offset_delta:
            status = "size_and_offset_changed"
        elif size_delta:
            status = "size_changed"
        elif offset_delta:
            status = "offset_changed"
        elif address_delta:
            status = "address_changed"
        else:
            status = "unchanged"
        functions.append(
            {"name": _text(item.get("name")), "status": status, "matched_by": reason,
             "old": dict(item), "new": dict(other), "size_delta": size_delta,
             "file_offset_delta": offset_delta, "address_delta": address_delta}
        )
    for index, item in enumerate(after):
        if index in used:
            continue
        functions.append(
            {"name": _text(item.get("name")), "status": "added", "matched_by": "",
             "old": None, "new": dict(item), "size_delta": None,
             "file_offset_delta": None, "address_delta": None}
        )
    summary = dict(Counter(entry["status"] for entry in functions))
    return {"schema": SCHEMA, "count": len(functions), "functions": functions,
            "summary": summary, "notes": [LIMITATION]}


def function_layout_changes(comparison: Any) -> dict[str, Any]:
    """G-0757 — keep only the size/offset changes from ``compare_function_maps``."""
    entries = _as_public_list(comparison, "functions")
    changes: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, Mapping):
            continue
        size_delta = _int(item.get("size_delta"))
        offset_delta = _int(item.get("file_offset_delta"))
        if not size_delta and not offset_delta:
            continue
        old = _as_mapping(item.get("old"))
        new = _as_mapping(item.get("new"))
        changes.append(
            {
                "name": _text(item.get("name")),
                "matched_by": _text(item.get("matched_by")),
                "old_size": _size(old.get("size")),
                "new_size": _size(new.get("size")),
                "size_delta": size_delta,
                "old_file_offset": _size(old.get("file_offset")),
                "new_file_offset": _size(new.get("file_offset")),
                "file_offset_delta": offset_delta,
                "old_address": _int(old.get("address")),
                "new_address": _int(new.get("address")),
            }
        )
    return {"schema": SCHEMA, "count": len(changes), "changes": changes, "notes": [LIMITATION]}


def import_binary_diff(data: Any) -> dict[str, Any]:
    """G-0758 — normalize regions changed by an external binary diff tool."""
    fields = ("old_offset", "new_offset", "size", "kind", "label")
    records = _records(data, ("regions", "changes", "diffs", "differences", "blocks"), fields)
    regions: list[dict[str, Any]] = []
    for record in records:
        old = _size(_first(record, ("old_offset", "old", "base", "left", "source_offset", "original_offset")))
        new = _size(_first(record, ("new_offset", "new", "right", "target_offset", "modified_offset")))
        size = _size(_first(record, ("size", "length", "bytes", "count")))
        if old is None and new is None:
            continue
        kind = _text(_first(record, ("kind", "type", "status", "change_type"))) or "changed"
        regions.append(
            {
                "old_offset": old,
                "new_offset": new,
                "size": size,
                "kind": kind[:40],
                "label": _text(_first(record, ("label", "description", "note", "name")))[:MAX_TEXT],
            }
        )
        if len(regions) >= MAX_RECORDS:
            break
    return {"schema": SCHEMA, "count": len(regions), "regions": regions, "notes": [LIMITATION]}


def _range(item: Mapping[str, Any], side: str) -> tuple[int, int] | None:
    start = _size(item.get(f"{side}_offset"))
    size = _size(item.get("size"))
    if start is None or size is None or size == 0:
        return None
    return start, start + size


def summarize_binary_diff(regions: Any) -> dict[str, Any]:
    """G-0758 — summarize diff regions: totals, per-kind counts and overlapping ranges."""
    entries = _as_public_list(regions, "regions")
    by_kind: Counter[str] = Counter()
    total = 0
    old_ranges: list[tuple[int, int, int]] = []
    new_ranges: list[tuple[int, int, int]] = []
    for index, item in enumerate(entries):
        if not isinstance(item, Mapping):
            continue
        by_kind[_text(item.get("kind")) or "changed"] += 1
        total += _size(item.get("size")) or 0
        old = _range(item, "old")
        new = _range(item, "new")
        if old:
            old_ranges.append((old[0], old[1], index))
        if new:
            new_ranges.append((new[0], new[1], index))

    def overlaps(ranges: list[tuple[int, int, int]], side: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for pos, (start_a, end_a, index_a) in enumerate(ranges):
            for start_b, end_b, index_b in ranges[pos + 1 :]:
                start, end = max(start_a, start_b), min(end_a, end_b)
                if start < end:
                    found.append(
                        {"side": side, "first": index_a, "second": index_b,
                         "overlap_start": start, "overlap_end": end}
                    )
                    if len(found) >= MAX_OVERLAPS:
                        return found
        return found

    all_overlaps = overlaps(old_ranges, "old") + overlaps(new_ranges, "new")
    summary = {
        "schema": SCHEMA,
        "count": sum(by_kind.values()),
        "total_bytes": total,
        "by_kind": dict(sorted(by_kind.items())),
        "old_range": [min(item[0] for item in old_ranges), max(item[1] for item in old_ranges)] if old_ranges else None,
        "new_range": [min(item[0] for item in new_ranges), max(item[1] for item in new_ranges)] if new_ranges else None,
        "overlaps": all_overlaps[:MAX_OVERLAPS],
        "notes": [LIMITATION],
    }
    return summary


# ELF structural parsing ----------------------------------------------------


def _elf_layout(data: bytes) -> dict[str, Any] | None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    elf_class, encoding = data[4], data[5]
    if elf_class not in ELF_CLASS or encoding not in (1, 2):
        return None
    bits = ELF_CLASS[elf_class]
    endian = "<" if encoding == 1 else ">"
    if len(data) < (64 if bits == 64 else 52):
        return None
    if bits == 64:
        phoff, shoff = _uint(data, 32, 8, endian), _uint(data, 40, 8, endian)
        phentsize, phnum = _uint(data, 54, 2, endian), _uint(data, 56, 2, endian)
        shentsize, shnum, shstrndx = (_uint(data, 58, 2, endian),
                                      _uint(data, 60, 2, endian), _uint(data, 62, 2, endian))
    else:
        phoff, shoff = _uint(data, 28, 4, endian), _uint(data, 32, 4, endian)
        phentsize, phnum = _uint(data, 42, 2, endian), _uint(data, 44, 2, endian)
        shentsize, shnum, shstrndx = (_uint(data, 46, 2, endian),
                                      _uint(data, 48, 2, endian), _uint(data, 50, 2, endian))
    if None in (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx):
        return None
    return {
        "bits": bits, "endian": endian,
        "e_type": _uint(data, 16, 2, endian), "e_machine": _uint(data, 18, 2, endian),
        "phoff": phoff, "shoff": shoff, "phentsize": phentsize, "phnum": phnum,
        "shentsize": shentsize, "shnum": shnum, "shstrndx": shstrndx,
    }


def _elf_sections(data: bytes, layout: Mapping[str, Any]) -> list[dict[str, Any]]:
    shoff = layout["shoff"]
    shentsize = layout["shentsize"]
    minimum = 64 if layout["bits"] == 64 else 40
    if not shoff or shentsize < minimum:
        return []
    endian = layout["endian"]
    raw: list[dict[str, Any]] = []
    for base in _bounded_offsets(shoff, MAX_SECTIONS, shentsize, len(data)):
        if base + minimum > len(data):
            break
        if layout["bits"] == 64:
            fields = {
                "name": _uint(data, base, 4, endian), "type": _uint(data, base + 4, 4, endian),
                "flags": _uint(data, base + 8, 8, endian), "address": _uint(data, base + 16, 8, endian),
                "offset": _uint(data, base + 24, 8, endian), "size": _uint(data, base + 32, 8, endian),
                "link": _uint(data, base + 40, 4, endian), "info": _uint(data, base + 44, 4, endian),
                "entsize": _uint(data, base + 56, 8, endian),
            }
        else:
            fields = {
                "name": _uint(data, base, 4, endian), "type": _uint(data, base + 4, 4, endian),
                "flags": _uint(data, base + 8, 4, endian), "address": _uint(data, base + 12, 4, endian),
                "offset": _uint(data, base + 16, 4, endian), "size": _uint(data, base + 20, 4, endian),
                "link": _uint(data, base + 24, 4, endian), "info": _uint(data, base + 28, 4, endian),
                "entsize": _uint(data, base + 36, 4, endian),
            }
        if None in fields.values():
            break
        fields["index"] = len(raw)
        raw.append(fields)
    if not raw:
        return []
    limit = layout["shnum"] or raw[0]["size"] or len(raw)
    raw = raw[: min(limit, MAX_SECTIONS)]
    strndx = layout["shstrndx"]
    if strndx == 0xFFFF:
        strndx = raw[0]["link"]
    names = b""
    if 0 < strndx < len(raw):
        names = _slice(data, raw[strndx]["offset"], raw[strndx]["size"])
    for section in raw:
        section["name"] = _cstring(names, section["name"], 128)
        section["type_name"] = _SECTION_TYPES.get(section["type"], "")
    return raw


def _slice(data: bytes, offset: int | None, size: int | None) -> bytes:
    if offset is None or size is None or offset < 0 or size < 0 or offset >= len(data):
        return b""
    return data[offset : offset + min(size, len(data) - offset)]


def _elf_segments(data: bytes, layout: Mapping[str, Any]) -> list[dict[str, Any]]:
    phoff = layout["phoff"]
    phentsize = layout["phentsize"]
    minimum = 56 if layout["bits"] == 64 else 32
    if not phoff or phentsize < minimum:
        return []
    endian = layout["endian"]
    segments: list[dict[str, Any]] = []
    for base in _bounded_offsets(phoff, MAX_SEGMENTS, phentsize, len(data)):
        if base + minimum > len(data):
            break
        kind = _uint(data, base, 4, endian)
        if layout["bits"] == 64:
            fields = {
                "type": kind, "flags": _uint(data, base + 4, 4, endian),
                "offset": _uint(data, base + 8, 8, endian), "vaddr": _uint(data, base + 16, 8, endian),
                "filesz": _uint(data, base + 32, 8, endian), "memsz": _uint(data, base + 40, 8, endian),
                "align": _uint(data, base + 48, 8, endian),
            }
        else:
            fields = {
                "type": kind, "offset": _uint(data, base + 4, 4, endian),
                "vaddr": _uint(data, base + 8, 4, endian), "filesz": _uint(data, base + 16, 4, endian),
                "memsz": _uint(data, base + 20, 4, endian), "flags": _uint(data, base + 24, 4, endian),
                "align": _uint(data, base + 28, 4, endian),
            }
        if None in fields.values():
            break
        fields["index"] = len(segments)
        fields["type_name"] = _PROGRAM_TYPES.get(kind, "")
        segments.append(fields)
        if len(segments) >= min(layout["phnum"] or MAX_SEGMENTS, MAX_SEGMENTS):
            break
    return segments


def _symbols(data: bytes, layout: Mapping[str, Any], section: Mapping[str, Any],
             sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    link = section["link"]
    strings = _slice(data, sections[link]["offset"], sections[link]["size"]) if 0 <= link < len(sections) else b""
    entry_size = section["entsize"] or (24 if layout["bits"] == 64 else 16)
    minimum = 24 if layout["bits"] == 64 else 16
    if entry_size < minimum:
        return []
    result: list[dict[str, Any]] = []
    for base in _bounded_offsets(section["offset"], min(section["size"] // entry_size, MAX_SYMBOLS),
                                 entry_size, len(data)):
        if layout["bits"] == 64:
            name_offset = _uint(data, base, 4, layout["endian"])
            info = _uint(data, base + 4, 1, layout["endian"])
            other = _uint(data, base + 5, 1, layout["endian"])
            shndx = _uint(data, base + 6, 2, layout["endian"])
            value = _uint(data, base + 8, 8, layout["endian"])
            size = _uint(data, base + 16, 8, layout["endian"])
        else:
            name_offset = _uint(data, base, 4, layout["endian"])
            value = _uint(data, base + 4, 4, layout["endian"])
            size = _uint(data, base + 8, 4, layout["endian"])
            info = _uint(data, base + 12, 1, layout["endian"])
            other = _uint(data, base + 13, 1, layout["endian"])
            shndx = _uint(data, base + 14, 2, layout["endian"])
        if None in (name_offset, info, other, shndx, value, size):
            break
        binding, symbol_type = info >> 4, info & 0xF
        result.append(
            {
                "name": _cstring(strings, name_offset, 200),
                "binding": {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(binding, str(binding)),
                "type": {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE"}.get(symbol_type, str(symbol_type)),
                "visibility": {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}.get(other & 3, "DEFAULT"),
                "shndx": shndx,
                "defined": shndx not in (0, 0xFFF1, 0xFFF2),
                "value": value,
                "size": size,
            }
        )
        if len(result) >= MAX_SYMBOLS:
            break
    return result


def _symbol_map(data: bytes, layout: Mapping[str, Any], sections: list[dict[str, Any]]) -> dict[tuple[int, int], str]:
    symbols: dict[tuple[int, int], str] = {}
    for section in sections:
        if section["type"] in (2, 11):
            for index, item in enumerate(_symbols(data, layout, section, sections)):
                if item["name"]:
                    symbols[(section["index"], index)] = item["name"]
    return symbols


def _notes(data: bytes, offset: int | None, size: int | None, endian: str) -> list[dict[str, Any]]:
    block = _slice(data, offset, size)
    notes: list[dict[str, Any]] = []
    cursor = 0
    while cursor + 12 <= len(block) and len(notes) < MAX_NOTES:
        namesz, descsz, kind = struct.unpack_from(endian + "III", block, cursor)
        cursor += 12
        if namesz > 256 or descsz > 4096:
            notes.append({"name": "", "type": kind, "issue": "note size out of bounds"})
            break
        note_offset = (offset or 0) + cursor - 12
        name_start, desc_start = cursor, cursor + ((namesz + 3) // 4) * 4
        desc_end = desc_start + ((descsz + 3) // 4) * 4
        if desc_end > len(block):
            notes.append({"name": "", "type": kind, "issue": "truncated note"})
            break
        name = block[name_start : name_start + namesz].rstrip(b"\x00").decode("utf-8", errors="replace")
        desc = block[desc_start : desc_start + descsz]
        note: dict[str, Any] = {
            "name": name[:80],
            "type": kind,
            "type_name": _NOTE_TYPES.get(name, {}).get(kind, ""),
            "descriptor_hex": desc[:64].hex(),
            "descriptor_preview": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in desc[:48]),
            "offset": note_offset,
        }
        if name == "GNU" and kind == 3 and desc:
            note["build_id"] = desc.hex()
        notes.append(note)
        # Preserve the original cursor so the aligned descriptor is not read twice.
        cursor = desc_end
    return notes


def _dynamic_entries(data: bytes, layout: Mapping[str, Any], sections: list[dict[str, Any]],
                     segments: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bytes]:
    strings = b""
    for section in sections:
        if section["name"] in (".dynstr", ".strtab") or section["type"] == 3:
            strings = _slice(data, section["offset"], section["size"])
            break
    # DT_STRTAB is a virtual address; only a section table can map it. When
    # no section table is available the names stay unresolved instead of
    # being guessed from raw offsets.
    locations: list[tuple[int, int]] = []
    for segment in segments:
        if segment["type"] == PT_DYNAMIC:
            locations.append((segment["offset"], segment["filesz"]))
    for section in sections:
        if section["type"] == 6:
            locations.append((section["offset"], section["size"]))
    entry_size = 16 if layout["bits"] == 64 else 8
    entries: list[dict[str, Any]] = []
    seen: set[int] = set()
    for offset, size in locations:
        if offset in seen:
            continue
        seen.add(offset)
        for base in _bounded_offsets(offset, min(size // entry_size, MAX_DYNAMIC), entry_size, len(data)):
            tag = _uint(data, base, 4, layout["endian"])
            value = _uint(data, base + (8 if layout["bits"] == 64 else 4),
                          8 if layout["bits"] == 64 else 4, layout["endian"])
            if tag is None or value is None or tag == 0:
                break
            entries.append(
                {
                    "tag": tag,
                    "tag_name": _DYNAMIC_TAGS.get(tag, ""),
                    "value": value,
                    "value_hex": _hex(value),
                    "string": _cstring(strings, value, 200) if tag in (1, 14, 15, 29) and strings else None,
                }
            )
            if len(entries) >= MAX_DYNAMIC:
                break
    return entries, strings


def elf_relocations(data: Any) -> dict[str, Any]:
    """G-0761 — list ELF relocation entries and resolve symbol names when present."""
    data = _raw(data)
    layout = _elf_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "elf", "count": 0, "relocations": [], "notes": ["not an ELF file"]}
    sections = _elf_sections(data, layout)
    symbols = _symbol_map(data, layout, sections)
    relocations: list[dict[str, Any]] = []
    for section in sections:
        if section["type"] not in (4, 9):
            continue
        is_rela = section["type"] == 4
        entry_size = section["entsize"] or ((24 if layout["bits"] == 64 else 12) if is_rela else (16 if layout["bits"] == 64 else 8))
        minimum = (24 if layout["bits"] == 64 else 12) if is_rela else (16 if layout["bits"] == 64 else 8)
        if entry_size < minimum:
            continue
        endian = layout["endian"]
        for base in _bounded_offsets(section["offset"], min(section["size"] // entry_size, MAX_RELOCATIONS),
                                     entry_size, len(data)):
            r_offset = _uint(data, base, 8 if layout["bits"] == 64 else 4, endian)
            r_info = _uint(data, base + (8 if layout["bits"] == 64 else 4),
                           8 if layout["bits"] == 64 else 4, endian)
            if r_offset is None or r_info is None:
                break
            if layout["bits"] == 64:
                symbol_index, reloc_type = r_info >> 32, r_info & 0xFFFFFFFF
                addend = _uint(data, base + 16, 8, endian) if is_rela else None
            else:
                symbol_index, reloc_type = r_info >> 8, r_info & 0xFF
                addend = _uint(data, base + 8, 4, endian) if is_rela else None
            relocations.append(
                {
                    "section": section["name"],
                    "offset": r_offset,
                    "offset_hex": _hex(r_offset),
                    "type": reloc_type,
                    "symbol_index": symbol_index,
                    "symbol": symbols.get((section["link"], symbol_index)),
                    "addend": addend,
                    "style": "RELA" if is_rela else "REL",
                }
            )
            if len(relocations) >= MAX_RELOCATIONS:
                break
        if len(relocations) >= MAX_RELOCATIONS:
            break
    return {"schema": SCHEMA, "format": "elf", "bits": layout["bits"],
            "count": len(relocations), "relocations": relocations, "notes": [LIMITATION]}


def elf_security_sections(data: Any) -> dict[str, Any]:
    """G-0762 — in-depth view of GNU_STACK, GNU_RELRO and GNU_PROPERTY data."""
    data = _raw(data)
    layout = _elf_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "elf", "notes": ["not an ELF file"],
                "stack": None, "relro": None, "property": None}
    segments = _elf_segments(data, layout)
    sections = _elf_sections(data, layout)
    dynamic, _ = _dynamic_entries(data, layout, sections, segments)
    # DT_BIND_NOW (24) requests binding now outright; DT_FLAGS (30) only when
    # DF_BIND_NOW (bit 8) is set and DT_FLAGS_1 (0x6FFFFFFB) only when DF_1_NOW
    # (bit 1) is set. The mere presence of DT_FLAGS must not claim BIND_NOW.
    flags_now = any(item["tag"] == 24 or (item["tag"] == 30 and item["value"] & 8)
                    or (item["tag"] == 0x6FFFFFFB and item["value"] & 1)
                    for item in dynamic)

    stacks = [seg for seg in segments if seg["type"] == PT_GNU_STACK]
    stack = None
    if stacks:
        seg = stacks[0]
        stack = {
            "present": True,
            "header_count": len(stacks),
            "flags": seg["flags"] or 0,
            "readable": bool((seg["flags"] or 0) & 4),
            "writable": bool((seg["flags"] or 0) & 2),
            "executable": bool((seg["flags"] or 0) & 1),
            "memsz": seg["memsz"],
        }
    else:
        stack = {"present": False, "header_count": 0, "flags": None,
                 "readable": None, "writable": None, "executable": None, "memsz": None}

    relro_segments = [seg for seg in segments if seg["type"] == PT_GNU_RELRO]
    relro = {
        "present": bool(relro_segments),
        "header_count": len(relro_segments),
        "binding_now_requested": flags_now,
        "ranges": [
            {"vaddr": seg["vaddr"], "memsz": seg["memsz"], "file_offset": seg["offset"], "filesz": seg["filesz"]}
            for seg in relro_segments
        ],
    }

    property_segments = [seg for seg in segments if seg["type"] == PT_GNU_PROPERTY]
    property_sections = [sec for sec in sections if sec["type"] == 0x6FFFFFF8 or sec["name"] in (".note.gnu.property",)]
    locations: list[tuple[int | None, int | None, str]] = [
        (seg["offset"], seg["filesz"], "segment") for seg in property_segments
    ] + [(sec["offset"], sec["size"], "section") for sec in property_sections]
    property_notes: list[dict[str, Any]] = []
    seen: set[tuple[int | None, int | None]] = set()
    features: dict[str, bool | None] = {}
    for offset, size, origin in locations:
        key = (offset, size)
        if key in seen:
            continue
        seen.add(key)
        for note in _notes(data, offset, size, layout["endian"]):
            note = dict(note)
            note["origin"] = origin
            note["property_type"] = _PROPERTY_TYPES.get(note["type"], "")
            if note.get("descriptor_hex"):
                raw = bytes.fromhex(note["descriptor_hex"])
                if len(raw) >= 4 and note["type"] in (0xC0000000, 0xC0000002, 0x40000000, 0x40000001):
                    byteorder = "little" if layout["endian"] == "<" else "big"
                    mask = int.from_bytes(raw[:4], byteorder)
                    table = (_X86_PROPERTY_FEATURES if note["type"] == 0xC0000002
                             else _AARCH64_PROPERTY_FEATURES if note["type"] == 0xC0000000 else {})
                    note["feature_mask"] = mask
                    note["features"] = [name for bit, name in table.items() if mask & bit]
                    for name in table.values():
                        features[name] = bool(mask & next(bit for bit, value in table.items() if value == name))
            property_notes.append(note)
            if len(property_notes) >= MAX_NOTES:
                break
    return {
        "schema": SCHEMA, "format": "elf", "bits": layout["bits"],
        "stack": stack, "relro": relro,
        "property": {"present": bool(locations), "segment_count": len(property_segments),
                     "section_count": len(property_sections), "notes": property_notes,
                     "features": features},
        "notes": [LIMITATION],
    }


def elf_dynamic(data: Any) -> dict[str, Any]:
    """G-0763 — read ELF dynamic entries and declared runtime dependencies."""
    data = _raw(data)
    layout = _elf_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "elf", "count": 0, "dependencies": [],
                "entries": [], "notes": ["not an ELF file"]}
    sections = _elf_sections(data, layout)
    segments = _elf_segments(data, layout)
    entries, strings = _dynamic_entries(data, layout, sections, segments)
    dependencies: list[str] = []
    soname, rpath, runpath = None, None, None
    flags, flags_1 = 0, 0
    for item in entries:
        if item["tag"] == 1 and item["string"] and item["string"] not in dependencies:
            dependencies.append(item["string"])
        elif item["tag"] == 14 and item["string"]:
            soname = soname or item["string"]
        elif item["tag"] == 15 and item["string"]:
            rpath = rpath or item["string"]
        elif item["tag"] == 29 and item["string"]:
            runpath = runpath or item["string"]
        elif item["tag"] == 30:
            flags |= item["value"]
        elif item["tag"] == 0x6FFFFFFB:
            flags_1 |= item["value"]
    notes: list[str] = [LIMITATION]
    if not entries:
        notes.append("no dynamic table found")
    if entries and not strings:
        notes.append("string table unavailable: names were not resolved")
    return {
        "schema": SCHEMA, "format": "elf", "bits": layout["bits"],
        "count": len(entries), "entries": entries, "dependencies": dependencies,
        "soname": soname, "rpath": rpath, "runpath": runpath,
        "flags": [name for bit, name in _DT_FLAGS.items() if flags & bit],
        "flags_1": [name for bit, name in _DT_FLAGS_1.items() if flags_1 & bit],
        "bind_now": bool(flags & 8 or flags_1 & 1 or any(item["tag"] == 24 for item in entries)),
        "notes": notes,
    }


def elf_segment_anomalies(data: Any) -> dict[str, Any]:
    """G-0764 — flag overlapping segments and unusual alignments in an ELF."""
    data = _raw(data)
    layout = _elf_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "elf", "count": 0, "anomalies": [],
                "notes": ["not an ELF file"]}
    segments = _elf_segments(data, layout)
    anomalies: list[dict[str, Any]] = []

    def add(kind: str, index: int, detail: str, severity: str = "warning",
            other: int | None = None) -> None:
        anomalies.append({"kind": kind, "severity": severity, "segment": index,
                          "other_segment": other, "detail": detail})

    for seg in segments:
        align = seg["align"] or 0
        if align not in (0, 1) and (align & (align - 1)):
            add("non_power_of_two_alignment", seg["index"], f"p_align={align}")
        elif align > 1 and seg["vaddr"] is not None and seg["offset"] is not None:
            if (seg["vaddr"] - seg["offset"]) % align:
                add("vaddr_offset_congruence", seg["index"],
                    f"p_vaddr={seg['vaddr']} and p_offset={seg['offset']} differ modulo {align}")
        if seg["filesz"] is not None and seg["memsz"] is not None and seg["filesz"] > seg["memsz"]:
            add("filesz_exceeds_memsz", seg["index"],
                f"p_filesz={seg['filesz']} > p_memsz={seg['memsz']}")
        if seg["type"] in (PT_LOAD, PT_DYNAMIC, PT_NOTE, PT_GNU_STACK, PT_GNU_RELRO):
            if seg["offset"] is not None and seg["filesz"] is not None and seg["offset"] + seg["filesz"] > len(data):
                add("segment_past_end_of_data", seg["index"],
                    f"range {seg['offset']}..{seg['offset'] + seg['filesz']} exceeds {len(data)} bytes")

    loads = [seg for seg in segments if seg["type"] == PT_LOAD]
    for pos, first in enumerate(loads):
        for second in loads[pos + 1 :]:
            for space, start_key, size_key in (("virtual", "vaddr", "memsz"), ("file", "offset", "filesz")):
                start_a, size_a = first[start_key], first[size_key]
                start_b, size_b = second[start_key], second[size_key]
                if None in (start_a, size_a, start_b, size_b) or not size_a or not size_b:
                    continue
                start, end = max(start_a, start_b), min(start_a + size_a, start_b + size_b)
                if start < end:
                    add(f"overlapping_{space}_load_segments", first["index"],
                        f"{space} overlap {start}..{end}", other=second["index"])
            if len(anomalies) >= MAX_OVERLAPS:
                break
        if len(anomalies) >= MAX_OVERLAPS:
            break
    return {"schema": SCHEMA, "format": "elf", "segment_count": len(segments),
            "count": len(anomalies), "anomalies": anomalies[:MAX_OVERLAPS],
            "notes": [LIMITATION]}


def elf_notes(data: Any) -> dict[str, Any]:
    """G-0765 — parse ELF note blocks and report build IDs without validating them."""
    data = _raw(data)
    layout = _elf_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "elf", "count": 0, "notes_found": [],
                "build_ids": [], "notes": ["not an ELF file"]}
    sections = _elf_sections(data, layout)
    segments = _elf_segments(data, layout)
    locations: list[tuple[int | None, int | None, str]] = [
        (sec["offset"], sec["size"], sec["name"] or "section") for sec in sections if sec["type"] == 7
    ] + [
        (seg["offset"], seg["filesz"], "program") for seg in segments if seg["type"] == PT_NOTE
    ]
    found: list[dict[str, Any]] = []
    seen: set[tuple[int | None, int | None]] = set()
    seen_notes: set[int] = set()
    for offset, size, origin in locations:
        key = (offset, size)
        if key in seen:
            continue
        seen.add(key)
        for note in _notes(data, offset, size, layout["endian"]):
            note_offset = note.get("offset")
            if note_offset in seen_notes:
                continue
            seen_notes.add(note_offset)
            item = dict(note)
            item["origin"] = origin
            found.append(item)
            if len(found) >= MAX_NOTES:
                break
        if len(found) >= MAX_NOTES:
            break
    build_ids = []
    for item in found:
        value = item.get("build_id")
        if value and value not in build_ids:
            build_ids.append(value)
    return {"schema": SCHEMA, "format": "elf", "count": len(found),
            "notes_found": found, "build_ids": build_ids, "notes": [LIMITATION]}


# PE structural parsing -----------------------------------------------------


def _pe_layout(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    pe_offset = _uint(data, 0x3C, 4, "<")
    if pe_offset is None or pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return None
    machine = _uint(data, pe_offset + 4, 2, "<")
    section_count = _uint(data, pe_offset + 6, 2, "<")
    optional_size = _uint(data, pe_offset + 20, 2, "<")
    optional = pe_offset + 24
    if None in (machine, section_count, optional_size) or optional + 96 > len(data):
        return None
    magic = _uint(data, optional, 2, "<")
    if magic not in (0x10B, 0x20B):
        return None
    bits = 32 if magic == 0x10B else 64
    count_offset = optional + (92 if bits == 32 else 108)
    directory_base = optional + (96 if bits == 32 else 112)
    directory_count = _uint(data, count_offset, 4, "<") or 0
    sections: list[dict[str, Any]] = []
    table = optional + optional_size
    for base in _bounded_offsets(table, min(section_count, MAX_SECTIONS), 40, len(data)):
        name = data[base : base + 8].rstrip(b"\x00").decode("utf-8", errors="replace")
        virtual_size = _uint(data, base + 8, 4, "<")
        virtual_address = _uint(data, base + 12, 4, "<")
        raw_size = _uint(data, base + 16, 4, "<")
        raw_pointer = _uint(data, base + 20, 4, "<")
        if None in (virtual_size, virtual_address, raw_size, raw_pointer):
            break
        sections.append({"name": name, "virtual_size": virtual_size,
                         "virtual_address": virtual_address, "raw_size": raw_size,
                         "raw_pointer": raw_pointer})
    return {
        "pe_offset": pe_offset, "machine": machine, "bits": bits, "optional": optional,
        "optional_size": optional_size, "directory_base": directory_base,
        "directory_count": directory_count, "sections": sections,
    }


def _pe_rva(data: bytes, layout: Mapping[str, Any], rva: int | None) -> int | None:
    if rva is None:
        return None
    for section in layout["sections"]:
        span = max(section["virtual_size"], section["raw_size"])
        if span and section["virtual_address"] <= rva < section["virtual_address"] + span:
            offset = section["raw_pointer"] + (rva - section["virtual_address"])
            return offset if offset < len(data) else None
    return None


def _directories(data: bytes, layout: Mapping[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    count = min(layout["directory_count"], MAX_DIRECTORIES)
    for index in range(count):
        base = layout["directory_base"] + index * 8
        rva = _uint(data, base, 4, "<")
        size = _uint(data, base + 4, 4, "<")
        if rva is None or size is None:
            break
        if index == 4:  # Security directory stores a file offset, not an RVA.
            offset = rva if rva < len(data) else None
        else:
            offset = _pe_rva(data, layout, rva) if rva else None
        result.append(
            {
                "index": index,
                "name": _DIRECTORY_NAMES[index] if index < len(_DIRECTORY_NAMES) else f"INDEX_{index}",
                "rva": rva,
                "size": size,
                "file_offset": offset,
                "declared": bool(rva or size),
                "within_file": bool(offset is not None and offset + size <= len(data)),
            }
        )
    return result


def pe_data_directories(data: Any) -> dict[str, Any]:
    """G-0766 — report every declared PE data directory, not just common ones."""
    data = _raw(data)
    layout = _pe_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "pe", "count": 0, "directories": [],
                "notes": ["not a PE file"]}
    directories = _directories(data, layout)
    notes = [LIMITATION]
    if layout["directory_count"] > MAX_DIRECTORIES:
        notes.append(f"only the first {MAX_DIRECTORIES} directories were read")
    undeclared = [item["name"] for item in directories if not item["declared"]]
    return {"schema": SCHEMA, "format": "pe", "bits": layout["bits"],
            "count": len(directories), "directories": directories,
            "undeclared": undeclared, "notes": notes}


def _pe_imports(data: bytes, layout: Mapping[str, Any]) -> list[dict[str, Any]]:
    entries = _directories(data, layout)
    if len(entries) < 2 or not entries[1]["declared"]:
        return []
    base = entries[1]["file_offset"]
    size = entries[1]["size"]
    if base is None:
        return []
    imports: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for descriptor in _bounded_offsets(base, min(size // 20, MAX_RECORDS), 20, len(data)):
        original = _uint(data, descriptor, 4, "<")
        name_rva = _uint(data, descriptor + 12, 4, "<")
        first_thunk = _uint(data, descriptor + 16, 4, "<")
        if None in (original, name_rva, first_thunk) or not (original or name_rva or first_thunk):
            break
        library = _cstring(data, _pe_rva(data, layout, name_rva), 200)
        thunk_rva = original or first_thunk
        thunk_offset = _pe_rva(data, layout, thunk_rva)
        width = 8 if layout["bits"] == 64 else 4
        if thunk_offset is not None:
            for position in range(MAX_SYMBOLS):
                value = _uint(data, thunk_offset + position * width, width, "<")
                if value is None or value == 0:
                    break
                if value & (1 << (width * 8 - 1)):
                    item = {"library": library, "name": "", "ordinal": value & 0xFFFF, "by_ordinal": True}
                else:
                    hint_offset = _pe_rva(data, layout, value)
                    name = _cstring(data, None if hint_offset is None else hint_offset + 2, 200) if hint_offset is not None else ""
                    item = {"library": library, "name": name, "ordinal": None, "by_ordinal": False}
                key = (item["library"], item["name"] or f"#{item['ordinal']}")
                if item["name"] or item["by_ordinal"]:
                    if key not in seen:
                        seen.add(key)
                        imports.append(item)
                if len(imports) >= MAX_SYMBOLS:
                    break
        if len(imports) >= MAX_SYMBOLS:
            break
    return imports


def _pe_exports(data: bytes, layout: Mapping[str, Any]) -> list[dict[str, Any]]:
    entries = _directories(data, layout)
    if not entries or not entries[0]["declared"]:
        return []
    base = entries[0]["file_offset"]
    if base is None or base + 40 > len(data):
        return []
    ordinal_base = _uint(data, base + 16, 4, "<")
    function_count = _uint(data, base + 20, 4, "<")
    name_count = _uint(data, base + 24, 4, "<")
    functions_rva = _uint(data, base + 28, 4, "<")
    names_rva = _uint(data, base + 32, 4, "<")
    ordinals_rva = _uint(data, base + 36, 4, "<")
    if None in (ordinal_base, function_count, name_count, functions_rva, names_rva, ordinals_rva):
        return []
    functions_offset = _pe_rva(data, layout, functions_rva)
    names_offset = _pe_rva(data, layout, names_rva)
    ordinals_offset = _pe_rva(data, layout, ordinals_rva)
    exports: list[dict[str, Any]] = []
    for index in range(min(name_count, MAX_SYMBOLS)):
        name_rva = _uint(data, (names_offset or 0) + index * 4, 4, "<") if names_offset is not None else None
        ordinal = _uint(data, (ordinals_offset or 0) + index * 2, 2, "<") if ordinals_offset is not None else None
        if name_rva is None or ordinal is None or ordinal >= function_count:
            continue
        function_rva = _uint(data, (functions_offset or 0) + ordinal * 4, 4, "<") if functions_offset is not None else None
        exports.append(
            {"name": _cstring(data, _pe_rva(data, layout, name_rva), 200),
             "ordinal": ordinal_base + ordinal,
             "function_rva": function_rva}
        )
    return [item for item in exports if item["name"]]


def index_symbols(data: Any) -> dict[str, Any]:
    """G-0759 — index exported and imported symbols of one executable.

    ``data`` may be ELF/PE bytes or an external report with ``exported``,
    ``imported``/``imports`` and ``libraries`` keys. Nothing is inferred from
    a missing table: an absent import directory simply yields an empty list.
    """
    notes = [LIMITATION]
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = _raw(data)
        elf = _elf_layout(raw)
        pe = _pe_layout(raw) if elf is None else None
        exported: list[dict[str, Any]] = []
        imported: list[dict[str, Any]] = []
        libraries: list[str] = []
        if elf is not None:
            sections = _elf_sections(raw, elf)
            for section in sections:
                if section["type"] not in (2, 11):
                    continue
                for symbol in _symbols(raw, elf, section, sections):
                    if not symbol["name"] or symbol["binding"] not in ("GLOBAL", "WEAK"):
                        continue
                    item = {"name": symbol["name"], "kind": symbol["type"],
                            "visibility": symbol["visibility"], "table": section["name"]}
                    (exported if symbol["defined"] else imported).append(item)
                    if len(exported) + len(imported) >= MAX_SYMBOLS:
                        break
            dependencies = elf_dynamic(raw)["dependencies"]
            libraries.extend(dependencies)
            fmt = "elf"
        elif pe is not None:
            for item in _pe_exports(raw, pe):
                exported.append({"name": item["name"], "kind": "FUNCTION", "ordinal": item["ordinal"]})
            imported = _pe_imports(raw, pe)
            libraries = sorted({item["library"] for item in imported if item["library"]})
            fmt = "pe"
        else:
            return {"schema": SCHEMA, "format": "unknown", "exported": [], "imported": [],
                    "libraries": [], "counts": {}, "notes": ["unrecognized binary format"]}
    else:
        report = data
        if isinstance(report, str):
            try:
                report = json.loads(report)
            except (ValueError, TypeError):
                report = {}
        report = _as_mapping(report)
        exported = [_as_mapping(item) for item in _as_public_list(report, "exported")]
        supplied = report.get("imported", report.get("imports", []))
        imported = [_as_mapping(item) for item in supplied] if isinstance(supplied, (list, tuple)) else []
        libraries = [value for value in report.get("libraries", []) if isinstance(value, str)]
        fmt = _text(report.get("format")) or "external"
    exported = exported[:MAX_SYMBOLS]
    imported = imported[:MAX_SYMBOLS]
    return {
        "schema": SCHEMA, "format": fmt,
        "exported": exported, "imported": imported,
        "libraries": sorted(set(libraries)),
        "counts": {"exported": len(exported), "imported": len(imported), "libraries": len(set(libraries))},
        "notes": notes,
    }


def _import_view(source: Any) -> dict[str, set[str]]:
    index = index_symbols(source)
    result: dict[str, set[str]] = defaultdict(set)
    for item in index["imported"]:
        library = _text(_first(item, ("library", "dll", "module"))) or "<unspecified>"
        name = _text(item.get("name")) or (f"ordinal:{item['ordinal']}" if item.get("ordinal") is not None else "")
        if name:
            result[library].add(name)
    for library in index["libraries"]:
        result.setdefault(library, set())
    return dict(result)


def compare_import_tables(old: Any, new: Any) -> dict[str, Any]:
    """G-0760 — compare imported libraries and symbols between two builds."""
    before, after = _import_view(old), _import_view(new)
    old_libraries, new_libraries = set(before), set(after)
    added: dict[str, list[str]] = {}
    removed: dict[str, list[str]] = {}
    for library in sorted(old_libraries | new_libraries):
        gained = sorted(after.get(library, set()) - before.get(library, set()))
        lost = sorted(before.get(library, set()) - after.get(library, set()))
        if gained:
            added[library] = gained
        if lost:
            removed[library] = lost
    return {
        "schema": SCHEMA,
        "libraries_added": sorted(new_libraries - old_libraries),
        "libraries_removed": sorted(old_libraries - new_libraries),
        "libraries_common": sorted(new_libraries & old_libraries),
        "symbols_added": added,
        "symbols_removed": removed,
        "counts": {"added": sum(len(value) for value in added.values()),
                   "removed": sum(len(value) for value in removed.values())},
        "notes": [LIMITATION],
    }


# Authenticode (G-0767) -----------------------------------------------------


def _der_oids(blob: bytes) -> tuple[list[str], int]:
    """Walk definite-length DER nodes and collect OIDs (no trust decisions)."""
    oids: list[str] = []
    nodes = 0

    def decode_length(cursor: int) -> tuple[int | None, int]:
        if cursor >= len(blob):
            return None, cursor
        first = blob[cursor]
        cursor += 1
        if first < 0x80:
            return first, cursor
        count = first & 0x7F
        if not count or count > 4 or cursor + count > len(blob):
            return None, cursor
        return int.from_bytes(blob[cursor : cursor + count], "big"), cursor + count

    def walk(cursor: int, end: int, depth: int) -> None:
        nonlocal nodes
        while cursor + 2 <= end and depth <= 12 and nodes < MAX_DER_NODES and len(oids) < 64:
            nodes += 1
            tag = blob[cursor]
            length, cursor = decode_length(cursor + 1)
            if length is None or length < 0 or cursor + length > end:
                return
            if tag == 0x06 and 0 < length <= 32:
                value = blob[cursor : cursor + length]
                dotted = [str(value[0] // 40), str(value[0] % 40)]
                number = 0
                for byte in value[1:]:
                    number = (number << 7) | (byte & 0x7F)
                    if not byte & 0x80:
                        dotted.append(str(number))
                        number = 0
                oid = ".".join(dotted)
                if number:
                    oid += f".{number}"
                if oid not in oids:
                    oids.append(oid)
            if tag & 0x20:
                walk(cursor, cursor + length, depth + 1)
            cursor += length

    walk(0, len(blob), 0)
    return oids, nodes


def pe_authenticode(data: Any, catalog: Any = None) -> dict[str, Any]:
    """G-0767 — separate an embedded Authenticode signature from a catalog.

    The SECURITY data directory is read as a chain of WIN_CERTIFICATE
    entries. PKCS#7 blobs are structurally inspected (DER OIDs only); no
    signature, timestamp or certificate chain is validated. A catalog
    signature is *not* inside the PE: when the analyst supplies ``catalog``
    metadata it is reported separately and never merged with embedded bytes.
    """
    data = _raw(data)
    layout = _pe_layout(data)
    if layout is None:
        return {"schema": SCHEMA, "format": "pe", "signature_location": "unknown",
                "count": 0, "certificates": [], "embedded": [], "catalog": None,
                "notes": ["not a PE file"]}
    entries = _directories(data, layout)
    security = entries[4] if len(entries) > 4 else None
    certificates: list[dict[str, Any]] = []
    notes = [LIMITATION]
    if security and security["declared"]:
        offset = security["rva"]  # SECURITY stores a file offset.
        end = min(offset + security["size"], len(data), offset + MAX_RECORDS * 8)
        cursor = offset
        while cursor + 8 <= end and len(certificates) < MAX_CERTIFICATES:
            length = _uint(data, cursor, 4, "<")
            revision = _uint(data, cursor + 4, 2, "<")
            cert_type = _uint(data, cursor + 6, 2, "<")
            if length is None or length < 8 or cursor + length > end:
                notes.append("certificate table truncated or invalid at file offset "
                             f"{cursor}; parsing stopped")
                break
            blob = data[cursor + 8 : cursor + length]
            item: dict[str, Any] = {
                "file_offset": cursor,
                "length": length,
                "revision": revision,
                "certificate_type": cert_type,
                "type_name": _CERTIFICATE_TYPES.get(cert_type, "UNKNOWN"),
                "embedded": True,
                "header_hex": data[cursor : cursor + 8].hex(),
            }
            if cert_type == 0x0002 and blob:
                oids, nodes = _der_oids(blob)
                item["pkcs7"] = {
                    "signed_data": "1.2.840.113549.1.7.2" in oids,
                    "oids": [_DER_OIDS.get(oid, oid) for oid in oids],
                    "der_nodes": nodes,
                    "verified": False,
                }
            certificates.append(item)
            cursor += max(length, 8)
            # WIN_CERTIFICATE entries are aligned to 8 bytes in the file.
            cursor += (-cursor) % 8
    else:
        notes.append("no embedded signature table declared in the SECURITY directory")

    embedded = any(item["certificate_type"] == 0x0002 for item in certificates)
    catalog_view = _as_mapping(catalog)
    if isinstance(catalog, (bytes, bytearray, memoryview)):
        catalog_bytes = _raw(catalog)
        catalog_view = {"embedded_in_pe": False, "bytes": len(catalog_bytes),
                        "digest_sha256": hashlib.sha256(catalog_bytes).hexdigest()}
    elif isinstance(catalog, str):
        catalog_view = {"embedded_in_pe": False, "reference": _text(catalog)[:MAX_TEXT]}
    catalog_result = None
    if catalog_view:
        catalog_result = {
            "embedded_in_pe": False,
            "reference": _text(_first(catalog_view, ("reference", "path", "catalog", "name")))[:MAX_TEXT],
            "digest_sha256": _text(catalog_view.get("digest_sha256"))[:128].lower(),
            "length": _size(catalog_view.get("bytes", catalog_view.get("size"))),
        }
        notes.append("catalog metadata was supplied separately; it is not part of the PE and was not verified")
    if embedded and catalog_result:
        location = "embedded_and_catalog_reference"
    elif embedded:
        location = "embedded"
    elif catalog_result:
        location = "catalog_reference"
    else:
        location = "no_embedded_signature"
    return {
        "schema": SCHEMA, "format": "pe", "signature_location": location,
        "embedded": certificates, "certificates": certificates,
        "catalog": catalog_result, "count": len(certificates),
        "notes": notes,
    }


# --- w3-16b definitions (renamed collisions use __w3_16b) ---

SCHEMA__w3_16b = "garbage-reverse-static/1"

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


def _cstring__w3_16b(data: bytes, offset: int, limit: int = 4096) -> str:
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


def _pe_layout__w3_16b(data: bytes) -> dict[str, Any]:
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
            name = _cstring__w3_16b(data, name_offset + 2)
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
                dll = _cstring__w3_16b(data, name_offset)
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
    layout = _pe_layout__w3_16b(data)
    descriptors, errors = _pe_import_descriptors(data, layout)
    if layout.get("error"):
        errors.insert(0, layout["error"])
    parsed = _import_sets(descriptors)
    return {
        "schema": SCHEMA__w3_16b,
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
    result: dict[str, Any] = {"schema": SCHEMA__w3_16b, "errors": []}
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
    layout = _pe_layout__w3_16b(data)
    rva, size = _directory(layout, 4)
    result: dict[str, Any] = {
        "schema": SCHEMA__w3_16b,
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
    layout = _pe_layout__w3_16b(data)
    rva, size = _directory(layout, 13)
    result: dict[str, Any] = {
        "schema": SCHEMA__w3_16b,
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
                dll = _cstring__w3_16b(data, name_offset)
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
    layout = _pe_layout__w3_16b(data)
    rva, size = _directory(layout, 5)
    result: dict[str, Any] = {
        "schema": SCHEMA__w3_16b,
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
    layout = _pe_layout__w3_16b(data)
    rva, size = _directory(layout, 2)
    result: dict[str, Any] = {
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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
    layout = _pe_layout__w3_16b(data)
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
        "schema": SCHEMA__w3_16b,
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
    return _cstring__w3_16b(data, start, command["size"] - string_offset)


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
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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
        identity = _cstring__w3_16b(data, offset + ident_offset, min(512, max(1, length - ident_offset)))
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
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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
        value = _cstring__w3_16b(data, offset, 4096)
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
        "schema": SCHEMA__w3_16b,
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
        layout = _pe_layout__w3_16b(data)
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
        "schema": SCHEMA__w3_16b,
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
        "schema": SCHEMA__w3_16b,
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


# --- w3-16c definitions (renamed collisions use __w3_16c) ---

SCHEMA__w3_16c = "garbage-deep-static/1"

# Hard resource bounds. Inputs are held in memory by the caller; these caps
# keep a hostile header from turning a small buffer into a huge allocation.
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_ENTROPY_BYTES = 8 * 1024 * 1024
MAX_SECTIONS__w3_16c = 512
MAX_ENTRIES = 4096
MAX_REGIONS = 512
MAX_CONSTANT_POOL = 8192
MAX_NAME_CHARS = 300
MAX_CFB_SECTORS = 8192
MAX_MARKER_SCAN = 256 * 1024

_SECTION_NAMES = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}

_WASM_IMPORT_KINDS = {0: "function", 1: "table", 2: "memory", 3: "global", 4: "tag"}
_WASM_EXPORT_KINDS = {0: "function", 1: "table", 2: "memory", 3: "global"}

_JAVA_TAGS = {
    1: "Utf8",
    3: "Integer",
    4: "Float",
    5: "Long",
    6: "Double",
    7: "Class",
    8: "String",
    9: "Fieldref",
    10: "Methodref",
    11: "InterfaceMethodref",
    12: "NameAndType",
    15: "MethodHandle",
    16: "MethodType",
    17: "Dynamic",
    18: "InvokeDynamic",
    19: "Module",
    20: "Package",
}

_JAVA_ACCESS = {
    0x0001: "public",
    0x0002: "private",
    0x0004: "protected",
    0x0008: "static",
    0x0010: "final",
    0x0020: "synchronized",
    0x0040: "bridge",
    0x0080: "varargs",
    0x0100: "native",
    0x0400: "abstract",
    0x1000: "synthetic",
}

_PE_MACHINES = {
    0x014C: "x86",
    0x0166: "mips",
    0x01A2: "sh3",
    0x01C0: "arm",
    0x01C4: "arm",
    0x0200: "ia64",
    0x0266: "mips",
    0x0284: "alpha64",
    0x0366: "mips",
    0x0466: "mips",
    0x0EBC: "ebc",
    0x5032: "riscv",
    0x5064: "riscv64",
    0x5128: "riscv",
    0x6264: "loongarch64",
    0x8664: "x86-64",
    0x9041: "m32r",
    0xAA64: "aarch64",
    0xC0EE: "cee",
}

_ELF_MACHINES = {
    0x03: "x86",
    0x08: "mips",
    0x14: "ppc",
    0x15: "ppc64",
    0x16: "s390",
    0x28: "arm",
    0x3E: "x86-64",
    0x8C: "loongarch",
    0xB7: "aarch64",
    0xF3: "riscv",
}

_MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86-64",
    12: "arm",
    0x0100000C: "aarch64",
    8: "mips",
    0x01000008: "mips64",
    18: "ppc",
    0x01000012: "ppc64",
}

_MACHINE_ALIASES = {
    "x8664": "x86-64",
    "x64": "x86-64",
    "amd64": "x86-64",
    "x86": "x86",
    "i386": "x86",
    "i686": "x86",
    "ia32": "x86",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "armv7": "arm",
    "arm": "arm",
    "mips": "mips",
    "mips64": "mips64",
    "ppc": "ppc",
    "powerpc": "ppc",
    "ppc64": "ppc64",
    "powerpc64": "ppc64",
    "riscv": "riscv",
    "riscv32": "riscv",
    "riscv64": "riscv64",
    "s390": "s390",
    "ia64": "ia64",
    "loongarch": "loongarch",
    "loongarch64": "loongarch64",
    "dalvik": "dalvik",
    "jvm": "jvm",
    "wasm": "wasm",
}

_DEFAULT_BITS = {
    "x86-64": 64,
    "x86": 32,
    "aarch64": 64,
    "arm": 32,
    "mips": 32,
    "mips64": 64,
    "ppc": 32,
    "ppc64": 64,
    "riscv": 32,
    "riscv64": 64,
    "s390": 64,
    "ia64": 64,
    "loongarch": 32,
    "loongarch64": 64,
    "dalvik": None,
    "jvm": None,
    "wasm": 32,
}

_COMPILER_MARKERS = (
    ("gcc", b"GCC:"),
    ("clang", b"clang version"),
    ("msvc", b"MSVC"),
    ("mingw", b"MinGW"),
    ("rich-header", b"Rich"),
    ("go", b"go1."),
    ("rustc", b"rustc"),
    ("delphi", b"Embarcadero"),
)

# Minimal ECMA-335 table schema used to walk to the tables we report. Column
# kinds: fixed integers, heap indexes and table/coded indexes. Unknown tables
# are reported as an issue and never guessed.
_CI = {
    "TypeDefOrRef": (0x02, 0x01, 0x1B),
    "HasConstant": (0x04, 0x08, 0x17),
    "HasCustomAttribute": (
        0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11,
        0x1A, 0x1B, 0x20, 0x23, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C,
    ),
    "HasFieldMarshal": (0x04, 0x08),
    "HasDeclSecurity": (0x02, 0x06, 0x20),
    "MemberRefParent": (0x02, 0x01, 0x1A, 0x06, 0x1B),
    "HasSemantics": (0x14, 0x17),
    "MethodDefOrRef": (0x06, 0x0A),
    "MemberForwarded": (0x04, 0x06),
    "Implementation": (0x26, 0x23, 0x27),
    "CustomAttributeType": (0x06, 0x0A),
    "ResolutionScope": (0x00, 0x1A, 0x23, 0x01),
    "TypeOrMethodDef": (0x02, 0x06),
}

_TABLE_COLUMNS: dict[int, tuple[str, ...]] = {
    0x00: ("u2", "str", "guid", "guid", "guid"),
    0x01: ("c:ResolutionScope", "str", "str"),
    0x02: ("u4", "str", "str", "c:TypeDefOrRef", "t:04", "t:06"),
    0x03: ("t:04",),
    0x04: ("u2", "str", "blob"),
    0x05: ("t:06",),
    0x06: ("u4", "u2", "u2", "str", "blob", "t:08"),
    0x07: ("t:08",),
    0x08: ("u2", "u2", "str"),
    0x09: ("t:02", "c:TypeDefOrRef"),
    0x0A: ("c:MemberRefParent", "str", "blob"),
    0x0B: ("u2", "c:HasConstant", "blob"),
    0x0C: ("c:HasCustomAttribute", "c:CustomAttributeType", "blob"),
    0x0D: ("c:HasFieldMarshal", "blob"),
    0x0E: ("u2", "c:HasDeclSecurity", "blob"),
    0x0F: ("u2", "u4", "t:02"),
    0x10: ("u4", "t:04"),
    0x11: ("blob",),
    0x12: ("t:02", "t:14"),
    0x13: ("t:14",),
    0x14: ("u2", "str", "c:TypeDefOrRef"),
    0x15: ("t:02", "t:17"),
    0x16: ("t:17",),
    0x17: ("u2", "str", "blob"),
    0x18: ("u2", "t:06", "c:HasSemantics"),
    0x19: ("t:02", "c:MethodDefOrRef", "c:MethodDefOrRef"),
    0x1A: ("str",),
    0x1B: ("blob",),
    0x1C: ("u2", "c:MemberForwarded", "str", "t:1A"),
    0x1D: ("u4", "t:04"),
    0x1E: ("u4", "u4"),
    0x1F: ("u4",),
    0x20: ("u4", "u2", "u2", "u2", "u2", "u4", "blob", "str", "str"),
    0x21: ("u4",),
    0x22: ("u4", "u4", "u4"),
    0x23: ("u2", "u2", "u2", "u2", "u4", "blob", "str", "str", "blob"),
    0x24: ("u4", "t:23"),
    0x25: ("u4", "u4", "u4", "t:23"),
    0x26: ("u4", "str", "blob"),
    0x27: ("u4", "u4", "str", "str", "c:Implementation"),
    0x28: ("u4", "u4", "str", "c:Implementation"),
    0x29: ("t:02", "t:02"),
    0x2A: ("u2", "u2", "c:TypeOrMethodDef", "str"),
    0x2B: ("c:MethodDefOrRef", "blob"),
    0x2C: ("t:2A", "c:TypeDefOrRef"),
}

_MSI_TABLES = frozenset(
    {
        "property", "feature", "featurecomponents", "component", "directory",
        "file", "registry", "customaction", "binary", "icon", "media",
        "upgrade", "launchcondition", "install executesequence", "installexecutesequence",
        "installuisequence", "admin executesequence", "adminexecutesequence",
        "advertiseexecutesequence", "issuecode", "class", "extension", "verb",
        "mime", "progid", "environment", "inifile", "removefile", "reserve cost",
        "selfreg", "servicecontrol", "serviceconfig", "shortcut", "typelib",
        "duplicatefile", "move files", "odbcatasource", "odbcdriver", "odbctranslator",
        "appid", "bindimage", "createfolder", "ddf", "dialog", "eventmapping",
        "listbox", "listview", "lockpermissions", "radio button", "textstyle",
        "uicontrol", "validation", "error", "_summaryinformation",
    }
)

_SUMMARY_NAMES = {
    2: "title", 3: "subject", 4: "author", 5: "keywords", 6: "comments",
    7: "template", 8: "last_author", 9: "revision", 11: "created",
    12: "last_saved", 13: "page_count", 14: "word_count", 15: "char_count",
    16: "application", 18: "codepage",
}


class _Truncated__w3_16c(ValueError):
    """Internal signal that a declared structure extends past the buffer."""


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def _as_bytes(value: Any, label: str = "data") -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{label} must be bytes-like")
    data = bytes(value)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"{label} exceeds {MAX_INPUT_BYTES} bytes")
    return data


def _text__w3_16c(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _int__w3_16c(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        candidate = value.strip()
        if not candidate:
            return None
        try:
            return int(candidate, 16) if candidate.lower().startswith("0x") else int(candidate, 10)
        except ValueError:
            return None
    return None


def _size__w3_16c(value: Any) -> int | None:
    number = _int__w3_16c(value)
    return number if number is not None and number >= 0 else None


def _first__w3_16c(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value is not None and value != "":
            return value
    return None


def _slug(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _text__w3_16c(value).lower())


def _clip(value: str, limit: int = MAX_NAME_CHARS) -> str:
    return value[:limit]


def _at(data: bytes, offset: int, length: int) -> bytes:
    if offset < 0 or length < 0 or offset + length > len(data):
        raise _Truncated__w3_16c(f"need {length} byte(s) at offset {offset}")
    return data[offset : offset + length]


def _u8__w3_16c(data: bytes, offset: int) -> int:
    return _at(data, offset, 1)[0]


def _u16__w3_16c(data: bytes, offset: int) -> int:
    return struct.unpack("<H", _at(data, offset, 2))[0]


def _u32__w3_16c(data: bytes, offset: int) -> int:
    return struct.unpack("<I", _at(data, offset, 4))[0]


def _u64__w3_16c(data: bytes, offset: int) -> int:
    return struct.unpack("<Q", _at(data, offset, 8))[0]


def _uleb__w3_16c(data: bytes, offset: int, *, max_bytes: int = 5) -> tuple[int, int]:
    value = 0
    shift = 0
    for index in range(max_bytes):
        if offset + index >= len(data):
            raise _Truncated__w3_16c("truncated LEB128")
        byte = data[offset + index]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset + index + 1
        shift += 7
    raise ValueError("LEB128 value is too large")


def _name(data: bytes, offset: int) -> tuple[str, int]:
    length, cursor = _uleb__w3_16c(data, offset)
    if length > MAX_NAME_CHARS * 4:
        raise ValueError("name length is too large")
    return _at(data, cursor, length).decode("utf-8", errors="replace"), cursor + length


def _hexdigest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _machine_name(value: Any) -> str:
    text = _text__w3_16c(value)
    slug = _slug(text)
    if slug in _MACHINE_ALIASES:
        return _MACHINE_ALIASES[slug]
    for alias, canonical in sorted(_MACHINE_ALIASES.items(), key=lambda pair: len(pair[0]), reverse=True):
        if alias and alias in slug:
            return canonical
    return _clip(text, 64) or "unknown"


def _sections(value: Any) -> list[dict[str, Any]]:
    """Normalize a supplied section table to ``{name, offset, size}``."""
    candidates: Any = value
    if isinstance(value, Mapping):
        for key in ("sections", "section_table", "structure"):
            nested = value.get(key)
            if nested is not None:
                candidates = nested
                break
    if isinstance(candidates, Mapping):
        candidates = candidates.get("sections", [])
    if not isinstance(candidates, (list, tuple)):
        return []
    result: list[dict[str, Any]] = []
    for item in candidates[:MAX_SECTIONS__w3_16c]:
        if not isinstance(item, Mapping):
            continue
        offset = _size__w3_16c(_first__w3_16c(item, ("offset", "file_offset", "raw_pointer", "raw_offset", "start")))
        size = _size__w3_16c(_first__w3_16c(item, ("size", "raw_size", "length")))
        if offset is None or size is None:
            continue
        result.append(
            {
                "name": _clip(_text__w3_16c(_first__w3_16c(item, ("name", "section", "section_name")))),
                "offset": offset,
                "size": size,
                "address": _size__w3_16c(_first__w3_16c(item, ("address", "virtual_address", "virtualAddress", "vma"))),
            }
        )
    return sorted(result, key=lambda section: section["offset"])


def _section_at(sections: Sequence[Mapping[str, Any]], offset: int) -> dict[str, Any] | None:
    for section in sections:
        if section["offset"] <= offset < section["offset"] + section["size"]:
            return dict(section)
    return None


def _pe_info(data: bytes) -> dict[str, Any] | None:
    """Read the PE header and section table without loading the image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    info: dict[str, Any] = {
        "machine": "",
        "bits": None,
        "endian": "little",
        "timestamp": None,
        "size_of_headers": None,
        "characteristics": None,
        "sections": [],
        "data_directories": [],
        "issues": [],
    }
    try:
        pe = _u32__w3_16c(data, 0x3C)
        if _at(data, pe, 4) != b"PE\0\0":
            info["issues"].append("missing PE signature")
            return info
        coff = pe + 4
        machine = _u16__w3_16c(data, coff)
        info["machine"] = _PE_MACHINES.get(machine, f"0x{machine:04x}")
        info["timestamp"] = _u32__w3_16c(data, coff + 4)
        count = _u16__w3_16c(data, coff + 2)
        info["characteristics"] = _u16__w3_16c(data, coff + 18)
        optional_size = _u16__w3_16c(data, coff + 16)
        optional = coff + 20
        magic = _u16__w3_16c(data, optional)
        if magic == 0x10B:
            info["bits"] = 32
        elif magic == 0x20B:
            info["bits"] = 64
        info["size_of_headers"] = _u32__w3_16c(data, optional + 60)
        directories = 0
        directory_offset = optional + (96 if info["bits"] == 32 else 112)
        if info["bits"] in (32, 64):
            directories = min(_u32__w3_16c(data, optional + (92 if info["bits"] == 32 else 108)), 16)
        for index in range(directories):
            rva = _u32__w3_16c(data, directory_offset + index * 8)
            size = _u32__w3_16c(data, directory_offset + index * 8 + 4)
            info["data_directories"].append({"index": index, "rva": rva, "size": size})

        sections: list[dict[str, Any]] = []
        for index in range(min(count, MAX_SECTIONS__w3_16c)):
            header = optional + optional_size + index * 40
            raw_name = _at(data, header, 8).rstrip(b"\0")
            sections.append(
                {
                    "name": raw_name.decode("ascii", errors="replace"),
                    "address": _u32__w3_16c(data, header + 12),
                    "virtual_size": _u32__w3_16c(data, header + 8),
                    "offset": _u32__w3_16c(data, header + 20),
                    "size": _u32__w3_16c(data, header + 16),
                }
            )
        info["sections"] = sections
    except _Truncated__w3_16c as exc:
        info["issues"].append(f"truncated PE header: {exc}")
    return info


def _mapped_file_end(info: Mapping[str, Any] | None, sections: Sequence[Mapping[str, Any]]) -> int:
    end = int((info or {}).get("size_of_headers") or 0)
    for section in sections:
        candidate = section["offset"] + section["size"]
        if candidate > end:
            end = candidate
    return end


def _detect_format(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:8] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"):
        return "macho"
    if data[:4] == b"\x00asm":
        return "wasm"
    if data[:4] == b"\xca\xfe\xba\xbe":
        return "java"
    if data[:4] == b"dex\n" and len(data) >= 8 and data[7:8] == b"\x00":
        return "dex"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "msi"
    if data[:2] == b"PK":
        return "zip"
    return "unknown"


def _detect_arch(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"machine": "unknown", "bits": None, "endian": "", "format": _detect_format(data)}
    fmt = result["format"]
    try:
        if fmt == "pe":
            info = _pe_info(data)
            if info:
                result["machine"] = info["machine"]
                result["bits"] = info["bits"]
                result["endian"] = info["endian"]
        elif fmt == "elf":
            bits = 64 if _u8__w3_16c(data, 4) == 2 else 32 if _u8__w3_16c(data, 4) == 1 else None
            result["bits"] = bits
            result["endian"] = "big" if _u8__w3_16c(data, 5) == 2 else "little"
            machine = _u16__w3_16c(data, 18)
            result["machine"] = _ELF_MACHINES.get(machine, f"0x{machine:04x}")
        elif fmt == "macho":
            magic = _u32__w3_16c(data, 0)
            result["endian"] = "little" if magic in (0xFEEDFACF, 0xFEEDFACE) else "big"
            cpu = _u32__w3_16c(data, 4)
            result["machine"] = _MACHO_CPUS.get(cpu, f"0x{cpu:08x}")
            result["bits"] = 64 if magic in (0xFEEDFACF, 0xCEFAEDFE) else 32
        elif fmt == "wasm":
            result["machine"] = "wasm"
            result["bits"] = 32
            result["endian"] = "little"
        elif fmt == "dex":
            result["machine"] = "dalvik"
            result["endian"] = "little"
        elif fmt == "java":
            result["machine"] = "jvm"
            result["endian"] = "big"
    except (ValueError, struct.error):
        pass
    return result


def _raw_value(artifact: Any, keys: Sequence[str]) -> bytes | None:
    if isinstance(artifact, (bytes, bytearray, memoryview)):
        return bytes(artifact)
    if isinstance(artifact, Mapping):
        for key in ("data", "bytes", "raw", "content", "sample"):
            value = artifact.get(key)
            if isinstance(value, (bytes, bytearray, memoryview)):
                return bytes(value)
        for key in keys:
            value = artifact.get(key)
            if isinstance(value, (bytes, bytearray, memoryview)):
                return bytes(value)
    return None


# ---------------------------------------------------------------------------
# G-0785 -- entropy regions
# ---------------------------------------------------------------------------


def entropy_regions(
    data: Any,
    *,
    sections: Any = None,
    window: int = 256,
    threshold: float = 7.0,
) -> dict[str, Any]:
    """G-0785: locate high-entropy windows and relate them to file sections.

    Shannon entropy is computed exactly for every sliding window (the count
    vector is updated incrementally). Consecutive windows at or above
    ``threshold`` are merged into one region. ``sections`` accepts the
    normalized table used elsewhere in the module; a region whose start offset
    is outside every declared section is reported with ``section=None`` rather
    than being assigned to the nearest one.
    """
    payload = _as_bytes(data)
    if len(payload) > MAX_ENTROPY_BYTES:
        raise ValueError(f"data exceeds {MAX_ENTROPY_BYTES} bytes for entropy analysis")
    if isinstance(window, bool) or not isinstance(window, int) or not 16 <= window <= 65536:
        raise ValueError("window must be an integer between 16 and 65536")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ValueError("threshold must be a number")
    if not 0.0 <= float(threshold) <= 8.0:
        raise ValueError("threshold must be between 0 and 8")
    table = _sections(sections)
    if len(payload) < window:
        return {
            "window": window,
            "threshold": float(threshold),
            "count": 0,
            "regions": [],
            "max_entropy": 0.0,
        }

    counts = [0] * 256
    for byte in payload[:window]:
        counts[byte] += 1

    def term(count: int) -> float:
        return count * math.log2(count) if count > 0 else 0.0

    # Keep sum(c*log2(c)) incrementally so each window costs O(1) instead of
    # rescanning 256 bins. Recompute periodically to bound float drift.
    accumulator = sum(term(count) for count in counts)
    log_window = math.log2(window)
    regions: list[dict[str, Any]] = []
    pending: dict[str, Any] | None = None
    maximum = 0.0
    for index in range(len(payload) - window + 1):
        if index and index % 65536 == 0:
            accumulator = sum(term(count) for count in counts)
        if index:
            outgoing = payload[index - 1]
            incoming = payload[index + window - 1]
            old = counts[outgoing]
            accumulator += term(old - 1) - term(old)
            counts[outgoing] = old - 1
            new = counts[incoming]
            accumulator += term(new + 1) - term(new)
            counts[incoming] = new + 1
        entropy = max(0.0, log_window - accumulator / window)
        if entropy > maximum:
            maximum = entropy
        if entropy >= threshold:
            if pending is None:
                pending = {"start": index, "end": index + window, "max_entropy": entropy, "sum_entropy": 0.0, "samples": 0}
            pending["end"] = index + window
            pending["max_entropy"] = max(pending["max_entropy"], entropy)
            pending["sum_entropy"] += entropy
            pending["samples"] += 1
        elif pending is not None:
            if len(regions) < MAX_REGIONS:
                regions.append(_finish_region(pending, table, window))
            pending = None
    if pending is not None and len(regions) < MAX_REGIONS:
        regions.append(_finish_region(pending, table, window))
    return {
        "window": window,
        "threshold": float(threshold),
        "count": len(regions),
        "regions": regions,
        "max_entropy": round(maximum, 4),
    }


def _finish_region(pending: dict[str, Any], sections: Sequence[Mapping[str, Any]], window: int) -> dict[str, Any]:
    start = int(pending["start"])
    section = _section_at(sections, start)
    samples = max(int(pending["samples"]), 1)
    return {
        "start": start,
        "end": int(pending["end"]),
        "size": int(pending["end"]) - start,
        "max_entropy": round(float(pending["max_entropy"]), 4),
        "mean_entropy": round(float(pending["sum_entropy"]) / samples, 4),
        "window": window,
        "section": section["name"] if section else None,
        "section_offset": (start - section["offset"]) if section else None,
    }


# ---------------------------------------------------------------------------
# G-0786 / G-0787 -- overlays and padding
# ---------------------------------------------------------------------------


def pe_overlays(data: Any, *, sections: Any = None) -> dict[str, Any]:
    """G-0786: report bytes after the end of the last mapped section.

    When a PE header is present its ``SizeOfHeaders`` and section table are
    used. For a non-PE buffer a supplied section table still allows the same
    "past the mapped data" calculation. Nothing is carved to disk.
    """
    payload = _as_bytes(data)
    info = _pe_info(payload)
    table = _sections(sections) if sections is not None else (info["sections"] if info else [])
    issues = list(info["issues"]) if info else []
    end = _mapped_file_end(info, table)
    if end > len(payload):
        issues.append("declared section data extends past the end of the file")
        end = len(payload)
    result: dict[str, Any] = {
        "recognized": info is not None,
        "is_pe": bool(info),
        "format": _detect_format(payload),
        "size_bytes": len(payload),
        "sections_end": end,
        "overlay_offset": None,
        "overlay_size": None,
        "overlay_sha256": None,
        "issues": issues,
    }
    if end < len(payload):
        overlay = payload[end:]
        result["overlay_offset"] = end
        result["overlay_size"] = len(overlay)
        result["overlay_sha256"] = _hexdigest(overlay)
    return result


def abnormal_padding(data: Any = None, *, sections: Any = None, alignment: int = 512) -> dict[str, Any]:
    """G-0787: report gaps between declared sections (and after PE headers).

    A gap is reported when it is larger than ``alignment``, is not a multiple
    of it, or contains non-zero bytes. The byte check is only performed when a
    buffer is supplied, so callers can also pass a section table alone.
    """
    if isinstance(alignment, bool) or not isinstance(alignment, int) or alignment < 0:
        raise ValueError("alignment must be a non-negative integer")
    payload = _as_bytes(data) if data is not None else b""
    info = _pe_info(payload) if payload else None
    table = _sections(sections)
    if not table and info:
        table = _sections(info["sections"])
    if not table:
        return {"alignment": alignment, "count": 0, "gaps": [], "issues": []}

    gaps: list[dict[str, Any]] = []
    ordered = sorted(table, key=lambda section: section["offset"])
    first = ordered[0]
    header_end = int((info or {}).get("size_of_headers") or 0)
    if 0 < header_end < first["offset"]:
        gap = _padding_gap("headers", first["name"], header_end, first["offset"], alignment, payload)
        if gap:
            gaps.append(gap)
    for previous, current in zip(ordered, ordered[1:]):
        gap = _padding_gap(
            previous["name"] or f"section@{previous['offset']}",
            current["name"] or f"section@{current['offset']}",
            previous["offset"] + previous["size"],
            current["offset"],
            alignment,
            payload,
        )
        if gap:
            gaps.append(gap)
    return {"alignment": alignment, "count": len(gaps), "gaps": gaps[:MAX_ENTRIES], "issues": []}


def _padding_gap(
    after: str,
    before: str,
    start: int,
    end: int,
    alignment: int,
    payload: bytes,
) -> dict[str, Any] | None:
    size = end - start
    if size <= 0:
        return None
    reasons: list[str] = []
    if alignment and size > alignment:
        reasons.append("gap larger than declared alignment")
    if alignment and size % alignment:
        reasons.append("gap is not a multiple of the declared alignment")
    nonzero = 0
    if payload and start < len(payload):
        window = payload[start : min(end, len(payload))]
        nonzero = sum(1 for byte in window if byte != 0)
        if nonzero:
            reasons.append("non-zero bytes in padding")
    if not reasons:
        return None
    return {
        "after": after,
        "before": before,
        "start": start,
        "end": end,
        "size": size,
        "nonzero_bytes": nonzero,
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# G-0788 -- toolchain comparison
# ---------------------------------------------------------------------------


def _toolchain(artifact: Any) -> dict[str, Any]:
    raw = _raw_value(artifact, ("data", "bytes", "raw", "content", "sample"))
    mapping = artifact if isinstance(artifact, Mapping) else {}
    info: dict[str, Any] = {
        "format": _slug(_first__w3_16c(mapping, ("file_format", "format", "kind"))) or None,
        "machine": "",
        "bits": _size__w3_16c(_first__w3_16c(mapping, ("bits", "word_size"))),
        "endian": _text__w3_16c(_first__w3_16c(mapping, ("endian", "endianness"))).lower(),
        "compiler": _clip(_text__w3_16c(_first__w3_16c(mapping, ("compiler", "toolchain", "producer")))),
        "timestamp": None,
        "markers": [],
    }
    if raw is not None:
        detected = _detect_arch(raw)
        if not info["format"]:
            info["format"] = detected["format"]
        if not info["machine"]:
            info["machine"] = detected["machine"]
        if info["bits"] is None:
            info["bits"] = detected["bits"]
        if not info["endian"]:
            info["endian"] = detected["endian"]
        header = _pe_info(raw) if detected["format"] == "pe" else None
        if header:
            info["timestamp"] = header["timestamp"]
            info["machine"] = header["machine"]
            info["bits"] = header["bits"]
        scan = raw[:MAX_MARKER_SCAN]
        for label, marker in _COMPILER_MARKERS:
            if marker in scan and label not in info["markers"]:
                info["markers"].append(label)
        if not info["compiler"] and info["markers"]:
            info["compiler"] = info["markers"][0]
    if not info["machine"]:
        supplied = _first__w3_16c(mapping, ("machine", "cpu", "arch", "architecture"))
        info["machine"] = _machine_name(supplied) if supplied else ""
    return info


def compare_toolchains(binaries: Any) -> dict[str, Any]:
    """G-0788: compare compiler/toolchain metadata across two or more inputs.

    Each item may be raw bytes or a mapping with explicit metadata. Values that
    are absent in one side are reported as ``missing`` instead of being treated
    as equal or being guessed from neighbouring fields.
    """
    if isinstance(binaries, (bytes, bytearray, memoryview)) or isinstance(binaries, Mapping):
        items = [binaries]
    elif isinstance(binaries, (list, tuple)):
        items = list(binaries)
    else:
        raise TypeError("binaries must be bytes, a mapping, or a sequence of them")
    if len(items) < 2:
        return {"count": len(items), "items": [_toolchain(item) for item in items], "comparisons": []}
    profiles = [_toolchain(item) for item in items[:MAX_ENTRIES]]
    fields = ("format", "machine", "bits", "endian", "compiler", "timestamp", "markers")
    comparisons: list[dict[str, Any]] = []
    for left_index, left in enumerate(profiles):
        for right_index in range(left_index + 1, len(profiles)):
            right = profiles[right_index]
            same: list[str] = []
            different: list[dict[str, Any]] = []
            missing: list[dict[str, Any]] = []
            for field in fields:
                a, b = left[field], right[field]
                if a is None or b is None or a == "" or b == "" or a == [] or b == []:
                    if (a is None or a == "" or a == []) != (b is None or b == "" or b == []):
                        missing.append(
                            {"field": field, "side": "left" if (a is None or a == "" or a == []) else "right"}
                        )
                    continue
                if a == b:
                    same.append(field)
                else:
                    different.append({"field": field, "left": a, "right": b})
            comparisons.append(
                {
                    "left": left_index,
                    "right": right_index,
                    "same": same,
                    "different": different,
                    "missing": missing,
                    "match": not different and not missing,
                }
            )
    return {"count": len(profiles), "items": profiles, "comparisons": comparisons}


# ---------------------------------------------------------------------------
# G-0789 / G-0790 -- WebAssembly
# ---------------------------------------------------------------------------


def _wasm_sections(data: bytes, issues: list[str]) -> dict[str, Any]:
    sections: list[dict[str, Any]] = []
    imports: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    cursor = 8
    last_standard = 0
    while cursor < len(data):
        if len(sections) >= MAX_ENTRIES:
            issues.append("section limit reached")
            break
        section_id = _u8__w3_16c(data, cursor)
        cursor += 1
        try:
            size, cursor = _uleb__w3_16c(data, cursor)
        except (ValueError, _Truncated__w3_16c) as exc:
            issues.append(str(exc))
            break
        if cursor + size > len(data):
            issues.append(f"section {section_id} declares {size} byte(s) beyond the buffer")
            break
        payload = data[cursor : cursor + size]
        cursor += size
        name = "custom"
        custom_name = None
        if section_id in _SECTION_NAMES:
            name = _SECTION_NAMES[section_id]
            if section_id:
                if section_id <= last_standard:
                    issues.append(f"section {section_id} is out of order or duplicated")
                last_standard = section_id
        try:
            if section_id == 0 and payload:
                custom_name, _ = _name(payload, 0)
            elif section_id == 2:
                imports = _wasm_imports(payload, issues)
            elif section_id == 7:
                exports = _wasm_exports(payload, issues)
        except (ValueError, _Truncated__w3_16c) as exc:
            issues.append(f"section {section_id}: {exc}")
        sections.append(
            {
                "id": section_id,
                "name": name,
                "custom_name": _clip(custom_name) if custom_name else None,
                "offset": cursor - size,
                "size": size,
            }
        )
    return {"sections": sections, "imports": imports, "exports": exports}


def _wasm_imports(payload: bytes, issues: list[str]) -> list[dict[str, Any]]:
    count, cursor = _uleb__w3_16c(payload, 0)
    result: list[dict[str, Any]] = []
    for _ in range(min(count, MAX_ENTRIES)):
        module, cursor = _name(payload, cursor)
        field, cursor = _name(payload, cursor)
        kind = _u8__w3_16c(payload, cursor)
        cursor += 1
        detail: Any = None
        if kind in (0, 4):
            detail, cursor = _uleb__w3_16c(payload, cursor)
        elif kind in (1, 2):
            if kind == 1:
                cursor += 1  # element type
            flags, cursor = _uleb__w3_16c(payload, cursor)
            minimum, cursor = _uleb__w3_16c(payload, cursor)
            maximum = None
            if flags & 1:
                maximum, cursor = _uleb__w3_16c(payload, cursor)
            detail = {"minimum": minimum, "maximum": maximum}
        elif kind == 3:
            detail = {"type": _u8__w3_16c(payload, cursor), "mutable": bool(_u8__w3_16c(payload, cursor + 1))}
            cursor += 2
        else:
            issues.append(f"unknown import kind {kind}")
        result.append(
            {
                "module": _clip(module),
                "name": _clip(field),
                "kind": _WASM_IMPORT_KINDS.get(kind, f"unknown:{kind}"),
                "detail": detail,
            }
        )
    return result


def _wasm_exports(payload: bytes, issues: list[str]) -> list[dict[str, Any]]:
    count, cursor = _uleb__w3_16c(payload, 0)
    result: list[dict[str, Any]] = []
    for _ in range(min(count, MAX_ENTRIES)):
        name, cursor = _name(payload, cursor)
        kind = _u8__w3_16c(payload, cursor)
        index, cursor = _uleb__w3_16c(payload, cursor + 1)
        result.append(
            {"name": _clip(name), "kind": _WASM_EXPORT_KINDS.get(kind, f"unknown:{kind}"), "index": index}
        )
    return result


def _wasm_parse(data: Any) -> dict[str, Any]:
    payload = _as_bytes(data)
    recognized = len(payload) >= 8 and payload[:4] == b"\x00asm"
    issues: list[str] = []
    result: dict[str, Any] = {
        "recognized": recognized,
        "format": "wasm" if recognized else _detect_format(payload),
        "size_bytes": len(payload),
        "version": None,
        "sections": [],
        "imports": [],
        "exports": [],
        "issues": issues,
    }
    if not recognized:
        issues.append("missing WebAssembly magic")
        return result
    result["version"] = _u32__w3_16c(payload, 4)
    if result["version"] != 1:
        issues.append(f"unsupported WebAssembly version {result['version']}")
    parsed = _wasm_sections(payload, issues)
    result.update(parsed)
    return result


def wasm_sections(data: Any) -> dict[str, Any]:
    """G-0789: recognize a WASM module and list its sections, imports/exports."""
    return _wasm_parse(data)


def validate_wasm(data: Any) -> dict[str, Any]:
    """G-0790: structurally validate a WASM module without instantiating it.

    Checks cover magic/version, section size declarations, section order and
    uniqueness, import/export decoding and the declared number of functions vs
    the number of code bodies. The parser only reads bytes: it never compiles,
    links or runs the module.
    """
    report = _wasm_parse(data)
    issues = report["issues"]
    sections = report["sections"]
    by_id = {section["id"]: section for section in sections if section["id"] != 0}
    function_count = None
    function_section = by_id.get(3)
    if function_section:
        start = function_section["offset"]
        if function_section["size"] == 0:
            issues.append("function section is empty")
        else:
            try:
                function_count, _ = _uleb__w3_16c(_as_bytes(data), start)
            except (ValueError, _Truncated__w3_16c) as exc:
                issues.append(f"function section: {exc}")
    code_bodies = None
    code_section = by_id.get(10)
    if code_section:
        start = code_section["offset"]
        if code_section["size"] == 0:
            issues.append("code section is empty")
        else:
            try:
                code_bodies, _ = _uleb__w3_16c(_as_bytes(data), start)
            except (ValueError, _Truncated__w3_16c) as exc:
                issues.append(f"code section: {exc}")
        if function_count is not None and code_bodies != function_count:
            issues.append(
                f"function section declares {function_count} function(s) but code section has {code_bodies} body/bodies"
            )
    if by_id.get(8) and not by_id.get(3):
        issues.append("start section present without a function section")
    summary = {
        "schema": SCHEMA__w3_16c,
        "recognized": report["recognized"],
        "valid": report["recognized"] and not issues,
        "version": report["version"],
        "issues": list(dict.fromkeys(issues)),
        "section_count": len(sections),
        "import_count": len(report["imports"]),
        "export_count": len(report["exports"]),
        "function_count": function_count,
        "code_bodies": code_bodies,
    }
    return summary


# ---------------------------------------------------------------------------
# G-0791 -- Java class files
# ---------------------------------------------------------------------------


def _java_flag_names(flags: int, table: Mapping[int, str]) -> list[str]:
    return [name for bit, name in sorted(table.items()) if flags & bit]


def java_class(data: Any) -> dict[str, Any]:
    """G-0791: read a Java class file's constant pool, fields and methods.

    The constant pool entries are decoded structurally; UTF-8 entries use a
    replacement decoder because modified UTF-8 is not identical to standard
    UTF-8. No class is loaded or linked.
    """
    payload = _as_bytes(data)
    result: dict[str, Any] = {
        "recognized": len(payload) >= 10 and payload[:4] == b"\xca\xfe\xba\xbe",
        "format": "java",
        "minor_version": None,
        "major_version": None,
        "class_name": None,
        "super_class": None,
        "constant_pool": [],
        "fields": [],
        "methods": [],
        "issues": [],
    }
    if not result["recognized"]:
        result["issues"].append("missing Java class magic")
        return result
    issues = result["issues"]

    # Class files are big-endian, unlike PE/ELF/DEX headers.
    def be16(offset: int) -> int:
        return struct.unpack(">H", _at(payload, offset, 2))[0]

    def be32(offset: int) -> int:
        return struct.unpack(">I", _at(payload, offset, 4))[0]

    def be64(offset: int) -> int:
        return struct.unpack(">Q", _at(payload, offset, 8))[0]

    try:
        result["minor_version"] = be16(4)
        result["major_version"] = be16(6)
        count = be16(8)
        if count == 0:
            issues.append("constant_pool_count is zero")
            return result
        pool: dict[int, dict[str, Any]] = {}
        cursor = 10
        index = 1
        while index < count and len(pool) < MAX_CONSTANT_POOL:
            tag = _u8__w3_16c(payload, cursor)
            cursor += 1
            if tag not in _JAVA_TAGS:
                issues.append(f"unknown constant pool tag {tag} at index {index}")
                break
            label = _JAVA_TAGS[tag]
            value: Any = None
            width = 0
            if tag == 1:
                length = be16(cursor)
                raw = _at(payload, cursor + 2, length).replace(b"\xc0\x80", b"\x00")
                value = raw.decode("utf-8", errors="replace")
                width = 2 + length
            elif tag in (3, 4):
                value = be32(cursor)
                width = 4
            elif tag in (5, 6):
                value = be64(cursor)
                width = 8
            elif tag in (7, 8, 16, 19, 20):
                value = be16(cursor)
                width = 2
            elif tag in (9, 10, 11, 12, 17, 18):
                value = {"first": be16(cursor), "second": be16(cursor + 2)}
                width = 4
            elif tag == 15:
                value = {"reference_kind": _u8__w3_16c(payload, cursor), "reference_index": be16(cursor + 1)}
                width = 3
            entry = {"index": index, "tag": label, "value": _clip(value) if isinstance(value, str) else value}
            pool[index] = entry
            result["constant_pool"].append(entry)
            cursor += width
            if tag in (5, 6):
                index += 2  # long and double take two slots
            else:
                index += 1
        access_flags = be16(cursor)
        this_class = be16(cursor + 2)
        super_class = be16(cursor + 4)
        for target, reference in (("class_name", this_class), ("super_class", super_class)):
            holder = pool.get(reference, {})
            if holder.get("tag") == "Class":
                holder = pool.get(holder.get("value") or 0, {})
            value = holder.get("value")
            result[target] = _clip(value) if isinstance(value, str) else None
        result["class_access_flags"] = access_flags
        cursor += 6
        interfaces = be16(cursor)
        cursor += 2 + interfaces * 2
        for kind in ("fields", "methods"):
            total = be16(cursor)
            cursor += 2
            for _ in range(min(total, MAX_ENTRIES)):
                flags = be16(cursor)
                name_index = be16(cursor + 2)
                descriptor_index = be16(cursor + 4)
                attributes = be16(cursor + 6)
                cursor += 8
                for _attribute in range(min(attributes, MAX_ENTRIES)):
                    length = be32(cursor + 2)
                    cursor += 6 + length
                name = pool.get(name_index, {}).get("value")
                descriptor = pool.get(descriptor_index, {}).get("value")
                result[kind].append(
                    {
                        "name": _clip(name) if isinstance(name, str) else None,
                        "descriptor": _clip(descriptor) if isinstance(descriptor, str) else None,
                        "access_flags": flags,
                        "access": _java_flag_names(flags, _JAVA_ACCESS),
                    }
                )
    except (ValueError, _Truncated__w3_16c) as exc:
        issues.append(f"truncated or invalid class file: {exc}")
    return result


# ---------------------------------------------------------------------------
# G-0792 -- DEX
# ---------------------------------------------------------------------------


def _mutf8(raw: bytes) -> str:
    return raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace")


def _dex_string(payload: bytes, index: int) -> str:
    length, cursor = _uleb__w3_16c(payload, index)
    if length > MAX_NAME_CHARS * 4:
        raise ValueError("DEX string length is too large")
    return _clip(_mutf8(_at(payload, cursor, length)))


def dex_header(data: Any) -> dict[str, Any]:
    """G-0792: read a DEX header and list classes and methods statically.

    String data is reached through the DEX index tables; nothing is unzip-
    packed to disk and no Dalvik instruction is interpreted.
    """
    payload = _as_bytes(data)
    recognized = len(payload) >= 0x70 and payload[:4] == b"dex\n"
    result: dict[str, Any] = {
        "recognized": recognized,
        "format": "dex",
        "version": _clip(payload[4:7].decode("ascii", errors="replace")) if recognized else None,
        "endian_tag": None,
        "string_count": 0,
        "type_count": 0,
        "method_count": 0,
        "classes": [],
        "methods": [],
        "issues": [],
    }
    if not recognized:
        result["issues"].append("missing DEX magic")
        return result
    issues = result["issues"]
    try:
        file_size = _u32__w3_16c(payload, 0x20)
        endian = _u32__w3_16c(payload, 0x28)
        result["endian_tag"] = f"0x{endian:08x}"
        if 0x12345678 != endian != 0x78563412:
            issues.append(f"unexpected endian tag 0x{endian:08x}")
        if file_size > len(payload):
            issues.append("header declares a file size larger than the buffer")
        string_count, string_off = _u32__w3_16c(payload, 0x38), _u32__w3_16c(payload, 0x3C)
        type_count, type_off = _u32__w3_16c(payload, 0x40), _u32__w3_16c(payload, 0x44)
        proto_count, proto_off = _u32__w3_16c(payload, 0x48), _u32__w3_16c(payload, 0x4C)
        _u32__w3_16c(payload, 0x50)  # field_ids_size
        _u32__w3_16c(payload, 0x54)  # field_ids_off
        method_count, method_off = _u32__w3_16c(payload, 0x58), _u32__w3_16c(payload, 0x5C)
        class_count, class_off = _u32__w3_16c(payload, 0x60), _u32__w3_16c(payload, 0x64)
        result["string_count"] = string_count
        result["type_count"] = type_count
        result["method_count"] = method_count

        def string_at(index: int) -> str:
            if index >= string_count or string_off + index * 4 + 4 > len(payload):
                raise _Truncated__w3_16c("string id index out of range")
            return _dex_string(payload, _u32__w3_16c(payload, string_off + index * 4))

        def type_at(index: int) -> str:
            if index >= type_count or type_off + index * 4 + 4 > len(payload):
                raise _Truncated__w3_16c("type id index out of range")
            return string_at(_u32__w3_16c(payload, type_off + index * 4))

        for index in range(min(class_count, MAX_ENTRIES)):
            header_offset = class_off + index * 32
            if header_offset + 32 > len(payload):
                issues.append("class_def table extends past the buffer")
                break
            descriptor = type_at(_u32__w3_16c(payload, header_offset))
            access_flags = _u32__w3_16c(payload, header_offset + 4)
            result["classes"].append(
                {"descriptor": descriptor, "access_flags": access_flags}
            )
        for index in range(min(method_count, MAX_ENTRIES)):
            item = method_off + index * 8
            if item + 8 > len(payload):
                issues.append("method_id table extends past the buffer")
                break
            owner = type_at(_u16__w3_16c(payload, item))
            proto_index = _u16__w3_16c(payload, item + 2)
            name = string_at(_u32__w3_16c(payload, item + 4))
            returns = ""
            parameters: list[str] = []
            if proto_index < proto_count and proto_off + proto_index * 12 + 12 <= len(payload):
                returns = type_at(_u32__w3_16c(payload, proto_off + proto_index * 4 + 4))
                parameters_offset = _u32__w3_16c(payload, proto_off + proto_index * 4 + 8)
                if parameters_offset and parameters_offset + 4 <= len(payload):
                    count, cursor = _uleb__w3_16c(payload, parameters_offset)
                    for _ in range(min(count, 32)):
                        parameter_type, cursor = _uleb__w3_16c(payload, cursor)
                        parameters.append(type_at(parameter_type))
            result["methods"].append(
                {
                    "class": owner,
                    "name": name,
                    "returns": returns,
                    "parameters": parameters,
                }
            )
    except (ValueError, _Truncated__w3_16c) as exc:
        issues.append(f"truncated or invalid DEX: {exc}")
    return result


# ---------------------------------------------------------------------------
# G-0793 -- .NET / ECMA-335
# ---------------------------------------------------------------------------


def _rva_to_offset(rva: int, sections: Sequence[Mapping[str, Any]]) -> int | None:
    for section in sections:
        address = section.get("address")
        raw_size = section.get("size") or 0
        virtual_size = section.get("virtual_size") or 0
        size = max(raw_size, virtual_size)
        if address is None or size <= 0:
            continue
        # A virtual range can be larger than the raw data; only RVAs inside
        # the file-backed part produce a file offset.
        if address <= rva < address + min(size, raw_size or size):
            return section["offset"] + (rva - address)
    return None


def _heap_string(heap: bytes, index: int) -> str | None:
    if index == 0:  # heap index zero is the empty/null string
        return None
    if heap and index < len(heap):
        end = heap.find(b"\0", index)
        if end < 0:
            end = len(heap)
        return heap[index:end].decode("utf-8", errors="replace")
    return None


def _coded_width(name: str, rows: Mapping[int, int]) -> int:
    tables = _CI[name]
    bits = max(1, (len(tables) - 1).bit_length())
    maximum = max((rows.get(table, 0) for table in tables), default=0)
    return 2 if maximum < (1 << (16 - bits)) else 4


def _column_width(kind: str, rows: Mapping[int, int], heap_sizes: int, heap_lengths: Mapping[str, int]) -> int:
    if kind == "u2":
        return 2
    if kind == "u4":
        return 4
    if kind.startswith("t:"):
        return 4 if rows.get(int(kind[2:], 16), 0) > 0xFFFF else 2
    if kind.startswith("c:"):
        return _coded_width(kind[2:], rows)
    if kind in ("str", "guid", "blob"):
        bit = {"str": 0x01, "guid": 0x02, "blob": 0x04}[kind]
        if heap_sizes & bit:
            return 4
        return 4 if heap_lengths.get(kind, 0) > 0xFFFF else 2
    raise ValueError(f"unknown table column kind {kind}")


def _dotnet_tables(payload: bytes, offset: int, streams: Mapping[str, dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    result: dict[str, Any] = {"module": None, "assembly": None, "types": [], "methods": []}
    try:
        _u32__w3_16c(payload, offset)  # reserved
        major, minor = _u16__w3_16c(payload, offset + 4), _u16__w3_16c(payload, offset + 6)
        heap_sizes = _u8__w3_16c(payload, offset + 8)
        valid = _u64__w3_16c(payload, offset + 10)
        _u64__w3_16c(payload, offset + 18)  # sorted mask
        cursor = offset + 26
        rows: dict[int, int] = {}
        for table_id in range(64):
            if valid & (1 << table_id):
                rows[table_id] = _u32__w3_16c(payload, cursor)
                cursor += 4
        heap_lengths = {
            "str": streams.get("#Strings", {}).get("size", 0),
            "guid": streams.get("#GUID", {}).get("size", 0) // 16,
            "blob": streams.get("#Blob", {}).get("size", 0),
        }
        layouts: dict[int, tuple[int, list[int]]] = {}
        for table_id, count in rows.items():
            if table_id not in _TABLE_COLUMNS:
                issues.append(f"unsupported metadata table 0x{table_id:02x}")
                continue
            widths = [
                _column_width(kind, rows, heap_sizes, heap_lengths) for kind in _TABLE_COLUMNS[table_id]
            ]
            offsets: list[int] = []
            position = 0
            for width in widths:
                offsets.append(position)
                position += width
            layouts[table_id] = (position, offsets, widths)
        strings = b""
        if "#Strings" in streams:
            stream = streams["#Strings"]
            strings = payload[stream["offset"] : stream["offset"] + stream["size"]]
        wanted = {0x00: ("module", (1,)), 0x20: ("assembly", (7,)), 0x02: ("types", (1, 2)), 0x06: ("methods", (3,))}
        for table_id in sorted(layouts):
            size, column_offsets, widths = layouts[table_id]
            if table_id not in wanted:
                cursor += size * rows[table_id]
                continue
            target, indexes = wanted[table_id]
            for _ in range(min(rows[table_id], MAX_ENTRIES)):
                entry = cursor
                for column in indexes:
                    position = column_offsets[column]
                    width = widths[column]
                    if position + width > size:
                        continue
                    index = _u16__w3_16c(payload, entry + position) if width == 2 else _u32__w3_16c(payload, entry + position)
                    value = _heap_string(strings, index)
                    if value is None:
                        continue
                    if target == "module":
                        result["module"] = _clip(value)
                    elif target == "assembly":
                        result["assembly"] = _clip(value)
                    elif target == "types":
                        result["types"].append(_clip(value))
                    else:
                        result["methods"].append(_clip(value))
                cursor += size
        if not result["assembly"] and result["module"]:
            result["assembly"] = result["module"]
        result["tables_version"] = f"{major}.{minor}"
    except (ValueError, _Truncated__w3_16c) as exc:
        issues.append(f"invalid metadata tables: {exc}")
    return result, issues


def dotnet_metadata(data: Any) -> dict[str, Any]:
    """G-0793: recognize a managed PE and read its assembly metadata.

    The CLI data directory is mapped to a file offset through the PE section
    table; the metadata root, stream headers and the ``#~``/``#-`` tables are
    then read with bounded offsets. Names come from the ``#Strings`` heap. No
    assembly is loaded by the CLR.
    """
    payload = _as_bytes(data)
    result: dict[str, Any] = {
        "recognized": False,
        "format": "pe",
        "managed": False,
        "runtime_version": None,
        "metadata_version": None,
        "tables_version": None,
        "flags": None,
        "streams": [],
        "module": None,
        "assembly": None,
        "types": [],
        "methods": [],
        "issues": [],
    }
    info = _pe_info(payload)
    if not info:
        result["issues"].append("not a PE image")
        return result
    result["recognized"] = True
    issues = result["issues"]
    issues.extend(info["issues"])
    cli = next((item for item in info["data_directories"] if item["index"] == 14), None)
    if not cli or not cli["rva"] or not cli["size"]:
        return result
    result["managed"] = True
    try:
        cli_offset = _rva_to_offset(cli["rva"], info["sections"])
        if cli_offset is None:
            issues.append("CLI header RVA is not covered by any section")
            return result
        runtime_major, runtime_minor = _u16__w3_16c(payload, cli_offset + 4), _u16__w3_16c(payload, cli_offset + 6)
        result["runtime_version"] = f"{runtime_major}.{runtime_minor}"
        result["flags"] = _u32__w3_16c(payload, cli_offset + 16)
        metadata_rva, metadata_size = _u32__w3_16c(payload, cli_offset + 8), _u32__w3_16c(payload, cli_offset + 12)
        metadata_offset = _rva_to_offset(metadata_rva, info["sections"])
        if metadata_offset is None:
            issues.append("metadata RVA is not covered by any section")
            return result
        if _at(payload, metadata_offset, 4) != b"BSJB":
            issues.append("missing metadata root signature")
            return result
        version_length = _u32__w3_16c(payload, metadata_offset + 12)
        if version_length > 4096:
            issues.append("metadata version string is too large")
            return result
        version = _at(payload, metadata_offset + 16, version_length).rstrip(b"\0")
        cursor = metadata_offset + 16 + version_length
        cursor += 2  # flags
        stream_count = _u16__w3_16c(payload, cursor)
        cursor += 2
        cursor += (-(cursor - metadata_offset)) % 4
        streams: dict[str, dict[str, Any]] = {}
        for _ in range(min(stream_count, MAX_SECTIONS__w3_16c)):
            stream_offset = _u32__w3_16c(payload, cursor)
            stream_size = _u32__w3_16c(payload, cursor + 4)
            end = cursor + 8
            while end < len(payload) and payload[end] != 0:
                end += 1
            name = payload[cursor + 8 : end].decode("ascii", errors="replace")
            cursor = end + 1
            cursor += (-(cursor - metadata_offset)) % 4
            absolute = metadata_offset + stream_offset
            if stream_size > len(payload) or absolute + stream_size > len(payload):
                issues.append(f"stream {name} extends past the buffer")
                continue
            streams[name] = {"offset": absolute, "size": stream_size, "rva_offset": stream_offset}
            result["streams"].append({"name": name, "offset": stream_offset, "size": stream_size})
        result["metadata_version"] = version.decode("utf-8", errors="replace")
        tables = next((stream for name, stream in streams.items() if name in ("#~", "#-")), None)
        if tables:
            parsed, table_issues = _dotnet_tables(payload, tables["offset"], streams)
            for key in ("module", "assembly", "types", "methods", "tables_version"):
                if key in parsed:
                    result[key] = parsed[key]
            issues.extend(table_issues)
        else:
            issues.append("no metadata tables stream found")
    except (ValueError, _Truncated__w3_16c) as exc:
        issues.append(f"truncated or invalid CLI metadata: {exc}")
    return result


# ---------------------------------------------------------------------------
# G-0794 -- MSI / OLE compound files
# ---------------------------------------------------------------------------


_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_NOSTREAM = 0xFFFFFFFE


def _cfb_sectors(data: bytes, fat: Sequence[int], start: int, limit: int = MAX_CFB_SECTORS) -> list[int]:
    chain: list[int] = []
    sector = start
    seen: set[int] = set()
    while sector not in (_ENDOFCHAIN, _FREESECT) and len(chain) < limit:
        if sector >= len(fat) or sector in seen:
            break
        seen.add(sector)
        chain.append(sector)
        sector = fat[sector]
    return chain


def _cfb_read_chain(data: bytes, sector_size: int, fat: Sequence[int], start: int, size: int | None) -> bytes:
    first_sector = 512
    sectors = _cfb_sectors(data, fat, start)
    chunks = [data[first_sector + index * sector_size : first_sector + (index + 1) * sector_size] for index in sectors]
    joined = b"".join(chunks)
    return joined[:size] if size is not None else joined


def _cfb(data: bytes) -> dict[str, Any] | None:
    if data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return None
    result: dict[str, Any] = {"major_version": None, "sector_size": 0, "mini_sector_size": 64, "sectors": [], "issues": []}
    issues = result["issues"]
    try:
        major = _u16__w3_16c(data, 0x1A)
        result["major_version"] = major
        sector_size = 4096 if major == 4 else 512
        result["sector_size"] = sector_size
        fat_count = _u32__w3_16c(data, 0x2C)
        first_directory = _u32__w3_16c(data, 0x30)
        first_mini_fat = _u32__w3_16c(data, 0x3C)
        mini_fat_count = _u32__w3_16c(data, 0x40)
        first_difat = _u32__w3_16c(data, 0x44)
        difat_count = _u32__w3_16c(data, 0x48)
        difat = [_u32__w3_16c(data, 0x4C + 4 * index) for index in range(min(109, fat_count))]
        difat_sector = first_difat
        seen_difat: set[int] = set()
        while difat_sector < _ENDOFCHAIN and difat_sector < _FREESECT and len(seen_difat) < MAX_CFB_SECTORS:
            if difat_sector in seen_difat or len(difat) >= fat_count:
                break
            seen_difat.add(difat_sector)
            base = 512 + difat_sector * sector_size
            for index in range(sector_size // 4 - 1):
                if len(difat) >= fat_count:
                    break
                difat.append(_u32__w3_16c(data, base + index * 4))
            difat_sector = _u32__w3_16c(data, base + sector_size - 4)
        fat: list[int] = []
        for sector in difat[:fat_count]:
            if sector >= _ENDOFCHAIN:
                continue
            base = 512 + sector * sector_size
            for index in range(sector_size // 4):
                fat.append(_u32__w3_16c(data, base + index * 4))
        result["fat_entries"] = len(fat)
        directory = _cfb_read_chain(data, sector_size, fat, first_directory, None)
        entries: list[dict[str, Any]] = []
        for offset in range(0, len(directory) - 127, 128):
            name_length = _u16__w3_16c(directory, offset + 64)
            if name_length < 2 or name_length > 64:
                continue
            name = directory[offset : offset + name_length - 2].decode("utf-16-le", errors="replace")
            entries.append(
                {
                    "name": name,
                    "type": directory[offset + 66],
                    "left": _u32__w3_16c(directory, offset + 68),
                    "right": _u32__w3_16c(directory, offset + 72),
                    "child": _u32__w3_16c(directory, offset + 76),
                    "start": _u32__w3_16c(directory, offset + 116),
                    "size": _u64__w3_16c(directory, offset + 120),
                }
            )
        result["sectors"] = entries
        mini_fat: list[int] = []
        if first_mini_fat < _ENDOFCHAIN and mini_fat_count:
            mini_stream = _cfb_read_chain(data, sector_size, fat, first_mini_fat, None)
            for index in range(min(len(mini_stream) // 4, mini_fat_count * sector_size // 4)):
                mini_fat.append(struct.unpack_from("<I", mini_stream, index * 4)[0])
        root = next((entry for entry in entries if entry["name"] == "Root Entry"), None)
        if root:
            result["mini_stream_sectors"] = _cfb_sectors(data, fat, root["start"])

        def read_stream(entry: Mapping[str, Any]) -> bytes:
            size = int(entry["size"])
            if size > MAX_INPUT_BYTES:
                return b""
            if size < 4096 and root and mini_fat:
                mini = b""
                sector = entry["start"]
                seen: set[int] = set()
                while sector < _ENDOFCHAIN and sector < len(mini_fat) and sector not in seen:
                    seen.add(sector)
                    position = result["mini_stream_sectors"][sector] if sector < len(result["mini_stream_sectors"]) else None
                    if position is None:
                        break
                    mini += data[512 + position * sector_size : 512 + (position + 1) * sector_size]
                    sector = mini_fat[sector]
                return mini[:size]
            return _cfb_read_chain(data, sector_size, fat, entry["start"], size)

        result["_read_stream"] = read_stream
    except (ValueError, struct.error) as exc:
        issues.append(f"invalid compound file: {exc}")
    return result


def _summary_properties(blob: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {}
    try:
        if _u16__w3_16c(blob, 0) != 0xFFFE:
            return result
        count = _u32__w3_16c(blob, 24)
        for index in range(min(count, 8)):
            base = 28 + index * 20
            set_offset = _u32__w3_16c(blob, base + 16)
            total = _u32__w3_16c(blob, set_offset)
            properties = _u32__w3_16c(blob, set_offset + 4)
            cursor = set_offset + 8
            for _ in range(min(properties, 128)):
                identifier = _u32__w3_16c(blob, cursor)
                kind = _u32__w3_16c(blob, cursor + 4)
                cursor += 8
                if identifier == 1 and kind == 2:
                    cursor += 4
                    continue
                name = _SUMMARY_NAMES.get(identifier)
                value: Any = None
                if kind == 2:  # LPSTR
                    length = _u32__w3_16c(blob, cursor)
                    value = _at(blob, cursor + 4, max(length - 1, 0)).decode("latin-1", errors="replace")
                    cursor += 4 + length
                elif kind == 30:  # LPWSTR
                    length = _u32__w3_16c(blob, cursor)
                    value = _at(blob, cursor + 4, max(length - 1, 0) * 2).decode("utf-16-le", errors="replace")
                    cursor += 4 + length * 2
                elif kind in (3, 19):
                    value = _u32__w3_16c(blob, cursor)
                    cursor += 4
                elif kind == 20:
                    value = struct.unpack("<i", _at(blob, cursor, 4))[0]
                    cursor += 4
                if name and value is not None and name not in result:
                    result[name] = _clip(str(value))
    except (ValueError, struct.error):
        return result
    return result


def msi_tables(data: Any) -> dict[str, Any]:
    """G-0794: catalog MSI streams and summary metadata without installing.

    A minimal OLE/CFB reader lists the directory streams, decodes the
    ``__SummaryInformation`` property set when present and points out stream
    names that correspond to common MSI tables or embedded manifests. The
    package is never handed to an installer.
    """
    payload = _as_bytes(data)
    result: dict[str, Any] = {
        "recognized": payload[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        "format": "msi",
        "sector_size": 0,
        "streams": [],
        "table_streams": [],
        "manifests": [],
        "summary": {},
        "issues": [],
    }
    container = _cfb(payload)
    if container is None:
        result["issues"].append("missing compound file signature")
        return result
    result["sector_size"] = container["sector_size"]
    result["issues"].extend(container["issues"])
    for entry in container["sectors"][:MAX_ENTRIES]:
        if entry["type"] != 2 or not entry["name"]:
            continue
        result["streams"].append({"name": _clip(entry["name"]), "size": entry["size"], "start_sector": entry["start"]})
        lowered = entry["name"].lower()
        if lowered in _MSI_TABLES:
            result["table_streams"].append(_clip(entry["name"]))
        if "manifest" in lowered or lowered.endswith(".xml"):
            blob = container["_read_stream"](entry)[:4096]
            result["manifests"].append({"name": _clip(entry["name"]), "preview": _clip(blob.decode("utf-8", errors="replace"), 512)})
    summary = next((entry for entry in container["sectors"] if entry["name"] == "\x05SummaryInformation"), None)
    if summary is None:
        summary = next((entry for entry in container["sectors"] if "summaryinformation" in entry["name"].lower()), None)
    if summary:
        result["summary"] = _summary_properties(container["_read_stream"](summary))
    return result


# ---------------------------------------------------------------------------
# G-0795 / G-0796 -- APK
# ---------------------------------------------------------------------------


def _zip_read(archive: zipfile.ZipFile, info: zipfile.ZipInfo, issues: list[str]) -> bytes:
    """Read one ZIP member into memory with an explicit ceiling."""
    if info.file_size > MAX_INPUT_BYTES:
        issues.append(f"entry {info.filename} declares {info.file_size} byte(s)")
        return b""
    with archive.open(info) as handle:
        return handle.read(MAX_INPUT_BYTES + 1)


def _apk_info(data: Any) -> dict[str, Any]:
    payload = _as_bytes(data)
    result: dict[str, Any] = {
        "recognized": False,
        "format": "apk",
        "size_bytes": len(payload),
        "entries": [],
        "signature_files": [],
        "manifest": {},
        "dex_files": [],
        "resources": [],
        "issues": [],
    }
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            result["recognized"] = True
            for info in archive.infolist()[:MAX_ENTRIES]:
                name = info.filename
                entry = {
                    "name": _clip(name),
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "crc32": f"{info.CRC:08x}",
                }
                result["entries"].append(entry)
                lowered = name.lower()
                if lowered.startswith("meta-inf/") and lowered.rsplit("/", 1)[-1].endswith((".rsa", ".dsa", ".ec")):
                    blob = _zip_read(archive, info, result["issues"])
                    result["signature_files"].append(
                        {
                            "name": _clip(name),
                            "size": info.file_size,
                            "sha256": _hexdigest(blob),
                        }
                    )
                elif lowered == "androidmanifest.xml":
                    blob = _zip_read(archive, info, result["issues"])
                    manifest: dict[str, Any] = {
                        "name": _clip(name),
                        "size": info.file_size,
                        "crc32": f"{info.CRC:08x}",
                        "binary_xml": blob[:2] == b"\x03\x00",
                        "attributes": {},
                    }
                    if not manifest["binary_xml"]:
                        try:
                            import xml.etree.ElementTree as ET

                            root = ET.fromstring(blob)
                            for key in ("package", "versionCode", "versionName", "android:versionCode", "android:versionName"):
                                value = root.attrib.get(key)
                                if value is not None:
                                    manifest["attributes"][key] = _clip(value)
                        except (ValueError, ET.ParseError):
                            manifest["attributes"] = {}
                    result["manifest"] = manifest
                elif lowered.endswith(".dex"):
                    result["dex_files"].append({"name": _clip(name), "size": info.file_size, "crc32": f"{info.CRC:08x}"})
                elif lowered in ("resources.arsc",) or lowered.startswith("res/"):
                    result["resources"].append({"name": _clip(name), "size": info.file_size})
            if not any(item["name"] for item in result["signature_files"]):
                result["issues"].append("no signature block found in META-INF")
            if not result["manifest"]:
                result["issues"].append("no AndroidManifest.xml entry found")
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError) as exc:
        result["issues"].append(f"invalid ZIP container: {exc}")
    return result


def apk_package(data: Any) -> dict[str, Any]:
    """G-0795: describe an APK's ZIP layout, manifest and signature blocks.

    ``zipfile`` reads the archive in memory; entries are never extracted to
    disk. Signing blocks are identified by name and fingerprinted with
    SHA-256. XML manifests are parsed only when they are plain text; binary
    Android XML is reported as such rather than guessed at.
    """
    return _apk_info(data)


def compare_apk_signatures(apks: Any) -> dict[str, Any]:
    """G-0796: compare signing-block fingerprints across APK versions.

    ``apks`` is a sequence of raw APK buffers or mappings accepted by
    :func:`apk_package`. Only the exact fingerprints computed from the
    signature blocks are compared; a difference is reported, never explained
    away as a key rotation.
    """
    if isinstance(apks, (bytes, bytearray, memoryview)) or isinstance(apks, Mapping):
        items = [apks]
    elif isinstance(apks, (list, tuple)):
        items = list(apks)
    else:
        raise TypeError("apks must be bytes, a mapping, or a sequence of them")
    profiles: list[dict[str, Any]] = []
    for index, item in enumerate(items[:MAX_ENTRIES]):
        info = _apk_info(item)
        fingerprints = sorted({block["sha256"] for block in info["signature_files"]})
        profiles.append(
            {
                "index": index,
                "name": _clip(_text__w3_16c(item.get("name"))) if isinstance(item, Mapping) else None,
                "fingerprints": fingerprints,
                "signature_files": [block["name"] for block in info["signature_files"]],
            }
        )
    comparisons: list[dict[str, Any]] = []
    for left_index, left in enumerate(profiles):
        for right_index in range(left_index + 1, len(profiles)):
            right = profiles[right_index]
            shared = sorted(set(left["fingerprints"]) & set(right["fingerprints"]))
            comparisons.append(
                {
                    "left": left_index,
                    "right": right_index,
                    "same": bool(shared),
                    "shared_fingerprints": shared,
                    "left_only": sorted(set(left["fingerprints"]) - set(right["fingerprints"])),
                    "right_only": sorted(set(right["fingerprints"]) - set(left["fingerprints"])),
                }
            )
    return {
        "schema": SCHEMA__w3_16c,
        "count": len(profiles),
        "items": profiles,
        "comparisons": comparisons,
        "consistent": all(item["same"] for item in comparisons) if comparisons else None,
    }


# ---------------------------------------------------------------------------
# G-0797 -- architecture compatibility
# ---------------------------------------------------------------------------


def architecture_report(binaries: Any) -> dict[str, Any]:
    """G-0797: compare declared architecture with observed binary metadata.

    The observed side comes from PE/ELF/Mach-O/WASM/DEX/Java headers; the
    declared side comes from explicit ``architecture``/``machine``/``format``
    fields. An undeclared field is never filled in from the other side, and a
    mismatch is a finding, not a reason to reject the buffer.
    """
    if isinstance(binaries, (bytes, bytearray, memoryview)) or isinstance(binaries, Mapping):
        items = [binaries]
    elif isinstance(binaries, (list, tuple)):
        items = list(binaries)
    else:
        raise TypeError("binaries must be bytes, a mapping, or a sequence of them")
    samples: list[dict[str, Any]] = []
    for index, item in enumerate(items[:MAX_ENTRIES]):
        mapping = item if isinstance(item, Mapping) else {}
        raw = _raw_value(item, ("data", "bytes", "raw", "content", "sample"))
        observed = _detect_arch(raw) if raw is not None else {"machine": "unknown", "bits": None, "endian": "", "format": "unknown"}
        declared_value = _first__w3_16c(mapping, ("architecture", "arch", "machine", "cpu"))
        if isinstance(declared_value, Mapping):
            declared_machine = _machine_name(_first__w3_16c(declared_value, ("machine", "arch", "cpu", "name")))
            declared_bits = _size__w3_16c(_first__w3_16c(declared_value, ("bits", "word_size")))
        else:
            declared_machine = _machine_name(declared_value) if declared_value else "unknown"
            declared_bits = _size__w3_16c(_first__w3_16c(mapping, ("bits", "word_size")))
        declared_format = _slug(_first__w3_16c(mapping, ("file_format", "format", "kind"))) or None
        reasons: list[str] = []
        if declared_machine != "unknown" and observed["machine"] != "unknown" and declared_machine != observed["machine"]:
            reasons.append(f"declared machine {declared_machine} differs from observed {observed['machine']}")
        if declared_bits is not None and observed["bits"] is not None and declared_bits != observed["bits"]:
            reasons.append(f"declared {declared_bits}-bit image but header says {observed['bits']}-bit")
        if declared_format and observed["format"] != "unknown" and declared_format != observed["format"]:
            reasons.append(f"declared format {declared_format} differs from observed {observed['format']}")
        if declared_machine == "unknown" and observed["machine"] != "unknown" and not declared_format:
            reasons.append("architecture was not declared; observed value is informational only")
        samples.append(
            {
                "index": index,
                "name": _clip(_text__w3_16c(_first__w3_16c(mapping, ("name", "file_name", "path")))),
                "declared": {"machine": declared_machine, "bits": declared_bits, "format": declared_format},
                "observed": observed,
                "compatible": not any("differs" in reason for reason in reasons),
                "reasons": reasons,
            }
        )
    return {
        "schema": SCHEMA__w3_16c,
        "count": len(samples),
        "samples": samples,
        "all_compatible": all(sample["compatible"] for sample in samples),
    }


# ---------------------------------------------------------------------------
# G-0798 -- parser provenance
# ---------------------------------------------------------------------------


def parser_provenance(external: Any = None, *, include_stdlib: bool = True) -> dict[str, Any]:
    """G-0798: record which parsers were used and their exact versions.

    Only versions explicitly supplied in ``external`` are recorded; the module
    never probes the environment for third-party tools or guesses a version
    from a file name. ``external`` accepts a mapping ``{name: version}`` or a
    sequence of ``{name, version, role, source}`` mappings. The built-in list
    describes the standard-library readers used by this module and the running
    Python version.
    """
    declared: list[dict[str, Any]] = []
    if external is not None:
        if isinstance(external, Mapping):
            for name, version in external.items():
                if not _text__w3_16c(name):
                    continue
                declared.append(
                    {
                        "name": _clip(_text__w3_16c(name)),
                        "version": _clip(_text__w3_16c(version)),
                        "role": "",
                        "source": "declared-by-operator",
                    }
                )
        elif isinstance(external, (list, tuple)):
            for item in external[:MAX_ENTRIES]:
                if not isinstance(item, Mapping) or not _text__w3_16c(item.get("name")):
                    continue
                declared.append(
                    {
                        "name": _clip(_text__w3_16c(item.get("name"))),
                        "version": _clip(_text__w3_16c(item.get("version"))),
                        "role": _clip(_text__w3_16c(item.get("role"))),
                        "source": _clip(_text__w3_16c(item.get("source"))) or "declared-by-operator",
                    }
                )
        else:
            raise TypeError("external must be a mapping or a sequence of mappings")
    builtins: list[dict[str, Any]] = []
    if include_stdlib:
        builtins = [
            {"name": "python", "version": platform.python_version(), "role": "runtime"},
            {"name": "struct", "version": "stdlib", "role": "binary header decoding"},
            {"name": "hashlib", "version": "stdlib", "role": "local fingerprints"},
            {"name": "zipfile", "version": "stdlib", "role": "APK ZIP reader"},
            {"name": "xml.etree.ElementTree", "version": "stdlib", "role": "plain-text manifest reader"},
        ]
    return {
        "schema": SCHEMA__w3_16c,
        "python_version": platform.python_version(),
        "builtin": builtins,
        "external": declared,
        "notes": [
            "External parser versions are recorded only when explicitly declared.",
            "No external parser was executed by this module.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0799 -- exportable analysis project
# ---------------------------------------------------------------------------


def build_analysis_project(artifacts: Any, *, analyses: Any = None, as_bytes: bool = False) -> dict[str, Any] | bytes:
    """G-0799: build an exportable project with offsets, hashes and references.

    ``artifacts`` accepts one mapping, raw bytes, or a sequence of either.
    ``analyses`` is a mapping from artifact id to a list of analysis records
    produced by this module; records carrying ``offset``, ``start``, ``name``
    or ``sha256`` are surfaced in the project's ``findings`` list. Every
    reference is an index into ``artifacts``, never a guessed path.
    """
    if artifacts is None:
        items: list[Any] = []
    elif isinstance(artifacts, (bytes, bytearray, memoryview)) or isinstance(artifacts, Mapping):
        items = [artifacts]
    elif isinstance(artifacts, (list, tuple)):
        items = list(artifacts)
    else:
        raise TypeError("artifacts must be bytes, a mapping, or a sequence of them")
    entries: list[dict[str, Any]] = []
    for index, item in enumerate(items[:MAX_ENTRIES]):
        mapping = item if isinstance(item, Mapping) else {}
        raw = _raw_value(item, ("data", "bytes", "raw", "content", "sample"))
        hashes: dict[str, str] = {}
        supplied = mapping.get("hashes")
        if isinstance(supplied, Mapping):
            for key in ("md5", "sha1", "sha256", "sha512"):
                value = supplied.get(key)
                if _text__w3_16c(value):
                    hashes[key] = _clip(_text__w3_16c(value).lower(), 200)
        if raw is not None:
            for algorithm in ("md5", "sha1", "sha256"):
                hashes.setdefault(algorithm, hashlib.new(algorithm, raw).hexdigest())
        identifier = _clip(_text__w3_16c(_first__w3_16c(mapping, ("id", "artifact_id", "sha256", "name")))) or f"artifact-{index}"
        offsets = []
        table = _sections(mapping.get("sections"))
        for section in table:
            offsets.append(
                {
                    "name": section["name"],
                    "offset": section["offset"],
                    "size": section["size"],
                    "address": section["address"],
                }
            )
        entries.append(
            {
                "id": identifier,
                "index": index,
                "name": _clip(_text__w3_16c(_first__w3_16c(mapping, ("name", "file_name", "path")))),
                "format": _slug(_first__w3_16c(mapping, ("file_format", "format", "kind"))) or (_detect_arch(raw)["format"] if raw else "unknown"),
                "size_bytes": _size__w3_16c(_first__w3_16c(mapping, ("size_bytes", "size", "file_size"))) if raw is None else len(raw),
                "hashes": hashes,
                "sections": offsets,
            }
        )

    supplied_analyses = analyses if isinstance(analyses, Mapping) else {}
    findings: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    by_id = {entry["id"]: entry["index"] for entry in entries}
    for key, value in (list(supplied_analyses.items())[:MAX_ENTRIES] if isinstance(supplied_analyses, Mapping) else []):
        records = value if isinstance(value, (list, tuple)) else [value]
        target = by_id.get(_text__w3_16c(key))
        if target is None:
            references.append({"from": None, "to": _clip(_text__w3_16c(key)), "reason": "unknown artifact id"})
            continue
        for record in records[:MAX_ENTRIES]:
            if not isinstance(record, Mapping):
                continue
            offset = _size__w3_16c(_first__w3_16c(record, ("offset", "start", "file_offset")))
            finding = {
                "artifact": target,
                "kind": _clip(_text__w3_16c(_first__w3_16c(record, ("kind", "type", "name", "section")))) or "observation",
                "offset": offset,
                "size": _size__w3_16c(_first__w3_16c(record, ("size", "end"))),
                "sha256": _clip(_text__w3_16c(record.get("sha256"))) or None,
            }
            findings.append(finding)
    project: dict[str, Any] = {
        "schema": SCHEMA__w3_16c,
        "artifacts": entries,
        "findings": findings[:MAX_ENTRIES],
        "references": references[:MAX_ENTRIES],
        "notes": [
            "Offsets are file offsets supplied by the analyzers; no address is inferred here.",
            "No sample was executed and no archive was extracted to disk.",
        ],
    }
    if as_bytes:
        return json.dumps(project, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return project


# ---------------------------------------------------------------------------
# G-0800 -- benign corpus validation
# ---------------------------------------------------------------------------


def validate_corpus(corpus: Any) -> dict[str, Any]:
    """G-0800: run the static recognizers over a synthetic benign corpus.

    ``corpus`` is a mapping ``{name: bytes}`` or ``{name: {data, format,
    architecture}}`` held in memory; no directory is walked and no sample is
    executed. Each entry is checked only for recognition/format agreement. A
    successful run means "the parser recognized the declared format", not
    "the file is benign".
    """
    if not isinstance(corpus, Mapping):
        raise TypeError("corpus must be a mapping of names to byte buffers or descriptors")
    samples: list[dict[str, Any]] = []
    architectures: set[str] = set()
    formats: set[str] = set()
    for name, value in list(corpus.items())[:MAX_ENTRIES]:
        mapping = value if isinstance(value, Mapping) else {}
        raw = _raw_value(value, ("data", "bytes", "raw", "content", "sample"))
        expected_format = _slug(_first__w3_16c(mapping, ("format", "file_format", "kind"))) or None
        expected_arch = _machine_name(_first__w3_16c(mapping, ("architecture", "arch", "machine"))) if _first__w3_16c(mapping, ("architecture", "arch", "machine")) else None
        issues: list[str] = []
        if raw is None:
            issues.append("no byte buffer supplied")
            detected_format, detected_arch = None, "unknown"
        else:
            detected = _detect_arch(raw)
            detected_format, detected_arch = detected["format"], _machine_name(detected["machine"])
            formats.add(detected_format)
            architectures.add(detected_arch)
        if expected_format and detected_format and expected_format != detected_format:
            issues.append(f"expected format {expected_format}, recognized {detected_format}")
        if expected_arch and expected_arch != "unknown" and detected_arch != "unknown" and expected_arch != detected_arch:
            issues.append(f"expected architecture {expected_arch}, recognized {detected_arch}")
        samples.append(
            {
                "name": _clip(_text__w3_16c(name)),
                "expected_format": expected_format,
                "expected_architecture": expected_arch,
                "recognized_format": detected_format,
                "recognized_architecture": detected_arch,
                "ok": not issues,
                "issues": issues,
            }
        )
    passed = sum(1 for sample in samples if sample["ok"])
    return {
        "schema": SCHEMA__w3_16c,
        "count": len(samples),
        "passed": passed,
        "failed": len(samples) - passed,
        "architectures": sorted(architectures),
        "formats": sorted(formats),
        "samples": samples,
        "notes": ["Structural recognition only; no sample was executed or classified as benign."],
    }


__all__ = [
    "SCHEMA",
    "MAX_INPUT_BYTES",
    "entropy_regions",
    "pe_overlays",
    "abnormal_padding",
    "compare_toolchains",
    "wasm_sections",
    "validate_wasm",
    "java_class",
    "dex_header",
    "dotnet_metadata",
    "msi_tables",
    "apk_package",
    "compare_apk_signatures",
    "architecture_report",
    "parser_provenance",
    "build_analysis_project",
    "validate_corpus",
]
