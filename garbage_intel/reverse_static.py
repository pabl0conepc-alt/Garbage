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
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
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
