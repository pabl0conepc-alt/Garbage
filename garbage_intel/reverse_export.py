"""Offline bridge to an external Ghidra installation (catalog area 16).

This module only converts metadata that GARBAGE already collected and results
that the analyst voluntarily exports from Ghidra. It never reverse engineers
a sample, never executes a sample and never opens a network connection:

* ``export_for_ghidra`` builds a JSON-serializable manifest with the hashes,
  file format and architecture of one or more artifacts;
* ``import_ghidra_json`` and ``import_ghidra_csv`` normalize the functions an
  analyst brought back from Ghidra into ``{name, address, size, section}``;
* ``map_functions_to_offsets`` associates those functions with file offsets
  and sections of the original binary using the section table supplied with
  the artifact.

Addresses and sizes are normalized to integers. A string address is decimal
unless it has a ``0x`` prefix or a trailing ``h`` (Ghidra's hexadecimal form).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

# Manifest schema reported to whoever consumes the export. The version lets a
# future reader refuse an incompatible shape instead of guessing.
SCHEMA = "garbage-ghidra-export/1"

_MAX_SECTIONS = 512
_MAX_FUNCTIONS = 50_000
_MAX_SEARCH_DEPTH = 6

_HASH_ALIASES = {
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "sha3_256": "sha3-256",
    "blake2b": "blake2b",
    "tlsh": "tlsh",
    "ssdeep": "ssdeep",
}

_FORMAT_ALIASES = {
    "elf": "elf",
    "elf32": "elf",
    "elf64": "elf",
    "pe": "pe",
    "pe32": "pe",
    "portableexecutable": "pe",
    "macho": "macho",
    "mach-o": "macho",
    "fat": "macho",
    "pdf": "pdf",
    "zip": "zip",
    "tar": "tar",
    "gzip": "gzip",
    "text": "text",
}

_MACHINE_ALIASES = {
    "x86-64": "x86-64",
    "x64": "x86-64",
    "amd64": "x86-64",
    "x86_64": "x86-64",
    "x86": "x86",
    "i386": "x86",
    "i686": "x86",
    "ia32": "x86",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "arm": "arm",
    "armv7": "arm",
    "mips": "mips",
    "mips64": "mips64",
    "ppc": "ppc",
    "powerpc": "ppc",
    "ppc64": "ppc64",
    "powerpc64": "ppc64",
    "riscv": "riscv",
    "riscv64": "riscv64",
    "sparc": "sparc",
    "s390": "s390",
    "ia64": "ia64",
    "superh": "superh",
    "loongarch": "loongarch",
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
    "sparc": 32,
    "s390": 64,
}

# Hints only: the manifest is not a Ghidra project and does not select a
# language by itself. An analyst can override these when loading the sample.
_LANGUAGE_HINTS = {
    ("x86-64", "little"): "x86:LE:64:default",
    ("x86-64", "big"): "x86:BE:64:default",
    ("x86", "little"): "x86:LE:32:default",
    ("x86", "big"): "x86:BE:32:default",
    ("aarch64", "little"): "AARCH64:LE:64:v8A",
    ("aarch64", "big"): "AARCH64:BE:64:v8A",
    ("arm", "little"): "ARM:LE:32:v7",
    ("arm", "big"): "ARM:BE:32:v7",
    ("mips", "little"): "MIPS:LE:32:default",
    ("mips", "big"): "MIPS:BE:32:default",
    ("mips64", "little"): "MIPS:LE:64:default",
    ("mips64", "big"): "MIPS:BE:64:default",
    ("ppc", "big"): "PowerPC:BE:32:default",
    ("ppc64", "big"): "PowerPC:BE:64:default",
    ("riscv", "little"): "RISCV:LE:32:RV32G",
    ("riscv64", "little"): "RISCV:LE:64:RV64G",
}

_NAME_KEYS = ("name", "function_name", "functionName", "function", "symbol", "label", "demangled", "mangled")
_ADDRESS_KEYS = ("address", "addr", "entry", "entry_point", "entryPoint", "start", "start_address", "startAddress", "location", "offset")
_SIZE_KEYS = ("size", "length", "byte_length", "byteLength", "length_bytes", "bytes", "byte_count")
_SECTION_KEYS = ("section", "segment", "memory_block", "memoryBlock", "block", "module", "region")
_SECTION_NAME_KEYS = ("name",) + _SECTION_KEYS
_FUNCTION_LIST_KEYS = ("functions", "functionList", "function_list", "function_data", "symbols")
_SECTION_LIST_KEYS = ("sections", "sectionList", "section_list", "memory_blocks", "memoryBlocks", "segments")

_CSV_FIELDS = {
    "name": ("name", "function", "functionname", "symbol", "label", "demangled"),
    "address": ("address", "addr", "entry", "entrypoint", "location", "offset", "start", "startaddress"),
    "size": ("size", "length", "bytes", "bytecount", "numbytes", "bytecountbytes"),
    "section": ("section", "segment", "memoryblock", "block", "module", "region"),
}

_HEX_SUFFIX = re.compile(r"^[+-]?[0-9a-fA-F]+h$", re.IGNORECASE)


def _text(value: Any) -> str:
    """Return a trimmed string for common metadata values, else an empty one."""
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _int(value: Any) -> int | None:
    """Parse an integer or a decimal/hexadecimal string; None when invalid."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, Mapping):
        for key in ("value", "offset", "address", "v", "start"):
            found = _int(value.get(key))
            if found is not None:
                return found
        return None
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        if _HEX_SUFFIX.match(candidate):
            sign = -1 if candidate.startswith("-") else 1
            return sign * int(candidate.lstrip("+-")[:-1], 16)
        return int(candidate, 0) if candidate.lower().lstrip("+-").startswith("0x") else int(candidate, 10)
    except ValueError:
        return None


def _size(value: Any) -> int | None:
    number = _int(value)
    return number if number is not None and number >= 0 else None


def _digest(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return _text(value).lower()


def _hash_name(key: Any) -> str | None:
    slug = re.sub(r"[^a-z0-9]", "", _text(key).lower())
    return _HASH_ALIASES.get(slug)


def _raw_bytes(artifact: Mapping[str, Any]) -> bytes | None:
    for key in ("data", "bytes", "raw", "content", "sample"):
        value = artifact.get(key)
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
    return None


def _hashes(artifact: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    supplied = artifact.get("hashes")
    if isinstance(supplied, Mapping):
        for key, value in supplied.items():
            name = _hash_name(key)
            digest = _digest(value)
            if name and digest:
                result.setdefault(name, digest)
    for key, value in artifact.items():
        name = _hash_name(key)
        if name and name not in result:
            digest = _digest(value)
            if digest:
                result[name] = digest
    data = _raw_bytes(artifact)
    if data is not None:
        for name, algorithm in (("md5", hashlib.md5), ("sha1", hashlib.sha1), ("sha256", hashlib.sha256)):
            result.setdefault(name, algorithm(data).hexdigest())
    return result


def _first(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value is not None and value != "":
                return value
    return None


def _format(artifact: Mapping[str, Any]) -> str:
    value = _first(artifact, ("file_format", "format", "kind", "format_label", "media_type"))
    text = _text(value)
    if not text:
        return "unknown"
    slug = re.sub(r"[^a-z0-9-]", "", text.lower().replace("_", "-"))
    return _FORMAT_ALIASES.get(re.sub(r"[^a-z0-9]", "", slug), slug[:64] or "unknown")


def _binary_header(artifact: Mapping[str, Any]) -> Mapping[str, Any]:
    structure = artifact.get("structure")
    header = structure.get("header") if isinstance(structure, Mapping) else None
    if isinstance(header, Mapping):
        return header
    metadata = artifact.get("metadata")
    binary = metadata.get("binary") if isinstance(metadata, Mapping) else None
    return binary if isinstance(binary, Mapping) else {}


def _architecture(artifact: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    header = _binary_header(artifact)
    supplied = artifact.get("architecture")
    details: dict[str, Any] = {"machine": "", "bits": None, "endian": "", "ghidra_language": ""}
    raw_architecture = ""
    if isinstance(supplied, Mapping):
        raw_architecture = _text(_first(supplied, ("machine", "arch", "cpu", "name", "value")))
        details["bits"] = _size(_first(supplied, ("bits", "word_size", "wordSize")))
        details["endian"] = _text(_first(supplied, ("endian", "endianness", "byte_order"))).lower()
    else:
        raw_architecture = _text(supplied)

    raw_machine = _text(_first(header, ("machine", "cpu", "arch", "processor")))
    if not raw_machine:
        raw_machine = _text(_first(artifact, ("machine", "cpu", "arch", "processor")))
    if not raw_machine:
        raw_machine = raw_architecture
    if details["bits"] is None:
        details["bits"] = _size(_first(header, ("bits", "word_size", "wordSize")))
    if not details["endian"]:
        details["endian"] = _text(_first(header, ("endian", "endianness"))).lower()

    normalized = _MACHINE_ALIASES.get(re.sub(r"[^a-z0-9]", "", raw_machine.lower()), "")
    if not normalized:
        lowered = re.sub(r"[^a-z0-9]", "", raw_machine.lower())
        for alias in sorted(_MACHINE_ALIASES, key=len, reverse=True):
            if re.sub(r"[^a-z0-9]", "", alias) in lowered:
                normalized = _MACHINE_ALIASES[alias]
                break
    if not normalized:
        # Ghidra's own strings (e.g. "x86:LE:64:default") already carry the
        # language; keep them readable instead of inventing a canonical name.
        normalized = raw_architecture or raw_machine or "unknown"
    details["machine"] = normalized
    if details["bits"] is None:
        details["bits"] = _DEFAULT_BITS.get(normalized)
    if details["endian"] not in ("little", "big"):
        hints = _text(_first(header, ("endian", "endianness"))).lower()
        details["endian"] = "big" if "big" in hints else "little" if "little" in hints else ""
    hint = _LANGUAGE_HINTS.get((normalized, details["endian"]))
    if hint and details["bits"] in (32, 64):
        parts = hint.split(":")
        parts[2] = str(details["bits"])
        details["ghidra_language"] = ":".join(parts)
    return normalized[:64], details


def _section_dict(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    name = _text(_first(item, _SECTION_NAME_KEYS))
    address = _int(_first(item, ("address", "virtual_address", "virtualAddress", "start", "start_address", "startAddress", "base", "vma")))
    size = _size(_first(item, ("size", "virtual_size", "virtualSize", "length")))
    if size is None:
        size = _size(_first(item, ("raw_size", "rawSize")))
    if size is None:
        end = _int(_first(item, ("end", "end_address", "endAddress")))
        if address is not None and end is not None and end >= address:
            size = end - address + 1
    offset = _size(_first(item, ("offset", "file_offset", "fileOffset", "raw_pointer", "rawPointer", "raw_offset")))
    if not name and address is None and offset is None:
        return None
    return {"name": name, "address": address, "size": size, "offset": offset}


def _sections_from(artifact: Mapping[str, Any]) -> list[dict[str, Any]]:
    candidates: list[Any] = []
    supplied = artifact.get("sections")
    if isinstance(supplied, (list, tuple)):
        candidates = list(supplied)
    else:
        structure = artifact.get("structure")
        if isinstance(structure, Mapping) and isinstance(structure.get("sections"), (list, tuple)):
            candidates = list(structure["sections"])
    sections: list[dict[str, Any]] = []
    for item in candidates[:_MAX_SECTIONS]:
        section = _section_dict(item)
        if section is not None:
            sections.append(section)
    return sections


def export_for_ghidra(artifacts: Any, *, as_bytes: bool = False) -> dict[str, Any] | bytes:
    """G-0751 — build a JSON-serializable manifest for an external Ghidra session.

    ``artifacts`` may be a single artifact mapping, an iterable of mappings,
    or raw bytes (hashes are then computed locally). Each exported artifact
    exposes ``hashes``, ``file_format``, ``architecture`` and a normalized
    ``sections`` table. With ``as_bytes=True`` the manifest is returned as
    UTF-8 JSON bytes instead of a dictionary. No sample is executed.
    """
    if artifacts is None:
        raw: list[Any] = []
    elif isinstance(artifacts, (bytes, bytearray, memoryview)):
        raw = [{"data": bytes(artifacts)}]
    elif isinstance(artifacts, Mapping) and "artifacts" in artifacts:
        supplied = artifacts["artifacts"]
        raw = list(supplied) if isinstance(supplied, (list, tuple)) else []
    elif isinstance(artifacts, Mapping):
        raw = [artifacts]
    elif isinstance(artifacts, (list, tuple)):
        raw = list(artifacts)
    else:
        raise TypeError("artifacts must be a mapping, raw bytes, or a sequence of mappings")

    entries: list[dict[str, Any]] = []
    for index, artifact in enumerate(raw):
        if isinstance(artifact, (bytes, bytearray, memoryview)):
            artifact = {"data": bytes(artifact)}
        if not isinstance(artifact, Mapping):
            continue
        architecture, details = _architecture(artifact)
        name = _text(_first(artifact, ("name", "file_name", "fileName", "path", "id", "artifact_id")))
        identifier = _text(_first(artifact, ("id", "artifact_id", "file_id", "sha256", "evidence_id")))
        hashes = _hashes(artifact)
        if not identifier:
            identifier = hashes.get("sha256") or name or f"artifact-{index}"
        entry: dict[str, Any] = {
            "id": identifier[:200],
            "name": name[:300],
            "file_format": _format(artifact),
            "architecture": architecture,
            "architecture_details": details,
            "hashes": hashes,
            "size_bytes": _size(_first(artifact, ("size_bytes", "size", "file_size", "length"))),
            "sections": _sections_from(artifact),
        }
        entries.append(entry)

    manifest: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(entries),
        "artifacts": entries,
        "notes": [
            "Offline metadata only: no sample was executed and no network was used.",
            "Function names must be imported from Ghidra explicitly; none are inferred here.",
        ],
    }
    if as_bytes:
        return json.dumps(manifest, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return manifest


def _function_dict(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    name = _text(_first(item, _NAME_KEYS))
    address = _int(_first(item, _ADDRESS_KEYS))
    if not name or address is None:
        return None
    size = _size(_first(item, _SIZE_KEYS))
    section = _text(_first(item, _SECTION_KEYS))
    return {
        "name": name[:300],
        "address": address,
        "size": size if size is not None else 0,
        "section": section[:120],
    }


def _is_function_record(value: Any) -> bool:
    return isinstance(value, Mapping) and _text(_first(value, _NAME_KEYS)) != "" and _int(_first(value, _ADDRESS_KEYS)) is not None


def _find_functions(value: Any, depth: int = 0) -> list[Any]:
    if depth > _MAX_SEARCH_DEPTH:
        return []
    if isinstance(value, (list, tuple)):
        found: list[Any] = []
        for item in value[:_MAX_FUNCTIONS]:
            if _is_function_record(item):
                found.append(item)
            elif isinstance(item, Mapping):
                nested = _find_functions(item, depth + 1)
                if nested:
                    found.extend(nested)
        return found
    if not isinstance(value, Mapping):
        return []
    for key in _FUNCTION_LIST_KEYS:
        candidate = value.get(key)
        if isinstance(candidate, (list, tuple, Mapping)):
            nested = _find_functions(candidate, depth + 1)
            if nested:
                return nested
    if _is_function_record(value):
        return [value]
    for candidate in value.values():
        if isinstance(candidate, (list, tuple, Mapping)):
            nested = _find_functions(candidate, depth + 1)
            if nested:
                return nested
    return []


def import_ghidra_json(data: Any) -> list[dict[str, Any]]:
    """G-0752 — normalize functions from a Ghidra JSON export or a parsed object.

    ``data`` may be JSON text, UTF-8 JSON bytes, a dictionary or a list. The
    result is a list of ``{name, address, size, section}`` with integer
    ``address`` and ``size``; unreadable entries are skipped.
    """
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data).decode("utf-8", errors="replace")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (ValueError, TypeError) as exc:
            raise ValueError("invalid Ghidra JSON") from exc
    functions: list[dict[str, Any]] = []
    for item in _find_functions(data):
        function = _function_dict(item)
        if function is not None and len(functions) < _MAX_FUNCTIONS:
            functions.append(function)
    return functions


def _csv_header(cells: Sequence[str]) -> list[str]:
    return [re.sub(r"[^a-z0-9]", "", cell.strip().lower()) for cell in cells]


def _csv_role(slug: str) -> str | None:
    for role, aliases in _CSV_FIELDS.items():
        if slug in aliases:
            return role
    return None


def import_ghidra_csv(text: Any) -> list[dict[str, Any]]:
    """G-0752 — normalize functions from a Ghidra CSV export (text or UTF-8 bytes).

    Both headed and headless tables are accepted; commas, semicolons and tabs
    are recognized. Rows without a name or an address are skipped.
    """
    if isinstance(text, (bytes, bytearray, memoryview)):
        text = bytes(text).decode("utf-8", errors="replace")
    if not isinstance(text, str):
        raise TypeError("Ghidra CSV must be text or bytes")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = [row for row in csv.reader(io.StringIO(text), dialect) if any(cell.strip() for cell in row)]
    if not rows:
        return []

    header = _csv_header(rows[0])
    roles = [_csv_role(slug) for slug in header]
    if "address" in roles or "name" in roles:
        data_rows = rows[1:]
    else:
        # Headless table: use the first row's shape (name first by default,
        # address first when only that cell looks like a numeric address).
        sample = rows[0]
        roles = ["name", "address", "size", "section"][: len(sample)]
        if len(sample) >= 2 and _int(sample[0]) is not None and _int(sample[1]) is None:
            roles[:2] = ["address", "name"]
        data_rows = rows

    functions: list[dict[str, Any]] = []
    for row in data_rows:
        if len(functions) >= _MAX_FUNCTIONS:
            break
        item: dict[str, Any] = {}
        for index, role in enumerate(roles):
            if role and index < len(row):
                item[role] = row[index]
        function = _function_dict(item)
        if function is not None:
            functions.append(function)
    return functions


def map_functions_to_offsets(functions: Any, sections: Any) -> list[dict[str, Any]]:
    """G-0753 — associate normalized functions with file offsets in the original binary.

    ``sections`` is the section table of the artifact (Ghidra memory blocks or
    the ``virtual_address``/``raw_pointer`` table produced by file analysis).
    Each result repeats the function fields and adds ``file_offset``,
    ``section_offset`` and ``mapped``. A function outside every section stays
    ``mapped=False`` with null offsets; nothing is guessed or executed.
    """
    if isinstance(functions, Mapping):
        functions = _find_functions(functions)
    if not isinstance(functions, (list, tuple)):
        return []
    if isinstance(sections, Mapping):
        sections = _first(sections, _SECTION_LIST_KEYS) or []
    if not isinstance(sections, (list, tuple)):
        return []

    table: list[dict[str, Any]] = []
    for item in sections[:_MAX_SECTIONS]:
        section = _section_dict(item)
        if section is not None and section["address"] is not None and section["offset"] is not None:
            table.append(section)

    result: list[dict[str, Any]] = []
    for item in functions:
        function = _function_dict(item)
        if function is None:
            continue
        address = function["address"]
        matches = [
            section
            for section in table
            if section["address"] is not None
            and address >= section["address"]
            and address < section["address"] + max(section["size"] or 0, 1)
        ]
        # The narrowest containing section wins when tables overlap.
        matches.sort(key=lambda section: section["size"] if section["size"] is not None else 2**63)
        if matches:
            section = matches[0]
            section_offset = address - section["address"]
            mapped = True
            resolved_section = section["name"] or function["section"]
            file_offset = section["offset"] + section_offset
        else:
            section_offset = None
            file_offset = None
            mapped = False
            resolved_section = function["section"]
        result.append(
            {
                "name": function["name"],
                "address": address,
                "size": function["size"],
                "section": resolved_section,
                "file_offset": file_offset,
                "section_offset": section_offset,
                "mapped": mapped,
            }
        )
    return result
