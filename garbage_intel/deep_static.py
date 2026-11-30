"""Deep static binary inspection helpers (catalog area 16, G-0785..G-0800).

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

import hashlib
import io
import json
import math
import platform
import re
import struct
import zipfile
from collections.abc import Mapping, Sequence
from typing import Any

SCHEMA = "garbage-deep-static/1"

# Hard resource bounds. Inputs are held in memory by the caller; these caps
# keep a hostile header from turning a small buffer into a huge allocation.
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_ENTROPY_BYTES = 8 * 1024 * 1024
MAX_SECTIONS = 512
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


class _Truncated(ValueError):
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


def _text(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _int(value: Any) -> int | None:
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


def _size(value: Any) -> int | None:
    number = _int(value)
    return number if number is not None and number >= 0 else None


def _first(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value is not None and value != "":
            return value
    return None


def _slug(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _text(value).lower())


def _clip(value: str, limit: int = MAX_NAME_CHARS) -> str:
    return value[:limit]


def _at(data: bytes, offset: int, length: int) -> bytes:
    if offset < 0 or length < 0 or offset + length > len(data):
        raise _Truncated(f"need {length} byte(s) at offset {offset}")
    return data[offset : offset + length]


def _u8(data: bytes, offset: int) -> int:
    return _at(data, offset, 1)[0]


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack("<H", _at(data, offset, 2))[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack("<I", _at(data, offset, 4))[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack("<Q", _at(data, offset, 8))[0]


def _uleb(data: bytes, offset: int, *, max_bytes: int = 5) -> tuple[int, int]:
    value = 0
    shift = 0
    for index in range(max_bytes):
        if offset + index >= len(data):
            raise _Truncated("truncated LEB128")
        byte = data[offset + index]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset + index + 1
        shift += 7
    raise ValueError("LEB128 value is too large")


def _name(data: bytes, offset: int) -> tuple[str, int]:
    length, cursor = _uleb(data, offset)
    if length > MAX_NAME_CHARS * 4:
        raise ValueError("name length is too large")
    return _at(data, cursor, length).decode("utf-8", errors="replace"), cursor + length


def _hexdigest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _machine_name(value: Any) -> str:
    text = _text(value)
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
    for item in candidates[:MAX_SECTIONS]:
        if not isinstance(item, Mapping):
            continue
        offset = _size(_first(item, ("offset", "file_offset", "raw_pointer", "raw_offset", "start")))
        size = _size(_first(item, ("size", "raw_size", "length")))
        if offset is None or size is None:
            continue
        result.append(
            {
                "name": _clip(_text(_first(item, ("name", "section", "section_name")))),
                "offset": offset,
                "size": size,
                "address": _size(_first(item, ("address", "virtual_address", "virtualAddress", "vma"))),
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
        pe = _u32(data, 0x3C)
        if _at(data, pe, 4) != b"PE\0\0":
            info["issues"].append("missing PE signature")
            return info
        coff = pe + 4
        machine = _u16(data, coff)
        info["machine"] = _PE_MACHINES.get(machine, f"0x{machine:04x}")
        info["timestamp"] = _u32(data, coff + 4)
        count = _u16(data, coff + 2)
        info["characteristics"] = _u16(data, coff + 18)
        optional_size = _u16(data, coff + 16)
        optional = coff + 20
        magic = _u16(data, optional)
        if magic == 0x10B:
            info["bits"] = 32
        elif magic == 0x20B:
            info["bits"] = 64
        info["size_of_headers"] = _u32(data, optional + 60)
        directories = 0
        directory_offset = optional + (96 if info["bits"] == 32 else 112)
        if info["bits"] in (32, 64):
            directories = min(_u32(data, optional + (92 if info["bits"] == 32 else 108)), 16)
        for index in range(directories):
            rva = _u32(data, directory_offset + index * 8)
            size = _u32(data, directory_offset + index * 8 + 4)
            info["data_directories"].append({"index": index, "rva": rva, "size": size})

        sections: list[dict[str, Any]] = []
        for index in range(min(count, MAX_SECTIONS)):
            header = optional + optional_size + index * 40
            raw_name = _at(data, header, 8).rstrip(b"\0")
            sections.append(
                {
                    "name": raw_name.decode("ascii", errors="replace"),
                    "address": _u32(data, header + 12),
                    "virtual_size": _u32(data, header + 8),
                    "offset": _u32(data, header + 20),
                    "size": _u32(data, header + 16),
                }
            )
        info["sections"] = sections
    except _Truncated as exc:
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
            bits = 64 if _u8(data, 4) == 2 else 32 if _u8(data, 4) == 1 else None
            result["bits"] = bits
            result["endian"] = "big" if _u8(data, 5) == 2 else "little"
            machine = _u16(data, 18)
            result["machine"] = _ELF_MACHINES.get(machine, f"0x{machine:04x}")
        elif fmt == "macho":
            magic = _u32(data, 0)
            result["endian"] = "little" if magic in (0xFEEDFACF, 0xFEEDFACE) else "big"
            cpu = _u32(data, 4)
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
        "format": _slug(_first(mapping, ("file_format", "format", "kind"))) or None,
        "machine": "",
        "bits": _size(_first(mapping, ("bits", "word_size"))),
        "endian": _text(_first(mapping, ("endian", "endianness"))).lower(),
        "compiler": _clip(_text(_first(mapping, ("compiler", "toolchain", "producer")))),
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
        supplied = _first(mapping, ("machine", "cpu", "arch", "architecture"))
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
        section_id = _u8(data, cursor)
        cursor += 1
        try:
            size, cursor = _uleb(data, cursor)
        except (ValueError, _Truncated) as exc:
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
        except (ValueError, _Truncated) as exc:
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
    count, cursor = _uleb(payload, 0)
    result: list[dict[str, Any]] = []
    for _ in range(min(count, MAX_ENTRIES)):
        module, cursor = _name(payload, cursor)
        field, cursor = _name(payload, cursor)
        kind = _u8(payload, cursor)
        cursor += 1
        detail: Any = None
        if kind in (0, 4):
            detail, cursor = _uleb(payload, cursor)
        elif kind in (1, 2):
            if kind == 1:
                cursor += 1  # element type
            flags, cursor = _uleb(payload, cursor)
            minimum, cursor = _uleb(payload, cursor)
            maximum = None
            if flags & 1:
                maximum, cursor = _uleb(payload, cursor)
            detail = {"minimum": minimum, "maximum": maximum}
        elif kind == 3:
            detail = {"type": _u8(payload, cursor), "mutable": bool(_u8(payload, cursor + 1))}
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
    count, cursor = _uleb(payload, 0)
    result: list[dict[str, Any]] = []
    for _ in range(min(count, MAX_ENTRIES)):
        name, cursor = _name(payload, cursor)
        kind = _u8(payload, cursor)
        index, cursor = _uleb(payload, cursor + 1)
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
    result["version"] = _u32(payload, 4)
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
                function_count, _ = _uleb(_as_bytes(data), start)
            except (ValueError, _Truncated) as exc:
                issues.append(f"function section: {exc}")
    code_bodies = None
    code_section = by_id.get(10)
    if code_section:
        start = code_section["offset"]
        if code_section["size"] == 0:
            issues.append("code section is empty")
        else:
            try:
                code_bodies, _ = _uleb(_as_bytes(data), start)
            except (ValueError, _Truncated) as exc:
                issues.append(f"code section: {exc}")
        if function_count is not None and code_bodies != function_count:
            issues.append(
                f"function section declares {function_count} function(s) but code section has {code_bodies} body/bodies"
            )
    if by_id.get(8) and not by_id.get(3):
        issues.append("start section present without a function section")
    summary = {
        "schema": SCHEMA,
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
            tag = _u8(payload, cursor)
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
                value = {"reference_kind": _u8(payload, cursor), "reference_index": be16(cursor + 1)}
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
    except (ValueError, _Truncated) as exc:
        issues.append(f"truncated or invalid class file: {exc}")
    return result


# ---------------------------------------------------------------------------
# G-0792 -- DEX
# ---------------------------------------------------------------------------


def _mutf8(raw: bytes) -> str:
    return raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace")


def _dex_string(payload: bytes, index: int) -> str:
    length, cursor = _uleb(payload, index)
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
        file_size = _u32(payload, 0x20)
        endian = _u32(payload, 0x28)
        result["endian_tag"] = f"0x{endian:08x}"
        if 0x12345678 != endian != 0x78563412:
            issues.append(f"unexpected endian tag 0x{endian:08x}")
        if file_size > len(payload):
            issues.append("header declares a file size larger than the buffer")
        string_count, string_off = _u32(payload, 0x38), _u32(payload, 0x3C)
        type_count, type_off = _u32(payload, 0x40), _u32(payload, 0x44)
        proto_count, proto_off = _u32(payload, 0x48), _u32(payload, 0x4C)
        _u32(payload, 0x50)  # field_ids_size
        _u32(payload, 0x54)  # field_ids_off
        method_count, method_off = _u32(payload, 0x58), _u32(payload, 0x5C)
        class_count, class_off = _u32(payload, 0x60), _u32(payload, 0x64)
        result["string_count"] = string_count
        result["type_count"] = type_count
        result["method_count"] = method_count

        def string_at(index: int) -> str:
            if index >= string_count or string_off + index * 4 + 4 > len(payload):
                raise _Truncated("string id index out of range")
            return _dex_string(payload, _u32(payload, string_off + index * 4))

        def type_at(index: int) -> str:
            if index >= type_count or type_off + index * 4 + 4 > len(payload):
                raise _Truncated("type id index out of range")
            return string_at(_u32(payload, type_off + index * 4))

        for index in range(min(class_count, MAX_ENTRIES)):
            header_offset = class_off + index * 32
            if header_offset + 32 > len(payload):
                issues.append("class_def table extends past the buffer")
                break
            descriptor = type_at(_u32(payload, header_offset))
            access_flags = _u32(payload, header_offset + 4)
            result["classes"].append(
                {"descriptor": descriptor, "access_flags": access_flags}
            )
        for index in range(min(method_count, MAX_ENTRIES)):
            item = method_off + index * 8
            if item + 8 > len(payload):
                issues.append("method_id table extends past the buffer")
                break
            owner = type_at(_u16(payload, item))
            proto_index = _u16(payload, item + 2)
            name = string_at(_u32(payload, item + 4))
            returns = ""
            parameters: list[str] = []
            if proto_index < proto_count and proto_off + proto_index * 12 + 12 <= len(payload):
                returns = type_at(_u32(payload, proto_off + proto_index * 4 + 4))
                parameters_offset = _u32(payload, proto_off + proto_index * 4 + 8)
                if parameters_offset and parameters_offset + 4 <= len(payload):
                    count, cursor = _uleb(payload, parameters_offset)
                    for _ in range(min(count, 32)):
                        parameter_type, cursor = _uleb(payload, cursor)
                        parameters.append(type_at(parameter_type))
            result["methods"].append(
                {
                    "class": owner,
                    "name": name,
                    "returns": returns,
                    "parameters": parameters,
                }
            )
    except (ValueError, _Truncated) as exc:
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
        _u32(payload, offset)  # reserved
        major, minor = _u16(payload, offset + 4), _u16(payload, offset + 6)
        heap_sizes = _u8(payload, offset + 8)
        valid = _u64(payload, offset + 10)
        _u64(payload, offset + 18)  # sorted mask
        cursor = offset + 26
        rows: dict[int, int] = {}
        for table_id in range(64):
            if valid & (1 << table_id):
                rows[table_id] = _u32(payload, cursor)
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
                    index = _u16(payload, entry + position) if width == 2 else _u32(payload, entry + position)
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
    except (ValueError, _Truncated) as exc:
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
        runtime_major, runtime_minor = _u16(payload, cli_offset + 4), _u16(payload, cli_offset + 6)
        result["runtime_version"] = f"{runtime_major}.{runtime_minor}"
        result["flags"] = _u32(payload, cli_offset + 16)
        metadata_rva, metadata_size = _u32(payload, cli_offset + 8), _u32(payload, cli_offset + 12)
        metadata_offset = _rva_to_offset(metadata_rva, info["sections"])
        if metadata_offset is None:
            issues.append("metadata RVA is not covered by any section")
            return result
        if _at(payload, metadata_offset, 4) != b"BSJB":
            issues.append("missing metadata root signature")
            return result
        version_length = _u32(payload, metadata_offset + 12)
        if version_length > 4096:
            issues.append("metadata version string is too large")
            return result
        version = _at(payload, metadata_offset + 16, version_length).rstrip(b"\0")
        cursor = metadata_offset + 16 + version_length
        cursor += 2  # flags
        stream_count = _u16(payload, cursor)
        cursor += 2
        cursor += (-(cursor - metadata_offset)) % 4
        streams: dict[str, dict[str, Any]] = {}
        for _ in range(min(stream_count, MAX_SECTIONS)):
            stream_offset = _u32(payload, cursor)
            stream_size = _u32(payload, cursor + 4)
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
    except (ValueError, _Truncated) as exc:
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
        major = _u16(data, 0x1A)
        result["major_version"] = major
        sector_size = 4096 if major == 4 else 512
        result["sector_size"] = sector_size
        fat_count = _u32(data, 0x2C)
        first_directory = _u32(data, 0x30)
        first_mini_fat = _u32(data, 0x3C)
        mini_fat_count = _u32(data, 0x40)
        first_difat = _u32(data, 0x44)
        difat_count = _u32(data, 0x48)
        difat = [_u32(data, 0x4C + 4 * index) for index in range(min(109, fat_count))]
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
                difat.append(_u32(data, base + index * 4))
            difat_sector = _u32(data, base + sector_size - 4)
        fat: list[int] = []
        for sector in difat[:fat_count]:
            if sector >= _ENDOFCHAIN:
                continue
            base = 512 + sector * sector_size
            for index in range(sector_size // 4):
                fat.append(_u32(data, base + index * 4))
        result["fat_entries"] = len(fat)
        directory = _cfb_read_chain(data, sector_size, fat, first_directory, None)
        entries: list[dict[str, Any]] = []
        for offset in range(0, len(directory) - 127, 128):
            name_length = _u16(directory, offset + 64)
            if name_length < 2 or name_length > 64:
                continue
            name = directory[offset : offset + name_length - 2].decode("utf-16-le", errors="replace")
            entries.append(
                {
                    "name": name,
                    "type": directory[offset + 66],
                    "left": _u32(directory, offset + 68),
                    "right": _u32(directory, offset + 72),
                    "child": _u32(directory, offset + 76),
                    "start": _u32(directory, offset + 116),
                    "size": _u64(directory, offset + 120),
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
        if _u16(blob, 0) != 0xFFFE:
            return result
        count = _u32(blob, 24)
        for index in range(min(count, 8)):
            base = 28 + index * 20
            set_offset = _u32(blob, base + 16)
            total = _u32(blob, set_offset)
            properties = _u32(blob, set_offset + 4)
            cursor = set_offset + 8
            for _ in range(min(properties, 128)):
                identifier = _u32(blob, cursor)
                kind = _u32(blob, cursor + 4)
                cursor += 8
                if identifier == 1 and kind == 2:
                    cursor += 4
                    continue
                name = _SUMMARY_NAMES.get(identifier)
                value: Any = None
                if kind == 2:  # LPSTR
                    length = _u32(blob, cursor)
                    value = _at(blob, cursor + 4, max(length - 1, 0)).decode("latin-1", errors="replace")
                    cursor += 4 + length
                elif kind == 30:  # LPWSTR
                    length = _u32(blob, cursor)
                    value = _at(blob, cursor + 4, max(length - 1, 0) * 2).decode("utf-16-le", errors="replace")
                    cursor += 4 + length * 2
                elif kind in (3, 19):
                    value = _u32(blob, cursor)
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
                "name": _clip(_text(item.get("name"))) if isinstance(item, Mapping) else None,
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
        "schema": SCHEMA,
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
        declared_value = _first(mapping, ("architecture", "arch", "machine", "cpu"))
        if isinstance(declared_value, Mapping):
            declared_machine = _machine_name(_first(declared_value, ("machine", "arch", "cpu", "name")))
            declared_bits = _size(_first(declared_value, ("bits", "word_size")))
        else:
            declared_machine = _machine_name(declared_value) if declared_value else "unknown"
            declared_bits = _size(_first(mapping, ("bits", "word_size")))
        declared_format = _slug(_first(mapping, ("file_format", "format", "kind"))) or None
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
                "name": _clip(_text(_first(mapping, ("name", "file_name", "path")))),
                "declared": {"machine": declared_machine, "bits": declared_bits, "format": declared_format},
                "observed": observed,
                "compatible": not any("differs" in reason for reason in reasons),
                "reasons": reasons,
            }
        )
    return {
        "schema": SCHEMA,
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
                if not _text(name):
                    continue
                declared.append(
                    {
                        "name": _clip(_text(name)),
                        "version": _clip(_text(version)),
                        "role": "",
                        "source": "declared-by-operator",
                    }
                )
        elif isinstance(external, (list, tuple)):
            for item in external[:MAX_ENTRIES]:
                if not isinstance(item, Mapping) or not _text(item.get("name")):
                    continue
                declared.append(
                    {
                        "name": _clip(_text(item.get("name"))),
                        "version": _clip(_text(item.get("version"))),
                        "role": _clip(_text(item.get("role"))),
                        "source": _clip(_text(item.get("source"))) or "declared-by-operator",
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
        "schema": SCHEMA,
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
                if _text(value):
                    hashes[key] = _clip(_text(value).lower(), 200)
        if raw is not None:
            for algorithm in ("md5", "sha1", "sha256"):
                hashes.setdefault(algorithm, hashlib.new(algorithm, raw).hexdigest())
        identifier = _clip(_text(_first(mapping, ("id", "artifact_id", "sha256", "name")))) or f"artifact-{index}"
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
                "name": _clip(_text(_first(mapping, ("name", "file_name", "path")))),
                "format": _slug(_first(mapping, ("file_format", "format", "kind"))) or (_detect_arch(raw)["format"] if raw else "unknown"),
                "size_bytes": _size(_first(mapping, ("size_bytes", "size", "file_size"))) if raw is None else len(raw),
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
        target = by_id.get(_text(key))
        if target is None:
            references.append({"from": None, "to": _clip(_text(key)), "reason": "unknown artifact id"})
            continue
        for record in records[:MAX_ENTRIES]:
            if not isinstance(record, Mapping):
                continue
            offset = _size(_first(record, ("offset", "start", "file_offset")))
            finding = {
                "artifact": target,
                "kind": _clip(_text(_first(record, ("kind", "type", "name", "section")))) or "observation",
                "offset": offset,
                "size": _size(_first(record, ("size", "end"))),
                "sha256": _clip(_text(record.get("sha256"))) or None,
            }
            findings.append(finding)
    project: dict[str, Any] = {
        "schema": SCHEMA,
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
        expected_format = _slug(_first(mapping, ("format", "file_format", "kind"))) or None
        expected_arch = _machine_name(_first(mapping, ("architecture", "arch", "machine"))) if _first(mapping, ("architecture", "arch", "machine")) else None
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
                "name": _clip(_text(name)),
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
        "schema": SCHEMA,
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
