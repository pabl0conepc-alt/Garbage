"""Bounded static-triage leads for suspicious samples (catalogue area 17).

This module covers G-0818 through G-0834.  Every entry point takes bytes that
the caller already has in memory and returns a JSON-ready dictionary of
*leads*.  Nothing here opens a file, runs a program, emulates or renders code,
extracts an archive to disk, follows a link, downloads anything or contacts a
person or an external service.

The parsers are intentionally shallow: they read declared headers, tables and
strings, stop at explicit ceilings, and describe what they could not read.
A name, high entropy or a declared field is a reason to look closer, not a
verdict about a sample.  Cryptographic signature verification and trust
decisions are deliberately out of scope for a standard-library-only module;
the signature helpers report *what is present* and leave verification to the
analyst's own, explicitly chosen policy.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import math
import re
import uuid
import zipfile
import zlib
from collections import Counter
from datetime import datetime
from typing import Any

from .errors import ValidationError
from .modules.legacy_formats import CompoundFile, FormatError, analyse_iso
from .modules.x509 import parse_certificate

MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_SVG_BYTES = 1024 * 1024
MAX_SECTIONS = 256
MAX_SYMBOLS = 400
MAX_ENTRIES = 400
MAX_OBJECTS = 300
MAX_CERTIFICATES = 60
MAX_CHAINS = 40
MAX_CHAIN_DEPTH = 8
MAX_RESOURCE_ENTRIES = 256
MAX_RESOURCE_DEPTH = 6
MAX_NAME = 240
MAX_STRING_BYTES = 256
MAX_SNIPPET = 500
MAX_PART_BYTES = 512 * 1024
MAX_STREAM_BYTES = 64 * 1024
MAX_DECODED_BYTES = 256 * 1024
ENTROPY_THRESHOLD = 7.2

COMMON_LIMITATIONS = (
    "Read-only inspection of the bytes supplied by the caller; nothing is executed, emulated, rendered, detonated or extracted to disk.",
    "Structural observations are leads for manual review, not proof of malicious intent or of safe behaviour.",
    "Truncated or malformed structures can hide fields that were not examined.",
)

_TRUST_POLICIES = (
    "embedded-only",
    "local-trust-anchor",
    "external-tsa",
)

_POLICY_NOTES = {
    "embedded-only": "Timestamp read only from the file; there is no external corroboration.",
    "local-trust-anchor": "A local trust anchor must be supplied explicitly by the caller; none was evaluated here.",
    "external-tsa": "An external time-stamping authority would have to be verified offline; no token was verified here.",
}

_CERT_SOURCES = ("embedded-in-sample", "local-trust-store", "user-supplied")

_NETWORK_LIBRARIES = {
    "libcurl": "HTTP client",
    "libsocket": "BSD sockets",
    "libresolv": "DNS resolution",
    "libnss_dns": "DNS resolution",
    "libnss3": "TLS (NSS)",
    "libssl": "TLS",
    "libgnutls": "TLS",
    "libwolfssl": "TLS",
    "libmbedtls": "TLS",
    "libssh": "SSH",
    "libssh2": "SSH",
    "libldap": "LDAP",
    "libpcap": "packet capture",
    "libnet": "raw network access",
    "libsmbclient": "SMB client",
}
_CRYPTO_LIBRARIES = {
    "libcrypto": "general cryptography",
    "libsodium": "general cryptography",
    "libnacl": "general cryptography",
    "libgcrypt": "general cryptography",
    "libnettle": "general cryptography",
    "libmbedcrypto": "general cryptography",
    "libtomcrypt": "general cryptography",
    "libgmp": "arbitrary-precision arithmetic",
    "libargon2": "password hashing",
    "libcrypt": "password hashing",
}
_ROUTINE_PATTERNS = (
    (
        "network",
        re.compile(
            r"^(?:socket|connect|bind|listen|accept|send|sendto|recv|recvfrom|"
            r"getaddrinfo|getnameinfo|gethostbyname\w*|gethostbyaddr\w*|"
            r"inet_pton|inet_ntop|curl_\w*|CURL\w*|SSL_\w*|ssl_\w*|"
            r"gnutls_\w*|WinHttp\w*|InternetOpen\w*|URLDownloadToFile\w*)$"
        ),
    ),
    (
        "crypto",
        re.compile(
            r"^(?:EVP_\w*|AES_\w*|RSA_\w*|SHA\d*\w*|MD5\w*|HMAC\w*|"
            r"PKCS5_\w*|RAND_bytes|sodium_\w*|gcry_\w*|mbedtls_\w*|"
            r"crypto_\w*|bcrypt\w*|argon2\w*)$"
        ),
    ),
)

_ELF_DATA_SECTIONS = frozenset(
    {".data", ".data1", ".rodata", ".rdata", ".text", ".dynstr", ".dynsym", ".got", ".plt"}
)
_PE_RESOURCE_TYPES = {
    1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog", 6: "string",
    7: "fontdir", 8: "font", 9: "accelerator", 10: "rcdata", 11: "messagetable",
    12: "groupcursor", 14: "groupicon", 16: "version", 17: "dlginclude",
    19: "plugplay", 20: "vxd", 21: "ani", 22: "clr", 23: "manifest",
}
_OLE_CLASSES = {
    "0002081000000000c000000000000046": "Excel workbook",
    "0002082000000000c000000000000046": "Excel worksheet",
    "000209ff00000000c000000000000046": "Word document",
    "00021b0200000000c000000000000046": "PowerPoint presentation",
    "0002ce0200000000c000000000000046": "Equation Editor object",
    "0003000c00000000c000000000000046": "OLE package",
    "0003000a00000000c000000000000046": "sound object",
    "0003000100000000c000000000000046": "linked object",
}
_NESTED_SUFFIXES = (
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab", ".iso",
    ".msi", ".jar", ".apk", ".docm", ".xlsm", ".pptm",
)
_OLVEBA_KEYWORDS = (
    "AutoOpen", "Auto_Open", "Document_Open", "DocumentOpen", "Workbook_Open",
    "AutoClose", "AutoExec", "Shell", "WScript.Shell", "ShellExecute", "CreateObject",
    "GetObject", "CallByName", "URLDownloadToFile", "XMLHTTP", "WinHttp", "InternetOpen",
    "Net.WebClient", "ADODB.Stream", "SaveToFile", "CreateProcess", "VirtualAlloc",
    "CreateThread", "WriteProcessMemory", "Chr(", "ChrW(", "StrReverse", "Base64",
    "FromBase64String", "Xor", "PowerShell", "cmd.exe", "mshta", "rundll32",
    "regsvr32", "certutil", "wscript", "cscript", "Environ", "ExecuteExcel4Macro",
)
_SVG_ACTIVE_ELEMENTS = frozenset(
    {"foreignobject", "use", "image", "animate", "set", "iframe", "embed", "object"}
)
_SVG_ATTRS = frozenset(
    {"type", "href", "xlink:href", "id", "class", "src", "values", "from", "to"}
)


# ---------------------------------------------------------------------------
# Shared helpers


def _bytes(value: object, *, field: str = "data", max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{field} must be bytes")
    view = memoryview(value)
    if len(view) > max_bytes:
        raise ValidationError(f"{field} exceeds the {max_bytes} byte limit")
    return bytes(view)


def _bounded_int(value: object, field: str, default: int, *, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError(f"{field} must be a non-negative integer")
    if value > maximum:
        raise ValidationError(f"{field} must not exceed {maximum}")
    return value


def _u(data: bytes, offset: int, size: int, endian: str = "little") -> int:
    if offset < 0 or size < 1 or offset + size > len(data):
        raise ValueError("structure field outside the supplied bytes")
    return int.from_bytes(data[offset : offset + size], endian)


def _name(raw: bytes, limit: int = MAX_NAME) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")[:limit].strip()


def _snippet(text: str, limit: int = MAX_SNIPPET) -> str:
    return " ".join(text.split())[:limit]


def _clean(value: object, limit: int = MAX_NAME) -> str:
    return _snippet(str(value or ""), limit)


def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    total = len(sample)
    return -sum(
        (count / total) * math.log2(count / total) for count in Counter(sample).values()
    )


def _result(idea: str, analysis: str, **fields: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "idea": idea,
        "analysis": analysis,
        "source": "bytes supplied by the caller",
        "execution": "none",
        "extraction": "none",
        "limitations": list(COMMON_LIMITATIONS),
    }
    result.update(fields)
    return result


def _library_role(libraries: dict[str, str], library: str) -> str:
    base = library.replace("\\", "/").split("/")[-1].lower()
    base = re.sub(r"\.so(?:\.\d+)*$", "", base)
    for prefix in sorted(libraries, key=len, reverse=True):
        if base.startswith(prefix):
            return libraries[prefix]
    return ""


def _routine_category(name: str) -> str:
    for category, pattern in _ROUTINE_PATTERNS:
        if pattern.fullmatch(name):
            return category
    return ""


# --- ELF tables -----------------------------------------------------------


def _elf(data: bytes) -> dict[str, Any] | None:
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    bits = 64 if data[4] == 2 else 32
    endian = "little" if data[5] == 1 else "big"
    word = 8 if bits == 64 else 4
    try:
        shoff = _u(data, 40, word, endian)
        shentsize = _u(data, 58, 2, endian)
        shnum = _u(data, 60, 2, endian)
        shstrndx = _u(data, 62, 2, endian)
    except ValueError:
        return None
    section_size = 64 if bits == 64 else 40
    sections: list[dict[str, Any]] = []
    notes: list[str] = []
    if shoff and shentsize >= section_size and shnum:
        if shoff + shnum * shentsize > len(data):
            notes.append("ELF section header table extends past the supplied bytes")
        names = b""
        if shstrndx < min(shnum, MAX_SECTIONS):
            base = shoff + shstrndx * shentsize
            if base + shentsize <= len(data):
                # The section header at e_shstrndx *describes* the string
                # table: its sh_offset/sh_size are the table's location.
                name_offset = _u(data, base + (24 if bits == 64 else 16), word, endian)
                name_size = _u(data, base + (32 if bits == 64 else 20), word, endian)
                if name_offset < len(data):
                    names = data[name_offset : name_offset + min(name_size, 200_000)]
        for index in range(min(shnum, MAX_SECTIONS)):
            base = shoff + index * shentsize
            if base + section_size > len(data):
                notes.append(f"ELF section {index} is truncated")
                break
            offset_field = 24 if bits == 64 else 16
            size_field = 32 if bits == 64 else 20
            entry_field = 56 if bits == 64 else 36
            name_offset = _u(data, base, 4, endian)
            sections.append(
                {
                    "index": index,
                    "name": _name(names[name_offset:]) if name_offset < len(names) else "",
                    "type": _u(data, base + 4, 4, endian),
                    "flags": _u(data, base + 8, word, endian),
                    "offset": _u(data, base + offset_field, word, endian),
                    "size": _u(data, base + size_field, word, endian),
                    "entsize": _u(data, base + entry_field, word, endian),
                }
            )
    by_name = {item["name"]: item for item in sections if item["name"]}
    table = by_name.get(".dynstr")
    strings = b""
    if table and table["offset"] < len(data):
        strings = data[table["offset"] : table["offset"] + min(table["size"], 200_000)]

    def string_at(offset: int) -> str:
        if not strings or offset >= len(strings):
            return ""
        return _name(strings[offset:], MAX_STRING_BYTES)

    needed: list[str] = []
    soname = ""
    dynamic = by_name.get(".dynamic")
    if dynamic and dynamic["offset"] < len(data):
        step = 16 if bits == 64 else 8
        count = min(dynamic["size"] // step, MAX_ENTRIES)
        for index in range(count):
            base = dynamic["offset"] + index * step
            if base + step > len(data):
                break
            tag = _u(data, base, word, endian)
            value = _u(data, base + word, word, endian)
            if tag == 1:  # DT_NEEDED
                item = string_at(value)
                if item and item not in needed:
                    needed.append(item)
            elif tag == 14:  # DT_SONAME
                soname = string_at(value)

    symbols: list[dict[str, Any]] = []
    dynsym = by_name.get(".dynsym")
    if dynsym and dynsym["offset"] < len(data):
        step = dynsym["entsize"] or (24 if bits == 64 else 16)
        if step >= (24 if bits == 64 else 16):
            for index in range(min(dynsym["size"] // step, MAX_SYMBOLS)):
                base = dynsym["offset"] + index * step
                if base + step > len(data):
                    break
                symbol_name = string_at(_u(data, base, 4, endian))
                info = data[base + 4] if bits == 64 else data[base + 12]
                shndx = _u(data, base + (6 if bits == 64 else 14), 2, endian)
                binding = {1: "global", 2: "weak", 10: "unique"}.get(info >> 4, "local")
                kind = {0: "notype", 1: "object", 2: "function", 10: "ifunc"}.get(info & 15, "other")
                value = _u(data, base + (8 if bits == 64 else 4), word, endian)
                size = _u(data, base + (16 if bits == 64 else 8), word, endian)
                if not symbol_name:
                    continue
                symbols.append(
                    {
                        "name": symbol_name,
                        "binding": binding,
                        "type": kind,
                        "shndx": shndx,
                        "value": hex(value),
                        "size_bytes": size,
                        "definition": "imported" if shndx == 0 else "defined",
                    }
                )
    return {
        "bits": bits,
        "endian": endian,
        "sections": sections,
        "by_name": by_name,
        "needed": needed,
        "soname": soname,
        "symbols": symbols,
        "notes": notes,
    }


# --- PE tables ------------------------------------------------------------


def _pe(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    try:
        pe_offset = _u(data, 0x3C, 4)
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return None
        section_count = _u(data, pe_offset + 6, 2)
        optional_size = _u(data, pe_offset + 20, 2)
        optional = pe_offset + 24
        magic = _u(data, optional, 2)
        bits = 32 if magic == 0x10B else 64 if magic == 0x20B else 0
        if not bits or optional + optional_size > len(data):
            return None
        count_offset = optional + (92 if bits == 32 else 108)
        directory_base = optional + (96 if bits == 32 else 112)
        directory_count = min(_u(data, count_offset, 4), 16)
        directories = [
            (_u(data, directory_base + 8 * index, 4), _u(data, directory_base + 8 * index + 4, 4))
            for index in range(directory_count)
            if directory_base + 8 * index + 8 <= len(data)
        ]
    except ValueError:
        return None
    sections: list[dict[str, Any]] = []
    table = optional + optional_size
    for index in range(min(section_count, MAX_SECTIONS)):
        base = table + index * 40
        if base + 40 > len(data):
            break
        sections.append(
            {
                "name": _name(data[base : base + 8], 16),
                "virtual_size": _u(data, base + 8, 4),
                "virtual_address": _u(data, base + 12, 4),
                "raw_size": _u(data, base + 16, 4),
                "raw_pointer": _u(data, base + 20, 4),
            }
        )

    def rva_to_offset(rva: int) -> int | None:
        for item in sections:
            start = item["virtual_address"]
            size = max(item["virtual_size"], item["raw_size"])
            if start <= rva < start + max(1, size):
                return item["raw_pointer"] + (rva - start)
        return None

    return {
        "bits": bits,
        "sections": sections,
        "directories": directories,
        "rva_to_offset": rva_to_offset,
        "notes": [],
    }


# --- Containers -----------------------------------------------------------


def _tar_entries(data: bytes, notes: list[str]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    offset = 0
    while offset + 512 <= len(data) and len(entries) < MAX_ENTRIES:
        header = data[offset : offset + 512]
        if not header.strip(b"\x00"):
            break
        if header[257 : 262] not in (b"ustar", b"usta"):
            notes.append("TAR magic missing; member listing stopped")
            break
        prefix = _name(header[345:500])
        name = _name(header[:100])
        path = f"{prefix}/{name}" if prefix else name
        try:
            size = int((header[124:136].strip(b"\x00 ") or b"0"), 8)
        except ValueError:
            notes.append(f"TAR member {path!r} has an invalid size field")
            break
        if size < 0:
            notes.append(f"TAR member {path!r} has a negative size")
            break
        padded = ((size + 511) // 512) * 512
        entries.append(
            {
                "container": "tar",
                "path": path[:300],
                "declared_size_bytes": size,
                "compressed_bytes": None,
                "typeflag": chr(header[156]),
                "data_offset": offset + 512,
                "padded_bytes": padded,
            }
        )
        offset += 512 + padded
        if size > MAX_INPUT_BYTES * 8:
            notes.append("TAR declares a member far beyond the analysed bytes; listing stopped")
            break
    return entries


def _container_entries(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """List declared members of one container without reading member bytes."""

    entries: list[dict[str, Any]] = []
    notes: list[str] = []
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:MAX_ENTRIES]:
                    entries.append(
                        {
                            "container": "zip",
                            "path": info.filename.replace("\x00", "")[:300],
                            "declared_size_bytes": info.file_size,
                            "compressed_bytes": info.compress_size,
                            "encrypted": bool(info.flag_bits & 0x1),
                            "directory": info.is_dir(),
                        }
                    )
                if len(archive.infolist()) > MAX_ENTRIES:
                    notes.append("ZIP member listing truncated")
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, RuntimeError) as exc:
            notes.append(f"unreadable ZIP central directory: {type(exc).__name__}")
    elif len(data) > 512 and data[257 : 262] in (b"ustar", b"usta"):
        entries = _tar_entries(data, notes)
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        try:
            compound = CompoundFile(data)
            for item in compound.streams:
                if item["storage"]:
                    continue
                entries.append(
                    {
                        "container": "ole",
                        "path": item["path"][:300],
                        "declared_size_bytes": item["size"],
                        "compressed_bytes": None,
                        "encrypted": False,
                        "directory": False,
                    }
                )
            notes.extend(compound.notes)
        except (FormatError, ValueError, OSError):
            notes.append("unreadable OLE directory; no member list")
    elif len(data) >= 0x8800 and data[0x8001 : 0x8006] == b"CD001":
        try:
            image = analyse_iso(data)
            for item in image["entries"]:
                entries.append(
                    {
                        "container": "iso",
                        "path": item["path"][:300],
                        "declared_size_bytes": item["size_bytes"] or 0,
                        "compressed_bytes": None,
                        "encrypted": False,
                        "directory": item["path"].endswith("/"),
                    }
                )
            notes.extend(image["notes"])
        except (FormatError, ValueError, OSError):
            notes.append("unreadable ISO directory; no member list")
    else:
        notes.append("no recognised container in the supplied bytes")
    return entries, notes


# --- G-0818 ---------------------------------------------------------------


def elf_dynamic_dependencies(data: bytes) -> dict[str, Any]:
    """G-0818: ELF dynamic dependencies and network/crypto routine names.

    Library and symbol names are read from ``.dynamic``/``.dynsym`` only.  No
    symbol is resolved, linked, called or loaded.
    """

    raw = _bytes(data)
    parsed = _elf(raw)
    if parsed is None:
        return _result(
            "G-0818",
            "ELF dynamic dependency triage",
            format="not-elf",
            libraries=[],
            routines=[],
            counts={"network_libraries": 0, "crypto_libraries": 0, "network_routines": 0, "crypto_routines": 0},
            notes=["The bytes do not contain a readable ELF header."],
        )
    libraries: list[dict[str, str]] = []
    for library in parsed["needed"]:
        network_role = _library_role(_NETWORK_LIBRARIES, library)
        crypto_role = _library_role(_CRYPTO_LIBRARIES, library)
        category = "network" if network_role else "crypto" if crypto_role else "other"
        libraries.append(
            {
                "name": library,
                "category": category,
                "role": network_role or crypto_role or "unclassified",
            }
        )
    routines: list[dict[str, str]] = []
    for symbol in parsed["symbols"]:
        category = _routine_category(symbol["name"])
        if category:
            routines.append(
                {
                    "name": symbol["name"],
                    "category": category,
                    "definition": symbol["definition"],
                    "symbol_offset": symbol["value"],
                }
            )
    counts = {
        "network_libraries": sum(1 for item in libraries if item["category"] == "network"),
        "crypto_libraries": sum(1 for item in libraries if item["category"] == "crypto"),
        "network_routines": sum(1 for item in routines if item["category"] == "network"),
        "crypto_routines": sum(1 for item in routines if item["category"] == "crypto"),
    }
    notes = list(parsed["notes"])
    notes.append("Names are declarations; a network or crypto symbol does not describe observed behaviour.")
    return _result(
        "G-0818",
        "ELF dynamic dependency triage",
        format="elf",
        soname=parsed["soname"],
        libraries=libraries,
        routines=routines,
        counts=counts,
        notes=notes,
    )


# --- G-0819 ---------------------------------------------------------------


def exported_symbols(data: bytes) -> dict[str, Any]:
    """G-0819: catalogue exported symbols of an ELF object or PE DLL.

    Only export tables are read; no symbol is invoked and no library is loaded.
    """

    raw = _bytes(data)
    elf = _elf(raw)
    if elf is not None:
        symbols = [
            {
                "name": item["name"],
                "binding": item["binding"],
                "type": item["type"],
                "address": item["value"],
                "size_bytes": item["size_bytes"],
            }
            for item in elf["symbols"]
            if item["shndx"] != 0 and item["binding"] in ("global", "weak", "unique")
        ]
        return _result(
            "G-0819",
            "Exported symbol catalogue",
            format="elf",
            soname=elf["soname"],
            symbols=symbols[:MAX_SYMBOLS],
            count=len(symbols),
            notes=[*elf["notes"], "Dynamic symbols were read from the table; none was called."],
        )

    pe = _pe(raw)
    if pe is None:
        return _result(
            "G-0819",
            "Exported symbol catalogue",
            format="not-recognised",
            symbols=[],
            count=0,
            notes=["The bytes contain neither a readable ELF nor a readable PE export table."],
        )
    symbols: list[dict[str, Any]] = []
    notes: list[str] = []
    if not pe["directories"] or not pe["directories"][0][0]:
        notes.append("No PE export directory is declared.")
    else:
        export_rva, export_size = pe["directories"][0]
        base = pe["rva_to_offset"](export_rva)
        if base is None or base + 40 > len(raw):
            notes.append("PE export directory is outside the supplied sections.")
        else:
            try:
                function_count = _u(raw, base + 20, 4)
                name_count = _u(raw, base + 24, 4)
                functions_rva = _u(raw, base + 28, 4)
                names_rva = _u(raw, base + 32, 4)
                ordinals_rva = _u(raw, base + 36, 4)
                for index in range(min(name_count, MAX_SYMBOLS)):
                    name_address = pe["rva_to_offset"](names_rva + 4 * index)
                    if name_address is None or name_address + 4 > len(raw):
                        break
                    string_address = pe["rva_to_offset"](_u(raw, name_address, 4))
                    if string_address is None or string_address >= len(raw):
                        continue
                    name = _name(raw[string_address : string_address + MAX_STRING_BYTES], MAX_STRING_BYTES)
                    ordinal = index
                    if ordinals_rva:
                        ordinal_address = pe["rva_to_offset"](ordinals_rva + 2 * index)
                        if ordinal_address is not None and ordinal_address + 2 <= len(raw):
                            ordinal = _u(raw, ordinal_address, 2)
                    address_rva = 0
                    if functions_rva and ordinal < function_count:
                        function_address = pe["rva_to_offset"](functions_rva + 4 * ordinal)
                        if function_address is not None and function_address + 4 <= len(raw):
                            address_rva = _u(raw, function_address, 4)
                    forwarded = export_rva <= address_rva < export_rva + max(1, export_size)
                    forward_name = ""
                    if forwarded:
                        forward_address = pe["rva_to_offset"](address_rva)
                        if forward_address is not None:
                            forward_name = _name(
                                raw[forward_address : forward_address + MAX_STRING_BYTES], MAX_STRING_BYTES
                            )
                    symbols.append(
                        {
                            "name": name,
                            "ordinal": ordinal,
                            "address_rva": hex(address_rva),
                            "forwarded_to": forward_name,
                        }
                    )
            except (ValueError, OverflowError):
                notes.append("PE export directory is malformed; listing stopped")
    return _result(
        "G-0819",
        "Exported symbol catalogue",
        format="pe",
        symbols=symbols,
        count=len(symbols),
        notes=notes,
    )


# --- G-0820 ---------------------------------------------------------------


def _pe_resource_entropy(pe: dict[str, Any], raw: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    resources: list[dict[str, Any]] = []
    notes: list[str] = []
    if len(pe["directories"]) < 3 or not pe["directories"][2][0]:
        return resources, ["No PE resource directory is declared."]
    base_rva, _directory_size = pe["directories"][2]
    visited: set[int] = set()

    def walk(rva: int, path: tuple[str, ...], depth: int) -> None:
        if depth > MAX_RESOURCE_DEPTH or rva in visited or len(resources) >= MAX_ENTRIES:
            if depth > MAX_RESOURCE_DEPTH:
                notes.append("resource tree depth limit reached")
            return
        visited.add(rva)
        base = pe["rva_to_offset"](rva)
        if base is None or base + 16 > len(raw):
            notes.append("resource directory outside the supplied sections")
            return
        name_count = _u(raw, base + 12, 2)
        id_count = _u(raw, base + 14, 2)
        for index in range(min(name_count + id_count, MAX_RESOURCE_ENTRIES)):
            entry = base + 16 + 8 * index
            if entry + 8 > len(raw):
                notes.append("resource entry truncated")
                break
            identifier = _u(raw, entry, 4)
            target = _u(raw, entry + 4, 4)
            if identifier & 0x80000000:
                label = "named"
            else:
                label = _PE_RESOURCE_TYPES.get(identifier, str(identifier))
            if not path and not identifier & 0x80000000:
                label = f"{identifier} ({label})"
            if target & 0x80000000:
                walk(base_rva + (target & 0x7FFFFFFF), path + (label,), depth + 1)
                continue
            data_entry = pe["rva_to_offset"](base_rva + target)
            if data_entry is None or data_entry + 8 > len(raw):
                notes.append("resource data entry outside the supplied sections")
                continue
            data_rva = _u(raw, data_entry, 4)
            data_size = _u(raw, data_entry + 4, 4)
            offset = pe["rva_to_offset"](data_rva)
            if offset is None or offset >= len(raw) or data_size <= 0:
                notes.append("resource data outside the supplied sections")
                continue
            sample = raw[offset : offset + min(data_size, MAX_STREAM_BYTES)]
            value = round(_entropy(sample), 3)
            resources.append(
                {
                    "path": "/".join(path + (label,)),
                    "type": path[0] if path else "",
                    "size_bytes": data_size,
                    "sampled_bytes": len(sample),
                    "entropy": value,
                    "high_entropy": value >= ENTROPY_THRESHOLD,
                }
            )

    walk(base_rva, (), 0)
    return resources, notes


def high_entropy_resources(data: bytes) -> dict[str, Any]:
    """G-0820: high-entropy resource/data sections in an executable.

    Entropy is computed on a bounded prefix of each declared region and is a
    reason to inspect a region manually, never a classification of intent.
    """

    raw = _bytes(data)
    pe = _pe(raw)
    if pe is not None:
        resources, notes = _pe_resource_entropy(pe, raw)
        return _result(
            "G-0820",
            "Resource entropy triage",
            format="pe",
            threshold=ENTROPY_THRESHOLD,
            sample_limit_bytes=MAX_STREAM_BYTES,
            resources=resources,
            sections=[],
            flagged=sum(1 for item in resources if item["high_entropy"]),
            notes=[*notes, "High entropy is consistent with compression or encryption; it is not proof of maliciousness."],
        )
    elf = _elf(raw)
    if elf is None:
        return _result(
            "G-0820",
            "Resource entropy triage",
            format="not-executable",
            threshold=ENTROPY_THRESHOLD,
            resources=[],
            sections=[],
            flagged=0,
            notes=["The bytes contain neither a readable PE nor a readable ELF header."],
        )
    sections: list[dict[str, Any]] = []
    for item in elf["sections"]:
        if not item["size"] or item["type"] == 8 or item["offset"] >= len(raw):
            continue
        sample = raw[item["offset"] : item["offset"] + min(item["size"], MAX_STREAM_BYTES)]
        value = round(_entropy(sample), 3)
        sections.append(
            {
                "name": item["name"],
                "type": item["type"],
                "size_bytes": item["size"],
                "sampled_bytes": len(sample),
                "entropy": value,
                "resource_like": item["name"] in _ELF_DATA_SECTIONS,
                "high_entropy": value >= ENTROPY_THRESHOLD,
            }
        )
    sections.sort(key=lambda item: item["entropy"], reverse=True)
    return _result(
        "G-0820",
        "Resource entropy triage",
        format="elf",
        threshold=ENTROPY_THRESHOLD,
        sample_limit_bytes=MAX_STREAM_BYTES,
        resources=[],
        sections=sections[:MAX_SECTIONS],
        flagged=sum(1 for item in sections if item["high_entropy"]),
        notes=[
            *elf["notes"],
            "High entropy is consistent with compression or encryption; it is not proof of maliciousness.",
        ],
    )


# --- G-0821 ---------------------------------------------------------------


_PEM_MARKERS = (
    (b"-----BEGIN PKCS7-----", "pkcs7"),
    (b"-----BEGIN CMS-----", "cms"),
    (b"-----BEGIN SIGNED MESSAGE-----", "signed-message"),
    (b"-----BEGIN CERTIFICATE-----", "certificate"),
)


def signature_inventory(data: bytes) -> dict[str, Any]:
    """G-0821: absent, malformed or unverifiable signature declarations.

    This is an inventory of declarations, not a verification.  No trust store,
    signing key, digest algorithm or timestamp token is evaluated here.
    """

    raw = _bytes(data)
    checks: list[dict[str, str]] = []
    pe = _pe(raw)
    elf = _elf(raw)
    if pe is not None:
        if len(pe["directories"]) < 5 or not pe["directories"][4][0]:
            checks.append(
                {
                    "kind": "authenticode",
                    "status": "absent",
                    "detail": "The PE certificate table directory is empty.",
                    "offset": "",
                }
            )
        else:
            certificate_rva, certificate_size = pe["directories"][4]
            # A PE security directory holds a file offset, not an RVA.  Fall
            # back to section mapping only for malformed producer output.
            offset = certificate_rva if certificate_rva + 8 <= len(raw) else pe["rva_to_offset"](certificate_rva)
            if offset is None or offset + 8 > len(raw):
                checks.append(
                    {
                        "kind": "authenticode",
                        "status": "malformed",
                        "detail": "The declared certificate table is outside the supplied sections.",
                        "offset": hex(certificate_rva),
                    }
                )
            else:
                try:
                    declared = _u(raw, offset, 4)
                    revision = _u(raw, offset + 4, 2)
                    certificate_type = _u(raw, offset + 6, 2)
                except ValueError:
                    declared, revision, certificate_type = 0, 0, 0
                lengths = {0x0100: "WIN_CERT_REVISION_1_0", 0x0200: "WIN_CERT_REVISION_2_0"}
                if declared < 8 or declared > certificate_size or offset + declared > len(raw):
                    status = "malformed"
                    detail = "The WIN_CERTIFICATE length is inconsistent with the declared table."
                else:
                    status = "declared"
                    detail = (
                        f"revision {lengths.get(revision, hex(revision))}, "
                        f"type {certificate_type}, {declared} declared bytes"
                    )
                checks.append(
                    {
                        "kind": "authenticode",
                        "status": status,
                        "detail": detail,
                        "offset": hex(offset),
                    }
                )
    elif elf is not None:
        names = [
            name
            for name in elf["by_name"]
            if name in (".sig", ".signature", ".sign", ".note.signature") or "signature" in name.lower()
        ]
        checks.append(
            {
                "kind": "elf-signature-section",
                "status": "declared" if names else "absent",
                "detail": ", ".join(names[:8]) if names else "No signature-named section was found.",
                "offset": "",
            }
        )
    else:
        checks.append(
            {
                "kind": "portable-signature",
                "status": "not-applicable",
                "detail": "No readable PE or ELF structure was found.",
                "offset": "",
            }
        )

    for marker, kind in _PEM_MARKERS:
        positions: list[int] = []
        start = 0
        while len(positions) < 20:
            position = raw.find(marker, start)
            if position < 0:
                break
            positions.append(position)
            start = position + len(marker)
        if positions:
            checks.append(
                {
                    "kind": f"pem-{kind}",
                    "status": "declared",
                    "detail": f"{len(positions)} marker(s); first at {hex(positions[0])}",
                    "offset": hex(positions[0]),
                }
            )

    if any(item["status"] == "malformed" for item in checks):
        status = "malformed"
    elif any(item["status"] == "declared" for item in checks):
        status = "present-unverified"
    elif any(item["status"] == "absent" for item in checks):
        status = "absent"
    else:
        status = "not-applicable"
    return _result(
        "G-0821",
        "Signature declaration inventory",
        status=status,
        checks=checks,
        verified=False,
        verification_status="not-performed",
        notes=[
            "Signature bytes were located structurally; cryptographic verification was not performed.",
            "A missing signature does not imply a modified file, and a declared signature does not imply a trusted signer.",
        ],
    )


# --- G-0822 ---------------------------------------------------------------


def certificate_provenance(observations: list[dict[str, Any]]) -> dict[str, Any]:
    """G-0822: keep local trust separate from a certificate merely in a file.

    Every observation is supplied by the caller; presence in a sample never
    becomes trust and a local trust store is never inferred from a file.
    """

    if not isinstance(observations, (list, tuple)):
        raise ValidationError("observations must be a list of certificate sightings")
    grouped: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(observations[:MAX_ENTRIES]):
        if not isinstance(item, dict):
            raise ValidationError(f"observation {index} must be a dictionary")
        digest = str(item.get("sha256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValidationError(f"observation {index} needs a 64-character hex sha256")
        source = str(item.get("source") or "")
        if source not in _CERT_SOURCES:
            raise ValidationError(
                f"observation {index} source must be one of: " + ", ".join(_CERT_SOURCES)
            )
        entry = grouped.setdefault(
            digest,
            {"sha256": digest, "sources": set(), "labels": set(), "count": 0},
        )
        entry["sources"].add(source)
        entry["count"] += 1
        label = _clean(item.get("label"), 120)
        if label:
            entry["labels"].add(label)

    certificates: list[dict[str, Any]] = []
    for digest, entry in sorted(grouped.items()):
        sources = sorted(entry["sources"])
        embedded = "embedded-in-sample" in sources
        trusted = "local-trust-store" in sources
        if embedded and trusted:
            classification = "embedded-and-locally-trusted"
        elif embedded:
            classification = "embedded-only"
        elif trusted:
            classification = "local-trust-store-only"
        else:
            classification = "user-supplied-only"
        certificates.append(
            {
                "sha256": digest,
                "sources": sources,
                "present_in_file": embedded,
                "locally_trusted": trusted,
                "classification": classification,
                "observation_count": entry["count"],
                "labels": sorted(entry["labels"]),
            }
        )
    counts: dict[str, int] = {}
    for item in certificates:
        counts[item["classification"]] = counts.get(item["classification"], 0) + 1
    return _result(
        "G-0822",
        "Certificate provenance separation",
        source="caller-supplied certificate sightings (no file opened)",
        certificates=certificates,
        counts=counts,
        notes=[
            "A certificate present in a file is not thereby trusted; a local trust anchor must be observed explicitly.",
            "No chain validation, revocation check or signature verification was performed.",
        ],
    )


# --- G-0823 ---------------------------------------------------------------


def signature_timestamp_review(observation: dict[str, Any], *, trust_policy: str) -> dict[str, Any]:
    """G-0823: review a declared signature timestamp under an explicit policy.

    ``trust_policy`` has no default: the caller must name the policy being
    applied.  The result describes what was observed and marks every
    cryptographic step as not performed.
    """

    if not isinstance(trust_policy, str) or trust_policy not in _TRUST_POLICIES:
        raise ValidationError("trust_policy must be one of: " + ", ".join(_TRUST_POLICIES))
    if not isinstance(observation, dict):
        raise ValidationError("observation must be a dictionary")
    declared = observation.get("declared_timestamp", "")
    present = isinstance(declared, str) and bool(declared.strip())
    normalised = ""
    parseable = False
    aware = False
    if present:
        try:
            moment = datetime.fromisoformat(declared.strip().replace("Z", "+00:00"))
            normalised = moment.isoformat()
            parseable = True
            aware = moment.tzinfo is not None
        except ValueError:
            parseable = False
    token_present = bool(observation.get("token_present", False))
    checks = [
        {"name": "trust-policy-selected", "result": "observed", "detail": trust_policy},
        {"name": "timestamp-present", "result": "observed" if present else "missing", "detail": ""},
        {
            "name": "timestamp-format",
            "result": "observed" if parseable else "invalid" if present else "missing",
            "detail": normalised,
        },
        {
            "name": "timezone",
            "result": "observed" if aware else "not-stated" if parseable else "missing",
            "detail": "",
        },
        {
            "name": "timestamp-token",
            "result": "declared" if token_present else "absent",
            "detail": "Caller-supplied declaration only; no token was decoded.",
        },
        {"name": "cryptographic-verification", "result": "not-performed", "detail": ""},
        {"name": "trust-decision", "result": "not-performed", "detail": ""},
    ]
    return _result(
        "G-0823",
        "Signature timestamp policy review",
        source="caller-supplied signature observation",
        trust_policy=trust_policy,
        policy_note=_POLICY_NOTES[trust_policy],
        declared_timestamp=_clean(declared, 120),
        normalised_timestamp=normalised,
        status="unverified",
        checks=checks,
        notes=[
            "Timestamp shape and presence were checked; no cryptographic verification is available offline here.",
            "A declared signing time is not proof of when a signature was created.",
        ],
    )


# --- G-0824 ---------------------------------------------------------------


def _der_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """Return (header size, content length) for a definite-length DER SEQUENCE."""

    if offset + 2 > len(data) or data[offset] != 0x30:
        return None
    first = data[offset + 1]
    if first < 0x80:
        return 2, first
    count = first & 0x7F
    if not 1 <= count <= 3 or offset + 2 + count > len(data):
        return None
    length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
    return 2 + count, length


def embedded_certificate_chains(data: bytes) -> dict[str, Any]:
    """G-0824: certificate chains embedded in a package, matched by name.

    Certificates are decoded with the local DER reader and grouped by subject
    and issuer strings.  No signature, revocation or trust path is validated.
    """

    raw = _bytes(data)
    certificates: list[dict[str, Any]] = []
    seen: set[str] = set()
    candidates = 0
    position = 0
    while position + 2 <= len(raw) and len(certificates) < MAX_CERTIFICATES and candidates < MAX_ENTRIES * 4:
        position = raw.find(b"\x30", position)
        if position < 0:
            break
        parsed = _der_length(raw, position)
        position += 1
        if parsed is None:
            continue
        header, length = parsed
        if not 64 <= length <= 64 * 1024 or position - 1 + header + length > len(raw):
            continue
        candidates += 1
        block = raw[position - 1 : position - 1 + header + length]
        try:
            certificate = parse_certificate(block)
        except Exception:
            continue
        digest = certificate["sha256"]
        if digest in seen:
            continue
        seen.add(digest)
        certificates.append(
            {
                **{
                    key: certificate[key]
                    for key in (
                        "sha256", "subject", "issuer", "self_issued", "not_before", "not_after",
                        "signature_algorithm", "weak_signature",
                    )
                },
                "source": "der",
                "offset": hex(position - 1),
            }
        )

    for match in re.finditer(
        rb"-----BEGIN (?:X509 )?CERTIFICATE-----\s*(.*?)\s*-----END (?:X509 )?CERTIFICATE-----",
        raw,
        re.DOTALL,
    ):
        if len(certificates) >= MAX_CERTIFICATES:
            break
        try:
            block = base64.b64decode(re.sub(rb"\s+", b"", match.group(1)), validate=False)
        except (binascii.Error, ValueError):
            continue
        if not block or len(block) > 64 * 1024:
            continue
        try:
            certificate = parse_certificate(block)
        except Exception:
            continue
        if certificate["sha256"] in seen:
            continue
        seen.add(certificate["sha256"])
        certificates.append(
            {
                **{
                    key: certificate[key]
                    for key in (
                        "sha256", "subject", "issuer", "self_issued", "not_before", "not_after",
                        "signature_algorithm", "weak_signature",
                    )
                },
                "source": "pem",
                "offset": hex(match.start()),
            }
        )

    by_subject: dict[str, list[dict[str, Any]]] = {}
    for item in certificates:
        by_subject.setdefault(item["subject"], []).append(item)
    chains: list[dict[str, Any]] = []
    issuer_names = {item["issuer"] for item in certificates}
    # Walk from a leaf (a subject nobody names as an issuer) towards a root.
    starts = [item for item in certificates if item["subject"] not in issuer_names] or list(certificates)
    for start in starts[:MAX_CHAINS]:
        members: list[str] = []
        seen_chain: set[str] = set()
        current = start
        while current and len(members) < MAX_CHAIN_DEPTH and current["sha256"] not in seen_chain:
            seen_chain.add(current["sha256"])
            members.append(current["sha256"])
            candidates_parents = [
                item
                for item in by_subject.get(current["issuer"], [])
                if item["sha256"] not in seen_chain
            ]
            current = candidates_parents[0] if candidates_parents else None
        if len(members) < 2 and not start["self_issued"]:
            continue
        last = next(item for item in certificates if item["sha256"] == members[-1])
        chains.append(
            {
                "members": members,
                "depth": len(members),
                "ends_at_self_issued_anchor": last["self_issued"],
                "start_source": start["source"],
            }
        )
    linked = {digest for chain in chains for digest in chain["members"]}
    unlinked = [item["sha256"] for item in certificates if item["sha256"] not in linked]
    return _result(
        "G-0824",
        "Embedded certificate chain triage",
        certificates=certificates,
        chains=chains,
        unlinked=unlinked,
        counts={
            "certificates": len(certificates),
            "chains": len(chains),
            "unlinked": len(unlinked),
        },
        notes=[
            "Chains follow issuer/subject name equality only; no certificate signature or trust path was verified.",
            "Validity dates are structural fields and do not establish when the package was built.",
        ],
    )


# --- G-0825 ---------------------------------------------------------------


def declared_attachments(data: bytes) -> dict[str, Any]:
    """G-0825: attachments declared by a container, without extraction.

    Only central directories, stream directories and PDF object declarations
    are read.  No member is carved, decompressed into a file or opened.
    """

    raw = _bytes(data)
    entries, notes = _container_entries(raw)
    attachments: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in entries:
        if item["directory"] or not item["path"]:
            continue
        key = (item["container"], item["path"])
        if key in seen:
            continue
        seen.add(key)
        attachments.append(
            {
                "container": item["container"],
                "path": item["path"],
                "declared_size_bytes": item["declared_size_bytes"],
                "compressed_bytes": item.get("compressed_bytes"),
                "encrypted": bool(item.get("encrypted", False)),
            }
        )
    if raw.startswith(b"%PDF"):
        text = raw[: min(len(raw), MAX_PART_BYTES * 4)].decode("latin-1", "replace")
        if re.search(r"/(?:EmbeddedFile|Filespec)\b", text):
            for match in re.finditer(
                r"/(?:F|UF)\s*\(([^)]{1,200})\)", text[: MAX_PART_BYTES * 2]
            ):
                name = _name(match.group(1).encode("latin-1", "replace"), MAX_NAME)
                if not name:
                    continue
                key = ("pdf", name)
                if key in seen:
                    continue
                seen.add(key)
                tail = text[match.end() : match.end() + 400]
                size_match = re.search(r"/Size\s+(\d+)", tail)
                attachments.append(
                    {
                        "container": "pdf",
                        "path": name,
                        "declared_size_bytes": int(size_match.group(1)) if size_match else None,
                        "compressed_bytes": None,
                        "encrypted": "/Encrypt" in text,
                    }
                )
    counts: dict[str, int] = {}
    for item in attachments:
        counts[item["container"]] = counts.get(item["container"], 0) + 1
    return _result(
        "G-0825",
        "Declared attachment inventory",
        attachments=attachments,
        counts=counts,
        notes=[*notes, "Attachments were listed from declarations only; none was opened or written to disk."],
    )


# --- G-0826 ---------------------------------------------------------------


def package_tree(data: bytes, *, max_depth: int = 8, max_nodes: int = MAX_ENTRIES) -> dict[str, Any]:
    """G-0826: bounded in-memory file tree of one package.

    Both depth and node count are caller-controlled; paths past either limit
    are reported as omitted instead of being added to the tree.
    """

    raw = _bytes(data)
    max_depth = _bounded_int(max_depth, "max_depth", 8, maximum=64)
    max_nodes = _bounded_int(max_nodes, "max_nodes", MAX_ENTRIES, maximum=2000)
    entries, notes = _container_entries(raw)
    root: dict[str, Any] = {
        "name": "",
        "path": "",
        "directory": True,
        "depth": 0,
        "declared_size_bytes": None,
        "children": [],
    }
    nodes = 1
    files = 0
    directories = 0
    omitted: list[str] = []
    for item in entries:
        parts = [part for part in item["path"].replace("\\", "/").split("/") if part]
        if not parts:
            continue
        if len(parts) > max_depth:
            omitted.append(item["path"])
            continue
        cursor = root
        for depth, part in enumerate(parts, 1):
            child = next((node for node in cursor["children"] if node["name"] == part), None)
            if child is None:
                if nodes >= max_nodes:
                    omitted.append(item["path"])
                    break
                child = {
                    "name": part,
                    "path": "/".join(parts[:depth]),
                    "directory": depth < len(parts) or item["directory"],
                    "depth": depth,
                    "declared_size_bytes": None,
                    "children": [],
                }
                cursor["children"].append(child)
                nodes += 1
                if child["directory"]:
                    directories += 1
            cursor = child
        else:
            cursor["declared_size_bytes"] = item["declared_size_bytes"]
            if not cursor["directory"]:
                files += 1
    return _result(
        "G-0826",
        "Bounded package tree",
        tree=root,
        stats={
            "nodes": nodes,
            "files": files,
            "directories": directories,
            "omitted": len(omitted),
        },
        limits={"max_depth": max_depth, "max_nodes": max_nodes},
        omitted=omitted[:MAX_ENTRIES],
        notes=[*notes, "The tree was built from declared paths; no file was created or extracted."],
    )


# --- G-0827 ---------------------------------------------------------------


def expansion_budget(
    data: bytes,
    *,
    max_total_bytes: int = 64 * 1024 * 1024,
    max_entries: int = MAX_ENTRIES,
    max_depth: int = 8,
) -> dict[str, Any]:
    """G-0827: declared expansion against an explicit safety budget.

    Counts and sizes are charged against the budget before anything is
    decompressed.  Nested packages are flagged by their declared name, never
    opened.
    """

    raw = _bytes(data)
    max_total_bytes = _bounded_int(max_total_bytes, "max_total_bytes", 64 * 1024 * 1024, maximum=2**40)
    max_entries = _bounded_int(max_entries, "max_entries", MAX_ENTRIES, maximum=100_000)
    max_depth = _bounded_int(max_depth, "max_depth", 8, maximum=64)
    entries, notes = _container_entries(raw)
    flagged: list[dict[str, Any]] = []
    running = 0
    first_over = ""
    for item in entries[:max_entries]:
        size = max(0, item["declared_size_bytes"] or 0)
        running += size
        depth = len([part for part in item["path"].replace("\\", "/").split("/") if part])
        reasons: list[str] = []
        if size > max_total_bytes:
            reasons.append("single member exceeds the byte budget")
        if depth > max_depth:
            reasons.append("path depth exceeds the limit")
        suffix = "." + item["path"].rsplit(".", 1)[-1].lower() if "." in item["path"] else ""
        if suffix in _NESTED_SUFFIXES:
            reasons.append("nested archive declared by name")
        if not first_over and running > max_total_bytes:
            first_over = item["path"]
        if reasons:
            flagged.append(
                {
                    "path": item["path"],
                    "container": item["container"],
                    "declared_size_bytes": size,
                    "depth": depth,
                    "reasons": reasons,
                }
            )
    total_declared = sum(max(0, item["declared_size_bytes"] or 0) for item in entries[:max_entries])
    verdict = "over-budget" if first_over or len(entries) > max_entries or flagged else "within-budget"
    return _result(
        "G-0827",
        "Declared expansion budget",
        verdict=verdict,
        budget={
            "max_total_bytes": max_total_bytes,
            "max_entries": max_entries,
            "max_depth": max_depth,
        },
        declared_total_bytes=total_declared,
        entries_checked=min(len(entries), max_entries),
        entries_declared=len(entries),
        first_over_budget_path=first_over,
        flagged=flagged,
        notes=[
            *notes,
            "No member was decompressed or extracted; sizes are the container's own declarations.",
            "A within-budget result does not prove that member contents are safe or well formed.",
        ],
    )


# --- G-0828 ---------------------------------------------------------------


def header_size_consistency(data: bytes) -> dict[str, Any]:
    """G-0828: declared header sizes that disagree with the supplied bytes."""

    raw = _bytes(data)
    checks: list[dict[str, Any]] = []

    def record(fmt: str, field: str, declared: Any, observed: Any, consistent: bool, note: str = "") -> None:
        checks.append(
            {
                "format": fmt,
                "field": field,
                "declared": declared,
                "observed": observed,
                "consistent": consistent,
                "note": note,
            }
        )

    if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        central: dict[str, tuple[int, int]] = {}
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for info in archive.infolist()[:MAX_ENTRIES]:
                    central[info.filename] = (info.file_size, info.compress_size)
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
            record("zip", "central directory", "readable", "unreadable", False)
        position = 0
        local_count = 0
        while local_count < MAX_ENTRIES and raw.find(b"PK\x03\x04", position) >= 0:
            position = raw.find(b"PK\x03\x04", position)
            if position + 30 > len(raw):
                break
            name_length = _u(raw, position + 26, 2)
            extra_length = _u(raw, position + 28, 2)
            flags = _u(raw, position + 6, 2)
            compressed = _u(raw, position + 18, 4)
            uncompressed = _u(raw, position + 22, 4)
            end = position + 30 + name_length + extra_length + compressed
            name = _name(raw[position + 30 : position + 30 + name_length], MAX_NAME)
            expected = central.get(name)
            if expected is not None and (expected[0], expected[1]) != (uncompressed, compressed):
                record(
                    "zip",
                    f"local header sizes for {name!r}",
                    list(expected),
                    [uncompressed, compressed],
                    False,
                )
            if not flags & 0x8 and compressed and end > len(raw):
                record(
                    "zip",
                    f"local member extent for {name!r}",
                    end,
                    len(raw),
                    False,
                    "declared compressed data extends past the supplied bytes",
                )
            local_count += 1
            position += 4
        record("zip", "local headers checked", local_count, len(central), True)
    elif len(raw) > 512 and raw[257 : 262] in (b"ustar", b"usta"):
        notes: list[str] = []
        entries = _tar_entries(raw, notes)
        for item in entries:
            end = item["data_offset"] + item["padded_bytes"]
            if end > len(raw):
                record("tar", f"member extent for {item['path']!r}", end, len(raw), False)
        record("tar", "members checked", len(entries), True, True)
    else:
        for parsed in (_elf(raw), _pe(raw)):
            if parsed is None:
                continue
            if "directories" not in parsed:
                for section in parsed["sections"]:
                    if section.get("type") == 8 or not section["size"]:
                        continue
                    end = section["offset"] + section["size"]
                    record(
                        "elf",
                        f"section {section['name']!r} extent",
                        end,
                        len(raw),
                        end <= len(raw),
                    )
            else:
                for section in parsed["sections"]:
                    if not section["raw_size"]:
                        continue
                    end = section["raw_pointer"] + section["raw_size"]
                    record(
                        "pe",
                        f"section {section['name']!r} extent",
                        end,
                        len(raw),
                        end <= len(raw),
                    )
        if not checks:
            record("generic", "format", "known container or executable", "unrecognised", False)

    inconsistencies = [item for item in checks if not item["consistent"]]
    return _result(
        "G-0828",
        "Header and declared-size consistency",
        checks=checks[:MAX_ENTRIES],
        inconsistencies=inconsistencies[:MAX_ENTRIES],
        counts={"checks": len(checks), "inconsistencies": len(inconsistencies)},
        notes=[
            "A mismatch can be truncation, a data descriptor, a sparse field or a malformed header; it is not proof of tampering.",
            "Only declared fields were compared; member contents were not read.",
        ],
    )


# --- G-0830 ---------------------------------------------------------------


def _associations_from_json(document: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def emit(stream: str, keyword: str, line: Any, description: str, snippet: str) -> None:
        if len(found) >= MAX_ENTRIES:
            return
        found.append(
            {
                "stream": _clean(stream, 200),
                "keyword": _clean(keyword, 200),
                "line": line if isinstance(line, int) and not isinstance(line, bool) and 0 <= line <= 1_000_000 else None,
                "description": _clean(description, MAX_SNIPPET),
                "snippet": _snippet(snippet),
            }
        )

    def walk(node: Any, stream: str) -> None:
        if len(found) >= MAX_ENTRIES:
            return
        if isinstance(node, dict):
            current = str(
                node.get("stream") or node.get("module") or node.get("path") or node.get("name") or ""
            ) or stream
            if any(key in node for key in ("keyword", "description", "line", "snippet")):
                emit(
                    current,
                    str(node.get("keyword") or node.get("type") or ""),
                    node.get("line"),
                    str(node.get("description") or ""),
                    str(node.get("snippet") or node.get("code") or ""),
                )
            for key, value in node.items():
                if key in ("code", "snippet"):
                    continue
                walk(value, current)
        elif isinstance(node, list):
            for item in node[:MAX_ENTRIES]:
                if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                    parts = [str(part) for part in node[:6]]
                    keyword = parts[0]
                    if any(word.lower() in keyword.lower() for word in _OLVEBA_KEYWORDS):
                        line = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
                        emit(parts[3] if len(parts) > 3 else stream, keyword, line, parts[1] if len(parts) > 1 else "", "")
                    break
                walk(item, stream)

    walk(document, "")
    return found


def _associations_from_text(text: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines()[: MAX_ENTRIES * 2], 1):
        if len(found) >= MAX_ENTRIES:
            break
        parts = [part.strip() for part in line.split("|")]
        stream_match = re.search(
            r"(?:VBA[/\\])?(?:ThisDocument|Module\d+|Sheet\d+|class\d+|[\w.-]{1,60})",
            parts[0] if len(parts) > 1 else "",
            re.IGNORECASE,
        )
        stream = stream_match.group(0) if stream_match else ""
        description = parts[-1] if len(parts) > 1 else line.strip()
        for keyword in _OLVEBA_KEYWORDS:
            if re.search(rf"(?<!\w){re.escape(keyword)}(?!\w)", line, re.IGNORECASE):
                found.append(
                    {
                        "stream": _clean(stream, 200),
                        "keyword": keyword,
                        "line": line_number,
                        "description": _clean(description, MAX_SNIPPET),
                        "snippet": _snippet(line),
                    }
                )
                break
    return found


def import_olevba_report(report: Any) -> dict[str, Any]:
    """G-0830: import an olevba report and tie findings to document streams.

    The report is caller-supplied output from a separate tool.  No Office
    document is opened and no macro text is evaluated.
    """

    if isinstance(report, (bytes, bytearray, memoryview)):
        raw = _bytes(report, field="report")
        text = raw.decode("utf-8", "replace")
    elif isinstance(report, str):
        text = report
    elif isinstance(report, (dict, list)):
        text = ""
    else:
        raise ValidationError("report must be an olevba JSON object, list or text")
    if len(text) > MAX_INPUT_BYTES:
        raise ValidationError(f"report exceeds the {MAX_INPUT_BYTES} byte limit")
    document: Any = report
    report_format = "structured"
    if not isinstance(report, (dict, list)):
        try:
            document = json.loads(text)
            report_format = "json"
        except (json.JSONDecodeError, ValueError):
            document = text
            report_format = "text"
    associations = (
        _associations_from_json(document)
        if isinstance(document, (dict, list))
        else _associations_from_text(document)
    )
    streams = sorted({item["stream"] for item in associations if item["stream"]})
    return _result(
        "G-0830",
        "olevba report import",
        source="caller-supplied olevba report (no document opened)",
        format=report_format,
        associations=associations,
        streams=streams,
        total=len(associations),
        notes=[
            "Stream associations are taken from the report; they were not checked against a document.",
            "Imported keywords are tool output, not an independent confirmation of behaviour.",
        ],
    )


# --- G-0831 ---------------------------------------------------------------


def ole_object_inventory(data: bytes) -> dict[str, Any]:
    """G-0831: linked and embedded OLE objects, by declared type and size.

    Only directory entries and the small class header of native streams are
    read.  Objects are never instantiated or opened.
    """

    raw = _bytes(data)
    if not raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _result(
            "G-0831",
            "OLE object inventory",
            format="not-ole",
            objects=[],
            notes=["The bytes are not an OLE compound file."],
        )
    try:
        compound = CompoundFile(raw)
    except (FormatError, ValueError, OSError) as exc:
        return _result(
            "G-0831",
            "OLE object inventory",
            format="ole",
            objects=[],
            notes=[f"unreadable OLE directory: {type(exc).__name__}"],
        )
    objects: list[dict[str, Any]] = []
    for item in compound.streams:
        name = item["name"]
        if name not in ("\x01Ole10Native", "\x01CompObj", "\x01Ole", "\x01Link") and "ObjectPool" not in item["path"]:
            continue
        parent = item["path"].rsplit("/", 1)[0]
        siblings = {other["name"] for other in compound.streams if other["path"].rsplit("/", 1)[0] == parent}
        if "\x01Link" in siblings:
            kind = "linked"
        elif "ObjectPool" in item["path"]:
            kind = "embedded-object-pool"
        else:
            kind = "embedded-native"
        clsid = ""
        clsid_label = ""
        if name == "\x01CompObj":
            try:
                header = compound.stream(item["path"])
                if len(header) >= 24:
                    clsid = str(uuid.UUID(bytes_le=header[8:24])).upper()
                    clsid_label = _OLE_CLASSES.get(clsid.replace("-", "").lower(), "unrecognised class")
            except (FormatError, ValueError, OSError):
                pass
        declared_size: int | None = None
        if name == "\x01Ole10Native":
            try:
                native = compound.stream(item["path"])
                if len(native) >= 4:
                    declared_size = int.from_bytes(native[:4], "little")
            except (FormatError, ValueError, OSError):
                pass
        objects.append(
            {
                "path": item["path"],
                "kind": kind,
                "stream_name": name,
                "clsid": clsid,
                "clsid_label": clsid_label,
                "stream_size_bytes": item["size"],
                "declared_native_size_bytes": declared_size,
                "storage": parent,
            }
        )
    notes = list(compound.notes)
    notes.append("Objects were listed from directory entries; none was instantiated, rendered or executed.")
    return _result(
        "G-0831",
        "OLE object inventory",
        format="ole",
        objects=objects[:MAX_ENTRIES],
        counts={
            "linked": sum(1 for item in objects if item["kind"] == "linked"),
            "embedded": sum(1 for item in objects if item["kind"] != "linked"),
        },
        notes=notes,
    )


# --- G-0832 ---------------------------------------------------------------


def _office_reference_findings(data: bytes) -> tuple[list[dict[str, str]], list[str]]:
    findings: list[dict[str, str]] = []
    notes: list[str] = []
    field_pattern = re.compile(
        r"\b(?:DDEAUTO|DDE|INCLUDETEXT|HYPERLINK|LINK)\b|(?<!\w)https?://|\\\\",
        re.IGNORECASE,
    )
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:MAX_ENTRIES]:
                    name = info.filename
                    lower = name.lower()
                    if not lower.endswith((".rels", ".xml")) or info.file_size > MAX_PART_BYTES:
                        if lower.endswith((".rels", ".xml")):
                            notes.append(f"part {name!r} is too large to inspect")
                        continue
                    try:
                        text = archive.read(info).decode("utf-8", "replace")
                    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                        notes.append(f"part {name!r} could not be read")
                        continue
                    if lower.endswith(".rels"):
                        for match in re.finditer(r"<Relationship\b[^>]*>", text):
                            tag = match.group(0)
                            if not re.search(r"TargetMode\s*=\s*['\"]External['\"]", tag, re.IGNORECASE):
                                continue
                            target_match = re.search(r"\bTarget\s*=\s*['\"]([^'\"]*)['\"]", tag, re.IGNORECASE)
                            type_match = re.search(r"\bType\s*=\s*['\"]([^'\"]*)['\"]", tag, re.IGNORECASE)
                            findings.append(
                                {
                                    "kind": "external-relationship",
                                    "location": name,
                                    "element": "Relationship",
                                    "value": _clean(target_match.group(1) if target_match else "", 300),
                                    "detail": _clean(
                                        type_match.group(1).rsplit("/", 1)[-1] if type_match else "", 120
                                    ),
                                    "line": str(text.count("\n", 0, match.start()) + 1),
                                }
                            )
                    else:
                        for match in re.finditer(
                            r"<w:instrText\b[^>]*>(.*?)</w:instrText>", text, re.IGNORECASE | re.DOTALL
                        ):
                            instruction = _snippet(re.sub(r"<[^>]+>", "", match.group(1)), MAX_SNIPPET)
                            if field_pattern.search(instruction):
                                findings.append(
                                    {
                                        "kind": "field-instruction",
                                        "location": name,
                                        "element": "w:instrText",
                                        "value": instruction,
                                        "detail": "field code read as text",
                                        "line": str(text.count("\n", 0, match.start()) + 1),
                                    }
                                )
                        if re.search(r"<w:updateFields\b[^>]*w:val=[\"'](?:1|true)[\"']", text, re.IGNORECASE):
                            findings.append(
                                {
                                    "kind": "field-update-setting",
                                    "location": name,
                                    "element": "w:updateFields",
                                    "value": "enabled",
                                    "detail": "document asks readers to refresh fields",
                                    "line": "",
                                }
                            )
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
            notes.append(f"unreadable OOXML package: {type(exc).__name__}")
        return findings[:MAX_ENTRIES], notes

    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        try:
            compound = CompoundFile(data)
        except (FormatError, ValueError, OSError) as exc:
            return [], [f"unreadable OLE compound file: {type(exc).__name__}"]
        for path in ("WordDocument", "1Table", "Data"):
            try:
                raw_part = compound.stream(path)
            except (FormatError, ValueError, OSError):
                continue
            text = raw_part[:MAX_PART_BYTES].decode("latin-1", "replace")
            for label, readable in (("utf16", text), ("ascii", text.replace("\x00", ""))):
                for match in field_pattern.finditer(readable):
                    if len(findings) >= MAX_ENTRIES:
                        break
                    findings.append(
                        {
                            "kind": "ole-field-text",
                            "location": path,
                            "element": label,
                            "value": _snippet(readable[max(0, match.start() - 80) : match.end() + 80]),
                            "detail": "DDE or external-reference text in a stream",
                            "line": "",
                        }
                    )
        notes.extend(compound.notes)
    else:
        notes.append("The bytes are neither an OOXML package nor an OLE compound document.")
    return findings[:MAX_ENTRIES], notes


def office_external_references(data: bytes) -> dict[str, Any]:
    """G-0832: DDE fields and external references declared in Office files.

    Links are not resolved, documents are not opened and field instructions
    are not evaluated.  A field code is a lead for manual review.
    """

    raw = _bytes(data)
    findings, notes = _office_reference_findings(raw)
    counts: dict[str, int] = {}
    for item in findings:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    return _result(
        "G-0832",
        "Office DDE and external-reference triage",
        findings=findings,
        counts=counts,
        notes=[*notes, "External targets were recorded as strings; none was fetched, opened or executed."],
    )


# --- G-0833 ---------------------------------------------------------------


def _decode_pdf_stream(body: str, filters: list[str]) -> bytes:
    match = re.search(r"stream\r?\n", body)
    if not match:
        return b""
    end = body.find("endstream", match.end())
    raw = body[match.end() : end if end >= 0 else min(len(body), MAX_DECODED_BYTES * 2)]
    raw = raw.encode("latin-1", "replace")[: MAX_DECODED_BYTES * 2]
    if "FlateDecode" in filters or "Fl" in filters:
        try:
            return zlib.decompressobj().decompress(raw, MAX_DECODED_BYTES)
        except zlib.error:
            return b""
    if "ASCIIHexDecode" in filters or "AHx" in filters:
        hex_only = bytes(char for char in raw if chr(char) in "0123456789abcdefABCDEF")
        try:
            return binascii.unhexlify(hex_only[: MAX_DECODED_BYTES * 2])[:MAX_DECODED_BYTES]
        except binascii.Error:
            return b""
    if "ASCII85Decode" in filters or "A85" in filters:
        try:
            return base64.a85decode(raw[: MAX_DECODED_BYTES * 2], adobe=True)[:MAX_DECODED_BYTES]
        except (binascii.Error, ValueError):
            return b""
    return raw[:MAX_DECODED_BYTES]


def pdf_javascript_catalog(data: bytes) -> dict[str, Any]:
    """G-0833: embedded PDF JavaScript, catalogued as text.

    Streams are decoded only when a standard PDF filter is declared.  The
    code is never parsed as JavaScript, executed or rendered.
    """

    raw = _bytes(data)
    if not raw.startswith(b"%PDF"):
        return _result(
            "G-0833",
            "PDF JavaScript catalogue",
            format="not-pdf",
            scripts=[],
            actions=[],
            notes=["The bytes do not start with a PDF header."],
        )
    text = raw[: min(len(raw), MAX_INPUT_BYTES)].decode("latin-1", "replace")
    objects: dict[int, dict[str, Any]] = {}
    for match in re.finditer(r"(?<!\d)(\d{1,7})\s+(\d{1,5})\s+obj\b", text):
        number = int(match.group(1))
        if number in objects or len(objects) >= MAX_OBJECTS:
            continue
        end = text.find("endobj", match.end())
        stop = end if 0 <= end <= match.end() + MAX_PART_BYTES else match.end() + MAX_PART_BYTES
        objects[number] = {
            "number": number,
            "generation": int(match.group(2)),
            "offset": match.start(),
            "body": text[match.end() : stop],
        }

    scripts: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    js_objects = {
        number
        for number, obj in objects.items()
        if re.search(r"/(?:JS|JavaScript)\b", obj["body"])
    }
    for number, obj in objects.items():
        body = obj["body"]
        action_names = [
            name
            for name in ("OpenAction", "AA", "Names", "Launch")
            if re.search(rf"/{name}\b", body)
        ]
        referenced = {int(value) for value in re.findall(r"(\d{1,7})\s+\d{1,5}\s+R", body)}
        if ("OpenAction" in action_names or "AA" in action_names) and (
            number in js_objects or referenced & js_objects
        ):
            actions.append(
                {
                    "object": number,
                    "offset": hex(obj["offset"]),
                    "actions": action_names,
                    "detail": "JavaScript is referenced by an action dictionary; it was not triggered.",
                }
            )
        if number not in js_objects:
            continue
        filters = re.findall(r"/Filter\s*(?:/(\w+)|\[([^\]]{1,80})\])", body[:MAX_PART_BYTES])
        filter_names = [first or second for first, second in filters]
        reference = re.search(r"/JS\s+(\d{1,7})\s+(\d{1,5})\s+R", body)
        code = ""
        source = "inline"
        if reference:
            target = objects.get(int(reference.group(1)))
            if target is not None:
                source = f"indirect-object-{target['number']}"
                target_filters = re.findall(
                    r"/Filter\s*(?:/(\w+)|\[([^\]]{1,80})\])", target["body"][:MAX_PART_BYTES]
                )
                filter_names = [first or second for first, second in target_filters]
                code = _decode_pdf_stream(target["body"], filter_names)
                if not code:
                    literal = re.search(r"\(([^)]{1,4000})\)", target["body"], re.DOTALL)
                    code = literal.group(1).encode("latin-1", "replace") if literal else b""
        else:
            code = _decode_pdf_stream(body, filter_names)
            if not code:
                literal = re.search(r"/JS\s*\(([^)]{1,4000})\)", body, re.DOTALL)
                code = literal.group(1).encode("latin-1", "replace") if literal else b""
        name_match = re.search(r"\(([^)]{1,120})\)\s*\d+\s+\d+\s+R", body)
        if len(scripts) < MAX_ENTRIES:
            scripts.append(
                {
                    "object": number,
                    "generation": obj["generation"],
                    "offset": hex(obj["offset"]),
                    "name": _clean(name_match.group(1), 120) if name_match else "",
                    "source": source,
                    "filters": filter_names,
                    "decoded_bytes": len(code),
                    "snippet": _snippet(code.decode("latin-1", "replace")),
                    "truncated": len(code) > MAX_SNIPPET or len(code) >= MAX_DECODED_BYTES,
                }
            )
    return _result(
        "G-0833",
        "PDF JavaScript catalogue",
        format="pdf",
        scripts=scripts,
        actions=actions,
        counts={"script_objects": len(scripts), "action_objects": len(actions)},
        notes=[
            "JavaScript was decoded for reading only; it was not executed, interpreted, rendered or allowed to act.",
            "Objects are located by declared object syntax; incremental updates can leave older versions in the file.",
        ],
    )


# --- G-0834 ---------------------------------------------------------------


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _nearest_tag(text: str, offset: int) -> str:
    before = text[max(0, offset - 600) : offset]
    matches = list(re.finditer(r"<([A-Za-z][\w:.-]*)", before))
    return matches[-1].group(1) if matches else ""


def _svg_attrs(chunk: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for match in re.finditer(r"([\w:.-]+)\s*=\s*(['\"])(.*?)\2", chunk, re.DOTALL):
        key = match.group(1)
        if key in _SVG_ATTRS:
            attrs[key] = _snippet(match.group(3), 300)
    return attrs


def svg_script_catalog(data: bytes) -> dict[str, Any]:
    """G-0834: scripts and event handlers in an SVG, with their elements.

    Markup is scanned as text with hard ceilings; no XML entity expansion,
    rendering, browsing or reference fetching takes place.
    """

    raw = _bytes(data, field="svg", max_bytes=MAX_SVG_BYTES)
    text = raw.decode("utf-8", "replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    limited = text[:MAX_SVG_BYTES]
    notes: list[str] = []
    if not re.search(r"<svg\b", limited[: 64 * 1024], re.IGNORECASE):
        notes.append("No SVG root element was found in the supplied text.")

    scripts: list[dict[str, Any]] = []
    for match in re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script\s*>", limited):
        if len(scripts) >= MAX_ENTRIES:
            notes.append("script listing truncated")
            break
        code = match.group(2)
        scripts.append(
            {
                "element": "script",
                "line": _line_of(limited, match.start()),
                "attributes": _svg_attrs(match.group(1)),
                "snippet": _snippet(code),
                "code_bytes": len(code),
            }
        )
    handlers: list[dict[str, str]] = []
    for match in re.finditer(r"(?is)\bon[a-z]{3,24}\s*=\s*(['\"])(.*?)\1", limited):
        if len(handlers) >= MAX_ENTRIES:
            notes.append("event handler listing truncated")
            break
        attribute = match.group(0).split("=", 1)[0].strip()
        handlers.append(
            {
                "element": _nearest_tag(limited, match.start()),
                "attribute": attribute,
                "value": _snippet(match.group(2)),
                "line": str(_line_of(limited, match.start())),
            }
        )
    references: list[dict[str, Any]] = []
    for match in re.finditer(r"(?is)<([A-Za-z][\w:.-]*)\b([^>]*)>", limited):
        if len(references) >= MAX_ENTRIES:
            notes.append("active element listing truncated")
            break
        element = match.group(1)
        attrs = _svg_attrs(match.group(2))
        joined = " ".join(attrs.values()).lower()
        if element.lower() in _SVG_ACTIVE_ELEMENTS or "javascript:" in joined or "data:" in joined:
            references.append(
                {
                    "element": element,
                    "line": _line_of(limited, match.start()),
                    "attributes": attrs,
                }
            )
    return _result(
        "G-0834",
        "SVG script catalogue",
        format="svg",
        scripts=scripts,
        event_handlers=handlers,
        active_elements=references,
        counts={
            "scripts": len(scripts),
            "event_handlers": len(handlers),
            "active_elements": len(references),
        },
        notes=[*notes, "Scripts and references were catalogued as text; nothing was rendered, fetched or executed."],
    )
