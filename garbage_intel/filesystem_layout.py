"""Read-only interpretation of on-disk filesystem and volume structures.

Catalogue area 02 (partitions, filesystems and disk structures), ideas
G-0054 through G-0075. G-0051/G-0052/G-0053 already live in
``garbage_intel.partition_tables`` and are deliberately not duplicated here.

This module is self-contained (standard library only) and purely descriptive.
It parses bytes already handed to it by the caller: it never mounts a volume,
opens a device, writes to an image, runs an external tool, executes boot code
or resolves a network name. Every parse function returns a plain dictionary
with an ``issues`` list and a ``valid`` flag. Malformed *data* is reported in
``issues`` rather than raised; invalid argument types or ranges raise
``TypeError``/``ValueError``.

The parsers are conservative. Some formats (notably ReFS and the NTFS
``$LogFile``) have only partially documented on-disk layouts; for those the
report is explicitly marked as partial and never claims more than the fields
that could actually be located in the supplied bytes.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from datetime import datetime, timedelta, timezone
from typing import Any

# Bounds that keep a hostile image from turning a parse into a resource drain.
MAX_SCAN_BYTES = 8 * 1024 * 1024
MAX_METADATA_CHARS = 256 * 1024
MAX_INODES = 4096
MAX_MFT_RECORDS = 4096
MAX_USN_RECORDS = 4096
MAX_DIR_ENTRIES = 8192
MAX_CLUSTER_CHAIN = 1_000_000
MAX_JOURNAL_BLOCKS = 512
MAX_EXTENT_NODES = 256
MAX_EXTFAT_ENTRIES = 8192
SNIFF_BYTES = 8192

EFI_SYSTEM_GUID = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
EXT_MAGIC = 0xEF53
EXT4_EXTENT_MAGIC = 0xF30A
EXT4_EXTENTS_FL = 0x00080000
EXT4_64BIT = 0x00000080
EXT4_METADATA_CSUM = 0x00000400
JBD2_MAGIC = 0xC03B3998
NTFS_MAGIC = b"NTFS    "
MD_MAGIC = 0xA92B4EFC
MD_LEGACY_MAGIC = 0x92B196C4
REFS_MAGIC = b"ReFS"

_LVM_LABEL = b"LVM2 001"
_PV_MAGIC = b"\x00LABEL ONE"
_EXFAT_NAME = b"EXFAT   "
_FAT_NAMES = (b"FAT12   ", b"FAT16   ", b"FAT32   ")
_SWAP_MAGIC = b"SWAPSPACE2"

_NTFS_ATTR_NAMES = {
    0x10: "$STANDARD_INFORMATION",
    0x20: "$ATTRIBUTE_LIST",
    0x30: "$FILE_NAME",
    0x40: "$OBJECT_ID",
    0x50: "$SECURITY_DESCRIPTOR",
    0x60: "$VOLUME_NAME",
    0x70: "$VOLUME_INFORMATION",
    0x80: "$DATA",
    0x90: "$INDEX_ROOT",
    0xA0: "$INDEX_ALLOCATION",
    0xB0: "$BITMAP",
    0xC0: "$REPARSE_POINT",
    0xD0: "$EA",
    0xE0: "$EA_INFORMATION",
    0x100: "$LOGGED_UTILITY_STREAM",
}
_NTFS_USN_REASONS = {
    0x00000001: "DATA_OVERWRITE", 0x00000002: "DATA_EXTEND",
    0x00000004: "DATA_TRUNCATION", 0x00000010: "NAMED_DATA_OVERWRITE",
    0x00000020: "NAMED_DATA_EXTEND", 0x00000040: "NAMED_DATA_TRUNCATION",
    0x00000100: "FILE_CREATE", 0x00000200: "FILE_DELETE",
    0x00000400: "EA_CHANGE", 0x00000800: "SECURITY_CHANGE",
    0x00001000: "RENAME_OLD_NAME", 0x00002000: "RENAME_NEW_NAME",
    0x00004000: "INDEXABLE_CHANGE", 0x00008000: "BASIC_INFO_CHANGE",
    0x00010000: "HARD_LINK_CHANGE", 0x00020000: "COMPRESSION_CHANGE",
    0x00040000: "ENCRYPTION_CHANGE", 0x00080000: "OBJECT_ID_CHANGE",
    0x00100000: "REPARSE_POINT_CHANGE", 0x00200000: "STREAM_CHANGE",
    0x80000000: "CLOSE",
}
_NTFS_FILE_ATTRS = {
    0x0001: "READ_ONLY", 0x0002: "HIDDEN", 0x0004: "SYSTEM",
    0x0008: "ARCHIVE", 0x0010: "DEVICE", 0x0020: "DIRECTORY",
    0x0040: "INDEX_VIEW", 0x0080: "NORMAL", 0x0100: "TEMPORARY",
    0x0200: "SPARSE_FILE", 0x0400: "REPARSE_POINT", 0x0800: "COMPRESSED",
    0x1000: "OFFLINE", 0x2000: "NOT_CONTENT_INDEXED", 0x4000: "ENCRYPTED",
}
_REPARSE_MOUNT_POINT = 0xA000000C
_REPARSE_SYMLINK = 0xC000000C
_MD_LEVELS = {
    0: "linear", 1: "raid0", 4: "raid1", 5: "raid4", 6: "raid5",
    7: "raid6", 10: "raid10",
}


# ---------------------------------------------------------------------------
# Small, shared helpers


def _bytes(data: Any) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return bytes(data)


def _validate_names(names: Any, label: str) -> None:
    """Validate the optional list of caller supplied .efi names up front.

    Argument errors are raised even when no partition looks like EFI, so the
    public contract ("invalid types raise TypeError") does not depend on the
    content of the supplied image.
    """
    if names is None:
        return
    if not isinstance(names, list):
        raise TypeError(f"{label} must be a list of strings")
    if any(not isinstance(name, str) for name in names):
        raise TypeError(f"{label} entries must be strings")


def _offset(value: Any, label: str = "offset") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if value < 0:
        raise ValueError(f"{label} must not be negative")
    return value


def _limit(value: Any, label: str, minimum: int = 1, maximum: int = 100_000) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}")
    return value


def _u8(data: bytes, pos: int) -> int | None:
    return data[pos] if 0 <= pos < len(data) else None


def _u16(data: bytes, pos: int) -> int | None:
    if pos < 0 or pos + 2 > len(data):
        return None
    return int.from_bytes(data[pos : pos + 2], "little")


def _u32(data: bytes, pos: int) -> int | None:
    if pos < 0 or pos + 4 > len(data):
        return None
    return int.from_bytes(data[pos : pos + 4], "little")


def _u64(data: bytes, pos: int) -> int | None:
    if pos < 0 or pos + 8 > len(data):
        return None
    return int.from_bytes(data[pos : pos + 8], "little")


def _chunk(data: bytes, pos: int, size: int) -> bytes | None:
    if pos < 0 or size <= 0 or pos + size > len(data):
        return None
    return data[pos : pos + size]


def _hex(data: bytes | None) -> str | None:
    return data.hex().upper() if data is not None else None


def _flags(value: int, names: dict[int, str]) -> list[str]:
    return [name for bit, name in names.items() if value & bit]


def _result(scheme: str, **extra: Any) -> dict[str, Any]:
    report: dict[str, Any] = {
        "scheme": scheme,
        "valid": False,
        "issues": [],
        "partial": False,
    }
    report.update(extra)
    return report


def _finish(report: dict[str, Any]) -> dict[str, Any]:
    report["valid"] = not report["issues"]
    return report


def _warn(report: dict[str, Any], message: str) -> None:
    report["issues"].append(message)


def _iso_epoch(seconds: int) -> str | None:
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _ext_time(seconds: int | None, extra: int | None) -> str | None:
    """Decode an ext4 timestamp (32-bit seconds + extra epoch bits)."""
    if seconds is None:
        return None
    low = seconds
    if low >= 1 << 31 and not extra:
        low -= 1 << 32
    value = low + ((extra or 0) << 32)
    return _iso_epoch(value)


def _filetime(value: int | None) -> str | None:
    if not value:
        return None
    try:
        moment = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(
            microseconds=value // 10
        )
    except (OverflowError, ValueError):
        return None
    return moment.isoformat()


def _dos_time(date: int | None, clock: int | None) -> str | None:
    if date is None or clock is None or date == 0:
        return None
    try:
        moment = datetime(
            1980 + ((date >> 9) & 0x7F),
            (date >> 5) & 0x0F,
            date & 0x1F,
            (clock >> 11) & 0x1F,
            (clock >> 5) & 0x3F,
            (clock & 0x1F) * 2,
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    return moment.isoformat()


def _clean_text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _utf16(raw: bytes) -> str:
    return raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]


def _utf16_raw(raw: bytes) -> str:
    return raw.decode("utf-16-le", errors="replace")


# ---------------------------------------------------------------------------
# G-0054/G-0055: region classification and EFI content identification


def identify_efi_content(data: bytes, *, names: list[str] | None = None) -> dict[str, Any]:
    """Identify EFI payload types by magic bytes (never by executing them)."""
    _validate_names(names, "names")
    data = _chunk(_bytes(data), 0, min(len(data), MAX_SCAN_BYTES)) or b""
    content: list[dict[str, Any]] = []
    if data[:2] == b"MZ":
        pe_offset = _u32(data, 0x3C)
        entry: dict[str, Any] = {"kind": "dos_mz_executable", "offset": 0}
        if pe_offset is not None and data[pe_offset : pe_offset + 4] == b"PE\x00\x00":
            machine = _u16(data, pe_offset + 4)
            entry.update(
                {
                    "kind": "portable_executable",
                    "pe_offset": pe_offset,
                    "machine": f"0x{machine:04x}" if machine is not None else None,
                    "is_pe32_plus": _u16(data, pe_offset + 24) == 0x20B,
                }
            )
        content.append(entry)
    for index, name in enumerate(names or []):
        lowered = name.lower()
        if lowered.endswith((".efi", ".efisys", "bootx64.efi", "bootia32.efi")):
            content.append({"kind": "efi_application_name", "name": name, "index": index})
    return {
        "content_types": content,
        "recognized": bool(content),
        "sha256_prefix": hashlib.sha256(data[:SNIFF_BYTES]).hexdigest(),
        "bytes_sniffed": len(data),
    }


def sniff_filesystem(data: bytes, *, offset: int = 0) -> dict[str, Any]:
    """Recognise a filesystem/volume signature in bytes already supplied."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    window = _chunk(data, offset, min(len(data) - offset, MAX_SCAN_BYTES)) or b""
    found: dict[str, Any] = {
        "family": None,
        "signature": None,
        "offset": None,
        "details": {},
    }
    if window[3:11] == NTFS_MAGIC:
        found.update(family="ntfs", signature="NTFS    ", offset=offset + 3)
        found["details"] = {
            "bytes_per_sector": _u16(window, 11),
            "sectors_per_cluster": _u8(window, 13),
        }
        return found
    if window[3:11] == _EXFAT_NAME:
        found.update(family="exfat", signature="EXFAT   ", offset=offset + 3)
        return found
    for name in _FAT_NAMES:
        if window[82:90] == name:
            found.update(
                family="fat",
                signature=_clean_text(name),
                offset=offset + 82,
                details={
                    "bytes_per_sector": _u16(window, 11),
                    "sectors_per_cluster": _u8(window, 13),
                },
            )
            return found
    if _u16(window, 1024 + 56) == EXT_MAGIC:
        found.update(
            family="ext",
            signature="EF53",
            offset=offset + 1024 + 56,
            details={"revision": _u32(window, 1024 + 76)},
        )
        return found
    if any(_u32(window, at) in (MD_MAGIC, MD_LEGACY_MAGIC) for at in (0, 4096, 8192)):
        found.update(family="linux_md", signature="A92B4EFC", offset=offset)
        return found
    label = window.find(_LVM_LABEL, 0, min(len(window), 8192))
    if label >= 0:
        found.update(family="lvm2", signature="LVM2 001", offset=offset + label)
        return found
    refs = window.find(REFS_MAGIC, 0, min(len(window), 65536))
    if refs >= 0:
        found.update(family="refs", signature="ReFS", offset=offset + refs)
        return found
    if len(window) >= 1024 and window[1022:1024] == b"\x55\xaa" and window[510:512] == b"\x55\xaa":
        found.update(family="unrecognized_boot_sector", signature="55AA", offset=offset + 510)
        return found
    return found


def classify_regions(
    partitions: list[dict[str, Any]],
    *,
    data: bytes | None = None,
    block_size: int = 512,
    sniff_bytes: int = SNIFF_BYTES,
    efi_names: list[str] | None = None,
) -> dict[str, Any]:
    """Classify partitions; report unrecognised ones as unclassified regions.

    ``partitions`` may be the ``partitions`` list from
    ``garbage_intel.partition_tables``. When ``data`` is supplied it is sliced
    at each partition's declared byte start for signature sniffing. No bytes
    outside the supplied buffer are read and nothing is mounted (G-0054).
    """
    if not isinstance(partitions, list):
        raise TypeError("partitions must be a list")
    _validate_names(efi_names, "efi_names")
    block_size = _limit(block_size, "block_size", 1, 65536)
    sniff_bytes = _limit(sniff_bytes, "sniff_bytes", 1, MAX_SCAN_BYTES)
    raw = _bytes(data) if data is not None else b""
    report = _result(
        "regions",
        block_size=block_size,
        regions=[],
        unclassified=[],
        efi_partitions=[],
        signatures={},
    )
    for partition in partitions:
        if not isinstance(partition, dict):
            raise TypeError("partition entries must be dictionaries")
        index = partition.get("index")
        start = partition.get("start_byte")
        if start is None and partition.get("start_lba") is not None:
            start = partition["start_lba"] * block_size
        try:
            start = int(start) if start is not None else None
        except (TypeError, ValueError):
            start = None
        sectors = partition.get("sector_count")
        size = partition.get("size")
        if size is None and isinstance(sectors, int) and sectors > 0:
            size = sectors * block_size
        try:
            size = int(size) if size is not None else None
        except (TypeError, ValueError):
            size = None
        sniff = b""
        if raw and start is not None and start < len(raw):
            sniff = raw[start : min(len(raw), start + sniff_bytes)]
        signature = sniff_filesystem(sniff) if sniff else {
            "family": None, "signature": None, "offset": None, "details": {},
        }
        declared_type = partition.get("type_guid") or partition.get("type")
        declared_name = partition.get("type_name") or ""
        is_efi = str(declared_type).upper() == EFI_SYSTEM_GUID or "EFI System" in str(declared_name)
        efi_content = None
        if is_efi and sniff:
            efi_content = identify_efi_content(sniff, names=efi_names)
        classified = signature["family"] is not None or is_efi
        region = {
            "index": index,
            "name": partition.get("name"),
            "start_byte": start,
            "size": size,
            "declared_type": declared_type,
            "family": signature["family"],
            "signature": signature["signature"],
            "signature_offset": signature["offset"],
            "details": signature["details"],
            "efi_system": is_efi,
            "efi_content": efi_content,
            "classified": classified,
            "reason": (
                "recognised on-disk signature"
                if signature["family"]
                else "declared as EFI System Partition"
                if is_efi
                else "no known filesystem or volume signature in supplied bytes"
            ),
        }
        report["regions"].append(region)
        if signature["family"]:
            report["signatures"][signature["family"]] = report["signatures"].get(signature["family"], 0) + 1
        if not classified:
            report["unclassified"].append(
                {
                    "index": index,
                    "start_byte": start,
                    "size": size,
                    "reason": region["reason"],
                }
            )
        if is_efi:
            report["efi_partitions"].append(
                {
                    "index": index,
                    "start_byte": start,
                    "size": size,
                    "filesystem": signature["family"],
                    "content": efi_content,
                }
            )
        if not sniff:
            _warn(
                report,
                f"partition {index}: no bytes supplied at declared offset; "
                "signature classification is based on declared type only",
            )
    if not partitions:
        _warn(report, "no partitions were supplied for classification")
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0056: LVM2 metadata from an offline image


def _tokenize_lvm_config(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char == "#":
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char in "{}[]=,;":
            tokens.append((char, char))
            index += 1
            continue
        if char in "\"'":
            quote = char
            index += 1
            buffer: list[str] = []
            while index < length:
                if text[index] == "\\" and index + 1 < length:
                    buffer.append(text[index + 1])
                    index += 2
                    continue
                if text[index] == quote:
                    index += 1
                    break
                buffer.append(text[index])
                index += 1
            tokens.append(("word", "".join(buffer)))
            continue
        start = index
        while index < length and not text[index].isspace() and text[index] not in '{}[]=,;#"\'':
            index += 1
        tokens.append(("word", text[start:index]))
    return tokens


def _parse_lvm_block(
    tokens: list[tuple[str, str]], pos: int, *, nested: bool = False
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while pos < len(tokens):
        kind, value = tokens[pos]
        if kind == "}":
            return result, pos + 1
        if kind not in ("word",):
            pos += 1
            continue
        key = value
        pos += 1
        if pos < len(tokens) and tokens[pos][0] == "=":
            pos += 1
        if pos >= len(tokens):
            result[key] = ""
            break
        kind, value = tokens[pos]
        if kind == "{":
            child, pos = _parse_lvm_block(tokens, pos + 1, nested=True)
            parsed: Any = child
        elif kind == "[":
            pos += 1
            parsed = []
            while pos < len(tokens) and tokens[pos][0] != "]":
                if tokens[pos][0] == ",":
                    pos += 1
                    continue
                if tokens[pos][0] == "{":
                    child, pos = _parse_lvm_block(tokens, pos + 1, nested=True)
                    parsed.append(child)
                else:
                    parsed.append(tokens[pos][1])
                    pos += 1
            pos += 1 if pos < len(tokens) else 0
        else:
            parsed = value
            pos += 1
            while pos < len(tokens) and tokens[pos][0] == ";":
                pos += 1
        if key in result:
            existing = result[key]
            if isinstance(existing, list):
                existing.append(parsed)
            else:
                result[key] = [existing, parsed]
        else:
            result[key] = parsed
    return result, pos


def parse_lvm_text(text: str) -> dict[str, Any]:
    """Parse the brace-structured LVM2 VG metadata text format."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    tokens = _tokenize_lvm_config(text[:MAX_METADATA_CHARS])
    parsed, _ = _parse_lvm_block(tokens, 0)
    return parsed


def parse_lvm2(data: bytes, *, offset: int = 0) -> dict[str, Any]:
    """Read an LVM2 PV label and its VG metadata text from offline bytes."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    report = _result(
        "lvm2",
        offset=offset,
        label=None,
        physical_volume=None,
        metadata=None,
        volume_groups=[],
    )
    window = _chunk(data, offset, min(len(data) - offset, MAX_SCAN_BYTES)) or b""
    label_at = window.find(_LVM_LABEL, 0, min(len(window), 8192))
    if label_at < 0:
        _warn(report, "LVM2 label 'LVM2 001' not found in the first 8192 byte(s)")
        return _finish(report)

    label_sector = (label_at // 512) * 512
    label_raw = _chunk(window, label_sector, 512) or b""
    label_offset = _u32(label_raw, 16)
    sector = _u32(label_raw, 8)
    stored_crc = _u32(label_raw, 12)
    calculated_crc = None
    if label_offset is not None and label_offset < len(label_raw):
        calculated_crc = zlib.crc32(label_raw[label_offset:]) & 0xFFFFFFFF
    label = {
        "offset": offset + label_sector,
        "id": _clean_text(label_raw[:8]),
        "sector": sector,
        "crc32_stored": f"0x{stored_crc:08x}" if stored_crc is not None else None,
        "crc32_calculated": f"0x{calculated_crc:08x}" if calculated_crc is not None else None,
        "crc32_valid": stored_crc == calculated_crc if calculated_crc is not None else None,
        "label_offset": label_offset,
        "type": _clean_text(label_raw[label_offset : label_offset + 8]) if label_offset is not None else None,
    }
    report["label"] = label
    if label["crc32_valid"] is False:
        _warn(report, "LVM2 label CRC32 mismatch")
    if label_offset is None or label_offset >= len(label_raw):
        _warn(report, "LVM2 label points outside its sector; PV header not read")
        return _finish(report)

    pv_raw = label_raw[label_offset:]
    pv_magic = pv_raw.find(_PV_MAGIC, 0, 64)
    pv = {
        "offset": offset + label_sector + label_offset,
        "magic_found": pv_magic >= 0,
        "uuid": None,
        "device_size": None,
        "data_areas": [],
        "metadata_areas": [],
    }
    if pv_magic < 0:
        _warn(report, "LVM2 PV header magic 'LABEL ONE' not found")
    else:
        base = pv_magic + len(_PV_MAGIC)
        raw_uuid = _chunk(pv_raw, base, 32)
        pv["uuid"] = _hex(raw_uuid)
        device_size = _u64(pv_raw, base + 32)
        pv["device_size"] = device_size
        # PV header data/metadata area descriptors: (offset, length) pairs.
        for name, at in (("data_areas", base + 40), ("metadata_areas", base + 56)):
            area_offset = _u32(pv_raw, at)
            area_length = _u32(pv_raw, at + 4)
            if area_offset is not None and area_length is not None and (area_offset or area_length):
                pv[name].append(
                    {
                        "offset_sectors": area_offset,
                        "length_sectors": area_length,
                        "start_byte": area_offset * 512,
                        "size_bytes": area_length * 512,
                    }
                )
    report["physical_volume"] = pv

    match = re.search(rb'contents\s*=\s*"', window[:MAX_SCAN_BYTES])
    if match is None:
        _warn(report, "no LVM2 'contents =' metadata text found in supplied bytes")
        return _finish(report)
    text_start = match.end()
    text_end = text_start
    while text_end < len(window):
        if window[text_end] == 0x5C and text_end + 1 < len(window):  # backslash escape
            text_end += 2
            continue
        if window[text_end] == 0x22:  # closing quote
            break
        text_end += 1
    text = window[text_start:text_end].decode("utf-8", errors="replace")
    # Inside the quoted ``contents`` block, LVM escapes quotes and backslashes.
    text = text.replace('\\"', '"').replace('\\\\', '\\')
    parsed = parse_lvm_text(text)
    report["metadata"] = {
        "offset": offset + text_start,
        "length_chars": len(text),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }
    vg_name = parsed.get("volume_groups", "")

    def _as_mapping(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    groups: list[dict[str, Any]] = []
    vg_container = _as_mapping(parsed.get("volume_groups"))
    for name, body in vg_container.items():
        if name == "params" or not isinstance(body, dict):
            continue
        pvs = []
        for pv_name, pv_body in _as_mapping(body.get("physical_volumes")).items():
            if pv_name == "params" or not isinstance(pv_body, dict):
                continue
            pvs.append(
                {
                    "name": pv_name,
                    "id": pv_body.get("id"),
                    "device": pv_body.get("device"),
                    "status": pv_body.get("status"),
                    "pe_start": pv_body.get("pe_start"),
                    "pe_count": pv_body.get("pe_count"),
                }
            )
        lvs = []
        for lv_name, lv_body in _as_mapping(body.get("logical_volumes")).items():
            if lv_name == "params" or not isinstance(lv_body, dict):
                continue
            segments = []
            for seg_name, seg_body in _as_mapping(lv_body.get("segments")).items():
                if not isinstance(seg_body, dict):
                    continue
                segments.append(
                    {
                        "name": seg_name,
                        "type": seg_body.get("type"),
                        "start_extent": seg_body.get("start_extent"),
                        "extent_count": seg_body.get("extent_count"),
                        "stripes": seg_body.get("stripes"),
                    }
                )
            lvs.append(
                {
                    "name": lv_name,
                    "id": lv_body.get("id"),
                    "attrs": lv_body.get("attrs"),
                    "size": lv_body.get("size"),
                    "segments": segments,
                }
            )
        groups.append(
            {
                "name": name,
                "id": body.get("id"),
                "format": body.get("format"),
                "extent_size": body.get("extent_size"),
                "extent_count": body.get("extent_count"),
                "free_extent_count": body.get("free_extent_count"),
                "status": body.get("status"),
                "physical_volumes": pvs,
                "logical_volumes": lvs,
            }
        )
    if not groups and vg_name:
        _warn(report, "LVM2 metadata text was found but no volume group could be decoded")
    report["volume_groups"] = groups
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0057: Linux md (software RAID) superblock topology


def parse_md_superblock(data: bytes, *, offset: int = 0) -> dict[str, Any]:
    """Reconstruct the declared RAID topology from a preserved md superblock."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    report = _result(
        "linux_md",
        offset=offset,
        superblock_offset=None,
        version=None,
        topology=None,
        member=None,
    )
    window = _chunk(data, offset, min(len(data) - offset, MAX_SCAN_BYTES)) or b""
    candidates = (0, 4096, 8192)
    sb_at = None
    for at in candidates:
        magic = _u32(window, at)
        if magic == MD_MAGIC:
            sb_at = at
            break
        # The legacy v0 magic may sit at the very start of a preserved region;
        # it is accepted only as a hint, with the topology left unverified.
        if magic == MD_LEGACY_MAGIC and at == 0:
            sb_at = at
            break
    if sb_at is None:
        _warn(report, "md superblock magic A92B4EFC not found at offsets 0, 4096 or 8192")
        return _finish(report)
    sb = window[sb_at:]
    report["superblock_offset"] = offset + sb_at
    magic = _u32(sb, 0)
    major = _u32(sb, 4)
    minor = _u32(sb, 8)
    version_name = {0: "1.0", 1: "1.1", 2: "1.2"}.get(minor) if magic == MD_MAGIC else None
    report["version"] = {
        "magic": f"0x{magic:08x}" if magic is not None else None,
        "major": major,
        "minor": minor,
        "name": version_name or (f"{major}.{minor}" if major is not None else None),
    }
    if version_name is None:
        report["partial"] = True
        _warn(report, "md layout is not a recognised version-1 superblock; fields are unverified")
    level = _u32(sb, 72)
    layout = _u32(sb, 76)
    device_size = _u64(sb, 80)
    chunk_sectors = _u32(sb, 88)
    raid_disks = _u32(sb, 92)
    set_uuid = _chunk(sb, 16, 16)
    set_name = _chunk(sb, 32, 32)
    ctime = _u64(sb, 64)
    events = _u64(sb, 200)
    layout_flags: list[str] = []
    if layout is not None and level is not None:
        if level == 6:
            layout_flags = [f"near={layout & 0xFF}"]
        elif level == 10:
            layout_flags = [
                f"near={layout & 0xFF}",
                f"offset={(layout >> 8) & 0xFF}",
                f"layout={(layout >> 16) & 0xFF}",
            ]
        elif level in (5, 7):
            layout_flags = ["right" if layout & 1 else "left", "parity-first" if layout & 4 else "parity-last"]
    level_name = "linear" if level == 0xFFFFFFFF else _MD_LEVELS.get(level)
    topology = {
        "level": level,
        "level_name": level_name or (f"level {level}" if level is not None else None),
        "layout": f"0x{layout:08x}" if layout is not None else None,
        "layout_flags": layout_flags,
        "chunk_sectors": chunk_sectors,
        "chunk_bytes": chunk_sectors * 512 if chunk_sectors is not None else None,
        "raid_disks": raid_disks,
        "device_size_sectors": device_size,
        "device_size_bytes": device_size * 512 if device_size is not None else None,
        "array_uuid": _hex(set_uuid),
        "array_name": _clean_text(set_name) if set_name is not None else None,
        "ctime": _iso_epoch(ctime & ((1 << 40) - 1)) if ctime is not None else None,
        "events": events,
        "feature_map": _u32(sb, 8),
        "data_offset_sectors": _u64(sb, 128),
        "data_size_sectors": _u64(sb, 136),
        "super_offset_sectors": _u64(sb, 144),
        "logical_block_size": _u32(sb, 224),
        "new_level": _u32(sb, 100),
        "reshape_position": _u64(sb, 104),
    }
    report["topology"] = topology
    roles = []
    if raid_disks is not None and 0 < raid_disks <= 4096:
        for index in range(raid_disks):
            role = _u16(sb, 256 + index * 2)
            if role is not None:
                roles.append(
                    {
                        "slot": index,
                        "role": "spare" if role == 0xFFFF else "faulty" if role == 0xFFFE else role,
                    }
                )
    report["member"] = {
        "dev_number": _u32(sb, 160),
        "devflags": _u8(sb, 184),
        "role_slots": roles,
        # Documented name in docs/W3_02A.md; kept as an alias of role_slots so
        # both the catalogue wording and existing callers are satisfied.
        "dev_roles": roles,
        "role_count": len(roles),
    }
    if level_name is None and level is not None:
        _warn(report, f"unrecognised md RAID level {level}; topology stored verbatim")
    if roles and any(role["role"] == "faulty" for role in roles):
        _warn(report, "md superblock marks at least one member role as faulty")
    if roles and len(roles) < raid_disks:
        _warn(report, "not all member role slots were present in the supplied bytes")
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0058 to G-0062: ext2/ext3/ext4 superblock, groups, inodes, extents,
# deletion state and JBD2 journal


def _extent_tree(
    data: bytes,
    *,
    area: bytes,
    block_size: int,
    volume_offset: int,
    max_nodes: int,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    """Walk an ext4 extent tree; returns leaves, a summary and problems."""
    issues: list[str] = []
    leaves: list[dict[str, Any]] = []
    nodes = 0
    max_depth = 0

    def walk(raw: bytes, depth: int, path: str) -> None:
        nonlocal nodes, max_depth
        if nodes >= max_nodes:
            issues.append(f"extent tree node limit ({max_nodes}) reached at {path}")
            return
        nodes += 1
        max_depth = max(max_depth, depth)
        if len(raw) < 12:
            issues.append(f"truncated extent header at {path}")
            return
        magic = _u16(raw, 0)
        count = _u16(raw, 2)
        header_max = _u16(raw, 4)
        node_depth = _u16(raw, 6)
        if magic != EXT4_EXTENT_MAGIC:
            issues.append(f"invalid extent header magic 0x{magic:04x} at {path}")
            return
        if count > header_max:
            issues.append(f"extent header at {path} has {count} entries above max {header_max}")
            count = header_max
        entries = min(count, max(0, (len(raw) - 12) // 12))
        for index in range(entries):
            at = 12 + index * 12
            if node_depth == 0:
                first = _u32(raw, at)
                encoded_len = _u16(raw, at + 4)
                high = _u16(raw, at + 6)
                low = _u32(raw, at + 8)
                if first is None or encoded_len is None or high is None or low is None:
                    continue
                length = encoded_len & 0x7FFF
                physical = (high << 32) | low
                leaves.append(
                    {
                        "logical_block": first,
                        "blocks": length,
                        "physical_block": physical,
                        "uninitialized": bool(encoded_len & 0x8000),
                        "start_byte": physical * block_size,
                        "length_bytes": length * block_size,
                    }
                )
            else:
                low = _u32(raw, at + 4)
                high = _u16(raw, at + 8)
                if low is None or high is None:
                    continue
                child_block = (high << 32) | low
                child = _chunk(
                    data, volume_offset + child_block * block_size, block_size
                )
                if child is None:
                    issues.append(
                        f"extent index at {path} points to block {child_block} outside supplied bytes"
                    )
                    continue
                walk(child, depth + 1, f"{path}/block {child_block}")

    walk(bytes(area[:60]), 0, "root")
    leaves.sort(key=lambda item: item["logical_block"])
    summary = {
        "magic": "F30A",
        "depth": max_depth,
        "nodes_visited": nodes,
        "extent_count": len(leaves),
        "allocated_bytes": sum(item["length_bytes"] for item in leaves if not item["uninitialized"]),
    }
    return leaves, summary, issues


def parse_extent_tree(
    data: bytes,
    *,
    area: bytes,
    block_size: int = 4096,
    volume_offset: int = 0,
    max_nodes: int = MAX_EXTENT_NODES,
) -> dict[str, Any]:
    """Walk an ext4 extent tree rooted in the supplied 60-byte inode area."""
    area = _bytes(area)
    data = _bytes(data)
    block_size = _limit(block_size, "block_size", 512, 65536)
    volume_offset = _offset(volume_offset, "volume_offset")
    max_nodes = _limit(max_nodes, "max_nodes", 1, 4096)
    report = _result("ext4_extents", block_size=block_size, extents=[], summary=None)
    leaves, summary, issues = _extent_tree(
        data, area=area, block_size=block_size, volume_offset=volume_offset, max_nodes=max_nodes
    )
    report["extents"] = leaves
    report["summary"] = summary
    report["issues"].extend(issues)
    return _finish(report)


def parse_ext_journal(
    data: bytes,
    *,
    offset: int = 0,
    block_size: int | None = None,
    max_blocks: int = MAX_JOURNAL_BLOCKS,
) -> dict[str, Any]:
    """Summarize JBD2 transactions; never replays or executes journal data."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_blocks = _limit(max_blocks, "max_blocks", 1, 4096)
    report = _result("ext4_journal", offset=offset, superblock=None, transactions=[])
    header = _chunk(data, offset, 1024)
    if header is None or _u32(header, 0) != JBD2_MAGIC:
        _warn(report, "JBD2 magic C03B3998 not found at journal offset")
        return _finish(report)
    detected = _u32(header, 12) or 0
    if block_size is None:
        block_size = detected or 4096
    block_size = _limit(block_size, "block_size", 512, 65536)
    if detected and detected != block_size:
        _warn(report, f"journal declares {detected}-byte blocks; caller supplied {block_size}")
    superblock = {
        "magic": "C03B3998",
        "sequence": _u32(header, 4),
        "block_type": _u32(header, 8),
        "block_size": block_size,
        "maxlen": _u32(header, 16),
        "first_block": _u32(header, 20),
        "start_block": _u32(header, 24),
    }
    report["superblock"] = superblock
    if block_size < 1024:
        _warn(report, "journal block size is too small for a JBD2 superblock")
        return _finish(report)

    transactions: dict[int, dict[str, Any]] = {}
    scanned = 0
    for block_index in range(min(max_blocks, max(0, len(data) // block_size))):
        block_at = offset + block_index * block_size
        block = _chunk(data, block_at, block_size)
        if block is None or _u32(block, 0) != JBD2_MAGIC:
            continue
        scanned += 1
        kind = _u32(block, 4)
        sequence = _u32(block, 8)
        if kind not in (1, 2, 3) or sequence is None:
            continue
        entry = transactions.setdefault(
            sequence,
            {
                "sequence": sequence,
                "descriptor_blocks": [],
                "metadata_blocks": [],
                "commit_blocks": [],
                "revoke_blocks": [],
                "revoked_blocks": [],
                "committed": False,
            },
        )
        if kind == 1:  # descriptor block with tagged metadata blocks
            entry["descriptor_blocks"].append(block_at)
            tag_at = 16
            while tag_at + 12 <= block_size:
                tag_block = _u64(block, tag_at)
                flags = _u32(block, tag_at + 8)
                if tag_block is None or flags is None or tag_block == 0:
                    break
                same_uuid = bool(flags & 0x0002)
                last = bool(flags & 0x0001)
                entry["metadata_blocks"].append(
                    {
                        "block": tag_block,
                        "byte_offset": tag_block * block_size,
                        "same_uuid": same_uuid,
                        "escaped": bool(flags & 0x0004),
                    }
                )
                tag_at += 12 if same_uuid else 28
                if last:
                    break
        elif kind == 2:  # commit block
            check = _u32(block, 12)
            entry["commit_blocks"].append(
                {
                    "byte_offset": block_at,
                    "checksum": f"0x{check:08x}" if check is not None else None,
                }
            )
            entry["committed"] = True
        elif kind == 3:  # revoke block
            entry["revoke_blocks"].append(block_at)
            for at in range(16, min(block_size, 4096) - 8, 8):
                revoked = _u64(block, at)
                if revoked is None or revoked == 0:
                    break
                entry["revoked_blocks"].append(revoked)
    report["transactions"] = sorted(transactions.values(), key=lambda item: item["sequence"])
    report["blocks_scanned"] = scanned
    if not transactions:
        _warn(report, "no JBD2 descriptor, commit or revoke block found in scanned range")
    if any(not item["committed"] for item in report["transactions"]):
        _warn(report, "at least one transaction has no commit block in the supplied bytes")
    return _finish(report)


def _decode_ext_inode(
    raw: bytes,
    *,
    number: int,
    block_size: int,
    data: bytes,
    volume_offset: int,
    max_nodes: int,
) -> dict[str, Any]:
    mode = _u16(raw, 0) or 0
    size_low = _u32(raw, 4) or 0
    size_high = _u32(raw, 108) or 0
    file_type = mode >> 12
    size = (size_low | (size_high << 32)) if file_type == 0x8 else size_low
    atime = _u32(raw, 8)
    ctime = _u32(raw, 12)
    mtime = _u32(raw, 16)
    dtime = _u32(raw, 20)
    flags = _u32(raw, 32) or 0
    links = _u16(raw, 26)
    inode = {
        "number": number,
        "mode": f"0x{mode:04x}",
        "file_type": {
            0x4: "directory", 0x8: "regular", 0xA: "symlink", 0xC: "block_device",
            0x2: "character_device", 0x6: "fifo", 0xE: "socket",
        }.get(file_type, "unknown"),
        "size": size,
        # ext4 i_size_high (i_dir_acl for directories); folded into ``size``
        # only for regular files, but preserved here as raw evidence.
        "i_size_high": size_high,
        "uid": _u16(raw, 2),
        "gid": _u16(raw, 24),
        "links_count": links,
        "blocks_512": _u32(raw, 28),
        "flags": f"0x{flags:08x}",
        "generation": _u32(raw, 64),
        "timestamps": {
            "access": _ext_time(atime, _u32(raw, 144)),
            "change": _ext_time(ctime, _u32(raw, 148)),
            "modify": _ext_time(mtime, _u32(raw, 152)),
            "delete": _ext_time(dtime, _u32(raw, 156)),
        },
        "deleted": bool(dtime) or (links == 0 and size > 0),
        "deletion_evidence": (
            "dtime is set" if dtime else "zero link count with non-zero size" if links == 0 and size > 0 else None
        ),
        "extent_tree_used": bool(flags & EXT4_EXTENTS_FL),
        "extents": [],
        "extent_summary": None,
        "direct_blocks": [],
    }
    area = _chunk(raw, 40, 60) or b""
    if flags & EXT4_EXTENTS_FL and _u16(area, 0) == EXT4_EXTENT_MAGIC:
        leaves, summary, issues = _extent_tree(
            data, area=area, block_size=block_size, volume_offset=volume_offset, max_nodes=max_nodes
        )
        inode["extents"] = leaves
        inode["extent_summary"] = summary
        inode["extent_issues"] = issues
    elif file_type == 0x8:
        for index in range(12):
            pointer = _u32(area, index * 4)
            if pointer:
                inode["direct_blocks"].append(
                    {"index": index, "block": pointer, "byte_offset": pointer * block_size}
                )
    return inode


def parse_ext(
    data: bytes,
    *,
    offset: int = 0,
    inode_numbers: list[int] | None = None,
    max_inodes: int = 128,
    max_nodes: int = MAX_EXTENT_NODES,
    journal_offset: int | None = None,
    max_journal_blocks: int = MAX_JOURNAL_BLOCKS,
) -> dict[str, Any]:
    """Interpret an ext2/ext3/ext4 volume from bytes already in memory."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_inodes = _limit(max_inodes, "max_inodes", 1, MAX_INODES)
    max_nodes = _limit(max_nodes, "max_nodes", 1, 4096)
    report = _result(
        "ext",
        offset=offset,
        superblock=None,
        block_groups=[],
        inodes=[],
        deleted=[],
        journal=None,
    )
    sb_offset = offset + 1024
    sb = _chunk(data, sb_offset, 1024)
    if sb is None:
        _warn(report, "ext superblock at offset 1024 is outside the supplied bytes")
        return _finish(report)
    if _u16(sb, 56) != EXT_MAGIC:
        _warn(report, f"ext magic at offset 1080 is 0x{_u16(sb, 56):04x}, expected 0xEF53")
        return _finish(report)

    log_block = _u32(sb, 24) or 0
    if log_block > 6:
        _warn(report, f"unsupported ext block-size shift {log_block}")
        return _finish(report)
    block_size = 1024 << log_block
    revision = _u32(sb, 76) or 0
    compat = _u32(sb, 92) or 0
    incompat = _u32(sb, 96) or 0
    ro_compat = _u32(sb, 100) or 0
    blocks_low = _u32(sb, 4) or 0
    blocks_high = _u32(sb, 336) if incompat & EXT4_64BIT else 0
    blocks_count = blocks_low | ((blocks_high or 0) << 32)
    first_data_block = _u32(sb, 20) or 0
    blocks_per_group = _u32(sb, 32) or 0
    inodes_per_group = _u32(sb, 40) or 0
    inode_size = (_u16(sb, 88) or 128) if revision >= 1 else 128
    desc_size = _u16(sb, 254) or 32
    if inode_size < 128 or inode_size > block_size:
        _warn(report, f"implausible ext inode size {inode_size}; using 128")
        inode_size = 128
    if blocks_per_group == 0 or inodes_per_group == 0:
        _warn(report, "ext superblock declares zero blocks or inodes per group")
        return _finish(report)
    group_count = max(
        1,
        (blocks_count - first_data_block + blocks_per_group - 1) // blocks_per_group,
    )
    if group_count > MAX_INODES:
        _warn(report, f"ext declares {group_count} block groups; parsing is bounded")
        group_count = MAX_INODES
    uuid = _chunk(sb, 104, 16)
    volume_name = _chunk(sb, 120, 16)
    superblock = {
        "magic": "EF53",
        "revision": revision,
        "state": _u16(sb, 58),
        "errors": _u16(sb, 60),
        "block_size": block_size,
        "blocks_count": blocks_count,
        "free_blocks": _u32(sb, 12),
        "inodes_count": _u32(sb, 0),
        "free_inodes": _u32(sb, 16),
        "first_data_block": first_data_block,
        "blocks_per_group": blocks_per_group,
        "inodes_per_group": inodes_per_group,
        "inode_size": inode_size,
        "descriptor_size": desc_size,
        "block_group_count": group_count,
        "features": {
            "compat": f"0x{compat:08x}",
            "incompat": f"0x{incompat:08x}",
            "ro_compat": f"0x{ro_compat:08x}",
            "extents": bool(incompat & 0x40),
            "64bit": bool(incompat & EXT4_64BIT),
        },
        "uuid": _hex(uuid),
        "volume_name": _clean_text(volume_name) if volume_name is not None else None,
        "last_orphan": _u32(sb, 268),
        "journal_uuid": _hex(_chunk(sb, 260, 16)),
        "journal_inum": _u32(sb, 264),
        "mount_time": _iso_epoch(_u32(sb, 44) or 0),
        "write_time": _iso_epoch(_u32(sb, 48) or 0),
    }
    report["superblock"] = superblock
    if desc_size < 32:
        _warn(report, f"ext descriptor size {desc_size} is below the 32-byte minimum")
        desc_size = 32

    table_at = offset + (first_data_block + 1) * block_size
    groups: list[dict[str, Any]] = []
    inode_table_by_group: dict[int, int] = {}
    for group in range(group_count):
        raw = _chunk(data, table_at + group * desc_size, desc_size)
        if raw is None:
            _warn(report, f"group descriptor {group} is outside the supplied bytes")
            break
        block_bitmap = _u32(raw, 0)
        inode_bitmap = _u32(raw, 4)
        inode_table = _u32(raw, 8)
        checksum = _u32(raw, 22)
        group_entry = {
            "index": group,
            "block_bitmap": block_bitmap,
            "inode_bitmap": inode_bitmap,
            "inode_table": inode_table,
            "free_blocks": _u16(raw, 12),
            "free_inodes": _u16(raw, 14),
            "used_dirs": _u16(raw, 16),
            "flags": _u16(raw, 18),
            "checksum": f"0x{checksum:08x}" if checksum is not None else None,
            "inode_table_byte_offset": (
                offset + inode_table * block_size if inode_table is not None else None
            ),
        }
        groups.append(group_entry)
        if inode_table:
            inode_table_by_group[group] = inode_table
    report["block_groups"] = groups

    targets: list[int] = []
    if inode_numbers is not None:
        if not isinstance(inode_numbers, list):
            raise TypeError("inode_numbers must be a list of integers")
        for number in inode_numbers:
            if isinstance(number, bool) or not isinstance(number, int) or number < 1:
                raise ValueError("inode numbers must be positive integers")
            targets.append(number)
    else:
        targets.extend(range(1, min(max_inodes + 1, group_count * inodes_per_group + 1)))
        first_ino = _u32(sb, 84) or 1
        if 1 < first_ino <= max_inodes and first_ino not in targets:
            targets[-1] = first_ino
    inodes: list[dict[str, Any]] = []
    for number in targets:
        group = (number - 1) // inodes_per_group
        index = (number - 1) % inodes_per_group
        table_block = inode_table_by_group.get(group)
        if table_block is None:
            continue
        raw = _chunk(
            data,
            offset + table_block * block_size + index * inode_size,
            inode_size,
        )
        if raw is None:
            _warn(report, f"inode {number} lies outside the supplied bytes")
            continue
        decoded = _decode_ext_inode(
            raw,
            number=number,
            block_size=block_size,
            data=data,
            volume_offset=offset,
            max_nodes=max_nodes,
        )
        if not any(raw) and not inode_numbers:
            continue
        inodes.append(decoded)
        for problem in decoded.get("extent_issues", []):
            _warn(report, f"inode {number}: {problem}")
    report["inodes"] = inodes
    report["deleted"] = [
        {"number": item["number"], "size": item["size"], "evidence": item["deletion_evidence"]}
        for item in inodes
        if item["deleted"]
    ]

    if journal_offset is not None:
        report["journal"] = parse_ext_journal(
            data,
            offset=_offset(journal_offset, "journal_offset"),
            block_size=block_size,
            max_blocks=max_journal_blocks,
        )
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0063 to G-0069: NTFS MFT, attributes, ADS, USN journal, $LogFile,
# hard links and reparse points


_NTFS_LOG_OPS = {
    0x00: "Noop", 0x01: "CompensationLogRecord",
    0x02: "InitializeFileRecordSegment", 0x03: "DeallocateFileRecordSegment",
    0x04: "WriteEndOfFileRecordSegment", 0x05: "CreateAttribute",
    0x06: "DeleteAttribute", 0x07: "UpdateResidentAttributeValue",
    0x08: "UpdateNonResidentAttributeValue", 0x09: "UpdateMappingPairs",
    0x0A: "DeleteDirtyClusters", 0x0B: "SetNewAttributeSizes",
    0x0C: "AddIndexEntryToRoot", 0x0D: "DeleteIndexEntryFromRoot",
    0x0E: "AddIndexEntryToAllocationBuffer", 0x0F: "DeleteIndexEntryFromAllocationBuffer",
    0x10: "WriteEndOfIndexBuffer", 0x11: "SetIndexEntryVcnInRoot",
    0x12: "SetIndexEntryVcnInAllocationBuffer", 0x13: "UpdateFileNameInRoot",
    0x14: "UpdateFileNameInAllocationBuffer", 0x15: "SetBitsInNonResidentBitMap",
    0x16: "ClearBitsInNonResidentBitMap", 0x17: "HotFix",
    0x18: "EndTopLevelAction", 0x19: "PrepareTransaction",
    0x1A: "CommitTransaction", 0x1B: "ForgetTransaction",
    0x1C: "OpenNonResidentAttribute", 0x1D: "OpenAttributeTableDump",
    0x1E: "AttributeNamesDump", 0x1F: "DirtyPageTableDump",
    0x20: "TransactionTableDump", 0x21: "UpdateRecordDataInRoot",
    0x22: "UpdateRecordDataInAllocationBuffer",
}


def _decode_runlist(
    raw: bytes, pos: int, *, cluster_size: int = 4096, max_runs: int = MAX_EXTENT_NODES
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    cursor = pos
    last_lcn = 0
    while cursor < len(raw) and len(runs) < max_runs:
        header = raw[cursor]
        cursor += 1
        if header == 0:
            break
        length_bytes = header & 0x0F
        offset_bytes = header >> 4
        if length_bytes == 0 or length_bytes > 8 or offset_bytes > 8:
            break
        if cursor + length_bytes + offset_bytes > len(raw):
            break
        length = int.from_bytes(raw[cursor : cursor + length_bytes], "little")
        cursor += length_bytes
        offset_raw = raw[cursor : cursor + offset_bytes]
        cursor += offset_bytes
        offset = int.from_bytes(offset_raw, "little", signed=True) if offset_raw else None
        if offset is not None:
            last_lcn += offset
        runs.append(
            {
                "length_clusters": length,
                "relative_lcn": offset,
                "lcn": None if offset is None else last_lcn,
                "sparse": offset is None,
                "start_byte": None if offset is None else last_lcn * cluster_size,
                "length_bytes": length * cluster_size,
                "start_vcn": sum(item["length_clusters"] for item in runs),
            }
        )
    return runs


def _apply_fixups(raw: bytes, *, bytes_per_sector: int) -> tuple[bytes, list[str]]:
    issues: list[str] = []
    data = bytearray(raw)
    usa_offset = _u16(data, 4)
    usa_count = _u16(data, 6)
    if usa_offset is None or usa_count is None:
        return bytes(data), ["MFT record has no update sequence array"]
    if usa_count < 1 or usa_offset + usa_count * 2 > len(data):
        return bytes(data), ["MFT update sequence array lies outside the record"]
    if bytes_per_sector < 2 or bytes_per_sector > 65536:
        return bytes(data), ["implausible bytes-per-sector value in NTFS boot sector"]
    expected = bytes(data[usa_offset : usa_offset + 2])
    for index in range(min(usa_count - 1, len(data) // bytes_per_sector)):
        at = (index + 1) * bytes_per_sector - 2
        if at + 2 > len(data):
            break
        if bytes(data[at : at + 2]) != expected:
            issues.append(f"update sequence check failed for sector {index}")
            continue
        replacement = data[usa_offset + 2 + index * 2 : usa_offset + 4 + index * 2]
        if len(replacement) == 2:
            data[at : at + 2] = replacement
    return bytes(data), issues


def _parse_mft_attribute(raw: bytes, at: int, *, cluster_size: int) -> dict[str, Any] | None:
    attr_type = _u32(raw, at)
    length = _u32(raw, at + 4)
    if attr_type is None or length is None or length < 16 or at + length > len(raw):
        return None
    name_length = _u8(raw, at + 9) or 0
    name_offset = _u16(raw, at + 10) or 0
    name = None
    if name_length and name_offset + name_length * 2 <= length:
        name = _utf16(raw[at + name_offset : at + name_offset + name_length * 2])
    attr: dict[str, Any] = {
        "type": f"0x{attr_type:08x}",
        "type_name": _NTFS_ATTR_NAMES.get(attr_type, "unknown"),
        "length": length,
        "non_resident": bool(_u8(raw, at + 8)),
        "name": name,
        "id": _u16(raw, at + 14),
        "flags": _u16(raw, at + 12),
    }
    if not attr["non_resident"]:
        value_length = _u32(raw, at + 16)
        value_offset = _u16(raw, at + 20)
        if value_length is None or value_offset is None or at + value_offset + value_length > at + length:
            attr["issues"] = ["resident attribute value lies outside the attribute"]
            attr["value"] = None
            return attr
        value = bytes(raw[at + value_offset : at + value_offset + value_length])
        attr["value_length"] = value_length
        attr["value"] = value.hex().upper()
        if attr_type == 0x10:  # $STANDARD_INFORMATION
            attr["timestamps"] = {
                "creation": _filetime(_u64(value, 0)),
                "modify": _filetime(_u64(value, 8)),
                "mft_change": _filetime(_u64(value, 16)),
                "access": _filetime(_u64(value, 24)),
            }
            file_attributes = _u32(value, 32) or 0
            attr["file_attributes"] = _flags(file_attributes, _NTFS_FILE_ATTRS)
        elif attr_type == 0x30:  # $FILE_NAME
            name_len = _u8(value, 64) or 0
            attr["timestamps"] = {
                "creation": _filetime(_u64(value, 8)),
                "modify": _filetime(_u64(value, 16)),
                "mft_change": _filetime(_u64(value, 24)),
                "access": _filetime(_u64(value, 32)),
            }
            attr["parent_reference"] = _u64(value, 0)
            attr["allocated_size"] = _u64(value, 40)
            attr["real_size"] = _u64(value, 48)
            attr["namespace"] = _u8(value, 65)
            if 68 + name_len * 2 <= len(value):
                attr["file_name"] = _utf16(value[68 : 68 + name_len * 2])
        elif attr_type == 0xC0:  # $REPARSE_POINT
            tag = _u32(value, 0)
            data_length = _u16(value, 4) or 0
            attr["reparse_tag"] = f"0x{tag:08x}" if tag is not None else None
            attr["reparse_data_length"] = data_length
            if tag in (_REPARSE_MOUNT_POINT, _REPARSE_SYMLINK) and len(value) >= 16:
                sub_offset = _u16(value, 8) or 0
                sub_length = _u16(value, 10) or 0
                print_offset = _u16(value, 12) or 0
                print_length = _u16(value, 14) or 0
                targets: list[str] = []
                for offset, length in ((sub_offset, sub_length), (print_offset, print_length)):
                    if 16 + offset + length <= len(value):
                        targets.append(_utf16(value[16 + offset : 16 + offset + length]))
                attr["targets"] = targets
            else:
                attr["targets"] = []
                attr["payload_prefix"] = value[8:40].hex().upper()
            attr["reparse_kind"] = (
                "mount_point" if tag == _REPARSE_MOUNT_POINT else
                "symbolic_link" if tag == _REPARSE_SYMLINK else "other"
            )
    else:
        starting_vcn = _u64(raw, at + 16)
        last_vcn = _u64(raw, at + 24)
        runlist_offset = _u16(raw, at + 32)
        attr["starting_vcn"] = starting_vcn
        attr["last_vcn"] = last_vcn
        attr["allocated_size"] = _u64(raw, at + 40)
        attr["real_size"] = _u64(raw, at + 48)
        attr["initialized_size"] = _u64(raw, at + 56)
        if runlist_offset is not None and runlist_offset < length:
            attr["runs"] = _decode_runlist(
                raw[at : at + length],
                runlist_offset,
                cluster_size=cluster_size or 4096,
                max_runs=MAX_EXTENT_NODES,
            )
        else:
            attr["runs"] = []
            attr["issues"] = ["non-resident runlist offset lies outside the attribute"]
        attr["sparse"] = any(run["sparse"] for run in attr["runs"])
    return attr


def _parse_mft_record(
    raw: bytes,
    *,
    record_number: int | None,
    bytes_per_sector: int,
    cluster_size: int = 4096,
) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    result: dict[str, Any] = {
        "record_number": record_number,
        "in_use": None,
        "directory": None,
        "sequence": None,
        "link_count": None,
        "base_reference": None,
        "attributes": [],
        "names": [],
        "hard_links": [],
        "data_streams": [],
        "reparse_points": [],
        "timestamps": {},
        "sparse": False,
    }
    if len(raw) < 48:
        return result, ["MFT record shorter than its 48-byte header"]
    signature = raw[:4]
    if signature == b"BAAD":
        return result, ["MFT record marked BAAD (torn or corrupt)"]
    if signature != b"FILE":
        return result, [f"MFT record signature {signature!r} is not FILE"]
    fixed, fixup_issues = _apply_fixups(raw, bytes_per_sector=bytes_per_sector)
    issues.extend(fixup_issues)
    flags = _u16(fixed, 22) or 0
    used = _u32(fixed, 24)
    result.update(
        {
            "in_use": bool(flags & 0x0001),
            "directory": bool(flags & 0x0002),
            "sequence": _u16(fixed, 16),
            "link_count": _u16(fixed, 18),
            "log_sequence_number": _u64(fixed, 8),
            "base_reference": _u64(fixed, 32),
            "used_bytes": used,
            "allocated_bytes": _u32(fixed, 28),
        }
    )
    if used is None or used > len(fixed):
        issues.append("MFT record used size exceeds the supplied record")
        used = len(fixed)
    attrs_at = _u16(fixed, 20) or 0
    seen_types: list[str] = []
    cursor = attrs_at
    while cursor + 16 <= used:
        attr = _parse_mft_attribute(fixed, cursor, cluster_size=cluster_size)
        if attr is None:
            issues.append(f"invalid attribute header at offset {cursor}")
            break
        result["attributes"].append(attr)
        seen_types.append(attr["type"])
        if attr["type"] == "0x00000000":
            break
        advance = attr["length"]
        if not advance or advance < 16:
            issues.append(f"attribute at offset {cursor} declares an invalid length")
            break
        cursor += advance
    for attr in result["attributes"]:
        if attr["type_name"] == "$STANDARD_INFORMATION" and "timestamps" in attr:
            result["timestamps"].update(attr["timestamps"])
        if attr.get("file_name"):
            result["names"].append(
                {
                    "name": attr["file_name"],
                    "parent_reference": attr.get("parent_reference"),
                    "namespace": attr.get("namespace"),
                }
            )
        if attr["type_name"] == "$DATA":
            result["data_streams"].append(
                {
                    "name": attr["name"],
                    "resident": not attr["non_resident"],
                    "size": attr.get("value_length", attr.get("real_size")),
                    "runs": attr.get("runs", []),
                    "sparse": attr.get("sparse", False),
                }
            )
        if attr["type_name"] == "$REPARSE_POINT":
            result["reparse_points"].append(
                {
                    "tag": attr.get("reparse_tag"),
                    "kind": attr.get("reparse_kind"),
                    "targets": attr.get("targets", []),
                }
            )
    result["sparse"] = any(stream["sparse"] for stream in result["data_streams"])
    result["alternate_data_streams"] = [
        stream for stream in result["data_streams"] if stream["name"]
    ]
    result["hard_link_candidates"] = (
        len(result["names"]) if len(result["names"]) > 1 else 0
    )
    return result, issues


def parse_usn_journal(
    data: bytes,
    *,
    offset: int = 0,
    max_records: int = MAX_USN_RECORDS,
) -> dict[str, Any]:
    """Read USN_RECORD v2/v3/v4 entries from a captured journal data stream.

    The three versions do not share field offsets: v2 uses 64-bit file
    references, v3/v4 use 128-bit ones, and v4 carries byte-range extents
    instead of a name. Version-specific layouts are applied here so a v3 or
    v4 record is never decoded with v2 offsets (which would fabricate data).
    """
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_records = _limit(max_records, "max_records", 1, 16384)
    report = _result("ntfs_usn", offset=offset, records=[], scanned_bytes=0)
    window = _chunk(data, offset, min(len(data) - offset, MAX_SCAN_BYTES)) or b""
    cursor = 0
    while cursor + 8 <= len(window) and len(report["records"]) < max_records:
        length = _u32(window, cursor)
        major = _u16(window, cursor + 4)
        if length is None or length < 64 or length > len(window) - cursor:
            cursor += 8
            continue
        if major == 2:
            # 64-bit references: name length/offset at 0x38/0x3A.
            usn_at, time_at, reason_at, source_at, attrs_at = 24, 32, 40, 44, 52
            name_len_at, name_off_at, name_min = 56, 58, 64
            reference_width = 8
        elif major == 3:
            # 128-bit references: name length/offset at 0x48/0x4A.
            usn_at, time_at, reason_at, source_at, attrs_at = 40, 48, 56, 60, 68
            name_len_at, name_off_at, name_min = 72, 74, 76
            reference_width = 16
        elif major == 4:
            # Range-tracking records carry extents, not a name or timestamp.
            usn_at, reason_at, source_at = 40, 56, 60
            time_at = attrs_at = None
            name_len_at = name_off_at = None
            reference_width = 16
        else:
            cursor += 8
            continue
        if name_len_at is None:
            name_length = name_offset = 0
        else:
            name_length = _u16(window, cursor + name_len_at)
            name_offset = _u16(window, cursor + name_off_at)
            if (
                name_length is None or name_offset is None
                or name_offset < name_min or name_offset + name_length > length
            ):
                cursor += 8
                continue
        reason = _u32(window, cursor + reason_at) or 0
        source = _u32(window, cursor + source_at) or 0
        file_attributes = (_u32(window, cursor + attrs_at) or 0) if attrs_at is not None else 0
        entry: dict[str, Any] = {
            "offset": offset + cursor,
            "record_length": length,
            "version": f"{major}.{_u16(window, cursor + 6)}",
            "file_reference": _u64(window, cursor + 8),
            "parent_reference": _u64(window, cursor + 8 + reference_width),
            "usn": _u64(window, cursor + usn_at),
            "timestamp": (
                _filetime(_u64(window, cursor + time_at))
                if time_at is not None else None
            ),
            "reason_codes": _flags(reason, _NTFS_USN_REASONS),
            "reason_raw": f"0x{reason:08x}",
            "source_info": source,
            "file_attributes": _flags(file_attributes, _NTFS_FILE_ATTRS),
            "name": (
                _utf16(window[cursor + name_offset : cursor + name_offset + name_length])
                if name_len_at is not None else ""
            ),
        }
        if reference_width == 16:
            entry["file_reference_hex"] = _hex(_chunk(window, cursor + 8, 16))
            entry["parent_reference_hex"] = _hex(_chunk(window, cursor + 24, 16))
        if major == 4:
            remaining = _u32(window, cursor + 64)
            count = _u16(window, cursor + 68)
            extent_size = _u16(window, cursor + 70)
            extents: list[dict[str, int | None]] = []
            step = extent_size or 16
            if step < 16:
                _warn(report, f"USN v4 record declares implausible extent size {extent_size}")
            else:
                for index in range(min(count or 0, 4096)):
                    at = cursor + 72 + index * step
                    if at + 16 > cursor + length:
                        _warn(report, f"USN v4 extent {index} lies outside the record")
                        break
                    extents.append(
                        {
                            "offset": _u64(window, at),
                            "length": _u64(window, at + 8),
                        }
                    )
            entry.update(
                {
                    "remaining_extents": remaining,
                    "number_of_extents": count,
                    "extent_size": extent_size,
                    "extents": extents,
                    "partial": True,
                }
            )
        report["records"].append(entry)
        cursor += length
    report["scanned_bytes"] = cursor
    if not report["records"]:
        _warn(report, "no plausible USN_RECORD v2/v3/v4 entry was found in the supplied bytes")
    if len(report["records"]) == max_records:
        _warn(report, f"USN record limit ({max_records}) reached; more records may exist")
    return _finish(report)


def parse_ntfs_logfile(
    data: bytes,
    *,
    offset: int = 0,
    max_pages: int = 256,
) -> dict[str, Any]:
    """Summarize NTFS $LogFile pages and log records without replaying them."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_pages = _limit(max_pages, "max_pages", 1, 8192)
    report = _result(
        "ntfs_logfile", offset=offset, restart_pages=[], record_pages=[], records=[]
    )
    window = _chunk(data, offset, min(len(data) - offset, MAX_SCAN_BYTES)) or b""
    page_size = 4096
    data_offset = 0x28
    for page_index in range(min(max_pages, len(window) // 4096)):
        page_at = page_index * 4096
        page = window[page_at : page_at + 4096]
        signature = page[:4]
        if signature == b"RSTR":
            restart_at = _u16(page, 0x18) or 0
            area = page[restart_at:]
            entry = {
                "offset": offset + page_at,
                "system_page_size": _u32(page, 0x10),
                "log_page_size": _u32(page, 0x14),
                "version": (
                    f"{_u16(page, 0x1C)}.{_u16(page, 0x1A)}"
                ),
                "current_lsn": _u64(area, 0),
                "flags": _flags(
                    _u16(area, 0x0E) or 0, {0x0001: "SinglePageIO", 0x0002: "CleanDismount"}
                ),
                "file_size": _u64(area, 0x18),
                "revision": _u32(area, 0x28),
                "record_header_length": _u16(area, 0x24),
                "page_data_offset": _u16(area, 0x26),
            }
            report["restart_pages"].append(entry)
            if entry["log_page_size"] and 512 <= entry["log_page_size"] <= 65536:
                page_size = entry["log_page_size"]
            record_header_length = entry["record_header_length"]
            page_data_offset = entry["page_data_offset"]
            if page_data_offset and 0x20 <= page_data_offset < page_size:
                data_offset = page_data_offset
            if record_header_length and not 0x30 <= record_header_length <= page_size // 2:
                _warn(
                    report,
                    f"NTFS $LogFile declares implausible record header length {record_header_length}",
                )
        elif signature == b"RCRD":
            next_offset = _u16(page, 0x18)
            entry = {
                "offset": offset + page_at,
                "last_lsn": _u64(page, 8),
                "flags": _flags(_u32(page, 0x10) or 0, {0x0001: "RecordEnd"}),
                "page_count": _u16(page, 0x14),
                "page_position": _u16(page, 0x16),
                "next_record_offset": next_offset,
                "last_end_lsn": _u64(page, 0x20),
            }
            report["record_pages"].append(entry)
            cursor = data_offset
            while cursor + 0x30 <= page_size and len(report["records"]) < 8192:
                lsn = _u64(page, cursor)
                if not lsn:
                    break
                client_length = _u32(page, cursor + 0x18) or 0
                record_type = _u32(page, cursor + 0x20)
                transaction_id = _u32(page, cursor + 0x24)
                op_at = cursor + 0x30
                redo = _u16(page, op_at)
                undo = _u16(page, op_at + 2)
                report["records"].append(
                    {
                        "offset": offset + page_at + cursor,
                        "lsn": lsn,
                        "previous_lsn": _u64(page, cursor + 8),
                        "undo_next_lsn": _u64(page, cursor + 16),
                        "client_data_length": client_length,
                        "record_type": record_type,
                        "transaction_id": transaction_id,
                        "redo_operation": _NTFS_LOG_OPS.get(redo, f"0x{redo:04x}"),
                        "undo_operation": _NTFS_LOG_OPS.get(undo, f"0x{undo:04x}"),
                        "target_vcn": _u64(page, op_at + 0x18),
                    }
                )
                advance = 0x30 + ((client_length + 7) // 8) * 8
                if advance < 0x38:
                    break
                cursor += advance
                if next_offset and cursor >= next_offset:
                    break
    if not report["restart_pages"] and not report["record_pages"]:
        _warn(report, "neither RSTR nor RCRD page signature was found")
    if not report["records"] and report["record_pages"]:
        _warn(report, "RCRD pages were found but no log record could be decoded")
    report["partial"] = True
    return _finish(report)


def _decode_mft_reference(value: int | None) -> int | None:
    return value & 0xFFFFFFFFFFFF if value is not None else None


def parse_ntfs(
    data: bytes,
    *,
    offset: int = 0,
    record_numbers: list[int] | None = None,
    max_records: int = 64,
    usn_offset: int | None = None,
    logfile_offset: int | None = None,
    max_usn_records: int = MAX_USN_RECORDS,
) -> dict[str, Any]:
    """Interpret NTFS boot metadata and selected MFT records offline."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_records = _limit(max_records, "max_records", 1, MAX_MFT_RECORDS)
    report = _result(
        "ntfs",
        offset=offset,
        boot=None,
        records=[],
        hard_links=[],
        alternate_data_streams=[],
        reparse_points=[],
        usn=None,
        logfile=None,
    )
    boot = _chunk(data, offset, 512)
    if boot is None:
        _warn(report, "NTFS boot sector is outside the supplied bytes")
        return _finish(report)
    if boot[3:11] != NTFS_MAGIC:
        _warn(report, f"NTFS OEM signature {boot[3:11]!r} is not 'NTFS    '")
        return _finish(report)
    bytes_per_sector = _u16(boot, 11) or 0
    sectors_per_cluster = _u8(boot, 13) or 0
    if bytes_per_sector < 512 or bytes_per_sector > 4096 or sectors_per_cluster < 1:
        _warn(report, "implausible NTFS geometry in boot sector")
        return _finish(report)
    cluster_size = bytes_per_sector * sectors_per_cluster
    if cluster_size > 1 << 20:
        _warn(report, "implausible NTFS cluster size")
        return _finish(report)
    mft_lcn = _u64(boot, 48) or 0
    mirror_lcn = _u64(boot, 56) or 0
    clusters_per_record = int.from_bytes(boot[64:68], "little", signed=True)
    if clusters_per_record > 0:
        record_size = clusters_per_record * bytes_per_sector * sectors_per_cluster
    elif clusters_per_record < 0:
        record_size = 1 << (-clusters_per_record)
    else:
        record_size = cluster_size
    if record_size < 256 or record_size > 1 << 20:
        _warn(report, f"implausible MFT record size {record_size}")
        return _finish(report)
    total_sectors = _u64(boot, 32) or _u16(boot, 19) or 0
    boot_info = {
        "oem": _clean_text(boot[3:11]),
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": cluster_size,
        "total_sectors": total_sectors,
        "mft_lcn": mft_lcn,
        "mft_mirror_lcn": mirror_lcn,
        "mft_byte_offset": offset + mft_lcn * cluster_size,
        "clusters_per_mft_record": clusters_per_record,
        "mft_record_size": record_size,
        "volume_serial": _u64(boot, 72),
    }
    report["boot"] = boot_info

    targets: list[int] = []
    if record_numbers is not None:
        if not isinstance(record_numbers, list):
            raise TypeError("record_numbers must be a list")
        for number in record_numbers:
            if isinstance(number, bool) or not isinstance(number, int) or number < 0:
                raise ValueError("MFT record numbers must be non-negative integers")
            targets.append(number)
    else:
        targets.extend(range(min(max_records, 16)))
    links: dict[int, list[dict[str, Any]]] = {}
    for number in targets:
        record_at = offset + mft_lcn * cluster_size + number * record_size
        raw = _chunk(data, record_at, record_size)
        if raw is None:
            _warn(report, f"MFT record {number} lies outside the supplied bytes")
            continue
        decoded, problems = _parse_mft_record(
            raw,
            record_number=number,
            bytes_per_sector=bytes_per_sector,
            cluster_size=cluster_size,
        )
        report["records"].append(decoded)
        for problem in problems:
            _warn(report, f"MFT record {number}: {problem}")
        for name in decoded["names"]:
            parent = _decode_mft_reference(name["parent_reference"])
            links.setdefault(number, []).append({"name": name["name"], "parent_record": parent})
        for stream in decoded["data_streams"]:
            if stream["name"]:
                report["alternate_data_streams"].append(
                    {"record": number, "name": stream["name"], "size": stream["size"]}
                )
        for point in decoded["reparse_points"]:
            report["reparse_points"].append({"record": number, **point})
    for number, names in links.items():
        parents = {entry["parent_record"] for entry in names}
        if len(names) > 1 and len(parents) > 1:
            report["hard_links"].append(
                {
                    "record": number,
                    "names": [entry["name"] for entry in names],
                    "parent_records": sorted(
                        parent for parent in parents if parent is not None
                    ),
                }
            )
    if usn_offset is not None:
        report["usn"] = parse_usn_journal(
            data, offset=_offset(usn_offset, "usn_offset"), max_records=max_usn_records
        )
    if logfile_offset is not None:
        report["logfile"] = parse_ntfs_logfile(
            data, offset=_offset(logfile_offset, "logfile_offset")
        )
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0070: ReFS volume metadata (dedicated, read-only, explicitly partial)


def _refs_vbr_checksum(raw: bytes, length: int) -> int:
    value = 0
    for index in range(3, min(length, len(raw))):
        if index in (0x16, 0x17):
            continue
        value = ((value >> 1) | ((value & 1) << 15)) & 0xFFFF
        value = (value + raw[index]) & 0xFFFF
    return value


def parse_refs(data: bytes, *, offset: int = 0, cluster_size: int | None = None) -> dict[str, Any]:
    """Read a ReFS boot sector and locate SUPB/CHKP metadata copies.

    The format is only partially documented publicly, so this parser reports
    the fields it can verify and marks its result ``partial``. It never walks
    the B+trees, never repairs metadata and never mounts the volume.
    """
    data = _bytes(data)
    offset = _offset(offset, "offset")
    report = _result("refs", offset=offset, boot=None, superblocks=[], checkpoints=[])
    report["partial"] = True
    boot = _chunk(data, offset, 512)
    if boot is None:
        _warn(report, "ReFS boot sector is outside the supplied bytes")
        return _finish(report)
    if boot[3:11] != b"ReFS\x00\x00\x00\x00":
        _warn(report, "ReFS VBR signature (offset 3, 'ReFS' plus four NULs) not found")
        return _finish(report)
    length = _u16(boot, 0x14) or 0
    stored = _u16(boot, 0x16)
    calculated = _refs_vbr_checksum(boot, length) if 0x57 < length else None
    bytes_per_sector = _u32(boot, 0x20) or 0
    sectors_per_cluster = _u32(boot, 0x24) or 0
    total_sectors = _u64(boot, 0x18) or 0
    if not 0x57 < length <= 512:
        _warn(report, f"ReFS VBR checksummed length {length} is outside 88..512")
    if calculated is not None and stored != calculated:
        _warn(report, f"ReFS VBR checksum mismatch: stored 0x{stored:04x}, calculated 0x{calculated:04x}")
    if not 512 <= bytes_per_sector <= 4096 or sectors_per_cluster not in (
        1, 4, 8, 16, 32, 64, 128, 256, 512
    ):
        _warn(report, "ReFS VBR geometry fields are outside documented values")
    effective_cluster = cluster_size or bytes_per_sector * sectors_per_cluster
    if cluster_size is not None:
        cluster_size = _limit(cluster_size, "cluster_size", 512, 1 << 20)
        effective_cluster = cluster_size
    report["boot"] = {
        "signature": "ReFS",
        "checksummed_length": length,
        "checksum_stored": f"0x{stored:04x}" if stored is not None else None,
        "checksum_calculated": f"0x{calculated:04x}" if calculated is not None else None,
        "total_sectors": total_sectors,
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": effective_cluster,
    }
    if not effective_cluster:
        _warn(report, "ReFS cluster size could not be determined")
        return _finish(report)
    cluster_count = total_sectors * bytes_per_sector // effective_cluster if bytes_per_sector else 0
    primary_super_lcn = 30
    candidates = [primary_super_lcn]
    if cluster_count > 32:
        candidates.extend([cluster_count - 2, cluster_count - 3])
    windows = [offset + lcn * effective_cluster for lcn in candidates]
    for signature, key in ((b"SUPB", "superblocks"), (b"CHKP", "checkpoints")):
        for lcn, at in zip(candidates, windows):
            raw = _chunk(data, at, min(effective_cluster, 4096))
            if raw is None:
                _warn(
                    report,
                    f"{signature.decode()} candidate at LCN {lcn} is outside the supplied bytes",
                )
                continue
            if raw[:4] != signature:
                continue
            entry = {
                "lcn": lcn,
                "offset": at,
                "signature": signature.decode(),
                "header_length": _u16(raw, 4),
                "major_version": _u32(raw, 8),
                "minor_version": _u32(raw, 12),
                "sha256_prefix": hashlib.sha256(raw[:512]).hexdigest(),
            }
            report[key].append(entry)
    if not report["superblocks"]:
        _warn(report, "no SUPB signature found at the expected ReFS cluster positions")
    if not report["checkpoints"]:
        _warn(report, "no CHKP signature found at the expected ReFS cluster positions")
    _warn(report, "ReFS metadata fields beyond SUPB/CHKP signatures are not decoded")
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0071 to G-0073: FAT12/16/32 boot sectors, chains, VFAT names and orphans


def _fat_type(cluster_count: int) -> str:
    if cluster_count < 4085:
        return "FAT12"
    if cluster_count < 65525:
        return "FAT16"
    return "FAT32"


def _fat_entry(table: bytes, cluster: int, fat_type: str) -> int | None:
    if fat_type == "FAT12":
        byte_at = cluster + (cluster // 2)
        if byte_at + 2 > len(table):
            return None
        pair = table[byte_at] | (table[byte_at + 1] << 8)
        return (pair >> 4) if cluster & 1 else (pair & 0x0FFF)
    width = 2 if fat_type == "FAT16" else 4
    pos = cluster * width
    if pos + width > len(table):
        return None
    return int.from_bytes(table[pos : pos + width], "little")


def _fat_short_name(raw: bytes) -> str:
    base = raw[:8].decode("ascii", errors="replace").rstrip()
    extension = raw[8:11].decode("ascii", errors="replace").rstrip()
    if base.startswith("\x05"):
        base = "\xE5" + base[1:]
    return base + ("." + extension if extension else "")


def _vfat_checksum(short_name: bytes) -> int:
    value = 0
    for byte in short_name[:11]:
        value = (((value & 1) << 7) + (value >> 1) + byte) & 0xFF
    return value


def parse_fat(
    data: bytes,
    *,
    offset: int = 0,
    max_clusters: int = 200_000,
    max_entries: int = MAX_DIR_ENTRIES,
) -> dict[str, Any]:
    """Interpret FAT12/16/32 geometry, cluster chains, VFAT names and orphans."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_clusters = _limit(max_clusters, "max_clusters", 16, 2_000_000)
    max_entries = _limit(max_entries, "max_entries", 1, 65536)
    report = _result(
        "fat",
        offset=offset,
        boot=None,
        cluster_chains=[],
        directories=[],
        orphan_chains=[],
        free_clusters=[],
        bad_clusters=[],
        fat_area=None,
    )
    boot = _chunk(data, offset, 512)
    if boot is None:
        _warn(report, "FAT boot sector is outside the supplied bytes")
        return _finish(report)
    if boot[510:512] != b"\x55\xaa" or not (
        boot[0] in (0xEB, 0xE9) or boot[82:90] in _FAT_NAMES
    ):
        _warn(report, "FAT boot sector signature or jump instruction is missing")
        return _finish(report)
    bytes_per_sector = _u16(boot, 11) or 0
    sectors_per_cluster = _u8(boot, 13) or 0
    reserved = _u16(boot, 14) or 0
    fat_count = _u8(boot, 16) or 0
    root_entries = _u16(boot, 17) or 0
    small_total = _u16(boot, 19) or 0
    fat_size16 = _u16(boot, 22) or 0
    total_sectors = _u32(boot, 32) or small_total
    fat_size32 = _u32(boot, 36) or 0
    root_cluster = _u32(boot, 44) or 0
    if not 512 <= bytes_per_sector <= 4096 or not sectors_per_cluster or not fat_count:
        _warn(report, "FAT boot sector has implausible geometry")
        return _finish(report)
    root_dir_sectors = ((root_entries * 32) + bytes_per_sector - 1) // bytes_per_sector
    declared_type = _clean_text(boot[82:90]).strip()
    fat_size = fat_size32 if declared_type == "FAT32" and fat_size32 else fat_size16
    data_sectors = total_sectors - reserved - fat_count * fat_size - root_dir_sectors
    if fat_size <= 0 or data_sectors <= 0:
        _warn(report, "FAT geometry leaves no data region")
        return _finish(report)
    cluster_count = data_sectors // sectors_per_cluster
    if cluster_count <= 0:
        _warn(report, "FAT declares zero data clusters")
        return _finish(report)
    fat_type = declared_type if declared_type in ("FAT12", "FAT16", "FAT32") else _fat_type(cluster_count)
    detected_type = _fat_type(cluster_count)
    if fat_type != detected_type:
        _warn(report, f"FAT label '{fat_type}' disagrees with cluster count ({cluster_count}); using {detected_type}")
        fat_type = detected_type
    fat_area = _chunk(data, offset + reserved * bytes_per_sector, fat_size * bytes_per_sector)
    if fat_area is None:
        _warn(report, "FAT table area is outside the supplied bytes")
        return _finish(report)
    # Documented in docs/W3_02A.md: the FAT table itself is read as ``fat_area``.
    # A bounded summary keeps the report JSON-friendly without copying the
    # whole table a second time.
    report["fat_area"] = {
        "offset": offset + reserved * bytes_per_sector,
        "sectors": fat_size,
        "length_bytes": len(fat_area),
        "sha256": hashlib.sha256(fat_area).hexdigest(),
    }
    data_start = reserved + fat_count * fat_size + root_dir_sectors
    cluster_size = sectors_per_cluster * bytes_per_sector
    root_at = offset + (reserved + fat_count * fat_size) * bytes_per_sector
    boot_info = {
        "type": fat_type,
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": cluster_size,
        "cluster_count": cluster_count,
        "reserved_sectors": reserved,
        "fat_count": fat_count,
        "fat_size_sectors": fat_size,
        "root_entries": root_entries,
        "root_cluster": root_cluster if fat_type == "FAT32" else None,
        "total_sectors": total_sectors,
        "data_start_byte": offset + data_start * bytes_per_sector,
        "volume_label": _clean_text(boot[43:54]) if fat_type != "FAT32" else _clean_text(boot[71:82]),
        "volume_id": _u32(boot, 67),
    }
    report["boot"] = boot_info

    def cluster_at(cluster: int) -> int:
        return offset + data_start * bytes_per_sector + (cluster - 2) * cluster_size

    end_marker = 0x0FFF if fat_type == "FAT12" else (0xFFFF if fat_type == "FAT16" else 0x0FFFFFFF)
    bad_marker = end_marker - 1
    free: list[int] = []
    bad: list[int] = []
    for cluster in range(2, min(cluster_count + 2, max_clusters + 2)):
        value = _fat_entry(fat_area, cluster, fat_type)
        if value is None:
            _warn(report, f"FAT entry for cluster {cluster} is outside the supplied table")
            break
        if value == 0:
            free.append(cluster)
        elif value == bad_marker:
            bad.append(cluster)
    report["free_clusters"] = free
    report["bad_clusters"] = bad
    if bad:
        _warn(report, f"FAT marks {len(bad)} bad cluster(s)")

    claimed: dict[int, int] = {}
    chains: list[dict[str, Any]] = []

    def follow(start: int, source: str) -> list[int]:
        chain: list[int] = []
        seen: set[int] = set()
        cursor = start
        while 2 <= cursor < cluster_count + 2 and len(chain) < max_clusters:
            if cursor in seen:
                _warn(report, f"cluster chain from {start} ({source}) loops at cluster {cursor}")
                break
            seen.add(cursor)
            if cursor in claimed:
                _warn(
                    report,
                    f"cluster {cursor} is cross-linked by {source} and {claimed[cursor]}",
                )
                break
            claimed[cursor] = source
            chain.append(cursor)
            value = _fat_entry(fat_area, cursor, fat_type)
            if value is None:
                _warn(report, f"FAT entry for cluster {cursor} is outside the supplied table")
                break
            if value >= end_marker - 7:
                break
            if value < 2 or value >= cluster_count + 2:
                _warn(report, f"cluster {cursor} points to invalid cluster {value}")
                break
            if value == bad_marker:
                _warn(report, f"cluster {cursor} chain reaches a bad cluster marker")
                break
            cursor = value
        return chain

    if fat_type == "FAT32" and root_cluster >= 2:
        chains.append(
            {
                "start_cluster": root_cluster,
                "source": "root directory",
                "clusters": follow(root_cluster, "root directory"),
            }
        )

    def parse_directory(region: bytes, *, source: str, region_offset: int) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        pending: dict[int, tuple[int, list[str]]] = {}
        for index in range(min(len(region) // 32, max_entries)):
            raw = region[index * 32 : (index + 1) * 32]
            first = raw[0]
            if first == 0:
                break
            attr = _u8(raw, 11) or 0
            deleted = first == 0xE5
            if attr == 0x0F:
                order = first & 0x1F
                checksum = raw[12]
                pieces = b"".join(
                    raw[at : at + 2] for at in (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28)
                )
                current_parts = pending.get(checksum, [])
                current_parts.append((order & 0x1F, _utf16_raw(pieces).rstrip("\x00")))
                pending[checksum] = current_parts
                continue
            short_bytes = bytearray(raw[:11])
            if deleted:
                short_bytes[0] = 0xE5
            checksum = _vfat_checksum(short_bytes)
            long_parts = pending.pop(checksum, [])
            long_name = "".join(text for _, text in sorted(long_parts)).rstrip("\uffff\x00")
            high = _u16(raw, 20) or 0
            low = _u16(raw, 26) or 0
            first_cluster = (high << 16) | low if fat_type == "FAT32" else low
            entry = {
                "index": index,
                "offset": region_offset + index * 32,
                "short_name": _fat_short_name(bytes(short_bytes)),
                "long_name": long_name or None,
                "deleted": deleted,
                "attributes": _flags(
                    attr,
                    {
                        0x01: "READ_ONLY", 0x02: "HIDDEN", 0x04: "SYSTEM", 0x08: "VOLUME_ID",
                        0x10: "DIRECTORY", 0x20: "ARCHIVE",
                    },
                ),
                "first_cluster": first_cluster if first_cluster else None,
                "size": _u32(raw, 28),
                "created": _dos_time(_u16(raw, 16), _u16(raw, 14)),
                "modified": _dos_time(_u16(raw, 24), _u16(raw, 22)),
                "source": source,
            }
            entries.append(entry)
            if first_cluster and not deleted and attr & 0x10:
                chain = follow(first_cluster, f"directory {entry['short_name']}")
                chains.append(
                    {
                        "start_cluster": first_cluster,
                        "source": f"directory {entry['short_name']}",
                        "clusters": chain,
                    }
                )
                for link_index, cluster in enumerate(chain):
                    part = _chunk(data, cluster_at(cluster), cluster_size) or b""
                    sub = parse_directory(
                        part,
                        source=f"{source}/{entry['short_name']}",
                        region_offset=cluster_at(cluster),
                    )
                    entries.extend(sub)
                    if link_index >= max_entries // 32:
                        break
        return entries

    if fat_type == "FAT32" and root_cluster >= 2:
        root_chain = chains[0]["clusters"] if chains else []
        for cluster in root_chain:
            region = _chunk(data, cluster_at(cluster), cluster_size) or b""
            report["directories"].extend(
                parse_directory(region, source="/", region_offset=cluster_at(cluster))
            )
    else:
        root_region = _chunk(data, root_at, root_entries * 32) or b""
        report["directories"].extend(parse_directory(root_region, source="/", region_offset=root_at))

    for entry in report["directories"]:
        cluster = entry.get("first_cluster")
        if cluster and not entry["deleted"] and 2 <= cluster < cluster_count + 2:
            chains.append(
                {
                    "start_cluster": cluster,
                    "source": f"file {entry['short_name']}",
                    "clusters": follow(cluster, f"file {entry['short_name']}"),
                }
            )
    report["cluster_chains"] = chains
    reachable = {cluster for chain in chains for cluster in chain["clusters"]}
    orphans: list[dict[str, Any]] = []
    for cluster in range(2, min(cluster_count + 2, max_clusters + 2)):
        if cluster in reachable:
            continue
        value = _fat_entry(fat_area, cluster, fat_type)
        if value is None or value == 0 or value == bad_marker:
            continue
        if end_marker - 15 <= value < end_marker - 7:  # reserved FAT values
            continue
        chain: list[int] = []
        cursor = cluster
        while 2 <= cursor < cluster_count + 2 and cursor not in chain and len(chain) < max_clusters:
            if cursor in reachable:
                break
            chain.append(cursor)
            following = _fat_entry(fat_area, cursor, fat_type)
            if following is None or following < 2 or following >= end_marker - 7:
                break
            cursor = following
        if chain:
            reachable.update(chain)
            orphans.append(
                {
                    "start_cluster": cluster,
                    "length_clusters": len(chain),
                    "length_bytes": len(chain) * cluster_size,
                }
            )
    report["orphan_chains"] = orphans
    if orphans:
        _warn(report, f"{len(orphans)} orphaned FAT cluster chain(s) detected")
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0074: exFAT directories and allocation bitmaps


def parse_exfat(
    data: bytes,
    *,
    offset: int = 0,
    max_entries: int = MAX_EXTFAT_ENTRIES,
    max_clusters: int = 200_000,
) -> dict[str, Any]:
    """Interpret exFAT directory entries and allocation bitmaps read-only."""
    data = _bytes(data)
    offset = _offset(offset, "offset")
    max_entries = _limit(max_entries, "max_entries", 1, 65536)
    max_clusters = _limit(max_clusters, "max_clusters", 16, 2_000_000)
    report = _result(
        "exfat",
        offset=offset,
        boot=None,
        directories=[],
        allocation_bitmaps=[],
        upcase_tables=[],
        volume_labels=[],
    )
    boot = _chunk(data, offset, 512)
    if boot is None:
        _warn(report, "exFAT boot sector is outside the supplied bytes")
        return _finish(report)
    if boot[3:11] != _EXFAT_NAME or boot[510:512] != b"\x55\xaa":
        _warn(report, "exFAT signature 'EXFAT   ' or 55AA terminator is missing")
        return _finish(report)
    if any(boot[11:64]):
        _warn(report, "exFAT boot sector bytes 11..63 are not zero")
    volume_length = _u64(boot, 0x28) or 0
    fat_offset = _u32(boot, 0x30) or 0
    fat_length = _u32(boot, 0x34) or 0
    heap_offset = _u32(boot, 0x38) or 0
    cluster_count = _u32(boot, 0x3C) or 0
    root_cluster = _u32(boot, 0x40) or 0
    serial = _u32(boot, 0x44)
    revision = _u16(boot, 0x48)
    flags = _u16(boot, 0x4A)
    sector_shift = _u8(boot, 0x4C) or 0
    cluster_shift = _u8(boot, 0x4D) or 0
    fat_count = _u8(boot, 0x4E) or 0
    if sector_shift < 9 or sector_shift > 12 or cluster_shift < sector_shift:
        _warn(report, "exFAT sector/cluster shifts are outside documented values")
        return _finish(report)
    bytes_per_sector = 1 << sector_shift
    cluster_size = 1 << cluster_shift
    sectors_per_cluster = cluster_size // bytes_per_sector
    fat_area = _chunk(data, offset + fat_offset * bytes_per_sector, fat_length * bytes_per_sector)
    if fat_area is None and fat_length:
        _warn(report, "exFAT table area is outside the supplied bytes")
    report["boot"] = {
        "signature": "EXFAT   ",
        "volume_sectors": volume_length,
        "fat_offset_sectors": fat_offset,
        "fat_length_sectors": fat_length,
        "fat_count": fat_count,
        "cluster_heap_offset_sectors": heap_offset,
        "cluster_count": cluster_count,
        "cluster_size": cluster_size,
        "sectors_per_cluster": sectors_per_cluster,
        "root_cluster": root_cluster,
        "volume_serial": serial,
        "revision": f"0x{revision:04x}",
        "volume_flags": f"0x{flags:04x}",
        "data_start_byte": offset + heap_offset * bytes_per_sector,
    }

    def cluster_at(cluster: int) -> int:
        return offset + heap_offset * bytes_per_sector + (cluster - 2) * cluster_size

    def chain(start: int) -> list[int]:
        result: list[int] = []
        cursor = start
        while 2 <= cursor < cluster_count + 2 and len(result) < max_clusters:
            if cursor in result:
                _warn(report, f"exFAT chain loops at cluster {cursor}")
                break
            result.append(cursor)
            if fat_area is None or cursor * 4 + 4 > len(fat_area):
                break
            following = int.from_bytes(fat_area[cursor * 4 : cursor * 4 + 4], "little")
            if following < 2 or following >= cluster_count + 2:
                break
            cursor = following
        return result

    def parse_region(region: bytes, *, region_offset: int, source: str) -> None:
        current: dict[str, Any] | None = None
        names: list[str] = []
        stream_seen = False

        def flush() -> None:
            nonlocal current, names, stream_seen
            if current is not None:
                current["name"] = "".join(names).rstrip("\x00") or None
                report["directories"].append(current)
            current = None
            names = []
            stream_seen = False

        for index in range(min(len(region) // 32, max_entries)):
            raw = region[index * 32 : (index + 1) * 32]
            kind = raw[0]
            if kind == 0x00:
                flush()
                break
            if kind == 0xE5:
                flush()
                continue
            if kind == 0x85:
                flush()
                current = {
                    "offset": region_offset + index * 32,
                    "source": source,
                    "attributes": _flags(
                        _u16(raw, 4) or 0,
                        {
                            0x01: "READ_ONLY", 0x02: "HIDDEN", 0x04: "SYSTEM",
                            0x10: "DIRECTORY", 0x20: "ARCHIVE",
                        },
                    ),
                    "created": _dos_time(_u16(raw, 10), _u16(raw, 8)),
                    "modified": _dos_time(_u16(raw, 14), _u16(raw, 12)),
                    "accessed": _dos_time(_u16(raw, 18), _u16(raw, 16)),
                    "first_cluster": None,
                    "data_length": None,
                    "valid_data_length": None,
                    "contiguous": None,
                    "name": None,
                }
            elif kind == 0xC0 and current is not None and not stream_seen:
                flags2 = _u8(raw, 1) or 0
                current["contiguous"] = bool(flags2 & 0x02)
                current["valid_data_length"] = _u64(raw, 8)
                current["first_cluster"] = _u32(raw, 16)
                current["data_length"] = _u64(raw, 24)
                stream_seen = True
            elif kind == 0x81 and current is not None:
                names.append(_utf16_raw(raw[2:32]))
            elif kind == 0xC0:
                # A standalone 0xC0 entry is an allocation bitmap descriptor,
                # not a file stream extension (exFAT reuses the type value).
                flush()
                flags2 = _u8(raw, 1) or 0
                first = _u32(raw, 4)
                length = _u64(raw, 8)
                report["allocation_bitmaps"].append(
                    {
                        "offset": region_offset + index * 32,
                        "first_cluster_valid": bool(flags2 & 0x01),
                        "first_cluster": first,
                        "data_length": length,
                    }
                )
            elif kind == 0xC1:
                report["upcase_tables"].append(
                    {
                        "offset": region_offset + index * 32,
                        "first_cluster": _u32(raw, 4),
                        "data_length": _u64(raw, 8),
                    }
                )
            elif kind == 0xC2:
                name_len = _u8(raw, 1) or 0
                report["volume_labels"].append(
                    {
                        "offset": region_offset + index * 32,
                        "label": _utf16(raw[2 : 2 + min(name_len * 2, 30)]),
                    }
                )
        flush()

    if root_cluster >= 2:
        for cluster in chain(root_cluster):
            region = _chunk(data, cluster_at(cluster), cluster_size) or b""
            parse_region(region, region_offset=cluster_at(cluster), source="/")
    else:
        _warn(report, "exFAT root directory cluster is invalid")
    if not report["directories"]:
        _warn(report, "no exFAT file directory entries were decoded")

    for bitmap in report["allocation_bitmaps"]:
        first = bitmap["first_cluster"]
        length = bitmap["data_length"] or 0
        if first is None or first < 2 or not length:
            _warn(report, "exFAT allocation bitmap descriptor has no usable cluster range")
            continue
        raw = _chunk(data, cluster_at(first), min(length, max_clusters // 8 + 1))
        if raw is None:
            _warn(report, "exFAT allocation bitmap lies outside the supplied bytes")
            continue
        allocated: list[int] = []
        free: list[int] = []
        limit = min(cluster_count, len(raw) * 8, max_clusters)
        for cluster_number in range(limit):
            byte = raw[cluster_number // 8]
            bit = (byte >> (cluster_number % 8)) & 1
            (allocated if bit else free).append(cluster_number + 2)
        bitmap["allocated_count"] = len(allocated)
        bitmap["free_count"] = len(free)
        bitmap["allocated_clusters"] = allocated[:4096]
        bitmap["free_clusters"] = free[:4096]
    return _finish(report)


# ---------------------------------------------------------------------------
# G-0075: sparse files and unallocated intervals across supported formats


def _gaps(covered: list[tuple[int, int]], total: int, *, max_ranges: int) -> list[dict[str, int]]:
    merged: list[list[int]] = []
    for start, end in sorted((a, b) for a, b in covered if b > a):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    result: list[dict[str, int]] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            result.append({"start": cursor, "length": start - cursor})
            if len(result) >= max_ranges:
                return result
        cursor = max(cursor, end)
    if cursor < total:
        result.append({"start": cursor, "length": total - cursor})
    return result[:max_ranges]


def find_sparse_and_unallocated(
    *,
    extents: list[dict[str, Any]] | None = None,
    runs: list[dict[str, Any]] | None = None,
    fat_free_clusters: list[int] | None = None,
    exfat_free_clusters: list[int] | None = None,
    block_size: int = 512,
    cluster_size: int | None = None,
    file_size: int | None = None,
    volume_size: int | None = None,
    max_ranges: int = 4096,
) -> dict[str, Any]:
    """Describe sparse file holes and unallocated volume ranges, byte-addressed.

    ``extents`` come from the ext4 parser (logical block numbers); ``runs``
    come from NTFS non-resident attributes (VCNs). Free clusters may come from
    the FAT or exFAT parsers. Nothing is read from disk here: all inputs are
    already-decoded descriptions supplied by the caller.
    """
    block_size = _limit(block_size, "block_size", 512, 65536)
    max_ranges = _limit(max_ranges, "max_ranges", 1, 65536)
    if cluster_size is None:
        cluster_size = block_size
    cluster_size = _limit(cluster_size, "cluster_size", 512, 1 << 20)
    for label, size in (("file_size", file_size), ("volume_size", volume_size)):
        if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size < 0):
            raise ValueError(f"{label} must be a non-negative integer")
    report = _result(
        "allocation_gaps",
        block_size=block_size,
        cluster_size=cluster_size,
        sparse=[],
        unallocated=[],
    )
    for name, value in (
        ("extents", extents), ("runs", runs),
        ("fat_free_clusters", fat_free_clusters), ("exfat_free_clusters", exfat_free_clusters),
    ):
        if value is not None and not isinstance(value, list):
            raise TypeError(f"{name} must be a list or None")

    if extents:
        covered: list[tuple[int, int]] = []
        logical_end = 0
        for extent in extents:
            if not isinstance(extent, dict):
                raise TypeError("extent entries must be dictionaries")
            first = extent.get("logical_block")
            blocks = extent.get("blocks")
            if not isinstance(first, int) or not isinstance(blocks, int) or first < 0 or blocks < 0:
                raise ValueError("extent needs non-negative logical_block and blocks")
            logical_end = max(logical_end, first + blocks)
            if not extent.get("uninitialized"):
                covered.append((first, first + blocks))
        total_units = (file_size + block_size - 1) // block_size if file_size else logical_end
        for gap in _gaps(covered, total_units, max_ranges=max_ranges):
            report["sparse"].append(
                {
                    "source": "ext4_extents",
                    "start_byte": gap["start"] * block_size,
                    "length_bytes": gap["length"] * block_size,
                }
            )
    if runs:
        covered = []
        vcn_end = 0
        for run in runs:
            if not isinstance(run, dict):
                raise TypeError("run entries must be dictionaries")
            start = run.get("start_vcn")
            length = run.get("length_clusters")
            if not isinstance(start, int) or not isinstance(length, int) or start < 0 or length < 0:
                raise ValueError("run needs non-negative start_vcn and length_clusters")
            vcn_end = max(vcn_end, start + length)
            if not run.get("sparse") and run.get("lcn") is not None:
                covered.append((start, start + length))
        total_units = (file_size + cluster_size - 1) // cluster_size if file_size else vcn_end
        for gap in _gaps(covered, total_units, max_ranges=max_ranges):
            report["sparse"].append(
                {
                    "source": "ntfs_runs",
                    "start_byte": gap["start"] * cluster_size,
                    "length_bytes": gap["length"] * cluster_size,
                }
            )
    free_clusters: set[int] = set()
    for name, values in (
        ("fat_free_clusters", fat_free_clusters), ("exfat_free_clusters", exfat_free_clusters)
    ):
        for cluster in values or []:
            if isinstance(cluster, bool) or not isinstance(cluster, int) or cluster < 2:
                raise ValueError(f"{name} entries must be cluster numbers >= 2")
            free_clusters.add(cluster)
    if free_clusters:
        total_units = (
            volume_size // cluster_size if volume_size else max(free_clusters) + 1
        )
        for gap in _gaps(
            [(cluster, cluster + 1) for cluster in sorted(free_clusters)],
            total_units,
            max_ranges=max_ranges,
        ):
            report["unallocated"].append(
                {
                    "start_byte": gap["start"] * cluster_size,
                    "length_bytes": gap["length"] * cluster_size,
                }
            )
    report["counts"] = {
        "sparse_ranges": len(report["sparse"]),
        "unallocated_ranges": len(report["unallocated"]),
    }
    if not extents and not runs and not free_clusters:
        _warn(report, "no extent, run or free-cluster information was supplied")
    if file_size is None and (extents or runs):
        _warn(report, "file_size was not supplied; gaps stop at the last described extent or run")
    if volume_size is None and free_clusters:
        _warn(report, "volume_size was not supplied; trailing free range ends at the last free cluster")
    return _finish(report)


CATALOG_IDS = (
    "G-0054", "G-0055", "G-0056", "G-0057", "G-0058", "G-0059", "G-0060",
    "G-0061", "G-0062", "G-0063", "G-0064", "G-0065", "G-0066", "G-0067",
    "G-0068", "G-0069", "G-0070", "G-0071", "G-0072", "G-0073", "G-0074",
    "G-0075",
)
"""Catalogue ideas implemented here (G-0051..G-0053 are in partition_tables)."""
