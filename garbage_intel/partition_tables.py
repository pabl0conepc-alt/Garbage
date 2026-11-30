"""Read-only interpretation of MBR and GPT partition tables.

Catalogue area 02, ideas G-0051 (MBR with overlapping-entry validation),
G-0052 (GPT primary/secondary headers and CRC32 checks) and G-0053
(divergence between declared GPT limits and the real image size).

This module is deliberately self-contained (standard library only) and
purely descriptive. It reads bytes already supplied by the caller: it never
mounts a filesystem, never opens a device, never writes to an image and never
executes bootstrap code or any other content found in the structures.

Parse functions return plain dictionaries with an ``issues`` list and a
``valid`` flag instead of raising for malformed *data*; invalid arguments
(types, negative sizes) still raise ``TypeError``/``ValueError``.
"""

from __future__ import annotations

import zlib
from typing import Any

MBR_TABLE_OFFSET = 446
MBR_ENTRY_SIZE = 16
MBR_ENTRY_COUNT = 4
MBR_SIGNATURE = b"\x55\xaa"

GPT_SIGNATURE = b"EFI PART"
GPT_HEADER_SIZE = 92
GPT_MIN_ENTRY_SIZE = 128
DEFAULT_BLOCK_SIZE = 512
BLOCK_SIZE_CANDIDATES = (512, 1024, 2048, 4096, 8192)
MAX_PARTITION_ENTRIES = 4096
SECONDARY_SEARCH_SECTORS = 64

_EXTENDED_MBR_TYPES = {0x05, 0x0F, 0x85}

# Names are informational only: no filesystem is inspected or mounted.
_GUID_NAMES = {
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI System",
    "024DEE41-33E7-11D3-9D69-0008C781F39F": "MBR partition scheme",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft basic data",
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux filesystem",
    "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux swap",
    "E6D6D379-F507-44C2-A23C-238F2A3DF928": "Linux LVM",
    "A19D880F-05FC-4D3B-A006-743F0F84911E": "Linux RAID",
    "8DA63339-0007-60C0-C436-083AC8230908": "Linux reserved",
}


def _require_bytes(data: Any) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return bytes(data)


def _uint(data: bytes, offset: int, size: int) -> int | None:
    if offset < 0 or size <= 0 or offset + size > len(data):
        return None
    return int.from_bytes(data[offset : offset + size], "little")


def _guid(data: bytes, offset: int) -> str | None:
    """Format a 16-byte GUID using the on-disk (RFC 4122) mixed endianness."""
    if offset < 0 or offset + 16 > len(data):
        return None
    raw = data[offset : offset + 16]
    fields = (
        raw[0:4][::-1].hex().upper(),
        raw[4:6][::-1].hex().upper(),
        raw[6:8][::-1].hex().upper(),
        raw[8:10].hex().upper(),
        raw[10:16].hex().upper(),
    )
    return "-".join(fields)


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _overlaps(intervals: list[tuple[int, int, int]]) -> list[dict[str, Any]]:
    """Intersect ``(start, exclusive_end, index)`` LBA intervals, all pairs."""
    found = []
    for pos, (start_a, end_a, index_a) in enumerate(intervals):
        for start_b, end_b, index_b in intervals[pos + 1 :]:
            start = max(start_a, start_b)
            end = min(end_a, end_b)
            if start < end:
                found.append(
                    {
                        "a": index_a,
                        "b": index_b,
                        "start_lba": start,
                        "end_lba": end - 1,
                        "sectors": end - start,
                    }
                )
    return found


def _detect_block_size(data: bytes) -> int | None:
    for candidate in BLOCK_SIZE_CANDIDATES:
        if data[candidate : candidate + len(GPT_SIGNATURE)] == GPT_SIGNATURE:
            return candidate
    return None


def parse_mbr(
    data: bytes,
    *,
    image_size: int | None = None,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> dict[str, Any]:
    """Interpret the four primary entries of a Master Boot Record.

    ``data`` may be a single 512-byte sector or a whole image. Bounds are
    checked when ``image_size`` is supplied (or when ``data`` is longer than
    one sector); overlaps are checked in either case.
    """
    data = _require_bytes(data)
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    if image_size is not None and image_size < 0:
        raise ValueError("image_size must not be negative")

    issues: list[str] = []
    result: dict[str, Any] = {
        "scheme": "mbr",
        "valid": False,
        "issues": issues,
        "size": len(data),
        "block_size": block_size,
        "signature_ok": False,
        "disk_signature": None,
        "total_sectors": None,
        "bounds_checked": False,
        "partitions": [],
        "overlaps": [],
    }
    if len(data) < 512:
        issues.append(f"MBR sector truncated: {len(data)} bytes, need 512")
        return result

    signature_ok = data[510:512] == MBR_SIGNATURE
    result["signature_ok"] = signature_ok
    if not signature_ok:
        issues.append(f"invalid MBR signature {data[510:512].hex().upper()}, expected 55AA")
    result["disk_signature"] = _uint(data, 440, 4)

    total_sectors = None
    if image_size is not None:
        total_sectors = image_size // block_size
    elif len(data) > block_size:
        total_sectors = len(data) // block_size
    result["total_sectors"] = total_sectors
    result["bounds_checked"] = total_sectors is not None

    partitions: list[dict[str, Any]] = []
    for index in range(MBR_ENTRY_COUNT):
        offset = MBR_TABLE_OFFSET + index * MBR_ENTRY_SIZE
        status = data[offset]
        partition_type = data[offset + 4]
        start = _uint(data, offset + 8, 4)
        count = _uint(data, offset + 12, 4)
        assert start is not None and count is not None  # 512 bytes verified above
        empty = partition_type == 0 and count == 0 and start == 0
        partition = {
            "index": index + 1,
            "status": status,
            "bootable": status == 0x80,
            "type": f"0x{partition_type:02x}",
            "chs_start": list(data[offset + 1 : offset + 4]),
            "chs_end": list(data[offset + 5 : offset + 8]),
            "start_lba": start,
            "sector_count": count,
            "end_lba": start + count - 1 if count else None,
            "exclusive_end_lba": start + count,
            "start_byte": start * block_size,
            "end_byte": start * block_size + count * block_size - 1 if count else None,
            "empty": empty,
            "extended": partition_type in _EXTENDED_MBR_TYPES,
        }
        partitions.append(partition)
        if empty:
            continue
        if count == 0:
            issues.append(f"partition {index + 1} has zero sectors but a non-empty type")
        if total_sectors is not None and (start >= total_sectors or start + count > total_sectors):
            issues.append(
                f"partition {index + 1} exceeds image bounds: LBA {start}..{start + count - 1}, "
                f"image has {total_sectors} sector(s)"
            )

    result["partitions"] = [p for p in partitions if not p["empty"]]
    intervals = [
        (p["start_lba"], p["exclusive_end_lba"], p["index"])
        for p in result["partitions"]
        if p["sector_count"] > 0
    ]
    result["overlaps"] = _overlaps(intervals)
    for overlap in result["overlaps"]:
        issues.append(
            f"partitions {overlap['a']} and {overlap['b']} overlap at LBA "
            f"{overlap['start_lba']}..{overlap['end_lba']} ({overlap['sectors']} sector(s))"
        )
    result["valid"] = not issues
    return result


def _decode_entries(data: bytes, offset: int, count: int, size: int, block_size: int) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for index in range(count):
        raw = data[offset + index * size : offset + (index + 1) * size]
        if len(raw) < GPT_MIN_ENTRY_SIZE:
            break
        first = int.from_bytes(raw[32:40], "little")
        last = int.from_bytes(raw[40:48], "little")
        attributes = int.from_bytes(raw[48:56], "little")
        type_guid = _guid(raw, 0)
        name = raw[56:128].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
        empty = not any(raw)
        entries.append(
            {
                "index": index + 1,
                "empty": empty,
                "type_guid": type_guid,
                "type_name": _GUID_NAMES.get(type_guid or ""),
                "unique_guid": _guid(raw, 16),
                "first_lba": first,
                "last_lba": last,
                "sectors": last - first + 1 if last >= first else 0,
                "start_byte": first * block_size,
                "end_byte": last * block_size + block_size - 1,
                "attributes": f"0x{attributes:016x}",
                "name": name,
            }
        )
    return entries


def _decode_header(
    data: bytes,
    offset: int,
    location: str,
    block_size: int,
) -> tuple[dict[str, Any] | None, list[str], bytes | None]:
    issues: list[str] = []
    if offset < 0 or offset + GPT_HEADER_SIZE > len(data):
        return None, [f"{location} GPT header outside provided data (offset {offset})"], None
    if data[offset : offset + 8] != GPT_SIGNATURE:
        return None, [f"{location} GPT signature 'EFI PART' not found at offset {offset}"], None

    header_size = _uint(data, offset + 12, 4) or 0
    # The declared span is what the CRC covers. It must fit in one logical
    # sector, otherwise a header could claim the partition-entry array.
    span = min(header_size, block_size, len(data) - offset)
    if header_size < GPT_HEADER_SIZE or span < GPT_HEADER_SIZE:
        issues.append(
            f"{location} GPT header size {header_size} is smaller than the required {GPT_HEADER_SIZE} bytes"
        )
    if header_size > block_size:
        issues.append(
            f"{location} GPT header size {header_size} exceeds the logical sector ({block_size} bytes)"
        )
    raw = bytearray(data[offset : offset + span])
    if span >= 20:
        raw[16:20] = b"\x00" * 4
    stored_crc = _uint(data, offset + 16, 4) or 0
    calculated_crc = _crc32(bytes(raw))
    crc_ok = stored_crc == calculated_crc
    if not crc_ok:
        issues.append(
            f"{location} GPT header CRC32 mismatch: stored 0x{stored_crc:08x}, calculated 0x{calculated_crc:08x}"
        )

    current_lba = _uint(data, offset + 24, 8) or 0
    backup_lba = _uint(data, offset + 32, 8) or 0
    first_usable = _uint(data, offset + 40, 8) or 0
    last_usable = _uint(data, offset + 48, 8) or 0
    disk_guid = _guid(data, offset + 56)
    entry_lba = _uint(data, offset + 72, 8) or 0
    entry_count = _uint(data, offset + 80, 4) or 0
    entry_size = _uint(data, offset + 84, 4) or 0
    stored_array_crc = _uint(data, offset + 88, 4) or 0

    if _uint(data, offset + 20, 4) != 0:
        issues.append(f"{location} GPT reserved field is not zero")

    array: bytes | None = None
    calculated_array_crc: int | None = None
    array_crc_ok = False
    entries: list[dict[str, Any]] = []
    array_offset = entry_lba * block_size
    array_length = entry_count * entry_size
    if entry_count == 0 or entry_size == 0:
        issues.append(f"{location} GPT declares an empty partition entry array")
    elif entry_size < GPT_MIN_ENTRY_SIZE:
        issues.append(
            f"{location} GPT partition entry size {entry_size} is below the minimum {GPT_MIN_ENTRY_SIZE}"
        )
    elif entry_count > MAX_PARTITION_ENTRIES:
        issues.append(
            f"{location} GPT declares {entry_count} entries, above the {MAX_PARTITION_ENTRIES} safety limit"
        )
    elif array_offset + array_length > len(data):
        issues.append(
            f"{location} GPT partition entry array outside provided data "
            f"(LBA {entry_lba}, {array_length} byte(s))"
        )
    else:
        array = data[array_offset : array_offset + array_length]
        calculated_array_crc = _crc32(array)
        array_crc_ok = stored_array_crc == calculated_array_crc
        if not array_crc_ok:
            issues.append(
                f"{location} GPT partition array CRC32 mismatch: stored 0x{stored_array_crc:08x}, "
                f"calculated 0x{calculated_array_crc:08x}"
            )
        entries = _decode_entries(data, array_offset, entry_count, entry_size, block_size)

    revision = _uint(data, offset + 8, 4) or 0
    header: dict[str, Any] = {
        "location": location,
        "offset": offset,
        "present": True,
        "revision": f"0x{revision:08x}",
        "header_size": header_size,
        "crc32_stored": f"0x{stored_crc:08x}",
        "crc32_calculated": f"0x{calculated_crc:08x}",
        "crc32_valid": crc_ok,
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "disk_guid": disk_guid,
        "partition_entry_lba": entry_lba,
        "partition_entry_count": entry_count,
        "partition_entry_size": entry_size,
        "partition_crc32_stored": f"0x{stored_array_crc:08x}",
        "partition_crc32_calculated": f"0x{calculated_array_crc:08x}" if calculated_array_crc is not None else None,
        "partition_crc32_valid": array_crc_ok,
        "partitions": [entry for entry in entries if not entry["empty"]],
        "issues": list(issues),
        "valid": not issues,
    }
    return header, issues, array


def _secondary_offsets(data: bytes, backup_lba: int | None, block_size: int) -> list[int]:
    candidates: list[int] = []
    if backup_lba is not None and backup_lba > 0:
        candidates.append(backup_lba * block_size)
    sector_count = len(data) // block_size
    for index in range(min(SECONDARY_SEARCH_SECTORS, sector_count)):
        offset = (sector_count - 1 - index) * block_size
        if data[offset : offset + len(GPT_SIGNATURE)] == GPT_SIGNATURE and offset not in candidates:
            candidates.append(offset)
    return candidates


def _protective_mbr(data: bytes, block_size: int, image_size: int) -> dict[str, Any] | None:
    if len(data) < block_size:
        return None
    mbr = parse_mbr(data[:block_size], image_size=image_size, block_size=block_size)
    covering = [p for p in mbr["partitions"] if p["type"] == "0xee"]
    return {
        "present": bool(covering),
        "signature_ok": mbr["signature_ok"],
        "type_ee_entries": len(covering),
        "covers_image": bool(
            covering
            # A protective entry normally starts at LBA 1 (LBA 0 holds the MBR
            # itself); images that start it at LBA 0 are accepted as well.
            and covering[0]["start_lba"] <= 1
            and covering[0]["exclusive_end_lba"] >= image_size // block_size
        ),
    }


def parse_gpt(
    data: bytes,
    image_size: int,
    *,
    block_size: int | None = None,
) -> dict[str, Any]:
    """Interpret GPT headers, validate both CRC32s and compare the copies.

    ``data`` holds the bytes already read from the image (a full image, or at
    least the region containing both headers). ``image_size`` is authoritative
    for the declared-vs-real size comparison (G-0053); it may be larger than
    ``len(data)`` when only selected sectors were supplied.
    """
    data = _require_bytes(data)
    if not isinstance(image_size, int) or isinstance(image_size, bool) or image_size < 0:
        raise ValueError("image_size must be a non-negative integer")
    if block_size is not None and block_size <= 0:
        raise ValueError("block_size must be positive")

    issues: list[str] = []
    effective_block_size = block_size or _detect_block_size(data) or DEFAULT_BLOCK_SIZE
    result: dict[str, Any] = {
        "scheme": "gpt",
        "valid": False,
        "issues": issues,
        "image_size": image_size,
        "block_size": effective_block_size,
        "declared_size": None,
        "size_delta": None,
        "primary": None,
        "secondary": None,
        "headers_match": None,
        "partitions_match": None,
        "header_mismatches": [],
        "partitions": [],
        "overlaps": [],
        "protective_mbr": None,
    }

    primary, primary_issues, primary_array = _decode_header(
        data, effective_block_size, "primary", effective_block_size
    )
    issues.extend(primary_issues)
    result["primary"] = primary

    backup_lba = primary["backup_lba"] if primary else None
    secondary = None
    secondary_array = None
    secondary_issues: list[str] = []
    for offset in _secondary_offsets(data, backup_lba, effective_block_size):
        candidate, messages, array = _decode_header(
            data, offset, "secondary", effective_block_size
        )
        if candidate is not None:
            secondary, secondary_array, secondary_issues = candidate, array, messages
            break
    if secondary is None:
        secondary_issues = [
            f"secondary GPT header not found (declared backup LBA {backup_lba})"
        ]
    issues.extend(secondary_issues)
    result["secondary"] = secondary

    declared_lba = None
    if primary is not None:
        declared_lba = primary["backup_lba"]
    elif secondary is not None:
        declared_lba = secondary["current_lba"]
    if declared_lba is not None:
        declared_size = (declared_lba + 1) * effective_block_size
        result["declared_size"] = declared_size
        result["size_delta"] = image_size - declared_size
        if image_size < declared_size:
            issues.append(
                f"image is truncated: GPT declares {declared_size} byte(s) through LBA {declared_lba}, "
                f"image has {image_size} byte(s) (missing {declared_size - image_size})"
            )
        elif image_size > declared_size:
            issues.append(
                f"image is larger than GPT geometry by {image_size - declared_size} byte(s): "
                f"declared {declared_size} byte(s), image has {image_size}"
            )

    if len(data) < image_size:
        issues.append(
            f"provided bytes cover {len(data)} of {image_size} declared image byte(s); "
            "structures outside the supplied region cannot be verified"
        )

    if primary is not None:
        if primary["current_lba"] != 1:
            issues.append(f"primary header is at LBA {primary['current_lba']}, expected LBA 1")
        array_sectors = (
            primary["partition_entry_count"] * primary["partition_entry_size"]
            + effective_block_size
            - 1
        ) // effective_block_size
        array_end_lba = primary["partition_entry_lba"] + array_sectors
        if array_end_lba > primary["first_usable_lba"]:
            issues.append("primary partition entry array overlaps the usable disk area")
    if secondary is not None:
        if backup_lba is not None and secondary["current_lba"] != backup_lba:
            issues.append(
                f"secondary header current LBA {secondary['current_lba']} does not match "
                f"primary backup LBA {backup_lba}"
            )
        array_end = (
            secondary["partition_entry_lba"] * effective_block_size
            + secondary["partition_entry_count"] * secondary["partition_entry_size"]
        )
        if array_end > secondary["current_lba"] * effective_block_size:
            issues.append("secondary partition entry array overlaps the backup header")

    if primary is not None and secondary is not None:
        if secondary["backup_lba"] != primary["current_lba"]:
            issues.append(
                f"secondary backup LBA {secondary['backup_lba']} does not point back to "
                f"primary LBA {primary['current_lba']}"
            )
        compared_fields = (
            "revision",
            "header_size",
            "disk_guid",
            "first_usable_lba",
            "last_usable_lba",
            "partition_entry_count",
            "partition_entry_size",
            "partition_crc32_stored",
        )
        mismatches = [
            field for field in compared_fields if primary[field] != secondary[field]
        ]
        result["header_mismatches"] = mismatches
        result["headers_match"] = not mismatches
        for field in mismatches:
            issues.append(
                f"GPT headers disagree on {field}: primary {primary[field]}, secondary {secondary[field]}"
            )
        result["partitions_match"] = (
            primary_array == secondary_array
            if primary_array is not None and secondary_array is not None
            else None
        )
        if result["partitions_match"] is False:
            issues.append("primary and secondary partition entry arrays differ byte-for-byte")

    chosen = primary if primary is not None and primary["partition_crc32_valid"] else secondary
    if chosen is None:
        chosen = primary or secondary
    partitions = chosen["partitions"] if chosen is not None else []
    result["partitions"] = partitions
    reference = primary or secondary
    if reference is not None:
        intervals = [
            (p["first_lba"], p["last_lba"] + 1, p["index"]) for p in partitions if p["sectors"] > 0
        ]
        result["overlaps"] = _overlaps(intervals)
        for overlap in result["overlaps"]:
            issues.append(
                f"partitions {overlap['a']} and {overlap['b']} overlap at LBA "
                f"{overlap['start_lba']}..{overlap['end_lba']} ({overlap['sectors']} sector(s))"
            )
        first_usable = reference["first_usable_lba"]
        last_usable = reference["last_usable_lba"]
        for partition in partitions:
            if partition["sectors"] == 0:
                issues.append(f"partition {partition['index']} has an inverted or empty LBA range")
            if partition["first_lba"] < first_usable or partition["last_lba"] > last_usable:
                issues.append(
                    f"partition {partition['index']} lies outside usable LBA range "
                    f"{first_usable}..{last_usable}"
                )
            if partition["last_lba"] * effective_block_size >= image_size:
                issues.append(
                    f"partition {partition['index']} extends past the image size "
                    f"({image_size} byte(s))"
                )
        if last_usable * effective_block_size >= image_size:
            issues.append("last usable LBA lies past the end of the image")

    protective = _protective_mbr(data, effective_block_size, image_size)
    result["protective_mbr"] = protective
    if protective is None:
        issues.append("protective MBR region is not present in the supplied bytes")
    elif not (protective["present"] and protective["signature_ok"] and protective["covers_image"]):
        issues.append("protective MBR is missing, invalid or does not cover the declared image")

    result["valid"] = not issues
    return result


def partition_report(
    data: bytes,
    *,
    image_size: int | None = None,
    block_size: int | None = None,
) -> dict[str, Any]:
    """Detect the table scheme and return one consolidated descriptive report."""
    data = _require_bytes(data)
    if image_size is None:
        image_size = len(data)
    if not isinstance(image_size, int) or isinstance(image_size, bool) or image_size < 0:
        raise ValueError("image_size must be a non-negative integer")
    if block_size is not None and block_size <= 0:
        raise ValueError("block_size must be positive")

    detected_size = _detect_block_size(data)
    effective_block_size = block_size or detected_size or DEFAULT_BLOCK_SIZE
    gpt_data = detected_size is not None
    report: dict[str, Any] = {
        "scheme": "unknown",
        "image_size": image_size,
        "block_size": effective_block_size,
        "valid": False,
        "issues": [],
        "partitions": [],
        "overlaps": [],
        "mbr": None,
        "gpt": None,
        "summary": "",
    }

    if gpt_data:
        gpt = parse_gpt(data, image_size, block_size=effective_block_size)
        report["scheme"] = "gpt"
        report["gpt"] = gpt
        report["issues"] = list(gpt["issues"])
        report["partitions"] = gpt["partitions"]
        report["overlaps"] = gpt["overlaps"]
        report["valid"] = gpt["valid"]
        twin = "primary and secondary agree" if gpt["headers_match"] else "primary/secondary differ"
        report["summary"] = (
            f"GPT: {len(gpt['partitions'])} partition(s), {twin}, "
            f"size delta {gpt['size_delta']} byte(s), {len(gpt['issues'])} issue(s)"
        )
    else:
        mbr = parse_mbr(data[:effective_block_size], image_size=image_size, block_size=effective_block_size)
        has_entries = any(not p["empty"] for p in mbr["partitions"])
        if mbr["signature_ok"] or has_entries:
            report["scheme"] = "mbr"
            report["mbr"] = mbr
            report["issues"] = list(mbr["issues"])
            report["partitions"] = mbr["partitions"]
            report["overlaps"] = mbr["overlaps"]
            report["valid"] = mbr["valid"]
            report["summary"] = (
                f"MBR: {len(mbr['partitions'])} partition(s), "
                f"{len(mbr['overlaps'])} overlap(s), {len(mbr['issues'])} issue(s)"
            )
        else:
            report["issues"] = ["no MBR signature or GPT header found in the supplied bytes"]
            report["summary"] = "unknown partition table scheme"
    return report
