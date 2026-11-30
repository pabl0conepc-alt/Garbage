"""Read-only, offline interpretation of filesystem and disk metadata.

This module implements catalogue range G-0076..G-0100 (area 02) without
mounting devices, executing boot code, spawning processes or using anything
outside the Python standard library.  Every parser receives a bytes-like
object from the caller and returns plain dictionaries; no evidence file is
opened, modified or written by this module.

Two kinds of entry points are provided:

* byte-level readers for formats whose metadata can be decoded from a small
  synthetic or acquired image (FAT/exFAT allocation maps, HFS+ catalogs,
  APFS container/snapshot metadata, UFS, ZFS labels, Btrfs, ISO 9660/Joliet,
  El Torito, UDF);
* format-independent comparisons and exports that consume the normalized
  dictionaries returned above.

The readers are deliberately conservative: they decode metadata fields only,
bound every scan, and report anything they cannot interpret as an issue
instead of guessing.  They are not full filesystem implementations and make
no claim about mountability.  See ``docs/W3_02B.md`` for the exact coverage
map and limitations.
"""

from __future__ import annotations

import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .partition_tables import partition_report

# Bounds keep malformed inputs from turning a parser into a resource drain.
MAX_CLUSTERS = 262144
MAX_NODES = 4096
MAX_FILES = 4096
MAX_DEPTH = 24
MAX_SCAN = 4 * 1024 * 1024
MAX_PARTITIONS = 512

FAT_END_MARK = {12: 0x0FF8, 16: 0xFFF8, 32: 0x0FFFFFF8}
FAT_BAD_MARK = {12: 0x0FF7, 16: 0xFFF7, 32: 0x0FFFFFF7}

# Android-IA partition type GUIDs (public table used by fastboot images).
ANDROID_PARTITION_GUIDS: dict[str, str] = {
    "2568845D-2332-4675-BC39-8FA5A4748D15": "android-bootloader",
    "114EAFFE-1552-4022-B26E-9B053604CF84": "android-bootloader2",
    "49A4D17F-93A3-45C1-A0DE-F50B2EBE2599": "android-boot",
    "4177C722-9E92-4AAB-8644-43502BFD5506": "android-recovery",
    "EF32A33B-A409-486C-9141-9FFB711F6266": "android-misc",
    "20AC26BE-20B7-11E3-84C5-6CFDB94711E9": "android-metadata",
    "38F428E6-D326-425D-9140-6E0EA133647C": "android-system",
    "A893EF21-E428-470A-9E55-0668FD91A2D9": "android-cache",
    "DC76DDA9-5AC1-491C-AF42-A82591580C0D": "android-data",
    "EBC597D0-2053-4B15-8B64-E0AAC75F4DB1": "android-persistent",
    "C5A0AEEC-13EA-11E5-A1B1-001E67CA0C3C": "android-vendor",
    "BD59408B-4514-490D-BF12-9878D963F378": "android-config",
    "8F68CC74-C5E5-48DA-BE91-A0C8C15E9C80": "android-factory",
    "9FDAA6EF-4B3F-40D2-BA8D-BFF16BFB887B": "android-factory-alt",
    "767941D0-2085-11E3-AD3B-6CFDB94711E9": "android-fastboot",
    "AC6D7924-EB71-4DF8-B48D-E267B27148FF": "android-oem",
    "19A710A2-B3CA-11E4-B026-10604B889DCF": "android-meta",
    "193D1EA4-B3CA-11E4-B075-10604B889DCF": "android-ext",
}

# Recovery-capable type GUIDs and the role attributed to each one.
RECOVERY_PARTITION_GUIDS: dict[str, str] = {
    "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "windows-recovery-environment",
    "4177C722-9E92-4AAB-8644-43502BFD5506": "android-recovery",
    "426F42F7-F7F1-4A2F-8191-7350999A02C4": "apple-boot-recovery",
    "D3BFE2DE-3DAF-11DF-BA40-E3A556D89593": "intel-fast-flash-recovery",
}

_RECOVERY_NAME_HINTS = ("recover", "winre", "restore", "rescue")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _bytes(data: Any) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return bytes(data)


def _order(endian: str) -> str:
    return {"little": "little", "big": "big", "<": "little", ">": "big"}[endian]


def _u16(data: bytes, offset: int, endian: str = "<") -> int | None:
    if offset < 0 or offset + 2 > len(data):
        return None
    return int.from_bytes(data[offset : offset + 2], _order(endian))


def _u32(data: bytes, offset: int, endian: str = "<") -> int | None:
    if offset < 0 or offset + 4 > len(data):
        return None
    return int.from_bytes(data[offset : offset + 4], _order(endian))


def _u64(data: bytes, offset: int, endian: str = "<") -> int | None:
    if offset < 0 or offset + 8 > len(data):
        return None
    return int.from_bytes(data[offset : offset + 8], _order(endian))


def _guid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return value.strip().strip("{}").upper()


def _clean_name(value: str, *, max_len: int = 255) -> str | None:
    """Reject path components that could escape a normalized tree."""
    if not isinstance(value, str):
        return None
    text = value.replace("\\", "/").split("\x00", 1)[0].strip()
    if not text or text in {".", ".."} or "/" in text:
        return None
    if any(ord(ch) < 32 for ch in text):
        return None
    return text[:max_len]


def _join(parent: str | None, name: str | None) -> str | None:
    cleaned = _clean_name(name) if name is not None else None
    if cleaned is None:
        return None
    return f"{parent.rstrip('/')}/{cleaned}" if parent else cleaned


def _find_all(data: bytes, signature: bytes, *, limit: int = MAX_SCAN) -> list[int]:
    found: list[int] = []
    end = min(len(data), limit) - len(signature) + 1
    if end <= 0:
        return found
    position = data.find(signature, 0, end)
    while position >= 0 and len(found) < MAX_NODES:
        found.append(position)
        position = data.find(signature, position + 1, end)
    return found


def _epoch(seconds: int | None) -> str | None:
    if seconds is None or seconds <= 0 or seconds > 4102444800:
        return None
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _ns_time(value: int | None) -> str | None:
    if value is None or value <= 0:
        return None
    return _epoch(value // 1_000_000_000)


def _normalized_records(value: Any, *, key: str = "files") -> list[dict[str, Any]]:
    """Accept a flat list of records or a parse result containing one."""
    if isinstance(value, Mapping):
        for candidate in (key, "records", "snapshots", "subvolumes"):
            if isinstance(value.get(candidate), Sequence):
                return [dict(item) for item in value[candidate] if isinstance(item, Mapping)]
        return []
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return [dict(item) for item in value if isinstance(item, Mapping)]
    raise TypeError("expected a mapping or a sequence of mappings")


def _partition_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, Mapping):
        partitions = value.get("partitions")
        if isinstance(partitions, Sequence):
            return [dict(p) for p in partitions if isinstance(p, Mapping)]
        return []
    return _normalized_records(value, key="partitions")


# ---------------------------------------------------------------------------
# G-0076: FAT/exFAT allocation maps
# ---------------------------------------------------------------------------

def _fat_value(fat: bytes, cluster: int, bits: int) -> int | None:
    if bits == 12:
        offset = cluster + cluster // 2
        if offset + 2 > len(fat):
            return None
        packed = int.from_bytes(fat[offset : offset + 2], "little")
        return packed & 0x0FFF if cluster % 2 == 0 else packed >> 4
    size = 2 if bits == 16 else 4
    offset = cluster * size
    if offset + size > len(fat):
        return None
    value = int.from_bytes(fat[offset : offset + size], "little")
    return value & 0x0FFFFFFF if bits == 32 else value


def _fat_short_name(raw: bytes) -> str:
    stem = raw[:8].decode("ascii", errors="replace").rstrip(" ")
    suffix = raw[8:11].decode("ascii", errors="replace").rstrip(" ")
    return f"{stem}.{suffix}" if suffix else stem


def _fat_long_name(fragments: list[tuple[int, str]]) -> str | None:
    if not fragments:
        return None
    ordered = sorted(fragments, key=lambda item: item[0])
    text = "".join(part for _, part in ordered)
    return text.replace("\ufeff", "").rstrip("\x00 ") or None


def _fat_lfn_piece(raw: bytes) -> tuple[int, str]:
    ordinal = raw[0] & 0x1F
    pieces = (raw[1:11], raw[14:26], raw[28:32])
    text = b"".join(pieces).decode("utf-16-le", errors="replace")
    return ordinal, text


def _fat_chain_reader(fat: bytes, bits: int, cluster_count: int, issues: list[str]):
    def chain(start: int) -> list[int]:
        result: list[int] = []
        seen: set[int] = set()
        current = start
        while 2 <= current <= cluster_count + 1:
            if current in seen:
                issues.append(f"cluster chain loop detected at cluster {current}")
                break
            seen.add(current)
            result.append(current)
            if len(result) > cluster_count:
                break
            value = _fat_value(fat, current, bits)
            if value is None:
                issues.append(f"FAT entry for cluster {current} is outside supplied data")
                break
            if value >= FAT_END_MARK[bits] or value == FAT_BAD_MARK[bits]:
                break
            if value < 2:
                issues.append(f"cluster {current} points to reserved cluster {value}")
                break
            current = value
        return result

    return chain


def parse_fat(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Interpret FAT12/16/32 BPB, directory entries and the FAT allocation map.

    G-0076: the returned ``allocation_map`` is the data source for
    :func:`render_cluster_map`.  Only metadata is decoded: boot code and file
    contents are never interpreted or executed.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "fat",
        "variant": None,
        "offset": offset,
        "issues": issues,
        "files": [],
        "allocation_map": None,
        "valid": False,
    }
    head = data[offset : offset + 512]
    if len(head) < 512:
        issues.append("a full 512-byte boot sector is required")
        return report
    if _u16(head, 510) != 0xAA55:
        issues.append("boot sector signature 55 AA is missing")
        return report

    bps = _u16(head, 11) or 0
    if bps not in (512, 1024, 2048, 4096):
        issues.append(f"unsupported bytes-per-sector value {bps}")
        return report
    spc = head[13]
    reserved = _u16(head, 14) or 0
    num_fats = head[16]
    root_entries = _u16(head, 17) or 0
    total16 = _u16(head, 19) or 0
    fat16 = _u16(head, 22) or 0
    total32 = _u32(head, 32) or 0
    fat32 = _u32(head, 36) or 0
    root_cluster = _u32(head, 44) or 0
    if spc == 0 or reserved == 0 or num_fats == 0:
        issues.append("BPB has zero sectors-per-cluster, reserved sectors or FAT count")
        return report

    fat_size = fat32 or fat16
    total_sectors = total16 or total32 or (len(data) - offset) // bps
    if fat_size == 0:
        issues.append("BPB declares no FAT size")
        return report
    root_sectors = ((root_entries * 32) + bps - 1) // bps if fat32 == 0 else 0
    data_sectors = total_sectors - reserved - num_fats * fat_size - root_sectors
    if data_sectors <= 0:
        issues.append("BPB declares no data region")
        return report
    cluster_count = data_sectors // spc
    capped = cluster_count > MAX_CLUSTERS
    if capped:
        issues.append(f"cluster count {cluster_count} exceeds inspection bound {MAX_CLUSTERS}")
        cluster_count = MAX_CLUSTERS

    bits = 32 if fat32 else (12 if cluster_count < 4085 else 16)
    variant = "fat12" if bits == 12 else "fat16" if bits == 16 else "fat32"
    report["variant"] = variant

    fat_offset = offset + reserved * bps
    fat = data[fat_offset : fat_offset + fat_size * bps]
    if len(fat) < fat_size * bps:
        issues.append("supplied data does not cover the complete first FAT")
    root_offset = fat_offset + num_fats * fat_size * bps
    data_offset = root_offset + root_sectors * bps
    cluster_size = spc * bps
    chain = _fat_chain_reader(fat, bits, cluster_count, issues)

    def cluster_bytes(cluster: int) -> bytes:
        pos = data_offset + (cluster - 2) * cluster_size
        return data[pos : pos + cluster_size]

    owners: dict[int, str] = {}
    loops: set[int] = set()
    files: list[dict[str, Any]] = []
    visited_dirs: set[int] = set()
    lfn: list[tuple[int, str]] = []

    def read_dir(raw: bytes, path: str, depth: int) -> None:
        if depth > MAX_DEPTH or len(files) >= MAX_FILES:
            return
        for pos in range(0, len(raw) - 31, 32):
            entry = raw[pos : pos + 32]
            if entry[0] == 0:
                break
            if entry[0] == 0xE5:
                continue
            attr = entry[11]
            if attr == 0x0F:
                lfn.append(_fat_lfn_piece(entry))
                continue
            if attr & 0x08:
                lfn.clear()
                continue
            name = _fat_long_name(lfn) or _fat_short_name(entry[:11])
            lfn.clear()
            clean = _clean_name(name)
            if clean is None:
                continue
            first = (_u16(entry, 26) or 0) | (((_u16(entry, 20) or 0) << 16) if bits == 32 else 0)
            record: dict[str, Any] = {
                "name": clean,
                "path": _join(path, clean),
                "size": _u32(entry, 28) or 0,
                "cluster": first,
                "is_dir": bool(attr & 0x10),
                "attributes": f"0x{attr:02x}",
                "flags": {"read_only": bool(attr & 0x01), "hidden": bool(attr & 0x02),
                          "system": bool(attr & 0x04), "archive": bool(attr & 0x20)},
            }
            files.append(record)
            if 2 <= first <= cluster_count + 1:
                for cluster in chain(first):
                    if cluster in owners and owners[cluster] != record["path"]:
                        loops.add(cluster)
                    owners[cluster] = str(record["path"])
            if record["is_dir"] and 2 <= first <= cluster_count + 1 and first not in visited_dirs:
                visited_dirs.add(first)
                sub = b"".join(cluster_bytes(c) for c in chain(first))
                if sub:
                    read_dir(sub, str(record["path"]), depth + 1)

    if bits == 32:
        if 2 <= root_cluster <= cluster_count + 1:
            read_dir(b"".join(cluster_bytes(c) for c in chain(root_cluster)), "", 0)
        else:
            issues.append("FAT32 root cluster is outside the data region")
    else:
        read_dir(data[root_offset : root_offset + root_entries * 32], "", 0)

    states = ["reserved", "reserved"]
    for cluster in range(2, cluster_count + 2):
        value = _fat_value(fat, cluster, bits)
        if value is None:
            states.append("unreadable")
        elif value == 0:
            states.append("free")
        elif value == FAT_BAD_MARK[bits]:
            states.append("bad")
        elif value < 2:
            states.append("invalid")
        else:
            states.append("allocated")
    orphans = [c for c in range(2, cluster_count + 2) if states[c] == "allocated" and c not in owners]
    report["allocation_map"] = {
        "filesystem": variant,
        "cluster_size": cluster_size,
        "cluster_count": cluster_count,
        "states": states,
        "owners": {str(k): v for k, v in owners.items()},
        "orphan_clusters": orphans,
        "loop_clusters": sorted(loops),
        "cap_reached": capped,
    }
    report["files"] = files
    report["valid"] = not issues
    report["root_offset"] = root_offset
    report["data_offset"] = data_offset
    report["cluster_size"] = cluster_size
    return report


def parse_exfat(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Interpret exFAT boot parameters, directory entries and the allocation bitmap.

    G-0076: ``allocation_map`` uses the on-disk bitmap instead of a FAT chain.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "exfat", "offset": offset, "issues": issues,
        "files": [], "allocation_map": None, "valid": False,
    }
    head = data[offset : offset + 512]
    if len(head) < 512 or head[3:11] != b"EXFAT   ":
        issues.append("exFAT OEM signature is missing")
        return report
    if _u16(head, 510) != 0xAA55:
        issues.append("boot sector signature 55 AA is missing")
        return report
    bps = 1 << head[71] if head[71] < 16 else 0
    spc = 1 << head[72] if head[72] < 16 else 0
    fat_offset = _u32(head, 40) or 0
    fat_length = _u32(head, 44) or 0
    cluster_offset = _u32(head, 48) or 0
    cluster_count = _u32(head, 52) or 0
    root_cluster = _u32(head, 56) or 0
    num_fats = head[73] or 0
    if not bps or not spc or not cluster_count:
        issues.append("exFAT boot parameters are incomplete")
        return report
    if cluster_count > MAX_CLUSTERS:
        issues.append(f"cluster count {cluster_count} exceeds inspection bound {MAX_CLUSTERS}")
        return report
    cluster_size = bps * spc
    base = offset + cluster_offset * bps

    def cluster_bytes(cluster: int) -> bytes:
        pos = base + (cluster - 2) * cluster_size
        return data[pos : pos + cluster_size]

    chain: list[int] = []
    seen: set[int] = set()
    current = root_cluster
    looped = False
    while 2 <= current <= cluster_count + 1:
        if current in seen:
            looped = True
            break
        seen.add(current)
        chain.append(current)
        fat_pos = offset + fat_offset * bps + current * 4
        value = _u32(data, fat_pos)
        if value is None or value >= 0x0FFFFFF8:  # end of chain, not a loop
            break
        current = value
    if looped:
        issues.append("root directory cluster chain loops")

    files: list[dict[str, Any]] = []
    bitmap_cluster: int | None = None
    visited: set[int] = set()

    def read_dir(raw: bytes, path: str, depth: int) -> None:
        nonlocal bitmap_cluster
        if depth > MAX_DEPTH or len(files) >= MAX_FILES:
            return
        # exFAT secondary entries follow their primary 0x85 entry; collect
        # them first and then resolve each primary exactly once.
        primaries: list[tuple[int, bytes]] = []
        names: dict[int, str] = {}
        streams: dict[int, dict[str, int]] = {}
        last_primary: int | None = None
        for pos in range(0, len(raw) - 31, 32):
            entry = raw[pos : pos + 32]
            kind = entry[0]
            if kind == 0x00:
                break
            if kind == 0xE5:
                last_primary = None
                continue
            if kind == 0x81 and bitmap_cluster is None:
                bitmap_cluster = _u32(entry, 20)
                continue
            if kind == 0xC0 and last_primary is not None:
                text = entry[1:31].decode("utf-16-le", errors="replace")
                names[last_primary] = names.get(last_primary, "") + text.split("\x00", 1)[0]
                continue
            if kind == 0xC1 and last_primary is not None:
                streams[last_primary] = {"cluster": _u32(entry, 20) or 0,
                                         "data_length": _u64(entry, 32) or 0}
                continue
            if kind == 0x85:
                primaries.append((pos, entry))
                last_primary = pos
        for pos, entry in primaries:
            name = _clean_name(names.get(pos, ""))
            if name is None:
                issues.append(f"directory entry at {pos} has no usable name")
                continue
            stream = streams.get(pos)
            first = stream["cluster"] if stream else (_u32(entry, 20) or 0)
            size = stream["data_length"] if stream else (_u64(entry, 24) or 0)
            is_dir = bool(entry[1] & 0x10)
            record = {"name": name, "path": _join(path, name), "size": size,
                      "cluster": first, "is_dir": is_dir,
                      "flags": {"read_only": bool(entry[1] & 0x01), "hidden": bool(entry[1] & 0x02)}}
            files.append(record)
            if is_dir and 2 <= first <= cluster_count + 1 and first not in visited:
                visited.add(first)
                read_dir(cluster_bytes(first), str(record["path"]), depth + 1)

    for cluster in chain:
        read_dir(cluster_bytes(cluster), "", 0)

    states = ["reserved", "reserved"]
    bitmap = b""
    if bitmap_cluster is not None and 2 <= bitmap_cluster <= cluster_count + 1:
        bitmap = cluster_bytes(bitmap_cluster)
    elif bitmap_cluster is not None:
        issues.append("allocation bitmap cluster is outside the data region")
    if bitmap and (cluster_count - 2) > len(bitmap) * 8:
        issues.append("allocation bitmap does not cover the declared cluster count")
    for cluster in range(2, cluster_count + 2):
        index = cluster - 2
        if index // 8 >= len(bitmap):
            states.append("unreadable")
            continue
        byte = bitmap[index // 8]
        states.append("allocated" if byte & (1 << (index % 8)) else "free")
    owners: dict[str, str] = {}
    for record in files:
        cluster = record.get("cluster")
        if isinstance(cluster, int) and 2 <= cluster <= cluster_count + 1:
            owners[str(cluster)] = str(record["path"])
    report["allocation_map"] = {
        "filesystem": "exfat", "cluster_size": cluster_size,
        "cluster_count": cluster_count, "states": states, "owners": owners,
        "orphan_clusters": [], "loop_clusters": [], "cap_reached": False,
        "bitmap_cluster": bitmap_cluster,
    }
    report["files"] = files
    report["valid"] = not issues
    report["cluster_size"] = cluster_size
    report["fat_offset_sectors"] = fat_offset
    report["fat_length_sectors"] = fat_length
    report["num_fats"] = num_fats
    return report


def render_cluster_map(allocation_map: Mapping[str, Any], *, width: int = 64,
                       start: int | None = None, end: int | None = None) -> dict[str, Any]:
    """Render an allocation map as plain text (G-0076 viewer, no UI dependency)."""
    if not isinstance(allocation_map, Mapping):
        raise TypeError("allocation_map must be a mapping")
    states = allocation_map.get("states")
    if not isinstance(states, Sequence):
        raise ValueError("allocation_map.states must be a sequence")
    if not isinstance(width, int) or width < 4 or width > 256:
        raise ValueError("width must be between 4 and 256")
    first = 2 if start is None else start
    last = len(states) if end is None else end
    if first < 0 or last < first:
        raise ValueError("invalid cluster range")
    symbols = {"free": ".", "allocated": "#", "bad": "B", "reserved": "R",
               "invalid": "?", "unreadable": "?"}
    lines = [f"filesystem: {allocation_map.get('filesystem', 'unknown')}",
             f"cluster size: {allocation_map.get('cluster_size', 0)} bytes",
             "legend: . free  # allocated  B bad  R reserved  ? unreadable/invalid"]
    counts: dict[str, int] = {}
    for row_start in range(first, last, width):
        row = states[row_start : min(row_start + width, last)]
        for state in row:
            counts[state] = counts.get(state, 0) + 1
        glyphs = "".join(symbols.get(state, "?") for state in row)
        lines.append(f"{row_start:>8} |{glyphs}|")
    return {"text": "\n".join(lines), "lines": len(lines) - 3,
            "clusters_shown": sum(counts.values()), "counts": counts}

# ---------------------------------------------------------------------------
# G-0077: HFS+ catalog records
# ---------------------------------------------------------------------------

def _hfs_fork_extents(data: bytes, fork: int) -> list[tuple[int, int]]:
    extents: list[tuple[int, int]] = []
    for index in range(8):
        start = _u32(data, fork + 16 + index * 8, ">")
        count = _u32(data, fork + 20 + index * 8, ">")
        if start is None or count is None or count == 0:
            break
        extents.append((start, count))
        if len(extents) >= MAX_NODES:
            break
    return extents


def _hfs_physical(extents: Sequence[tuple[int, int]], block_size: int,
                  logical_offset: int) -> int | None:
    logical_block = logical_offset // block_size
    within = logical_offset % block_size
    logical_base = 0
    for start, count in extents:
        if logical_base <= logical_block < logical_base + count:
            return (start + logical_block - logical_base) * block_size + within
        logical_base += count
    return None


def parse_hfs_catalog(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Decode HFS+ (``H+``/``HX``) volume header and catalog B-tree records.

    G-0077: folder and file records are resolved to normalized paths using
    thread records.  The catalog is read from the extents declared in the
    volume header; no journal replay or mount is performed.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "hfs+", "offset": offset, "issues": issues,
        "files": [], "volumes": [], "nodes_scanned": 0, "records": 0, "valid": False,
    }
    header = offset + 1024
    signature = data[header : header + 2]
    if signature not in (b"H+", b"HX"):
        issues.append("HFS+ volume header signature not found at offset 1024")
        return report
    version = _u16(data, header + 2, ">")
    block_size = _u32(data, header + 40, ">") or 0
    total_blocks = _u32(data, header + 44, ">") or 0
    free_blocks = _u32(data, header + 48, ">") or 0
    if block_size < 512 or block_size > 65536 or block_size & (block_size - 1):
        issues.append(f"invalid HFS+ allocation block size {block_size}")
        return report
    catalog_fork = header + 288
    extents = _hfs_fork_extents(data, catalog_fork)
    if not extents:
        issues.append("catalog fork declares no extents")
        return report

    header_node_pos = _hfs_physical(extents, block_size, 0)
    if header_node_pos is None:
        issues.append("catalog header node is outside the declared extents")
        return report
    node_size = _u16(data, header_node_pos + 32, ">")
    total_nodes = _u32(data, header_node_pos + 36, ">") or 0
    if not node_size or node_size < 512 or node_size > 65536:
        issues.append(f"invalid catalog node size {node_size}")
        return report
    root_node = _u32(data, header_node_pos + 16, ">") or 0
    if total_nodes > MAX_NODES:
        issues.append(f"catalog declares {total_nodes} nodes; inspecting first {MAX_NODES}")
        total_nodes = MAX_NODES

    ids: dict[int, dict[str, Any]] = {}
    for node in range(total_nodes):
        pos = _hfs_physical(extents, block_size, node * node_size)
        if pos is None or pos + node_size > len(data):
            continue
        kind = data[pos + 8]
        if kind != 0xFF:  # leaf node
            continue
        report["nodes_scanned"] += 1
        count = _u16(data, pos + 10, ">") or 0
        for index in range(min(count, 512)):
            rel = _u16(data, pos + node_size - 2 * (index + 1), ">")
            if rel is None or rel + 8 > node_size:
                continue
            start = pos + rel
            key_len = _u16(data, start, ">") or 0
            parent_id = _u32(data, start + 2, ">")
            name_len = _u16(data, start + 6, ">") or 0
            if name_len > 255 or parent_id is None:
                continue
            raw_name = data[start + 8 : start + 8 + name_len * 2]
            name = raw_name.decode("utf-16-be", errors="replace").split("\x00", 1)[0]
            payload = start + 2 + key_len
            if payload & 1:
                payload += 1
            record_type = _u16(data, payload, ">")
            if record_type not in (0x0101, 0x0102, 0x0201, 0x0202):
                payload = start + 4 + key_len
                if payload & 1:
                    payload += 1
                record_type = _u16(data, payload, ">")
            if record_type not in (0x0101, 0x0102, 0x0201, 0x0202):
                continue
            report["records"] += 1
            if record_type in (0x0102, 0x0202):  # thread records
                real_parent = _u32(data, payload + 4, ">")
                # A thread record resolves the parent of an existing record; it
                # must not discard the file/folder fields already decoded for
                # the same CNID (size, permissions and timestamps).
                entry = dict(ids.get(parent_id, {}))
                entry.update({"parent": real_parent, "name": name,
                              "cnid": parent_id, "is_dir": record_type == 0x0102})
                ids[parent_id] = entry
            else:
                cnid = _u32(data, payload + 72, ">")
                size = (_u64(data, payload + 76, ">") or 0) if record_type == 0x0201 else 0
                ids[cnid] = {"parent": parent_id, "name": name, "cnid": cnid,
                             "is_dir": record_type == 0x0101,
                             "flags": _u16(data, payload + 2, ">"),
                             "permissions": _u32(data, payload + 28, ">"),
                             "create_date": _epoch(_u32(data, payload + 8, ">")),
                             "modify_date": _epoch(_u32(data, payload + 12, ">")),
                             "size": size}

    def path_for(cnid: int) -> str | None:
        parts: list[str] = []
        seen: set[int] = set()
        current = cnid
        while current in ids and current not in seen:
            seen.add(current)
            item = ids[current]
            clean = _clean_name(item["name"] or "")
            if clean:
                parts.append(clean)
            if current == 2 or item["parent"] in (None, 0, 1, 2):
                break
            current = item["parent"]
        parts.reverse()
        return "/".join(parts) if parts else None

    for cnid, item in sorted(ids.items()):
        path = path_for(cnid)
        if path is None:
            continue
        report["files"].append({
            "path": path, "name": item["name"], "size": item["size"],
            "cnid": cnid, "is_dir": item["is_dir"], "flags": item["flags"],
            "permissions": item.get("permissions"),
            "create_date": item.get("create_date"), "modify_date": item.get("modify_date"),
        })
    report["volumes"] = [{
        "name": f"HFS+ volume ({'H+' if signature == b'H+' else 'HX'})",
        "version": version, "block_size": block_size,
        "total_bytes": total_blocks * block_size, "free_bytes": free_blocks * block_size,
        "root_node": root_node, "catalog_nodes": total_nodes,
    }]
    report["valid"] = not issues
    return report


# ---------------------------------------------------------------------------
# G-0078..G-0081: APFS container, snapshots and Fusion Drive evidence
# ---------------------------------------------------------------------------

def _apfs_guid(raw: bytes | None) -> str | None:
    if not raw or not any(raw):
        return None
    value = raw.hex().upper()
    return f"{value[0:8]}-{value[8:12]}-{value[12:16]}-{value[16:20]}-{value[20:32]}"


def parse_apfs_container(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Decode APFS container and volume superblocks with a built-in reader.

    G-0078 is specified as "via a specialized read-only library".  This module
    is stdlib-only, so the specialized reader is implemented here: it parses
    the ``NXSB``/``APSB`` metadata fields directly and never mounts, imports
    or writes.  Fletcher checksums are *not* verified and are reported as
    such; the caller should provide a verified acquisition.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "apfs", "offset": offset, "issues": issues,
        "container": None, "volumes": [], "valid": False,
        "checksum_verified": False,
    }
    magic_positions = [p for p in _find_all(data, b"NXSB", limit=min(len(data), MAX_SCAN))
                       if p >= offset]
    if not magic_positions:
        issues.append("APFS NXSB container superblock not found")
        return report
    magic = magic_positions[0]
    block_size = _u32(data, magic + 4) or 0
    block_count = _u64(data, magic + 8) or 0
    max_fs = _u32(data, magic + 148) or 0
    if not block_size or block_size < 4096 or block_size > 65536:
        issues.append(f"implausible APFS block size {block_size}")
        max_fs = min(max_fs, 8)
    if max_fs > 4096:
        issues.append(f"implausible APFS filesystem count {max_fs}")
        max_fs = 4096
    fusion_uuid_pos = magic + 152 + 8 * max_fs + 256
    fusion_uuid = _apfs_guid(data[fusion_uuid_pos : fusion_uuid_pos + 16])
    fusion_mt = _u64(data, fusion_uuid_pos + 72)
    report["container"] = {
        "block_size": block_size, "block_count": block_count,
        "uuid": _apfs_guid(data[magic + 40 : magic + 56]),
        "next_oid": _u64(data, magic + 56), "next_xid": _u64(data, magic + 64),
        "features": _u64(data, magic + 16),
        "readonly_compatible_features": _u64(data, magic + 24),
        "incompatible_features": _u64(data, magic + 32),
        "max_filesystems": max_fs, "fusion_uuid": fusion_uuid,
        "fusion_mid_tree_oid": fusion_mt,
        "superblock_offset": magic,
    }
    for position in _find_all(data, b"APSB", limit=min(len(data), MAX_SCAN)):
        if position < offset:
            continue
        volume = {
            "fs_index": _u32(data, position + 4),
            "features": _u64(data, position + 8),
            "num_snapshots": _u64(data, position + 184) or 0,
            "root_tree_oid": _u64(data, position + 104),
            "snap_meta_tree_oid": _u64(data, position + 120),
            "total_blocks_allocated": _u64(data, position + 192),
            "total_blocks_freed": _u64(data, position + 200),
            "last_mod_time": _ns_time(_u64(data, position + 224)),
            "fs_flags": _u64(data, position + 232),
            "uuid": _apfs_guid(data[position + 208 : position + 224]),
            "superblock_offset": position,
        }
        raw_name = data[position + 708 : position + 708 + 256].split(b"\x00", 1)[0]
        volume["name"] = raw_name.decode("utf-8", errors="replace") or None
        report["volumes"].append(volume)
        if len(report["volumes"]) >= 128:
            issues.append("volume scan reached the 128-volume bound")
            break
    report["valid"] = not issues
    return report


def list_apfs_snapshots(data: Any, *, offset: int = 0,
                        snapshot_tree_offset: int | None = None) -> dict[str, Any]:
    """List APFS snapshots from snapshot-metadata values in the supplied bytes.

    G-0079: records follow ``j_snap_metadata_val_t`` (creation/change time,
    extentref tree, volume superblock, flags, UTF-8 name).  The reader scans a
    bounded region for these values and does not walk the object map.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    if snapshot_tree_offset is not None and (not isinstance(snapshot_tree_offset, int)
                                             or snapshot_tree_offset < 0):
        raise ValueError("snapshot_tree_offset must be a non-negative integer")
    issues: list[str] = []
    result: dict[str, Any] = {
        "filesystem": "apfs", "snapshots": [], "issues": issues, "valid": False,
        "scan_mode": "targeted" if snapshot_tree_offset is not None else "bounded-scan",
    }
    start = snapshot_tree_offset if snapshot_tree_offset is not None else offset
    scan_limit = min(MAX_SCAN, 1024 * 1024)
    end = min(len(data), start + scan_limit)
    snapshots: list[dict[str, Any]] = []
    position = start
    # j_snap_metadata_val_t: flags at +40, name_len at +44, UTF-8 name at +48.
    while position + 48 <= end and len(snapshots) < 512:
        if data[position + 46] != 0 or data[position + 47] != 0:
            position += 1
            continue
        name_len = _u16(data, position + 44)
        creation = _u64(data, position + 16)
        flags = _u32(data, position + 40)
        if (name_len is not None and 1 < name_len <= 256 and flags in (0, 1)
                and position + 48 + name_len <= len(data)
                and (creation is None or creation == 0 or 0 < creation < 4102444800 * 10**9)):
            raw = data[position + 48 : position + 48 + name_len].split(b"\x00", 1)[0]
            try:
                name = raw.decode("utf-8")
            except UnicodeDecodeError:
                name = ""
            key_high = _u32(data, position - 4) if position >= 4 else None
            key_low = _u32(data, position - 8) if position >= 8 else None
            key_type = (key_high >> 28) if key_high is not None else None
            if name and _clean_name(name) and key_type == 1 and key_low is not None:
                snapshots.append({
                    "name": name,
                    "snapshot_id": key_low | ((key_high & 0x0FFFFFFF) << 32),
                    "creation_time_ns": creation or 0,
                    "creation_time": _ns_time(creation),
                    "change_time_ns": _u64(data, position + 24) or 0,
                    "extentref_tree_block": _u64(data, position),
                    "volume_superblock_block": _u64(data, position + 8),
                    "flags": flags,
                })
                position += 48 + name_len
                continue
        position += 1
    if not snapshots:
        issues.append("no snapshot metadata value with a valid j_key_t was found")
    if snapshot_tree_offset is None:
        issues.append("snapshot values were located by bounded scan, not object-map traversal")
    result["snapshots"] = snapshots
    result["valid"] = bool(snapshots)
    result["scan_limit_bytes"] = scan_limit
    return result


def compare_apfs_snapshots(before: Any, after: Any) -> dict[str, Any]:
    """Compare two APFS snapshot states (G-0080), including file-level changes."""
    left = _normalized_records(before, key="snapshots")
    right = _normalized_records(after, key="snapshots")
    by_name_left = {str(item.get("name")): item for item in left}
    by_name_right = {str(item.get("name")): item for item in right}
    changes: list[dict[str, Any]] = []
    for name in sorted(set(by_name_left) - set(by_name_right)):
        changes.append({"kind": "removed", "name": name})
    for name in sorted(set(by_name_right) - set(by_name_left)):
        changes.append({"kind": "added", "name": name})
    for name in sorted(set(by_name_left) & set(by_name_right)):
        old, new = by_name_left[name], by_name_right[name]
        for field in ("creation_time_ns", "change_time_ns", "flags", "snapshot_id"):
            if old.get(field) != new.get(field):
                changes.append({"kind": "metadata", "name": name, "field": field,
                                "old": old.get(field), "new": new.get(field)})
        old_files = {str(f.get("path")): f for f in _normalized_records(old, key="files")}
        new_files = {str(f.get("path")): f for f in _normalized_records(new, key="files")}
        for path in sorted(set(old_files) - set(new_files)):
            changes.append({"kind": "file_removed", "name": name, "path": path})
        for path in sorted(set(new_files) - set(old_files)):
            changes.append({"kind": "file_added", "name": name, "path": path})
        for path in sorted(set(old_files) & set(new_files)):
            for field in ("size", "mtime", "permissions", "flags"):
                if old_files[path].get(field) != new_files[path].get(field):
                    changes.append({"kind": "file_changed", "name": name, "path": path,
                                    "field": field, "old": old_files[path].get(field),
                                    "new": new_files[path].get(field)})
    return {"compared": len(set(by_name_left) | set(by_name_right)),
            "changes": changes, "change_count": len(changes)}


def detect_fusion_drive(container: Any = None, partitions: Any = None) -> dict[str, Any]:
    """Recognize Fusion Drive evidence without reconstructing the logical volume.

    G-0081: a Fusion container is reported only when independent metadata
    agrees (APFS fusion UUID / middle-tree OID and at least two component
    partitions).  No tiering decision or data migration is performed.
    """
    evidence: list[str] = []
    if isinstance(container, Mapping):
        inner = container.get("container") if isinstance(container.get("container"), Mapping) else container
    elif container is None:
        inner = {}
    else:
        raise TypeError("container must be a mapping or None")
    if inner.get("fusion_uuid"):
        evidence.append("APFS container declares a non-zero fusion UUID")
    if inner.get("fusion_mid_tree_oid"):
        evidence.append("APFS container declares a Fusion middle-tree object")
    parts = _partition_list(partitions) if partitions is not None else []
    apfs_parts = [p for p in parts if _guid(p.get("type_guid")) == "7C3457EF-0000-11AA-AA11-00306543ECAC"]
    if len(apfs_parts) >= 2:
        evidence.append("two or more APFS container partitions are present")
    if len({p.get("unique_guid") for p in parts if p.get("unique_guid")}) >= 2:
        evidence.append("component partitions have distinct unique GUIDs")
    detected = bool(inner.get("fusion_uuid")) and len(evidence) >= 2
    return {"detected": detected, "evidence": evidence,
            "confidence": "high" if detected else "low",
            "component_count": len(parts),
            "note": "metadata recognition only; no container is assembled"}


# ---------------------------------------------------------------------------
# G-0082: UFS, G-0083: ZFS, G-0084/G-0085: Btrfs
# ---------------------------------------------------------------------------

_UFS_MAGICS = {0x00011954: "ufs1", 0x19540119: "ufs2", 0x00195612: "ufs1-features",
               0x00095014: "ufs1-longnames", 0x00612195: "ufs1-security",
               0x05231994: "ufs1-4gb"}


def parse_ufs_superblock(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Interpret BSD UFS/UFS2 superblock metadata found at 0/8/64/256 KiB.

    G-0082: the six documented magic values are checked in both byte orders;
    cylinder groups, inodes and file data are not walked.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "ufs", "offset": offset, "issues": issues,
        "superblock": None, "valid": False,
    }
    for candidate in (0, 8192, 65536, 262144):
        base = offset + candidate
        if base + 512 > len(data):
            continue
        region = data[base : base + 4096]
        for position in range(0, min(len(region) - 4, 2048), 4):
            for endian in ("big", "little"):
                magic = _u32(region, position, endian)
                if magic in _UFS_MAGICS:
                    # All superblock fields are relative to the magic that was
                    # found, not to the start of the 0/8/64/256 KiB region.
                    report["superblock"] = {
                        "variant": _UFS_MAGICS[magic],
                        "magic": f"0x{magic:08x}",
                        "byte_order": endian,
                        "offset": base + position,
                        "cylinder_groups": _u32(region, position + 44, endian),
                        "block_size": _u32(region, position + 48, endian),
                        "fragment_size": _u32(region, position + 52, endian),
                        "fragments_per_block": _u32(region, position + 56, endian),
                        "last_written": _epoch(_u32(region, position + 32, endian)),
                        "total_blocks": _u32(region, position + 36, endian),
                        "data_blocks": _u32(region, position + 40, endian),
                        "clean": (region[position + 209] == 0
                                  if len(region) > position + 209 else None),
                        "read_only_flag": (region[position + 210]
                                           if len(region) > position + 210 else None),
                    }
                    report["valid"] = True
                    return report
    issues.append("no recognized UFS magic found at the standard superblock offsets")
    return report


def parse_zfs_label(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Read the fixed ZFS vdev-label headers without importing a pool."""
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "zfs", "offset": offset, "issues": issues,
        "labels": [], "pool_names": [], "valid": False,
    }
    magic = b"\x00\xba\xb1\x0c"
    for position in _find_all(data, magic, limit=min(len(data), MAX_SCAN)):
        if position < offset or position + 24 > len(data):
            continue
        label = {
            "offset": position,
            "txg": _u64(data, position + 4, ">"),
            "vdev_guid": _u64(data, position + 12, ">"),
        }
        report["labels"].append(label)
        if len(report["labels"]) >= 16:
            break
    if not report["labels"]:
        issues.append("no ZFS vdev label magic found")
        return report
    for match in _find_all(data, b"name", limit=min(len(data), 8192)):
        chunk = data[match + 4 : match + 40]
        candidate = chunk.split(b"\x00", 1)[0]
        if candidate and all(32 <= byte < 127 for byte in candidate) and 1 <= len(candidate) <= 32:
            value = candidate.decode("ascii")
            if value not in report["pool_names"]:
                report["pool_names"].append(value)
    report["valid"] = True
    return report


def import_zfs_metadata(metadata: Any) -> dict[str, Any]:
    """Safely import previously exported ZFS dataset/snapshot metadata.

    G-0083: the input is untrusted metadata, not a pool import.  Names are
    validated against traversal and absolute paths, counts are bounded and
    every rejected entry is reported with a reason.  Nothing is mounted.
    """
    if not isinstance(metadata, Mapping):
        raise TypeError("metadata must be a mapping")
    issues: list[str] = []
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for kind in ("datasets", "snapshots"):
        items = metadata.get(kind, [])
        if not isinstance(items, Sequence):
            issues.append(f"{kind} must be a sequence")
            continue
        if len(items) > 4096:
            issues.append(f"{kind} exceeds the 4096-item bound")
            items = items[:4096]
        for item in items:
            name = item.get("name") if isinstance(item, Mapping) else None
            reason = None
            if not isinstance(name, str) or not name:
                reason = "missing or non-string name"
            elif name.startswith("/") or ".." in name.split("/") or "\\" in name:
                reason = "unsafe or absolute dataset path"
            elif any(ord(char) < 32 or ord(char) == 127 for char in name):
                reason = "unsafe control character in dataset name"
            elif len(name) > 512:
                reason = "name exceeds 512 characters"
            if reason:
                rejected.append({"kind": kind, "name": name, "reason": reason})
                continue
            entry = {key: value for key, value in item.items()
                     if key in {"name", "pool", "guid", "creation", "referenced",
                                "used", "readonly", "encryption", "origin"}}
            entry["kind"] = kind.rstrip("s")
            accepted.append(entry)
    return {"imported": accepted, "rejected": rejected, "issues": issues,
            "safe": not rejected and not issues,
            "note": "metadata import only; no ZFS pool is opened or mounted"}


def parse_btrfs_superblock(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Decode the Btrfs superblock at 64 KiB + 0x40 (G-0084 metadata source)."""
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "btrfs", "offset": offset, "issues": issues,
        "superblock": None, "valid": False,
    }
    base = offset + 0x10000
    if base + 0x100 > len(data) or data[base + 0x40 : base + 0x48] != b"_BHRfS_M":
        issues.append("Btrfs superblock magic not found at offset 0x10040")
        return report
    report["superblock"] = {
        "checksum": data[base : base + 32].hex(),
        "fsid": data[base + 32 : base + 48].hex(),
        "bytenr": _u64(data, base + 48),
        "generation": _u64(data, base + 72),
        "root_tree_bytenr": _u64(data, base + 80),
        "total_bytes": _u64(data, base + 128),
        "bytes_used": _u64(data, base + 136),
        "num_devices": _u64(data, base + 152),
        "sector_size": _u16(data, base + 0xB8) or 4096,
        "label": data[base + 0x8B : base + 0x9B].split(b"\x00", 1)[0].decode(
            "utf-8", errors="replace"),
        "superblock_offset": base,
    }
    report["valid"] = True
    return report


def list_btrfs_subvolumes(data: Any, *, offset: int = 0,
                          metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """List Btrfs subvolumes/snapshots (G-0084).

    With ``metadata`` the call consumes an exported/declared ROOT_ITEM list.
    Otherwise a bounded ROOT_ITEM scan is performed over the supplied bytes;
    no B-tree balance walk or filesystem mount takes place.
    """
    issues: list[str] = []
    entries: list[dict[str, Any]] = []
    if metadata is not None:
        if not isinstance(metadata, Mapping):
            raise TypeError("metadata must be a mapping")
        raw = metadata.get("roots", metadata.get("subvolumes", []))
        if not isinstance(raw, Sequence):
            raise ValueError("metadata.roots must be a sequence")
        for item in raw[:MAX_FILES]:
            if not isinstance(item, Mapping):
                continue
            name = _clean_name(str(item.get("name", "")))
            if not name:
                issues.append("ROOT_ITEM without a usable name was skipped")
                continue
            entries.append({
                "name": name, "objectid": item.get("objectid"),
                "generation": item.get("generation", 0),
                "flags": item.get("flags", 0),
                "readonly": bool(item.get("flags", 0) & 1),
                "parent_uuid": item.get("parent_uuid"),
                "received_uuid": item.get("received_uuid"),
                "is_snapshot": bool(item.get("parent_uuid") or item.get("received_uuid")),
                "source": "metadata",
            })
    else:
        data = _bytes(data)
        if not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        end = min(len(data), offset + MAX_SCAN)
        position = offset + 0x20000
        while position + 64 <= end and len(entries) < 512:
            objectid = _u64(data, position)
            key_type = data[position + 8] if position + 8 < len(data) else None
            if key_type == 0x84 and objectid and objectid < 2**48:
                flags = _u64(data, position + 17 + 0x48)
                generation = _u64(data, position + 17 + 0x28)
                parent_uuid = data[position + 17 + 0x68 : position + 17 + 0x78]
                name_raw = data[position + 17 + 0xB0 : position + 17 + 0xD0]
                name = _clean_name(name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace"))
                if name:
                    entries.append({
                        "name": name, "objectid": objectid, "generation": generation or 0,
                        "flags": flags or 0, "readonly": bool(flags and flags & 1),
                        "parent_uuid": parent_uuid.hex() if any(parent_uuid) else None,
                        "received_uuid": None,
                        "is_snapshot": any(parent_uuid), "source": "raw-scan",
                    })
                position += 256
            else:
                position += 8
        issues.append("ROOT_ITEMs were located by bounded raw scan, not a full B-tree walk")
    return {"filesystem": "btrfs", "subvolumes": entries, "issues": issues,
            "count": len(entries), "valid": bool(entries)}


def compare_btrfs_trees(before: Any, after: Any) -> dict[str, Any]:
    """Compare two Btrfs ROOT_ITEM sets between snapshots (G-0085)."""
    left = {str(item.get("name")): item for item in _normalized_records(before, key="subvolumes")}
    right = {str(item.get("name")): item for item in _normalized_records(after, key="subvolumes")}
    changes: list[dict[str, Any]] = []
    for name in sorted(set(left) - set(right)):
        changes.append({"kind": "removed", "name": name})
    for name in sorted(set(right) - set(left)):
        changes.append({"kind": "added", "name": name,
                        "snapshot": bool(right[name].get("is_snapshot"))})
    for name in sorted(set(left) & set(right)):
        for field in ("generation", "flags", "readonly", "parent_uuid", "objectid"):
            if left[name].get(field) != right[name].get(field):
                changes.append({"kind": "changed", "name": name, "field": field,
                                "old": left[name].get(field), "new": right[name].get(field)})
    return {"compared": len(set(left) | set(right)), "changes": changes,
            "change_count": len(changes)}

# ---------------------------------------------------------------------------
# G-0086/G-0087/G-0088: optical volume structures
# ---------------------------------------------------------------------------

def _iso_descriptors(data: Any) -> dict[str, Any]:
    data = _bytes(data)
    descriptors: dict[str, int] = {}
    for sector in range(16, min(16 + 128, len(data) // 2048)):
        pos = sector * 2048
        if data[pos + 1 : pos + 6] != b"CD001":
            continue
        kind = data[pos]
        if kind == 1:
            descriptors.setdefault("pvd", pos)
        elif kind == 2:
            escape = data[pos + 88 : pos + 120]
            if b"%/" in escape:
                descriptors.setdefault("joliet", pos)
            else:
                descriptors.setdefault("svd", pos)
        elif kind == 0 and b"EL TORITO SPECIFICATION" in data[pos + 7 : pos + 39]:
            descriptors.setdefault("boot", pos)
        elif kind == 255:
            descriptors.setdefault("terminator", pos)
    return descriptors


def _iso_record(data: bytes, pos: int, *, joliet: bool) -> dict[str, Any] | None:
    length = data[pos] if pos < len(data) else 0
    if length < 34 or pos + length > len(data):
        return None
    name_len = data[pos + 32]
    if name_len == 0 or pos + 33 + name_len > pos + length:
        return None
    raw = data[pos + 33 : pos + 33 + name_len]
    if joliet:
        name = raw.decode("utf-16-be", errors="replace").rstrip("\x00")
    else:
        name = raw.decode("ascii", errors="replace").split(";", 1)[0].rstrip("\x00 ")
    return {
        "name": name,
        "lba": _u32(data, pos + 2),
        "size": _u32(data, pos + 10) or 0,
        "date": data[pos + 18 : pos + 25].hex(),
        "is_dir": bool(data[pos + 25] & 0x02),
        "hidden": bool(data[pos + 25] & 0x01),
        "record_length": length,
    }


def parse_iso9660(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Interpret ISO 9660 PVD/SVD, Joliet names and directory records.

    G-0086: only volume descriptors and directory records are decoded; file
    payloads and boot images are never executed.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "iso9660", "offset": offset, "issues": issues,
        "files": [], "volumes": [], "joliet": False, "valid": False,
    }
    descriptors = _iso_descriptors(data[offset:])
    if "pvd" not in descriptors:
        issues.append("primary volume descriptor (type 1) not found")
        return report
    pvd = offset + descriptors["pvd"]
    volume = {
        "system_identifier": data[pvd + 8 : pvd + 40].decode("ascii", errors="replace").strip(),
        "volume_identifier": data[pvd + 40 : pvd + 72].decode("ascii", errors="replace").strip(),
        "volume_space_size": _u32(data, pvd + 80),
        "logical_block_size": _u16(data, pvd + 128) or 2048,
        "volume_set_size": _u16(data, pvd + 120),
        "volume_sequence_number": _u16(data, pvd + 124),
    }
    joliet_pos = offset + descriptors["joliet"] if "joliet" in descriptors else None
    report["joliet"] = joliet_pos is not None
    if joliet_pos is not None:
        volume["joliet_identifier"] = data[joliet_pos + 40 : joliet_pos + 72].decode(
            "utf-16-be", errors="replace").rstrip("\x00")
    report["volumes"].append(volume)

    root_pos = pvd + 156
    root = _iso_record(data, root_pos, joliet=False)
    if root is None:
        issues.append("PVD root directory record is unreadable")
        return report
    queue: list[tuple[int, str, bool]] = [(root["lba"], "", False)]
    visited: set[tuple[int, bool]] = set()
    while queue and len(report["files"]) < MAX_FILES:
        lba, path, joliet = queue.pop(0)
        if (lba, joliet) in visited:
            continue
        visited.add((lba, joliet))
        block_size = volume["logical_block_size"] or 2048
        if block_size not in (512, 1024, 2048, 4096):
            issues.append(f"unsupported logical block size {block_size}")
            break
        raw = data[offset + lba * block_size : offset + lba * block_size + block_size]
        pos = 0
        while pos + 34 <= len(raw):
            record = _iso_record(raw, pos, joliet=joliet)
            if record is None:
                break
            name = record["name"]
            if name not in ("\x00", "\x01", "."):
                clean = _clean_name(name)
                if clean:
                    entry = {"name": clean, "path": _join(path, clean),
                             "size": record["size"], "is_dir": record["is_dir"],
                             "hidden": record["hidden"], "date": record["date"],
                             "lba": record["lba"]}
                    report["files"].append(entry)
                    if record["is_dir"]:
                        queue.append((record["lba"], str(entry["path"]), joliet))
            pos += record["record_length"]
    if joliet_pos is not None:
        jroot = _iso_record(data, joliet_pos + 156, joliet=True)
        if jroot:
            queue.append((jroot["lba"], "", True))
            while queue and len(report["files"]) < MAX_FILES:
                lba, path, joliet = queue.pop(0)
                if (lba, joliet) in visited:
                    continue
                visited.add((lba, joliet))
                raw = data[offset + lba * 2048 : offset + lba * 2048 + 2048]
                pos = 0
                while pos + 34 <= len(raw):
                    record = _iso_record(raw, pos, joliet=True)
                    if record is None:
                        break
                    clean = _clean_name(record["name"])
                    if clean and record["name"] not in ("\x00", "\x01"):
                        entry = {"name": clean, "path": _join(path, clean),
                                 "size": record["size"], "is_dir": record["is_dir"],
                                 "date": record["date"], "lba": record["lba"],
                                 "joliet": True}
                        report["files"].append(entry)
                    pos += record["record_length"]
    report["valid"] = not issues
    return report


def parse_el_torito(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Decode an El Torito boot record and catalog without executing boot code.

    G-0087: bootable entries are reported as metadata (media type, load
    segment, image LBA); no image is loaded or run.
    """
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "el-torito", "offset": offset, "issues": issues,
        "boot_record": None, "entries": [], "valid": False,
    }
    descriptors = _iso_descriptors(data[offset:])
    if "boot" not in descriptors:
        issues.append("El Torito boot record volume descriptor not found")
        return report
    boot = offset + descriptors["boot"]
    catalog_lba = _u32(data, boot + 71) or 0
    report["boot_record"] = {
        "offset": boot, "catalog_lba": catalog_lba,
        "boot_system_identifier": data[boot + 7 : boot + 39].decode(
            "ascii", errors="replace").rstrip("\x00 "),
        "boot_identifier": data[boot + 39 : boot + 71].decode(
            "ascii", errors="replace").rstrip("\x00 "),
    }
    catalog = data[offset + catalog_lba * 2048 : offset + catalog_lba * 2048 + 2048]
    if len(catalog) < 64:
        issues.append("boot catalog sector is outside the supplied data")
        return report
    validation = {
        "header_id": catalog[0],
        "platform_id": catalog[1],
        "manufacturer": catalog[2:26].decode("ascii", errors="replace").rstrip("\x00 "),
        "key_bytes_valid": catalog[30:32] == b"\x55\xaa",
    }
    report["boot_record"]["validation"] = validation
    media_names = {0: "no-emulation", 1: "1.2MB floppy", 2: "1.44MB floppy",
                   3: "2.88MB floppy", 4: "hard disk", 5: "custom", 6: "custom"}
    for pos in range(32, min(len(catalog) - 32, 2048), 32):
        entry = catalog[pos : pos + 32]
        if entry[0] in (0x00, 0x01) and entry[1] == 0:
            break
        if entry[0] == 0x88:
            report["entries"].append({
                "type": "initial-default", "bootable": True,
                "media_type": media_names.get(entry[1] & 0x0F, "unknown"),
                "load_segment": f"0x{(_u16(entry, 2) or 0):04x}",
                "system_type": entry[4],
                "sector_count": _u16(entry, 6) or 0,
                "image_lba": _u32(entry, 8),
                "catalog_offset": pos,
            })
        elif entry[0] == 0x00 and any(entry[1:8]):
            report["entries"].append({
                "type": "section-header", "entry_count": _u16(entry, 2) or 0,
                "catalog_offset": pos,
            })
    report["valid"] = validation["header_id"] == 1 and validation["key_bytes_valid"]
    return report


def parse_udf(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Recognize UDF volumes and their allocation descriptors (G-0088)."""
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    issues: list[str] = []
    report: dict[str, Any] = {
        "filesystem": "udf", "offset": offset, "issues": issues,
        "anchor": None, "descriptors": [], "partitions": [], "valid": False,
    }
    avdp = None
    for sector in (256, 512, 0, 257):
        pos = offset + sector * 2048
        if pos + 32 <= len(data) and _u16(data, pos) == 8:
            avdp = pos
            break
    if avdp is None:
        issues.append("UDF anchor volume descriptor pointer not found")
        return report
    main_lsn = _u32(data, avdp + 16) or 0
    main_len = _u32(data, avdp + 20) or 0
    report["anchor"] = {
        "offset": avdp, "main_sequence_lsn": main_lsn, "main_sequence_length": main_len,
        "reserve_sequence_lsn": _u32(data, avdp + 24),
        "reserve_sequence_length": _u32(data, avdp + 28),
        "descriptor_version": data[avdp + 6],
    }
    start = offset + main_lsn * 2048
    end = min(len(data), start + (main_len or 64) * 2048)
    for pos in range(start, end - 4, 2048):
        tag = _u16(data, pos)
        if tag == 4:  # terminating descriptor
            break
        if tag == 5:
            contents = data[pos + 40 : pos + 56].split(b"\x00", 1)[0]
            report["partitions"].append({
                "number": _u32(data, pos + 20),
                "type": data[pos + 24 : pos + 40].hex(),
                "contents": contents.decode("ascii", errors="replace"),
                "start_lsn": _u32(data, pos + 48),
                "length": _u32(data, pos + 52),
            })
        if tag == 6:
            report["descriptors"].append({
                "type": "logical-volume",
                "identifier": data[pos + 16 : pos + 48].decode("utf-8", errors="replace").rstrip("\x00 "),
                "logical_block_size": _u32(data, pos + 80),
                "revision": data[pos + 6],
            })
        if tag == 0x101:
            report["descriptors"].append({
                "type": "file-set", "catalog_lsn": _u32(data, pos + 20),
                "root_icb_lsn": _u32(data, pos + 264) if pos + 268 <= len(data) else None,
            })
        if tag:
            report["descriptors"].append({"type": "tag", "id": tag, "version": data[pos + 6]})
    report["valid"] = bool(report["partitions"] or report["descriptors"])
    if not report["valid"]:
        issues.append("no partition or logical volume descriptor in the main sequence")
    return report


# ---------------------------------------------------------------------------
# G-0089..G-0091: card images and GUID roles
# ---------------------------------------------------------------------------

def detect_filesystem(data: Any, *, offset: int = 0) -> dict[str, Any]:
    """Report filesystem signatures at known offsets without mounting anything."""
    data = _bytes(data)
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    candidates: list[dict[str, Any]] = []

    def add(name: str, pos: int | None, evidence: str) -> None:
        if pos is not None:
            candidates.append({"filesystem": name, "offset": pos, "evidence": evidence})

    boot = offset
    if _u16(data, boot + 510) == 0xAA55:
        bps = _u16(data, boot + 11)
        if bps in (512, 1024, 2048, 4096):
            add("fat", boot, "boot signature and plausible BPB sector size")
        if data[boot + 3 : boot + 11] == b"EXFAT   ":
            add("exfat", boot, "exFAT OEM signature")
    hfs = offset + 1024
    if data[hfs : hfs + 2] in (b"H+", b"HX"):
        add("hfs+", hfs, "HFS+ volume header signature")
    apfs = offset + 32
    if data[apfs : apfs + 4] == b"NXSB":
        add("apfs", apfs, "APFS container superblock signature")
    btrfs = offset + 0x10040
    if data[btrfs : btrfs + 8] == b"_BHRfS_M":
        add("btrfs", btrfs, "Btrfs superblock magic")
    if data[offset + 0x8000 + 1 : offset + 0x8006] == b"CD001":
        add("iso9660", offset + 0x8000, "ISO 9660 volume descriptor")
    if _u16(data, offset + 256 * 2048) == 8:
        add("udf", offset + 256 * 2048, "UDF anchor volume descriptor pointer")
    for candidate in (0, 8192, 65536, 262144):
        region = data[offset + candidate : offset + candidate + 2048]
        for endian in ("big", "little"):
            for position in range(0, min(len(region) - 4, 512), 4):
                if _u32(region, position, endian) in _UFS_MAGICS:
                    add("ufs", offset + candidate + position, "UFS superblock magic")
                    break
            else:
                continue
            break
        if candidates and candidates[-1]["filesystem"] == "ufs":
            break
    if b"\x00\xba\xb1\x0c" in data[offset : offset + 1024]:
        add("zfs", offset, "ZFS vdev label magic")
    return {"candidates": candidates,
            "primary": candidates[0]["filesystem"] if candidates else None}


def analyze_sd_card(data: Any, *, image_size: int | None = None) -> dict[str, Any]:
    """Interpret an SD-card image with multiple partitions (G-0089)."""
    data = _bytes(data)
    size = len(data) if image_size is None else image_size
    if not isinstance(size, int) or size < 0:
        raise ValueError("image_size must be non-negative")
    table = partition_report(data, image_size=size)
    result: dict[str, Any] = {
        "scheme": table["scheme"], "image_size": size, "partitions": [],
        "gaps": [], "issues": list(table["issues"]), "valid": table["valid"],
    }
    block_size = table["block_size"] or 512
    cursor = block_size
    for partition in table["partitions"]:
        if partition.get("empty"):
            continue
        start = partition.get("start_byte")
        if start is None and "first_lba" in partition:
            start = partition["first_lba"] * block_size
        sectors = partition.get("sectors")
        if sectors is None:
            sectors = partition.get("sector_count", 0)
        if start is None or sectors is None:
            continue
        end = min(size, start + sectors * block_size)
        if start > cursor:
            result["gaps"].append({"start_byte": cursor, "end_byte": start,
                                   "size_bytes": start - cursor})
        slice_data = data[start : min(end, len(data))]
        detected = detect_filesystem(slice_data)
        entry = {
            "index": partition.get("index"), "name": partition.get("name"),
            "type_guid": partition.get("type_guid"),
            "start_byte": start, "end_byte": end, "size_bytes": end - start,
            "filesystems": [item["filesystem"] for item in detected["candidates"]],
            "primary_filesystem": detected["primary"],
        }
        result["partitions"].append(entry)
        cursor = max(cursor, end)
        if len(result["partitions"]) >= MAX_PARTITIONS:
            result["issues"].append("partition bound reached")
            break
    if cursor < size:
        result["gaps"].append({"start_byte": cursor, "end_byte": size,
                               "size_bytes": size - cursor})
    result["classified"] = sum(1 for p in result["partitions"] if p["primary_filesystem"])
    result["unclassified"] = len(result["partitions"]) - result["classified"]
    return result


def classify_android_partitions(partitions: Any) -> dict[str, Any]:
    """Recognize Android-specific partition types by GUID (G-0090)."""
    results: list[dict[str, Any]] = []
    for partition in _partition_list(partitions):
        type_guid = _guid(partition.get("type_guid"))
        role = ANDROID_PARTITION_GUIDS.get(type_guid or "")
        if role:
            results.append({
                "index": partition.get("index"), "name": partition.get("name"),
                "type_guid": type_guid, "android_role": role,
                "confidence": "high", "source": "type-guid",
            })
    return {"partitions": results, "count": len(results),
            "note": "GUID recognition only; content is not interpreted"}


def classify_recovery_partitions(partitions: Any) -> dict[str, Any]:
    """Attribute a probable recovery role from GUIDs and names (G-0091)."""
    results: list[dict[str, Any]] = []
    for partition in _partition_list(partitions):
        type_guid = _guid(partition.get("type_guid"))
        role = RECOVERY_PARTITION_GUIDS.get(type_guid or "")
        evidence = [f"type GUID {type_guid}"] if role else []
        name = str(partition.get("name") or "").lower()
        if any(hint in name for hint in _RECOVERY_NAME_HINTS):
            evidence.append(f"partition name {partition.get('name')!r}")
            role = role or "probable-recovery-by-name"
        if role:
            results.append({
                "index": partition.get("index"), "name": partition.get("name"),
                "type_guid": type_guid, "probable_role": role, "evidence": evidence,
                "confidence": "high" if type_guid in RECOVERY_PARTITION_GUIDS else "medium",
            })
    return {"partitions": results, "count": len(results),
            "note": "probable role only; no recovery image is executed"}

# ---------------------------------------------------------------------------
# G-0092..G-0097: format-independent analysis
# ---------------------------------------------------------------------------

def partition_space_view(partitions: Any, *, image_size: int | None = None,
                         block_size: int = 512) -> dict[str, Any]:
    """Show allocated, free and uninterpreted space per partition (G-0092)."""
    if not isinstance(block_size, int) or block_size <= 0:
        raise ValueError("block_size must be positive")
    if image_size is not None and (not isinstance(image_size, int) or image_size < 0):
        raise ValueError("image_size must be non-negative")
    rows: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    cursor = 0
    for partition in _partition_list(partitions):
        start = partition.get("start_byte")
        if start is None and "first_lba" in partition:
            start = int(partition["first_lba"]) * block_size
        if start is None:
            continue
        sectors = partition.get("sectors")
        if sectors is None:
            sectors = partition.get("sector_count")
        size = partition.get("size_bytes")
        if size is None and isinstance(sectors, int):
            size = sectors * block_size
        if not isinstance(size, int) or size < 0:
            continue
        end = start + size
        if start > cursor:
            gaps.append({"start_byte": cursor, "end_byte": start, "size_bytes": start - cursor})
        allocated = partition.get("allocated_bytes")
        free = partition.get("free_bytes")
        if allocated is None and isinstance(partition.get("allocation_map"), Mapping):
            allocation = partition["allocation_map"]
            cluster_size = allocation.get("cluster_size") or 0
            states = allocation.get("states") or []
            allocated = sum(1 for state in states[2:] if state == "allocated") * cluster_size
            free = sum(1 for state in states[2:] if state == "free") * cluster_size
        if not isinstance(allocated, int) or allocated < 0:
            allocated = None
        if not isinstance(free, int) or free < 0:
            free = None
        interpreted = (allocated or 0) + (free or 0)
        uninterpreted = max(0, size - interpreted) if allocated is not None and free is not None else size
        rows.append({
            "index": partition.get("index"), "name": partition.get("name"),
            "start_byte": start, "end_byte": end, "size_bytes": size,
            "allocated_bytes": allocated, "free_bytes": free,
            "uninterpreted_bytes": uninterpreted,
            "interpreted": allocated is not None and free is not None,
        })
        cursor = max(cursor, end)
    if image_size is not None and cursor < image_size:
        gaps.append({"start_byte": cursor, "end_byte": image_size,
                     "size_bytes": image_size - cursor})
    return {
        "partitions": rows, "gaps": gaps,
        "totals": {
            "size_bytes": sum(row["size_bytes"] for row in rows),
            "allocated_bytes": sum(row["allocated_bytes"] or 0 for row in rows),
            "free_bytes": sum(row["free_bytes"] or 0 for row in rows),
            "uninterpreted_bytes": sum(row["uninterpreted_bytes"] for row in rows),
            "gap_bytes": sum(gap["size_bytes"] for gap in gaps),
        },
    }


def fragmentation_map(files: Any) -> dict[str, Any]:
    """Build a per-file fragmentation map from declared extents (G-0093)."""
    records = _normalized_records(files)
    result: dict[str, Any] = {"files": [], "total_fragments": 0, "most_fragmented": None}
    for record in records:
        raw = record.get("extents", [])
        extents: list[tuple[int, int]] = []
        if isinstance(raw, Sequence):
            for item in raw:
                if isinstance(item, Mapping):
                    offset = item.get("offset", item.get("start_byte"))
                    length = item.get("length", item.get("size"))
                elif isinstance(item, Sequence) and len(item) == 2:
                    offset, length = item
                else:
                    continue
                if isinstance(offset, int) and isinstance(length, int) and length > 0:
                    extents.append((offset, length))
        extents.sort()
        runs: list[str] = []
        gaps: list[dict[str, int]] = []
        cursor = extents[0][0] if extents else 0
        for offset, length in extents:
            if offset > cursor:
                runs.append(f"gap:{offset - cursor}")
                gaps.append({"start_byte": cursor, "end_byte": offset,
                             "size_bytes": offset - cursor})
            runs.append(f"run:{length}")
            cursor = offset + length
        entry = {
            "path": record.get("path") or record.get("name"),
            "size": record.get("size"),
            "extent_count": len(extents),
            "fragment_count": len(extents),
            "gaps": gaps,
            "map": " ".join(runs),
            "contiguous": len(extents) <= 1,
        }
        result["files"].append(entry)
        result["total_fragments"] += len(extents)
        if result["most_fragmented"] is None or len(extents) > result["most_fragmented"]["fragment_count"]:
            result["most_fragmented"] = entry
    return result


def find_duplicate_names(files: Any, *, case_sensitive: bool = True) -> dict[str, Any]:
    """Group identical basenames in distinct directories without merging (G-0094)."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for record in _normalized_records(files):
        path = str(record.get("path") or record.get("name") or "")
        name = path.rsplit("/", 1)[-1]
        if not name:
            continue
        key = name if case_sensitive else name.lower()
        groups.setdefault(key, []).append({
            "path": path, "size": record.get("size"), "is_dir": record.get("is_dir"),
            "directory": path.rsplit("/", 1)[0] if "/" in path else "",
        })
    duplicates = []
    for key, members in sorted(groups.items()):
        directories = {member["directory"] for member in members}
        if len(members) > 1 and len(directories) > 1:
            duplicates.append({"name": key, "count": len(members), "members": members})
    return {"groups": duplicates, "group_count": len(duplicates),
            "case_sensitive": case_sensitive,
            "note": "each original record is preserved separately"}


def compare_directory_trees(left: Any, right: Any, *,
                            declared_origin: str | None = None,
                            other_origin: str | None = None) -> dict[str, Any]:
    """Compare two directory trees from images of the same declared origin (G-0095)."""
    issues: list[str] = []
    if declared_origin and other_origin and declared_origin != other_origin:
        issues.append("declared origins differ; comparison is advisory only")
    old = {str(record.get("path")): record for record in _normalized_records(left)}
    new = {str(record.get("path")): record for record in _normalized_records(right)}
    result: dict[str, Any] = {
        "declared_origin": declared_origin, "other_origin": other_origin,
        "issues": issues, "added": [], "removed": [], "common": [],
        "changed": [], "count_added": 0, "count_removed": 0,
    }
    for path in sorted(set(new) - set(old)):
        result["added"].append({"path": path, "size": new[path].get("size"),
                                "is_dir": new[path].get("is_dir")})
    for path in sorted(set(old) - set(new)):
        result["removed"].append({"path": path, "size": old[path].get("size"),
                                  "is_dir": old[path].get("is_dir")})
    for path in sorted(set(old) & set(new)):
        before, after = old[path], new[path]
        result["common"].append(path)
        changes = []
        for field in ("size", "is_dir", "mtime", "permissions", "flags"):
            if before.get(field) != after.get(field):
                changes.append({"field": field, "old": before.get(field), "new": after.get(field)})
        if changes:
            result["changed"].append({"path": path, "changes": changes})
    result["count_added"] = len(result["added"])
    result["count_removed"] = len(result["removed"])
    return result


def compare_file_flags(left: Any, right: Any) -> dict[str, Any]:
    """Show permission and flag differences between two acquisitions (G-0096)."""
    old = {str(record.get("path")): record for record in _normalized_records(left)}
    new = {str(record.get("path")): record for record in _normalized_records(right)}
    differences: list[dict[str, Any]] = []
    for path in sorted(set(old) & set(new)):
        for field in ("mode", "permissions", "flags", "attributes", "uid", "gid", "mtime"):
            if old[path].get(field) != new[path].get(field):
                differences.append({
                    "path": path, "field": field,
                    "old": old[path].get(field), "new": new[path].get(field),
                })
    return {"differences": differences, "count": len(differences),
            "paths_compared": len(set(old) & set(new)),
            "note": "only paths present in both acquisitions are compared"}


def check_metadata_consistency(report: Any) -> dict[str, Any]:
    """Classify violated filesystem metadata rules (G-0097)."""
    if not isinstance(report, Mapping):
        raise TypeError("report must be a mapping")
    findings: list[dict[str, Any]] = []

    def add(rule: str, severity: str, subject: str, detail: str) -> None:
        findings.append({"rule": rule, "severity": severity,
                         "subject": subject, "detail": detail})

    files = _normalized_records(report, key="files") if "files" in report else []
    seen_paths: set[str] = set()
    for record in files:
        path = str(record.get("path") or record.get("name") or "")
        size = record.get("size")
        if isinstance(size, int) and size < 0:
            add("FS001", "error", path, "negative file size")
        if path in seen_paths:
            add("FS002", "warning", path, "duplicate normalized path in one report")
        seen_paths.add(path)
        extents = record.get("extents")
        if isinstance(extents, Sequence):
            previous_end = -1
            for item in extents:
                if isinstance(item, Mapping):
                    start = item.get("offset", item.get("start_byte"))
                    length = item.get("length", item.get("size"))
                    if isinstance(start, int) and isinstance(length, int):
                        if start < previous_end:
                            add("FS003", "error", path, "overlapping or unsorted extents")
                        previous_end = start + length

    partitions = _partition_list(report) if "partitions" in report else []
    ordered = sorted((p for p in partitions if isinstance(p.get("start_byte"), int)
                      and isinstance(p.get("size_bytes"), int)),
                     key=lambda p: p["start_byte"])
    for index, partition in enumerate(ordered):
        if partition["size_bytes"] < 0:
            add("FS004", "error", str(partition.get("name") or partition.get("index")),
                "negative partition size")
        for other in ordered[index + 1 :]:
            if other["start_byte"] < partition["start_byte"] + partition["size_bytes"]:
                add("FS005", "error",
                    f"{partition.get('name')} / {other.get('name')}",
                    "partitions overlap")

    allocation = report.get("allocation_map")
    if isinstance(allocation, Mapping):
        states = allocation.get("states") or []
        cluster_size = allocation.get("cluster_size")
        if not isinstance(cluster_size, int) or cluster_size <= 0:
            add("FS006", "error", "allocation_map", "invalid cluster size")
        if any(state not in {"free", "allocated", "bad", "reserved", "invalid", "unreadable"}
               for state in states):
            add("FS007", "error", "allocation_map", "unknown cluster state")
        if allocation.get("orphan_clusters"):
            add("FS008", "warning", "allocation_map",
                f"{len(allocation['orphan_clusters'])} allocated cluster(s) without an owner")
        if allocation.get("loop_clusters"):
            add("FS009", "error", "allocation_map",
                f"chain loop at cluster(s) {allocation['loop_clusters'][:8]}")
        for owner, path in (allocation.get("owners") or {}).items():
            try:
                cluster = int(owner)
            except (TypeError, ValueError):
                add("FS010", "error", str(owner), "non-numeric cluster owner key")
                continue
            if cluster < 2:
                add("FS010", "error", str(owner), "reserved cluster assigned to a file")

    for snapshot in (_normalized_records(report, key="snapshots")
                     if "snapshots" in report else []):
        if not str(snapshot.get("name") or "").strip():
            add("FS011", "error", "snapshot", "empty snapshot name")

    for subvolume in (_normalized_records(report, key="subvolumes")
                      if "subvolumes" in report else []):
        if subvolume.get("generation") == 0:
            add("FS012", "warning", str(subvolume.get("name")), "zero generation")

    if isinstance(report.get("container"), Mapping):
        container = report["container"]
        if not container.get("block_size") or not container.get("block_count"):
            add("FS013", "error", "apfs-container", "missing block geometry")
    return {"findings": findings, "count": len(findings),
            "rules_checked": ["FS001", "FS002", "FS003", "FS004", "FS005", "FS006",
                              "FS007", "FS008", "FS009", "FS010", "FS011", "FS012",
                              "FS013"],
            "by_severity": {level: sum(1 for f in findings if f["severity"] == level)
                            for level in ("error", "warning")}}


def export_inventory_jsonl(inventory: Any) -> str:
    """Export volumes, partitions, files and snapshots as JSON Lines (G-0098)."""
    records: list[dict[str, Any]] = []
    if isinstance(inventory, Mapping):
        for key in ("volumes", "partitions", "files", "snapshots", "subvolumes"):
            items = inventory.get(key)
            if isinstance(items, Sequence):
                for item in items:
                    if isinstance(item, Mapping):
                        row = dict(item)
                        row["record_type"] = key
                        records.append(row)
        if not records:
            row = dict(inventory)
            row["record_type"] = "inventory"
            records.append(row)
    elif isinstance(inventory, Sequence) and not isinstance(inventory, (str, bytes)):
        for item in inventory:
            if isinstance(item, Mapping):
                row = dict(item)
                row.setdefault("record_type", "record")
                records.append(row)
    else:
        raise TypeError("inventory must be a mapping or a sequence of mappings")
    return "".join(json.dumps(row, ensure_ascii=False, sort_keys=True,
                              default=str) + "\n" for row in records)


def parser_catalog() -> list[dict[str, Any]]:
    """Catalog available readers by filesystem and supported version (G-0099)."""
    return [
        {"filesystem": "fat12", "versions": "Microsoft FAT12", "function": "parse_fat",
         "capabilities": ["bpb", "directories", "vfat-names", "cluster-map"],
         "limitations": ["first FAT only", "no journal", "no write support"]},
        {"filesystem": "fat16", "versions": "Microsoft FAT16", "function": "parse_fat",
         "capabilities": ["bpb", "directories", "vfat-names", "cluster-map"],
         "limitations": ["first FAT only", "EBR logical drives out of scope"]},
        {"filesystem": "fat32", "versions": "Microsoft FAT32", "function": "parse_fat",
         "capabilities": ["bpb", "root-cluster", "directories", "cluster-map"],
         "limitations": ["FSInfo not verified", "no mirror-FAT comparison"]},
        {"filesystem": "exfat", "versions": "exFAT 1.00", "function": "parse_exfat",
         "capabilities": ["boot-parameters", "directory-entries", "allocation-bitmap"],
         "limitations": ["boot checksum not verified", "TexFAT not supported"]},
        {"filesystem": "cluster-map", "versions": "FAT/exFAT allocation maps",
         "function": "render_cluster_map",
         "capabilities": ["plain-text viewer", "state counts"],
         "limitations": ["no UI dependency", "no filesystem writes"]},
        {"filesystem": "hfs+", "versions": "HFS+ (H+/HX)", "function": "parse_hfs_catalog",
         "capabilities": ["volume-header", "catalog-records", "thread-paths"],
         "limitations": ["first catalog extent only", "no journal replay"]},
        {"filesystem": "apfs", "versions": "APFS NXSB/APSB", "function": "parse_apfs_container",
         "capabilities": ["container-fields", "volume-fields", "fusion-evidence"],
         "limitations": ["checksums not verified", "built-in reader instead of external library"]},
        {"filesystem": "apfs-snapshots", "versions": "j_snap_metadata_val_t",
         "function": "list_apfs_snapshots",
         "capabilities": ["snapshot-names", "timestamps", "flags"],
         "limitations": ["bounded scan; no object-map traversal"]},
        {"filesystem": "apfs-snapshot-diff", "versions": "APFS snapshot states",
         "function": "compare_apfs_snapshots",
         "capabilities": ["snapshot-deltas", "file-deltas"],
         "limitations": ["metadata-level comparison only", "no object-map traversal"]},
        {"filesystem": "ufs", "versions": "UFS1/UFS2 (six documented magics)",
         "function": "parse_ufs_superblock",
         "capabilities": ["superblock-fields", "endianness"],
         "limitations": ["no cylinder-group or inode walk"]},
        {"filesystem": "zfs", "versions": "vdev label magic 0x00bab10c",
         "function": "parse_zfs_label",
         "capabilities": ["label-copies", "txg", "vdev-guid"],
         "limitations": ["no nvlist parser", "pool import out of scope"]},
        {"filesystem": "btrfs", "versions": "Btrfs superblock _BHRfS_M",
         "function": "parse_btrfs_superblock",
         "capabilities": ["superblock-fields", "root-items"],
         "limitations": ["bounded ROOT_ITEM scan", "no full B-tree walk"]},
        {"filesystem": "btrfs-subvolumes", "versions": "Btrfs ROOT_ITEM",
         "function": "list_btrfs_subvolumes",
         "capabilities": ["subvolumes", "snapshot-flags"],
         "limitations": ["bounded ROOT_ITEM scan", "no full B-tree walk"]},
        {"filesystem": "btrfs-tree-diff", "versions": "Btrfs ROOT_ITEM sets",
         "function": "compare_btrfs_trees",
         "capabilities": ["generation-deltas", "flag-deltas"],
         "limitations": ["metadata-level comparison only"]},
        {"filesystem": "iso9660", "versions": "ISO 9660 + Joliet",
         "function": "parse_iso9660",
         "capabilities": ["volume-descriptors", "joliet-names", "directory-records"],
         "limitations": ["no Rock Ridge interpretations", "bounded directory traversal"]},
        {"filesystem": "el-torito", "versions": "El Torito boot catalog",
         "function": "parse_el_torito",
         "capabilities": ["boot-record", "validation-entry", "default-entry"],
         "limitations": ["boot image is never loaded or executed"]},
        {"filesystem": "udf", "versions": "UDF AVDP/PD/LVD/FSD", "function": "parse_udf",
         "capabilities": ["anchor", "partition-descriptors", "logical-volume"],
         "limitations": ["no file identifier descriptor walk"]},
        {"filesystem": "signatures", "versions": "public filesystem signatures",
         "function": "detect_filesystem",
         "capabilities": ["signature-detection", "offset-reporting"],
         "limitations": ["signatures only", "no device access"]},
    ] + [
        {"filesystem": name, "versions": "metadata-level operation",
         "function": function, "capabilities": capabilities,
         "limitations": ["no device access", "no content execution"]}
        for name, function, capabilities in (
            ("fusion-drive", "detect_fusion_drive", ["evidence correlation"]),
            ("zfs-metadata", "import_zfs_metadata", ["safe name validation"]),
            ("sd-card", "analyze_sd_card", ["multi-partition classification"]),
            ("gpt-guid-roles", "classify_android_partitions", ["Android-IA GUID table"]),
            ("gpt-guid-roles", "classify_recovery_partitions", ["recovery GUID/name table"]),
            ("space", "partition_space_view", ["allocated/free/uninterpreted"]),
            ("extents", "fragmentation_map", ["per-file runs and gaps"]),
            ("paths", "find_duplicate_names", ["distinct-directory grouping"]),
            ("trees", "compare_directory_trees", ["added/removed/common"]),
            ("flags", "compare_file_flags", ["permission/flag deltas"]),
            ("consistency", "check_metadata_consistency", ["FS001-FS013 rules"]),
            ("jsonl", "export_inventory_jsonl", ["deterministic JSON Lines"]),
        )
    ]


# ---------------------------------------------------------------------------
# G-0100: public, deterministic small fixtures
# ---------------------------------------------------------------------------

def _put(image: bytearray, offset: int, payload: bytes) -> None:
    if offset < 0 or offset + len(payload) > len(image):
        raise ValueError("fixture patch outside image bounds")
    image[offset : offset + len(payload)] = payload


def _guid_bytes(value: str) -> bytes:
    raw = bytes.fromhex(value.replace("-", ""))
    return raw[0:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:]


def _fixture_fat12() -> bytes:
    image = bytearray(64 * 512)
    boot = bytearray(512)
    struct.pack_into("<H", boot, 11, 512)
    boot[13] = 1
    struct.pack_into("<H", boot, 14, 1)
    boot[16] = 2
    struct.pack_into("<H", boot, 17, 16)
    struct.pack_into("<H", boot, 19, 64)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, 1)
    boot[54:62] = b"FAT12   "
    struct.pack_into("<H", boot, 510, 0xAA55)
    _put(image, 0, boot)
    fat = bytearray(512)

    def set_fat12(cluster: int, value: int) -> None:
        offset = cluster + cluster // 2
        if cluster % 2 == 0:
            fat[offset] = value & 0xFF
            fat[offset + 1] = (fat[offset + 1] & 0xF0) | ((value >> 8) & 0x0F)
        else:
            fat[offset] = (fat[offset] & 0x0F) | ((value & 0x0F) << 4)
            fat[offset + 1] = (value >> 4) & 0xFF

    for cluster, value in enumerate((0x0FF8, 0x0FFF, 0x0FFF, 0x0FFF, 0x0FFF)):
        set_fat12(cluster, value)
    _put(image, 512, fat)
    _put(image, 1024, fat)
    root = bytearray(512)
    long_entry = bytearray(32)
    text = "Hi.txt"
    pieces = (text[:5], text[5:11], text[11:13])
    long_entry[0] = 1
    long_entry[1:11] = pieces[0].encode("utf-16-le")
    long_entry[11] = 0x0F
    long_entry[13] = 0x42
    long_entry[14:26] = pieces[1].encode("utf-16-le")
    long_entry[28:32] = pieces[2].encode("utf-16-le")
    _put(root, 0, long_entry)
    short_entry = bytearray(32)
    short_entry[0:11] = b"HELLO~1 TXT"
    struct.pack_into("<H", short_entry, 26, 2)
    struct.pack_into("<I", short_entry, 28, 15)
    _put(root, 32, short_entry)
    directory = bytearray(32)
    directory[0:11] = b"DOCS       "
    directory[11] = 0x10
    struct.pack_into("<H", directory, 26, 4)
    _put(root, 64, directory)
    _put(image, 1536, root)
    return bytes(image)


def _fixture_fat32() -> bytes:
    image = bytearray(128 * 512)
    boot = bytearray(512)
    struct.pack_into("<H", boot, 11, 512)
    boot[13] = 1
    struct.pack_into("<H", boot, 14, 6)
    boot[16] = 2
    boot[21] = 0xF8
    struct.pack_into("<I", boot, 32, 128)
    struct.pack_into("<I", boot, 36, 3)
    struct.pack_into("<I", boot, 44, 2)
    boot[82:90] = b"FAT32   "
    struct.pack_into("<H", boot, 510, 0xAA55)
    _put(image, 0, boot)
    fat = bytearray(3 * 512)
    struct.pack_into("<I", fat, 0, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 8, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 12, 0x0FFFFFFF)
    _put(image, 6 * 512, fat)
    _put(image, 9 * 512, fat)
    root = bytearray(512)
    root[0:11] = b"A.TXT      "
    struct.pack_into("<H", root, 20, 0)
    struct.pack_into("<H", root, 26, 3)
    struct.pack_into("<I", root, 28, 7)
    _put(image, 12 * 512, root)
    return bytes(image)


def _fixture_exfat() -> bytes:
    image = bytearray(128 * 512)
    boot = bytearray(512)
    boot[0] = 0xEB
    boot[3:11] = b"EXFAT   "
    struct.pack_into("<Q", boot, 24, 0)
    struct.pack_into("<Q", boot, 32, 128 * 512)
    struct.pack_into("<I", boot, 40, 8)
    struct.pack_into("<I", boot, 44, 1)
    struct.pack_into("<I", boot, 48, 12)
    struct.pack_into("<I", boot, 52, 64)
    struct.pack_into("<I", boot, 56, 4)
    boot[71] = 9
    boot[72] = 0
    boot[73] = 1
    struct.pack_into("<H", boot, 510, 0xAA55)
    _put(image, 0, boot)
    fat = bytearray(512)
    for cluster in (4, 5, 6):
        struct.pack_into("<I", fat, cluster * 4, 0xFFFFFFFF)
    _put(image, 8 * 512, fat)
    root = bytearray(512)
    bitmap = bytearray(32)
    bitmap[0] = 0x81
    struct.pack_into("<I", bitmap, 20, 6)
    _put(root, 0, bitmap)
    file_entry = bytearray(32)
    file_entry[0] = 0x85
    struct.pack_into("<I", file_entry, 20, 5)
    struct.pack_into("<Q", file_entry, 24, 9)
    _put(root, 32, file_entry)
    name_entry = bytearray(32)
    name_entry[0] = 0xC0
    name_entry[1:19] = "NOTE.TXT".encode("utf-16-le")
    _put(root, 64, name_entry)
    _put(image, 14 * 512, root)
    bitmap_data = bytearray(512)
    bitmap_data[0] = 0x18
    _put(image, 16 * 512, bitmap_data)
    return bytes(image)


def _hfs_record(parent: int, name: str, payload: bytes) -> bytes:
    encoded = name.encode("utf-16-be")
    key = struct.pack(">IH", parent, len(encoded) // 2) + encoded
    return struct.pack(">H", len(key)) + key + payload


def _fixture_hfs() -> bytes:
    image = bytearray(128 * 512)
    volume = bytearray(512)
    volume[0:2] = b"H+"
    struct.pack_into(">H", volume, 2, 4)
    struct.pack_into(">I", volume, 40, 512)
    struct.pack_into(">I", volume, 44, 128)
    struct.pack_into(">I", volume, 48, 100)
    fork = 288
    struct.pack_into(">Q", volume, fork, 2048)
    struct.pack_into(">I", volume, fork + 8, 512)
    struct.pack_into(">I", volume, fork + 12, 4)
    struct.pack_into(">II", volume, fork + 16, 8, 4)
    _put(image, 1024, volume)
    header_node = bytearray(512)
    struct.pack_into(">BBH", header_node, 8, 0, 1, 1)
    struct.pack_into(">H", header_node, 14, 1)              # depth
    struct.pack_into(">I", header_node, 16, 1)              # root
    struct.pack_into(">III", header_node, 18, 1, 1, 1)      # leaf count/head/tail
    struct.pack_into(">H", header_node, 32, 512)            # node size
    struct.pack_into(">I", header_node, 36, 2)              # total nodes
    _put(image, 8 * 512, header_node)
    folder = bytearray(80)
    struct.pack_into(">H", folder, 0, 0x0101)
    struct.pack_into(">I", folder, 28, 0o755)
    struct.pack_into(">I", folder, 72, 16)
    file_record = bytearray(88)
    struct.pack_into(">H", file_record, 0, 0x0201)
    struct.pack_into(">I", file_record, 28, 0o644)
    struct.pack_into(">I", file_record, 72, 17)
    struct.pack_into(">Q", file_record, 76, 9)
    thread_folder = bytearray(8)
    struct.pack_into(">HI", thread_folder, 0, 0x0102, 2)
    thread_file = bytearray(8)
    struct.pack_into(">HI", thread_file, 0, 0x0202, 16)
    records = [
        _hfs_record(2, "Docs", bytes(folder)),
        _hfs_record(16, "Docs", bytes(thread_folder)),
        _hfs_record(16, "note.txt", bytes(file_record)),
        _hfs_record(17, "note.txt", bytes(thread_file)),
    ]
    leaf = bytearray(512)
    struct.pack_into(">BBH", leaf, 8, 0xFF, 1, len(records))
    cursor = 14
    for index, record in enumerate(records):
        struct.pack_into(">H", leaf, 512 - 2 * (index + 1), cursor)
        _put(leaf, cursor, record)
        cursor += len(record)
    _put(image, 9 * 512, leaf)
    return bytes(image)


def _apfs_snapshot_record(snapshot_id: int, name: str, creation_ns: int) -> bytes:
    encoded = name.encode("utf-8") + b"\x00"
    key = struct.pack("<II", snapshot_id, (1 << 28) | ((snapshot_id >> 32) & 0x0FFFFFFF))
    value = bytearray(48 + len(encoded))
    struct.pack_into("<Q", value, 0, 16)
    struct.pack_into("<Q", value, 8, 8)
    struct.pack_into("<Q", value, 16, creation_ns)
    struct.pack_into("<Q", value, 24, creation_ns + 10**9)
    struct.pack_into("<I", value, 40, 1)              # jsmv_flags
    struct.pack_into("<I", value, 44, len(encoded))   # jsmv_name_len
    _put(value, 48, encoded)
    return key + bytes(value)


def _fixture_apfs() -> bytes:
    image = bytearray(64 * 4096)
    nxsb = bytearray(4096)
    nxsb[0:4] = b"NXSB"
    struct.pack_into("<I", nxsb, 4, 4096)
    struct.pack_into("<Q", nxsb, 8, 64)
    struct.pack_into("<Q", nxsb, 16, 0x10)
    struct.pack_into("<I", nxsb, 148, 4)     # max_filesystems
    _put(image, 32, nxsb)
    apsb = bytearray(4096)
    apsb[0:4] = b"APSB"
    struct.pack_into("<I", apsb, 4, 1)
    struct.pack_into("<Q", apsb, 120, 16)
    struct.pack_into("<Q", apsb, 184, 2)
    struct.pack_into("<Q", apsb, 192, 100)
    _put(apsb, 708, "Data".encode("utf-8"))
    _put(image, 8 * 4096 + 32, apsb)
    first = _apfs_snapshot_record(100, "before", 1_600_000_000_000_000_000)
    second = _apfs_snapshot_record(101, "after", 1_600_000_100_000_000_000)
    _put(image, 16 * 4096, first + second)
    return bytes(image)


def _fixture_ufs() -> bytes:
    image = bytearray(1024 * 1024)
    block = bytearray(4096)
    struct.pack_into(">I", block, 0, 0x00011954)
    struct.pack_into(">I", block, 32, 1_600_000_000)
    struct.pack_into(">I", block, 36, 1024)
    struct.pack_into(">I", block, 40, 900)
    struct.pack_into(">I", block, 44, 2)
    struct.pack_into(">I", block, 48, 4096)
    struct.pack_into(">I", block, 52, 512)
    struct.pack_into(">I", block, 56, 8)
    _put(image, 8192, block)
    return bytes(image)


def _fixture_zfs() -> bytes:
    image = bytearray(256 * 1024 + 4096)
    for position in (0, 512, 256 * 1024, 256 * 1024 + 512):
        label = bytearray(128)
        struct.pack_into(">I", label, 0, 0x00BAB10C)
        struct.pack_into(">Q", label, 4, 42)
        struct.pack_into(">Q", label, 12, 123456789)
        _put(label, 24, b"name")
        _put(label, 28, b"tank\x00")
        _put(image, position, label)
    return bytes(image)


def _fixture_btrfs() -> bytes:
    image = bytearray(512 * 1024)
    superblock = bytearray(256)
    superblock[0x40:0x48] = b"_BHRfS_M"
    struct.pack_into("<Q", superblock, 48, 0x10000)
    struct.pack_into("<Q", superblock, 72, 10)
    struct.pack_into("<Q", superblock, 80, 0x20000)
    struct.pack_into("<Q", superblock, 128, 512 * 1024)
    struct.pack_into("<Q", superblock, 136, 8192)
    struct.pack_into("<Q", superblock, 152, 1)
    _put(superblock, 0x8B, b"testfs")
    _put(image, 0x10000, superblock)
    for index, name in enumerate(("sub1", "snap1")):
        item = bytearray(256)
        objectid = 256 + index
        struct.pack_into("<Q", item, 0, objectid)
        item[8] = 0x84
        struct.pack_into("<Q", item, 9, 10 + index)
        struct.pack_into("<Q", item, 17 + 0x28, 10 + index)
        struct.pack_into("<Q", item, 17 + 0x48, 1 if index else 0)
        if index:
            _put(item, 17 + 0x68, bytes.fromhex("11" * 16))
        _put(item, 17 + 0xB0, name.encode("utf-8"))
        _put(image, 0x20000 + index * 256, item)
    return bytes(image)


def _iso_directory_record(name: bytes, lba: int, size: int, *, is_dir: bool) -> bytes:
    record = bytearray(34 + len(name))
    record[0] = len(record)
    struct.pack_into("<I", record, 2, lba)
    struct.pack_into("<I", record, 10, size)
    record[25] = 0x02 if is_dir else 0
    record[32] = len(name)
    _put(record, 33, name)
    return bytes(record)


def _fixture_iso() -> bytes:
    image = bytearray(64 * 2048)
    pvd = bytearray(2048)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    _put(pvd, 8, b"W3-02B".ljust(32))
    _put(pvd, 40, b"TESTVOL".ljust(32))
    struct.pack_into("<I", pvd, 80, 64)
    struct.pack_into("<H", pvd, 128, 2048)
    _put(pvd, 156, _iso_directory_record(b"\x00", 20, 2048, is_dir=True))
    _put(image, 16 * 2048, pvd)
    svd = bytearray(2048)
    svd[0] = 2
    svd[1:6] = b"CD001"
    svd[6] = 1
    _put(svd, 88, b"%/E")
    _put(svd, 40, "JOLIETVOL".encode("utf-16-be").ljust(32, b"\x00"))
    _put(svd, 156, _iso_directory_record(b"\x00", 21, 2048, is_dir=True))
    _put(image, 17 * 2048, svd)
    boot = bytearray(2048)
    boot[0] = 0
    boot[1:6] = b"CD001"
    boot[6] = 1
    _put(boot, 7, b"EL TORITO SPECIFICATION".ljust(32, b"\x00"))
    struct.pack_into("<I", boot, 71, 22)
    _put(image, 18 * 2048, boot)
    image[19 * 2048] = 255
    root = bytearray(2048)
    _put(root, 0, _iso_directory_record(b"\x00", 20, 2048, is_dir=True))
    _put(root, 35, _iso_directory_record(b"\x01", 20, 2048, is_dir=True))
    _put(root, 70, _iso_directory_record(b"README.TXT;1", 23, 12, is_dir=False))
    _put(image, 20 * 2048, root)
    jroot = bytearray(2048)
    _put(jroot, 0, _iso_directory_record("JOLIET.TXT".encode("utf-16-be"), 24, 5,
                                         is_dir=False))
    _put(image, 21 * 2048, jroot)
    catalog = bytearray(2048)
    catalog[0] = 1
    catalog[1] = 0
    _put(catalog, 2, b"W3-02B".ljust(24, b"\x00"))
    struct.pack_into("<H", catalog, 28, 0)
    catalog[30:32] = b"\x55\xaa"
    catalog[32] = 0x88
    catalog[33] = 2
    struct.pack_into("<H", catalog, 34, 0x07C0)
    struct.pack_into("<H", catalog, 38, 1)
    struct.pack_into("<I", catalog, 40, 25)
    _put(image, 22 * 2048, catalog)
    return bytes(image)


def _fixture_udf() -> bytes:
    image = bytearray(600 * 2048)
    avdp = bytearray(2048)
    struct.pack_into("<H", avdp, 0, 8)
    avdp[6] = 2
    struct.pack_into("<I", avdp, 16, 300)
    struct.pack_into("<I", avdp, 20, 64)
    _put(image, 256 * 2048, avdp)
    partition = bytearray(2048)
    struct.pack_into("<H", partition, 0, 5)
    partition[6] = 2
    struct.pack_into("<I", partition, 20, 0)
    _put(partition, 24, b"UDF".ljust(16, b"\x00"))
    _put(partition, 40, b"UDF".ljust(16, b"\x00"))
    struct.pack_into("<I", partition, 48, 400)
    struct.pack_into("<I", partition, 52, 128)
    _put(image, 300 * 2048, partition)
    logical = bytearray(2048)
    struct.pack_into("<H", logical, 0, 6)
    logical[6] = 2
    _put(logical, 16, b"TESTVOL")
    struct.pack_into("<I", logical, 80, 2048)
    _put(image, 301 * 2048, logical)
    image[302 * 2048 : 302 * 2048 + 2] = struct.pack("<H", 4)
    return bytes(image)


def _fixture_gpt_android() -> bytes:
    import zlib

    block = 512
    image = bytearray(96 * block)
    protective = bytearray(block)
    protective[450] = 0xEE
    struct.pack_into("<II", protective, 454, 1, 95)
    struct.pack_into("<H", protective, 510, 0xAA55)
    _put(image, 0, protective)
    entries = bytearray(128 * 128)
    for index, guid in enumerate(("49A4D17F-93A3-45C1-A0DE-F50B2EBE2599",
                                  "4177C722-9E92-4AAB-8644-43502BFD5506")):
        entry = bytearray(128)
        entry[0:16] = _guid_bytes(guid)
        struct.pack_into("<QQ", entry, 32, 34 + index * 16, 49 + index * 16)
        entry[56:74] = ("boot" if index == 0 else "recovery").encode("utf-16-le")
        _put(entries, index * 128, entry)
    array_crc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF
    _put(image, 2 * block, entries)
    header = bytearray(92)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<QQQQ", header, 24, 1, 95, 34, 94)
    header[56:72] = _guid_bytes("12345678-1234-5678-9ABC-DEF012345678")
    struct.pack_into("<Q", header, 72, 2)
    struct.pack_into("<II", header, 80, 128, 128)
    struct.pack_into("<I", header, 88, array_crc)
    struct.pack_into("<I", header, 16, zlib.crc32(bytes(header)) & 0xFFFFFFFF)
    _put(image, block, header)
    secondary = bytearray(header)
    struct.pack_into("<QQ", secondary, 24, 95, 1)
    struct.pack_into("<Q", secondary, 72, 63)
    struct.pack_into("<I", secondary, 16, 0)
    struct.pack_into("<I", secondary, 16, zlib.crc32(bytes(secondary)) & 0xFFFFFFFF)
    _put(image, 95 * block, secondary)
    _put(image, 63 * block, entries)
    return bytes(image)


_FIXTURE_BUILDERS = {
    "fat12.img": _fixture_fat12,
    "fat32.img": _fixture_fat32,
    "exfat.img": _fixture_exfat,
    "hfsplus.img": _fixture_hfs,
    "apfs.img": _fixture_apfs,
    "ufs.img": _fixture_ufs,
    "zfs.img": _fixture_zfs,
    "btrfs.img": _fixture_btrfs,
    "iso9660.img": _fixture_iso,
    "udf.img": _fixture_udf,
    "gpt_android.img": _fixture_gpt_android,
}


def fixture_catalog() -> list[dict[str, Any]]:
    """List the public synthetic images and the parser each one exercises."""
    return [
        {"name": name, "size_bytes": len(builder()), "generated_by": "make_fixture",
         "source": "synthetic, deterministic, no acquisition data"}
        for name, builder in sorted(_FIXTURE_BUILDERS.items())
    ]


def make_fixture(name: str) -> bytes:
    """Return a deterministic small image entirely built in memory (G-0100)."""
    if not isinstance(name, str) or name not in _FIXTURE_BUILDERS:
        raise ValueError(f"unknown fixture: {name!r}")
    return _FIXTURE_BUILDERS[name]()


def write_fixtures(directory: Any, *, overwrite: bool = False) -> list[str]:
    """Copy the public fixtures into a caller-chosen directory (G-0100).

    This is the only function that touches the filesystem; it never writes to
    an image under analysis and refuses to overwrite by default.
    """
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name, builder in sorted(_FIXTURE_BUILDERS.items()):
        path = target / name
        if path.exists() and not overwrite:
            raise FileExistsError(f"refusing to overwrite {path}")
        path.write_bytes(builder())
        written.append(str(path))
    return written


__all__ = [
    "ANDROID_PARTITION_GUIDS", "RECOVERY_PARTITION_GUIDS",
    "parse_fat", "parse_exfat", "render_cluster_map", "parse_hfs_catalog",
    "parse_apfs_container", "list_apfs_snapshots", "compare_apfs_snapshots",
    "detect_fusion_drive", "parse_ufs_superblock", "parse_zfs_label",
    "import_zfs_metadata", "parse_btrfs_superblock", "list_btrfs_subvolumes",
    "compare_btrfs_trees", "parse_iso9660", "parse_el_torito", "parse_udf",
    "detect_filesystem", "analyze_sd_card", "classify_android_partitions",
    "classify_recovery_partitions", "partition_space_view", "fragmentation_map",
    "find_duplicate_names", "compare_directory_trees", "compare_file_flags",
    "check_metadata_consistency", "export_inventory_jsonl", "parser_catalog",
    "fixture_catalog", "make_fixture", "write_fixtures",
]
