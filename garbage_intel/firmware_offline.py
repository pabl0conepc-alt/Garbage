"""Offline firmware partitions and strings from an image the analyst supplies.

The image is scanned for container and filesystem signatures (U-Boot
uImage, Broadcom TRX, SquashFS, CramFS, JFFS2, UBI, UBIFS, flattened device
tree, ext2/3/4, Android boot, ELF, gzip, xz, zstd, bzip2). A signature
whose header declares its size (uImage, TRX, SquashFS, CramFS, FDT, Android
boot) becomes a partition with that extent, and any signature found inside
the extent is listed as ``nested`` instead of splitting it. Regions between
partitions are ``padding`` (one repeated byte) or ``unknown``.

The uImage header and data CRC32 and the TRX CRC32 are recomputed, so a
modified image is detected without trusting the vendor tooling.

Printable strings (ASCII and UTF-16LE, at least six characters) are
extracted with their offset and partition and put in one category:
``private-key-marker``, ``credential-marker``, ``url``, ``ipv4``,
``version``, ``path`` or ``text``. E-mail addresses are dropped and only
counted. The value after ``password=`` (or ``token:``, ``secret=`` ...) is
masked as ``****``: the finding stays, the secret does not.

Nothing is decompressed, mounted, emulated or executed. Standard library
only, no network, no subprocess.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from .offline_common import FORMATS, OfflineError, export_table, stable_id, verify_digests

MAX_IMAGE_BYTES = 64 * 1024 * 1024
MAX_SIGNATURES = 10_000
MAX_STRINGS = 200_000
MAX_STRING_CHARS = 512
MIN_STRING = 6
ENTROPY_SAMPLE = 4 * 1024 * 1024
HIGH_ENTROPY = 7.2

REASON_CODES = (
    "EMPTY", "TOO_LARGE", "TRUNCATED", "SIGNATURE_LIMIT", "STRING_LIMIT",
    "UIMAGE_HEADER_CRC_MISMATCH", "UIMAGE_DATA_CRC_MISMATCH", "TRX_CRC_MISMATCH",
    "SQUASHFS_BLOCK_SIZE_INVALID", "CRAMFS_SIGNATURE_MISSING", "CREDENTIAL_MARKER",
    "PRIVATE_KEY_MARKER", "HIGH_ENTROPY", "DIGEST_MISMATCH", "INVALID_FORMAT", "INVALID_SECTION",
)

_UIMAGE_TYPES = {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware", 6: "script",
                 7: "filesystem", 8: "flat-device-tree"}
_UIMAGE_COMP = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}
_SQUASH_COMP = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
_ROLES = {
    "squashfs": "filesystem", "cramfs": "filesystem", "jffs2": "filesystem", "ubifs": "filesystem",
    "ext": "filesystem", "ubi": "flash-volume", "fdt": "device-tree", "trx": "container",
    "android-boot": "boot-image", "elf": "executable", "gzip": "compressed-blob", "xz": "compressed-blob",
    "zstd": "compressed-blob", "bzip2": "compressed-blob", "padding": "padding",
}

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_URL = re.compile(r"\b(?:https?|ftp|tftp)://\S+", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_VERSION = re.compile(r"\bv?\d+\.\d+(?:\.\d+)*")
_PATH = re.compile(r"^/(?:[\w.+-]+/)*[\w.+-]+$")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_CREDENTIAL = re.compile(r"(?i)\b([\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api_?key)[\w.-]*)\s*([=:])\s*\S")
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STRING)
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING)


class FirmwareError(OfflineError):
    """Invalid argument or unacceptable firmware image."""


def _issue(code: str, where: str, detail: str = "") -> dict:
    return {"code": code, "where": where, "detail": detail[:300]}


def coerce_image(source: Any) -> bytes:
    """Image bytes from bytes-like input or a ``pathlib.Path``; text is refused."""
    if isinstance(source, Path):
        with source.open("rb") as handle:
            source = handle.read(MAX_IMAGE_BYTES + 1)
    if not isinstance(source, (bytes, bytearray, memoryview)):
        raise TypeError("image must be bytes or a pathlib.Path")
    data = bytes(source)
    if not data:
        raise FirmwareError("EMPTY")
    if len(data) > MAX_IMAGE_BYTES:
        raise FirmwareError("TOO_LARGE")
    return data


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (first 4 MiB of large regions)."""
    sample = data[:ENTROPY_SAMPLE]
    if not sample:
        return 0.0
    total = len(sample)
    return round(-sum(c / total * math.log2(c / total) for c in Counter(sample).values()), 3)


# ---------------------------------------------------------------------------
# Signature probes: each returns None (not a real header) or a dict with an
# optional declared ``extent`` and ``header`` fields.


def _probe_uimage(data: bytes, off: int) -> dict | None:
    if off + 64 > len(data):
        return {"extent": 64, "header": {}, "checks": []}
    (_, hcrc, _, size, load, entry, dcrc, os_id, arch, itype, comp, name) = struct.unpack_from(
        ">IIIIIIIBBBB32s", data, off)
    header = bytearray(data[off:off + 64])
    header[4:8] = b"\x00\x00\x00\x00"
    payload = data[off + 64:off + 64 + size]
    checks = [
        ("uimage-data-crc32", "UIMAGE_DATA_CRC_MISMATCH",
         None if len(payload) < size else (zlib.crc32(payload) & 0xFFFFFFFF) == dcrc),
        ("uimage-header-crc32", "UIMAGE_HEADER_CRC_MISMATCH", (zlib.crc32(bytes(header)) & 0xFFFFFFFF) == hcrc),
    ]
    return {"extent": 64 + size, "checks": checks, "header": {
        "name": name.split(b"\x00", 1)[0].decode("ascii", "replace"),
        "image_type": _UIMAGE_TYPES.get(itype, f"type-{itype}"),
        "compression": _UIMAGE_COMP.get(comp, f"comp-{comp}"),
        "load_address": f"0x{load:08x}", "entry_point": f"0x{entry:08x}", "os": os_id, "arch": arch,
        "data_size": size}}


def _probe_trx(data: bytes, off: int) -> dict | None:
    if off + 28 > len(data):
        return None
    length, crc, flags, version = struct.unpack_from("<IIHH", data, off + 4)
    if length < 28 or version not in (1, 2):
        return None
    body = data[off + 12:off + length]
    status = None if off + length > len(data) else (zlib.crc32(body) ^ 0xFFFFFFFF) == crc
    offsets = list(struct.unpack_from("<3I", data, off + 16))
    return {"extent": length, "checks": [("trx-crc32", "TRX_CRC_MISMATCH", status)],
            "header": {"version": version, "flags": flags, "partition_offsets": offsets}}


def _probe_squashfs(data: bytes, off: int) -> dict | None:
    if off + 96 > len(data):
        return {"extent": 96, "header": {}, "checks": []}
    fmt = "<" if data[off:off + 4] == b"hsqs" else ">"
    (_, inodes, mtime, block_size, _, comp, block_log, _, _, major, minor) = struct.unpack_from(
        fmt + "5I6H", data, off)
    bytes_used = struct.unpack_from(fmt + "Q", data, off + 40)[0]
    if major not in (2, 3, 4) or bytes_used < 96:
        return None
    issues = [] if block_size == (1 << block_log) else ["SQUASHFS_BLOCK_SIZE_INVALID"]
    return {"extent": bytes_used, "checks": [], "issues": issues, "header": {
        "version": f"{major}.{minor}", "compression": _SQUASH_COMP.get(comp, f"comp-{comp}"),
        "block_size": block_size, "inodes": inodes, "endianness": "little" if fmt == "<" else "big"}}


def _probe_cramfs(data: bytes, off: int) -> dict | None:
    if off + 32 > len(data):
        return None
    size = struct.unpack_from("<I", data, off + 4)[0]
    signed = data[off + 16:off + 32] == b"Compressed ROMFS"
    if not signed:
        return None
    return {"extent": size, "checks": [], "header": {"signature": "Compressed ROMFS"}}


def _probe_fdt(data: bytes, off: int) -> dict | None:
    if off + 40 > len(data):
        return None
    total, _, _, _, version, last = struct.unpack_from(">6I", data, off + 4)[:6]
    if not 1 <= version <= 17 or total < 40:
        return None
    return {"extent": total, "checks": [], "header": {"version": version, "last_compatible": last}}


def _probe_android(data: bytes, off: int) -> dict | None:
    if off + 48 > len(data):
        return None
    kernel, _, ramdisk, _, second, _, _, page = struct.unpack_from("<8I", data, off + 8)
    if page not in (2048, 4096, 8192, 16384):
        return None

    def pages(n: int) -> int:
        return (n + page - 1) // page * page

    return {"extent": page + pages(kernel) + pages(ramdisk) + pages(second), "checks": [],
            "header": {"page_size": page, "kernel_size": kernel, "ramdisk_size": ramdisk}}


def _probe_simple(check: Any) -> Any:
    def probe(data: bytes, off: int) -> dict | None:
        return {"checks": [], "header": {}} if check(data, off) else None
    return probe


_SIGNATURES: tuple[tuple[str, bytes, Any], ...] = (
    ("uimage", b"\x27\x05\x19\x56", _probe_uimage),
    ("trx", b"HDR0", _probe_trx),
    ("squashfs", b"hsqs", _probe_squashfs),
    ("squashfs", b"sqsh", _probe_squashfs),
    ("cramfs", b"\x45\x3d\xcd\x28", _probe_cramfs),
    ("fdt", b"\xd0\x0d\xfe\xed", _probe_fdt),
    ("android-boot", b"ANDROID!", _probe_android),
    ("jffs2", b"\x85\x19", _probe_simple(
        lambda d, o: d[o + 2:o + 4] in (b"\x01\xe0", b"\x02\xe0", b"\x03\x20", b"\x04\x20", b"\x06\x20"))),
    ("ubi", b"UBI#", _probe_simple(lambda d, o: d[o + 4:o + 5] == b"\x01")),
    ("ubifs", b"\x31\x18\x10\x06", _probe_simple(lambda d, o: True)),
    ("elf", b"\x7fELF", _probe_simple(lambda d, o: d[o + 4:o + 5] in (b"\x01", b"\x02")
                                      and d[o + 5:o + 6] in (b"\x01", b"\x02"))),
    ("gzip", b"\x1f\x8b\x08", _probe_simple(lambda d, o: len(d) > o + 3 and d[o + 3] & 0xE0 == 0)),
    ("xz", b"\xfd7zXZ\x00", _probe_simple(lambda d, o: True)),
    ("zstd", b"\x28\xb5\x2f\xfd", _probe_simple(lambda d, o: True)),
    ("bzip2", b"BZh", _probe_simple(lambda d, o: d[o + 3:o + 4] in b"123456789" and len(d) > o + 3
                                    and d[o + 4:o + 10] == b"1AY&SY")),
)


def _scan(data: bytes, issues: list) -> list[dict]:
    hits: list[dict] = []
    for kind, magic, probe in _SIGNATURES:
        start = 0
        while True:
            off = data.find(magic, start)
            if off < 0:
                break
            start = off + 1
            found = probe(data, off)
            if found is None:
                continue
            hits.append({"kind": kind, "offset": off, **found})
            if len(hits) >= MAX_SIGNATURES:
                issues.append(_issue("SIGNATURE_LIMIT", "image", f"stopped at {MAX_SIGNATURES} signatures"))
                return hits
    # ext2/3/4: superblock magic 0xEF53 at byte 1080 of a 512-aligned start.
    for start in range(0, max(0, len(data) - 1082) + 1, 512):
        if data[start + 1080:start + 1082] == b"\x53\xef" and data[start + 1116:start + 1118] in (b"\x00\x00",
                                                                                                 b"\x01\x00"):
            hits.append({"kind": "ext", "offset": start, "checks": [], "header": {}})
    return sorted(hits, key=lambda h: (h["offset"], h["kind"]))


def _filler(data: bytes, start: int, end: int) -> dict:
    region = data[start:end]
    kind = "padding" if region and region.count(region[:1]) == len(region) else "unknown"
    header = {"fill_byte": f"0x{region[0]:02x}"} if kind == "padding" else {}
    return {"kind": kind, "offset": start, "end": end, "header": header, "checks": [], "nested": []}


def _layout(data: bytes, hits: list[dict], issues: list) -> list[dict]:
    parts: list[dict] = []
    cursor = 0
    current: dict | None = None
    for hit in hits:
        if current is not None and hit["offset"] < current["end"]:
            if current.get("declared"):
                current["nested"].append({"kind": hit["kind"], "offset": hit["offset"]})
                continue
            current["end"] = hit["offset"]
        if hit["offset"] > cursor:
            parts.append(_filler(data, cursor, hit["offset"]))
        extent = hit.get("extent")
        end = hit["offset"] + extent if extent else len(data)
        if end > len(data):
            issues.append(_issue("TRUNCATED", f"offset 0x{hit['offset']:x}",
                                 f"{hit['kind']} declares {end - hit['offset']} bytes, image has "
                                 f"{len(data) - hit['offset']}"))
            end = len(data)
        current = {"kind": hit["kind"], "offset": hit["offset"], "end": end, "declared": bool(extent),
                   "header": hit.get("header", {}), "checks": hit.get("checks", []),
                   "issues": hit.get("issues", []), "nested": []}
        parts.append(current)
        cursor = end
    if cursor < len(data):
        parts.append(_filler(data, cursor, len(data)))
    return parts


def _category(text: str) -> tuple[str, str] | None:
    """(category, value to keep), or None when the string must be dropped."""
    if _PRIVATE_KEY.search(text):
        return "private-key-marker", _PRIVATE_KEY.search(text).group(0)
    if _EMAIL.search(text):
        return None
    credential = _CREDENTIAL.search(text)
    if credential:
        return "credential-marker", f"{credential.group(1)}{credential.group(2)}****"
    if _URL.search(text):
        return "url", _URL.search(text).group(0)
    if _IPV4.search(text):
        return "ipv4", text
    if _VERSION.search(text) and re.search(r"[A-Za-z]", text):
        return "version", text
    if _PATH.match(text):
        return "path", text
    return "text", text


def _strings(data: bytes, issues: list, counters: dict) -> list[dict]:
    found = []
    for encoding, pattern, step in (("ascii", _ASCII_RUN, 1), ("utf-16le", _UTF16_RUN, 2)):
        for match in pattern.finditer(data):
            raw, start = match.group(0), match.start()
            if step == 2 and start and 0x20 <= data[start - 1] <= 0x7E:
                # "...55\x00F\x00i\x00": the "5\x00" pair ends the ASCII string
                # before it, so the UTF-16 run starts one pair later.
                raw, start = raw[2:], start + 2
                if len(raw) < 2 * MIN_STRING:
                    continue
            text = raw.decode("ascii") if step == 1 else raw[::2].decode("ascii")
            text = text[:MAX_STRING_CHARS]
            category = _category(text)
            if category is None:
                counters["emails_omitted"] += 1
                continue
            found.append({"offset": start, "encoding": encoding, "category": category[0],
                          "value": category[1]})
            if len(found) >= MAX_STRINGS:
                issues.append(_issue("STRING_LIMIT", "image", f"stopped at {MAX_STRINGS} strings"))
                return sorted(found, key=lambda s: s["offset"])
    return sorted(found, key=lambda s: s["offset"])


def parse_firmware(source: Any) -> dict:
    """Image summary, partitions with headers and checks, and categorised strings."""
    data = coerce_image(source)
    issues: list[dict] = []
    counters = {"emails_omitted": 0}
    parts = _layout(data, _scan(data, issues), issues)
    ordinals: dict[str, int] = {}
    partitions = []
    for index, part in enumerate(parts):
        ordinal = ordinals.get(part["kind"], 0)
        ordinals[part["kind"]] = ordinal + 1
        region = data[part["offset"]:part["end"]]
        checks = []
        for name, code, ok in part["checks"]:
            status = "not-verifiable" if ok is None else "verified" if ok else "mismatch"
            checks.append({"check": name, "status": status})
            if ok is False:
                issues.append(_issue(code, f"offset 0x{part['offset']:x}"))
        for code in part.get("issues", []):
            issues.append(_issue(code, f"offset 0x{part['offset']:x}"))
        partitions.append({
            "index": index, "key": f"{part['kind']}#{ordinal}", "kind": part["kind"],
            "offset": part["offset"], "end": part["end"], "size": part["end"] - part["offset"],
            "sha256": hashlib.sha256(region).hexdigest(), "entropy": entropy(region),
            "header": part["header"], "checks": checks, "nested": part["nested"],
            "provenance": f"offset 0x{part['offset']:x}",
        })
    strings = _strings(data, issues, counters)
    starts = [p["offset"] for p in partitions]
    for item in strings:
        position = 0
        lo, hi = 0, len(starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if starts[mid] <= item["offset"]:
                position, lo = mid, mid + 1
            else:
                hi = mid - 1
        item["partition"] = position
    for part in partitions:
        part["string_categories"] = dict(sorted(Counter(
            s["category"] for s in strings if s["partition"] == part["index"]).items()))
    return {
        "image": {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "entropy": entropy(data)},
        "partitions": partitions,
        "strings": strings,
        "issues": issues,
        "notes": ["offline scan of an analyst-supplied image", "nothing decompressed, mounted or executed",
                  "e-mail addresses omitted, secret values masked"],
        "totals": {"partitions": len(partitions), "strings": len(strings), **counters},
    }


# ---------------------------------------------------------------------------
# Verbs


def inventory_firmware(source: Any) -> dict:
    """Partitions and strings of one image."""
    return parse_firmware(source)


def _parsed(source: Any) -> dict:
    return source if isinstance(source, dict) and "partitions" in source else parse_firmware(source)


def validate_firmware(source: Any) -> dict:
    """Header and CRC checks with stable reason codes."""
    parsed = _parsed(source)
    blocking = {"TRUNCATED", "UIMAGE_HEADER_CRC_MISMATCH", "UIMAGE_DATA_CRC_MISMATCH", "TRX_CRC_MISMATCH",
                "SQUASHFS_BLOCK_SIZE_INVALID"}
    return {"valid": not any(i["code"] in blocking for i in parsed["issues"]), "issues": parsed["issues"],
            "totals": {"partitions": len(parsed["partitions"]), "issues": len(parsed["issues"])},
            "notes": ["structure checks only; filesystem contents are not unpacked"]}


def verify_firmware_integrity(source: Any, declared_digest: Any = None) -> dict:
    """Embedded CRC results plus SHA-256 tamper evidence over the partitions."""
    parsed = _parsed(source)
    items = [{k: p[k] for k in ("key", "kind", "offset", "size", "sha256")} for p in parsed["partitions"]]
    result = verify_digests(items, declared_digest)
    checks = [{"partition": p["index"], **c} for p in parsed["partitions"] for c in p["checks"]]
    if any(c["status"] == "mismatch" for c in checks):
        result["valid"] = False
    result["embedded_checks"] = checks
    result["image_sha256"] = parsed["image"]["sha256"]
    return result


def _role(part: dict) -> str:
    if part["kind"] == "uimage":
        image_type = part["header"].get("image_type", "")
        return {"kernel": "kernel-image", "ramdisk": "ramdisk", "firmware": "firmware-blob",
                "script": "boot-script", "multi": "multi-image", "filesystem": "filesystem",
                "flat-device-tree": "device-tree"}.get(image_type, "uimage")
    if part["kind"] == "unknown":
        return "high-entropy-blob" if part["entropy"] >= HIGH_ENTROPY else "unknown"
    return _ROLES.get(part["kind"], part["kind"])


def classify_firmware(source: Any) -> list[dict]:
    """Role per partition with the reasons, including secret markers found in it."""
    rows = []
    for part in _parsed(source)["partitions"]:
        reasons = ["KIND_" + part["kind"].upper().replace("-", "_")]
        categories = part.get("string_categories", {})
        if categories.get("credential-marker"):
            reasons.append("CREDENTIAL_MARKER")
        if categories.get("private-key-marker"):
            reasons.append("PRIVATE_KEY_MARKER")
        if part["entropy"] >= HIGH_ENTROPY:
            reasons.append("HIGH_ENTROPY")
        if any(c["status"] == "mismatch" for c in part["checks"]):
            reasons.append("CRC_MISMATCH")
        rows.append({"key": part["key"], "kind": part["kind"], "role": _role(part), "reason_codes": reasons,
                     "entropy": part["entropy"], "string_categories": categories})
    return rows


def _strings_by_partition(parsed: dict) -> dict[str, dict[str, set[str]]]:
    keys = {p["index"]: p["key"] for p in parsed["partitions"]}
    out: dict[str, dict[str, set[str]]] = {}
    for item in parsed["strings"]:
        bucket = out.setdefault(keys[item["partition"]], {"versions": set(), "other": set()})
        bucket["versions" if item["category"] == "version" else "other"].add(item["value"])
    return out


def compare_firmware(left: Any, right: Any) -> dict:
    """Partitions matched by kind and order; size, hash, header, string and version changes.

    Offsets move between builds, so partitions are matched by ``kind#n``.
    Padding regions are not compared.
    """
    a_parsed, b_parsed = _parsed(left), _parsed(right)
    a = {p["key"]: p for p in a_parsed["partitions"] if p["kind"] != "padding"}
    b = {p["key"]: p for p in b_parsed["partitions"] if p["kind"] != "padding"}
    sa, sb = _strings_by_partition(a_parsed), _strings_by_partition(b_parsed)
    empty = {"versions": set(), "other": set()}
    changed = []
    for key in sorted(set(a) & set(b)):
        fields = {f: [a[key][f], b[key][f]] for f in ("offset", "size", "sha256", "header")
                  if a[key][f] != b[key][f]}
        old, new = sa.get(key, empty), sb.get(key, empty)
        strings = {"added": sorted(new["other"] - old["other"]), "removed": sorted(old["other"] - new["other"])}
        versions = {"added": sorted(new["versions"] - old["versions"]),
                    "removed": sorted(old["versions"] - new["versions"])}
        if fields or any(strings.values()) or any(versions.values()):
            changed.append({"key": key, "fields": fields, "strings": strings, "versions": versions})
    return {
        "added": sorted(set(b) - set(a)), "removed": sorted(set(a) - set(b)), "changed": changed,
        "totals": {"added": len(set(b) - set(a)), "removed": len(set(a) - set(b)), "changed": len(changed)},
        "notes": ["partitions matched by kind and order, not offset", "padding regions not compared"],
    }


def detect_firmware_changes(left: Any, right: Any) -> dict:
    """One verdict per change."""
    diff = compare_firmware(left, right)
    verdicts = [{"key": k, "verdict": "added"} for k in diff["added"]]
    verdicts += [{"key": k, "verdict": "removed"} for k in diff["removed"]]
    for item in diff["changed"]:
        for field, (before, after) in item["fields"].items():
            verdicts.append({"key": item["key"], "verdict": "field_changed", "field": field,
                             "before": before, "after": after})
        for kind in ("added", "removed"):
            verdicts += [{"key": item["key"], "verdict": "string_" + kind, "value": v}
                         for v in item["strings"][kind]]
            verdicts += [{"key": item["key"], "verdict": "version_" + kind, "value": v}
                         for v in item["versions"][kind]]
    totals: dict[str, int] = {}
    for verdict in verdicts:
        totals[verdict["verdict"]] = totals.get(verdict["verdict"], 0) + 1
    return {"verdicts": verdicts, "totals": totals, "notes": ["no causal inference"]}


def correlate_firmware(source: Any) -> dict:
    """Strings linked to the partition holding them; nested signatures to their parent."""
    parsed = _parsed(source)
    keys = {p["index"]: p["key"] for p in parsed["partitions"]}
    links = [{"from": keys[s["partition"]], "to": s["value"], "field": s["category"],
              "provenance": f"offset 0x{s['offset']:x}"} for s in parsed["strings"]]
    for part in parsed["partitions"]:
        links += [{"from": part["key"], "to": n["kind"], "field": "nested",
                   "provenance": f"offset 0x{n['offset']:x}"} for n in part["nested"]]
    return {"links": links,
            "by_partition": {p["key"]: p.get("string_categories", {}) for p in parsed["partitions"]},
            "notes": ["links inside one image only"]}


def index_firmware(source: Any) -> dict:
    """Lookup by partition kind, string category and version string."""
    parsed = _parsed(source)
    by_kind: dict[str, list[str]] = {}
    for part in parsed["partitions"]:
        by_kind.setdefault(part["kind"], []).append(part["key"])
    by_category: dict[str, list[int]] = {}
    for item in parsed["strings"]:
        by_category.setdefault(item["category"], []).append(item["offset"])
    versions = sorted({s["value"] for s in parsed["strings"] if s["category"] == "version"})
    return {"schema": "firmware-index/v1", "by_kind": dict(sorted(by_kind.items())),
            "by_category": dict(sorted(by_category.items())), "versions": versions,
            "digest": stable_id(parsed["partitions"]), "totals": parsed["totals"]}


def explain_firmware(source: Any) -> dict:
    """One descriptive statement per partition."""
    statements = []
    for part in _parsed(source)["partitions"]:
        text = f"{part['kind']} at 0x{part['offset']:x}, {part['size']} bytes, entropy {part['entropy']}"
        if part["checks"]:
            text += "; " + ", ".join(f"{c['check'].replace('crc32', 'CRC32')} {c['status']}" for c in part["checks"])
        if part["nested"]:
            text += f"; {len(part['nested'])} nested signature(s)"
        statements.append({"subject": part["key"], "statement": text + ".",
                           "reasons": sorted(part.get("string_categories", {})),
                           "evidence_refs": [part["provenance"]], "notes": ["NO_CAUSAL_INFERENCE"]})
    return {"statements": statements, "notes": ["descriptive statements only"]}


EXPORT_COLUMNS = ("key", "kind", "role", "offset", "size", "entropy", "sha256")


def export_firmware(source: Any, fmt: str = "json") -> str:
    """Partitions as JSON/JSON Lines (full) or CSV/Markdown/HTML (summary rows)."""
    if fmt not in FORMATS:
        raise FirmwareError(f"INVALID_FORMAT: {fmt}")
    parsed = _parsed(source)
    if fmt in ("json", "jsonl"):
        return export_table(parsed["partitions"], EXPORT_COLUMNS, fmt)
    rows = [{"key": p["key"], "kind": p["kind"], "role": _role(p), "offset": f"0x{p['offset']:x}",
             "size": str(p["size"]), "entropy": str(p["entropy"]), "sha256": p["sha256"]}
            for p in parsed["partitions"]]
    return export_table(rows, EXPORT_COLUMNS, fmt)


REPORT_SECTIONS = ("inventory", "validate", "classify", "correlate", "explain", "integrity")


def report_firmware(source: Any, sections: Iterable[str] | None = None) -> dict:
    """Chosen sections plus the method used to produce them."""
    selected = list(sections) if sections is not None else list(REPORT_SECTIONS)
    for section in selected:
        if section not in REPORT_SECTIONS:
            raise FirmwareError(f"INVALID_SECTION: {section}")
    parsed = _parsed(source)
    builders = {
        "inventory": lambda: parsed, "validate": lambda: validate_firmware(parsed),
        "classify": lambda: classify_firmware(parsed), "correlate": lambda: correlate_firmware(parsed),
        "explain": lambda: explain_firmware(parsed), "integrity": lambda: verify_firmware_integrity(parsed),
    }
    out: dict[str, Any] = {section: builders[section]() for section in selected}
    out["method"] = ("offline signature scan of an analyst-supplied image; nothing decompressed, mounted or "
                     "executed; e-mail addresses omitted and secret values masked")
    out["notes"] = ["NO_CAUSAL_INFERENCE"]
    return out


def track_firmware(previous: Any, current: Any) -> dict:
    """Status of the current image against the previous one."""
    diff = compare_firmware(previous, current)
    changed = bool(diff["added"] or diff["removed"] or diff["changed"])
    return {"status": "changed" if changed else "unchanged", **diff,
            "notes": diff["notes"] + ["compares supplied images only", "no scheduler"]}
