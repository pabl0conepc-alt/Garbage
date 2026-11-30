"""Offline acquisition records, image containers and integrity reports (area 01).

Catalogue ideas implemented here (G-0001..G-0017, except already-implemented
G-0003/G-0004/G-0005, which live in :mod:`garbage_intel.acquisition`):

* **G-0001 / G-0002 / G-0013** - explicit tool selection, read-only preflight
  with a write-protection policy, and an explicit acquisition kind.
* **G-0006 / G-0007 / G-0008 / G-0009** - read-only inspection of E01 (EWF v1)
  metadata, AFF4 zip containers and numbered RAW segments, plus manifest-driven
  segment ordering that never fills in a missing part.
* **G-0010 / G-0011 / G-0012** - acquisition manifest with tool, version,
  parameters, start/end times, an opaque operator authorship token and an
  attached authorization identifier with a declared scope.
* **G-0014 / G-0015 / G-0016 / G-0017** - image-size validation, block hashes
  collected during a copy and compared with a second pass over the written
  image, SHA-256/SHA-512 per segment and total, and a report of unreadable
  sector ranges.

Everything is standard-library only. No path is opened, no device is probed, no
process is launched and no network call is made: callers supply bytes or binary
streams they already control. Personal identifiers (e-mail addresses, CPF-like
numbers, examiner names) are rejected in record fields and dropped from E01
header metadata. E01/AFF4 readers validate metadata and container components;
they do **not** decompress image data, so they are not a substitute for a full
forensic image reader.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, BinaryIO, Mapping, Sequence
from urllib.parse import quote

from .errors import ValidationError
from .validation import clean_text

__all__ = [
    "AcquisitionManifest",
    "AcquisitionTool",
    "Authorization",
    "BlockDigest",
    "BlockHashes",
    "DigestSet",
    "E01Metadata",
    "E01SegmentInfo",
    "ImageSegment",
    "SegmentDigest",
    "SourceSnapshot",
    "SectorRange",
    "UnreadableSectors",
    "acquire_bitwise",
    "build_unreadable_report",
    "describe_segment",
    "digest_set_from_segments",
    "from_json",
    "hash_segments",
    "hash_stream",
    "inspect_aff4",
    "inspect_e01",
    "inspect_raw_segments",
    "preflight_source",
    "rebuild_from_manifest",
    "forensic_acquisition_to_json",
    "to_json",  # compat alias retained for existing importers
    "validate_image_size",
    "verify_block_hashes",
]

SCHEMA_VERSION = 1
FORMAT_ID = "garbage-forensic-acquisition/1"
KINDS = ("logical", "volume", "physical")
ALGORITHMS = ("sha256", "sha512")
HASH_LENGTHS = {"sha256": 64, "sha512": 128}
MIN_BLOCK_BYTES = 512
MAX_BLOCK_BYTES = 16 * 1024 * 1024
MAX_BLOCKS = 1_000_000
MAX_BYTES = 128 * 1024 * 1024
MAX_SEGMENT_BYTES = 64 * 1024 * 1024
MAX_SEGMENTS = 4096
MAX_SECTIONS = 4096
MAX_METADATA_BYTES = 64 * 1024
MAX_COMPONENTS = 2048
MAX_TEXT = 500
MAX_LONG_TEXT = 2000
MAX_CAPACITY = (1 << 63) - 1
_MAX_CHUNK = 1024 * 1024

_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}\Z")
_HEX = re.compile(r"[0-9a-fA-F]+\Z")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CPF = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_SEGMENT_SUFFIX = re.compile(r"(?:\.(\d{1,5})|\.([A-Za-z]{1,2}))\Z")
_E01_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
_E01_DESCRIPTOR = 76
_E01_HEADER_FIELDS = frozenset(
    {"case number", "description", "acquired on", "acquisition time", "system"}
)
_E01_PERSONAL_FIELDS = frozenset(
    {"examiner name", "investigator name", "operator", "operator name"}
)
_AFF4_URI = re.compile(r"aff4://[0-9a-fA-F-]{8,64}(?:/[^\s<>]+)?\Z")


# ---------------------------------------------------------------------------
# Small validation helpers


def _text(
    value: object,
    field: str,
    *,
    required: bool = True,
    max_length: int = MAX_TEXT,
    token: bool = False,
) -> str:
    text = clean_text(value, field, max_length=max_length, required=required)
    if token and not _TOKEN.fullmatch(text):
        raise ValidationError(f"{field} must be an opaque identifier")
    if _EMAIL.search(text) or _CPF.search(text):
        raise ValidationError(f"{field} must not contain a personal identifier")
    return text


def _integer(value: object, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be between {minimum} and {maximum}")
    return value


def _boolean(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{field} must be a boolean")
    return value


def _digest(value: object, algorithm: str, field: str) -> str:
    text = _text(value, field, required=False, max_length=128)
    if not text:
        return ""
    if not _HEX.fullmatch(text) or len(text) != HASH_LENGTHS[algorithm]:
        raise ValidationError(f"{field} must be {HASH_LENGTHS[algorithm]} hex digits ({algorithm})")
    return text.lower()


def _timestamp(value: object, field: str) -> str:
    text = _text(value, field, max_length=64)
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValidationError(f"{field} must be an ISO 8601 timestamp with an offset") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationError(f"{field} must include a time zone offset")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _object(value: object, allowed: frozenset[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    unknown = set(value) - allowed
    if unknown:
        raise ValidationError(f"{label} has unknown field(s): {', '.join(sorted(map(str, unknown)))}")
    return dict(value)


def _as_dataclass(value: object, cls: type, field_name: str) -> Any:
    if isinstance(value, cls):
        return value
    if isinstance(value, dict):
        return cls.from_dict(value)
    raise ValidationError(f"{field_name} must be a {cls.__name__} or its dict form")


def forensic_acquisition_to_json(value: Any) -> bytes:
    """Deterministic UTF-8 JSON for any record defined here (G-0010)."""
    payload = value.to_dict() if hasattr(value, "to_dict") else value
    return (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


to_json = forensic_acquisition_to_json  # W8-FIX-01: compat alias for the shared name


def from_json(payload: object) -> AcquisitionManifest:
    """Parse a manifest produced by :func:`to_json` (G-0010, strict schema version)."""
    if isinstance(payload, bytes):
        try:
            payload = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("manifest JSON must be UTF-8") from exc
    if not isinstance(payload, str):
        raise ValidationError("manifest JSON must be text or bytes")
    try:
        value = json.loads(payload)
    except (ValueError, TypeError) as exc:
        raise ValidationError("invalid manifest JSON") from exc
    return AcquisitionManifest.from_dict(value)


# ---------------------------------------------------------------------------
# G-0001 / G-0002 / G-0013 - tool, policy, source and acquisition kind


@dataclass(frozen=True)
class AcquisitionTool:
    """Tool selected *by name* for a bit-for-bit acquisition (G-0001, G-0010)."""

    name: str
    version: str
    parameters: tuple[tuple[str, str], ...] = ()
    selected_explicitly: bool = True

    def __post_init__(self) -> None:
        if not _boolean(self.selected_explicitly, "selected_explicitly"):
            raise ValidationError("the acquisition tool must be selected explicitly; no implicit default is allowed")
        name = _text(self.name, "name", token=True)
        version = _text(self.version, "version", max_length=100, token=True)
        parameters: list[tuple[str, str]] = []
        try:
            items = list(self.parameters)
        except TypeError as exc:
            raise ValidationError("parameters must be a sequence of (name, value) pairs") from exc
        if len(items) > 64:
            raise ValidationError("parameters has more than 64 entries")
        for pair in items:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValidationError("each parameter must be a (name, value) pair")
            key = _text(pair[0], "parameter name", token=True)
            val = _text(pair[1], "parameter value", max_length=MAX_TEXT, required=False)
            parameters.append((key, val))
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "parameters", tuple(parameters))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "parameters": [{"name": key, "value": value} for key, value in self.parameters],
            "selected_explicitly": self.selected_explicitly,
        }

    @classmethod
    def from_dict(cls, value: object) -> "AcquisitionTool":
        raw = _object(value, frozenset({"name", "version", "parameters", "selected_explicitly"}), "AcquisitionTool")
        params = raw.get("parameters", ())
        if isinstance(params, Sequence) and not isinstance(params, (str, bytes)):
            params = tuple(
                (item["name"], item["value"])
                if isinstance(item, dict) and frozenset(item) == {"name", "value"}
                else item
                for item in params
            )
        return cls(
            name=raw.get("name"),
            version=raw.get("version"),
            parameters=params,
            selected_explicitly=raw.get("selected_explicitly", True),
        )


@dataclass(frozen=True)
class Authorization:
    """Opaque authorization identifier and the scope declared for it (G-0012)."""

    identifier: str
    scope: str
    granted_at: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "identifier", _text(self.identifier, "identifier", token=True))
        object.__setattr__(self, "scope", _text(self.scope, "scope", max_length=MAX_LONG_TEXT))
        if self.granted_at:
            object.__setattr__(self, "granted_at", _timestamp(self.granted_at, "granted_at"))

    def to_dict(self) -> dict[str, Any]:
        return {"identifier": self.identifier, "scope": self.scope, "granted_at": self.granted_at or ""}

    @classmethod
    def from_dict(cls, value: object) -> "Authorization":
        raw = _object(value, frozenset({"identifier", "scope", "granted_at"}), "Authorization")
        return cls(identifier=raw.get("identifier"), scope=raw.get("scope"), granted_at=raw.get("granted_at") or None)


@dataclass(frozen=True)
class SourceSnapshot:
    """Operator-declared state of a source, never read from a device (G-0002)."""

    label: str
    kind: str
    write_protected: bool
    declared_size_bytes: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "label", _text(self.label, "label", token=True))
        if self.kind not in KINDS:
            raise ValidationError("kind must be one of: " + ", ".join(KINDS))
        object.__setattr__(self, "write_protected", _boolean(self.write_protected, "write_protected"))
        if self.declared_size_bytes is not None:
            object.__setattr__(
                self,
                "declared_size_bytes",
                _integer(self.declared_size_bytes, "declared_size_bytes", 0, MAX_CAPACITY),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "kind": self.kind,
            "write_protected": self.write_protected,
            "declared_size_bytes": self.declared_size_bytes,
        }

    @classmethod
    def from_dict(cls, value: object) -> "SourceSnapshot":
        raw = _object(value, frozenset({"label", "kind", "write_protected", "declared_size_bytes"}), "SourceSnapshot")
        return cls(
            label=raw.get("label"),
            kind=raw.get("kind"),
            write_protected=raw.get("write_protected"),
            declared_size_bytes=raw.get("declared_size_bytes"),
        )


def preflight_source(source: SourceSnapshot, *, require_write_protection: bool) -> dict[str, Any]:
    """Refuse a physical/volume acquisition without declared write protection (G-0002).

    The check uses only the caller's declaration; it does not open or query a
    device. A logical copy is exempt because it does not image a block device.
    """
    snapshot = _as_dataclass(source, SourceSnapshot, "source")
    require = _boolean(require_write_protection, "require_write_protection")
    reasons: list[str] = []
    if require and snapshot.kind != "logical" and not snapshot.write_protected:
        reasons.append(
            f"{snapshot.kind} acquisition of {snapshot.label} requires a write protector; the source is not declared write-protected"
        )
    if snapshot.kind == "logical" and not snapshot.write_protected:
        reasons.append("logical copy: block-device write protection does not apply")
    return {
        "allowed": not (require and snapshot.kind != "logical" and not snapshot.write_protected),
        "kind": snapshot.kind,
        "write_protection_required": require,
        "reasons": reasons,
        "source": snapshot.to_dict(),
    }


def validate_image_size(
    image_size_bytes: int,
    *,
    declared_size_bytes: int | None = None,
    sector_count: int | None = None,
    bytes_per_sector: int | None = None,
    kind: str = "physical",
) -> dict[str, Any]:
    """Compare an image size with the size declared by its source (G-0014).

    ``difference_bytes`` is measured against the reference that produced the
    status (declared size first, then geometry); a logical-copy difference is
    informational and never reported as a block-device mismatch.
    """
    observed = _integer(image_size_bytes, "image_size_bytes", 0, MAX_CAPACITY)
    if kind not in KINDS:
        raise ValidationError("kind must be one of: " + ", ".join(KINDS))
    declared = None
    if declared_size_bytes is not None:
        declared = _integer(declared_size_bytes, "declared_size_bytes", 0, MAX_CAPACITY)
    expected = None
    if sector_count is not None or bytes_per_sector is not None:
        sectors = _integer(sector_count, "sector_count", 0, MAX_CAPACITY)
        sector_bytes = _integer(bytes_per_sector, "bytes_per_sector", 512, 65536)
        expected = sectors * sector_bytes
        if expected > MAX_CAPACITY:
            raise ValidationError("sector_count * bytes_per_sector exceeds the supported capacity")
    reasons: list[str] = []
    difference: int | None = None
    if declared is not None and observed != declared:
        difference = observed - declared
        if kind == "logical":
            direction = "smaller" if difference < 0 else "larger"
            reasons.append(f"logical copy is {direction} than the source capacity; this is expected, not a mismatch")
            status = "not_applicable"
        else:
            reasons.append(f"image size differs from the declared source size by {difference} bytes")
            status = "mismatch"
    elif expected is not None and observed != expected:
        difference = observed - expected
        reasons.append(f"image size differs from the declared geometry by {difference} bytes")
        status = "mismatch"
    elif declared is None and expected is None:
        status = "not_assessed"
        reasons.append("no source size or geometry was declared; size cannot be validated")
    else:
        status = "match"
        reference = declared if declared is not None else expected
        difference = observed - reference if reference is not None else None
    return {
        "status": status,
        "kind": kind,
        "observed_bytes": observed,
        "declared_bytes": declared,
        "geometry_bytes": expected,
        "difference_bytes": difference,
        "reasons": reasons,
    }


def acquire_bitwise(
    source: BinaryIO,
    sink: BinaryIO,
    *,
    tool: AcquisitionTool,
    block_bytes: int = _MAX_CHUNK,
) -> dict[str, Any]:
    """Copy every byte from ``source`` to ``sink``, hashing each block (G-0001, G-0015).

    Both streams are supplied by the caller and are only read/written, never
    opened or closed here. ``tool`` has no default: the operator must name the
    tool explicitly. The returned block digests are the *during-acquisition*
    values; :func:`verify_block_hashes` recomputes them from the written image.
    """
    selected = _as_dataclass(tool, AcquisitionTool, "tool")
    size = _integer(block_bytes, "block_bytes", MIN_BLOCK_BYTES, MAX_BLOCK_BYTES)
    if not callable(getattr(source, "read", None)) or not callable(getattr(sink, "write", None)):
        raise ValidationError("source must be readable and sink must be writable binary streams")
    totals = {algorithm: hashlib.new(algorithm) for algorithm in ALGORITHMS}
    blocks: list[BlockDigest] = []
    offset = 0
    while True:
        chunk = source.read(size)
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValidationError("source.read() must return bytes")
        chunk = bytes(chunk)
        if not chunk:
            break
        written = sink.write(chunk)
        if written is not None and written != len(chunk):
            raise ValidationError("sink accepted fewer bytes than were supplied")
        blocks.append(
            BlockDigest(
                index=len(blocks) + 1,
                offset=offset,
                size_bytes=len(chunk),
                sha256=hashlib.sha256(chunk).hexdigest(),
                sha512=hashlib.sha512(chunk).hexdigest(),
            )
        )
        for digest in totals.values():
            digest.update(chunk)
        offset += len(chunk)
        if len(blocks) > MAX_BLOCKS:
            raise ValidationError("acquisition exceeds the maximum number of blocks")
    return {
        "bytes": offset,
        "block_bytes": size,
        "blocks": tuple(blocks),
        "sha256": totals["sha256"].hexdigest(),
        "sha512": totals["sha512"].hexdigest(),
        "tool": selected.to_dict(),
    }


# ---------------------------------------------------------------------------
# G-0015 / G-0016 - block hashes and per-segment hashes


@dataclass(frozen=True)
class BlockDigest:
    """Digest of one block collected during the copy (G-0015)."""

    index: int
    offset: int
    size_bytes: int
    sha256: str
    sha512: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "index", _integer(self.index, "index", 1, MAX_BLOCKS))
        object.__setattr__(self, "offset", _integer(self.offset, "offset", 0, MAX_CAPACITY))
        object.__setattr__(self, "size_bytes", _integer(self.size_bytes, "size_bytes", 1, MAX_BLOCK_BYTES))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256", "sha256"))
        object.__setattr__(self, "sha512", _digest(self.sha512, "sha512", "sha512"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "offset": self.offset,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "sha512": self.sha512,
        }

    @classmethod
    def from_dict(cls, value: object) -> "BlockDigest":
        raw = _object(value, frozenset({"index", "offset", "size_bytes", "sha256", "sha512"}), "BlockDigest")
        return cls(**raw)


@dataclass(frozen=True)
class BlockHashes:
    """Per-block and total digests of one acquired image (G-0015)."""

    block_bytes: int
    blocks: tuple[BlockDigest, ...]
    total_sha256: str
    total_sha512: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "block_bytes", _integer(self.block_bytes, "block_bytes", MIN_BLOCK_BYTES, MAX_BLOCK_BYTES))
        if isinstance(self.blocks, (str, bytes)) or not isinstance(self.blocks, Sequence):
            raise ValidationError("blocks must be a sequence")
        blocks = tuple(
            item if isinstance(item, BlockDigest) else BlockDigest.from_dict(item) for item in self.blocks
        )
        if len(blocks) > MAX_BLOCKS:
            raise ValidationError("blocks has too many entries")
        expected_offset = 0
        for expected_index, block in enumerate(blocks, start=1):
            if block.index != expected_index or block.offset != expected_offset:
                raise ValidationError("blocks must be contiguous and numbered from 1")
            expected_offset += block.size_bytes
        object.__setattr__(self, "blocks", blocks)
        object.__setattr__(self, "total_sha256", _digest(self.total_sha256, "sha256", "total_sha256"))
        object.__setattr__(self, "total_sha512", _digest(self.total_sha512, "sha512", "total_sha512"))

    @property
    def total_bytes(self) -> int:
        return sum(block.size_bytes for block in self.blocks)

    @classmethod
    def from_acquisition(cls, result: Mapping[str, Any]) -> "BlockHashes":
        if not isinstance(result, Mapping) or "blocks" not in result:
            raise ValidationError("result must be the output of acquire_bitwise()")
        return cls(
            block_bytes=result["block_bytes"],
            blocks=result["blocks"],
            total_sha256=result["sha256"],
            total_sha512=result["sha512"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_bytes": self.block_bytes,
            "blocks": [block.to_dict() for block in self.blocks],
            "total_sha256": self.total_sha256,
            "total_sha512": self.total_sha512,
        }

    @classmethod
    def from_dict(cls, value: object) -> "BlockHashes":
        raw = _object(value, frozenset({"block_bytes", "blocks", "total_sha256", "total_sha512"}), "BlockHashes")
        return cls(**raw)


def _scan_blocks(reader: BinaryIO, block_bytes: int) -> BlockHashes:
    size = _integer(block_bytes, "block_bytes", MIN_BLOCK_BYTES, MAX_BLOCK_BYTES)
    totals = {algorithm: hashlib.new(algorithm) for algorithm in ALGORITHMS}
    blocks: list[BlockDigest] = []
    offset = 0
    while True:
        chunk = reader.read(size)
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValidationError("reader.read() must return bytes")
        chunk = bytes(chunk)
        if not chunk:
            break
        blocks.append(
            BlockDigest(
                index=len(blocks) + 1,
                offset=offset,
                size_bytes=len(chunk),
                sha256=hashlib.sha256(chunk).hexdigest(),
                sha512=hashlib.sha512(chunk).hexdigest(),
            )
        )
        for digest in totals.values():
            digest.update(chunk)
        offset += len(chunk)
        if len(blocks) > MAX_BLOCKS:
            raise ValidationError("image exceeds the maximum number of blocks")
    return BlockHashes(
        block_bytes=size,
        blocks=blocks,
        total_sha256=totals["sha256"].hexdigest(),
        total_sha512=totals["sha512"].hexdigest(),
    )


def verify_block_hashes(expected: BlockHashes | Mapping[str, Any], reader: BinaryIO) -> dict[str, Any]:
    """Recompute block hashes from the written image and compare (G-0015)."""
    record = _as_dataclass(expected, BlockHashes, "expected")
    observed = _scan_blocks(reader, record.block_bytes)
    mismatches: list[dict[str, Any]] = []
    for position in range(max(len(record.blocks), len(observed.blocks))):
        before = record.blocks[position] if position < len(record.blocks) else None
        after = observed.blocks[position] if position < len(observed.blocks) else None
        if before is None or after is None:
            mismatches.append({"index": position + 1, "field": "presence", "expected": before is not None, "observed": after is not None})
            continue
        for field in ("size_bytes", "sha256", "sha512"):
            if getattr(before, field) != getattr(after, field):
                mismatches.append(
                    {"index": position + 1, "field": field, "expected": getattr(before, field), "observed": getattr(after, field)}
                )
                if len(mismatches) >= 100:
                    break
        if len(mismatches) >= 100:
            break
    for field in ("total_sha256", "total_sha512"):
        if getattr(record, field) != getattr(observed, field):
            mismatches.append({"index": 0, "field": field, "expected": getattr(record, field), "observed": getattr(observed, field)})
    return {
        "match": not mismatches,
        "expected_bytes": record.total_bytes,
        "observed_bytes": observed.total_bytes,
        "blocks_checked": len(observed.blocks),
        "mismatches": mismatches,
    }


def hash_stream(reader: BinaryIO, *, chunk_bytes: int = _MAX_CHUNK) -> dict[str, Any]:
    """SHA-256/SHA-512 of a stream already opened by the caller (G-0016)."""
    size = _integer(chunk_bytes, "chunk_bytes", 1, MAX_BLOCK_BYTES)
    digests = {algorithm: hashlib.new(algorithm) for algorithm in ALGORITHMS}
    total = 0
    while True:
        chunk = reader.read(size)
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValidationError("reader.read() must return bytes")
        chunk = bytes(chunk)
        if not chunk:
            break
        for digest in digests.values():
            digest.update(chunk)
        total += len(chunk)
        if total > MAX_BYTES:
            raise ValidationError("stream exceeds the 128 MiB hashing limit")
    return {
        "bytes": total,
        "sha256": digests["sha256"].hexdigest(),
        "sha512": digests["sha512"].hexdigest(),
    }


@dataclass(frozen=True)
class SegmentDigest:
    """SHA-256 and SHA-512 measured over one image segment (G-0016)."""

    name: str
    size_bytes: int
    sha256: str
    sha512: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _text(self.name, "name", token=False, max_length=MAX_TEXT))
        object.__setattr__(self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256", "sha256"))
        object.__setattr__(self, "sha512", _digest(self.sha512, "sha512", "sha512"))

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "size_bytes": self.size_bytes, "sha256": self.sha256, "sha512": self.sha512}

    @classmethod
    def from_dict(cls, value: object) -> "SegmentDigest":
        return cls(**_object(value, frozenset({"name", "size_bytes", "sha256", "sha512"}), "SegmentDigest"))


@dataclass(frozen=True)
class DigestSet:
    """Per-segment SHA-256/SHA-512 plus the digests of the whole image (G-0016)."""

    segments: tuple[SegmentDigest, ...]
    total_size_bytes: int
    total_sha256: str
    total_sha512: str

    def __post_init__(self) -> None:
        if isinstance(self.segments, (str, bytes)) or not isinstance(self.segments, Sequence):
            raise ValidationError("segments must be a sequence")
        segments = tuple(
            item if isinstance(item, SegmentDigest) else SegmentDigest.from_dict(item) for item in self.segments
        )
        if len(segments) > MAX_SEGMENTS:
            raise ValidationError("segments has too many entries")
        object.__setattr__(self, "segments", segments)
        object.__setattr__(self, "total_size_bytes", _integer(self.total_size_bytes, "total_size_bytes", 0, MAX_BYTES))
        object.__setattr__(self, "total_sha256", _digest(self.total_sha256, "sha256", "total_sha256"))
        object.__setattr__(self, "total_sha512", _digest(self.total_sha512, "sha512", "total_sha512"))
        if sum(item.size_bytes for item in segments) != self.total_size_bytes:
            raise ValidationError("the sum of segment sizes must equal total_size_bytes")

    def to_dict(self) -> dict[str, Any]:
        return {
            "segments": [item.to_dict() for item in self.segments],
            "total_size_bytes": self.total_size_bytes,
            "total_sha256": self.total_sha256,
            "total_sha512": self.total_sha512,
        }

    @classmethod
    def from_dict(cls, value: object) -> "DigestSet":
        return cls(**_object(value, frozenset({"segments", "total_size_bytes", "total_sha256", "total_sha512"}), "DigestSet"))


def hash_segments(segments: Sequence[bytes]) -> dict[str, Any]:
    """Hash concatenation of in-memory segment bytes without copying them (G-0016)."""
    if isinstance(segments, (str, bytes)) or not isinstance(segments, Sequence):
        raise ValidationError("segments must be a sequence of bytes")
    totals = {algorithm: hashlib.new(algorithm) for algorithm in ALGORITHMS}
    total = 0
    for item in segments:
        if not isinstance(item, (bytes, bytearray)):
            raise ValidationError("each segment must be bytes")
        total += len(item)
        if total > MAX_BYTES:
            raise ValidationError("segments exceed the 128 MiB hashing limit")
        for digest in totals.values():
            digest.update(item)
    return {
        "bytes": total,
        "sha256": totals["sha256"].hexdigest(),
        "sha512": totals["sha512"].hexdigest(),
    }


def digest_set_from_segments(
    segments: Sequence[SegmentDigest | Mapping[str, Any]],
    *,
    total_sha256: str,
    total_sha512: str,
) -> DigestSet:
    """Build a digest set; total hashes come from hashing the joined stream (G-0016)."""
    records: list[SegmentDigest] = []
    for item in segments:
        if isinstance(item, SegmentDigest):
            records.append(item)
        elif hasattr(item, "to_dict"):
            source = item.to_dict()
            records.append(
                SegmentDigest.from_dict({key: source[key] for key in ("name", "size_bytes", "sha256", "sha512")})
            )
        elif isinstance(item, Mapping):
            records.append(SegmentDigest.from_dict(item))
        else:
            raise ValidationError("each segment must be a SegmentDigest or its dict form")
    return DigestSet(
        segments=records,
        total_size_bytes=sum(item.size_bytes for item in records),
        total_sha256=total_sha256,
        total_sha512=total_sha512,
    )


# ---------------------------------------------------------------------------
# G-0017 - unreadable sectors / gaps in acquisition


@dataclass(frozen=True)
class SectorRange:
    """Sector interval declared unreadable, skipped or not acquired (G-0017)."""

    start_sector: int
    sector_count: int
    reason: str
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "start_sector", _integer(self.start_sector, "start_sector", 0, MAX_CAPACITY))
        object.__setattr__(self, "sector_count", _integer(self.sector_count, "sector_count", 1, MAX_CAPACITY))
        if self.reason not in ("unreadable", "skipped", "not_acquired"):
            raise ValidationError("reason must be unreadable, skipped or not_acquired")
        object.__setattr__(self, "note", _text(self.note, "note", required=False, max_length=MAX_TEXT))

    @property
    def end_sector(self) -> int:
        return self.start_sector + self.sector_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_sector": self.start_sector,
            "sector_count": self.sector_count,
            "reason": self.reason,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, value: object) -> "SectorRange":
        raw = _object(value, frozenset({"start_sector", "sector_count", "reason", "note", "end_sector", "byte_start", "byte_end"}), "SectorRange")
        return cls(**{key: raw[key] for key in ("start_sector", "sector_count", "reason", "note")})


@dataclass(frozen=True)
class UnreadableSectors:
    """Sorted, non-overlapping ranges reported by the acquiring operator (G-0017)."""

    sector_bytes: int
    total_sectors: int
    ranges: tuple[SectorRange, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "sector_bytes", _integer(self.sector_bytes, "sector_bytes", 512, 65536))
        object.__setattr__(self, "total_sectors", _integer(self.total_sectors, "total_sectors", 0, MAX_CAPACITY))
        if isinstance(self.ranges, (str, bytes)) or not isinstance(self.ranges, Sequence):
            raise ValidationError("ranges must be a sequence")
        ranges = tuple(
            item if isinstance(item, SectorRange) else SectorRange.from_dict(item) for item in self.ranges
        )
        ordered = sorted(ranges, key=lambda item: (item.start_sector, item.reason))
        merged: list[SectorRange] = []
        for item in ordered:
            if item.end_sector > self.total_sectors:
                raise ValidationError("a range extends beyond the declared image geometry")
            if merged and item.start_sector < merged[-1].end_sector:
                raise ValidationError("sector ranges must not overlap")
            if merged and item.start_sector == merged[-1].end_sector and item.reason == merged[-1].reason:
                previous = merged[-1]
                merged[-1] = SectorRange(previous.start_sector, previous.sector_count + item.sector_count, previous.reason, previous.note)
            else:
                merged.append(item)
        object.__setattr__(self, "ranges", tuple(merged))

    def report(self) -> dict[str, Any]:
        unavailable = sum(item.sector_count for item in self.ranges) * self.sector_bytes
        return {
            "sector_bytes": self.sector_bytes,
            "total_sectors": self.total_sectors,
            "image_bytes": self.total_sectors * self.sector_bytes,
            "unavailable_bytes": unavailable,
            "unavailable_sectors": sum(item.sector_count for item in self.ranges),
            "ranges": [
                {
                    **item.to_dict(),
                    "end_sector": item.end_sector,
                    "byte_start": item.start_sector * self.sector_bytes,
                    "byte_end": item.end_sector * self.sector_bytes,
                }
                for item in self.ranges
            ],
            "note": "Ranges are declarations made by the acquiring operator; they are not a device diagnostic.",
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "sector_bytes": self.sector_bytes,
            "total_sectors": self.total_sectors,
            "ranges": [item.to_dict() for item in self.ranges],
        }

    @classmethod
    def from_dict(cls, value: object) -> "UnreadableSectors":
        raw = _object(
            value,
            frozenset(
                {
                    "sector_bytes", "total_sectors", "ranges", "image_bytes",
                    "unavailable_bytes", "unavailable_sectors", "note",
                }
            ),
            "UnreadableSectors",
        )
        return cls(**{key: raw[key] for key in ("sector_bytes", "total_sectors", "ranges")})


def build_unreadable_report(
    *,
    sector_bytes: int,
    total_sectors: int,
    entries: Sequence[Mapping[str, Any]],
) -> UnreadableSectors:
    """Create a G-0017 report from operator-declared sector ranges."""
    if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
        raise ValidationError("entries must be a sequence of objects")
    ranges: list[SectorRange] = []
    for entry in entries:
        raw = _object(entry, frozenset({"start_sector", "sector_count", "reason", "note"}), "sector range")
        ranges.append(SectorRange(**raw))
    return UnreadableSectors(sector_bytes=sector_bytes, total_sectors=total_sectors, ranges=ranges)


# ---------------------------------------------------------------------------
# G-0010 / G-0011 / G-0012 / G-0013 - acquisition manifest


@dataclass(frozen=True)
class AcquisitionManifest:
    """One acquisition procedure, described without profiling any person (G-0010..G-0013).

    The tool/times are G-0010, ``operator_id`` is the opaque G-0011 token,
    ``authorization`` is the attached G-0012 record and ``kind`` is the
    validated G-0013 acquisition type.
    """

    kind: str
    tool: AcquisitionTool
    started_at: str
    finished_at: str
    operator_id: str
    authorization: Authorization
    source_label: str
    image_size_bytes: int
    digests: DigestSet
    block_hashes: BlockHashes | None = None
    unreadable: UnreadableSectors | None = None
    notes: str = ""
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValidationError("kind must be one of: " + ", ".join(KINDS))
        object.__setattr__(self, "tool", _as_dataclass(self.tool, AcquisitionTool, "tool"))
        object.__setattr__(self, "authorization", _as_dataclass(self.authorization, Authorization, "authorization"))
        object.__setattr__(self, "digests", _as_dataclass(self.digests, DigestSet, "digests"))
        object.__setattr__(self, "started_at", _timestamp(self.started_at, "started_at"))
        object.__setattr__(self, "finished_at", _timestamp(self.finished_at, "finished_at"))
        if self.started_at > self.finished_at:
            raise ValidationError("started_at must not be later than finished_at")
        object.__setattr__(self, "operator_id", _text(self.operator_id, "operator_id", token=True))
        object.__setattr__(self, "source_label", _text(self.source_label, "source_label", token=True))
        object.__setattr__(self, "image_size_bytes", _integer(self.image_size_bytes, "image_size_bytes", 0, MAX_CAPACITY))
        if self.block_hashes is not None:
            object.__setattr__(self, "block_hashes", _as_dataclass(self.block_hashes, BlockHashes, "block_hashes"))
            if self.block_hashes.total_bytes != self.image_size_bytes:
                raise ValidationError("block hashes do not cover the whole image")
        if self.unreadable is not None:
            object.__setattr__(self, "unreadable", _as_dataclass(self.unreadable, UnreadableSectors, "unreadable"))
            if self.unreadable.total_sectors * self.unreadable.sector_bytes > self.image_size_bytes:
                raise ValidationError("the unreadable geometry exceeds the image size")
        object.__setattr__(self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT))
        if self.schema_version != SCHEMA_VERSION:
            raise ValidationError(f"unsupported schema_version: {self.schema_version}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": FORMAT_ID,
            "schema_version": self.schema_version,
            "kind": self.kind,
            "tool": self.tool.to_dict(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "operator_id": self.operator_id,
            "authorization": self.authorization.to_dict(),
            "source_label": self.source_label,
            "image_size_bytes": self.image_size_bytes,
            "digests": self.digests.to_dict(),
            "block_hashes": self.block_hashes.to_dict() if self.block_hashes else None,
            "unreadable": self.unreadable.report() if self.unreadable else None,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, value: object) -> "AcquisitionManifest":
        raw = _object(
            value,
            frozenset(
                {
                    "format", "schema_version", "kind", "tool", "started_at", "finished_at",
                    "operator_id", "authorization", "source_label", "image_size_bytes",
                    "digests", "block_hashes", "unreadable", "notes",
                }
            ),
            "AcquisitionManifest",
        )
        if "format" in raw and raw["format"] != FORMAT_ID:
            raise ValidationError(f"unsupported manifest format: {raw['format']}")
        unreadable = raw.get("unreadable")
        if isinstance(unreadable, dict) and "ranges" in unreadable:
            # The serialised form carries the derived report fields too.
            unreadable = {key: unreadable[key] for key in ("sector_bytes", "total_sectors", "ranges")}
        return cls(
            schema_version=raw.get("schema_version", SCHEMA_VERSION),
            kind=raw.get("kind"),
            tool=raw.get("tool"),
            started_at=raw.get("started_at"),
            finished_at=raw.get("finished_at"),
            operator_id=raw.get("operator_id"),
            authorization=raw.get("authorization"),
            source_label=raw.get("source_label"),
            image_size_bytes=raw.get("image_size_bytes"),
            digests=raw.get("digests"),
            block_hashes=raw.get("block_hashes"),
            unreadable=unreadable,
            notes=raw.get("notes", ""),
        )


# ---------------------------------------------------------------------------
# G-0008 / G-0009 - numbered RAW segments and manifest-driven reconstruction


@dataclass(frozen=True)
class ImageSegment:
    """One numbered RAW segment with its measured size and digests (G-0008)."""

    index: int
    name: str
    size_bytes: int
    sha256: str
    sha512: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "index", _integer(self.index, "index", 1, MAX_SEGMENTS))
        object.__setattr__(self, "name", _text(self.name, "name", max_length=MAX_TEXT))
        object.__setattr__(self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256", "sha256"))
        object.__setattr__(self, "sha512", _digest(self.sha512, "sha512", "sha512"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "sha512": self.sha512,
        }

    @classmethod
    def from_dict(cls, value: object) -> "ImageSegment":
        return cls(**_object(value, frozenset({"index", "name", "size_bytes", "sha256", "sha512"}), "ImageSegment"))


def _index_from_name(name: str) -> int:
    match = _SEGMENT_SUFFIX.search(name)
    if not match:
        raise ValidationError(f"segment name must end in a number or letter suffix: {name}")
    if match.group(1):
        return int(match.group(1))
    letters = match.group(2).upper()
    value = 0
    for char in letters:
        value = value * 26 + (ord(char) - ord("A") + 1)
    return value


def describe_segment(name: str, data: bytes, *, index: int | None = None) -> ImageSegment:
    """Describe in-memory segment bytes, deriving the index only from an explicit suffix (G-0008)."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("segment data must be bytes")
    data = bytes(data)
    if len(data) > MAX_SEGMENT_BYTES:
        raise ValidationError("segment exceeds the 64 MiB in-memory limit")
    safe_name = _text(name, "name", max_length=MAX_TEXT)
    derived = _index_from_name(safe_name)
    if index is not None:
        index = _integer(index, "index", 1, MAX_SEGMENTS)
        if index != derived:
            raise ValidationError("declared index disagrees with the name suffix")
    totals = hash_segments([data])
    return ImageSegment(
        index=derived,
        name=safe_name,
        size_bytes=totals["bytes"],
        sha256=totals["sha256"],
        sha512=totals["sha512"],
    )


def _segment_from_mapping(value: object) -> ImageSegment:
    if isinstance(value, ImageSegment):
        return value
    raw = _object(value, frozenset({"index", "name", "size_bytes", "sha256", "sha512", "data"}), "segment")
    if "data" in raw:
        return describe_segment(raw.get("name"), raw["data"], index=raw.get("index"))
    if not all(key in raw for key in ("index", "name", "size_bytes", "sha256", "sha512")):
        raise ValidationError("a segment must provide data or index/name/size_bytes/sha256/sha512")
    record = ImageSegment(**{key: raw[key] for key in ("index", "name", "size_bytes", "sha256", "sha512")})
    derived = _index_from_name(record.name)
    if derived != record.index:
        raise ValidationError("declared index disagrees with the name suffix")
    return record


def _segments_from(value: object, label: str) -> list[ImageSegment]:
    if isinstance(value, dict):
        value = value.get("segments")
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ValidationError(f"{label} must be a sequence of segments")
    if len(value) > MAX_SEGMENTS:
        raise ValidationError(f"{label} has too many segments")
    return [_segment_from_mapping(item) for item in value]


def inspect_raw_segments(segments: object, *, expected_size_bytes: int | None = None) -> dict[str, Any]:
    """Verify that numbered RAW segments form a complete sequence (G-0008)."""
    records = _segments_from(segments, "segments")
    expected = None
    if expected_size_bytes is not None:
        expected = _integer(expected_size_bytes, "expected_size_bytes", 0, MAX_BYTES)
    reasons: list[str] = []
    by_index = {item.index: item for item in records}
    if len(by_index) != len(records):
        reasons.append("duplicate segment index")
    ordered = [by_index.get(index) for index in range(1, len(records) + 1)]
    missing = [index for index, item in enumerate(ordered, start=1) if item is None]
    if missing:
        reasons.append("missing segment index(es): " + ", ".join(map(str, missing)))
    sequence = [item.name for item in ordered if item is not None]
    total = sum(item.size_bytes for item in records)
    if expected is not None and total != expected:
        reasons.append(f"segment sizes sum to {total} bytes, expected {expected}")
    if any(item.size_bytes == 0 for item in records[:-1]):
        reasons.append("a non-final segment is empty")
    return {
        "valid": not reasons,
        "ordered": sequence if not missing else [],
        "total_bytes": total,
        "missing_indices": missing,
        "reasons": reasons,
        "segments": [item.to_dict() for item in sorted(records, key=lambda item: item.index)],
    }


def rebuild_from_manifest(manifest: object, available: object) -> dict[str, Any]:
    """Reorder segments exactly as declared; never invent a missing part (G-0009)."""
    declared = _segments_from(manifest, "manifest")
    present = _segments_from(available, "available")
    declared_by_index = {item.index: item for item in declared}
    present_by_index = {item.index: item for item in present}
    if len(declared_by_index) != len(declared) or len(present_by_index) != len(present):
        raise ValidationError("segment indexes must be unique in a manifest")
    missing: list[int] = []
    mismatches: list[dict[str, Any]] = []
    for index, expected in declared_by_index.items():
        actual = present_by_index.get(index)
        if actual is None:
            missing.append(index)
            continue
        for field in ("name", "size_bytes", "sha256", "sha512"):
            if getattr(expected, field) != getattr(actual, field):
                mismatches.append(
                    {"index": index, "field": field, "expected": getattr(expected, field), "observed": getattr(actual, field)}
                )
    unexpected = sorted(set(present_by_index) - set(declared_by_index))
    complete = not missing and not mismatches and not unexpected
    ordered = [
        present_by_index[index].to_dict()
        for index in (item.index for item in sorted(declared, key=lambda item: item.index))
        if index in present_by_index
    ] if complete else []
    return {
        "complete": complete,
        "ordered": ordered,
        "total_bytes": sum(item.size_bytes for item in sorted(present, key=lambda item: item.index)) if complete else None,
        "missing": sorted(missing),
        "unexpected": unexpected,
        "mismatches": mismatches,
        "note": "Segments are matched by declared index; absent parts are reported, never reconstructed.",
    }


# ---------------------------------------------------------------------------
# G-0006 - E01 (EWF v1) metadata import


@dataclass(frozen=True)
class E01SegmentInfo:
    """Metadata and digests of one E01/EWF v1 segment (G-0006)."""

    number: int
    size_bytes: int
    sections: tuple[str, ...]
    sha256: str
    sha512: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "size_bytes": self.size_bytes,
            "sections": list(self.sections),
            "sha256": self.sha256,
            "sha512": self.sha512,
        }

    @classmethod
    def from_dict(cls, value: object) -> "E01SegmentInfo":
        raw = _object(value, frozenset({"number", "size_bytes", "sections", "sha256", "sha512"}), "E01SegmentInfo")
        return cls(
            number=_integer(raw["number"], "number", 1, MAX_SEGMENTS),
            size_bytes=_integer(raw["size_bytes"], "size_bytes", 0, MAX_SEGMENT_BYTES),
            sections=tuple(clean_text(item, "section", max_length=32) for item in raw["sections"]),
            sha256=_digest(raw["sha256"], "sha256", "sha256"),
            sha512=_digest(raw["sha512"], "sha512", "sha512"),
        )


@dataclass(frozen=True)
class E01Metadata:
    """Acquisition metadata preserved from EWF v1 segment bytes (G-0006)."""

    segments: tuple[E01SegmentInfo, ...]
    case_number: str
    description: str
    acquired_at: str | None
    sector_count: int
    bytes_per_sector: int
    sectors_per_chunk: int
    chunk_count: int
    image_size_bytes: int
    declared_hashes: Mapping[str, str]
    integrity_ok: bool
    notes: tuple[str, ...]
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "E01",
            "schema_version": self.schema_version,
            "segments": [item.to_dict() for item in self.segments],
            "case_number": self.case_number,
            "description": self.description,
            "acquired_at": self.acquired_at or "",
            "sector_count": self.sector_count,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_chunk": self.sectors_per_chunk,
            "chunk_count": self.chunk_count,
            "image_size_bytes": self.image_size_bytes,
            "declared_hashes": dict(self.declared_hashes),
            "integrity_ok": self.integrity_ok,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, value: object) -> "E01Metadata":
        raw = _object(
            value,
            frozenset(
                {
                    "format", "schema_version", "segments", "case_number", "description", "acquired_at",
                    "sector_count", "bytes_per_sector", "sectors_per_chunk", "chunk_count",
                    "image_size_bytes", "declared_hashes", "integrity_ok", "notes",
                }
            ),
            "E01Metadata",
        )
        if raw.get("format", "E01") != "E01":
            raise ValidationError("unsupported E01 metadata format")
        version = _integer(raw.get("schema_version", SCHEMA_VERSION), "schema_version", 1, SCHEMA_VERSION)
        return cls(
            segments=tuple(E01SegmentInfo.from_dict(item) for item in raw["segments"]),
            case_number=_text(raw.get("case_number", ""), "case_number", required=False),
            description=_text(raw.get("description", ""), "description", required=False, max_length=MAX_LONG_TEXT),
            acquired_at=_timestamp(raw["acquired_at"], "acquired_at") if raw.get("acquired_at") else None,
            sector_count=_integer(raw["sector_count"], "sector_count", 0, MAX_CAPACITY),
            bytes_per_sector=_integer(raw["bytes_per_sector"], "bytes_per_sector", 512, 65536),
            sectors_per_chunk=_integer(raw["sectors_per_chunk"], "sectors_per_chunk", 1, MAX_CAPACITY),
            chunk_count=_integer(raw["chunk_count"], "chunk_count", 0, MAX_CAPACITY),
            image_size_bytes=_integer(raw["image_size_bytes"], "image_size_bytes", 0, MAX_CAPACITY),
            declared_hashes=dict(raw.get("declared_hashes", {})),
            integrity_ok=_boolean(raw["integrity_ok"], "integrity_ok"),
            notes=tuple(clean_text(item, "note", max_length=MAX_LONG_TEXT) for item in raw.get("notes", ())),
            schema_version=version,
        )


def _parse_e01_header(payload: bytes, notes: list[str]) -> dict[str, str]:
    try:
        decompressor = zlib.decompressobj()
        text = decompressor.decompress(payload, MAX_METADATA_BYTES + 1)
    except zlib.error:
        notes.append("E01 header section could not be decompressed")
        return {}
    if len(text) > MAX_METADATA_BYTES or not decompressor.eof:
        notes.append("E01 header section is truncated or larger than 64 KiB")
    fields: dict[str, str] = {}
    for line in text.decode("utf-8", errors="replace").splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        name = key.strip().lower()
        if name in _E01_PERSONAL_FIELDS:
            notes.append(f"E01 field '{name}' was ignored: it identifies a person")
            continue
        if name not in _E01_HEADER_FIELDS:
            continue
        value = value.strip()[:MAX_LONG_TEXT]
        if _EMAIL.search(value) or _CPF.search(value):
            notes.append(f"E01 field '{name}' was ignored: it contains a personal identifier")
            continue
        fields[name] = value
    return fields


def inspect_e01(segments: Sequence[bytes], *, expected_segments: int | None = None) -> E01Metadata:
    """Import acquisition metadata from EWF v1/E01 segment bytes (G-0006).

    Segments are supplied in the order observed by the caller. The reader walks
    the 76-byte section descriptors, verifies their Adler-32 values, reads the
    first-segment header/volume sections and records digests of every segment.
    Compressed image chunks are deliberately not decoded.
    """
    if isinstance(segments, (str, bytes)) or not isinstance(segments, Sequence):
        raise ValidationError("segments must be a sequence of bytes")
    if not 1 <= len(segments) <= MAX_SEGMENTS:
        raise ValidationError(f"the number of segments must be between 1 and {MAX_SEGMENTS}")
    if expected_segments is not None:
        expected_segments = _integer(expected_segments, "expected_segments", 1, MAX_SEGMENTS)
        if expected_segments != len(segments):
            raise ValidationError("the number of segments disagrees with the declared count")
    notes: list[str] = []
    integrity_ok = True
    infos: list[E01SegmentInfo] = []
    fields: dict[str, str] = {}
    geometry: dict[str, int] = {}
    declared_hashes: dict[str, str] = {}
    total_bytes = 0

    for position, raw_value in enumerate(segments, start=1):
        if not isinstance(raw_value, (bytes, bytearray)):
            raise ValidationError("each E01 segment must be bytes")
        raw = bytes(raw_value)
        total_bytes += len(raw)
        if total_bytes > MAX_BYTES:
            raise ValidationError("E01 segments exceed the 128 MiB inspection limit")
        if len(raw) < 13 or raw[:8] != _E01_SIGNATURE:
            raise ValidationError(f"E01 segment {position} has no EWF v1 signature")
        if raw[8] != 0x01 or raw[11:13] != b"\x00\x00":
            raise ValidationError(f"E01 segment {position} has an invalid file-header field marker")
        number = struct.unpack_from("<H", raw, 9)[0]
        if number != position:
            raise ValidationError(f"E01 segment {position} declares number {number}")
        offset = 13
        sections: list[str] = []
        last_type = ""
        for _ in range(MAX_SECTIONS):
            if offset + _E01_DESCRIPTOR > len(raw):
                notes.append(f"E01 segment {position} ends before a complete section descriptor")
                integrity_ok = False
                break
            descriptor = raw[offset : offset + _E01_DESCRIPTOR]
            section_type = descriptor[:16].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
            next_offset, size = struct.unpack_from("<QQ", descriptor, 16)
            stored_crc = struct.unpack_from("<I", descriptor, 72)[0]
            if stored_crc != zlib.adler32(descriptor[:72]) & 0xFFFFFFFF:
                notes.append(f"E01 segment {position} section {section_type or 'unknown'} has a bad descriptor checksum")
                integrity_ok = False
            if size < _E01_DESCRIPTOR or offset + size > len(raw):
                notes.append(f"E01 segment {position} section {section_type or 'unknown'} has an invalid size")
                integrity_ok = False
                break
            payload = raw[offset + _E01_DESCRIPTOR : offset + size]
            sections.append(section_type)
            last_type = section_type
            if section_type == "header":
                fields.update(_parse_e01_header(payload, notes))
            if position == 1 and section_type == "volume" and not geometry:
                if len(payload) < 94:
                    raise ValidationError("E01 volume section is too short")
                reserved, chunks, per_chunk, sector_bytes, sector_count = struct.unpack_from("<IIIII", payload, 0)
                if reserved != 1:
                    notes.append("E01 volume section has an unexpected reserved field")
                    integrity_ok = False
                stored = struct.unpack_from("<I", payload, 90)[0]
                if stored != zlib.adler32(payload[:90]) & 0xFFFFFFFF:
                    notes.append("E01 volume section has a bad checksum")
                    integrity_ok = False
                if sector_bytes < 512 or sector_bytes > 65536:
                    raise ValidationError("E01 volume section declares an unsupported sector size")
                geometry = {
                    "chunk_count": chunks,
                    "sectors_per_chunk": per_chunk,
                    "bytes_per_sector": sector_bytes,
                    "sector_count": sector_count,
                }
            if section_type in ("md5", "sha1", "hash", "digest"):
                token = re.split(rb"\s+", payload.strip(), maxsplit=1)[0].decode("ascii", errors="replace").lower()
                algorithm = {"md5": "md5", "sha1": "sha1", "hash": "sha256", "digest": "sha256"}[section_type]
                length = {"md5": 32, "sha1": 40, "sha256": 64}[algorithm]
                if len(token) == length and _HEX.fullmatch(token):
                    declared_hashes.setdefault(algorithm, token)
            if next_offset <= offset or next_offset > len(raw):
                if next_offset != offset:
                    notes.append(f"E01 segment {position} has an invalid next-section offset")
                    integrity_ok = False
                break
            offset = next_offset
        else:
            notes.append(f"E01 segment {position} exceeds the section limit")
            integrity_ok = False
        if last_type not in ("done", "next"):
            notes.append(f"E01 segment {position} does not end in a next/done section")
            integrity_ok = False
        if last_type == "done" and position != len(segments):
            notes.append(f"E01 segment {position} is marked done but more segments were supplied")
            integrity_ok = False
        if last_type == "next" and position == len(segments):
            notes.append("the last E01 segment is marked next: the image continues in a segment that was not supplied")
            integrity_ok = False
        digests = hash_segments([raw])
        infos.append(
            E01SegmentInfo(
                number=number,
                size_bytes=len(raw),
                sections=tuple(sections),
                sha256=digests["sha256"],
                sha512=digests["sha512"],
            )
        )

    if not geometry:
        raise ValidationError("no E01 volume section with acquisition geometry was found")
    image_size = geometry["sector_count"] * geometry["bytes_per_sector"]
    if image_size > MAX_CAPACITY:
        raise ValidationError("E01 declared image size exceeds the supported capacity")
    acquired = None
    for key in ("acquired on", "acquisition time"):
        if key in fields:
            try:
                acquired = _timestamp(fields[key], key)
                break
            except ValidationError:
                notes.append(f"E01 field '{key}' is not a parseable timestamp; preserved as an unparsed note")
                notes.append(f"{key}: {fields[key][:120]}")
    return E01Metadata(
        segments=tuple(infos),
        case_number=fields.get("case number", ""),
        description=fields.get("description", ""),
        acquired_at=acquired,
        sector_count=geometry["sector_count"],
        bytes_per_sector=geometry["bytes_per_sector"],
        sectors_per_chunk=geometry["sectors_per_chunk"],
        chunk_count=geometry["chunk_count"],
        image_size_bytes=image_size,
        declared_hashes=declared_hashes,
        integrity_ok=integrity_ok,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# G-0007 - AFF4 zip container inspection


def _aff4_member(uri: str, volume_uri: str) -> str:
    prefix = volume_uri.rstrip("/") + "/"
    if uri.startswith(prefix):
        relative = uri[len(prefix):]
        return "/".join(quote(part, safe="") for part in relative.split("/") if part)
    return quote(uri, safe="")


def _aff4_read(zip_file: zipfile.ZipFile, name: str) -> bytes:
    info = zip_file.getinfo(name)
    if info.file_size > MAX_SEGMENT_BYTES:
        raise ValidationError(f"AFF4 component {name} is too large")
    with zip_file.open(name) as stream:
        data = stream.read(MAX_SEGMENT_BYTES + 1)
    if len(data) > MAX_SEGMENT_BYTES:
        raise ValidationError(f"AFF4 component {name} is too large")
    return data


def inspect_aff4(data: bytes) -> dict[str, Any]:
    """Validate the components declared by an AFF4 zip container (G-0007).

    Requirements checked: volume URI in the zip comment or ``container.description``,
    a parseable ``information.turtle``, version 1.x, declared hash widths, and
    presence plus CRC of every referenced bevy/index component. Image data is
    never decompressed and no hash is claimed to cover decoded image bytes.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("AFF4 data must be bytes")
    data = bytes(data)
    if not data or len(data) > MAX_BYTES:
        raise ValidationError("AFF4 data is empty or exceeds the 128 MiB inspection limit")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ValidationError(f"invalid AFF4 zip container: {exc}") from exc
    reasons: list[str] = []
    infos = [info for info in archive.infolist() if not info.is_dir()]
    if len(infos) > MAX_COMPONENTS:
        raise ValidationError("AFF4 container has too many components")
    names = {info.filename for info in infos}
    if sum(info.file_size for info in infos) > MAX_BYTES:
        raise ValidationError("AFF4 components exceed the 128 MiB inspection limit")

    volume_uri = ""
    try:
        volume_uri = archive.comment.decode("utf-8", errors="replace").strip()
    except (AttributeError, UnicodeError):
        pass
    if "container.description" in names:
        description = _aff4_read(archive, "container.description").decode("utf-8", errors="replace").strip()
        if not volume_uri:
            volume_uri = description
        elif description != volume_uri:
            reasons.append("container.description disagrees with the zip comment volume URI")
    if not _AFF4_URI.fullmatch(volume_uri):
        reasons.append("no valid aff4:// volume URI in the zip comment or container.description")

    version: dict[str, str] = {}
    if "version.txt" in names:
        for line in _aff4_read(archive, "version.txt").decode("utf-8", errors="replace").splitlines():
            key, separator, value = line.partition("=")
            if separator:
                version[key.strip().lower()] = value.strip()[:MAX_TEXT]
        if version.get("major") != "1":
            reasons.append(f"unsupported AFF4 major version: {version.get('major', 'unknown')}")
    else:
        reasons.append("AFF4 container has no version.txt")

    if "information.turtle" not in names:
        reasons.append("AFF4 container has no information.turtle metadata")
        turtle = ""
    else:
        turtle = _aff4_read(archive, "information.turtle").decode("utf-8", errors="replace")
    if len(turtle) > 2 * 1024 * 1024:
        raise ValidationError("information.turtle is too large")

    subjects: dict[str, dict[str, Any]] = {}
    subject_pattern = re.compile(r"^[ \t]*<([^>]+)>[ \t]*(.*?)(?=^[ \t]*<|\Z)", re.S | re.M)
    for match in subject_pattern.finditer(turtle):
        uri, body = match.group(1), match.group(2)
        record = subjects.setdefault(
            uri,
            {"uri": uri, "types": set(), "size_bytes": None, "chunk_size_bytes": None, "compression": "", "data_stream": "", "hashes": {}},
        )
        types = re.search(r"\ba\s+([^.;]+)", body)
        if types:
            record["types"].update(item.strip() for item in types.group(1).split(","))
        size = re.search(r'aff4:size\s+"(\d+)"\^\^xsd:(?:long|int)', body)
        if size:
            record["size_bytes"] = _integer(int(size.group(1)), "aff4:size", 0, MAX_CAPACITY)
        chunk = re.search(r'aff4:chunkSize\s+"(\d+)"', body)
        if chunk:
            record["chunk_size_bytes"] = _integer(int(chunk.group(1)), "aff4:chunkSize", 512, MAX_BLOCK_BYTES)
        compression = re.search(r"aff4:compressionMethod\s+<([^>]+)>", body)
        if compression:
            record["compression"] = compression.group(1)[:MAX_TEXT]
        stream = re.search(r"aff4:dataStream\s+<([^>]+)>", body)
        if stream:
            record["data_stream"] = stream.group(1)[:MAX_TEXT]
        for digest in re.finditer(r'aff4:hash\s+"([0-9a-fA-F]+)"\^\^aff4:(MD5|SHA1|SHA256|SHA512|blake2b)', body, re.I):
            algorithm = digest.group(2).lower()
            width = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128, "blake2b": 128}[algorithm]
            value = digest.group(1).lower()
            if len(value) != width:
                reasons.append(f"AFF4 hash for {algorithm} has an unexpected width")
            else:
                record["hashes"].setdefault(algorithm, value)

    streams: list[dict[str, Any]] = []
    expected_members: set[str] = set()
    image_size = None
    for uri, record in sorted(subjects.items()):
        types = set(record["types"])
        if any(item.endswith(":Image") or item.endswith(":DiskImage") for item in types):
            if record["size_bytes"] is not None and image_size is None:
                image_size = record["size_bytes"]
        if any(item.endswith(":ImageStream") or item.endswith(":Map") for item in types):
            if record["size_bytes"] is None:
                reasons.append(f"AFF4 stream {uri} has no aff4:size")
            base = _aff4_member(uri, volume_uri) if volume_uri else ""
            if base:
                expected_members.add(base)
                children = [name for name in names if name.startswith(base + "/")]
                if base not in names and not children:
                    reasons.append(f"AFF4 component for {uri} is missing from the zip container")
                index_name = base + ".index"
                if index_name not in names and not any(name.endswith(".index") for name in children):
                    reasons.append(f"AFF4 index component for {uri} is missing from the zip container")
        streams.append(
            {
                "uri": uri,
                "types": sorted(types),
                "size_bytes": record["size_bytes"],
                "chunk_size_bytes": record["chunk_size_bytes"],
                "compression": record["compression"],
                "data_stream": record["data_stream"],
                "hashes": record["hashes"],
            }
        )
    if not streams:
        reasons.append("information.turtle declares no AFF4 objects")

    components: list[dict[str, Any]] = []
    for info in infos:
        digest = {algorithm: hashlib.new(algorithm) for algorithm in ALGORITHMS}
        crc = 0
        try:
            with archive.open(info) as stream:
                while True:
                    chunk = stream.read(_MAX_CHUNK)
                    if not chunk:
                        break
                    crc = zlib.crc32(chunk, crc)
                    for value in digest.values():
                        value.update(chunk)
        except (zipfile.BadZipFile, OSError, RuntimeError):
            reasons.append(f"AFF4 component {info.filename} failed its CRC check")
            crc_ok = False
        else:
            crc_ok = crc & 0xFFFFFFFF == info.CRC
            if not crc_ok:
                reasons.append(f"AFF4 component {info.filename} failed its CRC check")
        components.append(
            {
                "name": info.filename,
                "size_bytes": info.file_size,
                "crc_ok": crc_ok,
                "sha256": digest["sha256"].hexdigest(),
                "sha512": digest["sha512"].hexdigest(),
            }
        )
    archive.close()
    return {
        "format": "AFF4",
        "valid": not reasons,
        "reasons": reasons,
        "volume_uri": volume_uri,
        "version": version,
        "image_size_bytes": image_size,
        "streams": streams,
        "components": components,
        "declared_components": sorted(expected_members),
        "note": "Container metadata and component CRCs are checked; compressed image chunks are not decoded.",
    }
