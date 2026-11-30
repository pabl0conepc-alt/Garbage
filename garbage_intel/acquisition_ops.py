"""Operational planning and package verification for area 01 (G-0035 … G-0050).

Sixteen catalogue ideas are implemented here without touching any existing
public API, the database, the HTTP layer or the web application:

* G-0035 duration estimated from a caller-measured, non-destructive sample;
* G-0036 storage estimate for indices and verification copies;
* G-0037 acquisition destination on a volume separate from the database;
* G-0038 immutable, per-case block references with logical deduplication;
* G-0039 identical-block detection that keeps independent copies possible;
* G-0040 configurable retention policy for originals, copies and derivatives;
* G-0041 authorised destruction record for a working copy (never an original);
* G-0042 original / working copy / derivative lineage model;
* G-0043 read-only gate that refuses analyzer writes to the original path;
* G-0044 read-only mount policy based on an explicit allow-list of tools;
* G-0045 mount record with command, tool, version and options;
* G-0046 truncation preflight before specialised parsers run;
* G-0047 declared-versus-internal size consistency;
* G-0048 independent validation copy compared by hash;
* G-0049 export receipt with exact paths, sizes and hashes;
* G-0050 minimal offline verifier for acquisition packages.

The module is standard-library only and strictly local: it never opens a
socket, runs a subprocess, edits an original evidence file or touches the
GARBAGE database. Inputs are values already collected by the caller, bytes
already held in memory, or streams/handles the caller owns. The few helpers
that touch the filesystem only read metadata or file contents from a caller
supplied path and never create, rename or delete anything. Nothing here
performs a destruction, a mount or an acquisition: those produce records and
decisions for a separate, explicitly authorised operator action.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

from .errors import ValidationError

__all__ = [
    "AcquisitionDestination",
    "AcquisitionPlanningError",
    "AddBlockResult",
    "ApprovedMountTool",
    "BlockComparison",
    "BlockRef",
    "BlockRecord",
    "CopyComparison",
    "DestinationCheck",
    "DestructionAuthorization",
    "DestructionCheck",
    "Derivative",
    "DurationEstimate",
    "EvidenceLineage",
    "ExportItem",
    "ExportReceipt",
    "ExportReceiptCheck",
    "HashResult",
    "ImagePreflight",
    "MountAuthorization",
    "MountRecord",
    "MountRequest",
    "OriginalEvidence",
    "OriginalEvidenceWriteError",
    "PackageVerification",
    "RetentionItem",
    "AcquisitionRetentionPolicy", "RetentionPolicy",
    "RetentionReview",
    "StoragePlan",
    "StoreStats",
    "ThroughputSample",
    "ValidationCopy",
    "WorkingCopy",
    "assert_analyzer_target_allowed",
    "assert_no_original_write",
    "assert_parseable",
    "assert_separate_destination",
    "authorize_destruction",
    "authorize_mount",
    "build_export_receipt",
    "build_mount_record",
    "build_package_manifest",
    "check_destination",
    "check_destruction",
    "compare_image_blocks",
    "compare_validation_streams",
    "estimate_duration",
    "hash_readable",
    "human_bytes",
    "measured_rate",
    "plan_storage",
    "preflight_bytes",
    "preflight_image",
    "probe_volume_id",
    "record_validation_copy",
    "render_export_receipt",
    "render_mount_command",
    "render_package_verification",
    "render_storage_plan",
    "review_retention",
    "sample_throughput",
    "verifier_script",
    "verify_export_receipt",
    "verify_acquisition_package", "verify_package",
]

MAX_BYTES = (1 << 63) - 1
MAX_TEXT = 300
MAX_PATH = 4096
MAX_ITEMS = 2048
MAX_SAMPLE_BYTES = 64 * 1024 * 1024
MAX_PACKAGE_FILE_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_SAMPLE_BYTES = 1024 * 1024
DEFAULT_CHUNK_BYTES = 1024 * 1024
DEFAULT_INDEX_PERCENT = 10
DEFAULT_RESERVE_PERCENT = 5
DEFAULT_VERIFICATION_COPIES = 1
MAX_VERIFICATION_COPIES = 8
MAX_RETENTION_DAYS = 36500
PACKAGE_MANIFEST_NAME = "acquisition-manifest.json"
PACKAGE_VERIFIER_NAME = "verify.py"
PACKAGE_SCHEMA_VERSION = 1
ALGORITHMS = ("sha256", "sha512")
DIGEST_LENGTHS = {"sha256": 64, "sha512": 128}
MOUNT_WRITE_TOKENS = frozenset(
    {"-w", "--rw", "rw", "-o=rw", "--read-write", "read-write", "readwrite"}
)
_HEX = re.compile(r"[0-9a-fA-F]+\Z")
_DRIVE = re.compile(r"^[A-Za-z]:")


class AcquisitionPlanningError(ValidationError):
    """Invalid planning input or an operation refused by a local policy."""


class OriginalEvidenceWriteError(AcquisitionPlanningError):
    """An analyzer tried to write to the preserved original evidence path."""

    code = "ORIGINAL_EVIDENCE_WRITE"


# ---------------------------------------------------------------------------
# Small, dependency-free helpers


def _text(value: Any, field: str, *, max_length: int = MAX_TEXT, required: bool = True) -> str:
    if not isinstance(value, str):
        raise AcquisitionPlanningError(f"{field} must be a string")
    text = value.strip()
    if required and not text:
        raise AcquisitionPlanningError(f"{field} must not be empty")
    if len(text) > max_length:
        raise AcquisitionPlanningError(f"{field} exceeds {max_length} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise AcquisitionPlanningError(f"{field} contains control characters")
    return text


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AcquisitionPlanningError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise AcquisitionPlanningError(
            f"{field} must be between {minimum} and {maximum}"
        )
    return value


def _optional_integer(
    value: Any, field: str, minimum: int, maximum: int
) -> int | None:
    if value is None:
        return None
    return _integer(value, field, minimum, maximum)


def _number(value: Any, field: str, *, positive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AcquisitionPlanningError(f"{field} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise AcquisitionPlanningError(f"{field} must be finite")
    if positive and number <= 0:
        raise AcquisitionPlanningError(f"{field} must be greater than zero")
    return number


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise AcquisitionPlanningError(f"{field} must be a boolean")
    return value


def _digest(value: Any, field: str, algorithm: str = "sha256") -> str:
    text = _text(value, field, max_length=128)
    length = DIGEST_LENGTHS[algorithm]
    if len(text) != length or not _HEX.fullmatch(text):
        raise AcquisitionPlanningError(f"{field} must be {length} hex characters")
    return text.lower()


def _algorithm(value: Any) -> str:
    if not isinstance(value, str) or value not in ALGORITHMS:
        raise AcquisitionPlanningError(
            "algorithm must be one of: " + ", ".join(ALGORITHMS)
        )
    return value


def _timestamp(value: Any, field: str) -> str:
    """Validate an ISO 8601 value with an offset and normalise it to UTC."""
    text = _text(value, field, max_length=64)
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise AcquisitionPlanningError(
            f"{field} must be an ISO 8601 timestamp with an offset"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AcquisitionPlanningError(f"{field} must include a time zone offset")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _as_datetime(value: Any, field: str) -> datetime:
    return datetime.fromisoformat(_timestamp(value, field).replace("Z", "+00:00"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _identifier(value: Any, field: str) -> str:
    text = _text(value, field, max_length=200)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", text):
        raise AcquisitionPlanningError(f"{field} has unsupported characters")
    return text


def _relative_path(value: Any, field: str) -> str:
    """Return a safe POSIX-style relative path (no traversal, no drives)."""
    if not isinstance(value, (str, os.PathLike)):
        raise AcquisitionPlanningError(f"{field} must be a path")
    text = os.fspath(value)
    if isinstance(text, bytes):
        raise AcquisitionPlanningError(f"{field} must be text, not bytes")
    if not text or "\x00" in text or "\\" in text:
        raise AcquisitionPlanningError(f"{field} must be a relative POSIX path")
    if len(text) > MAX_PATH:
        raise AcquisitionPlanningError(f"{field} exceeds {MAX_PATH} characters")
    if _DRIVE.match(text) or PurePosixPath(text).is_absolute():
        raise AcquisitionPlanningError(f"{field} must not be absolute")
    parts = PurePosixPath(text).parts
    if not parts or any(part in ("..", ".") for part in parts):
        raise AcquisitionPlanningError(f"{field} must not contain traversal segments")
    return text


def _directory(value: Any) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise AcquisitionPlanningError("directory must be a path")
    text = os.fspath(value)
    if isinstance(text, bytes) or "\x00" in text:
        raise AcquisitionPlanningError("directory must be a text path")
    path = Path(os.path.expanduser(text))
    if not path.is_dir():
        raise AcquisitionPlanningError("directory does not exist or is not a directory")
    return path.resolve()


def _file_in(root: Path, relative: str) -> Path:
    candidate = root / relative
    try:
        candidate.resolve().relative_to(root)
    except ValueError as exc:
        raise AcquisitionPlanningError("path escapes the package directory") from exc
    # Check every component: a symlinked parent directory was previously
    # accepted even though the documented package policy rejects symlinks.
    prefix = root
    for part in PurePosixPath(relative).parts:
        prefix = prefix / part
        if prefix.is_symlink():
            raise AcquisitionPlanningError("symlinks are not accepted in a package")
    return candidate


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def human_bytes(value: int) -> str:
    """Render a byte count with binary units, without floats for byte values."""
    number = _integer(value, "bytes", 0, MAX_BYTES)
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    amount = float(number)
    index = 0
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024
        index += 1
    if index == 0:
        return f"{number} B"
    return f"{amount:.1f} {units[index]}"


# ---------------------------------------------------------------------------
# G-0035: duration from a measured sample


@dataclass(frozen=True)
class ThroughputSample:
    """Bytes read during a measured, non-destructive sample (G-0035)."""

    bytes_read: int
    elapsed_seconds: float
    label: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "bytes_read", _integer(self.bytes_read, "bytes_read", 1, MAX_BYTES)
        )
        object.__setattr__(
            self,
            "elapsed_seconds",
            _number(self.elapsed_seconds, "elapsed_seconds", positive=True),
        )
        object.__setattr__(
            self, "label", _text(self.label, "label", required=False)
        )

    @property
    def bytes_per_second(self) -> float:
        return self.bytes_read / self.elapsed_seconds

    def as_dict(self) -> dict[str, Any]:
        return {
            "bytes_read": self.bytes_read,
            "elapsed_seconds": self.elapsed_seconds,
            "bytes_per_second": self.bytes_per_second,
            "label": self.label,
        }


def sample_throughput(
    reader: Callable[[int, int], Any],
    *,
    sample_bytes: int = DEFAULT_SAMPLE_BYTES,
    offset: int = 0,
    label: str = "",
) -> ThroughputSample:
    """Measure a sample through a caller-owned read-only callable.

    ``reader(offset, length)`` must return the requested bytes from an
    already-open source. This module never opens a device, seeks a file or
    writes anything; it only times the callback and checks the returned
    length. A short read is an error, never an excuse to extrapolate.
    """
    if not callable(reader):
        raise AcquisitionPlanningError("reader must be callable")
    size = _integer(sample_bytes, "sample_bytes", 1, MAX_SAMPLE_BYTES)
    start_offset = _integer(offset, "offset", 0, MAX_BYTES)
    started = time.perf_counter()
    data = reader(start_offset, size)
    elapsed = time.perf_counter() - started
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise AcquisitionPlanningError("reader must return bytes")
    actual = len(data)
    if actual != size:
        raise AcquisitionPlanningError(
            f"reader returned {actual} of {size} requested sample byte(s)"
        )
    return ThroughputSample(actual, max(elapsed, 1e-9), label)


def measured_rate(samples: Iterable[ThroughputSample]) -> float:
    """Weighted rate: total sampled bytes divided by total sampled seconds."""
    collected = tuple(samples)
    if not collected:
        raise AcquisitionPlanningError("at least one throughput sample is required")
    if any(not isinstance(item, ThroughputSample) for item in collected):
        raise AcquisitionPlanningError("samples must be ThroughputSample instances")
    total_bytes = sum(item.bytes_read for item in collected)
    total_seconds = sum(item.elapsed_seconds for item in collected)
    if total_bytes <= 0 or total_seconds <= 0:
        raise AcquisitionPlanningError("samples do not describe a positive rate")
    return total_bytes / total_seconds


@dataclass(frozen=True)
class DurationEstimate:
    """Derived estimate (never a promise) for an acquisition (G-0035)."""

    total_bytes: int
    rate_bytes_per_second: float
    estimated_seconds: float
    overhead_seconds: float = 0.0
    sample_count: int = 1
    basis: str = "measured_sample"

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "rate_bytes_per_second": self.rate_bytes_per_second,
            "estimated_seconds": self.estimated_seconds,
            "overhead_seconds": self.overhead_seconds,
            "sample_count": self.sample_count,
            "basis": self.basis,
        }


def estimate_duration(
    total_bytes: int,
    samples: Iterable[ThroughputSample],
    *,
    overhead_seconds: float = 0.0,
) -> DurationEstimate:
    """Estimate duration from sampled throughput plus optional fixed overhead."""
    size = _integer(total_bytes, "total_bytes", 1, MAX_BYTES)
    overhead = _number(overhead_seconds, "overhead_seconds")
    if overhead < 0:
        raise AcquisitionPlanningError("overhead_seconds must not be negative")
    collected = tuple(samples)
    rate = measured_rate(collected)
    return DurationEstimate(size, rate, size / rate + overhead, overhead, len(collected))


# ---------------------------------------------------------------------------
# G-0036: additional space for indices and verification


@dataclass(frozen=True)
class StoragePlan:
    """Space needed for evidence plus temporary and verification data."""

    image_bytes: int
    index_bytes: int
    verification_bytes: int
    block_map_bytes: int = 0
    reserve_bytes: int = 0

    @property
    def total_bytes(self) -> int:
        return (
            self.image_bytes
            + self.index_bytes
            + self.verification_bytes
            + self.block_map_bytes
            + self.reserve_bytes
        )

    @property
    def additional_bytes(self) -> int:
        return self.total_bytes - self.image_bytes

    def as_dict(self) -> dict[str, Any]:
        return {
            "image_bytes": self.image_bytes,
            "index_bytes": self.index_bytes,
            "verification_bytes": self.verification_bytes,
            "block_map_bytes": self.block_map_bytes,
            "reserve_bytes": self.reserve_bytes,
            "total_bytes": self.total_bytes,
            "additional_bytes": self.additional_bytes,
        }


def _percent(value: int, amount: int, field: str) -> int:
    rate = _integer(value, field, 0, 100)
    return (amount * rate + 99) // 100


def plan_storage(
    image_bytes: int,
    *,
    index_percent: int = DEFAULT_INDEX_PERCENT,
    verification_copies: int = DEFAULT_VERIFICATION_COPIES,
    block_map_bytes: int = 0,
    reserve_percent: int = DEFAULT_RESERVE_PERCENT,
) -> StoragePlan:
    """Calculate temporary-index and verification space (G-0036).

    Percentages use ceiling arithmetic so small images never round down to a
    free index. No free-space probe is performed here: callers combine this
    plan with a destination check (G-0037) before starting an acquisition.
    """
    size = _integer(image_bytes, "image_bytes", 0, MAX_BYTES)
    copies = _integer(
        verification_copies, "verification_copies", 0, MAX_VERIFICATION_COPIES
    )
    block_map = _integer(block_map_bytes, "block_map_bytes", 0, MAX_BYTES)
    index = _percent(index_percent, size, "index_percent")
    reserve = _percent(reserve_percent, size, "reserve_percent")
    verification = size * copies
    total = size + index + verification + block_map + reserve
    if total > MAX_BYTES:
        raise AcquisitionPlanningError("storage plan exceeds the supported byte limit")
    return StoragePlan(size, index, verification, block_map, reserve)


def render_storage_plan(plan: StoragePlan) -> str:
    """Render the G-0036 estimate as a plain, deterministic text table."""
    if not isinstance(plan, StoragePlan):
        raise AcquisitionPlanningError("plan must be a StoragePlan")
    rows = (
        ("imagem", plan.image_bytes),
        ("indices temporarios", plan.index_bytes),
        ("copias de verificacao", plan.verification_bytes),
        ("mapa de blocos", plan.block_map_bytes),
        ("reserva", plan.reserve_bytes),
        ("total necessario", plan.total_bytes),
        ("espaco adicional", plan.additional_bytes),
    )
    return "\n".join(f"{label}: {human_bytes(value)}" for label, value in rows)


# ---------------------------------------------------------------------------
# G-0037: destination on a separate volume


@dataclass(frozen=True)
class AcquisitionDestination:
    """Declared acquisition destination and optional observed volume ids."""

    path: str
    volume_id: int | None = None
    database_volume_id: int | None = None
    declared_separate: bool = True
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _text(self.path, "path", max_length=MAX_PATH))
        object.__setattr__(
            self, "volume_id", _optional_integer(self.volume_id, "volume_id", 0, MAX_BYTES)
        )
        object.__setattr__(
            self,
            "database_volume_id",
            _optional_integer(self.database_volume_id, "database_volume_id", 0, MAX_BYTES),
        )
        object.__setattr__(
            self, "declared_separate", _boolean(self.declared_separate, "declared_separate")
        )
        object.__setattr__(self, "notes", _text(self.notes, "notes", required=False))


def probe_volume_id(path: Any) -> int | None:
    """Return ``st_dev`` for a path, or ``None`` if it cannot be observed.

    Metadata only: nothing is created, changed or mounted. Absent or
    unsupported paths simply report ``None`` so the caller can supply the
    volume id itself (for example from a policy record).
    """
    if not isinstance(path, (str, os.PathLike)):
        raise AcquisitionPlanningError("path must be a path")
    text = os.fspath(path)
    if isinstance(text, bytes) or "\x00" in text:
        raise AcquisitionPlanningError("path must be a text path")
    try:
        return os.stat(os.path.expanduser(text)).st_dev
    except (OSError, ValueError):
        return None


@dataclass(frozen=True)
class DestinationCheck:
    """Result of comparing destination and database volumes."""

    path: str
    volume_id: int | None
    database_volume_id: int | None
    separate: bool | None
    ok: bool
    issues: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "volume_id": self.volume_id,
            "database_volume_id": self.database_volume_id,
            "separate": self.separate,
            "ok": self.ok,
            "issues": list(self.issues),
        }


def check_destination(destination: AcquisitionDestination) -> DestinationCheck:
    """Decide whether the declared destination is on another volume (G-0037)."""
    if not isinstance(destination, AcquisitionDestination):
        raise AcquisitionPlanningError("destination must be an AcquisitionDestination")
    issues: list[str] = []
    if destination.volume_id is None or destination.database_volume_id is None:
        separate = None
        if destination.declared_separate:
            issues.append("volume id of the destination or of the database is unknown")
    else:
        separate = destination.volume_id != destination.database_volume_id
        if not separate and destination.declared_separate:
            issues.append("acquisition destination shares the database volume")
    ok = (not destination.declared_separate) or separate is True
    return DestinationCheck(
        destination.path,
        destination.volume_id,
        destination.database_volume_id,
        separate,
        ok,
        tuple(issues),
    )


def assert_separate_destination(destination: AcquisitionDestination) -> DestinationCheck:
    """Refuse to start an acquisition when the separate-volume rule is broken."""
    result = check_destination(destination)
    if not result.ok:
        raise AcquisitionPlanningError("; ".join(result.issues))
    return result


# ---------------------------------------------------------------------------
# G-0038: immutable, per-case block references


@dataclass(frozen=True)
class BlockRef:
    """One immutable reference from a case to a content-addressed block."""

    case_id: str
    ordinal: int
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "case_id", _identifier(self.case_id, "case_id"))
        object.__setattr__(self, "ordinal", _integer(self.ordinal, "ordinal", 0, MAX_ITEMS))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 1, MAX_BYTES)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "ordinal": self.ordinal,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class BlockRecord:
    """A block stored once, identified by its SHA-256 digest."""

    sha256: str
    size_bytes: int
    first_case_id: str
    ref_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "first_case_id": self.first_case_id,
            "ref_count": self.ref_count,
        }


@dataclass(frozen=True)
class AddBlockResult:
    ref: BlockRef
    is_new_block: bool
    stored_bytes_delta: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref.as_dict(),
            "is_new_block": self.is_new_block,
            "stored_bytes_delta": self.stored_bytes_delta,
        }


@dataclass(frozen=True)
class StoreStats:
    distinct_blocks: int
    references: int
    logical_bytes: int
    stored_bytes: int
    saved_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "distinct_blocks": self.distinct_blocks,
            "references": self.references,
            "logical_bytes": self.logical_bytes,
            "stored_bytes": self.stored_bytes,
            "saved_bytes": self.saved_bytes,
        }


class DeduplicatedBlockStore:
    """In-memory content-addressed block index with immutable case references.

    Deduplication is *logical*: equal blocks share one stored entry, but every
    case keeps its own reference and its own independent preserved copy
    outside this index. There is deliberately no ``remove`` or ``replace``
    method, so references recorded for a case cannot be rewritten.
    """

    def __init__(self) -> None:
        self._blocks: dict[str, tuple[int, str]] = {}
        self._refs: dict[tuple[str, int], BlockRef] = {}

    def add(
        self, case_id: str, ordinal: int, digest: str, size_bytes: int
    ) -> AddBlockResult:
        ref = BlockRef(case_id, ordinal, digest, size_bytes)
        key = (ref.case_id, ref.ordinal)
        previous = self._refs.get(key)
        if previous is not None:
            if previous.sha256 != ref.sha256 or previous.size_bytes != ref.size_bytes:
                raise AcquisitionPlanningError(
                    "case block references are immutable and cannot be replaced"
                )
            return AddBlockResult(previous, False, 0)
        known = self._blocks.get(ref.sha256)
        if known is not None and known[0] != ref.size_bytes:
            raise AcquisitionPlanningError(
                "the same digest cannot describe two different block sizes"
            )
        is_new = known is None
        if is_new:
            self._blocks[ref.sha256] = (ref.size_bytes, ref.case_id)
        self._refs[key] = ref
        return AddBlockResult(ref, is_new, ref.size_bytes if is_new else 0)

    def refs(self, case_id: str) -> tuple[BlockRef, ...]:
        identifier = _identifier(case_id, "case_id")
        return tuple(
            sorted(
                (ref for ref in self._refs.values() if ref.case_id == identifier),
                key=lambda item: item.ordinal,
            )
        )

    def block(self, digest: str) -> BlockRecord | None:
        sha256 = _digest(digest, "sha256")
        known = self._blocks.get(sha256)
        if known is None:
            return None
        count = sum(1 for ref in self._refs.values() if ref.sha256 == sha256)
        return BlockRecord(sha256, known[0], known[1], count)

    def stats(self) -> StoreStats:
        logical = sum(ref.size_bytes for ref in self._refs.values())
        stored = sum(size for size, _ in self._blocks.values())
        return StoreStats(
            len(self._blocks), len(self._refs), logical, stored, logical - stored
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "blocks": [self.block(digest).as_dict() for digest in sorted(self._blocks)],
            "refs": [ref.as_dict() for _, ref in sorted(self._refs.items())],
            "stats": self.stats().as_dict(),
        }


# ---------------------------------------------------------------------------
# G-0039: comparing blocks without discarding independent copies


@dataclass(frozen=True)
class BlockComparison:
    """Structural block comparison; both images are preserved independently."""

    image_a: str
    image_b: str
    same_position: tuple[tuple[int, str], ...]
    moved: tuple[tuple[int, int, str], ...]
    only_a: tuple[tuple[int, str], ...]
    only_b: tuple[tuple[int, str], ...]
    shared_hashes: tuple[str, ...]
    independent_copies_preserved: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "image_a": self.image_a,
            "image_b": self.image_b,
            "same_position": [list(item) for item in self.same_position],
            "moved": [list(item) for item in self.moved],
            "only_a": [list(item) for item in self.only_a],
            "only_b": [list(item) for item in self.only_b],
            "shared_hashes": list(self.shared_hashes),
            "independent_copies_preserved": self.independent_copies_preserved,
        }


def _block_map(value: Mapping[int, str], field: str) -> dict[int, str]:
    if not isinstance(value, Mapping):
        raise AcquisitionPlanningError(f"{field} must be a mapping of ordinal to digest")
    if len(value) > MAX_ITEMS:
        raise AcquisitionPlanningError(f"{field} exceeds {MAX_ITEMS} block(s)")
    result: dict[int, str] = {}
    for ordinal, digest in value.items():
        result[_integer(ordinal, f"{field} ordinal", 0, MAX_ITEMS)] = _digest(
            digest, f"{field} digest"
        )
    return result


def compare_image_blocks(
    image_a: Mapping[int, str],
    image_b: Mapping[int, str],
    *,
    a_id: str = "a",
    b_id: str = "b",
) -> BlockComparison:
    """Find identical blocks at the same and at different ordinals (G-0039).

    This is a report only: matching digests never delete, merge or rewrite a
    copy. Each image keeps its own bytes and its own hash list, so an
    independent preservation of both images remains possible.
    """
    first = _block_map(image_a, "image_a")
    second = _block_map(image_b, "image_b")
    name_a = _identifier(a_id, "a_id")
    name_b = _identifier(b_id, "b_id")
    same = tuple(
        sorted((ordinal, first[ordinal]) for ordinal in first.keys() & second.keys()
               if first[ordinal] == second[ordinal])
    )
    shared = set(first.values()) & set(second.values())
    moved_list: list[tuple[int, int, str]] = []
    for digest in sorted(shared):
        positions_a = sorted(o for o, value in first.items() if value == digest)
        positions_b = sorted(o for o, value in second.items() if value == digest)
        if not any(o in positions_b for o in positions_a):
            moved_list.append((positions_a[0], positions_b[0], digest))
    return BlockComparison(
        name_a,
        name_b,
        same,
        tuple(moved_list),
        tuple(sorted((o, value) for o, value in first.items() if value not in shared)),
        tuple(sorted((o, value) for o, value in second.items() if value not in shared)),
        tuple(sorted(shared)),
    )


# ---------------------------------------------------------------------------
# G-0040 / G-0041: retention and authorised destruction


@dataclass(frozen=True)
class AcquisitionRetentionPolicy:
    """Configurable retention windows for each evidence role (G-0040)."""

    case_id: str
    raw_days: int | None = None
    working_copy_days: int | None = None
    derivative_days: int | None = None
    basis: str = "acquired_at"
    enabled: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "case_id", _identifier(self.case_id, "case_id"))
        for field_name in ("raw_days", "working_copy_days", "derivative_days"):
            object.__setattr__(
                self,
                field_name,
                _optional_integer(
                    getattr(self, field_name), field_name, 1, MAX_RETENTION_DAYS
                ),
            )
        if all(
            getattr(self, field_name) is None
            for field_name in ("raw_days", "working_copy_days", "derivative_days")
        ):
            raise AcquisitionPlanningError("at least one retention window is required")
        if not isinstance(self.basis, str) or self.basis not in (
            "acquired_at",
            "last_verified",
        ):
            raise AcquisitionPlanningError(
                "basis must be one of: acquired_at, last_verified"
            )
        object.__setattr__(self, "enabled", _boolean(self.enabled, "enabled"))

    def days_for(self, kind: str) -> int | None:
        mapping = {
            "original": self.raw_days,
            "working_copy": self.working_copy_days,
            "derivative": self.derivative_days,
        }
        if kind not in mapping:
            raise AcquisitionPlanningError(f"unknown evidence role: {kind}")
        return mapping[kind]
RetentionPolicy = AcquisitionRetentionPolicy  # W8-FIX-01: compat alias for the pre-disambiguation name


@dataclass(frozen=True)
class RetentionItem:
    kind: str
    days: int | None
    age_days: int
    due_on: str | None
    due: bool
    action: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "days": self.days,
            "age_days": self.age_days,
            "due_on": self.due_on,
            "due": self.due,
            "action": self.action,
        }


@dataclass(frozen=True)
class RetentionReview:
    case_id: str
    as_of: str
    basis: str
    enabled: bool
    items: tuple[RetentionItem, ...]

    @property
    def due_kinds(self) -> tuple[str, ...]:
        return tuple(item.kind for item in self.items if item.due)

    def item(self, kind: str) -> RetentionItem:
        for entry in self.items:
            if entry.kind == kind:
                return entry
        raise AcquisitionPlanningError(f"unknown evidence role: {kind}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "as_of": self.as_of,
            "basis": self.basis,
            "enabled": self.enabled,
            "items": [item.as_dict() for item in self.items],
            "due_kinds": list(self.due_kinds),
        }


def review_retention(
    policy: AcquisitionRetentionPolicy,
    acquired_at: str,
    as_of: str,
    *,
    last_verified: str | None = None,
) -> RetentionReview:
    """Report which roles passed their retention window (G-0040).

    This is a review, not a deletion: a due item only becomes eligible for an
    explicit authorisation (G-0041). No file is removed by this function.
    """
    if not isinstance(policy, AcquisitionRetentionPolicy):
        raise AcquisitionPlanningError("policy must be an AcquisitionRetentionPolicy")
    start = _as_datetime(acquired_at, "acquired_at")
    if policy.basis == "last_verified":
        if last_verified is None:
            raise AcquisitionPlanningError("last_verified is required for this basis")
        start = _as_datetime(last_verified, "last_verified")
    moment = _as_datetime(as_of, "as_of")
    age = max((moment.date() - start.date()).days, 0)
    items: list[RetentionItem] = []
    for kind in ("original", "working_copy", "derivative"):
        days = policy.days_for(kind)
        if days is None:
            due = False
            due_on = None
        else:
            due = policy.enabled and age >= days
            due_on = (start.date() + timedelta(days=days)).isoformat()
        action = (
            "review_for_authorized_destruction"
            if due
            else ("retain" if policy.enabled else "policy_paused")
        )
        items.append(RetentionItem(kind, days, age, due_on, due, action))
    return RetentionReview(policy.case_id, _timestamp(as_of, "as_of"), policy.basis, policy.enabled, tuple(items))


@dataclass(frozen=True)
class DestructionAuthorization:
    """Authorisation to destroy a working copy or a derivative (G-0041).

    There are no person fields on purpose: the record identifies an
    authorisation scope and reason code, not an individual. ``original`` is
    never an accepted target. Issuing this record does not destroy anything.
    """

    authorization_id: str
    case_id: str
    target: str
    source_sha256: str
    reason_code: str
    authorized_at: str
    not_before: str
    policy_days: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "authorization_id", _identifier(self.authorization_id, "authorization_id")
        )
        object.__setattr__(self, "case_id", _identifier(self.case_id, "case_id"))
        if self.target not in ("working_copy", "derivative"):
            raise AcquisitionPlanningError(
                "destruction may only target a working copy or a derivative"
            )
        object.__setattr__(self, "source_sha256", _digest(self.source_sha256, "source_sha256"))
        object.__setattr__(self, "reason_code", _identifier(self.reason_code, "reason_code"))
        object.__setattr__(self, "authorized_at", _timestamp(self.authorized_at, "authorized_at"))
        object.__setattr__(self, "not_before", _timestamp(self.not_before, "not_before"))
        object.__setattr__(
            self, "policy_days", _integer(self.policy_days, "policy_days", 1, MAX_RETENTION_DAYS)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "authorization_id": self.authorization_id,
            "case_id": self.case_id,
            "target": self.target,
            "source_sha256": self.source_sha256,
            "reason_code": self.reason_code,
            "authorized_at": self.authorized_at,
            "not_before": self.not_before,
            "policy_days": self.policy_days,
        }


def authorize_destruction(
    policy: AcquisitionRetentionPolicy,
    review: RetentionReview,
    *,
    target: str,
    source_sha256: str,
    reason_code: str,
    authorization_id: str | None = None,
    authorized_at: str | None = None,
    not_before: str | None = None,
) -> DestructionAuthorization:
    """Create a destruction authorisation after the retention window elapsed."""
    if not isinstance(review, RetentionReview) or review.case_id != policy.case_id:
        raise AcquisitionPlanningError("review does not match the policy case")
    if target not in ("working_copy", "derivative"):
        raise AcquisitionPlanningError(
            "destruction may only target a working copy or a derivative"
        )
    item = review.item(target)
    if not item.due:
        raise AcquisitionPlanningError(f"{target} has not passed its retention window")
    identifier = authorization_id or uuid.uuid4().hex
    moment = authorized_at or _utc_now()
    effective = not_before or f"{item.due_on}T00:00:00Z"
    return DestructionAuthorization(
        identifier,
        policy.case_id,
        target,
        source_sha256,
        reason_code,
        moment,
        effective,
        item.days or 1,
    )


@dataclass(frozen=True)
class DestructionCheck:
    authorization_id: str
    allowed: bool
    reasons: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "authorization_id": self.authorization_id,
            "allowed": self.allowed,
            "reasons": list(self.reasons),
        }


def check_destruction(
    authorization: DestructionAuthorization,
    review: RetentionReview,
    *,
    as_of: str,
) -> DestructionCheck:
    """Check whether an authorisation is currently effective.

    The result is a decision only. No file or database row is deleted here.
    """
    if not isinstance(authorization, DestructionAuthorization):
        raise AcquisitionPlanningError("authorization must be a DestructionAuthorization")
    if not isinstance(review, RetentionReview) or review.case_id != authorization.case_id:
        raise AcquisitionPlanningError("review does not match the authorization case")
    moment = _as_datetime(as_of, "as_of")
    reasons: list[str] = []
    if authorization.target == "original":
        reasons.append("preserved originals cannot be destroyed by this policy")
    if authorization.target not in review.due_kinds:
        reasons.append("the retention window has not elapsed")
    if moment < _as_datetime(authorization.not_before, "not_before"):
        reasons.append("the authorization is not yet effective")
    return DestructionCheck(authorization.authorization_id, not reasons, tuple(reasons))


# ---------------------------------------------------------------------------
# G-0042 / G-0043: lineage and the read-only original gate


@dataclass(frozen=True)
class OriginalEvidence:
    """The preserved, immutable original (G-0042)."""

    storage_path: str
    sha256: str
    size_bytes: int
    acquired_at: str
    immutable: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "storage_path", _text(self.storage_path, "storage_path", max_length=MAX_PATH))
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES)
        )
        object.__setattr__(self, "acquired_at", _timestamp(self.acquired_at, "acquired_at"))
        if not self.immutable:
            raise AcquisitionPlanningError("the preserved original must be immutable")
        object.__setattr__(self, "immutable", True)


@dataclass(frozen=True)
class WorkingCopy:
    """A writable working copy derived from the preserved original."""

    storage_path: str
    sha256: str
    size_bytes: int
    derived_from: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "storage_path", _text(self.storage_path, "storage_path", max_length=MAX_PATH)
        )
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES)
        )
        object.__setattr__(self, "derived_from", _digest(self.derived_from, "derived_from"))


@dataclass(frozen=True)
class Derivative:
    """An analysis derivative with its source digest recorded (G-0042)."""

    storage_path: str
    sha256: str
    size_bytes: int
    source_sha256: str
    kind: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "storage_path", _text(self.storage_path, "storage_path", max_length=MAX_PATH)
        )
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES)
        )
        object.__setattr__(
            self, "source_sha256", _digest(self.source_sha256, "source_sha256")
        )
        object.__setattr__(self, "kind", _identifier(self.kind, "kind"))


@dataclass(frozen=True)
class EvidenceLineage:
    """Separates original, working copy and analysis derivatives (G-0042)."""

    case_id: str
    original: OriginalEvidence
    working_copy: WorkingCopy | None = None
    derivatives: tuple[Derivative, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "case_id", _identifier(self.case_id, "case_id"))
        if not isinstance(self.original, OriginalEvidence):
            raise AcquisitionPlanningError("original must be an OriginalEvidence")
        if self.working_copy is not None and not isinstance(self.working_copy, WorkingCopy):
            raise AcquisitionPlanningError("working_copy must be a WorkingCopy or None")
        if self.working_copy is not None:
            if self.working_copy.derived_from != self.original.sha256:
                raise AcquisitionPlanningError(
                    "the working copy must derive from the original digest"
                )
        if len(self.derivatives) > MAX_ITEMS:
            raise AcquisitionPlanningError(f"at most {MAX_ITEMS} derivatives are supported")
        sources = {self.original.sha256}
        if self.working_copy is not None:
            sources.add(self.working_copy.sha256)
        for item in self.derivatives:
            if not isinstance(item, Derivative):
                raise AcquisitionPlanningError("derivatives must be Derivative instances")
            if item.source_sha256 not in sources:
                raise AcquisitionPlanningError(
                    "a derivative must reference the original or the working copy"
                )

    def with_working_copy(self, working_copy: WorkingCopy) -> EvidenceLineage:
        """Return a new lineage; the original record is never modified."""
        if not isinstance(working_copy, WorkingCopy):
            raise AcquisitionPlanningError("working_copy must be a WorkingCopy")
        if working_copy.derived_from != self.original.sha256:
            raise AcquisitionPlanningError(
                "the working copy must derive from the original digest"
            )
        return EvidenceLineage(self.case_id, self.original, working_copy, self.derivatives)

    def add_derivative(self, derivative: Derivative) -> EvidenceLineage:
        """Return a new lineage with one more analysis derivative."""
        if not isinstance(derivative, Derivative):
            raise AcquisitionPlanningError("derivative must be a Derivative")
        sources = {self.original.sha256}
        if self.working_copy is not None:
            sources.add(self.working_copy.sha256)
        if derivative.source_sha256 not in sources:
            raise AcquisitionPlanningError(
                "a derivative must reference the original or the working copy"
            )
        return EvidenceLineage(
            self.case_id, self.original, self.working_copy, self.derivatives + (derivative,)
        )

    def paths_by_role(self) -> dict[str, str]:
        roles = {"original": self.original.storage_path}
        if self.working_copy is not None:
            roles["working_copy"] = self.working_copy.storage_path
        for item in self.derivatives:
            roles[f"derivative:{item.kind}"] = item.storage_path
        return roles

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "original": {
                "storage_path": self.original.storage_path,
                "sha256": self.original.sha256,
                "size_bytes": self.original.size_bytes,
                "acquired_at": self.original.acquired_at,
                "immutable": self.original.immutable,
            },
            "working_copy": None
            if self.working_copy is None
            else {
                "storage_path": self.working_copy.storage_path,
                "sha256": self.working_copy.sha256,
                "size_bytes": self.working_copy.size_bytes,
                "derived_from": self.working_copy.derived_from,
            },
            "derivatives": [
                {
                    "storage_path": item.storage_path,
                    "sha256": item.sha256,
                    "size_bytes": item.size_bytes,
                    "source_sha256": item.source_sha256,
                    "kind": item.kind,
                }
                for item in self.derivatives
            ],
        }


def _normal_path(value: Any, field: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise AcquisitionPlanningError(f"{field} must be a path")
    text = os.fspath(value)
    if isinstance(text, bytes) or "\x00" in text:
        raise AcquisitionPlanningError(f"{field} must be a text path")
    return Path(os.path.expanduser(text)).resolve(strict=False)


_WRITE_MODES = frozenset({"write", "append", "create", "delete", "rename"})


def assert_no_original_write(
    original_path: Any, target_path: Any, *, mode: str = "write"
) -> Path:
    """Refuse writes aimed at the original evidence path (G-0043).

    Paths are normalised (including symlink aliases) before comparison, so a
    different spelling of the same file cannot bypass the gate. ``read`` is
    always allowed. The function returns the normalised target path and makes
    no change to the filesystem.
    """
    if not isinstance(mode, str) or mode not in (_WRITE_MODES | {"read"}):
        raise AcquisitionPlanningError("mode must be read, write, append, create, delete or rename")
    target = _normal_path(target_path, "target_path")
    if mode == "read":
        return target
    original = _normal_path(original_path, "original_path")
    if target == original:
        raise OriginalEvidenceWriteError(
            "analyzers must not write to the preserved original evidence path"
        )
    return target


def assert_analyzer_target_allowed(
    lineage: EvidenceLineage, target_path: Any, *, mode: str = "write"
) -> Path:
    """Apply the G-0043 gate using the original path from a lineage."""
    if not isinstance(lineage, EvidenceLineage):
        raise AcquisitionPlanningError("lineage must be an EvidenceLineage")
    return assert_no_original_write(lineage.original.storage_path, target_path, mode=mode)


# ---------------------------------------------------------------------------
# G-0044 / G-0045: read-only mount policy and mount record


@dataclass(frozen=True)
class ApprovedMountTool:
    """An explicitly approved tool that supports a read-only flag (G-0044)."""

    name: str
    version: str
    read_only_flag: str
    approved: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _identifier(self.name, "name"))
        object.__setattr__(self, "version", _text(self.version, "version", max_length=80))
        object.__setattr__(
            self, "read_only_flag", _text(self.read_only_flag, "read_only_flag", max_length=80)
        )
        object.__setattr__(self, "approved", _boolean(self.approved, "approved"))


@dataclass(frozen=True)
class MountRequest:
    """Caller-supplied request to mount an already acquired image."""

    image_sha256: str
    tool_name: str
    options: tuple[str, ...]
    mount_point: str
    requested_at: str
    tool_version: str | None = None
    image_path: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "image_sha256", _digest(self.image_sha256, "image_sha256"))
        object.__setattr__(self, "tool_name", _identifier(self.tool_name, "tool_name"))
        options = tuple(self.options) if isinstance(self.options, (tuple, list)) else None
        if options is None or len(options) > 64:
            raise AcquisitionPlanningError("options must be a sequence of at most 64 strings")
        object.__setattr__(
            self, "options", tuple(_text(item, "option", max_length=120) for item in options)
        )
        object.__setattr__(
            self, "mount_point", _text(self.mount_point, "mount_point", max_length=MAX_PATH)
        )
        object.__setattr__(self, "requested_at", _timestamp(self.requested_at, "requested_at"))
        if self.tool_version is not None:
            object.__setattr__(
                self, "tool_version", _text(self.tool_version, "tool_version", max_length=80)
            )
        object.__setattr__(
            self, "image_path", _text(self.image_path, "image_path", max_length=MAX_PATH, required=False)
        )


@dataclass(frozen=True)
class MountAuthorization:
    """Decision produced by the local read-only mount policy."""

    authorization_id: str
    image_sha256: str
    tool_name: str
    tool_version: str | None
    options: tuple[str, ...]
    read_only: bool
    allowed: bool
    reasons: tuple[str, ...]
    mount_point: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "authorization_id": self.authorization_id,
            "image_sha256": self.image_sha256,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "options": list(self.options),
            "read_only": self.read_only,
            "allowed": self.allowed,
            "reasons": list(self.reasons),
            "mount_point": self.mount_point,
        }


def authorize_mount(
    request: MountRequest,
    tools: Mapping[str, ApprovedMountTool],
    *,
    authorization_id: str | None = None,
    original_path: Any = None,
) -> MountAuthorization:
    """Allow a mount only for an approved tool with an explicit read-only flag.

    No command is executed and no filesystem is mounted: this is a policy
    decision. A supplied ``original_path`` also prevents mounting the image
    directly onto the original evidence path (G-0043).
    """
    if not isinstance(request, MountRequest):
        raise AcquisitionPlanningError("request must be a MountRequest")
    if not isinstance(tools, Mapping):
        raise AcquisitionPlanningError("tools must be a mapping")
    tool = tools.get(request.tool_name)
    reasons: list[str] = []
    version: str | None = None
    read_only = False
    if tool is None:
        reasons.append("tool is not in the approved allow-list")
    elif not isinstance(tool, ApprovedMountTool):
        reasons.append("tool entry must be an ApprovedMountTool")
    elif not tool.approved:
        reasons.append("tool is explicitly not approved")
    else:
        version = tool.version
        read_only = tool.read_only_flag in request.options
        if not read_only:
            reasons.append(f"missing required read-only flag: {tool.read_only_flag}")
        if request.tool_version is not None and request.tool_version != tool.version:
            reasons.append("requested tool version differs from the approved version")
    if any(option in MOUNT_WRITE_TOKENS for option in request.options):
        reasons.append("write-capable mount option is not allowed")
    if original_path is not None:
        try:
            assert_no_original_write(original_path, request.mount_point, mode="create")
        except AcquisitionPlanningError:
            reasons.append("mount point must not be the original evidence path")
    return MountAuthorization(
        authorization_id or uuid.uuid4().hex,
        request.image_sha256,
        request.tool_name,
        version,
        request.options,
        read_only,
        not reasons,
        tuple(reasons),
        request.mount_point,
    )


def render_mount_command(
    request: MountRequest, tool: ApprovedMountTool
) -> tuple[str, ...]:
    """Render an argv tuple for the record; this function never executes it."""
    if not isinstance(request, MountRequest) or not isinstance(tool, ApprovedMountTool):
        raise AcquisitionPlanningError("request and tool must be the documented records")
    parts = [tool.name, *request.options]
    if request.image_path:
        parts.append(request.image_path)
    parts.append(request.mount_point)
    return tuple(parts)


@dataclass(frozen=True)
class MountRecord:
    """Command, tool, version and options used for a mount (G-0045)."""

    authorization_id: str
    image_sha256: str
    tool_name: str
    tool_version: str
    options: tuple[str, ...]
    command: tuple[str, ...]
    mount_point: str
    recorded_at: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "authorization_id": self.authorization_id,
            "image_sha256": self.image_sha256,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "options": list(self.options),
            "command": list(self.command),
            "mount_point": self.mount_point,
            "recorded_at": self.recorded_at,
        }


def build_mount_record(
    authorization: MountAuthorization,
    request: MountRequest,
    tool: ApprovedMountTool,
    *,
    recorded_at: str | None = None,
) -> MountRecord:
    """Build the G-0045 record after a successful policy decision.

    The request must be the one that was authorised: otherwise a record could
    contain a command that the policy never approved (including write-capable
    options).
    """
    if not isinstance(authorization, MountAuthorization):
        raise AcquisitionPlanningError("authorization must be a MountAuthorization")
    if not authorization.allowed or not authorization.read_only:
        raise AcquisitionPlanningError("cannot record a refused or writable mount")
    if not isinstance(request, MountRequest):
        raise AcquisitionPlanningError("request must be a MountRequest")
    if not isinstance(tool, ApprovedMountTool):
        raise AcquisitionPlanningError("tool must be an ApprovedMountTool")
    if request.image_sha256 != authorization.image_sha256:
        raise AcquisitionPlanningError("request does not match the authorized image")
    if request.tool_name != authorization.tool_name or tool.name != authorization.tool_name:
        raise AcquisitionPlanningError("request does not match the authorized tool")
    if tool.version != authorization.tool_version:
        raise AcquisitionPlanningError("tool version does not match the authorization")
    if request.options != authorization.options:
        raise AcquisitionPlanningError("request options differ from the authorized options")
    if request.mount_point != authorization.mount_point:
        raise AcquisitionPlanningError("mount point differs from the authorized mount point")
    if tool.read_only_flag not in request.options or any(
        option in MOUNT_WRITE_TOKENS for option in request.options
    ):
        raise AcquisitionPlanningError("only the authorized read-only command may be recorded")
    return MountRecord(
        authorization.authorization_id,
        authorization.image_sha256,
        tool.name,
        tool.version,
        request.options,
        render_mount_command(request, tool),
        request.mount_point,
        _timestamp(recorded_at, "recorded_at") if recorded_at else _utc_now(),
    )


# ---------------------------------------------------------------------------
# G-0046 / G-0047: truncation and declared-size preflight


@dataclass(frozen=True)
class ImagePreflight:
    """Result of checking an image before specialised parsers are started."""

    actual_bytes: int
    declared_bytes: int | None
    internal_bytes: int | None
    missing_bytes: int | None
    size_delta: int | None
    truncated: bool
    consistent: bool
    issues: tuple[str, ...]

    @property
    def safe_to_parse(self) -> bool:
        return not self.truncated and self.consistent

    def as_dict(self) -> dict[str, Any]:
        return {
            "actual_bytes": self.actual_bytes,
            "declared_bytes": self.declared_bytes,
            "internal_bytes": self.internal_bytes,
            "missing_bytes": self.missing_bytes,
            "size_delta": self.size_delta,
            "truncated": self.truncated,
            "consistent": self.consistent,
            "issues": list(self.issues),
            "safe_to_parse": self.safe_to_parse,
        }


def preflight_image(
    actual_bytes: int,
    *,
    declared_bytes: int | None = None,
    internal_bytes: int | None = None,
) -> ImagePreflight:
    """Compare actual, container-declared and internal sizes (G-0046/G-0047).

    ``internal_bytes`` is a size declared by data inside the container (for
    example a header), supplied by the caller. This module does not interpret
    partition tables or filesystems; it only compares the three numbers.
    """
    actual = _integer(actual_bytes, "actual_bytes", 0, MAX_BYTES)
    declared = _optional_integer(declared_bytes, "declared_bytes", 0, MAX_BYTES)
    internal = _optional_integer(internal_bytes, "internal_bytes", 0, MAX_BYTES)
    issues: list[str] = []
    if actual == 0:
        issues.append("image is empty")
    missing = None if declared is None else max(declared - actual, 0)
    truncated = missing is not None and missing > 0
    if truncated:
        issues.append(
            f"image is truncated: {missing} byte(s) missing from the declared size"
        )
    if declared is not None and actual > declared:
        issues.append(
            f"image has {actual - declared} byte(s) beyond the declared size"
        )
    delta = None if internal is None or declared is None else declared - internal
    consistent = (
        actual > 0
        and (delta is None or delta == 0)
        and not truncated
        and (declared is None or actual <= declared)
    )
    if delta is not None and delta != 0:
        issues.append(
            f"declared container size differs from internal size by {delta} byte(s)"
        )
    return ImagePreflight(
        actual, declared, internal, missing, delta, truncated, consistent, tuple(issues)
    )


def preflight_bytes(
    data: Any,
    *,
    declared_bytes: int | None = None,
    internal_bytes: int | None = None,
) -> ImagePreflight:
    """Convenience wrapper: preflight bytes already held in memory."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise AcquisitionPlanningError("data must be bytes-like")
    return preflight_image(
        len(data), declared_bytes=declared_bytes, internal_bytes=internal_bytes
    )


def assert_parseable(report: ImagePreflight) -> None:
    """Raise when a truncation or size inconsistency was reported."""
    if not isinstance(report, ImagePreflight):
        raise AcquisitionPlanningError("report must be an ImagePreflight")
    if not report.safe_to_parse:
        raise AcquisitionPlanningError("; ".join(report.issues))


# ---------------------------------------------------------------------------
# G-0048: independent validation copy


@dataclass(frozen=True)
class HashResult:
    algorithm: str
    digest: str
    bytes_read: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "digest": self.digest,
            "bytes_read": self.bytes_read,
        }


def hash_readable(
    stream: BinaryIO, *, algorithm: str = "sha256", chunk_size: int = DEFAULT_CHUNK_BYTES
) -> HashResult:
    """Hash a caller-owned, already-open binary stream without writing to it.

    The stream is read sequentially and is neither seeked nor closed. Both
    the digest and the exact byte count are reported, so a copied stream can
    be compared independently (G-0048).
    """
    if not hasattr(stream, "read") or not callable(stream.read):
        raise AcquisitionPlanningError("stream must be a readable binary object")
    name = _algorithm(algorithm)
    chunk = _integer(chunk_size, "chunk_size", 1, 16 * 1024 * 1024)
    digest = hashlib.new(name)
    total = 0
    while True:
        block = stream.read(chunk)
        if not block:
            break
        if not isinstance(block, (bytes, bytearray, memoryview)):
            raise AcquisitionPlanningError("stream.read must return bytes")
        total += len(block)
        if total > MAX_BYTES:
            raise AcquisitionPlanningError("stream exceeds the supported byte limit")
        digest.update(block)
    return HashResult(name, digest.hexdigest(), total)


@dataclass(frozen=True)
class ValidationCopy:
    """Record of an independent copy compared with the original (G-0048)."""

    case_id: str
    source_sha256: str
    copy_sha256: str
    size_bytes: int
    algorithm: str
    created_at: str
    independent: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "case_id", _identifier(self.case_id, "case_id"))
        # The digest length must follow the declared algorithm; a sha512 copy
        # was previously rejected because _digest defaulted to sha256.
        algorithm = _algorithm(self.algorithm)
        object.__setattr__(
            self, "source_sha256", _digest(self.source_sha256, "source_sha256", algorithm)
        )
        object.__setattr__(
            self, "copy_sha256", _digest(self.copy_sha256, "copy_sha256", algorithm)
        )
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES)
        )
        object.__setattr__(self, "algorithm", algorithm)
        object.__setattr__(self, "created_at", _timestamp(self.created_at, "created_at"))
        if not self.independent:
            raise AcquisitionPlanningError("a validation copy must be independently read")
        object.__setattr__(self, "independent", True)

    @property
    def hashes_match(self) -> bool:
        return self.source_sha256 == self.copy_sha256

    def as_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "source_sha256": self.source_sha256,
            "copy_sha256": self.copy_sha256,
            "size_bytes": self.size_bytes,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "independent": self.independent,
            "hashes_match": self.hashes_match,
        }


def record_validation_copy(
    case_id: str,
    source_sha256: str,
    copy_sha256: str,
    size_bytes: int,
    *,
    created_at: str | None = None,
    algorithm: str = "sha256",
) -> ValidationCopy:
    """Record a hash comparison; no copy is created or written by this call."""
    return ValidationCopy(
        case_id,
        source_sha256,
        copy_sha256,
        size_bytes,
        algorithm,
        created_at or _utc_now(),
    )


@dataclass(frozen=True)
class CopyComparison:
    source: HashResult
    copy: HashResult
    hashes_match: bool
    sizes_match: bool
    independent: bool = True
    issues: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.as_dict(),
            "copy": self.copy.as_dict(),
            "hashes_match": self.hashes_match,
            "sizes_match": self.sizes_match,
            "independent": self.independent,
            "issues": list(self.issues),
        }


def compare_validation_streams(
    source_stream: BinaryIO,
    copy_stream: BinaryIO,
    *,
    algorithm: str = "sha256",
) -> CopyComparison:
    """Independently hash two streams and report whether they match (G-0048)."""
    name = _algorithm(algorithm)
    source = hash_readable(source_stream, algorithm=name)
    copy = hash_readable(copy_stream, algorithm=name)
    issues: list[str] = []
    if source.digest != copy.digest:
        issues.append("validation copy digest differs from the original digest")
    if source.bytes_read != copy.bytes_read:
        issues.append("validation copy size differs from the original size")
    return CopyComparison(
        source,
        copy,
        source.digest == copy.digest,
        source.bytes_read == copy.bytes_read,
        True,
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# G-0049: export receipt


@dataclass(frozen=True)
class ExportItem:
    """One exported file with its exact size and digest."""

    relative_path: str
    size_bytes: int
    sha256: str
    media_type: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "relative_path", _relative_path(self.relative_path, "relative_path")
        )
        object.__setattr__(
            self, "size_bytes", _integer(self.size_bytes, "size_bytes", 0, MAX_BYTES)
        )
        object.__setattr__(self, "sha256", _digest(self.sha256, "sha256"))
        object.__setattr__(
            self, "media_type", _text(self.media_type, "media_type", required=False, max_length=120)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "media_type": self.media_type,
        }


@dataclass(frozen=True)
class ExportReceipt:
    """Receipt listing exactly the files, sizes and hashes exported (G-0049)."""

    receipt_id: str
    case_id: str
    created_at: str
    items: tuple[ExportItem, ...]
    total_bytes: int
    manifest_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "case_id": self.case_id,
            "created_at": self.created_at,
            "items": [item.as_dict() for item in self.items],
            "total_bytes": self.total_bytes,
            "manifest_sha256": self.manifest_sha256,
        }


def build_export_receipt(
    case_id: str,
    items: Iterable[ExportItem],
    *,
    receipt_id: str | None = None,
    created_at: str | None = None,
) -> ExportReceipt:
    """Build a deterministic receipt over caller-supplied file facts."""
    identifier = _identifier(case_id, "case_id")
    collected = tuple(items)
    if len(collected) > MAX_ITEMS:
        raise AcquisitionPlanningError(f"at most {MAX_ITEMS} export items are supported")
    if any(not isinstance(item, ExportItem) for item in collected):
        raise AcquisitionPlanningError("items must be ExportItem instances")
    paths = [item.relative_path for item in collected]
    if len(set(paths)) != len(paths):
        raise AcquisitionPlanningError("export receipt contains duplicate paths")
    ordered = tuple(sorted(collected, key=lambda item: item.relative_path))
    payload = [item.as_dict() for item in ordered]
    return ExportReceipt(
        receipt_id or uuid.uuid4().hex,
        identifier,
        _timestamp(created_at, "created_at") if created_at else _utc_now(),
        ordered,
        sum(item.size_bytes for item in ordered),
        _canonical_sha256(payload),
    )


@dataclass(frozen=True)
class ExportReceiptCheck:
    match: bool
    missing: tuple[str, ...]
    extra: tuple[str, ...]
    mismatched: tuple[str, ...]
    manifest_matches: bool
    duplicates: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "match": self.match,
            "missing": list(self.missing),
            "extra": list(self.extra),
            "mismatched": list(self.mismatched),
            "manifest_matches": self.manifest_matches,
            "duplicates": list(self.duplicates),
        }


def verify_export_receipt(
    receipt: ExportReceipt, observed_items: Iterable[ExportItem]
) -> ExportReceiptCheck:
    """Compare a receipt with observed files without changing anything."""
    if not isinstance(receipt, ExportReceipt):
        raise AcquisitionPlanningError("receipt must be an ExportReceipt")
    observed = tuple(observed_items)
    if any(not isinstance(item, ExportItem) for item in observed):
        raise AcquisitionPlanningError("observed_items must be ExportItem instances")
    expected = {item.relative_path: item for item in receipt.items}
    actual = {item.relative_path: item for item in observed}
    seen: set[str] = set()
    duplicates_list: list[str] = []
    for item in observed:
        if item.relative_path in seen and item.relative_path not in duplicates_list:
            duplicates_list.append(item.relative_path)
        seen.add(item.relative_path)
    duplicates = tuple(sorted(duplicates_list))
    missing = tuple(sorted(set(expected) - set(actual)))
    extra = tuple(sorted(set(actual) - set(expected)))
    mismatched_list: list[str] = []
    for path in sorted(set(expected) & set(actual)):
        left, right = expected[path], actual[path]
        if left.size_bytes != right.size_bytes or left.sha256 != right.sha256:
            mismatched_list.append(path)
    payload = [item.as_dict() for item in receipt.items]
    manifest_matches = _canonical_sha256(payload) == receipt.manifest_sha256
    ok = not (missing or extra or mismatched_list or duplicates) and manifest_matches
    return ExportReceiptCheck(
        ok, missing, extra, tuple(mismatched_list), manifest_matches, duplicates
    )


def render_export_receipt(receipt: ExportReceipt) -> str:
    """Render a human-readable export receipt."""
    if not isinstance(receipt, ExportReceipt):
        raise AcquisitionPlanningError("receipt must be an ExportReceipt")
    lines = [
        f"recibo: {receipt.receipt_id}",
        f"caso: {receipt.case_id}",
        f"criado em: {receipt.created_at}",
        f"total: {human_bytes(receipt.total_bytes)}",
        "arquivos:",
    ]
    lines.extend(
        f"  {item.relative_path}  {item.size_bytes}  sha256:{item.sha256}"
        for item in receipt.items
    )
    lines.append(f"manifesto sha256: {receipt.manifest_sha256}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# G-0050: minimal offline package verifier


@dataclass(frozen=True)
class PackageVerification:
    """Offline verification report for an acquisition package."""

    valid: bool
    package_id: str | None
    checked: int
    missing: tuple[str, ...]
    mismatched: tuple[str, ...]
    unexpected: tuple[str, ...]
    issues: tuple[str, ...]
    manifest_sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "package_id": self.package_id,
            "checked": self.checked,
            "missing": list(self.missing),
            "mismatched": list(self.mismatched),
            "unexpected": list(self.unexpected),
            "issues": list(self.issues),
            "manifest_sha256": self.manifest_sha256,
        }


def _file_size_and_hash(path: Path) -> tuple[int, str]:
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise AcquisitionPlanningError("only regular files are accepted in a package")
    if info.st_size > MAX_PACKAGE_FILE_BYTES:
        raise AcquisitionPlanningError("package file exceeds the verifier size limit")
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(DEFAULT_CHUNK_BYTES)
            if not block:
                break
            total += len(block)
            if total > MAX_PACKAGE_FILE_BYTES:
                raise AcquisitionPlanningError("package file exceeds the verifier size limit")
            digest.update(block)
    return total, digest.hexdigest()


def build_package_manifest(
    directory: Any,
    relative_paths: Iterable[str],
    *,
    package_id: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Read local package files and describe them in a minimal manifest.

    Only reads are performed. The caller is responsible for saving the
    returned object; this function never writes a manifest to the package.
    """
    root = _directory(directory)
    collected = tuple(relative_paths)
    if len(collected) > MAX_ITEMS:
        raise AcquisitionPlanningError(f"at most {MAX_ITEMS} package files are supported")
    files: list[dict[str, Any]] = []
    seen: set[str] = set()
    for value in collected:
        relative = _relative_path(value, "relative_path")
        if relative in seen:
            raise AcquisitionPlanningError("duplicate package file: " + relative)
        seen.add(relative)
        path = _file_in(root, relative)
        if not path.is_file():
            raise AcquisitionPlanningError("package file not found: " + relative)
        size, digest = _file_size_and_hash(path)
        files.append(
            {"path": relative, "size_bytes": size, "sha256": digest}
        )
    files.sort(key=lambda item: item["path"])
    return {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "package_id": _identifier(package_id, "package_id") if package_id else uuid.uuid4().hex,
        "created_at": _timestamp(created_at, "created_at") if created_at else _utc_now(),
        "files": files,
    }


def verify_acquisition_package(
    directory: Any,
    *,
    manifest_name: str = PACKAGE_MANIFEST_NAME,
    manifest: Mapping[str, Any] | None = None,
) -> PackageVerification:
    """Verify an acquisition package with the standard library only (G-0050).

    The manifest is read from ``directory/manifest_name`` unless supplied as
    an object. No database, network, plugin or external binary is used.
    Malformed data produces a report with ``valid=False`` instead of an
    exception; unsafe paths are reported and skipped.
    """
    root = _directory(directory)
    name = _relative_path(manifest_name, "manifest_name")
    issues: list[str] = []
    loaded: Any = manifest
    if loaded is None:
        manifest_path = root / name
        if not manifest_path.is_file():
            return PackageVerification(
                False, None, 0, (), (), (name,), ("manifest not found",), ""
            )
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return PackageVerification(
                False, None, 0, (), (), (), (f"invalid manifest: {exc}",), ""
            )
    if not isinstance(loaded, Mapping):
        return PackageVerification(
            False, None, 0, (), (), (), ("manifest must be an object",), ""
        )
    try:
        digest_of_manifest = _canonical_sha256(dict(loaded))
    except (TypeError, ValueError):
        digest_of_manifest = ""
        issues.append("manifest is not JSON-serialisable")
    if loaded.get("schema_version") != PACKAGE_SCHEMA_VERSION:
        return PackageVerification(
            False, None, 0, (), (), (), ("unsupported manifest schema_version",), digest_of_manifest
        )
    raw_files = loaded.get("files")
    if not isinstance(raw_files, (list, tuple)) or len(raw_files) > MAX_ITEMS:
        return PackageVerification(
            False, None, 0, (), (), (), ("manifest files must be a bounded list",), digest_of_manifest
        )
    package_id = loaded.get("package_id")
    if package_id is not None and not isinstance(package_id, str):
        issues.append("package_id must be text")
        package_id = None
    missing: list[str] = []
    mismatched: list[str] = []
    listed: set[str] = set()
    checked = 0
    for entry in raw_files:
        if not isinstance(entry, Mapping):
            issues.append("manifest entry must be an object")
            continue
        try:
            relative = _relative_path(entry.get("path"), "path")
            expected_size = _integer(entry.get("size_bytes"), "size_bytes", 0, MAX_BYTES)
            expected_hash = _digest(entry.get("sha256"), "sha256")
            path = _file_in(root, relative)
        except AcquisitionPlanningError as exc:
            issues.append(str(exc))
            continue
        if relative in listed:
            issues.append("duplicate manifest entry: " + relative)
            continue
        listed.add(relative)
        if not path.is_file():
            missing.append(relative)
            continue
        try:
            size, digest = _file_size_and_hash(path)
        except (OSError, AcquisitionPlanningError) as exc:
            issues.append(f"cannot verify {relative}: {exc}")
            continue
        checked += 1
        if size != expected_size or digest != expected_hash:
            mismatched.append(relative)
    unexpected: list[str] = []
    for base, directories, filenames in os.walk(root, followlinks=False):
        linked_dirs = sorted(
            folder for folder in directories if (Path(base) / folder).is_symlink()
        )
        directories[:] = sorted(set(directories) - set(linked_dirs))
        for folder in linked_dirs:
            relative = (Path(base) / folder).relative_to(root).as_posix()
            issues.append("unexpected symlink skipped: " + relative)
        for filename in sorted(filenames):
            try:
                relative = (Path(base) / filename).relative_to(root).as_posix()
            except ValueError:
                continue
            if relative in listed or relative == name or relative == PACKAGE_VERIFIER_NAME:
                continue
            if (Path(base) / filename).is_symlink():
                issues.append("unexpected symlink skipped: " + relative)
                continue
            unexpected.append(relative)
    unexpected.sort()
    valid = not (missing or mismatched or unexpected or issues)
    return PackageVerification(
        valid,
        package_id,
        checked,
        tuple(sorted(missing)),
        tuple(sorted(mismatched)),
        tuple(unexpected),
        tuple(issues),
        digest_of_manifest,
    )
verify_package = verify_acquisition_package  # W8-FIX-01: compat alias for the pre-disambiguation name


VERIFIER_SCRIPT = '''#!/usr/bin/env python3
"""Offline checker for an acquisition-manifest.json package (stdlib only).

Usage: python3 verify.py   (run from the unpacked package directory)
It reads only local files, performs no network access and imports no GARBAGE
module, so it works on any machine with Python 3.
"""
import hashlib
import json
import os
import pathlib
import re
import sys

NAME = "acquisition-manifest.json"
IGNORED = {NAME, "verify.py"}
MAX_ITEMS = 2048
MAX_PATH = 4096
DRIVE = re.compile(r"^[A-Za-z]:")

root = pathlib.Path(__file__).resolve().parent
path = root / NAME
if not path.is_file():
    print("missing " + NAME)
    sys.exit(2)
try:
    manifest = json.loads(path.read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    print("invalid manifest: " + str(exc))
    sys.exit(2)
if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
    print("unsupported manifest")
    sys.exit(2)
entries = manifest.get("files")
if not isinstance(entries, list) or len(entries) > MAX_ITEMS:
    print("invalid file list")
    sys.exit(2)


def safe_target(relative):
    if (not isinstance(relative, str) or not relative
            or len(relative) > MAX_PATH or chr(0) in relative
            or chr(92) in relative or DRIVE.match(relative)):
        return None
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    target = root.joinpath(*parts)
    for index in range(1, len(parts)):
        if root.joinpath(*parts[:index]).is_symlink():
            return None
    try:
        target.resolve(strict=False).relative_to(root)
    except (OSError, ValueError):
        return None
    if target.is_symlink():
        return None
    return target


checked = 0
problems = 0
listed = set()
for item in entries:
    if not isinstance(item, dict):
        print("invalid entry")
        problems += 1
        continue
    relative = item.get("path", "")
    target = safe_target(relative)
    if target is None:
        print("unsafe path: " + str(relative))
        problems += 1
        continue
    if relative in listed:
        print("duplicate entry: " + relative)
        problems += 1
        continue
    listed.add(relative)
    if not target.is_file():
        print("missing: " + relative)
        problems += 1
        continue
    digest = hashlib.sha256()
    size = 0
    try:
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                size += len(chunk)
                digest.update(chunk)
    except OSError:
        print("unreadable: " + relative)
        problems += 1
        continue
    if size != item.get("size_bytes") or digest.hexdigest() != item.get("sha256"):
        print("mismatch: " + relative)
        problems += 1
    checked += 1

for base, directories, filenames in os.walk(root, followlinks=False):
    linked = sorted(folder for folder in directories
                    if (pathlib.Path(base) / folder).is_symlink())
    directories[:] = sorted(set(directories) - set(linked))
    for folder in linked:
        relative = (pathlib.Path(base) / folder).relative_to(root).as_posix()
        print("unexpected symlink: " + relative)
        problems += 1
    for filename in sorted(filenames):
        entry = pathlib.Path(base) / filename
        relative = entry.relative_to(root).as_posix()
        if relative in listed or relative in IGNORED:
            continue
        if entry.is_symlink():
            print("unexpected symlink: " + relative)
        else:
            print("unexpected: " + relative)
        problems += 1

print("checked " + str(checked) + " file(s); " + str(problems) + " problem(s)")
sys.exit(1 if problems else 0)
'''


def verifier_script() -> str:
    """Return a standalone stdlib verifier script for a package (G-0050)."""
    return VERIFIER_SCRIPT


def render_package_verification(report: PackageVerification) -> str:
    """Render the offline verification report as deterministic text."""
    if not isinstance(report, PackageVerification):
        raise AcquisitionPlanningError("report must be a PackageVerification")
    lines = [
        f"pacote: {report.package_id or 'desconhecido'}",
        f"valido: {'sim' if report.valid else 'nao'}",
        f"arquivos verificados: {report.checked}",
        f"ausentes: {', '.join(report.missing) or 'nenhum'}",
        f"divergentes: {', '.join(report.mismatched) or 'nenhum'}",
        f"extra: {', '.join(report.unexpected) or 'nenhum'}",
        f"problemas: {'; '.join(report.issues) or 'nenhum'}",
    ]
    return "\n".join(lines)
