"""Local acquisition metadata records (catalogue area 01).

Implements G-0003 (model, manufacturer, serial and declared capacity of the
source device), G-0004 (logical and physical sector geometry), G-0005
(original partition table, recorded before any filesystem interpretation) and
G-0027 (clock, time zone and drift of the acquisition equipment).

This module is side-effect free. It validates values supplied by the caller
and parses bytes already held in memory; it never opens a device or an
evidence path, runs an external command, contacts a network, or changes a
stored evidence file.
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .errors import ValidationError
from .validation import json_records
from .validation import choice, clean_text

SCHEMA_VERSION = 1
MAX_TEXT = 300
MAX_LONG_TEXT = 2000
MAX_CAPACITY_BYTES = (1 << 63) - 1
MIN_SECTOR_BYTES = 512
MAX_SECTOR_BYTES = 65536
MAX_TABLE_BYTES = 8 * 1024 * 1024
MAX_GPT_ENTRIES = 2048
GPT_SIGNATURE = b"EFI PART"
DRIFT_LIMIT = 1 << 40

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_NUMERIC_OFFSET = re.compile(r"[+-](?:0\d|1[0-4]):[0-5]\d\Z")
_IANA_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+)*\Z")


# ---------------------------------------------------------------------------
# Validation helpers


def _object(value: Any, allowed: frozenset[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be an object")
    unknown = set(value) - allowed
    if unknown:
        raise ValidationError(
            f"{label} has unknown field(s): {', '.join(sorted(map(str, unknown)))}"
        )
    return value


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be between {minimum} and {maximum}")
    return value


def _text(
    value: Any, field: str, *, required: bool = True, max_length: int = MAX_TEXT
) -> str:
    return clean_text(value, field, max_length=max_length, required=required)


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{field} must be a boolean")
    return value


def _parse_timestamp(value: Any, field: str) -> tuple[str, datetime]:
    """Return the reported text and an aware datetime for an ISO 8601 value."""
    text = _text(value, field, max_length=64)
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValidationError(
            f"{field} must be an ISO 8601 timestamp with an offset"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationError(f"{field} must include a time zone offset")
    return text, parsed


def _utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _time_zone(value: Any) -> str:
    text = _text(value, "timezone", max_length=64)
    if text == "UTC":
        return text
    if _NUMERIC_OFFSET.fullmatch(text):
        return text
    if not _IANA_NAME.fullmatch(text):
        raise ValidationError("timezone must be an IANA name or a numeric offset")
    try:
        ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValidationError(f"unknown timezone: {text}") from exc
    return text


# ---------------------------------------------------------------------------
# Records


@dataclass(frozen=True)
class AcquisitionSource:
    """Identity and declared geometry of the source device (G-0003, G-0004)."""

    manufacturer: str
    model: str
    serial_number: str
    declared_capacity_bytes: int
    logical_sector_bytes: int = 512
    physical_sector_bytes: int = 512
    interface: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "manufacturer", _text(self.manufacturer, "manufacturer"))
        object.__setattr__(self, "model", _text(self.model, "model"))
        object.__setattr__(
            self, "serial_number", _text(self.serial_number, "serial_number")
        )
        capacity = _integer(
            self.declared_capacity_bytes,
            "declared_capacity_bytes",
            1,
            MAX_CAPACITY_BYTES,
        )
        object.__setattr__(self, "declared_capacity_bytes", capacity)
        logical = _integer(
            self.logical_sector_bytes,
            "logical_sector_bytes",
            MIN_SECTOR_BYTES,
            MAX_SECTOR_BYTES,
        )
        physical = _integer(
            self.physical_sector_bytes,
            "physical_sector_bytes",
            logical,
            MAX_SECTOR_BYTES,
        )
        if physical % logical:
            raise ValidationError(
                "physical_sector_bytes must be a multiple of logical_sector_bytes"
            )
        object.__setattr__(self, "logical_sector_bytes", logical)
        object.__setattr__(self, "physical_sector_bytes", physical)
        object.__setattr__(
            self,
            "interface",
            _text(self.interface, "interface", required=False, max_length=100),
        )
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "AcquisitionSource":
        fields = frozenset(
            {
                "manufacturer",
                "model",
                "serial_number",
                "declared_capacity_bytes",
                "logical_sector_bytes",
                "physical_sector_bytes",
                "interface",
                "notes",
            }
        )
        return cls(**_object(value, fields, "AcquisitionSource"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "manufacturer": self.manufacturer,
            "model": self.model,
            "serial_number": self.serial_number,
            "declared_capacity_bytes": self.declared_capacity_bytes,
            "logical_sector_bytes": self.logical_sector_bytes,
            "physical_sector_bytes": self.physical_sector_bytes,
            "interface": self.interface,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class PartitionEntry:
    """One entry of the original partition table (G-0005).

    ``partition_type`` holds the raw MBR type byte or GPT type GUID. It is
    deliberately not a filesystem name: filesystems are interpreted later.
    """

    number: int
    start_sector: int
    sector_count: int
    partition_type: str
    name: str = ""
    attributes: str = ""
    unique_id: str = ""
    bootable: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "number", _integer(self.number, "number", 1, 65535))
        object.__setattr__(
            self,
            "start_sector",
            _integer(self.start_sector, "start_sector", 0, MAX_CAPACITY_BYTES),
        )
        object.__setattr__(
            self,
            "sector_count",
            _integer(self.sector_count, "sector_count", 0, MAX_CAPACITY_BYTES),
        )
        object.__setattr__(
            self, "partition_type", _text(self.partition_type, "partition_type", max_length=200)
        )
        object.__setattr__(
            self, "name", _text(self.name, "name", required=False, max_length=MAX_TEXT)
        )
        object.__setattr__(
            self,
            "attributes",
            _text(self.attributes, "attributes", required=False, max_length=200),
        )
        object.__setattr__(
            self,
            "unique_id",
            _text(self.unique_id, "unique_id", required=False, max_length=100),
        )
        object.__setattr__(self, "bootable", _boolean(self.bootable, "bootable"))

    @classmethod
    def from_dict(cls, value: Any) -> "PartitionEntry":
        fields = frozenset(
            {
                "number",
                "start_sector",
                "sector_count",
                "partition_type",
                "name",
                "attributes",
                "unique_id",
                "bootable",
            }
        )
        return cls(**_object(value, fields, "PartitionEntry"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "start_sector": self.start_sector,
            "sector_count": self.sector_count,
            "partition_type": self.partition_type,
            "name": self.name,
            "attributes": self.attributes,
            "unique_id": self.unique_id,
            "bootable": self.bootable,
        }


@dataclass(frozen=True)
class PartitionTable:
    """Original partition table as found on the source (G-0005).

    ``captured_before_filesystem`` records the ordering of the procedure: the
    table is read before any filesystem is interpreted. ``raw_table_sha256``
    attests the exact bytes the entries were read from.
    """

    scheme: str
    sector_bytes: int
    entries: tuple[PartitionEntry, ...] = ()
    captured_before_filesystem: bool = True
    raw_table_sha256: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "scheme", choice(self.scheme, ("mbr", "gpt", "other"), "scheme")
        )
        object.__setattr__(
            self,
            "sector_bytes",
            _integer(self.sector_bytes, "sector_bytes", MIN_SECTOR_BYTES, MAX_SECTOR_BYTES),
        )
        if isinstance(self.entries, (list, tuple)):
            entries: list[PartitionEntry] = []
            seen: set[int] = set()
            for item in self.entries:
                entry = (
                    item
                    if isinstance(item, PartitionEntry)
                    else PartitionEntry.from_dict(item)
                )
                if entry.number in seen:
                    raise ValidationError(f"duplicate partition number: {entry.number}")
                seen.add(entry.number)
                entries.append(entry)
            object.__setattr__(self, "entries", tuple(entries))
        else:
            raise ValidationError("entries must be a list of partition entries")
        object.__setattr__(
            self,
            "captured_before_filesystem",
            _boolean(self.captured_before_filesystem, "captured_before_filesystem"),
        )
        digest = _text(
            self.raw_table_sha256,
            "raw_table_sha256",
            required=False,
            max_length=64,
        ).lower()
        if digest and not _HEX64.fullmatch(digest):
            raise ValidationError("raw_table_sha256 must be 64 hexadecimal characters")
        object.__setattr__(self, "raw_table_sha256", digest)
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "PartitionTable":
        fields = frozenset(
            {
                "scheme",
                "sector_bytes",
                "entries",
                "captured_before_filesystem",
                "raw_table_sha256",
                "notes",
            }
        )
        return cls(**_object(value, fields, "PartitionTable"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "sector_bytes": self.sector_bytes,
            "entries": [entry.to_dict() for entry in self.entries],
            "captured_before_filesystem": self.captured_before_filesystem,
            "raw_table_sha256": self.raw_table_sha256,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ClockInfo:
    """Clock, time zone and drift of the acquisition equipment (G-0027).

    ``drift_seconds`` is ``device_time - host_time``: a positive value means
    the device clock was ahead of the host clock. It is computed when
    ``host_time`` is present and may be supplied manually otherwise.
    ``device_time`` is kept exactly as reported; a wrong clock is evidence,
    not an error to correct.
    """

    device_time: str
    timezone: str
    observed_at: str = ""
    host_time: str = ""
    drift_seconds: int | None = None
    notes: str = ""

    def __post_init__(self) -> None:
        device_text, device_dt = _parse_timestamp(self.device_time, "device_time")
        object.__setattr__(self, "device_time", device_text)
        object.__setattr__(self, "timezone", _time_zone(self.timezone))

        observed = ""
        if self.observed_at not in (None, ""):
            _, observed_dt = _parse_timestamp(self.observed_at, "observed_at")
            observed = _utc(observed_dt)
        object.__setattr__(self, "observed_at", observed)

        host_text = ""
        host_dt: datetime | None = None
        if self.host_time not in (None, ""):
            host_text, host_dt = _parse_timestamp(self.host_time, "host_time")
        object.__setattr__(self, "host_time", host_text)

        drift = self.drift_seconds
        if host_dt is not None:
            computed = int(
                round(
                    (
                        device_dt.astimezone(timezone.utc)
                        - host_dt.astimezone(timezone.utc)
                    ).total_seconds()
                )
            )
            if drift is not None:
                drift = _integer(drift, "drift_seconds", -DRIFT_LIMIT, DRIFT_LIMIT)
                if abs(drift - computed) > 1:
                    raise ValidationError(
                        "drift_seconds disagrees with device_time and host_time"
                    )
            else:
                drift = computed
        elif drift is not None:
            drift = _integer(drift, "drift_seconds", -DRIFT_LIMIT, DRIFT_LIMIT)
        object.__setattr__(self, "drift_seconds", drift)
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "ClockInfo":
        fields = frozenset(
            {"device_time", "timezone", "observed_at", "host_time", "drift_seconds", "notes"}
        )
        return cls(**_object(value, fields, "ClockInfo"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_time": self.device_time,
            "timezone": self.timezone,
            "observed_at": self.observed_at,
            "host_time": self.host_time,
            "drift_seconds": self.drift_seconds,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class AcquisitionMetadata:
    """Bundle of the acquisition records, ready for JSON storage.

    Covers G-0003 (source identity), G-0004 (geometry), G-0005 (partition
    table) and G-0027 (equipment clock).
    """

    source: AcquisitionSource
    partition_table: PartitionTable | None = None
    clock: ClockInfo | None = None
    notes: str = ""
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "schema_version", _integer(self.schema_version, "schema_version", 1, 1)
        )
        source = (
            self.source
            if isinstance(self.source, AcquisitionSource)
            else AcquisitionSource.from_dict(self.source)
        )
        object.__setattr__(self, "source", source)

        table = self.partition_table
        if table is not None and not isinstance(table, PartitionTable):
            table = PartitionTable.from_dict(table)
        object.__setattr__(self, "partition_table", table)

        clock = self.clock
        if clock is not None and not isinstance(clock, ClockInfo):
            clock = ClockInfo.from_dict(clock)
        object.__setattr__(self, "clock", clock)
        object.__setattr__(
            self, "notes", _text(self.notes, "notes", required=False, max_length=MAX_LONG_TEXT)
        )

    @classmethod
    def from_dict(cls, value: Any) -> "AcquisitionMetadata":
        fields = frozenset({"source", "partition_table", "clock", "notes", "schema_version"})
        return cls(**_object(value, fields, "AcquisitionMetadata"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source": self.source.to_dict(),
            "partition_table": (
                self.partition_table.to_dict() if self.partition_table is not None else None
            ),
            "clock": self.clock.to_dict() if self.clock is not None else None,
            "notes": self.notes,
        }


# ---------------------------------------------------------------------------
# Reading the original partition table from bytes already in memory


def _guid(raw: bytes) -> str:
    """Render an on-disk GUID (mixed-endian first fields) as text."""
    first = int.from_bytes(raw[0:4], "little")
    second = int.from_bytes(raw[4:6], "little")
    third = int.from_bytes(raw[6:8], "little")
    return f"{first:08x}-{second:04x}-{third:04x}-{raw[8:10].hex()}-{raw[10:16].hex()}"


def _parse_mbr(raw: bytes, sector_bytes: int) -> tuple[list[PartitionEntry], bool]:
    entries: list[PartitionEntry] = []
    protective = False
    for index in range(4):
        offset = 446 + index * 16
        if offset + 16 > len(raw):
            break
        entry = raw[offset : offset + 16]
        partition_type = entry[4]
        start = int.from_bytes(entry[8:12], "little")
        count = int.from_bytes(entry[12:16], "little")
        if partition_type == 0 and start == 0 and count == 0:
            continue
        if partition_type == 0xEE:
            protective = True
        entries.append(
            PartitionEntry(
                number=index + 1,
                start_sector=start,
                sector_count=count,
                partition_type=f"0x{partition_type:02x}",
                bootable=entry[0] == 0x80,
            )
        )
    return entries, protective


def _parse_gpt(
    raw: bytes, sector_bytes: int
) -> tuple[list[PartitionEntry], list[str]]:
    header = raw[sector_bytes : sector_bytes + 92]
    if len(header) < 92 or header[:8] != GPT_SIGNATURE:
        raise ValidationError("GPT header is truncated or has an invalid signature")
    notes: list[str] = []
    header_size = int.from_bytes(header[12:16], "little")
    # The header size field is part of the on-disk format and may be larger
    # than the fixed 92-byte core. Read the declared span from the supplied
    # bytes instead of from the 92-byte slice used to decode the core fields.
    # A GPT header cannot be larger than one logical sector: the declared
    # span is what the CRC covers, so accepting 4096 on a 512-byte sector
    # would make the CRC cover the partition-entry array as well.
    if not 92 <= header_size <= sector_bytes or sector_bytes + header_size > len(raw):
        raise ValidationError("GPT header size is out of range")
    header_block = raw[sector_bytes : sector_bytes + header_size]
    stored_crc = int.from_bytes(header_block[16:20], "little")
    actual_crc = zlib.crc32(
        header_block[:16] + b"\x00\x00\x00\x00" + header_block[20:]
    ) & 0xFFFFFFFF
    if stored_crc != actual_crc:
        notes.append("GPT header CRC mismatch; header kept as found")

    entries_lba = int.from_bytes(header[72:80], "little")
    count = int.from_bytes(header[80:84], "little")
    entry_size = int.from_bytes(header[84:88], "little")
    if not 1 <= count <= MAX_GPT_ENTRIES:
        raise ValidationError("GPT entry count is out of range")
    if entry_size < 128 or entry_size > 4096 or entry_size % 8:
        raise ValidationError("GPT entry size is out of range")
    table_offset = entries_lba * sector_bytes
    table_bytes = count * entry_size
    if table_offset + table_bytes > len(raw):
        raise ValidationError("GPT partition entry array is not present in the supplied bytes")
    stored_table_crc = int.from_bytes(header[88:92], "little")
    actual_table_crc = zlib.crc32(raw[table_offset : table_offset + table_bytes]) & 0xFFFFFFFF
    if stored_table_crc != actual_table_crc:
        notes.append("GPT entry array CRC mismatch; entries kept as found")

    entries: list[PartitionEntry] = []
    for index in range(count):
        start = table_offset + index * entry_size
        entry = raw[start : start + entry_size]
        type_raw = entry[0:16]
        if type_raw == b"\x00" * 16:
            continue
        first = int.from_bytes(entry[32:40], "little")
        last = int.from_bytes(entry[40:48], "little")
        if last < first:
            notes.append(f"GPT entry {index + 1} has an inverted LBA range; kept as found")
        name = entry[56:128].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
        entries.append(
            PartitionEntry(
                number=index + 1,
                start_sector=first,
                sector_count=last - first + 1 if last >= first else 0,
                partition_type=_guid(type_raw),
                name=name,
                attributes=f"0x{int.from_bytes(entry[48:56], 'little'):x}",
                unique_id=_guid(entry[16:32]),
            )
        )
    return entries, notes


def parse_partition_table(data: object, *, sector_bytes: int = 512) -> PartitionTable:
    """Read an MBR or GPT table from in-memory bytes, before any filesystem (G-0005).

    Only the supplied prefix is read; no device, image path or external tool
    is touched. The digest of the exact bytes read is attached to the record.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError("partition table data must be bytes")
    raw = bytes(data)
    if not raw:
        raise ValidationError("partition table data must not be empty")
    if len(raw) > MAX_TABLE_BYTES:
        raise ValidationError("partition table data exceeds the 8 MiB limit")
    sector = _integer(sector_bytes, "sector_bytes", MIN_SECTOR_BYTES, MAX_SECTOR_BYTES)
    notes: list[str] = []

    mbr_entries: list[PartitionEntry] = []
    protective = False
    # A legacy MBR always carries its signature at 0x1FE. On 4Kn media the
    # end of the logical sector is a different offset; accept both layouts
    # since the partition entries stay at the fixed 0x1BE location.
    mbr_signature = len(raw) >= 512 and raw[510:512] == b"\x55\xaa"
    if sector != 512:
        mbr_signature = mbr_signature or (
            len(raw) >= sector and raw[sector - 2 : sector] == b"\x55\xaa"
        )
    if mbr_signature:
        mbr_entries, protective = _parse_mbr(raw, sector)
    else:
        notes.append("no MBR signature at 0x1FE (or at the end of the first sector)")

    if len(raw) >= sector * 2 and raw[sector : sector + 8] == GPT_SIGNATURE:
        entries, gpt_notes = _parse_gpt(raw, sector)
        notes.extend(gpt_notes)
        scheme = "gpt"
    elif mbr_entries:
        scheme = "mbr"
        entries = mbr_entries
        if protective:
            notes.append("protective MBR found without a readable GPT header")
    else:
        raise ValidationError("no MBR or GPT partition table found in the supplied bytes")

    return PartitionTable(
        scheme=scheme,
        sector_bytes=sector,
        entries=tuple(entries),
        captured_before_filesystem=True,
        raw_table_sha256=hashlib.sha256(raw).hexdigest(),
        notes="; ".join(notes),
    )


# ---------------------------------------------------------------------------
# JSON serialisation


_RECORDS = (AcquisitionSource, PartitionEntry, PartitionTable, ClockInfo, AcquisitionMetadata)


def acquisition_to_json(value: Any) -> str:
    """Serialise an acquisition record (G-0003, G-0004, G-0005, G-0027).

    JSON keys are sorted; no personal profile is added to the payload.
    """
    return json_records(value, _RECORDS, "acquisition record")


to_json = acquisition_to_json  # W8-FIX-01: compat alias for the shared name


def from_json(text: Any) -> AcquisitionMetadata:
    """Validate and load a JSON acquisition record bundle.

    The bundle carries G-0003, G-0004, G-0005 and G-0027 records; an unknown
    schema is rejected rather than interpreted silently.
    """
    if not isinstance(text, str):
        raise ValidationError("acquisition JSON must be a string")
    try:
        payload = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ValidationError("acquisition JSON is invalid") from exc
    return AcquisitionMetadata.from_dict(payload)
