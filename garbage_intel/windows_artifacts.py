"""Read-only, standard-library extraction from Windows Event Log (EVTX) files.

Scope and limits
----------------
This module reads the EVTX file header, the chunk headers and the fixed
24-byte header of each event record. It validates the ``ElfFile``/``ElfChnk``
signatures and every declared length before using it, and preserves the
original ``EventRecordID`` (a 64-bit value) exactly as stored.

It deliberately does **not** expand the BinXML templates. Event IDs, provider
names, channel names from the XML payload, user/group SIDs, strings and
message text are therefore *not* produced here: doing that safely needs a
BinXML/template implementation (a third-party dependency or a much larger
parser). Channel metadata is derived only from the file name, and is marked as
inferred -- the presence of a ``.evtx`` file never proves that a channel was
enabled at collection time. Use :func:`correlate_boot_events` on records whose
``event_id`` came from a trusted full parser (or from synthetic/labelled input)
to group boot, shutdown and restart signals.

Nothing is executed, written to disk, or fetched from the network.
"""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Iterator

EVTX_FILE_MAGIC = b"ElfFile\x00"
EVTX_CHUNK_MAGIC = b"ElfChnk\x00"
EVTX_RECORD_SIGNATURE = 0x00002A2A

FILE_HEADER_SIZE = 4096
CHUNK_SIZE = 64 * 1024
CHUNK_HEADER_SIZE = 512
RECORD_HEADER_SIZE = 24
MAX_RECORDS = 5000

# Event IDs used by correlate_boot_events. Each entry is
# (phase, stable label, typical source). The source is a hint only: a channel
# may be custom, forwarded, or renamed, so a mismatch is noted, not enforced.
_EVENT_IDS: dict[int, tuple[str, str, str]] = {
    12: ("boot", "os_started", "Kernel-General"),
    27: ("boot", "boot_completed", "Kernel-Boot"),
    6005: ("boot", "eventlog_started", "EventLog"),
    6009: ("boot", "system_started", "EventLog"),
    13: ("shutdown", "os_shutdown", "Kernel-General"),
    14: ("shutdown", "os_shutting_down", "Kernel-General"),
    109: ("shutdown", "kernel_shutdown", "Kernel-Power"),
    6006: ("shutdown", "eventlog_stopped", "EventLog"),
    1074: ("shutdown", "initiated_shutdown_or_restart", "User32"),
    41: ("unclean_shutdown", "unclean_reboot", "Kernel-Power"),
    6008: ("unclean_shutdown", "unexpected_shutdown", "EventLog"),
}

CLASSIC_CHANNELS = frozenset({"application", "security", "system", "setup", "forwardedevents"})


class EvtxFormatError(ValueError):
    """The bytes do not follow the EVTX header/chunk/record structure."""


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise EvtxFormatError("truncated input")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise EvtxFormatError("truncated input")
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise EvtxFormatError("truncated input")
    return struct.unpack_from("<Q", data, offset)[0]


def _filetime(value: int) -> str | None:
    """Convert a Windows FILETIME (100 ns since 1601-01-01 UTC) to ISO 8601."""
    if not value or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        moment = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)
    except (OverflowError, ValueError):
        return None
    if not 1980 <= moment.year <= 2200:
        return None
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# File and chunk headers


def parse_evtx_header(data: bytes) -> dict[str, Any]:
    """Validate and decode the 4096-byte EVTX file header."""
    if len(data) < FILE_HEADER_SIZE:
        raise EvtxFormatError("truncated EVTX file header")
    if data[:8] != EVTX_FILE_MAGIC:
        raise EvtxFormatError("not an EVTX file")

    notes: list[str] = []
    major, minor = _u16(data, 42), _u16(data, 40)
    header_size = _u32(data, 32)
    header_block_size = _u16(data, 44)
    if (major, minor) != (3, 1):
        notes.append(f"unexpected EVTX version {major}.{minor}; header fields may differ")
    if header_size < 128 or header_size > FILE_HEADER_SIZE:
        notes.append("unexpected file header size")
    if header_block_size != FILE_HEADER_SIZE:
        notes.append("unexpected header block size; using 4096 bytes")

    return {
        "format": "evtx",
        "major_version": major,
        "minor_version": minor,
        "header_size": header_size,
        "header_block_size": FILE_HEADER_SIZE,
        "first_chunk_number": _u64(data, 8),
        "oldest_chunk_number": _u64(data, 16),
        "next_record_number": _u64(data, 24),
        "declared_chunk_count": _u32(data, 48),
        "notes": notes,
    }


def _parse_chunk(data: bytes, base: int, index: int, remaining: int, notes: list[str]) -> list[dict[str, Any]]:
    chunk = data[base : base + min(CHUNK_SIZE, remaining)]
    if len(chunk) < CHUNK_HEADER_SIZE or chunk[:8] != EVTX_CHUNK_MAGIC:
        notes.append(f"chunk {index}: invalid or truncated ElfChnk signature")
        return []

    # ElfChnk fields: 0x08/0x10 hold record *numbers*, 0x18/0x20 the
    # EventRecordIDs, 0x2C the last record data offset and 0x30 the free-space
    # offset. Mixing them up produces false "record outside range" notes.
    first_id = _u64(chunk, 24)
    last_id = _u64(chunk, 32)
    chunk_header_size = _u32(chunk, 40)
    last_record_offset = _u32(chunk, 44)  # start of the last record, metadata only
    free_space_offset = _u32(chunk, 48)  # exclusive end of the record area
    if chunk_header_size != 128:
        notes.append(f"chunk {index}: unexpected chunk header size {chunk_header_size}")
    # 0x2C points at the *start* of the last record. Using it as an exclusive
    # bound silently drops that record from every chunk. 0x30 is the end of
    # the populated area and therefore the correct scan limit.
    limit = free_space_offset if CHUNK_HEADER_SIZE < free_space_offset <= len(chunk) else len(chunk)
    if free_space_offset > len(chunk):
        notes.append(f"chunk {index}: free-space offset outside chunk; scanning the bytes present")

    records: list[dict[str, Any]] = []
    position = CHUNK_HEADER_SIZE
    while position + RECORD_HEADER_SIZE <= limit:
        signature = _u32(chunk, position)
        size = _u32(chunk, position + 4)
        if signature == 0 and size == 0:
            break  # zero padding after the last record
        if signature != EVTX_RECORD_SIGNATURE:
            notes.append(f"chunk {index}: bad record signature at offset 0x{position:X}")
            break
        if size < RECORD_HEADER_SIZE or position + size > limit:
            notes.append(f"chunk {index}: invalid record size {size} at offset 0x{position:X}")
            break

        record_id = _u64(chunk, position + 8)
        filetime = _u64(chunk, position + 16)
        if first_id and last_id and not first_id <= record_id <= last_id:
            notes.append(f"chunk {index}: record id {record_id} outside the chunk range")
        records.append(
            {
                "event_record_id": record_id,
                "timestamp": _filetime(filetime),
                "timestamp_filetime": filetime,
                "record_size": size,
                "chunk_index": index,
                "chunk_offset": position,
            }
        )
        position += size
        if len(records) >= MAX_RECORDS:
            notes.append(f"record limit {MAX_RECORDS} reached; remaining records not read")
            return records
    return records


def extract_event_records(data: bytes) -> dict[str, Any]:
    """Read record headers from every valid chunk, preserving EventRecordID.

    Only the 24-byte record header is decoded. No BinXML payload is inflated,
    so the result never contains an Event ID, provider or rendered message.
    """
    header = parse_evtx_header(data)
    notes: list[str] = list(header["notes"])
    records: list[dict[str, Any]] = []
    base = header["header_block_size"]
    index = 0
    while base < len(data):
        remaining = len(data) - base
        if remaining < CHUNK_HEADER_SIZE:
            notes.append("trailing bytes after the last chunk were ignored")
            break
        chunk_records = _parse_chunk(data, base, index, remaining, notes)
        if not chunk_records and data[base : base + 8] != EVTX_CHUNK_MAGIC:
            break
        records.extend(chunk_records)
        if len(records) >= MAX_RECORDS:
            break
        index += 1
        base += CHUNK_SIZE
    if header["declared_chunk_count"] != index:
        notes.append(
            f"declared chunk count {header['declared_chunk_count']} differs from chunks read {index}"
        )
    return {"records": records[:MAX_RECORDS], "chunks_read": index, "notes": notes}


# ---------------------------------------------------------------------------
# Channel metadata (inferred from the file name, never from channel state)


def channel_from_filename(name: str | None) -> dict[str, Any]:
    """Infer a channel name from a ``.evtx`` file name.

    Classic channels are the well-known Application/Security/System/Setup/
    ForwardedEvents logs. Operational channels are usually exported as
    ``Provider%4Operational.evtx``; ``%4`` is decoded as ``/``. The file name is
    a hint only: it says nothing about whether the channel is enabled.
    """
    notes: list[str] = []
    if not name:
        return {
            "channel": None,
            "channel_type": "unknown",
            "channel_source": "none",
            "notes": ["no file name supplied; channel not inferred"],
        }

    stem = name.replace("\\", "/").rsplit("/", 1)[-1]
    if stem.lower().endswith(".evtx"):
        stem = stem[:-5]
    decoded = stem.replace("%4", "/")
    lowered = decoded.lower()
    if lowered in CLASSIC_CHANNELS:
        channel_type = "classic"
    elif "/" in decoded or lowered.endswith("operational"):
        channel_type = "operational"
    else:
        channel_type = "unknown"
        notes.append("file name does not identify a known classic or operational channel")
    notes.append("file name alone does not prove the channel was enabled at collection time")
    return {
        "channel": decoded or None,
        "channel_type": channel_type,
        "channel_source": "filename",
        "notes": notes,
    }


def analyse_evtx(data: bytes, name: str | None = None) -> dict[str, Any]:
    """Combine header, inferred channel metadata and record headers."""
    header = parse_evtx_header(data)
    extracted = extract_event_records(data)
    channel = channel_from_filename(name)
    return {
        "format": "evtx",
        "file_name": name,
        "channel": channel["channel"],
        "channel_type": channel["channel_type"],
        "channel_source": channel["channel_source"],
        "header": header,
        "records": extracted["records"],
        "record_count": len(extracted["records"]),
        "chunks_read": extracted["chunks_read"],
        "enablement_inferred": False,
        "notes": list(dict.fromkeys(header["notes"] + extracted["notes"] + channel["notes"])),
    }


# ---------------------------------------------------------------------------
# Boot / shutdown / restart correlation


def _coerce_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _record_value(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def correlate_boot_events(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Group records by known boot/shutdown Event IDs and infer restarts.

    Each input record needs an ``event_id`` (``EventID`` is accepted as an
    alias). ``event_record_id`` (also ``EventRecordID`` or ``record_id``),
    ``timestamp``, ``channel`` and ``provider`` are copied through when
    present. Unrecognised IDs are counted and ignored; no field is fabricated.

    A restart is inferred when a boot record follows a shutdown record in
    EventRecordID order. It is reported as an inference, not as an observed
    event, because no message text is parsed here.
    """
    recognised: list[dict[str, Any]] = []
    ignored = 0
    for raw in records:
        event_id = _coerce_int(_record_value(raw, "event_id", "EventID"))
        if event_id is None or event_id not in _EVENT_IDS:
            ignored += 1
            continue
        phase, label, source = _EVENT_IDS[event_id]
        recognised.append(
            {
                "event_id": event_id,
                "phase": phase,
                "label": label,
                "expected_source": source,
                "event_record_id": _coerce_int(
                    _record_value(raw, "event_record_id", "EventRecordID", "record_id")
                ),
                "timestamp": _record_value(raw, "timestamp", "time_created"),
                "channel": _record_value(raw, "channel", "Channel"),
                "provider": _record_value(raw, "provider", "Provider"),
            }
        )

    recognised.sort(key=lambda item: (item["event_record_id"] or 0, str(item["timestamp"] or "")))
    by_event_id: dict[str, list[dict[str, Any]]] = {}
    by_phase: dict[str, list[dict[str, Any]]] = {}
    for item in recognised:
        by_event_id.setdefault(str(item["event_id"]), []).append(item)
        by_phase.setdefault(item["phase"], []).append(item)

    notes: list[str] = []
    if ignored:
        notes.append(f"{ignored} record(s) had no known boot/shutdown Event ID and were ignored")
    if not recognised:
        notes.append("no known boot/shutdown Event ID in the input")

    restarts: list[dict[str, Any]] = []
    pending: dict[str, Any] | None = None
    for item in recognised:
        if item["phase"] in ("shutdown", "unclean_shutdown"):
            if pending is None or item["phase"] == pending["phase"] or (
                pending["phase"] == "shutdown" and item["phase"] == "unclean_shutdown"
            ):
                pending = item
        elif item["phase"] == "boot" and pending is not None:
            restarts.append(
                {
                    "kind": "unclean" if pending["phase"] == "unclean_shutdown" else "clean",
                    "shutdown_event_id": pending["event_id"],
                    "shutdown_record_id": pending["event_record_id"],
                    "boot_event_id": item["event_id"],
                    "boot_record_id": item["event_record_id"],
                    "inferred": True,
                    "note": "inferred from ordered Event IDs; no event message was parsed",
                }
            )
            pending = None

    return {
        "events": recognised,
        "by_event_id": by_event_id,
        "by_phase": by_phase,
        "restarts": restarts,
        "known_event_ids": sorted(_EVENT_IDS),
        "recognized_count": len(recognised),
        "ignored_count": ignored,
        "notes": notes,
    }


def iter_boot_events(records: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Convenience generator yielding only recognised, correlation-ready events."""
    return iter(correlate_boot_events(records)["events"])
