"""Synthetic EVTX header/chunk/record tests and boot-event correlation.

Byte layouts are built locally from the public EVTX structure; no real event
logs, third-party libraries or network access are needed. Only the fixed
record header is exercised, so the tests also assert that no BinXML-derived
field (Event ID, provider, message) is invented.
"""

import struct
import unittest
from datetime import datetime, timezone

from garbage_intel import windows_artifacts as wa


EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime(moment):
    return int((moment - EPOCH_1601).total_seconds() * 10_000_000)


def make_chunk(records, *, first_id=None, last_id=None, first_number=None,
               last_number=None, magic=wa.EVTX_CHUNK_MAGIC, last_record_offset=None):
    chunk = bytearray(wa.CHUNK_SIZE)
    chunk[0:8] = magic
    ids = [record[0] for record in records]
    struct.pack_into("<Q", chunk, 8, (ids[0] if ids else 0) if first_number is None else first_number)
    struct.pack_into("<Q", chunk, 16, (ids[-1] if ids else 0) if last_number is None else last_number)
    # EventRecordIDs live at 0x18/0x20; record numbers at 0x08/0x10.
    struct.pack_into("<Q", chunk, 24, (ids[0] if ids else 0) if first_id is None else first_id)
    struct.pack_into("<Q", chunk, 32, (ids[-1] if ids else 0) if last_id is None else last_id)
    struct.pack_into("<I", chunk, 40, 128)
    position = wa.CHUNK_HEADER_SIZE
    for record_id, timestamp, payload in records:
        size = wa.RECORD_HEADER_SIZE + len(payload)
        struct.pack_into("<IIQQ", chunk, position, wa.EVTX_RECORD_SIGNATURE, size, record_id, timestamp)
        chunk[position + wa.RECORD_HEADER_SIZE : position + size] = payload
        position += size
    struct.pack_into("<I", chunk, 44, position if last_record_offset is None else last_record_offset)
    struct.pack_into("<I", chunk, 48, position)
    return bytes(chunk)


def make_evtx(chunks, *, next_record_number=0, chunk_count=None, magic=wa.EVTX_FILE_MAGIC):
    header = bytearray(wa.FILE_HEADER_SIZE)
    header[:8] = magic
    struct.pack_into("<Q", header, 8, 0)
    struct.pack_into("<Q", header, 16, 0)
    struct.pack_into("<Q", header, 24, next_record_number)
    struct.pack_into("<I", header, 32, 128)
    struct.pack_into("<H", header, 40, 1)
    struct.pack_into("<H", header, 42, 3)
    struct.pack_into("<H", header, 44, 4096)
    struct.pack_into("<I", header, 48, len(chunks) if chunk_count is None else chunk_count)
    return bytes(header) + b"".join(chunks)


class HeaderTests(unittest.TestCase):
    def test_reads_file_header_fields(self):
        data = make_evtx([make_chunk([])], next_record_number=1234)
        result = wa.parse_evtx_header(data)
        self.assertEqual(result["format"], "evtx")
        self.assertEqual(result["major_version"], 3)
        self.assertEqual(result["minor_version"], 1)
        self.assertEqual(result["next_record_number"], 1234)
        self.assertEqual(result["header_block_size"], 4096)
        self.assertEqual(result["declared_chunk_count"], 1)
        self.assertEqual(result["notes"], [])

    def test_unusual_version_is_noted_not_fatal(self):
        data = bytearray(make_evtx([make_chunk([])]))
        struct.pack_into("<H", data, 42, 2)
        result = wa.parse_evtx_header(bytes(data))
        self.assertEqual(result["major_version"], 2)
        self.assertTrue(any("version" in note for note in result["notes"]))

    def test_rejects_wrong_magic_and_truncated_header(self):
        with self.assertRaisesRegex(wa.EvtxFormatError, "not an EVTX file"):
            wa.parse_evtx_header(make_evtx([], magic=b"NotElf!\x00"))
        with self.assertRaisesRegex(wa.EvtxFormatError, "truncated"):
            wa.parse_evtx_header(b"ElfFile\x00" + b"\0" * 16)


class RecordHeaderTests(unittest.TestCase):
    def test_preserves_original_64bit_record_id_and_timestamp(self):
        record_id = 0x1_0000_00FF
        when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        data = make_evtx([make_chunk([(record_id, filetime(when), b"\x01\x02")])])
        result = wa.analyse_evtx(data, "C:\\Windows\\System32\\winevt\\Logs\\System.evtx")
        self.assertEqual(result["record_count"], 1)
        self.assertEqual(result["chunks_read"], 1)
        self.assertFalse(result["enablement_inferred"])

        record = result["records"][0]
        self.assertGreater(record_id, 2**32)
        self.assertEqual(record["event_record_id"], record_id)
        self.assertEqual(record["timestamp"], "2026-01-02T03:04:05Z")
        self.assertEqual(record["record_size"], 26)
        self.assertEqual(record["chunk_index"], 0)
        for invented in ("event_id", "EventID", "provider", "message", "channel"):
            self.assertNotIn(invented, record)

    def test_bad_record_signature_is_not_parsed(self):
        chunk = bytearray(make_chunk([(1, filetime(datetime(2026, 1, 1, tzinfo=timezone.utc)), b"")]))
        struct.pack_into("<I", chunk, wa.CHUNK_HEADER_SIZE, 0x12345678)
        result = wa.extract_event_records(make_evtx([bytes(chunk)]))
        self.assertEqual(result["records"], [])
        self.assertTrue(any("signature" in note for note in result["notes"]))

    def test_record_size_smaller_than_header_is_rejected(self):
        chunk = bytearray(make_chunk([(1, filetime(datetime(2026, 1, 1, tzinfo=timezone.utc)), b"")]))
        struct.pack_into("<I", chunk, wa.CHUNK_HEADER_SIZE + 4, 8)
        result = wa.extract_event_records(make_evtx([bytes(chunk)]))
        self.assertEqual(result["records"], [])
        self.assertTrue(any("size" in note for note in result["notes"]))

    def test_record_size_past_chunk_is_rejected(self):
        chunk = bytearray(make_chunk([(1, filetime(datetime(2026, 1, 1, tzinfo=timezone.utc)), b"")]))
        struct.pack_into("<I", chunk, wa.CHUNK_HEADER_SIZE + 4, wa.CHUNK_SIZE)
        result = wa.extract_event_records(make_evtx([bytes(chunk)]))
        self.assertEqual(result["records"], [])
        self.assertTrue(any("size" in note for note in result["notes"]))

    def test_reads_records_from_multiple_chunks(self):
        stamp = filetime(datetime(2026, 1, 1, tzinfo=timezone.utc))
        first = make_chunk([(1, stamp, b""), (2, stamp, b"xx")])
        second = make_chunk([(3, stamp, b"")], first_id=3, last_id=3)
        result = wa.extract_event_records(make_evtx([first, second]))
        self.assertEqual(result["chunks_read"], 2)
        self.assertEqual([item["event_record_id"] for item in result["records"]], [1, 2, 3])

    def test_bad_chunk_signature_stops_with_note(self):
        stamp = filetime(datetime(2026, 1, 1, tzinfo=timezone.utc))
        bad = make_chunk([(1, stamp, b"")], magic=b"ElfBnk\x00\x00")
        good = make_chunk([(2, stamp, b"")], first_id=2, last_id=2)
        result = wa.extract_event_records(make_evtx([bad, good]))
        self.assertEqual(result["records"], [])
        self.assertTrue(any("ElfChnk" in note for note in result["notes"]))

    def test_record_outside_chunk_range_is_noted(self):
        stamp = filetime(datetime(2026, 1, 1, tzinfo=timezone.utc))
        data = make_evtx([make_chunk([(9, stamp, b"")], first_id=100, last_id=200)])
        result = wa.extract_event_records(data)
        self.assertEqual(result["records"][0]["event_record_id"], 9)
        self.assertTrue(any("outside the chunk range" in note for note in result["notes"]))


    def test_record_numbers_are_not_mistaken_for_event_record_ids(self):
        stamp = filetime(datetime(2026, 1, 1, tzinfo=timezone.utc))
        chunk = make_chunk([(100, stamp, b"")], first_number=1, last_number=1)
        result = wa.extract_event_records(make_evtx([chunk]))
        self.assertEqual(result["records"][0]["event_record_id"], 100)
        self.assertFalse(any("outside the chunk range" in note for note in result["notes"]))

    def test_last_record_is_not_lost_when_0x2c_points_at_its_start(self):
        stamp = filetime(datetime(2026, 1, 1, tzinfo=timezone.utc))
        first_end = wa.CHUNK_HEADER_SIZE + wa.RECORD_HEADER_SIZE + 1
        records_end = first_end * 2 - wa.CHUNK_HEADER_SIZE
        chunk = bytearray(make_chunk([(1, stamp, b"x"), (2, stamp, b"x")]))
        # 0x2C is the start of the last record; 0x30 is the free-space offset
        # (exclusive end). The last record must still be read.
        struct.pack_into("<I", chunk, 44, first_end)
        struct.pack_into("<I", chunk, 48, records_end)
        result = wa.extract_event_records(make_evtx([bytes(chunk)]))
        self.assertEqual([item["event_record_id"] for item in result["records"]], [1, 2])

        # An out-of-range free-space offset falls back to scanning the chunk.
        struct.pack_into("<I", chunk, 48, 0xFFFFFFFF)
        result = wa.extract_event_records(make_evtx([bytes(chunk)]))
        self.assertEqual([item["event_record_id"] for item in result["records"]], [1, 2])


class ChannelTests(unittest.TestCase):
    def test_classic_channel(self):
        result = wa.channel_from_filename("System.evtx")
        self.assertEqual(result["channel"], "System")
        self.assertEqual(result["channel_type"], "classic")
        self.assertEqual(result["channel_source"], "filename")

    def test_operational_channel_decodes_percent4(self):
        result = wa.channel_from_filename("Microsoft-Windows-Kernel-Boot%4Operational.evtx")
        self.assertEqual(result["channel"], "Microsoft-Windows-Kernel-Boot/Operational")
        self.assertEqual(result["channel_type"], "operational")
        self.assertTrue(any("enabled" in note for note in result["notes"]))

    def test_unknown_and_missing_file_names(self):
        custom = wa.channel_from_filename("CustomExport.evtx")
        self.assertEqual(custom["channel"], "CustomExport")
        self.assertEqual(custom["channel_type"], "unknown")
        missing = wa.channel_from_filename(None)
        self.assertIsNone(missing["channel"])
        self.assertEqual(missing["channel_source"], "none")

    def test_presence_of_file_does_not_claim_enablement(self):
        stamp = filetime(datetime(2026, 1, 1, tzinfo=timezone.utc))
        data = make_evtx([make_chunk([(1, stamp, b"")])])
        result = wa.analyse_evtx(data, "Application.evtx")
        self.assertEqual(result["channel"], "Application")
        self.assertFalse(result["enablement_inferred"])
        self.assertTrue(any("enabled" in note for note in result["notes"]))


def record(event_id, record_id, timestamp=None, **extra):
    return {"event_id": event_id, "event_record_id": record_id, "timestamp": timestamp, **extra}


class CorrelationTests(unittest.TestCase):
    def test_groups_known_ids_in_event_record_id_order(self):
        records = [
            record(6005, 30, "2026-01-02T06:00:00Z", channel="System"),
            record(9999, 40, "2026-01-02T07:00:00Z"),
            record(6005, 10, "2026-01-01T06:00:00Z"),
            record(1074, 11, "2026-01-01T22:00:00Z", provider="User32"),
            record(6006, 12, "2026-01-01T22:00:01Z"),
            record(41, 20, "2026-01-02T01:00:00Z"),
            record(6008, 21, "2026-01-02T01:00:02Z"),
        ]
        result = wa.correlate_boot_events(records)
        self.assertEqual(result["recognized_count"], 6)
        self.assertEqual(result["ignored_count"], 1)
        self.assertEqual([item["event_record_id"] for item in result["events"]], [10, 11, 12, 20, 21, 30])
        self.assertEqual(
            [item["event_record_id"] for item in result["by_event_id"]["6005"]], [10, 30]
        )
        self.assertEqual(
            [item["event_record_id"] for item in result["by_phase"]["boot"]], [10, 30]
        )
        self.assertEqual(
            [item["event_record_id"] for item in result["by_phase"]["shutdown"]], [11, 12]
        )
        self.assertEqual(
            [item["event_record_id"] for item in result["by_phase"]["unclean_shutdown"]], [20, 21]
        )
        self.assertEqual(result["events"][0]["expected_source"], "EventLog")
        self.assertEqual(result["events"][1]["provider"], "User32")
        self.assertTrue(any("ignored" in note for note in result["notes"]))

    def test_restarts_are_inferred_from_shutdown_followed_by_boot(self):
        records = [
            record(6005, 1),
            record(6006, 2),
            record(6005, 3),
            record(6008, 4),
            record(12, 5),
        ]
        result = wa.correlate_boot_events(records)
        self.assertEqual(len(result["restarts"]), 2)
        clean, unclean = result["restarts"]
        self.assertEqual(clean["kind"], "clean")
        self.assertEqual((clean["shutdown_record_id"], clean["boot_record_id"]), (2, 3))
        self.assertEqual(unclean["kind"], "unclean")
        self.assertEqual((unclean["shutdown_record_id"], unclean["boot_record_id"]), (4, 5))
        self.assertTrue(all(item["inferred"] for item in result["restarts"]))

    def test_empty_input_and_field_aliases(self):
        empty = wa.correlate_boot_events([record(7, 1)])
        self.assertEqual(empty["events"], [])
        self.assertEqual(empty["by_phase"], {})
        self.assertEqual(len(empty["known_event_ids"]), len(wa._EVENT_IDS))
        self.assertTrue(any("no known" in note for note in empty["notes"]))

        aliased = wa.correlate_boot_events(
            [{"EventID": "6005", "EventRecordID": 5, "Channel": "System", "timestamp": "2026-01-01T00:00:00Z"}]
        )
        self.assertEqual(aliased["events"][0]["event_id"], 6005)
        self.assertEqual(aliased["events"][0]["event_record_id"], 5)
        self.assertEqual(aliased["events"][0]["channel"], "System")
        self.assertEqual(list(wa.iter_boot_events([record(6005, 1)]))[0]["phase"], "boot")


if __name__ == "__main__":
    unittest.main()
