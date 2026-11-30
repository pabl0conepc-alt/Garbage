"""Tests for local-first acquisition metadata (G-0003, G-0004, G-0005, G-0027)."""

import hashlib
import json
import struct
import unittest
import zlib

from garbage_intel.acquisition import (
    AcquisitionMetadata,
    AcquisitionSource,
    ClockInfo,
    PartitionEntry,
    PartitionTable,
    from_json,
    parse_partition_table,
    to_json,
)
from garbage_intel.errors import ValidationError
from garbage_intel.modules.file_intel import analyse_partition_table, analyze_bytes

EFI_TYPE_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
# GUIDs are stored on disk with the first three fields in little-endian order.
UNIQUE_GUID = bytes.fromhex("33221100554477668899aabbccddeeff")


def source_payload(**overrides):
    payload = {
        "manufacturer": "Example Storage",
        "model": "SSD-1000",
        "serial_number": "SN-0001",
        "declared_capacity_bytes": 1_000_204_038_144,
        "logical_sector_bytes": 512,
        "physical_sector_bytes": 4096,
        "interface": "SATA",
        "notes": "Declared capacity read from the device label.",
    }
    payload.update(overrides)
    return payload


def mbr_bytes(entries=(), *, sector_bytes=512, signature=True):
    data = bytearray(sector_bytes)
    if signature:
        data[sector_bytes - 2 : sector_bytes] = b"\x55\xaa"
    for index, (status, partition_type, start, count) in enumerate(entries):
        offset = 446 + index * 16
        data[offset] = status
        data[offset + 4] = partition_type
        struct.pack_into("<II", data, offset + 8, start, count)
    return bytes(data)


def gpt_bytes(*, sector_bytes=512, entries=None):
    if entries is None:
        entries = [(EFI_TYPE_GUID, UNIQUE_GUID, 2048, 10239, 0, "EFI System")]
    entry_size = 128
    count = 128
    array = bytearray(count * entry_size)
    for index, (type_guid, unique_guid, first, last, attributes, name) in enumerate(entries):
        offset = index * entry_size
        array[offset : offset + 16] = type_guid
        array[offset + 16 : offset + 32] = unique_guid
        struct.pack_into("<QQQ", array, offset + 32, first, last, attributes)
        encoded = name.encode("utf-16-le")
        array[offset + 56 : offset + 56 + len(encoded)] = encoded

    header = bytearray(92)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<Q", header, 24, 1)
    struct.pack_into("<Q", header, 32, 2)
    struct.pack_into("<Q", header, 40, 2)
    struct.pack_into("<Q", header, 48, 34)
    struct.pack_into("<Q", header, 72, 2)
    struct.pack_into("<I", header, 80, count)
    struct.pack_into("<I", header, 84, entry_size)
    struct.pack_into("<I", header, 88, zlib.crc32(bytes(array)) & 0xFFFFFFFF)
    struct.pack_into("<I", header, 16, zlib.crc32(bytes(header)) & 0xFFFFFFFF)
    header_sector = bytes(header) + bytes(sector_bytes - 92)
    protective = mbr_bytes([(0, 0xEE, 1, 33)])
    return protective + header_sector + bytes(array)


class SourceTests(unittest.TestCase):
    def test_g0003_identity_and_capacity_round_trip(self):
        source = AcquisitionSource.from_dict(source_payload())
        self.assertEqual(source.manufacturer, "Example Storage")
        self.assertEqual(source.model, "SSD-1000")
        self.assertEqual(source.serial_number, "SN-0001")
        self.assertEqual(source.declared_capacity_bytes, 1_000_204_038_144)
        self.assertEqual(source.to_dict(), source_payload())

    def test_g0003_invalid_identity_is_rejected(self):
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(serial_number="   "))
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(declared_capacity_bytes=0))
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(serial_number="SN\x00-1"))
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(unexpected="value"))

    def test_g0004_sector_geometry_validation(self):
        source = AcquisitionSource.from_dict(source_payload())
        self.assertEqual((source.logical_sector_bytes, source.physical_sector_bytes), (512, 4096))
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(physical_sector_bytes=512, logical_sector_bytes=4096))
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(physical_sector_bytes=768))
        with self.assertRaises(ValidationError):
            AcquisitionSource.from_dict(source_payload(logical_sector_bytes=256))
        # Direct construction uses the same validation, not only from_dict().
        with self.assertRaises(ValidationError):
            AcquisitionSource("A", "B", "C", 1000, 512, 1025)


class PartitionTableTests(unittest.TestCase):
    def test_g0005_mbr_table_is_recorded_before_filesystem(self):
        raw = mbr_bytes(
            [(0x80, 0x07, 2048, 102400), (0, 0x83, 104448, 204800)]
        )
        table = parse_partition_table(raw)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(table.sector_bytes, 512)
        self.assertTrue(table.captured_before_filesystem)
        self.assertEqual(table.raw_table_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual([entry.number for entry in table.entries], [1, 2])
        self.assertEqual([entry.partition_type for entry in table.entries], ["0x07", "0x83"])
        self.assertEqual([entry.start_sector for entry in table.entries], [2048, 104448])
        self.assertEqual([entry.sector_count for entry in table.entries], [102400, 204800])
        self.assertEqual([entry.bootable for entry in table.entries], [True, False])

    def test_g0005_gpt_entries_keep_raw_type_and_guid(self):
        table = parse_partition_table(gpt_bytes())
        self.assertEqual(table.scheme, "gpt")
        self.assertEqual(len(table.entries), 1)
        entry = table.entries[0]
        self.assertEqual(entry.number, 1)
        self.assertEqual(entry.partition_type, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
        self.assertEqual(entry.unique_id, "00112233-4455-6677-8899-aabbccddeeff")
        self.assertEqual(entry.name, "EFI System")
        self.assertEqual(entry.start_sector, 2048)
        self.assertEqual(entry.sector_count, 8192)
        self.assertEqual(entry.attributes, "0x0")
        self.assertFalse(entry.bootable)
        self.assertTrue(table.captured_before_filesystem)

    def test_g0005_crc_mismatch_is_flagged_without_discarding_entries(self):
        raw = bytearray(gpt_bytes())
        raw[512 + 16] ^= 0xFF  # corrupt the stored header CRC
        table = parse_partition_table(bytes(raw))
        self.assertEqual(table.scheme, "gpt")
        self.assertEqual(len(table.entries), 1)
        self.assertIn("CRC mismatch", table.notes)

    def test_g0005_gpt_header_size_beyond_the_92_byte_core(self):
        raw = bytearray(gpt_bytes())
        # A valid GPT may declare a header larger than the fixed core fields;
        # its CRC then covers the whole declared span.
        struct.pack_into("<I", raw, 512 + 12, 96)
        struct.pack_into("<I", raw, 512 + 16, 0)
        struct.pack_into(
            "<I", raw, 512 + 16, zlib.crc32(bytes(raw[512 : 512 + 96])) & 0xFFFFFFFF
        )
        table = parse_partition_table(bytes(raw))
        self.assertEqual(table.scheme, "gpt")
        self.assertEqual(len(table.entries), 1)
        self.assertNotIn("CRC mismatch", table.notes)

        short = bytearray(gpt_bytes())
        struct.pack_into("<I", short, 512 + 12, 4096)
        with self.assertRaises(ValidationError):
            parse_partition_table(bytes(short[:1200]))

        # A declared header may not exceed the logical sector even when all
        # the bytes and a matching CRC are present.
        oversized = bytearray(gpt_bytes())
        struct.pack_into("<I", oversized, 512 + 12, 4096)
        struct.pack_into("<I", oversized, 512 + 16, 0)
        struct.pack_into(
            "<I", oversized, 512 + 16,
            zlib.crc32(bytes(oversized[512 : 512 + 4096])) & 0xFFFFFFFF,
        )
        with self.assertRaises(ValidationError):
            parse_partition_table(bytes(oversized))

    def test_g0005_mbr_signature_at_0x1fe_on_4kn_media(self):
        raw = mbr_bytes([(0, 0x07, 2048, 1024)], sector_bytes=4096)
        table = parse_partition_table(raw, sector_bytes=4096)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(table.sector_bytes, 4096)
        self.assertEqual([entry.start_sector for entry in table.entries], [2048])

    def test_g0005_unreadable_or_oversized_bytes_are_rejected(self):
        with self.assertRaises(ValidationError):
            parse_partition_table(b"\x00" * 512)
        with self.assertRaises(ValidationError):
            parse_partition_table(b"not bytes")
        with self.assertRaises(ValidationError):
            parse_partition_table(b"\x00" * (8 * 1024 * 1024 + 1))
        with self.assertRaises(ValidationError):
            parse_partition_table(mbr_bytes(), sector_bytes=256)

    def test_g0005_duplicate_numbers_rejected_and_entries_round_trip(self):
        entry = PartitionEntry.from_dict(
            {
                "number": 1,
                "start_sector": 2048,
                "sector_count": 4096,
                "partition_type": "0x83",
            }
        )
        self.assertEqual(entry.to_dict()["partition_type"], "0x83")
        with self.assertRaises(ValidationError):
            PartitionTable(scheme="mbr", sector_bytes=512, entries=(entry, entry))
        table = PartitionTable.from_dict(
            {
                "scheme": "mbr",
                "sector_bytes": 512,
                "entries": [entry.to_dict()],
                "raw_table_sha256": "a" * 64,
            }
        )
        self.assertEqual(table.to_dict()["entries"], [entry.to_dict()])


class ClockTests(unittest.TestCase):
    def test_g0027_drift_is_derived_from_device_and_host_clocks(self):
        clock = ClockInfo.from_dict(
            {
                "device_time": "2026-11-29T10:00:05-03:00",
                "timezone": "America/Sao_Paulo",
                "host_time": "2026-11-29T13:00:00Z",
            }
        )
        self.assertEqual(clock.drift_seconds, 5)
        self.assertEqual(clock.device_time, "2026-11-29T10:00:05-03:00")
        self.assertEqual(clock.timezone, "America/Sao_Paulo")

    def test_g0027_negative_drift_and_manual_drift(self):
        clock = ClockInfo.from_dict(
            {
                "device_time": "2026-11-29T12:59:55Z",
                "timezone": "UTC",
                "host_time": "2026-11-29T13:00:00Z",
            }
        )
        self.assertEqual(clock.drift_seconds, -5)
        manual = ClockInfo.from_dict(
            {"device_time": "2026-11-29T12:59:55Z", "timezone": "UTC", "drift_seconds": 42}
        )
        self.assertEqual(manual.drift_seconds, 42)
        self.assertEqual(manual.host_time, "")

    def test_g0027_inconsistent_drift_is_rejected(self):
        with self.assertRaises(ValidationError):
            ClockInfo.from_dict(
                {
                    "device_time": "2026-11-29T13:00:05Z",
                    "timezone": "UTC",
                    "host_time": "2026-11-29T13:00:00Z",
                    "drift_seconds": 99,
                }
            )

    def test_g0027_naive_time_and_unknown_timezone_are_rejected(self):
        with self.assertRaises(ValidationError):
            ClockInfo.from_dict({"device_time": "2026-11-29T10:00:00", "timezone": "UTC"})
        with self.assertRaises(ValidationError):
            ClockInfo.from_dict(
                {"device_time": "2026-11-29T10:00:00Z", "timezone": "Mars/Olympus"}
            )

    def test_g0027_observed_time_is_normalised_to_utc(self):
        clock = ClockInfo.from_dict(
            {
                "device_time": "2026-11-29T13:00:00+00:00",
                "timezone": "-03:00",
                "observed_at": "2026-11-29T10:00:00-03:00",
            }
        )
        self.assertEqual(clock.observed_at, "2026-11-29T13:00:00Z")
        self.assertEqual(clock.timezone, "-03:00")
        self.assertEqual(clock.device_time, "2026-11-29T13:00:00+00:00")
        self.assertIsNone(clock.drift_seconds)


class JsonAndIntegrationTests(unittest.TestCase):
    def test_json_round_trip_preserves_all_records(self):
        bundle = AcquisitionMetadata(
            source=AcquisitionSource.from_dict(source_payload()),
            partition_table=parse_partition_table(mbr_bytes([(0, 0x83, 2048, 1024)])),
            clock=ClockInfo.from_dict(
                {
                    "device_time": "2026-11-29T10:00:05-03:00",
                    "timezone": "America/Sao_Paulo",
                    "host_time": "2026-11-29T13:00:00Z",
                }
            ),
        )
        text = to_json(bundle)
        self.assertEqual(text, json.dumps(bundle.to_dict(), ensure_ascii=False, sort_keys=True, indent=2))
        restored = from_json(text)
        self.assertEqual(restored.to_dict(), bundle.to_dict())
        self.assertEqual(restored.clock.drift_seconds, 5)
        self.assertEqual(restored.partition_table.scheme, "mbr")

    def test_json_rejects_invalid_payloads(self):
        with self.assertRaises(ValidationError):
            from_json("not json")
        with self.assertRaises(ValidationError):
            from_json(json.dumps({"source": source_payload(), "schema_version": 2}))
        with self.assertRaises(ValidationError):
            from_json(json.dumps({"source": source_payload(), "surprise": 1}))
        with self.assertRaises(ValidationError):
            to_json({"not": "a record"})

    def test_file_intel_bridge_is_additive(self):
        raw = mbr_bytes([(0, 0x83, 2048, 1024)])
        table = analyse_partition_table(raw)
        self.assertIsInstance(table, PartitionTable)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(table.to_dict()["entries"][0]["partition_type"], "0x83")
        # Existing file analysis keeps its public behaviour.
        analysis = analyze_bytes(b"%PDF-1.4\n%%EOF", "report.pdf")
        self.assertEqual(analysis["format"], "pdf")

    def test_no_people_fields_are_collected(self):
        payload = AcquisitionMetadata(source=AcquisitionSource.from_dict(source_payload())).to_dict()
        serialised = json.dumps(payload).lower()
        for forbidden in ("person", "username", "operator", "email", "phone", "doxx"):
            self.assertNotIn(forbidden, serialised)


if __name__ == "__main__":
    unittest.main()
