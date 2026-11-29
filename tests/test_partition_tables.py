"""Synthetic-bytes tests for the read-only partition table module."""

import struct
import unittest
import zlib

from garbage_intel.partition_tables import parse_gpt, parse_mbr, partition_report

EFI_GUID = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
LINUX_GUID = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
DISK_GUID = "12345678-1234-5678-9ABC-DEF012345678"
UNIQUE_GUID = "AABBCCDD-EEFF-0011-2233-445566778899"

BLOCK = 512
BACKUP_LBA = 66
NUM_ENTRIES = 128
ENTRY_SIZE = 128
ARRAY_SECTORS = (NUM_ENTRIES * ENTRY_SIZE) // BLOCK
SECONDARY_ENTRY_LBA = BACKUP_LBA - ARRAY_SECTORS
FIRST_USABLE = 34
LAST_USABLE = BACKUP_LBA - 1
IMAGE_SIZE = (BACKUP_LBA + 1) * BLOCK
ZERO_GUID = "00000000-0000-0000-0000-000000000000"


def guid_bytes(value: str) -> bytes:
    raw = bytes.fromhex(value.replace("-", ""))
    return raw[0:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:]


def make_mbr(entries, *, signature=0x55AA, sector_count=10000) -> bytes:
    sector = bytearray(BLOCK)
    struct.pack_into(">H", sector, 510, signature)
    for index, (partition_type, start, count, status) in enumerate(entries):
        offset = 446 + 16 * index
        sector[offset] = status
        sector[offset + 4] = partition_type
        struct.pack_into("<II", sector, offset + 8, start, count)
    return bytes(sector) + bytes(sector_count * BLOCK)


def make_header(
    current: int,
    backup: int,
    first_usable: int,
    last_usable: int,
    entry_lba: int,
    array_crc: int,
) -> bytes:
    header = bytearray(92)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<QQQQ", header, 24, current, backup, first_usable, last_usable)
    header[56:72] = guid_bytes(DISK_GUID)
    struct.pack_into("<Q", header, 72, entry_lba)
    struct.pack_into("<II", header, 80, NUM_ENTRIES, ENTRY_SIZE)
    struct.pack_into("<I", header, 88, array_crc)
    struct.pack_into("<I", header, 16, zlib.crc32(bytes(header)) & 0xFFFFFFFF)
    return bytes(header)


def make_entries(specs) -> bytearray:
    array = bytearray(NUM_ENTRIES * ENTRY_SIZE)
    for index, (type_guid, first, last, name) in enumerate(specs):
        offset = index * ENTRY_SIZE
        array[offset : offset + 16] = guid_bytes(type_guid)
        array[offset + 16 : offset + 32] = guid_bytes(UNIQUE_GUID)
        struct.pack_into("<QQQ", array, offset + 32, first, last, 0)
        encoded = name.encode("utf-16-le")
        array[offset + 56 : offset + 56 + len(encoded)] = encoded
    return array


def make_gpt(
    specs,
    *,
    corrupt_primary_crc=False,
    corrupt_primary_array=False,
    corrupt_secondary_crc=False,
    corrupt_secondary_array=False,
    secondary_first_usable=None,
    omit_secondary=False,
) -> bytes:
    array = make_entries(specs)
    secondary_array = bytearray(array)
    primary_crc = zlib.crc32(bytes(array)) & 0xFFFFFFFF
    secondary_crc = zlib.crc32(bytes(secondary_array)) & 0xFFFFFFFF
    if corrupt_primary_array:
        array[56] ^= 0x01
    if corrupt_secondary_array:
        secondary_array[40] ^= 0x01
    primary = bytearray(
        make_header(1, BACKUP_LBA, FIRST_USABLE, LAST_USABLE, 2, primary_crc)
    )
    secondary = bytearray(
        make_header(
            BACKUP_LBA,
            1,
            FIRST_USABLE if secondary_first_usable is None else secondary_first_usable,
            LAST_USABLE,
            SECONDARY_ENTRY_LBA,
            secondary_crc,
        )
    )
    if corrupt_primary_crc:
        primary[8] ^= 0x01
    if corrupt_secondary_crc:
        secondary[8] ^= 0x01

    image = bytearray(IMAGE_SIZE)
    protective = make_mbr([(0xEE, 0, BACKUP_LBA + 1, 0)], signature=0x55AA, sector_count=0)
    image[0:BLOCK] = protective[:BLOCK]
    image[BLOCK : BLOCK + 92] = primary
    image[2 * BLOCK : 2 * BLOCK + len(array)] = array
    if not omit_secondary:
        offset = SECONDARY_ENTRY_LBA * BLOCK
        image[offset : offset + len(secondary_array)] = secondary_array
        image[BACKUP_LBA * BLOCK : BACKUP_LBA * BLOCK + 92] = secondary
    return bytes(image)


class MbrTests(unittest.TestCase):
    def test_reads_active_partition_and_ignores_empty_entries(self):
        mbr = make_mbr([(0x83, 2048, 4096, 0x80)])
        result = parse_mbr(mbr, image_size=10000 * BLOCK)
        self.assertTrue(result["valid"], result["issues"])
        self.assertTrue(result["signature_ok"])
        self.assertTrue(result["bounds_checked"])
        self.assertEqual(result["overlaps"], [])
        self.assertEqual(len(result["partitions"]), 1)
        partition = result["partitions"][0]
        self.assertEqual(partition["index"], 1)
        self.assertEqual(partition["type"], "0x83")
        self.assertTrue(partition["bootable"])
        self.assertEqual(partition["start_lba"], 2048)
        self.assertEqual(partition["end_lba"], 6143)
        self.assertEqual(partition["start_byte"], 2048 * BLOCK)

    def test_detects_overlapping_entries(self):
        mbr = make_mbr([(0x83, 100, 100, 0), (0x07, 150, 200, 0)])
        result = parse_mbr(mbr, image_size=10000 * BLOCK)
        self.assertFalse(result["valid"])
        self.assertEqual(
            result["overlaps"],
            [{"a": 1, "b": 2, "start_lba": 150, "end_lba": 199, "sectors": 50}],
        )
        self.assertTrue(any("overlap at LBA 150..199" in issue for issue in result["issues"]))

    def test_detects_invalid_signature_and_out_of_bounds_entry(self):
        mbr = make_mbr([(0x83, 9000, 2000, 0)], signature=0x1234, sector_count=10000)
        result = parse_mbr(mbr, image_size=10000 * BLOCK)
        self.assertFalse(result["valid"])
        self.assertFalse(result["signature_ok"])
        self.assertTrue(any("invalid MBR signature" in issue for issue in result["issues"]))
        self.assertTrue(any("exceeds image bounds" in issue for issue in result["issues"]))

    def test_truncated_data_is_reported_without_raising(self):
        result = parse_mbr(b"\x00" * 100)
        self.assertFalse(result["valid"])
        self.assertTrue(any("truncated" in issue for issue in result["issues"]))
        self.assertEqual(result["partitions"], [])

    def test_single_sector_does_not_assume_bounds(self):
        mbr = make_mbr([(0x83, 2048, 4096, 0)])[:BLOCK]
        result = parse_mbr(mbr)
        self.assertFalse(result["bounds_checked"])
        self.assertTrue(result["valid"], result["issues"])


class GptTests(unittest.TestCase):
    def test_valid_gpt_crcs_headers_and_guid_names(self):
        image = make_gpt([(EFI_GUID, 34, 39, "EFI System"), (LINUX_GUID, 40, 45, "root")])
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertTrue(result["valid"], result["issues"])
        self.assertEqual(result["declared_size"], IMAGE_SIZE)
        self.assertEqual(result["size_delta"], 0)
        self.assertTrue(result["primary"]["crc32_valid"])
        self.assertTrue(result["primary"]["partition_crc32_valid"])
        self.assertTrue(result["secondary"]["crc32_valid"])
        self.assertTrue(result["secondary"]["partition_crc32_valid"])
        self.assertTrue(result["headers_match"])
        self.assertTrue(result["partitions_match"])
        self.assertEqual(result["primary"]["disk_guid"], DISK_GUID)
        self.assertEqual(result["secondary"]["current_lba"], BACKUP_LBA)
        self.assertEqual(len(result["partitions"]), 2)
        self.assertEqual(result["partitions"][0]["type_name"], "EFI System")
        self.assertEqual(result["partitions"][0]["name"], "EFI System")
        self.assertEqual(result["partitions"][0]["first_lba"], 34)
        self.assertEqual(result["partitions"][1]["sectors"], 6)
        self.assertTrue(result["protective_mbr"]["covers_image"])
        self.assertEqual(result["overlaps"], [])

    def test_gpt_header_cannot_exceed_the_logical_sector(self):
        image = bytearray(make_gpt([(LINUX_GUID, 34, 39, "data")]))
        struct.pack_into("<I", image, BLOCK + 12, 4096)
        struct.pack_into("<I", image, BLOCK + 16, 0)
        struct.pack_into(
            "<I", image, BLOCK + 16,
            zlib.crc32(bytes(image[BLOCK : BLOCK + 4096])) & 0xFFFFFFFF,
        )
        result = parse_gpt(bytes(image), IMAGE_SIZE)
        self.assertFalse(result["valid"])
        self.assertTrue(any("exceeds the logical sector" in issue for issue in result["issues"]))

    def test_protective_mbr_entry_may_start_at_lba_one(self):
        image = bytearray(make_gpt([(LINUX_GUID, 34, 39, "data")]))
        # A real protective entry starts at LBA 1 and covers through the end.
        struct.pack_into("<II", image, 446 + 8, 1, BACKUP_LBA)
        result = parse_gpt(bytes(image), IMAGE_SIZE)
        self.assertTrue(result["protective_mbr"]["covers_image"])
        self.assertTrue(result["valid"], result["issues"])

        struct.pack_into("<II", image, 446 + 8, 2, BACKUP_LBA - 2)
        self.assertFalse(
            parse_gpt(bytes(image), IMAGE_SIZE)["protective_mbr"]["covers_image"]
        )

    def test_primary_header_crc_mismatch(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")], corrupt_primary_crc=True)
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertFalse(result["valid"])
        self.assertFalse(result["primary"]["crc32_valid"])
        self.assertTrue(any("primary GPT header CRC32 mismatch" in i for i in result["issues"]))

    def test_primary_array_crc_mismatch_and_secondary_disagreement(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")], corrupt_primary_array=True)
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertFalse(result["primary"]["partition_crc32_valid"])
        self.assertFalse(result["partitions_match"])
        self.assertTrue(any("primary GPT partition array CRC32 mismatch" in i for i in result["issues"]))
        self.assertTrue(any("entry arrays differ" in i for i in result["issues"]))

    def test_secondary_header_and_array_problems_are_reported(self):
        image = make_gpt(
            [(LINUX_GUID, 34, 39, "data")],
            corrupt_secondary_crc=True,
            corrupt_secondary_array=True,
        )
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertFalse(result["secondary"]["crc32_valid"])
        self.assertFalse(result["secondary"]["partition_crc32_valid"])
        self.assertTrue(any("secondary GPT header CRC32 mismatch" in i for i in result["issues"]))
        self.assertTrue(any("secondary GPT partition array CRC32 mismatch" in i for i in result["issues"]))

    def test_truncated_and_oversized_images_are_flagged(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")])
        short = parse_gpt(image, IMAGE_SIZE - BLOCK)
        self.assertEqual(short["size_delta"], -BLOCK)
        self.assertTrue(any("image is truncated" in i for i in short["issues"]))
        long = parse_gpt(image, IMAGE_SIZE + BLOCK)
        self.assertEqual(long["size_delta"], BLOCK)
        self.assertTrue(any("image is larger than GPT geometry" in i for i in long["issues"]))

    def test_primary_secondary_header_field_mismatch(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")], secondary_first_usable=35)
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertFalse(result["headers_match"])
        self.assertIn("first_usable_lba", result["header_mismatches"])
        self.assertTrue(any("headers disagree on first_usable_lba" in i for i in result["issues"]))

    def test_overlapping_gpt_partitions_are_flagged(self):
        image = make_gpt(
            [(LINUX_GUID, 34, 45, "one"), (EFI_GUID, 40, 55, "two")]
        )
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertEqual(
            result["overlaps"],
            [{"a": 1, "b": 2, "start_lba": 40, "end_lba": 45, "sectors": 6}],
        )
        self.assertFalse(result["valid"])

    def test_missing_secondary_header(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")], omit_secondary=True)
        result = parse_gpt(image, IMAGE_SIZE)
        self.assertIsNone(result["secondary"])
        self.assertTrue(any("secondary GPT header not found" in i for i in result["issues"]))

    def test_non_gpt_bytes_do_not_raise(self):
        result = parse_gpt(bytes(IMAGE_SIZE), IMAGE_SIZE)
        self.assertIsNone(result["primary"])
        self.assertFalse(result["valid"])
        self.assertTrue(any("signature" in i for i in result["issues"]))


class ReportTests(unittest.TestCase):
    def test_reports_gpt_scheme(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")])
        report = partition_report(image)
        self.assertEqual(report["scheme"], "gpt")
        self.assertEqual(report["image_size"], IMAGE_SIZE)
        self.assertEqual(len(report["partitions"]), 1)
        self.assertTrue(report["valid"], report["issues"])
        self.assertIn("GPT:", report["summary"])

    def test_reports_mbr_scheme(self):
        mbr = make_mbr([(0x83, 2048, 4096, 0)])
        report = partition_report(mbr, image_size=10000 * BLOCK)
        self.assertEqual(report["scheme"], "mbr")
        self.assertTrue(report["valid"], report["issues"])
        self.assertIn("MBR:", report["summary"])

    def test_unknown_scheme(self):
        report = partition_report(bytes(BLOCK))
        self.assertEqual(report["scheme"], "unknown")
        self.assertFalse(report["valid"])
        self.assertEqual(report["partitions"], [])

    def test_report_carries_size_divergence(self):
        image = make_gpt([(LINUX_GUID, 34, 39, "data")])
        report = partition_report(image, image_size=IMAGE_SIZE + BLOCK)
        self.assertFalse(report["valid"])
        self.assertTrue(any("image is larger than GPT geometry" in i for i in report["issues"]))


if __name__ == "__main__":
    unittest.main()
