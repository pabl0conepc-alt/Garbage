"""Synthetic, in-memory tests for the file-intel hardening.

No sample is read from disk, executed, emulated or extracted; every byte string
below is built in memory by the test itself.
"""

import gzip
import hashlib
import io
import struct
import tarfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from garbage_intel.acquisition import MAX_TABLE_BYTES, PartitionTable
from garbage_intel.errors import ValidationError
from garbage_intel.modules import file_intel
from garbage_intel.modules.file_intel import (
    MAX_FILE_BYTES,
    analyze_bytes,
    analyse_partition_table,
)


def zip_bytes(entries, *, compression=zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def tar_bytes(name: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def mbr_bytes() -> bytes:
    sector = bytearray(512)
    sector[510:512] = b"\x55\xaa"
    sector[446] = 0x80
    sector[450] = 0x83
    struct.pack_into("<II", sector, 454, 2048, 1024)
    return bytes(sector)


class InputValidationTests(unittest.TestCase):
    def test_type_error_names_the_received_type(self):
        with self.assertRaises(ValidationError) as caught:
            analyze_bytes("not bytes")
        self.assertIn("file content must be bytes (got str)", str(caught.exception))

    def test_size_error_reports_counts_before_copying(self):
        oversized = bytearray(b"x" * (MAX_FILE_BYTES + 1))
        with self.assertRaises(ValidationError) as caught:
            analyze_bytes(oversized)
        message = str(caught.exception)
        self.assertIn("4 MiB", message)
        self.assertIn(str(MAX_FILE_BYTES + 1), message)
        self.assertIn(str(MAX_FILE_BYTES), message)

    def test_empty_error_is_unchanged(self):
        with self.assertRaisesRegex(ValidationError, "must not be empty"):
            analyze_bytes(b"")

    def test_brief_error_is_one_short_line(self):
        self.assertEqual(
            file_intel._brief_error(ValueError("a\nb   c\t" + "x" * 200)),
            "a b c " + "x" * (120 - 6),
        )


class TruncationTests(unittest.TestCase):
    def test_truncated_binary_headers_are_notes_not_exceptions(self):
        pe = bytearray(0x44)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x40)
        pe[0x40:0x44] = b"PE\x00\x00"
        cases = (
            (b"\x7fELF" + bytes(20), "elf", "ELF header"),
            (bytes(pe), "pe", "PE header"),
            (b"\xcf\xfa\xed\xfe" + bytes(8), "macho", "Mach-O header"),
        )
        for data, expected_format, needle in cases:
            with self.subTest(kind=expected_format):
                analysis = analyze_bytes(data, "sample.bin")
                self.assertEqual(analysis["format"], expected_format)
                self.assertEqual(analysis["structure"]["header"], {})
                self.assertTrue(
                    any(needle in note for note in analysis["truncation"]),
                    analysis["truncation"],
                )
                codes = {item["code"] for item in analysis["findings"]}
                self.assertIn("truncated-structure", codes)

    def test_gzip_missing_trailer_is_reported(self):
        payload = gzip.compress(b"hello world", mtime=0)[:-5]
        analysis = analyze_bytes(payload, "cut.gz")
        self.assertEqual(analysis["format"], "gzip")
        self.assertFalse(analysis["structure"]["gzip"]["stream_complete"])
        self.assertTrue(
            any("truncated GZIP stream" in note for note in analysis["truncation"])
        )

    def test_gzip_bomb_keeps_the_existing_bounded_preview(self):
        payload = gzip.compress(b"\x00" * (2 * 1024 * 1024), mtime=0)
        analysis = analyze_bytes(payload, "bomb.gz")
        info = analysis["structure"]["gzip"]
        self.assertLessEqual(info["decompressed_preview_bytes"], 1024 * 1024)
        self.assertTrue(info["decompressed_preview_truncated"])
        self.assertFalse(
            any("truncated GZIP stream" in note for note in analysis["truncation"])
        )
        self.assertTrue(
            any("decompression limit" in item["message"] for item in analysis["findings"])
        )

    def test_zip_and_tar_cut_markers_are_reported(self):
        archive = zip_bytes({"a.txt": b"content"})
        cut_zip = analyze_bytes(archive[: len(archive) // 2], "cut.zip")
        self.assertEqual(cut_zip["format"], "zip")
        self.assertTrue(
            any("ZIP central directory" in note for note in cut_zip["truncation"])
        )

        archive = tar_bytes("a.txt", b"hello")
        cut_tar = analyze_bytes(archive[:1024], "cut.tar")
        self.assertEqual(cut_tar["format"], "tar")
        self.assertTrue(
            any("TAR archive" in note for note in cut_tar["truncation"])
        )
        self.assertEqual(cut_tar["structure"]["entry_count"], 1)

    def test_pdf_without_eof_marker_is_reported(self):
        analysis = analyze_bytes(b"%PDF-1.4\n/Title (Cut)\n", "cut.pdf")
        self.assertTrue(any("PDF" in note for note in analysis["truncation"]))

    def test_complete_files_have_no_truncation_notes(self):
        cases = (
            (b"%PDF-1.4\n%%EOF", "ok.pdf"),
            (gzip.compress(b"hello", mtime=0), "ok.gz"),
            (zip_bytes({"a.txt": b"content"}), "ok.zip"),
            (tar_bytes("a.txt", b"hello"), "ok.tar"),
        )
        for data, name in cases:
            with self.subTest(name=name):
                self.assertEqual(analyze_bytes(data, name)["truncation"], [])


class LimitsIntegrationTests(unittest.TestCase):
    def test_archive_listing_stops_at_the_entry_limit(self):
        entries = {f"f{index}.txt": b"x" for index in range(file_intel.MAX_ARCHIVE_ENTRIES + 5)}
        analysis = analyze_bytes(zip_bytes(entries, compression=zipfile.ZIP_STORED), "many.zip")
        self.assertEqual(analysis["structure"]["entry_count"], file_intel.MAX_ARCHIVE_ENTRIES)
        self.assertEqual(analysis["structure"]["listing_limit"], file_intel.MAX_ARCHIVE_ENTRIES)
        notes = " ".join(
            item["message"] for item in analysis["findings"] if item["code"] == "structural-note"
        )
        self.assertIn("archive entry limit reached", notes)
        self.assertIn("archive listing truncated", notes)

    def test_deep_member_path_is_noted(self):
        name = "/".join(["a"] * 70) + "/leaf.txt"
        analysis = analyze_bytes(zip_bytes({name: b"x"}), "deep.zip")
        notes = " ".join(
            item["message"] for item in analysis["findings"] if item["code"] == "structural-note"
        )
        self.assertIn("archive path nesting limit reached", notes)

    def test_declared_uncompressed_sizes_share_one_budget(self):
        data = zip_bytes({"a.txt": b"content" * 10})
        with patch.object(file_intel, "MAX_ARCHIVE_LISTED_BYTES", 1):
            analysis = analyze_bytes(data, "size.zip")
        notes = " ".join(
            item["message"] for item in analysis["findings"] if item["code"] == "structural-note"
        )
        self.assertIn("archive declares a very large uncompressed size", notes)

    def test_string_limits_stop_extraction(self):
        tighter = file_intel.Limits(max_items=2, max_string_bytes=4)
        with patch.object(file_intel, "_STRING_LIMITS", tighter):
            analysis = analyze_bytes(b"alpha beta gamma", "strings.txt")
        self.assertTrue(analysis["strings"]["truncated"])
        self.assertLessEqual(analysis["strings"]["count"], 2)


class AcquisitionBridgeTests(unittest.TestCase):
    def test_valid_mbr_is_recorded_without_touching_a_device(self):
        raw = mbr_bytes()
        table = analyse_partition_table(raw)
        self.assertIsInstance(table, PartitionTable)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(table.raw_table_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(table.to_dict()["entries"][0]["partition_type"], "0x83")

    def test_paths_text_and_oversized_buffers_are_rejected(self):
        for bad in ("/dev/sda", Path("disk.img"), {"data": b"x"}):
            with self.subTest(value=bad):
                with self.assertRaises(ValidationError) as caught:
                    analyse_partition_table(bad)
                self.assertIn("must be bytes", str(caught.exception))
        with self.assertRaises(ValidationError) as caught:
            analyse_partition_table(bytearray(b"\x00" * (MAX_TABLE_BYTES + 1)))
        self.assertIn("8 MiB", str(caught.exception))

    def test_invalid_table_message_is_prefixed(self):
        with self.assertRaises(ValidationError) as caught:
            analyse_partition_table(b"\x00" * 512)
        self.assertIn("partition table:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
