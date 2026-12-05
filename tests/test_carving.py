"""Offline carving tests: block/signature tracking over analyst-supplied bytes."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from garbage_intel import carving
from garbage_intel.carving import (
    MAX_CARVE_BLOCK_SIZE,
    MAX_CARVE_HITS,
    correlate_carved_blocks,
    carving_report,
    explain_carving,
    export_carving,
    track_carved_blocks,
)
from garbage_intel.errors import ValidationError

GZIP = b"\x1f\x8b\x08\x00" + bytes(6)
PDF = b"%PDF-1.4\n"
PEM = b"-----BEGIN CERTIFICATE-----\n"


def sample() -> bytes:
    """Gzip at 10, PDF at 100 and PEM at 4097 (blocks 0, 0 and 1)."""
    data = bytearray(b"\x00" * 5000)
    data[10 : 10 + len(GZIP)] = GZIP
    data[100 : 100 + len(PDF)] = PDF
    data[4097 : 4097 + len(PEM)] = PEM
    return bytes(data)


def hits(*entries: tuple[int, bytes], size: int = 200) -> bytes:
    """A buffer with each ``(offset, magic)`` planted in zero padding."""
    data = bytearray(b"\x00" * size)
    for offset, magic in entries:
        data[offset : offset + len(magic)] = magic
    return bytes(data)


class TrackCarvedBlocksTests(unittest.TestCase):
    def test_lists_hits_with_offset_signature_and_block(self):
        result = track_carved_blocks(sample())
        self.assertEqual(result["data_size"], 5000)
        self.assertEqual(result["block_size"], 4096)
        self.assertEqual(result["block_count"], 2)
        self.assertEqual(
            [(hit["offset"], hit["signature"], hit["block"]) for hit in result["hits"]],
            [(10, "gzip", 0), (100, "pdf", 0), (4097, "pem", 1)],
        )
        self.assertEqual(result["count"], 3)
        self.assertEqual(
            result["counts_by_signature"], {"gzip": 1, "pdf": 1, "pem": 1}
        )
        self.assertEqual(result["blocks_with_hits"], [0, 1])
        self.assertFalse(result["truncated"])
        self.assertIn("gzip", result["signatures"])

    def test_block_size_changes_block_index_only(self):
        result = track_carved_blocks(sample(), block_size=100)
        self.assertEqual(
            [hit["block"] for hit in result["hits"]], [0, 1, 40]
        )
        self.assertEqual(result["block_count"], 50)
        self.assertEqual(
            [(hit["offset"], hit["signature"]) for hit in result["hits"]],
            [(hit["offset"], hit["signature"]) for hit in track_carved_blocks(sample())["hits"]],
        )

    def test_signature_filter(self):
        result = track_carved_blocks(sample(), signatures=["pem", "pdf"])
        self.assertEqual(result["signatures"], ["pdf", "pem"])
        self.assertEqual(
            [hit["signature"] for hit in result["hits"]], ["pdf", "pem"]
        )
        self.assertEqual(track_carved_blocks(sample(), signatures=("gzip",))["count"], 1)

    def test_accepts_bytearray_and_memoryview(self):
        expected = track_carved_blocks(sample())
        self.assertEqual(track_carved_blocks(bytearray(sample())), expected)
        self.assertEqual(track_carved_blocks(memoryview(sample())), expected)

    def test_empty_data(self):
        result = track_carved_blocks(b"")
        self.assertEqual((result["hits"], result["block_count"], result["count"]), ([], 0, 0))
        self.assertFalse(result["truncated"])

    def test_rejects_bad_input(self):
        for value in ("text", 3, None, [1, 2]):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValidationError, "data must be bytes"):
                    track_carved_blocks(value)
        for value in (0, -1, True, "4096", 4096.0, MAX_CARVE_BLOCK_SIZE + 1):
            with self.subTest(block_size=value):
                with self.assertRaisesRegex(ValidationError, "block_size"):
                    track_carved_blocks(sample(), block_size=value)
        for value in ("gzip", ["nope"], [], [1], [b"gzip"]):
            with self.subTest(signatures=value):
                with self.assertRaises(ValidationError):
                    track_carved_blocks(sample(), signatures=value)

    def test_data_size_is_capped(self):
        with mock.patch.object(carving, "MAX_CARVE_BYTES", 8):
            self.assertEqual(track_carved_blocks(b"12345678")["data_size"], 8)
            with self.assertRaisesRegex(ValidationError, "at most 8 bytes"):
                track_carved_blocks(b"123456789")

    def test_hit_count_is_capped(self):
        with mock.patch.object(carving, "MAX_CARVE_HITS", 2):
            result = track_carved_blocks(sample())
        self.assertEqual(len(result["hits"]), 2)
        self.assertTrue(result["truncated"])

    def test_deterministic(self):
        self.assertEqual(track_carved_blocks(sample()), track_carved_blocks(sample()))
        self.assertGreater(MAX_CARVE_HITS, 0)


class CorrelateCarvedBlocksTests(unittest.TestCase):
    def test_matched_missing_and_extra(self):
        left = hits((10, GZIP), (100, PDF))
        right = hits((10, GZIP), (100, PEM))
        result = correlate_carved_blocks(left, right)
        self.assertEqual(
            result["matched"], [{"offset": 10, "signature": "gzip"}]
        )
        self.assertEqual(result["missing"], [{"offset": 100, "signature": "pdf"}])
        self.assertEqual(result["extra"], [{"offset": 100, "signature": "pem"}])
        self.assertEqual(
            result["counts"],
            {"data_hits": 2, "other_hits": 2, "matched": 1, "missing": 1, "extra": 1},
        )
        self.assertFalse(result["identical"])

    def test_identical_buffers(self):
        result = correlate_carved_blocks(sample(), sample())
        self.assertTrue(result["identical"])
        self.assertEqual(result["counts"]["matched"], 3)
        self.assertEqual((result["missing"], result["extra"]), ([], []))

    def test_correlation_ignores_block_size(self):
        left = correlate_carved_blocks(sample(), sample(), block_size=1)
        right = correlate_carved_blocks(sample(), sample(), block_size=4096)
        self.assertEqual(left["matched"], right["matched"])
        self.assertEqual(left["block_size"], 1)

    def test_rejects_bad_other_and_shared_options(self):
        with self.assertRaisesRegex(ValidationError, "other must be bytes"):
            correlate_carved_blocks(sample(), "text")
        with self.assertRaises(ValidationError):
            correlate_carved_blocks(sample(), sample(), block_size=0)
        with self.assertRaises(ValidationError):
            correlate_carved_blocks(sample(), sample(), signatures=["nope"])

    def test_deterministic(self):
        self.assertEqual(
            correlate_carved_blocks(sample(), hits((10, GZIP))),
            correlate_carved_blocks(sample(), hits((10, GZIP))),
        )


class ExplainCarvingTests(unittest.TestCase):
    def test_explains_hits(self):
        result = explain_carving(sample())
        self.assertIn("3 hit(s)", result["summary"])
        facts = result["facts"]
        self.assertEqual(facts["hit_count"], 3)
        self.assertEqual(facts["unique_signatures"], 3)
        self.assertEqual(facts["most_common_signature"], "gzip")  # tie -> alphabetical
        self.assertEqual((facts["first_offset"], facts["last_offset"]), (10, 4097))
        self.assertEqual(facts["blocks_with_hits"], 2)
        self.assertEqual(facts["hits_per_block"], 1.5)
        self.assertEqual(
            result["reason_codes"],
            ["container_signatures", "multiple_signatures", "signature_hits"],
        )
        self.assertEqual(result, explain_carving(sample()))

    def test_no_hits(self):
        result = explain_carving(b"\x00" * 100)
        self.assertEqual(result["facts"]["hit_count"], 0)
        self.assertIsNone(result["facts"]["most_common_signature"])
        self.assertIsNone(result["facts"]["first_offset"])
        self.assertEqual(result["reason_codes"], ["no_signature_hits"])
        self.assertTrue(any("no signature hits" in line for line in result["lines"]))

    def test_executable_and_truncated_codes(self):
        pe = bytearray(0x80)
        pe[0:2] = b"MZ"
        pe[60:64] = (0x40).to_bytes(4, "little")
        pe[0x40:0x44] = b"PE\x00\x00"
        pe[0x44:0x46] = b"\x64\x86"
        codes = explain_carving(bytes(pe))["reason_codes"]
        self.assertIn("executable_signatures", codes)
        with mock.patch.object(carving, "MAX_CARVE_HITS", 1):
            codes = explain_carving(sample())["reason_codes"]
        self.assertIn("hits_truncated", codes)

    def test_lines_are_bounded(self):
        result = explain_carving(sample())
        self.assertLessEqual(len(result["lines"]), carving.MAX_CARVE_LINES)
        self.assertEqual(result["lines"][0], result["summary"])


class ExportCarvingTests(unittest.TestCase):
    def test_json_is_deterministic(self):
        text = export_carving(sample())
        self.assertEqual(text, export_carving(sample()))
        self.assertEqual(json.loads(text), track_carved_blocks(sample()))
        self.assertEqual(text, json.dumps(track_carved_blocks(sample()), sort_keys=True))

    def test_jsonl_one_hit_per_line_sorted_by_offset(self):
        text = export_carving(sample(), fmt="jsonl")
        self.assertTrue(text.endswith("\n"))
        lines = [json.loads(line) for line in text.splitlines()]
        self.assertEqual([line["offset"] for line in lines], [10, 100, 4097])
        self.assertEqual(
            [line["signature"] for line in lines], ["gzip", "pdf", "pem"]
        )
        self.assertEqual(text, export_carving(sample(), fmt="jsonl"))

    def test_jsonl_empty_when_no_hits(self):
        self.assertEqual(export_carving(b"\x00" * 100, fmt="jsonl"), "")

    def test_rejects_unknown_format(self):
        for fmt in ("xml", "JSON", "", None, 3):
            with self.subTest(fmt=fmt):
                with self.assertRaisesRegex(ValidationError, "fmt must be"):
                    export_carving(sample(), fmt=fmt)


class CarvingReportTests(unittest.TestCase):
    def test_report_counts_blocks_and_totals(self):
        report = carving_report(sample())
        self.assertEqual(report["data_size"], 5000)
        self.assertEqual(report["block_count"], 2)
        self.assertEqual(
            report["counts_by_signature"]["gzip"], 1
        )
        self.assertEqual(
            report["counts_by_signature"]["pdf"], 1
        )
        # Selected signatures with no hits are present with a zero count.
        self.assertEqual(report["counts_by_signature"]["zip"], 0)
        self.assertEqual(
            [(block["block"], block["hits"], block["signatures"]) for block in report["blocks"]],
            [(0, 2, ["gzip", "pdf"]), (1, 1, ["pem"])],
        )
        self.assertEqual(
            report["totals"],
            {"hits": 3, "blocks_with_hits": 2, "block_count": 2, "signatures": 3},
        )
        self.assertEqual(report["problems"], [])
        self.assertEqual(report, carving_report(sample()))

    def test_problems_for_empty_and_truncated(self):
        empty = carving_report(b"")
        self.assertIn("data is empty", empty["problems"])
        self.assertIn("no embedded signatures found", empty["problems"])
        quiet = carving_report(b"\x00" * 50)
        self.assertEqual(quiet["problems"], ["no embedded signatures found"])
        with mock.patch.object(carving, "MAX_CARVE_HITS", 1):
            truncated = carving_report(sample())
        self.assertTrue(any("truncated" in problem for problem in truncated["problems"]))

    def test_block_sizes_are_clipped_to_the_data(self):
        report = carving_report(sample(), block_size=4096)
        self.assertEqual([block["size"] for block in report["blocks"]], [4096, 904])
        with self.assertRaises(ValidationError):
            carving_report(sample(), block_size=-5)


class OfflineTests(unittest.TestCase):
    def test_no_files_are_opened(self):
        with mock.patch("builtins.open", side_effect=AssertionError("file access")):
            track_carved_blocks(sample())
            correlate_carved_blocks(sample(), sample())
            explain_carving(sample())
            export_carving(sample())
            export_carving(sample(), fmt="jsonl")
            carving_report(sample())


class DenseInputTests(unittest.TestCase):
    def test_dense_buffer_is_capped_during_the_scan(self):
        payload = b"%PDF-1.4 " * 20_000
        with mock.patch.object(carving, "python_scan", wraps=carving.python_scan) as scan:
            result = track_carved_blocks(payload)
        scan.assert_called_once_with(payload, max_hits=MAX_CARVE_HITS)
        self.assertTrue(result["truncated"])
        self.assertLessEqual(result["count"], MAX_CARVE_HITS)


if __name__ == "__main__":
    unittest.main()
