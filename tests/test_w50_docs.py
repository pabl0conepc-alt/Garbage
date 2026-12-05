"""Tests for the W50-C capabilities: documents, e-mail, timeline, disk, carving.

Every fixture is synthetic and built in memory.  Nothing here opens a file,
runs an external tool or touches a device.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from garbage_intel import carving
from garbage_intel.carving import (
    compare_carved_blocks,
    index_carved_blocks,
)
from garbage_intel.errors import ValidationError

GZIP = b"\x1f\x8b\x08\x00" + bytes(6)
PDF = b"%PDF-1.4\n"
PEM = b"-----BEGIN CERTIFICATE-----\n"


def carve_sample() -> bytes:
    """Gzip at 10, PDF at 100 and PEM at 4097 (blocks 0, 0 and 1 at 4096)."""
    data = bytearray(b"\x00" * 5000)
    data[10 : 10 + len(GZIP)] = GZIP
    data[100 : 100 + len(PDF)] = PDF
    data[4097 : 4097 + len(PEM)] = PEM
    return bytes(data)


def carve_hits(*entries: tuple[int, bytes], size: int = 300) -> bytes:
    data = bytearray(b"\x00" * size)
    for offset, magic in entries:
        data[offset : offset + len(magic)] = magic
    return bytes(data)


class CarvingCompareTests(unittest.TestCase):
    """Carving -- compare blocks and signatures."""

    def test_block_and_signature_changes(self):
        left = carve_sample()
        right = carve_hits((10, GZIP), (200, PDF))
        result = compare_carved_blocks(left, right, block_size=200)
        self.assertEqual(
            [item["block"] for item in result["blocks"]["changed"]], [0]
        )
        self.assertEqual(
            [item["block"] for item in result["blocks"]["added"]], [1]
        )
        self.assertEqual(
            [item["block"] for item in result["blocks"]["removed"]], [20]
        )
        self.assertEqual(result["signatures"]["removed"], ["pem"])
        self.assertEqual(result["signatures"]["added"], [])
        self.assertEqual(
            result["counts"],
            {
                "left_hits": 3,
                "right_hits": 2,
                "added_blocks": 1,
                "removed_blocks": 1,
                "changed_blocks": 1,
            },
        )
        self.assertFalse(result["identical"])
        self.assertFalse(result["truncated"])

    def test_identical_buffers(self):
        result = compare_carved_blocks(carve_sample(), carve_sample())
        self.assertTrue(result["identical"])
        self.assertEqual(result["blocks"], {"added": [], "removed": [], "changed": []})
        self.assertEqual(result["signatures"], {"added": [], "removed": [], "changed": []})

    def test_signature_count_change(self):
        left = carve_hits((10, GZIP))
        right = carve_hits((10, GZIP), (110, GZIP))
        result = compare_carved_blocks(left, right)
        self.assertEqual(
            result["signatures"]["changed"],
            [{"signature": "gzip", "before": 1, "after": 2, "delta": 1}],
        )

    def test_rejects_bad_input_and_bounds_changes(self):
        with self.assertRaisesRegex(ValidationError, "data must be bytes"):
            compare_carved_blocks("text", carve_sample())
        with self.assertRaisesRegex(ValidationError, "other must be bytes"):
            compare_carved_blocks(carve_sample(), "text")
        with self.assertRaises(ValidationError):
            compare_carved_blocks(carve_sample(), carve_sample(), block_size=0)
        with self.assertRaises(ValidationError):
            compare_carved_blocks(carve_sample(), carve_sample(), signatures=["nope"])
        with mock.patch.object(carving, "MAX_CARVE_CHANGES", 1):
            result = compare_carved_blocks(
                carve_sample(),
                carve_hits((10, GZIP), (200, PDF), (400, GZIP), size=500),
                block_size=200,
            )
        self.assertEqual(len(result["blocks"]["changed"]), 1)
        self.assertTrue(result["truncated"])

    def test_deterministic(self):
        left, right = carve_sample(), carve_hits((10, GZIP), (200, PDF))
        self.assertEqual(
            compare_carved_blocks(left, right, block_size=200),
            compare_carved_blocks(left, right, block_size=200),
        )


class CarvingIndexTests(unittest.TestCase):
    """Carving -- index blocks and signatures."""

    def test_index_by_signature_and_block(self):
        result = index_carved_blocks(carve_sample())
        self.assertEqual(sorted(result["by_signature"]), ["gzip", "pdf", "pem"])
        self.assertEqual(result["by_signature"]["pdf"]["offsets"], [100])
        self.assertEqual(result["by_signature"]["pdf"]["blocks"], [0])
        self.assertEqual(
            result["by_block"],
            [
                {"block": 0, "hits": 2, "signatures": ["gzip", "pdf"]},
                {"block": 1, "hits": 1, "signatures": ["pem"]},
            ],
        )
        self.assertEqual(result["count"], 3)
        self.assertFalse(result["truncated"])
        self.assertIsNone(result["query"]["signature"])

    def test_lookup_filters(self):
        by_signature = index_carved_blocks(carve_sample(), signature="pdf")
        self.assertEqual(
            by_signature["matches"],
            [{"offset": 100, "signature": "pdf", "block": 0}],
        )
        by_block = index_carved_blocks(carve_sample(), block=1)
        self.assertEqual(
            [(hit["offset"], hit["signature"]) for hit in by_block["matches"]],
            [(4097, "pem")],
        )
        self.assertEqual(index_carved_blocks(carve_sample(), block=99)["matches"], [])

    def test_rejects_bad_query(self):
        with self.assertRaisesRegex(ValidationError, "unknown signature"):
            index_carved_blocks(carve_sample(), signature="nope")
        for value in (-1, True, "1", 1.0):
            with self.subTest(block=value):
                with self.assertRaises(ValidationError):
                    index_carved_blocks(carve_sample(), block=value)
        with self.assertRaisesRegex(ValidationError, "data must be bytes"):
            index_carved_blocks("text")

    def test_bounds_offsets_and_hits(self):
        with mock.patch.object(carving, "MAX_INDEX_OFFSETS", 1):
            result = index_carved_blocks(carve_hits((10, GZIP), (110, GZIP)))
        self.assertEqual(result["by_signature"]["gzip"]["offsets"], [10])
        self.assertTrue(result["by_signature"]["gzip"]["truncated"])
        self.assertTrue(result["truncated"])
        with mock.patch.object(carving, "MAX_CARVE_HITS", 1):
            capped = index_carved_blocks(carve_sample())
        self.assertEqual(capped["count"], 1)
        self.assertTrue(capped["truncated"])

    def test_deterministic(self):
        self.assertEqual(
            index_carved_blocks(carve_sample(), signature="pdf"),
            index_carved_blocks(carve_sample(), signature="pdf"),
        )


if __name__ == "__main__":
    unittest.main()
