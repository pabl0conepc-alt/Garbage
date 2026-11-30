"""Tests for the allocation-aware parser bounds (G-1182/1183/1185)."""

import gzip
import io
import unittest
import zipfile

from garbage_intel.modules.file_intel import analyze_bytes
from garbage_intel.parser_limits import (
    Budget,
    LimitExceeded,
    Limits,
    check_depth,
    check_item,
    check_number,
    check_string,
    read_bounded,
)


class ParserLimitsTests(unittest.TestCase):
    def test_limits_validate_their_own_values(self):
        with self.assertRaises(ValueError):
            Limits(max_depth=-1)
        with self.assertRaises(ValueError):
            Limits(max_items=1.5)
        with self.assertRaises(ValueError):
            Limits(max_expansion_bytes=True)

    def test_depth_and_item_count_are_independent(self):
        limits = Limits(max_depth=2, max_items=3)
        check_depth(0, limits)
        check_depth(2, limits)
        check_item(1, limits)
        check_item(3, limits)

        with self.assertRaises(LimitExceeded) as caught:
            check_depth(3, limits)
        self.assertEqual((caught.exception.kind, caught.exception.value), ("depth", 3))
        with self.assertRaises(LimitExceeded) as caught:
            check_item(4, limits)
        self.assertEqual((caught.exception.kind, caught.exception.value), ("items", 4))

        # Wide and shallow, then deep and narrow: neither trips the other bound.
        check_item(3, Limits(max_depth=0, max_items=3))
        check_depth(2, Limits(max_depth=2, max_items=1))

    def test_defaults_are_permissive_for_existing_parsers(self):
        # Calling the helpers without asserting the limits proves only that
        # they did not raise it: a no-op implementation would pass too. Check
        # the actual defaults and both sides of each boundary.
        limits = Limits()
        self.assertEqual(
            (limits.max_depth, limits.max_items, limits.max_number_digits),
            (64, 100_000, 10_000),
        )
        self.assertGreaterEqual(limits.max_string_bytes, 1000)
        check_depth(64, limits)
        check_item(100_000, limits)
        check_string("x" * 1000, limits)
        check_number("9" * 5000, limits)
        for call, value in (
            (lambda v: check_depth(v, limits), limits.max_depth + 1),
            (lambda v: check_item(v, limits), limits.max_items + 1),
            (lambda v: check_number("9" * v, limits), limits.max_number_digits + 1),
        ):
            with self.subTest(value=value):
                with self.assertRaises(LimitExceeded):
                    call(value)

    def test_string_limit_measures_utf8_bytes_without_copying(self):
        limits = Limits(max_string_bytes=8)
        self.assertEqual(check_string("abcdefgh", limits), 8)
        self.assertEqual(check_string(b"12345678", limits), 8)
        self.assertEqual(check_string(memoryview(b"abcd"), limits), 4)
        with self.assertRaises(LimitExceeded) as caught:
            check_string("abcdefghi", limits)
        self.assertEqual(caught.exception.kind, "string")
        with self.assertRaises(LimitExceeded):
            check_string("é" * 5, limits)  # 10 UTF-8 bytes, 5 characters
        with self.assertRaises(TypeError):
            check_string(123, limits)

    def test_number_limit_checks_digits_before_conversion(self):
        limits = Limits(max_number_digits=4)
        self.assertEqual(check_number("1234", limits), 4)
        self.assertEqual(check_number(-9999, limits), 4)
        self.assertEqual(check_number("-1.5e3", limits), 3)
        with self.assertRaises(LimitExceeded) as caught:
            check_number("12345", limits)
        self.assertEqual((caught.exception.kind, caught.exception.value), ("number", 5))
        with self.assertRaises(LimitExceeded):
            check_number(b"99999", limits)
        # A huge int is rejected by bit length, never converted to a str first.
        with self.assertRaises(LimitExceeded):
            check_number(10**5000, limits)

    def test_int_digit_count_is_exact_across_chunks(self):
        limits = Limits(max_number_digits=18)
        self.assertEqual(check_number(10**18 - 1, limits), 18)
        # 10**18 has 19 digits: the old chunk counter reported 18 and let it
        # through, so a huge int could evade the digit ceiling entirely.
        with self.assertRaises(LimitExceeded) as caught:
            check_number(10**18, limits)
        self.assertEqual((caught.exception.kind, caught.exception.value), ("number", 19))
        with self.assertRaises(LimitExceeded) as caught:
            check_number(-(10**18 + 1), limits)
        self.assertEqual(caught.exception.value, 19)
        self.assertEqual(check_number(10**36 - 1, Limits(max_number_digits=36)), 36)

    def test_budget_is_cumulative_across_reads(self):
        budget = Budget(Limits(max_expansion_bytes=10))
        self.assertEqual(read_bounded(io.BytesIO(b"12345"), budget), b"12345")
        self.assertEqual(budget.remaining, 5)
        self.assertEqual(read_bounded(io.BytesIO(b"67890"), budget), b"67890")
        self.assertEqual(budget.expanded_bytes, 10)
        self.assertEqual(read_bounded(io.BytesIO(b""), budget), b"")

        with self.assertRaises(LimitExceeded) as caught:
            read_bounded(io.BytesIO(b"x"), budget)
        self.assertEqual(
            (caught.exception.kind, caught.exception.value, caught.exception.limit),
            ("expansion", 11, 10),
        )
        with self.assertRaises(ValueError):
            budget.consume(-1)

    def test_read_bounded_stops_a_single_oversized_stream(self):
        budget = Budget(Limits(max_expansion_bytes=7))
        with self.assertRaises(LimitExceeded):
            read_bounded(io.BytesIO(b"abcdefghij"), budget)
        self.assertEqual(budget.expanded_bytes, 7)

    def test_gzip_bomb_shares_one_expansion_budget(self):
        payload = gzip.compress(b"A" * (3 * 1024 * 1024), mtime=0)
        budget = Budget(Limits(max_expansion_bytes=256 * 1024))
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
            with self.assertRaises(LimitExceeded) as caught:
                read_bounded(stream, budget)
        self.assertEqual(caught.exception.kind, "expansion")
        self.assertEqual(budget.expanded_bytes, 256 * 1024)

    def test_file_intel_keeps_its_existing_preview_behaviour(self):
        bomb = gzip.compress(b"\x00" * (2 * 1024 * 1024), mtime=0)
        analysis = analyze_bytes(bomb, "bomb.gz")
        info = analysis["structure"]["gzip"]
        self.assertLessEqual(info["decompressed_preview_bytes"], 1024 * 1024)
        self.assertTrue(info["decompressed_preview_truncated"])
        self.assertTrue(
            any("decompression limit" in item["message"] for item in analysis["findings"])
        )

        small = analyze_bytes(gzip.compress(b"hello", mtime=0), "small.gz")
        info = small["structure"]["gzip"]
        self.assertEqual(info["decompressed_preview_bytes"], 5)
        self.assertFalse(info["decompressed_preview_truncated"])

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("a/b.txt", b"content")
        listing = analyze_bytes(buffer.getvalue(), "sample.zip")
        self.assertEqual(listing["structure"]["entry_count"], 1)


if __name__ == "__main__":
    unittest.main()
