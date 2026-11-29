"""Bounded media hashing and metadata inspection.

Covers the size ceilings, corrupt-image handling, hostile EXIF and the
native/Python engine contract documented in ``docs/MEDIA_HASHES.md``. All
payloads are built in memory; oversized limits are patched to small values so
the tests never allocate large buffers.
"""

import hashlib
import random
import struct
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from garbage_intel import native
from garbage_intel.modules import exif as exif_module
from garbage_intel.modules import fuzzy_hash
from garbage_intel.modules import imaging


def sample(name: str, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{name}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


REFERENCE = sample("b", 1000)
REFERENCE_TLSH = "T18611C8988BB1279077E802D9A7580168CFB6D790383D6150359BFA6B0F7392F491C183"
REFERENCE_SSDEEP = "24:eEZUXQgAyV9PEW4Sv440Fq0n/mSOKuipU1P84x+BjFG:e1iyVaW0/mIuiwEJBjFG"
UNAVAILABLE = {"tlsh": None, "ssdeep": None, "engine": "unavailable"}


# ---------------------------------------------------------------------------
# Similarity digests (TLSH / ssdeep)


class SimilarityDigestTests(unittest.TestCase):
    def test_reference_digests_are_unchanged(self):
        self.assertEqual(fuzzy_hash.python_tlsh(REFERENCE), REFERENCE_TLSH)
        self.assertEqual(fuzzy_hash.python_ssdeep(REFERENCE), REFERENCE_SSDEEP)

    def test_native_engine_is_preferred_when_available(self):
        sentinel = {"tlsh": "T1", "ssdeep": "3:a:a", "engine": "c-native"}
        with patch.object(native, "fuzzy_digests", return_value=sentinel) as engine:
            result = fuzzy_hash.similarity_digests(REFERENCE)
        self.assertEqual(result, sentinel)
        engine.assert_called_once_with(REFERENCE)

    def test_python_reference_is_used_when_native_is_absent_or_broken(self):
        expected = {"tlsh": REFERENCE_TLSH, "ssdeep": REFERENCE_SSDEEP, "engine": "python-fallback"}
        with patch.object(native, "fuzzy_digests", return_value=None):
            self.assertEqual(fuzzy_hash.similarity_digests(REFERENCE), expected)
        with patch.object(native, "fuzzy_digests", side_effect=OSError("broken library")):
            self.assertEqual(fuzzy_hash.similarity_digests(REFERENCE), expected)

    def test_native_required_above_python_ceiling(self):
        with patch.object(native, "fuzzy_digests", return_value=None), \
                patch.object(fuzzy_hash, "PYTHON_FALLBACK_LIMIT", 8):
            self.assertEqual(
                fuzzy_hash.similarity_digests(b"123456789"),
                {**UNAVAILABLE, "reason": "native-engine-required"},
            )

    def test_input_ceiling_skips_every_engine(self):
        with patch.object(native, "fuzzy_digests", side_effect=AssertionError("must not run")) as engine, \
                patch.object(fuzzy_hash, "MAX_INPUT_BYTES", 4):
            self.assertEqual(
                fuzzy_hash.similarity_digests(b"12345"),
                {**UNAVAILABLE, "reason": "input-too-large"},
            )
            engine.assert_not_called()

    def test_direct_reference_functions_enforce_input_ceiling(self):
        with patch.object(fuzzy_hash, "MAX_INPUT_BYTES", 4):
            for function in (fuzzy_hash.python_tlsh, fuzzy_hash.python_ssdeep):
                with self.subTest(function=function.__name__):
                    with self.assertRaises(ValueError):
                        function(b"12345")
        with self.assertRaises(TypeError):
            fuzzy_hash.python_tlsh("not bytes")
        with self.assertRaises(TypeError):
            fuzzy_hash.similarity_digests("not bytes")

    def test_oversized_digests_never_reach_native_compare(self):
        with patch.object(native, "fuzzy_compare", side_effect=AssertionError("must not run")) as engine:
            with self.assertRaises(ValueError):
                fuzzy_hash.tlsh_compare("x" * (fuzzy_hash.MAX_DIGEST_CHARS + 1), REFERENCE_TLSH)
            with self.assertRaises(ValueError):
                fuzzy_hash.ssdeep_score(REFERENCE_SSDEEP, "3:" + "a" * 300 + ":a")
            with self.assertRaises(ValueError):
                fuzzy_hash.tlsh_distance(None, REFERENCE_TLSH)
            engine.assert_not_called()

    def test_compare_prefers_native_and_falls_back_to_reference(self):
        with patch.object(native, "fuzzy_compare", return_value=42):
            self.assertEqual(fuzzy_hash.tlsh_compare(REFERENCE_TLSH, REFERENCE_TLSH), 42)
            self.assertEqual(fuzzy_hash.ssdeep_score(REFERENCE_SSDEEP, REFERENCE_SSDEEP), 42)
        with patch.object(native, "fuzzy_compare", return_value=None):
            self.assertEqual(fuzzy_hash.tlsh_compare(REFERENCE_TLSH, REFERENCE_TLSH), 0)
            self.assertEqual(fuzzy_hash.ssdeep_score(REFERENCE_SSDEEP, REFERENCE_SSDEEP), 100)
        with self.assertRaises(ValueError):
            fuzzy_hash.ssdeep_compare("3:abc", "3:a:a")


# ---------------------------------------------------------------------------
# EXIF (hostile metadata)


def exif_entry(tag: int, kind: int, count: int, value: bytes) -> bytes:
    return struct.pack("<HHI", tag, kind, count) + value


def exif_rational(value: float) -> bytes:
    return struct.pack("<II", int(round(value * 100)), 100)


def jpeg_with_exif(
    make: bytes = b"TestCam\0",
    taken: bytes = b"2025:04:03 10:20:30\0",
    date: bytes = b"2025:04:03\0",
    stamp: tuple[float, float, float] = (13, 20, 30),
    exif_pointer: int | None = None,
    gps_pointer: int | None = None,
) -> bytes:
    """Minimal little-endian JPEG APP1 with Make, Exif IFD and GPS IFD."""
    ifd0_offset = 8
    ifd0_size = 2 + 3 * 12 + 4
    make_at = ifd0_offset + ifd0_size
    exif_ifd = make_at + len(make)
    taken_at = exif_ifd + 2 + 12 + 4
    gps_ifd = taken_at + len(taken)
    gps_size = 2 + 6 * 12 + 4
    lat_at, lon_at, stamp_at = gps_ifd + gps_size, gps_ifd + gps_size + 24, gps_ifd + gps_size + 48
    date_at = stamp_at + 24

    tiff = b"II" + struct.pack("<HI", 42, ifd0_offset)
    tiff += struct.pack("<H", 3)
    tiff += exif_entry(0x010F, 2, len(make), struct.pack("<I", make_at))
    tiff += exif_entry(0x8769, 4, 1, struct.pack("<I", exif_ifd if exif_pointer is None else exif_pointer))
    tiff += exif_entry(0x8825, 4, 1, struct.pack("<I", gps_ifd if gps_pointer is None else gps_pointer))
    tiff += b"\0" * 4 + make
    tiff += struct.pack("<H", 1) + exif_entry(0x9003, 2, len(taken), struct.pack("<I", taken_at)) + b"\0" * 4 + taken
    tiff += struct.pack("<H", 6)
    tiff += exif_entry(1, 2, 2, b"N\0\0\0") + exif_entry(2, 5, 3, struct.pack("<I", lat_at))
    tiff += exif_entry(3, 2, 2, b"E\0\0\0") + exif_entry(4, 5, 3, struct.pack("<I", lon_at))
    tiff += exif_entry(7, 5, 3, struct.pack("<I", stamp_at))
    tiff += exif_entry(29, 2, len(date), struct.pack("<I", date_at))
    tiff += b"\0" * 4
    for position, parts in ((lat_at, (23, 33, 1.2)), (lon_at, (46, 38, 2.5)), (stamp_at, stamp)):
        assert len(tiff) == position, (len(tiff), position)
        tiff += b"".join(exif_rational(part) for part in parts)
    tiff += date
    app1 = b"Exif\0\0" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


class ExifSafetyTests(unittest.TestCase):
    def test_pillow_fixtures_remain_readable(self):
        fixtures = Path(__file__).parent / "fixtures" / "exif"
        for name in ("gps.jpg", "gps.png", "gps.webp"):
            with self.subTest(name=name):
                result = exif_module.parse_exif((fixtures / name).read_bytes())
                self.assertEqual(result["make"], "TestCam")
                self.assertEqual(result["captured_at"], "2025:04:03 10:20:30")
                self.assertTrue(result["gps"]["valid"])
                self.assertEqual(result["gps"]["gps_time_utc"], "2025-04-03T13:20:30Z")
        self.assertEqual(exif_module.parse_exif((fixtures / "nogps.jpg").read_bytes()), {"make": "NoGPS"})
        self.assertIsNone(exif_module.parse_exif((fixtures / "bare.jpg").read_bytes()))

    def test_well_formed_exif_still_parses(self):
        result = exif_module.parse_exif(jpeg_with_exif())
        self.assertEqual(result["make"], "TestCam")
        self.assertEqual(result["captured_at"], "2025:04:03 10:20:30")
        self.assertTrue(result["gps"]["valid"])
        self.assertEqual(result["gps"]["gps_time_utc"], "2025-04-03T13:20:30Z")
        self.assertAlmostEqual(result["gps"]["latitude"], 23 + 33 / 60 + 1.2 / 3600, places=5)

    def test_input_and_metadata_ceiling(self):
        photo = jpeg_with_exif()
        with patch.object(exif_module, "MAX_INPUT_BYTES", len(photo) - 1):
            self.assertIsNone(exif_module.parse_exif(photo))
        with patch.object(exif_module, "MAX_EXIF_BLOCK_BYTES", 8):
            self.assertIsNone(exif_module.parse_exif(photo))
        with self.assertRaises(TypeError):
            exif_module.parse_exif("not bytes")

    def test_self_referencing_ifd_does_not_loop(self):
        result = exif_module.parse_exif(jpeg_with_exif(exif_pointer=8, gps_pointer=8))
        self.assertEqual(result["make"], "TestCam")
        self.assertNotIn("captured_at", result)
        self.assertNotIn("gps", result)

    def test_hostile_text_values_are_capped_or_dropped(self):
        long_make = exif_module.parse_exif(jpeg_with_exif(make=b"A" * 4095 + b"\0"))
        self.assertEqual(len(long_make["make"]), exif_module.MAX_TEXT_CHARS)
        long_date = exif_module.parse_exif(jpeg_with_exif(date=b"2025:04:03" + b"X" * 200 + b"\0"))
        self.assertNotIn("gps_time_utc", long_date.get("gps", {}))
        bad_stamp = exif_module.parse_exif(jpeg_with_exif(stamp=(99, 0, 0)))
        self.assertNotIn("gps_time_utc", bad_stamp.get("gps", {}))
        self.assertTrue(bad_stamp["gps"]["valid"])

    def test_absurd_entry_count_is_ignored(self):
        photo = bytearray(jpeg_with_exif())
        # JPEG(4) + "Exif\0\0"(6) + TIFF header(8) + IFD count(2) + first entry tag/kind(4)
        count_at = 4 + 6 + 8 + 2 + 4
        photo[count_at:count_at + 4] = struct.pack("<I", 0xFFFFFFFF)
        result = exif_module.parse_exif(bytes(photo))
        self.assertTrue(result is None or isinstance(result, dict))

    def test_mutated_and_truncated_inputs_never_raise(self):
        source = jpeg_with_exif()
        generator = random.Random(29)
        for _ in range(150):
            data = bytearray(source)
            for _ in range(generator.randint(1, 8)):
                data[generator.randrange(len(data))] = generator.randrange(256)
            cut = generator.randint(4, len(data))
            with self.subTest(cut=cut):
                result = exif_module.parse_exif(bytes(data[:cut]))
                self.assertTrue(result is None or isinstance(result, dict))


# ---------------------------------------------------------------------------
# Structural image inspection


def png_bytes(width: int, height: int) -> bytes:
    def chunk(kind: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IEND", b"")


def jpeg_bytes(width: int = 32, height: int = 16) -> bytes:
    return b"\xff\xd8\xff\xc0" + struct.pack(">HBHHB", 17, 8, height, width, 1) + b"\0" * 7 + b"\xff\xd9"


class ImageSafetyTests(unittest.TestCase):
    def test_intact_headers_still_report_dimensions(self):
        self.assertEqual(
            imaging.inspect_image(png_bytes(7, 3)),
            {"format": "PNG", "media_type": "image/png", "width": 7, "height": 3},
        )
        gif = b"GIF89a" + struct.pack("<HH", 12, 34) + b"\0" * 3
        self.assertEqual(imaging.inspect_image(gif)["width"], 12)
        self.assertEqual(imaging.inspect_image(jpeg_bytes())["width"], 32)
        bmp = b"BM" + b"\0" * 16 + struct.pack("<ii", 40, -20) + b"\0" * 8
        self.assertEqual(imaging.inspect_image(bmp)["height"], 20)
        webp = bytearray(b"RIFF" + b"\0" * 4 + b"WEBP" + b"VP8X" + b"\0" * 8)
        webp += (63).to_bytes(3, "little") + (31).to_bytes(3, "little")
        self.assertEqual(imaging.inspect_image(bytes(webp))["width"], 64)
        self.assertEqual(imaging.inspect_image(memoryview(png_bytes(2, 2)))["format"], "PNG")

    def test_corrupt_png_is_rejected(self):
        photo = bytearray(png_bytes(7, 3))
        photo[16] ^= 0xFF  # damage IHDR payload without fixing the CRC
        self.assertIsNone(imaging.inspect_image(bytes(photo)))
        self.assertIsNone(imaging.inspect_image(png_bytes(imaging.MAX_DIMENSION + 1, 1)))
        self.assertIsNone(imaging.inspect_image(png_bytes(0, 1)))
        self.assertIsNone(imaging.inspect_image(photo[:24]))

    def test_corrupt_jpeg_is_rejected(self):
        self.assertIsNone(imaging.inspect_image(b"\xff\xd8\xff\xc0\x00\x01\x08"))  # short segment
        self.assertIsNone(imaging.inspect_image(b"\xff\xd8\xff\xda\x00\x02" + jpeg_bytes()[4:]))  # SOS first
        with patch.object(imaging, "MAX_JPEG_SEGMENTS", 2):
            padded = b"\xff\xd8" + b"\xff\xe0\x00\x02" * 3 + jpeg_bytes()[2:]
            self.assertIsNone(imaging.inspect_image(padded))

    def test_unsupported_bmp_header_and_wrong_types(self):
        bmp = bytearray(b"BM" + b"\0" * 12 + struct.pack("<I", 99) + struct.pack("<ii", 40, 20) + b"\0" * 8)
        self.assertIsNone(imaging.inspect_image(bytes(bmp)))
        self.assertIsNone(imaging.inspect_image(b"not an image"))
        self.assertIsNone(imaging.inspect_image(b""))
        self.assertIsNone(imaging.inspect_image("not bytes"))

    def test_input_ceiling_and_fuzz(self):
        with patch.object(imaging, "MAX_INPUT_BYTES", 8):
            self.assertIsNone(imaging.inspect_image(png_bytes(7, 3)))
        generator = random.Random(17)
        for source in (png_bytes(7, 3), jpeg_bytes()):
            for _ in range(100):
                data = bytearray(source)
                for _ in range(generator.randint(1, 6)):
                    data[generator.randrange(len(data))] = generator.randrange(256)
                result = imaging.inspect_image(bytes(data[:generator.randint(4, len(data))]))
                self.assertTrue(result is None or (isinstance(result, dict) and result["width"] > 0))

    def test_sha256_is_exact(self):
        self.assertEqual(imaging.sha256_hex(b"abc"), hashlib.sha256(b"abc").hexdigest())


if __name__ == "__main__":
    unittest.main()
