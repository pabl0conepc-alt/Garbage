"""Testes do grupo G10 (osint_media): imagens, vídeo e geoint.

Fixtures sintéticas construídas em memória (PNG/JPEG/WebP/GIF/MP4
mínimos montados no próprio teste). Sem rede ao vivo.
"""

import struct
import unittest
import zlib
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_media as media


# ---------------------------------------------------------------------------
# Construtores de fixtures


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(
        ">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    )


def _filter_row(filter_type: int, row: bytes, previous: bytes, bpp: int) -> bytes:
    out = bytearray()
    for i, value in enumerate(row):
        left = row[i - bpp] if i >= bpp else 0
        up = previous[i]
        up_left = previous[i - bpp] if i >= bpp else 0
        if filter_type == 0:
            pred = 0
        elif filter_type == 1:
            pred = left
        elif filter_type == 2:
            pred = up
        elif filter_type == 3:
            pred = (left + up) // 2
        elif filter_type == 4:
            estimate = left + up - up_left
            dists = (abs(estimate - left), abs(estimate - up), abs(estimate - up_left))
            pred = (left, up, up_left)[dists.index(min(dists))]
        else:  # pragma: no cover
            raise AssertionError(filter_type)
        out.append((value - pred) & 0xFF)
    return bytes(out)


def _pack_samples(pixels: list, colour_type: int, bit_depth: int) -> bytes:
    flat = [sample for pixel in pixels for sample in pixel]
    if bit_depth == 8:
        return bytes(flat)
    if bit_depth == 16:
        return b"".join(struct.pack(">H", value) for value in flat)
    out = bytearray()
    current = 0
    filled = 0
    for value in flat:
        current = (current << bit_depth) | value
        filled += bit_depth
        if filled == 8:
            out.append(current)
            current = 0
            filled = 0
    if filled:
        out.append(current << (8 - filled))
    return bytes(out)


def make_png(
    width: int,
    height: int,
    rows: list,
    colour_type: int = 2,
    bit_depth: int = 8,
    filter_type: int = 0,
    palette: bytes | None = None,
    trns: bytes | None = None,
    interlace: int = 0,
) -> bytes:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colour_type]
    bpp = max(1, (channels * bit_depth + 7) // 8)
    raw = bytearray()
    previous = bytes((width * channels * bit_depth + 7) // 8)
    for row_pixels in rows:
        packed = _pack_samples(row_pixels, colour_type, bit_depth)
        raw.append(filter_type)
        raw += _filter_row(filter_type, packed, previous, bpp)
        previous = packed
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, colour_type, 0, 0, interlace)
    out = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
    if palette is not None:
        out += _png_chunk(b"PLTE", palette)
    if trns is not None:
        out += _png_chunk(b"tRNS", trns)
    out += _png_chunk(b"IDAT", zlib.compress(bytes(raw)))
    out += _png_chunk(b"IEND", b"")
    return out


def _jpeg_segment(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def make_jpeg() -> bytes:
    out = b"\xff\xd8"
    out += _jpeg_segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    out += _jpeg_segment(0xE1, b"Exif\x00\x00II*\x00\x08\x00\x00\x00")
    out += _jpeg_segment(0xDB, b"\x00" + bytes(range(64)))
    out += _jpeg_segment(0xC0, b"\x08\x00\x02\x00\x02\x01\x01\x11\x00")
    out += _jpeg_segment(0xC4, b"\x00\x01\x02\x03")
    out += _jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00")
    out += b"\x11\x22\xff\x00\x33\xff\xd0\x44"  # dados: FF00 escapado + restart
    out += b"\xff\xd9"
    return out


def _riff_chunk(chunk_type: bytes, body: bytes) -> bytes:
    data = struct.pack("<I", len(body)) + body
    if len(body) % 2:
        data += b"\x00"
    return chunk_type + data


def make_webp_vp8x(width: int = 100, height: int = 50, exif: bool = True) -> bytes:
    flags = 0x10  # alfa
    body = bytes([flags]) + b"\x00\x00\x00"
    body += (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
    chunks = _riff_chunk(b"VP8X", body)
    if exif:
        chunks += _riff_chunk(b"EXIF", b"II*\x00\x08\x00\x00\x00")
    vp8_body = b"\x00\x00\x00" + b"\x9d\x01\x2a" + struct.pack("<HH", width, height)
    chunks += _riff_chunk(b"VP8 ", vp8_body)
    payload = b"WEBP" + chunks
    return b"RIFF" + struct.pack("<I", len(payload)) + payload


def make_webp_vp8l(width: int = 3, height: int = 2) -> bytes:
    packed = ((height - 1) << 14) | (width - 1)
    body = b"\x2f" + struct.pack("<I", packed)
    payload = b"WEBP" + _riff_chunk(b"VP8L", body)
    return b"RIFF" + struct.pack("<I", len(payload)) + payload


def make_webp_vp8(width: int = 4, height: int = 2) -> bytes:
    body = b"\x00\x00\x00" + b"\x9d\x01\x2a" + struct.pack("<HH", width, height)
    payload = b"WEBP" + _riff_chunk(b"VP8 ", body)
    return b"RIFF" + struct.pack("<I", len(payload)) + payload


def _gif_sub_blocks(payload: bytes) -> bytes:
    return bytes([len(payload)]) + payload + b"\x00"


def make_gif(comments: tuple[str, ...] = ("ola",), frames: int = 2) -> bytes:
    out = bytearray(b"GIF89a")
    out += struct.pack("<HHBBB", 4, 3, 0xF0, 0, 0)  # LSD + GCT de 2 cores
    out += b"\x00\x00\x00\xff\xff\xff"
    for comment in comments:
        out += b"\x21\xfe" + _gif_sub_blocks(comment.encode())
    for _ in range(frames):
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, 4, 3, 0)
        out += b"\x02" + _gif_sub_blocks(b"\x01\x02")
    out += b"\x3b"
    return bytes(out)


def _mp4_box(box_type: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + box_type + body


def make_mp4() -> bytes:
    creation = int(
        (datetime(2020, 1, 1, tzinfo=timezone.utc) - datetime(1904, 1, 1, tzinfo=timezone.utc)).total_seconds()
    )
    mvhd = struct.pack(">IIII", 0, creation, creation, 1000) + struct.pack(">I", 5000)
    # mvhd v0: version/flags (4) + creation + modification + timescale + duration
    mvhd = b"\x00\x00\x00\x00" + struct.pack(">IIII", creation, creation, 1000, 5000)
    moov = _mp4_box(b"mvhd", mvhd)
    ftyp = _mp4_box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2")
    return ftyp + _mp4_box(b"moov", moov) + _mp4_box(b"mdat", b"\x00\x01\x02\x03")


# ---------------------------------------------------------------------------
# PNG


class TestPngDecode(unittest.TestCase):
    def test_rgb_filter_none(self):
        rows = [[(255, 0, 0), (0, 255, 0)], [(0, 0, 255), (255, 255, 255)]]
        result = media.png_decode_pixels(make_png(2, 2, rows))
        self.assertEqual((result["width"], result["height"]), (2, 2))
        self.assertEqual(result["colour_type"], 2)
        self.assertEqual(result["pixels"], rows)

    def test_rgba_and_gray(self):
        rgba = [[(1, 2, 3, 4), (5, 6, 7, 8)]]
        self.assertEqual(media.png_decode_pixels(make_png(2, 1, rgba, 6))["pixels"], rgba)
        gray = [[(0,), (128,), (255,)]]
        self.assertEqual(media.png_decode_pixels(make_png(3, 1, gray, 0))["pixels"], gray)
        gray_alpha = [[(10, 20), (30, 40)]]
        self.assertEqual(media.png_decode_pixels(make_png(2, 1, gray_alpha, 4))["pixels"], gray_alpha)

    def test_palette_with_trns(self):
        palette = bytes([255, 0, 0, 0, 255, 0])
        rows = [[(0,), (1,)], [(1,), (0,)]]
        result = media.png_decode_pixels(make_png(2, 2, rows, 3, palette=palette, trns=bytes([128, 255])))
        self.assertEqual(result["pixels"][0], [(255, 0, 0, 128), (0, 255, 0, 255)])

    def test_bit_depth_1_and_16(self):
        rows = [[(0,), (1,), (1,), (0,), (1,), (0,), (0,), (1,)]]
        result = media.png_decode_pixels(make_png(8, 1, rows, 0, bit_depth=1))
        self.assertEqual(result["pixels"][0], [(0,), (255,), (255,), (0,), (255,), (0,), (0,), (255,)])
        rows16 = [[(0x1234, 0x5678, 0x9ABC), (0xFFFF, 0, 0x8000)]]
        result = media.png_decode_pixels(make_png(2, 1, rows16, 2, bit_depth=16))
        self.assertEqual(result["pixels"][0], [(0x12, 0x56, 0x9A), (0xFF, 0, 0x80)])

    def test_all_filters_round_trip(self):
        rows = [[(10, 20, 30), (40, 50, 60), (70, 80, 90)], [(15, 25, 35), (45, 55, 65), (75, 85, 95)]]
        for filter_type in (0, 1, 2, 3, 4):
            with self.subTest(filter_type=filter_type):
                result = media.png_decode_pixels(make_png(3, 2, rows, filter_type=filter_type))
                self.assertEqual(result["pixels"], rows)

    def test_invalid_inputs(self):
        with self.assertRaises(ValidationError):
            media.png_decode_pixels(b"not a png")
        with self.assertRaises(ValidationError):
            media.png_decode_pixels(b"")
        with self.assertRaises(ValidationError):
            media.png_decode_pixels(make_png(1, 1, [[(0, 0, 0)]], interlace=1))
        bad_colour = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 5, 0, 0, 0))
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00"))
            + _png_chunk(b"IEND", b"")
        )
        with self.assertRaises(ValidationError):
            media.png_decode_pixels(bad_colour)


class TestPngChunks(unittest.TestCase):
    def test_chunks_list(self):
        data = make_png(1, 1, [[(0, 0, 0)]])
        types = [chunk["type"] for chunk in media.png_chunks(data)]
        self.assertEqual(types, ["IHDR", "IDAT", "IEND"])
        idat = next(c for c in media.png_chunks(data) if c["type"] == "IDAT")
        self.assertEqual(zlib.decompress(idat["data"]), b"\x00\x00\x00\x00")

    def test_text_chunk(self):
        data = b"\x89PNG\r\n\x1a\n"
        data += _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        data += _png_chunk(b"tEXt", b"Comment\x00ola")
        data += _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
        data += _png_chunk(b"IEND", b"")
        chunks = media.png_chunks(data)
        text = next(c for c in chunks if c["type"] == "tEXt")
        self.assertEqual(text["data"], b"Comment\x00ola")


# ---------------------------------------------------------------------------
# Hashes perceptuais


class TestPerceptualHashes(unittest.TestCase):
    def _image(self, rows):
        return {"width": len(rows[0]), "height": len(rows), "pixels": rows}

    def test_ahash_uniform_is_all_ones(self):
        image = self._image([[(128, 128, 128)] * 8 for _ in range(8)])
        self.assertEqual(media.image_average_hash(image), "f" * 16)

    def test_ahash_half_black_half_white(self):
        rows = [[(0, 0, 0)] * 4 + [(255, 255, 255)] * 4 for _ in range(8)]
        self.assertEqual(media.image_average_hash(self._image(rows)), "0f" * 8)

    def test_dhash_uniform_and_gradient(self):
        uniform = self._image([[(77, 77, 77)] * 9 for _ in range(8)])
        self.assertEqual(media.image_difference_hash(uniform), "0" * 16)
        gradient = self._image([[(x * 28, x * 28, x * 28) for x in range(9)] for _ in range(8)])
        self.assertEqual(media.image_difference_hash(gradient), "0" * 16)
        reversed_rows = self._image([[(255 - x * 28, 255 - x * 28, 255 - x * 28) for x in range(9)] for _ in range(8)])
        self.assertEqual(media.image_difference_hash(reversed_rows), "f" * 16)

    def test_hashes_work_on_decoded_png(self):
        rows = [[(0, 0, 0)] * 4 + [(255, 255, 255)] * 4 for _ in range(8)]
        decoded = media.png_decode_pixels(make_png(8, 8, rows))
        self.assertEqual(media.image_average_hash(decoded), "0f" * 8)

    def test_hamming_distance(self):
        self.assertEqual(media.hamming_distance("0" * 16, "f" * 16), 64)
        self.assertEqual(media.hamming_distance("0f" * 8, "0f" * 8), 0)
        self.assertEqual(media.hamming_distance("ff00", "f0f0"), 8)
        with self.assertRaises(ValidationError):
            media.hamming_distance("ff", "ffff")
        with self.assertRaises(ValidationError):
            media.hamming_distance("zz", "ff")


# ---------------------------------------------------------------------------
# JPEG / WebP / GIF


class TestJpegMarkers(unittest.TestCase):
    def test_markers(self):
        markers = media.jpeg_markers(make_jpeg())
        names = [m["name"] for m in markers]
        self.assertEqual(names, ["SOI", "APP0", "APP1", "DQT", "SOF0", "DHT", "SOS", "EOI"])
        self.assertEqual(markers[0]["marker"], 0xD8)
        self.assertEqual(markers[0]["offset"], 0)
        app1 = markers[2]
        self.assertEqual(app1["marker"], 0xE1)
        self.assertGreater(app1["length"], 2)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.jpeg_markers(b"\xff\xd9")
        with self.assertRaises(ValidationError):
            media.jpeg_markers(b"")


class TestWebpParse(unittest.TestCase):
    def test_vp8x_with_exif(self):
        result = media.webp_parse(make_webp_vp8x())
        self.assertEqual(result, {"width": 100, "height": 50, "format": "extended", "has_exif": True, "has_alpha": True, "has_xmp": False})

    def test_vp8l_and_vp8(self):
        self.assertEqual(media.webp_parse(make_webp_vp8l())["format"], "lossless")
        self.assertEqual((media.webp_parse(make_webp_vp8l())["width"], media.webp_parse(make_webp_vp8l())["height"]), (3, 2))
        lossy = media.webp_parse(make_webp_vp8())
        self.assertEqual((lossy["format"], lossy["width"], lossy["height"]), ("lossy", 4, 2))
        self.assertFalse(lossy["has_exif"])

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.webp_parse(b"RIFF\x00\x00\x00\x00PNG ")
        with self.assertRaises(ValidationError):
            media.webp_parse(b"")


class TestGifMetadata(unittest.TestCase):
    def test_gif(self):
        result = media.gif_metadata(make_gif())
        self.assertEqual(result["width"], 4)
        self.assertEqual(result["height"], 3)
        self.assertEqual(result["version"], "89a")
        self.assertEqual(result["comments"], ["ola"])
        self.assertEqual(result["frames"], 2)

    def test_gif87a_no_comment(self):
        data = bytearray(make_gif(comments=(), frames=1))
        data[3:6] = b"87a"
        result = media.gif_metadata(bytes(data))
        self.assertEqual(result["comments"], [])
        self.assertEqual(result["frames"], 1)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.gif_metadata(b"GIF89b" + b"\x00" * 7)
        with self.assertRaises(ValidationError):
            media.gif_metadata(b"")


# ---------------------------------------------------------------------------
# Busca reversa e MP4


class TestReverseImageUrls(unittest.TestCase):
    def test_urls(self):
        urls = media.reverse_image_urls("https://example.com/foto.jpg?x=1&y=2")
        self.assertEqual(set(urls), {"google_lens", "tineye", "yandex", "bing_visual"})
        for url in urls.values():
            self.assertIn("example.com%2Ffoto.jpg", url)
        self.assertTrue(urls["google_lens"].startswith("https://lens.google.com/uploadbyurl?url="))
        self.assertTrue(urls["tineye"].startswith("https://tineye.com/search?url="))

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.reverse_image_urls("ftp://example.com/foto.jpg")
        with self.assertRaises(ValidationError):
            media.reverse_image_urls("")


class TestMp4Boxes(unittest.TestCase):
    def test_boxes(self):
        boxes = media.mp4_boxes(make_mp4())
        self.assertEqual([b["type"] for b in boxes], ["ftyp", "moov", "mdat"])
        ftyp = boxes[0]
        self.assertEqual(ftyp["fields"]["major_brand"], "isom")
        self.assertIn("iso2", ftyp["fields"]["compatible_brands"])
        moov = boxes[1]
        self.assertEqual([c["type"] for c in moov["children"]], ["mvhd"])
        mvhd = moov["children"][0]["fields"]
        self.assertEqual(mvhd["creation_time"], "2020-01-01T00:00:00Z")
        self.assertEqual(mvhd["timescale"], 1000)
        self.assertEqual(mvhd["duration"], 5000)
        self.assertEqual(mvhd["duration_seconds"], 5.0)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.mp4_boxes(b"\x00\x00\x00\x05ftyp")
        with self.assertRaises(ValidationError):
            media.mp4_boxes(b"")


# ---------------------------------------------------------------------------
# Geoint


class TestGeohash(unittest.TestCase):
    def test_known_vector(self):
        self.assertEqual(media.geohash_encode(57.64911, 10.40744, 11), "u4pruydqqvj")

    def test_round_trip(self):
        for lat, lon in ((-22.9, -43.2), (0.0, 0.0), (51.5, -0.12), (-33.86, 151.2)):
            decoded = media.geohash_decode(media.geohash_encode(lat, lon, 9))
            self.assertAlmostEqual(decoded["lat"], lat, delta=decoded["lat_err"])
            self.assertAlmostEqual(decoded["lon"], lon, delta=decoded["lon_err"])

    def test_decode_known(self):
        decoded = media.geohash_decode("u4pruydqqvj")
        self.assertAlmostEqual(decoded["lat"], 57.64911, places=4)
        self.assertAlmostEqual(decoded["lon"], 10.40744, places=4)
        self.assertLess(decoded["lat_err"], 1e-5)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.geohash_encode(91, 0)
        with self.assertRaises(ValidationError):
            media.geohash_encode(0, 0, 13)
        with self.assertRaises(ValidationError):
            media.geohash_decode("u4pruydqqva")  # 'a' não existe no alfabeto
        with self.assertRaises(ValidationError):
            media.geohash_decode("")


class TestDms(unittest.TestCase):
    def test_dms(self):
        self.assertAlmostEqual(media.dms_to_decimal("23° 32' 45\" S"), -23.5458333333, places=7)
        self.assertAlmostEqual(media.dms_to_decimal("45°30'00\" N"), 45.5)
        self.assertAlmostEqual(media.dms_to_decimal("0° 0' 30\" W"), -30 / 3600)
        self.assertAlmostEqual(media.dms_to_decimal("23 32 45 S"), -23.5458333333, places=7)
        self.assertAlmostEqual(media.dms_to_decimal("-23.5"), -23.5)
        self.assertAlmostEqual(media.dms_to_decimal("122° 30' E"), 122.5)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.dms_to_decimal("abc")
        with self.assertRaises(ValidationError):
            media.dms_to_decimal("10° 61' 00\" N")
        with self.assertRaises(ValidationError):
            media.dms_to_decimal("")


class TestPlusCode(unittest.TestCase):
    def test_official_vectors(self):
        cases = [
            ((20.375, 2.775, 6), "7FG49Q00+"),
            ((20.3700625, 2.7821875, 10), "7FG49QCJ+2V"),
            ((20.3701125, 2.782234375, 11), "7FG49QCJ+2VX"),
            ((20.3701135, 2.78223535156, 13), "7FG49QCJ+2VXGJ"),
            ((47.0000625, 8.0000625, 10), "8FVC2222+22"),
            ((-41.2730625, 174.7859375, 10), "4VCPPQGP+Q9"),
            ((90, 1, 4), "CFX30000+"),
            ((0.5, -179.5, 4), "62G20000+"),
            ((-89.5, -179.5, 4), "22220000+"),
            ((1, 1, 11), "6FH32222+222"),
            ((1.2, 3.4, 10), "6FH56C22+22"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(media.plus_code_encode(*args), expected)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.plus_code_encode(0, 0, 5)
        with self.assertRaises(ValidationError):
            media.plus_code_encode(0, 0, 16)
        with self.assertRaises(ValidationError):
            media.plus_code_encode(100, 0)


class TestSolarAzimuth(unittest.TestCase):
    def test_noon_equinox_overhead(self):
        result = media.solar_azimuth(0, 0, datetime(2026, 3, 20, 12, 0, tzinfo=timezone.utc))
        self.assertGreater(result["elevation"], 85.0)
        self.assertTrue(0.0 <= result["azimuth"] <= 360.0)

    def test_midnight_below_horizon(self):
        result = media.solar_azimuth(0, 0, datetime(2026, 3, 20, 0, 0, tzinfo=timezone.utc))
        self.assertLess(result["elevation"], 0.0)

    def test_naive_datetime_is_utc(self):
        aware = media.solar_azimuth(-22.9, -43.2, datetime(2026, 12, 21, 15, 0, tzinfo=timezone.utc))
        naive = media.solar_azimuth(-22.9, -43.2, datetime(2026, 12, 21, 15, 0))
        self.assertEqual(aware, naive)

    def test_summer_noon_rio_high_sun(self):
        result = media.solar_azimuth(-22.9, -43.2, datetime(2026, 12, 21, 15, 0, tzinfo=timezone.utc))
        self.assertGreater(result["elevation"], 80.0)

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.solar_azimuth(100, 0, datetime(2026, 1, 1, tzinfo=timezone.utc))
        with self.assertRaises(ValidationError):
            media.solar_azimuth(0, 0, "2026-01-01")


class TestOsmTileUrl(unittest.TestCase):
    def test_tiles(self):
        self.assertEqual(media.osm_tile_url(0, 0, 0), "https://tile.openstreetmap.org/0/0/0.png")
        self.assertEqual(media.osm_tile_url(0, 0, 1), "https://tile.openstreetmap.org/1/1/1.png")
        self.assertEqual(media.osm_tile_url(-22.9, -43.2, 10), "https://tile.openstreetmap.org/10/389/578.png")

    def test_invalid(self):
        with self.assertRaises(ValidationError):
            media.osm_tile_url(0, 0, 20)
        with self.assertRaises(ValidationError):
            media.osm_tile_url(91, 0, 5)


if __name__ == "__main__":
    unittest.main()
