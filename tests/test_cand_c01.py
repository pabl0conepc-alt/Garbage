"""Testes do lote C01 (OSINT conteúdo e contexto de mídia) — fixtures sintéticas, sem rede."""

import hashlib
import io
import json
import struct
import unittest
import zipfile
import zlib
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_media_cand_c1 as mod
from garbage_intel.net import FetchResult


def result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def make_fetch(mapping):
    """Mock de FETCH: ``mapping`` é {host: função(url) -> FetchResult}."""
    def fetch(url, **options):
        from urllib.parse import urlsplit
        host = urlsplit(url).hostname or ""
        handler = mapping.get(host)
        if handler is None:
            raise AssertionError(f"host inesperado no fetch: {host}")
        return handler(url)
    return fetch


# ---------------------------------------------------------------------------
# Builders de fixtures


def _tiff_entry_raw(type_id, value):
    """Bytes do valor de uma entrada TIFF."""
    if type_id == 2:  # ASCII
        return value.encode("utf-8") + b"\x00"
    if type_id == 3:  # SHORT
        return struct.pack("<H", value)
    if type_id == 4:  # LONG
        return struct.pack("<I", value)
    if type_id == 5:  # RATIONAL
        rationals = value if isinstance(value, list) else [value]
        return b"".join(struct.pack("<II", num, den) for num, den in rationals)
    if type_id == 1:  # BYTE
        return bytes(value)
    raise ValueError(f"tipo TIFF não suportado no builder: {type_id}")


def build_tiff(ifd0, exif=None, gps=None, ifd1=None, thumb=b""):
    """Monta um TIFF little-endian a partir de listas de (tag, tipo, valor).

    Valores especiais: ("blob", bytes) numa entrada LONG vira o offset
    de um blob alocado depois dos IFDs (usado pela miniatura).
    """
    ifds = [ifd0, exif or [], gps or [], ifd1 or []]
    sizes = [2 + 12 * len(entries) + 4 for entries in ifds]
    offsets = []
    pos = 8
    for size in sizes:
        offsets.append(pos)
        pos += size
    data_start = pos
    blobs = []  # (offset, bytes)
    rendered = []
    for entries in ifds:
        items = []
        for tag, type_id, value in entries:
            if isinstance(value, tuple) and value and value[0] == "blob":
                raw = value[1]
                blob_offset = data_start + sum(len(b) for _, b in blobs)
                blobs.append((blob_offset, raw))
                items.append((tag, 4, 1, struct.pack("<I", blob_offset)))
                continue
            raw = _tiff_entry_raw(type_id, value)
            count = len(raw) // {1: 1, 2: 1, 3: 2, 4: 4, 5: 8}[type_id]
            if len(raw) > 4:
                blob_offset = data_start + sum(len(b) for _, b in blobs)
                blobs.append((blob_offset, raw))
                items.append((tag, type_id, count, struct.pack("<I", blob_offset)))
            else:
                items.append((tag, type_id, count, raw.ljust(4, b"\x00")))
        rendered.append(items)
    # Ponteiros Exif/GPS dentro do IFD0 (entradas já marcadas no builder).
    total = data_start + sum(len(b) for _, b in blobs)
    buf = bytearray(total)
    buf[0:2] = b"II"
    struct.pack_into("<H", buf, 2, 42)
    struct.pack_into("<I", buf, 4, offsets[0])
    for index, items in enumerate(rendered):
        off = offsets[index]
        struct.pack_into("<H", buf, off, len(items))
        for i, (tag, type_id, count, value_field) in enumerate(items):
            entry = off + 2 + i * 12
            struct.pack_into("<HHI", buf, entry, tag, type_id, count)
            buf[entry + 8 : entry + 12] = value_field
        next_ifd = offsets[3] if index == 0 and ifd1 else 0
        struct.pack_into("<I", buf, off + 2 + 12 * len(items), next_ifd)
    for blob_offset, raw in blobs:
        buf[blob_offset : blob_offset + len(raw)] = raw
    return bytes(buf)


def build_exif_jpeg(with_gps=True, with_thumb=True):
    """JPEG mínimo com EXIF: câmera, datas, GPS e miniatura."""
    thumb = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 20 if with_thumb else b""
    exif_ifd = [
        (0x9003, 2, "2026:05:10 14:30:00"),
        (0x9004, 2, "2026:05:10 14:30:00"),
        (0xA434, 2, "EF 24-70mm"),
        (0x920A, 5, (35, 1)),
        (0x829D, 5, (28, 10)),
        (0x829A, 5, (1, 125)),
        (0x8827, 3, 200),
    ]
    gps_ifd = []
    if with_gps:
        gps_ifd = [
            (0x0001, 2, "S"),
            (0x0002, 5, [(22, 1), (54, 1), (30, 1)]),
            (0x0003, 2, "W"),
            (0x0004, 5, [(43, 1), (12, 1), (0, 1)]),
            (0x0006, 5, (10, 1)),
            (0x001D, 2, "2026:05:10"),
            (0x0007, 5, [(14, 1), (30, 1), (0, 1)]),
        ]
    ifd1 = []
    if with_thumb:
        ifd1 = [(0x0201, 4, ("blob", thumb)), (0x0202, 4, len(thumb))]
    # O builder precisa dos offsets dos sub-IFDs: monta em duas fases.
    tiff = _build_exif_tiff(exif_ifd, gps_ifd, ifd1)
    segment = b"Exif\x00\x00" + tiff
    app1 = b"\xff\xe1" + struct.pack(">H", len(segment) + 2) + segment
    return b"\xff\xd8" + app1 + b"\xff\xd9"


def _build_exif_tiff(exif_ifd, gps_ifd, ifd1):
    """TIFF com IFD0 apontando para Exif/GPS (offsets calculados)."""
    ifd0_base = [
        (0x010F, 2, "Canon"),
        (0x0110, 2, "EOS R6"),
        (0x0131, 2, "Adobe Lightroom 13.0"),
        (0x0132, 2, "2026:05:10 14:30:00"),
        (0x8298, 2, "© 2026 Fotógrafo Teste"),
    ]
    # Os offsets dos sub-IFDs são fixos pelo layout: IFD0 em 8, Exif a
    # seguir, GPS a seguir, IFD1 por último.
    size_ifd0 = 2 + 12 * len(ifd0_base + [(0x8769, 4, 0), (0x8825, 4, 0)]) + 4
    size_exif = 2 + 12 * len(exif_ifd) + 4
    exif_off = 8 + size_ifd0
    gps_off = exif_off + size_exif
    ifd0 = ifd0_base + [(0x8769, 4, exif_off), (0x8825, 4, gps_off)]
    return build_tiff(ifd0, exif_ifd, gps_ifd, ifd1)


def build_png(width=4, height=4, pixels=None, texts=None, xmp=None, exif_tiff=None):
    """PNG RGB 8 bits com chunks opcionais tEXt/iTXt(XMP)/eXIf."""
    if pixels is None:
        pixels = [[(200, 30, 30), (30, 200, 30), (30, 30, 200), (220, 220, 220)] for _ in range(height)]
    raw = b"".join(b"\x00" + b"".join(bytes(px) for px in row) for row in pixels)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    out = bytearray(b"\x89PNG\r\n\x1a\n")
    out += chunk(b"IHDR", ihdr)
    for key, value in (texts or {}).items():
        out += chunk(b"tEXt", key.encode() + b"\x00" + value.encode())
    if xmp is not None:
        payload = b"XML:com.adobe.xmp\x00\x00\x00\x00\x00" + xmp.encode()
        out += chunk(b"iTXt", payload)
    if exif_tiff is not None:
        out += chunk(b"eXIf", exif_tiff)
    out += chunk(b"IDAT", zlib.compress(raw))
    out += chunk(b"IEND", b"")
    return bytes(out)


def _mp4_box(kind, body=b"", children=None):
    payload = b"".join(children) if children is not None else body
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def build_mp4(with_meta=True, with_stss=True):
    """MP4 mínimo: ftyp, moov/mvhd, 3 traks (vídeo, áudio, legenda)."""
    # Época MP4: segundos desde 1904-01-01. 3782844800 = 2023-11-14T22:13:20Z
    # (1700000000 Unix + 2082844800 de diferença entre as épocas).
    mvhd = struct.pack(">I", 0) + struct.pack(">IIII", 3782844800, 3782844900, 1000, 5000)
    mdhd_v = struct.pack(">I", 0) + struct.pack(">IIII", 3782844800, 3782844900, 1000, 5000)
    mdhd_a = struct.pack(">I", 0) + struct.pack(">IIII", 3782844800, 3782844900, 48000, 240000)
    mdhd_t = struct.pack(">I", 0) + struct.pack(">IIII", 3782844800, 3782844900, 1000, 5000)
    hdlr_v = struct.pack(">I", 0) + b"\x00" * 4 + b"vide" + b"\x00" * 12
    hdlr_a = struct.pack(">I", 0) + b"\x00" * 4 + b"soun" + b"\x00" * 12
    hdlr_t = struct.pack(">I", 0) + b"\x00" * 4 + b"text" + b"\x00" * 12
    stss_body = struct.pack(">II", 0, 3) + struct.pack(">III", 1, 30, 60) if with_stss else b""
    stss = _mp4_box(b"stss", stss_body)
    trak_v = _mp4_box(b"trak", children=[
        _mp4_box(b"mdia", children=[
            _mp4_box(b"mdhd", mdhd_v),
            _mp4_box(b"hdlr", hdlr_v),
            _mp4_box(b"minf", children=[_mp4_box(b"stbl", children=[stss])]),
        ]),
    ])
    trak_a = _mp4_box(b"trak", children=[
        _mp4_box(b"mdia", children=[_mp4_box(b"mdhd", mdhd_a), _mp4_box(b"hdlr", hdlr_a)]),
    ])
    trak_t = _mp4_box(b"trak", children=[
        _mp4_box(b"mdia", children=[_mp4_box(b"mdhd", mdhd_t), _mp4_box(b"hdlr", hdlr_t)]),
    ])
    children = [_mp4_box(b"mvhd", mvhd), trak_v, trak_a, trak_t]
    if with_meta:
        def data_box(payload):
            return _mp4_box(b"data", struct.pack(">II", 1, 0) + payload)
        ilst = _mp4_box(b"ilst", children=[
            _mp4_box(b"\xa9mak", children=[data_box(b"Canon")]),
            _mp4_box(b"\xa9mod", children=[data_box(b"EOS R6")]),
            _mp4_box(b"\xa9xyz", children=[data_box(b"+22.9068-043.1729/")]),
            _mp4_box(b"covr", children=[data_box(b"\x89PNG\r\n\x1a\nFAKECOVER")]),
        ])
        meta = _mp4_box(b"meta", struct.pack(">I", 0) + ilst)
        children.append(meta)
    ftyp = _mp4_box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2")
    moov = _mp4_box(b"moov", children=children)
    return ftyp + moov + _mp4_box(b"mdat", b"\x00" * 16)


def build_flac():
    """FLAC mínimo com STREAMINFO (1s a 44100 Hz) e comentário Vorbis."""
    rate, channels, bits, samples = 44100, 2, 16, 44100
    field = (rate << 44) | ((channels - 1) << 41) | ((bits - 1) << 36) | samples
    streaminfo = struct.pack(">HH", 4096, 4096) + b"\x00" * 6 + field.to_bytes(8, "big")
    assert len(streaminfo) == 18
    vendor = b"test-encoder"
    comment_block = struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", 2)
    comment_block += struct.pack("<I", len(b"ENCODER=Lavf60.0")) + b"ENCODER=Lavf60.0"
    comment_block += struct.pack("<I", len(b"TITLE=Teste")) + b"TITLE=Teste"
    out = bytearray(b"fLaC")
    out += bytes([0x00]) + len(streaminfo).to_bytes(3, "big") + streaminfo
    out += bytes([0x84]) + len(comment_block).to_bytes(3, "big") + comment_block
    return bytes(out)


def build_id3_mp3():
    """MP3 mínimo com tag ID3v2.3 (título + artista) e um frame."""
    def frame(frame_id, text):
        payload = b"\x03" + text.encode()
        return frame_id + struct.pack(">I", len(payload)) + b"\x00\x00" + payload
    body = frame(b"TIT2", "Musica Teste") + frame(b"TPE1", "Artista Teste")
    size = len(body)
    syncsafe = bytes([(size >> 21) & 0x7F, (size >> 14) & 0x7F, (size >> 7) & 0x7F, size & 0x7F])
    header = b"ID3" + bytes([3, 0, 0]) + syncsafe
    frame_header = bytes([0xFF, 0xFB, 0x90, 0x00])  # MPEG1 L3, 128 kbps
    return header + body + frame_header + b"\x00" * 100


def build_pdf_with_images():
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width 640 /Height 480 "
        b"/BitsPerComponent 8 /ColorSpace /DeviceRGB >>\nstream\n" + b"\x00" * 10 +
        b"\nendstream\nendobj\n2 0 obj\n<< /Subtype /Image /Width 100 /Height 50 >>\nendobj\n%%EOF"
    )


def build_office_docx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("word/document.xml", "<w:document/>")
        archive.writestr("word/media/image1.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 10)
        archive.writestr("word/media/image2.jpeg", b"\xff\xd8\xff\xe0" + b"\x00" * 10)
        archive.writestr("word/media/nota.txt", b"nada")
    return buf.getvalue()


XMP_SAMPLE = """<x:xmpmeta xmlns:x="adobe:ns:meta/">
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
 xmlns:xmp="http://ns.adobe.com/xap/1.0/">
<dc:title><rdf:Alt><rdf:li xml:lang="x-default">Foto Teste</rdf:li></rdf:Alt></dc:title>
<dc:creator><rdf:Seq><rdf:li>Fotógrafo Teste</rdf:li></rdf:Seq></dc:creator>
<dc:rights><rdf:Alt><rdf:li xml:lang="x-default">© 2026 Fotógrafo Teste</rdf:li></rdf:Alt></dc:rights>
<xmp:CreateDate>2026-05-10T14:30:00Z</xmp:CreateDate>
<xmp:CreatorTool>Adobe Lightroom 13.0</xmp:CreatorTool>
</rdf:Description></rdf:RDF></x:xmpmeta>"""

WEBVTT_SAMPLE = """WEBVTT

00:00:01.000 --> 00:00:04.000
Olá, mundo.

00:00:05.500 --> 00:00:08.000
Segunda legenda.
"""

POINTS = [
    {"latitude": -22.9068, "longitude": -43.1729, "timestamp": "2026-05-10T14:30:00Z", "source": "foto1"},
    {"latitude": -22.9070, "longitude": -43.1730, "timestamp": "2026-05-10T14:35:00Z", "source": "foto2"},
    {"latitude": -22.9100, "longitude": -43.1800, "timestamp": "2026-05-10T15:00:00Z", "source": "foto3"},
]


class TestFileTypeAndExif(unittest.TestCase):
    def test_file_type_jpeg_png_pdf(self):
        self.assertEqual(mod.media_file_type_identify(b"\xff\xd8\xff\xe0" + b"\x00" * 10)["format"], "jpeg")
        png = build_png()
        self.assertEqual(mod.media_file_type_identify(png)["format"], "png")
        self.assertEqual(mod.media_file_type_identify(build_pdf_with_images())["format"], "pdf")
        self.assertEqual(mod.media_file_type_identify(build_mp4())["format"], "mp4")

    def test_file_type_unknown_and_empty(self):
        self.assertEqual(mod.media_file_type_identify(b"nada aqui mesmo")["format"], "unknown")
        with self.assertRaises(ValidationError):
            mod.media_file_type_identify(b"")

    def test_gps_from_exif(self):
        result_ = mod.media_gps_from_exif(build_exif_jpeg())
        self.assertTrue(result_["found"])
        self.assertAlmostEqual(result_["latitude"], -22.9083, places=3)
        self.assertAlmostEqual(result_["longitude"], -43.2, places=3)
        self.assertEqual(result_["altitude"], 10.0)
        self.assertEqual(result_["gps_datetime"], "2026-05-10 14:30:00")

    def test_gps_from_exif_without_gps(self):
        result_ = mod.media_gps_from_exif(build_exif_jpeg(with_gps=False))
        self.assertFalse(result_["found"])
        self.assertIsNone(result_["latitude"])

    def test_gps_from_plain_png(self):
        self.assertFalse(mod.media_gps_from_exif(build_png())["found"])

    def test_camera_profile(self):
        profile = mod.media_exif_camera_profile(build_exif_jpeg())
        self.assertTrue(profile["found"])
        self.assertEqual(profile["make"], "Canon")
        self.assertEqual(profile["model"], "EOS R6")
        self.assertEqual(profile["lens_model"], "EF 24-70mm")
        self.assertAlmostEqual(profile["focal_length_mm"], 35.0)
        self.assertAlmostEqual(profile["f_number"], 2.8)
        self.assertEqual(profile["iso"], 200)

    def test_timestamp_consistency_ok(self):
        result_ = mod.media_exif_timestamp_consistency(
            build_exif_jpeg(), file_mtime="2026-05-10T15:00:00Z")
        self.assertTrue(result_["has_dates"])
        self.assertTrue(result_["consistent"])
        self.assertEqual(result_["inconsistencies"], [])

    def test_timestamp_consistency_flags_gps_gap(self):
        jpeg = build_exif_jpeg()
        result_ = mod.media_exif_timestamp_consistency(jpeg, file_mtime="2020-01-01T00:00:00Z")
        self.assertFalse(result_["consistent"])
        self.assertTrue(any("antes da data original" in item for item in result_["inconsistencies"]))

    def test_timestamp_consistency_invalid_tolerance(self):
        with self.assertRaises(ValidationError):
            mod.media_exif_timestamp_consistency(build_exif_jpeg(), tolerance_seconds=-1)

    def test_software_profile(self):
        profile = mod.media_exif_software_profile(build_exif_jpeg())
        self.assertTrue(profile["found"])
        self.assertEqual(profile["software"], "Adobe Lightroom 13.0")

    def test_thumbnail_extract_jpeg(self):
        result_ = mod.media_thumbnail_extract_jpeg(build_exif_jpeg())
        self.assertTrue(result_["found"])
        self.assertTrue(result_["thumbnail_bytes"].startswith(b"\xff\xd8"))
        self.assertEqual(result_["size"], len(result_["thumbnail_bytes"]))
        self.assertEqual(result_["sha256"], hashlib.sha256(result_["thumbnail_bytes"]).hexdigest())

    def test_thumbnail_extract_no_thumb(self):
        result_ = mod.media_thumbnail_extract_jpeg(build_exif_jpeg(with_thumb=False))
        self.assertFalse(result_["found"])

    def test_thumbnail_extract_not_jpeg(self):
        with self.assertRaises(ValidationError):
            mod.media_thumbnail_extract_jpeg(build_png())

    def test_jpeg_recompression_signals(self):
        result_ = mod.media_jpeg_recompression_signals(build_exif_jpeg())
        self.assertIn("dqt_tables", result_)
        self.assertFalse(result_["progressive"])
        # JPEG mínimo sem DQT não é sinal de recompressão.
        self.assertEqual(result_["signals"], [])

    def test_jpeg_recompression_constant_dqt(self):
        dqt = b"\xff\xdb" + struct.pack(">H", 2 + 65) + b"\x00" + bytes([50] * 64)
        jpeg = b"\xff\xd8" + dqt + b"\xff\xd9"
        result_ = mod.media_jpeg_recompression_signals(jpeg)
        self.assertTrue(result_["likely_recompressed"])
        self.assertTrue(any("constante" in item for item in result_["signals"]))


class TestImageAnalysis(unittest.TestCase):
    def test_clone_region_hint_duplicates(self):
        # Imagem 16x16: três blocos 8x8 com a mesma média (cinzento 100)
        # e um bloco distinto (200) — um grupo de 3 blocos duplicados.
        pixels = [[(100, 100, 100)] * 16 for _ in range(16)]
        for y in range(8, 16):
            for x in range(8, 16):
                pixels[y][x] = (200, 200, 200)
        result_ = mod.media_image_clone_region_hint({"pixels": pixels}, block_size=8)
        self.assertTrue(result_["hint"])
        self.assertEqual(result_["duplicate_block_count"], 3)
        self.assertEqual(len(result_["duplicate_groups"]), 1)

    def test_clone_region_hint_clean(self):
        pixels = [[(x * 30, y * 30, (x + y) * 15) for x in range(8)] for y in range(8)]
        result_ = mod.media_image_clone_region_hint({"pixels": pixels}, block_size=4)
        self.assertFalse(result_["hint"])

    def test_clone_region_invalid_block(self):
        with self.assertRaises(ValidationError):
            mod.media_image_clone_region_hint({"pixels": [[(0, 0, 0)]]}, block_size=1)

    def test_noise_profile(self):
        pixels = [[(128, 128, 128)] * 4 for _ in range(4)]
        pixels[0][0] = (0, 0, 0)
        result_ = mod.media_image_noise_profile({"pixels": pixels}, block_size=2)
        self.assertEqual(result_["width"], 4)
        self.assertEqual(result_["height"], 4)
        self.assertGreater(result_["max_block_stddev"], 0)
        self.assertEqual(result_["min_block_stddev"], 0.0)

    def test_metadata_strip_compare(self):
        before = {"make": "Canon", "gps": "x", "software": "Lr", "width": 640}
        after = {"width": 640}
        result_ = mod.media_image_metadata_strip_compare(before, after)
        self.assertTrue(result_["stripped"])
        self.assertEqual(result_["removed_count"], 3)
        self.assertEqual(result_["kept"], ["width"])

    def test_metadata_strip_compare_keeps_gps(self):
        result_ = mod.media_image_metadata_strip_compare(
            {"gps": "x", "width": 1}, {"gps": "x", "width": 1})
        self.assertFalse(result_["stripped"])
        self.assertIn("gps", result_["remaining_identifying_fields"])

    def test_copy_detection_hash(self):
        png = build_png()
        corpus = [{"hash": "0000000000000000", "label": "outra"}]
        result_ = mod.media_image_copy_detection_hash(png, corpus)
        self.assertIn("ahash", result_)
        self.assertEqual(len(result_["ahash"]), 16)
        self.assertFalse(result_["found"])
        same = [{"hash": result_["ahash"], "label": "a mesma", "hash_type": "ahash"}]
        hit = mod.media_image_copy_detection_hash(png, same)
        self.assertTrue(hit["found"])
        self.assertEqual(hit["matches"][0]["distance"], 0)

    def test_color_profile(self):
        pixels = [[(255, 0, 0)] * 4 for _ in range(4)]
        result_ = mod.media_image_color_profile({"pixels": pixels})
        self.assertEqual(result_["average_color"], "#ff0000")
        self.assertEqual(result_["dominant_colors"][0]["count"], 16)
        self.assertEqual(result_["gray_fraction"], 0.0)

    def test_vegetation_season_signal(self):
        green = [[(20, 200, 20)] * 4 for _ in range(4)]
        result_ = mod.media_geoint_vegetation_season_signal({"pixels": green})
        self.assertEqual(result_["green_fraction"], 1.0)
        self.assertIn("primavera", result_["signal"])
        urban = [[(120, 120, 120)] * 4 for _ in range(4)]
        self.assertEqual(mod.media_geoint_vegetation_season_signal({"pixels": urban})["green_fraction"], 0.0)

    def test_png_bytes_input(self):
        result_ = mod.media_image_noise_profile(build_png(), block_size=2)
        self.assertEqual((result_["width"], result_["height"]), (4, 4))


HTML_PAGE = """<html><head><title>Página Teste</title></head><body>
<figure><img src="https://exemplo.test/foto.jpg" alt="Foto da praia" title="Praia">
<figcaption>Legenda da foto na praia</figcaption></figure>
<p>Texto ao redor da imagem https://exemplo.test/foto.jpg com contexto.</p>
</body></html>"""


class TestWebContext(unittest.TestCase):
    def test_caption_alt_extract(self):
        fetch = make_fetch({"exemplo.test": lambda url: result(url, 200, HTML_PAGE)})
        result_ = mod.media_image_caption_alt_extract(
            "https://exemplo.test/pagina", "https://exemplo.test/foto.jpg", fetcher=fetch)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["alt"], "Foto da praia")
        self.assertEqual(result_["caption"], "Legenda da foto na praia")

    def test_caption_alt_extract_not_found(self):
        fetch = make_fetch({"exemplo.test": lambda url: result(url, 200, HTML_PAGE)})
        result_ = mod.media_image_caption_alt_extract(
            "https://exemplo.test/pagina", "https://exemplo.test/outra.png", fetcher=fetch)
        self.assertFalse(result_["found"])

    def test_context_page_extract(self):
        fetch = make_fetch({"exemplo.test": lambda url: result(url, 200, HTML_PAGE)})
        result_ = mod.media_image_context_page_extract(
            "https://exemplo.test/pagina", "https://exemplo.test/foto.jpg", fetcher=fetch)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["title"], "Página Teste")
        self.assertIn("foto.jpg", result_["context"])

    def test_context_page_http_error(self):
        fetch = make_fetch({"exemplo.test": lambda url: result(url, 404, b"")})
        with self.assertRaises(ValidationError):
            mod.media_image_context_page_extract(
                "https://exemplo.test/pagina", "https://exemplo.test/foto.jpg", fetcher=fetch)

    def test_first_seen_wayback(self):
        payload = [["timestamp", "original", "statuscode"],
                   ["20200115000000", "http://exemplo.test/foto.jpg", "200"]]
        fetch = make_fetch({"web.archive.org": lambda url: result(url, 200, payload)})
        result_ = mod.media_image_first_seen_wayback("https://exemplo.test/foto.jpg", fetcher=fetch)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["first_seen"], "2020-01-15T00:00:00Z")
        self.assertEqual(result_["statuscode"], "200")

    def test_first_seen_wayback_empty(self):
        fetch = make_fetch({"web.archive.org": lambda url: result(url, 200, [])})
        result_ = mod.media_image_first_seen_wayback("https://exemplo.test/foto.jpg", fetcher=fetch)
        self.assertFalse(result_["found"])


class TestVideo(unittest.TestCase):
    def test_duration_extract(self):
        result_ = mod.media_video_duration_extract(build_mp4())
        self.assertEqual(result_["duration_seconds"], 5.0)
        self.assertEqual(result_["timescale"], 1000)
        self.assertEqual(len(result_["tracks"]), 3)

    def test_keyframe_offsets(self):
        result_ = mod.media_video_keyframe_offsets(build_mp4())
        self.assertEqual(result_["total_keyframes"], 3)
        self.assertEqual(result_["tracks"][0]["keyframe_samples"], [1, 30, 60])

    def test_keyframe_offsets_without_stss(self):
        result_ = mod.media_video_keyframe_offsets(build_mp4(with_stss=False))
        self.assertEqual(result_["total_keyframes"], 0)

    def test_audio_track_list(self):
        result_ = mod.media_video_audio_track_list(build_mp4())
        self.assertEqual(result_["video_tracks"], 1)
        self.assertEqual(result_["audio_tracks"], 1)
        kinds = [track["kind"] for track in result_["tracks"]]
        self.assertEqual(kinds, ["video", "audio", "subtitle"])

    def test_creation_time_extract(self):
        result_ = mod.media_video_creation_time_extract(build_mp4())
        self.assertEqual(result_["creation_time"], "2023-11-14T22:13:20Z")
        self.assertEqual(len(result_["tracks"]), 3)

    def test_device_make_extract(self):
        result_ = mod.media_video_device_make_extract(build_mp4())
        self.assertTrue(result_["found"])
        self.assertEqual(result_["make"], "Canon")
        self.assertEqual(result_["model"], "EOS R6")

    def test_device_make_extract_no_meta(self):
        result_ = mod.media_video_device_make_extract(build_mp4(with_meta=False))
        self.assertFalse(result_["found"])

    def test_location_from_metadata(self):
        result_ = mod.media_video_location_from_metadata(build_mp4())
        self.assertTrue(result_["found"])
        self.assertAlmostEqual(result_["latitude"], 22.9068)
        self.assertAlmostEqual(result_["longitude"], -43.1729)

    def test_thumbnail_extract_video(self):
        result_ = mod.media_video_thumbnail_extract(build_mp4())
        self.assertTrue(result_["found"])
        self.assertTrue(result_["thumbnail_bytes"].startswith(b"\x89PNG"))
        self.assertEqual(result_["format"], "png")

    def test_video_not_mp4(self):
        with self.assertRaises(ValidationError):
            mod.media_video_duration_extract(b"isto nao e mp4")

    def test_subtitle_track_extract(self):
        result_ = mod.media_video_subtitle_track_extract(build_mp4())
        self.assertEqual(len(result_["tracks"]), 1)
        self.assertEqual(result_["tracks"][0]["handler_type"], "text")
        self.assertEqual(result_["cue_count"], 0)

    def test_subtitle_webvtt(self):
        fetch = make_fetch({"exemplo.test": lambda url: result(url, 200, WEBVTT_SAMPLE)})
        result_ = mod.media_video_subtitle_track_extract(
            webvtt_url="https://exemplo.test/legenda.vtt", fetcher=fetch)
        self.assertEqual(result_["cue_count"], 2)
        self.assertEqual(result_["cues"][0]["text"], "Olá, mundo.")
        self.assertAlmostEqual(result_["cues"][1]["start_s"], 5.5)

    def test_subtitle_needs_input(self):
        with self.assertRaises(ValidationError):
            mod.media_video_subtitle_track_extract()


class TestAudio(unittest.TestCase):
    def test_audio_metadata_parse_id3(self):
        result_ = mod.media_audio_metadata_parse(build_id3_mp3())
        self.assertEqual(result_["format"], "mp3")
        self.assertEqual(result_["tags"]["TIT2"], "Musica Teste")
        self.assertEqual(result_["tags"]["TPE1"], "Artista Teste")

    def test_audio_metadata_parse_flac(self):
        result_ = mod.media_audio_metadata_parse(build_flac())
        self.assertEqual(result_["format"], "flac")
        self.assertEqual(result_["sample_rate"], 44100)
        self.assertEqual(result_["channels"], 2)
        self.assertEqual(result_["tags"]["ENCODER"], "Lavf60.0")
        self.assertEqual(result_["tags"]["TITLE"], "Teste")

    def test_audio_metadata_parse_unknown(self):
        with self.assertRaises(ValidationError):
            mod.media_audio_metadata_parse(b"\x00\x01\x02\x03" * 10)

    def test_audio_duration_estimate_flac(self):
        result_ = mod.media_audio_duration_estimate(build_flac())
        self.assertEqual(result_["duration_seconds"], 1.0)
        self.assertEqual(result_["method"], "streaminfo")

    def test_audio_duration_estimate_mp3(self):
        result_ = mod.media_audio_duration_estimate(build_id3_mp3())
        self.assertEqual(result_["bitrate_kbps"], 128)
        self.assertIsNotNone(result_["duration_seconds"])

    def test_audio_bitrate_profile(self):
        result_ = mod.media_audio_bitrate_profile(build_flac())
        self.assertEqual(result_["format"], "flac")
        self.assertEqual(result_["sample_rate"], 44100)
        self.assertEqual(result_["encoder"], "Lavf60.0")

    def test_audio_recording_device_signals(self):
        result_ = mod.media_audio_recording_device_signals(build_flac())
        self.assertTrue(result_["has_device_signal"])
        self.assertTrue(any("Lavf" in item for item in result_["signals"]))

    def test_audio_recording_device_signals_none(self):
        result_ = mod.media_audio_recording_device_signals(build_id3_mp3())
        self.assertFalse(result_["has_device_signal"])


class TestEmbeddedImages(unittest.TestCase):
    def test_embedded_image_list_pdf(self):
        result_ = mod.media_embedded_image_list(build_pdf_with_images())
        self.assertEqual(result_["container"], "pdf")
        self.assertEqual(result_["count"], 2)
        self.assertEqual(result_["images"][0]["width"], 640)
        self.assertEqual(result_["images"][0]["height"], 480)
        self.assertEqual(result_["images"][0]["colorspace"], "DeviceRGB")

    def test_embedded_image_list_office(self):
        result_ = mod.media_embedded_image_list(build_office_docx())
        self.assertEqual(result_["container"], "office")
        self.assertEqual(result_["count"], 2)
        self.assertEqual(result_["images"][0]["name"], "word/media/image1.png")

class TestGeoint(unittest.TestCase):
    def test_landmark_match_text(self):
        payload = [{"display_name": "Praia de Copacabana, Rio de Janeiro",
                    "type": "beach", "lat": "-22.9711", "lon": "-43.1822"}]
        fetch = make_fetch({"nominatim.openstreetmap.org": lambda url: result(url, 200, payload)})
        result_ = mod.media_geoint_landmark_match_text("Praia de Copacabana", fetcher=fetch)
        self.assertEqual(result_["count"], 1)
        self.assertAlmostEqual(result_["results"][0]["latitude"], -22.9711)

    def test_shadow_direction_check(self):
        when = datetime(2026, 5, 10, 14, 30, tzinfo=timezone.utc)
        # Ao meio-dia solar no Rio o Sol está a norte; a sombra aponta para sul (~180°).
        result_ = mod.media_geoint_shadow_direction_check(-22.9068, -43.1729, when, 180.0, tolerance_degrees=60.0)
        self.assertIn("expected_shadow_azimuth", result_)
        self.assertIn("consistent", result_)
        self.assertIsInstance(result_["consistent"], bool)

    def test_shadow_direction_check_bad_azimuth(self):
        with self.assertRaises(ValidationError):
            mod.media_geoint_shadow_direction_check(
                -22.9, -43.1, datetime(2026, 5, 10, 14, 30, tzinfo=timezone.utc), 400.0)

    def test_sun_position_verify(self):
        when = datetime(2026, 5, 10, 12, 0, tzinfo=timezone.utc)
        result_ = mod.media_geoint_sun_position_verify(-22.9068, -43.1729, when)
        self.assertIsNone(result_["consistent"])
        self.assertGreater(result_["computed_elevation"], 0)  # Sol acima do horizonte ao meio-dia
        solar = mod.media_geoint_sun_position_verify(
            -22.9068, -43.1729, when,
            declared_azimuth=result_["computed_azimuth"], declared_elevation=result_["computed_elevation"])
        self.assertTrue(solar["consistent"])

    def test_weather_consistency_rain(self):
        payload = {"daily": {"time": ["2026-05-10"], "temperature_2m_max": [24.0],
                             "temperature_2m_min": [18.0], "precipitation_sum": [12.5],
                             "weathercode": [63]}}
        fetch = make_fetch({"archive-api.open-meteo.com": lambda url: result(url, 200, payload)})
        result_ = mod.media_geoint_weather_consistency(
            -22.9068, -43.1729, "2026-05-10", "chuva forte", fetcher=fetch)
        self.assertTrue(result_["found"])
        self.assertTrue(result_["consistent"])
        self.assertEqual(result_["observed"]["precipitation_mm"], 12.5)

    def test_weather_consistency_mismatch(self):
        payload = {"daily": {"time": ["2026-05-10"], "temperature_2m_max": [30.0],
                             "temperature_2m_min": [22.0], "precipitation_sum": [0.0],
                             "weathercode": [0]}}
        fetch = make_fetch({"archive-api.open-meteo.com": lambda url: result(url, 200, payload)})
        result_ = mod.media_geoint_weather_consistency(
            -22.9068, -43.1729, "2026-05-10", "chuva", fetcher=fetch)
        self.assertFalse(result_["consistent"])

    def test_weather_consistency_bad_date(self):
        with self.assertRaises(ValidationError):
            mod.media_geoint_weather_consistency(-22.9, -43.1, "10/05/2026", "sol")

    def test_street_view_url_build(self):
        urls = mod.media_geoint_street_view_url_build(-22.9068, -43.1729)
        self.assertIn("-22.9068,-43.1729", urls["google_street_view"])
        self.assertIn("mapillary.com", urls["mapillary"])

    def test_mapillary_search_url(self):
        url = mod.media_geoint_mapillary_search_url(-22.9068, -43.1729)
        self.assertTrue(url.startswith("https://www.mapillary.com/app/"))
        with self.assertRaises(ValidationError):
            mod.media_geoint_mapillary_search_url(-22.9, -43.1, zoom=99)

    def test_osm_nearby_pois(self):
        payload = {"elements": [
            {"type": "node", "lat": -22.9069, "lon": -43.1730,
             "tags": {"name": "Padaria Teste", "amenity": "bakery"}},
            {"type": "node", "lat": -22.9100, "lon": -43.1800,
             "tags": {"name": "Museu Teste", "tourism": "museum"}},
        ]}
        fetch = make_fetch({"overpass-api.de": lambda url: result(url, 200, payload)})
        result_ = mod.media_geoint_osm_nearby_pois(-22.9068, -43.1729, fetcher=fetch)
        self.assertEqual(result_["count"], 2)
        self.assertEqual(result_["pois"][0]["name"], "Padaria Teste")
        self.assertLess(result_["pois"][0]["distance_m"], result_["pois"][1]["distance_m"])

    def test_osm_reverse_label(self):
        payload = {"display_name": "Rua Teste, Rio de Janeiro, Brasil",
                   "address": {"road": "Rua Teste", "city": "Rio de Janeiro", "country": "Brasil"}}
        fetch = make_fetch({"nominatim.openstreetmap.org": lambda url: result(url, 200, payload)})
        result_ = mod.media_geoint_osm_reverse_label(-22.9068, -43.1729, fetcher=fetch)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["address"]["country"], "Brasil")

    def test_coordinate_precision_assess(self):
        result_ = mod.media_geoint_coordinate_precision_assess("-22.90680", "-43.17290")
        self.assertEqual(result_["latitude_decimals"], 5)
        self.assertAlmostEqual(result_["latitude_precision_m"], 1.113, places=2)
        self.assertIn("precisa", result_["assessment"])

    def test_coordinate_rounding_detect(self):
        result_ = mod.media_geoint_coordinate_rounding_detect(-22.9, -43.1)
        self.assertTrue(result_["rounded"])
        self.assertEqual(len(result_["flags"]), 2)
        clean = mod.media_geoint_coordinate_rounding_detect(-22.90683, -43.17294)
        self.assertFalse(clean["rounded"])

    def test_distance_between_points(self):
        result_ = mod.media_geoint_distance_between_points(-22.9068, -43.1729, -22.9068, -43.1729)
        self.assertEqual(result_["distance_m"], 0.0)
        other = mod.media_geoint_distance_between_points(0.0, 0.0, 0.0, 1.0)
        self.assertAlmostEqual(other["distance_km"], 111.195, places=2)

    def test_travel_time_estimate(self):
        payload = {"routes": [{"distance": 1500.0, "duration": 300.0}]}
        fetch = make_fetch({"router.project-osrm.org": lambda url: result(url, 200, payload)})
        result_ = mod.media_geoint_travel_time_estimate(
            -22.9068, -43.1729, -22.9100, -43.1800, fetcher=fetch)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["distance_m"], 1500.0)
        self.assertEqual(result_["duration_minutes"], 5.0)

    def test_travel_time_estimate_bad_profile(self):
        with self.assertRaises(ValidationError):
            mod.media_geoint_travel_time_estimate(-22.9, -43.1, -22.9, -43.2, profile="voo")

    def test_elevation_lookup(self):
        fetch = make_fetch({"api.open-meteo.com": lambda url: result(url, 200, {"elevation": [42.0]})})
        result_ = mod.media_geoint_elevation_lookup(-22.9068, -43.1729, fetcher=fetch)
        self.assertEqual(result_["elevation_m"], 42.0)

    def test_timezone_from_coords(self):
        result_ = mod.media_geoint_timezone_from_coords(-22.9068, -43.1729)
        self.assertEqual(result_["utc_offset_hours"], -3)
        self.assertEqual(result_["timezone_label"], "UTC-03:00")
        self.assertTrue(result_["estimated"])

    def test_country_from_coords(self):
        result_ = mod.media_geoint_country_from_coords(-22.9068, -43.1729)
        self.assertTrue(result_["matched"])
        self.assertEqual(result_["country_code"], "BR")
        ocean = mod.media_geoint_country_from_coords(0.0, -150.0)
        self.assertFalse(ocean["matched"])

    def test_bounding_box_from_points(self):
        result_ = mod.media_geoint_bounding_box_from_points(POINTS)
        self.assertEqual(result_["point_count"], 3)
        self.assertAlmostEqual(result_["min_latitude"], -22.91)
        self.assertGreater(result_["width_km"], 0)

    def test_cluster_points(self):
        points = POINTS + [{"latitude": 40.0, "longitude": -74.0}]
        result_ = mod.media_geoint_cluster_points(points, max_distance_km=5.0)
        self.assertEqual(result_["cluster_count"], 2)

    def test_heatmap_grid_counts(self):
        result_ = mod.media_geoint_heatmap_grid_counts(POINTS, cell_degrees=0.01)
        self.assertEqual(result_["point_count"], 3)
        self.assertGreaterEqual(result_["cell_count"], 1)
        self.assertEqual(result_["cells"][0]["count"], max(cell["count"] for cell in result_["cells"]))

    def test_outlier_point_detect(self):
        points = [
            {"latitude": -22.9068, "longitude": -43.1729},
            {"latitude": -22.9069, "longitude": -43.1730},
            {"latitude": -22.9070, "longitude": -43.1731},
            {"latitude": -22.9071, "longitude": -43.1732},
            {"latitude": 40.0, "longitude": -74.0},
        ]
        result_ = mod.media_geoint_outlier_point_detect(points)
        self.assertEqual(result_["outlier_count"], 1)
        self.assertAlmostEqual(result_["outliers"][0]["latitude"], 40.0)

    def test_outlier_point_detect_too_few(self):
        with self.assertRaises(ValidationError):
            mod.media_geoint_outlier_point_detect(POINTS[:2])

    def test_route_reconstruct(self):
        shuffled = [POINTS[2], POINTS[0], POINTS[1]]
        result_ = mod.media_geoint_route_reconstruct(shuffled)
        self.assertEqual(result_["ordered_points"][0]["source"], "foto1")
        self.assertEqual(result_["ordered_points"][2]["source"], "foto3")
        self.assertEqual(len(result_["legs"]), 2)
        self.assertGreater(result_["total_distance_km"], 0)

    def test_route_reconstruct_implausible(self):
        points = [
            {"latitude": -22.9068, "longitude": -43.1729, "timestamp": "2026-05-10T14:30:00Z"},
            {"latitude": 40.0, "longitude": -74.0, "timestamp": "2026-05-10T14:31:00Z"},
        ]
        result_ = mod.media_geoint_route_reconstruct(points)
        self.assertTrue(result_["legs"][0]["implausible"])

    def test_satellite_tile_url(self):
        urls = mod.media_satellite_tile_url(-22.9068, -43.1729, 17)
        self.assertIn("arcgisonline.com", urls["esri_world_imagery"])
        self.assertIn("tile.openstreetmap.org/17/", urls["openstreetmap"])
        with self.assertRaises(ValidationError):
            mod.media_satellite_tile_url(-22.9, -43.1, 25)


class TestEmbeddedTextXmpIptc(unittest.TestCase):
    def test_embedded_text_extract(self):
        png = build_png(texts={"Software": "Teste 1.0", "Comment": "olá"})
        result_ = mod.media_image_embedded_text_extract(png)
        self.assertEqual(result_["texts"]["Software"], "Teste 1.0")
        self.assertEqual(result_["count"], 2)

    def test_embedded_text_extract_not_png(self):
        with self.assertRaises(ValidationError):
            mod.media_image_embedded_text_extract(build_exif_jpeg())

    def test_xmp_parse_png(self):
        png = build_png(xmp=XMP_SAMPLE)
        result_ = mod.media_image_xmp_parse(png)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["title"], "Foto Teste")
        self.assertEqual(result_["creator"], "Fotógrafo Teste")
        self.assertEqual(result_["rights"], "© 2026 Fotógrafo Teste")
        self.assertEqual(result_["creator_tool"], "Adobe Lightroom 13.0")

    def test_xmp_parse_missing(self):
        self.assertFalse(mod.media_image_xmp_parse(build_png())["found"])

    def test_iptc_parse(self):
        iptc_block = b""
        for dataset, value in ((5, b"Manchete Teste"), (105, b"Legenda da foto"),
                               (80, b"Fotografo Teste"), (116, b"Copyright Teste"),
                               (25, b"praia"), (25, b"rio")):
            iptc_block += b"\x1c\x02" + bytes([dataset]) + struct.pack(">H", len(value)) + value
        resource = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + struct.pack(">I", len(iptc_block)) + iptc_block
        segment = b"Photoshop 3.0\x00" + resource
        app13 = b"\xff\xed" + struct.pack(">H", len(segment) + 2) + segment
        jpeg = b"\xff\xd8" + app13 + b"\xff\xd9"
        result_ = mod.media_image_iptc_parse(jpeg)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["headline"], "Manchete Teste")
        self.assertEqual(result_["caption"], "Legenda da foto")
        self.assertEqual(result_["copyright"], "Copyright Teste")
        self.assertEqual(result_["keywords"], ["praia", "rio"])

    def test_iptc_parse_missing(self):
        self.assertFalse(mod.media_image_iptc_parse(build_exif_jpeg())["found"])

    def test_copyright_field_extract(self):
        result_ = mod.media_image_copyright_field_extract(build_exif_jpeg())
        self.assertTrue(result_["found"])
        self.assertEqual(result_["sources"]["exif"], "© 2026 Fotógrafo Teste")
        self.assertEqual(result_["copyright"], "© 2026 Fotógrafo Teste")

    def test_copyright_field_extract_png_xmp(self):
        png = build_png(xmp=XMP_SAMPLE)
        result_ = mod.media_image_copyright_field_extract(png)
        self.assertTrue(result_["found"])
        self.assertEqual(result_["sources"]["xmp"], "© 2026 Fotógrafo Teste")


class TestTimelineMerge(unittest.TestCase):
    def test_timeline_merge(self):
        entries = [
            {"timestamp": "2026-05-10T15:00:00Z", "source": "foto3", "kind": "photo"},
            {"timestamp": "2026-05-10T14:30:00Z", "source": "foto1", "kind": "photo"},
            {"timestamp": "2026-05-10T14:30:00Z", "source": "foto1", "kind": "photo"},
            {"timestamp": "2026-05-10T14:35:00Z", "source": "foto2", "kind": "photo"},
        ]
        result_ = mod.media_media_timeline_merge(entries)
        self.assertEqual(result_["event_count"], 3)
        self.assertEqual(result_["duplicates_removed"], 1)
        self.assertEqual(result_["timeline"][0]["source"], "foto1")
        self.assertEqual(result_["timeline"][1]["gap_from_previous_s"], 300.0)
        self.assertEqual(result_["start"], "2026-05-10T14:30:00+00:00")

    def test_timeline_merge_empty(self):
        with self.assertRaises(ValidationError):
            mod.media_media_timeline_merge([])

    def test_timeline_merge_untimed_last(self):
        entries = [
            {"source": "sem-data", "kind": "note"},
            {"timestamp": "2026-05-10T14:30:00Z", "source": "foto1", "kind": "photo"},
        ]
        result_ = mod.media_media_timeline_merge(entries)
        self.assertEqual(result_["timeline"][-1]["source"], "sem-data")


if __name__ == "__main__":
    unittest.main()
