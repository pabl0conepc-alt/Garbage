"""Minimal, read-only image structure inspection using the standard library.

Only structural facts are reported: detected container format and pixel
dimensions. No facial recognition, geolocation or authenticity claim is made.
This module is pure Python; there is no native image engine to fall back to.

Input over ``MAX_INPUT_BYTES`` and structurally implausible dimensions are
rejected. A truncated or corrupt header returns ``None`` instead of inventing
facts or raising; see ``docs/MEDIA_HASHES.md`` for the whole limits table.
"""

from __future__ import annotations

import hashlib
import zlib

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_JPEG_SEGMENTS = 4096
MAX_DIMENSION = 100_000


def _uint(data: bytes, start: int, length: int, byteorder: str) -> int:
    if start < 0 or start + length > len(data):
        raise ValueError("truncated image structure")
    return int.from_bytes(data[start : start + length], byteorder)


def _fact(fmt: str, media_type: str, width: int, height: int) -> dict[str, object] | None:
    """Only report dimensions within a plausible structural bound."""
    if not (0 < width <= MAX_DIMENSION and 0 < height <= MAX_DIMENSION):
        return None
    return {"format": fmt, "media_type": media_type, "width": width, "height": height}


def _png(data: bytes) -> dict[str, object] | None:
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 33:
        return None
    # A complete IHDR (length 13 + type + 13 bytes + CRC) is required; the
    # checksum catches headers damaged in transit or invented by a fuzzer.
    if data[8:12] != b"\x00\x00\x00\r" or data[12:16] != b"IHDR":
        return None
    if (zlib.crc32(data[12:29]) & 0xFFFFFFFF) != _uint(data, 29, 4, "big"):
        return None
    return _fact("PNG", "image/png", _uint(data, 16, 4, "big"), _uint(data, 20, 4, "big"))


def _gif(data: bytes) -> dict[str, object] | None:
    if not (data.startswith(b"GIF87a") or data.startswith(b"GIF89a")):
        return None
    if len(data) < 10:
        return None
    return _fact("GIF", "image/gif", _uint(data, 6, 2, "little"), _uint(data, 8, 2, "little"))


def _bmp(data: bytes) -> dict[str, object] | None:
    if not data.startswith(b"BM") or len(data) < 26:
        return None
    header_size = _uint(data, 14, 4, "little")
    if header_size == 12:
        width, height = _uint(data, 18, 2, "little"), _uint(data, 20, 2, "little")
    elif header_size in (0, 40, 56, 108, 124):
        # 0 means "unspecified": old/hand-built BMPs still carry 32-bit
        # signed widths at 18 and 22. Unknown non-zero sizes are rejected.
        width, height = _uint(data, 18, 4, "little"), _uint(data, 22, 4, "little")
        # Signed dimensions: a negative height indicates a top-down bitmap.
        if width > 0x7FFFFFFF:
            width -= 0x100000000
        if height > 0x7FFFFFFF:
            height -= 0x100000000
        width, height = abs(width), abs(height)
    else:
        return None
    return _fact("BMP", "image/bmp", width, height)


def _jpeg(data: bytes) -> dict[str, object] | None:
    if not data.startswith(b"\xff\xd8"):
        return None
    offset = 2
    for _ in range(MAX_JPEG_SEGMENTS):
        if offset + 4 > len(data):
            return None
        if data[offset] != 0xFF:
            offset += 1
            continue
        marker = data[offset + 1]
        if marker == 0xFF:  # fill byte in front of the real marker
            offset += 1
            continue
        if marker in {0xD8, 0xD9} or 0xD0 <= marker <= 0xD7:
            offset += 2
            continue
        if marker == 0xDA:
            return None  # entropy data follows: no more headers to inspect
        segment_length = _uint(data, offset + 2, 2, "big")
        if segment_length < 2 or offset + 2 + segment_length > len(data):
            return None
        if marker in {
            0xC0,
            0xC1,
            0xC2,
            0xC3,
            0xC5,
            0xC6,
            0xC7,
            0xC9,
            0xCA,
            0xCB,
            0xCD,
            0xCE,
            0xCF,
        }:
            if segment_length < 8 or offset + 9 > len(data):
                return None
            height = _uint(data, offset + 5, 2, "big")
            width = _uint(data, offset + 7, 2, "big")
            return _fact("JPEG", "image/jpeg", width, height)
        offset += 2 + segment_length
    return None


def _webp(data: bytes) -> dict[str, object] | None:
    if len(data) < 30 or not data.startswith(b"RIFF") or data[8:12] != b"WEBP":
        return None
    chunk = data[12:16]
    if chunk == b"VP8X":
        return _fact("WebP", "image/webp", _uint(data, 24, 3, "little") + 1, _uint(data, 27, 3, "little") + 1)
    if chunk == b"VP8L" and len(data) >= 25:
        bits = _uint(data, 21, 4, "little")
        return _fact("WebP", "image/webp", (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
    if chunk == b"VP8 " and len(data) >= 30:
        return _fact("WebP", "image/webp", _uint(data, 26, 2, "little") & 0x3FFF, _uint(data, 28, 2, "little") & 0x3FFF)
    return None


def inspect_image(data: bytes) -> dict[str, object] | None:
    """Return structural image facts, or None when the bytes are not a
    recognizably intact, supported image within ``MAX_INPUT_BYTES``."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return None
    if len(data) > MAX_INPUT_BYTES:
        return None
    payload = bytes(data)
    for detector in (_png, _gif, _jpeg, _bmp, _webp):
        try:
            result = detector(payload)
        except (ValueError, IndexError):
            result = None  # corrupt structure: next detector / no result
        if result is not None:
            return result
    return None


def sha256_hex(data: bytes) -> str:
    """SHA-256 of exactly the bytes supplied (no cap; callers bound input)."""
    return hashlib.sha256(data).hexdigest()
