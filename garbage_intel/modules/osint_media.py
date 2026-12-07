"""Imagens, vídeo e geoint (OSINT passivo, grupo G10).

Decodificação e análise de formatos de imagem e vídeo (PNG, JPEG, WebP,
GIF, MP4), hashes perceptuais, busca reversa de imagem (só monta as URLs,
sem buscar nada) e ferramentas de geoint: geohash, Open Location Code
(Plus Code), conversão DMS e posição do Sol para análise de sombras.

Tudo aqui é offline, exceto a montagem de URLs públicas de busca reversa
e de tiles do OpenStreetMap — nenhuma requisição é feita por este módulo.
Só biblioteca padrão.

Limitação LGPD: este módulo só analisa ficheiros e coordenadas fornecidos
pelo operador e dados de fontes públicas. Coordenadas, imagens e metadados
podem identificar pessoas: só devem ser usados sobre material público ou
com base legal, nunca para doxxing, vigilância de pessoas identificáveis
ou para burlar autenticação. Nada aqui recolhe dados restritos.
"""

from __future__ import annotations

import math
import re
import struct
import zlib
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "png_decode_pixels",
    "image_average_hash",
    "image_difference_hash",
    "hamming_distance",
    "jpeg_markers",
    "png_chunks",
    "webp_parse",
    "gif_metadata",
    "reverse_image_urls",
    "mp4_boxes",
    "geohash_encode",
    "geohash_decode",
    "dms_to_decimal",
    "plus_code_encode",
    "solar_azimuth",
    "osm_tile_url",
]

_MAX_DIMENSION = 16384
_MAX_PIXELS = 100_000_000

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_GEOHASH_ALPHABET = "0123456789bcdefghjkmnpqrstuvwxyz"
_PLUS_CODE_ALPHABET = "23456789CFGHJMPQRVWX"
_JPEG_MARKER_NAMES = {
    0xD8: "SOI",
    0xD9: "EOI",
    0xDA: "SOS",
    0xDB: "DQT",
    0xC0: "SOF0",
    0xC1: "SOF1",
    0xC2: "SOF2",
    0xC3: "SOF3",
    0xC4: "DHT",
    0xC5: "SOF5",
    0xC6: "SOF6",
    0xC7: "SOF7",
    0xC8: "JPG",
    0xC9: "SOF9",
    0xCA: "SOF10",
    0xCB: "SOF11",
    0xCC: "DAC",
    0xCD: "SOF13",
    0xCE: "SOF14",
    0xCF: "SOF15",
    0xDD: "DRI",
    0xE0: "APP0",
    0xE1: "APP1",
    0xE2: "APP2",
    0xE3: "APP3",
    0xE4: "APP4",
    0xE5: "APP5",
    0xE6: "APP6",
    0xE7: "APP7",
    0xE8: "APP8",
    0xE9: "APP9",
    0xEA: "APP10",
    0xEB: "APP11",
    0xEC: "APP12",
    0xED: "APP13",
    0xEE: "APP14",
    0xEF: "APP15",
    0xFE: "COM",
}


def _require_bytes(data: Any, name: str = "data") -> bytes:
    """Valida que ``data`` é ``bytes`` não vazio."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError(f"{name} tem de ser bytes")
    data = bytes(data)
    if not data:
        raise ValidationError(f"{name} está vazio")
    return data


def _require_lat_lon(lat: Any, lon: Any) -> tuple[float, float]:
    """Valida latitude/longitude e devolve-as como floats."""
    try:
        lat_f, lon_f = float(lat), float(lon)
    except (TypeError, ValueError) as exc:
        raise ValidationError("latitude e longitude têm de ser números") from exc
    if not (math.isfinite(lat_f) and math.isfinite(lon_f)):
        raise ValidationError("latitude e longitude têm de ser finitas")
    if not -90.0 <= lat_f <= 90.0:
        raise ValidationError("latitude fora do intervalo [-90, 90]")
    if not -180.0 <= lon_f <= 180.0:
        raise ValidationError("longitude fora do intervalo [-180, 180]")
    return lat_f, lon_f


# ---------------------------------------------------------------------------
# PNG


def png_chunks(data: bytes) -> list[dict[str, Any]]:
    """Lista os chunks de um PNG (``IHDR``, ``tEXt``, ``iTXt``, ``eXIf``...).

    Cada item tem ``type`` (str), ``data`` (bytes), ``offset`` e ``length``.
    """
    data = _require_bytes(data)
    if data[:8] != _PNG_SIGNATURE:
        raise ValidationError("não é um PNG (assinatura inválida)")
    chunks: list[dict[str, Any]] = []
    pos = 8
    while pos < len(data):
        if pos + 8 > len(data):
            raise ValidationError("PNG truncado no cabeçalho de um chunk")
        length = struct.unpack_from(">I", data, pos)[0]
        chunk_type = data[pos + 4 : pos + 8].decode("latin-1")
        start = pos + 8
        end = start + length
        if end + 4 > len(data):
            raise ValidationError(f"PNG truncado no chunk {chunk_type}")
        chunks.append(
            {"type": chunk_type, "data": data[start:end], "offset": pos, "length": length}
        )
        pos = end + 4
        if chunk_type == "IEND":
            break
    if not any(chunk["type"] == "IHDR" for chunk in chunks):
        raise ValidationError("PNG sem chunk IHDR")
    return chunks


def _paeth(left: int, up: int, up_left: int) -> int:
    """Preditor Paeth usado pelo filtro de PNG."""
    estimate = left + up - up_left
    dist_left = abs(estimate - left)
    dist_up = abs(estimate - up)
    dist_up_left = abs(estimate - up_left)
    if dist_left <= dist_up and dist_left <= dist_up_left:
        return left
    if dist_up <= dist_up_left:
        return up
    return up_left


def _unfilter_scanlines(raw: bytes, width: int, height: int, bpp: int, stride: int) -> list[bytes]:
    """Desfaz os filtros de cada scanline de um PNG."""
    rows: list[bytes] = []
    previous = bytearray(stride)
    pos = 0
    for _ in range(height):
        if pos >= len(raw):
            raise ValidationError("dados IDAT truncados")
        filter_type = raw[pos]
        pos += 1
        line = bytearray(raw[pos : pos + stride])
        pos += stride
        if len(line) != stride:
            raise ValidationError("dados IDAT truncados")
        if filter_type == 0:  # None
            pass
        elif filter_type == 1:  # Sub
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(stride):
                line[i] = (line[i] + previous[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + previous[i]) // 2)) & 0xFF
        elif filter_type == 4:  # Paeth
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                up = previous[i]
                up_left = previous[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + _paeth(left, up, up_left)) & 0xFF
        else:
            raise ValidationError(f"tipo de filtro PNG desconhecido: {filter_type}")
        rows.append(bytes(line))
        previous = line
    return rows


def _unpack_samples(row: bytes, width: int, channels: int, bit_depth: int) -> list[tuple[int, ...]]:
    """Desempacota as amostras de uma scanline já sem filtro."""
    pixels: list[tuple[int, ...]] = []
    if bit_depth == 8:
        values = list(row)
    elif bit_depth == 16:
        if len(row) < width * channels * 2:
            raise ValidationError("scanline PNG mais curta que o esperado")
        values = [row[i] for i in range(0, width * channels * 2, 2)]  # byte alto
    elif bit_depth in (1, 2, 4):
        bits = bit_depth
        mask = (1 << bits) - 1
        values = []
        total = width * channels
        for index in range(total):
            bit_pos = index * bits
            byte = row[bit_pos // 8]
            shift = 8 - bits - (bit_pos % 8)
            raw_value = (byte >> shift) & mask
            # Escala o valor para 0-255 (ex.: 1 bit -> 0/255).
            values.append(raw_value * 255 // mask if mask else 0)
    else:
        raise ValidationError(f"bit depth PNG não suportado: {bit_depth}")
    for index in range(width):
        start = index * channels
        pixels.append(tuple(values[start : start + channels]))
    return pixels


def png_decode_pixels(data: bytes) -> dict[str, Any]:
    """Decodifica os pixels de um PNG com ``zlib`` (só stdlib).

    Suporta filtros None/Sub/Up/Average/Paeth e colour types 0 (cinzento),
    2 (RGB), 3 (paleta), 4 (cinzento+alfa) e 6 (RGBA). PNG entrelaçado
    (Adam7) não é suportado. Devolve ``{width, height, colour_type,
    bit_depth, pixels}`` em que ``pixels`` é uma lista de linhas, cada
    pixel um tuplo de 1 a 4 valores 0-255.
    """
    data = _require_bytes(data)
    chunks = png_chunks(data)
    ihdr = next(chunk["data"] for chunk in chunks if chunk["type"] == "IHDR")
    if len(ihdr) != 13:
        raise ValidationError("IHDR com tamanho inválido")
    width, height, bit_depth, colour_type, _comp, _filt, interlace = struct.unpack(
        ">IIBBBBB", ihdr
    )
    if interlace != 0:
        raise ValidationError("PNG entrelaçado (Adam7) não suportado")
    if colour_type not in _PNG_CHANNELS:
        raise ValidationError(f"colour type PNG não suportado: {colour_type}")
    if bit_depth not in (1, 2, 4, 8, 16):
        raise ValidationError(f"bit depth PNG não suportado: {bit_depth}")
    if colour_type in (2, 4, 6) and bit_depth not in (8, 16):
        raise ValidationError("colour type RGB/RGBA exige bit depth 8 ou 16")
    if not (1 <= width <= _MAX_DIMENSION and 1 <= height <= _MAX_DIMENSION):
        raise ValidationError("dimensões PNG fora do intervalo suportado")
    if width * height > _MAX_PIXELS:
        raise ValidationError("imagem PNG demasiado grande")
    channels = _PNG_CHANNELS[colour_type]
    idat = b"".join(chunk["data"] for chunk in chunks if chunk["type"] == "IDAT")
    if not idat:
        raise ValidationError("PNG sem dados IDAT")
    try:
        raw = zlib.decompress(idat)
    except zlib.error as exc:
        raise ValidationError("dados IDAT inválidos (zlib)") from exc
    bits_per_pixel = channels * bit_depth
    stride = (width * bits_per_pixel + 7) // 8
    if len(raw) < height * (stride + 1):
        raise ValidationError("dados IDAT truncados")
    bpp = max(1, (bits_per_pixel + 7) // 8)  # bytes por pixel p/ o filtro
    rows = _unfilter_scanlines(raw, width, height, bpp, stride)

    palette: list[tuple[int, int, int]] = []
    if colour_type == 3:
        plte = next((c["data"] for c in chunks if c["type"] == "PLTE"), None)
        if plte is None or len(plte) % 3:
            raise ValidationError("PNG de paleta sem chunk PLTE válido")
        palette = [
            (plte[i], plte[i + 1], plte[i + 2]) for i in range(0, len(plte), 3)
        ]
        trns = next((c["data"] for c in chunks if c["type"] == "tRNS"), b"")
        alphas = list(trns)
    else:
        alphas = []

    pixels: list[list[tuple[int, ...]]] = []
    for row in rows:
        unpacked = _unpack_samples(row, width, channels, bit_depth)
        line: list[tuple[int, ...]] = []
        for pixel in unpacked:
            if colour_type == 3:
                index = pixel[0]
                if index >= len(palette):
                    raise ValidationError("índice de paleta PNG fora do intervalo")
                rgb = palette[index]
                alpha = alphas[index] if index < len(alphas) else 255
                line.append((*rgb, alpha) if alphas else rgb)
            else:
                line.append(pixel)
        pixels.append(line)
    return {
        "width": width,
        "height": height,
        "colour_type": colour_type,
        "bit_depth": bit_depth,
        "pixels": pixels,
    }


# ---------------------------------------------------------------------------
# Hashes perceptuais


def _pixels_gray_grid(image: dict[str, Any], target_w: int, target_h: int) -> list[list[float]]:
    """Reduz os pixels da imagem para uma grelha cinzenta ``target_w`` x ``target_h``."""
    if not isinstance(image, dict) or "pixels" not in image:
        raise ValidationError("imagem tem de ser o dict devolvido por png_decode_pixels")
    pixels = image["pixels"]
    height = len(pixels)
    if height == 0:
        raise ValidationError("imagem sem pixels")
    width = len(pixels[0])
    if width == 0 or any(len(row) != width for row in pixels):
        raise ValidationError("imagem com linhas de tamanho inconsistente")

    def gray(pixel: Any) -> float:
        if isinstance(pixel, (int, float)):
            return float(pixel)
        values = tuple(pixel)
        if len(values) == 1:
            return float(values[0])
        if len(values) == 2:
            return float(values[0])
        if len(values) >= 3:
            return 0.299 * values[0] + 0.587 * values[1] + 0.114 * values[2]
        raise ValidationError("pixel com formato inválido")

    grid: list[list[float]] = []
    for ty in range(target_h):
        y0 = ty * height // target_h
        y1 = max(y0 + 1, (ty + 1) * height // target_h)
        row: list[float] = []
        for tx in range(target_w):
            x0 = tx * width // target_w
            x1 = max(x0 + 1, (tx + 1) * width // target_w)
            total = 0.0
            count = 0
            for y in range(y0, y1):
                for x in range(x0, x1):
                    total += gray(pixels[y][x])
                    count += 1
            row.append(total / count)
        grid.append(row)
    return grid


def _bits_to_hex(bits: list[int]) -> str:
    """Empacota 64 bits (MSB primeiro) numa string hexadecimal de 16 chars."""
    if len(bits) != 64:
        raise ValidationError("hash perceptual tem de ter 64 bits")
    value = 0
    for bit in bits:
        value = (value << 1) | (1 if bit else 0)
    return f"{value:016x}"


def image_average_hash(image: dict[str, Any]) -> str:
    """Hash perceptual médio (aHash): reduz para 8x8 cinzento e compara com a média.

    Devolve 16 caracteres hexadecimais (64 bits). Imagens parecidas dão
    hashes com poucos bits diferentes (ver ``hamming_distance``).
    """
    grid = _pixels_gray_grid(image, 8, 8)
    flat = [value for row in grid for value in row]
    mean = sum(flat) / len(flat)
    return _bits_to_hex([1 if value >= mean else 0 for value in flat])


def image_difference_hash(image: dict[str, Any]) -> str:
    """Hash perceptual por diferença (dHash): reduz para 9x8 e compara pixels vizinhos.

    Devolve 16 caracteres hexadecimais (64 bits). É mais robusto que o
    aHash a mudanças de brilho.
    """
    grid = _pixels_gray_grid(image, 9, 8)
    bits = [1 if row[x] > row[x + 1] else 0 for row in grid for x in range(8)]
    return _bits_to_hex(bits)


def hamming_distance(hash1: str, hash2: str) -> int:
    """Distância de Hamming entre dois hashes hexadecimais do mesmo tamanho."""
    if not isinstance(hash1, str) or not isinstance(hash2, str):
        raise ValidationError("hashes têm de ser strings hexadecimais")
    if len(hash1) != len(hash2) or not hash1 or not hash2:
        raise ValidationError("hashes têm de ter o mesmo comprimento")
    try:
        value1 = int(hash1, 16)
        value2 = int(hash2, 16)
    except ValueError as exc:
        raise ValidationError("hashes têm de ser hexadecimais") from exc
    return bin(value1 ^ value2).count("1")


# ---------------------------------------------------------------------------
# JPEG / WebP / GIF


def jpeg_markers(data: bytes) -> list[dict[str, Any]]:
    """Parse de marcadores JPEG (SOI, SOF, APPn/EXIF, SOS, EOI...).

    Cada item tem ``marker`` (int, ex. ``0xE1``), ``name``, ``offset`` e
    ``length`` (tamanho do segmento incluindo os 2 bytes de comprimento;
    0 para marcadores sem segmento, como SOI/EOI).
    """
    data = _require_bytes(data)
    if len(data) < 2 or data[:2] != b"\xff\xd8":
        raise ValidationError("não é um JPEG (falta o SOI 0xFFD8)")
    markers: list[dict[str, Any]] = [{"marker": 0xD8, "name": "SOI", "offset": 0, "length": 0}]
    pos = 2
    while pos < len(data):
        if data[pos] != 0xFF:
            raise ValidationError(f"marcador JPEG esperado no offset {pos}")
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            raise ValidationError("JPEG truncado")
        marker = data[pos]
        offset = pos - 1
        pos += 1
        if marker == 0x00:  # byte 0xFF escapado dentro de dados; não é marcador
            continue
        name = _JPEG_MARKER_NAMES.get(marker, f"0x{marker:02X}")
        if marker == 0xD9:  # EOI
            markers.append({"marker": marker, "name": name, "offset": offset, "length": 0})
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # standalone
            markers.append({"marker": marker, "name": name, "offset": offset, "length": 0})
            continue
        if pos + 2 > len(data):
            raise ValidationError("JPEG truncado no comprimento do segmento")
        length = struct.unpack_from(">H", data, pos)[0]
        if length < 2 or pos + length > len(data):
            raise ValidationError(f"segmento JPEG {name} com comprimento inválido")
        markers.append({"marker": marker, "name": name, "offset": offset, "length": length})
        if marker == 0xDA:  # SOS: os dados comprimidos seguem-se até ao próximo marcador
            scan = pos + length
            found = False
            while scan + 1 < len(data):
                if data[scan] == 0xFF and data[scan + 1] not in (0x00,) and not (
                    0xD0 <= data[scan + 1] <= 0xD7
                ):
                    pos = scan
                    found = True
                    break
                scan += 1
            if not found:
                break
            continue
        pos += length
    return markers


def webp_parse(data: bytes) -> dict[str, Any]:
    """Parse RIFF/WebP: dimensões, formato (VP8/VP8L/VP8X) e presença de EXIF.

    Devolve ``{width, height, format, has_exif, has_alpha, has_xmp}``.
    """
    data = _require_bytes(data)
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValidationError("não é um WebP (falta RIFF/WEBP)")
    width: int | None = None
    height: int | None = None
    fmt: str | None = None
    has_exif = False
    has_alpha = False
    has_xmp = False
    pos = 12
    while pos + 8 <= len(data):
        chunk_type = data[pos : pos + 4].decode("latin-1")
        size = struct.unpack_from("<I", data, pos + 4)[0]
        body = data[pos + 8 : pos + 8 + size]
        if len(body) < size:
            raise ValidationError(f"chunk WebP {chunk_type} truncado")
        if chunk_type == "VP8X":
            if len(body) < 10:
                raise ValidationError("chunk VP8X truncado")
            flags = body[0]
            has_alpha = bool(flags & 0x10)
            width = int.from_bytes(body[4:7], "little") + 1
            height = int.from_bytes(body[7:10], "little") + 1
            fmt = "extended"
        elif chunk_type == "VP8L":
            if len(body) < 5 or body[0] != 0x2F:
                raise ValidationError("chunk VP8L inválido")
            packed = struct.unpack_from("<I", body, 1)[0]
            width = (packed & 0x3FFF) + 1
            height = ((packed >> 14) & 0x3FFF) + 1
            if fmt is None:  # num WebP estendido o VP8X manda no formato
                fmt = "lossless"
        elif chunk_type == "VP8 ":
            if len(body) < 10 or body[3:6] != b"\x9d\x01\x2a":
                raise ValidationError("chunk VP8 inválido")
            width = struct.unpack_from("<H", body, 6)[0] & 0x3FFF
            height = struct.unpack_from("<H", body, 8)[0] & 0x3FFF
            if fmt is None:
                fmt = "lossy"
        elif chunk_type == "EXIF":
            has_exif = True
        elif chunk_type == "XMP ":
            has_xmp = True
        elif chunk_type == "ALPH":
            has_alpha = True
        pos += 8 + size + (size % 2)
    if width is None or height is None:
        raise ValidationError("WebP sem chunk de imagem (VP8/VP8L/VP8X)")
    return {
        "width": width,
        "height": height,
        "format": fmt,
        "has_exif": has_exif,
        "has_alpha": has_alpha,
        "has_xmp": has_xmp,
    }


def _gif_sub_blocks(data: bytes, pos: int) -> tuple[bytes, int]:
    """Lê os sub-blocos de uma extensão GIF até ao terminador 0x00."""
    out = bytearray()
    while pos < len(data):
        size = data[pos]
        pos += 1
        if size == 0:
            return bytes(out), pos
        if pos + size > len(data):
            raise ValidationError("GIF truncado num sub-bloco")
        out += data[pos : pos + size]
        pos += size
    raise ValidationError("GIF truncado (falta o terminador de sub-bloco)")


def gif_metadata(data: bytes) -> dict[str, Any]:
    """Cabeçalho GIF + comentários e contagem de frames.

    Devolve ``{width, height, version, comments, frames}``.
    """
    data = _require_bytes(data)
    if len(data) < 13 or data[:3] != b"GIF" or data[3:6] not in (b"87a", b"89a"):
        raise ValidationError("não é um GIF (cabeçalho inválido)")
    version = data[3:6].decode("ascii")
    width, height, packed = struct.unpack_from("<HHB", data, 6)
    pos = 13
    if packed & 0x80:  # tabela de cores global
        pos += 3 * (2 ** ((packed & 0x07) + 1))
    comments: list[str] = []
    frames = 0
    while pos < len(data):
        block = data[pos]
        pos += 1
        if block == 0x3B:  # trailer
            break
        if block == 0x21:  # extensão
            if pos >= len(data):
                raise ValidationError("GIF truncado numa extensão")
            label = data[pos]
            pos += 1
            if label == 0xFE:  # comentário
                content, pos = _gif_sub_blocks(data, pos)
                comments.append(content.decode("utf-8", errors="replace"))
            elif label == 0xF9:  # controlo gráfico
                if pos >= len(data):
                    raise ValidationError("GIF truncado")
                size = data[pos]
                pos += 1 + size + 1
            else:  # aplicação, texto simples, etc.: saltar sub-blocos
                _, pos = _gif_sub_blocks(data, pos)
        elif block == 0x2C:  # descritor de imagem (frame)
            frames += 1
            if pos + 9 > len(data):
                raise ValidationError("GIF truncado num descritor de imagem")
            local_packed = data[pos + 8]
            pos += 9
            if local_packed & 0x80:
                pos += 3 * (2 ** ((local_packed & 0x07) + 1))
            if pos >= len(data):
                raise ValidationError("GIF truncado nos dados de imagem")
            pos += 1  # tamanho mínimo do código LZW
            _, pos = _gif_sub_blocks(data, pos)
        else:
            raise ValidationError(f"bloco GIF desconhecido: 0x{block:02X}")
    return {
        "width": width,
        "height": height,
        "version": version,
        "comments": comments,
        "frames": frames,
    }


# ---------------------------------------------------------------------------
# Busca reversa (só monta URLs) e MP4


def reverse_image_urls(image_url: str) -> dict[str, str]:
    """URLs de busca reversa de imagem nos motores públicos.

    Só monta as URLs — não faz nenhuma requisição. Motores: Google Lens,
    TinEye, Yandex Imagens e Bing Visual Search.
    """
    if not isinstance(image_url, str) or not image_url.strip():
        raise ValidationError("image_url tem de ser uma URL não vazia")
    parsed = urlsplit(image_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValidationError("image_url tem de ser uma URL http(s) válida")
    encoded = quote(image_url.strip(), safe="")
    return {
        "google_lens": f"https://lens.google.com/uploadbyurl?url={encoded}",
        "tineye": f"https://tineye.com/search?url={encoded}",
        "yandex": f"https://yandex.com/images/search?rpt=imageview&url={encoded}",
        "bing_visual": f"https://www.bing.com/images/searchbyimage/upload?imgurl={encoded}&cbir=sbi",
    }


def _mp4_time(value: int) -> str | int:
    """Converte segundos desde 1904-01-01 (época MP4) para ISO 8601 UTC."""
    if value == 0:
        return 0
    try:
        moment = datetime(1904, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=value)
    except (OverflowError, ValueError):
        return value
    return moment.isoformat().replace("+00:00", "Z")


def _parse_mvhd(body: bytes) -> dict[str, Any]:
    """Campos de um box mvhd/mdhd (versão 0 ou 1)."""
    if len(body) < 4:
        return {}
    version = body[0]
    fields: dict[str, Any] = {"version": version}
    try:
        if version == 1:
            if len(body) < 32:
                return fields
            creation, modification, timescale, duration = struct.unpack_from(">QQIQ", body, 4)
        else:
            if len(body) < 20:
                return fields
            creation, modification, timescale, duration = struct.unpack_from(">IIII", body, 4)
    except struct.error:
        return fields
    fields.update(
        {
            "creation_time": _mp4_time(creation),
            "modification_time": _mp4_time(modification),
            "timescale": timescale,
            "duration": duration,
            "duration_seconds": (duration / timescale) if timescale else None,
        }
    )
    return fields


_CONTAINER_BOXES = {"moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "udta", "meta"}


def _parse_boxes(data: bytes, start: int, end: int, depth: int = 0) -> list[dict[str, Any]]:
    """Parse recursivo de boxes MP4 num intervalo de bytes."""
    boxes: list[dict[str, Any]] = []
    pos = start
    while pos + 8 <= end:
        size32, box_type_raw = struct.unpack_from(">I4s", data, pos)
        box_type = box_type_raw.decode("latin-1")
        header = 8
        if size32 == 1:  # largesize de 64 bits
            if pos + 16 > end:
                raise ValidationError(f"box MP4 {box_type} truncado")
            size = struct.unpack_from(">Q", data, pos + 8)[0]
            header = 16
        elif size32 == 0:  # até ao fim do ficheiro/pai
            size = end - pos
        else:
            size = size32
        if size < header or pos + size > end:
            raise ValidationError(f"box MP4 {box_type} com tamanho inválido")
        body_start = pos + header
        body_end = pos + size
        body = data[body_start:body_end]
        fields: dict[str, Any] = {}
        children: list[dict[str, Any]] = []
        if box_type in ("mvhd", "mdhd"):
            fields = _parse_mvhd(body)
        elif box_type == "ftyp":
            if len(body) >= 8:
                fields = {
                    "major_brand": body[0:4].decode("latin-1"),
                    "minor_version": struct.unpack_from(">I", body, 4)[0],
                    "compatible_brands": [
                        body[i : i + 4].decode("latin-1")
                        for i in range(8, len(body) - 3, 4)
                    ],
                }
        if box_type in _CONTAINER_BOXES and depth < 8:
            child_start = body_start + 4 if box_type == "meta" else body_start
            children = _parse_boxes(data, child_start, body_end, depth + 1)
        item: dict[str, Any] = {
            "type": box_type,
            "size": size,
            "offset": pos,
            "fields": fields,
        }
        if children:
            item["children"] = children
        boxes.append(item)
        pos += size
    if pos != end:
        raise ValidationError("bytes por ler no fim de um box MP4")
    return boxes


def mp4_boxes(data: bytes) -> list[dict[str, Any]]:
    """Parse dos boxes de topo de um MP4 (``ftyp``, ``moov``, ``mvhd``...).

    Cada item tem ``type``, ``size``, ``offset`` e ``fields``; boxes
    contentores trazem ``children``. ``mvhd``/``mdhd`` expõem
    ``creation_time``, ``timescale`` e ``duration``.
    """
    data = _require_bytes(data)
    if len(data) < 8:
        raise ValidationError("ficheiro demasiado pequeno para ser MP4")
    return _parse_boxes(data, 0, len(data))


# ---------------------------------------------------------------------------
# Geoint


def geohash_encode(lat: float, lon: float, precision: int = 12) -> str:
    """Codifica coordenadas em geohash (base32, bits lon/lat intercalados)."""
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if isinstance(precision, bool) or not isinstance(precision, int) or not 1 <= precision <= 12:
        raise ValidationError("precision tem de ser um inteiro entre 1 e 12")
    lat_range = [-90.0, 90.0]
    lon_range = [-180.0, 180.0]
    bits = 0
    bit_count = 0
    chars: list[str] = []
    even = True  # começa pela longitude
    while len(chars) < precision:
        if even:
            mid = (lon_range[0] + lon_range[1]) / 2
            if lon_f >= mid:
                bits = (bits << 1) | 1
                lon_range[0] = mid
            else:
                bits <<= 1
                lon_range[1] = mid
        else:
            mid = (lat_range[0] + lat_range[1]) / 2
            if lat_f >= mid:
                bits = (bits << 1) | 1
                lat_range[0] = mid
            else:
                bits <<= 1
                lat_range[1] = mid
        even = not even
        bit_count += 1
        if bit_count == 5:
            chars.append(_GEOHASH_ALPHABET[bits])
            bits = 0
            bit_count = 0
    return "".join(chars)


def geohash_decode(geohash: str) -> dict[str, float]:
    """Decodifica um geohash para o centro da caixa e o erro em cada eixo.

    Devolve ``{lat, lon, lat_err, lon_err}`` (com os alias ``latitude``,
    ``longitude``, ``lat_error`` e ``lon_error``).
    """
    if not isinstance(geohash, str) or not geohash:
        raise ValidationError("geohash tem de ser uma string não vazia")
    geohash = geohash.strip().lower()
    if any(char not in _GEOHASH_ALPHABET for char in geohash):
        raise ValidationError("geohash com caracteres inválidos")
    lat_range = [-90.0, 90.0]
    lon_range = [-180.0, 180.0]
    even = True
    for char in geohash:
        value = _GEOHASH_ALPHABET.index(char)
        for mask in (16, 8, 4, 2, 1):
            if even:
                mid = (lon_range[0] + lon_range[1]) / 2
                if value & mask:
                    lon_range[0] = mid
                else:
                    lon_range[1] = mid
            else:
                mid = (lat_range[0] + lat_range[1]) / 2
                if value & mask:
                    lat_range[0] = mid
                else:
                    lat_range[1] = mid
            even = not even
    lat = (lat_range[0] + lat_range[1]) / 2
    lon = (lon_range[0] + lon_range[1]) / 2
    lat_err = (lat_range[1] - lat_range[0]) / 2
    lon_err = (lon_range[1] - lon_range[0]) / 2
    return {
        "lat": lat,
        "lon": lon,
        "latitude": lat,
        "longitude": lon,
        "lat_err": lat_err,
        "lon_err": lon_err,
        "lat_error": lat_err,
        "lon_error": lon_err,
    }


_DMS_RE = re.compile(
    r"^\s*([+-]?\d+(?:\.\d+)?)\s*(?:°|deg)?\s*"
    r"(?:(\d+(?:\.\d+)?)\s*(?:['′]|min)?\s*)?"
    r"(?:(\d+(?:\.\d+)?)\s*(?:[\"″]|sec)?\s*)?"
    r"([NSEWnsew])?\s*$"
)


def dms_to_decimal(dms: str) -> float:
    """Converte graus-minutos-segundos para graus decimais.

    Aceita formatos como ``23° 32' 45" S``, ``23 32 45 S`` ou ``-23.5``.
    ``S``/``W`` dão valores negativos.
    """
    if not isinstance(dms, str) or not dms.strip():
        raise ValidationError("dms tem de ser uma string não vazia")
    match = _DMS_RE.match(dms)
    if not match:
        raise ValidationError(f"coordenada DMS inválida: {dms!r}")
    degrees_s, minutes_s, seconds_s, direction = match.groups()
    degrees = float(degrees_s)
    minutes = float(minutes_s) if minutes_s else 0.0
    seconds = float(seconds_s) if seconds_s else 0.0
    if not 0.0 <= minutes < 60.0:
        raise ValidationError("minutos DMS fora do intervalo [0, 60)")
    if not 0.0 <= seconds < 60.0:
        raise ValidationError("segundos DMS fora do intervalo [0, 60)")
    value = abs(degrees) + minutes / 60.0 + seconds / 3600.0
    if direction:
        value = -value if direction.upper() in ("S", "W") else value
    elif degrees < 0:
        value = -value
    return value


def plus_code_encode(lat: float, lon: float, code_length: int = 10) -> str:
    """Codifica coordenadas em Open Location Code (Plus Code).

    ``code_length`` 10 (padrão) usa só a secção de pares; 11-15 refinam
    com a grelha 4x5; comprimentos pares abaixo de 10 são completados
    com ``0``. O separador ``+`` fica sempre na posição 8.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if (
        isinstance(code_length, bool)
        or not isinstance(code_length, int)
        or not 2 <= code_length <= 15
        or (code_length < 10 and code_length % 2 == 1)
    ):
        raise ValidationError("code_length tem de ser 2, 4, 6, 8, 10 ou 11-15")
    if lat_f == 90.0:  # o polo norte fica fora do intervalo; aproxima-se
        # A referência recua a latitude pela resolução do último par, de
        # modo que o último dígito de latitude seja 0 (ex.: (90, 1)
        # com 4 dígitos dá "CFX30000+").
        pairs = max(1, min(code_length, 10) // 2)
        lat_f = 90.0 - 20.0 / (20 ** (pairs - 1))
    # Aritmética inteira (escala 1e7) para os dígitos dos pares não
    # sofrerem com erros de ponto flutuante (ex.: 0.5 // 0.05 = 9).
    scale = 10_000_000
    lat_remaining = int(round((lat_f + 90.0) * scale))
    lon_remaining = int(round((lon_f + 180.0) * scale)) % (360 * scale)
    pair_length = min(code_length, 10)
    digits: list[str] = []
    for pair in range(pair_length // 2):
        # Resoluções dos pares: 20, 1, 0.05, 0.0025, 0.000125 graus,
        # iguais para latitude e longitude.
        step = int(round(20.0 / (20 ** pair) * scale))
        lat_digit = min(19, lat_remaining // step)
        lon_digit = min(19, lon_remaining // step)
        digits.append(_PLUS_CODE_ALPHABET[lat_digit])
        digits.append(_PLUS_CODE_ALPHABET[lon_digit])
        lat_remaining -= lat_digit * step
        lon_remaining -= lon_digit * step
    if code_length > 10:
        # Grelha de refinamento: 4 colunas x 5 linhas por carácter.
        lat_step = 0.000125
        lon_step = 0.000125
        lat_rem = lat_remaining / scale
        lon_rem = lon_remaining / scale
        for _ in range(code_length - 10):
            row = min(4, int(lat_rem // (lat_step / 5) + 1e-9))
            col = min(3, int(lon_rem // (lon_step / 4) + 1e-9))
            digits.append(_PLUS_CODE_ALPHABET[row * 4 + col])
            lat_rem -= row * (lat_step / 5)
            lon_rem -= col * (lon_step / 4)
            lat_step /= 5
            lon_step /= 4
    code = "".join(digits)
    # O separador vai sempre após o 8.º carácter; códigos curtos são
    # completados com "0" até 8 caracteres antes dele.
    code = code.ljust(8, "0")
    return code[:8] + "+" + code[8:]


def solar_azimuth(lat: float, lon: float, when: datetime) -> dict[str, float]:
    """Azimute e elevação do Sol (algoritmo solar NOAA, matemática pura).

    ``when`` é um ``datetime``; se for naive, assume-se UTC. O azimute é
    medido em graus a partir do norte, no sentido dos ponteiros do relógio;
    a elevação é negativa quando o Sol está abaixo do horizonte. Útil para
    análise de sombras em fotos (cruzando com a hora dos metadados).
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if not isinstance(when, datetime):
        raise ValidationError("when tem de ser um datetime")
    moment = when if when.tzinfo is not None else when.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    julian_day = moment.timestamp() / 86400.0 + 2440587.5
    centuries = (julian_day - 2451545.0) / 36525.0
    mean_long = (280.46646 + centuries * (36000.76983 + centuries * 0.0003032)) % 360.0
    mean_anom = 357.52911 + centuries * (35999.05029 - 0.0001537 * centuries)
    eccent = 0.016708634 - centuries * (0.000042037 + 0.0000001267 * centuries)
    m_rad = math.radians(mean_anom)
    eq_center = (
        math.sin(m_rad) * (1.914602 - centuries * (0.004817 + 0.000014 * centuries))
        + math.sin(2 * m_rad) * (0.019993 - 0.000101 * centuries)
        + math.sin(3 * m_rad) * 0.000289
    )
    true_long = mean_long + eq_center
    omega = 125.04 - 1934.136 * centuries
    lambda_app = true_long - 0.00569 - 0.00478 * math.sin(math.radians(omega))
    eps0 = 23.0 + (
        26.0
        + (21.448 - centuries * (46.815 + centuries * (0.00059 - centuries * 0.001813)))
        / 60.0
    ) / 60.0
    eps = eps0 + 0.00256 * math.cos(math.radians(omega))
    decl = math.degrees(
        math.asin(math.sin(math.radians(eps)) * math.sin(math.radians(lambda_app)))
    )
    y_factor = math.tan(math.radians(eps / 2.0)) ** 2
    l0_rad = math.radians(mean_long)
    eq_time = 4.0 * math.degrees(
        y_factor * math.sin(2 * l0_rad)
        - 2.0 * eccent * math.sin(m_rad)
        + 4.0 * eccent * y_factor * math.sin(m_rad) * math.cos(2 * l0_rad)
        - 0.5 * y_factor * y_factor * math.sin(4 * l0_rad)
        - 1.25 * eccent * eccent * math.sin(2 * m_rad)
    )
    minutes = moment.hour * 60.0 + moment.minute + moment.second / 60.0
    solar_minutes = minutes + eq_time + 4.0 * lon_f
    hour_angle = solar_minutes / 4.0 - 180.0
    if hour_angle < -180.0:
        hour_angle += 360.0
    lat_rad = math.radians(lat_f)
    decl_rad = math.radians(decl)
    ha_rad = math.radians(hour_angle)
    cos_zenith = (
        math.sin(lat_rad) * math.sin(decl_rad)
        + math.cos(lat_rad) * math.cos(decl_rad) * math.cos(ha_rad)
    )
    cos_zenith = max(-1.0, min(1.0, cos_zenith))
    zenith = math.degrees(math.acos(cos_zenith))
    elevation = 90.0 - zenith
    azimuth = math.degrees(
        math.atan2(
            math.sin(ha_rad),
            math.cos(ha_rad) * math.sin(lat_rad) - math.tan(decl_rad) * math.cos(lat_rad),
        )
    )
    azimuth = (azimuth + 180.0) % 360.0
    return {
        "azimuth": round(azimuth, 4),
        "elevation": round(elevation, 4),
        "zenith": round(zenith, 4),
        "declination": round(decl, 4),
    }


def osm_tile_url(lat: float, lon: float, zoom: int) -> str:
    """URL do tile OpenStreetMap (slippy map) para a coordenada e o zoom."""
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if isinstance(zoom, bool) or not isinstance(zoom, int) or not 0 <= zoom <= 19:
        raise ValidationError("zoom tem de ser um inteiro entre 0 e 19")
    count = 2 ** zoom
    x = int((lon_f + 180.0) / 360.0 * count)
    lat_rad = math.radians(lat_f)
    y = int(
        (1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * count
    )
    x = max(0, min(count - 1, x))
    y = max(0, min(count - 1, y))
    return f"https://tile.openstreetmap.org/{zoom}/{x}/{y}.png"
