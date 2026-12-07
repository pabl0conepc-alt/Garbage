"""OSINT de conteúdo e contexto de mídia — lote C01, grupo C (candidatas).

Análise de imagens, vídeo e áudio (EXIF, GPS, JPEG, PNG, MP4, ID3, FLAC,
Vorbis), comparação de metadados, hashes perceptuais contra corpus local
do operador, geoint (posição solar, Overpass, Nominatim, OSRM, Open-Meteo
e elevação) e reconstrução de rotas e linhas do tempo a partir de
metadados fornecidos pelo operador.

Rede só via ``garbage_intel.net.fetch`` (``FETCH`` injetável no módulo),
sempre com ``allowed_hosts`` explícito e só em fontes públicas sem chave
(Wayback CDX, Nominatim, Overpass, OSRM, Open-Meteo e páginas públicas
indicadas pelo operador). Nenhuma função baixa conteúdo restrito nem
burla autenticação. Só biblioteca padrão.

Limitação LGPD: este módulo só analisa ficheiros e coordenadas fornecidos
pelo operador e dados de fontes públicas. EXIF, GPS e metadados de mídia
podem identificar pessoas: só devem ser usados sobre material público ou
com base legal, nunca para doxxing, vigilância de pessoas identificáveis
ou para burlar autenticação. Os testes usam apenas fixtures sintéticas
inventadas.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import struct
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult
from .osint_media import (
    hamming_distance,
    image_average_hash,
    image_difference_hash,
    jpeg_markers,
    png_chunks,
    png_decode_pixels,
    solar_azimuth,
)

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "media_file_type_identify",
    "media_gps_from_exif",
    "media_exif_camera_profile",
    "media_exif_timestamp_consistency",
    "media_exif_software_profile",
    "media_thumbnail_extract_jpeg",
    "media_jpeg_recompression_signals",
    "media_image_clone_region_hint",
    "media_image_noise_profile",
    "media_image_metadata_strip_compare",
    "media_image_caption_alt_extract",
    "media_image_context_page_extract",
    "media_image_first_seen_wayback",
    "media_image_copy_detection_hash",
    "media_video_duration_extract",
    "media_video_keyframe_offsets",
    "media_video_audio_track_list",
    "media_video_creation_time_extract",
    "media_video_device_make_extract",
    "media_video_location_from_metadata",
    "media_video_thumbnail_extract",
    "media_audio_metadata_parse",
    "media_audio_duration_estimate",
    "media_audio_bitrate_profile",
    "media_audio_recording_device_signals",
    "media_embedded_image_list",
    "media_geoint_landmark_match_text",
    "media_geoint_shadow_direction_check",
    "media_geoint_sun_position_verify",
    "media_geoint_weather_consistency",
    "media_geoint_vegetation_season_signal",
    "media_geoint_street_view_url_build",
    "media_geoint_mapillary_search_url",
    "media_geoint_osm_nearby_pois",
    "media_geoint_osm_reverse_label",
    "media_geoint_coordinate_precision_assess",
    "media_geoint_coordinate_rounding_detect",
    "media_geoint_distance_between_points",
    "media_geoint_travel_time_estimate",
    "media_geoint_elevation_lookup",
    "media_geoint_timezone_from_coords",
    "media_geoint_country_from_coords",
    "media_geoint_bounding_box_from_points",
    "media_geoint_cluster_points",
    "media_geoint_heatmap_grid_counts",
    "media_geoint_outlier_point_detect",
    "media_geoint_route_reconstruct",
    "media_satellite_tile_url",
    "media_image_embedded_text_extract",
    "media_image_xmp_parse",
    "media_image_iptc_parse",
    "media_image_copyright_field_extract",
    "media_video_subtitle_track_extract",
    "media_media_timeline_merge",
    "media_image_color_profile",
]

_MAX_BYTES = 64 * 1024 * 1024
_MAX_POINTS = 100_000
_MAX_PIXELS = 100_000_000

# ---------------------------------------------------------------------------
# Validação genérica


def _require_bytes(data: Any, name: str = "data") -> bytes:
    """Valida que ``data`` é ``bytes`` não vazio (limite de 64 MiB)."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError(f"{name} tem de ser bytes")
    data = bytes(data)
    if not data:
        raise ValidationError(f"{name} está vazio")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"{name} excede o limite de 64 MiB")
    return data


def _require_text(value: Any, name: str) -> str:
    """Valida uma entrada de texto não vazia e devolve-a sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} tem de ser uma string não vazia")
    return value.strip()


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


def _require_url(value: Any, name: str = "url") -> str:
    """Valida uma URL http(s) e devolve-a sem espaços."""
    clean = _require_text(value, name)
    parsed = urlsplit(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValidationError(f"{name} tem de ser uma URL http(s) válida")
    return clean


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distância haversine em quilómetros entre dois pontos."""
    radius = 6371.0088
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def _parse_iso_datetime(value: Any) -> datetime | None:
    """Parse tolerante de data/hora ISO 8601 ou EXIF (``YYYY:MM:DD HH:MM:SS``)."""
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    if re.match(r"^\d{4}:\d{2}:\d{2} ", text):
        text = text.replace(":", "-", 2)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _fetch_json(
    url: str, allowed_hosts: list[str], fetcher: Callable[..., FetchResult]
) -> Any:
    """GET via ``fetcher`` e parse do corpo como JSON (erro se não for 200/JSON)."""
    result = fetcher(url, allowed_hosts=allowed_hosts)
    if result.status != 200:
        raise ValidationError(f"fonte pública devolveu HTTP {result.status} para {urlsplit(url).hostname}")
    try:
        return json.loads(result.body.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationError("resposta da fonte pública não é JSON válido") from exc


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Devolve o fetcher passado ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _image_pixels(image: Any) -> list[list[tuple[int, ...]]]:
    """Normaliza a entrada para a grelha de pixels (dict ou bytes PNG)."""
    if isinstance(image, (bytes, bytearray)):
        decoded = png_decode_pixels(_require_bytes(image))
        return decoded["pixels"]
    if isinstance(image, dict) and isinstance(image.get("pixels"), list) and image["pixels"]:
        return image["pixels"]
    raise ValidationError("image tem de ser bytes de um PNG ou o dict de png_decode_pixels")


def _gray(pixel: Any) -> float:
    """Luminância aproximada de um pixel (tuplo RGB/RGBA ou escalar)."""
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


# ---------------------------------------------------------------------------
# EXIF / TIFF (parser mínimo, só stdlib)


_TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}

# (ifd, tag) -> nome legível
_EXIF_TAG_NAMES = {
    (0, 0x010F): "make",
    (0, 0x0110): "model",
    (0, 0x0131): "software",
    (0, 0x0132): "datetime",
    (0, 0x8298): "copyright",
    (0, 0x010E): "image_description",
    (0, 0x013B): "artist",
    (0, 0x0213): "ycbcr_positioning",
    (1, 0x0201): "thumbnail_offset",
    (1, 0x0202): "thumbnail_length",
    (2, 0x9003): "datetime_original",
    (2, 0x9004): "datetime_digitized",
    (2, 0xA434): "lens_model",
    (2, 0xA405): "focal_length_35mm",
    (2, 0x920A): "focal_length",
    (2, 0x829A): "exposure_time",
    (2, 0x829D): "f_number",
    (2, 0x8827): "iso",
    (2, 0xA217): "sensing_method",
    (3, 0x0001): "gps_latitude_ref",
    (3, 0x0002): "gps_latitude",
    (3, 0x0003): "gps_longitude_ref",
    (3, 0x0004): "gps_longitude",
    (3, 0x0005): "gps_altitude_ref",
    (3, 0x0006): "gps_altitude",
    (3, 0x0007): "gps_timestamp",
    (3, 0x001D): "gps_datestamp",
    (3, 0x001F): "gps_speed",
}


def _tiff_read_value(tiff: bytes, endian: str, type_id: int, count: int, raw: bytes) -> Any:
    """Decodifica um valor TIFF a partir dos bytes brutos do campo."""
    if type_id == 2:  # ASCII
        return raw.rstrip(b"\x00").decode("utf-8", errors="replace")
    if type_id == 1 or type_id == 7:  # BYTE / UNDEFINED
        return bytes(raw[:count])
    fmt_char = {3: "H", 4: "I", 8: "h", 9: "i", 11: "f", 12: "d"}.get(type_id)
    if fmt_char is not None:
        values = list(struct.unpack(f"{endian}{count}{fmt_char}", raw[: count * _TIFF_TYPE_SIZES[type_id]]))
        return values[0] if len(values) == 1 else values
    if type_id == 5 or type_id == 10:  # RATIONAL / SRATIONAL
        values = []
        for index in range(count):
            num, den = struct.unpack_from(f"{endian}2i" if type_id == 10 else f"{endian}2I", raw, index * 8)
            values.append(num / den if den else 0.0)
        return values[0] if len(values) == 1 else values
    if type_id == 6:  # SBYTE
        values = list(struct.unpack(f"{endian}{count}b", raw[:count]))
        return values[0] if len(values) == 1 else values
    return bytes(raw[:count])


def _tiff_read_ifd(tiff: bytes, offset: int, endian: str) -> tuple[dict[int, Any], int | None]:
    """Lê um IFD TIFF; devolve ``(tags, offset_do_próximo_ifd)``."""
    if offset < 0 or offset + 2 > len(tiff):
        return {}, None
    count = struct.unpack_from(f"{endian}H", tiff, offset)[0]
    if count > 512 or offset + 2 + count * 12 + 4 > len(tiff):
        return {}, None
    tags: dict[int, Any] = {}
    for index in range(count):
        entry = offset + 2 + index * 12
        tag, type_id, value_count = struct.unpack_from(f"{endian}HHI", tiff, entry)
        if type_id not in _TIFF_TYPE_SIZES or value_count > 1_000_000:
            continue
        size = _TIFF_TYPE_SIZES[type_id] * value_count
        if size <= 4:
            raw = tiff[entry + 8 : entry + 8 + size]
        else:
            value_offset = struct.unpack_from(f"{endian}I", tiff, entry + 8)[0]
            if value_offset + size > len(tiff):
                continue
            raw = tiff[value_offset : value_offset + size]
        try:
            tags[tag] = _tiff_read_value(tiff, endian, type_id, value_count, raw)
        except (struct.error, ValueError):
            continue
    next_offset = struct.unpack_from(f"{endian}I", tiff, offset + 2 + count * 12)[0]
    return tags, (next_offset if next_offset else None)


def _parse_tiff(tiff: bytes) -> dict[str, Any]:
    """Parse TIFF/EXIF: devolve IFDs 0, 1, Exif e GPS com nomes legíveis."""
    if len(tiff) < 8:
        raise ValidationError("dados TIFF/EXIF demasiado curtos")
    if tiff[:2] == b"II":
        endian = "<"
    elif tiff[:2] == b"MM":
        endian = ">"
    else:
        raise ValidationError("dados TIFF/EXIF sem marca de endian (II/MM)")
    magic = struct.unpack_from(f"{endian}H", tiff, 2)[0]
    if magic != 42:
        raise ValidationError("dados TIFF/EXIF com número mágico inválido")
    first_ifd = struct.unpack_from(f"{endian}I", tiff, 4)[0]
    ifd0, next_ifd = _tiff_read_ifd(tiff, first_ifd, endian)
    result: dict[str, Any] = {"ifd0": {}, "ifd1": {}, "exif": {}, "gps": {}, "raw": {}}
    for tag, value in ifd0.items():
        result["ifd0"][_EXIF_TAG_NAMES.get((0, tag), f"tag_{tag:04X}")] = value
    result["raw"]["ifd0"] = ifd0
    exif_offset = ifd0.get(0x8769)
    if isinstance(exif_offset, int):
        exif_tags, _ = _tiff_read_ifd(tiff, exif_offset, endian)
        for tag, value in exif_tags.items():
            result["exif"][_EXIF_TAG_NAMES.get((2, tag), f"tag_{tag:04X}")] = value
        result["raw"]["exif"] = exif_tags
    gps_offset = ifd0.get(0x8825)
    if isinstance(gps_offset, int):
        gps_tags, _ = _tiff_read_ifd(tiff, gps_offset, endian)
        for tag, value in gps_tags.items():
            result["gps"][_EXIF_TAG_NAMES.get((3, tag), f"tag_{tag:04X}")] = value
        result["raw"]["gps"] = gps_tags
    if next_ifd is not None:
        ifd1, _ = _tiff_read_ifd(tiff, next_ifd, endian)
        for tag, value in ifd1.items():
            result["ifd1"][_EXIF_TAG_NAMES.get((1, tag), f"tag_{tag:04X}")] = value
        result["raw"]["ifd1"] = ifd1
    result["_tiff"] = tiff
    return result


def _extract_exif_tiff(data: bytes) -> dict[str, Any] | None:
    """Extrai o bloco TIFF EXIF de um JPEG (APP1) ou PNG (chunk eXIf)."""
    data = _require_bytes(data)
    if data[:2] == b"\xff\xd8":  # JPEG
        try:
            markers = jpeg_markers(data)
        except ValidationError:
            return None
        for marker in markers:
            if marker["marker"] != 0xE1:
                continue
            start = marker["offset"] + 2 + 2
            segment = data[start : start + marker["length"] - 2]
            if segment[:6] == b"Exif\x00\x00":
                try:
                    return _parse_tiff(segment[6:])
                except ValidationError:
                    return None
        return None
    if data[:8] == b"\x89PNG\r\n\x1a\n":  # PNG
        try:
            chunks = png_chunks(data)
        except ValidationError:
            return None
        for chunk in chunks:
            if chunk["type"] == "eXIf":
                try:
                    return _parse_tiff(chunk["data"])
                except ValidationError:
                    return None
        return None
    if data[:2] in (b"II", b"MM"):  # TIFF puro
        try:
            return _parse_tiff(data)
        except ValidationError:
            return None
    return None


def _dms_rational_to_decimal(values: Any, ref: Any) -> float | None:
    """Converte coordenadas GPS EXIF (3 racionais + ref N/S/E/W) para decimal."""
    if not isinstance(values, (list, tuple)) or len(values) != 3:
        return None
    try:
        degrees, minutes, seconds = (float(value) for value in values)
    except (TypeError, ValueError):
        return None
    result = degrees + minutes / 60.0 + seconds / 3600.0
    if isinstance(ref, str) and ref.strip().upper() in ("S", "W"):
        result = -result
    return result


def _exif_datetime_fields(exif: dict[str, Any]) -> dict[str, str | None]:
    """Datas EXIF normalizadas (original, digitalização, modificação, GPS)."""
    fields = {
        "datetime_original": exif["exif"].get("datetime_original"),
        "datetime_digitized": exif["exif"].get("datetime_digitized"),
        "datetime": exif["ifd0"].get("datetime"),
    }
    gps = exif["gps"]
    date_stamp = gps.get("gps_datestamp")
    time_stamp = gps.get("gps_timestamp")
    gps_datetime = None
    if isinstance(date_stamp, str) and isinstance(time_stamp, (list, tuple)) and len(time_stamp) == 3:
        try:
            hours, minutes, seconds = (float(value) for value in time_stamp)
            gps_datetime = f"{date_stamp.replace(':', '-', 2)} {int(hours):02d}:{int(minutes):02d}:{int(seconds):02d}"
        except (TypeError, ValueError):
            gps_datetime = None
    fields["gps_datetime"] = gps_datetime
    return {key: (str(value) if value is not None else None) for key, value in fields.items()}


# ---------------------------------------------------------------------------
# Identificação de ficheiro e EXIF


_MAGIC_TABLE: list[tuple[bytes, int, str, str]] = [
    (b"\xff\xd8\xff", 0, "jpeg", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", 0, "png", "image/png"),
    (b"GIF87a", 0, "gif", "image/gif"),
    (b"GIF89a", 0, "gif", "image/gif"),
    (b"RIFF", 0, "webp", "image/webp"),  # confirmado pelo WEBP em +8
    (b"II*\x00", 0, "tiff", "image/tiff"),
    (b"MM\x00*", 0, "tiff", "image/tiff"),
    (b"%PDF-", 0, "pdf", "application/pdf"),
    (b"PK\x03\x04", 0, "zip", "application/zip"),
    (b"fLaC", 0, "flac", "audio/flac"),
    (b"OggS", 0, "ogg", "audio/ogg"),
    (b"ID3", 0, "mp3", "audio/mpeg"),
    (b"RIFF", 0, "wav", "audio/wav"),  # confirmado pelo WAVE em +8
    (b"\x1a\x45\xdf\xa3", 0, "mkv", "video/x-matroska"),
    (b"RIFX", 0, "avi", "video/x-msvideo"),
    (b"\x00\x00\x01\x00", 0, "ico", "image/x-icon"),
    (b"BM", 0, "bmp", "image/bmp"),
]


def media_file_type_identify(data: bytes) -> dict[str, Any]:
    """Identifica o tipo de ficheiro de mídia por magic bytes.

    Devolve ``{format, mime, confidence, details}``. ``confidence`` é
    ``high`` quando a assinatura casa por inteiro (incluindo o marcador
    secundário, ex. ``WEBP``/``WAVE``/``ftyp``) e ``medium`` quando só o
    prefixo casa. MP4/MOV/HEIC são detetados pelo box ``ftyp``.
    """
    data = _require_bytes(data)
    details: list[str] = []
    for magic, offset, fmt, mime in _MAGIC_TABLE:
        if data[offset : offset + len(magic)] != magic:
            continue
        if fmt == "webp":
            if data[8:12] != b"WEBP":
                continue
            details.append("RIFF/WEBP")
            return {"format": "webp", "mime": mime, "confidence": "high", "details": details}
        if fmt == "wav":
            if data[8:12] != b"WAVE":
                continue
            details.append("RIFF/WAVE")
            return {"format": "wav", "mime": mime, "confidence": "high", "details": details}
        if fmt == "mp3" and magic == b"ID3":
            details.append("tag ID3")
        return {"format": fmt, "mime": mime, "confidence": "high", "details": details}
    if len(data) >= 8:
        box_size, box_type = struct.unpack_from(">I4s", data, 0)
        if box_type == b"ftyp" and 8 <= box_size <= len(data):
            brand = data[8:12].decode("latin-1", errors="replace")
            details.append(f"ftyp brand {brand}")
            if brand in ("mp42", "isom", "iso2", "avc1", "M4V ", "mp41", "dash"):
                return {"format": "mp4", "mime": "video/mp4", "confidence": "high", "details": details}
            if brand in ("qt  ", "moov"):
                return {"format": "mov", "mime": "video/quicktime", "confidence": "high", "details": details}
            if brand in ("heic", "heix", "hevc", "hevx", "mif1", "msf1"):
                return {"format": "heic", "mime": "image/heic", "confidence": "high", "details": details}
            return {"format": "ftyp-" + brand.strip().lower(), "mime": "application/octet-stream", "confidence": "medium", "details": details}
    if len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0:
        return {"format": "mp3", "mime": "audio/mpeg", "confidence": "medium", "details": ["sincronização de frame MP3"]}
    return {"format": "unknown", "mime": "application/octet-stream", "confidence": "low", "details": ["nenhuma assinatura conhecida"]}


def media_gps_from_exif(data: bytes) -> dict[str, Any]:
    """Extrai coordenadas GPS dos campos EXIF da imagem.

    Lê o IFD GPS (latitude/longitude em racionais DMS + referência
    N/S/E/W, altitude e data/hora GPS quando presentes). Devolve
    ``{found, latitude, longitude, altitude, gps_datetime}``; sem GPS,
    ``found`` é False e as coordenadas são None.
    """
    data = _require_bytes(data)
    exif = _extract_exif_tiff(data)
    if exif is None:
        return {"found": False, "latitude": None, "longitude": None, "altitude": None, "gps_datetime": None}
    gps = exif["gps"]
    lat = _dms_rational_to_decimal(gps.get("gps_latitude"), gps.get("gps_latitude_ref"))
    lon = _dms_rational_to_decimal(gps.get("gps_longitude"), gps.get("gps_longitude_ref"))
    altitude = gps.get("gps_altitude")
    if isinstance(altitude, (list, tuple)):
        altitude = altitude[0] if altitude else None
    try:
        altitude_f = float(altitude) if altitude is not None else None
    except (TypeError, ValueError):
        altitude_f = None
    if altitude_f is not None and gps.get("gps_altitude_ref") in (1, b"\x01"):
        altitude_f = -altitude_f
    fields = _exif_datetime_fields(exif)
    found = lat is not None and lon is not None
    return {
        "found": found,
        "latitude": lat,
        "longitude": lon,
        "altitude": altitude_f,
        "gps_datetime": fields["gps_datetime"],
    }


def media_exif_camera_profile(data: bytes) -> dict[str, Any]:
    """Perfil de câmera e lente a partir dos campos EXIF.

    Devolve fabricante, modelo, modelo da lente, distância focal
    (mm e equivalente 35 mm), abertura, tempo de exposição e ISO.
    Sem EXIF, devolve os campos a None e ``found`` False.
    """
    data = _require_bytes(data)
    exif = _extract_exif_tiff(data)
    if exif is None:
        return {
            "found": False, "make": None, "model": None, "lens_model": None,
            "focal_length_mm": None, "focal_length_35mm": None,
            "f_number": None, "exposure_time_s": None, "iso": None,
        }
    ifd0, exif_ifd = exif["ifd0"], exif["exif"]

    def _float(value: Any) -> float | None:
        try:
            return float(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    iso = exif_ifd.get("iso")
    if isinstance(iso, (list, tuple)):
        iso = iso[0] if iso else None
    return {
        "found": bool(ifd0.get("make") or ifd0.get("model")),
        "make": ifd0.get("make"),
        "model": ifd0.get("model"),
        "lens_model": exif_ifd.get("lens_model"),
        "focal_length_mm": _float(exif_ifd.get("focal_length")),
        "focal_length_35mm": _float(exif_ifd.get("focal_length_35mm")),
        "f_number": _float(exif_ifd.get("f_number")),
        "exposure_time_s": _float(exif_ifd.get("exposure_time")),
        "iso": int(iso) if isinstance(iso, (int, float)) else None,
    }


def media_exif_timestamp_consistency(
    data: bytes, file_mtime: str | datetime | None = None, tolerance_seconds: int = 60
) -> dict[str, Any]:
    """Compara datas EXIF, GPS e de modificação em busca de inconsistência.

    Cruza ``DateTimeOriginal``, ``DateTimeDigitized``, ``DateTime``,
    data/hora GPS e a data de modificação do ficheiro (``file_mtime``,
    ISO 8601 ou datetime). Diferenças acima de ``tolerance_seconds``
    geram um alerta em ``inconsistencies``; ``consistent`` resume o
    resultado. Sem datas, devolve ``has_dates`` False.
    """
    data = _require_bytes(data)
    if isinstance(tolerance_seconds, bool) or not isinstance(tolerance_seconds, int) or tolerance_seconds < 0:
        raise ValidationError("tolerance_seconds tem de ser um inteiro >= 0")
    exif = _extract_exif_tiff(data)
    fields: dict[str, str | None] = {
        "datetime_original": None, "datetime_digitized": None,
        "datetime": None, "gps_datetime": None,
    }
    if exif is not None:
        fields = _exif_datetime_fields(exif)
    parsed = {key: _parse_iso_datetime(value) for key, value in fields.items()}
    mtime = _parse_iso_datetime(file_mtime) if file_mtime is not None else None
    present = {key: value for key, value in parsed.items() if value is not None}
    inconsistencies: list[str] = []
    pairs = [
        ("datetime_original", "datetime_digitized", "original vs digitalização"),
        ("datetime_original", "datetime", "original vs modificação EXIF"),
        ("datetime_original", "gps_datetime", "original vs GPS"),
        ("datetime_digitized", "gps_datetime", "digitalização vs GPS"),
    ]
    for left, right, label in pairs:
        if parsed.get(left) is not None and parsed.get(right) is not None:
            delta = abs((parsed[left] - parsed[right]).total_seconds())
            if delta > tolerance_seconds:
                inconsistencies.append(
                    f"{label}: diferença de {delta:.0f}s (tolerância {tolerance_seconds}s)"
                )
    if mtime is not None and parsed.get("datetime_original") is not None:
        if mtime < parsed["datetime_original"] - timedelta(seconds=tolerance_seconds):
            inconsistencies.append("ficheiro modificado antes da data original EXIF")
    return {
        "has_dates": bool(present),
        "dates": fields,
        "file_mtime": mtime.isoformat() if mtime is not None else None,
        "consistent": not inconsistencies,
        "inconsistencies": inconsistencies,
    }


def media_exif_software_profile(data: bytes) -> dict[str, Any]:
    """Software e editor registrados nos campos EXIF.

    Devolve o campo ``Software``, a descrição da imagem e o artista
    quando presentes. Sem EXIF, ``found`` é False.
    """
    data = _require_bytes(data)
    exif = _extract_exif_tiff(data)
    if exif is None:
        return {"found": False, "software": None, "image_description": None, "artist": None}
    ifd0 = exif["ifd0"]
    return {
        "found": bool(ifd0.get("software")),
        "software": ifd0.get("software"),
        "image_description": ifd0.get("image_description"),
        "artist": ifd0.get("artist"),
    }


def media_thumbnail_extract_jpeg(data: bytes) -> dict[str, Any]:
    """Extrai a miniatura embutida no EXIF de um JPEG.

    Lê os campos ``JPEGInterchangeFormat`` (offset) e
    ``JPEGInterchangeFormatLength`` do IFD1 e recorta os bytes da
    miniatura a partir do início do bloco TIFF. Devolve
    ``{found, thumbnail_bytes, size, sha256}``.
    """
    data = _require_bytes(data)
    if data[:2] != b"\xff\xd8":
        raise ValidationError("não é um JPEG (falta o SOI 0xFFD8)")
    exif = _extract_exif_tiff(data)
    if exif is None:
        return {"found": False, "thumbnail_bytes": None, "size": 0, "sha256": None}
    tiff = exif["_tiff"]
    offset = exif["ifd1"].get("thumbnail_offset")
    length = exif["ifd1"].get("thumbnail_length")
    if not isinstance(offset, int) or not isinstance(length, int):
        return {"found": False, "thumbnail_bytes": None, "size": 0, "sha256": None}
    if offset < 0 or length <= 0 or offset + length > len(tiff):
        raise ValidationError("miniatura EXIF com offset/comprimento fora do TIFF")
    thumb = tiff[offset : offset + length]
    return {
        "found": True,
        "thumbnail_bytes": thumb,
        "size": len(thumb),
        "sha256": hashlib.sha256(thumb).hexdigest(),
    }


def media_jpeg_recompression_signals(data: bytes) -> dict[str, Any]:
    """Sinais de recompressão que sugerem edição do JPEG.

    Analisa os marcadores: tabelas de quantização (DQT) — valores
    não-padrão ou várias tabelas distintas —, marcadores de restart
    (DRI), modo progressivo (SOF2) e marcadores de aplicação invulgares.
    Devolve ``{signals, dqt_tables, progressive, likely_recompressed}``.
    """
    data = _require_bytes(data)
    markers = jpeg_markers(data)
    dqt_tables: list[list[int]] = []
    progressive = False
    restart_interval = None
    app_markers: list[str] = []
    for marker in markers:
        if marker["marker"] == 0xDB:  # DQT
            start = marker["offset"] + 4
            body = data[start : start + marker["length"] - 2]
            pos = 0
            while pos < len(body):
                info = body[pos]
                precision = 1 if (info >> 4) else 0
                count = 64 * (2 if precision else 1)
                table = list(body[pos + 1 : pos + 1 + count])
                if len(table) == 64:
                    if precision:
                        table = [struct.unpack_from(">H", bytes(table), i * 2)[0] for i in range(64)]
                    dqt_tables.append(table)
                pos += 1 + count
        elif marker["marker"] == 0xC2:
            progressive = True
        elif marker["marker"] == 0xDD:
            start = marker["offset"] + 4
            restart_interval = struct.unpack_from(">H", data, start)[0]
        elif 0xE0 <= marker["marker"] <= 0xEF:
            app_markers.append(marker["name"])
    signals: list[str] = []
    # Tabelas de quantização "padrão" do JPEG (anexo K) — valores próximos
    # delas indicam uma única compressão com codificador comum.
    _std_luma = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
                 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
                 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
                 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
    for table in dqt_tables:
        if table == _std_luma:
            continue
        if all(value == table[0] for value in table):
            signals.append("tabela de quantização constante (compressão de baixa qualidade ou reprocessamento)")
            break
    if len(dqt_tables) > 2:
        signals.append(f"{len(dqt_tables)} tabelas DQT (JPEG típico usa 2)")
    if progressive:
        signals.append("JPEG progressivo (SOF2) — comum em reexportações")
    if restart_interval is not None:
        signals.append(f"intervalo de restart DRI={restart_interval}")
    if "APP1" in app_markers and len(app_markers) > 3:
        signals.append(f"vários marcadores APP ({', '.join(app_markers)}) — metadados de editor")
    return {
        "signals": signals,
        "dqt_tables": len(dqt_tables),
        "progressive": progressive,
        "likely_recompressed": bool(signals),
    }


def _block_hashes(pixels: list[list[tuple[int, ...]]], block: int) -> dict[int, list[tuple[int, int]]]:
    """Hash (média cinzenta quantizada) de cada bloco da imagem."""
    height = len(pixels)
    width = len(pixels[0])
    hashes: dict[int, list[tuple[int, int]]] = {}
    for by in range(0, height, block):
        for bx in range(0, width, block):
            total = 0.0
            count = 0
            for y in range(by, min(by + block, height)):
                for x in range(bx, min(bx + block, width)):
                    total += _gray(pixels[y][x])
                    count += 1
            key = int(total / count) // 8  # 32 níveis
            hashes.setdefault(key, []).append((bx, by))
    return hashes


def media_image_clone_region_hint(image: Any, block_size: int = 8) -> dict[str, Any]:
    """Indica regiões duplicadas por hash de blocos da imagem.

    Divide a imagem em blocos, calcula a média cinzenta de cada um e
    agrupa blocos com o mesmo hash. Grupos com 2+ blocos em posições
    distintas são candidatos a cópia (clone stamp). É um indício, não
    uma prova: áreas lisas (céu, parede) dão falsos positivos.
    """
    pixels = _image_pixels(image)
    if isinstance(block_size, bool) or not isinstance(block_size, int) or block_size < 2 or block_size > 64:
        raise ValidationError("block_size tem de ser um inteiro entre 2 e 64")
    width = len(pixels[0])
    height = len(pixels)
    if width * height > _MAX_PIXELS:
        raise ValidationError("imagem demasiado grande")
    hashes = _block_hashes(pixels, block_size)
    duplicates = [
        {"hash": key, "blocks": sorted(positions)}
        for key, positions in hashes.items()
        if len(positions) >= 2
    ]
    duplicates.sort(key=lambda item: -len(item["blocks"]))
    return {
        "block_size": block_size,
        "width": width,
        "height": height,
        "duplicate_groups": duplicates,
        "duplicate_block_count": sum(len(group["blocks"]) for group in duplicates),
        "hint": bool(duplicates),
    }


def media_image_noise_profile(image: Any, block_size: int = 16) -> dict[str, Any]:
    """Perfil estatístico de ruído por blocos da imagem.

    Calcula o desvio-padrão da luminância em cada bloco: blocos com
    ruído muito diferente dos vizinhos podem indicar edição local.
    Devolve média, desvio-padrão global, mínimo/máximo por bloco e a
    lista de blocos com ``(x, y, stddev)``.
    """
    pixels = _image_pixels(image)
    if isinstance(block_size, bool) or not isinstance(block_size, int) or block_size < 2 or block_size > 64:
        raise ValidationError("block_size tem de ser um inteiro entre 2 e 64")
    height = len(pixels)
    width = len(pixels[0])
    if width * height > _MAX_PIXELS:
        raise ValidationError("imagem demasiado grande")
    blocks: list[dict[str, Any]] = []
    all_values: list[float] = []
    for by in range(0, height, block_size):
        for bx in range(0, width, block_size):
            values = [
                _gray(pixels[y][x])
                for y in range(by, min(by + block_size, height))
                for x in range(bx, min(bx + block_size, width))
            ]
            mean = sum(values) / len(values)
            variance = sum((value - mean) ** 2 for value in values) / len(values)
            blocks.append({"x": bx, "y": by, "mean": round(mean, 2), "stddev": round(math.sqrt(variance), 2)})
            all_values.extend(values)
    global_mean = sum(all_values) / len(all_values)
    global_var = sum((value - global_mean) ** 2 for value in all_values) / len(all_values)
    stddevs = [block["stddev"] for block in blocks]
    return {
        "width": width,
        "height": height,
        "block_size": block_size,
        "blocks": blocks,
        "global_mean": round(global_mean, 2),
        "global_stddev": round(math.sqrt(global_var), 2),
        "min_block_stddev": min(stddevs) if stddevs else 0.0,
        "max_block_stddev": max(stddevs) if stddevs else 0.0,
    }


def media_image_metadata_strip_compare(before: dict, after: dict) -> dict[str, Any]:
    """Compara metadados antes e depois de limpeza da imagem.

    Recebe dois dicionários de metadados (ex. EXIF antes/depois de
    passar por um removedor) e devolve o que foi removido, mantido e
    adicionado, com destaque para campos identificadores (GPS, câmera,
    software, autor). ``stripped`` é True quando nada identificador
    sobreviveu em ``after``.
    """
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise ValidationError("before e after têm de ser dicionários de metadados")
    before_keys = set(before)
    after_keys = set(after)
    removed = sorted(before_keys - after_keys)
    kept = sorted(before_keys & after_keys)
    added = sorted(after_keys - before_keys)
    identifying = {"gps", "latitude", "longitude", "make", "model", "software",
                   "artist", "copyright", "datetime_original", "lens_model",
                   "serial_number", "owner_name", "camera_serial"}
    remaining_identifying = sorted(
        key for key in after_keys
        if any(token in str(key).lower() for token in identifying)
    )
    return {
        "removed": removed,
        "kept": kept,
        "added": added,
        "removed_count": len(removed),
        "kept_count": len(kept),
        "remaining_identifying_fields": remaining_identifying,
        "stripped": not remaining_identifying,
    }


# ---------------------------------------------------------------------------
# Contexto da imagem na web


_IMG_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_FIGCAPTION_RE = re.compile(r"<figcaption\b[^>]*>(.*?)</figcaption>", re.IGNORECASE | re.DOTALL)
_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def _html_attrs(tag: str) -> dict[str, str]:
    """Atributos de uma tag HTML (valores sem aspas)."""
    attrs: dict[str, str] = {}
    for match in _ATTR_RE.finditer(tag):
        attrs[match.group(1).lower()] = match.group(2) or match.group(3) or match.group(4) or ""
    return attrs


def _strip_tags(html_text: str) -> str:
    """Texto visível de um fragmento HTML (sem tags nem espaços extra)."""
    text = _TAG_RE.sub(" ", html_text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _fetch_page(url: str, fetcher: Callable[..., FetchResult]) -> str:
    """Busca uma página pública e devolve o HTML como texto."""
    host = urlsplit(url).hostname or ""
    result = fetcher(url, allowed_hosts=[host])
    if result.status != 200:
        raise ValidationError(f"página pública devolveu HTTP {result.status}")
    return result.body.decode("utf-8", errors="replace")


def media_image_caption_alt_extract(
    page_url: str, image_url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Extrai legenda e texto alternativo da imagem na página pública.

    Busca a página (``page_url``), localiza a tag ``<img>`` cujo ``src``
    casa com ``image_url`` (ou com o nome do ficheiro) e devolve o
    ``alt``, o ``title`` e a ``<figcaption>`` envolvente, quando houver.
    """
    page_url = _require_url(page_url, "page_url")
    image_url = _require_url(image_url, "image_url")
    html_text = _fetch_page(page_url, _resolve_fetcher(fetcher))
    filename = image_url.rsplit("/", 1)[-1].split("?", 1)[0]
    found: dict[str, Any] | None = None
    for match in _IMG_RE.finditer(html_text):
        attrs = _html_attrs(match.group(0))
        src = attrs.get("src", "")
        srcset = attrs.get("srcset", "")
        if image_url in src or filename in src or image_url in srcset or filename in srcset:
            found = attrs
            caption = ""
            figure_start = html_text.rfind("<figure", 0, match.start())
            figure_end = html_text.find("</figure>", match.end())
            if figure_start != -1 and figure_end != -1:
                cap = _FIGCAPTION_RE.search(html_text[figure_start:figure_end])
                if cap:
                    caption = _strip_tags(cap.group(1))
            found = {**attrs, "_caption": caption}
            break
    if found is None:
        return {"found": False, "alt": None, "title": None, "caption": None, "page_url": page_url}
    return {
        "found": True,
        "alt": found.get("alt") or None,
        "title": found.get("title") or None,
        "caption": found.get("_caption") or None,
        "page_url": page_url,
    }


def media_image_context_page_extract(
    page_url: str, image_url: str, window_chars: int = 500,
    fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Extrai texto ao redor da imagem na página pública onde aparece.

    Busca a página, encontra a ocorrência da URL/nome da imagem no
    texto visível e devolve uma janela de ``window_chars`` caracteres
    em volta dela, mais o título da página. Útil para entender o
    contexto de publicação de uma imagem.
    """
    page_url = _require_url(page_url, "page_url")
    image_url = _require_url(image_url, "image_url")
    if isinstance(window_chars, bool) or not isinstance(window_chars, int) or not 50 <= window_chars <= 5000:
        raise ValidationError("window_chars tem de ser um inteiro entre 50 e 5000")
    html_text = _fetch_page(page_url, _resolve_fetcher(fetcher))
    title_match = _TITLE_RE.search(html_text)
    title = _strip_tags(title_match.group(1)) if title_match else None
    visible = _strip_tags(html_text)
    filename = image_url.rsplit("/", 1)[-1].split("?", 1)[0]
    position = visible.find(image_url)
    if position == -1 and filename:
        position = visible.find(filename)
    if position == -1:
        return {"found": False, "context": None, "title": title, "page_url": page_url}
    start = max(0, position - window_chars // 2)
    end = min(len(visible), position + window_chars // 2)
    return {
        "found": True,
        "context": visible[start:end],
        "title": title,
        "page_url": page_url,
    }


def media_image_first_seen_wayback(
    image_url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Primeira aparição conhecida da imagem no arquivo da web.

    Consulta o índice CDX do Wayback Machine (sem chave) pela URL da
    imagem e devolve a captura mais antiga (``first_seen`` em ISO 8601,
    URL original e código HTTP da captura). Sem capturas, ``found`` é
    False.
    """
    image_url = _require_url(image_url, "image_url")
    query = urlencode({"url": image_url, "output": "json", "limit": "1", "filter": "statuscode:200"})
    url = f"https://web.archive.org/cdx/search/cdx?{query}"
    payload = _fetch_json(url, ["web.archive.org"], _resolve_fetcher(fetcher))
    if not isinstance(payload, list) or len(payload) < 2:
        return {"found": False, "first_seen": None, "original": None, "statuscode": None, "image_url": image_url}
    row = payload[1]
    if not isinstance(row, list) or len(row) < 3:
        return {"found": False, "first_seen": None, "original": None, "statuscode": None, "image_url": image_url}
    timestamp = str(row[0])
    try:
        moment = datetime.strptime(timestamp, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        first_seen = moment.isoformat().replace("+00:00", "Z")
    except ValueError:
        first_seen = timestamp
    return {
        "found": True,
        "first_seen": first_seen,
        "original": str(row[1]),
        "statuscode": str(row[2]),
        "image_url": image_url,
    }


def media_image_copy_detection_hash(
    image: Any, corpus: list[dict[str, Any]], max_distance: int = 5
) -> dict[str, Any]:
    """Compara hash perceptual da imagem com corpus local do operador.

    Calcula aHash e dHash da imagem (ver ``osint_media``) e casa contra
    um corpus local de ``{hash, label, ...}`` (aHash ou dHash, 64 bits
    hex). Devolve os registos com distância de Hamming até
    ``max_distance``. O corpus é fornecido pelo operador; nada sai da
    máquina.
    """
    pixels = _image_pixels(image)
    if not isinstance(corpus, (list, tuple)):
        raise ValidationError("corpus tem de ser uma lista")
    if isinstance(max_distance, bool) or not isinstance(max_distance, int) or not 0 <= max_distance <= 64:
        raise ValidationError("max_distance tem de ser um inteiro entre 0 e 64")
    image_dict = {"pixels": pixels}
    ahash = image_average_hash(image_dict)
    dhash = image_difference_hash(image_dict)
    matches: list[dict[str, Any]] = []
    for record in corpus:
        if not isinstance(record, dict):
            continue
        other = record.get("hash") or record.get("ahash") or record.get("dhash")
        if not isinstance(other, str):
            continue
        try:
            if record.get("hash_type") == "dhash":
                distance = hamming_distance(dhash, other)
            else:
                distance = hamming_distance(ahash, other)
        except ValidationError:
            continue
        if distance <= max_distance:
            entry = dict(record)
            entry["distance"] = distance
            matches.append(entry)
    matches.sort(key=lambda item: item["distance"])
    return {
        "ahash": ahash,
        "dhash": dhash,
        "matches": matches,
        "found": bool(matches),
    }


# ---------------------------------------------------------------------------
# Vídeo (boxes MP4/MOV)


_MP4_CONTAINER_BOXES = {"moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "udta", "meta", "ilst"}


def _mp4_time(value: int) -> str | int:
    """Segundos desde 1904-01-01 (época MP4) para ISO 8601 UTC."""
    if value == 0:
        return 0
    try:
        moment = datetime(1904, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=value)
    except (OverflowError, ValueError):
        return value
    return moment.isoformat().replace("+00:00", "Z")


def _mp4_parse_boxes(data: bytes, start: int, end: int, depth: int = 0) -> list[dict[str, Any]]:
    """Parse recursivo de boxes MP4 devolvendo o corpo de cada box."""
    boxes: list[dict[str, Any]] = []
    pos = start
    while pos + 8 <= end:
        size32, box_type_raw = struct.unpack_from(">I4s", data, pos)
        box_type = box_type_raw.decode("latin-1")
        header = 8
        if size32 == 1:
            if pos + 16 > end:
                break
            size = struct.unpack_from(">Q", data, pos + 8)[0]
            header = 16
        elif size32 == 0:
            size = end - pos
        else:
            size = size32
        if size < header or pos + size > end:
            break
        body_start = pos + header
        body_end = pos + size
        item: dict[str, Any] = {
            "type": box_type, "size": size, "offset": pos,
            "body": data[body_start:body_end], "children": [],
        }
        if box_type in _MP4_CONTAINER_BOXES and depth < 8:
            child_start = body_start + 4 if box_type == "meta" else body_start
            item["children"] = _mp4_parse_boxes(data, child_start, body_end, depth + 1)
        boxes.append(item)
        pos += size
    return boxes


def _mp4_find_all(boxes: list[dict[str, Any]], box_type: str) -> list[dict[str, Any]]:
    """Todos os boxes de um tipo, em profundidade."""
    found: list[dict[str, Any]] = []
    for box in boxes:
        if box["type"] == box_type:
            found.append(box)
        found.extend(_mp4_find_all(box["children"], box_type))
    return found


def _mp4_find_first(boxes: list[dict[str, Any]], box_type: str) -> dict[str, Any] | None:
    """Primeiro box de um tipo, em profundidade."""
    found = _mp4_find_all(boxes, box_type)
    return found[0] if found else None


def _mp4_header_fields(body: bytes) -> dict[str, Any]:
    """Campos de um box mvhd/mdhd (versão 0 ou 1)."""
    if len(body) < 4:
        return {}
    version = body[0]
    try:
        if version == 1:
            if len(body) < 32:
                return {"version": version}
            creation, modification, timescale, duration = struct.unpack_from(">QQIQ", body, 4)
        else:
            if len(body) < 20:
                return {"version": version}
            creation, modification, timescale, duration = struct.unpack_from(">IIII", body, 4)
    except struct.error:
        return {"version": version}
    return {
        "version": version,
        "creation_time": _mp4_time(creation),
        "modification_time": _mp4_time(modification),
        "timescale": timescale,
        "duration": duration,
        "duration_seconds": (duration / timescale) if timescale else None,
    }


def _mp4_top_boxes(data: bytes) -> list[dict[str, Any]]:
    """Boxes de topo de um MP4/MOV (exige o box ``ftyp`` ou ``moov``)."""
    data = _require_bytes(data)
    boxes = _mp4_parse_boxes(data, 0, len(data))
    types = {box["type"] for box in boxes}
    if "ftyp" not in types and "moov" not in types and "mdat" not in types:
        raise ValidationError("não é um MP4/MOV (faltam os boxes ftyp/moov)")
    return boxes


def media_video_duration_extract(data: bytes) -> dict[str, Any]:
    """Duração do vídeo a partir dos boxes MP4 e MOV.

    Lê ``mvhd`` (duração do ficheiro) e cada ``mdhd`` (duração por
    faixa). Devolve ``duration_seconds`` (do mvhd), ``timescale`` e a
    lista de durações por faixa.
    """
    boxes = _mp4_top_boxes(data)
    mvhd = _mp4_find_first(boxes, "mvhd")
    if mvhd is None:
        raise ValidationError("MP4 sem box mvhd")
    fields = _mp4_header_fields(mvhd["body"])
    tracks: list[dict[str, Any]] = []
    for mdhd in _mp4_find_all(boxes, "mdhd"):
        track_fields = _mp4_header_fields(mdhd["body"])
        tracks.append({"duration_seconds": track_fields.get("duration_seconds"), "timescale": track_fields.get("timescale")})
    return {
        "duration_seconds": fields.get("duration_seconds"),
        "timescale": fields.get("timescale"),
        "duration": fields.get("duration"),
        "tracks": tracks,
    }


def media_video_keyframe_offsets(data: bytes) -> dict[str, Any]:
    """Lista offsets de quadros-chave do vídeo para amostragem.

    Lê o box ``stss`` (sync samples) de cada faixa de vídeo e devolve
    os números de amostra dos quadros-chave, com a contagem por faixa.
    Sem ``stss``, a faixa é marcada como sem índice de keyframes.
    """
    boxes = _mp4_top_boxes(data)
    tracks: list[dict[str, Any]] = []
    for trak in _mp4_find_all(boxes, "trak"):
        stss = _mp4_find_first(trak["children"], "stss")
        samples: list[int] = []
        if stss is not None and len(stss["body"]) >= 8:
            try:
                count = struct.unpack_from(">I", stss["body"], 4)[0]
                if count <= 1_000_000 and len(stss["body"]) >= 8 + count * 4:
                    samples = list(struct.unpack_from(f">{count}I", stss["body"], 8))
            except struct.error:
                samples = []
        tracks.append({"keyframe_samples": samples, "keyframe_count": len(samples)})
    return {"tracks": tracks, "total_keyframes": sum(track["keyframe_count"] for track in tracks)}


def media_video_audio_track_list(data: bytes) -> dict[str, Any]:
    """Lista faixas de áudio e vídeo de um MP4 ou MOV.

    Percorre os ``trak`` e lê o ``hdlr`` (tipo: ``vide``, ``soun``,
    ``text``...) e o ``mdhd`` (duração e timescale) de cada faixa.
    """
    boxes = _mp4_top_boxes(data)
    tracks: list[dict[str, Any]] = []
    for index, trak in enumerate(_mp4_find_all(boxes, "trak")):
        hdlr = _mp4_find_first(trak["children"], "hdlr")
        mdhd = _mp4_find_first(trak["children"], "mdhd")
        handler = None
        if hdlr is not None and len(hdlr["body"]) >= 12:
            handler = hdlr["body"][8:12].decode("latin-1", errors="replace")
        fields = _mp4_header_fields(mdhd["body"]) if mdhd is not None else {}
        tracks.append({
            "index": index,
            "handler_type": handler,
            "kind": {"vide": "video", "soun": "audio", "text": "subtitle", "sbtl": "subtitle"}.get(handler, "other"),
            "duration_seconds": fields.get("duration_seconds"),
            "timescale": fields.get("timescale"),
        })
    return {"tracks": tracks, "video_tracks": sum(1 for t in tracks if t["kind"] == "video"),
            "audio_tracks": sum(1 for t in tracks if t["kind"] == "audio")}


def media_video_creation_time_extract(data: bytes) -> dict[str, Any]:
    """Data de criação registrada nos metadados do vídeo.

    Lê ``creation_time`` do ``mvhd`` e de cada ``mdhd``. Devolve a data
    do ficheiro e as datas por faixa (ISO 8601 UTC).
    """
    boxes = _mp4_top_boxes(data)
    mvhd = _mp4_find_first(boxes, "mvhd")
    if mvhd is None:
        raise ValidationError("MP4 sem box mvhd")
    fields = _mp4_header_fields(mvhd["body"])
    tracks = [
        {"creation_time": _mp4_header_fields(mdhd["body"]).get("creation_time")}
        for mdhd in _mp4_find_all(boxes, "mdhd")
    ]
    return {"creation_time": fields.get("creation_time"), "modification_time": fields.get("modification_time"), "tracks": tracks}


def _mp4_meta_items(boxes: list[dict[str, Any]]) -> dict[str, Any]:
    """Itens de metadados de um MP4: chaves ``©xyz`` e ``data`` do ``meta``.

    Devolve ``{chave: valor}`` para chaves de 4 bytes (``©mak``, ``©mod``,
    ``©xyz``, ``com.apple.quicktime.location.ISO6709``...) e o conteúdo
    de ``covr`` (capa) em separado, em bytes.
    """
    items: dict[str, Any] = {}
    cover: bytes | None = None
    for meta in _mp4_find_all(boxes, "meta"):
        ilst = _mp4_find_first(meta["children"], "ilst")
        if ilst is None:
            continue
        for item in ilst["children"]:
            key = item["type"]
            for data_box in _mp4_parse_boxes(item["body"], 0, len(item["body"])):
                if data_box["type"] != "data" or len(data_box["body"]) < 8:
                    continue
                payload = data_box["body"][8:]
                if key == "covr":
                    cover = bytes(payload)
                    continue
                try:
                    items[key] = payload.decode("utf-8", errors="replace")
                except UnicodeDecodeError:
                    items[key] = payload.decode("latin-1", errors="replace")
    # udta livre: filhos são boxes (ex. ©mak) que contêm um box data.
    for udta in _mp4_find_all(boxes, "udta"):
        for child in _mp4_parse_boxes(udta["body"], 0, len(udta["body"])):
            if child["type"] not in ("\xa9mak", "\xa9mod", "\xa9xyz", "\xa9day", "\xa9too"):
                continue
            for data_box in _mp4_parse_boxes(child["body"], 0, len(child["body"])):
                if data_box["type"] == "data" and len(data_box["body"]) >= 8:
                    text = data_box["body"][8:]
                    items.setdefault(child["type"], text.decode("utf-8", errors="replace").strip("\x00").strip())
                    break
            else:
                text = child["body"].decode("utf-8", errors="replace").strip("\x00").strip()
                if text:
                    items.setdefault(child["type"], text)
    if cover is not None:
        items["__covr_bytes__"] = cover
    return items


def media_video_device_make_extract(data: bytes) -> dict[str, Any]:
    """Fabricante e modelo registrados nos metadados do vídeo.

    Lê ``©mak``/``©mod`` (e as chaves de localização da Apple) dos
    boxes ``meta``/``udta``. Devolve ``make``, ``model`` e ``encoder``
    (``©too``) quando presentes.
    """
    boxes = _mp4_top_boxes(data)
    items = _mp4_meta_items(boxes)
    return {
        "found": bool(items.get("\xa9mak") or items.get("\xa9mod")),
        "make": items.get("\xa9mak"),
        "model": items.get("\xa9mod"),
        "encoder": items.get("\xa9too"),
        "all_items": {key: value for key, value in items.items() if not key.startswith("__")},
    }


def media_video_location_from_metadata(data: bytes) -> dict[str, Any]:
    """Localização registrada nos metadados do vídeo.

    Lê a chave ``©xyz`` ou ``com.apple.quicktime.location.ISO6709``
    (formato ISO 6709, ex. ``+23.5505-046.6333/``) dos boxes
    ``meta``/``udta`` e devolve latitude/longitude decimais.
    """
    boxes = _mp4_top_boxes(data)
    items = _mp4_meta_items(boxes)
    raw = items.get("\xa9xyz") or items.get("com.apple.quicktime.location.ISO6709")
    if not isinstance(raw, str):
        return {"found": False, "latitude": None, "longitude": None, "raw": None}
    match = re.match(r"\s*([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)", raw)
    if not match:
        return {"found": False, "latitude": None, "longitude": None, "raw": raw}
    try:
        lat, lon = float(match.group(1)), float(match.group(2))
    except ValueError:
        return {"found": False, "latitude": None, "longitude": None, "raw": raw}
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return {"found": False, "latitude": None, "longitude": None, "raw": raw}
    return {"found": True, "latitude": lat, "longitude": lon, "raw": raw}


def media_video_thumbnail_extract(data: bytes) -> dict[str, Any]:
    """Extrai imagem de capa embutida no vídeo.

    Lê o item ``covr`` do box ``meta``/``ilst`` e devolve os bytes da
    capa, o tamanho e o SHA-256. Sem capa, ``found`` é False.
    """
    boxes = _mp4_top_boxes(data)
    items = _mp4_meta_items(boxes)
    cover = items.get("__covr_bytes__")
    if not isinstance(cover, bytes) or not cover:
        return {"found": False, "thumbnail_bytes": None, "size": 0, "sha256": None, "format": None}
    return {
        "found": True,
        "thumbnail_bytes": cover,
        "size": len(cover),
        "sha256": hashlib.sha256(cover).hexdigest(),
        "format": media_file_type_identify(cover).get("format"),
    }


# ---------------------------------------------------------------------------
# Áudio


def _id3_syncsafe(value: bytes) -> int:
    """Inteiro syncsafe (7 bits por byte) de uma tag ID3v2."""
    result = 0
    for byte in value:
        result = (result << 7) | (byte & 0x7F)
    return result


def _parse_id3v2(data: bytes) -> dict[str, Any]:
    """Parse de tag ID3v2 (frames de texto T*, APIC e comentário)."""
    if data[:3] != b"ID3" or len(data) < 10:
        return {}
    version = data[3]
    size = _id3_syncsafe(data[6:10])
    body = data[10 : 10 + size]
    fields: dict[str, Any] = {"format": "mp3", "id3_version": f"2.{version}", "tags": {}}
    pos = 0
    while pos + 10 <= len(body):
        frame_id = body[pos : pos + 4].decode("latin-1", errors="replace")
        if frame_id.strip("\x00").strip() == "" or not re.match(r"^[A-Z0-9]{4}$", frame_id):
            break
        if version == 4:
            frame_size = _id3_syncsafe(body[pos + 4 : pos + 8])
        else:
            frame_size = struct.unpack_from(">I", body, pos + 4)[0]
        frame_body = body[pos + 10 : pos + 10 + frame_size]
        if len(frame_body) < frame_size:
            break
        if frame_id.startswith("T") and frame_id != "TXXX" and frame_body:
            encoding = frame_body[0]
            text_bytes = frame_body[1:]
            if encoding == 1:
                text = text_bytes.decode("utf-16", errors="replace")
            elif encoding == 2:
                text = text_bytes.decode("utf-16-be", errors="replace")
            elif encoding == 3:
                text = text_bytes.decode("utf-8", errors="replace")
            else:
                text = text_bytes.decode("latin-1", errors="replace")
            fields["tags"][frame_id] = text.strip("\x00").strip()
        elif frame_id == "APIC":
            fields["tags"]["has_cover"] = True
        elif frame_id == "COMM" and len(frame_body) > 4:
            fields["tags"]["comment"] = frame_body[4:].decode("latin-1", errors="replace").strip("\x00")
        pos += 10 + frame_size
    return fields


def _parse_id3v1(data: bytes) -> dict[str, Any]:
    """Parse da tag ID3v1 (últimos 128 bytes do ficheiro)."""
    if len(data) < 128 or data[-128:-125] != b"TAG":
        return {}
    tag = data[-128:]
    text = lambda start, end: tag[start:end].decode("latin-1", errors="replace").strip("\x00").strip()
    return {
        "format": "mp3",
        "id3_version": "1",
        "tags": {
            "title": text(3, 33), "artist": text(33, 63), "album": text(63, 93),
            "year": text(93, 97), "comment": text(97, 127),
        },
    }


def _parse_flac(data: bytes) -> dict[str, Any]:
    """Parse de metadados FLAC (STREAMINFO + Vorbis comment)."""
    if data[:4] != b"fLaC":
        return {}
    fields: dict[str, Any] = {"format": "flac", "tags": {}}
    pos = 4
    while pos + 4 <= len(data):
        header = data[pos]
        block_type = header & 0x7F
        last = bool(header & 0x80)
        length = int.from_bytes(data[pos + 1 : pos + 4], "big")
        body = data[pos + 4 : pos + 4 + length]
        if len(body) < length:
            break
        if block_type == 0 and len(body) >= 18:  # STREAMINFO
            min_block, max_block = struct.unpack_from(">HH", body, 0)
            sample_rate = int.from_bytes(body[10:13], "big") >> 4
            channels = ((body[12] >> 1) & 0x07) + 1
            bits = ((body[12] & 0x01) << 4 | (body[13] >> 4)) + 1
            total_samples = int.from_bytes(body[13:18], "big") & 0xFFFFFFFFF
            fields.update({
                "sample_rate": sample_rate, "channels": channels, "bits_per_sample": bits,
                "total_samples": total_samples,
                "duration_seconds": (total_samples / sample_rate) if sample_rate else None,
                "min_block_size": min_block, "max_block_size": max_block,
            })
        elif block_type == 4:  # Vorbis comment
            fields["tags"].update(_parse_vorbis_comment(body))
        pos += 4 + length
        if last:
            break
    return fields


def _parse_vorbis_comment(body: bytes) -> dict[str, str]:
    """Parse de um bloco Vorbis comment (``CHAVE=valor``)."""
    tags: dict[str, str] = {}
    try:
        pos = 0
        vendor_len = struct.unpack_from("<I", body, pos)[0]
        pos += 4 + vendor_len
        count = struct.unpack_from("<I", body, pos)[0]
        pos += 4
        for _ in range(count):
            if pos + 4 > len(body):
                break
            item_len = struct.unpack_from("<I", body, pos)[0]
            pos += 4
            item = body[pos : pos + item_len].decode("utf-8", errors="replace")
            pos += item_len
            if "=" in item:
                key, value = item.split("=", 1)
                tags[key.strip().upper()] = value.strip()
    except (struct.error, ValueError):
        pass
    return tags


def _parse_ogg_vorbis(data: bytes) -> dict[str, Any]:
    """Parse de comentário Vorbis dentro de um Ogg (primeiras páginas)."""
    if data[:4] != b"OggS":
        return {}
    fields: dict[str, Any] = {"format": "ogg", "tags": {}}
    pos = 0
    while pos + 27 <= len(data) and len(fields["tags"]) == 0:
        if data[pos : pos + 4] != b"OggS":
            break
        segments = data[pos + 26]
        header_end = pos + 27 + segments
        if header_end > len(data):
            break
        sizes = list(data[pos + 27 : header_end])
        body_start = header_end
        body_end = body_start + sum(sizes)
        body = data[body_start:body_end]
        if body[:7] == b"\x03vorbis" and len(body) > 7:
            fields["tags"].update(_parse_vorbis_comment(body[7:]))
            break
        pos = body_end
    return fields


def media_audio_metadata_parse(data: bytes) -> dict[str, Any]:
    """Parse de metadados ID3, FLAC e Vorbis de um áudio.

    Deteta o formato (MP3 com ID3v2/v1, FLAC, Ogg Vorbis) e devolve
    ``{format, tags, ...}`` com título, artista, álbum e campos
    técnicos quando presentes. Formatos sem tag devolvem ``tags`` vazio.
    """
    data = _require_bytes(data)
    if data[:3] == b"ID3":
        result = _parse_id3v2(data)
        if not result.get("tags"):
            result.update(_parse_id3v1(data))
        return result
    if data[:4] == b"fLaC":
        return _parse_flac(data)
    if data[:4] == b"OggS":
        return _parse_ogg_vorbis(data)
    if len(data) >= 128 and data[-128:-125] == b"TAG":
        return _parse_id3v1(data)
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return {"format": "wav", "tags": {}}
    raise ValidationError("formato de áudio não reconhecido (ID3/FLAC/Ogg/WAV)")


def _mp3_frame_bitrate(data: bytes) -> int | None:
    """Taxa de bits do primeiro frame MP3 (MPEG1 Layer III)."""
    _bitrates = [None, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, None]
    pos = 0
    if data[:3] == b"ID3" and len(data) >= 10:
        pos = 10 + _id3_syncsafe(data[6:10])
    while pos + 4 <= len(data):
        if data[pos] == 0xFF and (data[pos + 1] & 0xE0) == 0xE0:
            version_bits = (data[pos + 1] >> 3) & 0x03
            layer_bits = (data[pos + 1] >> 1) & 0x03
            if version_bits == 3 and layer_bits == 1:  # MPEG1, Layer III
                index = (data[pos + 2] >> 4) & 0x0F
                return _bitrates[index]
            return None
        pos += 1
        if pos > 65536:
            return None
    return None


def media_audio_duration_estimate(data: bytes) -> dict[str, Any]:
    """Estima duração do áudio por taxa de bits e tamanho.

    FLAC usa o total de amostras do STREAMINFO (exato); MP3 usa o
    primeiro frame ou a média tamanho/bitrate; sem bitrate, devolve
    ``duration_seconds`` None e o motivo.
    """
    data = _require_bytes(data)
    parsed = media_audio_metadata_parse(data)
    fmt = parsed.get("format")
    if fmt == "flac" and parsed.get("duration_seconds") is not None:
        return {"format": "flac", "duration_seconds": parsed["duration_seconds"], "method": "streaminfo", "bitrate_kbps": None}
    bitrate = _mp3_frame_bitrate(data) if fmt == "mp3" else None
    if bitrate:
        seconds = (len(data) * 8) / (bitrate * 1000)
        return {"format": fmt, "duration_seconds": round(seconds, 2), "method": "size/bitrate", "bitrate_kbps": bitrate}
    if fmt == "flac":
        return {"format": "flac", "duration_seconds": None, "method": "unknown", "bitrate_kbps": None}
    return {"format": fmt, "duration_seconds": None, "method": "unknown", "bitrate_kbps": bitrate}


def media_audio_bitrate_profile(data: bytes) -> dict[str, Any]:
    """Perfil de taxa de bits e codificador do áudio.

    Devolve formato, taxa de bits (MP3) ou taxa de amostragem/canais/
    bits por amostra (FLAC), e o codificador registado nas tags
    (``ENCODER``/``ENCODEDBY``) quando presente.
    """
    data = _require_bytes(data)
    parsed = media_audio_metadata_parse(data)
    tags = parsed.get("tags", {}) if isinstance(parsed.get("tags"), dict) else {}
    encoder = tags.get("ENCODER") or tags.get("ENCODEDBY") or tags.get("TENC")
    return {
        "format": parsed.get("format"),
        "bitrate_kbps": _mp3_frame_bitrate(data) if parsed.get("format") == "mp3" else None,
        "sample_rate": parsed.get("sample_rate"),
        "channels": parsed.get("channels"),
        "bits_per_sample": parsed.get("bits_per_sample"),
        "encoder": encoder,
    }


def media_audio_recording_device_signals(data: bytes) -> dict[str, Any]:
    """Sinais de dispositivo de gravação nos metadados do áudio.

    Procura nas tags indícios de origem: codificador, software de
    gravação, data de gravação e campos de dispositivo (ex. tags de
    gravadores de voz). Devolve os sinais encontrados e ``signals``.
    """
    data = _require_bytes(data)
    parsed = media_audio_metadata_parse(data)
    tags = parsed.get("tags", {}) if isinstance(parsed.get("tags"), dict) else {}
    signals: list[str] = []
    device_hints: dict[str, Any] = {}
    for key, value in tags.items():
        upper = str(key).upper()
        if upper in ("ENCODER", "ENCODEDBY", "TENC"):
            signals.append(f"codificador: {value}")
            device_hints["encoder"] = value
        if upper in ("DATE", "TYER", "TDRC", "RECORDINGDATE"):
            signals.append(f"data de gravação: {value}")
            device_hints["recording_date"] = value
        if "DEVICE" in upper or "RECORDER" in upper or "MAKE" in upper:
            signals.append(f"dispositivo: {key}={value}")
            device_hints[key.lower()] = value
    return {
        "format": parsed.get("format"),
        "signals": signals,
        "device_hints": device_hints,
        "has_device_signal": bool(signals),
    }


# ---------------------------------------------------------------------------
# Imagens embutidas em documentos


def media_embedded_image_list(data: bytes) -> dict[str, Any]:
    """Lista imagens embutidas em PDF e documentos Office.

    PDF: conta objetos ``/Subtype /Image`` e extrai largura/altura/
    bits por componente quando presentes no dicionário. Office
    (DOCX/XLSX/PPTX, ZIP): lista os ficheiros em ``*/media/*`` com
    tamanho. Devolve ``{container, images}``.
    """
    data = _require_bytes(data)
    if data[:5] == b"%PDF-":
        images: list[dict[str, Any]] = []
        for match in re.finditer(rb"/Subtype\s*/Image\b", data):
            window = data[max(0, match.start() - 600) : match.end() + 200]
            width = re.search(rb"/Width\s+(\d+)", window)
            height = re.search(rb"/Height\s+(\d+)", window)
            bpc = re.search(rb"/BitsPerComponent\s+(\d+)", window)
            colorspace = re.search(rb"/ColorSpace\s*/(\w+)", window)
            images.append({
                "width": int(width.group(1)) if width else None,
                "height": int(height.group(1)) if height else None,
                "bits_per_component": int(bpc.group(1)) if bpc else None,
                "colorspace": colorspace.group(1).decode("latin-1") if colorspace else None,
            })
        return {"container": "pdf", "images": images, "count": len(images)}
    if data[:4] == b"PK\x03\x04":
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ValidationError("ficheiro ZIP/Office inválido") from exc
        images = [
            {"name": info.filename, "size": info.file_size}
            for info in archive.infolist()
            if "/media/" in info.filename
            and info.filename.lower().rsplit(".", 1)[-1] in ("png", "jpg", "jpeg", "gif", "bmp", "emf", "wmf", "svg")
        ]
        return {"container": "office", "images": images, "count": len(images)}
    raise ValidationError("contentor não reconhecido (esperado PDF ou documento Office ZIP)")


# ---------------------------------------------------------------------------
# Geoint


def media_geoint_landmark_match_text(
    description: str, limit: int = 5, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Casa descrição textual de marcos com dados do OpenStreetMap.

    Pesquisa a descrição no Nominatim (fonte pública, sem chave) e
    devolve os candidatos com nome, tipo, latitude e longitude. É
    geocodificação de texto livre: os resultados são sugestões a
    confirmar, não uma identificação.
    """
    description = _require_text(description, "description")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10:
        raise ValidationError("limit tem de ser um inteiro entre 1 e 10")
    query = urlencode({"q": description, "format": "json", "limit": str(limit), "addressdetails": "1"})
    url = f"https://nominatim.openstreetmap.org/search?{query}"
    payload = _fetch_json(url, ["nominatim.openstreetmap.org"], _resolve_fetcher(fetcher))
    if not isinstance(payload, list):
        raise ValidationError("resposta do Nominatim em formato inesperado")
    results = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        try:
            lat, lon = float(item["lat"]), float(item["lon"])
        except (KeyError, TypeError, ValueError):
            continue
        results.append({
            "name": str(item.get("display_name") or ""),
            "type": str(item.get("type") or item.get("category") or ""),
            "latitude": lat,
            "longitude": lon,
        })
    return {"description": description, "results": results, "count": len(results)}


def _angle_difference(a: float, b: float) -> float:
    """Menor diferença absoluta entre dois ângulos (0-360)."""
    return abs((a - b + 180.0) % 360.0 - 180.0)


def media_geoint_shadow_direction_check(
    lat: float, lon: float, when: datetime, observed_shadow_azimuth: float,
    tolerance_degrees: float = 15.0
) -> dict[str, Any]:
    """Verifica se a direção das sombras bate com horário declarado.

    A sombra aponta para o lado oposto ao Sol (azimute solar + 180°).
    Compara o azimute da sombra observado na foto com o esperado para
    a data/hora/local declarados (algoritmo solar NOAA, offline).
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if not isinstance(when, datetime):
        raise ValidationError("when tem de ser um datetime")
    try:
        observed = float(observed_shadow_azimuth)
    except (TypeError, ValueError) as exc:
        raise ValidationError("observed_shadow_azimuth tem de ser um número") from exc
    if not 0.0 <= observed < 360.0:
        raise ValidationError("observed_shadow_azimuth tem de estar em [0, 360)")
    if not isinstance(tolerance_degrees, (int, float)) or isinstance(tolerance_degrees, bool) or not 0 < tolerance_degrees <= 90:
        raise ValidationError("tolerance_degrees tem de estar em (0, 90]")
    solar = solar_azimuth(lat_f, lon_f, when)
    expected_shadow = (solar["azimuth"] + 180.0) % 360.0
    difference = _angle_difference(observed, expected_shadow)
    return {
        "solar_azimuth": solar["azimuth"],
        "solar_elevation": solar["elevation"],
        "expected_shadow_azimuth": round(expected_shadow, 2),
        "observed_shadow_azimuth": observed,
        "difference_degrees": round(difference, 2),
        "consistent": difference <= tolerance_degrees,
    }


def media_geoint_sun_position_verify(
    lat: float, lon: float, when: datetime,
    declared_azimuth: float | None = None, declared_elevation: float | None = None,
    tolerance_degrees: float = 10.0
) -> dict[str, Any]:
    """Verifica posição do sol contra data, hora e local declarados.

    Calcula azimute e elevação solares (NOAA, offline) e compara com
    os valores declarados pelo operador (medidos na foto). Sem valores
    declarados, devolve só a posição calculada.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if not isinstance(when, datetime):
        raise ValidationError("when tem de ser um datetime")
    if not isinstance(tolerance_degrees, (int, float)) or isinstance(tolerance_degrees, bool) or not 0 < tolerance_degrees <= 90:
        raise ValidationError("tolerance_degrees tem de estar em (0, 90]")
    solar = solar_azimuth(lat_f, lon_f, when)
    result: dict[str, Any] = {
        "computed_azimuth": solar["azimuth"],
        "computed_elevation": solar["elevation"],
        "declared_azimuth": declared_azimuth,
        "declared_elevation": declared_elevation,
        "consistent": None,
        "differences": {},
    }
    differences: dict[str, float] = {}
    if declared_azimuth is not None:
        try:
            declared_azimuth_f = float(declared_azimuth)
        except (TypeError, ValueError) as exc:
            raise ValidationError("declared_azimuth tem de ser um número") from exc
        differences["azimuth"] = round(_angle_difference(declared_azimuth_f, solar["azimuth"]), 2)
    if declared_elevation is not None:
        try:
            declared_elevation_f = float(declared_elevation)
        except (TypeError, ValueError) as exc:
            raise ValidationError("declared_elevation tem de ser um número") from exc
        differences["elevation"] = round(abs(declared_elevation_f - solar["elevation"]), 2)
    result["differences"] = differences
    if differences:
        result["consistent"] = all(value <= tolerance_degrees for value in differences.values())
    return result


def media_geoint_weather_consistency(
    lat: float, lon: float, date: str, declared_weather: str,
    fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Compara clima da foto com clima histórico público da data e local.

    Consulta o arquivo Open-Meteo (sem chave) para o dia e devolve
    precipitação, temperaturas e código de tempo observados, com um
    veredicto simples contra o clima declarado (``chuva``, ``sol``,
    ``nublado`` ou ``neve``).
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if not isinstance(date, str) or not re.match(r"^\d{4}-\d{2}-\d{2}$", date.strip()):
        raise ValidationError("date tem de estar no formato YYYY-MM-DD")
    declared = _require_text(declared_weather, "declared_weather").lower()
    query = urlencode({
        "latitude": str(lat_f), "longitude": str(lon_f),
        "start_date": date.strip(), "end_date": date.strip(),
        "daily": "temperature_2m_max,temperature_2m_min,precipitation_sum,weathercode",
        "timezone": "UTC",
    })
    url = f"https://archive-api.open-meteo.com/v1/archive?{query}"
    payload = _fetch_json(url, ["archive-api.open-meteo.com"], _resolve_fetcher(fetcher))
    daily = payload.get("daily") if isinstance(payload, dict) else None
    if not isinstance(daily, dict) or not daily.get("time"):
        return {"found": False, "date": date.strip(), "declared_weather": declared,
                "observed": None, "consistent": None}
    observed = {
        "temperature_max_c": daily.get("temperature_2m_max", [None])[0],
        "temperature_min_c": daily.get("temperature_2m_min", [None])[0],
        "precipitation_mm": daily.get("precipitation_sum", [None])[0],
        "weathercode": daily.get("weathercode", [None])[0],
    }
    precipitation = observed["precipitation_mm"]
    code = observed["weathercode"]
    rainy = (isinstance(precipitation, (int, float)) and precipitation > 0.5) or (
        isinstance(code, int) and code in (51, 53, 55, 56, 57, 61, 63, 65, 66, 67, 80, 81, 82, 95, 96, 99)
    )
    snowy = isinstance(code, int) and code in (71, 73, 75, 77, 85, 86)
    cloudy = isinstance(code, int) and code in (2, 3)
    sunny = isinstance(code, int) and code in (0, 1)
    verdict: bool | None = None
    if "chuv" in declared:
        verdict = rainy
    elif "sol" in declared or "ensolarado" in declared or "limpo" in declared:
        verdict = sunny and not rainy
    elif "nubl" in declared or "nuvem" in declared:
        verdict = cloudy or (not sunny and not rainy)
    elif "nev" in declared:
        verdict = snowy
    return {
        "found": True, "date": date.strip(), "declared_weather": declared,
        "observed": observed, "consistent": verdict,
    }


def media_geoint_vegetation_season_signal(image: Any) -> dict[str, Any]:
    """Sinal de estação do ano pela vegetação visível na imagem.

    Mede a fração de pixels "verdes" (G claramente acima de R e B).
    Muita vegetação verde sugere primavera/verão; pouca sugere
    outono/inverno ou ambiente urbano/árido. É um sinal fraco, a cruzar
    com data e local — nunca uma prova isolada.
    """
    pixels = _image_pixels(image)
    height = len(pixels)
    width = len(pixels[0])
    total = width * height
    green = 0
    for row in pixels:
        for pixel in row:
            values = tuple(pixel) if isinstance(pixel, (list, tuple)) else (pixel,)
            if len(values) >= 3:
                red, green_v, blue = float(values[0]), float(values[1]), float(values[2])
                if green_v > red + 15 and green_v > blue + 15:
                    green += 1
    fraction = green / total if total else 0.0
    if fraction >= 0.25:
        signal = "vegetação verde abundante — compatível com primavera/verão"
    elif fraction >= 0.05:
        signal = "alguma vegetação verde — sinal fraco"
    else:
        signal = "pouca ou nenhuma vegetação verde — compatível com outono/inverno ou área sem vegetação"
    return {
        "green_fraction": round(fraction, 4),
        "green_pixels": green,
        "total_pixels": total,
        "signal": signal,
    }


def media_geoint_street_view_url_build(lat: float, lon: float) -> dict[str, str]:
    """Monta URL pública de Street View e Mapillary para a coordenada.

    Só monta as URLs — não faz nenhuma requisição. Google Maps com a
    ação de panorama e Mapillary com o mapa centrado na coordenada.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    return {
        "google_street_view": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat_f},{lon_f}",
        "google_maps": f"https://www.google.com/maps/@{lat_f},{lon_f},17z",
        "mapillary": f"https://www.mapillary.com/app/?lat={lat_f}&lng={lon_f}&z=17",
    }


def media_geoint_mapillary_search_url(lat: float, lon: float, zoom: int = 17) -> str:
    """Monta URL de busca pública no Mapillary para a coordenada.

    Só monta a URL — não faz nenhuma requisição.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if isinstance(zoom, bool) or not isinstance(zoom, int) or not 0 <= zoom <= 20:
        raise ValidationError("zoom tem de ser um inteiro entre 0 e 20")
    return f"https://www.mapillary.com/app/?lat={lat_f}&lng={lon_f}&z={zoom}&focus=map"


def media_geoint_osm_nearby_pois(
    lat: float, lon: float, radius_m: int = 500, limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Pontos de interesse próximos da coordenada via Overpass.

    Consulta a API Overpass (fonte pública, sem chave) por nós com
    ``amenity``, ``tourism``, ``shop`` ou ``leisure`` num raio dado.
    Devolve os POIs com nome, tipo e distância.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if isinstance(radius_m, bool) or not isinstance(radius_m, int) or not 10 <= radius_m <= 10000:
        raise ValidationError("radius_m tem de ser um inteiro entre 10 e 10000")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValidationError("limit tem de ser um inteiro entre 1 e 100")
    query = (
        f"[out:json][timeout:25];"
        f"(node[\"amenity\"](around:{radius_m},{lat_f},{lon_f});"
        f"node[\"tourism\"](around:{radius_m},{lat_f},{lon_f});"
        f"node[\"shop\"](around:{radius_m},{lat_f},{lon_f});"
        f"node[\"leisure\"](around:{radius_m},{lat_f},{lon_f}););out {limit};"
    )
    result = _resolve_fetcher(fetcher)(
        "https://overpass-api.de/api/interpreter",
        method="POST", body=query.encode("utf-8"),
        headers={"Content-Type": "text/plain"},
        allowed_hosts=["overpass-api.de"],
    )
    if result.status != 200:
        raise ValidationError(f"Overpass devolveu HTTP {result.status}")
    try:
        payload = json.loads(result.body.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise ValidationError("resposta do Overpass não é JSON válido") from exc
    pois: list[dict[str, Any]] = []
    for element in payload.get("elements", []) if isinstance(payload, dict) else []:
        if not isinstance(element, dict) or element.get("type") != "node":
            continue
        try:
            poi_lat, poi_lon = float(element["lat"]), float(element["lon"])
        except (KeyError, TypeError, ValueError):
            continue
        tags = element.get("tags") or {}
        kind = tags.get("amenity") or tags.get("tourism") or tags.get("shop") or tags.get("leisure") or ""
        pois.append({
            "name": tags.get("name"),
            "type": str(kind),
            "latitude": poi_lat,
            "longitude": poi_lon,
            "distance_m": round(_haversine_km(lat_f, lon_f, poi_lat, poi_lon) * 1000, 1),
        })
    pois.sort(key=lambda item: item["distance_m"])
    return {"latitude": lat_f, "longitude": lon_f, "radius_m": radius_m, "pois": pois[:limit], "count": len(pois)}


def media_geoint_osm_reverse_label(
    lat: float, lon: float, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Rótulo do lugar da coordenada via Nominatim.

    Geocodificação reversa pública (sem chave): devolve o nome de
    exibição e os componentes de endereço (rua, cidade, país) da
    coordenada. É um rótulo aproximado do mapa, não uma prova de
    presença.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    query = urlencode({"lat": str(lat_f), "lon": str(lon_f), "format": "json", "addressdetails": "1"})
    url = f"https://nominatim.openstreetmap.org/reverse?{query}"
    payload = _fetch_json(url, ["nominatim.openstreetmap.org"], _resolve_fetcher(fetcher))
    if not isinstance(payload, dict):
        raise ValidationError("resposta do Nominatim em formato inesperado")
    address = payload.get("address") or {}
    if not isinstance(address, dict):
        address = {}
    return {
        "latitude": lat_f,
        "longitude": lon_f,
        "display_name": payload.get("display_name"),
        "address": {key: str(value) for key, value in address.items()},
        "found": bool(payload.get("display_name")),
    }


def media_geoint_coordinate_precision_assess(lat: float, lon: float) -> dict[str, Any]:
    """Avalia precisão implícita nas casas decimais da coordenada.

    Cada casa decimal vale ~10x menos: 5 casas ≈ 1,1 m, 4 ≈ 11 m,
    3 ≈ 111 m. A contagem usa a representação decimal dada (strings
    preservam as casas; floats são formatados com repr). Devolve as
    casas decimais e a precisão aproximada em metros por eixo.
    """
    def _decimals(value: Any) -> int:
        # Conta as casas decimais como escritas (zeros à direita contam:
        # "22.90680" declara 5 casas de precisão).
        if isinstance(value, str):
            text = value.strip()
            if "." in text:
                return len(text.rsplit(".", 1)[1])
            return 0
        text = repr(float(value))
        if "." in text:
            return len(text.rsplit(".", 1)[1])
        return 0

    lat_dec = _decimals(lat)
    lon_dec = _decimals(lon)
    lat_f, lon_f = _require_lat_lon(lat, lon)
    # 1 grau de latitude ≈ 111 320 m; de longitude ≈ 111 320 * cos(lat).
    lat_precision = 111320.0 / (10 ** lat_dec)
    lon_precision = 111320.0 * max(0.01, abs(math.cos(math.radians(lat_f)))) / (10 ** lon_dec)
    return {
        "latitude": lat_f,
        "longitude": lon_f,
        "latitude_decimals": lat_dec,
        "longitude_decimals": lon_dec,
        "latitude_precision_m": round(lat_precision, 3),
        "longitude_precision_m": round(lon_precision, 3),
        "assessment": "precisa (≤ ~11 m)" if max(lat_precision, lon_precision) <= 11 else (
            "moderada (~100 m)" if max(lat_precision, lon_precision) <= 150 else "grosseira (> 100 m)"),
    }


def media_geoint_coordinate_rounding_detect(lat: float, lon: float) -> dict[str, Any]:
    """Detecta arredondamento suspeito nas coordenadas.

    Verifica se lat/lon são múltiplos exatos de 0,1 / 0,01 / 0,001 ou
    terminam em zeros redondos — padrão típico de coordenada digitada
    à mão ou truncada, não de GPS real.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    flags: list[str] = []
    for label, value in (("latitude", lat_f), ("longitude", lon_f)):
        for step, name in ((0.1, "0,1° (~11 km)"), (0.01, "0,01° (~1,1 km)"), (0.001, "0,001° (~111 m)")):
            scaled = value / step
            if abs(scaled - round(scaled)) < 1e-9:
                flags.append(f"{label} é múltiplo de {name}")
                break
    return {
        "latitude": lat_f,
        "longitude": lon_f,
        "rounded": bool(flags),
        "flags": flags,
    }


def media_geoint_distance_between_points(lat1: float, lon1: float, lat2: float, lon2: float) -> dict[str, Any]:
    """Distância haversine entre dois pontos de evidência.

    Devolve a distância em metros e quilómetros e os dois pontos
    validados. Cálculo offline (Terra esférica, raio 6 371 km).
    """
    lat1_f, lon1_f = _require_lat_lon(lat1, lon1)
    lat2_f, lon2_f = _require_lat_lon(lat2, lon2)
    km = _haversine_km(lat1_f, lon1_f, lat2_f, lon2_f)
    return {
        "point_a": {"latitude": lat1_f, "longitude": lon1_f},
        "point_b": {"latitude": lat2_f, "longitude": lon2_f},
        "distance_km": round(km, 3),
        "distance_m": round(km * 1000, 1),
    }


def media_geoint_travel_time_estimate(
    lat1: float, lon1: float, lat2: float, lon2: float, profile: str = "driving",
    fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Estima tempo de deslocamento entre pontos via OSRM público.

    Consulta o router público do OSRM (sem chave) com o perfil
    (``driving``, ``walking`` ou ``cycling``) e devolve distância e
    duração da rota. É uma estimativa de rede viária, não um registo
    de deslocamento real.
    """
    lat1_f, lon1_f = _require_lat_lon(lat1, lon1)
    lat2_f, lon2_f = _require_lat_lon(lat2, lon2)
    if profile not in ("driving", "walking", "cycling"):
        raise ValidationError("profile tem de ser driving, walking ou cycling")
    url = (
        f"https://router.project-osrm.org/route/v1/{profile}/"
        f"{lon1_f},{lat1_f};{lon2_f},{lat2_f}?overview=false"
    )
    payload = _fetch_json(url, ["router.project-osrm.org"], _resolve_fetcher(fetcher))
    routes = payload.get("routes") if isinstance(payload, dict) else None
    if not routes:
        return {"found": False, "distance_m": None, "duration_s": None, "profile": profile}
    route = routes[0]
    return {
        "found": True,
        "distance_m": route.get("distance"),
        "duration_s": route.get("duration"),
        "duration_minutes": round(route["duration"] / 60, 1) if isinstance(route.get("duration"), (int, float)) else None,
        "profile": profile,
    }


def media_geoint_elevation_lookup(
    lat: float, lon: float, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Elevação da coordenada via API pública de elevação.

    Consulta a API de elevação do Open-Meteo (sem chave) e devolve a
    altitude em metros. Sem dados, ``elevation_m`` é None.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    query = urlencode({"latitude": str(lat_f), "longitude": str(lon_f)})
    url = f"https://api.open-meteo.com/v1/elevation?{query}"
    payload = _fetch_json(url, ["api.open-meteo.com"], _resolve_fetcher(fetcher))
    elevation = payload.get("elevation") if isinstance(payload, dict) else None
    if isinstance(elevation, list):
        elevation = elevation[0] if elevation else None
    return {
        "latitude": lat_f,
        "longitude": lon_f,
        "elevation_m": float(elevation) if isinstance(elevation, (int, float)) else None,
    }


# Fuso horário estimado por longitude: 15° por hora. É uma aproximação —
# as fronteiras reais seguem decisões políticas, não meridianos.
def media_geoint_timezone_from_coords(lat: float, lon: float) -> dict[str, Any]:
    """Fuso horário da coordenada por tabela de fusos.

    Estima o desvio UTC a partir da longitude (15° por hora, centrado
    em Greenwich) e devolve ``utc_offset_hours`` e um rótulo
    ``UTC±HH:MM``. É uma estimativa offline: fusos reais têm fronteiras
    políticas e horário de verão, por isso o resultado deve ser
    confirmado numa base de fusos.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    offset = int(round(lon_f / 15.0))
    offset = max(-12, min(14, offset))
    sign = "+" if offset >= 0 else "-"
    label = f"UTC{sign}{abs(offset):02d}:00"
    return {
        "latitude": lat_f,
        "longitude": lon_f,
        "utc_offset_hours": offset,
        "timezone_label": label,
        "estimated": True,
        "note": "estimativa por longitude; fusos reais seguem fronteiras políticas",
    }


# Caixas delimitadoras aproximadas (graus) de países — só para triagem
# rápida offline; fronteiras reais são polígonos complexos.
_COUNTRY_BOXES: list[tuple[str, str, float, float, float, float]] = [
    ("Brasil", "BR", -33.75, -73.99, 5.27, -34.79),
    ("Portugal", "PT", 36.96, -9.50, 42.15, -6.19),
    ("Estados Unidos", "US", 18.91, -171.79, 71.36, -66.95),
    ("Canadá", "CA", 41.68, -141.00, 83.11, -52.62),
    ("México", "MX", 14.53, -117.13, 32.72, -86.81),
    ("Argentina", "AR", -55.05, -73.56, -21.78, -53.63),
    ("Chile", "CL", -56.00, -75.00, -17.50, -66.00),
    ("Colômbia", "CO", -4.23, -79.00, 12.44, -66.87),
    ("Peru", "PE", -18.35, -81.33, -0.03, -68.68),
    ("Reino Unido", "GB", 49.86, -8.65, 58.67, 1.76),
    ("França", "FR", 41.33, -5.14, 51.09, 9.56),
    ("Alemanha", "DE", 47.27, 5.87, 55.06, 15.04),
    ("Espanha", "ES", 35.95, -9.30, 43.79, 3.32),
    ("Itália", "IT", 35.49, 6.62, 47.09, 18.52),
    ("Rússia", "RU", 41.19, 19.64, 81.85, 190.00),
    ("China", "CN", 18.16, 73.55, 53.56, 134.77),
    ("Índia", "IN", 8.06, 68.12, 37.10, 97.41),
    ("Japão", "JP", 24.00, 122.93, 45.52, 145.81),
    ("Austrália", "AU", -43.64, 112.92, -10.41, 153.64),
    ("África do Sul", "ZA", -34.83, 16.45, -22.13, 32.95),
    ("Nigéria", "NG", 4.27, 2.69, 13.89, 14.68),
    ("Egito", "EG", 22.00, 24.70, 31.67, 36.90),
    ("Turquia", "TR", 35.82, 25.66, 42.11, 44.82),
    ("Ucrânia", "UA", 44.39, 22.14, 52.38, 40.22),
    ("Polônia", "PL", 49.00, 14.12, 54.84, 24.15),
    ("Países Baixos", "NL", 50.75, 3.36, 53.58, 7.23),
    ("Suécia", "SE", 55.34, 10.96, 69.06, 24.17),
    ("Noruega", "NO", 57.98, 4.68, 71.19, 31.17),
    ("Irlanda", "IE", 51.42, -10.67, 55.38, -5.34),
    ("Grécia", "GR", 34.80, 19.37, 41.75, 29.64),
]


def media_geoint_country_from_coords(lat: float, lon: float) -> dict[str, Any]:
    """País da coordenada por polígonos públicos simplificados.

    Casa a coordenada com caixas delimitadoras aproximadas de ~30
    países (tabela offline). Fora da tabela, devolve ``country`` None
    com ``matched`` False. É triagem, não geocodificação precisa.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    lon_wrapped = lon_f if lon_f <= 180 else lon_f - 360
    for name, code, min_lat, min_lon, max_lat, max_lon in _COUNTRY_BOXES:
        if min_lat <= lat_f <= max_lat and min_lon <= lon_wrapped <= max_lon:
            return {"latitude": lat_f, "longitude": lon_f, "country": name, "country_code": code, "matched": True, "approximate": True}
    return {"latitude": lat_f, "longitude": lon_f, "country": None, "country_code": None, "matched": False, "approximate": True}


def _require_points(points: Any) -> list[dict[str, Any]]:
    """Valida uma lista de pontos ``{latitude, longitude, ...}``."""
    if not isinstance(points, (list, tuple)) or not points:
        raise ValidationError("points tem de ser uma lista não vazia")
    if len(points) > _MAX_POINTS:
        raise ValidationError(f"points excede o limite de {_MAX_POINTS}")
    result: list[dict[str, Any]] = []
    for point in points:
        if not isinstance(point, dict):
            raise ValidationError("cada ponto tem de ser um dicionário")
        lat, lon = _require_lat_lon(point.get("latitude"), point.get("longitude"))
        entry = dict(point)
        entry["latitude"] = lat
        entry["longitude"] = lon
        result.append(entry)
    return result


def media_geoint_bounding_box_from_points(points: list[dict[str, Any]]) -> dict[str, Any]:
    """Caixa delimitadora de um conjunto de pontos de evidência.

    Devolve ``min/max`` de latitude e longitude, o centro e a largura/
    altura em graus e em quilómetros aproximados.
    """
    checked = _require_points(points)
    lats = [point["latitude"] for point in checked]
    lons = [point["longitude"] for point in checked]
    min_lat, max_lat = min(lats), max(lats)
    min_lon, max_lon = min(lons), max(lons)
    center_lat, center_lon = (min_lat + max_lat) / 2, (min_lon + max_lon) / 2
    return {
        "min_latitude": min_lat,
        "max_latitude": max_lat,
        "min_longitude": min_lon,
        "max_longitude": max_lon,
        "center": {"latitude": center_lat, "longitude": center_lon},
        "width_km": round(_haversine_km(center_lat, min_lon, center_lat, max_lon), 3),
        "height_km": round(_haversine_km(min_lat, center_lon, max_lat, center_lon), 3),
        "point_count": len(checked),
    }


def media_geoint_cluster_points(
    points: list[dict[str, Any]], max_distance_km: float = 1.0
) -> dict[str, Any]:
    """Agrupa coordenadas de evidências por proximidade.

    Agrupamento guloso: cada ponto junta-se ao primeiro cluster cujo
    centro esteja até ``max_distance_km``; senão abre um cluster novo.
    Devolve os clusters com centro, contagem e membros.
    """
    checked = _require_points(points)
    if isinstance(max_distance_km, bool) or not isinstance(max_distance_km, (int, float)) or not 0 < max_distance_km <= 10000:
        raise ValidationError("max_distance_km tem de estar em (0, 10000]")
    clusters: list[dict[str, Any]] = []
    for point in checked:
        placed = False
        for cluster in clusters:
            center = cluster["center"]
            if _haversine_km(point["latitude"], point["longitude"], center["latitude"], center["longitude"]) <= max_distance_km:
                cluster["members"].append(point)
                count = len(cluster["members"])
                cluster["center"] = {
                    "latitude": sum(m["latitude"] for m in cluster["members"]) / count,
                    "longitude": sum(m["longitude"] for m in cluster["members"]) / count,
                }
                placed = True
                break
        if not placed:
            clusters.append({
                "center": {"latitude": point["latitude"], "longitude": point["longitude"]},
                "members": [point],
            })
    return {
        "clusters": [{"center": c["center"], "count": len(c["members"]), "members": c["members"]} for c in clusters],
        "cluster_count": len(clusters),
    }


def media_geoint_heatmap_grid_counts(
    points: list[dict[str, Any]], cell_degrees: float = 0.01
) -> dict[str, Any]:
    """Contagem de pontos por célula de grade para mapa de calor.

    Divide o plano lat/lon em células de ``cell_degrees`` graus e conta
    os pontos em cada uma. Devolve as células com ``(lat, lon, count)``
    ordenadas por contagem decrescente.
    """
    checked = _require_points(points)
    if isinstance(cell_degrees, bool) or not isinstance(cell_degrees, (int, float)) or not 0 < cell_degrees <= 10:
        raise ValidationError("cell_degrees tem de estar em (0, 10]")
    cells: dict[tuple[int, int], int] = {}
    for point in checked:
        key = (math.floor(point["latitude"] / cell_degrees), math.floor(point["longitude"] / cell_degrees))
        cells[key] = cells.get(key, 0) + 1
    ranked = sorted(
        ({"cell_lat": lat_i * cell_degrees, "cell_lon": lon_i * cell_degrees, "count": count}
         for (lat_i, lon_i), count in cells.items()),
        key=lambda item: -item["count"],
    )
    return {"cell_degrees": cell_degrees, "cells": ranked, "cell_count": len(ranked), "point_count": len(checked)}


def media_geoint_outlier_point_detect(points: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta ponto geográfico fora do padrão do conjunto.

    Calcula o centroide e a distância de cada ponto a ele; pontos com
    distância acima de ``mediana + 3 * MAD`` (ou acima de 3x a mediana
    quando MAD é zero) são marcados como outliers.
    """
    checked = _require_points(points)
    if len(checked) < 3:
        raise ValidationError("são precisos pelo menos 3 pontos para detetar outliers")
    center_lat = sum(p["latitude"] for p in checked) / len(checked)
    center_lon = sum(p["longitude"] for p in checked) / len(checked)
    distances = [
        _haversine_km(p["latitude"], p["longitude"], center_lat, center_lon) for p in checked
    ]
    sorted_distances = sorted(distances)
    median = sorted_distances[len(sorted_distances) // 2]
    mad = sorted(abs(d - median) for d in distances)[len(distances) // 2]
    threshold = median + 3 * mad if mad > 0 else median * 3 if median > 0 else 0.0
    outliers: list[dict[str, Any]] = []
    for point, distance in zip(checked, distances):
        if distance > threshold:
            entry = dict(point)
            entry["distance_to_centroid_km"] = round(distance, 3)
            outliers.append(entry)
    return {
        "center": {"latitude": round(center_lat, 6), "longitude": round(center_lon, 6)},
        "median_distance_km": round(median, 3),
        "threshold_km": round(threshold, 3),
        "outliers": outliers,
        "outlier_count": len(outliers),
    }


def media_geoint_route_reconstruct(points: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconstrói rota ordenando pontos de evidência por tempo.

    Ordena os pontos pelo campo ``timestamp`` (ISO 8601) e calcula as
    pernas: distância, duração e velocidade média. Pernas acima de
    300 km/h são sinalizadas como implausíveis (erro de dado ou de
    relógio). Pontos sem timestamp vão para o fim, na ordem dada.
    """
    checked = _require_points(points)
    timed: list[tuple[datetime | None, dict[str, Any]]] = []
    for point in checked:
        moment = _parse_iso_datetime(point.get("timestamp")) if point.get("timestamp") is not None else None
        timed.append((moment, point))
    timed.sort(key=lambda item: (item[0] is None, item[0] or datetime.min.replace(tzinfo=timezone.utc)))
    ordered = [point for _, point in timed]
    legs: list[dict[str, Any]] = []
    total_km = 0.0
    for prev, current in zip(ordered, ordered[1:]):
        distance = _haversine_km(prev["latitude"], prev["longitude"], current["latitude"], current["longitude"])
        total_km += distance
        prev_time = _parse_iso_datetime(prev.get("timestamp")) if prev.get("timestamp") is not None else None
        current_time = _parse_iso_datetime(current.get("timestamp")) if current.get("timestamp") is not None else None
        duration_s: float | None = None
        speed_kmh: float | None = None
        if prev_time is not None and current_time is not None:
            duration_s = (current_time - prev_time).total_seconds()
            if duration_s > 0:
                speed_kmh = distance / (duration_s / 3600.0)
        legs.append({
            "from": {"latitude": prev["latitude"], "longitude": prev["longitude"]},
            "to": {"latitude": current["latitude"], "longitude": current["longitude"]},
            "distance_km": round(distance, 3),
            "duration_s": duration_s,
            "speed_kmh": round(speed_kmh, 1) if speed_kmh is not None else None,
            "implausible": bool(speed_kmh is not None and speed_kmh > 300),
        })
    return {
        "ordered_points": ordered,
        "legs": legs,
        "total_distance_km": round(total_km, 3),
        "point_count": len(ordered),
    }


def media_satellite_tile_url(lat: float, lon: float, zoom: int) -> dict[str, str]:
    """Monta URL pública de tile de satélite para a coordenada.

    Só monta as URLs — não faz nenhuma requisição. Esri World Imagery
    e o tile padrão do OpenStreetMap para a mesma coordenada/zoom.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    if isinstance(zoom, bool) or not isinstance(zoom, int) or not 0 <= zoom <= 19:
        raise ValidationError("zoom tem de ser um inteiro entre 0 e 19")
    count = 2 ** zoom
    x = int((lon_f + 180.0) / 360.0 * count)
    lat_rad = math.radians(lat_f)
    y = int((1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * count)
    x = max(0, min(count - 1, x))
    y = max(0, min(count - 1, y))
    return {
        "esri_world_imagery": f"https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{zoom}/{y}/{x}",
        "openstreetmap": f"https://tile.openstreetmap.org/{zoom}/{x}/{y}.png",
        "tile": {"z": zoom, "x": x, "y": y},
    }


# ---------------------------------------------------------------------------
# Texto embutido, XMP, IPTC e linha do tempo


def _parse_itxt(body: bytes) -> tuple[str, str]:
    """Parse de um chunk PNG iTXt: (chave, texto).

    Layout: palavra-chave ``\\0``, flag de compressão (1 byte), método
    (1 byte), idioma ``\\0``, palavra traduzida ``\\0``, texto. Os
    bytes de flag/método podem ser ``\\x00``, por isso não se pode
    separar o corpo só por ``\\x00``.
    """
    first = body.find(b"\x00")
    if first == -1 or first + 3 > len(body):
        return "", ""
    key = body[:first].decode("latin-1", errors="replace")
    compressed = body[first + 1] == 1
    tail = body[first + 3 :]
    lang_end = tail.find(b"\x00")
    if lang_end == -1:
        return key, ""
    translated = tail[lang_end + 1 :]
    text_end = translated.find(b"\x00")
    if text_end == -1:
        return key, ""
    value_bytes = translated[text_end + 1 :]
    if compressed:
        try:
            value_bytes = zlib.decompress(value_bytes)
        except zlib.error:
            value_bytes = b""
    return key, value_bytes.decode("utf-8", errors="replace")


def media_image_embedded_text_extract(data: bytes) -> dict[str, Any]:
    """Extrai texto embutido em chunks PNG tEXt e XMP da imagem.

    Lê chunks ``tEXt``/``zTXt``/``iTXt`` de um PNG (e o ``eXIf`` quando
    houver texto) e devolve ``{chave: valor}``. Também deteta a presença
    de XMP (chunk ``iTXt`` com ``XML:com.adobe.xmp``).
    """
    data = _require_bytes(data)
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValidationError("não é um PNG (assinatura inválida)")
    chunks = png_chunks(data)
    texts: dict[str, str] = {}
    has_xmp = False
    for chunk in chunks:
        body = chunk["data"]
        if chunk["type"] == "tEXt":
            if b"\x00" in body:
                key, value = body.split(b"\x00", 1)
                texts[key.decode("latin-1", errors="replace")] = value.decode("latin-1", errors="replace")
        elif chunk["type"] == "zTXt":
            if b"\x00" in body:
                key, rest = body.split(b"\x00", 1)
                if len(rest) >= 1:
                    try:
                        value = zlib.decompress(rest[1:]).decode("utf-8", errors="replace")
                    except zlib.error:
                        value = ""
                    texts[key.decode("latin-1", errors="replace")] = value
        elif chunk["type"] == "iTXt":
            key, value = _parse_itxt(body)
            if key:
                texts[key] = value
                if key == "XML:com.adobe.xmp":
                    has_xmp = True
    return {"texts": texts, "has_xmp": has_xmp, "count": len(texts)}


_XMP_NAMESPACES = {
    "dc": "http://purl.org/dc/elements/1.1/",
    "xmp": "http://ns.adobe.com/xap/1.0/",
    "photoshop": "http://ns.adobe.com/photoshop/1.0/",
    "exif": "http://ns.adobe.com/exif/1.0/",
    "tiff": "http://ns.adobe.com/tiff/1.0/",
}


def _xmp_find_text(root: ET.Element, namespace: str, local: str) -> str | None:
    """Texto do primeiro elemento XMP com o namespace e nome dados."""
    for element in root.iter():
        tag = element.tag
        if tag.startswith("{") and tag[1:].split("}", 1)[0] == namespace and tag.rsplit("}", 1)[-1] == local:
            text = "".join(element.itertext()).strip()
            if text:
                return text
        elif "}" not in tag and tag == local:
            text = "".join(element.itertext()).strip()
            if text:
                return text
    return None


def _xmp_find_list(root: ET.Element, namespace: str, local: str) -> list[str]:
    """Itens de uma lista XMP (``rdf:Bag``/``rdf:Seq``) com o nome dado."""
    items: list[str] = []
    for element in root.iter():
        tag = element.tag
        if "}" in tag and tag.rsplit("}", 1)[-1] != local:
            continue
        if "}" not in tag and tag != local:
            continue
        if tag.startswith("{") and tag[1:].split("}", 1)[0] != namespace:
            continue
        for child in element.iter():
            if child.tag.endswith("}li") or child.tag == "li":
                text = "".join(child.itertext()).strip()
                if text:
                    items.append(text)
    return items


def media_image_xmp_parse(data: bytes) -> dict[str, Any]:
    """Parse de metadados XMP da imagem.

    Extrai o pacote XMP de um PNG (chunk ``iTXt``) ou de um JPEG (APP1
    ``http://ns.adobe.com/xap/1.0/``) e devolve título, descrição,
    criador, direitos, data de criação e ferramenta de criação.
    """
    data = _require_bytes(data)
    xmp_xml: bytes | None = None
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        for chunk in png_chunks(data):
            if chunk["type"] == "iTXt":
                key, value = _parse_itxt(chunk["data"])
                if key == "XML:com.adobe.xmp":
                    xmp_xml = value.encode("utf-8")
                    break
    elif data[:2] == b"\xff\xd8":
        for marker in jpeg_markers(data):
            if marker["marker"] != 0xE1:
                continue
            start = marker["offset"] + 4
            segment = data[start : start + marker["length"] - 2]
            prefix = b"http://ns.adobe.com/xap/1.0/\x00"
            if segment.startswith(prefix):
                xmp_xml = segment[len(prefix):]
                break
    if xmp_xml is None:
        return {"found": False, "title": None, "description": None, "creator": None,
                "rights": None, "create_date": None, "creator_tool": None}
    try:
        root = ET.fromstring(xmp_xml)
    except ET.ParseError as exc:
        raise ValidationError("pacote XMP inválido (XML mal formado)") from exc
    dc = _XMP_NAMESPACES["dc"]
    xmp_ns = _XMP_NAMESPACES["xmp"]
    creators = _xmp_find_list(root, dc, "creator")
    return {
        "found": True,
        "title": _xmp_find_text(root, dc, "title"),
        "description": _xmp_find_text(root, dc, "description"),
        "creator": creators[0] if creators else None,
        "creators": creators,
        "rights": _xmp_find_text(root, dc, "rights"),
        "create_date": _xmp_find_text(root, xmp_ns, "CreateDate"),
        "creator_tool": _xmp_find_text(root, xmp_ns, "CreatorTool"),
    }


def _parse_iptc_block(block: bytes) -> dict[str, Any]:
    """Parse de um bloco IPTC-IIM (registos 2:xx)."""
    fields: dict[str, Any] = {}
    pos = 0
    names = {5: "headline", 25: "keywords", 55: "date_created", 80: "byline",
             85: "byline_title", 105: "caption", 110: "credit", 115: "source",
             116: "copyright", 120: "caption_writer", 121: "urgency", 130: "category"}
    while pos + 5 <= len(block):
        if block[pos] != 0x1C:
            break
        record, dataset = block[pos + 1], block[pos + 2]
        size = struct.unpack_from(">H", block, pos + 3)[0]
        value = block[pos + 5 : pos + 5 + size]
        if len(value) < size:
            break
        if record == 2:
            name = names.get(dataset, f"dataset_2_{dataset}")
            text = value.decode("utf-8", errors="replace").strip()
            if dataset == 25:  # keywords pode repetir
                existing = fields.get("keywords")
                fields["keywords"] = ([existing] if isinstance(existing, str) else (existing or [])) + [text]
            else:
                fields[name] = text
        pos += 5 + size
    return fields


def media_image_iptc_parse(data: bytes) -> dict[str, Any]:
    """Parse de metadados IPTC da imagem.

    Lê o bloco IPTC-IIM dentro do recurso Photoshop 0x0404 (APP13
    ``Photoshop 3.0``) de um JPEG. Devolve título, legenda, autor,
    direitos autorais, palavras-chave e data de criação.
    """
    data = _require_bytes(data)
    if data[:2] != b"\xff\xd8":
        raise ValidationError("IPTC aqui só é lido de JPEG (APP13 Photoshop)")
    for marker in jpeg_markers(data):
        if marker["marker"] != 0xED:  # APP13
            continue
        start = marker["offset"] + 4
        segment = data[start : start + marker["length"] - 2]
        if not segment.startswith(b"Photoshop 3.0\x00"):
            continue
        body = segment[len(b"Photoshop 3.0\x00"):]
        pos = 0
        while pos + 8 <= len(body):
            if body[pos : pos + 4] != b"8BIM":
                break
            resource_id = struct.unpack_from(">H", body, pos + 4)[0]
            name_len = body[pos + 6]
            name_field = 1 + name_len
            if name_field % 2 == 1:  # nome Pascal com padding para tamanho par
                name_field += 1
            size_pos = pos + 6 + name_field
            if size_pos + 4 > len(body):
                break
            size = struct.unpack_from(">I", body, size_pos)[0]
            value = body[size_pos + 4 : size_pos + 4 + size]
            if resource_id == 0x0404:
                fields = _parse_iptc_block(value)
                return {"found": bool(fields), **fields}
            pos = size_pos + 4 + size + (size % 2)
    return {"found": False}


def media_image_copyright_field_extract(data: bytes) -> dict[str, Any]:
    """Extrai campos de direitos autorais dos metadados da imagem.

    Junta o ``Copyright`` EXIF, o ``2:116`` IPTC e o ``dc:rights`` XMP
    (JPEG e PNG). Devolve os valores encontrados por fonte e um resumo
    ``copyright`` (primeiro valor não vazio).
    """
    data = _require_bytes(data)
    sources: dict[str, str | None] = {"exif": None, "iptc": None, "xmp": None}
    exif = _extract_exif_tiff(data)
    if exif is not None:
        value = exif["ifd0"].get("copyright")
        if isinstance(value, str) and value.strip():
            sources["exif"] = value.strip()
    if data[:2] == b"\xff\xd8":
        try:
            iptc = media_image_iptc_parse(data)
        except ValidationError:
            iptc = {"found": False}
        if iptc.get("copyright"):
            sources["iptc"] = str(iptc["copyright"])
    try:
        xmp = media_image_xmp_parse(data)
    except ValidationError:
        xmp = {"found": False}
    if xmp.get("rights"):
        sources["xmp"] = str(xmp["rights"])
    copyright_value = sources["exif"] or sources["iptc"] or sources["xmp"]
    return {
        "copyright": copyright_value,
        "sources": sources,
        "found": copyright_value is not None,
    }


def _parse_webvtt(text: str) -> list[dict[str, Any]]:
    """Parse de um ficheiro WebVTT (cues com início, fim e texto)."""
    cues: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    time_re = re.compile(r"^(\d{2}:)?(\d{2}):(\d{2})\.(\d{3})\s+-->\s+(\d{2}:)?(\d{2}):(\d{2})\.(\d{3})")

    def _to_seconds(hours: str | None, minutes: str, seconds: str, millis: str) -> float:
        return (int(hours.rstrip(":")) if hours else 0) * 3600 + int(minutes) * 60 + int(seconds) + int(millis) / 1000

    for line in text.splitlines():
        line = line.rstrip()
        match = time_re.match(line)
        if match:
            if current is not None:
                cues.append(current)
            start = _to_seconds(match.group(1), match.group(2), match.group(3), match.group(4))
            end = _to_seconds(match.group(5), match.group(6), match.group(7), match.group(8))
            current = {"start_s": start, "end_s": end, "text": ""}
            continue
        if current is not None:
            if line.strip() == "":
                cues.append(current)
                current = None
            else:
                current["text"] = (current["text"] + "\n" + line).strip() if current["text"] else line
    if current is not None:
        cues.append(current)
    return cues


def media_video_subtitle_track_extract(
    data: bytes | None = None, webvtt_url: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Extrai faixas de legenda embutidas ou WebVTT público do vídeo.

    Com ``data`` (MP4): lista as faixas de legenda (``hdlr`` text/sbtl)
    com duração. Com ``webvtt_url``: busca o ficheiro WebVTT público
    e devolve os cues (início, fim, texto). Pelo menos um dos dois tem
    de ser dado.
    """
    tracks: list[dict[str, Any]] = []
    cues: list[dict[str, Any]] = []
    if data is not None:
        boxes = _mp4_top_boxes(data)
        for index, trak in enumerate(_mp4_find_all(boxes, "trak")):
            hdlr = _mp4_find_first(trak["children"], "hdlr")
            mdhd = _mp4_find_first(trak["children"], "mdhd")
            handler = hdlr["body"][8:12].decode("latin-1", errors="replace") if hdlr is not None and len(hdlr["body"]) >= 12 else None
            if handler in ("text", "sbtl"):
                fields = _mp4_header_fields(mdhd["body"]) if mdhd is not None else {}
                tracks.append({"index": index, "handler_type": handler, "duration_seconds": fields.get("duration_seconds")})
    if webvtt_url is not None:
        url = _require_url(webvtt_url, "webvtt_url")
        host = urlsplit(url).hostname or ""
        result = _resolve_fetcher(fetcher)(url, allowed_hosts=[host])
        if result.status != 200:
            raise ValidationError(f"ficheiro WebVTT devolveu HTTP {result.status}")
        text = result.body.decode("utf-8", errors="replace")
        if "WEBVTT" not in text[:200]:
            raise ValidationError("ficheiro não parece ser WebVTT (falta o cabeçalho WEBVTT)")
        cues = _parse_webvtt(text)
    if data is None and webvtt_url is None:
        raise ValidationError("é preciso data (MP4) ou webvtt_url")
    return {"tracks": tracks, "cues": cues, "cue_count": len(cues)}


def media_media_timeline_merge(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Mescla metadados de várias mídias numa linha do tempo.

    Recebe entradas ``{timestamp, source, kind, ...}`` (timestamp ISO
    8601), ordena por tempo, remove duplicados exatos (mesmo timestamp
    + fonte + tipo) e calcula os intervalos entre eventos consecutivos.
    Entradas sem timestamp vão para o fim, na ordem dada.
    """
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValidationError("entries tem de ser uma lista não vazia")
    if len(entries) > _MAX_POINTS:
        raise ValidationError(f"entries excede o limite de {_MAX_POINTS}")
    normalized: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValidationError("cada entrada tem de ser um dicionário")
        moment = _parse_iso_datetime(entry.get("timestamp")) if entry.get("timestamp") is not None else None
        item = dict(entry)
        item["_moment"] = moment
        normalized.append(item)
    seen: set[tuple[Any, Any, Any]] = set()
    deduped: list[dict[str, Any]] = []
    for item in normalized:
        key = (item["_moment"], item.get("source"), item.get("kind"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    deduped.sort(key=lambda item: (item["_moment"] is None, item["_moment"] or datetime.min.replace(tzinfo=timezone.utc)))
    timeline: list[dict[str, Any]] = []
    previous_moment: datetime | None = None
    for item in deduped:
        moment = item["_moment"]
        gap_s = (moment - previous_moment).total_seconds() if moment is not None and previous_moment is not None else None
        clean = {key: value for key, value in item.items() if key != "_moment"}
        clean["gap_from_previous_s"] = gap_s
        timeline.append(clean)
        if moment is not None:
            previous_moment = moment
    start = next((item["_moment"] for item in deduped if item["_moment"] is not None), None)
    end = next((item["_moment"] for item in reversed(deduped) if item["_moment"] is not None), None)
    return {
        "timeline": timeline,
        "event_count": len(timeline),
        "duplicates_removed": len(entries) - len(deduped),
        "start": start.isoformat() if start is not None else None,
        "end": end.isoformat() if end is not None else None,
    }


def media_image_color_profile(image: Any, buckets: int = 8) -> dict[str, Any]:
    """Perfil de cores dominantes da imagem para comparação entre fotos.

    Quantiza cada canal RGB em ``buckets`` níveis, conta as cores
    dominantes e devolve a cor média, as 5 cores mais frequentes
    (hex + contagem) e a fração de pixels cinzentos (baixa saturação).
    """
    pixels = _image_pixels(image)
    if isinstance(buckets, bool) or not isinstance(buckets, int) or not 2 <= buckets <= 16:
        raise ValidationError("buckets tem de ser um inteiro entre 2 e 16")
    height = len(pixels)
    width = len(pixels[0])
    total = width * height
    if total > _MAX_PIXELS:
        raise ValidationError("imagem demasiado grande")
    counts: dict[tuple[int, int, int], int] = {}
    sum_r = sum_g = sum_b = 0
    gray = 0
    for row in pixels:
        for pixel in row:
            values = tuple(pixel) if isinstance(pixel, (list, tuple)) else (pixel, pixel, pixel)
            red, green, blue = (float(values[0]), float(values[1]), float(values[2])) if len(values) >= 3 else (float(values[0]),) * 3
            sum_r += red
            sum_g += green
            sum_b += blue
            if max(red, green, blue) - min(red, green, blue) < 16:
                gray += 1
            step = 256 // buckets
            key = (int(red) // step, int(green) // step, int(blue) // step)
            counts[key] = counts.get(key, 0) + 1
    top = sorted(counts.items(), key=lambda item: -item[1])[:5]
    step = 256 // buckets
    dominant = [
        {
            "hex": f"#{key[0] * step + step // 2:02x}{key[1] * step + step // 2:02x}{key[2] * step + step // 2:02x}",
            "count": count,
            "fraction": round(count / total, 4),
        }
        for key, count in top
    ]
    return {
        "width": width,
        "height": height,
        "average_color": f"#{int(sum_r / total):02x}{int(sum_g / total):02x}{int(sum_b / total):02x}",
        "dominant_colors": dominant,
        "gray_fraction": round(gray / total, 4),
        "distinct_quantized_colors": len(counts),
    }
