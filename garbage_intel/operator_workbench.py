"""Bancada local do operador: visualizadores, auxílios e recuperação de layout.

Este módulo concentra o que é possível fazer **sem tocar na interface web**:
descrições JSON-serializáveis (speeds) que uma view pode consumir, funções de
conversão e pequenos geradores de SVG em Python puro. Ele não abre rede, não
lê arquivos, não escreve banco, não inicia processos e não guarda estado global.

Cobertura do catálogo (área 23): G-1135 a G-1148 e G-1150. G-1149 já está
implementado em ``web/a11y.js`` e portanto não é repetido aqui.

Não-objetivos explícitos: reconhecimento facial, identificação de pessoas,
análise de relações entre pessoas, geocodificação, download de tiles,
tradução automática de conteúdo e envio de dados para fora da máquina.
Comparações de imagem são diferenças numéricas de pixels; nunca tentam
reconhecer rostos. Coordenadas são convertidas com fórmulas locais, sem
consultas a serviços externos.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from typing import Any, Mapping, Sequence

from .errors import ValidationError

MODULE = "operator_workbench"

IDEAS = (
    "G-1135", "G-1136", "G-1137", "G-1138", "G-1139", "G-1140", "G-1141",
    "G-1142", "G-1143", "G-1144", "G-1145", "G-1146", "G-1147", "G-1148",
    "G-1150",
)

MAX_GRID_CELLS = 40_000
MAX_GRID_TICKS = 200
MAX_DIFF_PIXELS = 250_000
MAX_DIFF_CELLS = 2_000
MAX_MAP_LINES = 120
MAX_TIMELINE_EVENTS = 2_000
MAX_MASK_RULES = 50
MAX_MASK_PATTERN = 200
MAX_REPORT_PAGES = 200
MAX_REPORT_CHARS = 2_000_000
MAX_SNAPSHOT_CHARS = 8_192
MASK_CHAR = "•"

_REF_PATTERN = re.compile(r"\[ref:([A-Za-z0-9_.:-]+)\]")
_ISO_Z = re.compile(r"Z$")

# ---------------------------------------------------------------------------
# Validação compartilhada
# ---------------------------------------------------------------------------


def _number(value: Any, label: str, *, minimum: float | None = None,
            maximum: float | None = None, integer: bool = False) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{label} must be a number", field=label)
    number = float(value)
    if not math.isfinite(number):
        raise ValidationError(f"{label} must be finite", field=label)
    if minimum is not None and number < minimum:
        raise ValidationError(f"{label} must be >= {minimum}", field=label)
    if maximum is not None and number > maximum:
        raise ValidationError(f"{label} must be <= {maximum}", field=label)
    return int(number) if integer else number


def _text(value: Any, label: str, *, limit: int = 200,
          required: bool = True) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string", field=label)
    result = value.strip()
    if required and not result:
        raise ValidationError(f"{label} is required", field=label)
    if len(result) > limit:
        raise ValidationError(f"{label} exceeds {limit} characters", field=label)
    if any(ord(char) < 32 and char != "\t" for char in result):
        raise ValidationError(f"{label} contains control characters", field=label)
    return result


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{label} must be an object", field=label)
    return dict(value)


def _sequence(value: Any, label: str) -> list[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise ValidationError(f"{label} must be a list", field=label)
    return list(value)


def _svg(value: Any) -> str:
    """Texto seguro para atributos/conteúdo de SVG gerado localmente."""
    return escape(str(value), quote=True)


def _round(value: float, digits: int = 6) -> float:
    result = round(float(value), digits)
    return 0.0 if result == 0 else result


# G-1135 --------------------------------------------------------------------


def grid_readout(x: float, y: float, width: int, height: int, *, cell: int = 16,
                 origin: str = "top-left") -> dict[str, Any]:
    """Converte posição do ponteiro em cela da grade (sem ler pixels)."""
    width = int(_number(width, "width", minimum=1, maximum=2000, integer=True))
    height = int(_number(height, "height", minimum=1, maximum=2000, integer=True))
    cell = int(_number(cell, "cell", minimum=1, maximum=64, integer=True))
    if origin not in ("top-left", "bottom-left"):
        raise ValidationError("origin must be 'top-left' or 'bottom-left'", field="origin")
    px = _number(x, "x", minimum=0)
    py = _number(y, "y", minimum=0)
    col = min(width - 1, int(math.floor(px / cell)))
    row = min(height - 1, int(math.floor(py / cell)))
    label_row = height - 1 - row if origin == "bottom-left" else row
    return {
        "column": col,
        "row": label_row,
        "label": f"x={col}, y={label_row}",
        "inside": px < width * cell and py < height * cell,
    }


def pixel_grid_spec(width: int, height: int, *, cell: int = 16, step: int = 10,
                    origin: str = "top-left",
                    highlight: Mapping[str, int] | None = None) -> dict[str, Any]:
    """Especificação de grade de pixels com réguas e coordenadas (G-1135)."""
    width = int(_number(width, "width", minimum=1, maximum=2000, integer=True))
    height = int(_number(height, "height", minimum=1, maximum=2000, integer=True))
    cell = int(_number(cell, "cell", minimum=1, maximum=64, integer=True))
    step = int(_number(step, "step", minimum=1, maximum=200, integer=True))
    if width * height > MAX_GRID_CELLS:
        raise ValidationError(f"image exceeds {MAX_GRID_CELLS} grid cells", field="image")
    if origin not in ("top-left", "bottom-left"):
        raise ValidationError("origin must be 'top-left' or 'bottom-left'", field="origin")

    def ticks(total: int) -> list[int]:
        values = list(range(0, total, step))
        if total - 1 not in values:
            values.append(total - 1)
        if len(values) > MAX_GRID_TICKS:
            stride = math.ceil(len(values) / MAX_GRID_TICKS)
            values = values[::stride]
            if total - 1 not in values:
                values.append(total - 1)
        return values

    columns, rows = ticks(width), ticks(height)
    grid_lines: list[str] = []
    svg_width, svg_height = width * cell, height * cell
    for col in columns:
        x = col * cell
        grid_lines.append(f"M{x} 0V{svg_height}")
    for row in rows:
        y = row * cell
        grid_lines.append(f"M0 {y}H{svg_width}")
    marked = None
    if highlight is not None:
        data = _mapping(highlight, "highlight")
        readout = grid_readout(
            data.get("x", 0), data.get("y", 0), width, height,
            cell=cell, origin=origin,
        )
        marked = {
            "x": readout["column"] * cell,
            "y": (height - 1 - readout["row"]) * cell if origin == "bottom-left"
            else readout["row"] * cell,
            "cell": cell,
            "label": readout["label"],
        }
    return {
        "kind": "pixel-grid",
        "width": width,
        "height": height,
        "cell": cell,
        "step": step,
        "origin": origin,
        "svg_size": {"width": svg_width, "height": svg_height},
        "columns": [{"cell": col, "x": col * cell, "label": str(col)} for col in columns],
        "rows": [
            {"cell": row, "y": row * cell,
             "label": str(height - 1 - row if origin == "bottom-left" else row)}
            for row in rows
        ],
        "grid_lines": grid_lines,
        "highlight": marked,
        "facial_analysis": False,
        "network": False,
    }


def render_pixel_grid_svg(spec: Mapping[str, Any]) -> str:
    """SVG da grade; a imagem em si é fornecida pela view, não por aqui."""
    data = _mapping(spec, "spec")
    size = _mapping(data.get("svg_size", {}), "svg_size")
    width = int(_number(size.get("width", 0), "svg_size.width", minimum=1, integer=True))
    height = int(_number(size.get("height", 0), "svg_size.height", minimum=1, integer=True))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Grade de pixels com coordenadas">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="none" stroke="#000"/>',
    ]
    for line in _sequence(data.get("grid_lines", []), "grid_lines"):
        parts.append(f'<path d="{_svg(line)}" stroke="#777" stroke-width="0.5" fill="none"/>')
    for tick in _sequence(data.get("columns", []), "columns"):
        item = _mapping(tick, "tick")
        parts.append(
            f'<text x="{int(_number(item.get("x", 0), "x", minimum=0, integer=True)) + 2}" '
            f'y="10" font-size="9" fill="#000">{_svg(item.get("label", ""))}</text>'
        )
    for tick in _sequence(data.get("rows", []), "rows"):
        item = _mapping(tick, "tick")
        parts.append(
            f'<text x="2" y="{int(_number(item.get("y", 0), "y", minimum=0, integer=True)) + 9}" '
            f'font-size="9" fill="#000">{_svg(item.get("label", ""))}</text>'
        )
    marked = data.get("highlight")
    if marked:
        item = _mapping(marked, "highlight")
        parts.append(
            f'<rect x="{item.get("x", 0)}" y="{item.get("y", 0)}" '
            f'width="{item.get("cell", 1)}" height="{item.get("cell", 1)}" '
            f'fill="none" stroke="#000" stroke-width="2"><title>{_svg(item.get("label", ""))}</title></rect>'
        )
    parts.append("</svg>")
    return "".join(parts)


# G-1136 --------------------------------------------------------------------


def _normalize_pixels(pixels: Any, width: int, height: int,
                      label: str) -> list[tuple[int, int, int, int]]:
    expected = width * height
    result: list[tuple[int, int, int, int]] = []
    if isinstance(pixels, (bytes, bytearray)):
        if len(pixels) != expected * 4:
            raise ValidationError(f"{label} must hold {expected} RGBA pixels", field=label)
        for offset in range(0, len(pixels), 4):
            result.append(tuple(int(part) for part in pixels[offset:offset + 4]))
        return result
    items = _sequence(pixels, label)
    if len(items) != expected:
        raise ValidationError(f"{label} must hold {expected} pixels", field=label)
    for index, item in enumerate(items):
        channels = _sequence(item, f"{label}[{index}]")
        if len(channels) not in (3, 4):
            raise ValidationError(f"{label}[{index}] must have 3 or 4 channels", field=label)
        values = [int(_number(channel, f"{label}[{index}] channel", minimum=0, maximum=255,
                              integer=True)) for channel in channels]
        result.append((*values, 255) if len(values) == 3 else (values[0], values[1], values[2], values[3]))  # noqa: E501
    return result


def image_diff_spec(width: int, height: int, first: Any, second: Any, *,
                    threshold: int = 8, max_cells: int = MAX_DIFF_CELLS) -> dict[str, Any]:
    """Diferença visual de duas imagens de mesmo tamanho (G-1136).

    ``first``/``second`` são sequências de pixels RGB(A) já decodificados pela
    view (uma lista de tuplas ou bytes RGBA). Não há redimensionamento, busca
    de rostos nem qualquer inferência sobre o conteúdo.
    """
    width = int(_number(width, "width", minimum=1, maximum=2000, integer=True))
    height = int(_number(height, "height", minimum=1, maximum=2000, integer=True))
    if width * height > MAX_DIFF_PIXELS:
        raise ValidationError(f"image exceeds {MAX_DIFF_PIXELS} pixels", field="image")
    threshold = int(_number(threshold, "threshold", minimum=0, maximum=255, integer=True))
    max_cells = int(_number(max_cells, "max_cells", minimum=1, maximum=MAX_DIFF_CELLS, integer=True))
    left = _normalize_pixels(first, width, height, "first")
    right = _normalize_pixels(second, width, height, "second")

    changed = 0
    total_delta = 0
    min_x, min_y = width, height
    max_x, max_y = -1, -1
    cells: list[dict[str, Any]] = []
    for index, (a, b) in enumerate(zip(left, right)):
        delta = max(abs(a[channel] - b[channel]) for channel in range(4))
        if delta <= threshold:
            continue
        changed += 1
        total_delta += delta
        x, y = index % width, index // width
        min_x, min_y = min(min_x, x), min(min_y, y)
        max_x, max_y = max(max_x, x), max(max_y, y)
        if len(cells) < max_cells:
            cells.append({"x": x, "y": y, "delta": delta})
    total = width * height
    return {
        "kind": "image-diff",
        "facial_analysis": False,
        "network": False,
        "width": width,
        "height": height,
        "threshold": threshold,
        "changed": changed,
        "total": total,
        "ratio": _round(changed / total, 6),
        "mean_delta": _round(total_delta / changed, 3) if changed else 0.0,
        "region": None if changed == 0 else {
            "x": min_x, "y": min_y,
            "width": max_x - min_x + 1, "height": max_y - min_y + 1,
        },
        "cells": cells,
        "truncated": changed > len(cells),
    }


def render_diff_svg(spec: Mapping[str, Any], *, cell: int = 8) -> str:
    data = _mapping(spec, "spec")
    width = int(_number(data.get("width", 0), "width", minimum=1, integer=True))
    height = int(_number(data.get("height", 0), "height", minimum=1, integer=True))
    cell = int(_number(cell, "cell", minimum=1, maximum=64, integer=True))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width * cell} {height * cell}" '
        'role="img" aria-label="Diferença visual entre imagens">',
        f'<rect x="0" y="0" width="{width * cell}" height="{height * cell}" fill="#fff"/>',
    ]
    for item in _sequence(data.get("cells", []), "cells"):
        cell_data = _mapping(item, "cell")
        x = int(_number(cell_data.get("x", 0), "x", minimum=0, integer=True)) * cell
        y = int(_number(cell_data.get("y", 0), "y", minimum=0, integer=True)) * cell
        parts.append(f'<rect x="{x}" y="{y}" width="{cell}" height="{cell}" fill="#000" opacity="0.75"/>')
    parts.append("</svg>")
    return "".join(parts)


# G-1137 --------------------------------------------------------------------


def _nice_step(raw: float, choices: Sequence[float] = (0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 45, 90)) -> float:
    for choice in choices:
        if choice >= raw:
            return float(choice)
    return 90.0


def _nice_distance(raw: float) -> float:
    if raw <= 0:
        return 0.0
    exponent = math.floor(math.log10(raw))
    base = 10.0 ** exponent
    for multiplier in (1, 2, 5, 10):
        candidate = multiplier * base
        if candidate >= raw:
            return candidate
    return 10 * base


def _distance_label(meters: float) -> str:
    if meters >= 1000:
        value = meters / 1000
        return f"{value:g} km"
    return f"{meters:g} m"


def map_overlay_spec(west: float, south: float, east: float, north: float, *,
                     width_px: int = 800, height_px: int = 400,
                     scale_px: float = 120, grid_step: float | None = None) -> dict[str, Any]:
    """Sobreposição local de grade geográfica e escala gráfica (G-1137).

    A projeção de referência é equiretangular para a janela visível; a barra
    de escala usa o metro por pixel da Mercator esférica na latitude central.
    Nenhum tile é buscado e a saída não contém dados de pessoas.
    """
    west = _number(west, "west", minimum=-180, maximum=180)
    east = _number(east, "east", minimum=-180, maximum=180)
    south = _number(south, "south", minimum=-85.05112878, maximum=85.05112878)
    north = _number(north, "north", minimum=-85.05112878, maximum=85.05112878)
    if west >= east or south >= north:
        raise ValidationError("bounds must satisfy west < east and south < north", field="bounds")
    width_px = int(_number(width_px, "width_px", minimum=16, maximum=4000, integer=True))
    height_px = int(_number(height_px, "height_px", minimum=16, maximum=4000, integer=True))
    scale_px = _number(scale_px, "scale_px", minimum=8, maximum=width_px)
    step = _nice_step((east - west) / (width_px / 120)) if grid_step is None else _number(
        grid_step, "grid_step", minimum=0.01, maximum=90,
    )

    def location(lon: float, lat: float) -> dict[str, Any]:
        return {
            "longitude": _round(lon),
            "latitude": _round(lat),
            "x": _round((lon - west) / (east - west) * width_px, 3),
            "y": _round((north - lat) / (north - south) * height_px, 3),
        }

    meridians: list[dict[str, Any]] = []
    parallels: list[dict[str, Any]] = []
    lon = math.ceil(west / step) * step
    while lon <= east and len(meridians) < MAX_MAP_LINES:
        position = location(lon, (south + north) / 2)
        meridians.append({**position, "label": f"{_round(lon, 4)}°"})
        lon += step
    lat = math.ceil(south / step) * step
    while lat <= north and len(parallels) < MAX_MAP_LINES:
        position = location((west + east) / 2, lat)
        parallels.append({**position, "label": f"{_round(lat, 4)}°"})
        lat += step

    center_lat = (south + north) / 2
    meters_per_px = (math.radians(east - west) * 6_378_137.0
                     * math.cos(math.radians(center_lat))) / width_px
    distance = _nice_distance(meters_per_px * scale_px)
    bar_px = _round(min(distance / meters_per_px, width_px), 3) if meters_per_px > 0 else 0.0
    return {
        "kind": "map-overlay",
        "bounds": {"west": west, "south": south, "east": east, "north": north},
        "svg_size": {"width": width_px, "height": height_px},
        "projection": "equirectangular window; local metric scale at center latitude",
        "grid_step": step,
        "meridians": meridians,
        "parallels": parallels,
        "scale_bar": {
            "meters": _round(distance, 3),
            "label": _distance_label(distance),
            "pixels": bar_px,
            "meters_per_pixel": _round(meters_per_px, 6),
            "latitude": _round(center_lat),
        },
        "network": False,
        "geocoding": False,
        "grid_truncated": len(meridians) >= MAX_MAP_LINES or len(parallels) >= MAX_MAP_LINES,
    }


def render_map_overlay_svg(spec: Mapping[str, Any]) -> str:
    data = _mapping(spec, "spec")
    size = _mapping(data.get("svg_size", {}), "svg_size")
    width = int(_number(size.get("width", 0), "width", minimum=1, integer=True))
    height = int(_number(size.get("height", 0), "height", minimum=1, integer=True))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Mapa com grade e escala locais">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="none" stroke="#000"/>',
    ]
    for meridian in _sequence(data.get("meridians", []), "meridians"):
        item = _mapping(meridian, "meridian")
        parts.append(
            f'<path d="M{item.get("x", 0)} 0V{height}" stroke="#888" stroke-width="0.5" fill="none"/>'
            f'<text x="{_round(float(item.get("x", 0)) + 3, 3)}" y="12" font-size="10" fill="#000">'
            f'{_svg(item.get("label", ""))}</text>'
        )
    for parallel in _sequence(data.get("parallels", []), "parallels"):
        item = _mapping(parallel, "parallel")
        parts.append(
            f'<path d="M0 {item.get("y", 0)}H{width}" stroke="#888" stroke-width="0.5" fill="none"/>'
            f'<text x="3" y="{_round(float(item.get("y", 0)) - 3, 3)}" font-size="10" fill="#000">'
            f'{_svg(item.get("label", ""))}</text>'
        )
    bar = _mapping(data.get("scale_bar", {}), "scale_bar")
    bar_width = float(bar.get("pixels", 0))
    if bar_width > 0:
        y = height - 18
        parts.append(
            f'<path d="M12 {y}v6h{bar_width}v-6" stroke="#000" stroke-width="2" fill="none"/>'
            f'<text x="12" y="{y - 4}" font-size="11" fill="#000">{_svg(bar.get("label", ""))}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


# G-1138 --------------------------------------------------------------------

_WGS84_A = 6_378_137.0
_WGS84_F = 1 / 298.257223563
_WGS84_E2 = _WGS84_F * (2 - _WGS84_F)
_WGS84_E12 = _WGS84_E2 / (1 - _WGS84_E2)
_UTM_K0 = 0.9996
_WEB_MERCATOR_MAX_LAT = 85.05112878
COORDINATE_SYSTEMS = ("geographic", "web_mercator", "utm")


def _utm_forward(latitude: float, longitude: float) -> dict[str, Any]:
    zone = int(math.floor((longitude + 180) / 6)) + 1
    zone = min(60, max(1, zone))
    phi, lam = math.radians(latitude), math.radians(longitude)
    lam0 = math.radians(-183 + 6 * zone)
    sin_phi, cos_phi = math.sin(phi), math.cos(phi)
    tan_phi = math.tan(phi)
    radius = _WGS84_A / math.sqrt(1 - _WGS84_E2 * sin_phi ** 2)
    t = tan_phi ** 2
    c = _WGS84_E12 * cos_phi ** 2
    big_a = cos_phi * (lam - lam0)
    meridional = _WGS84_A * (
        (1 - _WGS84_E2 / 4 - 3 * _WGS84_E2 ** 2 / 64 - 5 * _WGS84_E2 ** 3 / 256) * phi
        - (3 * _WGS84_E2 / 8 + 3 * _WGS84_E2 ** 2 / 32 + 45 * _WGS84_E2 ** 3 / 1024) * math.sin(2 * phi)
        + (15 * _WGS84_E2 ** 2 / 256 + 45 * _WGS84_E2 ** 3 / 1024) * math.sin(4 * phi)
        - (35 * _WGS84_E2 ** 3 / 3072) * math.sin(6 * phi)
    )
    easting = _UTM_K0 * radius * (
        big_a + (1 - t + c) * big_a ** 3 / 6
        + (5 - 18 * t + t ** 2 + 72 * c - 58 * _WGS84_E12) * big_a ** 5 / 120
    ) + 500_000
    northing = _UTM_K0 * (
        meridional + radius * tan_phi * (
            big_a ** 2 / 2
            + (5 - t + 9 * c + 4 * c ** 2) * big_a ** 4 / 24
            + (61 - 58 * t + t ** 2 + 600 * c - 330 * _WGS84_E12) * big_a ** 6 / 720
        )
    )
    hemisphere = "N" if latitude >= 0 else "S"
    if hemisphere == "S":
        northing += 10_000_000
    return {
        "easting": _round(easting, 6), "northing": _round(northing, 6),
        "zone": zone, "hemisphere": hemisphere,
    }


def _utm_inverse(easting: float, northing: float, zone: int,
                 hemisphere: str) -> dict[str, float]:
    x = easting - 500_000
    y = northing - (10_000_000 if hemisphere == "S" else 0)
    meridional = y / _UTM_K0
    mu = meridional / (
        _WGS84_A * (1 - _WGS84_E2 / 4 - 3 * _WGS84_E2 ** 2 / 64 - 5 * _WGS84_E2 ** 3 / 256)
    )
    eccentricity = (1 - math.sqrt(1 - _WGS84_E2)) / (1 + math.sqrt(1 - _WGS84_E2))
    phi1 = (
        mu + (3 * eccentricity / 2 - 27 * eccentricity ** 3 / 32) * math.sin(2 * mu)
        + (21 * eccentricity ** 2 / 16 - 55 * eccentricity ** 4 / 32) * math.sin(4 * mu)
        + (151 * eccentricity ** 3 / 96) * math.sin(6 * mu)
        + (1097 * eccentricity ** 4 / 512) * math.sin(8 * mu)
    )
    sin_phi1 = math.sin(phi1)
    cos_phi1 = math.cos(phi1)
    t1 = math.tan(phi1) ** 2
    c1 = _WGS84_E12 * cos_phi1 ** 2
    radius1 = _WGS84_A / math.sqrt(1 - _WGS84_E2 * sin_phi1 ** 2)
    radius_m1 = _WGS84_A * (1 - _WGS84_E2) / (1 - _WGS84_E2 * sin_phi1 ** 2) ** 1.5
    d = x / (radius1 * _UTM_K0)
    phi = phi1 - (radius1 * math.tan(phi1) / radius_m1) * d ** 2 / 2 * (
        1 + (5 + 3 * t1 + 10 * c1 - 4 * c1 ** 2 - 9 * _WGS84_E12) * d ** 2 / 24
        + (61 + 90 * t1 + 298 * c1 + 45 * t1 ** 2 - 252 * _WGS84_E12 - 3 * c1 ** 2)
        * d ** 4 / 720
    )
    lam0 = math.radians(-183 + 6 * zone)
    lam = lam0 + (
        d - (1 + 2 * t1 + c1) * d ** 3 / 6
        + (5 - 2 * c1 + 28 * t1 - 3 * t1 ** 2 + 8 * _WGS84_E12 + 24 * _WGS84_E12 * t1)
        * d ** 5 / 120
    ) / cos_phi1
    return {"latitude": _round(math.degrees(phi)), "longitude": _round(math.degrees(lam))}


def convert_coordinates(value: Mapping[str, Any], source: str,
                        target: str) -> dict[str, Any]:
    """Conversão explícita entre coordenadas geográficas e sistemas comuns (G-1138).

    Sistemas: ``geographic`` (graus WGS84), ``web_mercator`` (metros, EPSG:3857)
    e ``utm`` (WGS84, fuso 1–60, hemisfério N/S). Nunca há geocodificação.
    UTM usa as séries truncadas de Snyder: a ida e a volta concordam dentro de
    ~1e-5 graus no Interior do fuso, o que é suficiente para exibição e
    conferência local, não para geodesia de precisão.
    """
    value = _mapping(value, "value")
    source = _text(source, "source", limit=40).lower()
    target = _text(target, "target", limit=40).lower()
    if source not in COORDINATE_SYSTEMS:
        raise ValidationError(f"unknown source system: {source}", field="source")
    if target not in COORDINATE_SYSTEMS:
        raise ValidationError(f"unknown target system: {target}", field="target")

    warnings: list[str] = []
    geographic: dict[str, float] | None = None
    if source == "geographic":
        latitude = _number(value.get("latitude"), "latitude", minimum=-90, maximum=90)
        longitude = _number(value.get("longitude"), "longitude", minimum=-180, maximum=180)
        geographic = {"latitude": latitude, "longitude": longitude}
        if abs(latitude) > _WEB_MERCATOR_MAX_LAT:
            warnings.append("latitude outside Web Mercator domain")
    elif source == "web_mercator":
        x = _number(value.get("easting", value.get("x")), "easting", minimum=-20_037_508, maximum=20_037_508)
        y = _number(value.get("northing", value.get("y")), "northing", minimum=-20_037_508, maximum=20_037_508)
        longitude = math.degrees(x / _WGS84_A)
        latitude = math.degrees(2 * math.atan(math.exp(y / _WGS84_A)) - math.pi / 2)
        geographic = {"latitude": latitude, "longitude": longitude}
    else:
        easting = _number(value.get("easting"), "easting", minimum=0, maximum=1_000_000)
        northing = _number(value.get("northing"), "northing", minimum=0, maximum=10_000_000)
        zone = int(_number(value.get("zone"), "zone", minimum=1, maximum=60, integer=True))
        hemisphere = _text(value.get("hemisphere", "N"), "hemisphere", limit=1).upper()
        if hemisphere not in ("N", "S"):
            raise ValidationError("hemisphere must be 'N' or 'S'", field="hemisphere")
        geographic = _utm_inverse(easting, northing, zone, hemisphere)
        warnings.append("UTM inverse is valid only near the chosen central meridian")

    if target == "geographic":
        result = {**geographic}
        display = f"{_round(result['latitude'], 5)}, {_round(result['longitude'], 5)}"
    elif target == "web_mercator":
        phi = math.radians(geographic["latitude"])
        result = {
            "easting": _round(_WGS84_A * math.radians(geographic["longitude"]), 3),
            "northing": _round(_WGS84_A * math.log(math.tan(math.pi / 4 + phi / 2)), 3),
        }
        display = f"EPSG:3857 x={result['easting']} y={result['northing']}"
    elif source == "utm":
        result = {
            "easting": _round(float(value.get("easting", 0)), 3),
            "northing": _round(float(value.get("northing", 0)), 3),
            "zone": int(value.get("zone", 1)),
            "hemisphere": str(value.get("hemisphere", "N")).upper(),
        }
        display = f"UTM {result['zone']}{result['hemisphere']} {result['easting']} {result['northing']}"
    else:
        result = _utm_forward(geographic["latitude"], geographic["longitude"])
        display = (
            f"UTM {result['zone']}{result['hemisphere']} "
            f"{result['easting']} {result['northing']}"
        )
    return {
        "source": source, "target": target, "value": result, "display": display,
        "warnings": warnings, "geocoding": False, "network": False,
    }


# G-1139 --------------------------------------------------------------------


def _parse_time(value: Any, label: str) -> float:
    if isinstance(value, bool):
        raise ValidationError(f"{label} must be a timestamp", field=label)
    if isinstance(value, (int, float)):
        return _number(value, label)
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a timestamp", field=label)
    text = _text(value, label, limit=60)
    try:
        parsed = datetime.fromisoformat(_ISO_Z.sub("+00:00", text))
    except ValueError as exc:
        raise ValidationError(f"{label} is not an ISO-8601 timestamp", field=label) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _iso_time(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def timeline_view(events: Sequence[Mapping[str, Any]], *, domain_start: Any = None,
                  domain_end: Any = None, viewport_start: Any = None,
                  viewport_end: Any = None, max_markers: int = 200,
                  tick_count: int = 6) -> dict[str, Any]:
    """Trilha temporal com zoom horizontal e marcadores (G-1139)."""
    items = _sequence(events, "events")
    if len(items) > MAX_TIMELINE_EVENTS:
        raise ValidationError(f"events exceeds {MAX_TIMELINE_EVENTS} items", field="events")
    max_markers = int(_number(max_markers, "max_markers", minimum=1, maximum=MAX_TIMELINE_EVENTS, integer=True))
    tick_count = int(_number(tick_count, "tick_count", minimum=2, maximum=24, integer=True))
    parsed: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        record = _mapping(item, f"events[{index}]")
        parsed.append({
            "at": _parse_time(record.get("at"), f"events[{index}].at"),
            "label": _text(record.get("label", ""), f"events[{index}].label", limit=200, required=False),
            "kind": _text(record.get("kind", "event"), f"events[{index}].kind", limit=40) or "event",
        })
    times = [item["at"] for item in parsed]
    start = _parse_time(domain_start, "domain_start") if domain_start is not None else (min(times) if times else 0.0)
    end = _parse_time(domain_end, "domain_end") if domain_end is not None else (max(times) if times else 3600.0)
    if end <= start:
        end = start + 60.0
    view_start = _parse_time(viewport_start, "viewport_start") if viewport_start is not None else start
    view_end = _parse_time(viewport_end, "viewport_end") if viewport_end is not None else end
    view_start = min(max(view_start, start), end)
    view_end = min(max(view_end, view_start + 1e-6), end)
    span = view_end - view_start

    lanes = {kind: index for index, kind in enumerate(sorted({item["kind"] for item in parsed}))}
    visible = [item for item in parsed if view_start <= item["at"] <= view_end]
    markers = [
        {
            "at": _iso_time(item["at"]),
            "label": item["label"],
            "kind": item["kind"],
            "lane": lanes[item["kind"]],
            "x_percent": _round((item["at"] - view_start) / span * 100, 4),
        }
        for item in visible[:max_markers]
    ]
    ticks = [
        {
            "at": _iso_time(view_start + span * index / tick_count),
            "x_percent": _round(index / tick_count * 100, 4),
        }
        for index in range(tick_count + 1)
    ]
    return {
        "kind": "timeline",
        "domain": {"start": start, "end": end, "start_iso": _iso_time(start), "end_iso": _iso_time(end)},
        "viewport": {
            "start": view_start, "end": view_end, "span_seconds": span,
            "start_iso": _iso_time(view_start), "end_iso": _iso_time(view_end),
            "zoom": _round((end - start) / span, 4),
        },
        "ticks": ticks,
        "markers": markers,
        "visible": len(visible),
        "hidden": len(parsed) - len(visible),
        "truncated": len(visible) > len(markers),
        "network": False,
    }


def timeline_window(view: Mapping[str, Any], factor: float, *,
                    anchor_percent: float = 50) -> dict[str, Any]:
    """Novo viewport para zoom/pan; a view recalcula os marcadores depois."""
    data = _mapping(view, "view")
    domain = _mapping(data.get("domain", {}), "domain")
    viewport = _mapping(data.get("viewport", {}), "viewport")
    domain_start = _number(domain.get("start"), "domain.start")
    domain_end = _number(domain.get("end"), "domain.end")
    start = _number(viewport.get("start"), "viewport.start")
    end = _number(viewport.get("end"), "viewport.end")
    factor = _number(factor, "factor", minimum=0.01, maximum=1000)
    anchor = _number(anchor_percent, "anchor_percent", minimum=0, maximum=100)
    domain_span = domain_end - domain_start
    span = max((end - start) / factor, max(domain_span / 1000, 1e-6))
    span = min(span, domain_span)
    anchor_time = start + (end - start) * anchor / 100
    new_start = min(max(anchor_time - span * anchor / 100, domain_start), domain_end - span)
    new_end = new_start + span
    return {
        "start": new_start, "end": new_end,
        "start_iso": _iso_time(new_start), "end_iso": _iso_time(new_end),
        "span_seconds": span, "zoom": _round(domain_span / span, 4),
    }


# G-1140 --------------------------------------------------------------------


@dataclass(frozen=True)
class PrivateNote:
    """Anotação do operador: nunca entra em exportação compartilhável."""

    id: str
    text: str
    created_at: str = ""


@dataclass(frozen=True)
class CaseFact:
    """Fato do caso: pode ser compartilhado, com fonte local explícita."""

    id: str
    text: str
    source: str = ""
    created_at: str = ""


def note_boundary(notes: Sequence[Any], facts: Sequence[Any]) -> dict[str, Any]:
    """Separa anotações privadas de fatos compartilháveis (G-1140)."""
    private: list[dict[str, Any]] = []
    for index, item in enumerate(_sequence(notes, "notes")):
        note = item if isinstance(item, PrivateNote) else (
            PrivateNote(
                id=_text(_mapping(item, f"notes[{index}]").get("id", f"note-{index + 1}"), "id", limit=80),
                text=_text(_mapping(item, f"notes[{index}]").get("text"), "text", limit=4000),
                created_at=str(_mapping(item, f"notes[{index}]").get("created_at", "")),
            )
        )
        private.append({
            "id": note.id, "text": note.text, "created_at": note.created_at,
            "visibility": "operator-private", "exportable": False,
            "preview": note.text[:120] + ("…" if len(note.text) > 120 else ""),
        })
    shared: list[dict[str, Any]] = []
    for index, item in enumerate(_sequence(facts, "facts")):
        fact = item if isinstance(item, CaseFact) else (
            CaseFact(
                id=_text(_mapping(item, f"facts[{index}]").get("id", f"fact-{index + 1}"), "id", limit=80),
                text=_text(_mapping(item, f"facts[{index}]").get("text"), "text", limit=4000),
                source=str(_mapping(item, f"facts[{index}]").get("source", "")),
                created_at=str(_mapping(item, f"facts[{index}]").get("created_at", "")),
            )
        )
        shared.append({
            "id": fact.id, "text": fact.text, "source": fact.source,
            "created_at": fact.created_at, "visibility": "case", "exportable": True,
        })
    return {
        "private_notes": private, "case_facts": shared,
        "counts": {"private_notes": len(private), "case_facts": len(shared)},
        "rule": "private notes are never included in shareable payloads",
    }


def shareable_case_payload(facts: Sequence[Any]) -> dict[str, Any]:
    """Payload de caso: só recebe fatos; não aceita anotações privadas."""
    boundary = note_boundary([], facts)
    return {
        "kind": "case-facts",
        "facts": [
            {key: value for key, value in fact.items() if key != "visibility"}
            for fact in boundary["case_facts"]
        ],
        "includes_private_notes": False,
    }


# G-1141 --------------------------------------------------------------------


def _path_value(record: Mapping[str, Any], path: str) -> Any:
    current: Any = record
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _set_path_value(record: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    current = record
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = value


def apply_field_masks(record: Mapping[str, Any],
                      rules: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aplica máscaras locais e devolve o indicador do que foi ocultado (G-1141)."""
    original = _mapping(record, "record")
    items = _sequence(rules, "rules")
    if len(items) > MAX_MASK_RULES:
        raise ValidationError(f"rules exceeds {MAX_MASK_RULES} items", field="rules")
    masked_record = copy.deepcopy(dict(original))
    masked_fields: list[dict[str, Any]] = []
    prepared: list[tuple[str, str, int, re.Pattern[str] | None]] = []
    for index, item in enumerate(items):
        rule = _mapping(item, f"rules[{index}]")
        field = _text(rule.get("field"), f"rules[{index}].field", limit=200)
        mode = _text(rule.get("mode", "all"), f"rules[{index}].mode", limit=20).lower()
        if mode not in ("all", "prefix", "pattern"):
            raise ValidationError(f"rules[{index}].mode must be all, prefix or pattern", field="mode")
        keep = int(_number(rule.get("keep", 0), f"rules[{index}].keep", minimum=0, maximum=100, integer=True))
        pattern = None
        if mode == "pattern":
            expression = _text(rule.get("pattern"), f"rules[{index}].pattern", limit=MAX_MASK_PATTERN)
            try:
                pattern = re.compile(expression)
            except re.error as exc:
                raise ValidationError(f"rules[{index}].pattern is not valid regex", field="pattern") from exc
        prepared.append((field, mode, keep, pattern))
    for field, mode, keep, pattern in prepared:
        value = _path_value(original, field)
        if value is None or not isinstance(value, (str, int, float)):
            continue
        text_value = str(value)
        if mode == "all":
            hidden = len(text_value)
            masked_value = MASK_CHAR * min(hidden, 64)
        elif mode == "prefix":
            hidden = max(0, len(text_value) - keep)
            masked_value = text_value[:keep] + MASK_CHAR * min(hidden, 64)
        else:
            assert pattern is not None
            matches = list(pattern.finditer(text_value))[:100]
            if not matches:
                continue
            parts: list[str] = []
            cursor = 0
            for match in matches:
                parts.append(text_value[cursor:match.start()])
                parts.append(MASK_CHAR * min(len(match.group(0)), 64))
                cursor = match.end()
            parts.append(text_value[cursor:])
            masked_value = "".join(parts)
            hidden = sum(len(match.group(0)) for match in matches)
        if hidden <= 0:
            continue
        _set_path_value(masked_record, field, masked_value)
        masked_fields.append({
            "field": field, "mode": mode, "characters_hidden": hidden,
            "reason": "masked by operator policy",
        })
    return {
        "value": masked_record,
        "masked_fields": masked_fields,
        "indicator": {
            "masked": bool(masked_fields),
            "count": len(masked_fields),
            "fields": [item["field"] for item in masked_fields],
            "label": f"{len(masked_fields)} campo(s) mascarado(s)",
        },
    }


# G-1142 --------------------------------------------------------------------


def report_preview(pages: Sequence[Mapping[str, Any]], *,
                   max_chars_per_page: int = 3000,
                   max_table_rows: int = 20) -> dict[str, Any]:
    """Prévia local com alertas de página vazia e tabela cortada (G-1142)."""
    items = _sequence(pages, "pages")
    if len(items) > MAX_REPORT_PAGES:
        raise ValidationError(f"pages exceeds {MAX_REPORT_PAGES}", field="pages")
    max_chars_per_page = int(_number(max_chars_per_page, "max_chars_per_page", minimum=100, maximum=100_000, integer=True))
    max_table_rows = int(_number(max_table_rows, "max_table_rows", minimum=1, maximum=1000, integer=True))
    summaries: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    total_chars = 0
    for index, item in enumerate(items):
        page = _mapping(item, f"pages[{index}]")
        title = _text(page.get("title", f"Página {index + 1}"), f"pages[{index}].title", limit=200)
        blocks = _sequence(page.get("blocks", []), f"pages[{index}].blocks")
        chars = 0
        visible = 0
        overflow_tables: list[str] = []
        for block_index, raw_block in enumerate(blocks):
            block = _mapping(raw_block, f"pages[{index}].blocks[{block_index}]")
            kind = _text(block.get("type", "paragraph"), "type", limit=40)
            if kind == "table":
                rows = _sequence(block.get("rows", []), "rows")
                columns = _sequence(block.get("columns", []), "columns")
                chars += sum(len(str(cell)) for row in rows for cell in _sequence(row, "row"))
                chars += sum(len(str(column)) for column in columns)
                if len(rows) > max_table_rows:
                    label = _text(block.get("label", f"tabela {block_index + 1}"), "label", limit=100)
                    overflow_tables.append(label)
                    alerts.append({
                        "code": "table_cut", "page": index + 1,
                        "severity": "high",
                        "message": f"A tabela '{label}' tem {len(rows)} linhas e excede o limite de {max_table_rows}.",
                        "hint": "Divida a tabela em páginas ou reduza o número de linhas visíveis.",
                    })
                visible += 1
            elif kind == "image":
                if not _text(block.get("alt", ""), "alt", limit=200, required=False):
                    alerts.append({
                        "code": "image_without_alt", "page": index + 1,
                        "severity": "medium",
                        "message": "Imagem sem texto alternativo nesta página.",
                        "hint": "Descreva a imagem com alt ou marque-a como decorativa.",
                    })
                visible += 1
            else:
                chars += len(_text(block.get("text", ""), "text", limit=20_000, required=False))
                visible += 1
        total_chars += chars
        if visible == 0:
            alerts.append({
                "code": "empty_page", "page": index + 1, "severity": "high",
                "message": f"A página '{title}' não tem blocos visíveis.",
                "hint": "Remova a página ou inclua conteúdo antes da exportação.",
            })
        if chars > max_chars_per_page:
            alerts.append({
                "code": "page_overflow", "page": index + 1, "severity": "medium",
                "message": f"A página '{title}' tem ~{chars} caracteres, acima do limite local de {max_chars_per_page}.",
                "hint": "Distribua o texto em mais páginas ou reduza tabelas.",
            })
        summaries.append({
            "index": index + 1, "title": title, "blocks": visible,
            "estimated_chars": chars, "overflow_tables": overflow_tables,
        })
    if total_chars > MAX_REPORT_CHARS:
        alerts.append({
            "code": "report_too_large", "page": 0, "severity": "high",
            "message": f"O relatório excede o limite local de {MAX_REPORT_CHARS} caracteres.",
            "hint": "Selecione menos seções antes de gerar a prévia.",
        })
    return {
        "kind": "report-preview", "pages": summaries, "alerts": alerts,
        "ok": not alerts, "estimated_chars": total_chars,
    }


# G-1143 --------------------------------------------------------------------


def reference_index(pages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Índice de citações ``[ref:id]`` dentro do próprio relatório (G-1143)."""
    items = _sequence(pages, "pages")
    definitions: dict[str, dict[str, Any]] = {}
    occurrences: dict[str, list[dict[str, Any]]] = {}
    for page_index, raw_page in enumerate(items):
        page = _mapping(raw_page, f"pages[{page_index}]")
        for block_index, raw_block in enumerate(_sequence(page.get("blocks", []), "blocks")):
            block = _mapping(raw_block, "block")
            if block.get("type") == "reference":
                ref_id = _text(block.get("id"), "reference.id", limit=120)
                definitions[ref_id] = {
                    "id": ref_id,
                    "label": _text(block.get("label", ref_id), "reference.label", limit=200),
                    "page": page_index + 1, "block": block_index + 1,
                }
            for key in ("text", "label", "alt"):
                content = block.get(key, "")
                if not isinstance(content, str):
                    continue
                for match in _REF_PATTERN.finditer(content):
                    ref_id = match.group(1)
                    occurrences.setdefault(ref_id, []).append({
                        "page": page_index + 1, "block": block_index + 1,
                        "offset": match.start(), "field": key,
                    })
    ids = sorted(set(definitions) | set(occurrences))
    references = [
        {
            "id": ref_id,
            "label": definitions.get(ref_id, {}).get("label", ref_id),
            "defined": ref_id in definitions,
            "definition_page": definitions.get(ref_id, {}).get("page"),
            "occurrences": occurrences.get(ref_id, []),
        }
        for ref_id in ids
    ]
    navigation = {
        ref_id: {
            "previous": ids[index - 1] if index > 0 else None,
            "next": ids[index + 1] if index + 1 < len(ids) else None,
        }
        for index, ref_id in enumerate(ids)
    }
    return {
        "kind": "reference-index", "references": references, "navigation": navigation,
        "unresolved": [ref_id for ref_id in ids if ref_id not in definitions],
        "total_occurrences": sum(len(value) for value in occurrences.values()),
    }


def adjacent_reference(index: Mapping[str, Any], ref_id: str,
                       direction: str = "next") -> str | None:
    """Próxima/anterior referência citada, para navegação dentro do relatório."""
    ref_id = _text(ref_id, "ref_id", limit=120)
    direction = _text(direction, "direction", limit=10).lower()
    if direction not in ("next", "previous"):
        raise ValidationError("direction must be 'next' or 'previous'", field="direction")
    navigation = _mapping(index.get("navigation", {}), "navigation")
    entry = _mapping(navigation.get(ref_id, {}), "reference")
    target = entry.get(direction)
    return str(target) if target else None


# G-1144 --------------------------------------------------------------------


def presentation_spec(slides: Sequence[Mapping[str, Any]], *,
                      allowed_fields: Sequence[str],
                      mask_rules: Sequence[Mapping[str, Any]] | None = None,
                      title: str = "") -> dict[str, Any]:
    """Slides com campos previamente selecionados e mascarados (G-1144)."""
    items = _sequence(slides, "slides")
    fields = _sequence(allowed_fields, "allowed_fields")
    if not fields:
        raise ValidationError("allowed_fields is required", field="allowed_fields")
    allowed = [_text(field, "allowed_fields item", limit=200) for field in fields]
    if len(set(allowed)) != len(allowed):
        raise ValidationError("allowed_fields contains duplicates", field="allowed_fields")
    rules = [] if mask_rules is None else _sequence(mask_rules, "mask_rules")
    rendered: list[dict[str, Any]] = []
    masked_summary: list[dict[str, Any]] = []
    for index, raw_slide in enumerate(items):
        slide = _mapping(raw_slide, f"slides[{index}]")
        selected = _mapping(slide.get("fields", {}), f"slides[{index}].fields")
        safe = {key: copy.deepcopy(value) for key, value in selected.items() if key in allowed}
        masked = apply_field_masks(safe, rules)
        for item in masked["masked_fields"]:
            masked_summary.append({"slide": index + 1, **item})
        rendered.append({
            "index": index + 1,
            "title": _text(slide.get("title", f"Slide {index + 1}"), "title", limit=200),
            "fields": masked["value"],
            "masked_fields": masked["masked_fields"],
        })
    return {
        "kind": "presentation", "title": _text(title, "title", limit=200, required=False),
        "slides": rendered, "allowed_fields": allowed, "masked_summary": masked_summary,
        "excluded_private_notes": True,
        "warning": "A apresentação mostra apenas campos listados em allowed_fields.",
        "network": False,
    }


def presentation_safety_report(spec: Mapping[str, Any],
                               private_notes: Sequence[Any]) -> dict[str, Any]:
    """Confere que nenhuma anotação privada aparece no conteúdo dos slides."""
    boundary = note_boundary(private_notes, [])
    serialized = json.dumps(spec, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    leaked = [
        note["id"] for note in boundary["private_notes"]
        if note["text"] and note["text"] in serialized
    ]
    return {
        "safe": not leaked, "leaked_note_ids": leaked,
        "checked_notes": len(boundary["private_notes"]),
    }


# G-1145 --------------------------------------------------------------------

DEMO_DATASET: dict[str, Any] = {
    "case": {
        "id": "DEMO-0001",
        "name": "Caso fictício Aurora",
        "warning": "Dataset fictício, uso exclusivo em demonstração offline.",
        "created_at": "2026-01-05T08:00:00Z",
    },
    "artifacts": [
        {
            "id": "A-1", "kind": "file", "name": "amostra.bin",
            "sha256": hashlib.sha256(b"fictitious sample one").hexdigest(), "size": 4096,
            "observed_at": "2026-01-05T10:00:00Z",
        },
        {
            "id": "A-2", "kind": "file", "name": "registro.bin",
            "sha256": hashlib.sha256(b"fictitious sample two").hexdigest(), "size": 2048,
            "observed_at": "2026-01-05T10:35:00Z",
        },
    ],
    "events": [
        {"at": "2026-01-05T10:00:00Z", "label": "Amostra A-1 registrada", "kind": "coleta"},
        {"at": "2026-01-05T10:35:00Z", "label": "Amostra A-2 registrada", "kind": "coleta"},
        {"at": "2026-01-05T11:00:00Z", "label": "Comparação concluída", "kind": "analise"},
    ],
    "facts": [
        {"id": "F-1", "text": "A amostra A-1 foi registrada antes da A-2.", "source": "DEMO-0001"},
        {"id": "F-2", "text": "As duas amostras têm hashes distintos.", "source": "DEMO-0001"},
    ],
    "notes": [
        {"id": "N-1", "text": "Hipótese interna: conferir ordem dos registros.", "created_at": "2026-01-05T11:10:00Z"},
    ],
}


def walkthrough_steps(dataset: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Passos de demonstração offline com pontos de verificação (G-1145)."""
    data = DEMO_DATASET if dataset is None else _mapping(dataset, "dataset")
    case = _mapping(data.get("case", {}), "case")
    artifacts = _sequence(data.get("artifacts", []), "artifacts")
    first = _mapping(artifacts[0], "artifacts[0]") if artifacts else {}
    return [
        {
            "id": "intro", "title": "Abrir caso fictício", "screen": "casos",
            "instruction": f"Selecione {case.get('id', 'DEMO-0001')} e leia o aviso de dataset fictício.",
            "checkpoint": str(case.get("warning", "")), "ideas": ["G-1145"],
        },
        {
            "id": "hashes", "title": "Conferir hashes", "screen": "evidências",
            "instruction": "Localize a amostra A-1 e copie o SHA-256 exibido.",
            "checkpoint": str(first.get("sha256", "")), "ideas": ["G-1135", "G-1147"],
        },
        {
            "id": "timeline", "title": "Usar a trilha temporal", "screen": "linha-do-tempo",
            "instruction": "Aplique zoom horizontal e abra o marcador de análise.",
            "checkpoint": "11:00:00Z", "ideas": ["G-1139"],
        },
        {
            "id": "masks", "title": "Ver campos mascarados", "screen": "visualização",
            "instruction": "Ative a máscara de demonstração e leia o indicador.",
            "checkpoint": "1 campo(s) mascarado(s)", "ideas": ["G-1141", "G-1144"],
        },
        {
            "id": "notes", "title": "Separar notas e fatos", "screen": "caderno",
            "instruction": "Compare a anotação privada com os fatos compartilháveis.",
            "checkpoint": "0 anotações no payload compartilhável", "ideas": ["G-1140"],
        },
        {
            "id": "help", "title": "Abrir ajuda local", "screen": "ajuda",
            "instruction": "Consulte o tópico do módulo e o glossário de campos.",
            "checkpoint": "docs/W3_23C.md", "ideas": ["G-1147", "G-1148"],
        },
    ]


def walkthrough_progress(completed: Sequence[str], *,
                         steps: Sequence[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Progresso do walkthrough; ids desconhecidos são recusados."""
    planned = walkthrough_steps() if steps is None else _sequence(steps, "steps")
    known = [_text(_mapping(item, "step").get("id", ""), "id", limit=80) for item in planned]
    done = [_text(item, "completed item", limit=80) for item in _sequence(completed, "completed")]
    unknown = [item for item in done if item not in known]
    if unknown:
        raise ValidationError(f"unknown walkthrough steps: {', '.join(unknown)}", field="completed")
    unique = [item for item in known if item in done]
    next_id = next((item for item in known if item not in done), None)
    return {
        "completed": len(unique), "total": len(known),
        "percent": int(round(len(unique) / len(known) * 100)) if known else 0,
        "next": next_id, "done": len(unique) == len(known),
    }


# G-1146 --------------------------------------------------------------------

UI_LOCALES = ("pt-BR", "en")
_PHRASES: dict[str, dict[str, str]] = {
    "masked_fields": {"pt-BR": "Campo(s) mascarado(s)", "en": "Masked field(s)"},
    "private_note": {"pt-BR": "Anotação privada", "en": "Private note"},
    "presentation": {"pt-BR": "Apresentação", "en": "Presentation"},
    "help": {"pt-BR": "Ajuda local", "en": "Local help"},
    "walkthrough": {"pt-BR": "Demonstração offline", "en": "Offline walkthrough"},
    "no_translation": {
        "pt-BR": "O conteúdo analisado não é traduzido pela ferramenta.",
        "en": "Analysed content is not translated by the tool.",
    },
}


def ui_text(locale: str, key: str) -> str:
    """Texto da interface; nunca traduz o conteúdo analisado."""
    locale = _text(locale, "locale", limit=20)
    key = _text(key, "key", limit=60)
    if locale not in UI_LOCALES:
        raise ValidationError(f"unsupported UI locale: {locale}", field="locale")
    entry = _PHRASES.get(key)
    if entry is None:
        raise ValidationError(f"unknown UI phrase: {key}", field="key")
    return entry[locale]


def language_settings(ui_locale: str, content_locale: str, *,
                      available_ui: Sequence[str] = UI_LOCALES) -> dict[str, Any]:
    """Idioma da interface e idioma do conteúdo, independentes (G-1146)."""
    ui_locale = _text(ui_locale, "ui_locale", limit=20)
    content_locale = _text(content_locale, "content_locale", limit=40)
    if ui_locale not in available_ui or ui_locale not in UI_LOCALES:
        raise ValidationError(f"unsupported UI locale: {ui_locale}", field="ui_locale")
    return {
        "kind": "language-settings",
        "ui_locale": ui_locale,
        "content_locale": content_locale,
        "labels": {key: ui_text(ui_locale, key) for key in _PHRASES},
        "content_translated": False,
        "note": ui_text(ui_locale, "no_translation"),
        "network": False,
    }


def with_content_language(record: Mapping[str, Any], content_locale: str) -> dict[str, Any]:
    """Anexa metadado de idioma ao conteúdo sem alterar nenhum texto."""
    data = _mapping(record, "record")
    locale = _text(content_locale, "content_locale", limit=40)
    return {
        "content_language": locale, "content": copy.deepcopy(data),
        "translated_by_tool": False,
    }


# G-1147 --------------------------------------------------------------------

GLOSSARY: dict[str, dict[str, str]] = {
    "sha256": {
        "term": "SHA-256", "definition": "Resumo criptográfico de 256 bits que identifica bytes exatos; não prova autoria.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "evidence, source_reference",
    },
    "source_reference": {
        "term": "Referência de fonte", "definition": "Origem local ou textual registrada para uma observação; sem consulta remota.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "observed_at, sha256",
    },
    "observed_at": {
        "term": "Observado em", "definition": "Instante em que o fenômeno foi visto, conforme a fonte; distinto do instante do registro.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "recorded_at",
    },
    "recorded_at": {
        "term": "Registrado em", "definition": "Instante em que o dado entrou neste workspace, gerado localmente.",
        "reference": "docs/DATABASE_SCHEMA.md", "see_also": "observed_at",
    },
    "latitude": {
        "term": "Latitude", "definition": "Ângulo norte-sul em graus WGS84, de -90 a 90.",
        "reference": "docs/WORLD_MAP_TOOL.md", "see_also": "longitude, northing",
    },
    "longitude": {
        "term": "Longitude", "definition": "Ângulo leste-oeste em graus WGS84, de -180 a 180.",
        "reference": "docs/WORLD_MAP_TOOL.md", "see_also": "latitude, easting",
    },
    "easting": {
        "term": "Easting", "definition": "Coordenada horizontal em metros em um sistema projetado (UTM ou Web Mercator).",
        "reference": "docs/W3_23C.md", "see_also": "northing, longitude",
    },
    "northing": {
        "term": "Northing", "definition": "Coordenada vertical em metros em um sistema projetado.",
        "reference": "docs/W3_23C.md", "see_also": "easting, latitude",
    },
    "threshold": {
        "term": "Limiar de diferença", "definition": "Maior variação por canal de cor ainda considerada igual na comparação de pixels.",
        "reference": "docs/W3_23C.md", "see_also": "pixel, mask",
    },
    "pixel": {
        "term": "Pixel", "definition": "Menor célula endereçável de uma imagem; nesta bancada é identificado por x e y.",
        "reference": "docs/W3_23C.md", "see_also": "threshold",
    },
    "mask": {
        "term": "Máscara", "definition": "Substituição local de caracteres por marcador, sem apagar o campo ou o motivo.",
        "reference": "docs/W3_23C.md", "see_also": "threshold, private_note",
    },
    "private_note": {
        "term": "Anotação privada", "definition": "Texto do operador, marcado como não exportável e separado dos fatos do caso.",
        "reference": "docs/W3_23C.md", "see_also": "case_fact",
    },
    "case_fact": {
        "term": "Fato do caso", "definition": "Afirmação com fonte local, compartilhável dentro do relatório.",
        "reference": "docs/W3_23C.md", "see_also": "private_note, source_reference",
    },
    "reference": {
        "term": "Referência citada", "definition": "Identificador ``[ref:id]`` resolvido dentro do próprio relatório.",
        "reference": "docs/W3_23C.md", "see_also": "case_fact",
    },
    "empty_page": {
        "term": "Página vazia", "definition": "Página sem blocos visíveis na prévia local do relatório.",
        "reference": "docs/W3_23C.md", "see_also": "table_cut",
    },
    "table_cut": {
        "term": "Tabela cortada", "definition": "Tabela com mais linhas do que a prévia consegue mostrar em uma página.",
        "reference": "docs/W3_23C.md", "see_also": "empty_page",
    },
    "ui_locale": {
        "term": "Idioma da interface", "definition": "Idioma dos rótulos da ferramenta; não altera nem traduz o conteúdo analisado.",
        "reference": "docs/UI_I18N.md", "see_also": "content_locale",
    },
    "content_locale": {
        "term": "Idioma do conteúdo", "definition": "Idioma declarado do material analisado, preservado como metadado.",
        "reference": "docs/UI_I18N.md", "see_also": "ui_locale",
    },
    "accessibility_issue": {
        "term": "Falha de acessibilidade", "definition": "Problema medido localmente em uma tela, sem envio de dados para fora.",
        "reference": "docs/ACCESSIBILITY.md", "see_also": "ui_locale",
    },
}


def field_glossary(fields: Sequence[str]) -> dict[str, Any]:
    """Definições locais para campos técnicos (G-1147)."""
    names = [_text(field, "field", limit=120) for field in _sequence(fields, "fields")]
    entries: list[dict[str, Any]] = []
    unknown: list[str] = []
    for name in sorted(dict.fromkeys(names)):
        item = GLOSSARY.get(name)
        if item is None:
            unknown.append(name)
            continue
        entries.append({"field": name, **item})
    return {"kind": "glossary", "entries": entries, "unknown": unknown, "count": len(entries)}


def glossary_markdown(index: Mapping[str, Any]) -> str:
    lines = ["# Glossário local", "", "| Campo | Termo | Definição | Referência |", "| --- | --- | --- | --- |"]
    for item in _sequence(index.get("entries", []), "entries"):
        entry = _mapping(item, "entry")
        cells = [
            str(entry.get("field", "")), str(entry.get("term", "")),
            str(entry.get("definition", "")), str(entry.get("reference", "")),
        ]
        lines.append("| " + " | ".join(value.replace("|", "\\|") for value in cells) + " |")
    return "\n".join(lines) + "\n"


# G-1148 --------------------------------------------------------------------

HELP_TOPICS: dict[str, dict[str, str]] = {
    "pixel-grid": {
        "title": "Grade de pixels", "summary": "Coordenadas x/y sobre a imagem, sem inferência de conteúdo.",
        "doc": "docs/W3_23C.md", "function": "pixel_grid_spec",
    },
    "image-diff": {
        "title": "Diferença visual", "summary": "Comparação numérica de pixels; nenhum reconhecimento facial.",
        "doc": "docs/W3_23C.md", "function": "image_diff_spec",
    },
    "map-scale": {
        "title": "Escala e grade do mapa", "summary": "Grade local e barra de escala, sem tiles remotos.",
        "doc": "docs/W3_23C.md", "function": "map_overlay_spec",
    },
    "coordinates": {
        "title": "Conversão de coordenadas", "summary": "Geográfico, Web Mercator e UTM, calculados localmente.",
        "doc": "docs/W3_23C.md", "function": "convert_coordinates",
    },
    "timeline": {
        "title": "Trilha temporal", "summary": "Zoom horizontal e marcadores de eventos registrados.",
        "doc": "docs/W3_23C.md", "function": "timeline_view",
    },
    "private-notes": {
        "title": "Notas e fatos", "summary": "Anotações privadas nunca entram na exportação do caso.",
        "doc": "docs/W3_23C.md", "function": "note_boundary",
    },
    "masks": {
        "title": "Campos mascarados", "summary": "Indicador local dos campos ocultados na visualização.",
        "doc": "docs/W3_23C.md", "function": "apply_field_masks",
    },
    "report-preview": {
        "title": "Prévia do relatório", "summary": "Alertas de páginas vazias e tabelas cortadas antes da exportação.",
        "doc": "docs/W3_23C.md", "function": "report_preview",
    },
    "references": {
        "title": "Referências citadas", "summary": "Navegação entre citações dentro do relatório.",
        "doc": "docs/W3_23C.md", "function": "reference_index",
    },
    "presentation": {
        "title": "Modo apresentação", "summary": "Somente campos selecionados e mascarados.",
        "doc": "docs/W3_23C.md", "function": "presentation_spec",
    },
    "walkthrough": {
        "title": "Demonstração offline", "summary": "Dataset fictício e passos verificáveis, sem rede.",
        "doc": "docs/W3_23C.md", "function": "walkthrough_steps",
    },
    "languages": {
        "title": "Idiomas", "summary": "Idioma da interface e do conteúdo são independentes.",
        "doc": "docs/W3_23C.md", "function": "language_settings",
    },
    "glossary": {
        "title": "Glossário", "summary": "Definições locais e referências para campos técnicos.",
        "doc": "docs/W3_23C.md", "function": "field_glossary",
    },
    "a11y-panel": {
        "title": "Painel de acessibilidade", "summary": "Falhas medidas por tela, sem envio externo.",
        "doc": "docs/ACCESSIBILITY.md", "function": "G.a11y.audit",
    },
    "layout-restore": {
        "title": "Restauração de layout", "summary": "Recuperação do estado local após falha da interface.",
        "doc": "docs/W3_23C.md", "function": "restore_layout",
    },
}

SCREEN_HELP = {
    "imagens": ("pixel-grid", "image-diff"),
    "mapa": ("map-scale", "coordinates"),
    "linha-do-tempo": ("timeline",),
    "caderno": ("private-notes", "masks"),
    "relatorio": ("report-preview", "references"),
    "apresentacao": ("presentation", "masks"),
    "ajuda": ("walkthrough", "glossary", "languages"),
    "acessibilidade": ("a11y-panel",),
    "sistema": ("layout-restore",),
}


def _local_doc(path: str) -> str:
    value = _text(path, "doc", limit=160)
    if value.startswith("/") or ".." in value.split("/") or "\\" in value:
        raise ValidationError("doc must be a relative repository path", field="doc")
    return value


def contextual_help(topic: str) -> dict[str, Any]:
    """Ajuda contextual apontando para documentação local (G-1148)."""
    key = _text(topic, "topic", limit=80)
    entry = HELP_TOPICS.get(key)
    if entry is None:
        raise ValidationError(f"unknown help topic: {key}", field="topic")
    return {
        "kind": "contextual-help", "topic": key, "title": entry["title"],
        "summary": entry["summary"], "doc": _local_doc(entry["doc"]),
        "module": MODULE if entry["function"] != "G.a11y.audit" else "web/a11y.js",
        "function": entry["function"], "url": None, "network": False,
    }


def help_for_screen(screen: str) -> list[dict[str, Any]]:
    key = _text(screen, "screen", limit=80)
    topics = SCREEN_HELP.get(key)
    if topics is None:
        raise ValidationError(f"unknown screen: {key}", field="screen")
    return [contextual_help(topic) for topic in topics]


# G-1150 --------------------------------------------------------------------

LAYOUT_VERSION = 1
LAYOUT_DEFAULTS: dict[str, Any] = {
    "active_view": "overview",
    "rail_width": 260,
    "panel_width": 340,
    "density": "comfortable",
}
LAYOUT_VIEWS = (
    "overview", "cases", "evidence", "graph", "map", "timeline",
    "report", "settings",
)
LAYOUT_DENSITIES = ("compact", "comfortable")
_LAYOUT_RANGES = {"rail_width": (180, 480), "panel_width": (240, 720)}


def _sanitize_layout(state: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    issues: list[str] = []
    result = dict(LAYOUT_DEFAULTS)
    for key in ("rail_width", "panel_width"):
        if key not in state:
            continue
        value = state[key]
        low, high = _LAYOUT_RANGES[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            issues.append(f"{key}_invalid")
            continue
        number = int(value)
        result[key] = min(high, max(low, number))
        if number != result[key]:
            issues.append(f"{key}_clamped")
    view = state.get("active_view")
    if view is not None:
        if view in LAYOUT_VIEWS:
            result["active_view"] = view
        else:
            issues.append("active_view_unknown")
    density = state.get("density")
    if density is not None:
        if density in LAYOUT_DENSITIES:
            result["density"] = density
        else:
            issues.append("density_unknown")
    return result, issues


def layout_snapshot(state: Mapping[str, Any], *, version: int = LAYOUT_VERSION) -> dict[str, Any]:
    """Snapshot canônico e com checksum de um estado de layout (G-1150)."""
    version = int(_number(version, "version", minimum=1, maximum=1000, integer=True))
    clean, _ = _sanitize_layout(_mapping(state, "state"))
    payload = json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return {
        "kind": "layout-snapshot", "version": version, "state": clean,
        "checksum": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "bytes": len(payload.encode("utf-8")),
    }


def restore_layout(raw: Any, *, current_version: int = LAYOUT_VERSION) -> dict[str, Any]:
    """Restaura layout após falha; dados corrompidos caem nos padrões locais.

    Aceita um objeto ou uma string JSON. Nunca lança para conteúdo inválido
    dentro do snapshot: cada campo é validado e substituído isoladamente.
    """
    current_version = int(_number(current_version, "current_version", minimum=1, maximum=1000, integer=True))
    issues: list[str] = []
    snapshot: Any = raw
    if isinstance(raw, str):
        if len(raw) > MAX_SNAPSHOT_CHARS:
            return {
                "state": dict(LAYOUT_DEFAULTS), "restored": False,
                "fallback_used": True, "issues": ["snapshot_too_large"],
            }
        try:
            snapshot = json.loads(raw)
        except (ValueError, TypeError):
            return {
                "state": dict(LAYOUT_DEFAULTS), "restored": False,
                "fallback_used": True, "issues": ["invalid_json"],
            }
    if not isinstance(snapshot, Mapping):
        return {
            "state": dict(LAYOUT_DEFAULTS), "restored": False,
            "fallback_used": True, "issues": ["invalid_snapshot"],
        }
    version = snapshot.get("version")
    if version != current_version:
        issues.append("version_mismatch")
    state_value = snapshot.get("state", {})
    if not isinstance(state_value, Mapping):
        issues.append("invalid_state")
        state_value = {}
    clean, field_issues = _sanitize_layout(state_value)
    issues.extend(field_issues)
    checksum = snapshot.get("checksum")
    expected = layout_snapshot(dict(state_value) if isinstance(state_value, Mapping) else {})["checksum"]
    if not isinstance(checksum, str) or checksum != expected:
        issues.append("checksum_mismatch")
    trusted = not issues
    return {
        "state": clean if trusted else dict(LAYOUT_DEFAULTS),
        "restored": trusted,
        "fallback_used": not trusted,
        "issues": issues,
    }
