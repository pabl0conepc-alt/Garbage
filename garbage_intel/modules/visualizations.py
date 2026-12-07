"""Visualizações em SVG (grupo J — Plataforma, lote J02).

Gráficos gerados só com a biblioteca padrão, em paleta monocromática
(preto, branco e cinzas), sem dependências e sem rede. Todas as funções
devolvem SVG como texto, exceto a camada de anotações (dicionário com o
fragmento SVG) e o drill-down (registros do SQLite).

Limitação LGPD: os gráficos só mostram dados já presentes no caso; nada
aqui coleta ou expõe dado pessoal novo.
"""

from __future__ import annotations

import math
import re
import sqlite3
import statistics
from datetime import date, datetime
from typing import Any
from xml.sax.saxutils import escape as _esc

from ..errors import ValidationError

__all__ = [
    "render_entity_graph_svg",
    "render_timeline_chart",
    "render_heatmap",
    "render_bar_chart",
    "render_pie_chart",
    "render_sparkline",
    "render_choropleth",
    "render_network_topology",
    "render_histogram",
    "render_scatter_plot",
    "render_gantt_chart",
    "render_sankey_diagram",
    "render_tree_map",
    "create_annotation_layer",
    "drill_down_from_chart",
]

#: Cinzas da paleta monocromática (do mais claro ao mais escuro).
GRAYS = ("#f2f2f2", "#e0e0e0", "#c8c8c8", "#a8a8a8", "#888888",
         "#666666", "#444444", "#222222", "#000000")

_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_COLUMN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _svg_open(width: int, height: int, title: str) -> str:
    """Abre um documento SVG com título acessível."""
    return (f"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\""
            f" height=\"{height}\" role=\"img\">"
            f"<title>{_esc(title)}</title>")


def _gray_for(value: float, maximum: float) -> str:
    """Mapeia um valor 0..máximo para um cinza (claro -> escuro)."""
    if maximum <= 0:
        return GRAYS[0]
    ratio = max(0.0, min(1.0, value / maximum))
    index = min(len(GRAYS) - 1, int(ratio * len(GRAYS)))
    return GRAYS[index]


def _check_non_empty(items: Any, campo: str) -> list:
    """Valida uma lista não vazia de itens."""
    if not isinstance(items, list) or not items:
        raise ValidationError(f"{campo} deve ser uma lista não vazia", field=campo)
    return items


def _parse_time(value: Any) -> float:
    """Converte data/hora (ISO ou datetime/date) em timestamp."""
    if isinstance(value, datetime):
        return value.timestamp()
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day).timestamp()
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            raise ValidationError(f"data/hora inválida: {value!r}", field="time")
    raise ValidationError(f"data/hora inválida: {value!r}", field="time")


def render_entity_graph_svg(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    width: int = 640,
    height: int = 400,
) -> str:
    """Renderiza um grafo de entidades em SVG interativo.

    Os nós são dispostos em círculo; as arestas ligam ``source`` a
    ``target``. Cada nó vira um ``<g>`` com título (tooltip nativo).
    """
    nodes = _check_non_empty(nodes, "nodes")
    if not isinstance(edges, list):
        raise ValidationError("edges deve ser uma lista", field="edges")
    ids = [str(n.get("id")) for n in nodes]
    if any(n.get("id") is None for n in nodes):
        raise ValidationError("cada nó precisa de id", field="nodes")
    if len(set(ids)) != len(ids):
        raise ValidationError("ids de nós duplicados", field="nodes")
    known = set(ids)
    for edge in edges:
        if not isinstance(edge, dict):
            raise ValidationError("cada aresta deve ser um objeto", field="edges")
        if str(edge.get("source")) not in known or str(edge.get("target")) not in known:
            raise ValidationError(
                f"aresta com nó desconhecido: {edge!r}", field="edges")
    cx, cy = width // 2, height // 2
    radius = min(width, height) // 2 - 50
    pos: dict[str, tuple[float, float]] = {}
    for i, node in enumerate(nodes):
        angle = 2 * math.pi * i / len(nodes) - math.pi / 2
        pos[str(node["id"])] = (cx + radius * math.cos(angle),
                                cy + radius * math.sin(angle))
    parts = [_svg_open(width, height, "Grafo de entidades")]
    for edge in edges:
        x1, y1 = pos[str(edge["source"])]
        x2, y2 = pos[str(edge["target"])]
        parts.append(
            f"<line x1=\"{x1:.1f}\" y1=\"{y1:.1f}\" x2=\"{x2:.1f}\" y2=\"{y2:.1f}\""
            f" stroke=\"#666\" stroke-width=\"1\">"
            f"<title>{_esc(str(edge.get('label', '')))}</title></line>")
    for node in nodes:
        x, y = pos[str(node["id"])]
        label = str(node.get("label", node["id"]))
        parts.append(
            f"<g><circle cx=\"{x:.1f}\" cy=\"{y:.1f}\" r=\"18\" fill=\"#fff\""
            " stroke=\"#000\" stroke-width=\"1.5\"/>"
            f"<text x=\"{x:.1f}\" y=\"{y + 4:.1f}\" text-anchor=\"middle\""
            " font-size=\"11\" font-family=\"sans-serif\">"
            f"{_esc(label[:12])}</text>"
            f"<title>{_esc(label)}</title></g>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_timeline_chart(
    events: list[dict[str, Any]],
    width: int = 800,
    height: int = 200,
) -> str:
    """Renderiza uma linha do tempo de eventos em SVG.

    Cada evento tem ``time`` (ISO ou datetime) e ``label``; os eventos
    são distribuídos no eixo do tempo e alternam acima/abaixo da linha.
    """
    events = _check_non_empty(events, "events")
    stamps: list[tuple[float, str]] = []
    for event in events:
        if not isinstance(event, dict) or "time" not in event:
            raise ValidationError("cada evento precisa de time", field="events")
        stamps.append((_parse_time(event["time"]),
                       str(event.get("label", ""))))
    stamps.sort()
    start, end = stamps[0][0], stamps[-1][0]
    span = end - start if end > start else 1.0
    mid = height // 2
    parts = [_svg_open(width, height, "Linha do tempo"),
             f"<line x1=\"20\" y1=\"{mid}\" x2=\"{width - 20}\" y2=\"{mid}\""
             " stroke=\"#000\" stroke-width=\"2\"/>"]
    for i, (stamp, label) in enumerate(stamps):
        x = 20 + (width - 40) * (stamp - start) / span
        above = i % 2 == 0
        y = mid - 30 if above else mid + 30
        parts.append(
            f"<circle cx=\"{x:.1f}\" cy=\"{mid}\" r=\"4\" fill=\"#000\"/>"
            f"<line x1=\"{x:.1f}\" y1=\"{mid}\" x2=\"{x:.1f}\" y2=\"{y}\""
            " stroke=\"#666\" stroke-width=\"1\"/>"
            f"<text x=\"{x:.1f}\" y=\"{y + (4 if above else 12)}\""
            " text-anchor=\"middle\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(label[:40])}</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_heatmap(
    values: list[dict[str, Any]] | dict[tuple[int, int], float],
    width: int = 720,
    height: int = 210,
) -> str:
    """Renderiza um mapa de calor de atividade por dia e hora.

    Aceita lista de ``{"day": 0-6, "hour": 0-23, "value": n}`` ou um
    dicionário ``{(dia, hora): valor}``. O cinza escurece com o valor.
    """
    cells: dict[tuple[int, int], float] = {}
    if isinstance(values, dict):
        items = values.items()
    elif isinstance(values, list):
        items = []
        for entry in values:
            if not isinstance(entry, dict):
                raise ValidationError("cada célula deve ser um objeto",
                                      field="values")
            items.append(((entry.get("day"), entry.get("hour")),
                          entry.get("value", 0)))
    else:
        raise ValidationError("values deve ser lista ou dicionário",
                              field="values")
    for (day, hour), value in items:
        if not isinstance(day, int) or not 0 <= day <= 6:
            raise ValidationError(f"day inválido: {day!r}", field="values")
        if not isinstance(hour, int) or not 0 <= hour <= 23:
            raise ValidationError(f"hour inválido: {hour!r}", field="values")
        if not isinstance(value, (int, float)) or value < 0:
            raise ValidationError(f"value inválido: {value!r}", field="values")
        cells[(day, hour)] = cells.get((day, hour), 0.0) + float(value)
    maximum = max(cells.values(), default=0.0)
    cell_w = (width - 60) / 24
    cell_h = (height - 30) / 7
    days = ("seg", "ter", "qua", "qui", "sex", "sáb", "dom")
    parts = [_svg_open(width, height, "Mapa de calor")]
    for day in range(7):
        parts.append(
            f"<text x=\"50\" y=\"{30 + day * cell_h + cell_h / 2 + 4:.1f}\""
            " text-anchor=\"end\" font-size=\"10\""
            f" font-family=\"sans-serif\">{days[day]}</text>")
        for hour in range(24):
            value = cells.get((day, hour), 0.0)
            fill = _gray_for(value, maximum)
            parts.append(
                f"<rect x=\"{60 + hour * cell_w:.1f}\""
                f" y=\"{30 + day * cell_h:.1f}\""
                f" width=\"{cell_w - 1:.1f}\" height=\"{cell_h - 1:.1f}\""
                f" fill=\"{fill}\" stroke=\"#fff\">"
                f"<title>dia {day} hora {hour}: {value:g}</title></rect>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_bar_chart(
    counts: dict[str, float],
    width: int = 640,
    height: int = 300,
) -> str:
    """Renderiza um gráfico de barras de contagens por categoria."""
    if not isinstance(counts, dict) or not counts:
        raise ValidationError("counts deve ser um dicionário não vazio",
                              field="counts")
    for key, value in counts.items():
        if not isinstance(value, (int, float)) or value < 0:
            raise ValidationError(f"valor inválido para {key!r}: {value!r}",
                                  field="counts")
    maximum = max(counts.values())
    if maximum <= 0:
        raise ValidationError("counts sem valores positivos", field="counts")
    items = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    bar_h = (height - 50) / len(items)
    parts = [_svg_open(width, height, "Gráfico de barras")]
    for i, (label, value) in enumerate(items):
        y = 20 + i * bar_h
        bar_w = (width - 220) * value / maximum
        parts.append(
            f"<text x=\"10\" y=\"{y + bar_h / 2 + 4:.1f}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(str(label)[:24])}</text>"
            f"<rect x=\"200\" y=\"{y + 2:.1f}\" width=\"{bar_w:.1f}\""
            f" height=\"{bar_h - 4:.1f}\" fill=\"#000\"/>"
            f"<text x=\"{205 + bar_w:.1f}\" y=\"{y + bar_h / 2 + 4:.1f}\""
            f" font-size=\"11\" font-family=\"sans-serif\">{value:g}</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_pie_chart(
    parts_values: dict[str, float],
    width: int = 320,
    height: int = 320,
) -> str:
    """Renderiza um gráfico de setores (pizza) de uma distribuição."""
    if not isinstance(parts_values, dict) or not parts_values:
        raise ValidationError("parts deve ser um dicionário não vazio",
                              field="parts")
    for key, value in parts_values.items():
        if not isinstance(value, (int, float)) or value < 0:
            raise ValidationError(f"valor inválido para {key!r}: {value!r}",
                                  field="parts")
    total = sum(parts_values.values())
    if total <= 0:
        raise ValidationError("parts sem valores positivos", field="parts")
    cx, cy, radius = width // 2, height // 2, min(width, height) // 2 - 40
    parts = [_svg_open(width, height, "Gráfico de setores")]
    start = -math.pi / 2
    legend_y = height - 20
    for i, (label, value) in enumerate(parts_values.items()):
        frac = value / total
        end = start + frac * 2 * math.pi
        fill = GRAYS[1 + (i % (len(GRAYS) - 1))]
        if frac >= 1.0:
            parts.append(
                f"<circle cx=\"{cx}\" cy=\"{cy}\" r=\"{radius}\" fill=\"{fill}\""
                " stroke=\"#fff\"/>")
        else:
            x1, y1 = cx + radius * math.cos(start), cy + radius * math.sin(start)
            x2, y2 = cx + radius * math.cos(end), cy + radius * math.sin(end)
            large = 1 if frac > 0.5 else 0
            parts.append(
                f"<path d=\"M{cx},{cy} L{x1:.1f},{y1:.1f} "
                f"A{radius},{radius} 0 {large} 1 {x2:.1f},{y2:.1f} Z\""
                f" fill=\"{fill}\" stroke=\"#fff\"/>")
        parts.append(
            f"<text x=\"10\" y=\"{legend_y}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(str(label)[:24])}:"
            f" {value:g} ({frac:.0%})</text>")
        legend_y -= 16
        start = end
    parts.append("</svg>")
    return "\n".join(parts)


def render_sparkline(
    values: list[float],
    width: int = 200,
    height: int = 40,
) -> str:
    """Renderiza um mini gráfico de tendência (sparkline) para séries."""
    values = _check_non_empty(values, "values")
    if any(not isinstance(v, (int, float)) for v in values):
        raise ValidationError("values deve conter só números", field="values")
    if len(values) == 1:
        points = f"{width // 2},{height // 2}"
    else:
        low, high = min(values), max(values)
        span = high - low if high > low else 1.0
        coords = []
        for i, value in enumerate(values):
            x = i * (width - 4) / (len(values) - 1) + 2
            y = height - 4 - (value - low) / span * (height - 8)
            coords.append(f"{x:.1f},{y:.1f}")
        points = " ".join(coords)
    return (
        _svg_open(width, height, "Sparkline")
        + f"<polyline points=\"{points}\" fill=\"none\" stroke=\"#000\""
        " stroke-width=\"1.5\"/></svg>"
    )


def render_choropleth(
    regions: list[dict[str, Any]],
    width: int = 640,
    height: int = 400,
) -> str:
    """Renderiza um mapa coroplético de ocorrências por região.

    Cada região tem ``name``, ``value`` e geometria retangular
    (``x``, ``y``, ``w``, ``h``); sem geometria, as regiões são
    dispostas em grade automática. O cinza escurece com o valor.
    """
    regions = _check_non_empty(regions, "regions")
    maximum = 0.0
    for region in regions:
        if not isinstance(region, dict) or "name" not in region:
            raise ValidationError("cada região precisa de name", field="regions")
        value = region.get("value", 0)
        if not isinstance(value, (int, float)) or value < 0:
            raise ValidationError(f"value inválido: {value!r}", field="regions")
        maximum = max(maximum, float(value))
    cols = math.ceil(math.sqrt(len(regions)))
    cell_w, cell_h = width / cols, height / math.ceil(len(regions) / cols)
    parts = [_svg_open(width, height, "Mapa coroplético")]
    for i, region in enumerate(regions):
        if all(k in region for k in ("x", "y", "w", "h")):
            x, y, w, h = (float(region[k]) for k in ("x", "y", "w", "h"))
        else:
            x = (i % cols) * cell_w
            y = (i // cols) * cell_h
            w, h = cell_w - 2, cell_h - 2
        fill = _gray_for(float(region.get("value", 0)), maximum)
        parts.append(
            f"<rect x=\"{x:.1f}\" y=\"{y:.1f}\" width=\"{w:.1f}\""
            f" height=\"{h:.1f}\" fill=\"{fill}\" stroke=\"#000\">"
            f"<title>{_esc(str(region['name']))}:"
            f" {region.get('value', 0):g}</title></rect>"
            f"<text x=\"{x + 6:.1f}\" y=\"{y + 16:.1f}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(str(region['name'])[:24])}</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_network_topology(
    hosts: list[dict[str, Any]],
    links: list[dict[str, Any]],
    width: int = 640,
    height: int = 400,
) -> str:
    """Renderiza a topologia de rede a partir de artefatos.

    Cada host tem ``id`` e ``label``; ``x``/``y`` opcionais (sem eles,
    os hosts são dispostos em círculo). Os links ligam ``source`` a
    ``target``.
    """
    hosts = _check_non_empty(hosts, "hosts")
    if not isinstance(links, list):
        raise ValidationError("links deve ser uma lista", field="links")
    ids = [str(h.get("id")) for h in hosts]
    if any(h.get("id") is None for h in hosts):
        raise ValidationError("cada host precisa de id", field="hosts")
    if len(set(ids)) != len(ids):
        raise ValidationError("ids de hosts duplicados", field="hosts")
    known = set(ids)
    for link in links:
        if not isinstance(link, dict):
            raise ValidationError("cada link deve ser um objeto", field="links")
        if str(link.get("source")) not in known or str(link.get("target")) not in known:
            raise ValidationError(f"link com host desconhecido: {link!r}",
                                  field="links")
    cx, cy = width // 2, height // 2
    radius = min(width, height) // 2 - 60
    pos: dict[str, tuple[float, float]] = {}
    for i, host in enumerate(hosts):
        if "x" in host and "y" in host:
            pos[str(host["id"])] = (float(host["x"]), float(host["y"]))
        else:
            angle = 2 * math.pi * i / len(hosts) - math.pi / 2
            pos[str(host["id"])] = (cx + radius * math.cos(angle),
                                    cy + radius * math.sin(angle))
    parts = [_svg_open(width, height, "Topologia de rede")]
    for link in links:
        x1, y1 = pos[str(link["source"])]
        x2, y2 = pos[str(link["target"])]
        parts.append(
            f"<line x1=\"{x1:.1f}\" y1=\"{y1:.1f}\" x2=\"{x2:.1f}\" y2=\"{y2:.1f}\""
            f" stroke=\"#000\" stroke-width=\"1.5\">"
            f"<title>{_esc(str(link.get('label', '')))}</title></line>")
    for host in hosts:
        x, y = pos[str(host["id"])]
        label = str(host.get("label", host["id"]))
        parts.append(
            f"<g><rect x=\"{x - 30:.1f}\" y=\"{y - 14:.1f}\" width=\"60\""
            " height=\"28\" fill=\"#fff\" stroke=\"#000\"/>"
            f"<text x=\"{x:.1f}\" y=\"{y + 4:.1f}\" text-anchor=\"middle\""
            " font-size=\"11\" font-family=\"sans-serif\">"
            f"{_esc(label[:12])}</text>"
            f"<title>{_esc(label)}</title></g>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_histogram(
    values: list[float],
    bins: int = 10,
    width: int = 640,
    height: int = 300,
) -> str:
    """Renderiza um histograma da distribuição de valores."""
    values = _check_non_empty(values, "values")
    if any(not isinstance(v, (int, float)) for v in values):
        raise ValidationError("values deve conter só números", field="values")
    if isinstance(bins, bool) or not isinstance(bins, int) or bins < 1:
        raise ValidationError("bins deve ser inteiro positivo", field="bins")
    low, high = min(values), max(values)
    span = high - low if high > low else 1.0
    counts = [0] * bins
    for value in values:
        index = min(bins - 1, int((value - low) / span * bins))
        counts[index] += 1
    maximum = max(counts)
    bar_w = (width - 40) / bins
    parts = [_svg_open(width, height, "Histograma")]
    for i, count in enumerate(counts):
        bar_h = (height - 60) * count / maximum if maximum else 0
        x = 20 + i * bar_w
        lo = low + span * i / bins
        hi = low + span * (i + 1) / bins
        parts.append(
            f"<rect x=\"{x + 1:.1f}\" y=\"{height - 40 - bar_h:.1f}\""
            f" width=\"{bar_w - 2:.1f}\" height=\"{bar_h:.1f}\" fill=\"#000\">"
            f"<title>{lo:.2f} – {hi:.2f}: {count}</title></rect>"
            f"<text x=\"{x + bar_w / 2:.1f}\" y=\"{height - 24}\""
            " text-anchor=\"middle\" font-size=\"9\""
            f" font-family=\"sans-serif\">{count}</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_scatter_plot(
    points: list[dict[str, Any]],
    width: int = 640,
    height: int = 400,
) -> str:
    """Renderiza uma dispersão de duas variáveis, com rótulos."""
    points = _check_non_empty(points, "points")
    coords: list[tuple[float, float, str]] = []
    for point in points:
        if not isinstance(point, dict) or "x" not in point or "y" not in point:
            raise ValidationError("cada ponto precisa de x e y", field="points")
        x, y = point["x"], point["y"]
        if not isinstance(x, (int, float)) or not isinstance(y, (int, float)):
            raise ValidationError("x e y devem ser números", field="points")
        coords.append((float(x), float(y), str(point.get("label", ""))))
    xs = [c[0] for c in coords]
    ys = [c[1] for c in coords]
    x_min, x_max = min(xs), max(xs)
    y_min, y_max = min(ys), max(ys)
    x_span = x_max - x_min if x_max > x_min else 1.0
    y_span = y_max - y_min if y_max > y_min else 1.0
    parts = [_svg_open(width, height, "Dispersão"),
             f"<line x1=\"40\" y1=\"{height - 40}\" x2=\"{width - 20}\""
             f" y2=\"{height - 40}\" stroke=\"#000\"/>",
             f"<line x1=\"40\" y1=\"20\" x2=\"40\" y2=\"{height - 40}\""
             " stroke=\"#000\"/>"]
    for x, y, label in coords:
        px = 40 + (width - 70) * (x - x_min) / x_span
        py = height - 40 - (height - 70) * (y - y_min) / y_span
        parts.append(
            f"<circle cx=\"{px:.1f}\" cy=\"{py:.1f}\" r=\"4\" fill=\"#000\">"
            f"<title>{_esc(label)} ({x:g}, {y:g})</title></circle>")
        if label:
            parts.append(
                f"<text x=\"{px + 6:.1f}\" y=\"{py - 4:.1f}\" font-size=\"10\""
                f" font-family=\"sans-serif\">{_esc(label[:20])}</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_gantt_chart(
    tasks: list[dict[str, Any]],
    width: int = 800,
    height: int = 300,
) -> str:
    """Renderiza um Gantt de tarefas e prazos do caso.

    Cada tarefa tem ``name``, ``start`` e ``end`` (ISO ou datetime).
    """
    tasks = _check_non_empty(tasks, "tasks")
    parsed: list[tuple[str, float, float]] = []
    for task in tasks:
        if not isinstance(task, dict) or "name" not in task:
            raise ValidationError("cada tarefa precisa de name", field="tasks")
        if "start" not in task or "end" not in task:
            raise ValidationError("cada tarefa precisa de start e end",
                                  field="tasks")
        start = _parse_time(task["start"])
        end = _parse_time(task["end"])
        if end < start:
            raise ValidationError(
                f"tarefa {task['name']!r} termina antes de começar",
                field="tasks")
        parsed.append((str(task["name"]), start, end))
    start = min(p[1] for p in parsed)
    end = max(p[2] for p in parsed)
    span = end - start if end > start else 1.0
    row_h = (height - 40) / len(parsed)
    parts = [_svg_open(width, height, "Gantt")]
    for i, (name, t_start, t_end) in enumerate(parsed):
        y = 20 + i * row_h
        x = 160 + (width - 200) * (t_start - start) / span
        w = max(2.0, (width - 200) * (t_end - t_start) / span)
        parts.append(
            f"<text x=\"10\" y=\"{y + row_h / 2 + 4:.1f}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(name[:24])}</text>"
            f"<rect x=\"{x:.1f}\" y=\"{y + 3:.1f}\" width=\"{w:.1f}\""
            f" height=\"{row_h - 6:.1f}\" fill=\"#000\">"
            f"<title>{_esc(name)}</title></rect>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_sankey_diagram(
    flows: list[dict[str, Any]],
    width: int = 640,
    height: int = 400,
) -> str:
    """Renderiza um fluxo Sankey entre fontes e entidades.

    Cada fluxo tem ``source``, ``target`` e ``value``; as fontes ficam
    à esquerda e os destinos à direita, ligados por curvas cuja
    espessura é proporcional ao valor.
    """
    flows = _check_non_empty(flows, "flows")
    sources: list[str] = []
    targets: list[str] = []
    parsed: list[tuple[str, str, float]] = []
    for flow in flows:
        if not isinstance(flow, dict):
            raise ValidationError("cada fluxo deve ser um objeto", field="flows")
        source, target = str(flow.get("source", "")), str(flow.get("target", ""))
        value = flow.get("value", 0)
        if not source or not target:
            raise ValidationError("fluxo sem source ou target", field="flows")
        if not isinstance(value, (int, float)) or value <= 0:
            raise ValidationError(f"value inválido: {value!r}", field="flows")
        parsed.append((source, target, float(value)))
        if source not in sources:
            sources.append(source)
        if target not in targets:
            targets.append(target)
    total = sum(v for _, _, v in parsed)
    max_flow = max(v for _, _, v in parsed)
    left_h = height / max(len(sources), 1)
    right_h = height / max(len(targets), 1)
    parts = [_svg_open(width, height, "Sankey")]
    src_y: dict[str, float] = {}
    for i, source in enumerate(sources):
        y = i * left_h + left_h / 2
        src_y[source] = y
        parts.append(
            f"<rect x=\"10\" y=\"{y - 12:.1f}\" width=\"110\" height=\"24\""
            " fill=\"#fff\" stroke=\"#000\"/>"
            f"<text x=\"16\" y=\"{y + 4:.1f}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(source[:16])}</text>")
    tgt_y: dict[str, float] = {}
    for i, target in enumerate(targets):
        y = i * right_h + right_h / 2
        tgt_y[target] = y
        parts.append(
            f"<rect x=\"{width - 120}\" y=\"{y - 12:.1f}\" width=\"110\""
            " height=\"24\" fill=\"#000\"/>"
            f"<text x=\"{width - 114}\" y=\"{y + 4:.1f}\" font-size=\"11\""
            f" fill=\"#fff\" font-family=\"sans-serif\">{_esc(target[:16])}</text>")
    for source, target, value in parsed:
        y1, y2 = src_y[source], tgt_y[target]
        thick = max(2.0, 24 * value / max_flow)
        mid_x = width / 2
        parts.append(
            f"<path d=\"M120,{y1:.1f} C{mid_x},{y1:.1f} {mid_x},{y2:.1f}"
            f" {width - 120},{y2:.1f}\" fill=\"none\" stroke=\"#888\""
            f" stroke-width=\"{thick:.1f}\" stroke-opacity=\"0.6\">"
            f"<title>{_esc(source)} → {_esc(target)}: {value:g}"
            f" ({value / total:.0%})</title></path>")
    parts.append("</svg>")
    return "\n".join(parts)


def render_tree_map(
    items: list[dict[str, Any]],
    width: int = 640,
    height: int = 400,
) -> str:
    """Renderiza um treemap de volumes por categoria.

    Cada item tem ``label`` e ``value``; a área de cada retângulo é
    proporcional ao valor, em faixas horizontais empilhadas.
    """
    items = _check_non_empty(items, "items")
    parsed: list[tuple[str, float]] = []
    for item in items:
        if not isinstance(item, dict) or "label" not in item:
            raise ValidationError("cada item precisa de label", field="items")
        value = item.get("value", 0)
        if not isinstance(value, (int, float)) or value < 0:
            raise ValidationError(f"value inválido: {value!r}", field="items")
        parsed.append((str(item["label"]), float(value)))
    total = sum(v for _, v in parsed)
    if total <= 0:
        raise ValidationError("items sem valores positivos", field="items")
    parts = [_svg_open(width, height, "Treemap")]
    y = 0.0
    for i, (label, value) in enumerate(parsed):
        h = height * value / total
        fill = GRAYS[1 + (i % (len(GRAYS) - 1))]
        parts.append(
            f"<rect x=\"0\" y=\"{y:.1f}\" width=\"{width}\" height=\"{h:.1f}\""
            f" fill=\"{fill}\" stroke=\"#fff\">"
            f"<title>{_esc(label)}: {value:g} ({value / total:.0%})</title>"
            "</rect>"
            f"<text x=\"8\" y=\"{y + 16:.1f}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(label[:40])}: {value:g}</text>")
        y += h
    parts.append("</svg>")
    return "\n".join(parts)


def create_annotation_layer(
    chart_id: str,
    annotations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Cria uma camada de anotações sobre um gráfico ou mapa.

    Cada anotação tem ``x``, ``y`` (coordenadas do SVG) e ``text``.
    Devolve o dicionário da camada com o fragmento SVG (``<g>``) pronto
    para sobrepor ao gráfico de ``chart_id``.
    """
    if not isinstance(chart_id, str) or not chart_id.strip():
        raise ValidationError("chart_id é obrigatório", field="chart_id")
    if not isinstance(annotations, list):
        raise ValidationError("annotations deve ser uma lista",
                              field="annotations")
    clean: list[dict[str, Any]] = []
    fragments: list[str] = []
    for note in annotations:
        if not isinstance(note, dict):
            raise ValidationError("cada anotação deve ser um objeto",
                                  field="annotations")
        x, y = note.get("x"), note.get("y")
        text = note.get("text", "")
        if not isinstance(x, (int, float)) or not isinstance(y, (int, float)):
            raise ValidationError("anotação sem x/y numéricos",
                                  field="annotations")
        if not isinstance(text, str) or not text.strip():
            raise ValidationError("anotação sem text", field="annotations")
        clean.append({"x": x, "y": y, "text": text.strip()})
        fragments.append(
            f"<g><circle cx=\"{x}\" cy=\"{y}\" r=\"4\" fill=\"#000\"/>"
            f"<text x=\"{x + 8}\" y=\"{y + 4}\" font-size=\"11\""
            f" font-family=\"sans-serif\">{_esc(text.strip()[:80])}</text></g>")
    svg = "<g class=\"annotations\">\n" + "\n".join(fragments) + "\n</g>"
    return {"chart_id": chart_id.strip(), "annotations": clean, "svg": svg,
            "count": len(clean)}


def drill_down_from_chart(
    conn: sqlite3.Connection,
    table: str,
    filters: dict[str, Any] | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Navega do gráfico aos registros que o compõem.

    Consulta a tabela local com os filtros do segmento do gráfico e
    devolve as linhas. O nome da tabela e das colunas é validado como
    identificador para não permitir injeção de SQL.
    """
    if not isinstance(table, str) or not _TABLE_RE.match(table):
        raise ValidationError(f"tabela inválida: {table!r}", field="table")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit deve ser inteiro positivo", field="limit")
    filters = filters or {}
    if not isinstance(filters, dict):
        raise ValidationError("filters deve ser um dicionário", field="filters")
    clauses: list[str] = []
    params: list[Any] = []
    for column, value in filters.items():
        if not _COLUMN_RE.match(column):
            raise ValidationError(f"coluna inválida: {column!r}", field="filters")
        clauses.append(f'"{column}" = ?')
        params.append(value)
    sql = f'SELECT * FROM "{table}"'
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " LIMIT ?"
    params.append(limit)
    try:
        cursor = conn.execute(sql, params)
        columns = [d[0] for d in cursor.description] if cursor.description else []
        rows = [dict(zip(columns, row)) for row in cursor.fetchall()]
    except sqlite3.Error as exc:
        raise ValidationError(f"consulta falhou: {exc}", field="table")
    return {"table": table, "filters": dict(filters), "rows": rows,
            "count": len(rows)}
