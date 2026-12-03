"""Sniper reports: JSON, CSV, HTML (interactive graph) and PDF.

All four are built from the same report dictionary, so they carry the same
facts: root indicator, purpose, scope, sources and their status, findings by
category with confidence and provenance, the relationship graph, the
execution timeline, suppressions, errors and limitations. The PDF writer is
a small standard-library implementation (Helvetica, vector graph); browsers
can also print the HTML report.
"""

from __future__ import annotations

import csv
import html
import io
import json
import math
from typing import Any

from .. import __version__
from . import catalog
from .engine import describe, get_search

LIMITATIONS = (
    "Resultados vêm de fontes públicas e APIs de terceiros no momento da coleta; podem mudar ou estar desatualizados.",
    "Correspondência por nome (empresas, sanções, vazamentos jornalísticos, usernames) é pista, não identificação: homônimos são comuns.",
    "Duas fontes que repetem o mesmo dado podem ter copiado uma da outra; corroboração não é prova independente.",
    "Geolocalização de IP indica a rede, nunca a posição de uma pessoa.",
    "Fontes sem chave configurada ou ferramenta instalada não foram consultadas (ver status das fontes).",
    "Dados pessoais de terceiros encontrados nos resultados foram omitidos; cada omissão está listada com o motivo.",
)
CONFIDENCE_LABELS = {
    "confirmed": "confirmado",
    "probable": "provável",
    "possible": "possível",
    "unverified": "não verificado",
    "contradictory": "contraditório",
}


def build(database: str, search_id: str) -> dict[str, Any]:
    search = get_search(database, search_id, include_raw=True)
    catalogue = {item["connector_id"]: item for item in describe(database)["connectors"]}
    consulted: dict[str, dict[str, Any]] = {}
    for event in search["events"]:
        connector_id = event["connector_id"]
        if not connector_id:
            continue
        status = event["message"].split(f"{connector_id} ", 1)[-1].split(" ", 1)[0]
        entry = consulted.setdefault(connector_id, {
            "connector_id": connector_id,
            "name": catalogue.get(connector_id, {}).get("name", connector_id),
            "category": catalog.CATEGORIES.get(catalog.category_of(connector_id), ""),
            "statuses": {},
            "elapsed_ms": 0,
        })
        entry["statuses"][status] = entry["statuses"].get(status, 0) + 1
        entry["elapsed_ms"] += event["elapsed_ms"]
    by_category: dict[str, list[dict[str, Any]]] = {}
    for finding in search["findings"]:
        by_category.setdefault(catalog.CATEGORIES.get(finding["category"], finding["category"]), []).append(finding)
    return {
        "report": "garbage-sniper",
        "generator": f"GARBAGE {__version__}",
        "search": {key: search[key] for key in (
            "id", "root_type", "root_value", "purpose", "legal_basis", "requested_by", "status", "created_at",
            "finished_at", "retention_until", "investigation_id", "query_count", "indicator_count", "finding_count", "error")},
        "options": search["options"],
        "progress": search["progress"],
        "confidence_counts": search["confidence_counts"],
        "sources": sorted(consulted.values(), key=lambda item: (item["category"], item["name"])),
        "findings_by_category": by_category,
        "graph": {"nodes": search["nodes"], "edges": search["edges"]},
        "timeline": search["events"],
        "suppressed": search["suppressed"],
        "errors": [event for event in search["events"] if event["level"] == "error"],
        "limitations": list(LIMITATIONS),
    }


# ---------------------------------------------------------------------------
# JSON and CSV


def to_json(report: dict[str, Any]) -> bytes:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False).encode("utf-8")


CSV_COLUMNS = ("category", "node_type", "node_value", "result_type", "value", "confidence", "confidence_reason",
               "verified", "source_name", "connector_id", "source_type", "method", "source_url", "collected_at",
               "published_at", "response_sha256", "content_hash", "related_indicators")


def to_csv(report: dict[str, Any]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for findings in report["findings_by_category"].values():
        for item in findings:
            row = dict(item, related_indicators=" ".join(item.get("related_indicators") or []))
            writer.writerow([_cell(row.get(column, "")) for column in CSV_COLUMNS])
    return buffer.getvalue().encode("utf-8-sig")


def _cell(value: Any) -> str:
    text = str(value)
    # Spreadsheet formula injection guard. TAB and CR also start formulas in
    # common spreadsheet apps, as cti_bundle_reporting._csv_safe_cell already assumes.
    return "'" + text if text[:1] in {"=", "+", "-", "@", "\t", "\r"} else text


# ---------------------------------------------------------------------------
# Graph layout shared by HTML and PDF


def layout(nodes: list[dict[str, Any]], width: float, height: float) -> dict[tuple[str, str], tuple[float, float]]:
    """Radial layout: the root in the centre, one ring per cascade depth."""
    positions: dict[tuple[str, str], tuple[float, float]] = {}
    if not nodes:
        return positions
    cx, cy = width / 2, height / 2
    rings: dict[int, list[dict[str, Any]]] = {}
    for node in nodes:
        rings.setdefault(int(node["depth"]), []).append(node)
    depth_count = max(rings) if rings else 0
    radius_step = (min(width, height) / 2 - 40) / max(1, depth_count)
    angle_of: dict[str, float] = {}
    for depth, ring in sorted(rings.items()):
        # Children sit next to each other, in the order of their parents' angles.
        ring.sort(key=lambda item: (angle_of.get(item.get("parent_value", ""), 0.0), item["indicator_type"], item["value"]))
        for index, node in enumerate(ring):
            angle_of[f"{node['indicator_type']}:{node['value']}"] = 0.0 if depth == 0 else index / len(ring)
        if depth == 0:
            for node in ring:
                positions[(node["indicator_type"], node["value"])] = (cx, cy)
            continue
        for index, node in enumerate(ring):
            angle = 2 * math.pi * index / len(ring) - math.pi / 2
            positions[(node["indicator_type"], node["value"])] = (
                cx + depth * radius_step * math.cos(angle), cy + depth * radius_step * math.sin(angle))
    return positions


GRAPH_LIMIT = 150
_GRAPH_NOISE = {"out-of-scope", "low-relevance", "limit"}


def graph_subset(report: dict[str, Any], limit: int = GRAPH_LIMIT) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Nodes worth drawing (root, then in-scope by depth and relevance), their
    edges and how many were left out; the full list stays in the tables."""
    nodes = sorted(report["graph"]["nodes"], key=lambda item: (item["depth"], -float(item["relevance"] or 0)))
    chosen = [node for node in nodes if node["depth"] == 0 or node["status"] not in _GRAPH_NOISE][:limit]
    keys = {(node["indicator_type"], node["value"]) for node in chosen}
    edges = [edge for edge in report["graph"]["edges"]
             if (edge["source_type"], edge["source_value"]) in keys and (edge["target_type"], edge["target_value"]) in keys]
    return chosen, edges, len(nodes) - len(chosen)


def _labelled(node: dict[str, Any], total: int) -> bool:
    return total <= 40 or node["depth"] <= 1 or node["status"] == "queried"


NODE_STATUS_LABELS = {
    "queried": "pesquisado", "queued": "na fila", "running": "pesquisando", "out-of-scope": "fora do escopo",
    "low-relevance": "relevância baixa", "limit": "limite por nível", "not-expanded": "não expandido",
    "personal-not-expanded": "dado pessoal (não expandido)", "budget-exhausted": "orçamento esgotado",
    "no-sources": "sem fontes", "cancelled": "cancelado", "error": "erro",
}


def _svg(report: dict[str, Any], width: int = 960, height: int = 720) -> str:
    nodes, edges, _ = graph_subset(report)
    positions = layout(nodes, width, height)
    parts = [f'<svg id="graph" viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Grafo de relacionamentos"><g id="viewport">']
    for edge in edges:
        start = positions.get((edge["source_type"], edge["source_value"]))
        end = positions.get((edge["target_type"], edge["target_value"]))
        if not start or not end:
            continue
        dash = ' stroke-dasharray="4 3"' if edge["confidence"] in {"possible", "unverified", "contradictory"} else ""
        parts.append(
            f'<line x1="{start[0]:.1f}" y1="{start[1]:.1f}" x2="{end[0]:.1f}" y2="{end[1]:.1f}" class="edge"{dash}>'
            f'<title>{html.escape(edge["relation"])} · {html.escape(edge["connector_id"])} · {CONFIDENCE_LABELS.get(edge["confidence"], edge["confidence"])}</title></line>'
        )
    for node in nodes:
        x, y = positions[(node["indicator_type"], node["value"])]
        queried = node["status"] == "queried"
        payload = html.escape(json.dumps({k: node[k] for k in ("indicator_type", "value", "depth", "status", "relevance", "reason", "relation", "parent_value")}, ensure_ascii=False))
        parts.append(
            f'<g class="node{" queried" if queried else ""}" data-type="{html.escape(node["indicator_type"])}" data-node="{payload}">'
            f'<title>{html.escape(node["indicator_type"])} {html.escape(node["value"])}</title>'
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{9 if node["depth"] == 0 else 6 if queried else 4}"/>'
            + (f'<text x="{x + 10:.1f}" y="{y + 4:.1f}">{html.escape(node["value"][:42])}</text>' if _labelled(node, len(nodes)) else "")
            + "</g>"
        )
    parts.append("</g></svg>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# HTML

_HTML_STYLE = """
:root{--fg:#111;--muted:#555;--line:#d4d4d4;--bg:#fff;--soft:#f3f3f3}
@media (prefers-color-scheme:dark){:root{--fg:#eee;--muted:#aaa;--line:#3a3a3a;--bg:#121212;--soft:#1c1c1c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 16px 64px}h1{font-size:28px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:16px;margin:22px 0 8px}.muted{color:var(--muted)}dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}th{font-weight:600;color:var(--muted)}
.badge{display:inline-block;border:1px solid var(--fg);border-radius:999px;padding:0 8px;font-size:12px;white-space:nowrap}.badge.possible,.badge.unverified{border-style:dashed}.badge.contradictory{background:var(--fg);color:var(--bg)}
.wrap{overflow-x:auto}#graph{width:100%;height:auto;border:1px solid var(--line);background:var(--soft);cursor:grab;touch-action:none}
#graph .edge{stroke:var(--muted);stroke-width:1}#graph circle{fill:var(--bg);stroke:var(--fg);stroke-width:1.5}#graph .queried circle{fill:var(--fg)}#graph text{font-size:11px;fill:var(--fg)}
#detail{min-height:2em;font-size:13px;margin-top:8px}details{margin:4px 0}summary{cursor:pointer}pre{white-space:pre-wrap;font-size:12px;background:var(--soft);padding:8px;margin:4px 0}
@media print{#graph{border:none}details{display:none}}
"""

_HTML_SCRIPT = """
(function(){var s=document.getElementById('graph');if(!s)return;var g=document.getElementById('viewport');var t={x:0,y:0,k:1},d=null;
function a(){g.setAttribute('transform','translate('+t.x+' '+t.y+') scale('+t.k+')')}
s.addEventListener('wheel',function(e){e.preventDefault();var f=e.deltaY<0?1.15:1/1.15;t.k=Math.max(.3,Math.min(6,t.k*f));a()},{passive:false});
s.addEventListener('pointerdown',function(e){d={x:e.clientX-t.x,y:e.clientY-t.y}});window.addEventListener('pointerup',function(){d=null});
s.addEventListener('pointermove',function(e){if(d){t.x=e.clientX-d.x;t.y=e.clientY-d.y;a()}});
var o=document.getElementById('detail');s.addEventListener('click',function(e){var n=e.target.closest('.node');if(!n)return;var v=JSON.parse(n.dataset.node);
o.textContent=v.indicator_type+' '+v.value+' — profundidade '+v.depth+', '+v.status+', relevância '+v.relevance+(v.relation?', relação '+v.relation:'')+(v.reason?' — '+v.reason:'')});
var f=document.getElementById('type-filter');if(f)f.addEventListener('change',function(){document.querySelectorAll('#graph .node').forEach(function(n){n.style.display=!f.value||n.dataset.type===f.value?'':'none'})});})();
"""


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def to_html(report: dict[str, Any]) -> bytes:
    search = report["search"]
    out: list[str] = [
        "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>Sniper — {_e(search['root_value'])}</title><style>{_HTML_STYLE}</style></head><body><main>",
        f"<p class=\"muted\">GARBAGE · Sniper · relatório {_e(search['id'])}</p>",
        f"<h1>{_e(search['root_value'])}</h1><p class=\"muted\">{_e(search['root_type'])} · {_e(search['status'])}</p>",
        "<h2>Escopo e finalidade</h2><dl>",
    ]
    for label, value in (
        ("Finalidade", search["purpose"]), ("Base legal", search["legal_basis"] or "não informada"),
        ("Solicitado por", search["requested_by"]), ("Início", search["created_at"]), ("Fim", search["finished_at"] or "—"),
        ("Retenção até", search["retention_until"]),
        ("Cascata", "sim" if report["options"].get("cascade") else "não"), ("Profundidade máx.", report["options"].get("max_depth")),
        ("Consultas (feitas / máx.)", f"{search['query_count']} / {report['options'].get('max_queries')}"),
        ("Trava de escopo", "sim" if report["options"].get("scope_lock") else "não"),
        ("Relevância mínima", report["options"].get("min_relevance")),
    ):
        out.append(f"<dt>{_e(label)}</dt><dd>{_e(value)}</dd>")
    out.append("</dl><h2>Confiança dos resultados</h2><p>")
    out.append(" · ".join(f"{CONFIDENCE_LABELS[key]}: {count}" for key, count in report["confidence_counts"].items()))
    out.append("</p><h2>Fontes consultadas</h2><div class=\"wrap\"><table><tr><th>Fonte</th><th>Categoria</th><th>Status</th><th>Tempo</th></tr>")
    for source in report["sources"]:
        statuses = ", ".join(f"{key} ×{count}" for key, count in source["statuses"].items())
        out.append(f"<tr><td>{_e(source['name'])}</td><td>{_e(source['category'])}</td><td>{_e(statuses)}</td><td>{source['elapsed_ms']} ms</td></tr>")
    out.append("</table></div><h2>Grafo de relacionamentos</h2>")
    types = sorted({node["indicator_type"] for node in report["graph"]["nodes"]})
    out.append("<label>Filtrar tipo <select id=\"type-filter\"><option value=\"\">todos</option>")
    out.extend(f"<option>{_e(kind)}</option>" for kind in types)
    out.append("</select></label>")
    hidden = graph_subset(report)[2]
    if hidden:
        out.append(f"<p class=\"muted\">{hidden} nós fora do escopo, de baixa relevância ou além do limite de {GRAPH_LIMIT} não aparecem no grafo; todos estão na tabela de indicadores.</p>")
    out.append(f"{_svg(report)}<div id=\"detail\" class=\"muted\">Clique em um nó para ver detalhes. Arraste para mover, role para ampliar. Arestas tracejadas: confiança possível, não verificada ou contraditória.</div>")
    out.append("<h3>Indicadores</h3><div class=\"wrap\"><table><tr><th>Tipo</th><th>Valor</th><th>Prof.</th><th>Status</th><th>Relevância</th><th>Motivo</th></tr>")
    for node in report["graph"]["nodes"]:
        out.append(f"<tr><td>{_e(node['indicator_type'])}</td><td>{_e(node['value'])}</td><td>{node['depth']}</td><td>{_e(NODE_STATUS_LABELS.get(node['status'], node['status']))}</td><td>{node['relevance']:.2f}</td><td>{_e(node['reason'])}</td></tr>")
    out.append("</table></div><h2>Resultados por categoria</h2>")
    for category, findings in report["findings_by_category"].items():
        out.append(f"<h3>{_e(category)} ({len(findings)})</h3><div class=\"wrap\"><table><tr><th>Indicador</th><th>Tipo</th><th>Resultado</th><th>Confiança</th><th>Fonte</th><th>Coleta</th></tr>")
        for item in findings:
            link = f'<a href="{_e(item["source_url"])}" rel="noreferrer noopener">{_e(item["source_name"])}</a>' if str(item["source_url"]).startswith(("https://", "http://")) else _e(item["source_name"])
            raw = _e(json.dumps(item.get("raw_data") or {}, ensure_ascii=False, indent=1))
            out.append(
                f"<tr><td>{_e(item['node_value'])}</td><td>{_e(item['result_type'])}</td><td>{_e(item['value'])}"
                f"<details><summary>proveniência</summary><dl><dt>Método</dt><dd>{_e(item['method'])}</dd><dt>Motivo da confiança</dt><dd>{_e(item['confidence_reason'])}</dd>"
                f"<dt>Publicado</dt><dd>{_e(item['published_at'] or '—')}</dd><dt>SHA-256 da resposta</dt><dd>{_e(item['response_sha256'] or '—')}</dd>"
                f"<dt>Indicadores relacionados</dt><dd>{_e(', '.join(item['related_indicators']) or '—')}</dd></dl><pre>{raw}</pre></details></td>"
                f"<td><span class=\"badge {_e(item['confidence'])}\">{_e(CONFIDENCE_LABELS.get(item['confidence'], item['confidence']))}</span></td>"
                f"<td>{link}</td><td>{_e(item['collected_at'])}</td></tr>"
            )
        out.append("</table></div>")
    out.append("<h2>Omissões (política de informação)</h2>")
    if report["suppressed"]:
        out.append("<div class=\"wrap\"><table><tr><th>Fonte</th><th>Tipo</th><th>Motivo</th><th>Indício</th></tr>")
        out.extend(f"<tr><td>{_e(item['connector_id'])}</td><td>{_e(item['result_type'])}</td><td>{_e(item['reason'])}</td><td>{_e(item['value_hint'])}</td></tr>" for item in report["suppressed"])
        out.append("</table></div>")
    else:
        out.append("<p>Nenhum resultado omitido.</p>")
    out.append("<h2>Erros</h2>")
    out.append("<ul>" + "".join(f"<li>{_e(item['at'])} — {_e(item['message'])}</li>" for item in report["errors"]) + "</ul>" if report["errors"] else "<p>Nenhum erro.</p>")
    out.append("<h2>Linha do tempo de execução</h2><div class=\"wrap\"><table><tr><th>Hora</th><th>Nível</th><th>Evento</th><th>Tempo</th></tr>")
    out.extend(f"<tr><td>{_e(item['at'])}</td><td>{_e(item['level'])}</td><td>{_e(item['message'])}</td><td>{item['elapsed_ms'] or ''}</td></tr>" for item in report["timeline"])
    out.append("</table></div><h2>Limitações</h2><ul>")
    out.extend(f"<li>{_e(item)}</li>" for item in report["limitations"])
    out.append(f"</ul><p class=\"muted\">{_e(report['generator'])}</p></main><script>{_HTML_SCRIPT}</script></body></html>")
    return "".join(out).encode("utf-8")


# ---------------------------------------------------------------------------
# PDF (minimal writer: Helvetica, WinAnsi text, vector graph)

PAGE_W, PAGE_H = 595.0, 842.0
MARGIN = 48.0


def _pdf_text(value: Any) -> str:
    text = str(value if value is not None else "")
    encoded = text.encode("cp1252", errors="replace").decode("cp1252")
    return encoded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").replace("\r", " ").replace("\n", " ")


def _wrap(text: str, size: float, width: float) -> list[str]:
    limit = max(10, int(width / (size * 0.5)))
    lines: list[str] = []
    for paragraph in str(text).split("\n"):
        words, line = paragraph.split(" "), ""
        for word in words:
            while len(word) > limit:
                if line:
                    lines.append(line)
                    line = ""
                lines.append(word[:limit])
                word = word[limit:]
            candidate = f"{line} {word}".strip()
            if len(candidate) > limit:
                lines.append(line)
                line = word
            else:
                line = candidate
        lines.append(line)
    return lines


class _Pdf:
    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self.y = 0.0
        self.new_page()

    def new_page(self) -> None:
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    def ops(self, text: str) -> None:
        self.pages[-1].append(text)

    def line(self, text: str, size: float = 9.5, bold: bool = False, indent: float = 0.0, gap: float = 1.35) -> None:
        for chunk in _wrap(text, size, PAGE_W - 2 * MARGIN - indent):
            if self.y < MARGIN + size:
                self.new_page()
            font = "F2" if bold else "F1"
            self.ops(f"BT /{font} {size:.1f} Tf {MARGIN + indent:.1f} {self.y:.1f} Td ({_pdf_text(chunk)}) Tj ET")
            self.y -= size * gap

    def space(self, amount: float = 6.0) -> None:
        self.y -= amount

    def heading(self, text: str) -> None:
        if self.y < MARGIN + 60:
            self.new_page()
        self.space(8)
        self.line(text, 13, bold=True)
        self.ops(f"0.6 G {MARGIN:.1f} {self.y + 6:.1f} m {PAGE_W - MARGIN:.1f} {self.y + 6:.1f} l S 0 G")
        self.space(4)

    def graph(self, report: dict[str, Any]) -> None:
        self.new_page()
        self.line("Grafo de relacionamentos", 13, bold=True)
        size = PAGE_W - 2 * MARGIN
        top = self.y - 10
        nodes, edges, hidden = graph_subset(report)
        positions = layout(nodes, size, size)

        def point(xy: tuple[float, float]) -> tuple[float, float]:
            return MARGIN + xy[0], top - xy[1]

        self.ops("0.55 G 0.5 w")
        for edge in edges:
            start = positions.get((edge["source_type"], edge["source_value"]))
            end = positions.get((edge["target_type"], edge["target_value"]))
            if start and end:
                (x1, y1), (x2, y2) = point(start), point(end)
                dash = "[3 2] 0 d" if edge["confidence"] in {"possible", "unverified", "contradictory"} else "[] 0 d"
                self.ops(f"{dash} {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")
        self.ops("[] 0 d 0 G 0.8 w")
        for node in nodes:
            x, y = point(positions[(node["indicator_type"], node["value"])])
            radius = 4.5 if node["depth"] == 0 else 3.0
            k = radius * 0.5523
            circle = (f"{x + radius:.1f} {y:.1f} m {x + radius:.1f} {y + k:.1f} {x + k:.1f} {y + radius:.1f} {x:.1f} {y + radius:.1f} c "
                      f"{x - k:.1f} {y + radius:.1f} {x - radius:.1f} {y + k:.1f} {x - radius:.1f} {y:.1f} c "
                      f"{x - radius:.1f} {y - k:.1f} {x - k:.1f} {y - radius:.1f} {x:.1f} {y - radius:.1f} c "
                      f"{x + k:.1f} {y - radius:.1f} {x + radius:.1f} {y - k:.1f} {x + radius:.1f} {y:.1f} c")
            self.ops(f"{circle} {'B' if node['status'] == 'queried' else 'S'}")
            if _labelled(node, len(nodes)):
                self.ops(f"BT /F1 5.5 Tf {x + 5:.1f} {y - 2:.1f} Td ({_pdf_text(node['value'][:36])}) Tj ET")
        self.y = top - size - 14
        if hidden:
            self.line(f"{hidden} nós fora do escopo, de baixa relevância ou além do limite de {GRAPH_LIMIT} não aparecem no grafo.", 8)
        self.line("Nós preenchidos: pesquisados. Vazados: descobertos e não pesquisados. Tracejado: confiança possível, não verificada ou contraditória.", 8)

    def render(self) -> bytes:
        objects: list[bytes] = [b"", b""]  # catalog and pages tree filled in below
        fonts = [b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                 b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
        objects.extend(fonts)
        page_ids: list[int] = []
        total = len(self.pages)
        for number, page in enumerate(self.pages, 1):
            footer = f"BT /F1 7 Tf {MARGIN:.1f} 24 Td ({_pdf_text(f'GARBAGE Sniper - página {number} de {total}')}) Tj ET"
            stream = "\n".join([*page, footer]).encode("cp1252", errors="replace")
            objects.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            content_id = len(objects)
            objects.append(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0f} {PAGE_H:.0f}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>".encode()
            )
            page_ids.append(len(objects))
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[1] = f"<< /Type /Pages /Kids [{' '.join(f'{item} 0 R' for item in page_ids)}] /Count {len(page_ids)} >>".encode()
        out = io.BytesIO()
        out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for index, body in enumerate(objects, 1):
            offsets.append(out.tell())
            out.write(f"{index} 0 obj\n".encode() + body + b"\nendobj\n")
        xref = out.tell()
        out.write(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
        for offset in offsets:
            out.write(f"{offset:010d} 00000 n \n".encode())
        out.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
        return out.getvalue()


def to_pdf(report: dict[str, Any]) -> bytes:
    search = report["search"]
    pdf = _Pdf()
    pdf.line("GARBAGE · Sniper", 9)
    pdf.space(12)
    pdf.line(search["root_value"], 18, bold=True, gap=1.5)
    pdf.line(f"{search['root_type']} · {search['status']} · relatório {search['id']}", 9)
    pdf.heading("Escopo e finalidade")
    for label, value in (("Finalidade", search["purpose"]), ("Base legal", search["legal_basis"] or "não informada"),
                         ("Solicitado por", search["requested_by"]), ("Início / fim", f"{search['created_at']} / {search['finished_at'] or '-'}"),
                         ("Retenção até", search["retention_until"]),
                         ("Limites", f"profundidade {report['options'].get('max_depth')}, consultas {search['query_count']}/{report['options'].get('max_queries')}, "
                                     f"trava de escopo {'sim' if report['options'].get('scope_lock') else 'não'}, relevância mínima {report['options'].get('min_relevance')}")):
        pdf.line(f"{label}: {value}")
    pdf.heading("Confiança")
    pdf.line(" · ".join(f"{CONFIDENCE_LABELS[key]}: {count}" for key, count in report["confidence_counts"].items()))
    pdf.heading("Fontes consultadas")
    for source in report["sources"]:
        pdf.line(f"{source['name']} ({source['category']}): {', '.join(f'{k} x{v}' for k, v in source['statuses'].items())}, {source['elapsed_ms']} ms", 8.5)
    pdf.heading("Resultados por categoria")
    for category, findings in report["findings_by_category"].items():
        pdf.space(4)
        pdf.line(f"{category} ({len(findings)})", 10.5, bold=True)
        for item in findings:
            pdf.line(f"[{CONFIDENCE_LABELS.get(item['confidence'], item['confidence'])}] {item['node_value']} · {item['result_type']}: {item['value']}", 8.5, indent=6)
            pdf.line(f"{item['method']} · {item['collected_at']} · {item['source_url']}", 7, indent=14)
    pdf.heading("Omissões (política de informação)")
    if report["suppressed"]:
        for item in report["suppressed"]:
            pdf.line(f"{item['connector_id']} · {item['result_type']}: {item['reason']} ({item['value_hint']})", 8.5)
    else:
        pdf.line("Nenhum resultado omitido.")
    pdf.heading("Erros")
    for item in report["errors"] or [{"at": "", "message": "Nenhum erro."}]:
        pdf.line(f"{item['at']} {item['message']}".strip(), 8.5)
    pdf.heading("Limitações")
    for item in report["limitations"]:
        pdf.line(f"- {item}", 8.5)
    pdf.graph(report)
    pdf.heading("Linha do tempo de execução")
    for item in report["timeline"]:
        took = f" ({item['elapsed_ms']} ms)" if item["elapsed_ms"] else ""
        pdf.line(f"{item['at']} [{item['level']}] {item['message']}{took}", 7.5)
    return pdf.render()


FORMATS = {
    "json": ("application/json; charset=utf-8", to_json),
    "csv": ("text/csv; charset=utf-8", to_csv),
    "html": ("text/html; charset=utf-8", to_html),
    "pdf": ("application/pdf", to_pdf),
}
