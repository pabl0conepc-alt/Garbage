"""Geração, renderização, versionamento e revisão de relatórios (grupo J, lote J01).

Monta as seções de um relatório de caso (resumo executivo, cronologia,
achados, recomendações, metodologia e apêndice), renderiza o relatório
em HTML, Markdown, PDF, DOCX e ODT sem nenhuma dependência externa e
sem rede, e cobre o fluxo de revisão (envio, aprovação, rejeição,
assinatura HMAC e distribuição controlada).

Tudo aqui é offline e só biblioteca padrão: os dados entram como dicts
já fornecidos pelo operador; nenhuma função faz requisição de rede nem
executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: os relatórios reproduzem apenas os dados do caso
fornecidos pelo operador. Antes de circular um relatório fora da
equipe, use ``create_redacted_report`` para redigir dados pessoais;
nenhuma função aqui resolve pessoas nem busca dados pessoais. As
funções de assinatura usam HMAC com chave local do operador — nunca
inclua a chave no relatório nem a distribua junto com ele.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import hmac
import html
import io
import re
import zipfile
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "generate_executive_summary",
    "generate_chronology_section",
    "generate_findings_section",
    "generate_recommendations_section",
    "generate_methodology_section",
    "generate_appendix_section",
    "render_report_html",
    "render_report_markdown",
    "render_report_pdf",
    "render_report_docx",
    "render_report_odt",
    "export_report_bundle",
    "watermark_report_copy",
    "create_redacted_report",
    "compare_report_versions",
    "version_report",
    "submit_report_for_review",
    "approve_report",
    "reject_report_with_comments",
    "track_report_review_status",
    "add_confidence_statement",
    "add_caveat_to_report",
    "sign_report_digitally",
    "verify_report_signature",
    "distribute_report_securely",
    "revoke_report_distribution",
]

_SEVERITY_ORDER = {"crítica": 0, "critical": 0, "alta": 1, "high": 1,
                   "média": 2, "medium": 2, "baixa": 3, "low": 3,
                   "informativa": 4, "info": 4}
_SEVERITY_LABEL = {"crítica": "crítica", "critical": "crítica",
                   "alta": "alta", "high": "alta",
                   "média": "média", "medium": "média",
                   "baixa": "baixa", "low": "baixa",
                   "informativa": "informativa", "info": "informativa"}
_PRIORITY_ORDER = {"alta": 0, "high": 0, "média": 1, "medium": 1,
                   "baixa": 2, "low": 2}
_CONFIDENCE_LEVELS = {"alta", "média", "baixa", "high", "medium", "low"}
_MAX_TEXT = 100_000

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_PHONE_RE = re.compile(r"\b\+?\d{2}[\s-]?\d{2}[\s-]?\d{4,5}[\s-]?\d{4}\b")


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    return copy.deepcopy(value)


def _clean(value: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def _now_iso() -> str:
    """Instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any, name: str) -> datetime:
    """Converte um timestamp ISO 8601 em datetime (ou levanta erro)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} must be an ISO 8601 timestamp string")
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValidationError(f"{name} is not a valid ISO 8601 timestamp: {value!r}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _severity(item: dict[str, Any]) -> str:
    """Normaliza a severidade de um achado para o rótulo em PT-BR."""
    raw = str(item.get("severity", "média")).strip().lower()
    return _SEVERITY_LABEL.get(raw, "média")


def _sha256_hex(data: bytes) -> str:
    """SHA-256 hexadecimal de ``data``."""
    return hashlib.sha256(data).hexdigest()


def _report_text(report: dict[str, Any]) -> str:
    """Texto canônico de um relatório, usado para hash e assinatura."""
    parts = [f"title: {_clean(report.get('title', ''), 200)}",
             f"case_id: {_clean(report.get('case_id', ''), 200)}",
             f"version: {_clean(report.get('version', '1.0.0'), 50)}"]
    for key in ("executive_summary", "chronology", "findings",
                "recommendations", "methodology", "appendix"):
        parts.append(f"{key}: {repr(report.get(key, ''))}")
    return "\n".join(parts)


# ---------------------------------------------------------------- seções

def generate_executive_summary(case: dict[str, Any]) -> dict[str, Any]:
    """Gera o resumo executivo do caso com os achados-chave.

    Recebe o dict do caso (``title``, ``case_id``, ``findings``,
    ``events`` e ``recommendations`` opcionais) e devolve um resumo com
    contagens por severidade, os três achados mais graves, as lacunas
    declaradas e um veredito curto derivado da severidade máxima.
    """
    case = _require_mapping(case, "case")
    findings = case.get("findings") or []
    if not isinstance(findings, list):
        raise ValidationError("case.findings must be a list")
    events = case.get("events") or []
    if not isinstance(events, list):
        raise ValidationError("case.events must be a list")
    counts: dict[str, int] = {}
    ranked = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("each finding must be a dict")
        label = _severity(finding)
        counts[label] = counts.get(label, 0) + 1
        ranked.append((_SEVERITY_ORDER[label], finding))
    ranked.sort(key=lambda item: item[0])
    worst = ranked[0][0] if ranked else 4
    verdict = ("Atenção imediata: há achados críticos ou de alta severidade."
               if worst <= 1 else
               "Situação sob controle: nenhum achado crítico ou de alta severidade."
               if ranked else "Sem achados registrados no caso.")
    key_findings = [
        {"id": _clean(f.get("id", ""), 100),
         "title": _clean(f.get("title", ""), 300),
         "severity": _severity(f),
         "confidence": _clean(f.get("confidence", "não informada"), 50)}
        for _, f in ranked[:3]
    ]
    gaps = [_clean(g, 500) for g in case.get("gaps", []) if isinstance(g, str)]
    return {
        "case_id": _clean(case.get("case_id", ""), 100),
        "title": _clean(case.get("title", "Caso sem título"), 300),
        "generated_at": _now_iso(),
        "total_findings": len(findings),
        "total_events": len(events),
        "findings_by_severity": counts,
        "key_findings": key_findings,
        "gaps": gaps,
        "verdict": verdict,
    }


def generate_chronology_section(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Gera a seção de cronologia com os eventos ordenados no tempo.

    Cada evento precisa de ``timestamp`` ISO 8601; eventos com o mesmo
    instante mantêm a ordem original (ordenação estável). Devolve os
    eventos normalizados, a contagem e o intervalo coberto.
    """
    events = _require_list(events, "events")
    parsed = []
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValidationError("each event must be a dict")
        parsed.append((_parse_ts(event.get("timestamp"), "event.timestamp"),
                       index, event))
    parsed.sort(key=lambda item: (item[0], item[1]))
    ordered = [{
        "timestamp": _clean(e.get("timestamp"), 50),
        "description": _clean(e.get("description", ""), 1000),
        "source": _clean(e.get("source", ""), 200),
        "type": _clean(e.get("type", "evento"), 100),
    } for _, _, e in parsed]
    result: dict[str, Any] = {"count": len(ordered), "events": ordered}
    if ordered:
        result["range"] = {"start": ordered[0]["timestamp"],
                           "end": ordered[-1]["timestamp"]}
    return result


def generate_findings_section(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Gera a seção de achados com severidade e confiança.

    Ordena por severidade (crítica primeiro) e, dentro da mesma
    severidade, por confiança declarada. Agrupa as contagens por
    severidade e por confiança.
    """
    findings = _require_list(findings, "findings")
    confidence_rank = {"alta": 0, "high": 0, "média": 1, "medium": 1,
                       "baixa": 2, "low": 2}
    normalized = []
    by_severity: dict[str, int] = {}
    by_confidence: dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("each finding must be a dict")
        label = _severity(finding)
        confidence = str(finding.get("confidence", "média")).strip().lower()
        confidence = {"high": "alta", "medium": "média",
                      "low": "baixa"}.get(confidence, confidence)
        if confidence not in ("alta", "média", "baixa"):
            confidence = "média"
        by_severity[label] = by_severity.get(label, 0) + 1
        by_confidence[confidence] = by_confidence.get(confidence, 0) + 1
        normalized.append({
            "id": _clean(finding.get("id", ""), 100),
            "title": _clean(finding.get("title", ""), 300),
            "description": _clean(finding.get("description", ""), 2000),
            "severity": label,
            "confidence": confidence,
            "evidence": [_clean(e, 500) for e in finding.get("evidence", [])
                         if isinstance(e, str)],
        })
    normalized.sort(key=lambda f: (_SEVERITY_ORDER[f["severity"]],
                                   confidence_rank[f["confidence"]]))
    return {"count": len(normalized), "findings": normalized,
            "by_severity": by_severity, "by_confidence": by_confidence}


def generate_recommendations_section(recommendations: list[dict[str, Any]]) -> dict[str, Any]:
    """Gera a seção de recomendações ordenadas por prioridade.

    Cada recomendação leva ``action``, ``priority`` (alta/média/baixa),
    ``owner`` e ``due`` opcionais. Devolve a lista ordenada e o resumo
    de quantas há por prioridade.
    """
    recommendations = _require_list(recommendations, "recommendations")
    normalized = []
    by_priority: dict[str, int] = {}
    for rec in recommendations:
        if not isinstance(rec, dict):
            raise ValidationError("each recommendation must be a dict")
        if not str(rec.get("action", "")).strip():
            raise ValidationError("each recommendation needs a non-empty action")
        priority = str(rec.get("priority", "média")).strip().lower()
        priority = {"high": "alta", "medium": "média", "low": "baixa"}.get(
            priority, priority)
        if priority not in ("alta", "média", "baixa"):
            raise ValidationError(f"unknown recommendation priority: {priority!r}")
        by_priority[priority] = by_priority.get(priority, 0) + 1
        normalized.append({
            "action": _clean(rec.get("action"), 1000),
            "priority": priority,
            "owner": _clean(rec.get("owner", "não atribuído"), 200),
            "due": _clean(rec.get("due", ""), 50),
            "rationale": _clean(rec.get("rationale", ""), 1000),
        })
    normalized.sort(key=lambda r: _PRIORITY_ORDER[r["priority"]])
    return {"count": len(normalized), "recommendations": normalized,
            "by_priority": by_priority}


def generate_methodology_section(case: dict[str, Any]) -> dict[str, Any]:
    """Gera a seção de metodologia e limitações do trabalho.

    Lista as fontes e ferramentas declaradas no caso, o escopo
    investigado e as limitações conhecidas, para que o leitor saiba
    exatamente o que foi e o que não foi coberto.
    """
    case = _require_mapping(case, "case")
    sources = case.get("sources") or []
    tools = case.get("tools") or []
    limitations = case.get("limitations") or []
    for name, value in (("sources", sources), ("tools", tools),
                        ("limitations", limitations)):
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValidationError(f"case.{name} must be a list of strings")
    return {
        "scope": _clean(case.get("scope", "Não declarado"), 2000),
        "sources": [_clean(s, 300) for s in sources],
        "tools": [_clean(t, 300) for t in tools],
        "limitations": [_clean(l, 1000) for l in limitations],
        "offline": True,
        "note": ("Coleta passiva, a partir de fontes públicas ou de dados "
                 "fornecidos pelo operador; nenhuma credencial foi usada."),
    }


def generate_appendix_section(evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """Gera o apêndice com evidências e referências numeradas.

    Cada evidência leva ``label``, ``kind`` e ``reference``; quando
    houver ``content`` em bytes ou texto, registra o SHA-256 para
    integridade. As referências são numeradas na ordem recebida.
    """
    evidence = _require_list(evidence, "evidence")
    entries = []
    for index, item in enumerate(evidence, start=1):
        if not isinstance(item, dict):
            raise ValidationError("each evidence item must be a dict")
        entry: dict[str, Any] = {
            "ref": f"A{index}",
            "label": _clean(item.get("label", f"Evidência {index}"), 300),
            "kind": _clean(item.get("kind", "outro"), 100),
            "reference": _clean(item.get("reference", ""), 500),
        }
        content = item.get("content")
        if isinstance(content, bytes):
            entry["sha256"] = _sha256_hex(content)
            entry["size_bytes"] = len(content)
        elif isinstance(content, str):
            entry["sha256"] = _sha256_hex(content.encode("utf-8"))
            entry["size_bytes"] = len(content.encode("utf-8"))
        entries.append(entry)
    return {"count": len(entries), "entries": entries}


# ---------------------------------------------------------------- renderização

def _section_lines(report: dict[str, Any]) -> list[str]:
    """Linhas de texto do relatório, usadas por Markdown e PDF."""
    lines = [f"# {_clean(report.get('title', 'Relatório'), 300)}",
             f"Caso: {_clean(report.get('case_id', ''), 100)}  "
             f"Versão: {_clean(report.get('version', '1.0.0'), 50)}",
             ""]
    summary = report.get("executive_summary")
    if isinstance(summary, dict):
        lines.append("## Resumo executivo")
        lines.append(summary.get("verdict", ""))
        for finding in summary.get("key_findings", []):
            lines.append(f"- [{finding.get('severity', '')}] "
                         f"{finding.get('title', '')}")
        lines.append("")
    chronology = report.get("chronology")
    if isinstance(chronology, dict):
        lines.append("## Cronologia")
        for event in chronology.get("events", []):
            lines.append(f"- {event.get('timestamp', '')} — "
                         f"{event.get('description', '')}")
        lines.append("")
    findings = report.get("findings")
    if isinstance(findings, dict):
        lines.append("## Achados")
        for finding in findings.get("findings", []):
            lines.append(f"- [{finding.get('severity', '')}] "
                         f"{finding.get('title', '')} "
                         f"(confiança: {finding.get('confidence', '')})")
        lines.append("")
    recommendations = report.get("recommendations")
    if isinstance(recommendations, dict):
        lines.append("## Recomendações")
        for rec in recommendations.get("recommendations", []):
            lines.append(f"- [{rec.get('priority', '')}] {rec.get('action', '')}")
        lines.append("")
    methodology = report.get("methodology")
    if isinstance(methodology, dict):
        lines.append("## Metodologia")
        lines.append(methodology.get("scope", ""))
        for limitation in methodology.get("limitations", []):
            lines.append(f"- Limitação: {limitation}")
        lines.append("")
    appendix = report.get("appendix")
    if isinstance(appendix, dict):
        lines.append("## Apêndice")
        for entry in appendix.get("entries", []):
            lines.append(f"- {entry.get('ref', '')}: {entry.get('label', '')} "
                         f"({entry.get('reference', '')})")
    return lines


def render_report_html(report: dict[str, Any]) -> str:
    """Renderiza o relatório em HTML autocontido e offline.

    Todo o CSS é embutido e nenhum recurso externo é referenciado, de
    modo que o arquivo abre sem rede. O conteúdo é escapado contra
    injeção de HTML.
    """
    report = _require_mapping(report, "report")
    lines = _section_lines(report)
    body = []
    for line in lines:
        if line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("- "):
            body.append(f"<li>{html.escape(line[2:])}</li>")
        elif line:
            body.append(f"<p>{html.escape(line)}</p>")
    title = html.escape(_clean(report.get("title", "Relatório"), 200))
    return ("<!DOCTYPE html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n"
            f"<title>{title}</title>\n"
            "<style>body{font-family:sans-serif;max-width:800px;margin:2em auto;"
            "padding:0 1em;color:#111}h1{font-size:1.5em}h2{font-size:1.2em;"
            "border-bottom:1px solid #999}li{margin:.2em 0}</style>\n"
            f"</head>\n<body>\n{''.join(body)}\n</body>\n</html>\n")


def render_report_markdown(report: dict[str, Any]) -> str:
    """Renderiza o relatório em Markdown."""
    report = _require_mapping(report, "report")
    return "\n".join(_section_lines(report)).rstrip() + "\n"


def _pdf_escape(text: str) -> str:
    """Escapa texto para literal de string em PDF."""
    return (text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            .replace("\n", " "))


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Renderiza o relatório em PDF sem dependência de rede.

    Monta um PDF mínimo válido à mão (só biblioteca padrão): uma
    página por vez, fonte Helvetica embutida por referência, sem
    imagens nem fontes externas.
    """
    report = _require_mapping(report, "report")
    lines: list[str] = []
    for raw in _section_lines(report):
        clean = re.sub(r"[^\x20-\x7eÀ-ÿ]", "", raw)
        while len(clean) > 95:
            lines.append(clean[:95])
            clean = clean[95:]
        lines.append(clean)
    content_lines = ["BT /F1 11 Tf 14 TL"]
    y = 770
    for line in lines:
        if y < 40:
            content_lines.append("ET")
            content_lines.append("BT /F1 11 Tf 14 TL")
            y = 770
        escaped = _pdf_escape(line)
        content_lines.append(f"72 {y} Td ({escaped}) Tj")
        y -= 14
    content_lines.append("ET")
    stream = "\n".join(content_lines).encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for index, obj in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(f"{index} 0 obj\n".encode())
        out.write(obj)
        out.write(b"\nendobj\n")
    xref_pos = out.tell()
    out.write(f"xref\n0 {len(objects) + 1}\n".encode())
    out.write(b"0000000000 65535 f \n")
    for offset in offsets:
        out.write(f"{offset:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
              f"startxref\n{xref_pos}\n%%EOF\n".encode())
    return out.getvalue()


def _zip_bytes(entries: dict[str, bytes], mime_first: str | None = None) -> bytes:
    """Empacota ``entries`` (nome -> bytes) num ZIP em memória."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if mime_first is not None:
            zf.writestr(zipfile.ZipInfo(mime_first), b"")
        for name, data in entries.items():
            if name == mime_first:
                continue
            zf.writestr(name, data)
    return buf.getvalue()


def _docx_xml(report: dict[str, Any]) -> str:
    """Documento XML do corpo de um DOCX a partir do relatório."""
    paragraphs = []
    for line in _section_lines(report):
        text = html.escape(line)
        if line.startswith("# "):
            paragraphs.append(f'<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
                              f'<w:r><w:t>{text[2:]}</w:t></w:r></w:p>')
        elif line.startswith("## "):
            paragraphs.append(f'<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr>'
                              f'<w:r><w:t>{text[3:]}</w:t></w:r></w:p>')
        elif line.startswith("- "):
            paragraphs.append(f'<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/>'
                              f'<w:numId w:val="1"/></w:numPr></w:pPr>'
                              f'<w:r><w:t>{text[2:]}</w:t></w:r></w:p>')
        elif line:
            paragraphs.append(f'<w:p><w:r><w:t>{text}</w:t></w:r></w:p>')
    body = "".join(paragraphs)
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/'
            'wordprocessingml/2006/main"><w:body>' + body +
            '</w:body></w:document>')


def render_report_docx(report: dict[str, Any]) -> bytes:
    """Renderiza o relatório em DOCX editável (OOXML via zipfile)."""
    report = _require_mapping(report, "report")
    entries = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
            'content-types"><Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/><Default Extension='
            '"xml" ContentType="application/xml"/><Override PartName="/word/'
            'document.xml" ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.document.main+xml"/></Types>'),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/'
            '2006/relationships"><Relationship Id="rId1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/officeDocument"'
            ' Target="word/document.xml"/></Relationships>'),
        "word/document.xml": _docx_xml(report),
    }
    return _zip_bytes({k: v.encode("utf-8") for k, v in entries.items()})


def render_report_odt(report: dict[str, Any]) -> bytes:
    """Renderiza o relatório em ODT editável (ODF via zipfile)."""
    report = _require_mapping(report, "report")
    paragraphs = []
    for line in _section_lines(report):
        text = html.escape(line)
        if line.startswith("# "):
            paragraphs.append(f'<text:h text:outline-level="1">{text[2:]}</text:h>')
        elif line.startswith("## "):
            paragraphs.append(f'<text:h text:outline-level="2">{text[3:]}</text:h>')
        elif line.startswith("- "):
            paragraphs.append(f'<text:p text:style-name="List_20_1">{text[2:]}</text:p>')
        elif line:
            paragraphs.append(f'<text:p>{text}</text:p>')
    content = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<office:document-content xmlns:office="urn:oasis:names:tc:'
               'opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:'
               'opendocument:xmlns:text:1.0" office:version="1.2">'
               '<office:body><office:text>' + "".join(paragraphs) +
               '</office:text></office:body></office:document-content>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("mimetype")
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, "application/vnd.oasis.opendocument.text")
        zf.writestr("content.xml", content.encode("utf-8"))
        zf.writestr("META-INF/manifest.xml",
                    ('<?xml version="1.0" encoding="UTF-8"?>\n'
                     '<manifest:manifest xmlns:manifest="urn:oasis:names:tc:'
                     'opendocument:xmlns:manifest:1.0"><manifest:file-entry '
                     'manifest:media-type="application/vnd.oasis.opendocument.'
                     'text" manifest:full-path="/"/><manifest:file-entry '
                     'manifest:media-type="text/xml" manifest:full-path='
                     '"content.xml"/></manifest:manifest>').encode("utf-8"))
    return buf.getvalue()


def export_report_bundle(report: dict[str, Any],
                         attachments: dict[str, bytes] | None = None) -> dict[str, Any]:
    """Exporta o relatório com anexos e manifesto de integridade.

    Devolve ``files`` (nome -> bytes: relatório em Markdown e HTML mais
    os anexos) e ``manifest`` com SHA-256 e tamanho de cada arquivo, de
    modo que o destinatário possa verificar a integridade do pacote.
    """
    report = _require_mapping(report, "report")
    files: dict[str, bytes] = {
        "report.md": render_report_markdown(report).encode("utf-8"),
        "report.html": render_report_html(report).encode("utf-8"),
    }
    if attachments:
        if not isinstance(attachments, dict):
            raise ValidationError("attachments must be a dict of name -> bytes")
        for name, data in attachments.items():
            if not isinstance(data, (bytes, bytearray)):
                raise ValidationError("each attachment must be bytes")
            files[str(name)] = bytes(data)
    manifest = {"generated_at": _now_iso(),
                "case_id": _clean(report.get("case_id", ""), 100),
                "version": _clean(report.get("version", "1.0.0"), 50),
                "files": {name: {"sha256": _sha256_hex(data),
                                 "size_bytes": len(data)}
                          for name, data in files.items()}}
    return {"files": files, "manifest": manifest}


def watermark_report_copy(text: str, recipient: str, when: str | None = None) -> str:
    """Aplica marca d'água com destinatário e data na cópia.

    Insere um cabeçalho e um rodapé identificando o destinatário e a
    data de emissão, para rastrear cópias distribuídas. Não altera o
    texto original além das marcas.
    """
    if not isinstance(text, str) or not text:
        raise ValidationError("text must be a non-empty string")
    if not isinstance(recipient, str) or not recipient.strip():
        raise ValidationError("recipient must be a non-empty string")
    stamp = when or _now_iso()
    _parse_ts(stamp, "when")
    header = (f"MARCA D'ÁGUA — cópia destinada a {_clean(recipient, 200)} — "
              f"emitida em {stamp}\n")
    footer = (f"\n---\nCópia controlada — destinatário: {_clean(recipient, 200)} — "
              f"{stamp}")
    return header + text + footer


def _redact_text(text: str) -> str:
    """Redige e-mails, IPv4, CPF e telefone de um texto."""
    text = _EMAIL_RE.sub("[e-mail redigido]", text)
    text = _CPF_RE.sub("[CPF redigido]", text)
    text = _IPV4_RE.sub("[IP redigido]", text)
    text = _PHONE_RE.sub("[telefone redigido]", text)
    return text


def create_redacted_report(report: dict[str, Any],
                           extra_patterns: list[str] | None = None) -> dict[str, Any]:
    """Gera uma versão do relatório com dados sensíveis redigidos.

    Redige e-mails, IPv4, CPF e telefones em todas as strings do
    relatório e, opcionalmente, padrões regex adicionais informados
    pelo operador. A entrada original não é alterada.
    """
    report = _require_mapping(report, "report")
    patterns = []
    if extra_patterns is not None:
        if not isinstance(extra_patterns, list):
            raise ValidationError("extra_patterns must be a list of regex strings")
        for pattern in extra_patterns:
            try:
                patterns.append(re.compile(pattern))
            except re.error:
                raise ValidationError(f"invalid regex pattern: {pattern!r}")

    def redact(value: Any) -> Any:
        if isinstance(value, str):
            redacted = _redact_text(value)
            for pattern in patterns:
                redacted = pattern.sub("[redigido]", redacted)
            return redacted
        if isinstance(value, dict):
            return {k: redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [redact(v) for v in value]
        return value

    result = redact(report)
    result["redacted"] = True
    result["redacted_at"] = _now_iso()
    return result


def compare_report_versions(old: dict[str, Any],
                            new: dict[str, Any]) -> dict[str, Any]:
    """Compara duas versões de relatório e destaca as mudanças.

    Gera um diff unificado por seção presente em qualquer das versões
    e um resumo com o número de linhas adicionadas e removidas.
    """
    old = _require_mapping(old, "old")
    new = _require_mapping(new, "new")
    old_text = render_report_markdown(old)
    new_text = render_report_markdown(new)
    diff = list(difflib.unified_diff(
        old_text.splitlines(), new_text.splitlines(),
        fromfile=f"v{_clean(old.get('version', '?'), 20)}",
        tofile=f"v{_clean(new.get('version', '?'), 20)}", lineterm=""))
    added = sum(1 for line in diff if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff if line.startswith("-") and not line.startswith("---"))
    changed_sections = []
    for key in ("executive_summary", "chronology", "findings",
                "recommendations", "methodology", "appendix"):
        if old.get(key) != new.get(key):
            changed_sections.append(key)
    return {"changed": old_text != new_text,
            "added_lines": added, "removed_lines": removed,
            "changed_sections": changed_sections, "diff": diff}


def version_report(report: dict[str, Any], change_note: str,
                   bump: str = "minor") -> dict[str, Any]:
    """Versiona o relatório com nota de alteração.

    Incrementa a versão semântica (``major``, ``minor`` ou ``patch``)
    e registra o histórico de versões com data e nota. A versão
    inicial é ``1.0.0`` quando ausente ou inválida.
    """
    report = _require_mapping(report, "report")
    if not isinstance(change_note, str) or not change_note.strip():
        raise ValidationError("change_note must be a non-empty string")
    if bump not in ("major", "minor", "patch"):
        raise ValidationError("bump must be major, minor or patch")
    raw = str(report.get("version", "1.0.0"))
    parts = raw.split(".")
    try:
        major, minor, patch = (int(p) for p in parts[:3])
    except (ValueError, IndexError):
        major, minor, patch = 1, 0, 0
    if bump == "major":
        major, minor, patch = major + 1, 0, 0
    elif bump == "minor":
        minor, patch = minor + 1, 0
    else:
        patch += 1
    version = f"{major}.{minor}.{patch}"
    history = list(report.get("version_history", []))
    if not isinstance(history, list):
        history = []
    history.append({"version": version, "note": _clean(change_note, 1000),
                    "at": _now_iso()})
    report["version"] = version
    report["version_history"] = history
    return report


# ---------------------------------------------------------------- revisão e distribuição

_REVIEW_STATUSES = ("submitted", "approved", "rejected", "in_review")


def _review_record(report: dict[str, Any], reviewer: str,
                   status: str) -> dict[str, Any]:
    """Registro de revisão comum às funções do fluxo de revisão."""
    return {"case_id": _clean(report.get("case_id", ""), 100),
            "report_version": _clean(report.get("version", "1.0.0"), 50),
            "report_sha256": _sha256_hex(_report_text(report).encode("utf-8")),
            "reviewer": _clean(reviewer, 200),
            "status": status,
            "at": _now_iso(),
            "comments": []}


def submit_report_for_review(report: dict[str, Any],
                             reviewer: str) -> dict[str, Any]:
    """Envia o relatório para revisão por outro operador.

    O revisor não pode ser o autor declarado do relatório: a revisão
    exige um segundo par de olhos. Devolve o registro de revisão com
    status ``submitted`` e o hash do conteúdo enviado.
    """
    report = _require_mapping(report, "report")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValidationError("reviewer must be a non-empty string")
    author = str(report.get("author", "")).strip()
    if author and author.lower() == reviewer.strip().lower():
        raise ValidationError("reviewer must differ from the report author")
    return _review_record(report, reviewer, "submitted")


def approve_report(report: dict[str, Any], approver: str,
                   key: bytes | None = None) -> dict[str, Any]:
    """Aprova o relatório com assinatura e registro.

    Calcula o SHA-256 do conteúdo e, quando uma chave é informada,
    assina o conteúdo com HMAC-SHA256. Devolve o registro de aprovação.
    """
    report = _require_mapping(report, "report")
    if not isinstance(approver, str) or not approver.strip():
        raise ValidationError("approver must be a non-empty string")
    record = _review_record(report, approver, "approved")
    data = _report_text(report).encode("utf-8")
    record["content_sha256"] = _sha256_hex(data)
    if key is not None:
        if not isinstance(key, (bytes, bytearray)) or not key:
            raise ValidationError("key must be non-empty bytes")
        record["signature"] = hmac.new(bytes(key), data,
                                       hashlib.sha256).hexdigest()
    return record


def reject_report_with_comments(report: dict[str, Any], reviewer: str,
                                comments: list[str]) -> dict[str, Any]:
    """Rejeita o relatório com comentários de correção.

    Exige ao menos um comentário concreto; comentários vazios são
    descartados antes da validação. Devolve o registro de rejeição.
    """
    report = _require_mapping(report, "report")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValidationError("reviewer must be a non-empty string")
    if not isinstance(comments, list):
        raise ValidationError("comments must be a list of strings")
    cleaned = [_clean(c, 2000) for c in comments
               if isinstance(c, str) and c.strip()]
    if not cleaned:
        raise ValidationError("at least one non-empty comment is required")
    record = _review_record(report, reviewer, "rejected")
    record["comments"] = cleaned
    return record


def track_report_review_status(reviews: list[dict[str, Any]]) -> dict[str, Any]:
    """Acompanha o status de revisão de cada relatório.

    Agrega os registros de revisão por caso e por status, e aponta os
    casos que ainda aguardam decisão (``submitted`` ou ``in_review``).
    """
    reviews = _require_list(reviews, "reviews")
    by_status: dict[str, int] = {}
    by_case: dict[str, str] = {}
    pending: list[str] = []
    for review in reviews:
        if not isinstance(review, dict):
            raise ValidationError("each review must be a dict")
        status = str(review.get("status", "")).strip()
        if status not in _REVIEW_STATUSES:
            raise ValidationError(f"unknown review status: {status!r}")
        by_status[status] = by_status.get(status, 0) + 1
        case_id = _clean(review.get("case_id", ""), 100)
        by_case[case_id] = status
        if status in ("submitted", "in_review") and case_id not in pending:
            pending.append(case_id)
    return {"total": len(reviews), "by_status": by_status,
            "by_case": by_case, "pending_cases": pending}


def add_confidence_statement(target: dict[str, Any], level: str,
                             rationale: str) -> dict[str, Any]:
    """Adiciona uma declaração de confiança a um achado ou conclusão.

    O nível é ``alta``, ``média`` ou ``baixa`` (aceitos também os
    equivalentes em inglês). Registra a justificativa e a data; a
    entrada não é mutada.
    """
    target = _require_mapping(target, "target")
    normalized = str(level).strip().lower()
    normalized = {"high": "alta", "medium": "média", "low": "baixa"}.get(
        normalized, normalized)
    if normalized not in ("alta", "média", "baixa"):
        raise ValidationError("level must be alta, média or baixa")
    if not isinstance(rationale, str) or not rationale.strip():
        raise ValidationError("rationale must be a non-empty string")
    target["confidence"] = normalized
    target["confidence_statement"] = {
        "level": normalized,
        "rationale": _clean(rationale, 2000),
        "at": _now_iso(),
    }
    return target


def add_caveat_to_report(report: dict[str, Any], caveat: str) -> dict[str, Any]:
    """Adiciona uma ressalva ou limitação ao relatório.

    Ressalvas repetidas não são duplicadas. A entrada não é mutada.
    """
    report = _require_mapping(report, "report")
    if not isinstance(caveat, str) or not caveat.strip():
        raise ValidationError("caveat must be a non-empty string")
    cleaned = _clean(caveat, 2000)
    caveats = list(report.get("caveats", []))
    if not isinstance(caveats, list):
        caveats = []
    if cleaned not in caveats:
        caveats.append(cleaned)
    report["caveats"] = caveats
    return report


def sign_report_digitally(data: bytes | str, key: bytes) -> str:
    """Assina o relatório com chave local e registra a assinatura.

    Assinatura HMAC-SHA256 com a chave local do operador; a chave
    nunca é incluída na saída. Aceita bytes ou texto (UTF-8).
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValidationError("data must be non-empty bytes or string")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValidationError("key must be non-empty bytes")
    return hmac.new(bytes(key), bytes(data), hashlib.sha256).hexdigest()


def verify_report_signature(data: bytes | str, signature: str,
                            key: bytes) -> bool:
    """Verifica a assinatura digital do relatório.

    Recalcula o HMAC e compara em tempo constante. Devolve ``False``
    para assinatura malformada em vez de levantar erro.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValidationError("data must be non-empty bytes or string")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValidationError("key must be non-empty bytes")
    if not isinstance(signature, str):
        return False
    try:
        expected = hmac.new(bytes(key), bytes(data),
                            hashlib.sha256).hexdigest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature.strip().lower())


def distribute_report_securely(report: dict[str, Any],
                               recipients: list[str]) -> list[dict[str, Any]]:
    """Registra a distribuição do relatório a destinatários autorizados.

    Cada destinatário recebe um token de acesso derivado (SHA-256) do
    conteúdo do relatório mais o nome do destinatário — o token prova
    qual cópia foi entregue a quem, sem expor o conteúdo. Destinatários
    duplicados são ignorados.
    """
    report = _require_mapping(report, "report")
    if not isinstance(recipients, list) or not recipients:
        raise ValidationError("recipients must be a non-empty list")
    digest = _sha256_hex(_report_text(report).encode("utf-8"))
    seen: set[str] = set()
    records = []
    for recipient in recipients:
        if not isinstance(recipient, str) or not recipient.strip():
            raise ValidationError("each recipient must be a non-empty string")
        name = recipient.strip()
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        token = hashlib.sha256(
            f"{digest}:{name}".encode("utf-8")).hexdigest()[:32]
        records.append({
            "case_id": _clean(report.get("case_id", ""), 100),
            "report_version": _clean(report.get("version", "1.0.0"), 50),
            "report_sha256": digest,
            "recipient": _clean(name, 200),
            "access_token": token,
            "distributed_at": _now_iso(),
            "revoked": False,
        })
    return records


def revoke_report_distribution(distributions: list[dict[str, Any]],
                               recipient: str,
                               reason: str) -> list[dict[str, Any]]:
    """Revoga o acesso a um relatório distribuído e registra o motivo.

    Marca o registro do destinatário como revogado, com data e motivo.
    Levanta erro quando o destinatário não consta na distribuição ou
    já estava revogado. A lista original não é mutada.
    """
    distributions = _require_list(distributions, "distributions")
    if not isinstance(recipient, str) or not recipient.strip():
        raise ValidationError("recipient must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason must be a non-empty string")
    found = False
    for record in distributions:
        if not isinstance(record, dict):
            raise ValidationError("each distribution must be a dict")
        if str(record.get("recipient", "")).strip().lower() == recipient.strip().lower():
            if record.get("revoked"):
                raise ValidationError(f"distribution to {recipient!r} already revoked")
            record["revoked"] = True
            record["revoked_at"] = _now_iso()
            record["revocation_reason"] = _clean(reason, 1000)
            found = True
    if not found:
        raise ValidationError(f"no distribution found for {recipient!r}")
    return distributions
