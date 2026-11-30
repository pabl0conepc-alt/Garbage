"""Interchange renderers for integrated investigation reports.

HTML, Markdown, JSON and CSV all go through :func:`sanitize_report`, so the
same section choice, the same credential masking and the same size limits
apply to every export. Nothing here fetches data or writes to the database.
"""

from __future__ import annotations

import csv
import html
import json
import re
from collections import defaultdict
from html.parser import HTMLParser
from io import StringIO
from typing import Any

from .redaction import mask_secrets

CSV_FIELDS = (
    "investigation_id",
    "investigation_name",
    "investigation_status",
    "record_type",
    "observation_id",
    "title",
    "content",
    "source_reference",
    "collection_basis",
    "observed_at",
    "recorded_at",
    "indicators",
    "correlations",
    "limitations",
    "record_id",
    "record_class",
)

# One field is never allowed to dominate an export; collections are capped
# before rendering so no format can grow without bound.
MAX_TEXT_CHARS = 4000
MAX_ITEMS = 500
MAX_SVG_CHARS = 100_000
MAX_SVG_ATTR_CHARS = 200
TRUNCATION_MARK = "… [truncated]"
_NOTE_TRUNCATED = "Some report fields or lists were shortened to keep the export bounded."
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_UNSAFE_SCHEME = re.compile(r"^\s*(?:javascript|vbscript|data):", re.IGNORECASE)

# Only the small vocabulary emitted by report_sections.graph_svg is kept.
_SVG_TAGS = frozenset({"svg", "g", "rect", "line", "circle", "text", "title", "desc"})
_SVG_ATTRS = frozenset({
    "xmlns", "viewbox", "width", "height", "role", "aria-label", "fill",
    "stroke", "stroke-width", "x1", "y1", "x2", "y2", "cx", "cy", "r",
    "x", "y", "font-family", "font-size", "text-anchor", "class", "id",
})


def clean_text(value: object, *, limit: int = MAX_TEXT_CHARS) -> str:
    """Mask credentials, drop control characters and bound a text value."""
    text = "" if value is None else str(value)
    text = mask_secrets(text)
    text = _CONTROL_CHARS.sub(" ", text)
    if len(text) > limit:
        return text[:limit] + TRUNCATION_MARK
    return text


def clean_value(value: object) -> object:
    """Recursively apply :func:`clean_text` to strings and cap collections."""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {
            str(key): clean_value(item)
            for key, item in list(value.items())[:MAX_ITEMS]
        }
    if isinstance(value, (list, tuple)):
        return [clean_value(item) for item in value[:MAX_ITEMS]]
    return value


def _has_truncation(value: object) -> bool:
    if isinstance(value, str):
        return TRUNCATION_MARK in value
    if isinstance(value, dict):
        return any(_has_truncation(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_truncation(item) for item in value)
    return False


class _SvgSanitizer(HTMLParser):
    """Rebuild an SVG from an allowlist of tags and attributes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.stack: list[str] = []
        self.skipped = 0

    def _attributes(self, attrs: list[tuple[str, str | None]]) -> list[str]:
        result = []
        for name, value in attrs:
            key = name.lower()
            if key not in _SVG_ATTRS or not value:
                continue
            if key == "xmlns" and value != "http://www.w3.org/2000/svg":
                continue
            if _UNSAFE_SCHEME.match(value):
                continue
            # HTMLParser lowercases names; SVG's viewBox is case-sensitive.
            key = "viewBox" if key == "viewbox" else key
            safe = html.escape(clean_text(value, limit=MAX_SVG_ATTR_CHARS), quote=True)
            result.append(f'{key}="{safe}"')
        return result

    def _tag(self, tag: str, attrs: list[tuple[str, str | None]], close: bool = False) -> str:
        rendered = "<" + tag
        attributes = self._attributes(attrs)
        if attributes:
            rendered += " " + " ".join(attributes)
        return rendered + ("/>" if close else ">")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.skipped:
            self.skipped += 1
            return
        if tag not in _SVG_TAGS:
            self.skipped = 1
            return
        self.parts.append(self._tag(tag, attrs))
        self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.skipped or tag not in _SVG_TAGS:
            return
        self.parts.append(self._tag(tag, attrs, close=True))

    def handle_endtag(self, tag: str) -> None:
        if self.skipped:
            self.skipped -= 1
            return
        if self.stack and self.stack[-1] == tag:
            self.parts.append("</" + tag + ">")
            self.stack.pop()

    def handle_data(self, data: str) -> None:
        if self.skipped or not self.stack:
            return
        self.parts.append(html.escape(clean_text(data, limit=MAX_SVG_ATTR_CHARS), quote=True))


def sanitize_svg(source: object) -> str:
    """Return a safe, bounded SVG fragment, or an empty string."""
    if not isinstance(source, str) or not source.lstrip().lower().startswith("<svg"):
        return ""
    parser = _SvgSanitizer()
    try:
        parser.feed(source)
        parser.close()
    except Exception:  # malformed markup must never break a report
        return ""
    result = "".join(parser.parts)
    if (parser.stack or not result.startswith("<svg") or not result.endswith("</svg>")
            or len(result) > MAX_SVG_CHARS):
        return ""
    return result


def sanitize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Validate, mask, bound and normalise a report for every export format."""
    if not isinstance(report, dict):
        raise ValueError("invalid report data")
    expected = {
        "investigation": dict,
        "observations": list,
        "indicators": list,
        "correlations": list,
        "limitations": list,
    }
    for key, kind in expected.items():
        if not isinstance(report.get(key), kind):
            raise ValueError("invalid report data")
    for key in ("observations", "indicators", "correlations"):
        if any(not isinstance(item, dict) for item in report[key]):
            raise ValueError("invalid report data")
    from .report_sections import parse_sections

    source = dict(report)
    svg = source.pop("graph_svg", None)
    cleaned = clean_value(source)
    if not isinstance(cleaned, dict):  # pragma: no cover - source is a dict
        raise ValueError("invalid report data")
    raw_sections = report.get("sections")
    if isinstance(raw_sections, (list, tuple)):
        raw_sections = ",".join(str(item) for item in raw_sections)
    cleaned["sections"] = list(parse_sections(raw_sections))
    if not isinstance(cleaned.get("options"), dict):
        cleaned["options"] = {}
    metadata = cleaned.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    metadata["report_limits"] = {
        "text_chars": MAX_TEXT_CHARS,
        "max_items": MAX_ITEMS,
        "truncated": _has_truncation(cleaned),
    }
    cleaned["metadata"] = metadata
    safe_svg = sanitize_svg(svg)
    if safe_svg:
        cleaned["graph_svg"] = safe_svg
    return cleaned


def _spreadsheet_safe(value: object) -> str:
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _esc(value: object) -> str:
    return html.escape(clean_text(value), quote=True)


def _json_list(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def render_csv_report(
    report: dict[str, Any], *, include_investigation_row: bool = True
) -> str:
    report = sanitize_report(report)
    investigation = report["investigation"]
    chosen = set(report["sections"])
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()

    def base_row(record_type: str, record_class: str) -> dict[str, Any]:
        return {
            "investigation_id": investigation.get("id", ""),
            "investigation_name": investigation.get("name", ""),
            "investigation_status": investigation.get("status", ""),
            "record_type": record_type,
            "observation_id": "",
            "title": "",
            "content": "",
            "source_reference": "",
            "collection_basis": "",
            "observed_at": "",
            "recorded_at": "",
            "indicators": "[]",
            "correlations": "[]",
            "limitations": "[]",
            "record_id": "",
            "record_class": record_class,
        }

    def write(row: dict[str, Any]) -> None:
        writer.writerow({field: _spreadsheet_safe(value) for field, value in row.items()})

    # The enriched renderers always carry one investigation row. The CLI's
    # historical CSV contract is one row per observation (plus a fallback
    # investigation row when there is nothing else to export), so callers that
    # need that shape can opt out of the summary row explicitly.
    if include_investigation_row or not report["observations"]:
        write(base_row("investigation", "Investigation record"))

    include_observations = "observations" in chosen
    observations = report["observations"]
    indicators_by_observation: dict[str, list[dict[str, str]]] = defaultdict(list)
    for indicator in report["indicators"]:
        if not isinstance(indicator, dict):
            raise ValueError("invalid indicator data")
        indicators_by_observation[str(indicator.get("source_observation_id", ""))].append(
            {
                "type": str(indicator.get("type", "")),
                "value": str(indicator.get("value", "")),
                "verification_status": str(indicator.get("verification_status", "")),
            }
        )
    for observation in observations if include_observations else []:
        if not isinstance(observation, dict):
            raise ValueError("invalid observation data")
        row = base_row("observation", "Observation (analyst-recorded, not independently verified)")
        row.update(
            observation_id=observation.get("id", ""),
            title=observation.get("title", ""),
            content=observation.get("content", ""),
            source_reference=observation.get("source_reference", ""),
            collection_basis=observation.get("collection_basis", ""),
            observed_at=observation.get("observed_at", ""),
            recorded_at=observation.get("recorded_at", ""),
            indicators=json.dumps(
                indicators_by_observation.get(str(observation.get("id", "")), []),
                ensure_ascii=False, separators=(",", ":"),
            ),
            correlations=json.dumps(report["correlations"], ensure_ascii=False, separators=(",", ":")),
            limitations=json.dumps(report["limitations"], ensure_ascii=False, separators=(",", ":")),
        )
        write(row)

    # When observations are absent from the export, the related records still
    # need rows so the CSV carries the same facts as the other formats.
    if not include_observations or not observations:
        for indicator in report["indicators"] if "indicators" in chosen else []:
            row = base_row("indicator", "Pattern-based indicator")
            row.update(title=str(indicator.get("type", "")), content=str(indicator.get("value", "")),
                       source_reference=str(indicator.get("source_reference", "")))
            write(row)
        for correlation in report["correlations"] if "correlations" in chosen else []:
            row = base_row("correlation", "Exact-value correlation")
            row.update(title=str(correlation.get("type", "")), content=str(correlation.get("value", "")))
            write(row)
        for limitation in report["limitations"] if "limitations" in chosen else []:
            row = base_row("limitation", "Report limitation")
            row.update(content=limitation)
            write(row)

    records = (
        ("entities", "entity", "Entity registry record", "name", "description", "source_reference", "created_at"),
        ("relationships", "relationship", "Analyst-entered relationship", "relationship_type", "description", "source_reference", "created_at"),
        ("evidence", "evidence", "Hashed evidence record", "title", "description", "source_reference", "recorded_at"),
        ("sources", "source", "Consulted source record", "title", "description", "reference", "accessed_at"),
    )
    for key, record_type, record_class, title_key, content_key, reference_key, time_key in records:
        if key not in chosen:
            continue
        for record in _json_list(report.get(key)):
            row = base_row(record_type, record_class)
            row.update(
                record_id=record.get("id", ""),
                title=record.get(title_key, ""),
                content=record.get(content_key, ""),
                source_reference=record.get(reference_key, ""),
                recorded_at=record.get(time_key, ""),
            )
            write(row)

    if "techniques" in chosen:
        for technique in report.get("techniques") or []:
            if not isinstance(technique, dict):
                continue
            row = base_row("technique", "MITRE ATT&CK technique (analyst mapping)")
            row.update(record_id=technique.get("technique_id", ""), title=technique.get("name", ""),
                       content=technique.get("note", ""), source_reference=technique.get("source", ""))
            write(row)
    if "custody" in chosen:
        for item in report.get("custody") or []:
            if not isinstance(item, dict):
                continue
            row = base_row("custody", "Hash-chained custody record")
            row.update(record_id=item.get("evidence_id", ""), title=item.get("title", ""),
                       content=", ".join(str(action) for action in item.get("actions") or []),
                       collection_basis="intact" if item.get("intact") else "BROKEN")
            write(row)
    if report["metadata"]["report_limits"]["truncated"]:
        row = base_row("limit", "Export limit notice")
        row.update(content=_NOTE_TRUNCATED)
        write(row)
    return output.getvalue()


def _html_observation_sections(observations: list[dict[str, Any]]) -> str:
    sections = []
    for observation in observations:
        sections.append(
            "<article class=\"report-record\"><h2>{}</h2><p>{}</p><dl>"
            "<dt>Source reference</dt><dd><code>{}</code></dd>"
            "<dt>Collection basis</dt><dd>{}</dd>"
            "<dt>Observed at</dt><dd><time>{}</time></dd>"
            "<dt>Recorded at</dt><dd><time>{}</time></dd>"
            "</dl></article>".format(
                _esc(observation.get("title", "")),
                _esc(observation.get("content", "")),
                _esc(observation.get("source_reference", "")),
                _esc(observation.get("collection_basis", "")),
                _esc(observation.get("observed_at", "")),
                _esc(observation.get("recorded_at", "")),
            )
        )
    return "".join(sections)


def render_html_report(report: dict[str, Any]) -> str:
    report = sanitize_report(report)
    investigation = report["investigation"]
    observations = report["observations"]
    metadata = report["metadata"]
    entities = _json_list(report.get("entities"))
    relationships = _json_list(report.get("relationships"))
    evidence = _json_list(report.get("evidence"))
    sources = _json_list(report.get("sources"))

    include_raw = report["options"].get("include_raw_observations", True) is not False
    observation_sections = (
        _html_observation_sections(observations)
        if include_raw
        else (
            f"<p class=\"report-note\">{len(observations)} observation(s) are "
            "retained in the investigation but raw text is excluded by the "
            "current report setting.</p>"
        )
    )
    limitation_items = "".join(
        f"<li>{_esc(limitation)}</li>" for limitation in report["limitations"]
    )
    indicator_sections = [
        "<li><strong>{}</strong>: <code>{}</code>"
        " <span>from {} | {} | {} | observed {} | {}</span></li>".format(
            _esc(indicator.get("type", "")),
            _esc(indicator.get("value", "")),
            _esc(indicator.get("source_observation_id", "")),
            _esc(indicator.get("source_reference", "")),
            _esc(indicator.get("collection_basis", "")),
            _esc(indicator.get("observed_at", "")),
            _esc(indicator.get("verification_status", "")),
        )
        for indicator in report["indicators"]
        if isinstance(indicator, dict)
    ]
    correlation_items = "".join(
        "<li><strong>{}</strong>: <code>{}</code> "
        "matched across {} observations</li>".format(
            _esc(correlation.get("type", "")),
            _esc(correlation.get("value", "")),
            _esc(correlation.get("observation_count", "")),
        )
        for correlation in report["correlations"]
        if isinstance(correlation, dict)
    )
    entity_rows = "".join(
        "<tr><td>{}</td><td>{}</td><td><code>{}</code></td>"
        "<td>{}</td><td>{}</td></tr>".format(
            _esc(entity.get("entity_type", "")),
            _esc(entity.get("name", "")),
            _esc(entity.get("identifier", "")),
            _esc(entity.get("verification_status", "")),
            _esc(entity.get("source_reference", "")),
        )
        for entity in entities
    )
    relationship_rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            _esc(relationship.get("source_name", relationship.get("source_entity_id", ""))),
            _esc(relationship.get("relationship_type", "")),
            _esc(relationship.get("target_name", relationship.get("target_entity_id", ""))),
            _esc(relationship.get("verification_status", "")),
            _esc(relationship.get("source_reference", "")),
        )
        for relationship in relationships
    )
    evidence_rows = "".join(
        "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td>"
        "<td>{}</td><td>{}</td></tr>".format(
            _esc(record.get("title", "")),
            _esc(record.get("evidence_type", "")),
            _esc(record.get("sha256", "")),
            _esc(record.get("size_bytes", "")),
            _esc(record.get("integrity_status", "")),
            _esc(
                f"{record.get('image_format')} {record.get('image_width')}×"
                f"{record.get('image_height')}"
                if record.get("image_format")
                else ""
            ),
        )
        for record in evidence
    )
    source_rows = "".join(
        "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td>"
        "<td>{}</td></tr>".format(
            _esc(source.get("title", "")),
            _esc(source.get("category", "")),
            _esc(source.get("reference", "")),
            _esc(source.get("accessed_at", "")),
            _esc(source.get("verification_status", "")),
        )
        for source in sources
    )
    record_classes = metadata.get("record_classes")
    record_class_items = ""
    if isinstance(record_classes, dict):
        record_class_items = "".join(
            f"<li><strong>{_esc(key)}</strong>: {_esc(value)}</li>"
            for key, value in record_classes.items()
        )

    def table(headers: list[str], rows: str, empty: str, columns: int) -> str:
        head = "".join(f"<th>{_esc(item)}</th>" for item in headers)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{rows or f'<tr><td colspan={columns}>{_esc(empty)}</td></tr>'}</tbody></table>"

    blocks: dict[str, str] = {}
    if entities:
        blocks["entities"] = (
            f"<section><h2>Entities ({len(entities)})</h2>"
            + table(["Type", "Name", "Identifier", "Verification", "Source"], entity_rows, "No entities linked.", 5)
            + "<p class=\"report-note\">Entities are analyst-entered records and are not independently verified.</p></section>"
        )
    if relationships:
        blocks["relationships"] = (
            f"<section><h2>Relationships ({len(relationships)})</h2>"
            + table(["Source", "Type", "Target", "Verification", "Source reference"], relationship_rows, "No relationships recorded.", 5)
            + "<p class=\"report-note\">Relationships are analyst-entered links; the verification status is recorded per link.</p></section>"
        )
    if evidence:
        blocks["evidence"] = (
            f"<section><h2>Evidence ({len(evidence)})</h2>"
            + table(["Title", "Type", "SHA-256", "Size (bytes)", "Integrity", "Image"], evidence_rows, "No evidence recorded.", 6)
            + "<p class=\"report-note\">Digests confirm file identity only; they do not establish authenticity.</p></section>"
        )
    if sources:
        blocks["sources"] = (
            f"<section><h2>Sources ({len(sources)})</h2>"
            + table(["Title", "Category", "Reference", "Accessed", "Verification"], source_rows, "No sources linked.", 5)
            + "<p class=\"report-note\">Sources record where information was consulted and when.</p></section>"
        )
    if observations:
        blocks["observations"] = (
            f"<section><h2>Observations ({len(observations)})</h2>"
            + (observation_sections or "<p>No observations recorded.</p>")
            + "</section>"
        )
    if indicator_sections:
        blocks["indicators"] = (
            f"<section><h2>Extracted indicators ({len(indicator_sections)})</h2>"
            f"<ul>{''.join(indicator_sections)}</ul></section>"
        )
    if correlation_items:
        blocks["correlations"] = (
            f"<section><h2>Exact-value correlations ({len(report['correlations'])})</h2>"
            f"<ul>{correlation_items}</ul></section>"
        )
    limitation_blocks = []
    if record_class_items:
        limitation_blocks.append(f"<section><h2>Record classes</h2><ul>{record_class_items}</ul></section>")
    if limitation_items:
        limitation_blocks.append(f"<section><h2>Limitations</h2><ul>{limitation_items}</ul></section>")
    if limitation_blocks:
        blocks["limitations"] = "".join(limitation_blocks)

    method = report.get("methodology")
    if isinstance(method, dict):
        period = method.get("period") if isinstance(method.get("period"), dict) else {}

        def rows_for(key: str) -> list[dict[str, Any]]:
            return [row for row in method.get(key, []) if isinstance(row, dict)]

        queried = "".join(
            f"<tr><td>{_esc(row.get('connector_id', ''))}</td><td>{_esc(row.get('runs', ''))}</td>"
            f"<td>{_esc(row.get('findings', ''))}</td><td>{_esc(row.get('error_rows', ''))}</td>"
            f"<td>{_esc(row.get('first_at', ''))} – {_esc(row.get('last_at', ''))}</td></tr>"
            for row in rows_for("sources_queried")
        )
        transforms = "".join(
            f"<li>{_esc(row.get('transform_id', ''))}: {_esc(row.get('runs', ''))} run(s), "
            f"{_esc(row.get('created', ''))} new entities, {_esc(row.get('relationships', ''))} relationships</li>"
            for row in rows_for("transforms")
        )
        analyses = ", ".join(
            f"{_esc(row.get('format', ''))} ({_esc(row.get('count', ''))})"
            for row in rows_for("file_analyses")
        )

        def counts(mapping: object) -> str:
            if not isinstance(mapping, dict):
                return "none"
            return ", ".join(f"{_esc(key)}: {_esc(value)}" for key, value in mapping.items()) or "none"

        imports = "".join(
            f"<li>{_esc(row.get('created_at', ''))}: {_esc(row.get('summary', ''))}</li>"
            for row in rows_for("imports")
        )
        blocks["methodology"] = (
            "<section><h2>Methodology</h2>"
            f"<p>{_esc(method.get('statement', ''))}</p>"
            f"<p>Recorded activity from <time>{_esc(period.get('first', ''))}</time> "
            f"to <time>{_esc(period.get('last', ''))}</time>.</p>"
            "<h3>Sources queried</h3>"
            + table(["Source", "Queries", "Findings", "Errors", "When"], queried,
                    "No multi-source queries were linked to this case.", 5)
            + f"<h3>Transforms</h3><ul>{transforms or '<li>None run on this case.</li>'}</ul>"
            f"<h3>Files analysed</h3><p>{analyses or 'None.'}</p>"
            f"<h3>Collection basis of observations</h3><p>{counts(method.get('collection_bases'))}</p>"
            f"<h3>Verification</h3><p>Entities: {counts(method.get('entity_verification'))}. "
            f"Relationships: {counts(method.get('relationship_verification'))}.</p>"
            f"<h3>Imports</h3><ul>{imports or '<li>None.</li>'}</ul></section>"
        )

    techniques = [row for row in report.get("techniques", []) if isinstance(row, dict)]
    if techniques:
        rows = "".join(
            f"<tr><td><code>{_esc(row.get('technique_id', ''))}</code></td>"
            f"<td>{_esc(row.get('name', ''))}</td><td>{_esc(row.get('tactics', ''))}</td>"
            f"<td>{_esc(row.get('source', ''))}</td><td>{_esc(row.get('note', ''))}</td></tr>"
            for row in techniques
        )
        blocks["techniques"] = (
            f"<section><h2>MITRE ATT&amp;CK techniques ({len(techniques)})</h2>"
            + table(["Technique", "Name", "Tactics", "Origin", "Note"], rows, "No techniques linked.", 5)
            + "<p class=\"report-note\">Techniques mapped by the analyst or accepted from suggestions; a shared technique is not attribution.</p></section>"
        )

    custody_rows = [row for row in report.get("custody", []) if isinstance(row, dict)]
    if custody_rows:
        rows = "".join(
            f"<tr><td>{_esc(row.get('title', ''))}</td><td>{_esc(row.get('events', ''))}</td>"
            f"<td>{'intact' if row.get('intact') else 'BROKEN'}</td>"
            f"<td>{_esc(', '.join(str(item) for item in row.get('actions', []) if isinstance(item, str)))}</td>"
            f"<td><code>{_esc(str(row.get('head', ''))[:16])}</code></td></tr>"
            for row in custody_rows
        )
        blocks["custody"] = (
            "<section><h2>Chain of custody</h2>"
            + table(["Evidence", "Events", "Chain", "Actions", "Head hash"], rows, "No evidence recorded.", 5)
            + "<p class=\"report-note\">Hash-chained log kept by this workstation; it reveals later edits but is not a signature or trusted timestamp.</p></section>"
        )

    if report.get("graph_svg"):
        blocks["graph"] = (
            "<section><h2>Graph</h2>"
            f"<figure class=\"report-graph\">{report['graph_svg']}</figure></section>"
        )

    objective = investigation.get("objective") or ""
    header = (
        "<header><p class=\"eyebrow\">GARBAGE INVESTIGATION REPORT</p>"
        f"<h1>{_esc(investigation.get('name', 'Investigation'))}</h1>"
        f"<p>{_esc(investigation.get('description', ''))}</p>"
        + (f"<p><strong>Objective:</strong> {_esc(objective)}</p>" if objective else "")
        + f"<p>Status: {_esc(investigation.get('status', 'open'))}</p>"
        f"<p>Created: <time>{_esc(investigation.get('created_at', ''))}</time></p>"
        f"<p>Generated: <time>{_esc(metadata.get('generated_at', ''))}</time></p>"
        "<button id=\"print-button\" type=\"button\">Print report</button></header>"
    )
    body = "".join(blocks[name] for name in report["sections"] if name in blocks)
    notice = (
        f"<p class=\"report-note\">{_NOTE_TRUNCATED}</p>"
        if metadata["report_limits"]["truncated"] else ""
    )
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{_esc(investigation.get('name', 'Investigation'))} | GARBAGE report</title>"
        "<link rel=\"stylesheet\" href=\"/style.css\">"
        "<script src=\"/report.js\" defer></script>"
        "</head><body class=\"report-page\"><main class=\"report-main\">"
        f"{header if 'summary' in report['sections'] else ''}{body}{notice}"
        "<p><a href=\"/\">Return to the GARBAGE workspace</a></p>"
        "</main></body></html>"
    )


def render_markdown_report(report: dict[str, Any]) -> str:
    report = sanitize_report(report)
    investigation = report["investigation"]
    include_raw = report["options"].get("include_raw_observations", True) is not False
    blocks: dict[str, list[str]] = {}
    blocks["summary"] = [
        f"# {clean_text(investigation.get('name', 'Investigation'))}",
        "",
        "GARBAGE investigation report",
        "",
        f"- Status: {clean_text(investigation.get('status', 'open'))}",
        f"- Created: {clean_text(investigation.get('created_at', ''))}",
        f"- Investigation ID: `{clean_text(investigation.get('id', ''))}`",
        "",
        clean_text(investigation.get("description", "")) or "_No description recorded._",
    ]
    objective = clean_text(investigation.get("objective", ""))
    if objective:
        blocks["summary"].extend(["", f"Objective: {objective}"])

    def escape_cell(value: object) -> str:
        return clean_text(value).replace("|", "\\|").replace("\n", " ")

    entities = _json_list(report.get("entities"))
    block = []
    if entities:
        block.extend([
            "| Type | Name | Identifier | Verification |",
            "| --- | --- | --- | --- |",
        ])
        block.extend(
            "| {} | {} | `{}` | {} |".format(
                escape_cell(entity.get("entity_type", "")),
                escape_cell(entity.get("name", "")),
                escape_cell(entity.get("identifier", "")),
                escape_cell(entity.get("verification_status", "")),
            )
            for entity in entities
        )
    blocks["entities"] = block

    relationships = _json_list(report.get("relationships"))
    blocks["relationships"] = [
        "- {} --**{}**--> {} ({})".format(
            clean_text(relationship.get("source_name", relationship.get("source_entity_id", ""))),
            clean_text(relationship.get("relationship_type", "")),
            clean_text(relationship.get("target_name", relationship.get("target_entity_id", ""))),
            clean_text(relationship.get("verification_status", "")),
        )
        for relationship in relationships
    ]

    evidence = _json_list(report.get("evidence"))
    block = []
    for record in evidence:
        image = (
            f" · {clean_text(record.get('image_format'))} {clean_text(record.get('image_width'))}×"
            f"{clean_text(record.get('image_height'))}"
            if record.get("image_format") else ""
        )
        block.append(
            "- **{}** · {} · `{}` · {} bytes · integrity {}{}".format(
                clean_text(record.get("title", "")),
                clean_text(record.get("evidence_type", "")),
                clean_text(record.get("sha256", "")),
                clean_text(record.get("size_bytes", "")),
                clean_text(record.get("integrity_status", "")),
                image,
            )
        )
    blocks["evidence"] = block

    sources = _json_list(report.get("sources"))
    blocks["sources"] = [
        f"- **{clean_text(source.get('title', ''))}** · {clean_text(source.get('category', ''))} · "
        f"`{clean_text(source.get('reference', ''))}` · accessed "
        f"{clean_text(source.get('accessed_at', ''))}"
        for source in sources
    ]

    observations = report["observations"]
    block = []
    if observations and not include_raw:
        block.append(
            f"_{len(observations)} observation(s) retained; raw text excluded by "
            "the current report setting._"
        )
    elif observations:
        for observation in observations:
            block.extend([
                f"### {clean_text(observation.get('title', ''))}",
                "",
                clean_text(observation.get("content", "")),
                "",
                f"- Source: `{clean_text(observation.get('source_reference', ''))}`",
                f"- Collection basis: {clean_text(observation.get('collection_basis', ''))}",
                f"- Observed at: {clean_text(observation.get('observed_at', ''))}",
            ])
    blocks["observations"] = block

    indicators = [item for item in report["indicators"] if isinstance(item, dict)]
    blocks["indicators"] = [
        f"- **{clean_text(indicator.get('type', ''))}** `{clean_text(indicator.get('value', ''))}` "
        f"· source observation {clean_text(indicator.get('source_observation_id', ''))} "
        f"· {clean_text(indicator.get('verification_status', ''))}"
        for indicator in indicators
    ]

    correlations = [item for item in report["correlations"] if isinstance(item, dict)]
    blocks["correlations"] = [
        f"- **{clean_text(correlation.get('type', ''))}** "
        f"`{clean_text(correlation.get('value', ''))}` · matched across "
        f"{clean_text(correlation.get('observation_count', ''))} observations"
        for correlation in correlations
    ]

    block = []
    record_classes = report["metadata"].get("record_classes")
    if isinstance(record_classes, dict) and record_classes:
        block.extend(["## Record classes", ""])
        block.extend(
            f"- **{clean_text(key)}**: {clean_text(value)}"
            for key, value in record_classes.items()
        )
    if report["limitations"]:
        if block:
            block.append("")
        block.extend(["## Limitations", ""])
        block.extend(f"- {clean_text(item)}" for item in report["limitations"])
    blocks["limitations"] = block

    method = report.get("methodology")
    if isinstance(method, dict):
        period = method.get("period") if isinstance(method.get("period"), dict) else {}
        block = [clean_text(method.get("statement", "")), "",
                 f"Recorded activity from {clean_text(period.get('first', ''))} "
                 f"to {clean_text(period.get('last', ''))}."]
        for row in method.get("sources_queried", []):
            if isinstance(row, dict):
                block.append(
                    f"- Source `{clean_text(row.get('connector_id', ''))}`: "
                    f"{clean_text(row.get('runs', ''))} query(ies), "
                    f"{clean_text(row.get('findings', ''))} finding(s), "
                    f"{clean_text(row.get('error_rows', ''))} error(s)"
                )
        for row in method.get("transforms", []):
            if isinstance(row, dict):
                block.append(
                    f"- Transform `{clean_text(row.get('transform_id', ''))}`: "
                    f"{clean_text(row.get('runs', ''))} run(s), "
                    f"{clean_text(row.get('created', ''))} new entities"
                )
        blocks["methodology"] = block

    techniques = [row for row in report.get("techniques", []) if isinstance(row, dict)]
    blocks["techniques"] = [
        f"- `{clean_text(row.get('technique_id', ''))}` {clean_text(row.get('name', ''))} "
        f"({clean_text(row.get('source', ''))})"
        for row in techniques
    ]

    custody_rows = [row for row in report.get("custody", []) if isinstance(row, dict)]
    blocks["custody"] = [
        f"- {clean_text(row.get('title', ''))}: {clean_text(row.get('events', ''))} event(s), "
        f"chain {'intact' if row.get('intact') else 'BROKEN'}, "
        f"head `{clean_text(str(row.get('head', ''))[:16])}`"
        for row in custody_rows
    ]
    if report.get("graph_svg"):
        blocks["graph"] = [
            f"_Static case graph with {len(entities)} entity record(s); "
            "open the HTML export to view it._"
        ]

    titles = {
        "entities": "Entities", "relationships": "Relationships", "evidence": "Evidence",
        "sources": "Sources", "observations": "Observations",
        "indicators": "Extracted indicators", "correlations": "Exact-value correlations",
        "limitations": "Limitations", "methodology": "Methodology",
        "techniques": "MITRE ATT&CK techniques", "custody": "Chain of custody", "graph": "Graph",
    }
    lines: list[str] = []
    for name in report["sections"]:
        content = blocks.get(name)
        if not content:
            continue
        if lines:
            lines.append("")
        if name not in ("summary", "limitations"):
            lines.extend([f"## {titles.get(name, name)}", ""])
        lines.extend(content)
    if report["metadata"]["report_limits"]["truncated"]:
        lines.extend(["", f"_{_NOTE_TRUNCATED}_"])
    lines.append("")
    return "\n".join(lines)


def render_json_report(report: dict[str, Any]) -> str:
    """The same masked, bounded data as the other exports."""
    return json.dumps(sanitize_report(report), ensure_ascii=False, indent=2)
