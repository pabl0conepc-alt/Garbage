"""Shared sanitising, limits and section consistency for the report exports.

No database, network or PDF work: every fixture is an in-memory report/run,
and the only patch replaces the run lookup used by :func:`compare_runs`.
"""

import csv
import json
import unittest
from io import StringIO
from unittest.mock import patch

from garbage_intel import compare, dossier
from garbage_intel.errors import ValidationError
from garbage_intel.report_sections import SECTIONS, graph_svg
from garbage_intel.reporting import (
    MAX_ITEMS,
    MAX_SVG_CHARS,
    MAX_TEXT_CHARS,
    TRUNCATION_MARK,
    render_csv_report,
    render_html_report,
    render_json_report,
    render_markdown_report,
    sanitize_report,
    sanitize_svg,
)

SECRET = "S3CR3TVALUE123"
BEARER = "ABCDEF1234567890"
MALICIOUS_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" onload="alert(1)">'
    '<script>alert(1)</script><rect x="1" y="1" width="5" height="5" onclick="alert(2)"/>'
    '<text>&lt;hello&gt;</text></svg>'
)


def make_report(**overrides):
    report = {
        "investigation": {
            "id": "i-1", "name": "Case one", "description": "",
            "status": "open", "created_at": "2026-01-01T00:00:00Z",
        },
        "observations": [],
        "indicators": [],
        "correlations": [],
        "limitations": [],
        "entities": [],
        "relationships": [],
        "evidence": [],
        "sources": [],
        "options": {"include_raw_observations": True},
        "metadata": {"generated_at": "2026-01-02T00:00:00Z"},
    }
    report.update(overrides)
    return report


def csv_rows(text):
    return list(csv.DictReader(StringIO(text)))


class SanitizerTests(unittest.TestCase):
    def test_credentials_are_masked_in_every_format(self):
        report = make_report(
            investigation={"id": "i-1", "name": "Case", "description": f"api_key={SECRET}",
                           "status": "open", "created_at": "2026-01-01"},
            observations=[{
                "id": "o-1", "title": "Note", "content": f"Authorization: Bearer {BEARER}",
                "source_reference": f"https://example.org/search?token={SECRET}",
                "collection_basis": "user-provided", "observed_at": "2026-01-01",
                "recorded_at": "2026-01-01",
            }],
        )
        exports = {
            "html": render_html_report(report),
            "markdown": render_markdown_report(report),
            "csv": render_csv_report(report),
            "json": render_json_report(report),
        }
        for name, text in exports.items():
            with self.subTest(format=name):
                self.assertIn("***", text)
                self.assertNotIn(SECRET, text)
                self.assertNotIn(BEARER, text)
        self.assertTrue(json.loads(exports["json"])["metadata"]["report_limits"]["truncated"] is False)

    def test_html_escapes_records_and_sanitizes_the_graph(self):
        report = make_report(
            observations=[{
                "id": "o-1", "title": '<img src=x onerror="alert(1)">',
                "content": "<script>alert(1)</script> and a note",
                "source_reference": "ref", "collection_basis": "user",
                "observed_at": "2026-01-01", "recorded_at": "2026-01-01",
            }],
            sections=["summary", "observations", "graph"],
            graph_svg=MALICIOUS_SVG,
        )
        html = render_html_report(report)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("onload", html)
        self.assertNotIn("onclick", html)
        figure = html[html.index("<figure"):html.index("</figure>") + len("</figure>")]
        self.assertNotIn("<script", figure)
        self.assertNotIn("alert(1)", figure)
        self.assertIn('viewBox="0 0 20 20"', html)
        self.assertIn("<figure class=\"report-graph\">", html)
        self.assertTrue(sanitize_svg("not an svg").startswith("") is True)
        self.assertNotIn("<foreignObject>", sanitize_svg(
            '<svg><foreignObject><b onclick="x()">hi</b></foreignObject></svg>'
        ))

    def test_empty_sections_are_omitted_in_html_markdown_and_csv(self):
        report = make_report(sections=list(SECTIONS))
        html = render_html_report(report)
        markdown = render_markdown_report(report)
        rows = csv_rows(render_csv_report(report))
        for heading in ("Entities", "Relationships", "Evidence", "Sources",
                        "Observations", "Extracted indicators", "Limitations"):
            with self.subTest(heading=heading):
                self.assertNotIn(f"<h2>{heading}", html)
                self.assertNotIn(f"## {heading}", markdown)
        self.assertEqual([row["record_type"] for row in rows], ["investigation"])
        self.assertIn("# Case one", markdown)

        filled = make_report(
            sections=list(SECTIONS),
            entities=[{"id": "e1", "entity_type": "domain", "name": "example.org"}],
        )
        self.assertIn("<h2>Entities (1)</h2>", render_html_report(filled))
        self.assertIn("## Entities", render_markdown_report(filled))
        self.assertEqual([row["record_type"] for row in csv_rows(render_csv_report(filled))],
                         ["investigation", "entity"])

    def test_section_selection_is_honoured_by_all_renderers(self):
        report = make_report(
            sections=["summary", "observations", "limitations"],
            entities=[{"id": "e1", "name": "example.org"}],
            observations=[{
                "id": "o-1", "title": "Note", "content": "hello",
                "source_reference": "ref", "collection_basis": "user",
                "observed_at": "2026-01-01", "recorded_at": "2026-01-01",
            }],
            limitations=["Analyst-entered."],
        )
        html = render_html_report(report)
        markdown = render_markdown_report(report)
        rows = csv_rows(render_csv_report(report))
        self.assertNotIn("<h2>Entities", html)
        self.assertNotIn("## Entities", markdown)
        self.assertNotIn("entity", [row["record_type"] for row in rows])
        self.assertIn("<h2>Observations (1)</h2>", html)
        self.assertIn("## Observations", markdown)
        self.assertIn("## Limitations", markdown)
        self.assertIn("observation", [row["record_type"] for row in rows])
        self.assertIn("Analyst-entered.", json.loads(
            next(row for row in rows if row["record_type"] == "observation")["limitations"]
        ))
        self.assertEqual(json.loads(render_json_report(report))["sections"],
                         ["summary", "observations", "limitations"])
        with self.assertRaises(ValidationError):
            sanitize_report(make_report(sections=["summary", "secrets"]))
        with self.assertRaises(ValueError):
            render_html_report(make_report(observations=["not a dict"]))

    def test_size_limits_are_reported_by_every_format(self):
        observation = {
            "id": "o-1", "title": "Long", "content": "x" * (MAX_TEXT_CHARS + 500),
            "source_reference": "ref", "collection_basis": "user",
            "observed_at": "2026-01-01", "recorded_at": "2026-01-01",
        }
        report = make_report(sections=["summary", "observations"], observations=[observation])
        prepared = sanitize_report(report)
        self.assertTrue(prepared["metadata"]["report_limits"]["truncated"])
        self.assertTrue(prepared["observations"][0]["content"].endswith(TRUNCATION_MARK))
        self.assertEqual(len(prepared["observations"][0]["content"]),
                         MAX_TEXT_CHARS + len(TRUNCATION_MARK))
        exports = {
            "html": render_html_report(report),
            "markdown": render_markdown_report(report),
            "csv": render_csv_report(report),
            "json": render_json_report(report),
        }
        for name, text in exports.items():
            with self.subTest(format=name):
                self.assertIn(TRUNCATION_MARK, text)
        self.assertIn("limit", [row["record_type"] for row in csv_rows(exports["csv"])])

        many = make_report(
            sections=["summary", "observations"],
            observations=[{**observation, "id": f"o-{index}", "content": "short"}
                          for index in range(MAX_ITEMS + 100)],
        )
        self.assertEqual(len(sanitize_report(many)["observations"]), MAX_ITEMS)
        self.assertEqual(len(csv_rows(render_csv_report(many))), MAX_ITEMS + 1)


class GraphAndRecordTests(unittest.TestCase):
    def test_graph_labels_are_masked_and_nodes_are_capped(self):
        entities = [
            {"id": f"e{index}", "name": f"api_key={SECRET} {index}"}
            for index in range(MAX_ITEMS + 100)
        ]
        svg = graph_svg(entities, [])
        self.assertIn(f"Showing 150 of {len(entities)} entities.", svg)
        self.assertNotIn(SECRET, svg)
        self.assertIn("***", svg)
        self.assertLess(len(svg), MAX_SVG_CHARS)
        report = make_report(sections=["summary", "graph"], graph_svg=svg)
        html = render_html_report(report)
        self.assertIn("<svg", html)
        self.assertNotIn(SECRET, html)
        figure = html[html.index("<figure"):html.index("</figure>") + len("</figure>")]
        self.assertNotIn("<script", figure)


class DossierSanitizerTests(unittest.TestCase):
    def test_sensitive_values_are_masked_and_empty_sections_are_dropped(self):
        result = {
            "connector_id": "web-fingerprint", "result_type": "page-title",
            "value": f"api_key={SECRET} · welcome",
            "data": {"nested": [f"?token={SECRET}"]}, "status": "ok",
        }
        run = {
            "query_type": "domain", "query_value": f"?token={SECRET}",
            "results": [result], "sources": [],
        }
        body = dossier.build(run)
        rendered = json.dumps(body, ensure_ascii=False)
        self.assertNotIn(SECRET, rendered)
        self.assertIn("***", rendered)
        self.assertEqual(body["title"], "?token=***")
        self.assertTrue(body["sections"])
        for section in body["sections"]:
            with self.subTest(section=section["id"]):
                self.assertTrue(section.get("rows") or section.get("list") or section.get("note"))
        self.assertFalse(dossier.build({"query_type": "domain", "query_value": "none.org",
                                        "results": [], "sources": []})["sections"])


class CompareSanitizerTests(unittest.TestCase):
    def test_query_evidence_and_result_count_are_bounded_and_masked(self):
        def finding(kind, value):
            return {"connector_id": "fake", "result_type": kind, "value": value,
                    "data": {}, "status": "ok"}

        a = {
            "id": "a", "query_type": "username", "query_value": f"?token={SECRET}",
            "results": [finding("group", f"api_key={SECRET}")] + [
                finding("username", f"alice{index}") for index in range(MAX_ITEMS + 50)
            ],
        }
        b = {
            "id": "b", "query_type": "username", "query_value": "alice_99",
            "results": [finding("group", f"api_key={SECRET}")] + [
                finding("username", f"alice{index}") for index in range(MAX_ITEMS + 50)
            ],
        }
        with patch.object(compare, "get_run", side_effect=lambda _db, run_id: {"a": a, "b": b}[run_id]):
            result = compare.compare_runs("unused", "a", "b")
        rendered = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(SECRET, rendered)
        self.assertIn("***", rendered)
        self.assertEqual(result["a"]["query_value"], "?token=***")
        self.assertEqual(result["a"]["findings"], MAX_ITEMS)
        for signal in result["signals"]:
            self.assertLessEqual(len(signal["evidence"]), 10)
            self.assertNotIn(SECRET, signal["detail"])


if __name__ == "__main__":
    unittest.main()
