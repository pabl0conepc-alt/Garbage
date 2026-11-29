"""Offline operator workbench primitives (G-1118..G-1133, area 23)."""

import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import workbench as wb


class SnippetTests(unittest.TestCase):
    def test_snippet_declares_every_variable_and_renders_inert_text(self):
        snippet = wb.BUILTIN_SNIPPETS[0]
        self.assertEqual(wb.snippet_placeholders(snippet), ("artifact", "sha256", "size", "source"))
        self.assertEqual(wb.validate_snippet(snippet), ())
        rendered = wb.render_snippet(snippet, {
            "artifact": "a.bin", "sha256": "ab" * 32, "size": "12", "source": "imagem.img",
        })
        self.assertIn("SHA-256: " + "ab" * 32, rendered.text)
        self.assertEqual(rendered.missing, ())
        self.assertEqual(len(rendered.digest), 64)
        # Values are text: expressions are never evaluated.
        injected = wb.render_snippet(snippet, {
            "artifact": "__import__('os').system('true')", "sha256": "x",
            "size": "1", "source": "${HOME}",
        })
        self.assertIn("__import__('os').system('true')", injected.text)
        self.assertIn("${HOME}", injected.text)

    def test_required_fields_missing_unknown_and_default(self):
        snippet = wb.BUILTIN_SNIPPETS[1]  # limitation is optional with a default
        rendered = wb.render_snippet(snippet, {"window": "W", "source": "S", "finding": "F"})
        self.assertIn("Limitacao: nao declarada", rendered.text)
        self.assertEqual(rendered.missing, ())
        partial = wb.render_snippet(snippet, {"window": "W", "extra": "ignored"})
        self.assertEqual(partial.missing, ("source", "finding"))
        self.assertEqual(partial.unknown, ("extra",))
        with self.assertRaises(ValueError):
            wb.render_snippet(snippet, {}, strict=True)

    def test_variable_validation_allowed_values_and_length(self):
        with self.assertRaises(ValueError):
            wb.SnippetVariable("required", required=True, default="x")
        with self.assertRaises(ValueError):
            wb.SnippetVariable("choice", allowed=("a", "b"), default="c")
        variable = wb.SnippetVariable("choice", allowed=("a", "b"), required=False)
        snippet = wb.AnalysisSnippet(
            "choice-note", "Nota", "Valor: {{choice}}", (variable,), ("file-hash",)
        )
        self.assertEqual(wb.render_snippet(snippet, {"choice": "a"}).text, "Valor: a")
        with self.assertRaises(ValueError):
            wb.render_snippet(snippet, {"choice": "c"})
        with self.assertRaises(ValueError):
            wb.SnippetVariable("long", max_chars=3, required=False, default="too long")

    def test_library_reports_cross_reference_issues(self):
        library = wb.SnippetLibrary(wb.BUILTIN_SNIPPETS)
        self.assertEqual(library.validate_all(), {item.id: () for item in wb.BUILTIN_SNIPPETS})
        self.assertIn("hash-summary", [item.id for item in library.for_exam("file-hash")])
        self.assertNotIn("timeline-note", [item.id for item in library.for_exam("file-hash")])
        broken = wb.AnalysisSnippet("broken", "Quebrado", "{{missing}}", ())
        self.assertEqual(wb.validate_snippet(broken), ("undeclared variable: missing",))
        with self.assertRaises(ValueError):
            library.add(broken)
        with self.assertRaises(KeyError):
            library.render("does-not-exist", {})
        again = wb.AnalysisSnippet(
            "hash-summary", "Outro", "x {{artifact}}",
            (wb.SnippetVariable("artifact"),),
        )
        with self.assertRaises(ValueError):
            library.add(again)


class ExamTemplateTests(unittest.TestCase):
    def test_registry_covers_technical_exams(self):
        templates = wb.list_exam_templates()
        self.assertEqual(len(templates), 6)
        self.assertEqual({item.exam_type for item in templates}, {
            "file-hash", "windows-event-log", "network-capture", "memory-image",
            "mobile-backup", "document-metadata",
        })
        self.assertEqual(wb.template_for_exam("FILE-HASH").id, "exam-file-hash")
        self.assertIsNone(wb.template_for_exam("unknown"))
        for template in templates:
            self.assertEqual(wb.validate_template(template, wb.DEFAULT_SNIPPETS), ())

    def test_report_renders_sections_snippet_and_missing_markers(self):
        template = wb.template_for_exam("file-hash")
        report = wb.render_exam_report(template, {
            "artifact": "a.bin", "sha256": "ab" * 32, "size": "12", "source": "img",
        }, snippets=wb.DEFAULT_SNIPPETS)
        self.assertTrue(report.markdown.startswith("# Exame de hash de arquivo"))
        self.assertIn("## Escopo", report.markdown)
        self.assertIn("- sha256: " + "ab" * 32, report.markdown)
        self.assertIn("Artefato: a.bin", report.markdown)
        self.assertEqual(report.missing, ())
        self.assertEqual(report.digest, wb.render_exam_report(template, {
            "artifact": "a.bin", "sha256": "ab" * 32, "size": "12", "source": "img",
        }, snippets=wb.DEFAULT_SNIPPETS).digest)
        partial = wb.render_exam_report(template, {"sha256": "x"}, snippets=wb.DEFAULT_SNIPPETS)
        self.assertIn("artifact", partial.missing)
        self.assertIn("not recorded", partial.markdown)
        with self.assertRaises(ValueError):
            wb.render_exam_report(template, {}, strict=True)

    def test_markdown_pipe_is_escaped_and_templates_validate(self):
        report = wb.render_exam_report(
            wb.template_for_exam("network-capture"),
            {"source": "a|b\nc", "finding": "ok"},
        )
        self.assertIn("a\\|b c", report.markdown)
        self.assertNotIn("a|b", report.markdown)
        bad = wb.ExamTemplate("bad", "bad-exam", "Ruim", (
            wb.ReportSectionSpec("scope", "Escopo", ("artifact",)),
        ), required_fields=("never-rendered",))
        self.assertEqual(wb.validate_template(bad), ("required field never rendered: never-rendered",))
        with self.assertRaises(ValueError):
            wb.ExamTemplate("empty", "empty", "Vazio", ())


class PaneLayoutTests(unittest.TestCase):
    def test_resize_conserves_space_and_pixels_sum_to_advance(self):
        layout = wb.new_pane_layout(["results", "details"], shares=[500, 500])
        self.assertEqual([item.share for item in layout.panes], [500, 500])
        resized = wb.resize_pane(layout, "results", 700)
        self.assertEqual([item.share for item in resized.panes], [700, 300])
        self.assertEqual(sum(item.share for item in resized.panes), 1000)
        self.assertEqual(wb.pane_pixels(resized, 1004), {"results": 700, "details": 300})
        self.assertEqual(sum(wb.pane_pixels(resized, 997).values()), 993)

    def test_resize_clamps_to_neighbor_minimum(self):
        layout = wb.new_pane_layout(["a", "b"], shares=[500, 500], min_share=100)
        resized = wb.resize_pane(layout, "a", 999)
        self.assertEqual([item.share for item in resized.panes], [900, 100])
        self.assertEqual([item.share for item in wb.resize_pane(layout, "a", 10).panes], [100, 900])
        with self.assertRaises(ValueError):
            wb.resize_pane(layout, "a", 500, neighbor_id="a")

    def test_layout_persists_locally_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "panes.json"
            layout = wb.new_pane_layout(["results", "details"], shares=[620, 380], gap_px=6)
            wb.save_pane_layout(path, layout)
            loaded = wb.load_pane_layout(path)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.as_dict(), layout.as_dict())
            raw = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(raw["kind"], "pane-layout")
            raw["panes"][0]["share"] = 999
            path.write_text(json.dumps(raw), encoding="utf-8")
            self.assertIsNone(wb.load_pane_layout(path))
            path.write_text("{broken", encoding="utf-8")
            self.assertIsNone(wb.load_pane_layout(path))

    def test_layout_validation(self):
        with self.assertRaises(ValueError):
            wb.new_pane_layout([])
        with self.assertRaises(ValueError):
            wb.new_pane_layout(["a"])
        with self.assertRaises(ValueError):
            wb.PaneLayout((wb.PaneSpec("a", 500), wb.PaneSpec("a", 500)))


class FocusModeTests(unittest.TestCase):
    def setUp(self):
        self.regions = (
            wb.FocusRegion("rail", "Navegação", "navigation"),
            wb.FocusRegion("case", "Caso 011", "context", essential=True),
            wb.FocusRegion("list", "Lista de evidências", "navigation"),
            wb.FocusRegion("detail", "Detalhe", "content", parent="list"),
            wb.FocusRegion("status", "Estado local", "status"),
        )

    def test_focus_hides_secondary_navigation_but_keeps_context(self):
        plan = wb.focus_plan(self.regions, "detail")
        self.assertEqual(plan.visible, ("case", "list", "detail", "status"))
        self.assertEqual(plan.hidden, ("rail",))
        self.assertIn("Caso 011", plan.context)
        self.assertIn("Detalhe", plan.announcement)

    def test_focus_can_be_disabled_and_validates(self):
        plan = wb.focus_plan(self.regions, "detail", enabled=False)
        self.assertEqual(plan.hidden, ())
        self.assertFalse(plan.enabled)
        self.assertIn("off", plan.announcement)
        with self.assertRaises(KeyError):
            wb.focus_plan(self.regions, "missing")
        with self.assertRaises(ValueError):
            wb.FocusRegion("x", "X", "decorative")
        with self.assertRaises(ValueError):
            wb.focus_plan((self.regions[0], self.regions[0]), "rail")


class TypographyTests(unittest.TestCase):
    def test_font_scale_is_independent_of_density(self):
        normal = wb.resolve_typography(100, "comfortable")
        compact = wb.resolve_typography(100, "compact")
        large = wb.resolve_typography(130, "comfortable")
        self.assertEqual(normal.body_px, compact.body_px)
        self.assertEqual(normal.mono_px, compact.mono_px)
        self.assertNotEqual(normal.spacing_px, compact.spacing_px)
        self.assertGreater(large.body_px, normal.body_px)
        self.assertEqual(large.spacing_px, normal.spacing_px)
        changes = wb.typography_changes(normal, large)
        self.assertTrue(changes["font_changed"])
        self.assertFalse(changes["density_changed"])
        self.assertFalse(changes["spacing_changed"])
        self.assertTrue(wb.typography_changes(normal, compact)["density_changed"])
        self.assertFalse(wb.typography_changes(normal, compact)["font_changed"])

    def test_css_is_monochrome_and_deterministic(self):
        css = wb.typography_css(wb.resolve_typography(115, "compact"))
        self.assertEqual(css["--g-font-scale"], "1.15")
        self.assertEqual(css["--g-space-unit"], "4px")
        self.assertTrue(all(value.endswith(("px", "1.5", "1.15")) for value in css.values()))
        self.assertFalse(any("#" in value or "color" in key for key, value in css.items()))
        self.assertEqual(wb.cycle_font_scale(85, -1), 85)
        self.assertEqual(wb.cycle_font_scale(100, 1), 115)
        self.assertEqual(wb.cycle_font_scale(150, 1), 150)
        with self.assertRaises(ValueError):
            wb.resolve_typography(99, "comfortable")
        with self.assertRaises(ValueError):
            wb.resolve_typography(100, "unknown")


class ColumnTests(unittest.TestCase):
    def test_configuration_changes_visibility_order_and_width(self):
        columns = (
            wb.ColumnSpec("id", "ID", width=90),
            wb.ColumnSpec("hash", "Hash", visible=False, kind="hash"),
            wb.ColumnSpec("size", "Tamanho", width=110, align="right", kind="number"),
        )
        configured = wb.configure_columns(
            columns, show=("hash",), hide=("id",),
            order=("size", "hash", "id"), widths={"hash": 240},
        )
        self.assertEqual([item.key for item in configured], ["size", "hash", "id"])
        self.assertEqual([item.visible for item in configured], [True, True, False])
        self.assertEqual(configured[1].width, 240)
        self.assertEqual([item.key for item in columns], ["id", "hash", "size"])
        with self.assertRaises(ValueError):
            wb.configure_columns(columns, hide=("id", "hash", "size"))
        with self.assertRaises(ValueError):
            wb.configure_columns(columns, show=("id",), hide=("id",))
        with self.assertRaises(ValueError):
            wb.configure_columns(columns, order=("id", "hash"))

    def test_projection_exposes_only_visible_columns(self):
        columns = (
            wb.ColumnSpec("id", "ID"),
            wb.ColumnSpec("secret", "Oculto", visible=False),
            wb.ColumnSpec("kind", "Tipo"),
        )
        rows = [
            {"id": "r1", "secret": "never-exported", "kind": "file"},
            {"id": "r2", "kind": "url\nwith newline"},
        ]
        projected = wb.project_rows(rows, columns)
        self.assertEqual(projected.keys, ("id", "kind"))
        self.assertEqual(projected.rows[0], ("r1", "file"))
        self.assertEqual(projected.rows[1][1], "url with newline")
        self.assertNotIn("never-exported", wb._canonical(projected.rows))
        self.assertEqual(wb.project_rows(rows, columns, max_rows=1).row_count, 1)
        self.assertTrue(wb.project_rows(rows, columns, max_rows=1).truncated)
        with self.assertRaises(ValueError):
            wb.ColumnSpec("key", width=10)
        with self.assertRaises(ValueError):
            wb.ColumnSpec("key", align="middle")


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.rows = (
            {"id": "1", "kind": "file", "size": "10", "source": "a"},
            {"id": "2", "kind": "url", "size": "2", "source": "a"},
            {"id": "3", "kind": "file", "size": "30"},
        )

    def test_filters_and_stable_multi_key_sorts(self):
        query = wb.TableQuery(
            "artifacts", "file",
            (wb.Filter("source", "eq", "a"), wb.Filter("kind", "in", ("file", "url"))),
            (wb.SortKey("kind"), wb.SortKey("size", "desc")),
        )
        result = wb.apply_query(self.rows, query)
        self.assertEqual([row["id"] for row in result], ["1", "2"])
        numeric = wb.TableQuery("artifacts", "file", (), (wb.SortKey("size", "desc"),))
        self.assertEqual([row["id"] for row in wb.apply_query(self.rows, numeric)], ["3", "1", "2"])
        contains = wb.TableQuery("artifacts", "file", (wb.Filter("kind", "contains", "IL"),))
        self.assertEqual(len(wb.apply_query(self.rows, contains)), 2)
        gte = wb.TableQuery("artifacts", "file", (wb.Filter("size", "gte", "10"),))
        self.assertEqual(len(wb.apply_query(self.rows, gte)), 2)
        trailing = wb.TableQuery("artifacts", "file", (), (wb.SortKey("size", "desc"),))
        rows_with_missing = self.rows + ({"id": "4", "kind": "file"},)
        self.assertEqual(
            [row["id"] for row in wb.apply_query(rows_with_missing, trailing)],
            ["3", "1", "2", "4"],
        )

    def test_query_validation(self):
        with self.assertRaises(ValueError):
            wb.Filter("kind", "regex", "x")
        with self.assertRaises(ValueError):
            wb.Filter("kind", "in", ())
        with self.assertRaises(ValueError):
            wb.SortKey("kind", "sideways")
        with self.assertRaises(ValueError):
            wb.TableQuery("t", "a", (), (wb.SortKey("kind"), wb.SortKey("kind")))
        with self.assertRaises(TypeError):
            wb.TableQuery.from_dict(None)

    def test_store_round_trip_and_corrupt_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "queries.json"
            store = wb.QueryStore(path)
            self.assertEqual(store.list(), ())
            query = wb.TableQuery(
                "artifacts", "file", (wb.Filter("kind", "eq", "file"),), (wb.SortKey("id"),)
            )
            store.save(query)
            again = wb.QueryStore(path)
            self.assertEqual(again.issues, ())
            loaded = again.get("artifacts", "file")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.digest(), query.digest())
            self.assertEqual(loaded.as_dict(), query.as_dict())
            self.assertTrue(again.remove("artifacts", "file"))
            self.assertFalse(again.remove("artifacts", "file"))
            path.write_text("not json", encoding="utf-8")
            broken = wb.QueryStore(path)
            self.assertEqual(broken.list(), ())
            self.assertTrue(broken.issues)

    def test_query_digest_is_stable(self):
        first = wb.TableQuery("t", "a", (wb.Filter("k", "eq", "v"),))
        second = wb.TableQuery.from_dict(first.as_dict())
        self.assertEqual(first.digest(), second.digest())


class CompareTests(unittest.TestCase):
    def test_compare_two_screens(self):
        left = wb.TableQuery(
            "artifacts", "file",
            (wb.Filter("kind", "eq", "file"), wb.Filter("source", "contains", "a")),
            (wb.SortKey("id"),),
        )
        right = wb.TableQuery(
            "artifacts", "file",
            (wb.Filter("kind", "eq", "file"), wb.Filter("source", "contains", "b")),
            (wb.SortKey("source", "desc"),),
        )
        comparison = wb.compare_queries(left, right)
        self.assertTrue(comparison.same_scope)
        self.assertFalse(comparison.equivalent)
        self.assertEqual(comparison.shared, ("kind:eq=file",))
        self.assertEqual(comparison.only_left, ("source:contains=a",))
        self.assertEqual(comparison.only_right, ("source:contains=b",))
        self.assertEqual(len(comparison.conflicting), 1)
        self.assertIn("source", comparison.conflicting[0])
        self.assertEqual(comparison.sorts_only_left, ("id:asc",))
        self.assertEqual(comparison.sorts_only_right, ("source:desc",))
        self.assertTrue(any("Conflicting" in line for line in comparison.summary()))
        identical = wb.compare_queries(left, left)
        self.assertTrue(identical.equivalent)
        self.assertEqual(identical.conflicting, ())
        self.assertFalse(wb.compare_queries(left, wb.TableQuery("other", "file")).same_scope)
        with self.assertRaises(TypeError):
            wb.compare_queries(left, "not a query")


class SelectionTests(unittest.TestCase):
    def test_common_differing_and_missing_fields(self):
        rows = (
            {"id": "1", "kind": "file", "size": "10", "origin": "case"},
            {"id": "2", "kind": "file", "size": "20"},
        )
        summary = wb.selection_summary(rows, ("1", "2"))
        self.assertEqual(summary.count, 2)
        self.assertEqual(summary.common, {"kind": "file"})
        self.assertEqual(summary.differing, ("size",))
        self.assertEqual(summary.missing, ("origin",))
        self.assertEqual(len(summary.digest), 64)
        limited = wb.selection_summary(rows, ("1", "2"), ("kind",))
        self.assertEqual(limited.common, {"kind": "file"})
        with self.assertRaises(ValueError):
            wb.selection_summary(rows, ("1", "1"))
        with self.assertRaises(KeyError):
            wb.selection_summary(rows, ("1", "missing"))
        with self.assertRaises(ValueError):
            wb.selection_summary(rows, ("1",), max_rows=0)


class CopyTests(unittest.TestCase):
    def test_formats_and_provenance(self):
        column = wb.ColumnSpec("title", "Título")
        raw = wb.copy_cell("a\tb", column, origin="files", row_id="r1")
        self.assertEqual(raw.text, "a b")
        self.assertEqual(raw.origin, "files / r1 / Título")
        self.assertEqual(raw.mime, "text/plain")
        self.assertIn("[source: files / r1 / Título]", raw.annotated())
        self.assertEqual(wb.copy_cell("a\tb", column, fmt="tsv").text, "a\\tb")
        self.assertEqual(wb.copy_cell('a"b', column, fmt="quoted").text, '"a""b"')
        self.assertEqual(wb.copy_cell("a|b", column, fmt="markdown").text, "a\\|b")
        self.assertEqual(
            wb.copy_cell({"b": 2, "a": 1}, column, fmt="json").text, '{"a": 1, "b": 2}'
        )
        self.assertEqual(len(wb.copy_cell("x", column).digest), 64)
        truncated = wb.copy_cell("x" * 100, column, max_chars=10)
        self.assertTrue(truncated.truncated)
        self.assertEqual(len(truncated.text), 10)
        with self.assertRaises(ValueError):
            wb.copy_cell("x", column, fmt="html")


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.columns = (
            wb.ColumnSpec("id", "ID"),
            wb.ColumnSpec("hidden", "Sigiloso", visible=False),
            wb.ColumnSpec("kind", "Tipo"),
        )
        self.rows = (
            {"id": "1", "hidden": "never-exported", "kind": "file"},
            {"id": "2", "hidden": "also-hidden", "kind": "url"},
        )

    def test_csv_tsv_json_only_visible_columns(self):
        csv_result = wb.export_table(self.rows, self.columns)
        self.assertEqual(csv_result.columns, ("id", "kind"))
        self.assertEqual(csv_result.labels, ("ID", "Tipo"))
        self.assertEqual(csv_result.text, "ID,Tipo\n1,file\n2,url\n")
        self.assertNotIn("never-exported", csv_result.text)
        tsv_result = wb.export_table(self.rows, self.columns, fmt="tsv")
        self.assertEqual(tsv_result.text, "ID\tTipo\n1\tfile\n2\turl\n")
        json_result = wb.export_table(self.rows, self.columns, fmt="json")
        self.assertEqual(list(json.loads(json_result.text)[0]), ["id", "kind"])
        self.assertEqual(json_result.digest, wb.export_table(self.rows, self.columns, fmt="json").digest)

    def test_limits_and_local_write(self):
        result = wb.export_table(self.rows, self.columns, max_rows=1, max_chars=1000)
        self.assertTrue(result.truncated)
        self.assertEqual(result.row_count, 1)
        long_rows = ({"id": "1", "hidden": "x", "kind": "k" * 200},)
        tiny = wb.export_table(long_rows, self.columns, max_chars=100)
        self.assertTrue(tiny.truncated)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "export.csv"
            wb.write_export(result, path)
            self.assertEqual(path.read_text(encoding="utf-8"), result.text)
        with self.assertRaises(ValueError):
            wb.export_table(self.rows, self.columns, fmt="pdf")
        with self.assertRaises(ValueError):
            wb.export_table(self.rows, (self.columns[1],))


class OfflineTests(unittest.TestCase):
    def test_module_is_stdlib_only_and_has_no_io_side_effects_on_import(self):
        source = Path(wb.__file__).read_text(encoding="utf-8")
        for forbidden in ("import socket", "import requests", "import urllib", "subprocess",
                          "fetch(", "eval(", "exec(", "from .db", "from .api", "from .web"):
            self.assertNotIn(forbidden, source)
        self.assertEqual(wb.VERSION, "1.0.0")
        self.assertEqual(wb.DEFAULT_SNIPPETS.validate_all(), {item.id: () for item in wb.BUILTIN_SNIPPETS})
        for template in wb.list_exam_templates():
            self.assertEqual(wb.validate_template(template, wb.DEFAULT_SNIPPETS), ())


if __name__ == "__main__":
    unittest.main()
