"""Testes do módulo local de bancada do operador (G-1135..G-1148, G-1150).

Nenhum teste abre rede, lê arquivos ou toca no banco: as funções são puras e
recebem dados serializáveis já disponíveis na memória.
"""

import copy
import hashlib
import json
import unittest

from garbage_intel import operator_workbench as ow
from garbage_intel.errors import ValidationError


class PixelGridTests(unittest.TestCase):
    def test_spec_has_coordinates_and_svg(self):
        spec = ow.pixel_grid_spec(4, 3, cell=10, step=2, highlight={"x": 21, "y": 15})
        self.assertEqual(spec["kind"], "pixel-grid")
        self.assertEqual(spec["svg_size"], {"width": 40, "height": 30})
        self.assertEqual(spec["columns"][0]["label"], "0")
        self.assertEqual(spec["rows"][-1]["cell"], 2)
        self.assertEqual(spec["highlight"]["label"], "x=2, y=1")
        rendered = ow.render_pixel_grid_svg(spec)
        self.assertIn('viewBox="0 0 40 30"', rendered)
        self.assertIn("x=2, y=1", rendered)
        self.assertFalse(spec["facial_analysis"])

    def test_bottom_left_origin_and_clamping(self):
        spec = ow.pixel_grid_spec(4, 3, cell=10, origin="bottom-left")
        self.assertEqual(spec["rows"][0]["label"], "2")
        readout = ow.grid_readout(999, 999, 4, 3, cell=10, origin="bottom-left")
        self.assertEqual((readout["column"], readout["row"]), (3, 0))
        self.assertFalse(readout["inside"])

    def test_invalid_grid_is_refused(self):
        with self.assertRaises(ValidationError):
            ow.pixel_grid_spec(4, 3, origin="middle")
        with self.assertRaises(ValidationError):
            ow.pixel_grid_spec(300, 300)


class ImageDiffTests(unittest.TestCase):
    def test_identical_and_changed_pixels(self):
        first = [(10, 20, 30)] * 4
        second = list(first)
        second[2] = (10, 20, 100)
        spec = ow.image_diff_spec(2, 2, first, second, threshold=8)
        self.assertEqual(spec["changed"], 1)
        self.assertEqual(spec["region"], {"x": 0, "y": 1, "width": 1, "height": 1})
        self.assertEqual(spec["ratio"], 0.25)
        self.assertFalse(spec["facial_analysis"])
        self.assertFalse(spec["network"])
        self.assertIn("#000", ow.render_diff_svg(spec))
        same = ow.image_diff_spec(2, 2, first, first)
        self.assertEqual(same["changed"], 0)
        self.assertIsNone(same["region"])

    def test_bytes_and_validation(self):
        spec = ow.image_diff_spec(1, 1, bytes((1, 2, 3, 255)), bytes((1, 2, 4, 255)), threshold=0)
        self.assertEqual(spec["changed"], 1)
        with self.assertRaises(ValidationError):
            ow.image_diff_spec(2, 2, [(1, 2, 3)], [(1, 2, 3)])
        with self.assertRaises(ValidationError):
            ow.image_diff_spec(1, 1, [(1, 2)], [(1, 2)])


class MapOverlayTests(unittest.TestCase):
    def test_grid_and_scale(self):
        spec = ow.map_overlay_spec(-10, -5, 10, 5, width_px=800, height_px=400, grid_step=5)
        self.assertTrue(spec["meridians"])
        self.assertTrue(spec["parallels"])
        self.assertEqual(spec["meridians"][0]["longitude"], -10.0)
        self.assertIn("km", spec["scale_bar"]["label"])
        self.assertGreater(spec["scale_bar"]["pixels"], 0)
        self.assertFalse(spec["network"])
        rendered = ow.render_map_overlay_svg(spec)
        self.assertIn("viewBox", rendered)
        self.assertIn("<text", rendered)

    def test_bad_bounds(self):
        with self.assertRaises(ValidationError):
            ow.map_overlay_spec(10, -5, -10, 5)


class CoordinateConversionTests(unittest.TestCase):
    def test_geographic_to_web_mercator(self):
        result = ow.convert_coordinates({"latitude": 0, "longitude": 1}, "geographic", "web_mercator")
        self.assertAlmostEqual(result["value"]["northing"], 0, places=6)
        self.assertAlmostEqual(result["value"]["easting"], 111319.491, places=2)
        back = ow.convert_coordinates(result["value"], "web_mercator", "geographic")
        self.assertAlmostEqual(back["value"]["longitude"], 1, places=6)

    def test_utm_zone_and_roundtrip(self):
        point = {"latitude": -23.55, "longitude": -46.63}
        utm = ow.convert_coordinates(point, "geographic", "utm")
        self.assertEqual(utm["value"]["zone"], 23)
        self.assertEqual(utm["value"]["hemisphere"], "S")
        self.assertLess(utm["value"]["northing"], 10_000_000)
        back = ow.convert_coordinates(utm["value"], "utm", "geographic")
        # Séries de Snyder truncadas: erro esperado da ordem de 1e-5 graus.
        self.assertAlmostEqual(back["value"]["latitude"], point["latitude"], places=5)
        self.assertAlmostEqual(back["value"]["longitude"], point["longitude"], places=5)
        same = ow.convert_coordinates(utm["value"], "utm", "utm")
        self.assertEqual(same["value"]["zone"], 23)

    def test_invalid_and_boundary(self):
        with self.assertRaises(ValidationError):
            ow.convert_coordinates({"latitude": 0, "longitude": 0}, "geo", "utm")
        warning = ow.convert_coordinates({"latitude": 88, "longitude": 0}, "geographic", "utm")
        self.assertTrue(any("Web Mercator" in item for item in warning["warnings"]))


class TimelineTests(unittest.TestCase):
    EVENTS = [
        {"at": "2026-01-05T10:00:00Z", "label": "início", "kind": "coleta"},
        {"at": "2026-01-05T11:00:00Z", "label": "meio", "kind": "analise"},
        {"at": "2026-01-05T12:00:00Z", "label": "fim", "kind": "analise"},
    ]

    def test_markers_ticks_and_zoom(self):
        view = ow.timeline_view(self.EVENTS, tick_count=4, max_markers=10)
        self.assertEqual(len(view["markers"]), 3)
        self.assertEqual(view["markers"][0]["x_percent"], 0.0)
        self.assertEqual(view["markers"][-1]["x_percent"], 100.0)
        self.assertEqual(len(view["ticks"]), 5)
        self.assertEqual(view["markers"][0]["lane"], 1)
        self.assertEqual(view["markers"][1]["lane"], 0)
        window = ow.timeline_window(view, 2, anchor_percent=0)
        self.assertAlmostEqual(window["span_seconds"], 3600.0)
        self.assertEqual(window["start"], view["viewport"]["start"])
        narrow = ow.timeline_view(
            self.EVENTS, viewport_start="2026-01-05T10:30:00Z",
            viewport_end="2026-01-05T11:30:00Z",
        )
        self.assertEqual(narrow["visible"], 1)
        self.assertEqual(narrow["hidden"], 2)

    def test_bad_timestamp(self):
        with self.assertRaises(ValidationError):
            ow.timeline_view([{"at": "ontem", "label": "x"}])


class NotesAndMaskTests(unittest.TestCase):
    def test_private_notes_never_leave_the_boundary(self):
        notes = [{"id": "N-1", "text": "SEGREDO-INTERNO", "created_at": "2026-01-05T10:00:00Z"}]
        facts = [{"id": "F-1", "text": "fato compartilhável", "source": "DEMO"}]
        boundary = ow.note_boundary(notes, facts)
        self.assertEqual(boundary["counts"], {"private_notes": 1, "case_facts": 1})
        self.assertFalse(boundary["private_notes"][0]["exportable"])
        payload = ow.shareable_case_payload(facts)
        self.assertNotIn("SEGREDO-INTERNO", json.dumps(payload, ensure_ascii=False))
        self.assertFalse(payload["includes_private_notes"])
        self.assertEqual(payload["facts"][0]["id"], "F-1")

    def test_mask_indicator_without_original_value(self):
        record = {"api_key": "abcdef123456", "note": "visível", "nested": {"code": "AB-1234"}}
        original = copy.deepcopy(record)
        rules = [
            {"field": "api_key", "mode": "prefix", "keep": 3},
            {"field": "note", "mode": "all"},
            {"field": "nested.code", "mode": "pattern", "pattern": r"\d+"},
            {"field": "missing", "mode": "all"},
        ]
        result = ow.apply_field_masks(record, rules)
        self.assertEqual(record, original)
        self.assertEqual(result["value"]["api_key"], "abc" + ow.MASK_CHAR * 9)
        self.assertEqual(result["value"]["nested"]["code"], "AB-" + ow.MASK_CHAR * 4)
        self.assertEqual(result["indicator"]["count"], 3)
        self.assertEqual(result["indicator"]["label"], "3 campo(s) mascarado(s)")
        self.assertNotIn("abcdef123456", json.dumps(result, ensure_ascii=False))

    def test_invalid_regex(self):
        with self.assertRaises(ValidationError):
            ow.apply_field_masks({"x": "y"}, [{"field": "x", "mode": "pattern", "pattern": "["}])


class ReportPreviewTests(unittest.TestCase):
    def test_empty_page_and_table_cut(self):
        pages = [
            {"title": "Vazia", "blocks": []},
            {"title": "Tabela", "blocks": [
                {"type": "heading", "text": "Resultados"},
                {"type": "table", "columns": ["a"], "rows": [[str(i)] for i in range(25)]},
                {"type": "image", "alt": ""},
            ]},
        ]
        preview = ow.report_preview(pages, max_table_rows=20)
        codes = [alert["code"] for alert in preview["alerts"]]
        self.assertIn("empty_page", codes)
        self.assertIn("table_cut", codes)
        self.assertIn("image_without_alt", codes)
        self.assertFalse(preview["ok"])
        clean = ow.report_preview([{"title": "Ok", "blocks": [{"type": "paragraph", "text": "linha"}]}])
        self.assertTrue(clean["ok"])

    def test_page_overflow_and_large_report_alerts(self):
        preview = ow.report_preview(
            [{"title": "Longa", "blocks": [{"type": "paragraph", "text": "x" * 150}]}],
            max_chars_per_page=100,
        )
        self.assertIn("page_overflow", [alert["code"] for alert in preview["alerts"]])
        self.assertFalse(preview["ok"])
        big = [
            {"title": f"P{index}", "blocks": [{"type": "paragraph", "text": "x" * 20_000}]}
            for index in range(101)
        ]
        huge = ow.report_preview(big, max_chars_per_page=100_000)
        self.assertIn("report_too_large", [alert["code"] for alert in huge["alerts"]])


class ReferenceTests(unittest.TestCase):
    def test_index_and_navigation(self):
        pages = [
            {"blocks": [
                {"type": "paragraph", "text": "Veja [ref:F-1] e [ref:F-2]."},
                {"type": "reference", "id": "F-1", "label": "Fato 1"},
            ]},
            {"blocks": [{"type": "paragraph", "text": "De novo [ref:F-1]."}]},
        ]
        index = ow.reference_index(pages)
        self.assertEqual(index["unresolved"], ["F-2"])
        self.assertEqual(index["total_occurrences"], 3)
        first = index["references"][0]
        self.assertEqual(first["label"], "Fato 1")
        self.assertEqual(len(first["occurrences"]), 2)
        self.assertEqual(first["occurrences"][0]["page"], 1)
        self.assertEqual(ow.adjacent_reference(index, "F-1"), "F-2")
        self.assertEqual(ow.adjacent_reference(index, "F-2", "previous"), "F-1")


class PresentationTests(unittest.TestCase):
    def test_only_allowed_fields_and_masked_values(self):
        slides = [{
            "title": "Amostra",
            "fields": {"id": "A-1", "api_key": "SEGREDO-APRESENTACAO", "internal": "nao mostrar"},
        }]
        rules = [{"field": "api_key", "mode": "all"}]
        spec = ow.presentation_spec(slides, allowed_fields=["id", "api_key"], mask_rules=rules, title="Demo")
        self.assertEqual(spec["slides"][0]["fields"]["id"], "A-1")
        self.assertNotIn("internal", spec["slides"][0]["fields"])
        self.assertEqual(spec["slides"][0]["fields"]["api_key"], ow.MASK_CHAR * len("SEGREDO-APRESENTACAO"))
        self.assertEqual(len(spec["masked_summary"]), 1)
        report = ow.presentation_safety_report(spec, [{"id": "N-1", "text": "SEGREDO-APRESENTACAO"}])
        self.assertTrue(report["safe"])
        self.assertEqual(report["checked_notes"], 1)

    def test_empty_allowlist(self):
        with self.assertRaises(ValidationError):
            ow.presentation_spec([], allowed_fields=[])


class WalkthroughTests(unittest.TestCase):
    def test_offline_dataset_and_progress(self):
        steps = ow.walkthrough_steps()
        self.assertEqual(len(steps), 6)
        hashes_step = next(item for item in steps if item["id"] == "hashes")
        self.assertEqual(hashes_step["checkpoint"], ow.DEMO_DATASET["artifacts"][0]["sha256"])
        self.assertEqual(hashlib.sha256(b"fictitious sample one").hexdigest(), hashes_step["checkpoint"])
        progress = ow.walkthrough_progress(["intro", "hashes"])
        self.assertEqual(progress["completed"], 2)
        self.assertEqual(progress["next"], "timeline")
        self.assertFalse(progress["done"])
        self.assertTrue(ow.walkthrough_progress([item["id"] for item in steps])["done"])
        with self.assertRaises(ValidationError):
            ow.walkthrough_progress(["inexistente"])


class LanguageTests(unittest.TestCase):
    def test_ui_and_content_are_independent(self):
        settings = ow.language_settings("pt-BR", "en")
        self.assertEqual(settings["ui_locale"], "pt-BR")
        self.assertEqual(settings["content_locale"], "en")
        self.assertFalse(settings["content_translated"])
        self.assertEqual(settings["labels"]["masked_fields"], "Campo(s) mascarado(s)")
        self.assertEqual(ow.ui_text("en", "private_note"), "Private note")
        wrapped = ow.with_content_language({"text": "conteúdo original"}, "en")
        self.assertEqual(wrapped["content"]["text"], "conteúdo original")
        self.assertFalse(wrapped["translated_by_tool"])
        with self.assertRaises(ValidationError):
            ow.language_settings("fr", "en")


class GlossaryAndHelpTests(unittest.TestCase):
    def test_glossary_entries_and_markdown(self):
        index = ow.field_glossary(["sha256", "pixel", "inexistente"])
        self.assertEqual(index["count"], 2)
        self.assertEqual(index["unknown"], ["inexistente"])
        markdown = ow.glossary_markdown(index)
        self.assertIn("| Campo | Termo | Definição | Referência |", markdown)
        self.assertIn("SHA-256", markdown)
        self.assertIn("docs/DATABASE_SCHEMA.md", markdown)

    def test_contextual_help_is_local(self):
        help_item = ow.contextual_help("image-diff")
        self.assertEqual(help_item["doc"], "docs/W3_23C.md")
        self.assertEqual(help_item["function"], "image_diff_spec")
        self.assertIsNone(help_item["url"])
        self.assertEqual(len(ow.help_for_screen("relatorio")), 2)
        with self.assertRaises(ValidationError):
            ow.contextual_help("inexistente")
        with self.assertRaises(ValidationError):
            ow.help_for_screen("inexistente")


class LayoutRestoreTests(unittest.TestCase):
    def test_snapshot_roundtrip_is_deterministic(self):
        state = {"active_view": "map", "rail_width": 300, "panel_width": 400, "density": "compact"}
        first = ow.layout_snapshot(state)
        second = ow.layout_snapshot(state)
        self.assertEqual(first, second)
        self.assertEqual(first["checksum"], hashlib.sha256(json.dumps(
            first["state"], ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")).hexdigest())
        restored = ow.restore_layout(json.dumps(first))
        self.assertTrue(restored["restored"])
        self.assertEqual(restored["state"], state)
        self.assertFalse(restored["fallback_used"])

    def test_corrupt_checksum_and_version_fall_back(self):
        snapshot = ow.layout_snapshot({"active_view": "graph"})
        snapshot["checksum"] = "0" * 64
        result = ow.restore_layout(snapshot)
        self.assertFalse(result["restored"])
        self.assertIn("checksum_mismatch", result["issues"])
        self.assertEqual(result["state"], ow.LAYOUT_DEFAULTS)
        stale = ow.layout_snapshot({}, version=1)
        self.assertIn("version_mismatch", ow.restore_layout(stale, current_version=2)["issues"])

    def test_corrupt_json_and_unknown_view(self):
        broken = ow.restore_layout("{not json")
        self.assertEqual(broken["issues"], ["invalid_json"])
        self.assertTrue(broken["fallback_used"])
        huge = ow.restore_layout("x" * (ow.MAX_SNAPSHOT_CHARS + 1))
        self.assertEqual(huge["issues"], ["snapshot_too_large"])
        raw_view = {"active_view": "inexistente"}
        checksum = hashlib.sha256(json.dumps(raw_view, ensure_ascii=False, sort_keys=True,
                                             separators=(",", ":")).encode("utf-8")).hexdigest()
        unknown = ow.restore_layout({"version": 1, "state": raw_view, "checksum": checksum})
        self.assertFalse(unknown["restored"])
        self.assertEqual(unknown["state"]["active_view"], "overview")

    def test_snapshot_sanitizes_values(self):
        snapshot = ow.layout_snapshot({"rail_width": 9999, "panel_width": -1, "density": "weird"})
        self.assertEqual(snapshot["state"]["rail_width"], 480)
        self.assertEqual(snapshot["state"]["panel_width"], 240)
        self.assertEqual(snapshot["state"]["density"], "comfortable")


class OfflineContractTests(unittest.TestCase):
    def test_specs_keep_offline_and_non_objective_markers(self):
        grid = ow.pixel_grid_spec(2, 2)
        diff = ow.image_diff_spec(2, 2, [(1, 2, 3)] * 4, [(1, 2, 3)] * 4)
        overlay = ow.map_overlay_spec(-1, -1, 1, 1)
        conversion = ow.convert_coordinates(
            {"latitude": 0, "longitude": 0}, "geographic", "utm",
        )
        timeline = ow.timeline_view([
            {"at": "2026-01-05T10:00:00Z", "label": "x"},
        ])
        presentation = ow.presentation_spec(
            [{"fields": {"id": "A-1"}}], allowed_fields=["id"],
        )
        settings = ow.language_settings("pt-BR", "en")
        help_item = ow.contextual_help("pixel-grid")
        for spec in (grid, diff):
            self.assertFalse(spec["facial_analysis"])
        for spec in (grid, diff, overlay, conversion, timeline,
                     presentation, settings, help_item):
            self.assertFalse(spec["network"])
        self.assertFalse(overlay["geocoding"])
        self.assertFalse(conversion["geocoding"])
        self.assertIsNone(help_item["url"])


class TraceabilityTests(unittest.TestCase):
    def test_ideas_are_unique_and_cover_the_batch(self):
        self.assertEqual(len(ow.IDEAS), 15)
        self.assertEqual(len(set(ow.IDEAS)), 15)
        self.assertIn("G-1135", ow.IDEAS)
        self.assertIn("G-1150", ow.IDEAS)
        self.assertNotIn("G-1149", ow.IDEAS)

    def test_public_api_survives_module_unification(self):
        public = (
            "COORDINATE_SYSTEMS", "CaseFact", "DEMO_DATASET", "GLOSSARY",
            "HELP_TOPICS", "IDEAS", "LAYOUT_DEFAULTS", "LAYOUT_DENSITIES",
            "LAYOUT_VERSION", "LAYOUT_VIEWS", "MASK_CHAR", "MAX_DIFF_CELLS",
            "MAX_DIFF_PIXELS", "MAX_GRID_CELLS", "MAX_GRID_TICKS",
            "MAX_MAP_LINES", "MAX_MASK_PATTERN", "MAX_MASK_RULES",
            "MAX_REPORT_CHARS", "MAX_REPORT_PAGES", "MAX_SNAPSHOT_CHARS",
            "MAX_TIMELINE_EVENTS", "MODULE", "PrivateNote", "SCREEN_HELP",
            "UI_LOCALES", "adjacent_reference", "apply_field_masks",
            "contextual_help", "convert_coordinates", "field_glossary",
            "glossary_markdown", "grid_readout", "help_for_screen",
            "image_diff_spec", "language_settings", "layout_snapshot",
            "map_overlay_spec", "note_boundary", "pixel_grid_spec",
            "presentation_safety_report", "presentation_spec",
            "reference_index", "render_diff_svg", "render_map_overlay_svg",
            "render_pixel_grid_svg", "report_preview", "restore_layout",
            "shareable_case_payload", "timeline_view", "timeline_window",
            "ui_text", "walkthrough_progress", "walkthrough_steps",
            "with_content_language",
        )
        for name in public:
            self.assertIn(name, ow.__all__)
            self.assertTrue(hasattr(ow, name))
        namespace: dict[str, object] = {}
        exec("from garbage_intel.operator_workbench import *", namespace)
        for name in public:
            self.assertIn(name, namespace)


if __name__ == "__main__":
    unittest.main()
