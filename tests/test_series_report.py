"""Tests for the series report selector and its offline renderers.

The sibling series work packages are owned by other agents and are not
necessarily on disk yet.  These tests inject contract-shaped stand-ins so the
selector/render logic can be verified independently; no real module is
modified and no data leaves the process.
"""

import copy
import inspect
import json
import unittest
from unittest.mock import patch

from garbage_intel import series_report as sr
from garbage_intel.series_report import SeriesLimitError, ValidationError


def _events():
    return [
        {"ts": "2026-01-01T00:00:00Z", "value": 1, "source": "fixture"},
        {"ts": "2026-01-01T00:01:00Z", "value": 2, "source": "fixture"},
    ]


def _fake_id(events):
    blob = json.dumps(events, sort_keys=True, separators=(",", ":"), default=str)
    import hashlib
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _fake_coerce(events):
    if isinstance(events, dict):
        events = events.get("events", [])
    return [dict(item) for item in events if isinstance(item, dict)]


def _fake_inventory(events):
    return {
        "series": [{
            "series_id": _fake_id(events),
            "events": events,
            "provenance": "fixture",
            "author": "Alice Example",  # must be dropped by the report
        }],
        "totals": {"series": 1, "events": len(events)},
        "issues": [],
        "notes": ["inventory completed"],
        "valid": True,
    }


def _fake_validate(events):
    return {
        "valid": True,
        "issues": [{
            "code": "UNKNOWN_FIELD",
            "subject": "record-1",
            "detail": "line1\n<script>alert(1)</script>",
        }],
        "reason_codes": ["UNKNOWN_FIELD"],
        "totals": {"records": len(events)},
        "notes": ["=SUM(A1:A2)", "validation completed"],
    }


def _fake_classify(events):
    return {
        "class": "flat",
        "reason_codes": ["FLAT_RANGE"],
        "evidence_counts": {"samples": len(events)},
        "totals": {"samples": len(events)},
        "notes": ["rule-based lead for review"],
    }


def _fake_explain(events):
    return {
        "statements": [
            {"text": "a|b<script>x</script>", "provenance": {"source": "fixture", "field": "value"}},
            {"text": "two events supplied", "provenance": {"source": "fixture", "field": "count"}},
        ],
        "reasons": ["EVIDENCE_PRESENT"],
        "evidence_refs": ["ref|1"],
        "totals": {"statements": 2},
        "notes": [],
    }


def _fake_digest(events):
    return "a" * 64


def _fake_verify(events, digest):
    return {
        "valid": True,
        "issues": [],
        "notes": [],
        "first_mismatch_index": None,
        "totals": {"records": len(events)},
    }


_STUBS = {
    "coerce_events": _fake_coerce,
    "series_id": _fake_id,
    "inventory_series": _fake_inventory,
    "validate_series": _fake_validate,
    "classify_series": _fake_classify,
    "explain_series": _fake_explain,
    "series_digest": _fake_digest,
    "verify_series_seal": _fake_verify,
}


class SeriesReportTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.multiple(sr, **_STUBS)
        patcher.start()
        self.addCleanup(patcher.stop)

    # -- section selection -------------------------------------------------

    def test_default_has_all_six_sections_and_method_statement(self):
        report = sr.series_report_sections(_events())
        self.assertEqual(report["order"], list(sr.SECTIONS))
        self.assertEqual(len(sr.SECTIONS), 6)
        self.assertEqual(report["section_count"], 6)
        self.assertEqual(set(report["sections"]), set(sr.SECTIONS))
        self.assertTrue(report["method_statement"])
        self.assertEqual(
            report["sections"]["methodology"]["statement"],
            report["method_statement"],
        )

    def test_known_subset_selected_in_canonical_order(self):
        report = sr.series_report_sections(
            _events(), "integrity,inventory,validation"
        )
        self.assertEqual(report["order"], ["inventory", "validation", "integrity"])
        self.assertEqual(set(report["sections"]), set(report["order"]))
        self.assertEqual(report["section_count"], 3)
        self.assertTrue(report["method_statement"])

    def test_parse_sections_accepts_all_forms(self):
        self.assertEqual(sr.parse_sections(None), sr.SECTIONS)
        self.assertEqual(sr.parse_sections(""), sr.SECTIONS)
        self.assertEqual(sr.parse_sections("all"), sr.SECTIONS)
        self.assertEqual(
            sr.parse_sections(["classification", "inventory"]),
            ("inventory", "classification"),
        )

    def test_parse_sections_accepts_any_bounded_iterable(self):
        selected = (name for name in ("integrity", "inventory"))
        report = sr.series_report_sections(_events(), selected)
        self.assertEqual(report["order"], ["inventory", "integrity"])
        with self.assertRaises(ValidationError):
            sr.parse_sections({"inventory": True})

    def test_unbounded_section_iterable_is_rejected_not_hung(self):
        def endless():
            yield "inventory"
            while True:
                yield "unknown"

        with self.assertRaises(ValidationError):
            sr.parse_sections(endless())

    def test_unknown_section_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            sr.series_report_sections(_events(), "inventory,people")
        with self.assertRaises(ValidationError):
            sr.parse_sections("summary")

    def test_duplicate_sections_are_deduplicated(self):
        report = sr.series_report_sections(_events(), "inventory,inventory")
        self.assertEqual(report["order"], ["inventory"])

    def test_method_statement_describes_processed_records(self):
        report = sr.series_report_sections(_events())
        statement = report["method_statement"]
        self.assertIn("1 series were inventoried", statement)
        self.assertIn("1 validation issues were recorded", statement)
        self.assertIn("classification lead was flat for review", statement)
        self.assertIn("2 explanations", statement)
        self.assertIn("reported as valid", statement)
        self.assertIn("no network access", statement.lower())
        self.assertIn("no causal relationship", statement.lower())

    def test_method_statement_tracks_different_data(self):
        def classified(events):
            return {"class": "spiky", "reason_codes": ["SPIKE_ABOVE_THRESHOLD"]}

        def invalid(events):
            return {"issues": [{"code": "A"}, {"code": "B"}]}

        with patch.object(sr, "classify_series", classified):
            first = sr.series_report_sections(_events())["method_statement"]
        with patch.object(sr, "validate_series", invalid):
            second = sr.series_report_sections(_events())["method_statement"]
        self.assertNotEqual(first, second)
        self.assertIn("lead was spiky", first)
        self.assertIn("2 validation issues", second)

    def test_report_is_deterministic(self):
        first = sr.series_report_sections(_events())
        second = sr.series_report_sections(_events())
        self.assertEqual(first, second)
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )

    def test_input_is_not_mutated(self):
        events = _events()
        before = copy.deepcopy(events)
        sr.series_report_sections(events)
        sr.render_series_report(events, format="markdown")
        self.assertEqual(events, before)

    def test_record_content_is_escaped_and_people_fields_dropped(self):
        report = sr.series_report_sections(_events())
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("Alice Example", blob)
        self.assertNotIn("<script>", blob)
        self.assertIn("&lt;script&gt;", blob)
        self.assertNotIn("\x00", blob)
        self.assertIn("a|b", blob)  # safe in structured JSON

    def test_people_field_variants_are_dropped(self):
        def inventory(events):
            return {
                "series": [{
                    "series_id": "s1",
                    " author ": "SPACED_AUTHOR",
                    "Author Name": "COMPOUND_AUTHOR",
                    " EMAIL ": "SPACED_EMAIL",
                    "token": "SECRET_TOKEN",
                    "user\u200bname": "ZERO_WIDTH_USER",
                    "value": events[0]["value"],
                }],
                "totals": {}, "issues": [], "notes": [], "valid": True,
            }

        with patch.object(sr, "inventory_series", inventory):
            report = sr.series_report_sections(_events(), "inventory")
        blob = json.dumps(report, ensure_ascii=False)
        for value in ("SPACED_AUTHOR", "COMPOUND_AUTHOR", "SPACED_EMAIL",
                      "SECRET_TOKEN", "ZERO_WIDTH_USER"):
            self.assertNotIn(value, blob)
        self.assertIn("value", blob)

    def test_opaque_object_values_are_deterministic(self):
        class Opaque:
            def __init__(self, value):
                self.value = value

        def inventory(events):
            return {
                "series": [{
                    "series_id": "s1",
                    "opaque": Opaque(1),
                    "tags": {Opaque(1), Opaque(2)},
                }],
                "totals": {}, "issues": [], "notes": [], "valid": True,
            }

        with patch.object(sr, "inventory_series", inventory):
            first = sr.series_report_sections(_events(), "inventory")
            second = sr.series_report_sections(_events(), "inventory")
        self.assertEqual(first, second)
        blob = json.dumps(first, ensure_ascii=False)
        self.assertNotIn("0x", blob)  # default repr leaks a memory address
        self.assertIn("&lt;Opaque&gt;", blob)  # escaped stable type token

    def test_section_payloads_carry_reason_codes_and_totals(self):
        report = sr.series_report_sections(_events())
        inventory = report["sections"]["inventory"]
        self.assertEqual(inventory["reason_codes"], ["INVENTORY_READ"])
        self.assertEqual(inventory["totals"]["events"], 2)
        self.assertEqual(len(inventory["items"]), 1)
        self.assertEqual(report["sections"]["integrity"]["reason_codes"], ["INTEGRITY_RESULT"])
        self.assertEqual(report["sections"]["classification"]["label"], "flat")
        self.assertEqual(len(report["sections"]["explanation"]["statements"]), 2)
        self.assertEqual(report["sections"]["validation"]["valid"], True)

    def test_output_is_bounded_and_reported(self):
        report = sr.series_report_sections(_events(), max_items=1)
        self.assertEqual(len(report["sections"]["inventory"]["items"]), 1)
        self.assertTrue(report["sections"]["inventory"]["truncated"])
        self.assertTrue(report["truncated"])
        self.assertIn("OUTPUT_BOUNDED", report["reason_codes"])
        with self.assertRaises(ValueError):
            sr.series_report_sections(_events(), max_items=0)

    def test_integrity_verdict_and_non_signature_note(self):
        integrity = sr.series_report_sections(_events())["sections"]["integrity"]
        self.assertEqual(integrity["digest"], "a" * 64)
        self.assertEqual(integrity["valid"], True)
        self.assertIsNone(integrity["first_mismatch_index"])
        self.assertTrue(any("not a digital signature" in n for n in integrity["notes"]))

    def test_single_argument_seal_verifier_is_supported(self):
        def verifier(events):
            return {"valid": False, "first_mismatch_index": 1, "notes": []}

        with patch.object(sr, "verify_series_seal", verifier):
            integrity = sr.series_report_sections(_events())["sections"]["integrity"]
        self.assertEqual(integrity["valid"], False)
        self.assertEqual(integrity["first_mismatch_index"], 1)

    def test_limit_error_is_recorded_as_an_issue(self):
        def limited(events):
            raise SeriesLimitError("events", 3, 1, "too many events")

        with patch.object(sr, "inventory_series", limited):
            report = sr.series_report_sections(_events(), "inventory")
        issues = report["sections"]["inventory"]["issues"]
        self.assertEqual(issues[0]["code"], "SERIES_LIMIT")
        self.assertTrue(report["sections"]["inventory"]["truncated"])

    def test_missing_dependency_names_the_callable(self):
        with patch.object(sr, "explain_series", None):
            with self.assertRaisesRegex(RuntimeError, "explain_series"):
                sr.series_report_sections(_events(), "explanation")

    # -- rendering ---------------------------------------------------------

    def test_all_formats_render_deterministic_strings(self):
        for fmt in sr.FORMATS:
            with self.subTest(fmt=fmt):
                first = sr.render_series_report(_events(), format=fmt)
                second = sr.render_series_report(_events(), format=fmt)
                self.assertIsInstance(first, str)
                self.assertTrue(first)
                self.assertEqual(first, second)

    def test_unknown_format_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            sr.render_series_report(_events(), format="pdf")
        with self.assertRaises(ValidationError):
            sr.parse_format("xml")

    def test_json_output_is_sorted_and_escaped(self):
        content = sr.render_series_report(_events(), format="json")
        parsed = json.loads(content)
        self.assertEqual(parsed["series_id"], _fake_id(_events()))
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)
        self.assertLess(content.index('"format"'), content.index('"method_statement"'))

    def test_csv_is_formula_safe(self):
        content = sr.render_series_report(_events(), format="csv")
        self.assertIn("'=SUM(A1:A2)", content)
        self.assertNotIn("<script>", content)
        self.assertIn("section,key,value", content)

    def test_csv_formula_guard_covers_leading_whitespace(self):
        def validation(events):
            return {
                "valid": True,
                "issues": [],
                "notes": ['  =HYPERLINK("http://evil")', "\t@SUM(A1,A2)", "  +2+2"],
                "totals": {},
            }

        with patch.object(sr, "validate_series", validation):
            content = sr.render_series_report(
                _events(), sections="validation", format="csv"
            )
        self.assertIn("'  =HYPERLINK", content)
        self.assertIn("'\t@SUM", content)
        self.assertIn("'  +2+2", content)

    def test_markdown_escapes_pipe_and_record_content(self):
        content = sr.render_series_report(_events(), format="markdown")
        self.assertIn("# Series report", content)
        self.assertIn("a&#124;b", content)
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)

    def test_record_values_cannot_inject_markdown_lines(self):
        def classified(events):
            return {
                "class": "flat\n## FAKE SECTION\n[click](http://evil)",
                "reason_codes": [], "totals": {},
            }

        with patch.object(sr, "classify_series", classified):
            report = sr.series_report_sections(_events(), "classification")
            content = sr.render_series_report(format="markdown", report=report)
        lines = content.splitlines()
        self.assertFalse(any(line.startswith("## FAKE SECTION") for line in lines))
        self.assertFalse(any(line.startswith("[click]") for line in lines))
        self.assertIn("flat ## FAKE SECTION", content)
        self.assertNotIn("\n", report["method_statement"])

    def test_render_prefers_upstream_export_serializer(self):
        def exporter(payload):
            return "from-upstream"

        with patch.object(sr, "export_series_json", exporter):
            self.assertEqual(
                sr.render_series_report(_events(), format="json"), "from-upstream"
            )

    def test_render_accepts_precomputed_report(self):
        report = sr.series_report_sections(_events(), "inventory")
        self.assertEqual(
            sr.render_series_report(format="json", report=report),
            sr.render_series_report(_events(), sections="inventory", format="json"),
        )

    def test_manifest_is_bounded_and_deterministic(self):
        report = sr.series_report_sections(_events(), "inventory")
        manifest = sr.report_manifest(report, format="markdown")
        self.assertEqual(manifest["render_format"], "markdown")
        self.assertEqual(manifest["order"], ["inventory"])
        self.assertEqual(manifest["format_version"], sr.FORMAT_VERSION)
        self.assertEqual(manifest["bounds"]["max_items"], sr.MAX_ITEMS)
        self.assertEqual(manifest, sr.report_manifest(report, format="markdown"))

    def test_module_makes_no_network_or_filesystem_calls(self):
        source = inspect.getsource(sr)
        for forbidden in (
            "socket", "urllib", "requests", "subprocess", "http.client",
            "os.system", "open(", "threading",
        ):
            self.assertNotIn(forbidden, source, forbidden)

    def test_csv_quotes_commas_and_newlines(self):
        report = sr.series_report_sections(_events(), "validation")
        content = sr.render_series_report(format="csv", report=report)
        self.assertIn('"', content)  # csv quoting is applied
        self.assertNotIn("\n<script>", content)

    def test_list_section_selection_equals_comma_selection(self):
        self.assertEqual(
            sr.series_report_sections(_events(), ["integrity", "inventory"]),
            sr.series_report_sections(_events(), "integrity,inventory"),
        )

    def test_empty_events_render_all_sections(self):
        report = sr.series_report_sections([])
        self.assertEqual(report["order"], list(sr.SECTIONS))
        self.assertIn("series were inventoried", report["method_statement"])


class RealIntegrationTests(unittest.TestCase):
    """Exercise the selector with the real work packages when they exist."""

    def test_real_packages_if_available(self):
        try:
            from garbage_intel import series_catalog, series_common, series_explain
            from garbage_intel import series_integrity, series_validation
        except ImportError:
            self.skipTest("series work packages not integrated yet")
        events = _events()
        before = copy.deepcopy(events)
        report = sr.series_report_sections(events)
        self.assertEqual(events, before)
        self.assertEqual(report["order"], list(sr.SECTIONS))
        self.assertEqual(len(report["series_id"]), 64)
        self.assertTrue(report["method_statement"])
        # Every section that ran carries a stable shape.
        self.assertIn("items", report["sections"]["inventory"])
        self.assertIn("issues", report["sections"]["validation"])
        self.assertIn("label", report["sections"]["classification"])
        self.assertIn("statements", report["sections"]["explanation"])
        self.assertIn("digest", report["sections"]["integrity"])
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("Alice Example", blob)
        self.assertNotIn("<script>", blob)


if __name__ == "__main__":
    unittest.main()
