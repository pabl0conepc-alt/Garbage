"""Tests for the CTI-bundle reporting verbs: explain, export, report, track.

The sibling CTI work packages are owned by other work packages and may not be
on disk yet. These tests inject contract-shaped stand-ins for the upstream
hooks so the composition logic can be verified independently; no real module is
modified and no data leaves the process. One integration test class uses the
real hooks when they are available.
"""

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import cti_bundle_reporting as cbr
from garbage_intel.cti_bundle_reporting import ValidationError


def sample_bundle():
    return {
        "objects": [
            {
                "id": "indicator--1",
                "type": "indicator",
                "value": "example.test",
                "provenance": {"source": "fixture", "field": "indicator"},
            },
            {
                "id": "ipv4-addr--2",
                "type": "ipv4-addr",
                "value": "192.0.2.10",
            },
        ],
        "relationships": [
            {
                "relationship_type": "based-on",
                "source_ref": "indicator--1",
                "target_ref": "ipv4-addr--2",
            }
        ],
        "issues": [
            {"code": "MALFORMED_INPUT", "subject": "bad-record", "detail": "skipped"}
        ],
        "totals": {"objects": 2, "relationships": 1},
        "notes": ["fixture note"],
        "valid": True,
        "digest": "a" * 64,
    }


# Contract-shaped stand-ins for the upstream work packages.
def _fake_inventory(records):
    return {
        "items": [{
            "object": cbr.stable_id(records[0]) if records else "empty",
            "type": "indicator",
            "author": "Alice Example",  # must be dropped by the report
        }],
        "totals": {"objects": len(records)},
        "issues": [],
        "notes": ["inventory completed"],
        "valid": True,
    }


def _fake_classify(records):
    return {
        "class": "indicator-set",
        "reason_codes": ["PATTERN_MATCH"],
        "evidence_counts": {"objects": len(records)},
        "totals": {"objects": len(records)},
    }


def _fake_index(records):
    return {"index": {"first": cbr.stable_id(records[0]) if records else ""}}


def _fake_validate(records):
    return {
        "valid": False,
        "issues": [{
            "code": "UNKNOWN_FIELD",
            "subject": "record-1",
            "detail": "line1\n<script>alert(1)</script>",
        }],
        "reason_codes": ["UNKNOWN_FIELD"],
        "totals": {"records": len(records)},
    }


def _fake_verify(records, digest=None):
    return {"valid": True, "first_mismatch_index": None, "notes": ["digest matched"]}


def _fake_correlate(records):
    return {
        "links": [{
            "relationship_type": "based-on",
            "source_ref": "indicator--1",
            "target_ref": "ipv4-addr--2",
            "analyst": "Bob Example",  # must be dropped
        }]
    }


def _fake_compare(before, after):
    return {"changes": [{"kind": "changed", "subject": "upstream-1"}]}


def _fake_detect(before, after):
    return {"changes": [{"kind": "recorded", "subject": "upstream-2"}]}


_UPSTREAM_STUBS = {
    "inventory_cti": _fake_inventory,
    "classify_cti": _fake_classify,
    "index_cti": _fake_index,
    "validate_cti": _fake_validate,
    "verify_cti_integrity": _fake_verify,
    "correlate_cti_records": _fake_correlate,
    "compare_cti_bundles": _fake_compare,
    "detect_cti_changes": _fake_detect,
}


class ExplanationTests(unittest.TestCase):
    def test_statements_carry_reason_codes_and_provenance(self):
        result = cbr.explain_cti(sample_bundle())
        self.assertEqual(result["format"], "cti-explanation")
        self.assertGreater(result["statement_count"], 0)
        self.assertEqual(result["statement_count"], len(result["statements"]))
        for statement in result["statements"]:
            self.assertTrue(statement["reason_codes"], statement)
            self.assertTrue(all(code in cbr.REASON_CODES for code in statement["reason_codes"]))
            provenance = statement["provenance"]
            self.assertIn("artifact", provenance)
            self.assertIn("field", provenance)
            self.assertEqual(len(provenance["stable_id"]), 64)
        self.assertIn("NO_CAUSAL_INFERENCE", result["reason_codes"])
        self.assertIn("NO_PEOPLE_CORRELATION", result["reason_codes"])

    def test_no_causal_language(self):
        result = cbr.explain_cti(sample_bundle())
        blob = json.dumps(result, ensure_ascii=False).lower()
        for word in cbr._CAUSAL_WORDS:
            self.assertNotIn(word, blob, word)

    def test_caller_causal_text_is_neutralised(self):
        bundle = {"objects": [{"id": "x", "type": "caused by attacker", "value": "v"}]}
        result = cbr.explain_cti(bundle)
        texts = " ".join(item["text"] for item in result["statements"])
        self.assertNotIn("caused", texts.lower())
        self.assertIn("declared alongside", texts)

    def test_causal_language_in_values_and_provenance_is_neutralised(self):
        bundle = {
            "objects": [{
                "id": "x", "type": "indicator",
                "provenance": {"source": "caused by attacker", "field": "because of x"},
            }],
            "totals": {"caused by foo": 3},
        }
        blob = json.dumps(cbr.explain_cti(bundle), ensure_ascii=False).lower()
        for word in cbr._CAUSAL_WORDS:
            self.assertNotIn(word, blob, word)
        self.assertIn("declared alongside", blob)

    def test_no_people_or_raw_identifier_in_output(self):
        bundle = sample_bundle()
        bundle["objects"][0]["author"] = "Alice Example"
        bundle["objects"][0]["committer_email"] = "alice@example.test"
        blob = json.dumps(cbr.explain_cti(bundle), ensure_ascii=False)
        self.assertNotIn("Alice", blob)
        self.assertNotIn("alice@example.test", blob)
        self.assertNotIn("indicator--1", blob)  # stable id used instead

    def test_malformed_entries_become_issues_with_reason_codes(self):
        bundle = sample_bundle()
        bundle["objects"].append(42)
        bundle["issues"].append("not a mapping")
        result = cbr.explain_cti(bundle)
        self.assertTrue(result["issues"])
        self.assertTrue(all("reason_code" in item for item in result["issues"]))
        self.assertTrue(all(item["reason_code"] in cbr.REASON_CODES for item in result["issues"]))

    def test_input_is_not_mutated(self):
        bundle = sample_bundle()
        before = copy.deepcopy(bundle)
        cbr.explain_cti(bundle)
        cbr.explain_cti(bundle, max_statements=3)
        self.assertEqual(bundle, before)

    def test_deterministic(self):
        self.assertEqual(cbr.explain_cti(sample_bundle()), cbr.explain_cti(sample_bundle()))

    def test_statement_limit_is_bounded(self):
        result = cbr.explain_cti(sample_bundle(), max_statements=2)
        self.assertEqual(result["statement_count"], 2)
        self.assertTrue(any(item["reason_code"] == "OUTPUT_BOUNDED" for item in result["issues"]))

    def test_validation_result_statement(self):
        self.assertIn("VALIDATION_PASSED", cbr.explain_cti({"valid": True})["reason_codes"])
        self.assertIn("VALIDATION_FAILED", cbr.explain_cti({"valid": False})["reason_codes"])

    def test_upstream_leads_are_reported_with_reason_codes(self):
        patcher = patch.multiple(cbr, **{
            "classify_cti": _fake_classify,
            "validate_cti": _fake_validate,
            "verify_cti_integrity": _fake_verify,
        })
        patcher.start()
        self.addCleanup(patcher.stop)
        result = cbr.explain_cti(sample_bundle())
        codes = result["reason_codes"]
        self.assertIn("CLASSIFICATION_RECORDED", codes)
        self.assertIn("VALIDATION_FAILED", codes)
        self.assertIn("INTEGRITY_VERIFIED", codes)
        self.assertIn("UPSTREAM_RESULT", codes)


class ExportTests(unittest.TestCase):
    def records(self):
        return [
            {"id": "z", "label": "alpha", "value": "=SUM(A1:A2)", "payload": "<b>x</b>",
             "tags": ["zulu", "alpha"]},
            {"id": "a", "label": "beta", "value": "-5", "payload": "a|b"},
        ]

    def test_all_formats_supported(self):
        for fmt in cbr.FORMATS:
            with self.subTest(fmt=fmt):
                result = cbr.export_cti(self.records(), format=fmt)
                self.assertEqual(result["format"], fmt)
                self.assertIsInstance(result["content"], str)
                self.assertTrue(result["content"])
                self.assertEqual(result["row_count"], 2)

    def test_format_aliases(self):
        self.assertEqual(cbr.validate_format("md"), "markdown")
        self.assertEqual(cbr.validate_format("JSONL"), "jsonl")
        self.assertEqual(cbr.validate_format("json-lines"), "jsonl")

    def test_json_is_sorted_and_deterministic(self):
        first = cbr.export_cti(self.records(), format="json")["content"]
        second = cbr.export_cti(self.records(), format="json")["content"]
        self.assertEqual(first, second)
        parsed = json.loads(first)
        self.assertEqual(parsed["columns"], ["id", "label", "payload", "tags", "value"])
        self.assertEqual(parsed["format"], "cti-export")

    def test_json_lines_one_object_per_row(self):
        content = cbr.export_cti(self.records(), format="jsonl")["content"]
        lines = [line for line in content.splitlines() if line]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertEqual(set(json.loads(line)),
                             {"id", "label", "payload", "tags", "value"})

    def test_csv_is_formula_safe(self):
        content = cbr.export_cti(self.records(), format="csv")["content"]
        self.assertIn("'=SUM(A1:A2)", content)
        self.assertIn("'-5", content)
        self.assertIn("id,label,payload,tags,value", content)

    def test_markdown_escapes_values(self):
        content = cbr.export_cti(self.records(), format="markdown")["content"]
        self.assertIn("a\\|b", content)
        self.assertIn("\\<b\\>x\\</b\\>", content)
        self.assertIn("| --- | --- | --- | --- | --- |", content)

    def test_stix_bundle_is_deterministic_and_escaped(self):
        records = [
            {"id": "i1", "type": "indicator", "value": "o'brien\\x"},
            {"id": "i2", "type": "domain-name", "value": "example.test"},
        ]
        first = cbr.export_cti(records, format="stix")["content"]
        second = cbr.export_cti(list(reversed(records)), format="stix")["content"]
        self.assertEqual(first, second)
        bundle = json.loads(first)
        self.assertEqual(bundle["type"], "bundle")
        self.assertEqual(bundle["spec_version"], "2.1")
        self.assertTrue(bundle["id"].startswith("bundle--"))
        objects = bundle["objects"]
        self.assertEqual(len(objects), 2)
        self.assertEqual([obj["id"] for obj in objects],
                         sorted(obj["id"] for obj in objects))
        indicator = next(obj for obj in objects if obj["type"] == "indicator")
        self.assertIn("o\\'brien\\\\x", indicator["pattern"])

    def test_people_fields_omitted_in_every_format(self):
        records = [{"id": "x", "author": "Bob", "committer_name": "Carol",
                    "username": "bobby", "email": "b@example.test", "type": "indicator"}]
        for fmt in cbr.FORMATS:
            with self.subTest(fmt=fmt):
                content = cbr.export_cti(records, format=fmt)["content"]
                for secret in ("Bob", "Carol", "bobby", "b@example.test"):
                    self.assertNotIn(secret, content)

    def test_deterministic_row_ordering(self):
        records = [{"id": "z"}, {"id": "a"}, {"id": "m"}]
        first = cbr.export_cti(records, format="jsonl")["content"]
        second = cbr.export_cti(list(reversed(records)), format="jsonl")["content"]
        self.assertEqual(first, second)

    def test_unknown_format_rejected(self):
        with self.assertRaises(ValidationError):
            cbr.export_cti([], format="xml")

    def test_row_and_column_limits(self):
        records = [{"c%d" % i: i for i in range(10)} for _ in range(20)]
        result = cbr.export_cti(records, format="jsonl", max_rows=3, max_columns=4)
        self.assertEqual(result["row_count"], 3)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["columns"]), 4)
        self.assertIn("OUTPUT_BOUNDED", result["reason_codes"])

    def test_column_truncation_is_flagged(self):
        result = cbr.export_cti(
            [{"c%d" % i: i for i in range(10)}],
            format="json", max_rows=5, max_columns=3,
        )
        self.assertEqual(len(result["columns"]), 3)
        self.assertEqual(result["row_count"], 1)
        self.assertTrue(result["truncated"])
        self.assertIn("OUTPUT_BOUNDED", result["reason_codes"])

    def test_csv_formula_guard_covers_unicode_whitespace(self):
        for lead in ("\u00a0=SUM(1)", "\u2028=SUM(1)", "\t=SUM(1)", " =SUM(1)"):
            with self.subTest(lead=lead):
                content = cbr.export_cti([{"v": lead}], format="csv")["content"]
                self.assertIn("'" + lead, content)

    def test_control_characters_removed(self):
        content = cbr.export_cti([{"v": "a\x00b\x07c"}], format="json")["content"]
        self.assertNotIn("\x00", content)
        self.assertNotIn("\x07", content)

    def test_input_is_not_mutated(self):
        records = self.records()
        before = copy.deepcopy(records)
        cbr.export_cti(records, format="json")
        self.assertEqual(records, before)


class ReportTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.multiple(cbr, **_UPSTREAM_STUBS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_sections_are_validated_and_ordered(self):
        report = cbr.cti_report_sections(
            sample_bundle(), "limitations,summary,inventory"
        )
        self.assertEqual(report["order"], ["summary", "inventory", "limitations"])
        self.assertEqual(set(report["sections"]), set(report["order"]))
        self.assertEqual(report["section_count"], 3)

    def test_unknown_section_rejected(self):
        with self.assertRaises(ValidationError):
            cbr.cti_report_sections(sample_bundle(), "summary,people")
        with self.assertRaises(ValidationError):
            cbr.parse_sections("nope")

    def test_all_sections_present_by_default(self):
        report = cbr.cti_report_sections(sample_bundle())
        self.assertEqual(report["order"], list(cbr.SECTIONS))
        self.assertEqual(report["section_count"], len(cbr.SECTIONS))

    def test_parse_sections_accepts_iterables_and_all_forms(self):
        self.assertEqual(cbr.parse_sections(None), cbr.SECTIONS)
        self.assertEqual(cbr.parse_sections("all"), cbr.SECTIONS)
        self.assertEqual(
            cbr.parse_sections(["integrity", "summary"]),
            ("summary", "integrity"),
        )
        report = cbr.cti_report_sections(
            sample_bundle(), (name for name in ("integrity", "summary"))
        )
        self.assertEqual(report["order"], ["summary", "integrity"])

    def test_unbounded_section_iterable_is_rejected(self):
        def endless():
            yield "summary"
            while True:
                yield "unknown"

        with self.assertRaises(ValidationError):
            cbr.parse_sections(endless())

    def test_method_statement_is_generated_from_supplied_data(self):
        report = cbr.cti_report_sections(sample_bundle())
        method = report["method_statement"]
        self.assertIn("2 CTI records", method)
        self.assertIn("1 relationships", method)
        self.assertIn("1 issues", method)
        self.assertIn("validation was reported as valid", method)
        self.assertIn("no causal relationship", method.lower())
        self.assertEqual(report["sections"]["methodology"]["statement"], method)

    def test_method_statement_tracks_different_data(self):
        report = cbr.cti_report_sections({"objects": [{"id": "x"}], "valid": False})
        method = report["method_statement"]
        self.assertIn("1 CTI records", method)
        self.assertIn("0 relationships", method)
        self.assertIn("validation was reported as not valid", method)

    def test_upstream_sections_are_composed(self):
        report = cbr.cti_report_sections(sample_bundle())
        sections = report["sections"]
        self.assertEqual(sections["classification"]["label"], "indicator-set")
        self.assertEqual(sections["validation"]["valid"], False)
        self.assertEqual(sections["validation"]["issues"][0]["reason_code"], "UNKNOWN_FIELD")
        self.assertEqual(sections["inventory"]["items"][0]["type"], "indicator")
        self.assertEqual(sections["index"]["items"], {"first": cbr.stable_id(sample_bundle()["objects"][0])})
        self.assertTrue(any("not a digital signature" in note
                            for note in sections["integrity"]["notes"]))
        self.assertEqual(sections["correlation"]["items"][0]["reason_code"],
                         "RELATIONSHIP_PRESENT")
        self.assertTrue(sections["explanation"]["statements"])

    def test_report_is_bounded_and_people_free(self):
        bundle = sample_bundle()
        bundle["objects"][0]["author"] = "Alice"

        def three_items(records):
            return {"items": [{"object": "x%d" % i, "type": "indicator"} for i in range(3)]}

        with patch.object(cbr, "inventory_cti", three_items):
            report = cbr.cti_report_sections(bundle, max_items=1)
        self.assertTrue(report["sections"]["inventory"]["truncated"])
        self.assertTrue(report["truncated"])
        self.assertIn("OUTPUT_BOUNDED", report["reason_codes"])
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("Alice", blob)
        self.assertNotIn("Alice Example", blob)
        self.assertNotIn("<script>", blob)

    def test_unselected_section_truncation_does_not_leak(self):
        def many_items(records):
            return {"items": [{"object": "x%d" % i} for i in range(10)]}

        with patch.object(cbr, "inventory_cti", many_items):
            report = cbr.cti_report_sections(sample_bundle(), "summary", max_items=2)
        self.assertEqual(report["order"], ["summary"])
        self.assertFalse(report["truncated"])
        self.assertNotIn("OUTPUT_BOUNDED", report["reason_codes"])

    def test_index_truncation_is_flagged(self):
        def many_index(records):
            return {"index": [{"k": i} for i in range(10)]}

        with patch.object(cbr, "index_cti", many_index):
            report = cbr.cti_report_sections({}, "index", max_items=3)
        self.assertEqual(len(report["sections"]["index"]["items"]), 3)
        self.assertTrue(report["sections"]["index"]["truncated"])
        self.assertTrue(report["truncated"])
        self.assertIn("OUTPUT_BOUNDED", report["reason_codes"])

    def test_causal_hook_text_is_neutralised(self):
        def validate(records):
            return {"valid": False, "issues": [{
                "code": "X", "subject": "s", "detail": "because of a mistake",
            }]}

        def verify(records, digest=None):
            return {"valid": True, "notes": ["destroyed because of operator error"]}

        with patch.object(cbr, "validate_cti", validate), \
                patch.object(cbr, "verify_cti_integrity", verify):
            report = cbr.cti_report_sections(
                {"objects": [{"id": "x"}]}, "validation,integrity"
            )
        blob = json.dumps(report, ensure_ascii=False).lower()
        for word in cbr._CAUSAL_WORDS:
            self.assertNotIn(word, blob, word)
        self.assertIn("declared alongside", blob)

    def test_upstream_reason_codes_are_tokens_not_free_text(self):
        def validate(records):
            return {"valid": False, "reason_codes": ["because code", "VALID_CODE"]}

        with patch.object(cbr, "validate_cti", validate):
            report = cbr.cti_report_sections({}, "validation")
        codes = report["reason_codes"]
        self.assertIn("VALID_CODE", codes)
        self.assertIn("MALFORMED_INPUT", codes)
        self.assertNotIn("because code", codes)

    def test_report_is_deterministic(self):
        self.assertEqual(
            cbr.cti_report_sections(sample_bundle()),
            cbr.cti_report_sections(sample_bundle()),
        )

    def test_input_is_not_mutated(self):
        bundle = sample_bundle()
        before = copy.deepcopy(bundle)
        cbr.cti_report_sections(bundle)
        cbr.render_cti_report(bundle, format="markdown")
        self.assertEqual(bundle, before)

    def test_missing_hook_derives_a_local_view(self):
        with patch.object(cbr, "classify_cti", None):
            report = cbr.cti_report_sections(sample_bundle(), "classification")
        self.assertEqual(report["sections"]["classification"]["reason_codes"],
                         ["CLASSIFICATION_RECORDED"])

    def test_integrity_mismatch_is_recorded(self):
        def verify(records, digest=None):
            return {"valid": False, "first_mismatch_index": 2, "notes": []}

        with patch.object(cbr, "verify_cti_integrity", verify):
            report = cbr.cti_report_sections(sample_bundle(), "integrity")
        section = report["sections"]["integrity"]
        self.assertEqual(section["valid"], False)
        self.assertEqual(section["first_mismatch_index"], 2)

    def test_all_render_formats_are_deterministic(self):
        for fmt in cbr.REPORT_FORMATS:
            with self.subTest(fmt=fmt):
                first = cbr.render_cti_report(sample_bundle(), format=fmt)
                second = cbr.render_cti_report(sample_bundle(), format=fmt)
                self.assertIsInstance(first, str)
                self.assertTrue(first)
                self.assertEqual(first, second)

    def test_unknown_report_format_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            cbr.render_cti_report(sample_bundle(), format="pdf")

    def test_report_json_output_is_sorted_and_escaped(self):
        content = cbr.render_cti_report(sample_bundle(), format="json")
        parsed = json.loads(content)
        self.assertEqual(parsed["section_count"], len(cbr.SECTIONS))
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)
        self.assertLess(content.index('"bundle_id"'), content.index('"method_statement"'))

    def test_report_csv_is_formula_safe(self):
        content = cbr.render_cti_report(sample_bundle(), format="csv")
        self.assertIn("section,key,value", content)
        self.assertNotIn("<script>", content)

    def test_report_markdown_does_not_allow_section_injection(self):
        def classify(records):
            return {"class": "flat\n## FAKE SECTION\n[click](http://evil)"}

        with patch.object(cbr, "classify_cti", classify):
            report = cbr.cti_report_sections(sample_bundle(), "classification")
            content = cbr.render_cti_report(format="markdown", report=report)
        lines = content.splitlines()
        self.assertFalse(any(line.startswith("## FAKE SECTION") for line in lines))
        self.assertFalse(any(line.startswith("[click]") for line in lines))
        self.assertNotIn("\n", report["method_statement"])

    def test_render_filters_non_allowlisted_sections(self):
        crafted = {
            "order": ["summary", "EVIL\n## FAKE SECTION"],
            "sections": {
                "summary": {"a": "b"},
                "EVIL\n## FAKE SECTION": {"x": "y"},
            },
            "bundle_id": "abc",
            "method_statement": "m",
        }
        for fmt in cbr.REPORT_FORMATS:
            with self.subTest(fmt=fmt):
                content = cbr.render_cti_report(format=fmt, report=crafted)
                self.assertNotIn("FAKE SECTION", content)
                parsed = json.loads(content) if fmt == "json" else None
                if parsed is not None:
                    self.assertEqual(list(parsed["sections"]), ["summary"])
                    self.assertEqual(parsed["section_count"], 1)

    def test_markdown_metadata_cannot_inject_headings(self):
        crafted = {
            "order": ["summary"],
            "sections": {"summary": {"a": "b"}},
            "bundle_id": "x\n## EVIL HEADER",
            "method_statement": "m\n## EVIL METHOD",
        }
        content = cbr.render_cti_report(format="markdown", report=crafted)
        self.assertFalse(any(line.startswith("## EVIL") for line in content.splitlines()))

    def test_render_accepts_precomputed_report(self):
        report = cbr.cti_report_sections(sample_bundle(), "inventory")
        self.assertEqual(
            cbr.render_cti_report(format="json", report=report),
            cbr.render_cti_report(sample_bundle(), sections="inventory", format="json"),
        )

    def test_manifest_is_bounded_and_deterministic(self):
        report = cbr.cti_report_sections(sample_bundle(), "inventory")
        manifest = cbr.report_manifest(report, format="markdown")
        self.assertEqual(manifest["render_format"], "markdown")
        self.assertEqual(manifest["order"], ["inventory"])
        self.assertEqual(manifest["format_version"], cbr.FORMAT_VERSION)
        self.assertEqual(manifest, cbr.report_manifest(report, format="markdown"))

    def test_module_makes_no_network_or_filesystem_calls(self):
        source = Path(cbr.__file__).read_text(encoding="utf-8")
        for forbidden in (
            "socket", "urllib", "requests", "subprocess", "http.client",
            "os.system", "open(", "threading",
        ):
            self.assertNotIn(forbidden, source, forbidden)


class TrackingTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.multiple(cbr, **{
            "compare_cti_bundles": _fake_compare,
            "detect_cti_changes": _fake_detect,
        })
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_without_hooks_detects_added_removed_and_changed(self):
        before = {
            "objects": {"a": {"id": "a", "type": "indicator", "v": 1},
                        "b": {"id": "b", "type": "ipv4-addr", "v": 2}},
            "relationships": [{"id": "r1", "relationship_type": "based-on"}],
        }
        after = {
            "objects": {"a": {"id": "a", "type": "indicator", "v": 9},
                        "c": {"id": "c", "type": "domain-name", "v": 3}},
            "relationships": [],
        }
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([before, after])
        kinds = {(change["artifact"], change["kind"]) for change in result["changes"]}
        self.assertIn(("objects", "changed"), kinds)
        self.assertIn(("objects", "removed"), kinds)
        self.assertIn(("objects", "added"), kinds)
        self.assertIn(("relationships", "removed"), kinds)
        self.assertTrue(all(change["reason_code"] == "CHANGE_OBSERVED"
                            for change in result["changes"]))

    def test_no_scheduler_or_timestamps(self):
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([sample_bundle(), sample_bundle()])
        blob = json.dumps(result, ensure_ascii=False)
        self.assertNotRegex(blob, r"\d{4}-\d{2}-\d{2}T")
        self.assertTrue(any("no scheduler" in note.lower() for note in result["notes"]))
        self.assertTrue(any("no cause" in note.lower() for note in result["notes"]))

    def test_identical_snapshots_produce_no_changes(self):
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([sample_bundle(), sample_bundle()])
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["checks"][0]["change_count"], 0)

    def test_requires_two_snapshots(self):
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([sample_bundle()])
        self.assertEqual(result["check_count"], 0)
        self.assertTrue(any("two snapshots" in note.lower() for note in result["notes"]))

    def test_multiple_checks(self):
        a = {"objects": [{"id": "a", "v": 1}]}
        b = {"objects": [{"id": "a", "v": 2}]}
        c = {"objects": [{"id": "a", "v": 3}]}
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([a, b, c])
        self.assertEqual(result["check_count"], 2)
        self.assertEqual([check["check"] for check in result["checks"]], [0, 1])

    def test_issue_changes_are_tracked(self):
        before = {"issues": [{"code": "MALFORMED_INPUT", "subject": "x"}]}
        after = {"issues": []}
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([before, after])
        self.assertTrue(any(change["kind"] == "resolved" for change in result["changes"]))

    def test_upstream_changes_are_recorded_as_leads(self):
        result = cbr.track_cti([sample_bundle(), sample_bundle()])
        artifacts = {change["artifact"] for change in result["changes"]}
        self.assertIn("compare_cti_bundles", artifacts)
        self.assertIn("detect_cti_changes", artifacts)

    def test_input_not_mutated(self):
        before, after = sample_bundle(), sample_bundle()
        before_copy, after_copy = copy.deepcopy(before), copy.deepcopy(after)
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            cbr.track_cti([before, after])
        self.assertEqual(before, before_copy)
        self.assertEqual(after, after_copy)

    def test_change_limit(self):
        before = {"objects": [{"id": str(i), "v": 1} for i in range(20)]}
        after = {"objects": []}
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([before, after], max_changes=3)
        self.assertEqual(len(result["changes"]), 3)
        self.assertTrue(result["truncated"])

    def test_exact_change_limit_is_not_reported_as_truncated(self):
        before = {"objects": [{"id": i} for i in range(3)]}
        after = {"objects": []}
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([before, after], max_changes=3)
        self.assertEqual(len(result["changes"]), 3)
        self.assertFalse(result["checks"][0]["truncated"])
        self.assertFalse(result["truncated"])

    def test_further_check_with_changes_after_exact_limit_is_flagged(self):
        first = {"objects": [{"id": i} for i in range(3)]}
        empty = {"objects": []}
        later = {"objects": [{"id": "later"}]}
        with patch.multiple(cbr, compare_cti_bundles=None, detect_cti_changes=None):
            result = cbr.track_cti([first, empty, later], max_changes=3)
        self.assertEqual(len(result["changes"]), 3)
        self.assertTrue(result["checks"][1]["truncated"])
        self.assertTrue(result["truncated"])

    def test_invalid_snapshots_rejected(self):
        with self.assertRaises(ValidationError):
            cbr.track_cti("not a snapshot sequence")


class HelperTests(unittest.TestCase):
    def test_stable_id_is_deterministic_and_order_insensitive(self):
        self.assertEqual(cbr.stable_id({"a": 1, "b": 2}), cbr.stable_id({"b": 2, "a": 1}))
        self.assertNotEqual(cbr.stable_id({"a": 1}), cbr.stable_id({"a": 2}))
        self.assertEqual(len(cbr.stable_id({"a": 1})), 64)

    def test_canonical_handles_bytes_and_sets(self):
        self.assertEqual(cbr.canonical({"x": b"\x00\xff"}), {"x": {"__bytes__": "00ff"}})
        self.assertEqual(cbr.canonical({"x": {"b", "a"}}), {"x": ["a", "b"]})

    def test_people_field_variants_are_dropped(self):
        for name in (" author ", "Author Name", " EMAIL ", "token", "user\u200bname"):
            with self.subTest(name=name):
                self.assertTrue(cbr._is_people_field(name))
        self.assertFalse(cbr._is_people_field("value"))

    def test_additional_people_aliases_are_dropped(self):
        for name in (" authors ", "analyst", "reporter", "reported_by", "submitter"):
            with self.subTest(name=name):
                content = cbr.export_cti(
                    [{"id": "x", name: "SECRET_PERSON"}], format="json"
                )["content"]
                self.assertNotIn("SECRET_PERSON", content)
                self.assertTrue(cbr._is_people_field(name))

    def test_aliases_point_at_public_verbs(self):
        self.assertIs(cbr.explicar_cti, cbr.explain_cti)
        self.assertIs(cbr.exportar_cti, cbr.export_cti)
        self.assertIs(cbr.acompanhar_cti, cbr.track_cti)


_HASH_SEED_SCRIPT = """
import json
from garbage_intel import cti_bundle_reporting as cbr
records = [{"id": "x", "tags": {"zulu", "alpha", "mike"}, "author": "Hidden"}]
snapshot = {"objects": [{"id": "x", "type": "indicator", "tags": {"b", "a"}}]}
result = {
    "export": cbr.export_cti(records, format="json")["content"],
    "explain": cbr.explain_cti(snapshot),
    "stable_id": cbr.stable_id({"s": {"b", "a"}}),
}
print(json.dumps(result, sort_keys=True, ensure_ascii=False))
"""

_REPO_ROOT = Path(__file__).resolve().parents[1]


class HashSeedDeterminismTests(unittest.TestCase):
    """Sets must not leak hash-seed-dependent iteration order into output."""

    def _run_with_seed(self, seed):
        env = os.environ.copy()
        env["PYTHONHASHSEED"] = seed
        env["PYTHONPATH"] = os.pathsep.join(
            part for part in (str(_REPO_ROOT), env.get("PYTHONPATH", "")) if part
        )
        process = subprocess.run(
            [sys.executable, "-c", _HASH_SEED_SCRIPT],
            cwd=str(_REPO_ROOT), env=env, capture_output=True, text=True,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        return process.stdout

    def test_export_normalises_set_to_sorted_list(self):
        content = cbr.export_cti(
            [{"id": "x", "tags": {"zulu", "alpha", "mike"}}], format="json"
        )["content"]
        parsed = json.loads(content)
        self.assertEqual(parsed["rows"][0]["tags"], ["alpha", "mike", "zulu"])
        self.assertNotIn("{'", content)

    def test_byte_identical_output_under_different_hash_seeds(self):
        first = self._run_with_seed("1")
        second = self._run_with_seed("2")
        self.assertEqual(first, second)
        self.assertEqual(first, self._run_with_seed("random"))


class RealIntegrationTests(unittest.TestCase):
    """Exercise the verbs with the real sibling work packages when present."""

    def test_real_packages_if_available(self):
        try:
            from garbage_intel import (  # noqa: F401
                cti_bundle_inventory, cti_bundle_integrity, cti_bundle_compare,
            )
        except ImportError:
            self.skipTest("CTI sibling work packages not integrated yet")
        bundle = sample_bundle()
        before = copy.deepcopy(bundle)
        explanation = cbr.explain_cti(bundle)
        report = cbr.cti_report_sections(bundle)
        tracking = cbr.track_cti([bundle, bundle])
        self.assertEqual(bundle, before)
        self.assertEqual(explanation["format"], "cti-explanation")
        self.assertEqual(report["order"], list(cbr.SECTIONS))
        self.assertEqual(len(report["bundle_id"]), 64)
        self.assertEqual(tracking["check_count"], 1)


if __name__ == "__main__":
    unittest.main()
