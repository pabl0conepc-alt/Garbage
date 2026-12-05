"""Offline threat-model tests: declarative trust boundaries over analyst data."""

import copy
import json
import socket
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.threat_model import (
    classify_trust_boundaries,
    compare_trust_boundaries,
    correlate_trust_boundaries,
    detect_trust_boundary_changes,
    explain_trust_boundaries,
    export_trust_boundaries,
    index_trust_boundaries,
    inventory_trust_boundaries,
    track_trust_boundaries,
    trust_boundary_report,
    validate_trust_boundaries,
    verify_trust_boundaries_integrity,
)

DOCUMENT = {
    "system": "payments",
    "boundaries": [
        {"id": "tb-internet", "name": "Internet", "trust": "untrusted",
         "components": ["waf", "web"],
         "data_flows": [{"from": "web", "to": "api", "data": ["session"],
                         "direction": "in"}]},
        {"id": "tb-app", "name": "Application", "trust": "medium",
         "components": ["api", "worker"],
         "data_flows": [{"from": "api", "to": "db", "data": ["records"],
                         "direction": "out"}]},
        {"id": "tb-data", "name": "Data", "trust": "high",
         "components": ["db"], "data_flows": []},
    ],
    "assets": [
        {"id": "asset-1", "name": "customer records", "sensitivity": "high",
         "boundary": "tb-data"},
    ],
}


def document():
    return copy.deepcopy(DOCUMENT)


class InventoryTests(unittest.TestCase):
    def test_counts_and_determinism(self):
        result = inventory_trust_boundaries(DOCUMENT)
        self.assertEqual(result["boundaries"], 3)
        self.assertEqual(result["by_trust"], {"high": 1, "medium": 1, "untrusted": 1})
        self.assertEqual(result["components"], 5)
        self.assertEqual(result["flows"], 2)
        self.assertEqual(result["by_direction"], {"in": 1, "out": 1})
        self.assertEqual(result["assets"], 1)
        self.assertEqual(result["by_sensitivity"], {"high": 1})
        self.assertEqual(result, inventory_trust_boundaries(DOCUMENT))
        self.assertEqual(inventory_trust_boundaries({})["boundaries"], 0)


class ValidateTests(unittest.TestCase):
    def test_valid_document(self):
        result = validate_trust_boundaries(DOCUMENT)
        self.assertTrue(result["valid"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["counts"], {"boundaries": 3, "flows": 2, "assets": 1})

    def test_collects_record_problems(self):
        bad = document()
        bad["boundaries"].append({"id": "", "name": "x", "trust": "weird",
                                  "components": ["a", 1],
                                  "data_flows": [{"from": "a", "to": "b", "direction": "sideways"}]})
        result = validate_trust_boundaries(bad)
        self.assertFalse(result["valid"])
        self.assertEqual(len(result["problems"]), 4)
        self.assertTrue(any("id" in problem for problem in result["problems"]))
        self.assertTrue(any("trust" in problem for problem in result["problems"]))
        self.assertTrue(any("components" in problem for problem in result["problems"]))
        self.assertTrue(any("direction" in problem for problem in result["problems"]))

    def test_rejects_wrong_document_shape(self):
        for bad in (None, "text", {"boundaries": "x"}, {"boundaries": [1]}):
            with self.assertRaises(ValidationError):
                validate_trust_boundaries(bad)


class IntegrityTests(unittest.TestCase):
    def test_digest_and_duplicates(self):
        clean = verify_trust_boundaries_integrity(DOCUMENT)
        self.assertTrue(clean["valid"])
        self.assertEqual(len(clean["digest"]), 64)
        self.assertEqual(clean["digest"], verify_trust_boundaries_integrity(DOCUMENT)["digest"])
        broken = document()
        broken["boundaries"].append(copy.deepcopy(broken["boundaries"][0]))
        broken["assets"][0]["boundary"] = "tb-ghost"
        broken["boundaries"][1]["data_flows"].append({"from": "api", "to": "ghost"})
        result = verify_trust_boundaries_integrity(broken)
        self.assertFalse(result["valid"])
        self.assertTrue(any("duplicate boundary" in issue for issue in result["issues"]))
        self.assertTrue(any("asset" in issue and "tb-ghost" in issue for issue in result["issues"]))
        self.assertTrue(any("ghost" in issue for issue in result["issues"]))


class IndexTests(unittest.TestCase):
    def test_indexes(self):
        result = index_trust_boundaries(DOCUMENT)
        self.assertEqual(sorted(result["by_id"]), ["tb-app", "tb-data", "tb-internet"])
        self.assertEqual(result["by_component"]["api"], ["tb-app"])
        self.assertEqual(result["by_trust"]["untrusted"], ["tb-internet"])
        self.assertEqual(result["assets_by_boundary"], {"tb-data": ["asset-1"]})


class ClassifyTests(unittest.TestCase):
    def test_classes_and_flags(self):
        result = classify_trust_boundaries(DOCUMENT)
        classes = {item["id"]: (item["class"], item["flags"]) for item in result["boundaries"]}
        self.assertEqual(classes["tb-internet"], ("external", ["outbound"]))
        self.assertEqual(classes["tb-app"], ("mixed", ["inbound", "outbound"]))
        self.assertEqual(classes["tb-data"], ("internal", ["inbound"]))
        self.assertEqual(result["counts"], {"external": 1, "internal": 1, "mixed": 1})


class CompareTests(unittest.TestCase):
    def test_added_removed_changed(self):
        after = document()
        after["boundaries"][2]["trust"] = "medium"
        after["boundaries"][2]["components"] = ["db", "cache"]
        del after["boundaries"][0]
        after["boundaries"].append({"id": "tb-new", "name": "New", "trust": "low",
                                    "components": ["x"], "data_flows": []})
        result = compare_trust_boundaries(DOCUMENT, after)
        self.assertEqual(result["added"], ["tb-new"])
        self.assertEqual(result["removed"], ["tb-internet"])
        self.assertEqual(result["changed"][0]["id"], "tb-data")
        self.assertEqual(result["changed"][0]["fields"], ["components", "trust"])
        self.assertEqual(result["counts"], {"added": 1, "removed": 1, "changed": 1,
                                            "unchanged": 1})


class CorrelateTests(unittest.TestCase):
    def test_crossing_flows_and_assets(self):
        result = correlate_trust_boundaries(DOCUMENT)
        self.assertEqual(
            [(item["from_boundary"], item["to_boundary"]) for item in result["crossing_flows"]],
            [("tb-internet", "tb-app"), ("tb-app", "tb-data")],
        )
        self.assertEqual(result["assets_by_boundary"], {"tb-data": ["asset-1"]})
        self.assertIn("cross_boundary_flows", result["reason_codes"])
        self.assertEqual(result["counts"]["crossing_flows"], 2)

    def test_shared_component_and_unreferenced_asset(self):
        document_ = document()
        document_["boundaries"][0]["components"].append("api")
        document_["assets"][0]["boundary"] = "tb-ghost"
        result = correlate_trust_boundaries(document_)
        self.assertEqual(result["shared_components"], {"api": ["tb-app", "tb-internet"]})
        self.assertEqual(result["unreferenced_assets"], ["asset-1"])
        self.assertIn("shared_components", result["reason_codes"])


class ChangesTests(unittest.TestCase):
    def test_per_id_diff(self):
        after = document()
        after["boundaries"][1]["trust"] = "high"
        after["boundaries"].pop(2)
        after["boundaries"].append({"id": "tb-new", "name": "New", "trust": "low",
                                    "components": ["x"], "data_flows": []})
        result = detect_trust_boundary_changes(DOCUMENT, after)
        self.assertEqual(result["added"], ["tb-new"])
        self.assertEqual(result["removed"], ["tb-data"])
        self.assertEqual(result["changed"], [{"id": "tb-app", "fields": ["trust"]}])
        self.assertEqual(detect_trust_boundary_changes(DOCUMENT, DOCUMENT),
                         {"added": [], "removed": [], "changed": [],
                          "counts": {"added": 0, "removed": 0, "changed": 0}})


class ExplainTests(unittest.TestCase):
    def test_summary_lines_and_codes(self):
        result = explain_trust_boundaries(DOCUMENT)
        self.assertIn("3 boundary(ies)", result["summary"])
        self.assertEqual(result["facts"]["trust"], {"high": 1, "medium": 1, "untrusted": 1})
        self.assertIn("cross_boundary_flows", result["reason_codes"])
        self.assertIn("external_boundary_present", result["reason_codes"])
        self.assertTrue(any(line.startswith("flow: ") for line in result["lines"]))
        broken = document()
        broken["assets"][0]["boundary"] = "tb-ghost"
        self.assertIn("integrity_issues", explain_trust_boundaries(broken)["reason_codes"])


class ExportTests(unittest.TestCase):
    def test_json_and_jsonl(self):
        text = export_trust_boundaries(DOCUMENT)
        self.assertEqual(json.loads(text), DOCUMENT)
        lines = export_trust_boundaries(DOCUMENT, fmt="jsonl").splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual([json.loads(line)["id"] for line in lines],
                         ["tb-app", "tb-data", "tb-internet"])
        with self.assertRaises(ValidationError):
            export_trust_boundaries(DOCUMENT, fmt="xml")


class OfflineTests(unittest.TestCase):
    def test_no_socket_is_opened(self):
        with patch("socket.socket", side_effect=AssertionError("network access")):
            inventory_trust_boundaries(DOCUMENT)
            correlate_trust_boundaries(DOCUMENT)
            explain_trust_boundaries(DOCUMENT)
            export_trust_boundaries(DOCUMENT)
            self.assertFalse(socket.socket is None)


class TrackTests(unittest.TestCase):
    def test_new_resolved_changed_between_snapshots(self):
        after = document()
        after["boundaries"][1]["trust"] = "low"
        after["boundaries"].append({"id": "tb-new", "name": "New", "trust": "low",
                                    "components": ["x"], "data_flows": []})
        snapshots = [
            {"label": "before", "document": DOCUMENT},
            {"label": "after", "document": after},
        ]
        result = track_trust_boundaries(snapshots)
        self.assertEqual(
            result["snapshots"],
            [{"label": "before", "boundaries": 3}, {"label": "after", "boundaries": 4}],
        )
        self.assertEqual(result["counts"],
                         {"snapshots": 2, "new": 1, "resolved": 0, "changed": 1})
        self.assertEqual(result["new"], ["tb-new"])
        self.assertEqual(result["changed"], [{"id": "tb-app", "fields": ["trust"]}])
        self.assertIn("changed_boundaries", result["reason_codes"])
        self.assertEqual(result, track_trust_boundaries(snapshots))

    def test_single_snapshot_and_rejects_bad_shape(self):
        result = track_trust_boundaries([{"document": DOCUMENT}])
        self.assertEqual(result["snapshots"][0]["label"], "snapshot-1")
        self.assertIn("single_snapshot", result["reason_codes"])
        with self.assertRaises(ValidationError):
            track_trust_boundaries(None)


class ReportTests(unittest.TestCase):
    def test_sections_and_determinism(self):
        result = trust_boundary_report(DOCUMENT)
        self.assertIn("3 boundary(ies)", result["summary"])
        self.assertEqual([section["name"] for section in result["sections"]],
                         ["inventory", "classification", "correlation", "integrity"])
        self.assertIn("cross_boundary_flows", result["reason_codes"])
        self.assertEqual(result, trust_boundary_report(DOCUMENT))


class SurrogateTests(unittest.TestCase):
    """Lone surrogates cannot be UTF-8 encoded; digest paths must not leak."""

    def test_surrogates_in_digest_paths_raise_validation_error(self):
        document = copy.deepcopy(DOCUMENT)
        document["system"] = "payments\ud800"
        for function in (
            verify_trust_boundaries_integrity,
            explain_trust_boundaries,
            trust_boundary_report,
        ):
            with self.subTest(function=function.__name__):
                with self.assertRaises(ValidationError):
                    function(document)

    def test_surrogate_in_extra_field_is_rejected_too(self):
        document = copy.deepcopy(DOCUMENT)
        document["extra"] = {"nested": ["\ud800"]}
        with self.assertRaises(ValidationError):
            verify_trust_boundaries_integrity(document)

    def test_deeply_nested_extra_field_is_rejected_instead_of_recursing(self):
        document = copy.deepcopy(DOCUMENT)
        node = document
        for _ in range(2_000):
            node["extra"] = {}
            node = node["extra"]
        with self.assertRaises(ValidationError):
            verify_trust_boundaries_integrity(document)


if __name__ == "__main__":
    unittest.main()
