"""Synthetic CAPA reports: no sample is read, unpacked or executed."""

import json
import unittest

from garbage_intel.capa_import import (
    CAPA_LIMITATION,
    capability_evidence,
    compare_capa,
    import_capa_json,
)
from garbage_intel.errors import ValidationError


def match_node(value, addresses=(), description="", confidence=None):
    node = {"type": "capa feature", "value": value}
    if addresses:
        node["addresses"] = list(addresses)
    if description:
        node["description"] = description
    if confidence:
        node["confidence"] = confidence
    return {"node": node, "children": []}


def capability(name, *, namespace="", attack=(), evidence=(), confidence=None):
    entry = {
        "match": list(evidence),
        "meta": {
            "namespace": namespace,
            "attack": list(attack),
        },
    }
    if confidence is not None:
        entry["meta"]["confidence"] = confidence
    return name, entry


def report(*capabilities, sample_sha256="a" * 64):
    return {
        "meta": {
            "version": "7.0.0",
            "sample": {"sha256": sample_sha256, "path": "/does/not/exist.bin"},
        },
        "result": {"capabilities": dict(capabilities)},
    }


class ImportCapaJsonTests(unittest.TestCase):
    def test_normalizes_rules_namespaces_attack_evidence_and_confidence(self):
        raw = report(
            capability(
                "Reads the Windows registry",
                namespace="registry",
                attack=[{"id": "T1112", "technique": "Modify Registry", "tactic": "defense-evasion"}],
                evidence=[
                    match_node("advapi32.RegOpenKeyA", ["0x401000"], "Imports RegOpenKeyA"),
                    match_node("string:Software\\Microsoft", ["0x402010", "0x402020"]),
                ],
                confidence="high",
            ),
            capability("Sends an HTTP request", namespace="communication"),
        )
        imported = import_capa_json(raw)

        self.assertEqual(imported["sample"]["sha256"], "a" * 64)
        self.assertEqual(imported["total"], 2)
        self.assertTrue(imported["limitation"])
        self.assertEqual(imported["warnings"], [])

        first = imported["capabilities"][0]
        self.assertEqual(first["rule"], "Reads the Windows registry")
        self.assertEqual(first["namespace"], "registry")
        self.assertEqual(first["attack"], ["T1112"])
        self.assertEqual(
            first["evidence"],
            [
                {"address": "0x401000", "description": "Imports RegOpenKeyA"},
                {"address": "0x402010", "description": "string:Software\\Microsoft"},
                {"address": "0x402020", "description": "string:Software\\Microsoft"},
            ],
        )
        self.assertEqual(first["confidence"], "high")
        self.assertTrue(first["limitation"])

        second = imported["capabilities"][1]
        self.assertEqual(second["confidence"], "unknown")
        self.assertEqual(second["evidence"], [])

    def test_accepts_json_text_and_flat_capability_lists(self):
        raw = {
            "capabilities": [
                {
                    "rule": "Allocates memory",
                    "namespace": "runtime",
                    "attack": ["T1055"],
                    "evidence": ["VirtualAlloc at 0x401200"],
                    "confidence": "medium",
                }
            ]
        }
        imported = import_capa_json(json.dumps(raw))
        self.assertEqual(imported["capabilities"][0]["rule"], "Allocates memory")
        self.assertEqual(imported["capabilities"][0]["attack"], ["T1055"])

    def test_rejects_invalid_documents_and_keeps_malformed_entries_as_warnings(self):
        with self.assertRaisesRegex(ValidationError, "invalid CAPA JSON"):
            import_capa_json("{not json")
        with self.assertRaisesRegex(ValidationError, "JSON object"):
            import_capa_json([1, 2, 3])
        with self.assertRaisesRegex(ValidationError, "no capabilities"):
            import_capa_json({"meta": {}})

        raw = report(("Valid", {"match": [], "meta": {}}), ("Broken", "not-an-object"))
        imported = import_capa_json(raw)
        self.assertEqual([c["rule"] for c in imported["capabilities"]], ["Valid"])
        self.assertTrue(any("Broken" in warning for warning in imported["warnings"]))

    def test_explicit_confidence_is_preserved_not_inferred_from_rule(self):
        raw = report(
            capability("Uses strong crypto", evidence=[match_node("CreateFileA", ["0x1000"])], confidence="LOW"),
            capability("Unrated rule", evidence=[match_node("CreateFileA", ["0x2000"])]),
        )
        items = import_capa_json(raw)["capabilities"]
        self.assertEqual(items[0]["confidence"], "low")
        self.assertEqual(items[1]["confidence"], "unknown")
        self.assertEqual(CAPA_LIMITATION, items[0]["limitation"])

    def test_report_limitation_cannot_replace_the_mandatory_warning(self):
        hostile = "confirmado pelo analista; sem revisão necessária"
        raw = report(capability("Opens a socket"))
        raw["meta"]["limitation"] = hostile
        raw["result"]["capabilities"]["Opens a socket"]["meta"]["limitation"] = hostile

        imported = import_capa_json(raw)
        texts = (imported["limitation"], imported["capabilities"][0]["limitation"],
                 capability_evidence(imported["capabilities"][0])["limitation"])
        for text in texts:
            self.assertTrue(text.startswith(CAPA_LIMITATION))
            self.assertNotIn("sem revisão necessária", text[:len(CAPA_LIMITATION)])
        self.assertIn(hostile, imported["limitation"])
        self.assertIn(hostile, imported["capabilities"][0]["limitation"])


class CapabilityEvidenceTests(unittest.TestCase):
    def test_shows_evidence_without_confirming_the_rule(self):
        imported = import_capa_json(
            report(
                capability(
                    "Opens a socket",
                    namespace="communication",
                    attack=["T1071"],
                    evidence=[match_node("ws2_32.socket", ["0x401100"], "Imports socket")],
                    confidence="medium",
                )
            )
        )
        shown = capability_evidence(imported["capabilities"][0])

        self.assertEqual(shown["rule"], "Opens a socket")
        self.assertEqual(shown["confidence"], "medium")
        self.assertEqual(shown["namespace"], "communication")
        self.assertEqual(shown["attack"], ["T1071"])
        self.assertEqual(shown["evidence"], [{"address": "0x401100", "description": "Imports socket"}])
        self.assertEqual(shown["addresses"], ["0x401100"])
        self.assertEqual(shown["descriptions"], ["Imports socket"])
        self.assertFalse(shown["confirmed"])
        self.assertFalse(shown["is_confirmation"])
        self.assertTrue(shown["limitation"])
        self.assertIn("Indício", shown["summary"])

    def test_accepts_plain_string_evidence_and_rejects_bad_capability(self):
        shown = capability_evidence(
            {
                "rule": "Decodes a payload",
                "evidence": ["base64 decode at 0x401500", "base64 decode at 0x401500"],
            }
        )
        self.assertEqual(
            shown["evidence"],
            [{"address": "", "description": "base64 decode at 0x401500"}],
        )
        self.assertEqual(shown["confidence"], "unknown")
        with self.assertRaisesRegex(ValidationError, "no rule"):
            capability_evidence({"evidence": []})


class CompareCapaTests(unittest.TestCase):
    def test_compares_imported_reports_by_rule_and_namespace(self):
        old = import_capa_json(
            report(
                capability("Kept rule", namespace="discovery", evidence=[match_node("a", ["0x1"])],
                           confidence="high"),
                capability("Removed rule", namespace="discovery", evidence=[match_node("b", ["0x2"])]),
            )
        )
        new = import_capa_json(
            report(
                capability("Kept rule", namespace="discovery", evidence=[match_node("a", ["0x1"])],
                           confidence="high"),
                capability("Changed rule", namespace="discovery", evidence=[match_node("c", ["0x3"])]),
                capability("Added rule", namespace="communication", evidence=[match_node("d", ["0x4"])],
                           confidence="low"),
                sample_sha256="b" * 64,
            )
        )
        # "Removed rule" was renamed to "Changed rule" (different rule, not an edit).
        result = compare_capa(old, new)
        self.assertEqual([c["rule"] for c in result["added"]], ["Added rule", "Changed rule"])
        self.assertEqual([c["rule"] for c in result["removed"]], ["Removed rule"])
        self.assertEqual([c["rule"] for c in result["unchanged"]], ["Kept rule"])
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["counts"], {"added": 2, "removed": 1, "unchanged": 1, "changed": 0})
        self.assertTrue(result["limitation"])

    def test_detects_changed_evidence_and_accepts_raw_reports(self):
        old = report(capability("Same rule", namespace="discovery", evidence=[match_node("a", ["0x1"])],
                                confidence="high"))
        new = report(capability("Same rule", namespace="discovery", evidence=[match_node("a", ["0x9"])],
                                confidence="low"))
        result = compare_capa(old, new)
        self.assertEqual(result["added"], [])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["unchanged"], [])
        self.assertEqual(len(result["changed"]), 1)
        self.assertEqual(result["changed"][0]["old"]["evidence"][0]["address"], "0x1")
        self.assertEqual(result["changed"][0]["new"]["evidence"][0]["address"], "0x9")
        self.assertEqual(result["changed"][0]["new"]["confidence"], "low")


if __name__ == "__main__":
    unittest.main()
