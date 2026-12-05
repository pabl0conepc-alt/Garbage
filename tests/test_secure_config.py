"""Configuração segura: inventário, validação e relatório de baselines (offline)."""

import ast
import json
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import secure_config as sc
from garbage_intel.errors import ValidationError

MODULE_PATH = Path(__file__).resolve().parents[1] / "garbage_intel" / "secure_config.py"


def record(**overrides):
    base = {
        "id": "b-1",
        "target": "web-01",
        "check": "ssh.root_login",
        "expected": "no",
        "actual": "no",
        "severity": "high",
    }
    base.update(overrides)
    return base


def document(*records):
    return {"baseline": list(records)}


DOC = document(
    record(id="b-2", check="ssh.root_login", severity="high"),
    record(id="b-1", target="db-01", check="tls.min_version", expected="1.2", actual="1.1", severity="critical"),
    record(id="b-2", check="ssh.password_auth", expected="no", actual="yes", severity="medium"),
    record(id="b-3", severity="low"),
)


class InventoryTests(unittest.TestCase):
    def test_inventory_counts_and_items(self):
        result = sc.inventory_baselines(DOC)
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["by_target"], {"db-01": 1, "web-01": 3})
        self.assertEqual(list(result["by_severity"]), ["low", "medium", "high", "critical"])
        self.assertEqual(result["by_severity"]["critical"], 1)
        self.assertEqual([item["id"] for item in result["items"]], ["b-1", "b-2", "b-2", "b-3"])
        self.assertEqual(set(result["items"][0]), set(sc.BASELINE_FIELDS))

    def test_inventory_accepts_json_text_and_bytes(self):
        expected = sc.inventory_baselines(DOC)
        self.assertEqual(sc.inventory_baselines(json.dumps(DOC)), expected)
        self.assertEqual(sc.inventory_baselines(json.dumps(DOC).encode("utf-8")), expected)


class ValidateTests(unittest.TestCase):
    def test_valid_document(self):
        result = sc.validate_baselines(DOC)
        self.assertTrue(result["valid"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["counts"]["entries"], 4)
        self.assertEqual(result["counts"]["invalid"], 0)

    def test_structural_problems_are_reported(self):
        bad = document(
            record(id="", severity="urgent"),
            {"id": "x", "target": 3},
            record(id="y", check="c" * (sc.MAX_STRING_LENGTH + 1)),
        )
        result = sc.validate_baselines(bad)
        self.assertFalse(result["valid"])
        joined = "\n".join(result["problems"])
        self.assertIn("baseline[0].id", joined)
        self.assertIn("baseline[0].severity", joined)
        self.assertIn("baseline[1].target", joined)
        self.assertIn("baseline[1].severity", joined)
        self.assertIn("baseline[2].check", joined)
        self.assertEqual(result["counts"]["entries"], 3)
        self.assertEqual(result["counts"]["valid"], 0)
        self.assertEqual(result["counts"]["invalid"], 3)

    def test_malformed_document_raises(self):
        for bad in ({}, {"baseline": {}}, [1, 2], "{not json", b"\xff\xfe"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    sc.validate_baselines(bad)


class IntegrityTests(unittest.TestCase):
    def test_duplicates_empty_fields_and_drift(self):
        doc = document(
            record(id="b-1", expected="1.2", actual="1.1"),
            record(id="b-1"),
            record(id="b-2", target=""),
        )
        result = sc.verify_baselines_integrity(doc)
        self.assertFalse(result["valid"])
        joined = "\n".join(result["issues"])
        self.assertIn("duplicate id: b-1", joined)
        self.assertIn("baseline[2].target", joined)
        self.assertIn("empty", joined)
        self.assertIn("drift", joined)
        self.assertTrue(result["digest"].startswith("sha256:"))
        self.assertEqual(len(result["digest"]), len("sha256:") + 64)

    def test_digest_is_deterministic_and_order_independent(self):
        shuffled = document(*reversed(DOC["baseline"]))
        self.assertEqual(
            sc.verify_baselines_integrity(DOC)["digest"],
            sc.verify_baselines_integrity(shuffled)["digest"],
        )
        self.assertEqual(
            sc.verify_baselines_integrity(DOC)["digest"],
            sc.verify_baselines_integrity(json.dumps(DOC))["digest"],
        )

    def test_clean_document_is_valid(self):
        result = sc.verify_baselines_integrity(document(record(id="a"), record(id="b")))
        self.assertTrue(result["valid"])
        self.assertEqual(result["issues"], [])


class IndexTests(unittest.TestCase):
    def test_index_keeps_positions_and_duplicates(self):
        result = sc.index_baselines(DOC)
        self.assertEqual(result["count"], 4)
        self.assertEqual(result["unique"], 3)
        self.assertEqual(result["duplicates"], ["b-2"])
        self.assertEqual(list(result["by_id"]), ["b-1", "b-2", "b-3"])
        entry = result["by_id"]["b-2"]
        self.assertTrue(entry["duplicate"])
        self.assertEqual(entry["position"], 0)
        self.assertEqual(entry["positions"], [0, 2])
        self.assertEqual(entry["record"]["id"], "b-2")


class CorrelateTests(unittest.TestCase):
    def test_match_by_target_and_check(self):
        left = document(
            record(id="l1", target="db-01", check="tls"),
            record(id="l2", target="web-01", check="ssh"),
            record(id="l3", target="web-01", check="ssh"),
            record(id="l4", target="web-01", check="only-left"),
        )
        right = document(
            record(id="r1", target="db-01", check="tls"),
            record(id="r2", target="web-01", check="ssh"),
            record(id="r3", target="web-01", check="ssh"),
            record(id="r4", target="cache-01", check="only-right"),
        )
        result = sc.correlate_baselines(left, right)
        self.assertEqual(
            result["counts"],
            {"left": 4, "right": 4, "matched": 3, "missing": 1, "extra": 1},
        )
        self.assertEqual([item["id"] for item in result["missing"]], ["l4"])
        self.assertEqual([item["id"] for item in result["extra"]], ["r4"])
        pairs = {(item["left"]["id"], item["right"]["id"]) for item in result["matched"]}
        self.assertIn(("l2", "r2"), pairs)
        self.assertIn(("l3", "r3"), pairs)
        self.assertEqual(len(result["problems"]), 2)


class ChangesTests(unittest.TestCase):
    def test_added_removed_changed(self):
        before = document(record(id="a"), record(id="b", expected="1", actual="1"), record(id="c"))
        after = document(record(id="a"), record(id="b", expected="1", actual="2"), record(id="d"))
        result = sc.detect_baseline_changes(before, after)
        self.assertEqual([item["id"] for item in result["added"]], ["d"])
        self.assertEqual([item["id"] for item in result["removed"]], ["c"])
        self.assertEqual([item["id"] for item in result["changed"]], ["b"])
        self.assertEqual(
            result["changed"][0]["fields"],
            {"actual": {"before": "1", "after": "2"}},
        )
        self.assertEqual(result["unchanged"], ["a"])
        self.assertEqual(result["counts"]["changed"], 1)

    def test_duplicate_ids_are_reported(self):
        result = sc.detect_baseline_changes(document(record(id="a"), record(id="a")), document(record(id="a")))
        self.assertTrue(any("duplicate" in problem for problem in result["problems"]))


class ExportTests(unittest.TestCase):
    def test_json_is_deterministic(self):
        text = sc.export_baselines(DOC)
        parsed = json.loads(text)
        self.assertEqual([item["id"] for item in parsed["baseline"]], ["b-1", "b-2", "b-2", "b-3"])
        shuffled = document(*reversed(DOC["baseline"]))
        self.assertEqual(text, sc.export_baselines(shuffled))

    def test_jsonl_one_record_per_line_sorted_by_id(self):
        text = sc.export_baselines(DOC, fmt="jsonl")
        self.assertTrue(text.endswith("\n"))
        lines = text.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual([json.loads(line)["id"] for line in lines], ["b-1", "b-2", "b-2", "b-3"])

    def test_unsupported_format_raises(self):
        for fmt in ("yaml", "", "JSON", None, 3):
            with self.subTest(fmt=fmt):
                with self.assertRaises(ValidationError):
                    sc.export_baselines(DOC, fmt=fmt)


class ReportTests(unittest.TestCase):
    def test_report_lists_problems(self):
        report = sc.baseline_report(DOC)
        self.assertFalse(report["valid"])
        self.assertIsInstance(report["summary"], str)
        self.assertIsInstance(report["lines"], list)
        self.assertTrue(report["digest"].startswith("sha256:"))
        self.assertEqual(report["counts"]["entries"], 4)
        joined = "\n".join(report["problems"])
        self.assertIn("duplicate id: b-2", joined)
        self.assertIn("drift", joined)

    def test_clean_report(self):
        report = sc.baseline_report(document(record(id="c-1"), record(id="c-2", severity="critical")))
        self.assertTrue(report["valid"])
        self.assertEqual(report["problems"], [])
        self.assertIn("2", report["summary"])

    def test_record_problems_do_not_raise_and_digest_is_none(self):
        report = sc.baseline_report(document({"id": "x"}))
        self.assertFalse(report["valid"])
        self.assertIsNone(report["digest"])
        self.assertTrue(any("severity" in problem for problem in report["problems"]))


class LimitsTests(unittest.TestCase):
    def test_entry_limit_is_enforced(self):
        with patch.object(sc, "MAX_BASELINE_ENTRIES", 1):
            with self.assertRaises(ValidationError):
                sc.inventory_baselines(DOC)

    def test_all_functions_reject_a_malformed_document(self):
        calls = (
            sc.inventory_baselines,
            sc.validate_baselines,
            sc.verify_baselines_integrity,
            sc.index_baselines,
            lambda value: sc.correlate_baselines(value, value),
            lambda value: sc.detect_baseline_changes(value, value),
            sc.export_baselines,
            sc.baseline_report,
        )
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaises(ValidationError):
                    call({"baseline": {}})


class OfflineTests(unittest.TestCase):
    def test_module_has_no_network_imports(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & {"socket", "http", "urllib", "requests", "subprocess"}, set())

    def test_functions_work_with_sockets_blocked(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network disabled")):
            self.assertEqual(sc.inventory_baselines(DOC)["total"], 4)
            self.assertTrue(sc.validate_baselines(DOC)["valid"])
            self.assertTrue(sc.verify_baselines_integrity(document(record()))["valid"])
            self.assertEqual(sc.index_baselines(DOC)["unique"], 3)
            self.assertEqual(sc.correlate_baselines(DOC, DOC)["counts"]["matched"], 4)
            self.assertEqual(sc.detect_baseline_changes(DOC, DOC)["counts"]["changed"], 0)
            self.assertTrue(sc.export_baselines(DOC))
            self.assertTrue(sc.export_baselines(DOC, fmt="jsonl"))
            self.assertFalse(sc.baseline_report(DOC)["valid"])


if __name__ == "__main__":
    unittest.main()
