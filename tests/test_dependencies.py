"""Dependências: correlação manifest/lockfile e explicação (offline)."""

import ast
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import supply_chain as sc
from garbage_intel.errors import ValidationError

MODULE_PATH = Path(__file__).resolve().parents[1] / "garbage_intel" / "supply_chain.py"

MANIFEST = {"requests": ">=2.0,<3", "flask": "==2.3.0", "urllib3": "*"}
LOCK = {"requests": "2.31.0", "flask": "2.2.0", "urllib3": "2.0.0", "django": "4.2.0"}


class CorrelateDependenciesTests(unittest.TestCase):
    def test_valid_mapping(self):
        result = sc.correlate_dependencies(MANIFEST, LOCK)
        self.assertEqual(
            result["declared"],
            {"flask": "==2.3.0", "requests": ">=2.0,<3", "urllib3": "*"},
        )
        self.assertEqual(
            result["resolved"],
            {"django": "4.2.0", "flask": "2.2.0", "requests": "2.31.0", "urllib3": "2.0.0"},
        )
        self.assertEqual([item["name"] for item in result["matched"]], ["requests", "urllib3"])
        self.assertEqual(result["missing_from_lock"], [])
        self.assertEqual(result["extra_in_lock"], ["django"])
        self.assertEqual([item["name"] for item in result["version_mismatches"]], ["flask"])
        self.assertEqual(
            result["counts"],
            {
                "declared": 3,
                "resolved": 4,
                "matched": 2,
                "missing_from_lock": 0,
                "extra_in_lock": 1,
                "version_mismatches": 1,
                "unverifiable": 0,
            },
        )
        self.assertTrue(any("unpinned" in problem for problem in result["problems"]))
        self.assertTrue(any("mismatch" in problem for problem in result["problems"]))
        self.assertTrue(any("not declared" in problem for problem in result["problems"]))

    def test_list_manifest_specs(self):
        result = sc.correlate_dependencies(
            ["requests>=2.0,<3", "flask==2.3.0"],
            {"requests": "2.31.0", "flask": "2.3.0"},
        )
        self.assertEqual(result["declared"], {"flask": "==2.3.0", "requests": ">=2.0,<3"})
        self.assertEqual([item["name"] for item in result["matched"]], ["flask", "requests"])
        self.assertEqual(result["counts"]["version_mismatches"], 0)

    def test_missing_from_lock(self):
        result = sc.correlate_dependencies({"numpy": ">=1"}, {})
        self.assertEqual(result["missing_from_lock"], ["numpy"])
        self.assertEqual(result["counts"]["missing_from_lock"], 1)
        self.assertTrue(any("missing from lockfile" in problem for problem in result["problems"]))

    def test_duplicate_manifest_names_keep_first(self):
        result = sc.correlate_dependencies(["a==1", "a==2"], {"a": "1.0"})
        self.assertEqual(result["declared"], {"a": "==1"})
        self.assertTrue(any("duplicate manifest entry: a" in problem for problem in result["problems"]))

    def test_constraint_comparison(self):
        cases = (
            (">=1.0,<2", "1.5.0", "matched"),
            ("^1.2.3", "1.4.0", "matched"),
            ("^1.2.3", "2.0.0", "mismatch"),
            ("~1.2.3", "1.2.9", "matched"),
            ("~1.2.3", "1.3.0", "mismatch"),
            ("!=1.5", "1.5", "mismatch"),
            ("==1.2", "1.2.0", "matched"),
            ("nonsense!!", "1.0", "unverifiable"),
        )
        for constraint, version, expected in cases:
            with self.subTest(constraint=constraint, version=version):
                result = sc.correlate_dependencies({"pkg": constraint}, {"pkg": version})
                if expected == "matched":
                    self.assertEqual([item["name"] for item in result["matched"]], ["pkg"])
                    self.assertEqual(result["version_mismatches"], [])
                elif expected == "mismatch":
                    self.assertEqual([item["name"] for item in result["version_mismatches"]], ["pkg"])
                else:
                    self.assertEqual([item["name"] for item in result["unverifiable"]], ["pkg"])
                    self.assertEqual(result["version_mismatches"], [])

    def test_malformed_input_raises(self):
        cases = (
            (3, {}),
            (None, {}),
            ({}, []),
            ({}, {"a": 1}),
            ({"": ">=1"}, {}),
            ([""], {}),
            ([1], {}),
            ({"pkg": "x" * (sc.MAX_CONSTRAINT_LENGTH + 1)}, {}),
            ({"pkg": ">=1"}, {"pkg": ""}),
        )
        for manifest, lockfile in cases:
            with self.subTest(manifest=manifest, lockfile=lockfile):
                with self.assertRaises(ValidationError):
                    sc.correlate_dependencies(manifest, lockfile)

    def test_input_order_does_not_change_output(self):
        expected = sc.correlate_dependencies(MANIFEST, LOCK)
        reversed_manifest = dict(reversed(list(MANIFEST.items())))
        reversed_lock = dict(reversed(list(LOCK.items())))
        self.assertEqual(sc.correlate_dependencies(reversed_manifest, reversed_lock), expected)


class ExplainDependenciesTests(unittest.TestCase):
    def test_explanation_shape_and_codes(self):
        result = sc.explain_dependencies(MANIFEST, LOCK)
        self.assertIsInstance(result["summary"], str)
        self.assertIsInstance(result["lines"], list)
        self.assertIsInstance(result["facts"], dict)
        self.assertIsInstance(result["reason_codes"], list)
        self.assertEqual(result["reason_codes"], sorted(set(result["reason_codes"])))
        for code in ("extra_in_lock", "version_mismatch", "unpinned_constraints"):
            self.assertIn(code, result["reason_codes"])
        self.assertEqual(result["facts"]["declared"], 3)
        self.assertEqual(result["facts"]["version_mismatches"], 1)
        self.assertFalse(result["facts"]["all_declared_resolved"])
        self.assertTrue(any(line.startswith("version mismatch:") for line in result["lines"]))
        self.assertFalse(any(line.startswith("missing from lock:") for line in result["lines"]))
        self.assertTrue(any(line.startswith("extra in lock:") for line in result["lines"]))

    def test_clean_input(self):
        result = sc.explain_dependencies({"a": "==1.0"}, {"a": "1.0"})
        self.assertIn("all_declared_resolved", result["reason_codes"])
        self.assertTrue(result["facts"]["all_declared_resolved"])

    def test_empty_input(self):
        result = sc.explain_dependencies({}, {})
        self.assertIn("manifest_empty", result["reason_codes"])
        self.assertIn("lockfile_empty", result["reason_codes"])
        self.assertEqual(result["lines"], ["declared: 0", "resolved: 0", "matched: 0"])

    def test_deterministic(self):
        expected = sc.explain_dependencies(MANIFEST, LOCK)
        reversed_manifest = dict(reversed(list(MANIFEST.items())))
        reversed_lock = dict(reversed(list(LOCK.items())))
        self.assertEqual(sc.explain_dependencies(reversed_manifest, reversed_lock), expected)

    def test_malformed_input_raises(self):
        with self.assertRaises(ValidationError):
            sc.explain_dependencies({"a": ">=1"}, ["not", "a", "mapping"])


class OfflineTests(unittest.TestCase):
    def test_module_has_no_network_imports(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(
            imported & {"socket", "http", "requests", "subprocess", "multiprocessing"},
            set(),
        )

    def test_functions_work_with_sockets_blocked(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network disabled")):
            correlation = sc.correlate_dependencies(MANIFEST, LOCK)
            explanation = sc.explain_dependencies(MANIFEST, LOCK)
        self.assertEqual(correlation["counts"]["declared"], 3)
        self.assertTrue(explanation["lines"])


if __name__ == "__main__":
    unittest.main()
