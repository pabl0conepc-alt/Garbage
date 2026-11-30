"""W10 gap closure for the W3-17C block (G-0835..G-0850).

Per-ID verification that the offline implementation survived the wave-3
unification of ``garbage_intel.static_triage``: every public callable exists,
its docstring cites the catalogue ID, the canonical doc/test files cover the
IDs, the module stays stdlib-only/read-only (except the explicit
``store_sample`` sink) and the non-objective markers are present.

Also guards the two gaps closed in this change:

* G-0840 — an empty benign corpus is rejected with ``ValidationError``; it is
  not reported as ``allowed=False`` (the W3_17C table said otherwise).
* G-0835 — ``srcdoc`` inline documents are declared as leads, never parsed or
  executed as a nested page.

No sample is executed, detonated, mounted or fetched.  All inputs below are
synthetic bytes built in memory.  Affected tests only::

    python3 -m unittest tests.test_w3_17c tests.test_w10_gap_17c
"""

from __future__ import annotations

import ast
import inspect
import json
import pathlib
import unittest

from garbage_intel import static_triage
from garbage_intel.errors import ValidationError

MODULE_PATH = pathlib.Path(static_triage.__file__)
ROOT = MODULE_PATH.parent.parent

# G-0835 and G-0837..G-0850 -> public callable implementing the idea.
# G-0836 is intentionally not duplicated (analyse_lnk already covers it).
REQUIRED_IDS = {
    "G-0835": "html_event_handlers",
    "G-0837": "iso_boot_autorun",
    "G-0838": "yara_rule_metadata",
    "G-0839": "approved_yara_scan",
    "G-0840": "validate_yara_for_bulk",
    "G-0841": "separate_signals",
    "G-0842": "import_clamav_result",
    "G-0843": "compare_scanner_results",
    "G-0844": "static_indicator_catalog",
    "G-0845": "manual_review_regions",
    "G-0846": "static_coverage_report",
    "G-0847": "store_sample",
    "G-0848": "hash_reference",
    "G-0849": "check_parser_false_positives",
    "G-0850": "open_warnings",
}
SKIPPED_ID = "G-0836"

# Collision renames introduced by the w3-fix-conflicts unification.
RENAMED = (
    "MAX_INPUT_BYTES__w3_17c",
    "_bytes__w3_17c",
    "_text__w3_17c",
    "_sha256__w3_17c",
)

RULES = 'rule sample { strings: $a="hello" condition: $a }'

FORBIDDEN_IMPORTS = {
    "http", "http.client", "requests", "socket", "subprocess", "urllib.request",
}
FORBIDDEN_CALLS = {"eval", "exec", "system", "popen", "urlopen", "__import__"}


class GapClosureTests(unittest.TestCase):
    def test_every_id_has_an_implementation_with_its_docstring(self):
        """(a)+(b): 15 public functions present and tagged with their ID."""
        for gap_id, name in REQUIRED_IDS.items():
            with self.subTest(id=gap_id, function=name):
                func = getattr(static_triage, name, None)
                self.assertTrue(callable(func), f"{name} is missing")
                self.assertIn(gap_id, inspect.getdoc(func) or "")

    def test_intentional_skip_is_still_covered_by_the_canonical_parser(self):
        """G-0836: analyse_lnk remains the one LNK implementation."""
        from garbage_intel.modules.legacy_formats import analyse_lnk

        self.assertTrue(callable(analyse_lnk))
        doc = (ROOT / "docs" / "W3_17C.md").read_text(encoding="utf-8")
        self.assertIn(SKIPPED_ID, doc)
        self.assertIn("analyse_lnk", doc)

    def test_doc_and_test_files_cover_every_id(self):
        """(b)+(c): canonical doc and 32-test suite mention all 16 IDs."""
        doc = (ROOT / "docs" / "W3_17C.md").read_text(encoding="utf-8")
        suite = (ROOT / "tests" / "test_w3_17c.py").read_text(encoding="utf-8")
        for gap_id in list(REQUIRED_IDS) + [SKIPPED_ID]:
            with self.subTest(id=gap_id):
                self.assertIn(gap_id, doc)
                # The canonical suite names its test classes G08xx (no dash).
                self.assertIn(gap_id.replace("-", ""), suite)
        self.assertGreaterEqual(suite.count("def test_"), 32)

    def test_unified_collision_renames_are_preserved(self):
        """w3-fix-conflicts: 17c helpers keep their ``__w3_17c`` suffix."""
        for symbol in RENAMED:
            with self.subTest(symbol=symbol):
                self.assertTrue(hasattr(static_triage, symbol), f"{symbol} lost")
        self.assertEqual(static_triage.MAX_INPUT_BYTES__w3_17c, 8 * 1024 * 1024)
        for name in static_triage.__all__:
            with self.subTest(export=name):
                self.assertTrue(hasattr(static_triage, name), f"__all__ entry {name} missing")

    def test_module_is_offline_stdlib_only(self):
        """(d): no network/subprocess/dynamic-execution imports or calls."""
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imports: set[str] = set()
        calls: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                calls.add(node.func.id)
        self.assertFalse(imports & FORBIDDEN_IMPORTS, imports & FORBIDDEN_IMPORTS)
        self.assertFalse(calls & FORBIDDEN_CALLS, calls & FORBIDDEN_CALLS)

    def test_non_objective_markers_are_structural(self):
        """(e): advisory signals, no verdict, no execution or stored bytes."""
        self.assertTrue(static_triage.html_event_handlers(b"<p>notes</p>")["not_executed"])
        self.assertTrue(static_triage.iso_boot_autorun.__doc__.find("nothing is booted") >= 0)
        checks = static_triage.compare_scanner_results(
            [{"scanner": "A", "verdict": "infected"}, {"scanner": "B", "verdict": "clean"}]
        )
        self.assertIsNone(checks["winner"])
        self.assertTrue(checks["conflicting"])
        coverage = static_triage.static_coverage_report({})
        joined = " ".join(coverage["not_examined"]).lower()
        for term in ("not executed", "network", "extracted", "carved", "decrypted", "verdict"):
            self.assertIn(term, joined)
        self.assertFalse(static_triage.hash_reference(sha256="a" * 64)["bytes_stored"])
        self.assertTrue(static_triage.open_warnings("report.pdf")["not_opened"])

    def test_g0840_empty_benign_corpus_is_rejected_not_allowed_false(self):
        """Closed gap: the doc now matches the ValidationError contract."""
        with self.assertRaises(ValidationError):
            static_triage.validate_yara_for_bulk(RULES, benign={})
        allowed = static_triage.validate_yara_for_bulk(RULES, benign={"plain": b"nothing relevant"})
        self.assertTrue(allowed["allowed"])
        blocked = static_triage.validate_yara_for_bulk(RULES, benign={"hit": b"hello"})
        self.assertFalse(blocked["allowed"])

    def test_g0835_srcdoc_is_declared_as_a_lead_and_preview_is_bounded(self):
        """Closed coverage gap: inline documents are reported, never parsed."""
        result = static_triage.html_event_handlers(
            b'<iframe srcdoc="' + b"<script>alert(1)</script>" * 20 + b'"></iframe>'
        )
        self.assertEqual(result["inline_documents"], 1)
        self.assertEqual(result["event_handlers"][0]["kind"], "inline-document")
        self.assertLessEqual(len(result["event_handlers"][0]["value_preview"]), 200)
        self.assertTrue(result["not_executed"])
        json.dumps(result)

    def test_nominal_scenarios_are_json_serializable(self):
        """(c): every no-argument-safe entry point returns a bounded report."""
        reports = [
            static_triage.html_event_handlers(b"<html><body>notes</body></html>"),
            static_triage.yara_rule_metadata(RULES),
            static_triage.approved_yara_scan(RULES, approved=["sample"], data=b"hello"),
            static_triage.validate_yara_for_bulk(RULES, benign={"plain": b"notes"}),
            static_triage.separate_signals({}),
            static_triage.import_clamav_result({"status": "clean"}),
            static_triage.compare_scanner_results([{"scanner": "A", "verdict": "clean"}]),
            static_triage.static_indicator_catalog("iso"),
            static_triage.manual_review_regions({}),
            static_triage.static_coverage_report({}),
            static_triage.hash_reference(b"hello"),
            static_triage.check_parser_false_positives(static_triage.html_event_handlers),
            static_triage.open_warnings("notes.txt"),
        ]
        for report in reports:
            with self.subTest(report=report.get("format", type(report).__name__)):
                self.assertIsInstance(report, dict)
                json.dumps(report)


if __name__ == "__main__":
    unittest.main()
