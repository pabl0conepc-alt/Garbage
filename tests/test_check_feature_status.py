"""The backlog ledger must keep pointing at code that exists."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "check_feature_status", REPO_ROOT / "tools" / "check_feature_status.py"
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.ledger = json.loads(checker.LEDGER.read_text(encoding="utf-8"))

    def test_every_existing_claim_cites_live_files_and_symbols(self):
        problems = checker.check_ledger(self.ledger, "existing")
        self.assertEqual(problems, [], "\n".join(f"{p['reason']}: {p['capability']}: {p['detail']}" for p in problems))

    def test_statuses_are_known_and_counts_match(self):
        caps = self.ledger["capabilities"]
        self.assertTrue(all(entry["status"] in checker.STATUSES for entry in caps.values()))
        self.assertEqual(sum(self.ledger["counts"].values()), len(caps))
        self.assertEqual(self.ledger["counts"], {k: v for k, v in checker.summary(self.ledger).items() if v})

    def test_every_capability_maps_back_to_backlog_lines(self):
        for name, entry in self.ledger["capabilities"].items():
            with self.subTest(capability=name):
                self.assertTrue(entry["backlog"], "no backlog line numbers")
                for item in entry["backlog"]:
                    self.assertRegex(item, r"^\d+(-\d+)?$")


class EvidenceParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "mod.py").write_text(
            "class Thing:\n    pass\n\ndef do_it():\n    return 1\n\nLIMIT = 3\n", encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_symbols_after_a_path_are_checked_in_that_file(self):
        result = checker.check_evidence("`pkg/mod.py:4` `do_it`, `Thing`, `LIMIT`", self.root)
        self.assertEqual(result["missing_symbols"], [])
        result = checker.check_evidence("`pkg/mod.py` (`do_it`, `gone`)", self.root)
        self.assertEqual(result["missing_symbols"], ["pkg/mod.py::gone"])

    def test_symbol_followed_by_its_path_in_parentheses(self):
        result = checker.check_evidence("`do_it` (`pkg/mod.py:4`); `vanished` (`pkg/mod.py:9`)", self.root)
        self.assertEqual(result["missing_symbols"], ["pkg/mod.py::vanished"])

    def test_missing_and_escaping_paths_are_reported(self):
        result = checker.check_evidence("`pkg/nope.py` `do_it`; `../outside.py`", self.root)
        self.assertEqual(result["missing_files"], ["pkg/nope.py", "../outside.py"])
        self.assertEqual(result["missing_symbols"], [])

    def test_ledger_reasons(self):
        ledger = {"capabilities": {
            "a": {"status": "existing", "evidence": "nothing cited"},
            "b": {"status": "existing", "evidence": "`pkg/mod.py` `missing_fn`"},
            "c": {"status": "planned", "evidence": ""},
            "d": {"status": "done", "evidence": ""},
        }}
        reasons = sorted((p["capability"], p["reason"]) for p in checker.check_ledger(ledger, "existing", self.root))
        self.assertEqual(reasons, [("a", "NO_EVIDENCE"), ("b", "MISSING_SYMBOL"), ("d", "UNKNOWN_STATUS")])


if __name__ == "__main__":
    unittest.main()
