"""W10 gap-closing regressions for the G-0935..G-0950 hunting workbench.

The wave-3 suite (``tests/test_w3_19c.py``) exercised behaviour but not the
four W10 verification dimensions: per-ID documentation, the offline/stdlib
boundary, preservation of the public API and an explicit non-goal per ID.
This module adds those audits plus regressions for the five gaps found while
closing the block (export/replay limits, fixture pinning and strict JSON
loading). All fixtures are synthetic and live in temporary directories; no
network, process, database or protected document is touched.
"""

from __future__ import annotations

import ast
import json
import re
import tempfile
import unittest
from pathlib import Path

from garbage_intel import hunt_workbench as hw

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "hunt_workbench.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_19C.md").read_text(encoding="utf-8")
GAP_DOC_PATH = ROOT / "docs" / "W10_GAP_19C.md"
TEST_SOURCES = (
    (ROOT / "tests" / "test_w3_19c.py").read_text(encoding="utf-8"),
    (ROOT / "tests" / "test_w10_gap_19c.py").read_text(encoding="utf-8"),
)
IDS = [f"G-{number:04d}" for number in range(935, 951)]

ALLOWED_IMPORTS = {
    "__future__", "collections", "dataclasses", "datetime", "difflib",
    "hashlib", "ipaddress", "json", "pathlib", "re", "secrets", "time",
    "tracemalloc", "typing", "zoneinfo",
}
FORBIDDEN_CALLS = {
    "eval", "exec", "system", "popen", "Popen", "check_output",
    "urlopen", "request", "connect", "execute", "commit",
}
# ``re.compile`` is a static regex cache, not builtin dynamic compilation.
DYNAMIC_BUILTINS = {"compile"}


def _tested_numbers(source: str) -> set[int]:
    """Expand both ``test_g0942`` and ``test_g0938_to_g0941`` style names."""
    found: set[int] = set()
    for match in re.finditer(r"test_g(\d{4})(?:_to_g(\d{4}))?", source):
        start = int(match.group(1))
        end = int(match.group(2) or match.group(1))
        found.update(range(start, end + 1))
    return found


class CoverageAuditTests(unittest.TestCase):
    def test_every_id_is_documented_in_w3_and_in_the_gap_doc(self):
        self.assertTrue(GAP_DOC_PATH.is_file())
        gap_text = GAP_DOC_PATH.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)
                self.assertIn(identifier, gap_text)

    def test_every_id_has_a_nominal_regression_or_original_test(self):
        covered: set[int] = set()
        for source in TEST_SOURCES:
            covered.update(_tested_numbers(source))
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(int(identifier[2:]), covered)

    def test_gap_doc_records_all_five_verification_columns(self):
        text = GAP_DOC_PATH.read_text(encoding="utf-8")
        for marker in ("I", "D", "T", "O", "N"):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)
        self.assertIn("W3_19C.md", text)
        self.assertIn("hunt_workbench.py", text)
        self.assertIn("test_w3_19c.py", text)


class OfflineBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(SOURCE)

    def test_imports_are_stdlib_only(self):
        imported: set[str] = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
        self.assertTrue(imported)
        self.assertLessEqual(imported, ALLOWED_IMPORTS)

    def test_no_network_process_database_or_dynamic_execution(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, {"subprocess", "socket", "urllib", "sqlite3"})
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                self.assertNotIn(name, FORBIDDEN_CALLS, f"call at line {node.lineno}")
                if isinstance(func, ast.Name):
                    self.assertNotIn(name, DYNAMIC_BUILTINS, f"call at line {node.lineno}")
                if name == "open":
                    self.assertEqual([arg.value for arg in node.args[1:2]], ["rb"])

    def test_query_text_is_inert_and_never_evaluated(self):
        self.assertNotIn("eval(", SOURCE)
        self.assertNotIn("exec(", SOURCE)
        for template in hw.TEMPLATES:
            with self.subTest(template=template.template_id):
                self.assertNotIn("import ", template.query)
                self.assertNotIn("subprocess", template.query)
                self.assertNotIn("os.system", template.query)
        text = hw.render_markdown_notebook(
            "t", "source in (sysmon) AND event_id = 1", {"n": 1}, ["limite"], "conclusao"
        )
        self.assertIn("## Consulta", text)
        self.assertNotIn("executed=True", text)


class NonGoalTests(unittest.TestCase):
    def test_public_api_of_the_wave_3_block_is_preserved(self):
        for name in (
            "WorkbenchEvent", "IndexEntry", "build_heatmap", "compare_equivalent_days",
            "ExportPolicy", "apply_export_policy", "export_hunt_records",
            "aggregate_export", "get_template", "NetworkBaseline",
            "run_absence_hunt", "render_markdown_notebook", "VersionedQuery",
            "replay_on_fixture", "compare_parser_results", "measure_query_cost",
            "add_index_entry", "search_index", "index_from_templates",
        ):
            with self.subTest(name=name):
                self.assertIn(name, hw.__all__)
                self.assertTrue(hasattr(hw, name))

    def test_exports_do_not_attribute_people_or_emit_raw_identifiers(self):
        record = {"user_name": "alice", "dst_ip": "10.0.0.9", "event": {"count": 1}}
        cleaned, hidden = hw.apply_export_policy(record, hw.ExportPolicy())
        self.assertEqual(hidden, 2)
        self.assertNotIn("alice", json.dumps(cleaned))
        self.assertNotIn("10.0.0.9", json.dumps(cleaned))
        aggregate = hw.aggregate_export([record], ["event", "count"]).to_dict()
        self.assertFalse(aggregate["raw_payload_included"])
        self.assertNotIn("alice", json.dumps(aggregate))
        self.assertNotIn("10.0.0.9", json.dumps(aggregate))


class GapRegressionTests(unittest.TestCase):
    def test_g0937_export_honours_the_documented_one_mib_cap(self):
        normal = hw.export_hunt_records([{"event": "ok"}])
        self.assertTrue(normal["raw_payload_filtered"])
        huge = [{"note": "x" * (1024 * 1024 + 16)}]
        with self.assertRaises(hw.WorkbenchError):
            hw.export_hunt_records(huge)

    def test_g0949_aggregate_honours_the_five_thousand_row_cap(self):
        records = [{"bucket": f"b{index}"} for index in range(hw.MAX_ROWS + 1)]
        with self.assertRaises(hw.WorkbenchError):
            hw.aggregate_export(records, ["bucket"])

    def test_g0945_from_json_rejects_tampered_or_malformed_history(self):
        store = hw.new_versioned_query("q1")
        version = hw.add_query_version(store, "count event_id = 1", "initial")
        raw = json.loads(store.to_json())
        self.assertEqual(hw.query_history(hw.VersionedQuery.from_json(json.dumps(raw)))[0].digest, version.digest)

        tampered = json.loads(store.to_json())
        tampered["versions"][0]["digest"] = "0" * 64
        with self.assertRaises(hw.WorkbenchError):
            hw.VersionedQuery.from_json(json.dumps(tampered))

        non_contiguous = json.loads(store.to_json())
        non_contiguous["versions"][0]["version"] = 2
        with self.assertRaises(hw.WorkbenchError):
            hw.VersionedQuery.from_json(json.dumps(non_contiguous))

        for bad in ('{"version": 1, "query_id": "q", "versions": "x"}',
                    '{"version": 1, "query_id": "q", "versions": [1]}',
                    '{"version": 1, "query_id": "q", "versions": [{"version": 1}]}'):
            with self.subTest(bad=bad):
                with self.assertRaises(hw.WorkbenchError):
                    hw.VersionedQuery.from_json(bad)

    def test_g0946_first_replay_pins_the_fixture_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.log"
            path.write_bytes(b"line one\nline two\n")
            fixture = hw.hash_fixture(path, "fixture-1")
            store = hw.new_versioned_query("q1")
            hw.add_query_version(store, "count event_id = 1", "initial")
            self.assertEqual(store.versions[0].fixture_digest, "")

            calls: list[int] = []

            def executor(pinned_version, fixed):
                calls.append(pinned_version.version)
                return {"lines": 2}

            first = hw.replay_on_fixture(store, "q1", 1, fixture, executor)
            self.assertTrue(first.ok)
            self.assertEqual(store.versions[0].fixture_digest, fixture.sha256)

            path.write_bytes(b"TAMPERED\n")
            changed = hw.hash_fixture(path, "fixture-1")
            second = hw.replay_on_fixture(store, "q1", 1, changed, executor)
            self.assertFalse(second.same_bytes)
            self.assertFalse(second.ok)
            self.assertEqual(second.expected_digest, fixture.sha256)
            self.assertEqual(calls, [1])

            restored = hw.VersionedQuery.from_json(store.to_json())
            third = hw.replay_on_fixture(restored, "q1", 1, changed, executor)
            self.assertFalse(third.ok)
            self.assertEqual(calls, [1])

    def test_g0950_from_json_rejects_malformed_entries(self):
        index = hw.HuntIndex()
        hw.add_index_entry(index, "Firewall rules", ["windows", "firewall"], entry_id="e1")
        raw = json.loads(index.to_json())
        self.assertEqual(hw.HuntIndex.from_json(json.dumps(raw)).entries[0].entry_id, "e1")

        for bad in (
            '{"version": 1, "entries": "x"}',
            '{"version": 1, "entries": [1]}',
            '{"version": 1, "entries": [{"entry_id": "e"}]}',
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(hw.WorkbenchError):
                    hw.HuntIndex.from_json(bad)

        # An empty index is a valid persisted state and must still round-trip.
        self.assertEqual(hw.HuntIndex.from_json(hw.HuntIndex().to_json()).entries, [])


if __name__ == "__main__":
    unittest.main()
