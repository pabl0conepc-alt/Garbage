"""W10 gap audit regressions for G-0101 -- G-0117 (W3-03A block).

The original W3-03A suite exercised parsers but did not assert four verification
dimensions required by the W10 audit: per-ID documentation, the offline/stdlib
boundary, no duplicate implementation of the three IDs already present in
``windows_artifacts``, and an explicit non-goal note for every implemented ID.
All fixtures are synthetic and built in memory; nothing is read from disk by
the module under test.

Regression targets:
* G-0107 -- ``summarize_firewall()`` must return ``notes`` like every other
  public function in the module (documented contract in docs/W3_03A.md).
* G-0115 -- ``parse_shell_item_list()`` must state the shellbag non-goal
  directly, without relying on ``reconstruct_shellbags()``.
"""

import ast
import inspect
import pathlib
import struct
import unittest

from garbage_intel import windows_artifacts, windows_forensics as wf
from tests.test_w3_03a import HiveBuilder, prefetch_file

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "windows_forensics.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_03A.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_03A.md"

IDS = [f"G-{number:04d}" for number in range(101, 118)]
SKIPPED_IDS = IDS[:3]
IMPLEMENTED_IDS = IDS[3:]


def minimal_lnk() -> bytes:
    data = bytearray(0x4C)
    struct.pack_into("<I", data, 0, 0x4C)
    data[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    return bytes(data)


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)

    def test_skipped_ids_are_explicitly_marked_as_skipped(self):
        for identifier in SKIPPED_IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(f"| {identifier} | **pulado** |", W3_DOC)

    def test_audit_document_covers_all_ids(self):
        self.assertTrue(AUDIT_DOC.is_file())
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)


class NoDuplicateModuleTests(unittest.TestCase):
    def test_skipped_ids_stay_in_windows_artifacts(self):
        for name in ("extract_event_records", "channel_from_filename", "correlate_boot_events"):
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(windows_artifacts, name)))
                self.assertNotIn(name, wf.__all__)
                self.assertFalse(hasattr(wf, name))

    def test_skipped_ids_keep_their_non_goal_notes(self):
        self.assertIn("no file name supplied", " ".join(windows_artifacts.channel_from_filename(None)["notes"]))
        self.assertIn(
            "no known boot/shutdown Event ID",
            " ".join(windows_artifacts.correlate_boot_events([])["notes"]),
        )


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed = {
            "__future__",
            "csv",
            "io",
            "json",
            "re",
            "struct",
            "collections",
            "collections.abc",
            "datetime",
            "typing",
        }
        tree = ast.parse(SOURCE)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_files_network_or_processes(self):
        forbidden_calls = {"open", "urlopen", "system", "popen", "Popen", "run", "check_output"}
        forbidden_names = {"socket", "subprocess", "urllib", "requests", "shutil", "pathlib"}
        tree = ast.parse(SOURCE)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                function = node.func
                name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                self.assertNotIn(name, forbidden_calls, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden name at line {node.lineno}")


class NotesAndNonGoalsTests(unittest.TestCase):
    def setUp(self):
        self.hive = HiveBuilder().build()
        self.empty_hive = wf.read_hive(self.hive)
        self.entries = {
            "detect_record_gaps": ([],),
            "analyse_log_clearing": ([],),
            "categorise_defender_events": ([],),
            "parse_firewall_w3c": ("",),
            "summarize_firewall": ([],),
            "parse_prefetch": (prefetch_file(),),
            "compare_prefetch_inventory": ([], []),
            "read_hive": (self.hive,),
            "parse_amcache": (self.empty_hive,),
            "parse_appcompat_cache": (b"\x00" * 8,),
            "parse_srum_export": ("",),
            "summarize_srum": ([],),
            "parse_destlist": (b"\x00" * 8,),
            "parse_custom_destinations": (b"\x00" * 8,),
            "parse_jump_list": (b"\x00" * 8,),
            "parse_lnk": (minimal_lnk(),),
            "parse_shell_item_list": (b"",),
            "reconstruct_shellbags": ({},),
            "parse_shellbags_from_hive": (self.empty_hive,),
            "compare_hive_snapshots": (self.empty_hive, self.empty_hive),
            "list_run_keys": (self.empty_hive,),
        }

    def test_every_public_function_returns_notes(self):
        self.assertEqual(set(self.entries), set(wf.__all__) - {
            "ArtifactFormatError", "LOG_CLEAR_EVENT_IDS", "DEFENDER_EVENT_CATEGORIES"
        })
        for name, arguments in self.entries.items():
            with self.subTest(function=name):
                result = getattr(wf, name)(*arguments)
                self.assertIsInstance(result, dict)
                self.assertIsInstance(result.get("notes"), list)

    def test_g0107_summary_declares_its_limit(self):
        notes = " ".join(wf.summarize_firewall([])["notes"])
        self.assertIn("missing log rows", notes)
        self.assertIn("not by themselves proof of compromise", notes)
        with_unknown = wf.summarize_firewall([{}])
        self.assertIn("(unknown)", with_unknown["by_action"])
        self.assertTrue(any("(unknown)" in note for note in with_unknown["notes"]))

    def test_g0115_shell_item_chain_declares_its_limit(self):
        notes = " ".join(wf.parse_shell_item_list(b"")["notes"])
        self.assertIn("not access times or proof of browsing", notes)

    def test_each_implemented_id_states_a_non_goal(self):
        expectations = {
            "G-0104": (wf.detect_record_gaps([]), "not proof of log clearing"),
            "G-0105": (wf.analyse_log_clearing([]), "does not prove logs were never cleared"),
            "G-0106": (wf.categorise_defender_events([{"event_id": 1116}]), "indicative"),
            "G-0107": (wf.parse_firewall_w3c("#Fields: date time action\n2024-03-01 10:00:00 ALLOW\n"), "not by themselves an infection"),
            "G-0108": (wf.parse_prefetch(prefetch_file()), "not proof of who ran an application"),
            "G-0109": (wf.compare_prefetch_inventory([], []), "does not establish execution"),
            "G-0110": (wf.parse_amcache(self.empty_hive), "not proof of execution or current presence"),
            "G-0111": (wf.parse_appcompat_cache(b"\x00" * 8), "not standalone proof"),
            "G-0112": (wf.parse_srum_export("application,timestamp\n"), "ESE databases are not parsed"),
            "G-0113": (wf.parse_destlist(b"\x00" * 8), "not proof that a person opened it"),
            "G-0114": (wf.parse_lnk(minimal_lnk()), "not proof of target execution"),
            "G-0115": (wf.parse_shell_item_list(b""), "not access times or proof of browsing"),
            "G-0116": (wf.compare_hive_snapshots(self.empty_hive, self.empty_hive), "does not identify the process"),
            "G-0117": (wf.list_run_keys(self.empty_hive), "not proof that the program ran"),
        }
        self.assertEqual(set(expectations), set(IMPLEMENTED_IDS))
        for identifier, (result, fragment) in expectations.items():
            with self.subTest(identifier=identifier):
                self.assertIn(fragment, " ".join(result["notes"]))

    def test_public_api_is_not_accidentally_extended(self):
        self.assertIn("summarize_firewall", wf.__all__)
        self.assertNotIn("extract_event_records", wf.__all__)


if __name__ == "__main__":
    unittest.main()
