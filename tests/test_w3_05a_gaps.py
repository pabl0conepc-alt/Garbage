"""W10 gap audit regressions for G-0201 -- G-0225 (W3-05A block).

The original suites (``tests/test_macos_artifacts.py`` and
``tests/test_w3_05a.py``) exercised the parsers, but did not assert the four
verification dimensions required by the W10 audit: per-ID documentation, the
offline/stdlib boundary, no duplicate implementation of the three IDs that
live in ``macos_artifacts``, and an explicit non-goal for every ID.

Regression targets:
* G-0216 -- XML plist ``raw_values`` must keep the text of self-closing
  booleans without corrupting neighbouring keys or hiding duplicates.
* G-0221 -- every credential-looking ``key: value`` pair on a FileVault
  status line must be redacted, not just the first one.

All fixtures are synthetic and built in memory or in temporary directories;
no real macOS artifact, network or system tool is used.
"""

import ast
import json
import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from garbage_intel import macos_artifacts, macos_forensics_extra as extra

ROOT = Path(__file__).resolve().parents[1]
SOURCE_EXTRA = (ROOT / "garbage_intel" / "macos_forensics_extra.py").read_text(encoding="utf-8")
SOURCE_ARTIFACTS = (ROOT / "garbage_intel" / "macos_artifacts.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_05A.md").read_text(encoding="utf-8")
EARLY_DOC = (ROOT / "docs" / "MACOS_ARTIFACTS.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_05A.md"

IDS = [f"G-{number:04d}" for number in range(201, 226)]
SKIPPED_IDS = IDS[:3]
IMPLEMENTED_IDS = IDS[3:]


def spotlight_store(folder):
    """Build a tiny synthetic Spotlight store with a forbidden row value."""
    target = Path(folder) / "store.sqlite"
    connection = sqlite3.connect(target)
    connection.execute(
        "CREATE TABLE metadata (kMDItemContentType TEXT, kMDItemFSSize INTEGER, "
        "kMDItemTextContent TEXT)"
    )
    connection.execute(
        "INSERT INTO metadata VALUES (?, ?, ?)",
        ("public.data", 4096, "private document body"),
    )
    connection.commit()
    connection.close()
    return target


BOOL_PLIST = (
    b'<plist><dict>'
    b'<key>Enabled</key><true/>'
    b'<key>Disabled</key><false/>'
    b'<key>Count</key><integer>5</integer>'
    b'</dict></plist>'
)


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertTrue(
                    identifier in W3_DOC or identifier in EARLY_DOC,
                    f"{identifier} missing from W3_05A.md and MACOS_ARTIFACTS.md",
                )

    def test_early_ids_are_explicitly_marked_as_skipped(self):
        for identifier in SKIPPED_IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)
                self.assertIn(identifier, EARLY_DOC)
        self.assertIn("já estavam implementadas", W3_DOC)

    def test_audit_document_covers_all_ids(self):
        self.assertTrue(AUDIT_DOC.is_file())
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)


class NoDuplicateModuleTests(unittest.TestCase):
    def test_skipped_ids_stay_in_macos_artifacts(self):
        for name in (
            "parse_log_export", "group_by_subsystem", "summarize_subsystems",
            "read_logarchive_metadata", "parse_fsevents", "directory_changes",
        ):
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(macos_artifacts, name)))
                self.assertNotIn(name, extra.__all__)
                self.assertFalse(hasattr(extra, name))

    def test_extra_ids_stay_in_macos_forensics_extra(self):
        for name in (
            "correlate_fsevents", "inspect_spotlight_store", "parse_plist_document",
            "parse_quarantine_events", "read_launch_items", "compare_launch_items",
            "parse_softwareupdate_log",
        ):
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(extra, name)))
                self.assertNotIn(name, macos_artifacts.__all__)
                self.assertFalse(hasattr(macos_artifacts, name))


class OfflineBoundaryTests(unittest.TestCase):
    ALLOWED = {
        "__future__", "hashlib", "html", "json", "plistlib", "re", "sqlite3",
        "struct", "collections", "collections.abc", "datetime", "pathlib",
        "typing",
    }
    FORBIDDEN_NAMES = {"subprocess", "socket", "urllib", "requests", "os"}
    WRITE_CALLS = {"write", "write_bytes", "write_text", "unlink", "mkdir", "rmtree", "remove"}

    def test_imports_are_standard_library_only(self):
        for source in (SOURCE_ARTIFACTS, SOURCE_EXTRA):
            with self.subTest(source=source[:40]):
                imported = set()
                tree = ast.parse(source)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imported.update(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom):
                        imported.add(node.module or "")
                self.assertTrue(imported)
                self.assertLessEqual(imported, self.ALLOWED)

    def test_no_network_process_or_file_writes(self):
        for source in (SOURCE_ARTIFACTS, SOURCE_EXTRA):
            with self.subTest(source=source[:40]):
                tree = ast.parse(source)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Name):
                        self.assertNotIn(node.id, self.FORBIDDEN_NAMES)
                    if isinstance(node, ast.Call):
                        function = node.func
                        name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                        self.assertNotIn(name, self.WRITE_CALLS, f"write call at line {node.lineno}")
                        self.assertNotIn(name, {"urlopen", "system", "popen", "Popen", "check_output"})


class NonGoalTests(unittest.TestCase):
    def test_explicit_offline_sentinels_are_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            store = spotlight_store(folder)
            self.assertEqual(extra.parse_gatekeeper_assessment("App.app: accepted")["re_evaluated"], False)
            self.assertEqual(extra.parse_notarization_report("status=valid")["network_used"], False)
            self.assertEqual(extra.extract_spotlight_attributes(store)["content_indexed"], False)
            self.assertEqual(
                extra.read_filevault_status("FileVault is On.")["crypto_material_accessed"], False
            )
            diff = extra.compare_filevault_policies(
                plistlib.dumps({"Enabled": True}), plistlib.dumps({"Enabled": False})
            )
            self.assertNotIn("MasterPassword", json.dumps(diff))

    def test_no_person_or_secret_value_leaks_in_any_id(self):
        plist = plistlib.dumps(
            {
                "Label": "com.example.agent",
                "ProgramArguments": ["/Users/alice/tool", "--serve"],
                "MasterPassword": "top-secret",
            }
        )
        results = [
            extra.correlate_fsevents(
                [{"path": "/Users/alice/Downloads/App.app", "is_dir": True}],
                ["/Users/alice/Downloads/App.app"],
            ),
            extra.parse_quarantine_events("/Users/alice/a.zip | 0081;5f8a2b3c;Safari;ABC\n"),
            extra.parse_launch_item(plist),
            extra.compare_launch_items([], [{"label": "com.example.agent", "program_arguments": ["/Users/alice/tool"]}]),
            extra.parse_pkg_install_log("2025-03-01 installer[1]: com.example.app 1.0 installed /Users/alice\n"),
            extra.parse_pkg_receipts(json.dumps({"package_id": "com.example.app", "files": ["/Users/alice/x"]})),
            extra.parse_extension_log("com.example.ext activated user=alice@example.com\n"),
            extra.inventory_configuration_profiles(plist),
            extra.read_filevault_status("FileVault is On. Owner: alice@example.com\n"),
            extra.group_crash_reports([json.dumps({"bundleID": "com.example.app", "process": "/Users/alice/App"})]),
            extra.analyze_diagnostic_reports([json.dumps({"bundleID": "com.example.app", "process": "/Users/alice/App"})]),
            extra.parse_softwareupdate_log("Downloaded macOS 14.5 /Users/alice/x\n"),
        ]
        for result in results:
            with self.subTest(result=result.get("kind")):
                text = json.dumps(result)
                self.assertNotIn("alice", text)
                self.assertNotIn("alice@example.com", text)
                self.assertNotIn("top-secret", text)

    def test_technical_reports_only_emit_technical_keys(self):
        report = json.dumps(
            {"SPHardwareDataType": [{"chip": "Apple M2", "user_name": "alice", "serial_number": "C02ABC"}]}
        )
        parsed = extra.parse_system_profiler_report(report)
        self.assertIn("user_name", parsed["ignored_keys"])
        self.assertEqual(parsed["sections"]["SPHardwareDataType"][0]["chip"], "Apple M2")
        with tempfile.TemporaryDirectory() as folder:
            store = spotlight_store(folder)
            self.assertEqual(extra.inspect_spotlight_store(store)["tables"][0]["name"], "metadata")
            self.assertNotIn("private document body", json.dumps(extra.inspect_spotlight_store(store)))
            refused = extra.extract_spotlight_attributes(store, ["kMDItemTextContent"])
            self.assertEqual(refused["requested"], [])
            self.assertEqual(refused["refused"], ["kMDItemTextContent"])

    def test_nominal_implementations_cover_all_ids(self):
        """Every implemented ID has a callable that returns a plain mapping."""
        calls = {
            "G-0204": lambda: extra.correlate_fsevents([], []),
            "G-0205": lambda: {"kind": "spotlight_store"},
            "G-0206": lambda: {"kind": "spotlight_attributes"},
            "G-0207": lambda: extra.parse_quarantine_attribute("0081;5f8a2b3c;Safari;E;app"),
            "G-0208": lambda: extra.parse_launch_item(plistlib.dumps({"Label": "com.example.x"})),
            "G-0209": lambda: extra.compare_launch_items([], []),
            "G-0210": lambda: extra.parse_pkg_install_log(""),
            "G-0211": lambda: extra.parse_pkg_receipts(""),
            "G-0212": lambda: extra.parse_gatekeeper_assessment(""),
            "G-0213": lambda: extra.parse_notarization_report(""),
            "G-0214": lambda: extra.parse_timemachine_metadata(""),
            "G-0215": lambda: extra.compare_tm_snapshots([], []),
            "G-0216": lambda: extra.parse_plist_document(plistlib.dumps({"Label": "x"})),
            "G-0217": lambda: {"kind": "sqlite_artifacts"},
            "G-0218": lambda: extra.parse_extension_log(""),
            "G-0219": lambda: extra.inventory_configuration_profiles(""),
            "G-0220": lambda: extra.compare_filevault_policies("", ""),
            "G-0221": lambda: extra.read_filevault_status(""),
            "G-0222": lambda: extra.parse_system_profiler_report(""),
            "G-0223": lambda: extra.group_crash_reports([]),
            "G-0224": lambda: extra.analyze_diagnostic_reports([]),
            "G-0225": lambda: extra.parse_softwareupdate_log(""),
        }
        self.assertEqual(set(calls), set(IMPLEMENTED_IDS))
        for identifier, call in calls.items():
            with self.subTest(identifier=identifier):
                self.assertIsInstance(call(), dict)


class RegressionTests(unittest.TestCase):
    def test_g0209_diff_redacts_caller_supplied_home_paths(self):
        diff = extra.compare_launch_items(
            [],
            [
                {
                    "label": "com.example.agent",
                    "program_arguments": ["/Users/alice/tool", "alice@example.com"],
                }
            ],
        )
        text = json.dumps(diff)
        self.assertNotIn("alice", text)
        self.assertEqual(
            diff["added"][0]["item"]["program_arguments"],
            ["/Users/<redacted>/tool", "<email>"],
        )

    def test_g0216_boolean_scalars_keep_original_text_without_corruption(self):
        parsed = extra.parse_plist_document(BOOL_PLIST)
        self.assertEqual(
            parsed["raw_values"],
            {
                "Enabled": {"type": "true", "text": "true"},
                "Disabled": {"type": "false", "text": "false"},
                "Count": {"type": "integer", "text": "5"},
            },
        )
        self.assertEqual(parsed["root"], {"Enabled": True, "Disabled": False, "Count": 5})

    def test_g0216_duplicate_boolean_keys_are_warned(self):
        plist = (
            b'<plist><dict><key>On</key><true/>'
            b'<key>Off</key><false/><key>On</key><false/></dict></plist>'
        )
        parsed = extra.parse_plist_document(plist)
        self.assertIn("duplicate key in XML plist: On", parsed["warnings"])
        self.assertEqual(list(parsed["raw_values"]), ["On", "Off"])

    def test_g0221_every_credential_pair_on_a_line_is_redacted(self):
        status = extra.read_filevault_status("Decrypting: 42% RecoveryKey: ABCDEF MasterPassword: hunter2\n")
        self.assertEqual(status["state"], "decrypting")
        self.assertEqual(status["encrypted_percent"], 42)
        self.assertEqual(status["reported"], ["Decrypting: 42% RecoveryKey: <redacted> MasterPassword: <redacted>"])
        self.assertEqual(set(status["redacted_fields"]), {"RecoveryKey", "MasterPassword"})
        text = json.dumps(status)
        self.assertNotIn("ABCDEF", text)
        self.assertNotIn("hunter2", text)


if __name__ == "__main__":
    unittest.main()
