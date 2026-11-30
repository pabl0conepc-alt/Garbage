"""W10 gap-audit regressions for G-0326 -- G-0350 (W3-07B block).

The original W3-07B suite exercised the helpers but did not assert four
verification dimensions required by the W10 audit: per-ID documentation, the
offline/stdlib boundary, no duplicate implementation in the neighbouring
``mobile_artifacts`` / ``mobile_diagnostics`` modules, and an explicit
non-goal sentinel for every implemented ID.

Regression targets (all grounded in docs/W3_07B.md "Limites e não-objetivos"):

* G-0327 -- ``compare_backups()`` now states that no file content is read and
  that the operation is read-only.
* G-0331 -- ``parse_app_inventory()`` now states that no personal content is
  inferred from a package inventory.
* G-0332 -- ``compare_mdm_policies()`` now states that declared policies are
  never applied or enforced.
* G-0333 -- a signature blob is reported as ``signed`` but never as
  ``signature_verified``; verification needs external trust material.

All fixtures are synthetic and built in memory (the only directory used is a
temporary, empty one). No real device, personal record or network endpoint is
involved.
"""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import mobile_artifacts, mobile_backup as mb, mobile_diagnostics
from tests.test_w3_07b import MANIFEST

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "mobile_backup.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_07B.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_07B.md"
ORIGINAL_TESTS = (ROOT / "tests" / "test_w3_07b.py").read_text(encoding="utf-8")

IDS = [f"G-{number:04d}" for number in range(326, 351)]
TEST_IDS = ["G-0348"]
STRUCTURAL_IDS = ["G-0349"]  # mask_report returns no metadata dict; verified structurally
IMPLEMENTED_IDS = [identifier for identifier in IDS if identifier not in TEST_IDS]

PUBLIC_NAMES = sorted(
    name
    for name, value in vars(mb).items()
    if not name.startswith("_")
    and callable(value)
    and getattr(value, "__module__", None) == mb.__name__
)


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)

    def test_audit_document_covers_all_ids(self):
        self.assertTrue(AUDIT_DOC.is_file())
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)

    def test_module_and_doc_state_the_offline_and_privacy_boundaries(self):
        self.assertIn("Limites e não-objetivos", W3_DOC)
        for fragment in (
            "não abre sockets", "não grava arquivos", "não há OCR",
            "sem inferência geográfica", "nunca grava o JSON",
        ):
            with self.subTest(fragment=fragment):
                self.assertTrue(any(fragment in line for line in W3_DOC.splitlines()))
        self.assertIn("performs no network I/O", mb.__doc__)
        self.assertIn("never writes to disk", mb.__doc__)

    def test_g0348_fuzz_suite_is_present(self):
        self.assertIn("g0348", ORIGINAL_TESTS.lower())
        self.assertIn("test_g0348_fuzz_synthetic_inputs_never_raise", ORIGINAL_TESTS)
        self.assertGreaterEqual(ORIGINAL_TESTS.count("    def test_"), 26)


class NoDuplicateModuleTests(unittest.TestCase):
    def test_block_helpers_are_defined_only_in_mobile_backup(self):
        # W8-FIX-01 canonicalised coverage_report as backup_coverage_report
        # and kept the old name as an alias: 28 public callables, 0 duplicates.
        self.assertEqual(len(PUBLIC_NAMES), 28)
        for name in PUBLIC_NAMES:
            with self.subTest(name=name):
                self.assertTrue(callable(getattr(mb, name)))
                for other in (mobile_artifacts, mobile_diagnostics):
                    value = vars(other).get(name)
                    self.assertFalse(
                        callable(value) and getattr(value, "__module__", None) == other.__name__,
                        f"{name} duplicated in {other.__name__}",
                    )

    def test_adjacent_blocks_stay_in_their_own_modules(self):
        self.assertIn("G-0304..G-0325", mobile_diagnostics.__doc__)
        self.assertIn("G-0326..G-0350", mb.__doc__)
        self.assertTrue(callable(mobile_artifacts.organize_bugreport))
        self.assertTrue(callable(mobile_diagnostics.parse_android_manifest))
        self.assertFalse(hasattr(mb, "parse_android_manifest"))
        self.assertFalse(hasattr(mb, "organize_bugreport"))


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed = {
            "errors",  # relative import: .errors.ValidationError
            "__future__",
            "base64",
            "binascii",
            "csv",
            "datetime",
            "hashlib",
            "io",
            "json",
            "pathlib",
            "plistlib",
            "re",
            "typing",
            "zoneinfo",
        }
        imported = set()
        for node in ast.walk(ast.parse(SOURCE)):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_network_process_or_write_operations(self):
        banned_bare_calls = {
            "urlopen", "urlretrieve", "create_connection", "socket",
            "system", "popen", "Popen", "check_output", "check_call",
            "eval", "exec", "compile",
        }
        # Unambiguous filesystem mutation methods (str.replace/re.compile are
        # legitimate here, so they are deliberately not treated as writes).
        write_methods = {
            "write_text", "write_bytes", "mkdir", "makedirs", "rmdir",
            "removedirs", "unlink", "rename", "touch", "chmod", "symlink_to",
        }
        path_receivers = {"entry", "directory", "root", "path"}
        for node in ast.walk(ast.parse(SOURCE)):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            bare = isinstance(function, ast.Name)
            name = function.id if bare else getattr(function, "attr", "")
            with self.subTest(line=node.lineno):
                if bare:
                    self.assertNotIn(name, banned_bare_calls)
                self.assertNotIn(name, write_methods)
                if not bare and name == "open":
                    modes = {
                        argument.value
                        for argument in node.args
                        if isinstance(argument, ast.Constant) and isinstance(argument.value, str)
                    }
                    self.assertTrue(modes)
                    self.assertLessEqual(modes, {"r", "rb", "rt"})
                if (
                    not bare
                    and name == "replace"
                    and getattr(function.value, "id", None) in path_receivers
                ):
                    self.fail("path mutation via replace() is not allowed")


class NonGoalSentinelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.empty_root = Path(temporary.name)

    def expectations(self) -> dict[str, tuple[dict, dict]]:
        return {
            "G-0326": (mb.parse_backup_info(MANIFEST), {"read_only": True}),
            "G-0327": (mb.compare_backups({}, {}), {"content_read": False, "read_only": True}),
            "G-0328": (mb.inspect_sqlite_bundle({}), {"sql_executed": False, "read_only": True}),
            "G-0329": (mb.parse_connectivity_report(""), {"addresses_returned": False, "read_only": True}),
            "G-0330": (mb.parse_mdm_log(""), {"read_only": True}),
            "G-0331": (mb.parse_app_inventory(""), {"personal_content_returned": False, "read_only": True}),
            "G-0332": (mb.compare_mdm_policies({}, {}), {"policies_applied": False, "read_only": True}),
            "G-0333": (mb.validate_mobileconfig({}), {"applied": False, "signature_verified": False}),
            "G-0334": (mb.inventory_vpn_profiles({}), {"server_hostnames_returned": False, "applied": False}),
            "G-0335": (mb.inventory_certificates(""), {"key_material_returned": False, "read_only": True}),
            "G-0336": (mb.parse_installation_records(""), {"read_only": True}),
            "G-0337": (
                mb.catalog_notifications("bundleID=com.example.app count=1\n", authorized=True),
                {"content_returned": False, "access_level": "metadata_only"},
            ),
            "G-0338": (mb.analyze_locale_timezone({}, []), {"geographic_inference": False}),
            "G-0339": (
                mb.summarize_location_metadata(""),
                {"coordinates_returned": False, "individual_tracking": False},
            ),
            "G-0340": (mb.coverage_report({}), {"read_only": True}),
            "G-0341": (mb.classify_access({}), {"decryption_attempted": False}),
            "G-0342": (
                mb.import_backup_readonly(self.empty_root),
                {"device_write_operations": 0, "network_operations": 0, "read_only": True},
            ),
            "G-0343": (mb.prepare_parser_context({}), {"device_writes": 0, "read_only": True}),
            "G-0344": (mb.supported_formats(), {"network_access": False, "device_access": "read_only_none"}),
            "G-0345": (mb.parse_network_config(""), {"credentials_returned": False, "network_operations": 0}),
            "G-0346": (mb.parse_sim_report(""), {"ocr_performed": False, "phone_numbers_returned": False}),
            "G-0347": (
                mb.parse_device_identity({}),
                {"unnecessary_identifiers_collected": False, "read_only": True},
            ),
            "G-0350": (
                json.loads(mb.export_mobile_results({})),
                {"device_writes": 0, "read_only": True},
            ),
        }

    def test_every_implemented_id_declares_a_non_goal(self):
        expectations = self.expectations()
        self.assertEqual(set(expectations) | set(STRUCTURAL_IDS), set(IMPLEMENTED_IDS))
        self.assertEqual(set(TEST_IDS), {"G-0348"})
        for identifier, (result, fields) in expectations.items():
            with self.subTest(identifier=identifier):
                self.assertIsInstance(result, dict)
                for key, expected in fields.items():
                    self.assertIn(key, result)
                    self.assertEqual(result[key], expected)

    def test_g0327_index_diff_reads_no_content(self):
        result = mb.compare_backups({"a": {"size": 1, "sha256": "x"}}, {})
        self.assertFalse(result["content_read"])
        self.assertTrue(result["read_only"])
        self.assertEqual(result["removed"], ["a"])

    def test_g0331_inventory_declares_no_personal_content(self):
        result = mb.parse_app_inventory("managed:\n  com.example.app 2.1\n")
        self.assertFalse(result["personal_content_returned"])
        self.assertTrue(result["read_only"])
        self.assertEqual(result["managed"][0]["package"], "com.example.app")

    def test_g0332_policy_diff_declares_no_application(self):
        result = mb.compare_mdm_policies(
            {"Restrictions": {"AllowCamera": True}}, {"Restrictions": {"AllowCamera": False}}
        )
        self.assertFalse(result["policies_applied"])
        self.assertTrue(result["read_only"])
        self.assertEqual(result["changed_count"], 1)

    def test_g0333_signature_presence_is_not_verification(self):
        result = mb.validate_mobileconfig(
            {
                "PayloadType": "Configuration",
                "PayloadVersion": 1,
                "PayloadContent": [],
                "Signature": "fictional-blob",
            }
        )
        self.assertTrue(result["signed"])
        self.assertFalse(result["signature_verified"])
        self.assertFalse(result["applied"])
        self.assertNotIn("fictional-blob", json.dumps(result))

    def test_g0349_masks_without_exposing_a_reverse_mapping(self):
        report = {
            "package": "com.example.app",
            "path": "AppDomain/com.example.app/settings.plist",
            "identifier": 89012345678901234567,
        }
        masked = mb.mask_report(report)
        serialized = json.dumps(masked)
        self.assertNotIn("com.example.app", serialized)
        self.assertNotIn("89012345678901234567", serialized)
        self.assertIn("<path:1>", masked["path"])
        self.assertEqual(set(masked), set(report))
        self.assertEqual(report["package"], "com.example.app")

    def test_g0350_export_is_a_returned_string_without_writes(self):
        payload = json.loads(mb.export_mobile_results({"backup": {"file_count": 0}}))
        self.assertEqual(payload["device_writes"], 0)
        self.assertTrue(payload["read_only"])
        self.assertEqual(payload["artifact_count"], 1)
        self.assertEqual(list(self.empty_root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
