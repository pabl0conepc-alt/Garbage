"""W10 gap-audit regressions for G-1035..G-1050 (W3-21C block).

The original suite exercised the new privacy helpers but did not assert the
four audit dimensions: documentation per ID, no duplicate implementation of
the skipped IDs, the offline/stdlib boundary and the non-goals stated in
``docs/W3_21C.md``. It also missed four concrete defects:

* G-1042: a custom field policy could widen ``none`` fields (author, contact,
  classification), breaking the fail-closed promise.
* G-1043: qualified author keys such as ``author_name`` or ``contact_email``
  were not removed or reported by the demo-document check.
* G-1048: a malformed ``outputs`` value (dict/string) was iterated as
  keys/characters, hiding a personal output behind a low risk score and
  allowing a review to be approved.
* G-1047: telemetry disabled by default still validated caller data and could
  raise instead of being a no-op.

All inputs are synthetic and in memory; no test opens a socket, starts a
process or writes to disk.
"""

from __future__ import annotations

import ast
import json
import pathlib
import unittest
from contextlib import ExitStack
from unittest import mock

from garbage_intel import cti_export, fixture_audit, offline_guard, privacy_governance as pg
from garbage_intel.errors import ValidationError
from garbage_intel.offline_guard import get_guard

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOCK_DOC = (ROOT / "docs" / "W3_21C.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_21C.md"
SOURCE = (ROOT / "garbage_intel" / "privacy_governance.py").read_text(encoding="utf-8")

IDS = [f"G-{number:04d}" for number in range(1035, 1051)]
SKIPPED_IDS = ("G-1035", "G-1036", "G-1037", "G-1039", "G-1040", "G-1041", "G-1045")
IMPLEMENTED_IDS = tuple(identifier for identifier in IDS if identifier not in SKIPPED_IDS)

IMPLEMENTATIONS = {
    "G-1038": ("format_egress_report", "export_egress_log"),
    "G-1042": ("share_case_fields", "sharing_policy_snapshot", "field_policy"),
    "G-1043": ("strip_author_metadata", "validate_demo_document"),
    "G-1044": ("synthetic_demo_dataset", "render_demo_markdown"),
    "G-1046": ("aggregate_usage",),
    "G-1047": ("LocalUsage", "enable_local_telemetry", "disable_local_telemetry", "usage_report"),
    "G-1048": ("assess_plugin_privacy",),
    "G-1049": ("PluginReviewRegistry", "review_plugin", "assert_activation_allowed"),
    "G-1050": ("configure_jurisdiction_limits", "jurisdiction_limits", "legal_disclaimer"),
}
SKIPPED_IMPLEMENTATIONS = {
    "G-1035": (offline_guard, ("assert_network_allowed", "enable", "disable", "get_guard")),
    "G-1036": (offline_guard, ("capability_labels",)),
    "G-1037": (offline_guard, ("egress_log", "egress_report")),
    "G-1039": (cti_export, ("normalize_tlp", "classification_to_tlp", "build_stix")),
    "G-1040": (cti_export, ("marking_definition", "build_misp")),
    "G-1041": (cti_export, ("is_restricted", "filter_restricted", "validate_distribution")),
    "G-1045": (fixture_audit, ("scan_file", "scan_paths", "format_report")),
}


def _manifest(**overrides: object) -> dict:
    base: dict = {
        "id": "demo-plugin",
        "accepts": ["domain"],
        "outputs": [],
        "permissions": {"network": [], "contacts_target": False, "files": {}},
    }
    base.update(overrides)
    return base


class DocumentationCoverageTests(unittest.TestCase):
    def test_every_id_is_described_in_the_block_document(self) -> None:
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, BLOCK_DOC)

    def test_skipped_ids_point_to_their_real_home(self) -> None:
        self.assertIn("OFFLINE_GUARD.md", BLOCK_DOC)
        self.assertIn("cti_export.py", BLOCK_DOC)
        self.assertIn("fixture_audit.py", BLOCK_DOC)
        for identifier in ("G-1035", "G-1036", "G-1037"):
            with self.subTest(identifier=identifier):
                self.assertIn("garbage_intel/offline_guard.py", (ROOT / "docs" / "OFFLINE_GUARD.md").read_text(encoding="utf-8"))
        self.assertIn("G-1045", (ROOT / "docs" / "FIXTURE_CHECK_TOOL.md").read_text(encoding="utf-8"))

    def test_module_docstring_tags_every_implemented_id(self) -> None:
        for identifier in IMPLEMENTED_IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, pg.__doc__ or "")

    def test_audit_document_covers_all_ids_and_dimensions(self) -> None:
        self.assertTrue(AUDIT_DOC.is_file(), "docs/W10_GAP_21C.md is missing")
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)
        for dimension in ("Implementação", "Doc", "Teste", "Offline", "Não-objetivo"):
            with self.subTest(dimension=dimension):
                self.assertIn(dimension, text)

    def test_non_goals_are_documented(self) -> None:
        flattened = " ".join(BLOCK_DOC.split())
        for fragment in (
            "não bloqueia tráfego de rede por conta própria",
            "não uma prova",
            "não foram modificados",
            "Nenhum dado é persistido",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(" ".join(fragment.split()), flattened)


class NoDuplicateModuleTests(unittest.TestCase):
    def test_skipped_ids_are_not_reimplemented(self) -> None:
        defined_here = {
            node.name for node in ast.walk(ast.parse(SOURCE)) if isinstance(node, (ast.FunctionDef, ast.ClassDef))
        }
        for identifier, (module, names) in SKIPPED_IMPLEMENTATIONS.items():
            for name in names:
                with self.subTest(identifier=identifier, function=name):
                    self.assertTrue(callable(getattr(module, name)))
                    self.assertNotIn(name, defined_here)

    def test_implemented_ids_live_in_privacy_governance(self) -> None:
        for identifier, names in IMPLEMENTATIONS.items():
            for name in names:
                with self.subTest(identifier=identifier, function=name):
                    self.assertTrue(callable(getattr(pg, name)))
                    self.assertFalse(hasattr(offline_guard, name))

    def test_no_second_privacy_module_was_created(self) -> None:
        for name in ("privacy_governance_21c.py", "privacy_governance_w3.py", "privacy_21c.py"):
            with self.subTest(name=name):
                self.assertFalse((ROOT / "garbage_intel" / name).exists())


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_stdlib_plus_local_helpers(self) -> None:
        allowed = {
            "__future__", "csv", "collections", "dataclasses", "datetime", "errors",
            "hashlib", "io", "json", "math", "offline_guard", "pathlib", "redaction", "re",
            "threading", "time", "typing", "zipfile",
        }
        imported = set()
        for node in ast.walk(ast.parse(SOURCE)):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_network_process_or_unexpected_write_calls(self) -> None:
        forbidden_calls = {
            "urlopen", "request", "connect", "system", "popen", "Popen",
            "check_output", "write_text", "write_bytes", "mkdir", "unlink", "rmtree",
        }
        forbidden_names = {"socket", "subprocess", "urllib", "requests", "boto3", "httpx"}
        tree = ast.parse(SOURCE)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                self.assertNotIn(name, forbidden_calls, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden name at line {node.lineno}")
        writers = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                for child in ast.walk(node):
                    if isinstance(child, ast.Call) and getattr(child.func, "id", None) == "open":
                        writers.append(node.name)
        self.assertEqual(writers, ["export_egress_log"])

    def test_public_helpers_open_no_socket_process_or_file(self) -> None:
        calls = [
            lambda: pg.format_egress_report({"entries": []}, "json"),
            lambda: pg.share_case_fields({"value": "example.org"}, "public"),
            lambda: pg.sharing_policy_snapshot(),
            lambda: pg.strip_author_metadata({"value": "example.org"}),
            lambda: pg.validate_demo_document({"value": "example.org"}),
            lambda: pg.synthetic_demo_dataset(seed=7),
            lambda: pg.render_demo_markdown(pg.synthetic_demo_dataset(seed=7)),
            lambda: pg.aggregate_usage([]),
            lambda: pg.usage_report(),
            lambda: pg.assess_plugin_privacy(_manifest()),
            lambda: pg.activation_gate(_manifest()),
            lambda: pg.jurisdiction_limits("br"),
        ]
        guards = [
            mock.patch("socket.socket", side_effect=AssertionError("network")),
            mock.patch("subprocess.Popen", side_effect=AssertionError("process")),
            mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")),
            mock.patch("pathlib.Path.open", side_effect=AssertionError("file open")),
            mock.patch("pathlib.Path.write_text", side_effect=AssertionError("file write")),
            mock.patch("pathlib.Path.write_bytes", side_effect=AssertionError("file write")),
        ]
        with ExitStack() as stack:
            for guard in guards:
                stack.enter_context(guard)
            for call in calls:
                call()
        self.assertEqual(len(calls), 12)

    def test_remote_strings_are_not_fetched(self) -> None:
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
            result = pg.validate_demo_document("https://example.invalid/demo.json")
            self.assertEqual(result["format"], "text")


class NonGoalsTests(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_usage()
        pg.reset_reviews()
        pg.reset_jurisdictions()
        get_guard().reset()

    def tearDown(self) -> None:
        self.setUp()

    def test_input_snapshots_are_never_mutated(self) -> None:
        record = {"author": "Joao", "value": "example.org", "cases": [{"value": "a.example"}]}
        manifest = _manifest(hosts=["a.example"])
        calls = [
            (pg.share_case_fields, (record, "public")),
            (pg.strip_author_metadata, (record,)),
            (pg.validate_demo_document, (record,)),
            (pg.assess_plugin_privacy, (manifest,)),
            (pg.aggregate_usage, ([{"feature": "export", "outcome": "ok"}],)),
            (lambda: pg.configure_jurisdiction_limits("br", retention="nota"), ()),
        ]
        for function, arguments in calls:
            with self.subTest(function=function.__name__):
                before = json.dumps(arguments, sort_keys=True, default=str)
                function(*arguments)
                self.assertEqual(json.dumps(arguments, sort_keys=True, default=str), before)

    def test_g1042_no_case_content_in_policy_snapshot(self) -> None:
        snapshot = pg.sharing_policy_snapshot()
        self.assertEqual(snapshot["default"], "none")
        self.assertNotIn("example.org", json.dumps(snapshot))

    def test_g1043_findings_never_echo_the_suspect_value(self) -> None:
        result = pg.validate_demo_document({"contact_email": "pessoa@example.org"})
        self.assertFalse(result["ok"])
        rendered = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("pessoa@example.org", rendered)
        self.assertNotIn("Pessoa", rendered)

    def test_g1046_telemetry_keeps_only_counters(self) -> None:
        pg.enable_local_telemetry()
        pg.record_usage_event({"feature": "export", "outcome": "ok", "query": "SEGREDO"})
        report = pg.usage_report()
        self.assertEqual(report["content_fields_stored"], [])
        self.assertFalse(report["transmitted"])
        self.assertNotIn("SEGREDO", json.dumps(report))

    def test_g1048_manifest_author_is_never_read(self) -> None:
        result = pg.assess_plugin_privacy(_manifest(author="Pessoa Real <pessoa@example.org>"))
        self.assertNotIn("Pessoa", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("@", json.dumps(result, ensure_ascii=False))

    def test_g1049_review_does_not_activate_a_plugin(self) -> None:
        manifest = _manifest(hosts=["a.example"])
        pg.review_plugin(manifest, network_approved=True, files_approved=True)
        self.assertTrue(pg.activation_gate(manifest)["allowed"])
        self.assertIsNone(offline_guard.assert_network_allowed("plugin-run"))
        self.assertTrue(offline_guard.is_enabled() is False)

    def test_g1050_operator_text_is_not_legal_advice(self) -> None:
        pg.configure_jurisdiction_limits("br", retention="Regra interna")
        report = pg.jurisdiction_limits("br")
        self.assertFalse(report["is_legal_advice"])
        self.assertIn("Não é aconselhamento jurídico", report["disclaimer"])
        self.assertEqual(pg.jurisdiction_limits("eu")["limits"], {})


class RegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_usage()
        pg.reset_reviews()
        pg.reset_jurisdictions()

    def tearDown(self) -> None:
        self.setUp()

    def test_g1042_custom_policy_cannot_widen_never_share_fields(self) -> None:
        record = {
            "author": "Joao",
            "email": "joao@example.org",
            "classification": "restricted",
            "phone": "+55-11-0000-0000",
            "author_name": "Joao",
            "contact_email": "joao@example.org",
            "value": "example.org",
        }
        policy = {key: "public" for key in record}
        result = pg.share_case_fields(record, "public", policy=policy)
        self.assertEqual(result["shared"], {"value": "example.org"})
        for key in ("author", "email", "classification", "phone", "author_name", "contact_email"):
            self.assertIn(f"{key}:audience", result["dropped"])

    def test_g1042_custom_policy_can_still_add_safe_fields(self) -> None:
        result = pg.share_case_fields(
            {"internal_note": "ok", "value": "example.org"},
            "community",
            policy={"internal_note": "community", "value": "public", "author": "public"},
        )
        self.assertEqual(result["shared"], {"internal_note": "ok", "value": "example.org"})

    def test_g1043_qualified_author_keys_are_removed_and_reported(self) -> None:
        source = {
            "author_name": "Joao",
            "nested": [{"contact_email": "joao@example.org", "last_modified_by_id": "x"}],
            "authorization": "token-publico",
            "value": "example.org",
        }
        clean, removed = pg.strip_author_metadata(source)
        kinds = {item["kind"] for item in removed}
        self.assertEqual(kinds, {"author-field"})
        self.assertEqual(len(removed), 3)
        self.assertNotIn("Joao", json.dumps(removed))
        report = pg.validate_demo_document(source)
        self.assertFalse(report["ok"])
        self.assertTrue(any(item["where"] == "author_name" for item in report["findings"]))
        self.assertNotIn("authorization", {item["where"] for item in report["findings"]})

    def test_g1048_malformed_outputs_fail_closed(self) -> None:
        for outputs in ({"x": {"entity_type": "person"}}, "person", [{"entity_type": "person"}, "bad"]):
            with self.subTest(outputs=outputs):
                manifest = _manifest(outputs=outputs)
                with self.assertRaises(ValidationError):
                    pg.assess_plugin_privacy(manifest)
                with self.assertRaises(ValidationError):
                    pg._scope_digest(manifest)
                with self.assertRaises(ValidationError):
                    pg.review_plugin(manifest, network_approved=True, files_approved=True)

    def test_g1048_valid_personal_output_is_still_high_risk(self) -> None:
        result = pg.assess_plugin_privacy(
            _manifest(outputs=[{"result_type": "hit", "entity_type": "person"}])
        )
        self.assertIn("personal-outputs", result["reasons"])
        self.assertEqual(result["risk"], "medium")
        self.assertTrue(result["requires_human_review"])

    def test_g1047_disabled_telemetry_is_a_silent_no_op(self) -> None:
        self.assertFalse(pg.local_telemetry_enabled())
        pg.record_usage("not-a-feature", "not-an-outcome")
        pg.record_usage_event({"feature": "export", "outcome": "ok", "at": "not-a-time"})
        self.assertEqual(pg.usage_report()["total"], 0)
        pg.enable_local_telemetry()
        with self.assertRaises(ValidationError):
            pg.record_usage("not-a-feature", "ok")


if __name__ == "__main__":
    unittest.main()
