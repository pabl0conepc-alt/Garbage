"""Regression guards for the W10 gap closure of G-1001..G-1017 (wave-3).

The original suite (``tests.test_w3_21a``) still passes; this module adds the
checks that were missing there: the three behavioural gaps found in the
unified ``data_governance.py``, a per-ID traceability matrix, and an
offline/non-goal contract that exercises every ID of the block.

Only the area-21 files are inspected or executed; no other test module is
imported here.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import data_governance as governance
from garbage_intel.data_governance import (
    ConnectorControl,
    ExportPolicy,
    ReviewRegistry,
    ReviewRequiredError,
)
from garbage_intel.errors import ValidationError

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "garbage_intel" / "data_governance.py"
DOC = ROOT / "docs" / "W3_21A.md"
TESTS = ROOT / "tests" / "test_w3_21a.py"

# ID -> public callables that implement it (Class.method is resolved too).
ID_SYMBOLS = {
    "G-1001": ("ExportPolicy", "FieldRule", "FieldDecision"),
    "G-1002": ("mask_internal_ips", "mask_internal_ips_in"),
    "G-1003": ("mask_device_identifiers", "is_device_field", "mask_sensitive_text"),
    "G-1004": ("detect_category", "scan_personal_data"),
    "G-1005": ("CaseTokenizer", "pseudonymize"),
    "G-1006": ("personal_data_report", "package_fingerprint"),
    "G-1007": ("ReviewRegistry", "ReviewRequiredError"),
    "G-1008": ("ClassificationRegistry", "ClassificationCategory"),
    "G-1009": ("LabelRegistry", "ClassificationLabel", "classify_item"),
    "G-1010": ("derive_classification", "apply_report_classification"),
    "G-1011": ("ConnectorControl.restricted_targets", "ConnectorControl.assert_no_restricted"),
    "G-1012": ("DomainAllowlist", "normalize_host"),
    "G-1013": ("build_payload_preview", "PreviewField"),
    "G-1014": ("ConnectorControl.disable", "ConnectorControl.enable",
               "ConnectorControl.disable_all", "ConnectorControl.enable_all",
               "ConnectorControl.assert_enabled"),
    "G-1015": ("PrivacyPolicyLedger", "PrivacyPolicySnapshot"),
    "G-1016": ("assess_connector_impact", "ImpactAssessment", "ImpactLedger"),
    "G-1017": ("PurposeLedger", "ProcessingPurpose"),
}

# The original tests predate the test_gNNNN_* convention: map each ID to the
# methods in tests/test_w3_21a.py that exercise it instead of renaming them.
ID_TESTS = {
    "G-1001": ("test_field_rules_allow_deny_mask_and_tokenize",
               "test_exact_path_beats_bare_field_name_and_deny_wins_ties"),
    "G-1002": ("test_private_ipv4_and_port_are_masked_public_ip_kept",
               "test_loopback_link_local_ipv6_and_documentation_ranges"),
    "G-1003": ("test_device_identifiers_by_pattern", "test_device_identifiers_by_field_name"),
    "G-1004": ("test_detection_by_shape", "test_scan_never_returns_raw_values"),
    "G-1005": ("test_tokens_are_stable_inside_a_case_only",
               "test_pseudonymize_replaces_only_identifier_shaped_leaves"),
    "G-1006": ("test_report_recommends_review_and_has_no_raw_values",),
    "G-1007": ("test_sensitive_export_requires_matching_approval",
               "test_rejection_and_revocation_do_not_authorise"),
    "G-1008": ("test_defaults_and_fail_closed_unknown_labels",
               "test_owner_can_add_replace_and_reorder_categories"),
    "G-1009": ("test_labels_apply_to_evidence_and_attachments",
               "test_record_cannot_lower_its_own_label"),
    "G-1010": ("test_report_inherits_the_strictest_source",
               "test_empty_derivation_is_not_restricted"),
    "G-1011": ("test_restricted_records_never_reach_a_connector",),
    "G-1012": ("test_url_userinfo_port_and_case_are_normalised",
               "test_wildcards_do_not_match_the_apex_or_lookalikes"),
    "G-1013": ("test_every_field_is_described_and_nothing_is_sent",
               "test_preview_value_is_bounded"),
    "G-1014": ("test_disable_for_one_investigation_or_one_connector",
               "test_disable_all_and_enable_all"),
    "G-1015": ("test_privacy_policy_snapshot_stays_verifiable",),
    "G-1016": ("test_impact_assessment_approves_reviews_and_blocks",
               "test_impact_ledger_keeps_history"),
    "G-1017": ("test_purpose_is_separate_from_the_technical_query",),
}


def _resolve(dotted: str):
    value = governance
    for part in dotted.split("."):
        value = getattr(value, part)
    return value


def _test_methods() -> set[str]:
    tree = ast.parse(TESTS.read_text(encoding="utf-8"))
    return {
        node.name for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _audited_source() -> str:
    """Only the G-1001..G-1017 section (area 21b uses optional keyring)."""
    lines = MODULE.read_text(encoding="utf-8").splitlines()
    marker = next(i for i, line in enumerate(lines)
                  if line.startswith("# Shared helpers"))
    return "\n".join(lines[:marker])


def _imports() -> set[tuple[str, int]]:
    tree = ast.parse(_audited_source())
    result: set[tuple[str, int]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update((alias.name.split(".")[0], 0) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.add((node.module.split(".")[0] if node.module else "", node.level))
    return result


class GapClosureTests(unittest.TestCase):
    """The three behavioural gaps found in the merged wave-3 module."""

    def test_container_field_rules_are_enforced_1001(self):
        payload = {"a": {"creds": {"password": "hunter2"}, "list": ["secret", "ok"]},
                   "keep": 1}
        original = dict(payload)
        policy = ExportPolicy()
        policy.add_rule("a.creds", "deny")
        policy.add_rule("a.list", "mask")
        filtered, decisions = policy.apply(payload)
        self.assertNotIn("creds", filtered["a"])
        self.assertEqual(filtered["a"]["list"], governance.VALUE_MASK)
        self.assertEqual(filtered["keep"], 1)
        fields = {item["field"] for item in decisions}
        self.assertIn("a.creds", fields)
        self.assertIn("a.list", fields)
        self.assertEqual(payload["a"]["creds"]["password"], original["a"]["creds"]["password"])

        # A list item denied by its indexed path is removed, not emitted.
        indexed = ExportPolicy()
        indexed.add_rule("a.list[0]", "deny")
        self.assertEqual(indexed.apply(payload)[0]["a"]["list"],
                         [governance.REMOVED_MASK, "ok"])

    def test_reported_review_cannot_be_spoofed_1007(self):
        data = {"email": "ana@example.org"}
        registry = ReviewRegistry()
        for forged in ({"review_required": False, "fingerprint": "bogus"},
                       {"review_required": False},
                       {"review_required": True, "fingerprint": "bogus"}):
            with self.subTest(report=forged):
                with self.assertRaises(ReviewRequiredError):
                    registry.assert_export_allowed(data, report=forged)
        registry.approve(data, reviewer="ana", case_id="case-1")
        registry.assert_export_allowed(
            data, case_id="case-1", report=governance.personal_data_report(data))
        with self.assertRaises(ReviewRequiredError):
            registry.assert_export_allowed(
                {"email": "other@example.org"}, case_id="case-1",
                report=governance.personal_data_report(data))

    def test_specific_enable_overrides_disable_all_1014(self):
        control = ConnectorControl()
        control.disable_all("case-1")
        control.enable("case-1", "virustotal")
        self.assertTrue(control.is_enabled("case-1", "virustotal"))
        self.assertFalse(control.is_enabled("case-1", "abuseipdb"))
        self.assertEqual(control.snapshot()["re_enabled_connectors"],
                         {"case-1": ["virustotal"]})
        control.disable("case-1", "virustotal")
        self.assertFalse(control.is_enabled("case-1", "virustotal"))
        control.enable_all("case-1")
        self.assertNotIn("case-1", control.snapshot()["disabled_investigations"])
        self.assertEqual(control.snapshot()["re_enabled_connectors"], {})
        self.assertTrue(control.is_enabled("case-1", "virustotal"))

    def test_area_21a_public_api_survives_the_merge(self):
        for identifier, names in ID_SYMBOLS.items():
            for name in names:
                with self.subTest(id=identifier, symbol=name):
                    self.assertTrue(callable(_resolve(name)))
                    self.assertIn(name.split(".")[0], governance.__all__)
        for mask in ("INTERNAL_IP_MASK", "DEVICE_ID_MASK", "VALUE_MASK",
                     "REMOVED_MASK", "SECRET_MASK"):
            with self.subTest(symbol=mask):
                self.assertIn(mask, governance.__all__)
                self.assertIsInstance(getattr(governance, mask), str)


class CoverageMatrixTests(unittest.TestCase):
    """Every ID keeps an implementation, a doc row and a test."""

    def test_ids_are_contiguous_and_fully_mapped(self):
        self.assertEqual(governance.CATALOGUE_IDS,
                         tuple(f"G-{n}" for n in range(1001, 1018)))
        self.assertEqual(set(governance.CATALOGUE_IDS), set(ID_SYMBOLS))
        self.assertEqual(set(governance.CATALOGUE_IDS), set(ID_TESTS))

    def test_every_id_is_documented(self):
        text = DOC.read_text(encoding="utf-8")
        for identifier in governance.CATALOGUE_IDS:
            with self.subTest(id=identifier):
                self.assertIn(f"| {identifier} |", text)

    def test_every_id_has_a_test_in_the_original_suite(self):
        methods = _test_methods()
        for identifier, expected in ID_TESTS.items():
            for name in expected:
                with self.subTest(id=identifier, test=name):
                    self.assertIn(name, methods)


class OfflineContractTests(unittest.TestCase):
    """No network, no lookup, no out-of-scope APIs in the audited block."""

    ALLOWED_IMPORTS = {
        "__future__", "base64", "collections", "dataclasses", "datetime",
        "errors", "fnmatch", "hashlib", "hmac", "importlib", "ipaddress",
        "json", "math", "os", "pathlib", "re", "secrets", "tempfile",
        "threading", "time", "typing", "urllib",
    }
    FORBIDDEN_CALLS = {
        "urlopen", "urlretrieve", "create_connection", "socket", "connect",
        "requests", "subprocess", "Popen", "check_output", "eval", "exec", "open",
    }

    def test_only_local_standard_library_modules_are_imported(self):
        for name, level in _imports():
            with self.subTest(module=name, level=level):
                self.assertIn(name, self.ALLOWED_IMPORTS)
                self.assertIn(level, (0, 1))

    def test_audited_block_has_no_network_or_file_calls(self):
        tree = ast.parse(_audited_source())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            with self.subTest(call=name, line=node.lineno):
                self.assertNotIn(name, self.FORBIDDEN_CALLS)

    def test_non_goals_are_documented(self):
        text = DOC.read_text(encoding="utf-8")
        for phrase in ("offline", "nenhuma função abre socket", "CPF→identidade",
                       "não são um firewall", "Nenhuma API pública"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_all_seventeen_ids_run_with_network_blocked(self):
        with mock.patch("socket.socket", side_effect=AssertionError("socket")), \
                mock.patch("socket.create_connection", side_effect=AssertionError("net")), \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("http")):
            engine = governance.GovernanceEngine()                      # G-1008..G-1017
            engine.classifications.register("operational", 4)            # G-1008
            engine.labels.apply("ev-1", "restricted")                    # G-1009
            derived = governance.derive_classification([{"id": "ev-1"}],
                                                       labels=engine.labels)  # G-1010
            self.assertEqual(derived, "restricted")
            masked = governance.mask_sensitive_text("10.0.0.1 00:11:22:33:44:55")
            self.assertIn(governance.INTERNAL_IP_MASK, masked)           # G-1002, G-1003
            data = {"email": "ana@example.org", "ip": "10.0.0.1"}
            filtered, _ = engine.export_policy.apply(data)              # G-1001
            self.assertEqual(filtered["ip"], governance.INTERNAL_IP_MASK)
            findings = governance.scan_personal_data(data)              # G-1004
            self.assertTrue(findings)
            report = engine.personal_data_report(data)                   # G-1006
            self.assertTrue(report["review_required"])
            token = engine.tokenizer.token("case-1", "ana@example.org")  # G-1005
            self.assertTrue(token.startswith("tok-"))
            engine.reviews.approve(data, reviewer="ana")                # G-1007
            engine.assert_export_allowed(data)
            engine.allowlist.set("ws1", ["api.example.com"])            # G-1012
            engine.connectors.assert_no_restricted([{"classification": "internal"}])  # G-1011
            engine.connectors.disable("case-1", "virustotal")           # G-1014
            preview = engine.preview("misp", data, workspace_id="ws1",
                                     target_host="api.example.com",
                                     investigation_id="case-1")        # G-1013
            self.assertTrue(preview["preview_sent_nothing"])
            engine.policies.record("col-1", version="v1", text="Local policy.")  # G-1015
            self.assertTrue(engine.policies.verify("col-1", "Local policy."))
            assessment = governance.assess_connector_impact(
                "misp", purpose="Investigate abuse", destinations=["api.example.com"],
                retention_days=30)                                       # G-1016
            engine.impacts.record(assessment)
            engine.purposes.document("q-1", purpose="Investigate abuse reports",
                                     technical_description="GET /api/abuse")  # G-1017
            self.assertEqual(engine.summary()["purposes"], 1)

    def test_limits_still_fail_closed(self):
        with self.assertRaises(ValidationError):
            governance.normalize_host("")
        with self.assertRaises(ValidationError):
            governance.CaseTokenizer(max_cases=0)
        with self.assertRaises(ValidationError):
            governance.ExportPolicy().add_rule("email", "delete")
        with self.assertRaises(ValidationError):
            governance.PurposeLedger().document("q", purpose="short",
                                                technical_description="GET /x")


if __name__ == "__main__":
    unittest.main()
