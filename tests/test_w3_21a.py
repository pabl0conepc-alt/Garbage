"""Data-governance controls G-1001..G-1017 (area 21), all local and offline."""

import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel.data_governance import (
    ACTIONS,
    CATALOGUE_IDS,
    DEVICE_ID_MASK,
    INTERNAL_IP_MASK,
    REMOVED_MASK,
    VALUE_MASK,
    ClassificationRegistry,
    ConnectorControl,
    ConnectorDisabledError,
    CaseTokenizer,
    DomainAllowlist,
    DomainNotAllowedError,
    ExportPolicy,
    GovernanceEngine,
    ImpactLedger,
    LabelRegistry,
    PurposeLedger,
    RestrictedDataError,
    ReviewRegistry,
    ReviewRequiredError,
    apply_report_classification,
    assess_connector_impact,
    build_payload_preview,
    classify_item,
    derive_classification,
    detect_category,
    is_device_field,
    mask_device_identifiers,
    mask_internal_ips,
    mask_internal_ips_in,
    mask_sensitive_text,
    normalize_host,
    package_fingerprint,
    personal_data_report,
    pseudonymize,
    scan_personal_data,
)
from garbage_intel.errors import ValidationError

DOC = Path(__file__).resolve().parent.parent / "docs" / "W3_21A.md"


class CatalogueCoverageTests(unittest.TestCase):
    def test_complete_contiguous_range(self):
        self.assertEqual(CATALOGUE_IDS, tuple(f"G-{n}" for n in range(1001, 1018)))
        self.assertEqual(len(CATALOGUE_IDS), 17)

    def test_documentation_mentions_every_id(self):
        text = DOC.read_text(encoding="utf-8")
        for identifier in CATALOGUE_IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)

    def test_actions_are_a_closed_vocabulary(self):
        self.assertEqual(ACTIONS, ("allow", "deny", "mask", "tokenize"))


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.registry = ClassificationRegistry()

    def test_defaults_and_fail_closed_unknown_labels(self):
        self.assertTrue(self.registry.is_restricted("restricted"))
        self.assertTrue(self.registry.is_restricted("TLP:RED"))
        self.assertTrue(self.registry.is_restricted("bogus"))
        self.assertFalse(self.registry.is_restricted("internal"))
        self.assertFalse(self.registry.is_restricted(None))

    def test_strongest_picks_the_highest_rank(self):
        self.assertEqual(self.registry.strongest(["public", "internal"]), "internal")
        self.assertEqual(self.registry.strongest(["confidential", "public"]), "confidential")
        self.assertEqual(self.registry.strongest(["unknown", "public"]), "restricted")

    def test_owner_can_add_replace_and_reorder_categories(self):
        self.registry.register("operational", 4, "Owner-defined")
        self.assertEqual(self.registry.strongest(["operational", "restricted"]), "operational")
        self.registry.register("operational", 5, "Raised", replace=True)
        self.assertEqual(self.registry.strongest(["operational", "restricted"]), "operational")
        self.registry.set_restricted_category("confidential")
        self.assertTrue(self.registry.is_restricted("confidential"))
        self.assertFalse(self.registry.is_restricted("internal"))
        self.registry.remove("operational")
        self.assertFalse(self.registry.has("operational"))

    def test_invalid_categories_are_rejected(self):
        with self.assertRaises(ValidationError):
            self.registry.register("public", 9)
        with self.assertRaises(ValidationError):
            self.registry.register("bad!", 9)
        with self.assertRaises(ValidationError):
            self.registry.rank("nope")
        with self.assertRaises(ValidationError):
            self.registry.set_restricted_category("missing")
        with self.assertRaises(ValidationError):
            self.registry.remove("restricted")

    def test_as_dict_is_json_ready_and_ordered(self):
        snapshot = self.registry.as_dict()
        self.assertEqual(snapshot["restricted"], "restricted")
        self.assertEqual([item["name"] for item in snapshot["categories"]],
                         ["public", "internal", "confidential", "restricted"])


class LabelTests(unittest.TestCase):
    def setUp(self):
        self.engine = GovernanceEngine()

    def test_labels_apply_to_evidence_and_attachments(self):
        self.engine.labels.apply("ev-1", "restricted", applied_by="ana", reason="legal hold")
        self.engine.labels.apply("anexo-2", "confidential")
        self.assertEqual(classify_item({"id": "ev-1"}, labels=self.engine.labels), "restricted")
        self.assertEqual(classify_item({"filename": "anexo-2"}, labels=self.engine.labels),
                         "confidential")
        self.assertEqual(classify_item("ev-1", labels=self.engine.labels), "restricted")

    def test_record_cannot_lower_its_own_label(self):
        self.engine.labels.apply("ev-1", "restricted")
        item = {"id": "ev-1", "classification": "public", "allow_export": True}
        self.assertEqual(classify_item(item, labels=self.engine.labels), "restricted")

    def test_history_and_clear(self):
        self.engine.labels.apply("ev-2", "internal")
        self.engine.labels.apply("ev-2", "restricted")
        history = self.engine.labels.history("ev-2")
        self.assertEqual([item["category"] for item in history], ["internal", "restricted"])
        self.assertEqual(self.engine.labels.snapshot()["ev-2"], "restricted")
        self.engine.labels.clear("ev-2")
        self.assertIsNone(self.engine.labels.current("ev-2"))

    def test_unknown_category_is_rejected(self):
        with self.assertRaises(ValidationError):
            self.engine.labels.apply("ev-3", "unknown-category")

    def test_report_inherits_the_strictest_source(self):
        self.engine.labels.apply("ev-1", "restricted")
        sources = [{"id": "ev-1"}, {"classification": "confidential"}, {"classification": "public"}]
        self.assertEqual(derive_classification(sources, labels=self.engine.labels), "restricted")
        original = {"title": "daily report"}
        derived = apply_report_classification(original, sources, labels=self.engine.labels)
        self.assertEqual(derived["classification"], "restricted")
        self.assertEqual(derived["classified_items"], 3)
        self.assertNotIn("classification", original)

    def test_empty_derivation_is_not_restricted(self):
        self.assertEqual(derive_classification([]), "internal")


class MaskingTests(unittest.TestCase):
    def test_private_ipv4_and_port_are_masked_public_ip_kept(self):
        result = mask_internal_ips("host 192.168.1.10:8080 and 8.8.8.8")
        self.assertEqual(result, f"host {INTERNAL_IP_MASK}:8080 and 8.8.8.8")

    def test_loopback_link_local_ipv6_and_documentation_ranges(self):
        result = mask_internal_ips("fe80::1 127.0.0.1 203.0.113.9 2001:4860:4860::8888")
        self.assertEqual(result.count(INTERNAL_IP_MASK), 3)
        self.assertIn("2001:4860:4860::8888", result)

    def test_clock_times_and_versions_are_not_mangled(self):
        self.assertEqual(mask_internal_ips("12:30:45 app 1.2.3"), "12:30:45 app 1.2.3")

    def test_recursive_masking(self):
        result = mask_internal_ips_in({"hosts": ["10.0.0.1", "8.8.8.8"], "n": 7})
        self.assertEqual(result, {"hosts": [INTERNAL_IP_MASK, "8.8.8.8"], "n": 7})

    def test_device_identifiers_by_pattern(self):
        result = mask_device_identifiers(
            "mac 00:1A:2B:3C:4D:5E imei 490154203237518 "
            "uuid 550e8400-e29b-41d4-a716-446655440000"
        )
        self.assertEqual(result.count(DEVICE_ID_MASK), 3)
        self.assertNotIn("490154203237518", result)

    def test_device_identifiers_by_field_name(self):
        for name in ("imei", "deviceId", "serial_number", "mac_address", "android_id"):
            with self.subTest(name=name):
                self.assertTrue(is_device_field(name))
        self.assertFalse(is_device_field("device_type"))
        self.assertFalse(is_device_field("ip"))
        self.assertEqual(mask_sensitive_text("00:11:22:33:44:55"), DEVICE_ID_MASK)


class TokenizerTests(unittest.TestCase):
    def test_tokens_are_stable_inside_a_case_only(self):
        tokenizer = CaseTokenizer()
        value = "user@example.com"
        first = tokenizer.token("case-1", value, domain="email")
        self.assertEqual(first, tokenizer.token("case-1", value, domain="email"))
        self.assertNotEqual(first, tokenizer.token("case-2", value, domain="email"))
        self.assertNotIn(value, first)

    def test_domains_are_not_correlatable(self):
        tokenizer = CaseTokenizer()
        self.assertNotEqual(tokenizer.token("case-1", "x", domain="email"),
                            tokenizer.token("case-1", "x", domain="phone"))

    def test_forgetting_a_case_changes_its_tokens(self):
        tokenizer = CaseTokenizer()
        old = tokenizer.token("case-1", "value")
        tokenizer.forget_case("case-1")
        self.assertNotEqual(old, tokenizer.token("case-1", "value"))
        tokenizer.reset()
        self.assertEqual(tokenizer.case_count(), 0)

    def test_case_count_is_bounded(self):
        tokenizer = CaseTokenizer(max_cases=2)
        tokenizer.token("a", "x")
        tokenizer.token("b", "x")
        tokenizer.token("c", "x")
        self.assertEqual(tokenizer.case_count(), 2)
        with self.assertRaises(ValidationError):
            CaseTokenizer(max_cases=0)

    def test_pseudonymize_replaces_only_identifier_shaped_leaves(self):
        tokenizer = CaseTokenizer()
        data = {"email": "user@example.com", "count": 7,
                "nested": {"phone": "+55 11 91234-5678"}}
        result = pseudonymize(data, "case-1", tokenizer)
        self.assertTrue(result["email"].startswith("tok-"))
        self.assertTrue(result["nested"]["phone"].startswith("tok-"))
        self.assertEqual(result["count"], 7)
        self.assertNotIn("user@example.com", str(result))


class ExportPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tokenizer = CaseTokenizer()

    def test_field_rules_allow_deny_mask_and_tokenize(self):
        policy = ExportPolicy()
        policy.add_rule("cpf", "deny", reason="legal minimum")
        policy.add_rule("*.internal", "mask")
        policy.add_rule("notes", "tokenize")
        data = {
            "cpf": "123.456.789-09",
            "servers": {"internal": "10.0.0.1"},
            "notes": "user@example.com",
            "public": "8.8.8.8",
        }
        result, decisions = policy.apply(data, case_id="case-1", tokenizer=self.tokenizer)
        self.assertNotIn("cpf", result)
        self.assertEqual(result["servers"]["internal"], VALUE_MASK)
        self.assertTrue(result["notes"].startswith("tok-"))
        self.assertEqual(result["public"], "8.8.8.8")
        self.assertEqual(len(decisions), 4)

    def test_exact_path_beats_bare_field_name_and_deny_wins_ties(self):
        policy = ExportPolicy()
        policy.add_rule("email", "allow")
        policy.add_rule("users[0].email", "deny")
        self.assertEqual(policy.decision("users[0].email").action, "deny")
        self.assertEqual(policy.decision("other.email").action, "allow")
        tie = ExportPolicy()
        tie.add_rule("x", "allow")
        tie.add_rule("x", "deny")
        self.assertEqual(tie.decision("x").action, "deny")

    def test_default_masks_can_be_overridden_by_explicit_allow(self):
        default = ExportPolicy().apply({
            "ip": "10.0.0.1", "mac": "00:11:22:33:44:55", "serial": "ABC-123",
        })[0]
        self.assertEqual(default["ip"], INTERNAL_IP_MASK)
        self.assertEqual(default["mac"], DEVICE_ID_MASK)
        self.assertEqual(default["serial"], DEVICE_ID_MASK)
        policy = ExportPolicy()
        policy.add_rule("ip", "allow")
        result = policy.apply({"ip": "10.0.0.1"})[0]
        self.assertEqual(result["ip"], "10.0.0.1")

    def test_tokenize_without_a_case_fails_closed(self):
        policy = ExportPolicy()
        policy.add_rule("email", "tokenize")
        with self.assertRaises(ValidationError):
            policy.apply({"email": "user@example.com"})

    def test_invalid_rules_are_rejected_and_removable(self):
        policy = ExportPolicy()
        with self.assertRaises(ValidationError):
            policy.add_rule("email", "delete")
        with self.assertRaises(ValidationError):
            policy.add_rule("bad field!", "mask")
        rule = policy.add_rule("email", "mask")
        self.assertEqual(len(policy.rules()), 1)
        self.assertEqual(rule.action, "mask")
        policy.remove_rule("email")
        self.assertEqual(policy.rules(), [])

    def test_apply_does_not_mutate_the_source(self):
        data = {"email": "user@example.com", "ip": "10.0.0.1"}
        ExportPolicy().apply(data)
        self.assertEqual(data, {"email": "user@example.com", "ip": "10.0.0.1"})


class PersonalDataTests(unittest.TestCase):
    def test_detection_by_field_name_without_any_value_lookup(self):
        self.assertEqual(detect_category("email", "not even an address"), ("email", True))
        self.assertEqual(detect_category("cpf", "000"), ("document", True))
        self.assertEqual(detect_category("imei", "000"), ("device-identifier", True))
        self.assertIsNone(detect_category("count", 42))

    def test_detection_by_shape(self):
        self.assertEqual(detect_category("notes", "ana@example.org")[0], "email")
        self.assertEqual(detect_category("notes", "123.456.789-09")[0], "document")
        self.assertEqual(detect_category("notes", "00:11:22:33:44:55")[0], "device-identifier")
        self.assertEqual(detect_category("notes", "10.0.0.1")[0], "network-identifier")

    def test_scan_never_returns_raw_values(self):
        data = {"contact": {"email": "ana@example.org"}, "cpf": "123.456.789-09",
                "count": 7}
        findings = scan_personal_data(data)
        paths = [item.field_path for item in findings]
        self.assertIn("contact.email", paths)
        self.assertIn("cpf", paths)
        self.assertNotIn("count", paths)
        self.assertNotIn("ana@example.org", str(findings))
        for finding in findings:
            self.assertGreaterEqual(finding.length, 0)

    def test_report_recommends_review_and_has_no_raw_values(self):
        data = {"email": "ana@example.org", "ip": "8.8.8.8"}
        report = personal_data_report(data, case_id="case-1", classification="confidential")
        self.assertTrue(report["review_required"])
        self.assertEqual(report["recommendation"], "review")
        self.assertEqual(report["sensitive_count"], 1)
        self.assertEqual(report["by_category"]["network-identifier"], 1)
        self.assertEqual(report["classification"], "confidential")
        self.assertFalse(report["contains_raw_values"])
        self.assertNotIn("ana@example.org", str(report))

    def test_clean_report_needs_no_review(self):
        report = personal_data_report({"ip": "8.8.8.8", "count": 2})
        self.assertFalse(report["review_required"])
        self.assertEqual(report["recommendation"], "allow")

    def test_fingerprint_changes_with_content_but_not_key_order(self):
        self.assertEqual(package_fingerprint({"a": 1, "b": 2}),
                         package_fingerprint({"b": 2, "a": 1}))
        self.assertNotEqual(package_fingerprint({"a": 1}), package_fingerprint({"a": 2}))


class ReviewTests(unittest.TestCase):
    def test_sensitive_export_requires_matching_approval(self):
        data = {"email": "ana@example.org"}
        review = ReviewRegistry()
        report = personal_data_report(data)
        with self.assertRaises(ReviewRequiredError):
            review.assert_export_allowed(data, report=report)
        review.approve(data, reviewer="ana", case_id="case-1")
        review.assert_export_allowed(data, case_id="case-1", report=report)
        with self.assertRaises(ReviewRequiredError):
            review.assert_export_allowed(data, case_id="case-2", report=report)
        changed = {"email": "other@example.org"}
        with self.assertRaises(ReviewRequiredError):
            review.assert_export_allowed(changed, case_id="case-1")

    def test_rejection_and_revocation_do_not_authorise(self):
        data = {"email": "ana@example.org"}
        review = ReviewRegistry()
        review.reject(data, reviewer="ana")
        with self.assertRaises(ReviewRequiredError):
            review.assert_export_allowed(data)
        review.approve(data, reviewer="ana")
        review.revoke(data)
        with self.assertRaises(ReviewRequiredError):
            review.assert_export_allowed(data)

    def test_clean_export_is_allowed_without_review(self):
        ReviewRegistry().assert_export_allowed({"count": 2})

    def test_engine_gate_uses_derived_classification(self):
        engine = GovernanceEngine()
        engine.labels.apply("ev-1", "restricted")
        data = {"id": "ev-1", "count": 2}
        with self.assertRaises(ReviewRequiredError):
            engine.assert_export_allowed(data)
        engine.reviews.approve(data, reviewer="ana")
        engine.assert_export_allowed(data)


class DomainAllowlistTests(unittest.TestCase):
    def test_url_userinfo_port_and_case_are_normalised(self):
        allowlist = DomainAllowlist()
        hosts = allowlist.set("ws1", ["HTTPS://user:pw@API.Example.COM:443/v1?key=abc"])
        self.assertEqual(hosts, frozenset({"api.example.com"}))
        self.assertTrue(allowlist.allows("ws1", "https://api.example.com/path"))
        self.assertFalse(allowlist.allows("ws1", "evil.example.net"))

    def test_wildcards_do_not_match_the_apex_or_lookalikes(self):
        allowlist = DomainAllowlist()
        allowlist.set("ws2", ["*.Example.com"])
        self.assertTrue(allowlist.allows("ws2", "a.example.com"))
        self.assertFalse(allowlist.allows("ws2", "example.com"))
        self.assertFalse(allowlist.allows("ws2", "evil-example.com"))

    def test_unset_workspace_fails_closed(self):
        allowlist = DomainAllowlist()
        self.assertFalse(allowlist.allows("ws3", "api.example.com"))
        with self.assertRaises(DomainNotAllowedError):
            allowlist.assert_allowed("ws3", "api.example.com")
        self.assertTrue(DomainAllowlist(default_allow=True).allows("ws3", "api.example.com"))

    def test_add_remove_clear_and_snapshot(self):
        allowlist = DomainAllowlist()
        allowlist.set("ws4", ["api.example.com"])
        allowlist.add("ws4", "MISP.Example.com")
        self.assertEqual(allowlist.get("ws4"), ("api.example.com", "misp.example.com"))
        allowlist.remove("ws4", "misp.example.com")
        self.assertEqual(allowlist.get("ws4"), ("api.example.com",))
        self.assertEqual(allowlist.snapshot()["ws4"], ["api.example.com"])
        allowlist.clear("ws4")
        self.assertFalse(allowlist.configured("ws4"))

    def test_invalid_hosts_are_rejected(self):
        with self.assertRaises(ValidationError):
            normalize_host("")
        with self.assertRaises(ValidationError):
            DomainAllowlist().set("ws5", ["not a host"])


class ConnectorControlTests(unittest.TestCase):
    def test_disable_for_one_investigation_or_one_connector(self):
        control = ConnectorControl()
        self.assertTrue(control.is_enabled("case-1", "virustotal"))
        control.disable("case-1")
        self.assertFalse(control.is_enabled("case-1", "virustotal"))
        control.enable("case-1", "virustotal")
        self.assertTrue(control.is_enabled("case-1", "virustotal"))
        self.assertFalse(control.is_enabled("case-1", "abuseipdb"))
        self.assertTrue(control.is_enabled("case-2", "virustotal"))
        with self.assertRaises(ConnectorDisabledError):
            control.assert_enabled("case-1", "abuseipdb")

    def test_disable_all_and_enable_all(self):
        control = ConnectorControl()
        control.disable("case-1", "virustotal")
        control.disable_all("case-1")
        self.assertFalse(control.is_enabled("case-1", "virustotal"))
        self.assertIn("case-1", control.snapshot()["disabled_investigations"])
        control.enable_all("case-1")
        self.assertTrue(control.is_enabled("case-1", "virustotal"))
        self.assertNotIn("case-1", control.snapshot()["disabled_investigations"])

    def test_restricted_records_never_reach_a_connector(self):
        control = ConnectorControl()
        control.labels.apply("ev-1", "restricted")
        items = [{"id": "ev-1"}, {"classification": "internal"}, {"classification": "TLP:RED"}]
        found = control.restricted_targets(items)
        self.assertEqual([index for index, _ in found], [0, 2])
        with self.assertRaises(RestrictedDataError):
            control.assert_no_restricted(items)
        control.assert_no_restricted([{"classification": "internal"}])


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.engine = GovernanceEngine()

    def test_every_field_is_described_and_nothing_is_sent(self):
        fields = {
            "api_key": "sk-live-secret",
            "email": "ana@example.org",
            "indicator": "example.com",
            "count": 2,
        }
        preview = self.engine.preview("virustotal", fields, purpose="abuse triage",
                                      target_host="https://www.virustotal.com/api/v3")
        actions = {item["field"]: item["action"] for item in preview["fields"]}
        self.assertEqual(preview["field_count"], 4)
        self.assertEqual(actions["api_key"], "hidden")
        self.assertEqual(actions["email"], "masked")
        self.assertEqual(actions["indicator"], "send")
        self.assertEqual(actions["count"], "send")
        self.assertTrue(preview["preview_sent_nothing"])
        self.assertNotIn("sk-live-secret", str(preview))

    def test_policy_and_allowlist_are_reflected(self):
        self.engine.allowlist.set("ws1", ["api.example.com"])
        self.engine.export_policy.add_rule("indicator", "deny")
        preview = self.engine.preview("custom", {"indicator": "x", "note": "y"},
                                      workspace_id="ws1", target_host="api.example.com")
        self.assertTrue(preview["domain_allowed"])
        self.assertEqual(preview["fields"][0]["action"], "withhold")
        self.assertFalse(preview["review_required"])
        denied = self.engine.preview("custom", {"indicator": "x"}, workspace_id="ws1",
                                     target_host="evil.example.net")
        self.assertFalse(denied["domain_allowed"])

    def test_restricted_and_disabled_connectors_are_flagged(self):
        self.engine.labels.apply("ev-1", "restricted")
        self.engine.connectors.disable("case-1")
        preview = self.engine.preview("misp", {"id": "ev-1"}, investigation_id="case-1")
        self.assertTrue(preview["contains_restricted_data"])
        self.assertFalse(preview["connector_enabled"])

    def test_preview_value_is_bounded(self):
        preview = build_payload_preview("x", {"note": "A" * 500})
        self.assertLessEqual(len(preview["fields"][0]["shown"]), 200)
        self.assertIn("500 chars", preview["fields"][0]["shown"])


class CollectionContextTests(unittest.TestCase):
    def test_privacy_policy_snapshot_stays_verifiable(self):
        ledger = PurposeLedger()  # independent ledger, no shared state
        self.assertEqual(ledger.snapshot(), [])
        policies = GovernanceEngine().policies
        snapshot = policies.record("col-1", version="v3", text="Coleta limitada.",
                                   investigation_id="case-1", at=1234.0)
        self.assertEqual(snapshot.recorded_at, 1234.0)
        self.assertEqual(len(snapshot.digest), 64)
        self.assertTrue(policies.verify("col-1", "Coleta limitada."))
        self.assertFalse(policies.verify("col-1", "Outra política."))
        self.assertEqual(policies.snapshot("col-1"), snapshot)
        self.assertEqual(len(policies.for_investigation("case-1")), 1)
        self.assertNotIn("Coleta limitada.", str(policies.snapshot_all()))

    def test_impact_assessment_approves_reviews_and_blocks(self):
        allowlist = DomainAllowlist()
        allowlist.set("ws1", ["api.example.com"])
        approved = assess_connector_impact("virustotal", purpose="Investigate abuse reports",
                                           destinations=["API.example.com"],
                                           retention_days=30, allowlist=allowlist,
                                           workspace_id="ws1")
        self.assertEqual(approved.recommendation, "approve")
        review = assess_connector_impact("custom", purpose="Investigate abuse reports",
                                         data_categories=["email"],
                                         destinations=["api.example.com"],
                                         retention_days=30)
        self.assertEqual(review.recommendation, "review")
        blocked = assess_connector_impact("custom", purpose="Investigate abuse reports",
                                          restricted_data=True, destinations=["api.example.com"],
                                          retention_days=30)
        self.assertEqual(blocked.recommendation, "block")
        self.assertIn("Bloquear", " ".join(blocked.mitigations))
        offlist = assess_connector_impact("custom", purpose="Investigate abuse reports",
                                          destinations=["evil.example.net"],
                                          retention_days=30, allowlist=allowlist,
                                          workspace_id="ws1")
        self.assertEqual(offlist.recommendation, "block")

    def test_impact_ledger_keeps_history(self):
        ledger = ImpactLedger()
        assessment = assess_connector_impact("misp", purpose="Share local indicators",
                                             destinations=["misp.example.org"],
                                             retention_days=90)
        ledger.record(assessment)
        self.assertEqual(ledger.latest("misp"), assessment)
        self.assertEqual(len(ledger.history("misp")), 1)
        self.assertIn("misp", ledger.snapshot())
        with self.assertRaises(ValidationError):
            ledger.record({"connector": "misp"})

    def test_purpose_is_separate_from_the_technical_query(self):
        ledger = PurposeLedger()
        record = ledger.document(
            "q-1", purpose="Investigate credential stuffing against our domains",
            technical_description="GET /api/v1/ip?q=<indicator>&limit=20",
            investigation_id="case-1", legal_basis="Legitimate security operations",
            at=100.0)
        self.assertEqual(record.purpose, "Investigate credential stuffing against our domains")
        self.assertEqual(record.technical_description, "GET /api/v1/ip?q=<indicator>&limit=20")
        self.assertEqual(ledger.get("q-1"), record)
        self.assertEqual(len(ledger.for_investigation("case-1")), 1)
        with self.assertRaises(ValidationError):
            ledger.document("q-2", purpose="short", technical_description="GET /x")
        with self.assertRaises(ValidationError):
            ledger.document("q-3", purpose="Same words here",
                            technical_description="same words here")

    def test_engine_summary_and_reset(self):
        engine = GovernanceEngine()
        engine.labels.apply("ev-1", "restricted")
        engine.tokenizer.token("case-1", "x")
        engine.allowlist.set("ws1", ["api.example.com"])
        engine.purposes.document("q-1", purpose="Investigate abuse reports",
                                 technical_description="GET /api/abuse")
        summary = engine.summary()
        self.assertEqual(summary["categories"], 4)
        self.assertEqual(summary["labels"], 1)
        self.assertEqual(summary["cases"], 1)
        self.assertEqual(summary["workspaces"], 1)
        self.assertEqual(summary["purposes"], 1)
        engine.reset()
        self.assertEqual(engine.summary()["labels"], 0)


class OfflineTests(unittest.TestCase):
    def test_workflows_never_open_a_socket(self):
        with patch("socket.socket", side_effect=AssertionError("network access")):
            engine = GovernanceEngine()
            engine.labels.apply("ev-1", "restricted")
            report = engine.personal_data_report({"email": "ana@example.org", "id": "ev-1"})
            self.assertTrue(report["review_required"])
            filtered, _ = engine.export_policy.apply({"ip": "10.0.0.1"})
            self.assertEqual(filtered["ip"], INTERNAL_IP_MASK)
            pseudonymize({"email": "ana@example.org"}, "case-1", engine.tokenizer)
            preview = engine.preview("virustotal", {"email": "ana@example.org"},
                                     target_host="virustotal.com")
            self.assertTrue(preview["preview_sent_nothing"])
            assessment = assess_connector_impact("custom", purpose="Investigate abuse",
                                                 destinations=["api.example.com"],
                                                 retention_days=30)
            engine.impacts.record(assessment)


if __name__ == "__main__":
    unittest.main()
