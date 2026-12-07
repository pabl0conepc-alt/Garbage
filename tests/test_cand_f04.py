"""Testes do lote F04 (CTI, detecção e vulnerabilidades) — fixtures sintéticas, sem rede."""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import cti_attack_coverage as coverage_mod
from garbage_intel.modules import cti_dissemination as dissem_mod
from garbage_intel.modules import cti_misp_galaxy as galaxy_mod
from garbage_intel.modules import cti_stix_patterns as stix_mod
from garbage_intel.modules import detection_lifecycle_cand_f1 as lifecycle_mod
from garbage_intel.modules import modules_actors as actors_mod
from garbage_intel.modules import modules_cisa_kev as kev_mod
from garbage_intel.modules import modules_correlation as corr_mod
from garbage_intel.modules import vuln_context_cand_f1 as vuln_mod
from garbage_intel.modules import vuln_remediation as rem_mod

COVERAGE = [
    {"technique_id": "T1059.001", "tactic": "execution", "name": "PowerShell", "score": 90},
    {"technique_id": "T1059.003", "tactic": "execution", "name": "Windows Command Shell", "score": 70},
    {"technique_id": "T1003.001", "tactic": "credential-access", "name": "LSASS Memory", "score": 20},
    {"technique_id": "T1078", "tactic": "initial-access", "name": "Valid Accounts", "score": 0},
]

SIGMA_RULE_A = {
    "id": "rule-a", "title": "PowerShell suspeito",
    "logsource": {"product": "windows", "service": "powershell"},
    "detection": {"selection": {"EventID": 4104, "ScriptBlockText": "Invoke-Mimikatz"},
                   "condition": "selection"},
    "level": "high", "status": "stable",
    "tags": ["attack.execution", "attack.t1059.001"],
}

SIGMA_RULE_B = {
    "id": "rule-b", "title": "PowerShell suspeito 2",
    "logsource": {"product": "windows", "service": "powershell"},
    "detection": {"selection": {"EventID": 4104, "ScriptBlockText": "Invoke-Mimikatz"},
                   "condition": "selection"},
    "level": "high", "status": "stable",
    "tags": ["attack.execution", "attack.t1059.001"],
}

SIGMA_RULE_C = {
    "id": "rule-c", "title": "Login falho em massa",
    "logsource": {"product": "linux", "service": "auth"},
    "detection": {"selection": {"EventID": 4625}, "condition": "selection"},
    "level": "medium", "status": "experimental",
    "tags": ["attack.credential-access", "attack.t1110"],
}

VEX_DOC = {
    "id": "vex-1", "author": "Vendor", "version": "1",
    "vulnerabilities": [
        {"cve": "CVE-2024-1234", "status": "affected",
         "products": ["produto-a 1.0"]},
        {"cve": "CVE-2024-5678", "status": "fixed",
         "products": ["produto-a 1.0"], "justification": "patch aplicado"},
    ],
}

KEV_CATALOG = {
    "title": "KEV", "version": "1",
    "vulnerabilities": [
        {"cveID": "CVE-2024-1234", "vendorProject": "Vendor",
         "product": "Produto A", "dateAdded": "2024-02-01",
         "dueDate": "2024-02-22", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2023-9999", "vendorProject": "Vendor",
         "product": "Produto B", "dateAdded": "2023-05-01",
         "dueDate": "2023-05-22", "knownRansomwareCampaignUse": "Unknown"},
    ],
}

GALAXY = {
    "name": "Threat Actor", "type": "threat-actor",
    "clusters": [
        {"value": "APT28", "description": "Grupo russo",
         "meta": {"synonyms": ["Fancy Bear"], "refs": ["https://example.com/apt28"]}},
        {"value": "APT29", "description": "Grupo russo 2",
         "meta": {"synonyms": ["Cozy Bear"]}},
    ],
}


class TestAttackCoverage(unittest.TestCase):
    def test_layer_build(self):
        layer = coverage_mod.attack_navigator_layer_build(COVERAGE, name="Teste")
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(len(layer["techniques"]), 4)
        by_id = {t["techniqueID"]: t for t in layer["techniques"]}
        self.assertEqual(by_id["T1059.001"]["score"], 90)
        self.assertEqual(by_id["T1059.001"]["color"], "#91cf60")
        self.assertEqual(by_id["T1078"]["color"], "#d73027")

    def test_layer_build_invalid(self):
        with self.assertRaises(ValidationError):
            coverage_mod.attack_navigator_layer_build([{"technique_id": "X1"}])
        with self.assertRaises(ValidationError):
            coverage_mod.attack_navigator_layer_build(COVERAGE, domain="nonsense")

    def test_layer_diff(self):
        old = coverage_mod.attack_navigator_layer_build(COVERAGE)
        new_cov = [dict(c, score=100) if c["technique_id"] == "T1078" else c for c in COVERAGE]
        new = coverage_mod.attack_navigator_layer_build(new_cov)
        diff = coverage_mod.attack_navigator_layer_diff(old, new)
        self.assertEqual(diff["summary"]["gains"], 1)
        self.assertEqual(diff["gains"][0]["technique_id"], "T1078")
        self.assertEqual(diff["summary"]["losses"], 0)

    def test_layer_diff_added_removed(self):
        old = coverage_mod.attack_navigator_layer_build(COVERAGE)
        new = coverage_mod.attack_navigator_layer_build(COVERAGE[:2])
        diff = coverage_mod.attack_navigator_layer_diff(old, new)
        self.assertEqual(diff["summary"]["removed"], 2)
        self.assertEqual(diff["summary"]["unchanged"], 2)

    def test_heatmap(self):
        heat = coverage_mod.attack_coverage_heatmap(COVERAGE)
        self.assertEqual(heat["matrix"]["execution"]["T1059.001"], 90)
        self.assertEqual(heat["coverage_by_tactic"]["execution"], 80)
        self.assertAlmostEqual(heat["overall"], 45.0)

    def test_heatmap_invalid_tactic(self):
        with self.assertRaises(ValidationError):
            coverage_mod.attack_coverage_heatmap(
                [{"technique_id": "T1059", "tactic": "nonsense", "score": 10}])

    def test_detection_gap(self):
        techniques = [
            {"technique_id": "T1059.001", "tactic": "execution", "detections": 5},
            {"technique_id": "T1003.001", "tactic": "credential-access", "detections": 0},
            {"technique_id": "T1078", "tactic": "initial-access", "detections": 0, "risk": 95},
        ]
        gaps = coverage_mod.attack_detection_gap(techniques)
        self.assertEqual([g["technique_id"] for g in gaps], ["T1078", "T1003.001"])
        self.assertEqual(gaps[0]["risk"], 95)

    def test_detection_gap_none(self):
        gaps = coverage_mod.attack_detection_gap(
            [{"technique_id": "T1059.001", "tactic": "execution", "detections": 3}])
        self.assertEqual(gaps, [])

    def test_asset_mapping(self):
        assets = [{"type": "endpoint"}, {"type": "identity"}, {"type": "network"}]
        result = coverage_mod.attack_asset_mapping(COVERAGE, assets)
        self.assertEqual(result["mapping"]["T1059.001"], ["endpoint"])
        self.assertIn("identity", result["mapping"]["T1003.001"])
        self.assertEqual(result["unmapped"], [])

    def test_asset_mapping_unmapped(self):
        result = coverage_mod.attack_asset_mapping(COVERAGE, [{"type": "ot"}])
        self.assertEqual(result["mapping"]["T1059.001"], [])
        self.assertIn("T1059.001", result["unmapped"])

    def test_control_mapping(self):
        controls = [{"id": "edr-x", "name": "EDR X", "techniques": ["T1059.001"]}]
        result = coverage_mod.attack_control_mapping(COVERAGE, controls)
        self.assertEqual(result["mapping"]["T1059.001"][0]["source"], "declared")
        self.assertEqual(result["mapping"]["T1059.001"][0]["id"], "edr-x")
        self.assertTrue(result["mapping"]["T1003.001"])

    def test_control_mapping_invalid(self):
        with self.assertRaises(ValidationError):
            coverage_mod.attack_control_mapping(COVERAGE, [{"name": ""}])

    def test_maturity_score(self):
        techniques = [
            {"technique_id": "T1059.001", "tactic": "execution", "rules": 3,
             "tested": True, "test_count": 10, "test_passed": 9,
             "score": 90, "last_tested": "2026-12-01T00:00:00Z"},
            {"technique_id": "T1078", "tactic": "initial-access", "rules": 0},
        ]
        result = coverage_mod.attack_detection_maturity_score(
            techniques, as_of="2026-12-06T00:00:00Z")
        self.assertEqual(result["techniques"]["T1059.001"]["score"], 5)
        self.assertEqual(result["techniques"]["T1059.001"]["level"], "otimizado")
        self.assertEqual(result["techniques"]["T1078"]["score"], 0)
        self.assertEqual(result["techniques"]["T1078"]["level"], "inicial")

    def test_maturity_score_bad_date(self):
        with self.assertRaises(ValidationError):
            coverage_mod.attack_detection_maturity_score(COVERAGE, as_of="ontem")

    def test_sigma_logsource_coverage(self):
        available = [{"product": "windows", "service": "powershell"}]
        result = coverage_mod.sigma_logsource_coverage(
            [SIGMA_RULE_A, SIGMA_RULE_C], available)
        self.assertEqual(result["covered"], ["rule-a"])
        self.assertEqual(result["uncovered"][0]["id"], "rule-c")
        self.assertEqual(result["coverage_pct"], 50.0)

    def test_sigma_logsource_coverage_empty(self):
        result = coverage_mod.sigma_logsource_coverage([], [])
        self.assertEqual(result["coverage_pct"], 0.0)

    def test_sigma_attack_coverage_map(self):
        result = coverage_mod.sigma_attack_coverage_map(
            [SIGMA_RULE_A, SIGMA_RULE_C],
            techniques=["T1059.001", "T1110", "T1078"])
        self.assertEqual(result["mapping"]["T1059.001"], ["rule-a"])
        self.assertEqual(result["uncovered_techniques"], ["T1078"])
        self.assertAlmostEqual(result["coverage_pct"], 66.67, places=2)

    def test_sigma_attack_coverage_map_no_technique(self):
        rule = dict(SIGMA_RULE_C, tags=[])
        result = coverage_mod.sigma_attack_coverage_map([rule])
        self.assertEqual(result["rules_without_technique"], ["rule-c"])


class TestDetectionLifecycle(unittest.TestCase):
    def test_similarity_duplicate(self):
        result = lifecycle_mod.sigma_rule_similarity(SIGMA_RULE_A, SIGMA_RULE_B)
        self.assertAlmostEqual(result["similarity"], 8 / 9, places=4)
        self.assertEqual(result["verdict"], "duplicate")

    def test_similarity_different(self):
        result = lifecycle_mod.sigma_rule_similarity(SIGMA_RULE_A, SIGMA_RULE_C)
        self.assertLess(result["similarity"], 0.5)
        self.assertEqual(result["verdict"], "different")

    def test_deprecate(self):
        result = lifecycle_mod.sigma_rule_deprecate(
            SIGMA_RULE_A, "Substituída por regra nova", replaced_by="rule-nova")
        self.assertEqual(result["status"], "deprecated")
        self.assertEqual(result["deprecated"]["replaced_by"], "rule-nova")
        self.assertEqual(SIGMA_RULE_A["status"], "stable")

    def test_deprecate_no_reason(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_deprecate(SIGMA_RULE_A, "  ")

    def test_supersede(self):
        result = lifecycle_mod.sigma_rule_supersede(SIGMA_RULE_A, SIGMA_RULE_B,
                                                    reason="melhoria")
        self.assertEqual(result["old_rule"]["status"], "superseded")
        self.assertEqual(result["old_rule"]["superseded_by"], "rule-b")
        self.assertIn("rule-a", result["new_rule"]["supersedes"])
        self.assertEqual(result["record"]["reason"], "melhoria")

    def test_supersede_self(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_supersede(SIGMA_RULE_A, SIGMA_RULE_A)

    def test_false_positive_analyze(self):
        fps = [{"Image": "chrome.exe"}, {"Image": "chrome.exe"}, {"Image": "notepad.exe"}]
        result = lifecycle_mod.sigma_false_positive_analyze(SIGMA_RULE_A, fps)
        self.assertEqual(result["false_positive_count"], 3)
        self.assertEqual(result["dominant_values"][0]["field"], "Image")
        self.assertTrue(any("chrome.exe" in s for s in result["suggestions"]))

    def test_false_positive_analyze_empty(self):
        result = lifecycle_mod.sigma_false_positive_analyze(SIGMA_RULE_A, [])
        self.assertEqual(result["suggestions"], ["Sem falsos positivos registrados; nada a ajustar."])

    def test_tune_high_fp(self):
        alerts = [{"outcome": "false_positive", "Image": "chrome.exe"}] * 4 + [
            {"outcome": "true_positive", "Image": "evil.exe"}]
        result = lifecycle_mod.sigma_rule_tune(SIGMA_RULE_A, alerts)
        self.assertEqual(result["false_positive_rate"], 0.8)
        self.assertTrue(result["suggestions"])

    def test_tune_no_alerts(self):
        result = lifecycle_mod.sigma_rule_tune(SIGMA_RULE_A, [])
        self.assertEqual(result["total_alerts"], 0)

    def test_tune_bad_outcome(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_tune(SIGMA_RULE_A, [{"outcome": "talvez"}])

    def test_test_generate(self):
        result = lifecycle_mod.sigma_rule_test_generate(SIGMA_RULE_A, positives=2, negatives=2)
        self.assertEqual(len(result["positive"]), 2)
        self.assertEqual(result["positive"][0]["event"]["EventID"], 4104)
        self.assertTrue(result["positive"][0]["should_match"])
        self.assertFalse(result["negative"][0]["should_match"])
        self.assertEqual(result["negative"][0]["event"]["EventID"], "benign-value")

    def test_test_generate_no_detection(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_test_generate({"id": "x", "title": "sem detecção"})

    def test_promote(self):
        result = lifecycle_mod.sigma_rule_promote(
            SIGMA_RULE_C, approver="Ana", comment="ok")
        self.assertEqual(result["status"], "production")
        self.assertEqual(result["approval"]["approver"], "Ana")
        self.assertEqual(result["approval"]["previous_status"], "experimental")

    def test_promote_already_production(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_promote(
                dict(SIGMA_RULE_A, status="production"), approver="Ana")

    def test_changelog(self):
        versions = [
            {"version": "1", "date": "2026-01-01", "level": "low", "status": "experimental"},
            {"version": "2", "date": "2026-02-01", "level": "high", "status": "stable"},
        ]
        log = lifecycle_mod.sigma_rule_changelog(versions)
        self.assertEqual(len(log), 2)
        self.assertEqual(log[0]["change_count"], 0)
        self.assertEqual({c["field"] for c in log[1]["changes"]}, {"level", "status"})

    def test_changelog_bad_input(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_changelog("não é lista")

    def test_deduplicate(self):
        result = lifecycle_mod.sigma_rule_deduplicate([SIGMA_RULE_A, SIGMA_RULE_B, SIGMA_RULE_C])
        self.assertEqual(result["kept_count"], 2)
        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(result["removed"][0]["kept_as"], "rule-a")

    def test_deduplicate_bad_threshold(self):
        with self.assertRaises(ValidationError):
            lifecycle_mod.sigma_rule_deduplicate([SIGMA_RULE_A], similarity_threshold=2)


class TestVulnContext(unittest.TestCase):
    def test_cvss31_max(self):
        result = vuln_mod.cvss31_calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(result["base_score"], 9.8)
        self.assertEqual(result["severity"], "Critical")
        self.assertIsNone(result["temporal_score"])

    def test_cvss31_scope_changed(self):
        result = vuln_mod.cvss31_calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(result["base_score"], 10.0)

    def test_cvss31_no_impact(self):
        result = vuln_mod.cvss31_calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        self.assertEqual(result["base_score"], 0.0)
        self.assertEqual(result["severity"], "None")

    def test_cvss31_temporal(self):
        result = vuln_mod.cvss31_calculate(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:R")
        # 9.8 * 0.94 * 0.95 * 0.96 = 8.4013 -> roundup 8.5
        self.assertEqual(result["temporal_score"], 8.5)

    def test_cvss31_invalid_metric(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cvss31_calculate("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_cvss40_canonical(self):
        result = vuln_mod.cvss40_calculate(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
        self.assertEqual(result["score"], 9.3)
        self.assertEqual(result["severity"], "Critical")
        self.assertEqual(result["macrovector"], "000200")
        self.assertEqual(result["label"], "CVSS-B")

    def test_cvss40_max(self):
        result = vuln_mod.cvss40_calculate(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H")
        self.assertEqual(result["score"], 10.0)
        self.assertEqual(result["macrovector"], "000100")

    def test_cvss40_threat(self):
        result = vuln_mod.cvss40_calculate(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P")
        self.assertEqual(result["label"], "CVSS-BT")
        self.assertEqual(result["macrovector"], "000210")
        self.assertEqual(result["score"], 8.9)

    def test_cvss40_no_impact(self):
        result = vuln_mod.cvss40_calculate(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")
        self.assertEqual(result["score"], 0.0)

    def test_cvss40_wrong_version(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cvss40_calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_vector_parse_valid(self):
        parsed = vuln_mod.cvss_vector_parse(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["version"], "3.1")

    def test_vector_parse_invalid(self):
        parsed = vuln_mod.cvss_vector_parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H")
        self.assertFalse(parsed["valid"])
        self.assertTrue(any("missing base metric" in e for e in parsed["errors"]))

    def test_vector_parse_garbage(self):
        parsed = vuln_mod.cvss_vector_parse("não é vetor")
        self.assertFalse(parsed["valid"])

    def test_vector_compare(self):
        result = vuln_mod.cvss_vector_compare(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(result["differing"], {"AV": {"a": "N", "b": "L"}})
        self.assertLess(result["score_b"], result["score_a"])
        self.assertTrue(result["same_version"])

    def test_vector_compare_invalid(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cvss_vector_compare("CVSS:3.1/AV:N", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_temporal_score(self):
        result = vuln_mod.cvss_temporal_score(9.8, e="P", rl="O", rc="R")
        self.assertEqual(result["temporal_score"], 8.5)
        self.assertEqual(result["severity"], "High")

    def test_temporal_score_bad_factor(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cvss_temporal_score(9.8, e="Z")

    def test_environmental_score(self):
        result = vuln_mod.cvss_environmental_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cr="H", ir="H", ar="H")
        self.assertEqual(result["environmental_score"], 9.8)

    def test_environmental_score_low_requirements(self):
        result = vuln_mod.cvss_environmental_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cr="L", ir="L", ar="L")
        self.assertLess(result["environmental_score"], 9.8)

    def test_cpe_match(self):
        result = vuln_mod.cpe_match_product(
            "cpe:2.3:a:vendor:produto:1.0:*:*:*:*:*:*:*",
            {"vendor": "vendor", "product": "produto", "version": "1.0"})
        self.assertTrue(result["match"])

    def test_cpe_match_wildcard(self):
        result = vuln_mod.cpe_match_product(
            "cpe:2.3:a:vendor:*:*:*:*:*:*:*:*:*",
            {"vendor": "vendor", "product": "qualquer", "version": "2.0"})
        self.assertTrue(result["match"])

    def test_cpe_no_match(self):
        result = vuln_mod.cpe_match_product(
            "cpe:2.3:a:vendor:produto:1.0:*:*:*:*:*:*:*",
            {"vendor": "vendor", "product": "outro", "version": "1.0"})
        self.assertFalse(result["match"])

    def test_cpe_invalid(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cpe_match_product("cpe:2.2:a:vendor:produto",
                                       {"vendor": "vendor", "product": "produto"})

    def test_cpe_version_range(self):
        result = vuln_mod.cpe_version_range_match(
            {"cpe": "cpe:2.3:a:vendor:produto:*:*:*:*:*:*:*:*",
             "version_start_including": "1.0", "version_end_excluding": "2.0"},
            "1.5")
        self.assertTrue(result["match"])

    def test_cpe_version_range_out(self):
        result = vuln_mod.cpe_version_range_match(
            {"cpe": "cpe:2.3:a:vendor:produto:*:*:*:*:*:*:*:*",
             "version_start_including": "1.0", "version_end_excluding": "2.0"},
            "2.0")
        self.assertFalse(result["match"])
        self.assertEqual(result["decided_by"], "version_end_excluding")

    def test_cve_discrepancy(self):
        records = [
            {"cve": "CVE-2024-1234", "source": "NVD", "score": 9.8},
            {"cve": "CVE-2024-1234", "source": "Vendor", "score": 7.5},
            {"cve": "CVE-2024-5678", "source": "NVD", "score": 5.0},
            {"cve": "CVE-2024-5678", "source": "Vendor", "score": 5.0},
        ]
        result = vuln_mod.cve_cvss_discrepancy(records)
        self.assertEqual(result["cves"]["CVE-2024-1234"]["delta"], 2.3)
        self.assertTrue(result["cves"]["CVE-2024-1234"]["discrepancy"])
        self.assertFalse(result["cves"]["CVE-2024-5678"]["discrepancy"])
        self.assertEqual(result["discrepant"], ["CVE-2024-1234"])

    def test_cve_discrepancy_bad_cve(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cve_cvss_discrepancy([{"cve": "CVE-1", "source": "NVD", "score": 5.0}])


class TestDissemination(unittest.TestCase):
    def test_misp_sharing_group_check(self):
        event = {"distribution": 4, "sharing_group_id": "sg-1"}
        group = {"id": "sg-1", "name": "Grupo", "orgs": ["org-a"]}
        result = dissem_mod.misp_sharing_group_check(event, group)
        self.assertTrue(result["allowed"])

    def test_misp_sharing_group_check_wrong_group(self):
        event = {"distribution": 4, "sharing_group_id": "sg-2"}
        group = {"id": "sg-1", "name": "Grupo"}
        result = dissem_mod.misp_sharing_group_check(event, group)
        self.assertFalse(result["allowed"])

    def test_misp_sharing_group_check_org_only(self):
        event = {"distribution": 0, "orgc_id": "org-b"}
        group = {"id": "sg-1", "orgs": ["org-a"]}
        result = dissem_mod.misp_sharing_group_check(event, group)
        self.assertFalse(result["allowed"])

    def test_misp_event_anonymize(self):
        event = {"uuid": "abc", "orgc": "Org X", "reporter": "Fulano",
                 "info": "Evento", "Attribute": [{"type": "ip", "value": "1.2.3.4",
                                                  "comment": "contato a@b.com"}]}
        result = dissem_mod.misp_event_anonymize(event)
        self.assertNotIn("orgc", result["event"])
        self.assertNotIn("reporter", result["event"])
        self.assertEqual(result["event"]["uuid"], "abc")
        self.assertIn("orgc", result["removed_fields"])
        self.assertIn("[email removido]", result["event"]["Attribute"][0]["comment"])

    def test_tlp_label_apply(self):
        result = dissem_mod.tlp_label_apply({"title": "Doc"}, "amber")
        self.assertEqual(result["tlp"], "TLP:AMBER")

    def test_tlp_label_apply_list(self):
        result = dissem_mod.tlp_label_apply([{"value": "1.2.3.4"}], "green")
        self.assertEqual(result["items"][0]["tlp"], "TLP:GREEN")

    def test_tlp_label_apply_bad(self):
        with self.assertRaises(ValidationError):
            dissem_mod.tlp_label_apply({"title": "Doc"}, "ultrassecreto")

    def test_tlp_share_check(self):
        self.assertTrue(dissem_mod.tlp_share_check("TLP:CLEAR", "public")["allowed"])
        self.assertFalse(dissem_mod.tlp_share_check("TLP:RED", "public")["allowed"])
        self.assertTrue(dissem_mod.tlp_share_check("TLP:RED", "named")["allowed"])
        self.assertFalse(dissem_mod.tlp_share_check("TLP:AMBER", "community")["allowed"])

    def test_tlp_share_check_bad_audience(self):
        with self.assertRaises(ValidationError):
            dissem_mod.tlp_share_check("TLP:GREEN", "vizinhos")

    def test_share_agreement_check(self):
        share = {"tlp": "TLP:GREEN", "audience": "community", "attribution": True}
        agreement = {"allowed_tlp": "TLP:AMBER", "allowed_audiences": ["community"],
                     "require_attribution": True}
        result = dissem_mod.share_agreement_check(share, agreement)
        self.assertTrue(result["allowed"])

    def test_share_agreement_check_violations(self):
        share = {"tlp": "TLP:RED", "audience": "public"}
        agreement = {"allowed_tlp": "TLP:AMBER", "allowed_audiences": ["community"],
                     "require_attribution": True, "embargo_until": "2999-01-01"}
        result = dissem_mod.share_agreement_check(share, agreement)
        self.assertFalse(result["allowed"])
        self.assertGreaterEqual(len(result["violations"]), 3)

    def test_dissemination_list_build(self):
        package = {"tlp": "TLP:AMBER"}
        recipients = [
            {"name": "Ana", "clearance_tlp": "TLP:RED"},
            {"name": "Beto", "clearance_tlp": "TLP:GREEN"},
            {"name": "Cid"},
        ]
        result = dissem_mod.dissemination_list_build(package, recipients)
        self.assertEqual([r["name"] for r in result["authorized"]], ["Ana"])
        self.assertEqual(result["excluded_count"], 2)

    def test_dissemination_package_build(self):
        items = [{"title": "IoC", "tlp": "TLP:GREEN"}, {"title": "Relato"}]
        package = dissem_mod.dissemination_package_build(
            items, source="Fonte X", title="Pacote 1")
        self.assertEqual(package["tlp"], "TLP:GREEN")
        self.assertEqual(package["item_count"], 2)
        self.assertEqual(package["items"][1]["tlp"], "TLP:GREEN")

    def test_dissemination_package_build_less_restrictive(self):
        with self.assertRaises(ValidationError):
            dissem_mod.dissemination_package_build(
                [{"title": "IoC", "tlp": "TLP:RED"}], tlp="TLP:GREEN")

    def test_cti_briefing_generate(self):
        items = [
            {"title": "Ransomware ativo", "priority": "critical", "summary": "Campanha X"},
            {"title": "Phishing", "priority": "low"},
        ]
        briefing = dissem_mod.cti_briefing_generate(items, title="Briefing semanal")
        self.assertEqual(briefing["items"][0]["priority"], "critical")
        self.assertIn("Ransomware ativo", briefing["key_points"][0])
        self.assertIn("2 itens", briefing["executive_summary"])

    def test_cti_briefing_bad_priority(self):
        with self.assertRaises(ValidationError):
            dissem_mod.cti_briefing_generate([{"title": "X", "priority": "urgente"}])


class TestCorrelation(unittest.TestCase):
    def test_indicator_sets(self):
        sets = {
            "fonte-a": ["1.2.3.4", "evil.com", "hash1"],
            "fonte-b": ["1.2.3.4", "evil.com", "hash2"],
        }
        result = corr_mod.correlate_indicator_sets(sets)
        self.assertEqual(result["shared"]["1.2.3.4"], ["fonte-a", "fonte-b"])
        self.assertEqual(result["pairs"][0]["shared_count"], 2)
        self.assertEqual(result["exclusive"]["fonte-a"], ["hash1"])

    def test_indicator_sets_list_form(self):
        sets = [{"source": "a", "indicators": ["x"]}, {"source": "b", "indicators": ["x", "y"]}]
        result = corr_mod.correlate_indicator_sets(sets)
        self.assertEqual(result["shared_count"], 1)

    def test_indicator_sets_bad(self):
        with self.assertRaises(ValidationError):
            corr_mod.correlate_indicator_sets({"a": "não é lista"})

    def test_campaign_cluster(self):
        items = [
            {"id": "c1", "indicators": ["1.2.3.4", "evil.com"], "ttps": ["T1059.001"]},
            {"id": "c2", "indicators": ["1.2.3.4", "evil.com"], "ttps": ["T1059.001"]},
            {"id": "c3", "indicators": ["9.9.9.9"], "ttps": ["T1078"]},
        ]
        result = corr_mod.correlate_campaign_cluster(items)
        self.assertEqual(result["cluster_count"], 2)
        biggest = result["clusters"][0]
        self.assertEqual(biggest["members"], ["c1", "c2"])

    def test_campaign_cluster_no_id(self):
        with self.assertRaises(ValidationError):
            corr_mod.correlate_campaign_cluster([{"indicators": ["x"]}])

    def test_ttp_chain(self):
        ttps = [
            {"technique_id": "T1059.001", "tactic": "execution"},
            {"technique_id": "T1595", "tactic": "reconnaissance"},
            {"technique_id": "T1078", "tactic": "initial-access"},
        ]
        result = corr_mod.correlate_ttp_chain(ttps)
        self.assertEqual([t["technique_id"] for t in result["chain"]],
                         ["T1595", "T1078", "T1059.001"])
        self.assertIn("resource-development", result["gaps"])
        self.assertFalse(result["coherent"])

    def test_ttp_chain_string_ids(self):
        result = corr_mod.correlate_ttp_chain(["T1059.001", "T1078"])
        self.assertEqual(result["length"], 2)

    def test_ttp_chain_bad_id(self):
        with self.assertRaises(ValidationError):
            corr_mod.correlate_ttp_chain(["não-técnica"])

    def test_temporal_window(self):
        events = [
            {"id": "e1", "timestamp": "2026-12-06T10:00:00Z"},
            {"id": "e2", "timestamp": "2026-12-06T10:30:00Z"},
            {"id": "e3", "timestamp": "2026-12-06T15:00:00Z"},
        ]
        result = corr_mod.correlate_temporal_window(events, window_seconds=3600)
        self.assertEqual(result["window_count"], 2)
        self.assertEqual(result["windows"][0]["event_count"], 2)

    def test_temporal_window_bad_timestamp(self):
        with self.assertRaises(ValidationError):
            corr_mod.correlate_temporal_window([{"id": "e1", "timestamp": "ontem"}])

    def test_entity_graph(self):
        entities = [{"id": "a", "type": "ip"}, {"id": "b", "type": "domain"},
                    {"id": "c", "type": "hash"}]
        relationships = [{"source": "a", "target": "b", "weight": 2},
                         {"source": "a", "target": "b", "weight": 3},
                         {"source": "b", "target": "c"}]
        result = corr_mod.correlate_entity_graph(entities, relationships)
        self.assertEqual(result["edge_count"], 2)
        self.assertEqual(result["edges"][0]["weight"], 5)
        self.assertEqual(result["degrees"]["b"], 2)
        self.assertEqual(result["component_count"], 1)

    def test_entity_graph_unknown_entity(self):
        with self.assertRaises(ValidationError):
            corr_mod.correlate_entity_graph(
                [{"id": "a"}], [{"source": "a", "target": "fantasma"}])

    def test_shared_infrastructure(self):
        campaigns = [
            {"id": "camp1", "infrastructure": ["1.2.3.4", "evil.com"]},
            {"id": "camp2", "infrastructure": ["1.2.3.4", "outro.com"]},
            {"id": "camp3", "infrastructure": ["9.9.9.9"]},
        ]
        result = corr_mod.correlate_shared_infrastructure(campaigns)
        self.assertEqual(result["shared_infrastructure"], {"1.2.3.4": ["camp1", "camp2"]})

    def test_malware_family(self):
        samples = [{"id": "s1", "indicators": ["hash-a", "rule-x", "string-z"]}]
        families = [{"family": "Emotet", "indicators": ["hash-a", "rule-x", "other"]},
                    {"family": "TrickBot", "indicators": ["hash-b"]}]
        result = corr_mod.correlate_malware_family(samples, families)
        self.assertEqual(result["samples"]["s1"]["family"], "Emotet")
        self.assertGreater(result["samples"]["s1"]["confidence"], 0.4)

    def test_malware_family_unassigned(self):
        result = corr_mod.correlate_malware_family(
            [{"id": "s1", "indicators": ["nada-a-ver"]}],
            [{"family": "Emotet", "indicators": ["hash-a"]}])
        self.assertIsNone(result["samples"]["s1"]["family"])
        self.assertEqual(result["unassigned"], 1)

    def test_actor_overlap(self):
        result = corr_mod.correlate_actor_overlap(
            {"name": "APT28", "ttps": ["T1059.001", "T1078", "T1003.001"]},
            {"name": "APT29", "ttps": ["T1059.001", "T1027"]})
        self.assertEqual(result["shared_ttps"], ["T1059.001"])
        self.assertAlmostEqual(result["jaccard"], 0.25)
        self.assertEqual(result["only_b"], ["T1027"])


class TestVulnRemediation(unittest.TestCase):
    def test_vex_parse_openvex(self):
        result = rem_mod.vex_document_parse(VEX_DOC)
        self.assertEqual(result["vulnerabilities"]["CVE-2024-1234"]["status"], "affected")
        self.assertEqual(result["vulnerabilities"]["CVE-2024-5678"]["status"], "fixed")
        self.assertEqual(result["status_summary"], {"affected": 1, "fixed": 1})

    def test_vex_parse_csaf(self):
        doc = {"vulnerabilities": [
            {"cve": "CVE-2024-1234",
             "product_status": {"known_affected": ["prod-a"], "fixed": ["prod-b"]}}]}
        result = rem_mod.vex_document_parse(doc)
        self.assertEqual(result["vulnerabilities"]["CVE-2024-1234"]["status"], "affected")
        self.assertEqual(result["vulnerabilities"]["CVE-2024-1234"]["products"]["fixed"], ["prod-b"])

    def test_vex_parse_bad_status(self):
        with self.assertRaises(ValidationError):
            rem_mod.vex_document_parse(
                {"vulnerabilities": [{"cve": "CVE-2024-1234", "status": "talvez"}]})

    def test_vex_status_track(self):
        v1 = dict(VEX_DOC, version="1")
        v2 = {"version": "2", "vulnerabilities": [
            {"cve": "CVE-2024-1234", "status": "fixed", "products": ["produto-a 1.0"]},
            {"cve": "CVE-2024-5678", "status": "fixed", "products": ["produto-a 1.0"]}]}
        result = rem_mod.vex_status_track([v1, v2])
        self.assertEqual(result["changed_cves"], ["CVE-2024-1234"])
        self.assertEqual(result["changes"]["CVE-2024-1234"][0]["to"], "fixed")

    def test_exception_request(self):
        record = rem_mod.vuln_exception_request(
            "CVE-2024-1234", requester="Ana", justification="Sistema legado",
            expires="2999-01-01", approver="Chefe")
        self.assertEqual(record["status"], "approved")
        self.assertEqual(record["cve"], "CVE-2024-1234")

    def test_exception_request_pending(self):
        record = rem_mod.vuln_exception_request(
            {"cve": "CVE-2024-1234", "product": "prod-a"}, requester="Ana",
            justification="Aguardando janela", expires="2999-01-01")
        self.assertEqual(record["status"], "pending")

    def test_exception_request_past_expiry(self):
        with self.assertRaises(ValidationError):
            rem_mod.vuln_exception_request(
                "CVE-2024-1234", requester="Ana", justification="x", expires="2020-01-01")

    def test_exception_expire(self):
        exceptions = [
            {"cve": "CVE-2024-1234", "status": "approved", "expires": "2020-01-01"},
            {"cve": "CVE-2024-5678", "status": "approved", "expires": "2999-01-01"},
        ]
        result = rem_mod.vuln_exception_expire(exceptions, as_of="2026-12-06")
        self.assertEqual(result["expired_count"], 1)
        self.assertEqual(result["expired"][0]["status"], "expired")
        self.assertEqual(result["active_count"], 1)

    def test_remediation_track(self):
        items = [
            {"cve": "CVE-2024-1234", "status": "fixed", "owner": "Ana"},
            {"cve": "CVE-2024-5678", "status": "open", "owner": "Ana", "due_date": "2020-01-01"},
            {"cve": "CVE-2024-9999", "status": "in_progress", "owner": "Beto"},
        ]
        result = rem_mod.vuln_remediation_track(items, as_of="2026-12-06")
        self.assertAlmostEqual(result["progress_pct"], 33.33, places=2)
        self.assertEqual(result["overdue"], ["CVE-2024-5678"])
        self.assertEqual(result["by_owner"]["Ana"]["fixed"], 1)

    def test_remediation_track_bad_status(self):
        with self.assertRaises(ValidationError):
            rem_mod.vuln_remediation_track([{"cve": "CVE-2024-1234", "status": "sumiu"}])

    def test_sla_breach_report(self):
        items = [
            {"cve": "CVE-2024-1234", "severity": "critical",
             "discovered_at": "2026-01-01", "status": "open"},
            {"cve": "CVE-2024-5678", "severity": "low",
             "discovered_at": "2026-12-01", "status": "open"},
        ]
        result = rem_mod.vuln_sla_breach_report(
            items, {"critical": 15, "high": 30, "medium": 60, "low": 90})
        self.assertEqual(result["breached_count"], 1)
        self.assertEqual(result["breached"][0]["cve"], "CVE-2024-1234")
        self.assertEqual(result["by_severity"]["critical"]["breached"], 1)

    def test_sla_breach_report_no_sla(self):
        with self.assertRaises(ValidationError):
            rem_mod.vuln_sla_breach_report(
                [{"cve": "CVE-2024-1234", "severity": "critical",
                  "discovered_at": "2026-01-01", "status": "open"}], {"low": 90})

    def test_risk_acceptance_record(self):
        record = rem_mod.vuln_risk_acceptance_record(
            "CVE-2024-1234", approver="Chefe", justification="Risco baixo no contexto",
            compensating_controls=["WAF", "monitoramento"])
        self.assertEqual(record["status"], "accepted")
        self.assertEqual(record["compensating_controls"], ["WAF", "monitoramento"])

    def test_risk_acceptance_no_approver(self):
        with self.assertRaises(ValidationError):
            rem_mod.vuln_risk_acceptance_record("CVE-2024-1234", approver=" ",
                                                justification="x")

    def test_patch_window_plan(self):
        vulns = [
            {"cve": "CVE-2024-1234", "severity": "critical"},
            {"cve": "CVE-2024-5678", "severity": "low"},
            {"cve": "CVE-2024-9999", "severity": "high"},
        ]
        windows = [{"id": "janela-1", "date": "2026-12-10", "capacity": 2},
                   {"id": "janela-2", "date": "2026-12-17", "capacity": 2}]
        result = rem_mod.vuln_patch_window_plan(vulns, windows=windows)
        self.assertEqual([v["cve"] for v in result["windows"][0]["assigned"]],
                         ["CVE-2024-1234", "CVE-2024-9999"])
        self.assertEqual(result["unassigned_count"], 0)

    def test_patch_window_plan_overflow(self):
        vulns = [{"cve": f"CVE-2024-{1000 + i}", "severity": "low"} for i in range(5)]
        result = rem_mod.vuln_patch_window_plan(
            vulns, windows=[{"id": "j1", "capacity": 2}])
        self.assertEqual(result["unassigned_count"], 3)


class TestMispGalaxy(unittest.TestCase):
    def test_parse_galaxy(self):
        result = galaxy_mod.parse_misp_galaxy(GALAXY)
        self.assertEqual(result["cluster_count"], 2)
        self.assertEqual(result["index"]["apt28"]["value"], "APT28")
        self.assertEqual(result["clusters"][0]["synonyms"], ["Fancy Bear"])

    def test_parse_galaxy_no_name(self):
        with self.assertRaises(ValidationError):
            galaxy_mod.parse_misp_galaxy({"clusters": []})

    def test_cluster_search(self):
        matches = galaxy_mod.misp_galaxy_cluster_search(GALAXY, "fancy")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["value"], "APT28")
        self.assertIn("synonym", matches[0]["matched_on"])

    def test_cluster_search_description(self):
        matches = galaxy_mod.misp_galaxy_cluster_search(GALAXY, "russo")
        self.assertEqual(len(matches), 2)

    def test_cluster_search_empty_query(self):
        with self.assertRaises(ValidationError):
            galaxy_mod.misp_galaxy_cluster_search(GALAXY, " ")

    def test_taxonomy_parse(self):
        taxonomy = {
            "namespace": "tlp", "description": "TLP",
            "predicates": [
                {"predicate": "amber", "values": [
                    {"value": "amber", "colour": "#FFC000"}]},
                {"predicate": "red", "values": ["red"]},
            ],
        }
        result = galaxy_mod.misp_tag_taxonomy_parse(taxonomy)
        self.assertEqual(result["predicate_count"], 2)
        self.assertEqual(result["predicates"]["amber"]["values"][0]["colour"], "#FFC000")

    def test_taxonomy_parse_bad(self):
        with self.assertRaises(ValidationError):
            galaxy_mod.misp_tag_taxonomy_parse({"predicates": []})

    def test_tag_normalize(self):
        result = galaxy_mod.misp_tag_normalize("tlp:amber")
        self.assertEqual(result["tag"], "tlp:amber")
        result = galaxy_mod.misp_tag_normalize('misp-galaxy:threat-actor="APT28"')
        self.assertEqual(result["namespace"], "misp-galaxy")
        self.assertEqual(result["value"], "APT28")

    def test_tag_normalize_dict(self):
        result = galaxy_mod.misp_tag_normalize(
            {"namespace": "tlp", "predicate": "green", "value": ""})
        self.assertEqual(result["tag"], "tlp:green")

    def test_tag_normalize_bad(self):
        with self.assertRaises(ValidationError):
            galaxy_mod.misp_tag_normalize("só-uma-palavra")

    def test_warninglist_match_string(self):
        lists = [{"name": "google", "type": "string", "values": ["8.8.8.8", "1.1.1.1"]}]
        result = galaxy_mod.misp_warninglist_match("8.8.8.8", lists)
        self.assertTrue(result["match"])
        self.assertEqual(result["matches"][0]["list"], "google")

    def test_warninglist_match_cidr(self):
        lists = [{"name": "privada", "type": "cidr", "values": ["10.0.0.0/8"]}]
        self.assertTrue(galaxy_mod.misp_warninglist_match("10.1.2.3", lists)["match"])
        self.assertFalse(galaxy_mod.misp_warninglist_match("8.8.8.8", lists)["match"])

    def test_warninglist_match_substring(self):
        lists = [{"name": "domínios", "type": "substring", "values": ["google"]}]
        self.assertTrue(galaxy_mod.misp_warninglist_match("mail.google.com", lists)["match"])

    def test_warninglist_update(self):
        current = {"name": "lista", "type": "string", "values": ["a", "b"]}
        export = {"name": "lista", "type": "string", "values": ["b", "c"]}
        result = galaxy_mod.misp_warninglist_update(current, export)
        self.assertEqual(result["added"], ["c"])
        self.assertEqual(result["removed"], ["a"])
        self.assertEqual(result["warninglist"]["values"], ["b", "c"])

    def test_galaxy_relationship_map(self):
        galaxies = [
            {"name": "Threat Actor", "clusters": [
                {"value": "APT28", "meta": {"related": ["Sofacy"]}}]},
            {"name": "Malware", "clusters": [
                {"value": "Sofacy", "meta": {}}]},
        ]
        result = galaxy_mod.misp_galaxy_relationship_map(galaxies)
        self.assertEqual(result["relationship_count"], 1)
        self.assertEqual(result["relationships"]["Threat Actor:APT28"][0]["target"], "Sofacy")

    def test_galaxy_relationship_map_empty(self):
        result = galaxy_mod.misp_galaxy_relationship_map([GALAXY])
        self.assertEqual(result["relationship_count"], 0)


class TestStixPatterns(unittest.TestCase):
    PATTERN = ("[ipv4-addr:value = '10.0.0.1' AND domain-name:value = 'evil.com'] "
               "FOLLOWEDBY [file:hashes.'SHA-256' = 'abc123'] WITHIN 300 SECONDS")

    def test_parse_simple(self):
        ast = stix_mod.parse_stix_pattern("[ipv4-addr:value = '10.0.0.1']")
        self.assertEqual(ast["op"], "observation")
        comparison = ast["expression"]
        self.assertEqual(comparison["object"], "ipv4-addr")
        self.assertEqual(comparison["property"], ["value"])
        self.assertEqual(comparison["value"], "10.0.0.1")

    def test_parse_and_or(self):
        ast = stix_mod.parse_stix_pattern(
            "[file:name = 'evil.exe' OR file:name = 'bad.exe' AND file:size > 1000]")
        self.assertEqual(ast["expression"]["op"], "or")

    def test_parse_followedby_within(self):
        ast = stix_mod.parse_stix_pattern(self.PATTERN)
        self.assertEqual(ast["op"], "followedby")
        self.assertEqual(len(ast["operands"]), 2)
        self.assertEqual(ast["operands"][1]["qualifiers"], {"within": 300})

    def test_parse_start_stop(self):
        ast = stix_mod.parse_stix_pattern(
            "[url:value = 'http://evil.com'] START t'2026-01-01T00:00:00Z' "
            "STOP t'2026-01-02T00:00:00Z'")
        self.assertEqual(ast["qualifiers"]["start"], "2026-01-01T00:00:00Z")

    def test_parse_in_list(self):
        ast = stix_mod.parse_stix_pattern(
            "[ipv4-addr:value IN ('10.0.0.1', '10.0.0.2')]")
        comparison = ast["expression"]
        self.assertEqual(comparison["operator"], "IN")
        self.assertEqual(comparison["value"], ["10.0.0.1", "10.0.0.2"])

    def test_parse_not(self):
        ast = stix_mod.parse_stix_pattern("[NOT file:name = 'good.exe']")
        self.assertEqual(ast["expression"]["op"], "not")

    def test_parse_invalid(self):
        with self.assertRaises(ValidationError):
            stix_mod.parse_stix_pattern("[ipv4-addr:value == '10.0.0.1']")
        with self.assertRaises(ValidationError):
            stix_mod.parse_stix_pattern("ipv4-addr:value = '10.0.0.1'")
        with self.assertRaises(ValidationError):
            stix_mod.parse_stix_pattern("")

    def test_render_roundtrip(self):
        rendered = stix_mod.render_stix_pattern(self.PATTERN)
        self.assertEqual(rendered, self.PATTERN)
        ast = stix_mod.parse_stix_pattern(rendered)
        self.assertEqual(stix_mod.render_stix_pattern(ast), self.PATTERN)

    def test_render_escaping(self):
        rendered = stix_mod.render_stix_pattern("[file:name = 'o''brien.exe']")
        self.assertIn("o''brien.exe", rendered)

    def test_validate_ok(self):
        result = stix_mod.validate_stix_pattern(self.PATTERN)
        self.assertTrue(result["valid"])
        self.assertEqual(result["observables"], ["domain-name", "file", "ipv4-addr"])
        self.assertIsNotNone(result["ast"])

    def test_validate_unknown_type(self):
        result = stix_mod.validate_stix_pattern("[nave:value = 'x']")
        self.assertFalse(result["valid"])
        self.assertTrue(any("unknown observable type" in e for e in result["errors"]))

    def test_validate_unknown_property(self):
        result = stix_mod.validate_stix_pattern("[ipv4-addr:cor = 'azul']")
        self.assertFalse(result["valid"])

    def test_validate_bad_operator_value(self):
        result = stix_mod.validate_stix_pattern("[file:name LIKE 123]")
        self.assertFalse(result["valid"])

    def test_validate_syntax_error(self):
        result = stix_mod.validate_stix_pattern("[file:name = ]")
        self.assertFalse(result["valid"])

    def test_to_query(self):
        query = stix_mod.stix_pattern_to_query("[ipv4-addr:value = '10.0.0.1' AND file:size > 100]")
        self.assertEqual(query["logic"], "and")
        self.assertEqual(query["conditions"][0]["field"], "ipv4-addr.value")
        self.assertEqual(query["conditions"][1]["operator"], ">")

    def test_to_query_or(self):
        query = stix_mod.stix_pattern_to_query("[file:name = 'a.exe' OR file:name = 'b.exe']")
        self.assertEqual(query["logic"], "or")

    def test_extract_observables(self):
        result = stix_mod.extract_stix_observables(self.PATTERN)
        self.assertEqual(result["object_types"], ["domain-name", "file", "ipv4-addr"])
        self.assertEqual(result["properties"]["file"], ["hashes.'SHA-256'"])
        self.assertEqual(result["comparison_count"], 3)

    def test_simplify_duplicates(self):
        result = stix_mod.stix_pattern_simplify(
            "[ipv4-addr:value = '10.0.0.1' AND ipv4-addr:value = '10.0.0.1']")
        self.assertEqual(result["removed"], 1)
        self.assertEqual(result["pattern"], "[ipv4-addr:value = '10.0.0.1']")

    def test_simplify_no_duplicates(self):
        result = stix_mod.stix_pattern_simplify("[ipv4-addr:value = '10.0.0.1']")
        self.assertEqual(result["removed"], 0)

    def test_overlap_identical(self):
        result = stix_mod.stix_pattern_overlap(
            "[ipv4-addr:value = '10.0.0.1']", "[ipv4-addr:value = '10.0.0.1']")
        self.assertEqual(result["overlap"], 1.0)

    def test_overlap_partial(self):
        result = stix_mod.stix_pattern_overlap(
            "[ipv4-addr:value = '10.0.0.1' AND file:name = 'a.exe']",
            "[ipv4-addr:value = '10.0.0.1' AND file:name = 'b.exe']")
        self.assertAlmostEqual(result["overlap"], 1 / 3, places=2)
        self.assertEqual(result["shared_object_types"], ["file", "ipv4-addr"])

    def test_overlap_none(self):
        result = stix_mod.stix_pattern_overlap(
            "[ipv4-addr:value = '10.0.0.1']", "[domain-name:value = 'evil.com']")
        self.assertEqual(result["overlap"], 0.0)


class TestCisaKev(unittest.TestCase):
    def test_catalog_parse(self):
        result = kev_mod.kev_catalog_parse(KEV_CATALOG)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["index"]["CVE-2024-1234"]["product"], "Produto A")
        self.assertEqual(result["index"]["CVE-2024-1234"]["due_date"], "2024-02-22")
        self.assertEqual(result["ransomware_count"], 1)

    def test_catalog_parse_no_vulnerabilities(self):
        with self.assertRaises(ValidationError):
            kev_mod.kev_catalog_parse({"title": "vazio"})

    def test_due_date_track(self):
        result = kev_mod.kev_due_date_track(KEV_CATALOG, as_of="2024-02-20")
        self.assertEqual(result["due_soon_count"], 1)
        self.assertEqual(result["due_soon"][0]["cve"], "CVE-2024-1234")
        self.assertEqual(result["due_soon"][0]["days_left"], 2)
        self.assertEqual(result["overdue_count"], 1)

    def test_due_date_track_overdue(self):
        result = kev_mod.kev_due_date_track(KEV_CATALOG, as_of="2024-03-01")
        self.assertEqual(result["overdue_count"], 2)

    def test_due_date_track_parsed_catalog(self):
        parsed = kev_mod.kev_catalog_parse(KEV_CATALOG)
        result = kev_mod.kev_due_date_track(parsed, as_of="2024-02-20")
        self.assertEqual(result["total"], 2)

    def test_exploited_check_true(self):
        result = kev_mod.kev_exploited_check("CVE-2024-1234", KEV_CATALOG)
        self.assertTrue(result["exploited"])
        self.assertEqual(result["entry"]["vendor"], "Vendor")

    def test_exploited_check_false(self):
        result = kev_mod.kev_exploited_check("CVE-2024-0001", KEV_CATALOG)
        self.assertFalse(result["exploited"])
        self.assertIsNone(result["entry"])

    def test_exploited_check_list(self):
        result = kev_mod.kev_exploited_check(
            "CVE-2023-9999", KEV_CATALOG["vulnerabilities"])
        self.assertTrue(result["exploited"])

    def test_exploited_check_bad_cve(self):
        with self.assertRaises(ValidationError):
            kev_mod.kev_exploited_check("CVE-1", KEV_CATALOG)

    def test_timeline(self):
        entry = KEV_CATALOG["vulnerabilities"][0]
        result = kev_mod.cve_known_exploited_timeline(
            "CVE-2024-1234", {"published": "2024-01-15", "score": 9.8}, entry)
        self.assertTrue(result["in_kev"])
        self.assertEqual(result["days_to_kev"], 17)
        self.assertEqual(result["remediation_window_days"], 21)
        self.assertEqual(len(result["events"]), 3)

    def test_timeline_not_in_kev(self):
        result = kev_mod.cve_known_exploited_timeline(
            "CVE-2024-0001", {"published": "2024-01-15"}, None)
        self.assertFalse(result["in_kev"])
        self.assertIsNone(result["days_to_kev"])

    def test_timeline_wrong_entry(self):
        with self.assertRaises(ValidationError):
            kev_mod.cve_known_exploited_timeline(
                "CVE-2024-1234", {"published": "2024-01-15"},
                KEV_CATALOG["vulnerabilities"][1])


class TestActors(unittest.TestCase):
    def test_alias_resolve(self):
        result = actors_mod.attack_group_alias_resolve("Fancy Bear")
        self.assertEqual(result["canonical"], "APT28")
        self.assertEqual(result["group_id"], "G0007")
        self.assertTrue(result["known"])
        self.assertIn("Sofacy", result["aliases"])

    def test_canonical_name(self):
        result = actors_mod.attack_group_alias_resolve("APT29")
        self.assertEqual(result["canonical"], "APT29")
        self.assertIsNone(result["suggestion"])

    def test_alias_case_insensitive(self):
        result = actors_mod.attack_group_alias_resolve("cozy bear")
        self.assertEqual(result["canonical"], "APT29")

    def test_unknown_group(self):
        result = actors_mod.attack_group_alias_resolve("Grupo Inventado")
        self.assertFalse(result["known"])
        self.assertIsNone(result["canonical"])

    def test_custom_table(self):
        groups = {"Grupo Local": {"id": "G9999", "aliases": ["GL", "Local Group"]}}
        result = actors_mod.attack_group_alias_resolve("GL", groups=groups)
        self.assertEqual(result["canonical"], "Grupo Local")
        self.assertEqual(result["group_id"], "G9999")

    def test_empty_name(self):
        with self.assertRaises(ValidationError):
            actors_mod.attack_group_alias_resolve("  ")


if __name__ == "__main__":
    unittest.main()
