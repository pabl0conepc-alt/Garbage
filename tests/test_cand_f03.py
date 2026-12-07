"""Testes do lote F03 (CTI, detecção e vulnerabilidades) — fixtures sintéticas, sem rede."""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    cti_bundle_integrity_cand_f1 as integrity,
)
from garbage_intel.modules import (
    cti_bundle_reporting_cand_f1 as reporting,
)
from garbage_intel.modules import (
    cti_hunt as hunt,
)
from garbage_intel.modules import (
    cti_ioc_lifecycle as lifecycle,
)
from garbage_intel.modules import (
    cti_sigma_convert as sigma,
)
from garbage_intel.modules import (
    modules_attack as attack,
)
from garbage_intel.modules import (
    modules_indicators as indicators,
)

NOW = "2026-12-06T12:00:00Z"

HYPOTHESIS = {
    "id": "HUNT-001",
    "title": "PowerShell suspeito",
    "premise": "Atacante usa PowerShell após phishing",
    "tactics": ["Execution", "Initial Access"],
    "data_needed": ["sysmon", "proxy"],
    "expected_evidence": ["process_name=powershell.exe", "user~admin"],
    "status": "aberta",
}

LOG_SCHEMA = {"source": "sysmon", "fields": ["process_name", "user", "host", "command_line"]}

SIGMA_RULE = {
    "title": "PowerShell suspeito",
    "id": "rule-1",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {"Image": "*\\powershell.exe", "ParentImage": "explorer.exe"},
        "condition": "selection",
    },
    "level": "high",
    "tags": ["attack.execution", "attack.t1059"],
    "status": "stable",
}

STIX_BUNDLE = {
    "type": "bundle",
    "id": "bundle--0001",
    "spec_version": "2.1",
    "objects": [
        {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Phishing",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1566"}]},
        {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT28"},
        {"type": "malware", "id": "malware--1", "name": "X-Agent"},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "uses",
         "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--1"},
    ],
}


class TestCtiHunt(unittest.TestCase):
    def test_hypothesis_create(self):
        hyp = hunt.hunt_hypothesis_create(
            "PowerShell suspeito", "Atacante usa PowerShell", ["Execution"],
            data_needed=["sysmon"], expected_evidence=["process_name=powershell.exe"],
        )
        self.assertEqual(hyp["status"], "aberta")
        self.assertTrue(hyp["id"].startswith("HUNT-"))
        self.assertEqual(hyp["tactics"], ["Execution"])
        with self.assertRaises(ValidationError):
            hunt.hunt_hypothesis_create("", "premissa", ["Execution"])
        with self.assertRaises(ValidationError):
            hunt.hunt_hypothesis_create("t", "p", [])
        with self.assertRaises(ValidationError):
            hunt.hunt_hypothesis_create("t", "p", ["Execution"], hypothesis_id="id inválido!")

    def test_hypothesis_score(self):
        result = hunt.hunt_hypothesis_score(
            HYPOTHESIS,
            [{"name": "process_name=powershell.exe", "strength": 80}],
            {"sysmon": True, "proxy": False},
        )
        self.assertEqual(result["score"], 57.5)
        self.assertEqual(result["rating"], "moderada")
        self.assertEqual(result["evidence_found"], 1)
        with self.assertRaises(ValidationError):
            hunt.hunt_hypothesis_score("não-dict", [], {})

    def test_hypothesis_score_empty(self):
        result = hunt.hunt_hypothesis_score(
            {"id": "H", "expected_evidence": [], "data_needed": []}, [], {}
        )
        self.assertEqual(result["score"], 30.0)
        self.assertEqual(result["rating"], "fraca")

    def test_query_build(self):
        result = hunt.hunt_query_build(HYPOTHESIS, LOG_SCHEMA)
        self.assertIn('process_name = "powershell.exe"', result["query"])
        self.assertIn('user CONTAINS "admin"', result["query"])
        self.assertEqual(result["missing_fields"], [])
        splunk = hunt.hunt_query_build(HYPOTHESIS, LOG_SCHEMA, dialect="splunk")
        self.assertTrue(splunk["query"].startswith("index=sysmon"))
        kql = hunt.hunt_query_build(HYPOTHESIS, LOG_SCHEMA, dialect="kql")
        self.assertIn("| where", kql["query"])
        with self.assertRaises(ValidationError):
            hunt.hunt_query_build(HYPOTHESIS, LOG_SCHEMA, dialect="elastic")
        with self.assertRaises(ValidationError):
            hunt.hunt_query_build(HYPOTHESIS, {"fields": []})

    def test_query_build_missing_field(self):
        hyp = dict(HYPOTHESIS, expected_evidence=["campo_inexistente=valor"])
        result = hunt.hunt_query_build(hyp, LOG_SCHEMA)
        self.assertEqual(result["missing_fields"], ["campo_inexistente"])

    def test_result_record(self):
        result = hunt.hunt_result_record(
            "HUNT-001",
            [{"title": "achado 1", "severity": "alta"},
             {"title": "achado 2", "severity": "media"}],
            false_positives=[{"value": "1.2.3.4", "reason": "proxy legítimo"}],
            analyst="analista",
        )
        self.assertEqual(result["findings_count"], 2)
        self.assertEqual(result["by_severity"]["alta"], 1)
        self.assertAlmostEqual(result["precision"], 2 / 3, places=4)
        with self.assertRaises(ValidationError):
            hunt.hunt_result_record("H", [{"title": "x", "severity": "gravíssima"}])
        with self.assertRaises(ValidationError):
            hunt.hunt_result_record("H", [], status="desconhecido")

    def test_coverage_map(self):
        result = hunt.hunt_coverage_map(
            [HYPOTHESIS, {"id": "H2", "data_needed": ["dns"]}],
            [{"name": "sysmon", "data_provided": ["sysmon"]}],
        )
        self.assertAlmostEqual(result["overall_coverage"], 1 / 3, places=4)
        self.assertEqual(result["uncovered_data"], ["dns", "proxy"])
        self.assertEqual(result["per_hypothesis"][0]["coverage"], 0.5)

    def test_timeline_build(self):
        result = hunt.hunt_timeline_build([
            {"timestamp": "2026-12-06T10:00:00Z", "title": "segundo"},
            {"timestamp": "2026-12-06T09:00:00Z", "title": "primeiro"},
            {"title": "sem data"},
        ])
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["dropped_without_timestamp"], 1)
        self.assertEqual(result["events"][0]["title"], "primeiro")
        self.assertEqual(result["start"], "2026-12-06T09:00:00Z")

    def test_pivot_expand(self):
        result = hunt.hunt_pivot_expand(
            {"title": "achado", "indicators": ["1.2.3.4"], "source": "feed-a", "tactics": ["T1566"]},
            [
                {"value": "1.2.3.4", "type": "ip", "source": "feed-b", "tactics": ["T1566"]},
                {"value": "evil.example.com", "type": "domain", "source": "feed-a"},
                {"value": "9.9.9.9", "type": "ip", "source": "feed-c"},
            ],
        )
        self.assertEqual(result["related_count"], 2)
        self.assertEqual(result["related"][0]["value"], "1.2.3.4")
        self.assertEqual(result["related"][0]["link_count"], 2)
        with self.assertRaises(ValidationError):
            hunt.hunt_pivot_expand({}, [], max_results=0)

    def test_baseline_compare(self):
        result = hunt.hunt_baseline_compare(
            [{"id": "e1", "count": 20}, {"id": "e2", "count": 11}],
            {"threshold_z": 3.0, "metrics": {"count": {"mean": 10, "std": 2}}},
        )
        self.assertEqual(result["compared"], 2)
        self.assertEqual(result["deviation_count"], 1)
        self.assertEqual(result["deviations"][0]["z_score"], 5.0)
        with self.assertRaises(ValidationError):
            hunt.hunt_baseline_compare([], {"metrics": {}})

    def test_anomaly_flag(self):
        flag = hunt.hunt_anomaly_flag(
            {"id": "e1", "title": "login estranho"}, severity="alta", reason="fora do horário"
        )
        self.assertEqual(flag["severity"], "alta")
        self.assertEqual(flag["reason"], "fora do horário")
        with self.assertRaises(ValidationError):
            hunt.hunt_anomaly_flag({}, severity="gravíssima")

    def test_campaign_link(self):
        result = hunt.hunt_campaign_link(
            [{"tactics": ["T1566", "T1059"]}],
            [
                {"name": "SolarWinds Compromise", "tactics": ["T1566", "T1078", "T1059"]},
                {"name": "Outra", "tactics": ["T1486"]},
            ],
        )
        self.assertEqual(result["linked_campaigns"], 1)
        self.assertEqual(result["links"][0]["shared_count"], 2)
        with self.assertRaises(ValidationError):
            hunt.hunt_campaign_link([], [], min_shared_ttps=0)

    def test_detection_gap_report(self):
        result = hunt.hunt_detection_gap_report(
            [{"hypothesis_id": "H1", "tactics": ["Execution"],
              "findings": [{"title": "f1"}]}],
            {"overall_coverage": 0.5,
             "per_hypothesis": [{"hypothesis_id": "H1", "missing": ["sysmon"]}]},
        )
        self.assertEqual(result["gap_count"], 1)
        self.assertEqual(result["gaps"][0]["cause"], "sem_deteccao")
        self.assertEqual(result["by_tactic"], {"Execution": 1})
        sem_dados = hunt.hunt_detection_gap_report(
            [{"hypothesis_id": "H2", "tactics": [], "findings": []}],
            {"per_hypothesis": [{"hypothesis_id": "H2", "missing": ["dns"]}]},
        )
        self.assertEqual(sem_dados["gaps"][0]["cause"], "sem_dados")

    def test_notebook_export(self):
        result = hunt.hunt_notebook_export(
            [HYPOTHESIS],
            [{"hypothesis_id": "HUNT-001", "status": "confirmada",
              "findings": [{"title": "f1", "severity": "alta"}], "false_positive_count": 0}],
        )
        self.assertIn("# Caderno de hunting", result["markdown"])
        self.assertIn("PowerShell suspeito", result["markdown"])
        self.assertEqual(result["finding_count"], 1)

    def test_playbook_parse(self):
        parsed = hunt.hunt_playbook_parse({
            "name": "Caça a PowerShell",
            "steps": [
                {"id": "p1", "action": "buscar logs", "query": "type=login"},
                {"action": "filtrar", "query": "result=success"},
            ],
        })
        self.assertEqual(parsed["step_count"], 2)
        self.assertEqual(parsed["steps"][1]["id"], "passo-2")
        with self.assertRaises(ValidationError):
            hunt.hunt_playbook_parse({"name": "x", "steps": []})

    def test_playbook_simulate(self):
        playbook = {"name": "p", "steps": [
            {"id": "p1", "action": "login", "query": "type=login"},
            {"id": "p2", "action": "sucesso", "query": "result=success"},
        ]}
        events = [
            {"type": "login", "result": "failed"},
            {"type": "login", "result": "success"},
            {"type": "logout", "result": "success"},
        ]
        result = hunt.hunt_playbook_simulate(playbook, events)
        self.assertEqual(result["final_matches"], 1)
        self.assertTrue(result["success"])
        stopped = hunt.hunt_playbook_simulate(
            {"name": "p", "steps": [{"id": "p1", "action": "x", "query": "type=inexistente",
                                     "on_failure": "parar"}]},
            events,
        )
        self.assertTrue(stopped["stopped_early"])
        self.assertEqual(stopped["final_matches"], 0)

    def test_evidence_link(self):
        result = hunt.hunt_evidence_link(
            [{"id": "f1", "indicators": ["1.2.3.4"]}],
            [{"id": "e1", "finding_id": "f1"},
             {"id": "e2", "indicators": ["1.2.3.4"]},
             {"id": "e3", "indicators": ["9.9.9.9"]}],
        )
        self.assertEqual(result["linked_count"], 2)
        self.assertEqual(result["orphan_count"], 1)

    def test_findings_summarize(self):
        result = hunt.hunt_findings_summarize({
            "hypothesis_id": "HUNT-001", "status": "confirmada", "precision": 0.9,
            "false_positive_count": 1,
            "findings": [{"title": "f1", "severity": "critica", "description": "grave"}],
        })
        self.assertIn("critica: 1", result["summary"])
        self.assertFalse(result["truncated"])
        with self.assertRaises(ValidationError):
            hunt.hunt_findings_summarize({}, max_length=50)

    def test_retrospective(self):
        result = hunt.hunt_retrospective(
            [{"hypothesis_id": "H1", "precision": 0.8, "false_positive_count": 1,
              "findings": [{"title": "f1", "severity": "alta"}]}],
            lessons=["cobrir sysmon"],
        )
        self.assertEqual(result["hunts"], 1)
        self.assertEqual(result["proposed_count"], 1)
        self.assertEqual(result["avg_precision"], 0.8)
        with self.assertRaises(ValidationError):
            hunt.hunt_retrospective([])


class TestModulesAttack(unittest.TestCase):
    def test_tactic_coverage(self):
        result = attack.attack_tactic_coverage(
            [{"id": "r1", "techniques": ["T1566", "T1059.001"]}]
        )
        self.assertEqual(result["per_tactic"]["Initial Access"]["coverage"], 0.25)
        self.assertAlmostEqual(result["per_tactic"]["Execution"]["coverage"], 1 / 3, places=4)
        self.assertEqual(result["rule_count"], 1)
        self.assertGreater(result["overall_coverage"], 0)
        with self.assertRaises(ValidationError):
            attack.attack_tactic_coverage("não-lista")

    def test_subtechniques(self):
        result = attack.attack_technique_subtechniques("T1059")
        self.assertEqual(result["subtechnique_count"], 5)
        self.assertEqual(result["subtechniques"][0]["id"], "T1059.001")
        with self.assertRaises(ValidationError):
            attack.attack_technique_subtechniques("T9999")
        with self.assertRaises(ValidationError):
            attack.attack_technique_subtechniques("XYZ")

    def test_data_component_list(self):
        result = attack.attack_data_component_list("T1003")
        self.assertEqual(result["data_components"], ["Credential", "Process"])

    def test_data_source_map(self):
        result = attack.attack_data_source_map([
            {"name": "sysmon", "data_components": ["Process", "File"]},
            {"name": "edr", "data_components": ["Process"]},
        ])
        self.assertEqual(result["mapping"]["Process"], ["edr", "sysmon"])
        self.assertIn("Credential", result["uncovered_components"])
        with self.assertRaises(ValidationError):
            attack.attack_data_source_map([{"data_components": []}])

    def test_mitigation_map(self):
        result = attack.attack_mitigation_map("T1566")
        self.assertEqual([m["id"] for m in result["mitigations"]], ["M1049", "M1017"])

    def test_group_software_map(self):
        all_groups = attack.attack_group_software_map()
        self.assertGreaterEqual(all_groups["group_count"], 5)
        group = attack.attack_group_software_map("G0007")
        self.assertEqual(group["name"], "APT28")
        self.assertIn("X-Agent", group["software"])
        with self.assertRaises(ValidationError):
            attack.attack_group_software_map("G9999")

    def test_campaign_techniques(self):
        result = attack.attack_campaign_techniques("C0016")
        self.assertEqual(result["name"], "SolarWinds Compromise")
        self.assertEqual(result["technique_count"], 5)
        with self.assertRaises(ValidationError):
            attack.attack_campaign_techniques("C9999")
        with self.assertRaises(ValidationError):
            attack.attack_campaign_techniques("X0016")

    def test_procedure_examples(self):
        result = attack.attack_procedure_examples("T1566")
        self.assertEqual(result["procedure_count"], 2)
        self.assertEqual(result["procedures"][0]["group"], "APT28")

    def test_platform_filter(self):
        result = attack.attack_platform_filter("linux")
        ids = [t["id"] for t in result["techniques"]]
        self.assertIn("T1059", ids)
        self.assertNotIn("T1134", ids)
        windows = attack.attack_platform_filter("Windows")
        self.assertIn("T1134", [t["id"] for t in windows["techniques"]])
        with self.assertRaises(ValidationError):
            attack.attack_platform_filter("mainframe")

    def test_version_diff(self):
        old = {"version": "13.0", "techniques": [
            {"id": "T1059", "name": "Command and Scripting Interpreter"},
            {"id": "T1003", "name": "OS Credential Dumping"}]}
        new = {"version": "14.0", "techniques": [
            {"id": "T1059", "name": "Command and Scripting Interpreter v2"},
            {"id": "T1027", "name": "Obfuscated Files or Information"}]}
        result = attack.attack_version_diff(old, new)
        self.assertEqual(result["added"], ["T1027"])
        self.assertEqual(result["removed"], ["T1003"])
        self.assertEqual(result["changed"][0]["changed_fields"], ["name"])
        with self.assertRaises(ValidationError):
            attack.attack_version_diff({"version": "1"}, new)

    def test_technique_search(self):
        result = attack.attack_technique_search("phishing")
        self.assertEqual([r["id"] for r in result["results"]], ["T1566"])
        filtered = attack.attack_technique_search("credential", tactic="Credential Access")
        self.assertTrue(all("Credential Access" in r["tactics"] for r in filtered["results"]))
        with self.assertRaises(ValidationError):
            attack.attack_technique_search("")

    def test_relationship_chain(self):
        result = attack.attack_relationship_chain("G0007", max_depth=2)
        kinds = [c["type"] for c in result["chain"]]
        self.assertEqual(kinds[0], "group")
        self.assertEqual(kinds.count("software"), 3)
        deep = attack.attack_relationship_chain("G0007", max_depth=4)
        self.assertIn("mitigation", [c["type"] for c in deep["chain"]])
        tech = attack.attack_relationship_chain("T1566", max_depth=2)
        self.assertEqual(tech["chain"][0]["type"], "technique")
        with self.assertRaises(ValidationError):
            attack.attack_relationship_chain("Software Inexistente")
        with self.assertRaises(ValidationError):
            attack.attack_relationship_chain("G0007", max_depth=9)

    def test_mitre_cti_parse(self):
        result = attack.attack_mitre_cti_parse(STIX_BUNDLE)
        self.assertEqual(result["object_count"], 4)
        self.assertEqual(result["by_type"]["attack-pattern"], 1)
        self.assertIn("T1566", result["techniques"])
        self.assertIn("APT28", result["groups"])
        self.assertEqual(result["relationship_count"], 1)
        with self.assertRaises(ValidationError):
            attack.attack_mitre_cti_parse({"objects": "não-lista"})

    def test_software_vuln_link(self):
        result = attack.attack_software_vuln_link("Cobalt Strike")
        self.assertEqual(result["cve_count"], 2)
        self.assertIn("G0016", result["used_by_groups"])
        with self.assertRaises(ValidationError):
            attack.attack_software_vuln_link("Software Inexistente")

    def test_tactic_progression(self):
        result = attack.attack_tactic_progression(["T1486", "T1566", "T1059", "T9999"])
        self.assertEqual([o["id"] for o in result["ordered"]], ["T1566", "T1059", "T1486"])
        self.assertEqual(result["unknown"], ["T9999"])
        with self.assertRaises(ValidationError):
            attack.attack_tactic_progression(["não-id"])


class TestIocLifecycle(unittest.TestCase):
    IOC = {"value": "1.2.3.4", "type": "ip", "source": "feed-a",
           "first_seen": "2026-12-01T00:00:00Z", "expires_at": "2027-06-01T00:00:00Z"}

    def test_lifecycle_state(self):
        self.assertEqual(lifecycle.ioc_lifecycle_state(self.IOC, now=NOW)["state"], "ativo")
        expired = dict(self.IOC, expires_at="2026-01-01T00:00:00Z")
        self.assertEqual(lifecycle.ioc_lifecycle_state(expired, now=NOW)["state"], "expirado")
        retired = dict(self.IOC, status="aposentado")
        self.assertEqual(lifecycle.ioc_lifecycle_state(retired, now=NOW)["state"], "aposentado")
        with self.assertRaises(ValidationError):
            lifecycle.ioc_lifecycle_state({"type": "ip"})
        with self.assertRaises(ValidationError):
            lifecycle.ioc_lifecycle_state(self.IOC, now="não-data")

    def test_expire_check(self):
        result = lifecycle.ioc_expire_check([
            dict(self.IOC, expires_at="2026-01-01T00:00:00Z"),
            dict(self.IOC, value="2.2.2.2", expires_at="2026-12-10T00:00:00Z"),
            self.IOC,
        ], now=NOW)
        self.assertEqual(result["expired_count"], 1)
        self.assertEqual(result["expiring_soon_count"], 1)
        self.assertEqual(result["active_count"], 1)
        with self.assertRaises(ValidationError):
            lifecycle.ioc_expire_check([], now=NOW, warn_days=-1)

    def test_hit_record(self):
        hit = lifecycle.ioc_hit_record(self.IOC, source="proxy", timestamp=NOW,
                                       context={"user": "svc"})
        self.assertEqual(hit["hit_count_after"], 1)
        self.assertEqual(hit["timestamp"], NOW)
        with self.assertRaises(ValidationError):
            lifecycle.ioc_hit_record(self.IOC, source="")

    def test_hit_analyze(self):
        result = lifecycle.ioc_hit_analyze([
            {"value": "1.2.3.4", "type": "ip", "hit_source": "proxy", "timestamp": NOW},
            {"value": "1.2.3.4", "type": "ip", "hit_source": "proxy", "timestamp": NOW},
            {"value": "evil.example.com", "type": "domain", "hit_source": "dns",
             "timestamp": "2026-12-05T00:00:00Z"},
        ])
        self.assertEqual(result["total_hits"], 3)
        self.assertEqual(result["unique_iocs"], 2)
        self.assertEqual(result["top_iocs"][0], {"value": "1.2.3.4", "hits": 2})
        self.assertEqual(result["span_days"], 2)

    def test_bulk_import(self):
        result = lifecycle.ioc_bulk_import([
            {"value": "1.2.3.4", "type": "ip", "source": "feed-a"},
            {"value": "1.2.3.4", "type": "ip", "source": "feed-a"},
            {"type": "ip"},
            {"value": "evil.example.com", "type": "domain"},
        ])
        self.assertEqual(result["imported_count"], 2)
        self.assertEqual(result["duplicates_skipped"], 1)
        self.assertEqual(result["error_count"], 1)
        self.assertTrue(result["imported"][0]["expires_at"].startswith("2027-"))
        with self.assertRaises(ValidationError):
            lifecycle.ioc_bulk_import([], default_ttl_days=0)

    def test_false_positive_mark(self):
        marked = lifecycle.ioc_false_positive_mark(self.IOC, reason="IP do proxy corporativo")
        self.assertEqual(marked["status"], "falso_positivo")
        self.assertEqual(marked["false_positive_reason"], "IP do proxy corporativo")
        with self.assertRaises(ValidationError):
            lifecycle.ioc_false_positive_mark(self.IOC, reason="")

    def test_retire_and_reactivate(self):
        retired = lifecycle.ioc_retire(self.IOC, reason="sem acertos há 90 dias")
        self.assertEqual(retired["status"], "aposentado")
        self.assertEqual(retired["history"][0]["action"], "aposentado")
        reactivated = lifecycle.ioc_reactivate(retired, reason="novo acerto",
                                               new_expiry="2027-12-01T00:00:00Z")
        self.assertEqual(reactivated["status"], "ativo")
        self.assertEqual(reactivated["expires_at"], "2027-12-01T00:00:00Z")
        with self.assertRaises(ValidationError):
            lifecycle.ioc_reactivate(self.IOC, reason="x")
        with self.assertRaises(ValidationError):
            lifecycle.ioc_reactivate(retired, reason="x", new_expiry="não-data")

    def test_source_track(self):
        tracked = lifecycle.ioc_source_track(self.IOC, "feed-b")
        self.assertEqual(tracked["source_count"], 2)
        again = lifecycle.ioc_source_track(tracked, "feed-b")
        self.assertEqual(again["source_count"], 2)
        with self.assertRaises(ValidationError):
            lifecycle.ioc_source_track(self.IOC, "")

    def test_overlap_sets(self):
        result = lifecycle.ioc_overlap_sets(
            [{"value": "1.2.3.4", "type": "ip"}, {"value": "a.example.com", "type": "domain"}],
            [{"value": "1.2.3.4", "type": "ip"}, {"value": "b.example.com", "type": "domain"}],
            label_a="feed-a", label_b="feed-b",
        )
        self.assertEqual(result["intersection_count"], 1)
        self.assertAlmostEqual(result["jaccard"], 1 / 3, places=4)
        self.assertEqual(result["overlap_a"], 0.5)

    def test_age_report(self):
        result = lifecycle.ioc_age_report([
            dict(self.IOC, first_seen="2026-12-01T00:00:00Z"),
            dict(self.IOC, value="evil.example.com", type="domain",
                 first_seen="2026-11-06T00:00:00Z"),
            dict(self.IOC, value="9.9.9.9", status="aposentado"),
        ], now=NOW)
        self.assertEqual(result["active_count"], 2)
        self.assertEqual(result["avg_age_days"], 17.5)
        self.assertEqual(result["oldest"]["value"], "evil.example.com")
        self.assertEqual(result["by_type"]["ip"]["count"], 1)


class TestSigmaConvert(unittest.TestCase):
    CATALOG = [
        {"product": "windows", "category": "process_creation"},
        {"product": "linux", "category": "process_creation"},
    ]

    def test_logsource_match(self):
        result = sigma.sigma_logsource_match(SIGMA_RULE, self.CATALOG)
        self.assertTrue(result["matched"])
        self.assertEqual(result["catalog_entry"]["product"], "windows")
        no_match = sigma.sigma_logsource_match(SIGMA_RULE, [{"product": "macos"}])
        self.assertFalse(no_match["matched"])
        self.assertIn("product", no_match["missing_attributes"])
        with self.assertRaises(ValidationError):
            sigma.sigma_logsource_match({"title": "x", "detection": {}}, self.CATALOG)
        with self.assertRaises(ValidationError):
            sigma.sigma_logsource_match(dict(SIGMA_RULE, logsource={}), self.CATALOG)

    def test_field_mapping_apply(self):
        result = sigma.sigma_field_mapping_apply(SIGMA_RULE, {"Image": "process_path"})
        self.assertIn("process_path", result["rule"]["detection"]["selection"])
        self.assertEqual(result["mapped_fields"], {"Image": "process_path"})
        self.assertEqual(result["unmapped_fields"], ["ParentImage"])

    def test_convert_splunk(self):
        result = sigma.sigma_convert_splunk(SIGMA_RULE, {"Image": "process_path"})
        self.assertTrue(result["query"].startswith("index=windows"))
        self.assertIn('process_path="*\\powershell.exe"', result["query"])
        self.assertEqual(result["unmapped_fields"], ["ParentImage"])

    def test_convert_kql(self):
        result = sigma.sigma_convert_kql(SIGMA_RULE)
        self.assertIn("| where", result["query"])
        self.assertIn('Image contains "\\powershell.exe"', result["query"])
        self.assertIn('ParentImage == "explorer.exe"', result["query"])

    def test_convert_elastic(self):
        result = sigma.sigma_convert_elastic(SIGMA_RULE)
        query = result["query"]["query"]["bool"]
        self.assertIn("must", query)

        def _flatten(node):
            if isinstance(node, dict):
                yield node
                for child in node.values():
                    yield from _flatten(child)
            elif isinstance(node, list):
                for child in node:
                    yield from _flatten(child)

        self.assertTrue(any("wildcard" in node for node in _flatten(query)))
        self.assertTrue(any("term" in node for node in _flatten(query)))
        with self.assertRaises(ValidationError):
            sigma.sigma_convert_elastic({"title": "x", "detection": {"condition": "inexistente"}})

    def test_convert_sql(self):
        result = sigma.sigma_convert_sql(SIGMA_RULE, table="eventos")
        self.assertTrue(result["query"].startswith("SELECT * FROM eventos WHERE"))
        self.assertIn("LIKE", result["query"])
        with self.assertRaises(ValidationError):
            sigma.sigma_convert_sql(SIGMA_RULE, table="eventos; DROP TABLE x")

    def test_convert_opensearch(self):
        result = sigma.sigma_convert_opensearch(SIGMA_RULE)
        self.assertEqual(result["backend"], "opensearch")
        self.assertIn("query", result["query"])

    def test_correlation_parse(self):
        result = sigma.sigma_correlation_parse({
            "type": "event_count", "rules": ["r1", "r2"],
            "timespan": "5m", "group-by": ["User"],
            "condition": {"gte": 3},
        })
        self.assertEqual(result["window_seconds"], 300)
        self.assertEqual(result["group_by"], ["User"])
        with self.assertRaises(ValidationError):
            sigma.sigma_correlation_parse({"type": "desconhecido", "rules": ["r1"]})
        with self.assertRaises(ValidationError):
            sigma.sigma_correlation_parse({"type": "event_count", "rules": [], "timespan": "5x"})

    def test_correlation_validate(self):
        correlation = {"type": "event_count", "rules": ["r1", "ausente"],
                       "timespan": "5m", "group-by": ["User"]}
        result = sigma.sigma_correlation_validate(correlation, [SIGMA_RULE])
        self.assertFalse(result["valid"])
        self.assertTrue(any("ausente" in p for p in result["problems"]))
        ok = sigma.sigma_correlation_validate(
            {"type": "event_count", "rules": ["rule-1"], "timespan": "5m"},
            [SIGMA_RULE],
        )
        self.assertTrue(ok["valid"])

    def test_aggregation_analyze(self):
        rule = dict(SIGMA_RULE, detection={
            "selection": {"Image": "*\\powershell.exe"},
            "condition": "count() by User > 5",
        })
        result = sigma.sigma_aggregation_analyze(rule)
        self.assertEqual(result["min_events_required"], 6)
        self.assertEqual(result["threshold"], 5)
        self.assertEqual(result["group_by"], ["User"])
        with self.assertRaises(ValidationError):
            sigma.sigma_aggregation_analyze(SIGMA_RULE)

    def test_rule_collection_build(self):
        other = dict(SIGMA_RULE, title="outra", logsource={"product": "linux"},
                     tags=["attack.discovery"], status="experimental")
        result = sigma.sigma_rule_collection_build([SIGMA_RULE, other], product="windows")
        self.assertEqual(result["rule_count"], 1)
        by_tactic = sigma.sigma_rule_collection_build([SIGMA_RULE, other], tactic="execution")
        self.assertEqual(by_tactic["rule_count"], 1)
        self.assertEqual(by_tactic["by_level"], {"high": 1})


class TestModulesIndicators(unittest.TestCase):
    TEXT = (
        "Alerta: acesse hxxp://evil[.]example.com/x e contate admin[@]example.com. "
        "IP 1.2.3.4 e hash d41d8cd98f00b204e9800998ecf8427e. Domínio bad.example.org."
    )

    def test_extract_text(self):
        result = indicators.ioc_extract_text(self.TEXT)
        by_type = {i["type"]: i["value"] for i in result["indicators"]}
        self.assertEqual(by_type["url"], "http://evil.example.com/x")
        self.assertEqual(by_type["email"], "admin@example.com")
        self.assertEqual(by_type["ip"], "1.2.3.4")
        self.assertEqual(by_type["hash"], "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(by_type["domain"], "bad.example.org")
        self.assertEqual(result["count"], 5)
        only_ip = indicators.ioc_extract_text(self.TEXT, types=["ip"])
        self.assertEqual(only_ip["count"], 1)
        with self.assertRaises(ValidationError):
            indicators.ioc_extract_text(self.TEXT, types=["não-tipo"])
        with self.assertRaises(ValidationError):
            indicators.ioc_extract_text("")

    def test_validate_format(self):
        self.assertTrue(indicators.ioc_validate_format("1.2.3.4", "ip")["valid"])
        self.assertFalse(indicators.ioc_validate_format("999.1.1.1", "ip")["valid"])
        self.assertTrue(indicators.ioc_validate_format("a" * 64, "hash")["valid"])
        self.assertFalse(indicators.ioc_validate_format("abc", "hash")["valid"])
        self.assertTrue(indicators.ioc_validate_format("https://example.com/x", "url")["valid"])
        with self.assertRaises(ValidationError):
            indicators.ioc_validate_format("x", "não-tipo")

    def test_normalize_value(self):
        self.assertEqual(indicators.ioc_normalize_value("EVIL.EXAMPLE.COM"), "evil.example.com")
        self.assertEqual(indicators.ioc_normalize_value("D41D8CD98F00B204E9800998ECF8427E"),
                         "d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(indicators.ioc_normalize_value("HTTPS://EVIL.EXAMPLE.COM/X"),
                         "https://evil.example.com/X")

    def test_defang_refang(self):
        defanged = indicators.ioc_defang("https://evil.example.com/x")
        self.assertEqual(defanged, "hxxps://evil[.]example[.]com/x")
        self.assertEqual(indicators.ioc_refang(defanged), "https://evil.example.com/x")
        self.assertEqual(indicators.ioc_refang("evil[.]example.com"), "evil.example.com")
        self.assertEqual(indicators.ioc_refang("admin[@]example.com"), "admin@example.com")

    def test_type_detect(self):
        self.assertEqual(indicators.ioc_type_detect("d41d8cd98f00b204e9800998ecf8427e")["type"], "hash")
        self.assertEqual(indicators.ioc_type_detect("d41d8cd98f00b204e9800998ecf8427e")["detail"]["algorithm"], "md5")
        self.assertEqual(indicators.ioc_type_detect("1.2.3.4")["type"], "ip")
        self.assertEqual(indicators.ioc_type_detect("https://example.com")["type"], "url")
        self.assertEqual(indicators.ioc_type_detect("evil.example.com")["type"], "domain")
        self.assertEqual(indicators.ioc_type_detect("palavra solta")["type"], "other")

    def test_deduplicate(self):
        result = indicators.ioc_deduplicate([
            {"type": "domain", "value": "EVIL.EXAMPLE.COM"},
            {"type": "domain", "value": "evil.example.com"},
            "1.2.3.4",
            {"type": "ip", "value": "1.2.3.4"},
        ])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["duplicates_removed"], 2)
        with self.assertRaises(ValidationError):
            indicators.ioc_deduplicate([{"sem": "valor"}])

    def test_confidence_assign(self):
        result = indicators.ioc_confidence_assign(
            {"value": "d41d8cd98f00b204e9800998ecf8427e", "type": "hash", "source": "misp"}
        )
        self.assertEqual(result["confidence"], 95)
        unknown = indicators.ioc_confidence_assign({"value": "1.2.3.4", "type": "ip"})
        self.assertEqual(unknown["confidence"], 40)
        with self.assertRaises(ValidationError):
            indicators.ioc_confidence_assign({"type": "ip"})

    def test_hash_normalize(self):
        self.assertEqual(indicators.ioc_hash_normalize("D41D8CD98F00B204E9800998ECF8427E"),
                         "d41d8cd98f00b204e9800998ecf8427e")
        with self.assertRaises(ValidationError):
            indicators.ioc_hash_normalize("abc123")

    def test_domain_normalize(self):
        self.assertEqual(indicators.ioc_domain_normalize("EXAMPLE.COM."), "example.com")
        self.assertEqual(indicators.ioc_domain_normalize("münchen.de"), "xn--mnchen-3ya.de")
        self.assertEqual(indicators.ioc_domain_normalize("evil[.]example.com"), "evil.example.com")
        with self.assertRaises(ValidationError):
            indicators.ioc_domain_normalize("não é domínio!!")

    def test_ip_normalize(self):
        self.assertEqual(indicators.ioc_ip_normalize("192.168.001.001"), "192.168.1.1")
        self.assertEqual(indicators.ioc_ip_normalize("10.0.0.1/24"), "10.0.0.0/24")
        self.assertEqual(indicators.ioc_ip_normalize("2001:0db8::0001"), "2001:db8::1")
        with self.assertRaises(ValidationError):
            indicators.ioc_ip_normalize("999.1.1.1")


class TestBundleReporting(unittest.TestCase):
    EVENT = {
        "id": "1", "uuid": "a1", "info": "Campanha teste", "distribution": 2,
        "Attribute": [
            {"type": "ip-src", "category": "Network activity", "value": "1.2.3.4",
             "to_ids": True, "timestamp": 1796457600, "distribution": 2},
            {"type": "domain", "category": "Network activity", "value": "evil.example.com",
             "to_ids": True, "timestamp": 1796544000, "distribution": 0},
        ],
        "Sighting": [{"type": "0", "date_sighting": 1796630400, "uuid": "s1"}],
        "ShadowAttribute": [
            {"type": "ip-src", "category": "Network activity", "value": "5.6.7.8",
             "org": "parceiro", "comment": "novo C2"},
            {"type": "domain", "category": "Network activity", "value": "evil.example.com",
             "old_id": "10", "org": "parceiro", "comment": "corrigir"},
        ],
    }

    def test_misp_event_timeline(self):
        result = reporting.misp_event_timeline(self.EVENT)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["attribute_count"], 2)
        self.assertEqual(result["sighting_count"], 1)
        self.assertEqual(result["entries"][0]["value"], "1.2.3.4")
        self.assertEqual(result["start"], "2026-12-05T08:00:00Z")
        empty = reporting.misp_event_timeline({"id": "2"})
        self.assertEqual(empty["entry_count"], 0)
        self.assertIsNone(empty["start"])

    def test_misp_event_distribution_check(self):
        allowed = reporting.misp_event_distribution_check(self.EVENT, "interno")
        self.assertTrue(allowed["allowed"])
        blocked = reporting.misp_event_distribution_check(self.EVENT, "publico")
        self.assertFalse(blocked["allowed"])
        self.assertEqual(blocked["required_level"], 3)
        restricted = reporting.misp_event_distribution_check(self.EVENT, "parceiros")
        self.assertFalse(restricted["allowed"])
        self.assertEqual(restricted["restricted_count"], 1)
        with self.assertRaises(ValidationError):
            reporting.misp_event_distribution_check(self.EVENT, "mundo")
        with self.assertRaises(ValidationError):
            reporting.misp_event_distribution_check({"distribution": 9}, "interno")

    def test_misp_proposal_review(self):
        result = reporting.misp_proposal_review(self.EVENT)
        self.assertEqual(result["proposal_count"], 2)
        self.assertEqual(result["by_operation"], {"adicao": 1, "edicao": 1})
        self.assertEqual(result["by_proposer"], {"parceiro": 2})

    def test_cti_report_template_render(self):
        result = reporting.cti_report_template_render(
            "Relatório {{titulo}} — ator {{ator.nome}} ({{ator.id}}). IOCs: {{iocs}}.",
            {"titulo": "Campanha X", "ator": {"nome": "APT28", "id": "G0007"},
             "iocs": ["1.2.3.4", "evil.example.com"]},
        )
        self.assertEqual(
            result["rendered"],
            "Relatório Campanha X — ator APT28 (G0007). IOCs: 1.2.3.4, evil.example.com.",
        )
        self.assertTrue(result["complete"])
        missing = reporting.cti_report_template_render("Falta {{ausente}}.", {})
        self.assertEqual(missing["missing"], ["ausente"])
        self.assertFalse(missing["complete"])
        with self.assertRaises(ValidationError):
            reporting.cti_report_template_render("Falta {{ausente}}.", {}, strict=True)


class TestBundleIntegrity(unittest.TestCase):
    def test_fingerprint_deterministic(self):
        first = integrity.stix_bundle_fingerprint(STIX_BUNDLE)
        reordered = dict(STIX_BUNDLE, objects=list(reversed(STIX_BUNDLE["objects"])))
        second = integrity.stix_bundle_fingerprint(reordered)
        self.assertEqual(first["fingerprint"], second["fingerprint"])
        self.assertEqual(first["object_count"], 4)
        self.assertEqual(len(first["fingerprint"]), 64)

    def test_fingerprint_ignores_modified(self):
        base = integrity.stix_bundle_fingerprint(STIX_BUNDLE)
        changed = dict(STIX_BUNDLE)
        changed["objects"] = [dict(o, modified="2026-12-07T00:00:00Z") for o in STIX_BUNDLE["objects"]]
        self.assertEqual(integrity.stix_bundle_fingerprint(changed)["fingerprint"], base["fingerprint"])

    def test_fingerprint_detects_change(self):
        base = integrity.stix_bundle_fingerprint(STIX_BUNDLE)
        changed = dict(STIX_BUNDLE)
        changed["objects"] = [dict(STIX_BUNDLE["objects"][0], name="Phishing alterado")]
        changed["objects"] += STIX_BUNDLE["objects"][1:]
        self.assertNotEqual(integrity.stix_bundle_fingerprint(changed)["fingerprint"], base["fingerprint"])

    def test_fingerprint_sha512_and_errors(self):
        result = integrity.stix_bundle_fingerprint(STIX_BUNDLE, algorithm="sha512")
        self.assertEqual(len(result["fingerprint"]), 128)
        with self.assertRaises(ValidationError):
            integrity.stix_bundle_fingerprint(STIX_BUNDLE, algorithm="md5")
        with self.assertRaises(ValidationError):
            integrity.stix_bundle_fingerprint("não-dict")


if __name__ == "__main__":
    unittest.main()

