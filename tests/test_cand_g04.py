"""Testes do lote G04 (hunting, resposta a incidentes e monitoramento) — fixtures sintéticas, sem rede."""

import hashlib
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    detection_lifecycle_cand_g1 as dl,
    ir_dossier_cand_g1 as dos,
    ir_triage as tri,
    reporting_cand_g1 as rep,
)

NOW = "2026-12-06T12:00:00Z"
OLD = "2026-12-01T08:00:00Z"

HUNT = {"name": "Caça a LSASS", "hypothesis": "Ator acessa LSASS via processo incomum",
        "technique_id": "T1003", "category": "process_creation",
        "description": "Caça após alerta de acesso a LSASS."}
INDICATORS = [{"type": "process", "value": "mimikatz.exe"},
              {"type": "hash", "value": "5d41402abc4b2a76b9719d911017c592"}]

RULE = {"id": "rule-1", "title": "Acesso a LSASS", "technique_id": "T1003",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image": ["*lsass.exe"], "GrantedAccess": ["0x1010"]},
                      "condition": "selection"}}
RULE_AUTH = {"id": "rule-2", "title": "Força bruta", "technique_id": "T1110",
             "logsource": {"product": "windows", "category": "authentication"},
             "detection": {"selection": {"EventID": [4625]}, "condition": "selection"}}
RULE_DNS = {"id": "rule-3", "title": "DNS suspeito", "techniques": ["T1071"],
            "logsource": {"product": "windows", "category": "dns"},
            "detection": {"selection": {"QueryName": ["*.evil.example"]}, "condition": "selection"}}

HISTORY = [{"verdict": "tp"}, {"verdict": "tp"}, {"verdict": "tp"},
           {"verdict": "fp", "value": "backup.exe"},
           {"verdict": "fp", "value": "backup.exe"},
           {"verdict": "fp", "value": "svchost.exe"}]
HISTORY_CLEAN = [{"verdict": "tp"}] * 9 + [{"verdict": "fp"}]

INCIDENT = {"id": "INC-1", "title": "Ransomware em estação", "severity": "P1",
            "status": "investigating", "description": "Criptografia em massa detectada.",
            "opened_at": NOW}
ALERT = {"id": "ALT-9", "title": "Criptografia em massa", "severity": "P1",
         "timestamp": NOW, "rule_id": "rule-9", "asset": "WS-01",
         "indicators": [{"type": "hash", "value": "abc123"}]}


class TestDetectionLifecycle(unittest.TestCase):
    def test_draft_sigma_rule_from_hunt(self):
        out = dl.draft_sigma_rule_from_hunt(HUNT, INDICATORS)
        self.assertEqual(out["rule"]["title"], "Caça a LSASS")
        self.assertEqual(out["rule"]["status"], "experimental")
        self.assertIn("attack.t1003", out["rule"]["tags"])
        self.assertIn("*mimikatz.exe", out["rule"]["detection"]["selection"]["Image"])
        self.assertIn("title: Caça a LSASS", out["yaml"])
        self.assertEqual(out["indicator_count"], 2)

    def test_draft_sigma_rule_requires_name_and_hypothesis(self):
        with self.assertRaises(ValidationError):
            dl.draft_sigma_rule_from_hunt({"hypothesis": "x"})
        with self.assertRaises(ValidationError):
            dl.draft_sigma_rule_from_hunt({"name": "x"})
        with self.assertRaises(ValidationError):
            dl.draft_sigma_rule_from_hunt(HUNT, [{"type": "alien", "value": "x"}])

    def test_map_rule_to_mitre_technique(self):
        out = dl.map_rule_to_mitre_technique(RULE)
        self.assertEqual(out["techniques"][0]["name"], "OS Credential Dumping")
        self.assertEqual(out["techniques"][0]["tactic"], "credential-access")
        self.assertEqual(out["max_risk"], 5)
        self.assertTrue(out["techniques"][0]["known"])

    def test_map_rule_to_mitre_technique_unknown_and_missing(self):
        out = dl.map_rule_to_mitre_technique({"id": "r", "technique_id": "T9999"})
        self.assertEqual(out["techniques"][0]["tactic"], "unknown")
        self.assertFalse(out["techniques"][0]["known"])
        with self.assertRaises(ValidationError):
            dl.map_rule_to_mitre_technique({"id": "r"})

    def test_map_rule_to_log_source(self):
        out = dl.map_rule_to_log_source(RULE)
        self.assertIn("process_creation", out["categories"])
        self.assertTrue(any("Sysmon" in s for src in out["log_sources"] for s in src["sources"]))
        self.assertIn("Image", out["required_fields"])
        out2 = dl.map_rule_to_log_source(RULE_DNS)
        self.assertIn("dns", out2["categories"])

    def test_map_rule_to_log_source_no_source(self):
        with self.assertRaises(ValidationError):
            dl.map_rule_to_log_source({"id": "r", "title": "sem fonte"})

    def test_score_rule_precision(self):
        out = dl.score_rule_precision(RULE, HISTORY)
        self.assertEqual((out["true_positives"], out["false_positives"], out["total"]), (3, 3, 6))
        self.assertAlmostEqual(out["precision"], 0.5)
        self.assertEqual(out["grade"], "baixa")
        out2 = dl.score_rule_precision(RULE, HISTORY_CLEAN)
        self.assertEqual(out2["grade"], "alta")
        out3 = dl.score_rule_precision(RULE, [])
        self.assertIsNone(out3["precision"])
        self.assertEqual(out3["grade"], "sem dados")

    def test_estimate_rule_false_positive_rate(self):
        out = dl.estimate_rule_false_positive_rate(RULE, HISTORY)
        self.assertAlmostEqual(out["false_positive_rate"], 0.5)
        self.assertEqual(out["assessment"], "muito ruidosa")
        out2 = dl.estimate_rule_false_positive_rate(RULE, HISTORY_CLEAN)
        self.assertEqual(out2["assessment"], "aceitável")
        out3 = dl.estimate_rule_false_positive_rate(RULE, [])
        self.assertIsNone(out3["false_positive_rate"])

    def test_suggest_rule_tuning(self):
        out = dl.suggest_rule_tuning(RULE, HISTORY)
        actions = [s["action"] for s in out["suggestions"]]
        self.assertIn("raise_threshold", actions)
        self.assertIn("add_allowlist_filter", actions)
        self.assertTrue(any("backup.exe" in s["detail"] for s in out["suggestions"]))
        out2 = dl.suggest_rule_tuning(RULE, HISTORY_CLEAN)
        self.assertEqual(out2["suggestions"], [])
        out3 = dl.suggest_rule_tuning(RULE, [])
        self.assertEqual(out3["reason"], "sem histórico com veredito")

    def test_quarantine_noisy_rule(self):
        out = dl.quarantine_noisy_rule(RULE, "muitos falsos positivos", reviewer="ana")
        self.assertEqual(out["status"], "quarantined")
        self.assertEqual(out["rule"]["status"], "quarantined")
        self.assertEqual(out["reviewer"], "ana")
        self.assertTrue(out["review_due"] > out["quarantined_at"])
        self.assertEqual(RULE["status"] if "status" in RULE else None, None)
        with self.assertRaises(ValidationError):
            dl.quarantine_noisy_rule(RULE, "  ")
        with self.assertRaises(ValidationError):
            dl.quarantine_noisy_rule(RULE, "ruído", review_after_days=0)

    def test_compare_rule_versions(self):
        new = dict(RULE, level="high")
        new["extra"] = "x"
        old = dict(RULE, level="medium")
        old["deprecated_field"] = "y"
        out = dl.compare_rule_versions(old, new)
        self.assertIn("level", out["changed"])
        self.assertEqual(out["changed"]["level"]["new"], "high")
        self.assertIn("extra", out["added"])
        self.assertIn("deprecated_field", out["removed"])
        self.assertIn("alterado", out["summary"])
        same = dl.compare_rule_versions(RULE, dict(RULE))
        self.assertEqual(same["summary"], "nenhuma mudança")
        with self.assertRaises(ValidationError):
            dl.compare_rule_versions({"id": "a"}, {"id": "b"})

    def test_audit_rule_coverage_gaps(self):
        out = dl.audit_rule_coverage_gaps([RULE, RULE_AUTH], ["T1003", "T1110", "T1486"])
        self.assertEqual(out["covered"], ["T1003", "T1110"])
        self.assertEqual(out["uncovered"], ["T1486"])
        self.assertAlmostEqual(out["coverage_rate"], 2 / 3, places=3)
        self.assertEqual(out["gaps_by_tactic"], {"impact": ["T1486"]})
        with self.assertRaises(ValidationError):
            dl.audit_rule_coverage_gaps([RULE], [])

    def test_map_coverage_by_tactic(self):
        out = dl.map_coverage_by_tactic([RULE, RULE_AUTH, RULE_DNS])
        self.assertEqual(out["by_tactic"]["credential-access"]["rule_count"], 2)
        self.assertEqual(out["by_tactic"]["command-and-control"]["techniques"], ["T1071"])
        self.assertIn("execution", out["uncovered_tactics"])
        self.assertEqual(dl.map_coverage_by_tactic([])["by_tactic"], {})

    def test_map_coverage_by_data_source(self):
        out = dl.map_coverage_by_data_source([RULE, RULE_AUTH, RULE_DNS,
                                              {"id": "r-x", "title": "sem fonte"}])
        self.assertEqual(out["by_data_source"]["process_creation"]["rule_count"], 1)
        self.assertEqual(out["by_data_source"]["dns"]["rules"], ["rule-3"])
        self.assertIn("r-x", out["unmapped_rules"])
        self.assertIn("email", out["uncovered_sources"])

    def test_suggest_missing_detections(self):
        out = dl.suggest_missing_detections(["T1003", "T1486", "T9999"], [RULE])
        self.assertEqual([s["technique_id"] for s in out["suggestions"]], ["T1486", "T9999"])
        self.assertEqual(out["suggestions"][0]["priority"], "alta")
        self.assertEqual(out["suggestions"][0]["tactic"], "impact")
        self.assertIn("file", out["suggestions"][0]["suggested_log_sources"])

    def test_rank_detections_by_risk(self):
        out = dl.rank_detections_by_risk([RULE_AUTH, RULE, RULE_DNS],
                                         exposure={"T1110": 1.0})
        self.assertEqual(out[0]["rule_id"], "rule-2")  # 4 * 2 = 8
        self.assertEqual(out[1]["rule_id"], "rule-1")  # 5 * 1 = 5
        self.assertEqual(out[2]["rule_id"], "rule-3")  # 3 * 1 = 3
        with self.assertRaises(ValidationError):
            dl.rank_detections_by_risk([RULE], exposure={"T1003": 5})

    def test_correlate_rule_hits(self):
        hits = [{"rule_id": "rule-1", "event_id": "e1"},
                {"rule_id": "rule-2", "event_id": "e1"},
                {"rule_id": "rule-1", "event_id": "e2"},
                {"rule_id": "rule-3", "asset": "WS-01", "timestamp": "2026-12-06T10:00:00Z"},
                {"rule_id": "rule-2", "asset": "WS-01", "timestamp": "2026-12-06T10:00:30Z"}]
        out = dl.correlate_rule_hits(hits)
        self.assertEqual(out["total_hits"], 5)
        self.assertEqual(out["correlated_groups"], 2)
        group_e1 = next(g for g in out["groups"] if g["key"] == "event:e1")
        self.assertEqual(group_e1["rule_ids"], ["rule-1", "rule-2"])
        with self.assertRaises(ValidationError):
            dl.correlate_rule_hits([{"event_id": "e1"}])
        with self.assertRaises(ValidationError):
            dl.correlate_rule_hits("não é lista")

    def test_build_detection_backlog(self):
        out = dl.build_detection_backlog(["T1486", {"id": "T1046"}])
        self.assertEqual(out[0]["id"], "DET-001")
        self.assertEqual(out[0]["priority"], "alta")
        self.assertEqual(out[0]["effort"], "alto")
        self.assertEqual(out[1]["effort"], "baixo")
        self.assertEqual(out[1]["status"], "backlog")
        with self.assertRaises(ValidationError):
            dl.build_detection_backlog([])
        with self.assertRaises(ValidationError):
            dl.build_detection_backlog([{"name": "sem id"}])

    def test_prioritize_detection_backlog(self):
        backlog = dl.build_detection_backlog(["T1486", "T1046", "T1071"])
        out = dl.prioritize_detection_backlog(backlog)
        self.assertEqual(out[0]["technique_id"], "T1486")
        self.assertEqual(out[0]["tier"], "P1")
        self.assertEqual(out[0]["priority_rank"], 1)
        self.assertEqual([i["priority_rank"] for i in out], [1, 2, 3])
        with self.assertRaises(ValidationError):
            dl.prioritize_detection_backlog([{"id": "DET-001", "risk": 9, "effort": "baixo"}])
        with self.assertRaises(ValidationError):
            dl.prioritize_detection_backlog([])


class TestIrDossier(unittest.TestCase):
    def test_build_incident_dossier(self):
        out = dos.build_incident_dossier(INCIDENT)
        self.assertEqual(out["id"], "INC-1")
        self.assertEqual(out["severity"], "P1")
        self.assertEqual(out["timeline"], [])
        self.assertIsNone(out["evidence_seal"])
        with self.assertRaises(ValidationError):
            dos.build_incident_dossier({"title": "sem id"})
        with self.assertRaises(ValidationError):
            dos.build_incident_dossier({"id": "x", "title": "y", "severity": "P9"})

    def test_add_timeline_to_dossier(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        events = [{"timestamp": NOW, "description": "Detecção"},
                  {"timestamp": OLD, "description": "Primeiro sinal"}]
        out = dos.add_timeline_to_dossier(dossier, events)
        self.assertEqual(out["timeline"][0]["description"], "Primeiro sinal")
        self.assertEqual(len(out["timeline"]), 2)
        self.assertEqual(dossier["timeline"], [])  # entrada não mutada
        out2 = dos.add_timeline_to_dossier(out, events)
        self.assertEqual(len(out2["timeline"]), 2)  # sem duplicar
        with self.assertRaises(ValidationError):
            dos.add_timeline_to_dossier(dossier, [{"timestamp": "não-data", "description": "x"}])

    def test_add_ioc_list_to_dossier(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        iocs = [{"type": "hash", "value": "ABC123"}, {"type": "ip", "value": "1.2.3.4"},
                {"type": "hash", "value": "abc123"}]
        out = dos.add_ioc_list_to_dossier(dossier, iocs)
        self.assertEqual(out["ioc_count"], 2)  # hash duplicado (case-insensitive)
        self.assertEqual(out["iocs"][0]["type"], "hash")
        with self.assertRaises(ValidationError):
            dos.add_ioc_list_to_dossier(dossier, [{"type": "alien", "value": "x"}])
        with self.assertRaises(ValidationError):
            dos.add_ioc_list_to_dossier(dossier, [{"type": "ip", "value": "  "}])

    def test_add_affected_asset_list(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        assets = [{"hostname": "WS-01", "ip": "192.168.1.10", "criticality": "alta"},
                  {"hostname": "ws-01"}, {"id": "SRV-02"}]
        out = dos.add_affected_asset_list(dossier, assets)
        self.assertEqual(out["asset_count"], 2)
        with self.assertRaises(ValidationError):
            dos.add_affected_asset_list(dossier, [{"ip": "1.2.3.4"}])
        with self.assertRaises(ValidationError):
            dos.add_affected_asset_list(dossier, [{"hostname": "WS-02", "criticality": "extrema"}])

    def test_seal_and_verify_evidence_hash_chain(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        evidence = [{"id": "ev-1", "content": "log a"}, {"id": "ev-2", "content": "log b"}]
        seal = dos.seal_incident_evidence(dossier, evidence)
        self.assertEqual(seal["count"], 2)
        self.assertEqual(seal["entries"][0]["prev_chain_hash"], None)
        self.assertEqual(seal["entries"][1]["prev_chain_hash"], seal["entries"][0]["chain_hash"])
        self.assertEqual(seal["chain_hash"], seal["entries"][-1]["chain_hash"])
        expected = hashlib.sha256((seal["entries"][0]["chain_hash"] + seal["entries"][1]["hash"]).encode()).hexdigest()
        self.assertEqual(seal["entries"][1]["chain_hash"], expected)
        self.assertTrue(dos.verify_evidence_hash_chain(seal)["valid"])
        with self.assertRaises(ValidationError):
            dos.seal_incident_evidence(dossier, [])

    def test_verify_evidence_hash_chain_broken(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        seal = dos.seal_incident_evidence(dossier, [{"id": "ev-1", "content": "a"},
                                                     {"id": "ev-2", "content": "b"}])
        seal["entries"][1]["hash"] = "0" * 64
        out = dos.verify_evidence_hash_chain(seal)
        self.assertFalse(out["valid"])
        self.assertEqual(out["broken_at"], 1)
        with self.assertRaises(ValidationError):
            dos.verify_evidence_hash_chain({"entries": []})

    def test_export_dossier_markdown(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        dossier = dos.add_timeline_to_dossier(dossier, [{"timestamp": NOW, "description": "Detecção"}])
        dossier = dos.add_ioc_list_to_dossier(dossier, [{"type": "ip", "value": "1.2.3.4"}])
        dossier = dos.add_affected_asset_list(dossier, [{"hostname": "WS-01"}])
        md = dos.export_dossier_markdown(dossier)
        self.assertIn("# Dossiê de incidente", md)
        self.assertIn("INC-1", md)
        self.assertIn("| 2026-12-06T12:00:00Z | Detecção |", md)
        self.assertIn("`ip`: 1.2.3.4", md)
        self.assertIn("WS-01", md)
        self.assertIn("(vazio)", dos.export_dossier_markdown(dos.build_incident_dossier(INCIDENT)))

    def test_redact_dossier_pii(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        dossier = dos.attach_analyst_note(dossier, "Contato fulano@exemplo.com e (11) 98765-4321", "Ana")
        out = dos.redact_dossier_pii(dossier)
        text = str(out["dossier"])
        self.assertNotIn("fulano@exemplo.com", text)
        self.assertNotIn("98765-4321", text)
        self.assertIn("[EMAIL REMOVIDO]", text)
        self.assertIn("[REMOVIDO]", text)
        self.assertGreater(out["redactions"], 0)
        self.assertIn("fulano@exemplo.com", str(dossier))  # original intacto
        # IP de IoC não é redigido como telefone
        dossier2 = dos.add_ioc_list_to_dossier(dos.build_incident_dossier(INCIDENT),
                                               [{"type": "ip", "value": "192.168.1.10"}])
        self.assertIn("192.168.1.10", str(dos.redact_dossier_pii(dossier2)["dossier"]))

    def test_share_dossier_summary(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        dossier = dos.attach_analyst_note(dossier, "nota interna", "Ana")
        out = dos.share_dossier_summary(dossier)
        self.assertEqual(out["id"], "INC-1")
        self.assertEqual(out["note_count"], 1)
        self.assertNotIn("notes", out)
        self.assertNotIn("access_log", out)

    def test_audit_dossier_access(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        entries = [{"actor": "ana", "action": "read", "when": OLD},
                   {"actor": "ana", "action": "edit", "when": NOW},
                   {"actor": "bruno", "action": "read", "when": NOW}]
        out = dos.audit_dossier_access(dossier, entries)
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["by_actor"], {"ana": 2, "bruno": 1})
        self.assertEqual(out["by_action"], {"edit": 1, "read": 2})
        self.assertEqual(out["first_access"], OLD)
        self.assertEqual(out["last_access"], NOW)
        self.assertEqual(dos.audit_dossier_access(dossier)["total"], 0)
        with self.assertRaises(ValidationError):
            dos.audit_dossier_access(dossier, [{"actor": "ana"}])

    def test_version_and_compare_dossier_snapshot(self):
        v1 = dos.version_dossier_snapshot(dos.build_incident_dossier(INCIDENT), "abertura")
        self.assertEqual(v1["version"], "v1")
        self.assertEqual(v1["label"], "abertura")
        dossier2 = dos.add_ioc_list_to_dossier(v1["dossier"], [{"type": "ip", "value": "1.2.3.4"}])
        dossier2["status"] = "contained"
        v2 = dos.version_dossier_snapshot(dossier2, "contenção", version="v2")
        self.assertEqual(v2["version"], "v2")
        out = dos.compare_dossier_versions(v1, v2)
        self.assertTrue(out["changed"])
        self.assertEqual(out["counts"]["iocs_added"], 1)
        self.assertTrue(any(c["field"] == "status" for c in out["changes"]))
        same = dos.compare_dossier_versions(v1, v1)
        self.assertFalse(same["changed"])
        with self.assertRaises(ValidationError):
            dos.version_dossier_snapshot(INCIDENT, "  ")
        with self.assertRaises(ValidationError):
            dos.version_dossier_snapshot({**INCIDENT, "versions": [{"version": "v1"}]},
                                         "x", version="v1")

    def test_attach_analyst_note(self):
        dossier = dos.build_incident_dossier(INCIDENT)
        out = dos.attach_analyst_note(dossier, "Isolar WS-01.", "Ana", when=NOW)
        self.assertEqual(len(out["notes"]), 1)
        self.assertEqual(out["notes"][0]["author"], "Ana")
        self.assertEqual(out["notes"][0]["when"], NOW)
        self.assertEqual(dossier["notes"], [])
        with self.assertRaises(ValidationError):
            dos.attach_analyst_note(dossier, "  ", "Ana")
        with self.assertRaises(ValidationError):
            dos.attach_analyst_note(dossier, "nota", "  ")


class TestIrTriage(unittest.TestCase):
    def test_score_incident_impact_explicit(self):
        out = tri.score_incident_impact({"confidentiality": 5, "integrity": 4, "availability": 3})
        self.assertEqual(out["total"], 12)
        self.assertEqual(out["impact"], "crítico")
        with self.assertRaises(ValidationError):
            tri.score_incident_impact({"confidentiality": 9})

    def test_score_incident_impact_derived(self):
        out = tri.score_incident_impact({"data_sensitivity": "restrito", "data_modified": True,
                                         "services_down": 2, "downtime_hours": 2})
        self.assertEqual(out["confidentiality"], 5)
        self.assertEqual(out["integrity"], 4)
        self.assertEqual(out["availability"], 3)
        with self.assertRaises(ValidationError):
            tri.score_incident_impact({"data_sensitivity": "ultra-secreto"})

    def test_score_incident_urgency(self):
        out = tri.score_incident_urgency({"affected_assets": 11, "affected_assets_initial": 1,
                                          "hours_since_first_seen": 2, "spreading": True})
        self.assertAlmostEqual(out["spread_rate_per_hour"], 5.0)
        self.assertEqual(out["urgency"], 4)
        self.assertIn("propagação rápida", out["factors"][0])
        out2 = tri.score_incident_urgency({})
        self.assertEqual(out2["urgency"], 0)
        with self.assertRaises(ValidationError):
            tri.score_incident_urgency({"affected_assets": -1})

    def test_triage_incident_severity(self):
        out = tri.triage_incident_severity({"confidentiality": 5, "integrity": 4, "availability": 3,
                                            "scope": "organizacao", "ongoing": True})
        self.assertEqual(out["severity"], "P1")  # 12 + 4 + 0 + 1 = 17
        self.assertEqual(out["score"], 17)
        out2 = tri.triage_incident_severity({"confidentiality": 0, "integrity": 0, "availability": 0})
        self.assertEqual(out2["severity"], "P4")
        out3 = tri.triage_incident_severity({"data_sensitivity": "confidencial", "affected_assets": 10})
        self.assertEqual(out3["severity"], "P3")  # impacto 4 + escopo 2 = 6
        with self.assertRaises(ValidationError):
            tri.triage_incident_severity({"scope": "galáxia"})

    def test_assign_incident_commander(self):
        out = tri.assign_incident_commander(
            INCIDENT, {"name": "Ana", "role": "SOC lead"},
            alternates=[{"name": "Bruno"}, {"name": "Carla", "role": "IR lead"}])
        self.assertEqual(out["commander"]["name"], "Ana")
        self.assertEqual(len(out["chain"]), 3)
        self.assertEqual(out["alternates"][1]["role"], "IR lead")
        with self.assertRaises(ValidationError):
            tri.assign_incident_commander(INCIDENT, {"role": "sem nome"})
        with self.assertRaises(ValidationError):
            tri.assign_incident_commander(INCIDENT, {"name": "Ana"},
                                          alternates=[{"name": "Ana"}])
        with self.assertRaises(ValidationError):
            tri.assign_incident_commander({"title": "sem id"}, {"name": "Ana"})

    def test_open_incident_from_alert(self):
        out = tri.open_incident_from_alert(ALERT)
        self.assertEqual(out["id"], "INC-ALT-9")
        self.assertEqual(out["status"], "open")
        self.assertEqual(out["source_alert"], "ALT-9")
        self.assertEqual(out["assets"], ["WS-01"])
        self.assertEqual(out["iocs"], [{"type": "hash", "value": "abc123"}])
        self.assertEqual(len(out["timeline"]), 1)
        self.assertEqual(out["linked_alerts"], ["ALT-9"])
        with self.assertRaises(ValidationError):
            tri.open_incident_from_alert({"title": "sem id"})
        with self.assertRaises(ValidationError):
            tri.open_incident_from_alert({**ALERT, "timestamp": "ontem"})

    def test_link_alerts_to_incident(self):
        incident = tri.open_incident_from_alert(ALERT)
        out = tri.link_alerts_to_incident(incident, [{"id": "ALT-10"}, "ALT-11", "ALT-9"])
        self.assertEqual(out["linked_alerts"], ["ALT-9", "ALT-10", "ALT-11"])
        self.assertEqual(out["alert_count"], 3)
        self.assertEqual(incident["alert_count"] if "alert_count" in incident else None, None)
        with self.assertRaises(ValidationError):
            tri.link_alerts_to_incident(incident, [])
        with self.assertRaises(ValidationError):
            tri.link_alerts_to_incident(incident, [{"rule": "sem id"}])

    def test_draft_incident_summary(self):
        out = tri.draft_incident_summary(INCIDENT)
        self.assertIn("INC-1", out["summary"])
        self.assertIn("Ransomware em estação", out["summary"])
        self.assertIn("Causa raiz ainda desconhecida.", out["unknown"])
        self.assertIn("Contenção ainda não confirmada.", out["unknown"])
        full = {"id": "INC-2", "title": "Phishing", "status": "contained",
                "root_cause": "link malicioso", "scope": "departamento",
                "entry_vector": "e-mail", "commander": "Ana"}
        out2 = tri.draft_incident_summary(full)
        self.assertEqual(out2["unknown"], [])
        with self.assertRaises(ValidationError):
            tri.draft_incident_summary({"title": "sem id"})


class TestReporting(unittest.TestCase):
    HUNT_REPORT = {"name": "Caça a LSASS", "hypothesis": "Ator acessa LSASS",
                   "analyst": "Ana", "started_at": OLD, "ended_at": NOW,
                   "scope": ["WS-01", "WS-02"], "techniques": ["T1003"],
                   "findings": [{"description": "Acesso anômalo a LSASS"}],
                   "indicators": [{"type": "hash", "value": "abc123"}],
                   "conclusion": "Hipótese confirmada: acesso indevido."}

    def test_render_hunt_report(self):
        md = rep.render_hunt_report(self.HUNT_REPORT)
        self.assertIn("# Relatório de hunting — Caça a LSASS", md)
        self.assertIn("## Hipótese", md)
        self.assertIn("Ator acessa LSASS", md)
        self.assertIn("Acesso anômalo a LSASS", md)
        self.assertIn("abc123", md)
        self.assertIn("Hipótese confirmada", md)
        empty = rep.render_hunt_report({"name": "H", "hypothesis": "hip"})
        self.assertIn("(nenhum achado — hipótese não confirmada)", empty)
        with self.assertRaises(ValidationError):
            rep.render_hunt_report({"hypothesis": "sem nome"})
        with self.assertRaises(ValidationError):
            rep.render_hunt_report({"name": "sem hipótese"})

    def test_render_incident_report(self):
        incident = dict(INCIDENT)
        incident["timeline"] = [{"timestamp": NOW, "description": "Detecção"}]
        incident["impact"] = {"confidentiality": 5, "integrity": 4, "availability": 3,
                              "total": 12, "impact": "crítico"}
        incident["root_cause"] = "Execução de anexo malicioso."
        incident["iocs"] = [{"type": "hash", "value": "abc123"}]
        incident["assets"] = ["WS-01"]
        incident["actions"] = ["Isolamento de WS-01"]
        incident["lessons_learned"] = ["Bloquear macros por padrão."]
        md = rep.render_incident_report(incident)
        self.assertIn("# Relatório de incidente INC-1", md)
        self.assertIn("## Linha do tempo", md)
        self.assertIn("Execução de anexo malicioso.", md)
        self.assertIn("Bloquear macros por padrão.", md)
        self.assertIn("**total:** 12", md)
        with self.assertRaises(ValidationError):
            rep.render_incident_report({"title": "sem id"})

    def test_generate_executive_ir_summary(self):
        incidents = [dict(INCIDENT, status="investigating"),
                     {"id": "INC-2", "title": "Phishing", "severity": "P3", "status": "closed"},
                     {"id": "INC-3", "title": "Vazamento", "severity": "P2", "status": "open"}]
        out = rep.generate_executive_ir_summary(incidents)
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["by_severity"], {"alta": 1, "crítica": 1, "média": 1})
        self.assertEqual(out["top_incidents"][0]["id"], "INC-1")
        self.assertIn("3 incidente(s)", out["text"])
        self.assertIn("INC-1 (crítica)", out["text"])
        self.assertNotIn("P1", out["text"])
        empty = rep.generate_executive_ir_summary([])
        self.assertEqual(empty["total"], 0)
        self.assertIn("Nenhum incidente", empty["text"])
        with self.assertRaises(ValidationError):
            rep.generate_executive_ir_summary(["não é dict"])


if __name__ == "__main__":
    unittest.main()
