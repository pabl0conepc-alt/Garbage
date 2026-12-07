"""Testes do lote G03 (grupo G): hunting, resposta a incidentes e
monitoramento — hunt_timeline, ir_playbook, incident_ops e ir_metrics.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede
(todos os módulos do lote são offline).
"""

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import hunt_timeline_cand_g1 as tl
from garbage_intel.modules import incident_ops_cand_g1 as ops
from garbage_intel.modules import ir_metrics as metrics
from garbage_intel.modules import ir_playbook as pb


def ev(timestamp, kind="evento", source="edr", **extra):
    """Monta um evento sintético."""
    event = {"timestamp": timestamp, "kind": kind, "source": source,
             "description": f"{kind} em {timestamp}"}
    event.update(extra)
    return event


EVENTS = [
    ev("2026-11-01T08:00:00Z", "phishing_click", "email",
       host="ws01", user="ana", indicator="evil.example"),
    ev("2026-11-01T08:05:00Z", "initial_access", "edr",
       host="ws01", user="ana"),
    ev("2026-11-01T09:00:00Z", "persistence_scheduled_task", "edr",
       host="ws01"),
    ev("2026-11-01T10:00:00Z", "detect_alert", "siem",
       host="ws01", indicator="evil.example"),
    ev("2026-11-01T11:00:00Z", "containment_isolation", "edr", host="ws01"),
    ev("2026-11-01T12:00:00Z", "eradication_removal", "edr", host="ws01"),
    ev("2026-11-01T13:00:00Z", "recovery_restore", "backup", host="ws01"),
]

INCIDENTS = [
    {"id": "INC-1", "type": "malware", "severity": "alta",
     "started": "2026-11-01T08:00:00Z", "first_seen": "2026-11-01T08:00:00Z",
     "detected": "2026-11-01T10:00:00Z", "contained": "2026-11-01T11:00:00Z",
     "resolved": "2026-11-01T13:00:00Z", "root_cause": "phishing",
     "vector": "email", "asset": "ws01"},
    {"id": "INC-2", "type": "phishing", "severity": "media",
     "started": "2026-11-02T09:00:00Z", "first_seen": "2026-11-02T09:00:00Z",
     "detected": "2026-11-02T09:30:00Z", "contained": "2026-11-02T10:00:00Z",
     "resolved": "2026-11-02T12:00:00Z", "root_cause": "phishing",
     "vector": "email", "asset": "ws02"},
    {"id": "INC-3", "type": "malware", "severity": "baixa",
     "started": "2026-11-03T09:00:00Z", "resolved": "2026-11-03T10:00:00Z"},
]


# ---------------------------------------------------------------------------
# hunt_timeline


class HuntTimelineTest(unittest.TestCase):

    def test_reconstruct_incident_timeline(self):
        result = tl.reconstruct_incident_timeline(EVENTS)
        self.assertEqual(result["event_count"], 7)
        self.assertEqual(result["start"], "2026-11-01T08:00:00Z")
        self.assertEqual(result["end"], "2026-11-01T13:00:00Z")
        self.assertIn("edr", result["sources"])

    def test_reconstruct_timeline_dedupe_and_sources(self):
        doubled = EVENTS + [dict(EVENTS[0])]
        result = tl.reconstruct_incident_timeline(
            None, sources={"edr": EVENTS[:3], "siem": EVENTS[3:]})
        self.assertEqual(result["event_count"], 7)
        result = tl.reconstruct_incident_timeline(doubled)
        self.assertEqual(result["duplicates_removed"], 1)

    def test_reconstruct_timeline_invalid(self):
        with self.assertRaises(ValidationError):
            tl.reconstruct_incident_timeline("não é lista")
        with self.assertRaises(ValidationError):
            tl.reconstruct_incident_timeline([{"timestamp": "x"}, 42])

    def test_order_events_by_causality(self):
        events = [ev("2026-11-01T10:00:00Z", "b", id="b"),
                  ev("2026-11-01T08:00:00Z", "a", id="a"),
                  ev("2026-11-01T09:00:00Z", "c", id="c")]
        result = tl.order_events_by_causality(
            events, links=[{"from": "b", "to": "c"}, {"from": "a", "to": "b"}])
        kinds = [e["kind"] for e in result["events"]]
        self.assertEqual(kinds, ["a", "b", "c"])
        self.assertEqual(result["links_applied"], 2)

    def test_order_events_by_causality_cycle(self):
        events = [ev("2026-11-01T08:00:00Z", "a", id="a"),
                  ev("2026-11-01T09:00:00Z", "b", id="b")]
        result = tl.order_events_by_causality(
            events, links=[{"from": "a", "to": "b"}, {"from": "b", "to": "a"}])
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(len(result["cycles"]), 2)

    def test_order_events_by_causality_unknown_link(self):
        with self.assertRaises(ValidationError):
            tl.order_events_by_causality(
                EVENTS[:1], links=[{"from": "x", "to": "y"}])

    def test_insert_milestone_markers(self):
        result = tl.insert_milestone_markers(
            EVENTS, {"acesso_inicial": "2026-11-01T08:05:00Z",
                     "contencao": "2026-11-01T11:00:00Z"})
        self.assertEqual(result["milestone_count"], 2)
        self.assertEqual(result["event_count"], 9)
        milestones = [e for e in result["events"] if e["kind"] == "milestone"]
        self.assertEqual(milestones[0]["milestone"], "acesso_inicial")

    def test_insert_milestone_markers_list_and_invalid(self):
        result = tl.insert_milestone_markers(
            EVENTS, [{"name": "marco", "timestamp": "2026-11-01T08:30:00Z"}])
        self.assertEqual(result["milestone_count"], 1)
        with self.assertRaises(ValidationError):
            tl.insert_milestone_markers(EVENTS, {"ruim": "não é data"})

    def test_annotate_timeline_gaps(self):
        events = [ev("2026-11-01T08:00:00Z", "a"),
                  ev("2026-11-01T20:00:00Z", "b")]
        result = tl.annotate_timeline_gaps(events, min_gap_seconds=3600)
        self.assertEqual(result["gap_count"], 1)
        self.assertEqual(result["gaps"][0]["duration_seconds"], 43200)
        self.assertIn("probable_cause", result["gaps"][0])

    def test_annotate_timeline_gaps_invalid(self):
        with self.assertRaises(ValidationError):
            tl.annotate_timeline_gaps(EVENTS, min_gap_seconds=-1)

    def test_fill_timeline_gap_estimate(self):
        before = [ev("2026-11-01T08:00:00Z", "a"),
                  ev("2026-11-01T08:10:00Z", "a")]
        after = [ev("2026-11-01T12:00:00Z", "a"),
                 ev("2026-11-01T12:10:00Z", "a")]
        result = tl.fill_timeline_gap_estimate(
            {"start": "2026-11-01T08:10:00Z", "end": "2026-11-01T12:00:00Z"},
            before=before, after=after)
        self.assertEqual(result["duration_seconds"], 13800)
        self.assertTrue(result["estimate_only"])
        self.assertIsNotNone(result["estimated_missing_events"])
        self.assertTrue(result["hypotheses"])

    def test_fill_timeline_gap_estimate_invalid(self):
        with self.assertRaises(ValidationError):
            tl.fill_timeline_gap_estimate(
                {"start": "2026-11-01T12:00:00Z", "end": "2026-11-01T08:00:00Z"})
        with self.assertRaises(ValidationError):
            tl.fill_timeline_gap_estimate({"start": "x", "end": "y"})

    def test_align_timelines_by_timezone(self):
        timelines = {
            "sp": [ev("2026-11-01T08:00:00", "a")],
            "utc": [ev("2026-11-01T12:00:00Z", "b")],
        }
        result = tl.align_timelines_by_timezone(
            timelines, {"sp": "America/Sao_Paulo", "utc": "Z"})
        self.assertEqual(result["event_count"], 2)
        # 08:00 em São Paulo (-03) = 11:00 UTC, antes das 12:00 UTC.
        self.assertEqual(result["events"][0]["kind"], "a")
        self.assertEqual(result["events"][0]["timestamp"], "2026-11-01T11:00:00Z")

    def test_align_timelines_by_timezone_invalid(self):
        with self.assertRaises(ValidationError):
            tl.align_timelines_by_timezone(
                {"x": EVENTS[:1]}, {"x": "Fuso/Inexistente"})
        with self.assertRaises(ValidationError):
            tl.align_timelines_by_timezone([], {})

    def test_standardize_event_timestamps(self):
        events = [
            {"timestamp": "2026-11-01T08:00:00Z", "kind": "a"},
            {"timestamp": 1761984000, "kind": "b"},
            {"timestamp": "2026-11-01 09:00:00", "kind": "c"},
            {"timestamp": "ilegível", "kind": "d"},
        ]
        result = tl.standardize_event_timestamps(events)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["unparsed_count"], 1)
        self.assertTrue(all(e["timestamp"].endswith("Z")
                            for e in result["events"]))
        self.assertIn("original_timestamp", result["events"][0])

    def test_detect_timestamp_tampering(self):
        events = [ev("2026-11-01T10:00:00Z", "a"),
                  ev("2026-11-01T08:00:00Z", "b"),
                  {"kind": "c"},
                  ev("2026-11-01T10:00:00Z", "d"),
                  ev("2026-11-01T10:00:00Z", "e"),
                  ev("2026-11-01T10:00:00Z", "f"),
                  ev("2026-11-01T10:00:00Z", "g"),
                  ev("2026-11-01T10:00:00Z", "h")]
        result = tl.detect_timestamp_tampering(events)
        self.assertTrue(result["suspect"])
        types = {a["type"] for a in result["anomalies"]}
        self.assertIn("retroativo", types)
        self.assertIn("timestamp_ilegivel", types)
        self.assertIn("rajada_identica", types)

    def test_detect_timestamp_tampering_clean(self):
        result = tl.detect_timestamp_tampering(EVENTS)
        self.assertFalse(result["suspect"])
        self.assertEqual(result["anomaly_count"], 0)

    def test_split_timeline_by_phase(self):
        result = tl.split_timeline_by_phase(EVENTS)
        phases = result["phases"]
        self.assertEqual(phases["acesso_inicial"]["event_count"], 2)
        self.assertEqual(phases["persistencia"]["event_count"], 1)
        self.assertEqual(phases["contencao"]["event_count"], 1)
        self.assertEqual(phases["recuperacao"]["event_count"], 1)

    def test_split_timeline_by_phase_custom(self):
        result = tl.split_timeline_by_phase(
            EVENTS, phases=[{"name": "inicio", "keywords": ["phishing"]}])
        self.assertEqual(result["phases"]["inicio"]["event_count"], 1)
        self.assertEqual(result["phases"]["nao_classificado"]["event_count"], 6)
        with self.assertRaises(ValidationError):
            tl.split_timeline_by_phase(EVENTS, phases=[{"keywords": ["x"]}])

    def test_extract_pre_incident_window(self):
        result = tl.extract_pre_incident_window(
            EVENTS, "2026-11-01T09:00:00Z", window_seconds=3600)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["window_start"], "2026-11-01T08:00:00Z")

    def test_extract_pre_incident_window_invalid(self):
        with self.assertRaises(ValidationError):
            tl.extract_pre_incident_window(EVENTS, "2026-11-01T09:00:00Z",
                                           window_seconds=0)
        with self.assertRaises(ValidationError):
            tl.extract_pre_incident_window(EVENTS, "não é data")

    def test_extract_post_incident_window(self):
        result = tl.extract_post_incident_window(
            EVENTS, "2026-11-01T11:00:00Z", window_seconds=7200)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["window_end"], "2026-11-01T13:00:00Z")

    def test_diff_incident_phases(self):
        a = tl.split_timeline_by_phase(EVENTS)
        b = tl.split_timeline_by_phase(EVENTS[:4])
        result = tl.diff_incident_phases(a, b)
        self.assertIn("acesso_inicial", result["common_phases"])
        self.assertIn("recuperacao", result["only_in_a"])
        self.assertGreaterEqual(result["similarity"], 0)
        self.assertLessEqual(result["similarity"], 1)

    def test_diff_incident_phases_dict_counts(self):
        result = tl.diff_incident_phases(
            {"acesso_inicial": 2, "impacto": 1},
            {"acesso_inicial": 1, "coleta": 3})
        self.assertEqual(result["common_phases"], ["acesso_inicial"])
        self.assertEqual(result["only_in_b"], ["coleta"])
        self.assertEqual(result["phase_differences"]["coleta"]["delta"], 3)
        with self.assertRaises(ValidationError):
            tl.diff_incident_phases("x", {})

    def test_merge_multi_source_timeline(self):
        result = tl.merge_multi_source_timeline(
            {"edr": EVENTS[:3], "siem": EVENTS[3:]})
        self.assertEqual(result["event_count"], 7)
        self.assertTrue(result["merged"])
        stamps = [e["timestamp"] for e in result["events"]]
        self.assertEqual(stamps, sorted(stamps))

    def test_filter_timeline_by_entity(self):
        events = EVENTS + [ev("2026-11-01T14:00:00Z", "outro", host="ws02")]
        result = tl.filter_timeline_by_entity(events, "ws01")
        self.assertEqual(result["event_count"], 7)
        result = tl.filter_timeline_by_entity(events, "ANA", field="user")
        self.assertEqual(result["event_count"], 2)
        with self.assertRaises(ValidationError):
            tl.filter_timeline_by_entity(events, "   ")

    def test_highlight_first_occurrence(self):
        result = tl.highlight_first_occurrence(EVENTS)
        evil = [o for o in result["first_occurrences"]
                if o["indicator"] == "evil.example"]
        self.assertEqual(len(evil), 1)
        self.assertEqual(evil[0]["first_seen"], "2026-11-01T08:00:00Z")
        self.assertEqual(evil[0]["occurrence_count"], 2)

    def test_highlight_last_occurrence(self):
        result = tl.highlight_last_occurrence(EVENTS)
        evil = [o for o in result["last_occurrences"]
                if o["indicator"] == "evil.example"]
        self.assertEqual(len(evil), 1)
        self.assertEqual(evil[0]["last_seen"], "2026-11-01T10:00:00Z")
        self.assertEqual(evil[0]["occurrence_count"], 2)

    def test_compute_dwell_time(self):
        result = tl.compute_dwell_time(EVENTS)
        # Acesso inicial: phishing_click às 08:00; detecção às 10:00.
        self.assertEqual(result["dwell_seconds"], 7200)
        self.assertEqual(result["dwell_hours"], 2.0)

    def test_compute_dwell_time_missing(self):
        with self.assertRaises(ValidationError):
            tl.compute_dwell_time([ev("2026-11-01T08:00:00Z", "outro")])
        with self.assertRaises(ValidationError):
            tl.compute_dwell_time([])

    def test_compute_time_to_detect(self):
        result = tl.compute_time_to_detect(EVENTS)
        self.assertEqual(result["time_to_detect_seconds"], 7200)
        self.assertEqual(result["first_signal_time"], "2026-11-01T08:00:00Z")

    def test_compute_time_to_detect_missing(self):
        with self.assertRaises(ValidationError):
            tl.compute_time_to_detect([ev("2026-11-01T08:00:00Z", "outro")])

    def test_compute_time_to_contain(self):
        result = tl.compute_time_to_contain(EVENTS)
        self.assertEqual(result["time_to_contain_seconds"], 3600)
        self.assertEqual(result["detection_time"], "2026-11-01T10:00:00Z")

    def test_compute_time_to_contain_missing(self):
        with self.assertRaises(ValidationError):
            tl.compute_time_to_contain(EVENTS[:4])

    def test_export_timeline_to_csv(self):
        result = tl.export_timeline_to_csv(EVENTS)
        lines = result["csv"].splitlines()
        self.assertEqual(result["event_count"], 7)
        self.assertEqual(lines[0], "timestamp,source,kind,description,details")
        self.assertIn("2026-11-01T08:00:00Z", lines[1])
        with self.assertRaises(ValidationError):
            tl.export_timeline_to_csv("x")


# ---------------------------------------------------------------------------
# ir_playbook


class IrPlaybookTest(unittest.TestCase):

    def test_create_hunt_playbook(self):
        result = pb.create_hunt_playbook(
            "O adversário usa tarefas agendadas para persistir",
            queries=[{"name": "tarefas", "query": "EventID 4698"}],
            exit_criteria=["nenhum evento em 7 dias"])
        self.assertEqual(result["type"], "hunt_playbook")
        self.assertEqual(len(result["queries"]), 1)
        self.assertEqual(len(result["exit_criteria"]), 1)

    def test_create_hunt_playbook_empty_hypothesis(self):
        with self.assertRaises(ValidationError):
            pb.create_hunt_playbook("   ")

    def test_create_ir_playbook_template(self):
        result = pb.create_ir_playbook_template("ransomware")
        self.assertEqual(result["incident_type"], "ransomware")
        self.assertIn("identificacao", result["phases"])
        self.assertTrue(result["steps"])
        unknown = pb.create_ir_playbook_template("coisa_nova")
        self.assertEqual(unknown["incident_type"], "generico")

    def test_simulate_tabletop_scenario(self):
        incident = {"type": "malware", "description": "Ransomware no file server",
                    "events": [{"description": "alerta do EDR"},
                               {"description": "host isolado"}]}
        result = pb.simulate_tabletop_scenario(incident)
        self.assertEqual(result["incident_type"], "malware")
        self.assertEqual(len(result["injections"]), 2)
        self.assertTrue(result["discussion_questions"])

    def test_simulate_tabletop_scenario_invalid(self):
        with self.assertRaises(ValidationError):
            pb.simulate_tabletop_scenario("não é dict")

    def test_run_tabletop_exercise(self):
        scenario = pb.simulate_tabletop_scenario(
            {"type": "phishing", "description": "x"})
        result = pb.run_tabletop_exercise(
            scenario,
            [{"decision": "identificacao do remetente", "by": "ana",
              "minutes": 10},
             {"decision": "contencao: bloqueio do domínio", "by": "bruno",
              "minutes": 15}],
            participants=["ana", "bruno"])
        self.assertEqual(result["decision_count"], 2)
        self.assertEqual(result["total_minutes"], 25)
        self.assertEqual(result["participant_count"], 2)

    def test_run_tabletop_exercise_negative_minutes(self):
        scenario = pb.simulate_tabletop_scenario({"type": "malware"})
        with self.assertRaises(ValidationError):
            pb.run_tabletop_exercise(
                scenario, [{"decision": "x", "minutes": -1}])

    def test_score_tabletop_readiness(self):
        exercise = {"scenario_name": "t1", "phases_expected": ["a", "b"],
                    "phases_covered": ["a", "b"], "decision_count": 6,
                    "participant_count": 4}
        result = pb.score_tabletop_readiness([exercise])
        self.assertEqual(result["score"], 100.0)
        self.assertEqual(result["level"], "excelente")
        empty = pb.score_tabletop_readiness([])
        self.assertEqual(empty["score"], 0.0)

    def test_record_tabletop_findings(self):
        exercise = {"scenario_name": "t1"}
        result = pb.record_tabletop_findings(exercise, [
            {"finding": "falta de dono da contenção", "severity": "alta",
             "area": "processo"},
            {"finding": "alerta demorou", "severity": "baixa"}])
        self.assertEqual(result["finding_count"], 2)
        self.assertEqual(result["by_severity"]["alta"], 1)
        with self.assertRaises(ValidationError):
            pb.record_tabletop_findings(
                exercise, [{"finding": "x", "severity": "enorme"}])

    def test_schedule_ir_drill(self):
        result = pb.schedule_ir_drill("Ransomware no file server",
                                      "2026-12-15T14:00:00Z",
                                      participants=["ana", "bruno"])
        self.assertEqual(result["status"], "agendado")
        self.assertEqual(result["date"], "2026-12-15T14:00:00Z")
        with self.assertRaises(ValidationError):
            pb.schedule_ir_drill("x", "data inválida")

    def test_track_playbook_adoption(self):
        playbooks = [{"id": "pb1", "name": "Malware"},
                     {"id": "pb2", "name": "Phishing"}]
        incidents = [{"playbook": "pb1"}, {"playbook": "pb1"},
                     {"playbook": "pb2"}, {}]
        result = pb.track_playbook_adoption(playbooks, incidents)
        self.assertEqual(result["used_playbook_count"], 2)
        self.assertEqual(result["playbooks"][0]["used_in_incidents"], 2)
        self.assertEqual(result["overall_adoption_rate"], 1.0)

    def test_suggest_playbook_improvement(self):
        playbook = {"name": "Malware"}
        deviations = [
            {"step": "isolar host", "deviation": "demorou 2h",
             "reason": "sem acesso ao EDR"},
            {"step": "isolar host", "deviation": "feito por outro time",
             "reason": "sem acesso ao EDR"},
            {"step": "coletar logs", "deviation": "logs apagados",
             "reason": "retenção curta"}]
        result = pb.suggest_playbook_improvement(playbook, deviations)
        self.assertEqual(result["deviation_count"], 3)
        self.assertEqual(result["suggestions"][0]["step"], "isolar host")
        self.assertEqual(result["top_reasons"][0]["reason"], "sem acesso ao EDR")

    def test_draft_lessons_learned(self):
        incident = {"id": "INC-1", "type": "malware",
                    "worked": ["isolamento rápido"],
                    "failed": ["backup desatualizado"],
                    "changes": ["testar restore mensal"]}
        result = pb.draft_lessons_learned(incident)
        self.assertEqual(result["status"], "rascunho")
        self.assertIn("isolamento rápido", result["what_worked"])
        self.assertIn("backup desatualizado", result["what_failed"])
        result2 = pb.draft_lessons_learned(
            {"id": "INC-2"},
            findings=[{"finding": "MFA ausente", "severity": "critica"}])
        self.assertIn("MFA ausente", result2["what_failed"])

    def test_categorize_root_causes(self):
        result = pb.categorize_root_causes([
            {"id": "1", "root_cause": "usuário clicou em phishing"},
            {"id": "2", "root_cause": "vulnerabilidade sem patch"},
            {"id": "3", "root_cause": "falta de MFA"},
            {"id": "4"}])
        self.assertEqual(result["counts"]["falha_humana"], 1)
        self.assertEqual(result["counts"]["falha_tecnica"], 1)
        self.assertEqual(result["counts"]["falha_controle"], 1)
        self.assertEqual(result["counts"]["nao_informada"], 1)
        self.assertEqual(result["incident_count"], 4)

    def test_track_action_items(self):
        items = [
            {"title": "Ativar MFA", "owner": "ana", "due": "2099-01-01T00:00:00Z",
             "status": "aberto"},
            {"title": "Testar restore", "owner": "bruno",
             "due": "2020-01-01T00:00:00Z", "status": "aberto"},
            {"title": "Revisar playbook", "owner": "ana",
             "due": "2099-01-01T00:00:00Z", "status": "concluido"}]
        result = pb.track_action_items(items)
        self.assertEqual(result["item_count"], 3)
        self.assertEqual(result["overdue_count"], 1)
        self.assertAlmostEqual(result["completion_rate"], 1 / 3, places=2)
        with self.assertRaises(ValidationError):
            pb.track_action_items([{"title": "x", "status": "estranho"}])

    def test_verify_action_item_closure(self):
        items = [
            {"title": "MFA", "status": "concluido", "evidence": "print do console"},
            {"title": "Restore", "status": "concluido"},
            {"title": "Treino", "status": "aberto"}]
        result = pb.verify_action_item_closure(items)
        self.assertEqual(result["verified_count"], 1)
        self.assertEqual(result["invalid_count"], 1)
        self.assertEqual(result["open_count"], 1)

    def test_publish_postmortem_summary(self):
        incident = {"id": "INC-1", "type": "malware", "severity": "alta",
                    "password": "segredo123", "token": "abc",
                    "root_cause": "phishing", "reporter": "ana"}
        result = pb.publish_postmortem_summary(
            incident, lessons=["Ativar MFA em tudo"])
        self.assertEqual(result["status"], "publicado")
        self.assertNotIn("password", result["postmortem"])
        self.assertNotIn("token", result["postmortem"])
        self.assertEqual(result["postmortem"]["root_cause"], "phishing")
        self.assertTrue(result["sensitive_fields_removed"])

    def test_compare_incidents_for_patterns(self):
        result = pb.compare_incidents_for_patterns(INCIDENTS)
        recurring = result["recurring_patterns"]
        self.assertEqual(recurring["type"][0]["value"], "malware")
        self.assertEqual(recurring["type"][0]["count"], 2)
        self.assertEqual(recurring["root_cause"][0]["value"], "phishing")
        self.assertEqual(recurring["root_cause"][0]["count"], 2)
        with self.assertRaises(ValidationError):
            pb.compare_incidents_for_patterns([42])

    def test_build_incident_pattern_library(self):
        result = pb.build_incident_pattern_library(INCIDENTS)
        self.assertEqual(result["pattern_count"], 3)
        # INC-1 (malware/phishing), INC-2 (phishing/phishing) e
        # INC-3 (malware/desconhecida) formam 3 padrões distintos.
        self.assertTrue(all(p["occurrence_count"] == 1
                            for p in result["patterns"]))
        self.assertEqual(len([p for p in result["patterns"] if p["emerging"]]), 3)
        result2 = pb.build_incident_pattern_library(
            [INCIDENTS[0], dict(INCIDENTS[0], id="INC-1b")])
        self.assertEqual(result2["pattern_count"], 1)
        self.assertEqual(result2["patterns"][0]["occurrence_count"], 2)
        self.assertFalse(result2["patterns"][0]["emerging"])

    def test_suggest_preventive_controls(self):
        result = pb.suggest_preventive_controls(
            ["usuário clicou em phishing", "falta de MFA",
             {"category": "falha_tecnica"}])
        self.assertEqual(result["root_cause_count"], 3)
        categories = {s["root_cause_category"] for s in result["suggestions"]}
        self.assertIn("falha_humana", categories)
        self.assertIn("falha_controle", categories)
        self.assertIn("falha_tecnica", categories)

    def test_map_lessons_to_controls(self):
        lessons = ["Ativar autenticação multifator em todos os acessos",
                   "Revisar o backup do file server"]
        controls = [{"name": "MFA obrigatório",
                     "keywords": ["multifator", "mfa"]},
                    {"name": "Backup testado", "keywords": ["backup"]}]
        result = pb.map_lessons_to_controls(lessons, controls)
        self.assertEqual(result["mapped_count"], 2)
        self.assertEqual(result["orphan_count"], 0)
        result2 = pb.map_lessons_to_controls(["lição sem relação"], controls)
        self.assertEqual(result2["orphan_count"], 1)

    def test_review_playbook_quarterly(self):
        playbooks = [
            {"name": "Malware", "version": 2, "owner": "ana",
             "last_reviewed": "2026-08-01T00:00:00Z"},
            {"name": "Phishing"},
        ]
        result = pb.review_playbook_quarterly(playbooks, quarter=1, year=2027)
        self.assertEqual(result["quarter"], 1)
        self.assertEqual(result["year"], 2027)
        self.assertEqual(result["needs_attention_count"], 2)
        self.assertTrue(result["checklist"])
        with self.assertRaises(ValidationError):
            pb.review_playbook_quarterly(playbooks, quarter=5)

    def test_archive_old_playbooks(self):
        playbooks = [
            {"name": "Antigo", "version": 1, "updated": "2020-01-01T00:00:00Z"},
            {"name": "Novo", "version": 3, "updated": "2026-11-01T00:00:00Z"},
            {"name": "Sem data", "version": 1},
        ]
        result = pb.archive_old_playbooks(playbooks, "2026-01-01T00:00:00Z")
        self.assertEqual(result["archived_count"], 2)
        self.assertEqual(result["active_count"], 1)
        self.assertEqual(result["active"][0]["name"], "Novo")
        with self.assertRaises(ValidationError):
            pb.archive_old_playbooks(playbooks, "data inválida")


# ---------------------------------------------------------------------------
# incident_ops


class IncidentOpsTest(unittest.TestCase):

    def test_record_containment_decision(self):
        result = ops.record_containment_decision(
            "INC-1", "isolar ws01", "host com beacon ativo", "ana",
            action="isolate_host")
        self.assertEqual(result["status"], "registrada")
        self.assertEqual(result["action_description"],
                         "Isolar o host da rede (ação do operador)")
        self.assertIsNotNone(result["recorded_at"])

    def test_record_containment_decision_invalid_action(self):
        with self.assertRaises(ValidationError):
            ops.record_containment_decision(
                "INC-1", "x", "y", "ana", action="formatar_tudo")

    def test_plan_containment_steps(self):
        result = ops.plan_containment_steps(
            {"id": "INC-1", "type": "ransomware"}, ["ws01", "fs01"])
        self.assertEqual(len(result["steps"]), 7)
        self.assertIn("desconectar compartilhamentos", result["steps"][1])
        self.assertEqual(result["affected_assets"], ["ws01", "fs01"])

    def test_verify_host_isolation_status(self):
        result = ops.verify_host_isolation_status(
            ["ws01", "ws02", "ws03"],
            [{"host": "ws01", "isolated": True,
              "verified_at": "2026-11-01T11:00:00Z"},
             {"host": "ws02", "isolated": False}])
        self.assertEqual(result["isolated_count"], 1)
        self.assertEqual(result["not_isolated"], ["ws02", "ws03"])

    def test_revoke_compromised_credentials(self):
        result = ops.revoke_compromised_credentials([
            {"id": "cred1", "type": "password", "owner": "ana", "revoked": True},
            {"id": "cred2", "type": "api_key", "owner": "svc", "revoked": False}])
        self.assertEqual(result["revoked_count"], 1)
        self.assertEqual(result["pending"], ["cred2"])
        self.assertFalse(result["all_revoked"])
        with self.assertRaises(ValidationError):
            ops.revoke_compromised_credentials(
                [{"id": "x", "type": "coisa"}])

    def test_list_affected_assets(self):
        result = ops.list_affected_assets({"id": "INC-1"}, [
            {"name": "ws01", "status": "afetado", "criticality": "alta"},
            {"name": "ws02", "status": "possivelmente_afetado"},
            {"name": "ws03", "status": "nao_afetado"}])
        self.assertEqual(result["affected_count"], 1)
        self.assertEqual(result["possibly_affected_count"], 1)
        self.assertEqual(result["by_criticality"]["alta"], 1)

    def test_scope_incident_blast_radius(self):
        result = ops.scope_incident_blast_radius({"id": "INC-1"}, [
            {"name": "ws01", "kind": "host", "criticality": "critica"},
            {"name": "ana", "kind": "user"},
            {"name": "fs01", "kind": "service"}])
        self.assertEqual(result["blast_radius"], "moderado")
        self.assertEqual(result["entity_count"], 3)
        self.assertEqual(result["by_kind"]["host"], 1)
        wide = ops.scope_incident_blast_radius(
            {"id": "INC-2"},
            [{"name": f"h{i}", "kind": "host"} for i in range(25)])
        self.assertEqual(wide["blast_radius"], "amplo")

    def test_identify_patient_zero(self):
        result = ops.identify_patient_zero(EVENTS)
        self.assertEqual(result["patient_zero"]["host"], "ws01")
        self.assertEqual(result["patient_zero"]["user"], "ana")
        self.assertEqual(result["patient_zero"]["first_event_time"],
                         "2026-11-01T08:00:00Z")
        self.assertEqual(result["confidence"], "baixa")

    def test_identify_patient_zero_empty(self):
        with self.assertRaises(ValidationError):
            ops.identify_patient_zero([])
        with self.assertRaises(ValidationError):
            ops.identify_patient_zero([{"kind": "sem tempo"}])

    def test_plan_eradication_steps(self):
        result = ops.plan_eradication_steps(
            {"id": "INC-1"}, artifacts=["malware.exe", "task1"])
        self.assertEqual(len(result["steps"]), 6)
        self.assertEqual(result["artifacts"], ["malware.exe", "task1"])
        with self.assertRaises(ValidationError):
            ops.plan_eradication_steps("não é dict")

    def test_verify_malware_removal(self):
        result = ops.verify_malware_removal(
            ["ws01", "ws02"],
            [{"host": "ws01", "artifact": "malware.exe", "removed": True,
              "verified_at": "2026-11-01T12:00:00Z"}],
            artifact="malware.exe")
        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(result["pending"], ["ws02"])
        self.assertFalse(result["all_removed"])

    def test_plan_password_reset_scope(self):
        result = ops.plan_password_reset_scope(
            [{"name": "ti", "users": ["ana", "admin01"]},
             {"name": "rh", "users": ["bruno"]}],
            affected_users=["carla"])
        self.assertEqual(result["total_users"], 4)
        self.assertEqual(result["privileged_users"], ["admin01"])
        self.assertEqual(result["scope_by_group"]["ti"], ["ana", "admin01"])

    def test_plan_credential_rotation(self):
        result = ops.plan_credential_rotation([
            {"id": "c1", "type": "api_key", "criticality": "baixa",
             "last_rotated": "2026-01-01T00:00:00Z"},
            {"id": "c2", "type": "password", "criticality": "critica",
             "last_rotated": "2026-11-01T00:00:00Z"},
            {"id": "c3", "type": "token", "criticality": "alta"}])
        order = [c["id"] for c in result["rotation_plan"]]
        self.assertEqual(order, ["c2", "c3", "c1"])
        self.assertEqual(result["rotation_plan"][0]["deadline"], "imediato")

    def test_verify_service_restoration(self):
        result = ops.verify_service_restoration(
            [{"name": "web", "expected_state": "operacional"},
             {"name": "db", "expected_state": "operacional"}],
            [{"service": "web", "state": "operacional",
              "verified_at": "2026-11-01T13:00:00Z"},
             {"service": "db", "state": "degradado"}])
        self.assertEqual(result["restored_count"], 1)
        self.assertEqual(result["not_restored"], ["db"])
        self.assertFalse(result["all_restored"])

    def test_prioritize_recovery_by_criticality(self):
        result = ops.prioritize_recovery_by_criticality([
            {"name": "web", "criticality": "alta", "depends_on": ["db"]},
            {"name": "db", "criticality": "critica"},
            {"name": "relatorios", "criticality": "baixa"}])
        order = [s["service"] for s in result["recovery_order"]]
        self.assertEqual(order, ["db", "web", "relatorios"])

    def test_track_recovery_checklist(self):
        result = ops.track_recovery_checklist([
            {"item": "restaurar db", "owner": "ana", "done": True},
            {"item": "validar web", "owner": "bruno", "done": False}])
        self.assertEqual(result["done_count"], 1)
        self.assertEqual(result["pending"], ["validar web"])
        self.assertEqual(result["completion_rate"], 0.5)
        self.assertFalse(result["complete"])

    def test_validate_backup_before_restore(self):
        ok = ops.validate_backup_before_restore({
            "id": "bkp1", "date": "2026-11-01T00:00:00Z",
            "integrity_ok": True, "tested": True, "max_age_days": 365})
        self.assertTrue(ok["approved"])
        self.assertEqual(ok["issues"], [])
        bad = ops.validate_backup_before_restore({
            "id": "bkp2", "age_days": 90, "integrity_ok": False,
            "tested": False, "max_age_days": 30})
        self.assertFalse(bad["approved"])
        self.assertEqual(len(bad["issues"]), 3)
        with self.assertRaises(ValidationError):
            ops.validate_backup_before_restore({"integrity_ok": True})
        no_date = ops.validate_backup_before_restore(
            {"id": "bkp3", "integrity_ok": True, "tested": True})
        self.assertTrue(no_date["approved"])
        self.assertIsNone(no_date["age_days"])

    def test_record_eradication_evidence(self):
        result = ops.record_eradication_evidence(
            "ws01", ["scan limpo", {"type": "log", "detail": "sem beacon"}],
            artifact="malware.exe")
        self.assertEqual(result["evidence_count"], 2)
        self.assertEqual(result["host"], "ws01")
        with self.assertRaises(ValidationError):
            ops.record_eradication_evidence("ws01", [])

    def test_close_incident_with_signoff(self):
        result = ops.close_incident_with_signoff(
            {"id": "INC-1"}, "ana",
            criteria_met=["erradicação confirmada", "backup validado"])
        self.assertEqual(result["status"], "fechado")
        self.assertEqual(result["reviewer"], "ana")
        self.assertEqual(result["criteria_count"], 2)
        with self.assertRaises(ValidationError):
            ops.close_incident_with_signoff({"id": "INC-1"}, "ana",
                                            criteria_met=[])

    def test_reopen_closed_incident(self):
        result = ops.reopen_closed_incident(
            {"id": "INC-1"}, "novo beacon detectado",
            new_indicators=["10.0.0.99", "evil2.example"])
        self.assertEqual(result["status"], "reaberto")
        self.assertEqual(result["new_indicator_count"], 2)
        with self.assertRaises(ValidationError):
            ops.reopen_closed_incident({"id": "INC-1"}, "motivo")


# ---------------------------------------------------------------------------
# ir_metrics


class IrMetricsTest(unittest.TestCase):

    def test_compute_mttr_metrics(self):
        result = metrics.compute_mttr_metrics(INCIDENTS)
        self.assertEqual(result["metric"], "MTTR")
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["mean_seconds"], (18000 + 10800 + 3600) / 3)
        self.assertEqual(result["skipped"], 0)

    def test_compute_mttr_metrics_skips_incomplete(self):
        result = metrics.compute_mttr_metrics(
            [{"id": "x"}, {"id": "y", "started": "2026-11-01T08:00:00Z",
                           "resolved": "2026-11-01T09:00:00Z"}])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["skipped"], 1)
        with self.assertRaises(ValidationError):
            metrics.compute_mttr_metrics([42])

    def test_compute_mttd_metrics(self):
        result = metrics.compute_mttd_metrics(INCIDENTS)
        self.assertEqual(result["metric"], "MTTD")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["mean_seconds"], (7200 + 1800) / 2)

    def test_compute_mttc_metrics(self):
        result = metrics.compute_mttc_metrics(INCIDENTS)
        self.assertEqual(result["metric"], "MTTC")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["mean_seconds"], (3600 + 1800) / 2)

    def test_compute_detection_coverage_rate(self):
        result = metrics.compute_detection_coverage_rate([
            {"tactic": "execution", "detected": True},
            {"tactic": "execution", "detected": False},
            {"tactic": "persistence", "detected": True}],
            tactics=["execution", "persistence", "defense_evasion"])
        self.assertEqual(result["coverage_by_tactic"]["execution"]["coverage_rate"],
                         0.5)
        self.assertEqual(result["coverage_by_tactic"]["defense_evasion"]["total"], 0)
        self.assertAlmostEqual(result["overall_coverage_rate"], 2 / 3, places=2)

    def test_compute_hunt_hit_rate(self):
        result = metrics.compute_hunt_hit_rate([
            {"hypothesis": "a", "outcome": "confirmed"},
            {"hypothesis": "b", "outcome": "not_found"},
            {"hypothesis": "c", "outcome": "inconclusive"},
            {"hypothesis": "d", "hit": True}])
        self.assertEqual(result["hunt_count"], 4)
        self.assertEqual(result["confirmed_count"], 2)
        self.assertEqual(result["hit_rate"], 0.5)
        with self.assertRaises(ValidationError):
            metrics.compute_hunt_hit_rate([{"outcome": "estranho"}])

    def test_compute_false_positive_rate(self):
        result = metrics.compute_false_positive_rate([
            {"verdict": "true_positive"},
            {"verdict": "false_positive"},
            {"verdict": "false_positive"},
            {"verdict": "unknown"},
            {"false_positive": False}])
        self.assertEqual(result["false_positive_count"], 2)
        self.assertEqual(result["false_positive_rate"], 0.5)
        self.assertEqual(result["triaged_count"], 4)
        with self.assertRaises(ValidationError):
            metrics.compute_false_positive_rate([{"verdict": "estranho"}])

    def test_compute_alert_triage_time(self):
        result = metrics.compute_alert_triage_time([
            {"received": "2026-11-01T08:00:00Z",
             "triaged": "2026-11-01T08:30:00Z"},
            {"received": "2026-11-01T09:00:00Z",
             "triaged": "2026-11-01T09:15:00Z"},
            {"received": "2026-11-01T10:00:00Z"}])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["mean_seconds"], 1350)
        self.assertEqual(result["skipped"], 1)

    def test_build_ir_kpi_dashboard(self):
        alerts = [{"verdict": "true_positive",
                   "received": "2026-11-01T08:00:00Z",
                   "triaged": "2026-11-01T08:10:00Z"}]
        hunts = [{"outcome": "confirmed"}]
        result = metrics.build_ir_kpi_dashboard(INCIDENTS, alerts=alerts,
                                                hunts=hunts)
        self.assertEqual(result["incident_count"], 3)
        self.assertEqual(result["by_severity"]["alta"], 1)
        self.assertEqual(result["mttr"]["metric"], "MTTR")
        self.assertEqual(result["mttd"]["metric"], "MTTD")
        self.assertEqual(result["mttc"]["metric"], "MTTC")
        self.assertEqual(result["hunt_hit_rate"]["hit_rate"], 1.0)
        self.assertEqual(result["false_positive_rate"]["false_positive_rate"], 0.0)

    def test_export_metrics_snapshot(self):
        dashboard = metrics.build_ir_kpi_dashboard(INCIDENTS)
        result = metrics.export_metrics_snapshot(dashboard, period="2026-11")
        self.assertEqual(result["snapshot"]["period"], "2026-11")
        parsed = json.loads(result["snapshot_json"])
        self.assertEqual(parsed["metrics"]["incident_count"], 3)
        with self.assertRaises(ValidationError):
            metrics.export_metrics_snapshot("não é dict")

    def test_compare_metrics_periods(self):
        a = {"mttr": {"mean_hours": 5.0}, "hit_rate": 0.5}
        b = {"mttr": {"mean_hours": 4.0}, "hit_rate": 0.75}
        result = metrics.compare_metrics_periods(a, b)
        self.assertEqual(result["comparison"]["mttr.mean_hours"]["delta"], -1.0)
        self.assertEqual(result["comparison"]["mttr.mean_hours"]["delta_percent"],
                         -20.0)
        self.assertEqual(result["comparison"]["hit_rate"]["delta_percent"], 50.0)
        self.assertEqual(result["biggest_changes"][0]["metric"], "hit_rate")

    def test_compare_metrics_periods_snapshot(self):
        snap_a = metrics.export_metrics_snapshot(
            {"mttr": {"mean_hours": 2.0}}, period="2026-10")
        snap_b = metrics.export_metrics_snapshot(
            {"mttr": {"mean_hours": 3.0}}, period="2026-11")
        result = metrics.compare_metrics_periods(
            snap_a["snapshot"], snap_b["snapshot"])
        self.assertEqual(result["comparison"]["mttr.mean_hours"]["delta"], 1.0)

    def test_track_hunt_backlog_age(self):
        result = metrics.track_hunt_backlog_age([
            {"hypothesis": "h1", "created": "2026-11-01T00:00:00Z",
             "status": "pendente"},
            {"hypothesis": "h2", "created": "2026-11-20T00:00:00Z",
             "status": "em_andamento"},
            {"hypothesis": "h3", "created": "2026-11-01T00:00:00Z",
             "status": "concluida"}],
            reference="2026-12-01T00:00:00Z")
        self.assertEqual(result["pending_count"], 2)
        self.assertEqual(result["oldest_age_days"], 30.0)
        self.assertEqual(result["by_age_bucket"]["8-30 dias"], 2)
        with self.assertRaises(ValidationError):
            metrics.track_hunt_backlog_age(
                [{"hypothesis": "x", "status": "estranho"}])

    def test_summarize_hunt_campaign(self):
        result = metrics.summarize_hunt_campaign(
            {"name": "Campanha Novembro", "scope": ["ws01", "ws02"]},
            hunts=[{"outcome": "confirmed", "findings": ["beacon ativo"]},
                   {"outcome": "not_found"}])
        self.assertEqual(result["campaign"], "Campanha Novembro")
        self.assertEqual(result["hunt_count"], 2)
        self.assertEqual(result["hit_rate"], 0.5)
        self.assertEqual(result["findings"], ["beacon ativo"])
        with self.assertRaises(ValidationError):
            metrics.summarize_hunt_campaign("não é dict")


if __name__ == "__main__":
    unittest.main()
