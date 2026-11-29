"""Synthetic tests for the declared incident-response dossier (G-0954..G-0975).

No system is contacted, no command is run and no real backup/log is read:
every input here is a declaration made by the test itself.
"""

import unittest
from pathlib import Path

from garbage_intel import ir_dossier as ir
from garbage_intel.errors import ValidationError
from garbage_intel.ir_dossier import IRDossier


def dossier() -> IRDossier:
    return IRDossier(
        incident_id="INC-W3-20A",
        title="Exercício de resposta declarada",
        scope="Serviço web interno; sem ações automáticas",
    )


class AuthorizationAndDecisionTests(unittest.TestCase):
    def test_g0954_containment_action_records_authorizer(self):
        item = dossier()
        action = ir.add_action(
            item,
            id="A-1",
            action="Desconectar host do balanceador (executado fora do GARBAGE)",
            authorizer_role="administrator",
            executed_at="2026-11-29T11:00:00Z",
            executor_role="operator",
            evidence_refs=["note://autorizacao"],
        )
        self.assertEqual(action.authorizer_role, "administrator")
        self.assertEqual(item.authorized_actions[0], action)
        with self.assertRaises(ValidationError):
            ir.add_action(
                item,
                id="A-2",
                action="Isolar conta",
                authorizer_role="analyst_that_is_not_a_role",
                executed_at="2026-11-29T11:00:00Z",
            )

    def test_g0955_preservation_gate_explains_the_decision(self):
        gate = ir.preservation_gate(
            "srv-web-01",
            "desligar para manutenção",
            evidence_present=False,
            volatile_at_risk=True,
            authorization_ref="note://autorizacao",
        )
        self.assertEqual(gate["recommendation"], "preserve_before_action")
        self.assertTrue(gate["reasons"])
        self.assertEqual(
            ir.preservation_gate(
                "srv-web-01",
                "desligar",
                evidence_present=True,
                volatile_at_risk=True,
                authorization_ref="note://autorizacao",
                preserved_ref="ev://memoria-01",
            )["recommendation"],
            "record_only",
        )
        self.assertEqual(
            ir.preservation_gate(
                "srv-web-01",
                "desligar",
                evidence_present=True,
                volatile_at_risk=False,
                authorization_ref="",
            )["recommendation"],
            "no_action_declared",
        )

    def test_g0963_decisions_keep_alternatives(self):
        item = dossier()
        decision = ir.add_decision(
            item,
            id="D-1",
            decision="Manter serviço online e coletar memória",
            alternatives=["Desligar imediatamente", "Isolar apenas a conta"],
            rationale="Evidência volátil ainda não preservada",
            at="2026-11-29T11:10:00Z",
            authorizer_role="incident_commander",
        )
        self.assertEqual(decision.kind, "containment")
        self.assertEqual(len(decision.alternatives), 2)
        with self.assertRaises(ValidationError):
            ir.add_decision(
                item,
                id="D-2",
                decision="Desligar",
                alternatives=[],
                rationale="Sem alternativas",
                at="2026-11-29T11:10:00Z",
                authorizer_role="incident_commander",
            )

    def test_g0964_declined_recommendation_requires_justification(self):
        item = dossier()
        record = ir.decline_recommendation(
            item,
            id="R-1",
            recommendation="Revogar todas as sessões",
            justification="Ação fora do escopo autorizado pelo administrador",
            decided_by_role="administrator",
            at="2026-11-29T11:15:00Z",
            source="playbook-interno",
        )
        self.assertEqual(record.outcome, "not_executed")
        self.assertEqual(item.declined_recommendations, [record])
        with self.assertRaises(ValidationError):
            ir.decline_recommendation(
                item,
                id="R-2",
                recommendation="Bloquear IP",
                justification="   ",
                decided_by_role="administrator",
                at="2026-11-29T11:15:00Z",
            )


class CollectionTests(unittest.TestCase):
    def test_g0956_and_g0957_checklists_are_separate_with_tool_and_time(self):
        item = dossier()
        checklists = ir.build_collection_checklist(item)
        self.assertEqual(set(checklists), {"volatile", "non_volatile"})
        self.assertIn("memory", {step.id for step in checklists["volatile"]})
        self.assertIn("disk_image", {step.id for step in checklists["non_volatile"]})
        step = ir.update_checklist_item(
            item,
            "volatile",
            "memory",
            done=True,
            tool="ferramenta-local-declarada",
            at="2026-11-29T11:20:00Z",
            note="imagem registrada",
            ref="ev://memoria-01",
        )
        self.assertEqual(step.tool, "ferramenta-local-declarada")
        self.assertTrue(step.at.endswith("Z"))
        self.assertEqual(step.ref, "ev://memoria-01")
        self.assertFalse(
            any(step.id == "memory" for step in item.collection_checklist["non_volatile"])
        )
        ir.build_collection_checklist(item)
        self.assertEqual(
            [step.note for step in item.collection_checklist["volatile"] if step.id == "memory"],
            ["imagem registrada"],
        )
        with self.assertRaises(ValidationError):
            ir.update_checklist_item(item, "remote", "memory", done=True)

    def test_g0958_acquisition_order_explains_collection_effects(self):
        item = dossier()
        ir.add_evidence_source(item, id="mem", name="Memória", kind="volatile")
        ir.add_evidence_source(item, id="disk", name="Disco", kind="non_volatile")
        steps = ir.plan_acquisition_order(
            item,
            ["mem", "disk"],
            expected_changes={"mem": "coleta altera estado volátil", "disk": "somente leitura"},
        )
        self.assertEqual([step.position for step in steps], [1, 2])
        summary = ir.acquisition_summary(item)
        self.assertIn("1. mem:", summary)
        self.assertIn("coleta altera estado volátil", summary)
        with self.assertRaises(ValidationError):
            ir.plan_acquisition_order(item, ["mem", "inexistente"])

    def test_g0967_uncollected_sources_respect_authorized_scope(self):
        item = dossier()
        ir.add_evidence_source(
            item, id="mem", name="Memória", kind="volatile", authorized=True
        )
        ir.add_evidence_source(
            item, id="fora", name="Fora de escopo", kind="volatile", authorized=False
        )
        ir.mark_collected(
            item, "mem", at="2026-11-29T11:30:00Z", collection_ref="ev://memoria-01"
        )
        self.assertEqual(ir.uncollected_sources(item), [])
        ir.mark_collected(
            item, "fora", at="2026-11-29T11:31:00Z", collection_ref="ev://fora"
        )
        self.assertEqual([item.id for item in ir.uncollected_sources(item)], [])
        ir.add_evidence_source(
            item, id="logs", name="Logs", kind="non_volatile", authorized=True
        )
        self.assertEqual([item.id for item in ir.uncollected_sources(item)], ["logs"])

    def test_g0968_failed_attempts_keep_reason(self):
        item = dossier()
        ir.add_evidence_source(item, id="mem", name="Memória", kind="volatile")
        attempt = ir.record_failed_attempt(
            item,
            source_id="mem",
            at="2026-11-29T11:35:00Z",
            reason="host sem agente de coleta instalado",
            tool="ferramenta-local",
        )
        self.assertEqual(item.failed_attempts, [attempt])
        self.assertIn("sem agente", attempt.reason)
        with self.assertRaises(ValidationError):
            ir.record_failed_attempt(
                item, source_id="mem", at="2026-11-29T11:35:00Z", reason="  "
            )

    def test_g0965_and_g0966_log_preservation_and_retention_window(self):
        item = dossier()
        ir.add_log_source(item, id="auth", name="auth.log", expires_at="2026-12-01")
        ir.add_log_source(item, id="proxy", name="proxy.log", expires_at="2026-12-10")
        window = ir.set_retention_window(
            item,
            start="2026-11-29",
            end="2026-12-03",
            reason="resposta declarada",
            declared_at="2026-11-29T09:00:00Z",
        )
        self.assertEqual((window.start, window.end), ("2026-11-29", "2026-12-03"))
        self.assertTrue(ir.within_retention(window, "2026-12-01"))
        self.assertFalse(ir.within_retention(window, "2026-12-10"))
        checklist = ir.log_preservation_checklist(item, as_of="2026-11-29")
        by_id = {entry["id"]: entry for entry in checklist}
        self.assertTrue(by_id["auth"]["due_within_window"])
        self.assertFalse(by_id["auth"]["expired_by_as_of"])
        self.assertFalse(by_id["proxy"]["due_within_window"])
        ir.mark_log_preserved(item, "auth", preserved_ref="ev://auth-01")
        self.assertTrue(
            ir.log_preservation_checklist(item, as_of="2026-11-29")[0]["preserved"]
        )
        extended = ir.set_retention_window(
            item,
            start="2026-11-29",
            end="2026-12-07",
            reason="extensão aprovada",
            declared_at="2026-11-30T09:00:00Z",
        )
        self.assertEqual(len(extended.history), 1)
        self.assertEqual(extended.history[0]["end"], "2026-12-03")
        with self.assertRaises(ValidationError):
            ir.set_retention_window(
                item,
                start="2026-12-05",
                end="2026-12-01",
                reason="invalida",
                declared_at="2026-11-30T09:00:00Z",
            )


class ImpactStatusAndIsolationTests(unittest.TestCase):
    def test_g0959_g0960_and_g0961_service_and_dependency_inventory(self):
        item = dossier()
        dependency = ir.add_dependency(
            item,
            id="DEP-1",
            name="serviço de autenticação interno",
            kind="service",
            declared_by_role="administrator",
            required_by=["portal"],
        )
        self.assertEqual(dependency.required_by, ["portal"])
        ir.add_service_impact(
            item,
            service="portal",
            observed_effect="latência elevada",
            scope="usuários internos",
            declared_by_role="system_owner",
            critical=True,
            systems=["srv-web-01"],
            databases=["db-portal"],
            providers=["provedor-interno"],
            evidence_refs=["note://impacto"],
        )
        ir.add_service_impact(
            item,
            service="intranet",
            observed_effect="sem alteração observada",
            scope="interno",
            declared_by_role="system_owner",
        )
        self.assertEqual([entry.service for entry in ir.critical_services(item)], ["portal"])
        self.assertEqual(
            ir.service_dependency_map(item),
            {
                "portal": {
                    "systems": ["srv-web-01"],
                    "databases": ["db-portal"],
                    "providers": ["provedor-interno"],
                }
            },
        )
        with self.assertRaises(ValidationError):
            ir.add_dependency(
                item,
                id="DEP-2",
                name="x",
                kind="desconhecido",
                declared_by_role="administrator",
            )

    def test_g0962_status_board_is_append_only(self):
        item = dossier()
        self.assertEqual(ir.current_status(item), "declared")
        ir.change_status(
            item,
            to_status="investigating",
            reason="sinais iniciais declarados",
            actor_role="analyst",
            at="2026-11-29T10:00:00Z",
        )
        ir.change_status(
            item,
            to_status="contained",
            reason="isolamento declarado pelo administrador",
            actor_role="incident_commander",
            at="2026-11-29T12:00:00Z",
        )
        board = ir.status_board(item)
        self.assertEqual([entry["sequence"] for entry in board], [1, 2])
        self.assertEqual(board[0]["from_status"], "declared")
        self.assertEqual(board[1]["from_status"], "investigating")
        self.assertEqual(ir.current_status(item), "contained")
        board[0]["reason"] = "alterado"
        self.assertNotEqual(item.status_changes[0].reason, "alterado")
        with self.assertRaises(ValidationError):
            ir.change_status(
                item,
                to_status="inexistente",
                reason="x",
                actor_role="analyst",
                at="2026-11-29T12:00:00Z",
            )

    def test_g0973_impact_assessment_has_three_ratings(self):
        item = dossier()
        assessment = ir.add_impact_assessment(
            item,
            id="IA-1",
            service="portal",
            availability="high",
            integrity="low",
            confidentiality="unknown",
            justification="Declaração do administrador sobre indisponibilidade",
            evidence_refs=["note://impacto"],
        )
        self.assertEqual(
            (assessment.availability, assessment.integrity, assessment.confidentiality),
            ("high", "low", "unknown"),
        )
        with self.assertRaises(ValidationError):
            ir.add_impact_assessment(
                item,
                id="IA-2",
                service="portal",
                availability="critical",
                integrity="low",
                confidentiality="low",
                justification="x",
            )

    def test_g0974_isolation_records_administrator_decision(self):
        item = dossier()
        isolation = ir.isolate_service(
            item,
            id="ISO-1",
            service="portal",
            at="2026-11-29T11:45:00Z",
            reason="contenção declarada",
            reversal_criteria="validação de integridade pelo administrador",
        )
        self.assertEqual(isolation.decided_by_role, "administrator")
        self.assertEqual([entry.id for entry in ir.active_isolations(item)], ["ISO-1"])
        ir.restore_isolation(
            item, "ISO-1", at="2026-11-29T15:00:00Z"
        )
        self.assertEqual(ir.active_isolations(item), [])
        with self.assertRaises(ValidationError):
            ir.Isolation(
                id="ISO-2",
                service="portal",
                decided_by_role="analyst",
                at="2026-11-29T11:45:00Z",
                reason="x",
                reversal_criteria="y",
            )


class TaskAndReportTests(unittest.TestCase):
    def test_g0969_and_g0970_tasks_have_dependencies_and_roles(self):
        item = dossier()
        ir.add_task(item, id="t3", title="Validar recuperação", role="analyst", depends_on=["t2"])
        ir.add_task(
            item,
            id="t2",
            title="Coletar evidência volátil",
            role="operator",
            depends_on=["t1"],
            blocked_by=["block"],
        )
        ir.add_task(item, id="t1", title="Confirmar autorização", role="incident_commander")
        ir.add_task(item, id="block", title="Aguardar janela", role="system_owner")
        self.assertEqual(ir.task_order(item)[:2], ["t1", "block"])
        self.assertEqual(
            [entry.id for entry in ir.ready_tasks(item)], ["t1", "block"]
        )
        ir.mark_task_done(item, "t1", True)
        ir.mark_task_done(item, "block", True)
        self.assertEqual([entry.id for entry in ir.ready_tasks(item)], ["t2"])
        ir.assign_role(item, "t2", "evidence_custodian")
        self.assertEqual(item.tasks[1].role, "evidence_custodian")
        with self.assertRaises(ValidationError):
            ir.assign_role(item, "t2", "pessoa-especifica")
        ir.add_task(item, id="cycle1", title="A", role="operator", depends_on=["cycle2"])
        ir.add_task(item, id="cycle2", title="B", role="operator", depends_on=["cycle1"])
        with self.assertRaises(ValidationError):
            ir.task_order(item)

    def test_g0971_situation_update_uses_facts_and_completed_tasks(self):
        item = dossier()
        ir.change_status(
            item,
            to_status="investigating",
            reason="sinal inicial",
            actor_role="analyst",
            at="2026-11-29T10:00:00Z",
        )
        ir.add_statement(
            item,
            id="F-1",
            kind="fact",
            text="Host srv-web-01 enviou conexões externas às 09h50",
            at="2026-11-29T10:05:00Z",
        )
        ir.add_statement(
            item,
            id="H-1",
            kind="hypothesis",
            text="Possível exfiltração",
            at="2026-11-29T10:06:00Z",
        )
        ir.add_task(item, id="t1", title="Confirmar autorização", role="analyst")
        ir.mark_task_done(item, "t1", True)
        update = ir.situation_update(item)
        self.assertIn("Status declarado: investigating", update)
        self.assertIn("Host srv-web-01", update)
        self.assertIn("t1: Confirmar autorização", update)
        self.assertNotIn("Possível exfiltração", update)

    def test_g0972_report_separates_facts_hypotheses_risks_and_decisions(self):
        item = dossier()
        for index, kind in enumerate(("fact", "hypothesis", "risk", "decision"), 1):
            ir.add_statement(
                item,
                id=f"S-{index}",
                kind=kind,
                text=f"texto {kind}",
                at="2026-11-29T10:00:00Z",
            )
        report = ir.render_report(item)
        self.assertEqual(
            [section for section in ("Fatos", "Hipóteses", "Riscos", "Decisões") if section in report],
            ["Fatos", "Hipóteses", "Riscos", "Decisões"],
        )
        self.assertLess(report.index("## Fatos"), report.index("## Hipóteses"))
        self.assertLess(report.index("## Hipóteses"), report.index("## Riscos"))
        self.assertLess(report.index("## Riscos"), report.index("## Decisões"))


class RestoreAndDossierTests(unittest.TestCase):
    def test_g0975_restore_event_requires_validation_evidence(self):
        item = dossier()
        event = ir.record_restore(
            item,
            id="REST-1",
            backup_ref="backup://srv-web-01-20261128",
            validation_ref="ev://validacao-sha256-01",
            at="2026-11-29T16:00:00Z",
            performed_by_role="administrator",
        )
        self.assertTrue(ir.verify_restore_event(event))
        self.assertEqual(item.restore_events, [event])
        self.assertEqual(event.validation_ref, "ev://validacao-sha256-01")
        with self.assertRaises(ValidationError):
            ir.record_restore(
                item,
                id="REST-2",
                backup_ref="backup://qualquer",
                validation_ref="",
                at="2026-11-29T16:00:00Z",
                performed_by_role="administrator",
            )
        self.assertFalse(ir.verify_restore_event(
            ir.RestoreEvent(
                id="REST-3",
                backup_ref="backup://qualquer",
                validation_ref="ev://x",
                at="2026-11-29T16:00:00Z",
                performed_by_role="administrator",
                outcome="unknown",
            )
        ))

    def test_dossier_json_round_trip_preserves_every_section(self):
        item = dossier()
        ir.add_action(
            item,
            id="A-1",
            action="ação declarada",
            authorizer_role="administrator",
            executed_at="2026-11-29T11:00:00Z",
        )
        ir.add_decision(
            item,
            id="D-1",
            decision="preservar antes de agir",
            alternatives=["desligar"],
            rationale="evidência volátil",
            at="2026-11-29T11:10:00Z",
            authorizer_role="incident_commander",
        )
        ir.add_evidence_source(item, id="mem", name="Memória", kind="volatile")
        ir.update_checklist_item(item, "volatile", "memory", done=True, tool="local")
        ir.add_log_source(item, id="auth", name="auth.log", expires_at="2026-12-01")
        ir.set_retention_window(
            item,
            start="2026-11-29",
            end="2026-12-03",
            reason="resposta",
            declared_at="2026-11-29T09:00:00Z",
        )
        ir.add_dependency(
            item,
            id="DEP-1",
            name="auth",
            kind="service",
            declared_by_role="administrator",
        )
        ir.add_service_impact(
            item,
            service="portal",
            observed_effect="lento",
            scope="interno",
            declared_by_role="system_owner",
            critical=True,
        )
        ir.change_status(
            item,
            to_status="investigating",
            reason="sinal",
            actor_role="analyst",
            at="2026-11-29T10:00:00Z",
        )
        ir.add_task(item, id="t1", title="Tarefa", role="operator")
        ir.add_statement(item, id="S-1", kind="fact", text="fato", at="2026-11-29T10:00:00Z")
        ir.add_impact_assessment(
            item,
            id="IA-1",
            service="portal",
            availability="high",
            integrity="low",
            confidentiality="low",
            justification="observado",
        )
        ir.isolate_service(
            item,
            id="ISO-1",
            service="portal",
            at="2026-11-29T11:45:00Z",
            reason="contenção",
            reversal_criteria="validação",
        )
        ir.record_restore(
            item,
            id="REST-1",
            backup_ref="backup://x",
            validation_ref="ev://y",
            at="2026-11-29T16:00:00Z",
            performed_by_role="administrator",
        )
        restored = IRDossier.from_json(item.to_json())
        self.assertEqual(restored.to_dict(), item.to_dict())
        self.assertEqual(restored.to_json(), item.to_json())
        self.assertEqual(ir.current_status(restored), "investigating")
        self.assertTrue(ir.verify_restore_event(restored.restore_events[0]))
        with self.assertRaises(ValidationError):
            IRDossier.from_json('{"format": "outro", "version": 1}')
        self.assertEqual(IRDossier.from_json(item.to_dict()).incident_id, "INC-W3-20A")

    def test_module_is_offline_and_stdlib_only(self):
        import ast

        source = Path(ir.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        forbidden = {"subprocess", "socket", "requests", "urllib", "http"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotEqual(node.func.attr, "now")
        self.assertFalse(imported & forbidden)
        self.assertEqual(
            imported,
            {
                "__future__",
                "copy",
                "json",
                "dataclasses",
                "datetime",
                "typing",
                "errors",
                "validation",
            },
        )


if __name__ == "__main__":
    unittest.main()
