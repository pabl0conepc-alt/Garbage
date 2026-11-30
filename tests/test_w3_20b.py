"""Synthetic tests for catalogue area 20, G-0976..G-1000 (W3-20B).

The module under test is a data-only workspace: these tests also assert that it
stays offline and never executes anything.
"""

import json
import re
import unittest
from pathlib import Path

from garbage_intel import incident_ops as opsmod
from garbage_intel.errors import ValidationError
from garbage_intel.incident_ops import (
    BACKUP_INTEGRITY_STEPS,
    FORBIDDEN_ACTION_KINDS,
    INFORMATIONAL_ACTION_KINDS,
    REQUIREMENT_SECTIONS,
    IncidentOperations,
    TabletopExercise,
    add_backup_record,
    add_communication,
    add_contact,
    add_hypothesis,
    add_injection_card,
    add_lesson,
    add_playbook_step,
    add_prevention_control,
    add_procedure_link,
    approve_playbook,
    assert_informational,
    assert_step_ready,
    attach_statement,
    build_backup_integrity_checklist,
    build_closure_report,
    build_injection_cards,
    build_informational_checklist,
    build_recovery_order,
    classify_playbook_action,
    close_incident,
    compare_playbook_execution,
    confirm_root_cause,
    create_playbook,
    create_tabletop,
    import_provider_status,
    mark_backup_verification,
    mark_precondition_met,
    new_playbook_version,
    pending_requirements,
    publish_playbook,
    record_exercise_timing,
    record_post_incident_review,
    record_retrospective,
    record_source_outage,
    reject_operational_action,
    requirements_for,
    set_closure_criteria,
    set_dependency_matrix,
    set_hypothesis_status,
    set_requirements,
    update_backup_check,
    validate_step_preconditions,
    verify_control,
)

HASH = "a" * 64


def workspace(**overrides):
    data = {"id": "INC-20B", "category": "phishing"}
    data.update(overrides)
    return IncidentOperations(**data)


def closed_workspace():
    item = workspace()
    set_closure_criteria(
        item, [{"id": "cr1", "description": "Evidência preservada", "met": True}]
    )
    record_post_incident_review(item, "rev-1", "Revisão realizada")
    close_incident(item, closed_at="2026-11-29T12:00:00Z")
    return item


class BackupTests(unittest.TestCase):
    def test_g0976_backup_integrity_checklist_before_restore(self):
        checklist = build_backup_integrity_checklist()
        self.assertEqual([step["id"] for step in checklist], [s[0] for s in BACKUP_INTEGRITY_STEPS])
        self.assertTrue(all(not step["done"] for step in checklist))
        item = workspace()
        record = add_backup_record(item, "bk-1", "cópia local", hash_value=HASH)
        self.assertEqual(record.checklist, checklist)
        update_backup_check(record, "validation", True, "hash conferido localmente")
        step = record.checklist[-1]
        self.assertTrue(step["done"])
        self.assertEqual(step["note"], "hash conferido localmente")
        with self.assertRaises(ValidationError):
            update_backup_check(record, "inexistente", True)
        with self.assertRaises(ValidationError):
            update_backup_check(record, "hash", "sim")

    def test_g0977_hash_and_verification_status_are_declared(self):
        item = workspace()
        record = add_backup_record(
            item,
            "bk-2",
            "cópia remota",
            hash_value="b" * 64,
            evidence_refs=["note://backup"],
        )
        self.assertEqual(record.status, "pending")
        with self.assertRaises(ValidationError):
            mark_backup_verification(item, "bk-2", "verified", at="t1")
        update_backup_check(record, "validation", True)
        self.assertEqual(mark_backup_verification(item, "bk-2", "verified", at="t1").status, "verified")
        self.assertEqual(record.verified_at, "t1")
        self.assertEqual(record.evidence_refs, ["note://backup"])
        self.assertEqual(mark_backup_verification(item, "bk-2", "mismatch").status, "mismatch")
        with self.assertRaises(ValidationError):
            mark_backup_verification(item, "bk-2", "unknown", note=object())
        with self.assertRaises(ValidationError):
            add_backup_record(item, "bk-3", "cópia", algorithm="sha256", hash_value="xyz")
        with self.assertRaises(ValidationError):
            add_backup_record(item, "bk-4", "cópia", algorithm="sha1", hash_value=HASH)


class CommunicationTests(unittest.TestCase):
    def test_g0978_technical_communication_log(self):
        item = workspace()
        entry = add_communication(
            item,
            "com-1",
            "2026-11-29T10:00:00Z",
            "email-draft",
            "equipe de plantão",
            "Comunicado técnico interno",
            "Texto técnico aprovado para registro local",
            evidence_refs=["note://com-1"],
        )
        self.assertEqual(item.communications, [entry])
        self.assertNotIn("recipients", entry.to_dict())
        self.assertNotIn("sent", entry.to_dict())
        self.assertEqual(entry.audience_role, "equipe de plantão")
        with self.assertRaises(ValidationError):
            add_communication(item, "com-2", "t1", "smtp-live", "role", "s", "b")

    def test_g0979_approved_statement_without_recipient_lookup(self):
        item = workspace()
        entry = attach_statement(
            item,
            "st-1",
            "Comunicado institucional",
            "Texto aprovado pela organização",
            "comunicação institucional",
            "2026-11-29T11:00:00Z",
        )
        self.assertEqual(entry.title, "Comunicado institucional")
        self.assertFalse(
            {"recipients", "destinatarios", "emails"} & set(entry.to_dict())
        )
        with self.assertRaises(ValidationError):
            attach_statement(
                item,
                "st-2",
                "Comunicado",
                "Texto",
                "role",
                "t1",
                payload={"recipients": ["alvo@example.org"]},
            )


class RecoveryTests(unittest.TestCase):
    def test_g0980_dependency_matrix_prioritises_recovery(self):
        item = workspace()
        matrix = set_dependency_matrix(
            item,
            [
                {"service": "web", "depends_on": ["db"], "criticality": 5},
                {"service": "db", "depends_on": ["storage"], "criticality": 4},
                {"service": "storage", "criticality": 3},
            ],
        )
        self.assertEqual(len(matrix), 3)
        order = build_recovery_order(matrix)
        self.assertEqual(order["order"], ["storage", "db", "web"])
        self.assertEqual(order["blocked"], [])
        self.assertFalse(order["cyclic"])
        self.assertEqual(item.recovery_order(), order)
        cyclic = build_recovery_order(
            [
                {"service": "a", "depends_on": ["b"]},
                {"service": "b", "depends_on": ["a"]},
            ]
        )
        self.assertEqual(cyclic["order"], [])
        self.assertEqual(cyclic["blocked"], ["a", "b"])
        self.assertTrue(cyclic["cyclic"])

    def test_g0980_undeclared_dependency_blocks_recovery(self):
        # A dependency with no declared service can never become ready; its
        # dependent must stay blocked instead of entering the recovery order.
        result = build_recovery_order(
            [
                {"service": "app", "depends_on": ["db", "MISSING"], "criticality": 5},
                {"service": "db", "criticality": 4},
            ]
        )
        self.assertEqual(result["order"], ["db"])
        self.assertEqual(result["blocked"], ["app"])
        self.assertTrue(result["cyclic"])

    def test_g0981_closure_criteria_recorded_at_start(self):
        item = workspace()
        criteria = set_closure_criteria(
            item,
            [
                {"id": "c1", "description": "Retrospectiva registrada"},
                {"id": "c2", "description": "Controles verificados"},
            ],
        )
        self.assertEqual([c.met for c in criteria], [False, False])
        with self.assertRaises(ValidationError):
            set_closure_criteria(
                workspace(),
                [
                    {"id": "c1", "description": "a"},
                    {"id": "c1", "description": "b"},
                ],
            )
        record_post_incident_review(item, "rev", "ok")
        for criterion in criteria:
            criterion.met = True
        close_incident(item, closed_at="t1")
        with self.assertRaises(ValidationError):
            set_closure_criteria(item, [])

    def test_g0982_post_incident_review_gates_closure(self):
        item = workspace()
        set_closure_criteria(item, [{"id": "c1", "description": "critério"}])
        with self.assertRaises(ValidationError):
            close_incident(item, closed_at="t1")
        record_post_incident_review(item, "rev", "Avaliação")
        with self.assertRaises(ValidationError):
            close_incident(item, closed_at="t1")
        item.closure_criteria[0].met = True
        result = close_incident(item, closed_at="2026-11-29T12:00:00Z")
        self.assertEqual(result["status"], "closed")
        self.assertEqual(item.status, "closed")
        self.assertEqual(item.closed_at, "2026-11-29T12:00:00Z")
        with self.assertRaises(ValidationError):
            close_incident(item, closed_at="t2")
        other = workspace()
        with self.assertRaises(ValidationError):
            close_incident(other, closed_at="t1", review={"summary": "sem id"})


class RetrospectiveTests(unittest.TestCase):
    def test_g0983_retrospective_sections(self):
        item = workspace()
        result = record_retrospective(
            item,
            technical_cause="Falha de configuração declarada",
            contributing_factors=["Falta de revisão"],
            telemetry_gaps=["Log de acesso ausente"],
            evidence_refs=["note://retro"],
        )
        self.assertEqual(result.contributing_factors, ["Falta de revisão"])
        self.assertEqual(result.telemetry_gaps, ["Log de acesso ausente"])
        self.assertEqual(item.retrospective, result)
        with self.assertRaises(ValidationError):
            record_retrospective(item, technical_cause="   ")

    def test_g0984_confirmed_cause_separated_from_hypotheses(self):
        item = workspace()
        record_retrospective(item, technical_cause="causa técnica")
        hypothesis = add_hypothesis(item, "h1", "Falha de disco", evidence_refs=["note://h1"])
        self.assertEqual(hypothesis.status, "unvalidated")
        with self.assertRaises(ValidationError):
            confirm_root_cause(item, "Falha de disco", "note://raiz")
        set_hypothesis_status(item, "h1", "validated")
        confirm_root_cause(item, "Falha de disco", "note://raiz")
        self.assertEqual(item.confirmed_root_cause, "Falha de disco")
        self.assertEqual(item.root_cause_evidence_ref, "note://raiz")
        with self.assertRaises(ValidationError):
            confirm_root_cause(item, "Outra causa", "")
        with self.assertRaises(ValidationError):
            confirm_root_cause(workspace(), "causa", "note://x")
        set_hypothesis_status(item, "h1", "discarded")
        self.assertEqual(item.hypotheses[0].status, "discarded")
        self.assertEqual(item.confirmed_root_cause, "Falha de disco")

    def test_g0984_root_cause_requires_matching_validated_hypothesis(self):
        # A retrospective plus an evidence ref is not enough: without a
        # matching hypothesis the "confirmed" cause would be an inference.
        item = workspace()
        record_retrospective(item, technical_cause="causa técnica")
        with self.assertRaises(ValidationError):
            confirm_root_cause(item, "Causa sem hipótese", "note://x")
        add_hypothesis(item, "h1", "Causa observada")
        with self.assertRaises(ValidationError):
            confirm_root_cause(item, "Causa observada", "note://x")
        set_hypothesis_status(item, "h1", "validated")
        confirm_root_cause(item, "Causa observada", "note://x")
        self.assertEqual(item.confirmed_root_cause, "Causa observada")
        self.assertEqual(item.root_cause_evidence_ref, "note://x")

    def test_g0985_lessons_linked_to_future_tasks(self):
        item = workspace()
        lesson = add_lesson(
            item, "l1", "Revisar checklist", future_task_id="TASK-7", owner_role="plantão"
        )
        self.assertEqual(lesson.future_task_id, "TASK-7")
        self.assertNotIn("person", lesson.to_dict())
        with self.assertRaises(ValidationError):
            add_lesson(item, "l1", "duplicata")
        with self.assertRaises(ValidationError):
            add_lesson(item, "l2", "   ")
        self.assertEqual(add_lesson(item, "l2", "Outra lição").future_task_id, "")

    def test_g0986_controls_have_verifiable_declarations(self):
        item = workspace()
        add_lesson(item, "l1", "Revisar checklist", future_task_id="TASK-7")
        with self.assertRaises(ValidationError):
            add_prevention_control(item, "ctl-0", "inexistente", "Controle", "Como verificar")
        control = add_prevention_control(
            item, "ctl-1", "l1", "Revisão trimestral", "Conferir registro local"
        )
        self.assertEqual(control.status, "pending")
        with self.assertRaises(ValidationError):
            add_prevention_control(item, "ctl-2", "l1", "Sem verificação", "")
        verify_control(item, "ctl-1", "passed", checked_by_role="auditoria", checked_at="t3")
        self.assertEqual(control.status, "passed")
        self.assertEqual(control.checked_by_role, "auditoria")
        with self.assertRaises(ValidationError):
            verify_control(item, "ctl-1", "executed")


class SourceTests(unittest.TestCase):
    def test_g0987_import_provider_status_from_local_payload(self):
        item = workspace()
        payload = [
            {
                "at": "t1",
                "provider": "cloud-a",
                "component": "storage",
                "status": "degraded",
                "source_ref": "note://status-a",
            }
        ]
        import_provider_status(item, json.dumps(payload))
        import_provider_status(item, {"events": payload})
        self.assertEqual(len(item.provider_status_events), 1)
        self.assertEqual(item.provider_status_events[0].status, "degraded")
        with self.assertRaises(ValidationError):
            import_provider_status(item, "not-json")
        with self.assertRaises(ValidationError):
            import_provider_status(item, [{"at": "t2", "provider": "p", "status": "down"}])

    def test_g0988_source_outage_contextualises_delay(self):
        item = workspace()
        outage = record_source_outage(
            item, "intel-feed", "t1", "Indisponível", "Atraso na correlação"
        )
        self.assertEqual(outage.until_at, "")
        self.assertEqual(item.source_outages, [outage])
        record_source_outage(
            item, "intel-feed", "t2", "Retorno", "Sem atraso", until_at="t3"
        )
        self.assertEqual(item.source_outages[1].until_at, "t3")
        with self.assertRaises(ValidationError):
            record_source_outage(item, "feed", "t4", "", "impacto")


class TabletopTests(unittest.TestCase):
    def test_g0989_tabletop_uses_fictional_local_data_only(self):
        item = workspace()
        exercise = create_tabletop(
            item, "ex-1", "Cenário simulado", participants_roles=["analista (fictício)"]
        )
        self.assertEqual(exercise.source_mode, "fictional-local")
        with self.assertRaises(ValidationError):
            TabletopExercise(id="ex-2", scenario="x", source_mode="external-api")
        self.assertEqual(len(item.exercises), 1)

    def test_g0990_fictional_injection_cards(self):
        item = workspace()
        create_tabletop(item, "ex-1", "Cenário simulado")
        cards = build_injection_cards("ex1", 3, "servidor fictício")
        self.assertEqual(len(cards), 3)
        self.assertTrue(all(card["fictional"] for card in cards))
        self.assertTrue(all(card["source"] == "fictional" for card in cards))
        self.assertEqual([card["at_minute"] for card in cards], [5, 10, 15])
        for card in cards:
            add_injection_card(item, "ex-1", card)
        self.assertEqual(len(item.exercises[0].injections), 3)
        with self.assertRaises(ValidationError):
            add_injection_card(item, "ex-1", cards[0])
        with self.assertRaises(ValidationError):
            add_injection_card(
                item,
                "ex-1",
                {
                    "id": "ex1-inj-99",
                    "at_minute": 20,
                    "title": "Real",
                    "content": "Dados reais",
                    "expected_role": "analista",
                    "fictional": False,
                },
            )

    def test_g0991_detection_and_decision_timing(self):
        item = workspace()
        create_tabletop(item, "ex-1", "Cenário simulado")
        metrics = record_exercise_timing(item, "ex-1", 12, 30)
        self.assertEqual(metrics["time_to_detect_minutes"], 12)
        self.assertEqual(metrics["time_to_decide_minutes"], 30)
        self.assertTrue(metrics["detection_before_decision"])
        metrics = record_exercise_timing(item, "ex-1", 40, 30)
        self.assertFalse(metrics["detection_before_decision"])
        with self.assertRaises(ValidationError):
            record_exercise_timing(item, "ex-1", -1, 30)
        with self.assertRaises(ValidationError):
            record_exercise_timing(item, "inexistente", 1, 2)


class PlaybookTests(unittest.TestCase):
    def test_g0992_compare_execution_with_approved_roadmap(self):
        approved = ["a", "b", "c"]
        actual = ["a", "c", "b", "x"]
        result = compare_playbook_execution(actual, approved)
        self.assertEqual(result["approved"], approved)
        self.assertEqual(result["actual"], actual)
        self.assertEqual(result["extra"], ["x"])
        self.assertEqual(result["missing"], [])
        self.assertEqual(
            [(d["index"], d["expected"], d["observed"]) for d in result["order_deviations"]],
            [(1, "b", "c"), (2, "c", "b"), (3, None, "x")],
        )
        self.assertTrue(result["deviated"])
        self.assertFalse(compare_playbook_execution(["a", "b"], ["a", "b"])["deviated"])
        item = workspace()
        playbook = create_playbook(
            item,
            "pb-1",
            "Roteiro",
            steps=[
                {"id": "a", "title": "Registrar nota"},
                {"id": "b", "title": "Gerar relatório", "action_kind": "report"},
            ],
        )
        compared = compare_playbook_execution(playbook, ["a", "b"])
        self.assertFalse(compared["deviated"])

    def test_g0993_versioned_playbooks_require_approval(self):
        item = workspace()
        playbook = create_playbook(item, "pb-1", "Roteiro")
        self.assertEqual(playbook.status, "draft")
        with self.assertRaises(ValidationError):
            publish_playbook(item, "pb-1", at="t1")
        approve_playbook(item, "pb-1", role="coordenação", at="t1")
        self.assertEqual(playbook.status, "approved")
        publish_playbook(item, "pb-1", at="t2")
        self.assertEqual(playbook.status, "published")
        draft = new_playbook_version(item, "pb-1")
        self.assertEqual((draft.version, draft.status), (2, "draft"))
        with self.assertRaises(ValidationError):
            publish_playbook(item, "pb-1", at="t3")
        approve_playbook(item, "pb-1", role="coordenação", at="t3")
        publish_playbook(item, "pb-1", at="t4")
        self.assertEqual(draft.status, "published")
        self.assertEqual(len(draft.history), 2)
        with self.assertRaises(ValidationError):
            add_playbook_step(item, "pb-1", {"id": "new", "title": "Nota local"})

    def test_g0994_preconditions_are_declared_not_evaluated(self):
        item = workspace()
        step = {
            "id": "s1",
            "title": "Gerar checklist local",
            "preconditions": [
                {"id": "p1", "description": "Escopo declarado", "declared_met": False}
            ],
        }
        self.assertEqual(validate_step_preconditions(step)[0]["id"], "p1")
        with self.assertRaises(ValidationError):
            assert_step_ready(step)
        create_playbook(item, "pb-1", "Roteiro", steps=[step])
        mark_precondition_met(item, "pb-1", "s1", "p1")
        self.assertTrue(assert_step_ready(item.playbooks[0].steps[0]))
        with self.assertRaises(ValidationError):
            mark_precondition_met(item, "pb-1", "s1", "p1", met="yes")
        with self.assertRaises(ValidationError):
            mark_precondition_met(item, "pb-1", "s1", "inexistente")

    def test_g0995_informational_actions_only(self):
        checklist = build_informational_checklist()
        self.assertTrue(checklist)
        self.assertTrue(
            all(step["action_kind"] in INFORMATIONAL_ACTION_KINDS for step in checklist)
        )
        self.assertEqual(
            {step["action_kind"] for step in checklist},
            {"checklist", "report"},
        )
        self.assertEqual(
            assert_informational("Gerar relatório local"), "Gerar relatório local"
        )
        self.assertEqual(classify_playbook_action("Registrar nota"), "informational")

    def test_g0996_commands_blocks_and_account_changes_are_refused(self):
        for kind in FORBIDDEN_ACTION_KINDS:
            with self.subTest(kind=kind), self.assertRaises(ValidationError):
                reject_operational_action(kind)
        for text in (
            "rm -rf /tmp/alvo",
            "sudo systemctl stop servico",
            "bloquear usuário",
            "redefinir senha da conta",
            "Gerar relatório; apagar logs",
        ):
            with self.subTest(text=text):
                self.assertEqual(classify_playbook_action(text), "operational")
                with self.assertRaises(ValidationError):
                    assert_informational(text)
        item = workspace()
        playbook = create_playbook(item, "pb-1", "Roteiro")
        step = add_playbook_step(item, "pb-1", {"id": "s1", "title": "Registrar nota"})
        self.assertEqual(step["action_kind"], "checklist")
        with self.assertRaises(ValidationError):
            add_playbook_step(item, "pb-1", {"id": "s2", "title": "Nota", "action_kind": "command"})
        with self.assertRaises(ValidationError):
            add_playbook_step(item, "pb-1", {"id": "s3", "title": "kill processo"})


class GovernanceTests(unittest.TestCase):
    def test_g0997_procedure_links_are_org_controlled_references(self):
        item = workspace()
        link = add_procedure_link(
            item, "proc-1", "Procedimento interno", "https://intranet.example.org/ir",
            owner_role="segurança",
        )
        self.assertTrue(link.controlled_by_org)
        self.assertEqual(item.procedure_links, [link])
        with self.assertRaises(ValidationError):
            add_procedure_link(item, "proc-2", "Externo", "file:///etc/passwd", owner_role="seg")
        with self.assertRaises(ValidationError):
            opsmod.ProcedureLink(
                id="proc-3", title="T", url="https://example.org/x",
                owner_role="seg", controlled_by_org=False,
            )

    def test_g0998_administrator_supplied_institutional_contacts(self):
        item = workspace()
        contact = add_contact(item, "ct-1", "coordenação", "email", "soc@example.org")
        self.assertEqual(contact.source, "administrator")
        self.assertNotIn("person", contact.to_dict())
        self.assertEqual(item.contacts, [contact])
        with self.assertRaises(ValidationError):
            add_contact(item, "ct-1", "coordenação", "email", "outro@example.org")
        with self.assertRaises(ValidationError):
            opsmod.InstitutionalContact(
                id="ct-2", role="coordenação", channel="email", value="x@y.z", source="scraped"
            )

    def test_g0999_legal_and_internal_requirements(self):
        item = workspace()
        sections = set_requirements(
            item,
            "phishing",
            [{"id": "notification", "description": "", "applicable": True}],
        )
        self.assertEqual([s.id for s in sections], list(REQUIREMENT_SECTIONS))
        self.assertEqual(len(requirements_for(item, "phishing")), 4)
        self.assertIn("phishing/notification", pending_requirements(item))
        set_requirements(
            item,
            "phishing",
            [{"id": "notification", "description": "Notificar conforme política", "applicable": True}],
        )
        self.assertEqual(pending_requirements(item), [])
        with self.assertRaises(ValidationError):
            set_requirements(item, "phishing", [{"id": "inexistente"}])

    def test_g1000_closure_report_with_evidence_and_pending_items(self):
        with self.assertRaises(ValidationError):
            build_closure_report(workspace())
        item = closed_workspace()
        add_backup_record(item, "bk-1", "cópia", hash_value=HASH, evidence_refs=["note://bk"])
        record_retrospective(item, technical_cause="causa", evidence_refs=["note://retro"])
        add_lesson(item, "l1", "lição sem tarefa")
        add_prevention_control(item, "ctl-1", "l1", "Controle", "Verificação")
        record_source_outage(item, "feed", "t1", "fora", "atraso")
        set_requirements(item, "phishing", [{"id": "retention", "applicable": True}])
        create_playbook(item, "pb-1", "Roteiro")
        report = build_closure_report(item)
        self.assertEqual(report.status, "closed")
        self.assertEqual(report.closed_at, "2026-11-29T12:00:00Z")
        self.assertIn("note://bk", report.preserved_evidence)
        self.assertIn(f"sha256:{HASH}", report.preserved_evidence)
        self.assertIn("note://retro", report.preserved_evidence)
        expected_pending = {
            "controle ctl-1 com status pending",
            "lição l1 sem tarefa futura vinculada",
            "fonte feed ainda indisponível",
            "requisito phishing/retention pendente",
            "playbook pb-1 v1 não publicado",
        }
        self.assertTrue(expected_pending <= set(report.pending_items))
        self.assertEqual(report.pending_items, sorted(set(report.pending_items)))
        payload = json.loads(report.to_json())
        self.assertEqual(payload["preserved_evidence"], report.preserved_evidence)


class WorkspaceTests(unittest.TestCase):
    def test_json_roundtrip_with_all_record_types(self):
        item = closed_workspace()
        add_backup_record(item, "bk-1", "cópia", hash_value=HASH)
        add_communication(item, "com-1", "t1", "note", "plantão", "Assunto", "Corpo")
        attach_statement(item, "st-1", "Título", "Corpo", "role", "t2")
        set_dependency_matrix(item, [{"service": "web", "depends_on": ["db"]}])
        record_retrospective(item, technical_cause="causa", evidence_refs=["note://r"])
        add_hypothesis(item, "h1", "hipótese")
        add_lesson(item, "l1", "lição", future_task_id="T-1")
        add_prevention_control(item, "ctl-1", "l1", "Controle", "Verificação")
        import_provider_status(
            item,
            [{"at": "t1", "provider": "cloud", "component": "api", "status": "operational"}],
        )
        record_source_outage(item, "feed", "t1", "fora", "atraso", until_at="t2")
        create_tabletop(item, "ex-1", "Cenário")
        add_injection_card(item, "ex-1", build_injection_cards("ex1", 1)[0])
        create_playbook(item, "pb-1", "Roteiro", steps=build_informational_checklist())
        add_procedure_link(item, "proc-1", "Procedimento", "https://example.org/p", owner_role="seg")
        add_contact(item, "ct-1", "coordenação", "email", "soc@example.org")
        set_requirements(item, "phishing", [{"id": "notification", "applicable": True}])
        restored = IncidentOperations.from_json(item.to_json())
        self.assertEqual(restored.to_dict(), item.to_dict())
        self.assertEqual(restored.to_json(), item.to_json())
        self.assertEqual(build_closure_report(restored).to_dict(), build_closure_report(item).to_dict())

    def test_json_validation_and_stable_ids(self):
        item = workspace()
        with self.assertRaises(ValidationError):
            IncidentOperations.from_json("not-json")
        with self.assertRaises(ValidationError):
            IncidentOperations.from_json({"format": "other", "id": "x", "category": "y"})
        with self.assertRaises(ValidationError):
            IncidentOperations.from_json({"id": "x", "category": "y", "version": 99})
        with self.assertRaises(ValidationError):
            IncidentOperations.from_json({"id": "x", "category": "y", "unknown": 1})
        with self.assertRaises(ValidationError):
            workspace(classification="talvez")
        first = opsmod.normalize_playbook_step({"title": "Registrar nota"})
        second = opsmod.normalize_playbook_step({"title": "Registrar nota"})
        self.assertEqual(first["id"], second["id"])

    def test_public_model_names_are_disambiguated(self):
        # Canonical, module-specific names replace the generic ones that
        # collided with other W3 modules; the old names must not linger.
        self.assertTrue(hasattr(opsmod, "ApprovedStatement"))
        self.assertTrue(hasattr(opsmod, "ServiceDependency"))
        self.assertFalse(hasattr(opsmod, "Statement"))
        self.assertFalse(hasattr(opsmod, "Dependency"))
        for name in ("ApprovedStatement", "ServiceDependency"):
            self.assertIn(name, opsmod.__all__)

    def test_module_is_offline_and_action_free(self):
        source = Path(opsmod.__file__).read_text(encoding="utf-8")
        forbidden_imports = re.compile(
            r"^\s*(?:import|from)\s+(?:socket|subprocess|requests|http\.client|"
            r"ftplib|smtplib|urllib\.request)\b",
            re.MULTILINE,
        )
        self.assertIsNone(forbidden_imports.search(source))
        self.assertNotIn("urllib.request", source)
        self.assertNotIn("os.system", source)
        self.assertNotIn("open(", source)
        self.assertNotIn("urlopen", source)


if __name__ == "__main__":
    unittest.main()
