"""Testes do lote J05 (grupo J): plataforma — candidatas.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede:
o FETCH do módulo llm é substituído por um fake.
"""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import acquisition_ops_cand_j1 as acq_ops
from garbage_intel.modules import acquisition_workflow_cand_j1 as acq_wf
from garbage_intel.modules import ai_security_cand_j1 as ai_sec
from garbage_intel.modules import assistant_prompts as prompts
from garbage_intel.modules import assistant_tools as tools
from garbage_intel.modules import automation
from garbage_intel.modules import boards_cand_j1 as boards
from garbage_intel.modules import breach_register as breach
from garbage_intel.modules import custody_transfer as custody
from garbage_intel.modules import data_governance_cand_j1 as gov
from garbage_intel.modules import deletion_audit_cand_j1 as deletion
from garbage_intel.modules import forensic_acquisition_cand_j1 as forensic
from garbage_intel.modules import llm_cand_j1 as llm
from garbage_intel.modules import operator_workbench_cand_j1 as workbench
from garbage_intel.modules import plugin_hooks as hooks
from garbage_intel.modules import plugin_runner_cand_j1 as runner
from garbage_intel.modules import preservation_cand_j1 as preservation
from garbage_intel.modules import privacy_impact as privacy
from garbage_intel.modules import scheduler
from garbage_intel.net import FetchResult
from garbage_intel.offline_guard import OfflineModeError

NOW = datetime(2026, 12, 7, 0, 12, tzinfo=timezone.utc)


def fake_fetch(url, **options):
    """Fake de FETCH que devolve 200 sem rede."""
    body = b""
    return FetchResult(url=url, final_url=url, status=200, headers={}, body=body,
                       sha256=hashlib.sha256(body).hexdigest(), address="93.184.216.34", elapsed_ms=1)


def sample_breach():
    """Breach sintético de alta severidade."""
    return breach.register_data_breach(
        "Vazamento de base", "vazamento", ["saude", "financeiro"], 5000,
        detected_at="2026-12-01T00:00:00+00:00", measures=["revogação de acesso"],
    )


class TestAssistantPrompts(unittest.TestCase):
    def test_create_and_list(self):
        store = {}
        tpl = prompts.create_prompt_template(store, "resumo", "triagem", "Resuma {texto} em {n} tópicos.", ["texto", "n"])
        self.assertEqual(tpl["variables"], ["texto", "n"])
        self.assertEqual(len(prompts.list_prompt_templates(store)), 1)
        self.assertEqual(prompts.list_prompt_templates(store, "outra"), [])

    def test_create_undeclared_variable(self):
        with self.assertRaises(ValidationError):
            prompts.create_prompt_template({}, "t", "c", "Olá {nome}", [])

    def test_create_duplicate(self):
        store = {}
        prompts.create_prompt_template(store, "t", "c", "Oi", [])
        with self.assertRaises(ValidationError):
            prompts.create_prompt_template(store, "t", "c", "Oi", [])

    def test_share(self):
        tpl = prompts.create_prompt_template({}, "t", "c", "Oi {x}", ["x"])
        shared = prompts.share_prompt_template(tpl, "caso-1", "operador-1")
        self.assertTrue(shared["shared"])
        with self.assertRaises(ValidationError):
            prompts.share_prompt_template(tpl, "", "op")

    def test_evaluate(self):
        tpl = prompts.create_prompt_template({}, "t", "c", "Resuma {texto}.", ["texto"])
        result = prompts.evaluate_prompt_template(tpl, [{"inputs": {"texto": "resumo do caso"}, "expected": ["resumo"]}])
        self.assertEqual(result["rendered_ok"], 1)
        self.assertEqual(result["verdict"], "bom")
        bad = prompts.evaluate_prompt_template(tpl, [{"inputs": {}, "expected": ["x"]}])
        self.assertEqual(bad["rendered_ok"], 0)

    def test_suggest_improvement(self):
        tpl = prompts.create_prompt_template({}, "t", "c", "Texto sem verbo {x} {y}.", ["x", "y", "z"])
        suggestions = prompts.suggest_prompt_improvement(tpl, ["", "a" * 3000])
        kinds = {s["type"] for s in suggestions}
        self.assertIn("variavel_nao_usada", kinds)
        self.assertIn("respostas_vazias", kinds)


class TestAssistantTools(unittest.TestCase):
    def test_extract_entities(self):
        found = tools.extract_entities_from_text("Contate a@b.com e veja https://exemplo.com CVE-2024-1234")
        self.assertIn("a@b.com", found["email"])
        self.assertIn("CVE-2024-1234", found["cve"])

    def test_extract_entities_empty(self):
        with self.assertRaises(ValidationError):
            tools.extract_entities_from_text("  ")

    def test_extract_timeline(self):
        events = tools.extract_timeline_from_text("Em 02/01/2026 houve o incidente. Antes, em 2026-01-01, houve o alerta.")
        self.assertEqual([e["date"] for e in events], ["2026-01-01", "2026-01-02"])

    def test_classify_topic(self):
        result = tools.classify_document_topic("O ransomware criptografou os arquivos com payload malicioso.")
        self.assertEqual(result["topic"], "malware")

    def test_detect_language(self):
        result = tools.detect_language_of_text("O documento que foi analisado pela equipe não tinha nada de mais.")
        self.assertEqual(result["language"], "pt")
        self.assertEqual(tools.detect_language_of_text("The quick brown fox jumps over the lazy dog and the cat was there.")["language"], "en")

    def test_transcribe_summary(self):
        result = tools.transcribe_audio_summary("Decidimos o prazo final. O risco é alto e precisamos entregar. Frase comum sem nada.", max_points=2)
        self.assertEqual(len(result["key_points"]), 2)
        with self.assertRaises(ValidationError):
            tools.transcribe_audio_summary("texto", max_points=0)


class TestAutomation(unittest.TestCase):
    def test_watch_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "novo.txt")
            with open(path, "w") as handle:
                handle.write("conteudo")
            known: set[str] = set()
            seen = []
            result = automation.watch_directory_for_ingest(tmp, known, lambda p: seen.append(p) or {"ok": True})
            self.assertEqual(result["count"], 1)
            self.assertEqual(automation.watch_directory_for_ingest(tmp, known, lambda p: {})["count"], 0)
        with self.assertRaises(ValidationError):
            automation.watch_directory_for_ingest("/nao/existe", set(), lambda p: {})

    def test_auto_tag(self):
        out = automation.auto_tag_on_import({"title": "phishing no boleto"}, [{"field": "title", "pattern": "phishing", "tag": "phishing"}])
        self.assertIn("phishing", out["item"]["tags"])
        with self.assertRaises(ValidationError):
            automation.auto_tag_on_import({}, [{"field": "title"}])

    def test_auto_classify(self):
        result = automation.auto_classify_on_import(
            {"nome": "x", "saude_dado": "y"}, {"allowed_fields": ["nome", "saude_dado"], "sensitive_fields": ["saude_dado"]})
        self.assertEqual(result["classification"], "restrito")
        self.assertTrue(result["requires_operator_review"])

    def test_daily_digest(self):
        digest = automation.generate_daily_digest([
            {"type": "import", "severity": "info", "message": "ok", "at": "2026-12-07"},
            {"type": "import", "severity": "alerta", "message": "falhou", "at": "2026-12-07"},
        ], day="2026-12-07")
        self.assertEqual(digest["total_events"], 2)
        self.assertEqual(digest["alert_count"], 1)

    def test_cleanup_stale_list(self):
        runs = [
            {"id": "a", "finished_at": "2026-01-01T00:00:00+00:00"},
            {"id": "b", "finished_at": "2026-12-06T00:00:00+00:00"},
        ]
        result = automation.cleanup_stale_automation_runs(runs, retention_days=30, now=NOW)
        self.assertEqual(result["removed"], 1)
        self.assertEqual(len(runs), 1)
        with self.assertRaises(ValidationError):
            automation.cleanup_stale_automation_runs(runs, retention_days=-1)

    def test_cleanup_stale_sqlite(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE automation_runs (id TEXT, finished_at TEXT)")
        conn.execute("INSERT INTO automation_runs VALUES ('a', '2026-01-01T00:00:00+00:00')")
        result = automation.cleanup_stale_automation_runs(conn, retention_days=30, now=NOW)
        self.assertEqual(result["removed"], 1)


class TestBoards(unittest.TestCase):
    def _board(self):
        board = boards.create_kanban_board("Caso 1", ["todo", "done"])
        card = {"id": "c1", "title": "Investigar", "tags": ["urgente"]}
        board["columns"]["todo"].append(card)
        return board, card

    def test_create_board(self):
        board = boards.create_kanban_board("Caso")
        self.assertEqual(list(board["columns"]), ["a_fazer", "em_andamento", "revisao", "concluido"])
        with self.assertRaises(ValidationError):
            boards.create_kanban_board("x", ["a", "a"])

    def test_move_card(self):
        board, _ = self._board()
        moved = boards.move_card_between_columns(board, "c1", "done", "op1")
        self.assertEqual(moved["from"], "todo")
        self.assertEqual(moved["card"]["history"][0]["by"], "op1")
        with self.assertRaises(ValidationError):
            boards.move_card_between_columns(board, "c1", "done", "op1")
        with self.assertRaises(ValidationError):
            boards.move_card_between_columns(board, "inexistente", "todo", "op1")

    def test_checklist(self):
        _, card = self._board()
        result = boards.add_card_checklist(card, ["coletar logs", "tirar hash"])
        self.assertEqual(result["total"], 2)
        with self.assertRaises(ValidationError):
            boards.add_card_checklist(card, [])

    def test_due_date(self):
        _, card = self._board()
        result = boards.set_card_due_date(card, "2026-12-08T00:00:00+00:00", now=NOW)
        self.assertEqual(result["status"], "alerta")
        self.assertEqual(boards.set_card_due_date(card, "2026-12-01T00:00:00+00:00", now=NOW)["status"], "vencido")
        with self.assertRaises(ValidationError):
            boards.set_card_due_date(card, "não-data", now=NOW)

    def test_filter_by_tag(self):
        board, _ = self._board()
        found = boards.filter_board_by_tag(board, "urgente")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["column"], "todo")
        self.assertEqual(boards.filter_board_by_tag(board, "outra"), [])


class TestPreservation(unittest.TestCase):
    def test_create_copy(self):
        record = preservation.create_preservation_copy(b"conteudo", copies=2)
        self.assertEqual(record["sha256"], hashlib.sha256(b"conteudo").hexdigest())
        self.assertEqual(len(record["copies"]), 2)
        with self.assertRaises(ValidationError):
            preservation.create_preservation_copy(b"x", copies=0)
        with self.assertRaises(ValidationError):
            preservation.create_preservation_copy(b"x", storage_format="rar")

    def test_create_copy_from_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"abc")
            path = tmp.name
        try:
            record = preservation.create_preservation_copy(path)
            self.assertEqual(record["size_bytes"], 3)
        finally:
            os.unlink(path)

    def test_schedule_check(self):
        sched = preservation.schedule_integrity_check("item-1", 30, start=NOW)
        self.assertEqual(sched["next_run"], "2027-01-06T00:12:00+00:00")
        with self.assertRaises(ValidationError):
            preservation.schedule_integrity_check("item-1", 0)

    def test_run_check(self):
        digest = hashlib.sha256(b"ok").hexdigest()
        result = preservation.run_integrity_check([
            {"replica": 1, "content": b"ok", "expected_sha256": digest},
            {"replica": 2, "content": b"ruim", "expected_sha256": digest},
        ])
        self.assertEqual(result["verdict"], "corrompido")
        self.assertEqual(result["failed"], 1)

    def test_repair(self):
        digest = hashlib.sha256(b"bom").hexdigest()
        copies = [
            {"content": b"ruim", "expected_sha256": digest},
            {"content": b"bom", "expected_sha256": digest},
        ]
        result = preservation.repair_corrupted_copy(copies)
        self.assertEqual(result["repaired"], 1)
        self.assertEqual(copies[0]["content"], b"bom")
        self.assertEqual(preservation.repair_corrupted_copy([{"content": b"x", "expected_sha256": digest}])["status"], "sem_replica_integra")

    def test_migrate(self):
        record = preservation.create_preservation_copy(b"abc")
        migrated = preservation.migrate_storage_format(record, "bagit")
        self.assertEqual(migrated["format"], "bagit")
        self.assertEqual(migrated["sha256"], record["sha256"])
        with self.assertRaises(ValidationError):
            preservation.migrate_storage_format(record, "raw")


class TestScheduler(unittest.TestCase):
    def test_recurring(self):
        registry = {}
        job = scheduler.schedule_recurring_job(registry, "digest", "0 0 * * *", "digest_handler", now=NOW)
        self.assertEqual(job["next_run"], "2026-12-08T00:00:00+00:00")
        with self.assertRaises(ValidationError):
            scheduler.schedule_recurring_job(registry, "x", "99 99 * * *", "h", now=NOW)

    def test_one_time(self):
        registry = {}
        job = scheduler.schedule_one_time_job(registry, "unico", "2026-12-08T10:00:00+00:00", "h", now=NOW)
        self.assertEqual(job["kind"], "unico")
        with self.assertRaises(ValidationError):
            scheduler.schedule_one_time_job(registry, "x", "2026-12-01T00:00:00+00:00", "h", now=NOW)

    def test_cancel_and_list(self):
        registry = {}
        job = scheduler.schedule_one_time_job(registry, "a", "2026-12-08T10:00:00+00:00", "h", now=NOW)
        scheduler.schedule_one_time_job(registry, "b", "2026-12-09T10:00:00+00:00", "h", now=NOW)
        self.assertEqual(len(scheduler.list_scheduled_jobs(registry)), 2)
        cancelled = scheduler.cancel_scheduled_job(registry, job["id"])
        self.assertEqual(cancelled["status"], "cancelado")
        self.assertEqual(len(scheduler.list_scheduled_jobs(registry, status="cancelado")), 1)
        with self.assertRaises(ValidationError):
            scheduler.cancel_scheduled_job(registry, "inexistente")

    def test_run_now(self):
        registry = {}
        job = scheduler.schedule_one_time_job(registry, "a", "2026-12-08T10:00:00+00:00", "h", now=NOW)
        ran = scheduler.run_job_now(registry, job["id"], lambda j: "feito")
        self.assertEqual(ran["status"], "concluido")
        self.assertEqual(ran["last_result"]["result"], "feito")
        with self.assertRaises(ValidationError):
            scheduler.run_job_now(registry, job["id"], lambda j: None)


class TestBreachRegister(unittest.TestCase):
    def test_register(self):
        item = sample_breach()
        self.assertEqual(item["status"], "registrado")
        with self.assertRaises(ValidationError):
            breach.register_data_breach("t", "tipo_invalido", ["contato"], 1)
        with self.assertRaises(ValidationError):
            breach.register_data_breach("t", "perda", [], 1)

    def test_severity(self):
        result = breach.assess_breach_severity(sample_breach())
        self.assertEqual(result["severity"], "critica")
        low = breach.register_data_breach("t", "perda", ["contato"], 2)
        self.assertEqual(breach.assess_breach_severity(low)["severity"], "baixa")

    def test_draft(self):
        draft = breach.draft_breach_notification(sample_breach(), "anpd")
        self.assertIn("ANPD", draft["body"])
        self.assertIn("RASCUNHO", draft["body"])
        titular = breach.draft_breach_notification(sample_breach(), "titulares")
        self.assertIn("titulares", titular["body"])
        with self.assertRaises(ValidationError):
            breach.draft_breach_notification(sample_breach(), "midia")

    def test_deadline(self):
        tracked = breach.track_breach_notification_deadline(sample_breach(), now="2026-12-02T00:00:00+00:00")
        self.assertEqual(tracked["status"], "no_prazo")
        late = breach.track_breach_notification_deadline(sample_breach(), now="2026-12-10T00:00:00+00:00")
        self.assertEqual(late["status"], "atrasado")


class TestDataGovernance(unittest.TestCase):
    def test_minimization(self):
        result = gov.enforce_data_minimization({"a": 1, "b": 2}, ["a"])
        self.assertEqual(result["item"], {"a": 1})
        self.assertEqual(result["blocked_fields"], ["b"])

    def test_suggest(self):
        result = gov.suggest_minimization({"usado": 10, "nunca": 0, "pouco": 0}, min_uses=1)
        self.assertEqual(result["suggested_discard"], ["nunca", "pouco"])
        self.assertEqual(result["suggested_keep"], ["usado"])

    def test_flag_sensitive(self):
        result = gov.flag_sensitive_personal_data({"diagnostico_saude": "x", "nome": "Fulano"})
        self.assertTrue(result["has_sensitive_data"])
        self.assertIn("saude", result["flags"])
        cpf = gov.flag_sensitive_personal_data({"doc": "CPF 123.456.789-09"})
        self.assertIn("cpf", cpf["flags"])

    def test_justification(self):
        flags = gov.flag_sensitive_personal_data({"religiao": "x"})
        missing = gov.require_sensitive_data_justification(flags, {})
        self.assertFalse(missing["approved"])
        ok = gov.require_sensitive_data_justification(flags, {"religiao": "consentimento explícito"})
        self.assertTrue(ok["approved"])


class TestPluginHooks(unittest.TestCase):
    def test_register_list_dispatch(self):
        registry = {}
        hooks.register_plugin_hook(registry, "plug1", "import", lambda p: p["x"] * 2)
        hooks.register_plugin_hook(registry, "plug2", "import", lambda p: 1 / 0)
        listed = hooks.list_plugin_hooks(registry)
        self.assertEqual(len(listed), 2)
        result = hooks.dispatch_plugin_event(registry, "import", {"x": 21})
        self.assertEqual(result["succeeded"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["results"][0]["result"], 42)
        self.assertEqual(hooks.dispatch_plugin_event(registry, "outro")["dispatched"], 0)

    def test_register_errors(self):
        registry = {}
        with self.assertRaises(ValidationError):
            hooks.register_plugin_hook(registry, "p", "e", "não-chamável")
        hooks.register_plugin_hook(registry, "p", "e", lambda p: None)
        with self.assertRaises(ValidationError):
            hooks.register_plugin_hook(registry, "p", "e", lambda p: None)

    def test_unregister(self):
        registry = {}
        handler = lambda p: None  # noqa: E731
        hooks.register_plugin_hook(registry, "p", "e", handler)
        hooks.unregister_plugin_hook(registry, "p", "e")
        self.assertEqual(hooks.list_plugin_hooks(registry), [])
        with self.assertRaises(ValidationError):
            hooks.unregister_plugin_hook(registry, "p", "e")


class TestPluginRunner(unittest.TestCase):
    def test_capture(self):
        result = runner.capture_plugin_output(lambda: "saída" * 100, max_bytes=10)
        self.assertTrue(result["truncated"])
        self.assertEqual(runner.capture_plugin_output(lambda: b"abc")["bytes"], 3)
        with self.assertRaises(ValidationError):
            runner.capture_plugin_output(lambda: 123)

    def test_stream_logs(self):
        seen = []
        result = runner.stream_plugin_logs(["a", "b"], seen.append)
        self.assertEqual(result["delivered"], 2)
        self.assertEqual(seen, ["a", "b"])
        with self.assertRaises(ValidationError):
            runner.stream_plugin_logs(["a", 1], seen.append)

    def test_timeout(self):
        config = runner.set_plugin_timeout({}, 120)
        self.assertEqual(config["timeout_seconds"], 120)
        with self.assertRaises(ValidationError):
            runner.set_plugin_timeout({}, 0)
        with self.assertRaises(ValidationError):
            runner.set_plugin_timeout({}, 99999)

    def test_retry(self):
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("falhou")
            return "ok"

        result = runner.retry_plugin_execution(flaky, max_attempts=3)
        self.assertTrue(result["ok"])
        self.assertEqual(result["attempts"], 3)
        failed = runner.retry_plugin_execution(lambda: (_ for _ in ()).throw(RuntimeError("sempre")), max_attempts=2)
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["attempts"], 2)


class TestPrivacyImpact(unittest.TestCase):
    def test_create(self):
        ripd = privacy.create_privacy_impact_assessment(
            "RIPD caso", "investigar", ["identificacao"],
            risks=[{"type": "volume", "description": "muitos registros"}])
        self.assertEqual(ripd["decision"], "pendente")
        with self.assertRaises(ValidationError):
            privacy.create_privacy_impact_assessment("t", "p", ["x"], risks=[{"type": "invalido", "description": "d"}])

    def test_score(self):
        result = privacy.score_privacy_risk(10, 10, 10)
        self.assertEqual(result["score"], 100.0)
        self.assertEqual(result["level"], "critico")
        self.assertEqual(privacy.score_privacy_risk(0, 0, 0)["level"], "baixo")
        with self.assertRaises(ValidationError):
            privacy.score_privacy_risk(11, 0, 0)

    def test_controls(self):
        result = privacy.recommend_privacy_controls(["sensibilidade", "retencao"])
        self.assertIn("sensibilidade", result["recommendations"])
        self.assertIn("criptografia em repouso e em trânsito", result["recommendations"]["sensibilidade"])
        with self.assertRaises(ValidationError):
            privacy.recommend_privacy_controls(["invalido"])

    def test_review(self):
        ripd = privacy.create_privacy_impact_assessment("t", "p", ["contato"])
        reviewed = privacy.review_privacy_impact(ripd, changes=["novo compartilhamento"], decision="aprovado_com_ressalvas")
        self.assertEqual(reviewed["version"], 2)
        self.assertEqual(reviewed["decision"], "aprovado_com_ressalvas")
        with self.assertRaises(ValidationError):
            privacy.review_privacy_impact(ripd, decision="invalida")


class TestAcquisitionOps(unittest.TestCase):
    def test_log_version(self):
        log: list = []
        entry = acq_ops.log_acquisition_tool_version(log, "dd", "1.2.3", "op1")
        self.assertEqual(entry["version"], "1.2.3")
        self.assertEqual(len(log), 1)
        with self.assertRaises(ValidationError):
            acq_ops.log_acquisition_tool_version(log, "dd", "versão", "op1")

    def test_receipt_roundtrip(self):
        acquisition = {"id": "acq-1", "sha256": "abc123"}
        receipt = acq_ops.create_acquisition_receipt(acquisition, "op1", witnesses=["op2"])
        self.assertEqual(acq_ops.verify_acquisition_receipt(receipt, acquisition)["valid"], True)
        tampered = dict(receipt, payload_hash="0" * 64)
        self.assertFalse(acq_ops.verify_acquisition_receipt(tampered, acquisition)["valid"])
        self.assertFalse(acq_ops.verify_acquisition_receipt(receipt, {"id": "outro", "sha256": "abc123"})["valid"])
        with self.assertRaises(ValidationError):
            acq_ops.create_acquisition_receipt({"sha256": "x"}, "op1")


class TestAiSecurity(unittest.TestCase):
    def test_offline_remote_blocked(self):
        with self.assertRaises(OfflineModeError):
            ai_sec.enforce_assistant_offline_mode(True, "remoto")
        self.assertTrue(ai_sec.enforce_assistant_offline_mode(True, "local")["allowed"])
        self.assertTrue(ai_sec.enforce_assistant_offline_mode(False, "remoto")["allowed"])
        with self.assertRaises(ValidationError):
            ai_sec.enforce_assistant_offline_mode(True, "nuvem")

    def test_redact(self):
        result = ai_sec.redact_prompt_before_send("CPF 123.456.789-09 e e-mail a@b.com, api_key: segredo123")
        self.assertNotIn("123.456.789-09", result["prompt"])
        self.assertNotIn("a@b.com", result["prompt"])
        self.assertNotIn("segredo123", result["prompt"])
        self.assertGreater(result["redacted_count"], 0)
        with self.assertRaises(ValidationError):
            ai_sec.redact_prompt_before_send("   ")

    def test_audit_call(self):
        log: list = []
        entry = ai_sec.audit_assistant_tool_call(log, "buscar", {"q": "x", "api_key": "segredo"}, "op1")
        self.assertEqual(entry["args"]["api_key"], "<presente>")
        self.assertEqual(entry["args"]["q"], "x")
        self.assertEqual(len(log), 1)


class TestCustodyTransfer(unittest.TestCase):
    def test_flow(self):
        transfer = custody.transfer_custody("item-1", "op1", "op2", signature_hash="abc")
        self.assertEqual(transfer["status"], "pendente")
        accepted = custody.accept_custody_transfer(transfer, "op2", signature_hash="def")
        self.assertEqual(accepted["status"], "aceita")
        with self.assertRaises(ValidationError):
            custody.accept_custody_transfer(transfer, "op2")

    def test_reject(self):
        transfer = custody.transfer_custody("item-1", "op1", "op2")
        rejected = custody.reject_custody_transfer(transfer, "op2", "lacres divergentes")
        self.assertEqual(rejected["status"], "recusada")
        self.assertEqual(rejected["reason"], "lacres divergentes")
        with self.assertRaises(ValidationError):
            custody.reject_custody_transfer(transfer, "op2", "x")

    def test_wrong_operator_and_self(self):
        transfer = custody.transfer_custody("item-1", "op1", "op2")
        with self.assertRaises(ValidationError):
            custody.accept_custody_transfer(transfer, "op1")
        with self.assertRaises(ValidationError):
            custody.transfer_custody("item-1", "op1", "op1")


class TestForensicAcquisition(unittest.TestCase):
    def test_write_blocker(self):
        ok = forensic.check_write_blocker({"device_id": "sdb", "write_blocker": True, "mode": "hardware"})
        self.assertTrue(ok["safe_to_acquire"])
        bad = forensic.check_write_blocker({"device_id": "sdb", "write_blocker": False, "mode": "hardware"})
        self.assertFalse(bad["safe_to_acquire"])
        self.assertIn("bloqueador de escrita inativo", bad["problems"])
        with self.assertRaises(ValidationError):
            forensic.check_write_blocker({})

    def test_image_disk(self):
        image = forensic.image_disk_to_file(b"A" * 100, "raw", label="sda")
        self.assertEqual(image["size_bytes"], 100)
        self.assertEqual(image["sha256"], hashlib.sha256(b"A" * 100).hexdigest())
        with self.assertRaises(ValidationError):
            forensic.image_disk_to_file(b"", "raw")
        with self.assertRaises(ValidationError):
            forensic.image_disk_to_file(b"x", "iso")

    def test_image_memory(self):
        image = forensic.image_memory_to_file(b"mem", {"host": "pc1", "pid": 123})
        self.assertEqual(image["context"]["host"], "pc1")
        self.assertEqual(image["format"], "memoria_volatil")
        with self.assertRaises(ValidationError):
            forensic.image_memory_to_file("texto")


class TestLlm(unittest.TestCase):
    def test_compare_providers(self):
        result = llm.compare_model_providers([
            {"name": "local", "kind": "local", "cost_per_1k_tokens": 0, "latency_ms": 50},
            {"name": "remoto", "kind": "remoto", "cost_per_1k_tokens": 5, "latency_ms": 900},
        ])
        self.assertEqual(result["best"], "local")
        with self.assertRaises(ValidationError):
            llm.compare_model_providers([])

    def test_connection_fake(self):
        result = llm.test_model_connection("https://modelo.exemplo.com/v1", fetcher=fake_fetch)
        self.assertTrue(result["reachable"])
        self.assertEqual(result["status"], 200)
        with self.assertRaises(ValidationError):
            llm.test_model_connection("http://inseguro.exemplo.com", fetcher=fake_fetch)

    def test_connection_error(self):
        def failing(url, **options):
            raise RuntimeError("sem rede")

        result = llm.test_model_connection("https://modelo.exemplo.com/v1", fetcher=failing)
        self.assertFalse(result["reachable"])

    def test_rotate_key(self):
        record = llm.rotate_model_api_key({"provider": "x", "key_fingerprint": "antiga"}, "nova-chave-secreta-123", "op1")
        self.assertEqual(record["key_fingerprint"], hashlib.sha256(b"nova-chave-secreta-123").hexdigest())
        self.assertEqual(record["previous_key_fingerprint"], "antiga")
        self.assertNotIn("nova-chave-secreta-123", json.dumps(record))
        self.assertEqual(record["rotations"], 1)
        with self.assertRaises(ValidationError):
            llm.rotate_model_api_key({"provider": "x"}, "curta", "op1")


class TestOperatorWorkbench(unittest.TestCase):
    def _conn(self):
        return sqlite3.connect(":memory:")

    def test_create_and_search(self):
        conn = self._conn()
        note = workbench.create_note_pin(conn, "evidencia", "ev-1", "Phishing no boleto", "O boleto de phishing chegou por e-mail.", "op1")
        note2 = workbench.create_note_pin(conn, "evento", "ev-2", "Outro", "Nada de phishing aqui.", "op1")
        self.assertEqual(note["target_type"], "evidencia")
        found = workbench.search_notes_fulltext(conn, "phishing")
        self.assertEqual(len(found), 2)
        with self.assertRaises(ValidationError):
            workbench.create_note_pin(conn, "invalido", "x", "t", "b")

    def test_link_notes(self):
        conn = self._conn()
        a = workbench.create_note_pin(conn, "caso", "c1", "A", "corpo a")
        b = workbench.create_note_pin(conn, "caso", "c1", "B", "corpo b")
        linked = workbench.link_notes_together(conn, a["id"], b["id"])
        self.assertTrue(linked["linked"])
        with self.assertRaises(ValidationError):
            workbench.link_notes_together(conn, a["id"], a["id"])
        with self.assertRaises(ValidationError):
            workbench.link_notes_together(conn, a["id"], "inexistente")

    def test_search_empty_query(self):
        with self.assertRaises(ValidationError):
            workbench.search_notes_fulltext(self._conn(), "  ")


class TestAcquisitionWorkflow(unittest.TestCase):
    def test_audit_approved(self):
        steps = [
            {"name": "planejamento", "status": "ok", "operator": "op1"},
            {"name": "bloqueio_escrita", "status": "ok", "operator": "op1"},
            {"name": "imagem", "status": "ok", "operator": "op1", "hash": "abc"},
            {"name": "hash", "status": "ok", "operator": "op1", "hash": "abc"},
            {"name": "recibo", "status": "ok", "operator": "op1", "hash": "abc"},
            {"name": "custodia", "status": "ok", "operator": "op1"},
        ]
        result = acq_wf.audit_acquisition_workflow(steps)
        self.assertEqual(result["verdict"], "aprovado")

    def test_audit_rejected(self):
        steps = [
            {"name": "planejamento", "status": "falha", "operator": "op1"},
            {"name": "imagem", "status": "ok", "operator": "op1"},
        ]
        result = acq_wf.audit_acquisition_workflow(steps)
        self.assertEqual(result["verdict"], "reprovado")
        self.assertIn("bloqueio_escrita", result["missing_steps"])
        with self.assertRaises(ValidationError):
            acq_wf.audit_acquisition_workflow([])


class TestDeletionAudit(unittest.TestCase):
    def _conn(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE personal_data (id TEXT, collected_at TEXT, data TEXT)")
        conn.execute("INSERT INTO personal_data VALUES ('a', '2026-01-01T00:00:00+00:00', 'x')")
        conn.execute("INSERT INTO personal_data VALUES ('b', '2026-12-06T00:00:00+00:00', 'y')")
        conn.execute("INSERT INTO personal_data VALUES ('c', 'data-invalida', 'z')")
        conn.commit()
        return conn

    def test_purge(self):
        conn = self._conn()
        result = deletion.purge_expired_personal_data(conn, 30, now=NOW)
        self.assertEqual(result["purged"], 1)
        self.assertEqual(result["purged_ids"], ["a"])
        self.assertEqual(result["skipped_invalid_date"], ["c"])
        remaining = conn.execute("SELECT id FROM personal_data").fetchall()
        self.assertEqual({r[0] for r in remaining}, {"b", "c"})
        self.assertEqual(len(result["proof_hash"]), 64)

    def test_purge_zero_retention(self):
        conn = self._conn()
        result = deletion.purge_expired_personal_data(conn, 0, now=NOW)
        self.assertEqual(result["purged"], 2)


if __name__ == "__main__":
    unittest.main()
