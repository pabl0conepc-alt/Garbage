"""Testes do lote J04 (grupo J — Plataforma).

Fixtures sintéticas em memória, sem rede e sem acesso a disco.
"""

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    assistant_memory as memory,
    chain_of_custody as custody,
    consent_registry as consent,
    dsar,
    evidence_cand_j1 as evidence,
    playbooks,
    plugin_api,
    plugin_sandbox as sandbox,
    report_templates as templates,
    rules_engine as rules,
)

NOW = "2026-12-06T12:00:00Z"
NOW2 = "2026-12-06T13:00:00Z"
NOW3 = "2026-12-07T12:00:00Z"


def _record():
    return custody.create_chain_of_custody_record(
        "item-1", "HD apreendido", "ana", collected_at=NOW, case_id="caso-1"
    )


def _dsar_request(rtype="acesso"):
    req = dsar.open_data_subject_request(
        "titular-1", rtype, received_at="2026-12-01T10:00:00Z", contact="a@b.com"
    )
    dsar.verify_requester_identity(req, method="documento", evidence_hash="abc12345")
    return req


class TestChainOfCustody(unittest.TestCase):
    def test_create_record(self):
        rec = _record()
        self.assertEqual(rec["item_id"], "item-1")
        self.assertEqual(rec["status"], "ativa")
        self.assertEqual(len(rec["events"]), 1)
        self.assertEqual(rec["events"][0]["type"], "coleta")
        self.assertEqual(len(rec["head_hash"]), 64)
        with self.assertRaises(ValidationError):
            custody.create_chain_of_custody_record("", "d", "ana")
        with self.assertRaises(ValidationError):
            custody.create_chain_of_custody_record("i", "d", "ana", collected_at="ontem")

    def test_log_event(self):
        rec = _record()
        ev = custody.log_custody_event(rec, "transferencia", "bruno", "envio ao lab",
                                       timestamp=NOW2, recipient="lab")
        self.assertEqual(ev["type"], "transferencia")
        self.assertEqual(ev["previous_hash"], rec["events"][0]["hash"])
        self.assertEqual(len(rec["events"]), 2)
        with self.assertRaises(ValidationError):
            custody.log_custody_event(rec, "voo", "bruno", "x")
        with self.assertRaises(ValidationError):
            custody.log_custody_event(rec, "analise", "", "x")

    def test_log_event_closes_on_devolucao(self):
        rec = _record()
        custody.log_custody_event(rec, "devolucao", "ana", "devolvido", timestamp=NOW2)
        self.assertEqual(rec["status"], "encerrada")
        with self.assertRaises(ValidationError):
            custody.log_custody_event(rec, "analise", "ana", "x", timestamp=NOW3)

    def test_generate_report(self):
        rec = _record()
        custody.log_custody_event(rec, "analise", "bruno", "perícia", timestamp=NOW2)
        rep = custody.generate_custody_report(rec)
        self.assertEqual(rep["event_count"], 2)
        self.assertEqual(rep["agents"], ["ana", "bruno"])
        self.assertTrue(rep["validation"]["valid"])

    def test_export_signed_json(self):
        rec = _record()
        out = custody.export_custody_chain_json(rec, secret=b"chave-secreta")
        self.assertEqual(out["format"], "garbeige-custody-chain/v1")
        self.assertEqual(len(out["hmac_sha256"]), 64)
        self.assertNotIn("chave-secreta", str(out))
        with self.assertRaises(ValidationError):
            custody.export_custody_chain_json(rec, secret="")

    def test_validate_chain_ok_and_tampered(self):
        rec = _record()
        custody.log_custody_event(rec, "analise", "bruno", "perícia", timestamp=NOW2)
        self.assertTrue(custody.validate_custody_chain(rec)["valid"])
        rec["events"][1]["reason"] = "adulterado"
        result = custody.validate_custody_chain(rec)
        self.assertFalse(result["valid"])
        self.assertTrue(result["problems"])
        self.assertFalse(custody.validate_custody_chain({"events": []})["valid"])

    def test_detect_gap(self):
        rec = _record()
        custody.log_custody_event(rec, "analise", "bruno", "perícia", timestamp="2026-12-09T12:00:00Z")
        gaps = custody.detect_custody_gap(rec, max_gap_seconds=86400)
        self.assertEqual(gaps["gap_count"], 1)
        self.assertEqual(gaps["gaps"][0]["gap_seconds"], 3 * 86400)
        self.assertEqual(custody.detect_custody_gap(rec, max_gap_seconds=10 * 86400)["gap_count"], 0)
        with self.assertRaises(ValidationError):
            custody.detect_custody_gap(rec, max_gap_seconds=0)

    def test_timestamp_event(self):
        rec = _record()
        stamp = custody.timestamp_custody_event(rec["events"][0], authority="tsa-local", timestamp=NOW2)
        self.assertEqual(stamp["event_hash"], rec["events"][0]["hash"])
        self.assertEqual(len(stamp["token"]), 64)
        with self.assertRaises(ValidationError):
            custody.timestamp_custody_event({}, authority="x")

    def test_witness_event(self):
        rec = _record()
        wit = custody.witness_custody_event(rec["events"][0], "carla", timestamp=NOW2)
        self.assertEqual(wit["name"], "carla")
        self.assertEqual(len(rec["events"][0]["witnesses"]), 1)
        with self.assertRaises(ValidationError):
            custody.witness_custody_event(rec["events"][0], "  ")


class TestDsar(unittest.TestCase):
    def test_open_request(self):
        req = dsar.open_data_subject_request("t1", "acesso", received_at="2026-12-01T10:00:00Z")
        self.assertEqual(req["status"], "aberto")
        self.assertEqual(req["deadline"], "2026-12-16T10:00:00Z")
        with self.assertRaises(ValidationError):
            dsar.open_data_subject_request("t1", "apagar_tudo")
        with self.assertRaises(ValidationError):
            dsar.open_data_subject_request("t1", "acesso", contact="nao-email")

    def test_triage(self):
        req = dsar.open_data_subject_request("t1", "eliminacao", received_at=NOW)
        triage = dsar.triage_data_subject_request(req, scope=["a", "b", "c", "d", "e", "f"])
        self.assertEqual(triage["priority"], "alta")
        self.assertEqual(triage["effort"], "alto")
        self.assertEqual(req["status"], "em_triagem")

    def test_fulfill_access(self):
        req = _dsar_request("acesso")
        pkg = dsar.fulfill_access_request(req, {"nome": "Ana", "senha": "segredo123"})
        self.assertEqual(pkg["data"]["nome"], "Ana")
        self.assertEqual(pkg["data"]["senha"], "***presente***")
        self.assertTrue(pkg["sensitive_masked"])
        self.assertEqual(req["status"], "atendido")
        unverified = dsar.open_data_subject_request("t1", "acesso", received_at=NOW)
        with self.assertRaises(ValidationError):
            dsar.fulfill_access_request(unverified, {"nome": "Ana"})

    def test_fulfill_portability_json_and_csv(self):
        req = _dsar_request("portabilidade")
        out = dsar.fulfill_portability_request(req, {"nome": "Ana", "token": "xyz"})
        self.assertEqual(out["format"], "json")
        self.assertIn("Ana", out["content"])
        self.assertNotIn("xyz", out["content"])
        self.assertEqual(len(out["sha256"]), 64)
        req2 = _dsar_request("portabilidade")
        csv = dsar.fulfill_portability_request(req2, {"nome": "Ana"}, fmt="csv")
        self.assertTrue(csv["content"].startswith("categoria,valor"))
        with self.assertRaises(ValidationError):
            dsar.fulfill_portability_request(_dsar_request("portabilidade"), {}, fmt="xml")

    def test_fulfill_erasure(self):
        req = _dsar_request("eliminacao")
        rep = dsar.fulfill_erasure_request(req, ["perfil", "logs", "fiscal"], legal_retention=["fiscal"])
        self.assertEqual(rep["erased_categories"], ["perfil", "logs"])
        self.assertEqual(rep["retained_categories"], ["fiscal"])
        self.assertEqual(rep["erased_count"], 2)

    def test_fulfill_rectification(self):
        req = _dsar_request("correcao")
        current = {"nome": "Ana", "cidade": "Rio"}
        out = dsar.fulfill_rectification_request(req, {"nome": "Ana Maria"}, current_data=current)
        self.assertEqual(current["nome"], "Ana Maria")
        self.assertEqual(out["changes"][0]["old"], "Ana")
        with self.assertRaises(ValidationError):
            dsar.fulfill_rectification_request(_dsar_request("correcao"), {})

    def test_track_deadline(self):
        req = dsar.open_data_subject_request("t1", "acesso", received_at="2026-12-01T10:00:00Z")
        status = dsar.track_dsar_deadline(req, now="2026-12-10T10:00:00Z")
        self.assertEqual(status["days_left"], 6)
        self.assertEqual(status["status"], "dentro_do_prazo")
        late = dsar.track_dsar_deadline(req, now="2026-12-20T10:00:00Z")
        self.assertTrue(late["overdue"])
        self.assertEqual(late["status"], "vencido")
        soon = dsar.track_dsar_deadline(req, now="2026-12-15T10:00:00Z")
        self.assertEqual(soon["status"], "proximo_do_vencimento")

    def test_verify_identity(self):
        req = dsar.open_data_subject_request("t1", "acesso", received_at=NOW)
        ver = dsar.verify_requester_identity(req, method="token_contato", evidence_hash="hash1234")
        self.assertEqual(ver["result"], "verificado")
        self.assertTrue(req["identity_verified"])
        with self.assertRaises(ValidationError):
            dsar.verify_requester_identity(req, method="telepatia")


class TestPluginSandbox(unittest.TestCase):
    def test_enable_sandbox(self):
        policy = sandbox.enable_plugin_sandbox("plug-1", cpu_seconds=30, memory_mb=128, disk_mb=100)
        self.assertTrue(policy["enabled"])
        self.assertEqual(policy["limits"]["cpu_seconds"], 30)
        self.assertEqual(policy["status"], "ativo")
        with self.assertRaises(ValidationError):
            sandbox.enable_plugin_sandbox("plug-1", memory_mb=0)

    def test_set_limits(self):
        limits = sandbox.set_plugin_resource_limits("p1", cpu_seconds=10)
        self.assertEqual(limits["memory_mb"], 256)  # padrão
        with self.assertRaises(ValidationError):
            sandbox.set_plugin_resource_limits("p1", disk_mb=-5)

    def test_monitor_resources(self):
        limits = {"cpu_seconds": 60, "memory_mb": 256, "disk_mb": 512}
        ok = sandbox.monitor_plugin_resources("p1", {"cpu_seconds": 10, "memory_mb": 50, "disk_mb": 10}, limits)
        self.assertEqual(ok["status"], "ok")
        warn = sandbox.monitor_plugin_resources("p1", {"cpu_seconds": 55, "memory_mb": 50, "disk_mb": 10}, limits)
        self.assertEqual(warn["status"], "alerta")
        over = sandbox.monitor_plugin_resources("p1", {"cpu_seconds": 61, "memory_mb": 50, "disk_mb": 10}, limits)
        self.assertEqual(over["status"], "excedido")
        self.assertTrue(over["should_kill"])

    def test_kill_process_registry(self):
        procs = {1234: {"plugin_id": "p1", "status": "rodando"}}
        out = sandbox.kill_plugin_process(1234, procs)
        self.assertTrue(out["killed"])
        self.assertEqual(procs[1234]["status"], "encerrado")
        with self.assertRaises(ValidationError):
            sandbox.kill_plugin_process(9999, procs)
        with self.assertRaises(ValidationError):
            sandbox.kill_plugin_process(1, procs)

    def test_quarantine_and_release(self):
        registry = {}
        q = sandbox.quarantine_plugin("p1", reason="comportamento suspeito", registry=registry)
        self.assertEqual(registry["p1"]["status"], "quarentena")
        rel = sandbox.release_plugin_from_quarantine("p1", reviewed_by="ana", registry=registry)
        self.assertEqual(rel["status"], "ativo")
        self.assertEqual(rel["released_by"], "ana")
        with self.assertRaises(ValidationError):
            sandbox.release_plugin_from_quarantine("p1", reviewed_by="ana", registry=registry)
        with self.assertRaises(ValidationError):
            sandbox.quarantine_plugin("p1", reason="  ")

    def test_filesystem_policy(self):
        policy = sandbox.sandbox_plugin_filesystem(
            "p1", ["/srv/garbeige/plugins/p1/data"], base_dir="/srv/garbeige/plugins"
        )
        self.assertIn("/srv/garbeige/plugins/p1/data", policy["allowed_dirs"])
        with self.assertRaises(ValidationError):
            sandbox.sandbox_plugin_filesystem("p1", ["/etc/passwd"], base_dir="/srv/garbeige/plugins")
        with self.assertRaises(ValidationError):
            sandbox.sandbox_plugin_filesystem("p1", ["relativo"], base_dir="/srv/garbeige/plugins")
        with self.assertRaises(ValidationError):
            sandbox.sandbox_plugin_filesystem("p1", [], base_dir="/srv/garbeige/plugins")

    def test_network_policy(self):
        policy = sandbox.limit_plugin_network_access("p1", ["api.exemplo.com"])
        self.assertTrue(policy["network_allowed"])
        denied = sandbox.limit_plugin_network_access("p1")
        self.assertFalse(denied["network_allowed"])
        self.assertEqual(denied["default_policy"], "deny")
        with self.assertRaises(ValidationError):
            sandbox.limit_plugin_network_access("p1", ["https://api.exemplo.com"])


class TestReportTemplates(unittest.TestCase):
    SECTIONS = [
        {"title": "Resumo", "body": "Caso {{caso_id}} analisado por {{operador}}."},
        {"title": "Achados", "body": "Total: {{total}}."},
    ]

    def test_create_template(self):
        tpl = templates.create_report_template("Padrão", self.SECTIONS, variables=["total"])
        self.assertEqual(tpl["version"], 1)
        self.assertIn("total", tpl["variables"])
        self.assertIn("caso_id", tpl["variables"])
        with self.assertRaises(ValidationError):
            templates.create_report_template("X", [{"title": "A", "body": "{{inexistente}}"}])
        with self.assertRaises(ValidationError):
            templates.create_report_template("X", [])

    def test_clone_template(self):
        tpl = templates.create_report_template("Padrão", self.SECTIONS, variables=["total"])
        clone = templates.clone_report_template(tpl)
        self.assertNotEqual(clone["id"], tpl["id"])
        self.assertIn("cópia", clone["name"])
        clone["sections"][0]["title"] = "Outro"
        self.assertEqual(tpl["sections"][0]["title"], "Resumo")

    def test_validate_template(self):
        tpl = templates.create_report_template("Padrão", self.SECTIONS, variables=["total"])
        self.assertTrue(templates.validate_report_template(tpl)["valid"])
        bad = {"name": "X", "sections": [{"title": "A", "body": "{{fantasma}}"}], "variables": []}
        result = templates.validate_report_template(bad)
        self.assertFalse(result["valid"])

    def test_apply_template(self):
        tpl = templates.create_report_template("Padrão", self.SECTIONS, variables=["total"])
        draft = templates.apply_report_template(
            tpl, {"caso_id": "c1", "operador": "ana", "total": 3}
        )
        self.assertEqual(draft["status"], "rascunho")
        self.assertIn("c1", draft["sections"][0]["body"])
        self.assertEqual(draft["missing_variables"], [])
        draft2 = templates.apply_report_template(tpl, {"caso_id": "c1", "operador": "ana"})
        self.assertIn("total", draft2["missing_variables"])
        self.assertIn("{{total}}", draft2["sections"][1]["body"])

    def test_cover_page(self):
        cover = templates.create_report_cover_page("Relatório X", classification="confidencial", case_id="c1")
        self.assertEqual(cover["classification"], "confidencial")
        with self.assertRaises(ValidationError):
            templates.create_report_cover_page("T", classification="ultra-secreto")
        with self.assertRaises(ValidationError):
            templates.create_report_cover_page("  ")

    def test_table_of_contents(self):
        toc = templates.add_table_of_contents([{"title": "A"}, {"title": "B", "level": 2}])
        self.assertEqual(toc[0]["page"], 1)
        self.assertEqual(toc[1]["level"], 2)
        self.assertEqual(toc[1]["page"], 2)
        with self.assertRaises(ValidationError):
            templates.add_table_of_contents([])

    def test_figure_caption(self):
        state: dict = {}
        first = templates.add_figure_caption(state, "Gráfico de timeline")
        second = templates.add_figure_caption(state, "Mapa de rede", title="Rede")
        self.assertEqual(first["caption"], "Figura 1: Gráfico de timeline")
        self.assertEqual(second["number"], 2)
        with self.assertRaises(ValidationError):
            templates.add_figure_caption(state, "  ")

    def test_table_caption(self):
        state: dict = {}
        cap = templates.add_table_caption(state, "Indicadores por host")
        self.assertEqual(cap["caption"], "Tabela 1: Indicadores por host")
        self.assertEqual(state["table_count"], 1)


class TestPlaybooks(unittest.TestCase):
    STEPS = [
        {"id": "s1", "action": "coletar"},
        {"id": "s2", "action": "analisar", "depends_on": ["s1"]},
    ]

    def test_create_playbook(self):
        pb = playbooks.create_investigation_playbook("PB1", self.STEPS, exit_conditions=["fim"])
        self.assertEqual(pb["status"], "criado")
        self.assertEqual(pb["on_error"], "stop")
        with self.assertRaises(ValidationError):
            playbooks.create_investigation_playbook("X", [{"id": "s1", "action": "a"}, {"id": "s1", "action": "b"}])
        with self.assertRaises(ValidationError):
            playbooks.create_investigation_playbook("X", [{"id": "s1", "action": "a", "depends_on": ["fantasma"]},
                                                           {"id": "s2", "action": "b"}])

    def test_run_playbook(self):
        pb = playbooks.create_investigation_playbook("PB1", self.STEPS)
        run = playbooks.run_playbook(pb, {"coletar": lambda s: "ok-coleta", "analisar": lambda s: 42})
        self.assertEqual(run["status"], "concluido")
        self.assertEqual(run["step_results"][1]["result"], 42)
        self.assertEqual(pb["status"], "concluido")

    def test_run_playbook_stops_on_error(self):
        pb = playbooks.create_investigation_playbook("PB1", self.STEPS)

        def boom(step):
            raise RuntimeError("falhou")

        run = playbooks.run_playbook(pb, {"coletar": boom, "analisar": lambda s: 1})
        self.assertEqual(run["status"], "falhou")
        self.assertEqual(len(run["step_results"]), 1)

    def test_run_playbook_skips_unsatisfied_dependency(self):
        pb = playbooks.create_investigation_playbook(
            "PB1", self.STEPS, on_error="continue")
        run = playbooks.run_playbook(pb, {"coletar": lambda s: (_ for _ in ()).throw(RuntimeError("x")),
                                          "analisar": lambda s: 1})
        self.assertEqual(run["step_results"][1]["status"], "pulado")

    def test_pause_resume_abort(self):
        pb = playbooks.create_investigation_playbook("PB1", self.STEPS)
        run = {"id": "r1", "status": "em_execucao", "step_results": [], "next_step": 1}
        paused = playbooks.pause_playbook(run)
        self.assertEqual(paused["status"], "pausado")
        resumed = playbooks.resume_playbook(
            pb, run, {"coletar": lambda s: "c", "analisar": lambda s: "a"})
        self.assertEqual(resumed["status"], "concluido")
        run2 = {"id": "r2", "status": "em_execucao", "step_results": [{"step_id": "s1", "status": "ok"}], "next_step": 1}
        aborted = playbooks.abort_playbook(run2, reason="sem base legal")
        self.assertEqual(aborted["status"], "abortado")
        self.assertEqual(aborted["partial_steps"], 1)
        with self.assertRaises(ValidationError):
            playbooks.pause_playbook({"status": "concluido"})
        with self.assertRaises(ValidationError):
            playbooks.abort_playbook(run2, reason="de novo")

    def test_clone_playbook(self):
        pb = playbooks.create_investigation_playbook("PB1", self.STEPS)
        clone = playbooks.clone_playbook(pb, new_name="PB2")
        self.assertNotEqual(clone["id"], pb["id"])
        self.assertEqual(clone["name"], "PB2")
        self.assertEqual(clone["runs"], [])

    def test_validate_playbook(self):
        pb = playbooks.create_investigation_playbook("PB1", self.STEPS)
        self.assertTrue(playbooks.validate_playbook(pb)["valid"])
        bad = {"name": "X", "steps": [{"id": "s1"}], "on_error": "stop"}
        self.assertFalse(playbooks.validate_playbook(bad)["valid"])


class TestPluginApi(unittest.TestCase):
    def test_declare_capability(self):
        registry: dict = {}
        cap = plugin_api.declare_plugin_capability("p1", "exportar_pdf", description="Exporta PDF", registry=registry)
        self.assertEqual(cap["status"], "ativa")
        self.assertIn(("p1", "exportar_pdf"), registry["capabilities"])
        with self.assertRaises(ValidationError):
            plugin_api.declare_plugin_capability("p1", "Exportar-PDF", registry=registry)
        with self.assertRaises(ValidationError):
            plugin_api.declare_plugin_capability("p1", "exportar_pdf", registry=registry)

    def test_declare_permission(self):
        perm = plugin_api.declare_plugin_permission("p1", "rede", justification="consulta API pública")
        self.assertEqual(perm["status"], "declarada")
        with self.assertRaises(ValidationError):
            plugin_api.declare_plugin_permission("p1", "root_total", justification="x")
        with self.assertRaises(ValidationError):
            plugin_api.declare_plugin_permission("p1", "rede", justification="")

    def test_request_permission(self):
        req = plugin_api.request_plugin_permission("p1", "rede", requested_by="ana")
        self.assertEqual(req["status"], "pendente")
        with self.assertRaises(ValidationError):
            plugin_api.request_plugin_permission("p1", "rede", requested_by="")

    def test_revoke_permission(self):
        registry: dict = {}
        plugin_api.declare_plugin_permission("p1", "rede", justification="x", registry=registry)
        registry["permissions"][("p1", "rede")]["status"] = "concedida"
        revoked = plugin_api.revoke_plugin_permission("p1", "rede", registry=registry, reason="abuso")
        self.assertEqual(revoked["status"], "revogada")
        with self.assertRaises(ValidationError):
            plugin_api.revoke_plugin_permission("p1", "rede", registry=registry)
        plain = plugin_api.revoke_plugin_permission("p1", "filesystem")
        self.assertEqual(plain["status"], "revogada")

    def test_audit_permission_use(self):
        log = [
            {"plugin_id": "p1", "scope": "rede", "action": "get", "at": NOW, "granted": True},
            {"plugin_id": "p1", "scope": "rede", "action": "get", "at": NOW2, "granted": False, "had_permission": False},
            {"plugin_id": "p2", "scope": "rede", "action": "get", "at": NOW, "granted": True},
        ]
        audit = plugin_api.audit_plugin_permission_use("p1", log)
        self.assertEqual(audit["total_uses"], 2)
        self.assertEqual(audit["scopes"][0]["denied"], 1)
        self.assertEqual(len(audit["unauthorized_uses"]), 1)

    def test_document_api(self):
        registry: dict = {}
        plugin_api.declare_plugin_capability("p1", "exportar_pdf", registry=registry)
        plugin_api.deprecate_plugin_api("api_antiga", replacement="api_nova", registry=registry)
        doc = plugin_api.document_plugin_api(registry)
        self.assertIn("exportar_pdf", doc)
        self.assertIn("rede", doc)
        self.assertIn("api_antiga", doc)
        with self.assertRaises(ValidationError):
            plugin_api.document_plugin_api([])  # type: ignore[arg-type]

    def test_deprecate_api(self):
        rec = plugin_api.deprecate_plugin_api("api_antiga", replacement="api_nova", since="2.0")
        self.assertEqual(rec["status"], "obsoleta")
        with self.assertRaises(ValidationError):
            plugin_api.deprecate_plugin_api("mesma_api", replacement="mesma_api")


class TestRulesEngine(unittest.TestCase):
    COND = {"field": "severity", "operator": "eq", "value": "critica"}
    ACTION = {"type": "escalar", "params": {"para": "soc"}}

    def test_create_rule(self):
        rule = rules.create_automation_rule("Crítica", self.COND, self.ACTION)
        self.assertFalse(rule["enabled"])
        self.assertEqual(rule["status"], "desativada")
        with self.assertRaises(ValidationError):
            rules.create_automation_rule("X", {"field": "s", "operator": "~=", "value": 1}, self.ACTION)
        with self.assertRaises(ValidationError):
            rules.create_automation_rule("X", self.COND, {"type": "explodir"})

    def test_evaluate_rule(self):
        rule = rules.create_automation_rule("Crítica", self.COND, self.ACTION)
        rules.enable_automation_rule(rule)
        hit = rules.evaluate_automation_rule(rule, {"severity": "critica"})
        self.assertTrue(hit["matched"])
        self.assertEqual(hit["action"]["type"], "escalar")
        miss = rules.evaluate_automation_rule(rule, {"severity": "baixa"})
        self.assertFalse(miss["matched"])
        rules.disable_automation_rule(rule)
        self.assertFalse(rules.evaluate_automation_rule(rule, {"severity": "critica"})["matched"])

    def test_evaluate_combined_and_operators(self):
        cond = {"all": [
            {"field": "severity", "operator": "eq", "value": "alta"},
            {"field": "count", "operator": "gt", "value": 5},
        ]}
        rule = rules.create_automation_rule("Combo", cond, self.ACTION)
        rules.enable_automation_rule(rule)
        self.assertTrue(rules.evaluate_automation_rule(rule, {"severity": "alta", "count": 9})["matched"])
        self.assertFalse(rules.evaluate_automation_rule(rule, {"severity": "alta", "count": 2})["matched"])
        regex_rule = rules.create_automation_rule(
            "Regex", {"field": "host", "operator": "regex", "value": r"^web-\d+$"}, self.ACTION)
        rules.enable_automation_rule(regex_rule)
        self.assertTrue(rules.evaluate_automation_rule(regex_rule, {"host": "web-12"})["matched"])

    def test_list_rules(self):
        store: dict = {}
        r1 = rules.create_automation_rule("A", self.COND, self.ACTION, store=store)
        rules.create_automation_rule("B", self.COND, self.ACTION, store=store)
        rules.enable_automation_rule(r1)
        all_rules = rules.list_automation_rules(store)
        self.assertEqual(len(all_rules), 2)
        self.assertEqual(all_rules[0]["name"], "A")
        self.assertEqual(len(rules.list_automation_rules(store, enabled_only=True)), 1)

    def test_enable_disable(self):
        rule = rules.create_automation_rule("X", self.COND, self.ACTION)
        rules.enable_automation_rule(rule)
        self.assertEqual(rule["status"], "ativa")
        rules.disable_automation_rule(rule)
        self.assertFalse(rule["enabled"])
        bad = {"condition": {"field": "s", "operator": "??", "value": 1}}
        with self.assertRaises(ValidationError):
            rules.enable_automation_rule(bad)

    def test_dry_run(self):
        rule = rules.create_automation_rule("Crítica", self.COND, self.ACTION)
        result = rules.test_automation_rule(rule, [
            {"severity": "critica"}, {"severity": "baixa"}, {"severity": "critica"},
        ])
        self.assertEqual(result["matches"], 2)
        self.assertEqual(result["matched_indexes"], [0, 2])
        self.assertTrue(result["dry_run"])
        self.assertEqual(rule["match_count"], 0)  # dry-run não executa nem conta

    def test_version_and_revert(self):
        rule = rules.create_automation_rule("X", self.COND, self.ACTION)
        snap = rules.version_automation_rule(rule)
        self.assertEqual(snap["version"], 1)
        rule["condition"] = {"field": "severity", "operator": "eq", "value": "baixa"}
        reverted = rules.version_automation_rule(rule, revert_to=0)
        self.assertEqual(reverted["action"], "revert")
        self.assertEqual(rule["condition"]["value"], "critica")
        with self.assertRaises(ValidationError):
            rules.version_automation_rule(rule, revert_to=99)


class TestConsentRegistry(unittest.TestCase):
    def test_record_consent(self):
        rec = consent.record_consent("t1", "newsletter", scope=["email"], method="formulario",
                                     granted_at="2026-01-01", expires_at="2027-01-01")
        self.assertEqual(rec["status"], "ativo")
        self.assertEqual(rec["scope"], ["email"])
        with self.assertRaises(ValidationError):
            consent.record_consent("t1", "newsletter", granted_at="2026-01-01", expires_at="2025-01-01")
        with self.assertRaises(ValidationError):
            consent.record_consent("", "newsletter")

    def test_withdraw_consent(self):
        rec = consent.record_consent("t1", "newsletter")
        out = consent.withdraw_consent(rec, reason="não quero mais")
        self.assertEqual(out["status"], "revogado")
        self.assertTrue(out["use_blocked"])
        with self.assertRaises(ValidationError):
            consent.withdraw_consent(rec)

    def test_check_status(self):
        store: dict = {}
        rec = consent.record_consent("t1", "newsletter", granted_at="2026-01-01",
                                     expires_at="2027-01-01", store=store)
        ok = consent.check_consent_status(store["consents"], "t1", "newsletter", now="2026-06-01")
        self.assertTrue(ok["valid"])
        missing = consent.check_consent_status(store["consents"], "t1", "marketing", now="2026-06-01")
        self.assertFalse(missing["valid"])
        expired = consent.check_consent_status(store["consents"], "t1", "newsletter", now="2028-01-01")
        self.assertEqual(expired["reason"], "consentimento expirado")
        consent.withdraw_consent(rec)
        revoked = consent.check_consent_status(store["consents"], "t1", "newsletter", now="2026-06-01")
        self.assertEqual(revoked["reason"], "consentimento revogado")

    def test_renew_reminder(self):
        rec = consent.record_consent("t1", "newsletter", granted_at="2026-01-01", expires_at="2027-06-01")
        rem = consent.renew_consent_reminder(rec, days_before=30)
        self.assertEqual(rem["remind_at"], "2027-05-02T00:00:00Z")
        self.assertEqual(len(rec["reminders"]), 1)
        consent.withdraw_consent(rec)
        with self.assertRaises(ValidationError):
            consent.renew_consent_reminder(rec)

    def test_log_evidence(self):
        rec = consent.record_consent("t1", "newsletter")
        ev = consent.log_consent_evidence(rec, "formulário assinado em 2026-01-01")
        self.assertEqual(len(ev["sha256"]), 64)
        self.assertNotIn("formulário", str(ev["sha256"]))
        self.assertEqual(len(rec["evidence"]), 1)
        with self.assertRaises(ValidationError):
            consent.log_consent_evidence(rec, "")

    def test_list_history(self):
        store: dict = {}
        consent.record_consent("t1", "newsletter", granted_at="2026-01-01", store=store)
        consent.record_consent("t1", "marketing", granted_at="2026-03-01", store=store)
        consent.record_consent("t2", "newsletter", granted_at="2026-02-01", store=store)
        history = consent.list_consent_history(store["consents"], "t1")
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["purpose"], "marketing")  # mais recente primeiro


class TestEvidence(unittest.TestCase):
    def test_photograph_item(self):
        photo = evidence.photograph_evidence_item("item-1", b"fake-jpeg-bytes", photographer="ana")
        self.assertEqual(photo["size_bytes"], 15)
        self.assertEqual(len(photo["sha256"]), 64)
        with self.assertRaises(ValidationError):
            evidence.photograph_evidence_item("item-1", b"", photographer="ana")
        with self.assertRaises(ValidationError):
            evidence.photograph_evidence_item("item-1", b"x", photographer="")

    def test_label_item(self):
        label = evidence.label_evidence_item("item-1", case_id="caso-1")
        self.assertRegex(label["label"], r"^EV-[A-Z0-9]{4}-[A-Z0-9]{4}-\d{2}$")
        same = evidence.label_evidence_item("item-1")
        self.assertEqual(same["label"], label["label"])  # determinístico
        with self.assertRaises(ValidationError):
            evidence.label_evidence_item("item-1", prefix="ev")

    def test_link_and_unlink(self):
        ev = {"id": "ev-1", "item_id": "item-1"}
        link = evidence.link_evidence_to_case(ev, "caso-1", role="principal", linked_by="ana")
        self.assertEqual(link["role"], "principal")
        with self.assertRaises(ValidationError):
            evidence.link_evidence_to_case(ev, "caso-1", role="outro", linked_by="ana")
        removed = evidence.unlink_evidence_from_case(ev, "caso-1", reason="caso arquivado")
        self.assertEqual(removed["case_id"], "caso-1")
        self.assertEqual(ev["cases"], [])
        with self.assertRaises(ValidationError):
            evidence.unlink_evidence_from_case(ev, "caso-1", reason="x")

    def test_clone_for_analysis(self):
        ev = {"id": "ev-1", "item_id": "item-1", "sha256": "a" * 64, "cases": []}
        clone = evidence.clone_evidence_for_analysis(ev, analyst="bruno")
        self.assertEqual(clone["kind"], "copia_trabalho")
        self.assertEqual(clone["source_id"], "ev-1")
        self.assertEqual(clone["sha256"], "a" * 64)
        self.assertNotEqual(clone["id"], "ev-1")
        self.assertEqual(len(ev["working_copies"]), 1)
        with self.assertRaises(ValidationError):
            evidence.clone_evidence_for_analysis({"id": "ev-2"}, analyst="bruno")

    def test_verify_working_copy(self):
        original = {"id": "ev-1", "sha256": "a" * 64}
        good = {"id": "ev-9", "source_id": "ev-1", "sha256": "a" * 64}
        self.assertTrue(evidence.verify_working_copy(original, good)["valid"])
        bad = {"id": "ev-9", "source_id": "ev-1", "sha256": "b" * 64}
        result = evidence.verify_working_copy(original, bad)
        self.assertFalse(result["valid"])
        orphan = {"id": "ev-9", "source_id": "ev-2", "sha256": "a" * 64}
        self.assertFalse(evidence.verify_working_copy(original, orphan)["valid"])


class TestAssistantMemory(unittest.TestCase):
    CONTEXTS = [
        {"case_id": "c1", "title": "Phishing bancário", "summary": "e-mails de phishing com anexo malicioso"},
        {"case_id": "c2", "title": "Ransomware", "summary": "criptografia de arquivos em servidor"},
    ]

    def test_remember_preference(self):
        store: dict = {}
        pref = memory.remember_operator_preference("ana", "idioma", "pt-BR", store=store)
        self.assertEqual(pref["value"], "pt-BR")
        self.assertEqual(store["preferences"]["ana"]["idioma"]["value"], "pt-BR")
        secret = memory.remember_operator_preference("ana", "api_token", "segredo", store=store)
        self.assertEqual(secret["value"], "***presente***")
        with self.assertRaises(ValidationError):
            memory.remember_operator_preference("", "k", "v")

    def test_recall_context(self):
        results = memory.recall_relevant_case_context("e-mails de phishing", self.CONTEXTS)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["case_id"], "c1")
        self.assertIn("phishing", results[0]["matched_keywords"])
        self.assertEqual(memory.recall_relevant_case_context("assunto sem relação", self.CONTEXTS), [])
        with self.assertRaises(ValidationError):
            memory.recall_relevant_case_context("   ", self.CONTEXTS)

    def test_forget_context(self):
        store = {"contexts": [dict(c) for c in self.CONTEXTS]}
        out = memory.forget_case_context("c1", store)
        self.assertEqual(out["removed_contexts"], 1)
        self.assertEqual(len(store["contexts"]), 1)
        with self.assertRaises(ValidationError):
            memory.forget_case_context("c1", store)

    def test_summarize_conversation(self):
        messages = [
            {"author": "ana", "text": "Analise o phishing bancário recebido hoje"},
            {"author": "muse", "text": "O phishing bancário usa anexo malicioso"},
            {"author": "ana", "text": "Obrigada, vou arquivar o caso"},
        ]
        summary = memory.summarize_conversation(messages)
        self.assertEqual(summary["message_count"], 3)
        self.assertEqual(summary["by_author"]["ana"], 2)
        self.assertTrue(any(t["keyword"] == "phishing" for t in summary["topics"]))
        with self.assertRaises(ValidationError):
            memory.summarize_conversation([])

    def test_export_log(self):
        messages = [
            {"author": "ana", "text": "oi", "meta": {"api_token": "segredo"}},
            {"author": "muse", "text": "olá"},
        ]
        out = memory.export_conversation_log(messages, operator="ana")
        self.assertEqual(out["message_count"], 2)
        self.assertNotIn("segredo", out["content"])
        self.assertEqual(len(out["sha256"]), 64)
        texto = memory.export_conversation_log(messages, fmt="texto")
        self.assertIn("ana: oi", texto["content"])
        with self.assertRaises(ValidationError):
            memory.export_conversation_log(messages, fmt="pdf")


if __name__ == "__main__":
    unittest.main()
