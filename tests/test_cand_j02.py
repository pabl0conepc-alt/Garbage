"""Testes do lote J02 (grupo J — Plataforma): workspace, orquestração,
visualizações, registros LGPD e agente.

Fixtures sintéticas em memória; nenhuma requisição de rede. As funções
deste lote são locais (SQLite em memória ou SVG), então os testes usam
``sqlite3.connect(":memory:")`` e arquivos temporários.
"""

import json
import sqlite3
import tempfile
import unittest
from datetime import date
from pathlib import Path

from garbage_intel.errors import ValidationError
from garbage_intel.modules import ai_agent_cand_j1 as agent
from garbage_intel.modules import lgpd_records as lgpd
from garbage_intel.modules import orchestration as orch
from garbage_intel.modules import visualizations as viz
from garbage_intel.modules import workspace_cand_j1 as ws


def memdb() -> sqlite3.Connection:
    """Devolve uma conexão SQLite em memória."""
    return sqlite3.connect(":memory:")


ROWS = [
    {"id": 1, "type": "ioc", "origin": "feed", "value": "1.2.3.4",
     "date": "2026-12-01"},
    {"id": 2, "type": "ioc", "origin": "manual", "value": "evil.example",
     "date": "2026-12-02"},
    {"id": 3, "type": "entity", "origin": "feed", "value": "ACME",
     "date": "2026-12-03"},
]


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.conn = memdb()

    def tearDown(self):
        self.conn.close()

    def test_create_and_apply_saved_view(self):
        view = ws.create_saved_view(
            self.conn, "só iocs", [{"field": "type", "operator": "eq",
                                    "value": "ioc"}], ["id", "value"],
            owner="pablo")
        self.assertEqual(view["name"], "só iocs")
        out = ws.apply_saved_view(self.conn, "só iocs", ROWS)
        self.assertEqual([r["id"] for r in out], [1, 2])
        self.assertEqual(set(out[0]), {"id", "value"})

    def test_create_saved_view_duplicate_and_bad_filter(self):
        ws.create_saved_view(self.conn, "v1", [], [])
        with self.assertRaises(ValidationError):
            ws.create_saved_view(self.conn, "v1", [], [])
        with self.assertRaises(ValidationError):
            ws.create_saved_view(self.conn, "v2",
                                 [{"field": "type", "operator": "nope",
                                   "value": 1}], [])
        with self.assertRaises(ValidationError):
            ws.apply_saved_view(self.conn, "inexistente", ROWS)

    def test_share_saved_view(self):
        ws.create_saved_view(self.conn, "v1", [], [])
        shared = ws.share_saved_view(self.conn, "v1", "ana")
        self.assertEqual(shared["operator"], "ana")
        with self.assertRaises(ValidationError):
            ws.share_saved_view(self.conn, "v1", "ana")
        with self.assertRaises(ValidationError):
            ws.share_saved_view(self.conn, "sem-view", "ana")

    def test_toggle_dark_light_theme(self):
        self.assertEqual(ws.toggle_dark_light_theme({})["theme"], "escuro")
        self.assertEqual(
            ws.toggle_dark_light_theme({"theme": "escuro"})["theme"], "claro")
        with self.assertRaises(ValidationError):
            ws.toggle_dark_light_theme({"theme": "roxo"})

    def test_set_density_preference(self):
        self.assertEqual(ws.set_density_preference({}, "compacta")["density"],
                         "compacta")
        self.assertEqual(ws.set_density_preference({}, "compact")["density"],
                         "compacta")
        with self.assertRaises(ValidationError):
            ws.set_density_preference({}, "gigante")

    def test_register_and_list_keyboard_shortcuts(self):
        ws.register_keyboard_shortcut(self.conn, "Ctrl+K", "buscar")
        ws.register_keyboard_shortcut(self.conn, "Ctrl+S", "salvar",
                                      context="editor")
        all_shortcuts = ws.list_keyboard_shortcuts(self.conn)
        self.assertEqual(len(all_shortcuts), 2)
        editor = ws.list_keyboard_shortcuts(self.conn, context="editor")
        self.assertEqual([s["action"] for s in editor], ["salvar"])
        with self.assertRaises(ValidationError):
            ws.register_keyboard_shortcut(self.conn, "Ctrl+K", "buscar")

    def test_create_quick_filter(self):
        quick = ws.create_quick_filter(self.conn, "só feed", "origin",
                                       "feed")
        self.assertEqual(quick["operator"], "eq")
        with self.assertRaises(ValidationError):
            ws.create_quick_filter(self.conn, "só feed", "origin", "feed")
        with self.assertRaises(ValidationError):
            ws.create_quick_filter(self.conn, "outro", "origin", "x",
                                   operator="entre")

    def test_build_faceted_search(self):
        result = ws.build_faceted_search(ROWS, query="evil")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["facets"]["type"], {"ioc": 1})
        result = ws.build_faceted_search(ROWS, filters={"origin": "feed"})
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["facets"]["origin"], {"feed": 2})
        with self.assertRaises(ValidationError):
            ws.build_faceted_search("não é lista")

    def test_preview_file_inline(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nota.txt"
            target.write_text("olá mundo\n" * 10, encoding="utf-8")
            preview = ws.preview_file_inline(target)
            self.assertIn("olá mundo", preview["preview"])
            self.assertFalse(preview["is_binary"])
            self.assertFalse(preview["truncated"])
            binary = Path(tmp) / "bin.dat"
            binary.write_bytes(b"\x00\x01\x02")
            self.assertTrue(ws.preview_file_inline(binary)["is_binary"])
            with self.assertRaises(ValidationError):
                ws.preview_file_inline(Path(tmp) / "falta.txt")

    def test_compare_items_side_by_side(self):
        result = ws.compare_items_side_by_side({"a": 1, "b": 2},
                                               {"a": 1, "b": 3, "c": 4})
        self.assertEqual(result["different"]["b"], {"left": 2, "right": 3})
        self.assertEqual(result["only_in_right"], {"c": 4})
        self.assertFalse(result["equal"])
        text = ws.compare_items_side_by_side("x\ny\n", "x\nz\n")
        self.assertIn("-y", text["diff"])
        self.assertIn("+z", text["diff"])
        self.assertTrue(ws.compare_items_side_by_side(1, 1)["equal"])

    def test_export_view_as_csv(self):
        csv_text = ws.export_view_as_csv(ROWS, ["id", "type"])
        self.assertTrue(csv_text.startswith("id,type"))
        self.assertIn("1,ioc", csv_text)
        with self.assertRaises(ValidationError):
            ws.export_view_as_csv([{"id": 1}, "não é dict"])

    def test_export_view_as_json(self):
        data = json.loads(ws.export_view_as_json(ROWS, ["id"]))
        self.assertEqual(data, [{"id": 1}, {"id": 2}, {"id": 3}])

    def test_print_friendly_view(self):
        html_doc = ws.print_friendly_view("Relatório", ROWS, ["id", "value"])
        self.assertIn("<h1>Relatório</h1>", html_doc)
        self.assertIn("evil.example", html_doc)
        self.assertNotIn("<script", html_doc)
        with self.assertRaises(ValidationError):
            ws.print_friendly_view("", ROWS)

    def test_collapse_expand_section(self):
        state = ws.collapse_expand_section(self.conn, "painel-iocs", True)
        self.assertTrue(state["collapsed"])
        state = ws.collapse_expand_section(self.conn, "painel-iocs", False)
        self.assertFalse(state["collapsed"])
        with self.assertRaises(ValidationError):
            ws.collapse_expand_section(self.conn, "painel-iocs", "sim")

    def test_set_workspace_language(self):
        result = ws.set_workspace_language(self.conn, "pablo", "en")
        self.assertEqual(result["language"], "en")
        with self.assertRaises(ValidationError):
            ws.set_workspace_language(self.conn, "pablo", "jp")

    def test_create_custom_column(self):
        column = ws.create_custom_column(self.conn, "dobro", "valor * 2")
        self.assertEqual(column["fields"], ["valor"])
        with self.assertRaises(ValidationError):
            ws.create_custom_column(self.conn, "dobro", "valor * 2")
        with self.assertRaises(ValidationError):
            ws.create_custom_column(self.conn, "ruim", "__import__('os')")
        with self.assertRaises(ValidationError):
            ws.create_custom_column(self.conn, "ruim", "a +")
        with self.assertRaises(ValidationError):
            ws.create_custom_column(self.conn, "1nome", "a + 1")


class OrchestrationTest(unittest.TestCase):
    def setUp(self):
        self.conn = memdb()

    def tearDown(self):
        self.conn.close()

    def _workflow(self, name="fluxo-a"):
        return orch.define_workflow_dag(self.conn, name, [
            {"id": "coletar", "action": "log",
             "params": {"message": "coletado"}},
            {"id": "analisar", "action": "set",
             "depends_on": ["coletar"], "params": {"key": "score",
                                                    "value": 7}},
            {"id": "relatar", "action": "noop",
             "depends_on": ["analisar"]},
        ])

    def test_create_and_list_event_triggers(self):
        trigger = orch.create_event_trigger(self.conn, "novo-ioc",
                                            "enriquecer")
        self.assertTrue(trigger["enabled"])
        self.assertEqual(len(orch.list_event_triggers(self.conn)), 1)
        self.assertEqual(
            len(orch.list_event_triggers(self.conn, event="outro")), 0)
        with self.assertRaises(ValidationError):
            orch.create_event_trigger(self.conn, "", "x")

    def test_define_workflow_dag_validates(self):
        flow = self._workflow()
        self.assertEqual([s["id"] for s in flow["steps"]],
                         ["coletar", "analisar", "relatar"])
        with self.assertRaises(ValidationError):
            orch.define_workflow_dag(self.conn, "ciclo", [
                {"id": "a", "action": "noop", "depends_on": ["b"]},
                {"id": "b", "action": "noop", "depends_on": ["a"]},
            ])
        with self.assertRaises(ValidationError):
            orch.define_workflow_dag(self.conn, "dep-falta", [
                {"id": "a", "action": "noop", "depends_on": ["fantasma"]},
            ])
        with self.assertRaises(ValidationError):
            orch.define_workflow_dag(self.conn, "fluxo-a", [
                {"id": "x", "action": "noop"},
            ])

    def test_execute_workflow_step(self):
        flow = self._workflow()
        result = orch.execute_workflow_step(flow, "coletar", {})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["context"]["log"], ["coletado"])
        result = orch.execute_workflow_step(flow, "analisar",
                                            result["context"])
        self.assertEqual(result["context"]["score"], 7)
        with self.assertRaises(ValidationError):
            orch.execute_workflow_step(flow, "inexistente", {})
        bad = orch.define_workflow_dag(self.conn, "sem-handler", [
            {"id": "s1", "action": "acao-desconhecida"},
        ])
        with self.assertRaises(ValidationError):
            orch.execute_workflow_step(bad, "s1", {})

    def test_skip_workflow_step(self):
        flow = self._workflow()
        skipped = orch.skip_workflow_step(self.conn, flow["id"], "analisar",
                                          "sem dados", operator="pablo")
        self.assertEqual(skipped["kind"], "skipped")
        with self.assertRaises(ValidationError):
            orch.skip_workflow_step(self.conn, flow["id"], "analisar", "")

    def test_retry_workflow_step(self):
        flow = self._workflow()
        result = orch.retry_workflow_step(self.conn, flow["id"], "coletar",
                                          {})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["context"]["log"], ["coletado"])

    def test_visualize_workflow_graph(self):
        flow = self._workflow()
        svg = orch.visualize_workflow_graph(flow)
        self.assertIn("<svg", svg)
        self.assertIn("coletar", svg)
        self.assertIn("analisar", svg)
        self.assertIn("marker", svg)
        with self.assertRaises(ValidationError):
            orch.visualize_workflow_graph({"steps": []})

    def test_export_import_workflow_definition(self):
        flow = self._workflow()
        payload = orch.export_workflow_definition(self.conn, flow["id"])
        data = json.loads(payload)
        self.assertEqual(data["format"], "garbeige-workflow")
        self.conn.execute("DELETE FROM workflows WHERE id = ?",
                          (flow["id"],))
        self.conn.commit()
        imported = orch.import_workflow_definition(self.conn, payload)
        self.assertEqual(imported["name"], "fluxo-a")
        with self.assertRaises(ValidationError):
            orch.import_workflow_definition(self.conn, payload)
        with self.assertRaises(ValidationError):
            orch.import_workflow_definition(self.conn, "{json ruim")
        with self.assertRaises(ValidationError):
            orch.import_workflow_definition(self.conn, {"format": "outro"})

    def test_approval_gate_flow(self):
        flow = self._workflow()
        gate = orch.require_approval_gate(self.conn, flow["id"], "relatar",
                                          "chefe")
        self.assertEqual(gate["status"], "pending")
        with self.assertRaises(ValidationError):
            orch.require_approval_gate(self.conn, flow["id"], "relatar",
                                       "chefe")
        approved = orch.approve_workflow_step(self.conn, gate["id"], "chefe")
        self.assertEqual(approved["status"], "approved")
        with self.assertRaises(ValidationError):
            orch.approve_workflow_step(self.conn, gate["id"], "chefe")
        gate2 = orch.require_approval_gate(self.conn, flow["id"], "analisar",
                                           "chefe")
        rejected = orch.reject_workflow_step(self.conn, gate2["id"], "chefe",
                                             "risco alto")
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual(rejected["reason"], "risco alto")

    def test_notify_operator_on_event(self):
        delivered = []
        note = orch.notify_operator_on_event("novo-ioc", "pablo",
                                             "chegou um IOC",
                                             sink=delivered.append)
        self.assertEqual(note["status"], "delivered")
        self.assertEqual(len(delivered), 1)
        queued = orch.notify_operator_on_event("novo-ioc", "pablo", "oi")
        self.assertEqual(queued["status"], "queued")
        failing = orch.notify_operator_on_event(
            "novo-ioc", "pablo", "oi", sink=lambda n: (_ for _ in ()).throw(
                RuntimeError("falhou")))
        self.assertEqual(failing["status"], "failed")

    def test_throttle_automation_actions(self):
        state: dict = {}
        first = orch.throttle_automation_actions("export", 2, 60.0, now=1000.0,
                                                 state=state)
        self.assertTrue(first["allowed"])
        self.assertEqual(first["remaining"], 1)
        orch.throttle_automation_actions("export", 2, 60.0, now=1001.0,
                                         state=state)
        denied = orch.throttle_automation_actions("export", 2, 60.0,
                                                  now=1002.0, state=state)
        self.assertFalse(denied["allowed"])
        self.assertGreater(denied["retry_after"], 0)
        later = orch.throttle_automation_actions("export", 2, 60.0,
                                                 now=2000.0, state=state)
        self.assertTrue(later["allowed"])
        with self.assertRaises(ValidationError):
            orch.throttle_automation_actions("export", 0, 60.0)

    def test_audit_and_rollback(self):
        summary = orch.audit_automation_run(self.conn, "run-1", [
            {"action": "criar-alerta", "status": "ok", "compensable": True,
             "undo": "apagar alerta 42"},
            {"action": "enviar-resumo", "status": "ok"},
        ])
        self.assertEqual(summary["events_recorded"], 2)
        rolled = orch.rollback_automation_effects(self.conn, "run-1")
        self.assertEqual(rolled["rolled_back_count"], 1)
        self.assertEqual(len(rolled["not_compensable"]), 1)
        # Segunda chamada é idempotente: nada mais a desfazer.
        again = orch.rollback_automation_effects(self.conn, "run-1")
        self.assertEqual(again["rolled_back_count"], 0)
        self.assertEqual(len(again["not_compensable"]), 1)
        with self.assertRaises(ValidationError):
            orch.rollback_automation_effects(self.conn, "run-fantasma")
        with self.assertRaises(ValidationError):
            orch.audit_automation_run(self.conn, "run-2", [])


class VisualizationsTest(unittest.TestCase):
    def test_render_entity_graph_svg(self):
        svg = viz.render_entity_graph_svg(
            [{"id": "a", "label": "ACME"}, {"id": "b", "label": "Bob"}],
            [{"source": "a", "target": "b", "label": "trabalha"}])
        self.assertIn("<svg", svg)
        self.assertIn("ACME", svg)
        with self.assertRaises(ValidationError):
            viz.render_entity_graph_svg([], [])
        with self.assertRaises(ValidationError):
            viz.render_entity_graph_svg(
                [{"id": "a"}], [{"source": "a", "target": "fantasma"}])

    def test_render_timeline_chart(self):
        svg = viz.render_timeline_chart([
            {"time": "2026-12-01T10:00:00", "label": "início"},
            {"time": "2026-12-03T10:00:00", "label": "fim"},
        ])
        self.assertIn("início", svg)
        self.assertIn("fim", svg)
        with self.assertRaises(ValidationError):
            viz.render_timeline_chart([{"time": "não é data"}])

    def test_render_heatmap(self):
        svg = viz.render_heatmap(
            [{"day": 0, "hour": 10, "value": 5},
             {"day": 0, "hour": 10, "value": 3},
             {"day": 6, "hour": 23, "value": 1}])
        self.assertIn("<svg", svg)
        self.assertIn("dia 0 hora 10: 8", svg)
        svg2 = viz.render_heatmap({(1, 2): 4})
        self.assertIn("dia 1 hora 2: 4", svg2)
        with self.assertRaises(ValidationError):
            viz.render_heatmap([{"day": 7, "hour": 1, "value": 1}])

    def test_render_bar_chart(self):
        svg = viz.render_bar_chart({"ioc": 10, "entidade": 4})
        self.assertIn("ioc", svg)
        self.assertIn(">10<", svg)
        with self.assertRaises(ValidationError):
            viz.render_bar_chart({})
        with self.assertRaises(ValidationError):
            viz.render_bar_chart({"a": -1})

    def test_render_pie_chart(self):
        svg = viz.render_pie_chart({"a": 3, "b": 1})
        self.assertIn("75%", svg)
        single = viz.render_pie_chart({"só": 5})
        self.assertIn("<circle", single)
        with self.assertRaises(ValidationError):
            viz.render_pie_chart({"a": 0})

    def test_render_sparkline(self):
        svg = viz.render_sparkline([1, 3, 2, 5])
        self.assertIn("<polyline", svg)
        single = viz.render_sparkline([4])
        self.assertIn("<polyline", single)
        with self.assertRaises(ValidationError):
            viz.render_sparkline([])

    def test_render_choropleth(self):
        svg = viz.render_choropleth([
            {"name": "RJ", "value": 10},
            {"name": "SP", "value": 3},
        ])
        self.assertIn("RJ", svg)
        self.assertIn("SP", svg)
        with self.assertRaises(ValidationError):
            viz.render_choropleth([{"name": "RJ", "value": -1}])

    def test_render_network_topology(self):
        svg = viz.render_network_topology(
            [{"id": "h1", "label": "roteador"},
             {"id": "h2", "label": "pc", "x": 300, "y": 200}],
            [{"source": "h1", "target": "h2"}])
        self.assertIn("roteador", svg)
        with self.assertRaises(ValidationError):
            viz.render_network_topology(
                [{"id": "h1"}], [{"source": "h1", "target": "fantasma"}])

    def test_render_histogram(self):
        svg = viz.render_histogram([1, 2, 2, 3, 3, 3, 10], bins=3)
        self.assertIn("<rect", svg)
        with self.assertRaises(ValidationError):
            viz.render_histogram([1, 2], bins=0)

    def test_render_scatter_plot(self):
        svg = viz.render_scatter_plot([
            {"x": 1, "y": 2, "label": "p1"},
            {"x": 3, "y": 4, "label": "p2"},
        ])
        self.assertIn("p1", svg)
        with self.assertRaises(ValidationError):
            viz.render_scatter_plot([{"x": 1}])

    def test_render_gantt_chart(self):
        svg = viz.render_gantt_chart([
            {"name": "coleta", "start": "2026-12-01", "end": "2026-12-03"},
            {"name": "análise", "start": "2026-12-03", "end": "2026-12-05"},
        ])
        self.assertIn("coleta", svg)
        with self.assertRaises(ValidationError):
            viz.render_gantt_chart([
                {"name": "ruim", "start": "2026-12-05",
                 "end": "2026-12-01"}])

    def test_render_sankey_diagram(self):
        svg = viz.render_sankey_diagram([
            {"source": "feed", "target": "ACME", "value": 10},
            {"source": "manual", "target": "ACME", "value": 2},
        ])
        self.assertIn("feed", svg)
        self.assertIn("ACME", svg)
        with self.assertRaises(ValidationError):
            viz.render_sankey_diagram(
                [{"source": "a", "target": "b", "value": 0}])

    def test_render_tree_map(self):
        svg = viz.render_tree_map([
            {"label": "ioc", "value": 10},
            {"label": "entidade", "value": 5},
        ])
        self.assertIn("ioc", svg)
        self.assertIn("67%", svg)
        with self.assertRaises(ValidationError):
            viz.render_tree_map([{"label": "x", "value": 0}])

    def test_create_annotation_layer(self):
        layer = viz.create_annotation_layer("grafico-1", [
            {"x": 10, "y": 20, "text": "pico aqui"},
        ])
        self.assertEqual(layer["count"], 1)
        self.assertIn("pico aqui", layer["svg"])
        with self.assertRaises(ValidationError):
            viz.create_annotation_layer("g", [{"x": 1, "y": 2}])

    def test_drill_down_from_chart(self):
        conn = memdb()
        try:
            conn.execute("CREATE TABLE iocs (id INTEGER, type TEXT)")
            conn.execute("INSERT INTO iocs VALUES (1, 'ip'), (2, 'domain')")
            result = viz.drill_down_from_chart(conn, "iocs",
                                               {"type": "ip"})
            self.assertEqual(result["count"], 1)
            self.assertEqual(result["rows"][0]["id"], 1)
            with self.assertRaises(ValidationError):
                viz.drill_down_from_chart(conn, "iocs; DROP TABLE iocs", {})
            with self.assertRaises(ValidationError):
                viz.drill_down_from_chart(conn, "tabela-fantasma", {})
        finally:
            conn.close()


class LgpdRecordsTest(unittest.TestCase):
    def setUp(self):
        self.conn = memdb()

    def tearDown(self):
        self.conn.close()

    def _activity(self):
        return lgpd.register_processing_activity(
            self.conn, "triagem de IOCs", "investigar incidentes",
            "legítimo interesse", ["indicadores", "logs"], "Equipe SOC")

    def test_register_processing_activity(self):
        activity = self._activity()
        self.assertEqual(activity["legal_basis"], "legítimo interesse")
        with self.assertRaises(ValidationError):
            lgpd.register_processing_activity(
                self.conn, "x", "y", "base inventada", ["c"], "z")

    def test_map_data_flows(self):
        activity = self._activity()
        flow = lgpd.map_data_flows(self.conn, activity["id"], "feed",
                                   "caso-1", ["indicadores"])
        self.assertEqual(flow["source"], "feed")
        with self.assertRaises(ValidationError):
            lgpd.map_data_flows(self.conn, 999, "a", "b", ["c"])

    def test_assign_and_validate_legal_basis_coverage(self):
        self._activity()
        coverage = lgpd.validate_legal_basis_coverage(self.conn)
        self.assertFalse(coverage["ok"])
        self.assertIn("indicadores", coverage["uncovered"])
        lgpd.assign_legal_basis(self.conn, "indicadores",
                                "legítimo interesse")
        lgpd.assign_legal_basis(self.conn, "logs",
                                "cumprimento de obrigação legal")
        coverage = lgpd.validate_legal_basis_coverage(self.conn)
        self.assertTrue(coverage["ok"])
        with self.assertRaises(ValidationError):
            lgpd.assign_legal_basis(self.conn, "c", "consentimento",
                                    article="11")
        with self.assertRaises(ValidationError):
            lgpd.assign_legal_basis(self.conn, "c", "legítimo interesse",
                                    article="9")

    def test_set_and_review_retention_schedule(self):
        lgpd.set_retention_schedule(self.conn, "logs", 10,
                                    "cumprimento de obrigação legal")
        review = lgpd.review_retention_schedule(
            self.conn, reference_date=date(2026, 12, 7), warn_days=30)
        # Criado hoje (data real do teste) + 10 dias: pode estar vencendo.
        self.assertEqual(review[0]["data_category"], "logs")
        self.assertIn(review[0]["status"], ("ok", "vencendo", "vencido"))
        lgpd.set_retention_schedule(self.conn, "antigo", 1,
                                    "legítimo interesse")
        self.conn.execute(
            "UPDATE retention_schedules SET created_at = ?"
            " WHERE data_category = 'antigo'",
            ("2020-01-01T00:00:00+00:00",))
        review = lgpd.review_retention_schedule(
            self.conn, reference_date=date(2026, 12, 7))
        antigo = next(r for r in review if r["data_category"] == "antigo")
        self.assertEqual(antigo["status"], "vencido")
        with self.assertRaises(ValidationError):
            lgpd.set_retention_schedule(self.conn, "x", 0, "y")

    def test_apply_and_release_legal_hold(self):
        hold = lgpd.apply_legal_hold(self.conn, "categoria", "logs",
                                     "litígio em curso", "pablo")
        self.assertTrue(hold["active"])
        with self.assertRaises(ValidationError):
            lgpd.apply_legal_hold(self.conn, "categoria", "logs", "outro",
                                  "pablo")
        released = lgpd.release_legal_hold(self.conn, hold["id"], "pablo")
        self.assertFalse(released["active"])
        with self.assertRaises(ValidationError):
            lgpd.release_legal_hold(self.conn, hold["id"], "pablo")
        with self.assertRaises(ValidationError):
            lgpd.apply_legal_hold(self.conn, "coisa", "x", "y", "z")

    def test_register_and_validate_transfer(self):
        transfer = lgpd.register_transfer_abroad(
            self.conn, "Estados Unidos", "cláusulas-padrão",
            ["indicadores"], recipient="parceiro")
        result = lgpd.validate_transfer_mechanism(self.conn, transfer["id"])
        self.assertTrue(result["valid"])
        other = lgpd.register_transfer_abroad(
            self.conn, "País X", "outro", ["logs"])
        result = lgpd.validate_transfer_mechanism(self.conn, other["id"])
        self.assertFalse(result["valid"])
        self.assertTrue(result["needs_manual_review"])
        with self.assertRaises(ValidationError):
            lgpd.register_transfer_abroad(self.conn, "X", "fax", ["c"])
        with self.assertRaises(ValidationError):
            lgpd.validate_transfer_mechanism(self.conn, 999)

    def test_register_minor_data_handling(self):
        record = lgpd.register_minor_data_handling(
            self.conn, "foto", "Maria Responsável", "maria@example.com")
        self.assertTrue(record["guardian_contact_registered"])
        self.assertNotIn("maria@example.com", json.dumps(record))
        with self.assertRaises(ValidationError):
            lgpd.register_minor_data_handling(
                self.conn, "foto", "Maria", "maria@example.com",
                consent=False)

    def test_appoint_dpo_contact(self):
        dpo = lgpd.appoint_dpo_contact(self.conn, "Encarregado",
                                       "dpo@example.com")
        self.assertEqual(dpo["email"], "dpo@example.com")
        second = lgpd.appoint_dpo_contact(self.conn, "Nova",
                                          "novo@example.com",
                                          channel="telefone")
        self.assertEqual(second["channel"], "telefone")
        with self.assertRaises(ValidationError):
            lgpd.appoint_dpo_contact(self.conn, "X", "email-ruim")
        with self.assertRaises(ValidationError):
            lgpd.appoint_dpo_contact(self.conn, "X", "x@y.com",
                                     channel="pombe")

    def test_generate_lgpd_compliance_report(self):
        self._activity()
        report = lgpd.generate_lgpd_compliance_report(self.conn)
        self.assertEqual(report["status"], "pendencias")
        self.assertIn("encarregado (DPO) não registrado",
                      report["pending_issues"])
        lgpd.assign_legal_basis(self.conn, "indicadores",
                                "legítimo interesse")
        lgpd.assign_legal_basis(self.conn, "logs",
                                "cumprimento de obrigação legal")
        lgpd.appoint_dpo_contact(self.conn, "DPO", "dpo@example.com")
        report = lgpd.generate_lgpd_compliance_report(self.conn)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["activities"], 1)


class AiAgentTest(unittest.TestCase):
    def setUp(self):
        self.conn = memdb()

    def tearDown(self):
        self.conn.close()

    def test_plan_multi_step_investigation(self):
        plan = agent.plan_multi_step_investigation(
            self.conn, "investigar domínio",
            ["dns", "whois", "certificados"],
            criteria=["achar C2"], max_steps=5)
        self.assertEqual(len(plan["steps"]), 3)
        self.assertEqual(plan["steps"][0]["tool"], "dns")
        with self.assertRaises(ValidationError):
            agent.plan_multi_step_investigation(self.conn, "g", [], max_steps=5)
        with self.assertRaises(ValidationError):
            agent.plan_multi_step_investigation(
                self.conn, "g", ["a", "b"], max_steps=1)

    def test_execute_agent_step_with_retry(self):
        calls = {"n": 0}

        def flaky(step, attempt):
            calls["n"] += 1
            if attempt < 3:
                raise RuntimeError("falha transitória")
            return "ok"

        result = agent.execute_agent_step_with_retry(
            {"id": "p1", "action": "dns"}, flaky, max_retries=3)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["attempts"], 3)

        def always_fail(step, attempt):
            raise RuntimeError("sempre falha")

        failed = agent.execute_agent_step_with_retry(
            {"id": "p2"}, always_fail, max_retries=2)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["error"], "sempre falha")
        with self.assertRaises(ValidationError):
            agent.execute_agent_step_with_retry({}, flaky)

    def test_checkpoint_and_restore(self):
        plan = agent.plan_multi_step_investigation(
            self.conn, "meta", ["dns"])
        session_id = plan["session_id"]
        checkpoint = agent.checkpoint_agent_session(
            self.conn, session_id, {"passo": 2, "achados": ["x"]})
        restored = agent.restore_agent_checkpoint(self.conn, session_id)
        self.assertEqual(restored["state"]["passo"], 2)
        self.assertEqual(restored["checkpoint_id"], checkpoint["id"])
        restored2 = agent.restore_agent_checkpoint(
            self.conn, session_id, checkpoint_id=checkpoint["id"])
        self.assertEqual(restored2["state"]["achados"], ["x"])
        with self.assertRaises(ValidationError):
            agent.restore_agent_checkpoint(self.conn, 999)
        with self.assertRaises(ValidationError):
            agent.checkpoint_agent_session(self.conn, session_id, "não dict")

    def test_list_agent_sessions(self):
        agent.plan_multi_step_investigation(self.conn, "a", ["dns"])
        agent.plan_multi_step_investigation(self.conn, "b", ["whois"])
        sessions = agent.list_agent_sessions(self.conn)
        self.assertEqual(len(sessions), 2)
        self.assertEqual(sessions[0]["steps_total"], 1)
        planned = agent.list_agent_sessions(self.conn, status="planned")
        self.assertEqual(len(planned), 2)
        with self.assertRaises(ValidationError):
            agent.list_agent_sessions(self.conn, status="voando")

    def test_pause_agent_session(self):
        plan = agent.plan_multi_step_investigation(self.conn, "a", ["dns"])
        paused = agent.pause_agent_session(self.conn, plan["session_id"])
        self.assertEqual(paused["status"], "paused")
        with self.assertRaises(ValidationError):
            agent.pause_agent_session(self.conn, plan["session_id"])
        with self.assertRaises(ValidationError):
            agent.pause_agent_session(self.conn, 999)

    def test_set_agent_step_limit(self):
        plan = agent.plan_multi_step_investigation(self.conn, "a", ["dns"])
        updated = agent.set_agent_step_limit(self.conn, plan["session_id"],
                                             25)
        self.assertEqual(updated["step_limit"], 25)
        with self.assertRaises(ValidationError):
            agent.set_agent_step_limit(self.conn, plan["session_id"], 0)
        with self.assertRaises(ValidationError):
            agent.set_agent_step_limit(self.conn, plan["session_id"], 1001)

    def test_summarize_agent_reasoning(self):
        summary = agent.summarize_agent_reasoning([
            {"step": 1, "action": "consultar DNS",
             "observation": "3 registros A", "conclusion": "ativo"},
            {"step": 2, "action": "checar certificado"},
        ])
        self.assertIn("1. Passo 1: consultar DNS", summary)
        self.assertIn("observado: 3 registros A", summary)
        self.assertIn("2. Passo 2: checar certificado", summary)
        with self.assertRaises(ValidationError):
            agent.summarize_agent_reasoning([])

    def test_detect_agent_loop(self):
        steps = [{"action": "dns"}, {"action": "whois"}, {"action": "dns"},
                 {"action": "whois"}, {"action": "dns"}, {"action": "whois"}]
        result = agent.detect_agent_loop(steps, window=2, threshold=3)
        self.assertTrue(result["loop_detected"])
        self.assertEqual(result["repeated"], ["dns", "whois"])
        clean = agent.detect_agent_loop(
            [{"action": "a"}, {"action": "b"}, {"action": "c"}])
        self.assertFalse(clean["loop_detected"])
        with self.assertRaises(ValidationError):
            agent.detect_agent_loop(steps, window=0)
        with self.assertRaises(ValidationError):
            agent.detect_agent_loop(steps, threshold=1)


if __name__ == "__main__":
    unittest.main()
