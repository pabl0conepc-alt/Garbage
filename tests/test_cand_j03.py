"""Testes do lote J03 (grupo J): plataforma — candidatas.

Anonimização, dashboards, dossiês, fila de tarefas, custódia física,
plugins, aquisição e BagIt. Fixtures sintéticas em memória; nenhuma
requisição sai para a rede: o ``FETCH`` do módulo BagIt é substituído
por um fake que devolve respostas gravadas.
"""

import hashlib
import json
import unittest

from garbage_intel.errors import NotFoundError, ValidationError
from garbage_intel.modules import acquisition_cand_j1 as acq
from garbage_intel.modules import anonymization as anon
from garbage_intel.modules import bagit_cand_j1 as bagit
from garbage_intel.modules import custody_cand_j1 as custody
from garbage_intel.modules import dashboards as dash
from garbage_intel.modules import dossier_builder as doss
from garbage_intel.modules import plugins_cand_j1 as plug
from garbage_intel.modules import task_queue as tq
from garbage_intel.net import FetchResult
from garbage_intel.offline_guard import OfflineGuard

SHA = "a" * 64
SHA2 = "b" * 64


def fake_result(url, body=b"conteudo", status=200):
    """Monta um FetchResult sintético."""
    if isinstance(body, str):
        body = body.encode()
    return FetchResult(url=url, final_url=url, status=status, headers={},
                       body=body, sha256=hashlib.sha256(body).hexdigest(),
                       address="93.184.216.34", elapsed_ms=1)


class FakeFetch:
    """Devolve respostas gravadas por URL e registra chamadas."""

    def __init__(self, routes):
        self.routes = routes
        self.urls = []

    def __call__(self, url, **options):
        self.urls.append(url)
        self.last_options = options
        for prefix, response in self.routes:
            if url.startswith(prefix):
                return response
        return fake_result(url, b"", status=404)


def sample_records():
    return [
        {"nome": "Ana", "cpf": "123", "idade": 25, "cep": "24410-000",
         "data_nascimento": "2000-05-10", "cidade": "SG", "diagnostico": "x"},
        {"nome": "Beto", "cpf": "456", "idade": 27, "cep": "24410-100",
         "data_nascimento": "1998-03-02", "cidade": "SG", "diagnostico": "y"},
        {"nome": "Caio", "cpf": "789", "idade": 70, "cep": "20000-000",
         "data_nascimento": "1955-11-20", "cidade": "RJ", "diagnostico": "x"},
        {"nome": "Duda", "cpf": "012", "idade": 72, "cep": "20000-100",
         "data_nascimento": "1953-07-07", "cidade": "RJ", "diagnostico": "z"},
    ]


class AnonymizationTests(unittest.TestCase):
    def test_anonymize_dataset_removes_direct_and_generalizes(self):
        out = anon.anonymize_dataset(sample_records())
        self.assertEqual(out["record_count"], 4)
        for row in out["records"]:
            self.assertNotIn("nome", row)
            self.assertNotIn("cpf", row)
        self.assertEqual(out["records"][0]["idade"], "18-29")
        self.assertEqual(out["records"][2]["idade"], "60-74")
        self.assertIn("nome", out["removed_fields"])

    def test_anonymize_dataset_rejects_bad_input(self):
        with self.assertRaises(ValidationError):
            anon.anonymize_dataset("nao-lista")
        with self.assertRaises(ValidationError):
            anon.anonymize_dataset([{"a": 1}], direct_identifiers=123)

    def test_apply_k_anonymity_reaches_k(self):
        rows = [{"idade": 25, "cidade": "SG"}, {"idade": 27, "cidade": "SG"},
                {"idade": 70, "cidade": "RJ"}, {"idade": 72, "cidade": "RJ"}]
        out = anon.apply_k_anonymity(rows, ["idade", "cidade"], k=2)
        self.assertTrue(out["achieved"])
        self.assertEqual(out["suppressed"], 0)
        self.assertEqual(min(out["group_sizes"]), 2)

    def test_apply_k_anonymity_suppresses_singleton(self):
        rows = [{"idade": 25, "cidade": "SG"}, {"idade": 70, "cidade": "RJ"},
                {"idade": 71, "cidade": "RJ"}]
        out = anon.apply_k_anonymity(rows, ["idade", "cidade"], k=2)
        self.assertEqual(out["suppressed"], 1)
        self.assertEqual(len(out["records"]), 2)

    def test_apply_k_anonymity_rejects_bad_k(self):
        with self.assertRaises(ValidationError):
            anon.apply_k_anonymity([{"a": 1}], ["a"], k=0)

    def test_apply_l_diversity(self):
        out = anon.apply_l_diversity(sample_records(), ["cidade"], "diagnostico", l=2)
        self.assertTrue(out["is_l_diverse"])  # SG tem x,y; RJ tem x,z
        self.assertEqual(out["diverse_groups"], 2)

    def test_apply_l_diversity_fails_when_homogeneous(self):
        rows = [{"cidade": "SG", "diag": "x"}, {"cidade": "SG", "diag": "x"}]
        out = anon.apply_l_diversity(rows, ["cidade"], "diag", l=2)
        self.assertFalse(out["is_l_diverse"])

    def test_generalize_quasi_identifiers(self):
        row = {"idade": 34, "cep": "24410-000", "data_nascimento": "1990-01-15", "outro": 1}
        out = anon.generalize_quasi_identifiers(row)
        self.assertEqual(out["idade"], "30-44")
        self.assertEqual(out["cep"], "24410***")
        self.assertEqual(out["data_nascimento"], "1990-01")
        self.assertEqual(out["outro"], 1)

    def test_generalize_level2_and_bad_level(self):
        row = {"cep": "24410-000", "data_nascimento": "1990-01-15"}
        out = anon.generalize_quasi_identifiers(row, level=2)
        self.assertEqual(out["cep"], "244*****")
        self.assertEqual(out["data_nascimento"], "1990")
        with self.assertRaises(ValidationError):
            anon.generalize_quasi_identifiers(row, level=3)

    def test_suppress_rare_values(self):
        rows = [{"cidade": "SG"}, {"cidade": "SG"}, {"cidade": "XX"}]
        out = anon.suppress_rare_values(rows, "cidade", min_count=2)
        self.assertEqual(out["records"][2]["cidade"], "*")
        self.assertEqual(out["suppressed_count"], 1)
        with self.assertRaises(ValidationError):
            anon.suppress_rare_values(rows, "cidade", min_count=0)

    def test_assess_reidentification_risk(self):
        low = [{"cidade": "SG", "idade": "18-29"}] * 4
        out = anon.assess_reidentification_risk(low, ["cidade", "idade"])
        self.assertEqual(out["risk"], "baixo")
        self.assertEqual(out["unique_records"], 0)
        high = [{"cidade": f"C{i}", "idade": i} for i in range(4)]
        out2 = anon.assess_reidentification_risk(high, ["cidade", "idade"])
        self.assertEqual(out2["risk"], "alto")
        self.assertEqual(out2["unique_ratio"], 1.0)

    def test_generate_synthetic_sample_reproducible(self):
        a = anon.generate_synthetic_sample(sample_records(), n=5, seed=42)
        b = anon.generate_synthetic_sample(sample_records(), n=5, seed=42)
        self.assertEqual(a["records"], b["records"])
        self.assertTrue(a["synthetic"])
        self.assertEqual(a["record_count"], 5)
        with self.assertRaises(ValidationError):
            anon.generate_synthetic_sample([], n=5)

    def test_pseudonymize_with_salt(self):
        out = anon.pseudonymize_with_salt(sample_records(), "cpf", salt="sal-fixo")
        self.assertEqual(len(out["mapping"]), 4)
        self.assertEqual(out["records"][0]["cpf"], out["mapping"]["123"])
        self.assertNotEqual(out["records"][0]["cpf"], "123")
        self.assertEqual(len(out["records"][0]["cpf"]), 64)

    def test_pseudonymize_random_salt(self):
        out = anon.pseudonymize_with_salt(sample_records(), "nome")
        self.assertEqual(len(out["salt_hex"]), 32)

    def test_rotate_pseudonym_salt(self):
        first = anon.pseudonymize_with_salt(sample_records(), "cpf", salt="antigo")
        rotated = anon.rotate_pseudonym_salt(first["mapping"], old_salt="antigo", new_salt="novo")
        self.assertEqual(rotated["rotated_count"], 4)
        self.assertNotEqual(rotated["mapping"]["123"], first["mapping"]["123"])
        with self.assertRaises(ValidationError):
            anon.rotate_pseudonym_salt(first["mapping"], old_salt="errado", new_salt="novo")

    def test_audit_pseudonym_mapping(self):
        mapping = {"a": "x", "b": "y"}
        accesses = [
            {"accessor": "ana", "action": "lookup", "entries_accessed": 1},
            {"accessor": "ana", "action": "export", "entries_accessed": 50},
        ]
        out = anon.audit_pseudonym_mapping(mapping, accesses, bulk_threshold=10)
        self.assertEqual(out["mapping_entries"], 2)
        self.assertEqual(out["access_count"], 2)
        self.assertEqual(out["suspicious_count"], 2)
        with self.assertRaises(ValidationError):
            anon.audit_pseudonym_mapping(mapping, [{"accessor": "ana"}])


class DashboardTests(unittest.TestCase):
    def test_create_dashboard(self):
        board = dash.create_dashboard("caso-1", "Painel principal", owner="ana")
        self.assertEqual(board["case_id"], "caso-1")
        self.assertEqual(board["widgets"], [])
        self.assertTrue(board["id"])

    def test_add_and_remove_widget(self):
        board = dash.create_dashboard("caso-1", "P")
        widget = dash.add_dashboard_widget(board, "timeline", title="Linha do tempo")
        self.assertEqual(len(board["widgets"]), 1)
        removed = dash.remove_dashboard_widget(board, widget["id"])
        self.assertEqual(removed["id"], widget["id"])
        self.assertEqual(board["widgets"], [])

    def test_add_widget_rejects_unknown_type_and_missing(self):
        board = dash.create_dashboard("caso-1", "P")
        with self.assertRaises(ValidationError):
            dash.add_dashboard_widget(board, "invalido", title="X")
        with self.assertRaises(NotFoundError):
            dash.remove_dashboard_widget(board, "inexistente")

    def test_arrange_dashboard_layout(self):
        board = dash.create_dashboard("caso-1", "P")
        w1 = dash.add_dashboard_widget(board, "summary", title="A")
        w2 = dash.add_dashboard_widget(board, "chart", title="B")
        dash.arrange_dashboard_layout(board, [w2["id"], w1["id"]])
        self.assertEqual(board["widgets"][0]["id"], w2["id"])
        self.assertEqual(board["widgets"][0]["position"], {"row": 0, "col": 0})
        with self.assertRaises(ValidationError):
            dash.arrange_dashboard_layout(board, [w1["id"]])

    def test_clone_dashboard(self):
        board = dash.create_dashboard("caso-1", "P", owner="ana")
        dash.add_dashboard_widget(board, "summary", title="A")
        clone = dash.clone_dashboard(board, new_case_id="caso-2", new_owner="beto")
        self.assertNotEqual(clone["id"], board["id"])
        self.assertEqual(clone["case_id"], "caso-2")
        self.assertEqual(clone["owner"], "beto")
        self.assertEqual(clone["cloned_from"], board["id"])
        self.assertNotEqual(clone["widgets"][0]["id"], board["widgets"][0]["id"])

    def test_export_import_dashboard_config(self):
        board = dash.create_dashboard("caso-1", "P")
        dash.add_dashboard_widget(board, "notes", title="Notas")
        exported = dash.export_dashboard_config(board)
        imported = dash.import_dashboard_config(exported)
        self.assertEqual(imported["title"], "P")
        self.assertEqual(len(imported["widgets"]), 1)
        with self.assertRaises(ValidationError):
            dash.import_dashboard_config("{invalido")
        with self.assertRaises(ValidationError):
            dash.import_dashboard_config({"case_id": "c"})

    def test_create_watchlist_panel_and_add_entry(self):
        panel = dash.create_watchlist_panel("caso-1")
        entry = dash.add_watchlist_entry(panel, "domain", "exemplo.com", risk="alto")
        self.assertEqual(entry["entity_value"], "exemplo.com")
        dup = dash.add_watchlist_entry(panel, "domain", "exemplo.com")
        self.assertEqual(dup["id"], entry["id"])
        self.assertEqual(len(panel["entries"]), 1)

    def test_add_watchlist_entry_rejects_bad_type(self):
        panel = dash.create_watchlist_panel("caso-1")
        with self.assertRaises(ValidationError):
            dash.add_watchlist_entry(panel, "nave", "x")
        with self.assertRaises(ValidationError):
            dash.add_watchlist_entry(panel, "domain", "exemplo.com", risk="extremo")

    def test_highlight_new_activity(self):
        items = [
            {"id": "1", "timestamp": "2026-12-01T10:00:00+00:00"},
            {"id": "2", "timestamp": "2026-12-07T10:00:00+00:00"},
        ]
        out = dash.highlight_new_activity(items, last_visit="2026-12-05T00:00:00+00:00")
        self.assertEqual(out["new_count"], 1)
        self.assertEqual(out["old_count"], 1)
        self.assertTrue(out["new_items"][0]["is_new"])
        with self.assertRaises(ValidationError):
            dash.highlight_new_activity(items, last_visit="ontem")


class DossierTests(unittest.TestCase):
    def _dossier(self):
        doc = doss.create_dossier_outline("caso-1", "Dossiê", chapters=["Intro", "Fatos"], author="ana")
        return doc

    def test_create_dossier_outline(self):
        doc = self._dossier()
        self.assertEqual(len(doc["sections"]), 2)
        self.assertEqual(doc["sections"][0]["section_type"], "chapter")
        self.assertEqual(doc["status"], "draft")

    def test_add_and_reorder_sections(self):
        doc = doss.create_dossier_outline("caso-1", "D")
        s1 = doss.add_dossier_section(doc, "A", "conteúdo A", source="fonte 1")
        s2 = doss.add_dossier_section(doc, "B", "conteúdo B")
        self.assertEqual(s1["source"], "fonte 1")
        doss.reorder_dossier_sections(doc, [s2["id"], s1["id"]])
        self.assertEqual(doc["sections"][0]["title"], "B")
        with self.assertRaises(ValidationError):
            doss.reorder_dossier_sections(doc, [s1["id"]])

    def test_attach_evidence(self):
        doc = doss.create_dossier_outline("caso-1", "D")
        att = doss.attach_evidence_to_dossier(doc, "ev-1", sha256=SHA, custody_ref="C-1")
        self.assertEqual(att["sha256"], SHA)
        with self.assertRaises(ValidationError):
            doss.attach_evidence_to_dossier(doc, "ev-1", sha256=SHA)
        with self.assertRaises(ValidationError):
            doss.attach_evidence_to_dossier(doc, "ev-2", sha256="curto")

    def test_cite_source_and_bibliography(self):
        doc = doss.create_dossier_outline("caso-1", "D")
        section = doss.add_dossier_section(doc, "A", "texto")
        cit = doss.cite_source_in_dossier(doc, section["id"], "Relatório X", page=12,
                                          url="https://exemplo.com/rel")
        self.assertEqual(cit["page"], 12)
        bib = doss.build_source_bibliography(doc)
        self.assertEqual(bib["source_count"], 1)
        self.assertEqual(bib["sources"][0]["citation_count"], 1)
        with self.assertRaises(NotFoundError):
            doss.cite_source_in_dossier(doc, "inexistente", "Fonte")
        with self.assertRaises(ValidationError):
            doss.cite_source_in_dossier(doc, section["id"], "Fonte", url="ftp://x")

    def test_export_import_package(self):
        doc = self._dossier()
        pkg = doss.export_dossier_as_package(doc)
        self.assertTrue(pkg["package_hash"])
        back = doss.import_dossier_package(pkg)
        self.assertEqual(back["title"], doc["title"])
        tampered = dict(pkg)
        tampered["dossier"] = dict(pkg["dossier"])
        tampered["dossier"]["title"] = "Adulterado"
        with self.assertRaises(ValidationError):
            doss.import_dossier_package(tampered)

    def test_merge_dossiers(self):
        a = doss.create_dossier_outline("caso-1", "A")
        doss.add_dossier_section(a, "Intro", "a")
        b = doss.create_dossier_outline("caso-1", "B")
        doss.add_dossier_section(b, "Intro", "b")
        doss.add_dossier_section(b, "Extra", "b2")
        out = doss.merge_dossiers(a, b, conflict="keep_both")
        self.assertEqual(out["conflict_count"], 1)
        self.assertEqual(len(out["dossier"]["sections"]), 3)
        out2 = doss.merge_dossiers(a, b, conflict="keep_first")
        self.assertEqual(len(out2["dossier"]["sections"]), 2)
        with self.assertRaises(ValidationError):
            doss.merge_dossiers(a, b, conflict="misturar")

    def test_archive_completed_dossier(self):
        doc = self._dossier()
        archived = doss.archive_completed_dossier(doc, archived_by="ana")
        self.assertEqual(archived["status"], "archived")
        self.assertTrue(archived["integrity_seal"])
        self.assertEqual(doc["status"], "draft")
        empty = doss.create_dossier_outline("caso-1", "Vazio")
        with self.assertRaises(ValidationError):
            doss.archive_completed_dossier(empty)


class TaskQueueTests(unittest.TestCase):
    def test_enqueue_and_dequeue_priority(self):
        q = tq.enqueue_task(None, "baixa", priority=1)
        tq.enqueue_task(q, "alta", priority=5)
        task = tq.dequeue_task(q)
        self.assertEqual(task["name"], "alta")
        self.assertEqual(task["status"], "running")
        self.assertEqual(task["attempts"], 1)

    def test_dequeue_respects_dependencies(self):
        q = tq.enqueue_task(None, "primeira")
        first = q["tasks"][0]
        tq.enqueue_task(q, "segunda", depends_on=[first["id"]])
        self.assertEqual(tq.dequeue_task(q)["name"], "primeira")
        self.assertIsNone(tq.dequeue_task(q))
        tq.record_task_result(q, first["id"], status="done")
        self.assertEqual(tq.dequeue_task(q)["name"], "segunda")

    def test_enqueue_rejects_unknown_dependency(self):
        with self.assertRaises(ValidationError):
            tq.enqueue_task(None, "x", depends_on=["inexistente"])

    def test_list_task_queue(self):
        q = tq.enqueue_task(None, "a")
        tq.enqueue_task(q, "b")
        out = tq.list_task_queue(q)
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["counts"]["pending"], 2)
        filtered = tq.list_task_queue(q, status="done")
        self.assertEqual(filtered["tasks"], [])
        with self.assertRaises(ValidationError):
            tq.list_task_queue(q, status="voando")

    def test_cancel_queued_task(self):
        q = tq.enqueue_task(None, "a")
        task = q["tasks"][0]
        cancelled = tq.cancel_queued_task(q, task["id"])
        self.assertEqual(cancelled["status"], "cancelled")
        with self.assertRaises(ValidationError):
            tq.cancel_queued_task(q, task["id"])
        with self.assertRaises(NotFoundError):
            tq.cancel_queued_task(q, "inexistente")

    def test_set_task_timeout(self):
        q = tq.enqueue_task(None, "a")
        task = tq.set_task_timeout(q["tasks"][0], 300)
        self.assertEqual(task["timeout_seconds"], 300)
        with self.assertRaises(ValidationError):
            tq.set_task_timeout(q["tasks"][0], 0)

    def test_record_task_result(self):
        q = tq.enqueue_task(None, "a")
        task = tq.dequeue_task(q)
        done = tq.record_task_result(q, task["id"], status="done", output={"ok": True},
                                     duration_seconds=1.5)
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["duration_seconds"], 1.5)
        with self.assertRaises(ValidationError):
            tq.record_task_result(q, task["id"], status="meio")

    def test_retry_failed_job_backoff(self):
        q = tq.enqueue_task(None, "a")
        task = tq.dequeue_task(q)
        tq.record_task_result(q, task["id"], status="failed", error="boom")
        retried = tq.retry_failed_job(task, max_retries=3, base_delay_seconds=60)
        self.assertEqual(retried["status"], "pending")
        self.assertEqual(retried["retry_delay_seconds"], 120)  # 60 * 2**1
        with self.assertRaises(ValidationError):
            tq.retry_failed_job(task)

    def test_retry_failed_job_goes_dead(self):
        q = tq.enqueue_task(None, "a")
        task = q["tasks"][0]
        task["status"] = "failed"
        task["attempts"] = 3
        dead = tq.retry_failed_job(task, max_retries=3)
        self.assertEqual(dead["status"], "dead")

    def test_chain_tasks_conditionally(self):
        q = tq.enqueue_task(None, "base")
        out = tq.chain_tasks_conditionally(q, ["passo1", "passo2"], condition={"on_status": "done"})
        self.assertEqual(len(out["chain"]), 2)
        second = out["tasks"][1]
        self.assertEqual(second["run_if"]["on_status"], "done")
        self.assertEqual(second["depends_on"], [out["tasks"][0]["id"]])
        with self.assertRaises(ValidationError):
            tq.chain_tasks_conditionally(q, ["x"], condition={"on_status": "talvez"})

    def test_fan_out_and_aggregate(self):
        q = tq.enqueue_task(None, "base")
        out = tq.fan_out_tasks(q, "worker", [1, 2, 3])
        self.assertEqual(out["task_count"], 3)
        self.assertTrue(all(t["parent_id"] == out["parent_id"] for t in out["tasks"]))
        agg = tq.aggregate_parallel_results([
            {"task_id": "1", "status": "done", "output": "a", "duration_seconds": 2},
            {"task_id": "2", "status": "done", "output": "b", "duration_seconds": 4},
            {"task_id": "3", "status": "failed", "error": "boom"},
        ])
        self.assertEqual(agg["total"], 3)
        self.assertAlmostEqual(agg["success_rate"], 2 / 3, places=3)
        self.assertEqual(agg["mean_duration_seconds"], 3.0)
        self.assertEqual(len(agg["failures"]), 1)
        with self.assertRaises(ValidationError):
            tq.aggregate_parallel_results([{"status": "meio"}])
        with self.assertRaises(ValidationError):
            tq.fan_out_tasks(q, "w", [])


class CustodyTests(unittest.TestCase):
    def test_seal_and_verify(self):
        seal = custody.seal_evidence_container("box-1", sealed_by="ana", contents=["ev-1"])
        self.assertEqual(seal["status"], "sealed")
        self.assertTrue(seal["seal_number"].startswith("SEAL-"))
        result = custody.verify_evidence_seal(seal)
        self.assertTrue(result["valid"])
        self.assertEqual(result["reasons"], [])

    def test_verify_detects_tamper(self):
        seal = custody.seal_evidence_container("box-1", sealed_by="ana")
        seal["contents"] = ["ev-2"]
        result = custody.verify_evidence_seal(seal)
        self.assertFalse(result["valid"])
        self.assertIn("seal_hash mismatch", result["reasons"])

    def test_break_seal(self):
        seal = custody.seal_evidence_container("box-1", sealed_by="ana")
        broken = custody.break_evidence_seal(seal, broken_by="beto", reason="perícia")
        self.assertEqual(broken["status"], "broken")
        self.assertEqual(broken["break_reason"], "perícia")
        self.assertFalse(custody.verify_evidence_seal(broken)["valid"])
        with self.assertRaises(ValidationError):
            custody.break_evidence_seal(seal, broken_by="x", reason="de novo")

    def test_store_and_retrieve(self):
        rec = custody.store_evidence_offline("ev-1", location="Sala 2 / Prateleira A",
                                             stored_by="ana", conditions="dry")
        self.assertEqual(rec["status"], "stored")
        out = custody.retrieve_evidence_from_storage(rec, retrieved_by="beto", purpose="análise")
        self.assertEqual(out["status"], "retrieved")
        with self.assertRaises(ValidationError):
            custody.retrieve_evidence_from_storage(rec, retrieved_by="x", purpose="y")
        with self.assertRaises(ValidationError):
            custody.store_evidence_offline("ev-2", location="L", stored_by="a", conditions="molhado")

    def test_schedule_and_dispose(self):
        sched = custody.schedule_evidence_disposal("ev-1", method="shred",
                                                   due_date="2099-01-01T00:00:00+00:00",
                                                   scheduled_by="ana")
        self.assertEqual(sched["status"], "scheduled")
        cert = custody.dispose_evidence_securely(sched, disposed_by="beto")
        self.assertEqual(sched["status"], "disposed")
        self.assertTrue(cert["certificate_id"].startswith("CERT-"))
        self.assertTrue(cert["destruction_hash"])
        with self.assertRaises(ValidationError):
            custody.dispose_evidence_securely(sched, disposed_by="x")

    def test_schedule_rejects_past_date_and_bad_method(self):
        with self.assertRaises(ValidationError):
            custody.schedule_evidence_disposal("ev-1", method="shred",
                                               due_date="2000-01-01T00:00:00+00:00",
                                               scheduled_by="ana")
        with self.assertRaises(ValidationError):
            custody.schedule_evidence_disposal("ev-1", method="explodir",
                                               due_date="2099-01-01T00:00:00+00:00",
                                               scheduled_by="ana")

    def test_legal_hold(self):
        hold = custody.create_legal_hold_order("caso-1", evidence_ids=["ev-1", "ev-2"],
                                               ordered_by="juiz", reason="processo 123")
        self.assertEqual(hold["status"], "active")
        out = custody.list_items_under_legal_hold([hold])
        self.assertEqual(out["evidence_ids"], ["ev-1", "ev-2"])
        other = custody.create_legal_hold_order("caso-2", evidence_ids=["ev-9"],
                                                ordered_by="juiz", reason="outro")
        filtered = custody.list_items_under_legal_hold([hold, other], case_id="caso-1")
        self.assertEqual(filtered["evidence_ids"], ["ev-1", "ev-2"])
        with self.assertRaises(ValidationError):
            custody.create_legal_hold_order("caso-1", evidence_ids=[], ordered_by="j", reason="r")
        with self.assertRaises(ValidationError):
            custody.create_legal_hold_order("caso-1", evidence_ids=["ev-1", "ev-1"],
                                            ordered_by="j", reason="r")


class PluginTests(unittest.TestCase):
    def _registry(self):
        return {"transforms": {}, "commands": {}, "panels": [], "audit": []}

    def test_create_transform(self):
        reg = self._registry()
        tr = plug.create_plugin_transform(reg, "meu-transform", plugin="plug-a",
                                          description="teste", input_type="dict[name]",
                                          code="def run(x): pass")
        self.assertEqual(tr["status"], "draft")
        self.assertEqual(tr["version"], "0.1.0")
        self.assertTrue(tr["code_sha256"])
        with self.assertRaises(ValidationError):
            plug.create_plugin_transform(reg, "Meu Transform", plugin="p")
        with self.assertRaises(ValidationError):
            plug.create_plugin_transform(reg, "meu-transform", plugin="p")

    def test_test_transform_dry_run(self):
        reg = self._registry()
        tr = plug.create_plugin_transform(reg, "t1", plugin="p", input_type="dict[name,age]",
                                          code="x")
        out = plug.test_plugin_transform(tr, {"name": "ana", "age": 30})
        self.assertTrue(out["passed"])
        bad = plug.test_plugin_transform(tr, {"name": "ana"})
        self.assertFalse(bad["passed"])
        wrong = plug.test_plugin_transform(tr, "texto")
        self.assertFalse(wrong["passed"])

    def test_publish_and_version_transform(self):
        reg = self._registry()
        plug.create_plugin_transform(reg, "t1", plugin="p")
        pub = plug.publish_plugin_transform(reg, "t1", approved_by="ana")
        self.assertEqual(pub["status"], "published")
        ver = plug.version_plugin_transform(reg, "t1")
        self.assertEqual(ver["version"], "0.1.1")
        ver2 = plug.version_plugin_transform(reg, "t1", version="1.0.0", changelog="maior")
        self.assertEqual(ver2["version"], "1.0.0")
        with self.assertRaises(ValidationError):
            plug.version_plugin_transform(reg, "t1", version="0.5.0")
        with self.assertRaises(ValidationError):
            plug.publish_plugin_transform(reg, "t1", approved_by="ana")

    def test_create_ui_panel(self):
        reg = self._registry()
        panel = plug.create_plugin_ui_panel(reg, "plug-a", title="Painel", panel_type="table")
        self.assertEqual(panel["panel_type"], "table")
        with self.assertRaises(ValidationError):
            plug.create_plugin_ui_panel(reg, "plug-a", title="X", panel_type="3d")

    def test_register_and_list_commands(self):
        reg = self._registry()
        plug.register_plugin_command(reg, "escanear", plugin="plug-a", description="escaneia")
        plug.register_plugin_command(reg, "listar", plugin="plug-b")
        out = plug.list_plugin_commands(reg)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["commands"][0]["name"], "escanear")
        filtered = plug.list_plugin_commands(reg, plugin="plug-b")
        self.assertEqual(filtered["count"], 1)
        with self.assertRaises(ValidationError):
            plug.register_plugin_command(reg, "escanear", plugin="plug-a")
        with self.assertRaises(NotFoundError):
            plug.publish_plugin_transform(reg, "inexistente", approved_by="ana")

    def test_audit_and_export_log(self):
        reg = self._registry()
        entry = plug.audit_plugin_execution(reg, "plug-a", transform="t1",
                                            input_summary="3 itens", output_summary="2 achados")
        self.assertEqual(entry["status"], "ok")
        self.assertTrue(entry["input_hash"])
        exported = json.loads(plug.export_plugin_audit_log(reg))
        self.assertEqual(exported["count"], 1)
        filtered = json.loads(plug.export_plugin_audit_log(reg, plugin="outro"))
        self.assertEqual(filtered["count"], 0)
        with self.assertRaises(ValidationError):
            plug.audit_plugin_execution(reg, "plug-a", status="estranho")


class AcquisitionTests(unittest.TestCase):
    def test_plan_acquisition(self):
        plan = acq.plan_acquisition("HD suspeito", destination="/evidencias/caso-1",
                                    method="physical", risks=["criptografado"],
                                    authorized_by="juiz")
        self.assertEqual(plan["status"], "planned")
        self.assertEqual(plan["risks"], ["criptografado"])
        with self.assertRaises(ValidationError):
            acq.plan_acquisition("s", destination="d", method="telepatia")

    def test_estimate_acquisition_size(self):
        out = acq.estimate_acquisition_size([{"size_bytes": 1024}, {"size_bytes": 2048}],
                                            rate_bytes_per_second=1024)
        self.assertEqual(out["total_bytes"], 3072)
        self.assertEqual(out["estimated_seconds"], 3.0)
        self.assertEqual(out["human_readable"], "3.00 KiB")
        with self.assertRaises(ValidationError):
            acq.estimate_acquisition_size([{"size_bytes": -1}])

    def test_acquire_logical_files(self):
        manifest = acq.acquire_logical_files([
            {"path": "doc.txt", "content": b"ola"},
            {"path": "img.bin", "content": "binario"},
        ], case_id="caso-1")
        self.assertEqual(manifest["file_count"], 2)
        self.assertEqual(manifest["files"][0]["sha256"],
                         hashlib.sha256(b"ola").hexdigest())
        self.assertTrue(manifest["manifest_sha256"])
        with self.assertRaises(ValidationError):
            acq.acquire_logical_files([{"path": "../fora.txt", "content": b"x"}])
        with self.assertRaises(ValidationError):
            acq.acquire_logical_files([{"path": "a.txt", "content": b"x"},
                                       {"path": "a.txt", "content": b"y"}])

    def test_acquire_network_capture(self):
        packets = [
            {"timestamp": "2026-12-07T00:00:00+00:00", "protocol": "TCP",
             "src": "1.1.1.1", "dst": "2.2.2.2", "length": 100, "dst_port": 80},
            {"timestamp": "2026-12-07T00:00:05+00:00", "protocol": "UDP",
             "src": "1.1.1.1", "dst": "2.2.2.2", "length": 50, "dst_port": 53},
            {"timestamp": "2026-12-07T00:01:00+00:00", "protocol": "TCP",
             "src": "1.1.1.1", "dst": "2.2.2.2", "length": 200, "dst_port": 443},
        ]
        out = acq.acquire_network_capture(packets, window_seconds=10)
        self.assertEqual(out["packet_count"], 2)
        self.assertEqual(out["protocols"], {"tcp": 1, "udp": 1})
        filtered = acq.acquire_network_capture(packets, window_seconds=120, capture_filter="tcp")
        self.assertEqual(filtered["packet_count"], 2)
        ported = acq.acquire_network_capture(packets, window_seconds=120, capture_filter="port 53")
        self.assertEqual(ported["packet_count"], 1)
        with self.assertRaises(ValidationError):
            acq.acquire_network_capture(packets, window_seconds=0)

    def test_verify_acquisition_hash(self):
        data = b"conteudo"
        digest = hashlib.sha256(data).hexdigest()
        self.assertTrue(acq.verify_acquisition_hash(data, digest)["match"])
        self.assertFalse(acq.verify_acquisition_hash(b"outro", digest)["match"])
        manifest = {"manifest_sha256": digest}
        self.assertTrue(acq.verify_acquisition_hash(manifest, digest)["match"])
        with self.assertRaises(ValidationError):
            acq.verify_acquisition_hash(data, "curto")

    def test_split_and_reassemble_image(self):
        data = b"A" * 100 + b"B" * 50
        split = acq.split_acquisition_image(data, segment_size=64)
        self.assertEqual(split["segment_count"], 3)
        self.assertEqual(split["image_sha256"], hashlib.sha256(data).hexdigest())
        parts = [data[0:64], data[64:128], data[128:150]]
        back = acq.reassemble_acquisition_image(split["segments"], data_parts=parts)
        self.assertEqual(back["data"], data)
        self.assertTrue(back["verified"])
        with self.assertRaises(ValidationError):
            acq.reassemble_acquisition_image(split["segments"], data_parts=[b"errado"] * 3)
        with self.assertRaises(ValidationError):
            acq.split_acquisition_image(b"", segment_size=10)

    def test_record_acquisition_consent(self):
        consent = acq.record_acquisition_consent("dev-1", authorized_by="dono",
                                                 scope=["device", "files"],
                                                 granted_at="2026-12-01T00:00:00+00:00",
                                                 expires_at="2027-01-01T00:00:00+00:00",
                                                 legal_basis="consentimento LGPD art. 7 I")
        self.assertEqual(consent["status"], "granted")
        self.assertEqual(consent["scope"], ["device", "files"])
        with self.assertRaises(ValidationError):
            acq.record_acquisition_consent("dev-1", authorized_by="dono", scope="tudo")
        with self.assertRaises(ValidationError):
            acq.record_acquisition_consent("dev-1", authorized_by="dono", scope="device",
                                           granted_at="2026-12-01T00:00:00+00:00",
                                           expires_at="2026-01-01T00:00:00+00:00")


class BagitTests(unittest.TestCase):
    def setUp(self):
        self._guard = OfflineGuard()
        self._was_enabled = self._guard.is_enabled()
        self._guard.disable()
        self._old_fetch = bagit.FETCH

    def tearDown(self):
        bagit.FETCH = self._old_fetch
        if self._was_enabled:
            self._guard.enable()

    def test_create_and_validate_package(self):
        pkg = bagit.create_bagit_package({"relatorio.txt": b"conteudo", "foto.bin": b"\x00\x01"},
                                         metadata={"Contact-Name": "Ana"})
        self.assertEqual(pkg["file_count"], 2)
        self.assertIn("BagIt-Version: 1.0", pkg["tagfiles"]["bagit.txt"])
        self.assertIn("Contact-Name: Ana", pkg["tagfiles"]["bag-info.txt"])
        result = bagit.validate_bagit_package(pkg)
        self.assertTrue(result["valid"])
        self.assertEqual(result["checked_files"], 2)

    def test_validate_detects_tamper(self):
        pkg = bagit.create_bagit_package({"a.txt": b"original"})
        pkg["files"]["a.txt"] = b"adulterado"
        result = bagit.validate_bagit_package(pkg)
        self.assertFalse(result["valid"])
        self.assertTrue(any("hash mismatch" in e for e in result["errors"]))
        pkg2 = bagit.create_bagit_package({"a.txt": b"x"})
        del pkg2["tagfiles"]["bagit.txt"]
        self.assertFalse(bagit.validate_bagit_package(pkg2)["valid"])

    def test_add_bagit_tagfile(self):
        pkg = bagit.create_bagit_package({"a.txt": b"x"})
        bagit.add_bagit_tagfile(pkg, "extra.txt", "metadado: sim\n")
        self.assertIn("extra.txt", pkg["tagfiles"])
        self.assertTrue(bagit.validate_bagit_package(pkg)["valid"])
        with self.assertRaises(ValidationError):
            bagit.add_bagit_tagfile(pkg, "../fora.txt", "x")
        with self.assertRaises(ValidationError):
            bagit.add_bagit_tagfile(pkg, "bagit.txt", "x")

    def test_fetch_bagit_remote_file(self):
        body = b"arquivo remoto"
        bagit.FETCH = FakeFetch([("https://arquivo.exemplo.com/", fake_result(
            "https://arquivo.exemplo.com/f.txt", body))])
        out = bagit.fetch_bagit_remote_file("https://arquivo.exemplo.com/f.txt",
                                            approved=True,
                                            allowed_hosts=["arquivo.exemplo.com"])
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(out["body"], body)

    def test_fetch_requires_approval_and_https(self):
        with self.assertRaises(ValidationError):
            bagit.fetch_bagit_remote_file("https://arquivo.exemplo.com/f.txt", approved=False)
        with self.assertRaises(ValidationError):
            bagit.fetch_bagit_remote_file("http://arquivo.exemplo.com/f.txt", approved=True)


if __name__ == "__main__":
    unittest.main()
