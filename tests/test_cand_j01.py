"""Testes do lote J01 (grupo J — Plataforma: reporting, assistant,
plugin_registry e briefing).

Fixtures sintéticas em memória, sem rede. As funções de plugin usam
um diretório temporário do próprio teste para o registro local.
"""

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    assistant_cand_j1 as assistant,
    briefing,
    plugin_registry as plugins,
    reporting_cand_j1 as reporting,
)

KEY = b"chave-local-de-teste"

CASE = {
    "case_id": "C-001",
    "title": "Caso de teste",
    "author": "operador-a",
    "version": "1.2.0",
    "findings": [
        {"id": "F1", "title": "Servidor exposto", "severity": "crítica",
         "confidence": "alta", "description": "Porta aberta",
         "evidence": ["log1", "log2"]},
        {"id": "F2", "title": "Senha fraca", "severity": "alta",
         "confidence": "média", "description": "Senha 1234",
         "evidence": ["hash"]},
        {"id": "F3", "title": "Certificado vencido", "severity": "baixa",
         "confidence": "baixa", "description": "Cert vencido",
         "evidence": []},
    ],
    "events": [
        {"timestamp": "2026-12-06T10:00:00Z", "description": "Acesso inicial",
         "source": "siem", "type": "acesso"},
        {"timestamp": "2026-12-06T08:00:00Z", "description": "Varredura",
         "source": "firewall", "type": "varredura"},
    ],
    "recommendations": [
        {"action": "Fechar porta", "priority": "alta", "owner": "ana",
         "due": "2026-12-10"},
        {"action": "Trocar senha", "priority": "média"},
    ],
    "sources": ["logs do firewall", "relato do operador"],
    "tools": ["nmap", "grep"],
    "limitations": ["Sem acesso ao host"],
    "gaps": ["Origem do acesso desconhecida"],
    "scope": "Rede interna do caso",
}

REPORT = {
    "case_id": "C-001",
    "title": "Relatório do caso C-001",
    "author": "operador-a",
    "version": "1.2.0",
    "executive_summary": {"verdict": "Atenção imediata.",
                          "key_findings": [{"severity": "crítica",
                                            "title": "Servidor exposto"}]},
    "chronology": {"events": [{"timestamp": "2026-12-06T08:00:00Z",
                               "description": "Varredura"}]},
    "findings": {"findings": [{"severity": "crítica",
                               "title": "Servidor exposto",
                               "confidence": "alta"}]},
    "recommendations": {"recommendations": [{"priority": "alta",
                                             "action": "Fechar porta"}]},
    "methodology": {"scope": "Rede interna",
                    "limitations": ["Sem acesso ao host"]},
    "appendix": {"entries": [{"ref": "A1", "label": "Log",
                              "reference": "log1.txt"}]},
}


def make_plugin_zip(path, manifest, extra_files=None):
    """Cria um pacote .zip de plugin sintético para os testes."""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("plugin.py", "# plugin de teste\n")
        for name, data in (extra_files or {}).items():
            zf.writestr(name, data)
    return path


def manifest_v1():
    return plugins.create_plugin_manifest_v2(
        "teste-plugin", "1.0.0", "Ana",
        ["coleta"], description="Plugin de teste",
        dependencies=[{"name": "json", "version": "3.10"}])


class ReportingTest(unittest.TestCase):
    def test_executive_summary(self):
        summary = reporting.generate_executive_summary(CASE)
        self.assertEqual(summary["case_id"], "C-001")
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["findings_by_severity"]["crítica"], 1)
        self.assertEqual(summary["key_findings"][0]["title"], "Servidor exposto")
        self.assertIn("Atenção imediata", summary["verdict"])

    def test_executive_summary_empty_case(self):
        summary = reporting.generate_executive_summary({"case_id": "X"})
        self.assertEqual(summary["total_findings"], 0)
        self.assertIn("Sem achados", summary["verdict"])

    def test_executive_summary_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.generate_executive_summary("não é dict")
        with self.assertRaises(ValidationError):
            reporting.generate_executive_summary({"findings": "x"})

    def test_chronology_section_sorted(self):
        section = reporting.generate_chronology_section(CASE["events"])
        self.assertEqual(section["count"], 2)
        self.assertEqual(section["events"][0]["description"], "Varredura")
        self.assertEqual(section["range"]["start"], "2026-12-06T08:00:00Z")

    def test_chronology_section_bad_timestamp(self):
        with self.assertRaises(ValidationError):
            reporting.generate_chronology_section(
                [{"timestamp": "ontem", "description": "x"}])
        with self.assertRaises(ValidationError):
            reporting.generate_chronology_section([{"description": "x"}])

    def test_findings_section(self):
        section = reporting.generate_findings_section(CASE["findings"])
        self.assertEqual(section["count"], 3)
        self.assertEqual(section["findings"][0]["severity"], "crítica")
        self.assertEqual(section["by_severity"]["alta"], 1)
        self.assertEqual(section["by_confidence"]["alta"], 1)

    def test_findings_section_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.generate_findings_section([{"title": 1}, "x"])

    def test_recommendations_section(self):
        section = reporting.generate_recommendations_section(
            CASE["recommendations"])
        self.assertEqual(section["recommendations"][0]["action"], "Fechar porta")
        self.assertEqual(section["by_priority"]["alta"], 1)
        self.assertEqual(section["recommendations"][1]["owner"], "não atribuído")

    def test_recommendations_section_bad_priority(self):
        with self.assertRaises(ValidationError):
            reporting.generate_recommendations_section(
                [{"action": "x", "priority": "urgente"}])
        with self.assertRaises(ValidationError):
            reporting.generate_recommendations_section([{"priority": "alta"}])

    def test_methodology_section(self):
        section = reporting.generate_methodology_section(CASE)
        self.assertEqual(section["sources"], ["logs do firewall", "relato do operador"])
        self.assertTrue(section["offline"])

    def test_methodology_section_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.generate_methodology_section({"sources": "logs"})

    def test_appendix_section(self):
        section = reporting.generate_appendix_section(
            [{"label": "Log", "kind": "texto", "reference": "log.txt",
              "content": b"conteudo"}])
        self.assertEqual(section["entries"][0]["ref"], "A1")
        self.assertEqual(len(section["entries"][0]["sha256"]), 64)

    def test_appendix_section_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.generate_appendix_section(["não é dict"])

    def test_render_html(self):
        out = reporting.render_report_html(REPORT)
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("Relatório do caso C-001", out)
        self.assertNotIn("http://", out)
        self.assertNotIn("https://", out)

    def test_render_html_escapes_injection(self):
        out = reporting.render_report_html(
            {"title": "<script>alert(1)</script>", "case_id": "X"})
        self.assertNotIn("<script>alert", out)
        self.assertIn("&lt;script&gt;", out)

    def test_render_markdown(self):
        out = reporting.render_report_markdown(REPORT)
        self.assertTrue(out.startswith("# Relatório do caso C-001"))
        self.assertIn("## Achados", out)
        self.assertIn("Servidor exposto", out)

    def test_render_pdf(self):
        data = reporting.render_report_pdf(REPORT)
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", data)
        self.assertIn(b"Relat", data)

    def test_render_pdf_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.render_report_pdf([])

    def test_render_docx(self):
        data = reporting.render_report_docx(REPORT)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            self.assertIn("word/document.xml", zf.namelist())
            self.assertIn("Relatório do caso C-001",
                          zf.read("word/document.xml").decode("utf-8"))

    def test_render_odt(self):
        data = reporting.render_report_odt(REPORT)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            self.assertEqual(zf.read("mimetype"),
                             b"application/vnd.oasis.opendocument.text")
            self.assertIn("Relatório do caso C-001",
                          zf.read("content.xml").decode("utf-8"))

    def test_export_bundle(self):
        bundle = reporting.export_report_bundle(
            REPORT, {"anexo.txt": b"dados"})
        self.assertIn("report.md", bundle["files"])
        self.assertIn("report.html", bundle["files"])
        self.assertIn("anexo.txt", bundle["files"])
        manifest = bundle["manifest"]
        self.assertEqual(len(manifest["files"]["anexo.txt"]["sha256"]), 64)
        self.assertEqual(manifest["files"]["anexo.txt"]["size_bytes"], 5)

    def test_export_bundle_bad_attachment(self):
        with self.assertRaises(ValidationError):
            reporting.export_report_bundle(REPORT, {"a.txt": "não bytes"})

    def test_watermark(self):
        out = reporting.watermark_report_copy("texto", "Ana",
                                              "2026-12-06T12:00:00Z")
        self.assertTrue(out.startswith("MARCA D'ÁGUA"))
        self.assertIn("Ana", out)
        self.assertIn("texto", out)

    def test_watermark_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.watermark_report_copy("", "Ana")
        with self.assertRaises(ValidationError):
            reporting.watermark_report_copy("texto", "Ana", "data inválida")

    def test_create_redacted_report(self):
        report = {"title": "Caso", "note": "Contato ana@exemplo.com e IP 10.0.0.5"}
        redacted = reporting.create_redacted_report(report)
        self.assertIn("[e-mail redigido]", redacted["note"])
        self.assertIn("[IP redigido]", redacted["note"])
        self.assertTrue(redacted["redacted"])
        self.assertIn("ana@exemplo.com", report["note"])  # original intacto

    def test_create_redacted_report_extra_pattern(self):
        redacted = reporting.create_redacted_report(
            {"note": "código SECRETO123"}, extra_patterns=[r"SECRETO\d+"])
        self.assertIn("[redigido]", redacted["note"])
        with self.assertRaises(ValidationError):
            reporting.create_redacted_report({"note": "x"},
                                             extra_patterns=["[inválido"])

    def test_compare_versions(self):
        new = dict(REPORT)
        new["version"] = "1.3.0"
        new["title"] = "Relatório alterado"
        result = reporting.compare_report_versions(REPORT, new)
        self.assertTrue(result["changed"])
        self.assertGreater(result["added_lines"], 0)
        self.assertTrue(result["diff"])

    def test_compare_versions_identical(self):
        result = reporting.compare_report_versions(REPORT, REPORT)
        self.assertFalse(result["changed"])
        self.assertEqual(result["added_lines"], 0)

    def test_version_report(self):
        versioned = reporting.version_report(REPORT, "Inclui achado novo")
        self.assertEqual(versioned["version"], "1.3.0")
        self.assertEqual(versioned["version_history"][-1]["note"],
                         "Inclui achado novo")

    def test_version_report_bumps(self):
        self.assertEqual(
            reporting.version_report({"version": "1.2.3"}, "x", "patch")["version"],
            "1.2.4")
        self.assertEqual(
            reporting.version_report({"version": "1.2.3"}, "x", "major")["version"],
            "2.0.0")
        with self.assertRaises(ValidationError):
            reporting.version_report(REPORT, "x", "outro")
        with self.assertRaises(ValidationError):
            reporting.version_report(REPORT, "")

    def test_submit_for_review(self):
        record = reporting.submit_report_for_review(REPORT, "revisor-b")
        self.assertEqual(record["status"], "submitted")
        self.assertEqual(record["reviewer"], "revisor-b")
        self.assertEqual(len(record["report_sha256"]), 64)

    def test_submit_for_review_same_author(self):
        with self.assertRaises(ValidationError):
            reporting.submit_report_for_review(REPORT, "operador-a")

    def test_approve_report(self):
        record = reporting.approve_report(REPORT, "chefe", key=KEY)
        self.assertEqual(record["status"], "approved")
        self.assertEqual(len(record["signature"]), 64)
        self.assertTrue(reporting.verify_report_signature(
            reporting._report_text(REPORT), record["signature"], KEY))

    def test_approve_report_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.approve_report(REPORT, "")
        with self.assertRaises(ValidationError):
            reporting.approve_report(REPORT, "chefe", key=b"")

    def test_reject_report(self):
        record = reporting.reject_report_with_comments(
            REPORT, "revisor-b", ["Falta evidência em F1", " "])
        self.assertEqual(record["status"], "rejected")
        self.assertEqual(record["comments"], ["Falta evidência em F1"])

    def test_reject_report_no_comments(self):
        with self.assertRaises(ValidationError):
            reporting.reject_report_with_comments(REPORT, "revisor-b", [])
        with self.assertRaises(ValidationError):
            reporting.reject_report_with_comments(REPORT, "revisor-b", ["   "])

    def test_track_review_status(self):
        reviews = [
            reporting.submit_report_for_review(REPORT, "r1"),
            reporting.approve_report(REPORT, "r2"),
            reporting.reject_report_with_comments(REPORT, "r3", ["ajustar"]),
        ]
        summary = reporting.track_report_review_status(reviews)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["by_status"]["submitted"], 1)
        self.assertEqual(summary["pending_cases"], ["C-001"])

    def test_track_review_status_bad_status(self):
        with self.assertRaises(ValidationError):
            reporting.track_report_review_status([{"status": "desconhecido"}])

    def test_add_confidence_statement(self):
        finding = {"title": "F1"}
        out = reporting.add_confidence_statement(finding, "alta",
                                                 "Duas fontes confirmam.")
        self.assertEqual(out["confidence"], "alta")
        self.assertEqual(out["confidence_statement"]["rationale"],
                         "Duas fontes confirmam.")
        self.assertNotIn("confidence", finding)  # entrada não mutada

    def test_add_confidence_statement_bad_level(self):
        with self.assertRaises(ValidationError):
            reporting.add_confidence_statement({}, "certeza", "x")

    def test_add_caveat(self):
        out = reporting.add_caveat_to_report(REPORT, "Dados parciais.")
        self.assertIn("Dados parciais.", out["caveats"])
        again = reporting.add_caveat_to_report(out, "Dados parciais.")
        self.assertEqual(len(again["caveats"]), 1)  # sem duplicar

    def test_add_caveat_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.add_caveat_to_report(REPORT, "  ")

    def test_sign_and_verify(self):
        signature = reporting.sign_report_digitally("conteúdo", KEY)
        self.assertTrue(reporting.verify_report_signature("conteúdo", signature, KEY))
        self.assertFalse(reporting.verify_report_signature("outro", signature, KEY))
        self.assertFalse(reporting.verify_report_signature("conteúdo", "zz", KEY))
        self.assertFalse(reporting.verify_report_signature(
            "conteúdo", signature, b"outra-chave"))

    def test_sign_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.sign_report_digitally("", KEY)
        with self.assertRaises(ValidationError):
            reporting.sign_report_digitally("x", b"")

    def test_distribute_and_revoke(self):
        records = reporting.distribute_report_securely(
            REPORT, ["Ana", "Beto", "ana"])
        self.assertEqual(len(records), 2)  # duplicata ignorada
        self.assertEqual(len(records[0]["access_token"]), 32)
        revoked = reporting.revoke_report_distribution(records, "Ana", "Saída da equipe")
        ana = [r for r in revoked if r["recipient"] == "Ana"][0]
        self.assertTrue(ana["revoked"])
        self.assertEqual(ana["revocation_reason"], "Saída da equipe")

    def test_distribute_bad_input(self):
        with self.assertRaises(ValidationError):
            reporting.distribute_report_securely(REPORT, [])
        with self.assertRaises(ValidationError):
            reporting.revoke_report_distribution([], "Ana", "motivo")


class AssistantTest(unittest.TestCase):
    def test_summarize_case(self):
        summary = assistant.summarize_case_for_operator(CASE)
        self.assertEqual(summary["findings_count"], 3)
        self.assertEqual(summary["top_finding"], "Servidor exposto")
        self.assertEqual(summary["findings_without_evidence"], 1)
        self.assertIn("Origem do acesso desconhecida", summary["gaps"][0])

    def test_summarize_case_bad_tone(self):
        with self.assertRaises(ValidationError):
            assistant.summarize_case_for_operator(CASE, tone="engraçado")

    def test_summarize_document(self):
        text = ("O servidor estava exposto na internet. O servidor tinha "
                "a porta 22 aberta. O operador fechou a porta 22. "
                "O relatório foi entregue ao cliente.")
        result = assistant.summarize_document(text, max_sentences=2)
        self.assertEqual(len(result["sentences"]), 2)
        self.assertEqual(result["total_sentences"], 4)
        self.assertIn("servidor", result["summary"].lower())
        self.assertEqual(result["sentences"][0]["citation"], "[frase 1]")

    def test_summarize_document_bad_input(self):
        with self.assertRaises(ValidationError):
            assistant.summarize_document("")
        with self.assertRaises(ValidationError):
            assistant.summarize_document("texto.", max_sentences=0)

    def test_explain_entity_relationship_direct(self):
        relations = [
            {"from": "host1", "to": "malware-x", "type": "infectado por",
             "source": "edr"},
            {"from": "host1", "to": "servidor", "type": "conecta a",
             "source": "firewall"},
        ]
        result = assistant.explain_entity_relationship("host1", "malware-x",
                                                       relations)
        self.assertTrue(result["related"])
        self.assertEqual(len(result["direct"]), 1)
        self.assertIn("relação direta", result["explanation"])

    def test_explain_entity_relationship_indirect(self):
        relations = [
            {"from": "host1", "to": "usuario", "type": "usado por",
             "source": "ad"},
            {"from": "usuario", "to": "vpn", "type": "acessa",
             "source": "vpn-log"},
        ]
        result = assistant.explain_entity_relationship("host1", "vpn", relations)
        self.assertTrue(result["related"])
        self.assertEqual(len(result["indirect"]), 1)
        self.assertIn("via usuario", result["explanation"])

    def test_explain_entity_relationship_none(self):
        result = assistant.explain_entity_relationship("a", "b", [])
        self.assertFalse(result["related"])
        self.assertIn("Nenhuma relação", result["explanation"])

    def test_explain_query_results(self):
        results = [{"type": "alerta", "title": "A1"},
                   {"type": "alerta", "title": "A2"},
                   {"type": "log", "title": "L1"}]
        out = assistant.explain_query_results("alertas do host1", results)
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["by_type"]["alerta"], 2)
        self.assertIn("3 resultado", out["explanation"])

    def test_explain_query_results_empty(self):
        out = assistant.explain_query_results("nada", [])
        self.assertEqual(out["total"], 0)
        self.assertIn("não retornou", out["explanation"])

    def test_suggest_next_step_critical(self):
        case = {"findings": [
            {"title": "Servidor exposto", "severity": "crítica", "evidence": []}],
                "gaps": []}
        step = assistant.suggest_next_investigative_step(case)
        self.assertEqual(step["priority"], "alta")
        self.assertIn("Servidor exposto", step["step"])

    def test_suggest_next_step_gap(self):
        step = assistant.suggest_next_investigative_step(CASE)
        self.assertEqual(step["priority"], "alta")
        self.assertIn("Origem do acesso desconhecida", step["step"])

    def test_suggest_next_step_done(self):
        step = assistant.suggest_next_investigative_step({"findings": []})
        self.assertEqual(step["priority"], "baixa")

    def test_generate_hypotheses(self):
        hypotheses = assistant.generate_investigative_hypotheses(CASE["findings"])
        self.assertEqual(len(hypotheses), 3)
        self.assertTrue(hypotheses[0]["testable"])
        self.assertFalse(hypotheses[2]["testable"])
        self.assertEqual(hypotheses[0]["id"], "H1")

    def test_generate_hypotheses_bad_input(self):
        with self.assertRaises(ValidationError):
            assistant.generate_investigative_hypotheses(["x"])

    def test_rank_hypotheses(self):
        hypotheses = [
            {"id": "H1", "hypothesis": "h1", "supporting_evidence": ["e1"]},
            {"id": "H2", "hypothesis": "h2", "supporting_evidence": ["e1", "e2"]},
            {"id": "H3", "hypothesis": "h3", "supporting_evidence": []},
        ]
        evidence = [{"id": "e1", "weight": 2}, {"id": "e2", "weight": 5}]
        ranked = assistant.rank_hypotheses_by_evidence(hypotheses, evidence)
        self.assertEqual(ranked[0]["id"], "H2")
        self.assertEqual(ranked[0]["score"], 7)
        self.assertEqual(ranked[-1]["id"], "H3")

    def test_rank_hypotheses_bad_weight(self):
        with self.assertRaises(ValidationError):
            assistant.rank_hypotheses_by_evidence(
                [], [{"id": "e1", "weight": 9}])

    def test_draft_search_queries(self):
        queries = assistant.draft_search_queries(
            "Quais alertas do servidor exposto?")
        self.assertGreaterEqual(len(queries), 3)
        self.assertTrue(queries[0].startswith('"'))
        self.assertIn("servidor", queries[1])

    def test_draft_search_queries_no_terms(self):
        with self.assertRaises(ValidationError):
            assistant.draft_search_queries("o e de")

    def test_translate_question(self):
        out = assistant.translate_operator_question(
            'Quantos alertas existem para "host1"?')
        self.assertEqual(out["intent"], "contar")
        self.assertEqual(out["entity"], "host1")
        self.assertIn("alertas", out["terms"])

    def test_translate_question_default_intent(self):
        out = assistant.translate_operator_question("alertas do firewall")
        self.assertEqual(out["intent"], "buscar")

    def test_answer_with_citations(self):
        sources = [
            {"id": "s1", "text": "O servidor exposto tinha a porta 22 aberta."},
            {"id": "s2", "text": "O clima estava bom naquele dia."},
        ]
        out = assistant.answer_with_citations("servidor exposto porta", sources)
        self.assertTrue(out["covered"])
        self.assertEqual(len(out["citations"]), 1)
        self.assertEqual(out["citations"][0]["source_id"], "s1")
        self.assertIn("[1]", out["answer"])

    def test_answer_with_citations_no_coverage(self):
        out = assistant.answer_with_citations(
            "criptomoeda", [{"id": "s1", "text": "servidor exposto"}])
        self.assertFalse(out["covered"])
        self.assertEqual(out["citations"], [])

    def test_verify_citations(self):
        answer = assistant.answer_with_citations(
            "servidor exposto porta",
            [{"id": "s1", "text": "O servidor exposto tinha a porta 22 aberta."}])
        check = assistant.verify_answer_citations(
            answer, [{"id": "s1", "text": "O servidor exposto tinha a porta 22 aberta."}])
        self.assertTrue(check["all_valid"])
        self.assertTrue(check["citations"][0]["valid"])

    def test_verify_citations_invalid(self):
        answer = {"answer": "Algo [1] e [9]",
                  "citations": [{"n": 1, "source_id": "inexistente",
                                 "excerpt": "nada"}]}
        check = assistant.verify_answer_citations(answer, [])
        self.assertFalse(check["all_valid"])
        self.assertIn(9, check["orphan_citation_numbers"])

    def test_flag_unsupported_claim(self):
        sources = [{"text": "O servidor exposto tinha porta aberta."}]
        flagged = assistant.flag_unsupported_claim(
            [{"text": "O servidor exposto tinha porta aberta."},
             {"text": "O invasor usou credenciais roubadas de outro país."}],
            sources)
        self.assertTrue(flagged[0]["supported"])
        self.assertFalse(flagged[1]["supported"])
        self.assertEqual(flagged[1]["flag"], "sem suporte no caso")

    def test_flag_unsupported_claim_bad_input(self):
        with self.assertRaises(ValidationError):
            assistant.flag_unsupported_claim([{"text": "  "}], [])

    def test_request_clarification_vague(self):
        out = assistant.request_operator_clarification("O que ele fez com isso?")
        self.assertTrue(out["needs_clarification"])
        self.assertTrue(out["clarification_questions"])

    def test_request_clarification_clear(self):
        out = assistant.request_operator_clarification(
            "Quais alertas do host1 no dia 6?")
        self.assertFalse(out["needs_clarification"])

    def test_set_tone_and_verbosity(self):
        config = assistant.set_assistant_tone(None, "didático")
        self.assertEqual(config["tone"], "didático")
        self.assertEqual(config["verbosity"], "normal")
        config = assistant.set_assistant_verbosity(config, "detalhado")
        self.assertEqual(config["verbosity"], "detalhado")
        with self.assertRaises(ValidationError):
            assistant.set_assistant_tone(None, "sarcástico")
        with self.assertRaises(ValidationError):
            assistant.set_assistant_verbosity(None, "enorme")

    def test_limit_token_budget(self):
        config = assistant.limit_assistant_token_budget(None, 500, 5000)
        self.assertEqual(config["token_budget_per_response"], 500)
        self.assertEqual(config["token_budget_per_session"], 5000)
        with self.assertRaises(ValidationError):
            assistant.limit_assistant_token_budget(None, 6000, 5000)
        with self.assertRaises(ValidationError):
            assistant.limit_assistant_token_budget(None, 0, 5000)

    def test_track_token_usage(self):
        session = {"case_id": "C-001", "token_budget_per_session": 100}
        session = assistant.track_assistant_token_usage(session, 60)
        self.assertEqual(session["tokens_used"], 60)
        self.assertEqual(session["tokens_by_case"]["C-001"], 60)
        self.assertFalse(session["budget_exceeded"])
        session = assistant.track_assistant_token_usage(session, 50)
        self.assertTrue(session["budget_exceeded"])
        with self.assertRaises(ValidationError):
            assistant.track_assistant_token_usage({}, -1)

    def test_require_confirmation(self):
        config = assistant.require_confirmation_for_write(None, False)
        self.assertFalse(config["require_confirmation_for_write"])
        with self.assertRaises(ValidationError):
            assistant.require_confirmation_for_write(None, "sim")

    def test_preview_action(self):
        preview = assistant.preview_assistant_action(
            {"type": "create", "target": "caso C-001",
             "params": {"title": "Novo achado"}})
        self.assertTrue(preview["is_write"])
        self.assertTrue(preview["requires_confirmation"])
        self.assertTrue(preview["reversible"])
        read = assistant.preview_assistant_action(
            {"type": "search", "target": "logs"})
        self.assertFalse(read["is_write"])

    def test_preview_action_bad_input(self):
        with self.assertRaises(ValidationError):
            assistant.preview_assistant_action({"target": "x"})
        with self.assertRaises(ValidationError):
            assistant.preview_assistant_action({"type": "x", "params": "y"})

    def test_undo_action(self):
        history = [{"type": "create", "target": "a", "reversible": True},
                   {"type": "update", "target": "b", "reversible": True}]
        out = assistant.undo_assistant_action(history)
        self.assertEqual(out["undone"]["target"], "b")
        self.assertEqual(len(out["remaining_history"]), 1)
        self.assertEqual(len(history), 2)  # entrada não mutada

    def test_undo_action_errors(self):
        with self.assertRaises(ValidationError):
            assistant.undo_assistant_action([])
        with self.assertRaises(ValidationError):
            assistant.undo_assistant_action(
                [{"type": "delete", "target": "x", "reversible": False}])


class PluginRegistryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = Path(self.tmp.name) / "registry"
        self.pkg_v1 = Path(self.tmp.name) / "plugin-v1.zip"
        make_plugin_zip(self.pkg_v1, manifest_v1())

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_manifest(self):
        manifest = manifest_v1()
        self.assertEqual(manifest["manifest_version"], 2)
        self.assertEqual(manifest["name"], "teste-plugin")
        self.assertIn("coleta", manifest["capabilities"])

    def test_create_manifest_bad_name(self):
        with self.assertRaises(ValidationError):
            plugins.create_plugin_manifest_v2("Nome Inválido", "1.0.0",
                                              "Ana", ["x"])
        with self.assertRaises(ValidationError):
            plugins.create_plugin_manifest_v2("ok", "1.0", "Ana", ["x"])
        with self.assertRaises(ValidationError):
            plugins.create_plugin_manifest_v2("ok", "1.0.0", "Ana", [])

    def test_validate_manifest(self):
        self.assertTrue(plugins.validate_plugin_manifest_v2(manifest_v1())["valid"])
        bad = plugins.validate_plugin_manifest_v2({"manifest_version": 1})
        self.assertFalse(bad["valid"])
        self.assertGreater(len(bad["errors"]), 0)
        self.assertFalse(plugins.validate_plugin_manifest_v2("texto")["valid"])

    def test_sign_and_verify_package(self):
        data = b"pacote"
        signature = plugins.sign_plugin_package(data, KEY)
        self.assertTrue(plugins.verify_plugin_signature(data, signature, KEY))
        self.assertFalse(plugins.verify_plugin_signature(b"outro", signature, KEY))
        self.assertFalse(plugins.verify_plugin_signature(data, "zz", KEY))

    def test_sign_bad_input(self):
        with self.assertRaises(ValidationError):
            plugins.sign_plugin_package(b"", KEY)

    def test_install_and_list(self):
        record = plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        self.assertEqual(record["name"], "teste-plugin")
        self.assertEqual(record["version"], "1.0.0")
        self.assertTrue((self.registry / "teste-plugin" / "plugin.py").is_file())
        listed = plugins.list_installed_plugins(self.registry)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["name"], "teste-plugin")

    def test_install_twice_rejected(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        with self.assertRaises(ValidationError):
            plugins.install_plugin_from_file(self.pkg_v1, self.registry)

    def test_install_with_signature(self):
        data = self.pkg_v1.read_bytes()
        signature = plugins.sign_plugin_package(data, KEY)
        record = plugins.install_plugin_from_file(
            self.pkg_v1, self.registry, key=KEY, expected_signature=signature)
        self.assertEqual(record["name"], "teste-plugin")
        with self.assertRaises(ValidationError):
            plugins.install_plugin_from_file(
                self.pkg_v1, Path(self.tmp.name) / "outro",
                key=KEY, expected_signature="assinatura-falsa")

    def test_install_bad_package(self):
        bad = Path(self.tmp.name) / "bad.zip"
        bad.write_bytes("não é zip".encode("utf-8"))
        with self.assertRaises(ValidationError):
            plugins.install_plugin_from_file(bad, self.registry)
        no_manifest = Path(self.tmp.name) / "vazio.zip"
        with zipfile.ZipFile(no_manifest, "w") as zf:
            zf.writestr("x.txt", "x")
        with self.assertRaises(ValidationError):
            plugins.install_plugin_from_file(no_manifest, self.registry)

    def test_uninstall(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        with self.assertRaises(ValidationError):
            plugins.uninstall_plugin(self.registry, "teste-plugin")
        record = plugins.uninstall_plugin(self.registry, "teste-plugin",
                                          confirm=True)
        self.assertTrue(record["uninstalled"])
        self.assertEqual(plugins.list_installed_plugins(self.registry), [])
        with self.assertRaises(ValidationError):
            plugins.uninstall_plugin(self.registry, "teste-plugin", confirm=True)

    def test_update_preserves_config_and_rollback(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        plugin_dir = self.registry / "teste-plugin"
        (plugin_dir / "config.json").write_text('{"tema": "escuro"}')
        pkg_v2 = Path(self.tmp.name) / "plugin-v2.zip"
        manifest = manifest_v1()
        manifest["version"] = "1.1.0"
        manifest["capabilities"] = ["coleta", "exportação"]
        make_plugin_zip(pkg_v2, manifest)
        record = plugins.update_plugin_from_file(pkg_v2, self.registry)
        self.assertEqual(record["version"], "1.1.0")
        self.assertEqual(record["previous_version"], "1.0.0")
        self.assertEqual((plugin_dir / "config.json").read_text(),
                         '{"tema": "escuro"}')
        rolled = plugins.rollback_plugin_version(self.registry, "teste-plugin")
        self.assertEqual(rolled["version"], "1.0.0")
        self.assertEqual(rolled["rolled_back_from"], "1.1.0")

    def test_update_requires_newer_version(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        with self.assertRaises(ValidationError):
            plugins.update_plugin_from_file(self.pkg_v1, self.registry)

    def test_rollback_without_previous(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        with self.assertRaises(ValidationError):
            plugins.rollback_plugin_version(self.registry, "teste-plugin")

    def test_scan_dependencies(self):
        manifest = manifest_v1()
        manifest["dependencies"] = [
            {"name": "requests", "version": "2.28.0"},
            {"name": "json", "version": "3.10"},
        ]
        result = plugins.scan_plugin_dependencies(manifest)
        self.assertFalse(result["clean"])
        self.assertEqual(result["findings"][0]["severity"], "alta")
        clean = plugins.scan_plugin_dependencies(manifest_v1())
        self.assertTrue(clean["clean"])

    def test_scan_dependencies_external_flagged(self):
        manifest = manifest_v1()
        manifest["dependencies"] = [{"name": "biblioteca-xyz", "version": "1.0"}]
        result = plugins.scan_plugin_dependencies(manifest)
        self.assertEqual(result["findings"][0]["severity"], "média")

    def test_check_license(self):
        allowed = plugins.check_plugin_license(manifest_v1(), ["MIT", "Apache-2.0"])
        self.assertTrue(allowed["allowed"])
        denied = plugins.check_plugin_license(manifest_v1(), ["Apache-2.0"])
        self.assertFalse(denied["allowed"])
        self.assertIn("MIT", denied["reason"])
        with self.assertRaises(ValidationError):
            plugins.check_plugin_license(manifest_v1(), [])

    def test_rate_plugin(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        record = plugins.rate_plugin(self.registry, "teste-plugin", 5, "Ana")
        self.assertEqual(record["rating_average"], 5.0)
        record = plugins.rate_plugin(self.registry, "teste-plugin", 3, "Beto")
        self.assertEqual(record["rating_average"], 4.0)
        self.assertEqual(record["rating_count"], 2)
        with self.assertRaises(ValidationError):
            plugins.rate_plugin(self.registry, "teste-plugin", 6, "Ana")
        with self.assertRaises(ValidationError):
            plugins.rate_plugin(self.registry, "inexistente", 5, "Ana")

    def test_catalog_create_and_search(self):
        catalog = plugins.create_local_plugin_catalog(
            [manifest_v1(),
             plugins.create_plugin_manifest_v2("outro", "2.0.0", "Beto",
                                               ["exportação"])])
        self.assertEqual(catalog["total"], 2)
        self.assertEqual(catalog["by_capability"]["coleta"], ["teste-plugin"])
        found = plugins.search_local_plugin_catalog(catalog, capability="coleta")
        self.assertEqual(len(found), 1)
        found = plugins.search_local_plugin_catalog(catalog, query="exportação")
        self.assertEqual(found[0]["name"], "outro")
        self.assertEqual(len(plugins.search_local_plugin_catalog(catalog)), 2)

    def test_catalog_duplicate(self):
        with self.assertRaises(ValidationError):
            plugins.create_local_plugin_catalog([manifest_v1(), manifest_v1()])

    def test_bundle_with_case(self):
        plugins.install_plugin_from_file(self.pkg_v1, self.registry)
        case_dir = Path(self.tmp.name) / "caso-1"
        case_dir.mkdir()
        data = plugins.bundle_plugin_with_case(
            self.registry / "teste-plugin", case_dir)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            self.assertIn("plugin/manifest.json", zf.namelist())
            case_info = json.loads(zf.read("case.json"))
            self.assertEqual(case_info["case"], "caso-1")
            self.assertEqual(case_info["plugin"], "teste-plugin")

    def test_bundle_bad_dirs(self):
        with self.assertRaises(ValidationError):
            plugins.bundle_plugin_with_case(Path(self.tmp.name) / "nao-existe",
                                            Path(self.tmp.name))

    def test_compatibility(self):
        ok = plugins.test_plugin_compatibility(manifest_v1(), "1.5.0")
        self.assertTrue(ok["compatible"])
        manifest = manifest_v1()
        manifest["min_core_version"] = "2.0.0"
        bad = plugins.test_plugin_compatibility(manifest, "1.5.0")
        self.assertFalse(bad["compatible"])
        self.assertTrue(bad["reasons"])
        with self.assertRaises(ValidationError):
            plugins.test_plugin_compatibility(manifest_v1(), "versão")

    def test_compare_versions(self):
        old = manifest_v1()
        new = manifest_v1()
        new["version"] = "1.1.0"
        new["capabilities"] = ["coleta", "exportação"]
        result = plugins.compare_plugin_versions(old, new)
        self.assertTrue(result["upgrade"])
        self.assertEqual(result["added_capabilities"], ["exportação"])
        self.assertTrue(result["changes"])

    def test_compare_versions_downgrade(self):
        old = manifest_v1()
        new = manifest_v1()
        new["version"] = "0.9.0"
        result = plugins.compare_plugin_versions(old, new)
        self.assertFalse(result["upgrade"])
        self.assertIn("downgrade", result["changes"][0])

    def test_generate_sbom(self):
        sbom = plugins.generate_plugin_sbom(manifest_v1())
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["metadata"]["component"]["name"], "teste-plugin")
        self.assertEqual(len(sbom["components"]), 2)
        with self.assertRaises(ValidationError):
            plugins.generate_plugin_sbom({"name": "incompleto"})


class BriefingTest(unittest.TestCase):
    def test_create_briefing_note(self):
        note = briefing.create_briefing_note(
            "Decisão sobre o caso", ["Ponto 1", "Ponto 2"],
            case_id="C-001", decision_needed="Aprovar bloqueio?",
            author="Ana")
        self.assertEqual(note["points_count"], 2)
        self.assertEqual(note["decision_needed"], "Aprovar bloqueio?")
        self.assertIn("created_at", note)

    def test_create_briefing_note_limits(self):
        with self.assertRaises(ValidationError):
            briefing.create_briefing_note("T", [])
        with self.assertRaises(ValidationError):
            briefing.create_briefing_note("T", ["p"] * 11)
        with self.assertRaises(ValidationError):
            briefing.create_briefing_note("", ["ponto"])

    def test_schedule_delivery(self):
        note = briefing.create_briefing_note("T", ["p1"], case_id="C-001")
        scheduled = briefing.schedule_briefing_delivery(
            note, ["ana@exemplo.com", "Beto", "ana@exemplo.com"],
            "2999-01-01T09:00:00Z")
        self.assertEqual(scheduled["status"], "scheduled")
        self.assertEqual(len(scheduled["recipients"]), 2)

    def test_schedule_delivery_past(self):
        note = briefing.create_briefing_note("T", ["p1"])
        with self.assertRaises(ValidationError):
            briefing.schedule_briefing_delivery(note, ["Ana"],
                                                "2020-01-01T09:00:00Z")
        with self.assertRaises(ValidationError):
            briefing.schedule_briefing_delivery(note, [], "2999-01-01T09:00:00Z")

    def test_daily_briefing(self):
        daily = briefing.generate_daily_briefing(
            CASE, "2026-12-07T00:00:00Z",
            [{"timestamp": "2026-12-06T15:00:00Z", "description": "Novo alerta"},
             {"timestamp": "2026-12-06T14:00:00Z", "description": "Coleta feita"}])
        self.assertEqual(len(daily["new_events"]), 2)
        self.assertEqual(daily["new_events"][0]["description"], "Coleta feita")
        self.assertEqual(daily["top_findings"][0], "Servidor exposto")
        self.assertIn("2 evento(s)", daily["text"])

    def test_daily_briefing_bad_date(self):
        with self.assertRaises(ValidationError):
            briefing.generate_daily_briefing(CASE, "amanhã")

    def test_weekly_summary(self):
        summary = briefing.generate_weekly_summary(
            CASE, "2026-12-01T00:00:00Z",
            [{"type": "coleta", "description": "Logs"},
             {"type": "coleta", "description": "PCAP"},
             {"type": "análise", "description": "Triagem", "milestone": True}])
        self.assertEqual(summary["activities_total"], 3)
        self.assertEqual(summary["activities_by_type"]["coleta"], 2)
        self.assertEqual(summary["milestones"], ["Triagem"])
        self.assertEqual(summary["findings_by_severity"]["crítica"], 1)

    def test_weekly_summary_bad_input(self):
        with self.assertRaises(ValidationError):
            briefing.generate_weekly_summary(CASE, "2026-12-01T00:00:00Z",
                                             ["não é dict"])

    def test_situation_report(self):
        sitrep = briefing.create_situation_report(
            "C-001", "Incidente contido.",
            ["Host isolado", "Senha trocada"],
            "Risco residual baixo.", next_update="2026-12-08T09:00:00Z")
        self.assertEqual(sitrep["format"], "SITREP")
        self.assertTrue(sitrep["number"].startswith("SITREP-"))
        self.assertEqual(len(sitrep["developments"]), 2)

    def test_situation_report_bad_input(self):
        with self.assertRaises(ValidationError):
            briefing.create_situation_report("C-001", "Situação", [],
                                             "Avaliação")
        with self.assertRaises(ValidationError):
            briefing.create_situation_report("C-001", "Situação", ["x"],
                                             "Avaliação",
                                             next_update="sem data")

    def test_intelligence_estimate(self):
        estimate = briefing.create_intelligence_estimate(
            "Estimativa do caso",
            [{"name": "Ataque continua", "probability": 60,
              "indicators": ["novo alerta"], "implication": "Reforçar monitoração"},
             {"name": "Ataque cessou", "probability": 30,
              "indicators": ["silêncio de 24h"]}],
            case_id="C-001")
        self.assertEqual(estimate["most_likely"], "Ataque continua")
        self.assertAlmostEqual(
            estimate["scenarios"][0]["probability_normalized"], 66.67, places=1)
        self.assertAlmostEqual(
            sum(s["probability_normalized"] for s in estimate["scenarios"]),
            100.0, places=1)

    def test_intelligence_estimate_errors(self):
        with self.assertRaises(ValidationError):
            briefing.create_intelligence_estimate(
                "T", [{"name": "único", "probability": 100}])
        with self.assertRaises(ValidationError):
            briefing.create_intelligence_estimate(
                "T", [{"name": "a", "probability": 150},
                      {"name": "b", "probability": 10}])
        with self.assertRaises(ValidationError):
            briefing.create_intelligence_estimate(
                "T", [{"name": "a", "probability": 0},
                      {"name": "b", "probability": 0}])


if __name__ == "__main__":
    unittest.main()
