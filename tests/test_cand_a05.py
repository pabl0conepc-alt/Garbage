"""Testes do lote A05 (OSINT identidade e pessoas).

Fixtures sintéticas em memória; nenhuma rede ao vivo. Todas as funções
do módulo são offline.
"""

from __future__ import annotations

import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_identity as ident

A = {
    "username": "pablo.muniz",
    "email": "pablo.muniz@gmail.com",
    "phone": "(21) 99999-1234",
    "name": "Pablo Muniz",
    "location": "São Gonçalo, RJ",
    "platform": "github",
    "avatar_hash": "aabbccddeeff0011",
    "texts": ["Eu não sei o que fazer com isso porque ele disse que não era para mim."],
    "activity_hours": {9: 5, 10: 8, 11: 6, 21: 2},
    "timezone": "-03:00",
    "sources": ["github", "gitlab", "linkedin"],
}
B = {
    "username": "pablo.muniz",
    "email": "pablo.muniz@outlook.com",
    "phone": "(21) 99999-1234",
    "name": "Pablo Muniz",
    "location": "São Gonçalo, RJ",
    "platform": "gitlab",
    "avatar_hash": "aabbccddeeff0011",
    "texts": ["Eu não sei o que dizer sobre isso porque ele falou que não era para nós."],
    "activity_hours": {9: 4, 10: 9, 11: 5, 21: 3},
    "timezone": "-03:00",
    "sources": ["gitlab"],
}
C = {
    "username": "maria.silva",
    "email": "maria.silva@example.com",
    "phone": "(81) 98888-7777",
    "name": "Maria Silva",
    "location": "Recife, PE",
    "platform": "github",
    "avatar_hash": "0011223344556677",
    "texts": ["The quick brown fox jumps over the lazy dog and the cat was in the house."],
    "activity_hours": {2: 6, 3: 8, 4: 5},
    "timezone": "+01:00",
}


class UsernameEmailTests(unittest.TestCase):
    def test_igual(self):
        r = ident.identity_correlate_username_email("pablo.muniz", "pablo.muniz@gmail.com")
        self.assertEqual(r["score"], 1.0)
        self.assertIn("igual", r["matches"])
        self.assertTrue(r["same_person_likely"])

    def test_diferentes_score_baixo(self):
        r = ident.identity_correlate_username_email("joao", "maria@gmail.com")
        self.assertLess(r["score"], 0.5)
        self.assertFalse(r["same_person_likely"])

    def test_email_invalido(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_username_email("joao", "nao-e-email")

    def test_username_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_username_email("  ", "a@b.com")


class EmailPhoneTests(unittest.TestCase):
    def test_sem_records_indicio_fraco(self):
        r = ident.identity_correlate_email_phone("a@b.com", "(21) 99999-1234")
        self.assertEqual(r["score"], 0.2)
        self.assertFalse(r["same_person_likely"])

    def test_com_records_compartilhados(self):
        recs = [{"email": "a@b.com", "phone": "(21) 99999-1234"}, {"email": "a@b.com", "phone": "(21) 99999-1234"}]
        r = ident.identity_correlate_email_phone("a@b.com", "21999991234", records=recs)
        self.assertEqual(r["score"], 1.0)
        self.assertEqual(r["shared_records"], 2)

    def test_phone_curto(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_email_phone("a@b.com", "123")


class PhoneUsernameTests(unittest.TestCase):
    def test_com_records(self):
        recs = [{"phone": "(21) 99999-1234", "username": "pablo"}]
        r = ident.identity_correlate_phone_username("(21) 99999-1234", "pablo", records=recs)
        self.assertEqual(r["score"], 0.9)
        self.assertTrue(r["same_person_likely"])

    def test_sem_records(self):
        r = ident.identity_correlate_phone_username("(21) 99999-1234", "pablo")
        self.assertEqual(r["score"], 0.2)

    def test_records_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_phone_username("(21) 99999-1234", "pablo", records="x")


class AvatarTests(unittest.TestCase):
    def test_mesmo_hash(self):
        r = ident.identity_correlate_avatar("aabbccddeeff0011", "aabbccddeeff0011")
        self.assertEqual(r["hamming_distance"], 0)
        self.assertEqual(r["verdict"], "mesmo_avatar")

    def test_hashes_opostos(self):
        r = ident.identity_correlate_avatar("0" * 16, "f" * 16)
        self.assertEqual(r["hamming_distance"], 64)
        self.assertEqual(r["verdict"], "diferente")

    def test_hash_invalido(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_avatar("zzzz", "0000")
        with self.assertRaises(ValidationError):
            ident.identity_correlate_avatar("00", "0000")


class WritingStyleTests(unittest.TestCase):
    def test_textos_identicos(self):
        txt = ["Eu não sei o que fazer com isso porque ele disse que não era para mim."]
        r = ident.identity_correlate_writing_style(txt, txt)
        self.assertGreaterEqual(r["score"], 0.9)

    def test_textos_diferentes(self):
        r = ident.identity_correlate_writing_style(
            ["Eu não sei o que fazer com isso porque ele disse que não era para mim."],
            ["The quick brown fox jumps over the lazy dog and the cat was in the house."])
        self.assertLess(r["score"], 0.9)

    def test_lista_vazia(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_writing_style([], ["texto"])


class TimezoneTests(unittest.TestCase):
    def test_mesma_atividade(self):
        r = ident.identity_correlate_timezone({9: 5, 10: 8}, {9: 5, 10: 8})
        self.assertAlmostEqual(r["score"], 1.0, places=3)
        self.assertEqual(r["peak_hour_a"], 10)

    def test_atividade_oposta(self):
        r = ident.identity_correlate_timezone({9: 5, 10: 8}, {2: 5, 3: 8})
        self.assertLess(r["score"], 0.3)

    def test_fuso_diferente_penaliza(self):
        mesmo = ident.identity_correlate_timezone({9: 5, 10: 8}, {9: 5, 10: 8}, "-03:00", "-03:00")
        outro = ident.identity_correlate_timezone({9: 5, 10: 8}, {9: 5, 10: 8}, "-03:00", "+09:00")
        self.assertLess(outro["score"], mesmo["score"])

    def test_atividade_vazia(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_timezone({}, {9: 5})


class LanguageTests(unittest.TestCase):
    def test_mesmo_idioma_pt(self):
        r = ident.identity_correlate_language(
            ["Eu não sei o que fazer com isso porque ele disse que não era para mim."],
            ["Eu também não sei o que dizer sobre isso porque ele falou que não era para nós."])
        self.assertEqual(r["language_a"], "pt")
        self.assertTrue(r["same_language"])

    def test_idiomas_diferentes(self):
        r = ident.identity_correlate_language(
            ["Eu não sei o que fazer com isso porque ele disse que não era para mim."],
            ["The quick brown fox jumps over the lazy dog and the cat was in the house."])
        self.assertEqual(r["score"], 0.0)
        self.assertFalse(r["same_language"])

    def test_lista_vazia(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_language(["texto"], [])


class LocationTests(unittest.TestCase):
    def test_exato(self):
        r = ident.identity_correlate_location("São Gonçalo, RJ", "São Gonçalo, RJ")
        self.assertEqual(r["score"], 1.0)

    def test_cidades_diferentes(self):
        r = ident.identity_correlate_location("São Gonçalo, RJ", "Recife, PE")
        self.assertLess(r["score"], 0.5)

    def test_dict_cidade(self):
        r = ident.identity_correlate_location({"city": "Niterói", "state": "RJ"}, {"city": "Niterói", "country": "BR"})
        self.assertIn("cidade", r["matches"])

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_correlate_location("", "Recife")


class EvidenceTests(unittest.TestCase):
    def test_collect_ab(self):
        evs = ident.identity_evidence_collect(A, B)
        kinds = {e["type"] for e in evs}
        self.assertIn("username_email", kinds)
        self.assertIn("avatar", kinds)
        self.assertIn("location", kinds)
        for e in evs:
            self.assertAlmostEqual(e["contribution"], e["score"] * e["weight"], places=3)

    def test_collect_vazio(self):
        self.assertEqual(ident.identity_evidence_collect({}, {}), [])

    def test_weight(self):
        self.assertEqual(ident.identity_evidence_weight("avatar"), 0.20)
        with self.assertRaises(ValidationError):
            ident.identity_evidence_weight("telepatia")


class LinkScoreTests(unittest.TestCase):
    def test_ab_alto(self):
        r = ident.identity_link_score(A, B)
        self.assertGreaterEqual(r["score"], 0.5)
        self.assertTrue(r["same_person_likely"])

    def test_ac_baixo(self):
        r = ident.identity_link_score(A, C)
        self.assertLess(r["score"], 0.5)

    def test_sem_evidencias(self):
        r = ident.identity_link_score({}, {})
        self.assertEqual(r["score"], 0.0)

    def test_explain(self):
        r = ident.identity_link_explain(A, B)
        self.assertIn("evidences", r)
        self.assertTrue(r["explanations"])
        self.assertIn("pablo.muniz", r["summary"])


class ClusterTests(unittest.TestCase):
    def test_dois_clusters(self):
        clusters = ident.identity_cluster_profiles([A, B, C])
        self.assertEqual(len(clusters), 2)
        sizes = sorted(len(c) for c in clusters)
        self.assertEqual(sizes, [1, 2])

    def test_threshold_invalido(self):
        with self.assertRaises(ValidationError):
            ident.identity_cluster_profiles([A, B], threshold=1.5)

    def test_lista_vazia(self):
        with self.assertRaises(ValidationError):
            ident.identity_cluster_profiles([])

    def test_merge_suggest(self):
        suggestions = ident.identity_cluster_merge_suggest([[A], [B], [C]])
        self.assertTrue(any(s["cluster_a"] == 0 and s["cluster_b"] == 1 for s in suggestions))
        self.assertFalse(any(s["cluster_b"] == 2 and s["best_score"] >= 0.6 for s in suggestions))


class DisambiguateTests(unittest.TestCase):
    def test_unico(self):
        cands = [dict(A), dict(C)]
        ranked = ident.identity_disambiguate(cands, {"location": "São Gonçalo, RJ", "name": "Pablo Muniz"})
        self.assertEqual(ranked[0]["label"], "pablo.muniz")
        self.assertEqual(ranked[0]["verdict"], "unico")

    def test_attributes_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_disambiguate([A], {})

    def test_homonym_risk(self):
        r = ident.identity_homonym_risk("João Silva", [dict(A), dict(C), {"name": "João Silva"}])
        self.assertGreaterEqual(r["risk"], 0.4)
        self.assertEqual(r["candidates"], 3)
        r2 = ident.identity_homonym_risk("Quetzalcoatl Xyz")
        self.assertLess(r2["risk"], 0.4)


class ConfidenceTests(unittest.TestCase):
    def test_relatorio(self):
        evs = ident.identity_evidence_collect(A, B)
        r = ident.identity_confidence_report(A, evs)
        self.assertGreater(r["confidence"], 0.5)
        self.assertEqual(r["sources_count"], 3)

    def test_perfil_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_confidence_report({})


class InconsistencyTests(unittest.TestCase):
    def test_detecta_nascimento(self):
        recs = [
            {"source": "github", "name": "Pablo Muniz", "birthdate": "2000-01-01"},
            {"source": "linkedin", "name": "Pablo Muniz", "birthdate": "1999-05-05"},
        ]
        found = ident.identity_inconsistency_detect(recs)
        fields = {f["field"] for f in found}
        self.assertIn("birthdate", fields)
        self.assertEqual(found[0]["severity"] if found[0]["field"] == "birthdate" else "x", "alta")

    def test_sem_inconsistencia(self):
        recs = [{"source": "a", "name": "Pablo"}, {"source": "b", "name": "Pablo"}]
        self.assertEqual(ident.identity_inconsistency_detect(recs), [])

    def test_explain(self):
        found = ident.identity_inconsistency_detect([
            {"source": "a", "birthdate": "2000-01-01"},
            {"source": "b", "birthdate": "1999-05-05"},
        ])
        explained = ident.identity_inconsistency_explain(found)
        self.assertEqual(len(explained), 1)
        self.assertIn("birthdate", explained[0]["explanation"])
        self.assertIn("suggestion", explained[0])

    def test_explain_invalido(self):
        with self.assertRaises(ValidationError):
            ident.identity_inconsistency_explain([{"sem_field": 1}])


class TimelineTests(unittest.TestCase):
    SIGHTINGS = [
        {"date": "2024-01-10", "source": "github", "identifier": "pablo.muniz"},
        {"date": "2024-01-15", "source": "gitlab", "identifier": "pablo.muniz"},
        {"date": "2024-08-01", "source": "github", "identifier": "pablo.muniz"},
        {"date": "2024-08-05", "source": "linkedin", "identifier": "pablo.muniz"},
    ]

    def test_first_last(self):
        self.assertEqual(ident.identity_first_seen(self.SIGHTINGS)["date"], "2024-01-10")
        self.assertEqual(ident.identity_last_seen(self.SIGHTINGS)["date"], "2024-08-05")

    def test_span(self):
        r = ident.identity_activity_span(self.SIGHTINGS)
        self.assertEqual(r["days"], 208)
        self.assertEqual(r["active_days"], 4)
        self.assertEqual(r["span"], "medio")

    def test_dormancy_e_reactivation(self):
        gaps = ident.identity_dormancy_detect(self.SIGHTINGS, threshold_days=180)
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["days"], 199)
        reativ = ident.identity_reactivation_detect(self.SIGHTINGS, threshold_days=180)
        self.assertEqual(len(reativ), 1)
        self.assertEqual(reativ[0]["reactivated_at"], "2024-08-01")

    def test_sem_dormencia(self):
        self.assertEqual(ident.identity_dormancy_detect(self.SIGHTINGS[:2]), [])

    def test_data_invalida(self):
        with self.assertRaises(ValidationError):
            ident.identity_first_seen([{"date": "ontem"}])
        with self.assertRaises(ValidationError):
            ident.identity_dormancy_detect(self.SIGHTINGS, threshold_days=0)

    def test_event_dedupe(self):
        events = [
            {"date": "2024-01-10", "type": "post", "title": "Lançamento do projeto Garbeige"},
            {"date": "2024-01-10", "type": "post", "title": "Lançamento do projeto Garbeige!"},
            {"date": "2024-02-01", "type": "post", "title": "Outro assunto"},
        ]
        r = ident.identity_event_dedupe(events)
        self.assertEqual(r["kept"], 2)
        self.assertEqual(r["removed"], 1)

    def test_event_data_invalida(self):
        with self.assertRaises(ValidationError):
            ident.identity_event_dedupe([{"date": "x", "type": "post"}])


class MigrationTests(unittest.TestCase):
    def test_migracao(self):
        profiles = [
            {"username": "pablo_old", "name": "Pablo Muniz", "platform": "github", "last_seen": "2024-01-01"},
            {"username": "pablo_new", "name": "Pablo Muniz", "platform": "gitlab", "first_seen": "2024-02-01"},
        ]
        r = ident.identity_handle_migration(profiles)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["direction"], "pablo_old -> pablo_new")
        self.assertTrue(r[0]["likely_migration"])

    def test_sem_migracao_nomes_diferentes(self):
        profiles = [
            {"username": "pablo_old", "name": "Pablo Muniz", "last_seen": "2024-01-01"},
            {"username": "maria_new", "name": "Maria Silva", "first_seen": "2024-02-01"},
        ]
        self.assertEqual(ident.identity_handle_migration(profiles), [])

    def test_overlap_matrix(self):
        r = ident.identity_platform_overlap_matrix([A, B, C])
        self.assertIn("github", r["platforms"])
        self.assertGreaterEqual(r["matrix"]["github"]["gitlab"], 1)
        self.assertEqual(r["matrix"]["github"]["github"], r["identifiers_per_platform"]["github"])

    def test_cross_platform_summary(self):
        r = ident.identity_cross_platform_summary([A, B, C])
        self.assertEqual(r["platform_count"], 2)
        self.assertIn("pablo.muniz", r["usernames"])
        self.assertIn("pablo.muniz@gmail.com", r["emails"])


class ReportTests(unittest.TestCase):
    def test_build(self):
        evs = ident.identity_evidence_collect(A, B)
        r = ident.identity_report_build(A, evs, ["github", "gitlab"])
        self.assertEqual(r["subject"], "pablo.muniz")
        self.assertIn("disclaimer", r)
        self.assertGreater(r["confidence"], 0.5)

    def test_build_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_report_build({})

    def test_redact(self):
        report = ident.identity_report_build(A, [], ["github"])
        r = ident.identity_report_redact(report)
        self.assertIn("email", r["redacted_fields"])
        self.assertIn("phone", r["redacted_fields"])
        self.assertNotEqual(r["report"]["profile"]["email"], A["email"])
        self.assertTrue(r["report"]["profile"]["email"].endswith("@gmail.com"))

    def test_redact_campos_escolhidos(self):
        report = ident.identity_report_build(A, [], ["github"])
        r = ident.identity_report_redact(report, fields=["email"])
        self.assertEqual(r["redacted_fields"], ["email"])

    def test_redact_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_report_redact({})


class PiiTests(unittest.TestCase):
    TEXT = "Contato: joao.silva@example.com, CPF 123.456.789-09, tel (21) 99999-1234, CEP 24400-000."

    def test_scan(self):
        found = ident.identity_pii_scan_text(self.TEXT)
        kinds = {f["type"] for f in found}
        self.assertIn("email", kinds)
        self.assertIn("cpf", kinds)
        self.assertIn("telefone", kinds)
        self.assertIn("cep", kinds)
        self.assertTrue(all(f["masked"] != f["value"] for f in found))

    def test_scan_limpo(self):
        self.assertEqual(ident.identity_pii_scan_text("texto sem dados pessoais"), [])

    def test_scan_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_pii_scan_text("  ")

    def test_classify(self):
        found = ident.identity_pii_scan_text(self.TEXT)
        classified = ident.identity_pii_classify(found)
        by_type = {c["type"]: c for c in classified}
        self.assertEqual(by_type["cpf"]["sensitivity"], "alta")
        self.assertEqual(by_type["email"]["sensitivity"], "media")
        self.assertEqual(by_type["cep"]["sensitivity"], "baixa")

    def test_classify_invalido(self):
        with self.assertRaises(ValidationError):
            ident.identity_pii_classify([{"sem_tipo": 1}])

    def test_minimization(self):
        bad = ident.identity_data_minimization_check({"profile": {"username": "x", "cpf": "123.456.789-09"}})
        self.assertFalse(bad["ok"])
        self.assertIn("cpf", bad["unnecessary_fields"])
        good = ident.identity_data_minimization_check({"profile": {"username": "x"}})
        self.assertTrue(good["ok"])


class ProvenanceTests(unittest.TestCase):
    def test_reliability(self):
        self.assertEqual(ident.identity_source_reliability("github")["score"], 0.90)
        self.assertEqual(ident.identity_source_reliability("forum")["level"], "medio")
        self.assertEqual(ident.identity_source_reliability("fonte_qualquer")["score"], 0.30)
        self.assertEqual(ident.identity_source_reliability({"type": "linkedin"})["score"], 0.80)

    def test_reliability_vazia(self):
        with self.assertRaises(ValidationError):
            ident.identity_source_reliability("")

    def test_provenance(self):
        r = ident.identity_finding_provenance("perfil no GitHub", "github", "consulta_api", "2026-12-01")
        self.assertEqual(r["collected_at"], "2026-12-01")
        self.assertEqual(r["method"], "consulta_api")

    def test_provenance_data_invalida(self):
        with self.assertRaises(ValidationError):
            ident.identity_finding_provenance("achado", "github", "api", "ontem")

    def test_freshness(self):
        r = ident.identity_finding_freshness({"date": "2026-01-01"}, reference_date="2026-01-15")
        self.assertEqual(r["age_days"], 14)
        self.assertEqual(r["freshness"], "atual")
        old = ident.identity_finding_freshness({"date": "2024-01-01"}, reference_date="2026-01-15")
        self.assertEqual(old["freshness"], "obsoleto")

    def test_freshness_futura(self):
        with self.assertRaises(ValidationError):
            ident.identity_finding_freshness({"date": "2027-01-01"}, reference_date="2026-01-15")


class DuplicateAliasTests(unittest.TestCase):
    def test_duplicate(self):
        dups = ident.identity_duplicate_person_detect([A, B, C])
        self.assertEqual(len(dups), 1)
        self.assertEqual(set(dups[0]["indices"]), {0, 1})

    def test_sem_duplicata(self):
        self.assertEqual(ident.identity_duplicate_person_detect([A, C]), [])

    def test_alias_chain(self):
        r = ident.identity_alias_chain([A, B, C])
        self.assertEqual(r["chain_count"], 2)
        big = [c for c in r["chains"] if c["size"] == 2][0]
        self.assertIn("pablo.muniz", big["aliases"])
        self.assertTrue(r["edges"])


class SearchUrlTests(unittest.TestCase):
    def test_dorking(self):
        urls = ident.identity_search_dorking("Pablo Muniz", username="pablo.muniz", email="pablo@gmail.com")
        engines = {u["engine"] for u in urls}
        self.assertEqual(engines, {"google", "bing", "duckduckgo"})
        self.assertTrue(all(u["url"].startswith("https://") for u in urls))
        self.assertTrue(any("Pablo+Muniz" in u["url"] for u in urls))

    def test_dorking_vazio(self):
        with self.assertRaises(ValidationError):
            ident.identity_search_dorking("  ")

    def test_image_search(self):
        urls = ident.identity_image_search_urls("Pablo Muniz", username="pablo.muniz",
                                                avatar_url="https://example.com/avatar.png")
        self.assertIn("google_images", urls)
        self.assertIn("tineye", urls)
        self.assertIn("example.com", urls["tineye"])

    def test_image_search_sem_avatar(self):
        urls = ident.identity_image_search_urls("Pablo Muniz")
        self.assertNotIn("tineye", urls)

    def test_news_monitor(self):
        urls = ident.identity_news_monitor_urls("Pablo Muniz", username="pablo.muniz")
        engines = {u["engine"] for u in urls}
        self.assertEqual(engines, {"google_news", "bing_news"})
        self.assertEqual(len(urls), 4)


if __name__ == "__main__":
    unittest.main()
