"""Testes do lote A04 (OSINT identidade e pessoas).

Fixtures sintéticas em memória; nenhuma rede ao vivo. O FETCH do módulo é
substituído por fakes que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_people
from garbage_intel.net import FetchResult, NetworkError


def _result(url: str, status: int, body: bytes) -> FetchResult:
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=body,
        sha256="0" * 64,
        address="203.0.113.1",
        elapsed_ms=1,
    )


def _json_result(url: str, status: int, payload) -> FetchResult:
    return _result(url, status, json.dumps(payload).encode("utf-8"))


_IBGE_PAYLOAD = [
    {
        "nome": "Maria",
        "sexo": "F",
        "localidade": "BR",
        "res": [
            {"periodo": "1930[", "frequencia": 100},
            {"periodo": "1940[", "frequencia": 200},
            {"periodo": "1950[", "frequencia": 150},
        ],
    },
    {
        "nome": "Maria",
        "sexo": "M",
        "localidade": "BR",
        "res": [
            {"periodo": "1930[", "frequencia": 10},
            {"periodo": "1940[", "frequencia": 20},
        ],
    },
]

_ORCID_PERSON = {
    "name": {"given-names": {"value": "Maria"}, "family-name": {"value": "Silva"}},
    "biography": {"content": "Pesquisadora brasileira."},
    "keywords": {"keyword": [{"content": "osint"}, {"content": "seguranca"}]},
}

_ORCID_SEARCH = {
    "num-found": 2,
    "result": [
        {"orcid-identifier": {"path": "0000-0002-1825-0097"}, "given-names": "Maria", "family-name": "Silva"},
        {"orcid-identifier": {"path": "0000-0001-2345-6789"}, "given-names": "Maria", "family-name": "Souza"},
    ],
}


class ParseTests(unittest.TestCase):
    def test_composto_particula_sufixo(self):
        out = osint_people.person_name_parse("Maria José da Silva Filho")
        self.assertEqual(out["first_name"], "Maria José")
        self.assertEqual(out["surnames"], ["Silva"])
        self.assertEqual(out["last_name"], "Silva")
        self.assertEqual(out["particles"], ["da"])
        self.assertEqual(out["suffix"], "Filho")
        self.assertTrue(out["compound"])

    def test_simples(self):
        out = osint_people.person_name_parse("Carlos Silva")
        self.assertEqual(out["first_name"], "Carlos")
        self.assertEqual(out["surnames"], ["Silva"])
        self.assertEqual(out["suffix"], "")
        self.assertFalse(out["compound"])

    def test_vazio_e_invalido(self):
        for ruim in ("", "  ", 123, None, "Maria123 Silva"):
            with self.subTest(ruim=ruim), self.assertRaises(ValidationError):
                osint_people.person_name_parse(ruim)  # type: ignore[arg-type]


class NormalizeTests(unittest.TestCase):
    def test_caixa_particulas_e_junior(self):
        self.assertEqual(osint_people.person_name_normalize("  MARIA   josé DA silva "), "Maria José da Silva")
        self.assertEqual(osint_people.person_name_normalize("carlos junior"), "Carlos Júnior")

    def test_vazio(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_normalize("")


class VariantsTests(unittest.TestCase):
    def test_variacoes(self):
        variants = osint_people.person_name_variants("Pablo Arraes Muniz")
        self.assertIn("Pablo Arraes Muniz", variants)
        self.assertIn("Pablo Muniz", variants)
        self.assertIn("Muniz, Pablo", variants)
        self.assertIn("P. Muniz", variants)
        self.assertIn("Pablo A. Muniz", variants)
        self.assertEqual(len(variants), len(set(variants)))
        self.assertLessEqual(len(variants), 20)

    def test_sem_sobrenome(self):
        self.assertEqual(osint_people.person_name_variants("Madonna"), ["Madonna"])

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_variants("")


class NicknameTests(unittest.TestCase):
    def test_curados(self):
        apelidos = osint_people.person_name_nickname_candidates("José Carlos Silva")
        self.assertIn("zé", apelidos)
        self.assertIn("carlinhos", apelidos)

    def test_diminutivo_generico(self):
        apelidos = osint_people.person_name_nickname_candidates("Mariana Souza")
        self.assertIn("Marianinha", apelidos)

    def test_sem_duplicata_case_insensitive(self):
        apelidos = osint_people.person_name_nickname_candidates("Maria Silva")
        self.assertEqual(len(apelidos), len({item.lower() for item in apelidos}))
        self.assertLessEqual(len(apelidos), 15)


class PhoneticTests(unittest.TestCase):
    def test_soundex(self):
        self.assertEqual(osint_people.person_name_phonetic_soundex("Silva"), "S410")
        self.assertEqual(osint_people.person_name_phonetic_soundex("Souza"), "S200")
        self.assertEqual(osint_people.person_name_phonetic_soundex("Santos"), "S532")

    def test_soundex_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_phonetic_soundex("")

    def test_metaphone(self):
        self.assertEqual(osint_people.person_name_phonetic_metaphone("Silva"), "SLV")
        self.assertEqual(osint_people.person_name_phonetic_metaphone("Santos"), "SNTS")
        self.assertEqual(osint_people.person_name_phonetic_metaphone("Souza"), "S")

    def test_metaphone_regras_pt(self):
        self.assertEqual(osint_people.person_name_phonetic_metaphone("Chaves"), "XVS")
        self.assertEqual(osint_people.person_name_phonetic_metaphone("Carvalho"), "KRVL")


class SimilarityTests(unittest.TestCase):
    def test_identicos(self):
        out = osint_people.person_name_similarity("Maria Silva", "Maria Silva")
        self.assertEqual(out["score"], 1.0)
        self.assertTrue(out["phonetic_match"])
        self.assertEqual(out["shared_tokens"], ["maria", "silva"])

    def test_diferentes(self):
        out = osint_people.person_name_similarity("Silva", "Souza")
        self.assertLess(out["score"], 0.3)
        self.assertFalse(out["phonetic_match"])

    def test_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_similarity("Maria", "")


class MatchScoreTests(unittest.TestCase):
    def test_match_total(self):
        out = osint_people.person_name_match_score(
            {"name": "Maria Silva", "email": "maria@x.com"},
            {"name": "Maria Silva", "email": "maria@x.com", "birth_year": 1990},
        )
        self.assertEqual(out["score"], 1.0)
        self.assertEqual(out["verdict"], "match")
        self.assertIn("mesmo e-mail", out["evidence"])

    def test_sem_match(self):
        out = osint_people.person_name_match_score({"name": "Maria Silva"}, {"name": "João Pedro"})
        self.assertEqual(out["verdict"], "sem_match")
        self.assertLess(out["score"], 0.4)

    def test_username_e_ano(self):
        out = osint_people.person_name_match_score(
            {"name": "Ana Souza", "username": "ana.souza", "birth_year": 1985},
            {"name": "Ana Souza", "username": "ana.souza", "birth_year": 1985},
        )
        self.assertEqual(out["verdict"], "match")

    def test_registro_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_match_score({"nome": ""}, {"name": "Ana"})
        with self.assertRaises(ValidationError):
            osint_people.person_name_match_score("não-dict", {"name": "Ana"})  # type: ignore[arg-type]


class CensusTests(unittest.TestCase):
    def test_frequencia(self):
        fake = lambda url, **kw: _json_result(url, 200, _IBGE_PAYLOAD)
        out = osint_people.person_name_census_frequency("Maria Silva", fetcher=fake)
        self.assertTrue(out["found"])
        self.assertEqual(out["total_frequency"], 480)
        self.assertEqual(out["by_sex"], {"F": 450, "M": 30})
        self.assertEqual(out["periods"][0], {"periodo": "1930[", "decade": 1930, "frequencia": 110})
        self.assertIn("servicodados.ibge.gov.br", out["url"])

    def test_frequencia_nao_encontrado(self):
        fake = lambda url, **kw: _json_result(url, 200, [])
        out = osint_people.person_name_census_frequency("Xyzqw", fetcher=fake)
        self.assertFalse(out["found"])
        self.assertEqual(out["total_frequency"], 0)

    def test_frequencia_erro_http(self):
        fake = lambda url, **kw: _result(url, 500, b"erro")
        with self.assertRaises(NetworkError):
            osint_people.person_name_census_frequency("Maria", fetcher=fake)

    def test_tendencia(self):
        fake = lambda url, **kw: _json_result(url, 200, _IBGE_PAYLOAD)
        out = osint_people.person_name_popularity_trend("Maria Silva", fetcher=fake)
        self.assertEqual(out["trend"][0], {"decade": 1930, "frequency": 110})
        self.assertEqual(out["peak_decade"], 1940)
        self.assertEqual(out["peak_frequency"], 220)
        self.assertAlmostEqual(out["growth"], (150 - 110) / 110, places=4)

    def test_tendencia_sem_dados(self):
        fake = lambda url, **kw: _json_result(url, 200, [])
        out = osint_people.person_name_popularity_trend("Xyzqw", fetcher=fake)
        self.assertEqual(out["trend"], [])
        self.assertIsNone(out["peak_decade"])
        self.assertIsNone(out["growth"])


class CompoundSuffixParticleTests(unittest.TestCase):
    def test_composto_curado(self):
        out = osint_people.person_name_compound_detect("Maria José Silva")
        self.assertTrue(out["compound"])
        self.assertEqual(out["first_name"], "Maria José")
        self.assertEqual(out["confidence"], "alta")

    def test_composto_generico(self):
        out = osint_people.person_name_compound_detect("Ana Beatriz Souza")
        self.assertTrue(out["compound"])

    def test_nao_composto(self):
        out = osint_people.person_name_compound_detect("Carlos Silva")
        self.assertFalse(out["compound"])
        self.assertEqual(out["first_name"], "Carlos")

    def test_um_token(self):
        out = osint_people.person_name_compound_detect("Madonna")
        self.assertFalse(out["compound"])

    def test_sufixo(self):
        out = osint_people.person_name_suffix_detect("Carlos Silva Neto")
        self.assertEqual(out, {"suffix": "Neto", "base_name": "Carlos Silva", "has_suffix": True})
        self.assertEqual(osint_people.person_name_suffix_detect("Carlos Silva Junior")["suffix"], "Júnior")

    def test_sem_sufixo(self):
        out = osint_people.person_name_suffix_detect("Carlos Silva")
        self.assertFalse(out["has_suffix"])
        self.assertEqual(out["base_name"], "Carlos Silva")

    def test_particulas(self):
        out = osint_people.person_name_particle_normalize("MARIA DA SILVA DOS SANTOS")
        self.assertEqual(out["name"], "Maria da Silva dos Santos")
        self.assertEqual(out["particles"], ["da", "dos"])

    def test_transliterar(self):
        self.assertEqual(osint_people.person_name_transliterate("João da Conceição"), "Joao da Conceicao")
        self.assertTrue(osint_people.person_name_transliterate("Ângela Çelik").isascii())


class SearchUrlTests(unittest.TestCase):
    def test_buscadores(self):
        urls = osint_people.person_name_search_urls("Maria Silva")
        self.assertIn("google.com/search?q=Maria+Silva", urls["google"])
        self.assertIn("duckduckgo.com", urls["duckduckgo"])
        self.assertIn("bing.com", urls["bing"])
        self.assertEqual(len(urls), 5)

    def test_aspas(self):
        urls = osint_people.person_name_quoted_search_urls("Maria Silva")
        self.assertIn("%22Maria+Silva%22", urls["google_exact"])
        self.assertIn("site%3Alinkedin.com", urls["google_linkedin"])
        self.assertIn("filetype%3Apdf", urls["google_pdf"])

    def test_aspas_com_termos(self):
        urls = osint_people.person_name_quoted_search_urls("Maria Silva", ["engenheira", "São Paulo"])
        self.assertIn("engenheira", urls["google_exact_terms"])
        self.assertIn("S%C3%A3o+Paulo", urls["google_exact_terms"])

    def test_aspas_termos_invalidos(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_quoted_search_urls("Maria Silva", [""])  # type: ignore[list-item]

    def test_nome_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_name_search_urls("")


class UsernameHandleTests(unittest.TestCase):
    def test_usernames(self):
        candidates = osint_people.person_name_username_candidates("Pablo Arraes Muniz")
        self.assertIn("pablo.muniz", candidates)
        self.assertIn("pablo_muniz", candidates)
        self.assertIn("p.muniz", candidates)
        self.assertIn("pablo.a.muniz", candidates)
        self.assertTrue(all(c.isascii() and c.islower() for c in candidates))
        self.assertLessEqual(len(candidates), 30)

    def test_username_sem_sobrenome(self):
        self.assertEqual(osint_people.person_name_username_candidates("Madonna"), ["madonna"])

    def test_handles_por_plataforma(self):
        handles = osint_people.person_name_social_handle_candidates("Ana Clara Souza")
        self.assertEqual(set(handles), {"instagram", "x", "github", "linkedin", "tiktok", "telegram", "threads", "bluesky"})
        self.assertEqual(handles["instagram"], ["ana.souza", "ana_souza", "ana-souza"])
        self.assertLessEqual(len(handles["github"]), 3)


class RecordLinkTests(unittest.TestCase):
    def test_liga_sem_conflito(self):
        out = osint_people.person_record_link(
            {"name": "Maria Silva", "email": "maria@x.com"},
            {"name": "Maria Silva", "email": "maria@x.com"},
        )
        self.assertTrue(out["linked"])
        self.assertEqual(out["verdict"], "match")
        self.assertEqual(out["conflicts"], [])

    def test_nao_liga_com_conflito_de_email(self):
        out = osint_people.person_record_link(
            {"name": "Maria Silva", "email": "maria@x.com"},
            {"name": "Maria Silva", "email": "outra@y.com"},
        )
        self.assertFalse(out["linked"])
        self.assertEqual(len(out["conflicts"]), 1)
        self.assertEqual(out["conflicts"][0]["field"], "email")

    def test_conflitos_varios(self):
        out = osint_people.person_record_conflict_detect(
            {"name": "Maria Silva", "email": "a@x.com", "birth_year": 1990},
            {"name": "João Pedro", "email": "b@y.com", "birth_year": 1980},
        )
        self.assertTrue(out["has_conflict"])
        fields = {c["field"] for c in out["conflicts"]}
        self.assertIn("email", fields)
        self.assertIn("birth_year", fields)
        self.assertEqual(out["count"], len(out["conflicts"]))

    def test_sem_conflito(self):
        out = osint_people.person_record_conflict_detect({"name": "Maria Silva"}, {"name": "Maria Silva"})
        self.assertFalse(out["has_conflict"])

    def test_dedupe(self):
        records = [{"name": "Maria Silva"}, {"name": "Maria Silva"}, {"name": "João Pedro"}]
        out = osint_people.person_record_dedupe(records)
        self.assertEqual(len(out["records"]), 2)
        self.assertEqual(out["removed_count"], 1)
        self.assertEqual(out["groups"], [[0, 1], [2]])

    def test_dedupe_threshold_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_record_dedupe([{"name": "Ana"}], threshold=1.5)
        with self.assertRaises(ValidationError):
            osint_people.person_record_dedupe([{"name": "Ana"}], threshold=0)

    def test_alias(self):
        record = {
            "name": "Maria Silva",
            "nicknames": ["Mari"],
            "usernames": ["maria.silva"],
            "emails": ["maria.silva@x.com"],
            "previous_names": ["Maria Souza"],
        }
        aliases = osint_people.person_alias_evidence(record)
        by_alias = {item["alias"]: item for item in aliases}
        self.assertEqual(by_alias["Mari"]["source"], "nickname")
        self.assertEqual(by_alias["maria.silva"]["source"], "username")
        self.assertEqual(by_alias["Maria Souza"]["source"], "previous_name")
        self.assertTrue(all(0 < item["confidence"] <= 1 for item in aliases))

    def test_alias_sem_nome(self):
        with self.assertRaises(ValidationError):
            osint_people.person_alias_evidence({})

    def test_identidade(self):
        record = {"name": "Maria Silva", "email": "m@x.com", "username": "maria.silva",
                  "location": "São Paulo", "bio": "engenheira", "birth_year": 1990,
                  "links": ["https://example.com"], "photo": "https://example.com/foto.jpg"}
        out = osint_people.person_identity_score(record)
        self.assertEqual(out["score"], 100)
        self.assertEqual(out["level"], "alto")
        self.assertEqual(out["missing"], [])

    def test_identidade_minima(self):
        out = osint_people.person_identity_score({"name": "Maria Silva"})
        self.assertEqual(out["score"], 20)
        self.assertEqual(out["level"], "baixo")
        self.assertIn("email", out["missing"])


class TimelineActivityTests(unittest.TestCase):
    def test_timeline(self):
        events = [
            {"date": "2020-05-01", "title": "Formatura", "source": "Lattes", "kind": "educacao"},
            {"date": "2018", "title": "Ingresso na universidade"},
            {"date": "2020-01-15", "title": "Artigo publicado"},
        ]
        out = osint_people.person_timeline_build(events)
        self.assertEqual([e["title"] for e in out["events"]],
                         ["Ingresso na universidade", "Artigo publicado", "Formatura"])
        self.assertEqual(out["start"], "2018")
        self.assertEqual(out["end"], "2020-05-01")
        self.assertEqual(out["by_year"], {"2018": 1, "2020": 2})
        self.assertEqual(out["span_years"], 2)
        self.assertEqual(out["count"], 3)

    def test_timeline_vazia(self):
        out = osint_people.person_timeline_build([])
        self.assertEqual(out["count"], 0)
        self.assertEqual(out["start"], "")

    def test_timeline_data_invalida(self):
        with self.assertRaises(ValidationError):
            osint_people.person_timeline_build([{"date": "01/05/2020", "title": "X"}])
        with self.assertRaises(ValidationError):
            osint_people.person_timeline_build([{"date": "2020", "title": ""}])

    def test_activity_hours(self):
        posts = [{"hour": 14}] * 5 + [{"hour": 3}] * 2 + [{"timestamp": "2026-01-01T09:30:00Z"}]
        out = osint_people.person_activity_hours(posts)
        self.assertEqual(out["histogram"]["14"], 5)
        self.assertEqual(out["histogram"]["3"], 2)
        self.assertEqual(out["histogram"]["9"], 1)
        self.assertEqual(out["peak_hour"], 14)
        self.assertEqual(out["peak_period"], "tarde")
        self.assertEqual(out["by_period"], {"madrugada": 2, "manhã": 1, "tarde": 5, "noite": 0})
        self.assertEqual(out["total"], 8)

    def test_activity_hora_invalida(self):
        with self.assertRaises(ValidationError):
            osint_people.person_activity_hours([{"hour": 25}])
        with self.assertRaises(ValidationError):
            osint_people.person_activity_hours([])
        with self.assertRaises(ValidationError):
            osint_people.person_activity_hours([{"timestamp": "ontem"}])

    def test_timezone_infer(self):
        posts = [{"hour": 17}] * 6 + [{"hour": 3}] * 2
        out = osint_people.person_timezone_infer(posts)
        self.assertEqual(out["offset_hours"], -3)
        self.assertEqual(out["peak_hour_utc"], 17)
        self.assertGreater(out["confidence"], 0.5)

    def test_timezone_sem_posts(self):
        with self.assertRaises(ValidationError):
            osint_people.person_timezone_infer([])


class LanguageStyleTests(unittest.TestCase):
    def test_idioma_pt(self):
        out = osint_people.person_language_profile(["O Brasil é um país muito grande e bonito, com muita gente boa."])
        self.assertEqual(out["dominant"], "pt")
        self.assertGreater(out["languages"]["pt"], 0.5)

    def test_idioma_en(self):
        out = osint_people.person_language_profile(["The quick brown fox jumps over the lazy dog and runs to the forest."])
        self.assertEqual(out["dominant"], "en")

    def test_idioma_indefinido(self):
        out = osint_people.person_language_profile(["xyz abc qwerty"])
        self.assertEqual(out["dominant"], "indefinido")

    def test_idioma_vazio(self):
        with self.assertRaises(ValidationError):
            osint_people.person_language_profile([])

    def test_estilo(self):
        out = osint_people.person_writing_style_fingerprint(["Olá! Tudo bem? Eu gosto muito de café."])
        self.assertEqual(out["texts"], 1)
        self.assertEqual(out["avg_words_per_text"], 8.0)
        self.assertEqual(out["punctuation"], {"!": 1, "?": 1, ".": 1})
        self.assertEqual(out["vocabulary_richness"], 1.0)
        self.assertEqual(out["emoji_count"], 0)

    def test_estilo_emoji_e_digitos(self):
        out = osint_people.person_writing_style_fingerprint(["Comprei 2 ingressos 😀😀"])
        self.assertEqual(out["emoji_count"], 2)
        self.assertGreater(out["digit_ratio"], 0)

    def test_estilo_vazio(self):
        with self.assertRaises(ValidationError):
            osint_people.person_writing_style_fingerprint([])


class HintsGraphTests(unittest.TestCase):
    def test_location_hints(self):
        record = {"name": "Maria", "location": "São Paulo, Brasil", "bio": "moro no Rio de Janeiro",
                  "email": "maria@empresa.com.br"}
        out = osint_people.person_location_hints(record)
        values = [hint["value"] for hint in out["hints"]]
        self.assertIn("São Paulo, Brasil", values)
        self.assertIn("Rio de Janeiro", values)
        self.assertIn("Brasil (e-mail .br)", values)
        self.assertEqual(out["candidates"], values)

    def test_location_hints_vazio(self):
        out = osint_people.person_location_hints({"name": "Maria"})
        self.assertEqual(out["hints"], [])

    def test_location_consistency(self):
        hints = [
            {"value": "São Paulo, Brasil", "source": "perfil", "confidence": 0.9},
            {"value": "Brasil (e-mail .br)", "source": "email", "confidence": 0.7},
        ]
        out = osint_people.person_location_consistency(hints)
        self.assertEqual(out["consistency"], 1.0)
        self.assertEqual(out["verdict"], "consistente")

    def test_location_inconsistencia(self):
        out = osint_people.person_location_consistency({"location": "São Paulo, Brasil", "bio": "vivo em Lisboa, Portugal"})
        self.assertLess(out["consistency"], 1.0)
        self.assertTrue(out["disagreeing"])

    def test_location_consistency_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_location_consistency("não é lista nem dict")  # type: ignore[arg-type]

    def test_employment_hints(self):
        record = {"name": "Maria", "bio": "Engenheira de software, trabalho na Acme. Formada pela USP.",
                  "email": "maria@acme.com"}
        out = osint_people.person_employment_hints(record)
        self.assertIn("engenheira", out["job_titles"])
        self.assertIn("acme.com", out["company_domains"])
        self.assertTrue(out["hints"])

    def test_employment_email_gratuito(self):
        out = osint_people.person_employment_hints({"name": "Maria", "email": "maria@gmail.com"})
        self.assertEqual(out["company_domains"], [])

    def test_education_hints(self):
        record = {"name": "Maria", "bio": "Mestre em computação pela Universidade Federal do Rio de Janeiro.",
                  "links": ["https://lattes.cnpq.br/123456789"]}
        out = osint_people.person_education_hints(record)
        self.assertIn("mestre", out["degrees"])
        self.assertTrue(any(hint["source"] == "link" for hint in out["hints"]))
        self.assertTrue(any("Universidade" in hint["value"] for hint in out["hints"]))

    def test_education_email_edu(self):
        out = osint_people.person_education_hints({"name": "Maria", "email": "maria@usp.edu.br"})
        self.assertTrue(any(hint["source"] == "email" for hint in out["hints"]))

    def test_grafo(self):
        interactions = [
            {"from": "ana", "to": "maria", "kind": "reply"},
            {"from": "ana", "to": "maria", "kind": "reply"},
            {"from": "maria", "to": "joao", "kind": "mention"},
            {"author": "joao", "mentions": ["@ana", "maria"]},
        ]
        out = osint_people.person_relationship_graph_local(interactions)
        self.assertEqual(out["node_count"], 3)
        self.assertEqual(out["edge_count"], 4)
        reply = [e for e in out["edges"] if e["kind"] == "reply"][0]
        self.assertEqual(reply["weight"], 2)
        self.assertEqual(out["top_contacts"][0]["node"], "maria")

    def test_grafo_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_relationship_graph_local([{"from": "ana"}])
        with self.assertRaises(ValidationError):
            osint_people.person_relationship_graph_local("não é lista")  # type: ignore[arg-type]


class PublicUrlTests(unittest.TestCase):
    def test_registros_publicos(self):
        urls = osint_people.person_public_records_search_urls("Maria Silva")
        self.assertIn("in.gov.br", urls["dou"])
        self.assertIn("jusbrasil.com.br", urls["jusbrasil"])

    def test_tribunais(self):
        urls = osint_people.person_court_search_urls("Maria Silva")
        self.assertIn("site%3Astf.jus.br", urls["stf"])
        self.assertIn("site%3Atjsp.jus.br", urls["tjsp"])
        self.assertIn("site%3Atjrj.jus.br", urls["tjrj"])

    def test_noticias(self):
        urls = osint_people.person_news_search_urls("Maria Silva")
        self.assertIn("news.google.com", urls["google_news"])
        self.assertIn("bing.com/news", urls["bing_news"])

    def test_academico(self):
        urls = osint_people.person_academic_search_urls("Maria Silva")
        self.assertIn("scholar.google.com", urls["google_scholar"])
        self.assertIn("semanticscholar.org", urls["semantic_scholar"])
        self.assertIn("openalex.org", urls["openalex"])

    def test_lattes(self):
        url = osint_people.person_lattes_search_url("Maria Silva")
        self.assertEqual(url, "https://buscatextual.cnpq.br/buscatextual/busca.do?metodo=apresentar")

    def test_scholar(self):
        url = osint_people.person_google_scholar_url("Maria Silva")
        self.assertEqual(url, "https://scholar.google.com/scholar?q=author%3A%22Maria+Silva%22")

    def test_researchgate(self):
        url = osint_people.person_researchgate_search_url("Maria Silva")
        self.assertEqual(url, "https://www.researchgate.net/search/researcher?q=Maria+Silva")

    def test_linkedin(self):
        url = osint_people.person_linkedin_search_url("Maria Silva")
        self.assertEqual(url, "https://www.linkedin.com/search/results/people/?keywords=Maria+Silva")

    def test_urls_nome_invalido(self):
        with self.assertRaises(ValidationError):
            osint_people.person_lattes_search_url("")
        with self.assertRaises(ValidationError):
            osint_people.person_google_scholar_url("")


class OrcidTests(unittest.TestCase):
    def test_perfil_publico(self):
        fake = lambda url, **kw: _json_result(url, 200, _ORCID_PERSON)
        out = osint_people.person_orcid_public("0000-0002-1825-0097", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["full_name"], "Maria Silva")
        self.assertEqual(out["biography"], "Pesquisadora brasileira.")
        self.assertEqual(out["keywords"], ["osint", "seguranca"])

    def test_perfil_404(self):
        fake = lambda url, **kw: _result(url, 404, b"{}")
        out = osint_people.person_orcid_public("0000-0002-1825-0097", fetcher=fake)
        self.assertFalse(out["exists"])
        self.assertEqual(out["status"], 404)

    def test_perfil_erro_http(self):
        fake = lambda url, **kw: _result(url, 500, b"erro")
        with self.assertRaises(NetworkError):
            osint_people.person_orcid_public("0000-0002-1825-0097", fetcher=fake)

    def test_orcid_invalido(self):
        for ruim in ("", "0000-0002-1825-009", "abc", "0000-0002-1825-009Z"):
            with self.subTest(ruim=ruim), self.assertRaises(ValidationError):
                osint_people.person_orcid_public(ruim)

    def test_busca(self):
        fake = lambda url, **kw: _json_result(url, 200, _ORCID_SEARCH)
        out = osint_people.person_orcid_search("Maria Silva", fetcher=fake)
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["orcid"], "0000-0002-1825-0097")
        self.assertEqual(out[0]["given_names"], "Maria")
        self.assertEqual(out[1]["family_name"], "Souza")

    def test_busca_vazia(self):
        fake = lambda url, **kw: _json_result(url, 200, {"num-found": 0, "result": []})
        self.assertEqual(osint_people.person_orcid_search("Xyzqw", fetcher=fake), [])

    def test_busca_formato_invalido(self):
        fake = lambda url, **kw: _json_result(url, 200, {"result": "não é lista"})
        with self.assertRaises(NetworkError):
            osint_people.person_orcid_search("Maria Silva", fetcher=fake)


if __name__ == "__main__":
    unittest.main()
