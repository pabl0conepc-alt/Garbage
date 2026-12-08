"""Testes de xint_osint_legal — jurídico e legislação.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_legal as legal
from garbage_intel.net import FetchResult, NetworkError


def _result(status: int = 200, body: bytes = b"{}", headers: dict | None = None) -> FetchResult:
    """Monta um FetchResult sintético."""
    return FetchResult(
        url="https://exemplo.test/",
        final_url="https://exemplo.test/",
        status=status,
        headers=headers or {},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _json_body(payload) -> bytes:
    """Serializa um payload JSON para bytes."""
    return json.dumps(payload).encode("utf-8")


class _RouteStub:
    """Stub de fetcher: escolhe a resposta pela substring da URL."""

    def __init__(self, routes: dict[str, FetchResult]):
        self.routes = routes
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        for needle, result in self.routes.items():
            if needle in url:
                return result
        raise AssertionError(f"URL sem fixture: {url}")


class _RaisingStub:
    """Stub que levanta NetworkError (simula timeout/falha de rede)."""

    def __init__(self):
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        raise NetworkError("tempo esgotado")


_QUERIDO = {
    "total_gazettes": 2,
    "gazettes": [
        {
            "territory_id": "3304904",
            "date": "2026-12-01",
            "edition_number": "1234",
            "is_extra_edition": False,
            "file_urls": ["https://exemplo.test/diario.pdf"],
            "excerpts": [{"excerpt": "lei municipal de teste"}],
        },
        {
            "territory_id": "3304904",
            "date": "2026-11-28",
            "edition_number": "1233",
            "is_extra_edition": True,
            "file_urls": ["https://exemplo.test/diario2.pdf"],
        },
    ],
}

_DATAJUD = {
    "hits": {
        "total": {"value": 1},
        "hits": [
            {
                "_source": {
                    "numeroProcesso": "0001234-56.2024.8.19.0001",
                    "tribunal": "TJSP",
                    "classe": {"nome": "Apelação Cível"},
                    "assuntos": [{"nome": "Indenização"}],
                    "dataAjuizamento": "2024-01-15",
                    "movimentos": [
                        {"nome": "Distribuído", "dataHora": "2024-01-15T10:00:00"},
                        {"nome": "Concluso", "dataHora": "2024-02-01T09:00:00"},
                    ],
                }
            }
        ],
    }
}

_STJ = {
    "data": [
        {
            "processo": "REsp 1234567/SP",
            "relator": "Min. Teste",
            "data": "2026-01-10",
            "ementa": "Ementa de teste.",
            "teor_url": "https://exemplo.test/teor.pdf",
        }
    ]
}

_NORMAS = {
    "normas": [
        {
            "urn": "urn:lex:br:federal:lei:1988-10-05;1988",
            "tipo": "Lei",
            "numero": "1988",
            "ano": 1988,
            "ementa": "Constituição da República Federativa do Brasil.",
        }
    ]
}

_COURTLISTENER_SEARCH = {
    "count": 1,
    "results": [
        {
            "id": 42,
            "caseName": "Teste v. Exemplo",
            "court": "scotus",
            "dateFiled": "2020-06-15",
            "snippet": "trecho <mark>teste</mark>",
            "absolute_url": "/opinion/42/teste/",
        }
    ],
}

_COURTLISTENER_OPINION = {
    "id": 42,
    "cluster": "https://www.courtlistener.com/api/rest/v4/clusters/7/",
    "plain_text": "Texto da opinião de teste.",
}

_COURTLISTENER_CLUSTER = {
    "case_name": "Teste v. Exemplo",
    "court": "scotus",
    "date_filed": "2020-06-15",
    "citations": [{"cite": "590 U.S. ___"}],
}

_EURLEX = {
    "results": {
        "bindings": [
            {
                "work": {"value": "https://publications.europa.eu/resource/cellar/abc-123"},
                "title": {"value": "Regulamento (UE) 2024/123 de teste"},
                "type": {"value": "Regulamento"},
                "date": {"value": "2024-01-20"},
            }
        ]
    }
}

_UK_ATOM = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry><title>Test Act 2024</title>
<id>https://www.legislation.gov.uk/id/ukpga/2024/1</id>
<updated>2024-02-01T00:00:00Z</updated>
<link rel="alternate" href="https://www.legislation.gov.uk/ukpga/2024/1"/>
</entry></feed>""".encode("utf-8")

_FEDERAL_REGISTER = {
    "count": 1,
    "results": [
        {
            "document_number": "2024-00001",
            "title": "Regra de teste",
            "agencies": [{"name": "Environmental Protection Agency"}],
            "publication_date": "2024-03-01",
            "type": "Rule",
            "html_url": "https://exemplo.test/doc",
        }
    ],
}

_ECFR_XML = """<?xml version="1.0" encoding="UTF-8"?>
<DIV1 N="21"><DIV2 N="1"><DIV3 N="1.1"><P>Texto da seção de teste.</P></DIV3></DIV2></DIV1>
""".encode("utf-8")


class QueridoDiarioTest(unittest.TestCase):
    """Busca e edições por município no Querido Diário."""

    def test_search_ok(self):
        stub = _RouteStub({"gazettes": _result(body=_json_body(_QUERIDO))})
        out = legal.osint_legal_querido_diario_search(
            "lei municipal", territory_id="3304904", since="2026-11-01",
            until="2026-12-07", fetcher=stub,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["gazettes"][0]["edicao"], "1234")
        self.assertEqual(out["gazettes"][0]["trecho"], "lei municipal de teste")
        self.assertIn("querystring=lei+municipal", stub.calls[0]["url"])

    def test_territory_ok(self):
        stub = _RouteStub({"gazettes": _result(body=_json_body(_QUERIDO))})
        out = legal.osint_legal_querido_diario_territory("3304904", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["gazettes"]), 2)
        self.assertIn("territory_ids=3304904", stub.calls[0]["url"])

    def test_territory_invalido(self):
        with self.assertRaises(ValidationError):
            legal.osint_legal_querido_diario_territory("123")

    def test_rede_falha(self):
        out = legal.osint_legal_querido_diario_search("x", fetcher=_RaisingStub())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


class DataJudTest(unittest.TestCase):
    """Busca e detalhe de processo no DataJud."""

    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"DATAJUD_API_KEY": "chave-teste"})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_search_ok(self):
        stub = _RouteStub({"producao": _result(body=_json_body(_DATAJUD))})
        out = legal.osint_legal_datajud_search("TJSP", "indenização", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        proc = out["processos"][0]
        self.assertEqual(proc["numero"], "0001234-56.2024.8.19.0001")
        self.assertEqual(proc["classe"], "Apelação Cível")
        self.assertEqual(proc["assuntos"], ["Indenização"])
        self.assertEqual(proc["ultima_movimentacao"], "Concluso")
        self.assertEqual(stub.calls[0]["method"], "POST")

    def test_process_ok(self):
        stub = _RouteStub({"processo": _result(body=_json_body(_DATAJUD["hits"]["hits"][0]))})
        out = legal.osint_legal_datajud_process("0001234-56.2024.8.19.0001", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["processo"]["movimentacoes"]), 2)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = legal.osint_legal_datajud_search("TJSP", "x")
        self.assertFalse(out["ok"])
        self.assertIn("DATAJUD_API_KEY", out["error"])

    def test_numero_invalido(self):
        with self.assertRaises(ValidationError):
            legal.osint_legal_datajud_process("123")


class AcordaosTest(unittest.TestCase):
    """Acórdãos do STJ, do TST e do TCU."""

    def test_stj_ok(self):
        stub = _RouteStub({"stj.jus.br": _result(body=_json_body(_STJ))})
        out = legal.osint_legal_stj_acordao_search("tributo", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["acordaos"][0]["processo"], "REsp 1234567/SP")
        self.assertEqual(out["acordaos"][0]["relator"], "Min. Teste")

    def test_tst_ok(self):
        stub = _RouteStub({"tst.jus.br": _result(body=_json_body(_STJ))})
        out = legal.osint_legal_tst_acordao_search("hora extra", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(stub.calls[0]["method"], "POST")
        self.assertEqual(len(out["acordaos"]), 1)

    def test_tcu_ok(self):
        stub = _RouteStub({"contas.tcu.gov.br": _result(body=_json_body(_STJ))})
        out = legal.osint_legal_tcu_acordao_search("licitação", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["acordaos"]), 1)

    def test_http_500(self):
        stub = _RouteStub({"stj.jus.br": _result(status=500, body=b"erro")})
        out = legal.osint_legal_stj_acordao_search("x", fetcher=stub)
        self.assertFalse(out["ok"])


class NormasTest(unittest.TestCase):
    """Busca e texto integral no normas.leg.br."""

    def test_search_ok(self):
        stub = _RouteStub({"normas.leg.br/api/search": _result(body=_json_body(_NORMAS))})
        out = legal.osint_legal_normas_search("constituição", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["normas"][0]["tipo"], "Lei")
        self.assertEqual(out["normas"][0]["ano"], 1988)

    def test_texto_ok(self):
        payload = {
            "urn": "urn:lex:br:federal:lei:1988-10-05;1988",
            "texto": "Texto integral.",
            "artigos": [
                {"numero": "1", "texto": "Art. 1º ..."},
                {"numero": "2", "texto": "Art. 2º ..."},
            ],
        }
        stub = _RouteStub({"normas.leg.br/api/norma": _result(body=_json_body(payload))})
        out = legal.osint_legal_norma_text("urn:lex:br:federal:lei:1988-10-05;1988", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["norma"]["artigos"]), 2)

    def test_texto_artigo(self):
        payload = {
            "urn": "urn:x",
            "texto": "Texto.",
            "artigos": [{"numero": "1", "texto": "Art. 1º ..."}],
        }
        stub = _RouteStub({"normas.leg.br/api/norma": _result(body=_json_body(payload))})
        out = legal.osint_legal_norma_text("urn:x", artigo="1", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["norma"]["artigos"]), 1)

    def test_texto_artigo_inexistente(self):
        payload = {"urn": "urn:x", "texto": "Texto.", "artigos": []}
        stub = _RouteStub({"normas.leg.br/api/norma": _result(body=_json_body(payload))})
        out = legal.osint_legal_norma_text("urn:x", artigo="99", fetcher=stub)
        self.assertFalse(out["ok"])


class CnjNumberTest(unittest.TestCase):
    """Validação e decomposição offline do número CNJ."""

    def test_valido(self):
        # Base 0001234 + 2024 + 8 + 19 + 0001 -> DV = 98 - (int(base) % 97).
        base = "0001234" + "2024" + "8" + "19" + "0001"
        dv = 98 - (int(base) % 97)
        numero = f"0001234-{dv:02d}.2024.8.19.0001"
        out = legal.osint_legal_cnj_number_validate(numero)
        self.assertTrue(out["ok"])
        self.assertTrue(out["valid"])
        self.assertEqual(out["reasons"], [])

    def test_invalido_dv(self):
        out = legal.osint_legal_cnj_number_validate("0001234-00.2024.8.19.0001")
        self.assertTrue(out["ok"])
        self.assertFalse(out["valid"])
        self.assertTrue(out["reasons"])

    def test_formato_invalido(self):
        out = legal.osint_legal_cnj_number_validate("123")
        self.assertFalse(out["valid"])

    def test_parse(self):
        out = legal.osint_legal_cnj_number_parse("0001234-56.2024.8.19.0001")
        self.assertTrue(out["ok"])
        self.assertEqual(out["sequencial"], "0001234")
        self.assertEqual(out["ano"], 2024)
        self.assertEqual(out["segmento"], "8")
        self.assertEqual(out["segmento_nome"], "Justiça dos Estados e do Distrito Federal")
        self.assertEqual(out["tribunal"], "19")
        self.assertEqual(out["origem"], "0001")


class CourtListenerTest(unittest.TestCase):
    """Busca e detalhe de opinião no CourtListener."""

    def test_search_ok(self):
        stub = _RouteStub({"search": _result(body=_json_body(_COURTLISTENER_SEARCH))})
        out = legal.osint_legal_courtlistener_search("teste", court="scotus", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["opinions"][0]["caso"], "Teste v. Exemplo")
        self.assertIn("court=scotus", stub.calls[0]["url"])

    def test_opinion_ok(self):
        stub = _RouteStub({
            "opinions/42": _result(body=_json_body(_COURTLISTENER_OPINION)),
            "clusters/7": _result(body=_json_body(_COURTLISTENER_CLUSTER)),
        })
        out = legal.osint_legal_courtlistener_opinion(42, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["opinion"]["caso"], "Teste v. Exemplo")
        self.assertEqual(out["opinion"]["citacoes"], ["590 U.S. ___"])
        self.assertIn("Texto da opinião", out["opinion"]["texto"])

    def test_opinion_id_invalido(self):
        with self.assertRaises(ValidationError):
            legal.osint_legal_courtlistener_opinion(0)


class EurLexTest(unittest.TestCase):
    """Busca SPARQL no CELLAR/EUR-Lex."""

    def test_search_ok(self):
        stub = _RouteStub({"sparql": _result(body=_json_body(_EURLEX))})
        out = legal.osint_legal_eurlex_search("regulamento", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["results"]), 1)
        self.assertEqual(out["results"][0]["celex"], "abc-123")
        self.assertEqual(stub.calls[0]["method"], "POST")

    def test_json_invalido(self):
        stub = _RouteStub({"sparql": _result(body=b"nao-json")})
        out = legal.osint_legal_eurlex_search("x", fetcher=stub)
        self.assertFalse(out["ok"])


class UkLegislationTest(unittest.TestCase):
    """Busca Atom no legislation.gov.uk."""

    def test_search_ok(self):
        stub = _RouteStub({"legislation.gov.uk": _result(body=_UK_ATOM)})
        out = legal.osint_legal_uk_legislation_search("test", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["results"][0]["titulo"], "Test Act 2024")
        self.assertEqual(out["results"][0]["ano"], 2024)


class FederalRegisterTest(unittest.TestCase):
    """Busca no Federal Register."""

    def test_search_ok(self):
        stub = _RouteStub({"federalregister.gov": _result(body=_json_body(_FEDERAL_REGISTER))})
        out = legal.osint_legal_federal_register_search(
            "teste", agency="environmental-protection-agency", fetcher=stub,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["documents"][0]["id"], "2024-00001")
        self.assertEqual(out["documents"][0]["tipo"], "Rule")


class EcfrTest(unittest.TestCase):
    """Seção do eCFR."""

    def test_section_ok(self):
        stub = _RouteStub({"ecfr.gov": _result(body=_ECFR_XML)})
        out = legal.osint_legal_ecfr_section(21, 1, 1, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertIn("Texto da seção", out["section"]["texto"])
        self.assertEqual(out["section"]["titulo"], 21)

    def test_parametros_invalidos(self):
        with self.assertRaises(ValidationError):
            legal.osint_legal_ecfr_section(0, 1, 1)


class RateLimitTest(unittest.TestCase):
    """HTTP 429 vira erro com rate_limit, sem exceção."""

    def test_429(self):
        stub = _RouteStub({
            "gazettes": _result(status=429, body=b"", headers={"Retry-After": "30"}),
        })
        out = legal.osint_legal_querido_diario_search("x", fetcher=stub)
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 30)


if __name__ == "__main__":
    unittest.main()
