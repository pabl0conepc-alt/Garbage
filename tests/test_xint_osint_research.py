"""Testes de xint_osint_research — educação e pesquisa acadêmica.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_research as research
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


_DBLP = {
    "result": {
        "hits": {
            "@total": "1",
            "hit": [
                {
                    "info": {
                        "title": "Paper de teste",
                        "authors": {"author": [{"text": "Autora Teste"}]},
                        "venue": "ICSE",
                        "year": "2024",
                        "type": "Conference and Workshop Papers",
                        "doi": "10.1234/teste",
                        "url": "https://dblp.org/rec/x",
                    }
                }
            ],
        }
    }
}

_HAL = {
    "response": {
        "numFound": 1,
        "docs": [
            {
                "title_s": ["Documento de teste"],
                "authFullName_s": ["Autora Teste"],
                "producedDate_s": "2024-05-01",
                "docType_s": "ART",
                "uri_s": "https://hal.science/hal-1",
            }
        ],
    }
}

_DOAB = {
    "total": 1,
    "results": [
        {
            "title": "Livro de teste",
            "authors": ["Autora Teste"],
            "publisher": "Editora Teste",
            "year": 2023,
            "url": "https://doab.org/livro",
        }
    ],
}

_MEDRXIV = {
    "messages": [{"status": "ok", "total": 1}],
    "collection": [
        {
            "doi": "10.1101/2024.01.01.123456",
            "title": "Preprint de teste",
            "authors": "Autora Teste",
            "date": "2024-01-02",
            "category": "infectious diseases",
            "version": "1",
        }
    ],
}

_OSF = {
    "meta": {"total": 1},
    "data": [
        {
            "id": "abc12",
            "attributes": {
                "title": "Preprint OSF de teste",
                "provider": "PsyArXiv",
                "date_created": "2024-02-01T00:00:00",
                "doi": "10.31234/osf.io/abc12",
            },
            "links": {"html": "https://osf.io/preprints/psyarxiv/abc12"},
        }
    ],
}

_PWC = {
    "count": 1,
    "results": [
        {
            "paper": {
                "title": "Paper com código de teste",
                "url_abs": "https://paperswithcode.com/paper/teste",
                "repository": {"url": "https://github.com/teste/repo", "stars": 42},
            }
        }
    ],
}

_ROR_SEARCH = {
    "number_of_results": 1,
    "items": [
        {
            "id": "https://ror.org/02mhbdp94",
            "name": "Universidade de Teste",
            "country": {"country_code": "BR", "country_name": "Brazil"},
            "types": ["education"],
            "links": [{"value": "https://universidade.test"}],
            "names": [{"value": "Universidade de Teste", "types": ["ror_display"]}],
        }
    ],
}

_ROR_ONE = {
    "id": "https://ror.org/02mhbdp94",
    "name": "Universidade de Teste",
    "country": {"country_code": "BR", "country_name": "Brazil"},
    "types": ["education"],
    "links": [{"value": "https://universidade.test"}],
    "names": [{"value": "Universidade de Teste", "types": ["ror_display"]}],
}

_CKAN_IDEB = {
    "result": {
        "results": [
            {"resources": [{"format": "CSV", "url": "https://dados.gov.br/inep/ideb.csv"}]}
        ]
    }
}

_IDEB_CSV = (
    "municipio,ano,ideb\n"
    "São Gonçalo,2023,5.4\n"
    "Niterói,2023,6.1\n"
).encode("utf-8")


class DblpTest(unittest.TestCase):
    """Publicações por autor e por veículo no DBLP."""

    def test_author_ok(self):
        stub = _RouteStub({"dblp.org": _result(body=_json_body(_DBLP))})
        out = research.osint_research_dblp_author("Autora Teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        pub = out["publicacoes"][0]
        self.assertEqual(pub["titulo"], "Paper de teste")
        self.assertEqual(pub["autores"], ["Autora Teste"])
        self.assertEqual(pub["venue"], "ICSE")
        self.assertIn("author%3A", stub.calls[0]["url"])

    def test_venue_ok(self):
        stub = _RouteStub({"dblp.org": _result(body=_json_body(_DBLP))})
        out = research.osint_research_dblp_venue("ICSE", 2024, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["publicacoes"]), 1)

    def test_venue_ano_invalido(self):
        with self.assertRaises(ValidationError):
            research.osint_research_dblp_venue("ICSE", 1800)


class HalTest(unittest.TestCase):
    """Busca no HAL."""

    def test_search_ok(self):
        stub = _RouteStub({"archives-ouvertes.fr": _result(body=_json_body(_HAL))})
        out = research.osint_research_hal_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["documentos"][0]["titulo"], "Documento de teste")
        self.assertEqual(out["documentos"][0]["ano"], 2024)


class DoabTest(unittest.TestCase):
    """Busca de livros no DOAB."""

    def test_search_ok(self):
        stub = _RouteStub({"doab.org": _result(body=_json_body(_DOAB))})
        out = research.osint_research_doab_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["livros"][0]["titulo"], "Livro de teste")
        self.assertEqual(out["livros"][0]["editora"], "Editora Teste")


class MedrxivTest(unittest.TestCase):
    """Preprints do medRxiv por data."""

    def test_by_date_ok(self):
        stub = _RouteStub({"api.medrxiv.org": _result(body=_json_body(_MEDRXIV))})
        out = research.osint_research_medrxiv_by_date("2024-01-01", "2024-01-31", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["preprints"][0]["doi"], "10.1101/2024.01.01.123456")

    def test_datas_invertidas(self):
        with self.assertRaises(ValidationError):
            research.osint_research_medrxiv_by_date("2024-02-01", "2024-01-01")


class OsfTest(unittest.TestCase):
    """Busca de preprints no OSF."""

    def test_search_ok(self):
        stub = _RouteStub({"api.osf.io": _result(body=_json_body(_OSF))})
        out = research.osint_research_osf_preprint_search("teste", provedor="psyarxiv", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["preprints"][0]["provedor"], "PsyArXiv")
        self.assertIn("filter%5Bprovider%5D=psyarxiv", stub.calls[0]["url"])


class PwcTest(unittest.TestCase):
    """Papers com código por tarefa."""

    def test_papers_ok(self):
        stub = _RouteStub({"paperswithcode.com": _result(body=_json_body(_PWC))})
        out = research.osint_research_pwc_papers("image-classification", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["papers"][0]["titulo"], "Paper com código de teste")
        self.assertEqual(out["papers"][0]["estrelas"], 42)
        self.assertIn("image-classification", stub.calls[0]["url"])


class RorTest(unittest.TestCase):
    """Busca e detalhe de organização no ROR."""

    def test_search_ok(self):
        stub = _RouteStub({"api.ror.org/v2/organizations?": _result(body=_json_body(_ROR_SEARCH))})
        out = research.osint_research_ror_search("Universidade de Teste", pais="BR", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["organizacoes"][0]["nome"], "Universidade de Teste")
        self.assertEqual(out["organizacoes"][0]["pais"], "BR")

    def test_by_id_ok(self):
        stub = _RouteStub({"api.ror.org/v2/organizations/": _result(body=_json_body(_ROR_ONE))})
        out = research.osint_research_ror_by_id("https://ror.org/02mhbdp94", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["organizacao"]["id"], "https://ror.org/02mhbdp94")

    def test_by_id_invalido(self):
        with self.assertRaises(ValidationError):
            research.osint_research_ror_by_id("curto")


class InepTest(unittest.TestCase):
    """IDEB do INEP via CKAN."""

    def test_ideb_ok(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_IDEB)),
            "ideb.csv": _result(body=_IDEB_CSV),
        })
        out = research.osint_research_inep_ideb("São Gonçalo", ano=2023, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["registros"][0]["ideb"], 5.4)
        self.assertEqual(out["registros"][0]["ano"], 2023)

    def test_ideb_sem_resultado(self):
        stub = _RouteStub({
            "package_search": _result(body=_json_body(_CKAN_IDEB)),
            "ideb.csv": _result(body=_IDEB_CSV),
        })
        out = research.osint_research_inep_ideb("Inexistente", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["registros"], [])

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = research.osint_research_dblp_author("x", fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
