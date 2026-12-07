"""Testes de osint_sources_news — fontes de documentos, acadêmico e notícias.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.modules import osint_sources_news as news
from garbage_intel.net import FetchResult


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


class _Stub:
    """Stub de fetcher: devolve sempre o mesmo FetchResult e grava a chamada."""

    def __init__(self, result: FetchResult):
        self.result = result
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.result


class _RaisingStub:
    """Stub que levanta NetworkError (simula timeout/falha de rede)."""

    def __init__(self):
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        from garbage_intel.net import NetworkError

        self.calls.append({"url": url, **kwargs})
        raise NetworkError("tempo esgotado")


_RSS_OK = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>Google News</title>
<item>
<title>Notícia de teste</title>
<link>https://exemplo.test/noticia</link>
<pubDate>Mon, 07 Dec 2026 10:00:00 GMT</pubDate>
<description>Descrição da notícia.</description>
<guid>guid-1</guid>
<source url="https://exemplo.test/">Exemplo News</source>
</item>
<item>
<title>Segunda notícia</title>
<link>https://exemplo.test/noticia2</link>
<pubDate>Mon, 07 Dec 2026 09:00:00 GMT</pubDate>
</item>
</channel></rss>""".encode("utf-8")

_S2_PAPER = {
    "paperId": "abc123",
    "title": "Paper de teste",
    "abstract": "Resumo do paper.",
    "authors": [{"name": "Ana Silva"}, {"name": "Bruno Souza"}],
    "year": 2024,
    "venue": "Conferência Teste",
    "citationCount": 42,
    "referenceCount": 10,
    "externalIds": {"DOI": "10.1234/teste", "ArXiv": "2401.00001"},
    "openAccessPdf": {"url": "https://exemplo.test/paper.pdf"},
    "tldr": {"text": "Resumo curto."},
    "url": "https://www.semanticscholar.org/paper/abc123",
}


class SemanticScholarTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    def test_search_sucesso(self):
        stub = _Stub(_result(200, _json_body({"total": 1, "data": [_S2_PAPER]})))
        news.FETCH = stub
        out = news.semantic_scholar_paper_search("machine learning", limit=5)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "semantic_scholar")
        self.assertEqual(out["total"], 1)
        paper = out["papers"][0]
        self.assertEqual(paper["title"], "Paper de teste")
        self.assertEqual(paper["authors"], ["Ana Silva", "Bruno Souza"])
        self.assertEqual(paper["doi"], "10.1234/teste")
        self.assertEqual(paper["tldr"], "Resumo curto.")
        self.assertIn("api.semanticscholar.org", stub.calls[0]["url"])
        self.assertEqual(stub.calls[0]["allowed_hosts"], ("api.semanticscholar.org",))

    def test_paper_sucesso(self):
        stub = _Stub(_result(200, _json_body(_S2_PAPER)))
        news.FETCH = stub
        out = news.semantic_scholar_paper("DOI:10.1234/teste")
        self.assertTrue(out["ok"])
        self.assertEqual(out["paper"]["paper_id"], "abc123")
        self.assertEqual(out["paper"]["citation_count"], 42)

    def test_author_papers_sucesso(self):
        stub = _Stub(_result(200, _json_body({"data": [_S2_PAPER]})))
        news.FETCH = stub
        out = news.semantic_scholar_author_papers("12345", limit=3)
        self.assertTrue(out["ok"])
        self.assertEqual(out["author_id"], "12345")
        self.assertEqual(len(out["papers"]), 1)

    def test_entrada_invalida(self):
        with self.assertRaises(Exception) as ctx:
            news.semantic_scholar_paper_search("")
        self.assertIn("query", str(ctx.exception))
        with self.assertRaises(Exception):
            news.semantic_scholar_paper_search("teste", limit=0)
        with self.assertRaises(Exception):
            news.semantic_scholar_paper_search("teste", limit=100)

    def test_http_404(self):
        news.FETCH = _Stub(_result(404, b"{}"))
        out = news.semantic_scholar_paper_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_rate_limit_429_com_retry_after(self):
        news.FETCH = _Stub(
            _result(429, b"{}", headers={"retry-after": "120", "x-ratelimit-remaining": "0"})
        )
        out = news.semantic_scholar_paper_search("teste")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 120)
        self.assertEqual(out["rate_limit"]["remaining"], "0")

    def test_json_invalido(self):
        news.FETCH = _Stub(_result(200, b"{nao e json"))
        out = news.semantic_scholar_paper_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("JSON", out["error"])

    def test_erro_de_rede(self):
        news.FETCH = _RaisingStub()
        out = news.semantic_scholar_paper_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("rede", out["error"])


class CoreTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = news.core_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("CORE_API_KEY", out["error"])

    def test_search_sucesso(self):
        work = {
            "id": "w1",
            "title": "Trabalho CORE",
            "abstract": "Resumo.",
            "authors": [{"name": "Carla"}],
            "publishedDate": "2024-01-01",
            "downloadUrl": "https://exemplo.test/w1.pdf",
            "urls": ["https://exemplo.test/w1"],
            "doi": "10.9999/core",
        }
        with mock.patch.dict(os.environ, {"CORE_API_KEY": "chave-teste"}):
            news.FETCH = _Stub(_result(200, _json_body({"totalHits": 1, "results": [work]})))
            out = news.core_search("open access")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_hits"], 1)
        self.assertEqual(out["works"][0]["title"], "Trabalho CORE")
        self.assertEqual(out["works"][0]["authors"], ["Carla"])

    def test_paper_sucesso_e_403(self):
        with mock.patch.dict(os.environ, {"CORE_API_KEY": "chave-teste"}):
            news.FETCH = _Stub(_result(200, _json_body({"id": "w2", "title": "T2"})))
            out = news.core_paper("w2")
        self.assertTrue(out["ok"])
        self.assertEqual(out["work"]["id"], "w2")
        with mock.patch.dict(os.environ, {"CORE_API_KEY": "chave-teste"}):
            news.FETCH = _Stub(_result(403, b"{}"))
            out = news.core_paper("w2")
        self.assertFalse(out["ok"])
        self.assertIn("403", out["error"])


class DocumentCloudTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    def test_search_sucesso(self):
        doc = {
            "id": 123,
            "title": "Documento teste",
            "description": "Descrição.",
            "source": "Fonte X",
            "page_count": 15,
            "created_at": "2024-05-01T00:00:00Z",
            "canonical_url": "https://www.documentcloud.org/documents/123/",
            "access": "public",
        }
        news.FETCH = _Stub(_result(200, _json_body({"count": 1, "results": [doc]})))
        out = news.documentcloud_search("contrato")
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["documents"][0]["title"], "Documento teste")
        self.assertEqual(out["documents"][0]["page_count"], 15)

    def test_document_sucesso(self):
        news.FETCH = _Stub(_result(200, _json_body({"id": 123, "title": "Doc"})))
        out = news.documentcloud_document(123)
        self.assertTrue(out["ok"])
        self.assertEqual(out["document"]["id"], 123)

    def test_document_id_invalido(self):
        with self.assertRaises(Exception):
            news.documentcloud_document(0)
        with self.assertRaises(Exception):
            news.documentcloud_document("123")


class GoogleBooksTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    def test_search_sucesso(self):
        item = {
            "id": "vol1",
            "volumeInfo": {
                "title": "Livro teste",
                "authors": ["Autor A"],
                "publisher": "Editora",
                "publishedDate": "2020",
                "pageCount": 300,
                "categories": ["Computers"],
                "language": "pt",
                "industryIdentifiers": [{"type": "ISBN_13", "identifier": "9781234567890"}],
                "previewLink": "https://books.google.com/preview",
                "infoLink": "https://books.google.com/info",
            },
            "accessInfo": {"publicDomain": False},
        }
        news.FETCH = _Stub(_result(200, _json_body({"totalItems": 1, "items": [item]})))
        out = news.google_books_search("linux", language="pt")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_items"], 1)
        book = out["books"][0]
        self.assertEqual(book["title"], "Livro teste")
        self.assertEqual(book["isbn_13"], "9781234567890")
        self.assertEqual(book["page_count"], 300)

    def test_volume_sucesso(self):
        news.FETCH = _Stub(_result(200, _json_body({"id": "vol1", "volumeInfo": {"title": "L"}})))
        out = news.google_books_volume("vol1")
        self.assertTrue(out["ok"])
        self.assertEqual(out["book"]["title"], "L")

    def test_idioma_invalido(self):
        with self.assertRaises(Exception):
            news.google_books_search("teste", language="portugues")


class DbpediaTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    _SPARQL_OK = {
        "results": {
            "bindings": [
                {
                    "resource": {"value": "http://dbpedia.org/resource/São_Paulo"},
                    "label": {"value": "São Paulo"},
                    "abstract": {"value": "Cidade brasileira."},
                }
            ]
        }
    }

    def test_search_sucesso(self):
        stub = _Stub(_result(200, _json_body(self._SPARQL_OK)))
        news.FETCH = stub
        out = news.dbpedia_search("São Paulo", language="pt")
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["results"]), 1)
        self.assertEqual(out["results"][0]["label"], "São Paulo")
        self.assertEqual(out["results"][0]["abstract"], "Cidade brasileira.")
        self.assertIn("dbpedia.org/sparql", stub.calls[0]["url"])

    def test_resource_sucesso(self):
        payload = {
            "results": {
                "bindings": [
                    {
                        "property": {"value": "http://dbpedia.org/ontology/populationTotal"},
                        "value": {"value": "12300000"},
                    }
                ]
            }
        }
        news.FETCH = _Stub(_result(200, _json_body(payload)))
        out = news.dbpedia_resource("São_Paulo")
        self.assertTrue(out["ok"])
        self.assertEqual(out["properties"][0]["property"], "http://dbpedia.org/ontology/populationTotal")

    def test_resource_invalido(self):
        with self.assertRaises(Exception):
            news.dbpedia_resource("São Paulo; DROP")
        with self.assertRaises(Exception):
            news.dbpedia_resource("")

    def test_idioma_nao_suportado(self):
        with self.assertRaises(Exception):
            news.dbpedia_search("teste", language="xx")


class HathiTrustTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    _RECORD = {
        "rec1": {
            "titles": ["Obra teste"],
            "recordURL": "https://catalog.hathitrust.org/Record/001",
            "isbns": ["9780000000000"],
            "oclcs": ["12345"],
            "publishDates": ["1920"],
            "items": [{"htid": "mdp.39015000000001"}],
        }
    }

    def test_title_search_sucesso(self):
        stub = _Stub(_result(200, _json_body(self._RECORD)))
        news.FETCH = stub
        out = news.hathitrust_title_search("obra teste")
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["records"]), 1)
        self.assertEqual(out["records"][0]["titles"], ["Obra teste"])
        self.assertEqual(out["records"][0]["htids"], ["mdp.39015000000001"])
        self.assertIn("catalog.hathitrust.org", stub.calls[0]["url"])

    def test_volume_sucesso(self):
        news.FETCH = _Stub(_result(200, _json_body(self._RECORD)))
        out = news.hathitrust_volume("mdp.39015000000001")
        self.assertTrue(out["ok"])
        self.assertEqual(out["record"]["titles"], ["Obra teste"])

    def test_volume_nao_encontrado(self):
        news.FETCH = _Stub(_result(200, _json_body({})))
        out = news.hathitrust_volume("mdp.39015000000001")
        self.assertFalse(out["ok"])

    def test_volume_id_invalido(self):
        with self.assertRaises(Exception):
            news.hathitrust_volume("mdp 123")


class BaseTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    def test_search_sucesso(self):
        payload = {
            "response": {
                "numFound": 2,
                "docs": [
                    {
                        "dctitle": ["Artigo BASE"],
                        "dccreator": ["Pesquisador"],
                        "dcdate": ["2023"],
                        "dcdescription": ["Resumo."],
                        "dctype": ["Artigo"],
                        "dclanguage": ["pt"],
                        "dcidentifier": ["oai:exemplo:1"],
                        "dclink": ["https://exemplo.test/artigo"],
                    }
                ],
            }
        }
        stub = _Stub(_result(200, _json_body(payload)))
        news.FETCH = stub
        out = news.base_search("segurança")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_found"], 2)
        doc = out["documents"][0]
        self.assertEqual(doc["title"], "Artigo BASE")
        self.assertEqual(doc["authors"], ["Pesquisador"])
        self.assertEqual(doc["links"], ["https://exemplo.test/artigo"])
        self.assertIn("base-search.net", stub.calls[0]["url"])

    def test_doc_type_invalido(self):
        with self.assertRaises(Exception):
            news.base_search("teste", doc_type="artigo")


class GoogleNewsTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    def test_search_sucesso(self):
        stub = _Stub(_result(200, _RSS_OK, headers={"content-type": "application/rss+xml"}))
        news.FETCH = stub
        out = news.google_news_search("cibersegurança")
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["articles"]), 2)
        first = out["articles"][0]
        self.assertEqual(first["title"], "Notícia de teste")
        self.assertEqual(first["link"], "https://exemplo.test/noticia")
        self.assertEqual(first["source"], "Exemplo News")
        self.assertIn("news.google.com/rss/search", stub.calls[0]["url"])

    def test_top_stories_sucesso(self):
        news.FETCH = _Stub(_result(200, _RSS_OK))
        out = news.google_news_top_stories(limit=1)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["articles"]), 1)

    def test_rss_invalido(self):
        news.FETCH = _Stub(_result(200, b"<rss><channel><item>quebrado"))
        out = news.google_news_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("RSS", out["error"])

    def test_regiao_invalida(self):
        with self.assertRaises(Exception):
            news.google_news_search("teste", region="Brasil")

    def test_http_429(self):
        news.FETCH = _Stub(_result(429, b"", headers={"retry-after": "60"}))
        out = news.google_news_search("teste")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 60)


class GnewsTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    _PAYLOAD = {
        "totalArticles": 1,
        "articles": [
            {
                "title": "Manchete GNews",
                "description": "Descrição.",
                "content": "Conteúdo.",
                "url": "https://exemplo.test/m",
                "image": "https://exemplo.test/m.jpg",
                "publishedAt": "2026-12-07T10:00:00Z",
                "source": {"name": "Fonte G", "url": "https://exemplo.test/"},
            }
        ],
    }

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = news.gnews_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("GNEWS_API_KEY", out["error"])

    def test_search_sucesso(self):
        with mock.patch.dict(os.environ, {"GNEWS_API_KEY": "k"}):
            news.FETCH = _Stub(_result(200, _json_body(self._PAYLOAD)))
            out = news.gnews_search("tecnologia", country="br", language="pt")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_articles"], 1)
        self.assertEqual(out["articles"][0]["source_name"], "Fonte G")

    def test_top_headlines_sucesso_e_categoria_invalida(self):
        with mock.patch.dict(os.environ, {"GNEWS_API_KEY": "k"}):
            news.FETCH = _Stub(_result(200, _json_body(self._PAYLOAD)))
            out = news.gnews_top_headlines(category="technology")
        self.assertTrue(out["ok"])
        with mock.patch.dict(os.environ, {"GNEWS_API_KEY": "k"}):
            with self.assertRaises(Exception):
                news.gnews_top_headlines(category="fofoca")

    def test_erro_da_api(self):
        with mock.patch.dict(os.environ, {"GNEWS_API_KEY": "k"}):
            news.FETCH = _Stub(_result(200, _json_body({"errors": ["chave inválida"]})))
            out = news.gnews_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("chave inválida", out["error"])


class NewsapiTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    _PAYLOAD = {
        "status": "ok",
        "totalResults": 1,
        "articles": [
            {
                "title": "Artigo NewsAPI",
                "description": "Descrição.",
                "author": "Repórter",
                "url": "https://exemplo.test/n",
                "urlToImage": "https://exemplo.test/n.jpg",
                "publishedAt": "2026-12-07T09:00:00Z",
                "source": {"name": "Fonte N"},
            }
        ],
    }

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = news.newsapi_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("NEWSAPI_API_KEY", out["error"])

    def test_search_sucesso(self):
        with mock.patch.dict(os.environ, {"NEWSAPI_API_KEY": "k"}):
            stub = _Stub(_result(200, _json_body(self._PAYLOAD)))
            news.FETCH = stub
            out = news.newsapi_search("brasil", sort_by="relevancy")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_results"], 1)
        self.assertEqual(out["articles"][0]["author"], "Repórter")
        self.assertEqual(stub.calls[0]["headers"]["X-Api-Key"], "k")

    def test_top_headlines_sucesso(self):
        with mock.patch.dict(os.environ, {"NEWSAPI_API_KEY": "k"}):
            news.FETCH = _Stub(_result(200, _json_body(self._PAYLOAD)))
            out = news.newsapi_top_headlines(country="br", category="technology")
        self.assertTrue(out["ok"])

    def test_erro_da_api(self):
        with mock.patch.dict(os.environ, {"NEWSAPI_API_KEY": "k"}):
            news.FETCH = _Stub(
                _result(200, _json_body({"status": "error", "code": "apiKeyInvalid", "message": "chave inválida"}))
            )
            out = news.newsapi_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("chave inválida", out["error"])

    def test_sort_by_invalido(self):
        with mock.patch.dict(os.environ, {"NEWSAPI_API_KEY": "k"}):
            with self.assertRaises(Exception):
                news.newsapi_search("teste", sort_by="aleatorio")


class MediastackTests(unittest.TestCase):
    def setUp(self):
        self._orig = news.FETCH

    def tearDown(self):
        news.FETCH = self._orig

    _PAYLOAD = {
        "pagination": {"total": 1},
        "data": [
            {
                "title": "Notícia Mediastack",
                "description": "Descrição.",
                "author": "Autor M",
                "url": "https://exemplo.test/ms",
                "category": "general",
                "language": "pt",
                "country": "br",
                "published_at": "2026-12-07T08:00:00Z",
                "source": "Fonte M",
            }
        ],
    }

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = news.mediastack_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("MEDIASTACK_API_KEY", out["error"])

    def test_search_sucesso(self):
        with mock.patch.dict(os.environ, {"MEDIASTACK_API_KEY": "k"}):
            stub = _Stub(_result(200, _json_body(self._PAYLOAD)))
            news.FETCH = stub
            out = news.mediastack_search("economia")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["articles"][0]["title"], "Notícia Mediastack")
        self.assertTrue(stub.calls[0]["url"].startswith("http://api.mediastack.com/"))
        self.assertTrue(stub.calls[0]["allow_http"])

    def test_latest_sucesso(self):
        with mock.patch.dict(os.environ, {"MEDIASTACK_API_KEY": "k"}):
            news.FETCH = _Stub(_result(200, _json_body(self._PAYLOAD)))
            out = news.mediastack_latest(countries="BR,US", languages="pt,en")
        self.assertTrue(out["ok"])

    def test_paises_invalidos(self):
        with mock.patch.dict(os.environ, {"MEDIASTACK_API_KEY": "k"}):
            with self.assertRaises(Exception):
                news.mediastack_search("teste", countries="Brasil")

    def test_erro_da_api(self):
        with mock.patch.dict(os.environ, {"MEDIASTACK_API_KEY": "k"}):
            news.FETCH = _Stub(
                _result(200, _json_body({"error": {"code": "invalid_access_key", "message": "chave inválida"}}))
            )
            out = news.mediastack_search("teste")
        self.assertFalse(out["ok"])
        self.assertIn("chave inválida", out["error"])


class SourcesTests(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes(self):
        self.assertEqual(len(news.SOURCES), 11)
        listed: list[str] = []
        for entry in news.SOURCES.values():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIn("needs_key", entry)
            self.assertIn("free_tier", entry)
            self.assertIn("functions", entry)
            listed.extend(entry["functions"])
        self.assertEqual(sorted(listed), sorted(news.__all__))
        self.assertEqual(len(listed), len(set(listed)))

    def test_funcoes_existem(self):
        for name in news.__all__:
            self.assertTrue(callable(getattr(news, name)), name)


if __name__ == "__main__":
    unittest.main()
