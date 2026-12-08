"""Testes dos conectores OSINT de notícias (área 19.7) — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_news.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_news as news
from garbage_intel.net import FetchResult

GUARDIAN_ID = "world/2024/jan/01/test-article"

ALL_KEYS = {
    "GUARDIAN_API_KEY": "test-guardian-key",
    "NEWSDATA_API_KEY": "test-newsdata-key",
    "CURRENTS_API_KEY": "test-currents-key",
    "WORLD_NEWS_API_KEY": "test-worldnews-key",
}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta. URLs sem rota devolvem 404.
    """

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if callable(response):
                    status, payload, headers = response(url)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _NewsTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = news.FETCH
        self.stub = _StubFetch(self.routes)
        news.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        news.FETCH = self._orig_fetch


# --- The Guardian -----------------------------------------------------------

def _guardian_dispatch(url: str):
    if "/sections" in url:
        return 200, {"response": {"status": "ok", "results": [
            {"id": "world", "webTitle": "World news"},
            {"id": "technology", "webTitle": "Technology"},
        ]}}, {}
    if "/search" in url:
        return 200, {"response": {"status": "ok", "total": 1, "results": [
            {"id": GUARDIAN_ID, "type": "article", "sectionId": "world",
             "sectionName": "World news",
             "webPublicationDate": "2024-01-01T10:00:00Z",
             "webTitle": "Teste de manchete",
             "webUrl": "https://www.theguardian.com/world/2024/jan/01/test-article",
             "fields": {"headline": "Teste de manchete", "byline": "Autora Teste",
                        "trailText": "Resumo do artigo."}},
        ]}}, {}
    if GUARDIAN_ID in url:
        return 200, {"response": {"status": "ok", "content": {
            "id": GUARDIAN_ID, "type": "article", "sectionId": "world",
            "sectionName": "World news",
            "webPublicationDate": "2024-01-01T10:00:00Z",
            "webTitle": "Teste de manchete",
            "webUrl": "https://www.theguardian.com/world/2024/jan/01/test-article",
            "fields": {"headline": "Teste de manchete", "byline": "Autora Teste",
                       "trailText": "Resumo do artigo.",
                       "bodyText": "Texto integral do artigo de teste."},
        }}}, {}
    return 200, {"response": {"status": "error", "message": "Invalid id"}}, {}


class TestGuardian(_NewsTestCase):
    routes = {"https://content.guardianapis.com": _guardian_dispatch}

    def test_search_sucesso(self):
        result = news.guardian_search("teste", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "guardian")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["articles"][0]["title"], "Teste de manchete")
        self.assertEqual(result["articles"][0]["author"], "Autora Teste")
        self.assertIn("rate_limit", result)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("content.guardianapis.com", kwargs["allowed_hosts"])
        self.assertIn("api-key=test-guardian-key", url)
        self.assertIn("page-size=5", url)

    def test_search_com_filtros(self):
        result = news.guardian_search("teste", section="world",
                                      from_date="2024-01-01", to_date="2024-01-31",
                                      order_by="oldest")
        self.assertTrue(result["ok"])
        url = self.stub.calls[-1][0]
        self.assertIn("section=world", url)
        self.assertIn("from-date=2024-01-01", url)
        self.assertIn("to-date=2024-01-31", url)
        self.assertIn("order-by=oldest", url)

    def test_article_sucesso_com_texto_integral(self):
        result = news.guardian_article(GUARDIAN_ID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["body_text"], "Texto integral do artigo de teste.")

    def test_sections_sucesso(self):
        result = news.guardian_sections()
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["sections"]), 2)
        self.assertEqual(result["sections"][0]["id"], "world")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"GUARDIAN_API_KEY": ""}):
            result = news.guardian_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("GUARDIAN_API_KEY", result["error"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            news.guardian_search("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.guardian_search("teste", limit=0)
        with self.assertRaises(ValidationError):
            news.guardian_search("teste", limit=51)

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            news.guardian_search("teste", from_date="01/01/2024")

    def test_ordem_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            news.guardian_search("teste", order_by="aleatoria")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.guardian_article("id com espaço")


class TestGuardianApiError(_NewsTestCase):
    routes = {"https://content.guardianapis.com/search": (
        200, {"response": {"status": "error", "message": "Invalid api-key"}}, {},
    )}

    def test_erro_da_api_nao_levanta(self):
        result = news.guardian_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("Invalid api-key", result["error"])


class TestGuardianRateLimit(_NewsTestCase):
    routes = {"https://content.guardianapis.com/search": (
        429, {"response": {"status": "error", "message": "rate limit"}},
        {"retry-after": "60"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = news.guardian_search("teste")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


class TestGuardianInvalidJson(_NewsTestCase):
    routes = {"https://content.guardianapis.com/search": (200, b"isto nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = news.guardian_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- NewsData.io ------------------------------------------------------------

def _newsdata_dispatch(url: str):
    if "/sources" in url:
        return 200, {"status": "success", "totalResults": 2, "results": [
            {"id": "reuters", "name": "Reuters", "url": "https://www.reuters.com",
             "language": ["en"], "country": ["us"], "category": ["top"],
             "priority": 1},
            {"id": "g1", "name": "G1", "url": "https://g1.globo.com",
             "language": ["pt"], "country": ["br"], "category": ["top"],
             "priority": 2},
        ]}, {}
    return 200, {"status": "success", "totalResults": 1, "nextPage": "abc123",
                 "results": [
                     {"article_id": "art1", "title": "Notícia de teste",
                      "link": "https://example.com/noticia",
                      "source_id": "reuters", "source_name": "Reuters",
                      "source_url": "https://www.reuters.com",
                      "pubDate": "2024-01-01 10:00:00",
                      "creator": ["Autora Teste"],
                      "description": "Resumo da notícia.",
                      "language": "en", "country": ["us"], "category": ["top"],
                      "sentiment": "positive", "keywords": ["teste"],
                      "image_url": "https://example.com/img.jpg"},
                 ]}, {}


class TestNewsData(_NewsTestCase):
    routes = {"https://newsdata.io/api/1": _newsdata_dispatch}

    def test_search_sucesso(self):
        result = news.newsdata_search("teste", limit=5, language="en", country="us")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "newsdata")
        self.assertEqual(result["total_results"], 1)
        self.assertEqual(result["next_page"], "abc123")
        self.assertEqual(result["articles"][0]["title"], "Notícia de teste")
        self.assertEqual(result["articles"][0]["sentiment"], "positive")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("newsdata.io", kwargs["allowed_hosts"])
        self.assertIn("apikey=test-newsdata-key", url)
        self.assertIn("q=teste", url)
        self.assertIn("language=en", url)

    def test_latest_sucesso(self):
        result = news.newsdata_latest(limit=5, category="technology")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["articles"]), 1)
        self.assertIn("/api/1/latest", self.stub.calls[-1][0])
        self.assertIn("category=technology", self.stub.calls[-1][0])

    def test_sources_sucesso(self):
        result = news.newsdata_sources(language="pt", country="br")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["sources"]), 2)
        self.assertEqual(result["sources"][1]["name"], "G1")
        self.assertIn("/api/1/sources", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"NEWSDATA_API_KEY": ""}):
            result = news.newsdata_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("NEWSDATA_API_KEY", result["error"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            news.newsdata_search("")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.newsdata_search("teste", limit=11)
        with self.assertRaises(ValidationError):
            news.newsdata_latest(limit=0)

    def test_codigo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.newsdata_search("teste", language="eng")
        with self.assertRaises(ValidationError):
            news.newsdata_latest(country="BRASIL")


class TestNewsDataApiError(_NewsTestCase):
    routes = {"https://newsdata.io/api/1/news": (
        200, {"status": "error",
              "results": {"message": "Your API key is invalid."}}, {},
    )}

    def test_erro_da_api_nao_levanta(self):
        result = news.newsdata_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("invalid", result["error"])


class TestNewsDataHttpError(_NewsTestCase):
    routes = {"https://newsdata.io/api/1/news": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = news.newsdata_search("teste")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- Currents API -----------------------------------------------------------

def _currents_payload(url: str):
    return 200, {"status": "ok", "total": 1, "news": [
        {"id": "c1", "title": "Currents de teste",
         "description": "Resumo currents.",
         "url": "https://example.com/currents",
         "author": "Autor Currents", "image": "https://example.com/img.jpg",
         "language": "en", "category": ["general"],
         "published": "2024-01-01T10:00:00+00:00"},
    ]}, {}


class TestCurrents(_NewsTestCase):
    routes = {"https://api.currentsapi.services/v1": _currents_payload}

    def test_search_sucesso(self):
        result = news.currents_search("teste", limit=5, language="en", country="us")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "currents")
        self.assertEqual(result["articles"][0]["title"], "Currents de teste")
        self.assertEqual(result["articles"][0]["published_at"],
                         "2024-01-01T10:00:00+00:00")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.currentsapi.services", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-currents-key")
        self.assertIn("/v1/search", url)
        self.assertIn("keywords=teste", url)
        self.assertIn("page_size=5", url)

    def test_latest_sucesso(self):
        result = news.currents_latest(limit=5, category="technology")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["articles"]), 1)
        self.assertIn("/v1/latest-news", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"CURRENTS_API_KEY": ""}):
            result = news.currents_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("CURRENTS_API_KEY", result["error"])

    def test_termo_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            news.currents_search("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.currents_search("teste", limit=21)
        with self.assertRaises(ValidationError):
            news.currents_latest(limit=0)

    def test_codigo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.currents_search("teste", language="eng")


class TestCurrentsApiError(_NewsTestCase):
    routes = {"https://api.currentsapi.services/v1/search": (
        200, {"status": "error", "message": "API key is invalid"}, {},
    )}

    def test_erro_da_api_nao_levanta(self):
        result = news.currents_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("invalid", result["error"])


class TestCurrentsRateLimit(_NewsTestCase):
    routes = {"https://api.currentsapi.services/v1/search": (
        429, {"status": "error", "message": "quota exceeded"},
        {"retry-after": "3600"},
    )}

    def test_429_registra_retry_after(self):
        result = news.currents_search("teste")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "3600")


# --- World News API ---------------------------------------------------------

def _worldnews_dispatch(url: str):
    if "/top-news" in url:
        return 200, {"top_news_date": "2024-01-01", "top_news": [
            {"id": 2, "title": "Top do dia", "text": "Texto da top.",
             "summary": "Resumo top.", "url": "https://example.com/top",
             "author": "Autor Top", "image": "https://example.com/top.jpg",
             "video": None, "publish_date": "2024-01-01 10:00:00",
             "language": "pt", "source_country": "br", "sentiment": 0.5},
        ]}, {}
    if "/retrieve-news" in url:
        return 200, {"news": [
            {"id": 1, "title": "Artigo integral", "text": "Texto integral aqui.",
             "summary": "Resumo.", "url": "https://example.com/artigo",
             "author": "Autora", "image": None, "video": None,
             "publish_date": "2024-01-01 09:00:00", "language": "en",
             "source_country": "us", "sentiment": 0.1},
        ]}, {}
    return 200, {"available": 1, "number": 1, "offset": 0, "news": [
        {"id": 1, "title": "Mundo de teste", "text": "Texto da notícia.",
         "summary": "Resumo mundo.", "url": "https://example.com/mundo",
         "author": "Autora Mundo", "image": "https://example.com/mundo.jpg",
         "video": None, "publish_date": "2024-01-01 09:00:00",
         "language": "en", "source_country": "us", "sentiment": -0.2},
    ]}, {}


class TestWorldNews(_NewsTestCase):
    routes = {"https://api.worldnewsapi.com": _worldnews_dispatch}

    def test_search_sucesso(self):
        result = news.worldnews_search("terremoto", limit=5, language="en",
                                       earliest_publish_date="2024-01-01",
                                       source_country="us")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "worldnews")
        self.assertEqual(result["available"], 1)
        self.assertEqual(result["articles"][0]["title"], "Mundo de teste")
        self.assertEqual(result["articles"][0]["sentiment"], -0.2)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.worldnewsapi.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["x-api-key"], "test-worldnews-key")
        self.assertIn("/search-news", url)
        self.assertIn("text=terremoto", url)
        self.assertIn("number=5", url)
        self.assertIn("earliest-publish-date=2024-01-01", url)

    def test_top_sucesso(self):
        result = news.worldnews_top("br", limit=5, language="pt", date="2024-01-01")
        self.assertTrue(result["ok"])
        self.assertEqual(result["top_news_date"], "2024-01-01")
        self.assertEqual(result["articles"][0]["title"], "Top do dia")
        url = self.stub.calls[-1][0]
        self.assertIn("/top-news", url)
        self.assertIn("source-country=br", url)
        self.assertIn("date=2024-01-01", url)

    def test_retrieve_sucesso_lista(self):
        result = news.worldnews_retrieve([1])
        self.assertTrue(result["ok"])
        self.assertEqual(result["articles"][0]["text"], "Texto integral aqui.")
        self.assertIn("ids=1", self.stub.calls[-1][0])

    def test_retrieve_sucesso_string(self):
        result = news.worldnews_retrieve("1,2")
        self.assertTrue(result["ok"])
        self.assertIn("ids=1%2C2", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"WORLD_NEWS_API_KEY": ""}):
            result = news.worldnews_search("teste")
        self.assertFalse(result["ok"])
        self.assertIn("WORLD_NEWS_API_KEY", result["error"])

    def test_texto_curto_levanta(self):
        with self.assertRaises(ValidationError):
            news.worldnews_search("ab")

    def test_texto_longo_levanta(self):
        with self.assertRaises(ValidationError):
            news.worldnews_search("x" * 101)

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.worldnews_search("teste", limit=101)

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            news.worldnews_search("teste", earliest_publish_date="2024/01/01")
        with self.assertRaises(ValidationError):
            news.worldnews_top("br", date="ontem")

    def test_pais_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.worldnews_top("brasil")

    def test_ids_invalidos_levantam(self):
        with self.assertRaises(ValidationError):
            news.worldnews_retrieve([])
        with self.assertRaises(ValidationError):
            news.worldnews_retrieve("a,b")
        with self.assertRaises(ValidationError):
            news.worldnews_retrieve([1, "dois"])


class TestWorldNewsQuota(_NewsTestCase):
    routes = {"https://api.worldnewsapi.com/search-news": (
        402, {"message": "quota exceeded"}, {},
    )}

    def test_402_nao_levanta(self):
        result = news.worldnews_search("teste")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 402)


# --- Spaceflight News API ---------------------------------------------------

def _spaceflight_dispatch(url: str):
    if "/articles/42/" in url:
        return 200, {"id": 42, "title": "Lançamento de teste",
                     "url": "https://example.com/lancamento",
                     "summary": "Resumo do lançamento.",
                     "news_site": "SpaceNews",
                     "published_at": "2024-01-01T10:00:00Z",
                     "updated_at": "2024-01-01T11:00:00Z",
                     "image_url": "https://example.com/foguete.jpg",
                     "featured": True,
                     "launches": [{"launch_id": "abc-123", "provider": "Launch Library 2"}],
                     "events": []}, {}
    if "/blogs/" in url:
        return 200, {"count": 1, "next": None, "previous": None, "results": [
            {"id": 7, "title": "Blog de teste", "url": "https://example.com/blog",
             "summary": "Resumo do blog.", "news_site": "NASA",
             "published_at": "2024-01-01T09:00:00Z",
             "updated_at": "2024-01-01T09:30:00Z",
             "image_url": "https://example.com/blog.jpg", "featured": False,
             "launches": [], "events": []},
        ]}, {}
    if "/reports/" in url:
        return 200, {"count": 1, "next": None, "previous": None, "results": [
            {"id": 9, "title": "Relatório de teste",
             "url": "https://example.com/relatorio",
             "summary": "Resumo do relatório.", "news_site": "SpaceNews",
             "published_at": "2024-01-01T08:00:00Z",
             "updated_at": "2024-01-01T08:30:00Z",
             "image_url": "https://example.com/rel.jpg", "featured": False,
             "launches": [], "events": [{"event_id": "evt-1", "provider": "LL2"}]},
        ]}, {}
    return 200, {"count": 1, "next": None, "previous": None, "results": [
        {"id": 42, "title": "Lançamento de teste",
         "url": "https://example.com/lancamento",
         "summary": "Resumo do lançamento.", "news_site": "SpaceNews",
         "published_at": "2024-01-01T10:00:00Z",
         "updated_at": "2024-01-01T11:00:00Z",
         "image_url": "https://example.com/foguete.jpg", "featured": True,
         "launches": [{"launch_id": "abc-123", "provider": "Launch Library 2"}],
         "events": []},
    ]}, {}


class TestSpaceflight(_NewsTestCase):
    routes = {"https://api.spaceflightnewsapi.net/v4": _spaceflight_dispatch}

    def test_articles_sucesso(self):
        result = news.spaceflight_articles(search="starship", limit=5,
                                           news_site="SpaceNews",
                                           published_at_gte="2024-01-01")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "spaceflight")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["articles"][0]["title"], "Lançamento de teste")
        self.assertEqual(result["articles"][0]["launches"][0]["launch_id"], "abc-123")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.spaceflightnewsapi.net", kwargs["allowed_hosts"])
        self.assertIn("/v4/articles/", url)
        self.assertIn("search=starship", url)
        self.assertIn("limit=5", url)
        self.assertIn("published_at_gte=2024-01-01", url)

    def test_blogs_sucesso(self):
        result = news.spaceflight_blogs(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["blogs"][0]["title"], "Blog de teste")
        self.assertIn("/v4/blogs/", self.stub.calls[-1][0])

    def test_reports_sucesso(self):
        result = news.spaceflight_reports(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reports"][0]["events"][0]["event_id"], "evt-1")
        self.assertIn("/v4/reports/", self.stub.calls[-1][0])

    def test_article_por_id_sucesso(self):
        result = news.spaceflight_article(42)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Lançamento de teste")
        self.assertTrue(result["featured"])

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.spaceflight_articles(limit=0)
        with self.assertRaises(ValidationError):
            news.spaceflight_blogs(limit=101)

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            news.spaceflight_articles(published_at_gte="01-01-2024")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            news.spaceflight_article(0)
        with self.assertRaises(ValidationError):
            news.spaceflight_article("42")


class TestSpaceflightNotFound(_NewsTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = news.spaceflight_article(999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestSpaceflightHttpError(_NewsTestCase):
    routes = {"https://api.spaceflightnewsapi.net/v4/articles/": (
        500, {"detail": "erro interno"}, {},
    )}

    def test_500_nao_levanta(self):
        result = news.spaceflight_articles()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


class TestSpaceflightInvalidJson(_NewsTestCase):
    routes = {"https://api.spaceflightnewsapi.net/v4/articles/": (
        200, b"nao e json", {},
    )}

    def test_json_invalido_nao_levanta(self):
        result = news.spaceflight_articles()
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in news.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(news.__all__))
        self.assertEqual(len(news.SOURCES), 5)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in news.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(news, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        self.assertFalse(news.SOURCES["spaceflight"]["needs_key"])
        for key in ("guardian", "newsdata", "currents", "worldnews"):
            self.assertTrue(news.SOURCES[key]["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(news.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
