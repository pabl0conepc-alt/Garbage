"""Área 1 — Buscadores e meta-buscadores: Serper, SearXNG, Mojeek,
Marginalia, Startpage, Qwant, Swisscows, MetaGer, Brave, Ecosia,
Yandex e Baidu. Fixtures 100% sintéticas e inventadas, sem rede ao
vivo: o FETCH do módulo é substituído por stubs.
"""

import hashlib
import json
import os
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_search as search
from garbage_intel.net import FetchResult

QUERY = "exemplo de consulta inventada"


def result(url, status, body, headers=None):
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def stub_fetch(expected_url, status=200, body=b"", headers=None, check=None):
    """Stub de FETCH que valida a URL/host e devolve uma resposta fixa."""

    def fetch(url, **options):
        assert url == expected_url, f"URL inesperada: {url!r} != {expected_url!r}"
        if check is not None:
            check(options)
        return result(url, status, body, headers)

    return fetch


def stub_fetch_any(status=200, body=b"", headers=None):
    """Stub de FETCH que aceita qualquer URL e devolve uma resposta fixa."""

    def fetch(url, **options):
        return result(url, status, body, headers)

    return fetch


HTML_RESULTS = (
    '<html><body>'
    '<a href="https://exemplo.com/primeiro">Primeiro resultado inventado</a>'
    '<a href="https://teste.org/segundo">Segundo resultado inventado</a>'
    '<a href="https://exemplo.com/primeiro">Primeiro resultado inventado</a>'
    "</body></html>"
)

SERPER_BODY = json.dumps(
    {
        "organic": [
            {"title": "Resultado Serper 1", "link": "https://exemplo.com/serper1", "snippet": "trecho inventado"},
            {"title": "Resultado Serper 2", "link": "https://exemplo.com/serper2", "snippet": "outro trecho"},
        ]
    }
)

SEARXNG_BODY = json.dumps(
    {
        "results": [
            {"title": "Resultado SearXNG 1", "url": "https://exemplo.com/searx1", "content": "conteúdo inventado"},
            {"title": "Resultado SearXNG 2", "url": "https://exemplo.com/searx2", "content": "mais conteúdo"},
        ]
    }
)

QWANT_BODY = json.dumps(
    {
        "status": "success",
        "data": {
            "result": {
                "items": {
                    "mainline": [
                        {
                            "type": "web",
                            "items": [
                                {"title": "Resultado Qwant 1", "url": "https://exemplo.com/qwant1", "desc": "desc inventada"},
                            ],
                        }
                    ]
                }
            }
        },
    }
)

BRAVE_BODY = json.dumps(
    {
        "web": {
            "results": [
                {"title": "Resultado Brave 1", "url": "https://exemplo.com/brave1", "description": "desc inventada"},
            ]
        }
    }
)

MOJEEK_API_BODY = json.dumps(
    {"response": {"results": [{"title": "Resultado Mojeek 1", "url": "https://exemplo.com/mojeek1"}]}}
)


class SerperTests(unittest.TestCase):
    def test_search_success(self):
        def check(options):
            self.assertEqual(options.get("allowed_hosts"), ("api.serper.dev",))
            self.assertEqual(options.get("method"), "POST")
            self.assertEqual(options["headers"]["X-API-KEY"], "chave-inventada")
            self.assertEqual(json.loads(options["body"]), {"q": QUERY, "num": 10})

        fetch = stub_fetch("https://api.serper.dev/search", body=SERPER_BODY, check=check)
        with patch.object(search, "FETCH", fetch):
            found = search.serper_search(QUERY, api_key="chave-inventada")
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "serper")
        self.assertEqual(len(found["results"]), 2)
        self.assertEqual(found["results"][0]["url"], "https://exemplo.com/serper1")
        self.assertEqual(found["results"][0]["snippet"], "trecho inventado")

    def test_search_news_endpoint(self):
        fetch = stub_fetch(
            "https://api.serper.dev/news",
            body=json.dumps({"news": [{"title": "Notícia inventada", "link": "https://exemplo.com/noticia"}]}),
        )
        with patch.object(search, "FETCH", fetch):
            found = search.serper_search(QUERY, search_type="news", api_key="chave-inventada")
        self.assertTrue(found["ok"])
        self.assertEqual(found["results"][0]["title"], "Notícia inventada")

    def test_missing_key_returns_not_ok(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SERPER_API_KEY", None)
            found = search.serper_search(QUERY)
        self.assertFalse(found["ok"])
        self.assertIn("SERPER_API_KEY", found["error"])

    def test_env_key_is_used(self):
        fetch = stub_fetch_any(body=SERPER_BODY)
        with patch.dict(os.environ, {"SERPER_API_KEY": "chave-do-ambiente"}):
            with patch.object(search, "FETCH", fetch):
                found = search.serper_search(QUERY)
        self.assertTrue(found["ok"])

    def test_rate_limit_429(self):
        fetch = stub_fetch_any(
            status=429, body=b"", headers={"retry-after": "30", "x-ratelimit-remaining": "0"}
        )
        with patch.object(search, "FETCH", fetch):
            found = search.serper_search(QUERY, api_key="chave-inventada")
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["rate_limit"]["retry_after"], 30)
        self.assertEqual(found["status"], 429)

    def test_http_403_returns_not_ok(self):
        fetch = stub_fetch_any(status=403, body=b"forbidden")
        with patch.object(search, "FETCH", fetch):
            found = search.serper_search(QUERY, api_key="chave-inventada")
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 403)

    def test_invalid_json_returns_not_ok(self):
        fetch = stub_fetch_any(body=b"{json quebrado")
        with patch.object(search, "FETCH", fetch):
            found = search.serper_search(QUERY, api_key="chave-inventada")
        self.assertFalse(found["ok"])
        self.assertIn("JSON", found["error"])

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.serper_search("   ")

    def test_invalid_search_type_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.serper_search(QUERY, search_type="video", api_key="x")

    def test_invalid_num_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.serper_search(QUERY, num=0, api_key="x")


class SearxngTests(unittest.TestCase):
    def test_search_success(self):
        url = "https://searx.be/search?q=exemplo+de+consulta+inventada&format=json&categories=general&pageno=1"

        def check(options):
            self.assertEqual(options.get("allowed_hosts"), ("searx.be",))

        fetch = stub_fetch(url, body=SEARXNG_BODY, check=check)
        with patch.object(search, "FETCH", fetch):
            found = search.searxng_search(QUERY, "https://searx.be")
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "searxng")
        self.assertEqual(found["instance"], "https://searx.be")
        self.assertEqual(len(found["results"]), 2)
        self.assertEqual(found["results"][0]["snippet"], "conteúdo inventado")

    def test_trailing_slash_is_stripped(self):
        fetch = stub_fetch_any(body=SEARXNG_BODY)
        with patch.object(search, "FETCH", fetch):
            found = search.searxng_search(QUERY, "https://searx.be/")
        self.assertTrue(found["ok"])
        self.assertEqual(found["instance"], "https://searx.be")

    def test_rate_limit_429(self):
        fetch = stub_fetch_any(status=429, body=b"", headers={"retry-after": "60"})
        with patch.object(search, "FETCH", fetch):
            found = search.searxng_search(QUERY, "https://searx.be")
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["rate_limit"]["retry_after"], 60)
        self.assertIn("search_url", found)

    def test_http_404_returns_not_ok(self):
        fetch = stub_fetch_any(status=404, body=b"not found")
        with patch.object(search, "FETCH", fetch):
            found = search.searxng_search(QUERY, "https://searx.be")
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 404)

    def test_invalid_base_url_raises_validation_error(self):
        for bad in ("", "searx.be", "ftp://searx.be", "https://user:senha@searx.be"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    search.searxng_search(QUERY, bad)

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.searxng_search("", "https://searx.be")


class MojeekTests(unittest.TestCase):
    def test_search_without_key_uses_html_page(self):
        url = "https://www.mojeek.com/search?q=exemplo+de+consulta+inventada"
        fetch = stub_fetch(url, body=HTML_RESULTS)
        with patch.object(search, "FETCH", fetch):
            found = search.mojeek_search(QUERY)
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "mojeek")
        self.assertEqual(len(found["results"]), 2)
        self.assertEqual(found["results"][0]["title"], "Primeiro resultado inventado")

    def test_search_with_key_uses_api(self):
        url = (
            "https://api.mojeek.com/search?api_key=chave-inventada"
            "&q=exemplo+de+consulta+inventada&fmt=json"
        )
        fetch = stub_fetch(url, body=MOJEEK_API_BODY)
        with patch.object(search, "FETCH", fetch):
            found = search.mojeek_search(QUERY, api_key="chave-inventada")
        self.assertTrue(found["ok"])
        self.assertEqual(found["results"][0]["url"], "https://exemplo.com/mojeek1")

    def test_html_without_links_returns_not_ok(self):
        fetch = stub_fetch_any(body="<html><body>sem links aqui</body></html>")
        with patch.object(search, "FETCH", fetch):
            found = search.mojeek_search(QUERY)
        self.assertFalse(found["ok"])
        self.assertIn("search_url", found)

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.mojeek_search("")


class HtmlEnginesTests(unittest.TestCase):
    ENGINES = [
        ("marginalia", search.marginalia_search, "https://search.marginalia.nu/search?query=exemplo+de+consulta+inventada"),
        ("startpage", search.startpage_search, "https://www.startpage.com/sp/search?query=exemplo+de+consulta+inventada"),
        ("swisscows", search.swisscows_search, "https://swisscows.com/web?query=exemplo+de+consulta+inventada"),
        ("metager", search.metager_search, "https://metager.de/meta/meta.ger?eingabe=exemplo+de+consulta+inventada"),
        ("ecosia", search.ecosia_search, "https://www.ecosia.org/search?q=exemplo+de+consulta+inventada"),
        ("yandex", search.yandex_search, "https://yandex.com/search/?text=exemplo+de+consulta+inventada"),
        ("baidu", search.baidu_search, "https://www.baidu.com/s?wd=exemplo+de+consulta+inventada"),
    ]

    def test_each_engine_success(self):
        for name, func, url in self.ENGINES:
            with self.subTest(engine=name):
                fetch = stub_fetch(url, body=HTML_RESULTS)
                with patch.object(search, "FETCH", fetch):
                    found = func(QUERY)
                self.assertTrue(found["ok"], found)
                self.assertEqual(found["source"], name)
                self.assertEqual(found["search_url"], url)
                self.assertEqual(len(found["results"]), 2)
                self.assertEqual(found["results"][1]["url"], "https://teste.org/segundo")

    def test_each_engine_http_error_returns_not_ok(self):
        for name, func, url in self.ENGINES:
            with self.subTest(engine=name):
                fetch = stub_fetch_any(status=403, body=b"blocked")
                with patch.object(search, "FETCH", fetch):
                    found = func(QUERY)
                self.assertFalse(found["ok"])
                self.assertEqual(found["status"], 403)
                self.assertEqual(found["search_url"], url)

    def test_each_engine_rate_limit(self):
        for name, func, url in self.ENGINES:
            with self.subTest(engine=name):
                fetch = stub_fetch_any(status=429, body=b"", headers={"retry-after": "15"})
                with patch.object(search, "FETCH", fetch):
                    found = func(QUERY)
                self.assertFalse(found["ok"])
                self.assertTrue(found["rate_limited"])
                self.assertEqual(found["rate_limit"]["retry_after"], 15)

    def test_each_engine_empty_query_raises(self):
        for name, func, url in self.ENGINES:
            with self.subTest(engine=name):
                with self.assertRaises(ValidationError):
                    func("  ")

    def test_yandex_images_url(self):
        url = "https://yandex.com/images/search?text=exemplo+de+consulta+inventada"
        fetch = stub_fetch(url, body=HTML_RESULTS)
        with patch.object(search, "FETCH", fetch):
            found = search.yandex_search(QUERY, search_type="images")
        self.assertTrue(found["ok"])
        self.assertEqual(found["search_url"], url)

    def test_yandex_invalid_search_type_raises(self):
        with self.assertRaises(ValidationError):
            search.yandex_search(QUERY, search_type="video")


class QwantTests(unittest.TestCase):
    def test_search_success(self):
        url = "https://api.qwant.com/v3/search/web?q=exemplo+de+consulta+inventada&count=10&locale=en_US&offset=0"

        def check(options):
            self.assertEqual(options.get("allowed_hosts"), ("api.qwant.com",))

        fetch = stub_fetch(url, body=QWANT_BODY, check=check)
        with patch.object(search, "FETCH", fetch):
            found = search.qwant_search(QUERY)
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "qwant")
        self.assertEqual(found["results"][0]["title"], "Resultado Qwant 1")
        self.assertEqual(found["results"][0]["snippet"], "desc inventada")

    def test_rate_limit_429(self):
        fetch = stub_fetch_any(status=429, body=b"", headers={"retry-after": "120"})
        with patch.object(search, "FETCH", fetch):
            found = search.qwant_search(QUERY)
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["rate_limit"]["retry_after"], 120)

    def test_invalid_json_returns_not_ok(self):
        fetch = stub_fetch_any(body=b"nao-json")
        with patch.object(search, "FETCH", fetch):
            found = search.qwant_search(QUERY)
        self.assertFalse(found["ok"])

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.qwant_search("")


class BraveTests(unittest.TestCase):
    def test_search_success(self):
        url = "https://api.search.brave.com/res/v1/web/search?q=exemplo+de+consulta+inventada&count=10"

        def check(options):
            self.assertEqual(options.get("allowed_hosts"), ("api.search.brave.com",))
            self.assertEqual(options["headers"]["X-Subscription-Token"], "chave-inventada")

        fetch = stub_fetch(url, body=BRAVE_BODY, check=check)
        with patch.object(search, "FETCH", fetch):
            found = search.brave_search(QUERY, api_key="chave-inventada")
        self.assertTrue(found["ok"])
        self.assertEqual(found["source"], "brave")
        self.assertEqual(found["results"][0]["title"], "Resultado Brave 1")

    def test_missing_key_returns_not_ok(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BRAVE_API_KEY", None)
            found = search.brave_search(QUERY)
        self.assertFalse(found["ok"])
        self.assertIn("BRAVE_API_KEY", found["error"])

    def test_rate_limit_429(self):
        fetch = stub_fetch_any(status=429, body=b"", headers={"retry-after": "45"})
        with patch.object(search, "FETCH", fetch):
            found = search.brave_search(QUERY, api_key="chave-inventada")
        self.assertFalse(found["ok"])
        self.assertTrue(found["rate_limited"])
        self.assertEqual(found["rate_limit"]["retry_after"], 45)

    def test_http_401_returns_not_ok(self):
        fetch = stub_fetch_any(status=401, body=b"unauthorized")
        with patch.object(search, "FETCH", fetch):
            found = search.brave_search(QUERY, api_key="chave-inventada")
        self.assertFalse(found["ok"])
        self.assertEqual(found["status"], 401)

    def test_invalid_count_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.brave_search(QUERY, count=21, api_key="x")

    def test_invalid_search_type_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.brave_search(QUERY, search_type="images", api_key="x")

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.brave_search("", api_key="x")


class SearchUrlsBuildTests(unittest.TestCase):
    def test_builds_all_engines(self):
        urls = search.search_urls_build(QUERY)
        self.assertIn("mojeek", urls)
        self.assertIn("marginalia", urls)
        self.assertIn("startpage", urls)
        self.assertIn("qwant", urls)
        self.assertIn("swisscows", urls)
        self.assertIn("metager", urls)
        self.assertIn("ecosia", urls)
        self.assertIn("yandex", urls)
        self.assertIn("baidu", urls)
        for url in urls.values():
            self.assertIn("exemplo+de+consulta+inventada", url)

    def test_empty_query_raises_validation_error(self):
        with self.assertRaises(ValidationError):
            search.search_urls_build("")


class SourcesRegistryTests(unittest.TestCase):
    def test_sources_has_all_twelve(self):
        expected = {
            "serper", "searxng", "mojeek", "marginalia", "startpage", "qwant",
            "swisscows", "metager", "brave", "ecosia", "yandex", "baidu",
        }
        self.assertEqual(set(search.SOURCES), expected)

    def test_sources_entries_shape(self):
        for key, entry in search.SOURCES.items():
            with self.subTest(source=key):
                self.assertIn("name", entry)
                self.assertIn("url", entry)
                self.assertIsInstance(entry["needs_key"], bool)
                self.assertIn("free_tier", entry)
                self.assertTrue(entry["functions"])
                for func_name in entry["functions"]:
                    self.assertTrue(callable(getattr(search, func_name)), func_name)

    def test_keyed_sources_flagged(self):
        self.assertTrue(search.SOURCES["serper"]["needs_key"])
        self.assertTrue(search.SOURCES["brave"]["needs_key"])
        self.assertFalse(search.SOURCES["searxng"]["needs_key"])
        self.assertFalse(search.SOURCES["qwant"]["needs_key"])

    def test_all_declares_public_functions(self):
        for func_name in search.__all__:
            self.assertTrue(hasattr(search, func_name), func_name)


if __name__ == "__main__":
    unittest.main()
