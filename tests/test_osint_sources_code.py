"""Testes dos conectores de busca de código (osint_sources_code).

Fixtures sintéticas em memória; nenhuma requisição de rede é feita: o
``FETCH`` do módulo é substituído por fakes que devolvem ``FetchResult``.
"""

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_code
from garbage_intel.net import FetchResult, NetworkError


def _result(status, body, url="https://grep.app/api/search?q=x", headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode("utf-8")
    elif isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers=headers or {},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


class _FakeFetcher:
    """Fake de FETCH que responde por prefixo de URL e registra chamadas."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.mapping.items():
            if url.startswith(prefix):
                if isinstance(response, Exception):
                    raise response
                return response
        return _result(404, b"", url=url)


GREP_APP_JSON = {
    "hits": {
        "hits": [
            {
                "repo": {"raw": "octocat/Hello-World"},
                "path": {"raw": "config.py"},
                "content": {"snippet": "API_KEY = 'exemplo'"},
                "branches": ["main"],
            },
            {
                "repo": {"raw": "octocat/Spoon-Knife"},
                "path": {"raw": "main.py"},
                "content": {"snippet": "print('ola')"},
                "branches": ["main"],
            },
        ]
    }
}

GREP_APP_SECRET_JSON = {
    "hits": {
        "hits": [
            {
                "repo": {"raw": "alguem/repo"},
                "path": {"raw": "keys.py"},
                "content": {"snippet": "token = 'ghp_abcdefghij1234567890XYZ'"},
                "branches": ["main"],
            }
        ]
    }
}

SEARCHCODE_JSON = {
    "total": 2,
    "results": [
        {
            "id": 123,
            "name": "exemplo.py",
            "filename": "exemplo.py",
            "repo": "https://github.com/octocat/Hello-World",
            "location": "https://github.com/octocat/Hello-World/blob/main/exemplo.py",
            "lines": {"1": "import os", "2": "print('ola')"},
            "url": "https://searchcode.com/codesearch/view/123/",
            "md5hash": "abc",
        }
    ],
    "previous_page": None,
    "next_page": "https://searchcode.com/api/codesearch_I/?q=x&p=1",
}

PUBLICWWW_HTML = (
    "<html><body>"
    "<p>Found 1,234 websites</p>"
    '<a href="https://example.com/page">example.com</a>'
    '<a href="https://outro.org/x">outro.org</a>'
    '<a href="https://publicwww.com/websites/">publicwww</a>'
    "</body></html>"
)


class GrepAppTest(unittest.TestCase):
    def setUp(self):
        self._orig = osint_sources_code.FETCH

    def tearDown(self):
        osint_sources_code.FETCH = self._orig

    def test_search_success(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": _result(200, GREP_APP_JSON)}
        )
        out = osint_sources_code.grep_app_search("API_KEY", fetcher=osint_sources_code.FETCH)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "grep.app")
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["results"][0]["repo"], "octocat/Hello-World")
        self.assertEqual(out["results"][0]["path"], "config.py")
        self.assertIn("API_KEY", out["results"][0]["snippet"])

    def test_search_limit(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": _result(200, GREP_APP_JSON)}
        )
        out = osint_sources_code.grep_app_search("x", limit=1, fetcher=osint_sources_code.FETCH)
        self.assertEqual(out["total"], 1)

    def test_search_uses_allowed_hosts(self):
        fake = _FakeFetcher({"https://grep.app/api/search": _result(200, GREP_APP_JSON)})
        osint_sources_code.grep_app_search("x", fetcher=fake)
        url, kwargs = fake.calls[0]
        self.assertIn("grep.app", kwargs["allowed_hosts"])
        self.assertIn("q=x", url)

    def test_search_http_404_returns_error_dict(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": _result(404, b"")}
        )
        out = osint_sources_code.grep_app_search("x", fetcher=osint_sources_code.FETCH)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)
        self.assertIn("error", out)

    def test_search_http_403_returns_error_dict(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": _result(403, b"forbidden")}
        )
        out = osint_sources_code.grep_app_search("x", fetcher=osint_sources_code.FETCH)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)

    def test_search_rate_limit_429_with_retry_after(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {
                "https://grep.app/api/search": _result(
                    429, b"", headers={"retry-after": "120"}
                )
            }
        )
        out = osint_sources_code.grep_app_search("x", fetcher=osint_sources_code.FETCH)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 120)

    def test_search_invalid_json_returns_error_dict(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": _result(200, b"isto nao e json")}
        )
        out = osint_sources_code.grep_app_search("x", fetcher=osint_sources_code.FETCH)
        self.assertFalse(out["ok"])
        self.assertIn("JSON", out["error"])

    def test_search_network_error_returns_error_dict(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": NetworkError("timeout simulado")}
        )
        out = osint_sources_code.grep_app_search("x", fetcher=osint_sources_code.FETCH)
        self.assertFalse(out["ok"])
        self.assertIn("error", out)

    def test_search_secret_is_redacted_never_exposed(self):
        osint_sources_code.FETCH = _FakeFetcher(
            {"https://grep.app/api/search": _result(200, GREP_APP_SECRET_JSON)}
        )
        out = osint_sources_code.grep_app_search("ghp_", fetcher=osint_sources_code.FETCH)
        snippet = out["results"][0]["snippet"]
        self.assertNotIn("ghp_abcdefghij1234567890XYZ", snippet)
        self.assertIn("[REDACTED]", snippet)
        self.assertIn("github_token", out["results"][0]["secret_patterns_detected"])
        self.assertIn("github_token", out["secret_patterns_detected"])

    def test_search_invalid_input(self):
        with self.assertRaises(ValidationError):
            osint_sources_code.grep_app_search("")
        with self.assertRaises(ValidationError):
            osint_sources_code.grep_app_search("   ")
        with self.assertRaises(ValidationError):
            osint_sources_code.grep_app_search("x" * 300)
        with self.assertRaises(ValidationError):
            osint_sources_code.grep_app_search("x", limit=0)
        with self.assertRaises(ValidationError):
            osint_sources_code.grep_app_search("x", limit=51)

    def test_search_url_builder(self):
        out = osint_sources_code.grep_app_search_url("password")
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "grep.app")
        self.assertIn("grep.app/search", out["url"])
        self.assertIn("q=password", out["url"])
        with self.assertRaises(ValidationError):
            osint_sources_code.grep_app_search_url("")


class SearchcodeTest(unittest.TestCase):
    def test_search_success(self):
        fake = _FakeFetcher(
            {"https://searchcode.com/api/codesearch_I/": _result(200, SEARCHCODE_JSON)}
        )
        out = osint_sources_code.searchcode_search("import os", fetcher=fake)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "searchcode")
        self.assertEqual(out["total"], 2)
        self.assertEqual(len(out["results"]), 1)
        self.assertEqual(out["results"][0]["filename"], "exemplo.py")
        self.assertIn("import os", out["results"][0]["snippet"])
        self.assertEqual(out["page"], 0)

    def test_search_pagination_params(self):
        fake = _FakeFetcher(
            {"https://searchcode.com/api/codesearch_I/": _result(200, SEARCHCODE_JSON)}
        )
        osint_sources_code.searchcode_search("x", page=2, per_page=5, fetcher=fake)
        url, kwargs = fake.calls[0]
        self.assertIn("p=2", url)
        self.assertIn("per_page=5", url)
        self.assertIn("searchcode.com", kwargs["allowed_hosts"])

    def test_search_429_returns_error_dict(self):
        fake = _FakeFetcher(
            {
                "https://searchcode.com/api/codesearch_I/": _result(
                    429, b"", headers={"retry-after": "30"}
                )
            }
        )
        out = osint_sources_code.searchcode_search("x", fetcher=fake)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 30)

    def test_search_http_error_returns_error_dict(self):
        fake = _FakeFetcher(
            {"https://searchcode.com/api/codesearch_I/": _result(500, b"erro")}
        )
        out = osint_sources_code.searchcode_search("x", fetcher=fake)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 500)

    def test_search_invalid_input(self):
        with self.assertRaises(ValidationError):
            osint_sources_code.searchcode_search("")
        with self.assertRaises(ValidationError):
            osint_sources_code.searchcode_search("x", page=-1)
        with self.assertRaises(ValidationError):
            osint_sources_code.searchcode_search("x", per_page=101)

    def test_search_url_builder(self):
        out = osint_sources_code.searchcode_search_url("print")
        self.assertTrue(out["ok"])
        self.assertIn("searchcode.com", out["url"])
        self.assertIn("q=print", out["url"])


class PublicWWWTest(unittest.TestCase):
    def test_search_success(self):
        fake = _FakeFetcher(
            {"https://publicwww.com/websites": _result(200, PUBLICWWW_HTML)}
        )
        out = osint_sources_code.publicwww_search("analytics.js", fetcher=fake)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "publicwww")
        self.assertEqual(out["total"], 1234)
        self.assertIn("example.com", out["domains"])
        self.assertIn("outro.org", out["domains"])
        self.assertNotIn("publicwww.com", out["domains"])

    def test_search_uses_allowed_hosts(self):
        fake = _FakeFetcher(
            {"https://publicwww.com/websites": _result(200, PUBLICWWW_HTML)}
        )
        osint_sources_code.publicwww_search("x", fetcher=fake)
        url, kwargs = fake.calls[0]
        self.assertIn("publicwww.com", kwargs["allowed_hosts"])
        self.assertIn("publicwww.com/websites", url)

    def test_search_429_returns_error_dict(self):
        fake = _FakeFetcher(
            {
                "https://publicwww.com/websites": _result(
                    429, b"", headers={"retry-after": "60"}
                )
            }
        )
        out = osint_sources_code.publicwww_search("x", fetcher=fake)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["rate_limit"]["retry_after_seconds"], 60)

    def test_search_daily_limit_page_returns_error_dict(self):
        fake = _FakeFetcher(
            {
                "https://publicwww.com/websites": _result(
                    200, "<html><body>You have reached your daily limit.</body></html>"
                )
            }
        )
        out = osint_sources_code.publicwww_search("x", fetcher=fake)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])

    def test_search_http_error_returns_error_dict(self):
        fake = _FakeFetcher(
            {"https://publicwww.com/websites": _result(403, b"blocked")}
        )
        out = osint_sources_code.publicwww_search("x", fetcher=fake)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)

    def test_search_network_error_returns_error_dict(self):
        fake = _FakeFetcher(
            {"https://publicwww.com/websites": NetworkError("timeout simulado")}
        )
        out = osint_sources_code.publicwww_search("x", fetcher=fake)
        self.assertFalse(out["ok"])

    def test_search_invalid_input(self):
        with self.assertRaises(ValidationError):
            osint_sources_code.publicwww_search("")
        with self.assertRaises(ValidationError):
            osint_sources_code.publicwww_search("x", page=0)

    def test_search_url_builder(self):
        out = osint_sources_code.publicwww_search_url("analytics.js")
        self.assertTrue(out["ok"])
        self.assertIn("publicwww.com/websites", out["url"])
        self.assertIn("analytics.js", out["url"])


class SourcesRegistryTest(unittest.TestCase):
    def test_sources_has_three_sources_with_functions(self):
        sources = osint_sources_code.SOURCES
        self.assertEqual(set(sources), {"grep.app", "searchcode", "publicwww"})
        for key, entry in sources.items():
            self.assertEqual(entry["name"], key if key != "publicwww" else "PublicWWW")
            self.assertIn("url", entry)
            self.assertIs(entry["needs_key"], False)
            self.assertIn("free_tier", entry)
            self.assertTrue(entry["functions"])

    def test_all_lists_every_public_function(self):
        for name in osint_sources_code.__all__:
            if name == "SOURCES":
                continue
            self.assertTrue(callable(getattr(osint_sources_code, name)), name)
        listed = [
            fn
            for entry in osint_sources_code.SOURCES.values()
            for fn in entry["functions"]
        ]
        self.assertEqual(sorted(listed), sorted(n for n in osint_sources_code.__all__ if n != "SOURCES"))


if __name__ == "__main__":
    unittest.main()
