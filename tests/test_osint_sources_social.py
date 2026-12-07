"""Vazamentos e redes sociais/comunidades (áreas 8 e 9): HudsonRock, Arctic
Shift, PullPush, TGStat, Telemetr, VK e OK.ru — todos contra transportes
simulados em memória (sem rede ao vivo)."""

import hashlib
import json
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_social as social
from garbage_intel.net import FetchResult, NetworkError


def result(url, status, body, headers=None):
    if isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def json_result(url, status, payload, headers=None):
    return result(url, status, json.dumps(payload), {"content-type": "application/json", **(headers or {})})


class Router:
    """Simula o FETCH: cada rota é (substring da URL, status, corpo, headers)."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, **options):
        self.calls.append((url, options))
        for route in self.routes:
            needle, status, body = route[0], route[1], route[2]
            headers = route[3] if len(route) > 3 else None
            if needle in url:
                if isinstance(body, (dict, list)):
                    return json_result(url, status, body, headers)
                return result(url, status, body, headers)
        return result(url, 404, b"")


HUDSONROCK_OK = {
    "stealers": [
        {"date_compromised": "2024-03-01", "stealer_family": "RedLine",
         "computer_name": "PC-SECRETO", "operating_system": "Windows 11",
         "ip": "203.0.113.7", "username": "vitima", "password": "segredo123"},
        {"date_compromised": "2025-01-15", "stealer_family": "Lumma",
         "computer_name": "PC-SECRETO2", "operating_system": "Windows 10"},
    ],
    "total_corporate_services": 12,
    "total_user_services": 34,
}

ARCTIC_POSTS = {
    "data": [
        {"id": "abc123", "title": "Teste de post", "author": "fulano",
         "subreddit": "python", "url": "https://example.com/x",
         "permalink": "/r/python/comments/abc123/teste/", "score": 42,
         "num_comments": 7, "created_utc": 1700000000,
         "selftext": "corpo do post", "over_18": False},
    ],
    "metadata": {"total_results": 1},
}

ARCTIC_COMMENTS = {
    "data": [
        {"id": "def456", "body": "Comentário de teste", "author": "fulano",
         "subreddit": "python", "score": 5, "created_utc": 1700000100,
         "link_id": "t3_abc123", "parent_id": "t3_abc123",
         "permalink": "/r/python/comments/abc123/teste/def456/"},
    ],
}

ARCTIC_USER = {
    "data": [
        {"author": "fulano", "created_utc": 1600000000,
         "comment_karma": 120, "link_karma": 300, "is_mod": False},
    ],
}

ARCTIC_SUBREDDIT = {
    "data": [
        {"subreddit": "python", "display_name": "python", "title": "Python",
         "public_description": "A comunidade Python", "subscribers": 1500000,
         "created_utc": 1200000000, "over18": False},
    ],
}

TGSTAT_HTML = """<html><head>
<meta property="og:title" content="Canal de Teste">
<meta property="og:description" content="Descrição do canal">
</head><body><span>12 345 subscribers</span></body></html>"""

TELEMETR_HTML = """<html><head>
<meta property="og:title" content="Canal Telemetr">
<meta name="description" content="Stats do canal">
</head><body><span>"members_count": 9876</span></body></html>"""

VK_HTML = """<html><head>
<meta property="og:title" content="Fulano da Silva">
<meta property="og:description" content="Perfil público no VK">
</head><body><span>5 432 members</span></body></html>"""

OK_HTML = """<html><head>
<meta property="og:title" content="Grupo de Teste">
<meta property="og:description" content="Grupo público no OK.ru">
</head><body></body></html>"""


class HudsonRockTests(unittest.TestCase):
    def test_search_email_exposed_without_leaked_content(self):
        fetch = Router([("search-by-email", 200, HUDSONROCK_OK)])
        with patch.object(social, "FETCH", fetch):
            out = social.hudsonrock_search_email("vitima@example.com")
        self.assertEqual(out["source"], "hudsonrock")
        self.assertTrue(out["ok"])
        self.assertTrue(out["exposed"])
        self.assertEqual(out["total_stealers"], 2)
        self.assertEqual(out["stealer_families"], ["RedLine", "Lumma"])
        self.assertEqual(out["first_compromised"], "2024-03-01")
        self.assertEqual(out["last_compromised"], "2025-01-15")
        self.assertEqual(out["total_corporate_services"], 12)
        self.assertEqual(out["total_user_services"], 34)
        # Nenhum conteúdo vazado pode aparecer no retorno.
        dumped = json.dumps(out)
        for secret in ("segredo123", "PC-SECRETO", "203.0.113.7"):
            self.assertNotIn(secret, dumped)

    def test_search_email_not_found(self):
        fetch = Router([("search-by-email", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            out = social.hudsonrock_search_email("ninguem@example.com")
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_search_domain_success(self):
        fetch = Router([("search-by-domain", 200, HUDSONROCK_OK)])
        with patch.object(social, "FETCH", fetch):
            out = social.hudsonrock_search_domain("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["domain"], "example.com")
        self.assertTrue(out["exposed"])

    def test_rate_limit_with_retry_after(self):
        fetch = Router([("search-by-email", 429, b"", {"retry-after": "120"})])
        with patch.object(social, "FETCH", fetch):
            out = social.hudsonrock_search_email("vitima@example.com")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], "120")

    def test_invalid_json_is_error_dict(self):
        fetch = Router([("search-by-email", 200, b"{json invalido")])
        with patch.object(social, "FETCH", fetch):
            out = social.hudsonrock_search_email("vitima@example.com")
        self.assertFalse(out["ok"])
        self.assertIn("JSON", out["error"])

    def test_transport_error_is_error_dict(self):
        def fetch(url, **options):
            raise NetworkError("timed out")

        with patch.object(social, "FETCH", fetch):
            out = social.hudsonrock_search_email("vitima@example.com")
        self.assertFalse(out["ok"])
        self.assertIn("timed out", out["error"])

    def test_invalid_email(self):
        for bad in ("", "  ", "sem-arroba", "a@b", "a b@c.com", None, 42):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.hudsonrock_search_email(bad)

    def test_invalid_domain(self):
        for bad in ("", "  ", "sem ponto", "-ruim.com", "a..b", None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.hudsonrock_search_domain(bad)


class ArcticShiftTests(unittest.TestCase):
    def test_search_posts_success(self):
        fetch = Router([("api/search", 200, ARCTIC_POSTS)])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_search_posts(subreddit="python", limit=10)
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)
        post = out["posts"][0]
        self.assertEqual(post["title"], "Teste de post")
        self.assertEqual(post["author"], "fulano")
        self.assertEqual(post["score"], 42)
        self.assertEqual(post["num_comments"], 7)
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("arctic-shift.photon-reddit.com",))

    def test_search_posts_by_author_and_query(self):
        fetch = Router([("api/search", 200, ARCTIC_POSTS)])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_search_posts(query="teste", author="fulano")
        self.assertTrue(out["ok"])
        self.assertIn("title=teste", fetch.calls[0][0])
        self.assertIn("author=fulano", fetch.calls[0][0])

    def test_search_posts_requires_a_filter(self):
        with self.assertRaises(ValidationError):
            social.arctic_shift_search_posts()

    def test_search_comments_success(self):
        fetch = Router([("api/comments/search", 200, ARCTIC_COMMENTS)])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_search_comments(author="fulano")
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["comments"][0]["body"], "Comentário de teste")

    def test_user_info_found(self):
        fetch = Router([("api/users/search", 200, ARCTIC_USER)])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_user_info("fulano")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["comment_karma"], 120)
        self.assertEqual(out["link_karma"], 300)

    def test_user_info_not_found(self):
        fetch = Router([("api/users/search", 200, {"data": []})])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_user_info("ninguem")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_subreddit_info_found(self):
        fetch = Router([("api/subreddits/search", 200, ARCTIC_SUBREDDIT)])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_subreddit_info("python")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["subscribers"], 1500000)
        self.assertEqual(out["title"], "Python")

    def test_http_403_is_error_dict(self):
        fetch = Router([("api/search", 403, b"")])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_search_posts(subreddit="python")
        self.assertFalse(out["ok"])
        self.assertIn("403", out["error"])

    def test_rate_limit(self):
        fetch = Router([("api/search", 429, b"", {"retry-after": "30"})])
        with patch.object(social, "FETCH", fetch):
            out = social.arctic_shift_search_posts(subreddit="python")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], "30")

    def test_invalid_inputs(self):
        with self.assertRaises(ValidationError):
            social.arctic_shift_search_posts(subreddit="r/inválido!")
        with self.assertRaises(ValidationError):
            social.arctic_shift_search_comments(author="fulano/silva")
        with self.assertRaises(ValidationError):
            social.arctic_shift_user_info("")
        with self.assertRaises(ValidationError):
            social.arctic_shift_search_posts(subreddit="python", limit=0)
        with self.assertRaises(ValidationError):
            social.arctic_shift_search_posts(subreddit="python", limit=101)


class PullPushTests(unittest.TestCase):
    def test_search_posts_has_stale_data_warning(self):
        fetch = Router([("search/reddit/submissions", 200, ARCTIC_POSTS)])
        with patch.object(social, "FETCH", fetch):
            out = social.pullpush_search_posts(subreddit="python")
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)
        self.assertIn("mai/2025", out["warning"])
        self.assertIn("Arctic Shift", out["warning"])
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("search.pullpush.io",))

    def test_search_comments_has_warning(self):
        fetch = Router([("search/reddit/comments", 200, ARCTIC_COMMENTS)])
        with patch.object(social, "FETCH", fetch):
            out = social.pullpush_search_comments(author="fulano")
        self.assertTrue(out["ok"])
        self.assertIn("mai/2025", out["warning"])

    def test_error_keeps_warning(self):
        fetch = Router([("search/reddit/submissions", 500, b"")])
        with patch.object(social, "FETCH", fetch):
            out = social.pullpush_search_posts(subreddit="python")
        self.assertFalse(out["ok"])
        self.assertIn("500", out["error"])
        self.assertIn("mai/2025", out["warning"])

    def test_requires_a_filter(self):
        with self.assertRaises(ValidationError):
            social.pullpush_search_comments()


class TgstatTests(unittest.TestCase):
    def test_channel_stats_success(self):
        fetch = Router([("tgstat.com/channel", 200, TGSTAT_HTML)])
        with patch.object(social, "FETCH", fetch):
            out = social.tgstat_channel_stats("canal_teste")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Canal de Teste")
        self.assertEqual(out["description"], "Descrição do canal")
        self.assertEqual(out["subscribers"], 12345)
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("tgstat.com",))

    def test_channel_not_found(self):
        fetch = Router([("tgstat.com/channel", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            out = social.tgstat_channel_stats("canal_teste")
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_page_without_metadata_is_not_found(self):
        fetch = Router([("tgstat.com/channel", 200, "<html><body>vazio</body></html>")])
        with patch.object(social, "FETCH", fetch):
            out = social.tgstat_channel_stats("canal_teste")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_invalid_channel(self):
        for bad in ("", "abc", "canal com espaço", "canal!", None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.tgstat_channel_stats(bad)


class TelemetrTests(unittest.TestCase):
    def test_channel_stats_success_with_warning(self):
        fetch = Router([("telemetr.io/en/channels", 200, TELEMETR_HTML)])
        with patch.object(social, "FETCH", fetch):
            out = social.telemetr_channel_stats("canal_teste")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Canal Telemetr")
        self.assertEqual(out["subscribers"], 9876)
        self.assertIn("instável", out["warning"])
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("telemetr.io",))

    def test_rate_limit(self):
        fetch = Router([("telemetr.io/en/channels", 429, b"", {"retry-after": "60"})])
        with patch.object(social, "FETCH", fetch):
            out = social.telemetr_channel_stats("canal_teste")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], "60")
        self.assertIn("instável", out["warning"])

    def test_invalid_channel(self):
        with self.assertRaises(ValidationError):
            social.telemetr_channel_stats("x")


class VkTests(unittest.TestCase):
    def test_profile_success(self):
        fetch = Router([("vk.com/fulano", 200, VK_HTML)])
        with patch.object(social, "FETCH", fetch):
            out = social.vk_profile_public("fulano")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Fulano da Silva")
        self.assertEqual(out["members"], 5432)
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("vk.com",))

    def test_group_success(self):
        fetch = Router([("vk.com/grupo", 200, VK_HTML)])
        with patch.object(social, "FETCH", fetch):
            out = social.vk_group_public("grupo")
        self.assertTrue(out["ok"])
        self.assertEqual(out["group"], "grupo")

    def test_not_found_page(self):
        fetch = Router([("vk.com/fulano", 200, "<html><body>nada</body></html>")])
        with patch.object(social, "FETCH", fetch):
            out = social.vk_profile_public("fulano")
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_http_error(self):
        fetch = Router([("vk.com/fulano", 403, b"")])
        with patch.object(social, "FETCH", fetch):
            out = social.vk_profile_public("fulano")
        self.assertFalse(out["ok"])
        self.assertIn("403", out["error"])

    def test_invalid_name(self):
        for bad in ("", "nome com espaço", "nome!", None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.vk_profile_public(bad)


class OkTests(unittest.TestCase):
    def test_profile_success(self):
        fetch = Router([("ok.ru/fulano", 200, OK_HTML)])
        with patch.object(social, "FETCH", fetch):
            out = social.ok_profile_public("fulano")
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Grupo de Teste")
        self.assertEqual(out["members"], None)
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("ok.ru",))

    def test_group_success(self):
        fetch = Router([("ok.ru/grupo", 200, OK_HTML)])
        with patch.object(social, "FETCH", fetch):
            out = social.ok_group_public("grupo")
        self.assertTrue(out["ok"])
        self.assertEqual(out["group"], "grupo")
        self.assertTrue(out["found"])

    def test_rate_limit(self):
        fetch = Router([("ok.ru/fulano", 429, b"")])
        with patch.object(social, "FETCH", fetch):
            out = social.ok_profile_public("fulano")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertNotIn("retry_after", out)

    def test_invalid_name(self):
        with self.assertRaises(ValidationError):
            social.ok_group_public("")


class SourcesTests(unittest.TestCase):
    def test_sources_registry_matches_all(self):
        listed = []
        for entry in social.SOURCES.values():
            listed.extend(entry["functions"])
        self.assertEqual(sorted(listed), sorted(social.__all__))
        for name, entry in social.SOURCES.items():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIsInstance(entry["needs_key"], bool)
            self.assertFalse(entry["needs_key"], name)
            self.assertIn("free_tier", entry)
            self.assertTrue(entry["functions"])
        self.assertEqual(
            set(social.SOURCES),
            {"hudsonrock", "arctic_shift", "pullpush", "tgstat", "telemetr", "vk", "ok"},
        )


if __name__ == "__main__":
    unittest.main()
