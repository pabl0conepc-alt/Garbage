"""Grupo G9 (redes sociais e perfis): feeds RSS, oEmbed e perfis públicos,
todos contra transportes simulados em memória (sem rede ao vivo)."""

import hashlib
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_social as social
from garbage_intel.net import FetchResult, NetworkError


def result(url, status, body, headers=None):
    if isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def json_result(url, status, payload, headers=None):
    return result(url, status, json.dumps(payload), {"content-type": "application/json", **(headers or {})})


class Router:
    """Simula o FETCH: cada rota é (substring da URL, status, corpo)."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, **options):
        self.calls.append((url, options))
        for needle, status, body in self.routes:
            if needle in url:
                if isinstance(body, (dict, list)):
                    return json_result(url, status, body)
                return result(url, status, body)
        return result(url, 404, b"")


ATOM = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>fulano</title></feed>"""
RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>fulano</title></channel></rss>"""
YOUTUBE_PAGE = '<html><head><script>var x = {"channelId":"UC1234567890abcdefghijkl","other":1};</script></head></html>'


class SocialRssDiscoveryTests(unittest.TestCase):
    def test_discovers_feeds_and_skips_missing_and_non_feed(self):
        fetch = Router([
            ("github.com/fulano.atom", 200, ATOM),
            ("reddit.com/user/fulano.rss", 404, b""),
            ("dev.to/feed/fulano", 200, RSS),
            ("medium.com/feed/@fulano", 200, b"<html>not a feed</html>"),
        ])
        with patch.object(social, "FETCH", fetch):
            found = social.social_rss_discovery("fulano")
        self.assertEqual(found, [
            {"platform": "github", "feed_url": "https://github.com/fulano.atom"},
            {"platform": "devto", "feed_url": "https://dev.to/feed/fulano"},
        ])

    def test_channel_id_adds_youtube_feed(self):
        channel_id = "UC1234567890abcdefghijkl"
        fetch = Router([("youtube.com/feeds/videos.xml", 200, RSS)])
        with patch.object(social, "FETCH", fetch):
            found = social.social_rss_discovery(channel_id)
        self.assertEqual(found, [
            {"platform": "youtube", "feed_url": f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}"},
        ])

    def test_invalid_handle(self):
        for bad in ("", "  ", "fulano/silva", "fulano silva", None, 42):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.social_rss_discovery(bad)

    def test_transport_error_is_skipped_not_fatal(self):
        def fetch(url, **options):
            raise NetworkError("timed out")

        with patch.object(social, "FETCH", fetch):
            self.assertEqual(social.social_rss_discovery("fulano"), [])


class OembedTests(unittest.TestCase):
    def test_youtube_oembed(self):
        payload = {"type": "video", "title": "Vídeo de teste", "author_name": "Canal Teste",
                   "author_url": "https://www.youtube.com/@canalteste", "provider_name": "YouTube",
                   "html": "<iframe></iframe>", "width": 480, "height": 270}
        fetch = Router([("youtube.com/oembed", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            data = social.oembed_fetch("https://www.youtube.com/watch?v=abc123")
        self.assertEqual(data["title"], "Vídeo de teste")
        self.assertEqual(data["author_name"], "Canal Teste")
        self.assertEqual(data["provider_name"], "YouTube")
        query = parse_qs(urlsplit(fetch.calls[0][0]).query)
        self.assertEqual(query["url"], ["https://www.youtube.com/watch?v=abc123"])
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("www.youtube.com",))

    def test_vimeo_and_flickr_endpoints(self):
        for url, needle in (
            ("https://vimeo.com/123456", "vimeo.com/api/oembed.json"),
            ("https://www.flickr.com/photos/fulano/123", "flickr.com/services/oembed/"),
        ):
            fetch = Router([(needle, 200, {"type": "video", "title": "x"})])
            with patch.object(social, "FETCH", fetch):
                self.assertEqual(social.oembed_fetch(url)["title"], "x")

    def test_unsupported_host_and_bad_url(self):
        for bad in ("https://example.com/video/1", "http://www.youtube.com/watch?v=x",
                    "notaurl", "", None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.oembed_fetch(bad)

    def test_not_found_and_invalid_json(self):
        fetch = Router([("oembed", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            with self.assertRaises(NetworkError):
                social.oembed_fetch("https://www.youtube.com/watch?v=nope")
        fetch = Router([("oembed", 200, b"<html>busy</html>")])
        with patch.object(social, "FETCH", fetch):
            with self.assertRaises(NetworkError):
                social.oembed_fetch("https://www.youtube.com/watch?v=abc")


class YoutubeChannelTests(unittest.TestCase):
    def test_channel_id_input_builds_feed_url(self):
        channel_id = "UC1234567890abcdefghijkl"
        payload = {"title": "Canal Teste", "author_name": "Canal Teste",
                   "author_url": f"https://www.youtube.com/channel/{channel_id}"}
        fetch = Router([("oembed", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            data = social.youtube_channel_public(channel_id)
        self.assertTrue(data["found"])
        self.assertEqual(data["channel_id"], channel_id)
        self.assertEqual(data["title"], "Canal Teste")
        self.assertEqual(data["feed_url"], f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}")

    def test_handle_resolves_channel_id_from_page(self):
        payload = {"title": "Canal Teste", "author_name": "Canal Teste",
                   "author_url": "https://www.youtube.com/@canalteste"}
        fetch = Router([("oembed", 200, payload), ("youtube.com/@canalteste", 200, YOUTUBE_PAGE)])
        with patch.object(social, "FETCH", fetch):
            data = social.youtube_channel_public("@canalteste")
        self.assertEqual(data["channel_id"], "UC1234567890abcdefghijkl")
        self.assertEqual(data["feed_url"], "https://www.youtube.com/feeds/videos.xml?channel_id=UC1234567890abcdefghijkl")

    def test_channel_url_input(self):
        payload = {"title": "T", "author_name": "A", "author_url": "https://www.youtube.com/channel/UC1234567890abcdefghijkl"}
        fetch = Router([("oembed", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            data = social.youtube_channel_public("https://www.youtube.com/channel/UC1234567890abcdefghijkl")
        self.assertEqual(data["channel_id"], "UC1234567890abcdefghijkl")

    def test_missing_channel_returns_found_false(self):
        fetch = Router([("oembed", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            data = social.youtube_channel_public("@inexistente")
        self.assertEqual(data, {"channel": "@inexistente", "channel_id": None, "title": None,
                                "author_name": None, "author_url": None, "feed_url": None, "found": False})

    def test_invalid_channel(self):
        for bad in ("", "@fulano/silva", None):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.youtube_channel_public(bad)


class GithubTests(unittest.TestCase):
    def test_user_repos(self):
        payload = [{
            "name": "garbage", "full_name": "fulano/garbage",
            "html_url": "https://github.com/fulano/garbage", "description": "demo",
            "language": "Python", "stargazers_count": 42, "forks_count": 3,
            "fork": False, "archived": False, "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z", "default_branch": "main",
            "topics": ["osint"], "license": {"name": "MIT"}, "homepage": "",
        }]
        fetch = Router([("api.github.com/users/fulano/repos", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            repos = social.github_user_repos("fulano")
        self.assertEqual(len(repos), 1)
        self.assertEqual(repos[0]["name"], "garbage")
        self.assertEqual(repos[0]["stargazers_count"], 42)
        self.assertEqual(repos[0]["license"], "MIT")
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("api.github.com",))

    def test_user_repos_not_found_is_empty(self):
        fetch = Router([("api.github.com", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            self.assertEqual(social.github_user_repos("inexistente"), [])

    def test_user_repos_rate_limited(self):
        fetch = Router([("api.github.com", 403, b"")])
        with patch.object(social, "FETCH", fetch):
            with self.assertRaises(NetworkError):
                social.github_user_repos("fulano")

    def test_user_events(self):
        payload = [
            {"id": "1", "type": "PushEvent", "actor": {"login": "fulano"},
             "repo": {"name": "fulano/garbage"}, "created_at": "2026-12-01T10:00:00Z",
             "public": True, "payload": {"ref": "refs/heads/main", "commits": [{}, {}]}},
            {"id": "2", "type": "WatchEvent", "actor": {"login": "fulano"},
             "repo": {"name": "outro/repo"}, "created_at": "2026-12-01T09:00:00Z",
             "public": True, "payload": {"action": "started"}},
        ]
        fetch = Router([("api.github.com/users/fulano/events/public", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            events = social.github_user_events("fulano")
        self.assertEqual(events[0]["type"], "PushEvent")
        self.assertEqual(events[0]["summary"], "2 commit(s) em refs/heads/main")
        self.assertEqual(events[1]["summary"], "started")
        self.assertEqual(events[1]["repo"], "outro/repo")

    def test_github_invalid_username(self):
        with self.assertRaises(ValidationError):
            social.github_user_repos("fulano/silva")
        with self.assertRaises(ValidationError):
            social.github_user_events("")


class GitlabTests(unittest.TestCase):
    def test_projects_public_two_step_lookup(self):
        fetch = Router([
            ("gitlab.com/api/v4/users?username=fulano", 200, [{"id": 99, "username": "fulano"}]),
            ("gitlab.com/api/v4/users/99/projects", 200, [{
                "id": 7, "name": "demo", "path_with_namespace": "fulano/demo",
                "web_url": "https://gitlab.com/fulano/demo", "description": "d",
                "star_count": 5, "forks_count": 1, "visibility": "public",
                "created_at": "2026-01-01T00:00:00Z", "last_activity_at": "2026-12-01T00:00:00Z",
                "default_branch": "main",
            }]),
        ])
        with patch.object(social, "FETCH", fetch):
            projects = social.gitlab_projects_public("fulano")
        self.assertEqual(len(projects), 1)
        self.assertEqual(projects[0]["web_url"], "https://gitlab.com/fulano/demo")
        self.assertEqual(projects[0]["star_count"], 5)
        self.assertEqual(len(fetch.calls), 2)

    def test_unknown_user_is_empty(self):
        fetch = Router([("gitlab.com/api/v4/users", 200, [])])
        with patch.object(social, "FETCH", fetch):
            self.assertEqual(social.gitlab_projects_public("inexistente"), [])


class RedditTests(unittest.TestCase):
    def test_posts_public(self):
        payload = {"data": {"children": [
            {"data": {"id": "abc", "title": "Post de teste", "subreddit": "python",
                      "url": "https://example.com/x", "permalink": "/r/python/comments/abc/x/",
                      "score": 10, "num_comments": 2, "created_utc": 1765000000,
                      "over_18": False, "selftext": "corpo"}},
        ]}}
        fetch = Router([("reddit.com/user/fulano/submitted.json", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            posts = social.reddit_posts_public("fulano")
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0]["title"], "Post de teste")
        self.assertEqual(posts[0]["permalink"], "https://www.reddit.com/r/python/comments/abc/x/")
        self.assertEqual(posts[0]["created_utc"], "2025-12-06T05:46:40+00:00")

    def test_posts_not_found_is_empty(self):
        fetch = Router([("reddit.com", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            self.assertEqual(social.reddit_posts_public("inexistente"), [])


class HackerNewsTests(unittest.TestCase):
    def test_user_public(self):
        payload = {"id": "fulano", "karma": 1234, "created": 1500000000,
                   "about": "sobre mim", "delay": 0, "submitted": [1, 2, 3]}
        fetch = Router([("hacker-news.firebaseio.com/v0/user/fulano.json", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            data = social.hackernews_user_public("fulano")
        self.assertTrue(data["found"])
        self.assertEqual(data["karma"], 1234)
        self.assertEqual(data["created"], "2017-07-14T02:40:00+00:00")
        self.assertEqual(data["submitted_count"], 3)
        self.assertEqual(fetch.calls[0][1]["allowed_hosts"], ("hacker-news.firebaseio.com",))

    def test_missing_user_is_null_json(self):
        fetch = Router([("hacker-news.firebaseio.com", 200, b"null")])
        with patch.object(social, "FETCH", fetch):
            self.assertEqual(social.hackernews_user_public("inexistente"),
                             {"username": "inexistente", "found": False})


class StackoverflowTests(unittest.TestCase):
    def test_answers(self):
        payload = {"items": [
            {"answer_id": 10, "question_id": 20, "score": 5, "is_accepted": True,
             "creation_date": 1700000000, "last_activity_date": 1700001000,
             "link": "https://stackoverflow.com/a/10"},
        ], "has_more": False}
        fetch = Router([("api.stackexchange.com/2.3/users/123/answers", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            answers = social.stackoverflow_answers(123)
        self.assertEqual(len(answers), 1)
        self.assertTrue(answers[0]["is_accepted"])
        self.assertEqual(answers[0]["creation_date"], "2023-11-14T22:13:20+00:00")

    def test_invalid_user_id(self):
        for bad in (0, -1, "123", True, None, 1.5):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                social.stackoverflow_answers(bad)

    def test_api_error_becomes_network_error(self):
        payload = {"error_id": 404, "error_name": "no_method", "error_message": "no method found with this name"}
        fetch = Router([("api.stackexchange.com", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            with self.assertRaises(NetworkError) as ctx:
                social.stackoverflow_answers(999999999)
        self.assertIn("no method found", str(ctx.exception))


class DevtoTests(unittest.TestCase):
    def test_user_public(self):
        payload = {"username": "fulano", "name": "Fulano de Tal", "summary": "dev",
                   "location": "Brasil", "website_url": "https://fulano.example",
                   "profile_image": "https://example.com/img.png", "github_username": "fulano",
                   "twitter_username": "fulano", "joined_at": "2020-01-01T00:00:00Z",
                   "type_of": "user"}
        fetch = Router([("dev.to/api/users/by_username", 200, payload)])
        with patch.object(social, "FETCH", fetch):
            data = social.devto_user_public("fulano")
        self.assertTrue(data["found"])
        self.assertEqual(data["name"], "Fulano de Tal")
        self.assertEqual(data["github_username"], "fulano")

    def test_missing_user(self):
        fetch = Router([("dev.to", 404, b"")])
        with patch.object(social, "FETCH", fetch):
            self.assertEqual(social.devto_user_public("inexistente"),
                             {"username": "inexistente", "found": False})


class HandleNormalizeTests(unittest.TestCase):
    def test_strips_at_and_lowercases(self):
        self.assertEqual(social.social_handle_normalize("github", "@Fulano"), "fulano")
        self.assertEqual(social.social_handle_normalize("reddit", "Fulano_Silva"), "fulano_silva")
        self.assertEqual(social.social_handle_normalize("twitter", "Fulano"), "fulano")

    def test_extracts_from_profile_url(self):
        self.assertEqual(social.social_handle_normalize("github", "https://github.com/Fulano/"), "fulano")
        self.assertEqual(social.social_handle_normalize("reddit", "https://www.reddit.com/user/Fulano"), "fulano")
        self.assertEqual(social.social_handle_normalize("devto", "https://dev.to/Fulano"), "fulano")
        self.assertEqual(social.social_handle_normalize("linkedin", "https://www.linkedin.com/in/fulano-silva"), "fulano-silva")
        self.assertEqual(social.social_handle_normalize("youtube", "https://www.youtube.com/@CanalTeste"), "canalteste")

    def test_youtube_channel_id_preserved(self):
        channel_id = "UC1234567890abcdefghijkl"
        self.assertEqual(social.social_handle_normalize("youtube", f"https://www.youtube.com/channel/{channel_id}"), channel_id)

    def test_stackoverflow_requires_numeric_id(self):
        self.assertEqual(social.social_handle_normalize("stackoverflow", "123456"), "123456")
        with self.assertRaises(ValidationError):
            social.social_handle_normalize("stackoverflow", "fulano")

    def test_mastodon_federated_handle(self):
        self.assertEqual(social.social_handle_normalize("mastodon", "@Fulano@exemplo.social"), "fulano@exemplo.social")
        self.assertEqual(social.social_handle_normalize("mastodon", "fulano"), "fulano")

    def test_unknown_platform_and_invalid_handle(self):
        with self.assertRaises(ValidationError):
            social.social_handle_normalize("orkut", "fulano")
        with self.assertRaises(ValidationError):
            social.social_handle_normalize("github", "fulano/silva")
        with self.assertRaises(ValidationError):
            social.social_handle_normalize("github", "")
        with self.assertRaises(ValidationError):
            social.social_handle_normalize("", "fulano")


if __name__ == "__main__":
    unittest.main()
