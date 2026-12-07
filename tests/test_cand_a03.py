"""Testes do lote A03 (OSINT identidade e pessoas, grupo A).

Fixtures sintéticas em memória; nenhuma rede ao vivo. O FETCH do módulo é
substituído por fakes que devolvem FetchResult prontos, roteados por
trecho da URL.
"""

from __future__ import annotations

import base64
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_social_cand_a2 as mod
from garbage_intel.net import FetchResult, NetworkError

_UUID = "069a79f444e94726a5befca90e38aaf5"
_SKIN_B64 = base64.b64encode(
    json.dumps(
        {"textures": {"SKIN": {"url": "https://textures.minecraft.net/skin123", "metadata": {"model": "slim"}}}}
    ).encode("utf-8")
).decode("ascii")
_CAPE_B64 = base64.b64encode(
    json.dumps(
        {"textures": {"SKIN": {"url": "https://textures.minecraft.net/skin123"}, "CAPE": {"url": "https://textures.minecraft.net/cape1"}}}
    ).encode("utf-8")
).decode("ascii")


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


def _json(payload) -> bytes:
    return json.dumps(payload).encode("utf-8")


class FakeFetch:
    """Roteia por trecho da URL; sem rota, devolve 404."""

    def __init__(self, routes):
        self.routes = routes
        self.calls: list[str] = []

    def __call__(self, url, **kwargs):
        self.calls.append(url)
        for needle, status, body in self.routes:
            if needle in url:
                return _result(url, status, body)
        return _result(url, 404, b"{}")


class PypiTests(unittest.TestCase):
    def test_pacotes(self):
        html = b'<a href="/project/requests/">requests</a><a href="/project/flask/">flask</a>'
        out = mod.pypi_author_public("octocat", fetcher=FakeFetch([("pypi.org/user/", 200, html)]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["packages"], ["flask", "requests"])
        self.assertEqual(out["package_count"], 2)

    def test_nao_existe(self):
        out = mod.pypi_author_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])

    def test_username_invalido(self):
        with self.assertRaises(ValidationError):
            mod.pypi_author_public("")


class CratesTests(unittest.TestCase):
    def test_perfil_e_crates(self):
        fake = FakeFetch(
            [
                ("crates.io/api/v1/users/", 200, _json({"user": {"id": 7, "login": "octo", "name": "Octo", "avatar": "https://img/a.png", "url": "https://crates.io/users/octo"}})),
                ("crates.io/api/v1/crates?", 200, _json({"crates": [{"name": "serde", "description": "d", "downloads": 5, "max_version": "1.0.0", "updated_at": "2024-01-01T00:00:00Z"}]})),
            ]
        )
        out = mod.crates_author_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["id"], 7)
        self.assertEqual(out["crates"][0]["name"], "serde")

    def test_nao_existe(self):
        out = mod.crates_author_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class DockerHubTests(unittest.TestCase):
    def test_perfil_e_repos(self):
        fake = FakeFetch(
            [
                ("hub.docker.com/v2/users/", 200, _json({"username": "octo", "id": "9", "full_name": "Octo", "location": "BR", "company": "X", "profile_url": "https://hub.docker.com/u/octo", "date_joined": "2020-01-01T00:00:00Z"})),
                ("hub.docker.com/v2/repositories/", 200, _json({"results": [{"name": "web", "namespace": "octo", "description": "img", "pull_count": 10, "star_count": 2, "last_updated": "2024-01-01T00:00:00Z"}]})),
            ]
        )
        out = mod.dockerhub_user_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["repositories"][0]["name"], "web")
        self.assertEqual(out["repositories"][0]["pull_count"], 10)

    def test_nao_existe(self):
        out = mod.dockerhub_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class HuggingFaceTests(unittest.TestCase):
    def test_perfil_e_modelos(self):
        fake = FakeFetch(
            [
                ("huggingface.co/api/users/", 200, _json({"name": "octo", "fullname": "Octo", "avatarUrl": "https://hf/a.png", "type": "user", "isPro": False, "followers": 3, "following": 1})),
                ("huggingface.co/api/models?", 200, _json([{"id": "octo/bert", "downloads": 100, "likes": 5, "createdAt": "2023-01-01T00:00:00Z"}])),
            ]
        )
        out = mod.huggingface_user_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["models"][0]["id"], "octo/bert")

    def test_nao_existe(self):
        out = mod.huggingface_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class OpenStreetMapTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"user": {"id": 42, "display_name": "octo", "account_created": "2020-01-01T00:00:00Z", "description": "mapper", "contributor_terms": {"agreed": True}, "img": {"href": "https://osm/a.png"}, "changesets": {"count": 12}, "traces": {"count": 1}}}
        out = mod.openstreetmap_user_public("octo", fetcher=FakeFetch([("api.openstreetmap.org", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["changesets_count"], 12)

    def test_nao_existe(self):
        out = mod.openstreetmap_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class WikidataTests(unittest.TestCase):
    def test_busca(self):
        payload = {"search": [{"id": "Q42", "label": "Douglas Adams", "description": "escritor"}]}
        out = mod.wikidata_person_search("Douglas Adams", fetcher=FakeFetch([("wikidata.org", 200, _json(payload))]))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["url"], "https://www.wikidata.org/wiki/Q42")

    def test_nome_vazio_e_limite_invalido(self):
        with self.assertRaises(ValidationError):
            mod.wikidata_person_search("  ")
        with self.assertRaises(ValidationError):
            mod.wikidata_person_search("x", limit=0)


class WikipediaTests(unittest.TestCase):
    def test_usuario_e_contribs(self):
        payload = {"query": {"users": [{"name": "Octo", "userid": 1, "editcount": 50, "registration": "2020-01-01T00:00:00Z", "groups": ["*"], "gender": "unknown"}], "usercontribs": [{"title": "Python", "timestamp": "2024-01-01T00:00:00Z", "comment": "fix", "sizediff": 10}]}}
        out = mod.wikipedia_user_public("Octo", fetcher=FakeFetch([("en.wikipedia.org", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["editcount"], 50)
        self.assertEqual(out["contributions"][0]["title"], "Python")

    def test_usuario_inexistente(self):
        payload = {"query": {"users": [{"name": "Ninguem", "missing": True}], "usercontribs": []}}
        out = mod.wikipedia_user_public("Ninguem", fetcher=FakeFetch([("en.wikipedia.org", 200, _json(payload))]))
        self.assertFalse(out["exists"])


class LichessTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"id": "octo", "username": "octo", "title": "NM", "online": True, "createdAt": 1000, "seenAt": 2000, "perfs": {"blitz": {"rating": 1800, "games": 100, "prov": False}}, "profile": {"bio": "oi", "location": "BR"}, "count": {"win": 10, "loss": 5, "draw": 2}, "url": "https://lichess.org/@/octo"}
        out = mod.lichess_user_public("octo", fetcher=FakeFetch([("lichess.org/api/user/", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["ratings"]["blitz"]["rating"], 1800)

    def test_nao_existe(self):
        out = mod.lichess_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class ChessComTests(unittest.TestCase):
    def test_perfil_e_stats(self):
        fake = FakeFetch(
            [
                ("api.chess.com/pub/player/octo/stats", 200, _json({"chess_blitz": {"last": {"rating": 1500}, "best": {"rating": 1700}, "record": {"win": 3, "loss": 1, "draw": 0}}})),
                ("api.chess.com/pub/player/octo", 200, _json({"username": "octo", "player_id": 1, "title": "NM", "status": "closed:fair_play", "name": "Octo", "country": "https://api.chess.com/pub/country/BR", "location": "BR", "joined": 1000, "last_online": 2000, "followers": 4, "is_streamer": False, "url": "https://www.chess.com/member/octo"})),
            ]
        )
        out = mod.chesscom_user_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["ratings"]["chess_blitz"]["last_rating"], 1500)

    def test_nao_existe(self):
        out = mod.chesscom_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class CodeforcesTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"status": "OK", "result": [{"handle": "tourist", "rating": 3500, "maxRating": 3600, "rank": "legendary grandmaster", "maxRank": "legendary grandmaster", "contribution": 100, "friendOfCount": 5, "registrationTimeSeconds": 1000, "avatar": "https://cf/a.png", "titlePhoto": "https://cf/t.png"}]}
        out = mod.codeforces_user_public("tourist", fetcher=FakeFetch([("codeforces.com", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["rating"], 3500)

    def test_handle_inexistente(self):
        payload = {"status": "FAILED", "comment": "handles: User with handle ningue not found"}
        out = mod.codeforces_user_public("ninguem123", fetcher=FakeFetch([("codeforces.com", 200, _json(payload))]))
        self.assertFalse(out["exists"])


class LeetCodeTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"data": {"matchedUser": {"username": "octo", "profile": {"realName": "Octo", "aboutMe": "oi", "userAvatar": "https://lc/a.png", "ranking": 100, "reputation": 10, "skillTags": ["Python"], "countryName": "Brazil", "company": "X", "school": "Y", "websites": ["https://exemplo.com"]}, "submitStatsGlobal": {"acSubmissionNum": [{"difficulty": "Easy", "count": 10, "submissions": 12}]}}}}
        out = mod.leetcode_user_public("octo", fetcher=FakeFetch([("leetcode.com/graphql", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["solved_by_difficulty"], {"Easy": 10})

    def test_nao_existe(self):
        payload = {"data": {"matchedUser": None}}
        out = mod.leetcode_user_public("ninguem123", fetcher=FakeFetch([("leetcode.com/graphql", 200, _json(payload))]))
        self.assertFalse(out["exists"])


class TryHackMeTests(unittest.TestCase):
    def test_perfil_e_badges(self):
        payload = {"userName": "octo", "userRank": "0x1", "points": 500, "avatar": "https://thm/a.png", "badges": [{"name": "Blue", "description": "d", "image": "https://thm/b.png"}]}
        out = mod.tryhackme_user_public("octo", fetcher=FakeFetch([("tryhackme.com", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["badges"][0]["name"], "Blue")

    def test_nao_existe(self):
        out = mod.tryhackme_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class HackTheBoxTests(unittest.TestCase):
    def test_encontra_usuario(self):
        payload = {"users": [{"id": 5, "name": "octo", "avatar": "https://htb/a.png", "rank": "Pro Hacker"}]}
        out = mod.hackthebox_user_public("Octo", fetcher=FakeFetch([("hackthebox.com", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["id"], 5)

    def test_nao_encontra(self):
        out = mod.hackthebox_user_public("ninguem123", fetcher=FakeFetch([("hackthebox.com", 200, _json({"users": []}))]))
        self.assertFalse(out["exists"])

    def test_exige_autenticacao(self):
        with self.assertRaises(NetworkError):
            mod.hackthebox_user_public("octo", fetcher=FakeFetch([("hackthebox.com", 401, b"{}")]))


class CtfTimeTests(unittest.TestCase):
    def test_perfil_por_id(self):
        payload = {"id": 3, "name": "octo", "country": "Brazil", "team": {"id": 9, "name": "Time X"}}
        out = mod.ctftime_user_public(3, fetcher=FakeFetch([("ctftime.org", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["team_name"], "Time X")

    def test_id_invalido_e_nao_existe(self):
        with self.assertRaises(ValidationError):
            mod.ctftime_user_public("abc")
        out = mod.ctftime_user_public(999999, fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class MediumTests(unittest.TestCase):
    _RSS = (
        b'<?xml version="1.0"?><rss version="2.0"><channel>'
        b"<title>Octo no Medium</title><description>blog</description>"
        b"<item><title>Post 1</title><link>https://medium.com/@octo/post-1</link>"
        b"<pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate><category>tech</category></item>"
        b"</channel></rss>"
    )

    def test_posts(self):
        out = mod.medium_user_public("octo", fetcher=FakeFetch([("medium.com/feed/", 200, self._RSS)]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["posts"][0]["title"], "Post 1")
        self.assertEqual(out["posts"][0]["categories"], ["tech"])

    def test_nao_existe(self):
        out = mod.medium_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])

    def test_limite_invalido(self):
        with self.assertRaises(ValidationError):
            mod.medium_user_public("octo", limit=100)


class SubstackTests(unittest.TestCase):
    _RSS = (
        b'<?xml version="1.0"?><rss version="2.0"><channel>'
        b"<title>Newsletter</title><description>news</description>"
        b"<item><title>Edicao 1</title><link>https://octo.substack.com/p/1</link>"
        b"<pubDate>Tue, 02 Jan 2024 00:00:00 GMT</pubDate></item>"
        b"</channel></rss>"
    )

    def test_posts(self):
        out = mod.substack_user_public("octo", fetcher=FakeFetch([("octo.substack.com", 200, self._RSS)]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["posts"][0]["title"], "Edicao 1")

    def test_subdominio_invalido(self):
        with self.assertRaises(ValidationError):
            mod.substack_user_public("Octo Blog!")


class WordpressTests(unittest.TestCase):
    def test_perfil_e_posts(self):
        fake = FakeFetch(
            [
                ("public-api.wordpress.com/rest/v1.1/users/", 200, _json({"ID": 1, "login": "octo", "display_name": "Octo", "avatar_URL": "https://wp/a.png", "profile_URL": "https://octo.wordpress.com"})),
                ("public-api.wordpress.com/rest/v1.1/sites/", 200, _json({"posts": [{"title": "Oi", "URL": "https://octo.wordpress.com/oi", "date": "2024-01-01T00:00:00+00:00", "excerpt": "<p>resumo</p>"}]})),
            ]
        )
        out = mod.wordpress_user_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["posts"][0]["title"], "Oi")
        self.assertEqual(out["posts"][0]["excerpt"], "resumo")

    def test_nao_existe(self):
        out = mod.wordpress_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class GitLabSnippetsTests(unittest.TestCase):
    def test_snippets(self):
        fake = FakeFetch(
            [
                ("gitlab.com/api/v4/users?username=", 200, _json([{"id": 1, "username": "octo"}])),
                ("gitlab.com/api/v4/users/1/snippets", 200, _json([{"id": 2, "title": "s", "file_name": "a.py", "visibility": "public", "web_url": "https://gitlab.com/snippets/2", "created_at": "2024-01-01T00:00:00Z"}])),
            ]
        )
        out = mod.gitlab_snippets_user_public("octo", fetcher=fake)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["file_name"], "a.py")

    def test_usuario_inexistente(self):
        out = mod.gitlab_snippets_user_public("ninguem123", fetcher=FakeFetch([("gitlab.com/api/v4/users?username=", 200, _json([]))]))
        self.assertEqual(out, [])


class BitbucketTests(unittest.TestCase):
    def test_perfil_e_repos(self):
        fake = FakeFetch(
            [
                ("api.bitbucket.org/2.0/users/", 200, _json({"nickname": "octo", "display_name": "Octo", "uuid": "{abc}", "account_status": "active", "created_on": "2020-01-01T00:00:00Z", "website": "https://exemplo.com", "location": "BR"})),
                ("api.bitbucket.org/2.0/repositories/", 200, _json({"values": [{"name": "repo", "full_name": "octo/repo", "description": "d", "language": "python", "updated_on": "2024-01-01T00:00:00Z", "links": {"html": {"href": "https://bitbucket.org/octo/repo"}}}]})),
            ]
        )
        out = mod.bitbucket_user_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["repositories"][0]["name"], "repo")

    def test_nao_existe(self):
        out = mod.bitbucket_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class GiteaTests(unittest.TestCase):
    def test_perfil_codeberg(self):
        payload = {"id": 1, "login": "octo", "full_name": "Octo", "avatar_url": "https://codeberg.org/a.png", "html_url": "https://codeberg.org/octo", "bio": "oi", "website": "", "location": "BR", "created": "2020-01-01T00:00:00Z", "followers": 2, "following": 1, "public_repos": 3}
        out = mod.gitea_user_public("octo", fetcher=FakeFetch([("codeberg.org/api/v1/users/", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["public_repos"], 3)

    def test_instancia_invalida(self):
        with self.assertRaises(ValidationError):
            mod.gitea_user_public("octo", instance="localhost")
        with self.assertRaises(ValidationError):
            mod.gitea_user_public("octo", instance="https://codeberg.org")


class KaggleTests(unittest.TestCase):
    def test_perfil_html(self):
        html = b'{"displayName":"Octo","tier":"Novice","followersCount":7,"followingCount":2}'
        out = mod.kaggle_user_public("octo", fetcher=FakeFetch([("kaggle.com/octo", 200, html)]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["display_name"], "Octo")
        self.assertEqual(out["followers"], 7)

    def test_nao_existe(self):
        out = mod.kaggle_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class ExercismTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"handle": "octo", "name": "Octo", "bio": "oi", "avatar_url": "https://exercism.org/a.png", "location": "BR", "reputation": 10, "is_lifetime_insider": False}
        out = mod.exercism_user_public("octo", fetcher=FakeFetch([("exercism.org/api/v2/profiles/", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["reputation"], 10)

    def test_nao_existe(self):
        out = mod.exercism_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class PixelfedTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"id": "1", "username": "octo", "display_name": "Octo", "note": "<p>foto</p>", "avatar": "https://pf/a.png", "followers_count": 5, "following_count": 2, "statuses_count": 9, "url": "https://pixelfed.social/octo"}
        out = mod.pixelfed_user_public("octo", fetcher=FakeFetch([("pixelfed.social/api/v1/accounts/lookup", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["note"], "foto")

    def test_instancia_invalida(self):
        with self.assertRaises(ValidationError):
            mod.pixelfed_user_public("octo", instance="127.0.0.1")


class MisskeyTests(unittest.TestCase):
    def test_perfil(self):
        payload = {"id": "abc", "username": "octo", "name": "Octo", "description": "oi", "avatarUrl": "https://mk/a.png", "followersCount": 3, "followingCount": 1, "notesCount": 8, "isBot": False}
        out = mod.misskey_user_public("octo", fetcher=FakeFetch([("misskey.io/api/users/show", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["notes_count"], 8)

    def test_nao_existe(self):
        out = mod.misskey_user_public("ninguem123", fetcher=FakeFetch([("misskey.io/api/users/show", 200, _json({}))]))
        self.assertFalse(out["exists"])


class RobloxTests(unittest.TestCase):
    def test_perfil(self):
        fake = FakeFetch(
            [
                ("users.roblox.com/v1/usernames/users", 200, _json({"data": [{"id": 123, "name": "octo"}]})),
                ("users.roblox.com/v1/users/123", 200, _json({"id": 123, "name": "octo", "displayName": "Octo", "description": "oi", "created": "2020-01-01T00:00:00Z", "isBanned": False, "hasVerifiedBadge": True})),
            ]
        )
        out = mod.roblox_user_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertTrue(out["has_verified_badge"])

    def test_nao_existe(self):
        out = mod.roblox_user_public("ninguem123", fetcher=FakeFetch([("users.roblox.com/v1/usernames/users", 200, _json({"data": []}))]))
        self.assertFalse(out["exists"])

    def test_amigos(self):
        payload = {"data": [{"id": 2, "name": "amigo", "displayName": "Amigo", "hasVerifiedBadge": False, "isBanned": False}]}
        out = mod.roblox_user_friends_public(123, fetcher=FakeFetch([("friends.roblox.com", 200, _json(payload))]))
        self.assertEqual(out[0]["name"], "amigo")

    def test_amigos_id_invalido(self):
        with self.assertRaises(ValidationError):
            mod.roblox_user_friends_public("abc")

    def test_emblemas(self):
        payload = {"data": [{"id": 1, "name": "Veterano", "description": "d", "displayName": "Veterano", "awardedDate": "2021-01-01T00:00:00Z", "imageUrl": "https://rbx/b.png"}]}
        out = mod.roblox_user_badges_public(123, fetcher=FakeFetch([("badges.roblox.com", 200, _json(payload))]))
        self.assertEqual(out[0]["name"], "Veterano")


class MinecraftTests(unittest.TestCase):
    def test_uuid(self):
        out = mod.minecraft_uuid_lookup("Notch", fetcher=FakeFetch([("api.mojang.com/users/profiles/minecraft/", 200, _json({"id": _UUID, "name": "Notch"}))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["uuid"], _UUID)

    def test_uuid_nao_existe_e_nick_invalido(self):
        out = mod.minecraft_uuid_lookup("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])
        with self.assertRaises(ValidationError):
            mod.minecraft_uuid_lookup("ab")

    def test_historico(self):
        payload = [{"name": "Notch"}, {"name": "Notch2", "changedToAt": 1400000000000}]
        out = mod.minecraft_name_history(_UUID, fetcher=FakeFetch([("api.mojang.com/user/profiles/", 200, _json(payload))]))
        self.assertEqual([item["name"] for item in out], ["Notch", "Notch2"])

    def test_historico_uuid_invalido(self):
        with self.assertRaises(ValidationError):
            mod.minecraft_name_history("xyz")

    def test_skin_slim(self):
        payload = {"id": _UUID, "name": "Notch", "properties": [{"name": "textures", "value": _SKIN_B64}]}
        out = mod.minecraft_skin_url(_UUID, fetcher=FakeFetch([("sessionserver.mojang.com", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertTrue(out["slim"])
        self.assertIn("textures.minecraft.net", out["skin_url"])

    def test_capa_presente_e_ausente(self):
        payload_com_capa = {"id": _UUID, "name": "Notch", "properties": [{"name": "textures", "value": _CAPE_B64}]}
        out = mod.minecraft_cape_check(_UUID, fetcher=FakeFetch([("sessionserver.mojang.com", 200, _json(payload_com_capa))]))
        self.assertTrue(out["has_cape"])
        payload_sem_capa = {"id": _UUID, "name": "Notch", "properties": [{"name": "textures", "value": _SKIN_B64}]}
        out2 = mod.minecraft_cape_check(_UUID, fetcher=FakeFetch([("sessionserver.mojang.com", 200, _json(payload_sem_capa))]))
        self.assertTrue(out2["exists"])
        self.assertFalse(out2["has_cape"])


class SteamTests(unittest.TestCase):
    _PROFILE_XML = (
        b'<?xml version="1.0"?><profile><steamID>Octo</steamID><steamID64>76561198000000001</steamID64>'
        b"<onlineState>online</onlineState><stateMessage>Online</stateMessage>"
        b"<privacyState>public</privacyState><visibilityState>3</visibilityState>"
        b"<avatarIcon>https://steam/i.jpg</avatarIcon><avatarMedium>https://steam/m.jpg</avatarMedium>"
        b"<avatarFull>https://steam/f.jpg</avatarFull><vacBanned>0</vacBanned>"
        b"<tradeBanState>None</tradeBanState><isLimitedAccount>0</isLimitedAccount>"
        b"<memberSince>January 1, 2020</memberSince><location>BR</location>"
        b"<realname>Octo</realname><summary>jogador</summary></profile>"
    )
    _GAMES_XML = (
        b'<?xml version="1.0"?><gamesList><games><game><appID>570</appID><name>Dota 2</name>'
        b"<logo>https://steam/l.jpg</logo><storeLink>https://store.steampowered.com/app/570</storeLink>"
        b"<hoursOnRecord>120.5</hoursOnRecord><hoursLast2Weeks>3.2</hoursLast2Weeks></game></games></gamesList>"
    )

    def test_perfil(self):
        out = mod.steam_user_public("octo", fetcher=FakeFetch([("steamcommunity.com/id/octo/?xml=1", 200, self._PROFILE_XML)]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["steam_id64"], "76561198000000001")
        self.assertFalse(out["vac_banned"])

    def test_perfil_por_steamid64(self):
        out = mod.steam_user_public("76561198000000001", fetcher=FakeFetch([("steamcommunity.com/profiles/76561198000000001/?xml=1", 200, self._PROFILE_XML)]))
        self.assertTrue(out["exists"])

    def test_nao_existe_e_identificador_invalido(self):
        out = mod.steam_user_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])
        with self.assertRaises(ValidationError):
            mod.steam_user_public("a/b")

    def test_jogos(self):
        out = mod.steam_user_games_public("octo", fetcher=FakeFetch([("steamcommunity.com/id/octo/games/?xml=1", 200, self._GAMES_XML)]))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["name"], "Dota 2")
        self.assertAlmostEqual(out[0]["hours_on_record"], 120.5)

    def test_jogos_biblioteca_privada(self):
        out = mod.steam_user_games_public("octo", fetcher=FakeFetch([]))
        self.assertEqual(out, [])


class DiscordTests(unittest.TestCase):
    def test_convite(self):
        payload = {"code": "abc123", "type": 0, "expires_at": None, "guild": {"id": "1", "name": "Servidor", "description": "d", "verification_level": 1, "nsfw": False}, "channel": {"id": "2", "name": "geral", "type": 0}, "approximate_member_count": 100, "approximate_presence_count": 10}
        out = mod.discord_invite_lookup("abc123", fetcher=FakeFetch([("discord.com/api/v10/invites/", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["guild_name"], "Servidor")
        self.assertEqual(out["approximate_member_count"], 100)

    def test_convite_invalido_e_inexistente(self):
        with self.assertRaises(ValidationError):
            mod.discord_invite_lookup("a")
        out = mod.discord_invite_lookup("expirado1", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class TelegramTests(unittest.TestCase):
    def test_canal(self):
        html = (
            b'<meta property="og:title" content="Canal Octo">'
            b'<meta property="og:description" content="descricao do canal">'
            b'<div class="tgme_page_extra">12.345 subscribers</div>'
        )
        out = mod.telegram_channel_public("octochan", fetcher=FakeFetch([("t.me/octochan", 200, html)]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["title"], "Canal Octo")
        self.assertEqual(out["subscribers"], 12345)

    def test_canal_invalido_e_inexistente(self):
        with self.assertRaises(ValidationError):
            mod.telegram_channel_public("abc")
        out = mod.telegram_channel_public("inexistente1", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class GitHubCommitEmailsTests(unittest.TestCase):
    def test_emails_de_push(self):
        payload = [
            {"type": "PushEvent", "payload": {"commits": [{"author": {"email": "octo@users.noreply.github.com"}}, {"author": {"email": "octo@exemplo.com"}}]}},
            {"type": "WatchEvent", "payload": {}},
            {"type": "PushEvent", "payload": {"commits": [{"author": {"email": "octo@exemplo.com"}}]}},
        ]
        out = mod.github_commit_emails_public("octo", fetcher=FakeFetch([("api.github.com/users/octo/events/public", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["emails"], ["octo@users.noreply.github.com", "octo@exemplo.com"])
        self.assertEqual(out["events_scanned"], 3)

    def test_usuario_inexistente(self):
        out = mod.github_commit_emails_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])
        self.assertEqual(out["emails"], [])


class GitLabEventsTests(unittest.TestCase):
    def test_eventos(self):
        fake = FakeFetch(
            [
                ("gitlab.com/api/v4/users?username=", 200, _json([{"id": 1, "username": "octo"}])),
                ("gitlab.com/api/v4/users/1/events", 200, _json([{"id": 7, "action_name": "pushed to", "target_type": "Project", "target_title": "repo", "created_at": "2024-01-01T00:00:00Z", "author_username": "octo"}])),
            ]
        )
        out = mod.gitlab_user_events_public("octo", fetcher=fake)
        self.assertEqual(out[0]["action_name"], "pushed to")

    def test_usuario_inexistente(self):
        out = mod.gitlab_user_events_public("ninguem123", fetcher=FakeFetch([("gitlab.com/api/v4/users?username=", 200, _json([]))]))
        self.assertEqual(out, [])


class RedditCommentsTests(unittest.TestCase):
    def test_comentarios(self):
        payload = {"data": {"children": [{"data": {"subreddit": "python", "body": "oi", "score": 5, "created_utc": 1700000000, "link_title": "Post", "permalink": "/r/python/comments/x/"}}]}}
        out = mod.reddit_comments_public("octo", fetcher=FakeFetch([("reddit.com/user/octo/comments.json", 200, _json(payload))]))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["subreddit"], "python")

    def test_usuario_inexistente(self):
        out = mod.reddit_comments_public("ninguem123", fetcher=FakeFetch([]))
        self.assertEqual(out, [])


class HackerNewsTests(unittest.TestCase):
    def test_usuario_e_submissoes(self):
        fake = FakeFetch(
            [
                ("hacker-news.firebaseio.com/v0/user/octo.json", 200, _json({"id": "octo", "karma": 100, "created": 1000, "about": "oi", "submitted": [1, 2]})),
                ("hacker-news.firebaseio.com/v0/item/1.json", 200, _json({"id": 1, "type": "story", "title": "Show HN", "url": "https://exemplo.com", "score": 10, "time": 1700000000, "descendants": 3})),
                ("hacker-news.firebaseio.com/v0/item/2.json", 200, _json({"id": 2, "type": "comment", "title": None, "url": None, "score": 0, "time": 1700000001, "descendants": 0})),
            ]
        )
        out = mod.hackernews_submissions_public("octo", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["karma"], 100)
        self.assertEqual(out["submissions"][0]["title"], "Show HN")

    def test_nao_existe(self):
        out = mod.hackernews_submissions_public("ninguem123", fetcher=FakeFetch([]))
        self.assertFalse(out["exists"])


class StackOverflowQuestionsTests(unittest.TestCase):
    def test_perguntas(self):
        payload = {"items": [{"question_id": 1, "title": "Como fazer X?", "score": 3, "answer_count": 1, "view_count": 50, "creation_date": 1700000000, "link": "https://stackoverflow.com/q/1", "tags": ["python"]}]}
        out = mod.stackoverflow_questions_user(123, fetcher=FakeFetch([("api.stackexchange.com/2.3/users/123/questions", 200, _json(payload))]))
        self.assertEqual(out[0]["title"], "Como fazer X?")

    def test_id_invalido(self):
        with self.assertRaises(ValidationError):
            mod.stackoverflow_questions_user("abc")


class DevToTests(unittest.TestCase):
    def test_artigos(self):
        payload = [{"id": 1, "title": "Artigo", "description": "d", "url": "https://dev.to/octo/artigo", "published_at": "2024-01-01T00:00:00Z", "tag_list": ["python"], "public_reactions_count": 4, "comments_count": 1, "reading_time_minutes": 3}]
        out = mod.devto_articles_user("octo", fetcher=FakeFetch([("dev.to/api/articles", 200, _json(payload))]))
        self.assertEqual(out[0]["title"], "Artigo")

    def test_sem_artigos(self):
        out = mod.devto_articles_user("ninguem123", fetcher=FakeFetch([("dev.to/api/articles", 200, _json([]))]))
        self.assertEqual(out, [])


class KeybaseProofsTests(unittest.TestCase):
    def test_provas(self):
        payload = {"them": [{"id": "abc", "basics": {"username": "octo"}, "proofs_summary": {"all": [{"proof_type": "github", "nametag": "octo", "state": 1, "service_url": "https://github.com/octo"}, {"proof_type": "twitter", "nametag": "octo", "state": 5, "service_url": "https://twitter.com/octo"}]}}]}
        out = mod.keybase_proofs_verify("octo", fetcher=FakeFetch([("keybase.io/_/api/1.0/user/lookup.json", 200, _json(payload))]))
        self.assertTrue(out["exists"])
        self.assertEqual(out["verified_count"], 1)
        self.assertEqual(out["proofs"][1]["state_label"], "revogada")

    def test_nao_existe(self):
        out = mod.keybase_proofs_verify("ninguem123", fetcher=FakeFetch([("keybase.io", 200, _json({"them": []}))]))
        self.assertFalse(out["exists"])


class MastodonTests(unittest.TestCase):
    def test_posts(self):
        fake = FakeFetch(
            [
                ("mastodon.social/api/v1/accounts/lookup", 200, _json({"id": "109", "username": "octo"})),
                ("mastodon.social/api/v1/accounts/109/statuses", 200, _json([{"id": "1", "content": "<p>ola mundo</p>", "created_at": "2024-01-01T00:00:00Z", "url": "https://mastodon.social/@octo/1", "visibility": "public", "reblogs_count": 1, "favourites_count": 2, "replies_count": 0, "media_attachments": []}])),
            ]
        )
        out = mod.mastodon_posts_public("octo", fetcher=fake)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["content"], "ola mundo")

    def test_conta_inexistente(self):
        out = mod.mastodon_posts_public("ninguem123", fetcher=FakeFetch([]))
        self.assertEqual(out, [])


class BlueskyTests(unittest.TestCase):
    def test_posts(self):
        fake = FakeFetch(
            [
                ("bsky.social/xrpc/com.atproto.identity.resolveHandle", 200, _json({"did": "did:plc:abc123"})),
                ("bsky.social/xrpc/app.bsky.feed.getAuthorFeed", 200, _json({"feed": [{"post": {"uri": "at://did:plc:abc123/app.bsky.feed.post/1", "cid": "bafy1", "record": {"text": "ola", "createdAt": "2024-01-01T00:00:00Z"}, "replyCount": 0, "repostCount": 1, "likeCount": 2}}]})),
            ]
        )
        out = mod.bluesky_posts_public("octo.bsky.social", fetcher=fake)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["text"], "ola")

    def test_handle_invalido_e_inexistente(self):
        with self.assertRaises(ValidationError):
            mod.bluesky_posts_public("sem-ponto")
        out = mod.bluesky_posts_public("ninguem.bsky.social", fetcher=FakeFetch([]))
        self.assertEqual(out, [])


class ErrosDeRedeTests(unittest.TestCase):
    def test_json_invalido(self):
        with self.assertRaises(NetworkError):
            mod.lichess_user_public("octo", fetcher=FakeFetch([("lichess.org", 200, b"nao-json")]))

    def test_rate_limit_429(self):
        with self.assertRaises(NetworkError):
            mod.lichess_user_public("octo", fetcher=FakeFetch([("lichess.org", 429, b"{}")]))

    def test_xml_com_dtd_recusado(self):
        dtd = b'<?xml version="1.0"?><!DOCTYPE profile [<!ENTITY x "y">]><profile><steamID>X</steamID></profile>'
        with self.assertRaises(NetworkError):
            mod.steam_user_public("octo", fetcher=FakeFetch([("steamcommunity.com", 200, dtd)]))

    def test_todas_as_funcoes_do_lote_existem(self):
        esperadas = [
            "pypi_author_public", "crates_author_public", "dockerhub_user_public",
            "huggingface_user_public", "openstreetmap_user_public", "wikidata_person_search",
            "wikipedia_user_public", "lichess_user_public", "chesscom_user_public",
            "codeforces_user_public", "leetcode_user_public", "tryhackme_user_public",
            "hackthebox_user_public", "ctftime_user_public", "medium_user_public",
            "substack_user_public", "wordpress_user_public", "gitlab_snippets_user_public",
            "bitbucket_user_public", "gitea_user_public", "kaggle_user_public",
            "exercism_user_public", "pixelfed_user_public", "misskey_user_public",
            "roblox_user_public", "roblox_user_friends_public", "roblox_user_badges_public",
            "minecraft_uuid_lookup", "minecraft_name_history", "minecraft_skin_url",
            "minecraft_cape_check", "steam_user_public", "steam_user_games_public",
            "discord_invite_lookup", "telegram_channel_public", "github_commit_emails_public",
            "gitlab_user_events_public", "reddit_comments_public", "hackernews_submissions_public",
            "stackoverflow_questions_user", "devto_articles_user", "keybase_proofs_verify",
            "mastodon_posts_public", "bluesky_posts_public",
        ]
        self.assertEqual(len(esperadas), 44)
        for nome in esperadas:
            self.assertTrue(callable(getattr(mod, nome, None)), nome)
            self.assertIn(nome, mod.__all__)


if __name__ == "__main__":
    unittest.main()
