"""Testes do grupo G1 (Identidade e username).

Fixtures sintéticas em memória; nenhuma rede ao vivo. O FETCH do módulo é
substituído por fakes que devolvem FetchResult prontos.
"""

from __future__ import annotations

import hashlib
import json
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_username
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


class ProfileUrlTests(unittest.TestCase):
    def test_github(self):
        self.assertEqual(osint_username.profile_url("github", "octocat"), "https://github.com/octocat")

    def test_plataforma_case_insensitive_e_arroba(self):
        self.assertEqual(osint_username.profile_url("GitHub", "@octocat"), "https://github.com/octocat")

    def test_telegram_usa_dominio_curto(self):
        esperado = "https://" + "t" + ".me" + "/durov"
        self.assertEqual(osint_username.profile_url("telegram", "durov"), esperado)

    def test_reddit_e_stackoverflow(self):
        self.assertEqual(osint_username.profile_url("reddit", "spez"), "https://www.reddit.com/user/spez/")
        self.assertIn("stackoverflow.com", osint_username.profile_url("stackoverflow", "jon"))

    def test_tabela_tem_pelo_menos_40_plataformas(self):
        self.assertGreaterEqual(len(osint_username.PROFILE_URLS), 40)

    def test_plataforma_desconhecida(self):
        with self.assertRaises(ValidationError):
            osint_username.profile_url("orkut2", "alguem")

    def test_username_invalido(self):
        for ruim in ("", "  ", "com espaço", "a/b", "x" * 65, "usuário!"):
            with self.subTest(ruim=ruim), self.assertRaises(ValidationError):
                osint_username.profile_url("github", ruim)


class CheckProfileExistsTests(unittest.TestCase):
    def test_existe_200(self):
        fake = lambda url, **kw: _result(url, 200, b"<html>perfil de octocat</html>")
        out = osint_username.check_profile_exists("octocat", ["github"], fetcher=fake)
        self.assertEqual(out["github"], {"exists": True, "status": 200, "url": "https://github.com/octocat"})

    def test_nao_existe_404(self):
        fake = lambda url, **kw: _result(url, 404, b"Not Found")
        out = osint_username.check_profile_exists("ninguem123", ["github"], fetcher=fake)
        self.assertFalse(out["github"]["exists"])
        self.assertEqual(out["github"]["status"], 404)

    def test_marcador_nao_encontrado_em_200(self):
        fake = lambda url, **kw: _result(url, 200, b"<html>Sorry, this user doesn't exist</html>")
        out = osint_username.check_profile_exists("fantasma", ["github"], fetcher=fake)
        self.assertFalse(out["github"]["exists"])

    def test_falha_de_rede(self):
        def fake(url, **kw):
            raise NetworkError("timeout")
        out = osint_username.check_profile_exists("octocat", ["github"], fetcher=fake)
        self.assertIsNone(out["github"]["exists"])
        self.assertIsNone(out["github"]["status"])
        self.assertIn("error", out["github"])

    def test_plataformas_vazias_e_username_invalido(self):
        with self.assertRaises(ValidationError):
            osint_username.check_profile_exists("octocat", [])
        with self.assertRaises(ValidationError):
            osint_username.check_profile_exists("", ["github"])

    def test_fetch_do_modulo_eh_mockavel(self):
        fake = lambda url, **kw: _result(url, 200, b"ok")
        with patch.object(osint_username, "FETCH", fake):
            out = osint_username.check_profile_exists("octocat", ["github"])
        self.assertTrue(out["github"]["exists"])


class UsernameEntropyTests(unittest.TestCase):
    def test_entropia_zero_para_caractere_unico(self):
        out = osint_username.username_entropy("aaaa")
        self.assertEqual(out["entropy_bits"], 0.0)
        self.assertEqual(out["charset_size"], 1)
        self.assertEqual(out["score"], "baixo")

    def test_entropia_de_quatro_distintos(self):
        out = osint_username.username_entropy("abcd")
        self.assertAlmostEqual(out["entropy_bits"], 2.0)
        self.assertAlmostEqual(out["total_bits"], 8.0)

    def test_username_aleatorio_tem_score_alto(self):
        out = osint_username.username_entropy("xK9mQ2zR7vB4nT")
        self.assertEqual(out["score"], "alto")

    def test_username_invalido(self):
        with self.assertRaises(ValidationError):
            osint_username.username_entropy("")


class HomoglyphTests(unittest.TestCase):
    def test_troca_um_caractere_por_vez(self):
        variantes = osint_username.homoglyph_variants("ab")
        self.assertIn("аb", variantes)  # 'a' cirílico
        self.assertIn("aЬ", variantes)  # 'b' cirílico
        self.assertTrue(all(len(v) == 2 for v in variantes))

    def test_sem_confusivel_nao_gera_nada(self):
        self.assertEqual(osint_username.homoglyph_variants("456"), [])

    def test_limite_de_variantes(self):
        variantes = osint_username.homoglyph_variants("aeiouaeiouaeiou")
        self.assertLessEqual(len(variantes), 50)


class PatternClassifyTests(unittest.TestCase):
    def test_nome_sobrenome(self):
        for user, padrao in (
            ("joao.silva", "nome.sobrenome"),
            ("joao_silva", "nome_sobrenome"),
            ("joao-silva", "nome-sobrenome"),
            ("joao1990", "nome+ano"),
            ("joao123", "nome+numero"),
            ("joao", "simples"),
        ):
            with self.subTest(user=user):
                out = osint_username.username_pattern_classify(user)
                self.assertEqual(out["pattern"], padrao)

    def test_leet_e_camelcase(self):
        self.assertEqual(osint_username.username_pattern_classify("h4ck3r")["pattern"], "leet")
        self.assertEqual(osint_username.username_pattern_classify("JoaoSilva")["pattern"], "camelcase")

    def test_parts(self):
        out = osint_username.username_pattern_classify("joao.silva")
        self.assertEqual(out["parts"], ["joao", "silva"])


class AvatarUrlsTests(unittest.TestCase):
    def test_sem_email(self):
        urls = osint_username.avatar_urls("octocat")
        self.assertIn("libravatar", urls)
        self.assertIn("dicebear", urls)
        self.assertIn("octocat", urls["dicebear"])
        self.assertNotIn("gravatar", urls)

    def test_com_email_usa_md5_do_email(self):
        digest = hashlib.md5(b"octo@example.com").hexdigest()
        urls = osint_username.avatar_urls("octocat", "Octo@Example.com")
        self.assertIn(digest, urls["gravatar"])
        self.assertIn(digest, urls["libravatar"])

    def test_email_invalido(self):
        with self.assertRaises(ValidationError):
            osint_username.avatar_urls("octocat", "nao-e-email")


class GithubTests(unittest.TestCase):
    def test_perfil_encontrado(self):
        payload = {
            "login": "octocat",
            "name": "The Octocat",
            "bio": "mascote",
            "public_repos": 8,
            "followers": 100,
            "following": 9,
            "created_at": "2011-01-25T18:44:36Z",
            "html_url": "https://github.com/octocat",
        }
        fake = lambda url, **kw: _json_result(url, 200, payload)
        out = osint_username.github_user_public("octocat", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["name"], "The Octocat")
        self.assertEqual(out["public_repos"], 8)

    def test_perfil_inexistente(self):
        fake = lambda url, **kw: _json_result(url, 404, {"message": "Not Found"})
        out = osint_username.github_user_public("ninguem123", fetcher=fake)
        self.assertFalse(out["exists"])
        self.assertEqual(out["status"], 404)

    def test_erro_http_levanta_network_error(self):
        fake = lambda url, **kw: _json_result(url, 500, {})
        with self.assertRaises(NetworkError):
            osint_username.github_user_public("octocat", fetcher=fake)

    def test_json_invalido(self):
        fake = lambda url, **kw: _result(url, 200, b"nao-json")
        with self.assertRaises(NetworkError):
            osint_username.github_user_public("octocat", fetcher=fake)


class GitlabTests(unittest.TestCase):
    def test_perfil_encontrado(self):
        payload = [{"id": 42, "username": "octocat", "name": "Octo", "state": "active", "web_url": "https://gitlab.com/octocat"}]
        fake = lambda url, **kw: _json_result(url, 200, payload)
        out = osint_username.gitlab_user_public("octocat", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["id"], 42)
        self.assertEqual(out["username"], "octocat")

    def test_lista_vazia(self):
        fake = lambda url, **kw: _json_result(url, 200, [])
        out = osint_username.gitlab_user_public("ninguem123", fetcher=fake)
        self.assertFalse(out["exists"])


class RedditTests(unittest.TestCase):
    def test_perfil_encontrado(self):
        payload = {
            "data": {
                "name": "spez",
                "created_utc": 1160000000,
                "link_karma": 10,
                "comment_karma": 20,
                "is_gold": False,
                "verified": True,
                "subreddit": {"title": "u/spez", "public_description": "oi"},
            }
        }
        fake = lambda url, **kw: _json_result(url, 200, payload)
        out = osint_username.reddit_user_public("spez", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["link_karma"], 10)
        self.assertTrue(out["verified"])
        self.assertEqual(out["subreddit_title"], "u/spez")

    def test_perfil_inexistente(self):
        fake = lambda url, **kw: _json_result(url, 404, {"message": "Not Found"})
        out = osint_username.reddit_user_public("ninguem123", fetcher=fake)
        self.assertFalse(out["exists"])


class StackoverflowTests(unittest.TestCase):
    def test_busca_retorna_lista(self):
        payload = {
            "items": [
                {"user_id": 1, "display_name": "Jon Skeet", "reputation": 1400000, "link": "https://stackoverflow.com/users/1/jon-skeet"},
                {"user_id": 2, "display_name": "Jon Doe", "reputation": 5, "link": "https://stackoverflow.com/users/2/jon-doe"},
            ]
        }
        fake = lambda url, **kw: _json_result(url, 200, payload)
        out = osint_username.stackoverflow_user_search("jon", fetcher=fake)
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["display_name"], "Jon Skeet")
        self.assertEqual(out[0]["reputation"], 1400000)

    def test_busca_vazia(self):
        fake = lambda url, **kw: _json_result(url, 200, {"items": []})
        self.assertEqual(osint_username.stackoverflow_user_search("ninguem123", fetcher=fake), [])


class KeybaseTests(unittest.TestCase):
    def test_perfil_com_provas(self):
        payload = {
            "them": [
                {
                    "id": "abc123",
                    "basics": {"username": "octocat"},
                    "profile": {"bio": "mascote", "full_name": "Octo Cat", "location": "Internet"},
                    "proofs_summary": {
                        "all": [
                            {"proof_type": "github", "nametag": "octocat", "state": 1},
                            {"proof_type": "twitter", "nametag": "octocat", "state": 1},
                        ]
                    },
                }
            ]
        }
        fake = lambda url, **kw: _json_result(url, 200, payload)
        out = osint_username.keybase_user_public("octocat", fetcher=fake)
        self.assertTrue(out["exists"])
        self.assertEqual(out["full_name"], "Octo Cat")
        self.assertEqual(len(out["proofs"]), 2)
        self.assertEqual(out["proofs"][0]["service"], "github")

    def test_usuario_inexistente(self):
        fake = lambda url, **kw: _json_result(url, 200, {"them": []})
        out = osint_username.keybase_user_public("ninguem123", fetcher=fake)
        self.assertFalse(out["exists"])


if __name__ == "__main__":
    unittest.main()
