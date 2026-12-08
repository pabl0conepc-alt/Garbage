"""Testes do telefone -> redes sociais (grupo G3) da expansão OSINT.

Fixtures sintéticas em memória, sem rede ao vivo: as funções offline
nunca chamam ``FETCH`` (provado com mock que explode) e a única função
com rede (Bluesky) usa um ``FETCH`` mockado com JSON fixo.
"""

import hashlib
import json
import unittest
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone2_social as phone2
from garbage_intel.net import FetchResult, NetworkError

# Número sintético usado nas fixtures (não é um número real conhecido).
BR_MOBILE = "+55 11 98765-4321"
BR_FORMATTED = "(11) 98765-4321"
# Número formatado entre aspas, codificado com quote_plus.
Q_NUMBER = "%22%2811%29+98765-4321%22"

USERNAME = "usuario_teste"


def _result(url, status, body, headers=None):
    if isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def _json_result(url, status, payload, headers=None):
    return _result(url, status, json.dumps(payload),
                   {"content-type": "application/json", **(headers or {})})


class SocialSearchLinksTests(unittest.TestCase):
    def test_32_links_16_redes_2_buscadores(self):
        links = phone2.phone2_social_search_links(BR_MOBILE)
        self.assertEqual(len(links), 32)
        for rede in ("facebook", "instagram", "x", "linkedin", "tiktok", "kwai",
                     "snapchat", "pinterest", "reddit", "youtube", "github",
                     "threads", "bluesky", "mastodon", "vk", "tumblr"):
            for engine in ("google", "bing"):
                self.assertIn(f"{engine}_{rede}", links)

    def test_google_facebook_exato(self):
        links = phone2.phone2_social_search_links(BR_MOBILE)
        self.assertEqual(
            links["google_facebook"],
            "https://www.google.com/search?q=site%3Afacebook.com+" + Q_NUMBER)

    def test_bing_linkedin_exato(self):
        links = phone2.phone2_social_search_links(BR_MOBILE)
        self.assertEqual(
            links["bing_linkedin"],
            "https://www.bing.com/search?q=site%3Alinkedin.com%2Fin+" + Q_NUMBER)

    def test_google_x_e_bing_bluesky(self):
        links = phone2.phone2_social_search_links(BR_MOBILE)
        self.assertEqual(
            links["google_x"],
            "https://www.google.com/search?q=site%3Ax.com+" + Q_NUMBER)
        self.assertEqual(
            links["bing_bluesky"],
            "https://www.bing.com/search?q=site%3Absky.app+" + Q_NUMBER)

    def test_aceita_formato_nacional(self):
        links = phone2.phone2_social_search_links("11987654321")
        self.assertEqual(len(links), 32)
        self.assertIn(Q_NUMBER, links["google_instagram"])

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_social_search_links("não é um telefone")
        with self.assertRaises(ValidationError):
            phone2.phone2_social_search_links("0800 123 4567")


class SocialNativeLinksTests(unittest.TestCase):
    def test_seis_links_nativos(self):
        links = phone2.phone2_social_native_links(BR_MOBILE)
        self.assertEqual(set(links), {
            "youtube_search", "tiktok_search", "reddit_search",
            "bluesky_search", "github_users", "github_repos"})

    def test_urls_exatas(self):
        links = phone2.phone2_social_native_links(BR_MOBILE)
        self.assertEqual(
            links["youtube_search"],
            "https://www.youtube.com/results?search_query=" + Q_NUMBER)
        self.assertEqual(
            links["tiktok_search"],
            "https://www.tiktok.com/search?q=" + Q_NUMBER)
        self.assertEqual(
            links["reddit_search"],
            "https://www.reddit.com/search/?q=" + Q_NUMBER)
        self.assertEqual(
            links["bluesky_search"],
            "https://bsky.app/search?q=" + Q_NUMBER)
        self.assertEqual(
            links["github_users"],
            "https://github.com/search?q=" + Q_NUMBER + "&type=users")
        self.assertEqual(
            links["github_repos"],
            "https://github.com/search?q=" + Q_NUMBER + "&type=repositories")

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_social_native_links("abc")


class AdLibraryLinkTests(unittest.TestCase):
    def test_url_exata_com_country_br(self):
        info = phone2.phone2_ad_library_link(BR_MOBILE)
        self.assertEqual(
            info["url"],
            "https://www.facebook.com/ads/library/?active_status=all"
            "&ad_type=all&country=BR&q=" + Q_NUMBER)
        self.assertIn("country=BR", info["url"])

    def test_revela_e_limita(self):
        info = phone2.phone2_ad_library_link(BR_MOBILE)
        self.assertIn("anúncio", info["reveals"])
        self.assertIn("página anunciante", info["reveals"])
        self.assertIn("só anunciantes", info["limit"])

    def test_numero_invalido_levanta_erro(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_ad_library_link("123")


class BlueskySearchTests(unittest.TestCase):
    def setUp(self):
        self.old = phone2.FETCH
        self.calls = []

    def tearDown(self):
        phone2.FETCH = self.old

    def _install(self, fetch):
        phone2.FETCH = fetch

    def test_parse_de_posts(self):
        payload = {"posts": [
            {"author": {"handle": "usuario_teste.bsky.social",
                        "displayName": "Usuário Teste"},
             "record": {"text": "meu número é (11) 98765-4321",
                        "createdAt": "2026-01-01T00:00:00.000Z"}},
            {"author": {"handle": "outro.bsky.social"},
             "record": {"text": "liguem para (11) 98765-4321",
                        "createdAt": "2026-01-02T00:00:00.000Z"}},
        ]}

        def fake_fetch(url, **options):
            self.calls.append((url, options))
            return _json_result(url, 200, payload)

        self._install(fake_fetch)
        result = phone2.phone2_bluesky_search(BR_MOBILE)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["posts"]), 2)
        self.assertEqual(result["posts"][0], {
            "author_handle": "usuario_teste.bsky.social",
            "author_name": "Usuário Teste",
            "text": "meu número é (11) 98765-4321",
            "created_at": "2026-01-01T00:00:00.000Z"})
        self.assertEqual(result["posts"][1]["author_name"], "")
        self.assertEqual(len(self.calls), 1)
        url = self.calls[0][0]
        self.assertIn("public.api.bsky.app/xrpc/app.bsky.feed.searchPosts", url)
        self.assertIn("limit=25", url)
        self.assertIn(Q_NUMBER, url)

    def test_sem_posts_devolve_lista_vazia(self):
        self._install(lambda url, **o: _json_result(url, 200, {"posts": []}))
        result = phone2.phone2_bluesky_search(BR_MOBILE)
        self.assertTrue(result["ok"])
        self.assertEqual(result["posts"], [])

    def test_http_500_nao_levanta(self):
        self._install(lambda url, **o: _result(url, 500, b"erro interno"))
        result = phone2.phone2_bluesky_search(BR_MOBILE)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_json_invalido_nao_levanta(self):
        self._install(lambda url, **o: _result(url, 200, "isso não é json".encode()))
        result = phone2.phone2_bluesky_search(BR_MOBILE)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_erro_de_rede_nao_levanta(self):
        def boom(url, **options):
            raise NetworkError("sem rede")

        self._install(boom)
        result = phone2.phone2_bluesky_search(BR_MOBILE)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_numero_invalido_levanta_erro(self):
        self._install(Mock(side_effect=AssertionError("não deveria haver rede")))
        with self.assertRaises(ValidationError):
            phone2.phone2_bluesky_search("não é um telefone")


class ProfilePivotsTests(unittest.TestCase):
    def test_dez_urls_diretas(self):
        links = phone2.phone2_profile_pivots(USERNAME)
        self.assertEqual(len(links), 10)
        self.assertEqual(links, {
            "instagram": "https://www.instagram.com/usuario_teste",
            "tiktok": "https://www.tiktok.com/@usuario_teste",
            "snapchat": "https://www.snapchat.com/add/usuario_teste",
            "threads": "https://www.threads.com/@usuario_teste",
            "bluesky": "https://bsky.app/profile/usuario_teste",
            "pinterest": "https://www.pinterest.com/usuario_teste/",
            "youtube": "https://www.youtube.com/@usuario_teste",
            "github": "https://github.com/usuario_teste",
            "reddit": "https://www.reddit.com/user/usuario_teste",
            "x": "https://x.com/usuario_teste",
        })

    def test_handle_com_ponto_e_hifen(self):
        links = phone2.phone2_profile_pivots("usuario.teste-1")
        self.assertEqual(links["github"], "https://github.com/usuario.teste-1")
        self.assertEqual(links["bluesky"], "https://bsky.app/profile/usuario.teste-1")

    def test_username_vazio_rejeitado(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_profile_pivots("")

    def test_username_com_espaco_rejeitado(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_profile_pivots("usuario teste")

    def test_username_com_caractere_invalido_rejeitado(self):
        for bad in ("usuario/teste", "usuário_teste", "usuario@teste",
                    "usuario#teste", ".usuario", "usuario.", "-usuario"):
            with self.assertRaises(ValidationError, msg=bad):
                phone2.phone2_profile_pivots(bad)

    def test_username_nao_texto_rejeitado(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_profile_pivots(None)
        with self.assertRaises(ValidationError):
            phone2.phone2_profile_pivots(123)


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone2.FETCH, net.fetch)

    def test_funcoes_offline_nao_usam_rede(self):
        """Trocar FETCH por um mock que explode: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = phone2.FETCH
        phone2.FETCH = exploding
        try:
            phone2.phone2_social_search_links(BR_MOBILE)
            phone2.phone2_social_native_links(BR_MOBILE)
            phone2.phone2_ad_library_link(BR_MOBILE)
            phone2.phone2_profile_pivots(USERNAME)
        finally:
            phone2.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        with open(phone2.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
