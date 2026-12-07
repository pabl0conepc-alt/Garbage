"""Lote A02 (grupo A): perfil social e identidade — fixtures em memória,
sem rede ao vivo (FETCH do módulo mockado)."""

import hashlib
import json
import struct
import unittest
import zlib
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_social_cand_a1 as mod
from garbage_intel.net import FetchResult, NetworkError

BIO = "Dev Python 🐍 e Linux 🐧 | 📍 São Gonçalo, RJ | ele/dele | https://exemplo.dev | oi@exemplo.dev | @fulano"


def result(url, status, body, headers=None, redirects=None, final_url=None):
    if isinstance(body, str):
        body = body.encode()
    return FetchResult(
        url, final_url or url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, redirects or [],
    )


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


def make_png(pixels, width, height):
    """Monta um PNG em tons de cinza a partir de pixels (0-255)."""
    raw = b"".join(b"\x00" + bytes(pixels[y * width:(y + 1) * width]) for y in range(height))

    def chunk(tag, data):
        out = struct.pack(">I", len(data)) + tag + data
        return out + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


HALF = [0] * 32 + [255] * 32  # 8x8: metade escura, metade clara
HALF_INV = [255] * 32 + [0] * 32


class BioParseTests(unittest.TestCase):
    def test_extracao_completa(self):
        data = mod.profile_bio_parse(BIO)
        self.assertEqual(data["links"], ["https://exemplo.dev"])
        self.assertEqual(data["emails"], ["oi@exemplo.dev"])
        self.assertEqual(data["mentions"], ["fulano"])
        self.assertEqual(data["location"], "São Gonçalo, RJ")
        self.assertGreater(data["word_count"], 5)

    def test_bio_vazia_e_invalida(self):
        data = mod.profile_bio_parse("")
        self.assertEqual(data["links"], [])
        self.assertIsNone(data["location"])
        for bad in (None, 42, ["x"]):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                mod.profile_bio_parse(bad)


class EmojiDecodeTests(unittest.TestCase):
    def test_converte_emojis_conhecidos(self):
        data = mod.profile_bio_emoji_decode("Dev 🐍 e 🐧")
        self.assertEqual(data["decoded"], "Dev [cobra] e [pinguim]")
        self.assertEqual(data["emoji_count"], 2)
        self.assertEqual(data["emojis"][0]["name"], "cobra")

    def test_sem_emoji_e_invalido(self):
        data = mod.profile_bio_emoji_decode("só texto")
        self.assertEqual(data["decoded"], "só texto")
        self.assertEqual(data["emojis"], [])
        with self.assertRaises(ValidationError):
            mod.profile_bio_emoji_decode(None)


class LocationExtractTests(unittest.TestCase):
    def test_pin_e_mora_em(self):
        self.assertEqual(mod.profile_bio_location_extract("📍 Rio de Janeiro")["location"], "Rio de Janeiro")
        self.assertEqual(mod.profile_bio_location_extract("mora em Niterói")["location"], "Niterói")
        self.assertEqual(mod.profile_bio_location_extract("📍 São Gonçalo, RJ")["confidence"], "alta")

    def test_sem_localizacao(self):
        data = mod.profile_bio_location_extract("só código e café")
        self.assertIsNone(data["location"])
        self.assertEqual(data["confidence"], "nenhuma")


class PronounsTests(unittest.TestCase):
    def test_detecta_pares(self):
        data = mod.profile_bio_pronouns_detect("Oi! ele/dele, dev python")
        self.assertEqual(data["pronouns"], ["ele/dele"])
        self.assertTrue(data["found"])

    def test_they_them_e_sem_pronome(self):
        data = mod.profile_bio_pronouns_detect("they/them | she/her")
        self.assertEqual(data["pronouns"], ["they/them", "she/her"])
        self.assertEqual(mod.profile_bio_pronouns_detect("sem nada aqui")["pronouns"], [])


class CreationEstimateTests(unittest.TestCase):
    def test_snowflake_twitter(self):
        epoch = 1288834974657
        millis = 1609459200000  # 2021-01-01 UTC
        snowflake = (millis - epoch) << 22
        data = mod.profile_creation_estimate(snowflake_id=snowflake, platform="twitter")
        self.assertEqual(data["earliest"], "2021-01-01T00:00:00Z")
        self.assertTrue(data["estimates"][0]["exact"])

    def test_first_post_e_limite_superior(self):
        data = mod.profile_creation_estimate(first_post="2020-05-10T00:00:00Z")
        self.assertEqual(data["latest"], "2020-05-10T00:00:00Z")
        self.assertIn("limite superior", data["notes"][0])

    def test_sem_evidencia_e_plataforma_invalida(self):
        with self.assertRaises(ValidationError):
            mod.profile_creation_estimate()
        with self.assertRaises(ValidationError):
            mod.profile_creation_estimate(snowflake_id=123, platform="mastodon")
        with self.assertRaises(ValidationError):
            mod.profile_creation_estimate(snowflake_id="abc", platform="twitter")


class FollowerRatioTests(unittest.TestCase):
    def test_razao_e_classificacao(self):
        data = mod.profile_follower_ratio(1000, 100)
        self.assertEqual(data["ratio"], 10.0)
        self.assertEqual(data["classification"], "muito influente")
        self.assertIsNone(mod.profile_follower_ratio(10, 0)["ratio"])

    def test_negativo_e_tipo_invalido(self):
        for bad in ((-1, 10), (10, -1), (1.5, 10)):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                mod.profile_follower_ratio(*bad)


class EngagementTests(unittest.TestCase):
    def test_media_e_taxa(self):
        posts = [
            {"likes": 100, "comments": 10, "shares": 5},
            {"likes": 50, "comments": 5, "shares": 0},
        ]
        data = mod.profile_engagement_estimate(posts, followers=1000)
        self.assertEqual(data["totals"]["likes"], 150)
        self.assertEqual(data["avg_likes"], 75.0)
        self.assertAlmostEqual(data["engagement_rate_percent"], 8.5)

    def test_sem_posts_e_followers_invalido(self):
        data = mod.profile_engagement_estimate([])
        self.assertEqual(data["posts"], 0)
        self.assertIsNone(data["engagement_rate_percent"])
        with self.assertRaises(ValidationError):
            mod.profile_engagement_estimate([{"likes": -1}])
        with self.assertRaises(ValidationError):
            mod.profile_engagement_estimate([], followers=-5)


class PostFrequencyTests(unittest.TestCase):
    def test_frequencia_diaria(self):
        posts = [{"created_at": "2026-01-01T00:00:00Z"}, {"created_at": "2026-01-11T00:00:00Z"}]
        data = mod.profile_post_frequency(posts)
        self.assertEqual(data["posts_per_day"], 0.2)
        self.assertEqual(data["posts_per_week"], 1.4)
        self.assertEqual(data["avg_gap_days"], 10.0)

    def test_um_post_sem_base(self):
        data = mod.profile_post_frequency([{"created_at": "2026-01-01T00:00:00Z"}])
        self.assertIsNone(data["posts_per_day"])
        self.assertIsNotNone(data["note"])


class LastActiveTests(unittest.TestCase):
    def test_ultima_atividade(self):
        posts = [{"created_at": "2026-12-01T00:00:00Z"}, {"created_at": "2026-12-05T00:00:00Z"}]
        data = mod.profile_last_active_estimate(posts, as_of="2026-12-06T00:00:00Z")
        self.assertEqual(data["last_active"], "2026-12-05T00:00:00Z")
        self.assertEqual(data["days_since"], 1)
        self.assertEqual(data["status"], "ativo recentemente")

    def test_sem_posts_datados(self):
        data = mod.profile_last_active_estimate([{"text": "sem data"}])
        self.assertIsNone(data["last_active"])
        self.assertEqual(data["status"], "sem posts datados")


class VerifiedBadgeTests(unittest.TestCase):
    def test_dict_e_html(self):
        self.assertTrue(mod.profile_verified_badge_detect({"verified": True})["verified"])
        self.assertFalse(mod.profile_verified_badge_detect({"verified": False})["verified"])
        data = mod.profile_verified_badge_detect('<span class="verified-badge">✓</span>')
        self.assertTrue(data["verified"])
        self.assertIn("verified-badge", data["evidence"])

    def test_sem_marcador_e_invalido(self):
        self.assertFalse(mod.profile_verified_badge_detect("<html>perfil comum</html>")["verified"])
        with self.assertRaises(ValidationError):
            mod.profile_verified_badge_detect(None)


class DefaultAvatarTests(unittest.TestCase):
    def test_detecta_padrao(self):
        data = mod.profile_default_avatar_detect("https://exemplo.dev/avatar/default_profile.png")
        self.assertTrue(data["default"])
        self.assertFalse(mod.profile_default_avatar_detect("https://exemplo.dev/avatar/abc123.png")["default"])

    def test_nenhum_argumento(self):
        with self.assertRaises(ValidationError):
            mod.profile_default_avatar_detect()


class AvatarCompareTests(unittest.TestCase):
    def test_identicos_e_diferentes(self):
        same = mod.profile_avatar_compare(make_png(HALF, 8, 8), make_png(HALF, 8, 8))
        self.assertEqual(same["ahash_distance"], 0)
        self.assertEqual(same["dhash_distance"], 0)
        self.assertEqual(same["verdict"], "identicos")
        self.assertEqual(same["similarity_percent"], 100.0)
        diff = mod.profile_avatar_compare(make_png(HALF, 8, 8), make_png(HALF_INV, 8, 8))
        self.assertEqual(diff["verdict"], "diferentes")
        self.assertLess(diff["similarity_percent"], 50.0)

    def test_lista_de_pixels_e_formato_invalido(self):
        data = mod.profile_avatar_compare(HALF, HALF)
        self.assertEqual(data["verdict"], "identicos")
        with self.assertRaises(ValidationError):
            mod.profile_avatar_compare("não é png".encode(), make_png(HALF, 8, 8))
        with self.assertRaises(ValidationError):
            mod.profile_avatar_compare([0, 1, 2], HALF)


class ImpersonationTests(unittest.TestCase):
    def test_risco_alto_para_clone_evidente(self):
        ref = {"display_name": "Pablo Muniz", "username": "pablo", "created_at": "2020-01-01T00:00:00Z", "followers": 5000}
        cand = {"display_name": "Pablo Muniz", "username": "pablo_", "created_at": "2026-01-01T00:00:00Z", "followers": 10}
        data = mod.profile_impersonation_risk(ref, cand)
        self.assertGreaterEqual(data["score"], 70)
        self.assertEqual(data["level"], "alto")
        self.assertTrue(data["signals"])

    def test_risco_baixo_para_perfil_distinto(self):
        ref = {"display_name": "Pablo Muniz", "username": "pablo"}
        cand = {"display_name": "Maria Silva", "username": "maria"}
        data = mod.profile_impersonation_risk(ref, cand)
        self.assertEqual(data["level"], "baixo")
        self.assertEqual(data["score"], 0)

    def test_argumento_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_impersonation_risk("x", {})


class CloneCandidatesTests(unittest.TestCase):
    def test_ordena_e_filtra_por_limiar(self):
        ref = {"display_name": "Pablo Muniz", "username": "pablo"}
        cands = [
            {"display_name": "Pablo Muniz", "username": "pablo_"},
            {"display_name": "João Silva", "username": "joao"},
        ]
        found = mod.profile_clone_candidates(ref, cands)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["username"], "pablo_")
        self.assertEqual(mod.profile_clone_candidates(ref, cands, min_score=0.99), [])

    def test_limiar_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_clone_candidates({}, [], min_score=1.5)


class ConsistencyTests(unittest.TestCase):
    def test_consistente_e_inconsistente(self):
        profiles = [
            {"display_name": "Pablo", "bio": "dev python", "location": "RJ", "website": "https://a.dev"},
            {"display_name": "Pablo", "bio": "dev python", "location": "RJ", "website": "https://a.dev"},
        ]
        self.assertEqual(mod.profile_consistency_score(profiles)["score"], 100.0)
        profiles[1]["display_name"] = "Outro Nome"
        self.assertLess(mod.profile_consistency_score(profiles)["score"], 100.0)

    def test_menos_de_dois_perfis(self):
        with self.assertRaises(ValidationError):
            mod.profile_consistency_score([{"display_name": "x"}])


class NameHistoryTests(unittest.TestCase):
    def test_ordena_e_remove_repeticao(self):
        events = [
            {"display_name": "Pablo Novo", "date": "2026-01-01", "source": "post"},
            {"display_name": "Pablo", "date": "2020-01-01", "source": "post"},
            {"display_name": "Pablo", "date": "2021-01-01", "source": "post"},
        ]
        history = mod.profile_name_history(events)
        self.assertEqual([h["display_name"] for h in history], ["Pablo", "Pablo Novo"])
        self.assertFalse(history[0]["changed"])
        self.assertTrue(history[1]["changed"])

    def test_evento_sem_nome(self):
        with self.assertRaises(ValidationError):
            mod.profile_name_history([{"date": "2020-01-01"}])


class DisplayNameVariantsTests(unittest.TestCase):
    def test_variantes(self):
        variants = mod.profile_display_name_variants("Pablo Muniz")
        for expected in ("Pablo Muniz", "pablo muniz", "pablomuniz", "pablo.muniz", "pablo_muniz", "P. Muniz"):
            self.assertIn(expected, variants)
        self.assertEqual(len(variants), len(set(variants)))
        self.assertLessEqual(len(variants), 50)

    def test_nome_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_display_name_variants("  ")


class LinkResolveTests(unittest.TestCase):
    def test_resolve_redirects(self):
        fetch = Router([("exemplo.dev/curto", 200, b"ok")])

        def fetch_redirect(url, **options):
            self.calls = getattr(self, "calls", 0) + 1
            return result(url, 200, b"ok", redirects=["https://destino.dev/pagina"], final_url="https://destino.dev/pagina")

        with patch.object(mod, "FETCH", fetch_redirect):
            data = mod.profile_link_in_bio_resolve("https://exemplo.dev/curto")
        self.assertEqual(data["final_url"], "https://destino.dev/pagina")
        self.assertEqual(data["redirect_count"], 1)
        self.assertTrue(data["reachable"])

    def test_url_invalida(self):
        with self.assertRaises(ValidationError):
            mod.profile_link_in_bio_resolve("notaurl")


class WebsiteReachabilityTests(unittest.TestCase):
    def test_responde_e_falha_de_rede(self):
        fetch = Router([("exemplo.dev", 200, b"")])
        with patch.object(mod, "FETCH", fetch):
            data = mod.profile_website_reachability("https://exemplo.dev")
        self.assertTrue(data["reachable"])
        self.assertEqual(data["status"], 200)

        def failing(url, **options):
            raise NetworkError("timeout")

        with patch.object(mod, "FETCH", failing):
            data = mod.profile_website_reachability("https://exemplo.dev")
        self.assertFalse(data["reachable"])
        self.assertIsNotNone(data["error"])

    def test_status_404_nao_alcancavel(self):
        fetch = Router([("exemplo.dev", 404, b"")])
        with patch.object(mod, "FETCH", fetch):
            self.assertFalse(mod.profile_website_reachability("https://exemplo.dev")["reachable"])


class SocialLinksTests(unittest.TestCase):
    def test_classifica_plataformas(self):
        html = (
            '<a href="https://github.com/pablo">gh</a>'
            '<a href="https://x.com/pablo">x</a>'
            '<a href="https://exemplo.dev/blog">blog</a>'
        )
        data = mod.profile_social_links_extract(html)
        self.assertEqual(data["by_platform"]["github"], ["https://github.com/pablo"])
        self.assertEqual(data["by_platform"]["x"], ["https://x.com/pablo"])
        self.assertEqual(data["total"], 3)
        self.assertNotIn("exemplo.dev", str(data["by_platform"]))

    def test_html_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_social_links_extract(None)


class LanguageDetectTests(unittest.TestCase):
    def test_portugues_e_ingles(self):
        pt = mod.profile_language_detect("eu sou um desenvolvedor de software e gosto de programar em python")
        self.assertEqual(pt["language"], "pt")
        self.assertGreater(pt["confidence"], 0.5)
        en = mod.profile_language_detect("the quick brown fox is in the house and you are with me")
        self.assertEqual(en["language"], "en")

    def test_sem_stopword(self):
        data = mod.profile_language_detect("zxqv jkwb")
        self.assertIsNone(data["language"])


class LocationHistoryTests(unittest.TestCase):
    def test_linha_do_tempo(self):
        snaps = [
            {"location": "Niterói", "date": "2024-01-01"},
            {"location": "São Gonçalo", "date": "2020-01-01"},
            {"location": "São Gonçalo", "date": "2021-01-01"},
        ]
        history = mod.profile_location_history(snaps)
        self.assertEqual([h["location"] for h in history], ["São Gonçalo", "Niterói"])

    def test_snapshot_sem_local(self):
        with self.assertRaises(ValidationError):
            mod.profile_location_history([{"date": "2020-01-01"}])


class InterestsTests(unittest.TestCase):
    def test_categorias(self):
        data = mod.profile_interests_extract("dev python e linux, gamer de minecraft", [{"text": "ouvindo rock no spotify"}])
        self.assertIn("tecnologia", data["interests"])
        self.assertIn("games", data["interests"])
        self.assertIn("música", data["interests"])

    def test_sem_interesse(self):
        self.assertEqual(mod.profile_interests_extract("nada demais aqui")["interests"], [])


class HashtagProfileTests(unittest.TestCase):
    def test_contagem(self):
        posts = [{"text": "#python #linux #python"}, {"text": "#linux e #dev"}]
        data = mod.profile_hashtag_profile(posts)
        self.assertEqual(data["hashtags"][0], {"tag": "linux", "count": 2, "share": 0.4})
        self.assertEqual(data["total"], 5)
        self.assertEqual(data["unique"], 3)

    def test_sem_hashtag(self):
        self.assertEqual(mod.profile_hashtag_profile([{"text": "nada"}])["total"], 0)


class MentionGraphTests(unittest.TestCase):
    def test_grafo(self):
        posts = [{"text": "oi @maria e @joao"}, {"text": "de novo @maria"}]
        data = mod.profile_mention_graph(posts, author="pablo")
        self.assertEqual(data["total_mentions"], 3)
        self.assertEqual(data["top_mentioned"][0], {"username": "maria", "count": 2})
        self.assertIn("joao", data["nodes"])

    def test_autor_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_mention_graph([], author="nome inválido!")


class FollowersOverlapTests(unittest.TestCase):
    def test_jaccard(self):
        data = mod.profile_followers_overlap(["a", "b", "c"], ["b", "c", "d"])
        self.assertEqual(data["overlap"], ["b", "c"])
        self.assertEqual(data["jaccard"], 0.5)
        self.assertEqual(data["union"], 4)

    def test_sem_overlap_e_invalido(self):
        self.assertEqual(mod.profile_followers_overlap(["a"], ["b"])["jaccard"], 0.0)
        with self.assertRaises(ValidationError):
            mod.profile_followers_overlap("a", ["b"])


class BotSignalsTests(unittest.TestCase):
    def test_perfil_bot(self):
        profile = {
            "username": "user123456", "followers": 10, "following": 1000,
            "avatar_url": "https://x.dev/default_profile.png", "bio": "",
        }
        data = mod.profile_bot_signals(profile)
        self.assertGreaterEqual(data["score"], 60)
        self.assertEqual(data["level"], "alto")
        self.assertTrue(data["signals"])

    def test_perfil_normal(self):
        profile = {"username": "pablo", "followers": 500, "following": 200, "bio": "dev", "avatar_url": "https://x.dev/foto.png"}
        data = mod.profile_bot_signals(profile)
        self.assertEqual(data["level"], "baixo")

    def test_argumento_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_bot_signals("perfil")


class InactiveSignalsTests(unittest.TestCase):
    def test_inativo_e_ativo(self):
        old = [{"created_at": "2020-01-01T00:00:00Z"}]
        data = mod.profile_inactive_signals(old, as_of="2026-12-06T00:00:00Z")
        self.assertTrue(data["inactive"])
        self.assertGreater(data["days_since_last"], 365)
        recent = [{"created_at": "2026-12-05T00:00:00Z"}]
        self.assertFalse(mod.profile_inactive_signals(recent, as_of="2026-12-06T00:00:00Z")["inactive"])

    def test_sem_posts(self):
        data = mod.profile_inactive_signals([])
        self.assertIsNone(data["inactive"])


class SuspensionSignalsTests(unittest.TestCase):
    def test_marcador_e_status(self):
        data = mod.profile_suspension_signals(page="<html>Account suspended</html>", status=200)
        self.assertTrue(data["suspended"])
        self.assertIn("account suspended", data["signals"])
        self.assertTrue(mod.profile_suspension_signals(status=451)["suspended"])
        self.assertFalse(mod.profile_suspension_signals(page="perfil normal", status=200)["suspended"])

    def test_sem_argumento_e_status_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_suspension_signals()
        with self.assertRaises(ValidationError):
            mod.profile_suspension_signals(status=99)


class CrossPostTests(unittest.TestCase):
    def test_detecta_iguais_e_ignora_diferentes(self):
        a = [{"text": "Olá mundo, hoje aprendi python! https://x.dev"}]
        b = [{"text": "Olá mundo, hoje aprendi python!"}, {"text": "outra coisa qualquer"}]
        matches = mod.profile_cross_post_detect(a, b)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["similarity"], 1.0)

    def test_limiar_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_cross_post_detect([], [], threshold=2.0)


class LanguageMixTests(unittest.TestCase):
    def test_mistura(self):
        texts = [
            "eu sou um desenvolvedor de software e gosto de programar",
            "the quick brown fox is in the house and you are with me",
        ]
        data = mod.profile_content_language_mix(texts)
        self.assertEqual(set(data["languages"]), {"pt", "en"})
        self.assertGreater(data["mix_index"], 0.0)

    def test_um_idioma_e_vazio(self):
        data = mod.profile_content_language_mix(["eu sou um desenvolvedor de software"])
        self.assertEqual(data["mix_index"], 0.0)
        with self.assertRaises(ValidationError):
            mod.profile_content_language_mix([])


class FirstPostTests(unittest.TestCase):
    def test_primeiro_post(self):
        posts = [{"created_at": "2022-03-01T00:00:00Z"}, {"created_at": "2020-01-15T00:00:00Z"}]
        data = mod.profile_first_post_date(posts)
        self.assertEqual(data["first_post"], "2020-01-15T00:00:00Z")
        self.assertEqual(data["dated_posts"], 2)

    def test_sem_posts(self):
        self.assertIsNone(mod.profile_first_post_date([])["first_post"])


class ArchiveUrlsTests(unittest.TestCase):
    def test_urls_wayback(self):
        urls = mod.profile_archive_search_urls("pablo", ["github", "x"])
        self.assertEqual(len(urls), 2)
        self.assertIn("web.archive.org/cdx/search/cdx", urls[0]["cdx_url"])
        self.assertIn("github.com/pablo", urls[0]["profile_url"])

    def test_plataforma_desconhecida_e_username_invalido(self):
        with self.assertRaises(ValidationError):
            mod.profile_archive_search_urls("pablo", ["orkut"])
        with self.assertRaises(ValidationError):
            mod.profile_archive_search_urls("nome inválido!")


class OpenGraphTests(unittest.TestCase):
    def test_tags_og_e_twitter(self):
        html = (
            '<html><head><title>Título</title>'
            '<meta property="og:title" content="Pablo">'
            '<meta property="og:description" content="dev">'
            '<meta property="og:image" content="https://x.dev/foto.png">'
            '<meta name="twitter:card" content="summary"></head></html>'
        )
        data = mod.profile_open_graph_parse(html)
        self.assertEqual(data["title"], "Pablo")
        self.assertEqual(data["description"], "dev")
        self.assertEqual(data["image"], "https://x.dev/foto.png")
        self.assertEqual(data["tags"]["twitter:card"], "summary")

    def test_sem_tags_usa_title(self):
        data = mod.profile_open_graph_parse("<html><head><title>Só Título</title></head></html>")
        self.assertEqual(data["title"], "Só Título")
        self.assertIsNone(data["image"])


class JsonLdTests(unittest.TestCase):
    def test_extrai_person_e_graph(self):
        html = (
            '<script type="application/ld+json">{"@type": "Person", "name": "Pablo"}</script>'
            '<script type="application/ld+json">{"@graph": [{"@type": "Person", "name": "Outro"}]}</script>'
        )
        data = mod.profile_json_ld_extract(html)
        names = [item.get("name") for item in data]
        self.assertIn("Pablo", names)
        self.assertIn("Outro", names)

    def test_bloco_invalido_contado(self):
        data = mod.profile_json_ld_extract('<script type="application/ld+json">{não json</script>')
        self.assertEqual(data, [{"_invalid_blocks": 1}])

    def test_sem_json_ld(self):
        self.assertEqual(mod.profile_json_ld_extract("<html></html>"), [])


class MicroformatsTests(unittest.TestCase):
    def test_h_card(self):
        html = (
            '<div class="h-card"><span class="p-name">Pablo Muniz</span>'
            '<a class="u-url" href="https://pablo.dev">site</a>'
            '<img class="u-photo" src="https://pablo.dev/foto.png"></div>'
        )
        data = mod.profile_microformats_parse(html)
        self.assertTrue(data["found"])
        self.assertEqual(data["name"], "Pablo Muniz")
        self.assertEqual(data["url"], "https://pablo.dev")
        self.assertEqual(data["photo"], "https://pablo.dev/foto.png")

    def test_sem_h_card(self):
        data = mod.profile_microformats_parse("<html><body>nada</body></html>")
        self.assertFalse(data["found"])
        self.assertIsNone(data["name"])


class ContactPageTests(unittest.TestCase):
    def test_encontra_contato(self):
        fetch = Router([
            ("exemplo.dev/contato", 200, "<html>contato: oi@exemplo.dev</html>"),
            ("exemplo.dev/contact", 404, b""),
        ])
        with patch.object(mod, "FETCH", fetch):
            data = mod.profile_contact_page_find("https://exemplo.dev")
        self.assertTrue(data["found"])
        self.assertEqual(data["url"], "https://exemplo.dev/contato")

    def test_nenhuma_pagina(self):
        fetch = Router([])
        with patch.object(mod, "FETCH", fetch):
            data = mod.profile_contact_page_find("https://exemplo.dev")
        self.assertFalse(data["found"])
        self.assertEqual(len(data["checked"]), 5)

    def test_url_invalida(self):
        with self.assertRaises(ValidationError):
            mod.profile_contact_page_find("notaurl")


class MastodonTests(unittest.TestCase):
    def test_perfil_encontrado_e_inexistente(self):
        payload = {"id": "1", "username": "pablo", "acct": "pablo", "display_name": "Pablo",
                   "followers_count": 10, "following_count": 5, "statuses_count": 20, "bot": False}
        fetch = Router([("mastodon.social/api/v1/accounts/lookup", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.mastodon_user_public("mastodon.social", "pablo")
        self.assertTrue(data["exists"])
        self.assertEqual(data["followers_count"], 10)
        fetch = Router([("mastodon.social/api/v1/accounts/lookup", 404, b"")])
        with patch.object(mod, "FETCH", fetch):
            self.assertFalse(mod.mastodon_user_public("mastodon.social", "sumido")["exists"])

    def test_instancia_invalida(self):
        with self.assertRaises(ValidationError):
            mod.mastodon_user_public("https://mastodon.social/caminho", "pablo")


class BlueskyTests(unittest.TestCase):
    def test_perfil_encontrado(self):
        payload = {"did": "did:plc:abc", "handle": "pablo.bsky.social", "displayName": "Pablo",
                   "followersCount": 42, "followsCount": 10, "postsCount": 100}
        fetch = Router([("public.api.bsky.app/xrpc/app.bsky.actor.getProfile", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.bluesky_user_public("pablo.bsky.social")
        self.assertTrue(data["exists"])
        self.assertEqual(data["followers_count"], 42)
        self.assertIn("bsky.app/profile/pablo.bsky.social", data["url"])

    def test_handle_invalido_e_inexistente(self):
        with self.assertRaises(ValidationError):
            mod.bluesky_user_public("handle inválido!")
        fetch = Router([("getProfile", 404, b"")])
        with patch.object(mod, "FETCH", fetch):
            self.assertFalse(mod.bluesky_user_public("sumido.bsky.social")["exists"])


class LemmyTests(unittest.TestCase):
    def test_perfil_encontrado(self):
        payload = {"person_view": {"person": {"id": 7, "name": "pablo", "bio": "dev", "bot_account": False},
                                   "counts": {"post_count": 3, "comment_count": 9}}}
        fetch = Router([("lemmy.world/api/v3/user", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.lemmy_user_public("lemmy.world", "pablo")
        self.assertTrue(data["exists"])
        self.assertEqual(data["post_count"], 3)
        self.assertEqual(data["comment_count"], 9)

    def test_formato_inesperado(self):
        fetch = Router([("lemmy.world/api/v3/user", 200, {"nada": True})])
        with patch.object(mod, "FETCH", fetch):
            with self.assertRaises(NetworkError):
                mod.lemmy_user_public("lemmy.world", "pablo")


class PeertubeTests(unittest.TestCase):
    def test_canal_encontrado_e_inexistente(self):
        payload = {"id": 1, "name": "pablo", "displayName": "Pablo", "followersCount": 5, "followingCount": 2}
        fetch = Router([("video.dev/api/v1/accounts/pablo", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.peertube_user_public("video.dev", "pablo")
        self.assertTrue(data["exists"])
        self.assertEqual(data["display_name"], "Pablo")
        fetch = Router([("video.dev/api/v1/accounts/sumido", 404, b"")])
        with patch.object(mod, "FETCH", fetch):
            self.assertFalse(mod.peertube_user_public("video.dev", "sumido")["exists"])


class CodebergTests(unittest.TestCase):
    def test_perfil_encontrado(self):
        payload = {"id": 1, "login": "pablo", "full_name": "Pablo Muniz", "followers": 3, "following": 1}
        fetch = Router([("codeberg.org/api/v1/users/pablo", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.codeberg_user_public("pablo")
        self.assertTrue(data["exists"])
        self.assertEqual(data["full_name"], "Pablo Muniz")

    def test_erro_http_e_username_invalido(self):
        fetch = Router([("codeberg.org/api/v1/users/pablo", 500, b"")])
        with patch.object(mod, "FETCH", fetch):
            with self.assertRaises(NetworkError):
                mod.codeberg_user_public("pablo")
        with self.assertRaises(ValidationError):
            mod.codeberg_user_public("nome inválido!")


class SourcehutTests(unittest.TestCase):
    def test_perfil_encontrado_e_inexistente(self):
        payload = {"username": "pablo", "bio": "dev", "location": "RJ"}
        fetch = Router([("meta.sr.ht/api/users/pablo", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.sourcehut_user_public("pablo")
        self.assertTrue(data["exists"])
        self.assertEqual(data["location"], "RJ")
        fetch = Router([("meta.sr.ht/api/users/sumido", 404, b"")])
        with patch.object(mod, "FETCH", fetch):
            self.assertFalse(mod.sourcehut_user_public("sumido")["exists"])


class NpmAuthorTests(unittest.TestCase):
    def test_pacotes_do_autor(self):
        payload = {"total": 2, "objects": [
            {"package": {"name": "pacote-a", "version": "1.0.0", "description": "um pacote", "date": "2024-01-01"}},
            {"package": {"name": "pacote-b", "version": "2.0.0", "description": "outro", "date": "2024-02-01"}},
        ]}
        fetch = Router([("registry.npmjs.org/-/v1/search", 200, payload)])
        with patch.object(mod, "FETCH", fetch):
            data = mod.npm_author_public("pablo")
        self.assertTrue(data["exists"])
        self.assertEqual(data["total"], 2)
        self.assertEqual([p["name"] for p in data["packages"]], ["pacote-a", "pacote-b"])

    def test_sem_pacotes_e_autor_invalido(self):
        fetch = Router([("registry.npmjs.org/-/v1/search", 200, {"total": 0, "objects": []})])
        with patch.object(mod, "FETCH", fetch):
            data = mod.npm_author_public("ninguem")
        self.assertFalse(data["exists"])
        self.assertEqual(data["packages"], [])
        with self.assertRaises(ValidationError):
            mod.npm_author_public("")


if __name__ == "__main__":
    unittest.main()
