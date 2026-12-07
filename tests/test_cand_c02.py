"""Testes do lote C02 (grupo C): OSINT conteúdo e contexto — candidatas.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede: o
``FETCH`` do módulo é substituído por um fake que devolve respostas
gravadas (HTML, JSON, RSS e redirects de encurtador).
"""

import hashlib
import json
import struct
import unittest
import zlib
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_social_cand_c1 as soc
from garbage_intel.net import FetchResult, NetworkError


def result(url, payload, status=200, final_url=None, redirects=None):
    """Monta um FetchResult sintético a partir de dict/str/bytes."""
    if isinstance(payload, bytes):
        body = payload
    elif isinstance(payload, str):
        body = payload.encode()
    else:
        body = json.dumps(payload).encode()
    return FetchResult(
        url=url,
        final_url=final_url or url,
        status=status,
        headers={},
        body=body,
        sha256=hashlib.sha256(body).hexdigest(),
        address="93.184.216.34",
        elapsed_ms=1,
        redirects=redirects or [],
    )


class FakeWeb:
    """Devolve respostas gravadas por prefixo de URL e registra chamadas."""

    def __init__(self, routes):
        self.routes = routes
        self.urls = []

    def __call__(self, url, **options):
        self.urls.append(url)
        for prefix, response in self.routes:
            if url.startswith(prefix):
                if isinstance(response, FetchResult):
                    return response
                return result(url, response)
        return result(url, {}, status=404)


def make_png(width, height, gray_rows):
    """Monta um PNG 8 bits em cinza a partir de linhas de valores 0-255."""
    raw = b"".join(b"\x00" + bytes(row) for row in gray_rows)
    chunks = b""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    chunks += struct.pack(">I", 13) + b"IHDR" + ihdr + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF)
    data = zlib.compress(raw)
    chunks += struct.pack(">I", len(data)) + b"IDAT" + data + struct.pack(">I", zlib.crc32(b"IDAT" + data) & 0xFFFFFFFF)
    chunks += struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunks


def posts_dated():
    """Posts sintéticos com datas em horários e dias variados."""
    return [
        {"id": "p1", "author": "ana", "text": "Bom dia! Café e python #dev #python", "created_at": "2026-11-02T09:00:00+00:00", "likes": 10, "reposts": 2, "replies": 1},
        {"id": "p2", "author": "ana", "text": "Adoro esse projeto, incrível! @bruno #python #dev", "created_at": "2026-11-02T10:30:00+00:00", "likes": 40, "reposts": 5, "replies": 3},
        {"id": "p3", "author": "bruno", "text": "The project is great, amazing work #dev", "created_at": "2026-11-03T09:15:00+00:00", "likes": 5, "reposts": 0, "replies": 0},
        {"id": "p4", "author": "ana", "text": "Que dia horrível, tudo deu errado #fail", "created_at": "2026-11-04T21:00:00+00:00", "likes": 2, "reposts": 0, "replies": 0},
        {"id": "p5", "author": "ana", "text": "Novo post sobre segurança e linux https://example.com/guia #seguranca", "created_at": "2026-11-05T09:45:00+00:00", "likes": 12, "reposts": 1, "replies": 2},
        {"id": "p6", "author": "ana", "text": "Mais um dia de código #python", "created_at": "2026-11-06T09:05:00+00:00", "likes": 8, "reposts": 1, "replies": 0},
    ]


PROFILE_HTML = """<html><head>
<title>Ana Silva (@ana) / X</title>
<meta property="og:title" content="Ana Silva (@ana)">
<meta property="og:description" content="Dev python e segurança. São Paulo 📍 https://ana.dev">
<meta name="description" content="Dev python e segurança.">
<meta property="og:image" content="https://img.example.com/ana.jpg">
<meta property="og:url" content="https://x.com/ana">
<meta property="og:site_name" content="X">
</head><body>
<a href="https://ana.dev">site</a>
<a href="https://github.com/ana">github</a>
<div class="banner"><img src="https://img.example.com/banner.jpg" width="1500" height="500" alt="capa"></div>
<span aria-label="Conta verificada">✓</span>
</body></html>"""

RSS_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>Canal Teste</title><link>https://www.youtube.com/channel/UC1234567890123456789012</link>
<description>Videos do canal</description>
<item><title>Video um</title><link>https://www.youtube.com/watch?v=AbCdEfGhIjK</link>
<pubDate>Mon, 02 Nov 2026 10:00:00 GMT</pubDate><description>Primeiro video</description></item>
<item><title>Video dois</title><link>https://www.youtube.com/watch?v=KlMnOpQrStU</link>
<pubDate>Tue, 03 Nov 2026 10:00:00 GMT</pubDate><description>Segundo video</description></item>
</channel></rss>"""

ATOM_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<title>Blog Teste</title>
<entry><title>Artigo um</title><link href="https://example.com/artigo-um"/>
<published>2026-11-02T10:00:00Z</published><summary>Resumo um</summary>
<category term="python"/></entry>
<entry><title>Artigo dois</title><link href="https://example.com/artigo-dois"/>
<published>2026-11-03T10:00:00Z</published><summary>Resumo dois</summary>
<category term="linux"/></entry>
</feed>"""


class BioAndProfileTest(unittest.TestCase):
    def test_bio_links_extract_html(self):
        out = soc.social_bio_links_extract(PROFILE_HTML)
        self.assertTrue(out["found"])
        self.assertIn("Dev python", out["bio"])
        self.assertEqual(out["profile_image"], "https://img.example.com/ana.jpg")
        self.assertIn("https://github.com/ana", out["external_links"])
        self.assertEqual(out["site_name"], "X")

    def test_bio_links_extract_url_404(self):
        soc.FETCH = FakeWeb([])
        try:
            out = soc.social_bio_links_extract("https://example.com/perfil")
            self.assertFalse(out["found"])
            self.assertEqual(out["status"], 404)
        finally:
            soc.FETCH = soc.net.fetch

    def test_bio_links_extract_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_bio_links_extract("")

    def test_bio_keyword_profile(self):
        out = soc.social_bio_keyword_profile("Dev python e segurança", posts_dated())
        words = {item["word"]: item["score"] for item in out["keywords"]}
        self.assertGreater(words.get("python", 0), words.get("seguranca", 0))
        self.assertNotIn("de", words)
        self.assertEqual(out["post_count"], 6)

    def test_bio_keyword_profile_empty(self):
        with self.assertRaises(ValidationError):
            soc.social_bio_keyword_profile("  ")

    def test_profile_field_compare(self):
        a = {"display_name": "Ana Silva", "bio": "Dev python", "location": "São Paulo", "followers": 1000}
        b = {"display_name": "Ana Silva", "bio": "Dev python e segurança", "location": "Sao Paulo", "followers": 1100}
        out = soc.social_profile_field_compare(a, b)
        self.assertEqual(out["fields"]["display_name"]["status"], "igual")
        self.assertEqual(out["fields"]["bio"]["status"], "parcial")
        self.assertGreater(out["consistency_score"], 0.5)
        self.assertIn("fator 1.1", out["follower_note"])

    def test_profile_field_compare_not_dict(self):
        with self.assertRaises(ValidationError):
            soc.social_profile_field_compare([], {})

    def test_account_age_signals(self):
        out = soc.social_account_age_signals(
            {"created_at": "2020-01-15T00:00:00+00:00", "first_post_at": "2020-01-20T00:00:00+00:00"},
            as_of="2026-01-15T00:00:00+00:00",
        )
        self.assertEqual(out["age_days"], 2192)
        self.assertTrue(out["coherent"])
        self.assertEqual(out["earliest_source"], "created_at")

    def test_account_age_signals_incoherent(self):
        out = soc.social_account_age_signals(
            {"created_at": "2020-01-15T00:00:00+00:00", "first_post_at": "2019-06-01T00:00:00+00:00"},
            as_of="2026-01-15T00:00:00+00:00",
        )
        self.assertFalse(out["coherent"])
        self.assertTrue(out["notes"])

    def test_account_age_signals_no_dates(self):
        with self.assertRaises(ValidationError):
            soc.social_account_age_signals({"created_at": "não é data"})

    def test_verified_badge_detect(self):
        out = soc.social_verified_badge_detect(PROFILE_HTML)
        self.assertTrue(out["verified"])
        self.assertTrue(out["evidence"])

    def test_verified_badge_detect_absent(self):
        out = soc.social_verified_badge_detect("<html><body>perfil comum</body></html>")
        self.assertFalse(out["verified"])

    def test_follower_following_ratio(self):
        out = soc.social_follower_following_ratio(10000, 100)
        self.assertEqual(out["ratio"], 100.0)
        self.assertIn("audiência ampla", out["reading"])
        self.assertTrue(out["imbalanced"])

    def test_follower_following_ratio_zero(self):
        out = soc.social_follower_following_ratio(0, 0)
        self.assertEqual(out["ratio"], 0.0)

    def test_follower_following_ratio_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_follower_following_ratio(-1, 10)


class FrequencyAndTimeTest(unittest.TestCase):
    def test_post_frequency_estimate(self):
        out = soc.social_post_frequency_estimate(posts_dated())
        self.assertEqual(out["post_count"], 6)
        self.assertAlmostEqual(out["posts_per_day"], 6 / 4.0, places=2)
        self.assertGreater(out["mean_gap_hours"], 0)

    def test_post_frequency_estimate_too_few(self):
        with self.assertRaises(ValidationError):
            soc.social_post_frequency_estimate([{"created_at": "2026-11-02T09:00:00+00:00"}])

    def test_posting_hour_histogram(self):
        out = soc.social_posting_hour_histogram(posts_dated())
        self.assertEqual(out["total"], 6)
        self.assertEqual(out["peak_hour"], 9)
        self.assertEqual(out["histogram"][9], 4)

    def test_posting_weekday_pattern(self):
        out = soc.social_posting_weekday_pattern(posts_dated())
        self.assertEqual(out["total"], 6)
        self.assertEqual(out["peak_weekday"], "segunda")
        self.assertEqual(out["weekday_posts"], 6)

    def test_language_profile_posts(self):
        out = soc.social_language_profile_posts(posts_dated())
        self.assertEqual(out["dominant_language"], "pt")
        self.assertTrue(out["multilingual"])
        self.assertEqual(out["languages"]["en"], 1)

    def test_hashtag_profile(self):
        out = soc.social_hashtag_profile(posts_dated())
        tags = {item["tag"]: item["count"] for item in out["hashtags"]}
        self.assertEqual(tags["python"], 3)
        self.assertEqual(tags["dev"], 3)
        self.assertEqual(out["distinct_hashtags"], 4)

    def test_mention_graph_extract(self):
        out = soc.social_mention_graph_extract(posts_dated(), author="ana")
        self.assertEqual(out["mentioned"], ["bruno"])
        self.assertEqual(out["mention_count"], 1)
        self.assertEqual(out["edges"][0]["from"], "ana")

    def test_hashtag_cooccurrence(self):
        out = soc.social_hashtag_cooccurrence(posts_dated())
        pairs = {(item["hashtag_a"], item["hashtag_b"]): item["count"] for item in out["pairs"]}
        self.assertEqual(pairs.get(("dev", "python")), 2)

    def test_hashtag_cooccurrence_empty(self):
        out = soc.social_hashtag_cooccurrence([{"text": "sem hashtag"}])
        self.assertEqual(out["pairs"], [])


class ChainsThreadsEngagementTest(unittest.TestCase):
    def test_repost_chain_trace(self):
        posts = [
            {"id": "a", "author": "ana", "text": "original", "created_at": "2026-11-01T09:00:00+00:00"},
            {"id": "b", "author": "bruno", "text": "repost", "repost_of": "a", "created_at": "2026-11-02T09:00:00+00:00"},
            {"id": "c", "author": "carla", "text": "repost 2", "repost_of": "b", "created_at": "2026-11-03T09:00:00+00:00"},
        ]
        out = soc.social_repost_chain_trace(posts)
        self.assertEqual([item["id"] for item in out["chain"]], ["a", "b", "c"])
        self.assertEqual(out["length"], 3)
        self.assertFalse(out["cycle_detected"])

    def test_repost_chain_cycle(self):
        posts = [
            {"id": "a", "text": "x", "repost_of": "b"},
            {"id": "b", "text": "y", "repost_of": "a"},
        ]
        out = soc.social_repost_chain_trace(posts)
        self.assertTrue(out["cycle_detected"])

    def test_quote_chain_trace(self):
        posts = [
            {"id": "a", "text": "origem", "created_at": "2026-11-01T09:00:00+00:00"},
            {"id": "b", "text": "cito", "quoted_post_id": "a", "created_at": "2026-11-02T09:00:00+00:00"},
        ]
        out = soc.social_quote_chain_trace(posts)
        self.assertEqual(out["root_id"], "a")
        self.assertEqual(out["length"], 2)

    def test_thread_reconstruct(self):
        posts = [
            {"id": "r", "author": "ana", "text": "raiz", "created_at": "2026-11-01T09:00:00+00:00"},
            {"id": "r1", "author": "bruno", "text": "resposta", "in_reply_to": "r", "created_at": "2026-11-01T09:05:00+00:00"},
            {"id": "r2", "author": "ana", "text": "resposta 2", "in_reply_to": "r1", "created_at": "2026-11-01T09:10:00+00:00"},
        ]
        out = soc.social_thread_reconstruct(posts)
        self.assertEqual([item["id"] for item in out["sequence"]], ["r", "r1", "r2"])
        self.assertEqual(out["root_id"], "r")

    def test_thread_reconstruct_no_root(self):
        posts = [{"id": "a", "text": "x", "in_reply_to": "b"}, {"id": "b", "text": "y", "in_reply_to": "a"}]
        with self.assertRaises(ValidationError):
            soc.social_thread_reconstruct(posts)

    def test_reply_tree_build(self):
        posts = [
            {"id": "r", "author": "ana", "text": "raiz", "created_at": "2026-11-01T09:00:00+00:00"},
            {"id": "r1", "author": "bruno", "text": "a", "in_reply_to": "r", "created_at": "2026-11-01T09:05:00+00:00"},
            {"id": "r2", "author": "carla", "text": "b", "in_reply_to": "r", "created_at": "2026-11-01T09:06:00+00:00"},
            {"id": "r1a", "author": "ana", "text": "c", "in_reply_to": "r1", "created_at": "2026-11-01T09:07:00+00:00"},
        ]
        out = soc.social_reply_tree_build(posts)
        self.assertEqual(out["total_nodes"], 4)
        self.assertEqual(out["max_depth"], 2)
        self.assertEqual(out["tree"]["reply_count"], 2)

    def test_conversation_participants(self):
        posts = [
            {"id": "r", "author": "ana", "text": "raiz", "created_at": "2026-11-01T09:00:00+00:00"},
            {"id": "r1", "author": "bruno", "text": "a", "in_reply_to": "r", "created_at": "2026-11-01T09:05:00+00:00"},
            {"id": "r2", "author": "ana", "text": "b", "in_reply_to": "r", "created_at": "2026-11-01T09:06:00+00:00"},
        ]
        out = soc.social_conversation_participants(posts)
        self.assertEqual(out["participant_count"], 2)
        self.assertEqual(out["root_author"], "ana")
        self.assertEqual(out["participants"][0]["author"], "ana")

    def test_post_engagement_score(self):
        out = soc.social_post_engagement_score({"likes": 10, "reposts": 2, "replies": 1}, followers=1000)
        self.assertEqual(out["score"], 10 + 4 + 3)
        self.assertAlmostEqual(out["engagement_rate"], 0.017)

    def test_post_engagement_score_no_followers(self):
        out = soc.social_post_engagement_score({"likes": 5})
        self.assertEqual(out["score"], 5)
        self.assertNotIn("engagement_rate", out)

    def test_engagement_anomaly_detect(self):
        posts = [{"id": f"p{i}", "likes": 10, "reposts": 1, "replies": 1} for i in range(9)]
        posts.append({"id": "p9", "likes": 5000, "reposts": 500, "replies": 200})
        out = soc.social_engagement_anomaly_detect(posts)
        self.assertEqual(out["anomaly_count"], 1)
        self.assertEqual(out["anomalies"][0]["id"], "p9")

    def test_engagement_anomaly_too_few(self):
        with self.assertRaises(ValidationError):
            soc.social_engagement_anomaly_detect([{"likes": 1}] * 3)

    def test_bot_likelihood_signals(self):
        profile = {"default_avatar": True, "bio": "", "followers": 2, "following": 1500,
                   "created_at": "2026-12-01T00:00:00+00:00"}
        out = soc.social_bot_likelihood_signals(profile, posts=[])
        self.assertGreaterEqual(out["bot_score"], 0.3)
        self.assertIn("avatar padrão", out["signals"])

    def test_bot_likelihood_signals_clean(self):
        profile = {"bio": "Dev e pesquisador", "followers": 5000, "following": 300,
                   "created_at": "2019-01-01T00:00:00+00:00", "display_name": "Ana"}
        out = soc.social_bot_likelihood_signals(profile, posts=posts_dated())
        self.assertLess(out["bot_score"], 0.3)

    def test_suspicious_growth_signals(self):
        snaps = [
            {"date": "2026-11-01T00:00:00+00:00", "followers": 100},
            {"date": "2026-11-02T00:00:00+00:00", "followers": 105},
            {"date": "2026-11-03T00:00:00+00:00", "followers": 110},
            {"date": "2026-11-04T00:00:00+00:00", "followers": 5000},
        ]
        out = soc.social_suspicious_growth_signals(snaps)
        self.assertTrue(out["suspicious"])
        self.assertEqual(len(out["suspicious_jumps"]), 1)

    def test_suspicious_growth_signals_too_few(self):
        with self.assertRaises(ValidationError):
            soc.social_suspicious_growth_signals([{"date": "2026-11-01", "followers": 1}])


class AvatarBannerLocationTest(unittest.TestCase):
    def test_profile_picture_hash_compare_same(self):
        rows_a = [[10] * 8, [10] * 8, [200] * 8, [200] * 8, [10] * 8, [10] * 8, [200] * 8, [200] * 8]
        img_a = make_png(8, 8, rows_a)
        img_b = make_png(8, 8, rows_a)
        out = soc.social_profile_picture_hash_compare(img_a, [{"id": "corpus1", "image": img_b}])
        self.assertEqual(out["match_count"], 1)
        self.assertEqual(out["matches"][0]["distance"], 0)

    def test_profile_picture_hash_compare_different(self):
        rows_a = [[j * 30 for j in range(8)] for _ in range(8)]
        rows_b = [[(7 - j) * 30 for j in range(8)] for _ in range(8)]
        out = soc.social_profile_picture_hash_compare(
            make_png(8, 8, rows_a),
            [{"id": "outro", "image": make_png(8, 8, rows_b)}],
        )
        self.assertEqual(out["match_count"], 0)
        self.assertEqual(len(out["ahash"]), 16)

    def test_profile_picture_hash_compare_invalid_png(self):
        with self.assertRaises(ValidationError):
            soc.social_profile_picture_hash_compare(b"nao e png", [])

    def test_profile_picture_hash_compare_bad_distance(self):
        with self.assertRaises(ValidationError):
            soc.social_profile_picture_hash_compare(make_png(8, 8, [[0] * 8] * 8), [], max_distance=99)

    def test_avatar_change_timeline(self):
        snaps = [
            {"date": "2026-11-01T00:00:00+00:00", "avatar_hash": "aaa"},
            {"date": "2026-11-10T00:00:00+00:00", "avatar_hash": "aaa"},
            {"date": "2026-11-20T00:00:00+00:00", "avatar_hash": "bbb"},
        ]
        out = soc.social_avatar_change_timeline(snaps)
        self.assertEqual(out["change_count"], 1)
        self.assertEqual(out["distinct_avatars"], 2)
        self.assertEqual(out["changes"][0]["days_since_previous"], 10)

    def test_avatar_change_timeline_empty(self):
        with self.assertRaises(ValidationError):
            soc.social_avatar_change_timeline([])

    def test_banner_metadata_extract_og(self):
        out = soc.social_banner_metadata_extract(PROFILE_HTML)
        self.assertTrue(out["found"])
        self.assertEqual(out["banner_url"], "https://img.example.com/ana.jpg")

    def test_banner_metadata_extract_absent(self):
        out = soc.social_banner_metadata_extract("<html><body>sem capa</body></html>")
        self.assertFalse(out["found"])

    def test_pinned_post_extract(self):
        html = '<div data-testid="pinned-post"><span>Post fixado importante sobre python</span></div>'
        out = soc.social_pinned_post_extract(html)
        self.assertTrue(out["found"])
        self.assertIn("python", out["text"])

    def test_pinned_post_extract_absent(self):
        out = soc.social_pinned_post_extract("<html><body>nada fixado</body></html>")
        self.assertFalse(out["found"])

    def test_location_signals_extract(self):
        profile = {"location": "São Paulo, BR", "timezone": "America/Sao_Paulo"}
        posts = [{"text": "Cheguei! 📍 Rio de Janeiro", "created_at": "2026-11-02T09:00:00+00:00"}]
        out = soc.social_location_signals_extract(profile, posts)
        self.assertEqual(out["declared_location"], "São Paulo, BR")
        self.assertIn("Rio de Janeiro", out["post_locations"])
        self.assertTrue(out["has_location_signal"])

    def test_location_signals_extract_none(self):
        out = soc.social_location_signals_extract({})
        self.assertFalse(out["has_location_signal"])

    def test_timezone_infer_posts(self):
        posts = [{"text": "x", "created_at": f"2026-11-0{d}T12:00:00+00:00"} for d in range(1, 7)]
        out = soc.social_timezone_infer_posts(posts)
        self.assertIn(out["best_offset"], range(-12, 15))
        self.assertGreater(out["best_share"], 0.5)

    def test_timezone_infer_posts_too_few(self):
        with self.assertRaises(ValidationError):
            soc.social_timezone_infer_posts([{"text": "x", "created_at": "2026-11-01T12:00:00+00:00"}])

    def test_language_shift_detect(self):
        posts = [
            {"text": "O projeto é muito bom e legal", "created_at": "2026-11-01T09:00:00+00:00"},
            {"text": "Eu adoro esse trabalho com python", "created_at": "2026-11-02T09:00:00+00:00"},
            {"text": "The project is great and amazing", "created_at": "2026-11-03T09:00:00+00:00"},
            {"text": "I love this work, it is awesome", "created_at": "2026-11-04T09:00:00+00:00"},
        ]
        out = soc.social_language_shift_detect(posts)
        self.assertTrue(out["shift_detected"])
        self.assertEqual(out["first_period_language"], "pt")
        self.assertEqual(out["second_period_language"], "en")

    def test_language_shift_detect_too_few(self):
        with self.assertRaises(ValidationError):
            soc.social_language_shift_detect([{"text": "oi", "created_at": "2026-11-01T09:00:00+00:00"}])

    def test_sentiment_profile_posts(self):
        posts = [
            {"text": "Dia incrível, projeto maravilhoso, parabéns a todos"},
            {"text": "Tudo horrível, péssimo, que fracasso"},
            {"text": "Reunião às 10h sobre o relatório"},
        ]
        out = soc.social_sentiment_profile_posts(posts)
        self.assertEqual(out["distribution"]["positivo"], 1)
        self.assertEqual(out["distribution"]["negativo"], 1)
        self.assertEqual(out["distribution"]["neutro"], 1)

    def test_topic_profile_posts(self):
        out = soc.social_topic_profile_posts(posts_dated())
        topics = {item["topic"]: item["hits"] for item in out["topics"]}
        self.assertIn("tecnologia", topics)
        self.assertIn("segurança", topics)

    def test_topic_profile_posts_custom(self):
        out = soc.social_topic_profile_posts([{"text": "café com pão de queijo"}], topics={"culinaria": ["café", "pão"]})
        self.assertEqual(out["topics"][0]["topic"], "culinaria")

    def test_named_entity_profile(self):
        posts = [{"text": "Ana Silva falou com @bruno sobre o projeto da Empresa X em https://example.com/doc"}]
        out = soc.social_named_entity_profile(posts)
        self.assertEqual(out["people"][0]["entity"], "bruno")
        self.assertIn("example.com", [item["entity"] for item in out["domains"]])
        self.assertTrue(out["names"])

    def test_url_domain_profile(self):
        posts = [
            {"text": "veja https://example.com/a e https://example.com/b"},
            {"text": "outro https://github.com/ana/repo"},
        ]
        out = soc.social_url_domain_profile(posts)
        domains = {item["domain"]: item["count"] for item in out["domains"]}
        self.assertEqual(domains["example.com"], 2)
        self.assertEqual(domains["github.com"], 1)


class NetworkPlatformsTest(unittest.TestCase):
    def setUp(self):
        self._saved = soc.FETCH

    def tearDown(self):
        soc.FETCH = self._saved

    def test_shortlink_expand_public(self):
        soc.FETCH = FakeWeb([
            ("https://bit.ly/abc", result("https://bit.ly/abc", b"", final_url="https://example.com/destino",
                                          redirects=["https://bit.ly/abc", "https://example.com/destino"])),
        ])
        out = soc.social_shortlink_expand_public("https://bit.ly/abc")
        self.assertEqual(out["final_url"], "https://example.com/destino")
        self.assertTrue(out["expanded"])
        self.assertEqual(out["redirect_count"], 2)

    def test_shortlink_expand_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_shortlink_expand_public("http://bit.ly/abc")

    def test_youtube_video_metadata_public(self):
        soc.FETCH = FakeWeb([
            ("https://www.youtube.com/oembed", {"title": "Video teste", "author_name": "Canal Teste",
                                               "author_url": "https://www.youtube.com/@teste",
                                               "provider_name": "YouTube", "type": "video"}),
        ])
        out = soc.social_youtube_video_metadata_public("AbCdEfGhIjK")
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Video teste")
        self.assertEqual(out["watch_url"], "https://www.youtube.com/watch?v=AbCdEfGhIjK")

    def test_youtube_video_metadata_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_youtube_video_metadata_public("https://www.youtube.com/watch?v=AbCdEfGhIjK")
        self.assertFalse(out["found"])

    def test_youtube_video_metadata_invalid_id(self):
        with self.assertRaises(ValidationError):
            soc.social_youtube_video_metadata_public("curto")

    def test_youtube_playlist_public(self):
        soc.FETCH = FakeWeb([("https://www.youtube.com/feeds/videos.xml?playlist_id=", RSS_FEED)])
        out = soc.social_youtube_playlist_public("PL1234567890ab")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["title"], "Video um")
        self.assertEqual(out[0]["video_id"], "AbCdEfGhIjK")

    def test_youtube_playlist_public_url(self):
        soc.FETCH = FakeWeb([("https://www.youtube.com/feeds/videos.xml?playlist_id=", RSS_FEED)])
        out = soc.social_youtube_playlist_public("https://www.youtube.com/playlist?list=PL1234567890ab")
        self.assertEqual(len(out), 2)

    def test_youtube_channel_video_list_rss(self):
        soc.FETCH = FakeWeb([("https://www.youtube.com/feeds/videos.xml?channel_id=", RSS_FEED)])
        out = soc.social_youtube_channel_video_list_rss("UC1234567890123456789012")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[1]["title"], "Video dois")

    def test_youtube_channel_video_list_rss_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_youtube_channel_video_list_rss("nao-e-canal")

    def test_twitch_channel_public(self):
        html = ('<html><head><meta property="og:title" content="Canal Twitch">'
                '<meta property="og:description" content="Lives de jogos"></head></html>')
        soc.FETCH = FakeWeb([("https://www.twitch.tv/", html)])
        out = soc.social_twitch_channel_public("canalteste")
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Canal Twitch")

    def test_twitch_channel_public_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_twitch_channel_public("inexistente")
        self.assertFalse(out["found"])

    def test_twitch_stream_schedule_signals(self):
        streams = [
            {"started_at": "2026-11-02T19:00:00+00:00", "duration_minutes": 120},
            {"started_at": "2026-11-04T19:00:00+00:00", "duration_minutes": 150},
            {"started_at": "2026-11-06T19:00:00+00:00", "duration_minutes": 90},
            {"started_at": "2026-11-09T19:00:00+00:00", "duration_minutes": 120},
        ]
        out = soc.social_twitch_stream_schedule_signals(streams)
        self.assertEqual(out["peak_hour"], 19)
        self.assertEqual(out["mean_duration_minutes"], 120.0)
        self.assertEqual(out["stream_count"], 4)

    def test_twitch_stream_schedule_too_few(self):
        with self.assertRaises(ValidationError):
            soc.social_twitch_stream_schedule_signals([{"started_at": "2026-11-02T19:00:00+00:00"}])

    def test_reddit_subreddit_activity(self):
        soc.FETCH = FakeWeb([
            ("https://www.reddit.com/user/ana/submitted.json", {
                "data": {"children": [
                    {"data": {"id": "a1", "title": "Post 1", "subreddit": "python", "score": 10, "num_comments": 2, "created_utc": 1762000000}},
                    {"data": {"id": "a2", "title": "Post 2", "subreddit": "python", "score": 5, "num_comments": 1, "created_utc": 1762000100}},
                    {"data": {"id": "a3", "title": "Post 3", "subreddit": "linux", "score": 3, "num_comments": 0, "created_utc": 1762000200}},
                ]}}),
        ])
        out = soc.social_reddit_subreddit_activity("ana")
        self.assertTrue(out["found"])
        self.assertEqual(out["post_count"], 3)
        self.assertEqual(out["subreddits"][0]["subreddit"], "python")
        self.assertEqual(out["subreddits"][0]["posts"], 2)

    def test_reddit_subreddit_activity_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_reddit_subreddit_activity("ninguem")
        self.assertFalse(out["found"])

    def test_reddit_comment_karma_profile(self):
        soc.FETCH = FakeWeb([
            ("https://www.reddit.com/user/ana/about.json", {
                "data": {"link_karma": 1200, "comment_karma": 800, "total_karma": 2000, "created_utc": 1570000000, "is_gold": False}}),
            ("https://www.reddit.com/user/ana/comments.json", {
                "data": {"children": [
                    {"data": {"id": "c1", "body": "Ótimo ponto", "subreddit": "python", "score": 15, "created_utc": 1762000000}},
                    {"data": {"id": "c2", "body": "Concordo", "subreddit": "linux", "score": 5, "created_utc": 1762000100}},
                ]}}),
        ])
        out = soc.social_reddit_comment_karma_profile("ana")
        self.assertTrue(out["found"])
        self.assertEqual(out["comment_karma"], 800)
        self.assertEqual(out["comment_count"], 2)
        self.assertEqual(out["mean_comment_score"], 10.0)

    def test_hackernews_submission_profile(self):
        soc.FETCH = FakeWeb([
            ("https://hacker-news.firebaseio.com/v0/user/pg.json", {
                "id": "pg", "karma": 1000, "created": 1170000000, "submitted": [1, 2]}),
            ("https://hacker-news.firebaseio.com/v0/item/1.json", {
                "id": 1, "type": "story", "title": "Story um", "score": 50, "time": 1762000000}),
            ("https://hacker-news.firebaseio.com/v0/item/2.json", {
                "id": 2, "type": "comment", "text": "Comentário", "time": 1762000100}),
        ])
        out = soc.social_hackernews_submission_profile("pg")
        self.assertTrue(out["found"])
        self.assertEqual(out["karma"], 1000)
        self.assertEqual(out["stories"], 1)
        self.assertEqual(out["comments"], 1)

    def test_hackernews_submission_profile_not_found(self):
        soc.FETCH = FakeWeb([("https://hacker-news.firebaseio.com/v0/user/x.json", "null")])
        out = soc.social_hackernews_submission_profile("x")
        self.assertFalse(out["found"])

    def test_stackoverflow_tag_profile(self):
        soc.FETCH = FakeWeb([
            ("https://api.stackexchange.com/2.3/users/123/tags", {
                "items": [
                    {"name": "python", "count": 42, "has_synonyms": True},
                    {"name": "linux", "count": 10},
                ]}),
        ])
        out = soc.social_stackoverflow_tag_profile(123)
        self.assertEqual(out["tags"][0]["tag"], "python")
        self.assertEqual(out["tags"][0]["count"], 42)

    def test_stackoverflow_tag_profile_invalid_id(self):
        with self.assertRaises(ValidationError):
            soc.social_stackoverflow_tag_profile(0)

    def test_devto_article_list_public(self):
        soc.FETCH = FakeWeb([
            ("https://dev.to/api/articles", [
                {"id": 1, "title": "Artigo Dev", "url": "https://dev.to/ana/artigo",
                 "tag_list": "python, linux", "positive_reactions_count": 20,
                 "comments_count": 3, "published_at": "2026-11-02T10:00:00Z"},
            ]),
        ])
        out = soc.social_devto_article_list_public("ana")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["title"], "Artigo Dev")
        self.assertEqual(out[0]["positive_reactions_count"], 20)

    def test_devto_article_list_public_empty(self):
        soc.FETCH = FakeWeb([])
        self.assertEqual(soc.social_devto_article_list_public("ninguem"), [])

    def test_medium_author_public_rss(self):
        soc.FETCH = FakeWeb([("https://medium.com/feed/@ana", ATOM_FEED)])
        out = soc.social_medium_author_public_rss("ana")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["title"], "Artigo um")
        self.assertEqual(out[0]["source"], "medium")

    def test_substack_author_public_rss(self):
        soc.FETCH = FakeWeb([("https://blogteste.substack.com/feed", ATOM_FEED)])
        out = soc.social_substack_author_public_rss("blogteste")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[1]["link"], "https://example.com/artigo-dois")

    def test_substack_author_public_rss_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_substack_author_public_rss("sub dominio!")


class FediverseAndMessagingTest(unittest.TestCase):
    def setUp(self):
        self._saved = soc.FETCH

    def tearDown(self):
        soc.FETCH = self._saved

    def test_mastodon_profile_public(self):
        soc.FETCH = FakeWeb([
            ("https://mastodon.social/.well-known/webfinger", {
                "subject": "acct:ana@mastodon.social",
                "links": [{"rel": "self", "href": "https://mastodon.social/users/ana"}]}),
            ("https://mastodon.social/api/v1/accounts/lookup", {
                "id": "123", "username": "ana", "display_name": "Ana",
                "note": "<p>Dev</p>", "followers_count": 300, "following_count": 150,
                "statuses_count": 500, "created_at": "2020-01-01T00:00:00.000Z",
                "fields": [{"name": "Site", "value": "https://ana.dev"}]}),
        ])
        out = soc.social_mastodon_profile_public("ana@mastodon.social")
        self.assertTrue(out["found"])
        self.assertEqual(out["followers_count"], 300)
        self.assertEqual(out["note"], "Dev")
        self.assertEqual(out["fields"][0]["name"], "Site")

    def test_mastodon_profile_public_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_mastodon_profile_public("ana@mastodon.social")
        self.assertFalse(out["found"])

    def test_mastodon_profile_public_bad_handle(self):
        with self.assertRaises(ValidationError):
            soc.social_mastodon_profile_public("ana")

    def test_mastodon_instance_info(self):
        soc.FETCH = FakeWeb([
            ("https://mastodon.social/api/v2/instance", {
                "domain": "mastodon.social", "title": "Mastodon",
                "description": "Instância principal", "version": "4.3.0",
                "usage": {"users": {"active_month": 100000}},
                "stats": {"user_count": 200000, "status_count": 5000000},
                "registrations": {"enabled": True},
                "rules": [{"text": "Sem spam"}]}),
        ])
        out = soc.social_mastodon_instance_info("mastodon.social")
        self.assertTrue(out["found"])
        self.assertEqual(out["active_users"], 100000)
        self.assertEqual(out["rules"], ["Sem spam"])

    def test_mastodon_instance_info_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_mastodon_instance_info("instancia invalida")

    def test_bluesky_profile_public(self):
        soc.FETCH = FakeWeb([
            ("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile", {
                "did": "did:plc:abc", "handle": "ana.bsky.social", "displayName": "Ana",
                "description": "Dev", "followersCount": 1000, "followsCount": 200,
                "postsCount": 300, "createdAt": "2023-01-01T00:00:00.000Z"}),
        ])
        out = soc.social_bluesky_profile_public("ana.bsky.social")
        self.assertTrue(out["found"])
        self.assertEqual(out["followers_count"], 1000)
        self.assertEqual(out["did"], "did:plc:abc")

    def test_bluesky_profile_public_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_bluesky_profile_public("ana.bsky.social")
        self.assertFalse(out["found"])

    def test_bluesky_profile_public_invalid(self):
        with self.assertRaises(ValidationError):
            soc.social_bluesky_profile_public("")

    def test_bluesky_post_feed_public(self):
        soc.FETCH = FakeWeb([
            ("https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed", {
                "feed": [
                    {"post": {"uri": "at://did:plc:abc/app.bsky.feed.post/1", "cid": "cid1",
                              "author": {"handle": "ana.bsky.social"},
                              "record": {"text": "Olá Bluesky", "createdAt": "2026-11-02T10:00:00.000Z"},
                              "likeCount": 5, "repostCount": 1, "replyCount": 0, "quoteCount": 0}},
                ]}),
        ])
        out = soc.social_bluesky_post_feed_public("ana.bsky.social")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["text"], "Olá Bluesky")
        self.assertEqual(out[0]["like_count"], 5)

    def test_telegram_channel_public_rss(self):
        html = ('<div class="tgme_page_title"><span>Canal Teste</span></div>'
                '<div class="tgme_page_description">Descrição do canal</div>'
                '<div class="tgme_page_extra">12345 subscribers</div>')
        soc.FETCH = FakeWeb([("https://t.me/s/canal", html)])
        out = soc.social_telegram_channel_public_rss("canal")
        self.assertTrue(out["found"])
        self.assertEqual(out["title"], "Canal Teste")
        self.assertEqual(out["subscribers"], 12345)
        self.assertEqual(out["feed_url"], "https://t.me/s/canal")

    def test_telegram_channel_public_rss_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_telegram_channel_public_rss("inexistente")
        self.assertFalse(out["found"])

    def test_telegram_channel_post_extract(self):
        html = (
            '<div class="tgme_widget_message" data-post="canal/10">'
            '<div class="tgme_widget_message_text">Primeiro post do canal</div>'
            '<div class="tgme_widget_message_footer"><span class="tgme_widget_message_views">1.2K</span>'
            '<time datetime="2026-11-02T10:00:00+00:00"></time></div></div>'
            '<div class="tgme_widget_message" data-post="canal/11">'
            '<div class="tgme_widget_message_text">Segundo post</div>'
            '<div class="tgme_widget_message_footer"><span class="tgme_widget_message_views">500</span>'
            '<time datetime="2026-11-03T10:00:00+00:00"></time></div></div>'
        )
        soc.FETCH = FakeWeb([("https://t.me/s/canal", html)])
        out = soc.social_telegram_channel_post_extract("canal")
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["text"], "Primeiro post do canal")
        self.assertEqual(out[0]["views"], 1200)
        self.assertEqual(out[1]["views"], 500)

    def test_telegram_channel_post_extract_empty(self):
        soc.FETCH = FakeWeb([])
        self.assertEqual(soc.social_telegram_channel_post_extract("inexistente"), [])

    def test_discord_invite_public_info(self):
        soc.FETCH = FakeWeb([
            ("https://discord.com/api/v10/invites/abc123", {
                "code": "abc123", "type": 0,
                "guild": {"id": "111", "name": "Servidor Teste", "verified": True},
                "channel": {"id": "222", "name": "geral", "type": 0},
                "approximate_member_count": 500, "approximate_presence_count": 42,
                "inviter": {"username": "ana"}, "expires_at": None}),
        ])
        out = soc.social_discord_invite_public_info("abc123")
        self.assertTrue(out["found"])
        self.assertEqual(out["guild_name"], "Servidor Teste")
        self.assertEqual(out["approximate_member_count"], 500)
        self.assertTrue(out["guild_verified"])

    def test_discord_invite_public_info_url(self):
        soc.FETCH = FakeWeb([
            ("https://discord.com/api/v10/invites/abc123", {"code": "abc123", "guild": {"name": "S"}}),
        ])
        out = soc.social_discord_invite_public_info("https://discord.gg/abc123")
        self.assertTrue(out["found"])
        self.assertEqual(out["invite"], "abc123")

    def test_discord_invite_public_info_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_discord_invite_public_info("invalido1")
        self.assertFalse(out["found"])

    def test_discord_invite_public_info_bad_code(self):
        with self.assertRaises(ValidationError):
            soc.social_discord_invite_public_info("código com espaço!")

    def test_instagram_profile_public_meta(self):
        html = ('<html><head><title>Ana (@ana) • Instagram</title>'
                '<meta property="og:title" content="Ana (@ana)">'
                '<meta property="og:description" content="Dev python">'
                '<meta property="og:image" content="https://img.example.com/ana.jpg">'
                '</head></html>')
        soc.FETCH = FakeWeb([("https://www.instagram.com/ana/", html)])
        out = soc.social_instagram_profile_public_meta("ana")
        self.assertTrue(out["found"])
        self.assertEqual(out["description"], "Dev python")
        self.assertEqual(out["profile_image"], "https://img.example.com/ana.jpg")

    def test_instagram_profile_public_meta_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_instagram_profile_public_meta("ninguem")
        self.assertFalse(out["found"])

    def test_tiktok_profile_public_meta(self):
        html = ('<html><head><title>Ana (@ana) | TikTok</title>'
                '<meta property="og:title" content="Ana (@ana)">'
                '<meta property="og:description" content="Vídeos de tecnologia">'
                '</head></html>')
        soc.FETCH = FakeWeb([("https://www.tiktok.com/@ana", html)])
        out = soc.social_tiktok_profile_public_meta("ana")
        self.assertTrue(out["found"])
        self.assertEqual(out["description"], "Vídeos de tecnologia")

    def test_tiktok_profile_public_meta_not_found(self):
        soc.FETCH = FakeWeb([])
        out = soc.social_tiktok_profile_public_meta("ninguem")
        self.assertFalse(out["found"])


class ErrorHandlingTest(unittest.TestCase):
    def test_network_error_on_500(self):
        soc.FETCH = FakeWeb([
            ("https://www.reddit.com/user/ana/submitted.json", result("https://www.reddit.com/user/ana/submitted.json", {}, status=500)),
        ])
        try:
            with self.assertRaises(NetworkError):
                soc.social_reddit_subreddit_activity("ana")
        finally:
            soc.FETCH = soc.net.fetch

    def test_invalid_posts_type(self):
        with self.assertRaises(ValidationError):
            soc.social_hashtag_profile("não é lista")

    def test_invalid_limit(self):
        with self.assertRaises(ValidationError):
            soc.social_hashtag_profile([], top_n=0)

    def test_rss_with_dtd_refused(self):
        soc.FETCH = FakeWeb([
            ("https://medium.com/feed/@ana", b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY x "y">]><rss></rss>'),
        ])
        try:
            with self.assertRaises(NetworkError):
                soc.social_medium_author_public_rss("ana")
        finally:
            soc.FETCH = soc.net.fetch


if __name__ == "__main__":
    unittest.main()
