"""Testes dos conectores OSINT de imagens e vídeo — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_media.FETCH`` trocado por stub). O HTML
do IQDB e do Ascii2D é sintético, no formato que os sites devolvem.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_media as media
from garbage_intel.net import FetchResult, NetworkError

IMAGE_URL = "https://example.com/screenshot.jpg"
IMAGE_URL_2 = "https://example.com/arte.png"
ALL_KEYS = {"SAUCENAO_API_KEY": "test-saucenao-key"}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta, ou um callable que levanta
    ``NetworkError``. URLs sem rota devolvem 404.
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


class _MediaTestCase(unittest.TestCase):
    """Base: instala o stub, a chave de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = media.FETCH
        self.stub = _StubFetch(self.routes)
        media.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        media.FETCH = self._orig_fetch


# --- Fixtures ---------------------------------------------------------------

TRACEMOE_PAYLOAD = {
    "frameCount": 1234,
    "error": "",
    "result": [
        {"anilist": 1, "filename": "[HorribleSubs] Cowboy Bebop - 01 [720p].mkv",
         "episode": 1, "from": 123.45, "to": 125.0, "similarity": 0.95,
         "video": "https://media.trace.moe/video/1/abc.mp4?t=123.45",
         "image": "https://media.trace.moe/image/1/abc.jpg"},
        {"anilist": 2, "filename": "[HorribleSubs] Cowboy Bebop - 02 [720p].mkv",
         "episode": 2, "from": 3723.0, "to": 3725.5, "similarity": 0.80,
         "video": "https://media.trace.moe/video/2/def.mp4?t=3723",
         "image": "https://media.trace.moe/image/2/def.jpg"},
    ],
}

SAUCENAO_PAYLOAD = {
    "header": {"user_id": "123", "account_type": "0", "short_limit": "4",
               "long_limit": "100", "short_remaining": 3, "long_remaining": 99,
               "status": 0, "results_requested": 6, "results_returned": 2},
    "results": [
        {"header": {"similarity": "95.50",
                    "thumbnail": "https://img.saucenao.com/thumb1.jpg",
                    "index_id": 5, "index_name": "pixiv"},
         "data": {"ext_urls": ["https://www.pixiv.net/artworks/123"],
                  "title": "Arte Teste", "pixiv_id": 123,
                  "member_name": "Autor Teste", "member_id": 456}},
        {"header": {"similarity": "87.25",
                    "thumbnail": "https://img.saucenao.com/thumb2.jpg",
                    "index_id": 9, "index_name": "danbooru"},
         "data": {"ext_urls": ["https://danbooru.donmai.us/posts/789"],
                  "danbooru_id": 789, "creator": "outro_autor"}},
    ],
}

IQDB_HTML = """<html><body>
<div id="pages">1</div>
<table>
<tr><td class="image"><a href="https://danbooru.donmai.us/posts/123"><img src="https://iqdb.org/thumb1.jpg"></a></td>
<td><a href="https://danbooru.donmai.us/posts/123">Danbooru</a><br>95% similar<br>1024x768</td></tr>
<tr><td class="image"><a href="https://konachan.com/post/show/456"><img src="https://iqdb.org/thumb2.jpg"></a></td>
<td><a href="https://konachan.com/post/show/456">Konachan</a><br>87.5% similar<br>800x600</td></tr>
</table>
<p>Your image</p>
</body></html>"""

IQDB_NO_MATCH_HTML = """<html><body>
<p>No relevant matches found.</p>
<p>Your image</p>
</body></html>"""

ASCII2D_HTML = """<html><body>
<div class="row item-box"><div class="image-box col-xs-12 col-sm-3 col-md-2"><a href="https://ascii2d.net/search/bovw/abc"><img src="https://ascii2d.net/thumb1.jpg"></a></div><div class="detail-box col-xs-12 col-sm-9 col-md-10"><h6><a href="https://ascii2d.net/search/bovw/abc">Título da arte</a></h6><small>pixiv</small><div class="external"><a href="https://www.pixiv.net/artworks/123">pixiv</a> <a href="https://twitter.com/autor/status/1">twitter</a></div></div></div>
<div class="row item-box"><div class="image-box col-xs-12 col-sm-3 col-md-2"><a href="https://ascii2d.net/search/bovw/def"><img src="https://ascii2d.net/thumb2.jpg"></a></div><div class="detail-box col-xs-12 col-sm-9 col-md-10"><h6><a href="https://ascii2d.net/search/bovw/def">Outra arte</a></h6><small>twitter</small><div class="external"><a href="https://twitter.com/autor/status/2">twitter</a></div></div></div>
</body></html>"""

ASCII2D_NO_MATCH_HTML = """<html><body>
<p>検索結果が見つかりませんでした</p>
</body></html>"""


# --- Auxiliares -------------------------------------------------------------

class TestHelpers(unittest.TestCase):
    def test_require_image_url_aceita_http_e_https(self):
        self.assertEqual(media._require_image_url(IMAGE_URL), IMAGE_URL)
        self.assertEqual(
            media._require_image_url("http://example.com/a.png"),
            "http://example.com/a.png",
        )

    def test_require_image_url_rejeita_sem_esquema_e_local(self):
        for bad in ("", "   ", "example.com/a.jpg", "ftp://example.com/a.jpg",
                    "https://", "javascript:alert(1)"):
            with self.assertRaises(ValidationError, msg=bad):
                media._require_image_url(bad)

    def test_require_image_bytes(self):
        self.assertEqual(media._require_image_bytes(b"abc"), b"abc")
        self.assertEqual(media._require_image_bytes(bytearray(b"abc")), b"abc")
        for bad in (b"", bytearray(), "texto", None, 123):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                media._require_image_bytes(bad)

    def test_require_image_bytes_grande_demais(self):
        with self.assertRaises(ValidationError):
            media._require_image_bytes(b"x" * (10 * 1024 * 1024 + 1))

    def test_format_timestamp(self):
        self.assertEqual(media._format_timestamp(125), "02:05")
        self.assertEqual(media._format_timestamp(3723), "01:02:03")
        self.assertEqual(media._format_timestamp(0), "00:00")
        self.assertIsNone(media._format_timestamp(None))
        self.assertIsNone(media._format_timestamp(-5))

    def test_multipart_body(self):
        body, content_type = media._multipart_body(
            [("url", IMAGE_URL)],
            [("file", "a.jpg", b"dados", "image/jpeg")],
        )
        self.assertIn("multipart/form-data; boundary=", content_type)
        self.assertIn(b'name="url"', body)
        self.assertIn(IMAGE_URL.encode(), body)
        self.assertIn(b'filename="a.jpg"', body)
        self.assertIn(b"dados", body)
        self.assertIn(b"Content-Type: image/jpeg", body)

    def test_image_content_type(self):
        self.assertEqual(media._image_content_type("a.png"), "image/png")
        self.assertEqual(media._image_content_type("a.gif"), "image/gif")
        self.assertEqual(media._image_content_type("a.webp"), "image/webp")
        self.assertEqual(media._image_content_type("a.jpg"), "image/jpeg")
        self.assertEqual(media._image_content_type("a.JPEG"), "image/jpeg")


# --- trace.moe --------------------------------------------------------------

class TestTracemoe(_MediaTestCase):
    routes = {"https://api.trace.moe/search": (200, TRACEMOE_PAYLOAD, {})}

    def test_search_sucesso(self):
        result = media.tracemoe_search(IMAGE_URL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "tracemoe")
        self.assertTrue(result["found"])
        self.assertEqual(len(result["matches"]), 2)
        first = result["matches"][0]
        self.assertEqual(first["anilist_id"], 1)
        self.assertEqual(first["episode"], 1)
        self.assertEqual(first["from_seconds"], 123.45)
        self.assertEqual(first["from_time"], "02:03")
        self.assertEqual(first["to_time"], "02:05")
        self.assertEqual(first["similarity"], 0.95)
        self.assertEqual(result["frame_count"], 1234)
        self.assertIn("rate_limit", result)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.trace.moe", kwargs["allowed_hosts"])
        self.assertIn("url=https%3A%2F%2Fexample.com%2Fscreenshot.jpg", url)

    def test_search_segundo_resultado_hora(self):
        result = media.tracemoe_search(IMAGE_URL)
        second = result["matches"][1]
        self.assertEqual(second["from_time"], "01:02:03")

    def test_search_limit_corta_resultados(self):
        result = media.tracemoe_search(IMAGE_URL, limit=1)
        self.assertEqual(len(result["matches"]), 1)

    def test_search_url_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            media.tracemoe_search("nao-e-url")

    def test_search_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            media.tracemoe_search(IMAGE_URL, limit=0)
        with self.assertRaises(ValidationError):
            media.tracemoe_search(IMAGE_URL, limit=11)

    def test_upload_sucesso_e_multipart(self):
        result = media.tracemoe_search_upload(b"\xff\xd8\xff\xe0" + b"x" * 100,
                                              filename="foto.jpg")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["filename"], "foto.jpg")
        url, kwargs = self.stub.calls[-1]
        self.assertEqual(kwargs["method"], "POST")
        self.assertIn("multipart/form-data", kwargs["headers"]["Content-Type"])
        self.assertIn(b'filename="foto.jpg"', kwargs["body"])
        self.assertIn(b"Content-Type: image/jpeg", kwargs["body"])

    def test_upload_bytes_vazios_levanta(self):
        with self.assertRaises(ValidationError):
            media.tracemoe_search_upload(b"")

    def test_upload_nome_padrao(self):
        result = media.tracemoe_search_upload(b"dados", filename="   ")
        self.assertTrue(result["ok"])
        self.assertEqual(result["filename"], "image.jpg")


class TestTracemoeNoResult(_MediaTestCase):
    routes = {"https://api.trace.moe/search": (
        200, {"frameCount": 0, "error": "", "result": []}, {},
    )}

    def test_sem_resultado_vira_found_false(self):
        result = media.tracemoe_search(IMAGE_URL)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["matches"], [])


class TestTracemoeApiError(_MediaTestCase):
    routes = {"https://api.trace.moe/search": (
        200, {"frameCount": 0, "error": "Search quota exceeded", "result": []}, {},
    )}

    def test_erro_quota_nao_levanta_e_marca_rate_limited(self):
        result = media.tracemoe_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertIn("quota", result["error"].lower())


class TestTracemoeRateLimit(_MediaTestCase):
    routes = {"https://api.trace.moe/search": (
        429, {"error": "too many requests"}, {"retry-after": "60"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = media.tracemoe_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


class TestTracemoeInvalidJson(_MediaTestCase):
    routes = {"https://api.trace.moe/search": (200, b"isto nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = media.tracemoe_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


class TestTracemoeNetworkError(_MediaTestCase):
    def _raise(url: str):
        raise NetworkError("conexão recusada")

    routes = {"https://api.trace.moe/search": _raise}

    def test_erro_de_rede_nao_levanta(self):
        result = media.tracemoe_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertIn("falha de rede", result["error"])


# --- SauceNAO ---------------------------------------------------------------

class TestSaucenao(_MediaTestCase):
    routes = {"https://saucenao.com/search.php": (200, SAUCENAO_PAYLOAD, {})}

    def test_search_sucesso(self):
        result = media.saucenao_search(IMAGE_URL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "saucenao")
        self.assertTrue(result["found"])
        self.assertEqual(len(result["matches"]), 2)
        first = result["matches"][0]
        self.assertEqual(first["similarity"], 95.5)
        self.assertEqual(first["index_name"], "pixiv")
        self.assertEqual(first["index_id"], 5)
        self.assertEqual(first["title"], "Arte Teste")
        self.assertEqual(first["author"], "Autor Teste")
        self.assertEqual(first["source_ids"], {"pixiv_id": 123, "member_id": 456})
        self.assertEqual(first["ext_urls"], ["https://www.pixiv.net/artworks/123"])
        self.assertEqual(result["quota"]["long_remaining"], 99)
        self.assertEqual(result["quota"]["short_remaining"], 3)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("saucenao.com", kwargs["allowed_hosts"])
        self.assertIn("output_type=2", url)
        self.assertIn("api_key=test-saucenao-key", url)
        self.assertIn("numres=6", url)

    def test_segundo_resultado_danbooru(self):
        result = media.saucenao_search(IMAGE_URL)
        second = result["matches"][1]
        self.assertEqual(second["index_name"], "danbooru")
        self.assertEqual(second["source_ids"], {"danbooru_id": 789})
        self.assertEqual(second["author"], "outro_autor")

    def test_limit_e_numres(self):
        media.saucenao_search(IMAGE_URL, limit=16)
        self.assertIn("numres=16", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"SAUCENAO_API_KEY": ""}):
            result = media.saucenao_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertIn("SAUCENAO_API_KEY", result["error"])

    def test_url_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            media.saucenao_search("notaurl")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            media.saucenao_search(IMAGE_URL, limit=17)
        with self.assertRaises(ValidationError):
            media.saucenao_search(IMAGE_URL, limit=0)


class TestSaucenaoShortLimit(_MediaTestCase):
    routes = {"https://saucenao.com/search.php": (
        200, {"header": {"status": -5, "results_requested": 0,
                         "results_returned": 0}, "results": []}, {},
    )}

    def test_status_menos5_e_rate_limited_com_retry_30(self):
        result = media.saucenao_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertIn("curto prazo", result["error"])


class TestSaucenaoDailyLimit(_MediaTestCase):
    routes = {"https://saucenao.com/search.php": (
        200, {"header": {"status": -4, "results_requested": 0,
                         "results_returned": 0}, "results": []}, {},
    )}

    def test_status_menos4_e_rate_limited_sem_retry(self):
        result = media.saucenao_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertIsNone(result["retry_after"])
        self.assertIn("diário", result["error"])


class TestSaucenaoBadKey(_MediaTestCase):
    routes = {"https://saucenao.com/search.php": (
        200, {"header": {"status": -1, "results_requested": 0,
                         "results_returned": 0}, "results": []}, {},
    )}

    def test_status_menos1_nao_e_rate_limited(self):
        result = media.saucenao_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertFalse(result["rate_limited"])
        self.assertIn("inválida", result["error"])


class TestSaucenaoHttpError(_MediaTestCase):
    routes = {"https://saucenao.com/search.php": (403, {"error": "forbidden"}, {})}

    def test_403_nao_levanta(self):
        result = media.saucenao_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- IQDB -------------------------------------------------------------------

class TestIqdb(_MediaTestCase):
    routes = {"https://iqdb.org/": (200, IQDB_HTML, {})}

    def test_search_sucesso(self):
        result = media.iqdb_search(IMAGE_URL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "iqdb")
        self.assertTrue(result["found"])
        self.assertEqual(len(result["matches"]), 2)
        first = result["matches"][0]
        self.assertEqual(first["similarity"], 95.0)
        self.assertEqual(first["service"], "danbooru")
        self.assertEqual(first["post_url"], "https://danbooru.donmai.us/posts/123")
        self.assertEqual(first["thumbnail_url"], "https://iqdb.org/thumb1.jpg")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("iqdb.org", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        self.assertIn("multipart/form-data", kwargs["headers"]["Content-Type"])
        self.assertIn(b'name="url"', kwargs["body"])
        self.assertIn(IMAGE_URL.encode(), kwargs["body"])
        self.assertIn(b'name="service[]"', kwargs["body"])

    def test_segundo_resultado_konachan(self):
        result = media.iqdb_search(IMAGE_URL)
        second = result["matches"][1]
        self.assertEqual(second["similarity"], 87.5)
        self.assertEqual(second["service"], "konachan")

    def test_limit_corta_resultados(self):
        result = media.iqdb_search(IMAGE_URL, limit=1)
        self.assertEqual(len(result["matches"]), 1)

    def test_url_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            media.iqdb_search("notaurl")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            media.iqdb_search(IMAGE_URL, limit=0)


class TestIqdbNoMatch(_MediaTestCase):
    routes = {"https://iqdb.org/": (200, IQDB_NO_MATCH_HTML, {})}

    def test_sem_resultado_vira_found_false(self):
        result = media.iqdb_search(IMAGE_URL)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["matches"], [])


class TestIqdbLayoutChanged(_MediaTestCase):
    routes = {"https://iqdb.org/": (200, "<html><body><p>hello world</p></body></html>", {})}

    def test_html_irreconhecivel_nao_levanta_e_avisa_layout(self):
        result = media.iqdb_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertIn("layout", result["error"])


class TestIqdbHttpError(_MediaTestCase):
    routes = {"https://iqdb.org/": (500, "erro interno", {})}

    def test_500_nao_levanta(self):
        result = media.iqdb_search(IMAGE_URL)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- Ascii2D ----------------------------------------------------------------

class TestAscii2d(_MediaTestCase):
    routes = {"https://ascii2d.net/search/url/": (200, ASCII2D_HTML, {})}

    def test_search_sucesso(self):
        result = media.ascii2d_search(IMAGE_URL_2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "ascii2d")
        self.assertTrue(result["found"])
        self.assertEqual(len(result["matches"]), 2)
        first = result["matches"][0]
        self.assertEqual(first["title"], "Título da arte")
        self.assertEqual(first["detail_url"], "https://ascii2d.net/search/bovw/abc")
        self.assertEqual(first["source"], "pixiv")
        self.assertEqual(first["ext_urls"], ["https://www.pixiv.net/artworks/123",
                                             "https://twitter.com/autor/status/1"])
        self.assertEqual(first["thumbnail_url"], "https://ascii2d.net/thumb1.jpg")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("ascii2d.net", kwargs["allowed_hosts"])
        self.assertIn("search/url/https%3A%2F%2Fexample.com%2Farte.png", url)

    def test_segundo_resultado(self):
        result = media.ascii2d_search(IMAGE_URL_2)
        second = result["matches"][1]
        self.assertEqual(second["title"], "Outra arte")
        self.assertEqual(second["source"], "twitter")
        self.assertEqual(second["ext_urls"], ["https://twitter.com/autor/status/2"])

    def test_limit_corta_resultados(self):
        result = media.ascii2d_search(IMAGE_URL_2, limit=1)
        self.assertEqual(len(result["matches"]), 1)

    def test_url_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            media.ascii2d_search("notaurl")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            media.ascii2d_search(IMAGE_URL_2, limit=101)


class TestAscii2dNoMatch(_MediaTestCase):
    routes = {"https://ascii2d.net/search/url/": (200, ASCII2D_NO_MATCH_HTML, {})}

    def test_sem_resultado_vira_found_false(self):
        result = media.ascii2d_search(IMAGE_URL_2)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["matches"], [])


class TestAscii2dLayoutChanged(_MediaTestCase):
    routes = {"https://ascii2d.net/search/url/": (
        200, "<html><body><p>pagina qualquer</p></body></html>", {},
    )}

    def test_html_irreconhecivel_nao_levanta_e_avisa_layout(self):
        result = media.ascii2d_search(IMAGE_URL_2)
        self.assertFalse(result["ok"])
        self.assertIn("layout", result["error"])


class TestAscii2dNotFound(_MediaTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = media.ascii2d_search(IMAGE_URL_2)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in media.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(media.__all__))
        self.assertEqual(len(media.SOURCES), 4)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in media.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(media, name)), name)

    def test_fontes_sem_chave_e_com_chave_marcadas(self):
        for key in ("tracemoe", "iqdb", "ascii2d"):
            self.assertFalse(media.SOURCES[key]["needs_key"], key)
        self.assertTrue(media.SOURCES["saucenao"]["needs_key"])

    def test_not_linked_vazio(self):
        self.assertEqual(media.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
