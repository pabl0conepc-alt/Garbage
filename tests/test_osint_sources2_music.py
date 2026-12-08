"""Testes dos conectores OSINT de música — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_music.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_music as music
from garbage_intel.net import FetchResult

MBID = "b10bbbfc-cf9e-42e0-be51-e2d5e5f6a93a"
MBID_RELEASE = "c20cccfd-d0af-53f1-cf62-f3e6f6a7b84b"
STATION_UUID = "d30ddd0e-e1b0-64a2-d073-04f7f7b8c95c"

ALL_KEYS = {
    "DISCOGS_TOKEN": "test-discogs-token",
    "THEAUDIODB_API_KEY": "test-audiodb-key",
}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta. URLs sem rota devolvem 404.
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


class _MusicTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = music.FETCH
        self.stub = _StubFetch(self.routes)
        music.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        music.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_mbid_valido(self):
        self.assertEqual(music._require_mbid(MBID), MBID)

    def test_mbid_invalido_levanta(self):
        for bad in ("", "   ", "nao-e-uuid", "b10bbbfc-cf9e-42e0-be51",
                    "g10bbbfc-cf9e-42e0-be51-e2d5e5f6a93a"):
            with self.assertRaises(ValidationError, msg=bad):
                music._require_mbid(bad)

    def test_int_id_valido_e_invalido(self):
        self.assertEqual(music._require_int_id(42, "id"), 42)
        for bad in (0, -1, "42", 4.5, True, None):
            with self.assertRaises(ValidationError, msg=str(bad)):
                music._require_int_id(bad, "id")

    def test_duracao_valida_e_invalida(self):
        self.assertIsNone(music._require_duration(None))
        self.assertEqual(music._require_duration(233), 233)
        for bad in (0, 3601, "233", True):
            with self.assertRaises(ValidationError, msg=str(bad)):
                music._require_duration(bad)

    def test_limite_valido_e_invalido(self):
        self.assertEqual(music._require_limit(50), 50)
        for bad in (0, 101, "10", True):
            with self.assertRaises(ValidationError, msg=str(bad)):
                music._require_limit(bad)


# --- MusicBrainz ------------------------------------------------------------

def _musicbrainz_dispatch(url: str):
    if "/artist/?query=" in url:
        return 200, {"count": 1, "artists": [
            {"id": MBID, "name": "Artista Teste", "sort-name": "Teste, Artista",
             "type": "Group", "country": "BR",
             "area": {"name": "Brasil"},
             "life-span": {"begin": "2001", "ended": False},
             "score": 100,
             "tags": [{"name": "rock"}], "aliases": [{"name": "AT"}]},
        ]}, {}
    if "/recording/?query=" in url:
        return 200, {"recordings": [
            {"id": MBID, "title": "Faixa Teste", "length": 233000,
             "isrcs": ["BRABC1234567"], "score": 99,
             "artist-credit": [{"name": "Artista Teste"}],
             "releases": [{"id": MBID_RELEASE, "title": "Disco Teste",
                          "date": "2020-01-01", "country": "BR"}]},
        ]}, {}
    if "/release/?artist=" in url:
        return 200, {"releases": [
            {"id": MBID_RELEASE, "title": "Disco Teste", "status": "Official",
             "date": "2020-01-01", "country": "BR", "barcode": "1234567890123",
             "release-group": {"id": MBID, "title": "Disco Teste",
                              "primary-type": "Album"}},
        ]}, {}
    if f"/release/{MBID_RELEASE}" in url:
        return 200, {"id": MBID_RELEASE, "title": "Disco Teste",
                     "status": "Official", "date": "2020-01-01", "country": "BR",
                     "barcode": "1234567890123",
                     "label-info": [{"catalog-number": "CAT-1",
                                     "label": {"id": MBID, "name": "Selo Teste"}}],
                     "media": [{"tracks": [
                         {"position": 1, "number": "1", "title": "Faixa 1",
                          "length": 180000,
                          "recording": {"id": MBID}}]}]}, {}
    if f"/artist/{MBID}" in url:
        return 200, {"id": MBID, "name": "Artista Teste", "type": "Group",
                     "country": "BR", "area": {"name": "Brasil"},
                     "life-span": {"begin": "2001", "ended": False},
                     "tags": [{"name": "rock"}], "aliases": [],
                     "relations": [{"type": "official homepage",
                                    "direction": "forward",
                                    "url": {"resource": "https://example.com"}}]}, {}
    return 200, {}, {}


class TestMusicBrainz(_MusicTestCase):
    routes = {"https://musicbrainz.org/ws/2/": _musicbrainz_dispatch}

    def test_search_artist_sucesso(self):
        result = music.musicbrainz_search_artist("Artista Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "musicbrainz")
        self.assertEqual(len(result["artists"]), 1)
        self.assertEqual(result["artists"][0]["mbid"], MBID)
        self.assertEqual(result["artists"][0]["country"], "BR")
        self.assertEqual(result["artists"][0]["tags"], ["rock"])
        self.assertIn("rate_limit", result)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("musicbrainz.org", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["User-Agent"], music._USER_AGENT)

    def test_artist_sucesso(self):
        result = music.musicbrainz_artist(MBID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "Artista Teste")
        self.assertEqual(result["relations"][0]["url"], "https://example.com")

    def test_releases_sucesso(self):
        result = music.musicbrainz_releases(MBID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["releases"][0]["title"], "Disco Teste")
        self.assertEqual(result["releases"][0]["barcode"], "1234567890123")

    def test_release_sucesso(self):
        result = music.musicbrainz_release(MBID_RELEASE)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["tracks"][0]["title"], "Faixa 1")
        self.assertEqual(result["labels"][0]["catalog_number"], "CAT-1")

    def test_search_recording_sucesso(self):
        result = music.musicbrainz_search_recording("Faixa Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["recordings"][0]["isrcs"], ["BRABC1234567"])
        self.assertEqual(result["recordings"][0]["length_ms"], 233000)

    def test_mbid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.musicbrainz_artist("nao-e-mbid")
        with self.assertRaises(ValidationError):
            music.musicbrainz_releases("nao-e-mbid")

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            music.musicbrainz_search_artist("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.musicbrainz_search_artist("x", limit=0)


class TestMusicBrainzNotFound(_MusicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = music.musicbrainz_artist(MBID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestMusicBrainzRateLimit(_MusicTestCase):
    routes = {"https://musicbrainz.org/ws/2/": (
        503, {"error": "slow down"}, {"retry-after": "2"},
    )}

    def test_503_vira_rate_limited(self):
        result = music.musicbrainz_search_artist("x")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["status"], 503)
        self.assertEqual(result["retry_after"], "2")


class TestMusicBrainzInvalidJson(_MusicTestCase):
    routes = {"https://musicbrainz.org/ws/2/": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = music.musicbrainz_search_artist("x")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Discogs ----------------------------------------------------------------

def _discogs_dispatch(url: str):
    if "/database/search" in url:
        return 200, {"pagination": {"items": 1}, "results": [
            {"id": 123, "type": "release", "title": "Artista - Disco",
             "year": 2020, "country": "BR", "genre": ["Rock"],
             "style": ["Indie"], "label": ["Selo Teste"],
             "thumb": "https://example.com/thumb.jpg",
             "uri": "/releases/123"},
        ]}, {}
    if "/releases/123" in url:
        return 200, {"id": 123, "title": "Disco", "year": 2020,
                     "country": "BR", "released": "2020-01-01",
                     "artists": [{"id": 7, "name": "Artista Teste",
                                  "role": "", "join": ""}],
                     "labels": [{"id": 9, "name": "Selo Teste", "catno": "CAT-1"}],
                     "genres": ["Rock"], "styles": ["Indie"],
                     "formats": [{"name": "Vinyl"}],
                     "tracklist": [{"position": "A1", "title": "Faixa 1",
                                    "duration": "3:00", "type_": "track"}],
                     "uri": "https://www.discogs.com/release/123"}, {}
    if "/artists/7" in url:
        return 200, {"id": 7, "name": "Artista Teste", "realname": "Nome Real",
                     "profile": "Perfil.", "aliases": [{"name": "AT"}],
                     "groups": [{"name": "Banda X"}],
                     "urls": ["https://example.com"],
                     "uri": "https://www.discogs.com/artist/7"}, {}
    if "/labels/9" in url:
        return 200, {"id": 9, "name": "Selo Teste", "profile": "Selo.",
                     "parent_label": {"name": "Selo Pai"},
                     "sublabels": [{"name": "Sub Selo"}],
                     "urls": [], "uri": "https://www.discogs.com/label/9"}, {}
    if "/marketplace/price_suggestions/123" in url:
        return 200, {"Mint (M)": {"value": 50.0, "currency": "USD"},
                     "Near Mint (NM or M-)": {"value": 30.0, "currency": "USD"},
                     "Very Good Plus (VG+)": {"value": 20.0, "currency": "USD"}}, {}
    return 200, {}, {}


class TestDiscogs(_MusicTestCase):
    routes = {"https://api.discogs.com/": _discogs_dispatch}

    def test_search_sucesso(self):
        result = music.discogs_search("Disco")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "discogs")
        self.assertEqual(result["results"][0]["title"], "Artista - Disco")
        self.assertEqual(result["total_items"], 1)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.discogs.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"],
                         "Discogs token=test-discogs-token")

    def test_search_tipo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.discogs_search("x", search_type="usuario")

    def test_release_sucesso(self):
        result = music.discogs_release(123)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["artists"][0]["name"], "Artista Teste")
        self.assertEqual(result["tracklist"][0]["position"], "A1")
        self.assertEqual(result["formats"], ["Vinyl"])

    def test_artist_sucesso(self):
        result = music.discogs_artist(7)
        self.assertTrue(result["ok"])
        self.assertEqual(result["real_name"], "Nome Real")
        self.assertEqual(result["aliases"], ["AT"])

    def test_label_sucesso(self):
        result = music.discogs_label(9)
        self.assertTrue(result["ok"])
        self.assertEqual(result["parent_label"], "Selo Pai")
        self.assertEqual(result["sublabels"], ["Sub Selo"])

    def test_price_suggestions_sucesso(self):
        result = music.discogs_price_suggestions(123)
        self.assertTrue(result["ok"])
        self.assertEqual(result["prices"]["Mint (M)"], 50.0)
        self.assertEqual(result["currency"], "USD")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.discogs_release(0)
        with self.assertRaises(ValidationError):
            music.discogs_artist("7")

    def test_search_sem_token(self):
        with mock.patch.dict(os.environ, {"DISCOGS_TOKEN": ""}):
            result = music.discogs_search("Disco")
        self.assertFalse(result["ok"])
        self.assertIn("DISCOGS_TOKEN", result["error"])

    def test_price_sem_token(self):
        with mock.patch.dict(os.environ, {"DISCOGS_TOKEN": ""}):
            result = music.discogs_price_suggestions(123)
        self.assertFalse(result["ok"])
        self.assertIn("DISCOGS_TOKEN", result["error"])

    def test_release_sem_token_funciona(self):
        # Lookups por ID não precisam de token.
        with mock.patch.dict(os.environ, {"DISCOGS_TOKEN": ""}):
            result = music.discogs_release(123)
        self.assertTrue(result["ok"])


class TestDiscogsNotFound(_MusicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = music.discogs_release(999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestDiscogsRateLimit(_MusicTestCase):
    routes = {"https://api.discogs.com/": (
        429, {"message": "rate limit"}, {"retry-after": "60"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = music.discogs_release(123)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


# --- ListenBrainz -----------------------------------------------------------

def _listenbrainz_dispatch(url: str):
    if "/listens" in url:
        return 200, {"payload": {"listens": [
            {"listened_at": 1700000000,
             "track_metadata": {"artist_name": "Artista Teste",
                                "track_name": "Faixa Teste",
                                "release_name": "Disco Teste",
                                "additional_info": {"artist_mbids": [MBID],
                                                    "recording_mbid": MBID}}},
        ]}}, {}
    if "/artists" in url:
        return 200, {"payload": {"artists": [
            {"artist_name": "Artista Teste", "listen_count": 42,
             "artist_mbid": MBID},
        ]}}, {}
    if "/recordings" in url:
        return 200, {"payload": {"recordings": [
            {"recording_name": "Faixa Teste", "listen_count": 17,
             "recording_mbid": MBID},
        ]}}, {}
    return 200, {}, {}


class TestListenBrainz(_MusicTestCase):
    routes = {"https://api.listenbrainz.org/1/": _listenbrainz_dispatch}

    def test_user_listens_sucesso(self):
        result = music.listenbrainz_user_listens("usuario_teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "listenbrainz")
        self.assertEqual(result["listens"][0]["artist"], "Artista Teste")
        self.assertEqual(result["listens"][0]["listened_at"], 1700000000)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.listenbrainz.org", kwargs["allowed_hosts"])

    def test_user_top_artists_sucesso(self):
        result = music.listenbrainz_user_top_artists("usuario_teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["items"][0]["listen_count"], 42)
        self.assertEqual(result["items"][0]["mbid"], MBID)
        self.assertEqual(result["username"], "usuario_teste")

    def test_user_top_recordings_sucesso(self):
        result = music.listenbrainz_user_top_recordings("usuario_teste",
                                                        range_name="this_week")
        self.assertTrue(result["ok"])
        self.assertEqual(result["items"][0]["name"], "Faixa Teste")
        self.assertIn("range=this_week", self.stub.calls[-1][0])

    def test_sitewide_top_artists_sucesso(self):
        result = music.listenbrainz_sitewide_top_artists()
        self.assertTrue(result["ok"])
        self.assertEqual(result["items"][0]["name"], "Artista Teste")
        self.assertNotIn("username", result)

    def test_intervalo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.listenbrainz_user_top_artists("u", range_name="ontem")
        with self.assertRaises(ValidationError):
            music.listenbrainz_sitewide_top_artists(range_name="sempre")

    def test_usuario_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            music.listenbrainz_user_listens("   ")


class TestListenBrainzNotFound(_MusicTestCase):
    routes = {}

    def test_404_vira_lista_vazia(self):
        result = music.listenbrainz_user_listens("ninguem")
        self.assertTrue(result["ok"])
        self.assertEqual(result["listens"], [])


# --- Cover Art Archive ------------------------------------------------------

class TestCoverArt(_MusicTestCase):
    routes = {
        f"https://coverartarchive.org/release/{MBID}": (
            200, {"release": f"https://musicbrainz.org/release/{MBID}",
                  "images": [
                      {"front": True, "back": False,
                       "image": "https://coverartarchive.org/front.jpg",
                       "thumbnails": {"small": "https://coverartarchive.org/s.jpg",
                                      "large": "https://coverartarchive.org/l.jpg"},
                       "types": ["Front"], "approved": True},
                  ]}, {},
        ),
        f"https://coverartarchive.org/release-group/{MBID}": (
            200, {"release": f"https://musicbrainz.org/release/{MBID}",
                  "images": [
                      {"front": True, "back": False,
                       "image": "https://coverartarchive.org/front2.jpg",
                       "thumbnails": {"small": "https://coverartarchive.org/s2.jpg",
                                      "large": "https://coverartarchive.org/l2.jpg"},
                       "types": ["Front"], "approved": True},
                  ]}, {},
        ),
    }

    def test_release_sucesso(self):
        result = music.coverart_release(MBID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "coverartarchive")
        self.assertTrue(result["found"])
        self.assertEqual(result["images"][0]["image"],
                         "https://coverartarchive.org/front.jpg")
        self.assertTrue(result["images"][0]["front"])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("coverartarchive.org", kwargs["allowed_hosts"])

    def test_release_group_sucesso(self):
        result = music.coverart_release_group(MBID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["images"][0]["small"],
                         "https://coverartarchive.org/s2.jpg")

    def test_mbid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.coverart_release("x")


class TestCoverArtNotFound(_MusicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = music.coverart_release(MBID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- TheAudioDB -------------------------------------------------------------

def _theaudiodb_dispatch(url: str):
    if "search.php" in url:
        return 200, {"artists": [
            {"idArtist": "111", "strArtist": "Artista Teste",
             "strLabel": "Selo Teste", "strGenre": "Rock", "strStyle": "Indie",
             "strCountry": "Brasil", "intFormedYear": "2001",
             "strBiographyEN": "Bio.", "strWebsite": "example.com",
             "strFacebook": "fb", "strTwitter": "tw",
             "strArtistThumb": "https://example.com/thumb.jpg",
             "strArtistLogo": "https://example.com/logo.png",
             "strArtistFanart": "https://example.com/fanart.jpg"},
        ]}, {}
    if "artist.php" in url:
        return 200, {"artists": [
            {"idArtist": "111", "strArtist": "Artista Teste",
             "strGenre": "Rock", "strCountry": "Brasil",
             "intFormedYear": "2001", "strBiographyEN": "Bio.",
             "strWebsite": None, "strFacebook": None, "strTwitter": None,
             "strArtistThumb": None, "strArtistLogo": None,
             "strArtistFanart": None, "strLabel": None, "strStyle": None},
        ]}, {}
    if "album.php" in url:
        return 200, {"album": [
            {"idAlbum": "222", "strAlbum": "Disco Teste",
             "intYearReleased": "2020", "strGenre": "Rock", "strStyle": "Indie",
             "strLabel": "Selo Teste", "strDescriptionEN": "Desc.",
             "strAlbumThumb": "https://example.com/album.jpg", "intScore": "4.5"},
        ]}, {}
    if "searchtrack.php" in url:
        return 200, {"track": [
            {"idTrack": "333", "strTrack": "Faixa Teste",
             "strAlbum": "Disco Teste", "strArtist": "Artista Teste",
             "strGenre": "Rock", "intDuration": "233000",
             "strMusicVid": "https://example.com/vid",
             "strTrackThumb": "https://example.com/track.jpg"},
        ]}, {}
    if "discography.php" in url:
        return 200, {"album": [
            {"strAlbum": "Disco Teste", "intYearReleased": "2020"},
            {"strAlbum": "Disco 2", "intYearReleased": "2022"},
        ]}, {}
    return 200, {}, {}


class TestTheAudioDB(_MusicTestCase):
    routes = {"https://www.theaudiodb.com/api/v1/json/": _theaudiodb_dispatch}

    def test_search_artist_sucesso(self):
        result = music.theaudiodb_search_artist("Artista Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "theaudiodb")
        self.assertEqual(result["artists"][0]["name"], "Artista Teste")
        self.assertEqual(result["artists"][0]["id"], 111)
        self.assertEqual(result["artists"][0]["formed_year"], "2001")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.theaudiodb.com", kwargs["allowed_hosts"])
        self.assertIn("test-audiodb-key", self.stub.calls[-1][0])

    def test_artist_sucesso(self):
        result = music.theaudiodb_artist(111)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["genre"], "Rock")

    def test_artist_inexistente(self):
        with mock.patch.object(music, "_theaudiodb_fetch",
                               return_value=({"artists": None}, None)):
            result = music.theaudiodb_artist(999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_albums_sucesso(self):
        result = music.theaudiodb_albums(111)
        self.assertTrue(result["ok"])
        self.assertEqual(result["albums"][0]["name"], "Disco Teste")
        self.assertEqual(result["albums"][0]["id"], 222)

    def test_search_track_sucesso(self):
        result = music.theaudiodb_search_track("Artista Teste", "Faixa Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["tracks"][0]["duration_ms"], 233000)

    def test_discography_sucesso(self):
        result = music.theaudiodb_discography("Artista Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["albums"]), 2)
        self.assertEqual(result["albums"][1]["year"], "2022")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"THEAUDIODB_API_KEY": ""}):
            result = music.theaudiodb_search_artist("x")
        self.assertFalse(result["ok"])
        self.assertIn("THEAUDIODB_API_KEY", result["error"])

    def test_nome_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            music.theaudiodb_search_artist("   ")
        with self.assertRaises(ValidationError):
            music.theaudiodb_search_track("a", "   ")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.theaudiodb_artist(0)


class TestTheAudioDBHttpError(_MusicTestCase):
    routes = {"https://www.theaudiodb.com/api/v1/json/": (403, {"error": "nope"}, {})}

    def test_403_nao_levanta(self):
        result = music.theaudiodb_search_artist("x")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- iTunes -----------------------------------------------------------------

def _itunes_dispatch(url: str):
    if "/search" in url:
        return 200, {"resultCount": 1, "results": [
            {"trackId": 444, "kind": "song", "artistName": "Artista Teste",
             "trackName": "Faixa Teste", "collectionName": "Disco Teste",
             "primaryGenreName": "Rock", "releaseDate": "2020-01-01T00:00:00Z",
             "trackTimeMillis": 233000, "trackPrice": 1.29, "currency": "USD",
             "previewUrl": "https://example.com/preview.m4a",
             "artworkUrl100": "https://example.com/art.jpg",
             "trackViewUrl": "https://example.com/track"},
        ]}, {}
    if "/lookup" in url:
        return 200, {"resultCount": 1, "results": [
            {"trackId": 444, "kind": "song", "artistName": "Artista Teste",
             "trackName": "Faixa Teste", "collectionName": "Disco Teste",
             "primaryGenreName": "Rock", "releaseDate": "2020-01-01T00:00:00Z",
             "trackTimeMillis": 233000, "trackPrice": 1.29, "currency": "USD",
             "previewUrl": "https://example.com/preview.m4a",
             "artworkUrl100": "https://example.com/art.jpg",
             "trackViewUrl": "https://example.com/track"},
        ]}, {}
    return 200, {}, {}


class TestItunes(_MusicTestCase):
    routes = {"https://itunes.apple.com/": _itunes_dispatch}

    def test_search_sucesso(self):
        result = music.itunes_search("Faixa Teste", entity="song")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "itunes")
        self.assertEqual(result["result_count"], 1)
        self.assertEqual(result["results"][0]["track"], "Faixa Teste")
        self.assertEqual(result["results"][0]["track_time_ms"], 233000)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("itunes.apple.com", kwargs["allowed_hosts"])
        self.assertIn("entity=song", self.stub.calls[-1][0])

    def test_lookup_sucesso(self):
        result = music.itunes_lookup(444)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["artist"], "Artista Teste")

    def test_lookup_sem_resultado(self):
        with mock.patch.object(music, "_fetch_json",
                               return_value=({"resultCount": 0, "results": []}, None)):
            result = music.itunes_lookup(444)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_media_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            music.itunes_search("x", media="livro")

    def test_termo_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            music.itunes_search("   ")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.itunes_lookup(-5)


class TestItunesInvalidJson(_MusicTestCase):
    routes = {"https://itunes.apple.com/": (200, b"html, nao json", {})}

    def test_json_invalido_nao_levanta(self):
        result = music.itunes_search("x")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Deezer -----------------------------------------------------------------

def _deezer_dispatch(url: str):
    if "/search" in url:
        return 200, {"total": 1, "data": [
            {"id": 555, "title": "Faixa Teste", "duration": 233,
             "artist": {"id": 11, "name": "Artista Teste"},
             "album": {"id": 22, "title": "Disco Teste"},
             "preview": "https://example.com/preview.mp3",
             "link": "https://www.deezer.com/track/555"},
        ]}, {}
    if "/track/555" in url:
        return 200, {"id": 555, "title": "Faixa Teste", "duration": 233,
                     "bpm": 120, "isrc": "BRABC1234567",
                     "artist": {"id": 11, "name": "Artista Teste"},
                     "album": {"id": 22, "title": "Disco Teste"},
                     "preview": "https://example.com/preview.mp3",
                     "link": "https://www.deezer.com/track/555",
                     "release_date": "2020-01-01"}, {}
    if "/artist/11" in url:
        return 200, {"id": 11, "name": "Artista Teste", "nb_album": 5,
                     "nb_fan": 12345, "link": "https://www.deezer.com/artist/11",
                     "picture_medium": "https://example.com/pic.jpg"}, {}
    if "/album/22" in url:
        return 200, {"id": 22, "title": "Disco Teste",
                     "artist": {"id": 11, "name": "Artista Teste"},
                     "release_date": "2020-01-01", "nb_tracks": 2,
                     "genres": [{"name": "Rock"}],
                     "cover_medium": "https://example.com/cover.jpg",
                     "link": "https://www.deezer.com/album/22",
                     "tracks": {"data": [
                         {"id": 555, "title": "Faixa Teste", "duration": 233,
                          "preview": "https://example.com/preview.mp3",
                          "link": "https://www.deezer.com/track/555"},
                     ]}}, {}
    return 200, {"error": {"type": "DataException", "message": "no data",
                           "code": 800}}, {}


class TestDeezer(_MusicTestCase):
    routes = {"https://api.deezer.com/": _deezer_dispatch}

    def test_search_sucesso(self):
        result = music.deezer_search("Faixa Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "deezer")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["tracks"][0]["title"], "Faixa Teste")
        self.assertEqual(result["tracks"][0]["duration_s"], 233)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.deezer.com", kwargs["allowed_hosts"])

    def test_track_sucesso(self):
        result = music.deezer_track(555)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["isrc"], "BRABC1234567")
        self.assertEqual(result["bpm"], 120)

    def test_artist_sucesso(self):
        result = music.deezer_artist(11)
        self.assertTrue(result["ok"])
        self.assertEqual(result["nb_fan"], 12345)

    def test_album_sucesso(self):
        result = music.deezer_album(22)
        self.assertTrue(result["ok"])
        self.assertEqual(result["genres"], ["Rock"])
        self.assertEqual(len(result["tracks"]), 1)

    def test_track_com_erro_da_api_vira_found_false(self):
        result = music.deezer_track(999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_consulta_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            music.deezer_search("   ")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.deezer_album(0)


# --- LRCLIB -----------------------------------------------------------------

def _lrclib_dispatch(url: str):
    record = {"id": 3396226, "name": "Faixa Teste", "trackName": "Faixa Teste",
              "artistName": "Artista Teste", "albumName": "Disco Teste",
              "duration": 233, "instrumental": False, "hasWordSync": False,
              "plainLyrics": "linha um\nlinha dois\n",
              "syncedLyrics": "[00:01.00] linha um\n[00:05.00] linha dois\n",
              "lyricsfile": "version: '1.0'\n"}
    if "/api/get/" in url:
        return 200, record, {}
    if "/api/get" in url:
        return 200, record, {}
    if "/api/search" in url:
        return 200, [record], {}
    return 200, {}, {}


class TestLrclib(_MusicTestCase):
    routes = {"https://lrclib.net/api/": _lrclib_dispatch}

    def test_get_lyrics_sucesso(self):
        result = music.lrclib_get_lyrics("Artista Teste", "Faixa Teste",
                                         album_name="Disco Teste", duration=233)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "lrclib")
        self.assertTrue(result["found"])
        self.assertEqual(result["plain_lyrics"], "linha um\nlinha dois\n")
        self.assertIn("[00:01.00]", result["synced_lyrics"])
        url, kwargs = self.stub.calls[-1]
        self.assertIn("lrclib.net", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["User-Agent"], music._USER_AGENT)
        self.assertIn("duration=233", url)

    def test_get_by_id_sucesso(self):
        result = music.lrclib_get_by_id(3396226)
        self.assertTrue(result["ok"])
        self.assertEqual(result["track"], "Faixa Teste")

    def test_search_sucesso(self):
        result = music.lrclib_search("Faixa Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["results"]), 1)
        self.assertEqual(result["results"][0]["id"], 3396226)

    def test_duracao_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            music.lrclib_get_lyrics("a", "t", duration=0)
        with self.assertRaises(ValidationError):
            music.lrclib_get_lyrics("a", "t", duration=3601)

    def test_artista_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            music.lrclib_get_lyrics("   ", "t")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.lrclib_get_by_id(-1)


class TestLrclibNotFound(_MusicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = music.lrclib_get_lyrics("Ninguem", "Nada")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestLrclibRateLimit(_MusicTestCase):
    routes = {"https://lrclib.net/api/": (
        429, {"message": "Too many requests", "name": "RateLimitExceeded",
              "statusCode": 429, "scope": "ip"}, {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = music.lrclib_search("x")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")


# --- Radio Browser ----------------------------------------------------------

def _radiobrowser_dispatch(url: str):
    station = {"stationuuid": STATION_UUID, "name": "Rádio Teste",
               "url": "http://example.com/stream",
               "url_resolved": "http://example.com/stream",
               "homepage": "https://example.com",
               "favicon": "https://example.com/favicon.png",
               "country": "Brazil", "countrycode": "BR", "state": "RJ",
               "language": "portuguese", "tags": "rock,mpb",
               "codec": "MP3", "bitrate": 128, "votes": 42,
               "clickcount": 1000, "lastcheckok": 1}
    if "/stations/byuuid/" in url:
        return 200, [station], {}
    return 200, [station], {}


class TestRadioBrowser(_MusicTestCase):
    routes = {"https://de1.api.radio-browser.info/json/": _radiobrowser_dispatch}

    def test_search_sucesso(self):
        result = music.radiobrowser_search(name="Rádio Teste")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "radiobrowser")
        self.assertEqual(result["stations"][0]["name"], "Rádio Teste")
        self.assertEqual(result["stations"][0]["bitrate"], 128)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("de1.api.radio-browser.info", kwargs["allowed_hosts"])

    def test_search_por_tag_e_pais(self):
        result = music.radiobrowser_search(tag="rock", country="Brazil")
        self.assertTrue(result["ok"])
        self.assertIn("tag=rock", self.stub.calls[-1][0])
        self.assertIn("country=Brazil", self.stub.calls[-1][0])

    def test_top_voted_sucesso(self):
        result = music.radiobrowser_top_voted(count=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["stations"][0]["votes"], 42)
        self.assertIn("/topvote/5", self.stub.calls[-1][0])

    def test_by_tag_sucesso(self):
        result = music.radiobrowser_by_tag("jazz")
        self.assertTrue(result["ok"])
        self.assertEqual(result["tag"], "jazz")
        self.assertIn("/bytag/jazz", self.stub.calls[-1][0])

    def test_station_sucesso(self):
        result = music.radiobrowser_station(STATION_UUID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["country_code"], "BR")

    def test_search_sem_filtro_levanta(self):
        with self.assertRaises(ValidationError):
            music.radiobrowser_search()

    def test_uuid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.radiobrowser_station("nao-e-uuid")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            music.radiobrowser_top_voted(count=0)


class TestRadioBrowserNotFound(_MusicTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = music.radiobrowser_station(STATION_UUID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in music.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(music.__all__))
        self.assertEqual(len(music.SOURCES), 9)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in music.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(music, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("musicbrainz", "listenbrainz", "coverartarchive",
                    "itunes", "deezer", "lrclib", "radiobrowser"):
            self.assertFalse(music.SOURCES[key]["needs_key"], key)
        self.assertTrue(music.SOURCES["theaudiodb"]["needs_key"])
        # Discogs: lookups sem chave, só a busca/price usa token.
        self.assertFalse(music.SOURCES["discogs"]["needs_key"])

    def test_not_linked_vazio(self):
        self.assertEqual(music.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
