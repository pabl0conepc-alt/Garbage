"""Testes de xint_osint_culture — cultura e mídia.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_culture as culture
from garbage_intel.net import FetchResult, NetworkError


def _result(status: int = 200, body: bytes = b"{}", headers: dict | None = None) -> FetchResult:
    """Monta um FetchResult sintético."""
    return FetchResult(
        url="https://exemplo.test/",
        final_url="https://exemplo.test/",
        status=status,
        headers=headers or {},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _json_body(payload) -> bytes:
    """Serializa um payload JSON para bytes."""
    return json.dumps(payload).encode("utf-8")


class _RouteStub:
    """Stub de fetcher: escolhe a resposta pela substring da URL."""

    def __init__(self, routes: dict[str, FetchResult]):
        self.routes = routes
        self.calls: list[dict] = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        for needle, result in self.routes.items():
            if needle in url:
                return result
        raise AssertionError(f"URL sem fixture: {url}")


_MET_SEARCH = {"total": 1, "objectIDs": [123]}

_MET_OBJECT = {
    "objectID": 123,
    "title": "Obra de teste",
    "artistDisplayName": "Artista Teste",
    "objectDate": "1889",
    "medium": "Óleo sobre tela",
    "department": "European Paintings",
    "isPublicDomain": True,
    "primaryImageSmall": "https://exemplo.test/met.jpg",
}

_AIC_SEARCH = {
    "pagination": {"total": 1},
    "config": {"iiif_url": "https://www.artic.edu/iiif/2"},
    "data": [
        {
            "id": 456,
            "title": "Obra AIC de teste",
            "artist_title": "Artista AIC",
            "date_display": "1900",
            "image_id": "abc123",
            "medium_display": "Bronze",
        }
    ],
}

_AIC_ONE = {
    "config": {"iiif_url": "https://www.artic.edu/iiif/2"},
    "data": {
        "id": 456,
        "title": "Obra AIC de teste",
        "artist_title": "Artista AIC",
        "date_display": "1900",
        "image_id": "abc123",
        "medium_display": "Bronze",
    },
}

_CLEVELAND = {
    "info": {"total": 1},
    "data": [
        {
            "id": 789,
            "title": "Obra Cleveland de teste",
            "creators": [{"description": "Artista Cleveland"}],
            "creation_date": "1850",
            "images": {"web": {"url": "https://exemplo.test/cleveland.jpg"}},
        }
    ],
}

_RIJKS = {
    "count": 1,
    "artObjects": [
        {
            "objectNumber": "SK-C-1",
            "title": "Obra Rijks de teste",
            "principalOrFirstMaker": "Artista Rijks",
            "longTitle": "Obra Rijks de teste, 1650",
            "webImage": {"url": "https://exemplo.test/rijks.jpg"},
        }
    ],
}

_COMMONS = {
    "query": {
        "pages": {
            "1": {
                "title": "File:Teste.jpg",
                "imageinfo": [
                    {
                        "url": "https://upload.wikimedia.org/teste.jpg",
                        "extmetadata": {"LicenseShortName": {"value": "CC BY-SA 4.0"}},
                    }
                ],
            }
        }
    }
}

_TVMAZE_SEARCH = [
    {
        "show": {
            "id": 11,
            "name": "Série de teste",
            "status": "Running",
            "network": {"name": "Emissora Teste"},
            "premiered": "2020-01-01",
            "genres": ["Drama"],
            "rating": {"average": 8.5},
        }
    }
]

_TVMAZE_SHOW = {
    "id": 11,
    "name": "Série de teste",
    "status": "Running",
    "network": {"name": "Emissora Teste"},
    "premiered": "2020-01-01",
    "genres": ["Drama"],
    "rating": {"average": 8.5},
    "_embedded": {
        "episodes": [
            {"name": "Piloto", "season": 1, "number": 1, "airdate": "2020-01-01"}
        ],
        "cast": [
            {
                "person": {"name": "Atriz Teste"},
                "character": {"name": "Personagem Teste"},
            }
        ],
    },
}

_ANILIST_SEARCH = {
    "data": {
        "Page": {
            "pageInfo": {"total": 1},
            "media": [
                {
                    "id": 21,
                    "type": "ANIME",
                    "title": {"romaji": "Anime Teste", "english": None, "native": "テスト"},
                    "averageScore": 85,
                    "startDate": {"year": 2023},
                    "episodes": 12,
                    "chapters": None,
                }
            ],
        }
    }
}

_ANILIST_MEDIA = {
    "data": {
        "Media": {
            "id": 21,
            "type": "ANIME",
            "title": {"romaji": "Anime Teste", "english": None, "native": "テスト"},
            "averageScore": 85,
            "startDate": {"year": 2023},
            "description": "Descrição de teste.",
            "studios": {"nodes": [{"name": "Estúdio Teste"}]},
            "characters": {"nodes": [{"name": {"full": "Personagem Teste"}}]},
        }
    }
}

_JIKAN = {
    "pagination": {"items": {"total": 1}},
    "data": [
        {
            "mal_id": 31,
            "title": "Anime Jikan",
            "score": 8.1,
            "year": 2022,
            "episodes": 24,
            "url": "https://myanimelist.net/anime/31",
            "aired": {"from": "2022-04-01T00:00:00+09:00"},
        }
    ],
}


class MetTest(unittest.TestCase):
    """Busca e detalhe de obra no Met."""

    def test_search_ok(self):
        stub = _RouteStub({
            "v1.1/search": _result(body=_json_body(_MET_SEARCH)),
            "v1.1/objects/": _result(body=_json_body(_MET_OBJECT)),
        })
        out = culture.osint_culture_met_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["obras"][0]["titulo"], "Obra de teste")
        self.assertEqual(out["obras"][0]["artista"], "Artista Teste")
        self.assertIn("v1.1/search", stub.calls[0]["url"])
        self.assertIn("isPublicDomain=true", stub.calls[0]["url"])

    def test_object_ok(self):
        stub = _RouteStub({"v1.1/objects/": _result(body=_json_body(_MET_OBJECT))})
        out = culture.osint_culture_met_object(123, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["obra"]["meio"], "Óleo sobre tela")
        self.assertTrue(out["obra"]["dominio_publico"])

    def test_object_id_invalido(self):
        with self.assertRaises(ValidationError):
            culture.osint_culture_met_object(0)


class AicTest(unittest.TestCase):
    """Busca e detalhe de obra no AIC."""

    def test_search_ok(self):
        stub = _RouteStub({"api.artic.edu": _result(body=_json_body(_AIC_SEARCH))})
        out = culture.osint_culture_aic_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["obras"][0]["titulo"], "Obra AIC de teste")
        self.assertIn("abc123", out["obras"][0]["imagem"])

    def test_artwork_ok(self):
        stub = _RouteStub({"api.artic.edu": _result(body=_json_body(_AIC_ONE))})
        out = culture.osint_culture_aic_artwork(456, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["obra"]["id"], 456)


class ClevelandTest(unittest.TestCase):
    """Busca de obras no Cleveland."""

    def test_search_ok(self):
        stub = _RouteStub({"clevelandart.org": _result(body=_json_body(_CLEVELAND))})
        out = culture.osint_culture_cleveland_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["obras"][0]["artista"], "Artista Cleveland")
        self.assertEqual(out["obras"][0]["imagem"], "https://exemplo.test/cleveland.jpg")


class RijksmuseumTest(unittest.TestCase):
    """Busca no Rijksmuseum."""

    def test_search_ok(self):
        stub = _RouteStub({"rijksmuseum.nl": _result(body=_json_body(_RIJKS))})
        out = culture.osint_culture_rijksmuseum_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["obras"][0]["id"], "SK-C-1")
        self.assertEqual(out["obras"][0]["artista"], "Artista Rijks")


class CommonsTest(unittest.TestCase):
    """Busca de mídias no Wikimedia Commons."""

    def test_search_ok(self):
        stub = _RouteStub({"commons.wikimedia.org": _result(body=_json_body(_COMMONS))})
        out = culture.osint_culture_commons_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["midias"][0]["titulo"], "File:Teste.jpg")
        self.assertEqual(out["midias"][0]["licenca"], "CC BY-SA 4.0")


class TvmazeTest(unittest.TestCase):
    """Busca e detalhe de série no TVMaze."""

    def test_search_ok(self):
        stub = _RouteStub({"api.tvmaze.com/search": _result(body=_json_body(_TVMAZE_SEARCH))})
        out = culture.osint_culture_tvmaze_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["series"][0]["nome"], "Série de teste")
        self.assertEqual(out["series"][0]["nota"], 8.5)

    def test_show_ok(self):
        stub = _RouteStub({"api.tvmaze.com/shows/": _result(body=_json_body(_TVMAZE_SHOW))})
        out = culture.osint_culture_tvmaze_show(11, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["serie"]["episodios"]), 1)
        self.assertEqual(out["serie"]["elenco"][0]["pessoa"], "Atriz Teste")


class AnilistTest(unittest.TestCase):
    """Busca e detalhe de mídia no AniList."""

    def test_search_ok(self):
        stub = _RouteStub({"graphql.anilist.co": _result(body=_json_body(_ANILIST_SEARCH))})
        out = culture.osint_culture_anilist_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["midias"][0]["titulo"], "Anime Teste")
        self.assertEqual(out["midias"][0]["tipo"], "ANIME")
        self.assertEqual(stub.calls[0]["method"], "POST")

    def test_media_ok(self):
        stub = _RouteStub({"graphql.anilist.co": _result(body=_json_body(_ANILIST_MEDIA))})
        out = culture.osint_culture_anilist_media(21, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["midia"]["estudios"], ["Estúdio Teste"])
        self.assertEqual(out["midia"]["personagens"], ["Personagem Teste"])

    def test_erro_graphql(self):
        stub = _RouteStub({
            "graphql.anilist.co": _result(body=_json_body({"errors": [{"message": "falha"}]})),
        })
        out = culture.osint_culture_anilist_search("x", fetcher=stub)
        self.assertFalse(out["ok"])


class JikanTest(unittest.TestCase):
    """Busca de anime no Jikan."""

    def test_search_ok(self):
        stub = _RouteStub({"api.jikan.moe": _result(body=_json_body(_JIKAN))})
        out = culture.osint_culture_jikan_anime_search("teste", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["animes"][0]["titulo"], "Anime Jikan")
        self.assertEqual(out["animes"][0]["ano"], 2022)

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = culture.osint_culture_jikan_anime_search("x", fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


if __name__ == "__main__":
    unittest.main()
