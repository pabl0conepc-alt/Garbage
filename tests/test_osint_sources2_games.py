"""Testes dos conectores OSINT de jogos — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_games.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_games as games
from garbage_intel.net import FetchResult

STEAMID = "76561198000000000"
APPID = 440  # Team Fortress 2 (vetor de exemplo)
RAWG_ID = 3498  # Grand Theft Auto V (vetor de exemplo)

ALL_KEYS = {
    "STEAM_API_KEY": "test-steam-key",
    "RAWG_API_KEY": "test-rawg-key",
    "IGDB_CLIENT_ID": "test-igdb-client-id",
    "IGDB_CLIENT_SECRET": "test-igdb-client-secret",
    "IGDB_ACCESS_TOKEN": "test-igdb-token",
    "THEGAMESDB_API_KEY": "test-thegamesdb-key",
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


class _GamesTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = games.FETCH
        self.stub = _StubFetch(self.routes)
        games.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()
        # Token IGDB em cache não pode vazar entre testes.
        games._IGDB_TOKEN["access_token"] = None
        games._IGDB_TOKEN["expires_at"] = 0.0

    def tearDown(self):
        self._env.stop()
        games.FETCH = self._orig_fetch
        games._IGDB_TOKEN["access_token"] = None
        games._IGDB_TOKEN["expires_at"] = 0.0


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_appid_inteiro_e_string(self):
        self.assertEqual(games._require_appid(440), 440)
        self.assertEqual(games._require_appid("570"), 570)

    def test_appid_invalido(self):
        for bad in (0, -1, "abc", "12.5", True, None, ""):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                games._require_appid(bad)

    def test_steamid_valido_e_invalido(self):
        self.assertEqual(games._require_steamid(STEAMID), STEAMID)
        for bad in ("123", "7656119800000000", "86561198000000000",
                    "7656119800000000a", "", "  "):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                games._require_steamid(bad)

    def test_game_ref_id_e_slug(self):
        self.assertEqual(games._require_game_ref(3498), "3498")
        self.assertEqual(games._require_game_ref("grand-theft-auto-v"),
                         "grand-theft-auto-v")

    def test_game_ref_invalido(self):
        for bad in (0, -3, "Com Espaço", "a/b", "", None):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                games._require_game_ref(bad)

    def test_choice_invalida(self):
        with self.assertRaises(ValidationError):
            games._require_choice("xbox", {"pc", "browser"}, "platform")

    def test_preco_invalido(self):
        with self.assertRaises(ValidationError):
            games._require_price(-1)
        with self.assertRaises(ValidationError):
            games._require_price("15")

    def test_pokeapi_ref(self):
        self.assertEqual(games._pokeapi_ref("Pikachu"), "pikachu")
        self.assertEqual(games._pokeapi_ref("25"), "25")
        with self.assertRaises(ValidationError):
            games._pokeapi_ref("0")
        with self.assertRaises(ValidationError):
            games._pokeapi_ref("com espaço")


# --- Steam Web API ----------------------------------------------------------

def _steam_dispatch(url: str):
    if "GetAppList" in url:
        return 200, {"applist": {"apps": [
            {"appid": 440, "name": "Team Fortress 2"},
            {"appid": 570, "name": "Dota 2"},
            {"appid": 730, "name": "Counter-Strike 2"},
        ]}}, {}
    if "GetNumberOfCurrentPlayers" in url:
        return 200, {"response": {"player_count": 123456, "result": 1}}, {}
    if "GetPlayerSummaries" in url:
        return 200, {"response": {"players": [{
            "steamid": STEAMID, "personaname": "Jogador Teste",
            "profileurl": "https://steamcommunity.com/id/teste",
            "avatarfull": "https://example.com/avatar.jpg",
            "communityvisibilitystate": 3, "profilestate": 1,
            "loccountrycode": "BR", "lastlogoff": 1700000000,
            "timecreated": 1500000000,
        }]}}, {}
    if "GetPlayerAchievements" in url:
        return 200, {"playerstats": {
            "steamID": STEAMID, "gameName": "Team Fortress 2",
            "achievements": [
                {"apiname": "TF_KILL_NEMESIS", "achieved": 1, "unlocktime": 1600000000},
                {"apiname": "TF_PLAY_GAME", "achieved": 0, "unlocktime": 0},
            ]}}, {}
    if "appdetails" in url:
        return 200, {str(APPID): {"success": True, "data": {
            "name": "Team Fortress 2", "type": "game", "is_free": True,
            "short_description": "Jogo de tiro em equipe.",
            "price_overview": {"currency": "BRL", "final": 0,
                               "final_formatted": "R$ 0,00", "discount_percent": 0},
            "genres": [{"description": "Ação"}, {"description": "Gratuito"}],
            "categories": [{"description": "Multijogador"}],
            "developers": ["Valve"], "publishers": ["Valve"],
            "release_date": {"date": "10 de out. de 2007"},
        }}}, {}
    return 200, {}, {}


class TestSteam(_GamesTestCase):
    routes = {
        "https://api.steampowered.com/": _steam_dispatch,
        "https://store.steampowered.com/api/": _steam_dispatch,
    }

    def test_app_list_sucesso(self):
        result = games.steam_app_list(limit=2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "steam")
        self.assertEqual(len(result["apps"]), 2)
        self.assertEqual(result["apps"][0]["name"], "Team Fortress 2")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.steampowered.com", kwargs["allowed_hosts"])

    def test_current_players_sucesso(self):
        result = games.steam_current_players(APPID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["player_count"], 123456)
        self.assertTrue(result["found"])
        self.assertIn("appid=440", self.stub.calls[-1][0])

    def test_player_summary_sucesso(self):
        result = games.steam_player_summary(STEAMID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["persona_name"], "Jogador Teste")
        self.assertEqual(result["country_code"], "BR")
        self.assertIn("test-steam-key", self.stub.calls[-1][0])

    def test_player_achievements_sucesso(self):
        result = games.steam_player_achievements(STEAMID, APPID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["unlocked"], 1)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["game_name"], "Team Fortress 2")

    def test_app_details_sucesso(self):
        result = games.steam_app_details(APPID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["is_free"])
        self.assertEqual(result["price_final"], 0)
        self.assertIn("Ação", result["genres"])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("store.steampowered.com", kwargs["allowed_hosts"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"STEAM_API_KEY": ""}):
            result = games.steam_player_summary(STEAMID)
        self.assertFalse(result["ok"])
        self.assertIn("STEAM_API_KEY", result["error"])

    def test_steamid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.steam_player_summary("123")

    def test_appid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.steam_current_players(0)

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.steam_app_list(limit=0)


class TestSteamNotFound(_GamesTestCase):
    routes = {}

    def test_404_current_players_vira_found_false(self):
        result = games.steam_current_players(APPID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertIsNone(result["player_count"])

    def test_404_app_details_vira_found_false(self):
        result = games.steam_app_details(APPID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestSteamRateLimit(_GamesTestCase):
    routes = {"https://api.steampowered.com/": (
        429, None, {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = games.steam_app_list()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


class TestSteamInvalidJson(_GamesTestCase):
    routes = {"https://api.steampowered.com/": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = games.steam_app_list()
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- SteamSpy ---------------------------------------------------------------

def _steamspy_dispatch(url: str):
    if "request=appdetails" in url:
        return 200, {
            "appid": APPID, "name": "Team Fortress 2",
            "developer": "Valve", "publisher": "Valve",
            "owners": "50,000,000 .. 100,000,000", "owners_variance": "1000000",
            "players_forever": "80000000", "players_2weeks": "5000000",
            "average_forever": "500", "average_2weeks": "120",
            "median_forever": "100", "median_2weeks": "60",
            "price": "0", "initialprice": "0", "discount": "0",
            "score_rank": "5", "positive": "900000", "negative": "50000",
            "genre": "Action", "tags": {"Free to Play": 1000},
            "languages": "English",
        }, {}
    if "request=top100in2weeks" in url:
        return 200, {
            "440": {"appid": 440, "name": "Team Fortress 2", "developer": "Valve",
                    "publisher": "Valve", "players_2weeks": "5000000",
                    "players_forever": "80000000", "average_2weeks": "120",
                    "score_rank": "5"},
            "570": {"appid": 570, "name": "Dota 2", "developer": "Valve",
                    "publisher": "Valve", "players_2weeks": "4000000",
                    "players_forever": "70000000", "average_2weeks": "200",
                    "score_rank": "2"},
        }, {}
    return 200, {}, {}


class TestSteamSpy(_GamesTestCase):
    routes = {"https://steamspy.com/api.php": _steamspy_dispatch}

    def test_app_details_sucesso_e_dados_congelados(self):
        result = games.steamspy_app_details(APPID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "steamspy")
        self.assertTrue(result["data_frozen"])
        self.assertEqual(result["name"], "Team Fortress 2")
        self.assertEqual(result["players_forever"], 80000000)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("steamspy.com", kwargs["allowed_hosts"])

    def test_top_games_sucesso(self):
        result = games.steamspy_top_games()
        self.assertTrue(result["ok"])
        self.assertTrue(result["data_frozen"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["games"][0]["name"], "Team Fortress 2")
        self.assertIn("top100in2weeks", self.stub.calls[-1][0])

    def test_top_games_forever(self):
        with mock.patch.object(games, "_STEAMSPY_PERIODS",
                               {"in2weeks": "top100in2weeks", "forever": "top100forever"}):
            result = games.steamspy_top_games(period="forever")
        self.assertTrue(result["ok"])
        self.assertIn("top100forever", self.stub.calls[-1][0])

    def test_periodo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.steamspy_top_games(period="ontem")

    def test_appid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.steamspy_app_details("abc")


class TestSteamSpyNotFound(_GamesTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = games.steamspy_app_details(APPID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertTrue(result["data_frozen"])


# --- RAWG -------------------------------------------------------------------

def _rawg_dispatch(url: str):
    if "/games?" in url:
        return 200, {"count": 2, "results": [{
            "id": RAWG_ID, "slug": "grand-theft-auto-v", "name": "Grand Theft Auto V",
            "released": "2013-09-17", "rating": 4.47, "rating_top": 5,
            "ratings_count": 7000, "metacritic": 97,
            "genres": [{"name": "Action"}, {"name": "Shooter"}],
            "platforms": [{"platform": {"name": "PC"}},
                          {"platform": {"name": "PlayStation 5"}}],
            "stores": [{"store": {"name": "Steam"}}],
        }]}, {}
    if "/stores" in url:
        return 200, {"results": [
            {"store_id": 1, "store": {"name": "Steam"},
             "url": "https://store.steampowered.com/app/271590/"},
        ]}, {}
    return 200, {
        "id": RAWG_ID, "slug": "grand-theft-auto-v", "name": "Grand Theft Auto V",
        "name_original": "Grand Theft Auto V",
        "description_raw": "Jogo de mundo aberto.",
        "released": "2013-09-17", "rating": 4.47, "rating_top": 5,
        "ratings_count": 7000, "metacritic": 97, "playtime": 60,
        "genres": [{"name": "Action"}],
        "platforms": [{"platform": {"name": "PC"}}],
        "developers": [{"name": "Rockstar North"}],
        "publishers": [{"name": "Rockstar Games"}],
        "esrb_rating": {"name": "Mature"},
        "website": "https://www.rockstargames.com/gta-v",
    }, {}


class TestRawg(_GamesTestCase):
    routes = {"https://api.rawg.io/api/": _rawg_dispatch}

    def test_search_sucesso(self):
        result = games.rawg_search_games("gta", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "rawg")
        self.assertEqual(result["total_count"], 2)
        game = result["games"][0]
        self.assertEqual(game["name"], "Grand Theft Auto V")
        self.assertEqual(game["rating"], 4.47)
        self.assertEqual(game["platforms"], ["PC", "PlayStation 5"])
        self.assertEqual(game["stores"], ["Steam"])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.rawg.io", kwargs["allowed_hosts"])
        self.assertIn("test-rawg-key", self.stub.calls[-1][0])

    def test_details_sucesso(self):
        result = games.rawg_game_details(RAWG_ID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["developers"], ["Rockstar North"])
        self.assertEqual(result["esrb_rating"], "Mature")

    def test_details_por_slug(self):
        result = games.rawg_game_details("grand-theft-auto-v")
        self.assertTrue(result["ok"])
        self.assertIn("grand-theft-auto-v", self.stub.calls[-1][0])

    def test_stores_sucesso(self):
        result = games.rawg_game_stores(RAWG_ID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["stores"][0]["store_name"], "Steam")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"RAWG_API_KEY": ""}):
            result = games.rawg_search_games("gta")
        self.assertFalse(result["ok"])
        self.assertIn("RAWG_API_KEY", result["error"])

    def test_busca_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            games.rawg_search_games("   ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.rawg_search_games("gta", limit=101)


class TestRawgNotFound(_GamesTestCase):
    routes = {}

    def test_404_details_vira_found_false(self):
        result = games.rawg_game_details(RAWG_ID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_404_search_vira_lista_vazia(self):
        result = games.rawg_search_games("inexistente")
        self.assertTrue(result["ok"])
        self.assertEqual(result["games"], [])


# --- IGDB -------------------------------------------------------------------

class _IgdbStubFetch(_StubFetch):
    """Stub que despacha IGDB pelo corpo da requisição POST."""

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        if url.startswith("https://id.twitch.tv/oauth2/token"):
            return _fake_result(url, 200, {"access_token": "token-novo",
                                           "expires_in": 3600,
                                           "token_type": "bearer"}, {})
        if url.startswith("https://api.igdb.com/v4/games"):
            body = (kwargs.get("body") or b"").decode("utf-8")
            if "where id =" in body:
                return _fake_result(url, 200, [{
                    "id": 1942, "name": "The Witcher 3: Wild Hunt",
                    "rating": 95.5,
                    "genres": [{"name": "Role-playing (RPG)"}],
                    "platforms": [{"name": "PC"}],
                    "franchises": [{"name": "The Witcher"}],
                    "game_engines": [{"name": "REDengine"}],
                    "involved_companies": [
                        {"company": {"name": "CD PROJEKT RED"},
                         "developer": True, "publisher": False},
                        {"company": {"name": "CD PROJEKT"},
                         "developer": False, "publisher": True},
                    ],
                    "first_release_date": 1431993600,
                    "summary": "RPG de mundo aberto.",
                }], {})
            return _fake_result(url, 200, [{
                "id": 1942, "name": "The Witcher 3: Wild Hunt",
                "rating": 95.5,
                "genres": [{"name": "Role-playing (RPG)"}],
                "platforms": [{"name": "PC"}],
                "first_release_date": 1431993600,
                "summary": "RPG de mundo aberto.",
            }], {})
        if url.startswith("https://api.igdb.com/v4/companies"):
            return _fake_result(url, 200, [{
                "id": 908, "name": "CD PROJEKT RED", "country": 82,
                "description": "Estúdio polonês.",
                "developed": [{"name": "The Witcher 3: Wild Hunt"}],
                "published": [{"name": "Cyberpunk 2077"}],
            }], {})
        return _fake_result(url, 404, None)


class _IgdbTestCase(_GamesTestCase):
    def setUp(self):
        super().setUp()
        self.stub = _IgdbStubFetch(self.routes)
        games.FETCH = self.stub


class TestIgdb(_IgdbTestCase):
    def test_search_sucesso(self):
        result = games.igdb_search_games("witcher")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "igdb")
        self.assertEqual(result["games"][0]["name"], "The Witcher 3: Wild Hunt")
        self.assertEqual(result["games"][0]["rating"], 95.5)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api.igdb.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        self.assertEqual(kwargs["headers"]["Client-ID"], "test-igdb-client-id")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-igdb-token")

    def test_details_sucesso(self):
        result = games.igdb_game_details(1942)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["franchises"], ["The Witcher"])
        self.assertEqual(result["game_engines"], ["REDengine"])
        self.assertEqual(result["companies"][0]["name"], "CD PROJEKT RED")
        self.assertTrue(result["companies"][0]["developer"])
        self.assertTrue(result["companies"][1]["publisher"])

    def test_companies_sucesso(self):
        result = games.igdb_search_companies("cd projekt")
        self.assertTrue(result["ok"])
        self.assertEqual(result["companies"][0]["country"], 82)
        self.assertEqual(result["companies"][0]["developed"],
                         ["The Witcher 3: Wild Hunt"])

    def test_sem_client_id(self):
        with mock.patch.dict(os.environ, {"IGDB_CLIENT_ID": "",
                                          "IGDB_ACCESS_TOKEN": ""}):
            result = games.igdb_search_games("witcher")
        self.assertFalse(result["ok"])
        self.assertIn("IGDB_CLIENT_ID", result["error"])

    def test_busca_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            games.igdb_search_games("  ")

    def test_game_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.igdb_game_details(0)
        with self.assertRaises(ValidationError):
            games.igdb_game_details("1942")


class TestIgdbTokenFetch(_IgdbTestCase):
    def test_busca_token_quando_sem_token_no_ambiente(self):
        with mock.patch.dict(os.environ, {"IGDB_ACCESS_TOKEN": ""}):
            result = games.igdb_search_games("witcher")
        self.assertTrue(result["ok"])
        token_urls = [url for url, _ in self.stub.calls
                      if url.startswith("https://id.twitch.tv")]
        self.assertEqual(len(token_urls), 1)
        _, kwargs = self.stub.calls[-1]
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer token-novo")
        # Segunda chamada reutiliza o token em cache (sem novo POST de token).
        result = games.igdb_search_games("witcher")
        self.assertTrue(result["ok"])
        token_urls = [url for url, _ in self.stub.calls
                      if url.startswith("https://id.twitch.tv")]
        self.assertEqual(len(token_urls), 1)


class TestIgdbNotFound(_IgdbTestCase):
    def test_404_details_vira_found_false(self):
        # Sem rota de games no stub genérico: o _IgdbStubFetch sempre responde.
        # Aqui usamos o stub base (404) para cobrir o caminho _not_found.
        games.FETCH = _StubFetch({})
        result = games.igdb_game_details(1942)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- speedrun.com -----------------------------------------------------------

def _speedrun_dispatch(url: str):
    if "/games?" in url:
        return 200, {"data": [{
            "id": "m1zj3l06", "abbreviation": "sm64",
            "names": {"international": "Super Mario 64"},
            "released": 1996,
            "weblink": "https://www.speedrun.com/sm64",
        }]}, {}
    if "/leaderboards/" in url:
        return 200, {"data": {"runs": [{
            "place": 1,
            "run": {"id": "run1", "date": "2024-01-01",
                    "times": {"primary_t": 900.5},
                    "weblink": "https://www.speedrun.com/sm64/run/run1"},
            "players": [{"id": "user1", "name": "Corredor Teste"}],
        }]}}, {}
    return 200, {"data": {
        "id": "m1zj3l06", "abbreviation": "sm64",
        "names": {"international": "Super Mario 64"},
        "released": 1996,
        "platforms": ["n64"],
        "rules": "Regras do jogo.",
        "weblink": "https://www.speedrun.com/sm64",
    }}, {}


class TestSpeedrun(_GamesTestCase):
    routes = {"https://www.speedrun.com/api/v1/": _speedrun_dispatch}

    def test_search_sucesso(self):
        result = games.speedrun_search_games("mario")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "speedrun")
        self.assertEqual(result["games"][0]["abbreviation"], "sm64")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.speedrun.com", kwargs["allowed_hosts"])

    def test_details_sucesso(self):
        result = games.speedrun_game_details("sm64")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["released"], 1996)
        self.assertEqual(result["platforms"], ["n64"])

    def test_leaderboard_sucesso(self):
        result = games.speedrun_leaderboard("sm64", "7kjppg1k")
        self.assertTrue(result["ok"])
        run = result["runs"][0]
        self.assertEqual(run["place"], 1)
        self.assertEqual(run["player_name"], "Corredor Teste")
        self.assertEqual(run["time_seconds"], 900.5)
        self.assertIn("top=10", self.stub.calls[-1][0])

    def test_nome_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            games.speedrun_search_games("")

    def test_categoria_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            games.speedrun_leaderboard("sm64", " ")


class TestSpeedrunNotFound(_GamesTestCase):
    routes = {}

    def test_404_details_vira_found_false(self):
        result = games.speedrun_game_details("inexistente")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_404_leaderboard_vira_lista_vazia(self):
        result = games.speedrun_leaderboard("sm64", "cat")
        self.assertTrue(result["ok"])
        self.assertEqual(result["runs"], [])


# --- FreeToGame -------------------------------------------------------------

def _freetogame_dispatch(url: str):
    if "/game?" in url:
        return 200, {
            "id": 452, "title": "Call Of Duty: Warzone",
            "thumbnail": "https://example.com/thumb.jpg",
            "description": "Battle royale gratuito.",
            "short_description": "Battle royale.",
            "game_url": "https://www.freetogame.com/open/call-of-duty-warzone",
            "genre": "Shooter", "platform": "PC (Windows)",
            "publisher": "Activision", "developer": "Infinity Ward",
            "release_date": "2020-03-10",
            "minimum_system_requirements": {
                "os": "Windows 10", "processor": "Intel Core i5",
                "memory": "8 GB", "graphics": "GTX 970", "storage": "175 GB",
            },
            "screenshots": [{"image": "https://example.com/shot1.jpg"}],
        }, {}
    return 200, [{
        "id": 452, "title": "Call Of Duty: Warzone",
        "thumbnail": "https://example.com/thumb.jpg",
        "short_description": "Battle royale.",
        "game_url": "https://www.freetogame.com/open/call-of-duty-warzone",
        "genre": "Shooter", "platform": "PC (Windows)",
        "publisher": "Activision", "developer": "Infinity Ward",
        "release_date": "2020-03-10",
    }], {}


class TestFreeToGame(_GamesTestCase):
    routes = {"https://www.freetogame.com/api/": _freetogame_dispatch}

    def test_list_sucesso(self):
        result = games.freetogame_list_games(category="shooter", platform="pc")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "freetogame")
        self.assertEqual(result["games"][0]["title"], "Call Of Duty: Warzone")
        self.assertIn("category=shooter", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.freetogame.com", kwargs["allowed_hosts"])

    def test_details_sucesso(self):
        result = games.freetogame_game_details(452)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(
            result["minimum_system_requirements"]["os"], "Windows 10")
        self.assertEqual(result["screenshots"],
                         ["https://example.com/shot1.jpg"])

    def test_categoria_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            games.freetogame_list_games(category="nao-existe")

    def test_plataforma_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            games.freetogame_list_games(platform="ps5")

    def test_game_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.freetogame_game_details(0)


class TestFreeToGameNotFound(_GamesTestCase):
    routes = {}

    def test_404_details_vira_found_false(self):
        result = games.freetogame_game_details(452)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- CheapShark -------------------------------------------------------------

def _cheapshark_dispatch(url: str):
    if "/deals?" in url:
        return 200, [{
            "dealID": "deal1", "storeID": "1", "gameID": "612",
            "title": "Hollow Knight", "salePrice": "7.49",
            "normalPrice": "14.99", "savings": "50.03",
            "steamRatingPercent": "97",
            "thumb": "https://example.com/thumb.jpg",
        }], {}
    if "/games?id=" in url:
        return 200, {
            "info": {"title": "Hollow Knight", "steamAppID": "367520",
                     "thumb": "https://example.com/thumb.jpg"},
            "cheapestPriceEver": {"price": "5.99", "date": 1600000000},
            "deals": [{"storeID": "1", "dealID": "deal1", "price": "7.49",
                       "retailPrice": "14.99", "savings": "50.03"}],
        }, {}
    if "/games?title=" in url:
        return 200, [{
            "gameID": "612", "steamAppID": "367520",
            "external": "Hollow Knight", "cheapest": "5.99",
            "cheapestDealID": "deal1",
            "thumb": "https://example.com/thumb.jpg",
        }], {}
    if "/stores" in url:
        return 200, [
            {"storeID": "1", "storeName": "Steam", "isActive": 1},
            {"storeID": "2", "storeName": "GamersGate", "isActive": 0},
        ], {}
    return 200, [], {}


class TestCheapShark(_GamesTestCase):
    routes = {"https://www.cheapshark.com/api/1.0/": _cheapshark_dispatch}

    def test_search_sucesso(self):
        result = games.cheapshark_search_games("hollow knight")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "cheapshark")
        self.assertEqual(result["games"][0]["cheapest"], 5.99)
        self.assertEqual(result["games"][0]["game_id"], 612)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.cheapshark.com", kwargs["allowed_hosts"])

    def test_game_deals_sucesso(self):
        result = games.cheapshark_game_deals(612)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["title"], "Hollow Knight")
        self.assertEqual(result["cheapest_price"], 5.99)
        self.assertEqual(result["deals"][0]["price"], 7.49)

    def test_deals_sucesso(self):
        result = games.cheapshark_deals(upper_price=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["deals"][0]["savings"], 50.03)
        self.assertIn("upperPrice=10", self.stub.calls[-1][0])

    def test_stores_sucesso(self):
        result = games.cheapshark_stores()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertTrue(result["stores"][0]["is_active"])
        self.assertFalse(result["stores"][1]["is_active"])

    def test_titulo_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            games.cheapshark_search_games("")

    def test_preco_negativo_levanta(self):
        with self.assertRaises(ValidationError):
            games.cheapshark_deals(upper_price=-5)


class TestCheapSharkRateLimit(_GamesTestCase):
    routes = {"https://www.cheapshark.com/api/1.0/": (
        429, None, {"retry-after": "60"},
    )}

    def test_429_nao_levanta(self):
        result = games.cheapshark_stores()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")


class TestCheapSharkNotFound(_GamesTestCase):
    routes = {}

    def test_404_game_deals_vira_found_false(self):
        result = games.cheapshark_game_deals(612)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- GamerPower -------------------------------------------------------------

def _gamerpower_dispatch(url: str):
    if "/giveaway?" in url:
        return 200, {
            "id": 123, "title": "Jogo Grátis Teste", "worth": "$19.99",
            "thumbnail": "https://example.com/thumb.jpg",
            "image": "https://example.com/img.jpg",
            "description": "Giveaway de teste.",
            "instructions": "Resgate no site.",
            "open_giveaway_url": "https://example.com/resgatar",
            "published_date": "2024-01-01 00:00:00", "type": "Game",
            "platforms": "PC, Steam", "end_date": "2024-02-01 00:00:00",
            "users": 5000, "status": "Active",
            "gamerpower_url": "https://www.gamerpower.com/jogo-gratis-teste",
        }, {}
    return 200, [{
        "id": 123, "title": "Jogo Grátis Teste", "worth": "$19.99",
        "thumbnail": "https://example.com/thumb.jpg",
        "image": "https://example.com/img.jpg",
        "description": "Giveaway de teste.",
        "instructions": "Resgate no site.",
        "open_giveaway_url": "https://example.com/resgatar",
        "published_date": "2024-01-01 00:00:00", "type": "Game",
        "platforms": "PC, Steam", "end_date": "2024-02-01 00:00:00",
        "users": 5000, "status": "Active",
        "gamerpower_url": "https://www.gamerpower.com/jogo-gratis-teste",
    }], {}


class TestGamerPower(_GamesTestCase):
    routes = {"https://www.gamerpower.com/api/": _gamerpower_dispatch}

    def test_giveaways_sucesso(self):
        result = games.gamerpower_giveaways(platform="pc", giveaway_type="game")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "gamerpower")
        self.assertEqual(result["giveaways"][0]["title"], "Jogo Grátis Teste")
        self.assertEqual(result["giveaways"][0]["users"], 5000)
        self.assertIn("platform=pc", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.gamerpower.com", kwargs["allowed_hosts"])

    def test_giveaway_details_sucesso(self):
        result = games.gamerpower_giveaway_details(123)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["worth"], "$19.99")
        self.assertEqual(result["status"], "Active")

    def test_plataforma_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            games.gamerpower_giveaways(platform="atari")

    def test_tipo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.gamerpower_giveaways(giveaway_type="dlc")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.gamerpower_giveaway_details(0)


class TestGamerPowerNotFound(_GamesTestCase):
    routes = {}

    def test_404_details_vira_found_false(self):
        result = games.gamerpower_giveaway_details(123)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- PokéAPI ---------------------------------------------------------------

def _pokeapi_dispatch(url: str):
    if "/pokemon-species/" in url:
        return 200, {
            "id": 25, "name": "pikachu",
            "names": [{"language": {"name": "en"}, "name": "Pikachu"},
                      {"language": {"name": "ja"}, "name": "ピカチュウ"}],
            "flavor_text_entries": [
                {"language": {"name": "en"},
                 "flavor_text": "When several of these Pokémon gather,\ntheir electricity could build and cause lightning storms."},
                {"language": {"name": "fr"}, "flavor_text": "Texte français."},
            ],
            "habitat": {"name": "forest"}, "color": {"name": "yellow"},
            "capture_rate": 190, "base_happiness": 50,
            "is_baby": False, "is_legendary": False, "is_mythical": False,
            "generation": {"name": "generation-i"},
            "evolution_chain": {"url": "https://pokeapi.co/api/v2/evolution-chain/10/"},
        }, {}
    if "/ability/" in url:
        return 200, {
            "id": 9, "name": "static",
            "effect_entries": [
                {"language": {"name": "en"},
                 "effect": "Has a 30% chance of paralyzing attacking Pokémon on contact."},
                {"language": {"name": "fr"}, "effect": "Effet français."},
            ],
            "is_main_series": True,
            "pokemon": [{"pokemon": {"name": "pikachu"}},
                        {"pokemon": {"name": "raichu"}}],
        }, {}
    return 200, {
        "id": 25, "name": "pikachu", "height": 4, "weight": 60,
        "base_experience": 112,
        "types": [{"type": {"name": "electric"}}],
        "abilities": [{"ability": {"name": "static"}},
                      {"ability": {"name": "lightning-rod"}}],
        "stats": [{"stat": {"name": "hp"}, "base_stat": 35},
                  {"stat": {"name": "attack"}, "base_stat": 55}],
        "species": {"name": "pikachu"},
        "sprites": {"front_default": "https://example.com/pikachu.png"},
    }, {}


class TestPokeApi(_GamesTestCase):
    routes = {"https://pokeapi.co/api/v2/": _pokeapi_dispatch}

    def test_pokemon_sucesso(self):
        result = games.pokeapi_pokemon("pikachu")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "pokeapi")
        self.assertEqual(result["id"], 25)
        self.assertEqual(result["types"], ["electric"])
        self.assertEqual(result["abilities"], ["static", "lightning-rod"])
        self.assertEqual(result["stats"], {"hp": 35, "attack": 55})
        self.assertEqual(result["sprite_default"], "https://example.com/pikachu.png")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("pokeapi.co", kwargs["allowed_hosts"])

    def test_pokemon_por_id_e_nome_maiusculo(self):
        result = games.pokeapi_pokemon(25)
        self.assertTrue(result["ok"])
        self.assertIn("/pokemon/25", self.stub.calls[-1][0])
        result = games.pokeapi_pokemon("Pikachu")
        self.assertTrue(result["ok"])
        self.assertIn("/pokemon/pikachu", self.stub.calls[-1][0])

    def test_species_sucesso(self):
        result = games.pokeapi_pokemon_species("pikachu")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["names"]["ja"], "ピカチュウ")
        self.assertEqual(result["habitat"], "forest")
        self.assertEqual(result["capture_rate"], 190)
        self.assertIn("lightning storms", result["flavor_text_en"])

    def test_ability_sucesso(self):
        result = games.pokeapi_ability("static")
        self.assertTrue(result["ok"])
        self.assertEqual(result["pokemon"], ["pikachu", "raichu"])
        self.assertIn("paralyzing", result["effect_en"])

    def test_referencia_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            games.pokeapi_pokemon("com espaço")
        with self.assertRaises(ValidationError):
            games.pokeapi_pokemon(0)


class TestPokeApiNotFound(_GamesTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = games.pokeapi_pokemon("inexistente")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- TheGamesDB -------------------------------------------------------------

def _thegamesdb_dispatch(url: str):
    if "/Games/ByGameName" in url:
        return 200, {"code": 200, "status": "Success", "data": {
            "count": 1,
            "games": [{"id": 1, "game_title": "Super Mario Bros.",
                       "platform": 7, "release_date": "1985-09-13",
                       "overview": "Jogo de plataforma clássico."}],
        }}, {}
    if "/Games/ByGameID" in url:
        return 200, {"code": 200, "status": "Success", "data": {
            "count": 1,
            "games": [{"id": 1, "game_title": "Super Mario Bros.",
                       "platform": 7, "release_date": "1985-09-13",
                       "overview": "Jogo de plataforma clássico.",
                       "genres": ["Platform"], "developers": ["Nintendo"],
                       "publishers": ["Nintendo"], "players": "1",
                       "coop": "No"}],
            "boxart": {
                "front": [{"filename": "boxart/front/1-1.jpg"}],
                "back": [{"filename": "boxart/back/1-1.jpg"}],
            },
        }}, {}
    if "/Platforms" in url:
        return 200, {"code": 200, "status": "Success", "data": {
            "count": 2,
            "platforms": [
                {"id": 7, "name": "Nintendo Entertainment System",
                 "alias": "nes", "icon": "https://example.com/nes.png",
                 "overview": "Console 8-bit."},
                {"id": 1, "name": "Atari 2600", "alias": "atari2600",
                 "icon": "https://example.com/atari.png", "overview": "Console."},
            ],
        }}, {}
    return 200, {"code": 200, "status": "Success", "data": {}}, {}


class TestTheGamesDB(_GamesTestCase):
    routes = {"https://api.thegamesdb.net/v1/": _thegamesdb_dispatch}

    def test_search_sucesso(self):
        result = games.thegamesdb_search_games("Super Mario Bros.")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "thegamesdb")
        self.assertEqual(result["games"][0]["game_title"], "Super Mario Bros.")
        self.assertEqual(result["games"][0]["platform"], 7)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.thegamesdb.net", kwargs["allowed_hosts"])
        self.assertIn("test-thegamesdb-key", self.stub.calls[-1][0])

    def test_details_sucesso(self):
        result = games.thegamesdb_game_details(1)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["developers"], ["Nintendo"])
        self.assertEqual(result["boxart"]["front"], "boxart/front/1-1.jpg")

    def test_platforms_sucesso(self):
        result = games.thegamesdb_platforms()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["platforms"][0]["alias"], "nes")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"THEGAMESDB_API_KEY": ""}):
            result = games.thegamesdb_platforms()
        self.assertFalse(result["ok"])
        self.assertIn("THEGAMESDB_API_KEY", result["error"])

    def test_nome_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            games.thegamesdb_search_games("   ")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            games.thegamesdb_game_details(0)


class TestTheGamesDBNotFound(_GamesTestCase):
    routes = {}

    def test_404_details_vira_found_false(self):
        result = games.thegamesdb_game_details(1)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in games.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(games.__all__))
        self.assertEqual(len(games.SOURCES), 10)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in games.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(games, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("steamspy", "speedrun", "freetogame", "cheapshark",
                    "gamerpower", "pokeapi"):
            self.assertFalse(games.SOURCES[key]["needs_key"], key)
        for key in ("steam", "rawg", "igdb", "thegamesdb"):
            self.assertTrue(games.SOURCES[key]["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(games.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
