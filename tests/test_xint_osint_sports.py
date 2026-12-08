"""Testes de xint_osint_sports — esportes.

Fixtures sintéticas em memória, sem rede ao vivo: o FETCH do módulo é
trocado por stubs que devolvem FetchResult prontos.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_osint_sports as sports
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


_ESPN = {
    "events": [
        {
            "name": "Time A vs Time B",
            "date": "2026-12-07T00:00Z",
            "competitions": [
                {
                    "competitors": [
                        {"homeAway": "away", "score": "21", "team": {"displayName": "Time A"}},
                        {"homeAway": "home", "score": "28", "team": {"displayName": "Time B"}},
                    ]
                }
            ],
            "status": {"type": {"description": "Final"}},
        }
    ]
}

_NHL_STANDINGS = {
    "standings": [
        {
            "teamName": {"default": "Boston Bruins"},
            "points": 50,
            "wins": 24,
            "losses": 10,
            "conferenceSequence": "1",
        }
    ]
}

_NHL_SCHEDULE = {
    "games": [
        {
            "gameDate": "2026-12-08",
            "homeTeam": {"abbrev": "BOS", "placeName": {"default": "Boston"}},
            "awayTeam": {"abbrev": "NYR", "placeName": {"default": "New York"}},
        }
    ]
}

_MLB_STANDINGS = {
    "records": [
        {
            "division": {"name": "American League East"},
            "teamRecords": [
                {"team": {"name": "New York Yankees"}, "wins": 90, "losses": 72}
            ],
        }
    ]
}

_MLB_SCHEDULE = {
    "dates": [
        {
            "games": [
                {
                    "gameDate": "2026-04-01T17:05:00Z",
                    "status": {"detailedState": "Final"},
                    "teams": {
                        "home": {"score": 5, "team": {"id": 147, "name": "New York Yankees"}},
                        "away": {"score": 3, "team": {"id": 141, "name": "Toronto Blue Jays"}},
                    },
                }
            ]
        }
    ]
}

_NBA = {
    "resultSets": [
        {
            "name": "GameHeader",
            "headers": [
                "GAME_ID", "GAME_DATE_EST", "HOME_TEAM_NAME", "VISITOR_TEAM_NAME",
                "HOME_TEAM_SCORE", "VISITOR_TEAM_SCORE", "GAME_STATUS_TEXT",
            ],
            "rowSet": [
                ["1", "2026-12-07", "Lakers", "Celtics", 110, 105, "Final"],
            ],
        }
    ]
}

_BALLDONTLIE = {
    "data": [
        {
            "date": "2026-12-07",
            "status": "Final",
            "home_team": {"full_name": "Los Angeles Lakers"},
            "visitor_team": {"full_name": "Boston Celtics"},
            "home_team_score": 110,
            "visitor_team_score": 105,
        }
    ]
}

_LICHESS_NDJSON = (
    '{"id": "abc123", "status": "mate", "winner": "white", '
    '"players": {"white": {"user": {"name": "jogador1"}}, '
    '"black": {"user": {"name": "jogador2"}}}, '
    '"opening": {"name": "Defesa Siciliana"}}\n'
).encode("utf-8")

_LICHESS_PUZZLE = {
    "puzzle": {
        "id": "pz123",
        "solution": ["e4", "e5"],
        "themes": ["mateIn2"],
        "rating": 1500,
    },
    "game": {"fen": "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"},
}


class EspnTest(unittest.TestCase):
    """Placar por liga e data na ESPN."""

    def test_scoreboard_ok(self):
        stub = _RouteStub({"site.api.espn.com": _result(body=_json_body(_ESPN))})
        out = sports.osint_sports_espn_scoreboard("nfl", "2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["jogos"][0]["jogo"], "Time A vs Time B")
        self.assertEqual(out["jogos"][0]["placar"], "21 x 28")
        self.assertEqual(out["jogos"][0]["status"], "Final")
        self.assertIn("dates=20261207", stub.calls[0]["url"])

    def test_liga_invalida(self):
        with self.assertRaises(ValidationError):
            sports.osint_sports_espn_scoreboard("volei", "2026-12-07")


class NhlTest(unittest.TestCase):
    """Classificação e agenda da NHL."""

    def test_standings_ok(self):
        stub = _RouteStub({"api-web.nhle.com": _result(body=_json_body(_NHL_STANDINGS))})
        out = sports.osint_sports_nhl_standings(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["classificacao"][0]["time"], "Boston Bruins")
        self.assertEqual(out["classificacao"][0]["pontos"], 50)
        self.assertIn("standings/now", stub.calls[0]["url"])

    def test_standings_data(self):
        stub = _RouteStub({"api-web.nhle.com": _result(body=_json_body(_NHL_STANDINGS))})
        out = sports.osint_sports_nhl_standings("2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertIn("standings/2026-12-07", stub.calls[0]["url"])

    def test_schedule_ok(self):
        stub = _RouteStub({"api-web.nhle.com": _result(body=_json_body(_NHL_SCHEDULE))})
        out = sports.osint_sports_nhl_schedule("BOS", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["jogos"][0]["adversario"], "NYR")
        self.assertTrue(out["jogos"][0]["casa"])

    def test_schedule_sigla_invalida(self):
        with self.assertRaises(ValidationError):
            sports.osint_sports_nhl_schedule("BOSTON1")


class MlbTest(unittest.TestCase):
    """Classificação e agenda da MLB."""

    def test_standings_ok(self):
        stub = _RouteStub({"statsapi.mlb.com": _result(body=_json_body(_MLB_STANDINGS))})
        out = sports.osint_sports_mlb_standings(2026, fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["classificacao"][0]["time"], "New York Yankees")
        self.assertEqual(out["classificacao"][0]["vitorias"], 90)

    def test_schedule_ok(self):
        stub = _RouteStub({"statsapi.mlb.com": _result(body=_json_body(_MLB_SCHEDULE))})
        out = sports.osint_sports_mlb_schedule(147, "2026-04-01", "2026-04-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["jogos"][0]["adversario"], "Toronto Blue Jays")
        self.assertIn("Toronto Blue Jays 3 x 5", out["jogos"][0]["placar"])

    def test_schedule_datas_invertidas(self):
        with self.assertRaises(ValidationError):
            sports.osint_sports_mlb_schedule(147, "2026-04-07", "2026-04-01")


class NbaTest(unittest.TestCase):
    """Placar da NBA (Stats API)."""

    def test_scoreboard_ok(self):
        stub = _RouteStub({"stats.nba.com": _result(body=_json_body(_NBA))})
        out = sports.osint_sports_nba_scoreboard("2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["jogos"][0]["placar"], "Celtics 105 x 110 Lakers")
        self.assertEqual(out["jogos"][0]["status"], "Final")
        self.assertIn("User-Agent", stub.calls[0]["headers"])


class BalldontlieTest(unittest.TestCase):
    """Jogos da NBA no balldontlie."""

    def test_games_ok(self):
        stub = _RouteStub({"api.balldontlie.io": _result(body=_json_body(_BALLDONTLIE))})
        out = sports.osint_sports_balldontlie_games("2026-12-07", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["jogos"][0]["placar"], "Boston Celtics 105 x 110 Los Angeles Lakers")
        self.assertIn("dates%5B%5D=2026-12-07", stub.calls[0]["url"])

    def test_rede_falha(self):
        class _Raising:
            def __call__(self, url, **kwargs):
                raise NetworkError("tempo esgotado")

        out = sports.osint_sports_balldontlie_games("2026-12-07", fetcher=_Raising())
        self.assertFalse(out["ok"])
        self.assertIn("erro de rede", out["error"])


class LichessTest(unittest.TestCase):
    """Partidas públicas e puzzle do dia do Lichess."""

    def test_games_ok(self):
        stub = _RouteStub({"lichess.org/api/games": _result(body=_LICHESS_NDJSON)})
        out = sports.osint_sports_lichess_games("jogador1", fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["partidas"][0]["id"], "abc123")
        self.assertEqual(out["partidas"][0]["branco"], "jogador1")
        self.assertEqual(out["partidas"][0]["abertura"], "Defesa Siciliana")
        self.assertEqual(out["partidas"][0]["resultado"], "white")

    def test_games_usuario_invalido(self):
        with self.assertRaises(ValidationError):
            sports.osint_sports_lichess_games("jogador inválido!")

    def test_puzzle_daily_ok(self):
        stub = _RouteStub({"lichess.org/api/puzzle": _result(body=_json_body(_LICHESS_PUZZLE))})
        out = sports.osint_sports_lichess_puzzle_daily(fetcher=stub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["puzzle"]["id"], "pz123")
        self.assertEqual(out["puzzle"]["tema"], "mateIn2")
        self.assertIn("KQkq", out["puzzle"]["fen"])


if __name__ == "__main__":
    unittest.main()
