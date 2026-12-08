"""Testes dos conectores OSINT de esportes — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_sports.FETCH`` trocado por stub).
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_sports as sports
from garbage_intel.net import FetchResult

ALL_KEYS = {
    "API_FOOTBALL_API_KEY": "test-api-football-key",
    "FOOTBALL_DATA_API_KEY": "test-football-data-key",
    "THESPORTSDB_API_KEY": "test-thesportsdb-key",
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


class _SportsTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = sports.FETCH
        self.stub = _StubFetch(self.routes)
        sports.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        sports.FETCH = self._orig_fetch


# --- Fixtures ----------------------------------------------------------------

_API_FOOTBALL_LEAGUES = {
    "response": [
        {"league": {"id": 39, "name": "Premier League", "type": "League",
                    "logo": "https://example.com/pl.png"},
         "country": {"name": "England", "code": "GB"},
         "seasons": [{"year": 2024}, {"year": 2023}]},
        {"league": {"id": 71, "name": "Serie A", "type": "League",
                    "logo": "https://example.com/br.png"},
         "country": {"name": "Brazil", "code": "BR"},
         "seasons": [{"year": 2024}]},
    ],
}
_API_FOOTBALL_STANDINGS = {
    "response": [
        {"league": {"id": 39, "standings": [[
            {"rank": 1, "team": {"id": 33, "name": "Manchester United"},
             "points": 89, "goalsDiff": 45, "form": "WWDLW",
             "all": {"played": 38, "win": 28, "draw": 5, "lose": 5,
                     "goals": {"for": 85, "against": 40}}},
            {"rank": 2, "team": {"id": 40, "name": "Liverpool"},
             "points": 82, "goalsDiff": 38, "form": "WLWWW",
             "all": {"played": 38, "win": 26, "draw": 4, "lose": 8,
                     "goals": {"for": 80, "against": 42}}},
        ]]}}
    ],
}
_API_FOOTBALL_FIXTURES = {
    "response": [
        {"fixture": {"id": 1001, "date": "2024-08-17T14:00:00+00:00",
                     "status": {"short": "FT", "long": "Match Finished"}},
         "league": {"name": "Premier League", "round": "Regular Season - 1",
                    "season": 2024},
         "teams": {"home": {"name": "Arsenal"}, "away": {"name": "Chelsea"}},
         "goals": {"home": 2, "away": 0}},
    ],
}
_API_FOOTBALL_TEAMS = {
    "response": [
        {"team": {"id": 33, "name": "Manchester United", "code": "MUN",
                  "country": "England", "founded": 1878,
                  "logo": "https://example.com/mu.png"},
         "venue": {"name": "Old Trafford", "city": "Manchester"}},
    ],
}
_API_FOOTBALL_TOPSCORERS = {
    "response": [
        {"player": {"id": 1, "name": "Erling Haaland"},
         "statistics": [{"team": {"name": "Manchester City"},
                         "goals": {"total": 27, "assists": 5},
                         "games": {"appearences": 31, "minutes": 2700}}]},
    ],
}

_FOOTBALL_DATA_COMPETITIONS = {
    "competitions": [
        {"id": 2021, "code": "PL", "name": "Premier League", "type": "LEAGUE",
         "area": {"name": "England"}, "plan": "TIER_ONE",
         "currentSeason": {"startDate": "2024-08-16", "endDate": "2025-05-25"}},
        {"id": 2013, "code": "BSA", "name": "Campeonato Brasileiro Série A",
         "type": "LEAGUE", "area": {"name": "Brazil"}, "plan": "TIER_ONE",
         "currentSeason": {"startDate": "2024-04-13", "endDate": "2024-12-08"}},
    ],
}
_FOOTBALL_DATA_STANDINGS = {
    "standings": [
        {"type": "TOTAL", "table": [
            {"position": 1, "team": {"id": 57, "shortName": "Arsenal",
                                     "name": "Arsenal FC"},
             "playedGames": 38, "won": 28, "draw": 5, "lost": 5, "points": 89,
             "goalsFor": 85, "goalsAgainst": 40, "goalDifference": 45,
             "form": "W,W,D,L,W"},
        ]},
        {"type": "HOME", "table": []},
    ],
}
_FOOTBALL_DATA_MATCHES = {
    "matches": [
        {"id": 1, "utcDate": "2024-08-17T14:00:00Z", "status": "FINISHED",
         "matchday": 1, "stage": "REGULAR_SEASON",
         "homeTeam": {"shortName": "Arsenal"}, "awayTeam": {"shortName": "Chelsea"},
         "score": {"winner": "HOME_TEAM", "fullTime": {"home": 2, "away": 0}}},
    ],
}
_FOOTBALL_DATA_SCORERS = {
    "scorers": [
        {"player": {"id": 1, "name": "Haaland", "position": "Offence",
                    "nationality": "Norway"},
         "team": {"shortName": "Man City"}, "goals": 27, "assists": 5,
         "penalties": 3, "playedMatches": 31},
        {"player": {"id": 2, "name": "Salah", "position": "Offence",
                    "nationality": "Egypt"},
         "team": {"shortName": "Liverpool"}, "goals": 25, "assists": 10,
         "penalties": 4, "playedMatches": 32},
    ],
}
_FOOTBALL_DATA_TEAM = {
    "id": 64, "name": "Liverpool FC", "shortName": "Liverpool", "tla": "LIV",
    "crest": "https://example.com/liv.png", "founded": 1892, "venue": "Anfield",
    "squad": [
        {"id": 1, "name": "Alisson", "position": "Goalkeeper",
         "dateOfBirth": "1992-10-02", "nationality": "Brazil"},
    ],
}

_THESPORTSDB_TEAM = {
    "idTeam": "133604", "strTeam": "Arsenal", "strTeamShort": "ARS",
    "strAlternate": "Arsenal FC", "strSport": "Soccer",
    "strLeague": "English Premier League", "strCountry": "England",
    "strTeamBadge": "https://example.com/badge.png",
    "strStadium": "Emirates Stadium", "strWebsite": "arsenal.com",
    "strDescriptionEN": "Clube de Londres.",
    "strFacebook": "fb.com/arsenal", "strTwitter": "x.com/arsenal",
    "strInstagram": "instagram.com/arsenal",
}
_THESPORTSDB_PLAYER = {
    "idPlayer": "34145937", "strPlayer": "Bukayo Saka", "strTeam": "Arsenal",
    "strSport": "Soccer", "strPosition": "Right Wing",
    "strNationality": "England", "dateBorn": "2001-09-05",
    "strThumb": "https://example.com/saka.png",
    "strDescriptionEN": "Ponta do Arsenal.",
}
_THESPORTSDB_EVENT = {
    "idEvent": "1", "strEvent": "Arsenal vs Chelsea",
    "strLeague": "English Premier League", "strSeason": "2024-2025",
    "dateEvent": "2024-08-17", "strTime": "14:00:00",
    "strHomeTeam": "Arsenal", "strAwayTeam": "Chelsea",
    "intHomeScore": "2", "intAwayScore": "0",
    "strStatus": "Match Finished", "strVenue": "Emirates Stadium",
}

_OPENLIGADB_LEAGUES = [
    {"leagueShortcut": "bl1", "leagueName": "1. Bundesliga", "leagueSeason": 2026,
     "sport": {"sportName": "Fußball"}},
    {"leagueShortcut": "pl", "leagueName": "Premier League", "leagueSeason": 2026,
     "sport": {"sportName": "Fußball"}},
]
_OPENLIGADB_MATCHES = [
    {"matchID": 1, "matchDateTime": "2026-08-22T13:30:00",
     "group": {"groupOrderID": 1, "groupName": "1. Spieltag"},
     "team1": {"teamName": "Bayern"}, "team2": {"teamName": "Dortmund"},
     "matchResults": [{"resultName": "Halbzeit", "pointsTeam1": 1, "pointsTeam2": 0},
                      {"resultName": "Endergebnis", "pointsTeam1": 2, "pointsTeam2": 1}],
     "matchIsFinished": True},
]
_OPENLIGADB_TABLE = [
    {"place": 1, "teamName": "Bayern", "teamInfoId": 1, "matches": 34,
     "won": 25, "draw": 5, "lost": 4, "goals": 80, "opponentGoals": 30,
     "goalDiff": 50, "points": 80},
]
_OPENLIGADB_SCORERS = [
    {"goalGetterName": "Harry Kane", "goalGetterId": 1,
     "teamName": "Bayern", "goalCount": 30},
]

_JOLPICA_RACE = {
    "season": "2024", "round": "1", "raceName": "Bahrain Grand Prix",
    "Circuit": {"circuitName": "Bahrain International Circuit",
                "Location": {"locality": "Sakhir", "country": "Bahrain"}},
    "date": "2024-03-02", "time": "15:00:00Z",
}
_JOLPICA_RESULT = {
    "position": "1",
    "Driver": {"driverId": "max_verstappen", "givenName": "Max",
               "familyName": "Verstappen", "code": "VER"},
    "Constructor": {"name": "Red Bull"}, "grid": "1", "laps": "57",
    "status": "Finished", "Time": {"time": "1:31:44.742"}, "points": "25",
    "FastestLap": {"rank": "1", "Time": {"time": "1:32.608"}},
}
_JOLPICA_DRIVER_STANDING = {
    "position": "1", "points": "437", "wins": "9",
    "Driver": {"driverId": "max_verstappen", "givenName": "Max",
               "familyName": "Verstappen", "code": "VER"},
    "Constructors": [{"name": "Red Bull"}],
}
_JOLPICA_CONSTRUCTOR_STANDING = {
    "position": "1", "points": "589", "wins": "9",
    "Constructor": {"constructorId": "red_bull", "name": "Red Bull",
                    "nationality": "Austrian"},
}
_JOLPICA_DRIVER = {
    "driverId": "max_verstappen", "givenName": "Max", "familyName": "Verstappen",
    "code": "VER", "permanentNumber": "33", "dateOfBirth": "1997-09-30",
    "nationality": "Dutch", "url": "https://example.com/verstappen",
}
_JOLPICA_CIRCUIT = {
    "circuitId": "bahrain", "circuitName": "Bahrain International Circuit",
    "Location": {"locality": "Sakhir", "country": "Bahrain",
                 "lat": "26.0325", "long": "50.5106"},
    "url": "https://example.com/bahrain",
}


def _jolpica_dispatch(url: str):
    if url.endswith("/current.json") or url.endswith("/2024.json"):
        return 200, {"MRData": {"RaceTable": {"Races": [_JOLPICA_RACE]}}}, {}
    if "/results.json" in url:
        race = dict(_JOLPICA_RACE)
        race["Results"] = [_JOLPICA_RESULT]
        return 200, {"MRData": {"RaceTable": {"Races": [race]}}}, {}
    if "driverStandings.json" in url:
        return 200, {"MRData": {"StandingsTable": {"StandingsLists": [
            {"DriverStandings": [_JOLPICA_DRIVER_STANDING]}]}}}, {}
    if "constructorStandings.json" in url:
        return 200, {"MRData": {"StandingsTable": {"StandingsLists": [
            {"ConstructorStandings": [_JOLPICA_CONSTRUCTOR_STANDING]}]}}}, {}
    if "/drivers/" in url:
        return 200, {"MRData": {"DriverTable": {"Drivers": [_JOLPICA_DRIVER]}}}, {}
    if "circuits.json" in url:
        return 200, {"MRData": {"CircuitTable": {"Circuits": [_JOLPICA_CIRCUIT]}}}, {}
    return 404, None, {}


_OPENF1_SESSION = {
    "session_key": 9839, "session_name": "Race", "session_type": "Race",
    "circuit_short_name": "Bahrain", "country_name": "Bahrain",
    "location": "Sakhir", "year": 2024,
    "date_start": "2024-03-02T15:00:00", "date_end": "2024-03-02T17:00:00",
}
_OPENF1_DRIVER = {
    "driver_number": 44, "full_name": "Lewis Hamilton", "name_acronym": "HAM",
    "team_name": "Mercedes", "team_colour": "27F4D2", "country_code": "GBR",
    "headshot_url": "https://example.com/ham.png",
}
_OPENF1_LAP = {
    "driver_number": 44, "lap_number": 1, "lap_duration": 95.123,
    "duration_sector_1": 30.1, "duration_sector_2": 32.0,
    "duration_sector_3": 33.0, "is_pit_out_lap": False,
    "date_start": "2024-03-02T15:01:00",
    "segments_sector_1": [2049], "segments_sector_2": [2049],
    "segments_sector_3": [2049],
}
_OPENF1_CAR = {
    "date": "2024-03-02T15:01:00.000", "speed": 320, "rpm": 12000,
    "n_gear": 8, "throttle": 100, "brake": 0, "drs": 8,
}
_OPENF1_WEATHER = {
    "date": "2024-03-02T15:00:00", "air_temperature": 28.5,
    "track_temperature": 35.0, "humidity": 40.0, "wind_speed": 5.0,
    "wind_direction": 180, "rainfall": 0,
}
_OPENF1_PIT = {
    "driver_number": 44, "lap_number": 20, "pit_duration": 2.5,
    "date": "2024-03-02T15:30:00",
}


# --- API-Football -----------------------------------------------------------

def _api_football_dispatch(url: str):
    if "/leagues" in url:
        return 200, _API_FOOTBALL_LEAGUES, {}
    if "/standings" in url:
        return 200, _API_FOOTBALL_STANDINGS, {}
    if "/fixtures" in url:
        return 200, _API_FOOTBALL_FIXTURES, {}
    if "/teams" in url:
        return 200, _API_FOOTBALL_TEAMS, {}
    if "/players/topscorers" in url:
        return 200, _API_FOOTBALL_TOPSCORERS, {}
    return 404, None, {}


class TestApiFootball(_SportsTestCase):
    routes = {"https://v3.football.api-sports.io/": _api_football_dispatch}

    def test_leagues_sucesso(self):
        result = sports.api_football_leagues(country="Brazil")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "api_football")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["leagues"][0]["name"], "Premier League")
        self.assertEqual(result["leagues"][1]["seasons"], [2024])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("v3.football.api-sports.io", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["x-apisports-key"], "test-api-football-key")

    def test_standings_sucesso(self):
        result = sports.api_football_standings(39, 2024)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["standings"][0]["team"], "Manchester United")
        self.assertEqual(result["standings"][0]["points"], 89)
        self.assertEqual(result["standings"][0]["goals_for"], 85)
        self.assertIn("league=39", self.stub.calls[-1][0])
        self.assertIn("season=2024", self.stub.calls[-1][0])

    def test_fixtures_por_liga_e_temporada(self):
        result = sports.api_football_fixtures(league=39, season=2024)
        self.assertTrue(result["ok"])
        self.assertEqual(result["fixtures"][0]["home_team"], "Arsenal")
        self.assertEqual(result["fixtures"][0]["home_goals"], 2)
        self.assertEqual(result["fixtures"][0]["status"], "FT")

    def test_fixtures_por_data(self):
        result = sports.api_football_fixtures(date="2024-08-17")
        self.assertTrue(result["ok"])
        self.assertIn("date=2024-08-17", self.stub.calls[-1][0])

    def test_team_search_sucesso(self):
        result = sports.api_football_team_search("Manchester United")
        self.assertTrue(result["ok"])
        self.assertEqual(result["teams"][0]["venue"], "Old Trafford")
        self.assertEqual(result["teams"][0]["founded"], 1878)

    def test_topscorers_sucesso(self):
        result = sports.api_football_topscorers(39, 2024)
        self.assertTrue(result["ok"])
        self.assertEqual(result["scorers"][0]["player"], "Erling Haaland")
        self.assertEqual(result["scorers"][0]["goals"], 27)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"API_FOOTBALL_API_KEY": ""}):
            result = sports.api_football_standings(39, 2024)
        self.assertFalse(result["ok"])
        self.assertIn("API_FOOTBALL_API_KEY", result["error"])

    def test_sem_filtro_levanta(self):
        with self.assertRaises(ValidationError):
            sports.api_football_fixtures()

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            sports.api_football_fixtures(date="17/08/2024")

    def test_liga_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            sports.api_football_standings(0, 2024)

    def test_nome_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            sports.api_football_team_search("   ")


class TestApiFootballErrorsEnvelope(_SportsTestCase):
    routes = {"https://v3.football.api-sports.io/": (
        200, {"response": [], "errors": {"rateLimit": "You have reached the request limit"}},
        {},
    )}

    def test_errors_nao_vazio_vira_erro(self):
        result = sports.api_football_standings(39, 2024)
        self.assertFalse(result["ok"])
        self.assertIn("rateLimit", result["error"])


class TestApiFootballRateLimit(_SportsTestCase):
    routes = {"https://v3.football.api-sports.io/": (
        429, {"message": "too many"}, {"retry-after": "60"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = sports.api_football_leagues()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


class TestApiFootballInvalidJson(_SportsTestCase):
    routes = {"https://v3.football.api-sports.io/": (200, b"nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = sports.api_football_leagues()
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- football-data.org ------------------------------------------------------

class TestFootballData(_SportsTestCase):
    routes = {
        "https://api.football-data.org/v4/competitions/BSA/standings": (
            200, _FOOTBALL_DATA_STANDINGS, {},
        ),
        "https://api.football-data.org/v4/competitions/BSA/matches": (
            200, _FOOTBALL_DATA_MATCHES, {},
        ),
        "https://api.football-data.org/v4/competitions/BSA/scorers": (
            200, _FOOTBALL_DATA_SCORERS, {},
        ),
        "https://api.football-data.org/v4/competitions": (
            200, _FOOTBALL_DATA_COMPETITIONS, {},
        ),
        "https://api.football-data.org/v4/teams/": (
            200, _FOOTBALL_DATA_TEAM, {},
        ),
    }

    def test_competitions_sucesso(self):
        result = sports.football_data_competitions()
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "football_data")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["competitions"][1]["code"], "BSA")
        self.assertEqual(result["competitions"][1]["area"], "Brazil")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.football-data.org", kwargs["allowed_hosts"])

    def test_standings_sucesso(self):
        result = sports.football_data_standings("BSA")
        self.assertTrue(result["ok"])
        self.assertEqual(result["standings"][0]["team"], "Arsenal")
        self.assertEqual(result["standings"][0]["points"], 89)
        self.assertEqual(result["standings"][0]["form"], "W,W,D,L,W")
        _, kwargs = self.stub.calls[-1]
        self.assertEqual(kwargs["headers"]["X-Auth-Token"], "test-football-data-key")

    def test_matches_com_filtros(self):
        result = sports.football_data_matches("BSA", season=2024, matchday=1,
                                              status="FINISHED")
        self.assertTrue(result["ok"])
        self.assertEqual(result["matches"][0]["home_goals"], 2)
        self.assertEqual(result["matches"][0]["winner"], "HOME_TEAM")
        url = self.stub.calls[-1][0]
        self.assertIn("season=2024", url)
        self.assertIn("matchday=1", url)
        self.assertIn("status=FINISHED", url)

    def test_scorers_com_limite(self):
        result = sports.football_data_scorers("BSA", limit=1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["scorers"][0]["player"], "Haaland")

    def test_team_sucesso(self):
        result = sports.football_data_team(64)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "Liverpool FC")
        self.assertEqual(result["squad"][0]["name"], "Alisson")
        self.assertEqual(result["squad_count"], 1)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"FOOTBALL_DATA_API_KEY": ""}):
            result = sports.football_data_standings("BSA")
        self.assertFalse(result["ok"])
        self.assertIn("FOOTBALL_DATA_API_KEY", result["error"])

    def test_competicao_fora_do_plano_levanta(self):
        with self.assertRaises(ValidationError):
            sports.football_data_standings("XYZ")
        with self.assertRaises(ValidationError):
            sports.football_data_matches("NBA")

    def test_status_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.football_data_matches("BSA", status="JOGANDO")

    def test_matchday_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.football_data_matches("BSA", matchday=99)


class TestFootballDataTeamNotFound(_SportsTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = sports.football_data_team(999999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestFootballDataForbidden(_SportsTestCase):
    routes = {"https://api.football-data.org/v4/competitions": (
        403, {"message": "The resource you are looking for is restricted"},
        {},
    )}

    def test_403_nao_levanta(self):
        result = sports.football_data_standings("BSA")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- TheSportsDB ------------------------------------------------------------

class TestTheSportsDB(_SportsTestCase):
    routes = {
        "https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/searchteams.php": (
            200, {"teams": [_THESPORTSDB_TEAM]}, {},
        ),
        "https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/lookupteam.php": (
            200, {"teams": [_THESPORTSDB_TEAM]}, {},
        ),
        "https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/searchplayers.php": (
            200, {"player": [_THESPORTSDB_PLAYER]}, {},
        ),
        "https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/lookuptable.php": (
            200, {"table": [
                {"intRank": "1", "strTeam": "Arsenal", "idTeam": "133604",
                 "intPlayed": "38", "intWin": "28", "intDraw": "5",
                 "intLoss": "5", "intGoalsFor": "85", "intGoalsAgainst": "40",
                 "intGoalDifference": "45", "intPoints": "89"}]}, {},
        ),
        "https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/eventsnext.php": (
            200, {"events": [dict(_THESPORTSDB_EVENT, intHomeScore=None,
                                  intAwayScore=None, strStatus="Not Started")]}, {},
        ),
        "https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/eventslast.php": (
            200, {"results": [_THESPORTSDB_EVENT]}, {},
        ),
    }

    def test_search_team_sucesso(self):
        result = sports.thesportsdb_search_team("Arsenal")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "thesportsdb")
        self.assertEqual(result["teams"][0]["name"], "Arsenal")
        self.assertEqual(result["teams"][0]["stadium"], "Emirates Stadium")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.thesportsdb.com", kwargs["allowed_hosts"])
        self.assertIn("t=Arsenal", self.stub.calls[-1][0])

    def test_team_sucesso(self):
        result = sports.thesportsdb_team(133604)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "Arsenal")
        self.assertEqual(result["website"], "arsenal.com")

    def test_search_player_sucesso(self):
        result = sports.thesportsdb_search_player("Saka")
        self.assertTrue(result["ok"])
        self.assertEqual(result["players"][0]["position"], "Right Wing")
        self.assertEqual(result["players"][0]["nationality"], "England")

    def test_league_table_sucesso(self):
        result = sports.thesportsdb_league_table(4328, "2024-2025")
        self.assertTrue(result["ok"])
        self.assertEqual(result["table"][0]["team"], "Arsenal")
        self.assertEqual(result["table"][0]["points"], 89)
        url = self.stub.calls[-1][0]
        self.assertIn("l=4328", url)
        self.assertIn("s=2024-2025", url)

    def test_next_events_sucesso(self):
        result = sports.thesportsdb_next_events(133604)
        self.assertTrue(result["ok"])
        self.assertEqual(result["events"][0]["status"], "Not Started")
        self.assertIsNone(result["events"][0]["home_score"])

    def test_last_events_sucesso(self):
        result = sports.thesportsdb_last_events(133604)
        self.assertTrue(result["ok"])
        self.assertEqual(result["events"][0]["home_score"], "2")

    def test_temporada_fora_do_formato_levanta(self):
        with self.assertRaises(ValidationError):
            sports.thesportsdb_league_table(4328, "2024")

    def test_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.thesportsdb_team(0)
        with self.assertRaises(ValidationError):
            sports.thesportsdb_search_player("  ")


class TestTheSportsDBTeamEmpty(_SportsTestCase):
    routes = {"https://www.thesportsdb.com/api/v1/json/test-thesportsdb-key/lookupteam.php": (
        200, {"teams": None}, {},
    )}

    def test_time_inexistente_vira_found_false(self):
        result = sports.thesportsdb_team(999999)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestTheSportsDBPublicKey(_SportsTestCase):
    routes = {"https://www.thesportsdb.com/api/v1/json/123/searchteams.php": (
        200, {"teams": [_THESPORTSDB_TEAM]}, {},
    )}

    def test_sem_chave_no_ambiente_usa_chave_publica_123(self):
        with mock.patch.dict(os.environ, {"THESPORTSDB_API_KEY": ""}):
            result = sports.thesportsdb_search_team("Arsenal")
        self.assertTrue(result["ok"])
        self.assertIn("/json/123/", self.stub.calls[-1][0])


# --- OpenLigaDB -------------------------------------------------------------

class TestOpenLigaDB(_SportsTestCase):
    routes = {
        "https://api.openligadb.de/getavailableleagues": (
            200, _OPENLIGADB_LEAGUES, {},
        ),
        "https://api.openligadb.de/getmatchdata/bl1": (
            200, _OPENLIGADB_MATCHES, {},
        ),
        "https://api.openligadb.de/getbltable/bl1/2026": (
            200, _OPENLIGADB_TABLE, {},
        ),
        "https://api.openligadb.de/getgoalgetters/bl1/2026": (
            200, _OPENLIGADB_SCORERS, {},
        ),
    }

    def test_leagues_sucesso(self):
        result = sports.openligadb_leagues()
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "openligadb")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["leagues"][0]["shortcut"], "bl1")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.openligadb.de", kwargs["allowed_hosts"])

    def test_matches_rodada_atual(self):
        result = sports.openligadb_matches("bl1")
        self.assertTrue(result["ok"])
        self.assertEqual(result["matches"][0]["home_team"], "Bayern")
        self.assertEqual(result["matches"][0]["home_goals"], 2)
        self.assertTrue(result["matches"][0]["finished"])

    def test_matches_com_temporada_e_rodada(self):
        result = sports.openligadb_matches("bl1", season=2026, matchday=1)
        self.assertTrue(result["ok"])
        self.assertIn("/getmatchdata/bl1/2026/1", self.stub.calls[-1][0])

    def test_table_sucesso(self):
        result = sports.openligadb_table("BL1", 2026)
        self.assertTrue(result["ok"])
        self.assertEqual(result["table"][0]["team"], "Bayern")
        self.assertEqual(result["table"][0]["points"], 80)
        self.assertIn("/getbltable/bl1/2026", self.stub.calls[-1][0])

    def test_scorers_sucesso(self):
        result = sports.openligadb_scorers("bl1", 2026)
        self.assertTrue(result["ok"])
        self.assertEqual(result["scorers"][0]["player"], "Harry Kane")
        self.assertEqual(result["scorers"][0]["goals"], 30)

    def test_atalho_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openligadb_matches("Bundesliga 1!")
        with self.assertRaises(ValidationError):
            sports.openligadb_table("b", 2026)

    def test_rodada_sem_temporada_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openligadb_matches("bl1", matchday=1)

    def test_ano_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openligadb_table("bl1", 1999)


# --- Jolpica F1 -------------------------------------------------------------

class TestJolpica(_SportsTestCase):
    routes = {"https://api.jolpi.ca/ergast/f1/": _jolpica_dispatch}

    def test_calendar_sucesso(self):
        result = sports.jolpica_season_calendar(2024)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "jolpica")
        self.assertEqual(result["races"][0]["name"], "Bahrain Grand Prix")
        self.assertEqual(result["races"][0]["country"], "Bahrain")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.jolpi.ca", kwargs["allowed_hosts"])
        self.assertIn("Garbeige", kwargs["headers"]["User-Agent"])

    def test_race_results_ultima_corrida(self):
        result = sports.jolpica_race_results()
        self.assertTrue(result["ok"])
        self.assertEqual(result["race"]["name"], "Bahrain Grand Prix")
        self.assertEqual(result["results"][0]["driver"], "Max Verstappen")
        self.assertEqual(result["results"][0]["points"], 25)
        self.assertEqual(result["results"][0]["fastest_lap_time"], "1:32.608")
        self.assertIn("/current/last/results.json", self.stub.calls[-1][0])

    def test_driver_standings_sucesso(self):
        result = sports.jolpica_driver_standings(2024)
        self.assertTrue(result["ok"])
        self.assertEqual(result["standings"][0]["driver"], "Max Verstappen")
        self.assertEqual(result["standings"][0]["points"], 437)
        self.assertEqual(result["standings"][0]["wins"], 9)
        self.assertEqual(result["standings"][0]["constructor"], "Red Bull")

    def test_constructor_standings_sucesso(self):
        result = sports.jolpica_constructor_standings("current")
        self.assertTrue(result["ok"])
        self.assertEqual(result["standings"][0]["constructor"], "Red Bull")
        self.assertEqual(result["standings"][0]["points"], 589)

    def test_driver_sucesso(self):
        result = sports.jolpica_driver("max_verstappen")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "Max Verstappen")
        self.assertEqual(result["permanent_number"], "33")
        self.assertEqual(result["nationality"], "Dutch")

    def test_circuits_todos(self):
        result = sports.jolpica_circuits()
        self.assertTrue(result["ok"])
        self.assertEqual(result["circuits"][0]["name"], "Bahrain International Circuit")
        self.assertEqual(result["circuits"][0]["latitude"], "26.0325")

    def test_circuits_por_temporada(self):
        result = sports.jolpica_circuits(2024)
        self.assertTrue(result["ok"])
        self.assertIn("/2024/circuits.json", self.stub.calls[-1][0])

    def test_temporada_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            sports.jolpica_season_calendar(1949)
        with self.assertRaises(ValidationError):
            sports.jolpica_driver_standings("ontem")

    def test_rodada_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            sports.jolpica_race_results(round=0)
        with self.assertRaises(ValidationError):
            sports.jolpica_race_results(round="primeira")

    def test_driver_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            sports.jolpica_driver("   ")


class TestJolpicaDriverNotFound(_SportsTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = sports.jolpica_driver("piloto_inexistente")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestJolpicaRateLimit(_SportsTestCase):
    routes = {"https://api.jolpi.ca/ergast/f1/": (
        429, {"MRData": {}}, {"retry-after": "120"},
    )}

    def test_429_registra_retry_after(self):
        result = sports.jolpica_season_calendar()
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "120")


# --- OpenF1 -----------------------------------------------------------------

class TestOpenF1(_SportsTestCase):
    routes = {
        "https://api.openf1.org/v1/sessions": (200, [_OPENF1_SESSION], {}),
        "https://api.openf1.org/v1/drivers": (200, [_OPENF1_DRIVER], {}),
        "https://api.openf1.org/v1/laps": (200, [_OPENF1_LAP], {}),
        "https://api.openf1.org/v1/car_data": (
            200, [_OPENF1_CAR, dict(_OPENF1_CAR, speed=310),
                  dict(_OPENF1_CAR, speed=300)], {},
        ),
        "https://api.openf1.org/v1/weather": (200, [_OPENF1_WEATHER], {}),
        "https://api.openf1.org/v1/pit": (200, [_OPENF1_PIT], {}),
    }

    def test_sessions_sucesso(self):
        result = sports.openf1_sessions(year=2024, session_type="Race")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "openf1")
        self.assertEqual(result["sessions"][0]["session_key"], 9839)
        self.assertEqual(result["sessions"][0]["circuit"], "Bahrain")
        url = self.stub.calls[-1][0]
        self.assertIn("year=2024", url)
        self.assertIn("session_type=Race", url)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.openf1.org", kwargs["allowed_hosts"])

    def test_drivers_sucesso(self):
        result = sports.openf1_drivers(9839)
        self.assertTrue(result["ok"])
        self.assertEqual(result["drivers"][0]["name"], "Lewis Hamilton")
        self.assertEqual(result["drivers"][0]["acronym"], "HAM")
        self.assertIn("session_key=9839", self.stub.calls[-1][0])

    def test_drivers_latest(self):
        result = sports.openf1_drivers("latest")
        self.assertTrue(result["ok"])
        self.assertIn("session_key=latest", self.stub.calls[-1][0])

    def test_laps_com_filtros(self):
        result = sports.openf1_laps(9839, driver_number=44, lap_number=1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["laps"][0]["lap_duration"], 95.123)
        self.assertEqual(result["laps"][0]["duration_sector_1"], 30.1)
        url = self.stub.calls[-1][0]
        self.assertIn("driver_number=44", url)
        self.assertIn("lap_number=1", url)

    def test_car_data_corta_por_limite(self):
        result = sports.openf1_car_data(9839, 44, limit=2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["samples"][0]["speed"], 320)
        self.assertEqual(result["samples"][1]["speed"], 310)

    def test_weather_sucesso(self):
        result = sports.openf1_weather(9839)
        self.assertTrue(result["ok"])
        self.assertEqual(result["readings"][0]["air_temperature"], 28.5)
        self.assertEqual(result["readings"][0]["track_temperature"], 35.0)

    def test_pit_stops_sucesso(self):
        result = sports.openf1_pit_stops(9839, driver_number=44)
        self.assertTrue(result["ok"])
        self.assertEqual(result["pit_stops"][0]["pit_duration"], 2.5)
        self.assertIn("driver_number=44", self.stub.calls[-1][0])

    def test_session_key_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openf1_drivers(0)
        with self.assertRaises(ValidationError):
            sports.openf1_laps("primeira")

    def test_tipo_de_sessao_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openf1_sessions(session_type="Treino")

    def test_ano_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openf1_sessions(year=2020)

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            sports.openf1_car_data(9839, 44, limit=0)


class TestOpenF1HttpError(_SportsTestCase):
    routes = {"https://api.openf1.org/v1/sessions": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = sports.openf1_sessions()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in sports.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(sports.__all__))
        self.assertEqual(len(sports.SOURCES), 6)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in sports.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(sports, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("thesportsdb", "openligadb", "jolpica", "openf1"):
            self.assertFalse(sports.SOURCES[key]["needs_key"], key)
        for key in ("api_football", "football_data"):
            self.assertTrue(sports.SOURCES[key]["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(sports.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
