"""Conectores OSINT de esportes (área 19.4 da expansão OSINT).

Cobre futebol (API-Football, football-data.org, TheSportsDB e
OpenLigaDB) e Fórmula 1 (Jolpica F1 e OpenF1).

Limitação LGPD: resultados, tabelas, jogos e dados de atletas são
informações públicas por desenho — placares e classificações são
divulgados pelas próprias ligas. Mesmo assim, dados de atletas são
dados pessoais de pessoas identificáveis: use apenas para investigação
lícita, com finalidade legítima, não cruze com dados restritos e não
use para assédio ou exposição de dados de contato. Nenhuma função aqui
acessa contas, assinaturas ou serviços autenticados; chaves de API,
quando necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (código de competição desconhecido, ano
fora do intervalo, limite fora do intervalo, data malformada) levanta
``ValidationError``.

Endpoints: host e caminho de cada API foram confirmados por busca na
web em dez/2026, exceto o ``getgoalgetters`` da OpenLigaDB, cujo nome
segue a convenção documentada da API (jogos, tabelas e artilheiros) e
não foi re-verificado ao vivo nesta escrita — se ele mudar, a função
devolve ``ok: False`` com o HTTP recebido em vez de levantar exceção.
A chave pública ``123`` da TheSportsDB não é segredo: é a chave de
teste documentada pelo próprio serviço; uma chave pessoal pode ser
informada em ``THESPORTSDB_API_KEY``.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # API-Football (API-Sports)
    "api_football_leagues",
    "api_football_standings",
    "api_football_fixtures",
    "api_football_team_search",
    "api_football_topscorers",
    # football-data.org
    "football_data_competitions",
    "football_data_standings",
    "football_data_matches",
    "football_data_scorers",
    "football_data_team",
    # TheSportsDB
    "thesportsdb_search_team",
    "thesportsdb_team",
    "thesportsdb_search_player",
    "thesportsdb_league_table",
    "thesportsdb_next_events",
    "thesportsdb_last_events",
    # OpenLigaDB
    "openligadb_leagues",
    "openligadb_matches",
    "openligadb_table",
    "openligadb_scorers",
    # Jolpica F1
    "jolpica_season_calendar",
    "jolpica_race_results",
    "jolpica_driver_standings",
    "jolpica_constructor_standings",
    "jolpica_driver",
    "jolpica_circuits",
    # OpenF1
    "openf1_sessions",
    "openf1_drivers",
    "openf1_laps",
    "openf1_car_data",
    "openf1_weather",
    "openf1_pit_stops",
]

SOURCES: dict[str, dict[str, Any]] = {
    "api_football": {
        "name": "API-Football (API-Sports)",
        "url": "https://api-football.com",
        "needs_key": True,
        "free_tier": "100 req/dia grátis",
        "functions": [
            "api_football_leagues",
            "api_football_standings",
            "api_football_fixtures",
            "api_football_team_search",
            "api_football_topscorers",
        ],
    },
    "football_data": {
        "name": "football-data.org",
        "url": "https://football-data.org",
        "needs_key": True,
        "free_tier": "grátis; 10 req/min; 12 competições",
        "functions": [
            "football_data_competitions",
            "football_data_standings",
            "football_data_matches",
            "football_data_scorers",
            "football_data_team",
        ],
    },
    "thesportsdb": {
        "name": "TheSportsDB",
        "url": "https://thesportsdb.com",
        "needs_key": False,
        "free_tier": "chave pública 123; 30 req/min; resultados limitados",
        "functions": [
            "thesportsdb_search_team",
            "thesportsdb_team",
            "thesportsdb_search_player",
            "thesportsdb_league_table",
            "thesportsdb_next_events",
            "thesportsdb_last_events",
        ],
    },
    "openligadb": {
        "name": "OpenLigaDB",
        "url": "https://openligadb.de",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "openligadb_leagues",
            "openligadb_matches",
            "openligadb_table",
            "openligadb_scorers",
        ],
    },
    "jolpica": {
        "name": "Jolpica F1",
        "url": "https://jolpi.ca",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 500 req/hora",
        "functions": [
            "jolpica_season_calendar",
            "jolpica_race_results",
            "jolpica_driver_standings",
            "jolpica_constructor_standings",
            "jolpica_driver",
            "jolpica_circuits",
        ],
    },
    "openf1": {
        "name": "OpenF1",
        "url": "https://openf1.org",
        "needs_key": False,
        "free_tier": "histórico grátis, sem chave (desde 2023); ao vivo pago",
        "functions": [
            "openf1_sessions",
            "openf1_drivers",
            "openf1_laps",
            "openf1_car_data",
            "openf1_weather",
            "openf1_pit_stops",
        ],
    },
}

# Todas as 6 fontes da seção 19.4 foram ligadas; nenhuma ficou de fora.
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_API_FOOTBALL_API = "https://v3.football.api-sports.io"
_API_FOOTBALL_HOST = ("v3.football.api-sports.io",)
_FOOTBALL_DATA_API = "https://api.football-data.org/v4"
_FOOTBALL_DATA_HOST = ("api.football-data.org",)
_THESPORTSDB_API = "https://www.thesportsdb.com/api/v1/json"
_THESPORTSDB_HOST = ("www.thesportsdb.com",)
# Chave pública de teste documentada pela TheSportsDB (a antiga "3" foi
# desativada). Uma chave pessoal pode ser definida em THESPORTSDB_API_KEY.
_THESPORTSDB_PUBLIC_KEY = "123"
_OPENLIGADB_API = "https://api.openligadb.de"
_OPENLIGADB_HOST = ("api.openligadb.de",)
_JOLPICA_API = "https://api.jolpi.ca/ergast/f1"
_JOLPICA_HOST = ("api.jolpi.ca",)
_OPENF1_API = "https://api.openf1.org/v1"
_OPENF1_HOST = ("api.openf1.org",)

# Jolpica pede User-Agent próprio.
_USER_AGENT = "Garbeige-OSINT/1.0 (github.com/pabl0conepc-alt/Garbage)"

# football-data.org: as 12 competições do plano grátis (códigos da API).
_FOOTBALL_DATA_FREE_CODES = {
    "PL", "ELC", "BL1", "SA", "PD", "FL1", "DED", "PPL", "BSA", "CL", "EC", "WC",
}
# football-data.org: status de partida aceitos pelo endpoint de jogos.
_FOOTBALL_DATA_MATCH_STATUS = {
    "SCHEDULED", "TIMED", "IN_PLAY", "PAUSED", "FINISHED", "SUSPENDED",
    "POSTPONED", "CANCELLED", "AWARDED",
}
# OpenF1: tipos de sessão aceitos pelo endpoint /sessions.
_OPENF1_SESSION_TYPES = {
    "Practice": "Practice",
    "Qualifying": "Qualifying",
    "Race": "Race",
    "Sprint": "Sprint",
    "Sprint Qualifying": "Sprint Qualifying",
    "Sprint Shootout": "Sprint Shootout",
}

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_SEASON_RE = re.compile(r"\A\d{4}-\d{4}\Z")
_LEAGUE_SHORTCUT_RE = re.compile(r"\A[a-z0-9]{2,6}\Z")
_INT_RE = re.compile(r"\A[0-9]+\Z")

# ---------------------------------------------------------------------------
# Auxiliares de entrada e de HTTP
# ---------------------------------------------------------------------------

def _require_text(value: Any, name: str) -> str:
    """Exige texto não vazio; levanta ``ValidationError`` caso contrário."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser um texto não vazio")
    return value.strip()


def _require_limit(limit: Any, name: str = "limit", low: int = 1, high: int = 100) -> int:
    """Exige inteiro dentro do intervalo; levanta ``ValidationError``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not low <= limit <= high:
        raise ValidationError(f"{name} deve ser um inteiro entre {low} e {high}")
    return limit


def _require_int(value: Any, name: str, low: int | None = None,
                 high: int | None = None) -> int:
    """Exige inteiro (ou string de dígitos) dentro do intervalo opcional."""
    if isinstance(value, bool):
        raise ValidationError(f"{name} deve ser um inteiro")
    if isinstance(value, str):
        if not _INT_RE.match(value.strip()):
            raise ValidationError(f"{name} deve ser um inteiro")
        value = int(value.strip())
    if not isinstance(value, int):
        raise ValidationError(f"{name} deve ser um inteiro")
    if low is not None and value < low:
        raise ValidationError(f"{name} deve ser maior ou igual a {low}")
    if high is not None and value > high:
        raise ValidationError(f"{name} deve ser menor ou igual a {high}")
    return value


def _require_year(value: Any, name: str = "season", low: int = 1950,
                  high: int = 2100) -> int:
    """Exige ano (temporada) dentro do intervalo; levanta ``ValidationError``."""
    return _require_int(value, name, low=low, high=high)


def _require_date(value: Any, name: str = "date") -> str:
    """Exige data ``AAAA-MM-DD`` válida; levanta ``ValidationError``."""
    text = _require_text(value, name)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{name} deve estar no formato AAAA-MM-DD")
    year, month, day = (int(part) for part in text.split("-"))
    if not 1 <= month <= 12 or not 1 <= day <= 31:
        raise ValidationError(f"{name} inválida: {text}")
    return text


def _api_key(env_name: str) -> str | None:
    """Lê chave de API do ambiente; ``None`` quando ausente."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _header(headers: dict[str, str], name: str) -> str | None:
    """Busca cabeçalho sem diferenciar maiúsculas/minúsculas."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _rate_info(result: FetchResult) -> dict[str, Any]:
    """Extrai informações de rate limit dos cabeçalhos da resposta."""
    remaining = _header(result.headers, "x-ratelimit-remaining")
    if remaining is None:
        remaining = _header(result.headers, "x-ratelimit-requests-remaining")
    if remaining is None:
        remaining = _header(result.headers, "x-requests-available-minute")
    reset = _header(result.headers, "x-ratelimit-reset")
    retry_after = _header(result.headers, "retry-after")
    return {
        "remaining": remaining,
        "reset": reset,
        "retry_after": retry_after,
    }


def _ok(source: str, rate: dict[str, Any] | None = None, **data: Any) -> dict[str, Any]:
    """Monta retorno de sucesso: ``source`` + ``ok`` + dados + rate limit."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": None}
    return out


def _fail(source: str, error: str, rate: dict[str, Any] | None = None,
          status: int | None = None, rate_limited: bool = False,
          retry_after: str | None = None) -> dict[str, Any]:
    """Monta retorno de erro remoto: ``ok`` falso, sem levantar exceção."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        out["status"] = status
    out["rate_limited"] = rate_limited
    out["retry_after"] = retry_after
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": retry_after}
    return out


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET JSON via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(dados, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    HTTP 404 devolve ``(None, None)`` com marcador: o chamador decide se
    404 significa "não encontrado" (``found: False``) ou erro.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        result = FETCH(
            url,
            method="GET",
            headers=request_headers,
            allowed_hosts=hosts,
            timeout=20.0,
        )
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    rate = _rate_info(result)
    retry_after = _header(result.headers, "retry-after")
    if result.status == 404:
        return None, {"_not_found": True, "rate_limit": rate}
    if result.status == 429:
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429); tente novamente após o intervalo informado",
            rate=rate, status=429, rate_limited=True, retry_after=retry_after,
        )
    if result.status in (401, 403):
        return None, _fail(
            source, f"{source} recusou a requisição (HTTP {result.status}); verifique a chave de API e o plano",
            rate=rate, status=result.status,
        )
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, f"{source} retornou JSON inválido", rate=rate)


def _handle_not_found(source: str, err: dict[str, Any], message: str) -> dict[str, Any]:
    """Converte o marcador 404 em erro; demais erros passam direto."""
    if err.get("_not_found"):
        return _fail(source, message, rate=err.get("rate_limit"))
    return err


def _missing_key(source: str, env_name: str) -> dict[str, Any]:
    """Retorno de erro quando a chave de API não está configurada."""
    return _fail(
        source,
        f"chave de API não configurada: defina a variável de ambiente {env_name}",
    )


def _as_int(value: Any) -> int | None:
    """Converte int/str numérico para int; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _first_list(data: Any) -> list:
    """Extrai a primeira lista de ``data`` (ou ``[]`` quando não há lista)."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, list):
                return value
    return []


# ---------------------------------------------------------------------------
# API-Football (API-Sports)
# ---------------------------------------------------------------------------

def _api_football_query(path: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API-Football; retorna (response, erro).

    A resposta segue o envelope ``{"response": [...], "errors": {...}}``;
    ``errors`` não vazio (ex.: limite diário) vira erro sem exceção.
    """
    key = _api_key("API_FOOTBALL_API_KEY")
    if key is None:
        return None, _missing_key("api_football", "API_FOOTBALL_API_KEY")
    query = "&".join(
        f"{name}={quote(str(value))}" for name, value in params.items() if value is not None
    )
    url = f"{_API_FOOTBALL_API}/{path}" + (f"?{query}" if query else "")
    data, err = _fetch_json(
        "api_football", url, _API_FOOTBALL_HOST,
        headers={"x-apisports-key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("api_football", "recurso não encontrado na API-Football (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict):
        return None, _fail("api_football", "resposta inesperada da API-Football")
    errors = data.get("errors")
    if isinstance(errors, dict) and errors:
        detail = "; ".join(f"{name}: {value}" for name, value in errors.items())
        return None, _fail("api_football", f"API-Football respondeu erro: {detail}")
    return data.get("response"), None


def api_football_leagues(country: str | None = None,
                         season: int | None = None) -> dict[str, Any]:
    """Ligas de futebol disponíveis (API-Football, 100 req/dia grátis).

    Filtra por ``country`` (ex.: ``"Brazil"``) e/ou ``season`` (ano).
    Levanta ``ValidationError`` para ano fora de 2000..2100.
    """
    params: dict[str, Any] = {}
    if country is not None:
        params["country"] = _require_text(country, "country")
    if season is not None:
        params["season"] = _require_year(season, low=2000)
    response, err = _api_football_query("leagues", params)
    if err is not None:
        return err
    leagues = []
    if isinstance(response, list):
        for item in response:
            if not isinstance(item, dict):
                continue
            league = item.get("league") or {}
            country_info = item.get("country") or {}
            seasons = item.get("seasons") or []
            leagues.append({
                "id": league.get("id"),
                "name": league.get("name"),
                "type": league.get("type"),
                "logo": league.get("logo"),
                "country": country_info.get("name"),
                "country_code": country_info.get("code"),
                "seasons": [season_item.get("year") for season_item in seasons
                            if isinstance(season_item, dict)],
            })
    return _ok("api_football", leagues=leagues, count=len(leagues))


def api_football_standings(league: int, season: int) -> dict[str, Any]:
    """Tabela de uma liga numa temporada (API-Football, 100 req/dia grátis).

    ``league`` é o id numérico da liga (ex.: 39 = Premier League, 71 =
    Brasileirão Série A) e ``season`` o ano de início. No plano grátis,
    só temporadas de ``ano atual - 4`` até ``ano atual - 2``. Levanta
    ``ValidationError`` para ids/ano inválidos.
    """
    league_id = _require_int(league, "league", low=1)
    year = _require_year(season, low=2000)
    response, err = _api_football_query(
        "standings", {"league": league_id, "season": year}
    )
    if err is not None:
        return err
    standings = []
    if isinstance(response, list):
        for group in response:
            if not isinstance(group, dict):
                continue
            league_info = group.get("league") or {}
            for group_rows in league_info.get("standings") or []:
                if not isinstance(group_rows, list):
                    continue
                for row in group_rows:
                    if not isinstance(row, dict):
                        continue
                    team = row.get("team") or {}
                    all_stats = row.get("all") or {}
                    standings.append({
                        "rank": row.get("rank"),
                        "team_id": team.get("id"),
                        "team": team.get("name"),
                        "points": row.get("points"),
                        "played": all_stats.get("played"),
                        "win": all_stats.get("win"),
                        "draw": all_stats.get("draw"),
                        "lose": all_stats.get("lose"),
                        "goals_for": (all_stats.get("goals") or {}).get("for"),
                        "goals_against": (all_stats.get("goals") or {}).get("against"),
                        "goals_diff": row.get("goalsDiff"),
                        "form": row.get("form"),
                    })
    return _ok("api_football", league=league_id, season=year,
               standings=standings, count=len(standings))


def api_football_fixtures(league: int | None = None, season: int | None = None,
                          date: str | None = None,
                          team: int | None = None) -> dict[str, Any]:
    """Jogos (fixtures) com placar e status (API-Football, 100 req/dia grátis).

    Filtra por liga + temporada, por ``date`` (``AAAA-MM-DD``) ou por
    ``team`` (id numérico). Pelo menos um filtro é obrigatório. Levanta
    ``ValidationError`` sem filtro ou com filtro inválido.
    """
    params: dict[str, Any] = {}
    if league is not None:
        params["league"] = _require_int(league, "league", low=1)
    if season is not None:
        params["season"] = _require_year(season, low=2000)
    if date is not None:
        params["date"] = _require_date(date)
    if team is not None:
        params["team"] = _require_int(team, "team", low=1)
    if not params:
        raise ValidationError(
            "api_football_fixtures exige ao menos um filtro: league/season, date ou team"
        )
    response, err = _api_football_query("fixtures", params)
    if err is not None:
        return err
    fixtures = []
    if isinstance(response, list):
        for item in response:
            if not isinstance(item, dict):
                continue
            fixture = item.get("fixture") or {}
            league_info = item.get("league") or {}
            teams = item.get("teams") or {}
            goals = item.get("goals") or {}
            home = teams.get("home") or {}
            away = teams.get("away") or {}
            fixtures.append({
                "fixture_id": fixture.get("id"),
                "date": fixture.get("date"),
                "status": (fixture.get("status") or {}).get("short"),
                "status_long": (fixture.get("status") or {}).get("long"),
                "round": league_info.get("round"),
                "league": league_info.get("name"),
                "season": league_info.get("season"),
                "home_team": home.get("name"),
                "away_team": away.get("name"),
                "home_goals": goals.get("home"),
                "away_goals": goals.get("away"),
            })
    return _ok("api_football", fixtures=fixtures, count=len(fixtures))


def api_football_team_search(name: str) -> dict[str, Any]:
    """Busca times por nome (API-Football, 100 req/dia grátis).

    Retorna id, nome, país, escudo e estádio de cada time encontrado.
    Levanta ``ValidationError`` para nome vazio.
    """
    query = _require_text(name, "name")
    response, err = _api_football_query("teams", {"search": query})
    if err is not None:
        return err
    teams = []
    if isinstance(response, list):
        for item in response:
            if not isinstance(item, dict):
                continue
            team = item.get("team") or {}
            venue = item.get("venue") or {}
            teams.append({
                "id": team.get("id"),
                "name": team.get("name"),
                "code": team.get("code"),
                "country": team.get("country"),
                "founded": team.get("founded"),
                "logo": team.get("logo"),
                "venue": venue.get("name"),
                "venue_city": venue.get("city"),
            })
    return _ok("api_football", query=query, teams=teams, count=len(teams))


def api_football_topscorers(league: int, season: int) -> dict[str, Any]:
    """Artilheiros de uma liga numa temporada (API-Football, 100 req/dia grátis).

    Retorna jogador, time, gols, assistências e jogos. Levanta
    ``ValidationError`` para ids/ano inválidos.
    """
    league_id = _require_int(league, "league", low=1)
    year = _require_year(season, low=2000)
    response, err = _api_football_query(
        "players/topscorers", {"league": league_id, "season": year}
    )
    if err is not None:
        return err
    scorers = []
    if isinstance(response, list):
        for item in response:
            if not isinstance(item, dict):
                continue
            player = item.get("player") or {}
            stats = item.get("statistics") or [{}]
            first = stats[0] if stats and isinstance(stats[0], dict) else {}
            team = first.get("team") or {}
            goals = first.get("goals") or {}
            games = first.get("games") or {}
            scorers.append({
                "player": player.get("name"),
                "player_id": player.get("id"),
                "team": team.get("name"),
                "goals": goals.get("total"),
                "assists": goals.get("assists"),
                "appearances": games.get("appearences"),
                "minutes": games.get("minutes"),
            })
    return _ok("api_football", league=league_id, season=year,
               scorers=scorers, count=len(scorers))


# ---------------------------------------------------------------------------
# football-data.org
# ---------------------------------------------------------------------------

def _football_data_query(path: str, params: dict[str, Any] | None = None,
                         needs_key: bool = True) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta o football-data.org; retorna (dados, erro)."""
    key = _api_key("FOOTBALL_DATA_API_KEY")
    headers: dict[str, str] = {}
    if key is not None:
        headers["X-Auth-Token"] = key
    elif needs_key:
        return None, _missing_key("football_data", "FOOTBALL_DATA_API_KEY")
    query = ""
    if params:
        query = "?" + "&".join(
            f"{name}={quote(str(value))}" for name, value in params.items() if value is not None
        )
    url = f"{_FOOTBALL_DATA_API}/{path}{query}"
    data, err = _fetch_json("football_data", url, _FOOTBALL_DATA_HOST, headers=headers)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("football_data", "resposta inesperada do football-data.org")
    if isinstance(data.get("message"), str) and data.get("errorCode"):
        return None, _fail("football_data", f"football-data.org respondeu: {data['message']}")
    return data, None


def _require_competition(code: Any) -> str:
    """Exige código de competição do plano grátis; levanta ``ValidationError``."""
    value = _require_text(code, "competition").upper()
    if value not in _FOOTBALL_DATA_FREE_CODES:
        raise ValidationError(
            f"competição fora do plano grátis: {value} "
            f"(opções: {', '.join(sorted(_FOOTBALL_DATA_FREE_CODES))})"
        )
    return value


def football_data_competitions() -> dict[str, Any]:
    """Competições listadas pela API (football-data.org, 10 req/min).

    Funciona sem chave (lista pública); com token, inclui o plano de cada
    competição. Retorna código, nome, área e temporada atual.
    """
    data, err = _football_data_query("competitions", needs_key=False)
    if err is not None:
        return _handle_not_found("football_data", err,
                                 "recurso não encontrado no football-data.org (HTTP 404)")
    competitions = []
    for item in data.get("competitions") or []:
        if not isinstance(item, dict):
            continue
        area = item.get("area") or {}
        current = item.get("currentSeason") or {}
        competitions.append({
            "id": item.get("id"),
            "code": item.get("code"),
            "name": item.get("name"),
            "type": item.get("type"),
            "area": area.get("name"),
            "plan": item.get("plan"),
            "current_season_start": current.get("startDate"),
            "current_season_end": current.get("endDate"),
        })
    return _ok("football_data", competitions=competitions, count=len(competitions))


def football_data_standings(competition: str, season: int | None = None) -> dict[str, Any]:
    """Tabela de uma competição (football-data.org, 10 req/min).

    ``competition`` é o código do plano grátis (``PL``, ``BSA`` para o
    Brasileirão Série A, ``CL`` etc.); ``season`` é o ano de início.
    Levanta ``ValidationError`` para código fora do plano grátis.
    """
    code = _require_competition(competition)
    params: dict[str, Any] = {}
    if season is not None:
        params["season"] = _require_year(season, low=2000)
    data, err = _football_data_query(f"competitions/{code}/standings", params)
    if err is not None:
        return _handle_not_found("football_data", err,
                                 "recurso não encontrado no football-data.org (HTTP 404)")
    standings = []
    for group in data.get("standings") or []:
        if not isinstance(group, dict) or group.get("type") != "TOTAL":
            continue
        for row in group.get("table") or []:
            if not isinstance(row, dict):
                continue
            team = row.get("team") or {}
            standings.append({
                "position": row.get("position"),
                "team": team.get("shortName") or team.get("name"),
                "team_id": team.get("id"),
                "played": row.get("playedGames"),
                "won": row.get("won"),
                "draw": row.get("draw"),
                "lost": row.get("lost"),
                "points": row.get("points"),
                "goals_for": row.get("goalsFor"),
                "goals_against": row.get("goalsAgainst"),
                "goal_difference": row.get("goalDifference"),
                "form": row.get("form"),
            })
    return _ok("football_data", competition=code, season=season,
               standings=standings, count=len(standings))


def football_data_matches(competition: str, season: int | None = None,
                          matchday: int | None = None,
                          status: str | None = None) -> dict[str, Any]:
    """Jogos de uma competição (football-data.org, 10 req/min).

    Filtra por temporada, rodada (``matchday``) e status (``SCHEDULED``,
    ``FINISHED``, ``IN_PLAY`` etc.). Placares com atraso no plano grátis.
    Levanta ``ValidationError`` para código/status inválidos.
    """
    code = _require_competition(competition)
    params: dict[str, Any] = {}
    if season is not None:
        params["season"] = _require_year(season, low=2000)
    if matchday is not None:
        params["matchday"] = _require_int(matchday, "matchday", low=1, high=50)
    if status is not None:
        value = _require_text(status, "status").upper()
        if value not in _FOOTBALL_DATA_MATCH_STATUS:
            raise ValidationError(
                f"status desconhecido: {value} "
                f"(opções: {', '.join(sorted(_FOOTBALL_DATA_MATCH_STATUS))})"
            )
        params["status"] = value
    data, err = _football_data_query(f"competitions/{code}/matches", params)
    if err is not None:
        return _handle_not_found("football_data", err,
                                 "recurso não encontrado no football-data.org (HTTP 404)")
    matches = []
    for item in data.get("matches") or []:
        if not isinstance(item, dict):
            continue
        home = item.get("homeTeam") or {}
        away = item.get("awayTeam") or {}
        score = item.get("score") or {}
        full = score.get("fullTime") or {}
        matches.append({
            "id": item.get("id"),
            "utc_date": item.get("utcDate"),
            "status": item.get("status"),
            "matchday": item.get("matchday"),
            "stage": item.get("stage"),
            "home_team": home.get("shortName") or home.get("name"),
            "away_team": away.get("shortName") or away.get("name"),
            "home_goals": full.get("home"),
            "away_goals": full.get("away"),
            "winner": score.get("winner"),
        })
    return _ok("football_data", competition=code, season=season,
               matches=matches, count=len(matches))


def football_data_scorers(competition: str, season: int | None = None,
                          limit: int = 10) -> dict[str, Any]:
    """Artilheiros de uma competição (football-data.org, 10 req/min).

    Retorna jogador, time, gols, assistências e jogos. ``limit`` (1..100)
    corta a lista localmente. Levanta ``ValidationError`` para código ou
    limite inválidos.
    """
    code = _require_competition(competition)
    limit = _require_limit(limit)
    params: dict[str, Any] = {}
    if season is not None:
        params["season"] = _require_year(season, low=2000)
    data, err = _football_data_query(f"competitions/{code}/scorers", params)
    if err is not None:
        return _handle_not_found("football_data", err,
                                 "recurso não encontrado no football-data.org (HTTP 404)")
    scorers = []
    for item in (data.get("scorers") or [])[:limit]:
        if not isinstance(item, dict):
            continue
        player = item.get("player") or {}
        team = item.get("team") or {}
        scorers.append({
            "player": player.get("name"),
            "player_id": player.get("id"),
            "position": player.get("position"),
            "nationality": player.get("nationality"),
            "team": team.get("shortName") or team.get("name"),
            "goals": item.get("goals"),
            "assists": item.get("assists"),
            "penalties": item.get("penalties"),
            "played_matches": item.get("playedMatches"),
        })
    return _ok("football_data", competition=code, season=season,
               scorers=scorers, count=len(scorers))


def football_data_team(team_id: int) -> dict[str, Any]:
    """Time por id, com elenco (football-data.org, 10 req/min).

    Retorna nome, sigla, escudo, estádio e elenco (nome, posição,
    nacionalidade). Levanta ``ValidationError`` para id inválido.
    """
    value = _require_int(team_id, "team_id", low=1)
    data, err = _football_data_query(f"teams/{value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("football_data", team_id=value, found=False)
        return err
    squad = []
    for member in data.get("squad") or []:
        if not isinstance(member, dict):
            continue
        squad.append({
            "id": member.get("id"),
            "name": member.get("name"),
            "position": member.get("position"),
            "date_of_birth": member.get("dateOfBirth"),
            "nationality": member.get("nationality"),
        })
    return _ok("football_data", team_id=value, found=True,
               name=data.get("name"), short_name=data.get("shortName"),
               tla=data.get("tla"), crest=data.get("crest"),
               founded=data.get("founded"), venue=data.get("venue"),
               squad=squad, squad_count=len(squad))


# ---------------------------------------------------------------------------
# TheSportsDB
# ---------------------------------------------------------------------------

def _thesportsdb_query(endpoint: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a TheSportsDB v1; retorna (dados, erro)."""
    key = _api_key("THESPORTSDB_API_KEY") or _THESPORTSDB_PUBLIC_KEY
    query = "&".join(
        f"{name}={quote(str(value))}" for name, value in params.items() if value is not None
    )
    url = f"{_THESPORTSDB_API}/{quote(key)}/{endpoint}" + (f"?{query}" if query else "")
    data, err = _fetch_json("thesportsdb", url, _THESPORTSDB_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("thesportsdb", "recurso não encontrado na TheSportsDB (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict):
        return None, _fail("thesportsdb", "resposta inesperada da TheSportsDB")
    return data, None


def thesportsdb_search_team(name: str) -> dict[str, Any]:
    """Busca times por nome (TheSportsDB, chave pública 123, 30 req/min).

    No free, a busca devolve poucos resultados (em geral 1 time). Retorna
    id, nome, esporte, liga, país, escudo e estádio. Levanta
    ``ValidationError`` para nome vazio.
    """
    query = _require_text(name, "name")
    data, err = _thesportsdb_query("searchteams.php", {"t": query})
    if err is not None:
        return err
    teams = []
    for item in data.get("teams") or []:
        if not isinstance(item, dict):
            continue
        teams.append({
            "id": item.get("idTeam"),
            "name": item.get("strTeam"),
            "short_name": item.get("strTeamShort"),
            "alternate": item.get("strAlternate"),
            "sport": item.get("strSport"),
            "league": item.get("strLeague"),
            "country": item.get("strCountry"),
            "badge": item.get("strTeamBadge"),
            "stadium": item.get("strStadium"),
            "website": item.get("strWebsite"),
        })
    return _ok("thesportsdb", query=query, teams=teams, count=len(teams))


def thesportsdb_team(team_id: int) -> dict[str, Any]:
    """Time por id (TheSportsDB, chave pública 123, 30 req/min).

    Retorna id, nome, esporte, liga, país, escudo, estádio, descrição e
    redes sociais. Time inexistente devolve ``found: False``. Levanta
    ``ValidationError`` para id inválido.
    """
    value = _require_int(team_id, "team_id", low=1)
    data, err = _thesportsdb_query("lookupteam.php", {"id": value})
    if err is not None:
        return err
    teams = data.get("teams") or []
    if not teams or not isinstance(teams[0], dict):
        return _ok("thesportsdb", team_id=value, found=False)
    item = teams[0]
    return _ok("thesportsdb", team_id=value, found=True,
               name=item.get("strTeam"), short_name=item.get("strTeamShort"),
               alternate=item.get("strAlternate"), sport=item.get("strSport"),
               league=item.get("strLeague"), country=item.get("strCountry"),
               badge=item.get("strTeamBadge"), stadium=item.get("strStadium"),
               description=item.get("strDescriptionEN"),
               website=item.get("strWebsite"),
               facebook=item.get("strFacebook"), twitter=item.get("strTwitter"),
               instagram=item.get("strInstagram"))


def thesportsdb_search_player(name: str) -> dict[str, Any]:
    """Busca jogadores por nome (TheSportsDB, chave pública 123, 30 req/min).

    Retorna id, nome, time, posição, nacionalidade, data de nascimento e
    foto. Levanta ``ValidationError`` para nome vazio.
    """
    query = _require_text(name, "name")
    data, err = _thesportsdb_query("searchplayers.php", {"p": query})
    if err is not None:
        return err
    players = []
    for item in data.get("player") or []:
        if not isinstance(item, dict):
            continue
        players.append({
            "id": item.get("idPlayer"),
            "name": item.get("strPlayer"),
            "team": item.get("strTeam"),
            "sport": item.get("strSport"),
            "position": item.get("strPosition"),
            "nationality": item.get("strNationality"),
            "date_of_birth": item.get("dateBorn"),
            "photo": item.get("strThumb"),
            "description": item.get("strDescriptionEN"),
        })
    return _ok("thesportsdb", query=query, players=players, count=len(players))


def thesportsdb_league_table(league_id: int, season: str) -> dict[str, Any]:
    """Tabela de uma liga numa temporada (TheSportsDB, chave pública 123).

    ``season`` usa o formato ``AAAA-AAAA`` (ex.: ``"2024-2025"``). No
    free, a tabela é limitada a poucas linhas (em geral 5). Levanta
    ``ValidationError`` para id ou temporada fora do formato.
    """
    value = _require_int(league_id, "league_id", low=1)
    text = _require_text(season, "season")
    if not _SEASON_RE.match(text):
        raise ValidationError('season deve estar no formato "AAAA-AAAA", ex.: "2024-2025"')
    data, err = _thesportsdb_query("lookuptable.php", {"l": value, "s": text})
    if err is not None:
        return err
    table = []
    for row in data.get("table") or []:
        if not isinstance(row, dict):
            continue
        table.append({
            "rank": _as_int(row.get("intRank")),
            "team": row.get("strTeam"),
            "team_id": row.get("idTeam"),
            "played": _as_int(row.get("intPlayed")),
            "win": _as_int(row.get("intWin")),
            "draw": _as_int(row.get("intDraw")),
            "loss": _as_int(row.get("intLoss")),
            "goals_for": _as_int(row.get("intGoalsFor")),
            "goals_against": _as_int(row.get("intGoalsAgainst")),
            "goal_difference": _as_int(row.get("intGoalDifference")),
            "points": _as_int(row.get("intPoints")),
        })
    return _ok("thesportsdb", league_id=value, season=text,
               table=table, count=len(table))


def thesportsdb_next_events(team_id: int) -> dict[str, Any]:
    """Próximos jogos de um time (TheSportsDB, chave pública 123, 30 req/min).

    No free, devolve poucos eventos (em geral 1). Retorna id, nome, liga,
    data, placar (quando houver) e times. Levanta ``ValidationError``
    para id inválido.
    """
    value = _require_int(team_id, "team_id", low=1)
    data, err = _thesportsdb_query("eventsnext.php", {"id": value})
    if err is not None:
        return err
    events = []
    for item in data.get("events") or []:
        if not isinstance(item, dict):
            continue
        events.append({
            "id": item.get("idEvent"),
            "name": item.get("strEvent"),
            "league": item.get("strLeague"),
            "season": item.get("strSeason"),
            "date": item.get("dateEvent"),
            "time": item.get("strTime"),
            "home_team": item.get("strHomeTeam"),
            "away_team": item.get("strAwayTeam"),
            "home_score": item.get("intHomeScore"),
            "away_score": item.get("intAwayScore"),
            "status": item.get("strStatus"),
            "venue": item.get("strVenue"),
        })
    return _ok("thesportsdb", team_id=value, events=events, count=len(events))


def thesportsdb_last_events(team_id: int) -> dict[str, Any]:
    """Últimos jogos de um time (TheSportsDB, chave pública 123, 30 req/min).

    Retorna id, nome, liga, data, placar e times. Levanta
    ``ValidationError`` para id inválido.
    """
    value = _require_int(team_id, "team_id", low=1)
    data, err = _thesportsdb_query("eventslast.php", {"id": value})
    if err is not None:
        return err
    events = []
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        events.append({
            "id": item.get("idEvent"),
            "name": item.get("strEvent"),
            "league": item.get("strLeague"),
            "season": item.get("strSeason"),
            "date": item.get("dateEvent"),
            "time": item.get("strTime"),
            "home_team": item.get("strHomeTeam"),
            "away_team": item.get("strAwayTeam"),
            "home_score": item.get("intHomeScore"),
            "away_score": item.get("intAwayScore"),
            "status": item.get("strStatus"),
            "venue": item.get("strVenue"),
        })
    return _ok("thesportsdb", team_id=value, events=events, count=len(events))


# ---------------------------------------------------------------------------
# OpenLigaDB
# ---------------------------------------------------------------------------

def _openligadb_query(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a OpenLigaDB; retorna (dados, erro)."""
    url = f"{_OPENLIGADB_API}/{path}"
    data, err = _fetch_json("openligadb", url, _OPENLIGADB_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("openligadb", "recurso não encontrado na OpenLigaDB (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    return data, None


def _require_league_shortcut(value: Any) -> str:
    """Exige atalho de liga (ex.: ``bl1``, ``pl``); levanta ``ValidationError``."""
    text = _require_text(value, "league").lower()
    if not _LEAGUE_SHORTCUT_RE.match(text):
        raise ValidationError(
            f"atalho de liga inválido: {text} (ex.: bl1, bl2, pl, la1)"
        )
    return text


def openligadb_leagues() -> dict[str, Any]:
    """Ligas disponíveis (OpenLigaDB, grátis, sem chave).

    Retorna atalho, nome, país e temporada atual de cada liga.
    """
    data, err = _openligadb_query("getavailableleagues")
    if err is not None:
        return err
    leagues = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            sport = item.get("sport") or {}
            leagues.append({
                "shortcut": item.get("leagueShortcut"),
                "name": item.get("leagueName"),
                "season": item.get("leagueSeason"),
                "sport": sport.get("sportName"),
            })
    return _ok("openligadb", leagues=leagues, count=len(leagues))


def openligadb_matches(league: str, season: int | None = None,
                       matchday: int | None = None) -> dict[str, Any]:
    """Jogos de uma liga (OpenLigaDB, grátis, sem chave).

    ``league`` é o atalho (ex.: ``bl1`` = Bundesliga); ``season`` é o ano
    de início e ``matchday`` a rodada. Sem temporada, traz a rodada
    atual. Levanta ``ValidationError`` para atalho/ano/rodada inválidos.
    """
    shortcut = _require_league_shortcut(league)
    path = f"getmatchdata/{shortcut}"
    if season is not None:
        path += f"/{_require_year(season, low=2000)}"
        if matchday is not None:
            path += f"/{_require_int(matchday, 'matchday', low=1, high=50)}"
    elif matchday is not None:
        raise ValidationError("matchday exige season")
    data, err = _openligadb_query(path)
    if err is not None:
        return err
    matches = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            results = item.get("matchResults") or []
            final = next(
                (r for r in results if isinstance(r, dict) and r.get("resultName") == "Endergebnis"),
                results[0] if results and isinstance(results[0], dict) else {},
            )
            team1 = item.get("team1") or {}
            team2 = item.get("team2") or {}
            matches.append({
                "match_id": item.get("matchID"),
                "date": item.get("matchDateTime"),
                "matchday": (item.get("group") or {}).get("groupOrderID"),
                "round": (item.get("group") or {}).get("groupName"),
                "home_team": team1.get("teamName"),
                "away_team": team2.get("teamName"),
                "home_goals": final.get("pointsTeam1"),
                "away_goals": final.get("pointsTeam2"),
                "finished": item.get("matchIsFinished"),
            })
    return _ok("openligadb", league=shortcut, season=season,
               matches=matches, count=len(matches))


def openligadb_table(league: str, season: int) -> dict[str, Any]:
    """Tabela de uma liga numa temporada (OpenLigaDB, grátis, sem chave).

    ``league`` é o atalho (ex.: ``bl1``) e ``season`` o ano de início
    (ex.: 2026 = temporada 2026/27). Levanta ``ValidationError`` para
    atalho ou ano inválidos.
    """
    shortcut = _require_league_shortcut(league)
    year = _require_year(season, low=2000)
    data, err = _openligadb_query(f"getbltable/{shortcut}/{year}")
    if err is not None:
        return err
    table = []
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            table.append({
                "position": row.get("place"),
                "team": row.get("teamName"),
                "team_id": row.get("teamInfoId"),
                "played": row.get("matches"),
                "won": row.get("won"),
                "draw": row.get("draw"),
                "lost": row.get("lost"),
                "goals_for": row.get("goals"),
                "goals_against": row.get("opponentGoals"),
                "goal_difference": row.get("goalDiff"),
                "points": row.get("points"),
            })
    return _ok("openligadb", league=shortcut, season=year,
               table=table, count=len(table))


def openligadb_scorers(league: str, season: int) -> dict[str, Any]:
    """Artilheiros de uma liga numa temporada (OpenLigaDB, grátis, sem chave).

    ``league`` é o atalho (ex.: ``bl1``) e ``season`` o ano de início.
    O caminho ``getgoalgetters`` segue a convenção documentada da API e
    não foi re-verificado ao vivo nesta escrita. Levanta
    ``ValidationError`` para atalho ou ano inválidos.
    """
    shortcut = _require_league_shortcut(league)
    year = _require_year(season, low=2000)
    data, err = _openligadb_query(f"getgoalgetters/{shortcut}/{year}")
    if err is not None:
        return err
    scorers = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            scorers.append({
                "player": item.get("goalGetterName"),
                "player_id": item.get("goalGetterId"),
                "team": item.get("teamName"),
                "goals": item.get("goalCount"),
            })
    return _ok("openligadb", league=shortcut, season=year,
               scorers=scorers, count=len(scorers))


# ---------------------------------------------------------------------------
# Jolpica F1 (sucessora da Ergast)
# ---------------------------------------------------------------------------

def _jolpica_query(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a Jolpica F1; retorna (MRData, erro)."""
    url = f"{_JOLPICA_API}/{path}"
    data, err = _fetch_json(
        "jolpica", url, _JOLPICA_HOST,
        headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        return None, err
    if not isinstance(data, dict) or not isinstance(data.get("MRData"), dict):
        return None, _fail("jolpica", "resposta inesperada da Jolpica")
    return data["MRData"], None


def _require_season(value: Any) -> str:
    """Exige temporada F1: ano 1950..2026 ou ``current``."""
    if isinstance(value, str) and value.strip().lower() == "current":
        return "current"
    return str(_require_year(value, "season", low=1950, high=2026))


def _require_round(value: Any) -> str:
    """Exige rodada F1: número 1..30, ``last`` ou ``next``."""
    if isinstance(value, str) and value.strip().lower() in ("last", "next"):
        return value.strip().lower()
    return str(_require_int(value, "round", low=1, high=30))


def _jolpica_races(mrdata: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai corridas de ``MRData.RaceTable.Races``."""
    races = []
    table = mrdata.get("RaceTable") or {}
    for race in table.get("Races") or []:
        if not isinstance(race, dict):
            continue
        circuit = race.get("Circuit") or {}
        location = circuit.get("Location") or {}
        races.append({
            "season": race.get("season"),
            "round": _as_int(race.get("round")),
            "name": race.get("raceName"),
            "circuit": circuit.get("circuitName"),
            "locality": location.get("locality"),
            "country": location.get("country"),
            "date": race.get("date"),
            "time": race.get("time"),
        })
    return races


def jolpica_season_calendar(season: int | str = "current") -> dict[str, Any]:
    """Calendário de uma temporada de F1 (Jolpica, grátis, sem chave).

    ``season`` é o ano (1950..2026) ou ``"current"``. Retorna corrida,
    circuito, país e data de cada etapa. Levanta ``ValidationError``
    para temporada inválida.
    """
    value = _require_season(season)
    mrdata, err = _jolpica_query(f"{value}.json")
    if err is not None:
        return _handle_not_found("jolpica", err, "recurso não encontrado na Jolpica (HTTP 404)")
    races = _jolpica_races(mrdata)
    return _ok("jolpica", season=value, races=races, count=len(races))


def jolpica_race_results(season: int | str = "current",
                         round: int | str = "last") -> dict[str, Any]:
    """Resultado de uma corrida de F1 (Jolpica, grátis, sem chave).

    ``season`` é o ano ou ``"current"``; ``round`` é o número da etapa,
    ``"last"`` (última corrida) ou ``"next"``. Retorna posição, piloto,
    equipe, tempo e volta mais rápida. Levanta ``ValidationError`` para
    temporada ou rodada inválidas.
    """
    season_value = _require_season(season)
    round_value = _require_round(round)
    mrdata, err = _jolpica_query(f"{season_value}/{round_value}/results.json")
    if err is not None:
        return _handle_not_found("jolpica", err, "recurso não encontrado na Jolpica (HTTP 404)")
    races = _jolpica_races(mrdata)
    race = races[0] if races else {}
    results = []
    table = mrdata.get("RaceTable") or {}
    raw_races = table.get("Races") or []
    raw_results = []
    if raw_races and isinstance(raw_races[0], dict):
        raw_results = raw_races[0].get("Results") or []
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        driver = item.get("Driver") or {}
        constructor = item.get("Constructor") or {}
        fastest = item.get("FastestLap") or {}
        results.append({
            "position": _as_int(item.get("position")),
            "driver": f"{driver.get('givenName', '')} {driver.get('familyName', '')}".strip(),
            "driver_code": driver.get("code"),
            "driver_id": driver.get("driverId"),
            "constructor": constructor.get("name"),
            "grid": _as_int(item.get("grid")),
            "laps": _as_int(item.get("laps")),
            "status": item.get("status"),
            "time": (item.get("Time") or {}).get("time"),
            "points": _as_int(item.get("points")),
            "fastest_lap_rank": _as_int(fastest.get("rank")),
            "fastest_lap_time": (fastest.get("Time") or {}).get("time"),
        })
    return _ok("jolpica", season=season_value, round=round_value,
               race=race, results=results, count=len(results))


def jolpica_driver_standings(season: int | str = "current") -> dict[str, Any]:
    """Classificação de pilotos de uma temporada (Jolpica, grátis, sem chave).

    ``season`` é o ano (1950..2026) ou ``"current"``. Retorna posição,
    piloto, equipe, pontos e vitórias. Levanta ``ValidationError`` para
    temporada inválida.
    """
    value = _require_season(season)
    mrdata, err = _jolpica_query(f"{value}/driverStandings.json")
    if err is not None:
        return _handle_not_found("jolpica", err, "recurso não encontrado na Jolpica (HTTP 404)")
    standings = []
    table = mrdata.get("StandingsTable") or {}
    lists = table.get("StandingsLists") or []
    raw = []
    if lists and isinstance(lists[0], dict):
        raw = lists[0].get("DriverStandings") or []
    for item in raw:
        if not isinstance(item, dict):
            continue
        driver = item.get("Driver") or {}
        constructors = item.get("Constructors") or []
        team = constructors[0].get("name") if constructors and isinstance(constructors[0], dict) else None
        standings.append({
            "position": _as_int(item.get("position")),
            "driver": f"{driver.get('givenName', '')} {driver.get('familyName', '')}".strip(),
            "driver_code": driver.get("code"),
            "driver_id": driver.get("driverId"),
            "constructor": team,
            "points": _as_int(item.get("points")),
            "wins": _as_int(item.get("wins")),
        })
    return _ok("jolpica", season=value, standings=standings, count=len(standings))


def jolpica_constructor_standings(season: int | str = "current") -> dict[str, Any]:
    """Classificação de construtores de uma temporada (Jolpica, grátis, sem chave).

    ``season`` é o ano (1950..2026) ou ``"current"``. Retorna posição,
    equipe, pontos e vitórias. Levanta ``ValidationError`` para temporada
    inválida.
    """
    value = _require_season(season)
    mrdata, err = _jolpica_query(f"{value}/constructorStandings.json")
    if err is not None:
        return _handle_not_found("jolpica", err, "recurso não encontrado na Jolpica (HTTP 404)")
    standings = []
    table = mrdata.get("StandingsTable") or {}
    lists = table.get("StandingsLists") or []
    raw = []
    if lists and isinstance(lists[0], dict):
        raw = lists[0].get("ConstructorStandings") or []
    for item in raw:
        if not isinstance(item, dict):
            continue
        constructor = item.get("Constructor") or {}
        standings.append({
            "position": _as_int(item.get("position")),
            "constructor": constructor.get("name"),
            "constructor_id": constructor.get("constructorId"),
            "nationality": constructor.get("nationality"),
            "points": _as_int(item.get("points")),
            "wins": _as_int(item.get("wins")),
        })
    return _ok("jolpica", season=value, standings=standings, count=len(standings))


def jolpica_driver(driver_id: str) -> dict[str, Any]:
    """Piloto de F1 por id (Jolpica, grátis, sem chave).

    ``driver_id`` é o slug (ex.: ``"max_verstappen"``, ``"alonso"``).
    Piloto inexistente devolve ``found: False``. Levanta
    ``ValidationError`` para id vazio.
    """
    value = _require_text(driver_id, "driver_id").lower()
    mrdata, err = _jolpica_query(f"drivers/{quote(value)}.json")
    if err is not None:
        if err.get("_not_found"):
            return _ok("jolpica", driver_id=value, found=False)
        return err
    table = mrdata.get("DriverTable") or {}
    drivers = table.get("Drivers") or []
    if not drivers or not isinstance(drivers[0], dict):
        return _ok("jolpica", driver_id=value, found=False)
    item = drivers[0]
    return _ok("jolpica", driver_id=value, found=True,
               driver_id_found=item.get("driverId"),
               name=f"{item.get('givenName', '')} {item.get('familyName', '')}".strip(),
               code=item.get("code"),
               permanent_number=item.get("permanentNumber"),
               date_of_birth=item.get("dateOfBirth"),
               nationality=item.get("nationality"),
               url=item.get("url"))


def jolpica_circuits(season: int | str | None = None) -> dict[str, Any]:
    """Circuitos de F1 (Jolpica, grátis, sem chave).

    Sem ``season``, lista todos os circuitos do banco; com temporada,
    só os daquela temporada. Levanta ``ValidationError`` para temporada
    inválida.
    """
    if season is None:
        path = "circuits.json"
        value = None
    else:
        value = _require_season(season)
        path = f"{value}/circuits.json"
    mrdata, err = _jolpica_query(path)
    if err is not None:
        return _handle_not_found("jolpica", err, "recurso não encontrado na Jolpica (HTTP 404)")
    circuits = []
    table = mrdata.get("CircuitTable") or {}
    for item in table.get("Circuits") or []:
        if not isinstance(item, dict):
            continue
        location = item.get("Location") or {}
        circuits.append({
            "circuit_id": item.get("circuitId"),
            "name": item.get("circuitName"),
            "locality": location.get("locality"),
            "country": location.get("country"),
            "latitude": location.get("lat"),
            "longitude": location.get("long"),
            "url": item.get("url"),
        })
    return _ok("jolpica", season=value, circuits=circuits, count=len(circuits))


# ---------------------------------------------------------------------------
# OpenF1
# ---------------------------------------------------------------------------

def _openf1_query(endpoint: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a OpenF1; retorna (lista, erro)."""
    query = "&".join(
        f"{name}={quote(str(value))}" for name, value in params.items() if value is not None
    )
    url = f"{_OPENF1_API}/{endpoint}" + (f"?{query}" if query else "")
    data, err = _fetch_json("openf1", url, _OPENF1_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("openf1", "recurso não encontrado na OpenF1 (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, list):
        return None, _fail("openf1", "resposta inesperada da OpenF1")
    return data, None


def _require_session_key(value: Any) -> str:
    """Exige session_key: inteiro ou ``"latest"``."""
    if isinstance(value, str) and value.strip().lower() == "latest":
        return "latest"
    return str(_require_int(value, "session_key", low=1))


def openf1_sessions(year: int | None = None,
                    session_type: str | None = None) -> dict[str, Any]:
    """Sessões de F1 (OpenF1, histórico grátis, sem chave, desde 2023).

    Filtra por ``year`` e ``session_type`` (``Practice``, ``Qualifying``,
    ``Race``, ``Sprint``, ``Sprint Qualifying``, ``Sprint Shootout``).
    Retorna chave da sessão, nome, circuito, país e datas. Levanta
    ``ValidationError`` para ano ou tipo inválidos.
    """
    params: dict[str, Any] = {}
    if year is not None:
        params["year"] = _require_year(year, low=2023, high=2100)
    if session_type is not None:
        text = _require_text(session_type, "session_type")
        canonical = _OPENF1_SESSION_TYPES.get(text)
        if canonical is None:
            lowered = {key.lower(): key for key in _OPENF1_SESSION_TYPES}
            canonical = lowered.get(text.lower())
        if canonical is None:
            raise ValidationError(
                f"session_type desconhecido: {text} "
                f"(opções: {', '.join(sorted(_OPENF1_SESSION_TYPES))})"
            )
        params["session_type"] = canonical
    data, err = _openf1_query("sessions", params)
    if err is not None:
        return err
    sessions = []
    for item in data:
        if not isinstance(item, dict):
            continue
        sessions.append({
            "session_key": item.get("session_key"),
            "session_name": item.get("session_name"),
            "session_type": item.get("session_type"),
            "circuit": item.get("circuit_short_name"),
            "country": item.get("country_name"),
            "location": item.get("location"),
            "year": item.get("year"),
            "date_start": item.get("date_start"),
            "date_end": item.get("date_end"),
        })
    return _ok("openf1", sessions=sessions, count=len(sessions))


def openf1_drivers(session_key: int | str) -> dict[str, Any]:
    """Pilotos de uma sessão de F1 (OpenF1, histórico grátis, sem chave).

    ``session_key`` é o id numérico da sessão ou ``"latest"``. Retorna
    número, nome, sigla, equipe e cor. Levanta ``ValidationError`` para
    chave inválida.
    """
    key = _require_session_key(session_key)
    data, err = _openf1_query("drivers", {"session_key": key})
    if err is not None:
        return err
    drivers = []
    for item in data:
        if not isinstance(item, dict):
            continue
        drivers.append({
            "driver_number": item.get("driver_number"),
            "name": item.get("full_name"),
            "acronym": item.get("name_acronym"),
            "team": item.get("team_name"),
            "team_colour": item.get("team_colour"),
            "country_code": item.get("country_code"),
            "headshot_url": item.get("headshot_url"),
        })
    return _ok("openf1", session_key=key, drivers=drivers, count=len(drivers))


def openf1_laps(session_key: int | str, driver_number: int | None = None,
                lap_number: int | None = None) -> dict[str, Any]:
    """Voltas de uma sessão de F1 (OpenF1, histórico grátis, sem chave).

    Filtra por piloto (``driver_number``) e/ou número da volta. Retorna
    duração, setores e velocidade. Levanta ``ValidationError`` para
    chave ou filtros inválidos.
    """
    key = _require_session_key(session_key)
    params: dict[str, Any] = {"session_key": key}
    if driver_number is not None:
        params["driver_number"] = _require_int(driver_number, "driver_number", low=1, high=99)
    if lap_number is not None:
        params["lap_number"] = _require_int(lap_number, "lap_number", low=1)
    data, err = _openf1_query("laps", params)
    if err is not None:
        return err
    laps = []
    for item in data:
        if not isinstance(item, dict):
            continue
        laps.append({
            "driver_number": item.get("driver_number"),
            "lap_number": item.get("lap_number"),
            "lap_duration": item.get("lap_duration"),
            "duration_sector_1": item.get("duration_sector_1"),
            "duration_sector_2": item.get("duration_sector_2"),
            "duration_sector_3": item.get("duration_sector_3"),
            "is_pit_out_lap": item.get("is_pit_out_lap"),
            "date_start": item.get("date_start"),
            "segments_sector_1": item.get("segments_sector_1"),
            "segments_sector_2": item.get("segments_sector_2"),
            "segments_sector_3": item.get("segments_sector_3"),
        })
    return _ok("openf1", session_key=key, laps=laps, count=len(laps))


def openf1_car_data(session_key: int | str, driver_number: int,
                    limit: int = 100) -> dict[str, Any]:
    """Telemetria de um piloto numa sessão (OpenF1, histórico grátis).

    Retorna velocidade, RPM, marcha, acelerador e freio amostrados a
    3,7 Hz. ``limit`` (1..1000) corta a lista localmente, porque a API
    devolve a sessão inteira. Levanta ``ValidationError`` para chave,
    piloto ou limite inválidos.
    """
    key = _require_session_key(session_key)
    driver = _require_int(driver_number, "driver_number", low=1, high=99)
    limit = _require_limit(limit, low=1, high=1000)
    data, err = _openf1_query(
        "car_data", {"session_key": key, "driver_number": driver}
    )
    if err is not None:
        return err
    samples = []
    for item in data[:limit]:
        if not isinstance(item, dict):
            continue
        samples.append({
            "date": item.get("date"),
            "speed": item.get("speed"),
            "rpm": item.get("rpm"),
            "gear": item.get("n_gear"),
            "throttle": item.get("throttle"),
            "brake": item.get("brake"),
            "drs": item.get("drs"),
        })
    return _ok("openf1", session_key=key, driver_number=driver,
               samples=samples, count=len(samples), total=len(data))


def openf1_weather(session_key: int | str) -> dict[str, Any]:
    """Clima de uma sessão de F1 (OpenF1, histórico grátis, sem chave).

    Retorna temperatura do ar e da pista, umidade, vento e chuva.
    Levanta ``ValidationError`` para chave inválida.
    """
    key = _require_session_key(session_key)
    data, err = _openf1_query("weather", {"session_key": key})
    if err is not None:
        return err
    readings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        readings.append({
            "date": item.get("date"),
            "air_temperature": item.get("air_temperature"),
            "track_temperature": item.get("track_temperature"),
            "humidity": item.get("humidity"),
            "wind_speed": item.get("wind_speed"),
            "wind_direction": item.get("wind_direction"),
            "rainfall": item.get("rainfall"),
        })
    return _ok("openf1", session_key=key, readings=readings, count=len(readings))


def openf1_pit_stops(session_key: int | str,
                     driver_number: int | None = None) -> dict[str, Any]:
    """Pit stops de uma sessão de F1 (OpenF1, histórico grátis, sem chave).

    Filtra por piloto (``driver_number``). Retorna volta, duração e
    composto de pneu. Levanta ``ValidationError`` para chave ou piloto
    inválidos.
    """
    key = _require_session_key(session_key)
    params: dict[str, Any] = {"session_key": key}
    if driver_number is not None:
        params["driver_number"] = _require_int(driver_number, "driver_number", low=1, high=99)
    data, err = _openf1_query("pit", params)
    if err is not None:
        return err
    stops = []
    for item in data:
        if not isinstance(item, dict):
            continue
        stops.append({
            "driver_number": item.get("driver_number"),
            "lap_number": item.get("lap_number"),
            "pit_duration": item.get("pit_duration"),
            "date": item.get("date"),
        })
    return _ok("openf1", session_key=key, pit_stops=stops, count=len(stops))
