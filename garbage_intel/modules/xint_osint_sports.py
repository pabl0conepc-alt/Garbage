"""Esportes para OSINT (expansão *INT — módulo xint_osint_sports).

Conectores públicos de leitura para placares, classificações e agendas:
ESPN (API não oficial), NHL API, MLB Stats API, NBA Stats API, balldontlie
e Lichess.

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Chave de API só via variável de ambiente
(``BALLDONTLIE_API_KEY``, opcional); nenhuma chave é fixada no código.
Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não levantam
exceção: a função devolve ``{"source": ..., "ok": False, "error": ...}``. Só
entrada local inválida levanta ``ValidationError``. Quando a fonte devolve
429, o ``Retry-After`` (e os cabeçalhos de rate limit, quando presentes) é
registrado no retorno em ``rate_limit``.

Ressalvas: as APIs da ESPN, da NHL, da MLB e da NBA são oficiais (ou
amplamente usadas) mas **não documentadas** — funcionam sem chave há anos,
mas podem mudar sem aviso; trate-as como fontes de segunda prioridade. A
API da NBA exige cabeçalhos de navegador. O balldontlie passou a aceitar
chave de API gratuita opcional (``BALLDONTLIE_API_KEY``); sem ela, a chamada
é tentada do mesmo jeito e o 401 vira erro no retorno.

Limitação LGPD: tudo aqui usa só dados públicos de esportes (placares,
classificações, agendas, partidas públicas de xadrez). Nada aqui acessa dado
restrito, burla autenticação ou identifica pessoas fora do contexto público
da fonte; trate qualquer dado pessoal que apareça nos resultados como dado
público sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_sports_espn_scoreboard",
    "osint_sports_nhl_standings",
    "osint_sports_nhl_schedule",
    "osint_sports_mlb_standings",
    "osint_sports_mlb_schedule",
    "osint_sports_nba_scoreboard",
    "osint_sports_balldontlie_games",
    "osint_sports_lichess_games",
    "osint_sports_lichess_puzzle_daily",
]

SOURCES: dict[str, dict[str, Any]] = {
    "espn": {
        "name": "ESPN (API não oficial)",
        "url": "https://site.api.espn.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (não documentada — pode mudar sem aviso)",
        "functions": ["osint_sports_espn_scoreboard"],
    },
    "nhl": {
        "name": "NHL API (oficial, não documentada)",
        "url": "https://api-web.nhle.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (não documentada — pode mudar sem aviso)",
        "functions": [
            "osint_sports_nhl_standings",
            "osint_sports_nhl_schedule",
        ],
    },
    "mlb": {
        "name": "MLB Stats API (oficial, não documentada)",
        "url": "https://statsapi.mlb.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (não documentada — pode mudar sem aviso)",
        "functions": [
            "osint_sports_mlb_standings",
            "osint_sports_mlb_schedule",
        ],
    },
    "nba": {
        "name": "NBA Stats API (oficial, não documentada)",
        "url": "https://stats.nba.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (não documentada — pode mudar sem aviso)",
        "functions": ["osint_sports_nba_scoreboard"],
    },
    "balldontlie": {
        "name": "balldontlie",
        "url": "https://api.balldontlie.io",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; chave opcional (BALLDONTLIE_API_KEY)",
        "functions": ["osint_sports_balldontlie_games"],
    },
    "lichess": {
        "name": "Lichess",
        "url": "https://lichess.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_sports_lichess_games",
            "osint_sports_lichess_puzzle_daily",
        ],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

ESPN_HOST = "site.api.espn.com"
NHL_HOST = "api-web.nhle.com"
MLB_HOST = "statsapi.mlb.com"
NBA_HOST = "stats.nba.com"
BALLDONTLIE_HOST = "api.balldontlie.io"
LICHESS_HOST = "lichess.org"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

_ESPN_LEAGUES = {
    "nfl": ("football", "nfl"),
    "nba": ("basketball", "nba"),
    "mlb": ("baseball", "mlb"),
    "nhl": ("hockey", "nhl"),
    "soccer": ("soccer", "bra.1"),
    "futebol": ("soccer", "bra.1"),
}


# ---------------------------------------------------------------------------
# Auxiliares genéricos
# ---------------------------------------------------------------------------

def _require_text(value: Any, nome: str, max_len: int = _MAX_TEXT_LEN) -> str:
    """Valida uma string de entrada não vazia; levanta ValidationError."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{nome} precisa ser uma string não vazia")
    clean = value.strip()
    if len(clean) > max_len:
        raise ValidationError(f"{nome} excede {max_len} caracteres")
    return clean


def _require_limit(limit: Any, default: int = 10) -> int:
    """Valida o limite de resultados (1..50); levanta ValidationError."""
    if limit is None:
        return default
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit precisa ser um inteiro")
    if not 1 <= limit <= _MAX_LIMIT:
        raise ValidationError(f"limit precisa estar entre 1 e {_MAX_LIMIT}")
    return limit


def _require_date(value: Any, nome: str) -> str:
    """Valida uma data AAAA-MM-DD; levanta ValidationError."""
    text = _require_text(value, nome, max_len=10)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{nome} precisa estar no formato AAAA-MM-DD")
    return text


def _require_year(value: Any, nome: str) -> int:
    """Valida um ano (1900..2100); levanta ValidationError."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{nome} precisa ser um inteiro")
    if not 1900 <= value <= 2100:
        raise ValidationError(f"{nome} fora do intervalo 1900..2100")
    return value


def _header(result: FetchResult, name: str) -> str | None:
    """Valor de um cabeçalho de resposta (comparação sem caixa)."""
    for key, value in result.headers.items():
        if key.lower() == name:
            return value
    return None


def _rate_limit_info(result: FetchResult) -> dict[str, Any]:
    """Extrai Retry-After e limites dos cabeçalhos da resposta."""
    info: dict[str, Any] = {}
    remaining = _header(result, "x-ratelimit-remaining")
    if remaining is not None:
        info["remaining"] = remaining
    reset = _header(result, "x-ratelimit-reset")
    if reset is not None:
        info["reset"] = reset
    retry_after = _header(result, "retry-after")
    if retry_after is not None:
        try:
            info["retry_after_seconds"] = int(retry_after)
        except ValueError:
            info["retry_after"] = retry_after
    return info


def _fail(source: str, error: str, result: FetchResult | None = None) -> dict[str, Any]:
    """Monta o retorno de erro; inclui rate_limit quando houver cabeçalhos."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if result is not None:
        info = _rate_limit_info(result)
        if info:
            out["rate_limit"] = info
    return out


def _with_rate_limit(out: dict[str, Any], result: FetchResult) -> dict[str, Any]:
    """Anexa o rate_limit ao retorno de sucesso quando houver cabeçalhos."""
    info = _rate_limit_info(result)
    if info:
        out["rate_limit"] = info
    return out


def _fetch(
    fetcher: Callable[..., FetchResult],
    url: str,
    source: str,
    host: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = _MAX_BYTES,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição; devolve (resultado, erro) — só um dos dois."""
    try:
        result = fetcher(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=(host,),
            max_bytes=max_bytes,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _fail(source, f"erro de rede: {exc}")
    if result.status == 429:
        error = _fail(source, "limite de requisições atingido (HTTP 429)", result)
        error["rate_limited"] = True
        return None, error
    if result.status in (401, 403):
        return None, _fail(
            source,
            f"acesso negado (HTTP {result.status}) — verifique a chave de API",
            result,
        )
    if result.status == 404:
        return None, _fail(source, "recurso não encontrado (HTTP 404)", result)
    if result.status >= 400:
        return None, _fail(source, f"a fonte respondeu HTTP {result.status}", result)
    return result, None


def _fetch_json(
    fetcher: Callable[..., FetchResult],
    url: str,
    source: str,
    host: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = _MAX_BYTES,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """Requisição + parse JSON; devolve (dados, resultado, erro)."""
    result, error = _fetch(
        fetcher, url, source, host,
        method=method, headers=headers, body=body, max_bytes=max_bytes,
    )
    if error is not None or result is None:
        return None, None, error
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None, _fail(source, "a fonte devolveu JSON inválido", result)
    return data, result, None


def _resolve_fetcher(
    fetcher: Callable[..., FetchResult] | None,
) -> Callable[..., FetchResult]:
    """Usa o fetcher passado ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _str(value: Any) -> str | None:
    """Converte um valor para str limpa ou None quando vazio/ausente."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _int(value: Any) -> int | None:
    """Converte um valor para int ou None quando impossível."""
    if isinstance(value, bool):
        return None
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _list(value: Any) -> list[Any]:
    """Normaliza um valor para lista (vazia quando não for lista)."""
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------------------
# 1. ESPN — placar por liga e data (API não oficial; sem chave)
# ---------------------------------------------------------------------------

def osint_sports_espn_scoreboard(
    liga: str,
    data: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o placar por liga e data (NFL, NBA, MLB, NHL, futebol).

    ``liga`` é um de ``nfl``, ``nba``, ``mlb``, ``nhl``, ``soccer`` (ou
    ``futebol``); ``data`` é AAAA-MM-DD. Devolve ``{"source", "ok", "jogos":
    [...]}`` com jogo, placar e status.
    """
    league = _require_text(liga, "liga", max_len=20).lower()
    if league not in _ESPN_LEAGUES:
        raise ValidationError(
            f"liga inválida: {league!r} (use nfl, nba, mlb, nhl, soccer ou futebol)"
        )
    day = _require_date(data, "data")
    sport, code = _ESPN_LEAGUES[league]
    params = {"dates": day.replace("-", "")}
    url = (
        f"https://site.api.espn.com/apis/site/v2/sports/{sport}/{code}/scoreboard?"
        + urlencode(params)
    )
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "espn", ESPN_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "espn", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("espn", "a ESPN devolveu um JSON inesperado", result)
    jogos = []
    for event in _list(result_data.get("events")):
        if not isinstance(event, dict):
            continue
        competitions = _list(event.get("competitions"))
        comp = competitions[0] if competitions and isinstance(competitions[0], dict) else {}
        competitors = _list(comp.get("competitors"))
        teams: list[dict[str, Any]] = []
        for team in competitors:
            if not isinstance(team, dict):
                continue
            team_info = team.get("team") if isinstance(team.get("team"), dict) else {}
            teams.append({
                "time": _str(team_info.get("displayName")),
                "placar": _str(team.get("score")),
                "casa": team.get("homeAway") == "home",
            })
        status = event.get("status") if isinstance(event.get("status"), dict) else {}
        status_type = status.get("type") if isinstance(status.get("type"), dict) else {}
        jogos.append({
            "jogo": _str(event.get("name")),
            "placar": " x ".join(t["placar"] for t in teams if t["placar"]) or None,
            "times": teams,
            "status": _str(status_type.get("description")) or _str(status_type.get("name")),
            "data": _str(event.get("date")),
        })
    out = {"source": "espn", "ok": True, "jogos": jogos}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. NHL — classificação e agenda (API oficial, não documentada)
# ---------------------------------------------------------------------------

def osint_sports_nhl_standings(
    data: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a classificação da NHL por data (ou a atual, sem data).

    Devolve ``{"source", "ok", "classificacao": [...]}`` com time, pontos e
    vitórias.
    """
    if data is None:
        url = "https://api-web.nhle.com/v1/standings/now"
    else:
        day = _require_date(data, "data")
        url = f"https://api-web.nhle.com/v1/standings/{day}"
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "nhl", NHL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "nhl", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("nhl", "a NHL devolveu um JSON inesperado", result)
    items = _list(result_data.get("standings"))
    classificacao = []
    for item in items:
        if not isinstance(item, dict):
            continue
        team = item.get("teamName") if isinstance(item.get("teamName"), dict) else {}
        classificacao.append({
            "time": _str(team.get("default")),
            "pontos": _int(item.get("points")),
            "vitorias": _int(item.get("wins")),
            "derrotas": _int(item.get("losses")),
            "posicao": _str(item.get("conferenceSequence")) or _str(item.get("divisionSequence")),
        })
    out = {"source": "nhl", "ok": True, "classificacao": classificacao}
    return _with_rate_limit(out, result)


def osint_sports_nhl_schedule(
    time: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a agenda da NHL por time (sigla de 3 letras, ex.: ``"BOS"``).

    Devolve ``{"source", "ok", "jogos": [...]}`` com data, adversário e local.
    """
    code = _require_text(time, "time", max_len=10).upper()
    if not re.match(r"\A[A-Z]{2,3}\Z", code):
        raise ValidationError("time precisa ser a sigla do time (ex.: BOS)")
    url = f"https://api-web.nhle.com/v1/club-schedule/{code}/now"
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "nhl", NHL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "nhl", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("nhl", "a NHL devolveu um JSON inesperado", result)
    jogos = []
    for game in _list(result_data.get("games")):
        if not isinstance(game, dict):
            continue
        home = game.get("homeTeam") if isinstance(game.get("homeTeam"), dict) else {}
        away = game.get("awayTeam") if isinstance(game.get("awayTeam"), dict) else {}
        home_name = home.get("placeName") if isinstance(home.get("placeName"), dict) else {}
        away_name = away.get("placeName") if isinstance(away.get("placeName"), dict) else {}
        home_abbrev = _str(home.get("abbrev"))
        away_abbrev = _str(away.get("abbrev"))
        adversario = away_abbrev if home_abbrev == code else home_abbrev
        jogos.append({
            "data": _str(game.get("gameDate")),
            "adversario": adversario,
            "casa": home_abbrev == code,
            "local": _str(home_name.get("default")) or _str(away_name.get("default")),
        })
    out = {"source": "nhl", "ok": True, "jogos": jogos}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. MLB — classificação e agenda (Stats API oficial, não documentada)
# ---------------------------------------------------------------------------

def osint_sports_mlb_standings(
    temporada: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a classificação da MLB por temporada.

    Devolve ``{"source", "ok", "classificacao": [...]}`` com time, vitórias e
    derrotas.
    """
    year = _require_year(temporada, "temporada")
    params = {"leagueId": "103,104", "season": str(year)}
    url = "https://statsapi.mlb.com/api/v1/standings?" + urlencode(params)
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "mlb", MLB_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "mlb", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("mlb", "a MLB devolveu um JSON inesperado", result)
    classificacao = []
    for record in _list(result_data.get("records")):
        if not isinstance(record, dict):
            continue
        for team_record in _list(record.get("teamRecords")):
            if not isinstance(team_record, dict):
                continue
            team = team_record.get("team") if isinstance(team_record.get("team"), dict) else {}
            classificacao.append({
                "time": _str(team.get("name")),
                "vitorias": _int(team_record.get("wins")),
                "derrotas": _int(team_record.get("losses")),
                "divisao": _str(record.get("division", {}).get("name")) if isinstance(record.get("division"), dict) else None,
            })
    out = {"source": "mlb", "ok": True, "classificacao": classificacao}
    return _with_rate_limit(out, result)


def osint_sports_mlb_schedule(
    time_id: int,
    data_inicial: str,
    data_final: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a agenda da MLB por time e período.

    ``time_id`` é o ID numérico do time na Stats API. Devolve
    ``{"source", "ok", "jogos": [...]}`` com data, adversário e placar.
    """
    if isinstance(time_id, bool) or not isinstance(time_id, int) or time_id <= 0:
        raise ValidationError("time_id precisa ser um inteiro maior que zero")
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    params = {
        "sportId": "1",
        "team": str(time_id),
        "startDate": start,
        "endDate": end,
    }
    url = "https://statsapi.mlb.com/api/v1/schedule?" + urlencode(params)
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "mlb", MLB_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "mlb", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("mlb", "a MLB devolveu um JSON inesperado", result)
    jogos = []
    for day_block in _list(result_data.get("dates")):
        if not isinstance(day_block, dict):
            continue
        for game in _list(day_block.get("games")):
            if not isinstance(game, dict):
                continue
            teams = game.get("teams") if isinstance(game.get("teams"), dict) else {}
            home = teams.get("home") if isinstance(teams.get("home"), dict) else {}
            away = teams.get("away") if isinstance(teams.get("away"), dict) else {}
            home_team = home.get("team") if isinstance(home.get("team"), dict) else {}
            away_team = away.get("team") if isinstance(away.get("team"), dict) else {}
            home_score = _int(home.get("score"))
            away_score = _int(away.get("score"))
            placar = None
            if home_score is not None and away_score is not None:
                placar = f"{away_team.get('name')} {away_score} x {home_score} {home_team.get('name')}"
            jogos.append({
                "data": _str(game.get("gameDate")),
                "adversario": _str(away_team.get("name")) if _int(home_team.get("id")) == time_id else _str(home_team.get("name")),
                "placar": placar,
                "status": _str(game.get("status", {}).get("detailedState")) if isinstance(game.get("status"), dict) else None,
            })
    out = {"source": "mlb", "ok": True, "jogos": jogos}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. NBA Stats — placar por data (não documentada; cabeçalhos de navegador)
# ---------------------------------------------------------------------------

_NBA_HEADERS = {
    "Accept": "application/json",
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "Referer": "https://www.nba.com/",
    "Origin": "https://www.nba.com",
}


def osint_sports_nba_scoreboard(
    data: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o placar da NBA por data (NBA Stats API).

    ``data`` é AAAA-MM-DD. Devolve ``{"source", "ok", "jogos": [...]}`` com
    jogo, placar e status.
    """
    day = _require_date(data, "data")
    year, month, day_num = day.split("-")
    params = {
        "GameDate": f"{month}/{day_num}/{year}",
        "LeagueID": "00",
        "DayOffset": "0",
    }
    url = "https://stats.nba.com/stats/scoreboardv2?" + urlencode(params)
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "nba", NBA_HOST, headers=_NBA_HEADERS,
    )
    if error is not None or result is None:
        return error or {"source": "nba", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("nba", "a NBA devolveu um JSON inesperado", result)
    result_sets = _list(result_data.get("resultSets"))
    games: list[dict[str, Any]] = []
    header: list[str] = []
    rows: list[list[Any]] = []
    for result_set in result_sets:
        if not isinstance(result_set, dict):
            continue
        if result_set.get("name") == "GameHeader":
            header = [str(h) for h in _list(result_set.get("headers"))]
            rows = _list(result_set.get("rowSet"))
            break
    if header and rows:
        idx = {name: pos for pos, name in enumerate(header)}
        for row in rows:
            if not isinstance(row, list):
                continue
            def _get(name: str) -> Any:
                pos = idx.get(name)
                return row[pos] if pos is not None and pos < len(row) else None
            home = _str(_get("HOME_TEAM_NAME"))
            away = _str(_get("VISITOR_TEAM_NAME"))
            home_score = _int(_get("HOME_TEAM_SCORE"))
            away_score = _int(_get("VISITOR_TEAM_SCORE"))
            placar = None
            if home_score is not None and away_score is not None:
                placar = f"{away} {away_score} x {home_score} {home}"
            games.append({
                "jogo": f"{away} x {home}" if away and home else None,
                "placar": placar,
                "status": _str(_get("GAME_STATUS_TEXT")),
                "data": day,
            })
    out = {"source": "nba", "ok": True, "jogos": games}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. balldontlie — jogos da NBA por data e time (chave opcional)
# ---------------------------------------------------------------------------

def osint_sports_balldontlie_games(
    data: str,
    time_id: int | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve os jogos da NBA por data e time (balldontlie).

    ``time_id`` é o ID numérico do time (opcional). Chave gratuita opcional
    via ``BALLDONTLIE_API_KEY``. Devolve ``{"source", "ok", "jogos": [...]}``
    com jogo, placar e data.
    """
    day = _require_date(data, "data")
    count = _require_limit(limit)
    if time_id is not None and (
        isinstance(time_id, bool) or not isinstance(time_id, int) or time_id <= 0
    ):
        raise ValidationError("time_id precisa ser um inteiro maior que zero")
    params: dict[str, str] = {"dates[]": day, "per_page": str(count)}
    if time_id is not None:
        params["team_ids[]"] = str(time_id)
    url = "https://api.balldontlie.io/nba/v1/games?" + urlencode(params)
    headers = {"Accept": "application/json"}
    key = os.environ.get("BALLDONTLIE_API_KEY")
    if key and key.strip():
        headers["Authorization"] = key.strip()
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "balldontlie", BALLDONTLIE_HOST, headers=headers,
    )
    if error is not None or result is None:
        return error or {"source": "balldontlie", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("balldontlie", "o balldontlie devolveu um JSON inesperado", result)
    jogos = []
    for game in _list(result_data.get("data")):
        if not isinstance(game, dict):
            continue
        home = game.get("home_team") if isinstance(game.get("home_team"), dict) else {}
        away = game.get("visitor_team") if isinstance(game.get("visitor_team"), dict) else {}
        home_score = _int(game.get("home_team_score"))
        away_score = _int(game.get("visitor_team_score"))
        placar = None
        if home_score is not None and away_score is not None:
            placar = f"{away.get('full_name')} {away_score} x {home_score} {home.get('full_name')}"
        jogos.append({
            "jogo": f"{away.get('full_name')} x {home.get('full_name')}",
            "placar": placar,
            "data": _str(game.get("date")),
            "status": _str(game.get("status")),
        })
    out = {"source": "balldontlie", "ok": True, "jogos": jogos}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. Lichess — partidas públicas e puzzle do dia (sem chave)
# ---------------------------------------------------------------------------

def osint_sports_lichess_games(
    usuario: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as partidas públicas de um usuário do Lichess.

    Devolve ``{"source", "ok", "partidas": [...]}`` com id, branco, preto,
    resultado e abertura. O retorno da API é NDJSON (uma partida por linha).
    """
    name = _require_text(usuario, "usuario", max_len=100)
    if not re.match(r"\A[\w-]+\Z", name):
        raise ValidationError("usuario inválido (letras, números, _ e -)")
    count = _require_limit(limit)
    params = {
        "max": str(count),
        "pgnInJson": "true",
        "moves": "false",
    }
    url = f"https://lichess.org/api/games/user/{quote(name, safe='')}?" + urlencode(params)
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "lichess", LICHESS_HOST,
        headers={"Accept": "application/x-ndjson"},
    )
    if error is not None or result is None:
        return error or {"source": "lichess", "ok": False, "error": "erro desconhecido"}
    partidas: list[dict[str, Any]] = []
    try:
        text = result.body.decode("utf-8")
    except UnicodeDecodeError:
        return _fail("lichess", "o Lichess devolveu um NDJSON inválido", result)
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            game = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(game, dict):
            continue
        players = game.get("players") if isinstance(game.get("players"), dict) else {}
        white = players.get("white") if isinstance(players.get("white"), dict) else {}
        black = players.get("black") if isinstance(players.get("black"), dict) else {}
        white_user = white.get("user") if isinstance(white.get("user"), dict) else {}
        black_user = black.get("user") if isinstance(black.get("user"), dict) else {}
        opening = game.get("opening") if isinstance(game.get("opening"), dict) else {}
        partidas.append({
            "id": _str(game.get("id")),
            "branco": _str(white_user.get("name")),
            "preto": _str(black_user.get("name")),
            "resultado": _str(game.get("winner")),
            "abertura": _str(opening.get("name")),
            "status": _str(game.get("status")),
        })
    out = {"source": "lichess", "ok": True, "partidas": partidas}
    return _with_rate_limit(out, result)


def osint_sports_lichess_puzzle_daily(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o puzzle do dia do Lichess.

    Devolve ``{"source", "ok", "puzzle": {"id", "fen", "solucao", "tema"}}``.
    """
    url = "https://lichess.org/api/puzzle/daily"
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "lichess", LICHESS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "lichess", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("lichess", "o Lichess devolveu um JSON inesperado", result)
    puzzle = result_data.get("puzzle") if isinstance(result_data.get("puzzle"), dict) else {}
    game = result_data.get("game") if isinstance(result_data.get("game"), dict) else {}
    themes = [t for t in (_str(x) for x in _list(puzzle.get("themes"))) if t]
    out = {
        "source": "lichess",
        "ok": True,
        "puzzle": {
            "id": _str(puzzle.get("id")),
            "fen": _str(game.get("fen")) or _str(puzzle.get("fen")),
            "solucao": _str(puzzle.get("solution")),
            "tema": ", ".join(themes) if themes else None,
            "rating": _int(puzzle.get("rating")),
        },
    }
    return _with_rate_limit(out, result)
