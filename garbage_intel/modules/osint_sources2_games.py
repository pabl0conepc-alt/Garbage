"""Conectores OSINT de jogos (área 19.3 da expansão OSINT).

Cobre catálogos e dados de jogos: Steam Web API (catálogo de apps,
jogadores atuais, perfis e conquistas), SteamSpy (donos estimados e
playtime), RAWG (catálogo de 500k+ jogos), IGDB (catálogo, empresas,
franquias e engines), speedrun.com (jogos, categorias e recordes),
FreeToGame (jogos gratuitos), CheapShark (preços em lojas), GamerPower
(giveaways e jogos grátis ativos), PokéAPI (dados de Pokémon) e
TheGamesDB (catálogo e box art, foco em retro).

Limitação LGPD: catálogos de jogos são dados públicos. Perfis Steam
podem ser públicos ou privados — as funções aqui só leem o que a API
pública devolve para o SteamID informado; não tente contornar perfil
privado nem cruze o SteamID com dados restritos para identificar a
pessoa por trás da conta. Use apenas para investigação lícita, com
finalidade legítima. Chaves de API, quando necessárias, vêm de
variáveis de ambiente.

Atenção SteamSpy: as contagens de jogadores do SteamSpy estão
congeladas desde 2026 — os números de donos e jogadores são
estimativas históricas, não o estado atual da Steam. As funções do
SteamSpy deixam isso explícito no retorno (``data_frozen``).

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (appid fora do formato, SteamID
malformado, limite fora do intervalo, opção fora da lista) levanta
``ValidationError``.

Endpoints: os caminhos usados são os das APIs públicas documentadas de
cada fonte (conforme a seção 19.3 do relatório de fontes OSINT). A busca
na web para confirmar cada host/caminho não pôde ser concluída no
momento da escrita (timeout da ferramenta de busca), por isso os
caminhos seguem o relatório e a documentação pública conhecida de cada
API; se um endpoint mudar, a função devolve ``ok: False`` com o HTTP
recebido em vez de levantar exceção.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # Steam Web API
    "steam_app_list",
    "steam_current_players",
    "steam_player_summary",
    "steam_player_achievements",
    "steam_app_details",
    # SteamSpy
    "steamspy_app_details",
    "steamspy_top_games",
    # RAWG
    "rawg_search_games",
    "rawg_game_details",
    "rawg_game_stores",
    # IGDB
    "igdb_search_games",
    "igdb_game_details",
    "igdb_search_companies",
    # speedrun.com
    "speedrun_search_games",
    "speedrun_game_details",
    "speedrun_leaderboard",
    # FreeToGame
    "freetogame_list_games",
    "freetogame_game_details",
    # CheapShark
    "cheapshark_search_games",
    "cheapshark_game_deals",
    "cheapshark_deals",
    "cheapshark_stores",
    # GamerPower
    "gamerpower_giveaways",
    "gamerpower_giveaway_details",
    # PokéAPI
    "pokeapi_pokemon",
    "pokeapi_pokemon_species",
    "pokeapi_ability",
    # TheGamesDB
    "thegamesdb_search_games",
    "thegamesdb_game_details",
    "thegamesdb_platforms",
]

SOURCES: dict[str, dict[str, Any]] = {
    "steam": {
        "name": "Steam Web API",
        "url": "https://steampowered.com",
        "needs_key": True,
        "free_tier": "chave grátis; alguns endpoints públicos sem chave",
        "functions": [
            "steam_app_list",
            "steam_current_players",
            "steam_player_summary",
            "steam_player_achievements",
            "steam_app_details",
        ],
    },
    "steamspy": {
        "name": "SteamSpy",
        "url": "https://steamspy.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 1 req/s; contagens congeladas em 2026",
        "functions": ["steamspy_app_details", "steamspy_top_games"],
    },
    "rawg": {
        "name": "RAWG",
        "url": "https://rawg.io",
        "needs_key": True,
        "free_tier": "chave grátis, 20k req/mês; atribuição obrigatória",
        "functions": ["rawg_search_games", "rawg_game_details", "rawg_game_stores"],
    },
    "igdb": {
        "name": "IGDB",
        "url": "https://www.igdb.com",
        "needs_key": True,
        "free_tier": "grátis p/ uso não comercial; 4 req/s; OAuth Twitch (grátis)",
        "functions": ["igdb_search_games", "igdb_game_details", "igdb_search_companies"],
    },
    "speedrun": {
        "name": "speedrun.com",
        "url": "https://www.speedrun.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 100 req/min",
        "functions": [
            "speedrun_search_games",
            "speedrun_game_details",
            "speedrun_leaderboard",
        ],
    },
    "freetogame": {
        "name": "FreeToGame",
        "url": "https://www.freetogame.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; ~10 req/s; atribuição",
        "functions": ["freetogame_list_games", "freetogame_game_details"],
    },
    "cheapshark": {
        "name": "CheapShark",
        "url": "https://www.cheapshark.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave (rate limit com 429)",
        "functions": [
            "cheapshark_search_games",
            "cheapshark_game_deals",
            "cheapshark_deals",
            "cheapshark_stores",
        ],
    },
    "gamerpower": {
        "name": "GamerPower",
        "url": "https://www.gamerpower.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; ~10 req/s",
        "functions": ["gamerpower_giveaways", "gamerpower_giveaway_details"],
    },
    "pokeapi": {
        "name": "PokéAPI",
        "url": "https://pokeapi.co",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["pokeapi_pokemon", "pokeapi_pokemon_species", "pokeapi_ability"],
    },
    "thegamesdb": {
        "name": "TheGamesDB",
        "url": "https://thegamesdb.net",
        "needs_key": True,
        "free_tier": "chave grátis (comunidade)",
        "functions": [
            "thegamesdb_search_games",
            "thegamesdb_game_details",
            "thegamesdb_platforms",
        ],
    },
}

# Todas as 10 fontes da seção 19.3 foram ligadas; nenhuma ficou de fora.
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_STEAM_API = "https://api.steampowered.com"
_STEAM_HOST = ("api.steampowered.com",)
_STEAM_STORE_API = "https://store.steampowered.com/api"
_STEAM_STORE_HOST = ("store.steampowered.com",)
_STEAMSPY_API = "https://steamspy.com/api.php"
_STEAMSPY_HOST = ("steamspy.com",)
_RAWG_API = "https://api.rawg.io/api"
_RAWG_HOST = ("api.rawg.io",)
_IGDB_API = "https://api.igdb.com/v4"
_IGDB_HOST = ("api.igdb.com",)
_TWITCH_TOKEN_API = "https://id.twitch.tv/oauth2/token"
_TWITCH_TOKEN_HOST = ("id.twitch.tv",)
_SPEEDRUN_API = "https://www.speedrun.com/api/v1"
_SPEEDRUN_HOST = ("www.speedrun.com",)
_FREETOGAME_API = "https://www.freetogame.com/api"
_FREETOGAME_HOST = ("www.freetogame.com",)
_CHEAPSHARK_API = "https://www.cheapshark.com/api/1.0"
_CHEAPSHARK_HOST = ("www.cheapshark.com",)
_GAMERPOWER_API = "https://www.gamerpower.com/api"
_GAMERPOWER_HOST = ("www.gamerpower.com",)
_POKEAPI_API = "https://pokeapi.co/api/v2"
_POKEAPI_HOST = ("pokeapi.co",)
_THEGAMESDB_API = "https://api.thegamesdb.net/v1"
_THEGAMESDB_HOST = ("api.thegamesdb.net",)

_STEAMID_RE = re.compile(r"\A7656[0-9]{13}\Z")
_INT_RE = re.compile(r"\A[0-9]+\Z")
_SLUG_RE = re.compile(r"\A[a-z0-9][a-z0-9\-_]*\Z")

# Cache do token OAuth da Twitch (IGDB): token + expiração em epoch.
_IGDB_TOKEN: dict[str, Any] = {"access_token": None, "expires_at": 0.0}

# FreeToGame: categorias documentadas na API.
_FREETOGAME_CATEGORIES = {
    "mmorpg", "shooter", "strategy", "moba", "racing", "sports", "social",
    "sandbox", "open-world", "survival", "pvp", "pve", "pixel", "voxel",
    "zombie", "turn-based", "first-person", "third-person", "top-down",
    "tank", "space", "sailing", "side-scroller", "superhero", "permadeath",
    "card", "battle-royale", "mmo", "mmofps", "mmotps", "3d", "2d", "anime",
    "fantasy", "sci-fi", "fighting", "action-rpg", "action", "military",
    "martial-arts", "flight", "low-spec", "tower-defense", "horror", "mmorts",
}
_FREETOGAME_PLATFORMS = {"pc", "browser", "all"}
_FREETOGAME_SORTS = {"release-date", "popularity", "alphabetical", "relevance"}
# GamerPower: plataformas, tipos e ordenações documentadas na API.
_GAMERPOWER_PLATFORMS = {
    "pc", "steam", "epic-games-store", "ubisoft", "gog", "itchio", "ps4",
    "ps5", "xbox-one", "xbox-series-xs", "switch", "android", "ios", "vr",
    "bnet", "origin", "drm-free",
}
_GAMERPOWER_TYPES = {"game", "loot", "beta"}
_GAMERPOWER_SORTS = {"date", "value", "popularity"}
# SteamSpy: períodos do ranking top 100.
_STEAMSPY_PERIODS = {"in2weeks": "top100in2weeks", "forever": "top100forever"}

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


def _require_appid(value: Any, name: str = "appid") -> int:
    """Exige appid Steam inteiro positivo; levanta ``ValidationError``."""
    if isinstance(value, bool):
        raise ValidationError(f"{name} deve ser um inteiro positivo")
    if isinstance(value, int):
        appid = value
    elif isinstance(value, str) and _INT_RE.match(value.strip()):
        appid = int(value.strip())
    else:
        raise ValidationError(f"{name} deve ser um inteiro positivo")
    if not 1 <= appid <= 2_147_483_647:
        raise ValidationError(f"{name} deve ser um inteiro positivo")
    return appid


def _require_steamid(value: Any) -> str:
    """Exige SteamID64 (17 dígitos, começa com 7656); levanta ``ValidationError``."""
    steamid = _require_text(value, "steamid")
    if not _STEAMID_RE.match(steamid):
        raise ValidationError(
            "steamid deve ser um SteamID64: 17 dígitos começando com 7656"
        )
    return steamid


def _require_game_ref(value: Any, name: str = "game_id") -> str:
    """Exige id numérico ou slug de jogo; levanta ``ValidationError``."""
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 1:
            raise ValidationError(f"{name} deve ser um inteiro positivo ou um slug")
        return str(value)
    ref = _require_text(value, name)
    if _INT_RE.match(ref) or _SLUG_RE.match(ref.lower()):
        return ref
    raise ValidationError(f"{name} deve ser um id numérico ou um slug válido")


def _require_choice(value: Any, options: set[str], name: str) -> str:
    """Normaliza opção de lista fechada; levanta ``ValidationError``."""
    choice = _require_text(value, name).lower()
    if choice not in options:
        raise ValidationError(
            f"{name} inválido: {choice} (opções: {', '.join(sorted(options))})"
        )
    return choice


def _require_price(value: Any, name: str = "upper_price") -> float:
    """Exige preço numérico não negativo; levanta ``ValidationError``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} deve ser um número não negativo")
    if value < 0:
        raise ValidationError(f"{name} deve ser um número não negativo")
    return float(value)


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
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET/POST JSON via FETCH; erro remoto vira dict, nunca exceção.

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
            method=method,
            headers=request_headers,
            body=body,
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
            source, f"{source} recusou a requisição (HTTP {result.status}); verifique a chave de API",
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


def _as_float(value: Any) -> float | None:
    """Converte int/float/str numérico para float; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _names(items: Any, key: str = "name") -> list[str]:
    """Extrai lista de nomes de uma lista de dicts; ignora o resto."""
    names: list[str] = []
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and isinstance(item.get(key), str):
                names.append(item[key])
    return names


def _escape_igdb(text: str) -> str:
    """Escapa aspas duplas e barras para uso dentro de string IGDB."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


# ---------------------------------------------------------------------------
# Steam Web API
# ---------------------------------------------------------------------------

def steam_app_list(limit: int = 10) -> dict[str, Any]:
    """Lista de apps da Steam (ISteamApps/GetAppList, público, sem chave).

    Retorna até ``limit`` apps (1..100) com appid e nome, do catálogo
    completo. Levanta ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "steam", f"{_STEAM_API}/ISteamApps/GetAppList/v2/", _STEAM_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("steam", "lista de apps não encontrada na Steam (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    apps: list[dict[str, Any]] = []
    if isinstance(data, dict):
        raw = (data.get("applist") or {}).get("apps")
        if isinstance(raw, list):
            for item in raw[:limit]:
                if not isinstance(item, dict):
                    continue
                apps.append({"appid": _as_int(item.get("appid")), "name": item.get("name")})
    return _ok("steam", apps=apps, count=len(apps))


def steam_current_players(appid: int | str) -> dict[str, Any]:
    """Jogadores atuais de um jogo na Steam (público, sem chave).

    Retorna o número de jogadores online no momento. Levanta
    ``ValidationError`` para appid inválido.
    """
    appid = _require_appid(appid)
    data, err = _fetch_json(
        "steam",
        f"{_STEAM_API}/ISteamUserStats/GetNumberOfCurrentPlayers/v1/?appid={appid}",
        _STEAM_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("steam", appid=appid, found=False, player_count=None)
        return err
    if not isinstance(data, dict):
        return _fail("steam", "resposta inesperada da Steam")
    result = data.get("response") or {}
    if result.get("result") not in (None, 1):
        return _fail("steam", f"Steam respondeu: {result.get('result')}")
    return _ok("steam", appid=appid, found=True,
               player_count=_as_int(result.get("player_count")))


def steam_player_summary(steamid: str) -> dict[str, Any]:
    """Resumo público de um perfil Steam (chave grátis, STEAM_API_KEY).

    Retorna persona, visibilidade do perfil, país e último login, quando
    o perfil é público. Levanta ``ValidationError`` para SteamID inválido.
    """
    steamid = _require_steamid(steamid)
    key = _api_key("STEAM_API_KEY")
    if key is None:
        return _missing_key("steam", "STEAM_API_KEY")
    data, err = _fetch_json(
        "steam",
        f"{_STEAM_API}/ISteamUser/GetPlayerSummaries/v2/?key={quote(key)}"
        f"&steamids={steamid}",
        _STEAM_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("steam", steamid=steamid, found=False)
        return err
    players: list[dict[str, Any]] = []
    if isinstance(data, dict):
        raw = (data.get("response") or {}).get("players")
        if isinstance(raw, list):
            players = [item for item in raw if isinstance(item, dict)]
    if not players:
        return _ok("steam", steamid=steamid, found=False)
    player = players[0]
    return _ok(
        "steam", steamid=steamid, found=True,
        persona_name=player.get("personaname"),
        profile_url=player.get("profileurl"),
        avatar=player.get("avatarfull"),
        community_visibility_state=_as_int(player.get("communityvisibilitystate")),
        profile_state=_as_int(player.get("profilestate")),
        country_code=player.get("loccountrycode"),
        last_logoff=_as_int(player.get("lastlogoff")),
        time_created=_as_int(player.get("timecreated")),
    )


def steam_player_achievements(steamid: str, appid: int | str) -> dict[str, Any]:
    """Conquistas de um jogador num jogo Steam (chave grátis, STEAM_API_KEY).

    Retorna o progresso de conquistas (desbloqueadas/total) e a lista de
    conquistas com status. Levanta ``ValidationError`` para SteamID ou
    appid inválido.
    """
    steamid = _require_steamid(steamid)
    appid = _require_appid(appid)
    key = _api_key("STEAM_API_KEY")
    if key is None:
        return _missing_key("steam", "STEAM_API_KEY")
    data, err = _fetch_json(
        "steam",
        f"{_STEAM_API}/ISteamUserStats/GetPlayerAchievements/v1/?key={quote(key)}"
        f"&steamid={steamid}&appid={appid}",
        _STEAM_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("steam", steamid=steamid, appid=appid, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("steam", "resposta inesperada da Steam")
    stats = data.get("playerstats") or {}
    if not isinstance(stats, dict) or "achievements" not in stats:
        return _ok("steam", steamid=steamid, appid=appid, found=False)
    achievements: list[dict[str, Any]] = []
    for item in stats.get("achievements") or []:
        if not isinstance(item, dict):
            continue
        achievements.append({
            "api_name": item.get("apiname"),
            "achieved": bool(item.get("achieved")),
            "unlock_time": _as_int(item.get("unlocktime")),
        })
    unlocked = sum(1 for item in achievements if item["achieved"])
    return _ok(
        "steam", steamid=steamid, appid=appid, found=True,
        game_name=stats.get("gameName"),
        achievements=achievements,
        unlocked=unlocked,
        total=len(achievements),
    )


def steam_app_details(appid: int | str) -> dict[str, Any]:
    """Detalhes e preço de um jogo na loja Steam (público, sem chave).

    Usa a API da loja (store.steampowered.com). Retorna nome, tipo,
    descrição curta, preço atual, gêneros e categorias. Levanta
    ``ValidationError`` para appid inválido.
    """
    appid = _require_appid(appid)
    data, err = _fetch_json(
        "steam",
        f"{_STEAM_STORE_API}/appdetails?appids={appid}",
        _STEAM_STORE_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("steam", appid=appid, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("steam", "resposta inesperada da Steam")
    entry = data.get(str(appid))
    if not isinstance(entry, dict) or not entry.get("success"):
        return _ok("steam", appid=appid, found=False)
    details = entry.get("data") or {}
    if not isinstance(details, dict):
        return _ok("steam", appid=appid, found=False)
    price = details.get("price_overview") or {}
    return _ok(
        "steam", appid=appid, found=True,
        name=details.get("name"),
        type=details.get("type"),
        short_description=details.get("short_description"),
        is_free=bool(details.get("is_free")),
        price_currency=price.get("currency") if isinstance(price, dict) else None,
        price_final=_as_int(price.get("final")) if isinstance(price, dict) else None,
        price_final_formatted=price.get("final_formatted") if isinstance(price, dict) else None,
        discount_percent=_as_int(price.get("discount_percent")) if isinstance(price, dict) else None,
        genres=_names(details.get("genres"), "description"),
        categories=_names(details.get("categories"), "description"),
        developers=details.get("developers"),
        publishers=details.get("publishers"),
        release_date=(details.get("release_date") or {}).get("date"),
    )


# ---------------------------------------------------------------------------
# SteamSpy
# ---------------------------------------------------------------------------

def steamspy_app_details(appid: int | str) -> dict[str, Any]:
    """Donos estimados, playtime e gêneros de um jogo (SteamSpy, sem chave).

    ATENÇÃO: as contagens de jogadores do SteamSpy estão congeladas
    desde 2026 — ``owners`` e ``players`` são estimativas históricas,
    não o estado atual. O retorno marca isso com ``data_frozen: True``.
    Levanta ``ValidationError`` para appid inválido.
    """
    appid = _require_appid(appid)
    data, err = _fetch_json(
        "steamspy",
        f"{_STEAMSPY_API}?request=appdetails&appid={appid}",
        _STEAMSPY_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("steamspy", appid=appid, found=False, data_frozen=True)
        return err
    if not isinstance(data, dict) or not data.get("name"):
        return _ok("steamspy", appid=appid, found=False, data_frozen=True)
    return _ok(
        "steamspy", appid=appid, found=True,
        data_frozen=True,
        name=data.get("name"),
        developer=data.get("developer"),
        publisher=data.get("publisher"),
        owners=data.get("owners"),
        owners_variance=_as_int(data.get("owners_variance")),
        players_forever=_as_int(data.get("players_forever")),
        players_2weeks=_as_int(data.get("players_2weeks")),
        average_forever=_as_int(data.get("average_forever")),
        average_2weeks=_as_int(data.get("average_2weeks")),
        median_forever=_as_int(data.get("median_forever")),
        median_2weeks=_as_int(data.get("median_2weeks")),
        price=_as_int(data.get("price")),
        initial_price=_as_int(data.get("initialprice")),
        discount=data.get("discount"),
        score_rank=data.get("score_rank"),
        positive=_as_int(data.get("positive")),
        negative=_as_int(data.get("negative")),
        genre=data.get("genre"),
        tags=data.get("tags"),
        languages=data.get("languages"),
    )


def steamspy_top_games(period: str = "in2weeks") -> dict[str, Any]:
    """Top 100 jogos por jogadores (SteamSpy, sem chave).

    ``period`` é ``in2weeks`` (últimas 2 semanas) ou ``forever`` (todo o
    histórico). Os números são estimativas históricas: as contagens do
    SteamSpy estão congeladas desde 2026 (``data_frozen: True``).
    Levanta ``ValidationError`` para período inválido.
    """
    period = _require_choice(period, set(_STEAMSPY_PERIODS), "period")
    data, err = _fetch_json(
        "steamspy",
        f"{_STEAMSPY_API}?request={_STEAMSPY_PERIODS[period]}",
        _STEAMSPY_HOST,
    )
    if err is not None:
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for key in sorted(data, key=lambda item: _as_int(item) or 0):
            item = data[key]
            if not isinstance(item, dict):
                continue
            games.append({
                "appid": _as_int(item.get("appid")),
                "name": item.get("name"),
                "developer": item.get("developer"),
                "publisher": item.get("publisher"),
                "players_2weeks": _as_int(item.get("players_2weeks")),
                "players_forever": _as_int(item.get("players_forever")),
                "average_2weeks": _as_int(item.get("average_2weeks")),
                "score_rank": item.get("score_rank"),
            })
    return _ok("steamspy", period=period, data_frozen=True, games=games,
               count=len(games))


# ---------------------------------------------------------------------------
# RAWG
# ---------------------------------------------------------------------------

def _rawg_key() -> tuple[str | None, dict[str, Any] | None]:
    """Chave RAWG do ambiente; ``(None, erro)`` quando ausente."""
    key = _api_key("RAWG_API_KEY")
    if key is None:
        return None, _missing_key("rawg", "RAWG_API_KEY")
    return key, None


def rawg_search_games(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca jogos no catálogo RAWG (chave grátis, 20k req/mês).

    Retorna até ``limit`` jogos (1..100) com nota, gêneros e plataformas.
    A RAWG exige atribuição ao exibir os dados. Levanta ``ValidationError``
    para busca vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    key, err = _rawg_key()
    if err is not None:
        return err
    assert key is not None
    data, err = _fetch_json(
        "rawg",
        f"{_RAWG_API}/games?key={quote(key)}&search={quote(query)}&page_size={limit}",
        _RAWG_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("rawg", query=query, games=[], count=0)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            games.append({
                "id": _as_int(item.get("id")),
                "slug": item.get("slug"),
                "name": item.get("name"),
                "released": item.get("released"),
                "rating": _as_float(item.get("rating")),
                "rating_top": _as_int(item.get("rating_top")),
                "ratings_count": _as_int(item.get("ratings_count")),
                "metacritic": _as_int(item.get("metacritic")),
                "genres": _names(item.get("genres")),
                # RAWG devolve plataformas como [{"platform": {"name": ...}}].
                "platforms": [
                    entry["platform"]["name"]
                    for entry in item.get("platforms") or []
                    if isinstance(entry, dict) and isinstance(entry.get("platform"), dict)
                    and isinstance(entry["platform"].get("name"), str)
                ],
                "stores": [
                    entry["store"]["name"]
                    for entry in item.get("stores") or []
                    if isinstance(entry, dict) and isinstance(entry.get("store"), dict)
                    and isinstance(entry["store"].get("name"), str)
                ],
            })
    return _ok("rawg", query=query, games=games, count=len(games),
               total_count=_as_int(data.get("count")) if isinstance(data, dict) else None)


def rawg_game_details(game_id: int | str) -> dict[str, Any]:
    """Detalhes de um jogo RAWG por id ou slug (chave grátis).

    Retorna descrição, nota, gêneros, plataformas, desenvolvedores e
    lojas. Levanta ``ValidationError`` para id/slug inválido.
    """
    ref = _require_game_ref(game_id)
    key, err = _rawg_key()
    if err is not None:
        return err
    assert key is not None
    data, err = _fetch_json(
        "rawg", f"{_RAWG_API}/games/{quote(ref)}?key={quote(key)}", _RAWG_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("rawg", game_id=ref, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("rawg", "resposta inesperada da RAWG")
    return _ok(
        "rawg", game_id=ref, found=True,
        id=_as_int(data.get("id")),
        slug=data.get("slug"),
        name=data.get("name"),
        name_original=data.get("name_original"),
        description_raw=data.get("description_raw"),
        released=data.get("released"),
        rating=_as_float(data.get("rating")),
        rating_top=_as_int(data.get("rating_top")),
        ratings_count=_as_int(data.get("ratings_count")),
        metacritic=_as_int(data.get("metacritic")),
        playtime=_as_int(data.get("playtime")),
        genres=_names(data.get("genres")),
        platforms=[
            entry["platform"]["name"]
            for entry in data.get("platforms") or []
            if isinstance(entry, dict) and isinstance(entry.get("platform"), dict)
            and isinstance(entry["platform"].get("name"), str)
        ],
        developers=_names(data.get("developers")),
        publishers=_names(data.get("publishers")),
        esrb_rating=(data.get("esrb_rating") or {}).get("name")
        if isinstance(data.get("esrb_rating"), dict) else None,
        website=data.get("website"),
    )


def rawg_game_stores(game_id: int | str) -> dict[str, Any]:
    """Lojas onde um jogo RAWG está à venda (chave grátis).

    Retorna a lista de lojas com URL. Levanta ``ValidationError`` para
    id/slug inválido.
    """
    ref = _require_game_ref(game_id)
    key, err = _rawg_key()
    if err is not None:
        return err
    assert key is not None
    data, err = _fetch_json(
        "rawg", f"{_RAWG_API}/games/{quote(ref)}/stores?key={quote(key)}", _RAWG_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("rawg", game_id=ref, found=False, stores=[])
        return err
    stores: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            store = item.get("store") or {}
            stores.append({
                "store_id": _as_int(item.get("store_id")),
                "store_name": store.get("name") if isinstance(store, dict) else None,
                "url": item.get("url"),
            })
    return _ok("rawg", game_id=ref, found=True, stores=stores, count=len(stores))


# ---------------------------------------------------------------------------
# IGDB (via OAuth da Twitch)
# ---------------------------------------------------------------------------

def _igdb_credentials() -> tuple[str | None, str | None, dict[str, Any] | None]:
    """Client ID e secret da Twitch do ambiente; erro quando ausentes."""
    client_id = _api_key("IGDB_CLIENT_ID")
    client_secret = _api_key("IGDB_CLIENT_SECRET")
    if client_id is None:
        return None, None, _missing_key("igdb", "IGDB_CLIENT_ID")
    if client_secret is None:
        return None, None, _missing_key("igdb", "IGDB_CLIENT_SECRET")
    return client_id, client_secret, None


def _igdb_token() -> tuple[str | None, dict[str, Any] | None]:
    """Token de acesso Twitch para a IGDB (cache até expirar).

    Usa ``IGDB_ACCESS_TOKEN`` do ambiente quando definido; senão pede um
    token novo a id.twitch.tv com client credentials (grátis).
    """
    env_token = _api_key("IGDB_ACCESS_TOKEN")
    if env_token is not None:
        return env_token, None
    now = time.time()
    if _IGDB_TOKEN["access_token"] and _IGDB_TOKEN["expires_at"] > now + 60:
        return _IGDB_TOKEN["access_token"], None
    client_id, client_secret, err = _igdb_credentials()
    if err is not None:
        return None, err
    assert client_id is not None and client_secret is not None
    data, err = _fetch_json(
        "igdb",
        f"{_TWITCH_TOKEN_API}?client_id={quote(client_id)}"
        f"&client_secret={quote(client_secret)}&grant_type=client_credentials",
        _TWITCH_TOKEN_HOST,
        method="POST",
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("igdb", "endpoint de token da Twitch não encontrado (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict) or not data.get("access_token"):
        return None, _fail("igdb", "Twitch não devolveu um token de acesso")
    _IGDB_TOKEN["access_token"] = data["access_token"]
    expires_in = _as_int(data.get("expires_in")) or 3600
    _IGDB_TOKEN["expires_at"] = now + expires_in
    return _IGDB_TOKEN["access_token"], None


def _igdb_query(endpoint: str, body: str) -> tuple[Any | None, dict[str, Any] | None]:
    """POST de consulta IGDB v4; retorna (dados, erro)."""
    token, err = _igdb_token()
    if err is not None:
        return None, err
    assert token is not None
    client_id = _api_key("IGDB_CLIENT_ID")
    headers = {
        "Client-ID": client_id or "",
        "Authorization": f"Bearer {token}",
        "Content-Type": "text/plain",
    }
    data, err = _fetch_json(
        "igdb", f"{_IGDB_API}/{endpoint}", _IGDB_HOST,
        headers=headers, method="POST", body=body.encode("utf-8"),
    )
    if err is not None:
        if err.get("_not_found"):
            return None, {"_not_found": True, "rate_limit": err.get("rate_limit")}
        return None, err
    return data, None


def igdb_search_games(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca jogos na IGDB (OAuth Twitch grátis, uso não comercial).

    Retorna até ``limit`` jogos (1..100) com nota, gêneros, plataformas e
    data de lançamento. Levanta ``ValidationError`` para busca vazia ou
    limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    body = (
        f'fields name,rating,genres.name,platforms.name,first_release_date,summary; '
        f'search "{_escape_igdb(query)}"; limit {limit};'
    )
    data, err = _igdb_query("games", body)
    if err is not None:
        if err.get("_not_found"):
            return _ok("igdb", query=query, games=[], count=0)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            games.append({
                "id": _as_int(item.get("id")),
                "name": item.get("name"),
                "rating": _as_float(item.get("rating")),
                "genres": _names(item.get("genres")),
                "platforms": _names(item.get("platforms")),
                "first_release_date": _as_int(item.get("first_release_date")),
                "summary": item.get("summary"),
            })
    return _ok("igdb", query=query, games=games, count=len(games))


def igdb_game_details(game_id: int) -> dict[str, Any]:
    """Detalhes de um jogo IGDB por id (OAuth Twitch grátis).

    Retorna nota, gêneros, plataformas, empresas, franquias e engines.
    Levanta ``ValidationError`` para id inválido.
    """
    if isinstance(game_id, bool) or not isinstance(game_id, int) or game_id < 1:
        raise ValidationError("game_id deve ser um inteiro positivo")
    body = (
        "fields name,rating,genres.name,platforms.name,summary,"
        "first_release_date,franchises.name,game_engines.name,"
        "involved_companies.company.name,involved_companies.developer,"
        "involved_companies.publisher; "
        f"where id = {game_id};"
    )
    data, err = _igdb_query("games", body)
    if err is not None:
        if err.get("_not_found"):
            return _ok("igdb", game_id=game_id, found=False)
        return err
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return _ok("igdb", game_id=game_id, found=False)
    item = data[0]
    companies: list[dict[str, Any]] = []
    for entry in item.get("involved_companies") or []:
        if not isinstance(entry, dict):
            continue
        company = entry.get("company") or {}
        companies.append({
            "name": company.get("name") if isinstance(company, dict) else None,
            "developer": bool(entry.get("developer")),
            "publisher": bool(entry.get("publisher")),
        })
    return _ok(
        "igdb", game_id=game_id, found=True,
        id=_as_int(item.get("id")),
        name=item.get("name"),
        rating=_as_float(item.get("rating")),
        genres=_names(item.get("genres")),
        platforms=_names(item.get("platforms")),
        franchises=_names(item.get("franchises")),
        game_engines=_names(item.get("game_engines")),
        companies=companies,
        first_release_date=_as_int(item.get("first_release_date")),
        summary=item.get("summary"),
    )


def igdb_search_companies(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca empresas de jogos na IGDB (OAuth Twitch grátis).

    Retorna até ``limit`` empresas (1..100) com país, descrição e jogos
    publicados/desenvolvidos. Levanta ``ValidationError`` para busca vazia
    ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    body = (
        f'fields name,country,description,developed.name,published.name; '
        f'search "{_escape_igdb(query)}"; limit {limit};'
    )
    data, err = _igdb_query("companies", body)
    if err is not None:
        if err.get("_not_found"):
            return _ok("igdb", query=query, companies=[], count=0)
        return err
    companies: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            companies.append({
                "id": _as_int(item.get("id")),
                "name": item.get("name"),
                "country": _as_int(item.get("country")),
                "description": item.get("description"),
                "developed": _names(item.get("developed")),
                "published": _names(item.get("published")),
            })
    return _ok("igdb", query=query, companies=companies, count=len(companies))


# ---------------------------------------------------------------------------
# speedrun.com
# ---------------------------------------------------------------------------

def speedrun_search_games(name: str, limit: int = 10) -> dict[str, Any]:
    """Busca jogos no speedrun.com (sem chave, 100 req/min).

    Retorna até ``limit`` jogos (1..100) com abreviatura e ano de
    lançamento. Levanta ``ValidationError`` para nome vazio ou limite
    fora de 1..100.
    """
    name = _require_text(name, "name")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "speedrun",
        f"{_SPEEDRUN_API}/games?name={quote(name)}&max={limit}",
        _SPEEDRUN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("speedrun", name=name, games=[], count=0)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("data") or []:
            if not isinstance(item, dict):
                continue
            games.append({
                "id": item.get("id"),
                "abbreviation": item.get("abbreviation"),
                "name": (item.get("names") or {}).get("international")
                if isinstance(item.get("names"), dict) else None,
                "released": _as_int(item.get("released")),
                "weblink": item.get("weblink"),
            })
    return _ok("speedrun", name=name, games=games, count=len(games))


def speedrun_game_details(game_id: str) -> dict[str, Any]:
    """Detalhes de um jogo no speedrun.com por id ou abreviatura (sem chave).

    Retorna nome, ano, plataformas e regras. Levanta ``ValidationError``
    para id vazio.
    """
    game_id = _require_text(game_id, "game_id")
    data, err = _fetch_json(
        "speedrun", f"{_SPEEDRUN_API}/games/{quote(game_id)}", _SPEEDRUN_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("speedrun", game_id=game_id, found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return _fail("speedrun", "resposta inesperada do speedrun.com")
    item = data["data"]
    return _ok(
        "speedrun", game_id=game_id, found=True,
        id=item.get("id"),
        abbreviation=item.get("abbreviation"),
        name=(item.get("names") or {}).get("international")
        if isinstance(item.get("names"), dict) else None,
        released=_as_int(item.get("released")),
        platforms=item.get("platforms"),
        rules=item.get("rules"),
        weblink=item.get("weblink"),
    )


def speedrun_leaderboard(game_id: str, category_id: str, limit: int = 10) -> dict[str, Any]:
    """Leaderboard de uma categoria de speedrun (sem chave, 100 req/min).

    Retorna até ``limit`` recordes (1..100) com jogador, tempo e data.
    Levanta ``ValidationError`` para ids vazios ou limite fora de 1..100.
    """
    game_id = _require_text(game_id, "game_id")
    category_id = _require_text(category_id, "category_id")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "speedrun",
        f"{_SPEEDRUN_API}/leaderboards/{quote(game_id)}/category/{quote(category_id)}"
        f"?top={limit}",
        _SPEEDRUN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("speedrun", game_id=game_id, category_id=category_id,
                       runs=[], count=0)
        return err
    runs: list[dict[str, Any]] = []
    if isinstance(data, dict):
        board = data.get("data") or {}
        for entry in board.get("runs") or []:
            if not isinstance(entry, dict):
                continue
            run = entry.get("run") or {}
            player = (entry.get("players") or [{}])[0] if isinstance(
                entry.get("players"), list) else {}
            runs.append({
                "place": _as_int(entry.get("place")),
                "run_id": run.get("id") if isinstance(run, dict) else None,
                "player_id": player.get("id") if isinstance(player, dict) else None,
                "player_name": player.get("name") if isinstance(player, dict) else None,
                "time_seconds": (run.get("times") or {}).get("primary_t")
                if isinstance(run, dict) and isinstance(run.get("times"), dict) else None,
                "date": run.get("date") if isinstance(run, dict) else None,
                "weblink": run.get("weblink") if isinstance(run, dict) else None,
            })
    return _ok("speedrun", game_id=game_id, category_id=category_id,
               runs=runs, count=len(runs))


# ---------------------------------------------------------------------------
# FreeToGame
# ---------------------------------------------------------------------------

def freetogame_list_games(category: str | None = None, platform: str = "all",
                          sort_by: str = "popularity", limit: int = 10) -> dict[str, Any]:
    """Lista jogos gratuitos (FreeToGame, sem chave; atribuição).

    Filtra por ``category`` (ex.: ``shooter``, ``mmorpg``), ``platform``
    (``pc``, ``browser`` ou ``all``) e ordena por ``sort_by``
    (``popularity``, ``release-date``, ``alphabetical`` ou ``relevance``).
    Retorna até ``limit`` jogos (1..100). Levanta ``ValidationError`` para
    opção fora da lista ou limite fora de 1..100.
    """
    platform = _require_choice(platform, _FREETOGAME_PLATFORMS, "platform")
    sort_by = _require_choice(sort_by, _FREETOGAME_SORTS, "sort_by")
    limit = _require_limit(limit)
    query = f"platform={platform}&sort-by={sort_by}"
    if category is not None:
        category = _require_choice(category, _FREETOGAME_CATEGORIES, "category")
        query += f"&category={quote(category)}"
    data, err = _fetch_json(
        "freetogame", f"{_FREETOGAME_API}/games?{query}", _FREETOGAME_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("freetogame", games=[], count=0)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data[:limit]:
            if not isinstance(item, dict):
                continue
            games.append({
                "id": _as_int(item.get("id")),
                "title": item.get("title"),
                "thumbnail": item.get("thumbnail"),
                "short_description": item.get("short_description"),
                "game_url": item.get("game_url"),
                "genre": item.get("genre"),
                "platform": item.get("platform"),
                "publisher": item.get("publisher"),
                "developer": item.get("developer"),
                "release_date": item.get("release_date"),
            })
    return _ok("freetogame", category=category, platform=platform, sort_by=sort_by,
               games=games, count=len(games))


def freetogame_game_details(game_id: int) -> dict[str, Any]:
    """Detalhes de um jogo gratuito FreeToGame por id (sem chave).

    Retorna descrição, requisitos mínimos de sistema e screenshots.
    Levanta ``ValidationError`` para id inválido.
    """
    if isinstance(game_id, bool) or not isinstance(game_id, int) or game_id < 1:
        raise ValidationError("game_id deve ser um inteiro positivo")
    data, err = _fetch_json(
        "freetogame", f"{_FREETOGAME_API}/game?id={game_id}", _FREETOGAME_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("freetogame", game_id=game_id, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("freetogame", "resposta inesperada do FreeToGame")
    requirements = data.get("minimum_system_requirements") or {}
    return _ok(
        "freetogame", game_id=game_id, found=True,
        id=_as_int(data.get("id")),
        title=data.get("title"),
        thumbnail=data.get("thumbnail"),
        description=data.get("description"),
        short_description=data.get("short_description"),
        game_url=data.get("game_url"),
        genre=data.get("genre"),
        platform=data.get("platform"),
        publisher=data.get("publisher"),
        developer=data.get("developer"),
        release_date=data.get("release_date"),
        minimum_system_requirements=requirements if isinstance(requirements, dict) else None,
        screenshots=[
            item.get("image")
            for item in data.get("screenshots") or []
            if isinstance(item, dict) and item.get("image")
        ],
    )


# ---------------------------------------------------------------------------
# CheapShark
# ---------------------------------------------------------------------------

def cheapshark_search_games(title: str, limit: int = 10) -> dict[str, Any]:
    """Busca jogos por título no CheapShark (sem chave).

    Retorna até ``limit`` jogos (1..100) com o menor preço encontrado.
    Levanta ``ValidationError`` para título vazio ou limite fora de 1..100.
    """
    title = _require_text(title, "title")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "cheapshark",
        f"{_CHEAPSHARK_API}/games?title={quote(title)}&limit={limit}",
        _CHEAPSHARK_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("cheapshark", title=title, games=[], count=0)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            games.append({
                "game_id": _as_int(item.get("gameID")),
                "steam_app_id": _as_int(item.get("steamAppID")),
                "title": item.get("external"),
                "cheapest": _as_float(item.get("cheapest")),
                "cheapest_deal_id": item.get("cheapestDealID"),
                "thumb": item.get("thumb"),
            })
    return _ok("cheapshark", title=title, games=games, count=len(games))


def cheapshark_game_deals(game_id: int) -> dict[str, Any]:
    """Ofertas de um jogo no CheapShark por id interno (sem chave).

    Retorna o título, o menor preço e a lista de ofertas por loja.
    Levanta ``ValidationError`` para id inválido.
    """
    if isinstance(game_id, bool) or not isinstance(game_id, int) or game_id < 1:
        raise ValidationError("game_id deve ser um inteiro positivo")
    data, err = _fetch_json(
        "cheapshark", f"{_CHEAPSHARK_API}/games?id={game_id}", _CHEAPSHARK_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("cheapshark", game_id=game_id, found=False)
        return err
    if not isinstance(data, dict) or not data.get("info"):
        return _ok("cheapshark", game_id=game_id, found=False)
    info = data.get("info") or {}
    deals: list[dict[str, Any]] = []
    for item in data.get("deals") or []:
        if not isinstance(item, dict):
            continue
        deals.append({
            "store_id": _as_int(item.get("storeID")),
            "deal_id": item.get("dealID"),
            "price": _as_float(item.get("price")),
            "retail_price": _as_float(item.get("retailPrice")),
            "savings": _as_float(item.get("savings")),
        })
    return _ok(
        "cheapshark", game_id=game_id, found=True,
        title=info.get("title"),
        steam_app_id=_as_int(info.get("steamAppID")),
        thumb=info.get("thumb"),
        cheapest_price=_as_float((data.get("cheapestPriceEver") or {}).get("price"))
        if isinstance(data.get("cheapestPriceEver"), dict) else None,
        deals=deals,
        count=len(deals),
    )


def cheapshark_deals(upper_price: float | None = None, limit: int = 10) -> dict[str, Any]:
    """Ofertas ativas no CheapShark, opcionalmente até um preço (sem chave).

    Retorna até ``limit`` ofertas (1..100) ordenadas por desconto.
    Levanta ``ValidationError`` para preço negativo ou limite fora de 1..100.
    """
    limit = _require_limit(limit)
    query = f"pageSize={limit}&sortBy=Savings"
    if upper_price is not None:
        upper_price = _require_price(upper_price)
        query += f"&upperPrice={upper_price:g}"
    data, err = _fetch_json(
        "cheapshark", f"{_CHEAPSHARK_API}/deals?{query}", _CHEAPSHARK_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("cheapshark", deals=[], count=0)
        return err
    deals: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            deals.append({
                "deal_id": item.get("dealID"),
                "store_id": _as_int(item.get("storeID")),
                "game_id": _as_int(item.get("gameID")),
                "title": item.get("title"),
                "sale_price": _as_float(item.get("salePrice")),
                "normal_price": _as_float(item.get("normalPrice")),
                "savings": _as_float(item.get("savings")),
                "steam_rating_percent": _as_int(item.get("steamRatingPercent")),
                "thumb": item.get("thumb"),
            })
    return _ok("cheapshark", upper_price=upper_price, deals=deals, count=len(deals))


def cheapshark_stores() -> dict[str, Any]:
    """Lista de lojas do CheapShark com status (sem chave).

    Retorna id, nome e se a loja está ativa no comparador.
    """
    data, err = _fetch_json("cheapshark", f"{_CHEAPSHARK_API}/stores", _CHEAPSHARK_HOST)
    if err is not None:
        return err
    stores: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            stores.append({
                "store_id": _as_int(item.get("storeID")),
                "store_name": item.get("storeName"),
                "is_active": bool(item.get("isActive")),
            })
    return _ok("cheapshark", stores=stores, count=len(stores))


# ---------------------------------------------------------------------------
# GamerPower
# ---------------------------------------------------------------------------

def gamerpower_giveaways(platform: str | None = None, giveaway_type: str | None = None,
                        sort_by: str = "value", limit: int = 10) -> dict[str, Any]:
    """Giveaways e jogos grátis ativos (GamerPower, sem chave).

    Filtra por ``platform`` (ex.: ``pc``, ``steam``, ``ps5``) e
    ``giveaway_type`` (``game``, ``loot`` ou ``beta``); ordena por
    ``sort_by`` (``value``, ``date`` ou ``popularity``). Retorna até
    ``limit`` itens (1..100). Levanta ``ValidationError`` para opção fora
    da lista ou limite fora de 1..100.
    """
    sort_by = _require_choice(sort_by, _GAMERPOWER_SORTS, "sort_by")
    limit = _require_limit(limit)
    query = f"sort-by={sort_by}"
    if platform is not None:
        platform = _require_choice(platform, _GAMERPOWER_PLATFORMS, "platform")
        query += f"&platform={quote(platform)}"
    if giveaway_type is not None:
        giveaway_type = _require_choice(giveaway_type, _GAMERPOWER_TYPES, "giveaway_type")
        query += f"&type={giveaway_type}"
    data, err = _fetch_json(
        "gamerpower", f"{_GAMERPOWER_API}/giveaways?{query}", _GAMERPOWER_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("gamerpower", giveaways=[], count=0)
        return err
    giveaways: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data[:limit]:
            if not isinstance(item, dict):
                continue
            giveaways.append({
                "id": _as_int(item.get("id")),
                "title": item.get("title"),
                "worth": item.get("worth"),
                "thumbnail": item.get("thumbnail"),
                "image": item.get("image"),
                "description": item.get("description"),
                "instructions": item.get("instructions"),
                "open_giveaway_url": item.get("open_giveaway_url"),
                "published_date": item.get("published_date"),
                "type": item.get("type"),
                "platforms": item.get("platforms"),
                "end_date": item.get("end_date"),
                "users": _as_int(item.get("users")),
                "status": item.get("status"),
                "gamerpower_url": item.get("gamerpower_url"),
            })
    return _ok("gamerpower", platform=platform, giveaway_type=giveaway_type,
               sort_by=sort_by, giveaways=giveaways, count=len(giveaways))


def gamerpower_giveaway_details(giveaway_id: int) -> dict[str, Any]:
    """Detalhes de um giveaway GamerPower por id (sem chave).

    Retorna título, valor, descrição e instruções de resgate. Levanta
    ``ValidationError`` para id inválido.
    """
    if isinstance(giveaway_id, bool) or not isinstance(giveaway_id, int) or giveaway_id < 1:
        raise ValidationError("giveaway_id deve ser um inteiro positivo")
    data, err = _fetch_json(
        "gamerpower", f"{_GAMERPOWER_API}/giveaway?id={giveaway_id}", _GAMERPOWER_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("gamerpower", giveaway_id=giveaway_id, found=False)
        return err
    if not isinstance(data, dict) or not data.get("title"):
        return _ok("gamerpower", giveaway_id=giveaway_id, found=False)
    return _ok(
        "gamerpower", giveaway_id=giveaway_id, found=True,
        id=_as_int(data.get("id")),
        title=data.get("title"),
        worth=data.get("worth"),
        thumbnail=data.get("thumbnail"),
        image=data.get("image"),
        description=data.get("description"),
        instructions=data.get("instructions"),
        open_giveaway_url=data.get("open_giveaway_url"),
        published_date=data.get("published_date"),
        type=data.get("type"),
        platforms=data.get("platforms"),
        end_date=data.get("end_date"),
        users=_as_int(data.get("users")),
        status=data.get("status"),
        gamerpower_url=data.get("gamerpower_url"),
    )


# ---------------------------------------------------------------------------
# PokéAPI
# ---------------------------------------------------------------------------

def _pokeapi_ref(value: Any, name: str = "name_or_id") -> str:
    """Normaliza referência PokéAPI: nome em minúsculas ou id numérico."""
    ref = _require_text(value, name).lower()
    if _INT_RE.match(ref):
        number = int(ref)
        if number < 1:
            raise ValidationError(f"{name} deve ser um nome ou um id positivo")
        return str(number)
    if not _SLUG_RE.match(ref):
        raise ValidationError(f"{name} deve ser um nome ou um id válido")
    return ref


def pokeapi_pokemon(name_or_id: str | int) -> dict[str, Any]:
    """Dados de um Pokémon (PokéAPI, sem chave).

    Aceita nome (ex.: ``pikachu``) ou id nacional. Retorna tipos,
    habilidades, stats base, altura, peso e sprites. Levanta
    ``ValidationError`` para referência inválida.
    """
    if isinstance(name_or_id, int) and not isinstance(name_or_id, bool):
        if name_or_id < 1:
            raise ValidationError("name_or_id deve ser um nome ou um id positivo")
        ref = str(name_or_id)
    else:
        ref = _pokeapi_ref(name_or_id)
    data, err = _fetch_json(
        "pokeapi", f"{_POKEAPI_API}/pokemon/{quote(ref)}", _POKEAPI_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("pokeapi", name_or_id=ref, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("pokeapi", "resposta inesperada da PokéAPI")
    sprites = data.get("sprites") or {}
    return _ok(
        "pokeapi", name_or_id=ref, found=True,
        id=_as_int(data.get("id")),
        name=data.get("name"),
        height=_as_int(data.get("height")),
        weight=_as_int(data.get("weight")),
        base_experience=_as_int(data.get("base_experience")),
        types=[
            entry["type"]["name"]
            for entry in data.get("types") or []
            if isinstance(entry, dict) and isinstance(entry.get("type"), dict)
            and isinstance(entry["type"].get("name"), str)
        ],
        abilities=[
            entry["ability"]["name"]
            for entry in data.get("abilities") or []
            if isinstance(entry, dict) and isinstance(entry.get("ability"), dict)
            and isinstance(entry["ability"].get("name"), str)
        ],
        stats={
            entry["stat"]["name"]: _as_int(entry.get("base_stat"))
            for entry in data.get("stats") or []
            if isinstance(entry, dict) and isinstance(entry.get("stat"), dict)
            and isinstance(entry["stat"].get("name"), str)
        },
        species=(data.get("species") or {}).get("name")
        if isinstance(data.get("species"), dict) else None,
        sprite_default=sprites.get("front_default") if isinstance(sprites, dict) else None,
    )


def pokeapi_pokemon_species(name_or_id: str | int) -> dict[str, Any]:
    """Dados da espécie de um Pokémon (PokéAPI, sem chave).

    Aceita nome ou id. Retorna nomes localizados, habitat, cor, taxa de
    captura, gêneros e a cadeia de evolução. Levanta ``ValidationError``
    para referência inválida.
    """
    if isinstance(name_or_id, int) and not isinstance(name_or_id, bool):
        if name_or_id < 1:
            raise ValidationError("name_or_id deve ser um nome ou um id positivo")
        ref = str(name_or_id)
    else:
        ref = _pokeapi_ref(name_or_id)
    data, err = _fetch_json(
        "pokeapi", f"{_POKEAPI_API}/pokemon-species/{quote(ref)}", _POKEAPI_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("pokeapi", name_or_id=ref, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("pokeapi", "resposta inesperada da PokéAPI")
    names = {
        entry["language"]["name"]: entry["name"]
        for entry in data.get("names") or []
        if isinstance(entry, dict) and isinstance(entry.get("language"), dict)
        and isinstance(entry["language"].get("name"), str)
        and isinstance(entry.get("name"), str)
    }
    flavor = next(
        (
            entry.get("flavor_text", "").replace("\n", " ").replace("\f", " ")
            for entry in data.get("flavor_text_entries") or []
            if isinstance(entry, dict) and isinstance(entry.get("language"), dict)
            and entry["language"].get("name") == "en"
        ),
        None,
    )
    return _ok(
        "pokeapi", name_or_id=ref, found=True,
        id=_as_int(data.get("id")),
        name=data.get("name"),
        names=names,
        flavor_text_en=flavor,
        habitat=(data.get("habitat") or {}).get("name")
        if isinstance(data.get("habitat"), dict) else None,
        color=(data.get("color") or {}).get("name")
        if isinstance(data.get("color"), dict) else None,
        capture_rate=_as_int(data.get("capture_rate")),
        base_happiness=_as_int(data.get("base_happiness")),
        is_baby=bool(data.get("is_baby")),
        is_legendary=bool(data.get("is_legendary")),
        is_mythical=bool(data.get("is_mythical")),
        generation=(data.get("generation") or {}).get("name")
        if isinstance(data.get("generation"), dict) else None,
        evolution_chain_url=(data.get("evolution_chain") or {}).get("url")
        if isinstance(data.get("evolution_chain"), dict) else None,
    )


def pokeapi_ability(name_or_id: str | int) -> dict[str, Any]:
    """Dados de uma habilidade Pokémon (PokéAPI, sem chave).

    Aceita nome (ex.: ``static``) ou id. Retorna efeito em inglês e a
    lista de Pokémon com a habilidade. Levanta ``ValidationError`` para
    referência inválida.
    """
    if isinstance(name_or_id, int) and not isinstance(name_or_id, bool):
        if name_or_id < 1:
            raise ValidationError("name_or_id deve ser um nome ou um id positivo")
        ref = str(name_or_id)
    else:
        ref = _pokeapi_ref(name_or_id)
    data, err = _fetch_json(
        "pokeapi", f"{_POKEAPI_API}/ability/{quote(ref)}", _POKEAPI_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("pokeapi", name_or_id=ref, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("pokeapi", "resposta inesperada da PokéAPI")
    effect = next(
        (
            entry.get("effect", "")
            for entry in data.get("effect_entries") or []
            if isinstance(entry, dict) and isinstance(entry.get("language"), dict)
            and entry["language"].get("name") == "en"
        ),
        None,
    )
    return _ok(
        "pokeapi", name_or_id=ref, found=True,
        id=_as_int(data.get("id")),
        name=data.get("name"),
        effect_en=effect,
        is_main_series=bool(data.get("is_main_series")),
        pokemon=[
            entry["pokemon"]["name"]
            for entry in data.get("pokemon") or []
            if isinstance(entry, dict) and isinstance(entry.get("pokemon"), dict)
            and isinstance(entry["pokemon"].get("name"), str)
        ],
    )


# ---------------------------------------------------------------------------
# TheGamesDB
# ---------------------------------------------------------------------------

def _thegamesdb_key() -> tuple[str | None, dict[str, Any] | None]:
    """Chave TheGamesDB do ambiente; ``(None, erro)`` quando ausente."""
    key = _api_key("THEGAMESDB_API_KEY")
    if key is None:
        return None, _missing_key("thegamesdb", "THEGAMESDB_API_KEY")
    return key, None


def thegamesdb_search_games(name: str) -> dict[str, Any]:
    """Busca jogos por nome no TheGamesDB (chave grátis, comunidade).

    Retorna jogos com plataforma, ano e capa. Levanta ``ValidationError``
    para nome vazio.
    """
    name = _require_text(name, "name")
    key, err = _thegamesdb_key()
    if err is not None:
        return err
    assert key is not None
    data, err = _fetch_json(
        "thegamesdb",
        f"{_THEGAMESDB_API}/Games/ByGameName?apikey={quote(key)}&name={quote(name)}",
        _THEGAMESDB_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("thegamesdb", name=name, games=[], count=0)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in (data.get("data") or {}).get("games") or []:
            if not isinstance(item, dict):
                continue
            games.append({
                "id": _as_int(item.get("id")),
                "game_title": item.get("game_title"),
                "platform": _as_int(item.get("platform")),
                "release_date": item.get("release_date"),
                "overview": item.get("overview"),
            })
    return _ok("thegamesdb", name=name, games=games, count=len(games))


def thegamesdb_game_details(game_id: int) -> dict[str, Any]:
    """Detalhes de um jogo TheGamesDB por id (chave grátis, comunidade).

    Retorna título, plataforma, ano, gêneros, desenvolvedores e box art.
    Levanta ``ValidationError`` para id inválido.
    """
    if isinstance(game_id, bool) or not isinstance(game_id, int) or game_id < 1:
        raise ValidationError("game_id deve ser um inteiro positivo")
    key, err = _thegamesdb_key()
    if err is not None:
        return err
    assert key is not None
    data, err = _fetch_json(
        "thegamesdb",
        f"{_THEGAMESDB_API}/Games/ByGameID?apikey={quote(key)}&id={game_id}",
        _THEGAMESDB_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("thegamesdb", game_id=game_id, found=False)
        return err
    games: list[dict[str, Any]] = []
    if isinstance(data, dict):
        games = (data.get("data") or {}).get("games") or []
    if not games or not isinstance(games[0], dict):
        return _ok("thegamesdb", game_id=game_id, found=False)
    item = games[0]
    boxart = (data.get("data") or {}).get("boxart") or {}
    images: dict[str, Any] = {}
    if isinstance(boxart, dict):
        for side, entries in boxart.items():
            if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                images[side] = entries[0].get("filename")
    return _ok(
        "thegamesdb", game_id=game_id, found=True,
        id=_as_int(item.get("id")),
        game_title=item.get("game_title"),
        platform=_as_int(item.get("platform")),
        release_date=item.get("release_date"),
        overview=item.get("overview"),
        genres=item.get("genres"),
        developers=item.get("developers"),
        publishers=item.get("publishers"),
        players=item.get("players"),
        coop=item.get("coop"),
        boxart=images,
    )


def thegamesdb_platforms() -> dict[str, Any]:
    """Lista de plataformas do TheGamesDB (chave grátis, comunidade).

    Retorna id, nome, abreviatura e ano de lançamento de cada plataforma.
    """
    key, err = _thegamesdb_key()
    if err is not None:
        return err
    assert key is not None
    data, err = _fetch_json(
        "thegamesdb",
        f"{_THEGAMESDB_API}/Platforms?apikey={quote(key)}",
        _THEGAMESDB_HOST,
    )
    if err is not None:
        return err
    platforms: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in (data.get("data") or {}).get("platforms") or []:
            if not isinstance(item, dict):
                continue
            platforms.append({
                "id": _as_int(item.get("id")),
                "name": item.get("name"),
                "alias": item.get("alias"),
                "icon": item.get("icon"),
                "overview": item.get("overview"),
            })
    return _ok("thegamesdb", platforms=platforms, count=len(platforms))
