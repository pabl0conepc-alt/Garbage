"""Conectores OSINT de música (área 19.2 da expansão OSINT).

Cobre identidade de artistas e lançamentos (MusicBrainz, identificador
canônico do ecossistema aberto), discografia física e preços de mercado
(Discogs), estatísticas públicas de escuta (ListenBrainz), capas por MBID
(Cover Art Archive), biografias e discografia (TheAudioDB), catálogo
Apple (iTunes Search API), catálogo e prévias (Deezer), letras
sincronizadas (LRCLIB) e rádios online (Radio Browser).

Limitação LGPD: só catálogo público e estatísticas públicas — nada de
dado de conta de usuário. Nomes de artistas e estatísticas de escuta
agregadas são dados públicos por desenho, mas um nome pode identificar
uma pessoa: nunca vincule um artista ou um ouvinte a dados restritos,
não cruze com outras bases pessoais e use apenas para investigação
lícita, com finalidade legítima. Nenhuma função aqui acessa contas,
assinaturas ou serviços autenticados; chaves de API, quando necessárias,
vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (MBID malformado, ID não numérico,
limite fora do intervalo) levanta ``ValidationError``.

Endpoints: os caminhos usados são os das APIs públicas documentadas de
cada fonte (conforme a seção 19.2 do relatório de fontes OSINT). Os
endpoints do MusicBrainz, do Discogs e do LRCLIB foram confirmados na
documentação oficial antes da escrita; os de ListenBrainz, Cover Art
Archive, TheAudioDB, iTunes, Deezer e Radio Browser seguem o relatório
e a documentação pública conhecida de cada API (a busca na web não pôde
confirmar todos no momento da escrita). Se um endpoint mudar, a função
devolve ``ok: False`` com o HTTP recebido em vez de levantar exceção.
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

_USER_AGENT = "GARBAGE-intel/0.1 (+local analyst workstation)"

__all__ = [
    # MusicBrainz
    "musicbrainz_search_artist",
    "musicbrainz_artist",
    "musicbrainz_releases",
    "musicbrainz_release",
    "musicbrainz_search_recording",
    # Discogs
    "discogs_search",
    "discogs_release",
    "discogs_artist",
    "discogs_label",
    "discogs_price_suggestions",
    # ListenBrainz
    "listenbrainz_user_listens",
    "listenbrainz_user_top_artists",
    "listenbrainz_user_top_recordings",
    "listenbrainz_sitewide_top_artists",
    # Cover Art Archive
    "coverart_release",
    "coverart_release_group",
    # TheAudioDB
    "theaudiodb_search_artist",
    "theaudiodb_artist",
    "theaudiodb_albums",
    "theaudiodb_search_track",
    "theaudiodb_discography",
    # iTunes Search API
    "itunes_search",
    "itunes_lookup",
    # Deezer
    "deezer_search",
    "deezer_track",
    "deezer_artist",
    "deezer_album",
    # LRCLIB
    "lrclib_get_lyrics",
    "lrclib_get_by_id",
    "lrclib_search",
    # Radio Browser
    "radiobrowser_search",
    "radiobrowser_top_voted",
    "radiobrowser_by_tag",
    "radiobrowser_station",
]

SOURCES: dict[str, dict[str, Any]] = {
    "musicbrainz": {
        "name": "MusicBrainz",
        "url": "https://musicbrainz.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 1 req/s; User-Agent obrigatório",
        "functions": [
            "musicbrainz_search_artist",
            "musicbrainz_artist",
            "musicbrainz_releases",
            "musicbrainz_release",
            "musicbrainz_search_recording",
        ],
    },
    "discogs": {
        "name": "Discogs",
        "url": "https://www.discogs.com",
        "needs_key": False,
        "free_tier": "lookups por ID sem chave; busca com token grátis; 25/min anônimo, 60/min com token",
        "functions": [
            "discogs_search",
            "discogs_release",
            "discogs_artist",
            "discogs_label",
            "discogs_price_suggestions",
        ],
    },
    "listenbrainz": {
        "name": "ListenBrainz",
        "url": "https://listenbrainz.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave (leitura)",
        "functions": [
            "listenbrainz_user_listens",
            "listenbrainz_user_top_artists",
            "listenbrainz_user_top_recordings",
            "listenbrainz_sitewide_top_artists",
        ],
    },
    "coverartarchive": {
        "name": "Cover Art Archive",
        "url": "https://coverartarchive.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["coverart_release", "coverart_release_group"],
    },
    "theaudiodb": {
        "name": "TheAudioDB",
        "url": "https://www.theaudiodb.com",
        "needs_key": True,
        "free_tier": "chave de teste pública grátis / chave própria grátis",
        "functions": [
            "theaudiodb_search_artist",
            "theaudiodb_artist",
            "theaudiodb_albums",
            "theaudiodb_search_track",
            "theaudiodb_discography",
        ],
    },
    "itunes": {
        "name": "iTunes Search API",
        "url": "https://itunes.apple.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; ~20 req/min",
        "functions": ["itunes_search", "itunes_lookup"],
    },
    "deezer": {
        "name": "Deezer API",
        "url": "https://www.deezer.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave (catálogo)",
        "functions": [
            "deezer_search",
            "deezer_track",
            "deezer_artist",
            "deezer_album",
        ],
    },
    "lrclib": {
        "name": "LRCLIB",
        "url": "https://lrclib.net",
        "needs_key": False,
        "free_tier": "grátis, sem chave; User-Agent recomendado",
        "functions": ["lrclib_get_lyrics", "lrclib_get_by_id", "lrclib_search"],
    },
    "radiobrowser": {
        "name": "Radio Browser",
        "url": "https://www.radio-browser.info",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "radiobrowser_search",
            "radiobrowser_top_voted",
            "radiobrowser_by_tag",
            "radiobrowser_station",
        ],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_MUSICBRAINZ_API = "https://musicbrainz.org/ws/2"
_MUSICBRAINZ_HOST = ("musicbrainz.org",)
_DISCOGS_API = "https://api.discogs.com"
_DISCOGS_HOST = ("api.discogs.com",)
_LISTENBRAINZ_API = "https://api.listenbrainz.org/1"
_LISTENBRAINZ_HOST = ("api.listenbrainz.org",)
_COVERART_API = "https://coverartarchive.org"
_COVERART_HOST = ("coverartarchive.org",)
_THEAUDIODB_API = "https://www.theaudiodb.com/api/v1/json"
_THEAUDIODB_HOST = ("www.theaudiodb.com",)
_ITUNES_API = "https://itunes.apple.com"
_ITUNES_HOST = ("itunes.apple.com",)
_DEEZER_API = "https://api.deezer.com"
_DEEZER_HOST = ("api.deezer.com",)
_LRCLIB_API = "https://lrclib.net/api"
_LRCLIB_HOST = ("lrclib.net",)
_RADIOBROWSER_API = "https://de1.api.radio-browser.info/json"
_RADIOBROWSER_HOST = ("de1.api.radio-browser.info",)

_MID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_LISTENBRAINZ_RANGES = {
    "this_week", "this_month", "this_year", "last_week", "last_month",
    "last_year", "all_time", "week", "month", "year", "quarter", "half_year",
}
_DISCOGS_SEARCH_TYPES = {"release", "master", "artist", "label"}
_ITUNES_MEDIA = {
    "music", "movie", "podcast", "musicVideo", "audiobook", "shortFilm",
    "tvShow", "software", "ebook", "all",
}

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


def _require_int_id(value: Any, name: str) -> int:
    """Exige ID inteiro positivo; levanta ``ValidationError`` caso contrário."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{name} deve ser um inteiro positivo")
    return value


def _require_mbid(value: Any, name: str = "mbid") -> str:
    """Exige MBID (UUID) do MusicBrainz; levanta ``ValidationError``."""
    text = _require_text(value, name)
    if not _MID_RE.match(text):
        raise ValidationError(f"{name} deve ser um MBID válido (UUID): {text}")
    return text.lower()


def _require_duration(value: Any) -> int | None:
    """Exige duração em segundos entre 1 e 3600; ``None`` quando ausente."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 3600:
        raise ValidationError("duration deve ser um inteiro entre 1 e 3600 segundos")
    return value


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


def _not_found(source: str, rate: dict[str, Any] | None, what: str) -> dict[str, Any]:
    """Retorno de sucesso com ``found: False`` para HTTP 404."""
    return _ok(source, rate, found=False, error=f"{what} não encontrado")


# ---------------------------------------------------------------------------
# MusicBrainz (musicbrainz.org/ws/2 — 1 req/s, User-Agent obrigatório)
# ---------------------------------------------------------------------------

def _musicbrainz_fetch(url: str) -> tuple[Any | None, dict[str, Any] | None]:
    """GET no MusicBrainz com User-Agent próprio.

    O MusicBrainz sinaliza excesso de taxa com HTTP 503 (e não 429); esse
    caso é convertido para ``rate_limited`` com ``retry_after``.
    """
    data, err = _fetch_json(
        "musicbrainz", url, _MUSICBRAINZ_HOST, headers={"User-Agent": _USER_AGENT}
    )
    if err is not None and err.get("status") == 503:
        rate = err.get("rate_limit") or {}
        return None, _fail(
            "musicbrainz",
            "MusicBrainz limitou a requisição (HTTP 503 — respeite 1 req/s)",
            rate=rate, status=503, rate_limited=True,
            retry_after=rate.get("retry_after"),
        )
    return data, err


def _musicbrainz_artist_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um artista do MusicBrainz (busca ou lookup)."""
    area = item.get("area") or {}
    life = item.get("life-span") or {}
    return {
        "mbid": item.get("id"),
        "name": item.get("name"),
        "sort_name": item.get("sort-name"),
        "type": item.get("type"),
        "type_id": item.get("type-id"),
        "disambiguation": item.get("disambiguation"),
        "country": item.get("country"),
        "area": area.get("name"),
        "begin_date": life.get("begin"),
        "end_date": life.get("end"),
        "ended": life.get("ended"),
        "score": item.get("score"),
        "tags": [tag.get("name") for tag in item.get("tags") or []
                 if isinstance(tag, dict) and tag.get("name")],
        "aliases": [alias.get("name") for alias in item.get("aliases") or []
                    if isinstance(alias, dict) and alias.get("name")],
    }


def musicbrainz_search_artist(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca artistas por nome no MusicBrainz (sem chave, 1 req/s).

    Retorna até ``limit`` artistas (1..100) com MBID, tipo, país, área,
    período de atividade, tags e aliases. Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _musicbrainz_fetch(
        f"{_MUSICBRAINZ_API}/artist/?query={quote(text)}&fmt=json&limit={limit}"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("musicbrainz", err.get("rate_limit"), query=text, artists=[])
        return err
    artists = []
    if isinstance(data, dict):
        for item in data.get("artists") or []:
            if isinstance(item, dict):
                artists.append(_musicbrainz_artist_summary(item))
    return _ok("musicbrainz", query=text, count=data.get("count") if isinstance(data, dict) else None,
               artists=artists)


def musicbrainz_artist(mbid: str) -> dict[str, Any]:
    """Detalhe de um artista por MBID no MusicBrainz (sem chave, 1 req/s).

    Inclui aliases, tags, gêneros e relações (``url-rels``). MBID
    inexistente retorna ``found: False``. Levanta ``ValidationError``
    para MBID malformado.
    """
    value = _require_mbid(mbid)
    data, err = _musicbrainz_fetch(
        f"{_MUSICBRAINZ_API}/artist/{value}?inc=aliases+tags+genres+url-rels&fmt=json"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("musicbrainz", err.get("rate_limit"), mbid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("musicbrainz", "resposta inesperada do MusicBrainz")
    summary = _musicbrainz_artist_summary(data)
    relations = []
    for rel in (data.get("relations") or []):
        if not isinstance(rel, dict):
            continue
        target = rel.get("url") or {}
        relations.append({
            "type": rel.get("type"),
            "direction": rel.get("direction"),
            "url": target.get("resource") if isinstance(target, dict) else None,
        })
    summary["relations"] = relations
    return _ok("musicbrainz", found=True, **summary)


def musicbrainz_releases(artist_mbid: str, limit: int = 10) -> dict[str, Any]:
    """Lançamentos de um artista por MBID no MusicBrainz (sem chave, 1 req/s).

    Retorna até ``limit`` lançamentos (1..100) com título, data, país,
    formato e grupo de lançamento. Levanta ``ValidationError`` para MBID
    malformado ou limite fora de 1..100.
    """
    value = _require_mbid(artist_mbid, "artist_mbid")
    limit = _require_limit(limit)
    data, err = _musicbrainz_fetch(
        f"{_MUSICBRAINZ_API}/release/?artist={value}&fmt=json&limit={limit}"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("musicbrainz", err.get("rate_limit"), artist_mbid=value, releases=[])
        return err
    releases = []
    if isinstance(data, dict):
        for item in data.get("releases") or []:
            if not isinstance(item, dict):
                continue
            group = item.get("release-group") or {}
            releases.append({
                "mbid": item.get("id"),
                "title": item.get("title"),
                "status": item.get("status"),
                "date": item.get("date"),
                "country": item.get("country"),
                "barcode": item.get("barcode"),
                "release_group_id": group.get("id"),
                "release_group_title": group.get("title"),
                "release_group_type": group.get("primary-type"),
            })
    return _ok("musicbrainz", artist_mbid=value, releases=releases)


def musicbrainz_release(mbid: str) -> dict[str, Any]:
    """Detalhe de um lançamento por MBID no MusicBrainz (sem chave, 1 req/s).

    Inclui selos, faixas (gravações) e créditos de artista. MBID
    inexistente retorna ``found: False``. Levanta ``ValidationError``
    para MBID malformado.
    """
    value = _require_mbid(mbid)
    data, err = _musicbrainz_fetch(
        f"{_MUSICBRAINZ_API}/release/{value}?inc=recordings+labels+artist-credits&fmt=json"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("musicbrainz", err.get("rate_limit"), mbid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("musicbrainz", "resposta inesperada do MusicBrainz")
    tracks = []
    for medium in data.get("media") or []:
        if not isinstance(medium, dict):
            continue
        for track in medium.get("tracks") or []:
            if not isinstance(track, dict):
                continue
            recording = track.get("recording") or {}
            tracks.append({
                "position": track.get("position"),
                "number": track.get("number"),
                "title": track.get("title"),
                "recording_id": recording.get("id"),
                "length_ms": _as_int(track.get("length")),
            })
    labels = []
    for info in data.get("label-info") or []:
        if not isinstance(info, dict):
            continue
        label = info.get("label") or {}
        labels.append({
            "label_id": label.get("id"),
            "label_name": label.get("name"),
            "catalog_number": info.get("catalog-number"),
        })
    return _ok(
        "musicbrainz", mbid=value, found=True,
        title=data.get("title"), status=data.get("status"),
        date=data.get("date"), country=data.get("country"),
        barcode=data.get("barcode"), labels=labels, tracks=tracks,
    )


def musicbrainz_search_recording(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca gravações por título/artista no MusicBrainz (sem chave, 1 req/s).

    Retorna até ``limit`` gravações (1..100) com MBID, duração, ISRCs e
    lançamentos associados. Levanta ``ValidationError`` para consulta
    vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _musicbrainz_fetch(
        f"{_MUSICBRAINZ_API}/recording/?query={quote(text)}&fmt=json&limit={limit}"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("musicbrainz", err.get("rate_limit"), query=text, recordings=[])
        return err
    recordings = []
    if isinstance(data, dict):
        for item in data.get("recordings") or []:
            if not isinstance(item, dict):
                continue
            artist_credit = item.get("artist-credit") or []
            artists = [part.get("name") for part in artist_credit
                       if isinstance(part, dict) and part.get("name")]
            recordings.append({
                "mbid": item.get("id"),
                "title": item.get("title"),
                "artists": artists,
                "length_ms": _as_int(item.get("length")),
                "isrcs": item.get("isrcs") or [],
                "score": item.get("score"),
                "releases": [
                    {"mbid": rel.get("id"), "title": rel.get("title"),
                     "date": rel.get("date"), "country": rel.get("country")}
                    for rel in item.get("releases") or []
                    if isinstance(rel, dict)
                ],
            })
    return _ok("musicbrainz", query=text, recordings=recordings)


# ---------------------------------------------------------------------------
# Discogs (api.discogs.com — lookups sem chave; busca com token grátis)
# ---------------------------------------------------------------------------

def _discogs_headers() -> dict[str, str]:
    """Cabeçalho de autenticação do Discogs; vazio quando sem token."""
    token = _api_key("DISCOGS_TOKEN")
    if token is None:
        return {}
    return {"Authorization": f"Discogs token={token}"}


def discogs_search(query: str, search_type: str = "release",
                   limit: int = 10) -> dict[str, Any]:
    """Busca no banco de dados do Discogs (token grátis, 60 req/min).

    ``search_type`` aceita ``release``, ``master``, ``artist`` ou
    ``label``. Retorna até ``limit`` resultados (1..100). Sem o token
    (``DISCOGS_TOKEN``) devolve ``ok: False``. Levanta ``ValidationError``
    para consulta vazia, tipo desconhecido ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    kind = _require_text(search_type, "search_type").lower()
    if kind not in _DISCOGS_SEARCH_TYPES:
        raise ValidationError(
            f"tipo de busca Discogs desconhecido: {kind} "
            f"(opções: {', '.join(sorted(_DISCOGS_SEARCH_TYPES))})"
        )
    limit = _require_limit(limit)
    headers = _discogs_headers()
    if not headers:
        return _missing_key("discogs", "DISCOGS_TOKEN")
    data, err = _fetch_json(
        "discogs",
        f"{_DISCOGS_API}/database/search?q={quote(text)}&type={kind}"
        f"&per_page={limit}&page=1",
        _DISCOGS_HOST, headers=headers,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("discogs", err.get("rate_limit"), query=text, results=[])
        return err
    results = []
    if isinstance(data, dict):
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            results.append({
                "id": item.get("id"),
                "type": item.get("type"),
                "title": item.get("title"),
                "year": item.get("year"),
                "country": item.get("country"),
                "genre": item.get("genre") or [],
                "style": item.get("style") or [],
                "label": item.get("label") or [],
                "thumb": item.get("thumb"),
                "uri": item.get("uri"),
            })
    pagination = data.get("pagination") if isinstance(data, dict) else None
    return _ok("discogs", query=text, search_type=kind, results=results,
               total_items=pagination.get("items") if isinstance(pagination, dict) else None)


def discogs_release(release_id: int) -> dict[str, Any]:
    """Detalhe de um lançamento por ID no Discogs (sem chave).

    Inclui artistas, selo, ano, país, gêneros, formatos e lista de
    faixas. ID inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(release_id, "release_id")
    data, err = _fetch_json(
        "discogs", f"{_DISCOGS_API}/releases/{value}", _DISCOGS_HOST,
        headers=_discogs_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("discogs", err.get("rate_limit"), release_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("discogs", "resposta inesperada do Discogs")
    artists = [
        {"id": artist.get("id"), "name": artist.get("name"),
         "role": artist.get("role"), "join": artist.get("join")}
        for artist in data.get("artists") or [] if isinstance(artist, dict)
    ]
    labels = [
        {"id": label.get("id"), "name": label.get("name"),
         "catno": label.get("catno")}
        for label in data.get("labels") or [] if isinstance(label, dict)
    ]
    tracklist = [
        {"position": track.get("position"), "title": track.get("title"),
         "duration": track.get("duration"), "type": track.get("type_")}
        for track in data.get("tracklist") or [] if isinstance(track, dict)
    ]
    return _ok(
        "discogs", release_id=value, found=True,
        title=data.get("title"), year=data.get("year"),
        country=data.get("country"), released=data.get("released"),
        artists=artists, labels=labels, genres=data.get("genres") or [],
        styles=data.get("styles") or [],
        formats=[fmt.get("name") for fmt in data.get("formats") or []
                 if isinstance(fmt, dict) and fmt.get("name")],
        tracklist=tracklist, uri=data.get("uri"),
    )


def discogs_artist(artist_id: int) -> dict[str, Any]:
    """Detalhe de um artista por ID no Discogs (sem chave).

    Inclui nome, nome real, perfil, aliases e grupos. ID inexistente
    retorna ``found: False``. Levanta ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(artist_id, "artist_id")
    data, err = _fetch_json(
        "discogs", f"{_DISCOGS_API}/artists/{value}", _DISCOGS_HOST,
        headers=_discogs_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("discogs", err.get("rate_limit"), artist_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("discogs", "resposta inesperada do Discogs")
    return _ok(
        "discogs", artist_id=value, found=True,
        name=data.get("name"), real_name=data.get("realname"),
        profile=data.get("profile"),
        aliases=[alias.get("name") for alias in data.get("aliases") or []
                 if isinstance(alias, dict) and alias.get("name")],
        groups=[group.get("name") for group in data.get("groups") or []
                if isinstance(group, dict) and group.get("name")],
        urls=data.get("urls") or [], uri=data.get("uri"),
    )


def discogs_label(label_id: int) -> dict[str, Any]:
    """Detalhe de um selo por ID no Discogs (sem chave).

    Inclui nome, perfil, selos-pai e sub-selos. ID inexistente retorna
    ``found: False``. Levanta ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(label_id, "label_id")
    data, err = _fetch_json(
        "discogs", f"{_DISCOGS_API}/labels/{value}", _DISCOGS_HOST,
        headers=_discogs_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("discogs", err.get("rate_limit"), label_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("discogs", "resposta inesperada do Discogs")
    return _ok(
        "discogs", label_id=value, found=True,
        name=data.get("name"), profile=data.get("profile"),
        parent_label=(data.get("parent_label") or {}).get("name"),
        sublabels=[sub.get("name") for sub in data.get("sublabels") or []
                   if isinstance(sub, dict) and sub.get("name")],
        urls=data.get("urls") or [], uri=data.get("uri"),
    )


def discogs_price_suggestions(release_id: int) -> dict[str, Any]:
    """Sugestões de preço de mercado de um lançamento no Discogs.

    Preços (em USD) por condição — Mint, Near Mint, Very Good Plus,
    Very Good, Good Plus, Good e Fair — calculados a partir das vendas
    do marketplace. Requer token grátis (``DISCOGS_TOKEN``); sem ele
    devolve ``ok: False``. Levanta ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(release_id, "release_id")
    headers = _discogs_headers()
    if not headers:
        return _missing_key("discogs", "DISCOGS_TOKEN")
    data, err = _fetch_json(
        "discogs", f"{_DISCOGS_API}/marketplace/price_suggestions/{value}",
        _DISCOGS_HOST, headers=headers,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("discogs", err.get("rate_limit"), release_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("discogs", "resposta inesperada do Discogs")
    prices = {
        key: (entry or {}).get("value")
        for key, entry in data.items()
        if isinstance(entry, dict)
    }
    return _ok("discogs", release_id=value, found=True, currency="USD", prices=prices)


# ---------------------------------------------------------------------------
# ListenBrainz (api.listenbrainz.org — estatísticas públicas, sem chave)
# ---------------------------------------------------------------------------

def _require_listenbrainz_range(value: Any) -> str:
    """Normaliza o intervalo de estatísticas; levanta ``ValidationError``."""
    text = _require_text(value, "range").lower()
    if text not in _LISTENBRAINZ_RANGES:
        raise ValidationError(
            f"intervalo ListenBrainz desconhecido: {text} "
            f"(opções: {', '.join(sorted(_LISTENBRAINZ_RANGES))})"
        )
    return text


def listenbrainz_user_listens(username: str, count: int = 10) -> dict[str, Any]:
    """Escutas recentes (públicas) de um usuário do ListenBrainz (sem chave).

    Retorna até ``count`` escutas (1..100), mais recentes primeiro, com
    artista, faixa, álbum e carimbo de tempo. Levanta ``ValidationError``
    para nome vazio ou contagem fora de 1..100.
    """
    user = _require_text(username, "username")
    count = _require_limit(count, "count")
    data, err = _fetch_json(
        "listenbrainz",
        f"{_LISTENBRAINZ_API}/user/{quote(user)}/listens?count={count}",
        _LISTENBRAINZ_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("listenbrainz", err.get("rate_limit"), username=user, listens=[])
        return err
    listens = []
    if isinstance(data, dict):
        payload = data.get("payload") or {}
        for item in payload.get("listens") or []:
            if not isinstance(item, dict):
                continue
            metadata = item.get("track_metadata") or {}
            listens.append({
                "listened_at": item.get("listened_at"),
                "artist": metadata.get("artist_name"),
                "track": metadata.get("track_name"),
                "album": metadata.get("release_name"),
                "mbid_artist": (metadata.get("additional_info") or {}).get("artist_mbids"),
                "mbid_recording": (metadata.get("additional_info") or {}).get("recording_mbid"),
            })
    return _ok("listenbrainz", username=user, listens=listens)


def _listenbrainz_top_stats(url: str, username: str | None,
                            range_name: str, count: int, kind: str) -> dict[str, Any]:
    """Consulta um endpoint de estatísticas do ListenBrainz."""
    data, err = _fetch_json("listenbrainz", url, _LISTENBRAINZ_HOST)
    if err is not None:
        if err.get("_not_found"):
            out = _ok("listenbrainz", err.get("rate_limit"), range=range_name, items=[])
            if username is not None:
                out["username"] = username
            return out
        return err
    items = []
    if isinstance(data, dict):
        payload = data.get("payload") or {}
        for entry in payload.get(kind) or []:
            if not isinstance(entry, dict):
                continue
            items.append({
                "name": entry.get("artist_name") or entry.get("recording_name"),
                "listen_count": entry.get("listen_count"),
                "mbid": entry.get("artist_mbid") or entry.get("recording_mbid"),
            })
    out = _ok("listenbrainz", range=range_name, items=items)
    if username is not None:
        out["username"] = username
    return out


def listenbrainz_user_top_artists(username: str, range_name: str = "all_time",
                                  count: int = 10) -> dict[str, Any]:
    """Artistas mais ouvidos (públicos) de um usuário do ListenBrainz.

    ``range_name`` aceita, por exemplo, ``all_time``, ``this_week``,
    ``this_month`` ou ``this_year``. Retorna até ``count`` artistas
    (1..100). Levanta ``ValidationError`` para nome vazio, intervalo
    desconhecido ou contagem fora de 1..100.
    """
    user = _require_text(username, "username")
    range_value = _require_listenbrainz_range(range_name)
    count = _require_limit(count, "count")
    return _listenbrainz_top_stats(
        f"{_LISTENBRAINZ_API}/stats/user/{quote(user)}/artists?range={range_value}&count={count}",
        user, range_value, count, "artists",
    )


def listenbrainz_user_top_recordings(username: str, range_name: str = "all_time",
                                     count: int = 10) -> dict[str, Any]:
    """Faixas mais ouvidas (públicas) de um usuário do ListenBrainz.

    ``range_name`` aceita, por exemplo, ``all_time``, ``this_week``,
    ``this_month`` ou ``this_year``. Retorna até ``count`` faixas
    (1..100). Levanta ``ValidationError`` para nome vazio, intervalo
    desconhecido ou contagem fora de 1..100.
    """
    user = _require_text(username, "username")
    range_value = _require_listenbrainz_range(range_name)
    count = _require_limit(count, "count")
    return _listenbrainz_top_stats(
        f"{_LISTENBRAINZ_API}/stats/user/{quote(user)}/recordings?range={range_value}&count={count}",
        user, range_value, count, "recordings",
    )


def listenbrainz_sitewide_top_artists(range_name: str = "this_week",
                                      count: int = 10) -> dict[str, Any]:
    """Artistas mais ouvidos por todos os usuários do ListenBrainz.

    ``range_name`` aceita, por exemplo, ``this_week``, ``this_month`` ou
    ``all_time``. Retorna até ``count`` artistas (1..100). Levanta
    ``ValidationError`` para intervalo desconhecido ou contagem fora de
    1..100.
    """
    range_value = _require_listenbrainz_range(range_name)
    count = _require_limit(count, "count")
    return _listenbrainz_top_stats(
        f"{_LISTENBRAINZ_API}/stats/sitewide/artists?range={range_value}&count={count}",
        None, range_value, count, "artists",
    )


# ---------------------------------------------------------------------------
# Cover Art Archive (coverartarchive.org — capas por MBID, sem chave)
# ---------------------------------------------------------------------------

def _coverart_summary(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Normaliza a lista de imagens do Cover Art Archive."""
    images = []
    for image in data.get("images") or []:
        if not isinstance(image, dict):
            continue
        thumbnails = image.get("thumbnails") or {}
        images.append({
            "front": image.get("front"),
            "back": image.get("back"),
            "image": image.get("image"),
            "small": thumbnails.get("small"),
            "large": thumbnails.get("large"),
            "types": image.get("types") or [],
            "approved": image.get("approved"),
        })
    return images


def coverart_release(mbid: str) -> dict[str, Any]:
    """Capas de um lançamento por MBID no Cover Art Archive (sem chave).

    Retorna as URLs das capas (original e miniaturas) e seus tipos
    (``Front``, ``Back`` etc.). Lançamento sem capa retorna
    ``found: False``. Levanta ``ValidationError`` para MBID malformado.
    """
    value = _require_mbid(mbid)
    data, err = _fetch_json(
        "coverartarchive", f"{_COVERART_API}/release/{value}", _COVERART_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("coverartarchive", err.get("rate_limit"), mbid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("coverartarchive", "resposta inesperada do Cover Art Archive")
    return _ok("coverartarchive", mbid=value, found=True,
               release_url=data.get("release"), images=_coverart_summary(data))


def coverart_release_group(mbid: str) -> dict[str, Any]:
    """Capas de um grupo de lançamento por MBID no Cover Art Archive.

    Igual a :func:`coverart_release`, mas para o grupo de lançamento
    (a capa de um dos lançamentos do grupo). Grupo sem capa retorna
    ``found: False``. Levanta ``ValidationError`` para MBID malformado.
    """
    value = _require_mbid(mbid)
    data, err = _fetch_json(
        "coverartarchive", f"{_COVERART_API}/release-group/{value}", _COVERART_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("coverartarchive", err.get("rate_limit"), mbid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("coverartarchive", "resposta inesperada do Cover Art Archive")
    return _ok("coverartarchive", mbid=value, found=True,
               release_url=data.get("release"), images=_coverart_summary(data))


# ---------------------------------------------------------------------------
# TheAudioDB (theaudiodb.com — chave grátis via THEAUDIODB_API_KEY)
# ---------------------------------------------------------------------------

def _theaudiodb_key() -> str | None:
    """Chave do TheAudioDB via ambiente (``THEAUDIODB_API_KEY``).

    O TheAudioDB documenta uma chave de teste pública (``2``) e chaves
    próprias gratuitas; nenhuma chave é fixada no código — configure a
    variável de ambiente com a chave de teste ou com a sua.
    """
    return _api_key("THEAUDIODB_API_KEY")


def _theaudiodb_fetch(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """GET no TheAudioDB; sem chave devolve erro de configuração."""
    key = _theaudiodb_key()
    if key is None:
        return None, _missing_key("theaudiodb", "THEAUDIODB_API_KEY")
    return _fetch_json("theaudiodb", f"{_THEAUDIODB_API}/{quote(key)}/{path}",
                       _THEAUDIODB_HOST)


def _theaudiodb_artist_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um artista do TheAudioDB."""
    return {
        "id": _as_int(item.get("idArtist")),
        "name": item.get("strArtist"),
        "label": item.get("strLabel"),
        "genre": item.get("strGenre"),
        "style": item.get("strStyle"),
        "country": item.get("strCountry"),
        "formed_year": item.get("intFormedYear"),
        "biography_en": item.get("strBiographyEN"),
        "website": item.get("strWebsite"),
        "facebook": item.get("strFacebook"),
        "twitter": item.get("strTwitter"),
        "thumb": item.get("strArtistThumb"),
        "logo": item.get("strArtistLogo"),
        "fanart": item.get("strArtistFanart"),
    }


def theaudiodb_search_artist(name: str) -> dict[str, Any]:
    """Busca artistas por nome no TheAudioDB (chave grátis).

    Retorna artistas com biografia, gênero, país, ano de formação e
    artwork. Sem a chave (``THEAUDIODB_API_KEY``) devolve ``ok: False``.
    Levanta ``ValidationError`` para nome vazio.
    """
    text = _require_text(name, "name")
    data, err = _theaudiodb_fetch(f"search.php?s={quote(text)}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("theaudiodb", err.get("rate_limit"), query=text, artists=[])
        return err
    artists = []
    if isinstance(data, dict):
        for item in data.get("artists") or []:
            if isinstance(item, dict):
                artists.append(_theaudiodb_artist_summary(item))
    return _ok("theaudiodb", query=text, artists=artists)


def theaudiodb_artist(artist_id: int) -> dict[str, Any]:
    """Detalhe de um artista por ID no TheAudioDB (chave grátis).

    Artista inexistente retorna ``found: False``. Sem a chave
    (``THEAUDIODB_API_KEY``) devolve ``ok: False``. Levanta
    ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(artist_id, "artist_id")
    data, err = _theaudiodb_fetch(f"artist.php?i={value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("theaudiodb", err.get("rate_limit"), artist_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("theaudiodb", "resposta inesperada do TheAudioDB")
    artists = data.get("artists") or []
    if not artists or not isinstance(artists[0], dict):
        return _ok("theaudiodb", artist_id=value, found=False)
    return _ok("theaudiodb", artist_id=value, found=True,
               **_theaudiodb_artist_summary(artists[0]))


def theaudiodb_albums(artist_id: int) -> dict[str, Any]:
    """Álbuns de um artista por ID no TheAudioDB (chave grátis).

    Retorna álbuns com ano, gênero e artwork. Sem a chave
    (``THEAUDIODB_API_KEY``) devolve ``ok: False``. Levanta
    ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(artist_id, "artist_id")
    data, err = _theaudiodb_fetch(f"album.php?m={value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("theaudiodb", err.get("rate_limit"), artist_id=value, albums=[])
        return err
    albums = []
    if isinstance(data, dict):
        for item in data.get("album") or []:
            if not isinstance(item, dict):
                continue
            albums.append({
                "id": _as_int(item.get("idAlbum")),
                "name": item.get("strAlbum"),
                "year": item.get("intYearReleased"),
                "genre": item.get("strGenre"),
                "style": item.get("strStyle"),
                "label": item.get("strLabel"),
                "description_en": item.get("strDescriptionEN"),
                "thumb": item.get("strAlbumThumb"),
                "score": item.get("intScore"),
            })
    return _ok("theaudiodb", artist_id=value, albums=albums)


def theaudiodb_search_track(artist: str, track: str) -> dict[str, Any]:
    """Busca uma faixa por artista e título no TheAudioDB (chave grátis).

    Retorna faixas com álbum, duração, gênero e artwork. Sem a chave
    (``THEAUDIODB_API_KEY``) devolve ``ok: False``. Levanta
    ``ValidationError`` para artista ou faixa vazios.
    """
    artist_text = _require_text(artist, "artist")
    track_text = _require_text(track, "track")
    data, err = _theaudiodb_fetch(
        f"searchtrack.php?s={quote(artist_text)}&t={quote(track_text)}"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("theaudiodb", err.get("rate_limit"), artist=artist_text,
                       track=track_text, tracks=[])
        return err
    tracks = []
    if isinstance(data, dict):
        for item in data.get("track") or []:
            if not isinstance(item, dict):
                continue
            tracks.append({
                "id": _as_int(item.get("idTrack")),
                "name": item.get("strTrack"),
                "album": item.get("strAlbum"),
                "artist": item.get("strArtist"),
                "genre": item.get("strGenre"),
                "duration_ms": _as_int(item.get("intDuration")),
                "music_video": item.get("strMusicVid"),
                "thumb": item.get("strTrackThumb"),
            })
    return _ok("theaudiodb", artist=artist_text, track=track_text, tracks=tracks)


def theaudiodb_discography(artist: str) -> dict[str, Any]:
    """Discografia (álbuns e anos) de um artista no TheAudioDB (chave grátis).

    Sem a chave (``THEAUDIODB_API_KEY``) devolve ``ok: False``. Levanta
    ``ValidationError`` para artista vazio.
    """
    text = _require_text(artist, "artist")
    data, err = _theaudiodb_fetch(f"discography.php?s={quote(text)}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("theaudiodb", err.get("rate_limit"), artist=text, albums=[])
        return err
    albums = []
    if isinstance(data, dict):
        for item in data.get("album") or []:
            if not isinstance(item, dict):
                continue
            albums.append({
                "name": item.get("strAlbum"),
                "year": item.get("intYearReleased"),
            })
    return _ok("theaudiodb", artist=text, albums=albums)


# ---------------------------------------------------------------------------
# iTunes Search API (itunes.apple.com — catálogo Apple, sem chave)
# ---------------------------------------------------------------------------

def itunes_search(term: str, media: str = "music", entity: str | None = None,
                  limit: int = 10) -> dict[str, Any]:
    """Busca no catálogo Apple (iTunes Search API, sem chave, ~20 req/min).

    ``media`` aceita ``music``, ``movie``, ``podcast``, ``musicVideo``,
    ``audiobook``, ``shortFilm``, ``tvShow``, ``software``, ``ebook`` ou
    ``all``; ``entity`` refina o tipo (por exemplo, ``song`` ou
    ``album`` para música). Retorna até ``limit`` resultados (1..100).
    Levanta ``ValidationError`` para termo vazio, mídia desconhecida ou
    limite fora de 1..100.
    """
    text = _require_text(term, "term")
    media_value = _require_text(media, "media")
    if media_value not in _ITUNES_MEDIA:
        raise ValidationError(
            f"mídia iTunes desconhecida: {media_value} "
            f"(opções: {', '.join(sorted(_ITUNES_MEDIA))})"
        )
    limit = _require_limit(limit)
    url = (f"{_ITUNES_API}/search?term={quote(text)}&media={media_value}"
           f"&limit={limit}")
    if entity is not None:
        url += f"&entity={quote(_require_text(entity, 'entity'))}"
    data, err = _fetch_json("itunes", url, _ITUNES_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("itunes", err.get("rate_limit"), term=text, results=[])
        return err
    results = []
    if isinstance(data, dict):
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            results.append({
                "id": item.get("trackId") or item.get("collectionId"),
                "kind": item.get("kind") or item.get("wrapperType"),
                "artist": item.get("artistName"),
                "track": item.get("trackName"),
                "collection": item.get("collectionName"),
                "genre": item.get("primaryGenreName"),
                "release_date": item.get("releaseDate"),
                "track_time_ms": _as_int(item.get("trackTimeMillis")),
                "price": item.get("trackPrice"),
                "currency": item.get("currency"),
                "preview_url": item.get("previewUrl"),
                "artwork": item.get("artworkUrl100"),
                "url": item.get("trackViewUrl") or item.get("collectionViewUrl"),
            })
    return _ok("itunes", term=text, media=media_value,
               result_count=data.get("resultCount") if isinstance(data, dict) else None,
               results=results)


def itunes_lookup(item_id: int) -> dict[str, Any]:
    """Detalhe de um item do catálogo Apple por ID (iTunes, sem chave).

    ID inexistente retorna ``found: False``. Levanta ``ValidationError``
    para ID inválido.
    """
    value = _require_int_id(item_id, "item_id")
    data, err = _fetch_json(
        "itunes", f"{_ITUNES_API}/lookup?id={value}", _ITUNES_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("itunes", err.get("rate_limit"), item_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("itunes", "resposta inesperada do iTunes")
    results = data.get("results") or []
    if not results or not isinstance(results[0], dict):
        return _ok("itunes", item_id=value, found=False)
    item = results[0]
    return _ok(
        "itunes", item_id=value, found=True,
        kind=item.get("kind") or item.get("wrapperType"),
        artist=item.get("artistName"), track=item.get("trackName"),
        collection=item.get("collectionName"),
        genre=item.get("primaryGenreName"),
        release_date=item.get("releaseDate"),
        track_time_ms=_as_int(item.get("trackTimeMillis")),
        price=item.get("trackPrice"), currency=item.get("currency"),
        preview_url=item.get("previewUrl"),
        artwork=item.get("artworkUrl100"),
        url=item.get("trackViewUrl") or item.get("collectionViewUrl"),
    )


# ---------------------------------------------------------------------------
# Deezer API (api.deezer.com — catálogo, sem chave)
# ---------------------------------------------------------------------------

def deezer_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca faixas no catálogo do Deezer (sem chave).

    Retorna até ``limit`` faixas (1..100) com artista, álbum, duração,
    link e prévia de 30s. Levanta ``ValidationError`` para consulta vazia
    ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "deezer", f"{_DEEZER_API}/search?q={quote(text)}&limit={limit}",
        _DEEZER_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("deezer", err.get("rate_limit"), query=text, tracks=[])
        return err
    tracks = []
    if isinstance(data, dict):
        for item in data.get("data") or []:
            if not isinstance(item, dict):
                continue
            artist = item.get("artist") or {}
            album = item.get("album") or {}
            tracks.append({
                "id": item.get("id"),
                "title": item.get("title"),
                "duration_s": _as_int(item.get("duration")),
                "artist": artist.get("name"),
                "artist_id": artist.get("id"),
                "album": album.get("title"),
                "album_id": album.get("id"),
                "preview": item.get("preview"),
                "link": item.get("link"),
            })
    return _ok("deezer", query=text,
               total=data.get("total") if isinstance(data, dict) else None,
               tracks=tracks)


def deezer_track(track_id: int) -> dict[str, Any]:
    """Detalhe de uma faixa por ID no Deezer (sem chave).

    Inclui artista, álbum, duração, BPM, ISRC e prévia de 30s. ID
    inexistente retorna ``found: False``. Levanta ``ValidationError``
    para ID inválido.
    """
    value = _require_int_id(track_id, "track_id")
    data, err = _fetch_json("deezer", f"{_DEEZER_API}/track/{value}", _DEEZER_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("deezer", err.get("rate_limit"), track_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("deezer", "resposta inesperada do Deezer")
    if data.get("error"):
        return _ok("deezer", track_id=value, found=False)
    artist = data.get("artist") or {}
    album = data.get("album") or {}
    return _ok(
        "deezer", track_id=value, found=True,
        title=data.get("title"), duration_s=_as_int(data.get("duration")),
        bpm=data.get("bpm"), isrc=data.get("isrc"),
        artist=artist.get("name"), artist_id=artist.get("id"),
        album=album.get("title"), album_id=album.get("id"),
        preview=data.get("preview"), link=data.get("link"),
        release_date=data.get("release_date"),
    )


def deezer_artist(artist_id: int) -> dict[str, Any]:
    """Detalhe de um artista por ID no Deezer (sem chave).

    Inclui número de álbuns e de fãs. ID inexistente retorna
    ``found: False``. Levanta ``ValidationError`` para ID inválido.
    """
    value = _require_int_id(artist_id, "artist_id")
    data, err = _fetch_json("deezer", f"{_DEEZER_API}/artist/{value}", _DEEZER_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("deezer", err.get("rate_limit"), artist_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("deezer", "resposta inesperada do Deezer")
    if data.get("error"):
        return _ok("deezer", artist_id=value, found=False)
    return _ok(
        "deezer", artist_id=value, found=True,
        name=data.get("name"), nb_album=_as_int(data.get("nb_album")),
        nb_fan=_as_int(data.get("nb_fan")), link=data.get("link"),
        picture=data.get("picture_medium"),
    )


def deezer_album(album_id: int) -> dict[str, Any]:
    """Detalhe de um álbum por ID no Deezer (sem chave).

    Inclui artista, data de lançamento, gêneros e lista de faixas. ID
    inexistente retorna ``found: False``. Levanta ``ValidationError``
    para ID inválido.
    """
    value = _require_int_id(album_id, "album_id")
    data, err = _fetch_json("deezer", f"{_DEEZER_API}/album/{value}", _DEEZER_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("deezer", err.get("rate_limit"), album_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("deezer", "resposta inesperada do Deezer")
    if data.get("error"):
        return _ok("deezer", album_id=value, found=False)
    artist = data.get("artist") or {}
    tracks = []
    track_data = data.get("tracks") or {}
    for item in track_data.get("data") or []:
        if not isinstance(item, dict):
            continue
        tracks.append({
            "id": item.get("id"), "title": item.get("title"),
            "duration_s": _as_int(item.get("duration")),
            "preview": item.get("preview"), "link": item.get("link"),
        })
    return _ok(
        "deezer", album_id=value, found=True,
        title=data.get("title"), artist=artist.get("name"),
        artist_id=artist.get("id"), release_date=data.get("release_date"),
        nb_tracks=_as_int(data.get("nb_tracks")),
        genres=[genre.get("name") for genre in data.get("genres") or []
                if isinstance(genre, dict) and genre.get("name")],
        cover=data.get("cover_medium"), link=data.get("link"), tracks=tracks,
    )


# ---------------------------------------------------------------------------
# LRCLIB (lrclib.net — letras sincronizadas, sem chave)
# ---------------------------------------------------------------------------

def _lrclib_record(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um registro de letra do LRCLIB."""
    return {
        "id": item.get("id"),
        "track": item.get("trackName"),
        "artist": item.get("artistName"),
        "album": item.get("albumName"),
        "duration_s": item.get("duration"),
        "instrumental": item.get("instrumental"),
        "has_word_sync": item.get("hasWordSync"),
        "plain_lyrics": item.get("plainLyrics"),
        "synced_lyrics": item.get("syncedLyrics"),
    }


def lrclib_get_lyrics(artist_name: str, track_name: str,
                      album_name: str | None = None,
                      duration: int | None = None) -> dict[str, Any]:
    """Letra (simples e sincronizada) de uma faixa no LRCLIB (sem chave).

    ``album_name`` e ``duration`` (em segundos, 1..3600) melhoram a
    precisão da correspondência. Faixa sem letra retorna ``found: False``.
    Levanta ``ValidationError`` para artista ou faixa vazios, ou duração
    fora de 1..3600.
    """
    artist = _require_text(artist_name, "artist_name")
    track = _require_text(track_name, "track_name")
    seconds = _require_duration(duration)
    url = (f"{_LRCLIB_API}/get?artist_name={quote(artist)}"
           f"&track_name={quote(track)}")
    if album_name is not None:
        url += f"&album_name={quote(_require_text(album_name, 'album_name'))}"
    if seconds is not None:
        url += f"&duration={seconds}"
    data, err = _fetch_json(
        "lrclib", url, _LRCLIB_HOST, headers={"User-Agent": _USER_AGENT}
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("lrclib", err.get("rate_limit"), artist=artist,
                       track=track, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("lrclib", "resposta inesperada do LRCLIB")
    return _ok("lrclib", found=True, **_lrclib_record(data))


def lrclib_get_by_id(lyrics_id: int) -> dict[str, Any]:
    """Letra por ID do LRCLIB (sem chave).

    ID inexistente retorna ``found: False``. Levanta ``ValidationError``
    para ID inválido.
    """
    value = _require_int_id(lyrics_id, "lyrics_id")
    data, err = _fetch_json(
        "lrclib", f"{_LRCLIB_API}/get/{value}", _LRCLIB_HOST,
        headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("lrclib", err.get("rate_limit"), lyrics_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("lrclib", "resposta inesperada do LRCLIB")
    return _ok("lrclib", lyrics_id=value, found=True, **_lrclib_record(data))


def lrclib_search(query: str, track_name: str | None = None,
                  artist_name: str | None = None,
                  album_name: str | None = None) -> dict[str, Any]:
    """Busca registros de letra no LRCLIB (sem chave, até 20 resultados).

    ``query`` busca em qualquer campo; os parâmetros estruturados
    (``track_name``, ``artist_name``, ``album_name``) refinam a busca.
    Levanta ``ValidationError`` para consulta vazia.
    """
    text = _require_text(query, "query")
    url = f"{_LRCLIB_API}/search?q={quote(text)}"
    if track_name is not None:
        url += f"&track_name={quote(_require_text(track_name, 'track_name'))}"
    if artist_name is not None:
        url += f"&artist_name={quote(_require_text(artist_name, 'artist_name'))}"
    if album_name is not None:
        url += f"&album_name={quote(_require_text(album_name, 'album_name'))}"
    data, err = _fetch_json(
        "lrclib", url, _LRCLIB_HOST, headers={"User-Agent": _USER_AGENT}
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("lrclib", err.get("rate_limit"), query=text, results=[])
        return err
    results = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                results.append(_lrclib_record(item))
    return _ok("lrclib", query=text, results=results)


# ---------------------------------------------------------------------------
# Radio Browser (de1.api.radio-browser.info — ~60k rádios, sem chave)
# ---------------------------------------------------------------------------

def _radiobrowser_station_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma estação do Radio Browser."""
    return {
        "uuid": item.get("stationuuid"),
        "name": item.get("name"),
        "url": item.get("url"),
        "url_resolved": item.get("url_resolved"),
        "homepage": item.get("homepage"),
        "favicon": item.get("favicon"),
        "country": item.get("country"),
        "country_code": item.get("countrycode"),
        "state": item.get("state"),
        "language": item.get("language"),
        "tags": item.get("tags"),
        "codec": item.get("codec"),
        "bitrate": item.get("bitrate"),
        "votes": item.get("votes"),
        "click_count": item.get("clickcount"),
        "last_check_ok": item.get("lastcheckok"),
    }


def radiobrowser_search(name: str | None = None, tag: str | None = None,
                        country: str | None = None,
                        limit: int = 10) -> dict[str, Any]:
    """Busca rádios online no Radio Browser (sem chave).

    Filtra por nome, tag e/ou país; ao menos um filtro é obrigatório.
    Retorna até ``limit`` estações (1..100) com stream, metadados e
    votos. Levanta ``ValidationError`` sem filtro ou com limite fora de
    1..100.
    """
    limit = _require_limit(limit)
    params = []
    if name is not None:
        params.append(f"name={quote(_require_text(name, 'name'))}")
    if tag is not None:
        params.append(f"tag={quote(_require_text(tag, 'tag'))}")
    if country is not None:
        params.append(f"country={quote(_require_text(country, 'country'))}")
    if not params:
        raise ValidationError(
            "radiobrowser_search precisa de ao menos um filtro: name, tag ou country"
        )
    url = f"{_RADIOBROWSER_API}/stations/search?{'&'.join(params)}&limit={limit}"
    data, err = _fetch_json("radiobrowser", url, _RADIOBROWSER_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("radiobrowser", err.get("rate_limit"), stations=[])
        return err
    stations = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                stations.append(_radiobrowser_station_summary(item))
    return _ok("radiobrowser", stations=stations)


def radiobrowser_top_voted(count: int = 10) -> dict[str, Any]:
    """Rádios mais votadas no Radio Browser (sem chave).

    Retorna até ``count`` estações (1..100). Levanta ``ValidationError``
    para contagem fora de 1..100.
    """
    value = _require_limit(count, "count")
    data, err = _fetch_json(
        "radiobrowser", f"{_RADIOBROWSER_API}/stations/topvote/{value}",
        _RADIOBROWSER_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("radiobrowser", err.get("rate_limit"), stations=[])
        return err
    stations = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                stations.append(_radiobrowser_station_summary(item))
    return _ok("radiobrowser", stations=stations)


def radiobrowser_by_tag(tag: str, limit: int = 10) -> dict[str, Any]:
    """Rádios de uma tag no Radio Browser (sem chave).

    Retorna até ``limit`` estações (1..100) da tag (por exemplo,
    ``rock`` ou ``jazz``). Levanta ``ValidationError`` para tag vazia ou
    limite fora de 1..100.
    """
    text = _require_text(tag, "tag")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "radiobrowser",
        f"{_RADIOBROWSER_API}/stations/bytag/{quote(text)}?limit={limit}",
        _RADIOBROWSER_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("radiobrowser", err.get("rate_limit"), tag=text, stations=[])
        return err
    stations = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                stations.append(_radiobrowser_station_summary(item))
    return _ok("radiobrowser", tag=text, stations=stations)


def radiobrowser_station(station_uuid: str) -> dict[str, Any]:
    """Detalhe de uma rádio por UUID no Radio Browser (sem chave).

    UUID inexistente retorna ``found: False``. Levanta ``ValidationError``
    para UUID malformado.
    """
    value = _require_mbid(station_uuid, "station_uuid")
    data, err = _fetch_json(
        "radiobrowser", f"{_RADIOBROWSER_API}/stations/byuuid/{value}",
        _RADIOBROWSER_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("radiobrowser", err.get("rate_limit"), station_uuid=value,
                       found=False)
        return err
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return _fail("radiobrowser", "resposta inesperada do Radio Browser")
    return _ok("radiobrowser", station_uuid=value, found=True,
               **_radiobrowser_station_summary(data[0]))
