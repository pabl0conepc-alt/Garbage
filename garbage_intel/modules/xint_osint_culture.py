"""Cultura e mídia para OSINT (expansão *INT — módulo xint_osint_culture).

Conectores públicos de leitura para acervos e mídia: The Met Collection API,
Art Institute of Chicago, Cleveland Museum of Art, Rijksmuseum, Wikimedia
Commons, TVMaze, AniList (GraphQL) e Jikan (MyAnimeList, não oficial).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Ressalvas: o endpoint ``/v1/search`` do Met foi aposentado em 01/10/2026 —
aqui se usa ``/v1.1/search``. O Jikan é instável (fora do ar no teste de
out/2026); o AniList é a fonte primária de anime/mangá e o Jikan só um
fallback. O BoardGameGeek foi excluído do manifesto (exige token de app
registrado desde 2025) e não está implementado aqui.

Limitação LGPD: tudo aqui usa só registros públicos (obras de domínio
público, mídias livres, séries e anime/mangá). Nada aqui acessa dado
restrito, burla autenticação ou identifica pessoas fora do contexto público
da fonte; trate qualquer dado pessoal que apareça nos resultados como dado
público sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_culture_met_search",
    "osint_culture_met_object",
    "osint_culture_aic_search",
    "osint_culture_aic_artwork",
    "osint_culture_cleveland_search",
    "osint_culture_rijksmuseum_search",
    "osint_culture_commons_search",
    "osint_culture_tvmaze_search",
    "osint_culture_tvmaze_show",
    "osint_culture_anilist_search",
    "osint_culture_anilist_media",
    "osint_culture_jikan_anime_search",
]

SOURCES: dict[str, dict[str, Any]] = {
    "met": {
        "name": "The Met Collection API",
        "url": "https://collectionapi.metmuseum.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_culture_met_search",
            "osint_culture_met_object",
        ],
    },
    "aic": {
        "name": "Art Institute of Chicago API",
        "url": "https://api.artic.edu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_culture_aic_search",
            "osint_culture_aic_artwork",
        ],
    },
    "cleveland": {
        "name": "Cleveland Museum of Art Open Access API",
        "url": "https://openaccess-api.clevelandart.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_culture_cleveland_search"],
    },
    "rijksmuseum": {
        "name": "Rijksmuseum",
        "url": "https://rijksmuseum.nl",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_culture_rijksmuseum_search"],
    },
    "commons": {
        "name": "Wikimedia Commons",
        "url": "https://commons.wikimedia.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_culture_commons_search"],
    },
    "tvmaze": {
        "name": "TVMaze API",
        "url": "https://api.tvmaze.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_culture_tvmaze_search",
            "osint_culture_tvmaze_show",
        ],
    },
    "anilist": {
        "name": "AniList (GraphQL)",
        "url": "https://graphql.anilist.co",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_culture_anilist_search",
            "osint_culture_anilist_media",
        ],
    },
    "jikan": {
        "name": "Jikan (MyAnimeList, não oficial)",
        "url": "https://api.jikan.moe",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (instável — fallback do AniList)",
        "functions": ["osint_culture_jikan_anime_search"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

MET_HOST = "collectionapi.metmuseum.org"
AIC_HOST = "api.artic.edu"
CLEVELAND_HOST = "openaccess-api.clevelandart.org"
RIJKSMUSEUM_HOST = "www.rijksmuseum.nl"
COMMONS_HOST = "commons.wikimedia.org"
TVMAZE_HOST = "api.tvmaze.com"
ANILIST_HOST = "graphql.anilist.co"
JIKAN_HOST = "api.jikan.moe"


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


def _require_id(value: Any, nome: str) -> int:
    """Valida um ID numérico maior que zero; levanta ValidationError."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{nome} precisa ser um inteiro maior que zero")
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


def _float(value: Any) -> float | None:
    """Converte um valor para float ou None quando impossível."""
    if isinstance(value, bool):
        return None
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _list(value: Any) -> list[Any]:
    """Normaliza um valor para lista (vazia quando não for lista)."""
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------------------
# 1. The Met — obras de domínio público (v1.1; sem chave)
# ---------------------------------------------------------------------------

def _met_summary(obj: dict[str, Any]) -> dict[str, Any]:
    """Resume uma obra do Met num dicionário estável."""
    return {
        "id": _int(obj.get("objectID")),
        "titulo": _str(obj.get("title")),
        "artista": _str(obj.get("artistDisplayName")),
        "data": _str(obj.get("objectDate")),
        "meio": _str(obj.get("medium")),
        "departamento": _str(obj.get("department")),
        "dominio_publico": bool(obj.get("isPublicDomain")) if "isPublicDomain" in obj else None,
        "imagem": _str(obj.get("primaryImageSmall")) or _str(obj.get("primaryImage")),
    }


def osint_culture_met_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca obras no Met por termo (só domínio público, com imagem).

    Devolve ``{"source", "ok", "total", "obras": [...]}`` com id, título,
    artista e data. A busca devolve só IDs; os registros são buscados em
    seguida (no máximo ``limit``).
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    params = {"q": term, "isHighlight": "false", "isPublicDomain": "true"}
    url = "https://collectionapi.metmuseum.org/public/collection/v1.1/search?" + urlencode(params)
    data, result, error = _fetch_json(
        fetch, url, "met", MET_HOST, headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "met", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("met", "o Met devolveu um JSON inesperado", result)
    ids = _list(data.get("objectIDs"))[:count]
    obras: list[dict[str, Any]] = []
    for object_id in ids:
        oid = _int(object_id)
        if oid is None:
            continue
        detail, _, detail_error = _fetch_json(
            fetch,
            f"https://collectionapi.metmuseum.org/public/collection/v1.1/objects/{oid}",
            "met", MET_HOST, headers={"Accept": "application/json"},
        )
        if detail_error is not None or not isinstance(detail, dict):
            continue
        obras.append(_met_summary(detail))
    out = {
        "source": "met",
        "ok": True,
        "total": _int(data.get("total")),
        "obras": obras,
    }
    return _with_rate_limit(out, result)


def osint_culture_met_object(
    object_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha uma obra do Met por ID (registro completo + imagem).

    Devolve ``{"source", "ok", "obra": {...}}`` com título, artista, data,
    meio e imagem.
    """
    oid = _require_id(object_id, "object_id")
    url = f"https://collectionapi.metmuseum.org/public/collection/v1.1/objects/{oid}"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "met", MET_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "met", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("met", "o Met devolveu um JSON inesperado", result)
    out = {"source": "met", "ok": True, "obra": _met_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. Art Institute of Chicago — obras CC0 (sem chave)
# ---------------------------------------------------------------------------

_AIC_FIELDS = "id,title,artist_title,date_display,image_id,medium_display"

def _aic_summary(item: dict[str, Any], iiif_url: str | None = None) -> dict[str, Any]:
    """Resume uma obra do AIC num dicionário estável."""
    image_id = _str(item.get("image_id"))
    image = None
    if image_id and iiif_url:
        image = f"{iiif_url.rstrip('/')}/{image_id}/full/843,/0/default.jpg"
    return {
        "id": _int(item.get("id")),
        "titulo": _str(item.get("title")),
        "artista": _str(item.get("artist_title")),
        "data": _str(item.get("date_display")),
        "meio": _str(item.get("medium_display")),
        "imagem": image,
    }


def osint_culture_aic_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca obras no Art Institute of Chicago por termo.

    Devolve ``{"source", "ok", "total", "obras": [...]}`` com id, título,
    artista e data.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"q": term, "limit": str(count), "fields": _AIC_FIELDS}
    url = "https://api.artic.edu/api/v1/artworks/search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "aic", AIC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "aic", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("aic", "o AIC devolveu um JSON inesperado", result)
    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    iiif_url = _str(config.get("iiif_url"))
    items = _list(data.get("data"))
    pagination = data.get("pagination") if isinstance(data.get("pagination"), dict) else {}
    out = {
        "source": "aic",
        "ok": True,
        "total": _int(pagination.get("total")),
        "obras": [_aic_summary(i, iiif_url) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


def osint_culture_aic_artwork(
    artwork_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha uma obra do AIC por ID (registro + URL IIIF).

    Devolve ``{"source", "ok", "obra": {...}}`` com título, artista, data e
    imagem IIIF.
    """
    aid = _require_id(artwork_id, "artwork_id")
    params = {"fields": _AIC_FIELDS}
    url = f"https://api.artic.edu/api/v1/artworks/{aid}?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "aic", AIC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "aic", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("aic", "o AIC devolveu um JSON inesperado", result)
    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    iiif_url = _str(config.get("iiif_url"))
    item = data.get("data") if isinstance(data.get("data"), dict) else {}
    out = {"source": "aic", "ok": True, "obra": _aic_summary(item, iiif_url)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. Cleveland Museum of Art — obras CC0 (sem chave)
# ---------------------------------------------------------------------------

def osint_culture_cleveland_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca obras CC0 no Cleveland Museum of Art por termo.

    Devolve ``{"source", "ok", "total", "obras": [...]}`` com id, título,
    artista e data.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"q": term, "limit": str(count), "has_image": "1"}
    url = "https://openaccess-api.clevelandart.org/api/artworks/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "cleveland", CLEVELAND_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "cleveland", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("cleveland", "o Cleveland devolveu um JSON inesperado", result)
    items = _list(data.get("data"))
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    obras = []
    for item in items:
        if not isinstance(item, dict):
            continue
        creators = _list(item.get("creators"))
        artist = None
        if creators and isinstance(creators[0], dict):
            artist = _str(creators[0].get("description"))
        images = item.get("images") if isinstance(item.get("images"), dict) else {}
        web = images.get("web") if isinstance(images.get("web"), dict) else {}
        obras.append({
            "id": _int(item.get("id")),
            "titulo": _str(item.get("title")),
            "artista": artist,
            "data": _str(item.get("creation_date")),
            "imagem": _str(web.get("url")),
        })
    out = {
        "source": "cleveland",
        "ok": True,
        "total": _int(info.get("total")),
        "obras": obras,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. Rijksmuseum — acervo (sem chave)
# ---------------------------------------------------------------------------

def osint_culture_rijksmuseum_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no acervo do Rijksmuseum por termo.

    Devolve ``{"source", "ok", "total", "obras": [...]}`` com id, título,
    artista e data.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"q": term, "ps": str(count)}
    url = "https://www.rijksmuseum.nl/api/en/collection?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "rijksmuseum", RIJKSMUSEUM_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "rijksmuseum", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("rijksmuseum", "o Rijksmuseum devolveu um JSON inesperado", result)
    items = _list(data.get("artObjects"))
    obras = []
    for item in items:
        if not isinstance(item, dict):
            continue
        image = item.get("webImage") if isinstance(item.get("webImage"), dict) else {}
        obras.append({
            "id": _str(item.get("objectNumber")),
            "titulo": _str(item.get("title")),
            "artista": _str(item.get("principalOrFirstMaker")),
            "data": _str(item.get("longTitle")),
            "imagem": _str(image.get("url")),
        })
    out = {
        "source": "rijksmuseum",
        "ok": True,
        "total": _int(data.get("count")),
        "obras": obras,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. Wikimedia Commons — mídias livres (sem chave)
# ---------------------------------------------------------------------------

def osint_culture_commons_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca mídias livres no Wikimedia Commons por termo.

    Devolve ``{"source", "ok", "midias": [...]}`` com título, URL e licença.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {
        "action": "query",
        "generator": "search",
        "gsrsearch": term,
        "gsrnamespace": "6",
        "gsrlimit": str(count),
        "prop": "imageinfo",
        "iiprop": "url|extmetadata",
        "format": "json",
    }
    url = "https://commons.wikimedia.org/w/api.php?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "commons", COMMONS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "commons", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("commons", "o Commons devolveu um JSON inesperado", result)
    query = data.get("query") if isinstance(data.get("query"), dict) else {}
    pages = query.get("pages") if isinstance(query.get("pages"), dict) else {}
    midias = []
    for page in pages.values():
        if not isinstance(page, dict):
            continue
        infos = _list(page.get("imageinfo"))
        info = infos[0] if infos and isinstance(infos[0], dict) else {}
        meta = info.get("extmetadata") if isinstance(info.get("extmetadata"), dict) else {}
        license_cell = meta.get("LicenseShortName") if isinstance(meta.get("LicenseShortName"), dict) else {}
        midias.append({
            "titulo": _str(page.get("title")),
            "url": _str(info.get("url")),
            "licenca": _str(license_cell.get("value")),
        })
    out = {"source": "commons", "ok": True, "midias": midias}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. TVMaze — séries de TV (sem chave)
# ---------------------------------------------------------------------------

def _tvmaze_show_summary(show: dict[str, Any]) -> dict[str, Any]:
    """Resume uma série do TVMaze num dicionário estável."""
    network = show.get("network") if isinstance(show.get("network"), dict) else {}
    web_channel = show.get("webChannel") if isinstance(show.get("webChannel"), dict) else {}
    rating = show.get("rating") if isinstance(show.get("rating"), dict) else {}
    return {
        "id": _int(show.get("id")),
        "nome": _str(show.get("name")),
        "status": _str(show.get("status")),
        "emissora": _str(network.get("name")) or _str(web_channel.get("name")),
        "estreia": _str(show.get("premiered")),
        "generos": [g for g in (_str(x) for x in _list(show.get("genres"))) if g],
        "nota": _float(rating.get("average")),
    }


def osint_culture_tvmaze_search(
    nome: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca séries de TV por nome (TVMaze).

    Devolve ``{"source", "ok", "series": [...]}`` com id, nome, status,
    emissora e estreia.
    """
    term = _require_text(nome, "nome")
    params = {"q": term}
    url = "https://api.tvmaze.com/search/shows?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tvmaze", TVMAZE_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "tvmaze", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("tvmaze", "o TVMaze devolveu um JSON inesperado", result)
    series = [
        _tvmaze_show_summary(item.get("show"))
        for item in data
        if isinstance(item, dict) and isinstance(item.get("show"), dict)
    ]
    out = {"source": "tvmaze", "ok": True, "series": series}
    return _with_rate_limit(out, result)


def osint_culture_tvmaze_show(
    show_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha uma série por ID, com episódios e elenco (TVMaze).

    Devolve ``{"source", "ok", "serie": {...}}`` com nome, status, episódios
    e elenco.
    """
    sid = _require_id(show_id, "show_id")
    params = {"embed[]": ["episodes", "cast"]}
    url = f"https://api.tvmaze.com/shows/{sid}?" + urlencode(params, doseq=True)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tvmaze", TVMAZE_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "tvmaze", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("tvmaze", "o TVMaze devolveu um JSON inesperado", result)
    embedded = data.get("_embedded") if isinstance(data.get("_embedded"), dict) else {}
    episodes = _list(embedded.get("episodes"))
    cast = _list(embedded.get("cast"))
    serie = _tvmaze_show_summary(data)
    serie["episodios"] = [
        {
            "nome": _str(e.get("name")),
            "temporada": _int(e.get("season")),
            "episodio": _int(e.get("number")),
            "data": _str(e.get("airdate")),
        }
        for e in episodes if isinstance(e, dict)
    ]
    elenco = []
    for member in cast:
        if not isinstance(member, dict):
            continue
        person = member.get("person") if isinstance(member.get("person"), dict) else {}
        character = member.get("character") if isinstance(member.get("character"), dict) else {}
        elenco.append({
            "pessoa": _str(person.get("name")),
            "personagem": _str(character.get("name")),
        })
    serie["elenco"] = elenco
    out = {"source": "tvmaze", "ok": True, "serie": serie}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. AniList — anime e mangá via GraphQL (sem chave; fonte primária)
# ---------------------------------------------------------------------------

_ANILIST_SEARCH_QUERY = """
query ($search: String, $page: Int, $perPage: Int) {
  Page(page: $page, perPage: $perPage) {
    pageInfo { total }
    media(search: $search) {
      id
      type
      title { romaji english native }
      averageScore
      startDate { year }
      episodes
      chapters
    }
  }
}
"""

_ANILIST_MEDIA_QUERY = """
query ($id: Int) {
  Media(id: $id) {
    id
    type
    title { romaji english native }
    averageScore
    startDate { year }
    description
    studios { nodes { name } }
    characters { nodes { name { full } } }
  }
}
"""


def _anilist_post(
    fetcher: Callable[..., FetchResult],
    query: str,
    variables: dict[str, Any],
) -> tuple[dict[str, Any] | None, FetchResult | None, dict[str, Any] | None]:
    """POST GraphQL no AniList; devolve (data, resultado, erro)."""
    body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    data, result, error = _fetch_json(
        fetcher, "https://graphql.anilist.co", "anilist", ANILIST_HOST,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if error is not None or result is None:
        return None, None, error
    if not isinstance(data, dict):
        return None, None, _fail("anilist", "o AniList devolveu um JSON inesperado", result)
    errors = _list(data.get("errors"))
    if errors:
        detail = "; ".join(_str(e.get("message")) or "erro" for e in errors if isinstance(e, dict))
        return None, None, _fail("anilist", f"o AniList devolveu um erro: {detail}", result)
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    return inner, result, None


def _anilist_title(title: dict[str, Any]) -> str | None:
    """Título preferido de uma mídia do AniList (romaji, inglês ou nativo)."""
    return _str(title.get("romaji")) or _str(title.get("english")) or _str(title.get("native"))


def _anilist_media_summary(media: dict[str, Any]) -> dict[str, Any]:
    """Resume uma mídia do AniList num dicionário estável."""
    title = media.get("title") if isinstance(media.get("title"), dict) else {}
    start = media.get("startDate") if isinstance(media.get("startDate"), dict) else {}
    return {
        "id": _int(media.get("id")),
        "titulo": _anilist_title(title),
        "tipo": _str(media.get("type")),
        "nota": _float(media.get("averageScore")),
        "ano": _int(start.get("year")),
        "episodios": _int(media.get("episodes")),
        "capitulos": _int(media.get("chapters")),
    }


def osint_culture_anilist_search(
    titulo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca anime/mangá por título (AniList, GraphQL).

    Devolve ``{"source", "ok", "total", "midias": [...]}`` com id, título,
    tipo, nota e ano.
    """
    term = _require_text(titulo, "titulo")
    count = _require_limit(limit)
    data, result, error = _anilist_post(
        _resolve_fetcher(fetcher), _ANILIST_SEARCH_QUERY,
        {"search": term, "page": 1, "perPage": count},
    )
    if error is not None or result is None or data is None:
        return error or {"source": "anilist", "ok": False, "error": "erro desconhecido"}
    page = data.get("Page") if isinstance(data.get("Page"), dict) else {}
    info = page.get("pageInfo") if isinstance(page.get("pageInfo"), dict) else {}
    media = _list(page.get("media"))
    out = {
        "source": "anilist",
        "ok": True,
        "total": _int(info.get("total")),
        "midias": [_anilist_media_summary(m) for m in media if isinstance(m, dict)],
    }
    return _with_rate_limit(out, result)


def osint_culture_anilist_media(
    media_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha anime/mangá por ID, com estúdios e personagens (AniList).

    Devolve ``{"source", "ok", "midia": {...}}`` com título, tipo, nota,
    estúdios e personagens.
    """
    mid = _require_id(media_id, "media_id")
    data, result, error = _anilist_post(
        _resolve_fetcher(fetcher), _ANILIST_MEDIA_QUERY, {"id": mid},
    )
    if error is not None or result is None or data is None:
        return error or {"source": "anilist", "ok": False, "error": "erro desconhecido"}
    media = data.get("Media") if isinstance(data.get("Media"), dict) else None
    if media is None:
        return _fail("anilist", "mídia não encontrada no AniList", result)
    summary = _anilist_media_summary(media)
    studios = media.get("studios") if isinstance(media.get("studios"), dict) else {}
    summary["estudios"] = [
        _str(s.get("name")) for s in _list(studios.get("nodes"))
        if isinstance(s, dict) and _str(s.get("name"))
    ]
    characters = media.get("characters") if isinstance(media.get("characters"), dict) else {}
    people = []
    for node in _list(characters.get("nodes")):
        if not isinstance(node, dict):
            continue
        name = node.get("name") if isinstance(node.get("name"), dict) else {}
        full = _str(name.get("full"))
        if full:
            people.append(full)
    summary["personagens"] = people
    summary["descricao"] = _str(media.get("description"))
    out = {"source": "anilist", "ok": True, "midia": summary}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 8. Jikan — anime no MyAnimeList (não oficial; fallback instável)
# ---------------------------------------------------------------------------

def osint_culture_jikan_anime_search(
    titulo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca anime no MyAnimeList via Jikan (fallback do AniList).

    O Jikan é instável (fora do ar no teste de out/2026); prefira o AniList.
    Devolve ``{"source", "ok", "total", "animes": [...]}`` com id, título,
    nota e ano.
    """
    term = _require_text(titulo, "titulo")
    count = _require_limit(limit)
    params = {"q": term, "limit": str(count)}
    url = "https://api.jikan.moe/v4/anime?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "jikan", JIKAN_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "jikan", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("jikan", "o Jikan devolveu um JSON inesperado", result)
    pagination = data.get("pagination") if isinstance(data.get("pagination"), dict) else {}
    items = _list(data.get("data"))
    animes = []
    for item in items:
        if not isinstance(item, dict):
            continue
        aired = item.get("aired") if isinstance(item.get("aired"), dict) else {}
        year = None
        if isinstance(aired.get("from"), str):
            match = re.match(r"(\d{4})", aired["from"])
            year = _int(match.group(1)) if match else None
        animes.append({
            "id": _int(item.get("mal_id")),
            "titulo": _str(item.get("title")),
            "nota": _float(item.get("score")),
            "ano": year or _int(item.get("year")),
            "episodios": _int(item.get("episodes")),
            "url": _str(item.get("url")),
        })
    out = {
        "source": "jikan",
        "ok": True,
        "total": _int(pagination.get("items", {}).get("total")) if isinstance(pagination.get("items"), dict) else None,
        "animes": animes,
    }
    return _with_rate_limit(out, result)
