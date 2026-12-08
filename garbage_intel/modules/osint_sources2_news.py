"""Conectores OSINT de notícias (área 19.7 da expansão OSINT).

Segunda onda da expansão OSINT. Cobre busca e leitura de notícias em
cinco fontes: The Guardian Open Platform (arquivo desde 1999, com texto
integral), NewsData.io (100k+ fontes, 206 países, 90 idiomas), Currents
API (notícias globais por termo, país e idioma), World News API
(notícias globais com análise de sentimento) e Spaceflight News API
(voos espaciais e lançamentos, sem chave).

Limitação LGPD: notícias publicadas são dados públicos por desenho —
qualquer pessoa pode ler o que foi publicado. Mesmo assim, uma notícia
pode citar ou identificar uma pessoa: nunca cruze o conteúdo com dados
restritos, não use para construir perfil de pessoa sem finalidade
legítima e respeite os termos de cada fonte (o Guardian exige uso não
comercial no plano grátis; Currents exige atribuição e link ao
publicador original). Nenhuma função aqui acessa conta de usuário ou
serviço autenticado além da chave de API; chaves, quando necessárias,
vêm de variáveis de ambiente e nunca são fixadas no código.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (consulta vazia, limite fora do
intervalo, data fora do formato, código de idioma/país inválido)
levanta ``ValidationError``.

Incerteza de endpoint: a busca na web confirmou os caminhos da
NewsData.io (``/api/1/news``, ``/api/1/latest``, ``/api/1/sources``),
da Currents API (``/v1/search``, ``/v1/latest-news``, autenticação por
cabeçalho ``Authorization``), da World News API (``/search-news``,
``/top-news``, ``/retrieve-news``, chave no cabeçalho ``x-api-key``) e
da Spaceflight News API v4 (``/v4/articles/``, ``/v4/blogs/``,
``/v4/reports/``). O Guardian não pôde ser reconfirmado por busca na
web nesta sessão (a busca expirou); os caminhos usados
(``/search``, ``/sections`` e ``/{id}`` com ``api-key`` na query e
``show-fields``) são os documentados em
open-platform.theguardian.com e o host é o do relatório de fontes
OSINT. Se um endpoint mudar, a função devolve ``ok: False`` com o HTTP
recebido, sem levantar exceção.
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
    # The Guardian Open Platform
    "guardian_search",
    "guardian_article",
    "guardian_sections",
    # NewsData.io
    "newsdata_search",
    "newsdata_latest",
    "newsdata_sources",
    # Currents API
    "currents_search",
    "currents_latest",
    # World News API
    "worldnews_search",
    "worldnews_top",
    "worldnews_retrieve",
    # Spaceflight News API
    "spaceflight_articles",
    "spaceflight_blogs",
    "spaceflight_reports",
    "spaceflight_article",
]

SOURCES: dict[str, dict[str, Any]] = {
    "guardian": {
        "name": "The Guardian Open Platform",
        "url": "https://open-platform.theguardian.com",
        "needs_key": True,
        "free_tier": "chave grátis, 500 req/dia, uso não comercial",
        "functions": ["guardian_search", "guardian_article", "guardian_sections"],
    },
    "newsdata": {
        "name": "NewsData.io",
        "url": "https://newsdata.io",
        "needs_key": True,
        "free_tier": "chave grátis, 200 créditos/dia",
        "functions": ["newsdata_search", "newsdata_latest", "newsdata_sources"],
    },
    "currents": {
        "name": "Currents API",
        "url": "https://currentsapi.services",
        "needs_key": True,
        "free_tier": "chave grátis, 250 req/dia (20 artigos/req)",
        "functions": ["currents_search", "currents_latest"],
    },
    "worldnews": {
        "name": "World News API",
        "url": "https://worldnewsapi.com",
        "needs_key": True,
        "free_tier": "chave grátis, 50 pontos/dia",
        "functions": ["worldnews_search", "worldnews_top", "worldnews_retrieve"],
    },
    "spaceflight": {
        "name": "Spaceflight News API",
        "url": "https://spaceflightnewsapi.net",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "spaceflight_articles",
            "spaceflight_blogs",
            "spaceflight_reports",
            "spaceflight_article",
        ],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_GUARDIAN_API = "https://content.guardianapis.com"
_GUARDIAN_HOST = ("content.guardianapis.com",)
_NEWSDATA_API = "https://newsdata.io/api/1"
_NEWSDATA_HOST = ("newsdata.io",)
_CURRENTS_API = "https://api.currentsapi.services/v1"
_CURRENTS_HOST = ("api.currentsapi.services",)
_WORLDNEWS_API = "https://api.worldnewsapi.com"
_WORLDNEWS_HOST = ("api.worldnewsapi.com",)
_SPACEFLIGHT_API = "https://api.spaceflightnewsapi.net/v4"
_SPACEFLIGHT_HOST = ("api.spaceflightnewsapi.net",)

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_CODE_RE = re.compile(r"\A[a-zA-Z]{2}\Z")
_ID_RE = re.compile(r"\A[0-9a-zA-Z][0-9a-zA-Z\-_/]*\Z")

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


def _require_date(value: Any, name: str) -> str:
    """Exige data ``AAAA-MM-DD``; levanta ``ValidationError`` caso contrário."""
    text = _require_text(value, name)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{name} deve estar no formato AAAA-MM-DD: {text}")
    return text


def _require_code(value: Any, name: str) -> str:
    """Exige código de 2 letras (idioma ou país ISO); levanta ``ValidationError``."""
    text = _require_text(value, name)
    if not _CODE_RE.match(text):
        raise ValidationError(f"{name} deve ser um código de 2 letras: {text}")
    return text.lower()


def _require_id(value: Any, name: str) -> str:
    """Exige identificador alfanumérico com ``-``, ``_`` ou ``/``."""
    text = _require_text(value, name)
    if not _ID_RE.match(text):
        raise ValidationError(f"{name} tem formato inválido: {text}")
    return text


def _require_int_list(value: Any, name: str) -> list[int]:
    """Exige lista não vazia de inteiros (ou string ``'1,2,3'``)."""
    if isinstance(value, str):
        parts = [part.strip() for part in value.split(",") if part.strip()]
        if not parts:
            raise ValidationError(f"{name} deve ter ao menos um id")
        try:
            return [int(part) for part in parts]
        except ValueError:
            raise ValidationError(f"{name} deve conter só números inteiros") from None
    if isinstance(value, (list, tuple)) and value:
        if all(isinstance(item, int) and not isinstance(item, bool) for item in value):
            return list(value)
        raise ValidationError(f"{name} deve conter só números inteiros")
    raise ValidationError(f"{name} deve ser uma lista de inteiros ou string '1,2,3'")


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


def _query(params: dict[str, Any]) -> str:
    """Monta query string a partir de pares nome/valor (ignora ``None``)."""
    parts = []
    for name, value in params.items():
        if value is None:
            continue
        parts.append(f"{name}={quote(str(value), safe='')}")
    return "&".join(parts)


def _as_str(value: Any) -> str | None:
    """Converte para str quando for str; ``None`` caso contrário."""
    return value if isinstance(value, str) else None

# ---------------------------------------------------------------------------
# The Guardian Open Platform
# ---------------------------------------------------------------------------

def _guardian_articles(items: Any) -> list[dict[str, Any]]:
    """Normaliza a lista de resultados do Guardian para artigos."""
    articles = []
    if not isinstance(items, list):
        return articles
    for item in items:
        if not isinstance(item, dict):
            continue
        fields = item.get("fields") if isinstance(item.get("fields"), dict) else {}
        articles.append({
            "id": item.get("id"),
            "title": fields.get("headline") or item.get("webTitle"),
            "section": item.get("sectionName"),
            "section_id": item.get("sectionId"),
            "url": item.get("webUrl"),
            "published_at": item.get("webPublicationDate"),
            "author": fields.get("byline"),
            "summary": fields.get("trailText"),
            "body_text": fields.get("bodyText"),
        })
    return articles


def _guardian_query(path: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API do Guardian; retorna (response, erro)."""
    key = _api_key("GUARDIAN_API_KEY")
    if key is None:
        return None, _missing_key("guardian", "GUARDIAN_API_KEY")
    query = _query({**params, "api-key": key})
    url = f"{_GUARDIAN_API}{path}?{query}"
    data, err = _fetch_json("guardian", url, _GUARDIAN_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("guardian", "recurso não encontrado no Guardian (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict) or not isinstance(data.get("response"), dict):
        return None, _fail("guardian", "resposta inesperada do Guardian")
    response = data["response"]
    if response.get("status") != "ok":
        return None, _fail(
            "guardian",
            f"Guardian respondeu: {response.get('message') or 'erro da API'}",
        )
    return response, None


def guardian_search(query: str, limit: int = 10, section: str | None = None,
                    from_date: str | None = None, to_date: str | None = None,
                    order_by: str = "newest") -> dict[str, Any]:
    """Busca no arquivo do Guardian, desde 1999 (Open Platform, 500 req/dia).

    Retorna até ``limit`` artigos (1..50) com título, seção, URL, data,
    autor e resumo. ``order_by`` aceita ``newest``, ``oldest`` ou
    ``relevance``; ``from_date``/``to_date`` usam o formato AAAA-MM-DD.
    Levanta ``ValidationError`` para consulta vazia, limite fora de 1..50,
    data fora do formato ou ordem desconhecida.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit, high=50)
    order = _require_text(order_by, "order_by").lower()
    if order not in ("newest", "oldest", "relevance"):
        raise ValidationError(
            f"order_by desconhecido: {order} (opções: newest, oldest, relevance)"
        )
    params: dict[str, Any] = {
        "q": text,
        "page-size": limit,
        "order-by": order,
        "show-fields": "headline,trailText,byline",
    }
    if section is not None:
        params["section"] = _require_text(section, "section")
    if from_date is not None:
        params["from-date"] = _require_date(from_date, "from_date")
    if to_date is not None:
        params["to-date"] = _require_date(to_date, "to_date")
    response, err = _guardian_query("/search", params)
    if err is not None:
        return err
    return _ok("guardian", query=text, total=response.get("total"),
               articles=_guardian_articles(response.get("results")))


def guardian_article(article_id: str) -> dict[str, Any]:
    """Artigo do Guardian por id, com texto integral (Open Platform).

    ``article_id`` é o id da API (ex.: ``world/2024/jan/01/exemplo``),
    o mesmo devolvido no campo ``id`` de :func:`guardian_search`.
    Artigo inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para id vazio ou fora do formato.
    """
    value = _require_id(article_id, "article_id")
    response, err = _guardian_query(
        f"/{quote(value, safe='/')}",
        {"show-fields": "headline,trailText,byline,bodyText"},
    )
    if err is not None:
        return err
    content = response.get("content")
    if not isinstance(content, dict):
        return _ok("guardian", article_id=value, found=False)
    articles = _guardian_articles([content])
    out = _ok("guardian", article_id=value, found=True)
    if articles:
        out.update(articles[0])
    return out


def guardian_sections() -> dict[str, Any]:
    """Seções do Guardian (editorias) disponíveis na Open Platform.

    Retorna id e nome de cada seção; útil para descobrir o valor de
    ``section`` de :func:`guardian_search`.
    """
    response, err = _guardian_query("/sections", {})
    if err is not None:
        return err
    sections = []
    results = response.get("results")
    if isinstance(results, list):
        for item in results:
            if not isinstance(item, dict):
                continue
            sections.append({"id": item.get("id"), "name": item.get("webTitle")})
    return _ok("guardian", sections=sections)


# ---------------------------------------------------------------------------
# NewsData.io
# ---------------------------------------------------------------------------

def _newsdata_articles(items: Any) -> list[dict[str, Any]]:
    """Normaliza a lista de resultados da NewsData.io para artigos."""
    articles = []
    if not isinstance(items, list):
        return articles
    for item in items:
        if not isinstance(item, dict):
            continue
        articles.append({
            "article_id": item.get("article_id"),
            "title": item.get("title"),
            "url": item.get("link"),
            "source_id": item.get("source_id"),
            "source_name": item.get("source_name"),
            "source_url": item.get("source_url"),
            "published_at": item.get("pubDate"),
            "author": item.get("creator"),
            "summary": item.get("description"),
            "language": item.get("language"),
            "country": item.get("country"),
            "category": item.get("category"),
            "sentiment": item.get("sentiment"),
            "keywords": item.get("keywords"),
            "image_url": item.get("image_url"),
        })
    return articles


def _newsdata_query(path: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API v1 da NewsData.io; retorna (dados, erro)."""
    key = _api_key("NEWSDATA_API_KEY")
    if key is None:
        return None, _missing_key("newsdata", "NEWSDATA_API_KEY")
    query = _query({**params, "apikey": key})
    url = f"{_NEWSDATA_API}{path}?{query}"
    data, err = _fetch_json("newsdata", url, _NEWSDATA_HOST)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("newsdata", "resposta inesperada da NewsData.io")
    if data.get("status") != "success":
        results = data.get("results")
        message = None
        if isinstance(results, dict):
            message = results.get("message")
        return None, _fail(
            "newsdata", f"NewsData.io respondeu: {message or 'erro da API'}",
        )
    return data, None


def newsdata_search(query: str, limit: int = 10, language: str | None = None,
                    country: str | None = None,
                    category: str | None = None) -> dict[str, Any]:
    """Busca notícias por termo na NewsData.io (200 créditos/dia).

    Retorna até ``limit`` artigos (1..10; a página da API tem 10
    resultados). Filtros opcionais: ``language`` e ``country`` (códigos
    ISO de 2 letras) e ``category`` (ex.: ``top``, ``business``,
    ``technology``, ``sports``). Levanta ``ValidationError`` para
    consulta vazia, limite fora de 1..10 ou código inválido.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit, high=10)
    params: dict[str, Any] = {"q": text}
    if language is not None:
        params["language"] = _require_code(language, "language")
    if country is not None:
        params["country"] = _require_code(country, "country")
    if category is not None:
        params["category"] = _require_text(category, "category")
    data, err = _newsdata_query("/news", params)
    if err is not None:
        return err
    articles = _newsdata_articles(data.get("results"))[:limit]
    return _ok("newsdata", query=text, total_results=data.get("totalResults"),
               next_page=data.get("nextPage"), articles=articles)


def newsdata_latest(limit: int = 10, language: str | None = None,
                    country: str | None = None,
                    category: str | None = None) -> dict[str, Any]:
    """Últimas notícias da NewsData.io (últimas 48h, 200 créditos/dia).

    Retorna até ``limit`` artigos (1..10), mais recentes primeiro, com
    os mesmos filtros opcionais de :func:`newsdata_search`. Levanta
    ``ValidationError`` para limite fora de 1..10 ou código inválido.
    """
    limit = _require_limit(limit, high=10)
    params: dict[str, Any] = {}
    if language is not None:
        params["language"] = _require_code(language, "language")
    if country is not None:
        params["country"] = _require_code(country, "country")
    if category is not None:
        params["category"] = _require_text(category, "category")
    data, err = _newsdata_query("/latest", params)
    if err is not None:
        return err
    articles = _newsdata_articles(data.get("results"))[:limit]
    return _ok("newsdata", total_results=data.get("totalResults"),
               next_page=data.get("nextPage"), articles=articles)


def newsdata_sources(language: str | None = None, country: str | None = None,
                     category: str | None = None) -> dict[str, Any]:
    """Diretório de fontes da NewsData.io (100k+ fontes).

    Retorna id, nome, URL, idioma, país e categoria de cada fonte
    cadastrada, com os filtros opcionais de idioma, país e categoria.
    Levanta ``ValidationError`` para código inválido.
    """
    params: dict[str, Any] = {}
    if language is not None:
        params["language"] = _require_code(language, "language")
    if country is not None:
        params["country"] = _require_code(country, "country")
    if category is not None:
        params["category"] = _require_text(category, "category")
    data, err = _newsdata_query("/sources", params)
    if err is not None:
        return err
    sources = []
    results = data.get("results")
    if isinstance(results, list):
        for item in results:
            if not isinstance(item, dict):
                continue
            sources.append({
                "source_id": item.get("id"),
                "name": item.get("name"),
                "url": item.get("url"),
                "language": item.get("language"),
                "country": item.get("country"),
                "category": item.get("category"),
                "priority": item.get("priority"),
            })
    return _ok("newsdata", total_results=data.get("totalResults"), sources=sources)

# ---------------------------------------------------------------------------
# Currents API
# ---------------------------------------------------------------------------

def _currents_articles(items: Any) -> list[dict[str, Any]]:
    """Normaliza a lista de resultados da Currents API para artigos."""
    articles = []
    if not isinstance(items, list):
        return articles
    for item in items:
        if not isinstance(item, dict):
            continue
        articles.append({
            "id": item.get("id"),
            "title": item.get("title"),
            "url": item.get("url"),
            "author": item.get("author"),
            "summary": item.get("description"),
            "language": item.get("language"),
            "category": item.get("category"),
            "published_at": item.get("published"),
            "image_url": item.get("image"),
        })
    return articles


def _currents_query(path: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API v1 da Currents; retorna (dados, erro).

    A chave vai no cabeçalho ``Authorization: Bearer <chave>``, como nos
    exemplos oficiais (cURL) da documentação.
    """
    key = _api_key("CURRENTS_API_KEY")
    if key is None:
        return None, _missing_key("currents", "CURRENTS_API_KEY")
    query = _query(params)
    url = f"{_CURRENTS_API}{path}?{query}" if query else f"{_CURRENTS_API}{path}"
    data, err = _fetch_json("currents", url, _CURRENTS_HOST,
                            headers={"Authorization": f"Bearer {key}"})
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("currents", "resposta inesperada da Currents API")
    if data.get("status") != "ok":
        return None, _fail(
            "currents", f"Currents API respondeu: {data.get('message') or 'erro da API'}",
        )
    return data, None


def currents_search(keywords: str, limit: int = 10, language: str = "en",
                    country: str | None = None,
                    category: str | None = None) -> dict[str, Any]:
    """Busca notícias por termo na Currents API (250 req/dia grátis).

    Retorna até ``limit`` artigos (1..20; o plano grátis limita a página
    a 20). O plano grátis só cobre os últimos 30 dias. Filtros
    opcionais: ``language`` (padrão ``en``), ``country`` e ``category``.
    Levanta ``ValidationError`` para termo vazio, limite fora de 1..20
    ou código inválido.
    """
    text = _require_text(keywords, "keywords")
    limit = _require_limit(limit, high=20)
    params: dict[str, Any] = {
        "keywords": text,
        "language": _require_code(language, "language"),
        "page_size": limit,
    }
    if country is not None:
        params["country"] = _require_code(country, "country")
    if category is not None:
        params["category"] = _require_text(category, "category")
    data, err = _currents_query("/search", params)
    if err is not None:
        return err
    return _ok("currents", keywords=text, total=data.get("total"),
               articles=_currents_articles(data.get("news")))


def currents_latest(limit: int = 10, language: str = "en",
                    country: str | None = None,
                    category: str | None = None) -> dict[str, Any]:
    """Últimas notícias da Currents API (250 req/dia grátis).

    Retorna até ``limit`` artigos (1..20), mais recentes primeiro, com
    os mesmos filtros opcionais de :func:`currents_search`. Levanta
    ``ValidationError`` para limite fora de 1..20 ou código inválido.
    """
    limit = _require_limit(limit, high=20)
    params: dict[str, Any] = {
        "language": _require_code(language, "language"),
        "page_size": limit,
    }
    if country is not None:
        params["country"] = _require_code(country, "country")
    if category is not None:
        params["category"] = _require_text(category, "category")
    data, err = _currents_query("/latest-news", params)
    if err is not None:
        return err
    return _ok("currents", total=data.get("total"),
               articles=_currents_articles(data.get("news")))


# ---------------------------------------------------------------------------
# World News API
# ---------------------------------------------------------------------------

def _worldnews_articles(items: Any) -> list[dict[str, Any]]:
    """Normaliza a lista de resultados da World News API para artigos."""
    articles = []
    if not isinstance(items, list):
        return articles
    for item in items:
        if not isinstance(item, dict):
            continue
        articles.append({
            "id": item.get("id"),
            "title": item.get("title"),
            "text": item.get("text"),
            "summary": item.get("summary"),
            "url": item.get("url"),
            "author": item.get("author"),
            "image_url": item.get("image"),
            "video": item.get("video"),
            "published_at": item.get("publish_date"),
            "language": item.get("language"),
            "source_country": item.get("source_country"),
            "sentiment": item.get("sentiment"),
        })
    return articles


def _worldnews_query(path: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a World News API; retorna (dados, erro).

    A chave vai no cabeçalho ``x-api-key``, como recomenda a
    documentação oficial (a chave na URL vazaria em logs e histórico).
    """
    key = _api_key("WORLD_NEWS_API_KEY")
    if key is None:
        return None, _missing_key("worldnews", "WORLD_NEWS_API_KEY")
    query = _query(params)
    url = f"{_WORLDNEWS_API}{path}?{query}" if query else f"{_WORLDNEWS_API}{path}"
    data, err = _fetch_json("worldnews", url, _WORLDNEWS_HOST,
                            headers={"x-api-key": key})
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("worldnews", "resposta inesperada da World News API")
    return data, None


def worldnews_search(text: str, limit: int = 10, language: str = "en",
                     earliest_publish_date: str | None = None,
                     source_country: str | None = None) -> dict[str, Any]:
    """Busca notícias por texto na World News API (50 pontos/dia grátis).

    Retorna até ``limit`` artigos (1..100) com título, resumo, texto,
    sentimento e URL. Cada chamada custa 1 ponto + 0,01 por artigo, então
    prefira ``limit`` pequeno no plano grátis. ``text`` aceita operadores
    (``OR`` maiúsculo, ``-`` para excluir, aspas para frase exata) e tem
    de 3 a 100 caracteres. ``earliest_publish_date`` usa AAAA-MM-DD.
    Levanta ``ValidationError`` para texto fora de 3..100 caracteres,
    limite fora de 1..100, data fora do formato ou código inválido.
    """
    value = _require_text(text, "text")
    if not 3 <= len(value) <= 100:
        raise ValidationError("text deve ter entre 3 e 100 caracteres")
    limit = _require_limit(limit)
    params: dict[str, Any] = {
        "text": value,
        "language": _require_code(language, "language"),
        "number": limit,
    }
    if earliest_publish_date is not None:
        params["earliest-publish-date"] = _require_date(
            earliest_publish_date, "earliest_publish_date"
        )
    if source_country is not None:
        params["source-country"] = _require_code(source_country, "source_country")
    data, err = _worldnews_query("/search-news", params)
    if err is not None:
        return err
    return _ok("worldnews", text=value, available=data.get("available"),
               articles=_worldnews_articles(data.get("news")))


def worldnews_top(source_country: str, limit: int = 10, language: str = "en",
                  date: str | None = None) -> dict[str, Any]:
    """Principais notícias do dia por país na World News API (50 pontos/dia).

    ``source_country`` é o código ISO de 2 letras do país (ex.: ``br``,
    ``us``). ``date`` usa AAAA-MM-DD (padrão: hoje). Retorna até
    ``limit`` artigos (1..100). Levanta ``ValidationError`` para país
    inválido, limite fora de 1..100 ou data fora do formato.
    """
    country = _require_code(source_country, "source_country")
    limit = _require_limit(limit)
    params: dict[str, Any] = {
        "source-country": country,
        "language": _require_code(language, "language"),
        "number": limit,
    }
    if date is not None:
        params["date"] = _require_date(date, "date")
    data, err = _worldnews_query("/top-news", params)
    if err is not None:
        return err
    return _ok("worldnews", source_country=country,
               top_news_date=data.get("top_news_date"),
               articles=_worldnews_articles(data.get("top_news")))


def worldnews_retrieve(ids: Any) -> dict[str, Any]:
    """Texto integral de artigos da World News API por id (50 pontos/dia).

    ``ids`` aceita lista de inteiros ou string ``"1,2,3"``. Cada artigo
    custa 0,1 ponto. Retorna os artigos com o campo ``text`` completo.
    Levanta ``ValidationError`` para lista vazia ou id não inteiro.
    """
    values = _require_int_list(ids, "ids")
    query = _query({"ids": ",".join(str(value) for value in values)})
    data, err = _worldnews_query(f"/retrieve-news?{query}", {})
    if err is not None:
        return err
    return _ok("worldnews", ids=values,
               articles=_worldnews_articles(data.get("news")))


# ---------------------------------------------------------------------------
# Spaceflight News API (sem chave)
# ---------------------------------------------------------------------------

def _spaceflight_items(items: Any) -> list[dict[str, Any]]:
    """Normaliza artigos/blogs/relatórios da Spaceflight News API."""
    entries = []
    if not isinstance(items, list):
        return entries
    for item in items:
        if not isinstance(item, dict):
            continue
        launches = []
        if isinstance(item.get("launches"), list):
            for launch in item["launches"]:
                if isinstance(launch, dict):
                    launches.append({
                        "launch_id": launch.get("launch_id"),
                        "provider": launch.get("provider"),
                    })
        events = []
        if isinstance(item.get("events"), list):
            for event in item["events"]:
                if isinstance(event, dict):
                    events.append({
                        "event_id": event.get("event_id"),
                        "provider": event.get("provider"),
                    })
        entries.append({
            "id": item.get("id"),
            "title": item.get("title"),
            "url": item.get("url"),
            "summary": item.get("summary"),
            "news_site": item.get("news_site"),
            "published_at": item.get("published_at"),
            "updated_at": item.get("updated_at"),
            "image_url": item.get("image_url"),
            "featured": item.get("featured"),
            "launches": launches,
            "events": events,
        })
    return entries


def _spaceflight_list(path: str, params: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta uma lista paginada da Spaceflight News API v4."""
    query = _query(params)
    url = f"{_SPACEFLIGHT_API}{path}?{query}" if query else f"{_SPACEFLIGHT_API}{path}"
    data, err = _fetch_json("spaceflight", url, _SPACEFLIGHT_HOST)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("spaceflight", "resposta inesperada da Spaceflight News API")
    return data, None


def _spaceflight_search_params(search: str | None, limit: int,
                               news_site: str | None = None,
                               published_at_gte: str | None = None) -> dict[str, Any]:
    """Parâmetros comuns de busca da Spaceflight News API."""
    limit = _require_limit(limit)
    params: dict[str, Any] = {"limit": limit, "ordering": "-published_at"}
    if search is not None:
        params["search"] = _require_text(search, "search")
    if news_site is not None:
        params["news_site"] = _require_text(news_site, "news_site")
    if published_at_gte is not None:
        params["published_at_gte"] = _require_date(published_at_gte, "published_at_gte")
    return params


def spaceflight_articles(search: str | None = None, limit: int = 10,
                         news_site: str | None = None,
                         published_at_gte: str | None = None) -> dict[str, Any]:
    """Artigos de voos espaciais (Spaceflight News API, sem chave).

    Retorna até ``limit`` artigos (1..100), mais recentes primeiro, com
    título, resumo, veículo (``news_site``), data e lançamentos/eventos
    ligados. Filtros opcionais: ``search`` (texto livre), ``news_site``
    (ex.: ``SpaceNews``) e ``published_at_gte`` (AAAA-MM-DD). Levanta
    ``ValidationError`` para limite fora de 1..100 ou data fora do formato.
    """
    params = _spaceflight_search_params(search, limit, news_site, published_at_gte)
    data, err = _spaceflight_list("/articles/", params)
    if err is not None:
        return err
    return _ok("spaceflight", count=data.get("count"),
               articles=_spaceflight_items(data.get("results")))


def spaceflight_blogs(search: str | None = None, limit: int = 10,
                      news_site: str | None = None,
                      published_at_gte: str | None = None) -> dict[str, Any]:
    """Posts de blog sobre voos espaciais (Spaceflight News API, sem chave).

    Mesmos parâmetros e retorno de :func:`spaceflight_articles`, mas
    sobre o acervo de blogs (``/v4/blogs/``).
    """
    params = _spaceflight_search_params(search, limit, news_site, published_at_gte)
    data, err = _spaceflight_list("/blogs/", params)
    if err is not None:
        return err
    return _ok("spaceflight", count=data.get("count"),
               blogs=_spaceflight_items(data.get("results")))


def spaceflight_reports(search: str | None = None, limit: int = 10,
                        news_site: str | None = None,
                        published_at_gte: str | None = None) -> dict[str, Any]:
    """Relatórios sobre voos espaciais (Spaceflight News API, sem chave).

    Mesmos parâmetros e retorno de :func:`spaceflight_articles`, mas
    sobre o acervo de relatórios (``/v4/reports/``).
    """
    params = _spaceflight_search_params(search, limit, news_site, published_at_gte)
    data, err = _spaceflight_list("/reports/", params)
    if err is not None:
        return err
    return _ok("spaceflight", count=data.get("count"),
               reports=_spaceflight_items(data.get("results")))


def spaceflight_article(article_id: int) -> dict[str, Any]:
    """Artigo da Spaceflight News API por id (sem chave).

    Retorna o artigo com resumo, veículo, data e lançamentos/eventos
    ligados. Artigo inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para id inválido.
    """
    if isinstance(article_id, bool) or not isinstance(article_id, int) or article_id <= 0:
        raise ValidationError("article_id deve ser um inteiro positivo")
    data, err = _fetch_json(
        "spaceflight", f"{_SPACEFLIGHT_API}/articles/{article_id}/", _SPACEFLIGHT_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("spaceflight", article_id=article_id, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("spaceflight", "resposta inesperada da Spaceflight News API")
    entries = _spaceflight_items([data])
    out = _ok("spaceflight", article_id=article_id, found=True)
    if entries:
        out.update(entries[0])
    return out
