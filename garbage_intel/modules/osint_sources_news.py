"""Documentos, acadêmico e notícias para OSINT (área 11 da expansão OSINT).

Conectores públicos de leitura para fontes de documentos, literatura
acadêmica e notícias: Semantic Scholar, CORE, DocumentCloud, Google Books,
DBpedia, HathiTrust, BASE, Google News RSS, GNews, NewsAPI e Mediastack.

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Chaves de API só vêm de variáveis de ambiente
(``CORE_API_KEY``, ``GNEWS_API_KEY``, ``NEWSAPI_API_KEY`` e
``MEDIASTACK_API_KEY``); nenhuma chave é fixada no código. Erros remotos
(HTTP 429/403/404, JSON inválido, timeout) não levantam exceção: a função
devolve ``{"source": ..., "ok": False, "error": ...}``. Só entrada local
inválida levanta ``ValidationError``. Quando a fonte devolve 429, o
``Retry-After`` (e os cabeçalhos de rate limit, quando presentes) é
registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só documentos e notícias públicos (papers de
acesso aberto, documentos jornalísticos publicados, livros e notícias de
fontes públicas). Nada aqui acessa dado restrito, burla autenticação ou
identifica pessoas fora do contexto público da fonte; trate qualquer dado
pessoal que apareça nos resultados como dado público sujeito à LGPD, sem
enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "semantic_scholar_paper_search",
    "semantic_scholar_paper",
    "semantic_scholar_author_papers",
    "core_search",
    "core_paper",
    "documentcloud_search",
    "documentcloud_document",
    "google_books_search",
    "google_books_volume",
    "dbpedia_search",
    "dbpedia_resource",
    "hathitrust_title_search",
    "hathitrust_volume",
    "base_search",
    "google_news_search",
    "google_news_top_stories",
    "gnews_search",
    "gnews_top_headlines",
    "newsapi_search",
    "newsapi_top_headlines",
    "mediastack_search",
    "mediastack_latest",
]

SOURCES: dict[str, dict[str, Any]] = {
    "semantic_scholar": {
        "name": "Semantic Scholar",
        "url": "https://www.semanticscholar.org/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "semantic_scholar_paper_search",
            "semantic_scholar_paper",
            "semantic_scholar_author_papers",
        ],
    },
    "core": {
        "name": "CORE",
        "url": "https://core.ac.uk/",
        "needs_key": True,
        "free_tier": "Grátis com chave (CORE_API_KEY)",
        "functions": ["core_search", "core_paper"],
    },
    "documentcloud": {
        "name": "DocumentCloud",
        "url": "https://www.documentcloud.org/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["documentcloud_search", "documentcloud_document"],
    },
    "google_books": {
        "name": "Google Books",
        "url": "https://books.google.com/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["google_books_search", "google_books_volume"],
    },
    "dbpedia": {
        "name": "DBpedia",
        "url": "https://www.dbpedia.org/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["dbpedia_search", "dbpedia_resource"],
    },
    "hathitrust": {
        "name": "HathiTrust",
        "url": "https://www.hathitrust.org/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["hathitrust_title_search", "hathitrust_volume"],
    },
    "base": {
        "name": "BASE",
        "url": "https://www.base-search.net/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["base_search"],
    },
    "google_news": {
        "name": "Google News RSS",
        "url": "https://news.google.com/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (RSS)",
        "functions": ["google_news_search", "google_news_top_stories"],
    },
    "gnews": {
        "name": "GNews",
        "url": "https://gnews.io/",
        "needs_key": True,
        "free_tier": "100 req/dia (GNEWS_API_KEY)",
        "functions": ["gnews_search", "gnews_top_headlines"],
    },
    "newsapi": {
        "name": "NewsAPI",
        "url": "https://newsapi.org/",
        "needs_key": True,
        "free_tier": "100 req/dia, plano dev (NEWSAPI_API_KEY)",
        "functions": ["newsapi_search", "newsapi_top_headlines"],
    },
    "mediastack": {
        "name": "Mediastack",
        "url": "https://mediastack.com/",
        "needs_key": True,
        "free_tier": "500 req/mês (MEDIASTACK_API_KEY)",
        "functions": ["mediastack_search", "mediastack_latest"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

# Hosts reais das APIs (o host do site nem sempre é o host da API pública).
SEMANTIC_SCHOLAR_HOST = "api.semanticscholar.org"
CORE_HOST = "api.core.ac.uk"
DOCUMENTCLOUD_HOST = "api.www.documentcloud.org"
GOOGLE_BOOKS_HOST = "www.googleapis.com"
DBPEDIA_HOST = "dbpedia.org"
HATHITRUST_HOST = "catalog.hathitrust.org"
BASE_HOST = "www.base-search.net"
GOOGLE_NEWS_HOST = "news.google.com"
GNEWS_HOST = "gnews.io"
NEWSAPI_HOST = "newsapi.org"
MEDIASTACK_HOST = "api.mediastack.com"

_LANG_RE = re.compile(r"\A[a-z]{2}(-[A-Z]{2})?\Z")
_REGION_RE = re.compile(r"\A[A-Z]{2}\Z")
_COUNTRY_RE = re.compile(r"\A[a-z]{2}\Z")
_RESOURCE_RE = re.compile(r"\A[\w().\-]+\Z", re.UNICODE)
_DOI_RE = re.compile(r"\A10\.\d{4,9}/[^\s]+\Z", re.IGNORECASE)

# Idioma do ceid do Google News: pt/es usam o código regional 419.
_CEID_LANG = {"pt": "pt-419", "es": "es-419"}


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


def _require_code(value: Any, nome: str, pattern: re.Pattern[str]) -> str:
    """Valida um código (idioma, região ou país); levanta ValidationError."""
    if not isinstance(value, str) or not pattern.match(value.strip()):
        raise ValidationError(f"{nome} inválido: {value!r}")
    return value.strip()


def _require_key(env_name: str) -> str | None:
    """Lê uma chave de API do ambiente; None quando ausente ou vazia."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _missing_key(source: str, env_name: str) -> dict[str, Any]:
    """Retorno de erro padrão para chave de API ausente."""
    return {
        "source": source,
        "ok": False,
        "error": f"chave de API ausente: defina a variável de ambiente {env_name}",
    }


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
    headers: dict[str, str] | None = None,
    allow_http: bool = False,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição GET; devolve (resultado, erro) — só um dos dois."""
    try:
        result = fetcher(
            url,
            headers=headers,
            allowed_hosts=(host,),
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
            allow_http=allow_http,
        )
    except NetworkError as exc:
        return None, _fail(source, f"erro de rede: {exc}")
    if result.status == 429:
        info = _rate_limit_info(result)
        error = _fail(source, "limite de requisições atingido (HTTP 429)", result)
        error["rate_limited"] = True
        if info:
            error["rate_limit"] = info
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
    headers: dict[str, str] | None = None,
    allow_http: bool = False,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET + parse JSON; devolve (dados, resultado, erro) — erro ou dados."""
    result, error = _fetch(
        fetcher, url, source, host, headers=headers, allow_http=allow_http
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


def _author_names(authors: Any) -> list[str]:
    """Normaliza a lista de autores (dicts com name ou strings)."""
    names: list[str] = []
    if not isinstance(authors, list):
        return names
    for author in authors:
        if isinstance(author, dict):
            name = _str(author.get("name"))
        else:
            name = _str(author)
        if name:
            names.append(name)
    return names


# ---------------------------------------------------------------------------
# 1. Semantic Scholar — papers, autores, citações e TLDR (sem chave)
# ---------------------------------------------------------------------------

_S2_FIELDS = (
    "paperId,title,abstract,authors,year,venue,citationCount,"
    "referenceCount,externalIds,openAccessPdf,tldr,url"
)


def _s2_paper_summary(paper: dict[str, Any]) -> dict[str, Any]:
    """Resume um paper do Semantic Scholar num dicionário estável."""
    external = paper.get("externalIds") if isinstance(paper.get("externalIds"), dict) else {}
    pdf = paper.get("openAccessPdf") if isinstance(paper.get("openAccessPdf"), dict) else {}
    tldr = paper.get("tldr") if isinstance(paper.get("tldr"), dict) else {}
    return {
        "paper_id": _str(paper.get("paperId")),
        "title": _str(paper.get("title")),
        "abstract": _str(paper.get("abstract")),
        "authors": _author_names(paper.get("authors")),
        "year": _int(paper.get("year")),
        "venue": _str(paper.get("venue")),
        "citation_count": _int(paper.get("citationCount")),
        "reference_count": _int(paper.get("referenceCount")),
        "doi": _str(external.get("DOI")),
        "arxiv_id": _str(external.get("ArXiv")),
        "open_access_pdf": _str(pdf.get("url")),
        "tldr": _str(tldr.get("text")),
        "url": _str(paper.get("url")),
    }


def semantic_scholar_paper_search(
    query: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca papers no Semantic Scholar por termo.

    Devolve ``{"source", "ok", "total", "papers": [...]}``; cada paper tem
    título, resumo, autores, ano, veículo, citações, DOI, arXiv, PDF de
    acesso aberto e TLDR (quando disponíveis).
    """
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params = {
        "query": term,
        "fields": _S2_FIELDS,
        "limit": str(count),
    }
    url = "https://api.semanticscholar.org/graph/v1/paper/search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "semantic_scholar", SEMANTIC_SCHOLAR_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "semantic_scholar", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("semantic_scholar", "o Semantic Scholar devolveu um JSON inesperado", result)
    papers = data.get("data") if isinstance(data.get("data"), list) else []
    out = {
        "source": "semantic_scholar",
        "ok": True,
        "total": _int(data.get("total")),
        "papers": [_s2_paper_summary(p) for p in papers if isinstance(p, dict)],
    }
    return _with_rate_limit(out, result)


def semantic_scholar_paper(
    paper_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um paper do Semantic Scholar por ID, DOI ou arXiv.

    ``paper_id`` aceita o ID do Semantic Scholar, ``DOI:10....`` ou
    ``ARXIV:....``. Devolve ``{"source", "ok", "paper": {...}}``.
    """
    ident = _require_text(paper_id, "paper_id", max_len=200)
    url = (
        "https://api.semanticscholar.org/graph/v1/paper/"
        + quote(ident, safe=":/")
        + "?fields="
        + quote(_S2_FIELDS, safe=",")
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "semantic_scholar", SEMANTIC_SCHOLAR_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "semantic_scholar", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("semantic_scholar", "o Semantic Scholar devolveu um JSON inesperado", result)
    out = {"source": "semantic_scholar", "ok": True, "paper": _s2_paper_summary(data)}
    return _with_rate_limit(out, result)


def semantic_scholar_author_papers(
    author_id: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os papers de um autor do Semantic Scholar pelo ID do autor.

    Devolve ``{"source", "ok", "author_id", "papers": [...]}``.
    """
    ident = _require_text(author_id, "author_id", max_len=200)
    count = _require_limit(limit)
    params = {
        "fields": "title,year,venue,citationCount,url,externalIds",
        "limit": str(count),
    }
    url = (
        "https://api.semanticscholar.org/graph/v1/author/"
        + quote(ident, safe=":/")
        + "/papers?"
        + urlencode(params)
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "semantic_scholar", SEMANTIC_SCHOLAR_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "semantic_scholar", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("semantic_scholar", "o Semantic Scholar devolveu um JSON inesperado", result)
    papers = data.get("data") if isinstance(data.get("data"), list) else []
    out = {
        "source": "semantic_scholar",
        "ok": True,
        "author_id": ident,
        "papers": [_s2_paper_summary(p) for p in papers if isinstance(p, dict)],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. CORE — papers de acesso aberto (chave grátis: CORE_API_KEY)
# ---------------------------------------------------------------------------

def _core_work_summary(work: dict[str, Any]) -> dict[str, Any]:
    """Resume um trabalho do CORE num dicionário estável."""
    urls = work.get("urls") if isinstance(work.get("urls"), list) else []
    return {
        "id": _str(work.get("id")),
        "title": _str(work.get("title")),
        "abstract": _str(work.get("abstract")),
        "authors": _author_names(work.get("authors")),
        "published_date": _str(work.get("publishedDate")),
        "publisher": _str(work.get("publisher")),
        "language": _str(work.get("language")),
        "download_url": _str(work.get("downloadUrl")),
        "urls": [u for u in (_str(item) for item in urls) if u],
        "doi": _str(work.get("doi")),
    }


def core_search(
    query: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca trabalhos de acesso aberto no CORE por termo.

    Exige ``CORE_API_KEY`` no ambiente. Devolve
    ``{"source", "ok", "total_hits", "works": [...]}``.
    """
    key = _require_key("CORE_API_KEY")
    if key is None:
        return _missing_key("core", "CORE_API_KEY")
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params = {"q": term, "limit": str(count)}
    url = "https://api.core.ac.uk/v3/search/works?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "core", CORE_HOST,
        headers={"Accept": "application/json", "Authorization": f"Bearer {key}"},
    )
    if error is not None or result is None:
        return error or {"source": "core", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("core", "o CORE devolveu um JSON inesperado", result)
    works = data.get("results") if isinstance(data.get("results"), list) else []
    out = {
        "source": "core",
        "ok": True,
        "total_hits": _int(data.get("totalHits")),
        "works": [_core_work_summary(w) for w in works if isinstance(w, dict)],
    }
    return _with_rate_limit(out, result)


def core_paper(
    work_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um trabalho do CORE pelo ID.

    Exige ``CORE_API_KEY`` no ambiente. Devolve
    ``{"source", "ok", "work": {...}}``.
    """
    key = _require_key("CORE_API_KEY")
    if key is None:
        return _missing_key("core", "CORE_API_KEY")
    ident = _require_text(work_id, "work_id", max_len=200)
    url = "https://api.core.ac.uk/v3/works/" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "core", CORE_HOST,
        headers={"Accept": "application/json", "Authorization": f"Bearer {key}"},
    )
    if error is not None or result is None:
        return error or {"source": "core", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("core", "o CORE devolveu um JSON inesperado", result)
    out = {"source": "core", "ok": True, "work": _core_work_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. DocumentCloud — documentos públicos de jornalismo investigativo
# ---------------------------------------------------------------------------

def _documentcloud_summary(doc: dict[str, Any]) -> dict[str, Any]:
    """Resume um documento do DocumentCloud num dicionário estável."""
    return {
        "id": _int(doc.get("id")),
        "title": _str(doc.get("title")),
        "description": _str(doc.get("description")),
        "source": _str(doc.get("source")),
        "organization": _str(doc.get("organization")),
        "page_count": _int(doc.get("page_count")),
        "created_at": _str(doc.get("created_at")),
        "updated_at": _str(doc.get("updated_at")),
        "canonical_url": _str(doc.get("canonical_url")),
        "access": _str(doc.get("access")),
    }


def documentcloud_search(
    query: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca documentos públicos no DocumentCloud por termo.

    Devolve ``{"source", "ok", "count", "documents": [...]}``.
    """
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params = {"q": term, "per_page": str(count)}
    url = "https://api.www.documentcloud.org/api/documents/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "documentcloud", DOCUMENTCLOUD_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "documentcloud", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("documentcloud", "o DocumentCloud devolveu um JSON inesperado", result)
    docs = data.get("results") if isinstance(data.get("results"), list) else []
    out = {
        "source": "documentcloud",
        "ok": True,
        "count": _int(data.get("count")),
        "documents": [_documentcloud_summary(d) for d in docs if isinstance(d, dict)],
    }
    return _with_rate_limit(out, result)


def documentcloud_document(
    document_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um documento público do DocumentCloud pelo ID numérico.

    Devolve ``{"source", "ok", "document": {...}}``.
    """
    if isinstance(document_id, bool) or not isinstance(document_id, int):
        raise ValidationError("document_id precisa ser um inteiro")
    if document_id <= 0:
        raise ValidationError("document_id precisa ser maior que zero")
    url = f"https://api.www.documentcloud.org/api/documents/{document_id}/"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "documentcloud", DOCUMENTCLOUD_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "documentcloud", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("documentcloud", "o DocumentCloud devolveu um JSON inesperado", result)
    out = {"source": "documentcloud", "ok": True, "document": _documentcloud_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. Google Books — livros, trechos e metadados (sem chave)
# ---------------------------------------------------------------------------

def _google_books_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um volume do Google Books num dicionário estável."""
    info = item.get("volumeInfo") if isinstance(item.get("volumeInfo"), dict) else {}
    access = item.get("accessInfo") if isinstance(item.get("accessInfo"), dict) else {}
    image_links = info.get("imageLinks") if isinstance(info.get("imageLinks"), dict) else {}
    return {
        "id": _str(item.get("id")),
        "title": _str(info.get("title")),
        "subtitle": _str(info.get("subtitle")),
        "authors": _author_names(info.get("authors")),
        "publisher": _str(info.get("publisher")),
        "published_date": _str(info.get("publishedDate")),
        "description": _str(info.get("description")),
        "page_count": _int(info.get("pageCount")),
        "categories": [c for c in (_str(x) for x in (info.get("categories") or [])) if c],
        "language": _str(info.get("language")),
        "isbn_13": next(
            (_str(i.get("identifier")) for i in (info.get("industryIdentifiers") or [])
             if isinstance(i, dict) and i.get("type") == "ISBN_13"),
            None,
        ),
        "preview_link": _str(info.get("previewLink")),
        "info_link": _str(info.get("infoLink")),
        "thumbnail": _str(image_links.get("thumbnail")),
        "public_domain": bool(access.get("publicDomain")) if "publicDomain" in access else None,
        "text_snippet": _str(item.get("searchInfo", {}).get("textSnippet"))
        if isinstance(item.get("searchInfo"), dict) else None,
    }


def google_books_search(
    query: str,
    limit: int = 10,
    language: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca livros no Google Books por termo.

    ``language`` restringe o idioma (ex.: ``"pt"``). Devolve
    ``{"source", "ok", "total_items", "books": [...]}``.
    """
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params: dict[str, str] = {"q": term, "maxResults": str(count)}
    if language is not None:
        lang = _require_code(language, "language", re.compile(r"\A[a-z]{2}\Z"))
        params["langRestrict"] = lang
    url = "https://www.googleapis.com/books/v1/volumes?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "google_books", GOOGLE_BOOKS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "google_books", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("google_books", "o Google Books devolveu um JSON inesperado", result)
    items = data.get("items") if isinstance(data.get("items"), list) else []
    out = {
        "source": "google_books",
        "ok": True,
        "total_items": _int(data.get("totalItems")),
        "books": [_google_books_summary(i) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


def google_books_volume(
    volume_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um volume do Google Books pelo ID.

    Devolve ``{"source", "ok", "book": {...}}``.
    """
    ident = _require_text(volume_id, "volume_id", max_len=200)
    url = "https://www.googleapis.com/books/v1/volumes/" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "google_books", GOOGLE_BOOKS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "google_books", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("google_books", "o Google Books devolveu um JSON inesperado", result)
    out = {"source": "google_books", "ok": True, "book": _google_books_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. DBpedia — dados estruturados da Wikipédia via SPARQL (sem chave)
# ---------------------------------------------------------------------------

_SPARQL_JSON = "application/sparql-results+json"


def _sparql_query(
    fetcher: Callable[..., FetchResult],
    sparql: str,
    source: str = "dbpedia",
) -> tuple[dict[str, Any] | None, FetchResult | None, dict[str, Any] | None]:
    """Executa uma consulta SPARQL no DBpedia e devolve (dados, resultado, erro)."""
    params = {"query": sparql, "format": _SPARQL_JSON}
    url = "https://dbpedia.org/sparql?" + urlencode(params)
    data, result, error = _fetch_json(
        fetcher, url, source, DBPEDIA_HOST,
        headers={"Accept": "application/sparql-results+json"},
    )
    if error is not None or result is None:
        return None, None, error
    if not isinstance(data, dict):
        return None, None, _fail(source, "o DBpedia devolveu um JSON inesperado", result)
    return data, result, None


def _sparql_bindings(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai as linhas (bindings) de um resultado SPARQL JSON."""
    results = data.get("results") if isinstance(data.get("results"), dict) else {}
    bindings = results.get("bindings") if isinstance(results.get("bindings"), list) else []
    return [b for b in bindings if isinstance(b, dict)]


def _binding_value(binding: dict[str, Any], var: str) -> str | None:
    """Valor textual de uma variável num binding SPARQL."""
    cell = binding.get(var)
    if isinstance(cell, dict):
        return _str(cell.get("value"))
    return None


def dbpedia_search(
    term: str,
    limit: int = 10,
    language: str = "pt",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca recursos do DBpedia cujo rótulo contenha o termo.

    ``language`` é o idioma do rótulo (``"pt"`` ou ``"en"``). Devolve
    ``{"source", "ok", "results": [...]}`` com recurso, rótulo e resumo.
    """
    text = _require_text(term, "term")
    count = _require_limit(limit)
    lang = _require_code(language, "language", re.compile(r"\A[a-z]{2}\Z"))
    if lang not in ("pt", "en", "es", "fr", "de"):
        raise ValidationError(f"language não suportado: {lang!r}")
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    sparql = (
        "SELECT ?resource ?label ?abstract WHERE { "
        "?resource rdfs:label ?label . "
        f'FILTER (lang(?label) = "{lang}") '
        f'FILTER regex(?label, "{escaped}", "i") '
        "OPTIONAL { ?resource dbo:abstract ?abstract . "
        f'FILTER (lang(?abstract) = "{lang}") }} '
        f"LIMIT {count}"
    )
    data, result, error = _sparql_query(_resolve_fetcher(fetcher), sparql)
    if error is not None or result is None or data is None:
        return error or {"source": "dbpedia", "ok": False, "error": "erro desconhecido"}
    found: list[dict[str, Any]] = []
    for binding in _sparql_bindings(data):
        resource = _binding_value(binding, "resource")
        label = _binding_value(binding, "label")
        if not resource:
            continue
        found.append(
            {
                "resource": resource,
                "label": label,
                "abstract": _binding_value(binding, "abstract"),
            }
        )
    out = {"source": "dbpedia", "ok": True, "results": found}
    return _with_rate_limit(out, result)


def dbpedia_resource(
    resource: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as propriedades de um recurso do DBpedia.

    ``resource`` é o nome do recurso (ex.: ``"São_Paulo"``). Devolve
    ``{"source", "ok", "resource", "properties": [...]}`` com pares
    ``{"property", "value"}``.
    """
    name = _require_text(resource, "resource", max_len=200)
    if not _RESOURCE_RE.match(name):
        raise ValidationError(
            "resource inválido: use o nome do recurso (letras, números, _ ( ) - .)"
        )
    count = _require_limit(limit)
    sparql = (
        "SELECT ?property ?value WHERE { "
        f"<http://dbpedia.org/resource/{name}> ?property ?value . "
        "FILTER (!isBlank(?value)) "
        f"}} LIMIT {count}"
    )
    data, result, error = _sparql_query(_resolve_fetcher(fetcher), sparql)
    if error is not None or result is None or data is None:
        return error or {"source": "dbpedia", "ok": False, "error": "erro desconhecido"}
    props: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None]] = set()
    for binding in _sparql_bindings(data):
        prop = _binding_value(binding, "property")
        value = _binding_value(binding, "value")
        if prop is None or value is None:
            continue
        key = (prop, value)
        if key in seen:
            continue
        seen.add(key)
        props.append({"property": prop, "value": value})
    out = {
        "source": "dbpedia",
        "ok": True,
        "resource": f"http://dbpedia.org/resource/{name}",
        "properties": props,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. HathiTrust — livros e documentos digitalizados (sem chave)
# ---------------------------------------------------------------------------

def _hathitrust_record_summary(record: dict[str, Any]) -> dict[str, Any]:
    """Resume um registro do catálogo HathiTrust num dicionário estável."""
    items = record.get("items") if isinstance(record.get("items"), list) else []
    htids = [
        _str(item.get("htid"))
        for item in items
        if isinstance(item, dict) and _str(item.get("htid"))
    ]
    titles = record.get("titles") if isinstance(record.get("titles"), list) else []
    return {
        "titles": [t for t in (_str(x) for x in titles) if t],
        "record_url": _str(record.get("recordURL")),
        "isbns": [i for i in (_str(x) for x in (record.get("isbns") or [])) if i],
        "oclcs": [o for o in (_str(x) for x in (record.get("oclcs") or [])) if o],
        "publish_dates": [d for d in (_str(x) for x in (record.get("publishDates") or [])) if d],
        "htids": htids,
        "item_count": len(items),
    }


def _hathitrust_records(data: Any) -> list[dict[str, Any]]:
    """Normaliza a resposta da API bibliográfica (dict por registro ou lista)."""
    records: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, dict):
                records.append(value)
    elif isinstance(data, list):
        records = [item for item in data if isinstance(item, dict)]
    return records


def hathitrust_title_search(
    title: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca obras no catálogo HathiTrust por título.

    Devolve ``{"source", "ok", "records": [...]}`` com títulos, ISBNs,
    OCLCs, datas de publicação e identificadores HathiTrust (htid).
    """
    text = _require_text(title, "title")
    count = _require_limit(limit)
    url = "https://catalog.hathitrust.org/api/volumes/brief/json/title/" + quote(text, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "hathitrust", HATHITRUST_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "hathitrust", "ok": False, "error": "erro desconhecido"}
    records = _hathitrust_records(data)[:count]
    out = {
        "source": "hathitrust",
        "ok": True,
        "records": [_hathitrust_record_summary(r) for r in records],
    }
    return _with_rate_limit(out, result)


def hathitrust_volume(
    volume_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um volume do HathiTrust pelo htid (ex.: ``"mdp.39015012345678"``).

    Devolve ``{"source", "ok", "record": {...}}``.
    """
    ident = _require_text(volume_id, "volume_id", max_len=200)
    if not re.match(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z", ident):
        raise ValidationError("volume_id inválido (esperado um htid, ex.: mdp.39015012345678)")
    url = "https://catalog.hathitrust.org/api/volumes/brief/json/htid:" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "hathitrust", HATHITRUST_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "hathitrust", "ok": False, "error": "erro desconhecido"}
    records = _hathitrust_records(data)
    if not records:
        return _fail("hathitrust", "volume não encontrado no HathiTrust", result)
    out = {"source": "hathitrust", "ok": True, "record": _hathitrust_record_summary(records[0])}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. BASE — busca acadêmica em 300M+ documentos (sem chave)
# ---------------------------------------------------------------------------

def _base_doc_summary(doc: dict[str, Any]) -> dict[str, Any]:
    """Resume um documento do BASE num dicionário estável."""

    def _first(key: str) -> str | None:
        values = doc.get(key)
        if isinstance(values, list) and values:
            return _str(values[0])
        return _str(values)

    links = doc.get("dclink")
    link_list: list[str] = []
    if isinstance(links, list):
        link_list = [l for l in (_str(x) for x in links) if l]
    elif isinstance(links, str) and links.strip():
        link_list = [links.strip()]
    return {
        "title": _first("dctitle"),
        "authors": [a for a in (_str(x) for x in (doc.get("dccreator") or [])) if a],
        "date": _first("dcdate"),
        "publisher": _first("dcpublisher"),
        "description": _first("dcdescription"),
        "type": _first("dctype"),
        "language": _first("dclanguage"),
        "identifier": _first("dcidentifier"),
        "links": link_list,
    }


def base_search(
    query: str,
    limit: int = 10,
    doc_type: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca documentos acadêmicos no BASE por termo.

    ``doc_type`` filtra o tipo (ex.: ``"121"`` para artigo, ``"131"`` para
    livro — códigos da interface do BASE). Devolve
    ``{"source", "ok", "total_found", "documents": [...]}``.
    """
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "func": "PerformSearch",
        "query": term,
        "format": "json",
        "hits": str(count),
    }
    if doc_type is not None:
        dtype = _require_text(doc_type, "doc_type", max_len=20)
        if not re.match(r"\A\d+\Z", dtype):
            raise ValidationError("doc_type precisa ser um código numérico do BASE")
        params["doctype"] = dtype
    url = "https://www.base-search.net/cgi-bin/BaseHttpSearchInterface.fcgi?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "base", BASE_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "base", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("base", "o BASE devolveu um JSON inesperado", result)
    response = data.get("response") if isinstance(data.get("response"), dict) else {}
    docs = response.get("docs") if isinstance(response.get("docs"), list) else []
    out = {
        "source": "base",
        "ok": True,
        "total_found": _int(response.get("numFound")),
        "documents": [_base_doc_summary(d) for d in docs if isinstance(d, dict)],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 8. Google News RSS — notícias por termo, região e idioma (sem chave)
# ---------------------------------------------------------------------------

def _rss_text(item: ET.Element, tag: str) -> str | None:
    """Texto limpo de um filho ``tag`` de um <item> RSS."""
    child = item.find(tag)
    if child is None or child.text is None:
        return None
    text = child.text.strip()
    return text or None


def _parse_google_news_rss(body: bytes) -> tuple[list[dict[str, Any]], str | None]:
    """Faz o parse do RSS do Google News; devolve (itens, erro)."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        return [], f"feed RSS inválido: {exc}"
    items: list[dict[str, Any]] = []
    for item in root.iter("item"):
        title = _rss_text(item, "title")
        link = _rss_text(item, "link")
        if not title and not link:
            continue
        source_elem = item.find("source")
        source_name = None
        if source_elem is not None and source_elem.text:
            source_name = source_elem.text.strip() or None
        items.append(
            {
                "title": title,
                "link": link,
                "published_at": _rss_text(item, "pubDate"),
                "description": _rss_text(item, "description"),
                "guid": _rss_text(item, "guid"),
                "source": source_name,
            }
        )
    return items, None


def _google_news_ceid(region: str, language: str) -> str:
    """Monta o ceid do Google News (região:idioma)."""
    lang_code = language.split("-")[0].lower()
    ceid_lang = _CEID_LANG.get(lang_code, language)
    return f"{region}:{ceid_lang}"


def _google_news_fetch(
    fetcher: Callable[..., FetchResult],
    url: str,
    limit: int,
) -> dict[str, Any]:
    """GET do feed RSS do Google News + parse; devolve o retorno padrão."""
    result, error = _fetch(
        fetcher, url, "google_news", GOOGLE_NEWS_HOST,
        headers={"Accept": "application/rss+xml, application/xml"},
    )
    if error is not None or result is None:
        return error or {"source": "google_news", "ok": False, "error": "erro desconhecido"}
    items, parse_error = _parse_google_news_rss(result.body)
    if parse_error is not None:
        return _fail("google_news", parse_error, result)
    out = {"source": "google_news", "ok": True, "articles": items[:limit]}
    return _with_rate_limit(out, result)


def google_news_search(
    term: str,
    limit: int = 10,
    region: str = "BR",
    language: str = "pt-BR",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca notícias no Google News RSS por termo.

    ``region`` é o país (``"BR"``) e ``language`` o idioma (``"pt-BR"``).
    Devolve ``{"source", "ok", "articles": [...]}`` com título, link, data,
    descrição e fonte.
    """
    text = _require_text(term, "term")
    count = _require_limit(limit)
    region_code = _require_code(region, "region", _REGION_RE)
    lang = _require_code(language, "language", _LANG_RE)
    params = {
        "q": text,
        "hl": lang,
        "gl": region_code,
        "ceid": _google_news_ceid(region_code, lang),
    }
    url = "https://news.google.com/rss/search?" + urlencode(params)
    return _google_news_fetch(_resolve_fetcher(fetcher), url, count)


def google_news_top_stories(
    limit: int = 10,
    region: str = "BR",
    language: str = "pt-BR",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as principais notícias do Google News RSS por região e idioma.

    Devolve ``{"source", "ok", "articles": [...]}``.
    """
    count = _require_limit(limit)
    region_code = _require_code(region, "region", _REGION_RE)
    lang = _require_code(language, "language", _LANG_RE)
    params = {
        "hl": lang,
        "gl": region_code,
        "ceid": _google_news_ceid(region_code, lang),
    }
    url = "https://news.google.com/rss?" + urlencode(params)
    return _google_news_fetch(_resolve_fetcher(fetcher), url, count)


# ---------------------------------------------------------------------------
# 9. GNews — notícias por termo e país (chave grátis: GNEWS_API_KEY)
# ---------------------------------------------------------------------------

def _gnews_article_summary(article: dict[str, Any]) -> dict[str, Any]:
    """Resume um artigo do GNews num dicionário estável."""
    source = article.get("source") if isinstance(article.get("source"), dict) else {}
    return {
        "title": _str(article.get("title")),
        "description": _str(article.get("description")),
        "content": _str(article.get("content")),
        "url": _str(article.get("url")),
        "image": _str(article.get("image")),
        "published_at": _str(article.get("publishedAt")),
        "source_name": _str(source.get("name")),
        "source_url": _str(source.get("url")),
    }


def _gnews_fetch(
    fetcher: Callable[..., FetchResult],
    url: str,
) -> dict[str, Any]:
    """GET da API GNews; devolve o retorno padrão com os artigos."""
    data, result, error = _fetch_json(
        fetcher, url, "gnews", GNEWS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "gnews", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("gnews", "o GNews devolveu um JSON inesperado", result)
    if data.get("errors"):
        errors = data.get("errors")
        detail = "; ".join(str(e) for e in errors) if isinstance(errors, list) else str(errors)
        return _fail("gnews", f"o GNews devolveu um erro: {detail}", result)
    articles = data.get("articles") if isinstance(data.get("articles"), list) else []
    out = {
        "source": "gnews",
        "ok": True,
        "total_articles": _int(data.get("totalArticles")),
        "articles": [_gnews_article_summary(a) for a in articles if isinstance(a, dict)],
    }
    return _with_rate_limit(out, result)


def gnews_search(
    query: str,
    limit: int = 10,
    country: str = "br",
    language: str = "pt",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca notícias no GNews por termo e país.

    Exige ``GNEWS_API_KEY`` no ambiente (100 req/dia no plano grátis).
    Devolve ``{"source", "ok", "total_articles", "articles": [...]}``.
    """
    key = _require_key("GNEWS_API_KEY")
    if key is None:
        return _missing_key("gnews", "GNEWS_API_KEY")
    term = _require_text(query, "query")
    count = _require_limit(limit)
    country_code = _require_code(country, "country", _COUNTRY_RE)
    lang = _require_code(language, "language", re.compile(r"\A[a-z]{2}\Z"))
    params = {
        "q": term,
        "lang": lang,
        "country": country_code,
        "max": str(count),
        "apikey": key,
    }
    url = "https://gnews.io/api/v4/search?" + urlencode(params)
    return _gnews_fetch(_resolve_fetcher(fetcher), url)


def gnews_top_headlines(
    limit: int = 10,
    country: str = "br",
    language: str = "pt",
    category: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as manchetes do GNews por país (e categoria, opcional).

    Exige ``GNEWS_API_KEY`` no ambiente. Categorias: general, world,
    nation, business, technology, entertainment, sports, science, health.
    Devolve ``{"source", "ok", "total_articles", "articles": [...]}``.
    """
    key = _require_key("GNEWS_API_KEY")
    if key is None:
        return _missing_key("gnews", "GNEWS_API_KEY")
    count = _require_limit(limit)
    country_code = _require_code(country, "country", _COUNTRY_RE)
    lang = _require_code(language, "language", re.compile(r"\A[a-z]{2}\Z"))
    params = {
        "lang": lang,
        "country": country_code,
        "max": str(count),
        "apikey": key,
    }
    if category is not None:
        cat = _require_text(category, "category", max_len=30).lower()
        if cat not in ("general", "world", "nation", "business", "technology",
                       "entertainment", "sports", "science", "health"):
            raise ValidationError(f"category inválida: {cat!r}")
        params["category"] = cat
    url = "https://gnews.io/api/v4/top-headlines?" + urlencode(params)
    return _gnews_fetch(_resolve_fetcher(fetcher), url)


# ---------------------------------------------------------------------------
# 10. NewsAPI — notícias de 80k+ fontes (chave grátis: NEWSAPI_API_KEY)
# ---------------------------------------------------------------------------

def _newsapi_article_summary(article: dict[str, Any]) -> dict[str, Any]:
    """Resume um artigo do NewsAPI num dicionário estável."""
    source = article.get("source") if isinstance(article.get("source"), dict) else {}
    return {
        "title": _str(article.get("title")),
        "description": _str(article.get("description")),
        "content": _str(article.get("content")),
        "author": _str(article.get("author")),
        "url": _str(article.get("url")),
        "image": _str(article.get("urlToImage")),
        "published_at": _str(article.get("publishedAt")),
        "source_name": _str(source.get("name")),
    }


def _newsapi_fetch(
    fetcher: Callable[..., FetchResult],
    url: str,
    key: str,
) -> dict[str, Any]:
    """GET da API NewsAPI; devolve o retorno padrão com os artigos."""
    data, result, error = _fetch_json(
        fetcher, url, "newsapi", NEWSAPI_HOST,
        headers={"Accept": "application/json", "X-Api-Key": key},
    )
    if error is not None or result is None:
        return error or {"source": "newsapi", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("newsapi", "o NewsAPI devolveu um JSON inesperado", result)
    if data.get("status") == "error":
        detail = _str(data.get("message")) or _str(data.get("code")) or "erro desconhecido"
        return _fail("newsapi", f"o NewsAPI devolveu um erro: {detail}", result)
    articles = data.get("articles") if isinstance(data.get("articles"), list) else []
    out = {
        "source": "newsapi",
        "ok": True,
        "total_results": _int(data.get("totalResults")),
        "articles": [_newsapi_article_summary(a) for a in articles if isinstance(a, dict)],
    }
    return _with_rate_limit(out, result)


def newsapi_search(
    query: str,
    limit: int = 10,
    language: str = "pt",
    sort_by: str = "publishedAt",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca notícias no NewsAPI por termo (endpoint /v2/everything).

    Exige ``NEWSAPI_API_KEY`` no ambiente (100 req/dia no plano dev).
    ``sort_by``: ``"publishedAt"``, ``"relevancy"`` ou ``"popularity"``.
    Devolve ``{"source", "ok", "total_results", "articles": [...]}``.
    """
    key = _require_key("NEWSAPI_API_KEY")
    if key is None:
        return _missing_key("newsapi", "NEWSAPI_API_KEY")
    term = _require_text(query, "query")
    count = _require_limit(limit)
    lang = _require_code(language, "language", re.compile(r"\A[a-z]{2}\Z"))
    order = _require_text(sort_by, "sort_by", max_len=20)
    if order not in ("publishedAt", "relevancy", "popularity"):
        raise ValidationError(f"sort_by inválido: {order!r}")
    params = {
        "q": term,
        "language": lang,
        "sortBy": order,
        "pageSize": str(count),
    }
    url = "https://newsapi.org/v2/everything?" + urlencode(params)
    return _newsapi_fetch(_resolve_fetcher(fetcher), url, key)


def newsapi_top_headlines(
    limit: int = 10,
    country: str = "br",
    category: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as manchetes do NewsAPI por país (e categoria, opcional).

    Exige ``NEWSAPI_API_KEY`` no ambiente. Categorias: business,
    entertainment, general, health, science, sports, technology.
    Devolve ``{"source", "ok", "total_results", "articles": [...]}``.
    """
    key = _require_key("NEWSAPI_API_KEY")
    if key is None:
        return _missing_key("newsapi", "NEWSAPI_API_KEY")
    count = _require_limit(limit)
    country_code = _require_code(country, "country", _COUNTRY_RE)
    params = {"country": country_code, "pageSize": str(count)}
    if category is not None:
        cat = _require_text(category, "category", max_len=30).lower()
        if cat not in ("business", "entertainment", "general", "health",
                       "science", "sports", "technology"):
            raise ValidationError(f"category inválida: {cat!r}")
        params["category"] = cat
    url = "https://newsapi.org/v2/top-headlines?" + urlencode(params)
    return _newsapi_fetch(_resolve_fetcher(fetcher), url, key)


# ---------------------------------------------------------------------------
# 11. Mediastack — notícias em tempo real (chave grátis: MEDIASTACK_API_KEY)
# ---------------------------------------------------------------------------

def _mediastack_article_summary(article: dict[str, Any]) -> dict[str, Any]:
    """Resume um artigo do Mediastack num dicionário estável."""
    return {
        "title": _str(article.get("title")),
        "description": _str(article.get("description")),
        "author": _str(article.get("author")),
        "url": _str(article.get("url")),
        "image": _str(article.get("image")),
        "category": _str(article.get("category")),
        "language": _str(article.get("language")),
        "country": _str(article.get("country")),
        "published_at": _str(article.get("published_at")),
        "source": _str(article.get("source")),
    }


def _mediastack_fetch(
    fetcher: Callable[..., FetchResult],
    url: str,
) -> dict[str, Any]:
    """GET da API Mediastack; devolve o retorno padrão com os artigos."""
    # O plano grátis do Mediastack só atende HTTP (o HTTPS exige plano pago).
    data, result, error = _fetch_json(
        fetcher, url, "mediastack", MEDIASTACK_HOST,
        headers={"Accept": "application/json"},
        allow_http=True,
    )
    if error is not None or result is None:
        return error or {"source": "mediastack", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("mediastack", "o Mediastack devolveu um JSON inesperado", result)
    api_error = data.get("error")
    if isinstance(api_error, dict):
        detail = _str(api_error.get("message")) or _str(api_error.get("code")) or "erro desconhecido"
        return _fail("mediastack", f"o Mediastack devolveu um erro: {detail}", result)
    articles = data.get("data") if isinstance(data.get("data"), list) else []
    pagination = data.get("pagination") if isinstance(data.get("pagination"), dict) else {}
    out = {
        "source": "mediastack",
        "ok": True,
        "total": _int(pagination.get("total")),
        "articles": [_mediastack_article_summary(a) for a in articles if isinstance(a, dict)],
    }
    return _with_rate_limit(out, result)


def mediastack_search(
    keywords: str,
    limit: int = 10,
    countries: str = "BR",
    languages: str = "pt",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca notícias no Mediastack por palavras-chave.

    Exige ``MEDIASTACK_API_KEY`` no ambiente (500 req/mês no plano grátis).
    ``countries`` e ``languages`` aceitam códigos separados por vírgula
    (ex.: ``"BR,US"``). Devolve ``{"source", "ok", "total", "articles": [...]}``.
    """
    key = _require_key("MEDIASTACK_API_KEY")
    if key is None:
        return _missing_key("mediastack", "MEDIASTACK_API_KEY")
    terms = _require_text(keywords, "keywords")
    count = _require_limit(limit)
    country_list = [c.strip().upper() for c in countries.split(",") if c.strip()]
    if not country_list or any(not _REGION_RE.match(c) for c in country_list):
        raise ValidationError("countries inválido: use códigos de país separados por vírgula (ex.: BR,US)")
    lang_list = [l.strip().lower() for l in languages.split(",") if l.strip()]
    if not lang_list or any(not re.match(r"\A[a-z]{2}\Z", l) for l in lang_list):
        raise ValidationError("languages inválido: use códigos de idioma separados por vírgula (ex.: pt,en)")
    params = {
        "access_key": key,
        "keywords": terms,
        "countries": ",".join(country_list),
        "languages": ",".join(lang_list),
        "limit": str(count),
    }
    url = "http://api.mediastack.com/v1/news?" + urlencode(params)
    return _mediastack_fetch(_resolve_fetcher(fetcher), url)


def mediastack_latest(
    limit: int = 10,
    countries: str = "BR",
    languages: str = "pt",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as notícias mais recentes do Mediastack por país e idioma.

    Exige ``MEDIASTACK_API_KEY`` no ambiente. Devolve
    ``{"source", "ok", "total", "articles": [...]}``.
    """
    key = _require_key("MEDIASTACK_API_KEY")
    if key is None:
        return _missing_key("mediastack", "MEDIASTACK_API_KEY")
    count = _require_limit(limit)
    country_list = [c.strip().upper() for c in countries.split(",") if c.strip()]
    if not country_list or any(not _REGION_RE.match(c) for c in country_list):
        raise ValidationError("countries inválido: use códigos de país separados por vírgula (ex.: BR,US)")
    lang_list = [l.strip().lower() for l in languages.split(",") if l.strip()]
    if not lang_list or any(not re.match(r"\A[a-z]{2}\Z", l) for l in lang_list):
        raise ValidationError("languages inválido: use códigos de idioma separados por vírgula (ex.: pt,en)")
    params = {
        "access_key": key,
        "countries": ",".join(country_list),
        "languages": ",".join(lang_list),
        "limit": str(count),
    }
    url = "http://api.mediastack.com/v1/news?" + urlencode(params)
    return _mediastack_fetch(_resolve_fetcher(fetcher), url)
