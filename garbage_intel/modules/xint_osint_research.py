"""Educação e pesquisa acadêmica para OSINT (expansão *INT — módulo xint_osint_research).

Conectores públicos de leitura para literatura e organizações de pesquisa:
DBLP, HAL (archives-ouvertes), DOAB, medRxiv, OSF Preprints, Papers with
Code, ROR e os dados abertos do INEP (IDEB, via CKAN do dados.gov.br).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só registros públicos (metadados de
publicações, preprints e organizações de pesquisa). Nada aqui acessa dado
restrito, burla autenticação ou identifica pessoas fora do contexto público
da fonte; trate qualquer dado pessoal que apareça nos resultados como dado
público sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_research_dblp_author",
    "osint_research_dblp_venue",
    "osint_research_hal_search",
    "osint_research_doab_search",
    "osint_research_medrxiv_by_date",
    "osint_research_osf_preprint_search",
    "osint_research_pwc_papers",
    "osint_research_ror_search",
    "osint_research_ror_by_id",
    "osint_research_inep_ideb",
]

SOURCES: dict[str, dict[str, Any]] = {
    "dblp": {
        "name": "DBLP",
        "url": "https://dblp.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_research_dblp_author",
            "osint_research_dblp_venue",
        ],
    },
    "hal": {
        "name": "HAL (arquivo aberto francês)",
        "url": "https://api.archives-ouvertes.fr",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_research_hal_search"],
    },
    "doab": {
        "name": "DOAB",
        "url": "https://doab.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_research_doab_search"],
    },
    "medrxiv": {
        "name": "medRxiv",
        "url": "https://api.medrxiv.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_research_medrxiv_by_date"],
    },
    "osf": {
        "name": "OSF Preprints",
        "url": "https://api.osf.io",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_research_osf_preprint_search"],
    },
    "pwc": {
        "name": "Papers with Code",
        "url": "https://api.paperswithcode.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_research_pwc_papers"],
    },
    "ror": {
        "name": "ROR (Research Organization Registry)",
        "url": "https://api.ror.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_research_ror_search",
            "osint_research_ror_by_id",
        ],
    },
    "inep": {
        "name": "INEP — dados abertos",
        "url": "https://dados.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (download via dados.gov.br)",
        "functions": ["osint_research_inep_ideb"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_MAX_CSV_BYTES = 32 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

DBLP_HOST = "dblp.org"
HAL_HOST = "api.archives-ouvertes.fr"
DOAB_HOST = "doab.org"
MEDRXIV_HOST = "api.medrxiv.org"
OSF_HOST = "api.osf.io"
PWC_HOST = "api.paperswithcode.com"
ROR_HOST = "api.ror.org"
DADOS_GOV_HOST = "dados.gov.br"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_YEAR_RE = re.compile(r"\A\d{4}\Z")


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


def _names(value: Any) -> list[str]:
    """Normaliza autores/nomes (dicts com 'text'/'name' ou strings)."""
    names: list[str] = []
    for item in _list(value):
        if isinstance(item, dict):
            name = _str(item.get("text")) or _str(item.get("name"))
        else:
            name = _str(item)
        if name:
            names.append(name)
    return names


def _csv_rows(body: bytes, source: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Faz o parse de um CSV (detecta o separador); devolve (linhas, erro)."""
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = body.decode("latin-1")
        except UnicodeDecodeError:
            return [], _fail(source, "o CSV não pôde ser decodificado")
    try:
        rows = [dict(r) for r in csv.DictReader(io.StringIO(text)) if r]
    except csv.Error as exc:
        return [], _fail(source, f"o CSV não pôde ser lido: {exc}")
    if rows and len(rows[0]) == 1:
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=";,|\t")
        except csv.Error:
            dialect = None
        if dialect is not None:
            try:
                rows = [
                    dict(r)
                    for r in csv.DictReader(io.StringIO(text), dialect=dialect)
                    if r
                ]
            except csv.Error:
                pass
    return rows, None


# ---------------------------------------------------------------------------
# 1. DBLP — bibliografia de ciência da computação (sem chave)
# ---------------------------------------------------------------------------

def _dblp_publ_summary(info: dict[str, Any]) -> dict[str, Any]:
    """Resume uma publicação do DBLP num dicionário estável."""
    authors = info.get("authors")
    author_list: list[str] = []
    if isinstance(authors, dict):
        author_list = _names(authors.get("author"))
    elif isinstance(authors, list):
        author_list = _names(authors)
    return {
        "titulo": _str(info.get("title")),
        "autores": author_list,
        "venue": _str(info.get("venue")),
        "ano": _int(info.get("year")),
        "tipo": _str(info.get("type")),
        "doi": _str(info.get("doi")),
        "url": _str(info.get("url")),
    }


def _dblp_publ_search(
    fetcher: Callable[..., FetchResult],
    query: str,
    count: int,
) -> tuple[list[dict[str, Any]], int | None, FetchResult | None, dict[str, Any] | None]:
    """Busca publicações no DBLP; devolve (publicações, total, resultado, erro)."""
    params = {"q": query, "format": "json", "h": str(count)}
    url = "https://dblp.org/search/publ/api?" + urlencode(params)
    data, result, error = _fetch_json(
        fetcher, url, "dblp", DBLP_HOST, headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return [], None, None, error
    if not isinstance(data, dict):
        return [], None, None, _fail("dblp", "o DBLP devolveu um JSON inesperado", result)
    payload = data.get("result") if isinstance(data.get("result"), dict) else {}
    hits = payload.get("hits") if isinstance(payload.get("hits"), dict) else {}
    items = _list(hits.get("hit"))
    pubs = [
        _dblp_publ_summary(h.get("info"))
        for h in items
        if isinstance(h, dict) and isinstance(h.get("info"), dict)
    ]
    return pubs, _int(hits.get("@total")), result, None


def osint_research_dblp_author(
    autor: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as publicações de um autor de computação (DBLP).

    Devolve ``{"source", "ok", "total", "publicacoes": [...]}`` com título,
    autores, veículo, ano e DOI.
    """
    name = _require_text(autor, "autor")
    count = _require_limit(limit)
    pubs, total, result, error = _dblp_publ_search(
        _resolve_fetcher(fetcher), f"author:{name}", count,
    )
    if error is not None or result is None:
        return error or {"source": "dblp", "ok": False, "error": "erro desconhecido"}
    out = {"source": "dblp", "ok": True, "total": total, "publicacoes": pubs}
    return _with_rate_limit(out, result)


def osint_research_dblp_venue(
    venue: str,
    ano: int,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as publicações de uma conferência/periódico num ano (DBLP).

    Devolve ``{"source", "ok", "total", "publicacoes": [...]}`` com título,
    autores e ano.
    """
    name = _require_text(venue, "venue")
    year = _require_year(ano, "ano")
    count = _require_limit(limit)
    pubs, total, result, error = _dblp_publ_search(
        _resolve_fetcher(fetcher), f"venue:{name} year:{year}", count,
    )
    if error is not None or result is None:
        return error or {"source": "dblp", "ok": False, "error": "erro desconhecido"}
    out = {"source": "dblp", "ok": True, "total": total, "publicacoes": pubs}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. HAL — arquivo aberto francês (sem chave)
# ---------------------------------------------------------------------------

def osint_research_hal_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no arquivo HAL por termo, autor ou instituição.

    Devolve ``{"source", "ok", "total", "documentos": [...]}`` com título,
    autores, ano, tipo e URL.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {
        "q": term,
        "fl": "title_s,authFullName_s,producedDate_s,docType_s,uri_s",
        "rows": str(count),
        "wt": "json",
    }
    url = "https://api.archives-ouvertes.fr/search/hal/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "hal", HAL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "hal", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("hal", "o HAL devolveu um JSON inesperado", result)
    response = data.get("response") if isinstance(data.get("response"), dict) else {}
    docs = _list(response.get("docs"))
    items = [
        {
            "titulo": _str(_list(d.get("title_s"))[0]) if _list(d.get("title_s")) else _str(d.get("title_s")),
            "autores": _names(d.get("authFullName_s")),
            "ano": _int(str(d.get("producedDate_s"))[:4]) if d.get("producedDate_s") else None,
            "tipo": _str(d.get("docType_s")),
            "url": _str(d.get("uri_s")),
        }
        for d in docs if isinstance(d, dict)
    ]
    out = {
        "source": "hal",
        "ok": True,
        "total": _int(response.get("numFound")),
        "documentos": items,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. DOAB — livros de acesso aberto (sem chave)
# ---------------------------------------------------------------------------

def osint_research_doab_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca livros de acesso aberto por termo (DOAB).

    Devolve ``{"source", "ok", "total", "livros": [...]}`` com título,
    autores, editora, ano e URL.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"query": term, "page": "1", "pageSize": str(count)}
    url = "https://doab.org/api/v1/search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "doab", DOAB_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "doab", "ok": False, "error": "erro desconhecido"}
    items: list[dict[str, Any]] = []
    total: int | None = None
    if isinstance(data, dict):
        total = _int(data.get("total")) or _int(data.get("count"))
        raw = _list(data.get("results")) or _list(data.get("books")) or _list(data.get("data"))
    elif isinstance(data, list):
        raw = [i for i in data if isinstance(i, dict)]
    else:
        return _fail("doab", "o DOAB devolveu um JSON inesperado", result)
    for book in raw:
        if not isinstance(book, dict):
            continue
        items.append({
            "titulo": _str(book.get("title")),
            "autores": _names(book.get("authors")) or _names(book.get("author")),
            "editora": _str(book.get("publisher")),
            "ano": _int(book.get("year")) or _int(book.get("publishedYear")),
            "url": _str(book.get("url")) or _str(book.get("link")),
        })
    out = {"source": "doab", "ok": True, "total": total, "livros": items}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. medRxiv — preprints de saúde por data (sem chave)
# ---------------------------------------------------------------------------

def osint_research_medrxiv_by_date(
    data_inicial: str,
    data_final: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista preprints de saúde por intervalo de datas (medRxiv).

    Datas no formato AAAA-MM-DD. Devolve ``{"source", "ok", "total",
    "preprints": [...]}`` com DOI, título, autores e data.
    """
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    count = _require_limit(limit)
    url = f"https://api.medrxiv.org/details/medrxiv/{start}/{end}/0/json"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "medrxiv", MEDRXIV_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "medrxiv", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("medrxiv", "o medRxiv devolveu um JSON inesperado", result)
    items = _list(data.get("collection"))[:count]
    preprints = [
        {
            "doi": _str(i.get("doi")),
            "titulo": _str(i.get("title")),
            "autores": _str(i.get("authors")),
            "data": _str(i.get("date")),
            "categoria": _str(i.get("category")),
            "versao": _str(i.get("version")),
        }
        for i in items if isinstance(i, dict)
    ]
    messages = _list(data.get("messages"))
    total = None
    if messages and isinstance(messages[0], dict):
        total = _int(messages[0].get("total"))
    out = {
        "source": "medrxiv",
        "ok": True,
        "total": total,
        "preprints": preprints,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. OSF Preprints — preprints multidisciplinares (sem chave)
# ---------------------------------------------------------------------------

def osint_research_osf_preprint_search(
    termo: str,
    provedor: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca preprints do OSF por termo e provedor (PsyArXiv, SocArXiv...).

    Devolve ``{"source", "ok", "total", "preprints": [...]}`` com id, título,
    provedor e data.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "filter[title]": term,
        "page[size]": str(count),
    }
    if provedor is not None:
        params["filter[provider]"] = _require_text(provedor, "provedor", max_len=50)
    url = "https://api.osf.io/v2/preprints/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "osf", OSF_HOST,
        headers={"Accept": "application/vnd.api+json"},
    )
    if error is not None or result is None:
        return error or {"source": "osf", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("osf", "o OSF devolveu um JSON inesperado", result)
    items = _list(data.get("data"))
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    preprints = []
    for item in items:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        links = item.get("links") if isinstance(item.get("links"), dict) else {}
        preprints.append({
            "id": _str(item.get("id")),
            "titulo": _str(attrs.get("title")),
            "provedor": _str(attrs.get("provider")),
            "data": _str(attrs.get("date_created")),
            "doi": _str(attrs.get("doi")),
            "url": _str(links.get("html")),
        })
    out = {
        "source": "osf",
        "ok": True,
        "total": _int(meta.get("total")),
        "preprints": preprints,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. Papers with Code — papers com código por tarefa (sem chave)
# ---------------------------------------------------------------------------

def osint_research_pwc_papers(
    tarefa: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista papers com código por tarefa de ML (Papers with Code).

    ``tarefa`` é o slug da tarefa (ex.: ``"image-classification"``).
    Devolve ``{"source", "ok", "total", "papers": [...]}`` com título,
    tarefa, estrelas e repositório.
    """
    task = _require_text(tarefa, "tarefa", max_len=200)
    count = _require_limit(limit)
    params = {"items_per_page": str(count)}
    url = (
        "https://api.paperswithcode.com/v1/tasks/"
        + quote(task, safe="")
        + "/papers/?"
        + urlencode(params)
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "pwc", PWC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "pwc", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("pwc", "o Papers with Code devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    papers = []
    for item in items:
        if not isinstance(item, dict):
            continue
        paper = item.get("paper") if isinstance(item.get("paper"), dict) else {}
        repo = paper.get("repository") if isinstance(paper.get("repository"), dict) else {}
        papers.append({
            "titulo": _str(paper.get("title")),
            "tarefa": task,
            "estrelas": _int(repo.get("stars")) or _int(item.get("stars")),
            "repositorio": _str(repo.get("url")) or _str(paper.get("url_abs")),
            "url": _str(paper.get("url_abs")),
        })
    out = {
        "source": "pwc",
        "ok": True,
        "total": _int(data.get("count")),
        "papers": papers,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. ROR — organizações de pesquisa (sem chave)
# ---------------------------------------------------------------------------

def _ror_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume uma organização do ROR num dicionário estável."""
    country = item.get("country") if isinstance(item.get("country"), dict) else {}
    names = _list(item.get("names"))
    display = next(
        (_str(n.get("value")) for n in names
         if isinstance(n, dict) and "ror_display" in _list(n.get("types"))),
        None,
    )
    return {
        "id": _str(item.get("id")),
        "nome": display or _str(item.get("name")),
        "pais": _str(country.get("country_code")) or _str(country.get("country_name")),
        "tipos": [t for t in (_str(x) for x in _list(item.get("types"))) if t],
        "links": [
            _str(link.get("value")) for link in _list(item.get("links"))
            if isinstance(link, dict) and _str(link.get("value"))
        ],
    }


def osint_research_ror_search(
    termo: str,
    pais: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca organizações de pesquisa por nome ou país (ROR).

    Devolve ``{"source", "ok", "total", "organizacoes": [...]}`` com id, nome,
    país e tipos.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params: dict[str, str] = {"query": term, "page[size]": str(count)}
    if pais is not None:
        code = _require_text(pais, "pais", max_len=2).upper()
        if not re.match(r"\A[A-Z]{2}\Z", code):
            raise ValidationError("pais precisa ser o código ISO de 2 letras")
        params["filter"] = f"country.country_code:{code}"
    url = "https://api.ror.org/v2/organizations?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "ror", ROR_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "ror", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("ror", "o ROR devolveu um JSON inesperado", result)
    items = _list(data.get("items"))
    out = {
        "source": "ror",
        "ok": True,
        "total": _int(data.get("number_of_results")),
        "organizacoes": [_ror_summary(i) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


def osint_research_ror_by_id(
    ror_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha uma organização por identificador ROR.

    Aceita o id curto (ex.: ``"02mhbdp94"``) ou a URL completa. Devolve
    ``{"source", "ok", "organizacao": {...}}`` com nome, país, tipos e links.
    """
    ident = _require_text(ror_id, "ror_id", max_len=200)
    if ident.startswith("https://ror.org/"):
        ident = ident.rsplit("/", 1)[-1]
    if not re.match(r"\A[0-9a-z]{9}\Z", ident):
        raise ValidationError("ror_id inválido (esperado o id de 9 caracteres, ex.: 02mhbdp94)")
    url = "https://api.ror.org/v2/organizations/" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "ror", ROR_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "ror", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("ror", "o ROR devolveu um JSON inesperado", result)
    out = {"source": "ror", "ok": True, "organizacao": _ror_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 8. INEP — IDEB por município ou escola (CKAN dados.gov.br)
# ---------------------------------------------------------------------------

def osint_research_inep_ideb(
    local: str,
    ano: int | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca o IDEB por município ou escola no dataset aberto do INEP.

    ``local`` é o nome do município/escola ou o código IBGE. O conjunto é
    descoberto no CKAN do dados.gov.br (busca por "IDEB") e o CSV é baixado e
    filtrado localmente. Devolve ``{"source", "ok", "total", "registros":
    [...]}`` com local, ano e IDEB.
    """
    term = _require_text(local, "local")
    year = _require_year(ano, "ano") if ano is not None else None
    count = _require_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    params = {"q": "IDEB", "rows": "5"}
    url = "https://dados.gov.br/api/3/action/package_search?" + urlencode(params)
    data, _, error = _fetch_json(fetch, url, "inep", DADOS_GOV_HOST)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("inep", "o dados.gov.br devolveu um JSON inesperado")
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    resource_url = None
    for package in _list(result.get("results")):
        if not isinstance(package, dict):
            continue
        for resource in _list(package.get("resources")):
            if not isinstance(resource, dict):
                continue
            fmt = (_str(resource.get("format")) or "").upper()
            link = _str(resource.get("url"))
            if link and fmt == "CSV":
                resource_url = link
                break
        if resource_url:
            break
    if resource_url is None:
        return _fail("inep", "nenhum recurso CSV do IDEB encontrado no dados.gov.br")
    csv_result, csv_error = _fetch(
        fetch, resource_url, "inep", "dados.gov.br",
        headers={"Accept": "text/csv, */*"},
        max_bytes=_MAX_CSV_BYTES,
    )
    if csv_error is not None or csv_result is None:
        return csv_error or {"source": "inep", "ok": False, "error": "erro desconhecido"}
    rows, parse_error = _csv_rows(csv_result.body, "inep")
    if parse_error is not None:
        return parse_error
    needle = term.lower()
    matches: list[dict[str, Any]] = []
    for row in rows:
        lowered = {str(k).lower(): v for k, v in row.items()}
        haystack = " ".join(str(v) for v in row.values() if v is not None).lower()
        if needle not in haystack:
            continue
        ideb = None
        for key, value in lowered.items():
            if "ideb" in key:
                ideb = _float(value)
                if ideb is not None:
                    break
        row_year = None
        for key, value in lowered.items():
            if key in ("ano", "ano_ideb") or key.endswith("_ano"):
                row_year = _int(value)
                break
        if year is not None and row_year is not None and row_year != year:
            continue
        local_value = None
        for key in ("municipio", "município", "nome_municipio", "escola", "nome_escola", "local"):
            if key in lowered and _str(lowered[key]):
                local_value = _str(lowered[key])
                break
        matches.append({
            "local": local_value or term,
            "ano": row_year if row_year is not None else year,
            "ideb": ideb,
        })
        if len(matches) >= count:
            break
    out = {"source": "inep", "ok": True, "total": len(matches), "registros": matches}
    return _with_rate_limit(out, csv_result)
