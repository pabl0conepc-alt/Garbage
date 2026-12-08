"""Patentes e marcas para OSINT (expansão *INT — módulo xint_osint_patents).

Conectores públicos de leitura para marcas: WIPO Global Brand Database,
EUIPO Trademark Search API e os dados abertos do INPI (via CKAN do
dados.gov.br, com download de CSV/ZIP do conjunto).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Ressalvas: o Global Brand Database da WIPO e a API de busca de marcas do
EUIPO não têm documentação pública estável do endpoint exato — as funções
usam a base oficial listada no relatório de pesquisa e estão marcadas como
"endpoint a confirmar". O USPTO TSDR foi excluído do manifesto (chave
gratuita obrigatória no portal) e não está implementado aqui.

Limitação LGPD: tudo aqui usa só registros públicos de marcas e patentes
(nome da marca, titular, país, status, classes). Nada aqui acessa dado
restrito, burla autenticação ou identifica pessoas fora do contexto público
da fonte; trate qualquer dado pessoal que apareça nos resultados como dado
público sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_patent_wipo_brand_search",
    "osint_patent_euipo_tm_search",
    "osint_patent_inpi_br_dataset",
]

SOURCES: dict[str, dict[str, Any]] = {
    "wipo_gbd": {
        "name": "WIPO Global Brand Database",
        "url": "https://branddb.wipo.int",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (web)",
        "functions": ["osint_patent_wipo_brand_search"],
    },
    "euipo": {
        "name": "EUIPO Trademark Search API",
        "url": "https://euipo.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_patent_euipo_tm_search"],
    },
    "inpi": {
        "name": "INPI — dados abertos",
        "url": "https://dados.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (download via dados.gov.br)",
        "functions": ["osint_patent_inpi_br_dataset"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_MAX_CSV_BYTES = 32 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

WIPO_HOST = "branddb.wipo.int"
EUIPO_HOST = "euipo.europa.eu"
DADOS_GOV_HOST = "dados.gov.br"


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


def _brand_items(data: Any) -> list[dict[str, Any]]:
    """Extrai a lista de marcas de respostas com chaves variadas."""
    if isinstance(data, list):
        return [i for i in data if isinstance(i, dict)]
    if isinstance(data, dict):
        for key in ("results", "trademarks", "docs", "data", "items", "records"):
            items = _list(data.get(key))
            if items:
                return [i for i in items if isinstance(i, dict)]
    return []


# ---------------------------------------------------------------------------
# 1. WIPO Global Brand Database — busca de marcas (endpoint a confirmar)
# ---------------------------------------------------------------------------

def osint_patent_wipo_brand_search(
    texto: str,
    pais: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca marcas no Global Brand Database por texto e país.

    ``pais`` é o código ISO de dois caracteres (ex.: ``"BR"``). Endpoint da
    base oficial da WIPO (a confirmar no provedor). Devolve
    ``{"source", "ok", "marcas": [...]}`` com marca, titular, país, status e
    classes.
    """
    term = _require_text(texto, "texto")
    count = _require_limit(limit)
    payload: dict[str, Any] = {"q": term, "rows": count}
    if pais is not None:
        code = _require_text(pais, "pais", max_len=2).upper()
        if not re.match(r"\A[A-Z]{2}\Z", code):
            raise ValidationError("pais precisa ser o código ISO de 2 letras")
        payload["country"] = code
    url = "https://branddb.wipo.int/branddb/en/api/search"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "wipo_gbd", WIPO_HOST,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
    )
    if error is not None or result is None:
        return error or {"source": "wipo_gbd", "ok": False, "error": "erro desconhecido"}
    marcas = [
        {
            "marca": _str(i.get("mark")) or _str(i.get("brand")) or _str(i.get("name")),
            "titular": _str(i.get("holder")) or _str(i.get("owner")),
            "pais": _str(i.get("country")) or _str(i.get("office")),
            "status": _str(i.get("status")),
            "classes": [
                _str(c) for c in _list(i.get("classes"))
                if _str(c)
            ] or _str(i.get("nice_class")),
            "numero": _str(i.get("number")) or _str(i.get("registration_number")),
        }
        for i in _brand_items(data)
    ]
    out = {"source": "wipo_gbd", "ok": True, "marcas": marcas}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. EUIPO — busca de marcas da UE (endpoint a confirmar)
# ---------------------------------------------------------------------------

def osint_patent_euipo_tm_search(
    texto: str,
    titular: str | None = None,
    status: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca marcas da UE por texto, titular e status.

    Endpoint da base oficial do EUIPO (a confirmar no provedor). Devolve
    ``{"source", "ok", "marcas": [...]}`` com marca, titular, status, classes
    e datas.
    """
    term = _require_text(texto, "texto")
    count = _require_limit(limit)
    params: dict[str, str] = {"query": term, "limit": str(count)}
    if titular is not None:
        params["holder"] = _require_text(titular, "titular")
    if status is not None:
        params["status"] = _require_text(status, "status", max_len=50)
    url = "https://euipo.europa.eu/api/trademarks/v1/search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "euipo", EUIPO_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "euipo", "ok": False, "error": "erro desconhecido"}
    marcas = [
        {
            "marca": _str(i.get("mark")) or _str(i.get("name")),
            "titular": _str(i.get("holder")) or _str(i.get("owner")),
            "status": _str(i.get("status")),
            "classes": [
                _str(c) for c in _list(i.get("classes"))
                if _str(c)
            ] or _str(i.get("nice_class")),
            "data_pedido": _str(i.get("filing_date")) or _str(i.get("application_date")),
            "data_registro": _str(i.get("registration_date")),
            "numero": _str(i.get("number")) or _str(i.get("application_number")),
        }
        for i in _brand_items(data)
    ]
    out = {"source": "euipo", "ok": True, "marcas": marcas}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. INPI — dados abertos (CKAN dados.gov.br + download de CSV/ZIP)
# ---------------------------------------------------------------------------

def _ckan_inpi_resource(
    fetcher: Callable[..., FetchResult],
    termo_busca: str,
) -> tuple[str | None, dict[str, Any] | None]:
    """Descobre um recurso CSV/ZIP do INPI no CKAN; devolve (url, erro)."""
    params = {"q": termo_busca, "rows": "5"}
    url = "https://dados.gov.br/api/3/action/package_search?" + urlencode(params)
    data, _, error = _fetch_json(fetcher, url, "inpi", DADOS_GOV_HOST)
    if error is not None:
        return None, error
    if not isinstance(data, dict):
        return None, _fail("inpi", "o dados.gov.br devolveu um JSON inesperado")
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    for package in _list(result.get("results")):
        if not isinstance(package, dict):
            continue
        for resource in _list(package.get("resources")):
            if not isinstance(resource, dict):
                continue
            fmt = (_str(resource.get("format")) or "").upper()
            link = _str(resource.get("url"))
            if link and fmt in ("CSV", "ZIP"):
                return link, None
    return None, _fail("inpi", "nenhum recurso CSV/ZIP do INPI encontrado no dados.gov.br")


def _csv_rows(body: bytes, source: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Faz o parse de um CSV (ou do primeiro CSV de um ZIP); devolve (linhas, erro)."""
    raw = body
    if body[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(body)) as archive:
                names = [n for n in archive.namelist() if n.lower().endswith(".csv")]
                if not names:
                    return [], _fail(source, "o ZIP do INPI não contém nenhum CSV")
                raw = archive.read(names[0])
        except zipfile.BadZipFile:
            return [], _fail(source, "o INPI devolveu um ZIP inválido")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw.decode("latin-1")
        except UnicodeDecodeError:
            return [], _fail(source, "o CSV do INPI não pôde ser decodificado")
    try:
        reader = csv.DictReader(io.StringIO(text))
        rows = [dict(r) for r in reader if r]
    except csv.Error as exc:
        return [], _fail(source, f"o CSV do INPI não pôde ser lido: {exc}")
    if rows and len(rows[0]) == 1:
        # Separador não era vírgula (ex.: ';' nos CSVs do INPI): tenta de novo.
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


def _pick(row: dict[str, Any], *fragments: str) -> str | None:
    """Primeiro valor cuja chave contenha um dos fragmentos (sem caixa)."""
    lowered = {str(k).lower(): v for k, v in row.items()}
    for fragment in fragments:
        for key, value in lowered.items():
            if fragment in key:
                text = _str(value)
                if text:
                    return text
    return None


def osint_patent_inpi_br_dataset(
    termo: str,
    url_recurso: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca marca/patente por termo no dataset aberto do INPI.

    Sem ``url_recurso``, o conjunto é descoberto no CKAN do dados.gov.br
    (busca por "INPI marca"); com ``url_recurso``, baixa direto o CSV (ou o
    ZIP com o CSV) indicado. Devolve ``{"source", "ok", "total",
    "registros": [...]}`` com tipo, número, titular e status.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    url = url_recurso
    if url is None:
        url, error = _ckan_inpi_resource(fetch, "INPI marca")
        if error is not None or url is None:
            return error or {"source": "inpi", "ok": False, "error": "erro desconhecido"}
    host = "dados.gov.br" if "dados.gov.br" in url else None
    if host is None:
        from urllib.parse import urlsplit
        host = urlsplit(url).netloc
    result, error = _fetch(
        fetch, url, "inpi", host,
        headers={"Accept": "text/csv, application/zip, */*"},
        max_bytes=_MAX_CSV_BYTES,
    )
    if error is not None or result is None:
        return error or {"source": "inpi", "ok": False, "error": "erro desconhecido"}
    rows, parse_error = _csv_rows(result.body, "inpi")
    if parse_error is not None:
        return parse_error
    needle = term.lower()
    matches: list[dict[str, Any]] = []
    for row in rows:
        haystack = " ".join(str(v) for v in row.values() if v is not None).lower()
        if needle not in haystack:
            continue
        matches.append({
            "tipo": _pick(row, "tipo", "natureza", "categoria"),
            "numero": _pick(row, "numero", "processo", "pedido", "registro"),
            "marca": _pick(row, "marca", "titulo", "nome"),
            "titular": _pick(row, "titular", "depositante", "requerente"),
            "status": _pick(row, "status", "situacao", "situação"),
        })
        if len(matches) >= count:
            break
    out = {"source": "inpi", "ok": True, "total": len(matches), "registros": matches}
    return _with_rate_limit(out, result)
