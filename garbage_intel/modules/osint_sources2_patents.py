"""Conectores OSINT de patentes (área 19.8 da expansão OSINT).

Cobre patentes europeias e mundiais (EPO Open Patent Services — OPS),
patentes e aplicações dos EUA (USPTO Open Data Portal e USPTO PEDS),
busca mundial via Espacenet (API pelo OPS), Google Patents e WIPO
PATENTSCOPE (só web, sem API pública usável) e o grafo de patentes e
artigos do Lens.org.

Limitação LGPD: patentes são documentos públicos por desenho — inventor,
requerente, título e resumo já são publicados pelos escritórios de
patentes. Mesmo assim, nome de inventor é dado pessoal: use apenas para
investigação lícita, com finalidade legítima, não cruze com dados
restritos e não exponha dados de contato que apareçam nas respostas.
Nenhuma função aqui acessa contas, assinaturas ou serviços autenticados;
chaves de API, quando necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (consulta vazia, número de patente
malformado, número de aplicação inválido, limite fora do intervalo)
levanta ``ValidationError``.

Endpoints: a busca na web para confirmar cada host/caminho não pôde ser
concluída no momento da escrita (timeout da ferramenta de busca), por
isso os caminhos seguem a seção 19.8 do relatório de fontes OSINT e a
documentação pública conhecida de cada API. Os caminhos com incerteza
estão marcados na docstring de cada função (USPTO Open Data Portal,
PATENTSCOPE e PEDS); se um endpoint mudar, a função devolve
``ok: False`` com o HTTP recebido em vez de levantar exceção.

Fontes só-web (Espacenet, Google Patents, WIPO PATENTSCOPE): não há
scraping — a função pública monta e devolve a URL de busca pública para
abrir no navegador. O Espacenet ainda oferece busca por API através do
OPS, quando as credenciais do EPO estiverem configuradas.
"""

from __future__ import annotations

import base64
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
    # EPO Open Patent Services (OPS)
    "ops_search",
    "ops_biblio",
    "ops_family",
    "ops_legal",
    # USPTO Open Data Portal
    "uspto_search",
    # Espacenet
    "espacenet_search_url",
    "espacenet_search",
    # Google Patents
    "google_patents_search_url",
    "google_patents_patent_url",
    # WIPO PATENTSCOPE
    "patentscope_search_url",
    # Lens.org
    "lens_patent_search",
    "lens_scholar_search",
    # USPTO PEDS
    "peds_search",
    "peds_application",
]

SOURCES: dict[str, dict[str, Any]] = {
    "epo_ops": {
        "name": "EPO Open Patent Services (OPS)",
        "url": "https://ops.epo.org",
        "needs_key": True,
        "free_tier": "registro grátis; 4 GB/semana",
        "functions": ["ops_search", "ops_biblio", "ops_family", "ops_legal"],
    },
    "uspto": {
        "name": "USPTO Open Data Portal",
        "url": "https://developer.uspto.gov",
        "needs_key": True,
        "free_tier": "grátis; chave grátis (registro no portal)",
        "functions": ["uspto_search"],
    },
    "espacenet": {
        "name": "Espacenet",
        "url": "https://worldwide.espacenet.com",
        "needs_key": False,
        "free_tier": "grátis na web; API via OPS",
        "functions": ["espacenet_search_url", "espacenet_search"],
    },
    "google_patents": {
        "name": "Google Patents",
        "url": "https://patents.google.com",
        "needs_key": False,
        "free_tier": "grátis na web; sem API oficial",
        "functions": ["google_patents_search_url", "google_patents_patent_url"],
    },
    "patentscope": {
        "name": "WIPO PATENTSCOPE",
        "url": "https://patentscope.wipo.int",
        "needs_key": False,
        "free_tier": "grátis na web; API paga (não usada)",
        "functions": ["patentscope_search_url"],
    },
    "lens": {
        "name": "Lens.org",
        "url": "https://api.lens.org",
        "needs_key": True,
        "free_tier": "grátis p/ uso não comercial; conta grátis",
        "functions": ["lens_patent_search", "lens_scholar_search"],
    },
    "peds": {
        "name": "USPTO PEDS",
        "url": "https://ped.uspto.gov",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["peds_search", "peds_application"],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_OPS_API = "https://ops.epo.org/3.2"
_OPS_HOST = ("ops.epo.org",)
_USPTO_API = "https://developer.uspto.gov/api/v1/patent/search"
_USPTO_HOST = ("developer.uspto.gov",)
_LENS_API = "https://api.lens.org"
_LENS_HOST = ("api.lens.org",)
_PEDS_API = "https://ped.uspto.gov/api/queries"
_PEDS_HOST = ("ped.uspto.gov",)

_PATENT_NUMBER_RE = re.compile(r"\A(?:[A-Z]{2})?\d{4,12}[A-Z]\d?\Z")
_PATENT_NUMBER_BARE_RE = re.compile(r"\A\d{4,12}\Z")
_APPLICATION_NUMBER_RE = re.compile(r"\A\d{6,12}\Z")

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


def _require_patent_number(value: Any) -> str:
    """Exige número de patente (``EP3845678A1``, ``US11234567B2`` ou só dígitos).

    Normaliza para maiúsculas sem espaços ou hífens; levanta
    ``ValidationError`` quando o formato não é reconhecível.
    """
    number = _require_text(value, "publication_number")
    normalized = number.upper().replace(" ", "").replace("-", "").replace("/", "")
    if _PATENT_NUMBER_RE.match(normalized) or _PATENT_NUMBER_BARE_RE.match(normalized):
        return normalized
    raise ValidationError(
        f"número de patente inválido: {number} "
        "(ex.: EP3845678A1, US11234567B2 ou só os dígitos)"
    )


def _require_application_number(value: Any) -> str:
    """Exige número de aplicação do USPTO (6 a 12 dígitos).

    Aceita formatos com barra ou vírgula (``15/777,027`` vira
    ``15777027``); levanta ``ValidationError`` caso contrário.
    """
    number = _require_text(value, "application_number")
    normalized = number.replace(" ", "").replace("/", "").replace(",", "")
    if not _APPLICATION_NUMBER_RE.match(normalized):
        raise ValidationError(
            f"número de aplicação inválido: {number} "
            "(ex.: 15777027 ou 15/777,027)"
        )
    return normalized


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
    HTTP 404 devolve o marcador ``_not_found``: o chamador decide se 404
    significa "não encontrado" (``found: False``) ou erro.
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


def _post_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """POST JSON via FETCH; erro remoto vira dict, nunca exceção."""
    request_headers = {"Content-Type": "application/json"}
    if headers:
        request_headers.update(headers)
    return _fetch_json(
        source, url, hosts, headers=request_headers,
        method="POST", body=json.dumps(payload).encode("utf-8"),
    )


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


def _as_list(value: Any) -> list[Any]:
    """Normaliza valor único ou lista para lista (vazio quando ausente)."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _text(node: Any) -> str | None:
    """Extrai o texto de um nó OPS (``{"$": "..."}``) ou string direta."""
    if isinstance(node, str):
        return node or None
    if isinstance(node, dict):
        value = node.get("$") or node.get("#text")
        return value if isinstance(value, str) and value else None
    return None


def _first(node: Any) -> Any:
    """Primeiro elemento de uma lista, ou o próprio valor."""
    if isinstance(node, list):
        return node[0] if node else None
    return node


def _nested(data: Any, *keys: str) -> Any:
    """Navega dicionários aninhados, desembrulhando listas no primeiro item."""
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = _first(current.get(key))
    return current


def _raw(data: Any, *keys: str) -> Any:
    """Navega dicionários aninhados sem desembrulhar listas."""
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _find_result_list(data: Any, keys: tuple[str, ...] = ("results", "patents", "data", "items", "records")) -> list[Any]:
    """Encontra a lista de resultados num envelope JSON genérico."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return value
        nested = data.get("response")
        if isinstance(nested, dict):
            return _find_result_list(nested, keys)
    return []


def _join_names(names: Any) -> list[str]:
    """Normaliza nomes (strings ou dicts com ``name``) para lista de strings."""
    out: list[str] = []
    for item in _as_list(names):
        if isinstance(item, str) and item.strip():
            out.append(item)
        elif isinstance(item, dict):
            name = item.get("name")
            if isinstance(name, str) and name.strip():
                out.append(name)
            else:
                first = item.get("first_name") or ""
                last = item.get("last_name") or ""
                full = f"{first} {last}".strip()
                if full:
                    out.append(full)
    return out


# ---------------------------------------------------------------------------
# EPO Open Patent Services (OPS)
# ---------------------------------------------------------------------------

def _ops_token() -> tuple[str | None, dict[str, Any] | None]:
    """Obtém token OAuth2 do OPS (client credentials); erro vira dict.

    Credenciais em ``EPO_OPS_CLIENT_ID`` e ``EPO_OPS_CLIENT_SECRET``
    (registro grátis no portal do EPO). O token dura ~20 minutos; por
    simplicidade cada chamada busca um token novo.
    """
    client_id = _api_key("EPO_OPS_CLIENT_ID")
    client_secret = _api_key("EPO_OPS_CLIENT_SECRET")
    if client_id is None:
        return None, _missing_key("epo_ops", "EPO_OPS_CLIENT_ID")
    if client_secret is None:
        return None, _missing_key("epo_ops", "EPO_OPS_CLIENT_SECRET")
    credentials = base64.b64encode(
        f"{client_id}:{client_secret}".encode("utf-8")
    ).decode("ascii")
    data, err = _fetch_json(
        "epo_ops",
        f"{_OPS_API}/auth/accesstoken",
        _OPS_HOST,
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
        body=b"grant_type=client_credentials",
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("epo_ops", "endpoint de token do OPS não encontrado (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    token = data.get("access_token") if isinstance(data, dict) else None
    if not token:
        return None, _fail("epo_ops", "OPS não devolveu access_token; verifique as credenciais")
    return token, None


def _ops_auth_headers() -> tuple[dict[str, str] | None, dict[str, Any] | None]:
    """Cabeçalhos autenticados do OPS; erro vira dict."""
    token, err = _ops_token()
    if err is not None:
        return None, err
    return {"Authorization": f"Bearer {token}"}, None


def _ops_doc_ids(publication_reference: Any) -> dict[str, Any]:
    """Extrai identificadores (epodoc/docdb) de uma referência de publicação."""
    out: dict[str, Any] = {"epodoc": None, "docdb": None}
    doc_ids = publication_reference.get("document-id") if isinstance(publication_reference, dict) else None
    for doc_id in _as_list(doc_ids):
        if not isinstance(doc_id, dict):
            continue
        doc_type = doc_id.get("@document-id-type")
        value = _text(doc_id)
        if doc_type in ("epodoc", "docdb") and value:
            out[doc_type] = value
    return out


def _ops_search_results(query: str, limit: int) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Busca CQL no OPS; retorna (``{"total": n, "results": [...]}``, erro)."""
    headers, err = _ops_auth_headers()
    if err is not None:
        return None, err
    url = (f"{_OPS_API}/rest-services/published-data/search"
           f"?q={quote(query)}&Range=1-{limit}")
    data, err = _fetch_json("epo_ops", url, _OPS_HOST, headers=headers)
    if err is not None:
        if err.get("_not_found"):
            return {"total": 0, "results": []}, None
        return None, err
    search = _nested(data, "ops:world-patent-data", "ops:biblio-search")
    total = _as_int(_nested(search, "@total-result-count"))
    references = _as_list(_raw(search, "ops:search-result", "ops:publication-reference"))
    results = []
    for reference in references:
        if not isinstance(reference, dict):
            continue
        ids = _ops_doc_ids(reference)
        results.append({
            "epodoc": ids["epodoc"],
            "docdb": ids["docdb"],
            "publication_number": ids["epodoc"] or ids["docdb"],
        })
    return {"total": total, "results": results}, None


def ops_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca patentes no EPO OPS por consulta CQL (130M+ documentos).

    ``query`` usa a sintaxe CQL do OPS (ex.: ``ti=widget`` para título,
    ``pa=acme`` para requerente, ``in=lovelace`` para inventor). Registro
    grátis; credenciais em ``EPO_OPS_CLIENT_ID`` e
    ``EPO_OPS_CLIENT_SECRET``. Levanta ``ValidationError`` para consulta
    vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    payload, err = _ops_search_results(query, limit)
    if err is not None:
        return err
    return _ok("epo_ops", query=query, total=payload["total"],
               results=payload["results"])


def _ops_publication(path: str, publication_number: str,
                     suffix: str = "") -> tuple[Any | None, dict[str, Any] | None]:
    """GET autenticado num recurso OPS por número de publicação.

    Retorna ``(dados, None)`` ou ``(None, erro)``; 404 vira o marcador
    ``_not_found`` para o chamador decidir.
    """
    headers, err = _ops_auth_headers()
    if err is not None:
        return None, err
    url = (f"{_OPS_API}/rest-services/{path}/publication/epodoc/"
           f"{quote(publication_number)}{suffix}")
    return _fetch_json("epo_ops", url, _OPS_HOST, headers=headers)


def _ops_docdb_id(doc_ids: Any) -> dict[str, Any]:
    """Extrai país, número, tipo e data de um ``document-id`` docdb."""
    out: dict[str, Any] = {"country": None, "number": None, "kind": None, "date": None}
    for doc_id in _as_list(doc_ids):
        if not isinstance(doc_id, dict):
            continue
        if doc_id.get("@document-id-type") != "docdb":
            continue
        out["country"] = _text(doc_id.get("country"))
        out["number"] = _text(doc_id.get("doc-number"))
        out["kind"] = _text(doc_id.get("kind"))
        out["date"] = _text(doc_id.get("date"))
        break
    return out


def ops_biblio(publication_number: str) -> dict[str, Any]:
    """Dados bibliográficos de uma patente no EPO OPS (título, datas, partes, IPC).

    ``publication_number`` no formato epodoc (ex.: ``EP3845678A1``).
    Publicação inexistente devolve ``found: False``. Levanta
    ``ValidationError`` para número malformado.
    """
    number = _require_patent_number(publication_number)
    data, err = _ops_publication("published-data", number, suffix="/biblio")
    if err is not None:
        if err.get("_not_found"):
            return _ok("epo_ops", publication_number=number, found=False)
        return err
    document = _first(_nested(data, "ops:world-patent-data", "ops:exchange-documents",
                              "ops:exchange-document"))
    biblio = _nested(document, "ops:biblio") or {}
    applicants = _as_list(_raw(biblio, "ops:parties", "ops:applicants", "ops:applicant"))
    inventors = _as_list(_raw(biblio, "ops:parties", "ops:inventors", "ops:inventor"))
    ipc = [_text(item.get("ops:text")) for item in
           _as_list(_raw(biblio, "ops:classifications", "ops:classification-ipc"))
           if isinstance(item, dict)]
    publication = _ops_docdb_id(_raw(biblio, "ops:publication-reference", "document-id"))
    application = _ops_docdb_id(_raw(biblio, "ops:application-reference", "document-id"))
    return _ok(
        "epo_ops", publication_number=number, found=True,
        title=_text(_nested(biblio, "ops:invention-title")),
        publication_country=publication["country"],
        publication_date=publication["date"],
        kind=publication["kind"],
        application_number=application["number"],
        application_date=application["date"],
        applicants=[_text(_nested(item, "ops:applicant-name", "ops:name"))
                    for item in applicants if isinstance(item, dict)],
        inventors=[_text(_nested(item, "ops:inventor-name", "ops:name"))
                   for item in inventors if isinstance(item, dict)],
        ipc_classes=[code for code in ipc if code],
        abstract=_text(_nested(biblio, "ops:abstract", "ops:p")),
    )


def ops_family(publication_number: str) -> dict[str, Any]:
    """Família de patentes (membros INPADOC) no EPO OPS.

    ``publication_number`` no formato epodoc (ex.: ``EP3845678A1``).
    Publicação inexistente devolve ``found: False``. Levanta
    ``ValidationError`` para número malformado.
    """
    number = _require_patent_number(publication_number)
    data, err = _ops_publication("family", number)
    if err is not None:
        if err.get("_not_found"):
            return _ok("epo_ops", publication_number=number, found=False, members=[])
        return err
    members = _as_list(_raw(data, "ops:world-patent-data", "ops:patent-family",
                           "ops:family-member"))
    parsed = []
    for member in members:
        if not isinstance(member, dict):
            continue
        ids = _ops_doc_ids(member)
        parsed.append({
            "epodoc": ids["epodoc"],
            "docdb": ids["docdb"],
            "publication_number": ids["epodoc"] or ids["docdb"],
        })
    return _ok("epo_ops", publication_number=number, found=True, members=parsed)


def ops_legal(publication_number: str) -> dict[str, Any]:
    """Eventos legais de uma patente no EPO OPS (taxas, transferências, lapsos).

    ``publication_number`` no formato epodoc (ex.: ``EP3845678A1``).
    Publicação inexistente devolve ``found: False``. Levanta
    ``ValidationError`` para número malformado.
    """
    number = _require_patent_number(publication_number)
    data, err = _ops_publication("legal", number)
    if err is not None:
        if err.get("_not_found"):
            return _ok("epo_ops", publication_number=number, found=False, events=[])
        return err
    legal = _nested(data, "ops:world-patent-data", "ops:legal") or {}
    events = _as_list(legal.get("ops:legal-event"))
    if not events and isinstance(legal, dict):
        for value in legal.values():
            if isinstance(value, list):
                events = value
                break
    parsed = []
    for event in events:
        if not isinstance(event, dict):
            continue
        parsed.append({
            "code": event.get("@code") or event.get("code"),
            "date": event.get("@date") or event.get("date"),
            "description": _text(event.get("ops:description")) or event.get("description"),
        })
    return _ok("epo_ops", publication_number=number, found=True, events=parsed)


# ---------------------------------------------------------------------------
# USPTO Open Data Portal
# ---------------------------------------------------------------------------

def uspto_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca patentes e aplicações dos EUA no USPTO Open Data Portal.

    Sucessor do PatentsView (aposentado em 20/03/2026). Chave grátis em
    ``USPTO_API_KEY`` (registro no portal). Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..100.

    Incerteza: o caminho exato do endpoint (``/api/v1/patent/search``)
    não pôde ser confirmado ao vivo no momento da escrita — validar em
    developer.uspto.gov antes de uso em produção; a resposta é lida de
    forma defensiva (listas ``results``/``patents``/``data``/``items``).
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    key = _api_key("USPTO_API_KEY")
    if key is None:
        return _missing_key("uspto", "USPTO_API_KEY")
    url = f"{_USPTO_API}?q={quote(query)}&limit={limit}"
    data, err = _fetch_json(
        "uspto", url, _USPTO_HOST, headers={"X-Api-Key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("uspto", "endpoint de busca do USPTO Open Data Portal não encontrado (HTTP 404); "
                                  "o caminho da API pode ter mudado — confira developer.uspto.gov",
                         rate=err.get("rate_limit"))
        return err
    results = []
    for item in _find_result_list(data):
        if not isinstance(item, dict):
            continue
        results.append({
            "patent_number": (item.get("patentNumber") or item.get("patent_number")
                              or item.get("publicationNumber")),
            "title": item.get("title") or item.get("patentTitle"),
            "inventors": _join_names(item.get("inventors") or item.get("inventorName")),
            "assignees": _join_names(item.get("assignees") or item.get("assigneeName")),
            "filing_date": item.get("filingDate") or item.get("appFilingDate"),
            "grant_date": item.get("grantDate") or item.get("patentGrantDate"),
            "abstract": item.get("abstract"),
        })
    total = None
    if isinstance(data, dict):
        total = _as_int(data.get("total") or data.get("totalResults") or data.get("count"))
    return _ok("uspto", query=query, total=total if total is not None else len(results),
               results=results)


# ---------------------------------------------------------------------------
# Espacenet (só web + busca via OPS)
# ---------------------------------------------------------------------------

def espacenet_search_url(query: str) -> dict[str, Any]:
    """Monta a URL de busca pública do Espacenet (130M+ documentos).

    Só web: o Espacenet não tem API própria — a função devolve a URL
    para abrir no navegador, sem scraping. Para busca por API, use
    :func:`espacenet_search` (via EPO OPS) ou :func:`ops_search`.
    Levanta ``ValidationError`` para consulta vazia.
    """
    query = _require_text(query, "query")
    url = f"https://worldwide.espacenet.com/patent/search?q={quote(query)}"
    return _ok("espacenet", query=query, search_url=url,
               note="Espacenet é só web (sem API própria); abra a URL no navegador. "
                    "Para busca por API, use espacenet_search (via OPS).")


def espacenet_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca mundial de patentes do Espacenet via API do EPO OPS.

    O Espacenet não tem API própria; a consulta é feita no OPS, que usa
    a mesma base (130M+ documentos). Exige as credenciais do OPS em
    ``EPO_OPS_CLIENT_ID`` e ``EPO_OPS_CLIENT_SECRET``. Levanta
    ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    payload, err = _ops_search_results(query, limit)
    if err is not None:
        if err.get("source") == "epo_ops":
            err = dict(err)
            err["source"] = "espacenet"
        return err
    return _ok("espacenet", query=query, total=payload["total"],
               results=payload["results"],
               note="Busca executada via EPO OPS (o Espacenet não tem API própria).")


# ---------------------------------------------------------------------------
# Google Patents (só web)
# ---------------------------------------------------------------------------

def google_patents_search_url(query: str) -> dict[str, Any]:
    """Monta a URL de busca pública do Google Patents (com tradução automática).

    Só web: o Google Patents não tem API oficial (bulk só via BigQuery) —
    a função devolve a URL para abrir no navegador, sem scraping.
    Levanta ``ValidationError`` para consulta vazia.
    """
    query = _require_text(query, "query")
    url = f"https://patents.google.com/?q={quote(query)}"
    return _ok("google_patents", query=query, search_url=url,
               note="Google Patents é só web (sem API oficial); abra a URL no navegador.")


def google_patents_patent_url(publication_number: str) -> dict[str, Any]:
    """Monta a URL pública de uma patente no Google Patents.

    Só web, sem scraping. Levanta ``ValidationError`` para número
    malformado.
    """
    number = _require_patent_number(publication_number)
    url = f"https://patents.google.com/patent/{number}/en"
    return _ok("google_patents", publication_number=number, patent_url=url,
               note="Google Patents é só web (sem API oficial); abra a URL no navegador.")


# ---------------------------------------------------------------------------
# WIPO PATENTSCOPE (só web)
# ---------------------------------------------------------------------------

def patentscope_search_url(query: str) -> dict[str, Any]:
    """Monta a URL de busca pública do WIPO PATENTSCOPE (aplicações PCT).

    Só web: a API do PATENTSCOPE é paga e não é usada aqui — a função
    devolve a URL de busca para abrir no navegador, sem scraping.
    Levanta ``ValidationError`` para consulta vazia.

    Incerteza: o formato exato da URL de resultados
    (``result.jsf?query=...``) não pôde ser confirmado ao vivo no
    momento da escrita; se a URL cair na página do formulário de busca,
    cole a consulta no campo de busca.
    """
    query = _require_text(query, "query")
    url = f"https://patentscope.wipo.int/search/en/result.jsf?query={quote(query)}"
    return _ok("patentscope", query=query, search_url=url,
               note="PATENTSCOPE é só web (API paga, não usada); abra a URL no navegador.")


# ---------------------------------------------------------------------------
# Lens.org
# ---------------------------------------------------------------------------

def _lens_search(collection: str, query: str, limit: int,
                 include: list[str]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Busca no Lens.org (``patent`` ou ``scholarly``); retorna (dados, erro)."""
    key = _api_key("LENS_API_KEY")
    if key is None:
        return None, _missing_key("lens", "LENS_API_KEY")
    payload = {
        "query": {"bool": {"must": [{"query_string": {"query": query}}]}},
        "size": limit,
        "include": include,
    }
    data, err = _post_json(
        "lens", f"{_LENS_API}/{collection}/search", _LENS_HOST, payload,
        headers={"Authorization": f"Bearer {key}"},
    )
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("lens", "resposta inesperada do Lens.org")
    total = _as_int(data.get("total"))
    return {"total": total, "items": _find_result_list(data)}, None


def lens_patent_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca patentes no Lens.org (mesmo grafo de patentes e artigos).

    Grátis para uso não comercial; token grátis em ``LENS_API_KEY``
    (conta no site do Lens). Levanta ``ValidationError`` para consulta
    vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    payload, err = _lens_search(
        "patent", query, limit,
        ["lens_id", "title", "abstract", "applicants", "inventors", "owners",
         "publication_date", "application_date", "jurisdiction", "doc_number",
         "kind_code", "cited_by_patent_count", "cites_patent_count",
         "simple_family_id"],
    )
    if err is not None:
        return err
    results = []
    for item in payload["items"]:
        if not isinstance(item, dict):
            continue
        results.append({
            "lens_id": item.get("lens_id"),
            "title": _text(item.get("title")) or item.get("title"),
            "abstract": _text(item.get("abstract")) or item.get("abstract"),
            "applicants": _join_names(item.get("applicants")),
            "inventors": _join_names(item.get("inventors")),
            "publication_date": item.get("publication_date"),
            "jurisdiction": item.get("jurisdiction"),
            "doc_number": item.get("doc_number"),
            "kind_code": item.get("kind_code"),
            "cited_by_patent_count": item.get("cited_by_patent_count"),
        })
    total = payload["total"] if payload["total"] is not None else len(results)
    return _ok("lens", query=query, total=total, results=results)


def lens_scholar_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca artigos acadêmicos no Lens.org (mesmo grafo de patentes e artigos).

    Útil para ligar uma patente à literatura que a cita ou fundamenta.
    Token grátis em ``LENS_API_KEY``. Levanta ``ValidationError`` para
    consulta vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    payload, err = _lens_search(
        "scholarly", query, limit,
        ["lens_id", "title", "abstract", "authors", "publication_date",
         "journal", "external_ids", "cited_by_count"],
    )
    if err is not None:
        return err
    results = []
    for item in payload["items"]:
        if not isinstance(item, dict):
            continue
        journal = item.get("journal")
        results.append({
            "lens_id": item.get("lens_id"),
            "title": _text(item.get("title")) or item.get("title"),
            "abstract": _text(item.get("abstract")) or item.get("abstract"),
            "authors": _join_names(item.get("authors")),
            "publication_date": item.get("publication_date"),
            "journal": journal.get("name") if isinstance(journal, dict) else journal,
            "cited_by_count": item.get("cited_by_count"),
        })
    total = payload["total"] if payload["total"] is not None else len(results)
    return _ok("lens", query=query, total=total, results=results)


# ---------------------------------------------------------------------------
# USPTO PEDS
# ---------------------------------------------------------------------------

def _peds_query(search_text: str, limit: int) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Consulta o PEDS; retorna (``{"total": n, "docs": [...]}``, erro).

    Incerteza: o corpo da requisição (``searchText``/``qf``/``fl``/``rows``)
    e o envelope da resposta seguem a documentação pública conhecida do
    PEDS; não puderam ser confirmados ao vivo no momento da escrita.
    """
    payload = {
        "searchText": search_text,
        "qf": "applId patentNumber appStatus_txt inventorName applicantName",
        "fl": "applId,patentNumber,appFilingDate,appStatus,appType,"
              "inventorName,applicantName",
        "sort": "applId asc",
        "facet": False,
        "mm": "100%",
        "rows": limit,
        "start": 0,
    }
    data, err = _post_json("peds", _PEDS_API, _PEDS_HOST, payload)
    if err is not None:
        return None, err
    response = _nested(data, "queryResults", "searchResponse", "response")
    if not isinstance(response, dict):
        response = data if isinstance(data, dict) else {}
    docs = _find_result_list(response, ("docs", "results", "data"))
    total = _as_int(response.get("numFound") or response.get("total"))
    return {"total": total if total is not None else len(docs), "docs": docs}, None


def _peds_doc(doc: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um documento de aplicação do PEDS."""
    return {
        "application_number": doc.get("applId") or doc.get("applicationNumber"),
        "patent_number": doc.get("patentNumber"),
        "filing_date": doc.get("appFilingDate"),
        "status": doc.get("appStatus"),
        "application_type": doc.get("appType"),
        "inventors": _join_names(doc.get("inventorName")),
        "applicants": _join_names(doc.get("applicantName")),
    }


def peds_search(search_text: str, limit: int = 10) -> dict[str, Any]:
    """Busca aplicações de patente no USPTO PEDS (status e file wrapper).

    ``search_text`` aceita a sintaxe do PEDS (ex.: ``AN/15777027`` por
    número de aplicação, ``IN/lovelace`` por inventor). API grátis, sem
    chave. Levanta ``ValidationError`` para busca vazia ou limite fora
    de 1..100.
    """
    search_text = _require_text(search_text, "search_text")
    limit = _require_limit(limit)
    payload, err = _peds_query(search_text, limit)
    if err is not None:
        return err
    return _ok("peds", search_text=search_text, total=payload["total"],
               applications=[_peds_doc(doc) for doc in payload["docs"]
                             if isinstance(doc, dict)])


def peds_application(application_number: str) -> dict[str, Any]:
    """Status de uma aplicação de patente no USPTO PEDS, pelo número.

    ``application_number`` com 6 a 12 dígitos (ex.: ``15777027`` ou
    ``15/777,027``). Aplicação inexistente devolve ``found: False``.
    API grátis, sem chave. Levanta ``ValidationError`` para número
    inválido.
    """
    number = _require_application_number(application_number)
    payload, err = _peds_query(f"AN/{number}", 1)
    if err is not None:
        return err
    docs = [doc for doc in payload["docs"] if isinstance(doc, dict)]
    if not docs:
        return _ok("peds", application_number=number, found=False)
    doc = _peds_doc(docs[0])
    doc["application_number"] = number
    return _ok("peds", found=True, **doc)
