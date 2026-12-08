"""Conectores OSINT acadêmicos e de acesso aberto (área 19.6 da expansão OSINT).

Cobre preprints (arXiv, bioRxiv), literatura biomédica (PubMed
E-utilities, Europe PMC), localizadores de cópia aberta (Unpaywall),
diretórios de acesso aberto (DOAJ), grafos de pesquisa (OpenAIRE,
DataCite, OpenCitations) e repositórios (Zenodo).

Limitação LGPD: estas fontes tratam de publicações científicas públicas
— títulos, resumos, autores e afiliações já publicados. Mesmo assim,
nome de autor é dado pessoal: use apenas para investigação lícita, com
finalidade legítima, não cruze com dados restritos e não exponha dados
de contato (como e-mails de autores) que apareçam nas respostas.
Nenhuma função aqui acessa contas, assinaturas ou serviços autenticados;
chaves de API, quando opcionais, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON/XML inválido, timeout)
não levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (DOI malformado, PMID não numérico,
data fora do formato, limite fora do intervalo) levanta ``ValidationError``.

Endpoints: os caminhos usados são os das APIs públicas documentadas de
cada fonte (conforme a seção 19.6 do relatório de fontes OSINT). A busca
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
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # arXiv
    "arxiv_search",
    "arxiv_by_id",
    "arxiv_by_author",
    # PubMed E-utilities
    "pubmed_search",
    "pubmed_summary",
    "pubmed_abstract",
    # Europe PMC
    "europepmc_search",
    "europepmc_article",
    "europepmc_fulltext",
    # Unpaywall
    "unpaywall_by_doi",
    # DOAJ
    "doaj_search",
    "doaj_article",
    # OpenAIRE Graph
    "openaire_search",
    "openaire_projects_search",
    # DataCite
    "datacite_by_doi",
    "datacite_search",
    # OpenCitations
    "opencitations_citations",
    "opencitations_references",
    "opencitations_metadata",
    # Zenodo
    "zenodo_search",
    "zenodo_record",
    # bioRxiv
    "biorxiv_by_doi",
    "biorxiv_by_date",
]

SOURCES: dict[str, dict[str, Any]] = {
    "arxiv": {
        "name": "arXiv API",
        "url": "https://arxiv.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 1 req/3s",
        "functions": ["arxiv_search", "arxiv_by_id", "arxiv_by_author"],
    },
    "pubmed": {
        "name": "PubMed E-utilities (NCBI)",
        "url": "https://ncbi.nlm.nih.gov",
        "needs_key": False,
        "free_tier": "sem chave 3 req/s; chave grátis 10 req/s",
        "functions": ["pubmed_search", "pubmed_summary", "pubmed_abstract"],
    },
    "europepmc": {
        "name": "Europe PMC",
        "url": "https://europepmc.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["europepmc_search", "europepmc_article", "europepmc_fulltext"],
    },
    "unpaywall": {
        "name": "Unpaywall",
        "url": "https://unpaywall.org",
        "needs_key": False,
        "free_tier": "grátis, 100k req/dia; exige e-mail no parâmetro (não é chave)",
        "functions": ["unpaywall_by_doi"],
    },
    "doaj": {
        "name": "DOAJ",
        "url": "https://doaj.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["doaj_search", "doaj_article"],
    },
    "openaire": {
        "name": "OpenAIRE Graph",
        "url": "https://openaire.eu",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["openaire_search", "openaire_projects_search"],
    },
    "datacite": {
        "name": "DataCite",
        "url": "https://datacite.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["datacite_by_doi", "datacite_search"],
    },
    "opencitations": {
        "name": "OpenCitations",
        "url": "https://opencitations.net",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "opencitations_citations",
            "opencitations_references",
            "opencitations_metadata",
        ],
    },
    "zenodo": {
        "name": "Zenodo (CERN)",
        "url": "https://zenodo.org",
        "needs_key": False,
        "free_tier": "busca grátis, sem chave",
        "functions": ["zenodo_search", "zenodo_record"],
    },
    "biorxiv": {
        "name": "bioRxiv API",
        "url": "https://biorxiv.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["biorxiv_by_doi", "biorxiv_by_date"],
    },
}

# Todas as 10 fontes da seção 19.6 foram ligadas; nenhuma ficou de fora.
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_ARXIV_API = "https://export.arxiv.org/api/query"
_ARXIV_HOST = ("export.arxiv.org",)
_PUBMED_API = "https://eutils.ncbi.nlm.nih.gov/entrez/eutils"
_PUBMED_HOST = ("eutils.ncbi.nlm.nih.gov",)
_EUROPEPMC_API = "https://www.ebi.ac.uk/europepmc/webservices/rest"
_EUROPEPMC_HOST = ("www.ebi.ac.uk",)
_UNPAYWALL_API = "https://api.unpaywall.org/v2"
_UNPAYWALL_HOST = ("api.unpaywall.org",)
_DOAJ_API = "https://doaj.org/api"
_DOAJ_HOST = ("doaj.org",)
_OPENAIRE_API = "https://api.openaire.eu/search"
_OPENAIRE_HOST = ("api.openaire.eu",)
_DATACITE_API = "https://api.datacite.org/dois"
_DATACITE_HOST = ("api.datacite.org",)
_OPENCITATIONS_API = "https://api.opencitations.net/index/api/v1"
_OPENCITATIONS_HOST = ("api.opencitations.net",)
_ZENODO_API = "https://zenodo.org/api/records"
_ZENODO_HOST = ("zenodo.org",)
_BIORXIV_API = "https://api.biorxiv.org/details/biorxiv"
_BIORXIV_HOST = ("api.biorxiv.org",)

_DOI_RE = re.compile(r"\A10\.\d{4,9}/\S+\Z")
_PMID_RE = re.compile(r"\A\d+\Z")
_ARXIV_ID_RE = re.compile(
    r"\A(?:\d{4}\.\d{4,5}|[a-z\-]+(?:\.[A-Z]{2})?/\d{7})(?:v\d+)?\Z"
)
_PMCID_RE = re.compile(r"\APMC\d+\Z")
_EMAIL_RE = re.compile(r"\A[^@\s]+@[^@\s]+\.[^@\s]+\Z")
_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_ATOM_NS = "{http://www.w3.org/2005/Atom}"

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


def _require_doi(value: Any) -> str:
    """Exige DOI válido (``10.xxxx/...``); levanta ``ValidationError``."""
    doi = _require_text(value, "doi")
    if not _DOI_RE.match(doi):
        raise ValidationError(f"DOI inválido: {doi}")
    return doi


def _require_pmid(value: Any) -> str:
    """Exige PMID numérico; levanta ``ValidationError`` caso contrário."""
    pmid = _require_text(value, "pmid")
    if not _PMID_RE.match(pmid):
        raise ValidationError(f"PMID deve ser numérico: {pmid}")
    return pmid


def _require_date(value: Any, name: str) -> str:
    """Exige data ``AAAA-MM-DD`` válida; levanta ``ValidationError``."""
    text = _require_text(value, name)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{name} deve estar no formato AAAA-MM-DD: {text}")
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValidationError(f"{name} não é uma data válida: {text}")
    return text


def _require_email(value: Any, name: str = "email") -> str:
    """Exige e-mail com formato válido; levanta ``ValidationError``."""
    email = _require_text(value, name)
    if not _EMAIL_RE.match(email):
        raise ValidationError(f"e-mail inválido: {email}")
    return email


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
            source, f"{source} recusou a requisição (HTTP {result.status})",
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


def _fetch_text(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    accept: str = "text/plain",
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(texto, None)`` ou ``(None, erro)``; HTTP 404 devolve o
    marcador ``_not_found`` como :func:`_fetch_json`.
    """
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": accept},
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
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, _fail(source, f"{source} retornou texto inválido", rate=rate)


def _fetch_xml(
    source: str,
    url: str,
    hosts: tuple[str, ...],
) -> tuple[ET.Element | None, dict[str, Any] | None]:
    """GET de XML via FETCH; erro remoto ou XML inválido vira dict.

    Retorna ``(raiz, None)`` ou ``(None, erro)``; HTTP 404 devolve o
    marcador ``_not_found`` como :func:`_fetch_json`.
    """
    text, err = _fetch_text(source, url, hosts, accept="application/atom+xml")
    if err is not None:
        return None, err
    try:
        return ET.fromstring(text or ""), None
    except ET.ParseError:
        return None, _fail(source, f"{source} retornou XML inválido")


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


def _clean_text(value: Any) -> str | None:
    """Normaliza texto: tira espaços em branco das pontas e achata quebras."""
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    return cleaned or None


def _first_text(value: Any) -> str | None:
    """Extrai o primeiro texto de str, lista ou dict ``{"$": ...}`` (OpenAIRE)."""
    if isinstance(value, str):
        return _clean_text(value)
    if isinstance(value, dict):
        return _first_text(value.get("$"))
    if isinstance(value, list):
        for item in value:
            found = _first_text(item)
            if found is not None:
                return found
    return None


def _nested_text(data: Any, *keys: str) -> str | None:
    """Percorre dicts por ``keys`` e devolve o primeiro texto encontrado."""
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return _first_text(current)

# ---------------------------------------------------------------------------
# arXiv (preprints de física, matemática e ciência da computação)
# ---------------------------------------------------------------------------

def _arxiv_child_text(entry: ET.Element, local_name: str) -> str | None:
    """Texto do primeiro filho de ``entry`` com nome local dado, qualquer namespace."""
    for child in entry:
        if child.tag == local_name or child.tag.endswith(f"}}{local_name}"):
            return _clean_text(child.text)
    return None


def _parse_arxiv_entry(entry: ET.Element) -> dict[str, Any]:
    """Extrai os campos de um ``<entry>`` do feed Atom do arXiv."""
    authors = []
    for author in entry.findall(f"{_ATOM_NS}author"):
        name = author.findtext(f"{_ATOM_NS}name")
        if name:
            authors.append(" ".join(name.split()))
    links: dict[str, str] = {}
    for link in entry.findall(f"{_ATOM_NS}link"):
        rel = link.get("rel") or ""
        href = link.get("href") or ""
        if rel == "alternate":
            links["abs"] = href
        elif link.get("title") == "pdf":
            links["pdf"] = href
    categories = []
    for category in entry.findall(f"{_ATOM_NS}category"):
        term = category.get("term")
        if term:
            categories.append(term)
    return {
        "id": _clean_text(entry.findtext(f"{_ATOM_NS}id")),
        "arxiv_id": (_clean_text(entry.findtext(f"{_ATOM_NS}id")) or "").rsplit("/", 1)[-1],
        "title": _clean_text(entry.findtext(f"{_ATOM_NS}title")),
        "summary": _clean_text(entry.findtext(f"{_ATOM_NS}summary")),
        "authors": authors,
        "published": _clean_text(entry.findtext(f"{_ATOM_NS}published")),
        "updated": _clean_text(entry.findtext(f"{_ATOM_NS}updated")),
        "categories": categories,
        "primary_category": next(
            (child.get("term") for child in entry
             if child.tag == "primary_category"
             or child.tag.endswith("}primary_category")),
            None,
        ),
        "url": links.get("abs"),
        "pdf_url": links.get("pdf"),
        "comment": _arxiv_child_text(entry, "comment"),
        "journal_ref": _arxiv_child_text(entry, "journal_ref"),
        "doi": _arxiv_child_text(entry, "doi"),
    }


def _arxiv_query(search_query: str, limit: int, sort_by: str) -> dict[str, Any]:
    """Consulta o feed Atom do arXiv e devolve os preprints encontrados."""
    sorts = {"relevance": "relevance", "lastUpdatedDate": "lastUpdatedDate",
             "submittedDate": "submittedDate"}
    if sort_by not in sorts:
        raise ValidationError(
            f"sort_by inválido: {sort_by} "
            f"(opções: {', '.join(sorted(sorts))})"
        )
    url = (f"{_ARXIV_API}?search_query={quote(search_query)}"
           f"&start=0&max_results={limit}"
           f"&sortBy={sorts[sort_by]}&sortOrder=descending")
    root, err = _fetch_xml("arxiv", url, _ARXIV_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("arxiv", "recurso não encontrado no arXiv (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    total = None
    for child in root:
        # O arXiv usa o namespace OpenSearch para totalResults, não o Atom.
        if child.tag == "totalResults" or child.tag.endswith("}totalResults"):
            total = _as_int((child.text or "").strip())
            break
    entries = [_parse_arxiv_entry(entry)
               for entry in root.findall(f"{_ATOM_NS}entry")]
    return _ok("arxiv", total_results=total, results=entries)


def arxiv_search(query: str, limit: int = 10,
                 sort_by: str = "relevance") -> dict[str, Any]:
    """Busca preprints no arXiv por termo livre (título, resumo, autor etc.).

    Sem chave, 1 req/3s. Retorna até ``limit`` resultados (1..100) com
    título, resumo, autores, categorias e links para o resumo e o PDF.
    Levanta ``ValidationError`` para consulta vazia, limite fora de 1..100
    ou ``sort_by`` desconhecido.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    return _arxiv_query(f"all:{query}", limit, sort_by)


def arxiv_by_id(arxiv_id: str) -> dict[str, Any]:
    """Busca um preprint do arXiv pelo identificador (ex.: ``2101.00001``).

    Aceita o formato novo (``AAAA.NNNNN``) e o antigo (``hep-th/9901001``),
    com sufixo de versão opcional (``v2``). Sem chave. Artigo inexistente
    retorna ``found: False``. Levanta ``ValidationError`` para id malformado.
    """
    value = _require_text(arxiv_id, "arxiv_id")
    if not _ARXIV_ID_RE.match(value):
        raise ValidationError(f"id do arXiv inválido: {value}")
    url = f"{_ARXIV_API}?id_list={quote(value)}"
    root, err = _fetch_xml("arxiv", url, _ARXIV_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("arxiv", arxiv_id=value, found=False)
        return err
    entries = root.findall(f"{_ATOM_NS}entry")
    if not entries:
        return _ok("arxiv", arxiv_id=value, found=False)
    result = _parse_arxiv_entry(entries[0])
    result["found"] = True
    return _ok("arxiv", **result)


def arxiv_by_author(author: str, limit: int = 10) -> dict[str, Any]:
    """Busca preprints do arXiv por nome de autor (ex.: ``"Hinton, G"``).

    Sem chave, 1 req/3s. Retorna até ``limit`` resultados (1..100).
    Levanta ``ValidationError`` para autor vazio ou limite fora de 1..100.
    """
    author = _require_text(author, "author")
    limit = _require_limit(limit)
    return _arxiv_query(f'au:"{author}"', limit, "submittedDate")


# ---------------------------------------------------------------------------
# PubMed E-utilities (NCBI) — literatura biomédica
# ---------------------------------------------------------------------------

def _pubmed_api_key_suffix() -> str:
    """Parâmetro ``api_key`` opcional do NCBI (10 req/s com chave grátis)."""
    key = _api_key("NCBI_API_KEY")
    return f"&api_key={quote(key)}" if key else ""


def _pubmed_summary_map(ids: list[str]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Busca resumos (esummary) de uma lista de PMIDs; devolve (mapa, erro)."""
    if not ids:
        return {}, None
    url = (f"{_PUBMED_API}/esummary.fcgi?db=pubmed"
           f"&id={','.join(ids)}&retmode=json{_pubmed_api_key_suffix()}")
    data, err = _fetch_json("pubmed", url, _PUBMED_HOST)
    if err is not None:
        return {}, err
    if not isinstance(data, dict) or not isinstance(data.get("result"), dict):
        return {}, _fail("pubmed", "resposta inesperada do PubMed (esummary)")
    result = data["result"]
    summaries: dict[str, Any] = {}
    for uid in result.get("uids") or []:
        record = result.get(str(uid))
        if not isinstance(record, dict):
            continue
        summaries[str(uid)] = {
            "pmid": str(uid),
            "title": _clean_text(record.get("title")),
            "authors": [a.get("name") for a in record.get("authors") or []
                        if isinstance(a, dict) and a.get("name")],
            "journal": _clean_text(record.get("source")),
            "journal_abbrev": _clean_text(record.get("fulljournalname")),
            "pub_date": _clean_text(record.get("pubdate")),
            "volume": _clean_text(record.get("volume")),
            "issue": _clean_text(record.get("issue")),
            "pages": _clean_text(record.get("pages")),
            "doi": next((i.get("value") for i in record.get("articleids") or []
                         if isinstance(i, dict) and i.get("idtype") == "doi"), None),
            "pmcid": next((i.get("value") for i in record.get("articleids") or []
                           if isinstance(i, dict) and i.get("idtype") == "pmc"), None),
        }
    return summaries, None


def pubmed_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca artigos no PubMed por termo livre e devolve título e metadados.

    Sem chave 3 req/s (chave grátis via ``NCBI_API_KEY`` sobe para 10 req/s).
    Faz duas chamadas: esearch (PMIDs) e esummary (metadados). Retorna até
    ``limit`` artigos (1..100) e o total de resultados. Levanta
    ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    url = (f"{_PUBMED_API}/esearch.fcgi?db=pubmed&term={quote(query)}"
           f"&retmax={limit}&retmode=json{_pubmed_api_key_suffix()}")
    data, err = _fetch_json("pubmed", url, _PUBMED_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("esearchresult"), dict):
        return _fail("pubmed", "resposta inesperada do PubMed (esearch)")
    esearch = data["esearchresult"]
    ids = [str(item) for item in esearch.get("idlist") or []]
    total = _as_int(esearch.get("count"))
    summaries, err = _pubmed_summary_map(ids)
    if err is not None:
        return err
    articles = [summaries[pmid] for pmid in ids if pmid in summaries]
    return _ok("pubmed", query=query, total_results=total, results=articles)


def pubmed_summary(pmid: str) -> dict[str, Any]:
    """Metadados de um artigo do PubMed pelo PMID.

    Sem chave 3 req/s (chave grátis via ``NCBI_API_KEY`` sobe para 10 req/s).
    PMID inexistente retorna ``found: False``. Levanta ``ValidationError``
    para PMID não numérico.
    """
    value = _require_pmid(pmid)
    summaries, err = _pubmed_summary_map([value])
    if err is not None:
        if err.get("_not_found"):
            return _ok("pubmed", pmid=value, found=False)
        return err
    record = summaries.get(value)
    if record is None:
        return _ok("pubmed", pmid=value, found=False)
    record["found"] = True
    return _ok("pubmed", **record)


def pubmed_abstract(pmid: str) -> dict[str, Any]:
    """Resumo (abstract) de um artigo do PubMed pelo PMID (efetch, texto).

    Sem chave 3 req/s (chave grátis via ``NCBI_API_KEY`` sobe para 10 req/s).
    PMID inexistente retorna ``found: False``. Levanta ``ValidationError``
    para PMID não numérico.
    """
    value = _require_pmid(pmid)
    url = (f"{_PUBMED_API}/efetch.fcgi?db=pubmed&id={value}"
           f"&rettype=abstract&retmode=text{_pubmed_api_key_suffix()}")
    text, err = _fetch_text("pubmed", url, _PUBMED_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("pubmed", pmid=value, found=False)
        return err
    abstract = (text or "").strip()
    if not abstract:
        return _ok("pubmed", pmid=value, found=False)
    return _ok("pubmed", pmid=value, found=True, abstract=abstract)


# ---------------------------------------------------------------------------
# Europe PMC — literatura biomédica + preprints, texto integral OA
# ---------------------------------------------------------------------------

def _parse_europepmc_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos de um registro da resposta de busca do Europe PMC."""
    journal_info = record.get("journalInfo") or {}
    journal = journal_info.get("journal") or {}
    return {
        "id": _clean_text(record.get("id")),
        "pmid": _clean_text(record.get("pmid")),
        "pmcid": _clean_text(record.get("pmcid")),
        "doi": _clean_text(record.get("doi")),
        "title": _clean_text(record.get("title")),
        "authors": _clean_text(record.get("authorString")),
        "journal": _clean_text(journal.get("title")),
        "journal_abbrev": _clean_text(journal.get("medlineAbbreviation")),
        "year": _as_int(journal_info.get("yearOfPublication")),
        "volume": _clean_text(journal_info.get("volume")),
        "issue": _clean_text(journal_info.get("issue")),
        "pages": _clean_text(journal_info.get("pages")),
        "abstract": _clean_text(record.get("abstractText")),
        "is_open_access": record.get("isOpenAccess") == "Y",
        "cited_by_count": _as_int(record.get("citedByCount")),
        "first_public_date": _clean_text(record.get("firstPublicDate")),
    }


def europepmc_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca artigos e preprints no Europe PMC por termo livre.

    Sem chave. Retorna até ``limit`` resultados (1..100) com título,
    autores, periódico, DOI, PMID/PMCID e resumo quando disponível, além
    do total de resultados. Levanta ``ValidationError`` para consulta vazia
    ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    url = (f"{_EUROPEPMC_API}/search?query={quote(query)}"
           f"&format=json&pageSize={limit}&resultType=core")
    data, err = _fetch_json("europepmc", url, _EUROPEPMC_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("resultList"), dict):
        return _fail("europepmc", "resposta inesperada do Europe PMC")
    result_list = data["resultList"]
    total = _as_int(result_list.get("hitCount"))
    records = [_parse_europepmc_record(item)
               for item in result_list.get("result") or []
               if isinstance(item, dict)]
    return _ok("europepmc", query=query, total_results=total, results=records)


def europepmc_article(identifier: str) -> dict[str, Any]:
    """Busca um artigo do Europe PMC por PMID (só dígitos) ou PMCID (``PMC...``).

    Sem chave. Identificador inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para identificador fora dos dois formatos.
    """
    value = _require_text(identifier, "identifier")
    if _PMID_RE.match(value):
        search = f"EXT_ID:{value}"
    elif _PMCID_RE.match(value):
        search = f"PMCID:{value}"
    else:
        raise ValidationError(
            f"identificador inválido: {value} (use PMID numérico ou PMCID, ex.: PMC1234567)"
        )
    url = (f"{_EUROPEPMC_API}/search?query={quote(search)}"
           f"&format=json&pageSize=1&resultType=core")
    data, err = _fetch_json("europepmc", url, _EUROPEPMC_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("europepmc", identifier=value, found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("resultList"), dict):
        return _fail("europepmc", "resposta inesperada do Europe PMC")
    results = data["resultList"].get("result") or []
    if not results or not isinstance(results[0], dict):
        return _ok("europepmc", identifier=value, found=False)
    record = _parse_europepmc_record(results[0])
    record["found"] = True
    return _ok("europepmc", identifier=value, **record)


def europepmc_fulltext(pmcid: str) -> dict[str, Any]:
    """Texto integral (XML JATS) de um artigo de acesso aberto no Europe PMC.

    Sem chave. Exige PMCID (``PMC...``); só há texto integral para artigos
    de acesso aberto. Artigo sem texto integral retorna ``found: False``.
    Levanta ``ValidationError`` para PMCID malformado.
    """
    value = _require_text(pmcid, "pmcid")
    if not _PMCID_RE.match(value):
        raise ValidationError(f"PMCID inválido: {value} (ex.: PMC1234567)")
    url = f"{_EUROPEPMC_API}/{value}/fullTextXML"
    text, err = _fetch_text("europepmc", url, _EUROPEPMC_HOST,
                           accept="application/xml")
    if err is not None:
        if err.get("_not_found"):
            return _ok("europepmc", pmcid=value, found=False)
        return err
    full_text = (text or "").strip()
    if not full_text:
        return _ok("europepmc", pmcid=value, found=False)
    return _ok("europepmc", pmcid=value, found=True,
               full_text_xml=full_text, full_text_length=len(full_text))

# ---------------------------------------------------------------------------
# Unpaywall — DOI → cópia legal em acesso aberto
# ---------------------------------------------------------------------------

def unpaywall_by_doi(doi: str, email: str | None = None) -> dict[str, Any]:
    """Verifica se um DOI tem cópia legal em acesso aberto (Unpaywall).

    Grátis, 100k req/dia. Exige um e-mail no parâmetro — não é chave de
    API, é identificação do uso (política da API): passe ``email`` ou
    defina a variável de ambiente ``UNPAYWALL_EMAIL``. Retorna se é OA,
    a melhor localização (URL do PDF) e todas as localizações OA.
    DOI sem registro OA retorna ``is_oa: False``. Levanta ``ValidationError``
    para DOI malformado ou e-mail inválido.
    """
    value = _require_doi(doi)
    contact = None
    if email is not None:
        contact = _require_email(email)
    else:
        env_email = os.environ.get("UNPAYWALL_EMAIL")
        if env_email and env_email.strip():
            contact = _require_email(env_email.strip())
    if contact is None:
        return _fail(
            "unpaywall",
            "e-mail obrigatório para a API do Unpaywall: passe o parâmetro "
            "email ou defina a variável de ambiente UNPAYWALL_EMAIL",
        )
    url = f"{_UNPAYWALL_API}/{quote(value, safe='') }?email={quote(contact)}"
    data, err = _fetch_json("unpaywall", url, _UNPAYWALL_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("unpaywall", doi=value, found=False, is_oa=False)
        return err
    if not isinstance(data, dict):
        return _fail("unpaywall", "resposta inesperada do Unpaywall")
    best = data.get("best_oa_location") or {}
    locations = []
    for item in data.get("oa_locations") or []:
        if not isinstance(item, dict):
            continue
        locations.append({
            "url": item.get("url"),
            "url_for_pdf": item.get("url_for_pdf"),
            "url_for_landing_page": item.get("url_for_landing_page"),
            "host_type": item.get("host_type"),
            "license": item.get("license"),
            "version": item.get("version"),
        })
    return _ok(
        "unpaywall", doi=value, found=True,
        is_oa=bool(data.get("is_oa")),
        title=_clean_text(data.get("title")),
        genre=_clean_text(data.get("genre")),
        published_date=_clean_text(data.get("published_date")),
        journal_name=_clean_text(data.get("journal_name")),
        publisher=_clean_text(data.get("publisher")),
        best_oa_url=best.get("url_for_pdf") or best.get("url"),
        best_oa_landing_page=best.get("url_for_landing_page"),
        best_oa_license=best.get("license"),
        oa_locations=locations,
    )


# ---------------------------------------------------------------------------
# DOAJ — artigos de periódicos de acesso aberto
# ---------------------------------------------------------------------------

def _parse_doaj_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos de um registro da API do DOAJ."""
    bib = record.get("bibjson") or {}
    journal = bib.get("journal") or {}
    authors = [a.get("name") for a in bib.get("author") or []
               if isinstance(a, dict) and a.get("name")]
    identifiers = {}
    for item in bib.get("identifier") or []:
        if isinstance(item, dict) and item.get("type") and item.get("id"):
            identifiers[item["type"]] = item["id"]
    fulltext_url = next(
        (link.get("url") for link in bib.get("link") or []
         if isinstance(link, dict) and link.get("type") == "fulltext"),
        None,
    )
    return {
        "id": _clean_text(record.get("id")),
        "title": _clean_text(bib.get("title")),
        "authors": authors,
        "journal_title": _clean_text(journal.get("title")),
        "journal_issns": journal.get("issns"),
        "year": _as_int(bib.get("year")),
        "month": _as_int(bib.get("month")),
        "volume": _clean_text(journal.get("volume")),
        "issue": _clean_text(journal.get("number")),
        "abstract": _clean_text(bib.get("abstract")),
        "keywords": bib.get("keywords"),
        "doi": identifiers.get("doi"),
        "identifiers": identifiers,
        "fulltext_url": fulltext_url,
        "subject": [s.get("term") for s in bib.get("subject") or []
                    if isinstance(s, dict) and s.get("term")],
    }


def doaj_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca artigos de acesso aberto no DOAJ por termo livre.

    Sem chave. Retorna até ``limit`` artigos (1..100) com título, autores,
    periódico, DOI e link de texto integral, além do total de resultados.
    Levanta ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    url = (f"{_DOAJ_API}/search/articles/{quote(query)}"
           f"?page=1&pageSize={limit}")
    data, err = _fetch_json("doaj", url, _DOAJ_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("doaj", "resposta inesperada do DOAJ")
    total = _as_int(data.get("total"))
    results = [_parse_doaj_record(item)
               for item in data.get("results") or []
               if isinstance(item, dict)]
    return _ok("doaj", query=query, total_results=total, results=results)


def doaj_article(article_id: str) -> dict[str, Any]:
    """Busca um artigo do DOAJ pelo id interno (o ``id`` da busca).

    Sem chave. Artigo inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para id vazio.
    """
    value = _require_text(article_id, "article_id")
    url = f"{_DOAJ_API}/articles/{quote(value)}"
    data, err = _fetch_json("doaj", url, _DOAJ_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("doaj", article_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("doaj", "resposta inesperada do DOAJ")
    record = _parse_doaj_record(data)
    record["found"] = True
    return _ok("doaj", article_id=value, **record)


# ---------------------------------------------------------------------------
# OpenAIRE Graph — grafo de pesquisa (publicações, projetos, financiadores)
# ---------------------------------------------------------------------------

def _parse_openaire_product(result: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos de um produto de pesquisa da resposta do OpenAIRE."""
    entity = ((result.get("metadata") or {}).get("oaf:entity") or {})
    product = entity.get("oaf:result") or entity
    if not isinstance(product, dict):
        return {}
    titles = product.get("title")
    title = _first_text(titles)
    creators = []
    raw_creators = product.get("creator")
    if isinstance(raw_creators, dict):
        raw_creators = [raw_creators]
    if isinstance(raw_creators, list):
        for creator in raw_creators:
            name = _first_text(creator) if isinstance(creator, dict) else None
            if name:
                creators.append(name)
    pids = []
    raw_pids = product.get("pid")
    if isinstance(raw_pids, dict):
        raw_pids = [raw_pids]
    if isinstance(raw_pids, list):
        for pid in raw_pids:
            if isinstance(pid, dict):
                pids.append({"type": pid.get("@classname"), "value": _first_text(pid)})
    return {
        "title": title,
        "authors": creators,
        "date": _first_text(product.get("dateofacceptance")),
        "description": _first_text(product.get("description")),
        "result_type": _first_text(product.get("resulttype")),
        "language": _first_text(product.get("language")),
        "publisher": _first_text(product.get("publisher")),
        "identifiers": pids,
        "best_access_right": _first_text(product.get("bestaccessright")),
    }


def _openaire_search(path: str, query: str, limit: int,
                     label: str) -> dict[str, Any]:
    """Consulta genérica de busca do OpenAIRE (produtos ou projetos)."""
    url = (f"{_OPENAIRE_API}/{path}?query={quote(query)}"
           f"&format=json&page=1&size={limit}")
    data, err = _fetch_json("openaire", url, _OPENAIRE_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("response"), dict):
        return _fail("openaire", "resposta inesperada do OpenAIRE")
    response = data["response"]
    header = response.get("header") or {}
    total = _as_int(header.get("total"))
    raw_results = ((response.get("results") or {}).get("result")) or []
    if isinstance(raw_results, dict):
        raw_results = [raw_results]
    results = [_parse_openaire_product(item)
               for item in raw_results if isinstance(item, dict)]
    return _ok("openaire", query=query, total_results=total, results=results)


def openaire_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca publicações, datasets e software no grafo do OpenAIRE.

    Sem chave. Retorna até ``limit`` produtos de pesquisa (1..100) com
    título, autores, data, tipo e identificadores (DOI, ORCID etc.), além
    do total de resultados. Levanta ``ValidationError`` para consulta vazia
    ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    return _openaire_search("researchProducts", query, limit, "produtos")


def openaire_projects_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca projetos de pesquisa (com financiador) no grafo do OpenAIRE.

    Sem chave. Retorna até ``limit`` projetos (1..100) com título,
    financiador e datas quando disponíveis, além do total de resultados.
    Levanta ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    return _openaire_search("projects", query, limit, "projetos")


# ---------------------------------------------------------------------------
# DataCite — DOIs de datasets, software e preprints
# ---------------------------------------------------------------------------

def _parse_datacite_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos de um registro DOI da API do DataCite."""
    attributes = record.get("attributes") or {}
    titles = [_clean_text(t.get("title")) for t in attributes.get("titles") or []
              if isinstance(t, dict) and t.get("title")]
    creators = []
    for creator in attributes.get("creators") or []:
        if not isinstance(creator, dict):
            continue
        name = creator.get("name") or " ".join(
            part for part in (creator.get("givenName"), creator.get("familyName"))
            if part
        )
        if name:
            creators.append(name)
    descriptions = [_clean_text(d.get("description"))
                    for d in attributes.get("descriptions") or []
                    if isinstance(d, dict) and d.get("description")]
    types = attributes.get("types") or {}
    return {
        "doi": _clean_text(attributes.get("doi")),
        "titles": titles,
        "creators": creators,
        "publisher": _clean_text(attributes.get("publisher")),
        "publication_year": _as_int(attributes.get("publicationYear")),
        "resource_type": _clean_text(types.get("resourceType")),
        "resource_type_general": _clean_text(types.get("resourceTypeGeneral")),
        "url": _clean_text(attributes.get("url")),
        "descriptions": descriptions,
        "subjects": [s.get("subject") for s in attributes.get("subjects") or []
                     if isinstance(s, dict) and s.get("subject")],
        "version": _clean_text(attributes.get("version")),
    }


def datacite_by_doi(doi: str) -> dict[str, Any]:
    """Busca um DOI no DataCite (datasets, software, preprints etc.).

    Sem chave. DOI inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para DOI malformado.
    """
    value = _require_doi(doi)
    url = f"{_DATACITE_API}/{quote(value, safe='')}"
    data, err = _fetch_json("datacite", url, _DATACITE_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("datacite", doi=value, found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return _fail("datacite", "resposta inesperada do DataCite")
    record = _parse_datacite_record(data["data"])
    record["found"] = True
    return _ok("datacite", **record)


def datacite_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca DOIs no DataCite por termo livre (datasets, software, preprints).

    Sem chave. Retorna até ``limit`` registros (1..100) com título,
    criadores, editora, ano e tipo de recurso, além do total de resultados.
    Levanta ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    url = f"{_DATACITE_API}?query={quote(query)}&page[size]={limit}"
    data, err = _fetch_json("datacite", url, _DATACITE_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("datacite", "resposta inesperada do DataCite")
    meta = data.get("meta") or {}
    total = _as_int(meta.get("total"))
    results = [_parse_datacite_record(item)
               for item in data.get("data") or []
               if isinstance(item, dict)]
    return _ok("datacite", query=query, total_results=total, results=results)


# ---------------------------------------------------------------------------
# OpenCitations — grafo de citações por DOI
# ---------------------------------------------------------------------------

def _opencitations_query(kind: str, doi: str) -> dict[str, Any]:
    """Consulta citações, referências ou metadados no OpenCitations."""
    value = _require_doi(doi)
    url = f"{_OPENCITATIONS_API}/{kind}/{quote(value, safe='')}"
    data, err = _fetch_json("opencitations", url, _OPENCITATIONS_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("opencitations", doi=value, found=False, results=[])
        return err
    if not isinstance(data, list):
        return _fail("opencitations", "resposta inesperada do OpenCitations")
    return _ok("opencitations", doi=value, found=bool(data), results=data)


def opencitations_citations(doi: str) -> dict[str, Any]:
    """Lista os artigos que citam um DOI (grafo de citações, OpenCitations).

    Sem chave. Cada item traz o OCI, o artigo citante, o citado e a data
    de criação da citação. DOI sem citações registradas retorna lista
    vazia com ``found: False``. Levanta ``ValidationError`` para DOI
    malformado.
    """
    return _opencitations_query("citations", doi)


def opencitations_references(doi: str) -> dict[str, Any]:
    """Lista as referências citadas por um DOI (OpenCitations).

    Sem chave. Cada item traz o OCI, o artigo citante (o DOI consultado),
    o citado e a data de criação da citação. DOI sem referências
    registradas retorna lista vazia com ``found: False``. Levanta
    ``ValidationError`` para DOI malformado.
    """
    return _opencitations_query("references", doi)


def opencitations_metadata(doi: str) -> dict[str, Any]:
    """Metadados bibliográficos de um DOI no OpenCitations.

    Sem chave. Retorna título, autores, data de publicação, periódico,
    volume, fascículo, páginas e tipo quando disponíveis. DOI sem
    metadados retorna ``found: False``. Levanta ``ValidationError`` para
    DOI malformado.
    """
    value = _require_doi(doi)
    url = f"{_OPENCITATIONS_API}/metadata/{quote(value, safe='')}"
    data, err = _fetch_json("opencitations", url, _OPENCITATIONS_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("opencitations", doi=value, found=False)
        return err
    if not isinstance(data, list):
        return _fail("opencitations", "resposta inesperada do OpenCitations")
    if not data or not isinstance(data[0], dict):
        return _ok("opencitations", doi=value, found=False)
    record = data[0]
    return _ok(
        "opencitations", doi=value, found=True,
        title=_clean_text(record.get("title")),
        authors=_clean_text(record.get("author")),
        editors=_clean_text(record.get("editor")),
        publication_date=_clean_text(record.get("pub_date")),
        venue=_clean_text(record.get("venue")),
        volume=_clean_text(record.get("volume")),
        issue=_clean_text(record.get("issue")),
        page=_clean_text(record.get("page")),
        type=_clean_text(record.get("type")),
        publisher=_clean_text(record.get("publisher")),
    )


# ---------------------------------------------------------------------------
# Zenodo (CERN) — repositório de papers, dados e software com DOI
# ---------------------------------------------------------------------------

def _parse_zenodo_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos de um registro da API do Zenodo."""
    metadata = record.get("metadata") or {}
    resource_type = metadata.get("resource_type") or {}
    creators = [c.get("name") for c in metadata.get("creators") or []
                if isinstance(c, dict) and c.get("name")]
    links = record.get("links") or {}
    files = []
    for item in record.get("files") or []:
        if not isinstance(item, dict):
            continue
        files.append({
            "key": item.get("key"),
            "size_bytes": _as_int(item.get("size")),
            "checksum": item.get("checksum"),
            "download_url": (item.get("links") or {}).get("self"),
        })
    return {
        "id": _as_int(record.get("id")),
        "doi": _clean_text(record.get("doi")),
        "title": _clean_text(metadata.get("title")),
        "creators": creators,
        "publication_date": _clean_text(metadata.get("publication_date")),
        "resource_type": _clean_text(resource_type.get("type")),
        "resource_subtype": _clean_text(resource_type.get("subtype")),
        "description": _clean_text(metadata.get("description")),
        "access_right": _clean_text(metadata.get("access_right")),
        "license": _clean_text((metadata.get("license") or {}).get("id"))
        if isinstance(metadata.get("license"), dict) else None,
        "keywords": metadata.get("keywords"),
        "url": links.get("html"),
        "doi_url": links.get("doi"),
        "files": files,
    }


def zenodo_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca registros no Zenodo por termo livre (papers, dados, software).

    Busca grátis, sem chave. Retorna até ``limit`` registros (1..100) com
    título, criadores, data, tipo de recurso e DOI, além do total de
    resultados. Levanta ``ValidationError`` para consulta vazia ou limite
    fora de 1..100.
    """
    query = _require_text(query, "query")
    limit = _require_limit(limit)
    url = f"{_ZENODO_API}?q={quote(query)}&size={limit}&sort=bestmatch"
    data, err = _fetch_json("zenodo", url, _ZENODO_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("hits"), dict):
        return _fail("zenodo", "resposta inesperada do Zenodo")
    hits = data["hits"]
    total = _as_int(hits.get("total"))
    results = [_parse_zenodo_record(item)
               for item in hits.get("hits") or []
               if isinstance(item, dict)]
    return _ok("zenodo", query=query, total_results=total, results=results)


def zenodo_record(record_id: int) -> dict[str, Any]:
    """Busca um registro do Zenodo pelo id numérico.

    Busca grátis, sem chave. Registro inexistente retorna ``found: False``.
    Levanta ``ValidationError`` para id fora do intervalo válido.
    """
    if isinstance(record_id, bool) or not isinstance(record_id, int) or record_id < 1:
        raise ValidationError("record_id deve ser um inteiro positivo")
    url = f"{_ZENODO_API}/{record_id}"
    data, err = _fetch_json("zenodo", url, _ZENODO_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("zenodo", record_id=record_id, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("zenodo", "resposta inesperada do Zenodo")
    record = _parse_zenodo_record(data)
    record["found"] = True
    return _ok("zenodo", record_id=record_id, **record)


# ---------------------------------------------------------------------------
# bioRxiv — preprints de biologia
# ---------------------------------------------------------------------------

def _parse_biorxiv_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos de um preprint da resposta da API do bioRxiv."""
    return {
        "doi": _clean_text(record.get("doi")),
        "title": _clean_text(record.get("title")),
        "authors": _clean_text(record.get("authors")),
        "author_corresponding": _clean_text(record.get("author_corresponding")),
        "date": _clean_text(record.get("date")),
        "category": _clean_text(record.get("category")),
        "type": _clean_text(record.get("type")),
        "abstract": _clean_text(record.get("abstract")),
        "published": _clean_text(record.get("published")),
        "server": _clean_text(record.get("server")),
        "version": _clean_text(record.get("version")),
        "license": _clean_text(record.get("license")),
    }


def biorxiv_by_doi(doi: str) -> dict[str, Any]:
    """Busca um preprint do bioRxiv pelo DOI (ex.: ``10.1101/2020.01.01.123456``).

    Sem chave. DOI inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para DOI malformado.
    """
    value = _require_doi(doi)
    url = f"{_BIORXIV_API}/{quote(value, safe='/')}/json"
    data, err = _fetch_json("biorxiv", url, _BIORXIV_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("biorxiv", doi=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("biorxiv", "resposta inesperada do bioRxiv")
    collection = data.get("collection") or []
    if not collection or not isinstance(collection[0], dict):
        return _ok("biorxiv", doi=value, found=False)
    record = _parse_biorxiv_record(collection[0])
    record["found"] = True
    return _ok("biorxiv", **record)


def biorxiv_by_date(start: str, end: str, limit: int = 10) -> dict[str, Any]:
    """Lista preprints do bioRxiv publicados entre duas datas (``AAAA-MM-DD``).

    Sem chave. Retorna até ``limit`` preprints (1..100) da primeira página
    (cursor 0) do intervalo. Levanta ``ValidationError`` para datas
    inválidas, fim anterior ao início ou limite fora de 1..100.
    """
    start_date = _require_date(start, "start")
    end_date = _require_date(end, "end")
    if end_date < start_date:
        raise ValidationError(f"end ({end_date}) não pode ser anterior a start ({start_date})")
    limit = _require_limit(limit)
    url = f"{_BIORXIV_API}/{start_date}/{end_date}/0/json"
    data, err = _fetch_json("biorxiv", url, _BIORXIV_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("biorxiv", "resposta inesperada do bioRxiv")
    collection = data.get("collection") or []
    results = [_parse_biorxiv_record(item)
               for item in collection[:limit]
               if isinstance(item, dict)]
    return _ok("biorxiv", start=start_date, end=end_date,
               total_results=len(collection), results=results)
