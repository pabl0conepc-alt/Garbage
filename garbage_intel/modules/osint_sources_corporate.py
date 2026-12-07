"""Empresas e registros públicos internacionais (OSINT passivo, só fontes públicas).

Conectores para registros de empresas em 140+ jurisdições
(OpenCorporates), offshore (ICIJ Offshore Leaks), sanções, PEP e
watchlists (OpenSanctions e EU Sanctions Map) e identificadores de
instrumentos financeiros (OpenFIGI). As fontes de datasets em massa
(ICIJ e OpenSanctions) são consultadas em arquivos locais fornecidos
pelo operador: nada é baixado por aqui e nenhum dado pessoal é
coletado de fonte não pública.

Limitação LGPD: este módulo só consulta registros públicos de empresas
e listas públicas de sanções. Os datasets podem conter nomes de pessoas
físicas (sócios, dirigentes, intermediários e pessoas sancionadas),
mas esses nomes são dados pessoais **públicos** (publicados por
registros oficiais, pelo ICIJ e pela União Europeia); o uso aqui é
restrito a investigação documentada, sem cruzamento com dados
sensíveis e sem divulgação fora do relatório da investigação. Nenhuma
função acessa dado pessoal não público nem burla autenticação.

Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não levantam
exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``.
Entrada local inválida levanta :class:`ValidationError`.
"""

from __future__ import annotations

import csv
import json
import os
import re
import unicodedata
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote_plus, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

# ---------------------------------------------------------------------------
# Constantes por fonte
# ---------------------------------------------------------------------------

OPENCORPORATES_BASE = "https://api.opencorporates.com/v0.4"
OPENCORPORATES_HOST = "api.opencorporates.com"

ICIJ_DATABASE_URL = "https://offshoreleaks.icij.org/pages/database"
ICIJ_HOST = "offshoreleaks.icij.org"
ICIJ_FILES_BASE = "https://offshoreleaks-data.icij.org/offshoreleaks"
ICIJ_CSV_FILES = {
    "entities": f"{ICIJ_FILES_BASE}/nodes-entities.csv",
    "officers": f"{ICIJ_FILES_BASE}/nodes-officers.csv",
    "intermediaries": f"{ICIJ_FILES_BASE}/nodes-intermediaries.csv",
    "addresses": f"{ICIJ_FILES_BASE}/nodes-addresses.csv",
    "relationships": f"{ICIJ_FILES_BASE}/relationships.csv",
}

OPENSANCTIONS_DATASETS_URL = "https://www.opensanctions.org/datasets/"
OPENSANCTIONS_DATA_BASE = "https://data.opensanctions.org/datasets/latest"
OPENSANCTIONS_HOST = "www.opensanctions.org"
OPENSANCTIONS_SEARCH_URL = "https://www.opensanctions.org/search/"

EU_SANCTIONS_MAP_BASE = "https://sanctionsmap.eu/api/v1"
EU_SANCTIONS_MAP_HOST = "sanctionsmap.eu"
EU_SANCTIONS_MAP_URL = "https://www.sanctionsmap.eu/"

OPENFIGI_BASE = "https://api.openfigi.com/v3"
OPENFIGI_HOST = "api.openfigi.com"

_JURISDICTION_RE = re.compile(r"^[a-z]{2}(?:_[a-z0-9]+)?$")
_ISIN_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{9}[0-9]$")
_NON_ALNUM_RE = re.compile(r"[^0-9A-Za-zÀ-ÿ]+")

OPENFIGI_ID_TYPES = frozenset(
    {
        "ID_ISIN",
        "ID_CUSIP",
        "ID_SEDOL",
        "ID_BB_GLOBAL",
        "ID_BB_SEC_NUM",
        "ID_WERTPAPIER",
        "ID_BB_UNIQUE",
        "TICKER",
        "ID_CINS",
        "ID_QUIK",
        "ID_OCID",
        "ID_SICOVAM",
        "COMPOSITE_ID_BB_GLOBAL",
        "ID_BB_GLOBAL_SHARE_CLASS",
        "ID_BB_COMPANY",
    }
)

SOURCES: dict[str, dict] = {
    "opencorporates": {
        "name": "OpenCorporates",
        "url": "https://opencorporates.com",
        "needs_key": True,
        "free_tier": "Web grátis; API com chave gratuita (500 req/dia no plano gratuito).",
        "functions": [
            "opencorporates_search_companies",
            "opencorporates_company",
            "opencorporates_search_officers",
        ],
    },
    "icij_offshore_leaks": {
        "name": "ICIJ Offshore Leaks",
        "url": "https://offshoreleaks.icij.org",
        "needs_key": False,
        "free_tier": "CSV completo grátis para download; consulta local sem chave.",
        "functions": [
            "icij_offshore_dataset_url",
            "icij_offshore_search_url",
            "icij_offshore_search_csv",
        ],
    },
    "opensanctions": {
        "name": "OpenSanctions",
        "url": "https://www.opensanctions.org",
        "needs_key": False,
        "free_tier": "Datasets em massa grátis, sem chave (a API JSON exige chave).",
        "functions": [
            "opensanctions_dataset_url",
            "opensanctions_search_url",
            "opensanctions_search_local",
        ],
    },
    "eu_sanctions_map": {
        "name": "EU Sanctions Map",
        "url": "https://www.sanctionsmap.eu",
        "needs_key": False,
        "free_tier": "JSON por regime grátis, sem chave.",
        "functions": [
            "eu_sanctions_map_regimes",
            "eu_sanctions_map_regime",
        ],
    },
    "openfigi": {
        "name": "OpenFIGI",
        "url": "https://www.openfigi.com",
        "needs_key": False,
        "free_tier": "Grátis sem chave (25 req/min; com chave gratuita o limite sobe).",
        "functions": [
            "openfigi_map_identifiers",
            "openfigi_isin_to_figi",
        ],
    },
}

__all__ = [
    "SOURCES",
    "FETCH",
    "opencorporates_search_companies",
    "opencorporates_company",
    "opencorporates_search_officers",
    "icij_offshore_dataset_url",
    "icij_offshore_search_url",
    "icij_offshore_search_csv",
    "opensanctions_dataset_url",
    "opensanctions_search_url",
    "opensanctions_search_local",
    "eu_sanctions_map_regimes",
    "eu_sanctions_map_regime",
    "openfigi_map_identifiers",
    "openfigi_isin_to_figi",
]


# ---------------------------------------------------------------------------
# Auxiliares
# ---------------------------------------------------------------------------


def _strip_accents(text: str) -> str:
    """Remove acentos (NFKD) sem tocar em outros caracteres."""
    return "".join(
        char for char in unicodedata.normalize("NFKD", text) if not unicodedata.combining(char)
    )


def _normalize(text: Any) -> str:
    """Normaliza um texto para comparação: sem acento, minúsculo, só letras e números."""
    cleaned = _strip_accents(str(text or "")).lower()
    cleaned = _NON_ALNUM_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _validate_query(value: Any, label: str, max_len: int = 200) -> str:
    """Valida uma consulta textual; levanta ValidationError se inválida."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} vazio")
    cleaned = re.sub(r"\s+", " ", value.strip())
    if len(cleaned) > max_len:
        raise ValidationError(f"{label} excede {max_len} caracteres")
    return cleaned


def _validate_limit(limit: Any, default: int = 50, maximum: int = 500) -> int:
    """Valida um limite de resultados (inteiro entre 1 e ``maximum``)."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("o limite precisa ser um número inteiro")
    if not 1 <= limit <= maximum:
        raise ValidationError(f"o limite precisa estar entre 1 e {maximum}")
    return limit


def _validate_local_file(path: Any, suffix: str) -> Path:
    """Valida um arquivo local fornecido pelo operador.

    O caminho precisa existir, ser arquivo e ter o sufixo esperado.
    Levanta ValidationError em qualquer problema (entrada local).
    """
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ValidationError("caminho do arquivo vazio")
    file_path = Path(str(path)).expanduser()
    if not file_path.is_file():
        raise ValidationError(f"arquivo não encontrado: {file_path}")
    if file_path.suffix.lower() != suffix:
        raise ValidationError(f"o arquivo precisa ter a extensão {suffix}")
    return file_path


def _header(headers: dict[str, str], name: str) -> str | None:
    """Lê um cabeçalho HTTP sem depender da caixa (case-insensitive)."""
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def _rate_limit_info(headers: dict[str, str]) -> dict[str, Any]:
    """Extrai do cabeçalho o que houver sobre limite de taxa.

    Respeita o ``Retry-After`` (segundos ou data HTTP) e registra também
    os cabeçalhos ``X-RateLimit-*`` quando presentes.
    """
    info: dict[str, Any] = {}
    retry_after = _header(headers, "retry-after")
    if retry_after is not None:
        info["retry_after"] = retry_after.strip()
        try:
            info["retry_after_seconds"] = int(retry_after.strip())
        except ValueError:
            info["retry_after_seconds"] = None
    remaining = _header(headers, "x-ratelimit-remaining")
    if remaining is not None:
        info["remaining"] = remaining.strip()
    reset = _header(headers, "x-ratelimit-reset")
    if reset is not None:
        info["reset"] = reset.strip()
    limit = _header(headers, "x-ratelimit-limit")
    if limit is not None:
        info["limit"] = limit.strip()
    return info


def _remote_failure(source: str, status: int, detail: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    """Monta o retorno padronizado de erro remoto (nunca levanta exceção)."""
    payload: dict[str, Any] = {
        "source": source,
        "ok": False,
        "error": detail,
        "status": status,
        "rate_limited": status == 429,
    }
    if headers:
        rate_limit = _rate_limit_info(headers)
        if rate_limit:
            payload["rate_limit"] = rate_limit
    return payload


def _fetch_json(
    source: str,
    url: str,
    fetcher: Callable[..., FetchResult],
    *,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """Faz uma requisição e decodifica o JSON da resposta.

    Devolve ``(dados, None)`` no sucesso ou ``(None, erro)`` quando a
    fonte falha — erro remoto nunca levanta exceção aqui.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        result = fetcher(
            url,
            method=method,
            headers=request_headers,
            body=body,
            allowed_hosts=allowed_hosts,
        )
    except NetworkError as exc:
        return None, {
            "source": source,
            "ok": False,
            "error": f"falha de rede ao consultar a fonte: {exc}",
            "rate_limited": False,
        }
    except Exception as exc:  # noqa: BLE001 - erro de transporte vira retorno, não exceção
        return None, {
            "source": source,
            "ok": False,
            "error": f"falha ao consultar a fonte: {exc}",
            "rate_limited": False,
        }
    if result.status == 429:
        return None, _remote_failure(
            source,
            429,
            "a fonte limitou a taxa de requisições (HTTP 429); respeite o Retry-After e tente mais tarde",
            result.headers,
        )
    if result.status == 404:
        return None, _remote_failure(source, 404, "recurso não encontrado na fonte (HTTP 404)", result.headers)
    if result.status >= 400:
        return None, _remote_failure(
            source, result.status, f"a fonte respondeu HTTP {result.status}", result.headers
        )
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _remote_failure(source, result.status, "a fonte devolveu JSON inválido", result.headers)
    return data, None


def _opencorporates_params(extra: dict[str, Any]) -> str:
    """Monta a query da API OpenCorporates, incluindo a chave se houver."""
    params = dict(extra)
    api_key = os.environ.get("OPENCORPORATES_API_KEY")
    if api_key:
        params["api_token"] = api_key
    return urlencode(params)


def _validate_jurisdiction(value: Any) -> str:
    """Valida um código de jurisdição OpenCorporates (ex.: ``gb``, ``us_de``)."""
    if not isinstance(value, str) or not _JURISDICTION_RE.match(value.strip().lower()):
        raise ValidationError(f"código de jurisdição inválido: {value!r} (ex.: 'gb', 'us_de')")
    return value.strip().lower()


def _validate_company_number(value: Any) -> str:
    """Valida um número de registro de empresa (não vazio, até 64 caracteres)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("número da empresa vazio")
    cleaned = value.strip()
    if len(cleaned) > 64:
        raise ValidationError("número da empresa excede 64 caracteres")
    return cleaned


def _unwrap_opencorporates(data: Any, key: str) -> tuple[list[dict[str, Any]], int]:
    """Extrai a lista e o total de uma resposta da API OpenCorporates.

    A API devolve ``{"results": {"companies": [{"company": {...}}], "total_count": N}}``.
    """
    if not isinstance(data, dict):
        return [], 0
    results = data.get("results")
    if not isinstance(results, dict):
        return [], 0
    total = results.get("total_count")
    total_count = total if isinstance(total, int) else 0
    raw_items = results.get(key)
    items: list[dict[str, Any]] = []
    if isinstance(raw_items, list):
        for item in raw_items:
            if isinstance(item, dict):
                inner = item.get("company") or item.get("officer") or item
                if isinstance(inner, dict):
                    items.append(inner)
    return items, total_count


# ---------------------------------------------------------------------------
# OpenCorporates
# ---------------------------------------------------------------------------


def opencorporates_search_companies(
    name: str,
    jurisdiction_code: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca empresas por nome na OpenCorporates (140+ jurisdições).

    Sem a chave (``OPENCORPORATES_API_KEY``) a API responde com poucos
    resultados por dia; com a chave gratuita o limite sobe. O
    ``jurisdiction_code`` restringe a busca (ex.: ``"gb"``, ``"us_de"``).
    """
    query = _validate_query(name, "nome da empresa")
    limit = _validate_limit(limit, default=10, maximum=100)
    params: dict[str, Any] = {"q": query, "per_page": limit}
    if jurisdiction_code is not None:
        params["jurisdiction_code"] = _validate_jurisdiction(jurisdiction_code)
    url = f"{OPENCORPORATES_BASE}/companies/search?{_opencorporates_params(params)}"
    data, error = _fetch_json(
        "opencorporates", url, fetcher or FETCH, allowed_hosts=(OPENCORPORATES_HOST,)
    )
    if error is not None:
        return error
    companies, total = _unwrap_opencorporates(data, "companies")
    return {
        "source": "opencorporates",
        "ok": True,
        "query": query,
        "jurisdiction_code": jurisdiction_code,
        "total_count": total,
        "companies": companies,
        "authenticated": bool(os.environ.get("OPENCORPORATES_API_KEY")),
    }


def opencorporates_company(
    jurisdiction_code: str,
    company_number: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhes de uma empresa na OpenCorporates (jurisdição + número).

    Devolve os dados cadastrais da empresa (nome, situação, tipo,
    endereço, datas) quando encontrada, ou ``{"found": False, ...}``
    quando o registro não existe (HTTP 404 da API).
    """
    jurisdiction = _validate_jurisdiction(jurisdiction_code)
    number = _validate_company_number(company_number)
    url = (
        f"{OPENCORPORATES_BASE}/companies/{jurisdiction}/{quote_plus(number)}"
        f"?{_opencorporates_params({})}"
    )
    data, error = _fetch_json(
        "opencorporates", url, fetcher or FETCH, allowed_hosts=(OPENCORPORATES_HOST,)
    )
    if error is not None:
        if error.get("status") == 404:
            return {
                "source": "opencorporates",
                "ok": True,
                "found": False,
                "jurisdiction_code": jurisdiction,
                "company_number": number,
                "message": "empresa não encontrada na OpenCorporates",
            }
        return error
    companies, _ = _unwrap_opencorporates(data, "company")
    company: dict[str, Any] = {}
    if isinstance(data, dict) and isinstance(data.get("results"), dict):
        raw = data["results"].get("company")
        if isinstance(raw, dict):
            company = raw
    elif companies:
        company = companies[0]
    if not company:
        return {
            "source": "opencorporates",
            "ok": True,
            "found": False,
            "jurisdiction_code": jurisdiction,
            "company_number": number,
            "message": "empresa não encontrada na OpenCorporates",
        }
    return {
        "source": "opencorporates",
        "ok": True,
        "found": True,
        "jurisdiction_code": jurisdiction,
        "company_number": number,
        "company": company,
    }


def opencorporates_search_officers(
    name: str,
    jurisdiction_code: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca dirigentes (officers) por nome na OpenCorporates.

    Os nomes devolvidos são de registros públicos de empresas; use-os só
    dentro de uma investigação documentada (ver a docstring do módulo).
    """
    query = _validate_query(name, "nome do dirigente")
    limit = _validate_limit(limit, default=10, maximum=100)
    params: dict[str, Any] = {"q": query, "per_page": limit}
    if jurisdiction_code is not None:
        params["jurisdiction_code"] = _validate_jurisdiction(jurisdiction_code)
    url = f"{OPENCORPORATES_BASE}/officers/search?{_opencorporates_params(params)}"
    data, error = _fetch_json(
        "opencorporates", url, fetcher or FETCH, allowed_hosts=(OPENCORPORATES_HOST,)
    )
    if error is not None:
        return error
    officers, total = _unwrap_opencorporates(data, "officers")
    return {
        "source": "opencorporates",
        "ok": True,
        "query": query,
        "jurisdiction_code": jurisdiction_code,
        "total_count": total,
        "officers": officers,
        "authenticated": bool(os.environ.get("OPENCORPORATES_API_KEY")),
    }


# ---------------------------------------------------------------------------
# ICIJ Offshore Leaks (dataset local + URLs)
# ---------------------------------------------------------------------------


def icij_offshore_dataset_url() -> dict[str, Any]:
    """URLs do dataset completo do ICIJ Offshore Leaks (CSV grátis).

    Não faz rede: devolve a página de download do dataset e os arquivos
    CSV (entidades, dirigentes, intermediários, endereços e relações).
    O operador baixa os arquivos e consulta localmente com
    :func:`icij_offshore_search_csv`.
    """
    return {
        "source": "icij_offshore_leaks",
        "ok": True,
        "dataset_url": ICIJ_DATABASE_URL,
        "files": dict(ICIJ_CSV_FILES),
        "license": "CC BY-SA 4.0 (ICIJ Offshore Leaks Database)",
    }


def icij_offshore_search_url(query: str) -> dict[str, Any]:
    """URL da busca web do ICIJ Offshore Leaks com a consulta preenchida.

    Só monta a URL; o site não é acessado aqui (a busca web é gratuita
    e não exige chave).
    """
    cleaned = _validate_query(query, "consulta")
    return {
        "source": "icij_offshore_leaks",
        "ok": True,
        "query": cleaned,
        "url": f"https://offshoreleaks.icij.org/search?q={quote_plus(cleaned)}",
    }


def icij_offshore_search_csv(
    path: str | Path,
    query: str,
    limit: int = 50,
    node_type: str | None = None,
) -> dict[str, Any]:
    """Busca por nome no CSV local do ICIJ Offshore Leaks (offline).

    O arquivo é o CSV baixado da página do dataset (ex.:
    ``nodes-entities.csv``). A busca ignora acentos e caixa e casa por
    substring em qualquer coluna. Com ``node_type`` (ex.: ``"Entity"``,
    ``"Officer"``, ``"Intermediary"``) só entram linhas daquele tipo,
    quando o CSV tiver a coluna correspondente.
    """
    file_path = _validate_local_file(path, ".csv")
    cleaned = _validate_query(query, "consulta")
    limit = _validate_limit(limit)
    wanted_type = None
    if node_type is not None:
        wanted_type = _validate_query(node_type, "tipo de nó", max_len=64)
    needle = _normalize(cleaned)
    matches: list[dict[str, str]] = []
    scanned = 0
    try:
        with file_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                scanned += 1
                if not isinstance(row, dict):
                    continue
                if wanted_type is not None:
                    row_type = row.get("node_type") or row.get("type") or ""
                    if _normalize(row_type) != _normalize(wanted_type):
                        continue
                haystack = " ".join(
                    _normalize(value) for value in row.values() if value is not None
                )
                if needle in haystack:
                    matches.append({str(k): str(v) for k, v in row.items() if v is not None})
                    if len(matches) >= limit:
                        break
    except (OSError, csv.Error) as exc:
        raise ValidationError(f"não foi possível ler o CSV do ICIJ: {exc}") from exc
    return {
        "source": "icij_offshore_leaks",
        "ok": True,
        "query": cleaned,
        "file": str(file_path),
        "node_type": wanted_type,
        "scanned_rows": scanned,
        "count": len(matches),
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# OpenSanctions (datasets em massa locais + URLs)
# ---------------------------------------------------------------------------


def opensanctions_dataset_url(dataset: str = "default") -> dict[str, Any]:
    """URLs dos datasets em massa gratuitos do OpenSanctions.

    Não faz rede: devolve a página de datasets e os arquivos do dataset
    pedido (``entities.ftm.json``, ``index.json`` e ``names.txt``). O
    operador baixa o ``entities.ftm.json`` e consulta localmente com
    :func:`opensanctions_search_local`. A API JSON do OpenSanctions
    exige chave e não é usada aqui.
    """
    name = _validate_query(dataset, "nome do dataset", max_len=128)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name):
        raise ValidationError(f"nome de dataset inválido: {name!r}")
    base = f"{OPENSANCTIONS_DATA_BASE}/{name}"
    return {
        "source": "opensanctions",
        "ok": True,
        "dataset": name,
        "datasets_url": OPENSANCTIONS_DATASETS_URL,
        "dataset_url": f"https://www.opensanctions.org/datasets/{name}/",
        "files": {
            "entities_ftm_json": f"{base}/entities.ftm.json",
            "index_json": f"{base}/index.json",
            "names_txt": f"{base}/names.txt",
            "targets_simple_csv": f"{base}/targets.simple.csv",
        },
    }


def opensanctions_search_url(query: str) -> dict[str, Any]:
    """URL da busca web do OpenSanctions com a consulta preenchida.

    Só monta a URL; o site não é acessado aqui (a busca web é gratuita
    e não exige chave).
    """
    cleaned = _validate_query(query, "consulta")
    return {
        "source": "opensanctions",
        "ok": True,
        "query": cleaned,
        "url": f"{OPENSANCTIONS_SEARCH_URL}?q={quote_plus(cleaned)}",
    }


def _opensanctions_names(entity: dict[str, Any]) -> list[str]:
    """Nomes (principal + apelidos) de uma entidade FollowTheMoney."""
    names: list[str] = []
    properties = entity.get("properties")
    if isinstance(properties, dict):
        for field in ("name", "alias", "previousName", "weakAlias"):
            values = properties.get(field)
            if isinstance(values, list):
                names.extend(str(value) for value in values if value)
            elif isinstance(values, str) and values:
                names.append(values)
    caption = entity.get("caption")
    if isinstance(caption, str) and caption:
        names.append(caption)
    return names


def opensanctions_search_local(
    path: str | Path,
    query: str,
    limit: int = 50,
    schema: str | None = None,
) -> dict[str, Any]:
    """Busca por nome no dataset local do OpenSanctions (offline).

    O arquivo é o ``entities.ftm.json`` baixado do dataset (uma entidade
    FollowTheMoney por linha, em JSON). A busca ignora acentos e caixa e
    casa por substring no nome e nos apelidos. Com ``schema`` (ex.:
    ``"Company"``, ``"Person"``, ``"LegalEntity"``) só entram entidades
    daquele tipo. Um acerto aqui não é prova de identidade: nomes
    parecidos geram falsos positivos e precisam de conferência manual.
    """
    file_path = _validate_local_file(path, ".json")
    cleaned = _validate_query(query, "consulta")
    limit = _validate_limit(limit)
    wanted_schema = None
    if schema is not None:
        wanted_schema = _validate_query(schema, "schema", max_len=64)
    needle = _normalize(cleaned)
    matches: list[dict[str, Any]] = []
    scanned = 0
    try:
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            first = handle.read(1)
            handle.seek(0)
            if first == "[":
                try:
                    data = json.load(handle)
                except json.JSONDecodeError as exc:
                    raise ValidationError(f"JSON inválido no dataset do OpenSanctions: {exc}") from exc
                entities = data if isinstance(data, list) else []
                for entity in entities:
                    scanned += 1
                    match = _opensanctions_match(entity, needle, wanted_schema)
                    if match is not None:
                        matches.append(match)
                        if len(matches) >= limit:
                            break
            else:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entity = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    scanned += 1
                    match = _opensanctions_match(entity, needle, wanted_schema)
                    if match is not None:
                        matches.append(match)
                        if len(matches) >= limit:
                            break
    except OSError as exc:
        raise ValidationError(f"não foi possível ler o dataset do OpenSanctions: {exc}") from exc
    return {
        "source": "opensanctions",
        "ok": True,
        "query": cleaned,
        "file": str(file_path),
        "schema": wanted_schema,
        "scanned_rows": scanned,
        "count": len(matches),
        "matches": matches,
    }


def _opensanctions_match(
    entity: Any, needle: str, wanted_schema: str | None
) -> dict[str, Any] | None:
    """Casa uma entidade FtM contra a consulta; ``None`` quando não casa."""
    if not isinstance(entity, dict):
        return None
    if wanted_schema is not None and entity.get("schema") != wanted_schema:
        return None
    names = _opensanctions_names(entity)
    if not any(needle in _normalize(name) for name in names if name):
        return None
    properties = entity.get("properties")
    return {
        "id": str(entity.get("id") or ""),
        "schema": str(entity.get("schema") or ""),
        "caption": str(entity.get("caption") or (names[0] if names else "")),
        "names": names,
        "datasets": entity.get("datasets") if isinstance(entity.get("datasets"), list) else [],
        "topics": entity.get("topics") if isinstance(entity.get("topics"), list) else [],
        "properties": properties if isinstance(properties, dict) else {},
    }


# ---------------------------------------------------------------------------
# EU Sanctions Map
# ---------------------------------------------------------------------------


def _eu_regimes_payload(data: Any) -> list[dict[str, Any]]:
    """Normaliza a resposta de ``/api/v1/regime`` para uma lista de regimes."""
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("regimes", "data", "results"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def eu_sanctions_map_regimes(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os regimes de sanções da UE no EU Sanctions Map (JSON, sem chave).

    Cada regime traz o identificador, o país ou tema, as medidas e os
    atos legais correspondentes. Os dados são informativos: só os atos
    publicados no Jornal Oficial são vinculativos.
    """
    url = f"{EU_SANCTIONS_MAP_BASE}/regime"
    data, error = _fetch_json(
        "eu_sanctions_map", url, fetcher or FETCH, allowed_hosts=(EU_SANCTIONS_MAP_HOST,)
    )
    if error is not None:
        return error
    regimes = _eu_regimes_payload(data)
    return {
        "source": "eu_sanctions_map",
        "ok": True,
        "count": len(regimes),
        "regimes": regimes,
        "website": EU_SANCTIONS_MAP_URL,
    }


def eu_sanctions_map_regime(
    regime_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhe de um regime de sanções da UE no EU Sanctions Map (sem chave).

    O ``regime_id`` é o identificador devolvido por
    :func:`eu_sanctions_map_regimes` (ex.: o código do país ou do tema).
    """
    cleaned = _validate_query(regime_id, "identificador do regime", max_len=128)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", cleaned):
        raise ValidationError(f"identificador de regime inválido: {cleaned!r}")
    url = f"{EU_SANCTIONS_MAP_BASE}/regime/{quote_plus(cleaned)}"
    data, error = _fetch_json(
        "eu_sanctions_map", url, fetcher or FETCH, allowed_hosts=(EU_SANCTIONS_MAP_HOST,)
    )
    if error is not None:
        return error
    regime: dict[str, Any] = data if isinstance(data, dict) else {}
    if not regime:
        regimes = _eu_regimes_payload(data)
        regime = regimes[0] if regimes else {}
    return {
        "source": "eu_sanctions_map",
        "ok": True,
        "regime_id": cleaned,
        "regime": regime,
        "website": EU_SANCTIONS_MAP_URL,
    }


# ---------------------------------------------------------------------------
# OpenFIGI
# ---------------------------------------------------------------------------


def _validate_openfigi_job(job: Any) -> dict[str, Any]:
    """Valida um job de mapeamento OpenFIGI ({idType, idValue, ...})."""
    if not isinstance(job, dict):
        raise ValidationError("cada identificador precisa ser um dicionário")
    id_type = job.get("id_type") or job.get("idType")
    id_value = job.get("id_value") or job.get("idValue")
    if not isinstance(id_type, str) or id_type not in OPENFIGI_ID_TYPES:
        raise ValidationError(
            f"tipo de identificador inválido: {id_type!r} (ex.: 'ID_ISIN', 'TICKER')"
        )
    if isinstance(id_value, (int, float)) and not isinstance(id_value, bool):
        id_value = str(id_value)
    if not isinstance(id_value, str) or not id_value.strip():
        raise ValidationError("valor do identificador vazio")
    cleaned_value = id_value.strip()
    if len(cleaned_value) > 64:
        raise ValidationError("valor do identificador excede 64 caracteres")
    mapped: dict[str, Any] = {"idType": id_type, "idValue": cleaned_value}
    exch_code = job.get("exch_code") or job.get("exchCode")
    if exch_code is not None:
        if not isinstance(exch_code, str) or not exch_code.strip():
            raise ValidationError("código de bolsa (exchCode) inválido")
        mapped["exchCode"] = exch_code.strip().upper()
    mic_code = job.get("mic_code") or job.get("micCode")
    if mic_code is not None:
        if not isinstance(mic_code, str) or not mic_code.strip():
            raise ValidationError("código MIC (micCode) inválido")
        mapped["micCode"] = mic_code.strip().upper()
    currency = job.get("currency")
    if currency is not None:
        if not isinstance(currency, str) or not currency.strip():
            raise ValidationError("moeda (currency) inválida")
        mapped["currency"] = currency.strip().upper()
    return mapped


def openfigi_map_identifiers(
    identifiers: list[dict[str, Any]],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mapeia identificadores de terceiros para FIGI (OpenFIGI, sem chave).

    Cada item é ``{"id_type": "ID_ISIN", "id_value": "..."}`` (também
    aceita as chaves ``idType``/``idValue``), com ``exch_code``,
    ``mic_code`` e ``currency`` opcionais. Sem chave o limite é de 25
    requisições por minuto e até 10 jobs por requisição; com a chave
    gratuita (``OPENFIGI_API_KEY``, enviada no cabeçalho
    ``X-OPENFIGI-APIKEY``) os limites sobem. Devolve um bloco por job,
    com ``data`` (instrumentos) ou ``error`` quando o identificador não
    foi encontrado.
    """
    if not isinstance(identifiers, list) or not identifiers:
        raise ValidationError("a lista de identificadores está vazia")
    if len(identifiers) > 100:
        raise ValidationError("no máximo 100 identificadores por requisição")
    jobs = [_validate_openfigi_job(job) for job in identifiers]
    if not os.environ.get("OPENFIGI_API_KEY") and len(jobs) > 10:
        raise ValidationError(
            "sem chave, o OpenFIGI aceita no máximo 10 identificadores por requisição"
        )
    headers: dict[str, str] = {"Content-Type": "application/json"}
    api_key = os.environ.get("OPENFIGI_API_KEY")
    if api_key:
        headers["X-OPENFIGI-APIKEY"] = api_key
    body = json.dumps(jobs).encode("utf-8")
    data, error = _fetch_json(
        "openfigi",
        f"{OPENFIGI_BASE}/mapping",
        fetcher or FETCH,
        allowed_hosts=(OPENFIGI_HOST,),
        headers=headers,
        method="POST",
        body=body,
    )
    if error is not None:
        return error
    if not isinstance(data, list):
        return {
            "source": "openfigi",
            "ok": False,
            "error": "o OpenFIGI devolveu uma resposta inesperada (esperada uma lista)",
            "rate_limited": False,
        }
    results: list[dict[str, Any]] = []
    for job, block in zip(jobs, data):
        if isinstance(block, dict):
            results.append(
                {
                    "id_type": job["idType"],
                    "id_value": job["idValue"],
                    "data": block.get("data") if isinstance(block.get("data"), list) else [],
                    "error": block.get("error"),
                    "warning": block.get("warning"),
                }
            )
    return {
        "source": "openfigi",
        "ok": True,
        "count": len(results),
        "results": results,
        "authenticated": bool(api_key),
    }


def openfigi_isin_to_figi(
    isin: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mapeia um ISIN para FIGI(s) via OpenFIGI (sem chave).

    Atalho para :func:`openfigi_map_identifiers` com um único job
    ``ID_ISIN``. O ISIN tem 12 caracteres (2 de país + 9 + dígito).
    """
    if not isinstance(isin, str):
        raise ValidationError("o ISIN precisa ser uma string")
    cleaned = isin.strip().upper()
    if not _ISIN_RE.match(cleaned):
        raise ValidationError(f"ISIN inválido: {isin!r} (ex.: 'US4592001014')")
    result = openfigi_map_identifiers(
        [{"id_type": "ID_ISIN", "id_value": cleaned}], fetcher=fetcher
    )
    if not result.get("ok"):
        return result
    first = result["results"][0] if result.get("results") else {}
    return {
        "source": "openfigi",
        "ok": True,
        "isin": cleaned,
        "instruments": first.get("data", []),
        "error": first.get("error"),
    }
