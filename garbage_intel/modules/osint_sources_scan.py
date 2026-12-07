"""Scan de internet — superfície de ataque (área 6 do levantamento OSINT).

Conectores passivos para motores de busca de hosts e serviços: Censys,
Netlas, LeakIX, FOFA, ZoomEye, BinaryEdge, ONYPHE, Criminal IP, FullHunt,
Shodan (completo) e IVRE (importação local de exportação do operador).
Todas as consultas são feitas ao índice do provedor — nunca ao alvo.

Limitação LGPD: este módulo só consulta índices públicos de scan de
internet e só trata dados de infraestrutura — endereços IP, portas,
serviços, banners, certificados e nomes de host. Nada de dado pessoal,
nada de doxxing, nada que toque o alvo e nada que burle autenticação.
As chaves de API são lidas de variáveis de ambiente e nunca fixadas no
código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_MAX_QUERY_LEN = 500
_MAX_LIMIT = 100
_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$"
)

SOURCES: dict[str, dict[str, Any]] = {
    "censys": {
        "name": "Censys",
        "url": "https://search.censys.io",
        "needs_key": True,
        "free_tier": "100 créditos/mês (conta grátis)",
        "functions": ["censys_host_search", "censys_cert_search"],
    },
    "netlas": {
        "name": "Netlas",
        "url": "https://app.netlas.io",
        "needs_key": True,
        "free_tier": "50 req/dia (conta grátis)",
        "functions": ["netlas_host_search", "netlas_ip_info"],
    },
    "leakix": {
        "name": "LeakIX",
        "url": "https://leakix.net",
        "needs_key": True,
        "free_tier": "3.000 req (conta grátis)",
        "functions": ["leakix_services", "leakix_subdomains"],
    },
    "fofa": {
        "name": "FOFA",
        "url": "https://fofa.info",
        "needs_key": True,
        "free_tier": "300 créditos/mês (conta grátis)",
        "functions": ["fofa_search"],
    },
    "zoomeye": {
        "name": "ZoomEye",
        "url": "https://api.zoomeye.org",
        "needs_key": True,
        "free_tier": "acesso comunitário (conta grátis)",
        "functions": ["zoomeye_host_search"],
    },
    "binaryedge": {
        "name": "BinaryEdge",
        "url": "https://api.binaryedge.io",
        "needs_key": True,
        "free_tier": "free tier limitado (conta grátis)",
        "functions": ["binaryedge_host_search", "binaryedge_ip_info"],
    },
    "onyphe": {
        "name": "ONYPHE",
        "url": "https://www.onyphe.io",
        "needs_key": True,
        "free_tier": "acesso comunitário (conta grátis)",
        "functions": ["onyphe_search", "onyphe_ip_summary"],
    },
    "criminalip": {
        "name": "Criminal IP",
        "url": "https://api.criminalip.io",
        "needs_key": True,
        "free_tier": "10 buscas/dia (conta grátis)",
        "functions": ["criminalip_ip_report", "criminalip_domain_report"],
    },
    "fullhunt": {
        "name": "FullHunt",
        "url": "https://api.fullhunt.io",
        "needs_key": True,
        "free_tier": "plano Community (conta grátis)",
        "functions": ["fullhunt_domain_attack_surface", "fullhunt_ip_attack_surface"],
    },
    "ivre": {
        "name": "IVRE",
        "url": "https://ivre.rocks",
        "needs_key": False,
        "free_tier": "ferramenta externa (open source, sem API de consulta)",
        "functions": ["ivre_import_export"],
    },
    "shodan": {
        "name": "Shodan",
        "url": "https://api.shodan.io",
        "needs_key": True,
        "free_tier": "conta grátis (100 resultados/busca)",
        "functions": ["shodan_host_search", "shodan_host_info"],
    },
}


# ---------------------------------------------------------------------------
# Validação de entrada local (levanta ValidationError)
# ---------------------------------------------------------------------------


def _require_text(value: Any, field: str) -> str:
    """Exige texto não vazio e devolve o valor sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} vazio ou inválido")
    return value.strip()


def _require_query(value: Any) -> str:
    """Valida uma consulta de busca (texto não vazio, até 500 caracteres)."""
    text = _require_text(value, "consulta")
    if len(text) > _MAX_QUERY_LEN:
        raise ValidationError(f"a consulta excede {_MAX_QUERY_LEN} caracteres")
    return text


def _parse_ip(value: Any) -> str:
    """Valida um endereço IP e devolve a forma canônica."""
    text = _require_text(value, "endereço IP")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValidationError(f"endereço IP inválido: {value!r}") from exc


def _validate_domain(value: Any) -> str:
    """Valida um domínio e devolve em minúsculas."""
    text = _require_text(value, "domínio").lower()
    if not _DOMAIN_RE.match(text):
        raise ValidationError(f"domínio inválido: {value!r}")
    return text


def _validate_limit(value: Any, default: int = 10) -> int:
    """Valida o limite de resultados (inteiro entre 1 e 100)."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("limit deve ser um inteiro")
    if not 1 <= value <= _MAX_LIMIT:
        raise ValidationError(f"limit deve estar entre 1 e {_MAX_LIMIT}")
    return value


def _require_key(env_name: str) -> str | None:
    """Lê uma chave de API do ambiente; ``None`` quando não configurada."""
    key = os.environ.get(env_name)
    if key is None or not key.strip():
        return None
    return key.strip()


# ---------------------------------------------------------------------------
# HTTP (erros remotos viram dict, nunca exceção)
# ---------------------------------------------------------------------------


def _failure(
    source: str,
    error: str,
    *,
    rate_limited: bool = False,
    retry_after: str | None = None,
) -> dict[str, Any]:
    """Monta o retorno padrão de falha de uma fonte."""
    result: dict[str, Any] = {
        "source": source,
        "ok": False,
        "error": error,
        "rate_limited": rate_limited,
    }
    if retry_after is not None:
        result["retry_after"] = retry_after
    return result


def _request_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    source: str,
    fetcher: Callable[..., FetchResult],
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET/POST JSON via ``fetcher``.

    Devolve ``(payload, None)`` no sucesso e ``(None, erro)`` na falha,
    onde ``erro`` é um dict ``{"error", "rate_limited", "retry_after"}``.
    HTTP 429 registra o limite e o ``Retry-After`` (quando presente) para
    o chamador aguardar antes de tentar de novo.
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
            allowed_hosts=hosts,
            timeout=20.0,
        )
    except NetworkError as exc:
        return None, {"error": f"falha de rede ao consultar {source}: {exc}", "rate_limited": False, "retry_after": None}
    retry_after = result.headers.get("retry-after")
    if result.status == 429:
        return None, {
            "error": f"{source} limitou a requisição (HTTP 429)",
            "rate_limited": True,
            "retry_after": retry_after,
        }
    if result.status == 404:
        return None, {"error": f"{source} não encontrou o recurso (HTTP 404)", "rate_limited": False, "retry_after": None}
    if result.status == 403:
        return None, {
            "error": f"{source} negou o acesso (HTTP 403) — verifique a chave de API",
            "rate_limited": False,
            "retry_after": None,
        }
    if result.status == 401:
        return None, {
            "error": f"{source} recusou a autenticação (HTTP 401) — verifique a chave de API",
            "rate_limited": False,
            "retry_after": None,
        }
    if result.status >= 400:
        return None, {
            "error": f"{source} respondeu HTTP {result.status}",
            "rate_limited": False,
            "retry_after": None,
        }
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, {"error": f"{source} devolveu JSON inválido", "rate_limited": False, "retry_after": None}


def _fetcher_or_default(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Usa o ``fetcher`` informado ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _missing_key(source: str, env_name: str) -> dict[str, Any]:
    """Retorno de falha quando a chave de API não está configurada."""
    return _failure(
        source,
        f"chave de API não configurada — defina a variável de ambiente {env_name}",
    )


def _as_list(value: Any) -> list[Any]:
    """Normaliza um valor para lista (lista, ou lista vazia)."""
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict[str, Any]:
    """Normaliza um valor para dict (dict, ou dict vazio)."""
    return value if isinstance(value, dict) else {}


# ---------------------------------------------------------------------------
# Censys — hosts, certificados e serviços
# ---------------------------------------------------------------------------


def _censys_auth() -> tuple[str, str] | None:
    """Credenciais do Censys (ID e segredo) ou ``None`` sem elas."""
    api_id = _require_key("CENSYS_API_ID")
    secret = _require_key("CENSYS_API_SECRET")
    if api_id is None or secret is None:
        return None
    return api_id, secret


def _censys_search(
    endpoint: str,
    query: str,
    per_page: int,
    fetcher: Callable[..., FetchResult],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Busca genérica na API v2 do Censys (POST com autenticação básica)."""
    auth = _censys_auth()
    if auth is None:
        return None, {"error": "chave de API não configurada — defina CENSYS_API_ID e CENSYS_API_SECRET", "rate_limited": False, "retry_after": None}
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode("utf-8")).decode("ascii")
    payload = json.dumps({"query": query, "per_page": per_page}).encode("utf-8")
    data, error = _request_json(
        f"https://search.censys.io/api/v2/{endpoint}/search",
        hosts=("search.censys.io",),
        source="censys",
        fetcher=fetcher,
        headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
        method="POST",
        body=payload,
    )
    if error is not None:
        return None, error
    if not isinstance(data, dict):
        return None, {"error": "censys devolveu resposta inesperada", "rate_limited": False, "retry_after": None}
    return data, None


def _simplify_censys_host(hit: dict[str, Any]) -> dict[str, Any]:
    """Resume um hit de host do Censys (IP, serviços e ASN)."""
    services = []
    for service in hit.get("services") or []:
        if not isinstance(service, dict):
            continue
        services.append(
            {
                "port": service.get("port"),
                "service_name": service.get("service_name"),
                "transport_protocol": service.get("transport_protocol"),
            }
        )
    autonomous = _as_dict(hit.get("autonomous_system"))
    location = _as_dict(hit.get("location"))
    return {
        "ip": hit.get("ip"),
        "services": services,
        "asn": autonomous.get("asn"),
        "asn_name": autonomous.get("name"),
        "country": location.get("country"),
        "city": location.get("city"),
    }


def censys_host_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca hosts no índice do Censys (portas, serviços e certificados).

    ``query`` usa a sintaxe do Censys (ex.: ``services.service_name: HTTP``).
    Devolve os hosts encontrados com IP, serviços e ASN. Precisa de
    ``CENSYS_API_ID`` e ``CENSYS_API_SECRET`` no ambiente.
    """
    text = _require_query(query)
    per_page = _validate_limit(limit)
    fetch = _fetcher_or_default(fetcher)
    data, error = _censys_search("hosts", text, per_page, fetch)
    if error is not None:
        return _failure("censys", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    result = _as_dict(data.get("result"))
    hits = [_simplify_censys_host(hit) for hit in _as_list(result.get("hits")) if isinstance(hit, dict)]
    return {
        "source": "censys",
        "ok": True,
        "query": text,
        "total": result.get("total"),
        "hosts": hits,
        "rate_limited": False,
    }


def censys_cert_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca certificados no índice do Censys.

    ``query`` usa a sintaxe do Censys (ex.: ``names: example.com``).
    Devolve fingerprint SHA-256, nomes, emissor e validade de cada
    certificado. Precisa de ``CENSYS_API_ID`` e ``CENSYS_API_SECRET``.
    """
    text = _require_query(query)
    per_page = _validate_limit(limit)
    fetch = _fetcher_or_default(fetcher)
    data, error = _censys_search("certificates", text, per_page, fetch)
    if error is not None:
        return _failure("censys", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    result = _as_dict(data.get("result"))
    certs = []
    for hit in _as_list(result.get("hits")):
        if not isinstance(hit, dict):
            continue
        parsed = _as_dict(hit.get("parsed"))
        issuer = _as_dict(parsed.get("issuer"))
        validity = _as_dict(parsed.get("validity"))
        org = issuer.get("organization")
        if isinstance(org, list):
            org = org[0] if org else None
        certs.append(
            {
                "fingerprint_sha256": hit.get("fingerprint_sha256"),
                "names": _as_list(parsed.get("names")),
                "issuer": org,
                "not_before": validity.get("start"),
                "not_after": validity.get("end"),
            }
        )
    return {
        "source": "censys",
        "ok": True,
        "query": text,
        "total": result.get("total"),
        "certificates": certs,
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# Netlas — scan de internet, DNS e WHOIS de IP
# ---------------------------------------------------------------------------


def netlas_host_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca hosts no índice do Netlas (146 portas escaneadas).

    ``query`` usa a sintaxe do Netlas (ex.: ``http.title:login``).
    Precisa de ``NETLAS_API_KEY`` no ambiente.
    """
    text = _require_query(query)
    size = _validate_limit(limit)
    key = _require_key("NETLAS_API_KEY")
    if key is None:
        return _missing_key("netlas", "NETLAS_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    params = urlencode({"source_type": "include", "q": text, "page": 0, "size": size})
    data, error = _request_json(
        f"https://app.netlas.io/api/host/search?{params}",
        hosts=("app.netlas.io",),
        source="netlas",
        fetcher=fetch,
        headers={"X-API-Key": key},
    )
    if error is not None:
        return _failure("netlas", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("netlas", "netlas devolveu resposta inesperada")
    items = []
    for item in _as_list(data.get("items")):
        if not isinstance(item, dict):
            continue
        items.append(
            {
                "ip": item.get("ip"),
                "ports": [
                    {"port": p.get("port"), "protocol": p.get("protocol"), "status": p.get("status")}
                    for p in _as_list(item.get("ports"))
                    if isinstance(p, dict)
                ],
                "domains": _as_list(item.get("domains")),
                "tags": [t.get("name") for t in _as_list(item.get("tags")) if isinstance(t, dict)],
            }
        )
    return {
        "source": "netlas",
        "ok": True,
        "query": text,
        "count": data.get("count"),
        "hosts": items,
        "rate_limited": False,
    }


def netlas_ip_info(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Dados de um IP no Netlas: portas, domínios, DNS e WHOIS.

    Precisa de ``NETLAS_API_KEY`` no ambiente.
    """
    address = _parse_ip(ip)
    key = _require_key("NETLAS_API_KEY")
    if key is None:
        return _missing_key("netlas", "NETLAS_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://app.netlas.io/api/ip/{address}?source_type=include",
        hosts=("app.netlas.io",),
        source="netlas",
        fetcher=fetch,
        headers={"X-API-Key": key},
    )
    if error is not None:
        return _failure("netlas", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("netlas", "netlas devolveu resposta inesperada")
    return {
        "source": "netlas",
        "ok": True,
        "ip": address,
        "ports": [
            {"port": p.get("port"), "protocol": p.get("protocol"), "status": p.get("status")}
            for p in _as_list(data.get("ports"))
            if isinstance(p, dict)
        ],
        "domains": _as_list(data.get("domains")),
        "whois": _as_dict(data.get("whois")),
        "tags": [t.get("name") for t in _as_list(data.get("tags")) if isinstance(t, dict)],
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# LeakIX — serviços expostos e misconfigurações
# ---------------------------------------------------------------------------


def leakix_services(
    host: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Serviços expostos de um host segundo o LeakIX.

    ``host`` é um IP ou hostname. Devolve os serviços observados com
    porta, protocolo, software e o resumo da exposição. Precisa de
    ``LEAKIX_API_KEY`` no ambiente.
    """
    target = _require_text(host, "host")
    key = _require_key("LEAKIX_API_KEY")
    if key is None:
        return _missing_key("leakix", "LEAKIX_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://leakix.net/api/service/{quote(target, safe='')}",
        hosts=("leakix.net",),
        source="leakix",
        fetcher=fetch,
        headers={"api-key": key},
    )
    if error is not None:
        return _failure("leakix", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    services = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        services.append(
            {
                "host": item.get("host"),
                "ip": item.get("ip"),
                "port": item.get("port"),
                "protocol": item.get("protocol"),
                "service": item.get("service"),
                "software": _as_dict(item.get("software")).get("name"),
                "summary": item.get("summary"),
                "tags": _as_list(item.get("tags")),
            }
        )
    return {
        "source": "leakix",
        "ok": True,
        "host": target,
        "services": services,
        "rate_limited": False,
    }


def leakix_subdomains(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Subdomínios de um domínio observados pelo LeakIX.

    Precisa de ``LEAKIX_API_KEY`` no ambiente.
    """
    name = _validate_domain(domain)
    key = _require_key("LEAKIX_API_KEY")
    if key is None:
        return _missing_key("leakix", "LEAKIX_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://leakix.net/api/subdomains/{name}",
        hosts=("leakix.net",),
        source="leakix",
        fetcher=fetch,
        headers={"api-key": key},
    )
    if error is not None:
        return _failure("leakix", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    subdomains = []
    for item in _as_list(data):
        if isinstance(item, dict) and item.get("subdomain"):
            subdomains.append(str(item["subdomain"]))
        elif isinstance(item, str):
            subdomains.append(item)
    return {
        "source": "leakix",
        "ok": True,
        "domain": name,
        "subdomains": subdomains,
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# FOFA — motor de busca de ativos
# ---------------------------------------------------------------------------


def fofa_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca ativos no FOFA (hosts, portas, protocolos e títulos web).

    ``query`` usa a sintaxe do FOFA (ex.: ``app="Apache"``). A consulta é
    enviada em base64, como exige a API. Precisa de ``FOFA_API_KEY``.
    """
    text = _require_query(query)
    size = _validate_limit(limit)
    key = _require_key("FOFA_API_KEY")
    if key is None:
        return _missing_key("fofa", "FOFA_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    qbase64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
    params = urlencode(
        {
            "key": key,
            "qbase64": qbase64,
            "size": size,
            "fields": "host,ip,port,protocol,title,domain",
        }
    )
    data, error = _request_json(
        f"https://fofa.info/api/v1/search/all?{params}",
        hosts=("fofa.info",),
        source="fofa",
        fetcher=fetch,
    )
    if error is not None:
        return _failure("fofa", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("fofa", "fofa devolveu resposta inesperada")
    if data.get("error"):
        return _failure("fofa", f"fofa recusou a consulta: {data.get('errmsg') or 'erro desconhecido'}")
    fields = [f for f in str(data.get("fields") or "host,ip,port,protocol,title,domain").split(",")]
    results = []
    for row in _as_list(data.get("results")):
        if not isinstance(row, list):
            continue
        entry = dict(zip(fields, row))
        results.append(
            {
                "host": entry.get("host"),
                "ip": entry.get("ip"),
                "port": entry.get("port"),
                "protocol": entry.get("protocol"),
                "title": entry.get("title"),
                "domain": entry.get("domain"),
            }
        )
    return {
        "source": "fofa",
        "ok": True,
        "query": text,
        "total": data.get("size"),
        "results": results,
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# ZoomEye — busca de ativos e vulnerabilidades
# ---------------------------------------------------------------------------


def zoomeye_host_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca hosts no ZoomEye (serviços, portas e banners).

    ``query`` usa a sintaxe do ZoomEye (ex.: ``app:"Apache"``). Precisa
    de ``ZOOMEYE_API_KEY`` no ambiente.
    """
    text = _require_query(query)
    page_size = _validate_limit(limit)
    key = _require_key("ZOOMEYE_API_KEY")
    if key is None:
        return _missing_key("zoomeye", "ZOOMEYE_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    params = urlencode({"query": text, "page": 1, "pagesize": page_size})
    data, error = _request_json(
        f"https://api.zoomeye.org/host/search?{params}",
        hosts=("api.zoomeye.org",),
        source="zoomeye",
        fetcher=fetch,
        headers={"API-KEY": key},
    )
    if error is not None:
        return _failure("zoomeye", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("zoomeye", "zoomeye devolveu resposta inesperada")
    matches = []
    for item in _as_list(data.get("matches")):
        if not isinstance(item, dict):
            continue
        portinfo = _as_dict(item.get("portinfo"))
        geoinfo = _as_dict(item.get("geoinfo"))
        country = _as_dict(geoinfo.get("country"))
        country_names = _as_dict(country.get("names"))
        matches.append(
            {
                "ip": item.get("ip"),
                "port": portinfo.get("port"),
                "service": portinfo.get("service"),
                "banner": portinfo.get("banner"),
                "app": portinfo.get("app"),
                "version": portinfo.get("version"),
                "country": country_names.get("en"),
            }
        )
    return {
        "source": "zoomeye",
        "ok": True,
        "query": text,
        "total": data.get("total"),
        "matches": matches,
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# BinaryEdge — scan de internet e exposição
# ---------------------------------------------------------------------------


def binaryedge_host_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca hosts no BinaryEdge (eventos de scan por banner/serviço).

    ``query`` usa a sintaxe do BinaryEdge (ex.: ``type:webserver``).
    Precisa de ``BINARYEDGE_API_KEY`` no ambiente.
    """
    text = _require_query(query)
    page_size = _validate_limit(limit)
    key = _require_key("BINARYEDGE_API_KEY")
    if key is None:
        return _missing_key("binaryedge", "BINARYEDGE_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    params = urlencode({"query": text, "page": 1, "pagesize": page_size})
    data, error = _request_json(
        f"https://api.binaryedge.io/v2/query/search?{params}",
        hosts=("api.binaryedge.io",),
        source="binaryedge",
        fetcher=fetch,
        headers={"X-Key": key},
    )
    if error is not None:
        return _failure("binaryedge", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("binaryedge", "binaryedge devolveu resposta inesperada")
    events = []
    for item in _as_list(data.get("events")):
        if not isinstance(item, dict):
            continue
        target = _as_dict(item.get("target"))
        result = _as_dict(item.get("result"))
        events.append(
            {
                "ip": target.get("ip"),
                "port": target.get("port"),
                "protocol": target.get("protocol"),
                "type": result.get("type"),
                "data": result.get("data"),
            }
        )
    return {
        "source": "binaryedge",
        "ok": True,
        "query": text,
        "total": data.get("total"),
        "events": events,
        "rate_limited": False,
    }


def binaryedge_ip_info(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Dados de exposição de um IP no BinaryEdge (portas e serviços).

    Precisa de ``BINARYEDGE_API_KEY`` no ambiente.
    """
    address = _parse_ip(ip)
    key = _require_key("BINARYEDGE_API_KEY")
    if key is None:
        return _missing_key("binaryedge", "BINARYEDGE_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://api.binaryedge.io/v2/query/ip/{address}",
        hosts=("api.binaryedge.io",),
        source="binaryedge",
        fetcher=fetch,
        headers={"X-Key": key},
    )
    if error is not None:
        return _failure("binaryedge", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("binaryedge", "binaryedge devolveu resposta inesperada")
    return {
        "source": "binaryedge",
        "ok": True,
        "ip": address,
        "ports": [
            {"port": p.get("port"), "protocol": p.get("protocol")}
            for p in _as_list(data.get("ports"))
            if isinstance(p, dict)
        ],
        "events": [
            {"type": e.get("type"), "port": e.get("port")}
            for e in _as_list(data.get("events"))
            if isinstance(e, dict)
        ],
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# ONYPHE — superfície de ataque e serviços expostos
# ---------------------------------------------------------------------------


def onyphe_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca no índice do ONYPHE (OQL — ONYPHE Query Language).

    Ex.: ``category:datascan`` ou ``ip:8.8.8.8``. Devolve os resultados
    com IP, porta, protocolo e produto. Precisa de ``ONYPHE_API_KEY``.
    """
    text = _require_query(query)
    page_size = _validate_limit(limit)
    key = _require_key("ONYPHE_API_KEY")
    if key is None:
        return _missing_key("onyphe", "ONYPHE_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    params = urlencode({"page": 1, "per_page": page_size})
    data, error = _request_json(
        f"https://www.onyphe.io/api/v2/search/{quote(text, safe='')}?{params}",
        hosts=("www.onyphe.io",),
        source="onyphe",
        fetcher=fetch,
        headers={"Authorization": f"apikey {key}"},
    )
    if error is not None:
        return _failure("onyphe", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("onyphe", "onyphe devolveu resposta inesperada")
    if data.get("status") not in (None, "ok"):
        return _failure("onyphe", f"onyphe recusou a consulta: {data.get('error') or data.get('status')}")
    results = []
    for item in _as_list(data.get("results")):
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "ip": item.get("ip"),
                "port": item.get("port"),
                "protocol": item.get("protocol"),
                "product": item.get("product"),
                "domain": item.get("domain"),
                "country": item.get("country"),
            }
        )
    return {
        "source": "onyphe",
        "ok": True,
        "query": text,
        "total": data.get("total"),
        "results": results,
        "rate_limited": False,
    }


def onyphe_ip_summary(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resumo de superfície de ataque de um IP no ONYPHE.

    Devolve portas abertas, produtos, ASN e geolocalização de rede.
    Precisa de ``ONYPHE_API_KEY`` no ambiente.
    """
    address = _parse_ip(ip)
    key = _require_key("ONYPHE_API_KEY")
    if key is None:
        return _missing_key("onyphe", "ONYPHE_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://www.onyphe.io/api/v2/summary/ip/{address}",
        hosts=("www.onyphe.io",),
        source="onyphe",
        fetcher=fetch,
        headers={"Authorization": f"apikey {key}"},
    )
    if error is not None:
        return _failure("onyphe", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("onyphe", "onyphe devolveu resposta inesperada")
    result = _as_dict(data.get("results"))
    return {
        "source": "onyphe",
        "ok": True,
        "ip": address,
        "ports": _as_list(result.get("ports")),
        "products": _as_list(result.get("products")),
        "asn": result.get("asn"),
        "country": result.get("country"),
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# Criminal IP — risk score por IP/domínio
# ---------------------------------------------------------------------------


def criminalip_ip_report(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Relatório de risco de um IP no Criminal IP (score e categorias).

    Devolve o score de risco (inbound/outbound), se o IP é VPN, Tor,
    proxy ou scanner, e as categorias de ameaça. Precisa de
    ``CRIMINALIP_API_KEY`` no ambiente.
    """
    address = _parse_ip(ip)
    key = _require_key("CRIMINALIP_API_KEY")
    if key is None:
        return _missing_key("criminalip", "CRIMINALIP_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://api.criminalip.io/v1/ip/summary?ip={address}",
        hosts=("api.criminalip.io",),
        source="criminalip",
        fetcher=fetch,
        headers={"Auth": key},
    )
    if error is not None:
        return _failure("criminalip", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("criminalip", "criminalip devolveu resposta inesperada")
    score = _as_dict(data.get("score"))
    return {
        "source": "criminalip",
        "ok": True,
        "ip": address,
        "risk_score": score.get("inbound"),
        "outbound_score": score.get("outbound"),
        "is_vpn": data.get("is_vpn"),
        "is_tor": data.get("is_tor"),
        "is_proxy": data.get("is_proxy"),
        "is_scanner": data.get("is_scanner"),
        "categories": _as_list(data.get("categories")),
        "rate_limited": False,
    }


def criminalip_domain_report(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Relatório de risco de um domínio no Criminal IP.

    Devolve o score de risco, os IPs associados e as categorias de
    ameaça. Precisa de ``CRIMINALIP_API_KEY`` no ambiente.
    """
    name = _validate_domain(domain)
    key = _require_key("CRIMINALIP_API_KEY")
    if key is None:
        return _missing_key("criminalip", "CRIMINALIP_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://api.criminalip.io/v1/domain/summary?domain={name}",
        hosts=("api.criminalip.io",),
        source="criminalip",
        fetcher=fetch,
        headers={"Auth": key},
    )
    if error is not None:
        return _failure("criminalip", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("criminalip", "criminalip devolveu resposta inesperada")
    score = _as_dict(data.get("score"))
    return {
        "source": "criminalip",
        "ok": True,
        "domain": name,
        "risk_score": score.get("inbound"),
        "ips": _as_list(data.get("ips")),
        "categories": _as_list(data.get("categories")),
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# FullHunt — mapeamento de superfície de ataque
# ---------------------------------------------------------------------------


def fullhunt_domain_attack_surface(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Superfície de ataque de um domínio no FullHunt.

    Devolve os hosts (subdomínios, IPs e portas) e as tecnologias
    observadas. Precisa de ``FULLHUNT_API_KEY`` no ambiente.
    """
    name = _validate_domain(domain)
    key = _require_key("FULLHUNT_API_KEY")
    if key is None:
        return _missing_key("fullhunt", "FULLHUNT_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://api.fullhunt.io/api/v1/domain/{name}/attack-surface",
        hosts=("api.fullhunt.io",),
        source="fullhunt",
        fetcher=fetch,
        headers={"X-API-KEY": key},
    )
    if error is not None:
        return _failure("fullhunt", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("fullhunt", "fullhunt devolveu resposta inesperada")
    hosts = []
    for item in _as_list(data.get("hosts")):
        if not isinstance(item, dict):
            continue
        hosts.append(
            {
                "host": item.get("host"),
                "ip": item.get("ip"),
                "ports": _as_list(item.get("ports")),
                "technologies": _as_list(item.get("technologies")),
            }
        )
    return {
        "source": "fullhunt",
        "ok": True,
        "domain": name,
        "hosts": hosts,
        "rate_limited": False,
    }


def fullhunt_ip_attack_surface(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Superfície de ataque de um IP no FullHunt (portas e tecnologias).

    Precisa de ``FULLHUNT_API_KEY`` no ambiente.
    """
    address = _parse_ip(ip)
    key = _require_key("FULLHUNT_API_KEY")
    if key is None:
        return _missing_key("fullhunt", "FULLHUNT_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    data, error = _request_json(
        f"https://api.fullhunt.io/api/v1/ip/{address}/attack-surface",
        hosts=("api.fullhunt.io",),
        source="fullhunt",
        fetcher=fetch,
        headers={"X-API-KEY": key},
    )
    if error is not None:
        return _failure("fullhunt", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("fullhunt", "fullhunt devolveu resposta inesperada")
    return {
        "source": "fullhunt",
        "ok": True,
        "ip": address,
        "ports": _as_list(data.get("ports")),
        "technologies": _as_list(data.get("technologies")),
        "hostnames": _as_list(data.get("hostnames")),
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# IVRE — framework open source de recon (ferramenta externa, sem API)
# ---------------------------------------------------------------------------


def _normalize_ivre_host(entry: dict[str, Any]) -> dict[str, Any] | None:
    """Normaliza um host de exportação do IVRE para o grafo do Garbeige."""
    address = entry.get("addr")
    if not isinstance(address, str) or not address.strip():
        return None
    ports = []
    for port in _as_list(entry.get("ports")):
        if not isinstance(port, dict):
            continue
        ports.append(
            {
                "port": port.get("port"),
                "protocol": port.get("protocol"),
                "state": port.get("state_state"),
                "service": port.get("service_name"),
                "product": port.get("service_product"),
                "version": port.get("service_version"),
            }
        )
    hostnames = []
    for item in _as_list(entry.get("hostnames")):
        if isinstance(item, dict) and item.get("name"):
            hostnames.append(str(item["name"]))
        elif isinstance(item, str):
            hostnames.append(item)
    return {
        "ip": address.strip(),
        "hostnames": hostnames,
        "ports": ports,
        "os": _as_list(entry.get("os")),
        "source_tool": "ivre",
    }


def ivre_import_export(data: dict[str, Any] | list[Any] | str) -> dict[str, Any]:
    """Importa uma exportação JSON do IVRE para o grafo do Garbeige.

    O IVRE não tem API de consulta: o operador exporta os dados com o
    próprio IVRE (ex.: ``ivre scancli --json``) e passa o JSON já
    carregado (dict ou lista) ou o texto JSON aqui. A função só
    normaliza — nenhum tráfego de rede é feito, nem ao alvo nem ao IVRE.
    Aceita uma lista de hosts, um dict com chave ``"hosts"`` ou o texto
    JSON correspondente. Levanta ``ValidationError`` para entrada inválida.
    """
    parsed: Any = data
    if isinstance(data, str):
        if not data.strip():
            raise ValidationError("exportação do IVRE vazia")
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ValidationError("exportação do IVRE não é JSON válido") from exc
    if isinstance(parsed, dict):
        entries = _as_list(parsed.get("hosts"))
        if not entries and parsed.get("addr"):
            entries = [parsed]
    elif isinstance(parsed, list):
        entries = parsed
    else:
        raise ValidationError("a exportação do IVRE precisa ser um dict, uma lista ou texto JSON")
    hosts = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        normalized = _normalize_ivre_host(entry)
        if normalized is not None:
            hosts.append(normalized)
    return {
        "source": "ivre",
        "ok": True,
        "hosts": hosts,
        "count": len(hosts),
        "rate_limited": False,
    }


# ---------------------------------------------------------------------------
# Shodan (completo) — busca por banner, serviço e CVE
# ---------------------------------------------------------------------------


def shodan_host_search(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca hosts no Shodan por banner, serviço ou CVE.

    ``query`` usa a sintaxe do Shodan (ex.: ``apache country:BR``).
    Devolve IP, porta, banner, organização, ASN e CVEs associadas.
    Precisa de ``SHODAN_API_KEY`` no ambiente.
    """
    text = _require_query(query)
    _validate_limit(limit)
    key = _require_key("SHODAN_API_KEY")
    if key is None:
        return _missing_key("shodan", "SHODAN_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    params = urlencode({"key": key, "query": text, "page": 1})
    data, error = _request_json(
        f"https://api.shodan.io/shodan/host/search?{params}",
        hosts=("api.shodan.io",),
        source="shodan",
        fetcher=fetch,
    )
    if error is not None:
        return _failure("shodan", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("shodan", "shodan devolveu resposta inesperada")
    matches = []
    for item in _as_list(data.get("matches"))[:limit]:
        if not isinstance(item, dict):
            continue
        matches.append(
            {
                "ip": item.get("ip_str"),
                "port": item.get("port"),
                "product": item.get("product"),
                "version": item.get("version"),
                "org": item.get("org"),
                "asn": item.get("asn"),
                "hostnames": _as_list(item.get("hostnames")),
                "banner": item.get("data"),
                "vulns": sorted(_as_dict(item.get("vulns")).keys()),
                "location": _as_dict(item.get("location")),
            }
        )
    return {
        "source": "shodan",
        "ok": True,
        "query": text,
        "total": data.get("total"),
        "matches": matches,
        "rate_limited": False,
    }


def shodan_host_info(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhes de um host no Shodan: portas, serviços, CVEs e banners.

    Precisa de ``SHODAN_API_KEY`` no ambiente.
    """
    address = _parse_ip(ip)
    key = _require_key("SHODAN_API_KEY")
    if key is None:
        return _missing_key("shodan", "SHODAN_API_KEY")
    fetch = _fetcher_or_default(fetcher)
    params = urlencode({"key": key, "minify": "true"})
    data, error = _request_json(
        f"https://api.shodan.io/shodan/host/{address}?{params}",
        hosts=("api.shodan.io",),
        source="shodan",
        fetcher=fetch,
    )
    if error is not None:
        return _failure("shodan", error["error"], rate_limited=error["rate_limited"], retry_after=error["retry_after"])
    if not isinstance(data, dict):
        return _failure("shodan", "shodan devolveu resposta inesperada")
    services = []
    for item in _as_list(data.get("data")):
        if not isinstance(item, dict):
            continue
        services.append(
            {
                "port": item.get("port"),
                "product": item.get("product"),
                "version": item.get("version"),
                "banner": item.get("data"),
                "vulns": sorted(_as_dict(item.get("vulns")).keys()),
            }
        )
    return {
        "source": "shodan",
        "ok": True,
        "ip": address,
        "org": data.get("org"),
        "os": data.get("os"),
        "asn": data.get("asn"),
        "hostnames": _as_list(data.get("hostnames")),
        "ports": _as_list(data.get("ports")),
        "vulns": sorted(_as_dict(data.get("vulns")).keys()),
        "services": services,
        "rate_limited": False,
    }


__all__ = [
    "FETCH",
    "SOURCES",
    "binaryedge_host_search",
    "binaryedge_ip_info",
    "censys_cert_search",
    "censys_host_search",
    "criminalip_domain_report",
    "criminalip_ip_report",
    "fofa_search",
    "fullhunt_domain_attack_surface",
    "fullhunt_ip_attack_surface",
    "ivre_import_export",
    "leakix_services",
    "leakix_subdomains",
    "netlas_host_search",
    "netlas_ip_info",
    "onyphe_ip_summary",
    "onyphe_search",
    "shodan_host_info",
    "shodan_host_search",
    "zoomeye_host_search",
]
