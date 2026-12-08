"""Conectores OSINT de threat intel e vulnerabilidades (área 19.12 da expansão OSINT).

Cobre o banco de advisories do GitHub (GHSA), IOCs com contexto de
ameaça (Maltiverse), phishing (PhishStats), amostras de malware
(MalShare), tráfego de malware (Malware Traffic Analysis), DNS passivo
(Mnemonic PassiveDNS), relatórios de sandbox (Hybrid Analysis) e APKs
Android (Koodous).

Limitação LGPD: IOCs (IP, domínio, URL, hash) são indicadores técnicos
de ameaça, não dados pessoais por si só — mas um IP ou domínio pode
estar associado a uma pessoa, e um relatório de sandbox pode conter
dados de terceiros. Use apenas para investigação lícita, com finalidade
legítima, não vincule indicadores a pessoas identificadas sem fonte
pública que faça essa ligação e não cruze com dados restritos. Nenhuma
função aqui baixa amostra de malware executável nem envia arquivo para
análise: só consultas de leitura a bancos públicos. Chaves de API, quando
necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (IP malformado, hash fora do formato,
limite fora do intervalo) levanta ``ValidationError``.

Notas sobre os endpoints (conferidos na web em 2026-12-07):
- PhishStats: o relatório citava a API antiga em ``phishstats.info:2096``;
  a API atual é ``https://api.phishstats.info/api/phishing`` (porta 443),
  anônima com 50 req/dia, chave grátis opcional (``X-API-Key``) com
  150 req/dia.
- MalShare: o relatório dizia "sem chave", mas a API exige chave grátis
  (registro em malshare.com); sem ela, as funções devolvem ``ok: False``.
- Malware Traffic Analysis: não há endpoint estável de lista CSV/texto
  de IOCs; o site publica uma página por dia com "ASSOCIATED FILES"
  (zips, protegidos por senha). O conector lista os posts recentes e os
  arquivos associados de um dia, sem baixar zips de malware.
- Maltiverse: a busca de URL usa o checksum SHA-256 da URL
  (``/url/{sha256}``), conforme a biblioteca oficial; os parâmetros da
  busca (``query``/``limit``/``offset``) seguem a documentação pública
  conhecida — se mudarem, a função devolve ``ok: False`` com o HTTP.
- Koodous: caminhos ``/apks/{sha256}/`` e ``/apks/?search=`` conforme a
  documentação pública conhecida (docs.koodous.com); se mudarem, a
  função devolve ``ok: False`` com o HTTP.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # GitHub Advisory Database (GHSA)
    "ghsa_advisory",
    "ghsa_search",
    "ghsa_by_cve",
    # Maltiverse
    "maltiverse_ip",
    "maltiverse_hostname",
    "maltiverse_url",
    "maltiverse_sample",
    "maltiverse_search",
    # PhishStats
    "phishstats_by_ip",
    "phishstats_by_url",
    "phishstats_recent",
    "phishstats_stats",
    # MalShare
    "malshare_details",
    "malshare_search",
    "malshare_daily_list",
    # Malware Traffic Analysis
    "mta_day_files",
    "mta_recent_posts",
    # Mnemonic PassiveDNS
    "mnemonic_pdns",
    "mnemonic_pdns_seen",
    # Hybrid Analysis
    "hybrid_search_hash",
    "hybrid_overview",
    "hybrid_report_summary",
    "hybrid_search_domain",
    "hybrid_search_url",
    # Koodous
    "koodous_apk",
    "koodous_search",
    "koodous_analysis",
]

SOURCES: dict[str, dict[str, Any]] = {
    "ghsa": {
        "name": "GitHub Advisory Database (GHSA)",
        "url": "https://github.com/advisories",
        "needs_key": False,
        "free_tier": "grátis, sem chave (60 req/hora sem token; token grátis eleva o limite)",
        "functions": ["ghsa_advisory", "ghsa_search", "ghsa_by_cve"],
    },
    "maltiverse": {
        "name": "Maltiverse",
        "url": "https://maltiverse.com",
        "needs_key": True,
        "free_tier": "chave grátis (freemium)",
        "functions": [
            "maltiverse_ip",
            "maltiverse_hostname",
            "maltiverse_url",
            "maltiverse_sample",
            "maltiverse_search",
        ],
    },
    "phishstats": {
        "name": "PhishStats",
        "url": "https://phishstats.info",
        "needs_key": False,
        "free_tier": "grátis, sem chave (50 req/dia anônimo; chave grátis 150 req/dia)",
        "functions": [
            "phishstats_by_ip",
            "phishstats_by_url",
            "phishstats_recent",
            "phishstats_stats",
        ],
    },
    "malshare": {
        "name": "MalShare",
        "url": "https://malshare.com",
        "needs_key": True,
        "free_tier": "chave grátis (registro gratuito)",
        "functions": ["malshare_details", "malshare_search", "malshare_daily_list"],
    },
    "mta": {
        "name": "Malware Traffic Analysis",
        "url": "https://malware-traffic-analysis.net",
        "needs_key": False,
        "free_tier": "grátis, sem chave (páginas públicas por dia)",
        "functions": ["mta_day_files", "mta_recent_posts"],
    },
    "mnemonic": {
        "name": "Mnemonic PassiveDNS",
        "url": "https://www.mnemonic.no",
        "needs_key": False,
        "free_tier": "grátis, sem chave (10 req/min, 1000 req/dia; chave opcional eleva o limite)",
        "functions": ["mnemonic_pdns", "mnemonic_pdns_seen"],
    },
    "hybrid_analysis": {
        "name": "Hybrid Analysis",
        "url": "https://www.hybrid-analysis.com",
        "needs_key": True,
        "free_tier": "chave grátis (free tier)",
        "functions": [
            "hybrid_search_hash",
            "hybrid_overview",
            "hybrid_report_summary",
            "hybrid_search_domain",
            "hybrid_search_url",
        ],
    },
    "koodous": {
        "name": "Koodous",
        "url": "https://koodous.com",
        "needs_key": True,
        "free_tier": "grátis (token de desenvolvedor, conta grátis)",
        "functions": ["koodous_apk", "koodous_search", "koodous_analysis"],
    },
}

# Todas as 8 fontes da seção 19.12 foram ligadas; nenhuma ficou de fora.
# (MalShare exige chave grátis — correção ao relatório, que dizia "sem
# chave" — e o MTA não tem lista CSV estável, por isso o conector lista
# posts e arquivos do dia em vez de importar uma lista de IOCs.)
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_GHSA_API = "https://api.github.com/advisories"
_GHSA_HOST = ("api.github.com",)
_MALTIVERSE_API = "https://api.maltiverse.com"
_MALTIVERSE_HOST = ("api.maltiverse.com",)
_PHISHSTATS_API = "https://api.phishstats.info/api"
_PHISHSTATS_HOST = ("api.phishstats.info",)
_MALSHARE_API = "https://malshare.com/api.php"
_MALSHARE_HOST = ("malshare.com",)
_MTA_API = "https://malware-traffic-analysis.net"
_MTA_HOST = ("malware-traffic-analysis.net",)
_MNEMONIC_API = "https://api.mnemonic.no/pdns/v3"
_MNEMONIC_HOST = ("api.mnemonic.no",)
_HYBRID_API = "https://www.hybrid-analysis.com/api/v2"
_HYBRID_HOST = ("www.hybrid-analysis.com",)
_KOODOUS_API = "https://api.koodous.com"
_KOODOUS_HOST = ("api.koodous.com",)

_GHSA_ECOSYSTEMS = {
    "rubygems", "npm", "pip", "maven", "nuget", "composer", "go", "rust",
    "erlang", "actions", "pub", "other", "swift",
}
_GHSA_SEVERITIES = {"unknown", "low", "medium", "high", "critical"}
_GHSA_TYPES = {"reviewed", "malware", "unreviewed"}
_MNEMONIC_RR_TYPES = {
    "A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA",
    "DNSKEY", "DS", "NSEC", "NSEC3", "RRSIG", "ANY",
}

_GHSA_ID_RE = re.compile(r"\AGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\Z", re.IGNORECASE)
_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,7}\Z")
_HASH_RE = re.compile(r"\A[0-9a-fA-F]{32}\Z|\A[0-9a-fA-F]{40}\Z|\A[0-9a-fA-F]{64}\Z|\A[0-9a-fA-F]{128}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_DOMAIN_RE = re.compile(
    r"\A(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\Z"
)
_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_MTA_FILE_RE = re.compile(
    r'<a\s+href="([^"]+)"[^>]*>([^<]+\.zip)</a>\s*([\d.,]+\s*(?:bytes?|kB|MB|GB))?',
    re.IGNORECASE,
)
_MTA_POST_RE = re.compile(
    r'<a\s+href="([^"]+)">(\d{4}-\d{2}-\d{2})</a>\s*--\s*<a\s+href="([^"]+)">([^<]+)</a>',
    re.IGNORECASE,
)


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


def _require_ip(value: Any) -> str:
    """Exige IP literal (v4 ou v6); levanta ``ValidationError`` caso contrário."""
    text = _require_text(value, "ip")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValidationError(f"IP inválido: {text}") from None


def _require_domain(value: Any) -> str:
    """Exige domínio (sem esquema, sem caminho); levanta ``ValidationError``."""
    text = _require_text(value, "domain").lower()
    if "://" in text or "/" in text or _DOMAIN_RE.match(text) is None:
        raise ValidationError(f"domínio inválido: {text}")
    return text


def _require_url(value: Any) -> str:
    """Exige URL http(s) completa; levanta ``ValidationError`` caso contrário."""
    text = _require_text(value, "url")
    if not text.startswith(("http://", "https://")) or " " in text:
        raise ValidationError(f"URL inválida: {text}")
    return text


def _require_hash(value: Any, label: str = "hash") -> str:
    """Exige hash hex MD5/SHA-1/SHA-256/SHA-512; levanta ``ValidationError``."""
    text = _require_text(value, label)
    if _HASH_RE.match(text) is None:
        raise ValidationError(
            f"{label} deve ser MD5 (32), SHA-1 (40), SHA-256 (64) ou SHA-512 (128) hex"
        )
    return text.lower()


def _require_sha256(value: Any, label: str = "sha256") -> str:
    """Exige SHA-256 hex de 64 caracteres; levanta ``ValidationError``."""
    text = _require_text(value, label)
    if _SHA256_RE.match(text) is None:
        raise ValidationError(f"{label} deve ter 64 caracteres hexadecimais")
    return text.lower()


def _require_ghsa_id(value: Any) -> str:
    """Exige ID GHSA (``GHSA-xxxx-xxxx-xxxx``); levanta ``ValidationError``."""
    text = _require_text(value, "ghsa_id")
    if _GHSA_ID_RE.match(text) is None:
        raise ValidationError(f"ID GHSA inválido: {text} (formato GHSA-xxxx-xxxx-xxxx)")
    # Forma canônica da API: prefixo em maiúsculas, segmentos em minúsculas.
    prefix, *segments = text.split("-")
    return "-".join([prefix.upper()] + [segment.lower() for segment in segments])


def _require_cve_id(value: Any) -> str:
    """Exige ID CVE (``CVE-AAAA-NNNN``); levanta ``ValidationError``."""
    text = _require_text(value, "cve_id").upper()
    if _CVE_RE.match(text) is None:
        raise ValidationError(f"ID CVE inválido: {text} (formato CVE-AAAA-NNNN)")
    return text


def _require_date(value: Any, name: str = "date") -> str:
    """Exige data real no formato AAAA-MM-DD; levanta ``ValidationError``."""
    text = _require_text(value, name)
    if _DATE_RE.match(text) is None:
        raise ValidationError(f"{name} deve estar no formato AAAA-MM-DD: {text}")
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValidationError(f"{name} não é uma data válida: {text}") from None
    return text


def _require_year(value: Any) -> int:
    """Exige ano entre 2013 e o ano corrente; levanta ``ValidationError``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("year deve ser um inteiro")
    current = datetime.now().year
    if not 2013 <= value <= current:
        raise ValidationError(f"year deve estar entre 2013 e {current}")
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
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET/POST JSON via FETCH; erro remoto vira dict, nunca exceção.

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


def _fetch_text(
    source: str,
    url: str,
    hosts: tuple[str, ...],
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto/HTML via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(texto, None)`` ou ``(None, erro)``; HTTP 404 devolve o
    marcador ``_not_found`` como :func:`_fetch_json`.
    """
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": "text/html, text/plain"},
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
        return result.body.decode("utf-8", errors="replace"), None
    except UnicodeDecodeError:
        return None, _fail(source, f"{source} retornou texto inválido", rate=rate)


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
    if isinstance(value, float):
        return int(value)
    return None


def _as_float(value: Any) -> float | None:
    """Converte int/float/str numérico para float; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _as_list(value: Any) -> list:
    """Normaliza resposta que pode ser lista ou dict com chave de itens."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("data", "results", "items", "records", "advisories"):
            if isinstance(value.get(key), list):
                return value[key]
    return []


def _clean_text(value: Any) -> str | None:
    """Texto sem espaços nas bordas; ``None`` para não-texto ou vazio."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


# ---------------------------------------------------------------------------
# GitHub Advisory Database (GHSA)
# ---------------------------------------------------------------------------

def _ghsa_headers() -> dict[str, str]:
    """Cabeçalhos da API do GitHub; token opcional eleva o limite de taxa."""
    headers = {"X-GitHub-Api-Version": "2022-11-28"}
    token = _api_key("GITHUB_TOKEN")
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _parse_ghsa(advisory: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos principais de um advisory GHSA."""
    cvss = advisory.get("cvss") or {}
    vulnerabilities = []
    for vuln in advisory.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        package = vuln.get("package") or {}
        vulnerabilities.append({
            "ecosystem": package.get("ecosystem"),
            "package": package.get("name"),
            "vulnerable_version_range": vuln.get("vulnerable_version_range"),
            "first_patched_version": (vuln.get("first_patched_version") or {}).get("identifier"),
        })
    return {
        "ghsa_id": advisory.get("ghsa_id"),
        "cve_id": advisory.get("cve_id"),
        "summary": advisory.get("summary"),
        "description": advisory.get("description"),
        "severity": advisory.get("severity"),
        "cvss_score": _as_float(cvss.get("score")),
        "cvss_vector": cvss.get("vector_string"),
        "cwes": [
            cwe.get("cwe_id")
            for cwe in advisory.get("cwes") or []
            if isinstance(cwe, dict) and cwe.get("cwe_id")
        ],
        "references": [
            ref.get("url")
            for ref in advisory.get("references") or []
            if isinstance(ref, dict) and ref.get("url")
        ],
        "vulnerabilities": vulnerabilities,
        "published_at": advisory.get("published_at"),
        "updated_at": advisory.get("updated_at"),
        "withdrawn_at": advisory.get("withdrawn_at"),
        "html_url": advisory.get("html_url"),
    }


def ghsa_advisory(ghsa_id: str) -> dict[str, Any]:
    """Um advisory GHSA pelo ID (GitHub Advisory Database, sem chave).

    Retorna resumo, descrição, severidade, CVSS, CWEs, referências e os
    pacotes afetados (ecossistema, faixa vulnerável e primeira versão
    corrigida). ID inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para ID fora do formato ``GHSA-xxxx-xxxx-xxxx``.
    """
    value = _require_ghsa_id(ghsa_id)
    data, err = _fetch_json(
        "ghsa", f"{_GHSA_API}/{value}", _GHSA_HOST, headers=_ghsa_headers()
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("ghsa", ghsa_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("ghsa", "resposta inesperada do GitHub Advisory Database")
    return _ok("ghsa", found=True, **_parse_ghsa(data))


def ghsa_search(ecosystem: str | None = None, severity: str | None = None,
                cve_id: str | None = None, package: str | None = None,
                advisory_type: str = "reviewed", limit: int = 10) -> dict[str, Any]:
    """Busca advisories GHSA por ecossistema, severidade, CVE ou pacote.

    ``ecosystem`` aceita npm, pip, maven, go, rust, composer, nuget,
    rubygems, erlang, actions, pub, other ou swift; ``severity`` aceita
    unknown, low, medium, high ou critical; ``advisory_type`` aceita
    reviewed (padrão), malware ou unreviewed. Retorna até ``limit``
    advisories (1..100), mais recentes primeiro. Levanta ``ValidationError``
    para filtro inválido ou limite fora de 1..100.
    """
    limit = _require_limit(limit)
    params: dict[str, str] = {"per_page": str(limit), "sort": "published",
                              "direction": "desc"}
    if ecosystem is not None:
        name = _require_text(ecosystem, "ecosystem").lower()
        if name not in _GHSA_ECOSYSTEMS:
            raise ValidationError(
                f"ecossistema desconhecido: {name} "
                f"(opções: {', '.join(sorted(_GHSA_ECOSYSTEMS))})"
            )
        params["ecosystem"] = name
    if severity is not None:
        level = _require_text(severity, "severity").lower()
        if level not in _GHSA_SEVERITIES:
            raise ValidationError(
                f"severidade desconhecida: {level} "
                f"(opções: {', '.join(sorted(_GHSA_SEVERITIES))})"
            )
        params["severity"] = level
    if cve_id is not None:
        params["cve_id"] = _require_cve_id(cve_id)
    if package is not None:
        params["affects"] = _require_text(package, "package")
    kind = _require_text(advisory_type, "advisory_type").lower()
    if kind not in _GHSA_TYPES:
        raise ValidationError(
            f"tipo de advisory desconhecido: {kind} "
            f"(opções: {', '.join(sorted(_GHSA_TYPES))})"
        )
    params["type"] = kind
    url = f"{_GHSA_API}?{urlencode(params)}"
    data, err = _fetch_json("ghsa", url, _GHSA_HOST, headers=_ghsa_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("ghsa", advisories=[])
        return err
    advisories = [
        _parse_ghsa(item) for item in _as_list(data) if isinstance(item, dict)
    ]
    return _ok("ghsa", advisories=advisories, count=len(advisories))


def ghsa_by_cve(cve_id: str) -> dict[str, Any]:
    """Advisories GHSA associados a um CVE (GitHub Advisory Database).

    Retorna a lista de advisories do CVE (vazia quando nenhum). Levanta
    ``ValidationError`` para CVE fora do formato ``CVE-AAAA-NNNN``.
    """
    value = _require_cve_id(cve_id)
    url = f"{_GHSA_API}?{urlencode({'cve_id': value, 'per_page': '100'})}"
    data, err = _fetch_json("ghsa", url, _GHSA_HOST, headers=_ghsa_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("ghsa", cve_id=value, advisories=[])
        return err
    advisories = [
        _parse_ghsa(item) for item in _as_list(data) if isinstance(item, dict)
    ]
    return _ok("ghsa", cve_id=value, advisories=advisories, count=len(advisories))


# ---------------------------------------------------------------------------
# Maltiverse
# ---------------------------------------------------------------------------

def _maltiverse_headers() -> dict[str, str] | None:
    """Cabeçalho Bearer do Maltiverse; ``None`` quando sem chave."""
    key = _api_key("MALTIVERSE_API_KEY")
    if key is None:
        return None
    return {"Authorization": f"Bearer {key}"}


def _maltiverse_query(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta autenticada à API do Maltiverse; retorna (dados, erro)."""
    headers = _maltiverse_headers()
    if headers is None:
        return None, _missing_key("maltiverse", "MALTIVERSE_API_KEY")
    return _fetch_json("maltiverse", f"{_MALTIVERSE_API}/{path}",
                       _MALTIVERSE_HOST, headers=headers)


def _parse_maltiverse(data: dict[str, Any]) -> dict[str, Any]:
    """Extrai classificação, ameaças e contexto de uma resposta Maltiverse."""
    blacklist = []
    for entry in data.get("blacklist") or []:
        if not isinstance(entry, dict):
            continue
        blacklist.append({
            "description": entry.get("description"),
            "count": _as_int(entry.get("count")),
            "first_seen": entry.get("first_seen"),
            "last_seen": entry.get("last_seen"),
            "source": entry.get("source"),
        })
    return {
        "classification": data.get("classification"),
        "blacklist": blacklist,
        "threats": [
            entry["description"] for entry in blacklist if entry.get("description")
        ],
        "creation_time": data.get("creation_time"),
        "modification_time": data.get("modification_time"),
    }


def maltiverse_ip(ip: str) -> dict[str, Any]:
    """Reputação de um IP no Maltiverse (chave grátis, Bearer).

    Retorna classificação (malicious/suspicious/neutral/whitelisted),
    ASN, país, ameaças associadas e entradas de blacklist. IP sem
    registro retorna ``found: False``. Levanta ``ValidationError`` para
    IP inválido.
    """
    value = _require_ip(ip)
    data, err = _maltiverse_query(f"ip/{value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("maltiverse", ip=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("maltiverse", "resposta inesperada do Maltiverse")
    return _ok("maltiverse", ip=value, found=True,
               asn=data.get("asn"), as_name=data.get("as_name"),
               country_code=data.get("country_code"),
               city=data.get("city"), **_parse_maltiverse(data))


def maltiverse_hostname(hostname: str) -> dict[str, Any]:
    """Reputação de um domínio/hostname no Maltiverse (chave grátis).

    Retorna classificação, IPs resolvidos, ameaças associadas e entradas
    de blacklist. Hostname sem registro retorna ``found: False``. Levanta
    ``ValidationError`` para domínio inválido.
    """
    value = _require_domain(hostname)
    data, err = _maltiverse_query(f"hostname/{value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("maltiverse", hostname=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("maltiverse", "resposta inesperada do Maltiverse")
    resolved = data.get("resolved_ip") or data.get("resolved_ips") or []
    if isinstance(resolved, str):
        resolved = [resolved]
    return _ok("maltiverse", hostname=value, found=True,
               resolved_ips=resolved, **_parse_maltiverse(data))


def maltiverse_url(url: str) -> dict[str, Any]:
    """Reputação de uma URL no Maltiverse (chave grátis).

    A API consulta pelo checksum SHA-256 da URL (``/url/{sha256}``).
    Retorna classificação, ameaças associadas e entradas de blacklist.
    URL sem registro retorna ``found: False``. Levanta ``ValidationError``
    para URL inválida.
    """
    value = _require_url(url)
    checksum = hashlib.sha256(value.encode("utf-8")).hexdigest()
    data, err = _maltiverse_query(f"url/{checksum}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("maltiverse", url=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("maltiverse", "resposta inesperada do Maltiverse")
    return _ok("maltiverse", url=value, found=True,
               url_checksum=checksum, **_parse_maltiverse(data))


def maltiverse_sample(file_hash: str) -> dict[str, Any]:
    """Reputação de uma amostra de malware por hash no Maltiverse.

    Aceita MD5, SHA-1, SHA-256 ou SHA-512. Retorna classificação, tipo
    de arquivo, tamanho, ameaças associadas e entradas de blacklist.
    Hash sem registro retorna ``found: False``. Levanta ``ValidationError``
    para hash fora do formato.
    """
    value = _require_hash(file_hash)
    data, err = _maltiverse_query(f"sample/{value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("maltiverse", file_hash=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("maltiverse", "resposta inesperada do Maltiverse")
    return _ok("maltiverse", file_hash=value, found=True,
               md5=data.get("md5"), sha1=data.get("sha1"),
               sha256=data.get("sha256"), filetype=data.get("filetype"),
               size=_as_int(data.get("size")), **_parse_maltiverse(data))


def maltiverse_search(query: str, limit: int = 10, offset: int = 0) -> dict[str, Any]:
    """Busca IOCs no Maltiverse com sintaxe de query (chave grátis).

    A query usa sintaxe Elasticsearch, por exemplo
    ``classification:malicious AND type:ip`` ou ``tag:emotet``. Retorna
    até ``limit`` resultados (1..100) a partir de ``offset``. Levanta
    ``ValidationError`` para query vazia ou limite/offset fora do intervalo.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValidationError("offset deve ser um inteiro maior ou igual a 0")
    params = urlencode({"query": text, "limit": str(limit), "offset": str(offset)})
    data, err = _maltiverse_query(f"search?{params}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("maltiverse", query=text, results=[], total=0)
        return err
    if not isinstance(data, dict):
        return _fail("maltiverse", "resposta inesperada do Maltiverse")
    results = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        results.append({
            "type": item.get("type"),
            "value": item.get("ip_addr") or item.get("hostname") or item.get("url")
                     or item.get("sha256") or item.get("md5"),
            "classification": item.get("classification"),
            "country_code": item.get("country_code"),
            "asn": item.get("asn"),
        })
    total = _as_int(data.get("total"))
    return _ok("maltiverse", query=text, results=results,
               total=total if total is not None else len(results),
               has_more=bool(data.get("has_more")))


# ---------------------------------------------------------------------------
# PhishStats
# ---------------------------------------------------------------------------

def _phishstats_headers() -> dict[str, str]:
    """Cabeçalhos do PhishStats; chave grátis opcional eleva a cota."""
    headers: dict[str, str] = {}
    key = _api_key("PHISHSTATS_API_KEY")
    if key is not None:
        headers["X-API-Key"] = key
    return headers


def _parse_phishstats_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos principais de um registro de phishing."""
    return {
        "id": _as_int(record.get("id")),
        "url": record.get("url"),
        "ip": record.get("ip"),
        "country_code": record.get("countrycode"),
        "country_name": record.get("countryname"),
        "asn": record.get("asn"),
        "isp": record.get("isp"),
        "title": record.get("title"),
        "score": _as_float(record.get("score")),
        "date": record.get("date"),
        "date_update": record.get("date_update"),
    }


def _phishstats_list(where: str | None, limit: int,
                     sort: str = "-id") -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Consulta a lista de phishing; retorna (registros, erro)."""
    params: dict[str, str] = {"_sort": sort, "_p": "0", "_size": str(limit)}
    if where is not None:
        params["_where"] = where
    data, err = _fetch_json(
        "phishstats", f"{_PHISHSTATS_API}/phishing?{urlencode(params)}",
        _PHISHSTATS_HOST, headers=_phishstats_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return [], None
        return [], err
    records = [
        _parse_phishstats_record(item) for item in _as_list(data)
        if isinstance(item, dict)
    ]
    return records, None


def phishstats_by_ip(ip: str, limit: int = 10) -> dict[str, Any]:
    """Registros de phishing associados a um IP (PhishStats, sem chave).

    Retorna até ``limit`` registros (1..100) com URL, score, país, ASN e
    título da página. Levanta ``ValidationError`` para IP inválido ou
    limite fora de 1..100.
    """
    value = _require_ip(ip)
    limit = _require_limit(limit)
    records, err = _phishstats_list(f"(ip,eq,{value})", limit)
    if err is not None:
        return err
    return _ok("phishstats", ip=value, records=records, count=len(records))


def phishstats_by_url(url: str, limit: int = 10) -> dict[str, Any]:
    """Registros de phishing cuja URL contém o valor informado (PhishStats).

    A busca é por substring (``like``) sobre o campo URL — use o domínio
    ou um trecho da URL. Retorna até ``limit`` registros (1..100).
    Levanta ``ValidationError`` para URL vazia ou limite fora de 1..100.
    """
    value = _require_text(url, "url")
    limit = _require_limit(limit)
    records, err = _phishstats_list(f"(url,like,{value})", limit)
    if err is not None:
        return err
    return _ok("phishstats", url=value, records=records, count=len(records))


def phishstats_recent(limit: int = 10) -> dict[str, Any]:
    """Registros de phishing mais recentes (PhishStats, sem chave).

    Retorna até ``limit`` registros (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    records, err = _phishstats_list(None, limit, sort="-date")
    if err is not None:
        return err
    return _ok("phishstats", records=records, count=len(records))


def phishstats_stats() -> dict[str, Any]:
    """Estatísticas do banco PhishStats (contagens e totais).

    Retorna os campos de contagem devolvidos pela API (totais de
    registros, por país/TLD quando disponíveis). Sem chave.
    """
    data, err = _fetch_json(
        "phishstats", f"{_PHISHSTATS_API}/stats", _PHISHSTATS_HOST,
        headers=_phishstats_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("phishstats", stats={})
        return err
    if not isinstance(data, dict):
        return _fail("phishstats", "resposta inesperada do PhishStats")
    return _ok("phishstats", stats=data)


# ---------------------------------------------------------------------------
# MalShare
# ---------------------------------------------------------------------------

def _malshare_query(action: str, params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta à API do MalShare; retorna (dados, erro)."""
    key = _api_key("MALSHARE_API_KEY")
    if key is None:
        return None, _missing_key("malshare", "MALSHARE_API_KEY")
    query = urlencode({"api_key": key, "action": action, **params})
    return _fetch_json("malshare", f"{_MALSHARE_API}?{query}", _MALSHARE_HOST)


def _parse_malshare_file(data: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos principais de um arquivo do MalShare."""
    filenames = data.get("filenames") or data.get("filename") or []
    if isinstance(filenames, str):
        filenames = [filenames]
    return {
        "md5": data.get("md5"),
        "sha1": data.get("sha1"),
        "sha256": data.get("sha256"),
        "ssdeep": data.get("ssdeep"),
        "filenames": filenames,
        "filetype": data.get("filetype"),
        "size": _as_int(data.get("size")),
        "file_source": data.get("source"),
        "first_seen": data.get("first_seen"),
        "yara": data.get("yara"),
    }


def malshare_details(file_hash: str) -> dict[str, Any]:
    """Detalhes de um arquivo do MalShare por hash (chave grátis).

    Aceita MD5, SHA-1, SHA-256 ou SHA-512. Retorna hashes, nomes de
    arquivo, tipo, tamanho, origem e regras YARA quando disponíveis.
    Hash sem registro retorna ``found: False``. Levanta ``ValidationError``
    para hash fora do formato.
    """
    value = _require_hash(file_hash)
    data, err = _malshare_query("details", {"hash": value})
    if err is not None:
        if err.get("_not_found"):
            return _ok("malshare", file_hash=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("malshare", "resposta inesperada do MalShare")
    if not data.get("md5") and not data.get("sha256"):
        return _ok("malshare", file_hash=value, found=False)
    return _ok("malshare", file_hash=value, found=True, **_parse_malshare_file(data))


def malshare_search(query: str) -> dict[str, Any]:
    """Busca arquivos no MalShare por hash, nome ou origem (chave grátis).

    Retorna os arquivos correspondentes com hashes, nomes e tipo.
    Levanta ``ValidationError`` para query vazia.
    """
    text = _require_text(query, "query")
    data, err = _malshare_query("search", {"query": text})
    if err is not None:
        if err.get("_not_found"):
            return _ok("malshare", query=text, files=[])
        return err
    files = [
        _parse_malshare_file(item) for item in _as_list(data)
        if isinstance(item, dict)
    ]
    return _ok("malshare", query=text, files=files, count=len(files))


def malshare_daily_list() -> dict[str, Any]:
    """Lista de hashes das últimas 24h no MalShare (chave grátis).

    Retorna os hashes (MD5/SHA-1/SHA-256) vistos nas últimas 24 horas.
    O download da amostra em si (``getfile``) não é implementado de
    propósito: baixar malware executável foge do escopo de um conector
    de consulta passiva.
    """
    data, err = _malshare_query("get_list", {})
    if err is not None:
        if err.get("_not_found"):
            return _ok("malshare", hashes=[])
        return err
    hashes = []
    for item in _as_list(data):
        if isinstance(item, str):
            hashes.append(item)
        elif isinstance(item, dict):
            for key in ("md5", "sha1", "sha256"):
                if item.get(key):
                    hashes.append(item[key])
    return _ok("malshare", hashes=hashes, count=len(hashes))


# ---------------------------------------------------------------------------
# Malware Traffic Analysis
# ---------------------------------------------------------------------------

def mta_day_files(date: str) -> dict[str, Any]:
    """Arquivos associados a um dia no Malware Traffic Analysis (sem chave).

    Baixa a página do dia (``/{AAAA}/{MM}/{DD}/index.html``) e parseia a
    seção "ASSOCIATED FILES": nome do arquivo, URL e tamanho. Os arquivos
    são zips (PCAPs e amostras, protegidos por senha) — o conector só
    lista, não baixa. Dia sem post retorna ``found: False``. Levanta
    ``ValidationError`` para data fora do formato AAAA-MM-DD.
    """
    value = _require_date(date)
    year, month, day = value.split("-")
    url = f"{_MTA_API}/{year}/{month}/{day}/index.html"
    text, err = _fetch_text("mta", url, _MTA_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("mta", date=value, found=False, files=[])
        return err
    files = []
    for href, name, size in _MTA_FILE_RE.findall(text or ""):
        file_url = href if href.startswith("http") else f"{_MTA_API}/{year}/{month}/{day}/{href.lstrip('/')}"
        files.append({"name": name, "url": file_url, "size": (size or "").strip() or None})
    return _ok("mta", date=value, found=True, files=files, count=len(files))


def mta_recent_posts(year: int | None = None) -> dict[str, Any]:
    """Posts recentes do Malware Traffic Analysis (sem chave).

    Baixa o índice do ano (``/{ano}/index.html``, ano corrente por padrão)
    e parseia a lista de posts: data, título e URL. Levanta
    ``ValidationError`` para ano fora de 2013..ano corrente.
    """
    value = _require_year(year if year is not None else datetime.now().year)
    url = f"{_MTA_API}/{value}/index.html"
    text, err = _fetch_text("mta", url, _MTA_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("mta", year=value, posts=[])
        return err
    posts = []
    for date_href, post_date, title_href, title in _MTA_POST_RE.findall(text or ""):
        post_url = title_href if title_href.startswith("http") else f"{_MTA_API}{title_href}"
        posts.append({"date": post_date, "title": title.strip(), "url": post_url})
    return _ok("mta", year=value, posts=posts, count=len(posts))


# ---------------------------------------------------------------------------
# Mnemonic PassiveDNS
# ---------------------------------------------------------------------------

def _mnemonic_headers() -> dict[str, str]:
    """Cabeçalhos do Mnemonic; chave opcional eleva limites e dados."""
    headers: dict[str, str] = {}
    key = _api_key("MNEMONIC_API_KEY")
    if key is not None:
        headers["Argus-API-Key"] = key
    return headers


def _parse_mnemonic_record(record: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos principais de um registro de DNS passivo."""
    return {
        "query": record.get("query"),
        "answer": record.get("answer"),
        "rrtype": record.get("rrtype"),
        "first_seen": record.get("firstSeenTimestamp"),
        "last_seen": record.get("lastSeenTimestamp"),
        "count": _as_int(record.get("count")),
        "ttl": _as_int(record.get("ttl")),
    }


def mnemonic_pdns(query: str, limit: int = 25, rr_type: str | None = None) -> dict[str, Any]:
    """DNS passivo do Mnemonic para um domínio ou IP (sem chave).

    Retorna resoluções históricas (query/resposta, tipo de registro,
    primeiro/último visto, contagem de observações). Sem chave, só dados
    TLP white, 10 req/min e 1000 req/dia; a chave opcional
    ``MNEMONIC_API_KEY`` eleva os limites. Retorna até ``limit``
    registros (1..1000). Levanta ``ValidationError`` para query vazia,
    tipo de registro desconhecido ou limite fora de 1..1000.
    """
    value = _require_text(query, "query")
    limit = _require_limit(limit, low=1, high=1000)
    params: dict[str, str] = {"limit": str(limit)}
    if rr_type is not None:
        kind = _require_text(rr_type, "rr_type").upper()
        if kind not in _MNEMONIC_RR_TYPES:
            raise ValidationError(
                f"tipo de registro desconhecido: {kind} "
                f"(opções: {', '.join(sorted(_MNEMONIC_RR_TYPES))})"
            )
        params["rrType"] = kind
    url = f"{_MNEMONIC_API}/{quote(value)}?{urlencode(params)}"
    data, err = _fetch_json("mnemonic", url, _MNEMONIC_HOST,
                            headers=_mnemonic_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("mnemonic", query=value, records=[])
        return err
    if not isinstance(data, dict):
        return _fail("mnemonic", "resposta inesperada do Mnemonic PassiveDNS")
    records = [
        _parse_mnemonic_record(item) for item in _as_list(data)
        if isinstance(item, dict)
    ]
    return _ok("mnemonic", query=value, records=records,
               count=_as_int(data.get("count")) or len(records))


def mnemonic_pdns_seen(query: str) -> dict[str, Any]:
    """Primeira e última vez que o Mnemonic viu um domínio/IP (sem chave).

    Retorna ``first_seen`` e ``last_seen`` (epoch em milissegundos) do
    registro mais antigo e do mais recente. Sem registro, retorna
    ``found: False``. Levanta ``ValidationError`` para query vazia.
    """
    value = _require_text(query, "query")
    url = f"{_MNEMONIC_API}/{quote(value)}/seen"
    data, err = _fetch_json("mnemonic", url, _MNEMONIC_HOST,
                            headers=_mnemonic_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("mnemonic", query=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("mnemonic", "resposta inesperada do Mnemonic PassiveDNS")
    inner = data.get("data") if isinstance(data.get("data"), dict) else data
    first = inner.get("firstSeenTimestamp")
    last = inner.get("lastSeenTimestamp")
    if first is None and last is None and not _as_list(data):
        return _ok("mnemonic", query=value, found=False)
    return _ok("mnemonic", query=value, found=True,
               first_seen=first, last_seen=last)


# ---------------------------------------------------------------------------
# Hybrid Analysis
# ---------------------------------------------------------------------------

def _hybrid_headers() -> dict[str, str] | None:
    """Cabeçalhos do Hybrid Analysis; ``None`` quando sem chave."""
    key = _api_key("HYBRID_ANALYSIS_API_KEY")
    if key is None:
        return None
    return {
        "api-key": key,
        "User-Agent": "GARBAGE-intel/0.1 (local analyst workstation)",
    }


def _hybrid_query(path: str, method: str = "GET",
                  body: bytes | None = None) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta autenticada à API v2 do Hybrid Analysis."""
    headers = _hybrid_headers()
    if headers is None:
        return None, _missing_key("hybrid_analysis", "HYBRID_ANALYSIS_API_KEY")
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    return _fetch_json("hybrid_analysis", f"{_HYBRID_API}/{path}",
                       _HYBRID_HOST, headers=headers, method=method, body=body)


def _parse_hybrid_report(report: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos principais de um relatório do Hybrid Analysis."""
    return {
        "id": report.get("id"),
        "sha256": report.get("sha256"),
        "verdict": report.get("verdict"),
        "threat_score": _as_int(report.get("threat_score")),
        "threat_level": _as_int(report.get("threat_level")),
        "vx_family": report.get("vx_family"),
        "type": report.get("type"),
        "size": _as_int(report.get("size")),
        "environment_description": report.get("environment_description"),
        "analysis_start_time": report.get("analysis_start_time"),
    }


def hybrid_search_hash(file_hash: str) -> dict[str, Any]:
    """Relatórios de sandbox de um hash no Hybrid Analysis (chave grátis).

    Aceita MD5, SHA-1, SHA-256 ou SHA-512. Retorna os SHA-256
    correspondentes e os relatórios (veredito, threat score, família,
    ambiente). Hash sem relatório retorna ``reports`` vazio. Levanta
    ``ValidationError`` para hash fora do formato.
    """
    value = _require_hash(file_hash)
    data, err = _hybrid_query(f"search/hash?{urlencode({'hash': value})}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("hybrid_analysis", file_hash=value, reports=[], sha256s=[])
        return err
    if not isinstance(data, dict):
        return _fail("hybrid_analysis", "resposta inesperada do Hybrid Analysis")
    reports = [
        _parse_hybrid_report(item) for item in data.get("reports") or []
        if isinstance(item, dict)
    ]
    sha256s = [item for item in data.get("sha256s") or [] if isinstance(item, str)]
    return _ok("hybrid_analysis", file_hash=value, reports=reports,
               sha256s=sha256s, count=len(reports))


def hybrid_overview(sha256: str) -> dict[str, Any]:
    """Visão geral de uma amostra SHA-256 no Hybrid Analysis (chave grátis).

    Retorna veredito, threat score, família, tipo, tamanho, detecções de
    AV, tags, domínios e hosts observados. SHA-256 sem relatório retorna
    ``found: False``. Levanta ``ValidationError`` para SHA-256 inválido.
    """
    value = _require_sha256(sha256)
    data, err = _hybrid_query(f"overview/{value}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("hybrid_analysis", sha256=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("hybrid_analysis", "resposta inesperada do Hybrid Analysis")
    return _ok(
        "hybrid_analysis", sha256=value, found=True,
        verdict=data.get("verdict"),
        threat_score=_as_int(data.get("threat_score")),
        threat_level=_as_int(data.get("threat_level")),
        vx_family=data.get("vx_family"),
        type=data.get("type"),
        size=_as_int(data.get("size")),
        av_detect=_as_int(data.get("av_detect")),
        tags=data.get("tags") or [],
        domains=data.get("domains") or [],
        hosts=data.get("hosts") or [],
        compromised_hosts=data.get("compromised_hosts") or [],
    )


def hybrid_report_summary(report_id: str) -> dict[str, Any]:
    """Resumo de um relatório do Hybrid Analysis pelo ID (chave grátis).

    Retorna veredito, threat score, tipo, ambiente, domínios, hosts e
    arquivos extraídos. Relatório inexistente retorna ``found: False``.
    Levanta ``ValidationError`` para ID vazio.
    """
    value = _require_text(report_id, "report_id")
    data, err = _hybrid_query(f"report/{quote(value)}/summary")
    if err is not None:
        if err.get("_not_found"):
            return _ok("hybrid_analysis", report_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("hybrid_analysis", "resposta inesperada do Hybrid Analysis")
    return _ok(
        "hybrid_analysis", report_id=value, found=True,
        verdict=data.get("verdict"),
        threat_score=_as_int(data.get("threat_score")),
        threat_level=_as_int(data.get("threat_level")),
        type=data.get("type"),
        size=_as_int(data.get("size")),
        environment_description=data.get("environment_description"),
        analysis_start_time=data.get("analysis_start_time"),
        domains=data.get("domains") or [],
        hosts=data.get("hosts") or [],
        extracted_files=data.get("extracted_files") or [],
    )


def _hybrid_search_terms(field: str, value: str) -> dict[str, Any]:
    """Busca de relatórios por termo (domínio/URL) no Hybrid Analysis."""
    body = urlencode({field: value}).encode("utf-8")
    data, err = _hybrid_query("search/terms", method="POST", body=body)
    if err is not None:
        if err.get("_not_found"):
            return _ok("hybrid_analysis", reports=[])
        return err
    reports = [
        _parse_hybrid_report(item) for item in _as_list(data)
        if isinstance(item, dict)
    ]
    return _ok("hybrid_analysis", reports=reports, count=len(reports))


def hybrid_search_domain(domain: str) -> dict[str, Any]:
    """Relatórios de sandbox que citam um domínio (Hybrid Analysis).

    Busca por termo (``domain=``) na API v2, com chave grátis. Retorna os
    relatórios correspondentes (veredito, threat score, família).
    Levanta ``ValidationError`` para domínio inválido.
    """
    value = _require_domain(domain)
    out = _hybrid_search_terms("domain", value)
    out["domain"] = value
    return out


def hybrid_search_url(url: str) -> dict[str, Any]:
    """Relatórios de sandbox que citam uma URL (Hybrid Analysis).

    Busca por termo (``url=``) na API v2, com chave grátis. Retorna os
    relatórios correspondentes (veredito, threat score, família).
    Levanta ``ValidationError`` para URL inválida.
    """
    value = _require_url(url)
    out = _hybrid_search_terms("url", value)
    out["url"] = value
    return out


# ---------------------------------------------------------------------------
# Koodous
# ---------------------------------------------------------------------------

def _koodous_headers() -> dict[str, str] | None:
    """Cabeçalho de token do Koodous; ``None`` quando sem token."""
    key = _api_key("KOODOUS_API_KEY")
    if key is None:
        return None
    return {"Authorization": f"Token {key}"}


def _koodous_query(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta autenticada à API do Koodous; retorna (dados, erro)."""
    headers = _koodous_headers()
    if headers is None:
        return None, _missing_key("koodous", "KOODOUS_API_KEY")
    return _fetch_json("koodous", f"{_KOODOUS_API}/{path}",
                       _KOODOUS_HOST, headers=headers)


def _parse_koodous_apk(data: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos principais de um APK do Koodous."""
    return {
        "sha256": data.get("sha256"),
        "sha1": data.get("sha1"),
        "md5": data.get("md5"),
        "package_name": data.get("package_name"),
        "app": data.get("app"),
        "developer": data.get("developer"),
        "version": data.get("version"),
        "size": _as_int(data.get("size")),
        "detected": data.get("detected"),
        "trusted": data.get("trusted"),
        "rating": _as_int(data.get("rating")),
        "tags": data.get("tags") or [],
        "created_on": data.get("created_on"),
        "url": data.get("url"),
    }


def koodous_apk(sha256: str) -> dict[str, Any]:
    """Um APK do Koodous pelo SHA-256 (token grátis, conta grátis).

    Retorna pacote, app, desenvolvedor, versão, tamanho, detecção
    (``detected``/``trusted`` são opinião da comunidade), rating e tags.
    SHA-256 sem registro retorna ``found: False``. Levanta
    ``ValidationError`` para SHA-256 inválido.
    """
    value = _require_sha256(sha256)
    data, err = _koodous_query(f"apks/{value}/")
    if err is not None:
        if err.get("_not_found"):
            return _ok("koodous", sha256=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("koodous", "resposta inesperada do Koodous")
    return _ok("koodous", found=True, **_parse_koodous_apk(data))


def koodous_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca APKs no Koodous por pacote, app, desenvolvedor ou hash.

    A query aceita a linguagem do Koodous (``package:``, ``app:``,
    ``cert:``, ``hash:`` ou palavras livres). Retorna até ``limit``
    resultados (1..100). Levanta ``ValidationError`` para query vazia ou
    limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    params = urlencode({"search": text, "page_size": str(limit)})
    data, err = _koodous_query(f"apks/?{params}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("koodous", query=text, apks=[], total=0)
        return err
    if not isinstance(data, dict):
        return _fail("koodous", "resposta inesperada do Koodous")
    apks = [
        _parse_koodous_apk(item) for item in _as_list(data)
        if isinstance(item, dict)
    ]
    total = _as_int(data.get("count"))
    return _ok("koodous", query=text, apks=apks,
               total=total if total is not None else len(apks))


def koodous_analysis(sha256: str) -> dict[str, Any]:
    """Relatório de análise de um APK no Koodous (token grátis).

    Retorna o relatório armazenado (Androguard/Cuckoo/Droidbox quando
    disponível), detecção e data da análise. SHA-256 sem análise retorna
    ``found: False``. Levanta ``ValidationError`` para SHA-256 inválido.
    """
    value = _require_sha256(sha256)
    data, err = _koodous_query(f"apks/{value}/analysis/")
    if err is not None:
        if err.get("_not_found"):
            return _ok("koodous", sha256=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("koodous", "resposta inesperada do Koodous")
    return _ok(
        "koodous", sha256=value, found=True,
        detected=data.get("detected"),
        analyzed=data.get("analyzed"),
        analysis_date=data.get("analysis_date") or data.get("created_on"),
        androguard=data.get("androguard"),
        cuckoo=data.get("cuckoo"),
        droidbox=data.get("droidbox"),
        tags=data.get("tags") or [],
    )
