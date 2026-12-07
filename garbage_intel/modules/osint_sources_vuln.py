"""Vulnerabilidades e exploits públicos (áreas 17 da expansão OSINT).

Conectores somente-leitura sobre bases públicas de CVE e agregadores de
exploits já divulgados: CIRCL Vulnerability-Lookup, Red Hat Security Data,
Ubuntu Security Data, Exploit Observer, CyberDetails, Exploit-DB.ai e EUVD
(ENISA). Nenhuma fonte aqui exige chave de API.

Limitação LGPD: tudo aqui usa só bases públicas de CVE e de exploits já
publicados. Nenhuma destas fontes contém dados pessoais; quando um registro
trouxer um nome de pesquisador ou mantenedor já publicado, ele é tratado
como dado público, sem enriquecimento e sem cruzamento com dados restritos.
Nada de acesso não autorizado, nada de credencial, nada de dado vazado.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_TIMEOUT = 25.0
_MAX_BYTES = 4 * 1024 * 1024

_CIRCL_HOST = "vulnerability.circl.lu"
_CIRCL_URL = "https://vulnerability.circl.lu/"
_REDHAT_HOST = "access.redhat.com"
_REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/"
_UBUNTU_HOST = "ubuntu.com"
_UBUNTU_URL = "https://ubuntu.com/security/cves"
_EXPLOIT_OBSERVER_HOST = "exploit.observer"
_EXPLOIT_OBSERVER_URL = "https://exploit.observer/"
_CYBERDETAILS_HOST = "cyberdetails.org"
_CYBERDETAILS_URL = "https://cyberdetails.org/"
_EXPLOITDB_AI_HOST = "exploit-db.ai"
_EXPLOITDB_AI_URL = "https://exploit-db.ai/"
_EUVD_HOST = "euvd.enisa.europa.eu"
_EUVD_URL = "https://euvd.enisa.europa.eu/"

_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z")
_PACKAGE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}\Z")
_MAX_QUERY_LEN = 200


# ---------------------------------------------------------------------------
# Auxiliares


def _validate_cve(cve_id: object) -> str:
    """Normaliza e valida um identificador CVE; levanta ValidationError."""
    if not isinstance(cve_id, str):
        raise ValidationError("o CVE precisa ser uma string (ex.: 'CVE-2024-1234')")
    clean = cve_id.strip().upper()
    if not _CVE_RE.match(clean):
        raise ValidationError(f"CVE inválido: {cve_id!r} (esperado 'CVE-AAAA-NNNN')")
    return clean


def _validate_query(query: object, *, label: str = "a busca") -> str:
    """Valida uma string de busca não vazia; levanta ValidationError."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError(f"{label} precisa ser uma string não vazia")
    clean = query.strip()
    if len(clean) > _MAX_QUERY_LEN:
        raise ValidationError(f"{label} excede {_MAX_QUERY_LEN} caracteres")
    return clean


def _validate_package(package: object) -> str:
    """Valida um nome de pacote; levanta ValidationError se inválido."""
    if not isinstance(package, str):
        raise ValidationError("o pacote precisa ser uma string")
    clean = package.strip()
    if not _PACKAGE_RE.match(clean):
        raise ValidationError(f"nome de pacote inválido: {package!r}")
    return clean


def _header(result: FetchResult, name: str) -> str | None:
    """Lê um cabeçalho de resposta sem depender da caixa (case-insensitive)."""
    wanted = name.lower()
    for key, value in (result.headers or {}).items():
        if key.lower() == wanted:
            return value
    return None


def _retry_after_seconds(result: FetchResult) -> int | None:
    """Extrai Retry-After em segundos; None quando ausente ou não numérico."""
    raw = _header(result, "Retry-After")
    if raw is None:
        return None
    try:
        seconds = int(raw.strip())
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


def _fail(
    source: str,
    error: str,
    *,
    rate_limited: bool = False,
    retry_after: int | None = None,
    status: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro remoto (nunca levanta exceção)."""
    result: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        result["status"] = status
    if rate_limited:
        result["rate_limited"] = True
    if retry_after is not None:
        result["retry_after"] = retry_after
    return result


def _fetch_json(
    source: str,
    url: str,
    host: str,
) -> tuple[Any | None, dict[str, Any] | None]:
    """Faz um GET JSON via FETCH; devolve (dados, None) ou (None, erro)."""
    try:
        result = FETCH(
            url,
            headers={"Accept": "application/json"},
            allowed_hosts=(host,),
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    if result.status == 429:
        retry_after = _retry_after_seconds(result)
        hint = (
            f"; aguarde {retry_after}s antes de tentar de novo (Retry-After)"
            if retry_after is not None
            else "; tente de novo mais tarde"
        )
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429){hint}",
            rate_limited=True,
            retry_after=retry_after,
            status=429,
        )
    if result.status == 404:
        return None, _fail(source, f"registro não encontrado em {source} (HTTP 404)", status=404)
    if result.status >= 400:
        return None, _fail(source, f"{source} respondeu HTTP {result.status}", status=result.status)
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _fail(source, f"{source} devolveu JSON inválido: {exc}")
    return data, None


def _ok(source: str, extra: dict[str, Any] | None = None, **fields: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso: sempre com ``source`` e ``ok: True``."""
    result: dict[str, Any] = {"source": source, "ok": True}
    result.update(fields)
    if extra:
        result.update(extra)
    return result


def _as_list(data: Any) -> list[Any]:
    """Normaliza um payload JSON para lista (lista, ou item único)."""
    if isinstance(data, list):
        return data
    if data is None:
        return []
    return [data]


# ---------------------------------------------------------------------------
# CIRCL Vulnerability-Lookup


def circl_vulnerability(cve_id: str) -> dict[str, Any]:
    """Devolve o registro CVE 5.1 de um CVE no CIRCL Vulnerability-Lookup.

    Sem chave. Endpoint público ``/api/vulnerability/<CVE>``.
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "circl_vulnerability_lookup",
        f"{_CIRCL_URL}api/vulnerability/{cve}",
        _CIRCL_HOST,
    )
    if error is not None:
        return error
    record = data if isinstance(data, dict) else {}
    return _ok(
        "circl_vulnerability_lookup",
        cve=cve,
        vulnerability=record,
        title=str(record.get("title", "")) if isinstance(record, dict) else "",
    )


def circl_vulnerability_search(query: str) -> dict[str, Any]:
    """Busca CVEs por texto livre no CIRCL Vulnerability-Lookup.

    Sem chave. Endpoint público ``/api/search/<termo>``.
    """
    term = _validate_query(query)
    data, error = _fetch_json(
        "circl_vulnerability_lookup",
        f"{_CIRCL_URL}api/search/{quote(term, safe='')}",
        _CIRCL_HOST,
    )
    if error is not None:
        return error
    return _ok("circl_vulnerability_lookup", query=term, results=_as_list(data))


# ---------------------------------------------------------------------------
# Red Hat Security Data


def redhat_cve(cve_id: str) -> dict[str, Any]:
    """Devolve os dados de um CVE em produtos Red Hat (API pública).

    Sem chave. Endpoint público ``/hydra/rest/securitydata/cve/<CVE>.json``.
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "redhat_security_data",
        f"{_REDHAT_URL}cve/{cve}.json",
        _REDHAT_HOST,
    )
    if error is not None:
        return error
    record = data if isinstance(data, dict) else {}
    return _ok(
        "redhat_security_data",
        cve=cve,
        vulnerability=record,
        severity=str(record.get("severity", "")),
        cvss_score=record.get("cvss_score"),
    )


def redhat_cves_by_package(package: str) -> dict[str, Any]:
    """Lista CVEs que afetam um pacote de produto Red Hat.

    Sem chave. Endpoint público ``/hydra/rest/securitydata/cve.json?package=``.
    """
    pkg = _validate_package(package)
    data, error = _fetch_json(
        "redhat_security_data",
        f"{_REDHAT_URL}cve.json?package={quote(pkg, safe='')}",
        _REDHAT_HOST,
    )
    if error is not None:
        return error
    return _ok("redhat_security_data", package=pkg, cves=_as_list(data))


# ---------------------------------------------------------------------------
# Ubuntu Security Data


def ubuntu_cve(cve_id: str) -> dict[str, Any]:
    """Devolve os dados de um CVE em pacotes Ubuntu (API pública).

    Sem chave. Endpoint público ``/security/cves/<CVE>.json``.
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "ubuntu_security_data",
        f"{_UBUNTU_URL}/{cve}.json",
        _UBUNTU_HOST,
    )
    if error is not None:
        return error
    record = data if isinstance(data, dict) else {}
    return _ok(
        "ubuntu_security_data",
        cve=cve,
        vulnerability=record,
        priority=str(record.get("priority", "")),
        status=str(record.get("status", "")),
    )


def ubuntu_cves_by_package(package: str) -> dict[str, Any]:
    """Lista CVEs que afetam um pacote Ubuntu.

    Sem chave. Endpoint público ``/security/cves.json?package=``.
    """
    pkg = _validate_package(package)
    data, error = _fetch_json(
        "ubuntu_security_data",
        f"{_UBUNTU_URL}.json?package={quote(pkg, safe='')}",
        _UBUNTU_HOST,
    )
    if error is not None:
        return error
    return _ok("ubuntu_security_data", package=pkg, cves=_as_list(data))


# ---------------------------------------------------------------------------
# Exploit Observer


def exploit_observer_by_cve(cve_id: str) -> dict[str, Any]:
    """Lista exploits públicos de um CVE no Exploit Observer.

    Sem chave. Limite documentado: 5 req/min — o retorno traz
    ``rate_limit`` e, em caso de 429, ``retry_after`` (Retry-After).
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "exploit_observer",
        f"{_EXPLOIT_OBSERVER_URL}api/exploits?cve={cve}",
        _EXPLOIT_OBSERVER_HOST,
    )
    if error is not None:
        return error
    return _ok(
        "exploit_observer",
        cve=cve,
        exploits=_as_list(data),
        rate_limit="5 req/min",
    )


# ---------------------------------------------------------------------------
# CyberDetails


def cyberdetails_exploits_by_cve(cve_id: str) -> dict[str, Any]:
    """Lista exploits públicos de um CVE no CyberDetails.

    Sem chave. Limite documentado: 240 req/60s — o retorno traz
    ``rate_limit`` e, em caso de 429, ``retry_after`` (Retry-After).
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "cyberdetails",
        f"{_CYBERDETAILS_URL}api/exploits?cve={cve}",
        _CYBERDETAILS_HOST,
    )
    if error is not None:
        return error
    return _ok(
        "cyberdetails",
        cve=cve,
        exploits=_as_list(data),
        rate_limit="240 req/60s",
    )


# ---------------------------------------------------------------------------
# Exploit-DB.ai


def exploitdb_ai_by_cve(cve_id: str) -> dict[str, Any]:
    """Lista exploits públicos de um CVE no Exploit-DB.ai (agregador).

    Sem chave. Agrega exploits já publicados por CVE.
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "exploit_db_ai",
        f"{_EXPLOITDB_AI_URL}api/exploits?cve={cve}",
        _EXPLOITDB_AI_HOST,
    )
    if error is not None:
        return error
    return _ok("exploit_db_ai", cve=cve, exploits=_as_list(data))


# ---------------------------------------------------------------------------
# EUVD (ENISA)


def euvd_vulnerability(cve_id: str) -> dict[str, Any]:
    """Devolve o registro de um CVE na EUVD, base de vulnerabilidades da UE.

    Sem chave. Endpoint público ``/api/vulnerability/<CVE>``.
    """
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "euvd",
        f"{_EUVD_URL}api/vulnerability/{cve}",
        _EUVD_HOST,
    )
    if error is not None:
        return error
    record = data if isinstance(data, dict) else {}
    return _ok("euvd", cve=cve, vulnerability=record)


def euvd_search(query: str) -> dict[str, Any]:
    """Busca vulnerabilidades por texto livre na EUVD (ENISA).

    Sem chave. Endpoint público ``/api/search?q=``.
    """
    term = _validate_query(query)
    data, error = _fetch_json(
        "euvd",
        f"{_EUVD_URL}api/search?q={quote(term, safe='')}",
        _EUVD_HOST,
    )
    if error is not None:
        return error
    return _ok("euvd", query=term, results=_as_list(data))


# ---------------------------------------------------------------------------
# Catálogo de fontes

SOURCES: dict[str, dict] = {
    "circl_vulnerability_lookup": {
        "name": "CIRCL Vulnerability-Lookup",
        "url": _CIRCL_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["circl_vulnerability", "circl_vulnerability_search"],
    },
    "redhat_security_data": {
        "name": "Red Hat Security Data",
        "url": _REDHAT_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["redhat_cve", "redhat_cves_by_package"],
    },
    "ubuntu_security_data": {
        "name": "Ubuntu Security Data",
        "url": _UBUNTU_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["ubuntu_cve", "ubuntu_cves_by_package"],
    },
    "exploit_observer": {
        "name": "Exploit Observer",
        "url": _EXPLOIT_OBSERVER_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave (5 req/min)",
        "functions": ["exploit_observer_by_cve"],
    },
    "cyberdetails": {
        "name": "CyberDetails",
        "url": _CYBERDETAILS_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave (240 req/60s)",
        "functions": ["cyberdetails_exploits_by_cve"],
    },
    "exploit_db_ai": {
        "name": "Exploit-DB.ai",
        "url": _EXPLOITDB_AI_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["exploitdb_ai_by_cve"],
    },
    "euvd": {
        "name": "EUVD (ENISA)",
        "url": _EUVD_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["euvd_vulnerability", "euvd_search"],
    },
}

__all__ = [
    "circl_vulnerability",
    "circl_vulnerability_search",
    "redhat_cve",
    "redhat_cves_by_package",
    "ubuntu_cve",
    "ubuntu_cves_by_package",
    "exploit_observer_by_cve",
    "cyberdetails_exploits_by_cve",
    "exploitdb_ai_by_cve",
    "euvd_vulnerability",
    "euvd_search",
    "SOURCES",
]
