"""OSINT de código e repositórios — busca em massa sem autenticação (grupo G12).

Conectores de busca de código em repositórios e sites públicos, sem chave:

- grep.app — busca (regex) em mais de 1 milhão de repositórios públicos.
- searchcode — busca de código e snippets em repositórios públicos.
- PublicWWW — busca de trechos de código-fonte de sites (HTML/JS/CSS).

Limitação LGPD: só são consultados código e sites públicos. Os trechos
devolvidos pelas fontes podem conter segredos (chaves, tokens, senhas)
que algum autor publicou por engano; este módulo NUNCA devolve o valor
do segredo: todo trecho passa por sanitização e o valor é substituído
por ``[REDACTED]``, registrando-se apenas a existência do padrão
(``secret_patterns_detected``). Nenhum segredo encontrado aqui deve ser
tratado como credencial válida nem usado para acesso. Os resultados
servem apenas para investigação lícita, sem doxxing.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

GREP_APP_API = "https://grep.app/api/search"
GREP_APP_HOST = ("grep.app",)
SEARCHCODE_API = "https://searchcode.com/api/codesearch_I/"
SEARCHCODE_HOST = ("searchcode.com",)
PUBLICWWW_BASE = "https://publicwww.com/websites"
PUBLICWWW_HOST = ("publicwww.com",)

_MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_QUERY_LEN = 256
_MAX_SNIPPET_LEN = 512

# Padrões de segredos em trechos de código devolvidos pelas fontes. O
# valor casado é sempre substituído por [REDACTED]; só o tipo do padrão
# é registrado, nunca o valor.
_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("github_token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    ("github_pat", r"github_pat_[A-Za-z0-9_]{20,}"),
    ("gitlab_token", r"glpat-[A-Za-z0-9_-]{20}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{35}"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("stripe_key", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("password_assignment", r"(?i)(?:password|passwd|pwd|senha)['\"\s:=]+[^\s'\";]{8,64}"),
    ("generic_api_key", r"(?i)(?:api[_-]?key|apikey|access[_-]?token)['\"\s:=]+[A-Za-z0-9_\-]{20,64}"),
)

SOURCES: dict[str, dict[str, Any]] = {
    "grep.app": {
        "name": "grep.app",
        "url": "https://grep.app",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; busca regex em 1M+ repos públicos.",
        "functions": ["grep_app_search", "grep_app_search_url"],
    },
    "searchcode": {
        "name": "searchcode",
        "url": "https://searchcode.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; API de busca de código e snippets.",
        "functions": ["searchcode_search", "searchcode_search_url"],
    },
    "publicwww": {
        "name": "PublicWWW",
        "url": "https://publicwww.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; limite diário de buscas na web.",
        "functions": ["publicwww_search", "publicwww_search_url"],
    },
}

__all__ = [
    "SOURCES",
    "grep_app_search",
    "grep_app_search_url",
    "searchcode_search",
    "searchcode_search_url",
    "publicwww_search",
    "publicwww_search_url",
]


def _validate_query(value: str, label: str = "query", max_len: int = _MAX_QUERY_LEN) -> str:
    """Valida uma query/trecho de busca: string não vazia, até ``max_len``."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} de busca vazia")
    if len(value.strip()) > max_len:
        raise ValidationError(f"{label} de busca excede {max_len} caracteres")
    return value.strip()


def _validate_limit(value: int, label: str, minimum: int, maximum: int) -> int:
    """Valida um inteiro de paginação/limite."""
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"{label} deve ser um inteiro entre {minimum} e {maximum}")
    return value


def _header(headers: dict[str, str], name: str) -> str | None:
    """Lê um cabeçalho sem depender da caixa (o cliente normaliza p/ minúsculas)."""
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _rate_limit_info(result: FetchResult) -> dict[str, Any]:
    """Extrai informações de rate limit dos cabeçalhos, quando presentes."""
    info: dict[str, Any] = {}
    remaining = _header(result.headers, "x-ratelimit-remaining")
    if remaining is not None:
        info["remaining"] = remaining
    reset = _header(result.headers, "x-ratelimit-reset")
    if reset is not None:
        info["reset"] = reset
    retry_after = _header(result.headers, "retry-after")
    if retry_after is not None:
        info["retry_after"] = retry_after
        try:
            info["retry_after_seconds"] = int(retry_after)
        except ValueError:
            pass
    return info


def _error(source: str, message: str, status: int | None = None, rate_limited: bool = False,
           rate_limit: dict[str, Any] | None = None) -> dict[str, Any]:
    """Monta o retorno de erro padrão: nunca levanta exceção p/ erro remoto."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": message}
    if status is not None:
        out["status"] = status
    if rate_limited:
        out["rate_limited"] = True
    if rate_limit:
        out["rate_limit"] = rate_limit
    return out


def _sanitize_snippet(snippet: str) -> tuple[str, list[str]]:
    """Remove valores de segredos de um trecho de código.

    Devolve ``(trecho_sanitizado, tipos_detectados)``. O valor do segredo
    é substituído por ``[REDACTED]``; só o tipo do padrão é registrado.
    """
    detected: list[str] = []
    clean = snippet
    for secret_type, pattern in _SECRET_PATTERNS:
        if re.search(pattern, clean):
            detected.append(secret_type)
            clean = re.sub(pattern, "[REDACTED]", clean)
    return clean, detected


def _text(value: Any, limit: int = 500) -> str:
    return str(value)[:limit] if value not in (None, "") else ""


def _fetch_json(url: str, hosts: tuple[str, ...], source: str,
                fetcher: Callable[..., FetchResult]) -> tuple[Any | None, dict[str, Any] | None]:
    """Busca JSON via ``fetcher``.

    Devolve ``(dados, None)`` em sucesso ou ``(None, erro_dict)`` quando a
    fonte falha (HTTP 429/403/404, JSON inválido, timeout). Nunca levanta
    exceção para erro remoto; a função que chama decide o que devolver.
    """
    try:
        result = fetcher(
            url,
            headers={"Accept": "application/json"},
            allowed_hosts=hosts,
            max_bytes=_MAX_BODY_BYTES,
            timeout=20.0,
        )
    except (NetworkError, ValueError, OSError) as exc:
        return None, _error(source, f"falha de rede ao consultar {source}: {exc}")
    rate_limit = _rate_limit_info(result)
    if result.status == 429:
        return None, _error(
            source,
            f"{source} limitou a taxa de requisições (HTTP 429)",
            status=429,
            rate_limited=True,
            rate_limit=rate_limit or None,
        )
    if result.status == 404:
        return None, _error(source, f"{source} respondeu HTTP 404 (não encontrado)", status=404)
    if result.status >= 400:
        return None, _error(source, f"{source} respondeu HTTP {result.status}", status=result.status)
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _error(source, f"{source} devolveu JSON inválido", status=result.status)
    return data, None


# ---------------------------------------------------------------------------
# grep.app


def grep_app_search(
    query: str,
    limit: int = 10,
    case_sensitive: bool = False,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Busca código em repositórios públicos via grep.app.

    Consulta ``grep.app/api/search?q=...`` sem chave. Cada resultado traz
    repositório, caminho do arquivo e trecho (sanitizado: segredos viram
    ``[REDACTED]`` e só o tipo do padrão é registrado). ``limit`` corta a
    lista devolvida (a API devolve até ~10 por página por padrão).
    """
    query = _validate_query(query)
    limit = _validate_limit(limit, "limit", 1, 50)
    params = {"q": query}
    if case_sensitive:
        params["case"] = "true"
    url = f"{GREP_APP_API}?{urlencode(params)}"
    data, err = _fetch_json(url, GREP_APP_HOST, "grep.app", fetcher)
    if err is not None:
        return err
    hits: list[Any] = []
    if isinstance(data, dict):
        raw_hits = data.get("hits")
        if isinstance(raw_hits, dict):
            hits = raw_hits.get("hits") or []
        elif isinstance(raw_hits, list):
            hits = raw_hits
    results: list[dict[str, Any]] = []
    secret_types: set[str] = set()
    for item in hits:
        if not isinstance(item, dict):
            continue
        repo = item.get("repo") or {}
        path = item.get("path") or {}
        content = item.get("content") or {}
        snippet_raw = _text(content.get("snippet"), 1000) if isinstance(content, dict) else ""
        snippet, detected = _sanitize_snippet(snippet_raw)
        secret_types.update(detected)
        results.append(
            {
                "repo": _text(repo.get("raw"), 200) if isinstance(repo, dict) else "",
                "path": _text(path.get("raw"), 500) if isinstance(path, dict) else "",
                "snippet": snippet,
                "secret_patterns_detected": detected,
            }
        )
        if len(results) >= limit:
            break
    return {
        "source": "grep.app",
        "ok": True,
        "query": query,
        "total": len(results),
        "results": results,
        "secret_patterns_detected": sorted(secret_types),
    }


def grep_app_search_url(query: str) -> dict[str, Any]:
    """Monta a URL pública de busca do grep.app (sem rede)."""
    query = _validate_query(query)
    return {
        "source": "grep.app",
        "ok": True,
        "query": query,
        "url": f"https://grep.app/search?{urlencode({'q': query})}",
    }


# ---------------------------------------------------------------------------
# searchcode


def searchcode_search(
    query: str,
    page: int = 0,
    per_page: int = 10,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Busca código e snippets via searchcode.

    Consulta ``searchcode.com/api/codesearch_I/?q=...`` sem chave. Cada
    resultado traz nome do arquivo, repositório, linhas do trecho
    (sanitizadas: segredos viram ``[REDACTED]``) e URL pública. ``page``
    é 0-based; ``per_page`` é limitado pela API a no máximo 100.
    """
    query = _validate_query(query)
    page = _validate_limit(page, "page", 0, 1000)
    per_page = _validate_limit(per_page, "per_page", 1, 100)
    params = {"q": query, "p": page, "per_page": per_page}
    url = f"{SEARCHCODE_API}?{urlencode(params)}"
    data, err = _fetch_json(url, SEARCHCODE_HOST, "searchcode", fetcher)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _error("searchcode", "searchcode devolveu JSON inválido")
    raw_results = data.get("results") or []
    results: list[dict[str, Any]] = []
    secret_types: set[str] = set()
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        lines = item.get("lines") or {}
        snippet_parts: list[str] = []
        if isinstance(lines, dict):
            for key in sorted(lines, key=lambda k: int(k) if str(k).isdigit() else 0):
                snippet_parts.append(str(lines[key]))
        snippet, detected = _sanitize_snippet("\n".join(snippet_parts)[:2000])
        secret_types.update(detected)
        results.append(
            {
                "id": item.get("id"),
                "name": _text(item.get("name"), 200),
                "filename": _text(item.get("filename"), 500),
                "repo": _text(item.get("repo"), 500),
                "location": _text(item.get("location"), 500),
                "snippet": snippet,
                "secret_patterns_detected": detected,
                "url": _text(item.get("url"), 500),
            }
        )
    return {
        "source": "searchcode",
        "ok": True,
        "query": query,
        "page": page,
        "total": data.get("total"),
        "results": results,
        "next_page": data.get("next_page"),
        "secret_patterns_detected": sorted(secret_types),
    }


def searchcode_search_url(query: str) -> dict[str, Any]:
    """Monta a URL pública de busca do searchcode (sem rede)."""
    query = _validate_query(query)
    return {
        "source": "searchcode",
        "ok": True,
        "query": query,
        "url": f"https://searchcode.com/?{urlencode({'q': query})}",
    }


# ---------------------------------------------------------------------------
# PublicWWW


def publicwww_search(
    snippet: str,
    page: int = 1,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Busca trechos de código-fonte de sites via PublicWWW.

    Consulta a busca web gratuita do PublicWWW
    (``publicwww.com/websites/"trecho"/``) sem chave. O plano gratuito
    tem limite diário de buscas: quando o limite é atingido a fonte
    devolve erro (HTTP 429 ou página de limite) e a função retorna
    ``ok: False`` com ``rate_limited: True``. Os domínios encontrados são
    devolvidos sem o trecho original (o trecho é a própria query do
    operador). A chave de API opcional, quando o operador tiver uma, vai
    em ``PUBLICWWW_API_KEY`` (nunca fixa no código).
    """
    snippet = _validate_query(snippet, label="snippet", max_len=_MAX_SNIPPET_LEN)
    page = _validate_limit(page, "page", 1, 100)
    api_key = os.environ.get("PUBLICWWW_API_KEY")
    encoded = quote(f'"{snippet}"', safe="")
    url = f"{PUBLICWWW_BASE}/{encoded}/"
    if page > 1:
        url += f"?page={page}"
    try:
        result = fetcher(
            url,
            headers={"Accept": "text/html"},
            allowed_hosts=PUBLICWWW_HOST,
            max_bytes=_MAX_BODY_BYTES,
            timeout=20.0,
        )
    except (NetworkError, ValueError, OSError) as exc:
        return _error("publicwww", f"falha de rede ao consultar PublicWWW: {exc}")
    rate_limit = _rate_limit_info(result)
    if result.status == 429:
        return _error(
            "publicwww",
            "PublicWWW limitou a taxa de requisições (HTTP 429)",
            status=429,
            rate_limited=True,
            rate_limit=rate_limit or None,
        )
    if result.status >= 400:
        return _error("publicwww", f"PublicWWW respondeu HTTP {result.status}", status=result.status)
    body = result.body.decode("utf-8", errors="replace")
    lowered = body.lower()
    if "daily limit" in lowered or "limite diário" in lowered or "limit reached" in lowered:
        return _error(
            "publicwww",
            "PublicWWW atingiu o limite diário gratuito de buscas",
            status=result.status,
            rate_limited=True,
            rate_limit=rate_limit or None,
        )
    total: int | None = None
    found = re.search(r"found\s+([\d,]+)\s+websites?", body, re.IGNORECASE)
    if found:
        total = int(found.group(1).replace(",", ""))
    domains: list[str] = []
    for href in re.findall(r'href="https?://([^"/\s<>]+)', body):
        host = href.lower()
        if host in ("publicwww.com", "www.publicwww.com"):
            continue
        if host not in domains:
            domains.append(host)
        if len(domains) >= 50:
            break
    out: dict[str, Any] = {
        "source": "publicwww",
        "ok": True,
        "snippet": snippet,
        "page": page,
        "total": total,
        "domains": domains,
    }
    if api_key:
        out["api_key_configured"] = True
    if rate_limit:
        out["rate_limit"] = rate_limit
    return out


def publicwww_search_url(snippet: str) -> dict[str, Any]:
    """Monta a URL pública de busca do PublicWWW (sem rede)."""
    snippet = _validate_query(snippet, label="snippet", max_len=_MAX_SNIPPET_LEN)
    return {
        "source": "publicwww",
        "ok": True,
        "snippet": snippet,
        "url": f"{PUBLICWWW_BASE}/{quote(chr(34) + snippet + chr(34), safe='')}/",
    }
