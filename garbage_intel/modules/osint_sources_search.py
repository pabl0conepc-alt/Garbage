"""Buscadores e meta-buscadores (área 1 da expansão OSINT).

Conectores de busca web genérica para alimentar investigações OSINT:

- ``serper_search`` — Serper.dev, busca Google estruturada (web,
  notícias, imagens) via API com chave.
- ``searxng_search`` — SearXNG, meta-buscador auto-hospedado; fala com
  a instância indicada pelo operador.
- ``mojeek_search`` — Mojeek, índice próprio; API opcional com chave
  ou página de busca.
- ``marginalia_search`` — Marginalia, busca de conteúdo indie.
- ``startpage_search`` — Startpage, resultados Google sem rastreamento.
- ``qwant_search`` — Qwant, buscador europeu (API pública v3).
- ``swisscows_search`` — Swisscows, buscador suíço.
- ``metager_search`` — MetaGer, meta-buscador alemão open source.
- ``brave_search`` — Brave Search API, índice próprio, com chave.
- ``ecosia_search`` — Ecosia, busca com índice Bing.
- ``yandex_search`` — Yandex, busca web e de imagens.
- ``baidu_search`` — Baidu, busca chinesa.
- ``search_urls_build`` — monta as URLs de busca de todos os motores
  sem chave, sem fazer nenhuma requisição.

Limitação LGPD: as consultas tratam apenas o termo fornecido pelo
operador e devolvem resultados de fontes públicas. Nada aqui faz
doxxing, nada acessa dado restrito e nenhuma credencial é embutida no
código: chaves de API só chegam por variável de ambiente
(``SERPER_API_KEY``, ``MOJEEK_API_KEY``, ``BRAVE_API_KEY``) ou por
parâmetro explícito do chamador. Os testes usam apenas fixtures
sintéticas inventadas.
"""

from __future__ import annotations

import html as html_lib
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote_plus, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_SERPER_HOST = "api.serper.dev"
_SERPER_URL = "https://api.serper.dev"
_SEARXNG_DEFAULT_CATEGORIES = "general"
_MOJEEK_HOST = "api.mojeek.com"
_MOJEEK_SEARCH_HOST = "www.mojeek.com"
_MARGINALIA_HOST = "search.marginalia.nu"
_STARTPAGE_HOST = "www.startpage.com"
_QWANT_HOST = "api.qwant.com"
_SWISSCOWS_HOST = "swisscows.com"
_METAGER_HOST = "metager.de"
_BRAVE_HOST = "api.search.brave.com"
_ECOSIA_HOST = "www.ecosia.org"
_YANDEX_HOST = "yandex.com"
_BAIDU_HOST = "www.baidu.com"

_MAX_QUERY_LEN = 500
_MAX_RESULTS = 100

# Extração tolerante de links de páginas de resultados HTML. Os
# buscadores mudam o markup com frequência; o regex aceita qualquer
# âncora http(s) com texto e o chamador ignora o que não servir.
_LINK_RE = re.compile(
    r"<a\s[^>]*href=[\"'](https?://[^\"'<>]+)[\"'][^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _require_query(query: Any) -> str:
    """Valida a consulta de busca e devolve-a sem espaços."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    clean = query.strip()
    if len(clean) > _MAX_QUERY_LEN:
        raise ValidationError(f"query deve ter no máximo {_MAX_QUERY_LEN} caracteres")
    return clean


def _require_count(value: Any, name: str, minimum: int, maximum: int) -> int:
    """Valida um contador inteiro dentro do intervalo permitido."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} deve ser um inteiro entre {minimum} e {maximum}")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{name} deve ser um inteiro entre {minimum} e {maximum}")
    return value


def _retry_after(headers: dict[str, str]) -> str | int | None:
    """Lê o Retry-After da resposta, se presente (segundos ou data)."""
    raw = headers.get("retry-after")
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return raw


def _rate_limit_info(headers: dict[str, str]) -> dict[str, Any]:
    """Resume o limite de taxa a partir dos cabeçalhos da resposta."""
    info: dict[str, Any] = {}
    remaining = headers.get("x-ratelimit-remaining")
    if remaining is not None:
        info["remaining"] = remaining.strip()
    reset = headers.get("x-ratelimit-reset")
    if reset is not None:
        info["reset"] = reset.strip()
    retry_after = _retry_after(headers)
    if retry_after is not None:
        info["retry_after"] = retry_after
    return info


def _fail(source: str, error: str, **extra: Any) -> dict[str, Any]:
    """Monta o retorno padrão de falha de uma fonte remota."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": error}
    payload.update(extra)
    return payload


def _fetch_safe(
    source: str,
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult] | None = None,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    search_url: str | None = None,
) -> FetchResult | dict[str, Any]:
    """Faz uma requisição e converte falhas remotas em dict de erro.

    Devolve o ``FetchResult`` em caso de HTTP 2xx, ou um dict
    ``{"source", "ok": False, "error", ...}`` quando o remoto falha
    (HTTP 429/403/404, timeout, erro de rede). Rate limit (429) inclui
    ``rate_limited: True`` e o ``retry_after`` quando o servidor o
    informa. Nunca levanta exceção por falha remota.
    """
    try:
        result = _resolve_fetcher(fetcher)(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=allowed_hosts,
            max_bytes=2 * 1024 * 1024,
            timeout=20.0,
        )
    except (NetworkError, ValueError, OSError) as exc:
        payload = _fail(source, f"falha ao contatar {source}: {exc}")
        if search_url is not None:
            payload["search_url"] = search_url
        return payload
    if result.status == 429:
        payload = _fail(
            source,
            "rate limit atingido (HTTP 429)",
            status=429,
            rate_limited=True,
            rate_limit=_rate_limit_info(result.headers),
        )
        if search_url is not None:
            payload["search_url"] = search_url
        return payload
    if result.status >= 400:
        payload = _fail(source, f"{source} respondeu HTTP {result.status}", status=result.status)
        if search_url is not None:
            payload["search_url"] = search_url
        return payload
    return result


def _parse_json_body(source: str, result: FetchResult) -> dict[str, Any] | list[Any] | dict[str, Any]:
    """Decodifica o corpo JSON de uma resposta ou devolve dict de erro."""
    try:
        return json.loads(result.body.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _fail(source, f"{source} devolveu JSON inválido", status=result.status)


def _clean_text(value: Any) -> str:
    """Tira tags HTML e entidades de um texto e normaliza espaços."""
    if not isinstance(value, str):
        return ""
    text = _TAG_RE.sub("", value)
    text = html_lib.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _extract_links(html_text: str, limit: int = 10) -> list[dict[str, str]]:
    """Extrai links e títulos de uma página de resultados HTML.

    Extração tolerante: aceita qualquer âncora http(s) com texto,
    remove duplicatas por URL e ignora âncoras sem título. Se o HTML
    mudar de formato, devolve poucos resultados em vez de quebrar.
    """
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _LINK_RE.finditer(html_text):
        url = html_lib.unescape(match.group(1)).strip()
        title = _clean_text(match.group(2))
        if not url or not title or url in seen:
            continue
        seen.add(url)
        results.append({"title": title, "url": url})
        if len(results) >= limit:
            break
    return results


def _search_html(
    source: str,
    search_url: str,
    host: str,
    *,
    fetcher: Callable[..., FetchResult] | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    """Busca numa página de resultados HTML e extrai links e títulos.

    Devolve sempre ``search_url``; se o fetch falhar ou o HTML não
    trouxer links, devolve ``ok: False`` com o erro, nunca quebra.
    """
    fetched = _fetch_safe(
        source, search_url, allowed_hosts=(host,), fetcher=fetcher, search_url=search_url
    )
    if isinstance(fetched, dict):
        return fetched
    html_text = fetched.body.decode("utf-8", errors="replace")
    results = _extract_links(html_text, limit=limit)
    if not results:
        return _fail(
            source,
            "a página de resultados não trouxe links extraíveis (o HTML pode ter mudado)",
            search_url=search_url,
        )
    return {"source": source, "ok": True, "search_url": search_url, "results": results}


def _normalize_results(items: Any, limit: int) -> list[dict[str, str]]:
    """Normaliza itens ``{"title", "url", ...}`` de uma API JSON."""
    results: list[dict[str, str]] = []
    if not isinstance(items, list):
        return results
    for item in items:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or item.get("link") or "").strip()
        title = _clean_text(item.get("title") or item.get("name") or "")
        if not url or not title:
            continue
        entry: dict[str, str] = {"title": title, "url": url}
        snippet = _clean_text(item.get("snippet") or item.get("description") or item.get("desc") or item.get("content") or "")
        if snippet:
            entry["snippet"] = snippet
        results.append(entry)
        if len(results) >= limit:
            break
    return results


def _api_key(api_key: str | None, env_name: str, source: str) -> str | dict[str, Any]:
    """Resolve a chave de API (parâmetro ou variável de ambiente)."""
    key = (api_key or "").strip() or os.environ.get(env_name, "").strip()
    if not key:
        return _fail(source, f"chave de API não configurada (defina {env_name})")
    return key


# ---------------------------------------------------------------------------
# 1. Serper.dev — busca Google estruturada via API


def serper_search(
    query: str,
    *,
    search_type: str = "search",
    api_key: str | None = None,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca web, notícias ou imagens no Serper.dev (Google estruturado).

    ``search_type`` é ``"search"``, ``"news"`` ou ``"images"``. A chave
    vem do parâmetro ``api_key`` ou da variável ``SERPER_API_KEY``.
    Plano grátis: 2.500 buscas no cadastro. Devolve ``{"source", "ok",
    "results", "search_url"}``; sem chave ou com falha remota devolve
    ``ok: False`` com o erro.
    """
    clean = _require_query(query)
    if search_type not in ("search", "news", "images"):
        raise ValidationError('search_type deve ser "search", "news" ou "images"')
    count = _require_count(num, "num", 1, _MAX_RESULTS)
    key = _api_key(api_key, "SERPER_API_KEY", "serper")
    if isinstance(key, dict):
        return key
    url = f"{_SERPER_URL}/{search_type}"
    payload = json.dumps({"q": clean, "num": count}).encode("utf-8")
    fetched = _fetch_safe(
        "serper",
        url,
        allowed_hosts=(_SERPER_HOST,),
        fetcher=fetcher,
        method="POST",
        headers={"X-API-KEY": key, "Content-Type": "application/json"},
        body=payload,
    )
    if isinstance(fetched, dict):
        return fetched
    parsed = _parse_json_body("serper", fetched)
    if isinstance(parsed, dict) and not parsed.get("ok", True) is True and "error" in parsed:
        return parsed
    if not isinstance(parsed, dict):
        return _fail("serper", "a resposta do Serper não é um objeto JSON", status=fetched.status)
    if search_type == "images":
        raw_items = parsed.get("images") or []
        results = _normalize_results(raw_items, count)
    else:
        raw_items = parsed.get("organic") or parsed.get("news") or []
        results = _normalize_results(raw_items, count)
    return {
        "source": "serper",
        "ok": True,
        "search_url": f"https://www.google.com/search?q={quote_plus(clean)}",
        "results": results,
        "search_type": search_type,
    }


# ---------------------------------------------------------------------------
# 2. SearXNG — meta-buscador auto-hospedado


def searxng_search(
    query: str,
    base_url: str,
    *,
    categories: str = _SEARXNG_DEFAULT_CATEGORIES,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca numa instância SearXNG indicada pelo operador.

    ``base_url`` é a instância do operador (ex.:
    ``https://searx.be``); sem chave, grátis e auto-hospedado. Usa o
    formato JSON da instância (``/search?format=json``). Devolve
    ``{"source", "ok", "results", "search_url", "instance"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValidationError("base_url deve ser uma string não vazia")
    base = base_url.strip().rstrip("/")
    parts = urlsplit(base)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationError("base_url deve ser uma URL http(s) válida com host")
    if parts.username or parts.password:
        raise ValidationError("base_url não pode conter credenciais")
    if not isinstance(categories, str) or not categories.strip():
        raise ValidationError("categories deve ser uma string não vazia")
    host = parts.hostname.lower()
    search_url = (
        f"{base}/search?q={quote_plus(clean)}"
        f"&format=json&categories={quote_plus(categories.strip())}&pageno=1"
    )
    fetched = _fetch_safe(
        "searxng", search_url, allowed_hosts=(host,), fetcher=fetcher, search_url=search_url
    )
    if isinstance(fetched, dict):
        return fetched
    parsed = _parse_json_body("searxng", fetched)
    if isinstance(parsed, dict) and "error" in parsed:
        return parsed
    if not isinstance(parsed, dict):
        return _fail("searxng", "a resposta do SearXNG não é um objeto JSON", search_url=search_url)
    results = _normalize_results(parsed.get("results") or [], count)
    return {
        "source": "searxng",
        "ok": True,
        "instance": base,
        "search_url": search_url,
        "results": results,
    }


# ---------------------------------------------------------------------------
# 3. Mojeek — índice próprio; API opcional com chave


def mojeek_search(
    query: str,
    *,
    api_key: str | None = None,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Mojeek (índice próprio, sem rastreamento).

    Com chave (parâmetro ``api_key`` ou ``MOJEEK_API_KEY``) usa a API
    JSON; sem chave, busca na página web e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_MOJEEK_SEARCH_HOST}/search?q={quote_plus(clean)}"
    key = (api_key or "").strip() or os.environ.get("MOJEEK_API_KEY", "").strip()
    if key:
        api_url = (
            f"https://{_MOJEEK_HOST}/search?api_key={quote_plus(key)}"
            f"&q={quote_plus(clean)}&fmt=json"
        )
        fetched = _fetch_safe(
            "mojeek", api_url, allowed_hosts=(_MOJEEK_HOST,), fetcher=fetcher, search_url=search_url
        )
        if isinstance(fetched, dict):
            return fetched
        parsed = _parse_json_body("mojeek", fetched)
        if isinstance(parsed, dict) and "error" in parsed:
            return parsed
        if not isinstance(parsed, dict):
            return _fail("mojeek", "a resposta do Mojeek não é um objeto JSON", search_url=search_url)
        raw_items = parsed.get("response", {}).get("results") if isinstance(parsed.get("response"), dict) else []
        results = _normalize_results(raw_items, count)
        return {"source": "mojeek", "ok": True, "search_url": search_url, "results": results}
    return _search_html("mojeek", search_url, _MOJEEK_SEARCH_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 4. Marginalia — busca de conteúdo indie


def marginalia_search(
    query: str,
    *,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Marginalia (conteúdo não comercial e indie).

    Sem chave; busca na página de resultados e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_MARGINALIA_HOST}/search?query={quote_plus(clean)}"
    return _search_html("marginalia", search_url, _MARGINALIA_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 5. Startpage — resultados Google sem rastreamento


def startpage_search(
    query: str,
    *,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Startpage (resultados Google sem rastreamento).

    Sem chave; busca na página de resultados e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_STARTPAGE_HOST}/sp/search?query={quote_plus(clean)}"
    return _search_html("startpage", search_url, _STARTPAGE_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 6. Qwant — buscador europeu (API pública v3)


def qwant_search(
    query: str,
    *,
    num: int = 10,
    locale: str = "en_US",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Qwant (buscador europeu, sem rastreamento).

    Sem chave; usa a API pública v3 (JSON) do Qwant. Devolve
    ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    if not isinstance(locale, str) or not locale.strip():
        raise ValidationError("locale deve ser uma string não vazia")
    clean_locale = locale.strip()
    search_url = f"https://www.qwant.com/?q={quote_plus(clean)}"
    api_url = (
        f"https://{_QWANT_HOST}/v3/search/web?q={quote_plus(clean)}"
        f"&count={count}&locale={quote_plus(clean_locale)}&offset=0"
    )
    fetched = _fetch_safe(
        "qwant", api_url, allowed_hosts=(_QWANT_HOST,), fetcher=fetcher, search_url=search_url
    )
    if isinstance(fetched, dict):
        return fetched
    parsed = _parse_json_body("qwant", fetched)
    if isinstance(parsed, dict) and "error" in parsed:
        return parsed
    if not isinstance(parsed, dict):
        return _fail("qwant", "a resposta do Qwant não é um objeto JSON", search_url=search_url)
    raw_items: list[Any] = []
    try:
        mainline = parsed["data"]["result"]["items"]["mainline"]
        for group in mainline if isinstance(mainline, list) else []:
            if isinstance(group, dict):
                group_items = group.get("items")
                if isinstance(group_items, list):
                    raw_items.extend(group_items)
    except (KeyError, TypeError):
        raw_items = []
    if not raw_items:
        raw_items = parsed.get("results") or []
    results = _normalize_results(raw_items, count)
    return {"source": "qwant", "ok": True, "search_url": search_url, "results": results}


# ---------------------------------------------------------------------------
# 7. Swisscows — buscador suíço


def swisscows_search(
    query: str,
    *,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Swisscows (buscador suíço, foco em privacidade).

    Sem chave; busca na página de resultados e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_SWISSCOWS_HOST}/web?query={quote_plus(clean)}"
    return _search_html("swisscows", search_url, _SWISSCOWS_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 8. MetaGer — meta-buscador alemão open source


def metager_search(
    query: str,
    *,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no MetaGer (meta-buscador alemão, open source).

    Sem chave; busca na página de resultados e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_METAGER_HOST}/meta/meta.ger?eingabe={quote_plus(clean)}"
    return _search_html("metager", search_url, _METAGER_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 9. Brave Search API — índice próprio


def brave_search(
    query: str,
    *,
    search_type: str = "web",
    api_key: str | None = None,
    count: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca na Brave Search API (índice próprio).

    ``search_type`` é ``"web"`` ou ``"news"``. A chave vem do parâmetro
    ``api_key`` ou da variável ``BRAVE_API_KEY``. Crédito grátis de
    US$ 5/mês. Devolve ``{"source", "ok", "results", "search_url"}``;
    sem chave ou com falha remota devolve ``ok: False`` com o erro.
    """
    clean = _require_query(query)
    if search_type not in ("web", "news"):
        raise ValidationError('search_type deve ser "web" ou "news"')
    limit = _require_count(count, "count", 1, 20)
    key = _api_key(api_key, "BRAVE_API_KEY", "brave")
    if isinstance(key, dict):
        return key
    search_url = f"https://search.brave.com/search?q={quote_plus(clean)}"
    api_url = (
        f"https://{_BRAVE_HOST}/res/v1/{search_type}/search"
        f"?q={quote_plus(clean)}&count={limit}"
    )
    fetched = _fetch_safe(
        "brave",
        api_url,
        allowed_hosts=(_BRAVE_HOST,),
        fetcher=fetcher,
        method="GET",
        headers={"X-Subscription-Token": key, "Accept": "application/json"},
        search_url=search_url,
    )
    if isinstance(fetched, dict):
        return fetched
    parsed = _parse_json_body("brave", fetched)
    if isinstance(parsed, dict) and "error" in parsed:
        return parsed
    if not isinstance(parsed, dict):
        return _fail("brave", "a resposta do Brave não é um objeto JSON", search_url=search_url)
    if search_type == "news":
        raw_items = parsed.get("results") or []
    else:
        web = parsed.get("web") or {}
        raw_items = web.get("results") if isinstance(web, dict) else []
    results = _normalize_results(raw_items, limit)
    return {"source": "brave", "ok": True, "search_url": search_url, "results": results}


# ---------------------------------------------------------------------------
# 10. Ecosia — busca com índice Bing


def ecosia_search(
    query: str,
    *,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Ecosia (busca com foco ambiental, índice Bing).

    Sem chave; busca na página de resultados e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_ECOSIA_HOST}/search?q={quote_plus(clean)}"
    return _search_html("ecosia", search_url, _ECOSIA_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 11. Yandex — busca web e de imagens


def yandex_search(
    query: str,
    *,
    search_type: str = "web",
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Yandex (forte em imagens e busca reversa).

    ``search_type`` é ``"web"`` ou ``"images"``. Sem chave; busca na
    página de resultados e extrai links e títulos. Devolve
    ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    if search_type not in ("web", "images"):
        raise ValidationError('search_type deve ser "web" ou "images"')
    count = _require_count(num, "num", 1, 50)
    if search_type == "images":
        search_url = f"https://{_YANDEX_HOST}/images/search?text={quote_plus(clean)}"
    else:
        search_url = f"https://{_YANDEX_HOST}/search/?text={quote_plus(clean)}"
    return _search_html("yandex", search_url, _YANDEX_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# 12. Baidu — busca chinesa


def baidu_search(
    query: str,
    *,
    num: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Baidu (busca chinesa).

    Sem chave; busca na página de resultados e extrai links e títulos.
    Devolve ``{"source", "ok", "results", "search_url"}``.
    """
    clean = _require_query(query)
    count = _require_count(num, "num", 1, 50)
    search_url = f"https://{_BAIDU_HOST}/s?wd={quote_plus(clean)}"
    return _search_html("baidu", search_url, _BAIDU_HOST, fetcher=fetcher, limit=count)


# ---------------------------------------------------------------------------
# Helper local: URLs de busca sem nenhuma requisição


_URL_BUILDERS: dict[str, str] = {
    "mojeek": "https://www.mojeek.com/search?q={q}",
    "marginalia": "https://search.marginalia.nu/search?query={q}",
    "startpage": "https://www.startpage.com/sp/search?query={q}",
    "qwant": "https://www.qwant.com/?q={q}",
    "swisscows": "https://swisscows.com/web?query={q}",
    "metager": "https://metager.de/meta/meta.ger?eingabe={q}",
    "ecosia": "https://www.ecosia.org/search?q={q}",
    "yandex": "https://yandex.com/search/?text={q}",
    "yandex_images": "https://yandex.com/images/search?text={q}",
    "baidu": "https://www.baidu.com/s?wd={q}",
    "google": "https://www.google.com/search?q={q}",
    "bing": "https://www.bing.com/search?q={q}",
}


def search_urls_build(query: str) -> dict[str, str]:
    """Monta as URLs de busca dos motores sem chave, sem rede.

    Devolve ``{motor: url}`` com a consulta codificada. Nenhuma
    requisição é feita; serve para abrir a busca no navegador ou para
    alimentar outros conectores.
    """
    clean = _require_query(query)
    encoded = quote_plus(clean)
    return {engine: template.format(q=encoded) for engine, template in _URL_BUILDERS.items()}


SOURCES: dict[str, dict] = {
    "serper": {
        "name": "Serper.dev",
        "url": "https://serper.dev",
        "needs_key": True,
        "free_tier": "2.500 buscas grátis no cadastro",
        "functions": ["serper_search"],
    },
    "searxng": {
        "name": "SearXNG",
        "url": "https://searxng.org",
        "needs_key": False,
        "free_tier": "grátis, auto-hospedado (instância do operador)",
        "functions": ["searxng_search"],
    },
    "mojeek": {
        "name": "Mojeek",
        "url": "https://mojeek.com",
        "needs_key": False,
        "free_tier": "busca web grátis; API com chave opcional",
        "functions": ["mojeek_search"],
    },
    "marginalia": {
        "name": "Marginalia",
        "url": "https://marginalia-search.com",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["marginalia_search"],
    },
    "startpage": {
        "name": "Startpage",
        "url": "https://startpage.com",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["startpage_search"],
    },
    "qwant": {
        "name": "Qwant",
        "url": "https://qwant.com",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["qwant_search"],
    },
    "swisscows": {
        "name": "Swisscows",
        "url": "https://swisscows.com",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["swisscows_search"],
    },
    "metager": {
        "name": "MetaGer",
        "url": "https://metager.de",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["metager_search"],
    },
    "brave": {
        "name": "Brave Search API",
        "url": "https://search.brave.com",
        "needs_key": True,
        "free_tier": "US$ 5 de crédito/mês",
        "functions": ["brave_search"],
    },
    "ecosia": {
        "name": "Ecosia",
        "url": "https://ecosia.org",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["ecosia_search"],
    },
    "yandex": {
        "name": "Yandex",
        "url": "https://yandex.com",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["yandex_search"],
    },
    "baidu": {
        "name": "Baidu",
        "url": "https://baidu.com",
        "needs_key": False,
        "free_tier": "grátis",
        "functions": ["baidu_search"],
    },
}

__all__ = [
    "FETCH",
    "SOURCES",
    "serper_search",
    "searxng_search",
    "mojeek_search",
    "marginalia_search",
    "startpage_search",
    "qwant_search",
    "swisscows_search",
    "metager_search",
    "brave_search",
    "ecosia_search",
    "yandex_search",
    "baidu_search",
    "search_urls_build",
]
