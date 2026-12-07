"""Vazamentos e redes sociais/comunidades (OSINT passivo, áreas 8 e 9).

Conectores de confirmação de exposição em vazamentos de infostealer
(HudsonRock), arquivo do Reddit (Arctic Shift, com PullPush como fallback),
estatísticas públicas de canais do Telegram (TGStat e Telemetr) e perfis
públicos das redes russas VK e OK.ru — sempre sem chave e sem autenticação.

Limitação (LGPD): em vazamentos, o módulo só confirma a exposição de um
e-mail ou domínio (família do infostealer, data do comprometimento e
contagens de serviços afetados). Nunca devolve o conteúdo vazado: sem
senhas, sem nomes de usuário vazados, sem nomes de computador, sem IPs e
sem qualquer dado extraído do log. Em redes sociais e comunidades, só são
consultados perfis, canais, grupos e conteúdos já públicos. Nada aqui
acessa dado restrito, privado ou protegido por login, nada burla
autenticação e nada serve para doxxing: o módulo apenas lê o que já é
público e o operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import html as html_lib
import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "hudsonrock_search_email",
    "hudsonrock_search_domain",
    "arctic_shift_search_posts",
    "arctic_shift_search_comments",
    "arctic_shift_user_info",
    "arctic_shift_subreddit_info",
    "pullpush_search_posts",
    "pullpush_search_comments",
    "tgstat_channel_stats",
    "telemetr_channel_stats",
    "vk_profile_public",
    "vk_group_public",
    "ok_profile_public",
    "ok_group_public",
]

_MAX_BYTES = 4 * 1024 * 1024
_TIMEOUT = 20.0

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_SUBREDDIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{0,30}$")
_REDDIT_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,30}$")
_TELEGRAM_CHANNEL_RE = re.compile(r"^[A-Za-z0-9_]{5,64}$")
_VK_NAME_RE = re.compile(r"^[A-Za-z0-9_.]{1,64}$")
_OK_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
_META_TAG_RE = re.compile(r"<meta[^>]+>", re.IGNORECASE)
_META_ATTR_RE = re.compile(r"""(?:property|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_SUBSCRIBERS_RE = re.compile(
    r"([\d\s\u00a0.,]+)\s*(?:subscribers|inscritos|подписчиков|участников|members)",
    re.IGNORECASE,
)
_SUBSCRIBERS_JSON_RE = re.compile(r'"(?:subscribers|members)_count"\s*:\s*(\d+)')

SOURCES: dict[str, dict[str, Any]] = {
    "hudsonrock": {
        "name": "HudsonRock",
        "url": "https://hudsonrock.com",
        "needs_key": False,
        "free_tier": "busca grátis por e-mail/domínio, com limites",
        "functions": ["hudsonrock_search_email", "hudsonrock_search_domain"],
    },
    "arctic_shift": {
        "name": "Arctic Shift",
        "url": "https://arctic-shift.photon-reddit.com",
        "needs_key": False,
        "free_tier": "arquivo do Reddit, grátis e sem chave",
        "functions": [
            "arctic_shift_search_posts",
            "arctic_shift_search_comments",
            "arctic_shift_user_info",
            "arctic_shift_subreddit_info",
        ],
    },
    "pullpush": {
        "name": "PullPush",
        "url": "https://pullpush.io",
        "needs_key": False,
        "free_tier": "arquivo do Reddit, instável; dados pararam em mai/2025",
        "functions": ["pullpush_search_posts", "pullpush_search_comments"],
    },
    "tgstat": {
        "name": "TGStat",
        "url": "https://tgstat.com",
        "needs_key": False,
        "free_tier": "estatísticas de canais públicos do Telegram, grátis",
        "functions": ["tgstat_channel_stats"],
    },
    "telemetr": {
        "name": "Telemetr",
        "url": "https://telemetr.io",
        "needs_key": False,
        "free_tier": "estatísticas e busca de canais do Telegram, instável",
        "functions": ["telemetr_channel_stats"],
    },
    "vk": {
        "name": "VK",
        "url": "https://vk.com",
        "needs_key": False,
        "free_tier": "perfis, posts e grupos públicos, sem token",
        "functions": ["vk_profile_public", "vk_group_public"],
    },
    "ok": {
        "name": "OK.ru",
        "url": "https://ok.ru",
        "needs_key": False,
        "free_tier": "perfis e grupos públicos do Odnoklassniki, grátis",
        "functions": ["ok_profile_public", "ok_group_public"],
    },
}


# ---------------------------------------------------------------------------
# Utilidades internas


def _text(value: Any, limit: int = 300) -> str:
    """Texto curto e seguro a partir de um valor JSON qualquer."""
    return str(value)[:limit] if value not in (None, "") else ""


def _int(value: Any) -> int | None:
    """Inteiro a partir de um valor JSON qualquer; None se inválido."""
    try:
        if isinstance(value, bool):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _resolve_fetch(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Devolve o fetcher explícito ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _validate_email(value: Any) -> str:
    """Valida um e-mail e devolve a forma em minúsculas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("email deve ser uma string não vazia")
    clean = value.strip().lower()
    if not _EMAIL_RE.fullmatch(clean):
        raise ValidationError(f"email inválido: {value!r}")
    return clean


def _validate_domain(value: Any) -> str:
    """Valida um domínio e devolve a forma em minúsculas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("domain deve ser uma string não vazia")
    clean = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.fullmatch(clean):
        raise ValidationError(f"domínio inválido: {value!r}")
    return clean


def _validate_limit(value: Any) -> int:
    """Valida o limite de resultados (1 a 100)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 100:
        raise ValidationError("limit deve ser um inteiro entre 1 e 100")
    return value


def _validate_subreddit(value: Any) -> str:
    """Valida o nome de um subreddit (sem o prefixo ``r/``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("subreddit deve ser uma string não vazia")
    clean = value.strip().lstrip("r/").lstrip("/")
    if not _SUBREDDIT_RE.fullmatch(clean):
        raise ValidationError(f"subreddit inválido: {value!r}")
    return clean


def _validate_reddit_user(value: Any) -> str:
    """Valida um username do Reddit (sem o prefixo ``u/``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("username deve ser uma string não vazia")
    clean = value.strip().lstrip("u/").lstrip("/").lstrip("@")
    if not _REDDIT_USER_RE.fullmatch(clean):
        raise ValidationError(f"username do Reddit inválido: {value!r}")
    return clean


def _validate_telegram_channel(value: Any) -> str:
    """Valida o nome público de um canal do Telegram (sem ``@``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("channel deve ser uma string não vazia")
    clean = value.strip().lstrip("@")
    if not _TELEGRAM_CHANNEL_RE.fullmatch(clean):
        raise ValidationError(f"canal do Telegram inválido: {value!r}")
    return clean


def _validate_vk_name(value: Any, field: str = "screen_name") -> str:
    """Valida um nome de perfil ou grupo do VK."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    clean = value.strip().lstrip("@")
    if not _VK_NAME_RE.fullmatch(clean):
        raise ValidationError(f"{field} do VK inválido: {value!r}")
    return clean


def _validate_ok_name(value: Any, field: str = "profile") -> str:
    """Valida um nome de perfil ou grupo do OK.ru."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    clean = value.strip().lstrip("@")
    if not _OK_NAME_RE.fullmatch(clean):
        raise ValidationError(f"{field} do OK.ru inválido: {value!r}")
    return clean


def _error(source: str, message: str, *, rate_limited: bool = False, retry_after: str | None = None) -> dict[str, Any]:
    """Envelope de erro remoto: nunca levanta exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": message}
    if rate_limited:
        payload["rate_limited"] = True
    if retry_after:
        payload["retry_after"] = retry_after
    return payload


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
) -> tuple[dict[str, Any] | list[Any] | None, dict[str, Any] | None]:
    """Busca JSON público.

    Devolve ``(dados, None)`` no sucesso ou ``(None, envelope_de_erro)`` em
    erro remoto (HTTP 429/403/404, JSON inválido ou falha de transporte).
    O cabeçalho ``Retry-After`` é respeitado e registrado no retorno.
    """
    try:
        result = fetcher(
            url,
            headers={"Accept": "application/json"},
            allowed_hosts=hosts,
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _error(source, str(exc))
    if result.status == 429:
        retry_after = result.headers.get("retry-after") or ""
        return None, _error(
            source,
            "a fonte limitou a taxa de requisições (HTTP 429)",
            rate_limited=True,
            retry_after=retry_after or None,
        )
    if result.status == 404:
        return None, _error(source, "não encontrado na fonte (HTTP 404)")
    if result.status == 403:
        return None, _error(source, "acesso negado pela fonte (HTTP 403)")
    if result.status >= 400:
        return None, _error(source, f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _error(source, "a fonte devolveu JSON inválido")


def _fetch_page(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
) -> tuple[str | None, dict[str, Any] | None]:
    """Busca uma página HTML pública; erro remoto vira envelope, não exceção."""
    try:
        result = fetcher(
            url,
            headers={"Accept": "text/html,application/xhtml+xml"},
            allowed_hosts=hosts,
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _error(source, str(exc))
    if result.status == 429:
        retry_after = result.headers.get("retry-after") or ""
        return None, _error(
            source,
            "a fonte limitou a taxa de requisições (HTTP 429)",
            rate_limited=True,
            retry_after=retry_after or None,
        )
    if result.status == 404:
        return None, _error(source, "não encontrado na fonte (HTTP 404)")
    if result.status == 403:
        return None, _error(source, "acesso negado pela fonte (HTTP 403)")
    if result.status >= 400:
        return None, _error(source, f"a fonte respondeu HTTP {result.status}")
    return result.body.decode("utf-8", errors="replace"), None


def _meta_content(html: str, key: str) -> str:
    """Conteúdo de uma meta tag Open Graph ou description de uma página HTML."""
    for match in _META_TAG_RE.finditer(html):
        tag = match.group(0)
        prop = _META_ATTR_RE.search(tag)
        content = _META_CONTENT_RE.search(tag)
        if prop and content and prop.group(1).lower() == key.lower():
            return html_lib.unescape(content.group(1)).strip()
    return ""


def _subscribers_from_html(html: str) -> int | None:
    """Número de inscritos/membros extraído do HTML; None se não encontrado."""
    match = _SUBSCRIBERS_JSON_RE.search(html)
    if match:
        return int(match.group(1))
    match = _SUBSCRIBERS_RE.search(html)
    if match:
        digits = re.sub(r"[\s\u00a0.,]", "", match.group(1))
        if digits.isdigit():
            return int(digits)
    return None


def _items(data: Any) -> list[dict[str, Any]]:
    """Lista de itens de uma resposta JSON (lista direta ou chave ``data``)."""
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        inner = data.get("data")
        if isinstance(inner, list):
            return [item for item in inner if isinstance(item, dict)]
    return []


# ---------------------------------------------------------------------------
# HudsonRock — confirmação de exposição em logs de infostealer


def _hudsonrock_exposure(data: dict[str, Any]) -> dict[str, Any]:
    """Resumo de exposição a partir da resposta do HudsonRock.

    Só confirmação: famílias de infostealer, datas de comprometimento e
    contagens de serviços. Nenhum campo com credencial, nome de máquina,
    IP ou usuário vazado é copiado para o retorno.
    """
    stealers = data.get("stealers") or []
    families: list[str] = []
    dates: list[str] = []
    for item in stealers:
        if not isinstance(item, dict):
            continue
        family = _text(item.get("stealer_family"), 60)
        if family and family not in families:
            families.append(family)
        date = _text(item.get("date_compromised"), 30)
        if date:
            dates.append(date)
    dates.sort()
    return {
        "exposed": bool(stealers),
        "total_stealers": len(stealers),
        "stealer_families": families,
        "first_compromised": dates[0] if dates else "",
        "last_compromised": dates[-1] if dates else "",
        "total_corporate_services": _int(data.get("total_corporate_services")) or 0,
        "total_user_services": _int(data.get("total_user_services")) or 0,
    }


def hudsonrock_search_email(
    email: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Confirma se um e-mail aparece em logs de infostealer (HudsonRock).

    Devolve só a confirmação da exposição: famílias do infostealer, datas
    de comprometimento e contagens de serviços afetados. Nunca devolve o
    conteúdo vazado (senhas, usuários, nomes de máquina ou IPs).
    """
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_email(email)
    url = (
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"
        f"?{urlencode({'email': clean})}"
    )
    data, error = _fetch_json("hudsonrock", url, ("cavalier.hudsonrock.com",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("hudsonrock", "a fonte devolveu uma resposta inesperada")
    return {"source": "hudsonrock", "ok": True, "email": clean, **_hudsonrock_exposure(data)}


def hudsonrock_search_domain(
    domain: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Confirma se um domínio aparece em logs de infostealer (HudsonRock).

    Mesma limitação da busca por e-mail: só confirmação de exposição, sem
    nenhum conteúdo vazado.
    """
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_domain(domain)
    url = (
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
        f"?{urlencode({'domain': clean})}"
    )
    data, error = _fetch_json("hudsonrock", url, ("cavalier.hudsonrock.com",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("hudsonrock", "a fonte devolveu uma resposta inesperada")
    return {"source": "hudsonrock", "ok": True, "domain": clean, **_hudsonrock_exposure(data)}


# ---------------------------------------------------------------------------
# Arctic Shift — arquivo do Reddit


def _arctic_shift_post(item: dict[str, Any]) -> dict[str, Any]:
    """Post do arquivo do Reddit em formato curto e seguro."""
    return {
        "id": _text(item.get("id"), 20),
        "title": _text(item.get("title"), 500),
        "author": _text(item.get("author"), 120),
        "subreddit": _text(item.get("subreddit"), 120),
        "url": _text(item.get("url"), 500),
        "permalink": _text(item.get("permalink"), 500),
        "score": _int(item.get("score")) or 0,
        "num_comments": _int(item.get("num_comments")) or 0,
        "created_utc": _int(item.get("created_utc")),
        "selftext": _text(item.get("selftext"), 500),
        "over_18": bool(item.get("over_18")),
    }


def _arctic_shift_comment(item: dict[str, Any]) -> dict[str, Any]:
    """Comentário do arquivo do Reddit em formato curto e seguro."""
    return {
        "id": _text(item.get("id"), 20),
        "body": _text(item.get("body"), 1000),
        "author": _text(item.get("author"), 120),
        "subreddit": _text(item.get("subreddit"), 120),
        "score": _int(item.get("score")) or 0,
        "created_utc": _int(item.get("created_utc")),
        "link_id": _text(item.get("link_id"), 20),
        "parent_id": _text(item.get("parent_id"), 20),
        "permalink": _text(item.get("permalink"), 500),
    }


def arctic_shift_search_posts(
    query: str | None = None,
    subreddit: str | None = None,
    author: str | None = None,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca posts no arquivo do Reddit (Arctic Shift).

    Pelo menos um de ``query`` (título/texto), ``subreddit`` ou ``author``
    deve ser informado. Devolve posts públicos do arquivo, sem login.
    """
    fetcher = _resolve_fetch(fetcher)
    limit = _validate_limit(limit)
    params: dict[str, str] = {"limit": str(limit), "sort": "desc"}
    if query is not None:
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("query deve ser uma string não vazia")
        params["title"] = query.strip()
    if subreddit is not None:
        params["subreddit"] = _validate_subreddit(subreddit)
    if author is not None:
        params["author"] = _validate_reddit_user(author)
    if len(params) <= 2:
        raise ValidationError("informe query, subreddit ou author para a busca")
    url = f"https://arctic-shift.photon-reddit.com/api/search?{urlencode(params)}"
    data, error = _fetch_json("arctic_shift", url, ("arctic-shift.photon-reddit.com",), fetcher)
    if error is not None:
        return error
    posts = [_arctic_shift_post(item) for item in _items(data)]
    return {"source": "arctic_shift", "ok": True, "count": len(posts), "posts": posts}


def arctic_shift_search_comments(
    query: str | None = None,
    subreddit: str | None = None,
    author: str | None = None,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca comentários no arquivo do Reddit (Arctic Shift).

    Pelo menos um de ``query`` (texto do comentário), ``subreddit`` ou
    ``author`` deve ser informado.
    """
    fetcher = _resolve_fetch(fetcher)
    limit = _validate_limit(limit)
    params: dict[str, str] = {"limit": str(limit), "sort": "desc"}
    if query is not None:
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("query deve ser uma string não vazia")
        params["body"] = query.strip()
    if subreddit is not None:
        params["subreddit"] = _validate_subreddit(subreddit)
    if author is not None:
        params["author"] = _validate_reddit_user(author)
    if len(params) <= 2:
        raise ValidationError("informe query, subreddit ou author para a busca")
    url = f"https://arctic-shift.photon-reddit.com/api/comments/search?{urlencode(params)}"
    data, error = _fetch_json("arctic_shift", url, ("arctic-shift.photon-reddit.com",), fetcher)
    if error is not None:
        return error
    comments = [_arctic_shift_comment(item) for item in _items(data)]
    return {"source": "arctic_shift", "ok": True, "count": len(comments), "comments": comments}


def arctic_shift_user_info(
    username: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Perfil público de um usuário do Reddit no arquivo (Arctic Shift)."""
    fetcher = _resolve_fetch(fetcher)
    user = _validate_reddit_user(username)
    url = (
        "https://arctic-shift.photon-reddit.com/api/users/search"
        f"?{urlencode({'author': user})}"
    )
    data, error = _fetch_json("arctic_shift", url, ("arctic-shift.photon-reddit.com",), fetcher)
    if error is not None:
        return error
    items = _items(data)
    if not items:
        return {"source": "arctic_shift", "ok": True, "username": user, "found": False}
    item = items[0]
    return {
        "source": "arctic_shift",
        "ok": True,
        "username": _text(item.get("author"), 120) or user,
        "created_utc": _int(item.get("created_utc")),
        "comment_karma": _int(item.get("comment_karma")),
        "link_karma": _int(item.get("link_karma")),
        "is_mod": bool(item.get("is_mod")),
        "found": True,
    }


def arctic_shift_subreddit_info(
    subreddit: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Informações públicas de um subreddit no arquivo (Arctic Shift)."""
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_subreddit(subreddit)
    url = (
        "https://arctic-shift.photon-reddit.com/api/subreddits/search"
        f"?{urlencode({'subreddit': clean})}"
    )
    data, error = _fetch_json("arctic_shift", url, ("arctic-shift.photon-reddit.com",), fetcher)
    if error is not None:
        return error
    items = _items(data)
    if not items:
        return {"source": "arctic_shift", "ok": True, "subreddit": clean, "found": False}
    item = items[0]
    return {
        "source": "arctic_shift",
        "ok": True,
        "subreddit": _text(item.get("subreddit"), 120) or clean,
        "display_name": _text(item.get("display_name"), 120),
        "title": _text(item.get("title"), 300),
        "description": _text(item.get("public_description"), 500),
        "subscribers": _int(item.get("subscribers")),
        "created_utc": _int(item.get("created_utc")),
        "over18": bool(item.get("over18")),
        "found": True,
    }


# ---------------------------------------------------------------------------
# PullPush — fallback do Arctic Shift (instável, dados até mai/2025)


_PULLPUSH_WARNING = (
    "fonte instável; os dados do arquivo pararam em mai/2025 — "
    "use o Arctic Shift como fonte principal"
)


def pullpush_search_posts(
    query: str | None = None,
    subreddit: str | None = None,
    author: str | None = None,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca posts no arquivo do Reddit via PullPush (fallback do Arctic Shift).

    A fonte é instável e os dados pararam em mai/2025; o retorno inclui o
    aviso. Pelo menos um de ``query``, ``subreddit`` ou ``author`` é obrigatório.
    """
    fetcher = _resolve_fetch(fetcher)
    limit = _validate_limit(limit)
    params: dict[str, str] = {"size": str(limit)}
    if query is not None:
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("query deve ser uma string não vazia")
        params["q"] = query.strip()
    if subreddit is not None:
        params["subreddit"] = _validate_subreddit(subreddit)
    if author is not None:
        params["author"] = _validate_reddit_user(author)
    if len(params) <= 1:
        raise ValidationError("informe query, subreddit ou author para a busca")
    url = f"https://search.pullpush.io/search/reddit/submissions/?{urlencode(params)}"
    data, error = _fetch_json("pullpush", url, ("search.pullpush.io",), fetcher)
    if error is not None:
        return {**error, "warning": _PULLPUSH_WARNING}
    posts = [_arctic_shift_post(item) for item in _items(data)]
    return {
        "source": "pullpush",
        "ok": True,
        "warning": _PULLPUSH_WARNING,
        "count": len(posts),
        "posts": posts,
    }


def pullpush_search_comments(
    query: str | None = None,
    subreddit: str | None = None,
    author: str | None = None,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca comentários no arquivo do Reddit via PullPush (fallback).

    Fonte instável, dados parados em mai/2025; o retorno inclui o aviso.
    Pelo menos um de ``query``, ``subreddit`` ou ``author`` é obrigatório.
    """
    fetcher = _resolve_fetch(fetcher)
    limit = _validate_limit(limit)
    params: dict[str, str] = {"size": str(limit)}
    if query is not None:
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("query deve ser uma string não vazia")
        params["q"] = query.strip()
    if subreddit is not None:
        params["subreddit"] = _validate_subreddit(subreddit)
    if author is not None:
        params["author"] = _validate_reddit_user(author)
    if len(params) <= 1:
        raise ValidationError("informe query, subreddit ou author para a busca")
    url = f"https://search.pullpush.io/search/reddit/comments/?{urlencode(params)}"
    data, error = _fetch_json("pullpush", url, ("search.pullpush.io",), fetcher)
    if error is not None:
        return {**error, "warning": _PULLPUSH_WARNING}
    comments = [_arctic_shift_comment(item) for item in _items(data)]
    return {
        "source": "pullpush",
        "ok": True,
        "warning": _PULLPUSH_WARNING,
        "count": len(comments),
        "comments": comments,
    }


# ---------------------------------------------------------------------------
# TGStat — estatísticas de canais públicos do Telegram


def tgstat_channel_stats(
    channel: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Estatísticas públicas de um canal do Telegram (TGStat).

    Lê a página pública do canal: título, descrição e número de inscritos.
    Só canais públicos; canal inexistente devolve ``found: False``.
    """
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_telegram_channel(channel)
    url = f"https://tgstat.com/channel/@{quote(clean, safe='')}"
    html, error = _fetch_page("tgstat", url, ("tgstat.com",), fetcher)
    if error is not None:
        return error
    assert html is not None
    title = _meta_content(html, "og:title")
    description = _meta_content(html, "og:description") or _meta_content(html, "description")
    if not title and not description:
        return {"source": "tgstat", "ok": True, "channel": clean, "found": False}
    return {
        "source": "tgstat",
        "ok": True,
        "channel": clean,
        "title": title,
        "description": description,
        "subscribers": _subscribers_from_html(html),
        "url": url,
        "found": True,
    }


# ---------------------------------------------------------------------------
# Telemetr — estatísticas de canais do Telegram (instável)


def telemetr_channel_stats(
    channel: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Estatísticas públicas de um canal do Telegram (Telemetr).

    Fonte instável; o retorno inclui o aviso. Lê a página pública do canal:
    título, descrição e número de inscritos. Só canais públicos.
    """
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_telegram_channel(channel)
    url = f"https://telemetr.io/en/channels/{quote(clean, safe='')}"
    html, error = _fetch_page("telemetr", url, ("telemetr.io",), fetcher)
    if error is not None:
        return {**error, "warning": "fonte instável; confirme o resultado em outra fonte"}
    assert html is not None
    title = _meta_content(html, "og:title")
    description = _meta_content(html, "og:description") or _meta_content(html, "description")
    if not title and not description:
        return {
            "source": "telemetr",
            "ok": True,
            "channel": clean,
            "warning": "fonte instável; confirme o resultado em outra fonte",
            "found": False,
        }
    return {
        "source": "telemetr",
        "ok": True,
        "channel": clean,
        "title": title,
        "description": description,
        "subscribers": _subscribers_from_html(html),
        "url": url,
        "warning": "fonte instável; confirme o resultado em outra fonte",
        "found": True,
    }


# ---------------------------------------------------------------------------
# VK — perfis e grupos públicos


def _vk_page(name: str, kind: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Página pública do VK (perfil ou grupo) a partir dos metadados Open Graph."""
    url = f"https://vk.com/{quote(name, safe='')}"
    html, error = _fetch_page("vk", url, ("vk.com",), fetcher)
    if error is not None:
        return error
    assert html is not None
    title = _meta_content(html, "og:title")
    description = _meta_content(html, "og:description") or _meta_content(html, "description")
    if not title and not description:
        return {"source": "vk", "ok": True, kind: name, "found": False}
    return {
        "source": "vk",
        "ok": True,
        kind: name,
        "title": title,
        "description": description,
        "members": _subscribers_from_html(html),
        "url": url,
        "found": True,
    }


def vk_profile_public(
    screen_name: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Perfil público de um usuário do VK (só endpoints públicos, sem token)."""
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_vk_name(screen_name, "screen_name")
    return _vk_page(clean, "screen_name", fetcher)


def vk_group_public(
    group: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Grupo público do VK (só endpoints públicos, sem token)."""
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_vk_name(group, "group")
    return _vk_page(clean, "group", fetcher)


# ---------------------------------------------------------------------------
# OK.ru — perfis e grupos públicos


def _ok_page(name: str, kind: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Página pública do OK.ru (perfil ou grupo) a partir dos metadados Open Graph."""
    url = f"https://ok.ru/{quote(name, safe='')}"
    html, error = _fetch_page("ok", url, ("ok.ru",), fetcher)
    if error is not None:
        return error
    assert html is not None
    title = _meta_content(html, "og:title")
    description = _meta_content(html, "og:description") or _meta_content(html, "description")
    if not title and not description:
        return {"source": "ok", "ok": True, kind: name, "found": False}
    return {
        "source": "ok",
        "ok": True,
        kind: name,
        "title": title,
        "description": description,
        "members": _subscribers_from_html(html),
        "url": url,
        "found": True,
    }


def ok_profile_public(
    profile: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Perfil público de um usuário do OK.ru (Odnoklassniki, sem chave)."""
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_ok_name(profile, "profile")
    return _ok_page(clean, "profile", fetcher)


def ok_group_public(
    group: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Grupo público do OK.ru (Odnoklassniki, sem chave)."""
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_ok_name(group, "group")
    return _ok_page(clean, "group", fetcher)
