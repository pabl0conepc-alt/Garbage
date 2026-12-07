"""Redes sociais e perfis públicos (OSINT passivo, grupo G9).

Descoberta de feeds RSS/Atom, metadados oEmbed e perfis/conteúdos públicos de
YouTube, GitHub, GitLab, Reddit, Hacker News, Stack Overflow e Dev.to. Todas
as consultas usam apenas endpoints públicos, sem chave e sem autenticação.

Limitação (LGPD): só são consultados perfis e conteúdos já públicos. Nenhuma
função acessa dado restrito, privado ou protegido por login, nem tenta burlar
autenticação ou contornar bloqueio de acesso. Os resultados devem ser usados
apenas para análise de informação pública, com finalidade legítima.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "social_rss_discovery",
    "oembed_fetch",
    "youtube_channel_public",
    "github_user_repos",
    "github_user_events",
    "gitlab_projects_public",
    "reddit_posts_public",
    "hackernews_user_public",
    "stackoverflow_answers",
    "devto_user_public",
    "social_handle_normalize",
]

_MAX_BYTES = 4 * 1024 * 1024
_TIMEOUT = 20.0
_HANDLE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}")
_CHANNEL_ID_RE = re.compile(r"UC[0-9A-Za-z_\-]{22}")
_YOUTUBE_CHANNEL_ID_IN_PAGE = (
    re.compile(r'"channelId"\s*:\s*"(UC[0-9A-Za-z_\-]{22})"'),
    re.compile(r'"externalId"\s*:\s*"(UC[0-9A-Za-z_\-]{22})"'),
)


def _text(value: Any, limit: int = 300) -> str:
    """Texto curto e seguro a partir de um valor JSON qualquer."""
    return str(value)[:limit] if value not in (None, "") else ""


def _validate_handle(value: Any, name: str = "username") -> str:
    """Valida um handle/username e devolve a forma sem ``@`` inicial."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    handle = value.strip().lstrip("@")
    if not _HANDLE_RE.fullmatch(handle):
        raise ValidationError(f"{name} inválido: {value!r}")
    return handle


def _resolve_fetch(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Devolve o fetcher explícito ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    not_found: tuple[int, ...] = (404,),
    headers: dict[str, str] | None = None,
) -> Any | None:
    """Busca JSON público; devolve ``None`` nos status de "não encontrado"."""
    result = fetcher(
        url,
        headers={"Accept": "application/json", **(headers or {})},
        allowed_hosts=hosts,
        max_bytes=_MAX_BYTES,
        timeout=_TIMEOUT,
    )
    if result.status in not_found:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


def _iso_from_unix(value: Any) -> str:
    """Converte um timestamp Unix em ISO 8601 (UTC); vazio se inválido."""
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return ""


# ---------------------------------------------------------------------------
# Descoberta de feeds RSS/Atom


def _looks_like_feed(result: FetchResult) -> bool:
    """True quando a resposta parece um feed RSS ou Atom."""
    content_type = result.headers.get("content-type", "").lower()
    if any(token in content_type for token in ("rss", "atom", "xml")):
        return True
    body = result.body.lstrip()[:512].lower()
    return body.startswith((b"<?xml", b"<rss", b"<feed", b"<rdf"))


_RSS_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("github", "https://github.com/{handle}.atom"),
    ("reddit", "https://www.reddit.com/user/{handle}.rss"),
    ("devto", "https://dev.to/feed/{handle}"),
    ("medium", "https://medium.com/feed/@{handle}"),
)


def social_rss_discovery(handle: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, str]]:
    """Descobre feeds RSS/Atom públicos associados a um handle.

    Testa as URLs de feed conhecidas de GitHub, Reddit, Dev.to e Medium (e o
    feed de vídeos do YouTube quando o handle já é um ID de canal ``UC...``)
    e devolve só as que respondem 200 com corpo de feed. Nenhuma URL é
    adivinhada fora dessa lista curada.
    """
    fetcher = _resolve_fetch(fetcher)
    clean = _validate_handle(handle, "handle")
    candidates = list(_RSS_CANDIDATES)
    if _CHANNEL_ID_RE.fullmatch(clean):
        candidates.append(("youtube", f"https://www.youtube.com/feeds/videos.xml?channel_id={clean}"))
    found: list[dict[str, str]] = []
    for platform, template in candidates:
        url = template.format(handle=quote(clean, safe=""))
        host = urlsplit(url).hostname or ""
        try:
            result = fetcher(
                url,
                headers={"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"},
                allowed_hosts=(host,),
                max_bytes=_MAX_BYTES,
                timeout=_TIMEOUT,
            )
        except NetworkError:
            continue
        if result.status == 200 and _looks_like_feed(result):
            found.append({"platform": platform, "feed_url": url})
    return found


# ---------------------------------------------------------------------------
# oEmbed


_OEMBED_ENDPOINTS: dict[frozenset[str], tuple[str, tuple[str, ...]]] = {
    frozenset({"youtube.com", "www.youtube.com", "youtu.be", "www.youtube-nocookie.com"}): (
        "https://www.youtube.com/oembed",
        ("www.youtube.com",),
    ),
    frozenset({"vimeo.com", "www.vimeo.com"}): (
        "https://vimeo.com/api/oembed.json",
        ("vimeo.com",),
    ),
    frozenset({"flickr.com", "www.flickr.com"}): (
        "https://www.flickr.com/services/oembed/",
        ("www.flickr.com",),
    ),
}

_OEMBED_FIELDS = (
    "type", "version", "title", "author_name", "author_url", "provider_name",
    "provider_url", "html", "width", "height", "thumbnail_url",
    "thumbnail_width", "thumbnail_height", "cache_age",
)


def oembed_fetch(url: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Busca os metadados oEmbed públicos de uma URL (YouTube, Vimeo, Flickr).

    Escolhe o endpoint oEmbed pelo host da URL e devolve título, autor,
    provedor e, quando houver, o HTML de incorporação. URLs de outros
    provedores são recusadas com ``ValidationError``.
    """
    fetcher = _resolve_fetch(fetcher)
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("url deve ser uma string não vazia")
    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise ValidationError(f"url inválida: {url!r}") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValidationError("url deve ser https e ter um host")
    host = parts.hostname.lower()
    endpoint = allowed = None
    for hosts, (candidate, hosts_allowed) in _OEMBED_ENDPOINTS.items():
        if host in hosts:
            endpoint, allowed = candidate, hosts_allowed
            break
    if endpoint is None:
        raise ValidationError(f"oEmbed não suportado para o host: {host}")
    query = urlencode({"url": url.strip(), "format": "json"})
    data = _fetch_json(f"{endpoint}?{query}", allowed, fetcher, not_found=())
    if not isinstance(data, dict):
        raise NetworkError("oEmbed devolveu uma resposta inesperada")
    return {key: data[key] for key in _OEMBED_FIELDS if key in data}


# ---------------------------------------------------------------------------
# YouTube


def _youtube_channel_id_from_page(body: bytes) -> str | None:
    """Extrai o ID do canal (``UC...``) do HTML público da página do canal."""
    text = body.decode("utf-8", errors="replace")
    for pattern in _YOUTUBE_CHANNEL_ID_IN_PAGE:
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def youtube_channel_public(channel: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Dados públicos de um canal do YouTube via oEmbed + página do canal.

    Aceita ID de canal (``UC...``), handle (``@nome``) ou URL do canal.
    Devolve título, autor, URL do autor, ID do canal e a URL do feed RSS de
    vídeos quando o ID pôde ser resolvido. Canal inexistente devolve
    ``found: False`` em vez de levantar erro.
    """
    fetcher = _resolve_fetch(fetcher)
    if not isinstance(channel, str) or not channel.strip():
        raise ValidationError("channel deve ser uma string não vazia")
    value = channel.strip()
    channel_id: str | None = None
    handle: str | None = None
    if value.startswith(("http://", "https://")):
        parts = urlsplit(value)
        segments = [item for item in parts.path.split("/") if item]
        if len(segments) >= 2 and segments[0] == "channel" and _CHANNEL_ID_RE.fullmatch(segments[1]):
            channel_id = segments[1]
        elif segments and segments[0].startswith("@"):
            handle = segments[0][1:]
        elif segments and segments[0] in ("c", "user"):
            handle = segments[1] if len(segments) > 1 else None
        elif segments:
            handle = segments[0]
    elif _CHANNEL_ID_RE.fullmatch(value):
        channel_id = value
    else:
        handle = value.lstrip("@")
    if handle is not None and not _HANDLE_RE.fullmatch(handle):
        raise ValidationError(f"handle de canal inválido: {channel!r}")
    if channel_id is not None:
        oembed_url = f"https://www.youtube.com/channel/{channel_id}"
    else:
        oembed_url = f"https://www.youtube.com/@{handle}"
    data = _fetch_json(
        f"https://www.youtube.com/oembed?{urlencode({'url': oembed_url, 'format': 'json'})}",
        ("www.youtube.com",),
        fetcher,
    )
    if not isinstance(data, dict):
        return {
            "channel": value,
            "channel_id": channel_id,
            "title": None,
            "author_name": None,
            "author_url": None,
            "feed_url": f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}" if channel_id else None,
            "found": False,
        }
    if channel_id is None and handle is not None:
        try:
            page = fetcher(
                f"https://www.youtube.com/@{quote(handle, safe='')}",
                headers={"Accept": "text/html"},
                allowed_hosts=("www.youtube.com",),
                max_bytes=_MAX_BYTES,
                timeout=_TIMEOUT,
            )
        except NetworkError:
            page = None
        if page is not None and page.status == 200:
            channel_id = _youtube_channel_id_from_page(page.body)
    return {
        "channel": value,
        "channel_id": channel_id,
        "title": _text(data.get("title")),
        "author_name": _text(data.get("author_name")),
        "author_url": _text(data.get("author_url")),
        "feed_url": f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}" if channel_id else None,
        "found": True,
    }


# ---------------------------------------------------------------------------
# GitHub


def github_user_repos(username: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Repositórios públicos de um usuário do GitHub (API pública, sem chave)."""
    fetcher = _resolve_fetch(fetcher)
    user = _validate_handle(username, "username")
    data = _fetch_json(
        f"https://api.github.com/users/{quote(user, safe='')}/repos?per_page=100&sort=updated",
        ("api.github.com",),
        fetcher,
    )
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("a API do GitHub devolveu uma resposta inesperada")
    repos = []
    for item in data:
        if not isinstance(item, dict):
            continue
        license_info = item.get("license") or {}
        repos.append({
            "name": _text(item.get("name"), 120),
            "full_name": _text(item.get("full_name"), 200),
            "html_url": _text(item.get("html_url"), 500),
            "description": _text(item.get("description"), 500),
            "language": _text(item.get("language"), 60),
            "stargazers_count": item.get("stargazers_count", 0),
            "forks_count": item.get("forks_count", 0),
            "fork": bool(item.get("fork")),
            "archived": bool(item.get("archived")),
            "created_at": _text(item.get("created_at"), 30),
            "updated_at": _text(item.get("updated_at"), 30),
            "default_branch": _text(item.get("default_branch"), 120),
            "topics": [str(topic)[:120] for topic in item.get("topics") or [] if topic][:20],
            "license": _text(license_info.get("name"), 120) if isinstance(license_info, dict) else "",
            "homepage": _text(item.get("homepage"), 500),
        })
    return repos


def _github_event_summary(event: dict[str, Any]) -> str:
    """Resumo curto do payload de um evento público do GitHub."""
    payload = event.get("payload") or {}
    kind = event.get("type") or ""
    if kind == "PushEvent":
        count = len(payload.get("commits") or [])
        return f"{count} commit(s) em {payload.get('ref', '')}".strip()
    if kind == "CreateEvent":
        return f"criou {payload.get('ref_type', '')} {payload.get('ref', '')}".strip()
    if kind == "PullRequestEvent":
        return str(payload.get("action", ""))
    if kind == "IssuesEvent":
        return str(payload.get("action", ""))
    if kind == "ForkEvent":
        forkee = payload.get("forkee") or {}
        return _text(forkee.get("full_name"), 200)
    if kind == "WatchEvent":
        return str(payload.get("action", ""))
    return ""


def github_user_events(username: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Eventos públicos recentes de um usuário do GitHub (API pública)."""
    fetcher = _resolve_fetch(fetcher)
    user = _validate_handle(username, "username")
    data = _fetch_json(
        f"https://api.github.com/users/{quote(user, safe='')}/events/public?per_page=100",
        ("api.github.com",),
        fetcher,
    )
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("a API do GitHub devolveu uma resposta inesperada")
    events = []
    for item in data:
        if not isinstance(item, dict):
            continue
        repo = item.get("repo") or {}
        actor = item.get("actor") or {}
        events.append({
            "id": _text(item.get("id"), 40),
            "type": _text(item.get("type"), 60),
            "actor": _text(actor.get("login"), 120),
            "repo": _text(repo.get("name"), 200),
            "created_at": _text(item.get("created_at"), 30),
            "public": bool(item.get("public")),
            "summary": _github_event_summary(item),
        })
    return events


# ---------------------------------------------------------------------------
# GitLab


def gitlab_projects_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Projetos públicos de um usuário do GitLab (API pública, sem chave).

    Primeiro resolve o ID do usuário por username e depois lista os projetos
    com visibilidade pública. Usuário inexistente devolve lista vazia.
    """
    fetcher = _resolve_fetch(fetcher)
    user = _validate_handle(username, "username")
    users = _fetch_json(
        f"https://gitlab.com/api/v4/users?{urlencode({'username': user})}",
        ("gitlab.com",),
        fetcher,
    )
    if not users:
        return []
    if not isinstance(users, list) or not isinstance(users[0], dict) or "id" not in users[0]:
        raise NetworkError("a API do GitLab devolveu uma resposta inesperada")
    user_id = users[0]["id"]
    data = _fetch_json(
        f"https://gitlab.com/api/v4/users/{user_id}/projects?visibility=public&per_page=100&order_by=last_activity_at",
        ("gitlab.com",),
        fetcher,
    )
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("a API do GitLab devolveu uma resposta inesperada")
    projects = []
    for item in data:
        if not isinstance(item, dict):
            continue
        projects.append({
            "id": item.get("id"),
            "name": _text(item.get("name"), 200),
            "path_with_namespace": _text(item.get("path_with_namespace"), 200),
            "web_url": _text(item.get("web_url"), 500),
            "description": _text(item.get("description"), 500),
            "star_count": item.get("star_count", 0),
            "forks_count": item.get("forks_count", 0),
            "visibility": _text(item.get("visibility"), 20),
            "created_at": _text(item.get("created_at"), 30),
            "last_activity_at": _text(item.get("last_activity_at"), 30),
            "default_branch": _text(item.get("default_branch"), 120),
        })
    return projects


# ---------------------------------------------------------------------------
# Reddit


def reddit_posts_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Posts públicos recentes de um usuário do Reddit (JSON público)."""
    fetcher = _resolve_fetch(fetcher)
    user = _validate_handle(username, "username")
    data = _fetch_json(
        f"https://www.reddit.com/user/{quote(user, safe='')}/submitted.json?limit=25&raw_json=1",
        ("www.reddit.com",),
        fetcher,
    )
    if data is None:
        return []
    if not isinstance(data, dict):
        raise NetworkError("a API do Reddit devolveu uma resposta inesperada")
    children = ((data.get("data") or {}).get("children") or [])
    posts = []
    for child in children:
        item = (child or {}).get("data") or {}
        if not isinstance(item, dict):
            continue
        posts.append({
            "id": _text(item.get("id"), 20),
            "title": _text(item.get("title"), 500),
            "subreddit": _text(item.get("subreddit"), 120),
            "url": _text(item.get("url"), 500),
            "permalink": f"https://www.reddit.com{_text(item.get('permalink'), 500)}" if item.get("permalink") else "",
            "score": item.get("score", 0),
            "num_comments": item.get("num_comments", 0),
            "created_utc": _iso_from_unix(item.get("created_utc")),
            "over_18": bool(item.get("over_18")),
            "selftext": _text(item.get("selftext"), 500),
        })
    return posts


# ---------------------------------------------------------------------------
# Hacker News


def hackernews_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Perfil público de um usuário do Hacker News (API Firebase pública).

    Usuário inexistente devolve ``found: False`` (a API responde JSON
    ``null`` nesse caso).
    """
    fetcher = _resolve_fetch(fetcher)
    user = _validate_handle(username, "username")
    data = _fetch_json(
        f"https://hacker-news.firebaseio.com/v0/user/{quote(user, safe='')}.json",
        ("hacker-news.firebaseio.com",),
        fetcher,
        not_found=(),
    )
    if data is None:
        return {"username": user, "found": False}
    if not isinstance(data, dict):
        raise NetworkError("a API do Hacker News devolveu uma resposta inesperada")
    submitted = [item for item in (data.get("submitted") or []) if isinstance(item, int)]
    return {
        "username": _text(data.get("id"), 120),
        "karma": data.get("karma", 0),
        "created": _iso_from_unix(data.get("created")),
        "about": _text(data.get("about"), 1000),
        "delay": data.get("delay"),
        "submitted_count": len(submitted),
        "submitted": submitted[:20],
        "found": True,
    }


# ---------------------------------------------------------------------------
# Stack Overflow


def stackoverflow_answers(user_id: int, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Respostas públicas de um usuário do Stack Overflow (API pública).

    O ``user_id`` é o ID numérico do perfil. Erros da API (por exemplo, ID
    inexistente) viram ``NetworkError`` com a mensagem da própria API.
    """
    fetcher = _resolve_fetch(fetcher)
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        raise ValidationError("user_id deve ser um inteiro positivo")
    data = _fetch_json(
        f"https://api.stackexchange.com/2.3/users/{user_id}/answers"
        "?order=desc&sort=activity&site=stackoverflow&pagesize=50",
        ("api.stackexchange.com",),
        fetcher,
        not_found=(),
    )
    if not isinstance(data, dict):
        raise NetworkError("a API do Stack Exchange devolveu uma resposta inesperada")
    if data.get("error_id") is not None:
        raise NetworkError(f"Stack Exchange: {_text(data.get('error_message'), 300) or data.get('error_name')}")
    answers = []
    for item in data.get("items") or []:
        if not isinstance(item, dict):
            continue
        answers.append({
            "answer_id": item.get("answer_id"),
            "question_id": item.get("question_id"),
            "score": item.get("score", 0),
            "is_accepted": bool(item.get("is_accepted")),
            "creation_date": _iso_from_unix(item.get("creation_date")),
            "last_activity_date": _iso_from_unix(item.get("last_activity_date")),
            "link": _text(item.get("link"), 500),
        })
    return answers


# ---------------------------------------------------------------------------
# Dev.to


def devto_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Perfil público de um usuário do Dev.to (API pública, sem chave)."""
    fetcher = _resolve_fetch(fetcher)
    user = _validate_handle(username, "username")
    data = _fetch_json(
        f"https://dev.to/api/users/by_username?{urlencode({'url': user})}",
        ("dev.to",),
        fetcher,
    )
    if data is None:
        return {"username": user, "found": False}
    if not isinstance(data, dict):
        raise NetworkError("a API do Dev.to devolveu uma resposta inesperada")
    return {
        "username": _text(data.get("username"), 120),
        "name": _text(data.get("name"), 200),
        "summary": _text(data.get("summary"), 500),
        "location": _text(data.get("location"), 200),
        "website_url": _text(data.get("website_url"), 500),
        "profile_image": _text(data.get("profile_image"), 500),
        "github_username": _text(data.get("github_username"), 120),
        "twitter_username": _text(data.get("twitter_username"), 120),
        "joined_at": _text(data.get("joined_at"), 30),
        "type_of": _text(data.get("type_of"), 20),
        "found": True,
    }


# ---------------------------------------------------------------------------
# Normalização de handles


_HANDLE_PLATFORMS: dict[str, dict[str, Any]] = {
    "github": {"hosts": ("github.com", "www.github.com"), "lower": True},
    "gitlab": {"hosts": ("gitlab.com", "www.gitlab.com"), "lower": True},
    "reddit": {"hosts": ("reddit.com", "www.reddit.com", "old.reddit.com"), "lower": True},
    "twitter": {"hosts": ("twitter.com", "www.twitter.com", "x.com", "www.x.com"), "lower": True},
    "x": {"hosts": ("twitter.com", "www.twitter.com", "x.com", "www.x.com"), "lower": True},
    "youtube": {"hosts": ("youtube.com", "www.youtube.com"), "lower": True},
    "devto": {"hosts": ("dev.to", "www.dev.to"), "lower": True},
    "stackoverflow": {"hosts": ("stackoverflow.com", "www.stackoverflow.com"), "lower": False, "numeric": True},
    "hackernews": {"hosts": ("news.ycombinator.com",), "lower": True},
    "instagram": {"hosts": ("instagram.com", "www.instagram.com"), "lower": True},
    "mastodon": {"hosts": (), "lower": True, "federated": True},
    "bluesky": {"hosts": ("bsky.app", "www.bsky.app"), "lower": True},
    "linkedin": {"hosts": ("linkedin.com", "www.linkedin.com"), "lower": True},
}


def social_handle_normalize(platform: str, handle: str) -> str:
    """Normaliza um handle de rede social para a forma canônica da plataforma.

    Aceita o handle puro (``@nome``), uma URL de perfil ou um ID de canal do
    YouTube (``UC...``). Devolve o handle sem ``@``, em minúsculas nas
    plataformas que não distinguem maiúsculas de minúsculas. Plataforma
    desconhecida ou handle fora do formato levanta ``ValidationError``.
    """
    if not isinstance(platform, str) or not platform.strip():
        raise ValidationError("platform deve ser uma string não vazia")
    key = platform.strip().lower()
    if key not in _HANDLE_PLATFORMS:
        raise ValidationError(f"plataforma desconhecida: {platform!r} (conhecidas: {', '.join(sorted(_HANDLE_PLATFORMS))})")
    if not isinstance(handle, str) or not handle.strip():
        raise ValidationError("handle deve ser uma string não vazia")
    value = handle.strip()
    config = _HANDLE_PLATFORMS[key]
    if value.startswith(("http://", "https://")):
        try:
            parts = urlsplit(value)
        except ValueError as exc:
            raise ValidationError(f"URL de perfil inválida: {handle!r}") from exc
        segments = [item for item in parts.path.split("/") if item]
        if not segments:
            raise ValidationError(f"URL de perfil sem handle: {handle!r}")
        if key == "youtube" and len(segments) >= 2 and segments[0] == "channel" and _CHANNEL_ID_RE.fullmatch(segments[1]):
            return segments[1]
        if key == "linkedin" and segments[0] in ("in", "company") and len(segments) > 1:
            value = segments[1]
        elif key == "mastodon" and len(segments) >= 2 and segments[0].startswith("@"):
            value = segments[0]
        else:
            value = segments[-1]
    value = value.strip().strip("/").lstrip("@")
    if config.get("numeric"):
        if not value.isdigit():
            raise ValidationError(f"handle do Stack Overflow deve ser o ID numérico do usuário: {handle!r}")
        return value
    if config.get("federated"):
        # Mastodon: usuário@instância (a instância é opcional aqui).
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}(@[A-Za-z0-9_.\-]{1,253})?", value):
            raise ValidationError(f"handle inválido para mastodon: {handle!r}")
        return value.lower() if config["lower"] else value
    if not _HANDLE_RE.fullmatch(value):
        raise ValidationError(f"handle inválido para {key}: {handle!r}")
    return value.lower() if config["lower"] else value
