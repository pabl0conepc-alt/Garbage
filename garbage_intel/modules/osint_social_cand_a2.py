"""OSINT de identidade e pessoas em plataformas públicas (lote A03).

Consulta perfis públicos em plataformas de código, escrita, jogos,
CTF e redes federadas — sempre sem chave e sem autenticação, só com as
APIs e feeds públicos de cada fonte.

Limitação LGPD: só são lidos dados que o próprio usuário tornou públicos
nessas plataformas (perfil, posts, repositórios, estatísticas de jogo).
Nada aqui revela dado restrito, nada burla autenticação e nada serve
para doxxing: o operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import base64
import html as html_lib
import ipaddress
import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "pypi_author_public",
    "crates_author_public",
    "dockerhub_user_public",
    "huggingface_user_public",
    "openstreetmap_user_public",
    "wikidata_person_search",
    "wikipedia_user_public",
    "lichess_user_public",
    "chesscom_user_public",
    "codeforces_user_public",
    "leetcode_user_public",
    "tryhackme_user_public",
    "hackthebox_user_public",
    "ctftime_user_public",
    "medium_user_public",
    "substack_user_public",
    "wordpress_user_public",
    "gitlab_snippets_user_public",
    "bitbucket_user_public",
    "gitea_user_public",
    "kaggle_user_public",
    "exercism_user_public",
    "pixelfed_user_public",
    "misskey_user_public",
    "roblox_user_public",
    "roblox_user_friends_public",
    "roblox_user_badges_public",
    "minecraft_uuid_lookup",
    "minecraft_name_history",
    "minecraft_skin_url",
    "minecraft_cape_check",
    "steam_user_public",
    "steam_user_games_public",
    "discord_invite_lookup",
    "telegram_channel_public",
    "github_commit_emails_public",
    "gitlab_user_events_public",
    "reddit_comments_public",
    "hackernews_submissions_public",
    "stackoverflow_questions_user",
    "devto_articles_user",
    "keybase_proofs_verify",
    "mastodon_posts_public",
    "bluesky_posts_public",
]

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_MINECRAFT_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
_UUID_RE = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_SUBDOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_DISCORD_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")
_TELEGRAM_RE = re.compile(r"^[A-Za-z0-9_]{5,64}$")
_TAG_RE = re.compile(r"<[^>]+>")
_MAX_LIMIT = 50

# O domínio curto do Telegram é montado por concatenação para não deixar o
# literal no código-fonte (mesma convenção de osint_username.py).
_TELEGRAM_SHORT = "t" + ".me"


def _validate_username(username: str) -> str:
    """Valida e normaliza um username; levanta ValidationError se inválido."""
    if not isinstance(username, str):
        raise ValidationError("username deve ser uma string")
    value = username.strip().lstrip("@")
    if not value:
        raise ValidationError("username vazio")
    if not _USERNAME_RE.match(value):
        raise ValidationError("username inválido: use só letras, dígitos, ponto, hífen e sublinhado (até 64 caracteres)")
    return value


def _validate_handle(handle: str) -> str:
    """Valida um handle de rede federada (ex.: Bluesky); levanta ValidationError."""
    if not isinstance(handle, str):
        raise ValidationError("handle deve ser uma string")
    value = handle.strip().lstrip("@")
    if not value or not _HANDLE_RE.match(value) or "." not in value:
        raise ValidationError("handle inválido: use um domínio válido, como usuario.bsky.social")
    return value


def _validate_instance(instance: str) -> str:
    """Valida o hostname de uma instância federada; levanta ValidationError."""
    if not isinstance(instance, str):
        raise ValidationError("instance deve ser uma string")
    value = instance.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValidationError("instance inválida: informe um hostname, não um endereço IP")
    if not _HOST_RE.match(value) or value in ("localhost",) or value.endswith((".localhost", ".local", ".internal")):
        raise ValidationError("instance inválida: informe só o hostname público da instância")
    return value


def _validate_limit(limit: int, default: int = 10) -> int:
    """Valida um limite de itens (1 a 50); levanta ValidationError."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_LIMIT:
        raise ValidationError(f"limit deve ser um inteiro entre 1 e {_MAX_LIMIT}")
    return limit


def _validate_numeric_id(value: Any, label: str) -> str:
    """Valida um id numérico (int ou string de dígitos); levanta ValidationError."""
    if isinstance(value, bool):
        raise ValidationError(f"{label} deve ser um número inteiro")
    text = str(value).strip()
    if not text.isdigit():
        raise ValidationError(f"{label} deve ser um número inteiro")
    return text


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _request_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    not_found: tuple[int, ...] = (404,),
) -> tuple[Any, FetchResult]:
    """Busca JSON por HTTP; devolve ``None`` para os códigos de "não achado"."""
    request_headers = {"Accept": "application/json", **(headers or {})}
    if body is not None:
        request_headers.setdefault("Content-Type", "application/json")
    result = fetcher(
        url,
        method=method,
        body=body,
        headers=request_headers,
        allowed_hosts=hosts,
        max_bytes=4 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status in not_found:
        return None, result
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8")), result
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


def _request_text(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    headers: dict[str, str] | None = None,
    not_found: tuple[int, ...] = (404,),
) -> tuple[str | None, FetchResult]:
    """Busca texto/HTML por HTTP; devolve ``None`` para "não achado"."""
    result = fetcher(
        url,
        headers={"Accept": "*/*", **(headers or {})},
        allowed_hosts=hosts,
        max_bytes=4 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status in not_found:
        return None, result
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    return result.body.decode("utf-8", errors="replace"), result


def _parse_xml(body: bytes) -> ET.Element:
    """Faz parse de XML recusando DTD (proteção contra XXE/billion laughs)."""
    if b"<!DOCTYPE" in body[:4096] or b"<!ENTITY" in body[:4096]:
        raise NetworkError("a fonte devolveu XML com DTD, recusado por segurança")
    try:
        return ET.fromstring(body)
    except ET.ParseError as exc:
        raise NetworkError("a fonte devolveu XML inválido") from exc


def _xml_text(element: ET.Element | None, tag: str) -> str:
    """Texto de um filho XML (ignora namespace), vazio quando ausente."""
    if element is None:
        return ""
    for child in element:
        if child.tag.rsplit("}", 1)[-1] == tag:
            return (child.text or "").strip()
    return ""


def _rss_items(body: bytes, limit: int) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Extrai os itens e os metadados do canal de um feed RSS/Atom."""
    root = _parse_xml(body)
    channel: dict[str, str] = {}
    items: list[dict[str, Any]] = []
    for element in root.iter():
        local = element.tag.rsplit("}", 1)[-1]
        if local == "channel":
            for child in element:
                name = child.tag.rsplit("}", 1)[-1]
                if name in ("title", "description", "link") and child.text:
                    channel[name] = child.text.strip()
        elif local == "item" and len(items) < limit:
            entry: dict[str, Any] = {
                "title": _xml_text(element, "title"),
                "link": _xml_text(element, "link"),
                "pub_date": _xml_text(element, "pubDate") or _xml_text(element, "published"),
                "description": _xml_text(element, "description")[:500],
                "categories": [
                    (child.text or "").strip()
                    for child in element
                    if child.tag.rsplit("}", 1)[-1] == "category" and child.text
                ],
            }
            items.append(entry)
    return items, channel


def _text(value: Any, limit: int = 300) -> str:
    """Converte para texto curto, sem None."""
    return str(value)[:limit] if value not in (None, "") else ""


def _strip_tags(value: str) -> str:
    """Remove tags HTML e decodifica entidades de um texto curto."""
    return html_lib.unescape(_TAG_RE.sub("", value or "")).strip()


def _int_or_none(value: Any) -> int | None:
    """Converte para int quando possível, senão None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _github_user_id(username: str, fetcher: Callable[..., FetchResult]) -> int | None:
    """Resolve o id numérico de um usuário no GitLab pela API pública."""
    query = urlencode({"username": username})
    data, _result = _request_json(
        f"https://gitlab.com/api/v4/users?{query}",
        hosts=("gitlab.com",),
        fetcher=fetcher,
    )
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return None
    return _int_or_none(data[0].get("id"))


# ---------------------------------------------------------------------------
# Código e pacotes


def pypi_author_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Lista os pacotes públicos de um autor no PyPI.

    Lê a página pública de perfil do autor (``pypi.org/user/<nome>/``) e
    extrai os projetos listados nela. Devolve ``exists`` falso quando o
    perfil não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    page, result = _request_text(
        f"https://pypi.org/user/{quote(user, safe='')}/",
        hosts=("pypi.org",),
        fetcher=fetch,
    )
    if page is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    packages = sorted({name for name in re.findall(r'href="/project/([^"/]+)/"', page)})
    return {
        "exists": True,
        "username": user,
        "packages": packages[:50],
        "package_count": len(packages),
        "url": result.final_url,
    }


def crates_author_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e os crates públicos de um autor no crates.io.

    Resolve o usuário pelo login e lista os crates dele pela API pública
    (``crates.io/api/v1``). Devolve ``exists`` falso quando o login não
    existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://crates.io/api/v1/users/{quote(user, safe='')}",
        hosts=("crates.io",),
        fetcher=fetch,
        headers={"User-Agent": net.USER_AGENT},
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile = data.get("user") or {}
    if not isinstance(profile, dict):
        raise NetworkError("o crates.io devolveu um perfil em formato inesperado")
    user_id = _int_or_none(profile.get("id"))
    crates: list[dict[str, Any]] = []
    if user_id is not None:
        query = urlencode({"user_id": user_id, "per_page": 10, "sort": "alpha"})
        crates_data, _ = _request_json(
            f"https://crates.io/api/v1/crates?{query}",
            hosts=("crates.io",),
            fetcher=fetch,
            headers={"User-Agent": net.USER_AGENT},
        )
        items = (crates_data or {}).get("crates") if isinstance(crates_data, dict) else None
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                crates.append(
                    {
                        "name": _text(item.get("name"), 200),
                        "description": _text(item.get("description"), 500),
                        "downloads": _int_or_none(item.get("downloads")),
                        "max_version": _text(item.get("max_version"), 50),
                        "updated_at": _text(item.get("updated_at"), 30),
                    }
                )
    return {
        "exists": True,
        "username": user,
        "id": user_id,
        "name": _text(profile.get("name"), 200),
        "login": _text(profile.get("login"), 100),
        "avatar": _text(profile.get("avatar"), 500),
        "url": _text(profile.get("url"), 500) or result.final_url,
        "crates": crates,
    }


def dockerhub_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e os repositórios públicos de um usuário no Docker Hub.

    Usa a API pública v2 (``hub.docker.com``). Devolve ``exists`` falso
    quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://hub.docker.com/v2/users/{quote(user, safe='')}/",
        hosts=("hub.docker.com",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    repos_data, _ = _request_json(
        f"https://hub.docker.com/v2/repositories/{quote(user, safe='')}/?page_size=10",
        hosts=("hub.docker.com",),
        fetcher=fetch,
    )
    repos: list[dict[str, Any]] = []
    items = (repos_data or {}).get("results") if isinstance(repos_data, dict) else None
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            repos.append(
                {
                    "name": _text(item.get("name"), 200),
                    "namespace": _text(item.get("namespace"), 100),
                    "description": _text(item.get("description"), 500),
                    "pull_count": _int_or_none(item.get("pull_count")),
                    "star_count": _int_or_none(item.get("star_count")),
                    "last_updated": _text(item.get("last_updated"), 30),
                }
            )
    return {
        "exists": True,
        "username": _text(data.get("username"), 100) or user,
        "id": _text(data.get("id"), 50),
        "full_name": _text(data.get("full_name"), 200),
        "location": _text(data.get("location"), 200),
        "company": _text(data.get("company"), 200),
        "profile_url": _text(data.get("profile_url"), 500),
        "date_joined": _text(data.get("date_joined"), 30),
        "repositories": repos,
        "url": result.final_url,
    }


def huggingface_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e os modelos públicos de um usuário no Hugging Face.

    Usa a API pública (``huggingface.co/api``). Devolve ``exists`` falso
    quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://huggingface.co/api/users/{quote(user, safe='')}",
        hosts=("huggingface.co",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    query = urlencode({"author": user, "limit": 10})
    models_data, _ = _request_json(
        f"https://huggingface.co/api/models?{query}",
        hosts=("huggingface.co",),
        fetcher=fetch,
    )
    models: list[dict[str, Any]] = []
    if isinstance(models_data, list):
        for item in models_data:
            if not isinstance(item, dict):
                continue
            models.append(
                {
                    "id": _text(item.get("id"), 200),
                    "downloads": _int_or_none(item.get("downloads")),
                    "likes": _int_or_none(item.get("likes")),
                    "created_at": _text(item.get("createdAt"), 30),
                }
            )
    return {
        "exists": True,
        "username": _text(data.get("name"), 100) or user,
        "fullname": _text(data.get("fullname"), 200),
        "avatar_url": _text(data.get("avatarUrl"), 500),
        "type": _text(data.get("type"), 30),
        "is_pro": bool(data.get("isPro")),
        "followers": _int_or_none(data.get("followers")),
        "following": _int_or_none(data.get("following")),
        "models": models,
        "url": result.final_url,
    }


def openstreetmap_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e as contagens de edição de um usuário no OpenStreetMap.

    Usa a API pública 0.6 (``api.openstreetmap.org``). Devolve ``exists``
    falso quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://api.openstreetmap.org/api/0.6/user/{quote(user, safe='')}.json",
        hosts=("api.openstreetmap.org",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile = data.get("user") or {}
    if not isinstance(profile, dict):
        raise NetworkError("o OpenStreetMap devolveu um perfil em formato inesperado")
    changesets = profile.get("changesets") or {}
    traces = profile.get("traces") or {}
    return {
        "exists": True,
        "username": _text(profile.get("display_name"), 255) or user,
        "id": _int_or_none(profile.get("id")),
        "account_created": _text(profile.get("account_created"), 30),
        "description": _text(profile.get("description"), 500),
        "contributor_terms_agreed": bool(profile.get("contributor_terms", {}).get("agreed")) if isinstance(profile.get("contributor_terms"), dict) else False,
        "img": _text((profile.get("img") or {}).get("href"), 500) if isinstance(profile.get("img"), dict) else "",
        "changesets_count": _int_or_none(changesets.get("count")) if isinstance(changesets, dict) else None,
        "traces_count": _int_or_none(traces.get("count")) if isinstance(traces, dict) else None,
        "url": result.final_url,
    }


# ---------------------------------------------------------------------------
# Enciclopédias e conhecimento


def wikidata_person_search(name: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Busca pessoas por nome no Wikidata.

    Usa a API pública ``wbsearchentities`` (sem chave). Devolve até
    ``limit`` itens com id, rótulo, descrição e URL. Levanta
    ValidationError para nome vazio ou limite fora de 1 a 50.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name deve ser uma string não vazia")
    count = _validate_limit(limit)
    query = urlencode(
        {
            "action": "wbsearchentities",
            "search": name.strip(),
            "language": "pt",
            "format": "json",
            "type": "item",
            "limit": count,
        }
    )
    data, _result = _request_json(
        f"https://www.wikidata.org/w/api.php?{query}",
        hosts=("www.wikidata.org",),
        fetcher=_resolve_fetcher(fetcher),
    )
    items = (data or {}).get("search") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise NetworkError("o Wikidata devolveu uma busca em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item_id = _text(item.get("id"), 20)
        results.append(
            {
                "id": item_id,
                "label": _text(item.get("label"), 200),
                "description": _text(item.get("description"), 500),
                "url": f"https://www.wikidata.org/wiki/{item_id}" if item_id else "",
            }
        )
    return results


def wikipedia_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta um usuário e suas contribuições recentes na Wikipédia.

    Usa a API pública da Wikipédia em inglês (``en.wikipedia.org/w/api.php``).
    Devolve ``exists`` falso quando o usuário não existe ou nunca editou.
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode(
        {
            "action": "query",
            "list": "users|usercontribs",
            "ususers": user,
            "ucuser": user,
            "uclimit": 10,
            "usprop": "groups|editcount|registration|gender",
            "format": "json",
            "formatversion": "2",
        }
    )
    data, result = _request_json(
        f"https://en.wikipedia.org/w/api.php?{query}",
        hosts=("en.wikipedia.org",),
        fetcher=fetch,
    )
    query_data = (data or {}).get("query") if isinstance(data, dict) else None
    if not isinstance(query_data, dict):
        raise NetworkError("a Wikipédia devolveu uma resposta em formato inesperado")
    users = query_data.get("users") or []
    profile = users[0] if isinstance(users, list) and users and isinstance(users[0], dict) else {}
    if profile.get("missing") or profile.get("invalid"):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    contribs: list[dict[str, Any]] = []
    for item in query_data.get("usercontribs") or []:
        if not isinstance(item, dict):
            continue
        contribs.append(
            {
                "title": _text(item.get("title"), 300),
                "timestamp": _text(item.get("timestamp"), 30),
                "comment": _text(item.get("comment"), 500),
                "size": _int_or_none(item.get("sizediff")),
            }
        )
    return {
        "exists": True,
        "username": _text(profile.get("name"), 100) or user,
        "userid": _int_or_none(profile.get("userid")),
        "editcount": _int_or_none(profile.get("editcount")),
        "registration": _text(profile.get("registration"), 30),
        "groups": list(profile.get("groups") or []) if isinstance(profile.get("groups"), list) else [],
        "gender": _text(profile.get("gender"), 20),
        "contributions": contribs,
        "url": result.final_url,
    }


# ---------------------------------------------------------------------------
# Xadrez e programação competitiva


def lichess_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e as estatísticas de um jogador no Lichess.

    Usa a API pública (``lichess.org/api/user``). Devolve ``exists`` falso
    quando o jogador não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://lichess.org/api/user/{quote(user, safe='')}",
        hosts=("lichess.org",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    perfs = data.get("perfs") or {}
    ratings: dict[str, Any] = {}
    if isinstance(perfs, dict):
        for mode, perf in perfs.items():
            if isinstance(perf, dict):
                ratings[mode] = {
                    "rating": _int_or_none(perf.get("rating")),
                    "games": _int_or_none(perf.get("games")),
                    "prov": bool(perf.get("prov")),
                }
    profile = data.get("profile") or {}
    count = data.get("count") or {}
    return {
        "exists": True,
        "username": _text(data.get("username"), 100) or user,
        "id": _text(data.get("id"), 100),
        "title": _text(data.get("title"), 20),
        "online": bool(data.get("online")),
        "created_at": _int_or_none(data.get("createdAt")),
        "seen_at": _int_or_none(data.get("seenAt")),
        "bio": _text(profile.get("bio"), 500) if isinstance(profile, dict) else "",
        "location": _text(profile.get("location"), 200) if isinstance(profile, dict) else "",
        "ratings": ratings,
        "games_played": {
            "win": _int_or_none(count.get("win")),
            "loss": _int_or_none(count.get("loss")),
            "draw": _int_or_none(count.get("draw")),
        } if isinstance(count, dict) else {},
        "url": _text(data.get("url"), 500) or result.final_url,
    }


def chesscom_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e as estatísticas de um jogador no Chess.com.

    Usa a API pública (``api.chess.com/pub``). Devolve ``exists`` falso
    quando o jogador não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://api.chess.com/pub/player/{quote(user, safe='').lower()}",
        hosts=("api.chess.com",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    stats_data, _ = _request_json(
        f"https://api.chess.com/pub/player/{quote(user, safe='').lower()}/stats",
        hosts=("api.chess.com",),
        fetcher=fetch,
    )
    ratings: dict[str, Any] = {}
    if isinstance(stats_data, dict):
        for mode in ("chess_rapid", "chess_blitz", "chess_bullet", "chess_daily", "tactics"):
            section = stats_data.get(mode)
            if not isinstance(section, dict):
                continue
            last = section.get("last") or {}
            best = section.get("best") or {}
            ratings[mode] = {
                "last_rating": _int_or_none(last.get("rating")) if isinstance(last, dict) else None,
                "best_rating": _int_or_none(best.get("rating")) if isinstance(best, dict) else None,
                "record": section.get("record") if isinstance(section.get("record"), dict) else {},
            }
    return {
        "exists": True,
        "username": _text(data.get("username"), 100) or user,
        "player_id": _int_or_none(data.get("player_id")),
        "title": _text(data.get("title"), 20),
        "status": _text(data.get("status"), 30),
        "name": _text(data.get("name"), 200),
        "country": _text(data.get("country"), 200),
        "location": _text(data.get("location"), 200),
        "joined": _int_or_none(data.get("joined")),
        "last_online": _int_or_none(data.get("last_online")),
        "followers": _int_or_none(data.get("followers")),
        "is_streamer": bool(data.get("is_streamer")),
        "ratings": ratings,
        "url": _text(data.get("url"), 500) or result.final_url,
    }


def codeforces_user_public(handle: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e o rating de um usuário no Codeforces.

    Usa a API pública (``codeforces.com/api/user.info``). Devolve
    ``exists`` falso quando o handle não existe (resposta com status
    FAILED da API).
    """
    user = _validate_username(handle)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"handles": user})
    data, result = _request_json(
        f"https://codeforces.com/api/user.info?{query}",
        hosts=("codeforces.com",),
        fetcher=fetch,
        not_found=(),
    )
    if not isinstance(data, dict) or data.get("status") != "OK":
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    items = data.get("result") or []
    profile = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}
    if not profile:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(profile.get("handle"), 100) or user,
        "rating": _int_or_none(profile.get("rating")),
        "max_rating": _int_or_none(profile.get("maxRating")),
        "rank": _text(profile.get("rank"), 50),
        "max_rank": _text(profile.get("maxRank"), 50),
        "contribution": _int_or_none(profile.get("contribution")),
        "friend_of_count": _int_or_none(profile.get("friendOfCount")),
        "registration_time": _int_or_none(profile.get("registrationTimeSeconds")),
        "avatar": _text(profile.get("avatar"), 500),
        "title_photo": _text(profile.get("titlePhoto"), 500),
        "url": result.final_url,
    }


def leetcode_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no LeetCode.

    Usa o GraphQL público (``leetcode.com/graphql``) sem autenticação.
    Devolve ``exists`` falso quando o usuário não existe.
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    payload = {
        "query": (
            "query userPublicProfile($username: String!) {"
            " matchedUser(username: $username) { username"
            "  profile { realName aboutMe userAvatar ranking reputation"
            "   skillTags countryName company school websites }"
            "  submitStatsGlobal { acSubmissionNum { difficulty count submissions } } } }"
        ),
        "variables": {"username": user},
    }
    data, result = _request_json(
        "https://leetcode.com/graphql",
        hosts=("leetcode.com",),
        fetcher=fetch,
        method="POST",
        body=json.dumps(payload).encode("utf-8"),
    )
    matched = (data or {}).get("data", {}).get("matchedUser") if isinstance(data, dict) else None
    if not isinstance(matched, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile = matched.get("profile") or {}
    stats = matched.get("submitStatsGlobal") or {}
    solved: dict[str, int] = {}
    if isinstance(stats, dict):
        for entry in stats.get("acSubmissionNum") or []:
            if isinstance(entry, dict) and entry.get("difficulty"):
                solved[str(entry["difficulty"])] = _int_or_none(entry.get("count")) or 0
    return {
        "exists": True,
        "username": _text(matched.get("username"), 100) or user,
        "real_name": _text(profile.get("realName"), 200) if isinstance(profile, dict) else "",
        "about": _text(profile.get("aboutMe"), 500) if isinstance(profile, dict) else "",
        "avatar": _text(profile.get("userAvatar"), 500) if isinstance(profile, dict) else "",
        "ranking": _int_or_none(profile.get("ranking")) if isinstance(profile, dict) else None,
        "reputation": _int_or_none(profile.get("reputation")) if isinstance(profile, dict) else None,
        "country": _text(profile.get("countryName"), 100) if isinstance(profile, dict) else "",
        "company": _text(profile.get("company"), 200) if isinstance(profile, dict) else "",
        "school": _text(profile.get("school"), 200) if isinstance(profile, dict) else "",
        "websites": list(profile.get("websites") or []) if isinstance(profile, dict) and isinstance(profile.get("websites"), list) else [],
        "skill_tags": list(profile.get("skillTags") or []) if isinstance(profile, dict) and isinstance(profile.get("skillTags"), list) else [],
        "solved_by_difficulty": solved,
        "url": result.final_url,
    }


# ---------------------------------------------------------------------------
# Segurança ofensiva e CTF


def tryhackme_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e os badges públicos de um usuário no TryHackMe.

    Usa a API pública v2 (``tryhackme.com/api/v2/public-user``). Devolve
    ``exists`` falso quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"username": user})
    data, result = _request_json(
        f"https://tryhackme.com/api/v2/public-user?{query}",
        hosts=("tryhackme.com",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    badges: list[dict[str, Any]] = []
    for badge in data.get("badges") or []:
        if not isinstance(badge, dict):
            continue
        badges.append(
            {
                "name": _text(badge.get("name"), 200),
                "description": _text(badge.get("description"), 500),
                "image": _text(badge.get("image"), 500),
            }
        )
    return {
        "exists": True,
        "username": _text(data.get("userName"), 100) or user,
        "rank": _text(data.get("userRank"), 50),
        "points": _int_or_none(data.get("points")),
        "avatar": _text(data.get("avatar"), 500),
        "badges": badges,
        "url": result.final_url,
    }


def hackthebox_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Busca um usuário público no HackTheBox pela busca pública.

    Usa o endpoint público de busca (``hackthebox.com/api/v4/search/fetch``)
    e casa o nome exato (sem diferenciar maiúsculas/minúsculas). Devolve
    ``exists`` falso quando nenhum usuário com esse nome é encontrado.
    Levanta NetworkError se a fonte passar a exigir autenticação (401/403).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"query": user})
    data, result = _request_json(
        f"https://www.hackthebox.com/api/v4/search/fetch?{query}",
        hosts=("www.hackthebox.com",),
        fetcher=fetch,
        not_found=(),
    )
    if result.status in (401, 403):
        raise NetworkError("o HackTheBox exige autenticação para esta consulta")
    if not isinstance(data, dict):
        raise NetworkError("o HackTheBox devolveu uma busca em formato inesperado")
    users = data.get("users") or []
    match: dict[str, Any] | None = None
    if isinstance(users, list):
        for entry in users:
            if isinstance(entry, dict) and str(entry.get("name", "")).lower() == user.lower():
                match = entry
                break
    if match is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(match.get("name"), 100) or user,
        "id": _int_or_none(match.get("id")),
        "avatar": _text(match.get("avatar"), 500),
        "rank": _text(match.get("rank"), 50),
        "url": result.final_url,
    }


def ctftime_user_public(user_id: Any, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e o time de um usuário no CTFtime pelo id numérico.

    Usa a API pública v1 (``ctftime.org/api/v1/users/<id>/``). O CTFtime
    não oferece busca por nome, por isso o parâmetro é o id numérico do
    usuário. Devolve ``exists`` falso quando o id não existe (HTTP 404).
    """
    uid = _validate_numeric_id(user_id, "user_id")
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://ctftime.org/api/v1/users/{uid}/",
        hosts=("ctftime.org",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "user_id": int(uid), "status": result.status, "url": result.final_url}
    team = data.get("team") or {}
    return {
        "exists": True,
        "user_id": _int_or_none(data.get("id")),
        "name": _text(data.get("name"), 200),
        "country": _text(data.get("country"), 100),
        "team_id": _int_or_none(team.get("id")) if isinstance(team, dict) else None,
        "team_name": _text(team.get("name"), 200) if isinstance(team, dict) else "",
        "url": result.final_url,
    }


# ---------------------------------------------------------------------------
# Escrita e publicação


def medium_user_public(username: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Lista os posts públicos de um usuário no Medium via RSS.

    Lê o feed público (``medium.com/feed/@<nome>``). Devolve ``exists``
    falso quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    page, result = _request_text(
        f"https://medium.com/feed/@{quote(user, safe='')}",
        hosts=("medium.com",),
        fetcher=fetch,
    )
    if page is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    items, channel = _rss_items(page.encode("utf-8"), count)
    return {
        "exists": True,
        "username": user,
        "title": channel.get("title", ""),
        "description": channel.get("description", "")[:500],
        "posts": items,
        "url": result.final_url,
    }


def substack_user_public(subdomain: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Lista os posts públicos de uma publicação no Substack via RSS.

    Lê o feed público (``<subdomínio>.substack.com/feed``). O parâmetro é
    o subdomínio da publicação. Devolve ``exists`` falso quando a
    publicação não existe (HTTP 404).
    """
    if not isinstance(subdomain, str) or not _SUBDOMAIN_RE.match(subdomain.strip().lower()):
        raise ValidationError("subdomain inválido: use só letras minúsculas, dígitos e hífen")
    sub = subdomain.strip().lower()
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    page, result = _request_text(
        f"https://{sub}.substack.com/feed",
        hosts=(f"{sub}.substack.com",),
        fetcher=fetch,
    )
    if page is None:
        return {"exists": False, "subdomain": sub, "status": result.status, "url": result.final_url}
    items, channel = _rss_items(page.encode("utf-8"), count)
    return {
        "exists": True,
        "subdomain": sub,
        "title": channel.get("title", ""),
        "description": channel.get("description", "")[:500],
        "posts": items,
        "url": result.final_url,
    }


def wordpress_user_public(username: str, limit: int = 5, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e os posts públicos de um usuário no WordPress.com.

    Usa a API pública REST v1.1 (``public-api.wordpress.com``). Devolve
    ``exists`` falso quando o usuário não existe (HTTP 404). Os posts são
    lidos do site ``<nome>.wordpress.com``; quando o site não existe, a
    lista de posts volta vazia.
    """
    user = _validate_username(username)
    count = _validate_limit(limit, default=5)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://public-api.wordpress.com/rest/v1.1/users/{quote(user, safe='')}",
        hosts=("public-api.wordpress.com",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    posts: list[dict[str, Any]] = []
    query = urlencode({"number": count})
    posts_data, _ = _request_json(
        f"https://public-api.wordpress.com/rest/v1.1/sites/{quote(user, safe='')}.wordpress.com/posts?{query}",
        hosts=("public-api.wordpress.com",),
        fetcher=fetch,
        not_found=(404, 403),
    )
    items = (posts_data or {}).get("posts") if isinstance(posts_data, dict) else None
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            posts.append(
                {
                    "title": _strip_tags(_text(item.get("title"), 300)),
                    "url": _text(item.get("URL"), 500),
                    "date": _text(item.get("date"), 30),
                    "excerpt": _strip_tags(_text(item.get("excerpt"), 500)),
                }
            )
    return {
        "exists": True,
        "username": _text(data.get("login"), 100) or user,
        "id": _int_or_none(data.get("ID")),
        "display_name": _text(data.get("display_name"), 200),
        "avatar_url": _text(data.get("avatar_URL"), 500),
        "profile_url": _text(data.get("profile_URL"), 500),
        "posts": posts,
        "url": result.final_url,
    }


def gitlab_snippets_user_public(username: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os snippets públicos de um usuário no GitLab.

    Resolve o id do usuário e lista os snippets pela API pública v4
    (``gitlab.com/api/v4``). Devolve lista vazia quando o usuário não
    existe ou não tem snippets públicos.
    """
    user = _validate_username(username)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    user_id = _github_user_id(user, fetch)
    if user_id is None:
        return []
    query = urlencode({"per_page": count})
    data, _result = _request_json(
        f"https://gitlab.com/api/v4/users/{user_id}/snippets?{query}",
        hosts=("gitlab.com",),
        fetcher=fetch,
    )
    if not isinstance(data, list):
        raise NetworkError("o GitLab devolveu snippets em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "id": _int_or_none(item.get("id")),
                "title": _text(item.get("title"), 300),
                "file_name": _text(item.get("file_name"), 200),
                "visibility": _text(item.get("visibility"), 20),
                "web_url": _text(item.get("web_url"), 500),
                "created_at": _text(item.get("created_at"), 30),
            }
        )
    return results


def bitbucket_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil e os repositórios públicos de um usuário no Bitbucket.

    Usa a API pública 2.0 (``api.bitbucket.org``). Devolve ``exists``
    falso quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://api.bitbucket.org/2.0/users/{quote(user, safe='')}",
        hosts=("api.bitbucket.org",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    query = urlencode({"pagelen": 10})
    repos_data, _ = _request_json(
        f"https://api.bitbucket.org/2.0/repositories/{quote(user, safe='')}" + f"?{query}",
        hosts=("api.bitbucket.org",),
        fetcher=fetch,
    )
    repos: list[dict[str, Any]] = []
    items = (repos_data or {}).get("values") if isinstance(repos_data, dict) else None
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            links = item.get("links") or {}
            html_link = (links.get("html") or {}).get("href") if isinstance(links, dict) else None
            repos.append(
                {
                    "name": _text(item.get("name"), 200),
                    "full_name": _text(item.get("full_name"), 200),
                    "description": _text(item.get("description"), 500),
                    "language": _text(item.get("language"), 50),
                    "updated_on": _text(item.get("updated_on"), 30),
                    "url": _text(html_link, 500),
                }
            )
    return {
        "exists": True,
        "username": _text(data.get("nickname"), 100) or user,
        "display_name": _text(data.get("display_name"), 200),
        "uuid": _text(data.get("uuid"), 50),
        "account_status": _text(data.get("account_status"), 30),
        "created_on": _text(data.get("created_on"), 30),
        "website": _text(data.get("website"), 500),
        "location": _text(data.get("location"), 200),
        "repositories": repos,
        "url": result.final_url,
    }


def gitea_user_public(
    username: str,
    instance: str = "codeberg.org",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o perfil público de um usuário numa instância pública Gitea.

    Usa a API v1 da instância informada (padrão ``codeberg.org``). Devolve
    ``exists`` falso quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    host = _validate_instance(instance)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://{host}/api/v1/users/{quote(user, safe='')}",
        hosts=(host,),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "instance": host, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(data.get("login"), 100) or user,
        "instance": host,
        "id": _int_or_none(data.get("id")),
        "full_name": _text(data.get("full_name"), 200),
        "avatar_url": _text(data.get("avatar_url"), 500),
        "html_url": _text(data.get("html_url"), 500),
        "bio": _text(data.get("bio"), 500),
        "website": _text(data.get("website"), 500),
        "location": _text(data.get("location"), 200),
        "created": _text(data.get("created"), 30),
        "followers": _int_or_none(data.get("followers")),
        "following": _int_or_none(data.get("following")),
        "public_repos": _int_or_none(data.get("public_repos")),
        "url": result.final_url,
    }


def kaggle_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no Kaggle.

    Lê a página pública de perfil (``kaggle.com/<nome>``) e extrai o nome
    de exibição e as contagens embutidas nela. Devolve ``exists`` falso
    quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    page, result = _request_text(
        f"https://www.kaggle.com/{quote(user, safe='')}",
        hosts=("www.kaggle.com",),
        fetcher=fetch,
    )
    if page is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}

    def _field(pattern: str) -> str:
        match = re.search(pattern, page)
        return html_lib.unescape(match.group(1))[:200] if match else ""

    def _count(pattern: str) -> int | None:
        match = re.search(pattern, page)
        return int(match.group(1)) if match else None

    return {
        "exists": True,
        "username": user,
        "display_name": _field(r'"displayName"\s*:\s*"([^"]+)"'),
        "tier": _field(r'"tier"\s*:\s*"([^"]+)"'),
        "followers": _count(r'"followersCount"\s*:\s*(\d+)'),
        "following": _count(r'"followingCount"\s*:\s*(\d+)'),
        "url": result.final_url,
    }


def exercism_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no Exercism.

    Usa a API pública v2 (``exercism.org/api/v2/profiles``). Devolve
    ``exists`` falso quando o usuário não existe (HTTP 404).
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://exercism.org/api/v2/profiles/{quote(user, safe='')}",
        hosts=("exercism.org",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(data.get("handle"), 100) or user,
        "name": _text(data.get("name"), 200),
        "bio": _text(data.get("bio"), 500),
        "avatar_url": _text(data.get("avatar_url"), 500),
        "location": _text(data.get("location"), 200),
        "reputation": _int_or_none(data.get("reputation")),
        "is_lifetime_insider": bool(data.get("is_lifetime_insider")),
        "url": result.final_url,
    }


# ---------------------------------------------------------------------------
# Redes federadas e jogos


def pixelfed_user_public(
    username: str,
    instance: str = "pixelfed.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o perfil público de um usuário numa instância Pixelfed.

    Usa a API compatível com Mastodon (``/api/v1/accounts/lookup``) da
    instância informada (padrão ``pixelfed.social``). Devolve ``exists``
    falso quando a conta não existe (HTTP 404).
    """
    user = _validate_username(username)
    host = _validate_instance(instance)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"acct": user})
    data, result = _request_json(
        f"https://{host}/api/v1/accounts/lookup?{query}",
        hosts=(host,),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "instance": host, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(data.get("username"), 100) or user,
        "instance": host,
        "id": _text(data.get("id"), 50),
        "display_name": _text(data.get("display_name"), 200),
        "note": _strip_tags(_text(data.get("note"), 500)),
        "avatar": _text(data.get("avatar"), 500),
        "followers_count": _int_or_none(data.get("followers_count")),
        "following_count": _int_or_none(data.get("following_count")),
        "statuses_count": _int_or_none(data.get("statuses_count")),
        "url": _text(data.get("url"), 500) or result.final_url,
    }


def misskey_user_public(
    username: str,
    instance: str = "misskey.io",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o perfil público de um usuário numa instância Misskey.

    Usa a API pública (``/api/users/show``) da instância informada
    (padrão ``misskey.io``). Devolve ``exists`` falso quando o usuário
    não existe (resposta sem id).
    """
    user = _validate_username(username)
    host = _validate_instance(instance)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://{host}/api/users/show",
        hosts=(host,),
        fetcher=fetch,
        method="POST",
        body=json.dumps({"username": user}).encode("utf-8"),
    )
    if not isinstance(data, dict) or not data.get("id"):
        return {"exists": False, "username": user, "instance": host, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(data.get("username"), 100) or user,
        "instance": host,
        "id": _text(data.get("id"), 50),
        "name": _text(data.get("name"), 200),
        "description": _text(data.get("description"), 500),
        "avatar_url": _text(data.get("avatarUrl"), 500),
        "followers_count": _int_or_none(data.get("followersCount")),
        "following_count": _int_or_none(data.get("followingCount")),
        "notes_count": _int_or_none(data.get("notesCount")),
        "is_bot": bool(data.get("isBot")),
        "url": result.final_url,
    }


def roblox_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no Roblox.

    Resolve o id pelo nome e busca o perfil pela API pública
    (``users.roblox.com``). Devolve ``exists`` falso quando o usuário
    não existe.
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        "https://users.roblox.com/v1/usernames/users",
        hosts=("users.roblox.com",),
        fetcher=fetch,
        method="POST",
        body=json.dumps({"usernames": [user], "excludeBannedUsers": False}).encode("utf-8"),
    )
    items = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    user_id = _int_or_none(items[0].get("id"))
    if user_id is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile, profile_result = _request_json(
        f"https://users.roblox.com/v1/users/{user_id}",
        hosts=("users.roblox.com",),
        fetcher=fetch,
    )
    if not isinstance(profile, dict):
        raise NetworkError("o Roblox devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(profile.get("name"), 100) or user,
        "id": _int_or_none(profile.get("id")),
        "display_name": _text(profile.get("displayName"), 200),
        "description": _text(profile.get("description"), 500),
        "created": _text(profile.get("created"), 30),
        "is_banned": bool(profile.get("isBanned")),
        "has_verified_badge": bool(profile.get("hasVerifiedBadge")),
        "url": profile_result.final_url,
    }


def roblox_user_friends_public(user_id: Any, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os amigos públicos de um usuário no Roblox pelo id numérico.

    Usa a API pública (``friends.roblox.com``). Devolve lista vazia
    quando o usuário não existe ou não tem amigos visíveis.
    """
    uid = _validate_numeric_id(user_id, "user_id")
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    data, _result = _request_json(
        f"https://friends.roblox.com/v1/users/{uid}/friends?userSort=StatusFriend",
        hosts=("friends.roblox.com",),
        fetcher=fetch,
    )
    items = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise NetworkError("o Roblox devolveu amigos em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in items[:count]:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "id": _int_or_none(item.get("id")),
                "name": _text(item.get("name"), 100),
                "display_name": _text(item.get("displayName"), 200),
                "has_verified_badge": bool(item.get("hasVerifiedBadge")),
                "is_banned": bool(item.get("isBanned")),
            }
        )
    return results


def roblox_user_badges_public(user_id: Any, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os emblemas públicos de um usuário no Roblox pelo id numérico.

    Usa a API pública (``badges.roblox.com``). Devolve lista vazia quando
    o usuário não existe ou não tem emblemas.
    """
    uid = _validate_numeric_id(user_id, "user_id")
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"limit": count, "sortOrder": "Desc"})
    data, _result = _request_json(
        f"https://badges.roblox.com/v1/users/{uid}/badges?{query}",
        hosts=("badges.roblox.com",),
        fetcher=fetch,
    )
    items = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise NetworkError("o Roblox devolveu emblemas em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "id": _int_or_none(item.get("id")),
                "name": _text(item.get("name"), 200),
                "description": _text(item.get("description"), 500),
                "display_name": _text(item.get("displayName"), 200),
                "awarded_date": _text(item.get("awardedDate"), 30),
                "image_url": _text(item.get("imageUrl"), 500),
            }
        )
    return results


def minecraft_uuid_lookup(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Resolve o UUID de um nick de Minecraft pela API pública da Mojang.

    Usa ``api.mojang.com/users/profiles/minecraft/<nick>``. Devolve
    ``exists`` falso quando o nick nunca foi usado (HTTP 404).
    """
    if not isinstance(username, str) or not _MINECRAFT_RE.match(username.strip()):
        raise ValidationError("username inválido: nick de Minecraft tem de 3 a 16 caracteres (letras, dígitos e sublinhado)")
    user = username.strip()
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://api.mojang.com/users/profiles/minecraft/{quote(user, safe='')}",
        hosts=("api.mojang.com",),
        fetcher=fetch,
        not_found=(404, 400),
    )
    if data is None or not isinstance(data, dict) or not data.get("id"):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "username": _text(data.get("name"), 16) or user,
        "uuid": _text(data.get("id"), 32),
        "legacy": bool(data.get("legacy")),
        "demo": bool(data.get("demo")),
        "url": result.final_url,
    }


def minecraft_name_history(uuid: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista o histórico de nicks de um jogador pela API pública da Mojang.

    Usa ``api.mojang.com/user/profiles/<uuid>/names``. O uuid pode vir
    com ou sem hífens. Devolve lista vazia quando o uuid não existe.
    """
    if not isinstance(uuid, str) or not _UUID_RE.match(uuid.strip()):
        raise ValidationError("uuid inválido: use 32 caracteres hexadecimais, com ou sem hífens")
    clean = uuid.strip().replace("-", "").lower()
    fetch = _resolve_fetcher(fetcher)
    data, _result = _request_json(
        f"https://api.mojang.com/user/profiles/{clean}/names",
        hosts=("api.mojang.com",),
        fetcher=fetch,
        not_found=(404, 400),
    )
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("a Mojang devolveu o histórico em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "name": _text(item.get("name"), 16),
                "changed_to_at": _int_or_none(item.get("changedToAt")),
            }
        )
    return results


def _minecraft_textures(uuid: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Busca as texturas (skin/capa) de um jogador no sessionserver da Mojang."""
    clean = uuid.strip().replace("-", "").lower()
    data, _result = _request_json(
        f"https://sessionserver.mojang.com/session/minecraft/profile/{clean}",
        hosts=("sessionserver.mojang.com",),
        fetcher=fetcher,
        not_found=(404, 400),
    )
    if not isinstance(data, dict):
        return {}
    textures: dict[str, Any] = {}
    for prop in data.get("properties") or []:
        if not isinstance(prop, dict) or prop.get("name") != "textures":
            continue
        try:
            decoded = json.loads(base64.b64decode(prop.get("value", "")).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(decoded, dict) and isinstance(decoded.get("textures"), dict):
            textures = decoded["textures"]
            break
    return textures


def minecraft_skin_url(uuid: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Devolve a URL da skin de um jogador de Minecraft.

    Decodifica o blob de texturas do sessionserver da Mojang (``SKIN.url``)
    e indica o modelo (``slim`` ou clássico). Devolve ``exists`` falso
    quando o uuid não tem perfil.
    """
    if not isinstance(uuid, str) or not _UUID_RE.match(uuid.strip()):
        raise ValidationError("uuid inválido: use 32 caracteres hexadecimais, com ou sem hífens")
    textures = _minecraft_textures(uuid, _resolve_fetcher(fetcher))
    skin = textures.get("SKIN") or {}
    if not isinstance(skin, dict) or not skin.get("url"):
        return {"exists": False, "uuid": uuid.strip().replace("-", "").lower(), "skin_url": "", "slim": False}
    metadata = skin.get("metadata") or {}
    return {
        "exists": True,
        "uuid": uuid.strip().replace("-", "").lower(),
        "skin_url": _text(skin.get("url"), 500),
        "slim": isinstance(metadata, dict) and metadata.get("model") == "slim",
    }


def minecraft_cape_check(uuid: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Verifica se um jogador de Minecraft tem capa (cape).

    Lê o blob de texturas do sessionserver da Mojang e verifica a
    presença de ``CAPE.url``. Devolve ``exists`` falso quando o uuid
    não tem perfil.
    """
    if not isinstance(uuid, str) or not _UUID_RE.match(uuid.strip()):
        raise ValidationError("uuid inválido: use 32 caracteres hexadecimais, com ou sem hífens")
    textures = _minecraft_textures(uuid, _resolve_fetcher(fetcher))
    cape = textures.get("CAPE") or {}
    if not textures:
        return {"exists": False, "uuid": uuid.strip().replace("-", "").lower(), "has_cape": False, "cape_url": ""}
    if not isinstance(cape, dict) or not cape.get("url"):
        return {"exists": True, "uuid": uuid.strip().replace("-", "").lower(), "has_cape": False, "cape_url": ""}
    return {
        "exists": True,
        "uuid": uuid.strip().replace("-", "").lower(),
        "has_cape": True,
        "cape_url": _text(cape.get("url"), 500),
    }


def _steam_url(identifier: str) -> str:
    """Monta a base da URL XML da Steam Community para id numérico ou vanity."""
    if identifier.isdigit() and len(identifier) == 17:
        return f"https://steamcommunity.com/profiles/{identifier}"
    return f"https://steamcommunity.com/id/{quote(identifier, safe='')}"


def steam_user_public(identifier: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário na Steam Community.

    Lê o XML público (``steamcommunity.com/<id>/?xml=1``). Aceita o
    steamID64 (17 dígitos) ou o nome personalizado (vanity). Devolve
    ``exists`` falso quando o perfil não existe ou é privado sem XML.
    """
    if not isinstance(identifier, str) or not identifier.strip():
        raise ValidationError("identifier deve ser uma string não vazia")
    ident = identifier.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,64}", ident):
        raise ValidationError("identifier inválido: use o steamID64 ou o nome personalizado")
    fetch = _resolve_fetcher(fetcher)
    page, result = _request_text(
        _steam_url(ident) + "/?xml=1",
        hosts=("steamcommunity.com",),
        fetcher=fetch,
    )
    if page is None:
        return {"exists": False, "identifier": ident, "status": result.status, "url": result.final_url}
    root = _parse_xml(page.encode("utf-8"))
    if root.tag.rsplit("}", 1)[-1] != "profile":
        return {"exists": False, "identifier": ident, "status": result.status, "url": result.final_url}
    return {
        "exists": True,
        "identifier": ident,
        "steam_id": _xml_text(root, "steamID"),
        "steam_id64": _xml_text(root, "steamID64"),
        "online_state": _xml_text(root, "onlineState"),
        "state_message": _xml_text(root, "stateMessage"),
        "privacy_state": _xml_text(root, "privacyState"),
        "visibility_state": _xml_text(root, "visibilityState"),
        "avatar_icon": _xml_text(root, "avatarIcon"),
        "avatar_medium": _xml_text(root, "avatarMedium"),
        "avatar_full": _xml_text(root, "avatarFull"),
        "vac_banned": _xml_text(root, "vacBanned") == "1",
        "trade_ban_state": _xml_text(root, "tradeBanState"),
        "is_limited_account": _xml_text(root, "isLimitedAccount") == "1",
        "member_since": _xml_text(root, "memberSince"),
        "location": _xml_text(root, "location"),
        "real_name": _xml_text(root, "realname"),
        "summary": _xml_text(root, "summary")[:500],
        "url": result.final_url,
    }


def steam_user_games_public(identifier: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os jogos públicos de um perfil na Steam Community.

    Lê o XML público (``steamcommunity.com/<id>/games/?xml=1``). Só
    retorna jogos quando o perfil deixa a biblioteca pública. Devolve
    lista vazia quando o perfil não existe ou a biblioteca é privada.
    """
    if not isinstance(identifier, str) or not identifier.strip():
        raise ValidationError("identifier deve ser uma string não vazia")
    ident = identifier.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,64}", ident):
        raise ValidationError("identifier inválido: use o steamID64 ou o nome personalizado")
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    page, _result = _request_text(
        _steam_url(ident) + "/games/?xml=1",
        hosts=("steamcommunity.com",),
        fetcher=fetch,
    )
    if page is None:
        return []
    root = _parse_xml(page.encode("utf-8"))
    results: list[dict[str, Any]] = []
    for game in root.iter("game"):
        if len(results) >= count:
            break
        hours = _xml_text(game, "hoursOnRecord")
        results.append(
            {
                "name": _xml_text(game, "name"),
                "app_id": _int_or_none(_xml_text(game, "appID")),
                "logo": _xml_text(game, "logo"),
                "store_link": _xml_text(game, "storeLink"),
                "hours_on_record": float(hours.replace(",", "")) if hours.replace(",", "").replace(".", "", 1).isdigit() else None,
                "hours_last_2_weeks": _xml_text(game, "hoursLast2Weeks") or None,
            }
        )
    return results


# ---------------------------------------------------------------------------
# Mensageria, código social e fediverso


def discord_invite_lookup(code: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta os metadados públicos de um convite do Discord.

    Usa a API pública (``discord.com/api/v10/invites/<código>``) sem
    autenticação. Devolve ``exists`` falso quando o convite é inválido
    ou expirou (HTTP 404). Não entra no servidor nem lista membros.
    """
    if not isinstance(code, str) or not _DISCORD_CODE_RE.match(code.strip()):
        raise ValidationError("code inválido: use o código do convite (letras, dígitos, hífen e sublinhado)")
    invite = code.strip()
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://discord.com/api/v10/invites/{invite}?with_counts=true&with_expiration=true",
        hosts=("discord.com",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "code": invite, "status": result.status, "url": result.final_url}
    guild = data.get("guild") or {}
    channel = data.get("channel") or {}
    return {
        "exists": True,
        "code": _text(data.get("code"), 32) or invite,
        "type": _int_or_none(data.get("type")),
        "expires_at": _text(data.get("expires_at"), 30),
        "guild_id": _text(guild.get("id"), 30) if isinstance(guild, dict) else "",
        "guild_name": _text(guild.get("name"), 200) if isinstance(guild, dict) else "",
        "guild_description": _text(guild.get("description"), 500) if isinstance(guild, dict) else "",
        "guild_verification_level": _int_or_none(guild.get("verification_level")) if isinstance(guild, dict) else None,
        "guild_nsfw": bool(guild.get("nsfw")) if isinstance(guild, dict) else False,
        "channel_id": _text(channel.get("id"), 30) if isinstance(channel, dict) else "",
        "channel_name": _text(channel.get("name"), 200) if isinstance(channel, dict) else "",
        "channel_type": _int_or_none(channel.get("type")) if isinstance(channel, dict) else None,
        "approximate_member_count": _int_or_none(data.get("approximate_member_count")),
        "approximate_presence_count": _int_or_none(data.get("approximate_presence_count")),
        "url": result.final_url,
    }


def telegram_channel_public(channel: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Lê as informações públicas de um canal ou grupo no Telegram.

    Lê a página pública (``t.me/<canal>``) e extrai título, descrição e
    contagem de inscritos. Devolve ``exists`` falso quando o canal não
    existe ou é privado (HTTP 404). Não entra no canal nem lê mensagens.
    """
    if not isinstance(channel, str) or not _TELEGRAM_RE.match(channel.strip().lstrip("@")):
        raise ValidationError("channel inválido: use de 5 a 64 caracteres (letras, dígitos e sublinhado)")
    name = channel.strip().lstrip("@")
    fetch = _resolve_fetcher(fetcher)
    page, result = _request_text(
        f"https://{_TELEGRAM_SHORT}/{quote(name, safe='')}",
        hosts=(_TELEGRAM_SHORT,),
        fetcher=fetch,
    )
    if page is None:
        return {"exists": False, "channel": name, "status": result.status, "url": result.final_url}

    def _meta(property_name: str) -> str:
        match = re.search(
            rf'<meta\s+property="og:{property_name}"\s+content="([^"]*)"',
            page,
        )
        return html_lib.unescape(match.group(1))[:500] if match else ""

    subscribers: int | None = None
    match = re.search(r"([\d][\d\s.,]*)\s+subscribers", page)
    if match:
        try:
            subscribers = int(re.sub(r"[^\d]", "", match.group(1)))
        except ValueError:
            subscribers = None
    return {
        "exists": True,
        "channel": name,
        "title": _meta("title"),
        "description": _meta("description"),
        "subscribers": subscribers,
        "url": result.final_url,
    }


def github_commit_emails_public(username: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Coleta e-mails de commits públicos de um usuário no GitHub.

    Lê os eventos públicos do usuário (``api.github.com/users/<nome>/
    events/public``) e extrai os e-mails de autor dos commits de push.
    Só aparecem e-mails que o próprio usuário deixou públicos nos
    commits; nada aqui acessa dado privado. Devolve a lista deduplicada.
    """
    user = _validate_username(username)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"per_page": 30})
    data, result = _request_json(
        f"https://api.github.com/users/{quote(user, safe='')}/events/public?{query}",
        hosts=("api.github.com",),
        fetcher=fetch,
        headers={"Accept": "application/vnd.github+json"},
    )
    if data is None:
        return {"exists": False, "username": user, "emails": [], "status": result.status, "url": result.final_url}
    if not isinstance(data, list):
        raise NetworkError("o GitHub devolveu eventos em formato inesperado")
    emails: list[str] = []
    seen: set[str] = set()
    for event in data:
        if not isinstance(event, dict) or event.get("type") != "PushEvent":
            continue
        payload = event.get("payload") or {}
        for commit in payload.get("commits") or []:
            if not isinstance(commit, dict):
                continue
            author = commit.get("author") or {}
            email = (author.get("email") or "").strip() if isinstance(author, dict) else ""
            if email and "@" in email and email not in seen:
                seen.add(email)
                emails.append(email[:254])
                if len(emails) >= count:
                    break
        if len(emails) >= count:
            break
    return {
        "exists": True,
        "username": user,
        "emails": emails,
        "events_scanned": len(data),
        "url": result.final_url,
    }


def gitlab_user_events_public(username: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os eventos públicos de um usuário no GitLab.

    Resolve o id do usuário e lista os eventos pela API pública v4
    (``gitlab.com/api/v4``). Devolve lista vazia quando o usuário não
    existe ou não tem eventos públicos.
    """
    user = _validate_username(username)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    user_id = _github_user_id(user, fetch)
    if user_id is None:
        return []
    query = urlencode({"per_page": count})
    data, _result = _request_json(
        f"https://gitlab.com/api/v4/users/{user_id}/events?{query}",
        hosts=("gitlab.com",),
        fetcher=fetch,
    )
    if not isinstance(data, list):
        raise NetworkError("o GitLab devolveu eventos em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "id": _int_or_none(item.get("id")),
                "action_name": _text(item.get("action_name"), 50),
                "target_type": _text(item.get("target_type"), 50),
                "target_title": _text(item.get("target_title"), 300),
                "created_at": _text(item.get("created_at"), 30),
                "author_username": _text(item.get("author_username"), 100),
            }
        )
    return results


def reddit_comments_public(username: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os comentários públicos recentes de um usuário no Reddit.

    Usa o JSON público (``reddit.com/user/<nome>/comments.json``) sem
    autenticação. Devolve lista vazia quando o usuário não existe ou
    não tem comentários públicos.
    """
    user = _validate_username(username)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"limit": count})
    data, _result = _request_json(
        f"https://www.reddit.com/user/{quote(user, safe='')}/comments.json?{query}",
        hosts=("www.reddit.com",),
        fetcher=fetch,
        not_found=(404, 403),
    )
    if data is None:
        return []
    children = (data or {}).get("data", {}).get("children") if isinstance(data, dict) else None
    if not isinstance(children, list):
        raise NetworkError("o Reddit devolveu comentários em formato inesperado")
    results: list[dict[str, Any]] = []
    for child in children:
        item = child.get("data") if isinstance(child, dict) else None
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "subreddit": _text(item.get("subreddit"), 100),
                "body": _text(item.get("body"), 500),
                "score": _int_or_none(item.get("score")),
                "created_utc": _int_or_none(item.get("created_utc")),
                "link_title": _text(item.get("link_title"), 300),
                "link_permalink": _text(item.get("permalink"), 500),
            }
        )
    return results


def hackernews_submissions_public(username: str, limit: int = 5, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta um usuário e suas submissões recentes no Hacker News.

    Usa a API pública do Firebase (``hacker-news.firebaseio.com``).
    Busca os detalhes de até ``limit`` itens enviados. Devolve
    ``exists`` falso quando o usuário não existe.
    """
    user = _validate_username(username)
    count = _validate_limit(limit, default=5)
    fetch = _resolve_fetcher(fetcher)
    data, result = _request_json(
        f"https://hacker-news.firebaseio.com/v0/user/{quote(user, safe='')}.json",
        hosts=("hacker-news.firebaseio.com",),
        fetcher=fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    submissions: list[dict[str, Any]] = []
    for item_id in (data.get("submitted") or [])[:count]:
        item, _ = _request_json(
            f"https://hacker-news.firebaseio.com/v0/item/{item_id}.json",
            hosts=("hacker-news.firebaseio.com",),
            fetcher=fetch,
            not_found=(404,),
        )
        if not isinstance(item, dict):
            continue
        submissions.append(
            {
                "id": _int_or_none(item.get("id")),
                "type": _text(item.get("type"), 20),
                "title": _text(item.get("title"), 300),
                "url": _text(item.get("url"), 500),
                "score": _int_or_none(item.get("score")),
                "time": _int_or_none(item.get("time")),
                "descendants": _int_or_none(item.get("descendants")),
            }
        )
    return {
        "exists": True,
        "username": _text(data.get("id"), 100) or user,
        "karma": _int_or_none(data.get("karma")),
        "created": _int_or_none(data.get("created")),
        "about": _text(data.get("about"), 500),
        "submitted_count": len(data.get("submitted") or []) if isinstance(data.get("submitted"), list) else 0,
        "submissions": submissions,
        "url": result.final_url,
    }


def stackoverflow_questions_user(user_id: Any, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista as perguntas públicas de um usuário no Stack Overflow.

    Usa a API pública do Stack Exchange (``api.stackexchange.com``) com
    o id numérico do usuário. Devolve lista vazia quando o usuário não
    existe ou não tem perguntas.
    """
    uid = _validate_numeric_id(user_id, "user_id")
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"site": "stackoverflow", "pagesize": count, "order": "desc", "sort": "activity"})
    data, _result = _request_json(
        f"https://api.stackexchange.com/2.3/users/{uid}/questions?{query}",
        hosts=("api.stackexchange.com",),
        fetcher=fetch,
    )
    items = (data or {}).get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise NetworkError("o Stack Overflow devolveu perguntas em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "question_id": _int_or_none(item.get("question_id")),
                "title": _text(item.get("title"), 300),
                "score": _int_or_none(item.get("score")),
                "answer_count": _int_or_none(item.get("answer_count")),
                "view_count": _int_or_none(item.get("view_count")),
                "creation_date": _int_or_none(item.get("creation_date")),
                "link": _text(item.get("link"), 500),
                "tags": list(item.get("tags") or []) if isinstance(item.get("tags"), list) else [],
            }
        )
    return results


def devto_articles_user(username: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os artigos públicos de um usuário no Dev.to.

    Usa a API pública (``dev.to/api/articles``). Devolve lista vazia
    quando o usuário não existe ou não tem artigos.
    """
    user = _validate_username(username)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"username": user, "per_page": count})
    data, _result = _request_json(
        f"https://dev.to/api/articles?{query}",
        hosts=("dev.to",),
        fetcher=fetch,
        not_found=(404,),
    )
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("o Dev.to devolveu artigos em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "id": _int_or_none(item.get("id")),
                "title": _text(item.get("title"), 300),
                "description": _text(item.get("description"), 500),
                "url": _text(item.get("url"), 500),
                "published_at": _text(item.get("published_at"), 30),
                "tag_list": list(item.get("tag_list") or []) if isinstance(item.get("tag_list"), list) else [],
                "public_reactions_count": _int_or_none(item.get("public_reactions_count")),
                "comments_count": _int_or_none(item.get("comments_count")),
                "reading_time_minutes": _int_or_none(item.get("reading_time_minutes")),
            }
        )
    return results


_KEYBASE_PROOF_STATES = {
    1: "ok",
    2: "falha_temporaria",
    3: "substituida",
    4: "publicada",
    5: "revogada",
    6: "ausente",
    7: "desconhecida",
}


def keybase_proofs_verify(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Lista e verifica as provas criptográficas públicas do Keybase.

    Usa a API pública (``keybase.io/_/api/1.0/user/lookup.json``). Cada
    prova liga o username a uma conta em outra plataforma e traz o
    estado da verificação (``ok``, ``revogada`` etc.). Devolve ``exists``
    falso quando o usuário não existe.
    """
    user = _validate_username(username)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"usernames": user})
    data, result = _request_json(
        f"https://keybase.io/_/api/1.0/user/lookup.json?{query}",
        hosts=("keybase.io",),
        fetcher=fetch,
    )
    them = (data or {}).get("them") if isinstance(data, dict) else None
    if not isinstance(them, list) or not them:
        return {"exists": False, "username": user, "proofs": [], "status": result.status, "url": result.final_url}
    profile = them[0]
    if not isinstance(profile, dict):
        raise NetworkError("o Keybase devolveu um perfil em formato inesperado")
    proofs_summary = profile.get("proofs_summary") or {}
    proofs: list[dict[str, Any]] = []
    if isinstance(proofs_summary, dict):
        for proof in proofs_summary.get("all") or []:
            if not isinstance(proof, dict):
                continue
            state = _int_or_none(proof.get("state"))
            proofs.append(
                {
                    "service": _text(proof.get("proof_type"), 40),
                    "username": _text(proof.get("nametag"), 200),
                    "state": state,
                    "state_label": _KEYBASE_PROOF_STATES.get(state, "desconhecido") if state is not None else "desconhecido",
                    "service_url": _text(proof.get("service_url"), 500),
                }
            )
    basics = profile.get("basics") or {}
    return {
        "exists": True,
        "username": _text(basics.get("username"), 100) if isinstance(basics, dict) else user,
        "id": _text(profile.get("id"), 40),
        "proofs": proofs,
        "verified_count": sum(1 for proof in proofs if proof["state_label"] == "ok"),
        "url": result.final_url,
    }


def mastodon_posts_public(
    username: str,
    instance: str = "mastodon.social",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> list[dict[str, Any]]:
    """Lista os posts públicos recentes de um usuário no Mastodon.

    Resolve a conta e lista os statuses pela API pública da instância
    informada (padrão ``mastodon.social``). Devolve lista vazia quando
    a conta não existe ou não tem posts públicos.
    """
    user = _validate_username(username)
    host = _validate_instance(instance)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"acct": user})
    account, _ = _request_json(
        f"https://{host}/api/v1/accounts/lookup?{query}",
        hosts=(host,),
        fetcher=fetch,
        not_found=(404,),
    )
    if not isinstance(account, dict) or not account.get("id"):
        return []
    account_id = quote(str(account["id"]), safe="")
    query = urlencode({"limit": count})
    data, _result = _request_json(
        f"https://{host}/api/v1/accounts/{account_id}/statuses?{query}",
        hosts=(host,),
        fetcher=fetch,
    )
    if not isinstance(data, list):
        raise NetworkError("o Mastodon devolveu posts em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        media = item.get("media_attachments") or []
        results.append(
            {
                "id": _text(item.get("id"), 50),
                "content": _strip_tags(_text(item.get("content"), 1000)),
                "created_at": _text(item.get("created_at"), 30),
                "url": _text(item.get("url"), 500),
                "visibility": _text(item.get("visibility"), 20),
                "reblogs_count": _int_or_none(item.get("reblogs_count")),
                "favourites_count": _int_or_none(item.get("favourites_count")),
                "replies_count": _int_or_none(item.get("replies_count")),
                "media_count": len(media) if isinstance(media, list) else 0,
            }
        )
    return results


def bluesky_posts_public(handle: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista os posts públicos recentes de um usuário no Bluesky.

    Resolve o handle para o DID e busca o feed do autor pela API
    pública (``bsky.social/xrpc``). Devolve lista vazia quando o handle
    não existe.
    """
    user = _validate_handle(handle)
    count = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    query = urlencode({"handle": user})
    identity, _ = _request_json(
        f"https://bsky.social/xrpc/com.atproto.identity.resolveHandle?{query}",
        hosts=("bsky.social",),
        fetcher=fetch,
        not_found=(404, 400),
    )
    if not isinstance(identity, dict) or not identity.get("did"):
        return []
    did = str(identity["did"])
    query = urlencode({"actor": did, "limit": count})
    data, _result = _request_json(
        f"https://bsky.social/xrpc/app.bsky.feed.getAuthorFeed?{query}",
        hosts=("bsky.social",),
        fetcher=fetch,
    )
    feed = (data or {}).get("feed") if isinstance(data, dict) else None
    if not isinstance(feed, list):
        raise NetworkError("o Bluesky devolveu um feed em formato inesperado")
    results: list[dict[str, Any]] = []
    for entry in feed:
        if not isinstance(entry, dict):
            continue
        post = entry.get("post") or {}
        record = post.get("record") or {}
        if not isinstance(post, dict) or not isinstance(record, dict):
            continue
        results.append(
            {
                "uri": _text(post.get("uri"), 200),
                "cid": _text(post.get("cid"), 100),
                "text": _text(record.get("text"), 1000),
                "created_at": _text(record.get("createdAt"), 30),
                "reply_count": _int_or_none(post.get("replyCount")),
                "repost_count": _int_or_none(post.get("repostCount")),
                "like_count": _int_or_none(post.get("likeCount")),
            }
        )
    return results
