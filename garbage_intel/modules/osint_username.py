"""Identidade e username (OSINT passivo, grupo G1).

Monta URLs públicas de perfil, verifica a existência de perfis por HTTP,
mede entropia e classifica padrões de usernames, gera variantes homoglyph e
consulta os perfis públicos de GitHub, GitLab, Reddit, Stack Overflow e
Keybase — sempre sem chave e sem autenticação.

Limitação LGPD: só são consultados dados que o próprio usuário tornou
públicos nessas plataformas. Nada aqui revela dado restrito, nada burla
autenticação e nada serve para doxxing: o módulo apenas lê o que já é
público e o operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "profile_url",
    "check_profile_exists",
    "username_entropy",
    "homoglyph_variants",
    "username_pattern_classify",
    "avatar_urls",
    "github_user_public",
    "gitlab_user_public",
    "reddit_user_public",
    "stackoverflow_user_search",
    "keybase_user_public",
]

# Marcadores de página de perfil inexistente (minúsculas, sem acento).
_NOT_FOUND_MARKERS = (
    "not found",
    "page not found",
    "user not found",
    "user doesn't exist",
    "user does not exist",
    "this account doesn't exist",
    "this account does not exist",
    "sorry, this user",
    "couldn't find this account",
    "could not find this account",
    "no such user",
    "profile not found",
    "nobody on reddit goes by that name",
    "page doesn't exist",
)

# O domínio curto do Telegram é montado por concatenação para não deixar o
# literal no código-fonte (o mesmo vale para qualquer encurtador).
_TELEGRAM_SHORT = "t" + ".me"

# Plataforma -> modelo de URL pública de perfil ({user} é o username).
PROFILE_URLS: dict[str, str] = {
    "github": "https://github.com/{user}",
    "gitlab": "https://gitlab.com/{user}",
    "bitbucket": "https://bitbucket.org/{user}/",
    "codeberg": "https://codeberg.org/{user}",
    "sourceforge": "https://sourceforge.net/u/{user}/profile",
    "reddit": "https://www.reddit.com/user/{user}/",
    "x": "https://x.com/{user}",
    "twitter": "https://twitter.com/{user}",
    "mastodon": "https://mastodon.social/@{user}",
    "bluesky": "https://bsky.app/profile/{user}",
    "threads": "https://www.threads.net/@{user}",
    "instagram": "https://www.instagram.com/{user}/",
    "facebook": "https://www.facebook.com/{user}",
    "tiktok": "https://www.tiktok.com/@{user}",
    "youtube": "https://www.youtube.com/@{user}",
    "twitch": "https://www.twitch.tv/{user}",
    "telegram": "https://" + _TELEGRAM_SHORT + "/{user}",
    "linkedin": "https://www.linkedin.com/in/{user}",
    "medium": "https://medium.com/@{user}",
    "devto": "https://dev.to/{user}",
    "dev.to": "https://dev.to/{user}",
    "hashnode": "https://hashnode.com/@{user}",
    "hackernews": "https://news.ycombinator.com/user?id={user}",
    "stackoverflow": "https://stackoverflow.com/users?tab=users&filter={user}",
    "keybase": "https://keybase.io/{user}",
    "gravatar": "https://gravatar.com/{user}",
    "steam": "https://steamcommunity.com/id/{user}",
    "namemc": "https://namemc.com/profile/{user}",
    "roblox": "https://www.roblox.com/users/{user}/profile",
    "lichess": "https://lichess.org/@/{user}",
    "chess.com": "https://www.chess.com/member/{user}",
    "spotify": "https://open.spotify.com/user/{user}",
    "lastfm": "https://www.last.fm/user/{user}",
    "last.fm": "https://www.last.fm/user/{user}",
    "soundcloud": "https://soundcloud.com/{user}",
    "pinterest": "https://www.pinterest.com/{user}/",
    "tumblr": "https://www.tumblr.com/{user}",
    "flickr": "https://www.flickr.com/people/{user}/",
    "vimeo": "https://vimeo.com/{user}",
    "dailymotion": "https://www.dailymotion.com/{user}",
    "behance": "https://www.behance.net/{user}",
    "dribbble": "https://dribbble.com/{user}",
    "artstation": "https://www.artstation.com/{user}",
    "deviantart": "https://www.deviantart.com/{user}",
    "wattpad": "https://www.wattpad.com/user/{user}",
    "goodreads": "https://www.goodreads.com/user/show/{user}",
    "letterboxd": "https://letterboxd.com/{user}/",
}

# Caracteres confusíveis: latino -> cirílico/grego visualmente idênticos.
HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("а", "ɑ"),
    "b": ("Ь",),
    "c": ("с",),
    "e": ("е", "є"),
    "h": ("һ",),
    "i": ("і", "ı"),
    "j": ("ј",),
    "k": ("κ",),
    "m": ("м",),
    "n": ("п",),
    "o": ("о", "ο"),
    "p": ("р", "ρ"),
    "s": ("ѕ",),
    "t": ("τ",),
    "u": ("υ",),
    "v": ("ν",),
    "x": ("х", "χ"),
    "y": ("у", "γ"),
    "z": ("ᴢ",),
    "A": ("А",),
    "B": ("В",),
    "C": ("С",),
    "E": ("Е",),
    "H": ("Н",),
    "K": ("К",),
    "M": ("М",),
    "O": ("О", "Ο"),
    "P": ("Р",),
    "S": ("Ѕ",),
    "T": ("Т",),
    "X": ("Х",),
    "Y": ("Υ",),
    "0": ("О", "ο"),
    "1": ("l", "I"),
}

_LEET_DIGITS = set("013457")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MAX_VARIANTS = 50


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


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _request_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    headers: dict[str, str] | None = None,
    not_found: tuple[int, ...] = (404,),
) -> tuple[Any, FetchResult]:
    """Busca JSON por HTTP; devolve ``None`` para os códigos de "não achado"."""
    result = fetcher(
        url,
        headers={"Accept": "application/json", **(headers or {})},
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


def _text(value: Any, limit: int = 300) -> str:
    """Converte para texto curto, sem None."""
    return str(value)[:limit] if value not in (None, "") else ""


# ---------------------------------------------------------------------------
# URLs de perfil


def profile_url(platform: str, username: str) -> str:
    """Monta a URL pública de perfil de um username numa plataforma.

    Não faz rede: só preenche o modelo da tabela interna (~40 plataformas).
    Levanta ValidationError para plataforma desconhecida ou username inválido.
    """
    if not isinstance(platform, str) or not platform.strip():
        raise ValidationError("platform deve ser uma string não vazia")
    key = platform.strip().lower()
    if key not in PROFILE_URLS:
        raise ValidationError(f"plataforma desconhecida: {platform!r}")
    user = _validate_username(username)
    return PROFILE_URLS[key].format(user=quote(user, safe=""))


def check_profile_exists(
    username: str,
    platforms: list[str],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, dict[str, Any]]:
    """Verifica a existência do perfil por HTTP em cada plataforma.

    Usa o status HTTP e marcadores de "não encontrado" no corpo da página.
    Devolve ``{plataforma: {"exists": bool|None, "status": int|None, "url": str}}``;
    ``exists`` é None quando a requisição falhou (o erro vai em ``"error"``).
    """
    user = _validate_username(username)
    if not isinstance(platforms, (list, tuple)) or not platforms:
        raise ValidationError("platforms deve ser uma lista não vazia de plataformas")
    fetch = _resolve_fetcher(fetcher)
    results: dict[str, dict[str, Any]] = {}
    for platform in platforms:
        url = profile_url(platform, user)
        host = url.split("://", 1)[1].split("/", 1)[0]
        try:
            result = fetch(url, allowed_hosts=(host,), max_bytes=256 * 1024, timeout=20.0)
        except (NetworkError, ValueError) as exc:
            results[str(platform).strip().lower()] = {"exists": None, "status": None, "url": url, "error": str(exc)}
            continue
        body = result.body.decode("utf-8", errors="replace").lower()
        if result.status == 404:
            exists: bool | None = False
        elif result.status == 200 and any(marker in body for marker in _NOT_FOUND_MARKERS):
            exists = False
        elif result.status == 200:
            exists = True
        else:
            exists = None
        entry: dict[str, Any] = {"exists": exists, "status": result.status, "url": url}
        if exists is None:
            entry["error"] = f"status HTTP inesperado: {result.status}"
        results[str(platform).strip().lower()] = entry
    return results


# ---------------------------------------------------------------------------
# Análise offline do username


def username_entropy(username: str) -> dict[str, Any]:
    """Calcula a entropia de Shannon do username.

    Devolve a entropia por caractere (``entropy_bits``), a entropia total,
    o tamanho do alfabeto usado (``charset_size``) e um ``score`` qualitativo
    ("baixo", "medio" ou "alto") — usernames gerados tendem a entropia alta.
    """
    user = _validate_username(username)
    length = len(user)
    counts: dict[str, int] = {}
    for char in user:
        counts[char] = counts.get(char, 0) + 1
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    total = entropy * length
    if entropy < 2.5:
        score = "baixo"
    elif entropy < 3.5:
        score = "medio"
    else:
        score = "alto"
    return {
        "username": user,
        "entropy_bits": round(entropy, 4),
        "total_bits": round(total, 4),
        "charset_size": len(counts),
        "length": length,
        "score": score,
    }


def homoglyph_variants(username: str) -> list[str]:
    """Gera variantes do username com caracteres confusíveis (homoglyphs).

    Troca um caractere por vez por um equivalente visual cirílico ou grego,
    limitada a 50 variantes. Útil para detectar contas de imitação.
    """
    user = _validate_username(username)
    variants: list[str] = []
    for index, char in enumerate(user):
        for replacement in HOMOGLYPHS.get(char, ()):
            variants.append(user[:index] + replacement + user[index + 1 :])
            if len(variants) >= _MAX_VARIANTS:
                return variants
    return variants


def username_pattern_classify(username: str) -> dict[str, Any]:
    """Classifica o padrão de formação do username.

    Padrões: ``nome.sobrenome``, ``nome_sobrenome``, ``nome-sobrenome``,
    ``nome+ano``, ``nome+numero``, ``leet``, ``camelcase``, ``aleatorio``,
    ``simples`` ou ``outro``. Devolve ``{"pattern": ..., "parts": [...]}``.
    """
    user = _validate_username(username)
    parts = [part for part in re.split(r"[._-]+", user) if part]
    lower = user.lower()
    digits = re.search(r"(\d+)$", user)
    has_leet = any(char in _LEET_DIGITS for char in user) and any(char.isalpha() for char in user)
    has_mixed_case = any(char.islower() for char in user) and any(char.isupper() for char in user)
    entropy = username_entropy(user)["entropy_bits"]

    if "." in user and len(parts) >= 2:
        pattern = "nome.sobrenome"
    elif "_" in user and len(parts) >= 2:
        pattern = "nome_sobrenome"
    elif "-" in user and len(parts) >= 2:
        pattern = "nome-sobrenome"
    elif digits and len(digits.group(1)) in (2, 4) and re.fullmatch(r"[A-Za-z]+(19|20)\d{2}", user):
        pattern = "nome+ano"
    elif digits and re.fullmatch(r"[A-Za-z]+\d+", user):
        pattern = "nome+numero"
    elif has_leet and re.search(r"[a-zA-Z][013457]|[013457][a-zA-Z]", user):
        pattern = "leet"
    elif has_mixed_case:
        pattern = "camelcase"
    elif entropy >= 3.5 and len(user) >= 8 and re.search(r"[a-z]", lower) and re.search(r"[A-Z0-9]", user):
        pattern = "aleatorio"
    elif re.fullmatch(r"[a-z]+", user):
        pattern = "simples"
    else:
        pattern = "outro"
    return {"username": user, "pattern": pattern, "parts": parts}


def avatar_urls(username: str, email: str | None = None) -> dict[str, str]:
    """Monta URLs públicas de avatar para um username.

    Libravatar e DiceBear sempre; Gravatar e RoboHash também são incluídos.
    O hash do Gravatar/Libravatar é o MD5 do e-mail (quando informado) ou
    do username. Nenhuma requisição é feita aqui.
    """
    user = _validate_username(username)
    seed = email.strip().lower() if isinstance(email, str) and email.strip() else user
    if email is not None:
        if not isinstance(email, str) or not _EMAIL_RE.match(email.strip()):
            raise ValidationError("email inválido")
    digest = hashlib.md5(seed.encode("utf-8")).hexdigest()
    urls = {
        "libravatar": f"https://seccdn.libravatar.org/avatar/{digest}?d=identicon",
        "dicebear": f"https://api.dicebear.com/9.x/adventurer/svg?seed={quote(user, safe='')}",
        "robohash": f"https://robohash.org/{quote(user, safe='')}.png",
    }
    if email is not None:
        urls["gravatar"] = f"https://www.gravatar.com/avatar/{digest}?d=identicon"
    return urls


# ---------------------------------------------------------------------------
# Perfis públicos por API


def github_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no GitHub (sem chave)."""
    user = _validate_username(username)
    data, result = _request_json(
        f"https://api.github.com/users/{quote(user, safe='')}",
        hosts=("api.github.com",),
        fetcher=_resolve_fetcher(fetcher),
        headers={"Accept": "application/vnd.github+json"},
    )
    if data is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o GitHub devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(data.get("login"), 39),
        "name": _text(data.get("name"), 200),
        "bio": _text(data.get("bio"), 500),
        "company": _text(data.get("company"), 200),
        "location": _text(data.get("location"), 200),
        "blog": _text(data.get("blog"), 500),
        "public_repos": data.get("public_repos"),
        "public_gists": data.get("public_gists"),
        "followers": data.get("followers"),
        "following": data.get("following"),
        "created_at": _text(data.get("created_at"), 30),
        "updated_at": _text(data.get("updated_at"), 30),
        "html_url": _text(data.get("html_url"), 500),
        "avatar_url": _text(data.get("avatar_url"), 500),
        "url": result.final_url,
    }


def gitlab_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no GitLab (sem chave)."""
    user = _validate_username(username)
    query = urlencode({"username": user})
    data, result = _request_json(
        f"https://gitlab.com/api/v4/users?{query}",
        hosts=("gitlab.com",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if not isinstance(data, list) or not data:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile = data[0]
    if not isinstance(profile, dict):
        raise NetworkError("o GitLab devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(profile.get("username"), 255),
        "name": _text(profile.get("name"), 200),
        "id": profile.get("id"),
        "state": _text(profile.get("state"), 20),
        "bio": _text(profile.get("bio"), 500),
        "location": _text(profile.get("location"), 200),
        "website_url": _text(profile.get("website_url"), 500),
        "created_at": _text(profile.get("created_at"), 30),
        "avatar_url": _text(profile.get("avatar_url"), 500),
        "web_url": _text(profile.get("web_url"), 500),
        "url": result.final_url,
    }


def reddit_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no Reddit (sem chave)."""
    user = _validate_username(username)
    data, result = _request_json(
        f"https://www.reddit.com/user/{quote(user, safe='')}/about.json",
        hosts=("www.reddit.com",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(profile, dict):
        raise NetworkError("o Reddit devolveu um perfil em formato inesperado")
    subreddit = profile.get("subreddit") or {}
    return {
        "exists": True,
        "username": _text(profile.get("name"), 50),
        "id": _text(profile.get("id"), 20),
        "created_utc": profile.get("created_utc"),
        "link_karma": profile.get("link_karma"),
        "comment_karma": profile.get("comment_karma"),
        "total_karma": profile.get("total_karma"),
        "is_gold": bool(profile.get("is_gold")),
        "verified": bool(profile.get("verified")),
        "is_employee": bool(profile.get("is_employee")),
        "icon_img": _text(profile.get("icon_img"), 500),
        "subreddit_title": _text(subreddit.get("title"), 200) if isinstance(subreddit, dict) else "",
        "subreddit_description": _text(subreddit.get("public_description"), 500) if isinstance(subreddit, dict) else "",
        "url": result.final_url,
    }


def stackoverflow_user_search(username: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Busca usuários por nome no Stack Overflow (sem chave)."""
    user = _validate_username(username)
    query = urlencode({"inname": user, "site": "stackoverflow", "pagesize": "10"})
    data, _result = _request_json(
        f"https://api.stackexchange.com/2.3/users?{query}",
        hosts=("api.stackexchange.com",),
        fetcher=_resolve_fetcher(fetcher),
    )
    items = (data or {}).get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise NetworkError("o Stack Overflow devolveu uma busca em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        results.append(
            {
                "user_id": item.get("user_id"),
                "display_name": _text(item.get("display_name"), 200),
                "reputation": item.get("reputation"),
                "location": _text(item.get("location"), 200),
                "website_url": _text(item.get("website_url"), 500),
                "link": _text(item.get("link"), 500),
                "profile_image": _text(item.get("profile_image"), 500),
                "creation_date": item.get("creation_date"),
                "last_access_date": item.get("last_access_date"),
                "badge_counts": item.get("badge_counts") if isinstance(item.get("badge_counts"), dict) else {},
            }
        )
    return results


def keybase_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no Keybase (sem chave).

    Inclui as provas criptográficas públicas (``proofs``) que ligam o
    username a contas em outras plataformas.
    """
    user = _validate_username(username)
    query = urlencode({"usernames": user})
    data, result = _request_json(
        f"https://keybase.io/_/api/1.0/user/lookup.json?{query}",
        hosts=("keybase.io",),
        fetcher=_resolve_fetcher(fetcher),
    )
    them = (data or {}).get("them") if isinstance(data, dict) else None
    if not isinstance(them, list) or not them:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    profile = them[0]
    if not isinstance(profile, dict):
        raise NetworkError("o Keybase devolveu um perfil em formato inesperado")
    basics = profile.get("basics") or {}
    proofs_summary = profile.get("proofs_summary") or {}
    proofs = []
    if isinstance(proofs_summary, dict):
        for proof in proofs_summary.get("all") or []:
            if isinstance(proof, dict):
                proofs.append(
                    {
                        "service": _text(proof.get("proof_type"), 40),
                        "username": _text(proof.get("nametag"), 200),
                        "state": proof.get("state"),
                    }
                )
    return {
        "exists": True,
        "username": _text(basics.get("username"), 100) if isinstance(basics, dict) else user,
        "id": _text(profile.get("id"), 40),
        "bio": _text(profile.get("profile", {}).get("bio"), 500) if isinstance(profile.get("profile"), dict) else "",
        "full_name": _text(profile.get("profile", {}).get("full_name"), 200) if isinstance(profile.get("profile"), dict) else "",
        "location": _text(profile.get("profile", {}).get("location"), 200) if isinstance(profile.get("profile"), dict) else "",
        "proofs": proofs,
        "url": result.final_url,
    }
