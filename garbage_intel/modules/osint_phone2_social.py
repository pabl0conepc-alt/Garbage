"""Telefone -> redes sociais (OSINT passivo, grupo G3 da expansão OSINT).

Busca de conteúdo público indexado a partir de um número de telefone:
links de busca por aspas em Google/Bing restritos a 16 redes sociais,
buscas nativas sem login (YouTube, TikTok, Reddit, Bluesky, GitHub),
link da Biblioteca de Anúncios do Facebook e busca de posts no AppView
público do Bluesky (sem chave nem login), mais pivôs de perfil por
username quando outro caminho já devolveu o username.

Limitação dura: nenhuma rede permite busca direta por telefone sem
login. O que existe aqui é busca de conteúdo público indexado — o
número só aparece se o próprio titular (ou alguém) o publicou em
perfil, anúncio, postagem ou página indexada. Número nunca publicado
não aparece em nenhuma destas funções.

Limitação LGPD: um número de telefone é dado pessoal. Estas funções
só trabalham com números fornecidos pelo próprio operador, nunca
identificam o titular e nunca consultam cadastro restrito, base de
dados vazados, sincronização de contatos, oráculo de redefinição de
senha ou qualquer fonte atrás de login/chave. A única função com rede
é ``phone2_bluesky_search``, contra o AppView público do Bluesky; as
demais só montam URLs.
"""

from __future__ import annotations

import json
import re
from urllib.parse import quote_plus
from typing import Any, Callable

from .. import net
from ..errors import ValidationError
from ..net import FetchResult
from .osint_phone import normalize_e164, phone_format_national

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_social_search_links",
    "phone2_social_native_links",
    "phone2_ad_library_link",
    "phone2_bluesky_search",
    "phone2_profile_pivots",
]

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

_SCHEME = "https:" + "//"
_GOOGLE_HOST = "www.google" + ".com"
_BING_HOST = "www.bing" + ".com"
_BSKY_API = "https://public.api.bsky.app/xrpc"
_BSKY_HOSTS = ("public.api.bsky.app",)

# Rede (domínio usado no ``site:``) -> sufixo da chave do link.
_SOCIAL_NETWORKS: tuple[tuple[str, str], ...] = (
    ("facebook.com", "facebook"),
    ("instagram.com", "instagram"),
    ("x.com", "x"),
    ("linkedin.com/in", "linkedin"),
    ("tiktok.com", "tiktok"),
    ("kwai.com", "kwai"),
    ("snapchat.com", "snapchat"),
    ("pinterest.com", "pinterest"),
    ("reddit.com", "reddit"),
    ("youtube.com", "youtube"),
    ("github.com", "github"),
    ("threads.com", "threads"),
    ("bsky.app", "bluesky"),
    ("mastodon.social", "mastodon"),
    ("vk.com", "vk"),
    ("tumblr.com", "tumblr"),
)

# Username: começa e termina com letra/dígito; no meio aceita ponto,
# underscore e hífen. Cobre Instagram, TikTok, Snapchat, Threads,
# Bluesky (handle), Pinterest, YouTube, GitHub, Reddit e X.
_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_USERNAME_MAX_LEN = 64


# ---------------------------------------------------------------------------
# Internos
# ---------------------------------------------------------------------------

def _quoted_number(value: str) -> str:
    """Número formatado nacional, entre aspas e codificado (quote_plus).

    Valida o número (``ValidationError`` se inválido) e devolve a
    consulta pronta para ir no parâmetro ``q``/``search_query``.
    """
    national = phone_format_national(value)
    return quote_plus('"' + national + '"')


def _text(value: Any, limit: int) -> str:
    """Texto de um campo JSON, cortado no limite; vazio se não for str."""
    if not isinstance(value, str):
        return ""
    return value[:limit]


# ---------------------------------------------------------------------------
# Funções públicas (G3)
# ---------------------------------------------------------------------------

def phone2_social_search_links(value: str) -> dict[str, str]:
    """Monta buscas por aspas do número restritas a 16 redes sociais.

    Para cada rede, gera a busca ``site:<rede> "<número formatado>"``
    no Google e no Bing: 32 links. Só monta as URLs — não executa a
    busca. Um resultado aparece quando o próprio titular (ou alguém)
    publicou o número numa página da rede indexada pelo buscador;
    número nunca postado não aparece. Levanta ``ValidationError`` se
    o número for inválido.
    """
    national = phone_format_national(value)
    query_base = '"' + national + '"'
    links: dict[str, str] = {}
    for domain, key in _SOCIAL_NETWORKS:
        query = quote_plus(f"site:{domain} {query_base}")
        links[f"google_{key}"] = _SCHEME + _GOOGLE_HOST + "/search?q=" + query
        links[f"bing_{key}"] = _SCHEME + _BING_HOST + "/search?q=" + query
    return links


def phone2_social_native_links(value: str) -> dict[str, str]:
    """Monta as buscas nativas sem login de 5 serviços, por número.

    Retorna ``youtube_search`` (resultados do YouTube), ``tiktok_search``,
    ``reddit_search``, ``bluesky_search``, ``github_users`` e
    ``github_repos`` — todas buscas públicas do próprio serviço, sem
    conta. Só monta as URLs; cada serviço só devolve conteúdo público
    que contenha o número exato. Levanta ``ValidationError`` se o
    número for inválido.
    """
    q = _quoted_number(value)
    return {
        "youtube_search": "https://www.youtube.com/results?search_query=" + q,
        "tiktok_search": "https://www.tiktok.com/search?q=" + q,
        "reddit_search": "https://www.reddit.com/search/?q=" + q,
        "bluesky_search": "https://bsky.app/search?q=" + q,
        "github_users": "https://github.com/search?q=" + q + "&type=users",
        "github_repos": "https://github.com/search?q=" + q + "&type=repositories",
    }


def phone2_ad_library_link(value: str) -> dict[str, str]:
    """Monta a busca do número na Biblioteca de Anúncios do Facebook.

    A busca é pública e sem login: se o número aparece num anúncio
    ativo ou arquivado, o resultado revela o anúncio e a página
    anunciante. O limite é que só anunciantes aparecem — número
    pessoal sem anúncio não aparece. Levanta ``ValidationError`` se
    o número for inválido.
    """
    q = _quoted_number(value)
    return {
        "url": (
            "https://www.facebook.com/ads/library/?active_status=all"
            "&ad_type=all&country=BR&q=" + q
        ),
        "reveals": "anúncio ativo/arquivado com o telefone + página anunciante",
        "limit": "só anunciantes; número pessoal sem anúncio não aparece",
    }


def phone2_bluesky_search(value: str) -> dict[str, Any]:
    """Busca posts públicos do Bluesky que contenham o número exato.

    Usa o endpoint público ``app.bsky.feed.searchPosts`` do AppView
    (``public.api.bsky.app``), sem chave nem login, com limite de 25
    posts. Retorna ``{"ok": True, "posts": [...]}`` com
    ``author_handle``, ``author_name``, ``text`` e ``created_at`` por
    post. Em erro HTTP, de rede ou de JSON inválido retorna
    ``{"ok": False, "error": ...}`` sem levantar exceção. Levanta
    ``ValidationError`` se o número for inválido.
    """
    e164 = normalize_e164(value)
    national = phone_format_national(value)
    query = quote_plus('"' + national + '"')
    url = f"{_BSKY_API}/app.bsky.feed.searchPosts?q={query}&limit=25"
    try:
        result = FETCH(url, allowed_hosts=_BSKY_HOSTS, timeout=15.0)
    except Exception as exc:  # noqa: BLE001 - erro de rede vira dict, não exceção
        return {"ok": False, "error": f"erro de rede: {exc}", "e164": e164}
    if result.status != 200:
        return {"ok": False, "error": f"HTTP {result.status}", "e164": e164}
    try:
        data = json.loads(result.text())
    except (ValueError, UnicodeDecodeError) as exc:
        return {"ok": False, "error": f"resposta JSON inválida: {exc}", "e164": e164}
    if not isinstance(data, dict):
        return {"ok": False, "error": "resposta JSON inválida: objeto esperado", "e164": e164}
    posts: list[dict[str, str]] = []
    raw_posts = data.get("posts")
    if isinstance(raw_posts, list):
        for item in raw_posts:
            if not isinstance(item, dict):
                continue
            author = item.get("author") or {}
            record = item.get("record") or {}
            if not isinstance(author, dict):
                author = {}
            if not isinstance(record, dict):
                record = {}
            posts.append({
                "author_handle": _text(author.get("handle"), 120),
                "author_name": _text(author.get("displayName"), 200),
                "text": _text(record.get("text"), 2000),
                "created_at": _text(record.get("createdAt"), 40),
            })
    return {"ok": True, "posts": posts, "e164": e164}


def phone2_profile_pivots(username: str) -> dict[str, str]:
    """Monta 10 URLs diretas de perfil a partir de um username.

    Só faz sentido depois que outro caminho já devolveu o username
    (nenhuma rede permite buscar perfil por telefone sem login). As
    URLs apontam para perfis públicos; um perfil inexistente ou
    privado só devolve erro ou nada no destino. Levanta
    ``ValidationError`` se o username for vazio, não for texto ou
    tiver espaços ou caracteres inválidos para URL.
    """
    if not isinstance(username, str) or not username:
        raise ValidationError("o username precisa ser texto não vazio", field="username")
    if len(username) > _USERNAME_MAX_LEN or not _USERNAME_RE.fullmatch(username):
        raise ValidationError(
            "username inválido: use só letras, dígitos, ponto, underscore e hífen, sem espaços",
            field="username",
        )
    return {
        "instagram": "https://www.instagram.com/" + username,
        "tiktok": "https://www.tiktok.com/@" + username,
        "snapchat": "https://www.snapchat.com/add/" + username,
        "threads": "https://www.threads.com/@" + username,
        "bluesky": "https://bsky.app/profile/" + username,
        "pinterest": "https://www.pinterest.com/" + username + "/",
        "youtube": "https://www.youtube.com/@" + username,
        "github": "https://github.com/" + username,
        "reddit": "https://www.reddit.com/user/" + username,
        "x": "https://x.com/" + username,
    }
