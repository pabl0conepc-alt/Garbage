"""Perfil social e identidade (OSINT passivo, lote A02, grupo A).

Análise de bios e perfis públicos de redes sociais: extração de links,
menções, localização e pronomes declarados; estimativas de criação,
engajamento, frequência e última atividade a partir de dados públicos;
detecção de avatar padrão, selo de verificação e sinais de bot, inatividade
ou suspensão; comparação de avatares por hash perceptual; risco de
impersonificação e candidatos a clone; consistência entre plataformas;
parse de Open Graph, JSON-LD e microformatos h-card; e consulta aos perfis
públicos de Mastodon, Bluesky, Lemmy, PeerTube, Codeberg, SourceHut e npm —
sempre sem chave e sem autenticação.

Limitação LGPD: só são usados dados que o próprio usuário tornou públicos
(bios, posts e páginas públicas). Nada aqui revela dado restrito, nada
burla autenticação e nada serve para doxxing: o módulo apenas lê o que já
é público e o operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import difflib
import hashlib
import html as html_lib
import json
import math
import re
import struct
import unicodedata
import zlib
from datetime import datetime, timezone
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlencode, urljoin, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from ..offline_common import clean_text

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "profile_bio_parse",
    "profile_bio_emoji_decode",
    "profile_bio_location_extract",
    "profile_bio_pronouns_detect",
    "profile_creation_estimate",
    "profile_follower_ratio",
    "profile_engagement_estimate",
    "profile_post_frequency",
    "profile_last_active_estimate",
    "profile_verified_badge_detect",
    "profile_default_avatar_detect",
    "profile_avatar_compare",
    "profile_impersonation_risk",
    "profile_clone_candidates",
    "profile_consistency_score",
    "profile_name_history",
    "profile_display_name_variants",
    "profile_link_in_bio_resolve",
    "profile_website_reachability",
    "profile_social_links_extract",
    "profile_language_detect",
    "profile_location_history",
    "profile_interests_extract",
    "profile_hashtag_profile",
    "profile_mention_graph",
    "profile_followers_overlap",
    "profile_bot_signals",
    "profile_inactive_signals",
    "profile_suspension_signals",
    "profile_cross_post_detect",
    "profile_content_language_mix",
    "profile_first_post_date",
    "profile_archive_search_urls",
    "profile_open_graph_parse",
    "profile_json_ld_extract",
    "profile_microformats_parse",
    "profile_contact_page_find",
    "mastodon_user_public",
    "bluesky_user_public",
    "lemmy_user_public",
    "peertube_user_public",
    "codeberg_user_public",
    "sourcehut_user_public",
    "npm_author_public",
]

_URL_RE = re.compile(r"https?://[^\s<>\")\]]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@([A-Za-z0-9._-]{1,64})")
_HASHTAG_RE = re.compile(r"#([A-Za-z0-9_À-ÿ]{1,100})")
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_HANDLE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_MAX_TEXT = 20000
_MAX_POSTS = 10000

# Épocas dos snowflakes (milissegundos desde o Unix epoch).
_SNOWFLAKE_EPOCHS = {
    "twitter": 1288834974657,
    "x": 1288834974657,
    "discord": 1420070400000,
}

# Emojis comuns com nome em PT-BR (o resto usa o nome Unicode).
_EMOJI_NAMES: dict[str, str] = {
    "📍": "localização",
    "📌": "alfinete",
    "❤️": "coração vermelho",
    "💙": "coração azul",
    "💚": "coração verde",
    "💛": "coração amarelo",
    "🖤": "coração preto",
    "🤍": "coração branco",
    "🔥": "fogo",
    "✨": "brilho",
    "⭐": "estrela",
    "🌟": "estrela brilhante",
    "💻": "computador",
    "⌨️": "teclado",
    "🐧": "pinguim",
    "🐍": "cobra",
    "🎮": "videogame",
    "🎵": "música",
    "🎧": "fone de ouvido",
    "📚": "livros",
    "✈️": "avião",
    "🌍": "globo terrestre",
    "🇧🇷": "bandeira do Brasil",
    "🏳️‍🌈": "bandeira arco-íris",
    "😂": "rosto chorando de rir",
    "😊": "rosto sorrindo",
    "😎": "rosto com óculos de sol",
    "🤓": "rosto nerd",
    "💡": "lâmpada",
    "🔒": "cadeado",
    "🔓": "cadeado aberto",
    "🛡️": "escudo",
    "⚠️": "aviso",
    "✅": "marca de seleção",
    "❌": "xis",
    "📷": "câmera",
    "🎬": "cinema",
    "⚽": "futebol",
    "🏆": "troféu",
    "☕": "café",
    "🍕": "pizza",
    "🚀": "foguete",
    "💰": "dinheiro",
    "📧": "e-mail",
    "🔗": "link",
    "👋": "mão acenando",
    "🙏": "mãos juntas",
    "💪": "músculo",
    "🎓": "capelo de formatura",
    "👨‍💻": "homem programando",
    "👩‍💻": "mulher programando",
    "🧑‍💻": "pessoa programando",
}

_PRONOUN_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bele\s*/\s*dele\b", "ele/dele"),
    (r"\bela\s*/\s*dela\b", "ela/dela"),
    (r"\belu\s*/\s*delu\b", "elu/delu"),
    (r"\bile\s*/\s*dile\b", "ile/dile"),
    (r"\bele\s*/\s*elu\b", "ele/elu"),
    (r"\bela\s*/\s*elu\b", "ela/elu"),
    (r"\bthey\s*/\s*them\b", "they/them"),
    (r"\bhe\s*/\s*him\b", "he/him"),
    (r"\bshe\s*/\s*her\b", "she/her"),
    (r"\bhe\s*/\s*they\b", "he/they"),
    (r"\bshe\s*/\s*they\b", "she/they"),
    (r"\bqualquer pronome\b", "qualquer pronome"),
    (r"\btodos os pronomes\b", "qualquer pronome"),
    (r"\bany pronouns\b", "qualquer pronome"),
)

_STOPWORDS: dict[str, tuple[str, ...]] = {
    "pt": ("o", "a", "de", "que", "em", "do", "da", "para", "com", "não", "uma", "os", "as", "é", "se", "por", "mais", "mas", "como", "ao", "ele", "das", "dos", "eu", "sou", "meu", "minha"),
    "en": ("the", "of", "and", "to", "in", "is", "for", "that", "with", "you", "this", "not", "are", "from", "have", "was", "but", "they", "his", "her"),
    "es": ("el", "la", "de", "que", "en", "los", "las", "una", "con", "por", "para", "su", "es", "lo", "como", "más", "pero", "sus", "este", "yo"),
    "fr": ("le", "la", "de", "les", "des", "et", "est", "une", "dans", "que", "du", "il", "au", "pour", "sur", "plus", "pas", "je", "mon"),
    "de": ("der", "die", "und", "den", "von", "zu", "das", "mit", "sich", "des", "auf", "für", "ist", "im", "dem", "ein", "eine", "ich", "nicht"),
    "it": ("di", "che", "il", "la", "per", "una", "sono", "con", "non", "le", "da", "si", "questo", "ma", "come", "io", "mio", "della", "nella"),
}

_INTEREST_KEYWORDS: dict[str, tuple[str, ...]] = {
    "tecnologia": ("python", "linux", "código", "codigo", "programar", "programação", "programacao", "dev", "software", "segurança", "seguranca", "hacking", "computador", "rust", "javascript", "cybersecurity", "osint"),
    "games": ("minecraft", "jogo", "jogos", "gamer", "xbox", "playstation", "roblox", "fortnite", "steam", "rpg", "zelda", "mario"),
    "música": ("música", "musica", "rock", "pop", "banda", "show", "spotify", "violão", "violao", "guitarra", "metal", "rap", "samba"),
    "esportes": ("futebol", "basquete", "corrida", "academia", "treino", "surf", "vôlei", "volei", "natação", "natacao", "ciclismo"),
    "livros": ("livro", "livros", "leitura", "autor", "romance", "ficção", "ficcao", "poesia", "biblioteca"),
    "filmes": ("filme", "filmes", "cinema", "série", "serie", "netflix", "documentário", "documentario", "anime", "mangá", "manga"),
    "fotografia": ("foto", "fotos", "câmera", "camera", "fotografia", "fotógrafo", "fotografo", "retrato"),
    "culinária": ("receita", "receitas", "cozinha", "chef", "culinária", "culinaria", "gastronomia", "café", "cafe"),
    "viagem": ("viagem", "viagens", "viajar", "mochilão", "mochilao", "turismo", "praia", "trilha"),
    "arte": ("desenho", "arte", "pintura", "ilustração", "ilustracao", "design", "grafite", "escultura"),
}

_SOCIAL_DOMAINS: dict[str, str] = {
    "github.com": "github",
    "gitlab.com": "gitlab",
    "codeberg.org": "codeberg",
    "x.com": "x",
    "twitter.com": "twitter",
    "instagram.com": "instagram",
    "linkedin.com": "linkedin",
    "youtube.com": "youtube",
    "youtu.be": "youtube",
    "twitch.tv": "twitch",
    "tiktok.com": "tiktok",
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "reddit.com": "reddit",
    "medium.com": "medium",
    "dev.to": "devto",
    "stackoverflow.com": "stackoverflow",
    "steamcommunity.com": "steam",
    "soundcloud.com": "soundcloud",
    "spotify.com": "spotify",
    "open.spotify.com": "spotify",
    "pinterest.com": "pinterest",
    "tumblr.com": "tumblr",
    "flickr.com": "flickr",
    "vimeo.com": "vimeo",
    "behance.net": "behance",
    "dribbble.com": "dribbble",
    "mastodon.social": "mastodon",
    "bsky.app": "bluesky",
    "threads.net": "threads",
    "telegram.me": "telegram",
    "t.me": "telegram",
    "discord.gg": "discord",
    "discord.com": "discord",
    "keybase.io": "keybase",
    "last.fm": "lastfm",
    "goodreads.com": "goodreads",
    "letterboxd.com": "letterboxd",
}

_DEFAULT_AVATAR_MARKERS = (
    "default_profile",
    "default-avatar",
    "default_avatar",
    "avatar/default",
    "identicon",
    "mystery-man",
    "mystery_man",
    "silhouette",
    "d=mm",
    "d=blank",
    "d=retro",
    "default.png",
    "no-avatar",
    "noavatar",
    "placeholder-avatar",
    "empty-avatar",
)

_SUSPENSION_MARKERS = (
    "account suspended",
    "conta suspensa",
    "this account has been suspended",
    "suspended account",
    "account has been banned",
    "conta banida",
    "conta foi banida",
    "user is banned",
    "profile unavailable",
    "perfil indisponível",
    "account disabled",
    "conta desativada",
    "this account doesn't exist",
    "this account does not exist",
    "conta não existe",
    "violated the terms",
    "violou os termos",
)

_VERIFIED_MARKERS = (
    "verified",
    "verificado",
    "checkmark",
    "badge-verified",
    "verified-badge",
    "is-verified",
    '"verified":true',
    "'verified':true",
)

_PROFILE_URL_TEMPLATES: dict[str, str] = {
    "github": "https://github.com/{user}",
    "x": "https://x.com/{user}",
    "twitter": "https://twitter.com/{user}",
    "instagram": "https://www.instagram.com/{user}/",
    "reddit": "https://www.reddit.com/user/{user}/",
    "youtube": "https://www.youtube.com/@{user}",
    "twitch": "https://www.twitch.tv/{user}",
    "tiktok": "https://www.tiktok.com/@{user}",
    "linkedin": "https://www.linkedin.com/in/{user}",
    "medium": "https://medium.com/@{user}",
    "devto": "https://dev.to/{user}",
    "gitlab": "https://gitlab.com/{user}",
    "mastodon": "https://mastodon.social/@{user}",
    "bluesky": "https://bsky.app/profile/{user}",
    "threads": "https://www.threads.net/@{user}",
    "facebook": "https://www.facebook.com/{user}",
}


# ---------------------------------------------------------------------------
# Validação e utilidades internas


def _validate_text(value: Any, name: str, *, max_len: int = _MAX_TEXT) -> str:
    """Valida uma string de texto; devolve o texto limpo."""
    if not isinstance(value, str):
        raise ValidationError(f"{name} deve ser uma string")
    text = clean_text(value, max_len + 1)
    if len(value) > max_len:
        raise ValidationError(f"{name} excede {max_len} caracteres")
    return text


def _validate_username(value: Any) -> str:
    """Valida e normaliza um username."""
    if not isinstance(value, str):
        raise ValidationError("username deve ser uma string")
    user = value.strip().lstrip("@")
    if not user or not _USERNAME_RE.match(user):
        raise ValidationError("username inválido: use só letras, dígitos, ponto, hífen e sublinhado (até 64 caracteres)")
    return user


def _validate_url(value: Any, name: str = "url") -> str:
    """Valida uma URL http(s) e devolve a URL sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    url = value.strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationError(f"{name} deve ser uma URL http(s) válida")
    return url


def _host_of(url: str) -> str:
    """Devolve o host de uma URL já validada."""
    return urlsplit(url).hostname or ""


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _text(value: Any, limit: int = 300) -> str:
    """Converte para texto curto, sem None."""
    return str(value)[:limit] if value not in (None, "") else ""


def _parse_date(value: Any) -> datetime | None:
    """Converte ISO 8601, unix (s ou ms) ou datetime em datetime UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e12:  # milissegundos
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            return _parse_date(int(text))
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _iso(value: Any) -> str | None:
    """Data normalizada em ISO 8601 (UTC) ou None."""
    parsed = _parse_date(value)
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if parsed else None


def _post_date(post: Any) -> datetime | None:
    """Extrai a data de um post (dict com created_at/date/timestamp ou string)."""
    if isinstance(post, str):
        return _parse_date(post)
    if isinstance(post, dict):
        for key in ("created_at", "date", "timestamp", "published_at", "created"):
            if key in post:
                return _parse_date(post[key])
    return None


def _post_text(post: Any) -> str:
    """Extrai o texto de um post (dict com text/content/body ou string)."""
    if isinstance(post, str):
        return post
    if isinstance(post, dict):
        for key in ("text", "content", "body", "title"):
            if isinstance(post.get(key), str):
                return post[key]
    return ""


def _validate_posts(posts: Any, name: str = "posts") -> list[Any]:
    """Valida uma lista de posts (dicts ou strings ISO)."""
    if not isinstance(posts, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista")
    if len(posts) > _MAX_POSTS:
        raise ValidationError(f"{name} excede {_MAX_POSTS} itens")
    return list(posts)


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


def _similarity(left: str, right: str) -> float:
    """Similaridade 0..1 entre duas strings (SequenceMatcher, sem case)."""
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return round(difflib.SequenceMatcher(None, left.lower(), right.lower()).ratio(), 4)


def _word_counts(text: str) -> dict[str, int]:
    """Conta palavras minúsculas (só letras) de um texto."""
    counts: dict[str, int] = {}
    for word in re.findall(r"[a-zà-ÿ]+", text.lower()):
        counts[word] = counts.get(word, 0) + 1
    return counts


def _detect_language_counts(text: str) -> dict[str, int]:
    """Pontuação por idioma a partir de stopwords; devolve {idioma: pontos}."""
    counts = _word_counts(text)
    scores: dict[str, int] = {}
    for lang, words in _STOPWORDS.items():
        scores[lang] = sum(counts.get(word, 0) for word in words)
    return scores


# ---------------------------------------------------------------------------
# Bio e perfil (offline)


def profile_bio_location_extract(bio: str) -> dict[str, Any]:
    """Extrai a localização declarada numa bio.

    Procura o pin 📍, expressões como "mora em X", "de X" ou "baseado em X"
    e o padrão "Cidade, UF/País". Devolve ``{"location", "confidence", "source"}``;
    ``location`` é None quando nada for encontrado.
    """
    text = _validate_text(bio, "bio", max_len=5000)
    pin = re.search(r"📍\s*([^\n|•·;]{1,80})", text)
    if pin:
        location = pin.group(1).strip(" -–—")
        if location:
            return {"location": location, "confidence": "alta", "source": "pin"}
    patterns = (
        r"(?:mora(?:ndo)?|vive|reside|basead[oa]|localizad[oa])\s+(?:em|no|na)\s+([A-ZÀ-Ú][^\n|•·;]{1,80})",
        r"(?:de|from|lives in|based in|location:?|localização:?)\s+([A-ZÀ-Ú][^\n|•·;]{1,80})",
    )
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            location = match.group(1).strip(" -–—")
            if location and len(location) >= 2:
                return {"location": location, "confidence": "media", "source": "expressao"}
    city_state = re.search(r"\b([A-ZÀ-Ú][A-Za-zÀ-ÿ' -]{2,40}),\s*([A-Z]{2}|[A-ZÀ-Ú][A-Za-zÀ-ÿ]{2,40})\b", text)
    if city_state:
        location = f"{city_state.group(1).strip()}, {city_state.group(2).strip()}"
        return {"location": location, "confidence": "baixa", "source": "cidade-estado"}
    return {"location": None, "confidence": "nenhuma", "source": None}


def profile_bio_parse(bio: str) -> dict[str, Any]:
    """Extrai links, e-mails, localização e menções da bio.

    Devolve links (URLs), e-mails, menções (@usuario), hashtags, a
    localização declarada e contagens. Só lê o texto informado: não faz rede.
    """
    text = _validate_text(bio, "bio", max_len=5000)
    links = sorted(set(_URL_RE.findall(text)))
    emails = sorted(set(_EMAIL_RE.findall(text)))
    mentions = sorted(set(_MENTION_RE.findall(text)))
    hashtags = sorted(set(tag.lower() for tag in _HASHTAG_RE.findall(text)))
    location = profile_bio_location_extract(text)
    words = text.split()
    return {
        "bio": text,
        "links": links,
        "emails": emails,
        "mentions": mentions,
        "hashtags": hashtags,
        "location": location["location"],
        "location_confidence": location["confidence"],
        "length": len(text),
        "word_count": len(words),
    }


def profile_bio_emoji_decode(bio: str) -> dict[str, Any]:
    """Converte os emojis da bio em texto.

    Cada emoji vira ``[nome em PT-BR]`` no texto decodificado; nomes
    desconhecidos usam o nome Unicode. Devolve o texto decodificado e a
    lista de emojis encontrados com contagem.
    """
    text = _validate_text(bio, "bio", max_len=5000)
    found: dict[str, dict[str, Any]] = {}
    decoded_parts: list[str] = []
    i = 0
    while i < len(text):
        matched = None
        # Emojis compostos (ZWJ / modificadores) são os mais longos primeiro.
        for size in (7, 5, 4, 3, 2, 1):
            chunk = text[i : i + size]
            if chunk in _EMOJI_NAMES:
                matched = chunk
                break
            if size == 1 and len(chunk) == 1 and ord(chunk) > 0x2000 and unicodedata.name(chunk, None):
                matched = chunk
                break
        if matched is None:
            decoded_parts.append(text[i])
            i += 1
            continue
        name = _EMOJI_NAMES.get(matched)
        if name is None:
            raw_name = unicodedata.name(matched, "emoji") or "emoji"
            name = raw_name.lower().replace(" ", "_")
        entry = found.setdefault(matched, {"emoji": matched, "name": name, "count": 0})
        entry["count"] += 1
        decoded_parts.append(f"[{name}]")
        i += len(matched)
    return {
        "bio": text,
        "decoded": "".join(decoded_parts),
        "emojis": sorted(found.values(), key=lambda item: (-item["count"], item["emoji"])),
        "emoji_count": sum(item["count"] for item in found.values()),
    }


def profile_bio_pronouns_detect(bio: str) -> dict[str, Any]:
    """Detecta pronomes declarados na bio.

    Reconhece pares como "ele/dele", "ela/dela", "elu/delu", "they/them" e
    "qualquer pronome". Devolve a lista de pronomes e os trechos crus.
    """
    text = _validate_text(bio, "bio", max_len=5000)
    lower = text.lower()
    pronouns: list[str] = []
    raw: list[str] = []
    for pattern, label in _PRONOUN_PATTERNS:
        match = re.search(pattern, lower)
        if match and label not in pronouns:
            pronouns.append(label)
            raw.append(match.group(0))
    return {"pronouns": pronouns, "raw": raw, "found": bool(pronouns)}


def profile_creation_estimate(
    snowflake_id: Any = None,
    platform: str | None = None,
    first_post: Any = None,
    created_at: Any = None,
    account_number: Any = None,
) -> dict[str, Any]:
    """Estima a criação da conta a partir de ID, nº de conta ou primeiro post.

    Decodifica snowflakes do Twitter/X e do Discord (o ID carrega o
    instante de criação), usa ``created_at`` quando informado e o primeiro
    post público como limite superior (a conta existia antes dele).
    Levanta ValidationError sem nenhuma evidência.
    """
    estimates: list[dict[str, Any]] = []
    notes: list[str] = []
    if snowflake_id is not None:
        if platform is None:
            raise ValidationError("platform é obrigatório com snowflake_id (twitter/x ou discord)")
        key = str(platform).strip().lower()
        if key not in _SNOWFLAKE_EPOCHS:
            raise ValidationError(f"plataforma sem snowflake conhecido: {platform!r}")
        try:
            snowflake = int(str(snowflake_id).strip())
        except (TypeError, ValueError) as exc:
            raise ValidationError("snowflake_id deve ser um número inteiro") from exc
        if snowflake <= 0:
            raise ValidationError("snowflake_id deve ser positivo")
        millis = (snowflake >> 22) + _SNOWFLAKE_EPOCHS[key]
        date = _iso(millis / 1000.0)
        estimates.append({"basis": "snowflake", "platform": key, "date": date, "exact": True})
    direct = _iso(created_at)
    if direct:
        estimates.append({"basis": "created_at", "date": direct, "exact": True})
    first = _iso(first_post)
    if first:
        estimates.append({"basis": "first_post", "date": first, "exact": False})
        notes.append("o primeiro post é um limite superior: a conta foi criada antes dele")
    if account_number is not None:
        try:
            number = int(account_number)
        except (TypeError, ValueError) as exc:
            raise ValidationError("account_number deve ser um número inteiro") from exc
        if number < 0:
            raise ValidationError("account_number não pode ser negativo")
        estimates.append({"basis": "account_number", "date": None, "exact": False})
        notes.append("o número de conta só ordena contas (menor = mais antiga); não dá uma data")
    if not estimates:
        raise ValidationError("informe snowflake_id, created_at, first_post ou account_number")
    dated = [item["date"] for item in estimates if item["date"]]
    return {
        "estimates": estimates,
        "earliest": min(dated) if dated else None,
        "latest": max(dated) if dated else None,
        "notes": notes,
    }


def profile_follower_ratio(followers: int, following: int) -> dict[str, Any]:
    """Calcula a razão seguidores/seguindo do perfil.

    Razão alta sugere perfil influente; razão baixa sugere conta que segue
    muito mais do que é seguida. Com ``following`` zero a razão é None.
    """
    for name, value in (("followers", followers), ("following", following)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"{name} deve ser um inteiro não negativo")
    ratio = round(followers / following, 4) if following else None
    if ratio is None:
        classification = "sem seguidos"
    elif ratio >= 10:
        classification = "muito influente"
    elif ratio >= 2:
        classification = "influente"
    elif ratio >= 0.5:
        classification = "equilibrado"
    elif ratio >= 0.1:
        classification = "segue mais do que é seguido"
    else:
        classification = "segue muito mais do que é seguido"
    return {
        "followers": followers,
        "following": following,
        "ratio": ratio,
        "classification": classification,
    }


def profile_engagement_estimate(posts: list[Any], followers: int | None = None) -> dict[str, Any]:
    """Estima o engajamento a partir de posts públicos.

    Cada post pode ter ``likes``, ``comments``, ``shares`` e ``views``.
    Com ``followers`` informado, calcula a taxa de engajamento por post.
    """
    items = _validate_posts(posts)
    if followers is not None and (isinstance(followers, bool) or not isinstance(followers, int) or followers < 0):
        raise ValidationError("followers deve ser um inteiro não negativo")
    totals = {"likes": 0, "comments": 0, "shares": 0, "views": 0}
    for post in items:
        if not isinstance(post, dict):
            raise ValidationError("cada post deve ser um dict com contagens")
        for key in totals:
            value = post.get(key, 0)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise ValidationError(f"post.{key} deve ser um número não negativo")
            totals[key] += value
    count = len(items)
    interactions = totals["likes"] + totals["comments"] + totals["shares"]
    avg_interactions = round(interactions / count, 2) if count else 0.0
    rate = round(interactions / count / followers * 100, 4) if count and followers else None
    if rate is None:
        classification = "sem base (followers não informado)"
    elif rate >= 5:
        classification = "muito alto"
    elif rate >= 2:
        classification = "alto"
    elif rate >= 0.5:
        classification = "medio"
    else:
        classification = "baixo"
    return {
        "posts": count,
        "followers": followers,
        "totals": totals,
        "avg_likes": round(totals["likes"] / count, 2) if count else 0.0,
        "avg_comments": round(totals["comments"] / count, 2) if count else 0.0,
        "avg_shares": round(totals["shares"] / count, 2) if count else 0.0,
        "avg_interactions_per_post": avg_interactions,
        "engagement_rate_percent": rate,
        "classification": classification,
    }


def profile_post_frequency(posts: list[Any]) -> dict[str, Any]:
    """Calcula a frequência média de posts do perfil.

    Aceita posts como dicts com data ou strings ISO. Devolve posts por dia
    e por semana no intervalo entre o primeiro e o último post, além do
    intervalo médio entre posts. Com menos de 2 posts datados não há base.
    """
    items = _validate_posts(posts)
    dates = sorted(date for date in (_post_date(post) for post in items) if date)
    if len(dates) < 2:
        return {
            "posts": len(items),
            "dated_posts": len(dates),
            "posts_per_day": None,
            "posts_per_week": None,
            "avg_gap_days": None,
            "first_post": _iso(dates[0]) if dates else None,
            "last_post": _iso(dates[-1]) if dates else None,
            "note": "menos de 2 posts com data: frequência sem base",
        }
    span_days = (dates[-1] - dates[0]).total_seconds() / 86400.0
    span_days = max(span_days, 1 / 86400.0)
    gaps = [(dates[i + 1] - dates[i]).total_seconds() / 86400.0 for i in range(len(dates) - 1)]
    return {
        "posts": len(items),
        "dated_posts": len(dates),
        "posts_per_day": round(len(dates) / span_days, 4),
        "posts_per_week": round(len(dates) / span_days * 7, 4),
        "avg_gap_days": round(sum(gaps) / len(gaps), 4),
        "first_post": _iso(dates[0]),
        "last_post": _iso(dates[-1]),
        "note": None,
    }


def profile_last_active_estimate(posts: list[Any], as_of: Any = None) -> dict[str, Any]:
    """Estima a última atividade a partir de posts públicos.

    Devolve a data do post mais recente e há quantos dias ela ocorreu em
    relação a ``as_of`` (padrão: agora, em UTC).
    """
    items = _validate_posts(posts)
    dates = sorted(date for date in (_post_date(post) for post in items) if date)
    reference = _parse_date(as_of) or datetime.now(timezone.utc)
    if not dates:
        return {"last_active": None, "days_since": None, "status": "sem posts datados"}
    last = dates[-1]
    days = (reference - last).total_seconds() / 86400.0
    days_int = max(0, int(days))
    if days_int <= 7:
        status = "ativo recentemente"
    elif days_int <= 30:
        status = "ativo no último mês"
    elif days_int <= 180:
        status = "pouco ativo"
    else:
        status = "inativo há meses"
    return {
        "last_active": _iso(last),
        "days_since": days_int,
        "status": status,
        "posts": len(items),
    }


def profile_verified_badge_detect(page: Any) -> dict[str, Any]:
    """Detecta selo de verificação no perfil público.

    Aceita um dict de perfil (chave ``verified``/``is_verified``) ou o HTML
    da página pública, onde procura marcadores de verificação.
    """
    if isinstance(page, dict):
        verified = bool(page.get("verified") or page.get("is_verified"))
        return {"verified": verified, "evidence": ["campo verified do perfil"] if verified else []}
    text = _validate_text(page, "page")
    lower = text.lower()
    evidence = [marker for marker in _VERIFIED_MARKERS if marker in lower]
    return {"verified": bool(evidence), "evidence": evidence}


def profile_default_avatar_detect(avatar_url: Any = None, page: Any = None) -> dict[str, Any]:
    """Detecta avatar padrão (sem foto personalizada).

    Procura marcadores de avatar padrão na URL do avatar ou no HTML da
    página pública. Pelo menos um dos dois deve ser informado.
    """
    if avatar_url is None and page is None:
        raise ValidationError("informe avatar_url ou page")
    haystack = ""
    if avatar_url is not None:
        if not isinstance(avatar_url, str):
            raise ValidationError("avatar_url deve ser uma string")
        haystack += avatar_url.lower()
    if page is not None:
        haystack += " " + _validate_text(page, "page").lower()
    evidence = [marker for marker in _DEFAULT_AVATAR_MARKERS if marker in haystack]
    return {"default": bool(evidence), "evidence": evidence}


# ---------------------------------------------------------------------------
# Avatar por hash perceptual (PNG via stdlib)


def _paeth(left: int, up: int, up_left: int) -> int:
    """Preditor de Paeth (filtro PNG)."""
    estimate = left + up - up_left
    dist_left = abs(estimate - left)
    dist_up = abs(estimate - up)
    dist_up_left = abs(estimate - up_left)
    if dist_left <= dist_up and dist_left <= dist_up_left:
        return left
    if dist_up <= dist_up_left:
        return up
    return up_left


def _decode_png(data: bytes) -> tuple[list[int], int, int]:
    """Decodifica um PNG (8 bits, sem entrelaçamento) em tons de cinza.

    Suporta tipos de cor 0 (cinza), 2 (RGB), 3 (paleta), 4 (cinza+alfa) e
    6 (RGBA). Devolve ``(pixels, largura, altura)``.
    """
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValidationError("imagem não é um PNG válido")
    pos = 8
    width = height = None
    bit_depth = color_type = None
    palette: list[tuple[int, int, int]] = []
    idat = bytearray()
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk = data[pos + 4 : pos + 8]
        payload = data[pos + 8 : pos + 8 + length]
        if len(payload) != length:
            raise ValidationError("PNG truncado")
        if chunk == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", payload[:10])
            if bit_depth != 8 or payload[12] != 0:
                raise ValidationError("PNG suportado: 8 bits por canal, sem entrelaçamento")
        elif chunk == b"PLTE":
            palette = [(payload[i], payload[i + 1], payload[i + 2]) for i in range(0, len(payload) - 2, 3)]
        elif chunk == b"IDAT":
            idat += payload
        elif chunk == b"IEND":
            break
        pos += 8 + length + 4
    if width is None or color_type is None:
        raise ValidationError("PNG sem cabeçalho IHDR")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    stride = width * channels
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise ValidationError("dados PNG inválidos (IDAT)") from exc
    if len(raw) < height * (stride + 1):
        raise ValidationError("PNG truncado (dados de imagem)")
    pixels: list[int] = []
    previous = bytearray(stride)
    offset = 0
    for _row in range(height):
        filter_type = raw[offset]
        offset += 1
        line = bytearray(raw[offset : offset + stride])
        offset += stride
        if filter_type == 0:
            pass
        elif filter_type == 1:
            for i in range(channels, stride):
                line[i] = (line[i] + line[i - channels]) & 0xFF
        elif filter_type == 2:
            for i in range(stride):
                line[i] = (line[i] + previous[i]) & 0xFF
        elif filter_type == 3:
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                line[i] = (line[i] + (left + previous[i]) // 2) & 0xFF
        elif filter_type == 4:
            for i in range(stride):
                left = line[i - channels] if i >= channels else 0
                up = previous[i]
                up_left = previous[i - channels] if i >= channels else 0
                line[i] = (line[i] + _paeth(left, up, up_left)) & 0xFF
        else:
            raise ValidationError(f"filtro PNG não suportado: {filter_type}")
        for x in range(width):
            base = x * channels
            if color_type == 0:
                gray = line[base]
            elif color_type == 3:
                gray = sum(palette[line[base]]) // 3 if line[base] < len(palette) else 0
            elif color_type in (2, 6):
                gray = (line[base] * 299 + line[base + 1] * 587 + line[base + 2] * 114) // 1000
            else:  # cinza + alfa
                gray = line[base]
            pixels.append(gray)
        previous = line
    return pixels, width, height


def _image_pixels(image: Any) -> tuple[list[int], int, int]:
    """Normaliza uma imagem: bytes PNG ou sequência de tons de cinza."""
    if isinstance(image, (bytes, bytearray)):
        return _decode_png(bytes(image))
    if isinstance(image, (list, tuple)) and image and all(isinstance(v, (int, float)) and 0 <= v <= 255 for v in image):
        side = math.isqrt(len(image))
        if side * side != len(image) or side < 2:
            raise ValidationError("pixels em lista devem formar um quadrado (ex.: 64 valores = 8x8)")
        return [int(v) for v in image], side, side
    raise ValidationError("imagem deve ser bytes PNG ou lista de tons de cinza (0-255)")


def _resize_gray(pixels: list[int], width: int, height: int, new_w: int, new_h: int) -> list[int]:
    """Reduz tons de cinza por média de blocos."""
    out: list[int] = []
    for y in range(new_h):
        y0 = y * height // new_h
        y1 = max((y + 1) * height // new_h, y0 + 1)
        for x in range(new_w):
            x0 = x * width // new_w
            x1 = max((x + 1) * width // new_w, x0 + 1)
            total = 0
            count = 0
            for yy in range(y0, y1):
                for xx in range(x0, x1):
                    total += pixels[yy * width + xx]
                    count += 1
            out.append(total // count)
    return out


def _ahash(pixels: list[int], width: int, height: int) -> int:
    """Hash médio (aHash) de 64 bits sobre 8x8."""
    small = _resize_gray(pixels, width, height, 8, 8)
    mean = sum(small) / len(small)
    value = 0
    for pixel in small:
        value = (value << 1) | (1 if pixel >= mean else 0)
    return value


def _dhash(pixels: list[int], width: int, height: int) -> int:
    """Hash de diferença (dHash) de 64 bits sobre 9x8."""
    small = _resize_gray(pixels, width, height, 9, 8)
    value = 0
    for y in range(8):
        for x in range(8):
            value = (value << 1) | (1 if small[y * 9 + x] > small[y * 9 + x + 1] else 0)
    return value


def _hamming(left: int, right: int) -> int:
    """Distância de Hamming entre dois hashes de 64 bits."""
    return bin(left ^ right).count("1")


def profile_avatar_compare(image_a: Any, image_b: Any) -> dict[str, Any]:
    """Compara avatares entre perfis por hash perceptual (aHash/dHash).

    Aceita PNG (bytes) ou listas de tons de cinza. Devolve os hashes, as
    distâncias de Hamming, a similaridade e um veredicto. Distância 0 em
    ambos os hashes indica imagens idênticas; até 5 bits, muito parecidas.
    """
    pixels_a, width_a, height_a = _image_pixels(image_a)
    pixels_b, width_b, height_b = _image_pixels(image_b)
    ahash_a, ahash_b = _ahash(pixels_a, width_a, height_a), _ahash(pixels_b, width_b, height_b)
    dhash_a, dhash_b = _dhash(pixels_a, width_a, height_a), _dhash(pixels_b, width_b, height_b)
    ahash_dist = _hamming(ahash_a, ahash_b)
    dhash_dist = _hamming(dhash_a, dhash_b)
    similarity = round((1 - ahash_dist / 64) * 100, 1)
    worst = max(ahash_dist, dhash_dist)
    if worst == 0:
        verdict = "identicos"
    elif worst <= 5:
        verdict = "muito parecidos"
    elif worst <= 10:
        verdict = "parecidos"
    else:
        verdict = "diferentes"
    return {
        "ahash_a": f"{ahash_a:016x}",
        "ahash_b": f"{ahash_b:016x}",
        "dhash_a": f"{dhash_a:016x}",
        "dhash_b": f"{dhash_b:016x}",
        "ahash_distance": ahash_dist,
        "dhash_distance": dhash_dist,
        "similarity_percent": similarity,
        "verdict": verdict,
    }


# ---------------------------------------------------------------------------
# Impersonificação, consistência e agregação


def _profile_field(profile: Any, *keys: str) -> str:
    """Primeiro campo de texto não vazio de um dict de perfil."""
    if not isinstance(profile, dict):
        return ""
    for key in keys:
        value = profile.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def profile_impersonation_risk(reference: dict, candidate: dict) -> dict[str, Any]:
    """Pontua o risco de impersonificação (nome + avatar + idade).

    Compara nome de exibição e username com o perfil de referência, usa a
    distância de hashes de avatar quando informada (``avatar_ahash`` /
    ``avatar_dhash`` em hex) e a idade relativa das contas. Score 0-100.
    """
    if not isinstance(reference, dict) or not isinstance(candidate, dict):
        raise ValidationError("reference e candidate devem ser dicts")
    signals: list[str] = []
    score = 0
    name_sim = _similarity(_profile_field(reference, "display_name", "name"), _profile_field(candidate, "display_name", "name"))
    if name_sim >= 0.9:
        score += 35
        signals.append(f"nome de exibição muito parecido ({name_sim})")
    elif name_sim >= 0.7:
        score += 15
        signals.append(f"nome de exibição parecido ({name_sim})")
    user_sim = _similarity(_profile_field(reference, "username"), _profile_field(candidate, "username"))
    if user_sim >= 0.9:
        score += 30
        signals.append(f"username muito parecido ({user_sim})")
    elif user_sim >= 0.7:
        score += 12
        signals.append(f"username parecido ({user_sim})")
    ref_hash = _profile_field(reference, "avatar_ahash")
    cand_hash = _profile_field(candidate, "avatar_ahash")
    if ref_hash and cand_hash:
        try:
            distance = _hamming(int(ref_hash, 16), int(cand_hash, 16))
        except ValueError:
            distance = 64
        if distance <= 5:
            score += 20
            signals.append(f"avatar muito parecido (distância {distance})")
        elif distance <= 10:
            score += 8
            signals.append(f"avatar parecido (distância {distance})")
    ref_created = _parse_date(reference.get("created_at"))
    cand_created = _parse_date(candidate.get("created_at"))
    if ref_created and cand_created and cand_created > ref_created:
        age_days = (cand_created - ref_created).days
        if age_days >= 30:
            score += 10
            signals.append(f"candidato {age_days} dias mais novo que a referência")
    ref_followers = reference.get("followers")
    cand_followers = candidate.get("followers")
    if isinstance(ref_followers, int) and isinstance(cand_followers, int) and ref_followers > 0 and cand_followers * 10 < ref_followers:
        score += 5
        signals.append("candidato com muito menos seguidores que a referência")
    score = min(score, 100)
    level = "alto" if score >= 70 else "medio" if score >= 40 else "baixo"
    return {
        "score": score,
        "level": level,
        "signals": signals,
        "name_similarity": name_sim,
        "username_similarity": user_sim,
    }


def profile_clone_candidates(reference: dict, candidates: list[dict], min_score: float = 0.6) -> list[dict[str, Any]]:
    """Lista candidatos a clone do perfil, por similaridade de nome e username.

    Cada candidato é um dict com ``username`` e ``display_name``/``name``.
    Devolve os que passam de ``min_score`` (0-1), ordenados por score.
    """
    if not isinstance(reference, dict):
        raise ValidationError("reference deve ser um dict")
    if not isinstance(candidates, (list, tuple)):
        raise ValidationError("candidates deve ser uma lista")
    if not 0 <= min_score <= 1:
        raise ValidationError("min_score deve estar entre 0 e 1")
    ref_name = _profile_field(reference, "display_name", "name")
    ref_user = _profile_field(reference, "username")
    ref_bio = _profile_field(reference, "bio")
    ranked: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ValidationError("cada candidato deve ser um dict")
        name_sim = _similarity(ref_name, _profile_field(candidate, "display_name", "name"))
        user_sim = _similarity(ref_user, _profile_field(candidate, "username"))
        score = round(0.5 * name_sim + 0.5 * user_sim, 4)
        cand_bio = _profile_field(candidate, "bio")
        if ref_bio and cand_bio:
            bio_sim = _similarity(ref_bio, cand_bio)
            score = round(min(1.0, score + 0.1 * bio_sim), 4)
        if score >= min_score:
            ranked.append(
                {
                    "username": _profile_field(candidate, "username"),
                    "display_name": _profile_field(candidate, "display_name", "name"),
                    "score": score,
                    "name_similarity": name_sim,
                    "username_similarity": user_sim,
                }
            )
    ranked.sort(key=lambda item: -item["score"])
    return ranked


def profile_consistency_score(profiles: list[dict]) -> dict[str, Any]:
    """Pontua a consistência do perfil entre plataformas.

    Compara nome, bio, localização, site e avatar entre os perfis
    informados. Um campo conta como consistente quando aparece igual (ou
    muito parecido, no caso da bio) em pelo menos 2 plataformas.
    """
    if not isinstance(profiles, (list, tuple)) or len(profiles) < 2:
        raise ValidationError("profiles deve ter pelo menos 2 perfis")
    fields = {
        "display_name": ("display_name", "name"),
        "bio": ("bio", "description"),
        "location": ("location",),
        "website": ("website", "blog", "url"),
        "avatar_url": ("avatar_url", "avatar"),
    }
    detail: dict[str, dict[str, Any]] = {}
    consistent = 0
    compared = 0
    for field, keys in fields.items():
        values = [_profile_field(profile, *keys) for profile in profiles if isinstance(profile, dict)]
        values = [value for value in values if value]
        if len(values) < 2:
            detail[field] = {"consistent": None, "values": values, "note": "presente em menos de 2 perfis"}
            continue
        compared += 1
        if field == "bio":
            base = values[0]
            similar = all(_similarity(base, value) >= 0.8 for value in values[1:])
        else:
            similar = len({value.lower() for value in values}) == 1
        if similar:
            consistent += 1
        detail[field] = {"consistent": similar, "values": values, "note": None}
    score = round(consistent / compared * 100, 1) if compared else 0.0
    return {
        "score": score,
        "consistent_fields": consistent,
        "compared_fields": compared,
        "fields": detail,
        "profiles": len(profiles),
    }


def profile_name_history(events: list[dict]) -> list[dict[str, Any]]:
    """Histórico de nomes de exibição a partir de eventos públicos.

    Cada evento tem ``display_name`` e opcionalmente ``date`` e ``source``.
    Devolve a linha do tempo ordenada, sem repetições consecutivas do
    mesmo nome.
    """
    if not isinstance(events, (list, tuple)):
        raise ValidationError("events deve ser uma lista")
    parsed: list[tuple[datetime | None, str, str]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dict")
        name = _profile_field(event, "display_name", "name")
        if not name:
            raise ValidationError("cada evento precisa de display_name")
        parsed.append((_parse_date(event.get("date")), name, _text(event.get("source"), 100)))
    parsed.sort(key=lambda item: (item[0] is None, item[0] or datetime.min.replace(tzinfo=timezone.utc)))
    history: list[dict[str, Any]] = []
    for date, name, source in parsed:
        if history and history[-1]["display_name"] == name:
            continue
        history.append({"display_name": name, "date": _iso(date), "source": source, "changed": bool(history)})
    return history


def profile_display_name_variants(name: str) -> list[str]:
    """Gera variantes do nome de exibição.

    Combina o nome completo, partes, iniciais e separadores (espaço,
    ponto, sublinhado, hífen), em minúsculas e capitalizado. Limitado a
    50 variantes, sem duplicatas.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name deve ser uma string não vazia")
    clean = " ".join(name.strip().split())
    parts = clean.split(" ")
    variants: list[str] = []

    def add(value: str) -> None:
        value = value.strip()
        if value and value not in variants and len(variants) < 50:
            variants.append(value)

    add(clean)
    add(clean.lower())
    add(clean.replace(" ", ""))
    add(clean.replace(" ", "."))
    add(clean.replace(" ", "_"))
    add(clean.replace(" ", "-"))
    add(clean.lower().replace(" ", ""))
    add(clean.lower().replace(" ", "."))
    add(clean.lower().replace(" ", "_"))
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        add(f"{first} {last}")
        add(f"{first}.{last}")
        add(f"{first}_{last}")
        add(f"{first}{last}")
        add(f"{first[0]}. {last}")
        add(f"{first[0]}{last}")
        add(f"{first} {last[0]}.")
        add(f"{first}{last[0]}")
        add(f"{last}, {first}")
        add(f"{last} {first}")
        add("".join(part[0] for part in parts))
        add("".join(part[0] for part in parts).lower())
        if len(parts) > 2:
            add(f"{first} {' '.join(parts[1:-1])} {last}")
    return variants


# ---------------------------------------------------------------------------
# Rede: links, site e páginas públicas


def profile_link_in_bio_resolve(url: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Resolve a cadeia de redirects do link da bio.

    Segue os redirects (o cliente HTTP já os segue e registra) e devolve
    a URL final, a lista de redirects e o status. Não segue para http
    quando a origem é https.
    """
    target = _validate_url(url)
    fetch = _resolve_fetcher(fetcher)
    result = fetch(
        target,
        allowed_hosts=(_host_of(target),),
        max_bytes=256 * 1024,
        timeout=20.0,
    )
    return {
        "url": target,
        "final_url": result.final_url,
        "redirects": list(result.redirects),
        "redirect_count": len(result.redirects),
        "status": result.status,
        "reachable": result.status < 400,
    }


def profile_website_reachability(url: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Verifica se o site da bio responde (status HTTP).

    Faz um HEAD; falha de rede ou status de erro devolve ``reachable``
    False com o erro registrado, sem levantar exceção.
    """
    target = _validate_url(url)
    fetch = _resolve_fetcher(fetcher)
    try:
        result = fetch(
            target,
            method="HEAD",
            allowed_hosts=(_host_of(target),),
            max_bytes=1024,
            timeout=20.0,
        )
    except (NetworkError, ValueError) as exc:
        return {"url": target, "reachable": False, "status": None, "final_url": target, "error": str(exc)}
    return {
        "url": target,
        "reachable": 200 <= result.status < 400,
        "status": result.status,
        "final_url": result.final_url,
        "error": None,
    }


def profile_social_links_extract(html: str) -> dict[str, Any]:
    """Extrai links de redes sociais de uma página pública.

    Procura ``href`` no HTML, classifica por domínio conhecido e devolve
    os links únicos e o agrupamento por plataforma.
    """
    text = _validate_text(html, "html")
    found: list[str] = []
    for href in _HREF_RE.findall(text):
        href = href.strip()
        if href.startswith(("http://", "https://")) and href not in found:
            found.append(href)
    by_platform: dict[str, list[str]] = {}
    for link in found:
        host = (urlsplit(link).hostname or "").lower()
        host = host[4:] if host.startswith("www.") else host
        platform = _SOCIAL_DOMAINS.get(host)
        if platform is None:
            for domain, name in _SOCIAL_DOMAINS.items():
                if host == domain or host.endswith("." + domain):
                    platform = name
                    break
        if platform:
            by_platform.setdefault(platform, []).append(link)
    return {"links": found, "by_platform": by_platform, "total": len(found), "platforms": sorted(by_platform)}


def profile_language_detect(text: str) -> dict[str, Any]:
    """Detecta o idioma predominante do perfil por stopwords.

    Suporta pt, en, es, fr, de e it. Devolve o idioma vencedor, os pontos
    por idioma e a confiança (fração dos pontos do vencedor).
    """
    content = _validate_text(text, "text")
    scores = _detect_language_counts(content)
    total = sum(scores.values())
    if total == 0:
        return {"language": None, "scores": scores, "confidence": 0.0, "note": "nenhuma stopword conhecida"}
    language = max(scores, key=lambda lang: scores[lang])
    return {
        "language": language,
        "scores": scores,
        "confidence": round(scores[language] / total, 4),
        "note": None,
    }


def profile_location_history(snapshots: list[dict]) -> list[dict[str, Any]]:
    """Histórico de localizações declaradas no perfil.

    Cada snapshot tem ``location`` e opcionalmente ``date`` e ``source``.
    Devolve a linha do tempo ordenada, sem repetições consecutivas.
    """
    if not isinstance(snapshots, (list, tuple)):
        raise ValidationError("snapshots deve ser uma lista")
    parsed: list[tuple[datetime | None, str, str]] = []
    for snapshot in snapshots:
        if not isinstance(snapshot, dict):
            raise ValidationError("cada snapshot deve ser um dict")
        location = _profile_field(snapshot, "location")
        if not location:
            raise ValidationError("cada snapshot precisa de location")
        parsed.append((_parse_date(snapshot.get("date")), location, _text(snapshot.get("source"), 100)))
    parsed.sort(key=lambda item: (item[0] is None, item[0] or datetime.min.replace(tzinfo=timezone.utc)))
    history: list[dict[str, Any]] = []
    for date, location, source in parsed:
        if history and history[-1]["location"] == location:
            continue
        history.append({"location": location, "date": _iso(date), "source": source, "changed": bool(history)})
    return history


def profile_interests_extract(bio: str, posts: list[Any] | None = None) -> dict[str, Any]:
    """Extrai interesses da bio e de posts públicos por palavras-chave.

    Mapeia palavras-chave (pt/en) para categorias como tecnologia, games
    e música. Devolve as categorias com contagem e as palavras encontradas.
    """
    text = _validate_text(bio, "bio", max_len=5000)
    corpus = text
    if posts is not None:
        for post in _validate_posts(posts):
            corpus += "\n" + _post_text(post)
    lower = corpus.lower()
    interests: dict[str, dict[str, Any]] = {}
    for category, keywords in _INTEREST_KEYWORDS.items():
        hits = [kw for kw in keywords if re.search(rf"\b{re.escape(kw)}\b", lower)]
        if hits:
            interests[category] = {"count": len(hits), "keywords": sorted(set(hits))}
    ranked = sorted(interests.items(), key=lambda item: -item[1]["count"])
    return {"interests": [name for name, _ in ranked], "detail": dict(ranked)}


def profile_hashtag_profile(posts: list[Any]) -> dict[str, Any]:
    """Hashtags mais usadas pelo perfil, com contagem e fração."""
    items = _validate_posts(posts)
    counts: dict[str, int] = {}
    for post in items:
        for tag in _HASHTAG_RE.findall(_post_text(post)):
            tag = tag.lower()
            counts[tag] = counts.get(tag, 0) + 1
    total = sum(counts.values())
    ranked = [{"tag": tag, "count": count, "share": round(count / total, 4) if total else 0.0} for tag, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]
    return {"hashtags": ranked, "total": total, "unique": len(counts), "posts": len(items)}


def profile_mention_graph(posts: list[Any], author: str | None = None) -> dict[str, Any]:
    """Grafo de menções do perfil a partir de posts públicos.

    Cada post contribui com arestas autor -> mencionado. Devolve nós,
    arestas com contagem e os mencionados mais frequentes.
    """
    items = _validate_posts(posts)
    if author is not None:
        author = _validate_username(author)
    edges: dict[str, int] = {}
    nodes: set[str] = set()
    if author:
        nodes.add(author)
    for post in items:
        source = author or _profile_field(post, "author", "username") or "perfil"
        nodes.add(source)
        for mention in _MENTION_RE.findall(_post_text(post)):
            mention = mention.lower()
            nodes.add(mention)
            edges[(source, mention)] = edges.get((source, mention), 0) + 1
    edge_list = [
        {"from": src, "to": dst, "count": count}
        for (src, dst), count in sorted(edges.items(), key=lambda item: (-item[1], item[0]))
    ]
    top = sorted({dst: sum(c for (s, d), c in edges.items() if d == dst) for dst in {d for (_, d) in edges}}.items(), key=lambda item: -item[1])
    return {
        "author": author,
        "nodes": sorted(nodes),
        "edges": edge_list,
        "top_mentioned": [{"username": name, "count": count} for name, count in top],
        "total_mentions": sum(edges.values()),
    }


def profile_followers_overlap(followers_a: list[str], followers_b: list[str]) -> dict[str, Any]:
    """Mede o overlap de seguidores entre dois perfis (listas públicas).

    Devolve a interseção, a união, o índice de Jaccard e os tamanhos.
    """
    for name, value in (("followers_a", followers_a), ("followers_b", followers_b)):
        if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
            raise ValidationError(f"{name} deve ser uma lista de strings")
        if len(value) > _MAX_POSTS:
            raise ValidationError(f"{name} excede {_MAX_POSTS} itens")
    set_a = {item.strip().lower() for item in followers_a if item.strip()}
    set_b = {item.strip().lower() for item in followers_b if item.strip()}
    overlap = sorted(set_a & set_b)
    union = set_a | set_b
    return {
        "overlap": overlap,
        "overlap_count": len(overlap),
        "followers_a": len(set_a),
        "followers_b": len(set_b),
        "union": len(union),
        "jaccard": round(len(overlap) / len(union), 4) if union else 0.0,
    }


def profile_bot_signals(profile: dict, posts: list[Any] | None = None) -> dict[str, Any]:
    """Sinais de bot no perfil (razão, frequência, conteúdo).

    Pontua: razão seguidores/seguindo muito baixa, conta recente com
    muitos posts, avatar padrão, bio vazia, username com muitos dígitos
    e conteúdo repetitivo. Score 0-100.
    """
    if not isinstance(profile, dict):
        raise ValidationError("profile deve ser um dict")
    signals: list[str] = []
    score = 0
    followers = profile.get("followers")
    following = profile.get("following")
    if isinstance(followers, int) and isinstance(following, int) and following > 0:
        ratio = followers / following
        if ratio < 0.05:
            score += 25
            signals.append(f"razão seguidores/seguindo muito baixa ({ratio:.3f})")
        elif ratio < 0.2:
            score += 10
            signals.append(f"razão seguidores/seguindo baixa ({ratio:.3f})")
    if profile_default_avatar_detect(profile.get("avatar_url") or None, None)["default"] if profile.get("avatar_url") else False:
        score += 15
        signals.append("avatar padrão")
    if not _profile_field(profile, "bio", "description"):
        score += 10
        signals.append("bio vazia")
    username = _profile_field(profile, "username")
    digits = sum(char.isdigit() for char in username)
    if username and digits >= 4:
        score += 10
        signals.append(f"username com {digits} dígitos")
    created = _parse_date(profile.get("created_at"))
    items = _validate_posts(posts) if posts is not None else []
    if created and items:
        age_days = max((datetime.now(timezone.utc) - created).days, 1)
        per_day = len(items) / age_days
        if per_day >= 20:
            score += 20
            signals.append(f"{per_day:.1f} posts por dia desde a criação")
        elif per_day >= 5:
            score += 10
            signals.append(f"{per_day:.1f} posts por dia desde a criação")
    texts = [_post_text(post) for post in items]
    if len(texts) >= 5:
        unique = len({text.strip().lower() for text in texts if text.strip()})
        if unique / len(texts) < 0.5:
            score += 10
            signals.append("conteúdo muito repetitivo")
    score = min(score, 100)
    level = "alto" if score >= 60 else "medio" if score >= 30 else "baixo"
    return {"score": score, "level": level, "signals": signals}


def profile_inactive_signals(posts: list[Any], as_of: Any = None) -> dict[str, Any]:
    """Sinais de conta inativa ou abandonada a partir da atividade pública.

    Usa a data do último post e a queda de frequência: sem posts há mais
    de 180 dias, a conta é considerada inativa.
    """
    items = _validate_posts(posts)
    reference = _parse_date(as_of) or datetime.now(timezone.utc)
    dates = sorted(date for date in (_post_date(post) for post in items) if date)
    signals: list[str] = []
    if not dates:
        return {"inactive": None, "days_since_last": None, "last_active": None, "signals": ["sem posts datados"], "posts": len(items)}
    days = max(0, int((reference - dates[-1]).total_seconds() / 86400.0))
    if days > 365:
        signals.append(f"sem posts há {days} dias (mais de 1 ano)")
    elif days > 180:
        signals.append(f"sem posts há {days} dias (mais de 6 meses)")
    elif days > 90:
        signals.append(f"sem posts há {days} dias (mais de 3 meses)")
    if len(dates) >= 4:
        first_half = [d for d in dates if d <= dates[0] + (dates[-1] - dates[0]) / 2]
        if len(first_half) >= len(dates) * 0.8:
            signals.append("atividade concentrada no início do histórico")
    inactive = days > 180
    return {
        "inactive": inactive,
        "days_since_last": days,
        "last_active": _iso(dates[-1]),
        "signals": signals,
        "posts": len(items),
    }


def profile_suspension_signals(page: Any = None, status: int | None = None) -> dict[str, Any]:
    """Sinais de suspensão ou banimento do perfil.

    Procura marcadores de suspensão no HTML/texto da página pública e
    considera status 403/404/451 como sinal. Pelo menos um argumento é
    obrigatório.
    """
    if page is None and status is None:
        raise ValidationError("informe page ou status")
    if status is not None and (isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599):
        raise ValidationError("status deve ser um código HTTP entre 100 e 599")
    signals: list[str] = []
    if status in (403, 404, 451):
        signals.append(f"status HTTP {status}")
    if page is not None:
        text = _validate_text(page, "page")
        lower = text.lower()
        signals += [marker for marker in _SUSPENSION_MARKERS if marker in lower]
    return {"suspended": bool(signals), "signals": signals, "status": status}


def profile_cross_post_detect(posts_a: list[Any], posts_b: list[Any], threshold: float = 0.85) -> list[dict[str, Any]]:
    """Detecta cross-post do mesmo conteúdo entre plataformas.

    Compara os textos normalizados (minúsculas, sem URLs e sem espaços
    extras) com similaridade de SequenceMatcher; pares acima do limiar
    são devolvidos ordenados por similaridade.
    """
    if not 0 <= threshold <= 1:
        raise ValidationError("threshold deve estar entre 0 e 1")
    list_a = _validate_posts(posts_a, "posts_a")
    list_b = _validate_posts(posts_b, "posts_b")

    def normalize(text: str) -> str:
        text = _URL_RE.sub("", text.lower())
        text = re.sub(r"\s+", " ", text).strip()
        return text

    matches: list[dict[str, Any]] = []
    for index_a, post_a in enumerate(list_a):
        text_a = normalize(_post_text(post_a))
        if not text_a:
            continue
        for index_b, post_b in enumerate(list_b):
            text_b = normalize(_post_text(post_b))
            if not text_b:
                continue
            sim = difflib.SequenceMatcher(None, text_a, text_b).ratio()
            if sim >= threshold:
                matches.append({"post_a": index_a, "post_b": index_b, "similarity": round(sim, 4)})
    matches.sort(key=lambda item: -item["similarity"])
    return matches


def profile_content_language_mix(texts: list[str]) -> dict[str, Any]:
    """Mistura de idiomas no conteúdo do perfil (por stopwords).

    Conta em quantos textos cada idioma predomina e devolve a fração de
    cada um e um índice de mistura (0 = um só idioma, 1 = bem misturado).
    """
    if not isinstance(texts, (list, tuple)) or not texts:
        raise ValidationError("texts deve ser uma lista não vazia de strings")
    counts: dict[str, int] = {}
    total_scored = 0
    for text in texts:
        if not isinstance(text, str):
            raise ValidationError("cada texto deve ser uma string")
        scores = _detect_language_counts(text)
        best = max(scores, key=lambda lang: scores[lang])
        if scores[best] > 0:
            counts[best] = counts.get(best, 0) + 1
            total_scored += 1
    if total_scored == 0:
        return {"languages": {}, "dominant": None, "mix_index": 0.0, "texts": len(texts)}
    shares = {lang: round(count / total_scored, 4) for lang, count in sorted(counts.items(), key=lambda item: -item[1])}
    dominant = max(shares, key=lambda lang: shares[lang])
    mix_index = round(1 - sum(share * share for share in shares.values()), 4)
    return {"languages": shares, "dominant": dominant, "mix_index": mix_index, "texts": len(texts)}


def profile_first_post_date(posts: list[Any]) -> dict[str, Any]:
    """Data do primeiro post público do perfil."""
    items = _validate_posts(posts)
    dates = sorted(date for date in (_post_date(post) for post in items) if date)
    return {
        "first_post": _iso(dates[0]) if dates else None,
        "posts": len(items),
        "dated_posts": len(dates),
    }


def profile_archive_search_urls(username: str, platforms: list[str] | None = None) -> list[dict[str, Any]]:
    """URLs de busca do perfil em arquivos (Wayback Machine).

    Monta, para cada plataforma, a URL do perfil e as URLs de consulta
    do CDX da Wayback e do último snapshot. Não faz rede.
    """
    user = _validate_username(username)
    wanted = platforms if platforms is not None else ["github", "x", "instagram", "reddit", "youtube"]
    if not isinstance(wanted, (list, tuple)) or not wanted:
        raise ValidationError("platforms deve ser uma lista não vazia")
    results: list[dict[str, Any]] = []
    for platform in wanted:
        key = str(platform).strip().lower()
        if key not in _PROFILE_URL_TEMPLATES:
            raise ValidationError(f"plataforma desconhecida: {platform!r}")
        profile_url = _PROFILE_URL_TEMPLATES[key].format(user=quote(user, safe=""))
        query = urlencode({"url": profile_url, "output": "json", "limit": "5"})
        results.append(
            {
                "platform": key,
                "profile_url": profile_url,
                "cdx_url": f"https://web.archive.org/cdx/search/cdx?{query}",
                "latest_snapshot_url": f"https://web.archive.org/web/2/{profile_url}",
            }
        )
    return results


# ---------------------------------------------------------------------------
# Parse de página pública (offline)


def profile_open_graph_parse(html: str) -> dict[str, Any]:
    """Extrai metadados Open Graph de uma página pública.

    Lê ``meta property="og:*"`` e ``meta name="twitter:*"``. Devolve as
    tags encontradas e os campos principais (title, description, image,
    url, type).
    """
    text = _validate_text(html, "html")
    tags: dict[str, str] = {}
    meta_re = re.compile(
        r"""<meta\s+[^>]*?(?:property|name)\s*=\s*["']([^"']+)["'][^>]*?content\s*=\s*["']([^"']*)["']""",
        re.IGNORECASE,
    )
    meta_re_alt = re.compile(
        r"""<meta\s+[^>]*?content\s*=\s*["']([^"']*)["'][^>]*?(?:property|name)\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )
    for key, value in meta_re.findall(text):
        tags[key.lower()] = html_lib.unescape(value)
    for value, key in meta_re_alt.findall(text):
        tags.setdefault(key.lower(), html_lib.unescape(value))
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if title and "og:title" not in tags:
        tags["og:title"] = html_lib.unescape(re.sub(r"<[^>]+>", "", title.group(1)).strip())
    return {
        "tags": tags,
        "title": tags.get("og:title") or tags.get("twitter:title"),
        "description": tags.get("og:description") or tags.get("twitter:description"),
        "image": tags.get("og:image") or tags.get("twitter:image"),
        "url": tags.get("og:url"),
        "type": tags.get("og:type"),
    }


def profile_json_ld_extract(html: str) -> list[dict[str, Any]]:
    """Extrai JSON-LD (schema Person/Organization) de uma página pública.

    Lê os blocos ``<script type="application/ld+json">`` e devolve cada
    objeto JSON parseado (desembrulhando ``@graph``). Blocos inválidos
    são ignorados e listados em ``_invalid`` quando houver.
    """
    text = _validate_text(html, "html")
    blocks = re.findall(
        r"""<script[^>]*type\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>""",
        text,
        re.IGNORECASE | re.DOTALL,
    )
    results: list[dict[str, Any]] = []
    invalid = 0
    for block in blocks:
        try:
            data = json.loads(block.strip())
        except (json.JSONDecodeError, ValueError):
            invalid += 1
            continue
        items = data.get("@graph") if isinstance(data, dict) else None
        if isinstance(items, list):
            results.extend(item for item in items if isinstance(item, dict))
        elif isinstance(data, dict):
            results.append(data)
        elif isinstance(data, list):
            results.extend(item for item in data if isinstance(item, dict))
    if invalid:
        results.append({"_invalid_blocks": invalid})
    return results


def profile_microformats_parse(html: str) -> dict[str, Any]:
    """Extrai microformato h-card de uma página pública.

    Procura um elemento com classe ``h-card`` e, dentro dele, ``p-name``,
    ``p-nickname``, ``u-url``, ``u-photo`` e ``u-email``. Devolve os
    campos encontrados e se um h-card foi achado.
    """
    text = _validate_text(html, "html")
    card = re.search(
        r"""<[^>]*class\s*=\s*["'][^"']*\bh-card\b[^"']*["'][^>]*>""",
        text,
        re.IGNORECASE,
    )
    if not card:
        return {"found": False, "name": None, "nickname": None, "url": None, "photo": None, "email": None}
    body = text[card.end() :]

    def field_text(class_name: str) -> str | None:
        match = re.search(
            rf"""<[^>]*class\s*=\s*["'][^"']*\b{class_name}\b[^"']*["'][^>]*>(.*?)</""",
            body,
            re.IGNORECASE | re.DOTALL,
        )
        if not match:
            return None
        value = html_lib.unescape(re.sub(r"<[^>]+>", "", match.group(1)).strip())
        return value or None

    def field_attr(class_name: str, attr: str) -> str | None:
        match = re.search(
            rf"""<[^>]*class\s*=\s*["'][^"']*\b{class_name}\b[^"']*["'][^>]*?{attr}\s*=\s*["']([^"']+)["']""",
            body,
            re.IGNORECASE,
        )
        return match.group(1).strip() if match else None

    return {
        "found": True,
        "name": field_text("p-name"),
        "nickname": field_text("p-nickname"),
        "url": field_attr("u-url", "href"),
        "photo": field_attr("u-photo", "src"),
        "email": field_attr("u-email", "href"),
    }


# ---------------------------------------------------------------------------
# Rede: contato e APIs públicas


def profile_contact_page_find(site_url: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Encontra a página de contato em um site pessoal.

    Tenta os caminhos /contato, /contact, /sobre, /about e /fale-conosco e
    aceita o primeiro que responde 200 com marcadores de contato no corpo.
    """
    base = _validate_url(site_url).rstrip("/")
    fetch = _resolve_fetcher(fetcher)
    host = _host_of(base)
    candidates = ("contato", "contact", "fale-conosco", "sobre", "about")
    checked: list[dict[str, Any]] = []
    for path in candidates:
        url = f"{base}/{path}"
        try:
            result = fetch(url, allowed_hosts=(host,), max_bytes=256 * 1024, timeout=20.0)
        except (NetworkError, ValueError) as exc:
            checked.append({"url": url, "status": None, "error": str(exc)})
            continue
        checked.append({"url": url, "status": result.status, "error": None})
        if result.status == 200:
            body = result.body.decode("utf-8", errors="replace").lower()
            if any(marker in body for marker in ("contat", "contact", "e-mail", "email", "fale conosco")):
                return {"found": True, "url": url, "status": 200, "checked": checked}
    return {"found": False, "url": None, "status": None, "checked": checked}


def _validate_instance(instance: Any) -> str:
    """Valida um host de instância federada (sem esquema, sem caminho)."""
    if not isinstance(instance, str) or not instance.strip():
        raise ValidationError("instance deve ser um host não vazio")
    host = instance.strip().lower().removeprefix("https://").removeprefix("http://").rstrip("/")
    if "/" in host or not _HOST_RE.match(host):
        raise ValidationError("instance deve ser um hostname válido, sem esquema ou caminho")
    return host


def mastodon_user_public(instance: str, username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário via API da instância Mastodon."""
    host = _validate_instance(instance)
    user = _validate_username(username)
    query = urlencode({"acct": user})
    data, result = _request_json(
        f"https://{host}/api/v1/accounts/lookup?{query}",
        hosts=(host,),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "username": user, "instance": host, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o Mastodon devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(data.get("username"), 100),
        "acct": _text(data.get("acct"), 200),
        "id": _text(data.get("id"), 40),
        "display_name": _text(data.get("display_name"), 200),
        "note": _text(data.get("note"), 1000),
        "url": _text(data.get("url"), 500) or result.final_url,
        "avatar": _text(data.get("avatar"), 500),
        "followers_count": data.get("followers_count"),
        "following_count": data.get("following_count"),
        "statuses_count": data.get("statuses_count"),
        "created_at": _text(data.get("created_at"), 30),
        "bot": bool(data.get("bot")),
        "instance": host,
    }


def bluesky_user_public(handle: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário via AT Protocol (Bluesky)."""
    if not isinstance(handle, str) or not handle.strip():
        raise ValidationError("handle deve ser uma string não vazia")
    actor = handle.strip().lstrip("@")
    if not _HANDLE_RE.match(actor):
        raise ValidationError("handle inválido")
    query = urlencode({"actor": actor})
    data, result = _request_json(
        f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?{query}",
        hosts=("public.api.bsky.app",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "handle": actor, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o Bluesky devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "handle": _text(data.get("handle"), 200),
        "did": _text(data.get("did"), 200),
        "display_name": _text(data.get("displayName"), 200),
        "description": _text(data.get("description"), 1000),
        "avatar": _text(data.get("avatar"), 500),
        "followers_count": data.get("followersCount"),
        "follows_count": data.get("followsCount"),
        "posts_count": data.get("postsCount"),
        "created_at": _text(data.get("createdAt"), 30),
        "url": f"https://bsky.app/profile/{quote(actor, safe='')}",
    }


def lemmy_user_public(instance: str, username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário via API Lemmy."""
    host = _validate_instance(instance)
    user = _validate_username(username)
    query = urlencode({"username": user})
    data, result = _request_json(
        f"https://{host}/api/v3/user?{query}",
        hosts=(host,),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "username": user, "instance": host, "status": result.status, "url": result.final_url}
    view = (data or {}).get("person_view") if isinstance(data, dict) else None
    if not isinstance(view, dict) or not isinstance(view.get("person"), dict):
        raise NetworkError("o Lemmy devolveu um perfil em formato inesperado")
    person = view["person"]
    counts = view.get("counts") or {}
    return {
        "exists": True,
        "username": _text(person.get("name"), 100),
        "id": person.get("id"),
        "display_name": _text(person.get("display_name"), 200),
        "bio": _text(person.get("bio"), 1000),
        "avatar": _text(person.get("avatar"), 500),
        "bot_account": bool(person.get("bot_account")),
        "created": _text(person.get("published"), 30),
        "post_count": counts.get("post_count") if isinstance(counts, dict) else None,
        "comment_count": counts.get("comment_count") if isinstance(counts, dict) else None,
        "instance": host,
        "url": result.final_url,
    }


def peertube_user_public(instance: str, username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o canal público de um usuário via API PeerTube."""
    host = _validate_instance(instance)
    user = _validate_username(username)
    data, result = _request_json(
        f"https://{host}/api/v1/accounts/{quote(user, safe='')}",
        hosts=(host,),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "username": user, "instance": host, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o PeerTube devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(data.get("name"), 100),
        "display_name": _text(data.get("displayName"), 200),
        "id": data.get("id"),
        "description": _text(data.get("description"), 1000),
        "avatar": _text((data.get("avatar") or {}).get("path"), 500) if isinstance(data.get("avatar"), dict) else "",
        "followers_count": data.get("followersCount"),
        "following_count": data.get("followingCount"),
        "created_at": _text(data.get("createdAt"), 30),
        "instance": host,
        "url": result.final_url,
    }


def codeberg_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no Codeberg (sem chave)."""
    user = _validate_username(username)
    data, result = _request_json(
        f"https://codeberg.org/api/v1/users/{quote(user, safe='')}",
        hosts=("codeberg.org",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o Codeberg devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(data.get("login"), 100),
        "id": data.get("id"),
        "full_name": _text(data.get("full_name"), 200),
        "email": _text(data.get("email"), 200),
        "avatar_url": _text(data.get("avatar_url"), 500),
        "bio": _text(data.get("bio"), 1000),
        "location": _text(data.get("location"), 200),
        "website": _text(data.get("website"), 500),
        "created": _text(data.get("created"), 30),
        "followers": data.get("followers"),
        "following": data.get("following"),
        "url": result.final_url,
    }


def sourcehut_user_public(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de um usuário no SourceHut (sem chave)."""
    user = _validate_username(username)
    data, result = _request_json(
        f"https://meta.sr.ht/api/users/{quote(user, safe='')}",
        hosts=("meta.sr.ht",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "username": user, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o SourceHut devolveu um perfil em formato inesperado")
    return {
        "exists": True,
        "username": _text(data.get("username") or data.get("name"), 100),
        "id": data.get("id"),
        "bio": _text(data.get("bio"), 1000),
        "location": _text(data.get("location"), 200),
        "website": _text(data.get("website"), 500),
        "created": _text(data.get("created"), 30),
        "url": _text(data.get("url"), 500) or result.final_url,
    }


def npm_author_public(author: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Lista pacotes e o perfil de um autor no npm (registry público)."""
    if not isinstance(author, str) or not author.strip():
        raise ValidationError("author deve ser uma string não vazia")
    name = author.strip().lstrip("@")
    if not _USERNAME_RE.match(name):
        raise ValidationError("author inválido: use só letras, dígitos, ponto, hífen e sublinhado (até 64 caracteres)")
    query = urlencode({"text": f"author:{name}", "size": "20"})
    data, result = _request_json(
        f"https://registry.npmjs.org/-/v1/search?{query}",
        hosts=("registry.npmjs.org",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"exists": False, "author": name, "total": 0, "packages": [], "status": result.status, "url": result.final_url}
    objects = (data or {}).get("objects") if isinstance(data, dict) else None
    if not isinstance(objects, list):
        raise NetworkError("o npm devolveu uma busca em formato inesperado")
    packages: list[dict[str, Any]] = []
    for item in objects:
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict):
            continue
        packages.append(
            {
                "name": _text(package.get("name"), 200),
                "version": _text(package.get("version"), 50),
                "description": _text(package.get("description"), 500),
                "date": _text(package.get("date"), 30),
                "author": _text((package.get("author") or {}).get("name"), 200) if isinstance(package.get("author"), dict) else "",
                "links": package.get("links") if isinstance(package.get("links"), dict) else {},
            }
        )
    total = data.get("total") if isinstance(data, dict) else None
    return {
        "exists": bool(packages),
        "author": name,
        "total": total if isinstance(total, int) else len(packages),
        "packages": packages,
        "url": result.final_url,
    }
