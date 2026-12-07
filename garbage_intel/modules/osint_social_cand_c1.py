"""Conteúdo e contexto social (OSINT passivo, lote C02, grupo C).

Análise de conteúdo público de redes sociais: bio e links de perfil, campos
comparados entre plataformas, idade da conta, verificação, razão de
seguidores, frequência e padrões temporais de postagem, idiomas, hashtags,
menções, cadeias de repost/citação, threads e árvores de respostas,
engajamento e anomalias, sinais de bot e de crescimento suspeito, avatar e
capa, localização declarada, fuso horário inferido, sentimento, tópicos e
entidades; expansão de encurtadores; e metadados públicos de YouTube,
Twitch, Reddit, Hacker News, Stack Overflow, Dev.to, Medium, Substack,
Mastodon, Bluesky, Telegram, Discord, Instagram e TikTok — sempre por
endpoints públicos, sem chave e sem autenticação.

Limitação (LGPD): só são usados dados que o próprio usuário tornou públicos
(bios, posts e páginas públicas). Nada aqui revela dado restrito, nada burla
autenticação e nada serve para doxxing: o módulo apenas lê o que já é
público e o operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import hashlib
import html as html_lib
import json
import math
import re
import struct
import unicodedata
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "social_bio_links_extract",
    "social_bio_keyword_profile",
    "social_profile_field_compare",
    "social_account_age_signals",
    "social_verified_badge_detect",
    "social_follower_following_ratio",
    "social_post_frequency_estimate",
    "social_posting_hour_histogram",
    "social_posting_weekday_pattern",
    "social_language_profile_posts",
    "social_hashtag_profile",
    "social_mention_graph_extract",
    "social_hashtag_cooccurrence",
    "social_repost_chain_trace",
    "social_quote_chain_trace",
    "social_thread_reconstruct",
    "social_reply_tree_build",
    "social_conversation_participants",
    "social_post_engagement_score",
    "social_engagement_anomaly_detect",
    "social_bot_likelihood_signals",
    "social_suspicious_growth_signals",
    "social_profile_picture_hash_compare",
    "social_avatar_change_timeline",
    "social_banner_metadata_extract",
    "social_pinned_post_extract",
    "social_location_signals_extract",
    "social_timezone_infer_posts",
    "social_language_shift_detect",
    "social_sentiment_profile_posts",
    "social_topic_profile_posts",
    "social_named_entity_profile",
    "social_url_domain_profile",
    "social_shortlink_expand_public",
    "social_youtube_video_metadata_public",
    "social_youtube_playlist_public",
    "social_youtube_channel_video_list_rss",
    "social_twitch_channel_public",
    "social_twitch_stream_schedule_signals",
    "social_reddit_subreddit_activity",
    "social_reddit_comment_karma_profile",
    "social_hackernews_submission_profile",
    "social_stackoverflow_tag_profile",
    "social_devto_article_list_public",
    "social_medium_author_public_rss",
    "social_substack_author_public_rss",
    "social_mastodon_profile_public",
    "social_mastodon_instance_info",
    "social_bluesky_profile_public",
    "social_bluesky_post_feed_public",
    "social_telegram_channel_public_rss",
    "social_telegram_channel_post_extract",
    "social_discord_invite_public_info",
    "social_instagram_profile_public_meta",
    "social_tiktok_profile_public_meta",
]

_MAX_BYTES = 4 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT = 100_000
_MAX_POSTS = 10_000
_MAX_URL_LEN = 2048

_HANDLE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}")
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+")
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9._%+\-/])@([A-Za-z0-9._\-]{1,64})")
_HASHTAG_RE = re.compile(r"#([A-Za-z0-9_À-ÿ]{1,100})")
_META_RE = re.compile(r"<meta\s+[^>]*>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")
_YOUTUBE_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{11}$")
_YOUTUBE_PLAYLIST_RE = re.compile(r"^[A-Za-z0-9_\-]{12,64}$")
_CHANNEL_ID_RE = re.compile(r"UC[0-9A-Za-z_\-]{22}")
_WEEKDAYS_PT = ["segunda", "terça", "quarta", "quinta", "sexta", "sábado", "domingo"]

# Stopwords curtas para detecção de idioma (offline, sem modelo).
_STOPWORDS: dict[str, set[str]] = {
    "pt": {
        "de", "a", "o", "que", "e", "do", "da", "em", "um", "para", "é", "com",
        "não", "uma", "os", "no", "se", "na", "por", "mais", "as", "dos", "como",
        "mas", "foi", "ao", "ele", "das", "tem", "à", "seu", "sua", "ou", "ser",
        "quando", "muito", "há", "nos", "já", "está", "eu", "também", "só",
        "pelo", "pela", "até", "isso", "ela", "entre", "era", "depois", "sem",
        "mesmo", "aos", "ter", "seus", "quem", "nas", "me", "esse", "eles",
    },
    "en": {
        "the", "be", "to", "of", "and", "a", "in", "that", "have", "i", "it",
        "for", "not", "on", "with", "he", "as", "you", "do", "at", "this",
        "but", "his", "by", "from", "they", "we", "say", "her", "she", "or",
        "an", "will", "my", "one", "all", "would", "there", "their", "what",
        "so", "up", "out", "if", "about", "who", "get", "which", "go", "me",
        "when", "make", "can", "like", "time", "no", "just", "him", "know",
    },
    "es": {
        "de", "la", "que", "el", "en", "y", "a", "los", "del", "se", "las",
        "por", "un", "para", "con", "no", "una", "su", "al", "lo", "como",
        "más", "pero", "sus", "le", "ya", "o", "este", "sí", "porque", "esta",
        "entre", "cuando", "muy", "sin", "sobre", "también", "me", "hasta",
        "hay", "donde", "quien", "desde", "todo", "nos", "durante", "todos",
        "uno", "les", "ni", "contra", "eso", "ante", "ellos", "e", "esto",
    },
}

# Léxico de sentimento embutido (PT-BR e EN), só para triagem de texto público.
_SENTIMENT: dict[str, dict[str, set[str]]] = {
    "pt": {
        "positivo": {
            "ótimo", "excelente", "maravilhoso", "incrível", "bom", "boa",
            "feliz", "alegria", "sucesso", "parabéns", "adoro", "amo",
            "perfeito", "fantástico", "top", "show", "obrigado", "obrigada",
            "legal", "massa", "demais", "lindo", "linda", "vitória", "venceu",
        },
        "negativo": {
            "péssimo", "horrível", "ruim", "triste", "ódio", "odeio",
            "fracasso", "erro", "problema", "lento", "pior", "chato",
            "decepção", "vergonha", "lixo", "raiva", "medo", "difícil",
            "falha", "quebrou", "perdi", "cansado", "cansada", "absurdo",
        },
    },
    "en": {
        "positivo": {
            "great", "excellent", "awesome", "amazing", "good", "happy",
            "love", "loved", "perfect", "fantastic", "thanks", "thank",
            "success", "win", "won", "beautiful", "cool", "nice", "best",
        },
        "negativo": {
            "terrible", "horrible", "bad", "sad", "hate", "failure",
            "error", "problem", "slow", "worst", "boring", "shame",
            "garbage", "angry", "fear", "difficult", "broken", "lost",
            "tired", "awful", "worse",
        },
    },
}

# Tópicos padrão com palavras-chave (PT-BR e EN).
_DEFAULT_TOPICS: dict[str, list[str]] = {
    "tecnologia": ["python", "linux", "código", "code", "software", "programação", "programming", "github", "dev", "tech", "api", "docker", "kernel"],
    "segurança": ["segurança", "security", "hacking", "cibersegurança", "cybersecurity", "vulnerabilidade", "vulnerability", "malware", "osint", "pentest", "exploit"],
    "games": ["jogo", "game", "gaming", "minecraft", "fortnite", "roblox", "jogando", "gameplay", "xbox", "playstation"],
    "esporte": ["futebol", "football", "soccer", "jogo", "time", "gol", "campeonato", "corrida", "nba", "copa"],
    "música": ["música", "music", "show", "banda", "álbum", "album", "cantor", "cantora", "spotify", "som"],
    "política": ["política", "politics", "governo", "government", "eleição", "election", "presidente", "senado", "deputado", "lei"],
    "finanças": ["dinheiro", "money", "investimento", "investment", "bitcoin", "bolsa", "ações", "stock", "cripto", "crypto", "finanças"],
    "educação": ["estudo", "study", "curso", "course", "aprender", "learn", "aula", "escola", "universidade", "livro", "book"],
}


def _text(value: Any, limit: int = 300) -> str:
    """Converte para texto curto, sem None."""
    return str(value)[:limit] if value not in (None, "") else ""


def _int_or_none(value: Any) -> int | None:
    """Converte para int quando possível, senão None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _validate_handle(value: Any, name: str = "username") -> str:
    """Valida um handle e devolve a forma sem ``@`` inicial."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    handle = value.strip().lstrip("@")
    if not _HANDLE_RE.fullmatch(handle):
        raise ValidationError(f"{name} inválido: {value!r}")
    return handle


def _validate_text(value: Any, name: str, *, max_len: int = _MAX_TEXT) -> str:
    """Valida um texto de entrada e devolve a forma limpa."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    if len(value) > max_len:
        raise ValidationError(f"{name} excede o limite de {max_len} caracteres")
    return value


def _validate_url(value: Any, name: str = "url") -> str:
    """Valida uma URL https e devolve a forma limpa."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    url = value.strip()
    if len(url) > _MAX_URL_LEN:
        raise ValidationError(f"{name} excede o limite de {_MAX_URL_LEN} caracteres")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ValidationError(f"{name} inválida: {value!r}") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValidationError(f"{name} deve ser https e ter um host")
    return url


def _validate_host(value: Any, name: str = "host") -> str:
    """Valida um hostname simples (sem esquema, sem caminho)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    host = value.strip().lower()
    if "/" in host or ":" in host or " " in host or len(host) > 253:
        raise ValidationError(f"{name} inválido: {value!r}")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+", host):
        raise ValidationError(f"{name} inválido: {value!r}")
    return host


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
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


def _fetch_text(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    not_found: tuple[int, ...] = (404,),
    accept: str = "text/html",
) -> tuple[str | None, FetchResult]:
    """Busca texto público; devolve ``(None, result)`` quando não encontrado."""
    result = fetcher(
        url,
        headers={"Accept": accept},
        allowed_hosts=hosts,
        max_bytes=_MAX_BYTES,
        timeout=_TIMEOUT,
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
        elif local in ("item", "entry") and len(items) < limit:
            link = _xml_text(element, "link")
            if not link:
                for child in element:
                    if child.tag.rsplit("}", 1)[-1] == "link" and child.get("href"):
                        link = child.get("href") or ""
                        break
            items.append({
                "title": _xml_text(element, "title"),
                "link": link,
                "pub_date": _xml_text(element, "pubDate") or _xml_text(element, "published") or _xml_text(element, "updated"),
                "description": _xml_text(element, "description")[:500] or _xml_text(element, "summary")[:500],
                "guid": _xml_text(element, "guid") or _xml_text(element, "id"),
                "categories": [
                    (child.text or "").strip()
                    for child in element
                    if child.tag.rsplit("}", 1)[-1] == "category" and child.text
                ],
            })
    return items, channel


def _fetch_rss(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Busca um feed RSS/Atom público e devolve os itens (lista vazia em 404)."""
    text, _result = _fetch_text(url, hosts, fetcher, accept="application/rss+xml, application/atom+xml, application/xml, text/xml")
    if text is None:
        return []
    items, _channel = _rss_items(text.encode("utf-8"), limit)
    return items


def _strip_tags(value: str) -> str:
    """Remove tags HTML e decodifica entidades de um texto curto."""
    return html_lib.unescape(_TAG_RE.sub("", value or "")).strip()


def _parse_date(value: Any) -> datetime | None:
    """Converte ISO 8601, RFC 822 ou timestamp Unix em datetime UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.lstrip("-").isdigit():
        try:
            return datetime.fromtimestamp(int(text), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(text)
        if parsed is None:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return None


def _iso(value: Any) -> str:
    """Converte uma data qualquer em ISO 8601 (UTC); vazio se inválida."""
    parsed = _parse_date(value)
    return parsed.isoformat() if parsed else ""


def _tokenize(text: str) -> list[str]:
    """Palavras minúsculas de um texto, sem acento e sem pontuação."""
    normalized = unicodedata.normalize("NFKD", text.lower())
    ascii_text = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    return re.findall(r"[a-z0-9_]+", ascii_text)


def _validate_posts(posts: Any, name: str = "posts") -> list[Any]:
    """Valida uma lista de posts (dicts ou strings) e devolve a cópia limitada."""
    if not isinstance(posts, list):
        raise ValidationError(f"{name} deve ser uma lista")
    if len(posts) > _MAX_POSTS:
        raise ValidationError(f"{name} excede o limite de {_MAX_POSTS} itens")
    return list(posts)


def _post_text(post: Any) -> str:
    """Texto de um post (string direta ou dict com text/content/body)."""
    if isinstance(post, str):
        return post
    if isinstance(post, dict):
        for key in ("text", "content", "body", "title", "message"):
            value = post.get(key)
            if isinstance(value, str) and value:
                return value
    return ""


def _post_date(post: Any) -> datetime | None:
    """Data de um post (dict com created_at/timestamp/date ou string ISO)."""
    if isinstance(post, dict):
        for key in ("created_at", "timestamp", "date", "published_at", "pub_date", "created"):
            if key in post:
                parsed = _parse_date(post.get(key))
                if parsed is not None:
                    return parsed
        return None
    if isinstance(post, str):
        return _parse_date(post)
    return None


def _post_dates(posts: list[Any]) -> list[datetime]:
    """Datas válidas de uma lista de posts, em ordem cronológica."""
    dates = [parsed for parsed in (_post_date(post) for post in posts) if parsed is not None]
    return sorted(dates)


def _detect_language(text: str) -> str:
    """Detecta o idioma de um texto curto por contagem de stopwords (pt/en/es)."""
    words = set(_tokenize(text))
    if not words:
        return "desconhecido"
    scores = {lang: len(words & stops) for lang, stops in _STOPWORDS.items()}
    best = max(scores, key=lambda lang: scores[lang])
    return best if scores[best] > 0 else "desconhecido"


def _meta_tags(page: str) -> dict[str, str]:
    """Extrai meta tags (property/name -> content) e o <title> de um HTML."""
    tags: dict[str, str] = {}
    for match in _META_RE.finditer(page):
        attrs = dict(
            (key.lower(), value)
            for key, v1, v2, v3 in _ATTR_RE.findall(match.group(0))
            for value in (v1 or v2 or v3,)
        )
        key = attrs.get("property") or attrs.get("name") or ""
        content = attrs.get("content", "")
        if key and content and key.lower() not in tags:
            tags[key.lower()] = content
    title = _TITLE_RE.search(page)
    if title:
        tags["title"] = _strip_tags(title.group(1))
    return tags


def _extract_links(page: str) -> list[str]:
    """URLs de hrefs e de meta tags de um HTML, sem duplicatas, na ordem."""
    seen: set[str] = set()
    links: list[str] = []
    for url in _HREF_RE.findall(page):
        if url not in seen:
            seen.add(url)
            links.append(url)
    return links


def _validate_limit(limit: Any, default: int = 25, maximum: int = 100) -> int:
    """Valida um limite de itens (inteiro entre 1 e ``maximum``)."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit deve ser um inteiro")
    if limit < 1 or limit > maximum:
        raise ValidationError(f"limit deve estar entre 1 e {maximum}")
    return limit

# ---------------------------------------------------------------------------
# Bio e perfil


def social_bio_links_extract(page: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Extrai bio, links e campos públicos da página de perfil.

    Aceita o HTML da página ou uma URL https (buscada via FETCH). Devolve a
    bio (``og:description``/``description``), o título, a imagem do perfil
    (``og:image``), a URL canônica e todos os links externos encontrados na
    página. Página inexistente (404) devolve ``found: False``.
    """
    raw = _validate_text(page, "page", max_len=_MAX_TEXT)
    fetch = _resolve_fetcher(fetcher)
    source_url = ""
    if raw.strip().lower().startswith(("http://", "https://")):
        url = _validate_url(raw)
        host = urlsplit(url).hostname or ""
        text, result = _fetch_text(url, (host,), fetch)
        if text is None:
            return {"found": False, "url": url, "status": result.status, "bio": "", "title": "", "links": [], "external_links": []}
        raw = text
        source_url = result.final_url or url
    tags = _meta_tags(raw)
    bio = tags.get("og:description") or tags.get("twitter:description") or tags.get("description") or ""
    links = _extract_links(raw)
    external = []
    for link in links:
        if link.startswith("http") and urlsplit(link).hostname:
            external.append(link)
    return {
        "found": True,
        "url": source_url,
        "bio": bio[:1000],
        "title": tags.get("og:title") or tags.get("title", ""),
        "description": tags.get("description", ""),
        "profile_image": tags.get("og:image") or tags.get("twitter:image") or "",
        "canonical_url": tags.get("og:url") or "",
        "site_name": tags.get("og:site_name") or "",
        "links": links[:100],
        "external_links": external[:100],
        "link_count": len(links),
        "external_link_count": len(external),
    }


def social_bio_keyword_profile(
    bio: str,
    posts: list[Any] | None = None,
    top_n: int = 20,
) -> dict[str, Any]:
    """Perfil de palavras-chave da bio e dos posts públicos.

    Conta as palavras da bio (peso 3) e dos posts (peso 1), ignorando
    stopwords de PT/EN/ES e palavras com menos de 3 letras. Devolve as mais
    frequentes e a contagem de palavras distintas.
    """
    text = _validate_text(bio, "bio", max_len=_MAX_TEXT)
    top = _validate_limit(top_n, default=20, maximum=100)
    counts: Counter[str] = Counter()
    stops = set().union(*_STOPWORDS.values())
    for word in _tokenize(text):
        if len(word) >= 3 and word not in stops:
            counts[word] += 3
    for post in _validate_posts(posts or []):
        for word in _tokenize(_post_text(post)):
            if len(word) >= 3 and word not in stops:
                counts[word] += 1
    ranked = counts.most_common(top)
    return {
        "keywords": [{"word": word, "score": score} for word, score in ranked],
        "distinct_words": len(counts),
        "total_weighted": sum(counts.values()),
        "bio_word_count": len(_tokenize(text)),
        "post_count": len(posts or []),
    }


_COMPARABLE_FIELDS = ("display_name", "name", "bio", "description", "location", "website", "avatar_url", "profile_image")


def social_profile_field_compare(profile_a: dict, profile_b: dict) -> dict[str, Any]:
    """Compara campos públicos do mesmo alvo em duas plataformas.

    Recebe dois dicionários de perfil (nome, bio, localização, site, avatar
    e contadores) e devolve, campo a campo, se são iguais, diferentes ou
    ausentes, mais um escore de consistência de 0 a 1. Não acessa a rede:
    os perfis devem vir de leituras públicas já feitas pelo operador.
    """
    if not isinstance(profile_a, dict) or not isinstance(profile_b, dict):
        raise ValidationError("os perfis devem ser dicionários")
    fields: dict[str, dict[str, Any]] = {}
    compared = 0
    matched = 0
    for field in _COMPARABLE_FIELDS:
        a_value = _text(profile_a.get(field), 500)
        b_value = _text(profile_b.get(field), 500)
        if not a_value and not b_value:
            status = "ausente_ambos"
        elif not a_value or not b_value:
            status = "ausente_um"
        elif a_value.lower() == b_value.lower():
            status = "igual"
        elif a_value.lower() in b_value.lower() or b_value.lower() in a_value.lower():
            status = "parcial"
        else:
            status = "diferente"
        if status in ("igual", "parcial", "diferente"):
            compared += 1
            if status in ("igual", "parcial"):
                matched += 1
        fields[field] = {"a": a_value, "b": b_value, "status": status}
    followers_a = _int_or_none(profile_a.get("followers"))
    followers_b = _int_or_none(profile_b.get("followers"))
    follower_note = ""
    if followers_a is not None and followers_b is not None and followers_a and followers_b:
        ratio = max(followers_a, followers_b) / min(followers_a, followers_b)
        follower_note = f"seguidores diferem por fator {ratio:.1f}"
    score = round(matched / compared, 3) if compared else 0.0
    return {
        "fields": fields,
        "compared_fields": compared,
        "matched_fields": matched,
        "consistency_score": score,
        "consistent": score >= 0.7 and compared > 0,
        "followers_a": followers_a,
        "followers_b": followers_b,
        "follower_note": follower_note,
    }


def social_account_age_signals(dates: dict, as_of: Any = None) -> dict[str, Any]:
    """Sinais de idade da conta a partir de datas públicas.

    Recebe datas públicas (``created_at``, ``first_post_at``,
    ``earliest_snapshot_at``, ``earliest_mention_at``) e devolve a idade
    estimada em dias, a evidência mais antiga e se as datas são coerentes
    entre si (nenhuma evidência anterior à criação declarada).
    """
    if not isinstance(dates, dict):
        raise ValidationError("dates deve ser um dicionário")
    reference = _parse_date(as_of) or datetime.now(timezone.utc)
    parsed: dict[str, datetime] = {}
    for key in ("created_at", "first_post_at", "earliest_snapshot_at", "earliest_mention_at"):
        value = _parse_date(dates.get(key))
        if value is not None:
            parsed[key] = value
    if not parsed:
        raise ValidationError("nenhuma data pública válida foi informada")
    earliest = min(parsed.values())
    created = parsed.get("created_at")
    age_days = (reference - earliest).days
    coherent = True
    notes: list[str] = []
    if created is not None:
        for key, value in parsed.items():
            if key != "created_at" and value < created - timedelta(days=1):
                coherent = False
                notes.append(f"{key} é anterior à criação declarada")
    if age_days < 0:
        coherent = False
        notes.append("a evidência mais antiga está no futuro em relação a as_of")
    return {
        "earliest_evidence": earliest.isoformat(),
        "earliest_source": min(parsed, key=lambda key: parsed[key]),
        "created_at": created.isoformat() if created else "",
        "age_days": max(age_days, 0),
        "age_years": round(max(age_days, 0) / 365.25, 2),
        "evidence_count": len(parsed),
        "coherent": coherent,
        "notes": notes,
        "as_of": reference.isoformat(),
    }


_VERIFIED_PATTERNS = (
    re.compile(r"verified[-_ ]?(badge|checkmark|account|icon)", re.IGNORECASE),
    re.compile(r"aria-label\s*=\s*[\"'][^\"']*verificad[oa][^\"']*[\"']", re.IGNORECASE),
    re.compile(r"title\s*=\s*[\"'][^\"']*verificad[oa][^\"']*[\"']", re.IGNORECASE),
    re.compile(r"data-testid\s*=\s*[\"'][^\"']*verified[^\"']*[\"']", re.IGNORECASE),
    re.compile(r"badge[_-]?verified", re.IGNORECASE),
)


def social_verified_badge_detect(page: str) -> dict[str, Any]:
    """Detecta selo de verificação em página pública de perfil.

    Procura marcadores de verificação no HTML (classes/atributos
    ``verified``, ``aria-label``/``title`` com "verificado(a)") e devolve
    se encontrou, com as evidências textuais. Não prova autenticidade da
    conta: só registra o que a página pública declara.
    """
    raw = _validate_text(page, "page", max_len=_MAX_TEXT)
    evidence: list[str] = []
    for pattern in _VERIFIED_PATTERNS:
        for match in pattern.finditer(raw):
            snippet = _strip_tags(match.group(0))[:120]
            if snippet and snippet not in evidence:
                evidence.append(snippet)
    return {
        "verified": bool(evidence),
        "evidence": evidence[:10],
        "evidence_count": len(evidence),
    }


def social_follower_following_ratio(followers: int, following: int) -> dict[str, Any]:
    """Razão seguidores/seguidos e leitura do desequilíbrio.

    Razão alta indica perfil de audiência (muitos seguidores, poucos
    seguidos); razão muito baixa indica conta que segue em massa. Valores
    negativos ou não inteiros são recusados.
    """
    if isinstance(followers, bool) or not isinstance(followers, int) or followers < 0:
        raise ValidationError("followers deve ser um inteiro maior ou igual a zero")
    if isinstance(following, bool) or not isinstance(following, int) or following < 0:
        raise ValidationError("following deve ser um inteiro maior ou igual a zero")
    if following == 0:
        ratio = float(followers) if followers > 0 else 0.0
    else:
        ratio = followers / following
    if followers == 0 and following == 0:
        reading = "conta sem seguidores nem seguidos"
    elif ratio >= 10:
        reading = "audiência ampla: muitos seguidores para poucos seguidos"
    elif ratio >= 2:
        reading = "seguidores claramente acima dos seguidos"
    elif ratio >= 0.5:
        reading = "equilíbrio entre seguidores e seguidos"
    elif ratio > 0:
        reading = "segue mais do que é seguido"
    else:
        reading = "nenhum seguidor e segue outros perfis"
    return {
        "followers": followers,
        "following": following,
        "ratio": round(ratio, 3),
        "reading": reading,
        "imbalanced": ratio >= 10 or (0 < ratio < 0.1 and following > 0),
    }


def social_post_frequency_estimate(posts: list[Any]) -> dict[str, Any]:
    """Estima frequência de postagem a partir de timestamps públicos.

    Devolve posts por dia no período coberto, intervalo médio e mediano
    entre posts e o total de dias ativos. Precisa de ao menos 2 posts com
    data válida.
    """
    items = _validate_posts(posts)
    dates = _post_dates(items)
    if len(dates) < 2:
        raise ValidationError("são necessários ao menos 2 posts com data válida")
    span_days = max((dates[-1] - dates[0]).total_seconds() / 86400.0, 1 / 1440.0)
    gaps = [(dates[i + 1] - dates[i]).total_seconds() / 3600.0 for i in range(len(dates) - 1)]
    gaps_sorted = sorted(gaps)
    median_gap = gaps_sorted[len(gaps_sorted) // 2]
    return {
        "post_count": len(dates),
        "first_post": dates[0].isoformat(),
        "last_post": dates[-1].isoformat(),
        "span_days": round(span_days, 2),
        "posts_per_day": round(len(dates) / span_days, 3),
        "posts_per_week": round(len(dates) / span_days * 7, 3),
        "mean_gap_hours": round(sum(gaps) / len(gaps), 2),
        "median_gap_hours": round(median_gap, 2),
        "active_days": len({date.date() for date in dates}),
    }


def social_posting_hour_histogram(posts: list[Any]) -> dict[str, Any]:
    """Histograma de horas de postagem pública (UTC, 0-23).

    Conta quantos posts caem em cada hora do dia e aponta a hora de pico.
    Posts sem data válida são ignorados e contabilizados à parte.
    """
    items = _validate_posts(posts)
    histogram = [0] * 24
    ignored = 0
    for post in items:
        parsed = _post_date(post)
        if parsed is None:
            ignored += 1
            continue
        histogram[parsed.hour] += 1
    total = sum(histogram)
    peak = max(range(24), key=lambda hour: histogram[hour]) if total else None
    return {
        "histogram": histogram,
        "total": total,
        "ignored_without_date": ignored,
        "peak_hour": peak,
        "peak_count": histogram[peak] if peak is not None else 0,
        "night_posts_0_5": sum(histogram[0:6]),
        "day_posts_6_18": sum(histogram[6:18]),
        "evening_posts_18_24": sum(histogram[18:24]),
    }


def social_posting_weekday_pattern(posts: list[Any]) -> dict[str, Any]:
    """Padrão de dias da semana das postagens públicas.

    Conta posts por dia da semana (segunda a domingo) e indica o dia mais
    ativo e se há concentração em dias úteis ou no fim de semana.
    """
    items = _validate_posts(posts)
    counts = [0] * 7
    ignored = 0
    for post in items:
        parsed = _post_date(post)
        if parsed is None:
            ignored += 1
            continue
        counts[parsed.weekday()] += 1
    total = sum(counts)
    peak = max(range(7), key=lambda day: counts[day]) if total else None
    weekday_total = sum(counts[0:5])
    weekend_total = sum(counts[5:7])
    return {
        "counts": counts,
        "days": [
            {"weekday": _WEEKDAYS_PT[day], "count": counts[day]}
            for day in range(7)
        ],
        "total": total,
        "ignored_without_date": ignored,
        "peak_weekday": _WEEKDAYS_PT[peak] if peak is not None else "",
        "weekday_posts": weekday_total,
        "weekend_posts": weekend_total,
        "weekend_heavy": weekend_total > weekday_total and total > 0,
    }


def social_language_profile_posts(posts: list[Any]) -> dict[str, Any]:
    """Idiomas usados nos posts públicos do alvo.

    Detecta o idioma de cada post por contagem de stopwords (pt/en/es,
    offline) e agrega a distribuição. Posts sem stopwords reconhecíveis
    ficam como "desconhecido".
    """
    items = _validate_posts(posts)
    per_post: list[dict[str, Any]] = []
    distribution: Counter[str] = Counter()
    for index, post in enumerate(items):
        text = _post_text(post)
        lang = _detect_language(text) if text.strip() else "desconhecido"
        distribution[lang] += 1
        per_post.append({"index": index, "language": lang})
    total = len(items)
    return {
        "languages": dict(distribution),
        "dominant_language": distribution.most_common(1)[0][0] if distribution else "",
        "multilingual": len([lang for lang in distribution if lang != "desconhecido"]) > 1,
        "per_post": per_post,
        "post_count": total,
    }


def social_hashtag_profile(posts: list[Any], top_n: int = 20) -> dict[str, Any]:
    """Hashtags mais usadas nos posts públicos.

    Conta as hashtags (sem o ``#``, em minúsculas) e devolve as mais
    frequentes com a fração de posts em que aparecem.
    """
    items = _validate_posts(posts)
    top = _validate_limit(top_n, default=20, maximum=100)
    counts: Counter[str] = Counter()
    posts_with = Counter()
    for post in items:
        tags = {tag.lower() for tag in _HASHTAG_RE.findall(_post_text(post))}
        counts.update(tags)
        for tag in tags:
            posts_with[tag] += 1
    total = len(items)
    return {
        "hashtags": [
            {
                "tag": tag,
                "count": count,
                "post_share": round(posts_with[tag] / total, 3) if total else 0.0,
            }
            for tag, count in counts.most_common(top)
        ],
        "distinct_hashtags": len(counts),
        "posts_with_hashtag": sum(1 for post in items if _HASHTAG_RE.search(_post_text(post))),
        "post_count": total,
    }


def social_mention_graph_extract(posts: list[Any], author: str | None = None) -> dict[str, Any]:
    """Extrai menções públicas e quem o alvo cita.

    Monta um grafo dirigido (autor -> mencionados) a partir das menções
    ``@usuário`` nos posts. O autor padrão é "alvo" quando não informado.
    """
    items = _validate_posts(posts)
    source = _validate_handle(author, "author") if author else "alvo"
    edges: Counter[tuple[str, str]] = Counter()
    targets: set[str] = set()
    for post in items:
        post_author = source
        if isinstance(post, dict) and post.get("author"):
            post_author = _text(post.get("author"), 64).lstrip("@") or source
        for mention in _MENTION_RE.findall(_post_text(post)):
            target = mention.lower()
            targets.add(target)
            edges[(post_author, target)] += 1
    return {
        "author": source,
        "mentioned": sorted(targets),
        "mention_count": sum(edges.values()),
        "distinct_mentioned": len(targets),
        "edges": [
            {"from": src, "to": dst, "count": count}
            for (src, dst), count in sorted(edges.items())
        ],
    }


def social_hashtag_cooccurrence(posts: list[Any], top_n: int = 20) -> dict[str, Any]:
    """Hashtags que coocorrem nos mesmos posts.

    Para cada post, forma pares de hashtags distintas presentes juntas e
    conta as combinações mais frequentes.
    """
    items = _validate_posts(posts)
    top = _validate_limit(top_n, default=20, maximum=100)
    pairs: Counter[tuple[str, str]] = Counter()
    for post in items:
        tags = sorted({tag.lower() for tag in _HASHTAG_RE.findall(_post_text(post))})
        for i in range(len(tags)):
            for j in range(i + 1, len(tags)):
                pairs[(tags[i], tags[j])] += 1
    return {
        "pairs": [
            {"hashtag_a": a, "hashtag_b": b, "count": count}
            for (a, b), count in pairs.most_common(top)
        ],
        "distinct_pairs": len(pairs),
        "post_count": len(items),
    }

# ---------------------------------------------------------------------------
# Cadeias, threads e engajamento


def _chain_posts(posts: list[Any], link_key: str) -> dict[str, Any]:
    """Ordena posts encadeados por ``link_key`` (repost/citação) por data."""
    items = _validate_posts(posts)
    nodes: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for post in items:
        if not isinstance(post, dict):
            continue
        post_id = _text(post.get("id"), 120)
        if not post_id:
            continue
        nodes[post_id] = post
        order.append(post_id)
    linked_by: dict[str, list[str]] = defaultdict(list)
    for post_id in order:
        target = _text(nodes[post_id].get(link_key), 120)
        if target:
            linked_by[target].append(post_id)
    for target in linked_by:
        linked_by[target].sort(
            key=lambda pid: _parse_date(nodes[pid].get("created_at") or nodes[pid].get("timestamp"))
            or datetime.max.replace(tzinfo=timezone.utc)
        )
    chain: list[dict[str, Any]] = []
    seen: set[str] = set()
    cycle = False
    start = None
    for post_id in order:
        if not _text(nodes[post_id].get(link_key), 120):
            start = post_id
            break
    if start is None and order:
        start = order[0]
        cycle = True
    current = start
    while current is not None and current in nodes and current not in seen:
        seen.add(current)
        post = nodes[current]
        chain.append({
            "id": current,
            "author": _text(post.get("author"), 120),
            "text": _post_text(post)[:500],
            "created_at": _iso(post.get("created_at") or post.get("timestamp")),
            "links_to": _text(post.get(link_key), 120),
        })
        followers = linked_by.get(current, [])
        current = followers[0] if followers else None
    if current is not None and current in seen:
        cycle = True
    missing = [post_id for post_id in order if post_id not in seen]
    return {
        "chain": chain,
        "length": len(chain),
        "cycle_detected": cycle,
        "unlinked_posts": missing,
        "root_id": chain[0]["id"] if chain else "",
        "leaf_id": chain[-1]["id"] if chain else "",
    }


def social_repost_chain_trace(posts: list[Any]) -> dict[str, Any]:
    """Rastreia cadeia de republicações de um post público.

    Os posts informam ``id`` e ``repost_of`` (o post republicado). A função
    ordena a cadeia da origem até a republicação mais recente e sinaliza
    ciclos e posts fora da cadeia.
    """
    return _chain_posts(posts, "repost_of")


def social_quote_chain_trace(posts: list[Any]) -> dict[str, Any]:
    """Rastreia cadeia de citações de um post público.

    Os posts informam ``id`` e ``quoted_post_id`` (o post citado). A função
    ordena a cadeia da origem até a citação mais recente e sinaliza ciclos
    e posts fora da cadeia.
    """
    return _chain_posts(posts, "quoted_post_id")


def social_thread_reconstruct(posts: list[Any], root_id: str | None = None) -> dict[str, Any]:
    """Reconstrói thread pública a partir de respostas encadeadas.

    Os posts informam ``id`` e ``in_reply_to``. Devolve a sequência linear
    da thread a partir da raiz (primeiro post sem resposta-pai, ou o
    ``root_id`` informado) seguindo a ordem cronológica dos filhos.
    """
    items = _validate_posts(posts)
    nodes: dict[str, dict[str, Any]] = {}
    for post in items:
        if isinstance(post, dict) and _text(post.get("id"), 120):
            nodes[_text(post.get("id"), 120)] = post
    if not nodes:
        raise ValidationError("nenhum post com id foi informado")
    root = root_id
    if root is not None:
        root = _text(root, 120)
        if root not in nodes:
            raise ValidationError(f"root_id não encontrado nos posts: {root_id!r}")
    else:
        roots = [pid for pid, post in nodes.items() if not _text(post.get("in_reply_to"), 120)]
        if not roots:
            raise ValidationError("nenhum post raiz (sem in_reply_to) foi encontrado")
        roots.sort(key=lambda pid: _parse_date(nodes[pid].get("created_at") or nodes[pid].get("timestamp")) or datetime.max.replace(tzinfo=timezone.utc))
        root = roots[0]
    children: dict[str, list[str]] = defaultdict(list)
    for pid, post in nodes.items():
        parent = _text(post.get("in_reply_to"), 120)
        if parent and parent in nodes:
            children[parent].append(pid)
    for parent in children:
        children[parent].sort(key=lambda pid: _parse_date(nodes[pid].get("created_at") or nodes[pid].get("timestamp")) or datetime.max.replace(tzinfo=timezone.utc))
    sequence: list[dict[str, Any]] = []
    stack = [root]
    visited: set[str] = set()
    while stack:
        current = stack.pop(0)
        if current in visited:
            continue
        visited.add(current)
        post = nodes[current]
        sequence.append({
            "id": current,
            "author": _text(post.get("author"), 120),
            "text": _post_text(post)[:500],
            "created_at": _iso(post.get("created_at") or post.get("timestamp")),
            "in_reply_to": _text(post.get("in_reply_to"), 120),
            "depth": 0,
        })
        stack = children.get(current, []) + stack
    return {
        "root_id": root,
        "sequence": sequence,
        "length": len(sequence),
        "orphan_posts": sorted(set(nodes) - visited),
    }


def social_reply_tree_build(posts: list[Any], root_id: str | None = None) -> dict[str, Any]:
    """Monta árvore de respostas de um post público.

    Os posts informam ``id`` e ``in_reply_to``. Devolve a árvore aninhada a
    partir da raiz, com profundidade e contagem de respostas por nó.
    """
    items = _validate_posts(posts)
    nodes: dict[str, dict[str, Any]] = {}
    for post in items:
        if isinstance(post, dict) and _text(post.get("id"), 120):
            nodes[_text(post.get("id"), 120)] = post
    if not nodes:
        raise ValidationError("nenhum post com id foi informado")
    root = root_id
    if root is not None:
        root = _text(root, 120)
        if root not in nodes:
            raise ValidationError(f"root_id não encontrado nos posts: {root_id!r}")
    else:
        roots = [pid for pid, post in nodes.items() if not _text(post.get("in_reply_to"), 120)]
        if not roots:
            raise ValidationError("nenhum post raiz (sem in_reply_to) foi encontrado")
        roots.sort(key=lambda pid: _parse_date(nodes[pid].get("created_at") or nodes[pid].get("timestamp")) or datetime.max.replace(tzinfo=timezone.utc))
        root = roots[0]
    children: dict[str, list[str]] = defaultdict(list)
    for pid, post in nodes.items():
        parent = _text(post.get("in_reply_to"), 120)
        if parent and parent in nodes:
            children[parent].append(pid)
    for parent in children:
        children[parent].sort(key=lambda pid: _parse_date(nodes[pid].get("created_at") or nodes[pid].get("timestamp")) or datetime.max.replace(tzinfo=timezone.utc))

    def build(pid: str, depth: int) -> dict[str, Any]:
        post = nodes[pid]
        kids = [build(child, depth + 1) for child in children.get(pid, [])]
        return {
            "id": pid,
            "author": _text(post.get("author"), 120),
            "text": _post_text(post)[:500],
            "created_at": _iso(post.get("created_at") or post.get("timestamp")),
            "depth": depth,
            "reply_count": len(kids),
            "replies": kids,
        }

    tree = build(root, 0)
    total = 0
    stack = [tree]
    max_depth = 0
    while stack:
        node = stack.pop()
        total += 1
        max_depth = max(max_depth, node["depth"])
        stack.extend(node["replies"])
    return {"root_id": root, "tree": tree, "total_nodes": total, "max_depth": max_depth}


def social_conversation_participants(posts: list[Any]) -> dict[str, Any]:
    """Lista participantes de uma conversa pública.

    Conta posts por autor, identifica o autor do post raiz e ordena os
    participantes por atividade. Posts sem autor são ignorados.
    """
    items = _validate_posts(posts)
    counts: Counter[str] = Counter()
    first_seen: dict[str, str] = {}
    root_author = ""
    for post in items:
        if not isinstance(post, dict):
            continue
        author = _text(post.get("author"), 120).lstrip("@")
        if not author:
            continue
        counts[author] += 1
        if author not in first_seen:
            first_seen[author] = _iso(post.get("created_at") or post.get("timestamp"))
        if not _text(post.get("in_reply_to"), 120) and not root_author:
            root_author = author
    if not counts:
        raise ValidationError("nenhum post com autor foi informado")
    return {
        "participants": [
            {"author": author, "posts": count, "first_post": first_seen[author]}
            for author, count in counts.most_common()
        ],
        "participant_count": len(counts),
        "root_author": root_author,
        "total_posts": sum(counts.values()),
    }


def _engagement_counts(post: Any) -> tuple[int, int, int]:
    """(likes, reposts, replies) de um post dict, com zeros por padrão."""
    if not isinstance(post, dict):
        return 0, 0, 0
    likes = _int_or_none(post.get("likes") if post.get("likes") is not None else post.get("like_count")) or 0
    reposts = _int_or_none(post.get("reposts") if post.get("reposts") is not None else post.get("repost_count")) or 0
    replies = _int_or_none(post.get("replies") if post.get("replies") is not None else post.get("reply_count")) or 0
    return max(likes, 0), max(reposts, 0), max(replies, 0)


def social_post_engagement_score(post: dict, followers: int | None = None) -> dict[str, Any]:
    """Score de engajamento de um post público.

    Soma ponderada de curtidas (1), reposts (2) e respostas (3). Quando o
    número de seguidores é informado, devolve também a taxa de engajamento
    (score / seguidores) e uma leitura qualitativa.
    """
    if not isinstance(post, dict):
        raise ValidationError("post deve ser um dicionário")
    likes, reposts, replies = _engagement_counts(post)
    score = likes + 2 * reposts + 3 * replies
    result: dict[str, Any] = {
        "likes": likes,
        "reposts": reposts,
        "replies": replies,
        "score": score,
        "total_interactions": likes + reposts + replies,
    }
    if followers is not None:
        if isinstance(followers, bool) or not isinstance(followers, int) or followers < 0:
            raise ValidationError("followers deve ser um inteiro maior ou igual a zero")
        rate = score / followers if followers else 0.0
        if rate >= 0.10:
            reading = "engajamento muito alto"
        elif rate >= 0.03:
            reading = "engajamento alto"
        elif rate >= 0.01:
            reading = "engajamento moderado"
        else:
            reading = "engajamento baixo"
        result["followers"] = followers
        result["engagement_rate"] = round(rate, 4)
        result["reading"] = reading
    return result


def social_engagement_anomaly_detect(posts: list[Any], followers: int | None = None) -> dict[str, Any]:
    """Detecta engajamento desproporcional que sugere automação.

    Calcula o score de cada post e marca como anômalos os que ficam acima
    da mediana + 3x o desvio absoluto mediano (MAD), ou acima de 10x a
    mediana quando o MAD é zero. Precisa de ao menos 5 posts.
    """
    items = _validate_posts(posts)
    if len(items) < 5:
        raise ValidationError("são necessários ao menos 5 posts para detectar anomalias")
    scored = []
    for index, post in enumerate(items):
        likes, reposts, replies = _engagement_counts(post)
        scored.append({"index": index, "id": _text(post.get("id"), 120) if isinstance(post, dict) else "", "score": likes + 2 * reposts + 3 * replies})
    values = sorted(item["score"] for item in scored)
    median = values[len(values) // 2]
    deviations = sorted(abs(value - median) for value in values)
    mad = deviations[len(deviations) // 2]
    threshold = median + 3 * 1.4826 * mad if mad > 0 else median * 10 if median > 0 else 0
    anomalies = [item for item in scored if item["score"] > threshold and item["score"] > 0]
    return {
        "median_score": median,
        "mad": mad,
        "threshold": round(threshold, 2),
        "anomalies": anomalies,
        "anomaly_count": len(anomalies),
        "post_count": len(scored),
        "max_score": values[-1] if values else 0,
    }


def social_bot_likelihood_signals(profile: dict, posts: list[Any] | None = None) -> dict[str, Any]:
    """Sinais heurísticos de conta automatizada em perfil público.

    Pontua indícios como avatar padrão, bio vazia, razão seguidores/
    seguidos extrema, volume alto de posts, horários regulares demais e
    conta muito recente. O resultado é um escore de 0 a 1 com os sinais
    encontrados — heurística de triagem, não uma prova de automação.
    """
    if not isinstance(profile, dict):
        raise ValidationError("profile deve ser um dicionário")
    signals: list[str] = []
    score = 0.0
    if profile.get("default_avatar"):
        signals.append("avatar padrão")
        score += 0.15
    if not _text(profile.get("bio") or profile.get("description"), 1000).strip():
        signals.append("bio vazia")
        score += 0.10
    followers = _int_or_none(profile.get("followers"))
    following = _int_or_none(profile.get("following"))
    if followers is not None and following is not None:
        if following > 0 and followers / following < 0.05 and following >= 100:
            signals.append("segue muito mais do que é seguido")
            score += 0.15
        if followers == 0 and following >= 500:
            signals.append("nenhum seguidor com muitos seguidos")
            score += 0.10
    created = _parse_date(profile.get("created_at"))
    if created is not None and (datetime.now(timezone.utc) - created).days < 30:
        signals.append("conta criada há menos de 30 dias")
        score += 0.10
    items = _validate_posts(posts or [])
    dates = _post_dates(items)
    if len(dates) >= 10:
        span_days = max((dates[-1] - dates[0]).total_seconds() / 86400.0, 1 / 1440.0)
        per_day = len(dates) / span_days
        if per_day >= 50:
            signals.append(f"volume muito alto: {per_day:.0f} posts/dia")
            score += 0.20
        elif per_day >= 20:
            signals.append(f"volume alto: {per_day:.0f} posts/dia")
            score += 0.10
        hours = Counter(date.hour for date in dates)
        if len(hours) <= 2 and len(dates) >= 20:
            signals.append("posts concentrados em 1-2 horas do dia")
            score += 0.10
    if not _text(profile.get("display_name") or profile.get("name"), 200).strip():
        signals.append("sem nome de exibição")
        score += 0.05
    score = round(min(score, 1.0), 3)
    if score >= 0.6:
        reading = "alta probabilidade de automação (triagem)"
    elif score >= 0.3:
        reading = "sinais moderados de automação"
    else:
        reading = "poucos sinais de automação"
    return {
        "bot_score": score,
        "signals": signals,
        "signal_count": len(signals),
        "reading": reading,
        "post_count": len(items),
    }


def social_suspicious_growth_signals(snapshots: list[dict]) -> dict[str, Any]:
    """Sinais de crescimento suspeito a partir de snapshots públicos.

    Recebe snapshots ``{date, followers}`` em ordem qualquer e aponta
    saltos de seguidores (ganho diário acima de 3x a mediana dos ganhos, ou
    ganho único acima de 50% da base) que sugerem compra de seguidores.
    """
    if not isinstance(snapshots, list) or len(snapshots) < 3:
        raise ValidationError("são necessários ao menos 3 snapshots")
    parsed: list[tuple[datetime, int]] = []
    for snap in snapshots:
        if not isinstance(snap, dict):
            continue
        date = _parse_date(snap.get("date") or snap.get("created_at"))
        followers = _int_or_none(snap.get("followers"))
        if date is not None and followers is not None and followers >= 0:
            parsed.append((date, followers))
    parsed.sort()
    if len(parsed) < 3:
        raise ValidationError("são necessários ao menos 3 snapshots válidos com data e seguidores")
    jumps: list[dict[str, Any]] = []
    gains: list[float] = []
    for i in range(1, len(parsed)):
        days = max((parsed[i][0] - parsed[i - 1][0]).total_seconds() / 86400.0, 1 / 1440.0)
        gain = parsed[i][1] - parsed[i - 1][1]
        gains.append(gain / days)
        jumps.append({
            "from": parsed[i - 1][0].isoformat(),
            "to": parsed[i][0].isoformat(),
            "from_followers": parsed[i - 1][1],
            "to_followers": parsed[i][1],
            "gain": gain,
            "gain_per_day": round(gain / days, 1),
            "pct_change": round(gain / parsed[i - 1][1] * 100, 1) if parsed[i - 1][1] else 0.0,
        })
    sorted_gains = sorted(gains)
    median_gain = sorted_gains[len(sorted_gains) // 2]
    suspicious = [
        jump for jump in jumps
        if (median_gain > 0 and jump["gain_per_day"] > 3 * median_gain)
        or jump["pct_change"] > 50
    ]
    return {
        "snapshots": len(parsed),
        "first_followers": parsed[0][1],
        "last_followers": parsed[-1][1],
        "total_gain": parsed[-1][1] - parsed[0][1],
        "median_gain_per_day": round(median_gain, 1),
        "jumps": jumps,
        "suspicious_jumps": suspicious,
        "suspicious": bool(suspicious),
    }


# ---------------------------------------------------------------------------
# Avatar e capa


def _paeth(left: int, up: int, up_left: int) -> int:
    """Preditor de Paeth usado pelo filtro de PNG."""
    estimate = left + up - up_left
    p_left = abs(estimate - left)
    p_up = abs(estimate - up)
    p_up_left = abs(estimate - up_left)
    if p_left <= p_up and p_left <= p_up_left:
        return left
    if p_up <= p_up_left:
        return up
    return up_left


def _decode_png(data: bytes) -> tuple[list[int], int, int]:
    """Decodifica um PNG 8 bits não entrelaçado em pixels em escala de cinza."""
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValidationError("a imagem não é um PNG válido")
    offset = 8
    width = height = 0
    bit_depth = color_type = 0
    palette: list[tuple[int, int, int]] = []
    raw = bytearray()
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        chunk = data[offset + 4:offset + 8]
        payload = data[offset + 8:offset + 8 + length]
        offset += 12 + length
        if chunk == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", payload[:10])
            if bit_depth != 8:
                raise ValidationError("só PNG de 8 bits por canal é suportado")
            if color_type not in (0, 2, 3, 4, 6):
                raise ValidationError(f"tipo de cor PNG não suportado: {color_type}")
        elif chunk == b"PLTE":
            palette = [(payload[i], payload[i + 1], payload[i + 2]) for i in range(0, len(payload) - 2, 3)]
        elif chunk == b"IDAT":
            raw.extend(payload)
        elif chunk == b"IEND":
            break
    if not width or not height or not raw:
        raise ValidationError("PNG sem dados de imagem")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    try:
        decompressed = zlib.decompress(bytes(raw))
    except zlib.error as exc:
        raise ValidationError("dados PNG corrompidos") from exc
    stride = width * channels
    pixels: list[int] = []
    previous = bytearray(stride)
    pos = 0
    for _row in range(height):
        if pos >= len(decompressed):
            raise ValidationError("dados PNG truncados")
        filter_type = decompressed[pos]
        pos += 1
        line = bytearray(decompressed[pos:pos + stride])
        pos += stride
        if len(line) < stride:
            raise ValidationError("dados PNG truncados")
        for i in range(stride):
            left = line[i - channels] if i >= channels else 0
            up = previous[i]
            up_left = previous[i - channels] if i >= channels else 0
            if filter_type == 1:
                line[i] = (line[i] + left) & 0xFF
            elif filter_type == 2:
                line[i] = (line[i] + up) & 0xFF
            elif filter_type == 3:
                line[i] = (line[i] + (left + up) // 2) & 0xFF
            elif filter_type == 4:
                line[i] = (line[i] + _paeth(left, up, up_left)) & 0xFF
            elif filter_type != 0:
                raise ValidationError(f"filtro PNG não suportado: {filter_type}")
        previous = line
        for x in range(width):
            base = x * channels
            if color_type == 0:
                pixels.append(line[base])
            elif color_type == 2:
                pixels.append((line[base] * 299 + line[base + 1] * 587 + line[base + 2] * 114) // 1000)
            elif color_type == 3:
                index = line[base]
                if index >= len(palette):
                    raise ValidationError("índice de paleta PNG fora do alcance")
                r, g, b = palette[index]
                pixels.append((r * 299 + g * 587 + b * 114) // 1000)
            elif color_type == 4:
                pixels.append(line[base])
            else:
                pixels.append((line[base] * 299 + line[base + 1] * 587 + line[base + 2] * 114) // 1000)
    return pixels, width, height


def _resize_gray(pixels: list[int], width: int, height: int, new_size: int = 9) -> list[int]:
    """Reduz uma imagem em cinza para ``new_size`` x ``new_size`` por média de blocos."""
    out: list[int] = []
    for row in range(new_size):
        y0 = row * height // new_size
        y1 = max((row + 1) * height // new_size, y0 + 1)
        for col in range(new_size):
            x0 = col * width // new_size
            x1 = max((col + 1) * width // new_size, x0 + 1)
            total = 0
            count = 0
            for y in range(y0, y1):
                for x in range(x0, x1):
                    total += pixels[y * width + x]
                    count += 1
            out.append(total // max(count, 1))
    return out


def _image_hashes(data: bytes) -> dict[str, str]:
    """Calcula aHash e dHash (hex) de uma imagem PNG."""
    pixels, width, height = _decode_png(data)
    small = _resize_gray(pixels, width, height, 8)
    mean = sum(small) / len(small)
    ahash = 0
    for i, value in enumerate(small):
        if value >= mean:
            ahash |= 1 << (63 - i)
    wide = _resize_gray(pixels, width, height, 9)
    # dHash usa grade 9x8: compara vizinhos horizontais.
    dhash = 0
    bit = 0
    for row in range(8):
        for col in range(8):
            left = wide[row * 9 + col]
            right = wide[row * 9 + col + 1]
            if left > right:
                dhash |= 1 << (63 - bit)
            bit += 1
    return {"ahash": f"{ahash:016x}", "dhash": f"{dhash:016x}"}


def _hamming(hex_a: str, hex_b: str) -> int:
    """Distância de Hamming entre dois hashes hexadecimais."""
    try:
        return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")
    except ValueError:
        return 64


def social_profile_picture_hash_compare(image: bytes, corpus: list[dict], max_distance: int = 10) -> dict[str, Any]:
    """Compara hash perceptual do avatar com corpus local.

    Calcula aHash e dHash do PNG do avatar e compara com cada entrada do
    corpus (que traz ``ahash``/``dhash`` hex ou os bytes da imagem em
    ``image``). Entradas com distância de Hamming até ``max_distance`` em
    um dos hashes são devolvidas como prováveis reutilizações do avatar.
    """
    if not isinstance(image, (bytes, bytearray)) or not image:
        raise ValidationError("image deve ser bytes não vazios de um PNG")
    if not isinstance(corpus, list):
        raise ValidationError("corpus deve ser uma lista")
    if isinstance(max_distance, bool) or not isinstance(max_distance, int) or max_distance < 0 or max_distance > 64:
        raise ValidationError("max_distance deve ser um inteiro entre 0 e 64")
    target = _image_hashes(bytes(image))
    matches: list[dict[str, Any]] = []
    for entry in corpus:
        if not isinstance(entry, dict):
            continue
        entry_hashes = {"ahash": _text(entry.get("ahash"), 32), "dhash": _text(entry.get("dhash"), 32)}
        if isinstance(entry.get("image"), (bytes, bytearray)) and entry["image"]:
            try:
                entry_hashes = _image_hashes(bytes(entry["image"]))
            except ValidationError:
                continue
        if not entry_hashes["ahash"] and not entry_hashes["dhash"]:
            continue
        dist_a = _hamming(target["ahash"], entry_hashes["ahash"]) if entry_hashes["ahash"] else 64
        dist_d = _hamming(target["dhash"], entry_hashes["dhash"]) if entry_hashes["dhash"] else 64
        best = min(dist_a, dist_d)
        if best <= max_distance:
            matches.append({
                "id": _text(entry.get("id") or entry.get("label"), 200),
                "ahash_distance": dist_a,
                "dhash_distance": dist_d,
                "distance": best,
            })
    matches.sort(key=lambda item: item["distance"])
    return {
        "ahash": target["ahash"],
        "dhash": target["dhash"],
        "matches": matches,
        "match_count": len(matches),
        "corpus_size": len(corpus),
    }


def social_avatar_change_timeline(snapshots: list[dict]) -> dict[str, Any]:
    """Linha do tempo de trocas de avatar em arquivos públicos.

    Recebe snapshots ``{date, avatar_url}`` e/ou ``{date, avatar_hash}`` e
    aponta quando o avatar mudou (URL ou hash diferente do anterior) e o
    intervalo entre trocas.
    """
    if not isinstance(snapshots, list) or len(snapshots) < 1:
        raise ValidationError("snapshots deve ser uma lista não vazia")
    parsed: list[dict[str, Any]] = []
    for snap in snapshots:
        if not isinstance(snap, dict):
            continue
        date = _parse_date(snap.get("date") or snap.get("created_at"))
        key = _text(snap.get("avatar_hash"), 200) or _text(snap.get("avatar_url"), 500)
        if date is not None and key:
            parsed.append({"date": date, "key": key, "avatar_url": _text(snap.get("avatar_url"), 500), "avatar_hash": _text(snap.get("avatar_hash"), 200)})
    parsed.sort(key=lambda item: item["date"])
    if not parsed:
        raise ValidationError("nenhum snapshot válido com data e avatar foi informado")
    changes: list[dict[str, Any]] = []
    for i in range(1, len(parsed)):
        if parsed[i]["key"] != parsed[i - 1]["key"]:
            changes.append({
                "date": parsed[i]["date"].isoformat(),
                "previous_date": parsed[i - 1]["date"].isoformat(),
                "days_since_previous": (parsed[i]["date"] - parsed[i - 1]["date"]).days,
                "previous_avatar": parsed[i - 1]["key"][:200],
                "new_avatar": parsed[i]["key"][:200],
            })
    return {
        "snapshots": len(parsed),
        "first_seen": parsed[0]["date"].isoformat(),
        "last_seen": parsed[-1]["date"].isoformat(),
        "distinct_avatars": len({item["key"] for item in parsed}),
        "changes": changes,
        "change_count": len(changes),
    }


_BANNER_PATTERNS = (
    re.compile(r"""<[^>]*(?:class|id)\s*=\s*["'][^"']*(?:banner|cover|header-image|profile-banner)[^"']*["'][^>]*>""", re.IGNORECASE),
    re.compile(r"""<img[^>]+(?:class|alt)\s*=\s*["'][^"']*(?:banner|cover)[^"']*["'][^>]*>""", re.IGNORECASE),
)


def social_banner_metadata_extract(page: str) -> dict[str, Any]:
    """Extrai metadados públicos da imagem de capa do perfil.

    Procura a URL da capa em meta tags (``og:image``) e em elementos de
    banner/capa do HTML, com largura, altura e texto alternativo quando
    presentes no markup.
    """
    raw = _validate_text(page, "page", max_len=_MAX_TEXT)
    tags = _meta_tags(raw)
    banner_url = tags.get("og:image") or tags.get("twitter:image") or ""
    width = _int_or_none(tags.get("og:image:width"))
    height = _int_or_none(tags.get("og:image:height"))
    alt = tags.get("og:image:alt") or ""
    if not banner_url:
        for pattern in _BANNER_PATTERNS:
            match = pattern.search(raw)
            if match:
                src = re.search(r"""src\s*=\s*["']([^"']+)["']""", match.group(0))
                if src:
                    banner_url = src.group(1)
                    width_match = re.search(r"""width\s*=\s*["']?(\d+)""", match.group(0))
                    height_match = re.search(r"""height\s*=\s*["']?(\d+)""", match.group(0))
                    alt_match = re.search(r"""alt\s*=\s*["']([^"']*)["']""", match.group(0))
                    width = _int_or_none(width_match.group(1)) if width_match else None
                    height = _int_or_none(height_match.group(1)) if height_match else None
                    alt = alt_match.group(1) if alt_match else ""
                    break
    return {
        "found": bool(banner_url),
        "banner_url": banner_url,
        "width": width,
        "height": height,
        "alt": alt,
        "og_image": tags.get("og:image") or "",
    }


_PINNED_PATTERNS = (
    re.compile(r"data-testid\s*=\s*[\"'][^\"']*pinned[^\"']*[\"']", re.IGNORECASE),
    re.compile(r"aria-label\s*=\s*[\"'][^\"']*fixad[oa][^\"']*[\"']", re.IGNORECASE),
    re.compile(r"aria-label\s*=\s*[\"'][^\"']*pinned[^\"']*[\"']", re.IGNORECASE),
    re.compile(r">\s*Pinned\s*<", re.IGNORECASE),
    re.compile(r">\s*Fixado\s*<", re.IGNORECASE),
)


def social_pinned_post_extract(page: str) -> dict[str, Any]:
    """Extrai post fixado público do perfil.

    Procura marcadores de post fixado no HTML (``pinned``/``fixado`` em
    atributos ou texto) e devolve o trecho de texto próximo ao marcador.
    """
    raw = _validate_text(page, "page", max_len=_MAX_TEXT)
    for pattern in _PINNED_PATTERNS:
        match = pattern.search(raw)
        if match:
            start = max(match.start() - 200, 0)
            end = min(match.end() + 800, len(raw))
            snippet = _strip_tags(raw[start:end])
            text_match = re.search(r"[A-Za-zÀ-ÿ0-9][^<>]{20,500}", snippet)
            return {
                "found": True,
                "marker": _strip_tags(match.group(0))[:120],
                "text": text_match.group(0).strip()[:500] if text_match else snippet[:500],
                "snippet": snippet[:500],
            }
    return {"found": False, "marker": "", "text": "", "snippet": ""}


# ---------------------------------------------------------------------------
# Localização, tempo, idioma, sentimento e tópicos


def social_location_signals_extract(profile: dict, posts: list[Any] | None = None) -> dict[str, Any]:
    """Localização declarada publicamente no perfil e nos posts.

    Lê os campos declarados (localização, fuso horário, site) e os
    marcadores ``📍`` e campos ``location``/``place`` dos posts. Só usa o
    que o próprio usuário declarou publicamente; nada aqui infere endereço
    ou rastreia deslocamento.
    """
    if not isinstance(profile, dict):
        raise ValidationError("profile deve ser um dicionário")
    declared = _text(profile.get("location"), 200)
    timezone_field = _text(profile.get("timezone") or profile.get("time_zone"), 100)
    website = _text(profile.get("website") or profile.get("website_url"), 500)
    signals: list[str] = []
    if declared:
        signals.append(f"declarado no perfil: {declared}")
    if timezone_field:
        signals.append(f"fuso declarado: {timezone_field}")
    post_locations: Counter[str] = Counter()
    for post in _validate_posts(posts or []):
        text = _post_text(post)
        marker = re.search(r"📍\s*([^,\n]{2,80})", text)
        if marker:
            post_locations[marker.group(1).strip()] += 1
        if isinstance(post, dict):
            for key in ("location", "place", "geo"):
                value = _text(post.get(key), 200)
                if value:
                    post_locations[value] += 1
    if post_locations:
        signals.append(f"locais citados em posts: {', '.join(loc for loc, _ in post_locations.most_common(5))}")
    return {
        "declared_location": declared,
        "timezone_field": timezone_field,
        "website": website,
        "post_locations": dict(post_locations),
        "signals": signals,
        "has_location_signal": bool(declared or post_locations),
    }


def social_timezone_infer_posts(posts: list[Any]) -> dict[str, Any]:
    """Infere fuso horário a partir dos horários públicos de postagem.

    Assume que a maior parte da atividade acontece entre 08h e 23h no
    horário local e testa cada deslocamento UTC de -12 a +14, escolhendo os
    que mais concentram posts nessa janela. É uma inferência fraca, útil
    só como triagem.
    """
    items = _validate_posts(posts)
    hours = [parsed.hour + parsed.minute / 60.0 for parsed in (_post_date(post) for post in items) if parsed is not None]
    if len(hours) < 5:
        raise ValidationError("são necessários ao menos 5 posts com data válida")
    scores: list[dict[str, Any]] = []
    for offset in range(-12, 15):
        inside = sum(1 for hour in hours if 8 <= (hour + offset) % 24 < 23)
        scores.append({"utc_offset": offset, "inside_window": inside, "share": round(inside / len(hours), 3)})
    scores.sort(key=lambda item: item["share"], reverse=True)
    best = scores[0]
    return {
        "best_offsets": scores[:3],
        "best_offset": best["utc_offset"],
        "best_share": best["share"],
        "post_count": len(hours),
        "note": "inferência fraca: assume atividade local entre 08h e 23h",
    }


def social_language_shift_detect(posts: list[Any]) -> dict[str, Any]:
    """Detecta mudança de idioma ao longo dos posts públicos.

    Divide os posts em dois períodos (metade inicial e metade final, por
    data) e compara o idioma dominante de cada um. Devolve também a
    sequência de idiomas por post.
    """
    items = _validate_posts(posts)
    dated: list[tuple[datetime, str]] = []
    for post in items:
        parsed = _post_date(post)
        if parsed is not None:
            dated.append((parsed, _post_text(post)))
    if len(dated) < 4:
        raise ValidationError("são necessários ao menos 4 posts com data válida")
    dated.sort()
    half = len(dated) // 2
    first = Counter(_detect_language(text) for _date, text in dated[:half])
    second = Counter(_detect_language(text) for _date, text in dated[half:])
    first_lang = first.most_common(1)[0][0]
    second_lang = second.most_common(1)[0][0]
    return {
        "first_period_language": first_lang,
        "first_period_distribution": dict(first),
        "second_period_language": second_lang,
        "second_period_distribution": dict(second),
        "shift_detected": first_lang != second_lang and first_lang != "desconhecido" and second_lang != "desconhecido",
        "sequence": [
            {"date": date.isoformat(), "language": _detect_language(text)}
            for date, text in dated
        ],
        "post_count": len(dated),
    }


def social_sentiment_profile_posts(posts: list[Any]) -> dict[str, Any]:
    """Perfil de sentimento dos posts públicos por léxico offline.

    Pontua cada post com léxicos embutidos de PT-BR e EN (palavras
    positivas menos negativas) e agrega a distribuição positivo/neutro/
    negativo. Triagem por léxico, sem modelo: ironia e contexto escapam.
    """
    items = _validate_posts(posts)
    lexicon: dict[str, set[str]] = {"positivo": set(), "negativo": set()}
    for lang in _SENTIMENT.values():
        lexicon["positivo"] |= lang["positivo"]
        lexicon["negativo"] |= lang["negativo"]
    per_post: list[dict[str, Any]] = []
    distribution: Counter[str] = Counter()
    total_score = 0
    for index, post in enumerate(items):
        words = _tokenize(_post_text(post))
        pos = sum(1 for word in words if word in lexicon["positivo"])
        neg = sum(1 for word in words if word in lexicon["negativo"])
        score = pos - neg
        label = "positivo" if score > 0 else "negativo" if score < 0 else "neutro"
        distribution[label] += 1
        total_score += score
        per_post.append({"index": index, "score": score, "label": label, "positive_words": pos, "negative_words": neg})
    total = len(items)
    return {
        "distribution": dict(distribution),
        "dominant_sentiment": distribution.most_common(1)[0][0] if distribution else "",
        "mean_score": round(total_score / total, 3) if total else 0.0,
        "per_post": per_post,
        "post_count": total,
    }


def social_topic_profile_posts(posts: list[Any], topics: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """Tópicos recorrentes nos posts públicos do alvo.

    Conta ocorrências das palavras-chave de cada tópico (padrão embutido
    ou mapa informado pelo operador) e devolve os tópicos ordenados por
    ocorrência, com a fração de posts cobertos.
    """
    items = _validate_posts(posts)
    topic_map = topics if topics is not None else _DEFAULT_TOPICS
    if not isinstance(topic_map, dict) or not topic_map:
        raise ValidationError("topics deve ser um dicionário não vazio")
    normalized_map: dict[str, set[str]] = {}
    for topic, keywords in topic_map.items():
        words: set[str] = set()
        for keyword in keywords or []:
            words.update(_tokenize(str(keyword)))
        normalized_map[topic] = words
    counts: Counter[str] = Counter()
    posts_with: Counter[str] = Counter()
    tagged_indices: set[int] = set()
    for index, post in enumerate(items):
        words = set(_tokenize(_post_text(post)))
        for topic, keywords in normalized_map.items():
            hits = len(words & keywords)
            if hits:
                counts[topic] += hits
                posts_with[topic] += 1
                tagged_indices.add(index)
    total = len(items)
    return {
        "topics": [
            {
                "topic": topic,
                "hits": count,
                "posts": posts_with[topic],
                "post_share": round(posts_with[topic] / total, 3) if total else 0.0,
            }
            for topic, count in counts.most_common()
        ],
        "post_count": total,
        "untagged_posts": total - len(tagged_indices),
    }


_CAPITALIZED_RE = re.compile(r"\b([A-ZÀ-Ý][a-zà-ÿ]{2,}(?:\s+[A-ZÀ-Ý][a-zà-ÿ]{2,}){0,3})\b")


def social_named_entity_profile(posts: list[Any], top_n: int = 20) -> dict[str, Any]:
    """Entidades citadas nos posts públicos do alvo.

    Extrai pessoas (menções ``@``), sequências de palavras capitalizadas
    (nomes próprios e organizações) e domínios citados, por contagem
    offline. Não é NER estatístico: nomes no início de frase podem vazar.
    """
    items = _validate_posts(posts)
    top = _validate_limit(top_n, default=20, maximum=100)
    people: Counter[str] = Counter()
    names: Counter[str] = Counter()
    domains: Counter[str] = Counter()
    for post in items:
        text = _post_text(post)
        for mention in _MENTION_RE.findall(text):
            people[mention.lower()] += 1
        for match in _CAPITALIZED_RE.finditer(text):
            candidate = match.group(1)
            if candidate.split()[0] not in ("Eu", "O", "A", "Os", "As", "Um", "Uma", "De", "Em", "No", "Na"):
                names[candidate] += 1
        for url in _URL_RE.findall(text):
            host = urlsplit(url).hostname or ""
            if host:
                domains[host.lower()] += 1
    return {
        "people": [{"entity": name, "count": count} for name, count in people.most_common(top)],
        "names": [{"entity": name, "count": count} for name, count in names.most_common(top)],
        "domains": [{"entity": name, "count": count} for name, count in domains.most_common(top)],
        "distinct_people": len(people),
        "distinct_names": len(names),
        "distinct_domains": len(domains),
        "post_count": len(items),
    }


def social_url_domain_profile(posts: list[Any], top_n: int = 20) -> dict[str, Any]:
    """Domínios mais linkados nos posts públicos.

    Extrai as URLs dos textos dos posts, agrupa por domínio e devolve os
    mais frequentes com a fração de posts em que aparecem.
    """
    items = _validate_posts(posts)
    top = _validate_limit(top_n, default=20, maximum=100)
    counts: Counter[str] = Counter()
    posts_with: Counter[str] = Counter()
    for post in items:
        hosts = set()
        for url in _URL_RE.findall(_post_text(post)):
            host = urlsplit(url).hostname or ""
            if host:
                host = host.lower()
                counts[host] += 1
                hosts.add(host)
        for host in hosts:
            posts_with[host] += 1
    total = len(items)
    return {
        "domains": [
            {
                "domain": domain,
                "count": count,
                "post_share": round(posts_with[domain] / total, 3) if total else 0.0,
            }
            for domain, count in counts.most_common(top)
        ],
        "distinct_domains": len(counts),
        "total_urls": sum(counts.values()),
        "post_count": total,
    }

# ---------------------------------------------------------------------------
# Encurtadores e plataformas (rede pública, sem chave)


def social_shortlink_expand_public(url: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Expande encurtador público via HEAD e registra destino final.

    Segue os redirecionamentos do encurtador (o cliente já os valida) e
    devolve a URL final, a cadeia de redirecionamentos e o status. Só
    aceita URLs https.
    """
    target = _validate_url(url)
    fetch = _resolve_fetcher(fetcher)
    host = urlsplit(target).hostname or ""
    result = fetch(
        target,
        headers={"Accept": "*/*"},
        allowed_hosts=(host,),
        max_bytes=_MAX_BYTES,
        timeout=_TIMEOUT,
    )
    if result.status >= 400:
        raise NetworkError(f"o encurtador respondeu HTTP {result.status}")
    return {
        "original_url": target,
        "final_url": result.final_url or target,
        "redirects": list(result.redirects or []),
        "redirect_count": len(result.redirects or []),
        "status": result.status,
        "expanded": (result.final_url or target) != target,
    }


def _youtube_video_id(value: str) -> str:
    """Extrai o ID de vídeo (11 chars) de um ID puro ou de uma URL do YouTube."""
    raw = value.strip()
    if _YOUTUBE_ID_RE.fullmatch(raw):
        return raw
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValidationError(f"URL de vídeo inválida: {value!r}") from exc
    if parts.hostname and parts.hostname.lower() in ("www.youtube.com", "youtube.com", "youtu.be", "m.youtube.com"):
        if parts.hostname.lower() == "youtu.be":
            candidate = parts.path.strip("/")
            if _YOUTUBE_ID_RE.fullmatch(candidate):
                return candidate
        query = dict(pair.split("=", 1) for pair in parts.query.split("&") if "=" in pair)
        candidate = query.get("v", "")
        if _YOUTUBE_ID_RE.fullmatch(candidate):
            return candidate
        segments = [item for item in parts.path.split("/") if item]
        if segments and segments[0] in ("embed", "shorts", "live", "v") and len(segments) > 1 and _YOUTUBE_ID_RE.fullmatch(segments[1]):
            return segments[1]
    raise ValidationError(f"ID ou URL de vídeo do YouTube inválido: {value!r}")


def social_youtube_video_metadata_public(video: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Metadados públicos de um vídeo do YouTube via oEmbed e RSS.

    Usa o endpoint oEmbed (título, autor, provedor, miniatura) e o feed
    RSS do canal quando o ID do canal puder ser resolvido. Vídeo
    inexistente devolve ``found: False``.
    """
    if not isinstance(video, str) or not video.strip():
        raise ValidationError("video deve ser uma string não vazia")
    fetch = _resolve_fetcher(fetcher)
    video_id = _youtube_video_id(video)
    watch_url = f"https://www.youtube.com/watch?v={video_id}"
    data = _fetch_json(
        f"https://www.youtube.com/oembed?{urlencode({'url': watch_url, 'format': 'json'})}",
        ("www.youtube.com",),
        fetch,
    )
    if not isinstance(data, dict):
        return {"video_id": video_id, "watch_url": watch_url, "found": False, "title": "", "author_name": "", "author_url": ""}
    return {
        "video_id": video_id,
        "watch_url": watch_url,
        "found": True,
        "title": _text(data.get("title")),
        "author_name": _text(data.get("author_name")),
        "author_url": _text(data.get("author_url")),
        "provider_name": _text(data.get("provider_name")),
        "thumbnail_url": _text(data.get("thumbnail_url"), 500),
        "type": _text(data.get("type"), 20),
        "html": _text(data.get("html"), 1000),
    }


def social_youtube_playlist_public(playlist: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista vídeos públicos de uma playlist do YouTube.

    Lê o feed RSS público da playlist (``videos.xml?playlist_id=``) e
    devolve título, link e data de publicação de cada vídeo. Aceita o ID
    da playlist ou a URL completa.
    """
    if not isinstance(playlist, str) or not playlist.strip():
        raise ValidationError("playlist deve ser uma string não vazia")
    fetch = _resolve_fetcher(fetcher)
    top = _validate_limit(limit, default=25, maximum=100)
    raw = playlist.strip()
    playlist_id = raw
    if raw.startswith(("http://", "https://")):
        try:
            query = dict(pair.split("=", 1) for pair in urlsplit(raw).query.split("&") if "=" in pair)
        except ValueError as exc:
            raise ValidationError(f"URL de playlist inválida: {playlist!r}") from exc
        playlist_id = query.get("list", "")
    if not _YOUTUBE_PLAYLIST_RE.fullmatch(playlist_id):
        raise ValidationError(f"ID de playlist do YouTube inválido: {playlist!r}")
    url = f"https://www.youtube.com/feeds/videos.xml?playlist_id={playlist_id}"
    text, _result = _fetch_text(
        url,
        ("www.youtube.com",),
        fetch,
        accept="application/rss+xml, application/atom+xml, application/xml, text/xml",
    )
    if text is None:
        return []
    items, _channel = _rss_items(text.encode("utf-8"), top)
    return [
        {
            "title": item["title"],
            "link": item["link"],
            "video_id": _youtube_video_id(item["link"]) if item["link"] else "",
            "published_at": _iso(item["pub_date"]),
            "description": item["description"],
        }
        for item in items
        if item["link"] or item["title"]
    ]


def social_youtube_channel_video_list_rss(channel_id: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Lista vídeos públicos de um canal via feed RSS.

    Lê o feed público ``videos.xml?channel_id=`` do YouTube. O canal é o
    ID ``UC...`` de 24 caracteres.
    """
    if not isinstance(channel_id, str) or not _CHANNEL_ID_RE.fullmatch(channel_id.strip()):
        raise ValidationError(f"channel_id inválido (esperado UC... com 24 caracteres): {channel_id!r}")
    fetch = _resolve_fetcher(fetcher)
    top = _validate_limit(limit, default=25, maximum=100)
    url = f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id.strip()}"
    text, _result = _fetch_text(
        url,
        ("www.youtube.com",),
        fetch,
        accept="application/rss+xml, application/atom+xml, application/xml, text/xml",
    )
    if text is None:
        return []
    items, _channel = _rss_items(text.encode("utf-8"), top)
    return [
        {
            "title": item["title"],
            "link": item["link"],
            "video_id": _youtube_video_id(item["link"]) if item["link"] else "",
            "published_at": _iso(item["pub_date"]),
            "description": item["description"],
        }
        for item in items
        if item["link"] or item["title"]
    ]


def social_twitch_channel_public(channel: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Dados públicos de um canal da Twitch.

    Lê a página pública do canal e extrai título, descrição e imagem das
    meta tags. Canal inexistente devolve ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    name = _validate_handle(channel, "channel")
    url = f"https://www.twitch.tv/{quote(name, safe='')}"
    text, result = _fetch_text(url, ("www.twitch.tv",), fetch)
    if text is None:
        return {"channel": name, "url": url, "found": False, "status": result.status, "title": "", "description": ""}
    tags = _meta_tags(text)
    return {
        "channel": name,
        "url": result.final_url or url,
        "found": True,
        "title": tags.get("og:title") or tags.get("twitter:title") or tags.get("title", ""),
        "description": tags.get("og:description") or tags.get("twitter:description") or tags.get("description", ""),
        "profile_image": tags.get("og:image") or tags.get("twitter:image") or "",
    }


def social_twitch_stream_schedule_signals(streams: list[dict]) -> dict[str, Any]:
    """Sinais de grade de transmissões a partir de dados públicos.

    Recebe transmissões ``{started_at, duration_minutes?, title?}`` e
    aponta os dias da semana e as horas mais comuns, a duração média e a
    regularidade (desvio dos intervalos entre inícios). Precisa de ao
    menos 3 transmissões com data válida.
    """
    if not isinstance(streams, list) or len(streams) < 3:
        raise ValidationError("são necessárias ao menos 3 transmissões")
    starts: list[datetime] = []
    durations: list[float] = []
    for stream in streams:
        if not isinstance(stream, dict):
            continue
        parsed = _parse_date(stream.get("started_at") or stream.get("date"))
        if parsed is None:
            continue
        starts.append(parsed)
        duration = _int_or_none(stream.get("duration_minutes"))
        if duration is not None and duration > 0:
            durations.append(float(duration))
    if len(starts) < 3:
        raise ValidationError("são necessárias ao menos 3 transmissões com data válida")
    starts.sort()
    weekday_counts = Counter(date.weekday() for date in starts)
    hour_counts = Counter(date.hour for date in starts)
    gaps = [(starts[i + 1] - starts[i]).total_seconds() / 86400.0 for i in range(len(starts) - 1)]
    mean_gap = sum(gaps) / len(gaps)
    variance = sum((gap - mean_gap) ** 2 for gap in gaps) / len(gaps)
    return {
        "stream_count": len(starts),
        "first_stream": starts[0].isoformat(),
        "last_stream": starts[-1].isoformat(),
        "peak_weekday": _WEEKDAYS_PT[weekday_counts.most_common(1)[0][0]],
        "weekday_counts": { _WEEKDAYS_PT[day]: weekday_counts.get(day, 0) for day in range(7)},
        "peak_hour": hour_counts.most_common(1)[0][0],
        "hour_counts": {str(hour): hour_counts.get(hour, 0) for hour in range(24)},
        "mean_gap_days": round(mean_gap, 2),
        "gap_stddev_days": round(math.sqrt(variance), 2),
        "regular": math.sqrt(variance) < 1.0 and mean_gap > 0,
        "mean_duration_minutes": round(sum(durations) / len(durations), 1) if durations else None,
    }


def social_reddit_subreddit_activity(username: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Atividade pública de um usuário por subreddit.

    Lê o JSON público de posts enviados (``/user/<nome>/submitted.json``)
    e agrega contagem e karma por subreddit. Usuário inexistente devolve
    listas vazias.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    top = _validate_limit(limit, default=25, maximum=100)
    data = _fetch_json(
        f"https://www.reddit.com/user/{quote(user, safe='')}/submitted.json?limit={top}&raw_json=1",
        ("www.reddit.com",),
        fetch,
    )
    if data is None:
        return {"username": user, "found": False, "subreddits": [], "post_count": 0}
    if not isinstance(data, dict):
        raise NetworkError("a API do Reddit devolveu uma resposta inesperada")
    children = ((data.get("data") or {}).get("children") or [])
    by_sub: dict[str, dict[str, Any]] = {}
    posts: list[dict[str, Any]] = []
    for child in children:
        item = (child or {}).get("data") or {}
        if not isinstance(item, dict):
            continue
        sub = _text(item.get("subreddit"), 120) or "desconhecido"
        entry = by_sub.setdefault(sub, {"subreddit": sub, "posts": 0, "total_score": 0, "total_comments": 0})
        entry["posts"] += 1
        entry["total_score"] += _int_or_none(item.get("score")) or 0
        entry["total_comments"] += _int_or_none(item.get("num_comments")) or 0
        posts.append({
            "id": _text(item.get("id"), 20),
            "title": _text(item.get("title"), 500),
            "subreddit": sub,
            "score": _int_or_none(item.get("score")) or 0,
            "num_comments": _int_or_none(item.get("num_comments")) or 0,
            "created_utc": _iso(item.get("created_utc")),
        })
    return {
        "username": user,
        "found": True,
        "subreddits": sorted(by_sub.values(), key=lambda entry: entry["posts"], reverse=True),
        "post_count": len(posts),
        "posts": posts,
    }


def social_reddit_comment_karma_profile(username: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Perfil de karma e comentários públicos no Reddit.

    Lê o JSON público ``about`` (karma) e os comentários recentes
    (``/user/<nome>/comments.json``). Usuário inexistente devolve
    ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    top = _validate_limit(limit, default=25, maximum=100)
    about = _fetch_json(
        f"https://www.reddit.com/user/{quote(user, safe='')}/about.json?raw_json=1",
        ("www.reddit.com",),
        fetch,
    )
    if about is None:
        return {"username": user, "found": False}
    if not isinstance(about, dict):
        raise NetworkError("a API do Reddit devolveu uma resposta inesperada")
    info = about.get("data") or {}
    comments_data = _fetch_json(
        f"https://www.reddit.com/user/{quote(user, safe='')}/comments.json?limit={top}&raw_json=1",
        ("www.reddit.com",),
        fetch,
    )
    comments: list[dict[str, Any]] = []
    scores: list[int] = []
    subreddits: Counter[str] = Counter()
    if isinstance(comments_data, dict):
        for child in ((comments_data.get("data") or {}).get("children") or []):
            item = (child or {}).get("data") or {}
            if not isinstance(item, dict):
                continue
            score = _int_or_none(item.get("score")) or 0
            scores.append(score)
            subreddits[_text(item.get("subreddit"), 120) or "desconhecido"] += 1
            comments.append({
                "id": _text(item.get("id"), 20),
                "body": _text(item.get("body"), 500),
                "subreddit": _text(item.get("subreddit"), 120),
                "score": score,
                "created_utc": _iso(item.get("created_utc")),
            })
    return {
        "username": user,
        "found": True,
        "link_karma": _int_or_none(info.get("link_karma")) or 0,
        "comment_karma": _int_or_none(info.get("comment_karma")) or 0,
        "total_karma": _int_or_none(info.get("total_karma")) or 0,
        "created_utc": _iso(info.get("created_utc")),
        "is_gold": bool(info.get("is_gold")),
        "comment_count": len(comments),
        "mean_comment_score": round(sum(scores) / len(scores), 2) if scores else 0.0,
        "top_subreddits": [{"subreddit": sub, "comments": count} for sub, count in subreddits.most_common(10)],
        "comments": comments,
    }


def social_hackernews_submission_profile(username: str, limit: int = 20, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Submissões públicas de um usuário no Hacker News.

    Lê o perfil pela API Firebase pública e busca os itens enviados
    (stories e comentários) até o limite. Usuário inexistente devolve
    ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    top = _validate_limit(limit, default=20, maximum=100)
    data = _fetch_json(
        f"https://hacker-news.firebaseio.com/v0/user/{quote(user, safe='')}.json",
        ("hacker-news.firebaseio.com",),
        fetch,
        not_found=(),
    )
    if data is None:
        return {"username": user, "found": False, "karma": 0, "submissions": []}
    if not isinstance(data, dict):
        raise NetworkError("a API do Hacker News devolveu uma resposta inesperada")
    submitted = [item for item in (data.get("submitted") or []) if isinstance(item, int)][:top]
    submissions: list[dict[str, Any]] = []
    stories = 0
    comments = 0
    for item_id in submitted:
        item = _fetch_json(
            f"https://hacker-news.firebaseio.com/v0/item/{item_id}.json",
            ("hacker-news.firebaseio.com",),
            fetch,
            not_found=(),
        )
        if not isinstance(item, dict):
            continue
        kind = _text(item.get("type"), 20)
        if kind == "story":
            stories += 1
        elif kind == "comment":
            comments += 1
        submissions.append({
            "id": item_id,
            "type": kind,
            "title": _text(item.get("title"), 500),
            "url": _text(item.get("url"), 500),
            "score": _int_or_none(item.get("score")) or 0,
            "created": _iso(item.get("time")),
            "text": _text(item.get("text"), 500),
        })
    return {
        "username": user,
        "found": True,
        "karma": _int_or_none(data.get("karma")) or 0,
        "created": _iso(data.get("created")),
        "submitted_count": len(data.get("submitted") or []),
        "stories": stories,
        "comments": comments,
        "submissions": submissions,
    }


def social_stackoverflow_tag_profile(user_id: int, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Tags mais usadas por um usuário no Stack Overflow.

    Usa o endpoint público de tags do usuário da API Stack Exchange, que
    devolve as tags com contagem de perguntas e respostas. Erros da API
    viram ``NetworkError``.
    """
    fetch = _resolve_fetcher(fetcher)
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        raise ValidationError("user_id deve ser um inteiro positivo")
    data = _fetch_json(
        f"https://api.stackexchange.com/2.3/users/{user_id}/tags"
        "?order=desc&sort=popular&site=stackoverflow&pagesize=50",
        ("api.stackexchange.com",),
        fetch,
        not_found=(),
    )
    if not isinstance(data, dict):
        raise NetworkError("a API do Stack Exchange devolveu uma resposta inesperada")
    if data.get("error_id") is not None:
        raise NetworkError(f"Stack Exchange: {_text(data.get('error_message'), 300) or data.get('error_name')}")
    tags = []
    for item in data.get("items") or []:
        if not isinstance(item, dict):
            continue
        tags.append({
            "tag": _text(item.get("name"), 120),
            "count": _int_or_none(item.get("count")) or 0,
            "has_synonyms": bool(item.get("has_synonyms")),
            "is_moderator_only": bool(item.get("is_moderator_only")),
            "is_required": bool(item.get("is_required")),
        })
    return {"user_id": user_id, "tags": tags, "tag_count": len(tags)}


def social_devto_article_list_public(username: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Artigos públicos de um usuário no Dev.to.

    Lê a API pública de artigos por username (sem chave) e devolve título,
    URL, tags, reações e data de publicação.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    top = _validate_limit(limit, default=25, maximum=100)
    data = _fetch_json(
        f"https://dev.to/api/articles?{urlencode({'username': user, 'per_page': top})}",
        ("dev.to",),
        fetch,
    )
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("a API do Dev.to devolveu uma resposta inesperada")
    articles = []
    for item in data:
        if not isinstance(item, dict):
            continue
        articles.append({
            "id": item.get("id"),
            "title": _text(item.get("title"), 500),
            "url": _text(item.get("url"), 500),
            "description": _text(item.get("description"), 500),
            "tags": _text(item.get("tag_list"), 500),
            "positive_reactions_count": _int_or_none(item.get("positive_reactions_count")) or 0,
            "comments_count": _int_or_none(item.get("comments_count")) or 0,
            "published_at": _iso(item.get("published_at")),
            "reading_time_minutes": _int_or_none(item.get("reading_time_minutes")),
        })
    return articles


def _rss_author_public(url: str, hosts: tuple[str, ...], label: str, fetcher: Callable[..., FetchResult], limit: int) -> list[dict[str, Any]]:
    """Busca um feed RSS público de autor e normaliza os itens."""
    text, _result = _fetch_text(
        url,
        hosts,
        fetcher,
        accept="application/rss+xml, application/atom+xml, application/xml, text/xml",
    )
    if text is None:
        return []
    items, _channel = _rss_items(text.encode("utf-8"), limit)
    return [
        {
            "title": item["title"],
            "link": item["link"],
            "published_at": _iso(item["pub_date"]),
            "description": item["description"],
            "categories": item["categories"],
            "source": label,
        }
        for item in items
        if item["link"] or item["title"]
    ]


def social_medium_author_public_rss(username: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Artigos públicos de um autor no Medium via RSS.

    Lê o feed público ``medium.com/feed/@<usuário>`` e devolve título,
    link, data e categorias de cada artigo.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    top = _validate_limit(limit, default=25, maximum=100)
    return _rss_author_public(
        f"https://medium.com/feed/@{quote(user, safe='')}",
        ("medium.com",),
        "medium",
        fetch,
        top,
    )


def social_substack_author_public_rss(subdomain: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Publicações públicas de um autor no Substack via RSS.

    Lê o feed público ``<subdomínio>.substack.com/feed`` e devolve título,
    link, data e categorias de cada publicação.
    """
    fetch = _resolve_fetcher(fetcher)
    if not isinstance(subdomain, str) or not subdomain.strip():
        raise ValidationError("subdomain deve ser uma string não vazia")
    sub = subdomain.strip().lower()
    if not re.fullmatch(r"[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?", sub):
        raise ValidationError(f"subdomain inválido: {subdomain!r}")
    top = _validate_limit(limit, default=25, maximum=100)
    return _rss_author_public(
        f"https://{sub}.substack.com/feed",
        (f"{sub}.substack.com",),
        "substack",
        fetch,
        top,
    )

# ---------------------------------------------------------------------------
# Fediverso, Bluesky, Telegram, Discord, Instagram e TikTok


def _mastodon_parts(handle: str) -> tuple[str, str]:
    """Separa ``usuário@instância`` validando as duas partes."""
    if not isinstance(handle, str) or not handle.strip():
        raise ValidationError("handle deve ser uma string não vazia")
    value = handle.strip().lstrip("@")
    if "@" not in value:
        raise ValidationError("handle do Mastodon deve ser usuário@instância")
    user, _, instance = value.partition("@")
    if not _HANDLE_RE.fullmatch(user):
        raise ValidationError(f"usuário do Mastodon inválido: {handle!r}")
    return user, _validate_host(instance, "instância")


def social_mastodon_profile_public(handle: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Perfil público no Mastodon via WebFinger e API pública.

    Resolve o ator pelo WebFinger da instância e depois lê o perfil pela
    API ``/api/v1/accounts/lookup`` (sem chave). Conta inexistente devolve
    ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    user, instance = _mastodon_parts(handle)
    resource = f"acct:{user}@{instance}"
    webfinger = _fetch_json(
        f"https://{instance}/.well-known/webfinger?{urlencode({'resource': resource})}",
        (instance,),
        fetch,
    )
    if webfinger is None:
        return {"handle": f"{user}@{instance}", "instance": instance, "found": False}
    if not isinstance(webfinger, dict):
        raise NetworkError("o WebFinger devolveu uma resposta inesperada")
    data = _fetch_json(
        f"https://{instance}/api/v1/accounts/lookup?{urlencode({'acct': f'{user}@{instance}'})}",
        (instance,),
        fetch,
    )
    if data is None:
        return {"handle": f"{user}@{instance}", "instance": instance, "found": False}
    if not isinstance(data, dict):
        raise NetworkError("a API do Mastodon devolveu uma resposta inesperada")
    fields = []
    for field in data.get("fields") or []:
        if isinstance(field, dict):
            fields.append({"name": _text(field.get("name"), 120), "value": _strip_tags(_text(field.get("value"), 500))})
    return {
        "handle": f"{user}@{instance}",
        "instance": instance,
        "found": True,
        "id": _text(data.get("id"), 40),
        "username": _text(data.get("username"), 120),
        "display_name": _text(data.get("display_name"), 200),
        "acct": _text(data.get("acct"), 200),
        "note": _strip_tags(_text(data.get("note"), 1000)),
        "url": _text(data.get("url"), 500),
        "avatar": _text(data.get("avatar"), 500),
        "header": _text(data.get("header"), 500),
        "followers_count": _int_or_none(data.get("followers_count")) or 0,
        "following_count": _int_or_none(data.get("following_count")) or 0,
        "statuses_count": _int_or_none(data.get("statuses_count")) or 0,
        "created_at": _iso(data.get("created_at")),
        "bot": bool(data.get("bot")),
        "locked": bool(data.get("locked")),
        "fields": fields,
    }


def social_mastodon_instance_info(instance: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Informações públicas da instância Mastodon do alvo.

    Lê ``/api/v2/instance`` (domínio, título, descrição, contagens de
    usuários/statuses e regras) sem autenticação.
    """
    fetch = _resolve_fetcher(fetcher)
    host = _validate_host(instance, "instance")
    data = _fetch_json(
        f"https://{host}/api/v2/instance",
        (host,),
        fetch,
    )
    if data is None:
        return {"instance": host, "found": False}
    if not isinstance(data, dict):
        raise NetworkError("a API da instância devolveu uma resposta inesperada")
    usage = data.get("usage") or {}
    users = usage.get("users") or {}
    return {
        "instance": host,
        "found": True,
        "domain": _text(data.get("domain"), 200),
        "title": _text(data.get("title"), 200),
        "description": _strip_tags(_text(data.get("description"), 1000)),
        "version": _text(data.get("version"), 60),
        "active_users": _int_or_none(users.get("active_month")),
        "total_users": _int_or_none(data.get("stats", {}).get("user_count")) if isinstance(data.get("stats"), dict) else None,
        "status_count": _int_or_none(data.get("stats", {}).get("status_count")) if isinstance(data.get("stats"), dict) else None,
        "registrations_enabled": bool((data.get("registrations") or {}).get("enabled")) if isinstance(data.get("registrations"), dict) else False,
        "rules": [_text(rule.get("text"), 500) for rule in (data.get("rules") or []) if isinstance(rule, dict)],
        "contact_account": _text((data.get("contact") or {}).get("account"), 200) if isinstance(data.get("contact"), dict) else "",
    }


_BSKY_HOST = "public.api.bsky.app"


def _validate_bsky_actor(value: Any) -> str:
    """Valida um ator do Bluesky (handle ou DID)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("handle deve ser uma string não vazia")
    actor = value.strip().lstrip("@")
    if actor.startswith("did:") and re.fullmatch(r"did:[a-z]+:[A-Za-z0-9._\-:]+", actor):
        return actor
    if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,253}", actor) and "." in actor:
        return actor.lower()
    if _HANDLE_RE.fullmatch(actor):
        return actor.lower()
    raise ValidationError(f"handle do Bluesky inválido: {value!r}")


def social_bluesky_profile_public(handle: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Perfil público no Bluesky via API pública sem chave.

    Lê ``app.bsky.actor.getProfile`` no endpoint público e devolve nome,
    bio, contadores e avatar. Perfil inexistente devolve ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    actor = _validate_bsky_actor(handle)
    data = _fetch_json(
        f"https://{_BSKY_HOST}/xrpc/app.bsky.actor.getProfile?{urlencode({'actor': actor})}",
        (_BSKY_HOST,),
        fetch,
    )
    if data is None:
        return {"handle": actor, "found": False}
    if not isinstance(data, dict):
        raise NetworkError("a API do Bluesky devolveu uma resposta inesperada")
    return {
        "handle": actor,
        "found": True,
        "did": _text(data.get("did"), 200),
        "display_name": _text(data.get("displayName"), 200),
        "description": _text(data.get("description"), 1000),
        "avatar": _text(data.get("avatar"), 500),
        "banner": _text(data.get("banner"), 500),
        "followers_count": _int_or_none(data.get("followersCount")) or 0,
        "follows_count": _int_or_none(data.get("followsCount")) or 0,
        "posts_count": _int_or_none(data.get("postsCount")) or 0,
        "created_at": _iso(data.get("createdAt")),
        "associated": data.get("associated") if isinstance(data.get("associated"), dict) else {},
    }


def social_bluesky_post_feed_public(handle: str, limit: int = 25, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Posts públicos de um perfil no Bluesky.

    Lê ``app.bsky.feed.getAuthorFeed`` no endpoint público e devolve
    texto, data, contadores e links de cada post.
    """
    fetch = _resolve_fetcher(fetcher)
    actor = _validate_bsky_actor(handle)
    top = _validate_limit(limit, default=25, maximum=100)
    data = _fetch_json(
        f"https://{_BSKY_HOST}/xrpc/app.bsky.feed.getAuthorFeed?{urlencode({'actor': actor, 'limit': top})}",
        (_BSKY_HOST,),
        fetch,
    )
    if data is None:
        return []
    if not isinstance(data, dict):
        raise NetworkError("a API do Bluesky devolveu uma resposta inesperada")
    posts = []
    for item in data.get("feed") or []:
        post = (item or {}).get("post") or {}
        record = post.get("record") or {}
        if not isinstance(post, dict) or not isinstance(record, dict):
            continue
        author = post.get("author") or {}
        posts.append({
            "uri": _text(post.get("uri"), 500),
            "cid": _text(post.get("cid"), 200),
            "author": _text(author.get("handle"), 200),
            "text": _text(record.get("text"), 2000),
            "created_at": _iso(record.get("createdAt")),
            "like_count": _int_or_none(post.get("likeCount")) or 0,
            "repost_count": _int_or_none(post.get("repostCount")) or 0,
            "reply_count": _int_or_none(post.get("replyCount")) or 0,
            "quote_count": _int_or_none(post.get("quoteCount")) or 0,
            "langs": [str(lang)[:10] for lang in (record.get("langs") or []) if lang][:5],
        })
    return posts


def social_telegram_channel_public_rss(channel: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Descobre feed público de um canal do Telegram.

    Lê a página pública ``t.me/s/<canal>`` (sem login) e extrai título,
    descrição, contagem de inscritos e a URL do feed público. Canal
    inexistente ou privado devolve ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    name = _validate_handle(channel, "channel")
    url = f"https://t.me/s/{quote(name, safe='')}"
    text, result = _fetch_text(url, ("t.me",), fetch)
    if text is None:
        return {"channel": name, "found": False, "status": result.status, "feed_url": url}
    title_match = re.search(r"tgme_page_title[^>]*>\s*<span[^>]*>(.*?)</span>", text, re.IGNORECASE | re.DOTALL)
    desc_match = re.search(r"tgme_page_description[^>]*>(.*?)</div>", text, re.IGNORECASE | re.DOTALL)
    subs_match = re.search(r"tgme_page_extra[^>]*>(.*?)</div>", text, re.IGNORECASE | re.DOTALL)
    subscribers = None
    if subs_match:
        digits = re.sub(r"\D", "", _strip_tags(subs_match.group(1)))
        subscribers = int(digits) if digits else None
    return {
        "channel": name,
        "found": True,
        "title": _strip_tags(title_match.group(1)) if title_match else "",
        "description": _strip_tags(desc_match.group(1))[:1000] if desc_match else "",
        "subscribers": subscribers,
        "feed_url": url,
        "url": result.final_url or url,
    }


_TG_POST_RE = re.compile(
    r"tgme_widget_message_text[^>]*>(.*?)</div>\s*<div class=\"tgme_widget_message_footer",
    re.IGNORECASE | re.DOTALL,
)
_TG_POST_ID_RE = re.compile(r"tgme_widget_message[^>]*data-post=\"([^\"]+)\"", re.IGNORECASE)
_TG_POST_DATE_RE = re.compile(r"<time[^>]+datetime=\"([^\"]+)\"", re.IGNORECASE)
_TG_POST_VIEWS_RE = re.compile(r"tgme_widget_message_views[^>]*>([\d.,kKmM]+)", re.IGNORECASE)


def social_telegram_channel_post_extract(channel: str, limit: int = 20, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Extrai posts públicos de um canal do Telegram.

    Lê a página pública ``t.me/s/<canal>`` e extrai texto, data, ID e
    visualizações de cada post visível. Canal inexistente devolve lista
    vazia.
    """
    fetch = _resolve_fetcher(fetcher)
    name = _validate_handle(channel, "channel")
    top = _validate_limit(limit, default=20, maximum=100)
    url = f"https://t.me/s/{quote(name, safe='')}"
    text, _result = _fetch_text(url, ("t.me",), fetch)
    if text is None:
        return []
    ids = _TG_POST_ID_RE.findall(text)
    texts = _TG_POST_RE.findall(text)
    dates = _TG_POST_DATE_RE.findall(text)
    views = _TG_POST_VIEWS_RE.findall(text)
    posts = []
    for index in range(min(len(ids), len(texts), top)):
        raw_views = views[index] if index < len(views) else ""
        view_count = None
        if raw_views:
            cleaned = raw_views.strip().lower().replace(",", ".")
            try:
                if cleaned.endswith("k"):
                    view_count = int(float(cleaned[:-1]) * 1000)
                elif cleaned.endswith("m"):
                    view_count = int(float(cleaned[:-1]) * 1_000_000)
                else:
                    view_count = int(float(cleaned))
            except ValueError:
                view_count = None
        posts.append({
            "id": ids[index],
            "text": _strip_tags(texts[index])[:2000],
            "published_at": _iso(dates[index]) if index < len(dates) else "",
            "views": view_count,
            "url": f"https://t.me/s/{name}/{ids[index].split('/')[-1]}" if "/" in ids[index] else f"https://t.me/{name}",
        })
    return posts


def social_discord_invite_public_info(invite: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Informações públicas de um convite do Discord.

    Lê o endpoint público de convites (``/api/v10/invites/<código>``) e
    devolve servidor, canal, contagem de membros e expiração. Convite
    inválido ou expirado devolve ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    if not isinstance(invite, str) or not invite.strip():
        raise ValidationError("invite deve ser uma string não vazia")
    code = invite.strip()
    if code.startswith(("http://", "https://")):
        try:
            segments = [item for item in urlsplit(code).path.split("/") if item]
        except ValueError as exc:
            raise ValidationError(f"URL de convite inválida: {invite!r}") from exc
        if not segments:
            raise ValidationError(f"URL de convite sem código: {invite!r}")
        code = segments[-1]
    if not re.fullmatch(r"[A-Za-z0-9\-_]{2,64}", code):
        raise ValidationError(f"código de convite inválido: {invite!r}")
    data = _fetch_json(
        f"https://discord.com/api/v10/invites/{quote(code, safe='')}?with_counts=true&with_expiration=true",
        ("discord.com",),
        fetch,
    )
    if data is None:
        return {"invite": code, "found": False}
    if not isinstance(data, dict):
        raise NetworkError("a API do Discord devolveu uma resposta inesperada")
    guild = data.get("guild") or {}
    channel = data.get("channel") or {}
    inviter = data.get("inviter") or {}
    return {
        "invite": code,
        "found": True,
        "type": _int_or_none(data.get("type")),
        "code": _text(data.get("code"), 100),
        "expires_at": _iso(data.get("expires_at")),
        "guild_id": _text(guild.get("id"), 40),
        "guild_name": _text(guild.get("name"), 200),
        "guild_description": _text(guild.get("description"), 1000),
        "guild_icon": _text(guild.get("icon"), 100),
        "guild_verified": bool(guild.get("verified")),
        "channel_id": _text(channel.get("id"), 40),
        "channel_name": _text(channel.get("name"), 200),
        "channel_type": _int_or_none(channel.get("type")),
        "approximate_member_count": _int_or_none(data.get("approximate_member_count")),
        "approximate_presence_count": _int_or_none(data.get("approximate_presence_count")),
        "inviter": _text(inviter.get("username"), 120),
    }


def _public_profile_meta(url: str, hosts: tuple[str, ...], platform: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Busca meta tags públicas de uma página de perfil (Instagram/TikTok)."""
    text, result = _fetch_text(url, hosts, fetcher)
    if text is None:
        return {"found": False, "status": result.status, "url": url, "title": "", "description": ""}
    tags = _meta_tags(text)
    return {
        "found": True,
        "url": result.final_url or url,
        "title": tags.get("og:title") or tags.get("twitter:title") or tags.get("title", ""),
        "description": tags.get("og:description") or tags.get("twitter:description") or tags.get("description", ""),
        "profile_image": tags.get("og:image") or tags.get("twitter:image") or "",
        "site_name": tags.get("og:site_name") or platform,
        "canonical_url": tags.get("og:url") or "",
    }


def social_instagram_profile_public_meta(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Metadados públicos de perfil do Instagram via meta tags.

    Lê o HTML público do perfil (sem login) e extrai título, descrição e
    imagem das meta tags. Perfil inexistente devolve ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    url = f"https://www.instagram.com/{quote(user, safe='')}/"
    out = _public_profile_meta(url, ("www.instagram.com",), "instagram", fetch)
    out["username"] = user
    return out


def social_tiktok_profile_public_meta(username: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Metadados públicos de perfil do TikTok via meta tags.

    Lê o HTML público do perfil (sem login) e extrai título, descrição e
    imagem das meta tags. Perfil inexistente devolve ``found: False``.
    """
    fetch = _resolve_fetcher(fetcher)
    user = _validate_handle(username, "username")
    url = f"https://www.tiktok.com/@{quote(user, safe='')}"
    out = _public_profile_meta(url, ("www.tiktok.com",), "tiktok", fetch)
    out["username"] = user
    return out
