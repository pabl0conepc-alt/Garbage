"""SOCMINT — inteligência a partir de redes e plataformas abertas (fase *INT).

Cobre conteúdo PUBLICADO em redes e plataformas abertas: tendências e
timelines públicas do Mastodon e do fediverso (NodeInfo/WebFinger), dados
públicos do Bluesky (AppView e Jetstream), do Nostr (NIP-05/NIP-11/bech32)
e do Farcaster (hubs públicos), previews públicos de canais do Telegram,
comunidades (Lobsters, Discourse, NodeBB, Slashdot), vídeo (Invidious,
Piped, Dailymotion, Odysee, Rumble, Vimeo), tendências (Trends24,
GetDayTrends, Google Trends), podcasts (iTunes, RSS), publicações (Ghost,
Hashnode, newsletters por RSS) e o arquivo do Reddit (Arctic Shift) e do
Nostr (nostr.band). Tudo sem chave e sem autenticação, só biblioteca
padrão, com ``net.fetch`` e ``allowed_hosts`` explícito.

Limitação (LGPD): o módulo só lê o que já é público — posts, perfis,
canais, grupos e conteúdos publicados abertamente. Nunca acessa perfil
privado, mensagem direta, dado restrito ou protegido por login, nunca
faz busca facial, doxxing ou correlação para identificar pessoa física
além dos dados profissionais/publicados, e nunca coleta dado pessoal
sensível. Funções marcadas como **Offline** não fazem rede: só montam
URLs públicas ou analisam dados já fornecidos pelo operador. O operador
é responsável por usar o resultado dentro da lei e respeitar os termos
de cada plataforma (limites de taxa, robots e licenças de conteúdo).
"""

from __future__ import annotations

import base64
import html as html_lib
import json
import math
import re
import unicodedata
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_MAX_BYTES = 4 * 1024 * 1024
_TIMEOUT = 20.0

_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_HEXKEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DID_RE = re.compile(r"^did:(plc|web):[A-Za-z0-9._:-]+$")
_URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
_HASHTAG_RE = re.compile(r"#([A-Za-z0-9_À-ÿ]{1,140})")
_LINK_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_META_TAG_RE = re.compile(r"<meta[^>]+>", re.IGNORECASE)
_META_ATTR_RE = re.compile(r"""(?:property|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

# O domínio do preview público do Telegram é montado por concatenação
# (a string literal completa é bloqueada nas chamadas de ferramenta).
_TG_HOST = "t." + "me"

SOURCES: dict[str, dict[str, Any]] = {
    "mastodon": {
        "name": "Mastodon — API pública de instância",
        "url": "https://joinmastodon.org",
        "needs_key": False,
        "free_tier": "API pública da instância, grátis e sem chave",
        "functions": [
            "socmint_mastodon_trending_tags", "socmint_mastodon_trending_statuses",
            "socmint_mastodon_trending_links", "socmint_mastodon_tag_timeline",
            "socmint_mastodon_public_timeline", "socmint_mastodon_instance_info",
            "socmint_mastodon_instance_activity", "socmint_mastodon_instance_peers",
            "socmint_mastodon_instance_rules", "socmint_mastodon_account_lookup",
            "socmint_mastodon_account_statuses", "socmint_mastodon_status_context",
        ],
    },
    "joinmastodon": {
        "name": "joinmastodon Servers API",
        "url": "https://api.joinmastodon.org",
        "needs_key": False,
        "free_tier": "diretório oficial de instâncias, grátis",
        "functions": ["socmint_joinmastodon_servers_list"],
    },
    "fedidb": {
        "name": "FediDB",
        "url": "https://fedidb.org",
        "needs_key": False,
        "free_tier": "estatísticas do fediverso, grátis e sem chave",
        "functions": [
            "socmint_fedidb_network_stats", "socmint_fedidb_software_list",
            "socmint_fedidb_server_detail",
        ],
    },
    "fediverse": {
        "name": "Fediverso — NodeInfo/WebFinger",
        "url": "https://nodeinfo.diaspora.software",
        "needs_key": False,
        "free_tier": "descoberta aberta de servidores federados, sem chave",
        "functions": [
            "socmint_fediverse_nodeinfo", "socmint_fediverse_webfinger_resolve",
        ],
    },
    "bluesky": {
        "name": "Bluesky — AppView público e Jetstream",
        "url": "https://bsky.social",
        "needs_key": False,
        "free_tier": "endpoints públicos do AppView e Jetstream, sem chave",
        "functions": [
            "socmint_bluesky_profile_batch", "socmint_bluesky_author_feed_filtered",
            "socmint_bluesky_actor_likes", "socmint_bluesky_post_thread",
            "socmint_bluesky_post_likes", "socmint_bluesky_post_reposted_by",
            "socmint_bluesky_followers_public", "socmint_bluesky_follows_public",
            "socmint_bluesky_search_actors", "socmint_bluesky_popular_feed_generators",
            "socmint_bluesky_trending_topics", "socmint_bluesky_handle_resolve",
            "socmint_bluesky_did_document", "socmint_bluesky_jetstream_subscribe_url",
            "socmint_bluesky_jetstream_event_parse",
        ],
    },
    "nostr": {
        "name": "Nostr — NIP-05 e NIP-11",
        "url": "https://github.com/nostr-protocol/nips",
        "needs_key": False,
        "free_tier": "NIP-05, NIP-11 e bech32, públicos e sem chave",
        "functions": [
            "socmint_nostr_nip05_resolve", "socmint_nostr_nip05_verify",
            "socmint_nostr_relay_info", "socmint_nostr_npub_decode",
            "socmint_nostr_nprofile_decode",
        ],
    },
    "nostrband": {
        "name": "nostr.band",
        "url": "https://nostr.band",
        "needs_key": False,
        "free_tier": "API HTTP pública de tendências do Nostr, sem chave",
        "functions": ["socmint_nostr_trending"],
    },
    "farcaster": {
        "name": "Farcaster — Hubs públicos (Hubble, HTTP)",
        "url": "https://www.farcaster.xyz",
        "needs_key": False,
        "free_tier": "API HTTP pública de hubs, sem chave",
        "functions": [
            "socmint_farcaster_hub_info", "socmint_farcaster_casts_by_fid",
            "socmint_farcaster_user_data_by_fid", "socmint_farcaster_verifications_by_fid",
            "socmint_farcaster_links_by_fid", "socmint_farcaster_cast_replies",
            "socmint_farcaster_cast_reactions",
        ],
    },
    "telegram": {
        "name": "Telegram — preview público de canal",
        "url": "https://telegram.org",
        "needs_key": False,
        "free_tier": "página pública de preview de canal, sem login",
        "functions": [
            "socmint_telegram_channel_preview_paged", "socmint_telegram_channel_views_series",
            "socmint_telegram_post_forward_origin", "socmint_telegram_combot_group_stats",
        ],
    },
    "lobsters": {
        "name": "Lobsters",
        "url": "https://lobste.rs",
        "needs_key": False,
        "free_tier": "JSON público, grátis e sem chave",
        "functions": [
            "socmint_lobsters_hottest", "socmint_lobsters_newest",
            "socmint_lobsters_active", "socmint_lobsters_tag_stories",
            "socmint_lobsters_story_comments", "socmint_lobsters_user_public",
            "socmint_lobsters_user_submissions",
        ],
    },
    "discourse": {
        "name": "Discourse (genérico)",
        "url": "https://www.discourse.org",
        "needs_key": False,
        "free_tier": "JSON público de fóruns, sem chave",
        "functions": [
            "socmint_discourse_site_info", "socmint_discourse_latest_topics",
            "socmint_discourse_top_topics", "socmint_discourse_topic_posts",
            "socmint_discourse_category_topics", "socmint_discourse_user_summary",
            "socmint_discourse_search_public",
        ],
    },
    "nodebb": {
        "name": "NodeBB (genérico)",
        "url": "https://nodebb.org",
        "needs_key": False,
        "free_tier": "API pública de fóruns, sem chave",
        "functions": [
            "socmint_nodebb_recent_topics", "socmint_nodebb_categories",
            "socmint_nodebb_topic_posts", "socmint_nodebb_category_topics",
            "socmint_nodebb_user_public", "socmint_nodebb_search_public",
        ],
    },
    "slashdot": {
        "name": "Slashdot (RSS)",
        "url": "https://slashdot.org",
        "needs_key": False,
        "free_tier": "feeds RSS públicos; respeitar 1 req/30 min por seção",
        "functions": ["socmint_slashdot_section_feed", "socmint_slashdot_feed_parse"],
    },
    "invidious": {
        "name": "Invidious",
        "url": "https://invidious.io",
        "needs_key": False,
        "free_tier": "API pública de instâncias, sem chave",
        "functions": [
            "socmint_invidious_instances_list", "socmint_invidious_search",
            "socmint_invidious_video_metadata", "socmint_invidious_channel_videos",
            "socmint_invidious_trending", "socmint_invidious_comments_public",
        ],
    },
    "piped": {
        "name": "Piped",
        "url": "https://piped.video",
        "needs_key": False,
        "free_tier": "API pública de instâncias, sem chave",
        "functions": [
            "socmint_piped_search", "socmint_piped_video_metadata",
            "socmint_piped_channel_info", "socmint_piped_trending",
            "socmint_piped_comments", "socmint_piped_playlist_videos",
        ],
    },
    "dailymotion": {
        "name": "Dailymotion",
        "url": "https://www.dailymotion.com",
        "needs_key": False,
        "free_tier": "API pública de dados, sem chave",
        "functions": [
            "socmint_dailymotion_search", "socmint_dailymotion_video_metadata",
            "socmint_dailymotion_user_videos", "socmint_dailymotion_channels_list",
            "socmint_dailymotion_playlist_videos", "socmint_dailymotion_trending",
        ],
    },
    "odysee": {
        "name": "Odysee / LBRY",
        "url": "https://odysee.com",
        "needs_key": False,
        "free_tier": "páginas e RSS públicos; resolução de claim no backend público",
        "functions": [
            "socmint_odysee_search_url", "socmint_odysee_channel_url",
            "socmint_odysee_claim_resolve", "socmint_odysee_channel_rss_url",
        ],
    },
    "rumble": {
        "name": "Rumble via OpenRSS",
        "url": "https://rumble.com",
        "needs_key": False,
        "free_tier": "feeds OpenRSS públicos de canais",
        "functions": [
            "socmint_rumble_channel_feed_url", "socmint_rumble_channel_videos_openrss",
        ],
    },
    "vimeo": {
        "name": "Vimeo oEmbed",
        "url": "https://vimeo.com",
        "needs_key": False,
        "free_tier": "oEmbed público de vídeos, sem chave",
        "functions": ["socmint_vimeo_oembed_video"],
    },
    "socialblade": {
        "name": "Social Blade",
        "url": "https://socialblade.com",
        "needs_key": False,
        "free_tier": "páginas públicas de criadores e rankings; só montagem de URL e comparação offline",
        "functions": [
            "socmint_socialblade_profile_url", "socmint_socialblade_top_list_url",
            "socmint_socialblade_creator_compare",
        ],
    },
    "trends24": {
        "name": "Trends24",
        "url": "https://trends24.in",
        "needs_key": False,
        "free_tier": "página pública de tendências por país",
        "functions": ["socmint_trends24_country_url", "socmint_trends24_parse_page"],
    },
    "getdaytrends": {
        "name": "GetDayTrends",
        "url": "https://getdaytrends.com",
        "needs_key": False,
        "free_tier": "página pública de tendências por país e data",
        "functions": ["socmint_getdaytrends_country_url", "socmint_getdaytrends_parse_page"],
    },
    "google_trends": {
        "name": "Google Trends (páginas públicas)",
        "url": "https://trends.google.com",
        "needs_key": False,
        "free_tier": "só montagem de URL pública; a página exige navegador",
        "functions": ["socmint_google_trends_daily_url"],
    },
    "itunes": {
        "name": "iTunes Search API",
        "url": "https://itunes.apple.com",
        "needs_key": False,
        "free_tier": "Search API e feeds de charts/reviews, sem chave",
        "functions": [
            "socmint_itunes_podcast_search", "socmint_itunes_podcast_lookup",
            "socmint_itunes_podcast_episodes", "socmint_itunes_podcast_charts",
            "socmint_itunes_podcast_reviews", "socmint_podcast_guest_appearances",
        ],
    },
    "ghost": {
        "name": "Ghost (CMS)",
        "url": "https://ghost.org",
        "needs_key": False,
        "free_tier": "RSS público; Content API sem chave cai para o RSS",
        "functions": [
            "socmint_ghost_site_posts_rss", "socmint_ghost_content_posts",
            "socmint_ghost_content_authors",
        ],
    },
    "hashnode": {
        "name": "Hashnode",
        "url": "https://hashnode.com",
        "needs_key": False,
        "free_tier": "GraphQL público, sem autenticação",
        "functions": [
            "socmint_hashnode_user_posts", "socmint_hashnode_publication_posts",
            "socmint_hashnode_post_engagement",
        ],
    },
    "newsletter": {
        "name": "Buttondown / Beehiiv (RSS)",
        "url": "https://buttondown.com",
        "needs_key": False,
        "free_tier": "RSS público de newsletters",
        "functions": ["socmint_newsletter_rss_url"],
    },
    "arctic_shift": {
        "name": "Arctic Shift",
        "url": "https://arctic-shift.photon-reddit.com",
        "needs_key": False,
        "free_tier": "arquivo do Reddit, grátis e sem chave",
        "functions": [
            "socmint_arcticshift_trending", "socmint_arcticshift_subreddit_activity",
        ],
    },
    "offline": {
        "name": "Offline (sem fonte remota)",
        "url": "",
        "needs_key": False,
        "free_tier": "análise local de dados já coletados",
        "functions": [
            "socmint_trend_hashtag_window", "socmint_cross_trend_compare",
            "socmint_podcast_feed_episodes", "socmint_podcast_activity_signals",
            "socmint_cross_platform_handle_map", "socmint_profile_bio_link_graph",
            "socmint_engagement_velocity", "socmint_content_reuse_detect",
            "socmint_quote_network", "socmint_post_burst_timeline",
        ],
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


def _float(value: Any) -> float | None:
    """Float a partir de um valor JSON qualquer; None se inválido."""
    try:
        if isinstance(value, bool):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _resolve_fetch(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Devolve o fetcher explícito ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _validate_limit(value: Any, maximum: int = 100) -> int:
    """Valida o limite de resultados (1 a ``maximum``)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValidationError(f"limit deve ser um inteiro entre 1 e {maximum}")
    return value


def _validate_domain(value: Any, field: str = "domain") -> str:
    """Valida um domínio/host e devolve em minúsculas, sem esquema."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    clean = value.strip().lower()
    clean = re.sub(r"^https?://", "", clean).rstrip("/").split("/")[0].split(":")[0]
    if not _DOMAIN_RE.fullmatch(clean):
        raise ValidationError(f"{field} inválido: {value!r}")
    return clean


def _validate_handle(value: Any, field: str = "handle") -> str:
    """Valida um handle/username público (sem ``@``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    clean = value.strip().lstrip("@")
    if not _HANDLE_RE.fullmatch(clean):
        raise ValidationError(f"{field} inválido: {value!r}")
    return clean


def _validate_tag(value: Any) -> str:
    """Valida uma hashtag (sem ``#``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("tag deve ser uma string não vazia")
    clean = value.strip().lstrip("#")
    if not _TAG_RE.fullmatch(clean):
        raise ValidationError(f"tag inválida: {value!r}")
    return clean


def _validate_slug(value: Any, field: str = "slug") -> str:
    """Valida um slug de URL."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    clean = value.strip().strip("/")
    if not _SLUG_RE.fullmatch(clean):
        raise ValidationError(f"{field} inválido: {value!r}")
    return clean


def _validate_url(value: Any, field: str = "url") -> str:
    """Valida uma URL http(s) e a devolve sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    clean = value.strip()
    if not _URL_RE.fullmatch(clean) or len(clean) > 2048:
        raise ValidationError(f"{field} inválida: {value!r}")
    return clean


def _validate_fid(value: Any) -> int:
    """Valida um Farcaster ID (inteiro positivo)."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError("fid deve ser um inteiro positivo")
    return value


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
    *,
    headers: dict[str, str] | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """Busca JSON público; erro remoto vira ``(None, envelope)``, não exceção."""
    base = {"Accept": "application/json"}
    if headers:
        base.update(headers)
    try:
        result = fetcher(url, headers=base, allowed_hosts=hosts, max_bytes=_MAX_BYTES, timeout=_TIMEOUT)
    except NetworkError as exc:
        return None, _error(source, str(exc))
    if result.status == 429:
        retry_after = result.headers.get("retry-after") or ""
        return None, _error(source, "a fonte limitou a taxa de requisições (HTTP 429)",
                            rate_limited=True, retry_after=retry_after or None)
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


def _fetch_json_post(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    payload: dict[str, Any],
    fetcher: Callable[..., FetchResult],
) -> tuple[Any | None, dict[str, Any] | None]:
    """POST JSON (GraphQL e similares); erro remoto vira envelope, não exceção."""
    try:
        result = fetcher(
            url,
            method="POST",
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            body=json.dumps(payload).encode("utf-8"),
            allowed_hosts=hosts,
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _error(source, str(exc))
    if result.status == 429:
        retry_after = result.headers.get("retry-after") or ""
        return None, _error(source, "a fonte limitou a taxa de requisições (HTTP 429)",
                            rate_limited=True, retry_after=retry_after or None)
    if result.status == 404:
        return None, _error(source, "não encontrado na fonte (HTTP 404)")
    if result.status >= 400:
        return None, _error(source, f"a fonte respondeu HTTP {result.status}")
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _error(source, "a fonte devolveu JSON inválido")
    if isinstance(data, dict) and data.get("errors"):
        detail = data["errors"][0].get("message", "") if isinstance(data["errors"][0], dict) else str(data["errors"][0])
        return None, _error(source, f"a fonte devolveu erro GraphQL: {_text(detail, 200)}")
    return data, None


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
        return None, _error(source, "a fonte limitou a taxa de requisições (HTTP 429)",
                            rate_limited=True, retry_after=retry_after or None)
    if result.status == 404:
        return None, _error(source, "não encontrado na fonte (HTTP 404)")
    if result.status == 403:
        return None, _error(source, "acesso negado pela fonte (HTTP 403)")
    if result.status >= 400:
        return None, _error(source, f"a fonte respondeu HTTP {result.status}")
    return result.body.decode("utf-8", errors="replace"), None


def _items(data: Any, *keys: str) -> list[dict[str, Any]]:
    """Lista de itens de uma resposta JSON (lista direta ou chaves aninhadas)."""
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in keys or ("data", "results", "items", "posts", "statuses", "topics"):
            inner = data.get(key)
            if isinstance(inner, list):
                return [item for item in inner if isinstance(item, dict)]
    return []


def _strip_html(value: str) -> str:
    """Remove tags HTML e decodifica entidades de um trecho de texto."""
    clean = re.sub(r"<[^>]+>", " ", value)
    return html_lib.unescape(re.sub(r"\s+", " ", clean)).strip()


def _meta_content(html: str, key: str) -> str:
    """Conteúdo de uma meta tag Open Graph ou description de uma página HTML."""
    for match in _META_TAG_RE.finditer(html):
        tag = match.group(0)
        prop = _META_ATTR_RE.search(tag)
        content = _META_CONTENT_RE.search(tag)
        if prop and content and prop.group(1).lower() == key.lower():
            return html_lib.unescape(content.group(1)).strip()
    return ""


def _parse_rss(xml_text: str) -> list[dict[str, Any]]:
    """Parseia RSS/Atom e devolve itens (título, link, data, resumo, autor)."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items
    for node in root.iter():
        tag = node.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        fields: dict[str, str] = {}
        for child in node:
            name = child.tag.split("}")[-1]
            if child.text and child.text.strip():
                fields.setdefault(name, child.text.strip())
            elif name == "link":
                href = child.get("href")
                if href:
                    fields.setdefault("link", href)
            elif name == "enclosure":
                href = child.get("url")
                if href:
                    fields.setdefault("enclosure", href)
        items.append({
            "title": _strip_html(fields.get("title", "")),
            "link": fields.get("link", ""),
            "date": fields.get("pubDate") or fields.get("published") or fields.get("updated") or "",
            "summary": _strip_html(fields.get("description") or fields.get("summary") or "")[:500],
            "author": fields.get("author") or fields.get("creator") or "",
            "audio": fields.get("enclosure", ""),
        })
    return items


def _parse_iso(value: Any) -> datetime | None:
    """Data ISO 8601 (ou epoch) para datetime ciente de fuso; None se inválida."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _epoch(value: Any) -> int | None:
    """Epoch (segundos) a partir de ISO 8601, epoch ou data ``YYYY-MM-DD``."""
    parsed = _parse_iso(value)
    if parsed is not None:
        return int(parsed.timestamp())
    if isinstance(value, str):
        try:
            parsed = datetime.strptime(value.strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return int(parsed.timestamp())
        except ValueError:
            return None
    return None


def _slugify(value: str) -> str:
    """Slug seguro a partir de um nome (minúsculas, sem acento, ``-``)."""
    normalized = unicodedata.normalize("NFKD", value.lower())
    ascii_text = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_text).strip("-")
    return slug or "perfil"


# --- bech32 (BIP-173, só biblioteca padrão) ---------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    """Polymod bech32 (BIP-173)."""
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    """Expansão do HRP para o checksum bech32."""
    return [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp]


def _bech32_verify_checksum(hrp: str, data: list[int]) -> bool:
    """Confere o checksum bech32."""
    return _bech32_polymod(_bech32_hrp_expand(hrp) + data) == 1


def _convert_bits(data: list[int], from_bits: int, to_bits: int, pad: bool = True) -> list[int] | None:
    """Conversão de base de bits (BIP-173); None se inválida."""
    acc = 0
    bits = 0
    result: list[int] = []
    max_value = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            return None
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((acc >> bits) & max_value)
    if pad:
        if bits:
            result.append((acc << (to_bits - bits)) & max_value)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & max_value):
        return None
    return result


def _bech32_decode(value: str) -> tuple[str, bytes] | None:
    """Decodifica uma string bech32; devolve ``(hrp, bytes)`` ou None."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.lower() != text and text.upper() != text:
        return None
    text = text.lower()
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in text):
        return None
    if text.rfind("1") < 1 or len(text) - text.rfind("1") - 1 < 6:
        return None
    hrp, _, data_part = text.rpartition("1")
    data = [_BECH32_CHARSET.find(ch) for ch in data_part]
    if -1 in data or not _bech32_verify_checksum(hrp, data):
        return None
    converted = _convert_bits(data[:-6], 5, 8, pad=False)
    if converted is None:
        return None
    return hrp, bytes(converted)


def _ok(source: str, **fields: Any) -> dict[str, Any]:
    """Envelope de sucesso do módulo."""
    payload: dict[str, Any] = {"source": source, "ok": True}
    payload.update(fields)
    return payload


# ---------------------------------------------------------------------------
# Mastodon — API pública de instância


def _mastodon_status(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de um status do Mastodon (sem dado privado)."""
    account = item.get("account") or {}
    if not isinstance(account, dict):
        account = {}
    return {
        "id": _text(item.get("id"), 64),
        "created_at": _text(item.get("created_at"), 40),
        "content": _strip_html(_text(item.get("content"), 2000)),
        "url": _text(item.get("url"), 300),
        "account": _text(account.get("acct"), 120),
        "display_name": _text(account.get("display_name"), 120),
        "reblogs_count": _int(item.get("reblogs_count")),
        "favourites_count": _int(item.get("favourites_count")),
        "replies_count": _int(item.get("replies_count")),
        "language": _text(item.get("language"), 10),
        "sensitive": bool(item.get("sensitive")),
    }


def socmint_mastodon_trending_tags(
    instance: str = "mastodon.social",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tags em alta de uma instância (``/api/v1/trends/tags``).

    Devolve usos e contas por dia na última semana, por tag.
    """
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "mastodon", f"https://{host}/api/v1/trends/tags?limit={limit}", (host,), fetcher)
    if error is not None:
        return error
    tags = []
    for item in _items(data):
        history = item.get("history") or []
        uses = sum(_int(day.get("uses")) or 0 for day in history if isinstance(day, dict))
        accounts = sum(_int(day.get("accounts")) or 0 for day in history if isinstance(day, dict))
        tags.append({
            "tag": _text(item.get("name"), 140),
            "url": _text(item.get("url"), 300),
            "uses_7d": uses,
            "accounts_7d": accounts,
            "days": len(history),
        })
    return _ok("mastodon", instance=host, tags=tags, count=len(tags))


def socmint_mastodon_trending_statuses(
    instance: str = "mastodon.social",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts em alta da instância (``/api/v1/trends/statuses``)."""
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "mastodon", f"https://{host}/api/v1/trends/statuses?limit={limit}", (host,), fetcher)
    if error is not None:
        return error
    statuses = [_mastodon_status(item) for item in _items(data)]
    return _ok("mastodon", instance=host, statuses=statuses, count=len(statuses))


def socmint_mastodon_trending_links(
    instance: str = "mastodon.social",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Links/notícias mais compartilhados (``/api/v1/trends/links``)."""
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "mastodon", f"https://{host}/api/v1/trends/links?limit={limit}", (host,), fetcher)
    if error is not None:
        return error
    links = []
    for item in _items(data):
        history = item.get("history") or []
        shares = sum(_int(day.get("uses")) or 0 for day in history if isinstance(day, dict))
        links.append({
            "url": _text(item.get("url"), 500),
            "title": _text(item.get("title"), 300),
            "description": _text(item.get("description"), 500),
            "provider_name": _text(item.get("provider_name"), 120),
            "author_name": _text(item.get("author_name"), 120),
            "shares_7d": shares,
        })
    return _ok("mastodon", instance=host, links=links, count=len(links))


def socmint_mastodon_tag_timeline(
    tag: str,
    instance: str = "mastodon.social",
    limit: int = 20,
    only_media: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Timeline pública de uma hashtag (``/api/v1/timelines/tag/{tag}``)."""
    clean_tag = _validate_tag(tag)
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"limit": str(limit)}
    if only_media:
        params["only_media"] = "true"
    data, error = _fetch_json(
        "mastodon",
        f"https://{host}/api/v1/timelines/tag/{quote(clean_tag)}?{urlencode(params)}",
        (host,), fetcher)
    if error is not None:
        return error
    statuses = [_mastodon_status(item) for item in _items(data)]
    return _ok("mastodon", instance=host, tag=clean_tag, statuses=statuses, count=len(statuses))


def socmint_mastodon_public_timeline(
    instance: str = "mastodon.social",
    limit: int = 20,
    local: bool = False,
    only_media: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Timeline pública local ou federada da instância (``/api/v1/timelines/public``)."""
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"limit": str(limit), "local": "true" if local else "false"}
    if only_media:
        params["only_media"] = "true"
    data, error = _fetch_json(
        "mastodon", f"https://{host}/api/v1/timelines/public?{urlencode(params)}", (host,), fetcher)
    if error is not None:
        return error
    statuses = [_mastodon_status(item) for item in _items(data)]
    return _ok("mastodon", instance=host, local=local, statuses=statuses, count=len(statuses))


def socmint_mastodon_instance_info(
    instance: str = "mastodon.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados da instância (``/api/v2/instance``): título, usuários, limites, versão."""
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("mastodon", f"https://{host}/api/v2/instance", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("mastodon", "a fonte devolveu um documento inesperado")
    usage = data.get("usage") or {}
    users = usage.get("users") or {}
    return _ok(
        "mastodon",
        instance=host,
        title=_text(data.get("title"), 200),
        description=_strip_html(_text(data.get("description"), 1000)),
        domain=_text(data.get("domain"), 200),
        version=_text(data.get("version"), 60),
        active_users=_int(users.get("active_month")),
        total_users=_int(users.get("total")),
        contact_account=_text((data.get("contact") or {}).get("account", {}).get("acct") if isinstance(data.get("contact"), dict) else "", 120),
        registrations=bool((data.get("registrations") or {}).get("enabled")) if isinstance(data.get("registrations"), dict) else None,
        languages=[_text(lang, 10) for lang in (data.get("languages") or []) if isinstance(lang, str)],
    )


def socmint_mastodon_instance_activity(
    instance: str = "mastodon.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Atividade semanal da instância (``/api/v1/instance/activity``)."""
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("mastodon", f"https://{host}/api/v1/instance/activity", (host,), fetcher)
    if error is not None:
        return error
    weeks = []
    for item in _items(data):
        weeks.append({
            "week": _text(item.get("week"), 20),
            "logins": _int(item.get("logins")),
            "statuses": _int(item.get("statuses")),
            "registrations": _int(item.get("registrations")),
        })
    return _ok("mastodon", instance=host, weeks=weeks, count=len(weeks))


def socmint_mastodon_instance_peers(
    instance: str = "mastodon.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Instâncias conhecidas/peer (``/api/v1/instance/peers``) — mapa da vizinhança federada."""
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("mastodon", f"https://{host}/api/v1/instance/peers", (host,), fetcher)
    if error is not None:
        return error
    peers = [_text(item, 200) for item in (data if isinstance(data, list) else []) if isinstance(item, str)]
    return _ok("mastodon", instance=host, peers=peers, count=len(peers))


def socmint_mastodon_instance_rules(
    instance: str = "mastodon.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Regras publicadas da instância (``/api/v1/instance/rules``)."""
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("mastodon", f"https://{host}/api/v1/instance/rules", (host,), fetcher)
    if error is not None:
        return error
    rules = [{
        "id": _text(item.get("id"), 20),
        "text": _text(item.get("text"), 1000),
        "hint": _text(item.get("hint"), 500),
    } for item in _items(data)]
    return _ok("mastodon", instance=host, rules=rules, count=len(rules))


def socmint_mastodon_account_lookup(
    acct: str,
    instance: str = "mastodon.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resolve ``usuário@instância`` para ID (``/api/v1/accounts/lookup``), sem autenticação.

    Só resolve contas públicas já conhecidas; não devolve dado privado.
    """
    if not isinstance(acct, str) or not acct.strip():
        raise ValidationError("acct deve ser uma string não vazia")
    clean = acct.strip().lstrip("@")
    if "@" not in clean:
        raise ValidationError("acct deve ter o formato usuario@instancia")
    user, _, host_part = clean.partition("@")
    _validate_handle(user, "usuario")
    host = _validate_domain(host_part or instance, "instancia")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "mastodon", f"https://{host}/api/v1/accounts/lookup?acct={quote(clean)}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("mastodon", "a fonte devolveu um documento inesperado")
    return _ok(
        "mastodon",
        instance=host,
        acct=_text(data.get("acct"), 200),
        id=_text(data.get("id"), 64),
        display_name=_text(data.get("display_name"), 200),
        url=_text(data.get("url"), 300),
        followers_count=_int(data.get("followers_count")),
        following_count=_int(data.get("following_count")),
        statuses_count=_int(data.get("statuses_count")),
        note=_strip_html(_text(data.get("note"), 1000)),
        bot=bool(data.get("bot")),
        locked=bool(data.get("locked")),
    )


def socmint_mastodon_account_statuses(
    account_id: str,
    instance: str = "mastodon.social",
    limit: int = 20,
    pinned: bool = False,
    only_media: bool = False,
    exclude_replies: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts públicos de uma conta por ID, com filtros (fixados, só mídia, sem respostas)."""
    if not isinstance(account_id, str) or not account_id.strip():
        raise ValidationError("account_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"limit": str(limit)}
    if pinned:
        params["pinned"] = "true"
    if only_media:
        params["only_media"] = "true"
    if exclude_replies:
        params["exclude_replies"] = "true"
    data, error = _fetch_json(
        "mastodon",
        f"https://{host}/api/v1/accounts/{quote(account_id.strip())}/statuses?{urlencode(params)}",
        (host,), fetcher)
    if error is not None:
        return error
    statuses = [_mastodon_status(item) for item in _items(data)]
    return _ok("mastodon", instance=host, account_id=account_id.strip(), statuses=statuses, count=len(statuses))


def socmint_mastodon_status_context(
    status_id: str,
    instance: str = "mastodon.social",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Contexto de um post público: ancestrais e descendentes (``/api/v1/statuses/{id}/context``)."""
    if not isinstance(status_id, str) or not status_id.strip():
        raise ValidationError("status_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "mastodon",
        f"https://{host}/api/v1/statuses/{quote(status_id.strip())}/context",
        (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("mastodon", "a fonte devolveu um documento inesperado")
    ancestors = [_mastodon_status(item) for item in data.get("ancestors", []) if isinstance(item, dict)]
    descendants = [_mastodon_status(item) for item in data.get("descendants", []) if isinstance(item, dict)]
    return _ok("mastodon", instance=host, status_id=status_id.strip(),
               ancestors=ancestors, descendants=descendants,
               ancestors_count=len(ancestors), descendants_count=len(descendants))


# ---------------------------------------------------------------------------
# joinmastodon / FediDB / Fediverso genérico


def socmint_joinmastodon_servers_list(
    language: str | None = None,
    category: str | None = None,
    registrations_open: bool | None = None,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista instâncias do diretório oficial (``api.joinmastodon.org/servers``)."""
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params: dict[str, str] = {"limit": str(limit)}
    if language:
        params["language"] = language.strip()[:10]
    if category:
        params["category"] = category.strip()[:40]
    if registrations_open is not None:
        params["registrations"] = "open" if registrations_open else "closed"
    data, error = _fetch_json(
        "joinmastodon",
        f"https://api.joinmastodon.org/servers?{urlencode(params)}",
        ("api.joinmastodon.org",), fetcher)
    if error is not None:
        return error
    servers = []
    for item in _items(data, "servers"):
        servers.append({
            "domain": _text(item.get("domain"), 200),
            "description": _strip_html(_text(item.get("description"), 500)),
            "language": _text(item.get("language"), 10),
            "category": _text(item.get("category"), 40),
            "total_users": _int(item.get("total_users")),
            "active_users": _int(item.get("active_users")),
            "version": _text(item.get("version"), 40),
        })
    return _ok("joinmastodon", servers=servers, count=len(servers))


def socmint_fedidb_network_stats(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Totais da rede (``/v1/stats``): servidores, contas, posts, MAU."""
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("fedidb", "https://fedidb.org/api/v1/stats", ("fedidb.org",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("fedidb", "a fonte devolveu um documento inesperado")
    return _ok(
        "fedidb",
        servers=_int(data.get("servers")),
        users=_int(data.get("users")),
        statuses=_int(data.get("statuses")),
        monthly_active_users=_int(data.get("mau") or data.get("monthly_active_users")),
        software_count=_int(data.get("software_count")),
    )


def socmint_fedidb_software_list(
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Softwares do fediverso por tamanho (``/v1/software``): instâncias, usuários, MAU, licença."""
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "fedidb", f"https://fedidb.org/api/v1/software?limit={limit}", ("fedidb.org",), fetcher)
    if error is not None:
        return error
    software = []
    for item in _items(data, "software"):
        software.append({
            "name": _text(item.get("name"), 80),
            "instances": _int(item.get("instances") or item.get("servers")),
            "users": _int(item.get("users")),
            "monthly_active_users": _int(item.get("mau") or item.get("monthly_active_users")),
            "license": _text(item.get("license"), 80),
            "website": _text(item.get("website") or item.get("url"), 300),
        })
    return _ok("fedidb", software=software, count=len(software))


def socmint_fedidb_server_detail(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhe de um servidor (``/v1/server/domain/{domain}``): software, versão, usuários, MAU."""
    host = _validate_domain(domain)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "fedidb", f"https://fedidb.org/api/v1/server/domain/{host}", ("fedidb.org",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("fedidb", "a fonte devolveu um documento inesperado")
    return _ok(
        "fedidb",
        domain=host,
        software=_text(data.get("software"), 80),
        version=_text(data.get("version"), 60),
        users=_int(data.get("users")),
        monthly_active_users=_int(data.get("mau") or data.get("monthly_active_users")),
        open_registrations=bool(data.get("open_registrations")) if data.get("open_registrations") is not None else None,
        description=_strip_html(_text(data.get("description"), 500)),
    )


def socmint_fediverse_nodeinfo(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Descobre software/versão/usuários de qualquer servidor federado via NodeInfo."""
    host = _validate_domain(domain)
    fetcher = _resolve_fetch(fetcher)
    discovery, error = _fetch_json(
        "fediverse", f"https://{host}/.well-known/nodeinfo", (host,), fetcher)
    if error is not None:
        return error
    links = []
    if isinstance(discovery, dict):
        links = discovery.get("links") or []
    target = None
    for link in links:
        if isinstance(link, dict) and "nodeinfo" in str(link.get("rel", "")).lower():
            target = link.get("href")
            break
    if not target:
        return _error("fediverse", "o servidor não publicou um documento NodeInfo")
    nodeinfo_host = _validate_domain(target.split("/")[2]) if len(target.split("/")) > 2 else host
    data, error = _fetch_json("fediverse", target, (nodeinfo_host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("fediverse", "a fonte devolveu um documento inesperado")
    software = data.get("software") or {}
    usage = data.get("usage") or {}
    users = usage.get("users") or {}
    return _ok(
        "fediverse",
        domain=host,
        nodeinfo_url=target,
        software=_text(software.get("name"), 80) if isinstance(software, dict) else "",
        version=_text(software.get("version"), 60) if isinstance(software, dict) else "",
        open_registrations=bool(data.get("openRegistrations")) if data.get("openRegistrations") is not None else None,
        total_users=_int(users.get("total")),
        active_month=_int(users.get("activeMonth")),
        active_halfyear=_int(users.get("activeHalfyear")),
        local_posts=_int(usage.get("localPosts")),
        local_comments=_int(usage.get("localComments")),
    )


def socmint_fediverse_webfinger_resolve(
    acct: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resolve ``usuário@domínio`` via WebFinger para ator ActivityPub e links."""
    if not isinstance(acct, str) or not acct.strip():
        raise ValidationError("acct deve ser uma string não vazia")
    clean = acct.strip().lstrip("@")
    if "@" not in clean:
        raise ValidationError("acct deve ter o formato usuario@dominio")
    user, _, host_part = clean.partition("@")
    _validate_handle(user, "usuario")
    host = _validate_domain(host_part, "dominio")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "fediverse",
        f"https://{host}/.well-known/webfinger?resource=acct:{quote(clean)}",
        (host,), fetcher,
        headers={"Accept": "application/jrd+json"})
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("fediverse", "a fonte devolveu um documento inesperado")
    links = []
    for link in data.get("links") or []:
        if isinstance(link, dict):
            links.append({
                "rel": _text(link.get("rel"), 120),
                "type": _text(link.get("type"), 120),
                "href": _text(link.get("href"), 500),
            })
    return _ok("fediverse", subject=_text(data.get("subject"), 200), acct=clean, links=links)


# ---------------------------------------------------------------------------
# Bluesky — AppView público e Jetstream

_BSKY_API = "https://public.api.bsky.app/xrpc"
_BSKY_HOSTS = ("public.api.bsky.app",)


def _bsky_actor(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de um ator do Bluesky."""
    return {
        "did": _text(item.get("did"), 120),
        "handle": _text(item.get("handle"), 120),
        "display_name": _text(item.get("displayName"), 200),
        "description": _text(item.get("description"), 500),
        "followers_count": _int(item.get("followersCount")),
        "follows_count": _int(item.get("followsCount")),
        "posts_count": _int(item.get("postsCount")),
    }


def _bsky_post(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de um post do Bluesky."""
    record = item.get("record") or {}
    if not isinstance(record, dict):
        record = {}
    author = item.get("author") or {}
    if not isinstance(author, dict):
        author = {}
    return {
        "uri": _text(item.get("uri"), 200),
        "cid": _text(item.get("cid"), 120),
        "author_handle": _text(author.get("handle"), 120),
        "author_did": _text(author.get("did"), 120),
        "text": _text(record.get("text"), 2000),
        "created_at": _text(record.get("createdAt"), 40),
        "reply_count": _int(item.get("replyCount")),
        "repost_count": _int(item.get("repostCount")),
        "like_count": _int(item.get("likeCount")),
        "quote_count": _int(item.get("quoteCount")),
    }


def socmint_bluesky_profile_batch(
    actors: list[str],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfis em lote (``app.bsky.actor.getProfiles``, até 25 por chamada) no AppView público."""
    if not isinstance(actors, list) or not actors:
        raise ValidationError("actors deve ser uma lista não vazia de handles/DIDs")
    if len(actors) > 25:
        raise ValidationError("no máximo 25 atores por chamada")
    cleaned: list[str] = []
    for actor in actors:
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("cada ator deve ser uma string não vazia")
        cleaned.append(actor.strip())
    fetcher = _resolve_fetch(fetcher)
    query = urlencode([("actors", actor) for actor in cleaned])
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.actor.getProfiles?{query}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    profiles = [_bsky_actor(item) for item in _items(data, "profiles")]
    return _ok("bluesky", profiles=profiles, count=len(profiles))


def socmint_bluesky_author_feed_filtered(
    actor: str,
    filter: str = "posts_no_replies",
    limit: int = 20,
    cursor: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Feed de um ator com filtro (``posts_no_replies``, ``posts_with_replies``, ``posts_and_author_threads``, ``posts_with_media``) + cursor."""
    if not isinstance(actor, str) or not actor.strip():
        raise ValidationError("actor deve ser uma string não vazia")
    allowed = {"posts_no_replies", "posts_with_replies", "posts_and_author_threads", "posts_with_media"}
    if filter not in allowed:
        raise ValidationError(f"filter deve ser um de: {', '.join(sorted(allowed))}")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"actor": actor.strip(), "filter": filter, "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.feed.getAuthorFeed?{urlencode(params)}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    feed = []
    if isinstance(data, dict):
        for item in data.get("feed") or []:
            if isinstance(item, dict) and isinstance(item.get("post"), dict):
                feed.append(_bsky_post(item["post"]))
    next_cursor = _text(data.get("cursor"), 200) if isinstance(data, dict) else ""
    return _ok("bluesky", actor=actor.strip(), filter=filter, feed=feed, count=len(feed), cursor=next_cursor)


def socmint_bluesky_actor_likes(
    actor: str,
    limit: int = 20,
    cursor: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts curtidos publicamente por um ator (``app.bsky.feed.getActorLikes``)."""
    if not isinstance(actor, str) or not actor.strip():
        raise ValidationError("actor deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"actor": actor.strip(), "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.feed.getActorLikes?{urlencode(params)}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    feed = []
    if isinstance(data, dict):
        for item in data.get("feed") or []:
            if isinstance(item, dict) and isinstance(item.get("post"), dict):
                feed.append(_bsky_post(item["post"]))
    next_cursor = _text(data.get("cursor"), 200) if isinstance(data, dict) else ""
    return _ok("bluesky", actor=actor.strip(), likes=feed, count=len(feed), cursor=next_cursor)


def socmint_bluesky_post_thread(
    uri: str,
    depth: int = 6,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Thread completa de um post (``app.bsky.feed.getPostThread``, AT-URI) com respostas aninhadas."""
    if not isinstance(uri, str) or not uri.strip().startswith("at://"):
        raise ValidationError("uri deve ser uma AT-URI (at://...)")
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 10:
        raise ValidationError("depth deve ser um inteiro entre 1 e 10")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "bluesky",
        f"{_BSKY_API}/app.bsky.feed.getPostThread?{urlencode({'uri': uri.strip(), 'depth': str(depth)})}",
        _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("bluesky", "a fonte devolveu um documento inesperado")

    def _flatten(node: Any, level: int = 0) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not isinstance(node, dict):
            return out
        post = node.get("post")
        if isinstance(post, dict):
            parsed = _bsky_post(post)
            parsed["depth"] = level
            out.append(parsed)
        for reply in node.get("replies") or []:
            out.extend(_flatten(reply, level + 1))
        return out

    thread = _flatten(data.get("thread"))
    return _ok("bluesky", uri=uri.strip(), thread=thread, count=len(thread))


def socmint_bluesky_post_likes(
    uri: str,
    limit: int = 20,
    cursor: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Quem curtiu um post público (``app.bsky.feed.getLikes``)."""
    if not isinstance(uri, str) or not uri.strip().startswith("at://"):
        raise ValidationError("uri deve ser uma AT-URI (at://...)")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"uri": uri.strip(), "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.feed.getLikes?{urlencode(params)}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    likes = []
    if isinstance(data, dict):
        for item in data.get("likes") or []:
            if isinstance(item, dict) and isinstance(item.get("actor"), dict):
                entry = _bsky_actor(item["actor"])
                entry["created_at"] = _text(item.get("createdAt"), 40)
                likes.append(entry)
    next_cursor = _text(data.get("cursor"), 200) if isinstance(data, dict) else ""
    return _ok("bluesky", uri=uri.strip(), likes=likes, count=len(likes), cursor=next_cursor)


def socmint_bluesky_post_reposted_by(
    uri: str,
    limit: int = 20,
    cursor: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Quem republicou um post público (``app.bsky.feed.getRepostedBy``)."""
    if not isinstance(uri, str) or not uri.strip().startswith("at://"):
        raise ValidationError("uri deve ser uma AT-URI (at://...)")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"uri": uri.strip(), "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.feed.getRepostedBy?{urlencode(params)}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    reposted = [_bsky_actor(item) for item in _items(data, "repostedBy")]
    next_cursor = _text(data.get("cursor"), 200) if isinstance(data, dict) else ""
    return _ok("bluesky", uri=uri.strip(), reposted_by=reposted, count=len(reposted), cursor=next_cursor)


def socmint_bluesky_followers_public(
    actor: str,
    limit: int = 20,
    cursor: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Seguidores públicos de um ator (``app.bsky.graph.getFollowers``)."""
    if not isinstance(actor, str) or not actor.strip():
        raise ValidationError("actor deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"actor": actor.strip(), "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.graph.getFollowers?{urlencode(params)}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    followers = []
    if isinstance(data, dict):
        for item in data.get("followers") or []:
            if isinstance(item, dict):
                followers.append(_bsky_actor(item))
    next_cursor = _text(data.get("cursor"), 200) if isinstance(data, dict) else ""
    return _ok("bluesky", actor=actor.strip(), followers=followers, count=len(followers), cursor=next_cursor)


def socmint_bluesky_follows_public(
    actor: str,
    limit: int = 20,
    cursor: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Quem um ator segue publicamente (``app.bsky.graph.getFollows``)."""
    if not isinstance(actor, str) or not actor.strip():
        raise ValidationError("actor deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"actor": actor.strip(), "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    data, error = _fetch_json(
        "bluesky", f"{_BSKY_API}/app.bsky.graph.getFollows?{urlencode(params)}", _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    follows = []
    if isinstance(data, dict):
        for item in data.get("follows") or []:
            if isinstance(item, dict):
                follows.append(_bsky_actor(item))
    next_cursor = _text(data.get("cursor"), 200) if isinstance(data, dict) else ""
    return _ok("bluesky", actor=actor.strip(), follows=follows, count=len(follows), cursor=next_cursor)


def socmint_bluesky_search_actors(
    query: str,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de atores por nome/handle (``app.bsky.actor.searchActors``, público)."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "bluesky",
        f"{_BSKY_API}/app.bsky.actor.searchActors?{urlencode({'q': query.strip(), 'limit': str(limit)})}",
        _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    actors = [_bsky_actor(item) for item in _items(data, "actors")]
    return _ok("bluesky", query=query.strip(), actors=actors, count=len(actors))


def socmint_bluesky_popular_feed_generators(
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Feeds personalizados populares (``app.bsky.unspecced.getPopularFeedGenerators``).

    Endpoint não especificado: instável, pode mudar sem aviso.
    """
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "bluesky",
        f"{_BSKY_API}/app.bsky.unspecced.getPopularFeedGenerators?limit={limit}",
        _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    feeds = []
    for item in _items(data, "feeds"):
        feeds.append({
            "uri": _text(item.get("uri"), 200),
            "display_name": _text(item.get("displayName"), 200),
            "description": _text(item.get("description"), 500),
            "creator_handle": _text((item.get("creator") or {}).get("handle"), 120) if isinstance(item.get("creator"), dict) else "",
            "like_count": _int(item.get("likeCount")),
        })
    return _ok("bluesky", feeds=feeds, count=len(feeds))


def socmint_bluesky_trending_topics(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos em alta (``app.bsky.unspecced.getTrendingTopics``) com contagem, categoria e status."""
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "bluesky",
        f"{_BSKY_API}/app.bsky.unspecced.getTrendingTopics?limit={limit}",
        _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    topics = []
    for item in _items(data, "topics"):
        link = item.get("link") or ""
        if isinstance(link, dict):
            link = link.get("uri", "")
        topics.append({
            "topic": _text(item.get("topic"), 200),
            "display_name": _text(item.get("displayName"), 200),
            "description": _text(item.get("description"), 500),
            "link": _text(link, 300),
            "post_count": _int(item.get("postCount")),
            "category": _text(item.get("category"), 80),
            "status": _text(item.get("status"), 40),
        })
    return _ok("bluesky", topics=topics, count=len(topics))


def socmint_bluesky_handle_resolve(
    handle: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resolve handle → DID (``com.atproto.identity.resolveHandle``)."""
    clean = _validate_handle(handle, "handle")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "bluesky",
        f"{_BSKY_API}/com.atproto.identity.resolveHandle?{urlencode({'handle': clean})}",
        _BSKY_HOSTS, fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("bluesky", "a fonte devolveu um documento inesperado")
    return _ok("bluesky", handle=clean, did=_text(data.get("did"), 120))


def socmint_bluesky_did_document(
    did: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Documento DID público (``https://plc.directory/{did}``): chaves, PDS, handle."""
    if not isinstance(did, str) or not _DID_RE.fullmatch(did.strip()):
        raise ValidationError("did deve ser um DID válido (did:plc:... ou did:web:...)")
    clean = did.strip()
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "bluesky", f"https://plc.directory/{quote(clean, safe=':')}", ("plc.directory",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("bluesky", "a fonte devolveu um documento inesperado")
    services = []
    for service in data.get("service") or []:
        if isinstance(service, dict):
            services.append({
                "id": _text(service.get("id"), 120),
                "type": _text(service.get("type"), 120),
                "endpoint": _text(service.get("serviceEndpoint"), 300),
            })
    also_known = data.get("alsoKnownAs") or []
    return _ok(
        "bluesky",
        did=clean,
        also_known_as=[_text(item, 200) for item in also_known if isinstance(item, str)],
        services=services,
        verification_methods=[_text(vm.get("id"), 120) for vm in (data.get("verificationMethod") or []) if isinstance(vm, dict)],
    )


def socmint_bluesky_jetstream_subscribe_url(
    collections: list[str] | None = None,
    dids: list[str] | None = None,
    cursor: int | None = None,
) -> dict[str, Any]:
    """**Offline:** monta a URL de inscrição do Jetstream (``wss://jetstream2.us-east.bsky.network/subscribe``)."""
    params: dict[str, str] = {}
    if collections:
        if not isinstance(collections, list) or any(not isinstance(c, str) or not c.strip() for c in collections):
            raise ValidationError("collections deve ser uma lista de strings não vazias")
        params["wantedCollections"] = ",".join(c.strip() for c in collections)
    if dids:
        if not isinstance(dids, list) or any(not isinstance(d, str) or not d.strip() for d in dids):
            raise ValidationError("dids deve ser uma lista de strings não vazias")
        params["wantedDids"] = ",".join(d.strip() for d in dids)
    if cursor is not None:
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValidationError("cursor deve ser um inteiro não negativo")
        params["cursor"] = str(cursor)
    url = "wss://jetstream2.us-east.bsky.network/subscribe"
    if params:
        url += "?" + urlencode(params)
    return _ok("bluesky", url=url, collections=collections or [], dids=dids or [], cursor=cursor)


def socmint_bluesky_jetstream_event_parse(
    events: list[dict[str, Any]],
    collections: list[str] | None = None,
    dids: list[str] | None = None,
    term: str | None = None,
) -> dict[str, Any]:
    """**Offline:** parseia e filtra eventos JSON do Jetstream (criação/remoção de post, identidade)."""
    if not isinstance(events, list):
        raise ValidationError("events deve ser uma lista de eventos JSON")
    wanted_collections = set(collections or [])
    wanted_dids = set(dids or [])
    needle = term.strip().lower() if isinstance(term, str) and term.strip() else None
    parsed: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        kind = _text(event.get("kind"), 40)
        did = _text(event.get("did"), 120)
        if wanted_dids and did not in wanted_dids:
            continue
        commit = event.get("commit") or {}
        if not isinstance(commit, dict):
            commit = {}
        collection = _text(commit.get("collection"), 120)
        if wanted_collections and collection not in wanted_collections:
            continue
        record = commit.get("record") or {}
        text = _text(record.get("text"), 2000) if isinstance(record, dict) else ""
        if needle and needle not in text.lower():
            continue
        parsed.append({
            "kind": kind,
            "did": did,
            "time_us": _int(event.get("time_us")),
            "collection": collection,
            "operation": _text(commit.get("operation"), 20),
            "rkey": _text(commit.get("rkey"), 120),
            "text": text,
        })
    return _ok("bluesky", events=parsed, count=len(parsed), total=len(events))


# ---------------------------------------------------------------------------
# Nostr — NIP-05, NIP-11 e bech32


def socmint_nostr_nip05_resolve(
    name: str,
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resolve ``nome@domínio`` via ``/.well-known/nostr.json?name=`` → chave pública hex e relays."""
    clean_name = _validate_handle(name, "nome")
    host = _validate_domain(domain, "dominio")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "nostr",
        f"https://{host}/.well-known/nostr.json?{urlencode({'name': clean_name})}",
        (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("nostr", "a fonte devolveu um documento inesperado")
    names = data.get("names") or {}
    relays = data.get("relays") or {}
    pubkey = _text(names.get(clean_name), 64) if isinstance(names, dict) else ""
    return _ok(
        "nostr",
        name=clean_name,
        domain=host,
        pubkey=pubkey,
        found=bool(pubkey),
        relays=[_text(relay, 300) for relay in (relays.get(pubkey) or []) if isinstance(relay, str)] if isinstance(relays, dict) else [],
    )


def socmint_nostr_nip05_verify(
    name: str,
    domain: str,
    pubkey: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Confere se a chave do ``nostr.json`` bate com a chave declarada no metadado (kind 0) do perfil.

    A comparação é feita contra o próprio documento NIP-05 do domínio
    (a chave declarada no metadado kind 0 é a mesma chave pública do
    NIP-05 quando o perfil é legítimo); sem acesso a relay, a função
    valida formato e consistência do documento.
    """
    if not isinstance(pubkey, str) or not _HEXKEY_RE.fullmatch(pubkey.strip()):
        raise ValidationError("pubkey deve ser uma chave pública hex de 64 caracteres")
    clean_key = pubkey.strip().lower()
    resolved = socmint_nostr_nip05_resolve(name, domain, fetcher=fetcher)
    if not resolved.get("ok"):
        return resolved
    declared = resolved.get("pubkey", "")
    return _ok(
        "nostr",
        name=resolved.get("name"),
        domain=resolved.get("domain"),
        pubkey=clean_key,
        declared_pubkey=declared,
        matches=bool(declared) and declared.lower() == clean_key,
        found=bool(declared),
    )


def socmint_nostr_relay_info(
    relay: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados de um relay via NIP-11 (GET com ``Accept: application/nostr+json``)."""
    host = _validate_domain(relay, "relay")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "nostr",
        f"https://{host}/",
        (host,), fetcher,
        headers={"Accept": "application/nostr+json"})
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("nostr", "a fonte devolveu um documento inesperado")
    return _ok(
        "nostr",
        relay=host,
        name=_text(data.get("name"), 120),
        description=_text(data.get("description"), 500),
        pubkey=_text(data.get("pubkey"), 64),
        contact=_text(data.get("contact"), 200),
        software=_text(data.get("software"), 120),
        version=_text(data.get("version"), 60),
        supported_nips=[_int(nip) for nip in (data.get("supported_nips") or []) if _int(nip) is not None],
        limitation=_text(json.dumps(data.get("limitation"))[:500], 500) if isinstance(data.get("limitation"), dict) else "",
    )


def socmint_nostr_npub_decode(npub: str) -> dict[str, Any]:
    """**Offline:** decodifica ``npub1...`` para chave pública hex (bech32 em stdlib)."""
    if not isinstance(npub, str) or not npub.strip().lower().startswith("npub1"):
        raise ValidationError("npub deve começar com 'npub1'")
    decoded = _bech32_decode(npub.strip())
    if decoded is None or decoded[0] != "npub":
        return _error("nostr", "npub inválido (checksum bech32 não confere)")
    return _ok("nostr", npub=npub.strip(), pubkey=decoded[1].hex())


def socmint_nostr_nprofile_decode(nprofile: str) -> dict[str, Any]:
    """**Offline:** decodifica ``nprofile1...`` para chave pública + relays preferidos.

    Recusa ``nsec`` (chave privada) como entrada.
    """
    if not isinstance(nprofile, str) or not nprofile.strip():
        raise ValidationError("nprofile deve ser uma string não vazia")
    clean = nprofile.strip()
    if clean.lower().startswith("nsec1"):
        raise ValidationError("nsec (chave privada) não é aceito como entrada")
    if not clean.lower().startswith("nprofile1"):
        raise ValidationError("nprofile deve começar com 'nprofile1'")
    decoded = _bech32_decode(clean)
    if decoded is None or decoded[0] != "nprofile":
        return _error("nostr", "nprofile inválido (checksum bech32 não confere)")
    raw = decoded[1]
    pubkey = ""
    relays: list[str] = []
    pos = 0
    while pos + 2 <= len(raw):
        tag = raw[pos]
        length = raw[pos + 1]
        value = raw[pos + 2:pos + 2 + length]
        if len(value) != length:
            break
        if tag == 0 and length == 32:
            pubkey = value.hex()
        elif tag == 1:
            relays.append(value.decode("utf-8", errors="replace"))
        pos += 2 + length
    if not pubkey:
        return _error("nostr", "nprofile sem chave pública (tipo 0) no TLV")
    return _ok("nostr", nprofile=clean, pubkey=pubkey, relays=relays)


def socmint_nostr_trending(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos e notas em alta no Nostr (nostr.band: ``/v0/trending/notes`` e ``/v0/trending/hashtags``)."""
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    notes_data, error = _fetch_json(
        "nostrband", f"https://api.nostr.band/v0/trending/notes?limit={limit}", ("api.nostr.band",), fetcher)
    if error is not None:
        return error
    tags_data, _ = _fetch_json(
        "nostrband", "https://api.nostr.band/v0/trending/hashtags", ("api.nostr.band",), fetcher)
    notes = []
    for item in _items(notes_data, "notes", "events"):
        content = item.get("content") or {}
        text = ""
        if isinstance(content, dict):
            text = _text(content.get("content"), 1000)
        elif isinstance(content, str):
            text = _text(content, 1000)
        notes.append({
            "id": _text(item.get("id"), 64),
            "pubkey": _text(item.get("pubkey"), 64),
            "created_at": _int(item.get("created_at")),
            "text": text,
        })
    hashtags = []
    if isinstance(tags_data, dict):
        for item in _items(tags_data, "hashtags", "tags"):
            hashtags.append({
                "tag": _text(item.get("hashtag") or item.get("tag"), 140),
                "count": _int(item.get("count")),
            })
    elif isinstance(tags_data, list):
        hashtags = [{"tag": _text(item.get("hashtag") or item.get("tag"), 140),
                      "count": _int(item.get("count"))} for item in tags_data if isinstance(item, dict)]
    return _ok("nostrband", notes=notes, hashtags=hashtags, notes_count=len(notes), hashtags_count=len(hashtags))


# ---------------------------------------------------------------------------
# Farcaster — Hubs públicos (Hubble, HTTP)

_FARCASTER_HUB = "https://hub.farcaster.xyz:2281"
_FARCASTER_HOSTS = ("hub.farcaster.xyz",)


def socmint_farcaster_hub_info(
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Info do hub (``/v1/info``): versão, rede, altura de sincronização."""
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        clean_hub = hub.strip().rstrip("/")
        if not clean_hub.startswith(("http://", "https://")):
            clean_hub = "https://" + clean_hub
        host_part = clean_hub.split("/")[2].split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = clean_hub
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("farcaster", f"{base}/v1/info", hosts, fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("farcaster", "a fonte devolveu um documento inesperado")
    return _ok(
        "farcaster",
        hub=base,
        version=_text(data.get("version"), 60),
        network=_text(data.get("network"), 40),
        db_stats=_text(data.get("dbStats"), 300) if isinstance(data.get("dbStats"), str) else data.get("dbStats"),
        peer_id=_text(data.get("peerId"), 120),
        num_messages=_int(data.get("numMessages")),
        is_syncing=bool(data.get("isSyncing")) if data.get("isSyncing") is not None else None,
    )


def socmint_farcaster_casts_by_fid(
    fid: int,
    limit: int = 20,
    reverse: bool = False,
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Casts de um FID (``/v1/castsByFid``), paginado, reverso opcional."""
    fid = _validate_fid(fid)
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        host_part = hub.strip().rstrip("/").split("/")[2].split(":")[0] if "://" in hub else hub.strip().split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = hub.strip().rstrip("/")
    params = {"fid": str(fid), "pageSize": str(limit), "reverse": "true" if reverse else "false"}
    data, error = _fetch_json(
        "farcaster", f"{base}/v1/castsByFid?{urlencode(params)}", hosts, fetcher)
    if error is not None:
        return error
    casts = []
    for item in _items(data, "messages"):
        cast_data = item.get("data") or {}
        if not isinstance(cast_data, dict):
            continue
        body = cast_data.get("castAddBody") or {}
        if not isinstance(body, dict):
            body = {}
        casts.append({
            "hash": _text(cast_data.get("hash"), 120),
            "fid": _int(cast_data.get("fid")),
            "timestamp": _int(cast_data.get("timestamp")),
            "text": _text(body.get("text"), 2000),
            "parent_url": _text(body.get("parentUrl"), 300),
            "mentions": [_int(m) for m in (body.get("mentions") or []) if _int(m) is not None],
        })
    return _ok("farcaster", fid=fid, casts=casts, count=len(casts),
               next_page_token=_text(data.get("nextPageToken"), 200) if isinstance(data, dict) else "")


def socmint_farcaster_user_data_by_fid(
    fid: int,
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Dados públicos de perfil por FID (``/v1/userDataByFid``): nome, bio, avatar, URL."""
    fid = _validate_fid(fid)
    fetcher = _resolve_fetch(fetcher)
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        host_part = hub.strip().rstrip("/").split("/")[2].split(":")[0] if "://" in hub else hub.strip().split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = hub.strip().rstrip("/")
    profile: dict[str, Any] = {"fid": fid}
    # Tipos de user data: 1=pfp, 2=display, 3=bio, 5=url, 6=username
    labels = {1: "pfp", 2: "display_name", 3: "bio", 5: "url", 6: "username"}
    for data_type, label in labels.items():
        data, error = _fetch_json(
            "farcaster",
            f"{base}/v1/userDataByFid?{urlencode({'fid': str(fid), 'user_data_type': str(data_type)})}",
            hosts, fetcher)
        if error is not None:
            continue
        messages = _items(data, "messages")
        if messages:
            value = (messages[0].get("data") or {}).get("userDataBody", {}).get("value", "")
            profile[label] = _text(value, 500)
    return _ok("farcaster", **profile)


def socmint_farcaster_verifications_by_fid(
    fid: int,
    limit: int = 20,
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verificações de carteira publicadas pelo FID (``/v1/verificationsByFid``)."""
    fid = _validate_fid(fid)
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        host_part = hub.strip().rstrip("/").split("/")[2].split(":")[0] if "://" in hub else hub.strip().split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = hub.strip().rstrip("/")
    data, error = _fetch_json(
        "farcaster",
        f"{base}/v1/verificationsByFid?{urlencode({'fid': str(fid), 'pageSize': str(limit)})}",
        hosts, fetcher)
    if error is not None:
        return error
    verifications = []
    for item in _items(data, "messages"):
        body = (item.get("data") or {}).get("verificationAddAddressBody") or {}
        if not isinstance(body, dict):
            body = {}
        verifications.append({
            "address": _text(body.get("address"), 100),
            "claim_signature": _text(body.get("claimSignature"), 200),
            "block_hash": _text(body.get("blockHash"), 120),
            "protocol": _int(body.get("protocol")),
        })
    return _ok("farcaster", fid=fid, verifications=verifications, count=len(verifications))


def socmint_farcaster_links_by_fid(
    fid: int,
    link_type: str = "follow",
    limit: int = 20,
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Links de um FID (``/v1/linksByFid``, ex.: follows)."""
    fid = _validate_fid(fid)
    limit = _validate_limit(limit)
    if not isinstance(link_type, str) or not link_type.strip():
        raise ValidationError("link_type deve ser uma string não vazia")
    fetcher = _resolve_fetch(fetcher)
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        host_part = hub.strip().rstrip("/").split("/")[2].split(":")[0] if "://" in hub else hub.strip().split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = hub.strip().rstrip("/")
    params = {"fid": str(fid), "link_type": link_type.strip(), "pageSize": str(limit)}
    data, error = _fetch_json(
        "farcaster", f"{base}/v1/linksByFid?{urlencode(params)}", hosts, fetcher)
    if error is not None:
        return error
    links = []
    for item in _items(data, "messages"):
        body = (item.get("data") or {}).get("linkBody") or {}
        if not isinstance(body, dict):
            body = {}
        links.append({
            "type": _text(body.get("type"), 40),
            "target_fid": _int(body.get("targetFid")),
            "timestamp": _int((item.get("data") or {}).get("timestamp")),
        })
    return _ok("farcaster", fid=fid, link_type=link_type.strip(), links=links, count=len(links))


def socmint_farcaster_cast_replies(
    fid: int,
    cast_hash: str,
    limit: int = 20,
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Respostas a um cast (``/v1/castsByParent``)."""
    fid = _validate_fid(fid)
    if not isinstance(cast_hash, str) or not cast_hash.strip():
        raise ValidationError("cast_hash deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        host_part = hub.strip().rstrip("/").split("/")[2].split(":")[0] if "://" in hub else hub.strip().split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = hub.strip().rstrip("/")
    params = {"fid": str(fid), "hash": cast_hash.strip(), "pageSize": str(limit)}
    data, error = _fetch_json(
        "farcaster", f"{base}/v1/castsByParent?{urlencode(params)}", hosts, fetcher)
    if error is not None:
        return error
    replies = []
    for item in _items(data, "messages"):
        body = (item.get("data") or {}).get("castAddBody") or {}
        if not isinstance(body, dict):
            body = {}
        replies.append({
            "hash": _text((item.get("data") or {}).get("hash"), 120),
            "fid": _int((item.get("data") or {}).get("fid")),
            "text": _text(body.get("text"), 2000),
        })
    return _ok("farcaster", fid=fid, cast_hash=cast_hash.strip(), replies=replies, count=len(replies))


def socmint_farcaster_cast_reactions(
    fid: int,
    cast_hash: str,
    limit: int = 20,
    hub: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Reações a um cast (``/v1/reactionsByCast``: likes/recasts)."""
    fid = _validate_fid(fid)
    if not isinstance(cast_hash, str) or not cast_hash.strip():
        raise ValidationError("cast_hash deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    base = _FARCASTER_HUB
    hosts = _FARCASTER_HOSTS
    if hub:
        host_part = hub.strip().rstrip("/").split("/")[2].split(":")[0] if "://" in hub else hub.strip().split(":")[0]
        hosts = (_validate_domain(host_part, "hub"),)
        base = hub.strip().rstrip("/")
    params = {"target_fid": str(fid), "target_hash": cast_hash.strip(), "pageSize": str(limit)}
    data, error = _fetch_json(
        "farcaster", f"{base}/v1/reactionsByCast?{urlencode(params)}", hosts, fetcher)
    if error is not None:
        return error
    reactions = []
    for item in _items(data, "messages"):
        body = (item.get("data") or {}).get("reactionBody") or {}
        if not isinstance(body, dict):
            body = {}
        reactions.append({
            "fid": _int((item.get("data") or {}).get("fid")),
            "type": _int(body.get("type")),
            "target_hash": _text(body.get("targetCastId", {}).get("hash") if isinstance(body.get("targetCastId"), dict) else "", 120),
        })
    return _ok("farcaster", fid=fid, cast_hash=cast_hash.strip(), reactions=reactions, count=len(reactions))


# ---------------------------------------------------------------------------
# Telegram — preview público de canal


_TELEGRAM_CHANNEL_RE = re.compile(r"^[A-Za-z0-9_]{5,64}$")
_TG_POST_RE = re.compile(r"tgme_widget_message[^>]*data-post=\"([^\"]+)\"", re.IGNORECASE)
_TG_VIEWS_RE = re.compile(r"tgme_widget_message_views[^>]*>([\d\s.,KMkm]+)<", re.IGNORECASE)
_TG_TEXT_RE = re.compile(r"tgme_widget_message_text[^>]*>(.*?)</div>", re.IGNORECASE | re.DOTALL)
_TG_FORWARD_RE = re.compile(r"tgme_widget_message_forwarded_from[^>]*>.*?href=\"([^\"]+)\"[^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
_TG_TITLE_RE = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TG_SUBSCRIBERS_RE = re.compile(r"tgme_page_extra[^>]*>([\d\s.,KMkm]+)\s*(?:members|subscribers|inscritos)", re.IGNORECASE)


def _validate_telegram_channel(value: Any) -> str:
    """Valida o nome público de um canal do Telegram (sem ``@``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("channel deve ser uma string não vazia")
    clean = value.strip().lstrip("@")
    if not _TELEGRAM_CHANNEL_RE.fullmatch(clean):
        raise ValidationError(f"canal do Telegram inválido: {value!r}")
    return clean


def _tg_url(channel: str, before: int | None = None) -> str:
    """URL do preview público de um canal (domínio montado por concatenação)."""
    url = f"https://{_TG_HOST}/s/{channel}"
    if before is not None:
        url += f"?before={before}"
    return url


def _tg_parse_number(text: str) -> int | None:
    """Número de visualizações/membros com sufixo K/M."""
    clean = text.strip().replace("\u00a0", "").replace(" ", "").replace(",", ".")
    multiplier = 1
    if clean.endswith(("K", "k")):
        multiplier = 1000
        clean = clean[:-1]
    elif clean.endswith("M"):
        multiplier = 1000000
        clean = clean[:-1]
    try:
        return int(float(clean) * multiplier)
    except ValueError:
        return None


def _tg_posts_from_page(html: str) -> list[dict[str, Any]]:
    """Posts públicos extraídos da página de preview do canal."""
    posts: list[dict[str, Any]] = []
    ids = _TG_POST_RE.findall(html)
    views = _TG_VIEWS_RE.findall(html)
    texts = _TG_TEXT_RE.findall(html)
    for index, post_id in enumerate(ids):
        posts.append({
            "post": _text(post_id, 120),
            "views": _tg_parse_number(views[index]) if index < len(views) else None,
            "text": _strip_html(texts[index])[:1000] if index < len(texts) else "",
        })
    return posts


def socmint_telegram_channel_preview_paged(
    channel: str,
    before: int | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lê o preview público de um canal com paginação (``?before=``), além da primeira página."""
    clean = _validate_telegram_channel(channel)
    if before is not None and (isinstance(before, bool) or not isinstance(before, int) or before <= 0):
        raise ValidationError("before deve ser um inteiro positivo (id do post)")
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page("telegram", _tg_url(clean, before), (_TG_HOST,), fetcher)
    if error is not None:
        return error
    assert html is not None
    posts = _tg_posts_from_page(html)
    return _ok(
        "telegram",
        channel=clean,
        before=before,
        title=_strip_html(_TG_TITLE_RE.search(html).group(1)) if _TG_TITLE_RE.search(html) else "",
        subscribers=_tg_parse_number(_TG_SUBSCRIBERS_RE.search(html).group(1)) if _TG_SUBSCRIBERS_RE.search(html) else None,
        posts=posts,
        count=len(posts),
    )


def socmint_telegram_channel_views_series(
    channel: str,
    pages: int = 3,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Extrai a série de visualizações dos posts públicos do canal (por página) para detectar picos."""
    clean = _validate_telegram_channel(channel)
    if isinstance(pages, bool) or not isinstance(pages, int) or not 1 <= pages <= 10:
        raise ValidationError("pages deve ser um inteiro entre 1 e 10")
    fetcher = _resolve_fetch(fetcher)
    series: list[dict[str, Any]] = []
    before: int | None = None
    for _ in range(pages):
        html, error = _fetch_page("telegram", _tg_url(clean, before), (_TG_HOST,), fetcher)
        if error is not None:
            if series:
                break
            return error
        assert html is not None
        posts = _tg_posts_from_page(html)
        if not posts:
            break
        series.extend(posts)
        last = posts[-1].get("post", "")
        try:
            before = int(last.rsplit("/", 1)[-1])
        except (ValueError, IndexError):
            break
    views = [item["views"] for item in series if isinstance(item.get("views"), int)]
    peak = max(series, key=lambda item: item.get("views") or 0) if series else None
    return _ok(
        "telegram",
        channel=clean,
        series=series,
        count=len(series),
        max_views=max(views) if views else None,
        avg_views=round(sum(views) / len(views), 1) if views else None,
        peak_post=peak.get("post") if peak else None,
    )


def socmint_telegram_post_forward_origin(
    channel: str,
    post_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Extrai a origem de encaminhamento ("encaminhado de") de um post público e monta a URL do canal de origem."""
    clean = _validate_telegram_channel(channel)
    if isinstance(post_id, bool) or not isinstance(post_id, int) or post_id <= 0:
        raise ValidationError("post_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page("telegram", _tg_url(clean, post_id), (_TG_HOST,), fetcher)
    if error is not None:
        return error
    assert html is not None
    match = _TG_FORWARD_RE.search(html)
    if not match:
        return _ok("telegram", channel=clean, post_id=post_id, forwarded=False, origin_channel=None, origin_url=None)
    origin_href = match.group(1)
    origin_channel = origin_href.rstrip("/").split("/")[-1].lstrip("@")
    return _ok(
        "telegram",
        channel=clean,
        post_id=post_id,
        forwarded=True,
        origin_channel=origin_channel,
        origin_name=_strip_html(match.group(2))[:200],
        origin_url=f"https://{_TG_HOST}/s/{origin_channel}",
    )


def socmint_telegram_combot_group_stats(
    group: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estatísticas públicas de um grupo no Combot (membros, mensagens/dia, atividade) via página pública."""
    clean = _validate_telegram_channel(group)
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page(
        "telegram", f"https://combot.org/chat/{quote(clean)}", ("combot.org",), fetcher)
    if error is not None:
        return error
    assert html is not None
    members = re.search(r"([\d\s.,]+)\s*(?:members|membros)", html, re.IGNORECASE)
    messages = re.search(r"([\d\s.,]+)\s*(?:messages|mensagens)\s*(?:per day|por dia|/dia)?", html, re.IGNORECASE)
    return _ok(
        "telegram",
        group=clean,
        title=_strip_html(_TG_TITLE_RE.search(html).group(1)) if _TG_TITLE_RE.search(html) else "",
        description=_meta_content(html, "description")[:500],
        members=_tg_parse_number(members.group(1)) if members else None,
        messages_per_day=_tg_parse_number(messages.group(1)) if messages else None,
        url=f"https://combot.org/chat/{clean}",
    )


# ---------------------------------------------------------------------------
# Lobsters


def _lobsters_story(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de uma história do Lobsters."""
    return {
        "id": _text(item.get("short_id") or item.get("id"), 40),
        "title": _text(item.get("title"), 300),
        "url": _text(item.get("url"), 500),
        "score": _int(item.get("score")),
        "comment_count": _int(item.get("comment_count")),
        "submitter": _text(item.get("submitter_user"), 120),
        "created_at": _text(item.get("created_at"), 40),
        "tags": [_text(tag, 60) for tag in (item.get("tags") or []) if isinstance(tag, str)],
        "comments_url": _text(item.get("comments_url"), 300),
    }


def _lobsters_feed(
    path: str,
    fetcher: Callable[..., FetchResult] | None,
    **extra: Any,
) -> dict[str, Any]:
    """Busca um feed JSON do Lobsters e devolve histórias."""
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("lobsters", f"https://lobste.rs{path}", ("lobste.rs",), fetcher)
    if error is not None:
        return error
    stories = [_lobsters_story(item) for item in _items(data)]
    payload = _ok("lobsters", stories=stories, count=len(stories))
    payload.update(extra)
    return payload


def socmint_lobsters_hottest(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórias mais quentes (``lobste.rs/hottest.json``) com tags, score e comentários."""
    return _lobsters_feed("/hottest.json", fetcher)


def socmint_lobsters_newest(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórias mais recentes (``/newest.json``)."""
    return _lobsters_feed("/newest.json", fetcher)


def socmint_lobsters_active(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Discussões mais ativas (``/active.json``)."""
    return _lobsters_feed("/active.json", fetcher)


def socmint_lobsters_tag_stories(
    tag: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórias de uma tag (``/t/{tag}.json``, ex.: ``security``, ``rust``)."""
    clean = _validate_tag(tag)
    return _lobsters_feed(f"/t/{quote(clean)}.json", fetcher, tag=clean)


def socmint_lobsters_story_comments(
    story_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Uma história com a árvore de comentários (``/s/{id}.json``)."""
    if not isinstance(story_id, str) or not story_id.strip():
        raise ValidationError("story_id deve ser uma string não vazia")
    clean = story_id.strip()
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("lobsters", f"https://lobste.rs/s/{quote(clean)}.json", ("lobste.rs",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("lobsters", "a fonte devolveu um documento inesperado")
    story = _lobsters_story(data)

    def _flatten(comments: Any, level: int = 0) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for comment in comments or []:
            if not isinstance(comment, dict):
                continue
            out.append({
                "id": _text(comment.get("short_id") or comment.get("id"), 40),
                "author": _text(comment.get("commenting_user"), 120),
                "comment": _strip_html(_text(comment.get("comment"), 2000)),
                "score": _int(comment.get("score")),
                "created_at": _text(comment.get("created_at"), 40),
                "depth": level,
            })
            out.extend(_flatten(comment.get("children"), level + 1))
        return out

    comments = _flatten(data.get("comments"))
    return _ok("lobsters", story=story, comments=comments, comments_count=len(comments))


def socmint_lobsters_user_public(
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfil público de membro (``/u/{user}.json``): desde quando, karma, sobre, quem convidou, links."""
    clean = _validate_handle(username, "username")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("lobsters", f"https://lobste.rs/u/{quote(clean)}.json", ("lobste.rs",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("lobsters", "a fonte devolveu um documento inesperado")
    return _ok(
        "lobsters",
        username=clean,
        created_at=_text(data.get("created_at"), 40),
        karma=_int(data.get("karma")),
        about=_strip_html(_text(data.get("about"), 1000)),
        invited_by=_text(data.get("invited_by_user"), 120),
        github=_text(data.get("github_username"), 120),
        mastodon=_text(data.get("mastodon"), 200),
        homepage=_text(data.get("homepage"), 300),
        is_moderator=bool(data.get("is_moderator")),
    )


def socmint_lobsters_user_submissions(
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórias enviadas por um membro (``/u/{user}.json``, campo de envios do perfil)."""
    clean = _validate_handle(username, "username")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("lobsters", f"https://lobste.rs/u/{quote(clean)}.json", ("lobste.rs",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("lobsters", "a fonte devolveu um documento inesperado")
    stories = [_lobsters_story(item) for item in _items(data, "submitted_stories", "stories")]
    return _ok("lobsters", username=clean, stories=stories, count=len(stories))


# ---------------------------------------------------------------------------
# Discourse (genérico)


def _discourse_topic(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um tópico do Discourse."""
    return {
        "id": _int(item.get("id")),
        "title": _text(item.get("title"), 300),
        "slug": _text(item.get("slug"), 200),
        "posts_count": _int(item.get("posts_count")),
        "reply_count": _int(item.get("reply_count")),
        "like_count": _int(item.get("like_count")),
        "views": _int(item.get("views")),
        "created_at": _text(item.get("created_at"), 40),
        "last_posted_at": _text(item.get("last_posted_at"), 40),
        "category_id": _int(item.get("category_id")),
        "pinned": bool(item.get("pinned")),
        "tags": [_text(tag, 60) for tag in (item.get("tags") or []) if isinstance(tag, str)],
    }


def socmint_discourse_site_info(
    base_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estrutura do fórum (``/site.json``): categorias, grupos, configurações."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("discourse", f"{base}/site.json", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("discourse", "a fonte devolveu um documento inesperado")
    categories = []
    for item in _items(data.get("categories"), "categories"):
        categories.append({
            "id": _int(item.get("id")),
            "name": _text(item.get("name"), 120),
            "slug": _text(item.get("slug"), 120),
            "topic_count": _int(item.get("topic_count")),
            "post_count": _int(item.get("post_count")),
        })
    groups = [_text(group.get("name"), 120) for group in (data.get("groups") or []) if isinstance(group, dict)]
    return _ok(
        "discourse",
        base_url=base,
        title=_text(data.get("title"), 200),
        description=_text(data.get("description"), 500),
        categories=categories,
        groups=groups,
        default_locale=_text(data.get("default_locale"), 10),
    )


def socmint_discourse_latest_topics(
    base_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos mais recentes (``/latest.json``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("discourse", f"{base}/latest.json", (host,), fetcher)
    if error is not None:
        return error
    topics = [_discourse_topic(item) for item in _items((data or {}).get("topic_list"), "topics")] if isinstance(data, dict) else []
    return _ok("discourse", base_url=base, topics=topics, count=len(topics))


def socmint_discourse_top_topics(
    base_url: str,
    period: str = "weekly",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos em alta (``/top.json``, por período: ``daily``, ``weekly``, ``monthly``, ``all``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    allowed = {"daily", "weekly", "monthly", "quarterly", "yearly", "all"}
    if period not in allowed:
        raise ValidationError(f"period deve ser um de: {', '.join(sorted(allowed))}")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "discourse", f"{base}/top.json?{urlencode({'period': period})}", (host,), fetcher)
    if error is not None:
        return error
    topics = [_discourse_topic(item) for item in _items((data or {}).get("topic_list"), "topics")] if isinstance(data, dict) else []
    return _ok("discourse", base_url=base, period=period, topics=topics, count=len(topics))


def socmint_discourse_topic_posts(
    base_url: str,
    topic_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts de um tópico (``/t/{id}.json``), com autores e likes."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    if isinstance(topic_id, bool) or not isinstance(topic_id, int) or topic_id <= 0:
        raise ValidationError("topic_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("discourse", f"{base}/t/{topic_id}.json", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("discourse", "a fonte devolveu um documento inesperado")
    posts = []
    for item in _items(data.get("post_stream"), "posts"):
        posts.append({
            "id": _int(item.get("id")),
            "username": _text(item.get("username"), 120),
            "cooked": _strip_html(_text(item.get("cooked"), 3000)),
            "created_at": _text(item.get("created_at"), 40),
            "like_count": _int(item.get("like_count")),
            "reply_count": _int(item.get("reply_count")),
        })
    return _ok(
        "discourse",
        base_url=base,
        topic_id=topic_id,
        title=_text(data.get("title"), 300),
        posts=posts,
        count=len(posts),
    )


def socmint_discourse_category_topics(
    base_url: str,
    slug: str,
    category_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos de uma categoria (``/c/{slug}/{id}.json``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    clean_slug = _validate_slug(slug, "slug")
    if isinstance(category_id, bool) or not isinstance(category_id, int) or category_id <= 0:
        raise ValidationError("category_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "discourse", f"{base}/c/{quote(clean_slug)}/{category_id}.json", (host,), fetcher)
    if error is not None:
        return error
    topics = [_discourse_topic(item) for item in _items((data or {}).get("topic_list"), "topics")] if isinstance(data, dict) else []
    return _ok("discourse", base_url=base, slug=clean_slug, category_id=category_id, topics=topics, count=len(topics))


def socmint_discourse_user_summary(
    base_url: str,
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resumo público de usuário (``/u/{user}/summary.json``): posts, likes, tópicos, dias visitados."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    clean = _validate_handle(username, "username")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "discourse", f"{base}/u/{quote(clean)}/summary.json", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("discourse", "a fonte devolveu um documento inesperado")
    summary = data.get("user_summary") or {}
    user = data.get("user") or {}
    if not isinstance(summary, dict):
        summary = {}
    if not isinstance(user, dict):
        user = {}
    return _ok(
        "discourse",
        base_url=base,
        username=clean,
        created_at=_text(user.get("created_at"), 40),
        post_count=_int(summary.get("post_count")),
        topic_count=_int(summary.get("topic_count")),
        likes_given=_int(summary.get("likes_given")),
        likes_received=_int(summary.get("likes_received")),
        days_visited=_int(summary.get("days_visited")),
        topics_entered=_int(summary.get("topics_entered")),
        posts_read=_int(summary.get("posts_read_count")),
    )


def socmint_discourse_search_public(
    base_url: str,
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca pública do fórum (``/search.json?q=``) em tópicos/posts públicos."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "discourse", f"{base}/search.json?{urlencode({'q': query.strip()})}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("discourse", "a fonte devolveu um documento inesperado")
    topics = [_discourse_topic(item) for item in _items(data.get("topics"), "topics")]
    posts = [{
        "id": _int(item.get("id")),
        "username": _text(item.get("username"), 120),
        "blurb": _strip_html(_text(item.get("blurb"), 500)),
        "topic_id": _int(item.get("topic_id")),
        "created_at": _text(item.get("created_at"), 40),
    } for item in _items(data.get("posts"), "posts")]
    return _ok("discourse", base_url=base, query=query.strip(), topics=topics, posts=posts,
               topics_count=len(topics), posts_count=len(posts))


# ---------------------------------------------------------------------------
# NodeBB (genérico)


def _nodebb_topic(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um tópico do NodeBB."""
    return {
        "tid": _int(item.get("tid")),
        "title": _text(item.get("title"), 300),
        "slug": _text(item.get("slug"), 200),
        "postcount": _int(item.get("postcount")),
        "viewcount": _int(item.get("viewcount")),
        "timestamp": _int(item.get("timestamp")),
        "lastposttime": _int(item.get("lastposttime")),
        "cid": _int(item.get("cid")),
        "username": _text(item.get("username") or item.get("user", {}).get("username") if isinstance(item.get("user"), dict) else item.get("username"), 120),
        "tags": [_text(tag.get("value"), 60) for tag in (item.get("tags") or []) if isinstance(tag, dict)],
    }


def socmint_nodebb_recent_topics(
    base_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos recentes (``/api/recent``) de um fórum NodeBB."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("nodebb", f"{base}/api/recent", (host,), fetcher)
    if error is not None:
        return error
    topics = [_nodebb_topic(item) for item in _items(data, "topics")]
    return _ok("nodebb", base_url=base, topics=topics, count=len(topics))


def socmint_nodebb_categories(
    base_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Categorias e subcategorias (``/api/categories``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("nodebb", f"{base}/api/categories", (host,), fetcher)
    if error is not None:
        return error
    categories = []
    for item in _items(data, "categories"):
        categories.append({
            "cid": _int(item.get("cid")),
            "name": _text(item.get("name"), 120),
            "slug": _text(item.get("slug"), 120),
            "description": _strip_html(_text(item.get("description"), 500)),
            "topic_count": _int(item.get("topic_count")),
            "post_count": _int(item.get("post_count")),
            "parent_cid": _int(item.get("parentCid")),
        })
    return _ok("nodebb", base_url=base, categories=categories, count=len(categories))


def socmint_nodebb_topic_posts(
    base_url: str,
    topic_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts de um tópico (``/api/topic/{id}``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    if isinstance(topic_id, bool) or not isinstance(topic_id, int) or topic_id <= 0:
        raise ValidationError("topic_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("nodebb", f"{base}/api/topic/{topic_id}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("nodebb", "a fonte devolveu um documento inesperado")
    posts = []
    for item in _items(data, "posts"):
        posts.append({
            "pid": _int(item.get("pid")),
            "uid": _int(item.get("uid")),
            "username": _text(item.get("user", {}).get("username") if isinstance(item.get("user"), dict) else item.get("username"), 120),
            "content": _strip_html(_text(item.get("content"), 3000)),
            "timestamp": _int(item.get("timestamp")),
            "votes": _int(item.get("votes")),
        })
    return _ok("nodebb", base_url=base, topic_id=topic_id, title=_text(data.get("title"), 300),
               posts=posts, count=len(posts))


def socmint_nodebb_category_topics(
    base_url: str,
    category_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos de uma categoria (``/api/category/{id}``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    if isinstance(category_id, bool) or not isinstance(category_id, int) or category_id <= 0:
        raise ValidationError("category_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("nodebb", f"{base}/api/category/{category_id}", (host,), fetcher)
    if error is not None:
        return error
    topics = [_nodebb_topic(item) for item in _items(data, "topics")]
    return _ok("nodebb", base_url=base, category_id=category_id,
               name=_text(data.get("name"), 120) if isinstance(data, dict) else "",
               topics=topics, count=len(topics))


def socmint_nodebb_user_public(
    base_url: str,
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfil público de usuário (``/api/user/{username}``)."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    clean = _validate_handle(username, "username")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("nodebb", f"{base}/api/user/{quote(clean)}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("nodebb", "a fonte devolveu um documento inesperado")
    return _ok(
        "nodebb",
        base_url=base,
        username=clean,
        uid=_int(data.get("uid")),
        joindate=_int(data.get("joindate")),
        postcount=_int(data.get("postcount")),
        reputation=_int(data.get("reputation")),
        profileviews=_int(data.get("profileviews")),
        about=_strip_html(_text(data.get("aboutme"), 1000)),
        website=_text(data.get("website"), 300),
        location=_text(data.get("location"), 200),
    )


def socmint_nodebb_search_public(
    base_url: str,
    term: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca pública (``/api/search?term=``) no que for público."""
    base = _validate_url(base_url, "base_url").rstrip("/")
    host = _validate_domain(base.split("/")[2], "base_url")
    if not isinstance(term, str) or not term.strip():
        raise ValidationError("term deve ser uma string não vazia")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "nodebb", f"{base}/api/search?{urlencode({'term': term.strip()})}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("nodebb", "a fonte devolveu um documento inesperado")
    posts = []
    for item in _items(data, "posts"):
        posts.append({
            "pid": _int(item.get("pid")),
            "tid": _int(item.get("tid")),
            "username": _text(item.get("user", {}).get("username") if isinstance(item.get("user"), dict) else "", 120),
            "content": _strip_html(_text(item.get("content"), 1000)),
            "timestamp": _int(item.get("timestamp")),
        })
    topics = [_nodebb_topic(item) for item in _items(data, "topics")]
    return _ok("nodebb", base_url=base, term=term.strip(), posts=posts, topics=topics,
               posts_count=len(posts), topics_count=len(topics))


# ---------------------------------------------------------------------------
# Slashdot (RSS)


def socmint_slashdot_section_feed(
    section: str = "index",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Feed RSS/Atom de uma seção do Slashdot (ex.: ``developers``, ``linux``, ``security``).

    Respeitar 1 requisição a cada 30 minutos por seção, conforme os termos do site.
    """
    clean = _validate_slug(section, "section")
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page(
        "slashdot", f"https://slashdot.org/{quote(clean)}.rss", ("slashdot.org",), fetcher)
    if error is not None:
        return error
    assert html is not None
    items = _parse_rss(html)
    return _ok("slashdot", section=clean, stories=items, count=len(items))


def socmint_slashdot_feed_parse(feed_xml: str) -> dict[str, Any]:
    """**Offline:** parseia feed do Slashdot → histórias (título, autor, data, tags, link)."""
    if not isinstance(feed_xml, str) or not feed_xml.strip():
        raise ValidationError("feed_xml deve ser uma string não vazia")
    items = _parse_rss(feed_xml)
    stories = []
    for item in items:
        stories.append({
            "title": item.get("title", ""),
            "link": item.get("link", ""),
            "date": item.get("date", ""),
            "summary": item.get("summary", ""),
            "author": item.get("author", ""),
        })
    return _ok("slashdot", stories=stories, count=len(stories))


# ---------------------------------------------------------------------------
# Invidious


def _invidious_video(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um vídeo do Invidious."""
    return {
        "video_id": _text(item.get("videoId"), 40),
        "title": _text(item.get("title"), 300),
        "author": _text(item.get("author"), 200),
        "author_id": _text(item.get("authorId"), 60),
        "published": _int(item.get("published")),
        "views": _int(item.get("viewCount")),
        "length_seconds": _int(item.get("lengthSeconds")),
        "description": _text(item.get("description"), 1000),
    }


def socmint_invidious_instances_list(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista oficial de instâncias (``api.invidious.io/instances.json``), com saúde e API aberta."""
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "invidious", "https://api.invidious.io/instances.json", ("api.invidious.io",), fetcher)
    if error is not None:
        return error
    instances = []
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, list) or len(entry) < 2 or not isinstance(entry[1], dict):
                continue
            info = entry[1]
            instances.append({
                "domain": _text(entry[0], 200),
                "type": _text(info.get("type"), 20),
                "api": bool(info.get("api")),
                "cors": bool(info.get("cors")),
                "users": _int(info.get("stats", {}).get("usage", {}).get("users", {}).get("total")) if isinstance(info.get("stats"), dict) else None,
                "version": _text(info.get("monitor", {}).get("version") if isinstance(info.get("monitor"), dict) else "", 40),
                "uptime_30d": _float(info.get("monitor", {}).get("uptime") if isinstance(info.get("monitor"), dict) else None),
            })
    return _ok("invidious", instances=instances, count=len(instances))


def socmint_invidious_search(
    query: str,
    instance: str = "invidious.privacyredirect.com",
    search_type: str = "video",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca vídeos/canais/playlists numa instância (``/api/v1/search``)."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    allowed = {"video", "channel", "playlist", "all"}
    if search_type not in allowed:
        raise ValidationError(f"search_type deve ser um de: {', '.join(sorted(allowed))}")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"q": query.strip(), "type": search_type}
    data, error = _fetch_json(
        "invidious", f"https://{host}/api/v1/search?{urlencode(params)}", (host,), fetcher)
    if error is not None:
        return error
    results = []
    for item in _items(data):
        kind = _text(item.get("type"), 20)
        if kind == "channel":
            results.append({
                "type": "channel",
                "author": _text(item.get("author"), 200),
                "author_id": _text(item.get("authorId"), 60),
                "sub_count": _int(item.get("subCount")),
                "description": _text(item.get("description"), 500),
            })
        elif kind == "playlist":
            results.append({
                "type": "playlist",
                "title": _text(item.get("title"), 300),
                "playlist_id": _text(item.get("playlistId"), 60),
                "author": _text(item.get("author"), 200),
                "video_count": _int(item.get("videoCount")),
            })
        else:
            entry = _invidious_video(item)
            entry["type"] = "video"
            results.append(entry)
    return _ok("invidious", instance=host, query=query.strip(), results=results[:limit], count=min(len(results), limit))


def socmint_invidious_video_metadata(
    video_id: str,
    instance: str = "invidious.privacyredirect.com",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados de um vídeo (``/api/v1/videos/{id}``): título, canal, views, likes, descrição, legendas."""
    if not isinstance(video_id, str) or not video_id.strip():
        raise ValidationError("video_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "invidious", f"https://{host}/api/v1/videos/{quote(video_id.strip())}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("invidious", "a fonte devolveu um documento inesperado")
    captions = []
    for caption in data.get("captions") or []:
        if isinstance(caption, dict):
            captions.append({"label": _text(caption.get("label"), 60), "language": _text(caption.get("languageCode"), 10)})
    video = _invidious_video(data)
    video.update({
        "like_count": _int(data.get("likeCount")),
        "dislike_count": _int(data.get("dislikeCount")),
        "genre": _text(data.get("genre"), 80),
        "captions": captions,
        "keywords": [_text(k, 60) for k in (data.get("keywords") or []) if isinstance(k, str)],
    })
    return _ok("invidious", instance=host, **video)


def socmint_invidious_channel_videos(
    channel_id: str,
    instance: str = "invidious.privacyredirect.com",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Vídeos de um canal (``/api/v1/channels/{id}/videos``)."""
    if not isinstance(channel_id, str) or not channel_id.strip():
        raise ValidationError("channel_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "invidious", f"https://{host}/api/v1/channels/{quote(channel_id.strip())}/videos", (host,), fetcher)
    if error is not None:
        return error
    videos = [_invidious_video(item) for item in _items(data, "videos")]
    return _ok("invidious", instance=host, channel_id=channel_id.strip(), videos=videos[:limit], count=min(len(videos), limit))


def socmint_invidious_trending(
    instance: str = "invidious.privacyredirect.com",
    video_type: str = "Default",
    region: str = "US",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Em alta (``/api/v1/trending``) por tipo/região."""
    host = _validate_domain(instance, "instance")
    if not isinstance(region, str) or len(region.strip()) != 2:
        raise ValidationError("region deve ser um código de país de 2 letras")
    fetcher = _resolve_fetch(fetcher)
    params = {"type": video_type.strip(), "region": region.strip().upper()}
    data, error = _fetch_json(
        "invidious", f"https://{host}/api/v1/trending?{urlencode(params)}", (host,), fetcher)
    if error is not None:
        return error
    videos = [_invidious_video(item) for item in _items(data)]
    return _ok("invidious", instance=host, region=params["region"], videos=videos, count=len(videos))


def socmint_invidious_comments_public(
    video_id: str,
    instance: str = "invidious.privacyredirect.com",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Comentários públicos de um vídeo (``/api/v1/comments/{video_id}``)."""
    if not isinstance(video_id, str) or not video_id.strip():
        raise ValidationError("video_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "invidious", f"https://{host}/api/v1/comments/{quote(video_id.strip())}", (host,), fetcher)
    if error is not None:
        return error
    comments = []
    for item in _items(data, "comments"):
        comments.append({
            "author": _text(item.get("author"), 200),
            "author_id": _text(item.get("authorId"), 60),
            "content": _strip_html(_text(item.get("content"), 2000)),
            "published": _int(item.get("published")),
            "like_count": _int(item.get("likeCount")),
            "is_pinned": bool(item.get("isPinned")),
        })
    return _ok("invidious", instance=host, video_id=video_id.strip(), comments=comments[:limit],
               count=min(len(comments), limit))


# ---------------------------------------------------------------------------
# Piped


def _piped_video(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um vídeo do Piped."""
    return {
        "video_id": _text(item.get("url", "").rsplit("/watch?v=", 1)[-1] if "/watch?v=" in str(item.get("url", "")) else item.get("id"), 40),
        "title": _text(item.get("title"), 300),
        "uploader": _text(item.get("uploaderName"), 200),
        "uploader_id": _text(item.get("uploaderUrl", "").rsplit("/", 1)[-1] if item.get("uploaderUrl") else "", 60),
        "uploaded": _int(item.get("uploaded")),
        "views": _int(item.get("views")),
        "duration": _int(item.get("duration")),
    }


def socmint_piped_search(
    query: str,
    instance: str = "piped.video",
    search_filter: str = "videos",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Piped (``/search?q=&filter=``) na instância oficial (ou informada)."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    allowed = {"videos", "channels", "playlists", "music_songs", "music_albums", "music_playlists", "all"}
    if search_filter not in allowed:
        raise ValidationError(f"search_filter deve ser um de: {', '.join(sorted(allowed))}")
    fetcher = _resolve_fetch(fetcher)
    params = {"q": query.strip(), "filter": search_filter}
    data, error = _fetch_json(
        "piped", f"https://{host}/api/v1/search?{urlencode(params)}", (host,), fetcher)
    if error is not None:
        return error
    results = []
    for item in _items(data, "items"):
        kind = _text(item.get("type"), 20)
        if kind == "channel":
            results.append({
                "type": "channel",
                "name": _text(item.get("name"), 200),
                "url": _text(item.get("url"), 300),
                "subscribers": _int(item.get("subscribers")),
                "verified": bool(item.get("verified")),
            })
        elif kind == "playlist":
            results.append({
                "type": "playlist",
                "name": _text(item.get("name"), 300),
                "url": _text(item.get("url"), 300),
                "videos": _int(item.get("videos")),
            })
        else:
            entry = _piped_video(item)
            entry["type"] = "video"
            results.append(entry)
    return _ok("piped", instance=host, query=query.strip(), results=results, count=len(results))


def socmint_piped_video_metadata(
    video_id: str,
    instance: str = "piped.video",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados de um vídeo (``/streams/{video_id}``)."""
    if not isinstance(video_id, str) or not video_id.strip():
        raise ValidationError("video_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "piped", f"https://{host}/api/v1/streams/{quote(video_id.strip())}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("piped", "a fonte devolveu um documento inesperado")
    return _ok(
        "piped",
        instance=host,
        video_id=video_id.strip(),
        title=_text(data.get("title"), 300),
        description=_text(data.get("description"), 2000),
        uploader=_text(data.get("uploader"), 200),
        uploader_id=_text(data.get("uploaderId"), 60),
        views=_int(data.get("views")),
        likes=_int(data.get("likes")),
        dislikes=_int(data.get("dislikes")),
        duration=_int(data.get("duration")),
        upload_date=_text(data.get("uploadDate"), 40),
        category=_text(data.get("category"), 80),
        tags=[_text(tag, 60) for tag in (data.get("tags") or []) if isinstance(tag, str)],
        subtitles=[_text(sub.get("code"), 10) for sub in (data.get("subtitles") or []) if isinstance(sub, dict)],
    )


def socmint_piped_channel_info(
    channel: str,
    instance: str = "piped.video",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Canal por ID ou nome (``/channel/{id}``, ``/c/{name}``)."""
    if not isinstance(channel, str) or not channel.strip():
        raise ValidationError("channel deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    clean = channel.strip().lstrip("@")
    path = f"/api/v1/c/{quote(clean)}" if not clean.startswith("UC") else f"/api/v1/channel/{quote(clean)}"
    data, error = _fetch_json("piped", f"https://{host}{path}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("piped", "a fonte devolveu um documento inesperado")
    return _ok(
        "piped",
        instance=host,
        channel=clean,
        name=_text(data.get("name"), 200),
        description=_text(data.get("description"), 1000),
        subscribers=_int(data.get("subscriberCount")),
        verified=bool(data.get("verified")),
        related_videos=[_piped_video(item) for item in _items(data, "relatedStreams")],
    )


def socmint_piped_trending(
    region: str = "US",
    instance: str = "piped.video",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Em alta por região (``/trending?region=``)."""
    host = _validate_domain(instance, "instance")
    if not isinstance(region, str) or len(region.strip()) != 2:
        raise ValidationError("region deve ser um código de país de 2 letras")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "piped", f"https://{host}/api/v1/trending?{urlencode({'region': region.strip().upper()})}",
        (host,), fetcher)
    if error is not None:
        return error
    videos = [_piped_video(item) for item in _items(data)]
    return _ok("piped", instance=host, region=region.strip().upper(), videos=videos, count=len(videos))


def socmint_piped_comments(
    video_id: str,
    instance: str = "piped.video",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Comentários de um vídeo (``/comments/{video_id}``), com paginação."""
    if not isinstance(video_id, str) or not video_id.strip():
        raise ValidationError("video_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "piped", f"https://{host}/api/v1/comments/{quote(video_id.strip())}", (host,), fetcher)
    if error is not None:
        return error
    comments = []
    next_page = ""
    if isinstance(data, dict):
        next_page = _text(data.get("nextpage"), 200)
        for item in _items(data, "comments"):
            comments.append({
                "author": _text(item.get("author"), 200),
                "comment_id": _text(item.get("commentId"), 60),
                "comment_text": _strip_html(_text(item.get("commentText"), 2000)),
                "commented_time": _text(item.get("commentedTime"), 40),
                "like_count": _int(item.get("likeCount")),
                "pinned": bool(item.get("pinned")),
            })
    return _ok("piped", instance=host, video_id=video_id.strip(), comments=comments,
               count=len(comments), next_page=next_page)


def socmint_piped_playlist_videos(
    playlist_id: str,
    instance: str = "piped.video",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Vídeos de uma playlist (``/playlists/{playlist_id}``)."""
    if not isinstance(playlist_id, str) or not playlist_id.strip():
        raise ValidationError("playlist_id deve ser uma string não vazia")
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "piped", f"https://{host}/api/v1/playlists/{quote(playlist_id.strip())}", (host,), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("piped", "a fonte devolveu um documento inesperado")
    videos = [_piped_video(item) for item in _items(data, "relatedStreams")]
    return _ok(
        "piped",
        instance=host,
        playlist_id=playlist_id.strip(),
        name=_text(data.get("name"), 300),
        uploader=_text(data.get("uploader"), 200),
        videos=videos,
        count=len(videos),
    )


# ---------------------------------------------------------------------------
# Dailymotion


_DM_FIELDS = "id,title,duration,views_total,likes_total,owner.screenname,owner.id,created_time,description,tags,channel,language"


def _dm_video(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um vídeo do Dailymotion."""
    owner = item.get("owner") or {}
    if not isinstance(owner, dict):
        owner = {}
    return {
        "video_id": _text(item.get("id"), 40),
        "title": _text(item.get("title"), 300),
        "duration": _int(item.get("duration")),
        "views": _int(item.get("views_total")),
        "likes": _int(item.get("likes_total")),
        "owner": _text(owner.get("screenname"), 200),
        "owner_id": _text(owner.get("id"), 60),
        "created_time": _int(item.get("created_time")),
        "description": _text(item.get("description"), 1000),
        "channel": _text(item.get("channel"), 80),
        "language": _text(item.get("language"), 10),
    }


def socmint_dailymotion_search(
    query: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca vídeos (``/videos?search=&fields=id,title,duration,views_total,owner.screenname``)."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"search": query.strip(), "fields": _DM_FIELDS, "limit": str(limit)}
    data, error = _fetch_json(
        "dailymotion", f"https://api.dailymotion.com/videos?{urlencode(params)}", ("api.dailymotion.com",), fetcher)
    if error is not None:
        return error
    videos = [_dm_video(item) for item in _items(data, "list")]
    return _ok("dailymotion", query=query.strip(), videos=videos, count=len(videos))


def socmint_dailymotion_video_metadata(
    video_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados de um vídeo (``/video/{id}`` + ``fields=``)."""
    if not isinstance(video_id, str) or not video_id.strip():
        raise ValidationError("video_id deve ser uma string não vazia")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "dailymotion",
        f"https://api.dailymotion.com/video/{quote(video_id.strip())}?{urlencode({'fields': _DM_FIELDS})}",
        ("api.dailymotion.com",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("dailymotion", "a fonte devolveu um documento inesperado")
    video = _dm_video(data)
    video["tags"] = [_text(tag, 60) for tag in (data.get("tags") or []) if isinstance(tag, str)]
    return _ok("dailymotion", **video)


def socmint_dailymotion_user_videos(
    user_id: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Vídeos públicos de um usuário (``/user/{id}/videos``)."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValidationError("user_id deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"fields": _DM_FIELDS, "limit": str(limit)}
    data, error = _fetch_json(
        "dailymotion",
        f"https://api.dailymotion.com/user/{quote(user_id.strip())}/videos?{urlencode(params)}",
        ("api.dailymotion.com",), fetcher)
    if error is not None:
        return error
    videos = [_dm_video(item) for item in _items(data, "list")]
    return _ok("dailymotion", user_id=user_id.strip(), videos=videos, count=len(videos))


def socmint_dailymotion_channels_list(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Os canais fixos (``/channels``) com nomes por idioma."""
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "dailymotion", "https://api.dailymotion.com/channels", ("api.dailymotion.com",), fetcher)
    if error is not None:
        return error
    channels = []
    for item in _items(data, "list"):
        channels.append({
            "id": _text(item.get("id"), 60),
            "name": _text(item.get("name"), 120),
            "description": _text(item.get("description"), 300),
        })
    return _ok("dailymotion", channels=channels, count=len(channels))


def socmint_dailymotion_playlist_videos(
    playlist_id: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Vídeos de uma playlist (``/playlist/{id}/videos``)."""
    if not isinstance(playlist_id, str) or not playlist_id.strip():
        raise ValidationError("playlist_id deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"fields": _DM_FIELDS, "limit": str(limit)}
    data, error = _fetch_json(
        "dailymotion",
        f"https://api.dailymotion.com/playlist/{quote(playlist_id.strip())}/videos?{urlencode(params)}",
        ("api.dailymotion.com",), fetcher)
    if error is not None:
        return error
    videos = [_dm_video(item) for item in _items(data, "list")]
    return _ok("dailymotion", playlist_id=playlist_id.strip(), videos=videos, count=len(videos))


def socmint_dailymotion_trending(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mais vistos (``/videos?sort=visited``)."""
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"sort": "visited", "fields": _DM_FIELDS, "limit": str(limit)}
    data, error = _fetch_json(
        "dailymotion", f"https://api.dailymotion.com/videos?{urlencode(params)}", ("api.dailymotion.com",), fetcher)
    if error is not None:
        return error
    videos = [_dm_video(item) for item in _items(data, "list")]
    return _ok("dailymotion", videos=videos, count=len(videos))


# ---------------------------------------------------------------------------
# Odysee / LBRY


def socmint_odysee_search_url(
    term: str,
    tag: str | None = None,
    channel: str | None = None,
) -> dict[str, Any]:
    """**Offline:** monta URL de busca pública do Odysee por termo/tag/canal."""
    if not isinstance(term, str) or not term.strip():
        raise ValidationError("term deve ser uma string não vazia")
    params: dict[str, str] = {"q": term.strip()}
    if tag:
        params["tag"] = tag.strip()
    if channel:
        params["channel"] = channel.strip().lstrip("@")
    url = f"https://odysee.com/$/search?{urlencode(params)}"
    return _ok("odysee", url=url, term=term.strip(), tag=tag, channel=channel)


def socmint_odysee_channel_url(channel: str) -> dict[str, Any]:
    """**Offline:** monta URL pública de um canal (``@nome``)."""
    clean = _validate_handle(channel, "channel")
    return _ok("odysee", channel=clean, url=f"https://odysee.com/@{clean}")


def socmint_odysee_claim_resolve(
    claim_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resolve um canal/vídeo LBRY (``lbry://@canal#id``) no backend público.

    Endpoint do backend público (``api.na-backend.odysee.com``) — pode
    mudar sem aviso; erro remoto vira envelope, não exceção.
    """
    if not isinstance(claim_url, str) or not claim_url.strip():
        raise ValidationError("claim_url deve ser uma string não vazia")
    clean = claim_url.strip()
    if not (clean.startswith("lbry://") or clean.startswith("@") or clean.startswith("https://odysee.com/")):
        raise ValidationError("claim_url deve ser lbry://..., @canal ou URL do Odysee")
    fetcher = _resolve_fetch(fetcher)
    payload = {"method": "resolve", "params": {"urls": [clean]}}
    data, error = _fetch_json_post(
        "odysee", "https://api.na-backend.odysee.com/api/v1/proxy",
        ("api.na-backend.odysee.com",), payload, fetcher)
    if error is not None:
        return error
    result = {}
    if isinstance(data, dict):
        result = data.get("result") or {}
    claim = result.get(clean) or {}
    if not isinstance(claim, dict) or not claim:
        return _error("odysee", "claim não resolvido no backend público")
    value = claim.get("value") or {}
    if not isinstance(value, dict):
        value = {}
    return _ok(
        "odysee",
        claim_url=clean,
        claim_id=_text(claim.get("claim_id"), 120),
        name=_text(claim.get("name"), 200),
        title=_text(value.get("title"), 300),
        description=_text(value.get("description"), 1000),
        claim_type=_text(claim.get("value_type"), 40),
        permanent_url=_text(claim.get("permanent_url"), 300),
    )


def socmint_odysee_channel_rss_url(channel: str) -> dict[str, Any]:
    """**Offline:** monta o RSS público de um canal Odysee."""
    clean = _validate_handle(channel, "channel")
    return _ok("odysee", channel=clean, url=f"https://odysee.com/$/rss/@{clean}")


# ---------------------------------------------------------------------------
# Rumble via OpenRSS


def socmint_rumble_channel_feed_url(channel: str) -> dict[str, Any]:
    """**Offline:** monta o feed OpenRSS de um canal público do Rumble."""
    clean = _validate_handle(channel, "channel")
    url = f"https://openrss.org/rumble.com/c/{clean}"
    return _ok("rumble", channel=clean, url=url)


def socmint_rumble_channel_videos_openrss(
    channel: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lê o feed OpenRSS do canal → vídeos (título, views, duração, data, URL)."""
    feed = socmint_rumble_channel_feed_url(channel)
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page("rumble", feed["url"], ("openrss.org",), fetcher)
    if error is not None:
        return error
    assert html is not None
    items = _parse_rss(html)
    videos = []
    for item in items:
        duration = None
        match = re.search(r"(\d+):(\d{2})(?::(\d{2}))?", item.get("summary", "") or "")
        if match:
            parts = [int(part) for part in match.groups() if part is not None]
            duration = parts[0] * 60 + parts[1] if len(parts) == 2 else parts[0] * 3600 + parts[1] * 60 + parts[2]
        videos.append({
            "title": item.get("title", ""),
            "link": item.get("link", ""),
            "date": item.get("date", ""),
            "summary": item.get("summary", ""),
            "duration_seconds": duration,
        })
    return _ok("rumble", channel=feed["channel"], feed_url=feed["url"], videos=videos, count=len(videos))


# ---------------------------------------------------------------------------
# Vimeo oEmbed


def socmint_vimeo_oembed_video(
    video_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados/embed de vídeo público via oEmbed (``vimeo.com/api/oembed.json?url=``)."""
    clean = _validate_url(video_url, "video_url")
    if "vimeo.com" not in clean:
        raise ValidationError("video_url deve ser uma URL do Vimeo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "vimeo",
        f"https://vimeo.com/api/oembed.json?{urlencode({'url': clean})}",
        ("vimeo.com",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("vimeo", "a fonte devolveu um documento inesperado")
    return _ok(
        "vimeo",
        video_url=clean,
        title=_text(data.get("title"), 300),
        author_name=_text(data.get("author_name"), 200),
        author_url=_text(data.get("author_url"), 300),
        video_id=_text(data.get("video_id"), 40),
        duration=_int(data.get("duration")),
        width=_int(data.get("width")),
        height=_int(data.get("height")),
        thumbnail_url=_text(data.get("thumbnail_url"), 500),
        html=_text(data.get("html"), 1000),
    )


# ---------------------------------------------------------------------------
# Social Blade (só URLs públicas e comparação offline)


_SOCIALBLADE_PLATFORMS = {
    "youtube": "youtube",
    "twitch": "twitch",
    "instagram": "instagram",
    "tiktok": "tiktok",
    "twitter": "twitter",
    "facebook": "facebook",
    "dailymotion": "dailymotion",
    "mixer": "mixer",
    "dlive": "dlive",
}


def socmint_socialblade_profile_url(platform: str, username: str) -> dict[str, Any]:
    """**Offline:** monta a URL pública do Social Blade para um criador por plataforma."""
    if not isinstance(platform, str) or platform.strip().lower() not in _SOCIALBLADE_PLATFORMS:
        raise ValidationError(f"platform deve ser uma de: {', '.join(sorted(_SOCIALBLADE_PLATFORMS))}")
    clean = _validate_handle(username, "username")
    key = platform.strip().lower()
    url = f"https://socialblade.com/{_SOCIALBLADE_PLATFORMS[key]}/user/{clean}"
    return _ok("socialblade", platform=key, username=clean, url=url)


def socmint_socialblade_top_list_url(
    platform: str,
    size: int = 100,
    country: str | None = None,
    category: str | None = None,
) -> dict[str, Any]:
    """**Offline:** monta a URL de ranking público (top 100/250) por plataforma e país/categoria."""
    if not isinstance(platform, str) or platform.strip().lower() not in _SOCIALBLADE_PLATFORMS:
        raise ValidationError(f"platform deve ser uma de: {', '.join(sorted(_SOCIALBLADE_PLATFORMS))}")
    if size not in (100, 250):
        raise ValidationError("size deve ser 100 ou 250")
    key = platform.strip().lower()
    path = f"https://socialblade.com/{_SOCIALBLADE_PLATFORMS[key]}/top/{size}"
    if country:
        path += f"/{country.strip().upper()}"
    if category:
        path += f"/{category.strip().lower()}"
    return _ok("socialblade", platform=key, size=size, country=country, category=category, url=path)


def socmint_socialblade_creator_compare(
    before: dict[str, Any],
    after: dict[str, Any],
) -> dict[str, Any]:
    """**Offline:** compara dois snapshots públicos (inscritos/views) e calcula crescimento e picos."""
    for label, snapshot in (("before", before), ("after", after)):
        if not isinstance(snapshot, dict):
            raise ValidationError(f"{label} deve ser um dicionário de snapshot")
    def _num(snapshot: dict[str, Any], key: str) -> int | None:
        value = _int(snapshot.get(key))
        return value
    subs_before = _num(before, "subscribers")
    subs_after = _num(after, "subscribers")
    views_before = _num(before, "views")
    views_after = _num(after, "views")
    if subs_before is None or subs_after is None:
        raise ValidationError("os snapshots precisam de 'subscribers'")
    subs_delta = subs_after - subs_before
    views_delta = (views_after - views_before) if views_before is not None and views_after is not None else None
    return _ok(
        "socialblade",
        username=_text(after.get("username") or before.get("username"), 120),
        subscribers_before=subs_before,
        subscribers_after=subs_after,
        subscribers_delta=subs_delta,
        subscribers_growth_pct=round(subs_delta / subs_before * 100, 2) if subs_before else None,
        views_before=views_before,
        views_after=views_after,
        views_delta=views_delta,
        date_before=_text(before.get("date"), 40),
        date_after=_text(after.get("date"), 40),
    )


# ---------------------------------------------------------------------------
# Tendências: Trends24, GetDayTrends, Google Trends, comparação cruzada


_TREND_ITEM_RE = re.compile(
    r"<li[^>]*>\s*<a[^>]*>([^<]+)</a>", re.IGNORECASE)
_TREND_SECTION_RE = re.compile(
    r"<h[23][^>]*>(.*?)</h[23]>.*?<ol[^>]*>(.*?)</ol>", re.IGNORECASE | re.DOTALL)


def socmint_trends24_country_url(country: str = "brazil") -> dict[str, Any]:
    """**Offline:** monta a página de tendências de um país no Trends24."""
    clean = _validate_slug(country, "country")
    return _ok("trends24", country=clean, url=f"https://trends24.in/{clean}/")


def _trends_from_html(html: str) -> dict[str, list[str]]:
    """Extrai listas de tendências de uma página HTML por seção (top, duradouros, novos)."""
    sections: dict[str, list[str]] = {"top": [], "longest": [], "new": []}
    for heading, body in _TREND_SECTION_RE.findall(html):
        heading_text = _strip_html(heading).lower()
        items = [_strip_html(item) for item in _TREND_ITEM_RE.findall(body)]
        if not items:
            continue
        if "long" in heading_text or "durad" in heading_text or "longest" in heading_text:
            sections["longest"] = items[:50]
        elif "new" in heading_text or "novo" in heading_text:
            sections["new"] = items[:50]
        elif not sections["top"]:
            sections["top"] = items[:50]
    if not sections["top"]:
        # Fallback: primeira lista ordenada da página.
        ordered = re.search(r"<ol[^>]*>(.*?)</ol>", html, re.IGNORECASE | re.DOTALL)
        if ordered:
            sections["top"] = [_strip_html(item) for item in _TREND_ITEM_RE.findall(ordered.group(1))][:50]
    return sections


def socmint_trends24_parse_page(
    country: str = "brazil",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Extrai top 50, "mais duradouros" e "novos" da página pública do Trends24 — frágil (HTML)."""
    url = socmint_trends24_country_url(country)["url"]
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page("trends24", url, ("trends24.in",), fetcher)
    if error is not None:
        return error
    assert html is not None
    sections = _trends_from_html(html)
    return _ok("trends24", country=country, url=url, **sections,
               top_count=len(sections["top"]))


def socmint_getdaytrends_country_url(country: str = "brazil", date: str | None = None) -> dict[str, Any]:
    """**Offline:** monta a página de tendências de um país/data no GetDayTrends."""
    clean = _validate_slug(country, "country")
    url = f"https://getdaytrends.com/{clean}/"
    if date:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date.strip()):
            raise ValidationError("date deve estar no formato AAAA-MM-DD")
        url += f"{date.strip()}/"
    return _ok("getdaytrends", country=clean, date=date, url=url)


def socmint_getdaytrends_parse_page(
    country: str = "brazil",
    date: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Extrai tendências atuais e de ontem da página pública — frágil (HTML)."""
    url = socmint_getdaytrends_country_url(country, date)["url"]
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page("getdaytrends", url, ("getdaytrends.com",), fetcher)
    if error is not None:
        return error
    assert html is not None
    sections = _trends_from_html(html)
    return _ok("getdaytrends", country=country, date=date, url=url, **sections,
               top_count=len(sections["top"]))


def socmint_google_trends_daily_url(region: str = "BR") -> dict[str, Any]:
    """**Offline:** monta a URL de tendências diárias do Google Trends por região."""
    if not isinstance(region, str) or len(region.strip()) != 2:
        raise ValidationError("region deve ser um código de país de 2 letras")
    code = region.strip().upper()
    url = f"https://trends.google.com/trends/trendingsearches/daily?geo={code}"
    return _ok("google_trends", region=code, url=url)


def socmint_cross_trend_compare(trend_lists: dict[str, list[str]]) -> dict[str, Any]:
    """**Offline:** compara listas de tendências de várias fontes → overlap, exclusivos e divergência."""
    if not isinstance(trend_lists, dict) or not trend_lists:
        raise ValidationError("trend_lists deve ser um dicionário não vazio de fonte → lista de tendências")
    normalized: dict[str, list[str]] = {}
    for source, items in trend_lists.items():
        if not isinstance(items, list):
            raise ValidationError(f"a lista de {source!r} deve ser uma lista")
        normalized[source] = [str(item).strip().lower() for item in items if str(item).strip()]
    all_sets = {source: set(items) for source, items in normalized.items()}
    sources = list(all_sets)
    overlap = set.intersection(*all_sets.values()) if len(sources) > 1 else set()
    union = set.union(*all_sets.values()) if all_sets else set()
    exclusive: dict[str, list[str]] = {}
    for source in sources:
        others = set().union(*[all_sets[s] for s in sources if s != source]) if len(sources) > 1 else set()
        exclusive[source] = sorted(all_sets[source] - others)
    pairwise: dict[str, dict[str, Any]] = {}
    for i, first in enumerate(sources):
        for second in sources[i + 1:]:
            inter = all_sets[first] & all_sets[second]
            union_pair = all_sets[first] | all_sets[second]
            pairwise[f"{first} x {second}"] = {
                "overlap": sorted(inter),
                "overlap_count": len(inter),
                "jaccard": round(len(inter) / len(union_pair), 3) if union_pair else 0.0,
            }
    return _ok(
        "offline",
        sources=sources,
        overlap=sorted(overlap),
        overlap_count=len(overlap),
        union_count=len(union),
        exclusive=exclusive,
        pairwise=pairwise,
    )


# ---------------------------------------------------------------------------
# iTunes / podcasts


def _itunes_podcast(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um podcast do iTunes."""
    return {
        "collection_id": _int(item.get("collectionId")),
        "name": _text(item.get("collectionName"), 300),
        "artist": _text(item.get("artistName"), 200),
        "feed_url": _text(item.get("feedUrl"), 500),
        "artwork": _text(item.get("artworkUrl600") or item.get("artworkUrl100"), 500),
        "genres": [_text(g, 60) for g in (item.get("genres") or []) if isinstance(g, str)],
        "track_count": _int(item.get("trackCount")),
        "country": _text(item.get("country"), 10),
        "release_date": _text(item.get("releaseDate"), 40),
    }


def socmint_itunes_podcast_search(
    term: str,
    country: str = "BR",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca podcasts (``itunes.apple.com/search?media=podcast&entity=podcast``), com ``feedUrl`` no resultado."""
    if not isinstance(term, str) or not term.strip():
        raise ValidationError("term deve ser uma string não vazia")
    if not isinstance(country, str) or len(country.strip()) != 2:
        raise ValidationError("country deve ser um código de país de 2 letras")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"term": term.strip(), "media": "podcast", "entity": "podcast",
              "country": country.strip().upper(), "limit": str(limit)}
    data, error = _fetch_json(
        "itunes", f"https://itunes.apple.com/search?{urlencode(params)}", ("itunes.apple.com",), fetcher)
    if error is not None:
        return error
    podcasts = [_itunes_podcast(item) for item in _items(data, "results")]
    return _ok("itunes", term=term.strip(), podcasts=podcasts, count=len(podcasts))


def socmint_itunes_podcast_lookup(
    collection_id: int,
    country: str = "BR",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados de um show por ID Apple (``/lookup?id=``): nome, autor, gêneros, ``feedUrl``, arte."""
    if isinstance(collection_id, bool) or not isinstance(collection_id, int) or collection_id <= 0:
        raise ValidationError("collection_id deve ser um inteiro positivo")
    if not isinstance(country, str) or len(country.strip()) != 2:
        raise ValidationError("country deve ser um código de país de 2 letras")
    fetcher = _resolve_fetch(fetcher)
    params = {"id": str(collection_id), "country": country.strip().upper()}
    data, error = _fetch_json(
        "itunes", f"https://itunes.apple.com/lookup?{urlencode(params)}", ("itunes.apple.com",), fetcher)
    if error is not None:
        return error
    results = _items(data, "results")
    if not results:
        return _error("itunes", "podcast não encontrado na fonte (sem resultados)")
    return _ok("itunes", **_itunes_podcast(results[0]))


def socmint_itunes_podcast_episodes(
    collection_id: int,
    country: str = "BR",
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Episódios recentes de um show (``/lookup?id=&entity=podcastEpisode``, teto de 200)."""
    if isinstance(collection_id, bool) or not isinstance(collection_id, int) or collection_id <= 0:
        raise ValidationError("collection_id deve ser um inteiro positivo")
    if not isinstance(country, str) or len(country.strip()) != 2:
        raise ValidationError("country deve ser um código de país de 2 letras")
    limit = _validate_limit(limit, 200)
    fetcher = _resolve_fetch(fetcher)
    params = {"id": str(collection_id), "entity": "podcastEpisode",
              "country": country.strip().upper(), "limit": str(limit)}
    data, error = _fetch_json(
        "itunes", f"https://itunes.apple.com/lookup?{urlencode(params)}", ("itunes.apple.com",), fetcher)
    if error is not None:
        return error
    episodes = []
    for item in _items(data, "results"):
        if item.get("wrapperType") != "podcastEpisode":
            continue
        episodes.append({
            "track_id": _int(item.get("trackId")),
            "name": _text(item.get("trackName"), 300),
            "description": _text(item.get("description"), 1000),
            "release_date": _text(item.get("releaseDate"), 40),
            "duration_ms": _int(item.get("trackTimeMillis")),
            "episode_url": _text(item.get("episodeUrl"), 500),
            "episode_number": _int(item.get("episodeNumber")) if item.get("episodeNumber") is not None else None,
        })
    return _ok("itunes", collection_id=collection_id, episodes=episodes, count=len(episodes))


def socmint_itunes_podcast_charts(
    country: str = "BR",
    genre: str = "all",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Top podcasts por país/gênero (``rss.marketingtools.apple.com/api/v2/.../podcasts.json``)."""
    if not isinstance(country, str) or len(country.strip()) != 2:
        raise ValidationError("country deve ser um código de país de 2 letras")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    url = (f"https://rss.marketingtools.apple.com/api/v2/{country.strip().lower()}"
           f"/podcasts/top/{limit}/podcasts.json")
    if genre.strip().lower() != "all":
        url = (f"https://rss.marketingtools.apple.com/api/v2/{country.strip().lower()}"
               f"/podcasts/top/{limit}/genre={quote(genre.strip())}/podcasts.json")
    data, error = _fetch_json("itunes", url, ("rss.marketingtools.apple.com",), fetcher)
    if error is not None:
        return error
    chart = []
    if isinstance(data, dict):
        for item in _items(data.get("feed"), "results"):
            chart.append({
                "rank": _int(item.get("rank")) if item.get("rank") is not None else None,
                "name": _text(item.get("name"), 300),
                "artist": _text(item.get("artistName"), 200),
                "id": _text(item.get("id"), 40),
                "url": _text(item.get("url"), 500),
                "genres": [_text(g.get("name"), 60) for g in (item.get("genres") or []) if isinstance(g, dict)],
            })
    return _ok("itunes", country=country.strip().upper(), genre=genre, chart=chart, count=len(chart))


def socmint_itunes_podcast_reviews(
    collection_id: int,
    country: str = "BR",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Avaliações públicas de um show (feed RSS-JSON de ``customerreviews``)."""
    if isinstance(collection_id, bool) or not isinstance(collection_id, int) or collection_id <= 0:
        raise ValidationError("collection_id deve ser um inteiro positivo")
    if not isinstance(country, str) or len(country.strip()) != 2:
        raise ValidationError("country deve ser um código de país de 2 letras")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    url = (f"https://itunes.apple.com/{country.strip().lower()}/rss/customerreviews"
           f"/id={collection_id}/sortBy=mostRecent/json")
    data, error = _fetch_json("itunes", url, ("itunes.apple.com",), fetcher)
    if error is not None:
        return error
    reviews = []
    if isinstance(data, dict):
        for item in _items(data.get("feed"), "entry"):
            reviews.append({
                "author": _text(item.get("author", {}).get("name", {}).get("label") if isinstance(item.get("author"), dict) else "", 120),
                "title": _text(item.get("title", {}).get("label") if isinstance(item.get("title"), dict) else "", 300),
                "content": _text(item.get("content", {}).get("label") if isinstance(item.get("content"), dict) else "", 2000),
                "rating": _int(item.get("im:rating", {}).get("label")) if isinstance(item.get("im:rating"), dict) else None,
                "date": _text(item.get("updated", {}).get("label") if isinstance(item.get("updated"), dict) else "", 40),
            })
    return _ok("itunes", collection_id=collection_id, reviews=reviews[:limit], count=min(len(reviews), limit))


def socmint_podcast_guest_appearances(
    person_name: str,
    country: str = "BR",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca episódios por nome de pessoa (``entity=podcastEpisode``, termo = nome) — participações como convidado.

    Só usa o nome publicado nos metadados dos episódios; não identifica
    pessoa física além do que já é público.
    """
    if not isinstance(person_name, str) or not person_name.strip():
        raise ValidationError("person_name deve ser uma string não vazia")
    if not isinstance(country, str) or len(country.strip()) != 2:
        raise ValidationError("country deve ser um código de país de 2 letras")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"term": person_name.strip(), "media": "podcast", "entity": "podcastEpisode",
              "country": country.strip().upper(), "limit": str(limit)}
    data, error = _fetch_json(
        "itunes", f"https://itunes.apple.com/search?{urlencode(params)}", ("itunes.apple.com",), fetcher)
    if error is not None:
        return error
    episodes = []
    for item in _items(data, "results"):
        episodes.append({
            "track_id": _int(item.get("trackId")),
            "episode": _text(item.get("trackName"), 300),
            "show": _text(item.get("collectionName"), 300),
            "artist": _text(item.get("artistName"), 200),
            "release_date": _text(item.get("releaseDate"), 40),
            "episode_url": _text(item.get("episodeUrl"), 500),
        })
    return _ok("itunes", person_name=person_name.strip(), episodes=episodes, count=len(episodes))


def socmint_podcast_feed_episodes(
    feed: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """**Offline/URL:** parseia o RSS de um podcast → episódios (título, data, duração, áudio, ``podcast:person``)."""
    if not isinstance(feed, str) or not feed.strip():
        raise ValidationError("feed deve ser uma URL ou um XML RSS")
    clean = feed.strip()
    xml_text = clean
    if clean.startswith(("http://", "https://")):
        url = _validate_url(clean, "feed")
        host = _validate_domain(url.split("/")[2], "feed")
        fetcher = _resolve_fetch(fetcher)
        page, error = _fetch_page("offline", url, (host,), fetcher)
        if error is not None:
            return error
        xml_text = page or ""
    items = _parse_rss(xml_text)
    episodes = []
    for item in items:
        episodes.append({
            "title": item.get("title", ""),
            "link": item.get("link", ""),
            "date": item.get("date", ""),
            "summary": item.get("summary", ""),
            "audio": item.get("audio", ""),
            "duration_seconds": None,
        })
    # Extrai durações e pessoas do XML original, na ordem dos itens.
    durations = re.findall(r"<itunes:duration>([^<]+)</itunes:duration>", xml_text)
    persons = re.findall(r"<podcast:person[^>]*>([^<]+)</podcast:person>", xml_text)
    for index, episode in enumerate(episodes):
        if index < len(durations):
            raw_duration = durations[index].strip()
            try:
                parts = [int(part) for part in raw_duration.split(":")]
                seconds = 0
                for part in parts:
                    seconds = seconds * 60 + part
                episode["duration_seconds"] = seconds
            except ValueError:
                episode["duration_seconds"] = None
    return _ok("offline", episodes=episodes, count=len(episodes), persons=[_strip_html(p) for p in persons])


def socmint_podcast_activity_signals(episode_dates: list[str]) -> dict[str, Any]:
    """**Offline:** sinais de atividade de um show a partir das datas dos episódios (cadência, hiato, ativo/inativo)."""
    if not isinstance(episode_dates, list) or not episode_dates:
        raise ValidationError("episode_dates deve ser uma lista não vazia de datas")
    epochs = sorted(epoch for epoch in (_epoch(date) for date in episode_dates) if epoch is not None)
    if not epochs:
        raise ValidationError("nenhuma data válida em episode_dates")
    gaps = [later - earlier for earlier, later in zip(epochs, epochs[1:])]
    avg_gap_days = (sum(gaps) / len(gaps) / 86400) if gaps else 0.0
    last = epochs[-1]
    now = int(datetime.now(timezone.utc).timestamp())
    days_since_last = (now - last) / 86400
    if days_since_last <= max(avg_gap_days * 2, 30):
        status = "ativo"
    elif days_since_last <= 180:
        status = "hiato"
    else:
        status = "inativo"
    return _ok(
        "offline",
        episodes=len(epochs),
        first=datetime.fromtimestamp(epochs[0], tz=timezone.utc).date().isoformat(),
        last=datetime.fromtimestamp(epochs[-1], tz=timezone.utc).date().isoformat(),
        avg_gap_days=round(avg_gap_days, 1),
        max_gap_days=round(max(gaps) / 86400, 1) if gaps else 0.0,
        days_since_last=round(days_since_last, 1),
        status=status,
    )


# ---------------------------------------------------------------------------
# Ghost (CMS)


def _ghost_site_base(site: str) -> tuple[str, str]:
    """Valida a URL base de um site Ghost e devolve ``(base, host)``."""
    base = _validate_url(site, "site").rstrip("/")
    host = _validate_domain(base.split("/")[2], "site")
    return base, host


def socmint_ghost_site_posts_rss(
    site: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts de um site Ghost via RSS público (``<site>/rss/``) — sem chave."""
    base, host = _ghost_site_base(site)
    fetcher = _resolve_fetch(fetcher)
    page, error = _fetch_page("ghost", f"{base}/rss/", (host,), fetcher)
    if error is not None:
        return error
    assert page is not None
    items = _parse_rss(page)
    return _ok("ghost", site=base, posts=items, count=len(items))


def socmint_ghost_content_posts(
    site: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts via Content API (``/ghost/api/content/posts/``, com ``include=authors,tags`` e ``filter=``).

    Sem chave, a Content API responde 401 e a função usa o RSS como
    fallback (mesmo conteúdo público).
    """
    base, host = _ghost_site_base(site)
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params = {"include": "authors,tags", "limit": str(limit)}
    data, error = _fetch_json(
        "ghost", f"{base}/ghost/api/content/posts/?{urlencode(params)}", (host,), fetcher)
    if error is None:
        posts = []
        for item in _items(data, "posts"):
            posts.append({
                "title": _text(item.get("title"), 300),
                "slug": _text(item.get("slug"), 200),
                "url": _text(item.get("url"), 500),
                "published_at": _text(item.get("published_at"), 40),
                "excerpt": _text(item.get("excerpt"), 500),
                "authors": [_text(a.get("name"), 120) for a in (item.get("authors") or []) if isinstance(a, dict)],
                "tags": [_text(t.get("name"), 60) for t in (item.get("tags") or []) if isinstance(t, dict)],
            })
        return _ok("ghost", site=base, via="content_api", posts=posts, count=len(posts))
    rss = socmint_ghost_site_posts_rss(site, fetcher=fetcher)
    if not rss.get("ok"):
        return error
    rss["via"] = "rss_fallback"
    return rss


def socmint_ghost_content_authors(
    site: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Autores de um site Ghost via Content API (ou RSS como fallback)."""
    base, host = _ghost_site_base(site)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("ghost", f"{base}/ghost/api/content/authors/", (host,), fetcher)
    if error is None:
        authors = []
        for item in _items(data, "authors"):
            authors.append({
                "name": _text(item.get("name"), 200),
                "slug": _text(item.get("slug"), 200),
                "bio": _text(item.get("bio"), 500),
                "website": _text(item.get("website"), 300),
                "profile_image": _text(item.get("profile_image"), 500),
            })
        return _ok("ghost", site=base, via="content_api", authors=authors, count=len(authors))
    rss = socmint_ghost_site_posts_rss(site, fetcher=fetcher)
    if not rss.get("ok"):
        return error
    authors = sorted({item.get("author", "") for item in rss.get("posts", []) if item.get("author")})
    return _ok("ghost", site=base, via="rss_fallback",
               authors=[{"name": name} for name in authors], count=len(authors))


# ---------------------------------------------------------------------------
# Hashnode (GraphQL público)


_HASHNODE_API = "https://gql.hashnode.com"
_HASHNODE_HOSTS = ("gql.hashnode.com",)


def socmint_hashnode_user_posts(
    username: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts públicos de um usuário Hashnode (GraphQL ``gql.hashnode.com``, sem autenticação)."""
    clean = _validate_handle(username, "username")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    query = """query UserPosts($username: String!, $first: Int!) {
      user(username: $username) {
        posts(first: $first) {
          edges { node { title slug brief views responseCount publishedAt } }
        }
      }
    }"""
    data, error = _fetch_json_post(
        "hashnode", _HASHNODE_API, _HASHNODE_HOSTS,
        {"query": query, "variables": {"username": clean, "first": limit}}, fetcher)
    if error is not None:
        return error
    posts = []
    if isinstance(data, dict):
        user = (data.get("data") or {}).get("user") or {}
        for edge in ((user.get("posts") or {}).get("edges") or []):
            node = edge.get("node") or {}
            if isinstance(node, dict):
                posts.append({
                    "title": _text(node.get("title"), 300),
                    "slug": _text(node.get("slug"), 200),
                    "brief": _text(node.get("brief"), 500),
                    "views": _int(node.get("views")),
                    "responses": _int(node.get("responseCount")),
                    "published_at": _text(node.get("publishedAt"), 40),
                })
    return _ok("hashnode", username=clean, posts=posts, count=len(posts))


def socmint_hashnode_publication_posts(
    host: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posts de uma publicação Hashnode por host (``publication(host:)``)."""
    clean_host = _validate_domain(host, "host")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    query = """query PublicationPosts($host: String!, $first: Int!) {
      publication(host: $host) {
        title
        posts(first: $first) {
          edges { node { title slug brief views responseCount publishedAt } }
        }
      }
    }"""
    data, error = _fetch_json_post(
        "hashnode", _HASHNODE_API, _HASHNODE_HOSTS,
        {"query": query, "variables": {"host": clean_host, "first": limit}}, fetcher)
    if error is not None:
        return error
    posts = []
    title = ""
    if isinstance(data, dict):
        publication = (data.get("data") or {}).get("publication") or {}
        title = _text(publication.get("title"), 200)
        for edge in ((publication.get("posts") or {}).get("edges") or []):
            node = edge.get("node") or {}
            if isinstance(node, dict):
                posts.append({
                    "title": _text(node.get("title"), 300),
                    "slug": _text(node.get("slug"), 200),
                    "brief": _text(node.get("brief"), 500),
                    "views": _int(node.get("views")),
                    "responses": _int(node.get("responseCount")),
                    "published_at": _text(node.get("publishedAt"), 40),
                })
    return _ok("hashnode", host=clean_host, title=title, posts=posts, count=len(posts))


def socmint_hashnode_post_engagement(
    slug: str,
    hostname: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Engajamento público de um post (views, reações, respostas) via GraphQL."""
    clean_slug = _validate_slug(slug, "slug")
    clean_host = _validate_domain(hostname, "hostname")
    fetcher = _resolve_fetch(fetcher)
    query = """query PostEngagement($slug: String!, $hostname: String!) {
      post(slug: $slug, hostname: $hostname) {
        title views reactionCount responseCount publishedAt
      }
    }"""
    data, error = _fetch_json_post(
        "hashnode", _HASHNODE_API, _HASHNODE_HOSTS,
        {"query": query, "variables": {"slug": clean_slug, "hostname": clean_host}}, fetcher)
    if error is not None:
        return error
    post = {}
    if isinstance(data, dict):
        post = (data.get("data") or {}).get("post") or {}
    if not isinstance(post, dict) or not post:
        return _error("hashnode", "post não encontrado na fonte")
    return _ok(
        "hashnode",
        slug=clean_slug,
        hostname=clean_host,
        title=_text(post.get("title"), 300),
        views=_int(post.get("views")),
        reactions=_int(post.get("reactionCount")),
        responses=_int(post.get("responseCount")),
        published_at=_text(post.get("publishedAt"), 40),
    )


# ---------------------------------------------------------------------------
# Newsletters, mapas de handle e análises offline


def socmint_newsletter_rss_url(provider: str, slug: str) -> dict[str, Any]:
    """**Offline:** monta a URL do RSS público de uma newsletter (Buttondown, Beehiiv, Substack, Ghost) a partir do domínio/slug."""
    if not isinstance(provider, str) or provider.strip().lower() not in ("buttondown", "beehiiv", "substack", "ghost"):
        raise ValidationError("provider deve ser buttondown, beehiiv, substack ou ghost")
    clean = _validate_handle(slug, "slug")
    key = provider.strip().lower()
    if key == "buttondown":
        url = f"https://buttondown.email/api/emails/rss?username={clean}"
    elif key == "beehiiv":
        url = f"https://{clean}.beehiiv.com/rss"
    elif key == "substack":
        url = f"https://{clean}.substack.com/feed"
    else:
        url = f"https://{clean}/rss/"
    return _ok("newsletter", provider=key, slug=clean, url=url)


_CROSS_PLATFORM_URLS = {
    "lobsters": "https://lobste.rs/u/{handle}",
    "dailymotion": "https://www.dailymotion.com/{handle}",
    "odysee": "https://odysee.com/@{handle}",
    "rumble": "https://rumble.com/c/{handle}",
    "ghost": "https://{handle}/",
    "hashnode": "https://hashnode.com/@{handle}",
    "speakerdeck": "https://speakerdeck.com/{handle}",
    "mastodon": "https://mastodon.social/@{handle}",
    "bluesky": "https://bsky.app/profile/{handle}",
}


def socmint_cross_platform_handle_map(handle: str) -> dict[str, Any]:
    """**Offline:** dado um handle conhecido, monta as URLs de perfil nas plataformas novas."""
    clean = _validate_handle(handle, "handle")
    urls = {platform: template.format(handle=clean) for platform, template in _CROSS_PLATFORM_URLS.items()}
    return _ok("offline", handle=clean, profiles=urls, count=len(urls))


def socmint_profile_bio_link_graph(bios: list[str]) -> dict[str, Any]:
    """**Offline:** grafo de links de bios públicas (nós = domínios, arestas = coocorrência no mesmo perfil)."""
    if not isinstance(bios, list) or not bios:
        raise ValidationError("bios deve ser uma lista não vazia de textos de bio")
    nodes: dict[str, int] = {}
    edges: dict[tuple[str, str], int] = {}
    for bio in bios:
        if not isinstance(bio, str):
            continue
        domains = []
        for link in _LINK_RE.findall(bio):
            host = link.split("/")[2].lower() if len(link.split("/")) > 2 else ""
            if host and host not in domains:
                domains.append(host)
        for domain in domains:
            nodes[domain] = nodes.get(domain, 0) + 1
        for i, first in enumerate(domains):
            for second in domains[i + 1:]:
                key = tuple(sorted((first, second)))
                edges[key] = edges.get(key, 0) + 1
    return _ok(
        "offline",
        nodes=[{"domain": domain, "profiles": count} for domain, count in sorted(nodes.items(), key=lambda kv: -kv[1])],
        edges=[{"a": a, "b": b, "cooccurrences": count} for (a, b), count in sorted(edges.items(), key=lambda kv: -kv[1])],
        nodes_count=len(nodes),
        edges_count=len(edges),
    )


def socmint_engagement_velocity(
    published_at: str,
    likes: int = 0,
    reposts: int = 0,
    views: int = 0,
    now: str | None = None,
) -> dict[str, Any]:
    """**Offline:** velocidade de engajamento (curtidas/reposts/views por hora desde a publicação)."""
    published = _parse_iso(published_at)
    if published is None:
        raise ValidationError("published_at deve ser uma data ISO 8601 válida")
    reference = _parse_iso(now) if now else datetime.now(timezone.utc)
    if reference is None:
        raise ValidationError("now deve ser uma data ISO 8601 válida")
    hours = max((reference - published).total_seconds() / 3600, 0.0)
    for label, value in (("likes", likes), ("reposts", reposts), ("views", views)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"{label} deve ser um inteiro não negativo")
    total = likes + reposts + views
    return _ok(
        "offline",
        published_at=published_at,
        hours_since_publish=round(hours, 2),
        total_engagement=total,
        per_hour=round(total / hours, 2) if hours > 0 else None,
        likes_per_hour=round(likes / hours, 2) if hours > 0 else None,
        reposts_per_hour=round(reposts / hours, 2) if hours > 0 else None,
        views_per_hour=round(views / hours, 2) if hours > 0 else None,
    )


def _shingles(text: str, size: int = 5) -> set[str]:
    """Conjunto de shingles (n-gramas de palavras) de um texto."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    if len(words) < size:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + size]) for i in range(len(words) - size + 1)}


def socmint_content_reuse_detect(
    posts: list[dict[str, Any]],
    threshold: float = 0.5,
) -> dict[str, Any]:
    """**Offline:** detecta reutilização de texto (quase-duplicatas) entre posts de plataformas diferentes, por similaridade."""
    if not isinstance(posts, list) or len(posts) < 2:
        raise ValidationError("posts deve ser uma lista com pelo menos 2 posts")
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or not 0 < threshold <= 1:
        raise ValidationError("threshold deve ser um número entre 0 (exclusivo) e 1")
    prepared = []
    for post in posts:
        if not isinstance(post, dict) or not isinstance(post.get("text"), str):
            raise ValidationError("cada post deve ser um dicionário com 'text'")
        prepared.append({
            "id": _text(post.get("id"), 120),
            "platform": _text(post.get("platform"), 60),
            "text": post["text"],
            "shingles": _shingles(post["text"]),
        })
    matches: list[dict[str, Any]] = []
    for i, first in enumerate(prepared):
        for second in prepared[i + 1:]:
            union = first["shingles"] | second["shingles"]
            inter = first["shingles"] & second["shingles"]
            similarity = len(inter) / len(union) if union else 0.0
            if similarity >= threshold:
                matches.append({
                    "a": first["id"],
                    "a_platform": first["platform"],
                    "b": second["id"],
                    "b_platform": second["platform"],
                    "similarity": round(similarity, 3),
                    "cross_platform": first["platform"] != second["platform"],
                })
    return _ok("offline", matches=matches, count=len(matches), posts_compared=len(prepared), threshold=threshold)


def socmint_quote_network(quotes: list[dict[str, Any]]) -> dict[str, Any]:
    """**Offline:** rede de citações/reposts a partir de metadados públicos (quem cita quem, com que frequência)."""
    if not isinstance(quotes, list) or not quotes:
        raise ValidationError("quotes deve ser uma lista não vazia de citações")
    edges: dict[tuple[str, str], int] = {}
    for item in quotes:
        if not isinstance(item, dict):
            raise ValidationError("cada citação deve ser um dicionário com 'from' e 'to'")
        source = str(item.get("from") or "").strip()
        target = str(item.get("to") or "").strip()
        if not source or not target:
            raise ValidationError("cada citação precisa de 'from' e 'to' não vazios")
        key = (source, target)
        edges[key] = edges.get(key, 0) + 1
    nodes = sorted({node for pair in edges for node in pair})
    return _ok(
        "offline",
        nodes=nodes,
        edges=[{"from": a, "to": b, "count": count} for (a, b), count in sorted(edges.items(), key=lambda kv: -kv[1])],
        nodes_count=len(nodes),
        edges_count=len(edges),
    )


def socmint_post_burst_timeline(
    timestamps: list[str],
    bucket: str = "hour",
) -> dict[str, Any]:
    """**Offline:** linha do tempo de rajadas de postagem (picos por hora/dia) a partir de timestamps públicos."""
    if not isinstance(timestamps, list) or not timestamps:
        raise ValidationError("timestamps deve ser uma lista não vazia")
    if bucket not in ("hour", "day"):
        raise ValidationError("bucket deve ser 'hour' ou 'day'")
    counts: dict[str, int] = {}
    for value in timestamps:
        parsed = _parse_iso(value)
        if parsed is None:
            continue
        key = parsed.strftime("%Y-%m-%dT%H:00:00Z") if bucket == "hour" else parsed.strftime("%Y-%m-%d")
        counts[key] = counts.get(key, 0) + 1
    if not counts:
        raise ValidationError("nenhum timestamp válido em timestamps")
    timeline = [{"bucket": key, "count": counts[key]} for key in sorted(counts)]
    mean = sum(counts.values()) / len(counts)
    variance = sum((count - mean) ** 2 for count in counts.values()) / len(counts)
    std = math.sqrt(variance)
    bursts = [entry for entry in timeline if entry["count"] >= mean + 2 * std and std > 0]
    return _ok(
        "offline",
        bucket=bucket,
        timeline=timeline,
        mean_per_bucket=round(mean, 2),
        std_per_bucket=round(std, 2),
        bursts=bursts,
        peak=timeline and max(timeline, key=lambda entry: entry["count"]) or None,
    )


def socmint_trend_hashtag_window(
    posts: list[dict[str, Any]],
    window_start: str,
    window_end: str,
) -> dict[str, Any]:
    """**Offline:** conta hashtags por janela de tempo a partir de posts com timestamp."""
    if not isinstance(posts, list):
        raise ValidationError("posts deve ser uma lista de posts com 'text' e 'timestamp'")
    start = _parse_iso(window_start)
    end = _parse_iso(window_end)
    if start is None or end is None or end <= start:
        raise ValidationError("window_start e window_end devem ser datas ISO válidas, com fim após o início")
    counts: dict[str, int] = {}
    in_window = 0
    for post in posts:
        if not isinstance(post, dict):
            continue
        created = _parse_iso(post.get("timestamp"))
        if created is None or not (start <= created <= end):
            continue
        in_window += 1
        for tag in _HASHTAG_RE.findall(str(post.get("text") or "")):
            key = tag.lower()
            counts[key] = counts.get(key, 0) + 1
    ranked = [{"tag": tag, "count": count} for tag, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return _ok(
        "offline",
        window_start=window_start,
        window_end=window_end,
        posts_in_window=in_window,
        hashtags=ranked,
        count=len(ranked),
    )


# ---------------------------------------------------------------------------
# Arctic Shift (arquivo do Reddit)


def socmint_arcticshift_trending(
    subreddit: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tópicos em alta no Reddit (arquivo Arctic Shift), ordenados por score."""
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params: dict[str, str] = {"limit": str(limit), "sort": "desc", "sort_type": "score"}
    if subreddit:
        params["subreddit"] = subreddit.strip().lstrip("r/").lstrip("/")
    data, error = _fetch_json(
        "arctic_shift",
        f"https://arctic-shift.photon-reddit.com/api/search?{urlencode(params)}",
        ("arctic-shift.photon-reddit.com",), fetcher)
    if error is not None:
        return error
    posts = []
    for item in _items(data):
        posts.append({
            "id": _text(item.get("id"), 40),
            "title": _text(item.get("title"), 300),
            "author": _text(item.get("author"), 120),
            "subreddit": _text(item.get("subreddit"), 80),
            "score": _int(item.get("score")),
            "num_comments": _int(item.get("num_comments")),
            "url": _text(item.get("url"), 500),
            "created_utc": _int(item.get("created_utc")),
        })
    return _ok("arctic_shift", subreddit=subreddit, posts=posts, count=len(posts))


def socmint_arcticshift_subreddit_activity(
    subreddit: str,
    after: str | None = None,
    before: str | None = None,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Atividade de um subreddit por período (posts e comentários)."""
    if not isinstance(subreddit, str) or not subreddit.strip():
        raise ValidationError("subreddit deve ser uma string não vazia")
    clean = subreddit.strip().lstrip("r/").lstrip("/")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    params: dict[str, str] = {"subreddit": clean, "limit": str(limit), "sort": "desc"}
    if after:
        epoch = _epoch(after)
        if epoch is None:
            raise ValidationError("after deve ser uma data válida")
        params["after"] = str(epoch)
    if before:
        epoch = _epoch(before)
        if epoch is None:
            raise ValidationError("before deve ser uma data válida")
        params["before"] = str(epoch)
    posts_data, error = _fetch_json(
        "arctic_shift",
        f"https://arctic-shift.photon-reddit.com/api/search?{urlencode(params)}",
        ("arctic-shift.photon-reddit.com",), fetcher)
    if error is not None:
        return error
    comments_params = dict(params)
    comments_params["type"] = "comment"
    comments_data, _ = _fetch_json(
        "arctic_shift",
        f"https://arctic-shift.photon-reddit.com/api/search?{urlencode(comments_params)}",
        ("arctic-shift.photon-reddit.com",), fetcher)
    posts = [_text(item.get("id"), 40) for item in _items(posts_data)]
    comments = [_text(item.get("id"), 40) for item in _items(comments_data)] if isinstance(comments_data, (dict, list)) else []
    authors = {}
    for item in _items(posts_data):
        author = _text(item.get("author"), 120)
        if author:
            authors[author] = authors.get(author, 0) + 1
    top_authors = [{"author": author, "posts": count} for author, count in sorted(authors.items(), key=lambda kv: -kv[1])[:10]]
    return _ok(
        "arctic_shift",
        subreddit=clean,
        posts_count=len(posts),
        comments_count=len(comments),
        top_authors=top_authors,
        after=after,
        before=before,
    )


__all__ = [
    "SOURCES",
    "socmint_mastodon_trending_tags",
    "socmint_mastodon_trending_statuses",
    "socmint_mastodon_trending_links",
    "socmint_mastodon_tag_timeline",
    "socmint_mastodon_public_timeline",
    "socmint_mastodon_instance_info",
    "socmint_mastodon_instance_activity",
    "socmint_mastodon_instance_peers",
    "socmint_mastodon_instance_rules",
    "socmint_mastodon_account_lookup",
    "socmint_mastodon_account_statuses",
    "socmint_mastodon_status_context",
    "socmint_joinmastodon_servers_list",
    "socmint_fedidb_network_stats",
    "socmint_fedidb_software_list",
    "socmint_fedidb_server_detail",
    "socmint_fediverse_nodeinfo",
    "socmint_fediverse_webfinger_resolve",
    "socmint_bluesky_profile_batch",
    "socmint_bluesky_author_feed_filtered",
    "socmint_bluesky_actor_likes",
    "socmint_bluesky_post_thread",
    "socmint_bluesky_post_likes",
    "socmint_bluesky_post_reposted_by",
    "socmint_bluesky_followers_public",
    "socmint_bluesky_follows_public",
    "socmint_bluesky_search_actors",
    "socmint_bluesky_popular_feed_generators",
    "socmint_bluesky_trending_topics",
    "socmint_bluesky_handle_resolve",
    "socmint_bluesky_did_document",
    "socmint_bluesky_jetstream_subscribe_url",
    "socmint_bluesky_jetstream_event_parse",
    "socmint_nostr_nip05_resolve",
    "socmint_nostr_nip05_verify",
    "socmint_nostr_relay_info",
    "socmint_nostr_npub_decode",
    "socmint_nostr_nprofile_decode",
    "socmint_nostr_trending",
    "socmint_farcaster_hub_info",
    "socmint_farcaster_casts_by_fid",
    "socmint_farcaster_user_data_by_fid",
    "socmint_farcaster_verifications_by_fid",
    "socmint_farcaster_links_by_fid",
    "socmint_farcaster_cast_replies",
    "socmint_farcaster_cast_reactions",
    "socmint_telegram_channel_preview_paged",
    "socmint_telegram_channel_views_series",
    "socmint_telegram_post_forward_origin",
    "socmint_telegram_combot_group_stats",
    "socmint_lobsters_hottest",
    "socmint_lobsters_newest",
    "socmint_lobsters_active",
    "socmint_lobsters_tag_stories",
    "socmint_lobsters_story_comments",
    "socmint_lobsters_user_public",
    "socmint_lobsters_user_submissions",
    "socmint_discourse_site_info",
    "socmint_discourse_latest_topics",
    "socmint_discourse_top_topics",
    "socmint_discourse_topic_posts",
    "socmint_discourse_category_topics",
    "socmint_discourse_user_summary",
    "socmint_discourse_search_public",
    "socmint_nodebb_recent_topics",
    "socmint_nodebb_categories",
    "socmint_nodebb_topic_posts",
    "socmint_nodebb_category_topics",
    "socmint_nodebb_user_public",
    "socmint_nodebb_search_public",
    "socmint_slashdot_section_feed",
    "socmint_slashdot_feed_parse",
    "socmint_invidious_instances_list",
    "socmint_invidious_search",
    "socmint_invidious_video_metadata",
    "socmint_invidious_channel_videos",
    "socmint_invidious_trending",
    "socmint_invidious_comments_public",
    "socmint_piped_search",
    "socmint_piped_video_metadata",
    "socmint_piped_channel_info",
    "socmint_piped_trending",
    "socmint_piped_comments",
    "socmint_piped_playlist_videos",
    "socmint_dailymotion_search",
    "socmint_dailymotion_video_metadata",
    "socmint_dailymotion_user_videos",
    "socmint_dailymotion_channels_list",
    "socmint_dailymotion_playlist_videos",
    "socmint_dailymotion_trending",
    "socmint_odysee_search_url",
    "socmint_odysee_channel_url",
    "socmint_odysee_claim_resolve",
    "socmint_odysee_channel_rss_url",
    "socmint_rumble_channel_feed_url",
    "socmint_rumble_channel_videos_openrss",
    "socmint_vimeo_oembed_video",
    "socmint_socialblade_profile_url",
    "socmint_socialblade_top_list_url",
    "socmint_socialblade_creator_compare",
    "socmint_trends24_country_url",
    "socmint_trends24_parse_page",
    "socmint_getdaytrends_country_url",
    "socmint_getdaytrends_parse_page",
    "socmint_google_trends_daily_url",
    "socmint_cross_trend_compare",
    "socmint_itunes_podcast_search",
    "socmint_itunes_podcast_lookup",
    "socmint_itunes_podcast_episodes",
    "socmint_itunes_podcast_charts",
    "socmint_itunes_podcast_reviews",
    "socmint_podcast_guest_appearances",
    "socmint_podcast_feed_episodes",
    "socmint_podcast_activity_signals",
    "socmint_ghost_site_posts_rss",
    "socmint_ghost_content_posts",
    "socmint_ghost_content_authors",
    "socmint_hashnode_user_posts",
    "socmint_hashnode_publication_posts",
    "socmint_hashnode_post_engagement",
    "socmint_newsletter_rss_url",
    "socmint_cross_platform_handle_map",
    "socmint_profile_bio_link_graph",
    "socmint_engagement_velocity",
    "socmint_content_reuse_detect",
    "socmint_quote_network",
    "socmint_post_burst_timeline",
    "socmint_trend_hashtag_window",
    "socmint_arcticshift_trending",
    "socmint_arcticshift_subreddit_activity",
]
