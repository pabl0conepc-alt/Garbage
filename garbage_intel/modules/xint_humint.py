"""HUMINT — inteligência a partir de fontes humanas públicas (fase *INT).

Cobre eventos e palestrantes públicos (Sessionize, Joind.in, Mobilizon),
decks públicos (SpeakerDeck), chamadas abertas para palestras (Papercall),
organizações de pesquisa (ROR), arquivo aberto acadêmico (HAL), organogramas
e perfis públicos de empresas (The Org, Wellfound), busca pública de
processos e reputação (Jusbrasil, CNJ, Reclame Aqui) e cruzamento de
participantes entre eventos. Tudo sem chave e sem autenticação, só
biblioteca padrão, com ``net.fetch`` e ``allowed_hosts`` explícito.

Limitação (LGPD): o módulo só lê o que já é público — eventos, palestras,
palestrantes, organizações e documentos publicados abertamente. Nunca faz
elicitação, engenharia social, infiltração, contato com a fonte, acesso a
perfil privado ou coleta de dado pessoal sensível. Nunca usa CPF ou outro
documento como entrada (a busca do Jusbrasil recusa CPF). Nada aqui
identifica ou persegue pessoa física além dos dados profissionais e
publicados. O operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import html as html_lib
import json
import re
import unicodedata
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
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_CPF_RE = re.compile(r"^\d{3}\.?\d{3}\.?\d{3}-?\d{2}$")
_CNJ_RE = re.compile(r"^\d{7}-?\d{2}\.?\d{4}\.?\d\.?\d{2}\.?\d{4}$")
_URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
_META_TAG_RE = re.compile(r"<meta[^>]+>", re.IGNORECASE)
_META_ATTR_RE = re.compile(r"""(?:property|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_LINK_TEXT_RE = re.compile(r"<a[^>]+href=\"([^\"]+)\"[^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)

SOURCES: dict[str, dict[str, Any]] = {
    "sessionize": {
        "name": "Sessionize",
        "url": "https://sessionize.com",
        "needs_key": False,
        "free_tier": "API pública de eventos, grátis e sem chave",
        "functions": [
            "humint_sessionize_event_all", "humint_sessionize_event_speakers",
            "humint_sessionize_event_sessions", "humint_sessionize_event_schedule_grid",
            "humint_sessionize_endpoint_url", "humint_sessionize_speaker_profile_url",
        ],
    },
    "joindin": {
        "name": "Joind.in",
        "url": "https://joind.in",
        "needs_key": False,
        "free_tier": "API pública de eventos e palestras, sem chave",
        "functions": [
            "humint_joindin_events_list", "humint_joindin_event_detail",
            "humint_joindin_event_talks", "humint_joindin_talk_detail",
            "humint_joindin_talk_comments", "humint_joindin_user_talks",
            "humint_joindin_user_events_hosted",
        ],
    },
    "mobilizon": {
        "name": "Mobilizon",
        "url": "https://mobilizon.org",
        "needs_key": False,
        "free_tier": "GraphQL público de instâncias e diretório de instâncias, sem chave",
        "functions": [
            "humint_mobilizon_events_search", "humint_mobilizon_event_detail",
            "humint_mobilizon_groups_search", "humint_mobilizon_instances_list",
        ],
    },
    "speakerdeck": {
        "name": "SpeakerDeck",
        "url": "https://speakerdeck.com",
        "needs_key": False,
        "free_tier": "páginas públicas e oEmbed, sem chave",
        "functions": [
            "humint_speakerdeck_profile_decks", "humint_speakerdeck_deck_oembed",
        ],
    },
    "papercall": {
        "name": "Papercall",
        "url": "https://www.papercall.io",
        "needs_key": False,
        "free_tier": "página pública de CFPs abertos",
        "functions": ["humint_papercall_cfps_open"],
    },
    "ror": {
        "name": "ROR (Research Organization Registry)",
        "url": "https://ror.org",
        "needs_key": False,
        "free_tier": "API pública de organizações, sem chave",
        "functions": [
            "humint_ror_organization_search", "humint_ror_organization_detail",
            "humint_ror_affiliation_match",
        ],
    },
    "hal": {
        "name": "HAL (arquivo aberto francês)",
        "url": "https://hal.science",
        "needs_key": False,
        "free_tier": "API pública de documentos e autores, sem chave",
        "functions": [
            "humint_hal_author_search", "humint_hal_author_documents",
            "humint_hal_document_by_id",
        ],
    },
    "theorg": {
        "name": "The Org",
        "url": "https://theorg.com",
        "needs_key": False,
        "free_tier": "só montagem de URL pública de perfil e organograma",
        "functions": ["humint_theorg_profile_url", "humint_theorg_org_chart_url"],
    },
    "wellfound": {
        "name": "Wellfound (ex-AngelList Talent)",
        "url": "https://wellfound.com",
        "needs_key": False,
        "free_tier": "só montagem de URL pública de empresa",
        "functions": ["humint_wellfound_company_url"],
    },
    "jusbrasil": {
        "name": "Jusbrasil (busca pública)",
        "url": "https://www.jusbrasil.com.br",
        "needs_key": False,
        "free_tier": "só montagem de URL pública de busca por nome — nunca CPF",
        "functions": ["humint_jusbrasil_search_url", "humint_cnj_process_url"],
    },
    "reclameaqui": {
        "name": "Reclame Aqui",
        "url": "https://www.reclameaqui.com.br",
        "needs_key": False,
        "free_tier": "só montagem de URL pública de empresa",
        "functions": ["humint_reclameaqui_company_url"],
    },
    "offline": {
        "name": "Offline (sem fonte remota)",
        "url": "",
        "needs_key": False,
        "free_tier": "cruzamento local de dados já coletados",
        "functions": ["humint_event_actor_overlap"],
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


def _validate_event_id(value: Any) -> str:
    """Valida o ID de um evento Sessionize (slug de 32 caracteres hex)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("event_id deve ser uma string não vazia")
    clean = value.strip()
    if not re.fullmatch(r"[A-Za-z0-9]{8,64}", clean):
        raise ValidationError(f"event_id inválido: {value!r}")
    return clean


def _slugify(value: str) -> str:
    """Slug seguro a partir de um nome (minúsculas, sem acento, ``-``)."""
    normalized = unicodedata.normalize("NFKD", value.lower())
    ascii_text = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_text).strip("-")
    return slug or "perfil"


def _error(source: str, message: str, *, rate_limited: bool = False, retry_after: str | None = None) -> dict[str, Any]:
    """Envelope de erro remoto: nunca levanta exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": message}
    if rate_limited:
        payload["rate_limited"] = True
    if retry_after:
        payload["retry_after"] = retry_after
    return payload


def _ok(source: str, **fields: Any) -> dict[str, Any]:
    """Envelope de sucesso do módulo."""
    payload: dict[str, Any] = {"source": source, "ok": True}
    payload.update(fields)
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
        for key in keys or ("data", "results", "items"):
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


# ---------------------------------------------------------------------------
# Sessionize


_SESSIONIZE_VIEWS = {"All", "GridSmart", "Sessions", "Speakers", "SpeakerWall"}


def _sessionize_view_url(event_id: str, view: str) -> str:
    """URL pública de uma view do endpoint Sessionize."""
    return f"https://sessionize.com/api/v2/{event_id}/view/{view}"


def _sessionize_speaker(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de um palestrante do Sessionize."""
    sessions = item.get("sessions") or []
    return {
        "id": _text(item.get("id"), 64),
        "full_name": _text(item.get("fullName"), 200),
        "first_name": _text(item.get("firstName"), 100),
        "last_name": _text(item.get("lastName"), 100),
        "tag_line": _text(item.get("tagLine"), 300),
        "bio": _text(item.get("bio"), 2000),
        "profile_picture": _text(item.get("profilePicture"), 500),
        "links": [_text(link.get("url"), 500) for link in (item.get("links") or []) if isinstance(link, dict)],
        "sessions": [_text(session.get("id"), 64) for session in sessions if isinstance(session, dict)],
    }


def _sessionize_session(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de uma sessão do Sessionize."""
    speakers = item.get("speakers") or []
    return {
        "id": _text(item.get("id"), 64),
        "title": _text(item.get("title"), 300),
        "description": _text(item.get("description"), 2000),
        "starts_at": _text(item.get("startsAt"), 40),
        "ends_at": _text(item.get("endsAt"), 40),
        "room": _text(item.get("room"), 120),
        "room_id": _int(item.get("roomId")),
        "category": _text((item.get("category") or {}).get("name") if isinstance(item.get("category"), dict) else "", 120),
        "speakers": [_text(speaker.get("id"), 64) for speaker in speakers if isinstance(speaker, dict)],
        "is_service_session": bool(item.get("isServiceSession")),
        "is_plenum_session": bool(item.get("isPlenumSession")),
    }


def humint_sessionize_endpoint_url(event_id: str, view: str = "All") -> dict[str, Any]:
    """**Offline:** monta a URL de uma view do endpoint (``All``, ``GridSmart``, ``Sessions``, ``Speakers``, ``SpeakerWall``)."""
    clean_id = _validate_event_id(event_id)
    if view not in _SESSIONIZE_VIEWS:
        raise ValidationError(f"view deve ser uma de: {', '.join(sorted(_SESSIONIZE_VIEWS))}")
    return _ok("sessionize", event_id=clean_id, view=view, url=_sessionize_view_url(clean_id, view))


def humint_sessionize_speaker_profile_url(slug: str) -> dict[str, Any]:
    """**Offline:** monta a URL do perfil público de um palestrante (``sessionize.com/<slug>``)."""
    clean = _validate_slug(slug, "slug")
    return _ok("sessionize", slug=clean, url=f"https://sessionize.com/{clean}")


def _sessionize_fetch(event_id: str, view: str, fetcher: Callable[..., FetchResult] | None) -> tuple[Any | None, dict[str, Any] | None]:
    """Busca uma view do Sessionize."""
    clean_id = _validate_event_id(event_id)
    fetcher = _resolve_fetch(fetcher)
    return _fetch_json(
        "sessionize", _sessionize_view_url(clean_id, view), ("sessionize.com",), fetcher)


def humint_sessionize_event_all(
    event_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Evento completo via endpoint Sessionize (``All``): sessões, palestrantes e salas, com referências por ID."""
    data, error = _sessionize_fetch(event_id, "All", fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("sessionize", "a fonte devolveu um documento inesperado")
    sessions = [_sessionize_session(item) for item in data.get("sessions", []) if isinstance(item, dict)]
    speakers = [_sessionize_speaker(item) for item in data.get("speakers", []) if isinstance(item, dict)]
    rooms = [{
        "id": _int(room.get("id")),
        "name": _text(room.get("name"), 120),
        "sort": _int(room.get("sort")),
    } for room in data.get("rooms", []) if isinstance(room, dict)]
    return _ok(
        "sessionize",
        event_id=_validate_event_id(event_id),
        sessions=sessions,
        speakers=speakers,
        rooms=rooms,
        sessions_count=len(sessions),
        speakers_count=len(speakers),
        rooms_count=len(rooms),
    )


def humint_sessionize_event_speakers(
    event_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Palestrantes do evento (``Speakers``): nome, tagline, bio, links, sessões."""
    data, error = _sessionize_fetch(event_id, "Speakers", fetcher)
    if error is not None:
        return error
    speakers = [_sessionize_speaker(item) for item in _items(data)]
    return _ok("sessionize", event_id=_validate_event_id(event_id), speakers=speakers, count=len(speakers))


def humint_sessionize_event_sessions(
    event_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sessões do evento (``Sessions``), agrupadas conforme o endpoint."""
    data, error = _sessionize_fetch(event_id, "Sessions", fetcher)
    if error is not None:
        return error
    sessions: list[dict[str, Any]] = []
    if isinstance(data, list):
        sessions = [_sessionize_session(item) for item in data if isinstance(item, dict)]
    elif isinstance(data, dict):
        for group in data.get("groups") or []:
            if isinstance(group, dict):
                sessions.extend(_sessionize_session(item) for item in group.get("sessions", []) if isinstance(item, dict))
    return _ok("sessionize", event_id=_validate_event_id(event_id), sessions=sessions, count=len(sessions))


def humint_sessionize_event_schedule_grid(
    event_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Grade por dia/sala/horário (``GridSmart``), incluindo sessões de serviço (pausas, almoço)."""
    data, error = _sessionize_fetch(event_id, "GridSmart", fetcher)
    if error is not None:
        return error
    days: list[dict[str, Any]] = []
    if isinstance(data, list):
        for day in data:
            if not isinstance(day, dict):
                continue
            rooms = []
            for room in day.get("rooms", []) or []:
                if not isinstance(room, dict):
                    continue
                rooms.append({
                    "id": _int(room.get("id")),
                    "name": _text(room.get("name"), 120),
                    "sessions": [_sessionize_session(item) for item in room.get("sessions", []) if isinstance(item, dict)],
                })
            days.append({"date": _text(day.get("date"), 20), "rooms": rooms})
    return _ok("sessionize", event_id=_validate_event_id(event_id), days=days, count=len(days))


# ---------------------------------------------------------------------------
# Joind.in


_JOINDIN_API = "https://api.joind.in/v2.1"
_JOINDIN_HOSTS = ("api.joind.in",)


def _joindin_event(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de um evento do Joind.in."""
    return {
        "id": _int(item.get("id")),
        "name": _text(item.get("name"), 300),
        "description": _text(item.get("description"), 2000),
        "start_date": _text(item.get("start_date"), 40),
        "end_date": _text(item.get("end_date"), 40),
        "location": _text(item.get("location"), 300),
        "latitude": _float(item.get("latitude")),
        "longitude": _float(item.get("longitude")),
        "tags": [_text(tag, 60) for tag in (item.get("tags") or []) if isinstance(tag, str)],
        "talks_count": _int(item.get("talks_count")),
        "attendee_count": _int(item.get("attendee_count")),
        "hosts": [_text(host.get("host_name"), 200) for host in (item.get("hosts") or []) if isinstance(host, dict)],
        "uri": _text(item.get("uri"), 500),
    }


def _joindin_talk(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo público de uma palestra do Joind.in."""
    speakers = item.get("speakers") or []
    return {
        "id": _int(item.get("id")),
        "title": _text(item.get("talk_title"), 300),
        "description": _text(item.get("talk_description"), 2000),
        "type": _text(item.get("type"), 60),
        "language": _text(item.get("language"), 20),
        "duration": _text(item.get("duration"), 40),
        "start_date": _text(item.get("start_date"), 40),
        "slides_link": _text(item.get("slides_link"), 500),
        "average_rating": _float(item.get("average_rating")),
        "comments_count": _int(item.get("comments_count")),
        "speakers": [_text(speaker.get("speaker_name"), 200) for speaker in speakers if isinstance(speaker, dict)],
    }


def humint_joindin_events_list(
    filter: str = "upcoming",
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Eventos (``/v2.1/events``), com filtro passado/atual/quente."""
    allowed = {"past", "upcoming", "hot", "current"}
    if filter not in allowed:
        raise ValidationError(f"filter deve ser um de: {', '.join(sorted(allowed))}")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "joindin",
        f"{_JOINDIN_API}/events?{urlencode({'filter': filter, 'resultsperpage': str(limit)})}",
        _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    events = [_joindin_event(item) for item in _items(data, "events")]
    return _ok("joindin", filter=filter, events=events, count=len(events))


def humint_joindin_event_detail(
    event_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhe de um evento (``/v2.1/events/{id}``): datas, local, tags, anfitriões, contagens."""
    if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= 0:
        raise ValidationError("event_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("joindin", f"{_JOINDIN_API}/events/{event_id}", _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    events = _items(data, "events")
    if not events:
        return _error("joindin", "evento não encontrado na fonte")
    return _ok("joindin", **_joindin_event(events[0]))


def humint_joindin_event_talks(
    event_id: int,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Palestras de um evento (``/v2.1/events/{id}/talks``): título, resumo, tipo, palestrantes, avaliação média."""
    if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= 0:
        raise ValidationError("event_id deve ser um inteiro positivo")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "joindin",
        f"{_JOINDIN_API}/events/{event_id}/talks?{urlencode({'resultsperpage': str(limit)})}",
        _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    talks = [_joindin_talk(item) for item in _items(data, "talks")]
    return _ok("joindin", event_id=event_id, talks=talks, count=len(talks))


def humint_joindin_talk_detail(
    talk_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhe de uma palestra (``/v2.1/talks/{id}``): slides, idioma, duração, avaliação, comentários."""
    if isinstance(talk_id, bool) or not isinstance(talk_id, int) or talk_id <= 0:
        raise ValidationError("talk_id deve ser um inteiro positivo")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("joindin", f"{_JOINDIN_API}/talks/{talk_id}", _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    talks = _items(data, "talks")
    if not talks:
        return _error("joindin", "palestra não encontrada na fonte")
    return _ok("joindin", **_joindin_talk(talks[0]))


def humint_joindin_talk_comments(
    talk_id: int,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Comentários públicos de uma palestra (``/v2.1/talks/{id}/comments``)."""
    if isinstance(talk_id, bool) or not isinstance(talk_id, int) or talk_id <= 0:
        raise ValidationError("talk_id deve ser um inteiro positivo")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "joindin",
        f"{_JOINDIN_API}/talks/{talk_id}/comments?{urlencode({'resultsperpage': str(limit)})}",
        _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    comments = []
    for item in _items(data, "comments"):
        comments.append({
            "id": _int(item.get("id")),
            "comment": _text(item.get("comment"), 2000),
            "rating": _int(item.get("rating")),
            "created_date": _text(item.get("created_date"), 40),
            "username": _text(item.get("user", {}).get("username") if isinstance(item.get("user"), dict) else "", 120),
        })
    return _ok("joindin", talk_id=talk_id, comments=comments, count=len(comments))


def humint_joindin_user_talks(
    user_id: int,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Palestras de um usuário (``/v2.1/users/{id}/talks``)."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        raise ValidationError("user_id deve ser um inteiro positivo")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "joindin",
        f"{_JOINDIN_API}/users/{user_id}/talks?{urlencode({'resultsperpage': str(limit)})}",
        _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    talks = [_joindin_talk(item) for item in _items(data, "talks")]
    return _ok("joindin", user_id=user_id, talks=talks, count=len(talks))


def humint_joindin_user_events_hosted(
    user_id: int,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Eventos organizados por um usuário (``/v2.1/users/{id}/hosted``)."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        raise ValidationError("user_id deve ser um inteiro positivo")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "joindin",
        f"{_JOINDIN_API}/users/{user_id}/hosted?{urlencode({'resultsperpage': str(limit)})}",
        _JOINDIN_HOSTS, fetcher)
    if error is not None:
        return error
    events = [_joindin_event(item) for item in _items(data, "events")]
    return _ok("joindin", user_id=user_id, events=events, count=len(events))


# ---------------------------------------------------------------------------
# Mobilizon


def _mobilizon_graphql(
    instance: str,
    query: str,
    variables: dict[str, Any],
    fetcher: Callable[..., FetchResult] | None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """POST GraphQL numa instância Mobilizon."""
    host = _validate_domain(instance, "instance")
    fetcher = _resolve_fetch(fetcher)
    return _fetch_json_post(
        "mobilizon", f"https://{host}/api", (host,),
        {"query": query, "variables": variables}, fetcher)


def humint_mobilizon_events_search(
    term: str | None = None,
    instance: str = "mobilizon.fr",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de eventos públicos por termo/data/local (GraphQL da instância; padrão ``mobilizon.fr``)."""
    limit = _validate_limit(limit)
    query = """query SearchEvents($term: String, $page: Int, $limit: Int) {
      searchEvents(term: $term, page: $page, limit: $limit) {
        total
        elements {
          id uuid title description beginsOn endsOn status
          physicalAddress { locality region country }
          organizerActor { preferredUsername name }
          participantStats { participant going }
        }
      }
    }"""
    data, error = _mobilizon_graphql(
        instance, query, {"term": term, "page": 1, "limit": limit}, fetcher)
    if error is not None:
        return error
    events = []
    total = 0
    if isinstance(data, dict):
        result = (data.get("data") or {}).get("searchEvents") or {}
        total = _int(result.get("total")) or 0
        for item in result.get("elements") or []:
            if not isinstance(item, dict):
                continue
            address = item.get("physicalAddress") or {}
            organizer = item.get("organizerActor") or {}
            stats = item.get("participantStats") or {}
            events.append({
                "id": _int(item.get("id")),
                "uuid": _text(item.get("uuid"), 64),
                "title": _text(item.get("title"), 300),
                "description": _text(item.get("description"), 1000),
                "begins_on": _text(item.get("beginsOn"), 40),
                "ends_on": _text(item.get("endsOn"), 40),
                "status": _text(item.get("status"), 40),
                "locality": _text(address.get("locality"), 200) if isinstance(address, dict) else "",
                "country": _text(address.get("country"), 80) if isinstance(address, dict) else "",
                "organizer": _text(organizer.get("preferredUsername") or organizer.get("name"), 200) if isinstance(organizer, dict) else "",
                "participants": _int(stats.get("participant")) if isinstance(stats, dict) else None,
            })
    return _ok("mobilizon", instance=_validate_domain(instance, "instance"),
               term=term, events=events, count=len(events), total=total)


def humint_mobilizon_event_detail(
    event_uuid: str,
    instance: str = "mobilizon.fr",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhe de um evento por UUID: descrição, local/online, organizador, participantes."""
    if not isinstance(event_uuid, str) or not event_uuid.strip():
        raise ValidationError("event_uuid deve ser uma string não vazia")
    query = """query Event($uuid: UUID!) {
      event(uuid: $uuid) {
        id uuid title description beginsOn endsOn status url onlineAddress
        physicalAddress { locality region country }
        organizerActor { preferredUsername name }
        participantStats { participant going notGoing }
        tags { slug title }
      }
    }"""
    data, error = _mobilizon_graphql(
        instance, query, {"uuid": event_uuid.strip()}, fetcher)
    if error is not None:
        return error
    event = {}
    if isinstance(data, dict):
        event = (data.get("data") or {}).get("event") or {}
    if not isinstance(event, dict) or not event:
        return _error("mobilizon", "evento não encontrado na fonte")
    address = event.get("physicalAddress") or {}
    organizer = event.get("organizerActor") or {}
    stats = event.get("participantStats") or {}
    return _ok(
        "mobilizon",
        instance=_validate_domain(instance, "instance"),
        uuid=event_uuid.strip(),
        title=_text(event.get("title"), 300),
        description=_text(event.get("description"), 2000),
        begins_on=_text(event.get("beginsOn"), 40),
        ends_on=_text(event.get("endsOn"), 40),
        status=_text(event.get("status"), 40),
        url=_text(event.get("url"), 500),
        online_address=_text(event.get("onlineAddress"), 500),
        locality=_text(address.get("locality"), 200) if isinstance(address, dict) else "",
        country=_text(address.get("country"), 80) if isinstance(address, dict) else "",
        organizer=_text(organizer.get("preferredUsername") or organizer.get("name"), 200) if isinstance(organizer, dict) else "",
        participants=_int(stats.get("participant")) if isinstance(stats, dict) else None,
        going=_int(stats.get("going")) if isinstance(stats, dict) else None,
        tags=[_text(tag.get("slug"), 60) for tag in (event.get("tags") or []) if isinstance(tag, dict)],
    )


def humint_mobilizon_groups_search(
    term: str | None = None,
    instance: str = "mobilizon.fr",
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de grupos organizadores: nome, handle, instância, resumo, membros."""
    limit = _validate_limit(limit)
    query = """query SearchGroups($term: String, $page: Int, $limit: Int) {
      searchGroups(term: $term, page: $page, limit: $limit) {
        total
        elements {
          id preferredUsername name summary domain
          members { total }
        }
      }
    }"""
    data, error = _mobilizon_graphql(
        instance, query, {"term": term, "page": 1, "limit": limit}, fetcher)
    if error is not None:
        return error
    groups = []
    total = 0
    if isinstance(data, dict):
        result = (data.get("data") or {}).get("searchGroups") or {}
        total = _int(result.get("total")) or 0
        for item in result.get("elements") or []:
            if not isinstance(item, dict):
                continue
            members = item.get("members") or {}
            groups.append({
                "id": _int(item.get("id")),
                "handle": _text(item.get("preferredUsername"), 120),
                "name": _text(item.get("name"), 200),
                "summary": _text(item.get("summary"), 1000),
                "domain": _text(item.get("domain"), 200),
                "members": _int(members.get("total")) if isinstance(members, dict) else None,
            })
    return _ok("mobilizon", instance=_validate_domain(instance, "instance"),
               term=term, groups=groups, count=len(groups), total=total)


def humint_mobilizon_instances_list(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista pública de instâncias (``instances.mobilizon.org``) — formato a confirmar na implementação."""
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "mobilizon", "https://instances.mobilizon.org/api/instances", ("instances.mobilizon.org",), fetcher)
    if error is not None:
        return error
    instances = []
    for item in _items(data, "instances"):
        instances.append({
            "domain": _text(item.get("domain") or item.get("host"), 200),
            "name": _text(item.get("name"), 200),
            "users": _int(item.get("users")),
            "events": _int(item.get("events")),
            "version": _text(item.get("version"), 60),
            "open_registrations": bool(item.get("openRegistrations")) if item.get("openRegistrations") is not None else None,
        })
    return _ok("mobilizon", instances=instances, count=len(instances))


# ---------------------------------------------------------------------------
# SpeakerDeck


def humint_speakerdeck_profile_decks(
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Decks públicos de um perfil SpeakerDeck (título, views, stars) via página pública — frágil (HTML)."""
    clean = _validate_handle(username, "username")
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page(
        "speakerdeck", f"https://speakerdeck.com/{quote(clean)}", ("speakerdeck.com",), fetcher)
    if error is not None:
        return error
    assert html is not None
    decks = []
    for href, title in _LINK_TEXT_RE.findall(html):
        if not (href.startswith(f"/{clean}/") or "/p/" in href or "/speakerdeck.com/" in href):
            continue
        clean_title = _strip_html(title)
        if not clean_title:
            continue
        decks.append({
            "title": clean_title[:300],
            "url": href if href.startswith("http") else f"https://speakerdeck.com{href}",
        })
    # Remove duplicatas preservando a ordem.
    seen: set[str] = set()
    unique = []
    for deck in decks:
        if deck["url"] not in seen:
            seen.add(deck["url"])
            unique.append(deck)
    return _ok(
        "speakerdeck",
        username=clean,
        name=_strip_html(_TITLE_RE.search(html).group(1)) if _TITLE_RE.search(html) else "",
        decks=unique,
        count=len(unique),
    )


def humint_speakerdeck_deck_oembed(
    deck_url: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Metadados de um deck via oEmbed do SpeakerDeck — endpoint a confirmar na implementação."""
    clean = _validate_url(deck_url, "deck_url")
    if "speakerdeck.com" not in clean:
        raise ValidationError("deck_url deve ser uma URL do SpeakerDeck")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "speakerdeck",
        f"https://speakerdeck.com/oembed.json?{urlencode({'url': clean})}",
        ("speakerdeck.com",), fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("speakerdeck", "a fonte devolveu um documento inesperado")
    return _ok(
        "speakerdeck",
        deck_url=clean,
        title=_text(data.get("title"), 300),
        author_name=_text(data.get("author_name"), 200),
        author_url=_text(data.get("author_url"), 300),
        provider_name=_text(data.get("provider_name"), 120),
        width=_int(data.get("width")),
        height=_int(data.get("height")),
        html=_text(data.get("html"), 1000),
    )


# ---------------------------------------------------------------------------
# Papercall


def humint_papercall_cfps_open(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Chamadas abertas para palestras (CFPs) públicas no Papercall — frágil (HTML)."""
    fetcher = _resolve_fetch(fetcher)
    html, error = _fetch_page(
        "papercall", "https://www.papercall.io/cfps", ("www.papercall.io",), fetcher)
    if error is not None:
        return error
    assert html is not None
    cfps = []
    seen: set[str] = set()
    for href, title in _LINK_TEXT_RE.findall(html):
        if "/cfps/" not in href:
            continue
        clean_title = _strip_html(title)
        if not clean_title or href in seen:
            continue
        seen.add(href)
        cfps.append({
            "title": clean_title[:300],
            "url": href if href.startswith("http") else f"https://www.papercall.io{href}",
        })
    return _ok("papercall", cfps=cfps, count=len(cfps))


# ---------------------------------------------------------------------------
# ROR (Research Organization Registry)


_ROR_API = "https://api.ror.org/v2"
_ROR_HOSTS = ("api.ror.org",)


def _ror_organization(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de uma organização do ROR."""
    names = item.get("names") or []
    primary_name = ""
    aliases: list[str] = []
    for name in names:
        if not isinstance(name, dict):
            continue
        value = _text(name.get("value"), 300)
        if not value:
            continue
        if "preferred" in str(name.get("types")) or not primary_name:
            if not primary_name:
                primary_name = value
            else:
                aliases.append(value)
        else:
            aliases.append(value)
    locations = item.get("locations") or []
    country = ""
    for location in locations:
        if isinstance(location, dict):
            geonames = location.get("geonames_details") or {}
            if isinstance(geonames, dict) and geonames.get("country_name"):
                country = _text(geonames.get("country_name"), 120)
                break
    domains = item.get("domains") or []
    links = item.get("links") or []
    external_ids = item.get("external_ids") or {}
    return {
        "id": _text(item.get("id"), 120),
        "name": primary_name,
        "aliases": aliases,
        "types": [_text(t, 60) for t in (item.get("types") or []) if isinstance(t, str)],
        "country": country,
        "domains": [_text(d, 200) for d in domains if isinstance(d, str)],
        "links": [_text(link, 500) for link in links if isinstance(link, str)],
        "status": _text(item.get("status"), 40),
        "established": _int(item.get("established")),
        "external_ids": {key: _text(value.get("preferred") or value.get("all"), 200)
                         for key, value in external_ids.items() if isinstance(value, dict)} if isinstance(external_ids, dict) else {},
    }


def humint_ror_organization_search(
    query: str,
    country: str | None = None,
    org_type: str | None = None,
    page: int = 1,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca organizações por nome (``/v2/organizations?query=``), com filtros por país/tipo e paginação (20/pág.)."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser uma string não vazia")
    if isinstance(page, bool) or not isinstance(page, int) or page < 1:
        raise ValidationError("page deve ser um inteiro a partir de 1")
    fetcher = _resolve_fetch(fetcher)
    params: dict[str, str] = {"query": query.strip(), "page": str(page)}
    if country:
        params["filter"] = f"country.country_code:{country.strip().upper()}"
    if org_type:
        filter_value = params.get("filter", "")
        type_filter = f"types:{org_type.strip().lower()}"
        params["filter"] = f"{filter_value},{type_filter}" if filter_value else type_filter
    data, error = _fetch_json(
        "ror", f"{_ROR_API}/organizations?{urlencode(params)}", _ROR_HOSTS, fetcher)
    if error is not None:
        return error
    organizations = []
    total = 0
    if isinstance(data, dict):
        total = _int(data.get("number_of_results")) or 0
        organizations = [_ror_organization(item) for item in _items(data, "items")]
    return _ok("ror", query=query.strip(), organizations=organizations,
               count=len(organizations), total=total, page=page)


def humint_ror_organization_detail(
    ror_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Uma organização por ID ROR (``/v2/organizations/{id}``): nomes, país, tipos, domínios, links, IDs externos."""
    if not isinstance(ror_id, str) or not ror_id.strip():
        raise ValidationError("ror_id deve ser uma string não vazia")
    clean = ror_id.strip()
    short = clean.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[0-9a-z]{9}", short):
        raise ValidationError("ror_id deve ser um ID ROR (ex.: 02mhbdp94) ou URL https://ror.org/...")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json("ror", f"{_ROR_API}/organizations/{short}", _ROR_HOSTS, fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _error("ror", "a fonte devolveu um documento inesperado")
    return _ok("ror", **_ror_organization(data))


def humint_ror_affiliation_match(
    affiliation: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Casa um texto de afiliação bagunçado com o registro ROR (``?affiliation=``), com score e escolhido."""
    if not isinstance(affiliation, str) or not affiliation.strip():
        raise ValidationError("affiliation deve ser uma string não vazia")
    fetcher = _resolve_fetch(fetcher)
    data, error = _fetch_json(
        "ror",
        f"{_ROR_API}/organizations?{urlencode({'affiliation': affiliation.strip()})}",
        _ROR_HOSTS, fetcher)
    if error is not None:
        return error
    candidates = []
    if isinstance(data, dict):
        chosen = data.get("chosen") or {}
        if isinstance(chosen, dict) and chosen:
            candidates.append({"chosen": True, "score": 1.0, "organization": _ror_organization(chosen)})
        for item in _items(data, "items"):
            candidates.append({"chosen": False, "score": None, "organization": _ror_organization(item)})
    best = candidates[0] if candidates else None
    return _ok(
        "ror",
        affiliation=affiliation.strip(),
        candidates=candidates,
        count=len(candidates),
        best=best.get("organization") if best else None,
        best_score=best.get("score") if best else None,
    )


# ---------------------------------------------------------------------------
# HAL (arquivo aberto francês)


_HAL_API = "https://api.archives-ouvertes.fr/search/hal"
_HAL_HOSTS = ("api.archives-ouvertes.fr",)
_HAL_FIELDS = "docid,halId_s,title_s,authFullName_s,authIdHal_s,producedDate_s,docType_s,abstract_s,uri_s,doiId_s,fileMain_s"


def _hal_document(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de um documento do HAL."""
    authors = item.get("authFullName_s") or []
    return {
        "docid": _text(item.get("docid"), 40),
        "hal_id": _text(item.get("halId_s"), 60),
        "title": _text(item.get("title_s"), 500),
        "authors": [_text(author, 200) for author in authors if isinstance(author, str)],
        "produced_date": _text(item.get("producedDate_s"), 40),
        "doc_type": _text(item.get("docType_s"), 60),
        "abstract": _text(item.get("abstract_s"), 2000),
        "uri": _text(item.get("uri_s"), 500),
        "doi": _text(item.get("doiId_s"), 200),
        "pdf": _text(item.get("fileMain_s"), 500),
    }


def humint_hal_author_search(
    name: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca autores no HAL por nome/idHAL/ORCID, com identificadores e nº de documentos."""
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name deve ser uma string não vazia")
    clean = name.strip()
    fetcher = _resolve_fetch(fetcher)
    query = f'authFullName_s:"{clean}" OR authIdHal_s:{clean} OR orcidId_s:{clean}'
    data, error = _fetch_json(
        "hal",
        f"{_HAL_API}/?{urlencode({'q': query, 'fl': 'authFullName_s,authIdHal_s,orcidId_s', 'rows': '0', 'facet': 'true', 'facet.field': 'authFullName_s', 'wt': 'json'})}",
        _HAL_HOSTS, fetcher)
    if error is not None:
        return error
    authors: list[dict[str, Any]] = []
    if isinstance(data, dict):
        facet_counts = (data.get("facet_counts") or {}).get("facet_fields") or {}
        names = facet_counts.get("authFullName_s") or []
        for i in range(0, len(names) - 1, 2):
            authors.append({"name": _text(names[i], 200), "documents": _int(names[i + 1])})
    return _ok("hal", query=clean, authors=authors, count=len(authors))


def humint_hal_author_documents(
    author: str,
    doc_type: str | None = None,
    year: int | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Documentos de um autor (``authFullName_s``/``authIdHal_s``), com filtros por tipo/ano."""
    if not isinstance(author, str) or not author.strip():
        raise ValidationError("author deve ser uma string não vazia")
    limit = _validate_limit(limit)
    fetcher = _resolve_fetch(fetcher)
    clean = author.strip()
    if re.fullmatch(r"[A-Za-z0-9_-]+", clean) and " " not in clean:
        query = f"authIdHal_s:{clean} OR authFullName_s:\"{clean}\""
    else:
        query = f'authFullName_s:"{clean}"'
    if doc_type:
        query += f" AND docType_s:{doc_type.strip().upper()}"
    if year is not None:
        if isinstance(year, bool) or not isinstance(year, int) or not 1900 <= year <= 2100:
            raise ValidationError("year deve ser um ano entre 1900 e 2100")
        query += f" AND producedDateY_i:{year}"
    data, error = _fetch_json(
        "hal",
        f"{_HAL_API}/?{urlencode({'q': query, 'fl': _HAL_FIELDS, 'rows': str(limit), 'wt': 'json'})}",
        _HAL_HOSTS, fetcher)
    if error is not None:
        return error
    documents = []
    total = 0
    if isinstance(data, dict):
        response = data.get("response") or {}
        total = _int(response.get("numFound")) or 0
        documents = [_hal_document(item) for item in response.get("docs", []) if isinstance(item, dict)]
    return _ok("hal", author=clean, documents=documents, count=len(documents), total=total)


def humint_hal_document_by_id(
    hal_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Um documento por HAL ID ou DOI: título, autores, afiliações, resumo, PDF."""
    if not isinstance(hal_id, str) or not hal_id.strip():
        raise ValidationError("hal_id deve ser uma string não vazia")
    clean = hal_id.strip()
    fetcher = _resolve_fetch(fetcher)
    if clean.lower().startswith("10."):
        query = f"doiId_s:{clean}"
    else:
        query = f"halId_s:{clean}"
    data, error = _fetch_json(
        "hal",
        f"{_HAL_API}/?{urlencode({'q': query, 'fl': _HAL_FIELDS + ',structHasAuthIdHal_fs,instStructName_s', 'rows': '1', 'wt': 'json'})}",
        _HAL_HOSTS, fetcher)
    if error is not None:
        return error
    docs = []
    if isinstance(data, dict):
        docs = (data.get("response") or {}).get("docs") or []
    if not docs or not isinstance(docs[0], dict):
        return _error("hal", "documento não encontrado na fonte")
    document = _hal_document(docs[0])
    affiliations = docs[0].get("instStructName_s") or []
    document["affiliations"] = [_text(aff, 300) for aff in affiliations if isinstance(aff, str)]
    return _ok("hal", **document)


# ---------------------------------------------------------------------------
# URLs públicas offline: The Org, Wellfound, Jusbrasil, CNJ, Reclame Aqui


def humint_theorg_profile_url(kind: str, slug: str) -> dict[str, Any]:
    """**Offline:** monta a URL pública de perfil de empresa/pessoa no The Org."""
    if kind not in ("company", "person"):
        raise ValidationError("kind deve ser 'company' ou 'person'")
    clean = _validate_slug(slug, "slug")
    path = f"org/{clean}" if kind == "company" else f"person/{clean}"
    return _ok("theorg", kind=kind, slug=clean, url=f"https://theorg.com/{path}")


def humint_theorg_org_chart_url(company_slug: str) -> dict[str, Any]:
    """**Offline:** monta a URL do organograma público de uma empresa no The Org."""
    clean = _validate_slug(company_slug, "company_slug")
    return _ok("theorg", company_slug=clean, url=f"https://theorg.com/org/{clean}/org-chart")


def humint_wellfound_company_url(company_slug: str) -> dict[str, Any]:
    """**Offline:** monta a URL pública de uma empresa no Wellfound."""
    clean = _validate_slug(company_slug, "company_slug")
    return _ok("wellfound", company_slug=clean, url=f"https://wellfound.com/company/{clean}")


def humint_jusbrasil_search_url(full_name: str) -> dict[str, Any]:
    """**Offline:** monta a URL de busca pública por nome completo no Jusbrasil — **nunca CPF**."""
    if not isinstance(full_name, str) or not full_name.strip():
        raise ValidationError("full_name deve ser uma string não vazia")
    clean = full_name.strip()
    if _CPF_RE.fullmatch(clean.replace(" ", "")):
        raise ValidationError("CPF não é aceito: a busca é só por nome completo")
    if len(clean) < 3:
        raise ValidationError("full_name deve ter pelo menos 3 caracteres")
    return _ok("jusbrasil", full_name=clean,
               url=f"https://www.jusbrasil.com.br/busca?{urlencode({'q': clean})}")


def humint_cnj_process_url(cnj_number: str) -> dict[str, Any]:
    """**Offline:** monta a URL de consulta pública por número CNJ no portal do CNJ."""
    if not isinstance(cnj_number, str) or not cnj_number.strip():
        raise ValidationError("cnj_number deve ser uma string não vazia")
    clean = cnj_number.strip()
    if not _CNJ_RE.fullmatch(clean):
        raise ValidationError("cnj_number deve estar no formato NNNNNNN-DD.AAAA.J.TR.OOOO")
    digits = re.sub(r"\D", "", clean)
    url = f"https://www.cnj.jus.br/pesquisa-processual/?{urlencode({'numero': clean})}"
    return _ok("jusbrasil", cnj_number=clean, cnj_digits=digits, url=url,
               note="a consulta efetiva depende do tribunal de origem; o portal do CNJ agrega os links")


def humint_reclameaqui_company_url(company_slug: str) -> dict[str, Any]:
    """**Offline:** monta a URL pública de uma empresa no Reclame Aqui."""
    clean = _validate_slug(company_slug, "company_slug")
    return _ok("reclameaqui", company_slug=clean, url=f"https://www.reclameaqui.com.br/empresa/{clean}/")


# ---------------------------------------------------------------------------
# Cruzamento offline entre eventos


def humint_event_actor_overlap(events: list[dict[str, Any]]) -> dict[str, Any]:
    """**Offline:** overlap de palestrantes/organizadores entre eventos (Sessionize + Joind.in + Mobilizon) — quem aparece em mais de um."""
    if not isinstance(events, list) or len(events) < 2:
        raise ValidationError("events deve ser uma lista com pelo menos 2 eventos")
    appearances: dict[str, list[str]] = {}
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dicionário com 'name' e 'actors'")
        name = str(event.get("name") or "").strip()
        actors = event.get("actors") or []
        if not name or not isinstance(actors, list):
            raise ValidationError("cada evento precisa de 'name' e 'actors' (lista)")
        for actor in actors:
            key = str(actor).strip()
            if not key:
                continue
            appearances.setdefault(key, [])
            if name not in appearances[key]:
                appearances[key].append(name)
    overlapping = [
        {"actor": actor, "events": sorted(names), "events_count": len(names)}
        for actor, names in sorted(appearances.items())
        if len(names) > 1
    ]
    overlapping.sort(key=lambda entry: (-entry["events_count"], entry["actor"]))
    return _ok(
        "offline",
        events_count=len(events),
        actors_total=len(appearances),
        overlapping=overlapping,
        overlapping_count=len(overlapping),
    )


__all__ = [
    "SOURCES",
    "humint_sessionize_event_all",
    "humint_sessionize_event_speakers",
    "humint_sessionize_event_sessions",
    "humint_sessionize_event_schedule_grid",
    "humint_sessionize_endpoint_url",
    "humint_sessionize_speaker_profile_url",
    "humint_joindin_events_list",
    "humint_joindin_event_detail",
    "humint_joindin_event_talks",
    "humint_joindin_talk_detail",
    "humint_joindin_talk_comments",
    "humint_joindin_user_talks",
    "humint_joindin_user_events_hosted",
    "humint_mobilizon_events_search",
    "humint_mobilizon_event_detail",
    "humint_mobilizon_groups_search",
    "humint_mobilizon_instances_list",
    "humint_speakerdeck_profile_decks",
    "humint_speakerdeck_deck_oembed",
    "humint_papercall_cfps_open",
    "humint_ror_organization_search",
    "humint_ror_organization_detail",
    "humint_ror_affiliation_match",
    "humint_hal_author_search",
    "humint_hal_author_documents",
    "humint_hal_document_by_id",
    "humint_theorg_profile_url",
    "humint_theorg_org_chart_url",
    "humint_wellfound_company_url",
    "humint_jusbrasil_search_url",
    "humint_cnj_process_url",
    "humint_reclameaqui_company_url",
    "humint_event_actor_overlap",
]
