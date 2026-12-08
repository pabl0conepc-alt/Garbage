"""Conectores OSINT de redes descentralizadas (área 19.11 da expansão OSINT).

Cobre Nostr via nostr.band (API HTTP), Farcaster via Neynar (API REST) e
Lens Protocol v3 (GraphQL). Os relays públicos Nostr (damus, nos.lol,
primal) NÃO estão ligados: falam o protocolo Nostr por WebSocket e a
biblioteca padrão do Python não tem cliente WebSocket — ver ``NOT_LINKED``.
A busca no Nostr já é coberta pelo conector nostr.band.

Limitação LGPD: notas, casts e publicações nessas redes são públicos por
desenho — qualquer pessoa pode lê-los sem conta. Mesmo assim, as contas
são pseudônimas (chave pública, FID ou endereço): nunca vincule um perfil
a uma pessoa identificada sem fonte pública que faça essa ligação, não
cruze com dados restritos e use apenas para investigação lícita, com
finalidade legítima. Nenhuma função aqui publica, reage, segue ou escreve
nada; só leitura de dados públicos. Chaves de API, quando necessárias,
vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout, erro
GraphQL) não levantam exceção: devolvem
``{"source": ..., "ok": False, "error": ...}``, com ``rate_limited`` e
``retry_after`` quando o servidor sinaliza limite de taxa. Entrada local
inválida (consulta vazia, pubkey malformada, FID inválido, limite fora do
intervalo) levanta ``ValidationError``.

Notas de endpoint (confirmadas por busca na web em 2026-12-07):
- nostr.band: API HTTP pública em ``api.nostr.band`` (caminhos ``/v0/...``,
  conforme a API pública do projeto; a página de documentação não pôde
  ser carregada nesta sessão, então os caminhos seguem a documentação
  pública conhecida do serviço e a resposta é interpretada de forma
  tolerante a variações de formato).
- Neynar: ``api.neynar.com``, prefixo ``/v2/farcaster/...``, autenticação
  por cabeçalho ``x-api-key`` (chave grátis, 10M créditos/mês).
- Lens: a API v2 (``api-v2.lens.dev``) foi desativada; a única versão
  suportada é a v3, gateway GraphQL em ``https://api.lens.xyz/graphql``.
  As consultas usam o esquema v3 (``account``, ``accountsAvailable``,
  ``posts``, ``followers``); valores validados são interpolados na
  consulta para não depender do nome exato dos tipos de entrada, e a
  resposta é interpretada de forma tolerante (campo ausente vira ``None``).
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # nostr.band (Nostr)
    "nostrband_search_notes",
    "nostrband_search_profiles",
    "nostrband_trending_notes",
    "nostrband_trending_profiles",
    "nostrband_profile",
    # Neynar (Farcaster)
    "neynar_user_by_username",
    "neynar_user_by_fid",
    "neynar_search_users",
    "neynar_search_casts",
    "neynar_user_casts",
    "neynar_channel_feed",
    "neynar_cast_by_hash",
    # Lens Protocol v3
    "lens_account_by_username",
    "lens_accounts_by_address",
    "lens_account_posts",
    "lens_followers",
]

SOURCES: dict[str, dict[str, Any]] = {
    "nostrband": {
        "name": "nostr.band",
        "url": "https://nostr.band",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "nostrband_search_notes",
            "nostrband_search_profiles",
            "nostrband_trending_notes",
            "nostrband_trending_profiles",
            "nostrband_profile",
        ],
    },
    "neynar": {
        "name": "Neynar (Farcaster)",
        "url": "https://neynar.com",
        "needs_key": True,
        "free_tier": "chave grátis, 10M créditos/mês",
        "functions": [
            "neynar_user_by_username",
            "neynar_user_by_fid",
            "neynar_search_users",
            "neynar_search_casts",
            "neynar_user_casts",
            "neynar_channel_feed",
            "neynar_cast_by_hash",
        ],
    },
    "lens": {
        "name": "Lens Protocol v3",
        "url": "https://lens.xyz",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "lens_account_by_username",
            "lens_accounts_by_address",
            "lens_account_posts",
            "lens_followers",
        ],
    },
}

NOT_LINKED: dict[str, str] = {
    "relays_publicos_nostr": (
        "exige WebSocket, sem cliente na stdlib: os relays damus "
        "(relay.damus.io), nos.lol (relay.nos.lol) e primal "
        "(relay.primal.net) só falam o protocolo Nostr por WebSocket "
        "(wss) e a biblioteca padrão do Python não tem cliente "
        "WebSocket; a busca e o trending no Nostr já são cobertos pelo "
        "conector nostr.band (API HTTP)"
    ),
}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_NOSTRBAND_API = "https://api.nostr.band/v0"
_NOSTRBAND_HOST = ("api.nostr.band",)
_NEYNAR_API = "https://api.neynar.com/v2/farcaster"
_NEYNAR_HOST = ("api.neynar.com",)
_LENS_API = "https://api.lens.xyz/graphql"
_LENS_HOST = ("api.lens.xyz",)

_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_EVM_ADDRESS_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_CAST_HASH_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_FARCASTER_USERNAME_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,64}\Z")
_CHANNEL_ID_RE = re.compile(r"\A[A-Za-z0-9\-]{1,64}\Z")
_LENS_LOCALNAME_RE = re.compile(r"\A[a-z0-9_]{1,64}\Z")

# Bech32 (BIP-173) — só o necessário para decodificar npub (Nostr, NIP-19).
_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {char: index for index, char in enumerate(_BECH32_ALPHABET)}
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _bech32_polymod(values: list[int]) -> int:
    """Polimodo Bech32 (BIP-173)."""
    check = 1
    for value in values:
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(_BECH32_GEN):
            if (top >> index) & 1:
                check ^= generator
    return check


def _bech32_decode(value: str) -> tuple[str, bytes] | None:
    """Decodifica Bech32; ``None`` para formato ou checksum inválido.

    Retorna ``(hrp, payload)`` com o payload convertido de 5 para 8 bits.
    Aceita tudo minúsculo ou tudo maiúsculo (caso misto é inválido).
    """
    if value != value.lower() and value != value.upper():
        return None
    lowered = value.lower()
    if len(lowered) < 8 or len(lowered) > 90:
        return None
    separator = lowered.rfind("1")
    if separator < 1 or separator + 7 > len(lowered):
        return None
    hrp = lowered[:separator]
    data_part = lowered[separator + 1:]
    data = []
    for char in data_part:
        if char not in _BECH32_MAP:
            return None
        data.append(_BECH32_MAP[char])
    hrp_values = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    if _bech32_polymod(hrp_values + data) != 1:
        return None
    bits = 0
    bit_count = 0
    payload = bytearray()
    for value5 in data[:-6]:
        bits = (bits << 5) | value5
        bit_count += 5
        while bit_count >= 8:
            bit_count -= 8
            payload.append((bits >> bit_count) & 0xFF)
    if bit_count >= 5 or ((bits << (8 - bit_count)) & 0xFF):
        return None
    return hrp, bytes(payload)


def _nostr_pubkey(value: Any) -> str:
    """Normaliza pubkey Nostr (hex de 64 ou npub) para hex minúsculo.

    Levanta ``ValidationError`` para qualquer outro formato (inclusive
    ``nprofile`` e NIP-05, que este conector não resolve).
    """
    text = _require_text(value, "pubkey")
    if _HEX64_RE.match(text):
        return text.lower()
    decoded = _bech32_decode(text)
    if decoded is not None:
        hrp, payload = decoded
        if hrp == "npub" and len(payload) == 32:
            return payload.hex()
    raise ValidationError(
        "pubkey Nostr inválida: use hex de 64 caracteres ou npub "
        "(nprofile e NIP-05 não são aceitos)"
    )


# ---------------------------------------------------------------------------
# Auxiliares de entrada e de HTTP
# ---------------------------------------------------------------------------

def _require_text(value: Any, name: str) -> str:
    """Exige texto não vazio; levanta ``ValidationError`` caso contrário."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser um texto não vazio")
    return value.strip()


def _require_limit(limit: Any, name: str = "limit", low: int = 1, high: int = 100) -> int:
    """Exige inteiro dentro do intervalo; levanta ``ValidationError``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not low <= limit <= high:
        raise ValidationError(f"{name} deve ser um inteiro entre {low} e {high}")
    return limit


def _require_fid(value: Any) -> int:
    """Exige FID Farcaster (inteiro positivo); levanta ``ValidationError``."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError("fid deve ser um inteiro positivo")
    return value


def _api_key(env_name: str) -> str | None:
    """Lê chave de API do ambiente; ``None`` quando ausente."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _header(headers: dict[str, str], name: str) -> str | None:
    """Busca cabeçalho sem diferenciar maiúsculas/minúsculas."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _rate_info(result: FetchResult) -> dict[str, Any]:
    """Extrai informações de rate limit dos cabeçalhos da resposta."""
    remaining = _header(result.headers, "x-ratelimit-remaining")
    reset = _header(result.headers, "x-ratelimit-reset")
    retry_after = _header(result.headers, "retry-after")
    return {
        "remaining": remaining,
        "reset": reset,
        "retry_after": retry_after,
    }


def _ok(source: str, rate: dict[str, Any] | None = None, **data: Any) -> dict[str, Any]:
    """Monta retorno de sucesso: ``source`` + ``ok`` + dados + rate limit."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": None}
    return out


def _fail(source: str, error: str, rate: dict[str, Any] | None = None,
          status: int | None = None, rate_limited: bool = False,
          retry_after: str | None = None) -> dict[str, Any]:
    """Monta retorno de erro remoto: ``ok`` falso, sem levantar exceção."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        out["status"] = status
    out["rate_limited"] = rate_limited
    out["retry_after"] = retry_after
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": retry_after}
    return out


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET/POST JSON via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(dados, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    HTTP 404 devolve ``(None, None)`` com marcador: o chamador decide se
    404 significa "não encontrado" (``found: False``) ou erro.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    if body is not None:
        request_headers.setdefault("Content-Type", "application/json")
    try:
        result = FETCH(
            url,
            method=method,
            headers=request_headers,
            body=body,
            allowed_hosts=hosts,
            timeout=20.0,
        )
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    rate = _rate_info(result)
    retry_after = _header(result.headers, "retry-after")
    if result.status == 404:
        return None, {"_not_found": True, "rate_limit": rate}
    if result.status == 429:
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429); tente novamente após o intervalo informado",
            rate=rate, status=429, rate_limited=True, retry_after=retry_after,
        )
    if result.status in (401, 403):
        return None, _fail(
            source, f"{source} recusou a requisição (HTTP {result.status}); verifique a chave de API",
            rate=rate, status=result.status,
        )
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, f"{source} retornou JSON inválido", rate=rate)


def _missing_key(source: str, env_name: str) -> dict[str, Any]:
    """Retorno de erro quando a chave de API não está configurada."""
    return _fail(
        source,
        f"chave de API não configurada: defina a variável de ambiente {env_name}",
    )


def _as_int(value: Any) -> int | None:
    """Converte int/str numérico para int; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _as_text(value: Any) -> str | None:
    """Converte valor para texto (ou ``None`` quando ausente)."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _as_list(data: Any, *keys: str) -> list[Any]:
    """Extrai lista da resposta: o próprio corpo ou um dos campos ``keys``."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def _unwrap(data: Any, key: str) -> Any:
    """Lê ``data[key]`` ou ``data["result"][key]`` (Neynar varia o envelope)."""
    if not isinstance(data, dict):
        return None
    if key in data:
        return data.get(key)
    result = data.get("result")
    if isinstance(result, dict):
        return result.get(key)
    return None


# ---------------------------------------------------------------------------
# nostr.band (Nostr — busca e trending por API HTTP, sem chave)
# ---------------------------------------------------------------------------

def _nostr_event(item: Any) -> dict[str, Any] | None:
    """Normaliza um evento Nostr (nota) para os campos de interesse."""
    if not isinstance(item, dict):
        return None
    event = item.get("event") if isinstance(item.get("event"), dict) else item
    tags = event.get("tags") if isinstance(event.get("tags"), list) else []
    hashtags = [tag[1] for tag in tags
                if isinstance(tag, list) and len(tag) >= 2 and tag[0] == "t"]
    stats = item.get("stats") if isinstance(item.get("stats"), dict) else {}
    return {
        "id": _as_text(event.get("id")),
        "pubkey": _as_text(event.get("pubkey")),
        "created_at": _as_int(event.get("created_at")),
        "kind": _as_int(event.get("kind")),
        "content": _as_text(event.get("content")),
        "hashtags": hashtags,
        "reactions": _as_int(stats.get("reactions")),
        "replies": _as_int(stats.get("replies")),
        "reposts": _as_int(stats.get("reposts")),
        "zaps": _as_int(stats.get("zaps")),
    }


def _nostr_profile(item: Any) -> dict[str, Any] | None:
    """Normaliza um perfil Nostr (kind 0) para os campos de interesse.

    O conteúdo do perfil pode vir como objeto ou como string JSON dentro
    de ``content`` (formato do evento kind 0).
    """
    if not isinstance(item, dict):
        return None
    profile = item.get("profile") if isinstance(item.get("profile"), dict) else item
    content = profile.get("content")
    if isinstance(content, str):
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                merged = dict(parsed)
                merged.setdefault("pubkey", profile.get("pubkey"))
                profile = merged
        except json.JSONDecodeError:
            pass
    stats = item.get("stats") if isinstance(item.get("stats"), dict) else {}
    stats = stats or (profile.get("stats") if isinstance(profile.get("stats"), dict) else {})
    return {
        "pubkey": _as_text(profile.get("pubkey")),
        "name": _as_text(profile.get("name")),
        "display_name": _as_text(profile.get("display_name") or profile.get("displayName")),
        "about": _as_text(profile.get("about")),
        "picture": _as_text(profile.get("picture")),
        "banner": _as_text(profile.get("banner")),
        "nip05": _as_text(profile.get("nip05")),
        "website": _as_text(profile.get("website")),
        "followers": _as_int(stats.get("followers_count") or stats.get("followers")),
        "following": _as_int(stats.get("following_count") or stats.get("following")),
    }


def nostrband_search_notes(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca de texto integral em notas do Nostr (nostr.band, sem chave).

    Retorna até ``limit`` notas (1..100) com autor, data, texto, hashtags
    e contagens de engajamento. Levanta ``ValidationError`` para consulta
    vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    url = (f"{_NOSTRBAND_API}/search?type=notes&query={quote(text)}"
           f"&limit={limit}")
    data, err = _fetch_json("nostrband", url, _NOSTRBAND_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("nostrband", query=text, notes=[])
        return err
    notes = [parsed for parsed in (_nostr_event(item) for item in _as_list(data, "notes", "events", "results"))
             if parsed is not None]
    return _ok("nostrband", query=text, notes=notes)


def nostrband_search_profiles(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca de perfis no Nostr por nome, NIP-05 ou texto (nostr.band, sem chave).

    Retorna até ``limit`` perfis (1..100). Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    url = (f"{_NOSTRBAND_API}/search?type=profiles&query={quote(text)}"
           f"&limit={limit}")
    data, err = _fetch_json("nostrband", url, _NOSTRBAND_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("nostrband", query=text, profiles=[])
        return err
    profiles = [parsed for parsed in (_nostr_profile(item) for item in _as_list(data, "profiles", "results"))
                if parsed is not None]
    return _ok("nostrband", query=text, profiles=profiles)


def nostrband_trending_notes(limit: int = 10) -> dict[str, Any]:
    """Notas em alta no Nostr (nostr.band, sem chave).

    Retorna até ``limit`` notas (1..100) ranqueadas por engajamento.
    Levanta ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "nostrband", f"{_NOSTRBAND_API}/trending/notes?limit={limit}", _NOSTRBAND_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nostrband", notes=[])
        return err
    notes = [parsed for parsed in (_nostr_event(item) for item in _as_list(data, "notes", "events"))
             if parsed is not None]
    return _ok("nostrband", notes=notes)


def nostrband_trending_profiles(limit: int = 10) -> dict[str, Any]:
    """Perfis em alta no Nostr (nostr.band, sem chave).

    Retorna até ``limit`` perfis (1..100). Levanta ``ValidationError``
    para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "nostrband", f"{_NOSTRBAND_API}/trending/profiles?limit={limit}", _NOSTRBAND_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nostrband", profiles=[])
        return err
    profiles = [parsed for parsed in (_nostr_profile(item) for item in _as_list(data, "profiles"))
                if parsed is not None]
    return _ok("nostrband", profiles=profiles)


def nostrband_profile(pubkey: str) -> dict[str, Any]:
    """Perfil Nostr por pubkey (nostr.band, sem chave).

    ``pubkey`` aceita hex de 64 caracteres ou npub. Retorna ``found``
    falso quando o perfil não existe (HTTP 404). Levanta
    ``ValidationError`` para pubkey malformada.
    """
    key = _nostr_pubkey(pubkey)
    data, err = _fetch_json(
        "nostrband", f"{_NOSTRBAND_API}/profile/{key}", _NOSTRBAND_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nostrband", pubkey=key, found=False)
        return err
    profile = _nostr_profile(data)
    if profile is None or not profile.get("pubkey"):
        return _ok("nostrband", pubkey=key, found=False)
    return _ok("nostrband", pubkey=key, found=True, profile=profile)


# ---------------------------------------------------------------------------
# Neynar (Farcaster — casts, usuários e canais, chave grátis)
# ---------------------------------------------------------------------------

def _neynar_headers() -> dict[str, str] | None:
    """Cabeçalho de autenticação do Neynar; ``None`` quando sem chave."""
    key = _api_key("NEYNAR_API_KEY")
    if key is None:
        return None
    return {"x-api-key": key}


def _neynar_user(raw: Any) -> dict[str, Any] | None:
    """Normaliza um usuário Farcaster para os campos de interesse."""
    if not isinstance(raw, dict):
        return None
    profile = raw.get("profile") if isinstance(raw.get("profile"), dict) else {}
    bio = profile.get("bio")
    bio_text = None
    if isinstance(bio, dict):
        bio_text = _as_text(bio.get("text"))
    elif isinstance(bio, str):
        bio_text = bio
    return {
        "fid": _as_int(raw.get("fid")),
        "username": _as_text(raw.get("username")),
        "display_name": _as_text(raw.get("display_name")),
        "bio": bio_text,
        "pfp_url": _as_text(raw.get("pfp_url")),
        "custody_address": _as_text(raw.get("custody_address")),
        "follower_count": _as_int(raw.get("follower_count")),
        "following_count": _as_int(raw.get("following_count")),
        "verifications": list(raw.get("verifications") or [])
        if isinstance(raw.get("verifications"), list) else [],
        "active_status": _as_text(raw.get("active_status")),
        "power_badge": raw.get("power_badge") if isinstance(raw.get("power_badge"), bool) else None,
    }


def _neynar_cast(raw: Any) -> dict[str, Any] | None:
    """Normaliza um cast Farcaster para os campos de interesse."""
    if not isinstance(raw, dict):
        return None
    author = raw.get("author") if isinstance(raw.get("author"), dict) else {}
    reactions = raw.get("reactions") if isinstance(raw.get("reactions"), dict) else {}
    replies = raw.get("replies") if isinstance(raw.get("replies"), dict) else {}
    channel = raw.get("channel") if isinstance(raw.get("channel"), dict) else {}
    embeds = raw.get("embeds") if isinstance(raw.get("embeds"), list) else []
    return {
        "hash": _as_text(raw.get("hash")),
        "text": _as_text(raw.get("text")),
        "timestamp": _as_text(raw.get("timestamp")),
        "author_fid": _as_int(author.get("fid")),
        "author_username": _as_text(author.get("username")),
        "author_display_name": _as_text(author.get("display_name")),
        "channel_id": _as_text(channel.get("id")),
        "likes": _as_int(reactions.get("likes_count")),
        "recasts": _as_int(reactions.get("recasts_count")),
        "replies": _as_int(replies.get("count")),
        "embeds": len(embeds),
        "url": _as_text(raw.get("url")) or _as_text(raw.get("warpcast_url")),
    }


def _neynar_get(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """GET autenticado na API Neynar; ``None`` de erro quando sem chave."""
    headers = _neynar_headers()
    if headers is None:
        return None, _missing_key("neynar", "NEYNAR_API_KEY")
    return _fetch_json("neynar", f"{_NEYNAR_API}{path}", _NEYNAR_HOST, headers=headers)


def neynar_user_by_username(username: str) -> dict[str, Any]:
    """Usuário Farcaster por nome (Neynar, chave grátis).

    Aceita nome de usuário ou ENS (ex.: ``vitalik.eth``); o ``@`` inicial
    é opcional. Retorna ``found`` falso quando não existe (HTTP 404).
    Levanta ``ValidationError`` para nome vazio ou fora do formato.
    """
    name = _require_text(username, "username").lstrip("@")
    if not _FARCASTER_USERNAME_RE.match(name):
        raise ValidationError(f"nome de usuário Farcaster inválido: {name}")
    data, err = _neynar_get(f"/user/by_username?username={quote(name)}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", username=name, found=False)
        return err
    user = _neynar_user(_unwrap(data, "user"))
    if user is None or user.get("fid") is None:
        return _ok("neynar", username=name, found=False)
    return _ok("neynar", username=name, found=True, user=user)


def neynar_user_by_fid(fid: int) -> dict[str, Any]:
    """Usuário Farcaster por FID (Neynar, chave grátis).

    Retorna ``found`` falso quando o FID não existe. Levanta
    ``ValidationError`` para FID inválido.
    """
    fid = _require_fid(fid)
    data, err = _neynar_get(f"/user/bulk?fids={fid}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", fid=fid, found=False)
        return err
    users = _unwrap(data, "users") or []
    user = _neynar_user(users[0]) if isinstance(users, list) and users else None
    if user is None or user.get("fid") is None:
        return _ok("neynar", fid=fid, found=False)
    return _ok("neynar", fid=fid, found=True, user=user)


def neynar_search_users(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca de usuários no Farcaster por nome (Neynar, chave grátis).

    Retorna até ``limit`` usuários (1..100). Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _neynar_get(f"/user/search?q={quote(text)}&limit={limit}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", query=text, users=[])
        return err
    users = [parsed for parsed in (_neynar_user(item) for item in _unwrap(data, "users") or [])
             if parsed is not None]
    return _ok("neynar", query=text, users=users)


def neynar_search_casts(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca de texto integral em casts do Farcaster (Neynar, chave grátis).

    Retorna até ``limit`` casts (1..100). Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _neynar_get(f"/cast/search?q={quote(text)}&limit={limit}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", query=text, casts=[])
        return err
    casts = [parsed for parsed in (_neynar_cast(item) for item in _unwrap(data, "casts") or [])
             if parsed is not None]
    return _ok("neynar", query=text, casts=casts)


def neynar_user_casts(fid: int, limit: int = 10) -> dict[str, Any]:
    """Casts de um usuário Farcaster (Neynar, chave grátis).

    Retorna até ``limit`` casts (1..100), mais recentes primeiro. Levanta
    ``ValidationError`` para FID inválido ou limite fora de 1..100.
    """
    fid = _require_fid(fid)
    limit = _require_limit(limit)
    data, err = _neynar_get(f"/feed/user/casts?fid={fid}&limit={limit}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", fid=fid, casts=[])
        return err
    casts = [parsed for parsed in (_neynar_cast(item) for item in _unwrap(data, "casts") or [])
             if parsed is not None]
    return _ok("neynar", fid=fid, casts=casts)


def neynar_channel_feed(channel_id: str, limit: int = 10) -> dict[str, Any]:
    """Feed de um canal Farcaster (Neynar, chave grátis).

    Retorna até ``limit`` casts recentes do canal (1..100), com reposts.
    Levanta ``ValidationError`` para canal vazio ou limite fora de 1..100.
    """
    channel = _require_text(channel_id, "channel_id")
    if not _CHANNEL_ID_RE.match(channel):
        raise ValidationError(f"id de canal Farcaster inválido: {channel}")
    limit = _require_limit(limit)
    data, err = _neynar_get(
        f"/feed/channels?channel_ids={quote(channel)}&with_recasts=true&limit={limit}"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", channel_id=channel, casts=[])
        return err
    casts = [parsed for parsed in (_neynar_cast(item) for item in _unwrap(data, "casts") or [])
             if parsed is not None]
    return _ok("neynar", channel_id=channel, casts=casts)


def neynar_cast_by_hash(cast_hash: str) -> dict[str, Any]:
    """Um cast Farcaster pelo hash (Neynar, chave grátis).

    O hash tem 20 bytes (``0x`` + 40 hex). Retorna ``found`` falso quando
    o cast não existe (HTTP 404). Levanta ``ValidationError`` para hash
    fora do formato.
    """
    value = _require_text(cast_hash, "cast_hash")
    if not _CAST_HASH_RE.match(value):
        raise ValidationError("hash de cast deve ser 0x + 40 caracteres hexadecimais")
    data, err = _neynar_get(f"/cast?type=hash&identifier={quote(value)}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("neynar", cast_hash=value, found=False)
        return err
    cast = _neynar_cast(_unwrap(data, "cast"))
    if cast is None or not cast.get("hash"):
        return _ok("neynar", cast_hash=value, found=False)
    return _ok("neynar", cast_hash=value, found=True, cast=cast)


# ---------------------------------------------------------------------------
# Lens Protocol v3 (GraphQL, sem chave)
# ---------------------------------------------------------------------------

def _lens_query(query: str) -> tuple[Any | None, dict[str, Any] | None]:
    """POST GraphQL na API Lens v3; erro remoto ou GraphQL vira dict.

    Retorna ``(data, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    Erros GraphQL (campo ``errors``) viram ``ok: False`` com a mensagem
    do servidor, sem levantar exceção.
    """
    body = json.dumps({"query": query}).encode("utf-8")
    data, err = _fetch_json("lens", _LENS_API, _LENS_HOST, method="POST", body=body)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("lens", "recurso não encontrado na API Lens (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict):
        return None, _fail("lens", "resposta inesperada da API Lens")
    errors = data.get("errors")
    if isinstance(errors, list) and errors:
        first = errors[0] if isinstance(errors[0], dict) else {}
        message = first.get("message") or "erro GraphQL da API Lens"
        return None, _fail("lens", f"API Lens respondeu: {message}")
    return data.get("data"), None


def _lens_account(raw: Any) -> dict[str, Any] | None:
    """Normaliza uma conta Lens v3 para os campos de interesse."""
    if not isinstance(raw, dict):
        return None
    username = raw.get("username") if isinstance(raw.get("username"), dict) else {}
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    picture = metadata.get("picture")
    if isinstance(picture, dict):
        picture = picture.get("url") or picture.get("original", {}).get("url") \
            if isinstance(picture.get("original"), dict) else picture.get("url")
    return {
        "address": _as_text(raw.get("address")),
        "username": _as_text(username.get("localName")),
        "full_handle": _as_text(username.get("value")),
        "name": _as_text(metadata.get("name")),
        "bio": _as_text(metadata.get("bio")),
        "picture": _as_text(picture),
        "created_at": _as_text(raw.get("createdAt")),
    }


def _lens_post(raw: Any) -> dict[str, Any] | None:
    """Normaliza uma publicação Lens v3 para os campos de interesse."""
    if not isinstance(raw, dict):
        return None
    author = raw.get("author") if isinstance(raw.get("author"), dict) else {}
    author_username = author.get("username") if isinstance(author.get("username"), dict) else {}
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    stats = raw.get("stats") if isinstance(raw.get("stats"), dict) else {}
    return {
        "id": _as_text(raw.get("id")),
        "author_address": _as_text(author.get("address")),
        "author_username": _as_text(author_username.get("localName")),
        "content": _as_text(metadata.get("content")),
        "timestamp": _as_text(raw.get("timestamp")),
        "reactions": _as_int(stats.get("reactions")),
        "comments": _as_int(stats.get("comments")),
        "reposts": _as_int(stats.get("reposts")),
        "quotes": _as_int(stats.get("quotes")),
        "bookmarks": _as_int(stats.get("bookmarks")),
        "collects": _as_int(stats.get("collects")),
    }


def _require_lens_username(value: Any) -> str:
    """Normaliza nome local Lens (sem ``@`` e sem sufixo ``.lens``).

    Levanta ``ValidationError`` fora do formato (minúsculas, dígitos e
    ``_``, 1..64 caracteres).
    """
    name = _require_text(value, "username").lstrip("@").lower()
    if name.endswith(".lens"):
        name = name[:-5]
    if not _LENS_LOCALNAME_RE.match(name):
        raise ValidationError(f"nome de usuário Lens inválido: {name}")
    return name


def _require_evm_address(value: Any) -> str:
    """Exige endereço EVM (``0x`` + 40 hex); levanta ``ValidationError``."""
    address = _require_text(value, "address")
    if not _EVM_ADDRESS_RE.match(address):
        raise ValidationError(f"endereço EVM inválido: {address}")
    return address


def lens_account_by_username(username: str) -> dict[str, Any]:
    """Conta Lens por nome de usuário (API Lens v3, sem chave).

    Retorna ``found`` falso quando a conta não existe. Levanta
    ``ValidationError`` para nome fora do formato.
    """
    name = _require_lens_username(username)
    query = (
        'query { account(request: { username: { localName: "%s" } }) {'
        " address username { localName value }"
        " metadata { name bio picture } createdAt } }" % name
    )
    data, err = _lens_query(query)
    if err is not None:
        return err
    account = _lens_account(data.get("account") if isinstance(data, dict) else None)
    if account is None or not account.get("address"):
        return _ok("lens", username=name, found=False)
    return _ok("lens", username=name, found=True, account=account)


def lens_accounts_by_address(address: str) -> dict[str, Any]:
    """Contas Lens de um endereço de carteira (API Lens v3, sem chave).

    Lista as contas possuídas e gerenciadas pelo endereço. Retorna lista
    vazia quando o endereço não tem conta Lens. Levanta
    ``ValidationError`` para endereço EVM inválido.
    """
    value = _require_evm_address(address)
    query = (
        'query { accountsAvailable(request: { managedBy: "%s", includeOwned: true }) {'
        " items { ... on AccountOwned { account { address username { localName value }"
        " metadata { name bio picture } createdAt } }"
        " ... on AccountManaged { account { address username { localName value }"
        " metadata { name bio picture } createdAt } } } } }" % value
    )
    data, err = _lens_query(query)
    if err is not None:
        return err
    items = data.get("accountsAvailable", {}).get("items") \
        if isinstance(data, dict) and isinstance(data.get("accountsAvailable"), dict) else []
    accounts = []
    if isinstance(items, list):
        for entry in items:
            if not isinstance(entry, dict):
                continue
            parsed = _lens_account(entry.get("account"))
            if parsed is not None and parsed.get("address"):
                accounts.append(parsed)
    return _ok("lens", address=value, accounts=accounts)


def lens_account_posts(address: str, limit: int = 10) -> dict[str, Any]:
    """Publicações de uma conta Lens (API Lens v3, sem chave).

    Retorna até ``limit`` publicações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora
    de 1..100.
    """
    value = _require_evm_address(address)
    limit = _require_limit(limit)
    query = (
        'query { posts(request: { filter: { authors: ["%s"] }, pageSize: %d }) {'
        " items { ... on Post { id timestamp author { address username { localName value } }"
        " metadata { ... on TextOnlyMetadata { content } } "
        " stats { reactions comments reposts quotes bookmarks collects } } }"
        " pageInfo { next } } }" % (value, limit)
    )
    data, err = _lens_query(query)
    if err is not None:
        return err
    posts = data.get("posts", {}) if isinstance(data, dict) else {}
    items = posts.get("items") if isinstance(posts, dict) else None
    parsed_posts = [parsed for parsed in (_lens_post(item) for item in items or [])
                    if parsed is not None]
    return _ok("lens", address=value, posts=parsed_posts)


def lens_followers(address: str, limit: int = 10) -> dict[str, Any]:
    """Seguidores de uma conta Lens (API Lens v3, sem chave).

    Retorna até ``limit`` seguidores (1..100). Levanta
    ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value = _require_evm_address(address)
    limit = _require_limit(limit)
    query = (
        'query { followers(request: { account: "%s", pageSize: %d }) {'
        " items { follower { address username { localName value }"
        " metadata { name bio picture } } } pageInfo { next } } }" % (value, limit)
    )
    data, err = _lens_query(query)
    if err is not None:
        return err
    followers = data.get("followers", {}) if isinstance(data, dict) else {}
    items = followers.get("items") if isinstance(followers, dict) else None
    parsed = []
    if isinstance(items, list):
        for entry in items:
            if not isinstance(entry, dict):
                continue
            account = _lens_account(entry.get("follower"))
            if account is not None and account.get("address"):
                parsed.append(account)
    return _ok("lens", address=value, followers=parsed)
