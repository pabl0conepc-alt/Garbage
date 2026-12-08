"""Conectores OSINT de imagens e vídeo (área 19.16 da segunda onda).

Cobre busca reversa de imagem especializada em anime e arte japonesa:
trace.moe (screenshot de anime -> anime, episódio e minuto exato),
SauceNAO (arte/ilustração -> origem: Pixiv, Danbooru, Twitter, mangá),
IQDB (reversa de imagem em imageboards de anime) e Ascii2D (reversa de
imagem de arte japonesa, só HTML).

Limitação LGPD: busca reversa só sobre imagens que o operador já possui
e tem finalidade legítima para investigar (por exemplo, verificar a
origem de uma arte ou identificar um anime a partir de um screenshot).
Nada de busca facial de pessoas: estes serviços indexam anime e arte,
não são ferramentas de identificação de pessoas, e nenhuma função aqui
deve ser usada para tentar identificar alguém numa foto. Não envie
imagens de terceiros sem base legal e não cruze os resultados com dados
restritos. Chaves de API, quando necessárias, vêm de variáveis de
ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout, HTML
com layout irreconhecível) não levantam exceção: devolvem
``{"source": ..., "ok": False, "error": ...}``, com ``rate_limited`` e
``retry_after`` quando o servidor sinaliza limite de taxa. Entrada local
inválida (URL de imagem malformada, limite fora do intervalo, bytes
vazios) levanta ``ValidationError``.

Notas de verificação (2026-12-07):
- trace.moe: endpoint ``GET https://api.trace.moe/search?url=...``
  confirmado na documentação oficial (soruly.github.io/trace.moe-api).
  Upload via ``POST`` multipart no mesmo caminho, campo ``image``.
- SauceNAO: endpoint ``saucenao.com/search.php`` com ``output_type=2``
  conforme o relatório; a página de documentação não pôde ser
  reconferida ao vivo neste ambiente (domínio bloqueado pelo fetch),
  então os códigos de status negativos seguem a documentação pública
  conhecida da API.
- IQDB: ainda online em nov/2026, aceita URL ou upload (JPEG/PNG/GIF
  até 8 MB), sem chave. Não há API JSON: a busca é um ``POST``
  multipart em ``https://iqdb.org/`` e os resultados vêm em HTML. Os
  ids dos serviços (1 Danbooru, 2 Konachan, 3 yande.re, 4 Gelbooru,
  5 Sankaku Channel, 6 e-shuushuu, 11 Zerochan, 13 Anime-Pictures)
  seguem o mapeamento do parser iqdb-tagger e não foram reconferidos
  ao vivo.
- Ascii2D: não há API JSON, só HTML. A busca é um ``GET`` em
  ``https://ascii2d.net/search/url/<url-da-imagem>`` e os resultados
  são extraídos dos blocos ``item-box`` da página. O parser é mínimo
  e propositalmente frágil: se o layout mudar, a função devolve
  ``ok`` falso com erro explícito em vez de resultados silenciosamente
  vazios.
"""

from __future__ import annotations

import html as html_lib
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "tracemoe_search",
    "tracemoe_search_upload",
    "saucenao_search",
    "iqdb_search",
    "ascii2d_search",
]

SOURCES: dict[str, dict[str, Any]] = {
    "tracemoe": {
        "name": "trace.moe",
        "url": "https://trace.moe",
        "needs_key": False,
        "free_tier": "100 buscas/dia por IP, sem chave",
        "functions": ["tracemoe_search", "tracemoe_search_upload"],
    },
    "saucenao": {
        "name": "SauceNAO",
        "url": "https://saucenao.com",
        "needs_key": True,
        "free_tier": "chave grátis; 100 buscas/dia (4/30s)",
        "functions": ["saucenao_search"],
    },
    "iqdb": {
        "name": "IQDB",
        "url": "https://iqdb.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["iqdb_search"],
    },
    "ascii2d": {
        "name": "Ascii2D",
        "url": "https://ascii2d.net",
        "needs_key": False,
        "free_tier": "grátis, sem chave (só HTML)",
        "functions": ["ascii2d_search"],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_TRACEMOE_API = "https://api.trace.moe"
_TRACEMOE_HOST = ("api.trace.moe",)
_SAUCENAO_API = "https://saucenao.com/search.php"
_SAUCENAO_HOST = ("saucenao.com",)
_IQDB_API = "https://iqdb.org/"
_IQDB_HOST = ("iqdb.org",)
_ASCII2D_API = "https://ascii2d.net/search/url"
_ASCII2D_HOST = ("ascii2d.net",)

# Limite local de upload do trace.moe (a API rejeita imagens acima de 10 MB).
_MAX_UPLOAD_BYTES = 10 * 1024 * 1024
# Serviços do IQDB (campo service[] do formulário; ids segundo o iqdb-tagger).
_IQDB_SERVICES = ("1", "2", "3", "4", "5", "6", "11", "13")
_IQDB_BOARDS = ("danbooru", "konachan", "yande.re", "gelbooru", "sankaku",
                "e-shuushuu", "zerochan", "anime-pictures")
# Códigos de erro da SauceNAO (header.status < 0).
_SAUCENAO_ERRORS = {
    -1: "usuário desconhecido (chave de API inválida)",
    -2: "chave de API ausente ou inválida",
    -3: "arquivo inválido",
    -4: "limite diário atingido (100 buscas/dia)",
    -5: "limite de curto prazo atingido (4 buscas/30s)",
    -6: "imagem inválida ou sem conteúdo detectável",
}

# Regex do parse mínimo de HTML (IQDB e Ascii2D).
_IQDB_ROW_RE = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S | re.I)
_IQDB_SIM_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%\s*similar", re.I)
_IQDB_LINK_RE = re.compile(r'<a\s[^>]*href="(https?://[^"]+)"', re.I)
_IQDB_IMG_RE = re.compile(r'<img\s[^>]*src="([^"]+)"', re.I)
_ASCII2D_TITLE_RE = re.compile(
    r"<h6>\s*<a\s[^>]*href=\"([^\"]+)\"[^>]*>(.*?)</a>\s*</h6>", re.S | re.I
)
_ASCII2D_SMALL_RE = re.compile(r"<small>(.*?)</small>", re.S | re.I)
_ASCII2D_LINK_RE = re.compile(r'<a\s[^>]*href="(https?://[^"]+)"', re.I)
_ASCII2D_IMG_RE = re.compile(r'<img\s[^>]*src="([^"]+)"', re.I)
_TAG_RE = re.compile(r"<[^>]+>")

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


def _require_image_url(value: Any) -> str:
    """Exige URL http(s) de imagem; levanta ``ValidationError`` caso contrário."""
    url = _require_text(value, "image_url")
    if len(url) > 2048:
        raise ValidationError("image_url muito longa (máximo 2048 caracteres)")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError("image_url deve ser uma URL http(s) válida")
    return url


def _require_image_bytes(value: Any) -> bytes:
    """Exige bytes não vazios de imagem (até 10 MB); levanta ``ValidationError``."""
    if not isinstance(value, (bytes, bytearray)) or not value:
        raise ValidationError("image_bytes deve ser bytes não vazios com a imagem")
    data = bytes(value)
    if len(data) > _MAX_UPLOAD_BYTES:
        raise ValidationError(
            "imagem maior que 10 MB; o trace.moe rejeita arquivos acima desse tamanho"
        )
    return data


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
    timeout: float = 30.0,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET/POST JSON via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(dados, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    HTTP 404 devolve ``(None, None)`` com marcador: o chamador decide se
    404 significa "não encontrado" (``found: False``) ou erro.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        result = FETCH(
            url,
            method=method,
            headers=request_headers,
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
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


def _fetch_html(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
    timeout: float = 30.0,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET/POST de HTML via FETCH; erro remoto vira dict, nunca exceção.

    Para fontes sem API JSON (IQDB, Ascii2D). Retorna ``(texto, None)`` ou
    ``(None, erro)``; HTTP 404 devolve o marcador ``_not_found`` como
    :func:`_fetch_json`.
    """
    request_headers = {"Accept": "text/html,application/xhtml+xml"}
    if headers:
        request_headers.update(headers)
    try:
        result = FETCH(
            url,
            method=method,
            headers=request_headers,
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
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
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    return result.body.decode("utf-8", errors="replace"), None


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


def _as_float(value: Any) -> float | None:
    """Converte int/float/str numérico para float; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _format_timestamp(seconds: Any) -> str | None:
    """Formata segundos como ``MM:SS`` (ou ``HH:MM:SS`` acima de 1 hora)."""
    value = _as_float(seconds)
    if value is None or value < 0:
        return None
    total = int(value)
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _clean_html_text(fragment: str) -> str:
    """Remove tags HTML, decodifica entidades e colapsa espaços em branco."""
    text = _TAG_RE.sub(" ", fragment)
    text = html_lib.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


# ---------------------------------------------------------------------------
# Corpo multipart/form-data (só stdlib)
# ---------------------------------------------------------------------------

_BOUNDARY = "----garbage-intel-media-boundary"


def _multipart_body(
    fields: list[tuple[str, str]],
    files: list[tuple[str, str, bytes, str]] | None = None,
) -> tuple[bytes, str]:
    """Monta corpo multipart/form-data e o Content-Type correspondente.

    ``fields`` são pares (nome, valor) de texto; ``files`` são tuplas
    (nome-do-campo, nome-do-arquivo, bytes, content-type).
    """
    parts: list[bytes] = []
    for name, value in fields:
        parts.append(f"--{_BOUNDARY}\r\n".encode("ascii"))
        parts.append(
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("ascii")
        )
        parts.append(value.encode("utf-8") + b"\r\n")
    for name, filename, data, content_type in files or []:
        parts.append(f"--{_BOUNDARY}\r\n".encode("ascii"))
        parts.append(
            f'Content-Disposition: form-data; name="{name}"; '
            f'filename="{filename}"\r\n'.encode("ascii")
        )
        parts.append(f"Content-Type: {content_type}\r\n\r\n".encode("ascii"))
        parts.append(data + b"\r\n")
    parts.append(f"--{_BOUNDARY}--\r\n".encode("ascii"))
    return b"".join(parts), f"multipart/form-data; boundary={_BOUNDARY}"


def _image_content_type(filename: str) -> str:
    """Content-Type da imagem pelo sufixo do nome do arquivo."""
    lowered = filename.lower()
    if lowered.endswith(".png"):
        return "image/png"
    if lowered.endswith(".gif"):
        return "image/gif"
    if lowered.endswith(".webp"):
        return "image/webp"
    return "image/jpeg"


# ---------------------------------------------------------------------------
# trace.moe — screenshot de anime -> anime, episódio e minuto exato
# ---------------------------------------------------------------------------

def _tracemoe_parse(data: Any) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    """Normaliza a resposta do trace.moe; erro vira dict, nunca exceção."""
    if not isinstance(data, dict):
        return None, _fail("tracemoe", "resposta inesperada do trace.moe")
    error = data.get("error")
    if error:
        message = str(error)
        lowered = message.lower()
        rate_limited = "quota" in lowered or "rate" in lowered or "limit" in lowered
        return None, _fail(
            "tracemoe", f"trace.moe respondeu: {message}", rate_limited=rate_limited,
        )
    results = data.get("result")
    if results is None:
        return None, _fail("tracemoe", "resposta do trace.moe sem campo 'result'")
    if not isinstance(results, list):
        return None, _fail("tracemoe", "resposta inesperada do trace.moe")
    matches = []
    for item in results:
        if not isinstance(item, dict):
            continue
        start = _as_float(item.get("from"))
        end = _as_float(item.get("to"))
        matches.append({
            "anilist_id": _as_int(item.get("anilist")),
            "filename": item.get("filename"),
            "episode": _as_int(item.get("episode")),
            "from_seconds": start,
            "to_seconds": end,
            "from_time": _format_timestamp(start),
            "to_time": _format_timestamp(end),
            "similarity": _as_float(item.get("similarity")),
            "video_url": item.get("video"),
            "image_url": item.get("image"),
        })
    return matches, None


def tracemoe_search(image_url: str, limit: int = 5) -> dict[str, Any]:
    """Identifica anime, episódio e minuto de um screenshot (trace.moe).

    Recebe a URL de uma imagem (screenshot de anime) e devolve os
    candidatos ordenados por similaridade, cada um com id do AniList,
    nome do arquivo, episódio, instante inicial/final em segundos e em
    ``MM:SS``, similaridade (0..1) e links de vídeo/imagem do trecho.
    Grátis, sem chave: 100 buscas/dia por IP. Levanta ``ValidationError``
    para URL inválida ou limite fora de 1..10.
    """
    url = _require_image_url(image_url)
    limit = _require_limit(limit, low=1, high=10)
    query_url = f"{_TRACEMOE_API}/search?url={quote(url, safe='')}"
    data, err = _fetch_json("tracemoe", query_url, _TRACEMOE_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("tracemoe", image_url=url, found=False, matches=[])
        return err
    matches, problem = _tracemoe_parse(data)
    if problem is not None:
        return problem
    matches = matches[:limit]
    return _ok("tracemoe", image_url=url, found=bool(matches), matches=matches,
               frame_count=_as_int(data.get("frameCount")))


def tracemoe_search_upload(image_bytes: bytes | bytearray, filename: str = "image.jpg",
                           limit: int = 5) -> dict[str, Any]:
    """Identifica anime, episódio e minuto de um screenshot enviado (trace.moe).

    Como :func:`tracemoe_search`, mas envia os bytes da imagem por upload
    (multipart, campo ``image``) em vez de uma URL. Aceita JPEG/PNG/GIF/
    WebP de até 10 MB. Grátis, sem chave: 100 buscas/dia por IP. Levanta
    ``ValidationError`` para bytes vazios, arquivo acima de 10 MB ou
    limite fora de 1..10.
    """
    data_bytes = _require_image_bytes(image_bytes)
    limit = _require_limit(limit, low=1, high=10)
    if not isinstance(filename, str):
        raise ValidationError("filename deve ser um texto")
    clean_name = os.path.basename(filename.strip())
    if not clean_name:
        clean_name = "image.jpg"
    body, content_type = _multipart_body(
        [], [("image", clean_name, data_bytes, _image_content_type(clean_name))]
    )
    data, err = _fetch_json(
        "tracemoe", f"{_TRACEMOE_API}/search", _TRACEMOE_HOST,
        headers={"Content-Type": content_type}, method="POST", body=body,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("tracemoe", filename=clean_name, found=False, matches=[])
        return err
    matches, problem = _tracemoe_parse(data)
    if problem is not None:
        return problem
    matches = matches[:limit]
    return _ok("tracemoe", filename=clean_name, found=bool(matches), matches=matches,
               frame_count=_as_int(data.get("frameCount")))


# ---------------------------------------------------------------------------
# SauceNAO — arte/ilustração -> origem (Pixiv, Danbooru, Twitter, mangá)
# ---------------------------------------------------------------------------

def saucenao_search(image_url: str, limit: int = 6) -> dict[str, Any]:
    """Busca a origem de uma arte/ilustração por URL de imagem (SauceNAO).

    Devolve os candidatos ordenados por similaridade, cada um com índice
    de origem (pixiv, danbooru, twitter etc.), similaridade (0..100),
    miniatura, título, autor, ids de origem e URLs externas. Chave
    grátis via ``SAUCENAO_API_KEY``: 100 buscas/dia, 4 buscas/30s.
    Levanta ``ValidationError`` para URL inválida ou limite fora de 1..16.
    """
    url = _require_image_url(image_url)
    limit = _require_limit(limit, low=1, high=16)
    key = _api_key("SAUCENAO_API_KEY")
    if key is None:
        return _missing_key("saucenao", "SAUCENAO_API_KEY")
    query_url = (
        f"{_SAUCENAO_API}?output_type=2&numres={limit}"
        f"&api_key={quote(key, safe='')}&url={quote(url, safe='')}"
    )
    data, err = _fetch_json("saucenao", query_url, _SAUCENAO_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("saucenao", image_url=url, found=False, matches=[])
        return err
    if not isinstance(data, dict):
        return _fail("saucenao", "resposta inesperada da SauceNAO")
    header = data.get("header") or {}
    if not isinstance(header, dict):
        return _fail("saucenao", "resposta inesperada da SauceNAO")
    status = _as_int(header.get("status"))
    if status is None:
        return _fail("saucenao", "resposta da SauceNAO sem status")
    if status < 0:
        detail = _SAUCENAO_ERRORS.get(status, f"erro {status} da SauceNAO")
        rate_limited = status in (-4, -5)
        return _fail(
            "saucenao", f"SauceNAO respondeu: {detail}",
            rate_limited=rate_limited,
            retry_after="30" if status == -5 else None,
        )
    results = data.get("results")
    if results is None:
        return _fail("saucenao", "resposta da SauceNAO sem campo 'results'")
    if not isinstance(results, list):
        return _fail("saucenao", "resposta inesperada da SauceNAO")
    matches = []
    for item in results:
        if not isinstance(item, dict):
            continue
        item_header = item.get("header") or {}
        item_data = item.get("data") or {}
        if not isinstance(item_header, dict) or not isinstance(item_data, dict):
            continue
        ext_urls = item_data.get("ext_urls")
        if not isinstance(ext_urls, list):
            ext_urls = []
        ids = {
            key_name: value
            for key_name, value in item_data.items()
            if key_name.endswith("_id") and value is not None
        }
        matches.append({
            "similarity": _as_float(item_header.get("similarity")),
            "thumbnail_url": item_header.get("thumbnail"),
            "index_id": _as_int(item_header.get("index_id")),
            "index_name": item_header.get("index_name"),
            "title": item_data.get("title"),
            "author": (
                item_data.get("member_name") or item_data.get("author_name")
                or item_data.get("creator") or item_data.get("author")
            ),
            "source_ids": ids,
            "ext_urls": [link for link in ext_urls if isinstance(link, str)],
        })
    matches = matches[:limit]
    return _ok(
        "saucenao", image_url=url, found=bool(matches), matches=matches,
        quota={
            "short_remaining": _as_int(header.get("short_remaining")),
            "long_remaining": _as_int(header.get("long_remaining")),
            "short_limit": _as_int(header.get("short_limit")),
            "long_limit": _as_int(header.get("long_limit")),
        },
    )


# ---------------------------------------------------------------------------
# IQDB — reversa de imagem em imageboards de anime (só HTML)
# ---------------------------------------------------------------------------

def _parse_iqdb(html: str) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Parser mínimo da página de resultados do IQDB.

    Retorna ``(matches, None)`` ou ``(None, motivo)`` quando o HTML não
    traz nenhum bloco de resultado reconhecível (layout pode ter mudado).
    Cada linha da tabela de resultados traz a similaridade (``N% similar``)
    e um link para o post de origem num imageboard.
    """
    lowered = html.lower()
    if "no relevant match" in lowered:
        return [], None
    matches: list[dict[str, Any]] = []
    for row in _IQDB_ROW_RE.findall(html):
        similarity = _IQDB_SIM_RE.search(row)
        if similarity is None:
            continue
        links = _IQDB_LINK_RE.findall(row)
        post_url = next((link for link in links if "iqdb.org" not in link), None)
        if post_url is None:
            continue
        text = _clean_html_text(row)
        service = next(
            (board for board in _IQDB_BOARDS if board.lower() in text.lower()),
            None,
        )
        thumbnail = _IQDB_IMG_RE.search(row)
        matches.append({
            "similarity": _as_float(similarity.group(1)),
            "service": service,
            "post_url": post_url,
            "thumbnail_url": thumbnail.group(1) if thumbnail else None,
            "details": text,
        })
    if matches:
        return matches, None
    if "your image" in lowered or "match" in lowered:
        # A busca rodou, mas nenhum resultado reconhecível: trata como zero
        # matches em vez de erro de layout.
        return [], None
    return None, (
        "IQDB devolveu HTML sem blocos de resultado reconhecíveis; "
        "o layout do site pode ter mudado"
    )


def iqdb_search(image_url: str, limit: int = 10) -> dict[str, Any]:
    """Busca reversa de imagem em imageboards de anime (IQDB).

    Envia a URL da imagem por ``POST`` multipart (campo ``url``) e
    devolve os matches ordenados por similaridade, cada um com serviço
    (Danbooru, Konachan, yande.re, Gelbooru, Sankaku Channel, e-shuushuu,
    Zerochan, Anime-Pictures), similaridade (0..100), URL do post e
    miniatura. Grátis, sem chave. O parse do HTML é mínimo e frágil:
    se o layout mudar, devolve ``ok`` falso com o motivo em vez de
    resultados vazios. Levanta ``ValidationError`` para URL inválida
    ou limite fora de 1..100.
    """
    url = _require_image_url(image_url)
    limit = _require_limit(limit)
    fields = [("url", url)] + [("service[]", service) for service in _IQDB_SERVICES]
    # O formulário do site sempre envia o campo de arquivo (vazio quando
    # a busca é por URL); reproduzimos o envio de um navegador.
    body, content_type = _multipart_body(
        fields, [("file", "", b"", "application/octet-stream")]
    )
    page, err = _fetch_html(
        "iqdb", _IQDB_API, _IQDB_HOST,
        headers={"Content-Type": content_type}, method="POST", body=body,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("iqdb", image_url=url, found=False, matches=[])
        return err
    matches, problem = _parse_iqdb(page or "")
    if problem is not None:
        return _fail("iqdb", problem)
    matches = matches[:limit]
    return _ok("iqdb", image_url=url, found=bool(matches), matches=matches)


# ---------------------------------------------------------------------------
# Ascii2D — reversa de imagem de arte japonesa (só HTML)
# ---------------------------------------------------------------------------

def _parse_ascii2d(html: str) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Parser mínimo da página de resultados do Ascii2D.

    Retorna ``(matches, None)`` ou ``(None, motivo)`` quando o HTML não
    traz nenhum bloco ``item-box`` reconhecível (layout pode ter mudado).
    Cada bloco traz título, link de detalhe, fonte e links externos.
    """
    if "見つかりませんでした" in html:
        return [], None
    chunks = html.split('<div class="row item-box">')
    if len(chunks) < 2:
        return None, (
            "Ascii2D devolveu HTML sem blocos de resultado reconhecíveis; "
            "o layout do site pode ter mudado"
        )
    matches: list[dict[str, Any]] = []
    for chunk in chunks[1:]:
        # Corta o bloco no próximo item ou no rodapé da página, para os
        # links externos do último item não pegarem links do rodapé.
        cut = len(chunk)
        for marker in ('<div class="row', "<footer"):
            position = chunk.find(marker)
            if position != -1:
                cut = min(cut, position)
        block = chunk[:cut]
        title = _ASCII2D_TITLE_RE.search(block)
        if title is None:
            continue
        detail_url = title.group(1)
        name = _clean_html_text(title.group(2))
        small = _ASCII2D_SMALL_RE.search(block)
        ext_urls = [
            link for link in _ASCII2D_LINK_RE.findall(block)
            if "ascii2d.net" not in link and link != detail_url
        ]
        thumbnail = _ASCII2D_IMG_RE.search(block)
        matches.append({
            "title": name or None,
            "detail_url": detail_url,
            "source": _clean_html_text(small.group(1)) if small else None,
            "ext_urls": ext_urls,
            "thumbnail_url": thumbnail.group(1) if thumbnail else None,
        })
    if not matches:
        return None, (
            "Ascii2D devolveu HTML sem blocos de resultado reconhecíveis; "
            "o layout do site pode ter mudado"
        )
    return matches, None


def ascii2d_search(image_url: str, limit: int = 10) -> dict[str, Any]:
    """Busca reversa de imagem de arte japonesa (Ascii2D).

    Consulta ``/search/url/<url-da-imagem>`` (busca por cor, o modo
    padrão do site) e devolve os resultados, cada um com título, link
    de detalhe no Ascii2D, fonte declarada, URLs externas (Pixiv,
    Twitter etc.) e miniatura. Grátis, sem chave, só HTML. O parse é
    mínimo e frágil: se o layout mudar, devolve ``ok`` falso com o
    motivo em vez de resultados vazios. Levanta ``ValidationError``
    para URL inválida ou limite fora de 1..100.
    """
    url = _require_image_url(image_url)
    limit = _require_limit(limit)
    query_url = f"{_ASCII2D_API}/{quote(url, safe='')}"
    page, err = _fetch_html("ascii2d", query_url, _ASCII2D_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("ascii2d", image_url=url, found=False, matches=[])
        return err
    matches, problem = _parse_ascii2d(page or "")
    if problem is not None:
        return _fail("ascii2d", problem)
    matches = matches[:limit]
    return _ok("ascii2d", image_url=url, found=bool(matches), matches=matches)
