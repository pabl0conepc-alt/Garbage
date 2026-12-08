"""RADINT — inteligência de radar meteorológico (área *INT).

Conectores públicos de leitura para fontes de radar: NEXRAD (rede de
radares dos EUA, via bucket público S3 da NOAA) e RainViewer (radar
composto mundial).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma fonte aqui exige chave. Erros
remotos (HTTP 429/403/404, XML inválido, timeout) não levantam exceção:
a função devolve ``{"source": ..., "ok": False, "error": ...}``. Só
entrada local inválida levanta ``ValidationError``. Quando a fonte
devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit, quando
presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só dados meteorológicos públicos (lista
de estações de radar e varreduras, quadros de radar composto). Nenhum
dado pessoal é acessado ou devolvido.
"""

from __future__ import annotations

import json
import re
from datetime import date
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "radint_nexrad_stations",
    "radint_nexrad_scan_list",
    "radint_rainviewer_radar",
]

SOURCES: dict[str, dict[str, Any]] = {
    "nexrad": {
        "name": "NEXRAD (NOAA/AWS)",
        "url": "https://noaa-nexrad-level2.s3.amazonaws.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (bucket público S3)",
        "functions": [
            "radint_nexrad_stations",
            "radint_nexrad_scan_list",
        ],
    },
    "rainviewer": {
        "name": "RainViewer",
        "url": "https://rainviewer.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["radint_rainviewer_radar"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 100

NEXRAD_HOST = "noaa-nexrad-level2.s3.amazonaws.com"
RAINVIEWER_HOST = "api.rainviewer.com"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_STATION_RE = re.compile(r"\A[A-Z]{4}\Z")


# ---------------------------------------------------------------------------
# Auxiliares genéricos
# ---------------------------------------------------------------------------

def _require_text(value: Any, nome: str, max_len: int = _MAX_TEXT_LEN) -> str:
    """Valida uma string de entrada não vazia; levanta ValidationError."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{nome} precisa ser uma string não vazia")
    clean = value.strip()
    if len(clean) > max_len:
        raise ValidationError(f"{nome} excede {max_len} caracteres")
    return clean


def _require_limit(limit: Any, default: int = 50) -> int:
    """Valida o limite de resultados (1..100); levanta ValidationError."""
    if limit is None:
        return default
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit precisa ser um inteiro")
    if not 1 <= limit <= _MAX_LIMIT:
        raise ValidationError(f"limit precisa estar entre 1 e {_MAX_LIMIT}")
    return limit


def _require_date(value: Any, nome: str) -> date:
    """Valida uma data AAAA-MM-DD; levanta ValidationError."""
    text = _require_text(value, nome, max_len=10)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{nome} inválida: use AAAA-MM-DD")
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"{nome} inválida: {exc}") from exc


def _header(result: FetchResult, name: str) -> str | None:
    """Valor de um cabeçalho de resposta (comparação sem caixa)."""
    for key, value in result.headers.items():
        if key.lower() == name:
            return value
    return None


def _rate_limit_info(result: FetchResult) -> dict[str, Any]:
    """Extrai Retry-After e limites dos cabeçalhos da resposta."""
    info: dict[str, Any] = {}
    remaining = _header(result, "x-ratelimit-remaining")
    if remaining is not None:
        info["remaining"] = remaining
    reset = _header(result, "x-ratelimit-reset")
    if reset is not None:
        info["reset"] = reset
    retry_after = _header(result, "retry-after")
    if retry_after is not None:
        try:
            info["retry_after_seconds"] = int(retry_after)
        except ValueError:
            info["retry_after"] = retry_after
    return info


def _fail(source: str, error: str, result: FetchResult | None = None) -> dict[str, Any]:
    """Monta o retorno de erro; inclui rate_limit quando houver cabeçalhos."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if result is not None:
        info = _rate_limit_info(result)
        if info:
            out["rate_limit"] = info
    return out


def _with_rate_limit(out: dict[str, Any], result: FetchResult) -> dict[str, Any]:
    """Anexa o rate_limit ao retorno de sucesso quando houver cabeçalhos."""
    info = _rate_limit_info(result)
    if info:
        out["rate_limit"] = info
    return out


def _fetch(
    fetcher: Callable[..., FetchResult],
    url: str,
    source: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
    timeout: float = _TIMEOUT,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição GET; devolve (resultado, erro) — só um dos dois."""
    try:
        result = fetcher(
            url,
            headers=headers,
            allowed_hosts=(host,),
            max_bytes=max_bytes,
            timeout=timeout,
        )
    except NetworkError as exc:
        return None, _fail(source, f"erro de rede: {exc}")
    if result.status == 429:
        error = _fail(source, "limite de requisições atingido (HTTP 429)", result)
        error["rate_limited"] = True
        return None, error
    if result.status in (401, 403):
        return None, _fail(
            source,
            f"acesso negado (HTTP {result.status}) — verifique a chave de API",
            result,
        )
    if result.status == 404:
        return None, _fail(source, "recurso não encontrado (HTTP 404)", result)
    if result.status >= 400:
        return None, _fail(source, f"a fonte respondeu HTTP {result.status}", result)
    return result, None


def _fetch_json(
    fetcher: Callable[..., FetchResult],
    url: str,
    source: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
    timeout: float = _TIMEOUT,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET + parse JSON; devolve (dados, resultado, erro) — erro ou dados."""
    result, error = _fetch(
        fetcher, url, source, host,
        headers=headers, max_bytes=max_bytes, timeout=timeout,
    )
    if error is not None or result is None:
        return None, None, error
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None, _fail(source, "a fonte devolveu JSON inválido", result)
    return data, result, None


def _resolve_fetcher(
    fetcher: Callable[..., FetchResult] | None,
) -> Callable[..., FetchResult]:
    """Usa o fetcher passado ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _str(value: Any) -> str | None:
    """Converte um valor para str limpa ou None quando vazio/ausente."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _int(value: Any) -> int | None:
    """Converte um valor para int ou None quando impossível."""
    if isinstance(value, bool):
        return None
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _local(tag: str) -> str:
    """Nome local de uma tag XML (sem namespace)."""
    return tag.split("}")[-1]


def _children(elem: ET.Element, name: str) -> list[ET.Element]:
    """Filhos de ``elem`` com nome local ``name``."""
    return [child for child in elem if _local(child.tag) == name]


def _child_text(elem: ET.Element, name: str) -> str | None:
    """Texto do primeiro filho com nome local ``name``."""
    for child in elem:
        if _local(child.tag) == name:
            return _str(child.text)
    return None


# ---------------------------------------------------------------------------
# 1. NEXRAD — estações e varreduras (bucket público S3 da NOAA)
# ---------------------------------------------------------------------------

def _nexrad_list(
    fetcher: Callable[..., FetchResult],
    prefix: str,
    delimiter: str | None = None,
    max_keys: int = 1000,
) -> tuple[ET.Element | None, FetchResult | None, dict[str, Any] | None]:
    """Lista objetos do bucket NEXRAD (ListObjectsV2); devolve (xml, res, erro)."""
    params: dict[str, str] = {"list-type": "2", "prefix": prefix, "max-keys": str(max_keys)}
    if delimiter is not None:
        params["delimiter"] = delimiter
    url = "https://noaa-nexrad-level2.s3.amazonaws.com/?" + urlencode(params)
    result, error = _fetch(
        fetcher, url, "nexrad", NEXRAD_HOST,
        headers={"Accept": "application/xml"},
    )
    if error is not None or result is None:
        return None, None, error
    try:
        root = ET.fromstring(result.body)
    except ET.ParseError as exc:
        return None, None, _fail("nexrad", f"o S3 devolveu um XML inválido: {exc}", result)
    if _local(root.tag) == "Error":
        message = _child_text(root, "Message") or "erro do S3"
        return None, None, _fail("nexrad", f"o S3 devolveu um erro: {message}", result)
    return root, result, None


def radint_nexrad_stations(
    when: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações NEXRAD com dados disponíveis no bucket público.

    ``when`` é a data (AAAA-MM-DD). Lista as estações que publicaram
    varreduras nesse dia. Devolve ``{"source", "ok", "date",
    "stations": [...]}`` com os códigos ICAO de 4 letras (ex.:
    ``"KABR"``).
    """
    day = _require_date(when, "date")
    prefix = f"{day.year:04d}/{day.month:02d}/{day.day:02d}/"
    root, result, error = _nexrad_list(_resolve_fetcher(fetcher), prefix, delimiter="/")
    if error is not None or root is None or result is None:
        return error or {"source": "nexrad", "ok": False, "error": "erro desconhecido"}
    stations: list[str] = []
    for common in _children(root, "CommonPrefixes"):
        value = _child_text(common, "Prefix")
        if not value:
            continue
        parts = [p for p in value.split("/") if p]
        if parts:
            stations.append(parts[-1])
    out = {"source": "nexrad", "ok": True, "date": day.isoformat(), "stations": sorted(stations)}
    return _with_rate_limit(out, result)


def radint_nexrad_scan_list(
    station: str,
    when: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Scans de radar disponíveis por estação e data (NEXRAD).

    ``station`` é o código ICAO da estação (ex.: ``"KABR"``) e ``when``
    a data (AAAA-MM-DD). Devolve ``{"source", "ok", "station", "date",
    "scans": [...]}`` com chave S3, data de modificação, tamanho e URL
    pública de cada volume de varredura.
    """
    code = _require_text(station, "station", max_len=10).upper()
    if not _STATION_RE.match(code):
        raise ValidationError("station inválida: esperado o código ICAO de 4 letras")
    day = _require_date(when, "date")
    count = _require_limit(limit)
    prefix = f"{day.year:04d}/{day.month:02d}/{day.day:02d}/{code}/"
    root, result, error = _nexrad_list(
        _resolve_fetcher(fetcher), prefix, max_keys=1000,
    )
    if error is not None or root is None or result is None:
        return error or {"source": "nexrad", "ok": False, "error": "erro desconhecido"}
    scans: list[dict[str, Any]] = []
    for content in _children(root, "Contents"):
        key = _child_text(content, "Key")
        if not key:
            continue
        scans.append(
            {
                "key": key,
                "last_modified": _child_text(content, "LastModified"),
                "size_bytes": _int(_child_text(content, "Size")),
                "url": "https://noaa-nexrad-level2.s3.amazonaws.com/" + quote(key, safe="/"),
            }
        )
    scans.sort(key=lambda s: s["key"])
    out = {
        "source": "nexrad",
        "ok": True,
        "station": code,
        "date": day.isoformat(),
        "scans": scans[:count],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. RainViewer — radar composto mundial
# ---------------------------------------------------------------------------

def _rainviewer_frame_summary(frame: dict[str, Any], host: str) -> dict[str, Any]:
    """Resume um quadro de radar do RainViewer."""
    path = _str(frame.get("path"))
    timestamp = _int(frame.get("time"))
    tile_url = None
    if path:
        tile_url = host + path + "/256/{z}/{x}/{y}/2/1_1.png"
    return {
        "time": timestamp,
        "path": path,
        "tile_url_template": tile_url,
    }


def radint_rainviewer_radar(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Radar composto mundial (últimos frames e cobertura) — RainViewer.

    Devolve ``{"source", "ok", "generated", "host", "radar_past",
    "radar_nowcast", "satellite"}`` com os quadros de radar passados e
    de nowcast (tempo Unix + modelo de URL de tile) e a cobertura de
    satélite disponível.
    """
    url = "https://api.rainviewer.com/public/weather-maps.json"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "rainviewer", RAINVIEWER_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "rainviewer", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("rainviewer", "o RainViewer devolveu um JSON inesperado", result)
    host = _str(data.get("host")) or "https://tilecache.rainviewer.com"
    radar = data.get("radar") if isinstance(data.get("radar"), dict) else {}
    past = radar.get("past") if isinstance(radar.get("past"), list) else []
    nowcast = radar.get("nowcast") if isinstance(radar.get("nowcast"), list) else []
    satellite = data.get("satellite") if isinstance(data.get("satellite"), dict) else {}
    sat_infrared = satellite.get("infrared") if isinstance(satellite.get("infrared"), list) else []
    out = {
        "source": "rainviewer",
        "ok": True,
        "generated": _int(data.get("generated")),
        "version": _str(data.get("version")),
        "host": host,
        "radar_past": [
            _rainviewer_frame_summary(f, host) for f in past if isinstance(f, dict)
        ],
        "radar_nowcast": [
            _rainviewer_frame_summary(f, host) for f in nowcast if isinstance(f, dict)
        ],
        "satellite_infrared": [
            _rainviewer_frame_summary(f, host) for f in sat_infrared if isinstance(f, dict)
        ],
    }
    return _with_rate_limit(out, result)
