"""IRINT — inteligência infravermelha / térmica (área *INT).

Conectores públicos de leitura para fontes térmicas: NASA FIRMS
(anomalias térmicas / focos de calor, via CSVs públicos globais) e
USGS LandsatLook STAC (cenas Landsat com banda térmica).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma fonte aqui exige chave. Erros
remotos (HTTP 429/403/404, JSON/CSV inválido, timeout) não levantam
exceção: a função devolve ``{"source": ..., "ok": False, "error": ...}``.
Só entrada local inválida levanta ``ValidationError``. Quando a fonte
devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit, quando
presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só dados de sensoriamento remoto
públicos (anomalias térmicas agregadas e metadados de cenas de
satélite). Nenhum dado pessoal é acessado ou devolvido.

Nota: a fonte NASA FIRMS já existia no projeto (área 10, módulo
``osint_sources_geoint``); aqui só a função de série temporal é nova,
reutilizando os mesmos CSVs públicos, sem chave.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "irint_firms_hotspot_series",
    "irint_landsat_thermal_scenes",
]

SOURCES: dict[str, dict[str, Any]] = {
    "nasa_firms": {
        "name": "NASA FIRMS",
        "url": "https://firms.modaps.eosdis.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (CSVs públicos)",
        "functions": ["irint_firms_hotspot_series"],
    },
    "landsat_stac": {
        "name": "USGS LandsatLook (STAC)",
        "url": "https://landsatlook.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["irint_landsat_thermal_scenes"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 100
_FIRMS_MAX_BYTES = 16 * 1024 * 1024
_FIRMS_TIMEOUT = 30.0

FIRMS_HOST = "firms.modaps.eosdis.nasa.gov"
FIRMS_URL = "https://firms.modaps.eosdis.nasa.gov"
LANDSAT_STAC_HOST = "landsatlook.usgs.gov"

_FIRMS_SOURCES: dict[str, str] = {
    "modis": "MODIS_C6_1_Global_{span}.csv",
    "viirs-snpp": "SUOMI_VIIRS_C2_Global_{span}.csv",
    "viirs-noaa20": "J1_VIIRS_C2_Global_{span}.csv",
}
_FIRMS_DIRS: dict[str, str] = {
    "modis": "modis-c6.1",
    "viirs-snpp": "suomi-npp-viirs-c2",
    "viirs-noaa20": "noaa-20-viirs-c2",
}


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


def _require_limit(limit: Any, default: int = 10) -> int:
    """Valida o limite de resultados (1..100); levanta ValidationError."""
    if limit is None:
        return default
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit precisa ser um inteiro")
    if not 1 <= limit <= _MAX_LIMIT:
        raise ValidationError(f"limit precisa estar entre 1 e {_MAX_LIMIT}")
    return limit


def _validate_bbox(bbox: Any) -> tuple[float, float, float, float]:
    """Valida uma bbox [oeste, sul, leste, norte]; levanta ValidationError."""
    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        raise ValidationError("bbox precisa ser [oeste, sul, leste, norte]")
    try:
        west, south, east, north = (float(v) for v in bbox)
    except (TypeError, ValueError) as exc:
        raise ValidationError("bbox precisa ter só números") from exc
    if any(isinstance(v, bool) for v in bbox):
        raise ValidationError("bbox precisa ter só números")
    if not (-180.0 <= west <= 180.0 and -180.0 <= east <= 180.0):
        raise ValidationError("longitude da bbox fora do intervalo (-180 a 180)")
    if not (-90.0 <= south <= 90.0 and -90.0 <= north <= 90.0):
        raise ValidationError("latitude da bbox fora do intervalo (-90 a 90)")
    if west > east or south > north:
        raise ValidationError("bbox inválida: oeste <= leste e sul <= norte")
    return west, south, east, north


def _validate_date(value: Any, nome: str) -> str:
    """Valida uma data AAAA-MM-DD e devolve a string; levanta ValidationError."""
    from datetime import date as _date

    text = _require_text(value, nome, max_len=10)
    try:
        _date.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"{nome} inválida: use AAAA-MM-DD") from exc
    return text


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
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição; devolve (resultado, erro) — só um dos dois."""
    try:
        result = fetcher(
            url,
            method=method,
            body=body,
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
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """Requisição + parse JSON; devolve (dados, resultado, erro)."""
    result, error = _fetch(
        fetcher, url, source, host,
        headers=headers, max_bytes=max_bytes, timeout=timeout,
        method=method, body=body,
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


def _float(value: Any) -> float | None:
    """Converte um valor para float ou None quando impossível."""
    if isinstance(value, bool):
        return None
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# 1. NASA FIRMS — série de anomalias térmicas por área e período
# ---------------------------------------------------------------------------

def irint_firms_hotspot_series(
    bbox: Any,
    sensor: Any = "viirs-snpp",
    days: Any = 7,
    limit: Any = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Série de anomalias térmicas (FIRMS) por área e período.

    Baixa o CSV público global do FIRMS (sem chave), filtra as
    anomalias dentro da ``bbox`` e agrega por dia: contagem de focos,
    FRP máximo e brilho médio. ``sensor`` pode ser ``"modis"``,
    ``"viirs-snpp"`` ou ``"viirs-noaa20"``; ``days`` é 1 (24h) ou 7.
    Devolve ``{"source", "ok", "sensor", "days", "bbox",
    "total_hotspots", "daily": [{"date", "count", "max_frp",
    "mean_brightness"}]}``.
    """
    west, south, east, north = _validate_bbox(bbox)
    sensor_key = _require_text(sensor, "sensor", max_len=20).lower()
    if sensor_key not in _FIRMS_SOURCES:
        raise ValidationError("sensor deve ser 'modis', 'viirs-snpp' ou 'viirs-noaa20'")
    if isinstance(days, bool) or not isinstance(days, int):
        raise ValidationError("days precisa ser um inteiro")
    if days not in (1, 7):
        raise ValidationError("days deve ser 1 ou 7")
    limit_i = _require_limit(limit)
    span = "24h" if days == 1 else "7d"
    filename = _FIRMS_SOURCES[sensor_key].format(span=span)
    url = f"{FIRMS_URL}/data/active_fire/{_FIRMS_DIRS[sensor_key]}/csv/{filename}"
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "nasa_firms", FIRMS_HOST,
        headers={"Accept": "text/csv"},
        max_bytes=_FIRMS_MAX_BYTES,
        timeout=_FIRMS_TIMEOUT,
    )
    if error is not None or result is None:
        return error or {"source": "nasa_firms", "ok": False, "error": "erro desconhecido"}
    try:
        text = result.body.decode("utf-8", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
    except csv.Error as exc:
        return _fail("nasa_firms", f"o FIRMS devolveu um CSV inválido: {exc}", result)
    by_day: dict[str, dict[str, Any]] = {}
    total = 0
    for row in rows:
        try:
            row_lat = float(row.get("latitude", ""))
            row_lon = float(row.get("longitude", ""))
        except (TypeError, ValueError):
            continue
        if not (south <= row_lat <= north and west <= row_lon <= east):
            continue
        day = _str(row.get("acq_date"))
        if not day:
            continue
        frp = _float(row.get("frp"))
        brightness = _float(row.get("brightness"))
        bucket = by_day.setdefault(
            day, {"count": 0, "max_frp": None, "brightness_sum": 0.0, "brightness_n": 0}
        )
        bucket["count"] += 1
        total += 1
        if frp is not None and (bucket["max_frp"] is None or frp > bucket["max_frp"]):
            bucket["max_frp"] = frp
        if brightness is not None:
            bucket["brightness_sum"] += brightness
            bucket["brightness_n"] += 1
    daily: list[dict[str, Any]] = []
    for day in sorted(by_day):
        bucket = by_day[day]
        mean_brightness = None
        if bucket["brightness_n"]:
            mean_brightness = round(bucket["brightness_sum"] / bucket["brightness_n"], 2)
        daily.append(
            {
                "date": day,
                "count": bucket["count"],
                "max_frp": bucket["max_frp"],
                "mean_brightness": mean_brightness,
            }
        )
    out = {
        "source": "nasa_firms",
        "ok": True,
        "sensor": sensor_key,
        "days": days,
        "bbox": [west, south, east, north],
        "total_hotspots": total,
        "daily": daily[:limit_i],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. USGS LandsatLook STAC — cenas com banda térmica
# ---------------------------------------------------------------------------

def irint_landsat_thermal_scenes(
    bbox: Any,
    date_from: Any,
    date_to: Any,
    max_cloud: Any = 20,
    limit: Any = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Cenas Landsat com banda térmica por área e período (STAC).

    Consulta o catálogo STAC do LandsatLook (coleção de temperatura de
    superfície, banda térmica) por bbox e intervalo de datas. Devolve
    ``{"source", "ok", "bbox", "datetime_range", "scenes": [...]}`` com
    id, data, cobertura de nuvens, caminho/linha WRS e links de cada
    cena.
    """
    west, south, east, north = _validate_bbox(bbox)
    start = _validate_date(date_from, "date_from")
    end = _validate_date(date_to, "date_to")
    if start > end:
        raise ValidationError("date_from não pode ser depois de date_to")
    if isinstance(max_cloud, bool) or not isinstance(max_cloud, (int, float)):
        raise ValidationError("max_cloud precisa ser um número")
    if not 0 <= float(max_cloud) <= 100:
        raise ValidationError("max_cloud precisa estar entre 0 e 100")
    count = _require_limit(limit)
    payload = {
        "collections": ["landsat-c2l2-st"],
        "bbox": [west, south, east, north],
        "datetime": f"{start}T00:00:00Z/{end}T23:59:59Z",
        "query": {"eo:cloud_cover": {"lt": float(max_cloud)}},
        "limit": count,
        "sortby": [{"field": "properties.datetime", "direction": "desc"}],
    }
    body = json.dumps(payload).encode("utf-8")
    url = "https://landsatlook.usgs.gov/stac-server/search"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "landsat_stac", LANDSAT_STAC_HOST,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        method="POST",
        body=body,
        timeout=30.0,
    )
    if error is not None or result is None:
        return error or {"source": "landsat_stac", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("landsat_stac", "o STAC do LandsatLook devolveu um JSON inesperado", result)
    features = data.get("features") if isinstance(data.get("features"), list) else []
    scenes: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        assets = feature.get("assets") if isinstance(feature.get("assets"), dict) else {}
        thermal = assets.get("thermal") if isinstance(assets.get("thermal"), dict) else {}
        scenes.append(
            {
                "id": _str(feature.get("id")),
                "collection": _str(feature.get("collection")),
                "datetime": _str(props.get("datetime")),
                "cloud_cover": _float(props.get("eo:cloud_cover")),
                "scene_id": _str(props.get("landsat:scene_id")),
                "wrs_path": _int(props.get("landsat:wrs_path")),
                "wrs_row": _int(props.get("landsat:wrs_row")),
                "bbox": feature.get("bbox"),
                "thermal_asset_url": _str(thermal.get("href")),
            }
        )
    out = {
        "source": "landsat_stac",
        "ok": True,
        "bbox": [west, south, east, north],
        "datetime_range": f"{start}/{end}",
        "scenes": scenes,
    }
    return _with_rate_limit(out, result)
