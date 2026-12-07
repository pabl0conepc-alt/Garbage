"""Imagens, vídeo e geoint (área 10): busca reversa de imagem, clima,
focos de incêndio, imagens de satélite, fotos de rua, posição do sol e
da lua, dicas de geolocalização, mapa ferroviário e arquivo da web.

Fontes: Yandex Images, Open-Meteo, NASA FIRMS, Sentinel Hub /
Copernicus, NASA Worldview, Mapillary, SunCalc, GeoHints,
OpenRailwayMap e Arquivo.pt. Todas as consultas de rede passam por
``garbage_intel.net.fetch`` com ``allowed_hosts`` explícito.

Limitação LGPD: só são usados dados geoespaciais e de contexto
públicos (clima, satélite, mapa, arquivo da web). A geolocalização
de uma foto é sempre do lugar fotografado e nunca identifica uma
pessoa: nenhuma função aqui recebe ou devolve dado pessoal, tenta
identificar quem aparece numa imagem ou burla autenticação. As
funções de busca reversa só montam a URL de busca pública e tentam
ler a página de resultados como qualquer navegador faria.
"""

from __future__ import annotations

import csv
import io
import json
import math
import os
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

YANDEX_URL = "https://yandex.com/images/search"
YANDEX_HOSTS = ("yandex.com",)
OPENMETEO_FORECAST_URL = "https://api.open-meteo.com/v1/forecast"
OPENMETEO_ARCHIVE_URL = "https://archive-api.open-meteo.com/v1/archive"
OPENMETEO_HOSTS = ("api.open-meteo.com", "archive-api.open-meteo.com")
FIRMS_URL = "https://firms.modaps.eosdis.nasa.gov"
FIRMS_HOSTS = ("firms.modaps.eosdis.nasa.gov",)
COPERNICUS_STAC_URL = "https://dataspace.copernicus.eu/stac/v1/search"
COPERNICUS_BROWSER_URL = "https://dataspace.copernicus.eu/browser"
COPERNICUS_HOSTS = ("dataspace.copernicus.eu",)
WORLDVIEW_URL = "https://worldview.earthdata.nasa.gov"
WORLDVIEW_SNAPSHOT_URL = "https://wvs.earthdata.nasa.gov/api/v1/snapshot"
WORLDVIEW_HOSTS = ("worldview.earthdata.nasa.gov", "wvs.earthdata.nasa.gov")
MAPILLARY_URL = "https://www.mapillary.com/app"
MAPILLARY_GRAPH_URL = "https://graph.mapillary.com/images"
MAPILLARY_HOSTS = ("www.mapillary.com", "mapillary.com", "graph.mapillary.com")
SUNCALC_URL = "https://suncalc.org"
GEOHINTS_URL = "https://geohints.com"
OPENRAILWAYMAP_URL = "https://www.openrailwaymap.org"
OPENRAILWAYMAP_TILE_URL = "https://tiles.openrailwaymap.org/standard/{z}/{x}/{y}.png"
OVERPASS_URL = "https://overpass-api.de/api/interpreter"
OPENRAILWAYMAP_HOSTS = (
    "www.openrailwaymap.org",
    "openrailwaymap.org",
    "tiles.openrailwaymap.org",
    "overpass-api.de",
)
ARQUIVO_TEXTSEARCH_URL = "https://arquivo.pt/textsearch"
ARQUIVO_CDX_URL = "https://arquivo.pt/wayback/cdx"
ARQUIVO_HOSTS = ("arquivo.pt",)

_MAX_ITEMS = 50
_MAX_FIRMS_ROWS = 500
_MAX_BODY_BYTES = 4 * 1024 * 1024

# Camadas do Worldview aceitas pelo serviço de snapshot (nomes públicos).
_WORLDVIEW_LAYERS = {
    "VIIRS_SNPP_CorrectedReflectance_TrueColor",
    "MODIS_Terra_CorrectedReflectance_TrueColor",
    "MODIS_Aqua_CorrectedReflectance_TrueColor",
    "VIIRS_NOAA20_CorrectedReflectance_TrueColor",
    "MODIS_Terra_Thermal_Anomalies_All",
    "VIIRS_SNPP_Thermal_Anomalies_375m_All",
}

# Fontes de focos de incêndio do FIRMS (arquivos CSV públicos, sem chave).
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
# Validação de entrada local (levanta ValidationError)
# ---------------------------------------------------------------------------

def _validate_lat_lon(lat: Any, lon: Any) -> tuple[float, float]:
    """Valida latitude/longitude e devolve o par como float."""
    try:
        lat_f = float(lat)
        lon_f = float(lon)
    except (TypeError, ValueError) as exc:
        raise ValidationError(
            "latitude e longitude devem ser números", field="lat"
        ) from exc
    if isinstance(lat, bool) or isinstance(lon, bool):
        raise ValidationError("latitude e longitude devem ser números", field="lat")
    if not -90.0 <= lat_f <= 90.0:
        raise ValidationError(
            f"latitude fora do intervalo (-90 a 90): {lat!r}", field="lat"
        )
    if not -180.0 <= lon_f <= 180.0:
        raise ValidationError(
            f"longitude fora do intervalo (-180 a 180): {lon!r}", field="lon"
        )
    return lat_f, lon_f


def _validate_bbox(bbox: Any) -> tuple[float, float, float, float]:
    """Valida uma bbox (oeste, sul, leste, norte) e devolve os 4 floats."""
    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        raise ValidationError(
            "bbox deve ter 4 números (oeste, sul, leste, norte)", field="bbox"
        )
    west, south, east, north = (_validate_number(v, "bbox") for v in bbox)
    if not -180.0 <= west <= 180.0:
        raise ValidationError(f"oeste fora do intervalo: {west!r}", field="bbox")
    if not -90.0 <= south <= 90.0:
        raise ValidationError(f"sul fora do intervalo: {south!r}", field="bbox")
    if not -180.0 <= east <= 180.0:
        raise ValidationError(f"leste fora do intervalo: {east!r}", field="bbox")
    if not -90.0 <= north <= 90.0:
        raise ValidationError(f"norte fora do intervalo: {north!r}", field="bbox")
    if west >= east:
        raise ValidationError("oeste deve ser menor que leste na bbox", field="bbox")
    if south >= north:
        raise ValidationError("sul deve ser menor que norte na bbox", field="bbox")
    return west, south, east, north


def _validate_number(value: Any, field: str) -> float:
    """Converte um valor para float ou levanta ValidationError."""
    if isinstance(value, bool):
        raise ValidationError(f"{field} deve ser um número", field=field)
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{field} deve ser um número", field=field) from exc
    if math.isnan(number) or math.isinf(number):
        raise ValidationError(f"{field} deve ser um número finito", field=field)
    return number


def _validate_date(value: Any, field: str = "date") -> date:
    """Valida uma data ISO (``YYYY-MM-DD``) ou um ``datetime.date``."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma data ISO (AAAA-MM-DD)", field=field)
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise ValidationError(
            f"{field} inválida (esperado AAAA-MM-DD): {value!r}", field=field
        ) from exc


def _validate_date_range(start: Any, end: Any) -> tuple[date, date]:
    """Valida um intervalo de datas (início <= fim)."""
    start_d = _validate_date(start, "start_date")
    end_d = _validate_date(end, "end_date")
    if start_d > end_d:
        raise ValidationError(
            "start_date deve ser anterior ou igual a end_date", field="start_date"
        )
    return start_d, end_d


def _validate_url(value: Any, field: str = "url") -> str:
    """Valida uma URL http(s) e devolve a string sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} vazia ou inválida", field=field)
    text = value.strip()
    if not text.startswith(("http://", "https://")) or len(text) > 2048:
        raise ValidationError(f"{field} deve ser uma URL http(s)", field=field)
    return text


def _validate_text(value: Any, field: str, *, max_len: int = 500) -> str:
    """Valida um texto curto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} vazio ou inválido", field=field)
    text = value.strip()
    if len(text) > max_len:
        raise ValidationError(f"{field} excede {max_len} caracteres", field=field)
    return text


def _validate_radius(value: Any, *, maximum: float = 50000.0) -> float:
    """Valida um raio em metros (1 a ``maximum``)."""
    radius = _validate_number(value, "radius_m")
    if not 1.0 <= radius <= maximum:
        raise ValidationError(
            f"radius_m fora do intervalo (1 a {maximum:g}): {value!r}",
            field="radius_m",
        )
    return radius


# ---------------------------------------------------------------------------
# Respostas: erro remoto nunca levanta exceção; rate limit é registrado
# ---------------------------------------------------------------------------

def _header(headers: dict[str, str], name: str) -> str | None:
    """Lê um cabeçalho sem depender da caixa (maiúscula/minúscula)."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _rate_limit(result: FetchResult) -> dict[str, Any]:
    """Extrai os dados de rate limit da resposta (Retry-After e cotas)."""
    info: dict[str, Any] = {}
    retry_after = _header(result.headers, "retry-after")
    if retry_after is not None:
        try:
            info["retry_after_seconds"] = int(retry_after)
        except ValueError:
            info["retry_after"] = retry_after
    remaining = _header(result.headers, "x-ratelimit-remaining")
    if remaining is not None:
        info["ratelimit_remaining"] = remaining
    reset = _header(result.headers, "x-ratelimit-reset")
    if reset is not None:
        info["ratelimit_reset"] = reset
    return info


def _fail(source: str, message: str, **extra: Any) -> dict[str, Any]:
    """Monta a resposta de erro remoto: ``ok`` False, sem exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": message}
    payload.update(extra)
    return payload


def _remote_error(source: str, result: FetchResult) -> dict[str, Any]:
    """Converte um status HTTP de erro em resposta ``ok`` False.

    HTTP 429 registra o Retry-After (quando presente) e a cota restante.
    """
    extra: dict[str, Any] = {"status": result.status}
    if result.status == 429:
        extra["rate_limited"] = True
        extra.update(_rate_limit(result))
        message = "a fonte limitou as requisições (HTTP 429)"
        if "retry_after_seconds" in extra:
            message += f"; tente novamente após {extra['retry_after_seconds']}s"
        return _fail(source, message, **extra)
    if result.status == 403:
        return _fail(source, "acesso negado pela fonte (HTTP 403)", **extra)
    if result.status == 404:
        return _fail(source, "recurso não encontrado na fonte (HTTP 404)", **extra)
    return _fail(source, f"a fonte respondeu HTTP {result.status}", **extra)


def _fetch_safe(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = _MAX_BODY_BYTES,
    timeout: float = 20.0,
) -> FetchResult | dict[str, Any]:
    """Chama FETCH e converte falha de rede em dict de erro (sem exceção)."""
    try:
        return FETCH(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=hosts,
            max_bytes=max_bytes,
            timeout=timeout,
        )
    except (NetworkError, ValueError, OSError) as exc:
        return _fail(source, f"falha de rede ao consultar a fonte: {exc}")


def _parse_json_body(source: str, result: FetchResult) -> Any | dict[str, Any]:
    """Decodifica o corpo JSON de uma resposta ou devolve dict de erro."""
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _fail(source, "a fonte retornou JSON inválido", status=result.status)


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = _MAX_BODY_BYTES,
    timeout: float = 20.0,
) -> Any | dict[str, Any]:
    """Busca JSON; erro HTTP ou JSON inválido vira dict ``ok`` False."""
    result = _fetch_safe(
        source, url, hosts,
        method=method, headers=headers, body=body,
        max_bytes=max_bytes, timeout=timeout,
    )
    if isinstance(result, dict):
        return result
    if result.status >= 400:
        return _remote_error(source, result)
    return _parse_json_body(source, result)


def _is_error(value: Any) -> bool:
    """Diz se um retorno de ``_fetch_*`` é um dict de erro remoto."""
    return isinstance(value, dict) and value.get("ok") is False


# ---------------------------------------------------------------------------
# Yandex Images — busca reversa de imagem
# ---------------------------------------------------------------------------

def yandex_image_search_url(image_url: Any) -> dict[str, Any]:
    """Monta a URL de busca reversa do Yandex Images para uma imagem.

    O Yandex aceita a URL pública da imagem como parâmetro; a busca em
    si é feita no navegador. Não há chave nem chamada de rede aqui.
    """
    url = _validate_url(image_url, "image_url")
    params = urlencode({"rpt": "imageview", "url": url})
    return {
        "source": "yandex_images",
        "ok": True,
        "image_url": url,
        "search_url": f"{YANDEX_URL}?{params}",
        "note": "Abra a URL no navegador; o Yandex pode pedir verificação anti-robô.",
    }


def yandex_reverse_image_search(image_url: Any) -> dict[str, Any]:
    """Busca reversa de imagem no Yandex Images (página de resultados).

    Devolve a URL de busca e tenta ler a página de resultados com um
    parse tolerante (conta itens de resultado e extrai o título). Se o
    Yandex bloquear o acesso automatizado, a URL de busca continua
    válida para uso manual e o erro vem registrado no retorno.
    """
    built = yandex_image_search_url(image_url)
    search_url = built["search_url"]
    result = _fetch_safe(
        "yandex_images", search_url, YANDEX_HOSTS,
        headers={"Accept": "text/html"},
        max_bytes=2 * 1024 * 1024,
    )
    if isinstance(result, dict):
        built.update(result)
        built["fetched"] = False
        return built
    if result.status >= 400:
        error = _remote_error("yandex_images", result)
        built.update(error)
        built["fetched"] = False
        return built
    page = result.body.decode("utf-8", errors="replace")
    title = re.search(r"<title>(.*?)</title>", page, re.IGNORECASE | re.DOTALL)
    result_count = len(re.findall(r"serp-item", page))
    built.update({
        "fetched": True,
        "status": result.status,
        "page_title": title.group(1).strip()[:200] if title else None,
        "result_items_found": result_count,
        "note": (
            "Contagem aproximada de itens na página (parse tolerante); "
            "para a lista completa de correspondências, abra a search_url."
        ),
    })
    return built


# ---------------------------------------------------------------------------
# Open-Meteo — clima atual, previsão e histórico
# ---------------------------------------------------------------------------

def openmeteo_forecast(lat: Any, lon: Any, *, days: Any = 3) -> dict[str, Any]:
    """Clima atual e previsão do Open-Meteo para uma coordenada.

    Sem chave. Devolve temperatura, umidade, vento e a previsão
    horária de temperatura e probabilidade de chuva.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    days_i = int(_validate_number(days, "days"))
    if not 1 <= days_i <= 16:
        raise ValidationError("days deve estar entre 1 e 16", field="days")
    params = urlencode({
        "latitude": f"{lat_f:.6f}",
        "longitude": f"{lon_f:.6f}",
        "current": "temperature_2m,relative_humidity_2m,wind_speed_10m,weather_code",
        "hourly": "temperature_2m,precipitation_probability",
        "forecast_days": str(days_i),
        "timezone": "auto",
    })
    payload = _fetch_json(
        "open_meteo", f"{OPENMETEO_FORECAST_URL}?{params}", OPENMETEO_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("open_meteo", "o Open-Meteo retornou uma resposta inválida")
    current = payload.get("current") if isinstance(payload.get("current"), dict) else {}
    hourly = payload.get("hourly") if isinstance(payload.get("hourly"), dict) else {}
    return {
        "source": "open_meteo",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "timezone": payload.get("timezone"),
        "current": {
            "temperature_2m": current.get("temperature_2m"),
            "relative_humidity_2m": current.get("relative_humidity_2m"),
            "wind_speed_10m": current.get("wind_speed_10m"),
            "weather_code": current.get("weather_code"),
            "time": current.get("time"),
        },
        "hourly": {
            "time": hourly.get("time") or [],
            "temperature_2m": hourly.get("temperature_2m") or [],
            "precipitation_probability": hourly.get("precipitation_probability") or [],
        },
    }


def openmeteo_archive(
    lat: Any, lon: Any, start_date: Any, end_date: Any
) -> dict[str, Any]:
    """Clima histórico do Open-Meteo (desde 1940) para uma coordenada.

    Sem chave. Devolve temperatura máxima/mínima e precipitação
    diárias no intervalo pedido.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    start_d, end_d = _validate_date_range(start_date, end_date)
    if start_d < date(1940, 1, 1):
        raise ValidationError(
            "o arquivo do Open-Meteo começa em 1940-01-01", field="start_date"
        )
    if end_d > date.today():
        raise ValidationError(
            "end_date não pode ser uma data futura", field="end_date"
        )
    params = urlencode({
        "latitude": f"{lat_f:.6f}",
        "longitude": f"{lon_f:.6f}",
        "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(),
        "daily": "temperature_2m_max,temperature_2m_min,precipitation_sum",
        "timezone": "auto",
    })
    payload = _fetch_json(
        "open_meteo", f"{OPENMETEO_ARCHIVE_URL}?{params}", OPENMETEO_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("open_meteo", "o Open-Meteo retornou uma resposta inválida")
    daily = payload.get("daily") if isinstance(payload.get("daily"), dict) else {}
    return {
        "source": "open_meteo",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(),
        "daily": {
            "time": daily.get("time") or [],
            "temperature_2m_max": daily.get("temperature_2m_max") or [],
            "temperature_2m_min": daily.get("temperature_2m_min") or [],
            "precipitation_sum": daily.get("precipitation_sum") or [],
        },
    }


# ---------------------------------------------------------------------------
# NASA FIRMS — focos de incêndio e anomalias térmicas
# ---------------------------------------------------------------------------

def firms_active_fires(
    bbox: Any, *, sensor: Any = "viirs-snpp", days: Any = 1, limit: Any = 100
) -> dict[str, Any]:
    """Focos de incêndio ativos (NASA FIRMS) dentro de uma bbox.

    Sem chave: usa os arquivos CSV públicos globais do FIRMS e filtra
    as linhas pela bbox localmente. ``sensor`` pode ser ``modis``,
    ``viirs-snpp`` ou ``viirs-noaa20``; ``days`` é 1 (24h) ou 7.
    """
    west, south, east, north = _validate_bbox(bbox)
    sensor_key = str(sensor).strip().lower()
    if sensor_key not in _FIRMS_SOURCES:
        raise ValidationError(
            "sensor deve ser 'modis', 'viirs-snpp' ou 'viirs-noaa20'",
            field="sensor",
        )
    days_i = int(_validate_number(days, "days"))
    if days_i not in (1, 7):
        raise ValidationError("days deve ser 1 ou 7", field="days")
    limit_i = int(_validate_number(limit, "limit"))
    if not 1 <= limit_i <= _MAX_FIRMS_ROWS:
        raise ValidationError(
            f"limit deve estar entre 1 e {_MAX_FIRMS_ROWS}", field="limit"
        )
    span = "24h" if days_i == 1 else "7d"
    filename = _FIRMS_SOURCES[sensor_key].format(span=span)
    url = f"{FIRMS_URL}/data/active_fire/{_FIRMS_DIRS[sensor_key]}/csv/{filename}"
    result = _fetch_safe(
        "nasa_firms", url, FIRMS_HOSTS,
        headers={"Accept": "text/csv"},
        max_bytes=16 * 1024 * 1024,
        timeout=30.0,
    )
    if isinstance(result, dict):
        return result
    if result.status >= 400:
        return _remote_error("nasa_firms", result)
    text = result.body.decode("utf-8", errors="replace")
    fires: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        try:
            row_lat = float(row.get("latitude", ""))
            row_lon = float(row.get("longitude", ""))
        except (TypeError, ValueError):
            continue
        if not (south <= row_lat <= north and west <= row_lon <= east):
            continue
        fires.append({
            "latitude": row_lat,
            "longitude": row_lon,
            "brightness": _to_float(row.get("brightness")),
            "frp": _to_float(row.get("frp")),
            "acq_date": row.get("acq_date"),
            "acq_time": row.get("acq_time"),
            "satellite": row.get("satellite"),
            "instrument": row.get("instrument"),
            "confidence": row.get("confidence"),
            "daynight": row.get("daynight"),
        })
        if len(fires) >= limit_i:
            break
    return {
        "source": "nasa_firms",
        "ok": True,
        "sensor": sensor_key,
        "days": days_i,
        "bbox": [west, south, east, north],
        "fire_count": len(fires),
        "truncated": len(fires) >= limit_i,
        "fires": fires,
    }


def firms_fire_map_url(bbox: Any) -> dict[str, Any]:
    """Monta a URL do mapa web do FIRMS para uma bbox (sem rede)."""
    west, south, east, north = _validate_bbox(bbox)
    params = urlencode({
        "extent": f"{west},{south},{east},{north}",
        "layers": "active-fires",
    })
    return {
        "source": "nasa_firms",
        "ok": True,
        "bbox": [west, south, east, north],
        "map_url": f"{FIRMS_URL}/map/?{params}",
    }


def _to_float(value: Any) -> float | None:
    """Converte um campo CSV para float ou devolve None."""
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Sentinel Hub / Copernicus — imagens Sentinel-2
# ---------------------------------------------------------------------------

def copernicus_browser_url(
    lat: Any, lon: Any, when: Any | None = None
) -> dict[str, Any]:
    """Monta a URL do navegador do Copernicus Data Space para um ponto.

    Sem chave e sem rede: abre o visualizador Sentinel-2 centrado na
    coordenada (e na data, quando informada).
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    params: dict[str, str] = {
        "lat": f"{lat_f:.6f}",
        "lng": f"{lon_f:.6f}",
        "zoom": "12",
        "preset": "TRUE_COLOR",
    }
    if when is not None:
        params["date"] = _validate_date(when, "date").isoformat()
    return {
        "source": "copernicus",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "browser_url": f"{COPERNICUS_BROWSER_URL}?{urlencode(params)}",
        "note": "Download de imagens em resolução total pode pedir conta grátis.",
    }


def copernicus_stac_search(
    bbox: Any, start_date: Any, end_date: Any, *, limit: Any = 10
) -> dict[str, Any]:
    """Busca cenas Sentinel-2 no catálogo STAC do Copernicus Data Space.

    Sem chave para a busca. Se ``COPERNICUS_TOKEN`` estiver definido
    no ambiente, o token é enviado como Bearer (necessário para
    baixar os produtos em resolução total).
    """
    west, south, east, north = _validate_bbox(bbox)
    start_d, end_d = _validate_date_range(start_date, end_date)
    limit_i = int(_validate_number(limit, "limit"))
    if not 1 <= limit_i <= _MAX_ITEMS:
        raise ValidationError(
            f"limit deve estar entre 1 e {_MAX_ITEMS}", field="limit"
        )
    body = json.dumps({
        "collections": ["SENTINEL-2"],
        "bbox": [west, south, east, north],
        "datetime": f"{start_d.isoformat()}T00:00:00Z/{end_d.isoformat()}T23:59:59Z",
        "limit": limit_i,
    }).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    token = os.environ.get("COPERNICUS_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = _fetch_json(
        "copernicus", COPERNICUS_STAC_URL, COPERNICUS_HOSTS,
        method="POST", headers=headers, body=body,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("copernicus", "o Copernicus retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        items.append({
            "id": feature.get("id"),
            "datetime": props.get("datetime"),
            "cloud_cover": props.get("eo:cloud_cover"),
            "platform": props.get("platform"),
            "bbox": feature.get("bbox"),
        })
    return {
        "source": "copernicus",
        "ok": True,
        "bbox": [west, south, east, north],
        "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(),
        "authenticated": bool(token),
        "scene_count": len(items),
        "scenes": items,
    }


# ---------------------------------------------------------------------------
# NASA Worldview — imagens de satélite diárias
# ---------------------------------------------------------------------------

def worldview_snapshot_url(
    lat: Any, lon: Any, when: Any, *, layer: Any = "VIIRS_SNPP_CorrectedReflectance_TrueColor"
) -> dict[str, Any]:
    """Monta a URL do Worldview para uma coordenada, data e camada.

    Sem chave e sem rede: abre o visualizador com a camada de
    reflectância de cor verdadeira do VIIRS/MODIS.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    when_d = _validate_date(when, "date")
    layer_name = _validate_text(layer, "layer", max_len=120)
    if layer_name not in _WORLDVIEW_LAYERS:
        raise ValidationError(
            f"layer desconhecida: {layer_name!r}", field="layer"
        )
    span = 1.0
    bbox = f"{lon_f - span},{lat_f - span},{lon_f + span},{lat_f + span}"
    params = urlencode({
        "v": bbox,
        "l": layer_name,
        "t": when_d.isoformat(),
    })
    return {
        "source": "nasa_worldview",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "date": when_d.isoformat(),
        "layer": layer_name,
        "viewer_url": f"{WORLDVIEW_URL}/?{params}",
    }


def worldview_snapshot_info(
    lat: Any, lon: Any, when: Any, *,
    layer: Any = "VIIRS_SNPP_CorrectedReflectance_TrueColor",
    width: Any = 1024, height: Any = 768,
) -> dict[str, Any]:
    """Verifica a imagem de satélite do Worldview para local e data.

    Sem chave. Faz um HEAD no serviço de snapshot e devolve os
    metadados da imagem (tipo, tamanho, URL final) sem baixar o
    arquivo; a URL pode ser aberta no navegador.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    when_d = _validate_date(when, "date")
    layer_name = _validate_text(layer, "layer", max_len=120)
    if layer_name not in _WORLDVIEW_LAYERS:
        raise ValidationError(
            f"layer desconhecida: {layer_name!r}", field="layer"
        )
    width_i = int(_validate_number(width, "width"))
    height_i = int(_validate_number(height, "height"))
    if not 64 <= width_i <= 4096 or not 64 <= height_i <= 4096:
        raise ValidationError("width/height devem estar entre 64 e 4096", field="width")
    span = 1.0
    bbox = f"{lon_f - span:.6f},{lat_f - span:.6f},{lon_f + span:.6f},{lat_f + span:.6f}"
    params = urlencode({
        "REQUEST": "GetSnapshot",
        "LAYERS": layer_name,
        "CRS": "EPSG:4326",
        "BBOX": bbox,
        "FORMAT": "image/jpeg",
        "WIDTH": str(width_i),
        "HEIGHT": str(height_i),
        "ts": when_d.isoformat(),
    })
    snapshot_url = f"{WORLDVIEW_SNAPSHOT_URL}?{params}"
    result = _fetch_safe(
        "nasa_worldview", snapshot_url, WORLDVIEW_HOSTS, method="HEAD"
    )
    if isinstance(result, dict):
        result["snapshot_url"] = snapshot_url
        return result
    if result.status >= 400:
        error = _remote_error("nasa_worldview", result)
        error["snapshot_url"] = snapshot_url
        return error
    return {
        "source": "nasa_worldview",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "date": when_d.isoformat(),
        "layer": layer_name,
        "snapshot_url": snapshot_url,
        "final_url": result.final_url,
        "status": result.status,
        "content_type": _header(result.headers, "content-type"),
        "content_length": _header(result.headers, "content-length"),
        "sha256": result.sha256,
    }


# ---------------------------------------------------------------------------
# Mapillary — fotos de rua open source
# ---------------------------------------------------------------------------

def mapillary_map_url(lat: Any, lon: Any, *, zoom: Any = 16) -> dict[str, Any]:
    """Monta a URL do visualizador Mapillary para uma coordenada.

    Sem chave e sem rede: abre o mapa de fotos de rua no ponto.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    zoom_i = int(_validate_number(zoom, "zoom"))
    if not 1 <= zoom_i <= 20:
        raise ValidationError("zoom deve estar entre 1 e 20", field="zoom")
    params = urlencode({
        "lat": f"{lat_f:.6f}",
        "lng": f"{lon_f:.6f}",
        "z": str(zoom_i),
    })
    return {
        "source": "mapillary",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "map_url": f"{MAPILLARY_URL}?{params}",
    }


def mapillary_image_page_url(image_id: Any) -> dict[str, Any]:
    """Monta a URL da página de uma foto do Mapillary pelo id."""
    image_id_text = _validate_text(image_id, "image_id", max_len=64)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", image_id_text):
        raise ValidationError("image_id inválido", field="image_id")
    return {
        "source": "mapillary",
        "ok": True,
        "image_id": image_id_text,
        "page_url": f"https://www.mapillary.com/app/?pKey={quote(image_id_text, safe='')}",
    }


def mapillary_images_near(
    lat: Any, lon: Any, *, radius_m: Any = 100, limit: Any = 10
) -> dict[str, Any]:
    """Lista fotos de rua do Mapillary perto de uma coordenada.

    Usa a API Graph do Mapillary, que exige o token de acesso em
    ``MAPILLARY_TOKEN`` (variável de ambiente). Sem o token, o
    retorno informa a falta da chave e sugere o ``mapillary_map_url``
    (visualizador web, sem chave).
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius(radius_m, maximum=10000.0)
    limit_i = int(_validate_number(limit, "limit"))
    if not 1 <= limit_i <= _MAX_ITEMS:
        raise ValidationError(
            f"limit deve estar entre 1 e {_MAX_ITEMS}", field="limit"
        )
    token = os.environ.get("MAPILLARY_TOKEN")
    if not token:
        return _fail(
            "mapillary",
            "a API do Mapillary exige MAPILLARY_TOKEN no ambiente; "
            "use mapillary_map_url para o visualizador web sem chave",
            needs_key=True,
        )
    delta = radius / 111320.0
    bbox = (
        f"{lon_f - delta:.6f},{lat_f - delta:.6f},"
        f"{lon_f + delta:.6f},{lat_f + delta:.6f}"
    )
    params = urlencode({
        "access_token": token,
        "bbox": bbox,
        "fields": "id,computed_geometry,captured_at,creator",
        "limit": str(limit_i),
    })
    payload = _fetch_json(
        "mapillary", f"{MAPILLARY_GRAPH_URL}?{params}", MAPILLARY_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("mapillary", "o Mapillary retornou uma resposta inválida")
    items: list[dict[str, Any]] = []
    for entry in payload.get("data") or []:
        if not isinstance(entry, dict):
            continue
        geometry = entry.get("computed_geometry")
        coords = geometry.get("coordinates") if isinstance(geometry, dict) else None
        items.append({
            "id": entry.get("id"),
            "captured_at": entry.get("captured_at"),
            "longitude": coords[0] if isinstance(coords, list) and len(coords) > 0 else None,
            "latitude": coords[1] if isinstance(coords, list) and len(coords) > 1 else None,
            "creator": (entry.get("creator") or {}).get("username")
            if isinstance(entry.get("creator"), dict) else None,
        })
    return {
        "source": "mapillary",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "radius_m": radius,
        "image_count": len(items),
        "images": items,
    }


# ---------------------------------------------------------------------------
# SunCalc — posição do sol/lua (cálculo local, stdlib) + URL do site
# ---------------------------------------------------------------------------

def suncalc_url(lat: Any, lon: Any, when: Any | None = None) -> dict[str, Any]:
    """Monta a URL do SunCalc para um local (e data, quando informada).

    Sem chave e sem rede: abre o site com sol, lua e sombras do ponto.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    fragment = f"{lat_f:.6f},{lon_f:.6f},15"
    if when is not None:
        when_d = _validate_date(when, "date")
        fragment += f"/{when_d.isoformat()}/12:00"
    return {
        "source": "suncalc",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "url": f"{SUNCALC_URL}/#/{fragment}",
    }


def _julian_day(moment: datetime) -> float:
    """Dia juliano de um instante UTC (algoritmo padrão, sem dependências)."""
    unix_epoch_jd = 2440587.5
    return moment.timestamp() / 86400.0 + unix_epoch_jd


def _sun_declination_and_eqtime(moment: datetime) -> tuple[float, float]:
    """Declinação solar (rad) e equação do tempo (min) — algoritmo NOAA."""
    julian_century = (_julian_day(moment) - 2451545.0) / 36525.0
    geom_mean_long = (280.46646 + julian_century * (36000.76983 + julian_century * 0.0003032)) % 360.0
    geom_mean_anom = 357.52911 + julian_century * (35999.05029 - 0.0001537 * julian_century)
    eccent = 0.016708634 - julian_century * (0.000042037 + 0.0000001267 * julian_century)
    sun_eq_center = (
        math.sin(math.radians(geom_mean_anom)) * (1.9462 - julian_century * (0.004817 + 0.000014 * julian_century))
        + math.sin(math.radians(2.0 * geom_mean_anom)) * (0.019993 - 0.000101 * julian_century)
        + math.sin(math.radians(3.0 * geom_mean_anom)) * 0.000289
    )
    sun_true_long = geom_mean_long + sun_eq_center
    sun_app_long = sun_true_long - 0.00569 - 0.00478 * math.sin(math.radians(125.04 - 1934.136 * julian_century))
    mean_obliq = 23.0 + (26.0 + (21.448 - julian_century * (46.815 + julian_century * (0.00059 - julian_century * 0.001813))) / 60.0) / 60.0
    obliq_corr = mean_obliq + 0.00256 * math.cos(math.radians(125.04 - 1934.136 * julian_century))
    declination = math.asin(math.sin(math.radians(obliq_corr)) * math.sin(math.radians(sun_app_long)))
    var_y = math.tan(math.radians(obliq_corr / 2.0)) ** 2
    eq_time = 4.0 * math.degrees(
        var_y * math.sin(2.0 * math.radians(geom_mean_long))
        - 2.0 * eccent * math.sin(math.radians(geom_mean_anom))
        + 4.0 * eccent * var_y * math.sin(math.radians(geom_mean_anom)) * math.cos(2.0 * math.radians(geom_mean_long))
        - 0.5 * var_y * var_y * math.sin(4.0 * math.radians(geom_mean_long))
        - 1.25 * eccent * eccent * math.sin(2.0 * math.radians(geom_mean_anom))
    )
    return declination, eq_time


def _minutes_to_iso(day: date, minutes: float) -> str:
    """Converte minutos desde 00:00 UTC de um dia em ISO UTC."""
    base = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    moment = base + timedelta(minutes=minutes)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def suncalc_sun_times(lat: Any, lon: Any, when: Any) -> dict[str, Any]:
    """Nascer e pôr do sol, meio-dia solar e duração do dia (cálculo local).

    Não há API pública do SunCalc: o cálculo é feito localmente com o
    algoritmo do NOAA (só stdlib), sem nenhuma chamada de rede. Os
    horários saem em UTC; some o fuso local para a hora do lugar.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    when_d = _validate_date(when, "date")
    noon = datetime(when_d.year, when_d.month, when_d.day, 12, 0, tzinfo=timezone.utc)
    declination, eq_time = _sun_declination_and_eqtime(noon)
    lat_rad = math.radians(lat_f)
    cos_zenith = math.cos(math.radians(90.833))
    cos_ha = (
        cos_zenith - math.sin(lat_rad) * math.sin(declination)
    ) / (math.cos(lat_rad) * math.cos(declination))
    if cos_ha > 1.0:
        return {
            "source": "suncalc",
            "ok": True,
            "latitude": lat_f,
            "longitude": lon_f,
            "date": when_d.isoformat(),
            "polar_night": True,
            "sunrise_utc": None,
            "sunset_utc": None,
            "solar_noon_utc": None,
            "day_length_minutes": 0,
            "note": "Sol abaixo do horizonte o dia todo (noite polar).",
        }
    if cos_ha < -1.0:
        return {
            "source": "suncalc",
            "ok": True,
            "latitude": lat_f,
            "longitude": lon_f,
            "date": when_d.isoformat(),
            "midnight_sun": True,
            "sunrise_utc": None,
            "sunset_utc": None,
            "solar_noon_utc": None,
            "day_length_minutes": 1440,
            "note": "Sol acima do horizonte o dia todo (sol da meia-noite).",
        }
    hour_angle = math.degrees(math.acos(cos_ha))
    solar_noon_min = 720.0 - 4.0 * lon_f - eq_time
    sunrise_min = solar_noon_min - 4.0 * hour_angle
    sunset_min = solar_noon_min + 4.0 * hour_angle
    return {
        "source": "suncalc",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "date": when_d.isoformat(),
        "sunrise_utc": _minutes_to_iso(when_d, sunrise_min),
        "sunset_utc": _minutes_to_iso(when_d, sunset_min),
        "solar_noon_utc": _minutes_to_iso(when_d, solar_noon_min),
        "day_length_minutes": round(sunset_min - sunrise_min),
        "method": "cálculo local (algoritmo NOAA, stdlib)",
    }


def suncalc_sun_position(lat: Any, lon: Any, moment: Any) -> dict[str, Any]:
    """Altura e azimute do sol para um instante (cálculo local, stdlib).

    ``moment`` aceita ISO (``2026-12-07T12:00:00Z``) ou ``datetime``.
    A altura negativa indica sol abaixo do horizonte. Sem rede.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    if isinstance(moment, datetime):
        when_dt = moment
    elif isinstance(moment, str):
        text = moment.strip().replace("Z", "+00:00")
        try:
            when_dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValidationError(
                f"moment inválido (esperado ISO): {moment!r}", field="moment"
            ) from exc
    else:
        raise ValidationError("moment deve ser ISO ou datetime", field="moment")
    if when_dt.tzinfo is None:
        when_dt = when_dt.replace(tzinfo=timezone.utc)
    when_utc = when_dt.astimezone(timezone.utc)
    declination, eq_time = _sun_declination_and_eqtime(when_utc)
    lat_rad = math.radians(lat_f)
    time_offset = eq_time + 4.0 * lon_f
    tst = (
        when_utc.hour * 60.0 + when_utc.minute + when_utc.second / 60.0 + time_offset
    ) % 1440.0
    hour_angle = tst / 4.0 - 180.0
    if hour_angle < -180.0:
        hour_angle += 360.0
    ha_rad = math.radians(hour_angle)
    cos_zenith = (
        math.sin(lat_rad) * math.sin(declination)
        + math.cos(lat_rad) * math.cos(declination) * math.cos(ha_rad)
    )
    cos_zenith = max(-1.0, min(1.0, cos_zenith))
    zenith = math.acos(cos_zenith)
    altitude = 90.0 - math.degrees(zenith)
    azimuth = math.degrees(math.atan2(
        math.sin(ha_rad),
        math.cos(ha_rad) * math.sin(lat_rad) - math.tan(declination) * math.cos(lat_rad),
    )) + 180.0
    return {
        "source": "suncalc",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "moment_utc": when_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "altitude_deg": round(altitude, 2),
        "azimuth_deg": round(azimuth % 360.0, 2),
        "above_horizon": altitude > 0,
        "shadow_direction_deg": round((azimuth + 180.0) % 360.0, 2),
        "method": "cálculo local (algoritmo NOAA, stdlib)",
    }


def suncalc_moon_info(when: Any) -> dict[str, Any]:
    """Fase e iluminação da lua para uma data (cálculo local, stdlib).

    Sem rede. A idade da lua é contada a partir da lua nova de
    referência (2000-01-06 18:14 UTC) e o mês sinódico de 29,53 dias.
    """
    when_d = _validate_date(when, "date")
    reference = datetime(2000, 1, 6, 18, 14, tzinfo=timezone.utc)
    target = datetime(when_d.year, when_d.month, when_d.day, 12, 0, tzinfo=timezone.utc)
    age = ((target - reference).total_seconds() / 86400.0) % 29.530588853
    illumination = (1.0 - math.cos(2.0 * math.pi * age / 29.530588853)) / 2.0
    if age < 1.84566 or age >= 27.68493:
        phase = "lua nova"
    elif age < 5.53699:
        phase = "lua crescente"
    elif age < 9.22831:
        phase = "quarto crescente"
    elif age < 12.91963:
        phase = "gibosa crescente"
    elif age < 16.61096:
        phase = "lua cheia"
    elif age < 20.30228:
        phase = "gibosa minguante"
    elif age < 23.99361:
        phase = "quarto minguante"
    else:
        phase = "lua minguante"
    return {
        "source": "suncalc",
        "ok": True,
        "date": when_d.isoformat(),
        "moon_age_days": round(age, 2),
        "illumination": round(illumination, 3),
        "phase": phase,
        "method": "cálculo local (stdlib)",
    }


# ---------------------------------------------------------------------------
# GeoHints — referência local de dicas de geolocalização (sem API)
# ---------------------------------------------------------------------------

_GEOHINTS_TIPS: dict[str, list[dict[str, str]]] = {
    "placas": [
        {"hint": "Formato e cor das placas de trânsito e de veículos variam por país e estado.", "check": "Compare o desenho da placa com o guia de placas do país suspeito."},
        {"hint": "Placas de rua, nomes de ruas e numeração seguem padrões locais.", "check": "Leia o idioma e o formato do endereço na placa."},
        {"hint": "Sinais de trânsito (pare, velocidade, advertência) têm formato por país.", "check": "O formato octogonal de PARE é quase universal; o resto varia."},
    ],
    "vegetacao": [
        {"hint": "Espécies de árvores e palmeiras delimitam zonas climáticas.", "check": "Palmeiras altas sugerem clima tropical/subtropical; coníferas, clima frio."},
        {"hint": "Tipo de solo e cor da terra aparecem em estradas de terra e obras.", "check": "Solo vermelho (laterita) é comum no Brasil central e na África."},
        {"hint": "Vegetação rasteira, cactos e arbustos indicam clima árido.", "check": "Compare com a flora típica da região suspeita."},
    ],
    "postes": [
        {"hint": "Postes de energia e de telefone têm desenho e isoladores próprios por país.", "check": "Conte os fios e observe o formato do topo do poste."},
        {"hint": "Postes com transformador, placas ou adesivos de concessionária.", "check": "O nome da concessionária no poste pode indicar estado ou cidade."},
        {"hint": "Iluminação pública (lâmpada, braço, cor da luz) varia por município.", "check": "Lâmpadas de vapor de sódio (laranja) vs. LED (branco)."},
    ],
    "arquitetura": [
        {"hint": "Telhados, janelas, varandas e materiais de construção seguem tradições locais.", "check": "Telhado de telha colonial sugere Brasil/Portugal; telhado íngreme, neve."},
        {"hint": "Grades, muros e cercas têm padrões regionais.", "check": "Muros altos com caco de vidro são comuns em residências brasileiras."},
        {"hint": "Estilo de prédios públicos, igrejas e estações indica época e país.", "check": "Compare o estilo com o patrimônio da cidade suspeita."},
    ],
    "idioma": [
        {"hint": "Letreiros, anúncios e outdoors revelam o idioma e o alfabeto local.", "check": "Transcreva o texto visível e identifique o idioma."},
        {"hint": "Nomes de lojas e marcas podem ser cadeias regionais.", "check": "Busque a marca: a área de atuação dela delimita a região."},
        {"hint": "Moedas, preços e formatos de número em cartazes.", "check": "Símbolo da moeda e separador decimal variam por país."},
    ],
    "veiculos": [
        {"hint": "Lado da pista em que os carros circulam (direita ou esquerda).", "check": "Tráfego pela esquerda indica ex-colônia britânica, Japão, Austrália etc."},
        {"hint": "Modelos de carro, cor de táxi e placas de veículos.", "check": "Modelos vendidos só em certos mercados delimitam o país."},
        {"hint": "Faixas da pista, zebras e semáforos.", "check": "A cor e o desenho da faixa central variam por país."},
    ],
    "clima": [
        {"hint": "Sombras indicam hemisfério e hora aproximada (veja suncalc).", "check": "Sombra para o sul ao meio-dia indica hemisfério norte; para o norte, hemisfério sul."},
        {"hint": "Roupa das pessoas e vegetação indicam a estação do ano.", "check": "Cruze a estação com o hemisfério para estimar a data."},
        {"hint": "Neve, chuva ou céu limpo combinados com a data da foto.", "check": "Compare com o clima histórico do Open-Meteo na data suspeita."},
    ],
    "infraestrutura": [
        {"hint": "Trilhos, estações e sinalização ferroviária (veja OpenRailwayMap).", "check": "Bitola, catenária e placas de estação variam por país."},
        {"hint": "Cabos, antenas e caixas de telecomunicação.", "check": "O formato da caixa de distribuição varia por operadora e país."},
        {"hint": "Hidrantes, bueiros e tampas de rua com nome da cidade.", "check": "Tampas de bueiro às vezes trazem o nome do município."},
    ],
}


def geohints_tips(category: Any | None = None) -> dict[str, Any]:
    """Devolve as dicas estruturadas de geolocalização (GeoHints).

    O GeoHints não tem API: esta é só uma tabela local de referência
    para o analista. ``category`` filtra uma categoria (placas,
    vegetação, postes, arquitetura, idioma, veículos, clima ou
    infraestrutura); sem ela, devolve todas. Sem rede e sem chave.
    """
    if category is None:
        return {
            "source": "geohints",
            "ok": True,
            "categories": sorted(_GEOHINTS_TIPS),
            "tips": {name: list(items) for name, items in _GEOHINTS_TIPS.items()},
            "note": "Referência local; o GeoHints não oferece API.",
        }
    key = str(category).strip().lower()
    if key not in _GEOHINTS_TIPS:
        raise ValidationError(
            "categoria desconhecida; use: " + ", ".join(sorted(_GEOHINTS_TIPS)),
            field="category",
        )
    return {
        "source": "geohints",
        "ok": True,
        "category": key,
        "tips": list(_GEOHINTS_TIPS[key]),
        "note": "Referência local; o GeoHints não oferece API.",
    }


# ---------------------------------------------------------------------------
# OpenRailwayMap — mapa ferroviário (tiles + Overpass)
# ---------------------------------------------------------------------------

def openrailwaymap_url(lat: Any, lon: Any, *, zoom: Any = 14) -> dict[str, Any]:
    """Monta a URL do OpenRailwayMap para uma coordenada (sem rede)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    zoom_i = int(_validate_number(zoom, "zoom"))
    if not 1 <= zoom_i <= 19:
        raise ValidationError("zoom deve estar entre 1 e 19", field="zoom")
    return {
        "source": "openrailwaymap",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "map_url": (
            f"{OPENRAILWAYMAP_URL}/?lat={lat_f:.6f}&lon={lon_f:.6f}"
            f"&zoom={zoom_i}&style=standard"
        ),
    }


def openrailwaymap_tile_url(z: Any, x: Any, y: Any) -> dict[str, Any]:
    """Monta a URL de um tile do OpenRailwayMap (z/x/y, sem rede)."""
    z_i = int(_validate_number(z, "z"))
    x_i = int(_validate_number(x, "x"))
    y_i = int(_validate_number(y, "y"))
    if not 0 <= z_i <= 19:
        raise ValidationError("z deve estar entre 0 e 19", field="z")
    limit = 2 ** z_i
    if not 0 <= x_i < limit or not 0 <= y_i < limit:
        raise ValidationError("x/y fora do intervalo para o zoom", field="x")
    return {
        "source": "openrailwaymap",
        "ok": True,
        "z": z_i,
        "x": x_i,
        "y": y_i,
        "tile_url": OPENRAILWAYMAP_TILE_URL.format(z=z_i, x=x_i, y=y_i),
    }


def openrailwaymap_stations_near(
    lat: Any, lon: Any, *, radius_m: Any = 2000, limit: Any = 20
) -> dict[str, Any]:
    """Lista estações ferroviárias perto de uma coordenada (Overpass).

    Sem chave: consulta a API Overpass com a tag ``railway=station``
    ao redor do ponto. A Overpass tem cota pública; HTTP 429 vem
    registrado no retorno com o Retry-After.
    """
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius(radius_m, maximum=50000.0)
    limit_i = int(_validate_number(limit, "limit"))
    if not 1 <= limit_i <= _MAX_ITEMS:
        raise ValidationError(
            f"limit deve estar entre 1 e {_MAX_ITEMS}", field="limit"
        )
    query = (
        "[out:json][timeout:25];"
        f"node[railway=station](around:{int(radius)},{lat_f:.6f},{lon_f:.6f});"
        "out body;"
    )
    body = urlencode({"data": query}).encode("utf-8")
    payload = _fetch_json(
        "openrailwaymap", OVERPASS_URL, OPENRAILWAYMAP_HOSTS,
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=body,
        timeout=30.0,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("openrailwaymap", "a Overpass retornou uma resposta inválida")
    elements = payload.get("elements") if isinstance(payload.get("elements"), list) else []
    stations: list[dict[str, Any]] = []
    for element in elements:
        if not isinstance(element, dict):
            continue
        tags = element.get("tags") if isinstance(element.get("tags"), dict) else {}
        stations.append({
            "id": element.get("id"),
            "name": tags.get("name"),
            "latitude": element.get("lat"),
            "longitude": element.get("lon"),
            "operator": tags.get("operator"),
            "network": tags.get("network"),
            "station_type": tags.get("station"),
        })
        if len(stations) >= limit_i:
            break
    return {
        "source": "openrailwaymap",
        "ok": True,
        "latitude": lat_f,
        "longitude": lon_f,
        "radius_m": radius,
        "station_count": len(stations),
        "stations": stations,
    }


# ---------------------------------------------------------------------------
# Arquivo.pt — arquivo da web portuguesa
# ---------------------------------------------------------------------------

def arquivo_search_url(query: Any) -> dict[str, Any]:
    """Monta a URL de busca web do Arquivo.pt (sem rede)."""
    text = _validate_text(query, "query", max_len=300)
    return {
        "source": "arquivo_pt",
        "ok": True,
        "query": text,
        "search_url": f"https://arquivo.pt/wayback/cdx?url={quote(text, safe='')}",
        "web_url": f"https://arquivo.pt/textsearch?q={quote(text, safe='')}",
    }


def arquivo_text_search(query: Any, *, max_items: Any = 10) -> dict[str, Any]:
    """Busca texto no Arquivo.pt (conteúdo arquivado da web portuguesa).

    Sem chave. Devolve os itens arquivados com URL original, data da
    captura e título, quando disponíveis.
    """
    text = _validate_text(query, "query", max_len=300)
    max_i = int(_validate_number(max_items, "max_items"))
    if not 1 <= max_i <= _MAX_ITEMS:
        raise ValidationError(
            f"max_items deve estar entre 1 e {_MAX_ITEMS}", field="max_items"
        )
    params = urlencode({
        "versionHistory": text,
        "maxItems": str(max_i),
    })
    payload = _fetch_json(
        "arquivo_pt", f"{ARQUIVO_TEXTSEARCH_URL}?{params}", ARQUIVO_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("arquivo_pt", "o Arquivo.pt retornou uma resposta inválida")
    items_raw = payload.get("response_items")
    if not isinstance(items_raw, list):
        items_raw = []
    items: list[dict[str, Any]] = []
    for entry in items_raw:
        if not isinstance(entry, dict):
            continue
        items.append({
            "original_url": entry.get("originalURL"),
            "timestamp": entry.get("tstamp"),
            "date": entry.get("date"),
            "title": entry.get("title"),
            "mime_type": entry.get("mimeType"),
            "link": entry.get("linkToArchive"),
        })
    return {
        "source": "arquivo_pt",
        "ok": True,
        "query": text,
        "total_items": payload.get("totalItems"),
        "item_count": len(items),
        "items": items,
    }


def arquivo_wayback_lookup(url: Any, *, limit: Any = 20) -> dict[str, Any]:
    """Lista as capturas arquivadas de uma URL no Arquivo.pt (CDX).

    Sem chave. Devolve timestamp, URL original, status HTTP e tipo
    MIME de cada captura encontrada.
    """
    target = _validate_url(url, "url")
    limit_i = int(_validate_number(limit, "limit"))
    if not 1 <= limit_i <= 100:
        raise ValidationError("limit deve estar entre 1 e 100", field="limit")
    params = urlencode({
        "url": target,
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype",
        "limit": str(limit_i),
    })
    payload = _fetch_json(
        "arquivo_pt", f"{ARQUIVO_CDX_URL}?{params}", ARQUIVO_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, list):
        if isinstance(payload, dict):
            return payload
        return _fail("arquivo_pt", "o Arquivo.pt retornou uma resposta inválida")
    captures: list[dict[str, Any]] = []
    for row in payload:
        if not isinstance(row, list) or len(row) < 4:
            continue
        captures.append({
            "timestamp": row[0],
            "original_url": row[1],
            "status_code": row[2],
            "mime_type": row[3],
        })
    return {
        "source": "arquivo_pt",
        "ok": True,
        "url": target,
        "capture_count": len(captures),
        "captures": captures,
    }


# ---------------------------------------------------------------------------
# Catálogo de fontes
# ---------------------------------------------------------------------------

SOURCES: dict[str, dict] = {
    "yandex_images": {
        "name": "Yandex Images",
        "url": "https://yandex.com/images",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (busca reversa via web)",
        "functions": ["yandex_image_search_url", "yandex_reverse_image_search"],
    },
    "open_meteo": {
        "name": "Open-Meteo",
        "url": "https://open-meteo.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["openmeteo_forecast", "openmeteo_archive"],
    },
    "nasa_firms": {
        "name": "NASA FIRMS",
        "url": "https://firms.modaps.eosdis.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (CSV públicos)",
        "functions": ["firms_active_fires", "firms_fire_map_url"],
    },
    "copernicus": {
        "name": "Sentinel Hub / Copernicus",
        "url": "https://dataspace.copernicus.eu",
        "needs_key": False,
        "free_tier": "Conta grátis; token opcional (COPERNICUS_TOKEN) p/ download",
        "functions": ["copernicus_browser_url", "copernicus_stac_search"],
    },
    "nasa_worldview": {
        "name": "NASA Worldview",
        "url": "https://worldview.earthdata.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["worldview_snapshot_url", "worldview_snapshot_info"],
    },
    "mapillary": {
        "name": "Mapillary",
        "url": "https://www.mapillary.com",
        "needs_key": False,
        "free_tier": "Grátis na web; API com token (MAPILLARY_TOKEN)",
        "functions": [
            "mapillary_map_url",
            "mapillary_image_page_url",
            "mapillary_images_near",
        ],
    },
    "suncalc": {
        "name": "SunCalc",
        "url": "https://suncalc.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (cálculo local, sem API pública)",
        "functions": [
            "suncalc_url",
            "suncalc_sun_times",
            "suncalc_sun_position",
            "suncalc_moon_info",
        ],
    },
    "geohints": {
        "name": "GeoHints",
        "url": "https://geohints.com",
        "needs_key": False,
        "free_tier": "Grátis; sem API (tabela local de referência)",
        "functions": ["geohints_tips"],
    },
    "openrailwaymap": {
        "name": "OpenRailwayMap",
        "url": "https://www.openrailwaymap.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (tiles + Overpass)",
        "functions": [
            "openrailwaymap_url",
            "openrailwaymap_tile_url",
            "openrailwaymap_stations_near",
        ],
    },
    "arquivo_pt": {
        "name": "Arquivo.pt",
        "url": "https://arquivo.pt",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "arquivo_search_url",
            "arquivo_text_search",
            "arquivo_wayback_lookup",
        ],
    },
}

__all__ = [
    "FETCH",
    "SOURCES",
    "yandex_image_search_url",
    "yandex_reverse_image_search",
    "openmeteo_forecast",
    "openmeteo_archive",
    "firms_active_fires",
    "firms_fire_map_url",
    "copernicus_browser_url",
    "copernicus_stac_search",
    "worldview_snapshot_url",
    "worldview_snapshot_info",
    "mapillary_map_url",
    "mapillary_image_page_url",
    "mapillary_images_near",
    "suncalc_url",
    "suncalc_sun_times",
    "suncalc_sun_position",
    "suncalc_moon_info",
    "geohints_tips",
    "openrailwaymap_url",
    "openrailwaymap_tile_url",
    "openrailwaymap_stations_near",
    "arquivo_search_url",
    "arquivo_text_search",
    "arquivo_wayback_lookup",
]
