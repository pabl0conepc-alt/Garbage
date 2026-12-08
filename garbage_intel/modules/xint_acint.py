"""ACINT — inteligência acústica/sísmica e de sensores ambientais.

Cobre sismos (USGS, EMSC, GEOFON, IRIS/EarthScope, Raspberry Shake),
vulcões (Smithsonian GVP), boias oceânicas (NOAA NDBC), marés e nível
do mar (NOAA CO-OPS), condições marinhas (NOAA NWS, Open-Meteo Marine),
observação oceânica (IOOS, Argo), mapas de raios (LightningMaps) e
estações de referência GNSS (NOAA CORS, IGS).

Limitação LGPD: este módulo só consulta fontes públicas de sensores e
fenômenos naturais — sismos, vulcões, boias, marés, correntes, raios e
estações GNSS — e nunca trata dado pessoal. Nenhuma função intercepta,
decodifica ou vigia comunicação de ninguém; nada de busca facial ou
doxxing. As funções de rede usam só endpoints públicos sem chave; o
LightningMaps devolve só a URL do mapa público (os dados brutos de
raios são restritos a participantes da rede Blitzortung e não são
acessados aqui). Erros remotos viram ``{"ok": False, ...}`` sem levantar
exceção; entradas inválidas levantam ``ValidationError``.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError, NetworkPolicyError

FETCH: Callable[..., FetchResult] = net.fetch

# ---------------------------------------------------------------------------
# Constantes

_MAX_TEXT_BYTES = 2_000_000
_MAX_FEED_BYTES = 4_000_000
_MAX_LIST = 10_000

_USGS_API = "https://earthquake.usgs.gov/fdsnws/event/1"
_USGS_HOSTS = ("earthquake.usgs.gov",)
_EMSC_API = "https://www.seismicportal.eu/fdsnws/event/1"
_EMSC_HOSTS = ("www.seismicportal.eu", "seismicportal.eu")
_GEOFON_API = "https://geofon.gfz-potsdam.de/fdsnws/event/1"
_GEOFON_HOSTS = ("geofon.gfz-potsdam.de",)
_IRIS_API = "https://service.iris.edu/fdsnws/station/1"
_IRIS_HOSTS = ("service.iris.edu",)
_RSHAKE_API = "https://fdsnws.raspberryshakedata.com/fdsnws/station/1"
_RSHAKE_HOSTS = ("fdsnws.raspberryshakedata.com",)
_GVP_BASE = "https://volcano.si.edu"
_GVP_HOSTS = ("volcano.si.edu",)
_NDBC_BASE = "https://www.ndbc.noaa.gov"
_NDBC_HOSTS = ("www.ndbc.noaa.gov", "ndbc.noaa.gov")
_COOPS_API = "https://api.tidesandcurrents.noaa.gov/api/prod/datagetter"
_COOPS_MDAPI = "https://api.tidesandcurrents.noaa.gov/mdapi/prod/webapi"
_COOPS_HOSTS = ("api.tidesandcurrents.noaa.gov",)
_NWS_API = "https://api.weather.gov"
_NWS_HOSTS = ("api.weather.gov",)
_OPENMETEO_MARINE = "https://marine-api.open-meteo.com/v1/marine"
_OPENMETEO_HOSTS = ("marine-api.open-meteo.com",)
_IOOS_API = "https://sensors.ioos.us/api"
_IOOS_HOSTS = ("sensors.ioos.us",)
_ARGO_INDEX = "https://data-argo.ifremer.fr/argo_index.txt"
_ARGO_HOSTS = ("data-argo.ifremer.fr",)
_CORS_BASE = "https://geodesy.noaa.gov/CORS"
_CORS_HOSTS = ("geodesy.noaa.gov",)
_IGS_BASE = "https://igs.org"
_IGS_HOSTS = ("igs.org", "www.igs.org")

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_USGS_ID_RE = re.compile(r"^[A-Za-z0-9]+$")

SOURCES: dict[str, dict[str, Any]] = {
    "usgs": {
        "name": "USGS Earthquake Hazards Program",
        "url": "https://earthquake.usgs.gov",
        "needs_key": False,
        "free_plan": "Sem chave, domínio público dos EUA",
        "functions": [
            "acint_usgs_earthquakes_recent",
            "acint_usgs_earthquakes_near",
            "acint_usgs_earthquake_by_id",
            "acint_usgs_earthquake_count",
            "acint_usgs_earthquake_magnitude_stats",
        ],
    },
    "emsc": {
        "name": "EMSC Seismic Portal",
        "url": "https://seismicportal.eu",
        "needs_key": False,
        "free_plan": "Sem chave (FDSN)",
        "functions": [
            "acint_emsc_earthquakes_recent",
            "acint_emsc_earthquakes_near",
        ],
    },
    "geofon": {
        "name": "GEOFON",
        "url": "https://geofon.gfz-potsdam.de",
        "needs_key": False,
        "free_plan": "Sem chave (FDSN)",
        "functions": ["acint_geofon_earthquakes_recent"],
    },
    "iris": {
        "name": "EarthScope / IRIS FDSN",
        "url": "https://service.iris.edu",
        "needs_key": False,
        "free_plan": "Sem chave (FDSN)",
        "functions": [
            "acint_iris_station_list",
            "acint_iris_station_near",
        ],
    },
    "raspberry_shake": {
        "name": "Raspberry Shake",
        "url": "https://raspberryshake.org",
        "needs_key": False,
        "free_plan": "Sem chave (FDSN)",
        "functions": ["acint_raspberry_shake_stations_near"],
    },
    "gvp": {
        "name": "Smithsonian Global Volcanism Program (GVP)",
        "url": "https://volcano.si.edu",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": [
            "acint_volcano_eruptions_recent",
            "acint_volcano_by_name",
        ],
    },
    "ndbc": {
        "name": "NOAA NDBC (National Data Buoy Center)",
        "url": "https://ndbc.noaa.gov",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": [
            "acint_ndbc_buoy_latest",
            "acint_ndbc_buoy_list_active",
            "acint_ndbc_buoy_parse",
            "acint_ndbc_buoy_wave_summary",
        ],
    },
    "coops": {
        "name": "NOAA CO-OPS Tides & Currents",
        "url": "https://tidesandcurrents.noaa.gov",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": [
            "acint_noaa_tide_predictions",
            "acint_noaa_water_level",
            "acint_noaa_tide_stations_near",
            "acint_noaa_currents_predictions",
            "acint_sea_level_trend",
        ],
    },
    "nws": {
        "name": "NOAA NWS (zonas marinhas)",
        "url": "https://api.weather.gov",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["acint_noaa_marine_conditions"],
    },
    "openmeteo_marine": {
        "name": "Open-Meteo Marine",
        "url": "https://marine-api.open-meteo.com",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["acint_openmeteo_marine_forecast"],
    },
    "ioos": {
        "name": "IOOS",
        "url": "https://ioos.noaa.gov",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["acint_ioos_station_search"],
    },
    "argo": {
        "name": "Argo",
        "url": "https://argo.ucsd.edu",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["acint_argo_float_search"],
    },
    "lightningmaps": {
        "name": "LightningMaps",
        "url": "https://lightningmaps.org",
        "needs_key": False,
        "free_plan": "Web grátis (só o mapa; dados brutos restritos)",
        "functions": ["acint_lightning_maps_url"],
    },
    "cors": {
        "name": "NOAA CORS",
        "url": "https://geodesy.noaa.gov/CORS",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["acint_gnss_cors_station_search"],
    },
    "igs": {
        "name": "IGS",
        "url": "https://igs.org",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["acint_gnss_igs_station_search"],
    },
}


# ---------------------------------------------------------------------------
# Validação de entrada local (levanta ValidationError)


def _require_text(value: Any, label: str) -> str:
    """Exige texto não vazio e devolve a versão sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} vazio ou inválido")
    return value.strip()


def _validate_lat(value: Any) -> float:
    """Valida uma latitude em graus decimais (-90..90)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"latitude inválida: {value!r}")
    lat = float(value)
    if not -90.0 <= lat <= 90.0:
        raise ValidationError(f"latitude fora do intervalo: {value!r}")
    return lat


def _validate_lon(value: Any) -> float:
    """Valida uma longitude em graus decimais (-180..180)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"longitude inválida: {value!r}")
    lon = float(value)
    if not -180.0 <= lon <= 180.0:
        raise ValidationError(f"longitude fora do intervalo: {value!r}")
    return lon


def _validate_limit(value: Any, label: str, maximum: int, default: int) -> int:
    """Valida um limite inteiro positivo dentro do máximo permitido."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{label} precisa ser um inteiro positivo")
    if value > maximum:
        raise ValidationError(f"{label} excede o máximo de {maximum}")
    return value


def _validate_date(value: Any, label: str = "data") -> str:
    """Valida uma data ``AAAA-MM-DD`` e devolve o texto normalizado."""
    text = _require_text(value, label)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{label} inválida: {value!r} (esperado AAAA-MM-DD)")
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError as exc:
        raise ValidationError(f"{label} inválida: {value!r}") from exc
    return text


def _validate_bbox(value: Any) -> tuple[float, float, float, float]:
    """Valida uma bbox ``(lat_min, lon_min, lat_max, lon_max)``."""
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise ValidationError("bbox precisa ser (lat_min, lon_min, lat_max, lon_max)")
    lat_min = _validate_lat(value[0])
    lon_min = _validate_lon(value[1])
    lat_max = _validate_lat(value[2])
    lon_max = _validate_lon(value[3])
    if lat_min > lat_max or lon_min > lon_max:
        raise ValidationError("bbox com limites invertidos")
    return lat_min, lon_min, lat_max, lon_max


def _validate_radius_km(value: Any, maximum: float = 2000.0) -> float:
    """Valida um raio em km (0..máximo)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"raio inválido: {value!r}")
    radius = float(value)
    if not 0 < radius <= maximum:
        raise ValidationError(f"raio precisa estar entre 0 e {maximum} km")
    return radius


def _as_int(value: Any) -> int | None:
    """Converte int/str numérico para int; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _as_float(value: Any) -> float | None:
    """Converte número/str numérico para float; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _haversine_km(
    lat1: float, lon1: float, lat2: float, lon2: float
) -> float:
    """Distância em km entre dois pontos (fórmula de haversine)."""
    radius = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(dlon / 2) ** 2
    )
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def _parse_iso_time(value: Any) -> datetime | None:
    """Converte um tempo ISO 8601 (com Z) em datetime ciente de fuso."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


# ---------------------------------------------------------------------------
# Respostas padronizadas e HTTP


def _fail(
    source: str,
    error: str,
    *,
    rate_limited: bool = False,
    retry_after: int | None = None,
    status: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro: ``ok`` False e o motivo, sem exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if rate_limited:
        payload["rate_limited"] = True
    if retry_after is not None:
        payload["retry_after"] = retry_after
    if status is not None:
        payload["http_status"] = status
    return payload


def _success(source: str, result: FetchResult | None, **data: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso."""
    payload: dict[str, Any] = {"source": source, "ok": True}
    payload.update(data)
    return payload


def _parse_retry_after(headers: dict[str, str]) -> int | None:
    """Lê ``Retry-After`` em segundos; datas HTTP devolvem ``None``."""
    raw = headers.get("retry-after")
    if raw is None:
        return None
    raw = raw.strip()
    if raw.isdigit():
        return int(raw)
    return None


def _resolve_fetcher(
    fetcher: Callable[..., FetchResult] | None,
) -> Callable[..., FetchResult]:
    """Usa o fetcher passado ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _call(
    source: str,
    url: str,
    *,
    hosts: tuple[str, ...],
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
    max_bytes: int = _MAX_TEXT_BYTES,
    allow_http: bool = False,
    not_found_ok: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Faz uma chamada HTTP e devolve ``(resultado, None)`` ou ``(None, erro)``.

    Erro remoto nunca levanta exceção: HTTP 429/401/403/404/5xx, JSON
    inválido e falha de rede viram dict com ``ok`` False.
    """
    fetch = _resolve_fetcher(fetcher)
    try:
        result = fetch(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
            max_bytes=max_bytes,
            allow_http=allow_http,
        )
    except (NetworkError, NetworkPolicyError) as exc:
        return None, _fail(source, f"erro de rede ao consultar {source}: {exc}")
    if result.status == 429:
        retry_after = _parse_retry_after(result.headers)
        return None, _fail(
            source,
            "limite de requisições atingido (HTTP 429); aguarde antes de tentar de novo",
            rate_limited=True,
            retry_after=retry_after,
            status=429,
        )
    if result.status == 404:
        if not_found_ok:
            return None, None
        return None, _fail(source, "recurso não encontrado (HTTP 404)", status=404)
    if result.status == 401:
        return None, _fail(
            source, "não autorizado (HTTP 401)", status=401
        )
    if result.status == 403:
        return None, _fail(source, "acesso negado (HTTP 403)", status=403)
    if result.status >= 400:
        return None, _fail(
            source, f"a fonte respondeu HTTP {result.status}", status=result.status
        )
    return result, None


def _json_body(
    result: FetchResult, source: str
) -> tuple[Any, dict[str, Any] | None]:
    """Decodifica o corpo JSON ou devolve o erro padronizado."""
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, "a fonte devolveu JSON inválido")


def _text_body(result: FetchResult, source: str) -> tuple[str, dict[str, Any] | None]:
    """Decodifica o corpo como texto ou devolve o erro padronizado."""
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError:
        return "", _fail(source, "a fonte devolveu texto inválido")


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_TEXT_BYTES,
    timeout: float = 20.0,
    allow_http: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """GET JSON; devolve ``(dados, None)`` ou ``(None, erro)``."""
    result, err = _call(
        source, url, hosts=hosts, headers=headers, max_bytes=max_bytes,
        timeout=timeout, allow_http=allow_http, fetcher=fetcher,
    )
    if err is not None:
        return None, err
    assert result is not None
    return _json_body(result, source)


def _fetch_text(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_TEXT_BYTES,
    timeout: float = 30.0,
    allow_http: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto; devolve ``(texto, None)`` ou ``(None, erro)``."""
    result, err = _call(
        source, url, hosts=hosts, headers=headers, max_bytes=max_bytes,
        timeout=timeout, allow_http=allow_http, fetcher=fetcher,
    )
    if err is not None:
        return None, err
    assert result is not None
    return _text_body(result, source)


def _as_list(value: Any) -> list[Any]:
    """Normaliza lista, dict de valores ou escalar em lista."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return list(value.values())
    if value is None:
        return []
    return [value]


# ---------------------------------------------------------------------------
# USGS — catálogo de sismos (FDSN, GeoJSON, domínio público)


def _norm_usgs_feature(feature: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um feature GeoJSON do USGS num registro de sismo."""
    props = feature.get("properties") or {}
    geometry = feature.get("geometry") or {}
    coords = geometry.get("coordinates") or []
    lon = _as_float(coords[0]) if len(coords) > 0 else None
    lat = _as_float(coords[1]) if len(coords) > 1 else None
    depth = _as_float(coords[2]) if len(coords) > 2 else None
    when = _as_int(props.get("time"))
    return {
        "id": str(feature.get("id") or ""),
        "magnitude": _as_float(props.get("mag")),
        "magnitude_type": props.get("magType"),
        "place": props.get("place"),
        "time": (
            datetime.fromtimestamp(when / 1000, tz=timezone.utc).isoformat()
            if when
            else None
        ),
        "latitude": lat,
        "longitude": lon,
        "depth_km": depth,
        "status": props.get("status"),
        "tsunami": props.get("tsunami"),
        "alert": props.get("alert"),
        "felt_reports": _as_int(props.get("felt")),
        "url": props.get("url"),
        "detail_url": props.get("detail"),
    }


def _usgs_query(
    params: dict[str, str],
    *,
    count_only: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """Consulta o FDSN do USGS (query ou count); devolve (dados, erro)."""
    path = "count" if count_only else "query"
    url = f"{_USGS_API}/{path}?" + urlencode(params)
    return _fetch_json("usgs", url, _USGS_HOSTS, fetcher=fetcher)


def acint_usgs_earthquakes_recent(
    magnitude_min: float = 2.5,
    days: int = 7,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sismos recentes no mundo (feed USGS, por magnitude mínima e período)."""
    if isinstance(magnitude_min, bool) or not isinstance(
        magnitude_min, (int, float)
    ):
        raise ValidationError("magnitude_min precisa ser um número")
    if not -1.0 <= float(magnitude_min) <= 10.0:
        raise ValidationError("magnitude_min precisa estar entre -1 e 10")
    days = _validate_limit(days, "days", 365, 7)
    count = _validate_limit(limit, "limit", 1000, 100)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    data, err = _usgs_query(
        {
            "format": "geojson",
            "starttime": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "endtime": end.strftime("%Y-%m-%dT%H:%M:%S"),
            "minmagnitude": str(magnitude_min),
            "limit": str(count),
            "orderby": "time",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    features = _as_list(data.get("features")) if isinstance(data, dict) else []
    quakes = [_norm_usgs_feature(f) for f in features if isinstance(f, dict)]
    return _success(
        "usgs", None, earthquakes=quakes[:count], count=len(quakes[:count]),
        magnitude_min=float(magnitude_min), days=days,
    )


def acint_usgs_earthquakes_near(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    days: int = 30,
    magnitude_min: float = 2.5,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sismos perto de um ponto num período (USGS, busca por raio)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    days = _validate_limit(days, "days", 365, 30)
    count = _validate_limit(limit, "limit", 1000, 100)
    if isinstance(magnitude_min, bool) or not isinstance(
        magnitude_min, (int, float)
    ):
        raise ValidationError("magnitude_min precisa ser um número")
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    data, err = _usgs_query(
        {
            "format": "geojson",
            "starttime": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "endtime": end.strftime("%Y-%m-%dT%H:%M:%S"),
            "latitude": str(latitude),
            "longitude": str(longitude),
            "maxradiuskm": str(radius),
            "minmagnitude": str(magnitude_min),
            "limit": str(count),
            "orderby": "time",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    features = _as_list(data.get("features")) if isinstance(data, dict) else []
    quakes = [_norm_usgs_feature(f) for f in features if isinstance(f, dict)]
    return _success(
        "usgs", None, earthquakes=quakes[:count], count=len(quakes[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius, days=days,
    )


def acint_usgs_earthquake_by_id(
    quake_id: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha de um sismo por ID USGS (magnitude, intensidade, alerta, tsunami)."""
    quake = _require_text(quake_id, "id do sismo").lower()
    if not _USGS_ID_RE.match(quake) or len(quake) > 64:
        raise ValidationError(f"id do sismo inválido: {quake_id!r}")
    data, err = _usgs_query(
        {"format": "geojson", "eventid": quake}, fetcher=fetcher
    )
    if err is not None:
        return err
    features = _as_list(data.get("features")) if isinstance(data, dict) else []
    if not features or not isinstance(features[0], dict):
        return _success("usgs", None, found=False, id=quake)
    props = features[0].get("properties") or {}
    record = _norm_usgs_feature(features[0])
    record["found"] = True
    record["significance"] = _as_int(props.get("sig"))
    record["mmi"] = _as_float(props.get("mmi"))
    record["cdi"] = _as_float(props.get("cdi"))
    record["sources"] = props.get("sources")
    return _success("usgs", None, **record)


def acint_usgs_earthquake_count(
    start_date: str | None = None,
    end_date: str | None = None,
    magnitude_min: float | None = None,
    magnitude_max: float | None = None,
    lat: float | None = None,
    lon: float | None = None,
    radius_km: float | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Contagem de sismos por filtros (tempo, área, magnitude) no USGS."""
    params: dict[str, str] = {}
    if start_date is not None:
        params["starttime"] = _validate_date(start_date, "start_date")
    if end_date is not None:
        params["endtime"] = _validate_date(end_date, "end_date")
    if magnitude_min is not None:
        if isinstance(magnitude_min, bool) or not isinstance(
            magnitude_min, (int, float)
        ):
            raise ValidationError("magnitude_min precisa ser um número")
        params["minmagnitude"] = str(magnitude_min)
    if magnitude_max is not None:
        if isinstance(magnitude_max, bool) or not isinstance(
            magnitude_max, (int, float)
        ):
            raise ValidationError("magnitude_max precisa ser um número")
        params["maxmagnitude"] = str(magnitude_max)
    if lat is not None or lon is not None or radius_km is not None:
        if lat is None or lon is None or radius_km is None:
            raise ValidationError(
                "para filtrar por área, informe lat, lon e radius_km"
            )
        params["latitude"] = str(_validate_lat(lat))
        params["longitude"] = str(_validate_lon(lon))
        params["maxradiuskm"] = str(_validate_radius_km(radius_km, 20000.0))
    data, err = _usgs_query(params, count_only=True, fetcher=fetcher)
    if err is not None:
        return err
    total = _as_int(data.get("count")) if isinstance(data, dict) else None
    if total is None:
        return _fail("usgs", "a fonte devolveu uma contagem inesperada")
    return _success("usgs", None, total=total, filters=params)


def acint_usgs_earthquake_magnitude_stats(
    earthquakes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Estatísticas de um conjunto de sismos (máx, média, por faixa).

    Consulta local, sem rede: ``earthquakes`` é a lista devolvida por
    ``acint_usgs_earthquakes_recent``/``near`` (ou qualquer lista de
    dicts com a chave ``magnitude``).
    """
    if not isinstance(earthquakes, (list, tuple)):
        raise ValidationError("a lista de sismos precisa ser uma lista")
    magnitudes: list[float] = []
    for item in earthquakes:
        if not isinstance(item, dict):
            continue
        mag = _as_float(item.get("magnitude"))
        if mag is not None:
            magnitudes.append(mag)
    if not magnitudes:
        return _success(
            "usgs", None, count=0, max=None, min=None, mean=None, by_band={}
        )
    bands = {"<2": 0, "2-3": 0, "3-4": 0, "4-5": 0, "5-6": 0, "6-7": 0, "7+": 0}
    for mag in magnitudes:
        if mag < 2:
            bands["<2"] += 1
        elif mag < 3:
            bands["2-3"] += 1
        elif mag < 4:
            bands["3-4"] += 1
        elif mag < 5:
            bands["4-5"] += 1
        elif mag < 6:
            bands["5-6"] += 1
        elif mag < 7:
            bands["6-7"] += 1
        else:
            bands["7+"] += 1
    return _success(
        "usgs",
        None,
        count=len(magnitudes),
        max=max(magnitudes),
        min=min(magnitudes),
        mean=round(sum(magnitudes) / len(magnitudes), 2),
        by_band=bands,
    )


# ---------------------------------------------------------------------------
# EMSC e GEOFON — sismos mundiais via FDSN (GeoJSON/JSON)


def _norm_fdsn_event(event: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um evento FDSN (EMSC/GEOFON) num registro de sismo."""
    props = event.get("properties") or {}
    geometry = event.get("geometry") or {}
    coords = geometry.get("coordinates") or []
    return {
        "id": str(event.get("id") or props.get("unid") or ""),
        "magnitude": _as_float(props.get("mag")),
        "magnitude_type": props.get("magType"),
        "place": props.get("flynn_region") or props.get("place"),
        "time": props.get("time"),
        "latitude": _as_float(coords[1]) if len(coords) > 1 else None,
        "longitude": _as_float(coords[0]) if len(coords) > 0 else None,
        "depth_km": _as_float(coords[2]) if len(coords) > 2 else None,
        "source": props.get("source"),
        "url": props.get("url"),
    }


def _fdsn_query(
    source: str,
    base: str,
    hosts: tuple[str, ...],
    params: dict[str, str],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Consulta um FDSN de eventos; devolve (lista normalizada, erro)."""
    url = f"{base}/query?" + urlencode(params)
    data, err = _fetch_json(source, url, hosts, fetcher=fetcher)
    if err is not None:
        return [], err
    features: list[Any] = []
    if isinstance(data, dict):
        features = _as_list(data.get("features"))
    elif isinstance(data, list):
        features = data
    events = [
        _norm_fdsn_event(f) for f in features if isinstance(f, dict)
    ]
    return events, None


def acint_emsc_earthquakes_recent(
    magnitude_min: float = 2.5,
    days: int = 7,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sismos recentes (FDSN EMSC, GeoJSON)."""
    if isinstance(magnitude_min, bool) or not isinstance(
        magnitude_min, (int, float)
    ):
        raise ValidationError("magnitude_min precisa ser um número")
    days = _validate_limit(days, "days", 365, 7)
    count = _validate_limit(limit, "limit", 1000, 100)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    events, err = _fdsn_query(
        "emsc",
        _EMSC_API,
        _EMSC_HOSTS,
        {
            "format": "json",
            "starttime": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "endtime": end.strftime("%Y-%m-%dT%H:%M:%S"),
            "minmag": str(magnitude_min),
            "limit": str(count),
            "orderby": "time",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "emsc", None, earthquakes=events[:count], count=len(events[:count]),
        magnitude_min=float(magnitude_min), days=days,
    )


def acint_emsc_earthquakes_near(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    days: int = 30,
    magnitude_min: float = 2.5,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sismos perto de um ponto (EMSC, busca por raio)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    days = _validate_limit(days, "days", 365, 30)
    count = _validate_limit(limit, "limit", 1000, 100)
    if isinstance(magnitude_min, bool) or not isinstance(
        magnitude_min, (int, float)
    ):
        raise ValidationError("magnitude_min precisa ser um número")
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    events, err = _fdsn_query(
        "emsc",
        _EMSC_API,
        _EMSC_HOSTS,
        {
            "format": "json",
            "starttime": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "endtime": end.strftime("%Y-%m-%dT%H:%M:%S"),
            "latitude": str(latitude),
            "longitude": str(longitude),
            "maxradiuskm": str(radius),
            "minmag": str(magnitude_min),
            "limit": str(count),
            "orderby": "time",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "emsc", None, earthquakes=events[:count], count=len(events[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius, days=days,
    )


def acint_geofon_earthquakes_recent(
    magnitude_min: float = 2.5,
    days: int = 7,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sismos recentes (FDSN GEOFON, GFZ Potsdam)."""
    if isinstance(magnitude_min, bool) or not isinstance(
        magnitude_min, (int, float)
    ):
        raise ValidationError("magnitude_min precisa ser um número")
    days = _validate_limit(days, "days", 365, 7)
    count = _validate_limit(limit, "limit", 1000, 100)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    events, err = _fdsn_query(
        "geofon",
        _GEOFON_API,
        _GEOFON_HOSTS,
        {
            "format": "json",
            "starttime": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "endtime": end.strftime("%Y-%m-%dT%H:%M:%S"),
            "minmag": str(magnitude_min),
            "limit": str(count),
            "orderby": "time",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "geofon", None, earthquakes=events[:count], count=len(events[:count]),
        magnitude_min=float(magnitude_min), days=days,
    )


# ---------------------------------------------------------------------------
# IRIS / EarthScope e Raspberry Shake — estações sismográficas (FDSN)


def _parse_fdsn_station_text(text: str) -> list[dict[str, Any]]:
    """Parseia o formato texto do FDSN station (colunas com ``|``)."""
    stations: list[dict[str, Any]] = []
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return stations
    header = lines[0].split("|")
    for line in lines[1:]:
        parts = line.split("|")
        if len(parts) < len(header):
            continue
        record = dict(zip(header, [p.strip() for p in parts]))
        lat = _as_float(record.get("Latitude"))
        lon = _as_float(record.get("Longitude"))
        if lat is None or lon is None:
            continue
        stations.append(
            {
                "network": record.get("Network"),
                "station": record.get("Station"),
                "latitude": lat,
                "longitude": lon,
                "elevation_m": _as_float(record.get("Elevation")),
                "site_name": record.get("SiteName"),
                "start_time": record.get("StartTime"),
                "end_time": record.get("EndTime"),
            }
        )
    return stations


def _fdsn_stations(
    source: str,
    base: str,
    hosts: tuple[str, ...],
    params: dict[str, str],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Consulta o FDSN station em formato texto; devolve (estações, erro)."""
    url = f"{base}/query?" + urlencode(params)
    text, err = _fetch_text(source, url, hosts, fetcher=fetcher)
    if err is not None:
        return [], err
    assert text is not None
    return _parse_fdsn_station_text(text), None


def acint_iris_station_list(
    network: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações sismográficas (rede, código, local) no IRIS/EarthScope."""
    count = _validate_limit(limit, "limit", 1000, 100)
    params: dict[str, str] = {
        "format": "text",
        "level": "station",
        "limit": str(count),
    }
    if network is not None:
        params["network"] = _require_text(network, "rede").upper()
    stations, err = _fdsn_stations(
        "iris", _IRIS_API, _IRIS_HOSTS, params, fetcher=fetcher
    )
    if err is not None:
        return err
    return _success(
        "iris", None, stations=stations[:count], count=len(stations[:count]),
        network=network,
    )


def acint_iris_station_near(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações sismográficas perto de um ponto (IRIS/EarthScope)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    stations, err = _fdsn_stations(
        "iris",
        _IRIS_API,
        _IRIS_HOSTS,
        {
            "format": "text",
            "level": "station",
            "latitude": str(latitude),
            "longitude": str(longitude),
            "minradius": "0",
            "maxradius": str(radius / 111.32),
            "limit": str(count),
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    near: list[dict[str, Any]] = []
    for station in stations:
        dist = _haversine_km(
            latitude, longitude, station["latitude"], station["longitude"]
        )
        if dist <= radius:
            near.append({**station, "distance_km": round(dist, 2)})
    near.sort(key=lambda item: item["distance_km"])
    return _success(
        "iris", None, stations=near[:count], count=len(near[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius,
    )


def acint_raspberry_shake_stations_near(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sismógrafos cidadãos Raspberry Shake perto de um ponto (rede AM)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    stations, err = _fdsn_stations(
        "raspberry_shake",
        _RSHAKE_API,
        _RSHAKE_HOSTS,
        {
            "format": "text",
            "level": "station",
            "network": "AM",
            "latitude": str(latitude),
            "longitude": str(longitude),
            "minradius": "0",
            "maxradius": str(radius / 111.32),
            "limit": str(count),
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    near: list[dict[str, Any]] = []
    for station in stations:
        dist = _haversine_km(
            latitude, longitude, station["latitude"], station["longitude"]
        )
        if dist <= radius:
            near.append({**station, "distance_km": round(dist, 2)})
    near.sort(key=lambda item: item["distance_km"])
    return _success(
        "raspberry_shake", None, stations=near[:count],
        count=len(near[:count]), latitude=latitude, longitude=longitude,
        radius_km=radius,
    )


# ---------------------------------------------------------------------------
# Sísmico offline — energia e intensidade estimada


def acint_seismic_magnitude_energy(magnitude: float) -> dict[str, Any]:
    """Energia liberada estimada a partir da magnitude (Gutenberg-Richter).

    Consulta local, sem rede: ``log10(E) = 4,8 + 1,5 * M`` (E em joules).
    """
    if isinstance(magnitude, bool) or not isinstance(magnitude, (int, float)):
        raise ValidationError("magnitude precisa ser um número")
    mag = float(magnitude)
    if not -1.0 <= mag <= 10.0:
        raise ValidationError("magnitude precisa estar entre -1 e 10")
    energy_j = 10 ** (4.8 + 1.5 * mag)
    tnt_tonnes = energy_j / 4.184e9
    return _success(
        "usgs",
        None,
        magnitude=mag,
        energy_joules=energy_j,
        tnt_equivalent_tonnes=round(tnt_tonnes, 3),
        tnt_equivalent_kilotonnes=round(tnt_tonnes / 1000, 6),
    )


_MMI_DESCRIPTIONS = [
    (1.0, "I", "Não sentido"),
    (2.0, "II", "Sentido por poucas pessoas em repouso"),
    (3.0, "III", "Sentido dentro de casa, como passagem de caminhão"),
    (4.0, "IV", "Sentido por muitos; objetos balançam, janelas vibram"),
    (5.0, "V", "Sentido por quase todos; objetos caem de prateleiras"),
    (6.0, "VI", "Danos leves em construções comuns"),
    (7.0, "VII", "Danos moderados; chaminés caem"),
    (8.0, "VIII", "Danos severos; estruturas fracas colapsam"),
    (9.0, "IX", "Destruição generalizada"),
    (10.0, "X", "Destruição total na área afetada"),
]


def acint_seismic_intensity_estimate(
    magnitude: float, depth_km: float, distance_km: float
) -> dict[str, Any]:
    """Intensidade estimada (MMI) por magnitude, profundidade e distância.

    Consulta local, sem rede: atenuação simplificada
    ``MMI ≈ 1,5 * M - log10(distância hipocentral) * 3 + 1``,
    limitada ao intervalo I..X. É uma estimativa didática, não um
    cálculo oficial de intensidade.
    """
    if isinstance(magnitude, bool) or not isinstance(magnitude, (int, float)):
        raise ValidationError("magnitude precisa ser um número")
    if isinstance(depth_km, bool) or not isinstance(depth_km, (int, float)):
        raise ValidationError("depth_km precisa ser um número")
    if isinstance(distance_km, bool) or not isinstance(
        distance_km, (int, float)
    ):
        raise ValidationError("distance_km precisa ser um número")
    mag = float(magnitude)
    depth = float(depth_km)
    distance = float(distance_km)
    if not -1.0 <= mag <= 10.0:
        raise ValidationError("magnitude precisa estar entre -1 e 10")
    if depth < 0 or depth > 700:
        raise ValidationError("depth_km precisa estar entre 0 e 700")
    if distance < 0 or distance > 20000:
        raise ValidationError("distance_km precisa estar entre 0 e 20000")
    hypo = math.sqrt(distance**2 + depth**2)
    mmi = 1.5 * mag - 3.0 * math.log10(max(hypo, 1.0)) + 1.0
    mmi = max(1.0, min(10.0, mmi))
    numeral, description = "I", "Não sentido"
    for threshold, num, desc in _MMI_DESCRIPTIONS:
        if mmi >= threshold:
            numeral, description = num, desc
    return _success(
        "usgs",
        None,
        magnitude=mag,
        depth_km=depth,
        distance_km=distance,
        hypocentral_distance_km=round(hypo, 2),
        mmi_estimated=round(mmi, 1),
        mmi_roman=numeral,
        description=description,
    )


# ---------------------------------------------------------------------------
# Vulcões — Smithsonian GVP (páginas públicas)


_GVP_ERUPTION_ROW_RE = re.compile(
    r"<tr[^>]*>\s*<td[^>]*>(?P<volcano>[^<]+)</td>\s*"
    r"<td[^>]*>(?P<country>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<start>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<end>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<vei>[^<]*)</td>",
    re.IGNORECASE,
)
_GVP_VOLCANO_ROW_RE = re.compile(
    r"<tr[^>]*>\s*<td[^>]*>\s*<a[^>]*>(?P<name>[^<]+)</a>\s*</td>\s*"
    r"<td[^>]*>(?P<country>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<region>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<type>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<last>[^<]*)</td>",
    re.IGNORECASE,
)


def _strip_html(text: str) -> str:
    """Remove tags HTML e normaliza espaços de um trecho de célula."""
    cleaned = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", cleaned).strip()


def acint_volcano_eruptions_recent(
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Erupções recentes registradas (página de erupções atuais do GVP)."""
    count = _validate_limit(limit, "limit", 100, 20)
    text, err = _fetch_text(
        "gvp",
        f"{_GVP_BASE}/gvp_currenteruptions.cfm",
        _GVP_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    eruptions: list[dict[str, Any]] = []
    for match in _GVP_ERUPTION_ROW_RE.finditer(text):
        eruptions.append(
            {
                "volcano": _strip_html(match.group("volcano")),
                "country": _strip_html(match.group("country")),
                "start": _strip_html(match.group("start")),
                "end": _strip_html(match.group("end")),
                "vei": _strip_html(match.group("vei")),
            }
        )
        if len(eruptions) >= count:
            break
    if not eruptions:
        return _fail(
            "gvp",
            "a página do GVP não trouxe erupções no formato esperado",
        )
    return _success("gvp", None, eruptions=eruptions, count=len(eruptions))


def acint_volcano_by_name(
    name: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha de um vulcão (local, tipo, última erupção) no GVP."""
    term = _require_text(name, "nome do vulcão")
    url = (
        f"{_GVP_BASE}/search_volcano_results.cfm"
        f"?vname={quote(term)}&search=Search"
    )
    text, err = _fetch_text(
        "gvp", url, _GVP_HOSTS, max_bytes=_MAX_FEED_BYTES, fetcher=fetcher
    )
    if err is not None:
        return err
    assert text is not None
    for match in _GVP_VOLCANO_ROW_RE.finditer(text):
        volcano = _strip_html(match.group("name"))
        if term.lower() not in volcano.lower():
            continue
        return _success(
            "gvp",
            None,
            found=True,
            volcano=volcano,
            country=_strip_html(match.group("country")),
            region=_strip_html(match.group("region")),
            type=_strip_html(match.group("type")),
            last_eruption=_strip_html(match.group("last")),
        )
    return _success("gvp", None, found=False, volcano=term)


# ---------------------------------------------------------------------------
# NOAA NDBC — boias oceânicas (texto realtime2)


_NDBC_COLUMNS = [
    ("YY", "year"),
    ("MM", "month"),
    ("DD", "day"),
    ("hh", "hour"),
    ("mm", "minute"),
    ("WDIR", "wind_direction_deg"),
    ("WSPD", "wind_speed_ms"),
    ("GST", "wind_gust_ms"),
    ("WVHT", "wave_height_m"),
    ("DPD", "dominant_wave_period_s"),
    ("APD", "average_wave_period_s"),
    ("MWD", "wave_direction_deg"),
    ("PRES", "pressure_hpa"),
    ("ATMP", "air_temperature_c"),
    ("WTMP", "water_temperature_c"),
    ("DEWP", "dewpoint_c"),
    ("VIS", "visibility_nm"),
    ("PTDY", "pressure_tendency_hpa"),
    ("TIDE", "tide_ft"),
]


def acint_ndbc_buoy_parse(text: str) -> dict[str, Any]:
    """Interpreta o texto ``realtime2`` de uma boia em registro estruturado.

    Consulta local, sem rede: recebe o conteúdo de
    ``https://www.ndbc.noaa.gov/data/realtime2/{boia}.txt`` e devolve a
    leitura mais recente (primeira linha de dados). ``MM`` em valores
    ausentes vira ``None``.
    """
    raw = _require_text(text, "texto da boia")
    lines = [line for line in raw.splitlines() if line.strip()]
    if len(lines) < 3:
        raise ValidationError(
            "o texto da boia precisa ter cabeçalho e ao menos uma linha de dados"
        )
    header = lines[0].split()
    units = lines[1].split()
    values = lines[2].split()
    if len(values) < len(header):
        raise ValidationError("a linha de dados da boia está incompleta")
    record: dict[str, Any] = {"source": "ndbc", "ok": True}
    for index, column in enumerate(header):
        label = next(
            (name for code, name in _NDBC_COLUMNS if code == column),
            column.lower(),
        )
        token = values[index] if index < len(values) else "MM"
        if token == "MM":
            record[label] = None
            continue
        number = _as_float(token)
        record[label] = number if number is not None else token
    year = _as_int(record.get("year"))
    month = _as_int(record.get("month"))
    day = _as_int(record.get("day"))
    hour = _as_int(record.get("hour"))
    minute = _as_int(record.get("minute"))
    if None not in (year, month, day, hour, minute):
        try:
            record["timestamp"] = datetime(
                year, month, day, hour, minute, tzinfo=timezone.utc
            ).isoformat()
        except ValueError:
            record["timestamp"] = None
    else:
        record["timestamp"] = None
    record["units"] = dict(zip(header, units)) if len(units) == len(header) else {}
    return record


def acint_ndbc_buoy_latest(
    buoy: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Leitura mais recente de uma boia (ondas, vento, temp. da água, pressão)."""
    station = _require_text(buoy, "boia").upper()
    if not re.match(r"^[A-Z0-9]{4,6}$", station):
        raise ValidationError(f"código de boia inválido: {buoy!r}")
    text, err = _fetch_text(
        "ndbc",
        f"{_NDBC_BASE}/data/realtime2/{station}.txt",
        _NDBC_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    try:
        record = acint_ndbc_buoy_parse(text)
    except ValidationError as exc:
        return _fail("ndbc", f"a boia devolveu dados fora do formato: {exc}")
    record["buoy"] = station
    return record


def acint_ndbc_buoy_list_active(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Boias ativas (id, nome, posição) na tabela de estações do NDBC."""
    text, err = _fetch_text(
        "ndbc",
        f"{_NDBC_BASE}/data/stations/station_table.txt",
        _NDBC_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    buoys: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        station_id = parts[0].strip()
        lat = _as_float(parts[5].strip())
        lon = _as_float(parts[6].strip())
        if not station_id or lat is None or lon is None:
            continue
        buoys.append(
            {
                "id": station_id,
                "owner": parts[1].strip(),
                "type": parts[2].strip(),
                "name": parts[4].strip(),
                "latitude": lat,
                "longitude": lon,
            }
        )
        if len(buoys) >= _MAX_LIST:
            break
    return _success("ndbc", None, buoys=buoys, count=len(buoys))


def acint_ndbc_buoy_wave_summary(
    buoy_record: dict[str, Any],
) -> dict[str, Any]:
    """Resumo de ondas de uma boia (altura, período, direção).

    Consulta local, sem rede: ``buoy_record`` é o registro devolvido
    por ``acint_ndbc_buoy_parse`` ou ``acint_ndbc_buoy_latest``.
    """
    if not isinstance(buoy_record, dict):
        raise ValidationError("o registro da boia precisa ser um dicionário")
    height = _as_float(buoy_record.get("wave_height_m"))
    period = _as_float(buoy_record.get("dominant_wave_period_s"))
    avg_period = _as_float(buoy_record.get("average_wave_period_s"))
    direction = _as_float(buoy_record.get("wave_direction_deg"))
    if height is None and period is None and direction is None:
        return _success(
            "ndbc",
            None,
            wave_height_m=None,
            dominant_wave_period_s=None,
            average_wave_period_s=None,
            wave_direction_deg=None,
            sea_state="sem dados de onda no registro",
        )
    if height is None:
        state = "sem dados de onda no registro"
    elif height < 0.1:
        state = "mar calmo"
    elif height < 0.5:
        state = "mar calmo a ondulado"
    elif height < 1.25:
        state = "mar ondulado"
    elif height < 2.5:
        state = "mar agitado"
    elif height < 4.0:
        state = "mar muito agitado"
    elif height < 6.0:
        state = "mar grosso"
    else:
        state = "mar tempestuoso"
    return _success(
        "ndbc",
        None,
        buoy=buoy_record.get("buoy"),
        timestamp=buoy_record.get("timestamp"),
        wave_height_m=height,
        dominant_wave_period_s=period,
        average_wave_period_s=avg_period,
        wave_direction_deg=direction,
        sea_state=state,
    )


# ---------------------------------------------------------------------------
# NOAA CO-OPS — marés, nível d'água, correntes e tendência do nível do mar


def _coops_getter(
    params: dict[str, str],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """GET no datagetter do CO-OPS; devolve (dados, erro)."""
    url = f"{_COOPS_API}?" + urlencode(params)
    data, err = _fetch_json(
        "coops", url, _COOPS_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return None, err
    if isinstance(data, dict) and data.get("error"):
        return None, _fail(
            "coops", f"o CO-OPS respondeu erro: {data['error'].get('message')}"
        )
    return data, None


def acint_noaa_tide_predictions(
    station: str,
    start_date: str,
    end_date: str,
    datum: str = "MLLW",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Previsão de marés (preamar/baixa-mar) de uma estação num período."""
    station_id = _require_text(station, "estação")
    if not station_id.isdigit() or len(station_id) != 7:
        raise ValidationError(
            f"id da estação inválido: {station!r} (esperado 7 dígitos)"
        )
    start = _validate_date(start_date, "start_date")
    end = _validate_date(end_date, "end_date")
    datum_code = _require_text(datum, "datum").upper()
    data, err = _coops_getter(
        {
            "product": "predictions",
            "application": "garbage-intel",
            "begin_date": start.replace("-", ""),
            "end_date": end.replace("-", ""),
            "datum": datum_code,
            "station": station_id,
            "time_zone": "gmt",
            "units": "metric",
            "interval": "hilo",
            "format": "json",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    predictions: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in _as_list(data.get("predictions")):
            if not isinstance(item, dict):
                continue
            predictions.append(
                {
                    "time": item.get("t"),
                    "height_m": _as_float(item.get("v")),
                    "type": item.get("type"),
                }
            )
    return _success(
        "coops", None, station=station_id, datum=datum_code,
        predictions=predictions, count=len(predictions),
        start_date=start, end_date=end,
    )


def acint_noaa_water_level(
    station: str,
    start_date: str,
    end_date: str,
    interval: str = "h",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Nível d'água observado (série de 6 min ou horária) de uma estação."""
    station_id = _require_text(station, "estação")
    if not station_id.isdigit() or len(station_id) != 7:
        raise ValidationError(
            f"id da estação inválido: {station!r} (esperado 7 dígitos)"
        )
    start = _validate_date(start_date, "start_date")
    end = _validate_date(end_date, "end_date")
    step = _require_text(interval, "intervalo").lower()
    if step not in ("6min", "h"):
        raise ValidationError("intervalo precisa ser '6min' ou 'h'")
    data, err = _coops_getter(
        {
            "product": "water_level",
            "application": "garbage-intel",
            "begin_date": start.replace("-", ""),
            "end_date": end.replace("-", ""),
            "datum": "MLLW",
            "station": station_id,
            "time_zone": "gmt",
            "units": "metric",
            "interval": step,
            "format": "json",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    readings: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in _as_list(data.get("data")):
            if not isinstance(item, dict):
                continue
            readings.append(
                {
                    "time": item.get("t"),
                    "level_m": _as_float(item.get("v")),
                    "sigma": _as_float(item.get("s")),
                    "quality": item.get("q"),
                }
            )
    return _success(
        "coops", None, station=station_id, readings=readings,
        count=len(readings), start_date=start, end_date=end, interval=step,
    )


def acint_noaa_tide_stations_near(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações de maré/nível/corrente perto de um ponto (CO-OPS mdapi)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    data, err = _fetch_json(
        "coops",
        f"{_COOPS_MDAPI}/stations.json",
        _COOPS_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    stations: list[dict[str, Any]] = []
    raw = data.get("stations") if isinstance(data, dict) else None
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        slat = _as_float(item.get("lat"))
        slon = _as_float(item.get("lng"))
        if slat is None or slon is None:
            continue
        dist = _haversine_km(latitude, longitude, slat, slon)
        if dist > radius:
            continue
        stations.append(
            {
                "id": str(item.get("id") or ""),
                "name": item.get("name"),
                "state": item.get("state"),
                "latitude": slat,
                "longitude": slon,
                "distance_km": round(dist, 2),
                "type": item.get("type"),
                "time_zone": item.get("timezone"),
            }
        )
    stations.sort(key=lambda item: item["distance_km"])
    return _success(
        "coops", None, stations=stations[:count], count=len(stations[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius,
    )


def acint_noaa_currents_predictions(
    station: str,
    date: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Correntes de maré previstas (enchente/vazante, estofa) de uma estação."""
    station_id = _require_text(station, "estação")
    day = _validate_date(date, "date")
    data, err = _coops_getter(
        {
            "product": "currents_predictions",
            "application": "garbage-intel",
            "begin_date": day.replace("-", ""),
            "end_date": day.replace("-", ""),
            "station": station_id,
            "time_zone": "gmt",
            "units": "metric",
            "interval": "MAX_SLACK",
            "format": "json",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    events: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in _as_list(data.get("current_predictions", {}).get("cp")):
            if not isinstance(item, dict):
                continue
            events.append(
                {
                    "time": item.get("Time"),
                    "velocity_ms": _as_float(item.get("Velocity_Major")),
                    "direction_deg": _as_float(item.get("Direction")),
                    "type": item.get("Type"),
                    "depth_m": _as_float(item.get("Depth")),
                }
            )
    return _success(
        "coops", None, station=station_id, date=day, events=events,
        count=len(events),
    )


def acint_sea_level_trend(
    station: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tendência de nível do mar de uma estação (série histórica).

    Baixa as médias mensais do CO-OPS (``monthly_mean``) dos últimos 30
    anos e ajusta uma reta por mínimos quadrados; a inclinação é a
    tendência em mm/ano.
    """
    station_id = _require_text(station, "estação")
    if not station_id.isdigit() or len(station_id) != 7:
        raise ValidationError(
            f"id da estação inválido: {station!r} (esperado 7 dígitos)"
        )
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=30 * 365)
    data, err = _coops_getter(
        {
            "product": "monthly_mean",
            "application": "garbage-intel",
            "begin_date": start.strftime("%Y%m%d"),
            "end_date": end.strftime("%Y%m%d"),
            "datum": "MLLW",
            "station": station_id,
            "time_zone": "gmt",
            "units": "metric",
            "format": "json",
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    points: list[tuple[float, float]] = []
    if isinstance(data, dict):
        for item in _as_list(data.get("data")):
            if not isinstance(item, dict):
                continue
            when = _parse_iso_time(item.get("t"))
            value = _as_float(item.get("v"))
            if when is None or value is None:
                continue
            points.append((when.timestamp(), value))
    if len(points) < 12:
        return _fail(
            "coops",
            "série histórica insuficiente para estimar a tendência",
        )
    points.sort()
    count = len(points)
    mean_x = sum(p[0] for p in points) / count
    mean_y = sum(p[1] for p in points) / count
    num = sum((p[0] - mean_x) * (p[1] - mean_y) for p in points)
    den = sum((p[0] - mean_x) ** 2 for p in points)
    slope_per_second = num / den if den else 0.0
    trend_mm_year = slope_per_second * 365.25 * 24 * 3600 * 1000
    return _success(
        "coops",
        None,
        station=station_id,
        trend_mm_per_year=round(trend_mm_year, 2),
        points_used=count,
        first_month=datetime.fromtimestamp(
            points[0][0], tz=timezone.utc
        ).strftime("%Y-%m"),
        last_month=datetime.fromtimestamp(
            points[-1][0], tz=timezone.utc
        ).strftime("%Y-%m"),
        mean_level_m=round(mean_y, 3),
    )


# ---------------------------------------------------------------------------
# Condições marinhas — NOAA NWS e Open-Meteo Marine


def acint_noaa_marine_conditions(
    zone: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Condições marinhas de uma zona (vento, ondas, previsão) — NWS.

    ``zone`` é o código da zona marinha do NWS (ex.: ``ANZ530``,
    ``PZZ100``). A previsão textual da zona vem do endpoint de
    ``forecast`` da API do NWS.
    """
    zone_id = _require_text(zone, "zona").upper()
    if not re.match(r"^[A-Z]{2}[A-Z0-9]{3,5}$", zone_id):
        raise ValidationError(f"código de zona marinha inválido: {zone!r}")
    data, err = _fetch_json(
        "nws",
        f"{_NWS_API}/zones/marine/{zone_id}/forecast",
        _NWS_HOSTS,
        headers={"Accept": "application/geo+json"},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    periods: list[dict[str, Any]] = []
    if isinstance(data, dict):
        props = data.get("properties") or {}
        for item in _as_list(props.get("periods")):
            if not isinstance(item, dict):
                continue
            periods.append(
                {
                    "name": item.get("name"),
                    "start_time": item.get("startTime"),
                    "end_time": item.get("endTime"),
                    "wind_speed": item.get("windSpeed"),
                    "wind_direction": item.get("windDirection"),
                    "short_forecast": item.get("shortForecast"),
                    "detailed_forecast": item.get("detailedForecast"),
                }
            )
    return _success("nws", None, zone=zone_id, periods=periods,
                    count=len(periods))


def acint_openmeteo_marine_forecast(
    lat: float,
    lon: float,
    days: int = 3,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Previsão marinha (onda, período, direção, temp. da água) p/ coordenada."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    days = _validate_limit(days, "days", 16, 3)
    params = {
        "latitude": str(latitude),
        "longitude": str(longitude),
        "hourly": "wave_height,wave_direction,wave_period,sea_surface_temperature",
        "forecast_days": str(days),
        "timezone": "UTC",
    }
    data, err = _fetch_json(
        "openmeteo_marine",
        f"{_OPENMETEO_MARINE}?" + urlencode(params),
        _OPENMETEO_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    hourly = data.get("hourly") if isinstance(data, dict) else None
    if not isinstance(hourly, dict):
        return _fail("openmeteo_marine", "a fonte devolveu uma resposta inesperada")
    times = _as_list(hourly.get("time"))
    heights = _as_list(hourly.get("wave_height"))
    directions = _as_list(hourly.get("wave_direction"))
    periods = _as_list(hourly.get("wave_period"))
    temps = _as_list(hourly.get("sea_surface_temperature"))
    rows: list[dict[str, Any]] = []
    for index, when in enumerate(times):
        rows.append(
            {
                "time": when,
                "wave_height_m": _as_float(heights[index]) if index < len(heights) else None,
                "wave_direction_deg": _as_float(directions[index]) if index < len(directions) else None,
                "wave_period_s": _as_float(periods[index]) if index < len(periods) else None,
                "sea_surface_temperature_c": _as_float(temps[index]) if index < len(temps) else None,
            }
        )
    heights_num = [r["wave_height_m"] for r in rows if r["wave_height_m"] is not None]
    return _success(
        "openmeteo_marine",
        None,
        latitude=latitude,
        longitude=longitude,
        days=days,
        hourly=rows,
        count=len(rows),
        max_wave_height_m=max(heights_num) if heights_num else None,
        mean_wave_height_m=(
            round(sum(heights_num) / len(heights_num), 2) if heights_num else None
        ),
    )


# ---------------------------------------------------------------------------
# IOOS, Argo, LightningMaps, GNSS


def acint_ioos_station_search(
    region: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações de observação oceânica IOOS por região.

    Usa o catálogo de estações do IOOS Sensor Map (``sensors.ioos.us``).
    """
    count = _validate_limit(limit, "limit", 1000, 100)
    params: dict[str, str] = {"limit": str(count)}
    if region is not None:
        params["region"] = _require_text(region, "região")
    data, err = _fetch_json(
        "ioos",
        f"{_IOOS_API}/stations?" + urlencode(params),
        _IOOS_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    stations: list[dict[str, Any]] = []
    raw = data.get("stations") if isinstance(data, dict) else data
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        stations.append(
            {
                "id": str(item.get("id") or item.get("station_id") or ""),
                "name": item.get("name") or item.get("label"),
                "region": item.get("region"),
                "latitude": _as_float(item.get("lat") or item.get("latitude")),
                "longitude": _as_float(item.get("lon") or item.get("longitude")),
                "variables": item.get("variables") or item.get("sensors"),
                "url": item.get("url"),
            }
        )
    return _success(
        "ioos", None, stations=stations[:count], count=len(stations[:count]),
        region=region,
    )


def acint_argo_float_search(
    bbox: tuple[float, float, float, float],
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Flutuadores Argo ativos numa área (perfil de temperatura/salinidade).

    Lê o índice público do Argo GDAC (``argo_index.txt``) e filtra por
    bbox; cada linha traz o flutuador, a data do último perfil e a
    posição. O índice é grande: o parse para no ``limit`` de achados.
    """
    lat_min, lon_min, lat_max, lon_max = _validate_bbox(bbox)
    count = _validate_limit(limit, "limit", 1000, 100)
    text, err = _fetch_text(
        "argo", _ARGO_INDEX, _ARGO_HOSTS, max_bytes=_MAX_FEED_BYTES,
        timeout=60.0, fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    floats: list[dict[str, Any]] = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if len(row) < 8 or row[0].startswith("#"):
            continue
        lat = _as_float(row[3])
        lon = _as_float(row[4])
        if lat is None or lon is None:
            continue
        if not (lat_min <= lat <= lat_max and lon_min <= lon <= lon_max):
            continue
        floats.append(
            {
                "file": row[0].strip(),
                "date": row[1].strip(),
                "latitude": lat,
                "longitude": lon,
                "ocean": row[5].strip(),
                "profiler_type": row[6].strip(),
                "institution": row[7].strip(),
            }
        )
        if len(floats) >= count:
            break
    return _success(
        "argo", None, floats=floats, count=len(floats), bbox=list(bbox)
    )


def acint_lightning_maps_url(
    lat: float, lon: float, zoom: int = 6
) -> dict[str, Any]:
    """Monta URL do mapa de raios (LightningMaps) p/ uma área.

    Só o mapa público: os dados brutos de raios da rede Blitzortung
    são restritos a participantes e não são acessados aqui.
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    zoom = _validate_limit(zoom, "zoom", 18, 6)
    url = (
        "https://www.lightningmaps.org/#m=oss;t=3;s=0;o=0;b=0.00;ts=0;"
        f"y={latitude};x={longitude};z={zoom};d=2;dl=2;dc=0;"
    )
    return _success(
        "lightningmaps", None, url=url, latitude=latitude,
        longitude=longitude, zoom=zoom,
        note="mapa público de raios em tempo real (Blitzortung); sem dados brutos",
    )


_CORS_ROW_RE = re.compile(
    r"^(?P<code>[A-Z0-9]{4})\s+"
    r"(?P<lat>-?\d+\.\d+)\s+"
    r"(?P<lon>-?\d+\.\d+)\s+"
    r"(?P<name>.*?)\s*$"
)


def acint_gnss_cors_station_search(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações de referência GNSS CORS perto de um ponto.

    Lê a lista pública de estações CORS do NOAA (página de estações) e
    filtra por distância; cada estação traz código, nome e posição.
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    text, err = _fetch_text(
        "cors",
        f"{_CORS_BASE}/",
        _CORS_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    stations: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = _CORS_ROW_RE.match(line.strip())
        if not match:
            continue
        slat = _as_float(match.group("lat"))
        slon = _as_float(match.group("lon"))
        if slat is None or slon is None:
            continue
        dist = _haversine_km(latitude, longitude, slat, slon)
        if dist > radius:
            continue
        stations.append(
            {
                "code": match.group("code"),
                "name": _strip_html(match.group("name")),
                "latitude": slat,
                "longitude": slon,
                "distance_km": round(dist, 2),
            }
        )
    stations.sort(key=lambda item: item["distance_km"])
    if not stations:
        return _fail(
            "cors",
            "a página do CORS não trouxe estações no formato esperado",
        )
    return _success(
        "cors", None, stations=stations[:count], count=len(stations[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius,
    )


_IGS_ROW_RE = re.compile(
    r"<tr[^>]*>\s*<td[^>]*>(?P<code>[A-Z0-9]{4})</td>\s*"
    r"<td[^>]*>(?P<name>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<network>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<lat>-?\d+\.\d+)</td>\s*"
    r"<td[^>]*>(?P<lon>-?\d+\.\d+)</td>",
    re.IGNORECASE,
)


def acint_gnss_igs_station_search(
    network: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações GNSS do IGS por rede/região.

    Lê a tabela pública de estações do IGS (``igs.org/stations``) e
    filtra pela rede quando informada (ex.: ``IGS``, ``EPN``).
    """
    count = _validate_limit(limit, "limit", 1000, 100)
    net_filter = (
        _require_text(network, "rede").upper() if network is not None else None
    )
    text, err = _fetch_text(
        "igs",
        f"{_IGS_BASE}/stations/",
        _IGS_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    stations: list[dict[str, Any]] = []
    for match in _IGS_ROW_RE.finditer(text):
        net_name = _strip_html(match.group("network")).upper()
        if net_filter is not None and net_filter not in net_name:
            continue
        stations.append(
            {
                "code": match.group("code"),
                "name": _strip_html(match.group("name")),
                "network": _strip_html(match.group("network")),
                "latitude": _as_float(match.group("lat")),
                "longitude": _as_float(match.group("lon")),
            }
        )
        if len(stations) >= count:
            break
    if not stations:
        return _fail(
            "igs",
            "a página do IGS não trouxe estações no formato esperado",
        )
    return _success(
        "igs", None, stations=stations, count=len(stations), network=net_filter
    )
