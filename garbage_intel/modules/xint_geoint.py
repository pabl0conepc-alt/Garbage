"""GEOINT — geocodificação, elevação, rotas, mapas e ambiente (expansão *INT).

Cobre geocodificação (Photon, BigDataCloud), limites e datasets
(GADM, Natural Earth, OpenAddresses, Geofabrik, BBBike, Overture),
elevação (OpenTopoData, Open-Meteo, USGS EPQS, Open-Elevation),
rotas e isócronas (OSRM, Valhalla), consultas Overpass, matemática
geoespacial offline (tiles, geohash, Plus Code, Maidenhead, MGRS,
GeoJSON, KML, GPX) e ambiente/desastres (Open-Meteo, NASA POWER,
NOAA, USGS, EONET, GDACS, INPE, HDX, ReliefWeb, Marine Regions,
iNaturalist, GBIF, Wikimedia Commons, ISS).

Todas as consultas de rede passam por ``garbage_intel.net.fetch``
com ``allowed_hosts`` explícito. Só biblioteca padrão.

Limitação LGPD: só são usados dados geoespaciais e de contexto
públicos (mapa, relevo, clima, desastres, biodiversidade, satélite).
Nenhuma função aqui recebe ou devolve dado de localização de pessoa
identificável, tenta identificar quem está num lugar ou burla
autenticação. Coordenadas são sempre de lugares, rotas, áreas ou
fenômenos públicos — nunca de pessoas. Chaves de API, quando
opcionais, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com
``source`` e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido,
timeout) não levantam exceção: devolvem
``{\"source\": ..., \"ok\": False, \"error\": ...}``. Entrada local
inválida levanta ``ValidationError``.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import struct
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

PHOTON_URL = "https://photon.komoot.io/api"
PHOTON_HOSTS = ("photon.komoot.io",)
BIGDATACLOUD_URL = "https://api.bigdatacloud.net/data/reverse-geocode-client"
BIGDATACLOUD_HOSTS = ("api.bigdatacloud.net",)
OPENTOPODATA_URL = "https://api.opentopodata.org/v1"
OPENTOPODATA_HOSTS = ("api.opentopodata.org",)
OPENMETEO_ELEVATION_URL = "https://api.open-meteo.com/v1/elevation"
OPENMETEO_HOSTS = ("api.open-meteo.com",)
OPEN_ELEVATION_URL = "https://api.open-elevation.com/api/v1/lookup"
OPEN_ELEVATION_HOSTS = ("api.open-elevation.com",)
USGS_EPQS_URL = "https://epqs.nationalmap.gov/v1/json"
USGS_EPQS_HOSTS = ("epqs.nationalmap.gov",)
OSRM_URL = "https://router.project-osrm.org"
OSRM_HOSTS = ("router.project-osrm.org",)
VALHALLA_URL = "https://valhalla1.openstreetmap.de"
VALHALLA_HOSTS = ("valhalla1.openstreetmap.de",)
OVERPASS_URL = "https://overpass-api.de/api/interpreter"
OVERPASS_DIFF_URL = "https://overpass-api.de/api/augmented_diff"
OVERPASS_HOSTS = ("overpass-api.de",)
OPENMETEO_AIR_URL = "https://air-quality-api.open-meteo.com/v1/air-quality"
OPENMETEO_AIR_HOSTS = ("air-quality-api.open-meteo.com",)
OPENMETEO_MARINE_URL = "https://marine-api.open-meteo.com/v1/marine"
OPENMETEO_MARINE_HOSTS = ("marine-api.open-meteo.com",)
OPENMETEO_FLOOD_URL = "https://flood-api.open-meteo.com/v1/flood"
OPENMETEO_FLOOD_HOSTS = ("flood-api.open-meteo.com",)
OPENMETEO_FORECAST_URL = "https://api.open-meteo.com/v1/forecast"
NASA_POWER_URL = "https://power.larc.nasa.gov/api/temporal/daily"
NASA_POWER_HOSTS = ("power.larc.nasa.gov",)
NOAA_TIDES_URL = "https://api.tidesandcurrents.noaa.gov/api/prod/datagetter"
NOAA_STATIONS_URL = "https://api.tidesandcurrents.noaa.gov/mdapi/prod/webapi/stations.json"
NOAA_HOSTS = ("api.tidesandcurrents.noaa.gov",)
USGS_WATER_URL = "https://waterservices.usgs.gov/nwis"
USGS_WATER_HOSTS = ("waterservices.usgs.gov",)
USGS_QUAKE_URL = "https://earthquake.usgs.gov/fdsnws/event/1/query"
USGS_QUAKE_FEED = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary"
USGS_QUAKE_HOSTS = ("earthquake.usgs.gov",)
EMSC_URL = "https://www.seismicportal.eu/fdsnws/event/1/query"
EMSC_HOSTS = ("www.seismicportal.eu",)
GVP_WFS_URL = "https://volcano.si.edu/geoserver/GVP-VOTW/ows"
GVP_HOSTS = ("volcano.si.edu",)
EONET_URL = "https://eonet.gsfc.nasa.gov/api/v3"
EONET_HOSTS = ("eonet.gsfc.nasa.gov",)
GDACS_URL = "https://www.gdacs.org/gdacsapi/api/events"
GDACS_HOSTS = ("www.gdacs.org",)
INPE_FOCOS_URL = "https://dataserver-coids.inpe.br/queimadas/queimadas/focos/csv/mensal/Brasil"
INPE_HOSTS = ("dataserver-coids.inpe.br",)
HDX_URL = "https://data.humdata.org/api/3/action/package_search"
HDX_HOSTS = ("data.humdata.org",)
RELIEFWEB_URL = "https://api.reliefweb.int/v1"
RELIEFWEB_HOSTS = ("api.reliefweb.int",)
MARINE_REGIONS_URL = "https://www.marineregions.org/rest"
MARINE_REGIONS_HOSTS = ("www.marineregions.org",)
INATURALIST_URL = "https://api.inaturalist.org/v1/observations"
INATURALIST_HOSTS = ("api.inaturalist.org",)
GBIF_URL = "https://api.gbif.org/v1/occurrence/search"
GBIF_HOSTS = ("api.gbif.org",)
COMMONS_URL = "https://commons.wikimedia.org/w/api.php"
COMMONS_HOSTS = ("commons.wikimedia.org",)
OPEN_NOTIFY_URL = "http://api.open-notify.org"
OPEN_NOTIFY_HOSTS = ("api.open-notify.org",)

_MAX_ITEMS = 50
_MAX_BODY_BYTES = 4 * 1024 * 1024
_EARTH_RADIUS_KM = 6371.0088

_OPENTOPODATA_DATASETS = {
    "srtm30m", "srtm90m", "aster30m", "eudem25m", "etopo1",
    "mapzen", "ned10m", "gmted2010", "srtm15plus",
}


# ---------------------------------------------------------------------------
# Validação de entrada local (levanta ValidationError)
# ---------------------------------------------------------------------------

def _validate_number(value: Any, field: str) -> float:
    """Converte um valor para float finito ou levanta ValidationError."""
    if isinstance(value, bool):
        raise ValidationError(f"{field} deve ser um número", field=field)
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{field} deve ser um número", field=field) from exc
    if math.isnan(number) or math.isinf(number):
        raise ValidationError(f"{field} deve ser um número finito", field=field)
    return number


def _validate_int(value: Any, field: str, *, minimum: int, maximum: int) -> int:
    """Valida um inteiro dentro de um intervalo."""
    number = _validate_number(value, field)
    if number != int(number):
        raise ValidationError(f"{field} deve ser um número inteiro", field=field)
    result = int(number)
    if not minimum <= result <= maximum:
        raise ValidationError(
            f"{field} deve estar entre {minimum} e {maximum}", field=field
        )
    return result


def _validate_lat_lon(lat: Any, lon: Any) -> tuple[float, float]:
    """Valida latitude/longitude e devolve o par como float."""
    lat_f = _validate_number(lat, "lat")
    lon_f = _validate_number(lon, "lon")
    if not -90.0 <= lat_f <= 90.0:
        raise ValidationError(f"latitude fora do intervalo (-90 a 90): {lat!r}", field="lat")
    if not -180.0 <= lon_f <= 180.0:
        raise ValidationError(f"longitude fora do intervalo (-180 a 180): {lon!r}", field="lon")
    return lat_f, lon_f


def _validate_bbox(bbox: Any) -> tuple[float, float, float, float]:
    """Valida uma bbox (oeste, sul, leste, norte) e devolve os 4 floats."""
    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        raise ValidationError(
            "bbox deve ter 4 números (oeste, sul, leste, norte)", field="bbox"
        )
    west, south, east, north = (_validate_number(v, "bbox") for v in bbox)
    if not (-180.0 <= west <= 180.0 and -90.0 <= south <= 90.0
            and -180.0 <= east <= 180.0 and -90.0 <= north <= 90.0):
        raise ValidationError("bbox fora dos intervalos válidos", field="bbox")
    if west >= east:
        raise ValidationError("oeste deve ser menor que leste na bbox", field="bbox")
    if south >= north:
        raise ValidationError("sul deve ser menor que norte na bbox", field="bbox")
    return west, south, east, north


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


def _validate_text(value: Any, field: str, *, max_len: int = 500) -> str:
    """Valida um texto curto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} vazio ou inválido", field=field)
    text = value.strip()
    if len(text) > max_len:
        raise ValidationError(f"{field} excede {max_len} caracteres", field=field)
    return text


def _validate_radius_km(value: Any, *, maximum: float = 20000.0) -> float:
    """Valida um raio em km (0 < raio <= maximum)."""
    radius = _validate_number(value, "radius_km")
    if not 0.0 < radius <= maximum:
        raise ValidationError(
            f"radius_km fora do intervalo (0 a {maximum:g}): {value!r}",
            field="radius_km",
        )
    return radius


def _to_float(value: Any) -> float | None:
    """Converte um valor para float ou devolve None."""
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distância em km pelo grande círculo (fórmula de Haversine)."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (math.sin(dphi / 2.0) ** 2
         + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2)
    return 2.0 * _EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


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


def _fail(source: str, message: str, **extra: Any) -> dict[str, Any]:
    """Monta a resposta de erro remoto: ``ok`` False, sem exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": message}
    payload.update(extra)
    return payload


def _remote_error(source: str, result: FetchResult) -> dict[str, Any]:
    """Converte um status HTTP de erro em resposta ``ok`` False."""
    extra: dict[str, Any] = {"status": result.status}
    if result.status == 429:
        extra["rate_limited"] = True
        retry_after = _header(result.headers, "retry-after")
        if retry_after is not None:
            try:
                extra["retry_after_seconds"] = int(retry_after)
            except ValueError:
                extra["retry_after"] = retry_after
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
    source: str, url: str, hosts: tuple[str, ...], *,
    method: str = "GET", headers: dict[str, str] | None = None,
    body: bytes | None = None, max_bytes: int = _MAX_BODY_BYTES,
    timeout: float = 20.0,
) -> FetchResult | dict[str, Any]:
    """Chama FETCH e converte falha de rede em dict de erro (sem exceção)."""
    try:
        return FETCH(
            url, method=method, headers=headers, body=body,
            allowed_hosts=hosts, max_bytes=max_bytes, timeout=timeout,
        )
    except (NetworkError, ValueError, OSError) as exc:
        return _fail(source, f"falha de rede ao consultar a fonte: {exc}")


def _fetch_json(
    source: str, url: str, hosts: tuple[str, ...], *,
    method: str = "GET", headers: dict[str, str] | None = None,
    body: bytes | None = None, max_bytes: int = _MAX_BODY_BYTES,
    timeout: float = 20.0,
) -> Any | dict[str, Any]:
    """Busca JSON; erro HTTP ou JSON inválido vira dict ``ok`` False."""
    result = _fetch_safe(
        source, url, hosts, method=method, headers=headers, body=body,
        max_bytes=max_bytes, timeout=timeout,
    )
    if isinstance(result, dict):
        return result
    if result.status >= 400:
        return _remote_error(source, result)
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _fail(source, "a fonte retornou JSON inválido", status=result.status)


def _fetch_text(
    source: str, url: str, hosts: tuple[str, ...], *,
    method: str = "GET", headers: dict[str, str] | None = None,
    body: bytes | None = None, max_bytes: int = _MAX_BODY_BYTES,
    timeout: float = 20.0,
) -> str | dict[str, Any]:
    """Busca texto; erro HTTP vira dict ``ok`` False."""
    result = _fetch_safe(
        source, url, hosts, method=method, headers=headers, body=body,
        max_bytes=max_bytes, timeout=timeout,
    )
    if isinstance(result, dict):
        return result
    if result.status >= 400:
        return _remote_error(source, result)
    return result.body.decode("utf-8", errors="replace")


def _is_error(value: Any) -> bool:
    """Diz se um retorno de ``_fetch_*`` é um dict de erro remoto."""
    return isinstance(value, dict) and value.get("ok") is False


# ---------------------------------------------------------------------------
# Fontes (manifesto xint — módulo xint_geoint, 31 fontes)
# ---------------------------------------------------------------------------

SOURCES: dict[str, dict] = {
    "photon": {
        "name": "Photon (Komoot)",
        "url": "https://photon.komoot.io",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_geocode_photon", "geoint_reverse_geocode_photon",
            "geoint_geocode_structured_photon",
        ],
    },
    "bigdatacloud": {
        "name": "BigDataCloud (cliente gratuito)",
        "url": "https://api.bigdatacloud.net",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (cliente gratuito)",
        "functions": ["geoint_reverse_geocode_bigdatacloud"],
    },
    "gadm": {
        "name": "GADM",
        "url": "https://gadm.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (downloads)",
        "functions": ["geoint_gadm_boundary_url"],
    },
    "naturalearth": {
        "name": "Natural Earth",
        "url": "https://naturalearthdata.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (downloads)",
        "functions": ["geoint_naturalearth_dataset_url"],
    },
    "openaddresses": {
        "name": "OpenAddresses",
        "url": "https://openaddresses.io",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (downloads)",
        "functions": ["geoint_openaddresses_dataset_url"],
    },
    "geofabrik": {
        "name": "Geofabrik",
        "url": "https://download.geofabrik.de",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (extratos OSM)",
        "functions": ["geoint_geofabrik_extract_url"],
    },
    "bbbike": {
        "name": "BBBike",
        "url": "https://extract.bbbike.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (extratos OSM por bbox)",
        "functions": ["geoint_bbbike_extract_url"],
    },
    "overture": {
        "name": "Overture Maps",
        "url": "https://overturemaps.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (releases no S3)",
        "functions": ["geoint_overture_release_url"],
    },
    "overpass": {
        "name": "Overpass API",
        "url": "https://overpass-api.de",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (cota pública)",
        "functions": [
            "geoint_admin_boundary_overpass",
            "geoint_overpass_buildings_in_bbox",
            "geoint_overpass_roads_in_bbox",
            "geoint_overpass_waterways_in_bbox",
            "geoint_overpass_amenities_near",
            "geoint_overpass_power_infrastructure",
            "geoint_overpass_railways_in_bbox",
            "geoint_overpass_airports_near",
            "geoint_overpass_coastline_near",
            "geoint_overpass_historic_sites_near",
            "geoint_overpass_change_since",
        ],
    },
    "opentopodata": {
        "name": "OpenTopoData",
        "url": "https://api.opentopodata.org/v1",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (1.000 chamadas/dia por IP)",
        "functions": [
            "geoint_elevation_opentopodata", "geoint_elevation_profile",
            "geoint_elevation_consensus", "geoint_bathymetry_etopo1",
            "geoint_route_elevation_profile",
        ],
    },
    "openelevation": {
        "name": "Open-Elevation",
        "url": "https://api.open-elevation.com",
        "needs_key": True,
        "free_tier": "Grátis, sem chave; chave opcional via ambiente (OPEN_ELEVATION_API_KEY)",
        "functions": [
            "geoint_elevation_openmeteo", "geoint_elevation_consensus",
            "geoint_route_elevation_profile",
        ],
    },
    "openmeteo": {
        "name": "Open-Meteo",
        "url": "https://open-meteo.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_elevation_openmeteo", "geoint_elevation_consensus",
            "geoint_air_quality_openmeteo",
            "geoint_air_quality_history_openmeteo",
            "geoint_marine_forecast_openmeteo",
            "geoint_flood_forecast_openmeteo",
            "geoint_solar_radiation_openmeteo",
        ],
    },
    "usgs_epqs": {
        "name": "USGS EPQS / 3DEP",
        "url": "https://epqs.nationalmap.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_elevation_usgs_epqs"],
    },
    "opentopography": {
        "name": "OpenTopography",
        "url": "https://opentopography.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (dados abertos; API com chave opcional)",
        "functions": [],
    },
    "nrcan_geogratis": {
        "name": "NRCan GeoGratis — Elevation API",
        "url": "https://geogratis.gc.ca/services/elevation",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (Canadá)",
        "functions": ["geoint_elevation_openmeteo", "geoint_elevation_usgs_epqs"],
    },
    "copernicus_dem": {
        "name": "Copernicus DEM GLO-30 (AWS)",
        "url": "https://registry.opendata.aws/copernicus-dem",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (bucket público)",
        "functions": ["geoint_copernicus_dem_url", "geoint_dem_tile_index"],
    },
    "emodnet": {
        "name": "EMODnet Bathymetry",
        "url": "https://emodnet.ec.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_bathymetry_etopo1", "geoint_emodnet_bathymetry_url"],
    },
    "osrm": {
        "name": "OSRM (servidor demo)",
        "url": "https://router.project-osrm.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (servidor demo, uso moderado)",
        "functions": [
            "geoint_route_osrm", "geoint_route_osrm_alternatives",
            "geoint_distance_matrix_osrm", "geoint_nearest_road_osrm",
            "geoint_match_track_osrm", "geoint_trip_route_osrm",
            "geoint_route_elevation_profile",
        ],
    },
    "valhalla": {
        "name": "Valhalla (demo OSM)",
        "url": "https://valhalla1.openstreetmap.de",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (servidor demo)",
        "functions": ["geoint_isochrone_valhalla", "geoint_route_valhalla"],
    },
    "usgs_water": {
        "name": "USGS Water Services",
        "url": "https://waterservices.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (EUA)",
        "functions": [
            "geoint_overpass_waterways_in_bbox", "geoint_water_flow_usgs",
            "geoint_water_level_usgs",
        ],
    },
    "marine_regions": {
        "name": "Marine Regions",
        "url": "https://marineregions.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_marine_forecast_openmeteo", "geoint_marine_regions_at_point",
            "geoint_marine_regions_search",
        ],
    },
    "noaa_tides": {
        "name": "NOAA CO-OPS Tides & Currents",
        "url": "https://api.tidesandcurrents.noaa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_tides_noaa", "geoint_tide_station_near_noaa"],
    },
    "usgs_earthquake": {
        "name": "USGS Earthquake Hazards Program",
        "url": "https://earthquake.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_earthquake_usgs_near", "geoint_earthquake_usgs_feed",
            "geoint_earthquake_emsc_near",
        ],
    },
    "gvp": {
        "name": "Smithsonian Global Volcanism Program (GVP)",
        "url": "https://volcano.si.edu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (WFS)",
        "functions": ["geoint_volcano_gvp_near", "geoint_volcano_gvp_eruptions"],
    },
    "eonet": {
        "name": "NASA EONET",
        "url": "https://eonet.gsfc.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_eonet_events_near", "geoint_eonet_event_by_id",
            "geoint_eonet_categories",
        ],
    },
    "gdacs": {
        "name": "GDACS (ONU + JRC)",
        "url": "https://www.gdacs.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_gdacs_events", "geoint_gdacs_event_detail",
            "geoint_gdacs_event_geometry",
        ],
    },
    "inpe_queimadas": {
        "name": "INPE Queimadas (BDQueimadas)",
        "url": "https://dataserver-coids.inpe.br/queimadas",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (CSV mensais públicos)",
        "functions": ["geoint_inpe_focos_br", "geoint_inpe_focos_near"],
    },
    "hdx": {
        "name": "HDX — Humanitarian Data Exchange (ONU/OCHA)",
        "url": "https://data.humdata.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_hdx_dataset_search", "geoint_hdx_resource_url"],
    },
    "reliefweb": {
        "name": "ReliefWeb (OCHA/ONU)",
        "url": "https://api.reliefweb.int",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_reliefweb_disasters_near", "geoint_reliefweb_reports_search",
        ],
    },
    "inaturalist": {
        "name": "iNaturalist",
        "url": "https://api.inaturalist.org/v1",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_inaturalist_observations_near"],
    },
    "gbif": {
        "name": "GBIF",
        "url": "https://api.gbif.org/v1",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_gbif_occurrences_near"],
    },
    "wikimedia_commons": {
        "name": "Wikimedia Commons",
        "url": "https://commons.wikimedia.org/w/api.php",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "geoint_wikimedia_commons_geoimages",
            "geoint_wikimedia_commons_image_info",
        ],
    },
    "worldpop": {
        "name": "WorldPop",
        "url": "https://worldpop.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (downloads)",
        "functions": ["geoint_population_worldpop_url"],
    },
    "ghsl": {
        "name": "GHSL — Global Human Settlement Layer (JRC)",
        "url": "https://ghsl.jrc.ec.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (downloads)",
        "functions": ["geoint_population_ghsl_url"],
    },
    "kontur": {
        "name": "Kontur Population",
        "url": "https://data.humdata.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (dataset no HDX)",
        "functions": [
            "geoint_population_worldpop_url", "geoint_population_ghsl_url",
            "geoint_population_kontur_url",
        ],
    },
    "esa_worldcover": {
        "name": "ESA WorldCover (AWS)",
        "url": "https://registry.opendata.aws/esa-worldcover",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (bucket público)",
        "functions": ["geoint_worldcover_url"],
    },
    "noaa_eog": {
        "name": "NOAA EOG — VIIRS Night Lights",
        "url": "https://eogdata.mines.edu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (tiles GIBS)",
        "functions": ["geoint_night_lights_black_marble_tile_url"],
    },
    "open_notify": {
        "name": "Open Notify",
        "url": "http://api.open-notify.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["geoint_iss_position_now", "geoint_iss_pass_times"],
    },
    "opentopomap": {
        "name": "OpenTopoMap",
        "url": "https://opentopomap.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (tiles)",
        "functions": [],
    },
    "carto": {
        "name": "CARTO basemaps",
        "url": "https://basemaps.cartocdn.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (tiles)",
        "functions": [],
    },
    "offline": {
        "name": "Offline (cálculo local)",
        "url": "",
        "needs_key": False,
        "free_tier": "Sem rede",
        "functions": [
            "geoint_slope_aspect_from_grid", "geoint_hillshade_from_grid",
            "geoint_terrain_ruggedness_index", "geoint_viewshed_simple",
            "geoint_line_of_sight_check", "geoint_dem_tile_index",
            "geoint_point_in_polygon", "geoint_polygon_area",
            "geoint_bbox_from_radius", "geoint_bearing_between_points",
            "geoint_destination_point", "geoint_cross_track_distance",
            "geoint_tile_xyz_from_latlon", "geoint_latlon_from_tile_xyz",
            "geoint_tile_bbox", "geoint_tiles_covering_bbox",
            "geoint_geohash_neighbors", "geoint_pluscode_encode",
            "geoint_pluscode_decode", "geoint_maidenhead_encode",
            "geoint_maidenhead_decode", "geoint_mgrs_encode",
            "geoint_mgrs_decode", "geoint_wgs84_to_web_mercator",
            "geoint_web_mercator_to_wgs84", "geoint_geojson_validate",
            "geoint_geojson_bbox", "geoint_geojson_simplify",
            "geoint_kml_to_geojson", "geoint_gpx_track_parse",
            "geoint_gpx_track_stats", "geoint_track_speed_profile",
            "geoint_track_simplify", "geoint_closest_point_on_segment",
            "geoint_tle_parse", "geoint_tle_checksum_validate",
            "geoint_satellite_footprint", "geoint_orbit_propagate_keplerian",
        ],
    },
}


# ---------------------------------------------------------------------------
# Geocodificação — Photon (Komoot) e BigDataCloud
# ---------------------------------------------------------------------------

def _photon_feature(feature: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um feature do Photon para um resultado simples."""
    props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
    geometry = feature.get("geometry") if isinstance(feature.get("geometry"), dict) else {}
    coords = geometry.get("coordinates") if isinstance(geometry.get("coordinates"), list) else []
    return {
        "name": props.get("name"),
        "osm_id": props.get("osm_id"),
        "osm_type": props.get("osm_type"),
        "osm_key": props.get("osm_key"),
        "osm_value": props.get("osm_value"),
        "country": props.get("country"),
        "countrycode": props.get("countrycode"),
        "state": props.get("state"),
        "city": props.get("city"),
        "postcode": props.get("postcode"),
        "street": props.get("street"),
        "housenumber": props.get("housenumber"),
        "longitude": coords[0] if len(coords) > 0 else None,
        "latitude": coords[1] if len(coords) > 1 else None,
    }


def geoint_geocode_photon(query: Any, *, limit: Any = 5, lang: Any = "pt") -> dict[str, Any]:
    """Geocodifica nome de lugar/endereço via Photon (OSM). Sem chave."""
    text = _validate_text(query, "query", max_len=500)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=_MAX_ITEMS)
    lang_s = _validate_text(lang, "lang", max_len=5)
    params = urlencode({"q": text, "limit": str(limit_i), "lang": lang_s})
    payload = _fetch_json("photon", f"{PHOTON_URL}?{params}", PHOTON_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("photon", "o Photon retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    return {
        "source": "photon", "ok": True, "query": text,
        "result_count": len(features),
        "results": [_photon_feature(f) for f in features if isinstance(f, dict)],
    }


def geoint_reverse_geocode_photon(lat: Any, lon: Any, *, limit: Any = 1) -> dict[str, Any]:
    """Endereço aproximado de uma coordenada via Photon. Sem chave."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=_MAX_ITEMS)
    params = urlencode({"lat": f"{lat_f:.6f}", "lon": f"{lon_f:.6f}", "limit": str(limit_i)})
    payload = _fetch_json("photon", f"{PHOTON_URL}/reverse?{params}", PHOTON_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("photon", "o Photon retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    return {
        "source": "photon", "ok": True, "latitude": lat_f, "longitude": lon_f,
        "result_count": len(features),
        "results": [_photon_feature(f) for f in features if isinstance(f, dict)],
    }


def geoint_geocode_structured_photon(
    *, street: Any = None, housenumber: Any = None, city: Any = None,
    state: Any = None, postcode: Any = None, country: Any = None,
    limit: Any = 5,
) -> dict[str, Any]:
    """Geocodificação estruturada via Photon (campos separados). Sem chave."""
    params: dict[str, str] = {}
    for key, value in (
        ("street", street), ("housenumber", housenumber), ("city", city),
        ("state", state), ("postcode", postcode), ("country", country),
    ):
        if value is not None:
            params[key] = _validate_text(value, key, max_len=200)
    if not params:
        raise ValidationError("informe ao menos um campo de endereço", field="street")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=_MAX_ITEMS)
    params["limit"] = str(limit_i)
    payload = _fetch_json(
        "photon", f"{PHOTON_URL}?{urlencode(params)}", PHOTON_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("photon", "o Photon retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    return {
        "source": "photon", "ok": True, "query": params,
        "result_count": len(features),
        "results": [_photon_feature(f) for f in features if isinstance(f, dict)],
    }


def geoint_reverse_geocode_bigdatacloud(lat: Any, lon: Any) -> dict[str, Any]:
    """Reverse geocode gratuito sem chave (cidade, estado, país, CEP, fuso)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    params = urlencode({
        "latitude": f"{lat_f:.6f}", "longitude": f"{lon_f:.6f}",
        "localityLanguage": "pt",
    })
    payload = _fetch_json(
        "bigdatacloud", f"{BIGDATACLOUD_URL}?{params}", BIGDATACLOUD_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("bigdatacloud", "o BigDataCloud retornou uma resposta inválida")
    return {
        "source": "bigdatacloud", "ok": True,
        "latitude": lat_f, "longitude": lon_f,
        "city": payload.get("city"),
        "locality": payload.get("locality"),
        "principal_subdivision": payload.get("principalSubdivision"),
        "country_name": payload.get("countryName"),
        "country_code": payload.get("countryCode"),
        "postcode": payload.get("postcode"),
        "plus_code": payload.get("plusCode"),
        "timezone": (payload.get("plusCode") or {}).get("globalCode")
        if isinstance(payload.get("plusCode"), dict) else None,
    }


# ---------------------------------------------------------------------------
# URLs de datasets e extratos (sem rede)
# ---------------------------------------------------------------------------

def geoint_gadm_boundary_url(country: Any, *, level: Any = 0, version: Any = "4.1") -> dict[str, Any]:
    """Monta URL de download dos limites administrativos GADM de um país/nível."""
    code = _validate_text(country, "country", max_len=3).upper()
    if not re.fullmatch(r"[A-Z]{3}", code):
        raise ValidationError("country deve ser o código ISO-3 do país (ex.: BRA)", field="country")
    level_i = _validate_int(level, "level", minimum=0, maximum=5)
    version_s = _validate_text(version, "version", max_len=10)
    url = f"https://geodata.ucdavis.edu/gadm/gadm{version_s}/json/gadm41_{code}_{level_i}.json"
    return {
        "source": "gadm", "ok": True, "country": code, "level": level_i,
        "version": version_s, "download_url": url,
        "note": "GeoJSON dos limites administrativos do país no nível pedido.",
    }


_NATURAL_EARTH_THEMES = {
    "countries": "ne_10m_admin_0_countries",
    "states": "ne_10m_admin_1_states_provinces",
    "populated_places": "ne_10m_populated_places",
    "rivers": "ne_10m_rivers_lake_centerlines",
    "lakes": "ne_10m_lakes",
    "roads": "ne_10m_roads",
    "railroads": "ne_10m_railroads",
    "coastline": "ne_10m_coastline",
    "land": "ne_10m_land",
    "ocean": "ne_10m_ocean",
    "graticules": "ne_10m_graticules_all",
    "urban_areas": "ne_10m_urban_areas",
    "airports": "ne_10m_airports",
    "ports": "ne_10m_ports",
}


def geoint_naturalearth_dataset_url(theme: Any, *, scale: Any = "10m") -> dict[str, Any]:
    """Monta URL de download de um dataset Natural Earth (escala + tema)."""
    theme_key = _validate_text(theme, "theme", max_len=50).lower()
    if theme_key not in _NATURAL_EARTH_THEMES:
        raise ValidationError(
            "theme desconhecido; use: " + ", ".join(sorted(_NATURAL_EARTH_THEMES)),
            field="theme",
        )
    scale_s = _validate_text(scale, "scale", max_len=10)
    if scale_s not in ("10m", "50m", "110m"):
        raise ValidationError("scale deve ser '10m', '50m' ou '110m'", field="scale")
    name = _NATURAL_EARTH_THEMES[theme_key].replace("ne_10m_", f"ne_{scale_s}_")
    category = "cultural" if theme_key in {
        "countries", "states", "populated_places", "roads", "railroads",
        "urban_areas", "airports", "ports",
    } else "physical"
    url = f"https://naciscdn.org/naturalearth/{scale_s}/{category}/{name}.zip"
    return {
        "source": "naturalearth", "ok": True, "theme": theme_key,
        "scale": scale_s, "dataset": name, "download_url": url,
    }


def geoint_openaddresses_dataset_url(region: Any) -> dict[str, Any]:
    """Monta URL de download de endereços OpenAddresses por região."""
    slug = _validate_text(region, "region", max_len=120).lower().replace(" ", "-")
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-/]*", slug):
        raise ValidationError("region inválida (use slug, ex.: br/sp/sao-paulo)", field="region")
    url = f"https://data.openaddresses.io/{slug}.zip"
    return {
        "source": "openaddresses", "ok": True, "region": slug,
        "download_url": url,
        "note": "O OpenAddresses também publica o índice de fontes em results.openaddresses.io.",
    }


def geoint_geofabrik_extract_url(region: Any) -> dict[str, Any]:
    """Monta URL do extrato OSM Geofabrik de uma região."""
    slug = _validate_text(region, "region", max_len=120).lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-/]*", slug):
        raise ValidationError(
            "region inválida (ex.: south-america/brazil/sudeste)", field="region"
        )
    url = f"https://download.geofabrik.de/{slug}-latest.osm.pbf"
    return {
        "source": "geofabrik", "ok": True, "region": slug, "download_url": url,
        "note": "Também há .osm.bz2 e .shp.zip no mesmo diretório.",
    }


def geoint_bbbike_extract_url(bbox: Any, *, name: Any = "area") -> dict[str, Any]:
    """Monta URL de extrato OSM BBBike para uma bbox."""
    west, south, east, north = _validate_bbox(bbox)
    name_s = _validate_text(name, "name", max_len=80)
    params = urlencode({
        "left": f"{west:.6f}", "bottom": f"{south:.6f}",
        "right": f"{east:.6f}", "top": f"{north:.6f}",
        "format": "osm.pbf",
    })
    return {
        "source": "bbbike", "ok": True, "bbox": [west, south, east, north],
        "extract_url": f"https://extract.bbbike.org/?{params}",
        "note": (
            "O BBBike gera o extrato sob demanda: abra a URL, confirme a "
            "área e baixe o arquivo gerado (nome sugerido: " + name_s + ")."
        ),
    }


def geoint_overture_release_url(theme: Any, *, release: Any = "2024-12-18.0") -> dict[str, Any]:
    """Monta URL do release Overture Maps por tema e data."""
    theme_key = _validate_text(theme, "theme", max_len=50).lower()
    if theme_key not in {
        "addresses", "base", "buildings", "divisions", "places",
        "transportation",
    }:
        raise ValidationError(
            "theme deve ser addresses, base, buildings, divisions, places "
            "ou transportation", field="theme",
        )
    release_s = _validate_text(release, "release", max_len=20)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}\.\d+", release_s):
        raise ValidationError("release deve ser AAAA-MM-DD.N (ex.: 2024-12-18.0)", field="release")
    url = (
        f"https://overturemaps-us-west-2.amazonaws.com/release/{release_s}/"
        f"theme={theme_key}/"
    )
    return {
        "source": "overture", "ok": True, "theme": theme_key,
        "release": release_s, "release_url": url,
        "note": "Arquivos Parquet particionados por tipo no S3 público da Overture.",
    }


# ---------------------------------------------------------------------------
# Elevação
# ---------------------------------------------------------------------------

def geoint_elevation_opentopodata(
    lat: Any, lon: Any, *, dataset: Any = "srtm30m"
) -> dict[str, Any]:
    """Elevação por coordenada em DEM aberto à escolha (SRTM, ASTER, EU-DEM, ETOPO1)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    dataset_s = _validate_text(dataset, "dataset", max_len=20).lower()
    if dataset_s not in _OPENTOPODATA_DATASETS:
        raise ValidationError(
            "dataset desconhecido; use: " + ", ".join(sorted(_OPENTOPODATA_DATASETS)),
            field="dataset",
        )
    params = urlencode({"locations": f"{lat_f:.6f},{lon_f:.6f}"})
    payload = _fetch_json(
        "opentopodata", f"{OPENTOPODATA_URL}/{dataset_s}?{params}",
        OPENTOPODATA_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("opentopodata", "o OpenTopoData retornou uma resposta inválida")
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    first = results[0] if results and isinstance(results[0], dict) else {}
    return {
        "source": "opentopodata", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "dataset": dataset_s,
        "elevation_m": first.get("elevation"),
        "location": first.get("location"),
        "status": payload.get("status"),
    }


def geoint_elevation_openmeteo(lat: Any, lon: Any) -> dict[str, Any]:
    """Elevação em lote (até 100 coordenadas por chamada) — ponto único aqui."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    params = urlencode({
        "latitude": f"{lat_f:.6f}", "longitude": f"{lon_f:.6f}",
    })
    payload = _fetch_json(
        "openmeteo", f"{OPENMETEO_ELEVATION_URL}?{params}", OPENMETEO_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("openmeteo", "o Open-Meteo retornou uma resposta inválida")
    elevation = payload.get("elevation")
    value = elevation[0] if isinstance(elevation, list) and elevation else None
    return {
        "source": "openmeteo", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "elevation_m": value,
    }


def geoint_elevation_usgs_epqs(lat: Any, lon: Any) -> dict[str, Any]:
    """Elevação oficial 3DEP dos EUA (a mais precisa para os EUA)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    params = urlencode({
        "x": f"{lon_f:.6f}", "y": f"{lat_f:.6f}",
        "units": "Meters", "wkid": "4326", "includeDate": "False",
    })
    payload = _fetch_json(
        "usgs_epqs", f"{USGS_EPQS_URL}?{params}", USGS_EPQS_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("usgs_epqs", "o USGS EPQS retornou uma resposta inválida")
    return {
        "source": "usgs_epqs", "ok": True, "latitude": lat_f,
        "longitude": lon_f,
        "elevation_m": payload.get("value"),
        "units": payload.get("units"),
        "data_source": payload.get("dataSource"),
    }


def _sample_line(lat1: float, lon1: float, lat2: float, lon2: float, n: int) -> list[tuple[float, float]]:
    """Amostra n pontos equidistantes numa linha reta (grande círculo)."""
    points: list[tuple[float, float]] = []
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    lam1, lam2 = math.radians(lon1), math.radians(lon2)
    dphi, dlam = phi2 - phi1, lam2 - lam1
    dist = math.sqrt(dphi * dphi + (math.cos((phi1 + phi2) / 2.0) * dlam) ** 2)
    if dist == 0.0:
        return [(lat1, lon1)] * n
    for i in range(n):
        f = i / (n - 1) if n > 1 else 0.0
        points.append((lat1 + f * (lat2 - lat1), lon1 + f * (lon2 - lon1)))
    return points


def geoint_elevation_profile(
    lat1: Any, lon1: Any, lat2: Any, lon2: Any, *, samples: Any = 20,
    dataset: Any = "srtm30m",
) -> dict[str, Any]:
    """Perfil de elevação em linha reta entre dois pontos (amostras equidistantes)."""
    lat1_f, lon1_f = _validate_lat_lon(lat1, lon1)
    lat2_f, lon2_f = _validate_lat_lon(lat2, lon2)
    n = _validate_int(samples, "samples", minimum=2, maximum=100)
    dataset_s = _validate_text(dataset, "dataset", max_len=20).lower()
    if dataset_s not in _OPENTOPODATA_DATASETS:
        raise ValidationError("dataset desconhecido para o OpenTopoData", field="dataset")
    points = _sample_line(lat1_f, lon1_f, lat2_f, lon2_f, n)
    locations = "|".join(f"{la:.6f},{lo:.6f}" for la, lo in points)
    params = urlencode({"locations": locations})
    payload = _fetch_json(
        "opentopodata", f"{OPENTOPODATA_URL}/{dataset_s}?{params}",
        OPENTOPODATA_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("opentopodata", "o OpenTopoData retornou uma resposta inválida")
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    profile: list[dict[str, Any]] = []
    for i, (la, lo) in enumerate(points):
        entry = results[i] if i < len(results) and isinstance(results[i], dict) else {}
        profile.append({
            "index": i, "latitude": la, "longitude": lo,
            "elevation_m": entry.get("elevation"),
            "distance_km": _haversine_km(lat1_f, lon1_f, la, lo),
        })
    elevations = [p["elevation_m"] for p in profile if isinstance(p["elevation_m"], (int, float))]
    return {
        "source": "opentopodata", "ok": True, "dataset": dataset_s,
        "from": [lat1_f, lon1_f], "to": [lat2_f, lon2_f],
        "total_distance_km": _haversine_km(lat1_f, lon1_f, lat2_f, lon2_f),
        "elevation_min_m": min(elevations) if elevations else None,
        "elevation_max_m": max(elevations) if elevations else None,
        "elevation_gain_m": (
            sum(max(0.0, elevations[i + 1] - elevations[i]) for i in range(len(elevations) - 1))
            if len(elevations) > 1 else None
        ),
        "profile": profile,
    }


def _open_elevation_lookup(locations: list[tuple[float, float]]) -> list[float | None]:
    """Lookup em lote no Open-Elevation; devolve elevações (None se falhar)."""
    body = json.dumps({
        "locations": [
            {"latitude": la, "longitude": lo} for la, lo in locations
        ],
    }).encode("utf-8")
    payload = _fetch_json(
        "openelevation", OPEN_ELEVATION_URL, OPEN_ELEVATION_HOSTS,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        return [None] * len(locations)
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    values: list[float | None] = []
    for i in range(len(locations)):
        entry = results[i] if i < len(results) and isinstance(results[i], dict) else {}
        values.append(_to_float(entry.get("elevation")))
    return values


def geoint_elevation_consensus(lat: Any, lon: Any) -> dict[str, Any]:
    """Consenso entre OpenTopoData, Open-Meteo e Open-Elevation (mediana + divergência)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    values: dict[str, float | None] = {}
    topo = geoint_elevation_opentopodata(lat_f, lon_f)
    values["opentopodata_srtm30m"] = (
        topo.get("elevation_m") if topo.get("ok") else None
    )
    meteo = geoint_elevation_openmeteo(lat_f, lon_f)
    values["openmeteo"] = meteo.get("elevation_m") if meteo.get("ok") else None
    open_elev = _open_elevation_lookup([(lat_f, lon_f)])
    values["openelevation"] = open_elev[0]
    present = sorted(v for v in values.values() if isinstance(v, (int, float)))
    median = None
    if present:
        mid = len(present) // 2
        median = present[mid] if len(present) % 2 == 1 else (present[mid - 1] + present[mid]) / 2.0
    return {
        "source": "elevation_consensus", "ok": True,
        "latitude": lat_f, "longitude": lon_f,
        "values_m": values,
        "median_m": median,
        "spread_m": (max(present) - min(present)) if len(present) > 1 else 0.0,
        "sources_used": len(present),
        "note": "Mediana das fontes que responderam; divergência alta sugere relevo acidentado ou DEM diferente.",
    }


# ---------------------------------------------------------------------------
# Grade DEM offline — declive, sombreamento, rugosidade, visibilidade
# ---------------------------------------------------------------------------

def _validate_grid(grid: Any, *, min_size: int = 2) -> list[list[float]]:
    """Valida uma grade DEM (lista de linhas com floats) e devolve cópia."""
    if not isinstance(grid, (list, tuple)) or len(grid) < min_size:
        raise ValidationError("grid deve ser uma lista de linhas com números", field="grid")
    rows: list[list[float]] = []
    width = None
    for row in grid:
        if not isinstance(row, (list, tuple)) or len(row) < min_size:
            raise ValidationError("grid deve ser uma lista de linhas com números", field="grid")
        converted = [_validate_number(v, "grid") for v in row]
        if width is None:
            width = len(converted)
        elif len(converted) != width:
            raise ValidationError("todas as linhas da grid devem ter o mesmo tamanho", field="grid")
        rows.append(converted)
    return rows


def geoint_slope_aspect_from_grid(grid: Any, *, cell_size_m: Any = 30.0) -> dict[str, Any]:
    """Declive e orientação a partir de uma grade DEM (offline)."""
    rows = _validate_grid(grid)
    cell = _validate_number(cell_size_m, "cell_size_m")
    if cell <= 0:
        raise ValidationError("cell_size_m deve ser positivo", field="cell_size_m")
    height, width = len(rows), len(rows[0])
    slope: list[list[float]] = []
    aspect: list[list[float | None]] = []
    for r in range(height):
        slope_row: list[float] = []
        aspect_row: list[float | None] = []
        for c in range(width):
            left = rows[r][c - 1] if c > 0 else rows[r][c]
            right = rows[r][c + 1] if c < width - 1 else rows[r][c]
            up = rows[r - 1][c] if r > 0 else rows[r][c]
            down = rows[r + 1][c] if r < height - 1 else rows[r][c]
            dzdx = (right - left) / (2.0 * cell)
            dzdy = (down - up) / (2.0 * cell)
            gradient = math.hypot(dzdx, dzdy)
            slope_row.append(round(math.degrees(math.atan(gradient)), 2))
            if gradient == 0.0:
                aspect_row.append(None)
            else:
                angle = (math.degrees(math.atan2(dzdy, -dzdx)) + 360.0) % 360.0
                aspect_row.append(round(angle, 2))
        slope.append(slope_row)
        aspect.append(aspect_row)
    flat = [v for row in slope for v in row]
    return {
        "source": "offline", "ok": True, "rows": height, "cols": width,
        "cell_size_m": cell, "slope_deg": slope, "aspect_deg": aspect,
        "slope_max_deg": max(flat), "slope_mean_deg": round(sum(flat) / len(flat), 2),
    }


def geoint_hillshade_from_grid(
    grid: Any, *, cell_size_m: Any = 30.0, azimuth_deg: Any = 315.0,
    altitude_deg: Any = 45.0,
) -> dict[str, Any]:
    """Sombreamento de relevo a partir de uma grade DEM (offline)."""
    rows = _validate_grid(grid)
    cell = _validate_number(cell_size_m, "cell_size_m")
    if cell <= 0:
        raise ValidationError("cell_size_m deve ser positivo", field="cell_size_m")
    azimuth = math.radians(_validate_number(azimuth_deg, "azimuth_deg"))
    altitude = math.radians(_validate_number(altitude_deg, "altitude_deg"))
    if not 0.0 < altitude <= 90.0:
        raise ValidationError("altitude_deg deve estar entre 0 e 90", field="altitude_deg")
    height, width = len(rows), len(rows[0])
    shade: list[list[int]] = []
    for r in range(height):
        shade_row: list[int] = []
        for c in range(width):
            left = rows[r][c - 1] if c > 0 else rows[r][c]
            right = rows[r][c + 1] if c < width - 1 else rows[r][c]
            up = rows[r - 1][c] if r > 0 else rows[r][c]
            down = rows[r + 1][c] if r < height - 1 else rows[r][c]
            dzdx = (right - left) / (2.0 * cell)
            dzdy = (down - up) / (2.0 * cell)
            slope = math.atan(math.hypot(dzdx, dzdy))
            aspect = math.atan2(dzdy, -dzdx) if (dzdx or dzdy) else 0.0
            value = (
                255.0 * (
                    math.cos(altitude) * math.cos(slope)
                    + math.sin(altitude) * math.sin(slope)
                    * math.cos(azimuth - aspect)
                )
            )
            shade_row.append(max(0, min(255, round(value))))
        shade.append(shade_row)
    return {
        "source": "offline", "ok": True, "rows": height, "cols": width,
        "azimuth_deg": azimuth_deg, "altitude_deg": altitude_deg,
        "hillshade": shade,
    }


def geoint_terrain_ruggedness_index(grid: Any) -> dict[str, Any]:
    """Índice de rugosidade do terreno (TRI) a partir de grade DEM (offline)."""
    rows = _validate_grid(grid, min_size=3)
    height, width = len(rows), len(rows[0])
    tri: list[list[float]] = []
    for r in range(height):
        tri_row: list[float] = []
        for c in range(width):
            total = 0.0
            count = 0
            for dr in (-1, 0, 1):
                for dc in (-1, 0, 1):
                    if dr == 0 and dc == 0:
                        continue
                    nr, nc = r + dr, c + dc
                    if 0 <= nr < height and 0 <= nc < width:
                        total += abs(rows[r][c] - rows[nr][nc])
                        count += 1
            tri_row.append(round(total / count if count else 0.0, 2))
        tri.append(tri_row)
    flat = [v for row in tri for v in row]
    return {
        "source": "offline", "ok": True, "rows": height, "cols": width,
        "tri": tri, "tri_mean": round(sum(flat) / len(flat), 2),
        "tri_max": max(flat),
    }


def _grid_line_cells(
    r0: int, c0: int, r1: int, c1: int
) -> list[tuple[int, int]]:
    """Células de uma grade atravessadas por uma reta (Bresenham)."""
    cells: list[tuple[int, int]] = []
    dr, dc = abs(r1 - r0), abs(c1 - c0)
    sr = 1 if r0 < r1 else -1
    sc = 1 if c0 < c1 else -1
    err = dr - dc
    r, c = r0, c0
    while True:
        cells.append((r, c))
        if r == r1 and c == c1:
            break
        e2 = 2 * err
        if e2 > -dc:
            err -= dc
            r += sr
        if e2 < dr:
            err += dr
            c += sc
    return cells


def geoint_viewshed_simple(
    grid: Any, *, row: Any, col: Any, cell_size_m: Any = 30.0,
    observer_height_m: Any = 2.0,
) -> dict[str, Any]:
    """Visibilidade em linha reta a partir de um ponto sobre grade DEM (offline)."""
    rows = _validate_grid(grid)
    height, width = len(rows), len(rows[0])
    r0 = _validate_int(row, "row", minimum=0, maximum=height - 1)
    c0 = _validate_int(col, "col", minimum=0, maximum=width - 1)
    cell = _validate_number(cell_size_m, "cell_size_m")
    if cell <= 0:
        raise ValidationError("cell_size_m deve ser positivo", field="cell_size_m")
    obs_h = _validate_number(observer_height_m, "observer_height_m")
    eye = rows[r0][c0] + obs_h
    visible: list[list[bool]] = [[False] * width for _ in range(height)]
    visible[r0][c0] = True
    visible_count = 1
    for r in range(height):
        for c in range(width):
            if (r, c) == (r0, c0):
                continue
            cells = _grid_line_cells(r0, c0, r, c)
            total = len(cells) - 1
            blocked = False
            for i, (cr, cc) in enumerate(cells[1:-1], start=1):
                frac = i / total if total else 1.0
                line_h = eye + frac * (rows[r][c] - eye)
                if rows[cr][cc] > line_h:
                    blocked = True
                    break
            visible[r][c] = not blocked
            if not blocked:
                visible_count += 1
    return {
        "source": "offline", "ok": True, "rows": height, "cols": width,
        "observer": [r0, c0], "observer_height_m": obs_h,
        "visible": visible,
        "visible_cells": visible_count,
        "visible_fraction": round(visible_count / (height * width), 4),
    }


def geoint_line_of_sight_check(
    grid: Any, *, from_row: Any, from_col: Any, to_row: Any, to_col: Any,
    cell_size_m: Any = 30.0, observer_height_m: Any = 2.0,
    target_height_m: Any = 2.0,
) -> dict[str, Any]:
    """Verifica se dois pontos se enxergam sobre o relevo (offline)."""
    rows = _validate_grid(grid)
    height, width = len(rows), len(rows[0])
    r0 = _validate_int(from_row, "from_row", minimum=0, maximum=height - 1)
    c0 = _validate_int(from_col, "from_col", minimum=0, maximum=width - 1)
    r1 = _validate_int(to_row, "to_row", minimum=0, maximum=height - 1)
    c1 = _validate_int(to_col, "to_col", minimum=0, maximum=width - 1)
    cell = _validate_number(cell_size_m, "cell_size_m")
    if cell <= 0:
        raise ValidationError("cell_size_m deve ser positivo", field="cell_size_m")
    eye = rows[r0][c0] + _validate_number(observer_height_m, "observer_height_m")
    target = rows[r1][c1] + _validate_number(target_height_m, "target_height_m")
    cells = _grid_line_cells(r0, c0, r1, c1)
    total = len(cells) - 1
    blocker = None
    for i, (cr, cc) in enumerate(cells[1:-1], start=1):
        frac = i / total if total else 1.0
        line_h = eye + frac * (target - eye)
        if rows[cr][cc] > line_h:
            blocker = {"row": cr, "col": cc, "elevation_m": rows[cr][cc],
                       "excess_m": round(rows[cr][cc] - line_h, 2)}
            break
    distance_m = math.hypot(r1 - r0, c1 - c0) * cell
    return {
        "source": "offline", "ok": True,
        "from": [r0, c0], "to": [r1, c1],
        "line_of_sight": blocker is None,
        "blocker": blocker,
        "distance_m": round(distance_m, 2),
    }


def geoint_copernicus_dem_url(lat: Any, lon: Any) -> dict[str, Any]:
    """Monta URL do tile Copernicus DEM GLO-30 que cobre a coordenada."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    tile_lat = math.floor(lat_f)
    tile_lon = math.floor(lon_f)
    lat_code = f"{'N' if tile_lat >= 0 else 'S'}{abs(tile_lat):02d}"
    lon_code = f"{'E' if tile_lon >= 0 else 'W'}{abs(tile_lon):03d}"
    tile = f"Copernicus_DSM_COG_10_{lat_code}_00_{lon_code}_00_DEM"
    url = (
        f"https://copernicus-dem-30m.s3.amazonaws.com/{tile}/{tile}.tif"
    )
    return {
        "source": "copernicus_dem", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "tile": tile, "download_url": url,
    }


def geoint_dem_tile_index(lat: Any, lon: Any, *, dataset: Any = "srtm") -> dict[str, Any]:
    """Calcula qual tile DEM (SRTM/Copernicus) cobre a coordenada (offline)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    dataset_s = _validate_text(dataset, "dataset", max_len=20).lower()
    if dataset_s not in ("srtm", "copernicus"):
        raise ValidationError("dataset deve ser 'srtm' ou 'copernicus'", field="dataset")
    if dataset_s == "srtm":
        tile_lat = math.floor(lat_f)
        tile_lon = math.floor(lon_f)
        tile = (
            f"{'N' if tile_lat >= 0 else 'S'}{abs(tile_lat):02d}"
            f"{'E' if tile_lon >= 0 else 'W'}{abs(tile_lon):03d}"
        )
        return {
            "source": "offline", "ok": True, "dataset": "srtm",
            "latitude": lat_f, "longitude": lon_f, "tile": tile,
            "file": f"{tile}.hgt",
            "bbox": [tile_lon, tile_lat, tile_lon + 1, tile_lat + 1],
        }
    built = geoint_copernicus_dem_url(lat_f, lon_f)
    return {
        "source": "offline", "ok": True, "dataset": "copernicus",
        "latitude": lat_f, "longitude": lon_f, "tile": built["tile"],
        "download_url": built["download_url"],
        "bbox": [math.floor(lon_f), math.floor(lat_f),
                 math.floor(lon_f) + 1, math.floor(lat_f) + 1],
    }


def geoint_bathymetry_etopo1(lat: Any, lon: Any) -> dict[str, Any]:
    """Profundidade do oceano / elevação global via ETOPO1 (inclui batimetria)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    found = geoint_elevation_opentopodata(lat_f, lon_f, dataset="etopo1")
    if not found.get("ok"):
        return found
    elevation = found.get("elevation_m")
    return {
        "source": "opentopodata", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "dataset": "etopo1",
        "elevation_m": elevation,
        "depth_m": -elevation if isinstance(elevation, (int, float)) and elevation < 0 else 0.0,
        "is_ocean": isinstance(elevation, (int, float)) and elevation < 0,
    }


# ---------------------------------------------------------------------------
# Rotas — OSRM e Valhalla
# ---------------------------------------------------------------------------

_OSRM_PROFILES = {"car": "driving", "bike": "bike", "foot": "foot"}
_VALHALLA_COSTINGS = {"car": "auto", "bike": "bicycle", "foot": "pedestrian"}


def _osrm_coords(points: Any) -> str:
    """Valida uma lista de pontos e devolve a string lon,lat;lon,lat do OSRM."""
    if not isinstance(points, (list, tuple)) or len(points) < 2:
        raise ValidationError("points deve ter ao menos 2 pontos [lat, lon]", field="points")
    parts: list[str] = []
    for point in points:
        if not isinstance(point, (list, tuple)) or len(point) != 2:
            raise ValidationError("cada ponto deve ser [lat, lon]", field="points")
        lat_f, lon_f = _validate_lat_lon(point[0], point[1])
        parts.append(f"{lon_f:.6f},{lat_f:.6f}")
    return ";".join(parts)


def _osrm_profile(profile: Any) -> str:
    """Valida o perfil OSRM (car, bike, foot)."""
    key = _validate_text(profile, "profile", max_len=10).lower()
    if key not in _OSRM_PROFILES:
        raise ValidationError("profile deve ser 'car', 'bike' ou 'foot'", field="profile")
    return _OSRM_PROFILES[key]


def _osrm_route_summary(route: dict[str, Any]) -> dict[str, Any]:
    """Resume uma rota OSRM (distância, duração, geometria, passos)."""
    legs = route.get("legs") if isinstance(route.get("legs"), list) else []
    steps: list[dict[str, Any]] = []
    for leg in legs:
        if not isinstance(leg, dict):
            continue
        for step in leg.get("steps") or []:
            if not isinstance(step, dict):
                continue
            maneuver = step.get("maneuver") if isinstance(step.get("maneuver"), dict) else {}
            steps.append({
                "instruction": maneuver.get("instruction"),
                "type": maneuver.get("type"),
                "modifier": maneuver.get("modifier"),
                "distance_m": step.get("distance"),
                "duration_s": step.get("duration"),
                "name": step.get("name"),
            })
    return {
        "distance_m": route.get("distance"),
        "duration_s": route.get("duration"),
        "geometry": route.get("geometry"),
        "legs": len(legs),
        "steps": steps,
    }


def geoint_route_osrm(points: Any, *, profile: Any = "car") -> dict[str, Any]:
    """Rota entre pontos via OSRM (carro, bicicleta, a pé)."""
    coords = _osrm_coords(points)
    service = _osrm_profile(profile)
    params = urlencode({"overview": "full", "geometries": "geojson", "steps": "true"})
    payload = _fetch_json(
        "osrm", f"{OSRM_URL}/route/v1/{service}/{coords}?{params}", OSRM_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("osrm", "o OSRM retornou uma resposta inválida")
    if payload.get("code") != "Ok":
        return _fail("osrm", f"o OSRM não encontrou rota: {payload.get('code')}")
    routes = payload.get("routes") if isinstance(payload.get("routes"), list) else []
    if not routes:
        return _fail("osrm", "o OSRM não devolveu rotas")
    summary = _osrm_route_summary(routes[0])
    summary.update({"source": "osrm", "ok": True, "profile": profile})
    return summary


def geoint_route_osrm_alternatives(
    point_a: Any, point_b: Any, *, profile: Any = "car"
) -> dict[str, Any]:
    """Rotas alternativas entre dois pontos via OSRM."""
    coords = _osrm_coords([point_a, point_b])
    service = _osrm_profile(profile)
    params = urlencode({
        "overview": "full", "geometries": "geojson",
        "alternatives": "true", "steps": "false",
    })
    payload = _fetch_json(
        "osrm", f"{OSRM_URL}/route/v1/{service}/{coords}?{params}", OSRM_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("osrm", "o OSRM retornou uma resposta inválida")
    if payload.get("code") != "Ok":
        return _fail("osrm", f"o OSRM não encontrou rota: {payload.get('code')}")
    routes = payload.get("routes") if isinstance(payload.get("routes"), list) else []
    return {
        "source": "osrm", "ok": True, "profile": profile,
        "alternative_count": len(routes),
        "routes": [_osrm_route_summary(r) for r in routes if isinstance(r, dict)],
    }


def geoint_distance_matrix_osrm(points: Any, *, profile: Any = "car") -> dict[str, Any]:
    """Matriz de distâncias/tempos entre vários pontos (API Table)."""
    coords = _osrm_coords(points)
    service = _osrm_profile(profile)
    params = urlencode({"annotations": "distance,duration"})
    payload = _fetch_json(
        "osrm", f"{OSRM_URL}/table/v1/{service}/{coords}?{params}", OSRM_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("osrm", "o OSRM retornou uma resposta inválida")
    if payload.get("code") != "Ok":
        return _fail("osrm", f"o OSRM não calculou a matriz: {payload.get('code')}")
    return {
        "source": "osrm", "ok": True, "profile": profile,
        "points": len(points),
        "durations_s": payload.get("durations"),
        "distances_m": payload.get("distances"),
    }


def geoint_nearest_road_osrm(lat: Any, lon: Any, *, profile: Any = "car") -> dict[str, Any]:
    """Encaixa coordenada na via mais próxima (snap-to-road)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    service = _osrm_profile(profile)
    params = urlencode({"number": "1"})
    payload = _fetch_json(
        "osrm",
        f"{OSRM_URL}/nearest/v1/{service}/{lon_f:.6f},{lat_f:.6f}?{params}",
        OSRM_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("osrm", "o OSRM retornou uma resposta inválida")
    if payload.get("code") != "Ok":
        return _fail("osrm", f"o OSRM não encontrou via: {payload.get('code')}")
    waypoints = payload.get("waypoints") if isinstance(payload.get("waypoints"), list) else []
    first = waypoints[0] if waypoints and isinstance(waypoints[0], dict) else {}
    location = first.get("location") if isinstance(first.get("location"), list) else []
    return {
        "source": "osrm", "ok": True, "profile": profile,
        "latitude": lat_f, "longitude": lon_f,
        "snapped_latitude": location[1] if len(location) > 1 else None,
        "snapped_longitude": location[0] if len(location) > 0 else None,
        "distance_m": first.get("distance"),
        "name": first.get("name"),
    }


def geoint_match_track_osrm(points: Any, *, profile: Any = "car") -> dict[str, Any]:
    """Map matching: cola um track GPS na malha viária."""
    coords = _osrm_coords(points)
    service = _osrm_profile(profile)
    params = urlencode({
        "overview": "full", "geometries": "geojson",
        "radiuses": ";".join(["25"] * len(points)),
    })
    payload = _fetch_json(
        "osrm", f"{OSRM_URL}/match/v1/{service}/{coords}?{params}", OSRM_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("osrm", "o OSRM retornou uma resposta inválida")
    if payload.get("code") != "Ok":
        return _fail("osrm", f"o OSRM não casou o track: {payload.get('code')}")
    matchings = payload.get("matchings") if isinstance(payload.get("matchings"), list) else []
    tracepoints = payload.get("tracepoints") if isinstance(payload.get("tracepoints"), list) else []
    return {
        "source": "osrm", "ok": True, "profile": profile,
        "input_points": len(points),
        "matched_points": sum(1 for t in tracepoints if t is not None),
        "matchings": [_osrm_route_summary(m) for m in matchings if isinstance(m, dict)],
    }


def geoint_trip_route_osrm(points: Any, *, profile: Any = "car") -> dict[str, Any]:
    """Ordem otimizada de paradas (caixeiro-viajante) via OSRM Trip."""
    coords = _osrm_coords(points)
    service = _osrm_profile(profile)
    params = urlencode({
        "overview": "full", "geometries": "geojson",
        "source": "first", "destination": "last", "roundtrip": "false",
    })
    payload = _fetch_json(
        "osrm", f"{OSRM_URL}/trip/v1/{service}/{coords}?{params}", OSRM_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("osrm", "o OSRM retornou uma resposta inválida")
    if payload.get("code") != "Ok":
        return _fail("osrm", f"o OSRM não otimizou a viagem: {payload.get('code')}")
    trips = payload.get("trips") if isinstance(payload.get("trips"), list) else []
    waypoints = payload.get("waypoints") if isinstance(payload.get("waypoints"), list) else []
    order: list[int] = []
    for wp in waypoints:
        if isinstance(wp, dict) and isinstance(wp.get("waypoint_index"), int):
            order.append(wp["waypoint_index"])
    return {
        "source": "osrm", "ok": True, "profile": profile,
        "stops": len(points), "visit_order": order,
        "trips": [_osrm_route_summary(t) for t in trips if isinstance(t, dict)],
    }


def _valhalla_costing(costing: Any) -> str:
    """Valida o modo Valhalla (car, bike, foot)."""
    key = _validate_text(costing, "costing", max_len=10).lower()
    if key not in _VALHALLA_COSTINGS:
        raise ValidationError("costing deve ser 'car', 'bike' ou 'foot'", field="costing")
    return _VALHALLA_COSTINGS[key]


def geoint_isochrone_valhalla(
    lat: Any, lon: Any, *, minutes: Any = 15, costing: Any = "car",
    contours: Any = 1,
) -> dict[str, Any]:
    """Polígono da área alcançável em X minutos/km (carro, bike, a pé)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    minutes_f = _validate_number(minutes, "minutes")
    if not 1.0 <= minutes_f <= 120.0:
        raise ValidationError("minutes deve estar entre 1 e 120", field="minutes")
    contours_i = _validate_int(contours, "contours", minimum=1, maximum=4)
    body = json.dumps({
        "locations": [{"lat": lat_f, "lon": lon_f}],
        "costing": _valhalla_costing(costing),
        "contours": [
            {"time": minutes_f * (i + 1) / contours_i, "color": "ff0000"}
            for i in range(contours_i)
        ],
        "polygons": True,
    }).encode("utf-8")
    payload = _fetch_json(
        "valhalla", f"{VALHALLA_URL}/isochrone", VALHALLA_HOSTS,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("valhalla", "o Valhalla retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    return {
        "source": "valhalla", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "minutes": minutes_f, "costing": costing,
        "contour_count": len(features),
        "features": features,
    }


def geoint_route_valhalla(
    points: Any, *, costing: Any = "car", avoid_tolls: Any = False
) -> dict[str, Any]:
    """Rota via Valhalla com opções de custo (evitar pedágio, etc.)."""
    if not isinstance(points, (list, tuple)) or len(points) < 2:
        raise ValidationError("points deve ter ao menos 2 pontos [lat, lon]", field="points")
    locations: list[dict[str, float]] = []
    for point in points:
        if not isinstance(point, (list, tuple)) or len(point) != 2:
            raise ValidationError("cada ponto deve ser [lat, lon]", field="points")
        lat_f, lon_f = _validate_lat_lon(point[0], point[1])
        locations.append({"lat": lat_f, "lon": lon_f})
    costing_s = _valhalla_costing(costing)
    options: dict[str, Any] = {}
    if avoid_tolls:
        options["toll_booth_penalty"] = 100000
    body = json.dumps({
        "locations": locations,
        "costing": costing_s,
        "costing_options": {costing_s: options} if options else {},
        "units": "kilometers",
    }).encode("utf-8")
    payload = _fetch_json(
        "valhalla", f"{VALHALLA_URL}/route", VALHALLA_HOSTS,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("valhalla", "o Valhalla retornou uma resposta inválida")
    trip = payload.get("trip") if isinstance(payload.get("trip"), dict) else {}
    summary = trip.get("summary") if isinstance(trip.get("summary"), dict) else {}
    legs = trip.get("legs") if isinstance(trip.get("legs"), list) else []
    return {
        "source": "valhalla", "ok": True, "costing": costing,
        "avoid_tolls": bool(avoid_tolls),
        "distance_km": summary.get("length"),
        "duration_s": summary.get("time"),
        "legs": len(legs),
        "shape": trip.get("shape"),
        "status": payload.get("status"),
    }


# ---------------------------------------------------------------------------
# Overpass API — feições do OpenStreetMap
# ---------------------------------------------------------------------------

def _overpass_query(source: str, query: str) -> Any | dict[str, Any]:
    """Executa uma consulta Overpass QL e devolve o JSON (ou erro)."""
    body = query.encode("utf-8")
    return _fetch_json(
        source, OVERPASS_URL, OVERPASS_HOSTS, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=b"data=" + body, timeout=30.0,
    )


def _overpass_elements(payload: Any) -> list[dict[str, Any]]:
    """Normaliza os elementos de uma resposta Overpass."""
    if not isinstance(payload, dict):
        return []
    elements = payload.get("elements") if isinstance(payload.get("elements"), list) else []
    items: list[dict[str, Any]] = []
    for element in elements:
        if not isinstance(element, dict):
            continue
        tags = element.get("tags") if isinstance(element.get("tags"), dict) else {}
        items.append({
            "type": element.get("type"),
            "id": element.get("id"),
            "lat": element.get("lat"),
            "lon": element.get("lon"),
            "tags": tags,
            "name": tags.get("name"),
        })
    return items


def _overpass_ok(source: str, payload: Any, **extra: Any) -> dict[str, Any]:
    """Monta o retorno padrão de uma consulta Overpass."""
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail(source, "a Overpass retornou uma resposta inválida")
    items = _overpass_elements(payload)
    result: dict[str, Any] = {
        "source": source, "ok": True,
        "element_count": len(items), "elements": items,
    }
    result.update(extra)
    return result


def geoint_admin_boundary_overpass(place: Any, *, admin_level: Any = None) -> dict[str, Any]:
    """Busca o limite administrativo de um lugar via Overpass (relação boundary)."""
    name = _validate_text(place, "place", max_len=200)
    level_filter = ""
    if admin_level is not None:
        level_i = _validate_int(admin_level, "admin_level", minimum=1, maximum=11)
        level_filter = f'["admin_level"="{level_i}"]'
    query = (
        "[out:json][timeout:25];"
        f'relation["boundary"="administrative"]{level_filter}["name"="{name}"];'
        "out tags bb;"
    )
    payload = _overpass_query("overpass", query)
    return _overpass_ok("overpass", payload, place=name)


def _overpass_bbox_query(
    source: str, bbox: Any, key: str, values: str, *, limit: Any = 50,
    extra_filter: str = "",
) -> dict[str, Any]:
    """Consulta genérica Overpass por chave/valor dentro de uma bbox."""
    west, south, east, north = _validate_bbox(bbox)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=500)
    bbox_s = f"{south:.6f},{west:.6f},{north:.6f},{east:.6f}"
    query = (
        "[out:json][timeout:25];"
        f"(nwr[\"{key}\"~\"{values}\"]{extra_filter}({bbox_s}););"
        f"out center {limit_i};"
    )
    payload = _overpass_query(source, query)
    return _overpass_ok(source, payload, bbox=[west, south, east, north])


def geoint_overpass_buildings_in_bbox(bbox: Any, *, limit: Any = 50) -> dict[str, Any]:
    """Prédios (footprints) dentro de uma bbox."""
    return _overpass_bbox_query("overpass", bbox, "building", ".+", limit=limit)


def geoint_overpass_roads_in_bbox(
    bbox: Any, *, highway: Any = ".*", limit: Any = 100
) -> dict[str, Any]:
    """Vias dentro de uma bbox, por tipo."""
    pattern = _validate_text(highway, "highway", max_len=100)
    if not re.fullmatch(r"[A-Za-z0-9_.*+|()]+", pattern):
        raise ValidationError("highway inválido (regex simples)", field="highway")
    return _overpass_bbox_query("overpass", bbox, "highway", pattern, limit=limit)


def geoint_overpass_waterways_in_bbox(bbox: Any, *, limit: Any = 50) -> dict[str, Any]:
    """Rios, lagos e canais dentro de uma bbox."""
    return _overpass_bbox_query(
        "overpass", bbox, "waterway", "river|stream|canal", limit=limit
    )


def geoint_overpass_amenities_near(
    lat: Any, lon: Any, *, radius_m: Any = 1000, amenity: Any = ".*",
    limit: Any = 50,
) -> dict[str, Any]:
    """Comércios/serviços próximos (hospital, escola, delegacia, banco…)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_number(radius_m, "radius_m")
    if not 1.0 <= radius <= 50000.0:
        raise ValidationError("radius_m deve estar entre 1 e 50000", field="radius_m")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=500)
    pattern = _validate_text(amenity, "amenity", max_len=100)
    if not re.fullmatch(r"[A-Za-z0-9_.*+|()]+", pattern):
        raise ValidationError("amenity inválido (regex simples)", field="amenity")
    query = (
        "[out:json][timeout:25];"
        f'(nwr["amenity"~"{pattern}"](around:{radius:.0f},{lat_f:.6f},{lon_f:.6f}););'
        f"out center {limit_i};"
    )
    payload = _overpass_query("overpass", query)
    return _overpass_ok(
        "overpass", payload, latitude=lat_f, longitude=lon_f, radius_m=radius,
    )


def geoint_overpass_power_infrastructure(bbox: Any, *, limit: Any = 50) -> dict[str, Any]:
    """Infraestrutura de energia na área (subestações, linhas, torres)."""
    return _overpass_bbox_query(
        "overpass", bbox, "power", "substation|line|tower|plant|generator",
        limit=limit,
    )


def geoint_overpass_railways_in_bbox(bbox: Any, *, limit: Any = 50) -> dict[str, Any]:
    """Ferrovias e estações dentro de uma bbox."""
    return _overpass_bbox_query(
        "overpass", bbox, "railway", "rail|station|halt", limit=limit
    )


def geoint_overpass_airports_near(
    lat: Any, lon: Any, *, radius_m: Any = 50000, limit: Any = 20
) -> dict[str, Any]:
    """Aeroportos e aeródromos próximos."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_number(radius_m, "radius_m")
    if not 1.0 <= radius <= 500000.0:
        raise ValidationError("radius_m deve estar entre 1 e 500000", field="radius_m")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=500)
    query = (
        "[out:json][timeout:25];"
        f'(nwr["aeroway"~"aerodrome|helipad"](around:{radius:.0f},{lat_f:.6f},{lon_f:.6f}););'
        f"out center {limit_i};"
    )
    payload = _overpass_query("overpass", query)
    return _overpass_ok(
        "overpass", payload, latitude=lat_f, longitude=lon_f, radius_m=radius,
    )


def geoint_overpass_coastline_near(
    lat: Any, lon: Any, *, radius_m: Any = 50000, limit: Any = 50
) -> dict[str, Any]:
    """Trechos de linha de costa próximos do ponto."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_number(radius_m, "radius_m")
    if not 1.0 <= radius <= 500000.0:
        raise ValidationError("radius_m deve estar entre 1 e 500000", field="radius_m")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=500)
    query = (
        "[out:json][timeout:25];"
        f'(way["natural"="coastline"](around:{radius:.0f},{lat_f:.6f},{lon_f:.6f}););'
        f"out center {limit_i};"
    )
    payload = _overpass_query("overpass", query)
    return _overpass_ok(
        "overpass", payload, latitude=lat_f, longitude=lon_f, radius_m=radius,
    )


def geoint_overpass_historic_sites_near(
    lat: Any, lon: Any, *, radius_m: Any = 5000, limit: Any = 50
) -> dict[str, Any]:
    """Sítios históricos/monumentos próximos."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_number(radius_m, "radius_m")
    if not 1.0 <= radius <= 50000.0:
        raise ValidationError("radius_m deve estar entre 1 e 50000", field="radius_m")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=500)
    query = (
        "[out:json][timeout:25];"
        f'(nwr["historic"](around:{radius:.0f},{lat_f:.6f},{lon_f:.6f}););'
        f"out center {limit_i};"
    )
    payload = _overpass_query("overpass", query)
    return _overpass_ok(
        "overpass", payload, latitude=lat_f, longitude=lon_f, radius_m=radius,
    )


def geoint_overpass_change_since(
    bbox: Any, since: Any, until: Any | None = None
) -> dict[str, Any]:
    """O que mudou na área entre duas datas (augmented diff)."""
    west, south, east, north = _validate_bbox(bbox)
    since_d = _validate_date(since, "since")
    until_d = _validate_date(until, "until") if until is not None else date.today()
    if since_d > until_d:
        raise ValidationError("since deve ser anterior a until", field="since")
    params = urlencode({
        "from": since_d.isoformat() + "T00:00:00Z",
        "to": until_d.isoformat() + "T23:59:59Z",
        "bbox": f"{west:.6f},{south:.6f},{east:.6f},{north:.6f}",
    })
    payload = _fetch_json(
        "overpass", f"{OVERPASS_DIFF_URL}?{params}", OVERPASS_HOSTS, timeout=60.0
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("overpass", "a Overpass retornou uma resposta inválida")
    actions = payload.get("action") if isinstance(payload.get("action"), list) else []
    counts: dict[str, int] = {"create": 0, "modify": 0, "delete": 0}
    for action in actions:
        if isinstance(action, dict) and action.get("type") in counts:
            counts[action["type"]] += 1
    return {
        "source": "overpass", "ok": True, "bbox": [west, south, east, north],
        "since": since_d.isoformat(), "until": until_d.isoformat(),
        "action_count": len(actions), "counts": counts,
        "actions": actions[:100],
        "note": "Até 100 ações devolvidas; o diff completo pode ser maior.",
    }


# ---------------------------------------------------------------------------
# Matemática geoespacial offline
# ---------------------------------------------------------------------------

def _validate_ring(ring: Any, *, min_points: int = 3) -> list[tuple[float, float]]:
    """Valida um anel/polígono (lista de [lat, lon]) e devolve pares."""
    if not isinstance(ring, (list, tuple)) or len(ring) < min_points:
        raise ValidationError(
            f"o polígono precisa de ao menos {min_points} pontos", field="polygon"
        )
    points: list[tuple[float, float]] = []
    for point in ring:
        if not isinstance(point, (list, tuple)) or len(point) != 2:
            raise ValidationError("cada ponto deve ser [lat, lon]", field="polygon")
        points.append(_validate_lat_lon(point[0], point[1]))
    return points


def geoint_point_in_polygon(lat: Any, lon: Any, polygon: Any) -> dict[str, Any]:
    """Testa se um ponto está dentro de um polígono (ray casting)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    ring = _validate_ring(polygon)
    inside = False
    n = len(ring)
    for i in range(n):
        lat1, lon1 = ring[i]
        lat2, lon2 = ring[(i + 1) % n]
        if (lon1 > lon_f) != (lon2 > lon_f):
            xinters = (lon2 - lon1) * (lat_f - lat1) / (lat2 - lat1) + lon1 if lat2 != lat1 else lon1
            if lat_f < xinters:
                inside = not inside
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "inside": inside,
    }


def geoint_polygon_area(polygon: Any) -> dict[str, Any]:
    """Área de um polígono em km² (aprox. esférica)."""
    ring = _validate_ring(polygon)
    total = 0.0
    n = len(ring)
    for i in range(n):
        lat1, lon1 = ring[i]
        lat2, lon2 = ring[(i + 1) % n]
        total += math.radians(lon2 - lon1) * (
            2.0 + math.sin(math.radians(lat1)) + math.sin(math.radians(lat2))
        )
    area_km2 = abs(total) * _EARTH_RADIUS_KM ** 2 / 2.0
    return {
        "source": "offline", "ok": True, "vertices": n,
        "area_km2": round(area_km2, 4),
        "area_m2": round(area_km2 * 1_000_000, 2),
    }


def geoint_bbox_from_radius(lat: Any, lon: Any, radius_km: Any) -> dict[str, Any]:
    """Bbox ao redor de um ponto com raio em km."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km)
    dlat = math.degrees(radius / _EARTH_RADIUS_KM)
    cos_lat = math.cos(math.radians(lat_f))
    dlon = math.degrees(radius / _EARTH_RADIUS_KM) / cos_lat if abs(cos_lat) > 1e-9 else 180.0
    bbox = [
        max(-180.0, lon_f - dlon), max(-90.0, lat_f - dlat),
        min(180.0, lon_f + dlon), min(90.0, lat_f + dlat),
    ]
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius, "bbox": bbox,
    }


def geoint_bearing_between_points(
    lat1: Any, lon1: Any, lat2: Any, lon2: Any
) -> dict[str, Any]:
    """Rumo inicial entre dois pontos."""
    lat1_f, lon1_f = _validate_lat_lon(lat1, lon1)
    lat2_f, lon2_f = _validate_lat_lon(lat2, lon2)
    phi1, phi2 = math.radians(lat1_f), math.radians(lat2_f)
    dlambda = math.radians(lon2_f - lon1_f)
    y = math.sin(dlambda) * math.cos(phi2)
    x = (math.cos(phi1) * math.sin(phi2)
         - math.sin(phi1) * math.cos(phi2) * math.cos(dlambda))
    bearing = (math.degrees(math.atan2(y, x)) + 360.0) % 360.0
    directions = ["N", "NE", "E", "SE", "S", "SO", "O", "NO"]
    compass = directions[round(bearing / 45.0) % 8]
    return {
        "source": "offline", "ok": True,
        "from": [lat1_f, lon1_f], "to": [lat2_f, lon2_f],
        "bearing_deg": round(bearing, 2), "compass": compass,
        "distance_km": round(_haversine_km(lat1_f, lon1_f, lat2_f, lon2_f), 4),
    }


def geoint_destination_point(
    lat: Any, lon: Any, bearing_deg: Any, distance_km: Any
) -> dict[str, Any]:
    """Ponto de destino a partir de origem, rumo e distância."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    bearing = math.radians(_validate_number(bearing_deg, "bearing_deg"))
    distance = _validate_radius_km(distance_km)
    phi1 = math.radians(lat_f)
    lam1 = math.radians(lon_f)
    delta = distance / _EARTH_RADIUS_KM
    phi2 = math.asin(
        math.sin(phi1) * math.cos(delta)
        + math.cos(phi1) * math.sin(delta) * math.cos(bearing)
    )
    lam2 = lam1 + math.atan2(
        math.sin(bearing) * math.sin(delta) * math.cos(phi1),
        math.cos(delta) - math.sin(phi1) * math.sin(phi2),
    )
    return {
        "source": "offline", "ok": True,
        "from": [lat_f, lon_f],
        "bearing_deg": math.degrees(bearing) % 360.0,
        "distance_km": distance,
        "latitude": round(math.degrees(phi2), 6),
        "longitude": round((math.degrees(lam2) + 540.0) % 360.0 - 180.0, 6),
    }


def geoint_cross_track_distance(
    lat: Any, lon: Any, lat1: Any, lon1: Any, lat2: Any, lon2: Any
) -> dict[str, Any]:
    """Distância perpendicular de um ponto a uma rota (grande círculo)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    lat1_f, lon1_f = _validate_lat_lon(lat1, lon1)
    lat2_f, lon2_f = _validate_lat_lon(lat2, lon2)
    d13 = _haversine_km(lat1_f, lon1_f, lat_f, lon_f) / _EARTH_RADIUS_KM
    theta13 = math.radians(
        geoint_bearing_between_points(lat1_f, lon1_f, lat_f, lon_f)["bearing_deg"]
    )
    theta12 = math.radians(
        geoint_bearing_between_points(lat1_f, lon1_f, lat2_f, lon2_f)["bearing_deg"]
    )
    dxt = math.asin(math.sin(d13) * math.sin(theta13 - theta12)) * _EARTH_RADIUS_KM
    dat = math.acos(math.cos(d13) / math.cos(dxt / _EARTH_RADIUS_KM)) * _EARTH_RADIUS_KM
    return {
        "source": "offline", "ok": True,
        "point": [lat_f, lon_f], "route_start": [lat1_f, lon1_f],
        "route_end": [lat2_f, lon2_f],
        "cross_track_km": round(abs(dxt), 4),
        "side": "esquerda" if dxt < 0 else "direita",
        "along_track_km": round(dat, 4),
    }


def _validate_zoom(zoom: Any) -> int:
    """Valida um nível de zoom de slippy map (0 a 19)."""
    return _validate_int(zoom, "zoom", minimum=0, maximum=19)


def geoint_tile_xyz_from_latlon(lat: Any, lon: Any, zoom: Any) -> dict[str, Any]:
    """Tile de mapa (slippy map) de uma coordenada e zoom."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    z = _validate_zoom(zoom)
    lat_rad = math.radians(lat_f)
    n = 2.0 ** z
    x = int((lon_f + 180.0) / 360.0 * n)
    y = int(
        (1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * n
    )
    x = max(0, min(int(n) - 1, x))
    y = max(0, min(int(n) - 1, y))
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "z": z, "x": x, "y": y,
    }


def geoint_latlon_from_tile_xyz(x: Any, y: Any, zoom: Any) -> dict[str, Any]:
    """Coordenada do canto de um tile."""
    z = _validate_zoom(zoom)
    limit = 2 ** z
    x_i = _validate_int(x, "x", minimum=0, maximum=limit - 1)
    y_i = _validate_int(y, "y", minimum=0, maximum=limit - 1)
    n = 2.0 ** z
    lon = x_i / n * 360.0 - 180.0
    lat_rad = math.atan(math.sinh(math.pi * (1.0 - 2.0 * y_i / n)))
    return {
        "source": "offline", "ok": True, "z": z, "x": x_i, "y": y_i,
        "latitude": round(math.degrees(lat_rad), 6),
        "longitude": round(lon, 6),
    }


def geoint_tile_bbox(x: Any, y: Any, zoom: Any) -> dict[str, Any]:
    """Bbox coberta por um tile."""
    z = _validate_zoom(zoom)
    limit = 2 ** z
    x_i = _validate_int(x, "x", minimum=0, maximum=limit - 1)
    y_i = _validate_int(y, "y", minimum=0, maximum=limit - 1)
    nw = geoint_latlon_from_tile_xyz(x_i, y_i, z)
    n = 2.0 ** z
    se_lon = (x_i + 1) / n * 360.0 - 180.0
    se_lat_rad = math.atan(math.sinh(math.pi * (1.0 - 2.0 * (y_i + 1) / n)))
    return {
        "source": "offline", "ok": True, "z": z, "x": x_i, "y": y_i,
        "bbox": [nw["longitude"], round(math.degrees(se_lat_rad), 6),
                 round(se_lon, 6), nw["latitude"]],
    }


def geoint_tiles_covering_bbox(bbox: Any, zoom: Any) -> dict[str, Any]:
    """Todos os tiles que cobrem uma bbox num zoom."""
    west, south, east, north = _validate_bbox(bbox)
    z = _validate_zoom(zoom)
    top_left = geoint_tile_xyz_from_latlon(north, west, z)
    bottom_right = geoint_tile_xyz_from_latlon(south, east, z)
    tiles: list[dict[str, int]] = []
    for x in range(top_left["x"], bottom_right["x"] + 1):
        for y in range(top_left["y"], bottom_right["y"] + 1):
            tiles.append({"z": z, "x": x, "y": y})
    if len(tiles) > 10000:
        raise ValidationError(
            "bbox/zoom geraria mais de 10000 tiles; reduza a área ou o zoom",
            field="bbox",
        )
    return {
        "source": "offline", "ok": True, "bbox": [west, south, east, north],
        "z": z, "tile_count": len(tiles), "tiles": tiles,
    }


_GEOHASH_BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"


def _geohash_encode(lat: float, lon: float, precision: int) -> str:
    """Codifica lat/lon em geohash com a precisão pedida."""
    lat_range = [-90.0, 90.0]
    lon_range = [-180.0, 180.0]
    bits: list[int] = []
    even = True
    while len(bits) < precision * 5:
        if even:
            mid = sum(lon_range) / 2.0
            if lon >= mid:
                bits.append(1)
                lon_range[0] = mid
            else:
                bits.append(0)
                lon_range[1] = mid
        else:
            mid = sum(lat_range) / 2.0
            if lat >= mid:
                bits.append(1)
                lat_range[0] = mid
            else:
                bits.append(0)
                lat_range[1] = mid
        even = not even
    out = []
    for i in range(0, len(bits), 5):
        value = 0
        for bit in bits[i:i + 5]:
            value = (value << 1) | bit
        out.append(_GEOHASH_BASE32[value])
    return "".join(out)


def _geohash_decode(geohash: str) -> tuple[float, float, float, float]:
    """Decodifica um geohash em (lat, lon, erro_lat, erro_lon)."""
    lat_range = [-90.0, 90.0]
    lon_range = [-180.0, 180.0]
    even = True
    for char in geohash:
        value = _GEOHASH_BASE32.index(char)
        for mask in (16, 8, 4, 2, 1):
            if even:
                mid = sum(lon_range) / 2.0
                if value & mask:
                    lon_range[0] = mid
                else:
                    lon_range[1] = mid
            else:
                mid = sum(lat_range) / 2.0
                if value & mask:
                    lat_range[0] = mid
                else:
                    lat_range[1] = mid
            even = not even
    lat = sum(lat_range) / 2.0
    lon = sum(lon_range) / 2.0
    return lat, lon, (lat_range[1] - lat_range[0]) / 2.0, (lon_range[1] - lon_range[0]) / 2.0


def _validate_geohash(value: Any) -> str:
    """Valida um geohash."""
    text = _validate_text(value, "geohash", max_len=12).lower()
    if not text or any(c not in _GEOHASH_BASE32 for c in text):
        raise ValidationError("geohash inválido", field="geohash")
    return text


def geoint_geohash_neighbors(geohash: Any) -> dict[str, Any]:
    """Os 8 vizinhos de um geohash."""
    code = _validate_geohash(geohash)
    lat, lon, err_lat, err_lon = _geohash_decode(code)
    precision = len(code)
    neighbors: dict[str, str] = {}
    for name, dlat, dlon in (
        ("n", 2 * err_lat, 0.0), ("s", -2 * err_lat, 0.0),
        ("e", 0.0, 2 * err_lon), ("w", 0.0, -2 * err_lon),
        ("ne", 2 * err_lat, 2 * err_lon), ("nw", 2 * err_lat, -2 * err_lon),
        ("se", -2 * err_lat, 2 * err_lon), ("sw", -2 * err_lat, -2 * err_lon),
    ):
        nlat = max(-90.0, min(90.0, lat + dlat))
        nlon = (lon + dlon + 540.0) % 360.0 - 180.0
        neighbors[name] = _geohash_encode(nlat, nlon, precision)
    return {
        "source": "offline", "ok": True, "geohash": code,
        "center": [round(lat, 6), round(lon, 6)],
        "neighbors": neighbors,
    }


# Plus Code (Open Location Code) — algoritmo público, só stdlib.
_OLC_ALPHABET = "23456789CFGHJMPQRVWX"
_OLC_SEPARATOR = "+"
_OLC_SEPARATOR_POSITION = 8
_OLC_ENCODING_BASE = 20
_OLC_PAIR_CODE_LENGTH = 10
_OLC_GRID_ROWS = 5
_OLC_GRID_COLS = 4


def geoint_pluscode_encode(lat: Any, lon: Any, *, code_length: Any = 10) -> dict[str, Any]:
    """Codifica coordenada em Plus Code (Open Location Code)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    length = _validate_int(code_length, "code_length", minimum=2, maximum=15)
    if length in (1, 3, 5, 7, 9):
        raise ValidationError("code_length deve ser par para o código de pares", field="code_length")
    # Aritmética inteira (escala 10^7), como a implementação de referência,
    # para evitar erro de ponto flutuante no último dígito.
    lat_val = round((min(90.0, max(-90.0, lat_f)) + 90.0) * 10_000_000)
    lon_val = round(((lon_f + 180.0) % 360.0) * 10_000_000)
    place = 200_000_000
    code = ""
    digits = min(length, _OLC_PAIR_CODE_LENGTH)
    for i in range(0, digits, 2):
        lat_digit = lat_val // place
        lat_val -= lat_digit * place
        lon_digit = lon_val // place
        lon_val -= lon_digit * place
        code += _OLC_ALPHABET[lat_digit] + _OLC_ALPHABET[lon_digit]
        if len(code) == _OLC_SEPARATOR_POSITION:
            code += _OLC_SEPARATOR
        place //= _OLC_ENCODING_BASE
    while len(code.replace(_OLC_SEPARATOR, "")) < _OLC_SEPARATOR_POSITION:
        code += "0"
    if _OLC_SEPARATOR not in code:
        code = code[:_OLC_SEPARATOR_POSITION] + _OLC_SEPARATOR + code[_OLC_SEPARATOR_POSITION:]
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "plus_code": code,
    }


def geoint_pluscode_decode(plus_code: Any) -> dict[str, Any]:
    """Decodifica Plus Code para área."""
    text = _validate_text(plus_code, "plus_code", max_len=20).upper().replace(" ", "")
    if _OLC_SEPARATOR not in text:
        raise ValidationError("plus_code deve conter '+'", field="plus_code")
    code = text.replace(_OLC_SEPARATOR, "")
    if len(code) > _OLC_PAIR_CODE_LENGTH or len(code) % 2 != 0:
        raise ValidationError("plus_code inválido (só códigos de pares)", field="plus_code")
    if any(c not in _OLC_ALPHABET for c in code):
        raise ValidationError("plus_code contém caracteres inválidos", field="plus_code")
    lat_acc = 0
    lon_acc = 0
    place = 200_000_000
    cell = place
    for i in range(0, len(code), 2):
        lat_digit = _OLC_ALPHABET.index(code[i])
        lon_digit = _OLC_ALPHABET.index(code[i + 1])
        lat_acc += lat_digit * place
        lon_acc += lon_digit * place
        cell = place
        place //= _OLC_ENCODING_BASE
    lat_lo = lat_acc - 900_000_000
    lon_lo = lon_acc - 1_800_000_000
    lat_hi = lat_lo + cell
    lon_hi = lon_lo + cell
    return {
        "source": "offline", "ok": True, "plus_code": text,
        "latitude": round((lat_lo + lat_hi) / 2.0 / 10_000_000, 6),
        "longitude": round((lon_lo + lon_hi) / 2.0 / 10_000_000, 6),
        "bbox": [round(lon_lo / 10_000_000, 6), round(lat_lo / 10_000_000, 6),
                 round(lon_hi / 10_000_000, 6), round(lat_hi / 10_000_000, 6)],
        "code_length": len(code),
    }


def geoint_maidenhead_encode(lat: Any, lon: Any, *, precision: Any = 6) -> dict[str, Any]:
    """Codifica coordenada em Maidenhead Locator (rádio)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    prec = _validate_int(precision, "precision", minimum=2, maximum=8)
    if prec % 2 != 0:
        raise ValidationError("precision deve ser par (2, 4, 6 ou 8)", field="precision")
    lon_adj = lon_f + 180.0
    lat_adj = lat_f + 90.0
    locator = ""
    locator += chr(ord("A") + int(lon_adj // 20))
    locator += chr(ord("A") + int(lat_adj // 10))
    locator += str(int((lon_adj % 20) // 2))
    locator += str(int(lat_adj % 10))
    if prec >= 6:
        locator += chr(ord("a") + int((lon_adj % 2) // (2.0 / 24.0)))
        locator += chr(ord("a") + int((lat_adj % 1) // (1.0 / 24.0)))
    if prec >= 8:
        locator += str(int(((lon_adj % 2) % (2.0 / 24.0)) // (2.0 / 240.0)))
        locator += str(int(((lat_adj % 1) % (1.0 / 24.0)) // (1.0 / 240.0)))
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "maidenhead": locator,
    }


def geoint_maidenhead_decode(locator: Any) -> dict[str, Any]:
    """Decodifica Maidenhead Locator."""
    text = _validate_text(locator, "locator", max_len=8)
    if not re.fullmatch(r"[A-Ra-r]{2}[0-9]{2}([a-x]{2}([0-9]{2})?)?", text):
        raise ValidationError("locator Maidenhead inválido", field="locator")
    text = text.upper()
    lon = (ord(text[0]) - ord("A")) * 20.0 - 180.0
    lat = (ord(text[1]) - ord("A")) * 10.0 - 90.0
    lon += int(text[2]) * 2.0
    lat += int(text[3]) * 1.0
    lon_size, lat_size = 2.0, 1.0
    if len(text) >= 6:
        lon += (ord(text[4].lower()) - ord("a")) * (2.0 / 24.0)
        lat += (ord(text[5].lower()) - ord("a")) * (1.0 / 24.0)
        lon_size, lat_size = 2.0 / 24.0, 1.0 / 24.0
    if len(text) >= 8:
        lon += int(text[6]) * (2.0 / 240.0)
        lat += int(text[7]) * (1.0 / 240.0)
        lon_size, lat_size = 2.0 / 240.0, 1.0 / 240.0
    center_lat = lat + lat_size / 2.0
    center_lon = lon + lon_size / 2.0
    return {
        "source": "offline", "ok": True, "maidenhead": text,
        "latitude": round(center_lat, 6), "longitude": round(center_lon, 6),
        "bbox": [round(lon, 6), round(lat, 6),
                 round(lon + lon_size, 6), round(lat + lat_size, 6)],
    }


# UTM / MGRS — fórmulas padrão (só stdlib).
_UTM_K0 = 0.9996
_UTM_A = 6378137.0
_UTM_E2 = 0.00669438
_MGRS_BAND_LETTERS = "CDEFGHJKLMNPQRSTUVWX"
_MGRS_E100K = "ABCDEFGH"
_MGRS_N100K = "FGHJKLMNPQRSTUVABCDE"


def _utm_forward(lat: float, lon: float) -> tuple[int, float, float]:
    """lat/lon -> (zona, easting, northing) UTM (WGS84)."""
    zone = int((lon + 180.0) / 6.0) + 1
    lon0 = math.radians((zone - 1) * 6 - 180 + 3)
    phi = math.radians(lat)
    lam = math.radians(lon) - lon0
    ep2 = _UTM_E2 / (1.0 - _UTM_E2)
    n = _UTM_A / math.sqrt(1.0 - _UTM_E2 * math.sin(phi) ** 2)
    t = math.tan(phi) ** 2
    c = ep2 * math.cos(phi) ** 2
    a = math.cos(phi) * lam
    m = _UTM_A * (
        (1 - _UTM_E2 / 4 - 3 * _UTM_E2 ** 2 / 64 - 5 * _UTM_E2 ** 3 / 256) * phi
        - (3 * _UTM_E2 / 8 + 3 * _UTM_E2 ** 2 / 32 + 45 * _UTM_E2 ** 3 / 1024) * math.sin(2 * phi)
        + (15 * _UTM_E2 ** 2 / 256 + 45 * _UTM_E2 ** 3 / 1024) * math.sin(4 * phi)
        - (35 * _UTM_E2 ** 3 / 3072) * math.sin(6 * phi)
    )
    easting = _UTM_K0 * n * (
        a + (1 - t + c) * a ** 3 / 6.0
        + (5 - 18 * t + t ** 2 + 72 * c - 58 * ep2) * a ** 5 / 120.0
    ) + 500000.0
    northing = _UTM_K0 * (
        m + n * math.tan(phi) * (
            a ** 2 / 2.0
            + (5 - t + 9 * c + 4 * c ** 2) * a ** 4 / 24.0
            + (61 - 58 * t + t ** 2 + 600 * c - 330 * ep2) * a ** 6 / 720.0
        )
    )
    if lat < 0:
        northing += 10000000.0
    return zone, easting, northing


def _utm_inverse(zone: int, easting: float, northing: float, northern: bool) -> tuple[float, float]:
    """UTM -> lat/lon (WGS84)."""
    x = easting - 500000.0
    y = northing if northern else northing - 10000000.0
    lon0 = math.radians((zone - 1) * 6 - 180 + 3)
    m = y / _UTM_K0
    mu = m / (_UTM_A * (1 - _UTM_E2 / 4 - 3 * _UTM_E2 ** 2 / 64 - 5 * _UTM_E2 ** 3 / 256))
    e1 = (1 - math.sqrt(1 - _UTM_E2)) / (1 + math.sqrt(1 - _UTM_E2))
    phi1 = (
        mu + (3 * e1 / 2 - 27 * e1 ** 3 / 32) * math.sin(2 * mu)
        + (21 * e1 ** 2 / 16 - 55 * e1 ** 4 / 32) * math.sin(4 * mu)
        + (151 * e1 ** 3 / 96) * math.sin(6 * mu)
        + (1097 * e1 ** 4 / 512) * math.sin(8 * mu)
    )
    ep2 = _UTM_E2 / (1.0 - _UTM_E2)
    n1 = _UTM_A / math.sqrt(1.0 - _UTM_E2 * math.sin(phi1) ** 2)
    t1 = math.tan(phi1) ** 2
    c1 = ep2 * math.cos(phi1) ** 2
    r1 = _UTM_A * (1 - _UTM_E2) / (1 - _UTM_E2 * math.sin(phi1) ** 2) ** 1.5
    d = x / (n1 * _UTM_K0)
    lat = phi1 - (n1 * math.tan(phi1) / r1) * (
        d ** 2 / 2.0
        - (5 + 3 * t1 + 10 * c1 - 4 * c1 ** 2 - 9 * ep2) * d ** 4 / 24.0
        + (61 + 90 * t1 + 298 * c1 + 45 * t1 ** 2 - 252 * ep2 - 3 * c1 ** 2) * d ** 6 / 720.0
    )
    lon = lon0 + (
        d - (1 + 2 * t1 + c1) * d ** 3 / 6.0
        + (5 - 2 * c1 + 28 * t1 - 3 * c1 ** 2 + 8 * ep2 + 24 * t1 ** 2) * d ** 5 / 120.0
    ) / math.cos(phi1)
    return math.degrees(lat), math.degrees(lon)


def geoint_mgrs_encode(lat: Any, lon: Any, *, precision: Any = 5) -> dict[str, Any]:
    """Codifica coordenada em MGRS (grade militar)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    if not -80.0 <= lat_f <= 84.0:
        raise ValidationError("MGRS só cobre latitudes de -80 a 84", field="lat")
    prec = _validate_int(precision, "precision", minimum=0, maximum=5)
    zone, easting, northing = _utm_forward(lat_f, lon_f)
    band = _MGRS_BAND_LETTERS[int((lat_f + 80.0) // 8)]
    set_index = (zone - 1) % 3
    e100k = _MGRS_E100K[(int(easting // 100000) - 1 + set_index * 8) % 8]
    n100k_index = (int(northing // 100000) + (set_index * 5 if set_index % 2 == 0 else 0)) % 20
    n100k = _MGRS_N100K[n100k_index]
    e_part = str(int(easting % 100000)).zfill(5)[:prec]
    n_part = str(int(northing % 100000)).zfill(5)[:prec]
    mgrs = f"{zone:02d}{band}{e100k}{n100k}{e_part}{n_part}"
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "mgrs": mgrs, "utm_zone": zone,
        "precision": prec,
    }


def geoint_mgrs_decode(mgrs: Any) -> dict[str, Any]:
    """Decodifica MGRS para coordenada."""
    text = _validate_text(mgrs, "mgrs", max_len=20).upper().replace(" ", "")
    match = re.fullmatch(r"(\d{1,2})([C-X])([A-Z]{2})(\d*)", text)
    if not match:
        raise ValidationError("MGRS inválido", field="mgrs")
    zone = int(match.group(1))
    band = match.group(2)
    digits = match.group(4)
    if len(digits) % 2 != 0:
        raise ValidationError("MGRS inválido (dígitos ímpares)", field="mgrs")
    if not 1 <= zone <= 60:
        raise ValidationError("zona UTM deve estar entre 1 e 60", field="zone")
    set_index = (zone - 1) % 3
    e100k_letter, n100k_letter = match.group(3)
    e100k_index = (_MGRS_E100K.index(e100k_letter) - set_index * 8) % 8 + 1
    n100k_index = _MGRS_N100K.index(n100k_letter)
    easting = e100k_index * 100000
    northing = n100k_index * 100000
    # Ajusta o northing para a faixa de latitude da banda.
    band_min_lat = -80.0 + _MGRS_BAND_LETTERS.index(band) * 8.0
    while True:
        _, _, band_northing = _utm_forward(band_min_lat, (zone - 1) * 6 - 180 + 3)
        if northing >= band_northing - 100000:
            break
        northing += 2000000
        if northing > 20000000:
            break
    half = len(digits) // 2
    if half:
        easting += int(digits[:half]) * 10 ** (5 - half)
        northing += int(digits[half:]) * 10 ** (5 - half)
    lat, lon = _utm_inverse(zone, easting, northing, band >= "N")
    return {
        "source": "offline", "ok": True, "mgrs": text,
        "utm_zone": zone, "band": band,
        "latitude": round(lat, 6), "longitude": round(lon, 6),
        "precision_m": 10 ** (5 - half) if half else 100000,
    }


def geoint_wgs84_to_web_mercator(lat: Any, lon: Any) -> dict[str, Any]:
    """Converte lat/lon para Web Mercator (EPSG:3857)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    x = _UTM_A * math.radians(lon_f)
    y = _UTM_A * math.log(math.tan(math.pi / 4.0 + math.radians(lat_f) / 2.0))
    return {
        "source": "offline", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "x_m": round(x, 2), "y_m": round(y, 2),
    }


def geoint_web_mercator_to_wgs84(x: Any, y: Any) -> dict[str, Any]:
    """Converte Web Mercator para lat/lon."""
    x_f = _validate_number(x, "x")
    y_f = _validate_number(y, "y")
    lon = math.degrees(x_f / _UTM_A)
    lat = math.degrees(2.0 * math.atan(math.exp(y_f / _UTM_A)) - math.pi / 2.0)
    return {
        "source": "offline", "ok": True, "x_m": x_f, "y_m": y_f,
        "latitude": round(lat, 6), "longitude": round(lon, 6),
    }


# ---------------------------------------------------------------------------
# GeoJSON, KML e GPX (offline)
# ---------------------------------------------------------------------------

_GEOJSON_TYPES = {
    "Point", "MultiPoint", "LineString", "MultiLineString",
    "Polygon", "MultiPolygon", "GeometryCollection", "Feature",
    "FeatureCollection",
}


def _validate_geojson_coords(coords: Any, depth: int, path: str) -> list[str]:
    """Valida coordenadas GeoJSON recursivamente e devolve erros."""
    errors: list[str] = []
    if depth == 0:
        if not isinstance(coords, (list, tuple)) or len(coords) < 2:
            return [f"{path}: posição precisa de ao menos 2 números"]
        try:
            _validate_lat_lon(coords[1], coords[0])
        except ValidationError as exc:
            return [f"{path}: {exc}"]
        return []
    if not isinstance(coords, (list, tuple)) or not coords:
        return [f"{path}: lista de coordenadas vazia"]
    for i, item in enumerate(coords):
        errors.extend(_validate_geojson_coords(item, depth - 1, f"{path}[{i}]"))
    return errors


def geoint_geojson_validate(geojson: Any) -> dict[str, Any]:
    """Valida estrutura de um GeoJSON (tipos, coordenadas, anéis)."""
    if isinstance(geojson, str):
        try:
            data = json.loads(geojson)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"GeoJSON inválido (JSON): {exc}", field="geojson") from exc
    else:
        data = geojson
    errors: list[str] = []
    if not isinstance(data, dict):
        raise ValidationError("GeoJSON deve ser um objeto", field="geojson")
    gtype = data.get("type")
    if gtype not in _GEOJSON_TYPES:
        errors.append(f"type desconhecido: {gtype!r}")
        return {"source": "offline", "ok": True, "valid": False, "errors": errors}
    depths = {
        "Point": 0, "MultiPoint": 1, "LineString": 1,
        "MultiLineString": 2, "Polygon": 2, "MultiPolygon": 3,
    }
    if gtype in depths:
        errors.extend(_validate_geojson_coords(data.get("coordinates"), depths[gtype], "coordinates"))
        if gtype in ("Polygon", "MultiPolygon"):
            coords = data.get("coordinates")
            rings = coords if gtype == "Polygon" else [
                ring for poly in (coords or []) if isinstance(poly, list) for ring in poly
            ]
            for i, ring in enumerate(rings):
                if isinstance(ring, list) and len(ring) >= 2 and ring[0] != ring[-1]:
                    errors.append(f"anel {i} não está fechado (primeiro != último ponto)")
    elif gtype == "GeometryCollection":
        geometries = data.get("geometries")
        if not isinstance(geometries, list):
            errors.append("geometries deve ser uma lista")
        else:
            for i, geom in enumerate(geometries):
                sub = geoint_geojson_validate(geom)
                if not sub["valid"]:
                    errors.extend(f"geometries[{i}]: {e}" for e in sub["errors"])
    elif gtype == "Feature":
        geometry = data.get("geometry")
        if geometry is not None:
            sub = geoint_geojson_validate(geometry)
            if not sub["valid"]:
                errors.extend(f"geometry: {e}" for e in sub["errors"])
    elif gtype == "FeatureCollection":
        features = data.get("features")
        if not isinstance(features, list):
            errors.append("features deve ser uma lista")
        else:
            for i, feature in enumerate(features):
                sub = geoint_geojson_validate(feature)
                if not sub["valid"]:
                    errors.extend(f"features[{i}]: {e}" for e in sub["errors"])
    return {
        "source": "offline", "ok": True, "valid": not errors,
        "type": gtype, "errors": errors,
    }


def _geojson_coords_iter(data: Any) -> list[tuple[float, float]]:
    """Extrai todas as posições [lon, lat] de um GeoJSON."""
    points: list[tuple[float, float]] = []
    if isinstance(data, dict):
        gtype = data.get("type")
        if gtype == "Point":
            coords = data.get("coordinates")
            if isinstance(coords, list) and len(coords) >= 2:
                points.append((float(coords[1]), float(coords[0])))
        elif gtype in ("MultiPoint", "LineString"):
            coords = data.get("coordinates")
            if isinstance(coords, list):
                for item in coords:
                    points.extend(_geojson_coords_iter({"type": "Point", "coordinates": item}))
        elif gtype in ("MultiLineString", "Polygon"):
            coords = data.get("coordinates")
            if isinstance(coords, list):
                for item in coords:
                    points.extend(_geojson_coords_iter({"type": "LineString", "coordinates": item}))
        elif gtype == "MultiPolygon":
            coords = data.get("coordinates")
            if isinstance(coords, list):
                for item in coords:
                    points.extend(_geojson_coords_iter({"type": "Polygon", "coordinates": item}))
        elif gtype == "GeometryCollection":
            for geom in data.get("geometries") or []:
                points.extend(_geojson_coords_iter(geom))
        elif gtype == "Feature":
            points.extend(_geojson_coords_iter(data.get("geometry")))
        elif gtype == "FeatureCollection":
            for feature in data.get("features") or []:
                points.extend(_geojson_coords_iter(feature))
    return points


def geoint_geojson_bbox(geojson: Any) -> dict[str, Any]:
    """Bbox de qualquer GeoJSON."""
    if isinstance(geojson, str):
        try:
            data = json.loads(geojson)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"GeoJSON inválido (JSON): {exc}", field="geojson") from exc
    else:
        data = geojson
    points = _geojson_coords_iter(data)
    if not points:
        raise ValidationError("GeoJSON sem coordenadas", field="geojson")
    lats = [p[0] for p in points]
    lons = [p[1] for p in points]
    return {
        "source": "offline", "ok": True, "point_count": len(points),
        "bbox": [min(lons), min(lats), max(lons), max(lats)],
    }


def _douglas_peucker(points: list[tuple[float, float]], tolerance: float) -> list[tuple[float, float]]:
    """Simplificação Douglas-Peucker sobre pontos (lat, lon) em graus."""
    if len(points) <= 2:
        return list(points)
    x1, y1 = points[0][1], points[0][0]
    x2, y2 = points[-1][1], points[-1][0]
    dx, dy = x2 - x1, y2 - y1
    length_sq = dx * dx + dy * dy
    max_dist = 0.0
    index = 0
    for i in range(1, len(points) - 1):
        px, py = points[i][1], points[i][0]
        if length_sq == 0.0:
            dist = math.hypot(px - x1, py - y1)
        else:
            t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / length_sq))
            dist = math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))
        if dist > max_dist:
            max_dist = dist
            index = i
    if max_dist > tolerance:
        left = _douglas_peucker(points[:index + 1], tolerance)
        right = _douglas_peucker(points[index:], tolerance)
        return left[:-1] + right
    return [points[0], points[-1]]


def _simplify_geometry(data: Any, tolerance: float) -> Any:
    """Simplifica geometrias GeoJSON (LineString/Polygon) com Douglas-Peucker."""
    if not isinstance(data, dict):
        return data
    gtype = data.get("type")
    if gtype == "LineString":
        coords = data.get("coordinates") or []
        pts = [(c[1], c[0]) for c in coords if isinstance(c, list) and len(c) >= 2]
        simplified = _douglas_peucker(pts, tolerance)
        return {**data, "coordinates": [[lon, lat] for lat, lon in simplified]}
    if gtype == "Polygon":
        coords = data.get("coordinates") or []
        rings = []
        for ring in coords:
            pts = [(c[1], c[0]) for c in ring if isinstance(c, list) and len(c) >= 2]
            simplified = _douglas_peucker(pts, tolerance)
            if simplified[0] != simplified[-1]:
                simplified.append(simplified[0])
            rings.append([[lon, lat] for lat, lon in simplified])
        return {**data, "coordinates": rings}
    if gtype == "Feature":
        return {**data, "geometry": _simplify_geometry(data.get("geometry"), tolerance)}
    if gtype == "FeatureCollection":
        return {**data, "features": [
            _simplify_geometry(f, tolerance) for f in data.get("features") or []
        ]}
    return data


def geoint_geojson_simplify(geojson: Any, *, tolerance_deg: Any = 0.001) -> dict[str, Any]:
    """Simplifica geometria (Douglas-Peucker)."""
    tolerance = _validate_number(tolerance_deg, "tolerance_deg")
    if tolerance <= 0:
        raise ValidationError("tolerance_deg deve ser positivo", field="tolerance_deg")
    if isinstance(geojson, str):
        try:
            data = json.loads(geojson)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"GeoJSON inválido (JSON): {exc}", field="geojson") from exc
    else:
        data = geojson
    before = len(_geojson_coords_iter(data))
    simplified = _simplify_geometry(data, tolerance)
    after = len(_geojson_coords_iter(simplified))
    return {
        "source": "offline", "ok": True, "tolerance_deg": tolerance,
        "points_before": before, "points_after": after,
        "geojson": simplified,
    }


def _kml_local(tag: str) -> str:
    """Nome local de uma tag KML (sem namespace)."""
    return tag.rsplit("}", 1)[-1]


def geoint_kml_to_geojson(kml_text: Any) -> dict[str, Any]:
    """Converte KML para GeoJSON."""
    text = _validate_text(kml_text, "kml_text", max_len=2_000_000)
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"KML inválido (XML): {exc}", field="kml_text") from exc
    features: list[dict[str, Any]] = []

    def parse_coords(raw: str) -> list[list[float]]:
        coords: list[list[float]] = []
        for token in raw.split():
            parts = token.split(",")
            if len(parts) >= 2:
                try:
                    coords.append([float(parts[0]), float(parts[1])])
                except ValueError:
                    continue
        return coords

    def walk(element: Any) -> None:
        tag = _kml_local(element.tag)
        if tag == "Placemark":
            name = None
            geometry = None
            for child in element:
                child_tag = _kml_local(child.tag)
                if child_tag == "name":
                    name = child.text
                elif child_tag == "Point":
                    coord_text = child.find(".//{*}coordinates")
                    if coord_text is not None and coord_text.text:
                        coords = parse_coords(coord_text.text)
                        if coords:
                            geometry = {"type": "Point", "coordinates": coords[0]}
                elif child_tag == "LineString":
                    coord_text = child.find(".//{*}coordinates")
                    if coord_text is not None and coord_text.text:
                        geometry = {"type": "LineString", "coordinates": parse_coords(coord_text.text)}
                elif child_tag == "Polygon":
                    coord_text = child.find(".//{*}coordinates")
                    if coord_text is not None and coord_text.text:
                        geometry = {"type": "Polygon", "coordinates": [parse_coords(coord_text.text)]}
            if geometry is not None:
                features.append({
                    "type": "Feature",
                    "properties": {"name": name},
                    "geometry": geometry,
                })
            return
        for child in element:
            walk(child)

    walk(root)
    return {
        "source": "offline", "ok": True, "feature_count": len(features),
        "geojson": {"type": "FeatureCollection", "features": features},
    }


def _parse_gpx(text: str) -> list[dict[str, Any]]:
    """Extrai pontos de track de um texto GPX (trkpt com ele/time)."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"GPX inválido (XML): {exc}", field="gpx_text") from exc
    points: list[dict[str, Any]] = []
    for element in root.iter():
        if _kml_local(element.tag) != "trkpt":
            continue
        try:
            lat = float(element.get("lat", ""))
            lon = float(element.get("lon", ""))
        except ValueError:
            continue
        point: dict[str, Any] = {"latitude": lat, "longitude": lon}
        for child in element:
            child_tag = _kml_local(child.tag)
            if child_tag == "ele":
                point["elevation_m"] = _to_float(child.text)
            elif child_tag == "time":
                point["time"] = child.text
        points.append(point)
    return points


def geoint_gpx_track_parse(gpx_text: Any) -> dict[str, Any]:
    """Extrai pontos de um arquivo GPX."""
    text = _validate_text(gpx_text, "gpx_text", max_len=5_000_000)
    points = _parse_gpx(text)
    return {
        "source": "offline", "ok": True, "point_count": len(points),
        "points": points,
    }


def geoint_gpx_track_stats(gpx_text: Any) -> dict[str, Any]:
    """Estatísticas de um track GPX (distância, ganho, duração)."""
    text = _validate_text(gpx_text, "gpx_text", max_len=5_000_000)
    points = _parse_gpx(text)
    if len(points) < 2:
        raise ValidationError("o track precisa de ao menos 2 pontos", field="gpx_text")
    total_km = 0.0
    gain = 0.0
    loss = 0.0
    for a, b in zip(points, points[1:]):
        total_km += _haversine_km(a["latitude"], a["longitude"], b["latitude"], b["longitude"])
        ea, eb = a.get("elevation_m"), b.get("elevation_m")
        if isinstance(ea, (int, float)) and isinstance(eb, (int, float)):
            if eb > ea:
                gain += eb - ea
            else:
                loss += ea - eb
    duration_s = None
    times = [p.get("time") for p in points if p.get("time")]
    if len(times) >= 2:
        try:
            start = datetime.fromisoformat(times[0].replace("Z", "+00:00"))
            end = datetime.fromisoformat(times[-1].replace("Z", "+00:00"))
            duration_s = (end - start).total_seconds()
        except ValueError:
            duration_s = None
    lats = [p["latitude"] for p in points]
    lons = [p["longitude"] for p in points]
    return {
        "source": "offline", "ok": True, "point_count": len(points),
        "distance_km": round(total_km, 4),
        "elevation_gain_m": round(gain, 2),
        "elevation_loss_m": round(loss, 2),
        "duration_s": duration_s,
        "avg_speed_kmh": (
            round(total_km / (duration_s / 3600.0), 2)
            if duration_s and duration_s > 0 else None
        ),
        "bbox": [min(lons), min(lats), max(lons), max(lats)],
    }


def geoint_track_speed_profile(gpx_text: Any) -> dict[str, Any]:
    """Velocidade entre pontos consecutivos de um track."""
    text = _validate_text(gpx_text, "gpx_text", max_len=5_000_000)
    points = _parse_gpx(text)
    if len(points) < 2:
        raise ValidationError("o track precisa de ao menos 2 pontos", field="gpx_text")
    segments: list[dict[str, Any]] = []
    for i, (a, b) in enumerate(zip(points, points[1:])):
        dist_km = _haversine_km(a["latitude"], a["longitude"], b["latitude"], b["longitude"])
        speed = None
        dt = None
        if a.get("time") and b.get("time"):
            try:
                ta = datetime.fromisoformat(a["time"].replace("Z", "+00:00"))
                tb = datetime.fromisoformat(b["time"].replace("Z", "+00:00"))
                dt = (tb - ta).total_seconds()
                if dt > 0:
                    speed = dist_km / (dt / 3600.0)
            except ValueError:
                dt = None
        segments.append({
            "segment": i, "distance_km": round(dist_km, 4),
            "duration_s": dt,
            "speed_kmh": round(speed, 2) if speed is not None else None,
        })
    speeds = [s["speed_kmh"] for s in segments if s["speed_kmh"] is not None]
    return {
        "source": "offline", "ok": True, "segment_count": len(segments),
        "segments": segments,
        "max_speed_kmh": max(speeds) if speeds else None,
        "avg_speed_kmh": round(sum(speeds) / len(speeds), 2) if speeds else None,
    }


def geoint_track_simplify(gpx_text: Any, *, tolerance_deg: Any = 0.001) -> dict[str, Any]:
    """Simplifica track mantendo a forma (Douglas-Peucker)."""
    text = _validate_text(gpx_text, "gpx_text", max_len=5_000_000)
    tolerance = _validate_number(tolerance_deg, "tolerance_deg")
    if tolerance <= 0:
        raise ValidationError("tolerance_deg deve ser positivo", field="tolerance_deg")
    points = _parse_gpx(text)
    if len(points) < 3:
        return {
            "source": "offline", "ok": True,
            "points_before": len(points), "points_after": len(points),
            "points": points,
        }
    coords = [(p["latitude"], p["longitude"]) for p in points]
    simplified = _douglas_peucker(coords, tolerance)
    kept = {(la, lo) for la, lo in simplified}
    result = [p for p in points if (p["latitude"], p["longitude"]) in kept]
    return {
        "source": "offline", "ok": True,
        "points_before": len(points), "points_after": len(result),
        "points": result,
    }


def geoint_closest_point_on_segment(
    lat: Any, lon: Any, lat1: Any, lon1: Any, lat2: Any, lon2: Any
) -> dict[str, Any]:
    """Ponto mais próximo de um segmento de reta geográfica."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    lat1_f, lon1_f = _validate_lat_lon(lat1, lon1)
    lat2_f, lon2_f = _validate_lat_lon(lat2, lon2)
    dx = lon2_f - lon1_f
    dy = lat2_f - lat1_f
    length_sq = dx * dx + dy * dy
    if length_sq == 0.0:
        closest = (lat1_f, lon1_f)
        t = 0.0
    else:
        t = max(0.0, min(1.0, (
            (lon_f - lon1_f) * dx + (lat_f - lat1_f) * dy
        ) / length_sq))
        closest = (lat1_f + t * dy, lon1_f + t * dx)
    distance_km = _haversine_km(lat_f, lon_f, closest[0], closest[1])
    return {
        "source": "offline", "ok": True, "point": [lat_f, lon_f],
        "segment_start": [lat1_f, lon1_f], "segment_end": [lat2_f, lon2_f],
        "closest_latitude": round(closest[0], 6),
        "closest_longitude": round(closest[1], 6),
        "fraction_along": round(t, 4),
        "distance_km": round(distance_km, 4),
    }


def geoint_route_elevation_profile(
    points: Any, *, profile: Any = "car", samples: Any = 20
) -> dict[str, Any]:
    """Perfil de elevação ao longo de uma rota OSRM (rota + elevação)."""
    route = geoint_route_osrm(points, profile=profile)
    if not route.get("ok"):
        return route
    geometry = route.get("geometry") or {}
    coords = geometry.get("coordinates") if isinstance(geometry, dict) else None
    if not isinstance(coords, list) or len(coords) < 2:
        return _fail("osrm", "a rota não trouxe geometria para o perfil de elevação")
    n = _validate_int(samples, "samples", minimum=2, maximum=100)
    step = max(1, len(coords) // (n - 1))
    sampled = coords[::step][:n]
    if sampled[-1] != coords[-1]:
        sampled.append(coords[-1])
    locations = "|".join(f"{c[1]:.6f},{c[0]:.6f}" for c in sampled)
    params = urlencode({"locations": locations})
    payload = _fetch_json(
        "opentopodata", f"{OPENTOPODATA_URL}/srtm30m?{params}",
        OPENTOPODATA_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("opentopodata", "o OpenTopoData retornou uma resposta inválida")
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    profile_points: list[dict[str, Any]] = []
    for i, coord in enumerate(sampled):
        entry = results[i] if i < len(results) and isinstance(results[i], dict) else {}
        profile_points.append({
            "index": i, "longitude": coord[0], "latitude": coord[1],
            "elevation_m": entry.get("elevation"),
        })
    elevations = [p["elevation_m"] for p in profile_points if isinstance(p["elevation_m"], (int, float))]
    return {
        "source": "opentopodata", "ok": True, "profile": profile,
        "route_distance_m": route.get("distance_m"),
        "route_duration_s": route.get("duration_s"),
        "elevation_min_m": min(elevations) if elevations else None,
        "elevation_max_m": max(elevations) if elevations else None,
        "points": profile_points,
    }


# ---------------------------------------------------------------------------
# URLs de cobertura, população e batimetria (sem rede)
# ---------------------------------------------------------------------------

def geoint_emodnet_bathymetry_url(bbox: Any) -> dict[str, Any]:
    """Monta URL WMS/download da batimetria EMODnet para a área."""
    west, south, east, north = _validate_bbox(bbox)
    params = urlencode({
        "SERVICE": "WMS", "VERSION": "1.3.0", "REQUEST": "GetMap",
        "LAYERS": "emodnet:mean_depth",
        "BBOX": f"{south:.6f},{west:.6f},{north:.6f},{east:.6f}",
        "CRS": "EPSG:4326", "WIDTH": "1024", "HEIGHT": "768",
        "FORMAT": "image/png",
    })
    return {
        "source": "emodnet", "ok": True, "bbox": [west, south, east, north],
        "wms_url": f"https://ows.emodnet-bathymetry.eu/wms?{params}",
        "download_url": "https://www.emodnet-bathymetry.eu/data-products",
        "note": "WMS de profundidade média; downloads por tile no portal EMODnet.",
    }


def geoint_worldcover_url(lat: Any, lon: Any, *, year: Any = 2021) -> dict[str, Any]:
    """Monta URL do COG ESA WorldCover do tile/ano."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    year_i = _validate_int(year, "year", minimum=2020, maximum=2021)
    tile_lat = math.floor(lat_f / 3.0) * 3
    tile_lon = math.floor(lon_f / 3.0) * 3
    lat_code = f"{'N' if tile_lat >= 0 else 'S'}{abs(tile_lat):02d}"
    lon_code = f"{'E' if tile_lon >= 0 else 'W'}{abs(tile_lon):03d}"
    tile = f"ESA_WorldCover_10m_{year_i}_v200_{lat_code}{lon_code}_Map"
    url = f"https://esa-worldcover.s3.eu-central-1.amazonaws.com/v200/{year_i}/map/{tile}.tif"
    return {
        "source": "esa_worldcover", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "year": year_i, "tile": tile,
        "download_url": url,
    }


def geoint_night_lights_black_marble_tile_url(
    z: Any, x: Any, y: Any, *, date_str: Any = "2023-01-01"
) -> dict[str, Any]:
    """Monta URL de tile GIBS do Black Marble (luz noturna)."""
    z_i = _validate_zoom(z)
    limit = 2 ** z_i
    x_i = _validate_int(x, "x", minimum=0, maximum=limit - 1)
    y_i = _validate_int(y, "y", minimum=0, maximum=limit - 1)
    when = _validate_date(date_str, "date_str")
    layer = "VIIRS_SNPP_DayNightBand_ENCC"
    url = (
        f"https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/{layer}/default/"
        f"{when.isoformat()}/GoogleMapsCompatible_Level8/{z_i}/{y_i}/{x_i}.png"
    )
    return {
        "source": "noaa_eog", "ok": True, "z": z_i, "x": x_i, "y": y_i,
        "date": when.isoformat(), "layer": layer, "tile_url": url,
    }


def geoint_population_worldpop_url(country: Any, *, year: Any = 2020) -> dict[str, Any]:
    """Monta URL de download da grade de população WorldPop."""
    code = _validate_text(country, "country", max_len=3).upper()
    if not re.fullmatch(r"[A-Z]{3}", code):
        raise ValidationError("country deve ser o código ISO-3 (ex.: BRA)", field="country")
    year_i = _validate_int(year, "year", minimum=2000, maximum=2020)
    url = (
        f"https://data.worldpop.org/GIS/Population/Global_2000_2020/{year_i}/"
        f"{code}/{code.lower()}_ppp_{year_i}_1km_Aggregated.tif"
    )
    return {
        "source": "worldpop", "ok": True, "country": code, "year": year_i,
        "download_url": url,
    }


def geoint_population_ghsl_url(*, year: Any = 2020, resolution: Any = 1000) -> dict[str, Any]:
    """Monta URL de download da grade GHSL (população/área construída)."""
    year_i = _validate_int(year, "year", minimum=1975, maximum=2030)
    if year_i not in (1975, 1990, 2000, 2015, 2020, 2025, 2030):
        raise ValidationError(
            "year GHSL deve ser 1975, 1990, 2000, 2015, 2020, 2025 ou 2030",
            field="year",
        )
    res_i = _validate_int(resolution, "resolution", minimum=100, maximum=1000)
    if res_i not in (100, 1000):
        raise ValidationError("resolution deve ser 100 ou 1000", field="resolution")
    url = (
        "https://jeodpp.jrc.ec.europa.eu/ftp/jrc-opendata/GHSL/"
        f"GHS_POP_GLOBE_R2023A/GHS_POP_E{year_i}_GLOBE_R2023A_4326_"
        f"{'30ss' if res_i == 1000 else '3ss'}/V1-0/"
        f"GHS_POP_E{year_i}_GLOBE_R2023A_4326_{'30ss' if res_i == 1000 else '3ss'}_V1_0.zip"
    )
    return {
        "source": "ghsl", "ok": True, "year": year_i,
        "resolution_m": res_i, "download_url": url,
    }


def geoint_population_kontur_url(*, release: Any = "2024-06-01") -> dict[str, Any]:
    """Monta URL de download da população Kontur (H3)."""
    release_s = _validate_text(release, "release", max_len=20)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", release_s):
        raise ValidationError("release deve ser AAAA-MM-DD", field="release")
    url = (
        f"https://data.humdata.org/dataset/kontur-population-dataset/"
        f"resource/kontur_population_{release_s}.geoparquet"
    )
    return {
        "source": "kontur", "ok": True, "release": release_s,
        "download_url": url,
        "hdx_url": "https://data.humdata.org/dataset/kontur-population-dataset",
        "note": "Grade H3 da Kontur publicada no HDX; confirme o nome do recurso na página do dataset.",
    }


# ---------------------------------------------------------------------------
# Clima e ambiente — Open-Meteo, NASA POWER
# ---------------------------------------------------------------------------

def _openmeteo_series(
    source: str, base_url: str, hosts: tuple[str, ...],
    lat: float, lon: float, params: dict[str, str],
) -> dict[str, Any]:
    """Consulta genérica aos endpoints Open-Meteo e devolve o JSON."""
    query = dict(params)
    query["latitude"] = f"{lat:.6f}"
    query["longitude"] = f"{lon:.6f}"
    payload = _fetch_json(source, f"{base_url}?{urlencode(query)}", hosts)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail(source, "o Open-Meteo retornou uma resposta inválida")
    payload = dict(payload)
    payload["source"] = source
    payload["ok"] = True
    payload["latitude"] = lat
    payload["longitude"] = lon
    return payload


def geoint_air_quality_openmeteo(lat: Any, lon: Any, *, hours: Any = 24) -> dict[str, Any]:
    """Qualidade do ar atual e prevista (PM2.5/PM10/O₃/NO₂/SO₂/CO, AQI, pólen, UV)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    hours_i = _validate_int(hours, "hours", minimum=1, maximum=120)
    params = {
        "hourly": (
            "pm2_5,pm10,ozone,nitrogen_dioxide,sulphur_dioxide,carbon_monoxide,"
            "us_aqi,european_aqi,uv_index,pollen_birch,pollen_grass,pollen_ragweed"
        ),
        "forecast_days": str(max(1, (hours_i + 23) // 24)),
    }
    found = _openmeteo_series(
        "openmeteo", OPENMETEO_AIR_URL, OPENMETEO_AIR_HOSTS, lat_f, lon_f, params
    )
    if not found.get("ok"):
        return found
    hourly = found.get("hourly") if isinstance(found.get("hourly"), dict) else {}
    return {
        "source": "openmeteo", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "hours_requested": hours_i,
        "hourly": {k: (v[:hours_i] if isinstance(v, list) else v) for k, v in hourly.items()},
    }


def geoint_air_quality_history_openmeteo(
    lat: Any, lon: Any, start_date: Any, end_date: Any
) -> dict[str, Any]:
    """Qualidade do ar histórica por data."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    start_d, end_d = _validate_date_range(start_date, end_date)
    params = {
        "hourly": "pm2_5,pm10,ozone,nitrogen_dioxide,us_aqi,european_aqi",
        "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(),
    }
    found = _openmeteo_series(
        "openmeteo", OPENMETEO_AIR_URL, OPENMETEO_AIR_HOSTS, lat_f, lon_f, params
    )
    if not found.get("ok"):
        return found
    found["start_date"] = start_d.isoformat()
    found["end_date"] = end_d.isoformat()
    return found


def geoint_marine_forecast_openmeteo(lat: Any, lon: Any, *, days: Any = 3) -> dict[str, Any]:
    """Previsão marítima (altura/período/direção de onda, temperatura do mar)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    days_i = _validate_int(days, "days", minimum=1, maximum=16)
    params = {
        "hourly": (
            "wave_height,wave_direction,wave_period,sea_surface_temperature,"
            "wind_wave_height,swell_wave_height"
        ),
        "forecast_days": str(days_i),
    }
    found = _openmeteo_series(
        "openmeteo", OPENMETEO_MARINE_URL, OPENMETEO_MARINE_HOSTS, lat_f, lon_f, params
    )
    if not found.get("ok"):
        return found
    found["days"] = days_i
    return found


def geoint_flood_forecast_openmeteo(lat: Any, lon: Any, *, days: Any = 7) -> dict[str, Any]:
    """Previsão de enchente (GloFAS: vazão do rio)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    days_i = _validate_int(days, "days", minimum=1, maximum=16)
    params = {
        "daily": "river_discharge,river_discharge_mean",
        "forecast_days": str(days_i),
    }
    found = _openmeteo_series(
        "openmeteo", OPENMETEO_FLOOD_URL, OPENMETEO_FLOOD_HOSTS, lat_f, lon_f, params
    )
    if not found.get("ok"):
        return found
    found["days"] = days_i
    return found


def geoint_solar_radiation_openmeteo(lat: Any, lon: Any, *, days: Any = 3) -> dict[str, Any]:
    """Radiação solar (global, direta, difusa) por coordenada."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    days_i = _validate_int(days, "days", minimum=1, maximum=16)
    params = {
        "hourly": (
            "shortwave_radiation,direct_radiation,diffuse_radiation,"
            "direct_normal_irradiance,global_tilted_irradiance"
        ),
        "forecast_days": str(days_i),
    }
    found = _openmeteo_series(
        "openmeteo", OPENMETEO_FORECAST_URL, OPENMETEO_HOSTS, lat_f, lon_f, params
    )
    if not found.get("ok"):
        return found
    found["days"] = days_i
    return found


_NASA_POWER_PARAMS = (
    "T2M,T2M_MAX,T2M_MIN,PRECTOTCORR,RH2M,WS10M,ALLSKY_SFC_SW_DWN"
)


def geoint_nasa_power_point(
    lat: Any, lon: Any, start_date: Any, end_date: Any
) -> dict[str, Any]:
    """Clima por ponto via NASA POWER (temperatura, chuva, radiação, vento, umidade)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    start_d, end_d = _validate_date_range(start_date, end_date)
    params = urlencode({
        "parameters": _NASA_POWER_PARAMS,
        "community": "RE",
        "longitude": f"{lon_f:.6f}",
        "latitude": f"{lat_f:.6f}",
        "start": start_d.strftime("%Y%m%d"),
        "end": end_d.strftime("%Y%m%d"),
        "format": "JSON",
    })
    payload = _fetch_json(
        "nasa_power", f"{NASA_POWER_URL}/point?{params}", NASA_POWER_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("nasa_power", "o NASA POWER retornou uma resposta inválida")
    properties = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
    parameter = properties.get("parameter") if isinstance(properties.get("parameter"), dict) else {}
    return {
        "source": "nasa_power", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(), "parameters": parameter,
    }


def geoint_nasa_power_regional(
    bbox: Any, start_date: Any, end_date: Any
) -> dict[str, Any]:
    """Média regional NASA POWER para uma bbox."""
    west, south, east, north = _validate_bbox(bbox)
    start_d, end_d = _validate_date_range(start_date, end_date)
    params = urlencode({
        "parameters": _NASA_POWER_PARAMS,
        "community": "RE",
        "bbox": f"{west:.6f},{south:.6f},{east:.6f},{north:.6f}",
        "start": start_d.strftime("%Y%m%d"),
        "end": end_d.strftime("%Y%m%d"),
        "format": "JSON",
    })
    payload = _fetch_json(
        "nasa_power", f"{NASA_POWER_URL}/regional?{params}", NASA_POWER_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("nasa_power", "o NASA POWER retornou uma resposta inválida")
    properties = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
    parameter = properties.get("parameter") if isinstance(properties.get("parameter"), dict) else {}
    return {
        "source": "nasa_power", "ok": True, "bbox": [west, south, east, north],
        "start_date": start_d.isoformat(), "end_date": end_d.isoformat(),
        "parameters": parameter,
    }


# ---------------------------------------------------------------------------
# Marés e hidrologia — NOAA e USGS
# ---------------------------------------------------------------------------

def geoint_tides_noaa(
    station: Any, start_date: Any, end_date: Any, *, datum: Any = "MLLW"
) -> dict[str, Any]:
    """Previsão de marés para uma estação NOAA."""
    station_s = _validate_text(station, "station", max_len=20)
    start_d, end_d = _validate_date_range(start_date, end_date)
    datum_s = _validate_text(datum, "datum", max_len=10).upper()
    params = urlencode({
        "product": "predictions",
        "application": "garbeige",
        "begin_date": start_d.strftime("%Y%m%d"),
        "end_date": end_d.strftime("%Y%m%d"),
        "datum": datum_s,
        "station": station_s,
        "time_zone": "gmt",
        "units": "metric",
        "interval": "hilo",
        "format": "json",
    })
    payload = _fetch_json(
        "noaa_tides", f"{NOAA_TIDES_URL}?{params}", NOAA_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("noaa_tides", "o NOAA CO-OPS retornou uma resposta inválida")
    if payload.get("error"):
        return _fail("noaa_tides", f"a NOAA respondeu: {payload['error']}")
    predictions = payload.get("predictions") if isinstance(payload.get("predictions"), list) else []
    return {
        "source": "noaa_tides", "ok": True, "station": station_s,
        "datum": datum_s, "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(),
        "prediction_count": len(predictions), "predictions": predictions,
    }


def geoint_tide_station_near_noaa(lat: Any, lon: Any, *, limit: Any = 5) -> dict[str, Any]:
    """Estações de maré mais próximas do ponto."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=20)
    params = urlencode({"type": "tidepredictions", "units": "metric"})
    payload = _fetch_json(
        "noaa_tides", f"{NOAA_STATIONS_URL}?{params}", NOAA_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("noaa_tides", "o NOAA CO-OPS retornou uma resposta inválida")
    stations = payload.get("stations") if isinstance(payload.get("stations"), list) else []
    scored: list[dict[str, Any]] = []
    for station in stations:
        if not isinstance(station, dict):
            continue
        slat, slon = _to_float(station.get("lat")), _to_float(station.get("lng"))
        if slat is None or slon is None:
            continue
        scored.append({
            "id": station.get("id"),
            "name": station.get("name"),
            "latitude": slat, "longitude": slon,
            "distance_km": round(_haversine_km(lat_f, lon_f, slat, slon), 2),
            "state": station.get("state"),
        })
    scored.sort(key=lambda s: s["distance_km"])
    return {
        "source": "noaa_tides", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "station_count": len(scored[:limit_i]),
        "stations": scored[:limit_i],
    }


def _usgs_water_fetch(
    source: str, params: dict[str, str], *, parameter_cd: str
) -> dict[str, Any]:
    """Consulta genérica ao USGS Water Services (JSON)."""
    query = dict(params)
    query["format"] = "json"
    query["parameterCd"] = parameter_cd
    payload = _fetch_json(
        source, f"{USGS_WATER_URL}/iv/?{urlencode(query)}", USGS_WATER_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail(source, "o USGS Water Services retornou uma resposta inválida")
    value = payload.get("value") if isinstance(payload.get("value"), dict) else {}
    series = value.get("timeSeries") if isinstance(value.get("timeSeries"), list) else []
    items: list[dict[str, Any]] = []
    for entry in series:
        if not isinstance(entry, dict):
            continue
        source_info = entry.get("sourceInfo") if isinstance(entry.get("sourceInfo"), dict) else {}
        site = source_info.get("siteCode") if isinstance(source_info.get("siteCode"), list) else []
        values = entry.get("values") if isinstance(entry.get("values"), list) else []
        latest = None
        if values and isinstance(values[0], dict):
            value_list = values[0].get("value") if isinstance(values[0].get("value"), list) else []
            if value_list and isinstance(value_list[-1], dict):
                latest = value_list[-1]
        items.append({
            "site_code": site[0].get("value") if site and isinstance(site[0], dict) else None,
            "site_name": source_info.get("siteName"),
            "variable": (entry.get("variable") or {}).get("variableName")
            if isinstance(entry.get("variable"), dict) else None,
            "latest": latest,
        })
    return {
        "source": source, "ok": True, "parameter_cd": parameter_cd,
        "series_count": len(items), "series": items,
    }


def geoint_water_flow_usgs(
    *, site: Any = None, bbox: Any = None, days: Any = 1
) -> dict[str, Any]:
    """Vazão de rios (USGS, EUA) por estação ou bbox."""
    days_i = _validate_int(days, "days", minimum=1, maximum=120)
    params: dict[str, str] = {
        "period": f"P{days_i}D", "siteStatus": "active",
    }
    if site is not None:
        params["sites"] = _validate_text(site, "site", max_len=100)
    elif bbox is not None:
        west, south, east, north = _validate_bbox(bbox)
        params["bBox"] = f"{west:.6f},{south:.6f},{east:.6f},{north:.6f}"
    else:
        raise ValidationError("informe site ou bbox", field="site")
    return _usgs_water_fetch("usgs_water", params, parameter_cd="00060")


def geoint_water_level_usgs(
    *, site: Any = None, bbox: Any = None, days: Any = 1
) -> dict[str, Any]:
    """Nível d'água / água subterrânea (USGS, EUA)."""
    days_i = _validate_int(days, "days", minimum=1, maximum=120)
    params: dict[str, str] = {
        "period": f"P{days_i}D", "siteStatus": "active",
    }
    if site is not None:
        params["sites"] = _validate_text(site, "site", max_len=100)
    elif bbox is not None:
        west, south, east, north = _validate_bbox(bbox)
        params["bBox"] = f"{west:.6f},{south:.6f},{east:.6f},{north:.6f}"
    else:
        raise ValidationError("informe site ou bbox", field="site")
    return _usgs_water_fetch("usgs_water", params, parameter_cd="00065,72019")


# ---------------------------------------------------------------------------
# Terremotos, vulcões, eventos naturais e desastres
# ---------------------------------------------------------------------------

def _usgs_quake_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normaliza features GeoJSON de terremotos USGS."""
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        geometry = feature.get("geometry") if isinstance(feature.get("geometry"), dict) else {}
        coords = geometry.get("coordinates") if isinstance(geometry.get("coordinates"), list) else []
        items.append({
            "id": feature.get("id"),
            "magnitude": props.get("mag"),
            "place": props.get("place"),
            "time": props.get("time"),
            "url": props.get("url"),
            "longitude": coords[0] if len(coords) > 0 else None,
            "latitude": coords[1] if len(coords) > 1 else None,
            "depth_km": coords[2] if len(coords) > 2 else None,
        })
    return items


def geoint_earthquake_usgs_near(
    lat: Any, lon: Any, *, radius_km: Any = 100, min_magnitude: Any = 2.5,
    start_date: Any = None, end_date: Any = None,
) -> dict[str, Any]:
    """Terremotos perto do ponto (USGS, raio + magnitude + período)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=20000.0)
    mag = _validate_number(min_magnitude, "min_magnitude")
    if not 0.0 <= mag <= 10.0:
        raise ValidationError("min_magnitude deve estar entre 0 e 10", field="min_magnitude")
    end_d = _validate_date(end_date, "end_date") if end_date is not None else date.today()
    start_d = (
        _validate_date(start_date, "start_date")
        if start_date is not None
        else end_d - timedelta(days=30)
    )
    if start_d > end_d:
        raise ValidationError("start_date deve ser anterior a end_date", field="start_date")
    params = urlencode({
        "format": "geojson", "latitude": f"{lat_f:.6f}",
        "longitude": f"{lon_f:.6f}", "maxradiuskm": f"{radius:.1f}",
        "minmagnitude": f"{mag:g}",
        "starttime": start_d.isoformat(), "endtime": end_d.isoformat(),
        "limit": "200",
    })
    payload = _fetch_json(
        "usgs_earthquake", f"{USGS_QUAKE_URL}?{params}", USGS_QUAKE_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("usgs_earthquake", "o USGS retornou uma resposta inválida")
    items = _usgs_quake_items(payload)
    return {
        "source": "usgs_earthquake", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius,
        "min_magnitude": mag, "start_date": start_d.isoformat(),
        "end_date": end_d.isoformat(), "event_count": len(items),
        "events": items,
    }


def geoint_earthquake_usgs_feed(*, magnitude: Any = "4.5", period: Any = "week") -> dict[str, Any]:
    """Feed resumido de terremotos recentes (ex.: 4.5+ na semana)."""
    mag_s = _validate_text(magnitude, "magnitude", max_len=10)
    if mag_s not in ("2.5", "4.5", "significant", "all"):
        raise ValidationError(
            "magnitude deve ser '2.5', '4.5', 'significant' ou 'all'",
            field="magnitude",
        )
    period_s = _validate_text(period, "period", max_len=10)
    if period_s not in ("hour", "day", "week", "month"):
        raise ValidationError(
            "period deve ser 'hour', 'day', 'week' ou 'month'", field="period"
        )
    url = f"{USGS_QUAKE_FEED}/{mag_s}_{period_s}.geojson"
    payload = _fetch_json("usgs_earthquake", url, USGS_QUAKE_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("usgs_earthquake", "o USGS retornou uma resposta inválida")
    items = _usgs_quake_items(payload)
    return {
        "source": "usgs_earthquake", "ok": True, "magnitude": mag_s,
        "period": period_s, "event_count": len(items), "events": items,
    }


def geoint_earthquake_emsc_near(
    lat: Any, lon: Any, *, radius_km: Any = 100, min_magnitude: Any = 2.5,
    days: Any = 30,
) -> dict[str, Any]:
    """Terremotos perto do ponto via EMSC (agência responsável incluída)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=20000.0)
    mag = _validate_number(min_magnitude, "min_magnitude")
    if not 0.0 <= mag <= 10.0:
        raise ValidationError("min_magnitude deve estar entre 0 e 10", field="min_magnitude")
    days_i = _validate_int(days, "days", minimum=1, maximum=365)
    end_d = date.today()
    start_d = end_d - timedelta(days=days_i)
    params = urlencode({
        "format": "json", "lat": f"{lat_f:.6f}", "lon": f"{lon_f:.6f}",
        "maxradius": f"{radius / 111.0:.2f}",
        "minmag": f"{mag:g}",
        "start": start_d.isoformat(), "end": end_d.isoformat(),
        "limit": "200",
    })
    payload = _fetch_json("emsc", f"{EMSC_URL}?{params}", EMSC_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("emsc", "o EMSC retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        items.append({
            "id": feature.get("id"),
            "magnitude": props.get("mag"),
            "magnitude_type": props.get("magtype"),
            "place": props.get("flynn_region"),
            "time": props.get("time"),
            "agency": props.get("auth"),
            "depth_km": props.get("depth"),
        })
    return {
        "source": "emsc", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius,
        "min_magnitude": mag, "event_count": len(items), "events": items,
    }


def _gvp_wfs(type_name: str, params: dict[str, str]) -> Any | dict[str, Any]:
    """Consulta WFS do GVP e devolve o GeoJSON (ou erro)."""
    query = {
        "service": "WFS", "version": "1.0.0", "request": "GetFeature",
        "typeName": type_name, "outputFormat": "application/json",
    }
    query.update(params)
    return _fetch_json(
        "gvp", f"{GVP_WFS_URL}?{urlencode(query)}", GVP_HOSTS, timeout=30.0
    )


def geoint_volcano_gvp_near(
    lat: Any, lon: Any, *, radius_km: Any = 200, limit: Any = 20
) -> dict[str, Any]:
    """Vulcões do Holoceno próximos (Smithsonian GVP, WFS)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=20000.0)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    deg = radius / 111.0
    params = {
        "bbox": f"{lon_f - deg:.6f},{lat_f - deg:.6f},{lon_f + deg:.6f},{lat_f + deg:.6f}",
        "maxFeatures": str(limit_i),
    }
    payload = _gvp_wfs("GVP-VOTW:Volcanoes", params)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("gvp", "o GVP retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        geometry = feature.get("geometry") if isinstance(feature.get("geometry"), dict) else {}
        coords = geometry.get("coordinates") if isinstance(geometry.get("coordinates"), list) else []
        vlat = coords[1] if len(coords) > 1 else None
        vlon = coords[0] if len(coords) > 0 else None
        items.append({
            "volcano_number": props.get("Volcano_Number"),
            "name": props.get("Volcano_Name"),
            "country": props.get("Country"),
            "latitude": vlat, "longitude": vlon,
            "elevation_m": props.get("Elevation"),
            "type": props.get("Primary_Volcano_Type"),
            "last_eruption": props.get("Last_Eruption_Year"),
            "distance_km": (
                round(_haversine_km(lat_f, lon_f, vlat, vlon), 2)
                if isinstance(vlat, (int, float)) and isinstance(vlon, (int, float))
                else None
            ),
        })
    items.sort(key=lambda v: v["distance_km"] if v["distance_km"] is not None else 1e9)
    return {
        "source": "gvp", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius,
        "volcano_count": len(items), "volcanoes": items,
    }


def geoint_volcano_gvp_eruptions(
    *, volcano_number: Any = None, name: Any = None, limit: Any = 50
) -> dict[str, Any]:
    """Erupções registradas de um vulcão (por número GVP ou nome)."""
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=200)
    cql = None
    if volcano_number is not None:
        number = _validate_text(volcano_number, "volcano_number", max_len=20)
        cql = f"Volcano_Number='{number}'"
    elif name is not None:
        name_s = _validate_text(name, "name", max_len=200).replace("'", "''")
        cql = f"Volcano_Name LIKE '%{name_s}%'"
    else:
        raise ValidationError("informe volcano_number ou name", field="volcano_number")
    params = {"CQL_FILTER": cql, "maxFeatures": str(limit_i)}
    payload = _gvp_wfs("GVP-VOTW:Eruptions", params)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("gvp", "o GVP retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        items.append({
            "volcano_number": props.get("Volcano_Number"),
            "name": props.get("Volcano_Name"),
            "eruption_number": props.get("Eruption_Number"),
            "start_year": props.get("Start_Year"),
            "start_month": props.get("Start_Month"),
            "start_day": props.get("Start_Day"),
            "end_year": props.get("End_Year"),
            "vei": props.get("VEI"),
        })
    return {
        "source": "gvp", "ok": True, "filter": cql,
        "eruption_count": len(items), "eruptions": items,
    }


def _eonet_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normaliza eventos EONET."""
    events = payload.get("events") if isinstance(payload.get("events"), list) else []
    items: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        categories = event.get("categories") if isinstance(event.get("categories"), list) else []
        geometries = event.get("geometry") if isinstance(event.get("geometry"), list) else []
        last = geometries[-1] if geometries and isinstance(geometries[-1], dict) else {}
        coords = last.get("coordinates") if isinstance(last.get("coordinates"), list) else []
        items.append({
            "id": event.get("id"),
            "title": event.get("title"),
            "description": event.get("description"),
            "categories": [c.get("title") for c in categories if isinstance(c, dict)],
            "sources": [s.get("id") for s in event.get("sources") or [] if isinstance(s, dict)],
            "geometry_count": len(geometries),
            "last_date": last.get("date"),
            "last_longitude": coords[0] if len(coords) > 0 else None,
            "last_latitude": coords[1] if len(coords) > 1 else None,
            "closed": event.get("closed"),
        })
    return items


def geoint_eonet_events_near(
    lat: Any, lon: Any, *, radius_km: Any = 500, days: Any = 30,
    category: Any = None, limit: Any = 20,
) -> dict[str, Any]:
    """Eventos naturais ativos/próximos via NASA EONET."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=20000.0)
    days_i = _validate_int(days, "days", minimum=1, maximum=365)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    params: dict[str, str] = {"status": "open", "limit": str(limit_i * 5)}
    if category is not None:
        params["category"] = _validate_text(category, "category", max_len=50)
    payload = _fetch_json("eonet", f"{EONET_URL}/events?{urlencode(params)}", EONET_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("eonet", "o EONET retornou uma resposta inválida")
    items = _eonet_items(payload)
    start = datetime.now(timezone.utc) - timedelta(days=days_i)
    near: list[dict[str, Any]] = []
    for item in items:
        if item["last_latitude"] is None or item["last_longitude"] is None:
            continue
        dist = _haversine_km(lat_f, lon_f, item["last_latitude"], item["last_longitude"])
        if dist > radius:
            continue
        if item["last_date"]:
            try:
                when = datetime.fromisoformat(item["last_date"].replace("Z", "+00:00"))
                if when < start:
                    continue
            except ValueError:
                pass
        item["distance_km"] = round(dist, 2)
        near.append(item)
    near.sort(key=lambda e: e["distance_km"])
    return {
        "source": "eonet", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius, "days": days_i,
        "event_count": len(near[:limit_i]), "events": near[:limit_i],
    }


def geoint_eonet_event_by_id(event_id: Any) -> dict[str, Any]:
    """Um evento EONET com todo o histórico de posições."""
    event = _validate_text(event_id, "event_id", max_len=50)
    payload = _fetch_json(
        "eonet", f"{EONET_URL}/events/{quote(event, safe='')}", EONET_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("eonet", "o EONET retornou uma resposta inválida")
    geometries = payload.get("geometry") if isinstance(payload.get("geometry"), list) else []
    points: list[dict[str, Any]] = []
    for geom in geometries:
        if not isinstance(geom, dict):
            continue
        coords = geom.get("coordinates") if isinstance(geom.get("coordinates"), list) else []
        points.append({
            "date": geom.get("date"),
            "longitude": coords[0] if len(coords) > 0 else None,
            "latitude": coords[1] if len(coords) > 1 else None,
            "magnitude_value": geom.get("magnitudeValue"),
            "magnitude_unit": geom.get("magnitudeUnit"),
        })
    return {
        "source": "eonet", "ok": True, "id": payload.get("id"),
        "title": payload.get("title"),
        "description": payload.get("description"),
        "categories": payload.get("categories"),
        "sources": payload.get("sources"),
        "geometry_count": len(points), "geometry": points,
        "closed": payload.get("closed"),
    }


def geoint_eonet_categories() -> dict[str, Any]:
    """As 13 categorias de eventos do EONET."""
    payload = _fetch_json("eonet", f"{EONET_URL}/categories", EONET_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("eonet", "o EONET retornou uma resposta inválida")
    categories = payload.get("categories") if isinstance(payload.get("categories"), list) else []
    return {
        "source": "eonet", "ok": True, "category_count": len(categories),
        "categories": [
            {"id": c.get("id"), "title": c.get("title"), "description": c.get("description")}
            for c in categories if isinstance(c, dict)
        ],
    }


_GDACS_TYPES = {"EQ", "TC", "FL", "VO", "WF", "DR"}


def geoint_gdacs_events(
    *, event_type: Any = None, country: Any = None, level: Any = None,
    limit: Any = 20,
) -> dict[str, Any]:
    """Alertas de desastre GDACS por tipo, nível e país."""
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    params: dict[str, str] = {"limit": str(limit_i)}
    if event_type is not None:
        type_s = _validate_text(event_type, "event_type", max_len=5).upper()
        if type_s not in _GDACS_TYPES:
            raise ValidationError(
                "event_type deve ser EQ, TC, FL, VO, WF ou DR", field="event_type"
            )
        params["eventtype"] = type_s
    payload = _fetch_json(
        "gdacs", f"{GDACS_URL}/geteventlist/SEARCH?{urlencode(params)}",
        GDACS_HOSTS, timeout=30.0,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("gdacs", "o GDACS retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        if country is not None and country.lower() not in str(props.get("country", "")).lower():
            continue
        if level is not None and str(props.get("alertlevel", "")).lower() != str(level).lower():
            continue
        items.append({
            "event_id": props.get("eventid"),
            "event_type": props.get("eventtype"),
            "name": props.get("name"),
            "country": props.get("country"),
            "alert_level": props.get("alertlevel"),
            "severity": props.get("severity"),
            "from_date": props.get("fromdate"),
            "to_date": props.get("todate"),
            "url": props.get("url"),
        })
    return {
        "source": "gdacs", "ok": True, "event_count": len(items),
        "events": items,
    }


def geoint_gdacs_event_detail(event_type: Any, event_id: Any, episode_id: Any = 1) -> dict[str, Any]:
    """Detalhe de um evento GDACS."""
    type_s = _validate_text(event_type, "event_type", max_len=5).upper()
    if type_s not in _GDACS_TYPES:
        raise ValidationError(
            "event_type deve ser EQ, TC, FL, VO, WF ou DR", field="event_type"
        )
    event = _validate_text(event_id, "event_id", max_len=20)
    episode = _validate_int(episode_id, "episode_id", minimum=1, maximum=100)
    params = urlencode({
        "eventtype": type_s, "eventid": event, "episodeid": str(episode),
    })
    payload = _fetch_json(
        "gdacs", f"{GDACS_URL}/geteventdata?{params}", GDACS_HOSTS, timeout=30.0
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("gdacs", "o GDACS retornou uma resposta inválida")
    properties = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
    return {
        "source": "gdacs", "ok": True, "event_type": type_s,
        "event_id": event, "episode_id": episode,
        "properties": properties,
    }


def geoint_gdacs_event_geometry(event_type: Any, event_id: Any, episode_id: Any = 1) -> dict[str, Any]:
    """Polígonos de área afetada de um evento GDACS."""
    type_s = _validate_text(event_type, "event_type", max_len=5).upper()
    if type_s not in _GDACS_TYPES:
        raise ValidationError(
            "event_type deve ser EQ, TC, FL, VO, WF ou DR", field="event_type"
        )
    event = _validate_text(event_id, "event_id", max_len=20)
    episode = _validate_int(episode_id, "episode_id", minimum=1, maximum=100)
    params = urlencode({
        "eventtype": type_s, "eventid": event, "episodeid": str(episode),
    })
    payload = _fetch_json(
        "gdacs", f"{GDACS_URL}/geteventgeometry?{params}", GDACS_HOSTS, timeout=30.0
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("gdacs", "o GDACS retornou uma resposta inválida")
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    return {
        "source": "gdacs", "ok": True, "event_type": type_s,
        "event_id": event, "episode_id": episode,
        "feature_count": len(features), "features": features,
    }


# ---------------------------------------------------------------------------
# INPE Queimadas, HDX, ReliefWeb, Marine Regions, biodiversidade, Commons
# ---------------------------------------------------------------------------

def _inpe_focos_csv(year: int, month: int) -> str | dict[str, Any]:
    """Baixa o CSV mensal de focos do INPE e devolve o texto (ou erro)."""
    filename = f"focos_mensal_BR_{year}{month:02d}.csv"
    url = f"{INPE_FOCOS_URL}/{filename}"
    return _fetch_text("inpe", url, INPE_HOSTS, timeout=60.0)


def _parse_inpe_focos(text: str) -> list[dict[str, Any]]:
    """Parseia o CSV de focos do INPE em lista de dicts."""
    rows: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        try:
            lat = float(row.get("latitude") or row.get("lat") or "")
            lon = float(row.get("longitude") or row.get("lon") or "")
        except (TypeError, ValueError):
            continue
        rows.append({
            "latitude": lat, "longitude": lon,
            "date": row.get("data") or row.get("acq_date"),
            "time": row.get("hora") or row.get("acq_time"),
            "satellite": row.get("satelite") or row.get("satellite"),
            "state": row.get("estado") or row.get("state"),
            "municipality": row.get("municipio") or row.get("municipality"),
            "biome": row.get("bioma") or row.get("biome"),
            "frp": _to_float(row.get("frp")),
        })
    return rows


def geoint_inpe_focos_br(
    year: Any, month: Any, *, state: Any = None, biome: Any = None,
    limit: Any = 100,
) -> dict[str, Any]:
    """Focos de calor no Brasil por mês/UF/bioma (INPE)."""
    year_i = _validate_int(year, "year", minimum=1998, maximum=2100)
    month_i = _validate_int(month, "month", minimum=1, maximum=12)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=5000)
    text = _inpe_focos_csv(year_i, month_i)
    if isinstance(text, dict):
        return text
    rows = _parse_inpe_focos(text)
    if state is not None:
        state_s = _validate_text(state, "state", max_len=5).upper()
        rows = [r for r in rows if (r.get("state") or "").upper() == state_s]
    if biome is not None:
        biome_s = _validate_text(biome, "biome", max_len=50).lower()
        rows = [r for r in rows if biome_s in (r.get("biome") or "").lower()]
    return {
        "source": "inpe", "ok": True, "year": year_i, "month": month_i,
        "focus_count": len(rows), "returned": len(rows[:limit_i]),
        "foci": rows[:limit_i],
    }


def geoint_inpe_focos_near(
    lat: Any, lon: Any, year: Any, month: Any, *, radius_km: Any = 50,
    limit: Any = 100,
) -> dict[str, Any]:
    """Focos de calor perto de um ponto no Brasil (filtra o CSV mensal)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=2000.0)
    year_i = _validate_int(year, "year", minimum=1998, maximum=2100)
    month_i = _validate_int(month, "month", minimum=1, maximum=12)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=5000)
    text = _inpe_focos_csv(year_i, month_i)
    if isinstance(text, dict):
        return text
    rows = _parse_inpe_focos(text)
    near: list[dict[str, Any]] = []
    for row in rows:
        dist = _haversine_km(lat_f, lon_f, row["latitude"], row["longitude"])
        if dist <= radius:
            row = dict(row)
            row["distance_km"] = round(dist, 2)
            near.append(row)
    near.sort(key=lambda r: r["distance_km"])
    return {
        "source": "inpe", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "year": year_i, "month": month_i,
        "radius_km": radius, "focus_count": len(near),
        "returned": len(near[:limit_i]), "foci": near[:limit_i],
    }


def geoint_hdx_dataset_search(
    query: Any, *, country: Any = None, limit: Any = 10
) -> dict[str, Any]:
    """Busca datasets humanitários no HDX por país/termo."""
    text = _validate_text(query, "query", max_len=200)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=50)
    params: dict[str, str] = {"q": text, "rows": str(limit_i)}
    if country is not None:
        params["fq"] = f"groups:{_validate_text(country, 'country', max_len=10).lower()}"
    payload = _fetch_json("hdx", f"{HDX_URL}?{urlencode(params)}", HDX_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("hdx", "o HDX retornou uma resposta inválida")
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    results = result.get("results") if isinstance(result.get("results"), list) else []
    items: list[dict[str, Any]] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        resources = entry.get("resources") if isinstance(entry.get("resources"), list) else []
        items.append({
            "id": entry.get("id"),
            "name": entry.get("name"),
            "title": entry.get("title"),
            "organization": (entry.get("organization") or {}).get("title")
            if isinstance(entry.get("organization"), dict) else None,
            "resources": [
                {"id": r.get("id"), "name": r.get("name"), "format": r.get("format"),
                 "url": r.get("url")}
                for r in resources if isinstance(r, dict)
            ],
        })
    return {
        "source": "hdx", "ok": True, "query": text,
        "dataset_count": len(items), "datasets": items,
    }


def geoint_hdx_resource_url(dataset: Any, resource: Any) -> dict[str, Any]:
    """Monta URL de download de um recurso HDX."""
    dataset_s = _validate_text(dataset, "dataset", max_len=200)
    resource_s = _validate_text(resource, "resource", max_len=200)
    url = (
        f"https://data.humdata.org/dataset/{quote(dataset_s, safe='')}"
        f"/resource/{quote(resource_s, safe='')}/download"
    )
    return {
        "source": "hdx", "ok": True, "dataset": dataset_s,
        "resource": resource_s, "download_url": url,
    }


def _reliefweb_search(
    endpoint: str, query: str, *, country: Any, limit: int
) -> dict[str, Any]:
    """Busca genérica na API ReliefWeb (disasters ou reports)."""
    body = {"query": {"value": query}, "limit": limit, "profile": "list"}
    filters: list[dict[str, Any]] = []
    if country is not None:
        filters.append({"field": "country", "value": _validate_text(country, "country", max_len=100)})
    if filters:
        body["filter"] = {"field": "country", "value": filters[0]["value"]} if len(filters) == 1 else {
            "operator": "AND", "conditions": filters,
        }
    payload = _fetch_json(
        "reliefweb", f"{RELIEFWEB_URL}/{endpoint}?appname=garbeige",
        RELIEFWEB_HOSTS, method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=json.dumps(body).encode("utf-8"),
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("reliefweb", "o ReliefWeb retornou uma resposta inválida")
    data = payload.get("data") if isinstance(payload.get("data"), list) else []
    items: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        fields = entry.get("fields") if isinstance(entry.get("fields"), dict) else {}
        items.append({
            "id": entry.get("id"),
            "title": fields.get("name") or fields.get("title"),
            "url": entry.get("href"),
            "date": (fields.get("date") or {}).get("created")
            if isinstance(fields.get("date"), dict) else None,
            "country": [c.get("name") for c in fields.get("country") or []
                        if isinstance(c, dict)],
            "type": [t.get("name") for t in fields.get("type") or []
                     if isinstance(t, dict)],
            "status": fields.get("status"),
        })
    return {
        "source": "reliefweb", "ok": True, "query": query,
        "result_count": len(items), "total": payload.get("totalCount"),
        "results": items,
    }


def geoint_reliefweb_disasters_near(
    country: Any, *, disaster_type: Any = None, limit: Any = 10
) -> dict[str, Any]:
    """Desastres por país/tipo via ReliefWeb."""
    country_s = _validate_text(country, "country", max_len=100)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=50)
    query = disaster_type or ""
    return _reliefweb_search("disasters", query, country=country_s, limit=limit_i)


def geoint_reliefweb_reports_search(
    query: Any, *, country: Any = None, limit: Any = 10
) -> dict[str, Any]:
    """Busca relatórios humanitários por termo/país."""
    text = _validate_text(query, "query", max_len=200)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=50)
    return _reliefweb_search("reports", text, country=country, limit=limit_i)


def geoint_marine_regions_at_point(lat: Any, lon: Any) -> dict[str, Any]:
    """O que o ponto é no mar (ZEE, mar territorial, alto-mar, área protegida)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    url = (
        f"{MARINE_REGIONS_URL}/getGazetteerRecordsByLatLong.json/"
        f"{lat_f:.6f}/{lon_f:.6f}/true/"
    )
    payload = _fetch_json("marine_regions", url, MARINE_REGIONS_HOSTS)
    if _is_error(payload):
        return payload
    records = payload if isinstance(payload, list) else []
    items: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        items.append({
            "mrgid": record.get("MRGID"),
            "name": record.get("gazetteerName"),
            "place_type": record.get("placeType"),
            "latitude": record.get("latitude"),
            "longitude": record.get("longitude"),
            "status": record.get("status"),
        })
    return {
        "source": "marine_regions", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "record_count": len(items), "records": items,
    }


def geoint_marine_regions_search(name: Any, *, limit: Any = 10) -> dict[str, Any]:
    """Busca no gazetteer marinho por nome."""
    text = _validate_text(name, "name", max_len=200)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=50)
    url = (
        f"{MARINE_REGIONS_URL}/getGazetteerRecordsByName.json/"
        f"{quote(text, safe='')}/true/"
    )
    payload = _fetch_json("marine_regions", url, MARINE_REGIONS_HOSTS)
    if _is_error(payload):
        return payload
    records = payload if isinstance(payload, list) else []
    items: list[dict[str, Any]] = []
    for record in records[:limit_i]:
        if not isinstance(record, dict):
            continue
        items.append({
            "mrgid": record.get("MRGID"),
            "name": record.get("gazetteerName"),
            "place_type": record.get("placeType"),
            "latitude": record.get("latitude"),
            "longitude": record.get("longitude"),
        })
    return {
        "source": "marine_regions", "ok": True, "name": text,
        "record_count": len(items), "records": items,
    }


def geoint_inaturalist_observations_near(
    lat: Any, lon: Any, *, radius_km: Any = 10, limit: Any = 20,
    taxon: Any = None,
) -> dict[str, Any]:
    """Observações de espécies perto do ponto (com foto e data)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=1000.0)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=50)
    params: dict[str, str] = {
        "lat": f"{lat_f:.6f}", "lng": f"{lon_f:.6f}",
        "radius": f"{radius:.1f}", "per_page": str(limit_i),
        "order_by": "observed_on", "order": "desc",
    }
    if taxon is not None:
        params["taxon_name"] = _validate_text(taxon, "taxon", max_len=100)
    payload = _fetch_json(
        "inaturalist", f"{INATURALIST_URL}?{urlencode(params)}", INATURALIST_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("inaturalist", "o iNaturalist retornou uma resposta inválida")
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    items: list[dict[str, Any]] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        taxon_info = entry.get("taxon") if isinstance(entry.get("taxon"), dict) else {}
        photos = entry.get("photos") if isinstance(entry.get("photos"), list) else []
        items.append({
            "id": entry.get("id"),
            "observed_on": entry.get("observed_on"),
            "taxon_name": taxon_info.get("name"),
            "common_name": taxon_info.get("preferred_common_name"),
            "latitude": (entry.get("geojson") or {}).get("coordinates", [None, None])[1]
            if isinstance(entry.get("geojson"), dict) else None,
            "longitude": (entry.get("geojson") or {}).get("coordinates", [None, None])[0]
            if isinstance(entry.get("geojson"), dict) else None,
            "photo_url": photos[0].get("url") if photos and isinstance(photos[0], dict) else None,
            "uri": entry.get("uri"),
        })
    return {
        "source": "inaturalist", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius,
        "observation_count": len(items), "observations": items,
    }


def geoint_gbif_occurrences_near(
    lat: Any, lon: Any, *, radius_km: Any = 10, limit: Any = 20
) -> dict[str, Any]:
    """Ocorrências de espécies perto do ponto (GBIF)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_radius_km(radius_km, maximum=1000.0)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    params = urlencode({
        "decimalLatitude": f"{lat_f:.6f}",
        "decimalLongitude": f"{lon_f:.6f}",
        "radius": f"{radius:.1f}",
        "limit": str(limit_i),
        "hasCoordinate": "true",
    })
    payload = _fetch_json("gbif", f"{GBIF_URL}?{params}", GBIF_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("gbif", "o GBIF retornou uma resposta inválida")
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    items: list[dict[str, Any]] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        items.append({
            "key": entry.get("key"),
            "species": entry.get("species"),
            "scientific_name": entry.get("scientificName"),
            "latitude": entry.get("decimalLatitude"),
            "longitude": entry.get("decimalLongitude"),
            "event_date": entry.get("eventDate"),
            "basis_of_record": entry.get("basisOfRecord"),
            "dataset": entry.get("datasetName"),
        })
    return {
        "source": "gbif", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_km": radius,
        "occurrence_count": len(items), "occurrences": items,
        "total_results": payload.get("count"),
    }


def geoint_wikimedia_commons_geoimages(
    lat: Any, lon: Any, *, radius_m: Any = 1000, limit: Any = 10
) -> dict[str, Any]:
    """Fotos do Wikimedia Commons georreferenciadas perto do ponto."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_number(radius_m, "radius_m")
    if not 1.0 <= radius <= 10000.0:
        raise ValidationError("radius_m deve estar entre 1 e 10000", field="radius_m")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=50)
    params = urlencode({
        "action": "query", "format": "json", "list": "geosearch",
        "gscoord": f"{lat_f:.6f}|{lon_f:.6f}",
        "gsradius": f"{radius:.0f}", "gslimit": str(limit_i),
        "gsnamespace": "6",
    })
    payload = _fetch_json(
        "wikimedia_commons", f"{COMMONS_URL}?{params}", COMMONS_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("wikimedia_commons", "o Commons retornou uma resposta inválida")
    query = payload.get("query") if isinstance(payload.get("query"), dict) else {}
    results = query.get("geosearch") if isinstance(query.get("geosearch"), list) else []
    items: list[dict[str, Any]] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        items.append({
            "page_id": entry.get("pageid"),
            "title": entry.get("title"),
            "latitude": entry.get("lat"),
            "longitude": entry.get("lon"),
            "distance_m": entry.get("dist"),
        })
    return {
        "source": "wikimedia_commons", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_m": radius,
        "image_count": len(items), "images": items,
    }


def geoint_wikimedia_commons_image_info(title: Any) -> dict[str, Any]:
    """Metadados de uma imagem do Commons (licença, autor, coordenadas)."""
    title_s = _validate_text(title, "title", max_len=500)
    if not title_s.lower().startswith("file:"):
        title_s = "File:" + title_s
    params = urlencode({
        "action": "query", "format": "json", "prop": "imageinfo",
        "iiprop": "url|size|extmetadata|user",
        "titles": title_s,
    })
    payload = _fetch_json(
        "wikimedia_commons", f"{COMMONS_URL}?{params}", COMMONS_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("wikimedia_commons", "o Commons retornou uma resposta inválida")
    query = payload.get("query") if isinstance(payload.get("query"), dict) else {}
    pages = query.get("pages") if isinstance(query.get("pages"), dict) else {}
    page = next(iter(pages.values()), {}) if pages else {}
    if not isinstance(page, dict) or "missing" in page:
        return _fail("wikimedia_commons", f"imagem não encontrada: {title_s}", status=404)
    info = page.get("imageinfo") if isinstance(page.get("imageinfo"), list) else []
    first = info[0] if info and isinstance(info[0], dict) else {}
    ext = first.get("extmetadata") if isinstance(first.get("extmetadata"), dict) else {}
    license_info = ext.get("LicenseShortName") if isinstance(ext.get("LicenseShortName"), dict) else {}
    artist = ext.get("Artist") if isinstance(ext.get("Artist"), dict) else {}
    gps = ext.get("GPSLatitude") if isinstance(ext.get("GPSLatitude"), dict) else {}
    gps_lon = ext.get("GPSLongitude") if isinstance(ext.get("GPSLongitude"), dict) else {}
    return {
        "source": "wikimedia_commons", "ok": True, "title": title_s,
        "url": first.get("url"),
        "width": first.get("width"), "height": first.get("height"),
        "size_bytes": first.get("size"),
        "uploader": first.get("user"),
        "license": license_info.get("value"),
        "artist": artist.get("value"),
        "gps_latitude": gps.get("value"),
        "gps_longitude": gps_lon.get("value"),
    }


# ---------------------------------------------------------------------------
# ISS e órbita (offline + Open Notify)
# ---------------------------------------------------------------------------

def geoint_iss_position_now() -> dict[str, Any]:
    """Posição atual da ISS (latitude, longitude, altitude aproximada)."""
    payload = _fetch_json(
        "open_notify", f"{OPEN_NOTIFY_URL}/iss-now.json", OPEN_NOTIFY_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("open_notify", "o Open Notify retornou uma resposta inválida")
    position = payload.get("iss_position") if isinstance(payload.get("iss_position"), dict) else {}
    return {
        "source": "open_notify", "ok": True,
        "latitude": _to_float(position.get("latitude")),
        "longitude": _to_float(position.get("longitude")),
        "timestamp": payload.get("timestamp"),
        "message": payload.get("message"),
    }


def geoint_iss_pass_times(lat: Any, lon: Any, *, passes: Any = 5) -> dict[str, Any]:
    """Próximas passagens visíveis da ISS sobre o ponto."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    passes_i = _validate_int(passes, "passes", minimum=1, maximum=100)
    params = urlencode({
        "lat": f"{lat_f:.6f}", "lon": f"{lon_f:.6f}", "n": str(passes_i),
    })
    payload = _fetch_json(
        "open_notify", f"{OPEN_NOTIFY_URL}/iss-pass.json?{params}", OPEN_NOTIFY_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("open_notify", "o Open Notify retornou uma resposta inválida")
    response = payload.get("response") if isinstance(payload.get("response"), list) else []
    items: list[dict[str, Any]] = []
    for entry in response:
        if not isinstance(entry, dict):
            continue
        items.append({
            "risetime": entry.get("risetime"),
            "duration_s": entry.get("duration"),
        })
    return {
        "source": "open_notify", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "pass_count": len(items), "passes": items,
    }


def geoint_tle_parse(tle_text: Any) -> dict[str, Any]:
    """Extrai os campos de um TLE (duas linhas)."""
    text = _validate_text(tle_text, "tle_text", max_len=1000)
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValidationError("TLE precisa de duas linhas", field="tle_text")
    line1, line2 = lines[0], lines[1]
    if not line1.startswith("1") or not line2.startswith("2"):
        raise ValidationError("linhas TLE devem começar com '1' e '2'", field="tle_text")
    try:
        sat_number = int(line1[2:7])
        epoch_year = int(line1[18:20])
        epoch_day = float(line1[20:32])
        inclination = float(line2[8:16])
        raan = float(line2[17:25])
        eccentricity = float("0." + line2[26:33].strip())
        arg_perigee = float(line2[34:42])
        mean_anomaly = float(line2[43:51])
        mean_motion = float(line2[52:63])
    except (ValueError, IndexError) as exc:
        raise ValidationError(f"TLE malformado: {exc}", field="tle_text") from exc
    return {
        "source": "offline", "ok": True,
        "satellite_number": sat_number,
        "classification": line1[7:8],
        "international_designator": line1[9:17].strip(),
        "epoch_year": 2000 + epoch_year if epoch_year < 57 else 1900 + epoch_year,
        "epoch_day": epoch_day,
        "inclination_deg": inclination,
        "raan_deg": raan,
        "eccentricity": eccentricity,
        "arg_perigee_deg": arg_perigee,
        "mean_anomaly_deg": mean_anomaly,
        "mean_motion_rev_per_day": mean_motion,
        "line1": line1,
        "line2": line2,
    }


def geoint_tle_checksum_validate(tle_text: Any) -> dict[str, Any]:
    """Valida o checksum das linhas do TLE (offline)."""
    text = _validate_text(tle_text, "tle_text", max_len=1000)
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValidationError("TLE precisa de duas linhas", field="tle_text")
    results: list[dict[str, Any]] = []
    for i, line in enumerate(lines[:2], start=1):
        if len(line) < 69:
            results.append({"line": i, "valid": False, "reason": "linha curta demais"})
            continue
        total = 0
        for char in line[:68]:
            if char.isdigit():
                total += int(char)
            elif char == "-":
                total += 1
        expected = total % 10
        actual = int(line[68]) if line[68].isdigit() else None
        results.append({
            "line": i, "valid": expected == actual,
            "expected": expected, "actual": actual,
        })
    return {
        "source": "offline", "ok": True,
        "all_valid": all(r["valid"] for r in results),
        "lines": results,
    }


def geoint_satellite_footprint(altitude_km: Any) -> dict[str, Any]:
    """Círculo de visibilidade (footprint) de um satélite pela altitude (offline)."""
    altitude = _validate_number(altitude_km, "altitude_km")
    if altitude <= 0:
        raise ValidationError("altitude_km deve ser positiva", field="altitude_km")
    ratio = _EARTH_RADIUS_KM / (_EARTH_RADIUS_KM + altitude)
    central_angle = math.acos(min(1.0, ratio))
    radius_km = central_angle * _EARTH_RADIUS_KM
    area_km2 = 2.0 * math.pi * _EARTH_RADIUS_KM ** 2 * (1.0 - math.cos(central_angle))
    return {
        "source": "offline", "ok": True, "altitude_km": altitude,
        "central_angle_deg": round(math.degrees(central_angle), 2),
        "footprint_radius_km": round(radius_km, 2),
        "footprint_area_km2": round(area_km2, 2),
        "horizon_elevation_deg": 0.0,
    }


def geoint_orbit_propagate_keplerian(
    tle_text: Any, *, minutes_ahead: Any = 0
) -> dict[str, Any]:
    """Propaga órbita kepleriana simplificada a partir de elementos orbitais (offline)."""
    parsed = geoint_tle_parse(tle_text)
    dt_min = _validate_number(minutes_ahead, "minutes_ahead")
    mean_motion = parsed["mean_motion_rev_per_day"]
    period_min = 1440.0 / mean_motion
    semi_major_km = (398600.4418 * (period_min * 60.0 / (2.0 * math.pi)) ** 2) ** (1.0 / 3.0)
    mean_anomaly = math.radians(parsed["mean_anomaly_deg"])
    mean_anomaly += 2.0 * math.pi * mean_motion * (dt_min / 1440.0)
    mean_anomaly %= 2.0 * math.pi
    ecc = parsed["eccentricity"]
    eccentric = mean_anomaly
    for _ in range(10):
        eccentric -= (eccentric - ecc * math.sin(eccentric) - mean_anomaly) / (1.0 - ecc * math.cos(eccentric))
    cos_true = (math.cos(eccentric) - ecc) / (1.0 - ecc * math.cos(eccentric))
    sin_true = (math.sqrt(1.0 - ecc * ecc) * math.sin(eccentric)) / (1.0 - ecc * math.cos(eccentric))
    true_anomaly = math.atan2(sin_true, cos_true)
    radius_km = semi_major_km * (1.0 - ecc * math.cos(eccentric))
    arg_lat = math.radians(parsed["arg_perigee_deg"]) + true_anomaly
    inc = math.radians(parsed["inclination_deg"])
    raan = math.radians(parsed["raan_deg"])
    x_orb = radius_km * math.cos(arg_lat)
    y_orb = radius_km * math.sin(arg_lat)
    x_eci = x_orb * math.cos(raan) - y_orb * math.cos(inc) * math.sin(raan)
    y_eci = x_orb * math.sin(raan) + y_orb * math.cos(inc) * math.cos(raan)
    z_eci = y_orb * math.sin(inc)
    # Converte ECI para lat/lon geodésica aproximada (ignora rotação da Terra).
    lat = math.degrees(math.asin(max(-1.0, min(1.0, z_eci / radius_km))))
    lon = (math.degrees(math.atan2(y_eci, x_eci)) + 540.0) % 360.0 - 180.0
    return {
        "source": "offline", "ok": True,
        "satellite_number": parsed["satellite_number"],
        "minutes_ahead": dt_min,
        "semi_major_axis_km": round(semi_major_km, 2),
        "orbital_period_min": round(period_min, 2),
        "altitude_km": round(radius_km - _EARTH_RADIUS_KM, 2),
        "latitude": round(lat, 4),
        "longitude": round(lon, 4),
        "eci_km": [round(x_eci, 2), round(y_eci, 2), round(z_eci, 2)],
        "method": "Kepler simplificado (sem SGP4, sem rotação da Terra)",
    }


__all__ = [
    "FETCH",
    "SOURCES",
    "geoint_geocode_photon",
    "geoint_reverse_geocode_photon",
    "geoint_geocode_structured_photon",
    "geoint_reverse_geocode_bigdatacloud",
    "geoint_gadm_boundary_url",
    "geoint_naturalearth_dataset_url",
    "geoint_openaddresses_dataset_url",
    "geoint_geofabrik_extract_url",
    "geoint_bbbike_extract_url",
    "geoint_overture_release_url",
    "geoint_admin_boundary_overpass",
    "geoint_elevation_opentopodata",
    "geoint_elevation_openmeteo",
    "geoint_elevation_usgs_epqs",
    "geoint_elevation_profile",
    "geoint_elevation_consensus",
    "geoint_slope_aspect_from_grid",
    "geoint_hillshade_from_grid",
    "geoint_terrain_ruggedness_index",
    "geoint_viewshed_simple",
    "geoint_line_of_sight_check",
    "geoint_copernicus_dem_url",
    "geoint_dem_tile_index",
    "geoint_bathymetry_etopo1",
    "geoint_route_osrm",
    "geoint_route_osrm_alternatives",
    "geoint_distance_matrix_osrm",
    "geoint_nearest_road_osrm",
    "geoint_match_track_osrm",
    "geoint_trip_route_osrm",
    "geoint_isochrone_valhalla",
    "geoint_route_valhalla",
    "geoint_overpass_buildings_in_bbox",
    "geoint_overpass_roads_in_bbox",
    "geoint_overpass_waterways_in_bbox",
    "geoint_overpass_amenities_near",
    "geoint_overpass_power_infrastructure",
    "geoint_overpass_railways_in_bbox",
    "geoint_overpass_airports_near",
    "geoint_overpass_coastline_near",
    "geoint_overpass_historic_sites_near",
    "geoint_overpass_change_since",
    "geoint_point_in_polygon",
    "geoint_polygon_area",
    "geoint_bbox_from_radius",
    "geoint_bearing_between_points",
    "geoint_destination_point",
    "geoint_cross_track_distance",
    "geoint_tile_xyz_from_latlon",
    "geoint_latlon_from_tile_xyz",
    "geoint_tile_bbox",
    "geoint_tiles_covering_bbox",
    "geoint_geohash_neighbors",
    "geoint_pluscode_encode",
    "geoint_pluscode_decode",
    "geoint_maidenhead_encode",
    "geoint_maidenhead_decode",
    "geoint_mgrs_encode",
    "geoint_mgrs_decode",
    "geoint_wgs84_to_web_mercator",
    "geoint_web_mercator_to_wgs84",
    "geoint_geojson_validate",
    "geoint_geojson_bbox",
    "geoint_geojson_simplify",
    "geoint_kml_to_geojson",
    "geoint_gpx_track_parse",
    "geoint_gpx_track_stats",
    "geoint_track_speed_profile",
    "geoint_track_simplify",
    "geoint_closest_point_on_segment",
    "geoint_route_elevation_profile",
    "geoint_air_quality_openmeteo",
    "geoint_air_quality_history_openmeteo",
    "geoint_marine_forecast_openmeteo",
    "geoint_flood_forecast_openmeteo",
    "geoint_solar_radiation_openmeteo",
    "geoint_nasa_power_point",
    "geoint_nasa_power_regional",
    "geoint_tides_noaa",
    "geoint_tide_station_near_noaa",
    "geoint_water_flow_usgs",
    "geoint_water_level_usgs",
    "geoint_earthquake_usgs_near",
    "geoint_earthquake_usgs_feed",
    "geoint_earthquake_emsc_near",
    "geoint_volcano_gvp_near",
    "geoint_volcano_gvp_eruptions",
    "geoint_eonet_events_near",
    "geoint_eonet_event_by_id",
    "geoint_eonet_categories",
    "geoint_gdacs_events",
    "geoint_gdacs_event_detail",
    "geoint_gdacs_event_geometry",
    "geoint_inpe_focos_br",
    "geoint_inpe_focos_near",
    "geoint_hdx_dataset_search",
    "geoint_hdx_resource_url",
    "geoint_reliefweb_disasters_near",
    "geoint_reliefweb_reports_search",
    "geoint_marine_regions_at_point",
    "geoint_marine_regions_search",
    "geoint_emodnet_bathymetry_url",
    "geoint_worldcover_url",
    "geoint_night_lights_black_marble_tile_url",
    "geoint_population_worldpop_url",
    "geoint_population_ghsl_url",
    "geoint_population_kontur_url",
    "geoint_inaturalist_observations_near",
    "geoint_gbif_occurrences_near",
    "geoint_wikimedia_commons_geoimages",
    "geoint_wikimedia_commons_image_info",
    "geoint_iss_position_now",
    "geoint_iss_pass_times",
    "geoint_orbit_propagate_keplerian",
    "geoint_tle_parse",
    "geoint_tle_checksum_validate",
    "geoint_satellite_footprint",
]
