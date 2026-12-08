"""IMINT — imagens de satélite, índices espectrais e foto de rua (expansão *INT).

Cobre busca de cenas STAC (Earth Search, Planetary Computer,
LandsatLook, NASA CMR, CBERS/BDC, OpenAerialMap, Umbra, ICEYE,
Maxar Open Data), tiles e snapshots (NASA GIBS, Esri World Imagery
e Wayback, OAM, AWS Landsat/Sentinel-2, EarthExplorer), análise de
imagem só com stdlib (decodificação PNG, NDVI/NDWI/NBR/NDBI/EVI/
SAVI/NDSI, detecção de mudança, histograma, nitidez, máscaras,
estatísticas zonais) e imagem de rua (KartaView, Panoramax),
além de sinais temporais (NDVI, desmate, queimada, inundação,
crescimento urbano, costa, neve).

Todas as consultas de rede passam por ``garbage_intel.net.fetch``
com ``allowed_hosts`` explícito. Só biblioteca padrão.

Limitação LGPD: só são usados dados de imagem e de satélite
públicos (cenas, tiles, fotos de rua com licença aberta). Nenhuma
função aqui identifica pessoas em imagens, faz busca facial ou
cruza imagem de rua com dado pessoal. Fotos de rua mostram lugares
públicos; rostos e placas não são extraídos nem correlacionados.
Chaves de API, quando opcionais, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com
``source`` e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido,
timeout) não levantam exceção: devolvem
``{\"source\": ..., \"ok\": False, \"error\": ...}``. Entrada local
inválida levanta ``ValidationError``.
"""

from __future__ import annotations

import json
import math
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from datetime import date, datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

EARTH_SEARCH_URL = "https://earth-search.aws.element84.com/v1/search"
EARTH_SEARCH_HOSTS = ("earth-search.aws.element84.com",)
PLANETARY_STAC_URL = "https://planetarycomputer.microsoft.com/api/stac/v1/search"
PLANETARY_COLLECTIONS_URL = "https://planetarycomputer.microsoft.com/api/stac/v1/collections"
PLANETARY_HOSTS = ("planetarycomputer.microsoft.com",)
LANDSATLOOK_URL = "https://landsatlook.usgs.gov/stac-server/search"
LANDSATLOOK_HOSTS = ("landsatlook.usgs.gov",)
NASA_CMR_URL = "https://cmr.earthdata.nasa.gov/search/granules.json"
NASA_CMR_HOSTS = ("cmr.earthdata.nasa.gov",)
CBERS_BDC_URL = "https://data.inpe.br/bdc/stac/v1/search"
CBERS_BDC_HOSTS = ("data.inpe.br",)
OAM_STAC_URL = "https://api.imagery.hotosm.org/stac/search"
OAM_HOSTS = ("api.imagery.hotosm.org", "tiles.openaerialmap.org")
UMBRA_STAC_URL = "https://open-data.umbra.space/stac/search"
UMBRA_HOSTS = ("open-data.umbra.space",)
ICEYE_CATALOG_URL = "https://iceye-open-data-catalog.s3.amazonaws.com/catalog.json"
ICEYE_HOSTS = ("iceye-open-data-catalog.s3.amazonaws.com",)
MAXAR_CATALOG_URL = "https://maxar-opendata.s3.amazonaws.com/events/catalog.json"
MAXAR_HOSTS = ("maxar-opendata.s3.amazonaws.com",)
GIBS_WMTS_URL = "https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/wmts.cgi"
GIBS_WMS_URL = "https://gibs.earthdata.nasa.gov/wms/epsg4326/best/wms.cgi"
GIBS_HOSTS = ("gibs.earthdata.nasa.gov",)
ESRI_TILE_URL = "https://services.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile"
ESRI_WAYBACK_URL = "https://wayback.maptiles.arcgis.com/arcgis/rest/services/World_Imagery/MapServer/tile"
ESRI_HOSTS = ("services.arcgisonline.com", "wayback.maptiles.arcgis.com")
KARTAVIEW_URL = "https://api.kartaview.org/2.0"
KARTAVIEW_HOSTS = ("api.kartaview.org", "tiles.kartaview.org")
PANORAMAX_URL = "https://api.panoramax.xyz/api"
PANORAMAX_HOSTS = ("api.panoramax.xyz",)

_MAX_ITEMS = 50
_MAX_BODY_BYTES = 8 * 1024 * 1024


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


def _to_float(value: Any) -> float | None:
    """Converte um valor para float ou devolve None."""
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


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


def _is_error(value: Any) -> bool:
    """Diz se um retorno de ``_fetch_*`` é um dict de erro remoto."""
    return isinstance(value, dict) and value.get("ok") is False


# ---------------------------------------------------------------------------
# Fontes (manifesto xint — módulo xint_imint, 16 fontes)
# ---------------------------------------------------------------------------

SOURCES: dict[str, dict] = {
    "earth_search": {
        "name": "Element 84 Earth Search (STAC)",
        "url": "https://earth-search.aws.element84.com/v1",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (STAC público)",
        "functions": [
            "imint_earth_search_sentinel2", "imint_earth_search_landsat",
            "imint_earth_search_sentinel1", "imint_stac_item_assets",
            "imint_stac_best_scene", "imint_earthsearch_stac_search",
            "imint_timeseries_ndvi", "imint_deforestation_signal",
            "imint_fire_scar_detect", "imint_flood_extent_estimate",
            "imint_urban_growth_signal", "imint_coastline_change_estimate",
            "imint_snow_cover_estimate",
        ],
    },
    "nasa_gibs": {
        "name": "NASA GIBS",
        "url": "https://gibs.earthdata.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "imint_gibs_tile_url", "imint_gibs_layers_list",
            "imint_gibs_wms_snapshot_url", "imint_gibs_layer_dates",
        ],
    },
    "esri_imagery": {
        "name": "Esri World Imagery",
        "url": "https://services.arcgisonline.com/ArcGIS/rest/services/World_Imagery",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (tiles)",
        "functions": ["imint_esri_imagery_tile_url"],
    },
    "esri_wayback": {
        "name": "Esri World Imagery Wayback",
        "url": "https://wayback.maptiles.arcgis.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (tiles de versões datadas)",
        "functions": [
            "imint_esri_wayback_tile_url", "imint_esri_wayback_app_url",
        ],
    },
    "openaerialmap": {
        "name": "OpenAerialMap / HOT Imagery",
        "url": "https://api.imagery.hotosm.org/stac",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (STAC + tiles)",
        "functions": [
            "imint_openaerialmap_search", "imint_openaerialmap_tile_url",
        ],
    },
    "maxar_open_data": {
        "name": "Vantor (Maxar) Open Data Program",
        "url": "https://maxar-opendata.s3.amazonaws.com/events/catalog.json",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (eventos de desastre)",
        "functions": [
            "imint_maxar_open_data_events", "imint_maxar_open_data_items",
            "imint_maxar_open_data_footprints",
        ],
    },
    "umbra_open_data": {
        "name": "Umbra Open Data",
        "url": "https://open-data.umbra.space",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (cenas SAR abertas)",
        "functions": ["imint_umbra_open_data_search"],
    },
    "iceye_open_data": {
        "name": "ICEYE Open Data",
        "url": "https://iceye-open-data-catalog.s3.amazonaws.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (cenas SAR abertas)",
        "functions": ["imint_iceye_open_data_search"],
    },
    "inpe_bdc": {
        "name": "INPE Brazil Data Cube (BDC)",
        "url": "https://data.inpe.br/bdc/stac/v1",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (STAC)",
        "functions": ["imint_cbers_bdc_search"],
    },
    "planetary_computer": {
        "name": "Microsoft Planetary Computer",
        "url": "https://planetarycomputer.microsoft.com/api/stac/v1",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (STAC; token opcional p/ download)",
        "functions": [
            "imint_planetary_computer_search", "imint_planetary_stac_search",
            "imint_planetary_stac_collections", "imint_timeseries_ndvi",
            "imint_deforestation_signal", "imint_fire_scar_detect",
            "imint_flood_extent_estimate", "imint_urban_growth_signal",
            "imint_coastline_change_estimate", "imint_snow_cover_estimate",
        ],
    },
    "usgs_earthexplorer": {
        "name": "USGS EarthExplorer",
        "url": "https://earthexplorer.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis na web; download pode pedir conta gratuita",
        "functions": ["imint_usgs_earthexplorer_url"],
    },
    "aws_open_data": {
        "name": "AWS Open Data — Landsat e Sentinel-2",
        "url": "https://registry.opendata.aws",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (buckets públicos)",
        "functions": [
            "imint_landsat_aws_scene_url", "imint_sentinel2_aws_tile_url",
            "imint_sentinel2_band_index",
        ],
    },
    "kartaview": {
        "name": "KartaView",
        "url": "https://api.kartaview.org/2.0",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "imint_kartaview_photos_near", "imint_kartaview_photo_by_id",
            "imint_kartaview_sequence_photos",
            "imint_kartaview_coverage_tile_url",
            "imint_streetlevel_coverage_compare",
        ],
    },
    "panoramax": {
        "name": "Panoramax",
        "url": "https://api.panoramax.xyz",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "imint_panoramax_photos_near", "imint_panoramax_photo_by_id",
            "imint_panoramax_instances_list",
            "imint_streetlevel_coverage_compare",
        ],
    },
    "landsatlook": {
        "name": "USGS LandsatLook (STAC)",
        "url": "https://landsatlook.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (STAC)",
        "functions": ["imint_landsatlook_stac_search"],
    },
    "nasa_cmr": {
        "name": "NASA CMR",
        "url": "https://cmr.earthdata.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["imint_nasa_cmr_search"],
    },
    "offline": {
        "name": "Offline (cálculo local)",
        "url": "",
        "needs_key": False,
        "free_tier": "Sem rede",
        "functions": [
            "imint_png_pixels_read", "imint_ndvi_from_bands",
            "imint_ndwi_from_bands", "imint_nbr_from_bands",
            "imint_ndbi_from_bands", "imint_evi_from_bands",
            "imint_savi_from_bands", "imint_ndsi_from_bands",
            "imint_change_detect_grids", "imint_change_map_stats",
            "imint_cloud_fraction_estimate", "imint_image_histogram",
            "imint_image_sharpness_estimate",
            "imint_image_brightness_stats", "imint_water_mask_from_ndwi",
            "imint_burn_scar_mask_from_nbr", "imint_grid_zonal_stats",
            "imint_tile_mosaic_grid", "imint_scene_footprint_overlap",
            "imint_before_after_pair", "imint_sentinel2_band_index",
            "imint_photo_heading_check",
            "imint_photo_shadow_length_estimate",
            "imint_timeseries_ndvi", "imint_deforestation_signal",
            "imint_fire_scar_detect", "imint_flood_extent_estimate",
            "imint_urban_growth_signal", "imint_coastline_change_estimate",
            "imint_snow_cover_estimate",
        ],
    },
}


# ---------------------------------------------------------------------------
# Busca STAC genérica e normalização de cenas
# ---------------------------------------------------------------------------

def _stac_search(
    source: str, url: str, hosts: tuple[str, ...], *,
    collections: list[str], bbox: tuple[float, float, float, float],
    start: date, end: date, limit: int,
    query: dict[str, Any] | None = None,
) -> Any | dict[str, Any]:
    """POST de busca STAC e devolve o JSON (ou erro)."""
    body_dict: dict[str, Any] = {
        "collections": collections,
        "bbox": list(bbox),
        "datetime": f"{start.isoformat()}T00:00:00Z/{end.isoformat()}T23:59:59Z",
        "limit": limit,
    }
    if query:
        body_dict["query"] = query
    return _fetch_json(
        source, url, hosts, method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=json.dumps(body_dict).encode("utf-8"), timeout=30.0,
    )


def _stac_items(payload: Any) -> list[dict[str, Any]]:
    """Normaliza os items de uma resposta STAC."""
    if not isinstance(payload, dict):
        return []
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        assets = feature.get("assets") if isinstance(feature.get("assets"), dict) else {}
        items.append({
            "id": feature.get("id"),
            "collection": feature.get("collection"),
            "datetime": props.get("datetime"),
            "cloud_cover": props.get("eo:cloud_cover"),
            "platform": props.get("platform"),
            "instruments": props.get("instruments"),
            "bbox": feature.get("bbox"),
            "asset_keys": sorted(assets.keys()),
            "assets": {
                key: (value.get("href") if isinstance(value, dict) else None)
                for key, value in assets.items()
            },
        })
    return items


def _stac_ok(
    source: str, payload: Any, *, collections: list[str],
    bbox: tuple[float, float, float, float], start: date, end: date,
) -> dict[str, Any]:
    """Monta o retorno padrão de uma busca STAC."""
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail(source, "o catálogo STAC retornou uma resposta inválida")
    items = _stac_items(payload)
    return {
        "source": source, "ok": True, "collections": collections,
        "bbox": list(bbox), "start_date": start.isoformat(),
        "end_date": end.isoformat(), "scene_count": len(items),
        "scenes": items,
    }


def _stac_args(
    bbox: Any, start_date: Any, end_date: Any, limit: Any
) -> tuple[tuple[float, float, float, float], date, date, int]:
    """Valida os argumentos comuns de busca STAC."""
    bbox_t = _validate_bbox(bbox)
    start_d, end_d = _validate_date_range(start_date, end_date)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    return bbox_t, start_d, end_d, limit_i


def imint_earth_search_sentinel2(
    bbox: Any, start_date: Any, end_date: Any, *,
    max_cloud: Any = 20, limit: Any = 10,
) -> dict[str, Any]:
    """Busca cenas Sentinel-2 por bbox/data/nuvens (Earth Search STAC)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    cloud = _validate_number(max_cloud, "max_cloud")
    if not 0.0 <= cloud <= 100.0:
        raise ValidationError("max_cloud deve estar entre 0 e 100", field="max_cloud")
    payload = _stac_search(
        "earth_search", EARTH_SEARCH_URL, EARTH_SEARCH_HOSTS,
        collections=["sentinel-2-l2a"], bbox=bbox_t, start=start_d,
        end=end_d, limit=limit_i,
        query={"eo:cloud_cover": {"lt": cloud}},
    )
    return _stac_ok(
        "earth_search", payload, collections=["sentinel-2-l2a"],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_earth_search_landsat(
    bbox: Any, start_date: Any, end_date: Any, *,
    max_cloud: Any = 20, limit: Any = 10,
) -> dict[str, Any]:
    """Busca cenas Landsat 8/9 por bbox/data/nuvens (Earth Search STAC)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    cloud = _validate_number(max_cloud, "max_cloud")
    if not 0.0 <= cloud <= 100.0:
        raise ValidationError("max_cloud deve estar entre 0 e 100", field="max_cloud")
    payload = _stac_search(
        "earth_search", EARTH_SEARCH_URL, EARTH_SEARCH_HOSTS,
        collections=["landsat-c2-l2"], bbox=bbox_t, start=start_d,
        end=end_d, limit=limit_i,
        query={"eo:cloud_cover": {"lt": cloud}},
    )
    return _stac_ok(
        "earth_search", payload, collections=["landsat-c2-l2"],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_earth_search_sentinel1(
    bbox: Any, start_date: Any, end_date: Any, *, limit: Any = 10
) -> dict[str, Any]:
    """Busca cenas Sentinel-1 (SAR) por bbox/data (Earth Search STAC)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    payload = _stac_search(
        "earth_search", EARTH_SEARCH_URL, EARTH_SEARCH_HOSTS,
        collections=["sentinel-1-grd"], bbox=bbox_t, start=start_d,
        end=end_d, limit=limit_i,
    )
    return _stac_ok(
        "earth_search", payload, collections=["sentinel-1-grd"],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_earthsearch_stac_search(
    bbox: Any, start_date: Any, end_date: Any, *,
    collections: Any = None, limit: Any = 10,
) -> dict[str, Any]:
    """Busca de cenas Sentinel-2/Landsat por área e período (Earth Search)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    if collections is None:
        colls = ["sentinel-2-l2a", "landsat-c2-l2"]
    else:
        if not isinstance(collections, (list, tuple)) or not collections:
            raise ValidationError("collections deve ser uma lista não vazia", field="collections")
        colls = [_validate_text(c, "collections", max_len=80) for c in collections]
    payload = _stac_search(
        "earth_search", EARTH_SEARCH_URL, EARTH_SEARCH_HOSTS,
        collections=colls, bbox=bbox_t, start=start_d, end=end_d,
        limit=limit_i,
    )
    return _stac_ok(
        "earth_search", payload, collections=colls,
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_planetary_computer_search(
    bbox: Any, start_date: Any, end_date: Any, *,
    collection: Any = "sentinel-2-l2a", max_cloud: Any = 20, limit: Any = 10,
) -> dict[str, Any]:
    """Busca cenas no STAC do Planetary Computer."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    coll = _validate_text(collection, "collection", max_len=80)
    cloud = _validate_number(max_cloud, "max_cloud")
    if not 0.0 <= cloud <= 100.0:
        raise ValidationError("max_cloud deve estar entre 0 e 100", field="max_cloud")
    payload = _stac_search(
        "planetary_computer", PLANETARY_STAC_URL, PLANETARY_HOSTS,
        collections=[coll], bbox=bbox_t, start=start_d, end=end_d,
        limit=limit_i, query={"eo:cloud_cover": {"lt": cloud}},
    )
    return _stac_ok(
        "planetary_computer", payload, collections=[coll],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_planetary_stac_search(
    bbox: Any, start_date: Any, end_date: Any, *,
    collection: Any = "sentinel-2-l2a", limit: Any = 10,
) -> dict[str, Any]:
    """Busca de cenas de satélite por área e período (Planetary Computer)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    coll = _validate_text(collection, "collection", max_len=80)
    payload = _stac_search(
        "planetary_computer", PLANETARY_STAC_URL, PLANETARY_HOSTS,
        collections=[coll], bbox=bbox_t, start=start_d, end=end_d,
        limit=limit_i,
    )
    return _stac_ok(
        "planetary_computer", payload, collections=[coll],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_planetary_stac_collections() -> dict[str, Any]:
    """Coleções disponíveis no catálogo STAC da Planetary Computer."""
    payload = _fetch_json(
        "planetary_computer", PLANETARY_COLLECTIONS_URL, PLANETARY_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail(
            "planetary_computer",
            "o Planetary Computer retornou uma resposta inválida",
        )
    collections = payload.get("collections") if isinstance(payload.get("collections"), list) else []
    items: list[dict[str, Any]] = []
    for entry in collections:
        if not isinstance(entry, dict):
            continue
        items.append({
            "id": entry.get("id"),
            "title": entry.get("title"),
            "description": entry.get("description"),
        })
    return {
        "source": "planetary_computer", "ok": True,
        "collection_count": len(items), "collections": items,
    }


def imint_landsatlook_stac_search(
    bbox: Any, start_date: Any, end_date: Any, *, limit: Any = 10
) -> dict[str, Any]:
    """Busca de cenas Landsat 8/9 por área e período."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    payload = _stac_search(
        "landsatlook", LANDSATLOOK_URL, LANDSATLOOK_HOSTS,
        collections=["landsat-c2-l2"], bbox=bbox_t, start=start_d,
        end=end_d, limit=limit_i,
    )
    return _stac_ok(
        "landsatlook", payload, collections=["landsat-c2-l2"],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_nasa_cmr_search(
    bbox: Any, start_date: Any, end_date: Any, *,
    collection_concept_id: Any = "C2021957657-LPCLOUD", limit: Any = 10,
) -> dict[str, Any]:
    """Busca de granules de observação da Terra da NASA por coleção e área."""
    west, south, east, north = _validate_bbox(bbox)
    start_d, end_d = _validate_date_range(start_date, end_date)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    concept = _validate_text(collection_concept_id, "collection_concept_id", max_len=80)
    params = urlencode({
        "collection_concept_id": concept,
        "bounding_box": f"{west:.6f},{south:.6f},{east:.6f},{north:.6f}",
        "temporal": f"{start_d.isoformat()}T00:00:00Z,{end_d.isoformat()}T23:59:59Z",
        "page_size": str(limit_i),
    })
    payload = _fetch_json(
        "nasa_cmr", f"{NASA_CMR_URL}?{params}", NASA_CMR_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("nasa_cmr", "o NASA CMR retornou uma resposta inválida")
    entries = payload.get("feed", {}).get("entry") if isinstance(payload.get("feed"), dict) else []
    items: list[dict[str, Any]] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        links = entry.get("links") if isinstance(entry.get("links"), list) else []
        items.append({
            "id": entry.get("id"),
            "title": entry.get("title"),
            "time_start": entry.get("time_start"),
            "time_end": entry.get("time_end"),
            "dataset_id": entry.get("dataset_id"),
            "links": [link.get("href") for link in links if isinstance(link, dict)],
        })
    return {
        "source": "nasa_cmr", "ok": True, "collection": concept,
        "bbox": [west, south, east, north],
        "start_date": start_d.isoformat(), "end_date": end_d.isoformat(),
        "granule_count": len(items), "granules": items,
    }


_CBERS_COLLECTIONS = {
    "CBERS4-AWFI", "CBERS4-MUX", "CBERS4-PAN5M", "CBERS4-PAN10M",
    "CBERS4A-WFI", "CBERS4A-MUX", "CBERS4A-WPM",
    "AMAZONIA1-WFI",
}


def imint_cbers_bdc_search(
    bbox: Any, start_date: Any, end_date: Any, *,
    collection: Any = "CBERS4A-WFI", limit: Any = 10,
) -> dict[str, Any]:
    """Busca cenas CBERS-4/4A e Amazônia-1 (INPE BDC STAC)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    coll = _validate_text(collection, "collection", max_len=40).upper()
    if coll not in _CBERS_COLLECTIONS:
        raise ValidationError(
            "collection desconhecida; use: " + ", ".join(sorted(_CBERS_COLLECTIONS)),
            field="collection",
        )
    payload = _stac_search(
        "inpe_bdc", CBERS_BDC_URL, CBERS_BDC_HOSTS,
        collections=[coll], bbox=bbox_t, start=start_d, end=end_d,
        limit=limit_i,
    )
    return _stac_ok(
        "inpe_bdc", payload, collections=[coll],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_openaerialmap_search(
    bbox: Any, start_date: Any, end_date: Any, *, limit: Any = 10
) -> dict[str, Any]:
    """Busca imagens aéreas/drone por bbox/data (STAC OAM)."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    payload = _stac_search(
        "openaerialmap", OAM_STAC_URL, OAM_HOSTS,
        collections=["openaerialmap"], bbox=bbox_t, start=start_d,
        end=end_d, limit=limit_i,
    )
    return _stac_ok(
        "openaerialmap", payload, collections=["openaerialmap"],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_umbra_open_data_search(
    bbox: Any, start_date: Any, end_date: Any, *, limit: Any = 10
) -> dict[str, Any]:
    """Busca cenas SAR abertas Umbra por bbox/data."""
    bbox_t, start_d, end_d, limit_i = _stac_args(bbox, start_date, end_date, limit)
    payload = _stac_search(
        "umbra_open_data", UMBRA_STAC_URL, UMBRA_HOSTS,
        collections=["umbra-open-data"], bbox=bbox_t, start=start_d,
        end=end_d, limit=limit_i,
    )
    return _stac_ok(
        "umbra_open_data", payload, collections=["umbra-open-data"],
        bbox=bbox_t, start=start_d, end=end_d,
    )


def imint_iceye_open_data_search(
    bbox: Any, start_date: Any, end_date: Any, *, limit: Any = 10
) -> dict[str, Any]:
    """Busca cenas SAR abertas ICEYE por bbox/data."""
    west, south, east, north = _validate_bbox(bbox)
    start_d, end_d = _validate_date_range(start_date, end_date)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    payload = _fetch_json("iceye_open_data", ICEYE_CATALOG_URL, ICEYE_HOSTS)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("iceye_open_data", "o catálogo ICEYE retornou uma resposta inválida")
    links = payload.get("links") if isinstance(payload.get("links"), list) else []
    items: list[dict[str, Any]] = []
    for link in links:
        if not isinstance(link, dict) or link.get("rel") != "item":
            continue
        href = link.get("href") or ""
        title = link.get("title") or ""
        items.append({"title": title, "href": href})
        if len(items) >= limit_i:
            break
    return {
        "source": "iceye_open_data", "ok": True,
        "bbox": [west, south, east, north],
        "start_date": start_d.isoformat(), "end_date": end_d.isoformat(),
        "scene_count": len(items), "scenes": items,
        "note": (
            "O catálogo aberto da ICEYE é uma lista de cenas por evento; "
            "a filtragem por bbox/data é feita no item (href) de cada cena."
        ),
    }


def imint_stac_item_assets(item: Any) -> dict[str, Any]:
    """Extrai as URLs de assets (bandas, visual, metadados) de um item STAC."""
    if not isinstance(item, dict):
        raise ValidationError("item deve ser um objeto STAC", field="item")
    assets = item.get("assets") if isinstance(item.get("assets"), dict) else {}
    extracted: dict[str, dict[str, Any]] = {}
    for key, value in assets.items():
        if not isinstance(value, dict):
            continue
        extracted[key] = {
            "href": value.get("href"),
            "type": value.get("type"),
            "title": value.get("title"),
            "roles": value.get("roles"),
        }
    return {
        "source": "offline", "ok": True, "id": item.get("id"),
        "collection": item.get("collection"),
        "asset_count": len(extracted), "assets": extracted,
    }


def imint_stac_best_scene(scenes: Any) -> dict[str, Any]:
    """Escolhe a melhor cena de uma lista (menos nuvens, mais recente)."""
    if not isinstance(scenes, (list, tuple)) or not scenes:
        raise ValidationError("scenes deve ser uma lista não vazia", field="scenes")
    best = None
    best_key = None
    for scene in scenes:
        if not isinstance(scene, dict):
            continue
        cloud = scene.get("cloud_cover")
        cloud_v = float(cloud) if isinstance(cloud, (int, float)) else 100.0
        when = str(scene.get("datetime") or "")
        key = (cloud_v, when)
        if best_key is None or key < best_key:
            best_key = key
            best = scene
    if best is None:
        raise ValidationError("nenhuma cena válida na lista", field="scenes")
    return {
        "source": "offline", "ok": True, "scene_count": len(scenes),
        "best": best,
    }


# ---------------------------------------------------------------------------
# Maxar Open Data (eventos de desastre)
# ---------------------------------------------------------------------------

def imint_maxar_open_data_events(*, limit: Any = 20) -> dict[str, Any]:
    """Lista os eventos do catálogo aberto Vantor/Maxar (desastres)."""
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    payload = _fetch_json(
        "maxar_open_data", MAXAR_CATALOG_URL, MAXAR_HOSTS, timeout=30.0
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("maxar_open_data", "o catálogo Maxar retornou uma resposta inválida")
    links = payload.get("links") if isinstance(payload.get("links"), list) else []
    events: list[dict[str, Any]] = []
    for link in links:
        if not isinstance(link, dict) or link.get("rel") != "child":
            continue
        events.append({
            "id": link.get("title"),
            "href": link.get("href"),
        })
        if len(events) >= limit_i:
            break
    return {
        "source": "maxar_open_data", "ok": True,
        "event_count": len(events), "events": events,
    }


def _maxar_event_catalog(event_id: str) -> Any | dict[str, Any]:
    """Busca o catálogo STAC de um evento Maxar."""
    url = f"https://maxar-opendata.s3.amazonaws.com/events/{quote(event_id, safe='')}/catalog.json"
    return _fetch_json("maxar_open_data", url, MAXAR_HOSTS, timeout=30.0)


def imint_maxar_open_data_items(event_id: Any, *, limit: Any = 20) -> dict[str, Any]:
    """Itens (tiles) de um evento Maxar."""
    event = _validate_text(event_id, "event_id", max_len=200)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    payload = _maxar_event_catalog(event)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("maxar_open_data", "o catálogo do evento retornou uma resposta inválida")
    links = payload.get("links") if isinstance(payload.get("links"), list) else []
    items: list[dict[str, Any]] = []
    for link in links:
        if not isinstance(link, dict) or link.get("rel") != "item":
            continue
        items.append({"title": link.get("title"), "href": link.get("href")})
        if len(items) >= limit_i:
            break
    return {
        "source": "maxar_open_data", "ok": True, "event": event,
        "item_count": len(items), "items": items,
    }


def imint_maxar_open_data_footprints(event_id: Any) -> dict[str, Any]:
    """Footprints GeoJSON de um evento Maxar."""
    event = _validate_text(event_id, "event_id", max_len=200)
    payload = _maxar_event_catalog(event)
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("maxar_open_data", "o catálogo do evento retornou uma resposta inválida")
    links = payload.get("links") if isinstance(payload.get("links"), list) else []
    footprints: list[dict[str, Any]] = []
    for link in links:
        if not isinstance(link, dict):
            continue
        if "footprint" in str(link.get("title", "")).lower() or str(link.get("href", "")).endswith(".geojson"):
            footprints.append({"title": link.get("title"), "href": link.get("href")})
    return {
        "source": "maxar_open_data", "ok": True, "event": event,
        "footprint_count": len(footprints), "footprints": footprints,
    }


# ---------------------------------------------------------------------------
# GIBS, Esri, OAM, AWS, EarthExplorer — URLs de tiles e snapshots
# ---------------------------------------------------------------------------

def _validate_zoom(zoom: Any) -> int:
    """Valida um nível de zoom de slippy map (0 a 19)."""
    return _validate_int(zoom, "zoom", minimum=0, maximum=19)


def _validate_tile_xyz(z: Any, x: Any, y: Any) -> tuple[int, int, int]:
    """Valida z/x/y de um tile."""
    z_i = _validate_zoom(z)
    limit = 2 ** z_i
    x_i = _validate_int(x, "x", minimum=0, maximum=limit - 1)
    y_i = _validate_int(y, "y", minimum=0, maximum=limit - 1)
    return z_i, x_i, y_i


def imint_gibs_tile_url(
    layer: Any, date_str: Any, z: Any, x: Any, y: Any, *,
    tile_matrix_set: Any = "GoogleMapsCompatible_Level9",
) -> dict[str, Any]:
    """Monta URL de tile WMTS do GIBS por camada/data/zoom."""
    layer_s = _validate_text(layer, "layer", max_len=120)
    if not re.fullmatch(r"[A-Za-z0-9_]+", layer_s):
        raise ValidationError("layer inválida", field="layer")
    when = _validate_date(date_str, "date_str")
    z_i, x_i, y_i = _validate_tile_xyz(z, x, y)
    tms = _validate_text(tile_matrix_set, "tile_matrix_set", max_len=60)
    url = (
        f"https://gibs.earthdata.nasa.gov/wmts/epsg3857/best/{layer_s}/default/"
        f"{when.isoformat()}/{tms}/{z_i}/{y_i}/{x_i}.jpg"
    )
    return {
        "source": "nasa_gibs", "ok": True, "layer": layer_s,
        "date": when.isoformat(), "z": z_i, "x": x_i, "y": y_i,
        "tile_url": url,
    }


def _xml_local(tag: str) -> str:
    """Nome local de uma tag XML (sem namespace)."""
    return tag.rsplit("}", 1)[-1]


def imint_gibs_layers_list() -> dict[str, Any]:
    """Lista as camadas do GIBS a partir do GetCapabilities."""
    params = urlencode({"SERVICE": "WMTS", "REQUEST": "GetCapabilities"})
    result = _fetch_safe(
        "nasa_gibs", f"{GIBS_WMTS_URL}?{params}", GIBS_HOSTS, timeout=30.0
    )
    if isinstance(result, dict):
        return result
    if result.status >= 400:
        return _remote_error("nasa_gibs", result)
    try:
        root = ET.fromstring(result.body.decode("utf-8", errors="replace"))
    except ET.ParseError:
        return _fail("nasa_gibs", "o GIBS retornou XML inválido", status=result.status)
    layers: list[dict[str, Any]] = []
    for element in root.iter():
        if _xml_local(element.tag) != "Layer":
            continue
        identifier = None
        title = None
        for child in element:
            local = _xml_local(child.tag)
            if local == "Identifier":
                identifier = child.text
            elif local == "Title":
                title = child.text
        if identifier:
            layers.append({"id": identifier, "title": title})
    return {
        "source": "nasa_gibs", "ok": True, "layer_count": len(layers),
        "layers": layers,
    }


def imint_gibs_wms_snapshot_url(
    layer: Any, date_str: Any, bbox: Any, *,
    width: Any = 1024, height: Any = 768,
) -> dict[str, Any]:
    """Monta URL WMS GetMap do GIBS (uma imagem da bbox numa data)."""
    layer_s = _validate_text(layer, "layer", max_len=120)
    if not re.fullmatch(r"[A-Za-z0-9_]+", layer_s):
        raise ValidationError("layer inválida", field="layer")
    when = _validate_date(date_str, "date_str")
    west, south, east, north = _validate_bbox(bbox)
    width_i = _validate_int(width, "width", minimum=64, maximum=4096)
    height_i = _validate_int(height, "height", minimum=64, maximum=4096)
    params = urlencode({
        "SERVICE": "WMS", "VERSION": "1.3.0", "REQUEST": "GetMap",
        "LAYERS": layer_s, "TIME": when.isoformat(),
        "BBOX": f"{south:.6f},{west:.6f},{north:.6f},{east:.6f}",
        "CRS": "EPSG:4326", "WIDTH": str(width_i), "HEIGHT": str(height_i),
        "FORMAT": "image/png",
    })
    return {
        "source": "nasa_gibs", "ok": True, "layer": layer_s,
        "date": when.isoformat(), "bbox": [west, south, east, north],
        "snapshot_url": f"{GIBS_WMS_URL}?{params}",
    }


def imint_gibs_layer_dates(layer: Any) -> dict[str, Any]:
    """Datas disponíveis de uma camada GIBS (DescribeDomains)."""
    layer_s = _validate_text(layer, "layer", max_len=120)
    if not re.fullmatch(r"[A-Za-z0-9_]+", layer_s):
        raise ValidationError("layer inválida", field="layer")
    params = urlencode({
        "SERVICE": "WMS", "VERSION": "1.3.0", "REQUEST": "DescribeDomains",
        "LAYERS": layer_s,
    })
    result = _fetch_safe(
        "nasa_gibs", f"{GIBS_WMS_URL}?{params}", GIBS_HOSTS, timeout=30.0
    )
    if isinstance(result, dict):
        return result
    if result.status >= 400:
        return _remote_error("nasa_gibs", result)
    text = result.body.decode("utf-8", errors="replace")
    dates = sorted(set(re.findall(r"\d{4}-\d{2}-\d{2}", text)))
    return {
        "source": "nasa_gibs", "ok": True, "layer": layer_s,
        "date_count": len(dates),
        "first_date": dates[0] if dates else None,
        "last_date": dates[-1] if dates else None,
        "dates": dates,
    }


def imint_esri_imagery_tile_url(z: Any, x: Any, y: Any) -> dict[str, Any]:
    """Monta URL de tile do Esri World Imagery atual."""
    z_i, x_i, y_i = _validate_tile_xyz(z, x, y)
    return {
        "source": "esri_imagery", "ok": True, "z": z_i, "x": x_i, "y": y_i,
        "tile_url": f"{ESRI_TILE_URL}/{z_i}/{y_i}/{x_i}",
    }


def imint_esri_wayback_tile_url(release: Any, z: Any, x: Any, y: Any) -> dict[str, Any]:
    """Monta URL de tile de uma versão datada do Wayback."""
    release_s = _validate_text(release, "release", max_len=20)
    if not re.fullmatch(r"[0-9]+", release_s):
        raise ValidationError("release deve ser o número da versão (ex.: 12345)", field="release")
    z_i, x_i, y_i = _validate_tile_xyz(z, x, y)
    return {
        "source": "esri_wayback", "ok": True, "release": release_s,
        "z": z_i, "x": x_i, "y": y_i,
        "tile_url": f"{ESRI_WAYBACK_URL}/{release_s}/{z_i}/{y_i}/{x_i}",
    }


def imint_esri_wayback_app_url(lat: Any, lon: Any, *, zoom: Any = 12) -> dict[str, Any]:
    """Monta URL do app Wayback para comparar a área."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    zoom_i = _validate_zoom(zoom)
    params = urlencode({
        "mapCenter": f"{lat_f:.6f},{lon_f:.6f},{zoom_i}",
    })
    return {
        "source": "esri_wayback", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "zoom": zoom_i,
        "app_url": f"https://livingatlas.arcgis.com/wayback/#{params}",
    }


def imint_openaerialmap_tile_url(z: Any, x: Any, y: Any) -> dict[str, Any]:
    """Monta URL de tile do mosaico global OAM."""
    z_i, x_i, y_i = _validate_tile_xyz(z, x, y)
    return {
        "source": "openaerialmap", "ok": True, "z": z_i, "x": x_i, "y": y_i,
        "tile_url": f"https://tiles.openaerialmap.org/{z_i}/{x_i}/{y_i}.png",
    }


def imint_landsat_aws_scene_url(scene_id: Any, *, band: Any = "B4") -> dict[str, Any]:
    """Monta URL de cena Landsat no bucket público AWS."""
    scene = _validate_text(scene_id, "scene_id", max_len=60).upper()
    match = re.fullmatch(r"L[COTEM][0-9]{2}_[A-Z0-9]{4}_(\d{3})(\d{3})_\d{8}_\d{8}_\d{2}_(T1|T2|RT)", scene)
    if not match:
        raise ValidationError("scene_id Landsat inválido (ex.: LC08_L1TP_...)", field="scene_id")
    path, row = match.group(1), match.group(2)
    sensor = scene[2:4]
    band_s = _validate_text(band, "band", max_len=10).upper()
    if not re.fullmatch(r"B\d{1,2}[A-Z]?", band_s):
        raise ValidationError("band inválida (ex.: B4)", field="band")
    url = (
        f"https://landsat-pds.s3.amazonaws.com/c1/L{sensor}/{path}/{row}/"
        f"{scene}/{scene}_{band_s}.TIF"
    )
    return {
        "source": "aws_open_data", "ok": True, "scene_id": scene,
        "path": path, "row": row, "band": band_s, "scene_url": url,
    }


def imint_sentinel2_aws_tile_url(
    tile_id: Any, date_str: Any, *, band: Any = "B04"
) -> dict[str, Any]:
    """Monta URL de tile Sentinel-2 no bucket público AWS."""
    tile = _validate_text(tile_id, "tile_id", max_len=10).upper()
    match = re.fullmatch(r"(\d{2})([C-HJ-NP-X])([A-Z]{2})", tile)
    if not match:
        raise ValidationError("tile_id inválido (ex.: 33TUG)", field="tile_id")
    when = _validate_date(date_str, "date_str")
    band_s = _validate_text(band, "band", max_len=10).upper()
    if not re.fullmatch(r"B0[1-9]|B1[0-2]|B8A|TCI", band_s):
        raise ValidationError("band inválida (ex.: B04)", field="band")
    utm, lat_band, square = match.group(1), match.group(2), match.group(3)
    url = (
        f"https://sentinel-s2-l2a.s3.amazonaws.com/tiles/{utm}/{lat_band}/{square}/"
        f"{when.year}/{when.month}/{when.day}/0/{band_s}.jp2"
    )
    return {
        "source": "aws_open_data", "ok": True, "tile_id": tile,
        "date": when.isoformat(), "band": band_s, "tile_url": url,
    }


def imint_usgs_earthexplorer_url(
    lat: Any, lon: Any, *, start_date: Any = None, end_date: Any = None
) -> dict[str, Any]:
    """Monta URL de busca no EarthExplorer para a área/data."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    params: dict[str, str] = {"lat": f"{lat_f:.6f}", "lng": f"{lon_f:.6f}"}
    if start_date is not None:
        params["start"] = _validate_date(start_date, "start_date").isoformat()
    if end_date is not None:
        params["end"] = _validate_date(end_date, "end_date").isoformat()
    return {
        "source": "usgs_earthexplorer", "ok": True, "latitude": lat_f,
        "longitude": lon_f,
        "search_url": f"https://earthexplorer.usgs.gov/?{urlencode(params)}",
        "note": "O EarthExplorer é um app web; a URL abre a busca centrada no ponto.",
    }


# ---------------------------------------------------------------------------
# PNG (só stdlib) e índices espectrais
# ---------------------------------------------------------------------------

def _paeth(a: int, b: int, c: int) -> int:
    """Preditor de Paeth (filtro PNG)."""
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png(data: bytes) -> tuple[int, int, list[list[tuple[int, int, int]]]]:
    """Decodifica PNG (RGB/RGBA/cinza/paleta, sem entrelaçamento) com stdlib."""
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValidationError("bytes inválidos (não é um PNG)", field="png_bytes")
    pos = 8
    width = height = 0
    bit_depth = 8
    color_type = 2
    palette: list[tuple[int, int, int]] = []
    idat = b""
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        chunk_type = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if chunk_type == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", chunk[:10])
            if bit_depth not in (1, 2, 4, 8, 16):
                raise ValidationError("bit depth PNG não suportado", field="png_bytes")
            interlace = chunk[12] if len(chunk) > 12 else 0
            if interlace != 0:
                raise ValidationError("PNG entrelaçado não é suportado", field="png_bytes")
        elif chunk_type == b"PLTE":
            palette = [
                (chunk[i], chunk[i + 1], chunk[i + 2])
                for i in range(0, len(chunk) - 2, 3)
            ]
        elif chunk_type == b"IDAT":
            idat += chunk
        elif chunk_type == b"IEND":
            break
        pos += 12 + length
    if width == 0 or height == 0:
        raise ValidationError("PNG sem IHDR válido", field="png_bytes")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    bits_per_pixel = channels * bit_depth
    bytes_per_pixel = max(1, (bits_per_pixel + 7) // 8)
    try:
        raw = zlib.decompress(idat)
    except zlib.error as exc:
        raise ValidationError(f"PNG com dados comprimidos inválidos: {exc}", field="png_bytes") from exc
    stride = (width * bits_per_pixel + 7) // 8
    rows: list[list[tuple[int, int, int]]] = []
    prev = bytearray(stride)
    offset = 0
    for _ in range(height):
        if offset >= len(raw):
            raise ValidationError("PNG truncado", field="png_bytes")
        filter_type = raw[offset]
        offset += 1
        line = bytearray(raw[offset:offset + stride])
        offset += stride
        if len(line) < stride:
            raise ValidationError("PNG truncado", field="png_bytes")
        if filter_type == 1:
            for i in range(bytes_per_pixel, stride):
                line[i] = (line[i] + line[i - bytes_per_pixel]) & 0xFF
        elif filter_type == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif filter_type == 3:
            for i in range(stride):
                left = line[i - bytes_per_pixel] if i >= bytes_per_pixel else 0
                line[i] = (line[i] + ((left + prev[i]) // 2)) & 0xFF
        elif filter_type == 4:
            for i in range(stride):
                a = line[i - bytes_per_pixel] if i >= bytes_per_pixel else 0
                b = prev[i]
                c = prev[i - bytes_per_pixel] if i >= bytes_per_pixel else 0
                line[i] = (line[i] + _paeth(a, b, c)) & 0xFF
        elif filter_type != 0:
            raise ValidationError(f"filtro PNG desconhecido: {filter_type}", field="png_bytes")
        prev = line
        pixels: list[tuple[int, int, int]] = []
        if bit_depth == 8:
            for x in range(width):
                base = x * channels
                if color_type == 0:
                    v = line[base]
                    pixels.append((v, v, v))
                elif color_type == 2:
                    pixels.append((line[base], line[base + 1], line[base + 2]))
                elif color_type == 3:
                    idx = line[base]
                    pixels.append(palette[idx] if idx < len(palette) else (0, 0, 0))
                elif color_type == 4:
                    v = line[base]
                    pixels.append((v, v, v))
                else:
                    pixels.append((line[base], line[base + 1], line[base + 2]))
        elif bit_depth == 16:
            for x in range(width):
                base = x * channels * 2
                if color_type == 0:
                    v = line[base]  # byte alto
                    pixels.append((v, v, v))
                elif color_type in (2, 6):
                    pixels.append((line[base], line[base + 2], line[base + 4]))
                else:
                    v = line[base]
                    pixels.append((v, v, v))
        else:
            # bit depth 1/2/4: só cinza ou paleta, um pixel por vez.
            total_bits = width * bits_per_pixel
            for x in range(width):
                bit_pos = x * bits_per_pixel
                byte_idx = bit_pos // 8
                shift = 8 - bit_depth - (bit_pos % 8)
                value = (line[byte_idx] >> shift) & ((1 << bit_depth) - 1)
                if color_type == 3:
                    pixels.append(palette[value] if value < len(palette) else (0, 0, 0))
                else:
                    scale = 255 // ((1 << bit_depth) - 1)
                    pixels.append((value * scale, value * scale, value * scale))
            _ = total_bits
        rows.append(pixels)
    return width, height, rows


def imint_png_pixels_read(png_bytes: Any) -> dict[str, Any]:
    """Decodifica PNG (RGB/RGBA, sem entrelaçamento) só com stdlib (zlib/struct)."""
    if not isinstance(png_bytes, (bytes, bytearray)):
        raise ValidationError("png_bytes deve ser bytes", field="png_bytes")
    width, height, rows = _decode_png(bytes(png_bytes))
    return {
        "source": "offline", "ok": True, "width": width, "height": height,
        "pixels": rows,
    }


def _validate_band(values: Any, field: str) -> list[float]:
    """Valida uma banda (lista de números) e devolve floats."""
    if not isinstance(values, (list, tuple)) or not values:
        raise ValidationError(f"{field} deve ser uma lista não vazia de números", field=field)
    return [_validate_number(v, field) for v in values]


def _validate_band_pair(a: Any, b: Any, field_a: str, field_b: str) -> tuple[list[float], list[float]]:
    """Valida duas bandas do mesmo tamanho."""
    band_a = _validate_band(a, field_a)
    band_b = _validate_band(b, field_b)
    if len(band_a) != len(band_b):
        raise ValidationError("as bandas devem ter o mesmo tamanho", field=field_b)
    return band_a, band_b


def _index_stats(name: str, values: list[float]) -> dict[str, Any]:
    """Monta o retorno padrão de um índice espectral."""
    finite = [v for v in values if v is not None and math.isfinite(v)]
    return {
        "source": "offline", "ok": True, "index": name,
        "pixel_count": len(values),
        "values": [round(v, 4) for v in values],
        "mean": round(sum(finite) / len(finite), 4) if finite else None,
        "min": round(min(finite), 4) if finite else None,
        "max": round(max(finite), 4) if finite else None,
    }


def _ratio_index(a: list[float], b: list[float]) -> list[float]:
    """(a - b) / (a + b) com divisão segura."""
    out: list[float] = []
    for x, y in zip(a, b):
        denom = x + y
        out.append((x - y) / denom if denom != 0 else 0.0)
    return out


def imint_ndvi_from_bands(red: Any, nir: Any) -> dict[str, Any]:
    """NDVI (vegetação) a partir das bandas vermelho e infravermelho próximo."""
    red_b, nir_b = _validate_band_pair(red, nir, "red", "nir")
    return _index_stats("ndvi", _ratio_index(nir_b, red_b))


def imint_ndwi_from_bands(green: Any, nir: Any) -> dict[str, Any]:
    """NDWI (água) a partir das bandas verde e infravermelho próximo."""
    green_b, nir_b = _validate_band_pair(green, nir, "green", "nir")
    return _index_stats("ndwi", _ratio_index(green_b, nir_b))


def imint_nbr_from_bands(nir: Any, swir: Any) -> dict[str, Any]:
    """NBR (queimada) a partir de NIR e SWIR."""
    nir_b, swir_b = _validate_band_pair(nir, swir, "nir", "swir")
    return _index_stats("nbr", _ratio_index(nir_b, swir_b))


def imint_ndbi_from_bands(swir: Any, nir: Any) -> dict[str, Any]:
    """NDBI (área construída) a partir de SWIR e NIR."""
    swir_b, nir_b = _validate_band_pair(swir, nir, "swir", "nir")
    return _index_stats("ndbi", _ratio_index(swir_b, nir_b))


def imint_evi_from_bands(blue: Any, red: Any, nir: Any) -> dict[str, Any]:
    """EVI (vegetação melhorado) a partir de azul, vermelho e NIR."""
    blue_b = _validate_band(blue, "blue")
    red_b, nir_b = _validate_band_pair(red, nir, "red", "nir")
    if len(blue_b) != len(red_b):
        raise ValidationError("as bandas devem ter o mesmo tamanho", field="blue")
    values: list[float] = []
    for b, r, n in zip(blue_b, red_b, nir_b):
        denom = n + 6.0 * r - 7.5 * b + 1.0
        values.append(2.5 * (n - r) / denom if denom != 0 else 0.0)
    return _index_stats("evi", values)


def imint_savi_from_bands(red: Any, nir: Any, *, l_factor: Any = 0.5) -> dict[str, Any]:
    """SAVI (vegetação com correção de solo)."""
    red_b, nir_b = _validate_band_pair(red, nir, "red", "nir")
    l_value = _validate_number(l_factor, "l_factor")
    if not 0.0 <= l_value <= 1.0:
        raise ValidationError("l_factor deve estar entre 0 e 1", field="l_factor")
    values: list[float] = []
    for r, n in zip(red_b, nir_b):
        denom = n + r + l_value
        values.append((1.0 + l_value) * (n - r) / denom if denom != 0 else 0.0)
    return _index_stats("savi", values)


def imint_ndsi_from_bands(green: Any, swir: Any) -> dict[str, Any]:
    """NDSI (neve) a partir de verde e SWIR."""
    green_b, swir_b = _validate_band_pair(green, swir, "green", "swir")
    return _index_stats("ndsi", _ratio_index(green_b, swir_b))


# ---------------------------------------------------------------------------
# Detecção de mudança, estatísticas de imagem e máscaras
# ---------------------------------------------------------------------------

def _validate_grid(values: Any, field: str) -> list[list[float]]:
    """Valida uma grade (lista de linhas numéricas) e devolve floats."""
    if not isinstance(values, (list, tuple)) or not values:
        raise ValidationError(f"{field} deve ser uma lista de linhas", field=field)
    rows: list[list[float]] = []
    width = None
    for row in values:
        if not isinstance(row, (list, tuple)) or not row:
            raise ValidationError(f"{field} deve ser uma lista de linhas", field=field)
        converted = [_validate_number(v, field) for v in row]
        if width is None:
            width = len(converted)
        elif len(converted) != width:
            raise ValidationError("todas as linhas da grade devem ter o mesmo tamanho", field=field)
        rows.append(converted)
    return rows


def _validate_grid_pair(a: Any, b: Any, field_a: str, field_b: str) -> tuple[list[list[float]], list[list[float]]]:
    """Valida duas grades do mesmo formato."""
    grid_a = _validate_grid(a, field_a)
    grid_b = _validate_grid(b, field_b)
    if len(grid_a) != len(grid_b) or len(grid_a[0]) != len(grid_b[0]):
        raise ValidationError("as grades devem ter o mesmo formato", field=field_b)
    return grid_a, grid_b


def imint_change_detect_grids(
    before: Any, after: Any, *, threshold: Any = 0.1
) -> dict[str, Any]:
    """Detecta mudança entre duas grades de índice (diferença + limiar)."""
    grid_a, grid_b = _validate_grid_pair(before, after, "before", "after")
    threshold_f = _validate_number(threshold, "threshold")
    if threshold_f < 0:
        raise ValidationError("threshold deve ser >= 0", field="threshold")
    diff: list[list[float]] = []
    mask: list[list[int]] = []
    changed = 0
    for row_a, row_b in zip(grid_a, grid_b):
        diff_row: list[float] = []
        mask_row: list[int] = []
        for va, vb in zip(row_a, row_b):
            delta = vb - va
            diff_row.append(round(delta, 4))
            flag = 1 if abs(delta) >= threshold_f else 0
            mask_row.append(flag)
            changed += flag
        diff.append(diff_row)
        mask.append(mask_row)
    total = len(grid_a) * len(grid_a[0])
    return {
        "source": "offline", "ok": True, "rows": len(grid_a),
        "cols": len(grid_a[0]), "threshold": threshold_f,
        "diff": diff, "changed_mask": mask,
        "changed_pixels": changed,
        "changed_fraction": round(changed / total, 4),
    }


def imint_change_map_stats(change_map: Any) -> dict[str, Any]:
    """Estatísticas do mapa de mudança (ganho/perda, área, direção)."""
    grid = _validate_grid(change_map, "change_map")
    flat = [v for row in grid for v in row]
    gain = sum(1 for v in flat if v > 0)
    loss = sum(1 for v in flat if v < 0)
    unchanged = sum(1 for v in flat if v == 0)
    return {
        "source": "offline", "ok": True, "pixel_count": len(flat),
        "gain_pixels": gain, "loss_pixels": loss,
        "unchanged_pixels": unchanged,
        "mean_change": round(sum(flat) / len(flat), 4),
        "max_gain": round(max(flat), 4),
        "max_loss": round(min(flat), 4),
        "dominant_direction": (
            "ganho" if gain > loss else "perda" if loss > gain else "equilíbrio"
        ),
    }


def _pixels_from_png_or_grid(data: Any) -> tuple[int, int, list[list[tuple[int, int, int]]]]:
    """Aceita bytes PNG ou grade de pixels e devolve (w, h, pixels)."""
    if isinstance(data, (bytes, bytearray)):
        return _decode_png(bytes(data))
    if isinstance(data, (list, tuple)):
        rows = _validate_grid(data, "image")
        pixels = [[(int(v), int(v), int(v)) for v in row] for row in rows]
        return len(rows[0]), len(rows), pixels
    raise ValidationError("image deve ser bytes PNG ou grade de pixels", field="image")


def imint_cloud_fraction_estimate(image: Any, *, threshold: Any = 200) -> dict[str, Any]:
    """Estima fração de nuvens de um tile pela distribuição de brilho."""
    threshold_i = _validate_int(threshold, "threshold", minimum=0, maximum=255)
    width, height, pixels = _pixels_from_png_or_grid(image)
    bright = 0
    total = width * height
    brightness_sum = 0.0
    for row in pixels:
        for r, g, b in row:
            brightness = (r + g + b) / 3.0
            brightness_sum += brightness
            if brightness >= threshold_i:
                bright += 1
    return {
        "source": "offline", "ok": True, "width": width, "height": height,
        "threshold": threshold_i, "bright_pixels": bright,
        "cloud_fraction": round(bright / total, 4) if total else 0.0,
        "mean_brightness": round(brightness_sum / total, 2) if total else 0.0,
        "note": "Estimativa por brilho (pixels claros); não distingue nuvem de solo claro.",
    }


def imint_image_histogram(image: Any) -> dict[str, Any]:
    """Histograma RGB de uma imagem PNG."""
    width, height, pixels = _pixels_from_png_or_grid(image)
    hist: dict[str, list[int]] = {
        "r": [0] * 256, "g": [0] * 256, "b": [0] * 256,
    }
    for row in pixels:
        for r, g, b in row:
            hist["r"][r] += 1
            hist["g"][g] += 1
            hist["b"][b] += 1
    return {
        "source": "offline", "ok": True, "width": width, "height": height,
        "pixel_count": width * height, "histogram": hist,
    }


def imint_image_sharpness_estimate(image: Any) -> dict[str, Any]:
    """Nitidez por variância do laplaciano em cinza."""
    width, height, pixels = _pixels_from_png_or_grid(image)
    gray = [[(r + g + b) / 3.0 for r, g, b in row] for row in pixels]
    laplacian: list[float] = []
    for r in range(1, height - 1):
        for c in range(1, width - 1):
            value = (
                4 * gray[r][c] - gray[r - 1][c] - gray[r + 1][c]
                - gray[r][c - 1] - gray[r][c + 1]
            )
            laplacian.append(value)
    if not laplacian:
        return {
            "source": "offline", "ok": True, "width": width, "height": height,
            "sharpness": 0.0, "note": "imagem pequena demais para o laplaciano",
        }
    mean = sum(laplacian) / len(laplacian)
    variance = sum((v - mean) ** 2 for v in laplacian) / len(laplacian)
    return {
        "source": "offline", "ok": True, "width": width, "height": height,
        "sharpness": round(variance, 2),
        "note": "Variância do laplaciano: maior = mais nítida.",
    }


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Percentil de uma lista já ordenada (interpolação linear)."""
    if not sorted_values:
        return 0.0
    index = (len(sorted_values) - 1) * pct / 100.0
    lower = int(index)
    upper = min(lower + 1, len(sorted_values) - 1)
    frac = index - lower
    return sorted_values[lower] * (1.0 - frac) + sorted_values[upper] * frac


def imint_image_brightness_stats(image: Any) -> dict[str, Any]:
    """Brilho médio, desvio e percentis."""
    width, height, pixels = _pixels_from_png_or_grid(image)
    values = sorted((r + g + b) / 3.0 for row in pixels for r, g, b in row)
    if not values:
        raise ValidationError("imagem vazia", field="image")
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return {
        "source": "offline", "ok": True, "width": width, "height": height,
        "pixel_count": len(values),
        "mean": round(mean, 2),
        "std": round(math.sqrt(variance), 2),
        "min": round(values[0], 2),
        "max": round(values[-1], 2),
        "p10": round(_percentile(values, 10), 2),
        "p50": round(_percentile(values, 50), 2),
        "p90": round(_percentile(values, 90), 2),
    }


def imint_water_mask_from_ndwi(ndwi: Any, *, threshold: Any = 0.0) -> dict[str, Any]:
    """Máscara de água por limiar de NDWI."""
    grid = _validate_grid(ndwi, "ndwi")
    threshold_f = _validate_number(threshold, "threshold")
    mask: list[list[int]] = []
    water = 0
    for row in grid:
        mask_row = [1 if v >= threshold_f else 0 for v in row]
        water += sum(mask_row)
        mask.append(mask_row)
    total = len(grid) * len(grid[0])
    return {
        "source": "offline", "ok": True, "rows": len(grid),
        "cols": len(grid[0]), "threshold": threshold_f,
        "water_mask": mask, "water_pixels": water,
        "water_fraction": round(water / total, 4),
    }


def imint_burn_scar_mask_from_nbr(
    nbr_before: Any, nbr_after: Any, *, threshold: Any = 0.1
) -> dict[str, Any]:
    """Máscara de cicatriz de queimada por NBR."""
    grid_a, grid_b = _validate_grid_pair(nbr_before, nbr_after, "nbr_before", "nbr_after")
    threshold_f = _validate_number(threshold, "threshold")
    dnbr: list[list[float]] = []
    mask: list[list[int]] = []
    burned = 0
    severity = {"baixa": 0, "moderada": 0, "alta": 0}
    for row_a, row_b in zip(grid_a, grid_b):
        dnbr_row: list[float] = []
        mask_row: list[int] = []
        for va, vb in zip(row_a, row_b):
            delta = va - vb
            dnbr_row.append(round(delta, 4))
            flag = 1 if delta >= threshold_f else 0
            mask_row.append(flag)
            burned += flag
            if delta >= 0.66:
                severity["alta"] += 1
            elif delta >= 0.27:
                severity["moderada"] += 1
            elif delta >= threshold_f:
                severity["baixa"] += 1
        dnbr.append(dnbr_row)
        mask.append(mask_row)
    total = len(grid_a) * len(grid_a[0])
    return {
        "source": "offline", "ok": True, "rows": len(grid_a),
        "cols": len(grid_a[0]), "threshold": threshold_f,
        "dnbr": dnbr, "burn_mask": mask,
        "burned_pixels": burned,
        "burned_fraction": round(burned / total, 4),
        "severity_pixels": severity,
    }


def imint_grid_zonal_stats(grid: Any, zones: Any) -> dict[str, Any]:
    """Estatísticas de uma grade dentro de zonas/polígonos."""
    rows = _validate_grid(grid, "grid")
    height, width = len(rows), len(rows[0])
    if not isinstance(zones, (list, tuple)) or not zones:
        raise ValidationError("zones deve ser uma lista não vazia", field="zones")
    stats: list[dict[str, Any]] = []
    for zone in zones:
        if not isinstance(zone, dict):
            raise ValidationError("cada zona deve ser um objeto", field="zones")
        name = zone.get("name", "zona")
        cells = zone.get("cells")
        if not isinstance(cells, (list, tuple)) or not cells:
            raise ValidationError("cada zona precisa de 'cells' [[linha, coluna], ...]", field="zones")
        values: list[float] = []
        for cell in cells:
            if not isinstance(cell, (list, tuple)) or len(cell) != 2:
                raise ValidationError("cada célula deve ser [linha, coluna]", field="zones")
            r, c = int(cell[0]), int(cell[1])
            if 0 <= r < height and 0 <= c < width:
                values.append(rows[r][c])
        if not values:
            stats.append({"name": name, "pixel_count": 0, "mean": None})
            continue
        stats.append({
            "name": name, "pixel_count": len(values),
            "mean": round(sum(values) / len(values), 4),
            "min": round(min(values), 4),
            "max": round(max(values), 4),
            "sum": round(sum(values), 4),
        })
    return {
        "source": "offline", "ok": True, "rows": height, "cols": width,
        "zone_count": len(stats), "zones": stats,
    }


def imint_tile_mosaic_grid(bbox: Any, zoom: Any) -> dict[str, Any]:
    """Grade de tiles (z/x/y) para cobrir bbox/zoom."""
    west, south, east, north = _validate_bbox(bbox)
    z = _validate_zoom(zoom)
    n = 2.0 ** z

    def tile_x(lon: float) -> int:
        return max(0, min(int(n) - 1, int((lon + 180.0) / 360.0 * n)))

    def tile_y(lat: float) -> int:
        lat_rad = math.radians(lat)
        return max(0, min(int(n) - 1, int(
            (1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * n
        )))

    x_min, x_max = tile_x(west), tile_x(east)
    y_min, y_max = tile_y(north), tile_y(south)
    cols = x_max - x_min + 1
    rows_count = y_max - y_min + 1
    if cols * rows_count > 10000:
        raise ValidationError(
            "bbox/zoom geraria mais de 10000 tiles; reduza a área ou o zoom",
            field="bbox",
        )
    grid: list[list[dict[str, int]]] = []
    for y in range(y_min, y_max + 1):
        grid.append([{"z": z, "x": x, "y": y} for x in range(x_min, x_max + 1)])
    return {
        "source": "offline", "ok": True, "bbox": [west, south, east, north],
        "z": z, "rows": rows_count, "cols": cols,
        "tile_count": cols * rows_count, "grid": grid,
    }


def _polygon_area(points: list[tuple[float, float]]) -> float:
    """Área de um polígono (shoelace, em unidades²)."""
    total = 0.0
    n = len(points)
    for i in range(n):
        x1, y1 = points[i]
        x2, y2 = points[(i + 1) % n]
        total += x1 * y2 - x2 * y1
    return abs(total) / 2.0


def _clip_polygon(subject: list[tuple[float, float]], clip: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """Interseção de polígonos convexos (Sutherland–Hodgman)."""
    output = list(subject)
    n = len(clip)
    for i in range(n):
        if not output:
            break
        edge_start = clip[i]
        edge_end = clip[(i + 1) % n]
        ex, ey = edge_end[0] - edge_start[0], edge_end[1] - edge_start[1]

        def cross(px: float, py: float) -> float:
            """Produto vetorial da aresta com (p - início): >= 0 é interior (CCW)."""
            return ex * (py - edge_start[1]) - ey * (px - edge_start[0])

        def inside(p: tuple[float, float]) -> bool:
            return cross(p[0], p[1]) >= 0

        def intersect(p1: tuple[float, float], p2: tuple[float, float]) -> tuple[float, float]:
            denom = cross(p2[0], p2[1]) - cross(p1[0], p1[1])
            if denom == 0:
                return p1
            t = -cross(p1[0], p1[1]) / denom
            return (p1[0] + t * (p2[0] - p1[0]), p1[1] + t * (p2[1] - p1[1]))

        input_list = output
        output = []
        prev = input_list[-1]
        prev_in = inside(prev)
        for current in input_list:
            cur_in = inside(current)
            if cur_in:
                if not prev_in:
                    output.append(intersect(prev, current))
                output.append(current)
            elif prev_in:
                output.append(intersect(prev, current))
            prev, prev_in = current, cur_in
    return output


def _validate_footprint(value: Any, field: str) -> list[tuple[float, float]]:
    """Valida um footprint (lista de [lon, lat]) e devolve pares."""
    if not isinstance(value, (list, tuple)) or len(value) < 3:
        raise ValidationError(f"{field} precisa de ao menos 3 pontos", field=field)
    points: list[tuple[float, float]] = []
    for point in value:
        if not isinstance(point, (list, tuple)) or len(point) != 2:
            raise ValidationError(f"cada ponto de {field} deve ser [lon, lat]", field=field)
        lon = _validate_number(point[0], field)
        lat = _validate_number(point[1], field)
        points.append((lon, lat))
    return points


def imint_scene_footprint_overlap(footprint_a: Any, footprint_b: Any) -> dict[str, Any]:
    """Sobreposição entre footprints de duas cenas (IoU)."""
    poly_a = _validate_footprint(footprint_a, "footprint_a")
    poly_b = _validate_footprint(footprint_b, "footprint_b")
    area_a = _polygon_area(poly_a)
    area_b = _polygon_area(poly_b)
    intersection = _clip_polygon(poly_a, poly_b)
    area_i = _polygon_area(intersection) if len(intersection) >= 3 else 0.0
    union = area_a + area_b - area_i
    iou = area_i / union if union > 0 else 0.0
    return {
        "source": "offline", "ok": True,
        "area_a": round(area_a, 6), "area_b": round(area_b, 6),
        "intersection_area": round(area_i, 6),
        "union_area": round(union, 6),
        "iou": round(iou, 4),
        "overlap": iou > 0,
    }


def imint_before_after_pair(
    scenes: Any, event_date: Any, *, before_days: Any = 30, after_days: Any = 30
) -> dict[str, Any]:
    """Escolhe o par antes/depois de um evento (data do evento + janela)."""
    if not isinstance(scenes, (list, tuple)) or not scenes:
        raise ValidationError("scenes deve ser uma lista não vazia", field="scenes")
    event_d = _validate_date(event_date, "event_date")
    before_window = _validate_int(before_days, "before_days", minimum=1, maximum=365)
    after_window = _validate_int(after_days, "after_days", minimum=1, maximum=365)
    before_best = None
    after_best = None
    for scene in scenes:
        if not isinstance(scene, dict):
            continue
        raw = scene.get("datetime") or scene.get("date")
        if not raw:
            continue
        try:
            when = date.fromisoformat(str(raw)[:10])
        except ValueError:
            continue
        if when <= event_d and (event_d - when).days <= before_window:
            if before_best is None or when > date.fromisoformat(str(before_best.get("datetime") or before_best.get("date"))[:10]):
                before_best = scene
        elif when >= event_d and (when - event_d).days <= after_window:
            if after_best is None or when < date.fromisoformat(str(after_best.get("datetime") or after_best.get("date"))[:10]):
                after_best = scene
    return {
        "source": "offline", "ok": True, "event_date": event_d.isoformat(),
        "before_days": before_window, "after_days": after_window,
        "before": before_best, "after": after_best,
        "has_pair": before_best is not None and after_best is not None,
    }


_SENTINEL2_BANDS = {
    "B01": {"asset": "coastal", "name": "Costeira (443 nm)", "resolution_m": 60},
    "B02": {"asset": "blue", "name": "Azul (490 nm)", "resolution_m": 10},
    "B03": {"asset": "green", "name": "Verde (560 nm)", "resolution_m": 10},
    "B04": {"asset": "red", "name": "Vermelho (665 nm)", "resolution_m": 10},
    "B05": {"asset": "rededge1", "name": "Red Edge 1 (705 nm)", "resolution_m": 20},
    "B06": {"asset": "rededge2", "name": "Red Edge 2 (740 nm)", "resolution_m": 20},
    "B07": {"asset": "rededge3", "name": "Red Edge 3 (783 nm)", "resolution_m": 20},
    "B08": {"asset": "nir", "name": "NIR (842 nm)", "resolution_m": 10},
    "B8A": {"asset": "nir08", "name": "NIR estreito (865 nm)", "resolution_m": 20},
    "B09": {"asset": "nir09", "name": "Vapor d'água (945 nm)", "resolution_m": 60},
    "B10": {"asset": "cirrus", "name": "Cirrus (1375 nm)", "resolution_m": 60},
    "B11": {"asset": "swir16", "name": "SWIR 1 (1610 nm)", "resolution_m": 20},
    "B12": {"asset": "swir22", "name": "SWIR 2 (2190 nm)", "resolution_m": 20},
    "TCI": {"asset": "visual", "name": "Cor verdadeira (TCI)", "resolution_m": 10},
}


def imint_sentinel2_band_index(band: Any) -> dict[str, Any]:
    """Mapeia banda Sentinel-2 (B02…B12) para asset/nome de arquivo COG."""
    band_s = _validate_text(band, "band", max_len=10).upper()
    if band_s not in _SENTINEL2_BANDS:
        raise ValidationError(
            "band desconhecida; use: " + ", ".join(sorted(_SENTINEL2_BANDS)),
            field="band",
        )
    info = _SENTINEL2_BANDS[band_s]
    return {
        "source": "offline", "ok": True, "band": band_s,
        "asset": info["asset"], "name": info["name"],
        "resolution_m": info["resolution_m"],
        "cog_file": f"{band_s}.jp2",
    }


# ---------------------------------------------------------------------------
# Imagem de rua — KartaView e Panoramax
# ---------------------------------------------------------------------------

def _kartaview_items(payload: Any) -> list[dict[str, Any]]:
    """Normaliza fotos da API KartaView."""
    if not isinstance(payload, dict):
        return []
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    data = result.get("data") if isinstance(result.get("data"), list) else []
    items: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        items.append({
            "id": entry.get("id"),
            "sequence_id": entry.get("sequenceId"),
            "latitude": entry.get("lat"),
            "longitude": entry.get("lng"),
            "heading": entry.get("heading"),
            "captured_at": entry.get("capturedAt"),
            "thumb_url": entry.get("thumbUrl"),
            "image_url": entry.get("imageUrl"),
        })
    return items


def imint_kartaview_photos_near(
    lat: Any, lon: Any, *, radius_m: Any = 100, limit: Any = 10
) -> dict[str, Any]:
    """Fotos de rua KartaView perto do ponto (raio/data)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius = _validate_number(radius_m, "radius_m")
    if not 1.0 <= radius <= 10000.0:
        raise ValidationError("radius_m deve estar entre 1 e 10000", field="radius_m")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    params = urlencode({
        "lat": f"{lat_f:.6f}", "lng": f"{lon_f:.6f}",
        "distance": f"{radius:.0f}", "limit": str(limit_i),
    })
    payload = _fetch_json(
        "kartaview", f"{KARTAVIEW_URL}/photo/list/nearby/?{params}", KARTAVIEW_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("kartaview", "o KartaView retornou uma resposta inválida")
    items = _kartaview_items(payload)
    return {
        "source": "kartaview", "ok": True, "latitude": lat_f,
        "longitude": lon_f, "radius_m": radius,
        "photo_count": len(items), "photos": items,
    }


def imint_kartaview_photo_by_id(photo_id: Any) -> dict[str, Any]:
    """Detalhe de uma foto KartaView."""
    photo = _validate_text(photo_id, "photo_id", max_len=64)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", photo):
        raise ValidationError("photo_id inválido", field="photo_id")
    payload = _fetch_json(
        "kartaview", f"{KARTAVIEW_URL}/photo/{quote(photo, safe='')}/details/",
        KARTAVIEW_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("kartaview", "o KartaView retornou uma resposta inválida")
    result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    return {
        "source": "kartaview", "ok": True, "photo_id": photo,
        "sequence_id": data.get("sequenceId"),
        "latitude": data.get("lat"), "longitude": data.get("lng"),
        "heading": data.get("heading"),
        "captured_at": data.get("capturedAt"),
        "thumb_url": data.get("thumbUrl"),
        "image_url": data.get("imageUrl"),
    }


def imint_kartaview_sequence_photos(sequence_id: Any, *, limit: Any = 100) -> dict[str, Any]:
    """Todas as fotos de uma sequência KartaView."""
    sequence = _validate_text(sequence_id, "sequence_id", max_len=64)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", sequence):
        raise ValidationError("sequence_id inválido", field="sequence_id")
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=1000)
    params = urlencode({"limit": str(limit_i)})
    payload = _fetch_json(
        "kartaview",
        f"{KARTAVIEW_URL}/sequence/{quote(sequence, safe='')}/photos/?{params}",
        KARTAVIEW_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("kartaview", "o KartaView retornou uma resposta inválida")
    items = _kartaview_items(payload)
    return {
        "source": "kartaview", "ok": True, "sequence_id": sequence,
        "photo_count": len(items), "photos": items,
    }


def imint_kartaview_coverage_tile_url(z: Any, x: Any, y: Any) -> dict[str, Any]:
    """Monta URL de tile de cobertura KartaView."""
    z_i, x_i, y_i = _validate_tile_xyz(z, x, y)
    return {
        "source": "kartaview", "ok": True, "z": z_i, "x": x_i, "y": y_i,
        "tile_url": f"https://tiles.kartaview.org/{z_i}/{x_i}/{y_i}.png",
    }


def _panoramax_items(payload: Any) -> list[dict[str, Any]]:
    """Normaliza fotos da API Panoramax (meta-catálogo STAC)."""
    if not isinstance(payload, dict):
        return []
    features = payload.get("features") if isinstance(payload.get("features"), list) else []
    items: list[dict[str, Any]] = []
    for feature in features:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        geometry = feature.get("geometry") if isinstance(feature.get("geometry"), dict) else {}
        coords = geometry.get("coordinates") if isinstance(geometry.get("coordinates"), list) else []
        assets = feature.get("assets") if isinstance(feature.get("assets"), dict) else {}
        thumb = assets.get("thumb") if isinstance(assets.get("thumb"), dict) else {}
        items.append({
            "id": feature.get("id"),
            "datetime": props.get("datetime"),
            "latitude": coords[1] if len(coords) > 1 else None,
            "longitude": coords[0] if len(coords) > 0 else None,
            "heading": props.get("pers:heading"),
            "sequence": props.get("panoramax:sequence"),
            "thumb_url": thumb.get("href"),
        })
    return items


def imint_panoramax_photos_near(
    bbox: Any, *, limit: Any = 10, start_date: Any = None, end_date: Any = None
) -> dict[str, Any]:
    """Fotos de rua Panoramax perto do ponto (meta-catálogo STAC)."""
    west, south, east, north = _validate_bbox(bbox)
    limit_i = _validate_int(limit, "limit", minimum=1, maximum=100)
    params: dict[str, str] = {
        "bbox": f"{west:.6f},{south:.6f},{east:.6f},{north:.6f}",
        "limit": str(limit_i),
    }
    if start_date is not None or end_date is not None:
        start_d = _validate_date(start_date, "start_date") if start_date is not None else date(2000, 1, 1)
        end_d = _validate_date(end_date, "end_date") if end_date is not None else date.today()
        if start_d > end_d:
            raise ValidationError("start_date deve ser anterior a end_date", field="start_date")
        params["datetime"] = f"{start_d.isoformat()}T00:00:00Z/{end_d.isoformat()}T23:59:59Z"
    payload = _fetch_json(
        "panoramax", f"{PANORAMAX_URL}/search?{urlencode(params)}", PANORAMAX_HOSTS
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("panoramax", "o Panoramax retornou uma resposta inválida")
    items = _panoramax_items(payload)
    return {
        "source": "panoramax", "ok": True, "bbox": [west, south, east, north],
        "photo_count": len(items), "photos": items,
    }


def imint_panoramax_photo_by_id(photo_id: Any) -> dict[str, Any]:
    """Detalhe de uma foto Panoramax."""
    photo = _validate_text(photo_id, "photo_id", max_len=100)
    payload = _fetch_json(
        "panoramax", f"{PANORAMAX_URL}/pictures/{quote(photo, safe='')}",
        PANORAMAX_HOSTS,
    )
    if _is_error(payload) or not isinstance(payload, dict):
        if isinstance(payload, dict):
            return payload
        return _fail("panoramax", "o Panoramax retornou uma resposta inválida")
    geometry = payload.get("geometry") if isinstance(payload.get("geometry"), dict) else {}
    coords = geometry.get("coordinates") if isinstance(geometry.get("coordinates"), list) else []
    return {
        "source": "panoramax", "ok": True, "photo_id": photo,
        "id": payload.get("id"),
        "datetime": payload.get("datetime"),
        "latitude": coords[1] if len(coords) > 1 else None,
        "longitude": coords[0] if len(coords) > 0 else None,
        "heading": payload.get("heading"),
        "sequence": payload.get("sequence"),
        "license": payload.get("license"),
        "author": payload.get("author"),
    }


def imint_panoramax_instances_list() -> dict[str, Any]:
    """Lista as instâncias federadas do Panoramax."""
    payload = _fetch_json(
        "panoramax", f"{PANORAMAX_URL}/instances", PANORAMAX_HOSTS
    )
    if _is_error(payload):
        return payload
    instances = payload if isinstance(payload, list) else []
    items: list[dict[str, Any]] = []
    for entry in instances:
        if not isinstance(entry, dict):
            continue
        items.append({
            "id": entry.get("id"),
            "name": entry.get("name"),
            "url": entry.get("url"),
        })
    return {
        "source": "panoramax", "ok": True,
        "instance_count": len(items), "instances": items,
    }


def imint_streetlevel_coverage_compare(bbox: Any) -> dict[str, Any]:
    """Compara cobertura de rua (Mapillary × KartaView × Panoramax) numa bbox."""
    west, south, east, north = _validate_bbox(bbox)
    center_lat = (south + north) / 2.0
    center_lon = (west + east) / 2.0
    half = max(north - center_lat, east - center_lon) * 111320.0
    radius_m = max(100.0, min(10000.0, half))
    kartaview = imint_kartaview_photos_near(
        center_lat, center_lon, radius_m=radius_m, limit=1
    )
    panoramax = imint_panoramax_photos_near(
        [west, south, east, north], limit=1
    )
    coverage: dict[str, Any] = {
        "kartaview": {
            "available": bool(kartaview.get("ok")),
            "photo_count_sample": kartaview.get("photo_count"),
            "error": kartaview.get("error") if not kartaview.get("ok") else None,
        },
        "panoramax": {
            "available": bool(panoramax.get("ok")),
            "photo_count_sample": panoramax.get("photo_count"),
            "error": panoramax.get("error") if not panoramax.get("ok") else None,
        },
        "mapillary": {
            "available": False,
            "photo_count_sample": None,
            "error": "a API do Mapillary exige MAPILLARY_TOKEN no ambiente",
        },
    }
    counts = [
        (name, info.get("photo_count_sample"))
        for name, info in coverage.items()
        if isinstance(info.get("photo_count_sample"), int)
    ]
    best = max(counts, key=lambda c: c[1])[0] if counts else None
    return {
        "source": "streetlevel_compare", "ok": True,
        "bbox": [west, south, east, north],
        "coverage": coverage,
        "best_sample": best,
        "note": "Amostra de 1 foto por fonte (limit=1); use as funções *_photos_near para a contagem completa.",
    }


def imint_photo_heading_check(
    photo_heading_deg: Any, expected_heading_deg: Any, *, tolerance_deg: Any = 15.0
) -> dict[str, Any]:
    """Verifica se o rumo da foto bate com a direção declarada (offline)."""
    photo = _validate_number(photo_heading_deg, "photo_heading_deg") % 360.0
    expected = _validate_number(expected_heading_deg, "expected_heading_deg") % 360.0
    tolerance = _validate_number(tolerance_deg, "tolerance_deg")
    if not 0.0 < tolerance <= 180.0:
        raise ValidationError("tolerance_deg deve estar entre 0 e 180", field="tolerance_deg")
    diff = abs((photo - expected + 180.0) % 360.0 - 180.0)
    return {
        "source": "offline", "ok": True,
        "photo_heading_deg": round(photo, 2),
        "expected_heading_deg": round(expected, 2),
        "difference_deg": round(diff, 2),
        "tolerance_deg": tolerance,
        "matches": diff <= tolerance,
    }


def _sun_elevation_deg(lat: float, lon: float, moment: datetime) -> float:
    """Altura do sol (graus) pelo algoritmo NOAA (só stdlib)."""
    julian_day = moment.timestamp() / 86400.0 + 2440587.5
    julian_century = (julian_day - 2451545.0) / 36525.0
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
    time_offset = eq_time + 4.0 * lon
    tst = (moment.hour * 60.0 + moment.minute + moment.second / 60.0 + time_offset) % 1440.0
    hour_angle = tst / 4.0 - 180.0
    if hour_angle < -180.0:
        hour_angle += 360.0
    ha_rad = math.radians(hour_angle)
    lat_rad = math.radians(lat)
    cos_zenith = (
        math.sin(lat_rad) * math.sin(declination)
        + math.cos(lat_rad) * math.cos(declination) * math.cos(ha_rad)
    )
    cos_zenith = max(-1.0, min(1.0, cos_zenith))
    return 90.0 - math.degrees(math.acos(cos_zenith))


def imint_photo_shadow_length_estimate(
    shadow_length_m: Any, *, sun_elevation_deg: Any = None,
    lat: Any = None, lon: Any = None, moment: Any = None,
) -> dict[str, Any]:
    """Estima altura de um objeto pela sombra (sombra + ângulo solar)."""
    shadow = _validate_number(shadow_length_m, "shadow_length_m")
    if shadow <= 0:
        raise ValidationError("shadow_length_m deve ser positivo", field="shadow_length_m")
    elevation = None
    if sun_elevation_deg is not None:
        elevation = _validate_number(sun_elevation_deg, "sun_elevation_deg")
    elif lat is not None and lon is not None and moment is not None:
        lat_f, lon_f = _validate_lat_lon(lat, lon)
        if isinstance(moment, datetime):
            when_dt = moment
        elif isinstance(moment, str):
            try:
                when_dt = datetime.fromisoformat(moment.strip().replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValidationError(
                    f"moment inválido (esperado ISO): {moment!r}", field="moment"
                ) from exc
        else:
            raise ValidationError("moment deve ser ISO ou datetime", field="moment")
        if when_dt.tzinfo is None:
            when_dt = when_dt.replace(tzinfo=timezone.utc)
        elevation = _sun_elevation_deg(lat_f, lon_f, when_dt.astimezone(timezone.utc))
    else:
        raise ValidationError(
            "informe sun_elevation_deg ou (lat, lon, moment)", field="sun_elevation_deg"
        )
    if not 0.0 < elevation < 90.0:
        raise ValidationError(
            "o sol precisa estar acima do horizonte (0 < elevação < 90)", field="sun_elevation_deg"
        )
    height = shadow * math.tan(math.radians(elevation))
    return {
        "source": "offline", "ok": True, "shadow_length_m": shadow,
        "sun_elevation_deg": round(elevation, 2),
        "estimated_height_m": round(height, 2),
        "note": "Altura = sombra × tan(elevação solar); assume terreno plano.",
    }


# ---------------------------------------------------------------------------
# Séries temporais e sinais de mudança
# ---------------------------------------------------------------------------

def _validate_series(series: Any, value_field: str) -> list[dict[str, Any]]:
    """Valida uma série [{date, <value_field>}, ...] ordenada por data."""
    if not isinstance(series, (list, tuple)) or len(series) < 2:
        raise ValidationError("a série precisa de ao menos 2 observações", field="series")
    points: list[dict[str, Any]] = []
    for entry in series:
        if not isinstance(entry, dict):
            raise ValidationError("cada observação deve ser um objeto", field="series")
        raw = entry.get("date") or entry.get("datetime")
        if not raw:
            raise ValidationError("cada observação precisa de 'date'", field="series")
        when = _validate_date(str(raw)[:10], "date")
        value = _to_float(entry.get(value_field))
        if value is None:
            raise ValidationError(f"cada observação precisa de '{value_field}' numérico", field="series")
        points.append({"date": when, "value": value})
    points.sort(key=lambda p: p["date"])
    return points


def _linear_trend(points: list[dict[str, Any]]) -> dict[str, float]:
    """Regressão linear simples (valor por dia) de uma série."""
    base = points[0]["date"]
    xs = [(p["date"] - base).days for p in points]
    ys = [p["value"] for p in points]
    n = len(points)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    denom = sum((x - mean_x) ** 2 for x in xs)
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denom if denom else 0.0
    return {
        "slope_per_day": slope,
        "intercept": mean_y - slope * mean_x,
        "mean": mean_y,
    }


def imint_timeseries_ndvi(scenes: Any) -> dict[str, Any]:
    """Série temporal de NDVI médio por cena STAC numa área."""
    if not isinstance(scenes, (list, tuple)) or not scenes:
        raise ValidationError("scenes deve ser uma lista não vazia", field="scenes")
    series: list[dict[str, Any]] = []
    for scene in scenes:
        if not isinstance(scene, dict):
            continue
        raw = scene.get("datetime") or scene.get("date")
        if not raw:
            continue
        try:
            when = date.fromisoformat(str(raw)[:10])
        except ValueError:
            continue
        ndvi = _to_float(scene.get("ndvi_mean"))
        if ndvi is None:
            red = _to_float(scene.get("red_mean"))
            nir = _to_float(scene.get("nir_mean"))
            if red is None or nir is None:
                continue
            ndvi = (nir - red) / (nir + red) if (nir + red) != 0 else 0.0
        series.append({
            "date": when.isoformat(), "ndvi_mean": round(ndvi, 4),
            "scene_id": scene.get("id"),
            "cloud_cover": scene.get("cloud_cover"),
        })
    if len(series) < 2:
        raise ValidationError(
            "a série precisa de ao menos 2 cenas com red_mean/nir_mean ou ndvi_mean",
            field="scenes",
        )
    series.sort(key=lambda s: s["date"])
    values = [s["ndvi_mean"] for s in series]
    trend = _linear_trend([
        {"date": date.fromisoformat(s["date"]), "value": s["ndvi_mean"]}
        for s in series
    ])
    return {
        "source": "offline", "ok": True, "scene_count": len(series),
        "series": series,
        "ndvi_min": round(min(values), 4),
        "ndvi_max": round(max(values), 4),
        "ndvi_mean": round(sum(values) / len(values), 4),
        "trend_per_day": round(trend["slope_per_day"], 6),
    }


def imint_deforestation_signal(series: Any, *, drop: Any = 0.2, min_sustained: Any = 2) -> dict[str, Any]:
    """Sinal de desmate: queda sustentada de NDVI + NBR na série."""
    drop_f = _validate_number(drop, "drop")
    if not 0.0 < drop_f < 1.0:
        raise ValidationError("drop deve estar entre 0 e 1", field="drop")
    sustained = _validate_int(min_sustained, "min_sustained", minimum=2, maximum=10)
    points = _validate_series(series, "ndvi_mean")
    baseline = points[0]["value"]
    drops: list[dict[str, Any]] = []
    run = 0
    for point in points[1:]:
        if baseline - point["value"] >= drop_f:
            run += 1
            drops.append({"date": point["date"].isoformat(), "ndvi_mean": point["value"]})
        else:
            run = 0
            drops = []
        if run >= sustained:
            break
    nbr_drop = None
    nbr_points = None
    try:
        nbr_points = _validate_series(series, "nbr_mean")
        nbr_drop = nbr_points[0]["value"] - nbr_points[-1]["value"]
    except ValidationError:
        nbr_points = None
    return {
        "source": "offline", "ok": True,
        "observations": len(points),
        "baseline_ndvi": round(baseline, 4),
        "latest_ndvi": round(points[-1]["value"], 4),
        "ndvi_drop": round(baseline - points[-1]["value"], 4),
        "nbr_drop": round(nbr_drop, 4) if nbr_drop is not None else None,
        "sustained_drop": len(drops) >= sustained,
        "drop_observations": drops,
        "deforestation_signal": len(drops) >= sustained,
    }


def imint_fire_scar_detect(
    nbr_before: Any, nbr_after: Any, *, foci: Any = None, threshold: Any = 0.1
) -> dict[str, Any]:
    """Cicatriz de fogo: NBR antes/depois + focos FIRMS na área."""
    mask = imint_burn_scar_mask_from_nbr(nbr_before, nbr_after, threshold=threshold)
    foci_count = None
    if foci is not None:
        if not isinstance(foci, (list, tuple)):
            raise ValidationError("foci deve ser uma lista", field="foci")
        foci_count = len(foci)
    return {
        "source": "offline", "ok": True,
        "burned_pixels": mask["burned_pixels"],
        "burned_fraction": mask["burned_fraction"],
        "severity_pixels": mask["severity_pixels"],
        "dnbr": mask["dnbr"],
        "burn_mask": mask["burn_mask"],
        "foci_count": foci_count,
        "fire_scar_detected": mask["burned_pixels"] > 0,
        "note": "Passe os focos FIRMS da área em 'foci' para cruzar com a cicatriz.",
    }


def imint_flood_extent_estimate(
    ndwi_before: Any, ndwi_after: Any, *,
    threshold: Any = 0.0, cell_area_km2: Any = 0.01,
) -> dict[str, Any]:
    """Extensão de inundação via NDWI antes/depois."""
    grid_a, grid_b = _validate_grid_pair(ndwi_before, ndwi_after, "ndwi_before", "ndwi_after")
    threshold_f = _validate_number(threshold, "threshold")
    cell_area = _validate_number(cell_area_km2, "cell_area_km2")
    if cell_area <= 0:
        raise ValidationError("cell_area_km2 deve ser positivo", field="cell_area_km2")
    before_water = sum(1 for row in grid_a for v in row if v >= threshold_f)
    after_water = sum(1 for row in grid_b for v in row if v >= threshold_f)
    new_water = 0
    for row_a, row_b in zip(grid_a, grid_b):
        for va, vb in zip(row_a, row_b):
            if va < threshold_f <= vb:
                new_water += 1
    return {
        "source": "offline", "ok": True, "rows": len(grid_a),
        "cols": len(grid_a[0]), "threshold": threshold_f,
        "water_before_pixels": before_water,
        "water_after_pixels": after_water,
        "new_water_pixels": new_water,
        "flood_area_km2": round(new_water * cell_area, 4),
        "water_area_after_km2": round(after_water * cell_area, 4),
        "flood_detected": new_water > 0,
    }


def imint_urban_growth_signal(series: Any) -> dict[str, Any]:
    """Crescimento urbano: tendência de NDBI na série."""
    points = _validate_series(series, "ndbi_mean")
    trend = _linear_trend(points)
    return {
        "source": "offline", "ok": True,
        "observations": len(points),
        "ndbi_first": round(points[0]["value"], 4),
        "ndbi_last": round(points[-1]["value"], 4),
        "ndbi_change": round(points[-1]["value"] - points[0]["value"], 4),
        "trend_per_day": round(trend["slope_per_day"], 6),
        "trend_per_year": round(trend["slope_per_day"] * 365.0, 4),
        "urban_growth_signal": trend["slope_per_day"] > 0,
    }


def imint_coastline_change_estimate(
    water_mask_before: Any, water_mask_after: Any, *,
    cell_area_km2: Any = 0.01,
) -> dict[str, Any]:
    """Mudança de linha de costa via máscara de água em duas datas."""
    grid_a, grid_b = _validate_grid_pair(
        water_mask_before, water_mask_after, "water_mask_before", "water_mask_after"
    )
    cell_area = _validate_number(cell_area_km2, "cell_area_km2")
    if cell_area <= 0:
        raise ValidationError("cell_area_km2 deve ser positivo", field="cell_area_km2")
    gained = 0
    lost = 0
    for row_a, row_b in zip(grid_a, grid_b):
        for va, vb in zip(row_a, row_b):
            if va == 0 and vb == 1:
                gained += 1
            elif va == 1 and vb == 0:
                lost += 1
    return {
        "source": "offline", "ok": True, "rows": len(grid_a),
        "cols": len(grid_a[0]),
        "water_gain_pixels": gained,
        "water_loss_pixels": lost,
        "changed_pixels": gained + lost,
        "water_gain_km2": round(gained * cell_area, 4),
        "water_loss_km2": round(lost * cell_area, 4),
        "net_change_km2": round((gained - lost) * cell_area, 4),
        "coastline_change_detected": (gained + lost) > 0,
    }


def imint_snow_cover_estimate(ndsi: Any, *, threshold: Any = 0.4) -> dict[str, Any]:
    """Cobertura de neve via NDSI numa área/data."""
    grid = _validate_grid(ndsi, "ndsi")
    threshold_f = _validate_number(threshold, "threshold")
    snow = sum(1 for row in grid for v in row if v >= threshold_f)
    total = len(grid) * len(grid[0])
    return {
        "source": "offline", "ok": True, "rows": len(grid),
        "cols": len(grid[0]), "threshold": threshold_f,
        "snow_pixels": snow,
        "snow_fraction": round(snow / total, 4),
        "snow_cover_percent": round(100.0 * snow / total, 2),
    }


__all__ = [
    "FETCH",
    "SOURCES",
    "imint_earth_search_sentinel2",
    "imint_earth_search_landsat",
    "imint_earth_search_sentinel1",
    "imint_stac_item_assets",
    "imint_stac_best_scene",
    "imint_gibs_tile_url",
    "imint_gibs_layers_list",
    "imint_gibs_wms_snapshot_url",
    "imint_gibs_layer_dates",
    "imint_esri_imagery_tile_url",
    "imint_esri_wayback_tile_url",
    "imint_esri_wayback_app_url",
    "imint_openaerialmap_search",
    "imint_openaerialmap_tile_url",
    "imint_maxar_open_data_events",
    "imint_maxar_open_data_items",
    "imint_maxar_open_data_footprints",
    "imint_umbra_open_data_search",
    "imint_iceye_open_data_search",
    "imint_cbers_bdc_search",
    "imint_landsat_aws_scene_url",
    "imint_sentinel2_aws_tile_url",
    "imint_usgs_earthexplorer_url",
    "imint_planetary_computer_search",
    "imint_png_pixels_read",
    "imint_ndvi_from_bands",
    "imint_ndwi_from_bands",
    "imint_nbr_from_bands",
    "imint_ndbi_from_bands",
    "imint_evi_from_bands",
    "imint_savi_from_bands",
    "imint_ndsi_from_bands",
    "imint_change_detect_grids",
    "imint_change_map_stats",
    "imint_cloud_fraction_estimate",
    "imint_image_histogram",
    "imint_image_sharpness_estimate",
    "imint_image_brightness_stats",
    "imint_water_mask_from_ndwi",
    "imint_burn_scar_mask_from_nbr",
    "imint_grid_zonal_stats",
    "imint_tile_mosaic_grid",
    "imint_scene_footprint_overlap",
    "imint_before_after_pair",
    "imint_sentinel2_band_index",
    "imint_kartaview_photos_near",
    "imint_kartaview_photo_by_id",
    "imint_kartaview_sequence_photos",
    "imint_kartaview_coverage_tile_url",
    "imint_panoramax_photos_near",
    "imint_panoramax_photo_by_id",
    "imint_panoramax_instances_list",
    "imint_streetlevel_coverage_compare",
    "imint_photo_heading_check",
    "imint_photo_shadow_length_estimate",
    "imint_timeseries_ndvi",
    "imint_deforestation_signal",
    "imint_fire_scar_detect",
    "imint_flood_extent_estimate",
    "imint_urban_growth_signal",
    "imint_coastline_change_estimate",
    "imint_snow_cover_estimate",
    "imint_planetary_stac_search",
    "imint_planetary_stac_collections",
    "imint_earthsearch_stac_search",
    "imint_landsatlook_stac_search",
    "imint_nasa_cmr_search",
]
