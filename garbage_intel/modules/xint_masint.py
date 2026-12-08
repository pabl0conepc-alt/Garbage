"""MASINT — inteligência de medidas e assinaturas (módulo ``xint_masint``).

Lê sensores abertos e transforma as medições em assinaturas comparáveis:
sismos (USGS/EMSC/IRIS), vulcões (Smithsonian GVP/USGS HANS), radiação
(Safecast/EPA RadNet), qualidade do ar (cálculos EPA/OMS, correção EPA de
PM2.5), marés e oceanos (NOAA CO-OPS/NDBC/Open-Meteo Marine), água
(USGS NWIS/ANA), desastres (NASA EONET/GDACS), clima espacial (NOAA SWPC/
NASA DONKI), clima (Meteostat/INMET/NASA POWER), raios (NOAA NCEI SWDI),
fogo e floresta (INPE Queimadas/TerraBrasilis) e pluviômetros (CEMADEN).

Só fontes lícitas, públicas e passivas; nenhuma função acessa sistema
alheio, intercepta tráfego ou usa dado restrito. Chaves opcionais só via
variável de ambiente (``NASA_API_KEY`` para o DONKI; sem ela usa a chave
de demonstração da NASA, com limite). Nenhuma fonte desta fase exige
chave paga.

Limitação LGPD (Lei 13.709/2018): nenhuma fonte aqui coleta dado
pessoal. Medições ambientais, sísmicas e espaciais não contêm dado
pessoal; nomes de lugares aparecem só como localização de eventos.
Nada de busca facial, nada de doxxing, nada de correlação para
identificar pessoa.

Ressalvas documentadas na pesquisa (fase 1):
- CEMADEN: a API de PCDs foi reportada instável/indisponível em
  2026-12-07; a leitura usa o espelho público das estações no
  geoportal do SGB (ArcGIS REST). Se o espelho falhar, a função
  devolve erro explicando a indisponibilidade.
- INMET: a API observacional exige token embutido na URL e não é
  usada; só previsão por município (sem chave) e ZIPs históricos
  públicos.
- NCEI SWDI: só os resumos diários por grade (tiles) são públicos;
  os dados brutos de raios (NLDN/Vaisala) são restritos e não entram.
- Dados de sensores têm incerteza: magnitude é revisada após o
  evento, leitura de sensor barato não equivale a monitor de
  referência, alertas GDACS/EONET são aproximados e não substituem
  aviso oficial. Toda resposta carrega ``fonte`` e ``coletado_em``.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import math
import os
import re
import unicodedata
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_TIMEOUT = 25.0
_MAX_BYTES = 4 * 1024 * 1024
_BIG_BYTES = 16 * 1024 * 1024

_USGS_HOST = "earthquake.usgs.gov"
_USGS_FDSN = "https://earthquake.usgs.gov/fdsnws/event/1/"
_USGS_FEED = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/"
_EMSC_HOST = "www.seismicportal.eu"
_EMSC_FDSN = "https://www.seismicportal.eu/fdsnws/event/1/query"
_IRIS_HOST = "service.iris.edu"
_IRIS_STATION = "https://service.iris.edu/fdsnws/station/1/query"
_GVP_HOST = "webservices.volcano.si.edu"
_GVP_WFS = "https://webservices.volcano.si.edu/geoserver/GVP-VOTW/ows"
_HANS_HOST = "volcanoes.usgs.gov"
_HANS_API = "https://volcanoes.usgs.gov/hans-public/api/volcano/"
_SAFECAST_HOST = "api.safecast.org"
_SAFECAST_URL = "https://api.safecast.org/measurements.json"
_ENVIRO_HOST = "data.epa.gov"
_ENVIRO_URL = "https://data.epa.gov/efservice/"
_COOPS_HOST = "api.tidesandcurrents.noaa.gov"
_COOPS_URL = "https://api.tidesandcurrents.noaa.gov/api/prod/datagetter"
_COOPS_MDAPI = "https://api.tidesandcurrents.noaa.gov/mdapi/prod/webapi/stations.json"
_NDBC_HOST = "www.ndbc.noaa.gov"
_NDBC_URL = "https://www.ndbc.noaa.gov/data/realtime2/"
_MARINE_HOST = "marine-api.open-meteo.com"
_MARINE_URL = "https://marine-api.open-meteo.com/v1/marine"
_NWIS_HOST = "waterservices.usgs.gov"
_NWIS_URL = "https://waterservices.usgs.gov/nwis/"
_SNRH_HOST = "portal1.snirh.gov.br"
_SNRH_PLUV = "https://portal1.snirh.gov.br/server/rest/services/dados_abertos/Estacao_Pluviometrica/MapServer/0/query"
_SNRH_FLUV = "https://portal1.snirh.gov.br/server/rest/services/dados_abertos/Estacao_Fluviometrica/MapServer/0/query"
_ANA_HOST = "telemetriaws1.ana.gov.br"
_ANA_SERIE = "https://telemetriaws1.ana.gov.br/ServiceANA.asmx/HidroSerieHistorica"
_EONET_HOST = "eonet.gsfc.nasa.gov"
_EONET_URL = "https://eonet.gsfc.nasa.gov/api/v3/events"
_GDACS_HOST = "www.gdacs.org"
_GDACS_URL = "https://www.gdacs.org/gdacsapi/api/events/geteventlist/SEARCH"
_SWPC_HOST = "services.swpc.noaa.gov"
_SWPC_URL = "https://services.swpc.noaa.gov/"
_DONKI_HOST = "api.nasa.gov"
_DONKI_URL = "https://api.nasa.gov/DONKI/"
_METEOSTAT_HOST = "data.meteostat.net"
_METEOSTAT_URL = "https://data.meteostat.net/"
_INMET_HOST = "apiprevmet3.inmet.gov.br"
_INMET_PREV = "https://apiprevmet3.inmet.gov.br/prevision/"
_INMET_HIST_HOST = "portal.inmet.gov.br"
_INMET_HIST = "https://portal.inmet.gov.br/uploads/dadoshistoricos/"
_POWER_HOST = "power.larc.nasa.gov"
_POWER_URL = "https://power.larc.nasa.gov/api/temporal/daily/point"
_SWDI_HOST = "www.ncei.noaa.gov"
_SWDI_URL = "https://www.ncei.noaa.gov/swdiws/csv/nldn/"
_SGB_HOST = "geoportal.sgb.gov.br"
_SGB_CEMADEN = "https://geoportal.sgb.gov.br/server/rest/services/Cemaden/MapServer/0/query"
_INPE_HOST = "dataserver-coids.inpe.br"
_INPE_FOCOS = "https://dataserver-coids.inpe.br/queimadas/queimadas/"
_TERRA_HOST = "terrabrasilis.dpi.inpe.br"
_TERRA_WFS = "https://terrabrasilis.dpi.inpe.br/geoserver/ows"
_TERRA_CAPS = "https://terrabrasilis.dpi.inpe.br/geoserver/ows?service=WFS&version=1.0.0&request=GetCapabilities"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_STATE_RE = re.compile(r"\A[A-Z]{2}\Z")
_EARTH = 6371.0


# ---------------------------------------------------------------------------
# Auxiliares


def _now_iso() -> str:
    """Instante atual em UTC (ISO 8601)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fail(
    source: str,
    error: str,
    *,
    status: int | None = None,
    rate_limited: bool = False,
    retry_after: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro remoto (nunca levanta exceção)."""
    result: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        result["status"] = status
    if rate_limited:
        result["rate_limited"] = True
    if retry_after is not None:
        result["retry_after"] = retry_after
    return result


def _ok(source: str, **fields: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso: sempre com ``source``, ``ok`` e data."""
    result: dict[str, Any] = {"source": source, "ok": True, "coletado_em": _now_iso()}
    result.update(fields)
    return result


def _header(result: FetchResult, name: str) -> str | None:
    """Lê um cabeçalho sem depender da caixa (case-insensitive)."""
    wanted = name.lower()
    for key, value in (result.headers or {}).items():
        if key.lower() == wanted:
            return value
    return None


def _fetch(
    source: str,
    url: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Um GET/POST via FETCH; devolve (resultado, None) ou (None, erro)."""
    try:
        result = FETCH(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=(host,),
            max_bytes=max_bytes,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    if result.status == 429:
        raw = _header(result, "Retry-After")
        try:
            retry_after = int(raw.strip()) if raw else None
        except ValueError:
            retry_after = None
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429)",
            status=429,
            rate_limited=True,
            retry_after=retry_after,
        )
    if result.status == 404:
        return None, _fail(source, f"registro não encontrado em {source} (HTTP 404)", status=404)
    if result.status >= 400:
        return None, _fail(source, f"{source} respondeu HTTP {result.status}", status=result.status)
    return result, None


def _fetch_json(
    source: str,
    url: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET JSON via FETCH; devolve (dados, None) ou (None, erro)."""
    result, error = _fetch(source, url, host, headers=headers, max_bytes=max_bytes)
    if error is not None:
        return None, error
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _fail(source, f"{source} devolveu JSON inválido: {exc}")


def _fetch_text(
    source: str,
    url: str,
    host: str,
    *,
    max_bytes: int = _MAX_BYTES,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET texto via FETCH; devolve (texto, None) ou (None, erro)."""
    result, error = _fetch(source, url, host, max_bytes=max_bytes)
    if error is not None:
        return None, error
    return result.body.decode("utf-8", errors="replace"), None


def _as_list(data: Any) -> list[Any]:
    """Normaliza um payload para lista."""
    if isinstance(data, list):
        return data
    if data is None:
        return []
    return [data]


def _to_float(value: Any, default: float | None = None) -> float | None:
    """Converte para float; devolve ``default`` quando inválido."""
    if value is None or value == "":
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _to_int(value: Any, default: int | None = None) -> int | None:
    """Converte para int; devolve ``default`` quando inválido."""
    result = _to_float(value)
    return default if result is None else int(result)


def _validate_lat(lat: object) -> float:
    """Valida latitude em graus decimais."""
    value = _to_float(lat)
    if value is None or not -90.0 <= value <= 90.0:
        raise ValidationError(f"latitude inválida: {lat!r} (esperado -90 a 90)")
    return value


def _validate_lon(lon: object) -> float:
    """Valida longitude em graus decimais."""
    value = _to_float(lon)
    if value is None or not -180.0 <= value <= 180.0:
        raise ValidationError(f"longitude inválida: {lon!r} (esperado -180 a 180)")
    return value


def _validate_date(value: object, *, label: str = "a data") -> str:
    """Valida uma data ``AAAA-MM-DD``; devolve normalizada."""
    if not isinstance(value, str) or not _DATE_RE.match(value.strip()):
        raise ValidationError(f"{label} inválida: {value!r} (esperado 'AAAA-MM-DD')")
    try:
        datetime.strptime(value.strip(), "%Y-%m-%d")
    except ValueError:
        raise ValidationError(f"{label} inválida: {value!r}") from None
    return value.strip()


def _validate_nonempty(value: object, *, label: str = "o valor") -> str:
    """Valida uma string não vazia (limite 200 caracteres)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} precisa ser uma string não vazia")
    clean = value.strip()
    if len(clean) > 200:
        raise ValidationError(f"{label} excede 200 caracteres")
    return clean


def _validate_limit(value: object, *, default: int = 50, maximum: int = 1000) -> int:
    """Valida um limite de resultados (1..maximum)."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(maximum, number))


def _validate_bbox(bbox: object) -> tuple[float, float, float, float] | None:
    """Valida bbox (minlon, minlat, maxlon, maxlat); None quando ausente."""
    if bbox is None:
        return None
    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        raise ValidationError("bbox precisa ter 4 números (minlon, minlat, maxlon, maxlat)")
    minlon, minlat, maxlon, maxlat = (_validate_lon(bbox[0]), _validate_lat(bbox[1]),
                                      _validate_lon(bbox[2]), _validate_lat(bbox[3]))
    if minlon >= maxlon or minlat >= maxlat:
        raise ValidationError("bbox inválida: mínimo precisa ser menor que o máximo")
    return (minlon, minlat, maxlon, maxlat)


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distância do grande círculo entre dois pontos (km)."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * _EARTH * math.asin(min(1.0, math.sqrt(a)))


def _sem_acento(texto: str) -> str:
    """Normaliza texto sem acentos e em minúsculas (para filtros)."""
    decomposed = unicodedata.normalize("NFKD", texto)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).casefold()


def _parse_csv_text(text: str, *, delimiter: str = ",") -> list[dict[str, str]]:
    """Parseia CSV em texto; devolve lista de dicionários por linha."""
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    rows: list[dict[str, str]] = []
    for row in reader:
        clean = {str(k).strip(): ("" if v is None else str(v).strip()) for k, v in row.items() if k}
        if any(clean.values()):
            rows.append(clean)
    return rows


def _first(dados: dict[str, Any], *keys: str) -> Any:
    """Primeiro valor presente entre as chaves candidatas (case-insensitive)."""
    lowered = {str(k).lower(): v for k, v in dados.items()}
    for key in keys:
        if key.lower() in lowered:
            return lowered[key.lower()]
    return None


# ---------------------------------------------------------------------------
# Sísmico — USGS / EMSC / IRIS


def _usgs_event(feature: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma feature GeoJSON do USGS/EMSC para um evento."""
    props = feature.get("properties", {}) or {}
    geometry = feature.get("geometry", {}) or {}
    coords = geometry.get("coordinates") or []
    time_ms = props.get("time")
    return {
        "id": feature.get("id") or props.get("id"),
        "magnitude": _to_float(props.get("mag")),
        "local": props.get("place"),
        "profundidade_km": _to_float(coords[2]) if len(coords) > 2 else None,
        "latitude": _to_float(coords[1]) if len(coords) > 1 else None,
        "longitude": _to_float(coords[0]) if coords else None,
        "hora_utc": (
            datetime.fromtimestamp(time_ms / 1000, tz=timezone.utc).isoformat()
            if isinstance(time_ms, (int, float)) else props.get("time")
        ),
        "tsunami": props.get("tsunami"),
        "alerta": props.get("alert"),
        "sentido": _to_int(props.get("felt")),
        "url": props.get("url"),
    }


def _usgs_query_params(
    *,
    inicio: str | None = None,
    fim: str | None = None,
    mag_min: float | None = None,
    mag_max: float | None = None,
    prof_min: float | None = None,
    prof_max: float | None = None,
    bbox: tuple[float, float, float, float] | None = None,
    lat: float | None = None,
    lon: float | None = None,
    raio_km: float | None = None,
    limite: int = 100,
) -> dict[str, str]:
    """Monta os parâmetros do FDSN event (USGS/EMSC)."""
    params: dict[str, str] = {"format": "geojson", "limit": str(limite), "orderby": "time"}
    if inicio:
        params["starttime"] = inicio
    if fim:
        params["endtime"] = fim
    if mag_min is not None:
        params["minmagnitude"] = str(mag_min)
    if mag_max is not None:
        params["maxmagnitude"] = str(mag_max)
    if prof_min is not None:
        params["mindepth"] = str(prof_min)
    if prof_max is not None:
        params["maxdepth"] = str(prof_max)
    if bbox is not None:
        params["minlongitude"] = str(bbox[0])
        params["minlatitude"] = str(bbox[1])
        params["maxlongitude"] = str(bbox[2])
        params["maxlatitude"] = str(bbox[3])
    if lat is not None and lon is not None and raio_km is not None:
        params["latitude"] = str(lat)
        params["longitude"] = str(lon)
        params["maxradiuskm"] = str(raio_km)
    return params


def masint_recent_earthquakes_region(
    lat: float,
    lon: float,
    raio_km: float | None = None,
    bbox: list[float] | tuple[float, ...] | None = None,
    mag_min: float = 0.0,
    dias: int = 7,
    limite: int = 100,
) -> dict[str, Any]:
    """Terremotos recentes num raio ou bbox, com magnitude mínima (USGS).

    Entradas: lat/lon do centro, raio_km ou bbox, mag_min, dias, limite.
    Saída: lista de eventos {id, magnitude, local, profundidade_km,
    hora_utc, tsunami}. Fonte: USGS Earthquake Hazards Program (FDSN).
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    box = _validate_bbox(bbox)
    if raio_km is None and box is None:
        raise ValidationError("informe raio_km ou bbox")
    if raio_km is not None and (not isinstance(raio_km, (int, float)) or raio_km <= 0 or raio_km > 20000):
        raise ValidationError("raio_km precisa ser um número entre 0 e 20000")
    dias = max(1, min(365, int(dias)))
    fim = datetime.now(timezone.utc)
    inicio = fim - timedelta(days=dias)
    params = _usgs_query_params(
        inicio=inicio.strftime("%Y-%m-%d"),
        fim=fim.strftime("%Y-%m-%d"),
        mag_min=float(mag_min),
        bbox=box,
        lat=latitude,
        lon=longitude,
        raio_km=raio_km,
        limite=_validate_limit(limite),
    )
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FDSN}query?{urlencode(params)}",
        _USGS_HOST,
    )
    if error is not None:
        return error
    eventos = [_usgs_event(f) for f in _as_list((data or {}).get("features"))]
    return _ok("usgs_earthquakes", eventos=eventos, total=len(eventos),
               centro={"latitude": latitude, "longitude": longitude, "raio_km": raio_km})


def masint_earthquake_by_id(event_id: str) -> dict[str, Any]:
    """Detalhe completo de um evento USGS por ID.

    Devolve magnitude, local, profundidade, hora, sentido (felt), alerta,
    tsunami e links de produtos (ShakeMap, PAGER, DYFI).
    """
    evento = _validate_nonempty(event_id, label="o event_id")
    if not re.match(r"\A[A-Za-z0-9]+\Z", evento):
        raise ValidationError(f"event_id inválido: {event_id!r}")
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FEED}detail/{quote(evento)}.geojson",
        _USGS_HOST,
    )
    if error is not None:
        return error
    props = (data or {}).get("properties", {}) or {}
    products = (data or {}).get("properties", {}).get("products", {}) or {}
    evento_out = _usgs_event(data or {})
    evento_out.update({
        "sentido": _to_int(props.get("felt")),
        "cdi": _to_float(props.get("cdi")),
        "mmi": _to_float(props.get("mmi")),
        "alerta": props.get("alert"),
        "status": props.get("status"),
        "tipo": props.get("type"),
        "fontes": props.get("sources"),
        "produtos": sorted(products.keys()),
    })
    return _ok("usgs_earthquakes", evento=evento_out)


def masint_earthquake_search_window(
    inicio: str,
    fim: str,
    mag_min: float | None = None,
    mag_max: float | None = None,
    profundidade_min: float | None = None,
    profundidade_max: float | None = None,
    bbox: list[float] | tuple[float, ...] | None = None,
    limite: int = 100,
) -> dict[str, Any]:
    """Busca no catálogo USGS por janela de tempo, magnitude, profundidade e bbox."""
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    params = _usgs_query_params(
        inicio=start,
        fim=end,
        mag_min=mag_min,
        mag_max=mag_max,
        prof_min=profundidade_min,
        prof_max=profundidade_max,
        bbox=_validate_bbox(bbox),
        limite=_validate_limit(limite),
    )
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FDSN}query?{urlencode(params)}",
        _USGS_HOST,
    )
    if error is not None:
        return error
    eventos = [_usgs_event(f) for f in _as_list((data or {}).get("features"))]
    return _ok("usgs_earthquakes", eventos=eventos, total=len(eventos),
               janela={"inicio": start, "fim": end})


def masint_earthquake_count_window(
    inicio: str,
    fim: str,
    mag_min: float | None = None,
    mag_max: float | None = None,
    bbox: list[float] | tuple[float, ...] | None = None,
) -> dict[str, Any]:
    """Conta eventos que casam com os filtros, sem listar (USGS FDSN count)."""
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    params = _usgs_query_params(inicio=start, fim=end, mag_min=mag_min,
                                mag_max=mag_max, bbox=_validate_bbox(bbox))
    params.pop("format", None)
    params.pop("limit", None)
    params.pop("orderby", None)
    result, error = _fetch(
        "usgs_earthquakes",
        f"{_USGS_FDSN}count?{urlencode(params)}",
        _USGS_HOST,
    )
    if error is not None:
        return error
    total = _to_int(result.body.decode("utf-8", errors="replace").strip())
    if total is None:
        return _fail("usgs_earthquakes", "o USGS devolveu uma contagem inválida")
    return _ok("usgs_earthquakes", total=total, janela={"inicio": start, "fim": end})


def masint_earthquake_nearest_place(
    lat: float,
    lon: float,
    mag_min: float = 0.0,
    dias: int = 30,
) -> dict[str, Any]:
    """Terremoto mais próximo de um ponto (USGS, raio de 500 km)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    dias = max(1, min(365, int(dias)))
    fim = datetime.now(timezone.utc)
    inicio = fim - timedelta(days=dias)
    params = _usgs_query_params(
        inicio=inicio.strftime("%Y-%m-%d"),
        fim=fim.strftime("%Y-%m-%d"),
        mag_min=float(mag_min),
        lat=latitude,
        lon=longitude,
        raio_km=500,
        limite=200,
    )
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FDSN}query?{urlencode(params)}",
        _USGS_HOST,
    )
    if error is not None:
        return error
    eventos = [_usgs_event(f) for f in _as_list((data or {}).get("features"))]
    melhor: dict[str, Any] | None = None
    melhor_dist: float | None = None
    for evento in eventos:
        if evento["latitude"] is None or evento["longitude"] is None:
            continue
        dist = _haversine_km(latitude, longitude, evento["latitude"], evento["longitude"])
        if melhor_dist is None or dist < melhor_dist:
            melhor, melhor_dist = evento, dist
    if melhor is None:
        return _ok("usgs_earthquakes", evento=None, distancia_km=None,
                   mensagem="nenhum terremoto no raio de 500 km no período")
    melhor["distancia_km"] = round(melhor_dist, 1)
    return _ok("usgs_earthquakes", evento=melhor, distancia_km=round(melhor_dist, 1))


def masint_earthquake_significant_list(periodo: str = "month", limite: int = 100) -> dict[str, Any]:
    """Eventos significativos (feed ``significant``) do período (USGS).

    Período: ``hour``, ``day``, ``week`` ou ``month``.
    """
    period = _validate_nonempty(periodo, label="o período").lower()
    if period not in ("hour", "day", "week", "month"):
        raise ValidationError("período precisa ser hour, day, week ou month")
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FEED}summary/significant_{period}.geojson",
        _USGS_HOST,
    )
    if error is not None:
        return error
    eventos = [_usgs_event(f) for f in _as_list((data or {}).get("features"))]
    return _ok("usgs_earthquakes", eventos=eventos[:_validate_limit(limite)],
               total=len(eventos), periodo=period)


def masint_earthquake_shakemap_summary(event_id: str) -> dict[str, Any]:
    """Resumo do ShakeMap: intensidade máxima (MMI) e links do produto.

    Usa o detalhe do evento USGS; o MMI vem das propriedades do evento
    e o link do ShakeMap, dos produtos anexados. Magnitudes e MMI são
    revisados após o evento (dado provisório).
    """
    detalhe = masint_earthquake_by_id(event_id)
    if not detalhe.get("ok"):
        return detalhe
    evento = detalhe["evento"]
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FEED}detail/{quote(_validate_nonempty(event_id, label='o event_id'))}.geojson",
        _USGS_HOST,
    )
    if error is not None:
        return error
    products = ((data or {}).get("properties", {}) or {}).get("products", {}) or {}
    shakemap = _as_list(products.get("shakemap"))
    urls: dict[str, Any] = {}
    if shakemap:
        contents = (shakemap[0] or {}).get("contents", {}) or {}
        for key, value in contents.items():
            if isinstance(value, dict) and value.get("url"):
                urls[key] = value["url"]
    return _ok(
        "usgs_earthquakes",
        evento_id=evento["id"],
        mmi_max=evento.get("mmi"),
        alerta=evento.get("alerta"),
        magnitude=evento.get("magnitude"),
        local=evento.get("local"),
        shakemap_disponivel=bool(shakemap),
        urls_shakemap=urls,
        revisado=evento.get("status"),
    )


def masint_earthquake_compare_sources(
    lat: float,
    lon: float,
    inicio: str,
    fim: str,
    mag_min: float = 0.0,
) -> dict[str, Any]:
    """Compara o mesmo evento em USGS e EMSC (magnitude, local, hora).

    Busca eventos próximos do ponto nas duas agências na janela e casa
    o par mais próximo no tempo; devolve o delta de magnitude e de
    posição e se as fontes divergem (delta de magnitude >= 0,3).
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    params = _usgs_query_params(inicio=start, fim=end, mag_min=float(mag_min),
                                lat=latitude, lon=longitude, raio_km=200, limite=50)
    usgs_data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FDSN}query?{urlencode(params)}",
        _USGS_HOST,
    )
    if error is not None:
        return error
    emsc_params = dict(params)
    emsc_params["format"] = "json"
    emsc_data, error = _fetch_json(
        "emsc_seismic_portal",
        f"{_EMSC_FDSN}?{urlencode(emsc_params)}",
        _EMSC_HOST,
    )
    if error is not None:
        return error
    usgs_events = [_usgs_event(f) for f in _as_list((usgs_data or {}).get("features"))]
    emsc_events = [_usgs_event(f) for f in _as_list((emsc_data or {}).get("features"))]
    pares: list[dict[str, Any]] = []
    for usgs in usgs_events:
        if not usgs.get("hora_utc"):
            continue
        try:
            t_usgs = datetime.fromisoformat(str(usgs["hora_utc"]).replace("Z", "+00:00"))
        except ValueError:
            continue
        melhor: dict[str, Any] | None = None
        melhor_delta: float | None = None
        for emsc in emsc_events:
            if not emsc.get("hora_utc"):
                continue
            try:
                t_emsc = datetime.fromisoformat(str(emsc["hora_utc"]).replace("Z", "+00:00"))
            except ValueError:
                continue
            delta_s = abs((t_usgs - t_emsc).total_seconds())
            if melhor_delta is None or delta_s < melhor_delta:
                melhor, melhor_delta = emsc, delta_s
        if melhor is None or melhor_delta is None or melhor_delta > 3600:
            continue
        delta_mag = None
        if usgs.get("magnitude") is not None and melhor.get("magnitude") is not None:
            delta_mag = round(abs(usgs["magnitude"] - melhor["magnitude"]), 2)
        distancia = None
        if None not in (usgs.get("latitude"), usgs.get("longitude"),
                        melhor.get("latitude"), melhor.get("longitude")):
            distancia = round(_haversine_km(usgs["latitude"], usgs["longitude"],
                                            melhor["latitude"], melhor["longitude"]), 1)
        pares.append({
            "usgs": usgs,
            "emsc": melhor,
            "delta_tempo_s": round(melhor_delta, 1),
            "delta_magnitude": delta_mag,
            "distancia_km": distancia,
            "divergente": bool(delta_mag is not None and delta_mag >= 0.3),
        })
    return _ok("usgs_earthquakes", pares=pares, total=len(pares),
               fontes=["usgs_earthquakes", "emsc_seismic_portal"])


def masint_earthquake_aftershock_window(
    event_id: str,
    raio_km: float = 100,
    dias: int = 30,
) -> dict[str, Any]:
    """Réplicas após um evento principal, num raio e janela (USGS)."""
    detalhe = masint_earthquake_by_id(event_id)
    if not detalhe.get("ok"):
        return detalhe
    principal = detalhe["evento"]
    if principal.get("latitude") is None or principal.get("hora_utc") is None:
        return _fail("usgs_earthquakes", "o evento principal não tem posição/hora para buscar réplicas")
    if not (0 < float(raio_km) <= 2000):
        raise ValidationError("raio_km precisa ser um número entre 0 e 2000")
    dias = max(1, min(365, int(dias)))
    inicio = datetime.fromisoformat(str(principal["hora_utc"]).replace("Z", "+00:00"))
    fim = inicio + timedelta(days=dias)
    params = _usgs_query_params(
        inicio=inicio.strftime("%Y-%m-%dT%H:%M:%S"),
        fim=fim.strftime("%Y-%m-%dT%H:%M:%S"),
        lat=principal["latitude"],
        lon=principal["longitude"],
        raio_km=float(raio_km),
        limite=500,
    )
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FDSN}query?{urlencode(params)}",
        _USGS_HOST,
    )
    if error is not None:
        return error
    replicas = [
        _usgs_event(f)
        for f in _as_list((data or {}).get("features"))
        if (f.get("id") or "") != principal["id"]
    ]
    replicas.sort(key=lambda e: str(e.get("hora_utc") or ""))
    return _ok("usgs_earthquakes", principal=principal, replicas=replicas,
               total=len(replicas), raio_km=float(raio_km), dias=dias)


def masint_seismic_station_inventory(
    rede: str | None = None,
    bbox: list[float] | tuple[float, ...] | None = None,
    limite: int = 100,
) -> dict[str, Any]:
    """Estações sísmicas de uma rede/região (EarthScope/IRIS FDSN station).

    Devolve código, latitude, longitude, operador e canais quando
    informados. Formato texto do FDSN (``level=station``).
    """
    params: dict[str, str] = {"format": "text", "level": "station"}
    if rede:
        params["network"] = _validate_nonempty(rede, label="a rede").upper()
    box = _validate_bbox(bbox)
    if box is not None:
        params["minlongitude"] = str(box[0])
        params["minlatitude"] = str(box[1])
        params["maxlongitude"] = str(box[2])
        params["maxlatitude"] = str(box[3])
    text, error = _fetch_text(
        "iris_fdsn",
        f"{_IRIS_STATION}?{urlencode(params)}",
        _IRIS_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    estacoes: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 6:
            continue
        estacoes.append({
            "rede": parts[0],
            "codigo": parts[1],
            "latitude": _to_float(parts[2]),
            "longitude": _to_float(parts[3]),
            "elevacao_m": _to_float(parts[4]),
            "operador": parts[5] if len(parts) > 5 else None,
            "inicio": parts[6] if len(parts) > 6 else None,
        })
        if len(estacoes) >= _validate_limit(limite):
            break
    return _ok("iris_fdsn", estacoes=estacoes, total=len(estacoes))


# ---------------------------------------------------------------------------
# Vulcões — Smithsonian GVP / USGS HANS / NASA EONET


def _gvp_wfs(
    layer: str,
    *,
    cql: str | None = None,
    limite: int = 100,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Consulta WFS do GVP (GeoServer) e devolve o GeoJSON."""
    params: dict[str, str] = {
        "service": "WFS",
        "version": "2.0.0",
        "request": "GetFeature",
        "typeName": layer,
        "outputFormat": "application/json",
        "count": str(limite),
        "srsName": "EPSG:4326",
    }
    if cql:
        params["CQL_FILTER"] = cql
    return _fetch_json(
        "gvp_volcanoes",
        f"{_GVP_WFS}?{urlencode(params)}",
        _GVP_HOST,
        max_bytes=_BIG_BYTES,
    )


def _gvp_volcano(feature: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma feature de vulcão do GVP."""
    props = feature.get("properties", {}) or {}
    geometry = feature.get("geometry", {}) or {}
    coords = geometry.get("coordinates") or []
    return {
        "numero_gvp": _first(props, "Volcano_Number", "volcano_number"),
        "nome": _first(props, "Volcano_Name", "volcano_name"),
        "tipo": _first(props, "Volcano_Type", "volcano_type"),
        "elevacao_m": _to_float(_first(props, "Elevation", "elevation")),
        "pais": _first(props, "Country", "country"),
        "regiao": _first(props, "Region", "region"),
        "subregiao": _first(props, "Subregion", "subregion"),
        "ultima_erupcao_ano": _first(props, "Last_Eruption_Year", "last_eruption_year"),
        "latitude": _to_float(coords[1]) if len(coords) > 1 else _to_float(_first(props, "Latitude", "latitude")),
        "longitude": _to_float(coords[0]) if coords else _to_float(_first(props, "Longitude", "longitude")),
    }


def masint_volcano_catalog_search(
    nome: str | None = None,
    pais: str | None = None,
    tipo: str | None = None,
    limite: int = 50,
) -> dict[str, Any]:
    """Busca vulcões por nome, país, região ou tipo (GVP WFS).

    Cita a versão do banco: Global Volcanism Program, Volcanoes of the
    World (v. 5.x), Smithsonian Institution.
    """
    filtros: list[str] = []
    if nome:
        safe = _validate_nonempty(nome, label="o nome").replace("'", "''")
        filtros.append(f"Volcano_Name ILIKE '%{safe}%'")
    if pais:
        safe = _validate_nonempty(pais, label="o país").replace("'", "''")
        filtros.append(f"Country ILIKE '%{safe}%'")
    if tipo:
        safe = _validate_nonempty(tipo, label="o tipo").replace("'", "''")
        filtros.append(f"Volcano_Type ILIKE '%{safe}%'")
    data, error = _gvp_wfs(
        "GVP-VOTW:Smithsonian_VOTW_Holocene_Volcanoes",
        cql=" AND ".join(filtros) if filtros else None,
        limite=_validate_limit(limite, maximum=500),
    )
    if error is not None:
        return error
    vulcoes = [_gvp_volcano(f) for f in _as_list((data or {}).get("features"))]
    return _ok("gvp_volcanoes", vulcoes=vulcoes, total=len(vulcoes),
               citacao="Global Volcanism Program, Volcanoes of the World (v. 5.x), Smithsonian Institution")


def masint_volcano_eruptions_by_number(numero_gvp: int | str, limite: int = 100) -> dict[str, Any]:
    """Erupções registradas de um vulcão (GVP, por número de 6 dígitos)."""
    try:
        numero = int(numero_gvp)
    except (TypeError, ValueError):
        raise ValidationError(f"número GVP inválido: {numero_gvp!r} (esperado inteiro de 6 dígitos)") from None
    if not 100000 <= numero <= 999999:
        raise ValidationError("número GVP precisa ter 6 dígitos")
    data, error = _gvp_wfs(
        "GVP-VOTW:Smithsonian_VOTW_Holocene_Eruptions",
        cql=f"Volcano_Number = {numero}",
        limite=_validate_limit(limite, maximum=500),
    )
    if error is not None:
        return error
    erupcoes: list[dict[str, Any]] = []
    for feature in _as_list((data or {}).get("features")):
        props = feature.get("properties", {}) or {}
        erupcoes.append({
            "numero_gvp": _first(props, "Volcano_Number", "volcano_number"),
            "numero_erupcao": _first(props, "Eruption_Number", "eruption_number"),
            "ano_inicio": _first(props, "Start_Year", "start_year"),
            "ano_fim": _first(props, "End_Year", "end_year"),
            "vei": _to_int(_first(props, "VEI", "vei")),
            "evidencia": _first(props, "Evidence_Method_Dating", "evidence_method_dating"),
        })
    erupcoes.sort(key=lambda e: str(e.get("ano_inicio") or ""), reverse=True)
    return _ok("gvp_volcanoes", numero_gvp=numero, erupcoes=erupcoes, total=len(erupcoes))


def masint_volcano_recent_eruptions(ano: int, limite: int = 50) -> dict[str, Any]:
    """Erupções mais recentes do catálogo GVP (por ano de início)."""
    try:
        year = int(ano)
    except (TypeError, ValueError):
        raise ValidationError(f"ano inválido: {ano!r}") from None
    if not 1500 <= year <= datetime.now(timezone.utc).year + 1:
        raise ValidationError("ano fora do intervalo do catálogo (1500..ano atual)")
    data, error = _gvp_wfs(
        "GVP-VOTW:Smithsonian_VOTW_Holocene_Eruptions",
        cql=f"Start_Year = {year}",
        limite=_validate_limit(limite, maximum=500),
    )
    if error is not None:
        return error
    erupcoes: list[dict[str, Any]] = []
    for feature in _as_list((data or {}).get("features")):
        props = feature.get("properties", {}) or {}
        erupcoes.append({
            "numero_gvp": _first(props, "Volcano_Number", "volcano_number"),
            "nome_vulcao": _first(props, "Volcano_Name", "volcano_name"),
            "ano_inicio": _first(props, "Start_Year", "start_year"),
            "ano_fim": _first(props, "End_Year", "end_year"),
            "vei": _to_int(_first(props, "VEI", "vei")),
        })
    return _ok("gvp_volcanoes", ano=year, erupcoes=erupcoes, total=len(erupcoes))


def masint_volcano_active_status(limite: int = 50) -> dict[str, Any]:
    """Vulcões com erupção em curso (cruza GVP + EONET).

    EONET lista os eventos vulcânicos abertos; o GVP confirma erupções
    com início no ano atual. Divergências são esperadas (fontes com
    critérios distintos) e aparecem no campo ``fontes`` de cada item.
    """
    data, error = _fetch_json(
        "nasa_eonet",
        f"{_EONET_URL}?status=open&category=volcanoes&limit={_validate_limit(limite)}",
        _EONET_HOST,
    )
    if error is not None:
        return error
    ano_atual = datetime.now(timezone.utc).year
    gvp_data, gvp_error = _gvp_wfs(
        "GVP-VOTW:Smithsonian_VOTW_Holocene_Eruptions",
        cql=f"Start_Year = {ano_atual}",
        limite=200,
    )
    gvp_nomes: set[str] = set()
    if gvp_data is not None:
        for feature in _as_list(gvp_data.get("features")):
            nome = _first(feature.get("properties", {}) or {}, "Volcano_Name", "volcano_name")
            if nome:
                gvp_nomes.add(_sem_acento(str(nome)))
    ativos: list[dict[str, Any]] = []
    for evento in _as_list((data or {}).get("events")):
        titulo = evento.get("title", "") or ""
        fontes = ["nasa_eonet"]
        if _sem_acento(titulo) in gvp_nomes:
            fontes.append("gvp_volcanoes")
        geometria = _as_list(evento.get("geometry"))
        coords = (geometria[-1] or {}).get("coordinates") if geometria else None
        ativos.append({
            "vulcao": titulo,
            "inicio": (geometria[-1] or {}).get("date") if geometria else None,
            "latitude": _to_float(coords[1]) if coords and len(coords) > 1 else None,
            "longitude": _to_float(coords[0]) if coords else None,
            "fontes": fontes,
            "id_eonet": evento.get("id"),
        })
    return _ok("nasa_eonet", vulcoes_ativos=ativos, total=len(ativos),
               fontes=["nasa_eonet", "gvp_volcanoes"])


def masint_volcano_alert_level_us(vulcao: str | None = None, limite: int = 100) -> dict[str, Any]:
    """Nível de alerta atual de vulcões dos EUA (USGS Volcano HANS)."""
    data, error = _fetch_json(
        "usgs_volcano_hans",
        f"{_HANS_API}getCAVWVolcanoes",
        _HANS_HOST,
    )
    if error is not None:
        return error
    vulcoes: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        nome = item.get("volcanoName") or item.get("name")
        if vulcao and nome and _sem_acento(vulcao) not in _sem_acento(str(nome)):
            continue
        vulcoes.append({
            "vulcao": nome,
            "nivel_alerta": item.get("alertLevel") or item.get("currentAlertLevel"),
            "cor_aviacao": item.get("aviationColor") or item.get("currentAviationColor"),
            "numero_gvp": item.get("volcanoNumber"),
            "latitude": _to_float(item.get("latitude")),
            "longitude": _to_float(item.get("longitude")),
        })
        if len(vulcoes) >= _validate_limit(limite):
            break
    return _ok("usgs_volcano_hans", vulcoes=vulcoes, total=len(vulcoes))


# ---------------------------------------------------------------------------
# Radiação — Safecast / EPA RadNet


def masint_radiation_nearby_safecast(
    lat: float,
    lon: float,
    distancia_km: float = 50,
    limite: int = 50,
) -> dict[str, Any]:
    """Medições Safecast perto de um ponto (CC0, sem chave).

    Distância em km (convertida para metros na API). Valores em µSv/h.
    Leitura de sensor cidadão: não equivale a monitor de referência.
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    if not (0 < float(distancia_km) <= 1000):
        raise ValidationError("distancia_km precisa ser um número entre 0 e 1000")
    params = {
        "latitude": str(latitude),
        "longitude": str(longitude),
        "distance": str(int(float(distancia_km) * 1000)),
    }
    data, error = _fetch_json(
        "safecast",
        f"{_SAFECAST_URL}?{urlencode(params)}",
        _SAFECAST_HOST,
    )
    if error is not None:
        return error
    medicoes: list[dict[str, Any]] = []
    for item in _as_list(data)[:_validate_limit(limite)]:
        if not isinstance(item, dict):
            continue
        medicoes.append({
            "valor_usv_h": _to_float(item.get("value")),
            "unidade": item.get("unit"),
            "capturado_em": item.get("captured_at"),
            "dispositivo": item.get("device_id"),
            "latitude": _to_float(item.get("latitude")),
            "longitude": _to_float(item.get("longitude")),
            "local": item.get("location_name"),
        })
    return _ok("safecast", medicoes=medicoes, total=len(medicoes),
               licenca="CC0", aviso="sensor cidadão; não equivale a monitor de referência")


def masint_radiation_anomaly_flag(
    medicoes: list[dict[str, Any]],
    limiar_usv_h: float = 0.5,
) -> dict[str, Any]:
    """Sinaliza leituras acima de um limiar (µSv/h) com baseline regional.

    Offline: recebe uma lista de medições {valor_usv_h} (por exemplo, da
    Safecast ou da RadNet), calcula a baseline como a mediana e sinaliza
    leituras acima do limiar e acima de 3x a baseline.
    """
    if not isinstance(medicoes, list) or not medicoes:
        raise ValidationError("medicoes precisa ser uma lista não vazia de medições")
    valores: list[float] = []
    for item in medicoes:
        if isinstance(item, dict):
            valor = _to_float(item.get("valor_usv_h", item.get("value")))
        else:
            valor = _to_float(item)
        if valor is not None:
            valores.append(valor)
    if not valores:
        raise ValidationError("nenhuma medição com valor numérico em medicoes")
    if not (0 < float(limiar_usv_h) <= 100):
        raise ValidationError("limiar_usv_h precisa ser um número entre 0 e 100")
    ordenados = sorted(valores)
    meio = len(ordenados) // 2
    baseline = (
        ordenados[meio] if len(ordenados) % 2 == 1
        else (ordenados[meio - 1] + ordenados[meio]) / 2
    )
    anomalas = [v for v in valores if v > float(limiar_usv_h) and v > 3 * baseline]
    return _ok(
        "offline",
        baseline_usv_h=round(baseline, 4),
        limiar_usv_h=float(limiar_usv_h),
        total=len(valores),
        anomalas=anomalas,
        total_anomalas=len(anomalas),
        maximo_usv_h=max(valores),
        razao_max_baseline=round(max(valores) / baseline, 2) if baseline else None,
    )


def masint_radiation_radnet_station(estado: str, limite: int = 100) -> dict[str, Any]:
    """Estações RadNet por estado dos EUA (EPA Envirofacts, sem chave).

    Lê a tabela de locais de monitoramento RadNet (tópico RADNET) do
    serviço Envirofacts REST.
    """
    uf = _validate_nonempty(estado, label="o estado").upper()
    if not _STATE_RE.match(uf):
        raise ValidationError("estado precisa ser a sigla de 2 letras (ex.: 'CA')")
    data, error = _fetch_json(
        "epa_radnet",
        f"{_ENVIRO_URL}ERM_MONITORING_LOCATION/STATE/{uf}/JSON",
        _ENVIRO_HOST,
    )
    if error is not None:
        return error
    estacoes: list[dict[str, Any]] = []
    for item in _as_list(data)[:_validate_limit(limite)]:
        if not isinstance(item, dict):
            continue
        estacoes.append({
            "id": _first(item, "MONITORING_LOCATION", "monitoring_location", "STATION_ID", "station_id"),
            "cidade": _first(item, "CITY", "city"),
            "estado": _first(item, "STATE", "state"),
            "latitude": _to_float(_first(item, "LATITUDE", "latitude")),
            "longitude": _to_float(_first(item, "LONGITUDE", "longitude")),
            "tipo": _first(item, "MONITORING_LOCATION_TYPE", "monitoring_location_type"),
        })
    return _ok("epa_radnet", estado=uf, estacoes=estacoes, total=len(estacoes))


def masint_radiation_radnet_latest(estacao_id: str, limite: int = 20) -> dict[str, Any]:
    """Últimos valores de uma estação RadNet (EPA Envirofacts).

    Lê a tabela ERM_RESULT (tópico RADNET) e filtra em código pelo
    local de monitoramento; valores de gama em µR/h quando informados.
    """
    estacao = _validate_nonempty(estacao_id, label="a estacao_id")
    data, error = _fetch_json(
        "epa_radnet",
        f"{_ENVIRO_URL}ERM_RESULT/ROWS/0:200/JSON",
        _ENVIRO_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    resultados: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        local = _first(item, "MONITORING_LOCATION", "monitoring_location",
                       "STATION_ID", "station_id", "LOCATION", "location")
        if local is None or str(local) != estacao:
            continue
        resultados.append({
            "estacao_id": str(local),
            "parametro": _first(item, "PARAMETER", "parameter", "ANALYTE", "analyte"),
            "valor": _to_float(_first(item, "RESULT", "result", "VALUE", "value")),
            "unidade": _first(item, "UNIT", "unit"),
            "coletado_em": _first(item, "SAMPLE_DATE", "sample_date", "COLLECTION_DATE", "collection_date"),
            "gama_ur_h": _to_float(_first(item, "GAMMA", "gamma")),
            "beta": _to_float(_first(item, "BETA", "beta")),
        })
        if len(resultados) >= _validate_limit(limite):
            break
    return _ok("epa_radnet", estacao_id=estacao, resultados=resultados,
               total=len(resultados),
               aviso="se vazio, a estação pode não ter resultados recentes na tabela ERM_RESULT")


# ---------------------------------------------------------------------------
# Qualidade do ar — cálculos offline (EPA/OMS)


_AQI_BREAKPOINTS: dict[str, list[tuple[float, float, int, int]]] = {
    # (conc. baixa, conc. alta, AQI baixo, AQI alto) — escala EPA
    "pm25": [(0.0, 12.0, 0, 50), (12.1, 35.4, 51, 100), (35.5, 55.4, 101, 150),
             (55.5, 150.4, 151, 200), (150.5, 250.4, 201, 300), (250.5, 350.4, 301, 400),
             (350.5, 500.4, 401, 500)],
    "pm10": [(0, 54, 0, 50), (55, 154, 51, 100), (155, 254, 101, 150),
             (255, 354, 151, 200), (355, 424, 201, 300), (425, 504, 301, 400),
             (505, 604, 401, 500)],
    "o3": [(0.0, 0.054, 0, 50), (0.055, 0.070, 51, 100), (0.071, 0.085, 101, 150),
           (0.086, 0.105, 151, 200), (0.106, 0.200, 201, 300)],
    "no2": [(0, 53, 0, 50), (54, 100, 51, 100), (101, 360, 101, 150),
            (361, 649, 151, 200), (650, 1249, 201, 300), (1250, 1649, 301, 400),
            (1650, 2049, 401, 500)],
    "so2": [(0, 35, 0, 50), (36, 75, 51, 100), (76, 185, 101, 150),
            (186, 304, 151, 200), (305, 604, 201, 300), (605, 804, 301, 400),
            (805, 1004, 401, 500)],
    "co": [(0.0, 4.4, 0, 50), (4.5, 9.4, 51, 100), (9.5, 12.4, 101, 150),
           (12.5, 15.4, 151, 200), (15.5, 30.4, 201, 300), (30.5, 40.4, 301, 400),
           (40.5, 50.4, 401, 500)],
}

_AQI_CATEGORIES = [
    (50, "Boa"), (100, "Moderada"), (150, "Insalubre para grupos sensíveis"),
    (200, "Insalubre"), (300, "Muito insalubre"), (500, "Perigosa"),
]

_WHO_LIMITS_24H: dict[str, float] = {
    "pm25": 15.0, "pm10": 45.0, "no2": 25.0, "so2": 40.0, "o3": 100.0, "co": 4.0,
}


def _aqi_subindex(poluente: str, concentracao: float) -> int | None:
    """Subíndice AQI (EPA) de um poluente; None fora da tabela."""
    for baixa, alta, aqi_baixo, aqi_alto in _AQI_BREAKPOINTS.get(poluente, []):
        if baixa <= concentracao <= alta:
            return round(((aqi_alto - aqi_baixo) / (alta - baixa)) * (concentracao - baixa) + aqi_baixo)
    return None


def masint_air_quality_aqi_compute(
    pm25: float | None = None,
    pm10: float | None = None,
    o3: float | None = None,
    no2: float | None = None,
    so2: float | None = None,
    co: float | None = None,
) -> dict[str, Any]:
    """Calcula AQI (escala EPA) a partir de concentrações (offline).

    Concentrações em µg/m³ (o3 em ppm, co em ppm). O AQI final é o maior
    subíndice; o poluente dominante é o que o produziu.
    """
    entradas = {"pm25": pm25, "pm10": pm10, "o3": o3, "no2": no2, "so2": so2, "co": co}
    subindices: dict[str, int] = {}
    for poluente, valor in entradas.items():
        if valor is None:
            continue
        numero = _to_float(valor)
        if numero is None or numero < 0:
            raise ValidationError(f"concentração inválida para {poluente}: {valor!r}")
        sub = _aqi_subindex(poluente, numero)
        if sub is not None:
            subindices[poluente] = sub
    if not subindices:
        raise ValidationError("informe ao menos uma concentração válida (pm25, pm10, o3, no2, so2 ou co)")
    dominante = max(subindices, key=lambda p: subindices[p])
    aqi = subindices[dominante]
    categoria = next((nome for teto, nome in _AQI_CATEGORIES if aqi <= teto), "Perigosa")
    return _ok("offline", aqi=aqi, categoria=categoria,
               poluente_dominante=dominante, subindices=subindices)


def masint_air_quality_pollutant_threshold(valores: dict[str, float]) -> dict[str, Any]:
    """Avalia concentrações contra limites da OMS (24 h, offline).

    Entrada: {poluente: valor em µg/m³} (co em mg/m³). Saída: por
    poluente, valor, limite OMS e se excedeu.
    """
    if not isinstance(valores, dict) or not valores:
        raise ValidationError("valores precisa ser um dicionário não vazio {poluente: concentração}")
    avaliacao: list[dict[str, Any]] = []
    for poluente, valor in valores.items():
        chave = str(poluente).lower().strip()
        numero = _to_float(valor)
        if numero is None or numero < 0:
            raise ValidationError(f"concentração inválida para {poluente}: {valor!r}")
        limite = _WHO_LIMITS_24H.get(chave)
        if limite is None:
            avaliacao.append({"poluente": chave, "valor": numero,
                              "limite_oms_24h": None, "excedeu": None,
                              "nota": "sem limite OMS 24h tabelado"})
            continue
        avaliacao.append({
            "poluente": chave,
            "valor": numero,
            "limite_oms_24h": limite,
            "excedeu": numero > limite,
            "razao_limite": round(numero / limite, 2),
        })
    excedidos = [a["poluente"] for a in avaliacao if a.get("excedeu")]
    return _ok("offline", avaliacao=avaliacao, total_excedidos=len(excedidos),
               excedidos=excedidos, referencia="OMS, Air Quality Guidelines 2021 (24 h)")


def masint_air_quality_purpleair_epa_correction(pm25: float, umidade: float) -> dict[str, Any]:
    """Aplica a correção EPA ao PM2.5 de sensor barato (offline).

    Fórmula EPA (Barkjohn et al., 2021): PM2.5_corrigido =
    0,524 × PM2.5 − 0,0862 × umidade_relativa + 5,75. Sensor barato não
    equivale a monitor de referência.
    """
    valor = _to_float(pm25)
    rh = _to_float(umidade)
    if valor is None or valor < 0:
        raise ValidationError(f"pm25 inválido: {pm25!r}")
    if rh is None or not 0 <= rh <= 100:
        raise ValidationError(f"umidade inválida: {umidade!r} (esperado 0 a 100 %)")
    corrigido = 0.524 * valor - 0.0862 * rh + 5.75
    return _ok("offline", pm25_original=valor, umidade_relativa=rh,
               pm25_corrigido=round(max(0.0, corrigido), 2),
               formula="EPA: 0,524×PM2.5 − 0,0862×UR + 5,75")


# ---------------------------------------------------------------------------
# Oceanos, marés e água — NOAA CO-OPS / NDBC / Open-Meteo / USGS / ANA


def masint_tide_predictions_station(
    estacao_id: str,
    inicio: str,
    fim: str,
    datum: str = "MLLW",
    intervalo: str = "hilo",
) -> dict[str, Any]:
    """Previsão de maré de uma estação (NOAA CO-OPS).

    ``intervalo``: ``hilo`` (só preia/baixa-mar) ou ``hourly`` (horário).
    Alturas em metros, datum padrão MLLW.
    """
    estacao = _validate_nonempty(estacao_id, label="a estacao_id")
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    mode = _validate_nonempty(intervalo, label="o intervalo").lower()
    if mode not in ("hilo", "hourly"):
        raise ValidationError("intervalo precisa ser 'hilo' ou 'hourly'")
    params = {
        "begin_date": start.replace("-", ""),
        "end_date": end.replace("-", ""),
        "station": estacao,
        "product": "predictions",
        "datum": _validate_nonempty(datum, label="o datum").upper(),
        "time_zone": "gmt",
        "units": "metric",
        "format": "json",
        "interval": mode,
    }
    data, error = _fetch_json(
        "noaa_coops",
        f"{_COOPS_URL}?{urlencode(params)}",
        _COOPS_HOST,
    )
    if error is not None:
        return error
    if isinstance(data, dict) and data.get("error"):
        return _fail("noaa_coops", f"CO-OPS: {data['error'].get('message', 'erro desconhecido')}")
    previsoes: list[dict[str, Any]] = []
    for item in _as_list((data or {}).get("predictions")):
        previsoes.append({
            "hora_utc": item.get("t"),
            "altura_m": _to_float(item.get("v")),
            "tipo": item.get("type"),
        })
    return _ok("noaa_coops", estacao_id=estacao, previsoes=previsoes,
               total=len(previsoes), datum=params["datum"], intervalo=mode)


def masint_tide_high_low_today(estacao_id: str, datum: str = "MLLW") -> dict[str, Any]:
    """Preia-mar e baixa-mar de hoje numa estação (NOAA CO-OPS)."""
    hoje = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    resultado = masint_tide_predictions_station(estacao_id, hoje, hoje, datum=datum, intervalo="hilo")
    if not resultado.get("ok"):
        return resultado
    return _ok("noaa_coops", estacao_id=resultado["estacao_id"], data=hoje,
               preia_baixa=resultado["previsoes"], total=resultado["total"])


def masint_tide_station_search(nome: str, limite: int = 50) -> dict[str, Any]:
    """Busca estação de maré por nome (NOAA CO-OPS, catálogo de estações)."""
    termo = _sem_acento(_validate_nonempty(nome, label="o nome"))
    data, error = _fetch_json(
        "noaa_coops",
        f"{_COOPS_MDAPI}?type=tidepredictions",
        _COOPS_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    estacoes: list[dict[str, Any]] = []
    for item in _as_list((data or {}).get("stations")):
        nome_est = str(item.get("name") or "")
        if termo not in _sem_acento(nome_est):
            continue
        estacoes.append({
            "id": item.get("id"),
            "nome": nome_est,
            "estado": item.get("state"),
            "latitude": _to_float(item.get("lat")),
            "longitude": _to_float(item.get("lng")),
            "tipo": item.get("type"),
        })
        if len(estacoes) >= _validate_limit(limite):
            break
    return _ok("noaa_coops", busca=nome, estacoes=estacoes, total=len(estacoes))


def masint_buoy_latest_reading(boia_id: str) -> dict[str, Any]:
    """Leitura mais recente de uma boia NDBC (arquivo texto em tempo real).

    Campos: altura e período de onda, vento, temperatura da água.
    """
    boia = _validate_nonempty(boia_id, label="a boia_id")
    if not re.match(r"\A[A-Za-z0-9]{5}\Z", boia):
        raise ValidationError(f"boia_id inválida: {boia_id!r} (esperado código de 5 caracteres)")
    text, error = _fetch_text(
        "noaa_ndbc",
        f"{_NDBC_URL}{boia}.txt",
        _NDBC_HOST,
    )
    if error is not None:
        return error
    linhas = [l for l in (text or "").splitlines() if l.strip() and not l.startswith("#")]
    cabecalho: list[str] | None = None
    for linha in (text or "").splitlines():
        if linha.startswith("#"):
            partes = linha.lstrip("#").split()
            if partes and partes[0] == "YY":
                cabecalho = partes
                break
    if cabecalho is None:
        # Formato sem linha de comentário: primeira linha é o cabeçalho.
        if len(linhas) < 2:
            return _fail("noaa_ndbc", "a boia não devolveu leituras (arquivo vazio ou só cabeçalho)")
        cabecalho = linhas[0].split()
        valores = linhas[1].split()
    else:
        if not linhas:
            return _fail("noaa_ndbc", "a boia não devolveu leituras (arquivo vazio ou só cabeçalho)")
        valores = linhas[0].split()
    registro = dict(zip(cabecalho, valores))
    return _ok(
        "noaa_ndbc",
        boia_id=boia,
        medido_em=f"{registro.get('YY')}-{registro.get('MM')}-{registro.get('DD')} "
                  f"{registro.get('hh')}:{registro.get('mm')} UTC",
        onda_m=_to_float(registro.get("WVHT")),
        periodo_onda_s=_to_float(registro.get("DPD")),
        direcao_onda_graus=_to_float(registro.get("MWD")),
        vento_m_s=_to_float(registro.get("WSPD")),
        direcao_vento_graus=_to_float(registro.get("WDIR")),
        temp_agua_c=_to_float(registro.get("WTMP")),
        temp_ar_c=_to_float(registro.get("ATMP")),
        pressao_hpa=_to_float(registro.get("PRES")),
    )


def masint_marine_wave_forecast(lat: float, lon: float, horas: int = 24) -> dict[str, Any]:
    """Previsão de ondas por coordenada (Open-Meteo Marine, sem chave)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    horas = max(1, min(384, int(horas)))
    params = {
        "latitude": str(latitude),
        "longitude": str(longitude),
        "hourly": "wave_height,wave_period,wave_direction",
        "forecast_days": str(max(1, -(-horas // 24))),
        "timezone": "UTC",
    }
    data, error = _fetch_json(
        "open_meteo_marine",
        f"{_MARINE_URL}?{urlencode(params)}",
        _MARINE_HOST,
    )
    if error is not None:
        return error
    hourly = (data or {}).get("hourly", {}) or {}
    tempos = _as_list(hourly.get("time"))
    alturas = _as_list(hourly.get("wave_height"))
    periodos = _as_list(hourly.get("wave_period"))
    direcoes = _as_list(hourly.get("wave_direction"))
    previsao: list[dict[str, Any]] = []
    for i in range(min(horas, len(tempos))):
        previsao.append({
            "hora_utc": tempos[i],
            "altura_m": _to_float(alturas[i]) if i < len(alturas) else None,
            "periodo_s": _to_float(periodos[i]) if i < len(periodos) else None,
            "direcao_graus": _to_float(direcoes[i]) if i < len(direcoes) else None,
        })
    return _ok("open_meteo_marine", latitude=latitude, longitude=longitude,
               previsao=previsao, total=len(previsao))


def _nwis_series(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai séries de valores do JSON do NWIS (IV/DV)."""
    series: list[dict[str, Any]] = []
    for serie in _as_list((data or {}).get("value", {}).get("timeSeries")):
        variavel = (serie.get("variable", {}) or {}).get("variableName")
        codigo = (serie.get("variable", {}) or {}).get("variableCode", [{}])[0].get("value")
        site = (serie.get("sourceInfo", {}) or {}).get("siteName")
        for bloco in _as_list(serie.get("values")):
            for ponto in _as_list(bloco.get("value")):
                series.append({
                    "site": site,
                    "variavel": variavel,
                    "codigo_parametro": codigo,
                    "data_hora": ponto.get("dateTime"),
                    "valor": _to_float(ponto.get("value")),
                })
    return series


def masint_streamflow_current(site_id: str) -> dict[str, Any]:
    """Vazão atual de um medidor USGS (NWIS, valores instantâneos)."""
    site = _validate_nonempty(site_id, label="o site_id")
    params = {"sites": site, "parameterCd": "00060,00065", "format": "json"}
    data, error = _fetch_json(
        "usgs_nwis",
        f"{_NWIS_URL}iv/?{urlencode(params)}",
        _NWIS_HOST,
    )
    if error is not None:
        return error
    series = _nwis_series(data or {})
    if not series:
        return _ok("usgs_nwis", site_id=site, vazao_m3_s=None, nivel_m=None,
                   mensagem="sem valores instantâneos para este medidor")
    vazao = next((s for s in series if s["codigo_parametro"] == "00060"), None)
    nivel = next((s for s in series if s["codigo_parametro"] == "00065"), None)
    return _ok("usgs_nwis", site_id=site,
               vazao_m3_s=vazao["valor"] if vazao else None,
               nivel_m=nivel["valor"] if nivel else None,
               medido_em=(vazao or nivel or {}).get("data_hora"),
               unidade_vazao="ft3/s (cfs) — dividir por 35,31 para m³/s")


def masint_streamflow_daily_history(site_id: str, inicio: str, fim: str) -> dict[str, Any]:
    """Série diária de vazão num período (USGS NWIS, valores diários)."""
    site = _validate_nonempty(site_id, label="o site_id")
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    params = {"sites": site, "startDT": start, "endDT": end,
              "parameterCd": "00060", "format": "json"}
    data, error = _fetch_json(
        "usgs_nwis",
        f"{_NWIS_URL}dv/?{urlencode(params)}",
        _NWIS_HOST,
    )
    if error is not None:
        return error
    serie = [
        {"data": s["data_hora"], "vazao_media": s["valor"]}
        for s in _nwis_series(data or {})
    ]
    return _ok("usgs_nwis", site_id=site, serie=serie, total=len(serie),
               periodo={"inicio": start, "fim": end})


def masint_streamflow_site_search(
    estado: str | None = None,
    bbox: list[float] | tuple[float, ...] | None = None,
    limite: int = 100,
) -> dict[str, Any]:
    """Busca medidores USGS por estado ou bbox (NWIS, formato RDB)."""
    if not estado and bbox is None:
        raise ValidationError("informe estado ou bbox")
    params: dict[str, str] = {"format": "rdb", "siteType": "ST", "hasDataTypeCd": "iv"}
    if estado:
        uf = _validate_nonempty(estado, label="o estado").upper()
        if not _STATE_RE.match(uf):
            raise ValidationError("estado precisa ser a sigla de 2 letras")
        params["stateCd"] = uf
    box = _validate_bbox(bbox)
    if box is not None:
        params["bBox"] = ",".join(str(v) for v in box)
    text, error = _fetch_text(
        "usgs_nwis",
        f"{_NWIS_URL}site/?{urlencode(params)}",
        _NWIS_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    linhas = [l for l in (text or "").splitlines() if l and not l.startswith("#")]
    if not linhas:
        return _ok("usgs_nwis", medidores=[], total=0)
    cabecalho = linhas[0].split("\t")
    medidores: list[dict[str, Any]] = []
    for linha in linhas[1:]:
        if linha.startswith("5s"):
            continue
        partes = linha.split("\t")
        registro = dict(zip(cabecalho, partes))
        medidores.append({
            "site_id": registro.get("site_no"),
            "nome": registro.get("station_nm"),
            "rio": registro.get("station_nm"),
            "latitude": _to_float(registro.get("dec_lat_va")),
            "longitude": _to_float(registro.get("dec_long_va")),
            "estado": registro.get("state_cd"),
            "condado": registro.get("county_cd"),
        })
        if len(medidores) >= _validate_limit(limite):
            break
    return _ok("usgs_nwis", medidores=medidores, total=len(medidores))


def _snirh_query(url: str, where: str, limite: int) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    """Consulta um MapServer ArcGIS do SNIRH (query JSON)."""
    params = {
        "where": where,
        "outFields": "*",
        "returnGeometry": "true",
        "f": "json",
        "resultRecordCount": str(limite),
    }
    data, error = _fetch_json("ana_hidroweb", f"{url}?{urlencode(params)}", _SNRH_HOST,
                              max_bytes=_BIG_BYTES)
    if error is not None:
        return None, error
    estacoes: list[dict[str, Any]] = []
    for feature in _as_list((data or {}).get("features")):
        attrs = feature.get("attributes", {}) or {}
        geometry = feature.get("geometry", {}) or {}
        estacoes.append({
            "codigo": _first(attrs, "CODIGO", "codigo", "CD_ESTACAO", "cd_estacao"),
            "nome": _first(attrs, "NOME", "nome", "NM_ESTACAO", "nm_estacao"),
            "rio": _first(attrs, "RIO", "rio", "NM_RIO", "nm_rio"),
            "uf": _first(attrs, "UF", "uf", "SG_UF", "sg_uf"),
            "municipio": _first(attrs, "MUNICIPIO", "municipio", "NM_MUNICIPIO", "nm_municipio"),
            "latitude": _to_float(_first(attrs, "LATITUDE", "latitude")),
            "longitude": _to_float(_first(attrs, "LONGITUDE", "longitude")),
            "tipo": _first(attrs, "TIPO", "tipo"),
            "atributos": attrs,
            "geometria": geometry,
        })
    return estacoes, None


def masint_hidroweb_station_search(
    uf: str | None = None,
    municipio: str | None = None,
    limite: int = 100,
) -> dict[str, Any]:
    """Estações hidrológicas da ANA por UF/município (SNIRH, ArcGIS REST).

    Consulta os serviços abertos de estações pluviométricas e
    fluviométricas do SNIRH e filtra em código por UF/município.
    """
    if not uf and not municipio:
        raise ValidationError("informe uf ou municipio")
    where_parts: list[str] = ["1=1"]
    if uf:
        sigla = _validate_nonempty(uf, label="a uf").upper()
        if not _STATE_RE.match(sigla):
            raise ValidationError("uf precisa ser a sigla de 2 letras")
        where_parts.append(f"UPPER(UF) = '{sigla}'")
    if municipio:
        nome = _validate_nonempty(municipio, label="o municipio").replace("'", "''").upper()
        where_parts.append(f"UPPER(MUNICIPIO) LIKE '%{nome}%'")
    where = " AND ".join(where_parts)
    estacoes: list[dict[str, Any]] = []
    erros: list[str] = []
    for url in (_SNRH_PLUV, _SNRH_FLUV):
        resultado, error = _snirh_query(url, where, _validate_limit(limite))
        if error is not None:
            erros.append(str(error.get("error")))
            continue
        estacoes.extend(resultado or [])
    if not estacoes and erros:
        return _fail("ana_hidroweb", "SNIRH indisponível: " + "; ".join(erros))
    if municipio:
        termo = _sem_acento(municipio)
        estacoes = [e for e in estacoes
                    if e.get("municipio") and termo in _sem_acento(str(e["municipio"]))]
    return _ok("ana_hidroweb", estacoes=estacoes[:_validate_limit(limite)],
               total=len(estacoes), filtros={"uf": uf, "municipio": municipio})


def masint_hidroweb_rainfall_series(estacao_id: str, inicio: str, fim: str) -> dict[str, Any]:
    """Série de chuva de uma estação ANA (ServiceANA, HidroSerieHistorica).

    tipoDados=2 (chuvas), nível de consistência 1 (bruto). Datas em
    ``DD/MM/AAAA`` no serviço SOAP/GET da ANA.
    """
    estacao = _validate_nonempty(estacao_id, label="a estacao_id")
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")

    def _br(data_iso: str) -> str:
        ano, mes, dia = data_iso.split("-")
        return f"{dia}/{mes}/{ano}"

    params = {
        "codEstacao": estacao,
        "dataInicio": _br(start),
        "dataFim": _br(end),
        "tipoDados": "2",
        "nivelConsistencia": "1",
    }
    result, error = _fetch(
        "ana_hidroweb",
        f"{_ANA_SERIE}?{urlencode(params)}",
        _ANA_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    try:
        root = ET.fromstring(result.body.decode("utf-8", errors="replace"))
    except ET.ParseError as exc:
        return _fail("ana_hidroweb", f"a ANA devolveu XML inválido: {exc}")
    texto_interno = ""
    for elem in root.iter():
        if elem.tag.endswith("HidroSerieHistoricaResult") and elem.text:
            texto_interno = elem.text
            break
    if not texto_interno:
        return _fail("ana_hidroweb", "a ANA não devolveu série histórica para esta estação/período")
    try:
        interno = ET.fromstring(texto_interno)
    except ET.ParseError as exc:
        return _fail("ana_hidroweb", f"série histórica da ANA inválida: {exc}")
    serie: list[dict[str, Any]] = []
    for item in interno.iter():
        tag = item.tag.split("}")[-1].lower()
        if tag not in ("seriehistorica", "item"):
            continue
        campos = {child.tag.split("}")[-1].lower(): (child.text or "").strip()
                 for child in item}
        data_hora = campos.get("datahora") or campos.get("data")
        chuva = _to_float((campos.get("chuva") or "").replace(",", "."))
        if data_hora and chuva is not None:
            serie.append({"data": data_hora, "chuva_mm": chuva})
    serie.sort(key=lambda r: r["data"])
    return _ok("ana_hidroweb", estacao_id=estacao, serie=serie, total=len(serie),
               periodo={"inicio": start, "fim": end})


# ---------------------------------------------------------------------------
# Desastres e clima espacial — NASA EONET / GDACS / NOAA SWPC / NASA DONKI


def masint_natural_event_list(
    categoria: str | None = None,
    status: str = "open",
    dias: int | None = None,
    limite: int = 50,
) -> dict[str, Any]:
    """Eventos naturais ativos por categoria e status (NASA EONET v3).

    Categorias: severeStorms, volcanoes, wildfires, seaLakeIce,
    earthquakes, floods, landslides, snow, drought, dustHaze, manmade,
    waterColor, tempExtremes. Status: open, closed ou all.
    """
    estado = _validate_nonempty(status, label="o status").lower()
    if estado not in ("open", "closed", "all"):
        raise ValidationError("status precisa ser open, closed ou all")
    params: dict[str, str] = {"status": estado, "limit": str(_validate_limit(limite))}
    if categoria:
        params["category"] = _validate_nonempty(categoria, label="a categoria")
    if dias is not None:
        params["days"] = str(max(1, min(3650, int(dias))))
    data, error = _fetch_json(
        "nasa_eonet",
        f"{_EONET_URL}?{urlencode(params)}",
        _EONET_HOST,
    )
    if error is not None:
        return error
    eventos: list[dict[str, Any]] = []
    for evento in _as_list((data or {}).get("events")):
        geometria = _as_list(evento.get("geometry"))
        coords = (geometria[-1] or {}).get("coordinates") if geometria else None
        eventos.append({
            "id": evento.get("id"),
            "titulo": evento.get("title"),
            "categoria": (evento.get("categories") or [{}])[0].get("title"),
            "status": estado,
            "fontes": [f.get("url") for f in _as_list(evento.get("sources"))],
            "inicio": (geometria[0] or {}).get("date") if geometria else None,
            "latitude": _to_float(coords[1]) if coords and len(coords) > 1 else None,
            "longitude": _to_float(coords[0]) if coords else None,
        })
    return _ok("nasa_eonet", eventos=eventos, total=len(eventos))


_GDACS_TIPOS = {"EQ": "terremoto", "TC": "ciclone tropical", "FL": "inundação",
                "VO": "vulcão", "DR": "seca", "WF": "incêndio florestal"}


def masint_disaster_alert_list(
    tipo: str | None = None,
    nivel: str | None = None,
    inicio: str | None = None,
    fim: str | None = None,
) -> dict[str, Any]:
    """Alertas GDACS por tipo de perigo e nível (ONU + JRC).

    Tipo: EQ, TC, FL, VO, DR ou WF. Nível: green, orange ou red.
    Sem datas, usa os últimos 7 dias. Máximo de 100 registros por
    consulta na API do GDACS. Alertas automáticos: confirmar com a
    fonte oficial antes de qualquer decisão.
    """
    fim_dt = datetime.now(timezone.utc)
    inicio_dt = fim_dt - timedelta(days=7)
    start = _validate_date(inicio, label="o início") if inicio else inicio_dt.strftime("%Y-%m-%d")
    end = _validate_date(fim, label="o fim") if fim else fim_dt.strftime("%Y-%m-%d")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    tipos = "EQ;TC;FL;VO;DR;WF"
    if tipo:
        codigo = _validate_nonempty(tipo, label="o tipo").upper()
        if codigo not in _GDACS_TIPOS:
            raise ValidationError(f"tipo inválido: {tipo!r} (esperado EQ, TC, FL, VO, DR ou WF)")
        tipos = codigo
    niveis = "green;orange;red"
    if nivel:
        nivel_limpo = _validate_nonempty(nivel, label="o nível").lower()
        if nivel_limpo not in ("green", "orange", "red"):
            raise ValidationError("nível precisa ser green, orange ou red")
        niveis = nivel_limpo
    params = {"eventlist": tipos, "fromdate": start, "todate": end, "alertlevel": niveis}
    data, error = _fetch_json(
        "gdacs",
        f"{_GDACS_URL}?{urlencode(params)}",
        _GDACS_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    alertas: list[dict[str, Any]] = []
    for feature in _as_list((data or {}).get("features")):
        props = feature.get("properties", {}) or {}
        geometry = feature.get("geometry", {}) or {}
        coords = geometry.get("coordinates") or []
        alertas.append({
            "id": props.get("eventid"),
            "nome": props.get("name"),
            "tipo": props.get("eventtype"),
            "tipo_descricao": _GDACS_TIPOS.get(str(props.get("eventtype") or "")),
            "nivel": props.get("alertlevel"),
            "score": _to_float(props.get("alertscore")),
            "pais": props.get("country"),
            "inicio": props.get("fromdate"),
            "fim": props.get("todate"),
            "latitude": _to_float(coords[1]) if len(coords) > 1 else None,
            "longitude": _to_float(coords[0]) if coords else None,
            "url": props.get("url", {}).get("report") if isinstance(props.get("url"), dict) else None,
        })
    return _ok("gdacs", alertas=alertas, total=len(alertas),
               periodo={"inicio": start, "fim": end},
               aviso="alertas automáticos; confirmar com a fonte oficial")


def masint_space_weather_kp_index() -> dict[str, Any]:
    """Índice planetário Kp observado e previsto (NOAA SWPC).

    Observado: médias de 1 minuto do Kp; previsto: previsão de 3 dias
    do SWPC (quando disponível).
    """
    data, error = _fetch_json(
        "noaa_swpc",
        f"{_SWPC_URL}json/planetary_k_index_1m.json",
        _SWPC_HOST,
    )
    if error is not None:
        return error
    serie = [
        {"hora_utc": item.get("time_tag"), "kp": _to_float(item.get("kp_index")),
         "kp_estimado": _to_float(item.get("estimated_kp"))}
        for item in _as_list(data) if isinstance(item, dict)
    ]
    serie = [s for s in serie if s["kp"] is not None or s["kp_estimado"] is not None]
    previsao, prev_error = _fetch_json(
        "noaa_swpc",
        f"{_SWPC_URL}products/noaa-planetary-k-index-forecast.json",
        _SWPC_HOST,
    )
    kp_atual = serie[-1]["kp"] if serie else None
    return _ok("noaa_swpc", kp_atual=kp_atual,
               serie_1m=serie[-180:],
               previsao_3_dias=previsao if prev_error is None else None,
               previsao_indisponivel=bool(prev_error))


def masint_space_weather_solar_wind(horas: int = 24) -> dict[str, Any]:
    """Vento solar em L1: velocidade, densidade e Bz (NOAA SWPC)."""
    horas = max(1, min(168, int(horas)))
    plasma, error = _fetch_json(
        "noaa_swpc",
        f"{_SWPC_URL}products/solar-wind/plasma-7-day.json",
        _SWPC_HOST,
    )
    if error is not None:
        return error
    mag, mag_error = _fetch_json(
        "noaa_swpc",
        f"{_SWPC_URL}products/solar-wind/mag-7-day.json",
        _SWPC_HOST,
    )
    bz_por_hora: dict[str, float | None] = {}
    if mag_error is None:
        for item in _as_list(mag):
            if isinstance(item, dict) and item.get("time_tag"):
                bz_por_hora[str(item["time_tag"])] = _to_float(item.get("bz_gsm"))
    limite = datetime.now(timezone.utc) - timedelta(hours=horas)
    serie: list[dict[str, Any]] = []
    for item in _as_list(plasma):
        if not isinstance(item, dict):
            continue
        hora = str(item.get("time_tag") or "")
        try:
            instante = datetime.fromisoformat(hora.replace("Z", "+00:00"))
        except ValueError:
            continue
        if instante < limite:
            continue
        serie.append({
            "hora_utc": hora,
            "velocidade_km_s": _to_float(item.get("speed")),
            "densidade_cm3": _to_float(item.get("density")),
            "temperatura_k": _to_float(item.get("temperature")),
            "bz_nT": bz_por_hora.get(hora),
        })
    return _ok("noaa_swpc", serie=serie, total=len(serie), horas=horas)


def masint_space_weather_aurora_forecast(lat: float, lon: float) -> dict[str, Any]:
    """Probabilidade de aurora num ponto (OVATION, NOAA SWPC).

    Lê a grade mais recente do modelo OVATION e devolve o valor do
    ponto da grade mais próximo.
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    data, error = _fetch_json(
        "noaa_swpc",
        f"{_SWPC_URL}json/ovation_aurora_latest.json",
        _SWPC_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    coords = (data or {}).get("coordinates", []) if isinstance(data, dict) else []
    melhor: list | None = None
    melhor_dist: float | None = None
    for ponto in coords:
        if not isinstance(ponto, list) or len(ponto) < 3:
            continue
        dist = _haversine_km(latitude, longitude, _to_float(ponto[0]) or 0.0,
                             _to_float(ponto[1]) or 0.0)
        if melhor_dist is None or dist < melhor_dist:
            melhor, melhor_dist = ponto, dist
    if melhor is None:
        return _fail("noaa_swpc", "o OVATION não devolveu grade de aurora")
    return _ok("noaa_swpc", latitude=latitude, longitude=longitude,
               probabilidade_pct=_to_float(melhor[2]),
               ponto_grade={"latitude": melhor[0], "longitude": melhor[1],
                            "distancia_km": round(melhor_dist, 1) if melhor_dist else None},
               hora_observacao=(data or {}).get("Observation Time"),
               hora_previsao=(data or {}).get("Forecast Time"))


def masint_space_weather_alerts(dias: int = 7) -> dict[str, Any]:
    """Alertas, avisos e watches do SWPC (NOAA)."""
    dias = max(1, min(90, int(dias)))
    data, error = _fetch_json(
        "noaa_swpc",
        f"{_SWPC_URL}products/alerts.json",
        _SWPC_HOST,
    )
    if error is not None:
        return error
    limite = datetime.now(timezone.utc) - timedelta(days=dias)
    alertas: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        emitido = str(item.get("issue_datetime") or item.get("message_issue_time") or "")
        try:
            instante = datetime.fromisoformat(emitido.replace("Z", "+00:00"))
        except ValueError:
            instante = None
        if instante is not None and instante < limite:
            continue
        alertas.append({
            "titulo": item.get("message_type") or item.get("serial_number"),
            "escala": item.get("message_type"),
            "emitido_em": emitido or None,
            "texto": item.get("message_body") or item.get("message"),
        })
    return _ok("noaa_swpc", alertas=alertas, total=len(alertas), dias=dias)


def _donki_key() -> str:
    """Chave da NASA via ambiente; sem ela, a chave de demonstração."""
    return os.environ.get("NASA_API_KEY", "DEMO_KEY")


def _donki_list(endpoint: str, inicio: str, fim: str) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    """Consulta uma lista do DONKI num período."""
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    params = {"startDate": start, "endDate": end, "api_key": _donki_key()}
    return _fetch_json(
        "nasa_donki",
        f"{_DONKI_URL}{endpoint}?{urlencode(params)}",
        _DONKI_HOST,
    )


def masint_donki_cme_list(inicio: str, fim: str) -> dict[str, Any]:
    """Ejeções de massa coronal num período (NASA DONKI)."""
    data, error = _donki_list("CME", inicio, fim)
    if error is not None:
        return error
    cmes: list[dict[str, Any]] = []
    for item in _as_list(data):
        analises = _as_list(item.get("cmeAnalyses"))
        velocidade = None
        if analises:
            velocidade = _to_float((analises[0] or {}).get("speed"))
        cmes.append({
            "id": item.get("activityID"),
            "inicio": item.get("startTime"),
            "velocidade_km_s": velocidade,
            "catalogo": item.get("catalog"),
            "fonte": item.get("sourceLocation"),
            "nota": item.get("note"),
        })
    return _ok("nasa_donki", cmes=cmes, total=len(cmes),
               chave_demo=_donki_key() == "DEMO_KEY")


def masint_donki_flare_list(inicio: str, fim: str) -> dict[str, Any]:
    """Flares solares num período, com classe (NASA DONKI)."""
    data, error = _donki_list("FLR", inicio, fim)
    if error is not None:
        return error
    flares: list[dict[str, Any]] = []
    for item in _as_list(data):
        flares.append({
            "id": item.get("flrID"),
            "classe": item.get("classType"),
            "inicio": item.get("beginTime"),
            "pico": item.get("peakTime"),
            "fim": item.get("endTime"),
            "regiao_ativa": item.get("activeRegionNum"),
            "fonte": item.get("sourceLocation"),
        })
    return _ok("nasa_donki", flares=flares, total=len(flares),
               chave_demo=_donki_key() == "DEMO_KEY")


def masint_donki_geomagnetic_storm(inicio: str, fim: str) -> dict[str, Any]:
    """Tempestades geomagnéticas num período, com índice Kp (NASA DONKI)."""
    data, error = _donki_list("GST", inicio, fim)
    if error is not None:
        return error
    tempestades: list[dict[str, Any]] = []
    for item in _as_list(data):
        indices = _as_list(item.get("allKpIndex"))
        kp_max = None
        if indices:
            valores = [_to_float(k.get("kpIndex")) for k in indices if isinstance(k, dict)]
            valores = [v for v in valores if v is not None]
            kp_max = max(valores) if valores else None
        tempestades.append({
            "id": item.get("gstID"),
            "inicio": item.get("startTime"),
            "kp_max": kp_max,
            "indices_kp": indices,
        })
    return _ok("nasa_donki", tempestades=tempestades, total=len(tempestades),
               chave_demo=_donki_key() == "DEMO_KEY")


def masint_donki_sep_events(inicio: str, fim: str) -> dict[str, Any]:
    """Eventos de partículas energéticas solares (NASA DONKI)."""
    data, error = _donki_list("SEP", inicio, fim)
    if error is not None:
        return error
    eventos: list[dict[str, Any]] = []
    for item in _as_list(data):
        eventos.append({
            "id": item.get("sepID"),
            "inicio": item.get("eventTime"),
            "intensidade": _to_float(item.get("intensity")),
            "instrumento": item.get("instruments", [{}])[0].get("displayName")
            if _as_list(item.get("instruments")) else None,
        })
    return _ok("nasa_donki", eventos=eventos, total=len(eventos),
               chave_demo=_donki_key() == "DEMO_KEY")


# ---------------------------------------------------------------------------
# Clima, estações e Brasil — Meteostat / INMET / NASA POWER / SWDI / CEMADEN


def _meteostat_gz_csv(url: str) -> tuple[list[dict[str, str]] | None, dict[str, Any] | None]:
    """Baixa um CSV gzip do bulk do Meteostat e parseia."""
    result, error = _fetch(
        "meteostat",
        url,
        _METEOSTAT_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return None, error
    try:
        texto = gzip.decompress(result.body).decode("utf-8", errors="replace")
    except (OSError, EOFError) as exc:
        return None, _fail("meteostat", f"o Meteostat devolveu gzip inválido: {exc}")
    return _parse_csv_text(texto), None


def masint_weather_station_history(
    estacao_id: str,
    inicio: str,
    fim: str,
    granularidade: str = "daily",
) -> dict[str, Any]:
    """Histórico meteorológico de uma estação Meteostat (bulk, sem chave).

    Granularidade: ``hourly`` (por ano), ``daily`` ou ``monthly``.
    Colunas típicas: temperatura, chuva, vento, pressão.
    """
    estacao = _validate_nonempty(estacao_id, label="a estacao_id")
    if not re.match(r"\A[A-Za-z0-9]+\Z", estacao):
        raise ValidationError(f"estacao_id inválida: {estacao_id!r}")
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    gran = _validate_nonempty(granularidade, label="a granularidade").lower()
    if gran not in ("hourly", "daily", "monthly"):
        raise ValidationError("granularidade precisa ser hourly, daily ou monthly")
    if gran == "hourly":
        ano = start[:4]
        url = f"{_METEOSTAT_URL}hourly/{ano}/{estacao}.csv.gz"
    else:
        url = f"{_METEOSTAT_URL}{gran}/{estacao}.csv.gz"
    linhas, error = _meteostat_gz_csv(url)
    if error is not None:
        return error
    serie: list[dict[str, Any]] = []
    for row in linhas or []:
        data_hora = row.get("date") or row.get("time")
        if not data_hora or not (start <= data_hora[:10] <= end):
            continue
        serie.append({
            "data": data_hora,
            "temp_c": _to_float(row.get("tavg") or row.get("temp")),
            "temp_min_c": _to_float(row.get("tmin")),
            "temp_max_c": _to_float(row.get("tmax")),
            "chuva_mm": _to_float(row.get("prcp")),
            "vento_km_h": _to_float(row.get("wspd")),
            "pressao_hpa": _to_float(row.get("pres")),
        })
    return _ok("meteostat", estacao_id=estacao, serie=serie, total=len(serie),
               granularidade=gran, periodo={"inicio": start, "fim": end})


def masint_weather_station_nearby(lat: float, lon: float) -> dict[str, Any]:
    """Estação Meteostat mais próxima de um ponto (inventário bulk)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    linhas, error = _meteostat_gz_csv(f"{_METEOSTAT_URL}stations/lite.csv.gz")
    if error is not None:
        return error
    melhor: dict[str, Any] | None = None
    melhor_dist: float | None = None
    for row in linhas or []:
        est_lat = _to_float(row.get("latitude"))
        est_lon = _to_float(row.get("longitude"))
        if est_lat is None or est_lon is None:
            continue
        dist = _haversine_km(latitude, longitude, est_lat, est_lon)
        if melhor_dist is None or dist < melhor_dist:
            melhor_dist = dist
            melhor = {
                "estacao": row.get("id"),
                "nome": row.get("name"),
                "pais": row.get("country"),
                "latitude": est_lat,
                "longitude": est_lon,
                "elevacao_m": _to_float(row.get("elevation")),
                "inicio_diario": row.get("daily_start"),
                "fim_diario": row.get("daily_end"),
            }
    if melhor is None:
        return _fail("meteostat", "o inventário do Meteostat não trouxe estações com coordenadas")
    melhor["distancia_km"] = round(melhor_dist, 1)
    return _ok("meteostat", estacao=melhor, distancia_km=round(melhor_dist, 1))


def masint_weather_climate_normals(estacao_id: str) -> dict[str, Any]:
    """Normais climáticas (médias 1991–2020) de uma estação Meteostat."""
    estacao = _validate_nonempty(estacao_id, label="a estacao_id")
    if not re.match(r"\A[A-Za-z0-9]+\Z", estacao):
        raise ValidationError(f"estacao_id inválida: {estacao_id!r}")
    linhas, error = _meteostat_gz_csv(f"{_METEOSTAT_URL}normals/{estacao}.csv.gz")
    if error is not None:
        return error
    por_mes: list[dict[str, Any]] = []
    temp_media: list[float] = []
    chuva_media: list[float] = []
    for row in linhas or []:
        temp = _to_float(row.get("tavg"))
        chuva = _to_float(row.get("prcp"))
        if temp is not None:
            temp_media.append(temp)
        if chuva is not None:
            chuva_media.append(chuva)
        por_mes.append({
            "mes": _to_int(row.get("month")),
            "temp_media_c": temp,
            "temp_min_c": _to_float(row.get("tmin")),
            "temp_max_c": _to_float(row.get("tmax")),
            "chuva_media_mm": chuva,
        })
    return _ok(
        "meteostat",
        estacao_id=estacao,
        temp_media_c=round(sum(temp_media) / len(temp_media), 2) if temp_media else None,
        chuva_media_mm=round(sum(chuva_media) / len(chuva_media), 2) if chuva_media else None,
        por_mes=por_mes,
        periodo_referencia="1991–2020",
    )


def masint_inmet_forecast_city(codigo_ibge: int | str) -> dict[str, Any]:
    """Previsão do INMET por município (código IBGE, sem chave).

    Usa o serviço público apiprevmet3 (o mesmo do portal de previsão).
    Só previsão — não inclui medições de estações (a API observacional
    exige token embutido na URL e não é usada).
    """
    try:
        codigo = int(codigo_ibge)
    except (TypeError, ValueError):
        raise ValidationError(f"código IBGE inválido: {codigo_ibge!r} (esperado inteiro de 7 dígitos)") from None
    if not 1000000 <= codigo <= 9999999:
        raise ValidationError("código IBGE precisa ter 7 dígitos")
    data, error = _fetch_json(
        "inmet",
        f"{_INMET_PREV}{codigo}",
        _INMET_HOST,
    )
    if error is not None:
        return error
    previsao: list[dict[str, Any]] = []
    raiz = data if isinstance(data, dict) else {}
    municipio = raiz.get(str(codigo), raiz) if isinstance(raiz, dict) else {}
    if isinstance(municipio, dict):
        for data_str, blocos in municipio.items():
            if not isinstance(blocos, dict):
                continue
            for periodo, valores in blocos.items():
                if not isinstance(valores, dict):
                    continue
                previsao.append({
                    "data": data_str,
                    "periodo": periodo,
                    "temp_min_c": _to_float(valores.get("temp_min")),
                    "temp_max_c": _to_float(valores.get("temp_max")),
                    "descricao": valores.get("resumo") or valores.get("tempo"),
                    "umidade_relativa": _to_float(valores.get("umidade_relativa")),
                    "vento_km_h": _to_float(valores.get("int_vento")),
                })
    previsao.sort(key=lambda r: (str(r["data"]), str(r["periodo"])))
    return _ok("inmet", codigo_ibge=codigo, previsao=previsao, total=len(previsao))


def masint_inmet_station_list(uf: str | None = None, limite: int = 200) -> dict[str, Any]:
    """Estações automáticas do INMET por UF (serviço público apiprevmet3)."""
    params = ""
    if uf:
        sigla = _validate_nonempty(uf, label="a uf").upper()
        if not _STATE_RE.match(sigla):
            raise ValidationError("uf precisa ser a sigla de 2 letras")
        params = f"/{sigla}"
    data, error = _fetch_json(
        "inmet",
        f"https://{_INMET_HOST}/estacao{params}",
        _INMET_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    estacoes: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        estacoes.append({
            "codigo": _first(item, "CD_ESTACAO", "cd_estacao", "codigo", "id"),
            "nome": _first(item, "DC_NOME", "dc_nome", "nome", "name"),
            "uf": _first(item, "SG_ESTADO", "sg_estado", "uf", "state"),
            "latitude": _to_float(_first(item, "VL_LATITUDE", "vl_latitude", "latitude")),
            "longitude": _to_float(_first(item, "VL_LONGITUDE", "vl_longitude", "longitude")),
            "operante": _first(item, "operante", "status"),
        })
        if len(estacoes) >= _validate_limit(limite):
            break
    return _ok("inmet", uf=uf, estacoes=estacoes, total=len(estacoes))


def masint_inmet_historical_year(estacao_id: str, ano: int) -> dict[str, Any]:
    """Histórico anual de uma estação INMET (ZIP público do portal).

    Baixa o ZIP do ano, localiza o CSV da estação e parseia as linhas
    horárias (temperatura, umidade, chuva, vento). Formato do INMET:
    CSV com ``;``, decimais com vírgula e 8 linhas de metadados.
    """
    estacao = _validate_nonempty(estacao_id, label="a estacao_id").upper()
    try:
        year = int(ano)
    except (TypeError, ValueError):
        raise ValidationError(f"ano inválido: {ano!r}") from None
    if not 2000 <= year <= datetime.now(timezone.utc).year:
        raise ValidationError("ano fora do intervalo dos arquivos históricos (2000..ano atual)")
    result, error = _fetch(
        "inmet",
        f"{_INMET_HIST}{year}.zip",
        _INMET_HIST_HOST,
        max_bytes=96 * 1024 * 1024,
    )
    if error is not None:
        return error
    try:
        arquivo = zipfile.ZipFile(io.BytesIO(result.body))
    except zipfile.BadZipFile as exc:
        return _fail("inmet", f"o INMET devolveu um ZIP inválido: {exc}")
    nomes = [n for n in arquivo.namelist() if estacao in n.upper() and n.lower().endswith(".csv")]
    if not nomes:
        return _fail("inmet", f"nenhum arquivo da estação {estacao} no ZIP de {year}")
    texto = arquivo.read(nomes[0]).decode("utf-8", errors="replace")
    linhas = texto.splitlines()
    inicio_dados = 0
    for i, linha in enumerate(linhas):
        if linha.startswith("Data;") or linha.startswith("Data;Hora"):
            inicio_dados = i
            break
    registros: list[dict[str, Any]] = []
    for row in _parse_csv_text("\n".join(linhas[inicio_dados:]), delimiter=";"):
        data_hora = row.get("Data")
        if not data_hora:
            continue

        def _num(chave: str) -> float | None:
            for nome_coluna, valor in row.items():
                if chave.lower() in nome_coluna.lower():
                    return _to_float(valor.replace(",", "."))
            return None

        registros.append({
            "data": data_hora,
            "hora_utc": row.get("Hora UTC"),
            "temp_c": _num("Temp. Ins."),
            "umidade_relativa": _num("Umi. Ins."),
            "chuva_mm": _num("Chuva"),
            "vento_m_s": _num("Vel. Vento"),
            "pressao_hpa": _num("Pressao"),
        })
    return _ok("inmet", estacao_id=estacao, ano=year, registros=registros,
               total=len(registros), arquivo=nomes[0])


def masint_nasa_power_daily(lat: float, lon: float, inicio: str, fim: str) -> dict[str, Any]:
    """Série diária de temperatura e radiação solar (NASA POWER, sem chave)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    params = {
        "parameters": "T2M,ALLSKY_SFC_SW_DWN",
        "community": "RE",
        "longitude": str(longitude),
        "latitude": str(latitude),
        "start": start.replace("-", ""),
        "end": end.replace("-", ""),
        "format": "JSON",
    }
    data, error = _fetch_json(
        "nasa_power",
        f"{_POWER_URL}?{urlencode(params)}",
        _POWER_HOST,
    )
    if error is not None:
        return error
    props = (data or {}).get("properties", {}) or {}
    parametros = props.get("parameter", {}) or {}
    temperaturas = parametros.get("T2M", {}) or {}
    radiacao = parametros.get("ALLSKY_SFC_SW_DWN", {}) or {}
    serie: list[dict[str, Any]] = []
    for data_str in sorted(temperaturas):
        serie.append({
            "data": f"{data_str[:4]}-{data_str[4:6]}-{data_str[6:]}",
            "temp_c": _to_float(temperaturas.get(data_str)),
            "radiacao_MJ_m2_dia": _to_float(radiacao.get(data_str)),
        })
    return _ok("nasa_power", latitude=latitude, longitude=longitude,
               serie=serie, total=len(serie))


def masint_lightning_daily_tiles(data: str, bbox: list[float] | tuple[float, ...]) -> dict[str, Any]:
    """Contagem diária de raios por grade 0,1° (NOAA NCEI SWDI).

    Usa o serviço SWDI (CSV) com o bbox; agrega os registros por grade
    de 0,1°. Só resumos por grade — os dados brutos de raios (NLDN/
    Vaisala) são restritos por contrato e não entram.
    """
    dia = _validate_date(data, label="a data")
    box = _validate_bbox(bbox)
    if box is None:
        raise ValidationError("bbox é obrigatório (minlon, minlat, maxlon, maxlat)")
    compacta = dia.replace("-", "")
    params = {"bbox": ",".join(str(v) for v in box)}
    text, error = _fetch_text(
        "ncei_swdi",
        f"{_SWDI_URL}nldn/{compacta}:{compacta}?{urlencode(params)}",
        _SWDI_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    linhas = _parse_csv_text(text or "")
    grades: dict[tuple[float, float], int] = {}
    for row in linhas:
        lat = _to_float(_first(row, "latitude", "lat", "LATITUDE"))
        lon = _to_float(_first(row, "longitude", "lon", "LONGITUDE"))
        if lat is None or lon is None:
            continue
        chave = (round(math.floor(lat * 10) / 10, 1), round(math.floor(lon * 10) / 10, 1))
        grades[chave] = grades.get(chave, 0) + 1
    resultado = [
        {"grade_lat": lat, "grade_lon": lon, "contagem": total}
        for (lat, lon), total in sorted(grades.items())
    ]
    return _ok("ncei_swdi", data=dia, bbox=list(box), grades=resultado,
               total_grades=len(resultado), total_raios=sum(grades.values()),
               aviso="resumo por grade de 0,1°; não é a posição exata de cada raio")


def masint_cemaden_rain_gauge(
    uf: str | None = None,
    municipio: str | None = None,
    limite: int = 100,
) -> dict[str, Any]:
    """Pluviômetros CEMADEN com leitura recente.

    A API de PCDs do CEMADEN (sws.cemaden.gov.br) foi reportada
    instável/indisponível em 2026-12-07; esta função lê o espelho
    público das estações CEMADEN no geoportal do SGB (ArcGIS REST).
    Se o espelho falhar, devolve erro explicando a indisponibilidade.
    """
    if not uf and not municipio:
        raise ValidationError("informe uf ou municipio")
    params = {
        "where": "1=1",
        "outFields": "*",
        "returnGeometry": "true",
        "f": "json",
        "resultRecordCount": str(_validate_limit(limite, maximum=1000)),
    }
    data, error = _fetch_json(
        "cemaden",
        f"{_SGB_CEMADEN}?{urlencode(params)}",
        _SGB_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return _fail(
            "cemaden",
            "CEMADEN indisponível no momento (API de PCDs instável desde 2026-12-07 "
            f"e espelho SGB falhou: {error.get('error')})",
        )
    estacoes: list[dict[str, Any]] = []
    for feature in _as_list((data or {}).get("features")):
        attrs = feature.get("attributes", {}) or {}
        geometry = feature.get("geometry", {}) or {}
        uf_val = _first(attrs, "UF", "uf", "SG_UF", "sg_uf", "ESTADO", "estado")
        mun_val = _first(attrs, "MUNICIPIO", "municipio", "NM_MUNICIPIO", "nm_municipio",
                         "MUNICÍPIO", "municipio_nome")
        if uf and uf_val and str(uf_val).upper() != uf.upper():
            continue
        if municipio and mun_val and _sem_acento(municipio) not in _sem_acento(str(mun_val)):
            continue
        chuva = None
        for chave, valor in attrs.items():
            if "chuva" in chave.lower() or "precip" in chave.lower():
                chuva = _to_float(valor)
                break
        estacoes.append({
            "estacao": _first(attrs, "NOME", "nome", "ESTACAO", "estacao", "CODIGO", "codigo"),
            "uf": uf_val,
            "municipio": mun_val,
            "chuva_mm": chuva,
            "medido_em": _first(attrs, "DATA", "data", "DT_MEDICAO", "dt_medicao",
                                "ULTIMA_LEITURA", "ultima_leitura"),
            "latitude": _to_float(geometry.get("y")),
            "longitude": _to_float(geometry.get("x")),
        })
        if len(estacoes) >= _validate_limit(limite):
            break
    return _ok("cemaden", estacoes=estacoes, total=len(estacoes),
               filtros={"uf": uf, "municipio": municipio},
               aviso="leitura do espelho público SGB; API de PCDs do CEMADEN instável")


# ---------------------------------------------------------------------------
# Fogo e floresta — INPE Queimadas / TerraBrasilis


_INPE_LINK_RE = re.compile(r'href="([^"]+\.csv[^"]*)"', re.IGNORECASE)


def _inpe_listagem() -> tuple[str | None, dict[str, Any] | None]:
    """Baixa a listagem do diretório de focos do INPE (HTML)."""
    return _fetch_text("inpe_queimadas", _INPE_FOCOS, _INPE_HOST, max_bytes=_BIG_BYTES)


def _inpe_arquivo_csv(data_iso: str, *, mensal: bool = False) -> tuple[list[dict[str, str]] | None, dict[str, Any] | None]:
    """Localiza e baixa o CSV de focos do INPE para uma data (ou mês)."""
    html, error = _inpe_listagem()
    if error is not None:
        return None, error
    alvo = data_iso.replace("-", "")[:6] if mensal else data_iso.replace("-", "")
    candidatos: list[str] = []
    for href in _INPE_LINK_RE.findall(html or ""):
        nome = href.split("/")[-1]
        digitos = re.sub(r"\D", "", nome)
        if mensal:
            if alvo in digitos and "mensal" in nome.lower():
                candidatos.append(href)
        elif alvo in digitos:
            candidatos.append(href)
    if mensal and not candidatos:
        for href in _INPE_LINK_RE.findall(html or ""):
            nome = href.split("/")[-1]
            if data_iso[:4] + data_iso[5:7] in re.sub(r"\D", "", nome):
                candidatos.append(href)
    if not candidatos:
        return None, _fail(
            "inpe_queimadas",
            f"arquivo {'mensal' if mensal else 'diário'} de focos não localizado "
            f"no diretório do INPE para {data_iso}",
        )
    url = candidatos[0]
    if not url.startswith("http"):
        url = _INPE_FOCOS + url.lstrip("/")
    text, error = _fetch_text("inpe_queimadas", url, _INPE_HOST, max_bytes=_BIG_BYTES)
    if error is not None:
        return None, error
    return _parse_csv_text(text or ""), None


def _inpe_foco(row: dict[str, str]) -> dict[str, Any]:
    """Normaliza uma linha do CSV de focos do INPE."""
    return {
        "latitude": _to_float(_first(row, "lat", "latitude")),
        "longitude": _to_float(_first(row, "lon", "longitude")),
        "data_hora_gmt": _first(row, "data_hora_gmt", "data", "date"),
        "satelite": _first(row, "satelite", "satellite", "satélite"),
        "pais": _first(row, "pais", "country", "país"),
        "estado": _first(row, "estado", "state", "uf"),
        "municipio": _first(row, "municipio", "municipality", "município"),
        "bioma": _first(row, "bioma", "biome"),
        "frp": _to_float(_first(row, "frp")),
    }


def _filtrar_focos(
    focos: list[dict[str, Any]],
    uf: str | None,
    bioma: str | None,
) -> list[dict[str, Any]]:
    """Filtra focos por UF e bioma (sem acento, sem caixa)."""
    resultado = focos
    if uf:
        sigla = uf.upper()
        resultado = [f for f in resultado if (f.get("estado") or "").upper() == sigla]
    if bioma:
        termo = _sem_acento(bioma)
        resultado = [f for f in resultado if f.get("bioma") and termo in _sem_acento(str(f["bioma"]))]
    return resultado


def masint_fire_hotspot_inpe_day(
    data: str,
    uf: str | None = None,
    bioma: str | None = None,
    limite: int = 500,
) -> dict[str, Any]:
    """Focos de calor INPE de um dia por UF/bioma (BDQueimadas, CSV público)."""
    dia = _validate_date(data, label="a data")
    linhas, error = _inpe_arquivo_csv(dia)
    if error is not None:
        return error
    focos = _filtrar_focos([_inpe_foco(r) for r in linhas or []], uf, bioma)
    return _ok("inpe_queimadas", data=dia, focos=focos[:_validate_limit(limite, maximum=5000)],
               total=len(focos), filtros={"uf": uf, "bioma": bioma})


def masint_fire_hotspot_inpe_month(
    ano: int,
    mes: int,
    uf: str | None = None,
    bioma: str | None = None,
) -> dict[str, Any]:
    """Focos mensais por UF/bioma (arquivo mensal do INPE)."""
    try:
        year, month = int(ano), int(mes)
    except (TypeError, ValueError):
        raise ValidationError(f"ano/mês inválidos: {ano!r}/{mes!r}") from None
    if not 1 <= month <= 12:
        raise ValidationError("mês precisa ser de 1 a 12")
    data_iso = f"{year:04d}-{month:02d}-01"
    linhas, error = _inpe_arquivo_csv(data_iso, mensal=True)
    if error is not None:
        return error
    focos = _filtrar_focos([_inpe_foco(r) for r in linhas or []], uf, bioma)
    por_municipio: dict[str, int] = {}
    for foco in focos:
        chave = str(foco.get("municipio") or "sem município")
        por_municipio[chave] = por_municipio.get(chave, 0) + 1
    ranking = sorted(por_municipio.items(), key=lambda kv: kv[1], reverse=True)
    return _ok("inpe_queimadas", ano=year, mes=month, total=len(focos),
               por_municipio=[{"municipio": m, "focos": n} for m, n in ranking[:50]],
               filtros={"uf": uf, "bioma": bioma})


def masint_fire_hotspot_frp_rank(
    data: str,
    uf: str | None = None,
    limite: int = 20,
) -> dict[str, Any]:
    """Ranking de focos por potência radiativa (FRP) num dia (INPE)."""
    dia = _validate_date(data, label="a data")
    linhas, error = _inpe_arquivo_csv(dia)
    if error is not None:
        return error
    focos = _filtrar_focos([_inpe_foco(r) for r in linhas or []], uf, None)
    com_frp = [f for f in focos if f.get("frp") is not None]
    com_frp.sort(key=lambda f: f["frp"], reverse=True)
    return _ok("inpe_queimadas", data=dia,
               ranking=com_frp[:_validate_limit(limite)],
               total_com_frp=len(com_frp), total=len(focos))


def _terrabrasilis_camada(bioma: str, ano: int, prefixo: str) -> tuple[str | None, dict[str, Any] | None]:
    """Descobre a camada WFS do TerraBrasilis por bioma e ano (GetCapabilities)."""
    text, error = _fetch_text("inpe_terrabrasilis", _TERRA_CAPS, _TERRA_HOST,
                              max_bytes=_BIG_BYTES)
    if error is not None:
        return None, error
    try:
        root = ET.fromstring(text or "")
    except ET.ParseError as exc:
        return None, _fail("inpe_terrabrasilis", f"GetCapabilities inválido: {exc}")
    nomes: list[str] = []
    for elem in root.iter():
        if elem.tag.split("}")[-1] == "Name" and elem.text:
            nomes.append(elem.text.strip())
    candidatos = [n for n in nomes
                  if n.startswith("terrabrasilis:") and prefixo in n
                  and _sem_acento(bioma) in _sem_acento(n)]
    com_ano = [n for n in candidatos if str(ano) in n]
    if com_ano:
        return com_ano[0], None
    if candidatos:
        return candidatos[0], None
    return None, _fail(
        "inpe_terrabrasilis",
        f"nenhuma camada {prefixo} encontrada para bioma {bioma!r} e ano {ano}",
    )


def _terrabrasilis_wfs(layer: str, cql: str | None, limite: int) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Consulta GetFeature no GeoServer do TerraBrasilis (GeoJSON)."""
    params: dict[str, str] = {
        "service": "WFS",
        "version": "1.0.0",
        "request": "GetFeature",
        "typeName": layer,
        "outputFormat": "application/json",
        "maxFeatures": str(limite),
    }
    if cql:
        params["CQL_FILTER"] = cql
    return _fetch_json("inpe_terrabrasilis", f"{_TERRA_WFS}?{urlencode(params)}",
                       _TERRA_HOST, max_bytes=_BIG_BYTES)


def masint_deforestation_prodes_year(ano: int, bioma: str = "amazonia") -> dict[str, Any]:
    """Desmatamento PRODES por ano e bioma (TerraBrasilis WFS).

    Descobre a camada anual do bioma via GetCapabilities e soma a área
    dos polígonos (km²). O PRODES é a taxa oficial anual; o ano PRODES
    vai de agosto a julho.
    """
    try:
        year = int(ano)
    except (TypeError, ValueError):
        raise ValidationError(f"ano inválido: {ano!r}") from None
    if not 1988 <= year <= datetime.now(timezone.utc).year + 1:
        raise ValidationError("ano fora do intervalo do PRODES (1988..ano atual)")
    bioma_limpo = _validate_nonempty(bioma, label="o bioma").lower()
    if bioma_limpo not in ("amazonia", "cerrado", "caatinga", "mata atlantica",
                           "pampa", "pantanal"):
        raise ValidationError(f"bioma inválido: {bioma!r}")
    camada, error = _terrabrasilis_camada(bioma_limpo, year, "prodes")
    if error is not None:
        return error
    data, error = _terrabrasilis_wfs(camada, None, 10000)
    if error is not None:
        return error
    features = _as_list((data or {}).get("features"))
    area_total = 0.0
    poligonos = 0
    for feature in features:
        props = feature.get("properties", {}) or {}
        area = _to_float(_first(props, "area", "area_km2", "area_km", "AREA"))
        if area is not None:
            area_total += area
            poligonos += 1
    return _ok("inpe_terrabrasilis", ano=year, bioma=bioma_limpo, camada=camada,
               area_km2=round(area_total, 2), poligonos=poligonos,
               total_features=len(features))


def masint_deforestation_deter_alerts(
    dias: int = 30,
    bioma: str = "amazonia",
    uf: str | None = None,
    limite: int = 200,
) -> dict[str, Any]:
    """Alertas DETER recentes por bioma/UF (TerraBrasilis WFS).

    Camadas: ``deter_b_amazonia_alertas`` (Amazônia) e
    ``deter_cerrado_alertas`` (Cerrado). Área em hectares quando
    informada.
    """
    dias = max(1, min(365, int(dias)))
    bioma_limpo = _validate_nonempty(bioma, label="o bioma").lower()
    camadas = {
        "amazonia": "terrabrasilis:deter_b_amazonia_alertas",
        "cerrado": "terrabrasilis:deter_cerrado_alertas",
    }
    if bioma_limpo not in camadas:
        raise ValidationError("bioma precisa ser 'amazonia' ou 'cerrado' para o DETER")
    inicio = (datetime.now(timezone.utc) - timedelta(days=dias)).strftime("%Y-%m-%d")
    filtros = [f"data >= '{inicio}'"]
    if uf:
        sigla = _validate_nonempty(uf, label="a uf").upper()
        if not _STATE_RE.match(sigla):
            raise ValidationError("uf precisa ser a sigla de 2 letras")
        filtros.append(f"uf = '{sigla}'")
    data, error = _terrabrasilis_wfs(camadas[bioma_limpo], " AND ".join(filtros),
                                     _validate_limit(limite, maximum=1000))
    if error is not None:
        return error
    alertas: list[dict[str, Any]] = []
    for feature in _as_list((data or {}).get("features")):
        props = feature.get("properties", {}) or {}
        geometry = feature.get("geometry", {}) or {}
        coords = geometry.get("coordinates") or []
        centro = coords[0][0] if coords and isinstance(coords[0], list) and coords[0] else None
        alertas.append({
            "data": _first(props, "data", "date"),
            "area_ha": _to_float(_first(props, "area_ha", "area", "AREA_HA")),
            "municipio": _first(props, "municipio", "municipality"),
            "uf": _first(props, "uf", "state"),
            "classe": _first(props, "classe", "class", "classname"),
            "latitude": _to_float(centro[1]) if centro and len(centro) > 1 else None,
            "longitude": _to_float(centro[0]) if centro else None,
        })
    alertas.sort(key=lambda a: str(a.get("data") or ""), reverse=True)
    return _ok("inpe_terrabrasilis", bioma=bioma_limpo, desde=inicio,
               alertas=alertas, total=len(alertas))


# ---------------------------------------------------------------------------
# Correlação e análise — offline (exceto o boletim multi-perigo)


def masint_event_correlation_matrix(
    eventos_a: list[dict[str, Any]],
    eventos_b: list[dict[str, Any]],
    janela_h: float = 24,
    raio_km: float = 100,
) -> dict[str, Any]:
    """Cruza eventos de fontes distintas por proximidade de tempo e lugar.

    Offline: cada evento precisa de ``hora_utc`` (ISO), ``latitude`` e
    ``longitude``. Devolve os pares dentro da janela (horas) e do raio
    (km), com delta de tempo e distância.
    """
    if not isinstance(eventos_a, list) or not isinstance(eventos_b, list):
        raise ValidationError("eventos_a e eventos_b precisam ser listas de eventos")
    if not (0 < float(janela_h) <= 8760):
        raise ValidationError("janela_h precisa ser um número entre 0 e 8760")
    if not (0 < float(raio_km) <= 20000):
        raise ValidationError("raio_km precisa ser um número entre 0 e 20000")

    def _normalizar(evento: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(evento, dict):
            return None
        hora = evento.get("hora_utc") or evento.get("data") or evento.get("inicio")
        lat = _to_float(evento.get("latitude"))
        lon = _to_float(evento.get("longitude"))
        if not hora or lat is None or lon is None:
            return None
        try:
            instante = datetime.fromisoformat(str(hora).replace("Z", "+00:00"))
        except ValueError:
            return None
        if instante.tzinfo is None:
            instante = instante.replace(tzinfo=timezone.utc)
        return {"evento": evento, "instante": instante, "lat": lat, "lon": lon}

    norm_a = [n for n in (_normalizar(e) for e in eventos_a) if n]
    norm_b = [n for n in (_normalizar(e) for e in eventos_b) if n]
    pares: list[dict[str, Any]] = []
    for a in norm_a:
        for b in norm_b:
            delta_h = abs((a["instante"] - b["instante"]).total_seconds()) / 3600
            if delta_h > float(janela_h):
                continue
            dist = _haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
            if dist > float(raio_km):
                continue
            pares.append({
                "a": a["evento"],
                "b": b["evento"],
                "delta_horas": round(delta_h, 2),
                "distancia_km": round(dist, 1),
            })
    return _ok("offline", pares=pares, total=len(pares),
               janela_h=float(janela_h), raio_km=float(raio_km),
               eventos_a_validos=len(norm_a), eventos_b_validos=len(norm_b))


def masint_hazard_brief_region(lat: float, lon: float, raio_km: float = 500) -> dict[str, Any]:
    """Boletim multi-perigo de uma região (sismo, vulcão, clima, fogo, desastre).

    Agrega USGS (sismos recentes), EONET (eventos naturais), GDACS
    (alertas) e INPE (focos de calor de hoje). Se uma fonte falhar, o
    boletim segue com as demais e registra a falha em ``falhas``.
    """
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    if not (0 < float(raio_km) <= 20000):
        raise ValidationError("raio_km precisa ser um número entre 0 e 20000")
    hoje = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    falhas: list[dict[str, Any]] = []

    def _coletar(chamada: Callable[[], dict[str, Any]], chave: str) -> Any:
        try:
            resultado = chamada()
        except ValidationError as exc:
            falhas.append({"fonte": chave, "erro": str(exc)})
            return None
        if not resultado.get("ok"):
            falhas.append({"fonte": chave, "erro": str(resultado.get("error"))})
            return None
        return resultado

    sismos = _coletar(
        lambda: masint_recent_earthquakes_region(latitude, longitude, raio_km=float(raio_km),
                                                dias=7, limite=50),
        "usgs_earthquakes",
    )
    eventos = _coletar(
        lambda: masint_natural_event_list(status="open", limite=50),
        "nasa_eonet",
    )
    alertas = _coletar(
        lambda: masint_disaster_alert_list(),
        "gdacs",
    )
    focos = _coletar(
        lambda: masint_fire_hotspot_inpe_day(hoje, limite=200),
        "inpe_queimadas",
    )
    vulcoes = _coletar(
        lambda: masint_volcano_active_status(limite=20),
        "nasa_eonet",
    )

    def _perto(itens: list[dict[str, Any]]) -> list[dict[str, Any]]:
        saida: list[dict[str, Any]] = []
        for item in itens or []:
            lat_i = _to_float(item.get("latitude"))
            lon_i = _to_float(item.get("longitude"))
            if lat_i is None or lon_i is None:
                continue
            if _haversine_km(latitude, longitude, lat_i, lon_i) <= float(raio_km):
                saida.append(item)
        return saida

    eventos_proximos = _perto((eventos or {}).get("eventos", [])) if eventos else []
    alertas_proximos = _perto((alertas or {}).get("alertas", [])) if alertas else []
    focos_proximos = _perto((focos or {}).get("focos", [])) if focos else []
    vulcoes_ativos = (vulcoes or {}).get("vulcoes_ativos", []) if vulcoes else []
    return _ok(
        "multi_fonte",
        centro={"latitude": latitude, "longitude": longitude, "raio_km": float(raio_km)},
        sismos=(sismos or {}).get("eventos", []) if sismos else [],
        total_sismos=(sismos or {}).get("total", 0) if sismos else 0,
        vulcoes_ativos=vulcoes_ativos,
        eventos_naturais=eventos_proximos,
        total_eventos=len(eventos_proximos),
        alertas_gdacs=alertas_proximos,
        total_alertas=len(alertas_proximos),
        focos_calor=focos_proximos,
        total_focos=len(focos_proximos),
        falhas=falhas,
        fontes=["usgs_earthquakes", "nasa_eonet", "gdacs", "inpe_queimadas",
                "gvp_volcanoes"],
    )


def masint_measurement_outlier_detect(
    serie: list[float],
    limiar_z: float = 3.0,
) -> dict[str, Any]:
    """Detecta outliers numa série de medição (z-score robusto, offline).

    Usa mediana e MAD (desvio absoluto mediano) em vez de média e
    desvio-padrão, para não ser puxado pelos próprios outliers.
    """
    if not isinstance(serie, list) or len(serie) < 4:
        raise ValidationError("serie precisa ser uma lista com ao menos 4 valores")
    valores: list[float] = []
    for item in serie:
        numero = _to_float(item)
        if numero is None:
            raise ValidationError(f"valor não numérico na série: {item!r}")
        valores.append(numero)
    if not (0 < float(limiar_z) <= 10):
        raise ValidationError("limiar_z precisa ser um número entre 0 e 10")
    ordenados = sorted(valores)
    meio = len(ordenados) // 2
    mediana = (ordenados[meio] if len(ordenados) % 2 == 1
               else (ordenados[meio - 1] + ordenados[meio]) / 2)
    desvios = sorted(abs(v - mediana) for v in valores)
    mad = (desvios[meio] if len(desvios) % 2 == 1
           else (desvios[meio - 1] + desvios[meio]) / 2)
    escala = 1.4826 * mad
    outliers: list[dict[str, Any]] = []
    for indice, valor in enumerate(valores):
        z = (valor - mediana) / escala if escala else 0.0
        if abs(z) > float(limiar_z):
            outliers.append({"indice": indice, "valor": valor, "z_robusto": round(z, 2)})
    return _ok("offline", outliers=outliers, total_outliers=len(outliers),
               mediana=round(mediana, 4), mad=round(mad, 4), limiar_z=float(limiar_z),
               total=len(valores))


def masint_usgs_earthquakes(
    inicio: str,
    fim: str,
    mag_min: float = 0.0,
    bbox: list[float] | tuple[float, ...] | None = None,
    limite: int = 100,
) -> dict[str, Any]:
    """Terremotos por período, magnitude mínima e área (USGS FDSN)."""
    return masint_earthquake_search_window(
        inicio, fim, mag_min=mag_min, bbox=bbox, limite=limite,
    )


def masint_usgs_earthquake_detail(event_id: str) -> dict[str, Any]:
    """Terremoto por ID: mecanismo, alerta de tsunami e produtos (USGS)."""
    detalhe = masint_earthquake_by_id(event_id)
    if not detalhe.get("ok"):
        return detalhe
    evento = detalhe["evento"]
    data, error = _fetch_json(
        "usgs_earthquakes",
        f"{_USGS_FEED}detail/{quote(_validate_nonempty(event_id, label='o event_id'))}.geojson",
        _USGS_HOST,
    )
    if error is not None:
        return error
    products = ((data or {}).get("properties", {}) or {}).get("products", {}) or {}
    mecanismo: dict[str, Any] = {}
    focal = _as_list(products.get("focal-mechanism"))
    if focal:
        props_focal = (focal[0] or {}).get("properties", {}) or {}
        mecanismo = {
            "mecanismo": props_focal.get("beachball-type"),
            "plano_nodal_1": props_focal.get("nodal-plane-1"),
            "plano_nodal_2": props_focal.get("nodal-plane-2"),
        }
    return _ok(
        "usgs_earthquakes",
        evento=evento,
        mecanismo_focal=mecanismo,
        alerta_tsunami=bool(evento.get("tsunami")),
        produtos_disponiveis=sorted(products.keys()),
    )


def masint_emsc_earthquakes(
    inicio: str,
    fim: str,
    bbox: list[float] | tuple[float, ...] | None = None,
    mag_min: float = 0.0,
    limite: int = 100,
) -> dict[str, Any]:
    """Terremotos por período e região (EMSC, FDSN, CC BY 4.0)."""
    start = _validate_date(inicio, label="o início")
    end = _validate_date(fim, label="o fim")
    if start > end:
        raise ValidationError("o início precisa ser anterior ao fim")
    params = _usgs_query_params(inicio=start, fim=end, mag_min=float(mag_min),
                                bbox=_validate_bbox(bbox), limite=_validate_limit(limite))
    params["format"] = "json"
    data, error = _fetch_json(
        "emsc_seismic_portal",
        f"{_EMSC_FDSN}?{urlencode(params)}",
        _EMSC_HOST,
    )
    if error is not None:
        return error
    eventos = [_usgs_event(f) for f in _as_list((data or {}).get("features"))]
    return _ok("emsc_seismic_portal", eventos=eventos, total=len(eventos),
               janela={"inicio": start, "fim": end}, licenca="CC BY 4.0")


# ---------------------------------------------------------------------------
# Catálogo de fontes

SOURCES: dict[str, dict] = {
    "usgs_earthquakes": {
        "name": "USGS Earthquake Hazards Program",
        "url": "https://earthquake.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": [
            "masint_recent_earthquakes_region", "masint_earthquake_by_id",
            "masint_earthquake_search_window", "masint_earthquake_count_window",
            "masint_earthquake_nearest_place", "masint_earthquake_significant_list",
            "masint_earthquake_shakemap_summary", "masint_earthquake_compare_sources",
            "masint_earthquake_aftershock_window", "masint_usgs_earthquakes",
            "masint_usgs_earthquake_detail", "masint_hazard_brief_region",
        ],
    },
    "emsc_seismic_portal": {
        "name": "EMSC Seismic Portal",
        "url": "https://seismicportal.eu",
        "needs_key": False,
        "free_tier": "Grátis, CC BY 4.0",
        "functions": ["masint_earthquake_compare_sources", "masint_emsc_earthquakes"],
    },
    "iris_fdsn": {
        "name": "EarthScope / IRIS FDSN",
        "url": "https://service.iris.edu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["masint_seismic_station_inventory"],
    },
    "ingv": {
        "name": "INGV (Istituto Nazionale di Geofisica e Vulcanologia)",
        "url": "https://ingv.it",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [],
    },
    "gvp_volcanoes": {
        "name": "Smithsonian Global Volcanism Program (GVP)",
        "url": "https://volcano.si.edu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (citar a versão do banco)",
        "functions": [
            "masint_volcano_catalog_search", "masint_volcano_eruptions_by_number",
            "masint_volcano_recent_eruptions", "masint_volcano_active_status",
            "masint_hazard_brief_region",
        ],
    },
    "usgs_volcano_hans": {
        "name": "USGS Volcano Hazards Program (HANS)",
        "url": "https://volcanoes.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_volcano_alert_level_us"],
    },
    "safecast": {
        "name": "Safecast",
        "url": "https://api.safecast.org",
        "needs_key": False,
        "free_tier": "Grátis, CC0",
        "functions": ["masint_radiation_nearby_safecast", "masint_radiation_anomaly_flag"],
    },
    "epa_radnet": {
        "name": "EPA RadNet (+ Envirofacts)",
        "url": "https://epa.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_radiation_radnet_station", "masint_radiation_radnet_latest",
                      "masint_radiation_anomaly_flag"],
    },
    "eurdep": {
        "name": "EURDEP (JRC, Comissão Europeia)",
        "url": "https://remon.jrc.ec.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (só mapa público e datasets JRC)",
        "functions": [],
    },
    "eea_air": {
        "name": "EEA — Agência Europeia do Ambiente",
        "url": "https://eea.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [],
    },
    "noaa_coops": {
        "name": "NOAA CO-OPS (Tides and Currents)",
        "url": "https://api.tidesandcurrents.noaa.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_tide_predictions_station", "masint_tide_high_low_today",
                      "masint_tide_station_search"],
    },
    "noaa_ndbc": {
        "name": "NOAA NDBC (National Data Buoy Center)",
        "url": "https://ndbc.noaa.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_buoy_latest_reading"],
    },
    "open_meteo_marine": {
        "name": "Open-Meteo Marine",
        "url": "https://marine-api.open-meteo.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["masint_marine_wave_forecast"],
    },
    "usgs_nwis": {
        "name": "USGS Water Services (NWIS) + Water Quality Portal",
        "url": "https://waterservices.usgs.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_streamflow_current", "masint_streamflow_daily_history",
                      "masint_streamflow_site_search"],
    },
    "ana_hidroweb": {
        "name": "ANA HidroWeb / SNIRH",
        "url": "https://hidroweb.ana.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, dados abertos",
        "functions": ["masint_hidroweb_station_search", "masint_hidroweb_rainfall_series"],
    },
    "nasa_eonet": {
        "name": "NASA EONET",
        "url": "https://eonet.gsfc.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_natural_event_list", "masint_volcano_active_status",
                      "masint_hazard_brief_region"],
    },
    "gdacs": {
        "name": "GDACS (ONU + JRC)",
        "url": "https://gdacs.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["masint_disaster_alert_list", "masint_hazard_brief_region"],
    },
    "nasa_donki": {
        "name": "NASA DONKI",
        "url": "https://api.nasa.gov",
        "needs_key": True,
        "free_tier": "Grátis, chave gratuita opcional via NASA_API_KEY (DEMO_KEY limitado)",
        "functions": ["masint_donki_cme_list", "masint_donki_flare_list",
                      "masint_donki_geomagnetic_storm", "masint_donki_sep_events"],
    },
    "meteostat": {
        "name": "Meteostat (bulk)",
        "url": "https://data.meteostat.net",
        "needs_key": False,
        "free_tier": "Grátis, CC BY-NC (bulk, sem chave)",
        "functions": ["masint_weather_station_history", "masint_weather_station_nearby",
                      "masint_weather_climate_normals"],
    },
    "inmet": {
        "name": "INMET",
        "url": "https://inmet.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, dados abertos (só previsão e ZIPs históricos)",
        "functions": ["masint_inmet_forecast_city", "masint_inmet_station_list",
                      "masint_inmet_historical_year"],
    },
    "inpe_queimadas": {
        "name": "INPE Queimadas (BDQueimadas)",
        "url": "https://terrabrasilis.dpi.inpe.br",
        "needs_key": False,
        "free_tier": "Grátis, dados abertos",
        "functions": ["masint_fire_hotspot_inpe_day", "masint_fire_hotspot_inpe_month",
                      "masint_fire_hotspot_frp_rank", "masint_hazard_brief_region"],
    },
    "inpe_terrabrasilis": {
        "name": "INPE TerraBrasilis (PRODES/DETER)",
        "url": "https://terrabrasilis.dpi.inpe.br",
        "needs_key": False,
        "free_tier": "Grátis, dados abertos",
        "functions": ["masint_deforestation_prodes_year", "masint_deforestation_deter_alerts"],
    },
    "cemaden": {
        "name": "CEMADEN",
        "url": "https://sws.cemaden.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, dados abertos (API instável; leitura via espelho público SGB)",
        "functions": ["masint_cemaden_rain_gauge"],
    },
    "ncei_swdi": {
        "name": "NOAA NCEI SWDI",
        "url": "https://ncei.noaa.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público (só resumos por grade)",
        "functions": ["masint_lightning_daily_tiles"],
    },
    "nasa_power": {
        "name": "NASA POWER",
        "url": "https://power.larc.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, domínio público",
        "functions": ["masint_nasa_power_daily"],
    },
    "reliefweb": {
        "name": "ReliefWeb (OCHA/ONU)",
        "url": "https://reliefweb.int",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [],
    },
    "offline": {
        "name": "Offline (cálculos locais, sem rede)",
        "url": "",
        "needs_key": False,
        "free_tier": "Sempre disponível",
        "functions": ["masint_air_quality_aqi_compute",
                      "masint_air_quality_pollutant_threshold",
                      "masint_air_quality_purpleair_epa_correction",
                      "masint_radiation_anomaly_flag",
                      "masint_event_correlation_matrix",
                      "masint_measurement_outlier_detect"],
    },
}

__all__ = [
    "masint_recent_earthquakes_region",
    "masint_earthquake_by_id",
    "masint_earthquake_search_window",
    "masint_earthquake_count_window",
    "masint_earthquake_nearest_place",
    "masint_earthquake_significant_list",
    "masint_earthquake_shakemap_summary",
    "masint_earthquake_compare_sources",
    "masint_earthquake_aftershock_window",
    "masint_seismic_station_inventory",
    "masint_volcano_catalog_search",
    "masint_volcano_eruptions_by_number",
    "masint_volcano_recent_eruptions",
    "masint_volcano_active_status",
    "masint_volcano_alert_level_us",
    "masint_radiation_nearby_safecast",
    "masint_radiation_anomaly_flag",
    "masint_radiation_radnet_station",
    "masint_radiation_radnet_latest",
    "masint_air_quality_aqi_compute",
    "masint_air_quality_pollutant_threshold",
    "masint_air_quality_purpleair_epa_correction",
    "masint_tide_predictions_station",
    "masint_tide_high_low_today",
    "masint_tide_station_search",
    "masint_buoy_latest_reading",
    "masint_marine_wave_forecast",
    "masint_streamflow_current",
    "masint_streamflow_daily_history",
    "masint_streamflow_site_search",
    "masint_hidroweb_station_search",
    "masint_hidroweb_rainfall_series",
    "masint_natural_event_list",
    "masint_disaster_alert_list",
    "masint_space_weather_kp_index",
    "masint_space_weather_solar_wind",
    "masint_space_weather_aurora_forecast",
    "masint_space_weather_alerts",
    "masint_donki_cme_list",
    "masint_donki_flare_list",
    "masint_donki_geomagnetic_storm",
    "masint_donki_sep_events",
    "masint_weather_station_history",
    "masint_weather_station_nearby",
    "masint_weather_climate_normals",
    "masint_inmet_forecast_city",
    "masint_inmet_station_list",
    "masint_inmet_historical_year",
    "masint_nasa_power_daily",
    "masint_lightning_daily_tiles",
    "masint_cemaden_rain_gauge",
    "masint_fire_hotspot_inpe_day",
    "masint_fire_hotspot_inpe_month",
    "masint_fire_hotspot_frp_rank",
    "masint_deforestation_prodes_year",
    "masint_deforestation_deter_alerts",
    "masint_event_correlation_matrix",
    "masint_hazard_brief_region",
    "masint_measurement_outlier_detect",
    "masint_usgs_earthquakes",
    "masint_usgs_earthquake_detail",
    "masint_emsc_earthquakes",
    "SOURCES",
]
