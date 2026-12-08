"""Conectores OSINT de clima e espaço (área 19.5 da expansão OSINT).

Segunda onda da expansão OSINT. Cobre previsão, alertas e observações
oficiais dos EUA (NOAA NWS), clima atual e previsão global
(OpenWeatherMap e MET Norway), meteorologia de aviação (Aviation
Weather Center: METAR, TAF, SIGMET/AIRMET e PIREP) e rastreamento
orbital (CelesTrak: TLE e catálogo SATCAT; N2YO: posições, TLE e
passagens; Space-Track.org: catálogo oficial do DoD; NASA APIs: APOD,
asteroides NEO, fotos de rovers de Marte e imagens da Terra).

Limitação LGPD: clima, observações meteorológicas, TLEs de satélites e
dados da NASA são dados públicos por desenho — previsões oficiais,
transmissões de aviação e elementos orbitais publicados. Nada aqui
identifica pessoas, cruza dados pessoais, burla autenticação ou acessa
dado restrito. Coordenadas de latitude/longitude são entradas do
analista, não dados de terceiros: não consulte a localização de uma
pessoa sem base legítima. Use apenas para investigação lícita, com
finalidade legítima. Chaves de API e credenciais, quando necessárias,
vêm de variáveis de ambiente e nunca são fixadas no código.

Regras de retorno: toda função pública devolve um ``dict`` com
``source`` e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido,
timeout) não levantam exceção: devolvem
``{"source": ..., "ok": False, "error": ...}``, com ``rate_limited`` e
``retry_after`` quando o servidor sinaliza limite de taxa. Entrada
local inválida (coordenada fora do intervalo, código ICAO malformado,
NORAD ID inválido, data fora do formato, limite fora do intervalo)
levanta ``ValidationError``.

Incertezas de endpoint: a busca na web não respondeu no momento da
escrita (timeout do serviço de busca), então os caminhos usados são os
documentados nos sites das fontes e no relatório de fontes OSINT
(``fontes-osint-novas.md``, seção 19.5), conforme o conhecimento
documentado de cada API. Se um endpoint mudar, a função devolve
``ok: False`` com o HTTP recebido, sem levantar exceção.

Notas por fonte:

- NWS e MET Norway exigem ``User-Agent`` próprio; este módulo envia
  um ``User-Agent`` identificando o Garbeige.
- Space-Track.org exige login (conta grátis) com sessão por cookie:
  cada função faz o login (POST ``/ajaxauth/login``) e reutiliza o
  cookie da resposta na consulta seguinte, dentro da mesma chamada.
  As credenciais vêm de ``SPACE_TRACK_USERNAME`` e
  ``SPACE_TRACK_PASSWORD``.
- CelesTrak pede baixar cada grupo de TLE no máximo 1x por ciclo de
  2h; não faça polling dessa fonte.
- A imagem da Terra da NASA (``nasa_earth_imagery``) devolve bytes de
  imagem, não JSON: a função confere a disponibilidade e devolve
  metadados (tipo, tamanho, hash) sem guardar a imagem.
"""

from __future__ import annotations

import json
import os
import re
from datetime import date
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_USER_AGENT = "GARBAGE-intel/0.1 (OSINT local; contato: analista local)"

__all__ = [
    # NOAA NWS
    "nws_point_forecast",
    "nws_alerts",
    "nws_station_observation",
    # OpenWeatherMap
    "openweathermap_current",
    "openweathermap_forecast",
    # MET Norway
    "metnorway_forecast",
    # Aviation Weather Center
    "awc_metar",
    "awc_taf",
    "awc_sigmet",
    "awc_pirep",
    # CelesTrak
    "celestrak_tle_group",
    "celestrak_tle_by_norad",
    "celestrak_satcat_search",
    # N2YO
    "n2yo_positions",
    "n2yo_tle",
    "n2yo_visual_passes",
    # Space-Track.org
    "spacetrack_tle",
    "spacetrack_decay",
    # NASA APIs
    "nasa_apod",
    "nasa_neo_feed",
    "nasa_mars_photos",
    "nasa_earth_imagery",
]

SOURCES: dict[str, dict[str, Any]] = {
    "nws": {
        "name": "NOAA NWS",
        "url": "https://www.weather.gov",
        "needs_key": False,
        "free_tier": "grátis, sem chave; User-Agent obrigatório; só EUA e territórios",
        "functions": [
            "nws_point_forecast",
            "nws_alerts",
            "nws_station_observation",
        ],
    },
    "openweathermap": {
        "name": "OpenWeatherMap",
        "url": "https://openweathermap.org",
        "needs_key": True,
        "free_tier": "chave grátis, 1.000 req/dia",
        "functions": [
            "openweathermap_current",
            "openweathermap_forecast",
        ],
    },
    "metnorway": {
        "name": "MET Norway",
        "url": "https://www.met.no",
        "needs_key": False,
        "free_tier": "grátis, sem chave; exige User-Agent",
        "functions": ["metnorway_forecast"],
    },
    "awc": {
        "name": "Aviation Weather Center",
        "url": "https://aviationweather.gov",
        "needs_key": False,
        "free_tier": "grátis, sem chave; dados de até 30 dias",
        "functions": [
            "awc_metar",
            "awc_taf",
            "awc_sigmet",
            "awc_pirep",
        ],
    },
    "celestrak": {
        "name": "CelesTrak",
        "url": "https://celestrak.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave; baixar 1x por ciclo de 2h",
        "functions": [
            "celestrak_tle_group",
            "celestrak_tle_by_norad",
            "celestrak_satcat_search",
        ],
    },
    "n2yo": {
        "name": "N2YO",
        "url": "https://www.n2yo.com",
        "needs_key": True,
        "free_tier": "chave grátis, 1.000 req/hora",
        "functions": [
            "n2yo_positions",
            "n2yo_tle",
            "n2yo_visual_passes",
        ],
    },
    "spacetrack": {
        "name": "Space-Track.org",
        "url": "https://www.space-track.org",
        "needs_key": True,
        "free_tier": "conta grátis (login); <30 req/min",
        "functions": [
            "spacetrack_tle",
            "spacetrack_decay",
        ],
    },
    "nasa": {
        "name": "NASA APIs",
        "url": "https://api.nasa.gov",
        "needs_key": True,
        "free_tier": "chave grátis, 30 req/hora no free",
        "functions": [
            "nasa_apod",
            "nasa_neo_feed",
            "nasa_mars_photos",
            "nasa_earth_imagery",
        ],
    },
}

# Todas as 8 fontes da seção 19.5 foram ligadas; nenhuma ficou sem
# conector. O login do Space-Track.org é feito por cookie de sessão
# dentro de cada chamada (ver docstring do módulo).
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_NWS_API = "https://api.weather.gov"
_NWS_HOST = ("api.weather.gov",)
_OWM_API = "https://api.openweathermap.org/data/2.5"
_OWM_HOST = ("api.openweathermap.org",)
_METNORWAY_API = "https://api.met.no/weatherapi/locationforecast/2.0"
_METNORWAY_HOST = ("api.met.no",)
_AWC_API = "https://aviationweather.gov/api/data"
_AWC_HOST = ("aviationweather.gov",)
_CELESTRAK_API = "https://celestrak.org"
_CELESTRAK_HOST = ("celestrak.org",)
_N2YO_API = "https://api.n2yo.com/rest/v1/satellite"
_N2YO_HOST = ("api.n2yo.com",)
_SPACETRACK_API = "https://www.space-track.org"
_SPACETRACK_HOST = ("www.space-track.org",)
_NASA_API = "https://api.nasa.gov"
_NASA_HOST = ("api.nasa.gov",)

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_ICAO_RE = re.compile(r"\A[A-Za-z]{3,4}\Z")
_CELESTRAK_GROUPS = {
    "stations", "visual", "weather", "noaa", "goes", "resource",
    "sarsat", "dmc", "tdrss", "argos", "planet", "spire", "geo",
    "intelsat", "ses", "iridium", "iridium-NEXT", "starlink", "oneweb",
    "orbcomm", "globalstar", "amateur", "satnogs", "cubesat", "gnss",
    "gps-ops", "glo-ops", "galileo", "beidou", "sbas", "nnss",
    "science", "geodetic", "engineering", "other",
}
_MARS_ROVERS = {"curiosity", "opportunity", "perseverance", "spirit"}
_MARS_CAMERAS = {
    "FHAZ", "RHAZ", "MAST", "CHEMCAM", "MAHLI", "MARDI", "NAVCAM",
    "PANCAM", "MINITES",
}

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


def _require_lat(lat: Any) -> float:
    """Exige latitude decimal entre -90 e 90; levanta ``ValidationError``."""
    if isinstance(lat, bool) or not isinstance(lat, (int, float)):
        raise ValidationError("latitude deve ser um número entre -90 e 90")
    if not -90.0 <= float(lat) <= 90.0:
        raise ValidationError("latitude deve estar entre -90 e 90")
    return float(lat)


def _require_lon(lon: Any) -> float:
    """Exige longitude decimal entre -180 e 180; levanta ``ValidationError``."""
    if isinstance(lon, bool) or not isinstance(lon, (int, float)):
        raise ValidationError("longitude deve ser um número entre -180 e 180")
    if not -180.0 <= float(lon) <= 180.0:
        raise ValidationError("longitude deve estar entre -180 e 180")
    return float(lon)


def _require_norad(value: Any) -> int:
    """Exige NORAD ID (inteiro positivo); levanta ``ValidationError``."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError("NORAD ID deve ser um inteiro positivo")
    return value


def _require_icao(value: Any) -> str:
    """Exige código de estação de 3 ou 4 letras; levanta ``ValidationError``."""
    code = _require_text(value, "station").upper()
    if not _ICAO_RE.match(code):
        raise ValidationError(f"código de estação inválido: {code} (use 3 ou 4 letras, ex.: KJFK, SBGR)")
    return code


def _require_date(value: Any, name: str = "date") -> str:
    """Exige data ``AAAA-MM-DD`` válida; levanta ``ValidationError``."""
    text = _require_text(value, name)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{name} deve estar no formato AAAA-MM-DD: {text}")
    try:
        date.fromisoformat(text)
    except ValueError:
        raise ValidationError(f"{name} inválida: {text}")
    return text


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
    *,
    max_bytes: int | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET JSON via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(dados, None)`` no sucesso ou ``(None, erro_dict)`` na
    falha. HTTP 404 devolve ``(None, None)`` com marcador: o chamador
    decide se 404 significa "não encontrado" (``found: False``) ou erro.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    kwargs: dict[str, Any] = {
        "method": "GET",
        "headers": request_headers,
        "allowed_hosts": hosts,
        "timeout": 20.0,
    }
    if max_bytes is not None:
        kwargs["max_bytes"] = max_bytes
    try:
        result = FETCH(url, **kwargs)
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


def _fetch_text(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    *,
    max_bytes: int | None = None,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto simples via FETCH; erro remoto vira dict, nunca exceção.

    Para endpoints que devolvem texto puro (não JSON), como os TLEs do
    CelesTrak. Retorna ``(texto, None)`` ou ``(None, erro)``; HTTP 404
    devolve o marcador ``_not_found`` como :func:`_fetch_json`.
    """
    request_headers = {"Accept": "text/plain"}
    if headers:
        request_headers.update(headers)
    kwargs: dict[str, Any] = {
        "method": "GET",
        "headers": request_headers,
        "allowed_hosts": hosts,
        "timeout": 30.0,
    }
    if max_bytes is not None:
        kwargs["max_bytes"] = max_bytes
    try:
        result = FETCH(url, **kwargs)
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
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, _fail(source, f"{source} retornou texto inválido", rate=rate)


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


def _parse_tle_sets(text: str) -> list[dict[str, Any]]:
    """Divide texto TLE em conjuntos ``{name, line1, line2, norad_id}``.

    O formato TLE tem 3 linhas por satélite: nome, linha 1 (começa com
    ``1``) e linha 2 (começa com ``2``). Conjuntos incompletos são
    descartados.
    """
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    sets: list[dict[str, Any]] = []
    index = 0
    while index + 2 < len(lines):
        name, line1, line2 = lines[index], lines[index + 1], lines[index + 2]
        if line1.startswith("1 ") and line2.startswith("2 "):
            norad_id = _as_int(line1[2:7].strip())
            sets.append({
                "name": name.strip(),
                "line1": line1,
                "line2": line2,
                "norad_id": norad_id,
            })
            index += 3
        else:
            index += 1
    return sets


# ---------------------------------------------------------------------------
# NOAA NWS (api.weather.gov)
# ---------------------------------------------------------------------------

def _nws_point(lat: float, lon: float) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Resolve ``/points/{lat},{lon}``; retorna (properties, erro)."""
    data, err = _fetch_json(
        "nws", f"{_NWS_API}/points/{lat},{lon}", _NWS_HOST,
        headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("nws", "ponto fora da área coberta pelo NWS (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict) or not isinstance(data.get("properties"), dict):
        return None, _fail("nws", "resposta inesperada do NWS")
    return data["properties"], None


def nws_point_forecast(lat: float, lon: float) -> dict[str, Any]:
    """Previsão do tempo de um ponto nos EUA (NOAA NWS, sem chave).

    Resolve o ponto (``/points``) e busca a previsão de 7 dias. Só
    cobre EUA e territórios; fora dessa área o NWS responde 404 e a
    função devolve ``covered: False``. Levanta ``ValidationError``
    para latitude/longitude fora do intervalo.
    """
    lat = _require_lat(lat)
    lon = _require_lon(lon)
    props, err = _nws_point(lat, lon)
    if err is not None:
        return err
    forecast_url = props.get("forecast")
    if not isinstance(forecast_url, str) or not forecast_url:
        return _fail("nws", "NWS não devolveu URL de previsão para este ponto")
    # Só segue a URL devolvida se ela continuar no host do NWS.
    if urlsplit(forecast_url).netloc.lower() != "api.weather.gov":
        return _fail("nws", "NWS devolveu URL de previsão fora do host esperado")
    data, err = _fetch_json(
        "nws", forecast_url, _NWS_HOST, headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("nws", "previsão não encontrada no NWS (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict) or not isinstance(data.get("properties"), dict):
        return _fail("nws", "resposta inesperada do NWS")
    periods = []
    for item in (data["properties"].get("periods") or []):
        if not isinstance(item, dict):
            continue
        periods.append({
            "name": item.get("name"),
            "start_time": item.get("startTime"),
            "end_time": item.get("endTime"),
            "temperature": item.get("temperature"),
            "temperature_unit": item.get("temperatureUnit"),
            "wind_speed": item.get("windSpeed"),
            "wind_direction": item.get("windDirection"),
            "short_forecast": item.get("shortForecast"),
            "detailed_forecast": item.get("detailedForecast"),
        })
    return _ok("nws", latitude=lat, longitude=lon, covered=True,
               location=props.get("relativeLocation", {}).get("properties", {}),
               periods=periods)


def nws_alerts(lat: float, lon: float) -> dict[str, Any]:
    """Alertas meteorológicos ativos de um ponto nos EUA (NOAA NWS, sem chave).

    Retorna os alertas ativos (``/alerts/active``) com evento,
    severidade, título, área, vigência e descrição. Fora da área do
    NWS a lista vem vazia. Levanta ``ValidationError`` para
    latitude/longitude fora do intervalo.
    """
    lat = _require_lat(lat)
    lon = _require_lon(lon)
    data, err = _fetch_json(
        "nws", f"{_NWS_API}/alerts/active?point={lat},{lon}", _NWS_HOST,
        headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nws", latitude=lat, longitude=lon, alerts=[])
        return err
    alerts = []
    if isinstance(data, dict):
        for item in data.get("features") or []:
            if not isinstance(item, dict):
                continue
            props = item.get("properties") or {}
            if not isinstance(props, dict):
                continue
            alerts.append({
                "event": props.get("event"),
                "severity": props.get("severity"),
                "certainty": props.get("certainty"),
                "headline": props.get("headline"),
                "area_desc": props.get("areaDesc"),
                "effective": props.get("effective"),
                "expires": props.get("expires"),
                "sender_name": props.get("senderName"),
                "description": props.get("description"),
            })
    return _ok("nws", latitude=lat, longitude=lon, alerts=alerts)


def nws_station_observation(station: str) -> dict[str, Any]:
    """Última observação de uma estação do NWS (sem chave).

    ``station`` é o código da estação (ex.: ``KJFK``, ``KLAX``).
    Retorna temperatura, umidade, vento, pressão e condição relatada,
    quando disponíveis. Levanta ``ValidationError`` para código de
    estação inválido.
    """
    code = _require_icao(station)
    data, err = _fetch_json(
        "nws", f"{_NWS_API}/stations/{code}/observations/latest", _NWS_HOST,
        headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nws", station=code, found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("properties"), dict):
        return _fail("nws", "resposta inesperada do NWS")
    props = data["properties"]
    text_desc = props.get("textDescription")

    def _value(field: str) -> Any:
        item = props.get(field)
        return item.get("value") if isinstance(item, dict) else None

    def _unit(field: str) -> Any:
        item = props.get(field)
        return item.get("unitCode") if isinstance(item, dict) else None

    return _ok(
        "nws", station=code, found=True,
        timestamp=props.get("timestamp"),
        text_description=text_desc,
        temperature_c=_value("temperature"),
        dewpoint_c=_value("dewpoint"),
        wind_direction_deg=_value("windDirection"),
        wind_speed_kmh=_value("windSpeed"),
        wind_gust_kmh=_value("windGust"),
        barometric_pressure_pa=_value("barometricPressure"),
        relative_humidity_pct=_value("relativeHumidity"),
        visibility_m=_value("visibility"),
        temperature_unit=_unit("temperature"),
    )


# ---------------------------------------------------------------------------
# OpenWeatherMap (api.openweathermap.org)
# ---------------------------------------------------------------------------

def _owm_url(path: str, params: dict[str, str]) -> tuple[str | None, dict[str, Any] | None]:
    """Monta URL do OpenWeatherMap; erro de chave ausente vira dict."""
    key = _api_key("OPENWEATHERMAP_API_KEY")
    if key is None:
        return None, _missing_key("openweathermap", "OPENWEATHERMAP_API_KEY")
    params = dict(params)
    params.update({"appid": key, "units": "metric", "lang": "pt_br"})
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    return f"{_OWM_API}/{path}?{query}", None


def _owm_location(city: str | None, lat: Any, lon: Any) -> tuple[dict[str, str], None] | tuple[None, dict[str, Any]]:
    """Normaliza a localização: cidade ou par lat/lon; senão ValidationError."""
    if city is not None:
        name = _require_text(city, "city")
        return {"q": name}, None
    if lat is None or lon is None:
        raise ValidationError("informe city ou o par lat/lon")
    return {"lat": str(_require_lat(lat)), "lon": str(_require_lon(lon))}, None


def openweathermap_current(city: str | None = None, lat: float | None = None,
                           lon: float | None = None) -> dict[str, Any]:
    """Clima atual de uma cidade ou coordenada (OpenWeatherMap, chave grátis).

    Informe ``city`` (ex.: ``"São Gonçalo,BR"``) ou o par ``lat``/``lon``.
    Retorna temperatura, sensação térmica, umidade, pressão, vento e
    condição. Levanta ``ValidationError`` sem localização ou com
    coordenadas fora do intervalo.
    """
    params, err = _owm_location(city, lat, lon)
    if err is not None:
        return err
    url, err = _owm_url("weather", params)
    if err is not None:
        return err
    data, err = _fetch_json("openweathermap", url, _OWM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("openweathermap", found=False)
        return err
    if not isinstance(data, dict):
        return _fail("openweathermap", "resposta inesperada do OpenWeatherMap")
    main = data.get("main") or {}
    wind = data.get("wind") or {}
    weather = data.get("weather") or []
    condition = weather[0] if isinstance(weather, list) and weather and isinstance(weather[0], dict) else {}
    sys_info = data.get("sys") or {}
    return _ok(
        "openweathermap", found=True,
        name=data.get("name"),
        country=sys_info.get("country"),
        latitude=(data.get("coord") or {}).get("lat"),
        longitude=(data.get("coord") or {}).get("lon"),
        temperature_c=main.get("temp"),
        feels_like_c=main.get("feels_like"),
        temp_min_c=main.get("temp_min"),
        temp_max_c=main.get("temp_max"),
        humidity_pct=main.get("humidity"),
        pressure_hpa=main.get("pressure"),
        wind_speed_ms=wind.get("speed"),
        wind_direction_deg=wind.get("deg"),
        condition=condition.get("description"),
        condition_main=condition.get("main"),
        clouds_pct=(data.get("clouds") or {}).get("all"),
        timestamp=_as_int(data.get("dt")),
    )


def openweathermap_forecast(city: str | None = None, lat: float | None = None,
                            lon: float | None = None, limit: int = 10) -> dict[str, Any]:
    """Previsão de 5 dias (a cada 3h) de uma cidade ou coordenada (OpenWeatherMap).

    Retorna até ``limit`` intervalos (1..40). Informe ``city`` ou o par
    ``lat``/``lon``. Levanta ``ValidationError`` sem localização, com
    coordenadas fora do intervalo ou limite fora de 1..40.
    """
    params, err = _owm_location(city, lat, lon)
    if err is not None:
        return err
    limit = _require_limit(limit, low=1, high=40)
    url, err = _owm_url("forecast", params)
    if err is not None:
        return err
    data, err = _fetch_json("openweathermap", url, _OWM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("openweathermap", found=False, forecast=[])
        return err
    if not isinstance(data, dict):
        return _fail("openweathermap", "resposta inesperada do OpenWeatherMap")
    forecast = []
    for item in (data.get("list") or [])[:limit]:
        if not isinstance(item, dict):
            continue
        main = item.get("main") or {}
        wind = item.get("wind") or {}
        weather = item.get("weather") or []
        condition = weather[0] if isinstance(weather, list) and weather and isinstance(weather[0], dict) else {}
        forecast.append({
            "datetime": item.get("dt_txt"),
            "timestamp": _as_int(item.get("dt")),
            "temperature_c": main.get("temp"),
            "feels_like_c": main.get("feels_like"),
            "temp_min_c": main.get("temp_min"),
            "temp_max_c": main.get("temp_max"),
            "humidity_pct": main.get("humidity"),
            "pressure_hpa": main.get("pressure"),
            "wind_speed_ms": wind.get("speed"),
            "wind_direction_deg": wind.get("deg"),
            "condition": condition.get("description"),
            "condition_main": condition.get("main"),
            "precipitation_probability": item.get("pop"),
        })
    return _ok("openweathermap", found=True, city=data.get("city", {}).get("name")
               if isinstance(data.get("city"), dict) else None,
               forecast=forecast)


# ---------------------------------------------------------------------------
# MET Norway (api.met.no)
# ---------------------------------------------------------------------------

def metnorway_forecast(lat: float, lon: float) -> dict[str, Any]:
    """Previsão global do instituto meteorológico norueguês (sem chave).

    Usa o Locationforecast 2.0 (``compact``) e exige ``User-Agent``
    próprio. Retorna a condição atual e as próximas horas (temperatura,
    umidade, pressão, vento, precipitação e símbolo do tempo). Levanta
    ``ValidationError`` para latitude/longitude fora do intervalo.
    """
    lat = _require_lat(lat)
    lon = _require_lon(lon)
    data, err = _fetch_json(
        "metnorway",
        f"{_METNORWAY_API}/compact?lat={lat}&lon={lon}",
        _METNORWAY_HOST,
        headers={"User-Agent": _USER_AGENT},
    )
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("properties"), dict):
        return _fail("metnorway", "resposta inesperada do MET Norway")
    series = data["properties"].get("timeseries") or []
    hours = []
    for item in series[:12]:
        if not isinstance(item, dict):
            continue
        details = (item.get("data") or {}).get("instant", {}).get("details") or {}
        next_hour = (item.get("data") or {}).get("next_1_hours") or {}
        next_details = next_hour.get("details") or {}
        symbol = ((next_hour.get("summary") or {}).get("symbol_code")
                  if isinstance(next_hour.get("summary"), dict) else None)
        hours.append({
            "time": item.get("time"),
            "temperature_c": details.get("air_temperature"),
            "humidity_pct": details.get("relative_humidity"),
            "pressure_hpa": details.get("air_pressure_at_sea_level"),
            "wind_speed_ms": details.get("wind_speed"),
            "wind_direction_deg": details.get("wind_from_direction"),
            "cloud_area_fraction_pct": details.get("cloud_area_fraction"),
            "precipitation_mm": next_details.get("precipitation_amount"),
            "symbol_code": symbol,
        })
    return _ok("metnorway", latitude=lat, longitude=lon, hours=hours,
               updated_at=data["properties"].get("meta", {}).get("updated_at")
               if isinstance(data["properties"].get("meta"), dict) else None)


# ---------------------------------------------------------------------------
# Aviation Weather Center (aviationweather.gov)
# ---------------------------------------------------------------------------

def _awc_list(source_path: str, params: dict[str, str]) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    """Consulta um endpoint JSON do AWC; retorna (lista, erro)."""
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    data, err = _fetch_json("awc", f"{_AWC_API}/{source_path}?{query}", _AWC_HOST)
    if err is not None:
        if err.get("_not_found"):
            return [], None
        return None, err
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)], None
    return None, _fail("awc", "resposta inesperada do Aviation Weather Center")


def awc_metar(station: str) -> dict[str, Any]:
    """METAR mais recente de um aeroporto (Aviation Weather Center, sem chave).

    ``station`` é o código ICAO (ex.: ``KJFK``, ``SBGR``). Retorna o
    METAR bruto, temperatura, vento, visibilidade e condição de voo.
    Levanta ``ValidationError`` para código de estação inválido.
    """
    code = _require_icao(station)
    items, err = _awc_list("metar", {"ids": code, "format": "json"})
    if err is not None:
        return err
    if not items:
        return _ok("awc", station=code, found=False)
    item = items[0]
    return _ok(
        "awc", station=code, found=True,
        raw_text=item.get("rawOb"),
        observation_time=item.get("obsTime"),
        temperature_c=_as_float(item.get("temp")),
        dewpoint_c=_as_float(item.get("dewp")),
        wind_direction_deg=_as_int(item.get("wdir")),
        wind_speed_kt=_as_int(item.get("wspd")),
        wind_gust_kt=_as_int(item.get("wgst")),
        visibility_sm=item.get("visib"),
        altimeter_hpa=_as_float(item.get("altim")),
        flight_category=item.get("fltCat"),
        clouds=item.get("clouds"),
        present_weather=item.get("wxString"),
    )


def awc_taf(station: str) -> dict[str, Any]:
    """TAF mais recente de um aeroporto (Aviation Weather Center, sem chave).

    ``station`` é o código ICAO (ex.: ``KJFK``, ``SBGR``). Retorna o
    TAF bruto, período de validade e a previsão resumida. Levanta
    ``ValidationError`` para código de estação inválido.
    """
    code = _require_icao(station)
    items, err = _awc_list("taf", {"ids": code, "format": "json"})
    if err is not None:
        return err
    if not items:
        return _ok("awc", station=code, found=False)
    item = items[0]
    forecast = []
    for entry in item.get("fcst") or []:
        if not isinstance(entry, dict):
            continue
        forecast.append({
            "time_from": entry.get("timeFrom"),
            "time_to": entry.get("timeTo"),
            "wind_direction_deg": _as_int(entry.get("wdir")),
            "wind_speed_kt": _as_int(entry.get("wspd")),
            "wind_gust_kt": _as_int(entry.get("wgst")),
            "visibility_sm": entry.get("visib"),
            "flight_category": entry.get("fltCat"),
            "clouds": entry.get("clouds"),
            "present_weather": entry.get("wxString"),
        })
    return _ok(
        "awc", station=code, found=True,
        raw_text=item.get("rawTAF"),
        valid_from=item.get("validTimeFrom"),
        valid_to=item.get("validTimeTo"),
        forecast=forecast,
    )


def awc_sigmet(limit: int = 10) -> dict[str, Any]:
    """SIGMETs e AIRMETs ativos (Aviation Weather Center, sem chave).

    Retorna até ``limit`` avisos (1..100) com tipo, severidade, área,
    validade e texto bruto. Levanta ``ValidationError`` para limite
    fora de 1..100.
    """
    limit = _require_limit(limit)
    items, err = _awc_list("airsigmet", {"format": "json"})
    if err is not None:
        return err
    advisories = []
    for item in (items or [])[:limit]:
        advisories.append({
            "type": item.get("airsigmetType"),
            "hazard": item.get("hazard"),
            "severity": item.get("severity"),
            "valid_from": item.get("validTimeFrom"),
            "valid_to": item.get("validTimeTo"),
            "area": item.get("area"),
            "altitude_min_ft": item.get("altitudeHi1") or item.get("altitudeLo1"),
            "raw_text": item.get("rawAirSigmet"),
        })
    return _ok("awc", advisories=advisories)


def awc_pirep(limit: int = 10) -> dict[str, Any]:
    """PIREPs recentes — relatos de pilotos (Aviation Weather Center, sem chave).

    Retorna até ``limit`` relatos (1..100) com estação, altitude,
    tipo de aeronave, turbulência, gelo e texto bruto. Levanta
    ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    items, err = _awc_list("pirep", {"format": "json"})
    if err is not None:
        return err
    reports = []
    for item in (items or [])[:limit]:
        reports.append({
            "station": item.get("icaoId"),
            "observation_time": item.get("obsTime"),
            "aircraft_type": item.get("acType"),
            "altitude_ft": _as_int(item.get("fltLvl")) if item.get("fltLvl") else None,
            "turbulence": item.get("turbType"),
            "icing": item.get("icgType"),
            "raw_text": item.get("rawOb"),
        })
    return _ok("awc", reports=reports)


# ---------------------------------------------------------------------------
# CelesTrak (celestrak.org)
# ---------------------------------------------------------------------------

def celestrak_tle_group(group: str, limit: int = 10) -> dict[str, Any]:
    """TLEs de um grupo de satélites (CelesTrak, sem chave).

    ``group`` é um grupo documentado do CelesTrak (ex.: ``stations``,
    ``starlink``, ``weather``, ``gps-ops``). Retorna até ``limit``
    conjuntos TLE (1..100). Baixe cada grupo no máximo 1x por ciclo
    de 2h, como pede o CelesTrak. Levanta ``ValidationError`` para
    grupo desconhecido ou limite fora de 1..100.
    """
    name = _require_text(group, "group")
    if name not in _CELESTRAK_GROUPS:
        raise ValidationError(
            f"grupo CelesTrak desconhecido: {name} "
            f"(exemplos: stations, starlink, weather, gps-ops)"
        )
    limit = _require_limit(limit)
    text, err = _fetch_text(
        "celestrak",
        f"{_CELESTRAK_API}/NORAD/elements/gp.php?GROUP={quote(name)}&FORMAT=tle",
        _CELESTRAK_HOST,
        max_bytes=4 * 1024 * 1024,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("celestrak", group=name, satellites=[])
        return err
    return _ok("celestrak", group=name, satellites=_parse_tle_sets(text)[:limit])


def celestrak_tle_by_norad(norad_id: int) -> dict[str, Any]:
    """TLE de um satélite pelo NORAD ID (CelesTrak, sem chave).

    Ex.: ``25544`` é a ISS. Retorna o conjunto TLE (nome, linha 1 e
    linha 2) ou ``found: False`` quando o ID não existe. Levanta
    ``ValidationError`` para NORAD ID inválido.
    """
    norad = _require_norad(norad_id)
    text, err = _fetch_text(
        "celestrak",
        f"{_CELESTRAK_API}/NORAD/elements/gp.php?CATNR={norad}&FORMAT=tle",
        _CELESTRAK_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("celestrak", norad_id=norad, found=False)
        return err
    sets = _parse_tle_sets(text)
    if not sets:
        return _ok("celestrak", norad_id=norad, found=False)
    item = sets[0]
    return _ok("celestrak", norad_id=norad, found=True,
               name=item["name"], line1=item["line1"], line2=item["line2"])


def celestrak_satcat_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca no catálogo SATCAT do CelesTrak (sem chave).

    Baixa o ``satcat.txt`` (catálogo completo) e filtra as linhas cujo
    nome contém ``query`` (sem diferenciar maiúsculas/minúsculas).
    Retorna até ``limit`` entradas (1..50) com NORAD ID e a linha
    bruta do catálogo. Levanta ``ValidationError`` para busca vazia
    ou limite fora de 1..50.
    """
    text_query = _require_text(query, "query")
    limit = _require_limit(limit, low=1, high=50)
    text, err = _fetch_text(
        "celestrak", f"{_CELESTRAK_API}/pub/satcat.txt", _CELESTRAK_HOST,
        max_bytes=8 * 1024 * 1024,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("celestrak", query=text_query, entries=[])
        return err
    needle = text_query.lower()
    entries = []
    for line in text.splitlines():
        if needle not in line.lower():
            continue
        # SATCAT é largura fixa: os 11 primeiros caracteres são o número
        # de catálogo NORAD; se não for número, cai para o primeiro
        # inteiro de 4-6 dígitos da linha.
        norad_id = _as_int(line[:11].strip()) if len(line) >= 11 else None
        if norad_id is None:
            match = re.search(r"\b(\d{4,6})\b", line)
            norad_id = int(match.group(1)) if match else None
        entries.append({"norad_id": norad_id, "raw_line": line.rstrip()})
        if len(entries) >= limit:
            break
    return _ok("celestrak", query=text_query, entries=entries)


# ---------------------------------------------------------------------------
# N2YO (api.n2yo.com)
# ---------------------------------------------------------------------------

def _n2yo_key() -> tuple[str | None, dict[str, Any] | None]:
    """Lê a chave do N2YO; erro de chave ausente vira dict."""
    key = _api_key("N2YO_API_KEY")
    if key is None:
        return None, _missing_key("n2yo", "N2YO_API_KEY")
    return key, None


def n2yo_positions(norad_id: int, lat: float, lon: float, altitude_m: float,
                   seconds: int = 60) -> dict[str, Any]:
    """Posições de um satélite em tempo real (N2YO, chave grátis).

    ``lat``/``lon`` é a posição do observador e ``altitude_m`` sua
    altitude em metros; ``seconds`` (1..300) é quantos segundos de
    posições futuras devolver. Retorna latitude, longitude, altitude
    e velocidade do satélite em cada ponto. Levanta ``ValidationError``
    para NORAD ID, coordenadas, altitude ou duração inválidos.
    """
    norad = _require_norad(norad_id)
    lat = _require_lat(lat)
    lon = _require_lon(lon)
    if isinstance(altitude_m, bool) or not isinstance(altitude_m, (int, float)):
        raise ValidationError("altitude_m deve ser um número")
    if not 0 <= float(altitude_m) <= 10000:
        raise ValidationError("altitude_m deve estar entre 0 e 10000")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= 300:
        raise ValidationError("seconds deve ser um inteiro entre 1 e 300")
    key, err = _n2yo_key()
    if err is not None:
        return err
    data, err = _fetch_json(
        "n2yo",
        f"{_N2YO_API}/positions/{norad}/{lat}/{lon}/{altitude_m}/{seconds}/&apiKey={quote(key)}",
        _N2YO_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("n2yo", norad_id=norad, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("n2yo", "resposta inesperada do N2YO")
    positions = []
    for item in data.get("positions") or []:
        if not isinstance(item, dict):
            continue
        positions.append({
            "timestamp": item.get("timestamp"),
            "latitude": item.get("satlatitude"),
            "longitude": item.get("satlongitude"),
            "altitude_km": item.get("sataltitude"),
            "azimuth_deg": item.get("azimuth"),
            "elevation_deg": item.get("elevation"),
            "ra": item.get("ra"),
            "dec": item.get("dec"),
        })
    info = data.get("info") or {}
    return _ok("n2yo", norad_id=norad, found=True,
               satellite_name=info.get("satname"),
               transactions_count=info.get("transactionscount"),
               positions=positions)


def n2yo_tle(norad_id: int) -> dict[str, Any]:
    """TLE de um satélite pelo NORAD ID (N2YO, chave grátis).

    Retorna o TLE (linhas 1 e 2) ou ``found: False`` quando o ID não
    existe. Levanta ``ValidationError`` para NORAD ID inválido.
    """
    norad = _require_norad(norad_id)
    key, err = _n2yo_key()
    if err is not None:
        return err
    data, err = _fetch_json(
        "n2yo", f"{_N2YO_API}/tle/{norad}&apiKey={quote(key)}", _N2YO_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("n2yo", norad_id=norad, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("n2yo", "resposta inesperada do N2YO")
    info = data.get("info") or {}
    tle = data.get("tle") or ""
    lines = [line for line in str(tle).splitlines() if line.strip()]
    if len(lines) < 2:
        return _ok("n2yo", norad_id=norad, found=False)
    return _ok("n2yo", norad_id=norad, found=True,
               satellite_name=info.get("satname"),
               line1=lines[0], line2=lines[1])


def n2yo_visual_passes(norad_id: int, lat: float, lon: float, altitude_m: float,
                       days: int = 2, min_visibility: int = 10) -> dict[str, Any]:
    """Passagens visíveis de um satélite (N2YO, chave grátis).

    ``lat``/``lon`` é a posição do observador e ``altitude_m`` sua
    altitude em metros; ``days`` (1..10) é o horizonte em dias e
    ``min_visibility`` (0..90) a visibilidade mínima em segundos.
    Retorna início, fim, duração, magnitude e culminação de cada
    passagem. Levanta ``ValidationError`` para parâmetros inválidos.
    """
    norad = _require_norad(norad_id)
    lat = _require_lat(lat)
    lon = _require_lon(lon)
    if isinstance(altitude_m, bool) or not isinstance(altitude_m, (int, float)):
        raise ValidationError("altitude_m deve ser um número")
    if not 0 <= float(altitude_m) <= 10000:
        raise ValidationError("altitude_m deve estar entre 0 e 10000")
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 10:
        raise ValidationError("days deve ser um inteiro entre 1 e 10")
    if isinstance(min_visibility, bool) or not isinstance(min_visibility, int) or not 0 <= min_visibility <= 90:
        raise ValidationError("min_visibility deve ser um inteiro entre 0 e 90")
    key, err = _n2yo_key()
    if err is not None:
        return err
    data, err = _fetch_json(
        "n2yo",
        f"{_N2YO_API}/visualpasses/{norad}/{lat}/{lon}/{altitude_m}/{days}/{min_visibility}/&apiKey={quote(key)}",
        _N2YO_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("n2yo", norad_id=norad, found=False, passes=[])
        return err
    if not isinstance(data, dict):
        return _fail("n2yo", "resposta inesperada do N2YO")
    passes = []
    for item in data.get("passes") or []:
        if not isinstance(item, dict):
            continue
        passes.append({
            "start_utc": item.get("startUTC"),
            "end_utc": item.get("endUTC"),
            "start_azimuth_deg": item.get("startAz"),
            "end_azimuth_deg": item.get("endAz"),
            "duration_s": item.get("duration"),
            "magnitude": item.get("mag"),
            "max_elevation_deg": item.get("maxEl"),
        })
    info = data.get("info") or {}
    return _ok("n2yo", norad_id=norad, found=True,
               satellite_name=info.get("satname"),
               passes_count=info.get("passescount"),
               passes=passes)


# ---------------------------------------------------------------------------
# Space-Track.org (www.space-track.org)
# ---------------------------------------------------------------------------

def _spacetrack_login() -> tuple[str | None, dict[str, Any] | None]:
    """Login no Space-Track.org; retorna (cookie, erro).

    POST ``/ajaxauth/login`` com usuário e senha (variáveis de
    ambiente ``SPACE_TRACK_USERNAME`` e ``SPACE_TRACK_PASSWORD``).
    O cookie de sessão vem no cabeçalho ``Set-Cookie`` da resposta e
    é devolvido para a consulta seguinte.
    """
    username = _api_key("SPACE_TRACK_USERNAME")
    password = _api_key("SPACE_TRACK_PASSWORD")
    if username is None:
        return None, _missing_key("spacetrack", "SPACE_TRACK_USERNAME")
    if password is None:
        return None, _missing_key("spacetrack", "SPACE_TRACK_PASSWORD")
    body = urlencode({"identity": username, "password": password}).encode("utf-8")
    try:
        result = FETCH(
            f"{_SPACETRACK_API}/ajaxauth/login",
            method="POST",
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body=body,
            allowed_hosts=_SPACETRACK_HOST,
            timeout=20.0,
            keep_all_headers=True,
        )
    except (NetworkError, ValueError) as exc:
        return None, _fail("spacetrack", f"falha de rede ao consultar spacetrack: {exc}")
    if result.status in (401, 403):
        return None, _fail(
            "spacetrack",
            f"Space-Track.org recusou o login (HTTP {result.status}); verifique SPACE_TRACK_USERNAME e SPACE_TRACK_PASSWORD",
            status=result.status,
        )
    if result.status >= 400:
        return None, _fail(
            "spacetrack", f"Space-Track.org respondeu HTTP {result.status} no login",
            status=result.status,
        )
    cookie = _header(result.headers, "set-cookie")
    if not cookie:
        return None, _fail("spacetrack", "login no Space-Track.org não devolveu cookie de sessão")
    # O cookie pode trazer vários pares separados por quebra de linha
    # (um por cabeçalho Set-Cookie); fica só o primeiro par nome=valor.
    first_line = cookie.splitlines()[0].strip()
    session_cookie = first_line.split(";")[0].strip()
    if not session_cookie or "=" not in session_cookie:
        return None, _fail("spacetrack", "cookie de sessão do Space-Track.org inválido")
    return session_cookie, None


def _spacetrack_query(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta autenticada ao Space-Track.org; retorna (dados, erro)."""
    cookie, err = _spacetrack_login()
    if err is not None:
        return None, err
    return _fetch_json(
        "spacetrack", f"{_SPACETRACK_API}{path}", _SPACETRACK_HOST,
        headers={"Cookie": cookie},
    )


def spacetrack_tle(norad_id: int) -> dict[str, Any]:
    """TLE de um satélite pelo NORAD ID (Space-Track.org, conta grátis).

    Usa o catálogo oficial do DoD (18 SDS). Retorna o TLE (linhas 1
    e 2), nome do objeto, época e número de catálogo, ou
    ``found: False`` quando o ID não existe. Levanta
    ``ValidationError`` para NORAD ID inválido.
    """
    norad = _require_norad(norad_id)
    data, err = _spacetrack_query(
        f"/basicspacedata/query/class/gp/NORAD_CAT_ID/{norad}/format/json"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("spacetrack", norad_id=norad, found=False)
        return err
    if not isinstance(data, list) or not data:
        return _ok("spacetrack", norad_id=norad, found=False)
    item = data[0] if isinstance(data[0], dict) else {}
    return _ok(
        "spacetrack", norad_id=norad, found=True,
        object_name=item.get("OBJECT_NAME"),
        object_id=item.get("OBJECT_ID"),
        epoch=item.get("EPOCH"),
        mean_motion=item.get("MEAN_MOTION"),
        eccentricity=item.get("ECCENTRICITY"),
        inclination_deg=item.get("INCLINATION"),
        line1=item.get("TLE_LINE1"),
        line2=item.get("TLE_LINE2"),
    )


def spacetrack_decay(limit: int = 10) -> dict[str, Any]:
    """Objetos com decaimento orbital previsto (Space-Track.org, conta grátis).

    Retorna até ``limit`` entradas (1..50) da classe ``decay`` com
    NORAD ID, nome do objeto e data prevista de decaimento. Levanta
    ``ValidationError`` para limite fora de 1..50.
    """
    limit = _require_limit(limit, low=1, high=50)
    data, err = _spacetrack_query(
        f"/basicspacedata/query/class/decay/orderby/DECAY_EPOCH%20desc/limit/{limit}/format/json"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("spacetrack", entries=[])
        return err
    if not isinstance(data, list):
        return _fail("spacetrack", "resposta inesperada do Space-Track.org")
    entries = []
    for item in data:
        if not isinstance(item, dict):
            continue
        entries.append({
            "norad_id": _as_int(item.get("NORAD_CAT_ID")),
            "object_name": item.get("OBJECT_NAME"),
            "object_id": item.get("OBJECT_ID"),
            "decay_epoch": item.get("DECAY_EPOCH"),
            "decay_date": item.get("DECAY_DATE"),
            "source": item.get("SOURCE"),
            "message": item.get("MSG"),
        })
    return _ok("spacetrack", entries=entries)


# ---------------------------------------------------------------------------
# NASA APIs (api.nasa.gov)
# ---------------------------------------------------------------------------

def _nasa_key() -> tuple[str | None, dict[str, Any] | None]:
    """Lê a chave da NASA; erro de chave ausente vira dict."""
    key = _api_key("NASA_API_KEY")
    if key is None:
        return None, _missing_key("nasa", "NASA_API_KEY")
    return key, None


def nasa_apod(on_date: str | None = None) -> dict[str, Any]:
    """Astronomy Picture of the Day (NASA APIs, chave grátis).

    Sem ``on_date`` devolve a imagem do dia; com data (``AAAA-MM-DD``)
    devolve a daquele dia. Retorna título, explicação, URL da mídia e
    tipo (imagem ou vídeo). Levanta ``ValidationError`` para data
    fora do formato.
    """
    key, err = _nasa_key()
    if err is not None:
        return err
    params = {"api_key": key}
    if on_date is not None:
        params["date"] = _require_date(on_date)
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    data, err = _fetch_json("nasa", f"{_NASA_API}/planetary/apod?{query}", _NASA_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("nasa", found=False)
        return err
    if not isinstance(data, dict):
        return _fail("nasa", "resposta inesperada da NASA")
    return _ok(
        "nasa", found=True,
        date=data.get("date"),
        title=data.get("title"),
        explanation=data.get("explanation"),
        media_type=data.get("media_type"),
        url=data.get("url"),
        hd_url=data.get("hdurl"),
        copyright=data.get("copyright"),
    )


def nasa_neo_feed(start_date: str, end_date: str) -> dict[str, Any]:
    """Asteroides próximos da Terra num intervalo (NASA APIs, chave grátis).

    ``start_date`` e ``end_date`` em ``AAAA-MM-DD``; o intervalo
    máximo aceito pela API é de 7 dias. Retorna a contagem total e,
    por dia, os objetos com diâmetro estimado, distância e velocidade
    relativas e se são potencialmente perigosos. Levanta
    ``ValidationError`` para datas inválidas ou intervalo maior que
    7 dias.
    """
    start = _require_date(start_date, "start_date")
    end = _require_date(end_date, "end_date")
    start_d = date.fromisoformat(start)
    end_d = date.fromisoformat(end)
    if end_d < start_d:
        raise ValidationError("end_date deve ser igual ou posterior a start_date")
    if (end_d - start_d).days > 7:
        raise ValidationError("o intervalo do NEO feed é de no máximo 7 dias")
    key, err = _nasa_key()
    if err is not None:
        return err
    query = urlencode({"start_date": start, "end_date": end, "api_key": key})
    data, err = _fetch_json("nasa", f"{_NASA_API}/neo/rest/v1/feed?{query}", _NASA_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("nasa", "resposta inesperada da NASA")
    by_day: dict[str, list[dict[str, Any]]] = {}
    for day, objects in (data.get("near_earth_objects") or {}).items():
        entries = []
        for item in objects if isinstance(objects, list) else []:
            if not isinstance(item, dict):
                continue
            diameter = ((item.get("estimated_diameter") or {}).get("kilometers") or {})
            approaches = item.get("close_approach_data") or []
            approach = approaches[0] if isinstance(approaches, list) and approaches and isinstance(approaches[0], dict) else {}
            miss = approach.get("miss_distance") or {}
            velocity = approach.get("relative_velocity") or {}
            entries.append({
                "id": item.get("id"),
                "name": item.get("name"),
                "absolute_magnitude_h": item.get("absolute_magnitude_h"),
                "diameter_min_km": diameter.get("estimated_diameter_min"),
                "diameter_max_km": diameter.get("estimated_diameter_max"),
                "potentially_hazardous": item.get("is_potentially_hazardous_asteroid"),
                "close_approach_date": approach.get("close_approach_date"),
                "miss_distance_km": miss.get("kilometers"),
                "relative_velocity_kmh": velocity.get("kilometers_per_hour"),
            })
        by_day[day] = entries
    return _ok("nasa", start_date=start, end_date=end,
               element_count=data.get("element_count"), by_day=by_day)


def nasa_mars_photos(rover: str, sol: int | None = None,
                     earth_date: str | None = None,
                     camera: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Fotos de um rover de Marte (NASA APIs, chave grátis).

    ``rover`` é ``curiosity``, ``opportunity``, ``perseverance`` ou
    ``spirit``. Informe ``sol`` (dia marciano, inteiro >= 0) ou
    ``earth_date`` (``AAAA-MM-DD``); ``camera`` é opcional (ex.:
    ``NAVCAM``, ``MAST``, ``PANCAM``). Retorna até ``limit`` fotos
    (1..25) com URL e câmera. Levanta ``ValidationError`` para rover,
    sol/data, câmera ou limite inválidos.
    """
    name = _require_text(rover, "rover").lower()
    if name not in _MARS_ROVERS:
        raise ValidationError(
            f"rover desconhecido: {name} "
            f"(opções: {', '.join(sorted(_MARS_ROVERS))})"
        )
    if sol is None and earth_date is None:
        raise ValidationError("informe sol ou earth_date")
    if sol is not None and (isinstance(sol, bool) or not isinstance(sol, int) or sol < 0):
        raise ValidationError("sol deve ser um inteiro maior ou igual a 0")
    params: dict[str, str] = {}
    if sol is not None:
        params["sol"] = str(sol)
    if earth_date is not None:
        params["earth_date"] = _require_date(earth_date)
    if camera is not None:
        cam = _require_text(camera, "camera").upper()
        if cam not in _MARS_CAMERAS:
            raise ValidationError(
                f"câmera desconhecida: {cam} "
                f"(opções: {', '.join(sorted(_MARS_CAMERAS))})"
            )
        params["camera"] = cam
    limit = _require_limit(limit, low=1, high=25)
    key, err = _nasa_key()
    if err is not None:
        return err
    params["api_key"] = key
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    data, err = _fetch_json(
        "nasa", f"{_NASA_API}/mars-photos/api/v1/rovers/{name}/photos?{query}",
        _NASA_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nasa", rover=name, found=False, photos=[])
        return err
    if not isinstance(data, dict):
        return _fail("nasa", "resposta inesperada da NASA")
    photos = []
    for item in (data.get("photos") or [])[:limit]:
        if not isinstance(item, dict):
            continue
        photos.append({
            "id": item.get("id"),
            "sol": item.get("sol"),
            "camera": (item.get("camera") or {}).get("name"),
            "img_src": item.get("img_src"),
            "earth_date": item.get("earth_date"),
            "rover_name": (item.get("rover") or {}).get("name"),
        })
    return _ok("nasa", rover=name, found=True, photos=photos)


def nasa_earth_imagery(lat: float, lon: float, on_date: str | None = None) -> dict[str, Any]:
    """Imagem de satélite da Terra num ponto (NASA APIs, chave grátis).

    A API devolve a imagem em bytes (não JSON): a função confere a
    disponibilidade e devolve metadados — tipo de conteúdo, tamanho
    em bytes e hash SHA-256 — sem guardar a imagem. Levanta
    ``ValidationError`` para latitude/longitude fora do intervalo ou
    data fora do formato.
    """
    lat = _require_lat(lat)
    lon = _require_lon(lon)
    if on_date is not None:
        on_date = _require_date(on_date)
    key, err = _nasa_key()
    if err is not None:
        return err
    params = {"lon": str(lon), "lat": str(lat), "api_key": key}
    if on_date is not None:
        params["date"] = on_date
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = f"{_NASA_API}/planetary/earth/imagery?{query}"
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": "image/*"},
            allowed_hosts=_NASA_HOST,
            timeout=30.0,
        )
    except (NetworkError, ValueError) as exc:
        return _fail("nasa", f"falha de rede ao consultar nasa: {exc}")
    rate = _rate_info(result)
    retry_after = _header(result.headers, "retry-after")
    if result.status == 404:
        return _ok("nasa", latitude=lat, longitude=lon, found=False)
    if result.status == 429:
        return _fail(
            "nasa",
            "nasa limitou a requisição (HTTP 429); tente novamente após o intervalo informado",
            rate=rate, status=429, rate_limited=True, retry_after=retry_after,
        )
    if result.status in (401, 403):
        return _fail(
            "nasa", f"nasa recusou a requisição (HTTP {result.status}); verifique a chave de API",
            rate=rate, status=result.status,
        )
    if result.status >= 400:
        return _fail("nasa", f"nasa respondeu HTTP {result.status}",
                     rate=rate, status=result.status)
    return _ok(
        "nasa", latitude=lat, longitude=lon, found=True,
        content_type=_header(result.headers, "content-type"),
        size_bytes=len(result.body),
        sha256=result.sha256,
    )
