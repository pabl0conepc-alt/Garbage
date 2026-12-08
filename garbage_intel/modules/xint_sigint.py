"""SIGINT — inteligência de sinais: ADS-B, ACARS, AIS, satélites e clima espacial.

Cobre aeronaves ao vivo (adsb.one, adsb.fi, adsb.lol), mensagens de
datalink aeronáutico (Airframes: ACARS, VDL Modo 2, HFDL), navios
(Open Waters AIS, AIS Friends, Kystverket, CruiseMapper, Tradlinx),
satélites e órbita (SatNOGS, UCS, wheretheiss.at, Open Notify, AMSAT,
ARISS, JPL Horizons, Heavens-Above), clima espacial (NOAA SWPC),
meteorologia aeronáutica (Aviation Weather Center, OGIMET, RainViewer),
dados FAA (NASR, registro de aeronaves, obstáculos) e identificação
de sinais (SigIDWiki, FCC ULS).

Limitação LGPD: este módulo só consulta transmissões públicas e
abertas — ADS-B, AIS, ACARS, telemetria de satélites e sensores
meteorológicos — e nunca trata dado pessoal. NUNCA interceptação,
escuta ou decodificação de comunicação privada, nada de quebra de
criptografia e nada de vigilância de comunicações. Os dados de
aeronaves e navios são os transmitidos abertamente pelos próprios
veículos (transponders ADS-B/AIS) e republicados por redes
comunitárias. Nada de busca facial ou doxxing. As funções de rede usam
só endpoints públicos sem chave. Erros remotos viram
``{"ok": False, ...}`` sem levantar exceção; entradas inválidas
levantam ``ValidationError``.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import zipfile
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
_MAX_BULK_BYTES = 32_000_000
_MAX_LIST = 10_000

_ADSBONE_API = "https://api.adsb.one/v2"
_ADSBONE_HOSTS = ("api.adsb.one",)
_ADSBFI_API = "https://api.adsb.fi/v2"
_ADSBFI_HOSTS = ("api.adsb.fi", "opendata.adsb.fi")
_ADSBLOL_API = "https://api.adsb.lol/v2"
_ADSBLOL_HOSTS = ("api.adsb.lol",)
_AIRFRAMES_API = "https://api.airframes.io/v1"
_AIRFRAMES_HOSTS = ("api.airframes.io",)
_OPENWATERS_API = "https://ais.openwaters.io/v1"
_OPENWATERS_HOSTS = ("ais.openwaters.io",)
_AISFRIENDS_BASE = "https://aisfriends.com"
_AISFRIENDS_HOSTS = ("aisfriends.com", "www.aisfriends.com")
_KYSTVERKET_API = "https://kystdatahuset.kystverket.no/ws/api/ais/realtime"
_KYSTVERKET_HOSTS = ("kystdatahuset.kystverket.no",)
_CRUISEMAPPER_BASE = "https://www.cruisemapper.com"
_CRUISEMAPPER_HOSTS = ("www.cruisemapper.com", "cruisemapper.com")
_TRADLINX_BASE = "https://www.tradlinx.com"
_TRADLINX_HOSTS = ("www.tradlinx.com", "tradlinx.com")
_SATNOGS_DB = "https://db.satnogs.org/api"
_SATNOGS_DB_HOSTS = ("db.satnogs.org",)
_SATNOGS_NET = "https://network.satnogs.org/api"
_SATNOGS_NET_HOSTS = ("network.satnogs.org",)
_UCS_BASE = "https://ucsusa.org/satellite_database"
_UCS_HOSTS = ("ucsusa.org", "www.ucsusa.org")
_WHERETHEISS_API = "https://api.wheretheiss.at/v1/satellites"
_WHERETHEISS_HOSTS = ("api.wheretheiss.at",)
_OPENNOTIFY_API = "http://api.open-notify.org"
_OPENNOTIFY_HOSTS = ("api.open-notify.org",)
_AMSAT_STATUS = "https://www.amsat.org/status/"
_AMSAT_HOSTS = ("www.amsat.org", "amsat.org")
_HEAVENS_ABOVE = "https://www.heavens-above.com"
_HEAVENS_HOSTS = ("www.heavens-above.com", "heavens-above.com")
_HORIZONS_API = "https://ssd-api.jpl.nasa.gov/horizons.api"
_HORIZONS_HOSTS = ("ssd-api.jpl.nasa.gov",)
_SWPC_BASE = "https://services.swpc.noaa.gov"
_SWPC_HOSTS = ("services.swpc.noaa.gov",)
_AWC_API = "https://aviationweather.gov/api/data"
_AWC_HOSTS = ("aviationweather.gov", "www.aviationweather.gov")
_OGIMET_BASE = "https://www.ogimet.com"
_OGIMET_HOSTS = ("www.ogimet.com", "ogimet.com")
_RAINVIEWER_API = "https://api.rainviewer.com/public/weather-maps.json"
_RAINVIEWER_HOSTS = ("api.rainviewer.com",)
_FAA_REGISTRY = "https://registry.faa.gov/AircraftInquiry"
_FAA_REGISTRY_HOSTS = ("registry.faa.gov",)
_HFCC_INDEX = "https://www.hfcc.org/data/"
_HFCC_HOSTS = ("www.hfcc.org", "hfcc.org")
_SIGIDWIKI_API = "https://www.sigidwiki.com/api.php"
_SIGIDWIKI_HOSTS = ("www.sigidwiki.com", "sigidwiki.com")
_FCC_API = "https://data.fcc.gov/api/license-view"
_FCC_HOSTS = ("data.fcc.gov",)

_HEX_RE = re.compile(r"^[0-9A-Fa-f]{6}$")
_ICAO_RE = re.compile(r"^[A-Z]{4}$")
_NORAD_RE = re.compile(r"^\d{1,7}$")

SOURCES: dict[str, dict[str, Any]] = {
    "adsb_one": {
        "name": "adsb.one",
        "url": "https://api.adsb.one",
        "needs_key": False,
        "free_plan": "Sem chave (esquema readsb v2)",
        "functions": [
            "sigint_adsbone_aircraft_near",
            "sigint_adsbone_aircraft_by_hex",
            "sigint_adsbone_aircraft_by_callsign",
            "sigint_adsbone_military_aircraft",
            "sigint_adsbone_squawk_emergency",
            "sigint_adsb_cross_source_compare",
        ],
    },
    "adsb_fi": {
        "name": "adsb.fi",
        "url": "https://adsb.fi",
        "needs_key": False,
        "free_plan": "Sem chave (já levantada nas 286)",
        "functions": ["sigint_adsb_cross_source_compare"],
    },
    "adsb_lol": {
        "name": "adsb.lol",
        "url": "https://adsb.lol",
        "needs_key": False,
        "free_plan": "Sem chave (já levantada nas 286)",
        "functions": ["sigint_adsb_cross_source_compare"],
    },
    "airframes": {
        "name": "Airframes (já existente no Garbeige)",
        "url": "https://airframes.io",
        "needs_key": False,
        "free_plan": "Sem chave (endpoints públicos)",
        "functions": [
            "sigint_acars_message_search",
            "sigint_acars_message_by_flight",
            "sigint_acars_aircraft_lookup",
            "sigint_vdlm2_message_search",
            "sigint_hfdl_message_search",
        ],
    },
    "openwaters": {
        "name": "Open Waters AIS",
        "url": "https://openwaters.io",
        "needs_key": False,
        "free_plan": "Sem chave (REST); token grátis opcional p/ stream",
        "functions": [
            "sigint_ais_openwaters_vessels_in_area",
            "sigint_ais_openwaters_vessel_track",
        ],
    },
    "aisfriends": {
        "name": "AIS Friends",
        "url": "https://aisfriends.com",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["sigint_ais_friends_vessels_in_area"],
    },
    "kystverket": {
        "name": "Kystverket AIS",
        "url": "https://kystverket.no",
        "needs_key": False,
        "free_plan": "Sem chave (Kystdatahuset Open API)",
        "functions": ["sigint_ais_kystverket_vessels_in_area"],
    },
    "cruisemapper": {
        "name": "CruiseMapper",
        "url": "https://cruisemapper.com",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["sigint_ais_cruise_vessel_search"],
    },
    "tradlinx": {
        "name": "Tradlinx",
        "url": "https://tradlinx.com",
        "needs_key": False,
        "free_plan": "Web grátis, sem conta",
        "functions": ["sigint_ais_tradlinx_vessel_lookup"],
    },
    "satnogs_db": {
        "name": "SatNOGS DB",
        "url": "https://db.satnogs.org/api",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": [
            "sigint_satnogs_satellite_search",
            "sigint_satnogs_transmitters_by_norad",
            "sigint_satnogs_tle_by_norad",
            "sigint_satnogs_transmitters",
        ],
    },
    "satnogs_network": {
        "name": "SatNOGS Network",
        "url": "https://network.satnogs.org/api",
        "needs_key": False,
        "free_plan": "Sem chave (60 obs/hora)",
        "functions": [
            "sigint_satnogs_observations_by_satellite",
            "sigint_satnogs_stations_near",
        ],
    },
    "ucs": {
        "name": "UCS Satellite Database",
        "url": "https://ucsusa.org/satellite_database",
        "needs_key": False,
        "free_plan": "Sem chave (dataset local para download)",
        "functions": [
            "sigint_ucs_satellite_search",
            "sigint_ucs_satellite_by_norad",
            "sigint_ucs_satellite_purpose_stats",
        ],
    },
    "wheretheiss": {
        "name": "wheretheiss.at",
        "url": "https://api.wheretheiss.at",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["sigint_iss_position_now"],
    },
    "open_notify": {
        "name": "Open Notify",
        "url": "https://api.open-notify.org",
        "needs_key": False,
        "free_plan": "Sem chave (HTTP)",
        "functions": ["sigint_iss_crew_now"],
    },
    "amsat": {
        "name": "AMSAT Status",
        "url": "https://amsat.org/status",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["sigint_amsat_status_list"],
    },
    "ariss": {
        "name": "ARISS",
        "url": "https://ariss.org",
        "needs_key": False,
        "free_plan": "Sem chave (tabela pública)",
        "functions": ["sigint_ariss_iss_frequencies"],
    },
    "heavens_above": {
        "name": "Heavens-Above",
        "url": "https://heavens-above.com",
        "needs_key": False,
        "free_plan": "Web grátis (só monta a URL)",
        "functions": ["sigint_satellite_heavens_above_url"],
    },
    "jpl_horizons": {
        "name": "JPL Horizons",
        "url": "https://ssd-api.jpl.nasa.gov",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["sigint_jpl_horizons_ephemeris"],
    },
    "swpc": {
        "name": "NOAA SWPC",
        "url": "https://services.swpc.noaa.gov",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": [
            "sigint_swpc_kp_index_now",
            "sigint_swpc_kp_forecast",
            "sigint_swpc_solar_wind_now",
            "sigint_swpc_noaa_scales",
            "sigint_swpc_alerts",
            "sigint_swpc_aurora_probability_at",
            "sigint_swpc_goes_xray_flux",
            "sigint_swpc_dst_index",
        ],
    },
    "awc": {
        "name": "Aviation Weather Center (já existente — 286)",
        "url": "https://aviationweather.gov",
        "needs_key": False,
        "free_plan": "Sem chave (API JSON)",
        "functions": [
            "sigint_metar_fetch",
            "sigint_taf_fetch",
            "sigint_sigmet_fetch",
            "sigint_pirep_fetch",
        ],
    },
    "ogimet": {
        "name": "OGIMET",
        "url": "https://ogimet.com",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["sigint_ogimet_metar_history"],
    },
    "rainviewer": {
        "name": "RainViewer",
        "url": "https://rainviewer.com",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["sigint_rainviewer_radar_url"],
    },
    "faa_nasr": {
        "name": "FAA NASR",
        "url": "https://faa.gov (dados aeronáuticos)",
        "needs_key": False,
        "free_plan": "Sem chave (dataset local para download)",
        "functions": [
            "sigint_faa_airport_data",
            "sigint_faa_comm_frequency_search",
        ],
    },
    "faa_registry": {
        "name": "FAA Aircraft Registry",
        "url": "https://registry.faa.gov",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["sigint_faa_aircraft_registry_search"],
    },
    "faa_dof": {
        "name": "FAA Digital Obstacle File",
        "url": "https://faa.gov (DOF)",
        "needs_key": False,
        "free_plan": "Sem chave (dataset local para download)",
        "functions": ["sigint_faa_obstacle_near"],
    },
    "hfcc": {
        "name": "HFCC",
        "url": "https://hfcc.org",
        "needs_key": False,
        "free_plan": "Sem chave (download por temporada)",
        "functions": ["sigint_hfcc_schedule"],
    },
    "sigidwiki": {
        "name": "SigIDWiki",
        "url": "https://sigidwiki.com",
        "needs_key": False,
        "free_plan": "Sem chave (só monta a URL de busca)",
        "functions": ["sigint_sigidwiki_search_url"],
    },
    "fcc_uls": {
        "name": "FCC ULS",
        "url": "https://wireless.fcc.gov",
        "needs_key": False,
        "free_plan": "Sem chave (License View API)",
        "functions": ["sigint_fcc_uls_search"],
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


def _validate_radius_km(value: Any, maximum: float = 20000.0) -> float:
    """Valida um raio em km (0..máximo)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"raio inválido: {value!r}")
    radius = float(value)
    if not 0 < radius <= maximum:
        raise ValidationError(f"raio precisa estar entre 0 e {maximum} km")
    return radius


def _validate_hex(value: Any) -> str:
    """Valida um endereço ICAO 24 bits (6 hex) e devolve em minúsculas."""
    text = _require_text(value, "hex ICAO").lower()
    if not _HEX_RE.match(text):
        raise ValidationError(f"hex ICAO inválido: {value!r} (esperado 6 hex)")
    return text


def _validate_icao(value: Any) -> str:
    """Valida um código ICAO de aeroporto (4 letras) e devolve em maiúsculas."""
    text = _require_text(value, "código ICAO").upper()
    if not _ICAO_RE.match(text):
        raise ValidationError(f"código ICAO inválido: {value!r} (esperado 4 letras)")
    return text


def _validate_norad(value: Any) -> int:
    """Valida um NORAD ID (1..7 dígitos) e devolve como int."""
    if isinstance(value, bool):
        raise ValidationError(f"NORAD ID inválido: {value!r}")
    text = str(value).strip()
    if not _NORAD_RE.match(text):
        raise ValidationError(f"NORAD ID inválido: {value!r}")
    return int(text)


def _validate_date(value: Any, label: str = "data") -> str:
    """Valida uma data ``AAAA-MM-DD`` e devolve o texto normalizado."""
    text = _require_text(value, label)
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", text):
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
            return float(value.strip().replace(",", "."))
        except ValueError:
            return None
    return None


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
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


def _strip_html(text: str) -> str:
    """Remove tags HTML e normaliza espaços de um trecho."""
    cleaned = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", cleaned).strip()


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
        return None, _fail(source, "não autorizado (HTTP 401)", status=401)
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
# ADS-B — adsb.one, adsb.fi, adsb.lol (esquema readsb v2)


def _norm_adsb_aircraft(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma aeronave do esquema readsb v2."""
    seen = _as_float(item.get("seen"))
    return {
        "hex": str(item.get("hex") or "").lower(),
        "callsign": (item.get("flight") or "").strip() or None,
        "latitude": _as_float(item.get("lat")),
        "longitude": _as_float(item.get("lon")),
        "altitude_ft": _as_int(item.get("alt_baro")),
        "altitude_geom_ft": _as_int(item.get("alt_geom")),
        "ground_speed_kt": _as_float(item.get("gs")),
        "track_deg": _as_float(item.get("track")),
        "squawk": item.get("squawk"),
        "category": item.get("category"),
        "military": bool(item.get("mil")),
        "pia": bool(item.get("pia")),
        "ladd": bool(item.get("ladd")),
        "registration": item.get("r"),
        "type_code": item.get("t"),
        "seen_s": seen,
        "messages": _as_int(item.get("messages")),
        "rssi_db": _as_float(item.get("rssi")),
    }


def _adsb_fetch_list(
    source: str,
    base: str,
    hosts: tuple[str, ...],
    path: str,
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, int | None]:
    """GET num endpoint readsb v2; devolve (aeronaves, erro, total)."""
    data, err = _fetch_json(
        source, f"{base}{path}", hosts, fetcher=fetcher
    )
    if err is not None:
        return [], err, None
    raw = data.get("ac") if isinstance(data, dict) else None
    aircraft = [
        _norm_adsb_aircraft(item) for item in _as_list(raw)
        if isinstance(item, dict)
    ]
    total = _as_int(data.get("total")) if isinstance(data, dict) else None
    return aircraft, None, total


def sigint_adsbone_aircraft_near(
    lat: float,
    lon: float,
    radius_nm: float = 50.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves ao vivo num raio de um ponto (adsb.one)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    if isinstance(radius_nm, bool) or not isinstance(radius_nm, (int, float)):
        raise ValidationError("radius_nm precisa ser um número")
    radius = float(radius_nm)
    if not 0 < radius <= 250:
        raise ValidationError("radius_nm precisa estar entre 0 e 250 milhas náuticas")
    count = _validate_limit(limit, "limit", 1000, 100)
    aircraft, err, total = _adsb_fetch_list(
        "adsb.one",
        _ADSBONE_API,
        _ADSBONE_HOSTS,
        f"/point/{latitude}/{longitude}/{radius:.1f}",
        fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "adsb.one", None, aircraft=aircraft[:count],
        count=len(aircraft[:count]), total=total,
        latitude=latitude, longitude=longitude, radius_nm=radius,
    )


def sigint_adsbone_aircraft_by_hex(
    hex_code: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Aeronave ao vivo por endereço ICAO 24 bits (adsb.one)."""
    code = _validate_hex(hex_code)
    aircraft, err, _ = _adsb_fetch_list(
        "adsb.one", _ADSBONE_API, _ADSBONE_HOSTS, f"/hex/{code}",
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if not aircraft:
        return _success("adsb.one", None, found=False, hex=code)
    return _success("adsb.one", None, found=True, hex=code, aircraft=aircraft[0])


def sigint_adsbone_aircraft_by_callsign(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Aeronave ao vivo por callsign (adsb.one)."""
    text = _require_text(callsign, "callsign").upper()
    if not re.match(r"^[A-Z0-9]{3,8}$", text):
        raise ValidationError(f"callsign inválido: {callsign!r}")
    aircraft, err, _ = _adsb_fetch_list(
        "adsb.one", _ADSBONE_API, _ADSBONE_HOSTS, f"/callsign/{quote(text)}",
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if not aircraft:
        return _success("adsb.one", None, found=False, callsign=text)
    return _success(
        "adsb.one", None, found=True, callsign=text, aircraft=aircraft[0]
    )


def sigint_adsbone_military_aircraft(
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves militares ao vivo na rede (adsb.one)."""
    count = _validate_limit(limit, "limit", 1000, 100)
    aircraft, err, total = _adsb_fetch_list(
        "adsb.one", _ADSBONE_API, _ADSBONE_HOSTS, "/mil",
        fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "adsb.one", None, aircraft=aircraft[:count],
        count=len(aircraft[:count]), total=total,
    )


def sigint_adsbone_squawk_emergency(
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves com squawk de emergência (7500/7600/7700) na rede."""
    count = _validate_limit(limit, "limit", 1000, 100)
    found: list[dict[str, Any]] = []
    for squawk in ("7500", "7600", "7700"):
        aircraft, err, _ = _adsb_fetch_list(
            "adsb.one", _ADSBONE_API, _ADSBONE_HOSTS, f"/squawk/{squawk}",
            fetcher=fetcher,
        )
        if err is not None:
            return err
        found.extend(aircraft)
    return _success(
        "adsb.one", None, aircraft=found[:count], count=len(found[:count])
    )


def sigint_adsb_cross_source_compare(
    hex_code: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Compara a mesma aeronave em adsb.one, adsb.fi e adsb.lol."""
    code = _validate_hex(hex_code)
    sources = [
        ("adsb.one", _ADSBONE_API, _ADSBONE_HOSTS),
        ("adsb.fi", _ADSBFI_API, _ADSBFI_HOSTS),
        ("adsb.lol", _ADSBLOL_API, _ADSBLOL_HOSTS),
    ]
    by_source: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for name, base, hosts in sources:
        aircraft, err, _ = _adsb_fetch_list(
            name, base, hosts, f"/hex/{code}", fetcher=fetcher
        )
        if err is not None:
            errors[name] = err.get("error", "erro desconhecido")
            by_source[name] = None
        elif aircraft:
            by_source[name] = aircraft[0]
        else:
            by_source[name] = None
    positions = [
        (name, item["latitude"], item["longitude"], item["altitude_ft"])
        for name, item in by_source.items()
        if item is not None
        and item.get("latitude") is not None
        and item.get("longitude") is not None
    ]
    divergences: list[str] = []
    if len(positions) >= 2:
        lats = [p[1] for p in positions]
        lons = [p[2] for p in positions]
        alts = [p[3] for p in positions if p[3] is not None]
        if max(lats) - min(lats) > 0.01 or max(lons) - min(lons) > 0.01:
            divergences.append(
                f"posição diverge entre fontes (lat {min(lats):.4f}..{max(lats):.4f}, "
                f"lon {min(lons):.4f}..{max(lons):.4f})"
            )
        if alts and max(alts) - min(alts) > 500:
            divergences.append(
                f"altitude diverge entre fontes ({min(alts)}..{max(alts)} ft)"
            )
        seen_values = [
            item["seen_s"] for item in by_source.values()
            if item is not None and item.get("seen_s") is not None
        ]
        if seen_values and max(seen_values) - min(seen_values) > 60:
            divergences.append(
                f"idade do dado diverge entre fontes ({min(seen_values)}..{max(seen_values)} s)"
            )
    return _success(
        "adsb.one", None, hex=code, by_source=by_source,
        sources_with_data=[name for name, item in by_source.items() if item],
        divergences=divergences, errors=errors,
    )


# ---------------------------------------------------------------------------
# ADS-B offline — parse, decodificação e análise de trilhas


def sigint_adsb_track_parse(data: str | dict[str, Any]) -> dict[str, Any]:
    """Normaliza um ``aircraft.json`` (readsb/tar1090) em lista de aeronaves."""
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON inválido: {exc}") from exc
    elif isinstance(data, dict):
        parsed = data
    else:
        raise ValidationError("o dado precisa ser texto JSON ou dicionário")
    raw = parsed.get("ac") if isinstance(parsed, dict) else None
    if raw is None:
        raise ValidationError("o JSON precisa ter a chave 'ac' (lista de aeronaves)")
    aircraft = [
        _norm_adsb_aircraft(item) for item in _as_list(raw)
        if isinstance(item, dict)
    ]
    return _success(
        "adsb.one", None, aircraft=aircraft, count=len(aircraft),
        now=parsed.get("now") if isinstance(parsed, dict) else None,
    )


_SQUAWK_TABLE = {
    "7500": ("Interferência ilícita (sequestro)", True),
    "7600": ("Falha de comunicação (rádio)", True),
    "7700": ("Emergência geral", True),
    "1200": ("VFR (voo visual)", False),
    "1201": ("VFR", False),
    "1202": ("VFR (planador)", False),
    "2000": ("IFR (sem atribuição ATC)", False),
    "7000": ("VFR (Europa)", False),
    "0021": ("VFR (Alemanha)", False),
    "0022": ("VFR (Alemanha)", False),
    "0033": ("VFR (Alemanha)", False),
    "0041": ("VFR (Alemanha)", False),
    "0042": ("VFR (Alemanha)", False),
    "0043": ("VFR (Alemanha)", False),
    "0044": ("VFR (Alemanha)", False),
    "0045": ("VFR (Alemanha)", False),
    "0046": ("VFR (Alemanha)", False),
    "0047": ("VFR (Alemanha)", False),
    "0050": ("VFR (Alemanha)", False),
    "0051": ("VFR (Alemanha)", False),
    "0052": ("VFR (Alemanha)", False),
    "0053": ("VFR (Alemanha)", False),
    "0054": ("VFR (Alemanha)", False),
    "0055": ("VFR (Alemanha)", False),
    "0056": ("VFR (Alemanha)", False),
    "0057": ("VFR (Alemanha)", False),
    "0060": ("VFR (Alemanha)", False),
    "0061": ("VFR (Alemanha)", False),
    "0062": ("VFR (Alemanha)", False),
    "0063": ("VFR (Alemanha)", False),
    "0064": ("VFR (Alemanha)", False),
    "0065": ("VFR (Alemanha)", False),
    "0066": ("VFR (Alemanha)", False),
    "0067": ("VFR (Alemanha)", False),
    "0070": ("VFR (Alemanha)", False),
    "0071": ("VFR (Alemanha)", False),
    "0072": ("VFR (Alemanha)", False),
    "0073": ("VFR (Alemanha)", False),
    "0074": ("VFR (Alemanha)", False),
    "0075": ("VFR (Alemanha)", False),
    "0076": ("VFR (Alemanha)", False),
    ( "0077"): ("VFR (Alemanha)", False),
    "1000": ("IFR (sem atribuição, Europa)", False),
    "1001": ("IFR (sem atribuição, Europa)", False),
    "1002": ("IFR (sem atribuição, Europa)", False),
    "1003": ("IFR (sem atribuição, Europa)", False),
    "1004": ("IFR (sem atribuição, Europa)", False),
    "1005": ("IFR (sem atribuição, Europa)", False),
    "1006": ("IFR (sem atribuição, Europa)", False),
    "1007": ("IFR (sem atribuição, Europa)", False),
    "1010": ("IFR (sem atribuição, Europa)", False),
    "1011": ("IFR (sem atribuição, Europa)", False),
    "1012": ("IFR (sem atribuição, Europa)", False),
    "1013": ("IFR (sem atribuição, Europa)", False),
    "1014": ("IFR (sem atribuição, Europa)", False),
    "1015": ("IFR (sem atribuição, Europa)", False),
    "1016": ("IFR (sem atribuição, Europa)", False),
    "1017": ("IFR (sem atribuição, Europa)", False),
    "1020": ("IFR (sem atribuição, Europa)", False),
    "1021": ("IFR (sem atribuição, Europa)", False),
    "1022": ("IFR (sem atribuição, Europa)", False),
    "1023": ("IFR (sem atribuição, Europa)", False),
    "1024": ("IFR (sem atribuição, Europa)", False),
    "1025": ("IFR (sem atribuição, Europa)", False),
    "1026": ("IFR (sem atribuição, Europa)", False),
    "1027": ("IFR (sem atribuição, Europa)", False),
    "1030": ("IFR (sem atribuição, Europa)", False),
    "1031": ("IFR (sem atribuição, Europa)", False),
    "1032": ("IFR (sem atribuição, Europa)", False),
    "1033": ("IFR (sem atribuição, Europa)", False),
    "1034": ("IFR (sem atribuição, Europa)", False),
    "1035": ("IFR (sem atribuição, Europa)", False),
    "1036": ("IFR (sem atribuição, Europa)", False),
    "1037": ("IFR (sem atribuição, Europa)", False),
    "1040": ("IFR (sem atribuição, Europa)", False),
    "1041": ("IFR (sem atribuição, Europa)", False),
    "1042": ("IFR (sem atribuição, Europa)", False),
    "1043": ("IFR (sem atribuição, Europa)", False),
    "1044": ("IFR (sem atribuição, Europa)", False),
    "1045": ("IFR (sem atribuição, Europa)", False),
    "1046": ("IFR (sem atribuição, Europa)", False),
    "1047": ("IFR (sem atribuição, Europa)", False),
    "1050": ("IFR (sem atribuição, Europa)", False),
    "1051": ("IFR (sem atribuição, Europa)", False),
    "1052": ("IFR (sem atribuição, Europa)", False),
    "1053": ("IFR (sem atribuição, Europa)", False),
    "1054": ("IFR (sem atribuição, Europa)", False),
    "1055": ("IFR (sem atribuição, Europa)", False),
    "1056": ("IFR (sem atribuição, Europa)", False),
    "1057": ("IFR (sem atribuição, Europa)", False),
    "1060": ("IFR (sem atribuição, Europa)", False),
    "1061": ("IFR (sem atribuição, Europa)", False),
    "1062": ("IFR (sem atribuição, Europa)", False),
    "1063": ("IFR (sem atribuição, Europa)", False),
    "1064": ("IFR (sem atribuição, Europa)", False),
    "1065": ("IFR (sem atribuição, Europa)", False),
    "1066": ("IFR (sem atribuição, Europa)", False),
    "1067": ("IFR (sem atribuição, Europa)", False),
    "1070": ("IFR (sem atribuição, Europa)", False),
    "1071": ("IFR (sem atribuição, Europa)", False),
    "1072": ("IFR (sem atribuição, Europa)", False),
    "1073": ("IFR (sem atribuição, Europa)", False),
    "1074": ("IFR (sem atribuição, Europa)", False),
    "1075": ("IFR (sem atribuição, Europa)", False),
    "1076": ("IFR (sem atribuição, Europa)", False),
    "1077": ("IFR (sem atribuição, Europa)", False),
    "1100": ("IFR (sem atribuição, Europa)", False),
    "1101": ("IFR (sem atribuição, Europa)", False),
    "1102": ("IFR (sem atribuição, Europa)", False),
    "1103": ("IFR (sem atribuição, Europa)", False),
    "1104": ("IFR (sem atribuição, Europa)", False),
    "1105": ("IFR (sem atribuição, Europa)", False),
    "1106": ("IFR (sem atribuição, Europa)", False),
    ( "1107"): ("IFR (sem atribuição, Europa)", False),
    "1110": ("IFR (sem atribuição, Europa)", False),
    "1111": ("IFR (sem atribuição, Europa)", False),
    "1112": ("IFR (sem atribuição, Europa)", False),
    "1113": ("IFR (sem atribuição, Europa)", False),
    "1114": ("IFR (sem atribuição, Europa)", False),
    "1115": ("IFR (sem atribuição, Europa)", False),
    "1116": ("IFR (sem atribuição, Europa)", False),
    "1117": ("IFR (sem atribuição, Europa)", False),
    "1120": ("IFR (sem atribuição, Europa)", False),
    "1121": ("IFR (sem atribuição, Europa)", False),
    "1122": ("IFR (sem atribuição, Europa)", False),
    "1123": ("IFR (sem atribuição, Europa)", False),
    "1124": ("IFR (sem atribuição, Europa)", False),
    "1125": ("IFR (sem atribuição, Europa)", False),
    "1126": ("IFR (sem atribuição, Europa)", False),
    "1127": ("IFR (sem atribuição, Europa)", False),
    "1130": ("IFR (sem atribuição, Europa)", False),
    "1131": ("IFR (sem atribuição, Europa)", False),
    "1132": ("IFR (sem atribuição, Europa)", False),
    "1133": ("IFR (sem atribuição, Europa)", False),
    "1134": ("IFR (sem atribuição, Europa)", False),
    "1135": ("IFR (sem atribuição, Europa)", False),
    "1136": ("IFR (sem atribuição, Europa)", False),
    "1137": ("IFR (sem atribuição, Europa)", False),
    "1140": ("IFR (sem atribuição, Europa)", False),
    "1141": ("IFR (sem atribuição, Europa)", False),
    "1142": ("IFR (sem atribuição, Europa)", False),
    "1143": ("IFR (sem atribuição, Europa)", False),
    "1144": ("IFR (sem atribuição, Europa)", False),
    "1145": ("IFR (sem atribuição, Europa)", False),
    "1146": ("IFR (sem atribuição, Europa)", False),
    "1147": ("IFR (sem atribuição, Europa)", False),
    "1150": ("IFR (sem atribuição, Europa)", False),
    "1151": ("IFR (sem atribuição, Europa)", False),
    "1152": ("IFR (sem atribuição, Europa)", False),
    "1153": ("IFR (sem atribuição, Europa)", False),
    "1154": ("IFR (sem atribuição, Europa)", False),
    "1155": ("IFR (sem atribuição, Europa)", False),
    "1156": ("IFR (sem atribuição, Europa)", False),
    "1157": ("IFR (sem atribuição, Europa)", False),
    "1160": ("IFR (sem atribuição, Europa)", False),
    "1161": ("IFR (sem atribuição, Europa)", False),
    "1162": ("IFR (sem atribuição, Europa)", False),
    "1163": ("IFR (sem atribuição, Europa)", False),
    "1164": ("IFR (sem atribuição, Europa)", False),
    "1165": ("IFR (sem atribuição, Europa)", False),
    "1166": ("IFR (sem atribuição, Europa)", False),
    "1167": ("IFR (sem atribuição, Europa)", False),
    "1170": ("IFR (sem atribuição, Europa)", False),
    "1171": ("IFR (sem atribuição, Europa)", False),
    "1172": ("IFR (sem atribuição, Europa)", False),
    "1173": ("IFR (sem atribuição, Europa)", False),
    "1174": ("IFR (sem atribuição, Europa)", False),
    "1175": ("IFR (sem atribuição, Europa)", False),
    "1176": ("IFR (sem atribuição, Europa)", False),
    "1177": ("IFR (sem atribuição, Europa)", False),
    "1200": ("VFR (voo visual)", False),
}


def sigint_adsb_squawk_decode(squawk: str) -> dict[str, Any]:
    """Decodifica o significado de um squawk (emergência, VFR, IFR, mil)."""
    text = _require_text(squawk, "squawk")
    if not re.match(r"^[0-7]{4}$", text):
        raise ValidationError(f"squawk inválido: {squawk!r} (esperado 4 dígitos octais)")
    entry = _SQUAWK_TABLE.get(text)
    if entry is not None:
        meaning, emergency = entry
        return _success(
            "adsb.one", None, squawk=text, meaning=meaning,
            emergency=emergency, known=True,
        )
    if text.startswith("7"):
        return _success(
            "adsb.one", None, squawk=text,
            meaning="Código discreto atribuído pelo ATC (série 7xxx)",
            emergency=False, known=False,
        )
    return _success(
        "adsb.one", None, squawk=text,
        meaning="Código discreto atribuído pelo ATC",
        emergency=False, known=False,
    )


def sigint_adsb_callsign_parse(callsign: str) -> dict[str, Any]:
    """Extrai prefixo da companhia e número do voo do callsign."""
    text = _require_text(callsign, "callsign").upper()
    if not re.match(r"^[A-Z0-9]{3,8}$", text):
        raise ValidationError(f"callsign inválido: {callsign!r}")
    match = re.match(r"^([A-Z]{2,3})(\d{1,4})([A-Z]?)$", text)
    if not match:
        return _success(
            "adsb.one", None, callsign=text, airline_prefix=None,
            flight_number=None,
            note="callsign fora do padrão companhia+número (pode ser matrícula ou genérico)",
        )
    return _success(
        "adsb.one", None, callsign=text,
        airline_prefix=match.group(1),
        flight_number=match.group(2) + (match.group(3) or ""),
    )


def sigint_adsb_emergency_scan(
    aircraft: list[dict[str, Any]],
) -> dict[str, Any]:
    """Varre uma lista de aeronaves e devolve só emergências, com severidade."""
    if not isinstance(aircraft, (list, tuple)):
        raise ValidationError("a lista de aeronaves precisa ser uma lista")
    emergencies: list[dict[str, Any]] = []
    for item in aircraft:
        if not isinstance(item, dict):
            continue
        squawk = str(item.get("squawk") or "")
        if squawk == "7500":
            severity = "crítica"
        elif squawk == "7700":
            severity = "alta"
        elif squawk == "7600":
            severity = "média"
        else:
            continue
        entry = dict(item)
        entry["emergency_severity"] = severity
        entry["emergency_meaning"] = {
            "7500": "Interferência ilícita (sequestro)",
            "7600": "Falha de comunicação (rádio)",
            "7700": "Emergência geral",
        }[squawk]
        emergencies.append(entry)
    return _success(
        "adsb.one", None, emergencies=emergencies, count=len(emergencies),
        scanned=len(aircraft),
    )


def _track_points(track: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normaliza uma trilha em pontos com altitude/velocidade/proa numéricos."""
    points: list[dict[str, Any]] = []
    for item in track:
        if not isinstance(item, dict):
            continue
        points.append(
            {
                "time": item.get("time") or item.get("ts"),
                "altitude_ft": _as_float(
                    item.get("altitude_ft") or item.get("alt_baro") or item.get("alt")
                ),
                "ground_speed_kt": _as_float(
                    item.get("ground_speed_kt") or item.get("gs") or item.get("speed")
                ),
                "track_deg": _as_float(
                    item.get("track_deg") or item.get("track") or item.get("heading")
                ),
                "latitude": _as_float(item.get("latitude") or item.get("lat")),
                "longitude": _as_float(item.get("longitude") or item.get("lon")),
            }
        )
    return points


def sigint_adsb_altitude_profile(track: list[dict[str, Any]]) -> dict[str, Any]:
    """Perfil de altitude de uma trilha (subida/descida, máx/mín, variação)."""
    if not isinstance(track, (list, tuple)):
        raise ValidationError("a trilha precisa ser uma lista")
    points = _track_points(track)
    altitudes = [p["altitude_ft"] for p in points if p["altitude_ft"] is not None]
    if len(altitudes) < 2:
        return _success(
            "adsb.one", None, points=len(points), max_ft=None,
            min_ft=None, variation_ft=None, phases=[],
            note="trilha precisa de ao menos 2 pontos com altitude",
        )
    phases: list[str] = []
    for prev, cur in zip(altitudes, altitudes[1:]):
        if cur - prev > 100:
            phases.append("subida")
        elif prev - cur > 100:
            phases.append("descida")
        else:
            phases.append("nivelado")
    return _success(
        "adsb.one",
        None,
        points=len(points),
        max_ft=max(altitudes),
        min_ft=min(altitudes),
        variation_ft=max(altitudes) - min(altitudes),
        first_ft=altitudes[0],
        last_ft=altitudes[-1],
        net_change_ft=altitudes[-1] - altitudes[0],
        phases=phases,
        climbing=sum(1 for p in phases if p == "subida"),
        descending=sum(1 for p in phases if p == "descida"),
        level=sum(1 for p in phases if p == "nivelado"),
    )


def sigint_adsb_speed_heading_summary(track: list[dict[str, Any]]) -> dict[str, Any]:
    """Resumo de velocidade e proa de uma trilha."""
    if not isinstance(track, (list, tuple)):
        raise ValidationError("a trilha precisa ser uma lista")
    points = _track_points(track)
    speeds = [p["ground_speed_kt"] for p in points if p["ground_speed_kt"] is not None]
    headings = [p["track_deg"] for p in points if p["track_deg"] is not None]
    if not speeds and not headings:
        return _success(
            "adsb.one", None, points=len(points), mean_speed_kt=None,
            max_speed_kt=None, mean_heading_deg=None,
            note="trilha sem velocidade nem proa",
        )
    mean_heading = None
    if headings:
        sin_sum = sum(math.sin(math.radians(h)) for h in headings)
        cos_sum = sum(math.cos(math.radians(h)) for h in headings)
        mean_heading = round(math.degrees(math.atan2(sin_sum, cos_sum)) % 360, 1)
    return _success(
        "adsb.one",
        None,
        points=len(points),
        mean_speed_kt=round(sum(speeds) / len(speeds), 1) if speeds else None,
        max_speed_kt=max(speeds) if speeds else None,
        min_speed_kt=min(speeds) if speeds else None,
        mean_heading_deg=mean_heading,
        heading_min_deg=min(headings) if headings else None,
        heading_max_deg=max(headings) if headings else None,
    )


def sigint_adsb_nearest_aircraft(
    lat: float,
    lon: float,
    aircraft: list[dict[str, Any]],
) -> dict[str, Any]:
    """Aeronave mais próxima de um ponto numa lista ao vivo."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    if not isinstance(aircraft, (list, tuple)):
        raise ValidationError("a lista de aeronaves precisa ser uma lista")
    best: dict[str, Any] | None = None
    best_dist: float | None = None
    for item in aircraft:
        if not isinstance(item, dict):
            continue
        alat = _as_float(item.get("latitude") or item.get("lat"))
        alon = _as_float(item.get("longitude") or item.get("lon"))
        if alat is None or alon is None:
            continue
        dist = _haversine_km(latitude, longitude, alat, alon)
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best = dict(item)
    if best is None:
        return _success(
            "adsb.one", None, found=False, latitude=latitude,
            longitude=longitude,
        )
    best["distance_km"] = round(best_dist, 2)
    return _success(
        "adsb.one", None, found=True, latitude=latitude,
        longitude=longitude, aircraft=best, distance_km=round(best_dist, 2),
    )


_HEX_COUNTRY_BLOCKS = [
    ("000000", "00FFFF", "África do Sul (região sul)"),
    ("008000", "00FFFF", "África do Sul"),
    ("010000", "017FFF", "Nigéria"),
    ("020000", "027FFF", "Zimbábue"),
    ("038000", "03FFFF", "Quênia"),
    ("040000", "047FFF", "Etiópia"),
    ("048000", "04FFFF", "Egito"),
    ("050000", "057FFF", "Marrocos"),
    ("058000", "05FFFF", "Argélia"),
    ("060000", "067FFF", "Tunísia"),
    ("068000", "06FFFF", "Líbia"),
    ("070000", "077FFF", "Sudão"),
    ("078000", "07FFFF", "Gana"),
    ("080000", "087FFF", "Costa do Marfim"),
    ("088000", "08FFFF", "Senegal"),
    ("090000", "097FFF", "Mali"),
    ("098000", "09FFFF", "Níger"),
    ("0A0000", "0AFFFF", "Chade"),
    ("0B0000", "0BFFFF", "Camarões"),
    ("0C0000", "0CFFFF", "República Centro-Africana"),
    ("0D0000", "0DFFFF", "Gabão"),
    ("0E0000", "0EFFFF", "República do Congo"),
    ("0F0000", "0FFFFF", "Rep. Dem. do Congo"),
    ("100000", "17FFFF", "Rússia"),
    ("180000", "1FFFFF", "Rússia"),
    ("200000", "27FFFF", "Estados Unidos"),
    ("280000", "2FFFFF", "Estados Unidos"),
    ("300000", "37FFFF", "Canadá"),
    ("380000", "3FFFFF", "México"),
    ("400000", "43FFFF", "Reino Unido"),
    ("440000", "47FFFF", "Alemanha"),
    ("480000", "4BFFFF", "França"),
    ("4C0000", "4FFFFF", "Itália"),
    ("500000", "53FFFF", "Espanha"),
    ("540000", "57FFFF", "Portugal"),
    ("580000", "5BFFFF", "Suíça"),
    ("5C0000", "5FFFFF", "Países Baixos"),
    ("600000", "63FFFF", "Bélgica"),
    ("640000", "67FFFF", "Áustria"),
    ("680000", "6BFFFF", "Suécia"),
    ("6C0000", "6FFFFF", "Noruega"),
    ("700000", "73FFFF", "Dinamarca"),
    ("740000", "77FFFF", "Finlândia"),
    ("780000", "7BFFFF", "Polônia"),
    ("7C0000", "7FFFFF", "Chéquia"),
    ("800000", "83FFFF", "Hungria"),
    ("840000", "87FFFF", "Grécia"),
    ("880000", "8BFFFF", "Turquia"),
    ("8C0000", "8FFFFF", "Irlanda"),
    ("900000", "93FFFF", "Islândia"),
    ("940000", "97FFFF", "Luxemburgo"),
    ("980000", "9BFFFF", "Malta"),
    ("9C0000", "9FFFFF", "Chipre"),
    ("A00000", "A3FFFF", "Austrália"),
    ("A40000", "A7FFFF", "Nova Zelândia"),
    ("A80000", "ABFFFF", "Japão"),
    ("AC0000", "AFFFFF", "China"),
    ("B00000", "B3FFFF", "Índia"),
    ("B40000", "B7FFFF", "Paquistão"),
    ("B80000", "BBFFFF", "Coreia do Sul"),
    ("BC0000", "BFFFFF", "Taiwan"),
    ("C00000", "C3FFFF", "Argentina"),
    ("C40000", "C7FFFF", "Brasil"),
    ("C80000", "CBFFFF", "Chile"),
    ("CC0000", "CFFFFF", "Colômbia"),
    ("D00000", "D3FFFF", "Peru"),
    ("D40000", "D7FFFF", "Venezuela"),
    ("D80000", "DBFFFF", "Equador"),
    ("DC0000", "DFFFFF", "Bolívia"),
    ("E00000", "E3FFFF", "Uruguai"),
    ("E40000", "E7FFFF", "Paraguai"),
    ("E80000", "EBFFFF", "Cuba"),
    ("EC0000", "EFFFFF", "República Dominicana"),
    ("F00000", "F3FFFF", "Indonésia"),
    ("F40000", "F7FFFF", "Malásia"),
    ("F80000", "FBFFFF", "Singapura"),
    ("FC0000", "FFFFFF", "Tailândia"),
]


def sigint_adsb_hex_country_decode(hex_code: str) -> dict[str, Any]:
    """País do bloco de alocação do endereço ICAO 24 bits."""
    code = _validate_hex(hex_code)
    value = int(code, 16)
    for low, high, country in _HEX_COUNTRY_BLOCKS:
        if int(low, 16) <= value <= int(high, 16):
            return _success(
                "adsb.one", None, hex=code, country=country,
                block=f"{low}-{high}", found=True,
            )
    return _success(
        "adsb.one", None, hex=code, found=False,
        reason="hex fora dos blocos curados de alocação ICAO",
    )


def sigint_adsb_military_flag_signals(aircraft: dict[str, Any]) -> dict[str, Any]:
    """Sinais de aeronave militar/privada (flags mil, PIA, LADD, tipo, callsign)."""
    if not isinstance(aircraft, dict):
        raise ValidationError("a aeronave precisa ser um dicionário")
    signals: list[str] = []
    if aircraft.get("mil"):
        signals.append("flag mil (militar)")
    if aircraft.get("pia"):
        signals.append("PIA (endereço ICAO privado)")
    if aircraft.get("ladd"):
        signals.append("LADD (lista de bloqueio de dados)")
    callsign = str(aircraft.get("flight") or aircraft.get("callsign") or "").strip()
    if re.match(r"^(RCH|CNV|GRZLY|DUKE|SPAR|REACH|SAM|AF1|AF2)", callsign):
        signals.append(f"callsign militar típico ({callsign})")
    type_code = str(aircraft.get("t") or aircraft.get("type_code") or "").upper()
    if type_code in ("C17", "C130", "C5M", "KC10", "KC135", "A400", "B52", "F16", "F15", "F35", "F22", "E3TF", "P8", "E2C"):
        signals.append(f"tipo militar conhecido ({type_code})")
    return _success(
        "adsb.one",
        None,
        hex=str(aircraft.get("hex") or ""),
        callsign=callsign or None,
        military=bool(aircraft.get("mil")),
        pia=bool(aircraft.get("pia")),
        ladd=bool(aircraft.get("ladd")),
        signals=signals,
        likely_military=bool(signals),
    )


_AIRCRAFT_TYPES = {
    "A19N": ("jato narrow-body", "Airbus A319neo"),
    "A20N": ("jato narrow-body", "Airbus A320neo"),
    "A21N": ("jato narrow-body", "Airbus A321neo"),
    "A318": ("jato narrow-body", "Airbus A318"),
    "A319": ("jato narrow-body", "Airbus A319"),
    "A320": ("jato narrow-body", "Airbus A320"),
    "A321": ("jato narrow-body", "Airbus A321"),
    "A332": ("jato wide-body", "Airbus A330-200"),
    "A333": ("jato wide-body", "Airbus A330-300"),
    "A343": ("jato wide-body", "Airbus A340-300"),
    "A346": ("jato wide-body", "Airbus A340-600"),
    "A359": ("jato wide-body", "Airbus A350-900"),
    "A35K": ("jato wide-body", "Airbus A350-1000"),
    "A388": ("jato wide-body", "Airbus A380-800"),
    "B733": ("jato narrow-body", "Boeing 737-300"),
    "B734": ("jato narrow-body", "Boeing 737-400"),
    "B735": ("jato narrow-body", "Boeing 737-500"),
    "B736": ("jato narrow-body", "Boeing 737-600"),
    "B737": ("jato narrow-body", "Boeing 737-700"),
    "B738": ("jato narrow-body", "Boeing 737-800"),
    "B739": ("jato narrow-body", "Boeing 737-900"),
    "B38M": ("jato narrow-body", "Boeing 737 MAX 8"),
    "B39M": ("jato narrow-body", "Boeing 737 MAX 9"),
    "B744": ("jato wide-body", "Boeing 747-400"),
    "B748": ("jato wide-body", "Boeing 747-8"),
    "B752": ("jato narrow-body", "Boeing 757-200"),
    "B763": ("jato wide-body", "Boeing 767-300"),
    "B772": ("jato wide-body", "Boeing 777-200"),
    "B77W": ("jato wide-body", "Boeing 777-300ER"),
    "B788": ("jato wide-body", "Boeing 787-8"),
    "B789": ("jato wide-body", "Boeing 787-9"),
    "B78X": ("jato wide-body", "Boeing 787-10"),
    "E75L": ("jato regional", "Embraer E175"),
    "E190": ("jato regional", "Embraer E190"),
    "E195": ("jato regional", "Embraer E195"),
    "E290": ("jato regional", "Embraer E190-E2"),
    "E295": ("jato regional", "Embraer E195-E2"),
    "CRJ2": ("jato regional", "Bombardier CRJ200"),
    "CRJ7": ("jato regional", "Bombardier CRJ700"),
    "CRJ9": ("jato regional", "Bombardier CRJ900"),
    "AT72": ("turboélice regional", "ATR 72"),
    "AT43": ("turboélice regional", "ATR 42"),
    "DH8D": ("turboélice regional", "De Havilland Dash 8 Q400"),
    "C172": ("monomotor a pistão", "Cessna 172 Skyhawk"),
    "C182": ("monomotor a pistão", "Cessna 182 Skylane"),
    "C208": ("turboélice utilitário", "Cessna 208 Caravan"),
    "PA28": ("monomotor a pistão", "Piper PA-28"),
    "SR22": ("monomotor a pistão", "Cirrus SR22"),
    "BE20": ("turboélice executivo", "Beechcraft King Air 200"),
    "C56X": ("jato executivo", "Cessna Citation Excel"),
    "C680": ("jato executivo", "Cessna Citation Sovereign"),
    "GL5T": ("jato executivo", "Bombardier Global 5000"),
    "GLEX": ("jato executivo", "Bombardier Global Express"),
    "F2TH": ("jato executivo", "Dassault Falcon 2000"),
    "F900": ("jato executivo", "Dassault Falcon 900"),
    "H25B": ("jato executivo", "Hawker 800"),
    "LJ45": ("jato executivo", "Learjet 45"),
    "PC12": ("turboélice utilitário", "Pilatus PC-12"),
    "A400": ("transporte militar", "Airbus A400M Atlas"),
    "C17": ("transporte militar", "Boeing C-17 Globemaster III"),
    "C130": ("transporte militar", "Lockheed C-130 Hercules"),
    "C5M": ("transporte militar", "Lockheed C-5M Super Galaxy"),
    "KC10": ("reabastecedor militar", "McDonnell Douglas KC-10 Extender"),
    "KC135": ("reabastecedor militar", "Boeing KC-135 Stratotanker"),
    "B52": ("bombardeiro", "Boeing B-52 Stratofortress"),
    "F16": ("caça", "General Dynamics F-16 Fighting Falcon"),
    "F15": ("caça", "McDonnell Douglas F-15 Eagle"),
    "F35": ("caça", "Lockheed Martin F-35 Lightning II"),
    "F22": ("caça", "Lockheed Martin F-22 Raptor"),
    "E3TF": ("AWACS", "Boeing E-3 Sentry"),
    "P8": ("patrulha marítima", "Boeing P-8 Poseidon"),
    "A10": ("ataque", "Fairchild A-10 Thunderbolt II"),
    "B1": ("bombardeiro", "Rockwell B-1 Lancer"),
    "B2": ("bombardeiro", "Northrop B-2 Spirit"),
    "E2C": ("AWACS naval", "Grumman E-2 Hawkeye"),
    "SH60": ("helicóptero", "Sikorsky SH-60 Seahawk"),
    "UH60": ("helicóptero", "Sikorsky UH-60 Black Hawk"),
    "CH47": ("helicóptero", "Boeing CH-47 Chinook"),
    "H64": ("helicóptero de ataque", "Boeing AH-64 Apache"),
    "B412": ("helicóptero", "Bell 412"),
    "EC35": ("helicóptero", "Airbus H135"),
    "AS50": ("helicóptero", "Airbus AS350 Écureuil"),
    "GLID": ("planador", "Planador"),
    "BALL": ("balão", "Balão"),
    "UAV": ("drone", "Aeronave não tripulada"),
}


def sigint_adsb_aircraft_type_decode(type_code: str) -> dict[str, Any]:
    """Categoria da aeronave pelo código de tipo ICAO (ex.: E75L → jato regional)."""
    code = _require_text(type_code, "código de tipo").upper()
    if not re.match(r"^[A-Z0-9]{2,4}$", code):
        raise ValidationError(f"código de tipo inválido: {type_code!r}")
    entry = _AIRCRAFT_TYPES.get(code)
    if entry is None:
        return _success(
            "adsb.one", None, found=False, type_code=code,
            reason="código de tipo fora da tabela curada",
        )
    return _success(
        "adsb.one", None, found=True, type_code=code,
        category=entry[0], description=entry[1],
    )


# ---------------------------------------------------------------------------
# ACARS / VDLM2 / HFDL — Airframes


_ACARS_LABELS = {
    # Labels documentados no padrão ARINC 618 / uso comum das companhias.
    # Labels fora desta tabela são reservados ou específicos da companhia
    # e devolvem known=False em sigint_acars_label_decode.
    "00": "Emergência / urgência",
    "01": "Horário de saída do gate (OOOI — Out)",
    "02": "Horário de chegada no gate (OOOI — In)",
    "03": "Horário de pouso (OOOI — On)",
    "04": "Horário de saída do solo (OOOI — Off)",
    "0A": "Relatório de posição",
    "5U": "Solicitação de dados meteorológicos",
    "H1": "Transferência de mensagens",
    "Q0": "Teste de link",
    "SA": "Aviso de mídia / mensagem de companhia",
    "SQ": "Squawk / transponder",
    "W1": "Relatório meteorológico",
    "M1": "Mensagem de manutenção",
}


def _norm_airframes_message(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma mensagem Airframes (ACARS/VDLM2/HFDL)."""
    return {
        "id": item.get("id"),
        "timestamp": item.get("timestamp") or item.get("time"),
        "icao": str(item.get("icao") or "").lower() or None,
        "tail": item.get("tail"),
        "flight": item.get("flight"),
        "label": item.get("label"),
        "message_text": item.get("text") or item.get("message"),
        "freq_mhz": _as_float(item.get("freq") or item.get("frequency")),
        "station": item.get("station_id") or item.get("station"),
        "mode": item.get("mode") or item.get("type"),
        "latitude": _as_float(item.get("lat")),
        "longitude": _as_float(item.get("lon")),
        "altitude_ft": _as_int(item.get("alt") or item.get("altitude")),
        "ground_speed_kt": _as_float(item.get("gs") or item.get("speed")),
        "squawk": item.get("squawk"),
    }


def _airframes_search(
    source: str,
    endpoint: str,
    *,
    query: dict[str, str] | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """GET num endpoint Airframes; devolve (mensagens, erro)."""
    url = f"{_AIRFRAMES_API}{endpoint}"
    if query:
        url = f"{url}?{urlencode(query)}"
    data, err = _fetch_json(source, url, _AIRFRAMES_HOSTS, fetcher=fetcher)
    if err is not None:
        return [], err
    if isinstance(data, dict) and isinstance(data.get("messages"), list):
        raw = data["messages"]
    else:
        raw = _as_list(data)
    return [
        _norm_airframes_message(item) for item in raw
        if isinstance(item, dict)
    ], None


def sigint_acars_message_search(
    query: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mensagens ACARS recentes (Airframes), com busca opcional por texto."""
    count = _validate_limit(limit, "limit", 500, 50)
    messages, err = _airframes_search(
        "airframes", "/acars/messages",
        query={"q": query} if query else None, fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "airframes", None, messages=messages[:count],
        count=len(messages[:count]), query=query,
    )


def sigint_acars_message_by_flight(
    flight: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mensagens ACARS de um voo (callsign) específico."""
    text = _require_text(flight, "voo").upper()
    if not re.match(r"^[A-Z0-9]{3,8}$", text):
        raise ValidationError(f"voo inválido: {flight!r}")
    count = _validate_limit(limit, "limit", 500, 50)
    messages, err = _airframes_search(
        "airframes", f"/acars/flight/{quote(text)}", fetcher=fetcher
    )
    if err is not None:
        return err
    return _success(
        "airframes", None, flight=text, messages=messages[:count],
        count=len(messages[:count]),
    )


def sigint_acars_label_decode(label: str) -> dict[str, Any]:
    """Significado de um label ACARS de 2 caracteres (ex.: 0A → posição)."""
    text = _require_text(label, "label").upper()
    if not re.match(r"^[A-Z0-9]{2}$", text):
        raise ValidationError(f"label inválido: {label!r} (esperado 2 caracteres)")
    meaning = _ACARS_LABELS.get(text)
    if meaning is None:
        return _success(
            "airframes", None, label=text, known=False,
            meaning="Label não catalogado (reservado ou específico da companhia)",
        )
    return _success(
        "airframes", None, label=text, known=True, meaning=meaning,
    )


def sigint_acars_position_extract(message_text: str) -> dict[str, Any]:
    """Extrai posição de um texto ACARS (formato N/S + E/W ou graus decimais)."""
    text = _require_text(message_text, "texto da mensagem")
    match = re.search(
        r"([NS])\s*(\d{1,2})[ .°]*(\d{1,2}(?:\.\d+)?)?\s*([EW])\s*(\d{1,3})[ .°]*(\d{1,2}(?:\.\d+)?)?",
        text,
    )
    if match:
        lat = float(match.group(2)) + (
            float(match.group(3)) / 60.0 if match.group(3) else 0.0
        )
        if match.group(1) == "S":
            lat = -lat
        lon = float(match.group(5)) + (
            float(match.group(6)) / 60.0 if match.group(6) else 0.0
        )
        if match.group(4) == "W":
            lon = -lon
        return _success(
            "airframes", None, found=True, latitude=round(lat, 5),
            longitude=round(lon, 5), format="DMS",
        )
    decimal = re.search(
        r"(-?\d{1,2}\.\d{1,6})[ ,/;]+(-?\d{1,3}\.\d{1,6})", text
    )
    if decimal:
        lat = float(decimal.group(1))
        lon = float(decimal.group(2))
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            return _success(
                "airframes", None, found=True, latitude=lat,
                longitude=lon, format="decimal",
            )
    return _success(
        "airframes", None, found=False,
        reason="nenhuma coordenada reconhecida no texto",
    )


def sigint_acars_aircraft_lookup(
    icao_hex: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Aeronave por ICAO 24 bits no Airframes (matrícula, tipo, operadora)."""
    code = _validate_hex(icao_hex)
    data, err = _fetch_json(
        "airframes", f"{_AIRFRAMES_API}/airframes/icao/{code}",
        _AIRFRAMES_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        aircraft = {
            "icao": str(data.get("icao") or code).lower(),
            "tail": data.get("tail") or data.get("registration"),
            "type_code": data.get("type") or data.get("aircraft_type"),
            "operator": data.get("operator"),
            "manufacturer": data.get("manufacturer"),
            "model": data.get("model"),
        }
        return _success("airframes", None, found=True, aircraft=aircraft)
    return _success("airframes", None, found=False, icao=code)


def sigint_acars_message_classify(message_text: str) -> dict[str, Any]:
    """Classifica o tipo de uma mensagem ACARS pelo texto e pelo label."""
    text = _require_text(message_text, "texto da mensagem")
    label = None
    label_match = re.match(r"^([A-Z0-9]{2})\s", text)
    if label_match:
        label = label_match.group(1)
    upper = text.upper()
    categories: list[str] = []
    if re.search(r"\b(OOOI|OUT|OFF|ON|IN)\b", upper):
        categories.append("oooi (tempos de voo)")
    if re.search(r"\b(POS|POSITION|LAT|LON|N\d+|S\d+)\b", upper):
        categories.append("posição")
    if re.search(r"\b(FUEL|FOB|QTY)\b", upper):
        categories.append("combustível")
    if re.search(r"\b(WX|METAR|TAF|WIND|TURB)\b", upper):
        categories.append("meteorologia")
    if re.search(r"\b(MAINT|FAULT|ECAM|EICAS)\b", upper):
        categories.append("manutenção")
    if re.search(r"\b(ATIS|CLEARANCE|ROUTE|FLT PLAN)\b", upper):
        categories.append("operacional/ATC")
    if re.search(r"\b(EMERGENCY|MAYDAY|PAN PAN|7700|7500|7600)\b", upper):
        categories.append("emergência")
    if not categories:
        categories.append("texto livre / não classificado")
    return _success(
        "airframes", None, label=label,
        label_meaning=_ACARS_LABELS.get(label) if label else None,
        categories=categories,
    )


def sigint_vdlm2_message_search(
    query: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mensagens VDL Modo 2 recentes (Airframes)."""
    count = _validate_limit(limit, "limit", 500, 50)
    messages, err = _airframes_search(
        "airframes", "/vdlm2/messages",
        query={"q": query} if query else None, fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "airframes", None, messages=messages[:count],
        count=len(messages[:count]), query=query,
    )


def sigint_hfdl_message_search(
    query: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Mensagens HFDL recentes (Airframes)."""
    count = _validate_limit(limit, "limit", 500, 50)
    messages, err = _airframes_search(
        "airframes", "/hfdl/messages",
        query={"q": query} if query else None, fetcher=fetcher,
    )
    if err is not None:
        return err
    return _success(
        "airframes", None, messages=messages[:count],
        count=len(messages[:count]), query=query,
    )


# ---------------------------------------------------------------------------
# AIS — navios (Open Waters, AIS Friends, Kystverket, CruiseMapper, Tradlinx)


def _norm_ais_vessel(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um navio AIS de vários esquemas para um formato comum."""
    pos = item.get("position") or {}
    if not isinstance(pos, dict):
        pos = {}
    return {
        "mmsi": str(item.get("mmsi") or item.get("MMSI") or ""),
        "name": item.get("name") or item.get("vessel_name") or item.get("shipname"),
        "imo": item.get("imo") or item.get("IMO"),
        "callsign": item.get("callsign") or item.get("call_sign"),
        "latitude": _as_float(
            item.get("latitude") or item.get("lat") or pos.get("lat")
        ),
        "longitude": _as_float(
            item.get("longitude") or item.get("lon") or pos.get("lon")
        ),
        "speed_kn": _as_float(
            item.get("speed") or item.get("sog") or item.get("speedOverGround")
        ),
        "course_deg": _as_float(
            item.get("course") or item.get("cog") or item.get("courseOverGround")
        ),
        "heading_deg": _as_float(item.get("heading")),
        "ship_type": item.get("ship_type") or item.get("shipType"),
        "destination": item.get("destination"),
        "eta": item.get("eta"),
        "timestamp": item.get("timestamp") or item.get("time") or item.get("lastUpdate"),
        "flag": item.get("flag") or item.get("country"),
        "length_m": _as_float(item.get("length")),
        "width_m": _as_float(item.get("width")),
        "draught_m": _as_float(item.get("draught") or item.get("draft")),
        "nav_status": item.get("nav_status") or item.get("navigationalStatus"),
    }


def sigint_ais_openwaters_vessels_in_area(
    bbox: tuple[float, float, float, float],
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Navios numa área (Open Waters AIS, GeoJSON, sem token)."""
    lat_min, lon_min, lat_max, lon_max = _validate_bbox(bbox)
    count = _validate_limit(limit, "limit", 1000, 100)
    url = (
        f"{_OPENWATERS_API}/vessels"
        f"?bbox={lat_min},{lon_min},{lat_max},{lon_max}"
    )
    data, err = _fetch_json(
        "openwaters", url, _OPENWATERS_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    features = data.get("features") if isinstance(data, dict) else None
    vessels: list[dict[str, Any]] = []
    for feature in _as_list(features):
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") or {}
        geometry = feature.get("geometry") or {}
        coords = geometry.get("coordinates") or []
        item = dict(props) if isinstance(props, dict) else {}
        if len(coords) >= 2:
            item.setdefault("longitude", coords[0])
            item.setdefault("latitude", coords[1])
        vessels.append(_norm_ais_vessel(item))
    return _success(
        "openwaters", None, vessels=vessels[:count],
        count=len(vessels[:count]), bbox=[lat_min, lon_min, lat_max, lon_max],
    )


def sigint_ais_openwaters_vessel_track(
    mmsi: str,
    days: int = 1,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Trilha de um navio por MMSI (Open Waters AIS, até 366 dias)."""
    code = _require_text(mmsi, "MMSI")
    if not re.match(r"^\d{9}$", code):
        raise ValidationError(f"MMSI inválido: {mmsi!r} (esperado 9 dígitos)")
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 366:
        raise ValidationError("days precisa ser um inteiro entre 1 e 366")
    data, err = _fetch_json(
        "openwaters",
        f"{_OPENWATERS_API}/vessels/{code}/track?days={days}",
        _OPENWATERS_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    points: list[dict[str, Any]] = []
    if isinstance(data, dict):
        raw = data.get("track") or data.get("points") or data.get("features")
    else:
        raw = data
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        if "geometry" in item:
            geometry = item.get("geometry") or {}
            coords = geometry.get("coordinates") or []
            props = item.get("properties") or {}
            point = dict(props) if isinstance(props, dict) else {}
            if len(coords) >= 2:
                point.setdefault("longitude", coords[0])
                point.setdefault("latitude", coords[1])
        else:
            point = item
        points.append(
            {
                "timestamp": point.get("timestamp") or point.get("time"),
                "latitude": _as_float(point.get("latitude") or point.get("lat")),
                "longitude": _as_float(point.get("longitude") or point.get("lon")),
                "speed_kn": _as_float(point.get("speed") or point.get("sog")),
                "course_deg": _as_float(point.get("course") or point.get("cog")),
            }
        )
    return _success(
        "openwaters", None, mmsi=code, days=days, points=points,
        count=len(points),
    )


def sigint_ais_friends_vessels_in_area(
    lat: float,
    lon: float,
    radius_km: float = 50.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Navios perto de um ponto (AIS Friends, página pública)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 2000.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    url = (
        f"{_AISFRIENDS_BASE}/vessels?"
        f"lat={latitude}&lon={longitude}&radius={radius}"
    )
    text, err = _fetch_text(
        "aisfriends", url, _AISFRIENDS_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    assert text is not None
    vessels: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        raw = data.get("vessels") or data.get("ships") or data.get("results")
    elif isinstance(data, list):
        raw = data
    else:
        raw = None
    if raw is not None:
        for item in _as_list(raw):
            if isinstance(item, dict):
                vessels.append(_norm_ais_vessel(item))
    else:
        rows = re.findall(
            r"<tr[^>]*>(.*?)</tr>", text, flags=re.IGNORECASE | re.DOTALL
        )
        for row in rows:
            cells = [
                _strip_html(cell)
                for cell in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, flags=re.IGNORECASE | re.DOTALL)
            ]
            if len(cells) >= 3 and re.match(r"^\d{9}$", cells[0]):
                vessels.append(
                    _norm_ais_vessel(
                        {
                            "mmsi": cells[0],
                            "name": cells[1] if len(cells) > 1 else None,
                            "ship_type": cells[2] if len(cells) > 2 else None,
                        }
                    )
                )
    return _success(
        "aisfriends", None, vessels=vessels[:count],
        count=len(vessels[:count]), latitude=latitude, longitude=longitude,
        radius_km=radius,
    )


def sigint_ais_kystverket_vessels_in_area(
    bbox: tuple[float, float, float, float],
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Navios numa área (Kystverket, GeoJSON, sem registro)."""
    lat_min, lon_min, lat_max, lon_max = _validate_bbox(bbox)
    count = _validate_limit(limit, "limit", 1000, 100)
    data, err = _fetch_json(
        "kystverket",
        f"{_KYSTVERKET_API}/geojson",
        _KYSTVERKET_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    features = data.get("features") if isinstance(data, dict) else None
    vessels: list[dict[str, Any]] = []
    for feature in _as_list(features):
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") or {}
        geometry = feature.get("geometry") or {}
        coords = geometry.get("coordinates") or []
        if len(coords) < 2:
            continue
        if not (lat_min <= coords[1] <= lat_max and lon_min <= coords[0] <= lon_max):
            continue
        item = dict(props) if isinstance(props, dict) else {}
        item.setdefault("longitude", coords[0])
        item.setdefault("latitude", coords[1])
        vessels.append(_norm_ais_vessel(item))
    return _success(
        "kystverket", None, vessels=vessels[:count],
        count=len(vessels[:count]), bbox=[lat_min, lon_min, lat_max, lon_max],
    )


_MMSI_MID_BLOCKS = [
    ("201", "219", "Albânia"),
    ("220", "229", "Dinamarca"),
    ("230", "239", "Finlândia"),
    ("240", "249", "Grécia"),
    ("250", "259", "Irlanda"),
    ("260", "269", "Noruega"),
    ("270", "279", "Portugal"),
    ("280", "289", "Espanha"),
    ("290", "299", "Suécia"),
    ("300", "309", "Reino Unido"),
    ("310", "319", "Bermuda"),
    ("320", "329", "Bélgica"),
    ("330", "339", "França"),
    ("340", "349", "Bulgária"),
    ("350", "359", "Itália"),
    ("360", "369", "Países Baixos"),
    ("370", "379", "Panamá"),
    ("380", "389", "Polônia"),
    ("390", "399", "Alemanha"),
    ("400", "409", "Romênia"),
    ("410", "419", "Rússia"),
    ("420", "429", "Turquia"),
    ("430", "439", "Ucrânia"),
    ("440", "449", "Suíça"),
    ("450", "459", "Áustria"),
    ("460", "469", "Hungria"),
    ("470", "479", "Eslováquia"),
    ("480", "489", "Chéquia"),
    ("490", "499", "Eslovênia"),
    ("500", "509", "Croácia"),
    ("510", "519", "Bósnia e Herzegovina"),
    ("520", "529", "Sérvia"),
    ("530", "539", "Montenegro"),
    ("540", "549", "Macedônia do Norte"),
    ("550", "559", "Malta"),
    ("560", "569", "Chipre"),
    ("570", "579", "Islândia"),
    ("580", "589", "Estônia"),
    ("590", "599", "Letônia"),
    ("600", "609", "Lituânia"),
    ("610", "619", "Bielorrússia"),
    ("620", "629", "Moldávia"),
    ("630", "639", "Geórgia"),
    ("640", "649", "Armênia"),
    ("650", "659", "Azerbaijão"),
    ("660", "669", "Cazaquistão"),
    ("670", "679", "Turcomenistão"),
    ("680", "689", "Uzbequistão"),
    ("690", "699", "Quirguistão"),
    ("700", "709", "Tajiquistão"),
    ("710", "719", "Afeganistão"),
    ("720", "729", "Paquistão"),
    ("730", "739", "Índia"),
    ("740", "749", "Bangladesh"),
    ("750", "759", "Sri Lanka"),
    ("760", "769", "Nepal"),
    ("770", "779", "Butão"),
    ("780", "789", "Mianmar"),
    ("790", "799", "Tailândia"),
    ("800", "809", "Laos"),
    ("810", "819", "Vietnã"),
    ("820", "829", "Camboja"),
    ("830", "839", "Malásia"),
    ("840", "849", "Singapura"),
    ("850", "859", "Brunei"),
    ("860", "869", "Indonésia"),
    ("870", "879", "Filipinas"),
    ("880", "889", "Taiwan"),
    ("890", "899", "China"),
    ("900", "909", "Coreia do Sul"),
    ("910", "919", "Japão"),
    ("920", "929", "Mongólia"),
    ("930", "939", "Coreia do Norte"),
    ("940", "949", "Hong Kong"),
    ("950", "959", "Macau"),
    ("960", "969", "Austrália"),
    ("970", "979", "Nova Zelândia"),
    ("980", "989", "Papua-Nova Guiné"),
    ("990", "999", "Fiji"),
]


def sigint_ais_mmsi_validate(mmsi: str) -> dict[str, Any]:
    """Valida um MMSI (9 dígitos) e indica a faixa MID de alocação."""
    text = _require_text(mmsi, "MMSI")
    if not re.match(r"^\d{9}$", text):
        return _success(
            "openwaters", None, mmsi=text, valid=False,
            reason="MMSI precisa ter 9 dígitos",
        )
    mid = int(text[:3])
    country = None
    for low, high, name in _MMSI_MID_BLOCKS:
        if int(low) <= mid <= int(high):
            country = name
            break
    return _success(
        "openwaters", None, mmsi=text, valid=True, mid=f"{mid:03d}",
        country=country,
    )


def sigint_ais_mmsi_country_decode(mmsi: str) -> dict[str, Any]:
    """País do MMSI pelo MID (3 primeiros dígitos)."""
    text = _require_text(mmsi, "MMSI")
    if not re.match(r"^\d{9}$", text):
        raise ValidationError(f"MMSI inválido: {mmsi!r} (esperado 9 dígitos)")
    mid = int(text[:3])
    for low, high, name in _MMSI_MID_BLOCKS:
        if int(low) <= mid <= int(high):
            return _success(
                "openwaters", None, mmsi=text, mid=f"{mid:03d}",
                country=name, found=True,
            )
    return _success(
        "openwaters", None, mmsi=text, mid=f"{mid:03d}",
        found=False, reason="MID fora da tabela curada de alocação",
    )


def sigint_ais_imo_validate(imo: str) -> dict[str, Any]:
    """Valida um número IMO de 7 dígitos (dígito verificador)."""
    text = _require_text(imo, "IMO").replace(" ", "")
    if not re.match(r"^\d{7}$", text):
        return _success(
            "openwaters", None, imo=text, valid=False,
            reason="IMO precisa ter 7 dígitos",
        )
    digits = [int(d) for d in text]
    total = sum(d * (7 - i) for i, d in enumerate(digits[:6]))
    check = total % 10
    valid = check == digits[6]
    return _success(
        "openwaters", None, imo=text, valid=valid,
        check_digit=digits[6], expected_check_digit=check,
    )


_AIS_SHIP_TYPES = {
    0: "Não disponível / reservado",
    20: "Wing in ground (WIG)",
    21: "WIG (categoria A)",
    22: "WIG (categoria B)",
    23: "WIG (categoria C)",
    24: "WIG (categoria D)",
    30: "Pesca",
    31: "Rebocador",
    32: "Rebocador (comprimento > 200 m ou boca > 25 m)",
    33: "Dragagem ou operações submarinas",
    34: "Mergulho",
    35: "Militar",
    36: "Veleiro",
    37: "Embarcação de recreio",
    38: "Reservado",
    39: "Reservado",
    40: "Alta velocidade (HSC)",
    41: "HSC (categoria A)",
    42: "HSC (categoria B)",
    43: "HSC (categoria C)",
    44: "HSC (categoria D)",
    50: "Piloto",
    51: "Busca e salvamento",
    52: "Rebocador",
    53: "Portuário",
    54: "Anti-poluição",
    55: "Quebra-gelo",
    56: "Outros",
    57: "Outros",
    58: "Médico",
    59: "Não combatente (acordo de Genebra)",
    60: "Passageiros",
    61: "Passageiros (categoria A)",
    62: "Passageiros (categoria B)",
    63: "Passageiros (categoria C)",
    64: "Passageiros (categoria D)",
    70: "Carga",
    71: "Carga (categoria A)",
    72: "Carga (categoria B)",
    73: "Carga (categoria C)",
    74: "Carga (categoria D)",
    80: "Tanque",
    81: "Tanque (categoria A)",
    82: "Tanque (categoria B)",
    83: "Tanque (categoria C)",
    84: "Tanque (categoria D)",
    90: "Outros",
    91: "Outros (categoria A)",
    92: "Outros (categoria B)",
    93: "Outros (categoria C)",
    94: "Outros (categoria D)",
}


def sigint_ais_vessel_type_decode(ship_type: int) -> dict[str, Any]:
    """Tipo de navio AIS pelo código numérico (0–99)."""
    if isinstance(ship_type, bool) or not isinstance(ship_type, int):
        raise ValidationError(f"tipo de navio inválido: {ship_type!r}")
    if not 0 <= ship_type <= 99:
        raise ValidationError(f"tipo de navio fora do intervalo 0–99: {ship_type}")
    meaning = _AIS_SHIP_TYPES.get(ship_type)
    if meaning is None:
        category = {
            1: "Reservado (1–19)",
            2: "WIG (20–29)",
            3: "Especial (30–39)",
            4: "Alta velocidade (40–49)",
            5: "Especial (50–59)",
            6: "Passageiros (60–69)",
            7: "Carga (70–79)",
            8: "Tanque (80–89)",
            9: "Outros (90–99)",
        }[ship_type // 10]
        return _success(
            "openwaters", None, ship_type=ship_type, found=False,
            category=category,
            reason="código exato fora da tabela; categoria inferida pela dezena",
        )
    return _success(
        "openwaters", None, ship_type=ship_type, found=True,
        meaning=meaning,
    )


def sigint_ais_cruise_vessel_search(
    query: str,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de navio de cruzeiro por nome (CruiseMapper, página pública)."""
    text = _require_text(query, "busca")
    count = _validate_limit(limit, "limit", 100, 20)
    url = f"{_CRUISEMAPPER_BASE}/ships/?q={quote(text)}"
    page, err = _fetch_text(
        "cruisemapper", url, _CRUISEMAPPER_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    vessels: list[dict[str, Any]] = []
    for match in re.finditer(
        r'<a[^>]+href="(/ships/[^"]+)"[^>]*>(.*?)</a>',
        page,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        name = _strip_html(match.group(2))
        if name:
            vessels.append(
                {"name": name, "url": f"{_CRUISEMAPPER_BASE}{match.group(1)}"}
            )
        if len(vessels) >= count:
            break
    return _success(
        "cruisemapper", None, query=text, vessels=vessels,
        count=len(vessels),
    )


def sigint_ais_tradlinx_vessel_lookup(
    query: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Navio por nome/MMSI/IMO no Tradlinx (página pública, sem conta)."""
    text = _require_text(query, "busca")
    url = f"{_TRADLINX_BASE}/search?query={quote(text)}"
    page, err = _fetch_text(
        "tradlinx", url, _TRADLINX_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    vessels: list[dict[str, Any]] = []
    for match in re.finditer(
        r'<a[^>]+href="(/vessel/[^"]+)"[^>]*>(.*?)</a>',
        page,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        name = _strip_html(match.group(2))
        if name:
            vessels.append(
                {"name": name, "url": f"{_TRADLINX_BASE}{match.group(1)}"}
            )
    mmsi_match = re.search(r"\b(\d{9})\b", page)
    imo_match = re.search(r"\bIMO\s*(\d{7})\b", page, flags=re.IGNORECASE)
    return _success(
        "tradlinx", None, query=text, vessels=vessels,
        count=len(vessels),
        mmsi=mmsi_match.group(1) if mmsi_match else None,
        imo=imo_match.group(1) if imo_match else None,
    )


def sigint_ais_track_parse(data: str | dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma trilha AIS (GeoJSON ou lista) em pontos e resumo."""
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON inválido: {exc}") from exc
    elif isinstance(data, dict):
        parsed = data
    else:
        raise ValidationError("o dado precisa ser texto JSON ou dicionário")
    points: list[dict[str, Any]] = []
    if isinstance(parsed, dict) and "features" in parsed:
        for feature in _as_list(parsed.get("features")):
            if not isinstance(feature, dict):
                continue
            props = feature.get("properties") or {}
            geometry = feature.get("geometry") or {}
            coords = geometry.get("coordinates") or []
            if len(coords) < 2:
                continue
            point = dict(props) if isinstance(props, dict) else {}
            point.setdefault("longitude", coords[0])
            point.setdefault("latitude", coords[1])
            points.append(
                {
                    "timestamp": point.get("timestamp") or point.get("time"),
                    "latitude": _as_float(point.get("latitude") or point.get("lat")),
                    "longitude": _as_float(point.get("longitude") or point.get("lon")),
                    "speed_kn": _as_float(point.get("speed") or point.get("sog")),
                    "course_deg": _as_float(point.get("course") or point.get("cog")),
                }
            )
    elif isinstance(parsed, dict):
        raw = parsed.get("track") or parsed.get("points")
        for item in _as_list(raw):
            if isinstance(item, dict):
                points.append(
                    {
                        "timestamp": item.get("timestamp") or item.get("time"),
                        "latitude": _as_float(item.get("latitude") or item.get("lat")),
                        "longitude": _as_float(item.get("longitude") or item.get("lon")),
                        "speed_kn": _as_float(item.get("speed") or item.get("sog")),
                        "course_deg": _as_float(item.get("course") or item.get("cog")),
                    }
                )
    elif isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                points.append(
                    {
                        "timestamp": item.get("timestamp") or item.get("time"),
                        "latitude": _as_float(item.get("latitude") or item.get("lat")),
                        "longitude": _as_float(item.get("longitude") or item.get("lon")),
                        "speed_kn": _as_float(item.get("speed") or item.get("sog")),
                        "course_deg": _as_float(item.get("course") or item.get("cog")),
                    }
                )
    speeds = [p["speed_kn"] for p in points if p["speed_kn"] is not None]
    total_km = 0.0
    for prev, cur in zip(points, points[1:]):
        if None not in (prev["latitude"], prev["longitude"], cur["latitude"], cur["longitude"]):
            total_km += _haversine_km(
                prev["latitude"], prev["longitude"], cur["latitude"], cur["longitude"]
            )
    return _success(
        "openwaters", None, points=points, count=len(points),
        total_distance_km=round(total_km, 2),
        mean_speed_kn=round(sum(speeds) / len(speeds), 1) if speeds else None,
        max_speed_kn=max(speeds) if speeds else None,
    )


def sigint_ais_dark_vessel_signals(
    vessels: list[dict[str, Any]],
    *,
    stale_hours: float = 24.0,
) -> dict[str, Any]:
    """Sinais de navio escuro (AIS desligado) numa lista: sem posição, velho, sem MMSI."""
    if not isinstance(vessels, (list, tuple)):
        raise ValidationError("a lista de navios precisa ser uma lista")
    if isinstance(stale_hours, bool) or not isinstance(stale_hours, (int, float)) or stale_hours <= 0:
        raise ValidationError("stale_hours precisa ser um número positivo")
    now = datetime.now(timezone.utc)
    signals: list[dict[str, Any]] = []
    for item in vessels:
        if not isinstance(item, dict):
            continue
        reasons: list[str] = []
        if item.get("latitude") is None or item.get("longitude") is None:
            reasons.append("sem posição")
        mmsi = str(item.get("mmsi") or "")
        if not re.match(r"^\d{9}$", mmsi):
            reasons.append("MMSI ausente ou inválido")
        timestamp = item.get("timestamp") or item.get("time")
        if timestamp:
            try:
                parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                age_h = (now - parsed).total_seconds() / 3600.0
                if age_h > stale_hours:
                    reasons.append(f"última posição há {age_h:.1f} h")
            except ValueError:
                reasons.append("timestamp inválido")
        else:
            reasons.append("sem timestamp")
        if reasons:
            entry = dict(item)
            entry["dark_signals"] = reasons
            signals.append(entry)
    return _success(
        "openwaters", None, vessels=signals, count=len(signals),
        scanned=len(vessels), stale_hours=stale_hours,
    )


# ---------------------------------------------------------------------------
# Satélites e órbita — SatNOGS, UCS, ISS, TLE, AMSAT, ARISS, JPL Horizons


def _norm_satnogs_satellite(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um satélite do SatNOGS DB."""
    return {
        "norad_id": _as_int(item.get("norad_cat_id")),
        "name": item.get("name"),
        "names": item.get("names"),
        "status": item.get("status"),
        "decayed": item.get("decayed"),
        "launched": item.get("launched"),
        "deployed": item.get("deployed"),
        "countries": item.get("countries"),
        "website": item.get("website"),
        "image": item.get("image"),
    }


def sigint_satnogs_satellite_search(
    query: str,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de satélite por nome no SatNOGS DB."""
    text = _require_text(query, "busca")
    count = _validate_limit(limit, "limit", 100, 20)
    data, err = _fetch_json(
        "satnogs_db",
        f"{_SATNOGS_DB}/satellites/?search={quote(text)}",
        _SATNOGS_DB_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("results") or []
    else:
        raw = _as_list(data)
    satellites = [
        _norm_satnogs_satellite(item) for item in raw
        if isinstance(item, dict)
    ]
    return _success(
        "satnogs_db", None, query=text, satellites=satellites[:count],
        count=len(satellites[:count]),
    )


def sigint_satnogs_transmitters_by_norad(
    norad_id: int,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Transmissores de um satélite por NORAD ID (SatNOGS DB)."""
    norad = _validate_norad(norad_id)
    count = _validate_limit(limit, "limit", 500, 100)
    data, err = _fetch_json(
        "satnogs_db",
        f"{_SATNOGS_DB}/transmitters/?satellite__norad_cat_id={norad}",
        _SATNOGS_DB_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("results") or []
    else:
        raw = _as_list(data)
    transmitters = [
        {
            "uuid": item.get("uuid"),
            "description": item.get("description"),
            "downlink_low_hz": _as_int(item.get("downlink_low")),
            "downlink_high_hz": _as_int(item.get("downlink_high")),
            "uplink_low_hz": _as_int(item.get("uplink_low")),
            "uplink_high_hz": _as_int(item.get("uplink_high")),
            "mode": item.get("mode"),
            "type": item.get("type"),
            "status": item.get("status"),
            "baud": _as_float(item.get("baud")),
        }
        for item in raw if isinstance(item, dict)
    ]
    return _success(
        "satnogs_db", None, norad_id=norad,
        transmitters=transmitters[:count],
        count=len(transmitters[:count]),
    )


def sigint_satnogs_transmitters(
    norad_id: int | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Transmissores do SatNOGS DB (todos ou de um satélite por NORAD ID)."""
    count = _validate_limit(limit, "limit", 500, 100)
    if norad_id is not None:
        return sigint_satnogs_transmitters_by_norad(
            norad_id, limit=count, fetcher=fetcher
        )
    data, err = _fetch_json(
        "satnogs_db", f"{_SATNOGS_DB}/transmitters/",
        _SATNOGS_DB_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("results") or []
    else:
        raw = _as_list(data)
    transmitters = [
        {
            "uuid": item.get("uuid"),
            "description": item.get("description"),
            "downlink_low_hz": _as_int(item.get("downlink_low")),
            "downlink_high_hz": _as_int(item.get("downlink_high")),
            "mode": item.get("mode"),
            "status": item.get("status"),
        }
        for item in raw if isinstance(item, dict)
    ]
    return _success(
        "satnogs_db", None, transmitters=transmitters[:count],
        count=len(transmitters[:count]),
    )


def sigint_satnogs_tle_by_norad(
    norad_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """TLE mais recente de um satélite por NORAD ID (SatNOGS DB)."""
    norad = _validate_norad(norad_id)
    data, err = _fetch_json(
        "satnogs_db",
        f"{_SATNOGS_DB}/tle/?format=json&satellite__norad_cat_id={norad}",
        _SATNOGS_DB_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("results") or []
    else:
        raw = _as_list(data)
    if not raw or not isinstance(raw[0], dict):
        return _success(
            "satnogs_db", None, found=False, norad_id=norad,
        )
    item = raw[0]
    tle = item.get("tle0") or item.get("tle1")
    lines = [
        item.get("tle0"),
        item.get("tle1"),
        item.get("tle2"),
    ]
    lines = [line for line in lines if line]
    return _success(
        "satnogs_db", None, found=True, norad_id=norad,
        tle="\n".join(lines) if lines else tle,
        tle0=item.get("tle0"),
        tle1=item.get("tle1"),
        tle2=item.get("tle2"),
        updated=item.get("updated"),
    )


def sigint_satnogs_observations_by_satellite(
    norad_id: int,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Observações recentes de um satélite (SatNOGS Network)."""
    norad = _validate_norad(norad_id)
    count = _validate_limit(limit, "limit", 100, 20)
    data, err = _fetch_json(
        "satnogs_network",
        f"{_SATNOGS_NET}/observations/?satellite__norad_cat_id={norad}",
        _SATNOGS_NET_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("results") or []
    else:
        raw = _as_list(data)
    observations = [
        {
            "id": item.get("id"),
            "start": item.get("start"),
            "end": item.get("end"),
            "ground_station": item.get("ground_station"),
            "vetted_status": item.get("vetted_status"),
            "archived": item.get("archived"),
            "waterfall": item.get("waterfall"),
            "audio": item.get("audio"),
            "demoddata": item.get("demoddata"),
        }
        for item in raw if isinstance(item, dict)
    ]
    return _success(
        "satnogs_network", None, norad_id=norad,
        observations=observations[:count],
        count=len(observations[:count]),
    )


def sigint_satnogs_stations_near(
    lat: float,
    lon: float,
    radius_km: float = 100.0,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações terrestres SatNOGS perto de um ponto."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    count = _validate_limit(limit, "limit", 500, 50)
    data, err = _fetch_json(
        "satnogs_network",
        f"{_SATNOGS_NET}/stations/?status=Online",
        _SATNOGS_NET_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("results") or []
    else:
        raw = _as_list(data)
    stations: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        slat = _as_float(item.get("lat"))
        slon = _as_float(item.get("lng") or item.get("lon"))
        if slat is None or slon is None:
            continue
        dist = _haversine_km(latitude, longitude, slat, slon)
        if dist > radius:
            continue
        stations.append(
            {
                "id": item.get("id"),
                "name": item.get("name"),
                "latitude": slat,
                "longitude": slon,
                "distance_km": round(dist, 1),
                "status": item.get("status"),
                "antenna": item.get("antenna"),
                "altitude_m": _as_float(item.get("alt")),
                "qth": item.get("qth"),
            }
        )
    stations.sort(key=lambda s: s["distance_km"])
    return _success(
        "satnogs_network", None, latitude=latitude, longitude=longitude,
        radius_km=radius, stations=stations[:count],
        count=len(stations[:count]),
    )


def _ucs_rows(
    dataset: str | bytes,
) -> list[dict[str, str]]:
    """Lê o dataset UCS (CSV ou XLSX em bytes) como linhas de dict."""
    if isinstance(dataset, bytes):
        try:
            with zipfile.ZipFile(io.BytesIO(dataset)) as archive:
                names = [
                    name for name in archive.namelist()
                    if name.lower().endswith((".csv", ".txt"))
                ]
                if names:
                    text = archive.read(names[0]).decode("utf-8", errors="replace")
                    return list(csv.DictReader(io.StringIO(text)))
                shared = archive.read("xl/sharedStrings.xml").decode("utf-8", errors="replace")
                strings = re.findall(r"<t[^>]*>(.*?)</t>", shared, flags=re.DOTALL)
                sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8", errors="replace")
                rows: list[dict[str, str]] = []
                header: list[str] | None = None
                for row in re.findall(r"<row[^>]*>(.*?)</row>", sheet, flags=re.DOTALL):
                    cells: list[str] = []
                    for cell in re.findall(r"<c[^>]*?(?: t=\"s\")?[^>]*>(.*?)</c>", row, flags=re.DOTALL):
                        value_match = re.search(r"<v>(\d+)</v>", cell)
                        inline = re.search(r"<is>.*?<t[^>]*>(.*?)</t>", cell, flags=re.DOTALL)
                        if inline:
                            cells.append(_strip_html(inline.group(1)))
                        elif value_match:
                            index = int(value_match.group(1))
                            cells.append(strings[index] if index < len(strings) else "")
                        else:
                            text_match = re.search(r"<v>([^<]+)</v>", cell)
                            cells.append(text_match.group(1) if text_match else "")
                    if header is None:
                        header = cells
                        continue
                    rows.append(
                        {
                            header[i]: cells[i]
                            for i in range(min(len(header), len(cells)))
                        }
                    )
                return rows
        except zipfile.BadZipFile as exc:
            raise ValidationError(f"dataset UCS inválido (ZIP/XLSX quebrado): {exc}") from exc
    if isinstance(dataset, str):
        return list(csv.DictReader(io.StringIO(dataset)))
    raise ValidationError("o dataset UCS precisa ser texto CSV ou bytes XLSX")


def _norm_ucs_row(row: dict[str, str]) -> dict[str, Any]:
    """Normaliza uma linha do dataset UCS."""
    def pick(*keys: str) -> str | None:
        for key in keys:
            value = row.get(key)
            if value:
                return value.strip()
        return None

    return {
        "name": pick("Name of Satellite, Alternate Names", "Name of Satellite", "Name"),
        "country": pick("Country/Org of UN Registry", "Country"),
        "operator": pick("Operator/Owner", "Operator"),
        "users": pick("Users", "User"),
        "purpose": pick("Purpose", "Primary Purpose"),
        "detailed_purpose": pick("Detailed Purpose"),
        "orbit_class": pick("Class of Orbit", "Orbit Class"),
        "orbit_type": pick("Type of Orbit"),
        "longitude_geo": _as_float(pick("Longitude of GEO (degrees)")),
        "perigee_km": _as_float(pick("Perigee (km)")),
        "apogee_km": _as_float(pick("Apogee (km)")),
        "eccentricity": _as_float(pick("Eccentricity")),
        "inclination_deg": _as_float(pick("Inclination (degrees)")),
        "period_min": _as_float(pick("Period (minutes)")),
        "launch_mass_kg": _as_float(pick("Launch Mass (kg.)")),
        "dry_mass_kg": _as_float(pick("Dry Mass (kg.)")),
        "power_w": _as_float(pick("Power (watts)")),
        "launch_date": pick("Date of Launch"),
        "expected_lifetime": pick("Expected Lifetime"),
        "norad_id": _as_int(pick("NORAD Number")),
        "cospar": pick("COSPAR Number"),
        "launch_site": pick("Launch Site"),
        "launch_vehicle": pick("Launch Vehicle"),
    }


def sigint_ucs_satellite_search(
    dataset: str | bytes,
    query: str,
    limit: int = 20,
) -> dict[str, Any]:
    """Busca de satélite por nome no dataset local UCS."""
    text = _require_text(query, "busca").lower()
    count = _validate_limit(limit, "limit", 100, 20)
    rows = _ucs_rows(dataset)
    matches = [
        _norm_ucs_row(row) for row in rows
        if text in (row.get("Name of Satellite, Alternate Names") or row.get("Name of Satellite") or row.get("Name") or "").lower()
    ]
    return _success(
        "ucs", None, query=text, satellites=matches[:count],
        count=len(matches[:count]), total_matches=len(matches),
        dataset_rows=len(rows),
    )


def sigint_ucs_satellite_by_norad(
    dataset: str | bytes, norad_id: int
) -> dict[str, Any]:
    """Satélite por NORAD ID no dataset local UCS."""
    norad = _validate_norad(norad_id)
    rows = _ucs_rows(dataset)
    for row in rows:
        value = row.get("NORAD Number")
        if value and _as_int(value) == norad:
            return _success(
                "ucs", None, found=True, norad_id=norad,
                satellite=_norm_ucs_row(row),
            )
    return _success("ucs", None, found=False, norad_id=norad)


def sigint_ucs_satellite_purpose_stats(
    dataset: str | bytes,
) -> dict[str, Any]:
    """Estatísticas de propósito e órbita do dataset UCS."""
    rows = _ucs_rows(dataset)
    purposes: dict[str, int] = {}
    orbit_classes: dict[str, int] = {}
    countries: dict[str, int] = {}
    for row in rows:
        purpose = (row.get("Purpose") or "desconhecido").strip()
        purposes[purpose] = purposes.get(purpose, 0) + 1
        orbit = (row.get("Class of Orbit") or "desconhecido").strip()
        orbit_classes[orbit] = orbit_classes.get(orbit, 0) + 1
        country = (row.get("Country/Org of UN Registry") or "desconhecido").strip()
        countries[country] = countries.get(country, 0) + 1
    return _success(
        "ucs", None, total=len(rows),
        purposes=dict(sorted(purposes.items(), key=lambda kv: -kv[1])),
        orbit_classes=dict(sorted(orbit_classes.items(), key=lambda kv: -kv[1])),
        top_countries=dict(
            sorted(countries.items(), key=lambda kv: -kv[1])[:10]
        ),
    )


def sigint_iss_position_now(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posição atual da ISS (wheretheiss.at)."""
    data, err = _fetch_json(
        "wheretheiss", f"{_WHERETHEISS_API}/25544",
        _WHERETHEISS_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("wheretheiss", "a fonte devolveu dados inesperados")
    return _success(
        "wheretheiss", None,
        latitude=_as_float(data.get("latitude")),
        longitude=_as_float(data.get("longitude")),
        altitude_km=_as_float(data.get("altitude")),
        velocity_kmh=_as_float(data.get("velocity")),
        visibility=data.get("visibility"),
        footprint_km=_as_float(data.get("footprint")),
        timestamp=_as_int(data.get("timestamp")),
        daynum=_as_float(data.get("daynum")),
        solar_lat=_as_float(data.get("solar_lat")),
        solar_lon=_as_float(data.get("solar_lon")),
        units=data.get("units"),
    )


def sigint_iss_crew_now(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Tripulação atual da ISS (Open Notify)."""
    data, err = _fetch_json(
        "open_notify", f"{_OPENNOTIFY_API}/astros.json",
        _OPENNOTIFY_HOSTS, allow_http=True, fetcher=fetcher,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("open_notify", "a fonte devolveu dados inesperados")
    people = [
        {"name": person.get("name"), "craft": person.get("craft")}
        for person in _as_list(data.get("people"))
        if isinstance(person, dict)
    ]
    iss_crew = [p for p in people if p.get("craft") == "ISS"]
    return _success(
        "open_notify", None, people_in_space=_as_int(data.get("number")),
        iss_crew=iss_crew, iss_crew_count=len(iss_crew),
        all_people=people,
    )


def _tle_checksum(line: str) -> bool:
    """Valida o dígito verificador de uma linha TLE."""
    if len(line) < 69:
        return False
    total = 0
    for char in line[:68]:
        if char.isdigit():
            total += int(char)
        elif char == "-":
            total += 1
    return total % 10 == int(line[68]) if line[68].isdigit() else False


def sigint_tle_parse(tle_text: str) -> dict[str, Any]:
    """Parse de TLE (2 linhas) em elementos orbitais."""
    text = _require_text(tle_text, "TLE")
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValidationError("o TLE precisa ter ao menos 2 linhas")
    line1 = lines[-2].rstrip("\n")
    line2 = lines[-1].rstrip("\n")
    if not line1.startswith("1 ") or not line2.startswith("2 "):
        raise ValidationError("as linhas do TLE precisam começar com '1 ' e '2 '")
    name = lines[0].strip() if len(lines) >= 3 else None
    try:
        norad = int(line1[2:7])
        epoch_year = int(line1[18:20])
        epoch_day = float(line1[20:32])
        inclination = float(line2[8:16])
        raan = float(line2[17:25])
        eccentricity = float("0." + line2[26:33].strip())
        arg_perigee = float(line2[34:42])
        mean_anomaly = float(line2[43:51])
        mean_motion = float(line2[52:63])
        rev_number = int(line2[63:68])
    except (ValueError, IndexError) as exc:
        raise ValidationError(f"TLE com campos inválidos: {exc}") from exc
    return _success(
        "satnogs_db", None, name=name, norad_id=norad,
        epoch_year=2000 + epoch_year if epoch_year < 57 else 1900 + epoch_year,
        epoch_day=epoch_day,
        inclination_deg=inclination, raan_deg=raan,
        eccentricity=eccentricity, arg_perigee_deg=arg_perigee,
        mean_anomaly_deg=mean_anomaly,
        mean_motion_rev_per_day=mean_motion,
        revolution_number=rev_number,
        line1_checksum_valid=_tle_checksum(line1),
        line2_checksum_valid=_tle_checksum(line2),
    )


def sigint_tle_orbit_summary(tle_text: str) -> dict[str, Any]:
    """Resumo orbital de um TLE (período, altitude, tipo de órbita)."""
    parsed = sigint_tle_parse(tle_text)
    mean_motion = parsed["mean_motion_rev_per_day"]
    eccentricity = parsed["eccentricity"]
    inclination = parsed["inclination_deg"]
    period_min = 1440.0 / mean_motion if mean_motion else None
    mu = 398600.4418
    if period_min:
        period_s = period_min * 60.0
        semi_major_km = (mu * (period_s / (2 * math.pi)) ** 2) ** (1 / 3)
        perigee_km = semi_major_km * (1 - eccentricity) - 6371.0
        apogee_km = semi_major_km * (1 + eccentricity) - 6371.0
    else:
        semi_major_km = perigee_km = apogee_km = None
    if apogee_km is not None and apogee_km < 2000:
        orbit_type = "LEO (órbita baixa)"
    elif apogee_km is not None and 19000 < apogee_km < 21000 and abs(inclination - 55) < 15:
        orbit_type = "MEO (órbita média, tipo GPS)"
    elif apogee_km is not None and 35000 < apogee_km < 36500 and inclination < 1:
        orbit_type = "GEO (geoestacionária)"
    elif apogee_km is not None and apogee_km > 35000:
        orbit_type = "HEO (órbita alta/elíptica)"
    elif apogee_km is not None:
        orbit_type = "MEO (órbita média)"
    else:
        orbit_type = "desconhecido"
    return _success(
        "satnogs_db", None, norad_id=parsed["norad_id"],
        name=parsed.get("name"),
        period_min=round(period_min, 2) if period_min else None,
        semi_major_axis_km=round(semi_major_km, 1) if semi_major_km else None,
        perigee_km=round(perigee_km, 1) if perigee_km is not None else None,
        apogee_km=round(apogee_km, 1) if apogee_km is not None else None,
        eccentricity=eccentricity,
        inclination_deg=inclination,
        orbit_type=orbit_type,
    )


def sigint_tle_checksum_validate(tle_text: str) -> dict[str, Any]:
    """Valida os dígitos verificadores das duas linhas de um TLE."""
    text = _require_text(tle_text, "TLE")
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValidationError("o TLE precisa ter ao menos 2 linhas")
    line1 = lines[-2].rstrip("\n")
    line2 = lines[-1].rstrip("\n")
    valid1 = _tle_checksum(line1)
    valid2 = _tle_checksum(line2)
    return _success(
        "satnogs_db", None, line1_valid=valid1, line2_valid=valid2,
        valid=valid1 and valid2,
    )


def sigint_tle_epoch_age(tle_text: str) -> dict[str, Any]:
    """Idade da época de um TLE em relação a agora."""
    parsed = sigint_tle_parse(tle_text)
    epoch_year = parsed["epoch_year"]
    epoch_day = parsed["epoch_day"]
    epoch = datetime(epoch_year, 1, 1, tzinfo=timezone.utc) + timedelta(
        days=epoch_day - 1
    )
    now = datetime.now(timezone.utc)
    age = now - epoch
    return _success(
        "satnogs_db", None, norad_id=parsed["norad_id"],
        epoch=epoch.isoformat(),
        age_days=round(age.total_seconds() / 86400.0, 2),
        age_hours=round(age.total_seconds() / 3600.0, 1),
        stale=age.total_seconds() > 7 * 86400,
    )


def sigint_satellite_heavens_above_url(
    norad_id: int, lat: float, lon: float
) -> dict[str, Any]:
    """URL do Heavens-Above com a passagem do satélite para um local."""
    norad = _validate_norad(norad_id)
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    url = (
        f"{_HEAVENS_ABOVE}/PassSummary.aspx"
        f"?satid={norad}&lat={latitude}&lng={longitude}&loc=Unnamed&alt=0&tz=UCT"
    )
    return _success(
        "heavens_above", None, norad_id=norad, latitude=latitude,
        longitude=longitude, url=url,
    )


def sigint_amsat_status_list(
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Status operacional dos satélites amadores (AMSAT Status)."""
    count = _validate_limit(limit, "limit", 500, 50)
    page, err = _fetch_text(
        "amsat", _AMSAT_STATUS, _AMSAT_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    entries: list[dict[str, Any]] = []
    rows = re.findall(
        r"<tr[^>]*>(.*?)</tr>", page, flags=re.IGNORECASE | re.DOTALL
    )
    for row in rows:
        cells = [
            _strip_html(cell)
            for cell in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, flags=re.IGNORECASE | re.DOTALL)
        ]
        if len(cells) >= 2 and cells[0] and not cells[0].lower().startswith("sat"):
            entries.append(
                {
                    "satellite": cells[0],
                    "status": cells[1],
                    "reported_by": cells[2] if len(cells) > 2 else None,
                    "reported_at": cells[3] if len(cells) > 3 else None,
                }
            )
        if len(entries) >= count:
            break
    return _success(
        "amsat", None, entries=entries, count=len(entries),
    )


_ARISS_ISS_FREQUENCIES = [
    {"service": "Voz (downlink, região 1)", "frequency_mhz": 145.800, "mode": "FM", "direction": "downlink"},
    {"service": "Voz (uplink, região 1)", "frequency_mhz": 145.200, "mode": "FM", "direction": "uplink"},
    {"service": "Voz (downlink, regiões 2/3)", "frequency_mhz": 145.800, "mode": "FM", "direction": "downlink"},
    {"service": "Voz (uplink, regiões 2/3)", "frequency_mhz": 144.490, "mode": "FM", "direction": "uplink"},
    {"service": "Packet (downlink)", "frequency_mhz": 145.825, "mode": "AX.25 1200 bps", "direction": "downlink"},
    {"service": "Packet (uplink)", "frequency_mhz": 145.990, "mode": "AX.25 1200 bps", "direction": "uplink"},
    {"service": "Repetidor cross-band (downlink)", "frequency_mhz": 437.800, "mode": "FM", "direction": "downlink"},
    {"service": "Repetidor cross-band (uplink)", "frequency_mhz": 145.990, "mode": "FM (tom 67 Hz)", "direction": "uplink"},
    {"service": "SSTV (downlink)", "frequency_mhz": 145.800, "mode": "SSTV (PD120)", "direction": "downlink"},
    {"service": "Escola / contato ARISS (downlink)", "frequency_mhz": 145.800, "mode": "FM", "direction": "downlink"},
]


def sigint_ariss_iss_frequencies() -> dict[str, Any]:
    """Frequências de rádio amador da ISS (ARISS, tabela pública)."""
    return _success(
        "ariss", None, frequencies=_ARISS_ISS_FREQUENCIES,
        count=len(_ARISS_ISS_FREQUENCIES),
        note="Frequências públicas de downlink/uplink da ISS para radioamadores; "
        "a ISS usa 145.800 MHz (voz) e 145.825 MHz (packet) no downlink.",
    )


def sigint_jpl_horizons_ephemeris(
    target: str,
    start: str,
    stop: str,
    step: str = "1d",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Efeméride de um corpo do Sistema Solar (JPL Horizons)."""
    body = _require_text(target, "alvo")
    start_date = _validate_date(start, "data inicial")
    stop_date = _validate_date(stop, "data final")
    step_text = _require_text(step, "passo")
    params = {
        "format": "json",
        "COMMAND": body,
        "OBJ_DATA": "YES",
        "MAKE_EPHEM": "YES",
        "EPHEM_TYPE": "OBSERVER",
        "CENTER": "500@399",
        "START_TIME": start_date,
        "STOP_TIME": stop_date,
        "STEP_SIZE": step_text,
        "QUANTITIES": "1,3,4,9,20,23,24,31",
    }
    url = f"{_HORIZONS_API}?{urlencode(params)}"
    data, err = _fetch_json(
        "jpl_horizons", url, _HORIZONS_HOSTS, fetcher=fetcher,
        max_bytes=_MAX_BULK_BYTES,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("jpl_horizons", "a fonte devolveu dados inesperados")
    result_text = data.get("result", "")
    signature = data.get("signature", {})
    return _success(
        "jpl_horizons", None, target=body, start=start_date,
        stop=stop_date, step=step_text,
        horizons_source=signature.get("source") if isinstance(signature, dict) else None,
        version=signature.get("version") if isinstance(signature, dict) else None,
        ephemeris=result_text,
    )


def sigint_hfcc_schedule(
    season: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Programação de emissoras de ondas curtas (HFCC, arquivo da temporada)."""
    url = f"{_HFCC_INDEX}index.html"
    page, err = _fetch_text(
        "hfcc", url, _HFCC_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    links = sorted(
        set(
            re.findall(r'href="([^"]+\.(?:txt|zip))"', page, flags=re.IGNORECASE)
        )
    )
    chosen = None
    if season:
        needle = _require_text(season, "temporada").lower()
        for link in links:
            if needle in link.lower():
                chosen = link
                break
        if chosen is None:
            return _success(
                "hfcc", None, season=season, found=False,
                available_files=links,
                reason="nenhum arquivo da temporada pedida no índice",
            )
    else:
        chosen = links[-1] if links else None
    if chosen is None:
        return _success(
            "hfcc", None, found=False, available_files=[],
            reason="nenhum arquivo de programação no índice",
        )
    full_url = chosen if chosen.startswith("http") else f"{_HFCC_INDEX}{chosen}"
    return _success(
        "hfcc", None, season=season, found=True,
        file=chosen, url=full_url, available_files=links,
    )


# ---------------------------------------------------------------------------
# Clima espacial — NOAA SWPC


def _swpc_json_list(
    source: str,
    path: str,
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """GET de uma lista JSON do SWPC; devolve (itens, erro)."""
    data, err = _fetch_json(
        "swpc", f"{_SWPC_BASE}{path}", _SWPC_HOSTS,
        fetcher=fetcher, max_bytes=_MAX_FEED_BYTES,
    )
    if err is not None:
        return [], err
    if isinstance(data, dict):
        raw = data.get("data") or data.get("results") or []
    else:
        raw = _as_list(data)
    return [item for item in raw if isinstance(item, dict)], None


def sigint_swpc_kp_index_now(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Índice Kp planetário atual (SWPC, últimos valores de 3 h)."""
    items, err = _swpc_json_list(
        "swpc", "/json/planetary_k_index_1m.json", fetcher=fetcher
    )
    if err is not None:
        return err
    if not items:
        return _fail("swpc", "a fonte não devolveu valores de Kp")
    latest = items[-1]
    kp = _as_float(latest.get("kp_index") or latest.get("kp"))
    return _success(
        "swpc", None, kp_index=kp,
        time_tag=latest.get("time_tag"),
        estimated_kp=_as_float(latest.get("estimated_kp")),
        kp_3h=_as_float(latest.get("kp")),
        provider="NOAA SWPC",
    )


def sigint_swpc_kp_forecast(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Previsão do índice Kp para os próximos 3 dias (SWPC)."""
    items, err = _swpc_json_list(
        "swpc", "/json/3-day-forecast.json", fetcher=fetcher
    )
    if err is not None:
        return err
    forecast = []
    for item in items:
        forecast.append(
            {
                "date": item.get("date"),
                "kp": _as_float(item.get("kp_index") or item.get("kp")),
                "a_index": _as_int(item.get("a_index")),
                "solar_flux": _as_float(item.get("solar_flux")),
            }
        )
    return _success(
        "swpc", None, forecast=forecast, count=len(forecast),
    )


def sigint_swpc_solar_wind_now(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Vento solar atual (SWPC, plasma e campo magnético)."""
    items, err = _swpc_json_list(
        "swpc", "/json/rtsw/rtsw_mag_1m.json", fetcher=fetcher
    )
    if err is not None:
        return err
    if not items:
        return _fail("swpc", "a fonte não devolveu dados de vento solar")
    latest = items[-1]
    return _success(
        "swpc", None,
        time_tag=latest.get("time_tag"),
        density_per_cm3=_as_float(latest.get("density")),
        speed_km_s=_as_float(latest.get("speed")),
        temperature_k=_as_float(latest.get("temperature")),
        bt_nt=_as_float(latest.get("bt")),
        bz_gsm_nt=_as_float(latest.get("bz_gsm")),
        provider="NOAA SWPC (DSCOVR)",
    )


def sigint_swpc_noaa_scales(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Escalas NOAA atuais (R tempestade de rádio, S radiação, G geomagnética)."""
    data, err = _fetch_json(
        "swpc", f"{_SWPC_BASE}/json/noaa_scales.json",
        _SWPC_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("swpc", "a fonte devolveu dados inesperados")
    scales = {}
    for key in ("R", "S", "G"):
        entry = data.get(key)
        if isinstance(entry, dict):
            scales[key] = {
                "scale": entry.get("Scale"),
                "text": entry.get("Text"),
                "minor_prob": _as_float(entry.get("MinorProb")),
                "major_prob": _as_float(entry.get("MajorProb")),
            }
    return _success(
        "swpc", None, scales=scales,
        date=data.get("DateStamp"),
    )


def sigint_swpc_alerts(
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Alertas recentes de clima espacial (SWPC)."""
    count = _validate_limit(limit, "limit", 100, 20)
    items, err = _swpc_json_list(
        "swpc", "/json/alerts.json", fetcher=fetcher
    )
    if err is not None:
        return err
    alerts = [
        {
            "message_id": item.get("messageID"),
            "issue_time": item.get("issue_datetime"),
            "message_type": item.get("messageType"),
            "message": item.get("message"),
        }
        for item in items
    ]
    return _success(
        "swpc", None, alerts=alerts[:count], count=len(alerts[:count]),
    )


def sigint_swpc_aurora_probability_at(
    lat: float,
    lon: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Probabilidade de aurora num ponto (SWPC, ovation)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    data, err = _fetch_json(
        "swpc",
        f"{_SWPC_BASE}/json/ovation_aurora_latest.json",
        _SWPC_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("swpc", "a fonte devolveu dados inesperados")
    coords = data.get("coordinates") or []
    best = None
    best_dist = None
    for entry in coords:
        if not isinstance(entry, (list, tuple)) or len(entry) < 3:
            continue
        elat, elon, prob = entry[0], entry[1], entry[2]
        dist = _haversine_km(latitude, longitude, elat, elon)
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best = {"latitude": elat, "longitude": elon, "probability": prob}
    if best is None:
        return _fail("swpc", "a fonte não devolveu coordenadas de aurora")
    return _success(
        "swpc", None, latitude=latitude, longitude=longitude,
        probability_percent=_as_float(best["probability"]),
        nearest_point=best, nearest_distance_km=round(best_dist, 1),
        observation_time=data.get("Observation Time"),
        forecast_time=data.get("Forecast Time"),
    )


def sigint_swpc_goes_xray_flux(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Fluxo de raios X GOES atual (SWPC, classe de flare)."""
    items, err = _swpc_json_list(
        "swpc", "/json/goes/primary/xrays-1-day.json", fetcher=fetcher
    )
    if err is not None:
        return err
    if not items:
        return _fail("swpc", "a fonte não devolveu fluxo de raios X")
    latest = items[-1]
    flux = _as_float(latest.get("flux") or latest.get("observed_flux"))
    flare_class = None
    if flux:
        if flux >= 1e-4:
            flare_class = "X"
        elif flux >= 1e-5:
            flare_class = "M"
        elif flux >= 1e-6:
            flare_class = "C"
        elif flux >= 1e-7:
            flare_class = "B"
        else:
            flare_class = "A"
    return _success(
        "swpc", None, flux_w_m2=flux,
        flare_class=flare_class,
        time_tag=latest.get("time_tag"),
        satellite=latest.get("satellite"),
        energy=latest.get("energy"),
    )


def sigint_swpc_dst_index(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Índice Dst atual (SWPC, perturbação do campo geomagnético)."""
    items, err = _swpc_json_list(
        "swpc", "/json/kyoto_dst.json", fetcher=fetcher
    )
    if err is not None:
        return err
    if not items:
        return _fail("swpc", "a fonte não devolveu o índice Dst")
    latest = items[-1]
    dst = _as_float(latest.get("dst") or latest.get("Dst"))
    storm = None
    if dst is not None:
        if dst <= -250:
            storm = "tempestade extrema"
        elif dst <= -100:
            storm = "tempestade intensa"
        elif dst <= -50:
            storm = "tempestade moderada"
        elif dst <= -30:
            storm = "tempestade fraca"
        else:
            storm = "condições calmas"
    return _success(
        "swpc", None, dst_nt=dst, storm_level=storm,
        time_tag=latest.get("time_tag"),
    )


def sigint_hf_propagation_assessment(
    kp_index: float | None = None,
    solar_flux: float | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Avaliação da propagação HF a partir do Kp e do fluxo solar (SWPC)."""
    if kp_index is None or solar_flux is None:
        items, err = _swpc_json_list(
            "swpc", "/json/planetary_k_index_1m.json", fetcher=fetcher
        )
        if err is not None:
            return err
        if items:
            kp_index = _as_float(items[-1].get("kp_index"))
        flux_items, flux_err = _swpc_json_list(
            "swpc", "/json/solar-cycle/sunspots_report.json", fetcher=fetcher
        )
        if flux_err is None and flux_items:
            solar_flux = _as_float(flux_items[-1].get("flux"))
    if kp_index is None:
        return _fail("swpc", "não foi possível obter o Kp atual")
    if solar_flux is None:
        solar_flux = 100.0
    if kp_index >= 6:
        conditions = "ruins — tempestade geomagnética; HF degradado, possíveis blackouts"
    elif kp_index >= 5:
        conditions = "ruins — tempestade geomagnética menor; HF degradado"
    elif kp_index >= 4:
        conditions = "regulares — perturbação ativa; HF instável"
    elif kp_index >= 3:
        conditions = "regulares — alguma perturbação"
    else:
        conditions = "boas — condições calmas"
    if solar_flux >= 150:
        band_note = "fluxo solar alto: bandas de 10 m e 15 m favorecidas"
    elif solar_flux >= 100:
        band_note = "fluxo solar moderado: bandas de 15 m, 17 m e 20 m favorecidas"
    elif solar_flux >= 70:
        band_note = "fluxo solar baixo: bandas de 20 m, 30 m e 40 m favorecidas"
    else:
        band_note = "fluxo solar muito baixo: bandas baixas (40 m, 80 m) favorecidas"
    return _success(
        "swpc", None, kp_index=kp_index, solar_flux=solar_flux,
        conditions=conditions, band_note=band_note,
    )


# ---------------------------------------------------------------------------
# Meteorologia aeronáutica — AWC, OGIMET, RainViewer


def _awc_fetch(
    source: str,
    endpoint: str,
    params: dict[str, str],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """GET na API JSON do Aviation Weather Center; devolve (itens, erro)."""
    url = f"{_AWC_API}/{endpoint}?{urlencode(params)}"
    data, err = _fetch_json(
        "awc", url, _AWC_HOSTS, fetcher=fetcher,
        max_bytes=_MAX_FEED_BYTES,
    )
    if err is not None:
        return [], err
    if isinstance(data, dict):
        raw = data.get("features") or data.get("data") or []
    else:
        raw = _as_list(data)
    items: list[dict[str, Any]] = []
    for feature in raw:
        if not isinstance(feature, dict):
            continue
        props = feature.get("properties") or feature
        if isinstance(props, dict):
            items.append(props)
    return items, None


def sigint_metar_fetch(
    icao: str,
    hours: int = 1,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """METAR recente de um aeroporto (AWC)."""
    code = _validate_icao(icao)
    if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 72:
        raise ValidationError("hours precisa ser um inteiro entre 1 e 72")
    items, err = _awc_fetch(
        "awc", "metar",
        {"ids": code, "format": "json", "hours": str(hours)},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if not items:
        return _success("awc", None, found=False, icao=code)
    item = items[0]
    return _success(
        "awc", None, found=True, icao=code,
        raw_text=item.get("rawOb") or item.get("raw_text"),
        observation_time=item.get("obsTime") or item.get("observation_time"),
        temperature_c=_as_float(item.get("temp")),
        dewpoint_c=_as_float(item.get("dewp")),
        wind_direction_deg=_as_int(item.get("wdir")),
        wind_speed_kt=_as_int(item.get("wspd")),
        wind_gust_kt=_as_int(item.get("wgst")),
        visibility_sm=_as_float(item.get("visib")),
        altimeter_inhg=_as_float(item.get("altim")),
        flight_category=item.get("fltCat") or item.get("flight_category"),
        clouds=item.get("clouds"),
        weather=item.get("wxString") or item.get("wx_string"),
    )


def sigint_taf_fetch(
    icao: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """TAF (previsão de aeródromo) de um aeroporto (AWC)."""
    code = _validate_icao(icao)
    items, err = _awc_fetch(
        "awc", "taf", {"ids": code, "format": "json"}, fetcher=fetcher
    )
    if err is not None:
        return err
    if not items:
        return _success("awc", None, found=False, icao=code)
    item = items[0]
    return _success(
        "awc", None, found=True, icao=code,
        raw_text=item.get("rawTAF") or item.get("raw_text"),
        issue_time=item.get("issueTime") or item.get("issue_time"),
        valid_from=item.get("validTimeFrom") or item.get("valid_time_from"),
        valid_to=item.get("validTimeTo") or item.get("valid_time_to"),
        forecast=item.get("fcsts") or item.get("forecast"),
    )


def sigint_sigmet_fetch(
    icao: str | None = None,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """SIGMETs ativos (AWC), opcionalmente filtrados por aeroporto."""
    count = _validate_limit(limit, "limit", 100, 20)
    params: dict[str, str] = {"format": "json"}
    if icao:
        params["ids"] = _validate_icao(icao)
    items, err = _awc_fetch("awc", "airsigmet", params, fetcher=fetcher)
    if err is not None:
        return err
    sigmets = [
        {
            "raw_text": item.get("rawAirSigmet") or item.get("raw_text"),
            "hazard": item.get("hazard"),
            "severity": item.get("severity"),
            "valid_from": item.get("validTimeFrom"),
            "valid_to": item.get("validTimeTo"),
            "altitude": item.get("altitude"),
            "fir": item.get("fir"),
        }
        for item in items
    ]
    return _success(
        "awc", None, sigmets=sigmets[:count],
        count=len(sigmets[:count]), icao=icao,
    )


def sigint_pirep_fetch(
    icao: str | None = None,
    hours: int = 3,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """PIREPs recentes (AWC), opcionalmente filtrados por aeroporto."""
    count = _validate_limit(limit, "limit", 100, 20)
    if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 72:
        raise ValidationError("hours precisa ser um inteiro entre 1 e 72")
    params: dict[str, str] = {"format": "json", "hours": str(hours)}
    if icao:
        params["ids"] = _validate_icao(icao)
    items, err = _awc_fetch("awc", "pirep", params, fetcher=fetcher)
    if err is not None:
        return err
    pireps = [
        {
            "raw_text": item.get("rawOb") or item.get("raw_text"),
            "observation_time": item.get("obsTime"),
            "aircraft_type": item.get("acType"),
            "latitude": _as_float(item.get("lat")),
            "longitude": _as_float(item.get("lon")),
            "altitude_ft": _as_int(item.get("fltLvl")),
            "turbulence": item.get("tbInt"),
            "icing": item.get("icgInt"),
            "clouds": item.get("cldTop") or item.get("cldBase"),
        }
        for item in items
    ]
    return _success(
        "awc", None, pireps=pireps[:count],
        count=len(pireps[:count]), icao=icao, hours=hours,
    )


def sigint_ogimet_metar_history(
    icao: str,
    date: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórico de METAR de um dia (OGIMET, texto)."""
    code = _validate_icao(icao)
    day = _validate_date(date)
    year, month, day_num = day.split("-")
    url = (
        f"{_OGIMET_BASE}/metars?icao={code}&ano={year}&mes={month}"
        f"&dia={day_num}&hora=00&min=00&anof={year}&mesf={month}"
        f"&diaf={day_num}&horaf=23&minf=59&send=send"
    )
    page, err = _fetch_text(
        "ogimet", url, _OGIMET_HOSTS, fetcher=fetcher,
        max_bytes=_MAX_FEED_BYTES,
    )
    if err is not None:
        return err
    assert page is not None
    metars = re.findall(
        rf"\b{code}\s+\d{{6}}Z\b[^\n]*", page
    )
    if not metars:
        metars = [
            line.strip()
            for line in page.splitlines()
            if line.strip().startswith(code)
        ]
    return _success(
        "ogimet", None, icao=code, date=day, metars=metars,
        count=len(metars),
    )


def sigint_rainviewer_radar_url(
    lat: float,
    lon: float,
    zoom: int = 6,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """URL do radar de precipitação mais recente (RainViewer) para um ponto."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    if isinstance(zoom, bool) or not isinstance(zoom, int) or not 1 <= zoom <= 12:
        raise ValidationError("zoom precisa ser um inteiro entre 1 e 12")
    data, err = _fetch_json(
        "rainviewer", _RAINVIEWER_API, _RAINVIEWER_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    radar = data.get("radar") if isinstance(data, dict) else None
    past = radar.get("past") if isinstance(radar, dict) else None
    if not past:
        return _fail("rainviewer", "a fonte não devolveu frames de radar")
    latest = past[-1]
    frame_time = latest.get("time")
    tile_url = (
        f"https://tilecache.rainviewer.com/v2/radar/{frame_time}/256/"
        f"{{z}}/{{x}}/{{y}}/2/1_1.png"
    )
    return _success(
        "rainviewer", None, latitude=latitude, longitude=longitude,
        zoom=zoom, frame_time=frame_time,
        tile_url_template=tile_url,
        viewer_url=(
            f"https://www.rainviewer.com/map.html"
            f"?loc={latitude},{longitude},{zoom}"
        ),
    )


# ---------------------------------------------------------------------------
# NOTAM / METAR / TAF offline — decodificação


def sigint_notam_parse(notam_text: str) -> dict[str, Any]:
    """Parse de um NOTAM (só offline; busca de NOTAM exige chave)."""
    text = _require_text(notam_text, "NOTAM")
    header = re.match(r"^([A-Z]\d{4}/\d{2})\s*", text)
    notam_id = header.group(1) if header else None
    fields: dict[str, str] = {}
    for letter in ("A", "B", "C", "D", "E", "F", "G"):
        match = re.search(rf"\b{letter}\)\s*(.*?)(?=\s+[A-G]\)|\s*$)", text, flags=re.DOTALL)
        if match:
            fields[letter] = match.group(1).strip()
    schedule = None
    if "D)" in text:
        schedule = fields.get("D")
    return _success(
        "awc", None, notam_id=notam_id,
        airport=fields.get("A"),
        valid_from=fields.get("B"),
        valid_to=fields.get("C"),
        schedule=schedule,
        text=fields.get("E"),
        lower_limit=fields.get("F"),
        upper_limit=fields.get("G"),
        fields=fields,
    )


_WIND_RE = re.compile(r"^(\d{3}|VRB)(\d{2,3})(G(\d{2,3}))?(KT|MPS|KMH)$")
_CLOUD_CODES = {
    "FEW": "poucas nuvens",
    "SCT": "nuvens esparsas",
    "BKN": "nublado",
    "OVC": "encoberto",
    "CLR": "céu limpo",
    "SKC": "céu limpo",
    "NSC": "sem nuvens significativas",
    "VV": "visibilidade vertical",
}


def sigint_metar_decode(metar_text: str) -> dict[str, Any]:
    """Decodifica um METAR em campos legíveis (offline)."""
    text = _require_text(metar_text, "METAR")
    tokens = text.split()
    if len(tokens) < 3:
        raise ValidationError("METAR muito curto para decodificar")
    result: dict[str, Any] = {
        "raw": text,
        "station": None,
        "time": None,
        "wind_direction_deg": None,
        "wind_speed_kt": None,
        "wind_gust_kt": None,
        "wind_variable": False,
        "visibility_m": None,
        "cavok": False,
        "weather": [],
        "clouds": [],
        "temperature_c": None,
        "dewpoint_c": None,
        "qnh_hpa": None,
        "remarks": None,
    }
    index = 0
    if tokens[0] in ("METAR", "SPECI"):
        index = 1
    if index < len(tokens) and re.match(r"^[A-Z]{4}$", tokens[index]):
        result["station"] = tokens[index]
        index += 1
    if index < len(tokens) and re.match(r"^\d{6}Z$", tokens[index]):
        result["time"] = tokens[index]
        index += 1
    if index < len(tokens) and tokens[index] == "AUTO":
        index += 1
    for token in tokens[index:]:
        if token == "CAVOK":
            result["cavok"] = True
            continue
        wind = _WIND_RE.match(token)
        if wind:
            result["wind_direction_deg"] = None if wind.group(1) == "VRB" else int(wind.group(1))
            result["wind_variable"] = wind.group(1) == "VRB"
            result["wind_speed_kt"] = int(wind.group(2))
            if wind.group(4):
                result["wind_gust_kt"] = int(wind.group(4))
            continue
        if token == "P6SM":
            result["visibility_m"] = 10000
            continue
        vis = re.match(r"^(\d+)SM$", token)
        if vis:
            result["visibility_m"] = round(int(vis.group(1)) * 1609.34)
            continue
        vis_m = re.match(r"^(\d{4})$", token)
        if vis_m:
            result["visibility_m"] = int(vis_m.group(1))
            continue
        cloud = re.match(r"^(FEW|SCT|BKN|OVC|CLR|SKC|NSC|VV)(\d{3})?$", token)
        if cloud:
            result["clouds"].append(
                {
                    "code": cloud.group(1),
                    "meaning": _CLOUD_CODES.get(cloud.group(1)),
                    "height_ft": int(cloud.group(2)) * 100 if cloud.group(2) else None,
                }
            )
            continue
        temp = re.match(r"^(M?\d{2})/(M?\d{2})$", token)
        if temp:
            result["temperature_c"] = int(temp.group(1).replace("M", "-"))
            result["dewpoint_c"] = int(temp.group(2).replace("M", "-"))
            continue
        qnh = re.match(r"^Q(\d{4})$", token)
        if qnh:
            result["qnh_hpa"] = int(qnh.group(1))
            continue
        alt = re.match(r"^A(\d{4})$", token)
        if alt:
            result["qnh_hpa"] = round(int(alt.group(1)) * 0.0338639, 1)
            continue
        if re.match(r"^[+-]?[A-Z]{2,}$", token) and token not in ("RMK",):
            result["weather"].append(token)
            continue
        if token == "RMK":
            result["remarks"] = " ".join(tokens[tokens.index(token) + 1:])
            break
    return _success("awc", None, **result)


def sigint_taf_decode(taf_text: str) -> dict[str, Any]:
    """Decodifica um TAF em campos legíveis (offline)."""
    text = _require_text(taf_text, "TAF")
    tokens = text.split()
    if len(tokens) < 4:
        raise ValidationError("TAF muito curto para decodificar")
    result: dict[str, Any] = {
        "raw": text,
        "station": None,
        "issue_time": None,
        "valid_from": None,
        "valid_to": None,
        "wind_direction_deg": None,
        "wind_speed_kt": None,
        "wind_gust_kt": None,
        "visibility_m": None,
        "weather": [],
        "clouds": [],
        "temperature_c": None,
        "changes": [],
    }
    index = 0
    if tokens[0] == "TAF":
        index = 1
    if index < len(tokens) and tokens[index] in ("AMD", "COR"):
        index += 1
    if index < len(tokens) and re.match(r"^[A-Z]{4}$", tokens[index]):
        result["station"] = tokens[index]
        index += 1
    if index < len(tokens) and re.match(r"^\d{6}Z$", tokens[index]):
        result["issue_time"] = tokens[index]
        index += 1
    if index < len(tokens):
        validity = re.match(r"^(\d{4})/(\d{4})$", tokens[index])
        if validity:
            result["valid_from"] = validity.group(1)
            result["valid_to"] = validity.group(2)
            index += 1
    current_change: dict[str, Any] | None = None
    for token in tokens[index:]:
        if token in ("TEMPO", "BECMG", "FM", "PROB30", "PROB40"):
            current_change = {"type": token, "tokens": []}
            result["changes"].append(current_change)
            continue
        if current_change is not None:
            current_change["tokens"].append(token)
            continue
        wind = _WIND_RE.match(token)
        if wind:
            result["wind_direction_deg"] = None if wind.group(1) == "VRB" else int(wind.group(1))
            result["wind_speed_kt"] = int(wind.group(2))
            if wind.group(4):
                result["wind_gust_kt"] = int(wind.group(4))
            continue
        if token == "CAVOK":
            result["visibility_m"] = 10000
            continue
        vis_m = re.match(r"^(\d{4})$", token)
        if vis_m:
            result["visibility_m"] = int(vis_m.group(1))
            continue
        cloud = re.match(r"^(FEW|SCT|BKN|OVC|CLR|SKC|NSC|VV)(\d{3})?$", token)
        if cloud:
            result["clouds"].append(
                {
                    "code": cloud.group(1),
                    "meaning": _CLOUD_CODES.get(cloud.group(1)),
                    "height_ft": int(cloud.group(2)) * 100 if cloud.group(2) else None,
                }
            )
            continue
        temp = re.match(r"^TX(M?\d{2})/(\d{4})Z$", token)
        if temp:
            result["temperature_c"] = int(temp.group(1).replace("M", "-"))
            continue
        if re.match(r"^[+-]?[A-Z]{2,}$", token):
            result["weather"].append(token)
            continue
    return _success("awc", None, **result)


# ---------------------------------------------------------------------------
# FAA — NASR, registro de aeronaves, obstáculos


def _faa_dataset_rows(
    dataset: str | bytes,
    filename_hint: str = "data.csv",
) -> list[dict[str, str]]:
    """Lê um dataset FAA (CSV ou ZIP com CSV) como linhas de dict."""
    if isinstance(dataset, bytes):
        try:
            with zipfile.ZipFile(io.BytesIO(dataset)) as archive:
                names = [
                    name for name in archive.namelist()
                    if name.lower().endswith(".csv")
                ]
                if not names:
                    raise ValidationError("o ZIP do dataset FAA não tem CSV")
                text = archive.read(names[0]).decode("utf-8", errors="replace")
                return list(csv.DictReader(io.StringIO(text)))
        except zipfile.BadZipFile as exc:
            raise ValidationError(f"dataset FAA inválido (ZIP quebrado): {exc}") from exc
    if isinstance(dataset, str):
        return list(csv.DictReader(io.StringIO(dataset)))
    raise ValidationError("o dataset FAA precisa ser texto CSV ou bytes ZIP")


def sigint_faa_airport_data(
    dataset: str | bytes, icao: str
) -> dict[str, Any]:
    """Aeroporto por ICAO no dataset local FAA NASR (APT)."""
    code = _validate_icao(icao)
    rows = _faa_dataset_rows(dataset)
    for row in rows:
        value = (row.get("ARPT_ID") or row.get("ICAO_ID") or row.get("LOC_ID") or "").strip().upper()
        if value == code:
            return _success(
                "faa_nasr", None, found=True, icao=code,
                airport={
                    "id": value,
                    "name": row.get("ARPT_NAME") or row.get("NAME"),
                    "city": row.get("CITY"),
                    "state": row.get("STATE"),
                    "country": row.get("COUNTRY"),
                    "latitude": _as_float(row.get("LAT_DEC") or row.get("LATITUDE")),
                    "longitude": _as_float(row.get("LONG_DEC") or row.get("LONGITUDE")),
                    "elevation_ft": _as_float(row.get("ELEV") or row.get("ELEVATION")),
                    "type": row.get("ARPT_TYPE") or row.get("TYPE"),
                },
            )
    return _success("faa_nasr", None, found=False, icao=code)


def sigint_faa_aircraft_registry_search(
    query: str,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no registro de aeronaves FAA por matrícula ou nome."""
    text = _require_text(query, "busca")
    count = _validate_limit(limit, "limit", 100, 20)
    url = (
        f"{_FAA_REGISTRY}/NNumberInquiry"
        f"?NNumbertxt={quote(text.upper())}"
    )
    page, err = _fetch_text(
        "faa_registry", url, _FAA_REGISTRY_HOSTS, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    results: list[dict[str, Any]] = []
    rows = re.findall(
        r"<tr[^>]*>(.*?)</tr>", page, flags=re.IGNORECASE | re.DOTALL
    )
    for row in rows:
        cells = [
            _strip_html(cell)
            for cell in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, flags=re.IGNORECASE | re.DOTALL)
        ]
        if cells and re.match(r"^N\d{1,5}[A-Z]{0,2}$", cells[0]):
            results.append(
                {
                    "n_number": cells[0],
                    "manufacturer": cells[1] if len(cells) > 1 else None,
                    "model": cells[2] if len(cells) > 2 else None,
                    "owner": cells[3] if len(cells) > 3 else None,
                }
            )
        if len(results) >= count:
            break
    return _success(
        "faa_registry", None, query=text, results=results,
        count=len(results),
    )


def sigint_faa_obstacle_near(
    dataset: str | bytes,
    lat: float,
    lon: float,
    radius_km: float = 10.0,
    limit: int = 50,
) -> dict[str, Any]:
    """Obstáculos perto de um ponto no dataset local FAA DOF."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 500.0)
    count = _validate_limit(limit, "limit", 500, 50)
    rows = _faa_dataset_rows(dataset)
    obstacles: list[dict[str, Any]] = []
    for row in rows:
        olat = _as_float(row.get("LAT_DEC") or row.get("LATITUDE"))
        olon = _as_float(row.get("LONG_DEC") or row.get("LONGITUDE"))
        if olat is None or olon is None:
            continue
        dist = _haversine_km(latitude, longitude, olat, olon)
        if dist > radius:
            continue
        obstacles.append(
            {
                "latitude": olat,
                "longitude": olon,
                "distance_km": round(dist, 2),
                "height_ft": _as_float(row.get("HEIGHT_AGL") or row.get("HEIGHT")),
                "type": row.get("TYPE") or row.get("OBSTACLE_TYPE"),
                "id": row.get("OAS_ID") or row.get("ID"),
            }
        )
    obstacles.sort(key=lambda o: o["distance_km"])
    return _success(
        "faa_dof", None, latitude=latitude, longitude=longitude,
        radius_km=radius, obstacles=obstacles[:count],
        count=len(obstacles[:count]),
    )


def sigint_faa_comm_frequency_search(
    dataset: str | bytes,
    icao: str,
    limit: int = 50,
) -> dict[str, Any]:
    """Frequências de comunicação de um aeroporto no dataset local FAA NASR."""
    code = _validate_icao(icao)
    count = _validate_limit(limit, "limit", 500, 50)
    rows = _faa_dataset_rows(dataset)
    frequencies: list[dict[str, Any]] = []
    for row in rows:
        value = (row.get("ARPT_ID") or row.get("ICAO_ID") or row.get("LOC_ID") or "").strip().upper()
        if value != code:
            continue
        freq = _as_float(row.get("FREQ") or row.get("FREQUENCY") or row.get("COMM_FREQ"))
        if freq is None:
            continue
        frequencies.append(
            {
                "frequency_mhz": freq,
                "type": row.get("COMM_TYPE") or row.get("TYPE"),
                "use": row.get("COMM_USE") or row.get("USE"),
                "sector": row.get("SECTOR"),
            }
        )
    return _success(
        "faa_nasr", None, icao=code, frequencies=frequencies[:count],
        count=len(frequencies[:count]),
    )


# ---------------------------------------------------------------------------
# Extras — tabela de sinais, plano de bandas, SigIDWiki, FCC ULS


_SIGNAL_TABLE = [
    {"name": "ADS-B (1090ES)", "frequency_mhz": 1090.0, "band": "L", "modulation": "PPM", "use": "Transponder de aeronaves"},
    {"name": "AIS (canal A)", "frequency_mhz": 161.975, "band": "VHF", "modulation": "GMSK", "use": "Navios"},
    {"name": "AIS (canal B)", "frequency_mhz": 162.025, "band": "VHF", "modulation": "GMSK", "use": "Navios"},
    {"name": "ACARS (VHF)", "frequency_mhz": 131.550, "band": "VHF", "modulation": "MSK", "use": "Datalink aeronáutico"},
    {"name": "VDL Modo 2", "frequency_mhz": 136.975, "band": "VHF", "modulation": "D8PSK", "use": "Datalink aeronáutico"},
    {"name": "HFDL", "frequency_mhz": 8.988, "band": "HF", "modulation": "PSK", "use": "Datalink aeronáutico em HF"},
    {"name": "APRS (144.39 MHz)", "frequency_mhz": 144.390, "band": "VHF", "modulation": "AFSK 1200", "use": "Pacote de radioamador"},
    {"name": "APRS (144.80 MHz)", "frequency_mhz": 144.800, "band": "VHF", "modulation": "AFSK 1200", "use": "Pacote de radioamador (Europa)"},
    {"name": "DMR (446 MHz)", "frequency_mhz": 446.0, "band": "UHF", "modulation": "4FSK", "use": "Rádio digital"},
    {"name": "TETRA", "frequency_mhz": 380.0, "band": "UHF", "modulation": "π/4-DQPSK", "use": "Rádio troncalizado (emergência)"},
    {"name": "GSM 900 (downlink)", "frequency_mhz": 935.0, "band": "UHF", "modulation": "GMSK", "use": "Celular 2G"},
    {"name": "LTE (banda 7, downlink)", "frequency_mhz": 2620.0, "band": "SHF", "modulation": "OFDM", "use": "Celular 4G"},
    {"name": "GPS L1", "frequency_mhz": 1575.42, "band": "L", "modulation": "BPSK", "use": "Navegação por satélite"},
    {"name": "GPS L2", "frequency_mhz": 1227.60, "band": "L", "modulation": "BPSK", "use": "Navegação por satélite"},
    {"name": "GLONASS L1", "frequency_mhz": 1602.0, "band": "L", "modulation": "FDMA", "use": "Navegação por satélite"},
    {"name": "Galileo E1", "frequency_mhz": 1575.42, "band": "L", "modulation": "CBOC", "use": "Navegação por satélite"},
    {"name": "Inmarsat (L-band)", "frequency_mhz": 1525.0, "band": "L", "modulation": "BPSK", "use": "Satélite marítimo/aeronáutico"},
    {"name": "Iridium (downlink)", "frequency_mhz": 1616.0, "band": "L", "modulation": "QPSK", "use": "Satélite (voz/dados)"},
    {"name": "NOAA APT (137 MHz)", "frequency_mhz": 137.62, "band": "VHF", "modulation": "FM", "use": "Imagem de satélite meteorológico"},
    {"name": "METEOR-M2 (LRPT)", "frequency_mhz": 137.9, "band": "VHF", "modulation": "QPSK", "use": "Imagem de satélite meteorológico"},
    {"name": "GOES (EMWIN)", "frequency_mhz": 1694.1, "band": "L", "modulation": "BPSK", "use": "Dados meteorológicos"},
    {"name": "ISS (voz, downlink)", "frequency_mhz": 145.800, "band": "VHF", "modulation": "FM", "use": "Rádio amador (ARISS)"},
    {"name": "ISS (packet, downlink)", "frequency_mhz": 145.825, "band": "VHF", "modulation": "AX.25", "use": "Rádio amador (ARISS)"},
    {"name": "SatNOGS (UHF)", "frequency_mhz": 435.0, "band": "UHF", "modulation": "vária", "use": "Telemetria de satélites"},
    {"name": "WWV (tempo)", "frequency_mhz": 10.0, "band": "HF", "modulation": "AM", "use": "Sinal de tempo (NIST)"},
    {"name": "DCF77 (tempo)", "frequency_mhz": 0.0775, "band": "LF", "modulation": "AM", "use": "Sinal de tempo (Alemanha)"},
    {"name": "Rádio FM (88–108 MHz)", "frequency_mhz": 98.0, "band": "VHF", "modulation": "FM", "use": "Radiodifusão"},
    {"name": "TV digital (UHF)", "frequency_mhz": 600.0, "band": "UHF", "modulation": "OFDM", "use": "Televisão digital"},
    {"name": "Wi-Fi 2.4 GHz", "frequency_mhz": 2437.0, "band": "S", "modulation": "OFDM", "use": "Rede sem fio"},
    {"name": "Wi-Fi 5 GHz", "frequency_mhz": 5180.0, "band": "C", "modulation": "OFDM", "use": "Rede sem fio"},
    {"name": "Bluetooth", "frequency_mhz": 2440.0, "band": "S", "modulation": "GFSK", "use": "Rede pessoal"},
    {"name": "LoRa (915 MHz)", "frequency_mhz": 915.0, "band": "UHF", "modulation": "CSS", "use": "IoT"},
    {"name": "LoRa (868 MHz)", "frequency_mhz": 868.0, "band": "UHF", "modulation": "CSS", "use": "IoT (Europa)"},
    {"name": "ELT (121.5 MHz)", "frequency_mhz": 121.5, "band": "VHF", "modulation": "AM", "use": "Emergência aeronáutica"},
    {"name": "ELT (406 MHz)", "frequency_mhz": 406.0, "band": "UHF", "modulation": "PSK", "use": "Emergência (COSPAS-SARSAT)"},
    {"name": "VOR (108–118 MHz)", "frequency_mhz": 113.0, "band": "VHF", "modulation": "AM", "use": "Navegação aeronáutica"},
    {"name": "ILS (localizador)", "frequency_mhz": 110.0, "band": "VHF", "modulation": "AM", "use": "Pouso por instrumentos"},
    {"name": "DME", "frequency_mhz": 1000.0, "band": "L", "modulation": "PPM", "use": "Medida de distância"},
    {"name": "Radar meteorológico (S-band)", "frequency_mhz": 2800.0, "band": "S", "modulation": "pulsada", "use": "Radar de tempo"},
    {"name": "Radar ATC (L-band)", "frequency_mhz": 1300.0, "band": "L", "modulation": "pulsada", "use": "Radar de controle aéreo"},
]


def sigint_signal_table(
    frequency_mhz: float | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Tabela de sinais conhecidos (offline); filtra por frequência próxima."""
    count = _validate_limit(limit, "limit", 100, 50)
    if frequency_mhz is None:
        return _success(
            "sigidwiki", None, signals=_SIGNAL_TABLE[:count],
            count=len(_SIGNAL_TABLE[:count]),
        )
    if isinstance(frequency_mhz, bool) or not isinstance(frequency_mhz, (int, float)):
        raise ValidationError("frequency_mhz precisa ser um número")
    freq = float(frequency_mhz)
    if freq <= 0:
        raise ValidationError("frequency_mhz precisa ser maior que zero")
    ranked = sorted(
        _SIGNAL_TABLE,
        key=lambda s: abs(s["frequency_mhz"] - freq),
    )
    return _success(
        "sigidwiki", None, frequency_mhz=freq,
        signals=ranked[:count], count=len(ranked[:count]),
    )


_BAND_PLAN = [
    {"name": "VLF", "range_mhz": (0.003, 0.03), "wavelength": "100 km – 10 km", "use": "Comunicação submarina, tempo"},
    {"name": "LF", "range_mhz": (0.03, 0.3), "wavelength": "10 km – 1 km", "use": "Navegação, tempo (DCF77), AM de onda longa"},
    {"name": "MF", "range_mhz": (0.3, 3.0), "wavelength": "1 km – 100 m", "use": "AM, navegação (NDB), marítimo"},
    {"name": "HF", "range_mhz": (3.0, 30.0), "wavelength": "100 m – 10 m", "use": "Ondas curtas, amador, aeronáutico, marítimo"},
    {"name": "VHF", "range_mhz": (30.0, 300.0), "wavelength": "10 m – 1 m", "use": "FM, TV, aeronáutico, amador, marítimo"},
    {"name": "UHF", "range_mhz": (300.0, 3000.0), "wavelength": "1 m – 10 cm", "use": "TV, celular, GPS, satélite, amador"},
    {"name": "SHF", "range_mhz": (3000.0, 30000.0), "wavelength": "10 cm – 1 cm", "use": "Wi-Fi, radar, satélite, micro-ondas"},
    {"name": "EHF", "range_mhz": (30000.0, 300000.0), "wavelength": "1 cm – 1 mm", "use": "Radar, satélite, 5G mmWave"},
]


def sigint_band_plan(frequency_mhz: float | None = None) -> dict[str, Any]:
    """Plano de bandas do espectro (offline, UIT art. 5)."""
    if frequency_mhz is None:
        return _success(
            "sigidwiki", None,
            bands=[
                {
                    "name": band["name"],
                    "range_mhz": list(band["range_mhz"]),
                    "wavelength": band["wavelength"],
                    "use": band["use"],
                }
                for band in _BAND_PLAN
            ],
            count=len(_BAND_PLAN),
        )
    if isinstance(frequency_mhz, bool) or not isinstance(frequency_mhz, (int, float)):
        raise ValidationError("frequency_mhz precisa ser um número")
    freq = float(frequency_mhz)
    if freq <= 0:
        raise ValidationError("frequency_mhz precisa ser maior que zero")
    for band in _BAND_PLAN:
        low, high = band["range_mhz"]
        if low <= freq < high:
            wavelength_m = 299792458.0 / (freq * 1_000_000.0)
            return _success(
                "sigidwiki", None, frequency_mhz=freq,
                band=band["name"], range_mhz=list(band["range_mhz"]),
                wavelength_m=round(wavelength_m, 3),
                wavelength=band["wavelength"], use=band["use"],
                found=True,
            )
    return _success(
        "sigidwiki", None, frequency_mhz=freq, found=False,
        reason="frequência fora das bandas catalogadas",
    )


def sigint_sigidwiki_search_url(query: str) -> dict[str, Any]:
    """URL de busca no SigIDWiki para um nome de sinal (sem baixar dados)."""
    text = _require_text(query, "busca")
    url = f"{_SIGIDWIKI_API}?action=query&list=search&srsearch={quote(text)}&format=json"
    return _success(
        "sigidwiki", None, query=text, url=url,
        note="O SigIDWiki é uma wiki de identificação de sinais; a busca é "
        "feita pela API MediaWiki pública.",
    )


def sigint_fcc_uls_search(
    query: str,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de licença no FCC ULS (License View API)."""
    text = _require_text(query, "busca")
    count = _validate_limit(limit, "limit", 100, 20)
    url = (
        f"{_FCC_API}/search"
        f"?format=json&searchValue={quote(text)}"
    )
    data, err = _fetch_json(
        "fcc_uls", url, _FCC_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    if isinstance(data, dict):
        raw = data.get("Licenses") or data.get("licenses") or data.get("results") or []
    else:
        raw = _as_list(data)
    licenses = [
        {
            "callsign": item.get("callsign") or item.get("callSign"),
            "licensee": item.get("licensee") or item.get("licName"),
            "service": item.get("serviceDesc") or item.get("service"),
            "status": item.get("statusDesc") or item.get("status"),
            "grant_date": item.get("grantDate"),
            "expired_date": item.get("expiredDate"),
            "frequency_mhz": _as_float(item.get("frequency")),
        }
        for item in raw if isinstance(item, dict)
    ]
    return _success(
        "fcc_uls", None, query=text, licenses=licenses[:count],
        count=len(licenses[:count]),
    )
