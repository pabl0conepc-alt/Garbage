"""Transporte e voos/navios (área 16 da expansão OSINT do Garbeige).

Conectores passivos de fontes públicas e gratuitas de aviação e
navegação marítima: posições ADS-B de aeronaves (OpenSky, adsb.fi,
ADS-B Exchange, Airplanes.live, Airframes, ADS-B.NL), voos e
aeroportos (Flightradar24, FlightAware AeroAPI), navios e AIS
(MarineTraffic, VesselFinder, AISHub) e atividade de pesca
(Global Fishing Watch).

Limitação LGPD: só são usados dados públicos de posições e
identificação de aeronaves e embarcações (transmissões ADS-B/AIS e
registros públicos). Nada aqui identifica pessoas, cruza dados
pessoais, burla autenticação ou acessa dado restrito. Posições de
aeronaves e navios são dados de transmissão pública; use apenas para
investigação lícita, com finalidade legítima. As chaves de API, quando
existirem, vêm de variáveis de ambiente e nunca são fixadas no código.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "opensky_states_in_area",
    "opensky_aircraft_state",
    "opensky_flights_by_aircraft",
    "adsbfi_aircraft_by_hex",
    "adsbfi_aircraft_by_callsign",
    "adsbfi_aircraft_near",
    "adsbfi_military_aircraft",
    "adsbexchange_aircraft_by_hex",
    "adsbexchange_aircraft_by_callsign",
    "adsbexchange_aircraft_near",
    "flightradar24_live_flight",
    "flightradar24_live_positions",
    "flightradar24_flight_summary",
    "flightradar24_airport",
    "flightaware_flight",
    "flightaware_airport",
    "flightaware_flights_search",
    "marinetraffic_vessel_search_url",
    "marinetraffic_vessel_url",
    "marinetraffic_vessel_by_mmsi",
    "vesselfinder_vessel_search_url",
    "vesselfinder_vessel_by_mmsi",
    "gfw_vessel_search",
    "gfw_vessel",
    "airframes_aircraft_by_icao",
    "airframes_aircraft_by_tail",
    "airframes_airline",
    "airframes_airport",
    "adsb_nl_aircraft_url",
    "adsb_nl_map_url",
    "airplanes_live_aircraft_by_hex",
    "airplanes_live_aircraft_by_callsign",
    "airplanes_live_aircraft_near",
    "airplanes_live_aircraft_by_registration",
    "aishub_vessels_in_area",
    "aishub_vessel_by_mmsi",
]

SOURCES: dict[str, dict] = {
    "opensky": {
        "name": "OpenSky Network",
        "url": "https://opensky-network.org",
        "needs_key": False,
        "free_tier": "anônimo limitado; OAuth2 grátis (OPENSKY_CLIENT_ID/OPENSKY_CLIENT_SECRET) amplia o limite",
        "functions": [
            "opensky_states_in_area",
            "opensky_aircraft_state",
            "opensky_flights_by_aircraft",
        ],
    },
    "adsbfi": {
        "name": "adsb.fi",
        "url": "https://adsb.fi",
        "needs_key": False,
        "free_tier": "grátis, sem chave (1 req/s)",
        "functions": [
            "adsbfi_aircraft_by_hex",
            "adsbfi_aircraft_by_callsign",
            "adsbfi_aircraft_near",
            "adsbfi_military_aircraft",
        ],
    },
    "adsbexchange": {
        "name": "ADS-B Exchange",
        "url": "https://adsbexchange.com",
        "needs_key": True,
        "free_tier": "free tier com chave (ADSBEXCHANGE_API_KEY)",
        "functions": [
            "adsbexchange_aircraft_by_hex",
            "adsbexchange_aircraft_by_callsign",
            "adsbexchange_aircraft_near",
        ],
    },
    "flightradar24": {
        "name": "Flightradar24",
        "url": "https://www.flightradar24.com",
        "needs_key": True,
        "free_tier": "API por créditos; token via FLIGHTRADAR24_API_KEY",
        "functions": [
            "flightradar24_live_flight",
            "flightradar24_live_positions",
            "flightradar24_flight_summary",
            "flightradar24_airport",
        ],
    },
    "flightaware": {
        "name": "FlightAware AeroAPI",
        "url": "https://flightaware.com",
        "needs_key": True,
        "free_tier": "tier pessoal via FLIGHTAWARE_API_KEY",
        "functions": [
            "flightaware_flight",
            "flightaware_airport",
            "flightaware_flights_search",
        ],
    },
    "marinetraffic": {
        "name": "MarineTraffic",
        "url": "https://www.marinetraffic.com",
        "needs_key": False,
        "free_tier": "busca web grátis; API paga opcional (MARINETRAFFIC_API_KEY)",
        "functions": [
            "marinetraffic_vessel_search_url",
            "marinetraffic_vessel_url",
            "marinetraffic_vessel_by_mmsi",
        ],
    },
    "vesselfinder": {
        "name": "VesselFinder",
        "url": "https://vesselfinder.com",
        "needs_key": False,
        "free_tier": "busca web grátis; API com chave (VESSELFINDER_API_KEY)",
        "functions": [
            "vesselfinder_vessel_search_url",
            "vesselfinder_vessel_by_mmsi",
        ],
    },
    "gfw": {
        "name": "Global Fishing Watch",
        "url": "https://globalfishingwatch.org",
        "needs_key": True,
        "free_tier": "token grátis mediante cadastro (GFW_API_TOKEN)",
        "functions": [
            "gfw_vessel_search",
            "gfw_vessel",
        ],
    },
    "airframes": {
        "name": "Airframes",
        "url": "https://airframes.io",
        "needs_key": False,
        "free_tier": "endpoints públicos sem chave; chave opcional (AIRFRAMES_API_KEY) amplia o limite",
        "functions": [
            "airframes_aircraft_by_icao",
            "airframes_aircraft_by_tail",
            "airframes_airline",
            "airframes_airport",
        ],
    },
    "adsb_nl": {
        "name": "ADS-B.NL",
        "url": "https://ads-b.nl",
        "needs_key": False,
        "free_tier": "só web, sem API (funções devolvem a URL de consulta)",
        "functions": [
            "adsb_nl_aircraft_url",
            "adsb_nl_map_url",
        ],
    },
    "airplanes_live": {
        "name": "Airplanes.live",
        "url": "https://airplanes.live",
        "needs_key": False,
        "free_tier": "grátis, sem chave (1 req/s)",
        "functions": [
            "airplanes_live_aircraft_by_hex",
            "airplanes_live_aircraft_by_callsign",
            "airplanes_live_aircraft_near",
            "airplanes_live_aircraft_by_registration",
        ],
    },
    "aishub": {
        "name": "AISHub",
        "url": "https://aishub.net",
        "needs_key": True,
        "free_tier": "recíproco: só funciona para quem contribui com receptor AIS (AISHUB_USERNAME); 1 req/min",
        "functions": [
            "aishub_vessels_in_area",
            "aishub_vessel_by_mmsi",
        ],
    },
}

# ---------------------------------------------------------------------------
# Constantes de endpoints
# ---------------------------------------------------------------------------

_OPENSKY_API = "https://opensky-network.org/api"
_OPENSKY_HOSTS = ("opensky-network.org",)
_OPENSKY_TOKEN_URL = (
    "https://auth.opensky-network.org/auth/realms/opensky-network"
    "/protocol/openid-connect/token"
)
_OPENSKY_TOKEN_HOSTS = ("auth.opensky-network.org",)

_ADSBFI_API = "https://opendata.adsb.fi/api"
_ADSBFI_HOSTS = ("opendata.adsb.fi",)

_ADSBEXCHANGE_API = "https://gateway.adsbexchange.com/api/aircraft/v2"
_ADSBEXCHANGE_HOSTS = ("gateway.adsbexchange.com",)

_FR24_API = "https://fr24api.flightradar24.com/api"
_FR24_HOSTS = ("fr24api.flightradar24.com",)

_FLIGHTAWARE_API = "https://aeroapi.flightaware.com/aeroapi"
_FLIGHTAWARE_HOSTS = ("aeroapi.flightaware.com",)

_MARINETRAFFIC_API = "https://services.marinetraffic.com/api"
_MARINETRAFFIC_HOSTS = ("services.marinetraffic.com",)

_VESSELFINDER_API = "https://api.vesselfinder.com"
_VESSELFINDER_HOSTS = ("api.vesselfinder.com",)

_GFW_API = "https://gateway.api.globalfishingwatch.org/v3"
_GFW_HOSTS = ("gateway.api.globalfishingwatch.org",)
_GFW_DATASET = "public-global-vessel-identity:latest"

_AIRFRAMES_API = "https://api.airframes.io/v1"
_AIRFRAMES_HOSTS = ("api.airframes.io",)

_AIRPLANES_LIVE_API = "https://api.airplanes.live/v2"
_AIRPLANES_LIVE_HOSTS = ("api.airplanes.live",)

_AISHUB_API = "https://data.aishub.net/ws.php"
_AISHUB_HOSTS = ("data.aishub.net",)

_MAX_ADSB_DIST_NM = 250
_MAX_RESULTS = 100

_ICAO24_RE = re.compile(r"\A[0-9a-fA-F]{6}\Z")
_CALLSIGN_RE = re.compile(r"\A[A-Za-z0-9]{1,8}\Z")
_REGISTRATION_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9-]{0,9}\Z")
_MMSI_RE = re.compile(r"\A[0-9]{9}\Z")
_AIRPORT_RE = re.compile(r"\A[A-Za-z]{3,4}\Z")
_AIRLINE_ICAO_RE = re.compile(r"\A[A-Za-z]{3}\Z")
_FLIGHT_RE = re.compile(r"\A[A-Za-z]{2,3}[0-9]{1,4}[A-Za-z]?\Z")
_IDENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9-]{0,15}\Z")
_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

# Cache simples do token OAuth2 do OpenSky (token + expiração em monotonic).
_OPENSKY_TOKEN: dict[str, Any] = {"token": None, "expires_at": 0.0}


# ---------------------------------------------------------------------------
# Validação de entrada (erro local -> ValidationError)
# ---------------------------------------------------------------------------

def _require_text(value: Any, field: str) -> str:
    """Normaliza texto de entrada; levanta ``ValidationError`` se vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} vazio ou inválido", field=field)
    return value.strip()


def _validate_icao24(value: Any) -> str:
    """Valida um endereço ICAO 24 bits (6 dígitos hex) e devolve em minúsculas."""
    text = _require_text(value, "icao24")
    if not _ICAO24_RE.fullmatch(text):
        raise ValidationError(
            f"icao24 inválido (esperava 6 dígitos hex): {value!r}", field="icao24"
        )
    return text.lower()


def _validate_callsign(value: Any) -> str:
    """Valida um callsign de voo (até 8 caracteres alfanuméricos)."""
    text = _require_text(value, "callsign").upper()
    if not _CALLSIGN_RE.fullmatch(text):
        raise ValidationError(f"callsign inválido: {value!r}", field="callsign")
    return text


def _validate_registration(value: Any) -> str:
    """Valida uma matrícula de aeronave (ex.: N12345, PR-ABC)."""
    text = _require_text(value, "registration").upper()
    if not _REGISTRATION_RE.fullmatch(text):
        raise ValidationError(f"matrícula inválida: {value!r}", field="registration")
    return text


def _validate_lat_lon(lat: Any, lon: Any) -> tuple[float, float]:
    """Valida latitude/longitude numéricas dentro dos limites geográficos."""
    try:
        lat_f, lon_f = float(lat), float(lon)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValidationError("latitude/longitude devem ser números", field="lat") from exc
    if not -90.0 <= lat_f <= 90.0:
        raise ValidationError(f"latitude fora do intervalo [-90, 90]: {lat!r}", field="lat")
    if not -180.0 <= lon_f <= 180.0:
        raise ValidationError(f"longitude fora do intervalo [-180, 180]: {lon!r}", field="lon")
    return lat_f, lon_f


def _validate_bbox(lamin: Any, lomin: Any, lamax: Any, lomax: Any) -> tuple[float, float, float, float]:
    """Valida uma caixa delimitadora (sul < norte, oeste < leste)."""
    lamin_f, lomin_f = _validate_lat_lon(lamin, lomin)
    lamax_f, lomax_f = _validate_lat_lon(lamax, lomax)
    if lamin_f >= lamax_f:
        raise ValidationError("lamin deve ser menor que lamax", field="lamin")
    if lomin_f >= lomax_f:
        raise ValidationError("lomin deve ser menor que lomax", field="lomin")
    return lamin_f, lomin_f, lamax_f, lomax_f


def _validate_dist_nm(dist: Any) -> float:
    """Valida um raio de busca em milhas náuticas (1..250)."""
    try:
        dist_f = float(dist)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValidationError("distância deve ser um número", field="dist") from exc
    if not 1.0 <= dist_f <= _MAX_ADSB_DIST_NM:
        raise ValidationError(
            f"distância fora do intervalo [1, {_MAX_ADSB_DIST_NM}] milhas náuticas: {dist!r}",
            field="dist",
        )
    return dist_f


def _validate_mmsi(value: Any) -> str:
    """Valida um MMSI (9 dígitos)."""
    text = _require_text(value, "mmsi")
    if not _MMSI_RE.fullmatch(text):
        raise ValidationError(f"MMSI inválido (esperava 9 dígitos): {value!r}", field="mmsi")
    return text


def _validate_airport_code(value: Any) -> str:
    """Valida um código de aeroporto IATA (3) ou ICAO (4 letras)."""
    text = _require_text(value, "airport").upper()
    if not _AIRPORT_RE.fullmatch(text):
        raise ValidationError(f"código de aeroporto inválido: {value!r}", field="airport")
    return text


def _validate_date(value: Any, field: str) -> str:
    """Valida uma data ISO (AAAA-MM-DD)."""
    text = _require_text(value, field)
    if not _DATE_RE.fullmatch(text):
        raise ValidationError(f"data inválida (esperava AAAA-MM-DD): {value!r}", field=field)
    return text


def _validate_limit(limit: Any) -> int:
    """Valida um limite de resultados (1..100)."""
    try:
        value = int(limit)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValidationError("limit deve ser um número inteiro", field="limit") from exc
    if isinstance(limit, bool) or not 1 <= value <= _MAX_RESULTS:
        raise ValidationError(f"limit fora do intervalo [1, {_MAX_RESULTS}]: {limit!r}", field="limit")
    return value


# ---------------------------------------------------------------------------
# Infraestrutura de requisição (erro remoto -> dict, nunca exceção)
# ---------------------------------------------------------------------------

def _retry_after(headers: dict[str, str] | None) -> str | None:
    """Lê o cabeçalho Retry-After sem depender da caixa (case-insensitive)."""
    for key, value in (headers or {}).items():
        if key.lower() == "retry-after":
            return str(value)
    return None


def _fail(source: str, error: str, *, status: int | None = None,
          rate_limited: bool = False, retry_after: str | None = None,
          extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Monta o retorno de erro remoto padrão do módulo."""
    result: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        result["status"] = status
    if rate_limited:
        result["rate_limited"] = True
    if retry_after is not None:
        result["retry_after"] = retry_after
    if extra:
        result.update(extra)
    return result


def _ok(source: str, **data: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso padrão do módulo."""
    return {"source": source, "ok": True, **data}


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    source: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
    timeout: float = 20.0,
) -> tuple[Any | None, dict[str, Any] | None]:
    """Busca JSON via ``fetcher``.

    Devolve ``(dados, None)`` no sucesso ou ``(None, erro)`` em qualquer
    falha remota (HTTP 4xx/5xx, JSON inválido, timeout). O ``erro`` já é
    um dict pronto para o retorno público, com ``rate_limited`` e
    ``retry_after`` quando a fonte limitou a requisição.
    """
    fetch = fetcher or FETCH
    try:
        result = fetch(
            url,
            method=method,
            headers={"Accept": "application/json", **(headers or {})},
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
        )
    except NetworkError as exc:
        return None, _fail(source, f"falha de rede ao consultar a fonte: {exc}")
    except Exception as exc:  # noqa: BLE001 - qualquer falha do transporte vira erro remoto
        return None, _fail(source, f"falha de rede ao consultar a fonte: {exc}")
    retry_after = _retry_after(result.headers)
    if result.status == 429:
        detail = "a fonte limitou as requisições (HTTP 429)"
        if retry_after is not None:
            detail += f"; tente novamente após {retry_after} s"
        return None, _fail(
            source, detail, status=429, rate_limited=True, retry_after=retry_after
        )
    if result.status == 401:
        return None, _fail(source, "não autorizado (HTTP 401): credencial ausente ou inválida", status=401)
    if result.status == 403:
        return None, _fail(source, "acesso negado pela fonte (HTTP 403)", status=403)
    if result.status == 404:
        return None, _fail(source, "não encontrado na fonte (HTTP 404)", status=404)
    if result.status >= 400:
        return None, _fail(source, f"a fonte respondeu HTTP {result.status}", status=result.status)
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, "a fonte retornou JSON inválido", status=result.status)


def _env_key(name: str) -> str | None:
    """Lê uma chave de API do ambiente (vazia conta como ausente)."""
    value = os.environ.get(name)
    return value.strip() if value and value.strip() else None


def _missing_key(source: str, env_name: str, hint: str = "") -> dict[str, Any]:
    """Retorno padrão quando a chave de API não está configurada."""
    detail = f"chave de API não configurada (defina a variável de ambiente {env_name})"
    if hint:
        detail += f"; {hint}"
    return _fail(source, detail)


# ---------------------------------------------------------------------------
# Normalização de registros ADS-B (formato v2: adsb.fi / airplanes.live)
# ---------------------------------------------------------------------------

def _simplify_adsb_aircraft(raw: dict[str, Any]) -> dict[str, Any]:
    """Resume um registro de aeronave no formato ADS-B v2 (readsb)."""
    return {
        "hex": raw.get("hex"),
        "flight": (raw.get("flight") or "").strip() or None,
        "registration": raw.get("r"),
        "type": raw.get("t"),
        "lat": raw.get("lat"),
        "lon": raw.get("lon"),
        "alt_baro_ft": raw.get("alt_baro"),
        "alt_geom_ft": raw.get("alt_geom"),
        "ground_speed_kt": raw.get("gs"),
        "track_deg": raw.get("track"),
        "squawk": raw.get("squawk"),
        "seen_s": raw.get("seen"),
        "messages": raw.get("messages"),
    }


def _adsb_list_result(source: str, data: Any) -> dict[str, Any]:
    """Normaliza uma resposta ADS-B v2 (``{"ac": [...]}``) para o retorno público."""
    if not isinstance(data, dict):
        return _fail(source, "a fonte retornou um formato inesperado")
    aircraft = [
        _simplify_adsb_aircraft(item)
        for item in (data.get("ac") or [])
        if isinstance(item, dict)
    ]
    return _ok(source, aircraft=aircraft, count=len(aircraft), total=data.get("total"))


def _adsb_single_result(source: str, data: Any, *, label: str) -> dict[str, Any]:
    """Normaliza uma busca ADS-B por um identificador único."""
    if isinstance(data, dict) and isinstance(data.get("ac"), list):
        aircraft = [
            _simplify_adsb_aircraft(item)
            for item in data["ac"]
            if isinstance(item, dict)
        ]
        if not aircraft:
            return _fail(source, f"{label} não encontrado no momento (nenhuma aeronave ativa)")
        return _ok(source, aircraft=aircraft[0], count=len(aircraft))
    if isinstance(data, dict) and data.get("hex"):
        return _ok(source, aircraft=_simplify_adsb_aircraft(data))
    return _fail(source, "a fonte retornou um formato inesperado")


# ---------------------------------------------------------------------------
# OpenSky Network
# ---------------------------------------------------------------------------

def _opensky_token(fetcher: Callable[..., FetchResult] | None = None) -> str | None:
    """Obtém (e guarda em cache) o token OAuth2 do OpenSky, ou None sem credencial.

    Sem OPENSKY_CLIENT_ID/OPENSKY_CLIENT_SECRET configurados, devolve None
    e o chamador tenta o modo anônimo limitado.
    """
    client_id = _env_key("OPENSKY_CLIENT_ID")
    client_secret = _env_key("OPENSKY_CLIENT_SECRET")
    if not client_id or not client_secret:
        return None
    if _OPENSKY_TOKEN["token"] and time.monotonic() < float(_OPENSKY_TOKEN["expires_at"]):
        return str(_OPENSKY_TOKEN["token"])
    body = urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }).encode("utf-8")
    data, error = _fetch_json(
        _OPENSKY_TOKEN_URL,
        _OPENSKY_TOKEN_HOSTS,
        _OPENSKY_TOKEN_URL,
        method="POST",
        body=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        fetcher=fetcher,
    )
    if error is not None or not isinstance(data, dict) or not data.get("access_token"):
        return None
    _OPENSKY_TOKEN["token"] = str(data["access_token"])
    expires_in = data.get("expires_in")
    _OPENSKY_TOKEN["expires_at"] = time.monotonic() + (
        float(expires_in) - 30.0 if isinstance(expires_in, (int, float)) and expires_in > 60 else 1800.0
    )
    return str(_OPENSKY_TOKEN["token"])


def _opensky_auth_headers(fetcher: Callable[..., FetchResult] | None = None) -> dict[str, str]:
    """Cabeçalho Authorization do OpenSky quando há credencial, vazio se não."""
    token = _opensky_token(fetcher)
    return {"Authorization": f"Bearer {token}"} if token else {}


_OPENSKY_STATE_FIELDS = (
    "icao24", "callsign", "origin_country", "time_position", "last_contact",
    "longitude", "latitude", "baro_altitude_m", "on_ground", "velocity_mps",
    "true_track_deg", "vertical_rate_mps", "sensors", "geo_altitude_m",
    "squawk", "spi", "position_source", "category",
)


def _simplify_opensky_state(state: list[Any]) -> dict[str, Any]:
    """Converte um vetor de estado do OpenSky em dict com nomes de campos."""
    record: dict[str, Any] = {}
    for index, field in enumerate(_OPENSKY_STATE_FIELDS):
        record[field] = state[index] if index < len(state) else None
    if isinstance(record.get("callsign"), str):
        record["callsign"] = record["callsign"].strip() or None
    return record


def opensky_states_in_area(
    lamin: Any, lomin: Any, lamax: Any, lomax: Any,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estados de aeronaves (ADS-B) dentro de uma caixa delimitadora (OpenSky).

    Modo anônimo limitado; com OPENSKY_CLIENT_ID/OPENSKY_CLIENT_SECRET o
    limite é maior. Devolve a lista de estados com posição, altitude,
    velocidade e callsign.
    """
    lamin_f, lomin_f, lamax_f, lomax_f = _validate_bbox(lamin, lomin, lamax, lomax)
    query = urlencode({
        "lamin": lamin_f, "lomin": lomin_f, "lamax": lamax_f, "lomax": lomax_f,
    })
    url = f"{_OPENSKY_API}/states/all?{query}"
    data, error = _fetch_json(
        url, _OPENSKY_HOSTS, url, headers=_opensky_auth_headers(fetcher), fetcher=fetcher
    )
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("states"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    states = [_simplify_opensky_state(item) for item in data["states"] if isinstance(item, list)]
    return _ok(url, states=states, count=len(states), time=data.get("time"))


def opensky_aircraft_state(
    icao24: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estado atual de uma aeronave pelo endereço ICAO 24 bits (OpenSky)."""
    code = _validate_icao24(icao24)
    url = f"{_OPENSKY_API}/states/all?icao24={code}"
    data, error = _fetch_json(
        url, _OPENSKY_HOSTS, url, headers=_opensky_auth_headers(fetcher), fetcher=fetcher
    )
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("states"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    states = [_simplify_opensky_state(item) for item in data["states"] if isinstance(item, list)]
    if not states:
        return _fail(url, f"aeronave {code} sem estado ativo no momento")
    return _ok(url, icao24=code, state=states[0], count=len(states))


def opensky_flights_by_aircraft(
    icao24: str, begin: Any, end: Any,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Voos de uma aeronave num intervalo (OpenSky; exige OAuth2).

    ``begin`` e ``end`` são timestamps Unix (segundos); o intervalo máximo
    é de 30 dias. Sem OPENSKY_CLIENT_ID/OPENSKY_CLIENT_SECRET a fonte
    responde 401/403 e o erro é devolvido no retorno.
    """
    code = _validate_icao24(icao24)
    try:
        begin_i, end_i = int(begin), int(end)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValidationError("begin/end devem ser timestamps Unix (segundos)", field="begin") from exc
    if isinstance(begin, bool) or isinstance(end, bool) or begin_i >= end_i:
        raise ValidationError("begin deve ser menor que end", field="begin")
    if end_i - begin_i > 30 * 86400:
        raise ValidationError("intervalo máximo de 30 dias", field="end")
    if end_i > int(time.time()) + 3600:
        raise ValidationError("end não pode estar no futuro", field="end")
    query = urlencode({"icao24": code, "begin": begin_i, "end": end_i})
    url = f"{_OPENSKY_API}/flights/aircraft?{query}"
    data, error = _fetch_json(
        url, _OPENSKY_HOSTS, url, headers=_opensky_auth_headers(fetcher), fetcher=fetcher
    )
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail(url, "a fonte retornou um formato inesperado")
    flights = [
        {
            "icao24": item.get("icao24"),
            "first_seen": item.get("firstSeen"),
            "last_seen": item.get("lastSeen"),
            "callsign": (item.get("callsign") or "").strip() or None,
            "departure_airport": item.get("estDepartureAirport"),
            "arrival_airport": item.get("estArrivalAirport"),
        }
        for item in data
        if isinstance(item, dict)
    ]
    return _ok(url, icao24=code, flights=flights, count=len(flights))


# ---------------------------------------------------------------------------
# adsb.fi
# ---------------------------------------------------------------------------

def adsbfi_aircraft_by_hex(
    icao24: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por endereço ICAO 24 bits (adsb.fi, sem chave)."""
    code = _validate_icao24(icao24)
    url = f"{_ADSBFI_API}/v2/hex/{code}"
    data, error = _fetch_json(url, _ADSBFI_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"aeronave {code}")


def adsbfi_aircraft_by_callsign(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por callsign (adsb.fi, sem chave)."""
    code = _validate_callsign(callsign)
    url = f"{_ADSBFI_API}/v2/callsign/{code}"
    data, error = _fetch_json(url, _ADSBFI_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"callsign {code}")


def adsbfi_aircraft_near(
    lat: Any, lon: Any, dist_nm: Any = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves num raio de um ponto (adsb.fi, sem chave; distância em milhas náuticas)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    dist_f = _validate_dist_nm(dist_nm)
    url = f"{_ADSBFI_API}/v3/lat/{lat_f}/lon/{lon_f}/dist/{dist_f:g}"
    data, error = _fetch_json(url, _ADSBFI_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_list_result(url, data)


def adsbfi_military_aircraft(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves marcadas como militares no momento (adsb.fi, sem chave)."""
    url = f"{_ADSBFI_API}/v2/mil"
    data, error = _fetch_json(url, _ADSBFI_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_list_result(url, data)


# ---------------------------------------------------------------------------
# ADS-B Exchange
# ---------------------------------------------------------------------------

def _adsbexchange_headers() -> dict[str, str] | None:
    """Cabeçalho de autenticação do ADS-B Exchange, ou None sem chave."""
    key = _env_key("ADSBEXCHANGE_API_KEY")
    return {"x-api-key": key} if key else None


def adsbexchange_aircraft_by_hex(
    icao24: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por endereço ICAO 24 bits (ADS-B Exchange; exige ADSBEXCHANGE_API_KEY)."""
    code = _validate_icao24(icao24)
    url = f"{_ADSBEXCHANGE_API}/hex/{code}"
    headers = _adsbexchange_headers()
    if headers is None:
        return _missing_key(url, "ADSBEXCHANGE_API_KEY")
    data, error = _fetch_json(url, _ADSBEXCHANGE_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"aeronave {code}")


def adsbexchange_aircraft_by_callsign(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por callsign (ADS-B Exchange; exige ADSBEXCHANGE_API_KEY)."""
    code = _validate_callsign(callsign)
    url = f"{_ADSBEXCHANGE_API}/callsign/{code}"
    headers = _adsbexchange_headers()
    if headers is None:
        return _missing_key(url, "ADSBEXCHANGE_API_KEY")
    data, error = _fetch_json(url, _ADSBEXCHANGE_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"callsign {code}")


def adsbexchange_aircraft_near(
    lat: Any, lon: Any, dist_nm: Any = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves num raio de um ponto (ADS-B Exchange; distância em milhas náuticas)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    dist_f = _validate_dist_nm(dist_nm)
    url = f"{_ADSBEXCHANGE_API}/lat/{lat_f}/lon/{lon_f}/dist/{dist_f:g}"
    headers = _adsbexchange_headers()
    if headers is None:
        return _missing_key(url, "ADSBEXCHANGE_API_KEY")
    data, error = _fetch_json(url, _ADSBEXCHANGE_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_list_result(url, data)


# ---------------------------------------------------------------------------
# Flightradar24 (API oficial, por créditos; token Bearer)
# ---------------------------------------------------------------------------

def _fr24_headers() -> dict[str, str] | None:
    """Cabeçalhos da API do Flightradar24, ou None sem token."""
    token = _env_key("FLIGHTRADAR24_API_KEY")
    if not token:
        return None
    return {"Authorization": f"Bearer {token}", "Accept-Version": "v1"}


def flightradar24_live_flight(
    flight_number: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posição ao vivo de um voo pelo número comercial (Flightradar24)."""
    text = _require_text(flight_number, "flight_number").upper()
    if not _FLIGHT_RE.fullmatch(text):
        raise ValidationError(f"número de voo inválido: {flight_number!r}", field="flight_number")
    headers = _fr24_headers()
    url = f"{_FR24_API}/live/flight-positions/full?flights={quote(text, safe='')}"
    if headers is None:
        return _missing_key(url, "FLIGHTRADAR24_API_KEY")
    data, error = _fetch_json(url, _FR24_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    flights = data["data"]
    if not flights:
        return _fail(url, f"voo {text} sem posição ao vivo no momento")
    return _ok(url, flight_number=text, flights=flights, count=len(flights))


def flightradar24_live_positions(
    lamin: Any, lomin: Any, lamax: Any, lomax: Any, limit: Any = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Voos ao vivo dentro de uma caixa delimitadora (Flightradar24)."""
    lamin_f, lomin_f, lamax_f, lomax_f = _validate_bbox(lamin, lomin, lamax, lomax)
    limit_i = _validate_limit(limit)
    headers = _fr24_headers()
    bounds = f"{lamax_f},{lamin_f},{lomin_f},{lomax_f}"
    query = urlencode({"bounds": bounds, "limit": limit_i})
    url = f"{_FR24_API}/live/flight-positions/full?{query}"
    if headers is None:
        return _missing_key(url, "FLIGHTRADAR24_API_KEY")
    data, error = _fetch_json(url, _FR24_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    return _ok(url, flights=data["data"], count=len(data["data"]))


def flightradar24_flight_summary(
    flight_number: str, date_from: str, date_to: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resumo de voos (decolagem/pouso, aeroportos, aeronave) num período (Flightradar24).

    ``date_from`` e ``date_to`` em AAAA-MM-DD, com no máximo 14 dias entre elas.
    """
    text = _require_text(flight_number, "flight_number").upper()
    if not _FLIGHT_RE.fullmatch(text):
        raise ValidationError(f"número de voo inválido: {flight_number!r}", field="flight_number")
    start = _validate_date(date_from, "date_from")
    stop = _validate_date(date_to, "date_to")
    if start >= stop:
        raise ValidationError("date_from deve ser anterior a date_to", field="date_from")
    headers = _fr24_headers()
    query = urlencode({
        "flight_datetime_from": f"{start}T00:00:00",
        "flight_datetime_to": f"{stop}T23:59:59",
        "flights": text,
    })
    url = f"{_FR24_API}/flight-summary/full?{query}"
    if headers is None:
        return _missing_key(url, "FLIGHTRADAR24_API_KEY")
    data, error = _fetch_json(url, _FR24_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    return _ok(url, flight_number=text, flights=data["data"], count=len(data["data"]))


def flightradar24_airport(
    code: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Dados de referência de um aeroporto por código IATA ou ICAO (Flightradar24)."""
    airport = _validate_airport_code(code)
    headers = _fr24_headers()
    url = f"{_FR24_API}/static/airports/{airport}/light"
    if headers is None:
        return _missing_key(url, "FLIGHTRADAR24_API_KEY")
    data, error = _fetch_json(url, _FR24_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail(url, "a fonte retornou um formato inesperado")
    return _ok(url, airport=airport, data=data)


# ---------------------------------------------------------------------------
# FlightAware AeroAPI
# ---------------------------------------------------------------------------

def _flightaware_headers() -> dict[str, str] | None:
    """Cabeçalho da AeroAPI, ou None sem chave."""
    key = _env_key("FLIGHTAWARE_API_KEY")
    return {"x-apikey": key} if key else None


def flightaware_flight(
    ident: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Voos de um identificador (número de voo ou matrícula) (FlightAware AeroAPI)."""
    text = _require_text(ident, "ident").upper()
    if not _IDENT_RE.fullmatch(text):
        raise ValidationError(f"identificador inválido: {ident!r}", field="ident")
    headers = _flightaware_headers()
    url = f"{_FLIGHTAWARE_API}/flights/{quote(text, safe='')}"
    if headers is None:
        return _missing_key(url, "FLIGHTAWARE_API_KEY")
    data, error = _fetch_json(url, _FLIGHTAWARE_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("flights"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    return _ok(url, ident=text, flights=data["flights"], count=len(data["flights"]))


def flightaware_airport(
    airport_id: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Dados de um aeroporto por código ICAO (FlightAware AeroAPI)."""
    code = _validate_airport_code(airport_id)
    headers = _flightaware_headers()
    url = f"{_FLIGHTAWARE_API}/airports/{code}"
    if headers is None:
        return _missing_key(url, "FLIGHTAWARE_API_KEY")
    data, error = _fetch_json(url, _FLIGHTAWARE_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail(url, "a fonte retornou um formato inesperado")
    return _ok(url, airport=code, data=data)


def flightaware_flights_search(
    query: str, limit: Any = 10, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de voos pela sintaxe de consulta da AeroAPI (ex.: ``-ident UAL*``)."""
    text = _require_text(query, "query")
    if len(text) > 200:
        raise ValidationError("query longa demais (máx. 200 caracteres)", field="query")
    limit_i = _validate_limit(limit)
    headers = _flightaware_headers()
    url = f"{_FLIGHTAWARE_API}/flights/search?{urlencode({'query': text, 'max_pages': 1})}"
    if headers is None:
        return _missing_key(url, "FLIGHTAWARE_API_KEY")
    data, error = _fetch_json(url, _FLIGHTAWARE_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("flights"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    flights = data["flights"][:limit_i]
    return _ok(url, query=text, flights=flights, count=len(flights))


# ---------------------------------------------------------------------------
# MarineTraffic (busca web grátis; API paga opcional)
# ---------------------------------------------------------------------------

def marinetraffic_vessel_search_url(name: str) -> dict[str, Any]:
    """URL da busca web de um navio pelo nome no MarineTraffic (sem fetch)."""
    text = _require_text(name, "name")
    url = f"https://www.marinetraffic.com/en/ais/index/search?query={quote(text, safe='')}"
    return _ok(url, name=text, url=url, note="busca web gratuita; abra a URL no navegador")


def marinetraffic_vessel_url(mmsi: str) -> dict[str, Any]:
    """URL da página pública de um navio pelo MMSI no MarineTraffic (sem fetch)."""
    code = _validate_mmsi(mmsi)
    url = f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{code}"
    return _ok(url, mmsi=code, url=url)


def marinetraffic_vessel_by_mmsi(
    mmsi: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posição e dados de um navio pelo MMSI via API do MarineTraffic.

    A API é paga: exige MARINETRAFFIC_API_KEY. Sem a chave, o retorno é
    ``ok: False`` com a URL pública da busca web gratuita.
    """
    code = _validate_mmsi(mmsi)
    key = _env_key("MARINETRAFFIC_API_KEY")
    web_url = f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{code}"
    if not key:
        return _fail(
            web_url,
            "a API do MarineTraffic é paga (defina MARINETRAFFIC_API_KEY); "
            "use marinetraffic_vessel_url para a página web gratuita",
            extra={"url": web_url},
        )
    url = f"{_MARINETRAFFIC_API}/exportvessel/{quote(key, safe='')}/timespan:60/protocol:json/mmsi:{code}"
    data, error = _fetch_json(url, _MARINETRAFFIC_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    vessels = data if isinstance(data, list) else []
    if not vessels:
        return _fail(url, f"navio com MMSI {code} não encontrado")
    return _ok(url, mmsi=code, vessel=vessels[0])


# ---------------------------------------------------------------------------
# VesselFinder (busca web grátis; API com chave)
# ---------------------------------------------------------------------------

def vesselfinder_vessel_search_url(name: str) -> dict[str, Any]:
    """URL da busca web de um navio pelo nome no VesselFinder (sem fetch)."""
    text = _require_text(name, "name")
    url = f"https://www.vesselfinder.com/vessels?name={quote(text, safe='')}"
    return _ok(url, name=text, url=url, note="busca web gratuita; abra a URL no navegador")


def vesselfinder_vessel_by_mmsi(
    mmsi: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Posição e dados de um navio pelo MMSI via API do VesselFinder.

    Exige VESSELFINDER_API_KEY. Sem a chave, o retorno é ``ok: False``
    com a URL pública da busca web gratuita.
    """
    code = _validate_mmsi(mmsi)
    key = _env_key("VESSELFINDER_API_KEY")
    web_url = f"https://www.vesselfinder.com/vessels?name={code}"
    if not key:
        return _fail(
            web_url,
            "a API do VesselFinder exige chave (defina VESSELFINDER_API_KEY); "
            "use vesselfinder_vessel_search_url para a busca web gratuita",
            extra={"url": web_url},
        )
    url = f"{_VESSELFINDER_API}/vessels?{urlencode({'userkey': key, 'mmsi': code})}"
    data, error = _fetch_json(url, _VESSELFINDER_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    vessels = data if isinstance(data, list) else []
    if not vessels:
        return _fail(url, f"navio com MMSI {code} não encontrado")
    return _ok(url, mmsi=code, vessel=vessels[0])


# ---------------------------------------------------------------------------
# Global Fishing Watch
# ---------------------------------------------------------------------------

def _gfw_headers() -> dict[str, str] | None:
    """Cabeçalho Bearer do Global Fishing Watch, ou None sem token."""
    token = _env_key("GFW_API_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token else None


def gfw_vessel_search(
    query: str, limit: Any = 10, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca embarcações por nome, MMSI, IMO ou callsign (Global Fishing Watch).

    O token é gratuito mediante cadastro; defina GFW_API_TOKEN. Sem o
    token a fonte responde 401 e o erro é devolvido no retorno.
    """
    text = _require_text(query, "query")
    if len(text) < 3:
        raise ValidationError("query precisa de ao menos 3 caracteres", field="query")
    limit_i = _validate_limit(limit)
    headers = _gfw_headers()
    params = urlencode({
        "datasets[0]": _GFW_DATASET,
        "query": text,
        "limit": limit_i,
    })
    url = f"{_GFW_API}/vessels/search?{params}"
    if headers is None:
        return _missing_key(
            url, "GFW_API_TOKEN",
            hint="token gratuito mediante cadastro em globalfishingwatch.org",
        )
    data, error = _fetch_json(url, _GFW_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return _fail(url, "a fonte retornou um formato inesperado")
    vessels = []
    for entry in data["entries"]:
        if not isinstance(entry, dict):
            continue
        identity = entry.get("selfReportedInfo") or [{}]
        registry = entry.get("registryInfo") or {}
        vessels.append({
            "id": entry.get("id"),
            "dataset": entry.get("dataset"),
            "name": (identity[0] or {}).get("shipname"),
            "callsign": (identity[0] or {}).get("callsign"),
            "flag": (identity[0] or {}).get("flag"),
            "mmsi": (identity[0] or {}).get("ssvid"),
            "imo": (identity[0] or {}).get("imo"),
            "ship_type": (identity[0] or {}).get("shiptype"),
            "registry": {
                "name": registry.get("shipname"),
                "flag": registry.get("flag"),
                "gear_type": registry.get("geartype"),
                "length_m": registry.get("lengthM"),
                "tonnage_gt": registry.get("tonnageGt"),
            },
        })
    return _ok(url, query=text, vessels=vessels, count=len(vessels))


def gfw_vessel(
    vessel_id: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhes de uma embarcação pelo id do Global Fishing Watch."""
    text = _require_text(vessel_id, "vessel_id")
    if len(text) > 128:
        raise ValidationError("vessel_id longo demais", field="vessel_id")
    headers = _gfw_headers()
    params = urlencode({"datasets[0]": _GFW_DATASET})
    url = f"{_GFW_API}/vessels/{quote(text, safe='')}?{params}"
    if headers is None:
        return _missing_key(url, "GFW_API_TOKEN")
    data, error = _fetch_json(url, _GFW_HOSTS, url, headers=headers, fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail(url, "a fonte retornou um formato inesperado")
    return _ok(url, vessel_id=text, vessel=data)


# ---------------------------------------------------------------------------
# Airframes
# ---------------------------------------------------------------------------

def _airframes_headers() -> dict[str, str]:
    """Cabeçalho Bearer do Airframes quando há chave; vazio no modo anônimo."""
    key = _env_key("AIRFRAMES_API_KEY")
    return {"Authorization": f"Bearer {key}"} if key else {}


def airframes_aircraft_by_icao(
    icao24: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por endereço ICAO 24 bits (Airframes; chave opcional)."""
    code = _validate_icao24(icao24)
    url = f"{_AIRFRAMES_API}/airframes/icao/{code.upper()}"
    data, error = _fetch_json(url, _AIRFRAMES_HOSTS, url, headers=_airframes_headers(), fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("icao"):
        return _fail(url, f"aeronave {code} não encontrada")
    return _ok(url, icao24=code, aircraft={
        "tail": data.get("tail"),
        "icao": data.get("icao"),
        "icao_type": data.get("icaoType"),
        "description": data.get("description"),
        "manufacturer": data.get("manufacturer"),
        "model": data.get("manufacturerModel"),
        "owner": data.get("owner"),
        "military": data.get("military"),
    })


def airframes_aircraft_by_tail(
    tail: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por matrícula/tail number (Airframes; chave opcional)."""
    text = _validate_registration(tail)
    url = f"{_AIRFRAMES_API}/airframes/tail/{quote(text, safe='')}"
    data, error = _fetch_json(url, _AIRFRAMES_HOSTS, url, headers=_airframes_headers(), fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("tail"):
        return _fail(url, f"aeronave {text} não encontrada")
    return _ok(url, tail=text, aircraft={
        "tail": data.get("tail"),
        "icao": data.get("icao"),
        "icao_type": data.get("icaoType"),
        "description": data.get("description"),
        "manufacturer": data.get("manufacturer"),
        "model": data.get("manufacturerModel"),
        "owner": data.get("owner"),
        "military": data.get("military"),
    })


def airframes_airline(
    icao_code: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Companhia aérea pelo código ICAO de 3 letras (Airframes)."""
    text = _require_text(icao_code, "icao_code").upper()
    if not _AIRLINE_ICAO_RE.fullmatch(text):
        raise ValidationError(f"código ICAO de companhia inválido: {icao_code!r}", field="icao_code")
    url = f"{_AIRFRAMES_API}/airlines/icao/{text}"
    data, error = _fetch_json(url, _AIRFRAMES_HOSTS, url, headers=_airframes_headers(), fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("icao"):
        return _fail(url, f"companhia {text} não encontrada")
    return _ok(url, icao_code=text, airline=data)


def airframes_airport(
    icao_code: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeroporto pelo código ICAO de 4 letras (Airframes)."""
    text = _require_text(icao_code, "icao_code").upper()
    if not re.fullmatch(r"[A-Z]{4}", text):
        raise ValidationError(f"código ICAO de aeroporto inválido: {icao_code!r}", field="icao_code")
    url = f"{_AIRFRAMES_API}/airports/icao/{text}"
    data, error = _fetch_json(url, _AIRFRAMES_HOSTS, url, headers=_airframes_headers(), fetcher=fetcher)
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("icao"):
        return _fail(url, f"aeroporto {text} não encontrado")
    return _ok(url, icao_code=text, airport=data)


# ---------------------------------------------------------------------------
# ADS-B.NL (só web: devolve URLs de consulta, sem scraping)
# ---------------------------------------------------------------------------

def adsb_nl_aircraft_url(icao24: str) -> dict[str, Any]:
    """URL do mapa do ADS-B.NL centrada numa aeronave (sem fetch)."""
    code = _validate_icao24(icao24)
    url = f"https://ads-b.nl/?icao={code}"
    return _ok(url, icao24=code, url=url, note="site só web, sem API; abra a URL no navegador")


def adsb_nl_map_url(lat: Any = None, lon: Any = None, zoom: Any = None) -> dict[str, Any]:
    """URL do mapa do ADS-B.NL, opcionalmente centrada num ponto (sem fetch)."""
    if lat is None and lon is None and zoom is None:
        url = "https://ads-b.nl/"
        return _ok(url, url=url, note="site só web, sem API; abra a URL no navegador")
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    if zoom is not None:
        try:
            zoom_i = int(zoom)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValidationError("zoom deve ser um número inteiro", field="zoom") from exc
        if isinstance(zoom, bool) or not 1 <= zoom_i <= 18:
            raise ValidationError("zoom fora do intervalo [1, 18]", field="zoom")
        url = f"https://ads-b.nl/?lat={lat_f}&lon={lon_f}&zoom={zoom_i}"
    else:
        url = f"https://ads-b.nl/?lat={lat_f}&lon={lon_f}"
    return _ok(url, url=url, note="site só web, sem API; abra a URL no navegador")


# ---------------------------------------------------------------------------
# Airplanes.live
# ---------------------------------------------------------------------------

def airplanes_live_aircraft_by_hex(
    icao24: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por endereço ICAO 24 bits (Airplanes.live, sem chave)."""
    code = _validate_icao24(icao24)
    url = f"{_AIRPLANES_LIVE_API}/hex/{code}"
    data, error = _fetch_json(url, _AIRPLANES_LIVE_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"aeronave {code}")


def airplanes_live_aircraft_by_callsign(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por callsign (Airplanes.live, sem chave)."""
    code = _validate_callsign(callsign)
    url = f"{_AIRPLANES_LIVE_API}/callsign/{code}"
    data, error = _fetch_json(url, _AIRPLANES_LIVE_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"callsign {code}")


def airplanes_live_aircraft_near(
    lat: Any, lon: Any, radius_nm: Any = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronaves num raio de um ponto (Airplanes.live, sem chave; raio em milhas náuticas)."""
    lat_f, lon_f = _validate_lat_lon(lat, lon)
    radius_f = _validate_dist_nm(radius_nm)
    url = f"{_AIRPLANES_LIVE_API}/point/{lat_f}/{lon_f}/{radius_f:g}"
    data, error = _fetch_json(url, _AIRPLANES_LIVE_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_list_result(url, data)


def airplanes_live_aircraft_by_registration(
    registration: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Aeronave por matrícula (Airplanes.live, sem chave)."""
    text = _validate_registration(registration)
    url = f"{_AIRPLANES_LIVE_API}/reg/{quote(text, safe='')}"
    data, error = _fetch_json(url, _AIRPLANES_LIVE_HOSTS, url, fetcher=fetcher)
    if error is not None:
        return error
    return _adsb_single_result(url, data, label=f"matrícula {text}")


# ---------------------------------------------------------------------------
# AISHub (recíproco: só funciona para quem contribui com receptor AIS)
# ---------------------------------------------------------------------------

def _aishub_username() -> str | None:
    """Usuário/chave da API do AISHub, ou None sem configuração."""
    return _env_key("AISHUB_USERNAME")


def _aishub_url(params: dict[str, Any]) -> str:
    """Monta a URL do webservice do AISHub (JSON, valores legíveis)."""
    base = {"format": "1", "output": "json", "compress": "0"}
    return f"{_AISHUB_API}?{urlencode({**base, **params})}"


def _aishub_parse(url: str, data: Any) -> dict[str, Any]:
    """Normaliza a resposta do AISHub (``[cabecalho, [navios...]]``)."""
    if not isinstance(data, list) or not data:
        return _fail(url, "a fonte retornou um formato inesperado")
    header = data[0]
    if isinstance(header, dict) and header.get("ERROR"):
        return _fail(url, f"a fonte respondeu erro: {header.get('ERROR_MESSAGE', 'erro desconhecido')}")
    if len(data) < 2:
        return _fail(url, "a fonte retornou um formato inesperado")
    vessels_raw = data[1]
    if not isinstance(vessels_raw, list):
        return _fail(url, "a fonte retornou um formato inesperado")
    vessels = []
    for item in vessels_raw:
        if not isinstance(item, dict):
            continue
        vessels.append({
            "mmsi": str(item.get("MMSI") or ""),
            "name": item.get("NAME"),
            "imo": item.get("IMO"),
            "callsign": item.get("CALLSIGN"),
            "lat": item.get("LATITUDE"),
            "lon": item.get("LONGITUDE"),
            "speed_kt": item.get("SOG"),
            "course_deg": item.get("COG"),
            "heading_deg": item.get("HEADING"),
            "ship_type": item.get("TYPE"),
            "destination": item.get("DEST"),
            "eta": item.get("ETA"),
            "time_utc": item.get("TIME"),
        })
    return _ok(url, vessels=vessels, count=len(vessels))


def aishub_vessels_in_area(
    latmin: Any, latmax: Any, lonmin: Any, lonmax: Any,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Navios com AIS numa área (AISHub; exige AISHUB_USERNAME).

    O AISHub é recíproco: a chave só é entregue a quem compartilha os
    dados de um receptor AIS próprio. Limite de 1 requisição por minuto.
    """
    lamin_f, lomin_f, lamax_f, lomax_f = _validate_bbox(latmin, lonmin, latmax, lonmax)
    username = _aishub_username()
    url = _aishub_url({
        "username": username or "",
        "latmin": lamin_f, "latmax": lamax_f, "lonmin": lomin_f, "lonmax": lomax_f,
    })
    if not username:
        return _missing_key(
            url, "AISHUB_USERNAME",
            hint="o AISHub só entrega a chave a quem contribui com um receptor AIS",
        )
    data, error = _fetch_json(url, _AISHUB_HOSTS, url, fetcher=fetcher, timeout=30.0)
    if error is not None:
        return error
    return _aishub_parse(url, data)


def aishub_vessel_by_mmsi(
    mmsi: str, fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Navio com AIS pelo MMSI (AISHub; exige AISHUB_USERNAME)."""
    code = _validate_mmsi(mmsi)
    username = _aishub_username()
    url = _aishub_url({"username": username or "", "mmsi": code})
    if not username:
        return _missing_key(
            url, "AISHUB_USERNAME",
            hint="o AISHub só entrega a chave a quem contribui com um receptor AIS",
        )
    data, error = _fetch_json(url, _AISHUB_HOSTS, url, fetcher=fetcher, timeout=30.0)
    if error is not None:
        return error
    parsed = _aishub_parse(url, data)
    if not parsed.get("ok"):
        return parsed
    vessels = parsed["vessels"]
    if not vessels:
        return _fail(url, f"navio com MMSI {code} não encontrado no momento")
    return _ok(url, mmsi=code, vessel=vessels[0])
