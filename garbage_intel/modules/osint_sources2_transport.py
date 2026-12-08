"""Conectores OSINT de transporte — voos, trânsito e mar (área 19.10).

Segunda onda da expansão OSINT. Cobre status de voos e horários
(AviationStack, AirLabs, AeroDataBox), posições ADS-B (adsb.lol),
trânsito público mundial (Transitland, MobilityData Catalog, feeds
GBFS), mapa náutico aberto (OpenSeaMap) e bases de dados de
aeroportos/companhias/rotas em download aberto (OurAirports,
OpenFlights).

.. warning::
   **AviationStack — plano grátis é HTTP-only (sem TLS).** A chave de
   API viaja em texto claro na URL (``http://api.aviationstack.com``).
   Qualquer rede no caminho pode ler a chave. Use essa fonte só para
   consultas de baixo risco, nunca em rede pública, e considere o
   plano pago (HTTPS) se a chave for valiosa. O aviso também aparece
   no retorno de cada função da fonte, no campo ``http_only_warning``.

Limitação LGPD: voos, posições de aeronaves, paradas de trânsito e
aeroportos são dados públicos por desenho (transmissões ADS-B,
horários publicados, registros públicos). Nada aqui identifica
passageiros ou pessoas, cruza dados pessoais, burla autenticação ou
acessa dado restrito. Use apenas para investigação lícita, com
finalidade legítima. Chaves de API, quando necessárias, vêm de
variáveis de ambiente e nunca são fixadas no código.

Regras de retorno: toda função pública devolve um ``dict`` com
``source`` e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido,
timeout) não levantam exceção: devolvem
``{"source": ..., "ok": False, "error": ...}``, com ``rate_limited`` e
``retry_after`` quando o servidor sinaliza limite de taxa. Entrada
local inválida (código IATA malformado, data fora do formato, limite
fora do intervalo, URL sem HTTPS) levanta ``ValidationError``.

Incertezas de endpoint: a busca na web não confirmou todos os
caminhos no momento da escrita (ver notas nas docstrings). Os
caminhos usados são os documentados nos sites das fontes e no
relatório de fontes OSINT; se um endpoint mudar, a função devolve
``ok: False`` com o HTTP recebido, sem levantar exceção.

Limitação GBFS: os feeds GBFS vivem em hosts diferentes por
operadora, então não há uma lista fixa de hosts. A URL do feed é
recebida como parâmetro, validada (só HTTPS, sem credenciais na URL,
host DNS público) e passada como único host permitido daquela
chamada. O ``net.fetch`` continua bloqueando destinos privados e
localhost.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # AviationStack
    "aviationstack_flight_status",
    "aviationstack_airport",
    "aviationstack_routes",
    # AirLabs
    "airlabs_flights",
    "airlabs_schedules",
    "airlabs_airport",
    # AeroDataBox
    "aerodatabox_flight_by_number",
    "aerodatabox_airport_flights",
    # adsb.lol
    "adsblol_aircraft_by_hex",
    "adsblol_aircraft_by_callsign",
    "adsblol_aircraft_near",
    "adsblol_military_aircraft",
    # Transitland
    "transitland_stops_near",
    "transitland_stop_departures",
    "transitland_routes",
    # MobilityData Catalog
    "mobilitydata_gtfs_feeds",
    "mobilitydata_gbfs_feeds",
    # GBFS feeds
    "gbfs_feed_index",
    "gbfs_station_status",
    # OpenSeaMap
    "openseamap_map_url",
    # OurAirports
    "ourairports_search",
    "ourairports_by_iata",
    # OpenFlights
    "openflights_airports_search",
    "openflights_airlines_search",
    "openflights_routes",
]

SOURCES: dict[str, dict[str, Any]] = {
    "aviationstack": {
        "name": "AviationStack",
        "url": "https://aviationstack.com",
        "needs_key": True,
        "free_tier": "100 req/mês grátis; HTTP-only no plano grátis (sem TLS)",
        "functions": [
            "aviationstack_flight_status",
            "aviationstack_airport",
            "aviationstack_routes",
        ],
    },
    "airlabs": {
        "name": "AirLabs",
        "url": "https://airlabs.co",
        "needs_key": True,
        "free_tier": "1.000 req/mês grátis (novos cadastros em lista de espera desde out/2026)",
        "functions": [
            "airlabs_flights",
            "airlabs_schedules",
            "airlabs_airport",
        ],
    },
    "aerodatabox": {
        "name": "AeroDataBox",
        "url": "https://aerodatabox.com",
        "needs_key": True,
        "free_tier": "RapidAPI Basic: 600 unidades/mês grátis",
        "functions": [
            "aerodatabox_flight_by_number",
            "aerodatabox_airport_flights",
        ],
    },
    "adsblol": {
        "name": "adsb.lol",
        "url": "https://adsb.lol",
        "needs_key": False,
        "free_tier": "grátis, sem chave; rate limit dinâmico",
        "functions": [
            "adsblol_aircraft_by_hex",
            "adsblol_aircraft_by_callsign",
            "adsblol_aircraft_near",
            "adsblol_military_aircraft",
        ],
    },
    "transitland": {
        "name": "Transitland",
        "url": "https://transit.land",
        "needs_key": True,
        "free_tier": "chave grátis, 10k req/mês (REST); GraphQL só pago",
        "functions": [
            "transitland_stops_near",
            "transitland_stop_departures",
            "transitland_routes",
        ],
    },
    "mobilitydata": {
        "name": "MobilityData Catalog",
        "url": "https://mobilitydata.org",
        "needs_key": True,
        "free_tier": "token grátis",
        "functions": [
            "mobilitydata_gtfs_feeds",
            "mobilitydata_gbfs_feeds",
        ],
    },
    "gbfs": {
        "name": "GBFS feeds",
        "url": "https://gbfs.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave (JSON por operadora)",
        "functions": [
            "gbfs_feed_index",
            "gbfs_station_status",
        ],
    },
    "openseamap": {
        "name": "OpenSeaMap",
        "url": "https://www.openseamap.org",
        "needs_key": False,
        "free_tier": "grátis (dados OSM); sem API própria documentada",
        "functions": [
            "openseamap_map_url",
        ],
    },
    "ourairports": {
        "name": "OurAirports",
        "url": "https://ourairports.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave (dados em domínio público, download CSV)",
        "functions": [
            "ourairports_search",
            "ourairports_by_iata",
        ],
    },
    "openflights": {
        "name": "OpenFlights",
        "url": "https://openflights.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave (dados abertos, download)",
        "functions": [
            "openflights_airports_search",
            "openflights_airlines_search",
            "openflights_routes",
        ],
    },
}

# Todas as 10 fontes da seção 19.10 foram ligadas; nenhuma ficou sem
# conector. OpenSeaMap não tem API própria documentada, mas a URL
# pública do mapa é útil e foi ligada como função sem fetch.
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_AVIATIONSTACK_API = "http://api.aviationstack.com/v1"
_AVIATIONSTACK_HOST = ("api.aviationstack.com",)
_AVIATIONSTACK_HTTP_WARNING = (
    "AviationStack no plano grátis só aceita HTTP (sem TLS): a chave de "
    "API viajou em texto claro nesta requisição. Use só em rede confiável."
)
_AIRLABS_API = "https://api.airlabs.co/v9"
_AIRLABS_HOST = ("api.airlabs.co",)
_AERODATABOX_API = "https://aerodatabox.p.rapidapi.com"
_AERODATABOX_HOST = ("aerodatabox.p.rapidapi.com",)
_ADSBLOL_API = "https://api.adsb.lol/v2"
_ADSBLOL_HOST = ("api.adsb.lol",)
_TRANSITLAND_API = "https://api.transit.land/api/v2/rest"
_TRANSITLAND_HOST = ("api.transit.land",)
_MOBILITYDATA_API = "https://api.mobilitydata.org/v1"
_MOBILITYDATA_HOST = ("api.mobilitydata.org",)
_OURAIRPORTS_CSV = "https://ourairports.com/data/airports.csv"
_OURAIRPORTS_HOST = ("ourairports.com",)
_OPENFLIGHTS_BASE = "https://openflights.org/data"
_OPENFLIGHTS_HOST = ("openflights.org",)

# CSVs de aeroportos/rotas são grandes (vários MB); o padrão do net.fetch
# é 2 MB. Limite por download, dentro do máximo permitido (96 MB).
_CSV_MAX_BYTES = 32 * 1024 * 1024

_IATA_RE = re.compile(r"\A[A-Z]{3}\Z")
_ICAO24_RE = re.compile(r"\A[0-9a-fA-F]{6}\Z")
_CALLSIGN_RE = re.compile(r"\A[A-Z0-9]{3,8}\Z")
_FLIGHT_NUMBER_RE = re.compile(r"\A[A-Z]{2,3}[0-9]{1,4}\Z")
_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_TIME_RE = re.compile(r"\A([01]\d|2[0-3]):[0-5]\d\Z")
_ONESTOP_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9\-_~]*\Z")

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


def _require_iata(value: Any, name: str = "iata") -> str:
    """Exige código IATA de aeroporto (3 letras); devolve em maiúsculas."""
    text = _require_text(value, name).upper()
    if not _IATA_RE.match(text):
        raise ValidationError(f"{name} deve ser um código IATA de 3 letras (ex.: GRU)")
    return text


def _require_icao24(value: Any) -> str:
    """Exige endereço ICAO24 de 6 hex; devolve em minúsculas."""
    text = _require_text(value, "icao24").lower()
    if not _ICAO24_RE.match(text):
        raise ValidationError("icao24 deve ter 6 caracteres hexadecimais (ex.: e4000a)")
    return text


def _require_callsign(value: Any) -> str:
    """Exige callsign de 3 a 8 caracteres alfanuméricos; devolve em maiúsculas."""
    text = _require_text(value, "callsign").upper()
    if not _CALLSIGN_RE.match(text):
        raise ValidationError("callsign deve ter de 3 a 8 caracteres alfanuméricos")
    return text


def _require_flight_number(value: Any) -> str:
    """Exige número de voo (2-3 letras da companhia + 1-4 dígitos)."""
    text = _require_text(value, "flight").upper().replace(" ", "")
    if not _FLIGHT_NUMBER_RE.match(text):
        raise ValidationError("número de voo inválido (ex.: LA8012, G31403)")
    return text


def _require_date(value: Any, name: str = "date") -> str:
    """Exige data ``AAAA-MM-DD`` válida; levanta ``ValidationError``."""
    text = _require_text(value, name)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{name} deve estar no formato AAAA-MM-DD")
    year, month, day = (int(part) for part in text.split("-"))
    if not 1 <= month <= 12 or not 1 <= day <= 31 or year < 2000 or year > 2100:
        raise ValidationError(f"{name} fora do intervalo válido: {text}")
    return text


def _require_lat_lon(lat: Any, lon: Any) -> tuple[float, float]:
    """Exige latitude/longitude numéricas válidas."""
    if isinstance(lat, bool) or isinstance(lon, bool):
        raise ValidationError("latitude e longitude devem ser números")
    try:
        lat_f, lon_f = float(lat), float(lon)
    except (TypeError, ValueError):
        raise ValidationError("latitude e longitude devem ser números") from None
    if not -90.0 <= lat_f <= 90.0:
        raise ValidationError("latitude deve estar entre -90 e 90")
    if not -180.0 <= lon_f <= 180.0:
        raise ValidationError("longitude deve estar entre -180 e 180")
    return lat_f, lon_f


def _require_zoom(zoom: Any) -> int:
    """Exige zoom de mapa inteiro entre 0 e 19."""
    if isinstance(zoom, bool) or not isinstance(zoom, int) or not 0 <= zoom <= 19:
        raise ValidationError("zoom deve ser um inteiro entre 0 e 19")
    return zoom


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
    allow_http: bool = False,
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
    if allow_http:
        kwargs["allow_http"] = True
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
    *,
    max_bytes: int | None = None,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto (CSV/dados abertos) via FETCH; erro vira dict.

    Retorna ``(texto, None)`` ou ``(None, erro)``; HTTP 404 devolve o
    marcador ``_not_found`` como :func:`_fetch_json`.
    """
    kwargs: dict[str, Any] = {
        "method": "GET",
        "headers": {"Accept": "text/plain, text/csv"},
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
            try:
                return int(float(value))
            except ValueError:
                return None
    if isinstance(value, float):
        return int(value)
    return None


def _as_float(value: Any) -> float | None:
    """Converte número/str numérico para float; ``None`` quando impossível."""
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


def _validate_feed_url(value: Any) -> tuple[str, str]:
    """Valida URL de feed GBFS: só HTTPS, sem credenciais, host DNS.

    Retorna ``(url, host)``. O host é usado como único host permitido
    da chamada, porque cada operadora publica o feed no próprio
    domínio. O ``net.fetch`` continua bloqueando destinos privados e
    localhost por conta própria.
    """
    text = _require_text(value, "feed_url")
    parts = urlsplit(text)
    if parts.scheme.lower() != "https":
        raise ValidationError("feed_url deve usar HTTPS (ex.: https://exemplo.com/gbfs.json)")
    if parts.username or parts.password:
        raise ValidationError("feed_url não pode conter credenciais")
    host = (parts.hostname or "").lower()
    if not host or "." not in host:
        raise ValidationError("feed_url deve ter um host DNS válido")
    if not parts.path:
        raise ValidationError("feed_url deve apontar para um arquivo JSON do feed")
    return text, host


# ---------------------------------------------------------------------------
# AviationStack (HTTP-only no plano grátis — ver aviso no topo do módulo)
# ---------------------------------------------------------------------------

def _aviationstack_query(params: dict[str, str], path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API AviationStack (HTTP no plano grátis)."""
    key = _api_key("AVIATIONSTACK_API_KEY")
    if key is None:
        return None, _missing_key("aviationstack", "AVIATIONSTACK_API_KEY")
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = f"{_AVIATIONSTACK_API}{path}?access_key={quote(key)}&{query}"
    data, err = _fetch_json("aviationstack", url, _AVIATIONSTACK_HOST, allow_http=True)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("aviationstack", "resposta inesperada do AviationStack")
    api_error = data.get("error")
    if isinstance(api_error, dict):
        return None, _fail(
            "aviationstack",
            f"AviationStack: {api_error.get('message') or api_error.get('info') or 'erro da API'}",
        )
    return data.get("data"), None


def _simplify_aviationstack_flight(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um voo do AviationStack para campos comuns."""
    departure = item.get("departure") or {}
    arrival = item.get("arrival") or {}
    airline = item.get("airline") or {}
    flight = item.get("flight") or {}
    aircraft = item.get("aircraft") or {}
    return {
        "flight_date": item.get("flight_date"),
        "flight_status": item.get("flight_status"),
        "flight_iata": flight.get("iata"),
        "flight_icao": flight.get("icao"),
        "flight_number": flight.get("number"),
        "airline": airline.get("name"),
        "airline_iata": airline.get("iata"),
        "departure_iata": departure.get("iata"),
        "departure_airport": departure.get("airport"),
        "departure_scheduled": departure.get("scheduled"),
        "departure_estimated": departure.get("estimated"),
        "departure_actual": departure.get("actual"),
        "departure_terminal": departure.get("terminal"),
        "departure_gate": departure.get("gate"),
        "arrival_iata": arrival.get("iata"),
        "arrival_airport": arrival.get("airport"),
        "arrival_scheduled": arrival.get("scheduled"),
        "arrival_estimated": arrival.get("estimated"),
        "arrival_actual": arrival.get("actual"),
        "arrival_terminal": arrival.get("terminal"),
        "arrival_gate": arrival.get("gate"),
        "aircraft_registration": aircraft.get("registration"),
        "aircraft_iata": aircraft.get("iata"),
    }


def aviationstack_flight_status(flight_iata: str, date: str | None = None) -> dict[str, Any]:
    """Status de um voo pelo número IATA (AviationStack, 100 req/mês).

    **ATENÇÃO — HTTP-only no plano grátis:** a chave viaja em texto
    claro (ver aviso no topo do módulo). ``date`` opcional no formato
    ``AAAA-MM-DD``. Chave via ``AVIATIONSTACK_API_KEY``. Levanta
    ``ValidationError`` para número de voo ou data inválidos.
    """
    flight = _require_flight_number(flight_iata)
    params: dict[str, str] = {"flight_iata": flight}
    if date is not None:
        params["flight_date"] = _require_date(date)
    data, err = _aviationstack_query(params, "/flights")
    if err is not None:
        return err
    flights = []
    if isinstance(data, list):
        flights = [_simplify_aviationstack_flight(item)
                   for item in data if isinstance(item, dict)]
    return _ok("aviationstack", flight_iata=flight, flights=flights,
               http_only_warning=_AVIATIONSTACK_HTTP_WARNING)


def aviationstack_airport(iata: str) -> dict[str, Any]:
    """Dados de um aeroporto pelo código IATA (AviationStack, 100 req/mês).

    **ATENÇÃO — HTTP-only no plano grátis** (ver aviso no topo do
    módulo). Chave via ``AVIATIONSTACK_API_KEY``. Levanta
    ``ValidationError`` para IATA inválido.
    """
    code = _require_iata(iata)
    data, err = _aviationstack_query({"iata_code": code}, "/airports")
    if err is not None:
        return err
    airports = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            airports.append({
                "iata_code": item.get("iata_code"),
                "icao_code": item.get("icao_code"),
                "airport_name": item.get("airport_name"),
                "city_iata_code": item.get("city_iata_code"),
                "country_name": item.get("country_name"),
                "country_iso2": item.get("country_iso2"),
                "latitude": _as_float(item.get("latitude")),
                "longitude": _as_float(item.get("longitude")),
                "timezone": item.get("timezone"),
                "gmt": item.get("gmt"),
            })
    return _ok("aviationstack", iata=code, airports=airports,
               http_only_warning=_AVIATIONSTACK_HTTP_WARNING)


def aviationstack_routes(dep_iata: str, arr_iata: str | None = None) -> dict[str, Any]:
    """Rotas a partir de um aeroporto (AviationStack, 100 req/mês).

    **ATENÇÃO — HTTP-only no plano grátis** (ver aviso no topo do
    módulo). ``arr_iata`` opcional filtra o destino. Chave via
    ``AVIATIONSTACK_API_KEY``. Levanta ``ValidationError`` para IATA
    inválido.
    """
    dep = _require_iata(dep_iata, "dep_iata")
    params: dict[str, str] = {"dep_iata": dep}
    if arr_iata is not None:
        params["arr_iata"] = _require_iata(arr_iata, "arr_iata")
    data, err = _aviationstack_query(params, "/routes")
    if err is not None:
        return err
    routes = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            routes.append({
                "departure_iata": item.get("departure_iata"),
                "arrival_iata": item.get("arrival_iata"),
                "airline_name": item.get("airline_name"),
                "airline_iata": item.get("airline_iata"),
                "flight_number": item.get("flight_number"),
            })
    return _ok("aviationstack", dep_iata=dep, routes=routes,
               http_only_warning=_AVIATIONSTACK_HTTP_WARNING)


# ---------------------------------------------------------------------------
# AirLabs
# ---------------------------------------------------------------------------

def _airlabs_query(path: str, params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API AirLabs; retorna (response, erro)."""
    key = _api_key("AIRLABS_API_KEY")
    if key is None:
        return None, _missing_key("airlabs", "AIRLABS_API_KEY")
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = f"{_AIRLABS_API}{path}?api_key={quote(key)}&{query}"
    data, err = _fetch_json("airlabs", url, _AIRLABS_HOST)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail("airlabs", "resposta inesperada do AirLabs")
    api_error = data.get("error")
    if isinstance(api_error, dict):
        return None, _fail(
            "airlabs",
            f"AirLabs: {api_error.get('message') or 'erro da API'}",
        )
    return data.get("response"), None


def _simplify_airlabs_flight(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um voo/posição do AirLabs para campos comuns."""
    return {
        "flight_iata": item.get("flight_iata"),
        "flight_icao": item.get("flight_icao"),
        "flight_number": item.get("flight_number"),
        "airline_iata": item.get("airline_iata"),
        "airline_icao": item.get("airline_icao"),
        "dep_iata": item.get("dep_iata"),
        "dep_time": item.get("dep_time"),
        "dep_estimated": item.get("dep_estimated"),
        "dep_actual": item.get("dep_actual"),
        "arr_iata": item.get("arr_iata"),
        "arr_time": item.get("arr_time"),
        "arr_estimated": item.get("arr_estimated"),
        "arr_actual": item.get("arr_actual"),
        "status": item.get("status"),
        "aircraft_icao": item.get("aircraft_icao"),
        "reg_number": item.get("reg_number"),
        "lat": _as_float(item.get("lat")),
        "lng": _as_float(item.get("lng")),
        "alt": _as_int(item.get("alt")),
        "speed": _as_int(item.get("speed")),
        "heading": _as_int(item.get("dir")),
        "squawk": item.get("squawk"),
    }


def airlabs_flights(flight_iata: str | None = None, dep_iata: str | None = None,
                    arr_iata: str | None = None) -> dict[str, Any]:
    """Voos ao vivo/filtrados (AirLabs, 1.000 req/mês grátis).

    Sem filtro, devolve voos ao vivo. Filtre por ``flight_iata``,
    ``dep_iata`` ou ``arr_iata``. Novos cadastros estão em lista de
    espera desde out/2026. Chave via ``AIRLABS_API_KEY``. Levanta
    ``ValidationError`` para IATA ou número de voo inválidos.
    """
    params: dict[str, str] = {}
    if flight_iata is not None:
        params["flight_iata"] = _require_flight_number(flight_iata)
    if dep_iata is not None:
        params["dep_iata"] = _require_iata(dep_iata, "dep_iata")
    if arr_iata is not None:
        params["arr_iata"] = _require_iata(arr_iata, "arr_iata")
    data, err = _airlabs_query("/flights", params)
    if err is not None:
        return err
    flights = []
    if isinstance(data, list):
        flights = [_simplify_airlabs_flight(item)
                   for item in data if isinstance(item, dict)]
    return _ok("airlabs", flights=flights)


def airlabs_schedules(dep_iata: str, arr_iata: str | None = None) -> dict[str, Any]:
    """Horários programados a partir de um aeroporto (AirLabs).

    ``arr_iata`` opcional filtra o destino. Chave via
    ``AIRLABS_API_KEY``. Levanta ``ValidationError`` para IATA inválido.
    """
    dep = _require_iata(dep_iata, "dep_iata")
    params: dict[str, str] = {"dep_iata": dep}
    if arr_iata is not None:
        params["arr_iata"] = _require_iata(arr_iata, "arr_iata")
    data, err = _airlabs_query("/schedules", params)
    if err is not None:
        return err
    schedules = []
    if isinstance(data, list):
        schedules = [_simplify_airlabs_flight(item)
                     for item in data if isinstance(item, dict)]
    return _ok("airlabs", dep_iata=dep, schedules=schedules)


def airlabs_airport(iata: str) -> dict[str, Any]:
    """Dados de um aeroporto pelo código IATA (AirLabs).

    Chave via ``AIRLABS_API_KEY``. Levanta ``ValidationError`` para
    IATA inválido.
    """
    code = _require_iata(iata)
    data, err = _airlabs_query("/airports", {"iata_code": code})
    if err is not None:
        return err
    airports = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            airports.append({
                "iata_code": item.get("iata_code"),
                "icao_code": item.get("icao_code"),
                "name": item.get("name"),
                "city": item.get("city"),
                "country_code": item.get("country_code"),
                "lat": _as_float(item.get("lat")),
                "lng": _as_float(item.get("lng")),
                "timezone": item.get("timezone"),
            })
    return _ok("airlabs", iata=code, airports=airports)


# ---------------------------------------------------------------------------
# AeroDataBox (via RapidAPI)
# ---------------------------------------------------------------------------

def _aerodatabox_query(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API AeroDataBox via RapidAPI; retorna (dados, erro)."""
    key = _api_key("AERODATABOX_API_KEY")
    if key is None:
        return None, _missing_key("aerodatabox", "AERODATABOX_API_KEY")
    url = f"{_AERODATABOX_API}{path}"
    headers = {
        "X-RapidAPI-Key": key,
        "X-RapidAPI-Host": "aerodatabox.p.rapidapi.com",
    }
    return _fetch_json("aerodatabox", url, _AERODATABOX_HOST, headers=headers)


def _simplify_aerodatabox_flight(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um voo do AeroDataBox para campos comuns."""
    departure = item.get("departure") or {}
    arrival = item.get("arrival") or {}
    airline = item.get("airline") or {}
    number = item.get("number") or ""
    aircraft = item.get("aircraft") or {}
    model = aircraft.get("model") or ""
    return {
        "number": number,
        "status": item.get("status"),
        "airline": airline.get("name"),
        "departure_airport_iata": departure.get("airport", {}).get("iata"),
        "departure_airport": departure.get("airport", {}).get("name"),
        "departure_scheduled": departure.get("scheduledTime", {}).get("local"),
        "departure_actual": departure.get("actualTime", {}).get("local"),
        "departure_terminal": departure.get("terminal"),
        "departure_gate": departure.get("gate"),
        "arrival_airport_iata": arrival.get("airport", {}).get("iata"),
        "arrival_airport": arrival.get("airport", {}).get("name"),
        "arrival_scheduled": arrival.get("scheduledTime", {}).get("local"),
        "arrival_actual": arrival.get("actualTime", {}).get("local"),
        "arrival_terminal": arrival.get("terminal"),
        "arrival_gate": arrival.get("gate"),
        "aircraft_model": model,
        "aircraft_registration": aircraft.get("reg"),
    }


def aerodatabox_flight_by_number(flight: str, date: str) -> dict[str, Any]:
    """Status de um voo pelo número e data (AeroDataBox, RapidAPI).

    ``flight`` como ``LA8012``; ``date`` no formato ``AAAA-MM-DD``
    (data local do voo). RapidAPI Basic: 600 unidades/mês grátis.
    Chave via ``AERODATABOX_API_KEY``. Levanta ``ValidationError``
    para número de voo ou data inválidos.
    """
    number = _require_flight_number(flight)
    day = _require_date(date)
    data, err = _aerodatabox_query(
        f"/flights/number/{quote(number)}/{day}?withAircraftImage=false&withLocation=false"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("aerodatabox", number=number, date=day, found=False, flights=[])
        return err
    flights = []
    if isinstance(data, list):
        flights = [_simplify_aerodatabox_flight(item)
                   for item in data if isinstance(item, dict)]
    return _ok("aerodatabox", number=number, date=day, found=bool(flights), flights=flights)


def aerodatabox_airport_flights(iata: str, date: str, time: str,
                                direction: str = "Departures") -> dict[str, Any]:
    """Voos de um aeroporto num dia/hora (AeroDataBox, RapidAPI).

    ``direction`` é ``Departures`` ou ``Arrivals``; ``time`` no formato
    ``HH:MM`` (hora local). RapidAPI Basic: 600 unidades/mês grátis.
    Chave via ``AERODATABOX_API_KEY``. Levanta ``ValidationError``
    para IATA, data, hora ou direção inválidos.
    """
    code = _require_iata(iata)
    day = _require_date(date)
    when = _require_text(time, "time")
    if not _TIME_RE.match(when):
        raise ValidationError("time deve estar no formato HH:MM (ex.: 08:30)")
    direction = _require_text(direction, "direction")
    if direction not in ("Departures", "Arrivals"):
        raise ValidationError("direction deve ser 'Departures' ou 'Arrivals'")
    data, err = _aerodatabox_query(
        f"/flights/airports/iata/{code}/{day}/{quote(when)}/{direction}"
        "?withCancelled=false&withCodeshared=false&withCargo=false"
        "&withPrivate=false&withLocation=false"
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("aerodatabox", iata=code, date=day, time=when,
                       direction=direction, flights=[])
        return err
    flights = []
    if isinstance(data, dict):
        flights = [_simplify_aerodatabox_flight(item)
                   for item in data.get("departures") or data.get("arrivals") or []
                   if isinstance(item, dict)]
    elif isinstance(data, list):
        flights = [_simplify_aerodatabox_flight(item)
                   for item in data if isinstance(item, dict)]
    return _ok("aerodatabox", iata=code, date=day, time=when,
               direction=direction, flights=flights)


# ---------------------------------------------------------------------------
# adsb.lol (API aberta, sem chave)
# ---------------------------------------------------------------------------

def _simplify_adsblol_aircraft(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma aeronave do adsb.lol para campos comuns."""
    return {
        "hex": item.get("hex"),
        "flight": (item.get("flight") or "").strip() or None,
        "registration": item.get("r"),
        "aircraft_type": item.get("t"),
        "lat": _as_float(item.get("lat")),
        "lon": _as_float(item.get("lon")),
        "alt_baro_ft": _as_int(item.get("alt_baro")),
        "alt_geom_ft": _as_int(item.get("alt_geom")),
        "ground_speed_kt": _as_int(item.get("gs")),
        "track_deg": _as_float(item.get("track")),
        "squawk": item.get("squawk"),
        "emergency": item.get("emergency"),
        "category": item.get("category"),
        "seen_sec_ago": _as_float(item.get("seen")),
    }


def _adsblol_list(path: str) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    """Consulta o adsb.lol e extrai a lista ``ac``; erro vira dict."""
    data, err = _fetch_json("adsblol", f"{_ADSBLOL_API}{path}", _ADSBLOL_HOST)
    if err is not None:
        return None, err
    if not isinstance(data, dict) or not isinstance(data.get("ac"), list):
        return None, _fail("adsblol", "resposta inesperada do adsb.lol")
    return [_simplify_adsblol_aircraft(item)
            for item in data["ac"] if isinstance(item, dict)], None


def adsblol_aircraft_by_hex(icao24: str) -> dict[str, Any]:
    """Aeronave pelo endereço ICAO24 (adsb.lol, grátis, sem chave).

    Levanta ``ValidationError`` para ICAO24 fora do formato de 6 hex.
    """
    code = _require_icao24(icao24)
    aircraft, err = _adsblol_list(f"/hex/{code}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("adsblol", icao24=code, found=False, aircraft=None)
        return err
    found = aircraft[0] if aircraft else None
    return _ok("adsblol", icao24=code, found=found is not None, aircraft=found)


def adsblol_aircraft_by_callsign(callsign: str) -> dict[str, Any]:
    """Aeronaves por callsign (adsb.lol, grátis, sem chave).

    Levanta ``ValidationError`` para callsign fora do formato.
    """
    code = _require_callsign(callsign)
    aircraft, err = _adsblol_list(f"/callsign/{quote(code)}")
    if err is not None:
        if err.get("_not_found"):
            return _ok("adsblol", callsign=code, aircraft=[])
        return err
    return _ok("adsblol", callsign=code, aircraft=aircraft)


def adsblol_aircraft_near(lat: float, lon: float, dist_nm: int = 25) -> dict[str, Any]:
    """Aeronaves num raio em milhas náuticas (adsb.lol, grátis, sem chave).

    ``dist_nm`` de 1 a 250. Levanta ``ValidationError`` para
    coordenadas ou distância inválidas.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    dist = _require_limit(dist_nm, "dist_nm", 1, 250)
    aircraft, err = _adsblol_list(f"/lat/{lat_f}/lon/{lon_f}/dist/{dist}")
    if err is not None:
        return err
    return _ok("adsblol", lat=lat_f, lon=lon_f, dist_nm=dist, aircraft=aircraft)


def adsblol_military_aircraft() -> dict[str, Any]:
    """Aeronaves militares rastreadas no momento (adsb.lol, sem chave).

    A lista é dinâmica e o rate limit também; 429 devolve
    ``ok: False`` com ``rate_limited`` e ``retry_after``.
    """
    aircraft, err = _adsblol_list("/mil")
    if err is not None:
        return err
    return _ok("adsblol", aircraft=aircraft)


# ---------------------------------------------------------------------------
# Transitland (REST v2; GraphQL só no plano pago)
# ---------------------------------------------------------------------------

def _transitland_query(path: str, params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API REST v2 do Transitland; retorna (dados, erro)."""
    key = _api_key("TRANSITLAND_API_KEY")
    if key is None:
        return None, _missing_key("transitland", "TRANSITLAND_API_KEY")
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = f"{_TRANSITLAND_API}{path}?api_key={quote(key)}&{query}"
    return _fetch_json("transitland", url, _TRANSITLAND_HOST)


def _require_onestop(value: Any, name: str = "onestop_id") -> str:
    """Exige identificador onestop (letras, dígitos, ``-``, ``_``, ``~``)."""
    text = _require_text(value, name)
    if not _ONESTOP_RE.match(text):
        raise ValidationError(f"{name} inválido: {text}")
    return text


def transitland_stops_near(lat: float, lon: float, radius_m: int = 500,
                           limit: int = 10) -> dict[str, Any]:
    """Paradas de trânsito perto de um ponto (Transitland, 10k req/mês).

    ``radius_m`` de 1 a 5000 metros; ``limit`` de 1 a 100. Chave via
    ``TRANSITLAND_API_KEY``. Levanta ``ValidationError`` para
    coordenadas, raio ou limite inválidos.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    radius = _require_limit(radius_m, "radius_m", 1, 5000)
    limit = _require_limit(limit)
    data, err = _transitland_query("/stops", {
        "lat": str(lat_f), "lon": str(lon_f),
        "radius": str(radius), "limit": str(limit),
    })
    if err is not None:
        return err
    stops = []
    if isinstance(data, dict):
        for item in data.get("stops") or []:
            if not isinstance(item, dict):
                continue
            geometry = item.get("geometry") or {}
            coords = geometry.get("coordinates") or [None, None]
            stops.append({
                "onestop_id": item.get("onestop_id"),
                "name": item.get("stop_name"),
                "lat": coords[1] if len(coords) > 1 else None,
                "lon": coords[0] if coords else None,
                "wheelchair_boarding": item.get("wheelchair_boarding"),
                "operators": [op.get("onestop_id") for op in item.get("operators") or []
                              if isinstance(op, dict)],
            })
    return _ok("transitland", lat=lat_f, lon=lon_f, radius_m=radius, stops=stops)


def transitland_stop_departures(onestop_id: str, limit: int = 10) -> dict[str, Any]:
    """Próximas partidas de uma parada (Transitland, 10k req/mês).

    ``onestop_id`` é o identificador da parada (ex.:
    ``s-9q8y-aeroportoguarulhos``). Chave via ``TRANSITLAND_API_KEY``.
    Levanta ``ValidationError`` para identificador ou limite inválidos.
    """
    stop = _require_onestop(onestop_id)
    limit = _require_limit(limit)
    data, err = _transitland_query(f"/stops/{quote(stop)}/departures", {"limit": str(limit)})
    if err is not None:
        if err.get("_not_found"):
            return _ok("transitland", onestop_id=stop, found=False, departures=[])
        return err
    departures = []
    if isinstance(data, dict):
        for stop_item in data.get("stops") or []:
            if not isinstance(stop_item, dict):
                continue
            for item in stop_item.get("departures") or []:
                if not isinstance(item, dict):
                    continue
                trip = item.get("trip") or {}
                route = trip.get("route") or {}
                departures.append({
                    "departure_time": item.get("departure_time"),
                    "arrival_time": item.get("arrival_time"),
                    "route_onestop_id": route.get("onestop_id"),
                    "route_short_name": route.get("route_short_name"),
                    "route_long_name": route.get("route_long_name"),
                    "headsign": trip.get("trip_headsign"),
                    "service_date": item.get("service_date"),
                    "stop_headsign": item.get("stop_headsign"),
                })
    return _ok("transitland", onestop_id=stop, found=True, departures=departures)


def transitland_routes(operator_onestop_id: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Rotas de trânsito, opcionalmente de uma operadora (Transitland).

    Sem ``operator_onestop_id``, devolve rotas gerais (paginadas pelo
    servidor). Chave via ``TRANSITLAND_API_KEY``. Levanta
    ``ValidationError`` para identificador ou limite inválidos.
    """
    limit = _require_limit(limit)
    params: dict[str, str] = {"limit": str(limit)}
    if operator_onestop_id is not None:
        params["operator_onestop_id"] = _require_onestop(operator_onestop_id, "operator_onestop_id")
    data, err = _transitland_query("/routes", params)
    if err is not None:
        return err
    routes = []
    if isinstance(data, dict):
        for item in data.get("routes") or []:
            if not isinstance(item, dict):
                continue
            operator = item.get("operator") or {}
            routes.append({
                "onestop_id": item.get("onestop_id"),
                "route_short_name": item.get("route_short_name"),
                "route_long_name": item.get("route_long_name"),
                "route_type": item.get("route_type"),
                "route_color": item.get("route_color"),
                "operator_onestop_id": operator.get("onestop_id"),
                "operator_name": operator.get("name"),
            })
    return _ok("transitland", routes=routes)


# ---------------------------------------------------------------------------
# MobilityData Catalog
# ---------------------------------------------------------------------------

def _mobilitydata_query(path: str, params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta o catálogo MobilityData; retorna (dados, erro).

    O token vai como parâmetro ``api_key`` na URL, conforme a
    documentação do catálogo (não confirmado por busca ao vivo na
    escrita deste módulo; se a API recusar com 401, confira o formato
    de autenticação na documentação oficial).
    """
    key = _api_key("MOBILITYDATA_API_KEY")
    if key is None:
        return None, _missing_key("mobilitydata", "MOBILITYDATA_API_KEY")
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = f"{_MOBILITYDATA_API}{path}?api_key={quote(key)}&{query}"
    return _fetch_json("mobilitydata", url, _MOBILITYDATA_HOST)


def _simplify_mobilitydata_feed(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um feed do catálogo MobilityData."""
    locations = item.get("locations") or []
    return {
        "id": item.get("id"),
        "data_type": item.get("data_type"),
        "provider": item.get("provider"),
        "feed_name": item.get("feed_name"),
        "feed_contact_email": item.get("feed_contact_email"),
        "source_info": item.get("source_info"),
        "country_code": item.get("country_code"),
        "locations": [
            {"country_code": loc.get("country_code"), "subdivision_name": loc.get("subdivision_name"),
             "municipality": loc.get("municipality")}
            for loc in locations if isinstance(loc, dict)
        ],
        "urls": item.get("urls") or {},
        "status": item.get("status"),
    }


def mobilitydata_gtfs_feeds(country_code: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Feeds GTFS do catálogo mundial (MobilityData, token grátis).

    ``country_code`` opcional (ISO-2, ex.: ``BR``). Token via
    ``MOBILITYDATA_API_KEY``. Levanta ``ValidationError`` para código
    de país ou limite inválidos.
    """
    limit = _require_limit(limit)
    params: dict[str, str] = {"limit": str(limit)}
    if country_code is not None:
        code = _require_text(country_code, "country_code").upper()
        if len(code) != 2 or not code.isalpha():
            raise ValidationError("country_code deve ser ISO-2 (ex.: BR)")
        params["country_code"] = code
    data, err = _mobilitydata_query("/gtfs/feeds", params)
    if err is not None:
        return err
    feeds = []
    if isinstance(data, list):
        feeds = [_simplify_mobilitydata_feed(item)
                 for item in data if isinstance(item, dict)]
    return _ok("mobilitydata", feeds=feeds)


def mobilitydata_gbfs_feeds(country_code: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Feeds GBFS (bicicletas/patinetes) do catálogo mundial (MobilityData).

    ``country_code`` opcional (ISO-2, ex.: ``BR``). Cada feed traz a
    URL do ``gbfs.json`` da operadora, usável em
    :func:`gbfs_feed_index`. Token via ``MOBILITYDATA_API_KEY``.
    Levanta ``ValidationError`` para código de país ou limite inválidos.
    """
    limit = _require_limit(limit)
    params: dict[str, str] = {"limit": str(limit)}
    if country_code is not None:
        code = _require_text(country_code, "country_code").upper()
        if len(code) != 2 or not code.isalpha():
            raise ValidationError("country_code deve ser ISO-2 (ex.: BR)")
        params["country_code"] = code
    data, err = _mobilitydata_query("/gbfs/feeds", params)
    if err is not None:
        return err
    feeds = []
    if isinstance(data, list):
        feeds = [_simplify_mobilitydata_feed(item)
                 for item in data if isinstance(item, dict)]
    return _ok("mobilitydata", feeds=feeds)


# ---------------------------------------------------------------------------
# GBFS feeds (JSON por operadora; host variável — ver docstring do módulo)
# ---------------------------------------------------------------------------

def gbfs_feed_index(feed_url: str) -> dict[str, Any]:
    """Índice de um feed GBFS (``gbfs.json``) de uma operadora.

    Recebe a URL do ``gbfs.json`` (ex.: a que vem do catálogo
    MobilityData) e devolve os arquivos do feed (``station_information``,
    ``station_status``, ``free_bike_status`` etc.) por idioma. Sem
    chave. Levanta ``ValidationError`` para URL sem HTTPS ou host
    inválido.
    """
    url, host = _validate_feed_url(feed_url)
    data, err = _fetch_json("gbfs", url, (host,))
    if err is not None:
        if err.get("_not_found"):
            return _ok("gbfs", feed_url=url, found=False, feeds=[])
        return err
    feeds: list[dict[str, Any]] = []
    if isinstance(data, dict):
        inner = data.get("data") or {}
        if isinstance(inner, dict):
            for lang, content in inner.items():
                if not isinstance(content, dict):
                    continue
                for item in content.get("feeds") or []:
                    if isinstance(item, dict):
                        feeds.append({
                            "language": lang,
                            "name": item.get("name"),
                            "url": item.get("url"),
                        })
    return _ok("gbfs", feed_url=url, found=True, feeds=feeds)


def gbfs_station_status(feed_url: str) -> dict[str, Any]:
    """Disponibilidade das estações de um feed GBFS (``station_status.json``).

    Recebe a URL direta do ``station_status.json`` da operadora e
    devolve, por estação, bicicletas e docas disponíveis e se está
    alugando/devolvendo. Sem chave. Levanta ``ValidationError`` para
    URL sem HTTPS ou host inválido.
    """
    url, host = _validate_feed_url(feed_url)
    data, err = _fetch_json("gbfs", url, (host,))
    if err is not None:
        if err.get("_not_found"):
            return _ok("gbfs", feed_url=url, found=False, stations=[])
        return err
    stations: list[dict[str, Any]] = []
    if isinstance(data, dict):
        inner = data.get("data") or {}
        if isinstance(inner, dict):
            for item in inner.get("stations") or []:
                if not isinstance(item, dict):
                    continue
                stations.append({
                    "station_id": item.get("station_id"),
                    "num_bikes_available": _as_int(item.get("num_bikes_available")),
                    "num_docks_available": _as_int(item.get("num_docks_available")),
                    "num_bikes_disabled": _as_int(item.get("num_bikes_disabled")),
                    "num_docks_disabled": _as_int(item.get("num_docks_disabled")),
                    "is_installed": item.get("is_installed"),
                    "is_renting": item.get("is_renting"),
                    "is_returning": item.get("is_returning"),
                    "last_reported": _as_int(item.get("last_reported")),
                })
    return _ok("gbfs", feed_url=url, found=True, stations=stations)


# ---------------------------------------------------------------------------
# OpenSeaMap (sem API própria documentada — URL pública do mapa)
# ---------------------------------------------------------------------------

def openseamap_map_url(lat: float, lon: float, zoom: int = 12) -> dict[str, Any]:
    """URL pública do mapa náutico OpenSeaMap num ponto (sem fetch).

    O OpenSeaMap não tem API própria documentada: a função monta a URL
    do mapa interativo (camadas de cartas, faróis e portos, dados OSM)
    para abrir no navegador. Não faz requisição de rede. Levanta
    ``ValidationError`` para coordenadas ou zoom inválidos.
    """
    lat_f, lon_f = _require_lat_lon(lat, lon)
    zoom = _require_zoom(zoom)
    url = (f"https://map.openseamap.org/?zoom={zoom}&lat={lat_f}"
           f"&lon={lon_f}&layers=B0TFTF")
    return _ok("openseamap", lat=lat_f, lon=lon_f, zoom=zoom, url=url,
               note="OpenSeaMap não tem API própria documentada; abra a URL no navegador")


# ---------------------------------------------------------------------------
# OurAirports (download CSV em domínio público)
# ---------------------------------------------------------------------------

def _ourairports_rows() -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    """Baixa e parseia o CSV público de aeroportos; erro vira dict."""
    text, err = _fetch_text("ourairports", _OURAIRPORTS_CSV, _OURAIRPORTS_HOST,
                            max_bytes=_CSV_MAX_BYTES)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("ourairports",
                               "CSV de aeroportos não encontrado no OurAirports (HTTP 404)",
                               rate=err.get("rate_limit"), status=404)
        return None, err
    rows: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        if not isinstance(row, dict):
            continue
        rows.append(row)
    return rows, None


def _simplify_ourairports(row: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma linha do CSV OurAirports."""
    return {
        "ident": row.get("ident"),
        "type": row.get("type"),
        "name": row.get("name"),
        "latitude_deg": _as_float(row.get("latitude_deg")),
        "longitude_deg": _as_float(row.get("longitude_deg")),
        "elevation_ft": _as_int(row.get("elevation_ft")),
        "continent": row.get("continent"),
        "iso_country": row.get("iso_country"),
        "iso_region": row.get("iso_region"),
        "municipality": row.get("municipality"),
        "scheduled_service": row.get("scheduled_service"),
        "gps_code": row.get("gps_code"),
        "iata_code": row.get("iata_code"),
        "local_code": row.get("local_code"),
        "home_link": row.get("home_link"),
        "wikipedia_link": row.get("wikipedia_link"),
    }


def ourairports_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca aeroportos por nome, cidade, IATA ou país (OurAirports).

    Baixa o CSV público (domínio público, ~70 mil aeroportos) e busca
    nele, sem chave. ``limit`` de 1 a 100. Levanta ``ValidationError``
    para busca vazia ou limite inválido.
    """
    text = _require_text(query, "query").lower()
    limit = _require_limit(limit)
    rows, err = _ourairports_rows()
    if err is not None:
        return err
    matches = []
    for row in rows or []:
        haystack = " ".join(
            str(row.get(field) or "")
            for field in ("name", "municipality", "iata_code", "ident",
                          "iso_country", "iso_region", "gps_code")
        ).lower()
        if text in haystack:
            matches.append(_simplify_ourairports(row))
            if len(matches) >= limit:
                break
    return _ok("ourairports", query=text, airports=matches)


def ourairports_by_iata(iata: str) -> dict[str, Any]:
    """Aeroporto pelo código IATA exato (OurAirports, CSV público).

    Baixa o CSV público e busca nele, sem chave. Levanta
    ``ValidationError`` para IATA inválido.
    """
    code = _require_iata(iata)
    rows, err = _ourairports_rows()
    if err is not None:
        return err
    for row in rows or []:
        if (row.get("iata_code") or "").upper() == code:
            return _ok("ourairports", iata=code, found=True,
                       airport=_simplify_ourairports(row))
    return _ok("ourairports", iata=code, found=False, airport=None)


# ---------------------------------------------------------------------------
# OpenFlights (download de arquivos .dat abertos)
# ---------------------------------------------------------------------------

def _openflights_file(filename: str) -> tuple[list[list[str]] | None, dict[str, Any] | None]:
    """Baixa e parseia um arquivo .dat do OpenFlights; erro vira dict."""
    text, err = _fetch_text("openflights", f"{_OPENFLIGHTS_BASE}/{filename}",
                            _OPENFLIGHTS_HOST, max_bytes=_CSV_MAX_BYTES)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("openflights",
                               f"arquivo {filename} não encontrado no OpenFlights (HTTP 404)",
                               rate=err.get("rate_limit"), status=404)
        return None, err
    rows = [row for row in csv.reader(io.StringIO(text)) if row]
    return rows, None


def openflights_airports_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca aeroportos por nome, cidade, país ou IATA (OpenFlights).

    Baixa o ``airports.dat`` público (dados abertos) e busca nele, sem
    chave. ``limit`` de 1 a 100. Levanta ``ValidationError`` para busca
    vazia ou limite inválido.
    """
    text = _require_text(query, "query").lower()
    limit = _require_limit(limit)
    rows, err = _openflights_file("airports.dat")
    if err is not None:
        return err
    airports = []
    for row in rows or []:
        # Airport ID, Name, City, Country, IATA, ICAO, Lat, Lon, Alt,
        # Timezone, DST, Tz database time zone, Type, Source.
        if len(row) < 6:
            continue
        haystack = " ".join(str(row[i]) for i in (1, 2, 3, 4, 5)).lower()
        if text in haystack:
            airports.append({
                "airport_id": row[0],
                "name": row[1],
                "city": row[2],
                "country": row[3],
                "iata": row[4] if row[4] != "\\N" else None,
                "icao": row[5] if row[5] != "\\N" else None,
                "latitude": _as_float(row[6]) if len(row) > 6 else None,
                "longitude": _as_float(row[7]) if len(row) > 7 else None,
                "timezone": row[10] if len(row) > 10 else None,
                "type": row[12] if len(row) > 12 else None,
            })
            if len(airports) >= limit:
                break
    return _ok("openflights", query=text, airports=airports)


def openflights_airlines_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca companhias por nome, país, IATA ou callsign (OpenFlights).

    Baixa o ``airlines.dat`` público (dados abertos) e busca nele, sem
    chave. ``limit`` de 1 a 100. Levanta ``ValidationError`` para busca
    vazia ou limite inválido.
    """
    text = _require_text(query, "query").lower()
    limit = _require_limit(limit)
    rows, err = _openflights_file("airlines.dat")
    if err is not None:
        return err
    airlines = []
    for row in rows or []:
        # Airline ID, Name, Alias, IATA, ICAO, Callsign, Country, Active.
        if len(row) < 7:
            continue
        haystack = " ".join(str(row[i]) for i in (1, 3, 4, 5, 6)).lower()
        if text in haystack:
            airlines.append({
                "airline_id": row[0],
                "name": row[1],
                "alias": row[2] if row[2] != "\\N" else None,
                "iata": row[3] if row[3] != "\\N" else None,
                "icao": row[4] if row[4] != "\\N" else None,
                "callsign": row[5] if row[5] != "\\N" else None,
                "country": row[6],
                "active": row[7] if len(row) > 7 else None,
            })
            if len(airlines) >= limit:
                break
    return _ok("openflights", query=text, airlines=airlines)


def openflights_routes(source_iata: str, dest_iata: str | None = None,
                       limit: int = 10) -> dict[str, Any]:
    """Rotas a partir de um aeroporto (OpenFlights, ``routes.dat``).

    Baixa o ``routes.dat`` público (dados abertos) e busca nele, sem
    chave. ``dest_iata`` opcional filtra o destino. ``limit`` de 1 a
    100. Levanta ``ValidationError`` para IATA ou limite inválidos.
    """
    source = _require_iata(source_iata, "source_iata")
    dest = _require_iata(dest_iata, "dest_iata") if dest_iata is not None else None
    limit = _require_limit(limit)
    rows, err = _openflights_file("routes.dat")
    if err is not None:
        return err
    routes = []
    for row in rows or []:
        # Airline, Airline ID, Source airport, Source airport ID,
        # Destination airport, Destination airport ID, Codeshare,
        # Stops, Equipment.
        if len(row) < 9:
            continue
        if row[2] != source:
            continue
        if dest is not None and row[4] != dest:
            continue
        routes.append({
            "airline_iata": row[0],
            "airline_id": row[1],
            "source_iata": row[2],
            "dest_iata": row[4],
            "codeshare": row[6],
            "stops": _as_int(row[7]),
            "equipment": row[8],
        })
        if len(routes) >= limit:
            break
    return _ok("openflights", source_iata=source, dest_iata=dest, routes=routes)
