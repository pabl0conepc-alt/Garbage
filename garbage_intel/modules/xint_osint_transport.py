"""Transporte para OSINT (expansão *INT — módulo xint_osint_transport).

Conectores públicos de leitura para transporte: DigiTraffic (Finlândia),
TfL Unified API (Londres), MBTA V3 API (Boston), iRail (Bélgica),
transport.rest (Deutsche Bahn), Valhalla (servidor demo OSM) e ANAC VRA
(dados abertos).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Chave de API só via variável de ambiente
(``TFL_APP_KEY``, opcional); nenhuma chave é fixada no código. Erros remotos
(HTTP 429/403/404, JSON inválido, timeout) não levantam exceção: a função
devolve ``{"source": ..., "ok": False, "error": ...}``. Só entrada local
inválida levanta ``ValidationError``. Quando a fonte devolve 429, o
``Retry-After`` (e os cabeçalhos de rate limit, quando presentes) é
registrado no retorno em ``rate_limit``.

Ressalvas: o VRA da ANAC é um dataset descoberto no CKAN do dados.gov.br e
o CSV é baixado e filtrado localmente. O Valhalla usa o servidor público de
demonstração do OpenStreetMap (uso leve, sem abuso).

Limitação LGPD: tudo aqui usa só dados públicos de transporte (trens, navios
AIS, metrô, ônibus, rotas e voos regulares). Nada aqui acessa dado restrito,
burla autenticação ou identifica pessoas fora do contexto público da fonte;
trate qualquer dado pessoal que apareça nos resultados como dado público
sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_transport_digitraffic_trains",
    "osint_transport_digitraffic_train",
    "osint_transport_digitraffic_marine_vessels",
    "osint_transport_tfl_line_status",
    "osint_transport_tfl_arrivals",
    "osint_transport_tfl_journey",
    "osint_transport_mbta_predictions",
    "osint_transport_irail_connections",
    "osint_transport_dbrest_departures",
    "osint_transport_valhalla_route",
    "osint_transport_anac_vra",
]

SOURCES: dict[str, dict[str, Any]] = {
    "digitraffic": {
        "name": "DigiTraffic (Finlândia)",
        "url": "https://digitraffic.fi",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_transport_digitraffic_trains",
            "osint_transport_digitraffic_train",
            "osint_transport_digitraffic_marine_vessels",
        ],
    },
    "tfl": {
        "name": "TfL Unified API",
        "url": "https://api.tfl.gov.uk",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; app_key opcional (TFL_APP_KEY)",
        "functions": [
            "osint_transport_tfl_line_status",
            "osint_transport_tfl_arrivals",
            "osint_transport_tfl_journey",
        ],
    },
    "mbta": {
        "name": "MBTA V3 API",
        "url": "https://api-v3.mbta.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_transport_mbta_predictions"],
    },
    "irail": {
        "name": "iRail (Bélgica)",
        "url": "https://api.irail.be",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_transport_irail_connections"],
    },
    "transport_rest": {
        "name": "transport.rest",
        "url": "https://transport.rest",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_transport_dbrest_departures"],
    },
    "valhalla": {
        "name": "Valhalla (demo OSM)",
        "url": "https://valhalla1.openstreetmap.de",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (servidor demo — uso leve)",
        "functions": ["osint_transport_valhalla_route"],
    },
    "anac": {
        "name": "ANAC — VRA",
        "url": "https://dados.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (download via dados.gov.br)",
        "functions": ["osint_transport_anac_vra"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_MAX_CSV_BYTES = 32 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

DIGITRAFFIC_HOST = "rata.digitraffic.fi"
DIGITRAFFIC_MARINE_HOST = "meri.digitraffic.fi"
TFL_HOST = "api.tfl.gov.uk"
MBTA_HOST = "api-v3.mbta.com"
IRAIL_HOST = "api.irail.be"
TRANSPORT_REST_HOST = "transport.rest"
VALHALLA_HOST = "valhalla1.openstreetmap.de"
DADOS_GOV_HOST = "dados.gov.br"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")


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
    """Valida o limite de resultados (1..50); levanta ValidationError."""
    if limit is None:
        return default
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit precisa ser um inteiro")
    if not 1 <= limit <= _MAX_LIMIT:
        raise ValidationError(f"limit precisa estar entre 1 e {_MAX_LIMIT}")
    return limit


def _require_date(value: Any, nome: str) -> str:
    """Valida uma data AAAA-MM-DD; levanta ValidationError."""
    text = _require_text(value, nome, max_len=10)
    if not _DATE_RE.match(text):
        raise ValidationError(f"{nome} precisa estar no formato AAAA-MM-DD")
    return text


def _require_id(value: Any, nome: str) -> int:
    """Valida um ID numérico maior que zero; levanta ValidationError."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{nome} precisa ser um inteiro maior que zero")
    return value


def _require_latlon(latitude: Any, longitude: Any) -> tuple[float, float]:
    """Valida latitude (-90..90) e longitude (-180..180)."""
    for name, value, low, high in (
        ("latitude", latitude, -90.0, 90.0),
        ("longitude", longitude, -180.0, 180.0),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValidationError(f"{name} precisa ser um número")
        if not low <= float(value) <= high:
            raise ValidationError(f"{name} fora do intervalo {low}..{high}")
    return float(latitude), float(longitude)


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
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = _MAX_BYTES,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição; devolve (resultado, erro) — só um dos dois."""
    try:
        result = fetcher(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=(host,),
            max_bytes=max_bytes,
            timeout=_TIMEOUT,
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
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = _MAX_BYTES,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """Requisição + parse JSON; devolve (dados, resultado, erro)."""
    result, error = _fetch(
        fetcher, url, source, host,
        method=method, headers=headers, body=body, max_bytes=max_bytes,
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


def _list(value: Any) -> list[Any]:
    """Normaliza um valor para lista (vazia quando não for lista)."""
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------------------
# 1. DigiTraffic — trens e navios na Finlândia (sem chave)
# ---------------------------------------------------------------------------

def osint_transport_digitraffic_trains(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os trens ao vivo na Finlândia (DigiTraffic).

    Devolve ``{"source", "ok", "trens": [...]}`` com número, estação, atraso
    em minutos e cancelamento.
    """
    count = _require_limit(limit)
    url = "https://rata.digitraffic.fi/api/v1/live-trains"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "digitraffic", DIGITRAFFIC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "digitraffic", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("digitraffic", "o DigiTraffic devolveu um JSON inesperado", result)
    trens = []
    for train in data[:count]:
        if not isinstance(train, dict):
            continue
        rows = _list(train.get("timeTableRows"))
        current = None
        for row in rows:
            if isinstance(row, dict) and row.get("liveEstimateTime"):
                current = row
                break
        if current is None and rows and isinstance(rows[0], dict):
            current = rows[0]
        station = _str(current.get("stationShortCode")) if current else None
        atraso = None
        if current:
            diff = _int(current.get("differenceInMinutes"))
            atraso = diff
        trens.append({
            "numero": _int(train.get("trainNumber")),
            "estacao": station,
            "atraso_min": atraso,
            "cancelado": bool(train.get("cancelled")) if "cancelled" in train else None,
        })
    out = {"source": "digitraffic", "ok": True, "trens": trens}
    return _with_rate_limit(out, result)


def osint_transport_digitraffic_train(
    numero: int,
    data: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um trem por número e data (DigiTraffic).

    Devolve ``{"source", "ok", "trem": {"numero", "paradas": [...]}}`` com
    paradas e horários reais.
    """
    train_number = _require_id(numero, "numero")
    day = _require_date(data, "data")
    url = f"https://rata.digitraffic.fi/api/v1/trains/{day}/{train_number}"
    result_data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "digitraffic", DIGITRAFFIC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "digitraffic", "ok": False, "error": "erro desconhecido"}
    if not isinstance(result_data, dict):
        return _fail("digitraffic", "o DigiTraffic devolveu um JSON inesperado", result)
    rows = _list(result_data.get("timeTableRows"))
    paradas = [
        {
            "estacao": _str(row.get("stationShortCode")),
            "tipo": _str(row.get("type")),
            "horario_previsto": _str(row.get("scheduledTime")),
            "horario_real": _str(row.get("liveEstimateTime")) or _str(row.get("actualTime")),
            "atraso_min": _int(row.get("differenceInMinutes")),
            "cancelado": bool(row.get("cancelled")) if "cancelled" in row else None,
        }
        for row in rows if isinstance(row, dict)
    ]
    out = {
        "source": "digitraffic",
        "ok": True,
        "trem": {"numero": train_number, "paradas": paradas},
    }
    return _with_rate_limit(out, result)


def osint_transport_digitraffic_marine_vessels(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista navios (AIS) em águas finlandesas (DigiTraffic).

    Devolve ``{"source", "ok", "navios": [...]}`` com MMSI, nome, lat, lon e
    velocidade.
    """
    count = _require_limit(limit)
    url = "https://meri.digitraffic.fi/api/v1/locations/latest"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "digitraffic", DIGITRAFFIC_MARINE_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "digitraffic", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("digitraffic", "o DigiTraffic devolveu um JSON inesperado", result)
    navios = []
    for vessel in data[:count]:
        if not isinstance(vessel, dict):
            continue
        navios.append({
            "mmsi": _int(vessel.get("mmsi")),
            "nome": _str(vessel.get("name")),
            "latitude": _float(vessel.get("lat")),
            "longitude": _float(vessel.get("lon")),
            "velocidade_nos": _float(vessel.get("sog")),
            "rumo": _float(vessel.get("cog")),
        })
    out = {"source": "digitraffic", "ok": True, "navios": navios}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. TfL — linhas, chegadas e rotas em Londres (app_key opcional)
# ---------------------------------------------------------------------------

def _tfl_params(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Parâmetros da TfL; app_key opcional via ambiente."""
    params: dict[str, str] = {}
    key = os.environ.get("TFL_APP_KEY")
    if key and key.strip():
        params["app_key"] = key.strip()
    if extra:
        params.update(extra)
    return params


def osint_transport_tfl_line_status(
    modo: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o status das linhas de Londres (metrô, ônibus, DLR).

    ``modo`` restringe o modo (ex.: ``"tube"``, ``"bus"``, ``"dlr"``).
    Devolve ``{"source", "ok", "linhas": [...]}`` com linha, status e motivo.
    """
    if modo is None:
        path = "Line/Mode/tube,dlr,overground,elizabeth-line,tram,bus/Status"
    else:
        mode = _require_text(modo, "modo", max_len=50)
        path = f"Line/Mode/{quote(mode, safe='')}/Status"
    url = "https://api.tfl.gov.uk/" + path + "?" + urlencode(_tfl_params())
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tfl", TFL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "tfl", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("tfl", "a TfL devolveu um JSON inesperado", result)
    linhas = []
    for line in data:
        if not isinstance(line, dict):
            continue
        statuses = _list(line.get("lineStatuses"))
        status = statuses[0] if statuses and isinstance(statuses[0], dict) else {}
        linhas.append({
            "linha": _str(line.get("name")),
            "status": _str(status.get("statusSeverityDescription")),
            "motivo": _str(status.get("reason")),
        })
    out = {"source": "tfl", "ok": True, "linhas": linhas}
    return _with_rate_limit(out, result)


def osint_transport_tfl_arrivals(
    parada: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve as chegadas previstas numa parada de Londres (TfL).

    ``parada`` é o ID da parada (ex.: ``"490008660N"``). Devolve
    ``{"source", "ok", "chegadas": [...]}`` com linha, destino e minutos.
    """
    stop = _require_text(parada, "parada", max_len=100)
    count = _require_limit(limit)
    url = (
        "https://api.tfl.gov.uk/StopPoint/" + quote(stop, safe="") + "/Arrivals?"
        + urlencode(_tfl_params())
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tfl", TFL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "tfl", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("tfl", "a TfL devolveu um JSON inesperado", result)
    chegadas = []
    for item in sorted(data, key=lambda x: x.get("timeToStation", 0) if isinstance(x, dict) else 0)[:count]:
        if not isinstance(item, dict):
            continue
        segundos = _int(item.get("timeToStation"))
        chegadas.append({
            "linha": _str(item.get("lineName")),
            "destino": _str(item.get("destinationName")),
            "minutos": round(segundos / 60, 1) if segundos is not None else None,
            "plataforma": _str(item.get("platformName")),
        })
    out = {"source": "tfl", "ok": True, "chegadas": chegadas}
    return _with_rate_limit(out, result)


def osint_transport_tfl_journey(
    origem: str,
    destino: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve uma rota entre dois pontos em Londres (TfL).

    ``origem`` e ``destino`` são nomes de lugares ou coordenadas
    ``"lat,lon"``. Devolve ``{"source", "ok", "rotas": [...]}`` com modos,
    duração em minutos e trechos.
    """
    origin = _require_text(origem, "origem")
    destination = _require_text(destino, "destino")
    url = (
        "https://api.tfl.gov.uk/Journey/JourneyResults/"
        + quote(origin, safe="") + "/to/" + quote(destination, safe="")
        + "?" + urlencode(_tfl_params())
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tfl", TFL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "tfl", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("tfl", "a TfL devolveu um JSON inesperado", result)
    journeys = _list(data.get("journeys"))
    rotas = []
    for journey in journeys:
        if not isinstance(journey, dict):
            continue
        legs = _list(journey.get("legs"))
        modes = []
        trechos = []
        for leg in legs:
            if not isinstance(leg, dict):
                continue
            mode = leg.get("mode") if isinstance(leg.get("mode"), dict) else {}
            mode_name = _str(mode.get("name"))
            if mode_name and mode_name not in modes:
                modes.append(mode_name)
            trechos.append({
                "modo": mode_name,
                "instrucao": _str(leg.get("instruction", {}).get("summary")) if isinstance(leg.get("instruction"), dict) else None,
                "duracao_min": _int(leg.get("duration")),
            })
        rotas.append({
            "modos": modes,
            "duracao_min": _int(journey.get("duration")),
            "trechos": trechos,
        })
    out = {"source": "tfl", "ok": True, "rotas": rotas}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. MBTA — previsões de chegada em Boston (sem chave)
# ---------------------------------------------------------------------------

def osint_transport_mbta_predictions(
    parada: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve as previsões de chegada do MBTA por parada (Boston).

    ``parada`` é o ID da parada (ex.: ``"place-sstat"``). Devolve
    ``{"source", "ok", "previsoes": [...]}`` com rota, destino e minutos.
    """
    stop = _require_text(parada, "parada", max_len=100)
    count = _require_limit(limit)
    params = {
        "filter[stop]": stop,
        "sort": "arrival_time",
        "page[limit]": str(count),
        "include": "route,trip",
    }
    url = "https://api-v3.mbta.com/predictions?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "mbta", MBTA_HOST,
        headers={"Accept": "application/vnd.api+json"},
    )
    if error is not None or result is None:
        return error or {"source": "mbta", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("mbta", "o MBTA devolveu um JSON inesperado", result)
    included = _list(data.get("included"))
    routes = {}
    trips = {}
    for item in included:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        if item.get("type") == "route":
            routes[item.get("id")] = _str(attrs.get("long_name")) or _str(attrs.get("short_name"))
        elif item.get("type") == "trip":
            trips[item.get("id")] = _str(attrs.get("headsign"))
    previsoes = []
    for pred in _list(data.get("data")):
        if not isinstance(pred, dict):
            continue
        attrs = pred.get("attributes") if isinstance(pred.get("attributes"), dict) else {}
        rels = pred.get("relationships") if isinstance(pred.get("relationships"), dict) else {}
        route_rel = rels.get("route") if isinstance(rels.get("route"), dict) else {}
        trip_rel = rels.get("trip") if isinstance(rels.get("trip"), dict) else {}
        route_data = route_rel.get("data") if isinstance(route_rel.get("data"), dict) else {}
        trip_data = trip_rel.get("data") if isinstance(trip_rel.get("data"), dict) else {}
        arrival = _str(attrs.get("arrival_time"))
        minutos = None
        if arrival:
            try:
                when = datetime.fromisoformat(arrival.replace("Z", "+00:00"))
                minutos = round((when - datetime.now(timezone.utc)).total_seconds() / 60, 1)
            except ValueError:
                minutos = None
        previsoes.append({
            "rota": routes.get(route_data.get("id")),
            "destino": trips.get(trip_data.get("id")),
            "minutos": minutos,
            "chegada": arrival,
        })
    out = {"source": "mbta", "ok": True, "previsoes": previsoes}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. iRail — conexões de trem na Bélgica (sem chave)
# ---------------------------------------------------------------------------

def osint_transport_irail_connections(
    origem: str,
    destino: str,
    data_hora: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve as conexões de trem na Bélgica entre duas estações (iRail).

    ``data_hora`` é opcional, no formato ``"DDMMYYHHMM"``. Devolve
    ``{"source", "ok", "conexoes": [...]}`` com partida, chegada, trocas e
    duração.
    """
    origin = _require_text(origem, "origem")
    destination = _require_text(destino, "destino")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "from": origin,
        "to": destination,
        "format": "json",
        "results": str(count),
    }
    if data_hora is not None:
        when = _require_text(data_hora, "data_hora", max_len=10)
        if not re.match(r"\A\d{10}\Z", when):
            raise ValidationError("data_hora precisa estar no formato DDMMYYHHMM")
        params["date"] = when[:6]
        params["time"] = when[6:]
    url = "https://api.irail.be/connections/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "irail", IRAIL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "irail", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("irail", "o iRail devolveu um JSON inesperado", result)
    items = _list(data.get("connection"))
    conexoes = []
    for conn in items:
        if not isinstance(conn, dict):
            continue
        departure = conn.get("departure") if isinstance(conn.get("departure"), dict) else {}
        arrival = conn.get("arrival") if isinstance(conn.get("arrival"), dict) else {}
        vias = conn.get("vias") if isinstance(conn.get("vias"), dict) else {}
        via_list = _list(vias.get("via"))
        conexoes.append({
            "partida": _str(departure.get("time")),
            "chegada": _str(arrival.get("time")),
            "trocas": len(via_list),
            "duracao_min": _int(conn.get("duration")),
        })
    out = {"source": "irail", "ok": True, "conexoes": conexoes}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. transport.rest — partidas da Deutsche Bahn (sem chave)
# ---------------------------------------------------------------------------

def osint_transport_dbrest_departures(
    estacao: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve as partidas da Deutsche Bahn por estação (transport.rest).

    ``estacao`` é o ID da estação (ex.: ``"8000105"`` para Frankfurt Hbf).
    Devolve ``{"source", "ok", "partidas": [...]}`` com linha, destino, hora
    e atraso.
    """
    station = _require_text(estacao, "estacao", max_len=50)
    count = _require_limit(limit)
    params = {"results": str(count), "departures": "true"}
    url = (
        "https://transport.rest/stations/" + quote(station, safe="") + "/departures?"
        + urlencode(params)
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "transport_rest", TRANSPORT_REST_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "transport_rest", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("transport_rest", "o transport.rest devolveu um JSON inesperado", result)
    partidas = []
    for dep in data:
        if not isinstance(dep, dict):
            continue
        line = dep.get("line") if isinstance(dep.get("line"), dict) else {}
        delay = _int(dep.get("delay"))
        partidas.append({
            "linha": _str(line.get("name")),
            "destino": _str(dep.get("direction")),
            "hora": _str(dep.get("when")) or _str(dep.get("plannedWhen")),
            "atraso_min": round(delay / 60, 1) if delay is not None else None,
        })
    out = {"source": "transport_rest", "ok": True, "partidas": partidas}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. Valhalla — rota no servidor demo OSM (sem chave)
# ---------------------------------------------------------------------------

def osint_transport_valhalla_route(
    lat_origem: float,
    lon_origem: float,
    lat_destino: float,
    lon_destino: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve uma rota entre dois pontos (Valhalla, servidor demo OSM).

    Devolve ``{"source", "ok", "rota": {"distancia_km", "tempo_min",
    "geometria"}}``.
    """
    lat1, lon1 = _require_latlon(lat_origem, lon_origem)
    lat2, lon2 = _require_latlon(lat_destino, lon_destino)
    body = json.dumps({
        "locations": [
            {"lat": lat1, "lon": lon1},
            {"lat": lat2, "lon": lon2},
        ],
        "costing": "auto",
    }).encode("utf-8")
    url = "https://valhalla1.openstreetmap.de/route"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "valhalla", VALHALLA_HOST,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if error is not None or result is None:
        return error or {"source": "valhalla", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("valhalla", "o Valhalla devolveu um JSON inesperado", result)
    trips = _list(data.get("trip"))
    if not trips or not isinstance(trips[0], dict):
        return _fail("valhalla", "o Valhalla não devolveu uma rota", result)
    trip = trips[0]
    summary = trip.get("summary") if isinstance(trip.get("summary"), dict) else {}
    out = {
        "source": "valhalla",
        "ok": True,
        "rota": {
            "distancia_km": _float(summary.get("length")),
            "tempo_min": _float(summary.get("time")) / 60 if _float(summary.get("time")) is not None else None,
            "geometria": _str(trip.get("shape")),
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. ANAC VRA — voos regulares ativos no Brasil (CKAN; sem chave)
# ---------------------------------------------------------------------------

def _csv_rows(body: bytes, source: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Faz o parse de um CSV (detecta o separador); devolve (linhas, erro)."""
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = body.decode("latin-1")
        except UnicodeDecodeError:
            return [], _fail(source, "o CSV não pôde ser decodificado")
    try:
        rows = [dict(r) for r in csv.DictReader(io.StringIO(text)) if r]
    except csv.Error as exc:
        return [], _fail(source, f"o CSV não pôde ser lido: {exc}")
    if rows and len(rows[0]) == 1:
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=";,|\t")
        except csv.Error:
            dialect = None
        if dialect is not None:
            try:
                rows = [
                    dict(r)
                    for r in csv.DictReader(io.StringIO(text), dialect=dialect)
                    if r
                ]
            except csv.Error:
                pass
    return rows, None


def _pick(row: dict[str, Any], *fragments: str) -> str | None:
    """Primeiro valor cuja chave contenha um dos fragmentos (sem caixa)."""
    lowered = {str(k).lower(): v for k, v in row.items()}
    for fragment in fragments:
        for key, value in lowered.items():
            if fragment in key:
                text = _str(value)
                if text:
                    return text
    return None


def osint_transport_anac_vra(
    rota: str,
    data: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista voos regulares ativos no Brasil por rota e período (ANAC VRA).

    ``rota`` é ``"ORIGEM-DESTINO"`` com códigos IATA (ex.: ``"GRU-SDU"``).
    O dataset é descoberto no CKAN do dados.gov.br (busca por "VRA ANAC") e
    o CSV é baixado e filtrado localmente. Devolve ``{"source", "ok",
    "total", "voos": [...]}`` com empresa, origem, destino e frequência.
    """
    route = _require_text(rota, "rota", max_len=20).upper()
    if not re.match(r"\A[A-Z]{3}-[A-Z]{3}\Z", route):
        raise ValidationError("rota precisa estar no formato ORIGEM-DESTINO (ex.: GRU-SDU)")
    count = _require_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    period = None
    if data is not None:
        period = _require_date(data, "data")
    params = {"q": "VRA ANAC", "rows": "5"}
    url = "https://dados.gov.br/api/3/action/package_search?" + urlencode(params)
    ckan_data, _, error = _fetch_json(fetch, url, "anac", DADOS_GOV_HOST)
    if error is not None:
        return error
    if not isinstance(ckan_data, dict):
        return _fail("anac", "o dados.gov.br devolveu um JSON inesperado")
    result = ckan_data.get("result") if isinstance(ckan_data.get("result"), dict) else {}
    resource_url = None
    for package in _list(result.get("results")):
        if not isinstance(package, dict):
            continue
        for resource in _list(package.get("resources")):
            if not isinstance(resource, dict):
                continue
            fmt = (_str(resource.get("format")) or "").upper()
            link = _str(resource.get("url"))
            if link and fmt == "CSV":
                resource_url = link
                break
        if resource_url:
            break
    if resource_url is None:
        return _fail("anac", "nenhum recurso CSV do VRA encontrado no dados.gov.br")
    host = urlsplit(resource_url).netloc
    csv_result, csv_error = _fetch(
        fetch, resource_url, "anac", host,
        headers={"Accept": "text/csv, */*"},
        max_bytes=_MAX_CSV_BYTES,
    )
    if csv_error is not None or csv_result is None:
        return csv_error or {"source": "anac", "ok": False, "error": "erro desconhecido"}
    rows, parse_error = _csv_rows(csv_result.body, "anac")
    if parse_error is not None:
        return parse_error
    origem, destino = route.split("-")
    voos: list[dict[str, Any]] = []
    for row in rows:
        row_origem = _pick(row, "origem", "aeroporto_origem", "sigla_origem")
        row_destino = _pick(row, "destino", "aeroporto_destino", "sigla_destino")
        if row_origem and row_origem.upper() != origem:
            continue
        if row_destino and row_destino.upper() != destino:
            continue
        if not row_origem and not row_destino:
            continue
        row_date = _pick(row, "data", "mes", "ano", "referencia", "referência")
        if period and row_date and period not in row_date:
            continue
        voos.append({
            "empresa": _pick(row, "empresa", "companhia", "cia"),
            "origem": row_origem or origem,
            "destino": row_destino or destino,
            "frequencia": _pick(row, "frequencia", "frequência", "voos", "operacoes", "operações"),
            "data": row_date,
        })
        if len(voos) >= count:
            break
    out = {"source": "anac", "ok": True, "total": len(voos), "voos": voos}
    return _with_rate_limit(out, csv_result)
