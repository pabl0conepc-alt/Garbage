"""Clima para OSINT (expansão *INT — módulo xint_osint_weather).

Conectores públicos de leitura para clima e clima espacial: Open-Meteo Air
Quality, Bright Sky (DWD), NASA POWER, CPTEC/INPE, NOAA SWPC e NOAA CO-OPS
Tides & Currents.

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só dados públicos de clima, qualidade do ar,
clima espacial e marés por coordenada/estação. Nada aqui acessa dado
restrito, burla autenticação ou identifica pessoas fora do contexto público
da fonte; trate qualquer dado pessoal que apareça nos resultados como dado
público sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import json
import re
from datetime import date
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_weather_openmeteo_air_quality",
    "osint_weather_brightsky_forecast",
    "osint_weather_nasa_power",
    "osint_weather_cptec_city",
    "osint_weather_swpc_kp",
    "osint_weather_swpc_aurora",
    "osint_weather_tides_predictions",
]

SOURCES: dict[str, dict[str, Any]] = {
    "openmeteo_aq": {
        "name": "Open-Meteo Air Quality",
        "url": "https://air-quality-api.open-meteo.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_weather_openmeteo_air_quality"],
    },
    "brightsky": {
        "name": "Bright Sky (DWD)",
        "url": "https://api.brightsky.dev",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_weather_brightsky_forecast"],
    },
    "nasa_power": {
        "name": "NASA POWER",
        "url": "https://power.larc.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_weather_nasa_power"],
    },
    "cptec": {
        "name": "CPTEC/INPE",
        "url": "https://servicos.cptec.inpe.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_weather_cptec_city"],
    },
    "swpc": {
        "name": "NOAA SWPC",
        "url": "https://services.swpc.noaa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_weather_swpc_kp",
            "osint_weather_swpc_aurora",
        ],
    },
    "coops": {
        "name": "NOAA CO-OPS Tides & Currents",
        "url": "https://api.tidesandcurrents.noaa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_weather_tides_predictions"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

OPENMETEO_AQ_HOST = "air-quality-api.open-meteo.com"
BRIGHTSKY_HOST = "api.brightsky.dev"
NASA_POWER_HOST = "power.larc.nasa.gov"
CPTEC_HOST = "servicos.cptec.inpe.br"
SWPC_HOST = "services.swpc.noaa.gov"
COOPS_HOST = "api.tidesandcurrents.noaa.gov"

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
# 1. Open-Meteo Air Quality — qualidade do ar e pólen (sem chave)
# ---------------------------------------------------------------------------

def osint_weather_openmeteo_air_quality(
    latitude: float,
    longitude: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a qualidade do ar e o pólen por coordenada (Open-Meteo).

    Devolve ``{"source", "ok", "qualidade_ar": {"aqi", "pm25", "o3",
    "polen"}}``.
    """
    lat, lon = _require_latlon(latitude, longitude)
    params = {
        "latitude": str(lat),
        "longitude": str(lon),
        "current": "european_aqi,pm2_5,ozone",
        "hourly": "alder_pollen,birch_pollen,grass_pollen",
        "domains": "auto",
        "forecast_days": "1",
    }
    url = "https://air-quality-api.open-meteo.com/v1/air-quality?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "openmeteo_aq", OPENMETEO_AQ_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "openmeteo_aq", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openmeteo_aq", "o Open-Meteo devolveu um JSON inesperado", result)
    current = data.get("current") if isinstance(data.get("current"), dict) else {}
    hourly = data.get("hourly") if isinstance(data.get("hourly"), dict) else {}
    polen = {}
    for key in ("alder_pollen", "birch_pollen", "grass_pollen"):
        values = _list(hourly.get(key))
        polen[key] = _float(values[0]) if values else None
    out = {
        "source": "openmeteo_aq",
        "ok": True,
        "qualidade_ar": {
            "aqi": _float(current.get("european_aqi")),
            "pm25": _float(current.get("pm2_5")),
            "o3": _float(current.get("ozone")),
            "polen": polen,
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. Bright Sky (DWD) — previsão horária (sem chave)
# ---------------------------------------------------------------------------

def osint_weather_brightsky_forecast(
    latitude: float,
    longitude: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a previsão horária do DWD por coordenada (Bright Sky).

    Devolve ``{"source", "ok", "previsao": [...]}`` com hora, temperatura,
    chuva e vento (só o dia de hoje).
    """
    lat, lon = _require_latlon(latitude, longitude)
    today = date.today().isoformat()
    params = {"lat": str(lat), "lon": str(lon), "date": today}
    url = "https://api.brightsky.dev/weather?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "brightsky", BRIGHTSKY_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "brightsky", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("brightsky", "o Bright Sky devolveu um JSON inesperado", result)
    items = _list(data.get("weather"))
    previsao = [
        {
            "hora": _str(w.get("timestamp")),
            "temperatura_c": _float(w.get("temperature")),
            "chuva_mm": _float(w.get("precipitation")),
            "vento_kmh": _float(w.get("wind_speed")),
            "condicao": _str(w.get("condition")),
        }
        for w in items if isinstance(w, dict)
    ]
    out = {"source": "brightsky", "ok": True, "previsao": previsao}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. NASA POWER — séries diárias de temperatura e radiação (sem chave)
# ---------------------------------------------------------------------------

def osint_weather_nasa_power(
    latitude: float,
    longitude: float,
    data_inicial: str,
    data_final: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve séries diárias de temperatura e radiação solar (NASA POWER).

    Datas no formato AAAA-MM-DD. Devolve ``{"source", "ok", "serie":
    [...]}`` com data, temperatura e radiação.
    """
    lat, lon = _require_latlon(latitude, longitude)
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    params = {
        "parameters": "T2M,ALLSKY_SFC_SW_DWN",
        "community": "RE",
        "longitude": str(lon),
        "latitude": str(lat),
        "start": start.replace("-", ""),
        "end": end.replace("-", ""),
        "format": "JSON",
    }
    url = "https://power.larc.nasa.gov/api/temporal/daily/point?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "nasa_power", NASA_POWER_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "nasa_power", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("nasa_power", "o NASA POWER devolveu um JSON inesperado", result)
    properties = data.get("properties") if isinstance(data.get("properties"), dict) else {}
    parameter = properties.get("parameter") if isinstance(properties.get("parameter"), dict) else {}
    temps = parameter.get("T2M") if isinstance(parameter.get("T2M"), dict) else {}
    radiation = parameter.get("ALLSKY_SFC_SW_DWN") if isinstance(parameter.get("ALLSKY_SFC_SW_DWN"), dict) else {}
    serie = []
    for day_key in sorted(temps.keys()):
        day = f"{day_key[:4]}-{day_key[4:6]}-{day_key[6:]}" if len(day_key) == 8 else day_key
        serie.append({
            "data": day,
            "temperatura_c": _float(temps.get(day_key)),
            "radiacao_kwh_m2": _float(radiation.get(day_key)),
        })
    out = {"source": "nasa_power", "ok": True, "serie": serie}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. CPTEC/INPE — previsão por cidade brasileira (XML; sem chave)
# ---------------------------------------------------------------------------

def _xml_text(element: ET.Element | None) -> str | None:
    """Texto limpo de um elemento XML ou None."""
    if element is None or element.text is None:
        return None
    text = element.text.strip()
    return text or None


def osint_weather_cptec_city(
    cidade: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a previsão do tempo por cidade brasileira (CPTEC/INPE).

    Primeiro resolve o nome da cidade para o código CPTEC e depois busca a
    previsão. Devolve ``{"source", "ok", "cidade", "previsao": [...]}`` com
    dia, temperatura mínima/máxima e condição.
    """
    name = _require_text(cidade, "cidade")
    count = _require_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    search_url = "https://servicos.cptec.inpe.br/XML/listaCidades?city=" + quote(name, safe="")
    result, error = _fetch(
        fetch, search_url, "cptec", CPTEC_HOST,
        headers={"Accept": "application/xml"},
    )
    if error is not None or result is None:
        return error or {"source": "cptec", "ok": False, "error": "erro desconhecido"}
    try:
        root = ET.fromstring(result.body)
    except ET.ParseError as exc:
        return _fail("cptec", f"o CPTEC devolveu um XML inválido: {exc}", result)
    city_id = None
    city_name = None
    for city in root.iter("cidade"):
        city_id = _xml_text(city.find("id"))
        city_name = _xml_text(city.find("nome"))
        if city_id:
            break
    if not city_id:
        return _fail("cptec", f"cidade não encontrada no CPTEC: {name!r}", result)
    forecast_url = f"https://servicos.cptec.inpe.br/XML/cidade/{city_id}/previsao.xml"
    forecast_result, forecast_error = _fetch(
        fetch, forecast_url, "cptec", CPTEC_HOST,
        headers={"Accept": "application/xml"},
    )
    if forecast_error is not None or forecast_result is None:
        return forecast_error or {"source": "cptec", "ok": False, "error": "erro desconhecido"}
    try:
        forecast_root = ET.fromstring(forecast_result.body)
    except ET.ParseError as exc:
        return _fail("cptec", f"o CPTEC devolveu um XML inválido: {exc}", forecast_result)
    previsao = []
    for day in forecast_root.iter("previsao"):
        previsao.append({
            "dia": _xml_text(day.find("dia")),
            "temperatura_min_c": _int(_xml_text(day.find("minima"))),
            "temperatura_max_c": _int(_xml_text(day.find("maxima"))),
            "condicao": _xml_text(day.find("tempo")),
            "iuv": _float(_xml_text(day.find("iuv"))),
        })
    out = {
        "source": "cptec",
        "ok": True,
        "cidade": city_name or name,
        "previsao": previsao[:count],
    }
    return _with_rate_limit(out, forecast_result)


# ---------------------------------------------------------------------------
# 5. NOAA SWPC — índice Kp e aurora (sem chave)
# ---------------------------------------------------------------------------

def osint_weather_swpc_kp(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o índice Kp planetário mais recente (atividade geomagnética).

    Devolve ``{"source", "ok", "kp": {"valor", "timestamp"}}``.
    """
    url = "https://services.swpc.noaa.gov/json/planetary_k_index_1m.json"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "swpc", SWPC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "swpc", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list) or not data:
        return _fail("swpc", "o SWPC devolveu um JSON inesperado", result)
    last = data[-1] if isinstance(data[-1], dict) else {}
    out = {
        "source": "swpc",
        "ok": True,
        "kp": {
            "valor": _float(last.get("kp_index")),
            "timestamp": _str(last.get("time_tag")),
        },
    }
    return _with_rate_limit(out, result)


def osint_weather_swpc_aurora(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a previsão de aurora (probabilidade por latitude).

    Devolve ``{"source", "ok", "aurora": {"probabilidade_maxima",
    "pontos", "mapa_url"}}``. A probabilidade é a intensidade máxima do
    modelo OVATION (0..100).
    """
    url = "https://services.swpc.noaa.gov/json/ovation_aurora_latest.json"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "swpc", SWPC_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "swpc", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("swpc", "o SWPC devolveu um JSON inesperado", result)
    coords = _list(data.get("coordinates"))
    intensities = [
        _float(point[2]) for point in coords
        if isinstance(point, list) and len(point) > 2 and _float(point[2]) is not None
    ]
    out = {
        "source": "swpc",
        "ok": True,
        "aurora": {
            "probabilidade_maxima": max(intensities) if intensities else None,
            "pontos": len(coords),
            "mapa_url": "https://services.swpc.noaa.gov/images/aurora-forecast-northern-hemisphere.jpg",
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. NOAA CO-OPS — previsão de marés (sem chave)
# ---------------------------------------------------------------------------

def osint_weather_tides_predictions(
    estacao: str,
    data_inicial: str,
    data_final: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a previsão de marés por estação e período (NOAA CO-OPS).

    ``estacao`` é o ID da estação (ex.: ``"8518750"``). Datas no formato
    AAAA-MM-DD. Devolve ``{"source", "ok", "mares": [...]}`` com data, altura
    e tipo (preamar/baixa-mar).
    """
    station = _require_text(estacao, "estacao", max_len=20)
    if not re.match(r"\A\d+\Z", station):
        raise ValidationError("estacao precisa ser o ID numérico da estação")
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    params = {
        "station": station,
        "begin_date": start.replace("-", ""),
        "end_date": end.replace("-", ""),
        "product": "predictions",
        "datum": "MLLW",
        "units": "metric",
        "time_zone": "gmt",
        "application": "Garbeige",
        "format": "json",
    }
    url = "https://api.tidesandcurrents.noaa.gov/api/prod/datagetter?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "coops", COOPS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "coops", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("coops", "o CO-OPS devolveu um JSON inesperado", result)
    if _str(data.get("error")):
        return _fail("coops", f"o CO-OPS devolveu um erro: {data.get('error')}", result)
    items = _list(data.get("predictions"))
    mares = [
        {
            "data": _str(p.get("t")),
            "altura_m": _float(p.get("v")),
            "tipo": _str(p.get("type")),
        }
        for p in items if isinstance(p, dict)
    ]
    out = {"source": "coops", "ok": True, "mares": mares}
    return _with_rate_limit(out, result)
