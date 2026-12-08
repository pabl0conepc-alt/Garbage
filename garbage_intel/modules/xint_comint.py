"""COMINT — inteligência de comunicações abertas de rádio amador.

Cobre APRS (validação, Maidenhead, pacotes, símbolos), callbooks
(Callook.info, HamQTH), DMR (RadioID.net, BrandMeister), repetidoras
(RepeaterBook), spots e propagação (PSK Reporter, Reverse Beacon
Network, WSPRnet/wspr.live, DXWatch, VOACAP, beacons NCDXF/IARU) e
radiodifusão em ondas curtas (EiBi, HFCC, Shortwave DB, Priyom, NIST,
KiwiSDR, WebSDR, FreqBuddy/rx-tx.info).

Limitação LGPD: este módulo só trata transmissões públicas e abertas
de radioamadores e emissoras — indicativos, spots, repetidoras e
grades de radiodifusão publicados pelos próprios operadores ou por
redes comunitárias. NUNCA interceptação, escuta ou decodificação de
comunicação privada, nada de quebra de criptografia e nada de
vigilância de comunicações. Nada de busca facial ou doxxing. As
funções de rede usam só endpoints públicos sem chave; o HamQTH usa a
página pública do callbook (sem login). Erros remotos viram
``{"ok": False, ...}`` sem levantar exceção; entradas inválidas
levantam ``ValidationError``.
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

_CALLOOK_API = "https://callook.info"
_CALLOOK_HOSTS = ("callook.info",)
_HAMQTH_BASE = "https://www.hamqth.com"
_HAMQTH_HOSTS = ("www.hamqth.com", "hamqth.com")
_RADIOID_API = "https://radioid.net/api"
_RADIOID_HOSTS = ("radioid.net", "www.radioid.net")
_BRANDMEISTER_API = "https://api.brandmeister.network/v1.0"
_BRANDMEISTER_HOSTS = ("api.brandmeister.network",)
_REPEATERBOOK_API = "https://www.repeaterbook.com/api/export.php"
_REPEATERBOOK_HOSTS = ("www.repeaterbook.com", "repeaterbook.com")
_PSKREPORTER_API = "https://retrieve.pskreporter.info/query"
_PSKREPORTER_HOSTS = ("retrieve.pskreporter.info", "pskreporter.info")
_RBN_BASE = "https://reversebeacon.net/raw_data"
_RBN_HOSTS = ("reversebeacon.net", "www.reversebeacon.net", "data.reversebeacon.net")
_WSPR_API = "https://db.wspr.live/"
_WSPR_HOSTS = ("db.wspr.live",)
_DXWATCH_API = "https://dxwatch.com/dxsd1/dxsd1.php"
_DXWATCH_HOSTS = ("dxwatch.com", "www.dxwatch.com")
_EIBI_URL = "https://www.eibispace.de/dx/eibi.txt"
_EIBI_HOSTS = ("www.eibispace.de", "eibispace.de")
_HFCC_INDEX = "https://www.hfcc.org/data/"
_HFCC_HOSTS = ("www.hfcc.org", "hfcc.org")
_SHORTWAVE_DB = "https://shortwavedb.org"
_SHORTWAVE_HOSTS = ("shortwavedb.org", "www.shortwavedb.org")
_PRIYOM_API = "https://priyom.org/api.php"
_PRIYOM_HOSTS = ("priyom.org", "www.priyom.org")
_KIWISDR_BASE = "https://kiwisdr.com/public/"
_KIWISDR_HOSTS = ("kiwisdr.com", "www.kiwisdr.com")
_WEBSDR_BASE = "http://websdr.org/"
_WEBSDR_HOSTS = ("websdr.org", "www.websdr.org")
_FREQBUDDY_BASE = "https://freqbuddy.com"
_FREQBUDDY_HOSTS = ("freqbuddy.com", "www.freqbuddy.com")
_RXTX_BASE = "https://rx-tx.info"
_RXTX_HOSTS = ("rx-tx.info", "www.rx-tx.info")

_CALLSIGN_RE = re.compile(
    r"^(?P<base>[A-Z0-9]{1,3}[0-9][A-Z0-9]{0,3})(?:-(?P<ssid>[0-9]{1,2}))?$"
)
_MAIDENHEAD_RE = re.compile(r"^[A-R]{2}[0-9]{2}([A-X]{2}([0-9]{2})?)?$", re.IGNORECASE)
_DMR_ID_RE = re.compile(r"^(?P<mcc>\d{3})(?P<number>\d{4,7})$")

SOURCES: dict[str, dict[str, Any]] = {
    "callook": {
        "name": "Callook.info",
        "url": "https://callook.info",
        "needs_key": False,
        "free_plan": "Sem chave (JSON público)",
        "functions": ["comint_callsign_lookup_callook"],
    },
    "hamqth": {
        "name": "HamQTH",
        "url": "https://hamqth.com",
        "needs_key": False,
        "free_plan": "Sem chave (página pública do callbook)",
        "functions": ["comint_callsign_lookup_hamqth"],
    },
    "radioid": {
        "name": "RadioID.net",
        "url": "https://radioid.net",
        "needs_key": False,
        "free_plan": "Sem chave (API pública)",
        "functions": ["comint_dmr_id_lookup_radioid"],
    },
    "brandmeister": {
        "name": "BrandMeister",
        "url": "https://brandmeister.network",
        "needs_key": False,
        "free_plan": "Sem chave (API pública v1.0)",
        "functions": [
            "comint_brandmeister_lastheard",
            "comint_brandmeister_talkgroup_list",
        ],
    },
    "repeaterbook": {
        "name": "RepeaterBook",
        "url": "https://repeaterbook.com",
        "needs_key": False,
        "free_plan": "Sem chave (API de exportação)",
        "functions": [
            "comint_repeaterbook_repeaters_near",
            "comint_repeaterbook_repeater_search",
        ],
    },
    "pskreporter": {
        "name": "PSK Reporter",
        "url": "https://pskreporter.info",
        "needs_key": False,
        "free_plan": "Sem chave (consulta pública)",
        "functions": [
            "comint_pskreporter_spots_by_callsign",
            "comint_pskreporter_band_activity_summary",
        ],
    },
    "rbn": {
        "name": "Reverse Beacon Network",
        "url": "https://reversebeacon.net",
        "needs_key": False,
        "free_plan": "Sem chave (arquivos diários CSV)",
        "functions": [
            "comint_rbn_spots_by_callsign",
            "comint_rbn_spot_parse",
        ],
    },
    "wspr": {
        "name": "WSPRnet / wspr.live",
        "url": "https://wspr.live",
        "needs_key": False,
        "free_plan": "Sem chave (API ClickHouse pública)",
        "functions": [
            "comint_wspr_spots_by_callsign",
            "comint_wspr_propagation_summary",
        ],
    },
    "dxwatch": {
        "name": "DXWatch",
        "url": "https://dxwatch.com",
        "needs_key": False,
        "free_plan": "Web grátis (feed JSON público)",
        "functions": ["comint_dxcluster_spots_recent"],
    },
    "eibi": {
        "name": "EiBi",
        "url": "https://eibispace.de",
        "needs_key": False,
        "free_plan": "Sem chave (download TXT)",
        "functions": ["comint_shortwave_schedule_parse_eibi"],
    },
    "hfcc": {
        "name": "HFCC",
        "url": "https://hfcc.org",
        "needs_key": False,
        "free_plan": "Sem chave (download por temporada)",
        "functions": ["comint_shortwave_schedule_parse_hfcc"],
    },
    "shortwavedb": {
        "name": "Shortwave DB",
        "url": "https://shortwavedb.org",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["comint_shortwave_station_by_frequency"],
    },
    "priyom": {
        "name": "Priyom",
        "url": "https://priyom.org",
        "needs_key": False,
        "free_plan": "Sem chave (API MediaWiki pública)",
        "functions": ["comint_priyom_station_lookup"],
    },
    "nist": {
        "name": "NIST (estações de hora)",
        "url": "https://tf.nist.gov",
        "needs_key": False,
        "free_plan": "Sem chave (tabela pública)",
        "functions": ["comint_time_signal_stations"],
    },
    "kiwisdr": {
        "name": "KiwiSDR",
        "url": "https://kiwisdr.com",
        "needs_key": False,
        "free_plan": "Web grátis (diretório público)",
        "functions": ["comint_kiwisdr_receivers_near"],
    },
    "websdr": {
        "name": "WebSDR",
        "url": "https://websdr.org",
        "needs_key": False,
        "free_plan": "Web grátis (diretório público)",
        "functions": ["comint_websdr_receivers_list"],
    },
    "freqbuddy": {
        "name": "FreqBuddy",
        "url": "https://freqbuddy.com",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["comint_sdr_receiver_by_frequency"],
    },
    "ncdxf": {
        "name": "NCDXF/IARU Beacons",
        "url": "https://ncdxf.org/beacon",
        "needs_key": False,
        "free_plan": "Web grátis (tabela pública)",
        "functions": ["comint_ncdxf_beacon_schedule"],
    },
    "voacap": {
        "name": "VOACAP Online",
        "url": "https://voacap.com",
        "needs_key": False,
        "free_plan": "Sem chave",
        "functions": ["comint_voacap_prediction_url"],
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


def _validate_radius_km(value: Any, maximum: float = 2000.0) -> float:
    """Valida um raio em km (0..máximo)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"raio inválido: {value!r}")
    radius = float(value)
    if not 0 < radius <= maximum:
        raise ValidationError(f"raio precisa estar entre 0 e {maximum} km")
    return radius


def _validate_freq_khz(value: Any, minimum: float = 1.0, maximum: float = 30000000.0) -> float:
    """Valida uma frequência em kHz."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"frequência inválida: {value!r}")
    freq = float(value)
    if not minimum <= freq <= maximum:
        raise ValidationError(
            f"frequência precisa estar entre {minimum} e {maximum} kHz"
        )
    return freq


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
# APRS offline — validação, Maidenhead, pacotes e símbolos


def comint_aprs_callsign_validate(callsign: str) -> dict[str, Any]:
    """Valida formato de indicativo de radioamador (com SSID opcional).

    Aceita ``PU2XYZ`` ou ``PU2XYZ-7``. Consulta local, sem rede.
    """
    text = _require_text(callsign, "indicativo").upper()
    match = _CALLSIGN_RE.match(text)
    if not match or not any(ch.isalpha() for ch in match.group("base")):
        return _success(
            "aprs", None, valid=False, callsign=text,
            reason="formato inválido: esperado prefixo + dígito + sufixo com ao menos uma letra, ex.: PU2XYZ ou PU2XYZ-7",
        )
    return _success(
        "aprs",
        None,
        valid=True,
        callsign=text,
        base=match.group("base"),
        ssid=_as_int(match.group("ssid")),
    )


def comint_aprs_maidenhead_encode(
    lat: float, lon: float, precision: int = 6
) -> dict[str, Any]:
    """Converte lat/lon em grid square Maidenhead (4, 6 ou 8 caracteres)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    if precision not in (4, 6, 8):
        raise ValidationError("precision precisa ser 4, 6 ou 8")
    lon_adj = longitude + 180.0
    lat_adj = latitude + 90.0
    field_lon = int(lon_adj // 20)
    field_lat = int(lat_adj // 10)
    grid = chr(ord("A") + field_lon) + chr(ord("A") + field_lat)
    square_lon = int((lon_adj % 20) // 2)
    square_lat = int((lat_adj % 10) // 1)
    grid += f"{square_lon}{square_lat}"
    if precision >= 6:
        sub_lon = int(((lon_adj % 2) / 2) * 24)
        sub_lat = int(((lat_adj % 1) / 1) * 24)
        grid += chr(ord("a") + sub_lon) + chr(ord("a") + sub_lat)
    if precision == 8:
        ext_lon = int((((lon_adj % 2) / 2) * 24 % 1) * 10)
        ext_lat = int((((lat_adj % 1)) * 24 % 1) * 10)
        grid += f"{ext_lon}{ext_lat}"
    return _success(
        "aprs", None, grid=grid, latitude=latitude, longitude=longitude,
        precision=precision,
    )


def comint_aprs_maidenhead_decode(grid: str) -> dict[str, Any]:
    """Converte grid square em caixa de lat/lon (centro + limites)."""
    text = _require_text(grid, "grid").upper()
    if not _MAIDENHEAD_RE.match(text):
        raise ValidationError(f"grid Maidenhead inválido: {grid!r}")
    lon = (ord(text[0]) - ord("A")) * 20 - 180.0
    lat = (ord(text[1]) - ord("A")) * 10 - 90.0
    lon_size, lat_size = 20.0, 10.0
    if len(text) >= 4:
        lon += int(text[2]) * 2
        lat += int(text[3]) * 1
        lon_size, lat_size = 2.0, 1.0
    if len(text) >= 6:
        lon += (ord(text[4].lower()) - ord("a")) * (2.0 / 24)
        lat += (ord(text[5].lower()) - ord("a")) * (1.0 / 24)
        lon_size, lat_size = 2.0 / 24, 1.0 / 24
    if len(text) >= 8:
        lon += int(text[6]) * (2.0 / 240)
        lat += int(text[7]) * (1.0 / 240)
        lon_size, lat_size = 2.0 / 240, 1.0 / 240
    center_lon = lon + lon_size / 2
    center_lat = lat + lat_size / 2
    return _success(
        "aprs",
        None,
        grid=text,
        latitude=round(center_lat, 6),
        longitude=round(center_lon, 6),
        lat_min=round(lat, 6),
        lat_max=round(lat + lat_size, 6),
        lon_min=round(lon, 6),
        lon_max=round(lon + lon_size, 6),
    )


_APRS_SYMBOL_TABLE = {
    "/!": ("Polícia", "serviço"),
    "/#": ("Escavadeira", "veículo"),
    "/$": ("Telefone", "serviço"),
    "/%": ("Posto de gasolina", "serviço"),
    "/&": ("Gateway", "rede"),
    "/'": ("Aeronave", "veículo"),
    "/(": ("Nuvem", "clima"),
    "/)": ("Rádio", "equipamento"),
    "/*": ("Neve", "clima"),
    "/+": ("Cruz vermelha", "serviço"),
    "/-": ("Casa", "local"),
    "/.": ("Pessoa", "pessoa"),
    "//": ("Carro", "veículo"),
    "/0": ("Círculo", "símbolo"),
    "/1": ("Telefone", "serviço"),
    "/2": ("Telefone", "serviço"),
    "/3": ("Telefone", "serviço"),
    "/4": ("Telefone", "serviço"),
    "/5": ("Telefone", "serviço"),
    "/6": ("Telefone", "serviço"),
    "/7": ("Telefone", "serviço"),
    "/8": ("Telefone", "serviço"),
    "/9": ("Gasolina", "serviço"),
    "/:": ("Fogo", "serviço"),
    "/;": ("Camping", "local"),
    "/<": ("Van", "veículo"),
    "/=": ("Trem", "veículo"),
    "/>": ("Carro", "veículo"),
    "/?": ("Ponto de interrogação", "símbolo"),
    "/@": ("Hospital", "serviço"),
    "/A": ("Caixa", "símbolo"),
    "/B": ("Barco", "veículo"),
    "/C": ("Círculo", "símbolo"),
    "/D": ("Rádio", "equipamento"),
    "/E": ("Terremoto", "sensor"),
    "/F": ("Comida", "local"),
    "/G": ("Planador", "veículo"),
    "/H": ("Hospital", "serviço"),
    "/I": ("Ilha", "local"),
    "/J": ("Jipe", "veículo"),
    "/K": ("Escola", "local"),
    "/L": ("Farol", "local"),
    "/M": ("M", "símbolo"),
    "/N": ("Barco", "veículo"),
    "/O": ("Balão", "veículo"),
    "/P": ("Polícia", "serviço"),
    "/Q": ("Terremoto", "sensor"),
    "/R": ("Recreação", "local"),
    "/S": ("Satélite", "espacial"),
    "/T": ("Trovoada", "clima"),
    "/U": ("Ônibus", "veículo"),
    "/V": ("Van", "veículo"),
    "/W": ("Água", "sensor"),
    "/X": ("Helicóptero", "veículo"),
    "/Y": ("Iate", "veículo"),
    "/Z": ("Z", "símbolo"),
    "/[": ("Pessoa", "pessoa"),
    "/\\": ("Antena", "equipamento"),
    "/]": ("Pessoa", "pessoa"),
    "/^": ("Aeronave", "veículo"),
    "/_": ("Trem", "veículo"),
    "/`": ("Rádio", "equipamento"),
    "/a": ("Ambulância", "serviço"),
    "/b": ("Bicicleta", "veículo"),
    "/c": ("Círculo", "símbolo"),
    "/d": ("Incêndio", "serviço"),
    "/e": ("Olho", "símbolo"),
    "/f": ("Fogo", "serviço"),
    "/g": ("Planador", "veículo"),
    "/h": ("Hotel", "local"),
    "/i": ("Ilha", "local"),
    "/j": ("Trabalho", "símbolo"),
    "/k": ("Caminhão", "veículo"),
    "/l": ("Laptop", "equipamento"),
    "/m": ("Microfone", "equipamento"),
    "/n": ("Nó", "rede"),
    "/o": ("Balão", "veículo"),
    "/p": ("Cachorro", "animal"),
    "/q": ("Grade", "símbolo"),
    "/r": ("Antena", "equipamento"),
    "/s": ("Barco", "veículo"),
    "/t": ("Caminhão", "veículo"),
    "/u": ("Caminhão", "veículo"),
    "/v": ("Van", "veículo"),
    "/w": ("Estação meteorológica", "clima"),
    "/x": ("Helicóptero", "veículo"),
    "/y": ("Iate", "veículo"),
    "/z": ("Z", "símbolo"),
    "/-": ("Casa", "local"),
}


def comint_aprs_symbol_decode(symbol: str) -> dict[str, Any]:
    """Decodifica símbolo APRS (tabela primária ``/`` ou alternativa ``\\``)."""
    text = _require_text(symbol, "símbolo")
    if len(text) != 2 or text[0] not in ("/", "\\"):
        return _success(
            "aprs", None, valid=False, symbol=text,
            reason="símbolo precisa ter 2 caracteres: tabela (/ ou \\) + código",
        )
    key = "/" + text[1]
    entry = _APRS_SYMBOL_TABLE.get(key)
    if entry is None:
        return _success(
            "aprs", None, valid=True, symbol=text,
            description="Símbolo APRS sem descrição curada nesta tabela",
            category="desconhecido",
        )
    return _success(
        "aprs", None, valid=True, symbol=text,
        table="primária" if text[0] == "/" else "alternativa",
        description=entry[0], category=entry[1],
    )


_POSITION_RE = re.compile(
    r"^(?P<lat_deg>\d{2})(?P<lat_min>\d{2}\.\d{2})(?P<lat_hemi>[NS])"
    r"(?P<sym_table>[/\\])(?P<lon_deg>\d{3})(?P<lon_min>\d{2}\.\d{2})"
    r"(?P<lon_hemi>[EW])(?P<sym_code>.)"
)
_COMPRESSED_RE = re.compile(
    r"^/(?P<lat>[!-~]{4})(?P<lon>[!-~]{4})(?P<sym>.)"
)


def comint_aprs_packet_parse(packet: str) -> dict[str, Any]:
    """Interpreta pacote APRS bruto (posição, símbolo, comentário, path).

    Suporta pacotes de posição sem compressão (``!``/``=``) e com
    compressão (``/``), além de mensagens de texto (``:``). Consulta
    local, sem rede.
    """
    raw = _require_text(packet, "pacote")
    source, _, rest = raw.partition(">")
    if not rest:
        return _success(
            "aprs", None, valid=False, packet=raw,
            reason="pacote sem destino/path (esperado ORIGEM>DESTINO,path:payload)",
        )
    path, _, payload = rest.partition(":")
    if not payload:
        return _success(
            "aprs", None, valid=False, packet=raw,
            reason="pacote sem payload após ':'",
        )
    result: dict[str, Any] = {
        "source": "aprs",
        "ok": True,
        "valid": True,
        "packet": raw,
        "from": source.strip(),
        "path": path.strip(),
        "data_type": payload[0],
        "latitude": None,
        "longitude": None,
        "symbol": None,
        "comment": None,
    }
    body = payload[1:]
    if payload[0] in ("!", "="):
        match = _POSITION_RE.match(body)
        if match:
            lat = int(match.group("lat_deg")) + float(match.group("lat_min")) / 60.0
            if match.group("lat_hemi") == "S":
                lat = -lat
            lon = int(match.group("lon_deg")) + float(match.group("lon_min")) / 60.0
            if match.group("lon_hemi") == "W":
                lon = -lon
            result["latitude"] = round(lat, 6)
            result["longitude"] = round(lon, 6)
            result["symbol"] = (
                match.group("sym_table") + match.group("sym_code")
            )
            result["comment"] = body[match.end():].strip() or None
        else:
            result["valid"] = False
            result["reason"] = "posição sem compressão fora do formato"
    elif payload[0] == "/":
        match = _COMPRESSED_RE.match(body)
        if match:
            lat_chars = match.group("lat")
            lon_chars = match.group("lon")
            lat = 90.0 - (
                (ord(lat_chars[0]) - 33) * 91**3
                + (ord(lat_chars[1]) - 33) * 91**2
                + (ord(lat_chars[2]) - 33) * 91
                + (ord(lat_chars[3]) - 33)
            ) / 380926.0
            lon = -180.0 + (
                (ord(lon_chars[0]) - 33) * 91**3
                + (ord(lon_chars[1]) - 33) * 91**2
                + (ord(lon_chars[2]) - 33) * 91
                + (ord(lon_chars[3]) - 33)
            ) / 190463.0
            result["latitude"] = round(lat, 6)
            result["longitude"] = round(lon, 6)
            result["symbol"] = "/" + match.group("sym")
            result["comment"] = body[match.end():].strip() or None
        else:
            result["valid"] = False
            result["reason"] = "posição comprimida fora do formato"
    elif payload[0] == ":":
        addressee, _, message = body.partition(":")
        result["addressee"] = addressee.strip()
        result["comment"] = message.strip() or None
    else:
        result["comment"] = body.strip() or None
    return result


# ---------------------------------------------------------------------------
# Callbooks — Callook.info e HamQTH


def comint_callsign_lookup_callook(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha de indicativo dos EUA (classe, concessão, expiração, grid)."""
    validation = comint_aprs_callsign_validate(callsign)
    if not validation.get("valid"):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    base = validation["base"]
    result, err = _call(
        "callook",
        f"{_CALLOOK_API}/{quote(base)}/json",
        hosts=_CALLOOK_HOSTS,
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("callook", None, found=False, callsign=base)
    data, err = _json_body(result, "callook")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("callook", "a fonte devolveu uma resposta inesperada")
    if data.get("status") == "INVALID":
        return _success("callook", None, found=False, callsign=base)
    return _success(
        "callook",
        result,
        found=True,
        callsign=base,
        name=data.get("name"),
        type=data.get("type"),
        callsign_class=data.get("class"),
        status=data.get("status"),
        grid=data.get("grid"),
        latitude=_as_float(data.get("lat")),
        longitude=_as_float(data.get("lon")),
        address=data.get("address"),
        previous_callsign=data.get("previous"),
        trustee=data.get("trustee"),
        grant_date=data.get("grant"),
        expiry_date=data.get("expiry"),
    )


_HAMQTH_FIELD_RE = re.compile(
    r"<(?:td|div)[^>]*>\s*(?P<label>Nome|QTH|Grid|País|County|State|"
    r"Nome:|QTH:|Grid:|País:|County:|State:)\s*</(?:td|div)>\s*"
    r"<(?:td|div)[^>]*>(?P<value>[^<]+)</(?:td|div)>",
    re.IGNORECASE,
)


def comint_callsign_lookup_hamqth(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha de indicativo no callbook HamQTH (nome, QTH, grid)."""
    validation = comint_aprs_callsign_validate(callsign)
    if not validation.get("valid"):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    base = validation["base"]
    text, err = _fetch_text(
        "hamqth",
        f"{_HAMQTH_BASE}/{quote(base)}",
        _HAMQTH_HOSTS,
        max_bytes=_MAX_TEXT_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    fields: dict[str, str] = {}
    for match in _HAMQTH_FIELD_RE.finditer(text):
        label = _strip_html(match.group("label")).rstrip(":").lower()
        fields[label] = _strip_html(match.group("value"))
    name_match = re.search(r"<h1[^>]*>([^<]+)</h1>", text, re.IGNORECASE)
    name = _strip_html(name_match.group(1)) if name_match else None
    if not fields and not name:
        return _fail(
            "hamqth",
            "a página do HamQTH não trouxe a ficha no formato esperado",
        )
    return _success(
        "hamqth",
        None,
        found=True,
        callsign=base,
        name=name or fields.get("nome"),
        qth=fields.get("qth"),
        grid=fields.get("grid"),
        country=fields.get("país"),
        county=fields.get("county"),
        state=fields.get("state"),
    )


_DXCC_PREFIXES = [
    ("PY", "Brasil", "Brasil"),
    ("PP", "Brasil", "Brasil"),
    ("PR", "Brasil", "Brasil"),
    ("PU", "Brasil", "Brasil"),
    ("PQ", "Brasil", "Brasil"),
    ("ZZ", "Brasil", "Brasil"),
    ("K", "Estados Unidos", "Estados Unidos"),
    ("W", "Estados Unidos", "Estados Unidos"),
    ("N", "Estados Unidos", "Estados Unidos"),
    ("AA", "Estados Unidos", "Estados Unidos"),
    ("AB", "Estados Unidos", "Estados Unidos"),
    ("AC", "Estados Unidos", "Estados Unidos"),
    ("AD", "Estados Unidos", "Estados Unidos"),
    ("AE", "Estados Unidos", "Estados Unidos"),
    ("AF", "Estados Unidos", "Estados Unidos"),
    ("AG", "Estados Unidos", "Estados Unidos"),
    ("AH", "Estados Unidos", "Estados Unidos"),
    ("AI", "Estados Unidos", "Estados Unidos"),
    ("AJ", "Estados Unidos", "Estados Unidos"),
    ("AK", "Estados Unidos", "Estados Unidos"),
    ("AL", "Estados Unidos", "Estados Unidos"),
    ("G", "Reino Unido (Inglaterra)", "Reino Unido"),
    ("M", "Reino Unido (Inglaterra)", "Reino Unido"),
    ("GM", "Escócia", "Reino Unido"),
    ("MM", "Escócia", "Reino Unido"),
    ("GW", "País de Gales", "Reino Unido"),
    ("MW", "País de Gales", "Reino Unido"),
    ("GI", "Irlanda do Norte", "Reino Unido"),
    ("MI", "Irlanda do Norte", "Reino Unido"),
    ("F", "França", "França"),
    ("DL", "Alemanha", "Alemanha"),
    ("DK", "Alemanha", "Alemanha"),
    ("DM", "Alemanha", "Alemanha"),
    ("DO", "Alemanha", "Alemanha"),
    ("JA", "Japão", "Japão"),
    ("JH", "Japão", "Japão"),
    ("JR", "Japão", "Japão"),
    ("JI", "Japão", "Japão"),
    ("EA", "Espanha", "Espanha"),
    ("EB", "Espanha", "Espanha"),
    ("EC", "Espanha", "Espanha"),
    ("I", "Itália", "Itália"),
    ("IK", "Itália", "Itália"),
    ("IZ", "Itália", "Itália"),
    ("ON", "Bélgica", "Bélgica"),
    ("PA", "Países Baixos", "Países Baixos"),
    ("PD", "Países Baixos", "Países Baixos"),
    ("PE", "Países Baixos", "Países Baixos"),
    ("SM", "Suécia", "Suécia"),
    ("SA", "Suécia", "Suécia"),
    ("LA", "Noruega", "Noruega"),
    ("LB", "Noruega", "Noruega"),
    ("OH", "Finlândia", "Finlândia"),
    ("OZ", "Dinamarca", "Dinamarca"),
    ("SP", "Polônia", "Polônia"),
    ("SQ", "Polônia", "Polônia"),
    ("OK", "Chéquia", "Chéquia"),
    ("OM", "Eslováquia", "Eslováquia"),
    ("HA", "Hungria", "Hungria"),
    ("YO", "Romênia", "Romênia"),
    ("LZ", "Bulgária", "Bulgária"),
    ("SV", "Grécia", "Grécia"),
    ("9A", "Croácia", "Croácia"),
    ("S5", "Eslovênia", "Eslovênia"),
    ("YU", "Sérvia", "Sérvia"),
    ("YT", "Sérvia", "Sérvia"),
    ("E7", "Bósnia e Herzegovina", "Bósnia e Herzegovina"),
    ("Z3", "Macedônia do Norte", "Macedônia do Norte"),
    ("UA", "Rússia", "Rússia"),
    ("UB", "Rússia", "Rússia"),
    ("RA", "Rússia", "Rússia"),
    ("RK", "Rússia", "Rússia"),
    ("R", "Rússia", "Rússia"),
    ("UR", "Ucrânia", "Ucrânia"),
    ("US", "Ucrânia", "Ucrânia"),
    ("UT", "Ucrânia", "Ucrânia"),
    ("LY", "Lituânia", "Lituânia"),
    ("YL", "Letônia", "Letônia"),
    ("ES", "Estônia", "Estônia"),
    ("EI", "Irlanda", "Irlanda"),
    ("CT", "Portugal", "Portugal"),
    ("CU", "Açores (Portugal)", "Portugal"),
    ("EA8", "Ilhas Canárias (Espanha)", "Espanha"),
    ("LU", "Argentina", "Argentina"),
    ("LW", "Argentina", "Argentina"),
    ("CE", "Chile", "Chile"),
    ("CX", "Uruguai", "Uruguai"),
    ("HC", "Equador", "Equador"),
    ("HK", "Colômbia", "Colômbia"),
    ("YV", "Venezuela", "Venezuela"),
    ("OA", "Peru", "Peru"),
    ("CP", "Bolívia", "Bolívia"),
    ("ZP", "Paraguai", "Paraguai"),
    ("VP", "Ilhas Virgens Britânicas", "Reino Unido"),
    ("ZF", "Ilhas Cayman", "Reino Unido"),
    ("VE", "Canadá", "Canadá"),
    ("VA", "Canadá", "Canadá"),
    ("VO", "Canadá", "Canadá"),
    ("XE", "México", "México"),
    ("XF", "México", "México"),
    ("VK", "Austrália", "Austrália"),
    ("ZL", "Nova Zelândia", "Nova Zelândia"),
    ("VK9", "Ilha Norfolk (Austrália)", "Austrália"),
    ("DU", "Filipinas", "Filipinas"),
    ("BV", "Taiwan", "Taiwan"),
    ("HL", "Coreia do Sul", "Coreia do Sul"),
    ("DS", "Coreia do Sul", "Coreia do Sul"),
    ("BY", "China", "China"),
    ("BA", "China", "China"),
    ("BD", "China", "China"),
    ("VU", "Índia", "Índia"),
    ("HS", "Tailândia", "Tailândia"),
    ("9V", "Singapura", "Singapura"),
    ("9M", "Malásia", "Malásia"),
    ("YB", "Indonésia", "Indonésia"),
    ("YC", "Indonésia", "Indonésia"),
    ("YD", "Indonésia", "Indonésia"),
    ("YE", "Indonésia", "Indonésia"),
    ("9W", "Malásia", "Malásia"),
    ("A6", "Emirados Árabes Unidos", "Emirados Árabes Unidos"),
    ("A7", "Catar", "Catar"),
    ("HZ", "Arábia Saudita", "Arábia Saudita"),
    ("7Z", "Arábia Saudita", "Arábia Saudita"),
    ("EP", "Irã", "Irã"),
    ("AP", "Paquistão", "Paquistão"),
    ("4X", "Israel", "Israel"),
    ("4Z", "Israel", "Israel"),
    ("5B", "Chipre", "Chipre"),
    ("TA", "Turquia", "Turquia"),
    ("SU", "Egito", "Egito"),
    ("CN", "Marrocos", "Marrocos"),
    ("7X", "Argélia", "Argélia"),
    ("3V", "Tunísia", "Tunísia"),
    ("ZS", "África do Sul", "África do Sul"),
    ("ZR", "África do Sul", "África do Sul"),
    ("ZU", "África do Sul", "África do Sul"),
    ("5Z", "Quênia", "Quênia"),
    ("5H", "Tanzânia", "Tanzânia"),
    ("9J", "Zâmbia", "Zâmbia"),
    ("9Q", "Rep. Dem. do Congo", "Rep. Dem. do Congo"),
    ("5T", "Mauritânia", "Mauritânia"),
    ("6W", "Senegal", "Senegal"),
    ("9G", "Gana", "Gana"),
    ("5N", "Nigéria", "Nigéria"),
    ("5X", "Uganda", "Uganda"),
    ("ET", "Etiópia", "Etiópia"),
    ("C5", "Gâmbia", "Gâmbia"),
    ("TY", "Benim", "Benim"),
    ("TU", "Costa do Marfim", "Costa do Marfim"),
    ("XT", "Burkina Faso", "Burkina Faso"),
    ("9L", "Serra Leoa", "Serra Leoa"),
    ("9U", "Burundi", "Burundi"),
    ("9X", "Ruanda", "Ruanda"),
    ("A2", "Botsuana", "Botsuana"),
    ("V5", "Namíbia", "Namíbia"),
    ("Z2", "Zimbábue", "Zimbábue"),
    ("7P", "Lesoto", "Lesoto"),
    ("3D", "Suazilândia/Eswatini", "Eswatini"),
    ("D2", "Angola", "Angola"),
    ("C9", "Moçambique", "Moçambique"),
    ("7Q", "Malauí", "Malauí"),
]


def comint_callsign_country_decode(callsign: str) -> dict[str, Any]:
    """País/entidade DXCC pelo prefixo do indicativo (tabela curada)."""
    validation = comint_aprs_callsign_validate(callsign)
    if not validation.get("valid"):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    base = validation["base"]
    for prefix, entity, country in sorted(
        _DXCC_PREFIXES, key=lambda item: -len(item[0])
    ):
        if base.startswith(prefix):
            return _success(
                "aprs", None, found=True, callsign=base, prefix=prefix,
                entity=entity, country=country,
            )
    return _success(
        "aprs", None, found=False, callsign=base,
        reason="prefixo fora da tabela curada",
    )


# ---------------------------------------------------------------------------
# DMR — RadioID.net e BrandMeister


def comint_dmr_id_lookup_radioid(
    term: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha de ID digital DMR/NXDN/P25 por indicativo ou ID (RadioID)."""
    text = _require_text(term, "indicativo ou ID").upper()
    if text.isdigit():
        url = f"{_RADIOID_API}/dmr/user/?id={quote(text)}"
    else:
        url = f"{_RADIOID_API}/dmr/user/?callsign={quote(text)}"
    data, err = _fetch_json("radioid", url, _RADIOID_HOSTS, fetcher=fetcher)
    if err is not None:
        return err
    records = _as_list(data.get("results")) if isinstance(data, dict) else []
    if isinstance(data, dict) and data.get("count") == 0:
        return _success("radioid", None, found=False, term=text)
    if not records:
        return _success("radioid", None, found=False, term=text)
    entries = []
    for item in records:
        if not isinstance(item, dict):
            continue
        entries.append(
            {
                "id": item.get("id"),
                "callsign": item.get("callsign"),
                "fname": item.get("fname"),
                "surname": item.get("surname"),
                "city": item.get("city"),
                "state": item.get("state"),
                "country": item.get("country"),
            }
        )
    return _success("radioid", None, found=True, term=text, entries=entries,
                    count=len(entries))


_MCC_COUNTRIES = {
    "202": "Grécia", "204": "Países Baixos", "206": "Bélgica",
    "208": "França", "212": "Mônaco", "213": "Andorra",
    "214": "Espanha", "216": "Hungria", "219": "Croácia",
    "220": "Sérvia", "222": "Itália", "226": "Romênia",
    "228": "Suíça", "230": "Chéquia", "231": "Eslováquia",
    "232": "Áustria", "234": "Reino Unido", "235": "Reino Unido",
    "238": "Dinamarca", "240": "Suécia", "242": "Noruega",
    "244": "Finlândia", "246": "Lituânia", "247": "Letônia",
    "248": "Estônia", "250": "Rússia", "255": "Ucrânia",
    "257": "Bielorrússia", "260": "Polônia", "262": "Alemanha",
    "266": "Gibraltar", "268": "Portugal", "270": "Luxemburgo",
    "272": "Irlanda", "274": "Islândia", "276": "Albânia",
    "278": "Malta", "280": "Chipre", "282": "Geórgia",
    "283": "Armênia", "284": "Bulgária", "286": "Turquia",
    "288": "Ilhas Faroé", "290": "Groenlândia", "292": "San Marino",
    "293": "Eslovênia", "294": "Macedônia do Norte", "295": "Liechtenstein",
    "297": "Montenegro", "302": "Canadá", "310": "Estados Unidos",
    "311": "Estados Unidos", "312": "Estados Unidos",
    "313": "Estados Unidos", "314": "Estados Unidos",
    "315": "Estados Unidos", "316": "Estados Unidos",
    "330": "Porto Rico", "334": "México", "338": "Jamaica",
    "340": "Martinica (França)", "342": "Barbados", "344": "Antígua e Barbuda",
    "346": "Ilhas Cayman", "348": "Ilhas Virgens Britânicas",
    "350": "Bermudas", "352": "Granada", "354": "Montserrat",
    "356": "São Cristóvão e Nevis", "358": "Santa Lúcia",
    "360": "São Vicente e Granadinas", "362": "Antilhas Holandesas",
    "363": "Aruba", "364": "Bahamas", "365": "Anguila",
    "366": "Dominica", "368": "Cuba", "370": "República Dominicana",
    "372": "Haiti", "374": "Trinidad e Tobago", "376": "Ilhas Turcas e Caicos",
    "400": "Azerbaijão", "401": "Cazaquistão", "402": "Butão",
    "404": "Índia", "405": "Índia", "406": "Índia",
    "410": "Paquistão", "412": "Afeganistão", "413": "Sri Lanka",
    "414": "Mianmar", "415": "Líbano", "416": "Jordânia",
    "417": "Síria", "418": "Iraque", "419": "Kuwait",
    "420": "Arábia Saudita", "421": "Iêmen", "422": "Omã",
    "424": "Emirados Árabes Unidos", "425": "Israel", "426": "Bahrein",
    "427": "Catar", "428": "Mongólia", "429": "Nepal",
    "430": "Emirados Árabes Unidos", "431": "Emirados Árabes Unidos",
    "432": "Irã", "434": "Uzbequistão", "435": "Tajiquistão",
    "436": "Quirguistão", "437": "Quirguistão", "438": "Turcomenistão",
    "440": "Japão", "441": "Japão", "450": "Coreia do Sul",
    "452": "Vietnã", "454": "Hong Kong", "455": "Macau",
    "456": "Camboja", "457": "Laos", "460": "China",
    "461": "China", "466": "Taiwan", "467": "Coreia do Norte",
    "470": "Bangladesh", "472": "Maldivas", "502": "Malásia",
    "505": "Austrália", "510": "Indonésia", "514": "Timor-Leste",
    "515": "Filipinas", "520": "Tailândia", "525": "Singapura",
    "528": "Brunei", "530": "Nova Zelândia", "534": "Ilhas Marianas do Norte",
    "535": "Guam", "536": "Nauru", "537": "Papua-Nova Guiné",
    "539": "Tonga", "540": "Ilhas Salomão", "541": "Vanuatu",
    "542": "Fiji", "543": "Wallis e Futuna", "544": "Samoa Americana",
    "545": "Quiribati", "546": "Nova Caledônia", "547": "Polinésia Francesa",
    "548": "Ilhas Cook", "549": "Palau", "550": "Micronésia",
    "551": "Ilhas Marshall", "602": "Egito", "604": "Marrocos",
    "605": "Tunísia", "606": "Argélia", "607": "Gâmbia",
    "608": "Senegal", "609": "Mauritânia", "610": "Mali",
    "611": "Guiné", "612": "Costa do Marfim", "613": "Burkina Faso",
    "614": "Níger", "615": "Togo", "616": "Benim",
    "617": "Maurício", "618": "Libéria", "619": "Serra Leoa",
    "620": "Gana", "621": "Nigéria", "622": "Chade",
    "623": "República Centro-Africana", "624": "Camarões",
    "625": "Cabo Verde", "626": "São Tomé e Príncipe",
    "627": "Guiné Equatorial", "628": "Gabão",
    "629": "República do Congo", "630": "Rep. Dem. do Congo",
    "631": "Angola", "632": "Guiné-Bissau", "633": "Seicheles",
    "634": "Sudão", "635": "Ruanda", "636": "Etiópia",
    "637": "Somália", "638": "Djibuti", "639": "Quênia",
    "640": "Tanzânia", "641": "Uganda", "642": "Burundi",
    "643": "Moçambique", "644": "Zâmbia", "645": "Madagascar",
    "646": "Reunião", "647": "Zimbábue", "648": "Namíbia",
    "649": "Malauí", "650": "Lesoto", "651": "Botsuana",
    "652": "Suazilândia/Eswatini", "653": "Comores",
    "654": "África do Sul", "655": "África do Sul",
    "656": "África do Sul", "657": "Eritreia", "658": "Santa Helena",
    "659": "Sudão do Sul", "702": "Belize", "704": "Guatemala",
    "706": "El Salvador", "708": "Honduras", "710": "Nicarágua",
    "712": "Costa Rica", "714": "Panamá", "716": "Peru",
    "722": "Argentina", "724": "Brasil", "730": "Chile",
    "732": "Colômbia", "734": "Venezuela", "736": "Bolívia",
    "738": "Guiana", "740": "Equador", "742": "Guiana Francesa",
    "744": "Paraguai", "746": "Suriname", "748": "Uruguai",
    "750": "Ilhas Malvinas",
}


def comint_dmr_id_validate(dmr_id: str) -> dict[str, Any]:
    """Valida estrutura de DMR ID (MCC de 3 dígitos + número)."""
    text = _require_text(dmr_id, "DMR ID")
    if not text.isdigit():
        return _success(
            "radioid", None, valid=False, dmr_id=text,
            reason="DMR ID precisa ter só dígitos",
        )
    match = _DMR_ID_RE.match(text)
    if not match:
        return _success(
            "radioid", None, valid=False, dmr_id=text,
            reason="DMR ID precisa ter 7 a 10 dígitos (MCC + número)",
        )
    mcc = match.group("mcc")
    return _success(
        "radioid", None, valid=True, dmr_id=text, mcc=mcc,
        country=_MCC_COUNTRIES.get(mcc),
        number=match.group("number"),
    )


def comint_brandmeister_lastheard(
    term: str,
    limit: int = 20,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Últimas transmissões DMR de um indicativo/ID na rede BrandMeister."""
    text = _require_text(term, "indicativo ou ID")
    count = _validate_limit(limit, "limit", 100, 20)
    data, err = _fetch_json(
        "brandmeister",
        f"{_BRANDMEISTER_API}/lastheard/?q={quote(text)}",
        _BRANDMEISTER_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    entries: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        entries.append(
            {
                "callsign": item.get("callsign") or item.get("source_callsign"),
                "dmr_id": item.get("dmr_id") or item.get("source_id"),
                "talkgroup": item.get("talkgroup") or item.get("destination_id"),
                "time": item.get("time") or item.get("timestamp"),
                "duration_s": _as_float(item.get("duration")),
                "slot": item.get("slot"),
                "source": item.get("source"),
            }
        )
    return _success(
        "brandmeister", None, term=text, entries=entries[:count],
        count=len(entries[:count]),
    )


def comint_brandmeister_talkgroup_list(
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Talkgroups ativos/registrados da rede BrandMeister."""
    count = _validate_limit(limit, "limit", 5000, 100)
    data, err = _fetch_json(
        "brandmeister",
        f"{_BRANDMEISTER_API}/groups/",
        _BRANDMEISTER_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    groups: list[dict[str, Any]] = []
    if isinstance(data, dict):
        items = data.items()
    elif isinstance(data, list):
        items = [(item.get("id"), item.get("name")) for item in data if isinstance(item, dict)]
    else:
        items = []
    for key, value in items:
        groups.append(
            {
                "id": _as_int(key),
                "name": value if isinstance(value, str) else (
                    value.get("name") if isinstance(value, dict) else None
                ),
            }
        )
    groups = [g for g in groups if g["id"] is not None]
    groups.sort(key=lambda item: item["id"])
    return _success(
        "brandmeister", None, talkgroups=groups[:count],
        count=len(groups[:count]),
    )


# ---------------------------------------------------------------------------
# RepeaterBook — repetidoras


def _norm_repeaterbook_entry(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma entrada da API de exportação do RepeaterBook."""
    lat = _as_float(item.get("Latitude") or item.get("latitude"))
    lon = _as_float(item.get("Longitude") or item.get("longitude"))
    return {
        "callsign": item.get("Callsign") or item.get("callsign"),
        "frequency_mhz": _as_float(item.get("Frequency") or item.get("frequency")),
        "offset_mhz": _as_float(item.get("Input Freq") or item.get("input_freq")),
        "tone": item.get("PL") or item.get("tone"),
        "mode": item.get("Mode") or item.get("mode"),
        "city": item.get("Nearest City") or item.get("city"),
        "state": item.get("State") or item.get("state"),
        "country": item.get("Country") or item.get("country"),
        "latitude": lat,
        "longitude": lon,
        "operational_status": item.get("Operational Status"),
        "dmr": bool(_as_int(item.get("DMR"))),
        "dstar": bool(_as_int(item.get("D-Star"))),
        "system_fusion": bool(_as_int(item.get("System Fusion"))),
    }


def _repeaterbook_export(
    params: dict[str, str],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """GET na API de exportação do RepeaterBook; devolve (lista, erro)."""
    params = {**params, "format": "json"}
    url = f"{_REPEATERBOOK_API}?" + urlencode(params)
    data, err = _fetch_json(
        "repeaterbook", url, _REPEATERBOOK_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return [], err
    raw = data.get("results") if isinstance(data, dict) else data
    entries = [
        _norm_repeaterbook_entry(item)
        for item in _as_list(raw)
        if isinstance(item, dict)
    ]
    return entries, None


def comint_repeaterbook_repeaters_near(
    lat: float,
    lon: float,
    radius_km: float = 50.0,
    band: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Repetidoras perto de um ponto (frequência, offset, tom, modo)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 500.0)
    count = _validate_limit(limit, "limit", 500, 50)
    params: dict[str, str] = {
        "latitude": str(latitude),
        "longitude": str(longitude),
        "radius": str(radius),
    }
    if band is not None:
        params["band"] = _require_text(band, "banda")
    entries, err = _repeaterbook_export(params, fetcher=fetcher)
    if err is not None:
        return err
    near: list[dict[str, Any]] = []
    for entry in entries:
        elat, elon = entry.get("latitude"), entry.get("longitude")
        if elat is None or elon is None:
            near.append(entry)
            continue
        dist = _haversine_km(latitude, longitude, elat, elon)
        if dist <= radius:
            near.append({**entry, "distance_km": round(dist, 2)})
    near.sort(key=lambda item: item.get("distance_km", 0.0))
    return _success(
        "repeaterbook", None, repeaters=near[:count], count=len(near[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius,
    )


def comint_repeaterbook_repeater_search(
    term: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca repetidora por indicativo/local no RepeaterBook."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    entries, err = _repeaterbook_export(
        {"callsign": text}, fetcher=fetcher
    )
    if err is not None:
        return err
    if not entries:
        entries, err = _repeaterbook_export(
            {"city": text}, fetcher=fetcher
        )
        if err is not None:
            return err
    return _success(
        "repeaterbook", None, term=text, repeaters=entries[:count],
        count=len(entries[:count]),
    )


# ---------------------------------------------------------------------------
# Spots e propagação — PSK Reporter, RBN, WSPR, DXWatch, VOACAP, NCDXF


def _psk_query(
    params: dict[str, str],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Consulta a API de recuperação do PSK Reporter; devolve (spots, erro)."""
    url = f"{_PSKREPORTER_API}?" + urlencode(params)
    data, err = _fetch_json(
        "pskreporter", url, _PSKREPORTER_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return [], err
    spots: list[dict[str, Any]] = []
    raw = data.get("receptionReport") if isinstance(data, dict) else None
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        spots.append(
            {
                "sender_callsign": item.get("senderCallsign"),
                "receiver_callsign": item.get("receiverCallsign"),
                "frequency_hz": _as_int(item.get("frequency")),
                "mode": item.get("mode"),
                "snr_db": _as_int(item.get("sNR")),
                "time": item.get("flowStartSeconds"),
                "sender_grid": item.get("senderLocator"),
                "receiver_grid": item.get("receiverLocator"),
            }
        )
    return spots, None


def comint_pskreporter_spots_by_callsign(
    callsign: str,
    hours: int = 24,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Quem decodificou um indicativo (modo, banda, SNR, distância)."""
    validation = comint_aprs_callsign_validate(callsign)
    if not validation.get("valid"):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    base = validation["base"]
    hours = _validate_limit(hours, "hours", 24 * 30, 24)
    count = _validate_limit(limit, "limit", 1000, 100)
    seconds = int(
        (datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp()
    )
    spots, err = _psk_query(
        {
            "senderCallsign": base,
            "flowStartSeconds": str(seconds),
        },
        fetcher=fetcher,
    )
    if err is not None:
        return err
    enriched: list[dict[str, Any]] = []
    for spot in spots:
        entry = dict(spot)
        freq = spot.get("frequency_hz")
        entry["band_mhz"] = round(freq / 1_000_000, 3) if freq else None
        enriched.append(entry)
    return _success(
        "pskreporter", None, callsign=base, hours=hours,
        spots=enriched[:count], count=len(enriched[:count]),
    )


def comint_pskreporter_band_activity_summary(
    band_mhz: float | None = None,
    hours: int = 24,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Atividade por banda/modo num período (quem ouviu quem)."""
    hours = _validate_limit(hours, "hours", 24 * 30, 24)
    seconds = int(
        (datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp()
    )
    params: dict[str, str] = {"flowStartSeconds": str(seconds)}
    if band_mhz is not None:
        freq = _validate_freq_khz(band_mhz * 1000.0)
        params["band"] = str(int(freq))
    spots, err = _psk_query(params, fetcher=fetcher)
    if err is not None:
        return err
    by_mode: dict[str, int] = {}
    by_band: dict[str, int] = {}
    for spot in spots:
        mode = str(spot.get("mode") or "desconhecido")
        by_mode[mode] = by_mode.get(mode, 0) + 1
        freq = spot.get("frequency_hz")
        band = f"{freq / 1_000_000:.3f} MHz" if freq else "desconhecida"
        by_band[band] = by_band.get(band, 0) + 1
    return _success(
        "pskreporter", None, hours=hours, band_mhz=band_mhz,
        total=len(spots), by_mode=by_mode, by_band=by_band,
    )


_RBN_COLUMNS = [
    "callsign", "de_pfx", "de_cont", "freq_khz", "band", "dx",
    "dx_pfx", "dx_cont", "mode", "db", "dt", "speed_wpm", "tx_mode",
]


def comint_rbn_spot_parse(line: str) -> dict[str, Any]:
    """Interpreta uma linha de spot do RBN (CSV de 13 colunas)."""
    raw = _require_text(line, "linha de spot")
    reader = csv.reader(io.StringIO(raw))
    try:
        row = next(reader)
    except csv.Error as exc:
        raise ValidationError(f"linha de spot inválida: {exc}") from exc
    if len(row) != 13:
        raise ValidationError(
            f"linha de spot precisa ter 13 colunas, tem {len(row)}"
        )
    record: dict[str, Any] = {"source": "rbn", "ok": True}
    for column, value in zip(_RBN_COLUMNS, row):
        record[column] = value.strip()
    record["freq_mhz"] = _as_float(record["freq_khz"]) / 1000.0 if _as_float(
        record["freq_khz"]
    ) is not None else None
    record["db"] = _as_int(record["db"])
    record["dt"] = _as_float(record["dt"])
    record["speed_wpm"] = _as_int(record["speed_wpm"])
    return record


def comint_rbn_spots_by_callsign(
    callsign: str,
    date: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Spots CW/RTTY/FT8 de um indicativo no arquivo diário do RBN."""
    validation = comint_aprs_callsign_validate(callsign)
    if not validation.get("valid"):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    base = validation["base"]
    count = _validate_limit(limit, "limit", 5000, 100)
    if date is None:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    else:
        day = date
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", day):
            raise ValidationError(f"data inválida: {date!r} (esperado AAAA-MM-DD)")
    text, err = _fetch_text(
        "rbn",
        f"{_RBN_BASE}/{day}.csv",
        _RBN_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    spots: list[dict[str, Any]] = []
    for line in text.splitlines():
        if base not in line:
            continue
        try:
            record = comint_rbn_spot_parse(line)
        except ValidationError:
            continue
        if record.get("dx") == base or record.get("callsign") == base:
            spots.append(record)
        if len(spots) >= count:
            break
    return _success(
        "rbn", None, callsign=base, date=day, spots=spots, count=len(spots)
    )


def comint_wspr_spots_by_callsign(
    callsign: str,
    hours: int = 24,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Spots WSPR de um indicativo (quem ouviu, distância, SNR)."""
    validation = comint_aprs_callsign_validate(callsign)
    if not validation.get("valid"):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    base = validation["base"]
    hours = _validate_limit(hours, "hours", 24 * 30, 24)
    count = _validate_limit(limit, "limit", 1000, 100)
    since = (
        datetime.now(timezone.utc) - timedelta(hours=hours)
    ).strftime("%Y-%m-%d %H:%M:%S")
    query = (
        "SELECT time, tx_sign, rx_sign, frequency, snr, drift, "
        "tx_lat, tx_lon, rx_lat, rx_lon, tx_loc, rx_loc, power, distance "
        "FROM wspr.rx "
        f"WHERE tx_sign = '{base}' AND time >= '{since}' "
        "ORDER BY time DESC "
        f"LIMIT {count} FORMAT JSON"
    )
    data, err = _fetch_json(
        "wspr", f"{_WSPR_API}?query={quote(query)}", _WSPR_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return err
    spots: list[dict[str, Any]] = []
    rows = data.get("data") if isinstance(data, dict) else None
    for item in _as_list(rows):
        if not isinstance(item, dict):
            continue
        spots.append(
            {
                "time": item.get("time"),
                "tx_sign": item.get("tx_sign"),
                "rx_sign": item.get("rx_sign"),
                "frequency_hz": _as_int(item.get("frequency")),
                "snr_db": _as_int(item.get("snr")),
                "drift_hz": _as_int(item.get("drift")),
                "tx_lat": _as_float(item.get("tx_lat")),
                "tx_lon": _as_float(item.get("tx_lon")),
                "rx_lat": _as_float(item.get("rx_lat")),
                "rx_lon": _as_float(item.get("rx_lon")),
                "tx_loc": item.get("tx_loc"),
                "rx_loc": item.get("rx_loc"),
                "power_dbm": _as_int(item.get("power")),
                "distance_km": _as_float(item.get("distance")),
            }
        )
    return _success(
        "wspr", None, callsign=base, hours=hours, spots=spots,
        count=len(spots),
    )


def comint_wspr_propagation_summary(
    spots: list[dict[str, Any]],
) -> dict[str, Any]:
    """Resumo de propagação (distância máx/média, SNR, bandas abertas).

    Consulta local, sem rede: ``spots`` é a lista devolvida por
    ``comint_wspr_spots_by_callsign``.
    """
    if not isinstance(spots, (list, tuple)):
        raise ValidationError("a lista de spots precisa ser uma lista")
    distances: list[float] = []
    snrs: list[float] = []
    bands: dict[str, int] = {}
    for spot in spots:
        if not isinstance(spot, dict):
            continue
        dist = _as_float(
            spot.get("distance_km")
            if spot.get("distance_km") is not None
            else spot.get("distance")
        )
        if dist is not None:
            distances.append(dist)
        snr = _as_float(
            spot.get("snr_db")
            if spot.get("snr_db") is not None
            else spot.get("snr")
        )
        if snr is not None:
            snrs.append(snr)
        freq = _as_float(
            spot.get("frequency_hz")
            if spot.get("frequency_hz") is not None
            else spot.get("frequency")
        )
        if freq is not None:
            band = f"{freq / 1_000_000:.3f} MHz"
            bands[band] = bands.get(band, 0) + 1
    if not spots:
        return _success(
            "wspr", None, count=0, max_distance_km=None,
            mean_distance_km=None, mean_snr_db=None, bands={},
        )
    return _success(
        "wspr",
        None,
        count=len(spots),
        max_distance_km=max(distances) if distances else None,
        mean_distance_km=(
            round(sum(distances) / len(distances), 1) if distances else None
        ),
        mean_snr_db=round(sum(snrs) / len(snrs), 1) if snrs else None,
        bands=bands,
    )


def comint_dxcluster_spots_recent(
    band: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Spots recentes do DX cluster por banda/entidade (DXWatch)."""
    count = _validate_limit(limit, "limit", 500, 50)
    data, err = _fetch_json(
        "dxwatch", f"{_DXWATCH_API}?f=0", _DXWATCH_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return err
    spots: list[dict[str, Any]] = []
    raw = data.get("spots") if isinstance(data, dict) else data
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        entry = {
            "dx": item.get("dx") or item.get("spotted"),
            "spotter": item.get("spotter") or item.get("de"),
            "frequency_khz": _as_float(
                item.get("freq") or item.get("frequency")
            ),
            "band": item.get("band"),
            "mode": item.get("mode"),
            "time": item.get("time") or item.get("timestamp"),
            "comment": item.get("comment"),
        }
        if band is not None and entry["band"] is not None:
            if str(entry["band"]).lower() != band.lower():
                continue
        spots.append(entry)
    return _success(
        "dxwatch", None, band=band, spots=spots[:count],
        count=len(spots[:count]),
    )


_HF_BAND_PLAN = [
    (135.7, 137.8, "2200 m", ["CW", "QRSS"], "amador"),
    (472.0, 479.0, "630 m", ["CW", "WSPR"], "amador"),
    (1800.0, 2000.0, "160 m", ["CW", "SSB", "FT8"], "amador"),
    (3500.0, 4000.0, "80 m", ["CW", "SSB", "FT8", "RTTY"], "amador"),
    (5351.5, 5366.5, "60 m", ["CW", "SSB", "FT8"], "amador"),
    (7000.0, 7300.0, "40 m", ["CW", "SSB", "FT8", "RTTY"], "amador"),
    (10100.0, 10150.0, "30 m", ["CW", "FT8"], "amador"),
    (14000.0, 14350.0, "20 m", ["CW", "SSB", "FT8", "RTTY", "SSTV"], "amador"),
    (18068.0, 18168.0, "17 m", ["CW", "SSB", "FT8"], "amador"),
    (21000.0, 21450.0, "15 m", ["CW", "SSB", "FT8", "SSTV"], "amador"),
    (24890.0, 24990.0, "12 m", ["CW", "SSB", "FT8"], "amador"),
    (28000.0, 29700.0, "10 m", ["CW", "SSB", "FT8", "FM"], "amador"),
    (3000.0, 3000.0, "fixo", ["SSB"], "fixo/móvel"),
    (5900.0, 6200.0, "49 m", ["AM"], "radiodifusão"),
    (7200.0, 7600.0, "41 m", ["AM"], "radiodifusão"),
    (9400.0, 9900.0, "31 m", ["AM"], "radiodifusão"),
    (11600.0, 12100.0, "25 m", ["AM"], "radiodifusão"),
    (13570.0, 13870.0, "22 m", ["AM"], "radiodifusão"),
    (15100.0, 15800.0, "19 m", ["AM"], "radiodifusão"),
    (17480.0, 17900.0, "16 m", ["AM"], "radiodifusão"),
    (18900.0, 19020.0, "15 m", ["AM"], "radiodifusão"),
    (21450.0, 21850.0, "13 m", ["AM"], "radiodifusão"),
    (25670.0, 26100.0, "11 m", ["AM"], "radiodifusão"),
]


def comint_hf_band_plan_lookup(
    freq_khz: float, region: str = "2"
) -> dict[str, Any]:
    """Plano de banda p/ uma frequência (serviço, modos permitidos, região).

    Consulta local, sem rede: tabela curada dos planos IARU/ARRL
    (Região 2 = Américas por padrão).
    """
    freq = _validate_freq_khz(freq_khz)
    region_code = _require_text(region, "região")
    if region_code not in ("1", "2", "3"):
        raise ValidationError("região precisa ser '1', '2' ou '3' (UIT)")
    for low, high, band, modes, service in _HF_BAND_PLAN:
        if low <= freq <= high:
            return _success(
                "aprs",
                None,
                found=True,
                frequency_khz=freq,
                region=region_code,
                band=band,
                service=service,
                modes=modes,
                range_khz=[low, high],
            )
    return _success(
        "aprs", None, found=False, frequency_khz=freq, region=region_code,
        reason="frequência fora das faixas curadas do plano de banda",
    )


_NCDXF_BEACONS = [
    {"callsign": "4U1UN", "location": "Nova York, EUA", "grid": "FN30as"},
    {"callsign": "VE8AT", "location": "Inuvik, Canadá", "grid": "CP38gh"},
    {"callsign": "W6WX", "location": "Mt. Umunhum, EUA", "grid": "CM97bd"},
    {"callsign": "KH6RS", "location": "Maui, Havaí", "grid": "BL10ts"},
    {"callsign": "ZL6B", "location": "Wellington, Nova Zelândia", "grid": "RE78ir"},
    {"callsign": "VK6RBP", "location": "Rolystone, Austrália", "grid": "OF87av"},
    {"callsign": "JA2IGY", "location": "Mt. Asama, Japão", "grid": "PM84jk"},
    {"callsign": "RR9O", "location": "Novosibirsk, Rússia", "grid": "NO14kx"},
    {"callsign": "VR2B", "location": "Hong Kong", "grid": "OL72bg"},
    {"callsign": "4S7B", "location": "Colombo, Sri Lanka", "grid": "MJ96qk"},
    {"callsign": "ZS6DN", "location": "Pretória, África do Sul", "grid": "KG44dc"},
    {"callsign": "5Z4B", "location": "Kikuyu, Quênia", "grid": "KI88ks"},
    {"callsign": "4X6TU", "location": "Tel Aviv, Israel", "grid": "KM72jb"},
    {"callsign": "OH2B", "location": "Lohja, Finlândia", "grid": "KP20eh"},
    {"callsign": "CS3B", "location": "Madeira, Portugal", "grid": "IM12or"},
    {"callsign": "LU4AA", "location": "Buenos Aires, Argentina", "grid": "GF05tj"},
    {"callsign": "OA4B", "location": "Lima, Peru", "grid": "FH17mw"},
    {"callsign": "YV5B", "location": "Caracas, Venezuela", "grid": "FK60nj"},
]
_NCDXF_FREQS_MHZ = [14.100, 18.110, 21.150, 24.930, 28.200]


def comint_ncdxf_beacon_schedule() -> dict[str, Any]:
    """Horários e frequências dos 18 beacons NCDXF/IARU.

    Consulta local, sem rede: tabela pública da rede — cada beacon
    transmite 10 s em cada uma das 5 frequências, em rotação de 3
    minutos (o beacon N começa no segundo ``(N-1) * 10`` de cada
    minuto, na ordem da tabela).
    """
    schedule: list[dict[str, Any]] = []
    for index, beacon in enumerate(_NCDXF_BEACONS):
        slots = []
        for freq_index, freq in enumerate(_NCDXF_FREQS_MHZ):
            second = (index * 10 + freq_index * 180) % 180
            slots.append(
                {
                    "frequency_mhz": freq,
                    "second_in_cycle": second,
                    "duration_s": 10,
                }
            )
        schedule.append(
            {
                "callsign": beacon["callsign"],
                "location": beacon["location"],
                "grid": beacon["grid"],
                "order": index + 1,
                "slots": slots,
            }
        )
    return _success(
        "ncdxf", None, beacons=schedule, count=len(schedule),
        cycle_seconds=180,
        frequencies_mhz=_NCDXF_FREQS_MHZ,
    )


def comint_voacap_prediction_url(
    tx_grid: str,
    rx_grid: str,
    month: int | None = None,
    hour_utc: int | None = None,
) -> dict[str, Any]:
    """Monta URL de predição VOACAP p/ um enlace (TX, RX, mês, hora)."""
    tx = _require_text(tx_grid, "grid TX").upper()
    rx = _require_text(rx_grid, "grid RX").upper()
    if not _MAIDENHEAD_RE.match(tx) or not _MAIDENHEAD_RE.match(rx):
        raise ValidationError("grids TX e RX precisam ser Maidenhead válidos")
    now = datetime.now(timezone.utc)
    month_value = now.month if month is None else month
    hour_value = now.hour if hour_utc is None else hour_utc
    if not isinstance(month_value, int) or not 1 <= month_value <= 12:
        raise ValidationError("month precisa ser um inteiro de 1 a 12")
    if not isinstance(hour_value, int) or not 0 <= hour_value <= 23:
        raise ValidationError("hour_utc precisa ser um inteiro de 0 a 23")
    tx_point = comint_aprs_maidenhead_decode(tx)
    rx_point = comint_aprs_maidenhead_decode(rx)
    url = (
        "https://www.voacap.com/prediction.html?"
        + urlencode(
            {
                "tx_lat": f"{tx_point['latitude']:.4f}",
                "tx_lon": f"{tx_point['longitude']:.4f}",
                "rx_lat": f"{rx_point['latitude']:.4f}",
                "rx_lon": f"{rx_point['longitude']:.4f}",
                "month": str(month_value),
                "hour": str(hour_value),
            }
        )
    )
    return _success(
        "voacap", None, url=url, tx_grid=tx, rx_grid=rx,
        month=month_value, hour_utc=hour_value,
    )


# ---------------------------------------------------------------------------
# Ondas curtas, tempo e receptores públicos


def comint_shortwave_station_by_frequency(
    freq_khz: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Emissoras no ar numa frequência agora (EiBi/HFCC/AOKI/ITU)."""
    freq = _validate_freq_khz(freq_khz, 100.0, 30000.0)
    text, err = _fetch_text(
        "shortwavedb",
        f"{_SHORTWAVE_DB}/frequency/{int(freq)}",
        _SHORTWAVE_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    row_re = re.compile(
        r"<tr[^>]*>\s*<td[^>]*>(?P<station>[^<]+)</td>\s*"
        r"<td[^>]*>(?P<language>[^<]*)</td>\s*"
        r"<td[^>]*>(?P<country>[^<]*)</td>\s*"
        r"<td[^>]*>(?P<time>[^<]*)</td>\s*"
        r"<td[^>]*>(?P<days>[^<]*)</td>",
        re.IGNORECASE,
    )
    stations: list[dict[str, Any]] = []
    for match in row_re.finditer(text):
        stations.append(
            {
                "station": _strip_html(match.group("station")),
                "language": _strip_html(match.group("language")),
                "country": _strip_html(match.group("country")),
                "time_utc": _strip_html(match.group("time")),
                "days": _strip_html(match.group("days")),
                "frequency_khz": freq,
            }
        )
    if not stations:
        return _fail(
            "shortwavedb",
            "a página do Shortwave DB não trouxe emissoras no formato esperado",
        )
    return _success(
        "shortwavedb", None, frequency_khz=freq, stations=stations,
        count=len(stations),
    )


def comint_shortwave_schedule_parse_eibi(text: str) -> dict[str, Any]:
    """Interpreta o arquivo EiBi (TXT/CSV) em grade estruturada.

    Consulta local, sem rede: o arquivo EiBi tem uma entrada por
    linha — frequência, horário UTC, dias, estação, idioma e alvo —
    separada por ``;`` ou por colunas fixas.
    """
    raw = _require_text(text, "arquivo EiBi")
    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("Frequency"):
            continue
        parts = [p.strip() for p in line.split(";")]
        if len(parts) < 5:
            parts = line.split()
        if len(parts) < 5:
            continue
        freq = _as_float(parts[0])
        if freq is None:
            continue
        entries.append(
            {
                "frequency_khz": freq,
                "time_utc": parts[1] if len(parts) > 1 else "",
                "days": parts[2] if len(parts) > 2 else "",
                "station": parts[3] if len(parts) > 3 else "",
                "language": parts[4] if len(parts) > 4 else "",
                "target": parts[5] if len(parts) > 5 else "",
            }
        )
        if len(entries) >= _MAX_LIST:
            break
    return _success("eibi", None, entries=entries, count=len(entries))


def comint_shortwave_schedule_parse_hfcc(text: str) -> dict[str, Any]:
    """Interpreta o arquivo de horários HFCC em grade estruturada.

    Consulta local, sem rede: o arquivo HFCC (``.txt`` da temporada)
    tem uma entrada por linha — frequência, horário UTC, dias,
    estação, idioma e área de serviço.
    """
    raw = _require_text(text, "arquivo HFCC")
    entries: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("Frequency"):
            continue
        parts = [p.strip() for p in line.split(";")]
        if len(parts) < 5:
            parts = line.split()
        if len(parts) < 5:
            continue
        freq = _as_float(parts[0])
        if freq is None:
            continue
        entries.append(
            {
                "frequency_khz": freq,
                "time_utc": parts[1] if len(parts) > 1 else "",
                "days": parts[2] if len(parts) > 2 else "",
                "station": parts[3] if len(parts) > 3 else "",
                "language": parts[4] if len(parts) > 4 else "",
                "service_area": parts[5] if len(parts) > 5 else "",
            }
        )
        if len(entries) >= _MAX_LIST:
            break
    return _success("hfcc", None, entries=entries, count=len(entries))


def _schedule_time_matches(entry: dict[str, Any], when: datetime) -> bool:
    """Verifica se uma entrada de grade está no ar num instante UTC."""
    time_range = str(entry.get("time_utc") or "")
    match = re.match(r"(\d{2})(\d{2})-(\d{2})(\d{2})", time_range)
    if not match:
        return False
    start = int(match.group(1)) * 60 + int(match.group(2))
    end = int(match.group(3)) * 60 + int(match.group(4))
    now_minutes = when.hour * 60 + when.minute
    if start <= end:
        in_range = start <= now_minutes < end
    else:
        in_range = now_minutes >= start or now_minutes < end
    if not in_range:
        return False
    days = str(entry.get("days") or "").strip()
    if not days or days in ("1234567", "daily", "diário"):
        return True
    weekday = when.weekday()  # segunda=0 .. domingo=6
    day_numbers = set(re.findall(r"[1-7]", days))
    return str(weekday + 1) in day_numbers


def comint_shortwave_broadcast_now(
    schedule: list[dict[str, Any]],
    when: datetime | None = None,
) -> dict[str, Any]:
    """O que está no ar agora, de uma grade carregada (hora UTC + dia)."""
    if not isinstance(schedule, (list, tuple)):
        raise ValidationError("a grade precisa ser uma lista")
    moment = when or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    on_air: list[dict[str, Any]] = []
    for entry in schedule:
        if not isinstance(entry, dict):
            continue
        if _schedule_time_matches(entry, moment):
            on_air.append(entry)
    return _success(
        "eibi", None, on_air=on_air, count=len(on_air),
        time_utc=moment.strftime("%H:%M"),
        weekday=moment.strftime("%A"),
    )


_TIME_SIGNAL_STATIONS = [
    {"station": "WWV", "country": "Estados Unidos", "frequencies_khz": [2500, 5000, 10000, 15000, 20000, 25000], "service": "hora e frequência padrão (voz + tons)", "operator": "NIST"},
    {"station": "WWVH", "country": "Estados Unidos (Havaí)", "frequencies_khz": [2500, 5000, 10000, 15000], "service": "hora e frequência padrão (voz + tons)", "operator": "NIST"},
    {"station": "WWVB", "country": "Estados Unidos", "frequencies_khz": [60], "service": "hora padrão (código de tempo, relógios)", "operator": "NIST"},
    {"station": "CHU", "country": "Canadá", "frequencies_khz": [3330, 7850, 14670], "service": "hora padrão (voz em inglês/francês)", "operator": "NRC"},
    {"station": "DCF77", "country": "Alemanha", "frequencies_khz": [77.5], "service": "hora padrão (código de tempo)", "operator": "PTB"},
    {"station": "MSF", "country": "Reino Unido", "frequencies_khz": [60], "service": "hora padrão (código de tempo)", "operator": "NPL"},
    {"station": "JJY", "country": "Japão", "frequencies_khz": [40, 60], "service": "hora padrão (código de tempo)", "operator": "NICT"},
    {"station": "BPC", "country": "China", "frequencies_khz": [68.5], "service": "hora padrão (código de tempo)", "operator": "NTSC"},
    {"station": "RWM", "country": "Rússia", "frequencies_khz": [4996, 9996, 14996], "service": "hora e frequência padrão", "operator": "VNIIFTRI"},
    {"station": "HLA", "country": "Coreia do Sul", "frequencies_khz": [5000], "service": "hora padrão", "operator": "KRISS"},
]


def comint_time_signal_stations() -> dict[str, Any]:
    """Tabela de estações de hora/frequência padrão (WWV, WWVH, WWVB, CHU)."""
    return _success(
        "nist", None, stations=_TIME_SIGNAL_STATIONS,
        count=len(_TIME_SIGNAL_STATIONS),
    )


def comint_priyom_station_lookup(
    name: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha documentada de estação de números (horários, modos, notas)."""
    term = _require_text(name, "nome da estação")
    params = {
        "action": "query",
        "list": "search",
        "srsearch": term,
        "srlimit": "5",
        "format": "json",
    }
    data, err = _fetch_json(
        "priyom", f"{_PRIYOM_API}?" + urlencode(params), _PRIYOM_HOSTS,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    results = (
        (data.get("query") or {}).get("search") if isinstance(data, dict) else None
    )
    matches: list[dict[str, Any]] = []
    for item in _as_list(results):
        if not isinstance(item, dict):
            continue
        matches.append(
            {
                "title": item.get("title"),
                "page_id": item.get("pageid"),
                "snippet": _strip_html(str(item.get("snippet") or "")),
            }
        )
    if not matches:
        return _success("priyom", None, found=False, name=term)
    return _success(
        "priyom", None, found=True, name=term, matches=matches,
        count=len(matches),
    )


def _parse_sdr_directory(text: str) -> list[dict[str, Any]]:
    """Parseia uma página de diretório de SDRs (linhas com link + local)."""
    receivers: list[dict[str, Any]] = []
    row_re = re.compile(
        r"<a[^>]+href=[\"'](?P<url>[^\"']+)[\"'][^>]*>(?P<name>[^<]+)</a>"
        r"(?:[^<]*<[^>]+>[^<]*)*?\s*(?P<place>[A-Za-zÀ-ÿ][^<]{2,60})?",
        re.IGNORECASE,
    )
    seen: set[str] = set()
    for match in row_re.finditer(text):
        url = match.group("url").strip()
        name = _strip_html(match.group("name"))
        if not name or url in seen:
            continue
        seen.add(url)
        receivers.append(
            {
                "name": name,
                "url": url,
                "place": _strip_html(match.group("place") or ""),
            }
        )
        if len(receivers) >= _MAX_LIST:
            break
    return receivers


def comint_kiwisdr_receivers_near(
    lat: float,
    lon: float,
    radius_km: float = 200.0,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Receptores KiwiSDR públicos perto de um ponto (bandas, QTH)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 20000.0)
    count = _validate_limit(limit, "limit", 500, 50)
    text, err = _fetch_text(
        "kiwisdr", _KIWISDR_BASE, _KIWISDR_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    receivers = _parse_sdr_directory(text)
    if not receivers:
        return _fail(
            "kiwisdr",
            "o diretório KiwiSDR não trouxe receptores no formato esperado",
        )
    return _success(
        "kiwisdr", None, receivers=receivers[:count],
        count=len(receivers[:count]), latitude=latitude,
        longitude=longitude, radius_km=radius,
        note="o diretório público não informa coordenadas por receptor; "
        "filtre por QTH/local no campo 'place'",
    )


def comint_websdr_receivers_list(
    country: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Receptores WebSDR públicos por país/banda."""
    count = _validate_limit(limit, "limit", 1000, 100)
    text, err = _fetch_text(
        "websdr", _WEBSDR_BASE, _WEBSDR_HOSTS,
        max_bytes=_MAX_FEED_BYTES, allow_http=True, fetcher=fetcher,
    )
    if err is not None:
        return err
    assert text is not None
    receivers = _parse_sdr_directory(text)
    if country is not None:
        needle = _require_text(country, "país").lower()
        receivers = [
            r for r in receivers
            if needle in r.get("place", "").lower()
            or needle in r.get("name", "").lower()
        ]
    if not receivers:
        return _fail(
            "websdr",
            "o diretório WebSDR não trouxe receptores no formato esperado",
        )
    return _success(
        "websdr", None, receivers=receivers[:count],
        count=len(receivers[:count]), country=country,
    )


def comint_sdr_receiver_by_frequency(
    freq_khz: float,
    lat: float | None = None,
    lon: float | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Receptores públicos cuja faixa cobre uma frequência, mais próximos primeiro."""
    freq = _validate_freq_khz(freq_khz, 1.0, 30000000.0)
    count = _validate_limit(limit, "limit", 500, 50)
    latitude = _validate_lat(lat) if lat is not None else None
    longitude = _validate_lon(lon) if lon is not None else None
    text, err = _fetch_text(
        "freqbuddy",
        f"{_FREQBUDDY_BASE}/?frequency={int(freq)}",
        _FREQBUDDY_HOSTS,
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    receivers: list[dict[str, Any]] = []
    if err is None and text:
        receivers = _parse_sdr_directory(text)
    if not receivers:
        text2, err2 = _fetch_text(
            "freqbuddy",
            _RXTX_BASE + "/",
            _RXTX_HOSTS,
            max_bytes=_MAX_FEED_BYTES,
            fetcher=fetcher,
        )
        if err2 is not None:
            return err2
        assert text2 is not None
        receivers = _parse_sdr_directory(text2)
    if not receivers:
        return _fail(
            "freqbuddy",
            "nenhum receptor público encontrado no formato esperado",
        )
    for receiver in receivers:
        receiver["frequency_khz"] = freq
    return _success(
        "freqbuddy", None, receivers=receivers[:count],
        count=len(receivers[:count]), frequency_khz=freq,
        latitude=latitude, longitude=longitude,
    )
