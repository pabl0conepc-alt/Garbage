"""ELINT — inteligência de espectro, licenças e emissores.

Cobre licenças de espectro (FCC ULS/ASR, Anatel Mosaico/PDFF, Ofcom,
CEPT EFIS, ACMA, ISED, BNetzA, Traficom, ANFR Cartoradio,
AntennaSearch), homologação de equipamentos (fccid.io), identificação
de sinais (SigIDWiki, RadioReference), infraestrutura sem fio
(beaconDB, CellMapper, radiocells.org) e transponders de satélite
(KingOfSat, LyngSat, SatBeams).

Limitação LGPD: este módulo só consulta registros públicos de
espectro — licenças, torres, homologações, sinais identificados e
redes sem fio publicadas em bases abertas — e nunca trata dado
pessoal. Nenhuma função intercepta, escuta ou decodifica comunicação
de ninguém; nada de localização de pessoas, nada de busca facial ou
doxxing. As funções de rede usam só endpoints públicos sem chave;
algumas fontes são só web (sem API) e são lidas por parse da página
pública — se a fonte mudar o layout, a função devolve ``ok: False``
com o motivo, sem exceção. Erros remotos viram ``{"ok": False, ...}``;
entradas inválidas levantam ``ValidationError``.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import zipfile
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

_FCC_API = "https://data.fcc.gov/api/license-view"
_FCC_HOSTS = ("data.fcc.gov",)
_FCC_ASR_BASE = "https://wireless2.fcc.gov/UlsApp/AsrSearch"
_FCC_ASR_HOSTS = ("wireless2.fcc.gov",)
_FCCID_BASE = "https://fccid.io"
_FCCID_HOSTS = ("fccid.io", "www.fccid.io")
_ANATEL_MOSAICO = "https://sistemas.anatel.gov.br/mosaico"
_ANATEL_HOSTS = ("sistemas.anatel.gov.br",)
_OFCOM_BASE = "https://www.ofcom.org.uk"
_OFCOM_HOSTS = ("www.ofcom.org.uk", "ofcom.org.uk")
_EFIS_BASE = "https://efis.cept.org"
_EFIS_HOSTS = ("efis.cept.org", "www.efis.cept.org")
_ACMA_BASE = "https://web.acma.gov.au/rrl"
_ACMA_HOSTS = ("web.acma.gov.au",)
_ISED_BASE = "https://sms-sgs.ic.gc.ca"
_ISED_HOSTS = ("sms-sgs.ic.gc.ca",)
_BNETZA_BASE = "https://www.bundesnetzagentur.de"
_BNETZA_HOSTS = ("www.bundesnetzagentur.de", "bundesnetzagentur.de")
_TRAFICOM_BASE = "https://www.traficom.fi"
_TRAFICOM_HOSTS = ("www.traficom.fi", "traficom.fi")
_ANFR_API = "https://data.anfr.fr/api/explore/v2.1"
_ANFR_HOSTS = ("data.anfr.fr",)
_ANTENNASEARCH_BASE = "https://www.antennasearch.com"
_ANTENNASEARCH_HOSTS = ("www.antennasearch.com", "antennasearch.com")
_SIGIDWIKI_API = "https://www.sigidwiki.com/api.php"
_SIGIDWIKI_HOSTS = ("www.sigidwiki.com", "sigidwiki.com")
_RADIOREFERENCE_BASE = "https://www.radioreference.com"
_RADIOREFERENCE_HOSTS = ("www.radioreference.com", "radioreference.com")
_BEACONDB_API = "https://beacondb.net/v1/geolocate"
_BEACONDB_HOSTS = ("beacondb.net",)
_KINGOFSAT_BASE = "https://en.kingofsat.net"
_KINGOFSAT_HOSTS = ("en.kingofsat.net",)
_LYNGSAT_BASE = "https://www.lyngsat.com"
_LYNGSAT_HOSTS = ("www.lyngsat.com", "lyngsat.com")
_SATBEAMS_BASE = "https://www.satbeams.com"
_SATBEAMS_HOSTS = ("www.satbeams.com", "satbeams.com")

SOURCES: dict[str, dict[str, Any]] = {
    "fcc_uls": {
        "name": "FCC ULS",
        "url": "https://wireless.fcc.gov",
        "needs_key": False,
        "free_plan": "Sem chave (License View API)",
        "functions": [
            "elint_fcc_license_by_callsign",
            "elint_fcc_license_search",
            "elint_fcc_license_by_frequency",
        ],
    },
    "fcc_asr": {
        "name": "FCC ASR",
        "url": "https://wireless2.fcc.gov",
        "needs_key": False,
        "free_plan": "Sem chave (web pública)",
        "functions": [
            "elint_fcc_tower_by_asr",
            "elint_fcc_tower_near",
        ],
    },
    "fccid": {
        "name": "fccid.io",
        "url": "https://fccid.io",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["elint_fcc_id_lookup"],
    },
    "anatel_mosaico": {
        "name": "Anatel Mosaico",
        "url": "https://sistemas.anatel.gov.br/mosaico",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": [
            "elint_anatel_mosaico_product_search",
            "elint_anatel_coverage_by_municipality",
        ],
    },
    "anatel_pdff": {
        "name": "Anatel PDFF",
        "url": "https://gov.br/anatel",
        "needs_key": False,
        "free_plan": "Sem chave (tabela curada do PDFF)",
        "functions": ["elint_anatel_frequency_plan_lookup"],
    },
    "ofcom": {
        "name": "Ofcom SIS",
        "url": "https://ofcom.org.uk",
        "needs_key": False,
        "free_plan": "Sem chave (web pública + tabela UKFAT curada)",
        "functions": [
            "elint_ofcom_license_search",
            "elint_ofcom_allocation_lookup",
        ],
    },
    "efis": {
        "name": "CEPT EFIS",
        "url": "https://efis.cept.org",
        "needs_key": False,
        "free_plan": "Sem chave (web pública)",
        "functions": [
            "elint_efis_allocation_search",
            "elint_efis_compare_allocations",
        ],
    },
    "acma": {
        "name": "ACMA RRL",
        "url": "https://web.acma.gov.au/rrl",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["elint_acma_license_search"],
    },
    "ised": {
        "name": "ISED SMS",
        "url": "https://sms-sgs.ic.gc.ca",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["elint_ised_license_search"],
    },
    "bnetza": {
        "name": "BNetzA",
        "url": "https://bundesnetzagentur.de",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["elint_bnetza_frequency_plan_lookup"],
    },
    "traficom": {
        "name": "Traficom",
        "url": "https://traficom.fi",
        "needs_key": False,
        "free_plan": "Sem chave (dados abertos)",
        "functions": ["elint_traficom_allocation_lookup"],
    },
    "cartoradio": {
        "name": "ANFR Cartoradio",
        "url": "https://cartoradio.fr",
        "needs_key": False,
        "free_plan": "Sem chave (dados abertos ANFR)",
        "functions": ["elint_cartoradio_stations_near"],
    },
    "antennasearch": {
        "name": "AntennaSearch",
        "url": "https://antennasearch.com",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["elint_antennasearch_towers_near"],
    },
    "sigidwiki": {
        "name": "SigIDWiki",
        "url": "https://sigidwiki.com",
        "needs_key": False,
        "free_plan": "Sem chave (API MediaWiki pública)",
        "functions": [
            "elint_sigidwiki_signal_search",
            "elint_sigidwiki_signal_by_frequency",
            "elint_sigidwiki_unidentified_list",
        ],
    },
    "radioreference": {
        "name": "RadioReference",
        "url": "https://radioreference.com",
        "needs_key": False,
        "free_plan": "Web grátis (API paga não usada)",
        "functions": ["elint_radioreference_frequency_search"],
    },
    "beacondb": {
        "name": "beaconDB",
        "url": "https://beacondb.net",
        "needs_key": False,
        "free_plan": "Sem chave (API pública compatível com MLS)",
        "functions": ["elint_beacondb_network_search"],
    },
    "cellmapper": {
        "name": "CellMapper",
        "url": "https://cellmapper.net",
        "needs_key": False,
        "free_plan": "Web grátis (só monta a URL do mapa)",
        "functions": ["elint_cellmapper_tower_url"],
    },
    "radiocells": {
        "name": "radiocells.org",
        "url": "https://radiocells.org",
        "needs_key": False,
        "free_plan": "Sem chave (dataset local para download)",
        "functions": ["elint_radiocells_cell_lookup"],
    },
    "kingofsat": {
        "name": "KingOfSat",
        "url": "https://en.kingofsat.net",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": [
            "elint_satellite_transponder_search",
            "elint_satellite_transponder_by_frequency",
        ],
    },
    "lyngsat": {
        "name": "LyngSat",
        "url": "https://lyngsat.com",
        "needs_key": False,
        "free_plan": "Web grátis",
        "functions": ["elint_lyngsat_satellite_search"],
    },
    "satbeams": {
        "name": "SatBeams",
        "url": "https://satbeams.com",
        "needs_key": False,
        "free_plan": "Web grátis (só monta a URL do mapa)",
        "functions": ["elint_satbeams_footprint_url"],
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


def _validate_freq_mhz(value: Any) -> float:
    """Valida uma frequência em MHz (0,001..300000)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"frequência inválida: {value!r}")
    freq = float(value)
    if not 0.001 <= freq <= 300000.0:
        raise ValidationError("frequência precisa estar entre 0,001 e 300000 MHz")
    return freq


def _validate_mcc(value: Any) -> str:
    """Valida um MCC (3 dígitos)."""
    text = _require_text(value, "MCC")
    if not re.match(r"^\d{3}$", text):
        raise ValidationError(f"MCC inválido: {value!r} (esperado 3 dígitos)")
    return text


def _validate_mnc(value: Any) -> str:
    """Valida um MNC (2 ou 3 dígitos)."""
    text = _require_text(value, "MNC")
    if not re.match(r"^\d{2,3}$", text):
        raise ValidationError(f"MNC inválido: {value!r} (esperado 2 ou 3 dígitos)")
    return text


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
    body: bytes | None = None,
    method: str = "GET",
    max_bytes: int = _MAX_TEXT_BYTES,
    timeout: float = 20.0,
    allow_http: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """GET/POST JSON; devolve ``(dados, None)`` ou ``(None, erro)``."""
    result, err = _call(
        source, url, hosts=hosts, headers=headers, body=body, method=method,
        max_bytes=max_bytes, timeout=timeout, allow_http=allow_http,
        fetcher=fetcher,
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
# FCC ULS — licenças de espectro dos EUA (License View API)


def _norm_fcc_license(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma licença da API License View da FCC."""
    return {
        "callsign": item.get("callsign"),
        "license_id": item.get("licenseID"),
        "licensee": item.get("licName"),
        "status": item.get("licStatus"),
        "service": item.get("serviceDesc"),
        "service_code": item.get("serviceCode"),
        "grant_date": item.get("grantDate"),
        "expired_date": item.get("expiredDate"),
        "cancelled_date": item.get("cancelDate"),
        "frn": item.get("frn"),
        "entity_type": item.get("entityType"),
        "frequency_mhz": _as_float(item.get("frequency")),
        "location": item.get("location"),
    }


def _fcc_basic_search(
    search_value: str,
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Busca básica na License View; devolve (licenças, erro)."""
    url = (
        f"{_FCC_API}/basicSearch/getLicenses?"
        + urlencode({"searchValue": search_value, "format": "json"})
    )
    data, err = _fetch_json("fcc_uls", url, _FCC_HOSTS, fetcher=fetcher)
    if err is not None:
        return [], err
    raw = data.get("Licenses", {}).get("License") if isinstance(data, dict) else None
    licenses = [
        _norm_fcc_license(item) for item in _as_list(raw)
        if isinstance(item, dict)
    ]
    return licenses, None


def elint_fcc_license_by_callsign(
    callsign: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha completa de licença FCC por indicativo (licenciado, status, frequências, locais)."""
    text = _require_text(callsign, "indicativo").upper()
    if not re.match(r"^[A-Z0-9]{3,10}$", text):
        raise ValidationError(f"indicativo inválido: {callsign!r}")
    licenses, err = _fcc_basic_search(text, fetcher=fetcher)
    if err is not None:
        return err
    if not licenses:
        return _success("fcc_uls", None, found=False, callsign=text)
    return _success(
        "fcc_uls", None, found=True, callsign=text, licenses=licenses,
        count=len(licenses),
    )


def elint_fcc_license_search(
    term: str,
    service: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca licenças por licenciado, FRN, serviço ou mercado."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    licenses, err = _fcc_basic_search(text, fetcher=fetcher)
    if err is not None:
        return err
    if service is not None:
        needle = _require_text(service, "serviço").lower()
        licenses = [
            lic for lic in licenses
            if needle in str(lic.get("service") or "").lower()
            or needle in str(lic.get("service_code") or "").lower()
        ]
    return _success(
        "fcc_uls", None, term=text, service=service, licenses=licenses[:count],
        count=len(licenses[:count]),
    )


def elint_fcc_license_by_frequency(
    freq_mhz: float,
    lat: float | None = None,
    lon: float | None = None,
    radius_km: float = 50.0,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Licenças autorizadas numa frequência/área (busca geográfica)."""
    freq = _validate_freq_mhz(freq_mhz)
    count = _validate_limit(limit, "limit", 500, 50)
    if lat is None or lon is None:
        licenses, err = _fcc_basic_search(str(freq), fetcher=fetcher)
        if err is not None:
            return err
        matches = [
            lic for lic in licenses
            if lic.get("frequency_mhz") is not None
            and abs(lic["frequency_mhz"] - freq) < 0.001
        ]
        return _success(
            "fcc_uls", None, frequency_mhz=freq, licenses=matches[:count],
            count=len(matches[:count]),
        )
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 500.0)
    url = (
        f"{_FCC_API}/geosearch/getLicenses?"
        + urlencode(
            {
                "latitude": str(latitude),
                "longitude": str(longitude),
                "radius": str(radius),
                "format": "json",
            }
        )
    )
    data, err = _fetch_json("fcc_uls", url, _FCC_HOSTS, fetcher=fetcher)
    if err is not None:
        return err
    raw = data.get("Licenses", {}).get("License") if isinstance(data, dict) else None
    licenses = [
        _norm_fcc_license(item) for item in _as_list(raw)
        if isinstance(item, dict)
    ]
    matches = [
        lic for lic in licenses
        if lic.get("frequency_mhz") is not None
        and abs(lic["frequency_mhz"] - freq) < 0.001
    ]
    return _success(
        "fcc_uls", None, frequency_mhz=freq, latitude=latitude,
        longitude=longitude, radius_km=radius, licenses=matches[:count],
        count=len(matches[:count]),
    )


# ---------------------------------------------------------------------------
# FCC ASR — torres registradas (página pública)


_ASR_ROW_RE = re.compile(
    r"<tr[^>]*>\s*<td[^>]*>(?P<asr>\d{7})</td>\s*"
    r"<td[^>]*>(?P<owner>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<lat>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<lon>[^<]*)</td>\s*"
    r"<td[^>]*>(?P<height>[^<]*)</td>",
    re.IGNORECASE,
)


def _parse_asr_table(text: str) -> list[dict[str, Any]]:
    """Parseia linhas de resultado da busca ASR (tabela HTML)."""
    towers: list[dict[str, Any]] = []
    for match in _ASR_ROW_RE.finditer(text):
        towers.append(
            {
                "asr_number": match.group("asr"),
                "owner": _strip_html(match.group("owner")),
                "latitude": _as_float(match.group("lat")),
                "longitude": _as_float(match.group("lon")),
                "height_m": _as_float(match.group("height")),
            }
        )
    return towers


def elint_fcc_tower_by_asr(
    asr: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Ficha de torre por nº de registro ASR (altura, dono, licenças)."""
    number = _require_text(asr, "nº ASR")
    if not re.match(r"^\d{7}$", number):
        raise ValidationError(f"nº ASR inválido: {asr!r} (esperado 7 dígitos)")
    url = (
        f"{_FCC_ASR_BASE}/asrRegistrationSearch.jsp?"
        + urlencode({"regKey": number, "fiqsFrom": "asr"})
    )
    text, err = _fetch_text("fcc_asr", url, _FCC_ASR_HOSTS, fetcher=fetcher)
    if err is not None:
        return err
    assert text is not None
    towers = _parse_asr_table(text)
    if not towers:
        return _success("fcc_asr", None, found=False, asr_number=number)
    return _success(
        "fcc_asr", None, found=True, asr_number=number, tower=towers[0]
    )


def _dms_parts(value: float, positive: str, negative: str) -> dict[str, str]:
    """Quebra graus decimais em graus/minutos/segundos + direção."""
    direction = positive if value >= 0 else negative
    total = abs(value)
    degrees = int(total)
    minutes_full = (total - degrees) * 60
    minutes = int(minutes_full)
    seconds = round((minutes_full - minutes) * 60, 2)
    return {
        "degrees": str(degrees),
        "minutes": str(minutes),
        "seconds": str(seconds),
        "direction": direction,
    }


def elint_fcc_tower_near(
    lat: float,
    lon: float,
    radius_km: float = 10.0,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Torres registradas perto de um ponto (busca ASR por coordenadas)."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 500.0)
    count = _validate_limit(limit, "limit", 500, 50)
    lat_parts = _dms_parts(latitude, "N", "S")
    lon_parts = _dms_parts(longitude, "E", "W")
    params = {
        "latDegrees": lat_parts["degrees"],
        "latMinutes": lat_parts["minutes"],
        "latSeconds": lat_parts["seconds"],
        "latDirection": lat_parts["direction"],
        "lonDegrees": lon_parts["degrees"],
        "lonMinutes": lon_parts["minutes"],
        "lonSeconds": lon_parts["seconds"],
        "lonDirection": lon_parts["direction"],
        "radius": str(radius),
        "radiusUnit": "km",
    }
    url = f"{_FCC_ASR_BASE}/asrRegistrationSearch.jsp?" + urlencode(params)
    text, err = _fetch_text("fcc_asr", url, _FCC_ASR_HOSTS, fetcher=fetcher)
    if err is not None:
        return err
    assert text is not None
    towers = _parse_asr_table(text)
    near: list[dict[str, Any]] = []
    for tower in towers:
        tlat, tlon = tower.get("latitude"), tower.get("longitude")
        if tlat is None or tlon is None:
            near.append(tower)
            continue
        dist = _haversine_km(latitude, longitude, tlat, tlon)
        if dist <= radius:
            near.append({**tower, "distance_km": round(dist, 2)})
    near.sort(key=lambda item: item.get("distance_km", 0.0))
    return _success(
        "fcc_asr", None, towers=near[:count], count=len(near[:count]),
        latitude=latitude, longitude=longitude, radius_km=radius,
    )


# ---------------------------------------------------------------------------
# fccid.io — homologação de equipamento


_FCCID_ROW_RE = re.compile(
    r"<td[^>]*>(?P<label>Frequency|Frequencies|Applicant|Grantee|"
    r"Equipment Class|Product|Model)</td>\s*<td[^>]*>(?P<value>[^<]+)</td>",
    re.IGNORECASE,
)


def elint_fcc_id_lookup(
    fcc_id: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Homologação de equipamento por FCC ID (frequências, fotos, manuais)."""
    text = _require_text(fcc_id, "FCC ID").upper()
    if not re.match(r"^[A-Z0-9]{3}-[A-Z0-9]{1,14}$", text):
        raise ValidationError(
            f"FCC ID inválido: {fcc_id!r} (esperado GRANTEE-PRODUCT, ex.: 2ABCD-XYZ123)"
        )
    url = f"{_FCCID_BASE}/{quote(text)}"
    page, err = _fetch_text("fccid", url, _FCCID_HOSTS, fetcher=fetcher)
    if err is not None:
        return err
    assert page is not None
    fields: dict[str, str] = {}
    for match in _FCCID_ROW_RE.finditer(page):
        fields[_strip_html(match.group("label")).lower()] = _strip_html(
            match.group("value")
        )
    title_match = re.search(r"<h1[^>]*>([^<]+)</h1>", page, re.IGNORECASE)
    if not fields and not title_match:
        return _success("fccid", None, found=False, fcc_id=text)
    return _success(
        "fccid",
        None,
        found=True,
        fcc_id=text,
        title=_strip_html(title_match.group(1)) if title_match else None,
        grantee=fields.get("grantee") or fields.get("applicant"),
        frequencies=fields.get("frequency") or fields.get("frequencies"),
        equipment_class=fields.get("equipment class"),
        product=fields.get("product"),
        model=fields.get("model"),
        url=url,
    )


# ---------------------------------------------------------------------------
# Anatel — Mosaico e PDFF


def _parse_html_table_rows(text: str) -> list[list[str]]:
    """Extrai linhas de tabelas HTML como listas de células limpas."""
    rows: list[list[str]] = []
    for row_match in re.finditer(
        r"<tr[^>]*>(.*?)</tr>", text, re.IGNORECASE | re.DOTALL
    ):
        body = row_match.group(1)
        if "<th" in body.lower():
            continue
        cells = [
            _strip_html(cell)
            for cell in re.findall(
                r"<t[dh][^>]*>(.*?)</t[dh]>",
                body,
                re.IGNORECASE | re.DOTALL,
            )
        ]
        if cells:
            rows.append(cells)
    return rows


def elint_anatel_mosaico_product_search(
    term: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Produtos homologados Anatel por nome/empresa/certificado."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    url = (
        f"{_ANATEL_MOSAICO}/consultas/equipamentos?"
        + urlencode({"termo": text})
    )
    page, err = _fetch_text(
        "anatel_mosaico", url, _ANATEL_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    products: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        products.append(
            {
                "product": row[0],
                "manufacturer": row[1] if len(row) > 1 else "",
                "certificate": row[2] if len(row) > 2 else "",
                "type": row[3] if len(row) > 3 else "",
            }
        )
    if not products:
        return _fail(
            "anatel_mosaico",
            "a página do Mosaico não trouxe produtos no formato esperado",
        )
    return _success(
        "anatel_mosaico", None, term=text, products=products[:count],
        count=len(products[:count]),
    )


def elint_anatel_coverage_by_municipality(
    municipality: str,
    uf: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Cobertura móvel por município e tecnologia/operadora."""
    city = _require_text(municipality, "município")
    state = _require_text(uf, "UF").upper()
    if not re.match(r"^[A-Z]{2}$", state):
        raise ValidationError(f"UF inválida: {uf!r} (esperado 2 letras)")
    url = (
        f"{_ANATEL_MOSAICO}/painel/cobertura?"
        + urlencode({"municipio": city, "uf": state})
    )
    page, err = _fetch_text(
        "anatel_mosaico", url, _ANATEL_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    operators: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        operators.append(
            {
                "operator": row[0],
                "technology": row[1],
                "coverage": row[2] if len(row) > 2 else "",
            }
        )
    if not operators:
        return _fail(
            "anatel_mosaico",
            "a página do Mosaico não trouxe cobertura no formato esperado",
        )
    return _success(
        "anatel_mosaico", None, municipality=city, uf=state,
        operators=operators, count=len(operators),
    )


_PDFF_TABLE = [
    (87.5, 108.0, "Radiodifusão sonora em FM", "FM comercial e educativa"),
    (0.53, 1.7, "Radiodifusão sonora em OM/AM", "AM comercial"),
    (1.8, 2.0, "Radioamador (160 m)", "CW, SSB"),
    (3.5, 4.0, "Radioamador (80 m)", "CW, SSB, digitais"),
    (7.0, 7.3, "Radioamador (40 m)", "CW, SSB, digitais"),
    (14.0, 14.35, "Radioamador (20 m)", "CW, SSB, digitais"),
    (21.0, 21.45, "Radioamador (15 m)", "CW, SSB, digitais"),
    (28.0, 29.7, "Radioamador (10 m)", "CW, SSB, FM"),
    (174.0, 216.0, "TV digital (VHF)", "ISDB-T"),
    (470.0, 698.0, "TV digital (UHF)", "ISDB-T"),
    (698.0, 806.0, "Móvel (4G/5G — faixa de 700 MHz)", "LTE/NR"),
    (824.0, 894.0, "Móvel (faixa de 850 MHz)", "2G/3G/4G"),
    (1710.0, 1785.0, "Móvel (faixa de 1800 MHz, uplink)", "2G/3G/4G"),
    (1805.0, 1880.0, "Móvel (faixa de 1800 MHz, downlink)", "2G/3G/4G"),
    (1920.0, 1980.0, "Móvel (faixa de 2100 MHz, uplink)", "3G/4G"),
    (2110.0, 2170.0, "Móvel (faixa de 2100 MHz, downlink)", "3G/4G"),
    (2500.0, 2690.0, "Móvel (faixa de 2,5 GHz)", "4G/5G"),
    (3300.0, 3700.0, "Móvel (faixa de 3,5 GHz — 5G)", "5G NR"),
    (2400.0, 2483.5, "ISM / Wi-Fi 2,4 GHz", "Wi-Fi, Bluetooth"),
    (5150.0, 5850.0, "ISM / Wi-Fi 5 GHz", "Wi-Fi"),
    (5925.0, 7125.0, "Wi-Fi 6 GHz", "Wi-Fi 6E"),
    (5725.0, 5875.0, "ISM", "uso não licenciado"),
    (24000.0, 24250.0, "ISM 24 GHz", "sensores, radar"),
    (2690.0, 2700.0, "Radioastronomia", "protegida"),
    (406.0, 406.1, "Emergência (406 MHz — EPIRB/PLB)", "COSPAS-SARSAT"),
    (121.5, 121.5, "Emergência aeronáutica", "frequência de socorro"),
    (156.8, 156.8, "Emergência marítima (canal 16 VHF)", "chamada e socorro"),
    (118.0, 137.0, "Aeronáutico (VHF)", "comunicação ar-terra"),
    (225.0, 400.0, "Militar (UHF)", "uso governamental"),
    (380.0, 400.0, "Segurança pública (TETRA)", "PPDR"),
    (450.0, 470.0, "Móvel privado / troncalizado", "PMR"),
]


def elint_anatel_frequency_plan_lookup(freq_mhz: float) -> dict[str, Any]:
    """Destinação de uma faixa no PDFF brasileiro (serviço, uso).

    Consulta local, sem rede: tabela curada das principais faixas do
    Plano de Atribuição, Destinação e Distribuição de Faixas de
    Frequências (PDFF) da Anatel.
    """
    freq = _validate_freq_mhz(freq_mhz)
    for low, high, service, notes in _PDFF_TABLE:
        if low <= freq <= high:
            return _success(
                "anatel_pdff", None, found=True, frequency_mhz=freq,
                service=service, notes=notes, range_mhz=[low, high],
            )
    return _success(
        "anatel_pdff", None, found=False, frequency_mhz=freq,
        reason="frequência fora das faixas curadas do PDFF",
    )


# ---------------------------------------------------------------------------
# Ofcom, EFIS, ACMA, ISED, BNetzA, Traficom


def elint_ofcom_license_search(
    term: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Licenças de espectro do Reino Unido por frequência/licenciado."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    url = (
        f"{_OFCOM_BASE}/spectrum-information/licences?"
        + urlencode({"query": text})
    )
    page, err = _fetch_text(
        "ofcom", url, _OFCOM_HOSTS, max_bytes=_MAX_FEED_BYTES, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    licenses: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        licenses.append(
            {
                "licensee": row[0],
                "licence": row[1],
                "frequency": row[2] if len(row) > 2 else "",
                "service": row[3] if len(row) > 3 else "",
            }
        )
    if not licenses:
        return _fail(
            "ofcom",
            "a página da Ofcom não trouxe licenças no formato esperado",
        )
    return _success(
        "ofcom", None, term=text, licenses=licenses[:count],
        count=len(licenses[:count]),
    )


_UKFAT_TABLE = [
    (87.5, 108.0, "Radiodifusão sonora (FM)", "BBC e comerciais"),
    (174.0, 230.0, "Radiodifusão (DAB) e TV", "DAB, DVB-T"),
    (470.0, 694.0, "TV digital (UHF)", "DVB-T/T2"),
    (694.0, 790.0, "Móvel (700 MHz)", "4G/5G"),
    (790.0, 862.0, "Móvel (800 MHz)", "4G/5G"),
    (880.0, 960.0, "Móvel (900 MHz)", "2G/3G/4G"),
    (1710.0, 1785.0, "Móvel (1800 MHz, uplink)", "2G/3G/4G"),
    (1805.0, 1880.0, "Móvel (1800 MHz, downlink)", "2G/3G/4G"),
    (1920.0, 1980.0, "Móvel (2100 MHz, uplink)", "3G/4G"),
    (2110.0, 2170.0, "Móvel (2100 MHz, downlink)", "3G/4G"),
    (2300.0, 2400.0, "Móvel (2,3 GHz)", "4G"),
    (2500.0, 2690.0, "Móvel (2,6 GHz)", "4G/5G"),
    (3400.0, 3800.0, "Móvel (3,4–3,8 GHz — 5G)", "5G NR"),
    (2400.0, 2483.5, "ISM / Wi-Fi 2,4 GHz", "Wi-Fi, Bluetooth"),
    (5150.0, 5850.0, "ISM / Wi-Fi 5 GHz", "Wi-Fi"),
    (5925.0, 6425.0, "Wi-Fi 6 GHz", "Wi-Fi 6E"),
    (1.8, 2.0, "Radioamador (160 m)", "CW, SSB"),
    (3.5, 3.8, "Radioamador (80 m)", "CW, SSB, digitais"),
    (7.0, 7.2, "Radioamador (40 m)", "CW, SSB, digitais"),
    (14.0, 14.35, "Radioamador (20 m)", "CW, SSB, digitais"),
    (144.0, 146.0, "Radioamador (2 m)", "CW, SSB, FM"),
    (430.0, 440.0, "Radioamador (70 cm)", "CW, SSB, FM"),
    (406.0, 406.1, "Emergência (406 MHz)", "COSPAS-SARSAT"),
    (121.5, 121.5, "Emergência aeronáutica", "frequência de socorro"),
    (118.0, 137.0, "Aeronáutico (VHF)", "comunicação ar-terra"),
]


def elint_ofcom_allocation_lookup(freq_mhz: float) -> dict[str, Any]:
    """Alocação de uma faixa no Reino Unido (UKFAT/UKPFA).

    Consulta local, sem rede: tabela curada das principais faixas do
    UK Frequency Allocation Table.
    """
    freq = _validate_freq_mhz(freq_mhz)
    for low, high, allocation, notes in _UKFAT_TABLE:
        if low <= freq <= high:
            return _success(
                "ofcom", None, found=True, frequency_mhz=freq,
                allocation=allocation, notes=notes, range_mhz=[low, high],
            )
    return _success(
        "ofcom", None, found=False, frequency_mhz=freq,
        reason="frequência fora das faixas curadas do UKFAT",
    )


def elint_efis_allocation_search(
    freq_mhz: float,
    country: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Alocação de uma frequência num país europeu (EFIS)."""
    freq = _validate_freq_mhz(freq_mhz)
    country_code = _require_text(country, "país").upper()
    if not re.match(r"^[A-Z]{2,3}$", country_code):
        raise ValidationError(
            f"código de país inválido: {country!r} (esperado ISO, ex.: DE, FR)"
        )
    url = (
        f"{_EFIS_BASE}/eco/efis/allocation?"
        + urlencode({"freq": str(freq), "country": country_code})
    )
    page, err = _fetch_text(
        "efis", url, _EFIS_HOSTS, max_bytes=_MAX_FEED_BYTES, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    rows = _parse_html_table_rows(page)
    allocations: list[dict[str, Any]] = []
    for row in rows:
        if len(row) < 2:
            continue
        allocations.append(
            {
                "frequency_mhz": freq,
                "country": country_code,
                "allocation": row[0],
                "application": row[1],
                "notes": row[2] if len(row) > 2 else "",
            }
        )
    if not allocations:
        return _fail(
            "efis",
            "a página do EFIS não trouxe alocações no formato esperado",
        )
    return _success(
        "efis", None, frequency_mhz=freq, country=country_code,
        allocations=allocations, count=len(allocations),
    )


def elint_efis_compare_allocations(
    freq_mhz: float,
    country_a: str,
    country_b: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Compara a alocação de uma faixa entre dois países (EFIS)."""
    freq = _validate_freq_mhz(freq_mhz)
    result_a = elint_efis_allocation_search(freq, country_a, fetcher=fetcher)
    result_b = elint_efis_allocation_search(freq, country_b, fetcher=fetcher)
    if not result_a.get("ok"):
        return result_a
    if not result_b.get("ok"):
        return result_b
    alloc_a = {
        item.get("allocation") for item in result_a.get("allocations", [])
    }
    alloc_b = {
        item.get("allocation") for item in result_b.get("allocations", [])
    }
    return _success(
        "efis",
        None,
        frequency_mhz=freq,
        country_a=country_a.upper(),
        country_b=country_b.upper(),
        allocations_a=result_a.get("allocations", []),
        allocations_b=result_b.get("allocations", []),
        same_allocations=sorted(alloc_a & alloc_b),
        only_a=sorted(alloc_a - alloc_b),
        only_b=sorted(alloc_b - alloc_a),
        identical=alloc_a == alloc_b,
    )


def elint_acma_license_search(
    term: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Licenças de radiocomunicações da Austrália por frequência/licenciado."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    url = (
        f"{_ACMA_BASE}/register_search.search?"
        + urlencode({"search": text})
    )
    page, err = _fetch_text(
        "acma", url, _ACMA_HOSTS, max_bytes=_MAX_FEED_BYTES, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    licenses: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        licenses.append(
            {
                "licensee": row[0],
                "licence_no": row[1],
                "frequency": row[2] if len(row) > 2 else "",
                "service": row[3] if len(row) > 3 else "",
            }
        )
    if not licenses:
        return _fail(
            "acma",
            "a página da ACMA não trouxe licenças no formato esperado",
        )
    return _success(
        "acma", None, term=text, licenses=licenses[:count],
        count=len(licenses[:count]),
    )


def elint_ised_license_search(
    term: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Licenças de espectro do Canadá por frequência/licenciado."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    url = (
        f"{_ISED_BASE}/eic/site/sms-sgs-prod.nsf/eng/search.html?"
        + urlencode({"q": text})
    )
    page, err = _fetch_text(
        "ised", url, _ISED_HOSTS, max_bytes=_MAX_FEED_BYTES, fetcher=fetcher
    )
    if err is not None:
        return err
    assert page is not None
    licenses: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        licenses.append(
            {
                "licensee": row[0],
                "licence_no": row[1],
                "frequency": row[2] if len(row) > 2 else "",
                "service": row[3] if len(row) > 3 else "",
            }
        )
    if not licenses:
        return _fail(
            "ised",
            "a página do ISED não trouxe licenças no formato esperado",
        )
    return _success(
        "ised", None, term=text, licenses=licenses[:count],
        count=len(licenses[:count]),
    )


def elint_bnetza_frequency_plan_lookup(
    freq_mhz: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Uso de uma faixa no plano de frequências alemão (BNetzA)."""
    freq = _validate_freq_mhz(freq_mhz)
    url = (
        f"{_BNETZA_BASE}/DE/Sachgebiete/Telekommunikation/"
        "Unternehmen_Institutionen/Frequenzen/Grundlagen/"
        "Frequenzplan/frequenzplan-node.html"
    )
    page, err = _fetch_text(
        "bnetza", url, _BNETZA_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    rows = _parse_html_table_rows(page)
    for row in rows:
        if len(row) < 2:
            continue
        low = _as_float(row[0].split("-")[0]) if "-" in row[0] else None
        high = _as_float(row[0].split("-")[1]) if "-" in row[0] else None
        if low is not None and high is not None and low <= freq <= high:
            return _success(
                "bnetza", None, found=True, frequency_mhz=freq,
                range_mhz=[low, high], usage=row[1],
                notes=row[2] if len(row) > 2 else "",
            )
    return _fail(
        "bnetza",
        "o plano de frequências da BNetzA não trouxe a faixa no formato esperado",
    )


def elint_traficom_allocation_lookup(
    freq_mhz: float,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Alocação de uma faixa na tabela finlandesa (dados abertos)."""
    freq = _validate_freq_mhz(freq_mhz)
    url = (
        f"{_TRAFICOM_BASE}/en/communications/communications-networks/"
        "frequency-allocation-table"
    )
    page, err = _fetch_text(
        "traficom", url, _TRAFICOM_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    rows = _parse_html_table_rows(page)
    for row in rows:
        if len(row) < 2:
            continue
        low = _as_float(row[0].split("-")[0]) if "-" in row[0] else None
        high = _as_float(row[0].split("-")[1]) if "-" in row[0] else None
        if low is not None and high is not None and low <= freq <= high:
            return _success(
                "traficom", None, found=True, frequency_mhz=freq,
                range_mhz=[low, high], allocation=row[1],
                notes=row[2] if len(row) > 2 else "",
            )
    return _fail(
        "traficom",
        "a tabela da Traficom não trouxe a faixa no formato esperado",
    )


# ---------------------------------------------------------------------------
# Cartoradio e AntennaSearch — estações e torres por área


def elint_cartoradio_stations_near(
    lat: float,
    lon: float,
    radius_km: float = 5.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estações de rádio (celular, radiodifusão, Wi-Fi) perto de um ponto na França."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 100.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    params = {
        "where": (
            f"within_distance(geo_point_2d, "
            f"geom'POINT({longitude} {latitude})', {radius * 1000:.0f}m)"
        ),
        "limit": str(count),
    }
    url = (
        f"{_ANFR_API}/catalog/datasets/cartoradio/records?"
        + urlencode(params)
    )
    data, err = _fetch_json(
        "cartoradio", url, _ANFR_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    stations: list[dict[str, Any]] = []
    results = data.get("results") if isinstance(data, dict) else None
    for item in _as_list(results):
        if not isinstance(item, dict):
            continue
        fields = item.get("fields") or item
        geo = item.get("geometry") or {}
        coords = geo.get("coordinates") or []
        stations.append(
            {
                "station_id": fields.get("id_station") or fields.get("id"),
                "operator": fields.get("operateur") or fields.get("operator"),
                "type": fields.get("type_emetteur") or fields.get("type"),
                "latitude": _as_float(coords[1]) if len(coords) > 1 else None,
                "longitude": _as_float(coords[0]) if len(coords) > 0 else None,
                "address": fields.get("adresse") or fields.get("address"),
                "city": fields.get("commune"),
            }
        )
    return _success(
        "cartoradio", None, stations=stations[:count],
        count=len(stations[:count]), latitude=latitude,
        longitude=longitude, radius_km=radius,
    )


def elint_antennasearch_towers_near(
    lat: float,
    lon: float,
    radius_km: float = 5.0,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Torres/antenas registradas perto de um endereço nos EUA."""
    latitude = _validate_lat(lat)
    longitude = _validate_lon(lon)
    radius = _validate_radius_km(radius_km, 100.0)
    count = _validate_limit(limit, "limit", 1000, 100)
    url = (
        f"{_ANTENNASEARCH_BASE}/sitestart.asp?"
        + urlencode(
            {
                "latitude": str(latitude),
                "longitude": str(longitude),
                "radius": str(radius),
            }
        )
    )
    page, err = _fetch_text(
        "antennasearch", url, _ANTENNASEARCH_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    towers: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        towers.append(
            {
                "owner": row[0],
                "structure": row[1],
                "height": row[2] if len(row) > 2 else "",
                "address": row[3] if len(row) > 3 else "",
            }
        )
    if not towers:
        return _fail(
            "antennasearch",
            "a página do AntennaSearch não trouxe torres no formato esperado",
        )
    return _success(
        "antennasearch", None, towers=towers[:count],
        count=len(towers[:count]), latitude=latitude,
        longitude=longitude, radius_km=radius,
    )


# ---------------------------------------------------------------------------
# SigIDWiki — identificação de sinais


def _sigidwiki_search(
    term: str,
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Busca na API MediaWiki do SigIDWiki; devolve (resultados, erro)."""
    params = {
        "action": "query",
        "list": "search",
        "srsearch": term,
        "srlimit": "20",
        "format": "json",
    }
    data, err = _fetch_json(
        "sigidwiki", f"{_SIGIDWIKI_API}?" + urlencode(params),
        _SIGIDWIKI_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return [], err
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
    return matches, None


def elint_sigidwiki_signal_search(
    term: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca sinal identificado por nome no SigIDWiki."""
    text = _require_text(term, "termo de busca")
    matches, err = _sigidwiki_search(text, fetcher=fetcher)
    if err is not None:
        return err
    return _success(
        "sigidwiki", None, term=text, signals=matches, count=len(matches)
    )


def elint_sigidwiki_signal_by_frequency(
    freq_mhz: float,
    tolerance_mhz: float = 0.01,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sinais conhecidos numa frequência (ou faixa)."""
    freq = _validate_freq_mhz(freq_mhz)
    if isinstance(tolerance_mhz, bool) or not isinstance(
        tolerance_mhz, (int, float)
    ):
        raise ValidationError("tolerance_mhz precisa ser um número")
    tolerance = float(tolerance_mhz)
    if tolerance < 0 or tolerance > 1000:
        raise ValidationError("tolerance_mhz precisa estar entre 0 e 1000")
    matches, err = _sigidwiki_search(f"{freq} MHz", fetcher=fetcher)
    if err is not None:
        return err
    return _success(
        "sigidwiki", None, frequency_mhz=freq, tolerance_mhz=tolerance,
        signals=matches, count=len(matches),
    )


def elint_sigidwiki_unidentified_list(
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Sinais ainda não identificados (p/ investigação)."""
    count = _validate_limit(limit, "limit", 500, 50)
    params = {
        "action": "query",
        "list": "categorymembers",
        "cmtitle": "Category:Unidentified signals",
        "cmlimit": str(count),
        "format": "json",
    }
    data, err = _fetch_json(
        "sigidwiki", f"{_SIGIDWIKI_API}?" + urlencode(params),
        _SIGIDWIKI_HOSTS, fetcher=fetcher,
    )
    if err is not None:
        return err
    members = (
        (data.get("query") or {}).get("categorymembers")
        if isinstance(data, dict) else None
    )
    signals: list[dict[str, Any]] = []
    for item in _as_list(members):
        if not isinstance(item, dict):
            continue
        signals.append(
            {"title": item.get("title"), "page_id": item.get("pageid")}
        )
    return _success(
        "sigidwiki", None, signals=signals[:count],
        count=len(signals[:count]),
    )


# ---------------------------------------------------------------------------
# Offline — bandas, comprimento de onda, alocação UIT e células


_BANDS = [
    (0.003, 0.03, "VLF", "navegação e comunicação submarina"),
    (0.03, 0.3, "LF", "radiodifusão em ondas longas, navegação"),
    (0.3, 3.0, "MF", "radiodifusão AM, marítimo"),
    (3.0, 30.0, "HF", "ondas curtas, radioamador, aeronáutico"),
    (30.0, 300.0, "VHF", "FM, TV, aeronáutico, radioamador"),
    (300.0, 3000.0, "UHF", "TV, celular, satélite, radioamador"),
    (3000.0, 30000.0, "SHF", "satélite, radar, Wi-Fi 5 GHz"),
    (30000.0, 300000.0, "EHF", "satélite, rádio-relé, pesquisa"),
]


def elint_signal_band_classify(freq_mhz: float) -> dict[str, Any]:
    """Classifica frequência em banda (VLF/LF/MF/HF/VHF/UHF/SHF) e serviço típico."""
    freq = _validate_freq_mhz(freq_mhz)
    for low, high, band, service in _BANDS:
        if low <= freq < high or (band == "EHF" and low <= freq <= high):
            return _success(
                "sigidwiki", None, frequency_mhz=freq, band=band,
                typical_service=service, range_mhz=[low, high],
            )
    return _success(
        "sigidwiki", None, frequency_mhz=freq, band=None,
        reason="frequência fora das bandas classificadas",
    )


def elint_frequency_wavelength_convert(freq_mhz: float) -> dict[str, Any]:
    """Converte frequência ↔ comprimento de onda."""
    freq = _validate_freq_mhz(freq_mhz)
    wavelength_m = 299792458.0 / (freq * 1_000_000)
    band = elint_signal_band_classify(freq)
    return _success(
        "sigidwiki",
        None,
        frequency_mhz=freq,
        frequency_hz=freq * 1_000_000,
        wavelength_m=round(wavelength_m, 4),
        wavelength_cm=round(wavelength_m * 100, 2),
        band=band.get("band"),
    )


_ITU_ALLOCATIONS = [
    (0.009, 0.014, "Radionavegação", "todas as regiões"),
    (0.014, 0.01995, "Fixo / móvel marítimo", "todas as regiões"),
    (0.02, 0.07, "Fixo / móvel", "todas as regiões"),
    (0.07, 0.09, "Radionavegação", "todas as regiões"),
    (0.09, 0.11, "Radionavegação", "todas as regiões"),
    (0.11, 0.13, "Fixo / móvel marítimo", "todas as regiões"),
    (0.13, 0.1357, "Fixo / móvel marítimo", "todas as regiões"),
    (0.1357, 0.1378, "Amador", "todas as regiões"),
    (0.1378, 0.16, "Fixo / móvel marítimo", "todas as regiões"),
    (0.16, 0.19, "Fixo", "todas as regiões"),
    (0.19, 0.2, "Auxílios à navegação aeronáutica", "todas as regiões"),
    (0.2, 0.285, "Móvel aeronáutico", "todas as regiões"),
    (0.285, 0.315, "Radionavegação marítima", "todas as regiões"),
    (0.315, 0.325, "Radionavegação aeronáutica", "todas as regiões"),
    (0.325, 0.405, "Móvel aeronáutico", "todas as regiões"),
    (0.405, 0.415, "Radionavegação", "todas as regiões"),
    (0.415, 0.435, "Móvel marítimo", "todas as regiões"),
    (0.435, 0.472, "Fixo / móvel", "todas as regiões"),
    (0.472, 0.479, "Amador", "todas as regiões"),
    (0.479, 0.495, "Fixo / móvel", "todas as regiões"),
    (0.495, 0.505, "Móvel marítimo (socorro)", "todas as regiões"),
    (0.505, 0.5265, "Móvel marítimo", "todas as regiões"),
    (0.5265, 1.6065, "Radiodifusão (OM)", "todas as regiões"),
    (1.6065, 1.8, "Fixo / móvel", "todas as regiões"),
    (1.8, 2.0, "Amador", "todas as regiões"),
    (2.0, 2.065, "Fixo / móvel", "todas as regiões"),
    (2.065, 2.107, "Fixo / móvel marítimo", "todas as regiões"),
    (2.107, 2.17, "Fixo / móvel", "todas as regiões"),
    (2.17, 2.194, "Móvel marítimo", "todas as regiões"),
    (2.194, 2.3, "Fixo / móvel", "todas as regiões"),
    (2.3, 2.498, "Fixo / móvel / radiodifusão", "todas as regiões"),
    (2.498, 2.501, "Padrão de frequência e tempo", "todas as regiões"),
    (2.501, 2.505, "Padrão de frequência e tempo", "todas as regiões"),
    (2.505, 2.85, "Fixo / móvel", "todas as regiões"),
    (2.85, 3.025, "Móvel aeronáutico", "todas as regiões"),
    (3.025, 3.155, "Fixo / móvel", "todas as regiões"),
    (3.155, 3.2, "Fixo / móvel", "todas as regiões"),
    (3.2, 3.23, "Fixo / móvel", "todas as regiões"),
    (3.23, 3.4, "Fixo / móvel", "todas as regiões"),
    (3.4, 3.5, "Móvel aeronáutico", "todas as regiões"),
    (3.5, 4.0, "Amador", "todas as regiões"),
    (4.0, 4.063, "Fixo / móvel", "todas as regiões"),
    (4.063, 4.438, "Móvel marítimo", "todas as regiões"),
    (4.438, 4.488, "Fixo / móvel", "todas as regiões"),
    (4.488, 4.5, "Fixo / móvel", "todas as regiões"),
    (4.5, 4.65, "Fixo / móvel", "todas as regiões"),
    (4.65, 4.7, "Móvel aeronáutico", "todas as regiões"),
    (4.7, 4.75, "Móvel aeronáutico", "todas as regiões"),
    (4.75, 4.995, "Fixo / móvel", "todas as regiões"),
    (4.995, 5.003, "Padrão de frequência e tempo", "todas as regiões"),
    (5.003, 5.005, "Padrão de frequência e tempo", "todas as regiões"),
    (5.005, 5.06, "Fixo", "todas as regiões"),
    (5.06, 5.45, "Fixo", "todas as regiões"),
    (5.45, 5.48, "Móvel aeronáutico", "todas as regiões"),
    (5.48, 5.68, "Móvel aeronáutico", "todas as regiões"),
    (5.68, 5.73, "Móvel aeronáutico", "todas as regiões"),
    (5.73, 5.95, "Fixo", "todas as regiões"),
    (5.95, 6.2, "Radiodifusão", "todas as regiões"),
    (6.2, 6.525, "Móvel marítimo", "todas as regiões"),
    (6.525, 6.685, "Móvel aeronáutico", "todas as regiões"),
    (6.685, 7.0, "Fixo / móvel", "todas as regiões"),
    (7.0, 7.1, "Amador", "todas as regiões"),
    (7.1, 7.3, "Amador / radiodifusão", "Região 1: radiodifusão; Regiões 2/3: amador"),
    (7.3, 7.4, "Radiodifusão", "todas as regiões"),
    (7.4, 7.45, "Fixo / móvel", "todas as regiões"),
    (7.45, 8.1, "Fixo / móvel", "todas as regiões"),
    (8.1, 8.195, "Fixo / móvel marítimo", "todas as regiões"),
    (8.195, 8.815, "Móvel marítimo", "todas as regiões"),
    (8.815, 8.965, "Móvel aeronáutico", "todas as regiões"),
    (8.965, 9.04, "Móvel aeronáutico", "todas as regiões"),
    (9.04, 9.4, "Fixo", "todas as regiões"),
    (9.4, 9.5, "Radiodifusão", "todas as regiões"),
    (9.5, 9.9, "Radiodifusão", "todas as regiões"),
    (9.9, 10.005, "Fixo", "todas as regiões"),
    (10.005, 10.1, "Móvel aeronáutico", "todas as regiões"),
    (10.1, 10.15, "Amador", "todas as regiões"),
    (10.15, 11.175, "Fixo", "todas as regiões"),
    (11.175, 11.275, "Móvel aeronáutico", "todas as regiões"),
    (11.275, 11.4, "Móvel aeronáutico", "todas as regiões"),
    (11.4, 11.6, "Fixo", "todas as regiões"),
    (11.6, 12.1, "Radiodifusão", "todas as regiões"),
    (12.1, 12.23, "Fixo", "todas as regiões"),
    (12.23, 13.2, "Móvel marítimo", "todas as regiões"),
    (13.2, 13.26, "Móvel aeronáutico", "todas as regiões"),
    (13.26, 13.41, "Móvel aeronáutico", "todas as regiões"),
    (13.41, 13.57, "Fixo", "todas as regiões"),
    (13.57, 13.87, "Radiodifusão", "todas as regiões"),
    (13.87, 14.0, "Fixo", "todas as regiões"),
    (14.0, 14.35, "Amador", "todas as regiões"),
    (14.35, 14.99, "Fixo", "todas as regiões"),
    (14.99, 15.005, "Padrão de frequência e tempo", "todas as regiões"),
    (15.005, 15.01, "Padrão de frequência e tempo", "todas as regiões"),
    (15.01, 15.1, "Radiodifusão", "todas as regiões"),
    (15.1, 15.6, "Radiodifusão", "todas as regiões"),
    (15.6, 15.8, "Radiodifusão", "todas as regiões"),
    (15.8, 16.36, "Fixo", "todas as regiões"),
    (16.36, 17.41, "Móvel marítimo", "todas as regiões"),
    (17.41, 17.48, "Fixo", "todas as regiões"),
    (17.48, 17.9, "Radiodifusão", "todas as regiões"),
    (17.9, 18.03, "Fixo", "todas as regiões"),
    (18.03, 18.068, "Fixo", "todas as regiões"),
    (18.068, 18.168, "Amador", "todas as regiões"),
    (18.168, 18.78, "Fixo", "todas as regiões"),
    (18.78, 18.9, "Móvel marítimo", "todas as regiões"),
    (18.9, 19.02, "Radiodifusão", "todas as regiões"),
    (19.02, 19.68, "Fixo", "todas as regiões"),
    (19.68, 19.8, "Móvel marítimo", "todas as regiões"),
    (19.8, 21.0, "Fixo", "todas as regiões"),
    (21.0, 21.45, "Amador", "todas as regiões"),
    (21.45, 21.85, "Radiodifusão", "todas as regiões"),
    (21.85, 22.0, "Fixo", "todas as regiões"),
    (22.0, 22.855, "Móvel marítimo", "todas as regiões"),
    (22.855, 23.0, "Fixo", "todas as regiões"),
    (23.0, 23.2, "Fixo / móvel", "todas as regiões"),
    (23.2, 23.35, "Fixo / móvel", "todas as regiões"),
    (23.35, 24.89, "Fixo / móvel", "todas as regiões"),
    (24.89, 24.99, "Amador", "todas as regiões"),
    (24.99, 25.005, "Padrão de frequência e tempo", "todas as regiões"),
    (25.005, 25.01, "Padrão de frequência e tempo", "todas as regiões"),
    (25.01, 25.07, "Radiodifusão", "todas as regiões"),
    (25.07, 25.21, "Móvel marítimo", "todas as regiões"),
    (25.21, 25.33, "Fixo / móvel", "todas as regiões"),
    (25.33, 25.55, "Fixo / móvel", "todas as regiões"),
    (25.55, 25.67, "Radioastronomia", "todas as regiões"),
    (25.67, 26.1, "Radiodifusão", "todas as regiões"),
    (26.1, 26.175, "Móvel marítimo", "todas as regiões"),
    (26.175, 26.2, "Fixo / móvel", "todas as regiões"),
    (26.2, 26.35, "Fixo / móvel", "todas as regiões"),
    (26.35, 27.5, "Fixo / móvel", "todas as regiões"),
    (27.5, 28.0, "Meteorologia", "todas as regiões"),
    (28.0, 29.7, "Amador", "todas as regiões"),
    (29.7, 30.005, "Fixo / móvel", "todas as regiões"),
    (30.005, 30.0, "Fixo / móvel", "todas as regiões"),
    (30.0, 47.0, "Fixo / móvel", "todas as regiões"),
    (47.0, 68.0, "Radiodifusão", "Região 1; nas demais: fixo/móvel"),
    (68.0, 74.8, "Fixo / móvel", "todas as regiões"),
    (74.8, 75.2, "Móvel aeronáutico", "todas as regiões"),
    (75.2, 87.5, "Fixo / móvel", "todas as regiões"),
    (87.5, 108.0, "Radiodifusão (FM)", "todas as regiões"),
    (108.0, 117.975, "Radionavegação aeronáutica", "todas as regiões"),
    (117.975, 137.0, "Móvel aeronáutico", "todas as regiões"),
    (137.0, 138.0, "Móvel por satélite", "todas as regiões"),
    (138.0, 144.0, "Fixo / móvel", "todas as regiões"),
    (144.0, 146.0, "Amador", "todas as regiões"),
    (146.0, 148.0, "Amador / fixo / móvel", "todas as regiões"),
    (148.0, 150.05, "Fixo / móvel", "todas as regiões"),
    (150.05, 154.0, "Fixo / móvel", "todas as regiões"),
    (154.0, 156.4875, "Fixo / móvel", "todas as regiões"),
    (156.4875, 156.5625, "Móvel marítimo (DSC — socorro)", "todas as regiões"),
    (156.5625, 156.7625, "Fixo / móvel", "todas as regiões"),
    (156.7625, 156.8375, "Móvel marítimo (socorro)", "todas as regiões"),
    (156.8375, 161.9625, "Fixo / móvel marítimo", "todas as regiões"),
    (161.9625, 162.0375, "Móvel marítimo (AIS)", "todas as regiões"),
    (162.0375, 174.0, "Fixo / móvel", "todas as regiões"),
    (174.0, 230.0, "Radiodifusão (TV/DAB)", "todas as regiões"),
    (230.0, 235.0, "Fixo / móvel", "todas as regiões"),
    (235.0, 267.0, "Fixo / móvel", "todas as regiões"),
    (267.0, 272.0, "Operações espaciais", "todas as regiões"),
    (272.0, 273.0, "Operações espaciais", "todas as regiões"),
    (273.0, 322.0, "Fixo / móvel", "todas as regiões"),
    (322.0, 328.6, "Fixo / móvel", "todas as regiões"),
    (328.6, 335.4, "Radionavegação aeronáutica", "todas as regiões"),
    (335.4, 387.0, "Fixo / móvel", "todas as regiões"),
    (387.0, 390.0, "Fixo / móvel", "todas as regiões"),
    (390.0, 399.9, "Fixo / móvel", "todas as regiões"),
    (399.9, 400.05, "Móvel por satélite", "todas as regiões"),
    (400.05, 400.15, "Padrão de frequência e tempo por satélite", "todas as regiões"),
    (400.15, 401.0, "Meteorologia por satélite", "todas as regiões"),
    (401.0, 402.0, "Operações espaciais", "todas as regiões"),
    (402.0, 403.0, "Meteorologia por satélite", "todas as regiões"),
    (403.0, 406.0, "Meteorologia por satélite", "todas as regiões"),
    (406.0, 406.1, "Móvel por satélite (socorro — EPIRB)", "todas as regiões"),
    (406.1, 410.0, "Fixo / móvel", "todas as regiões"),
    (410.0, 420.0, "Fixo / móvel", "todas as regiões"),
    (420.0, 430.0, "Fixo / móvel", "todas as regiões"),
    (430.0, 440.0, "Amador", "todas as regiões"),
    (440.0, 450.0, "Fixo / móvel", "todas as regiões"),
    (450.0, 470.0, "Fixo / móvel", "todas as regiões"),
    (470.0, 694.0, "Radiodifusão (TV UHF)", "todas as regiões"),
    (694.0, 790.0, "Móvel (700 MHz)", "todas as regiões"),
    (790.0, 862.0, "Móvel (800 MHz)", "todas as regiões"),
    (862.0, 890.0, "Fixo / móvel", "todas as regiões"),
    (890.0, 942.0, "Móvel (900 MHz)", "todas as regiões"),
    (942.0, 960.0, "Móvel (900 MHz)", "todas as regiões"),
    (960.0, 1164.0, "Radionavegação aeronáutica", "todas as regiões"),
    (1164.0, 1215.0, "Radionavegação por satélite (GNSS)", "todas as regiões"),
    (1215.0, 1240.0, "Radionavegação por satélite (GNSS)", "todas as regiões"),
    (1240.0, 1300.0, "Radionavegação por satélite (GNSS) / amador", "todas as regiões"),
    (1300.0, 1350.0, "Radiolocalização", "todas as regiões"),
    (1350.0, 1400.0, "Radiolocalização", "todas as regiões"),
    (1400.0, 1427.0, "Exploração da Terra por satélite (passiva)", "todas as regiões"),
    (1427.0, 1429.0, "Operações espaciais", "todas as regiões"),
    (1429.0, 1452.0, "Fixo / móvel", "todas as regiões"),
    (1452.0, 1492.0, "Radiodifusão por satélite", "todas as regiões"),
    (1492.0, 1518.0, "Fixo / móvel", "todas as regiões"),
    (1518.0, 1525.0, "Fixo / móvel", "todas as regiões"),
    (1525.0, 1530.0, "Operações espaciais", "todas as regiões"),
    (1530.0, 1535.0, "Operações espaciais", "todas as regiões"),
    (1535.0, 1559.0, "Móvel marítimo por satélite", "todas as regiões"),
    (1559.0, 1610.0, "Radionavegação por satélite (GNSS)", "todas as regiões"),
    (1610.0, 1610.6, "Móvel aeronáutico por satélite", "todas as regiões"),
    (1610.6, 1613.8, "Radioastronomia", "todas as regiões"),
    (1613.8, 1626.5, "Móvel por satélite", "todas as regiões"),
    (1626.5, 1660.5, "Móvel por satélite", "todas as regiões"),
    (1660.5, 1668.0, "Radioastronomia", "todas as regiões"),
    (1668.0, 1670.0, "Meteorologia", "todas as regiões"),
    (1670.0, 1675.0, "Meteorologia por satélite", "todas as regiões"),
    (1675.0, 1710.0, "Fixo / móvel", "todas as regiões"),
    (1710.0, 1930.0, "Fixo / móvel", "todas as regiões"),
    (1930.0, 1970.0, "Fixo / móvel", "todas as regiões"),
    (1970.0, 1980.0, "Fixo / móvel", "todas as regiões"),
    (1980.0, 2010.0, "Fixo / móvel", "todas as regiões"),
    (2010.0, 2025.0, "Fixo / móvel", "todas as regiões"),
    (2025.0, 2110.0, "Operações espaciais", "todas as regiões"),
    (2110.0, 2120.0, "Fixo / móvel", "todas as regiões"),
    (2120.0, 2160.0, "Fixo / móvel", "todas as regiões"),
    (2160.0, 2170.0, "Fixo / móvel", "todas as regiões"),
    (2170.0, 2200.0, "Fixo / móvel", "todas as regiões"),
    (2200.0, 2290.0, "Operações espaciais", "todas as regiões"),
    (2290.0, 2300.0, "Fixo / móvel", "todas as regiões"),
    (2300.0, 2450.0, "Fixo / móvel / amador por satélite", "todas as regiões"),
    (2450.0, 2483.5, "Fixo / móvel / ISM", "todas as regiões"),
    (2483.5, 2500.0, "Fixo / móvel / móvel por satélite", "todas as regiões"),
    (2500.0, 2520.0, "Fixo / móvel por satélite", "todas as regiões"),
    (2520.0, 2655.0, "Fixo / móvel", "todas as regiões"),
    (2655.0, 2690.0, "Fixo / móvel por satélite", "todas as regiões"),
    (2690.0, 2700.0, "Exploração da Terra por satélite (passiva)", "todas as regiões"),
    (2700.0, 2900.0, "Radionavegação aeronáutica", "todas as regiões"),
    (2900.0, 3100.0, "Radiolocalização / radionavegação", "todas as regiões"),
    (3100.0, 3300.0, "Radiolocalização", "todas as regiões"),
    (3300.0, 3400.0, "Radiolocalização", "todas as regiões"),
    (3400.0, 3600.0, "Fixo / móvel", "todas as regiões"),
    (3600.0, 4200.0, "Fixo / móvel por satélite", "todas as regiões"),
    (4200.0, 4400.0, "Móvel aeronáutico", "todas as regiões"),
    (4400.0, 4500.0, "Fixo / móvel", "todas as regiões"),
    (4500.0, 4800.0, "Fixo / móvel por satélite", "todas as regiões"),
    (4800.0, 4990.0, "Fixo / móvel", "todas as regiões"),
    (4990.0, 5000.0, "Radioastronomia", "todas as regiões"),
    (5000.0, 5150.0, "Móvel aeronáutico", "todas as regiões"),
    (5150.0, 5250.0, "Fixo por satélite / móvel (Wi-Fi)", "todas as regiões"),
    (5250.0, 5350.0, "Exploração da Terra por satélite", "todas as regiões"),
    (5350.0, 5470.0, "Exploração da Terra por satélite", "todas as regiões"),
    (5470.0, 5570.0, "Radionavegação marítima", "todas as regiões"),
    (5570.0, 5650.0, "Móvel marítimo", "todas as regiões"),
    (5650.0, 5725.0, "Radiolocalização", "todas as regiões"),
    (5725.0, 5830.0, "Fixo por satélite / amador", "todas as regiões"),
    (5830.0, 5850.0, "Fixo por satélite / amador por satélite", "todas as regiões"),
    (5850.0, 5925.0, "Fixo / móvel", "todas as regiões"),
    (5925.0, 6700.0, "Fixo / móvel / Wi-Fi 6 GHz", "todas as regiões"),
    (6700.0, 7075.0, "Fixo / móvel por satélite", "todas as regiões"),
    (7075.0, 7145.0, "Fixo / móvel", "todas as regiões"),
    (7145.0, 7235.0, "Fixo / móvel", "todas as regiões"),
    (7235.0, 7250.0, "Fixo", "todas as regiões"),
    (7250.0, 7300.0, "Fixo por satélite", "todas as regiões"),
    (7300.0, 7450.0, "Fixo / móvel por satélite", "todas as regiões"),
    (7450.0, 7550.0, "Fixo / móvel por satélite", "todas as regiões"),
    (7550.0, 7750.0, "Fixo / móvel por satélite", "todas as regiões"),
    (7750.0, 7900.0, "Fixo", "todas as regiões"),
    (7900.0, 8025.0, "Fixo / móvel por satélite", "todas as regiões"),
    (8025.0, 8175.0, "Exploração da Terra por satélite", "todas as regiões"),
    (8175.0, 8215.0, "Exploração da Terra por satélite", "todas as regiões"),
    (8215.0, 8400.0, "Exploração da Terra por satélite", "todas as regiões"),
    (8400.0, 8500.0, "Fixo", "todas as regiões"),
    (8500.0, 8550.0, "Radiolocalização", "todas as regiões"),
    (8550.0, 8650.0, "Exploração da Terra por satélite", "todas as regiões"),
    (8650.0, 8750.0, "Radiolocalização", "todas as regiões"),
    (8750.0, 8850.0, "Fixo por satélite", "todas as regiões"),
    (8850.0, 9000.0, "Radiolocalização", "todas as regiões"),
    (9000.0, 9200.0, "Radionavegação aeronáutica", "todas as regiões"),
    (9200.0, 9300.0, "Radiolocalização / marítimo", "todas as regiões"),
    (9300.0, 9500.0, "Radiolocalização", "todas as regiões"),
    (9500.0, 9800.0, "Exploração da Terra por satélite", "todas as regiões"),
    (9800.0, 9900.0, "Fixo", "todas as regiões"),
    (9900.0, 10000.0, "Fixo por satélite", "todas as regiões"),
    (10000.0, 10400.0, "Fixo / móvel", "todas as regiões"),
    (10400.0, 10500.0, "Amador por satélite", "todas as regiões"),
    (10500.0, 10550.0, "Fixo / móvel", "todas as regiões"),
    (10550.0, 10600.0, "Fixo", "todas as regiões"),
    (10600.0, 10700.0, "Exploração da Terra por satélite", "todas as regiões"),
    (10700.0, 10950.0, "Fixo / móvel por satélite", "todas as regiões"),
    (10950.0, 11200.0, "Fixo / móvel por satélite", "todas as regiões"),
    (11200.0, 11450.0, "Fixo", "todas as regiões"),
    (11450.0, 11700.0, "Fixo / móvel por satélite", "todas as regiões"),
    (11700.0, 12250.0, "Radiodifusão por satélite", "todas as regiões"),
    (12250.0, 12750.0, "Fixo por satélite", "todas as regiões"),
    (12750.0, 13000.0, "Fixo", "todas as regiões"),
    (13000.0, 13400.0, "Radiolocalização", "todas as regiões"),
    (13400.0, 13500.0, "Exploração da Terra por satélite", "todas as regiões"),
    (13500.0, 13700.0, "Exploração da Terra por satélite", "todas as regiões"),
    (13700.0, 13750.0, "Exploração da Terra por satélite", "todas as regiões"),
    (13750.0, 14000.0, "Fixo por satélite", "todas as regiões"),
    (14000.0, 14250.0, "Fixo por satélite", "todas as regiões"),
    (14250.0, 14470.0, "Fixo / móvel por satélite", "todas as regiões"),
    (14470.0, 14500.0, "Fixo / móvel por satélite", "todas as regiões"),
    (14500.0, 14800.0, "Fixo por satélite", "todas as regiões"),
    (14800.0, 15350.0, "Fixo", "todas as regiões"),
    (15350.0, 15400.0, "Fixo por satélite", "todas as regiões"),
    (15400.0, 15500.0, "Exploração da Terra por satélite", "todas as regiões"),
    (15500.0, 15800.0, "Fixo", "todas as regiões"),
    (15800.0, 16400.0, "Fixo", "todas as regiões"),
    (16400.0, 17300.0, "Fixo por satélite", "todas as regiões"),
    (17300.0, 17700.0, "Fixo por satélite", "todas as regiões"),
    (17700.0, 18400.0, "Fixo", "todas as regiões"),
    (18400.0, 19000.0, "Fixo", "todas as regiões"),
    (19000.0, 19400.0, "Fixo", "todas as regiões"),
    (19400.0, 19700.0, "Fixo por satélite", "todas as regiões"),
    (19700.0, 20600.0, "Fixo / móvel por satélite", "todas as regiões"),
    (20600.0, 21200.0, "Fixo", "todas as regiões"),
    (21200.0, 21800.0, "Fixo", "todas as regiões"),
    (21800.0, 22000.0, "Fixo por satélite", "todas as regiões"),
    (22000.0, 22600.0, "Fixo / móvel por satélite", "todas as regiões"),
    (22600.0, 23150.0, "Fixo", "todas as regiões"),
    (23150.0, 23500.0, "Fixo / móvel por satélite", "todas as regiões"),
    (23500.0, 23900.0, "Fixo", "todas as regiões"),
    (23900.0, 24500.0, "Amador por satélite", "todas as regiões"),
    (24500.0, 24800.0, "Fixo", "todas as regiões"),
    (24800.0, 25000.0, "Fixo", "todas as regiões"),
    (25000.0, 25200.0, "Fixo / móvel", "todas as regiões"),
    (25200.0, 25500.0, "Fixo", "todas as regiões"),
    (25500.0, 26500.0, "Fixo / móvel", "todas as regiões"),
    (26500.0, 27500.0, "Radiodifusão por satélite", "todas as regiões"),
    (27500.0, 30000.0, "Fixo / móvel por satélite", "todas as regiões"),
]


def elint_frequency_band_allocate(freq_mhz: float, itu_region: str = "2") -> dict[str, Any]:
    """Destinação UIT de uma frequência por região (tabela de alocação).

    Consulta local, sem rede: tabela curada do Regulamento de
    Radiocomunicações da UIT (artigo 5). A região 2 cobre as Américas.
    """
    freq = _validate_freq_mhz(freq_mhz)
    region = _require_text(itu_region, "região UIT")
    if region not in ("1", "2", "3"):
        raise ValidationError("região UIT precisa ser '1', '2' ou '3'")
    for low, high, service, notes in _ITU_ALLOCATIONS:
        if low <= freq < high or (low <= freq <= high and high == 30000.0):
            return _success(
                "sigidwiki", None, found=True, frequency_mhz=freq,
                itu_region=region, service=service, notes=notes,
                range_mhz=[low, high],
            )
    return _success(
        "sigidwiki", None, found=False, frequency_mhz=freq, itu_region=region,
        reason="frequência fora da tabela curada de alocação UIT",
    )


_MCC_MNC_OPERATORS = {
    ("724", "02"): ("Brasil", "TIM"),
    ("724", "03"): ("Brasil", "TIM"),
    ("724", "04"): ("Brasil", "TIM"),
    ("724", "05"): ("Brasil", "Claro"),
    ("724", "06"): ("Brasil", "Vivo"),
    ("724", "07"): ("Brasil", "Vivo"),
    ("724", "10"): ("Brasil", "Vivo"),
    ("724", "11"): ("Brasil", "Vivo"),
    ("724", "15"): ("Brasil", "Sercomtel"),
    ("724", "16"): ("Brasil", "Oi"),
    ("724", "17"): ("Brasil", "Surf Telecom"),
    ("724", "18"): ("Brasil", "Datora"),
    ("724", "19"): ("Brasil", "Claro"),
    ("724", "23"): ("Brasil", "Vivo"),
    ("724", "24"): ("Brasil", "Oi"),
    ("724", "31"): ("Brasil", "Oi"),
    ("724", "32"): ("Brasil", "Algar Telecom"),
    ("724", "33"): ("Brasil", "CTBC/Algar"),
    ("724", "34"): ("Brasil", "Algar Telecom"),
    ("724", "37"): ("Brasil", "Unicel/Aeiou"),
    ("724", "39"): ("Brasil", "Nextel"),
    ("724", "54"): ("Brasil", "Claro"),
    ("724", "99"): ("Brasil", "Vivo"),
    ("310", "410"): ("Estados Unidos", "AT&T"),
    ("310", "260"): ("Estados Unidos", "T-Mobile"),
    ("310", "120"): ("Estados Unidos", "Sprint (T-Mobile)"),
    ("311", "480"): ("Estados Unidos", "Verizon"),
    ("311", "490"): ("Estados Unidos", "T-Mobile"),
    ("310", "030"): ("Estados Unidos", "AT&T"),
    ("310", "170"): ("Estados Unidos", "AT&T"),
    ("310", "280"): ("Estados Unidos", "AT&T"),
    ("310", "380"): ("Estados Unidos", "AT&T"),
    ("311", "580"): ("Estados Unidos", "U.S. Cellular"),
    ("311", "270"): ("Estados Unidos", "Verizon"),
    ("208", "01"): ("França", "Orange"),
    ("208", "10"): ("França", "SFR"),
    ("208", "20"): ("França", "Bouygues Telecom"),
    ("208", "15"): ("França", "Free Mobile"),
    ("262", "01"): ("Alemanha", "Telekom"),
    ("262", "02"): ("Alemanha", "Vodafone"),
    ("262", "03"): ("Alemanha", "O2/Telefónica"),
    ("262", "07"): ("Alemanha", "O2/Telefónica"),
    ("234", "10"): ("Reino Unido", "O2"),
    ("234", "15"): ("Reino Unido", "Vodafone"),
    ("234", "30"): ("Reino Unido", "EE"),
    ("234", "33"): ("Reino Unido", "Orange/EE"),
    ("214", "01"): ("Espanha", "Vodafone"),
    ("214", "03"): ("Espanha", "Orange"),
    ("214", "07"): ("Espanha", "Movistar"),
    ("222", "01"): ("Itália", "TIM"),
    ("222", "10"): ("Itália", "Vodafone"),
    ("222", "88"): ("Itália", "Wind Tre"),
    ("222", "99"): ("Itália", "Iliad"),
    ("204", "04"): ("Países Baixos", "Vodafone"),
    ("204", "08"): ("Países Baixos", "KPN"),
    ("204", "16"): ("Países Baixos", "T-Mobile"),
    ("206", "01"): ("Bélgica", "Proximus"),
    ("206", "10"): ("Bélgica", "Orange"),
    ("206", "20"): ("Bélgica", "Telenet/Base"),
    ("228", "01"): ("Suíça", "Swisscom"),
    ("228", "02"): ("Suíça", "Sunrise"),
    ("228", "03"): ("Suíça", "Salt"),
    ("240", "01"): ("Suécia", "Telia"),
    ("240", "02"): ("Suécia", "Hi3G"),
    ("240", "07"): ("Suécia", "Telenor"),
    ("242", "01"): ("Noruega", "Telenor"),
    ("242", "02"): ("Noruega", "Telia"),
    ("244", "05"): ("Finlândia", "Elisa"),
    ("244", "91"): ("Finlândia", "DNA"),
    ("244", "12"): ("Finlândia", "Telia"),
    ("440", "10"): ("Japão", "NTT Docomo"),
    ("440", "20"): ("Japão", "SoftBank"),
    ("440", "50"): ("Japão", "KDDI (au)"),
    ("450", "05"): ("Coreia do Sul", "SK Telecom"),
    ("450", "08"): ("Coreia do Sul", "KT"),
    ("460", "00"): ("China", "China Mobile"),
    ("460", "01"): ("China", "China Unicom"),
    ("460", "03"): ("China", "China Telecom"),
    ("505", "01"): ("Austrália", "Telstra"),
    ("505", "02"): ("Austrália", "Optus"),
    ("505", "03"): ("Austrália", "Vodafone"),
    ("302", "220"): ("Canadá", "TELUS"),
    ("302", "720"): ("Canadá", "Rogers"),
    ("302", "610"): ("Canadá", "Bell"),
    ("334", "020"): ("México", "Telcel"),
    ("334", "030"): ("México", "Movistar"),
    ("730", "01"): ("Chile", "Entel"),
    ("730", "02"): ("Chile", "Movistar"),
    ("722", "310"): ("Argentina", "Movistar"),
    ("722", "340"): ("Argentina", "Claro"),
    ("732", "101"): ("Colômbia", "Claro"),
    ("732", "102"): ("Colômbia", "Movistar"),
    ("716", "06"): ("Peru", "Movistar"),
    ("716", "10"): ("Peru", "Claro"),
    ("724", "00"): ("Brasil", "Nextel (legado)"),
    ("250", "01"): ("Rússia", "MTS"),
    ("250", "02"): ("Rússia", "MegaFon"),
    ("255", "01"): ("Ucrânia", "Vodafone"),
    ("255", "03"): ("Ucrânia", "Kyivstar"),
    ("260", "01"): ("Polônia", "Plus/Polkomtel"),
    ("260", "02"): ("Polônia", "T-Mobile"),
    ("260", "03"): ("Polônia", "Orange"),
    ("262", "04"): ("Alemanha", "Vodafone"),
    ("268", "01"): ("Portugal", "Vodafone"),
    ("268", "03"): ("Portugal", "NOS"),
    ("268", "06"): ("Portugal", "MEO"),
}


def elint_mcc_mnc_lookup(mcc: str, mnc: str) -> dict[str, Any]:
    """Operadora por MCC/MNC (tabela curada)."""
    mcc_code = _validate_mcc(mcc)
    mnc_code = _validate_mnc(mnc)
    entry = _MCC_MNC_OPERATORS.get((mcc_code, mnc_code))
    if entry is None:
        return _success(
            "sigidwiki", None, found=False, mcc=mcc_code, mnc=mnc_code,
            reason="MCC/MNC fora da tabela curada",
        )
    return _success(
        "sigidwiki", None, found=True, mcc=mcc_code, mnc=mnc_code,
        country=entry[0], operator=entry[1],
    )


def elint_cell_id_decode(
    mcc: str, mnc: str, lac: int, cid: int
) -> dict[str, Any]:
    """Decodifica identificadores de célula (MCC/MNC/LAC/CID → país/operadora)."""
    mcc_code = _validate_mcc(mcc)
    mnc_code = _validate_mnc(mnc)
    if isinstance(lac, bool) or not isinstance(lac, int) or lac < 0 or lac > 65535:
        raise ValidationError("LAC precisa ser um inteiro de 0 a 65535")
    if isinstance(cid, bool) or not isinstance(cid, int) or cid < 0 or cid > 268435455:
        raise ValidationError("CID precisa ser um inteiro de 0 a 268435455")
    lookup = elint_mcc_mnc_lookup(mcc_code, mnc_code)
    technology = None
    if cid <= 65535:
        technology = "GSM (2G)"
    elif cid <= 268435455 and lac < 65536:
        technology = "UMTS (3G) ou LTE (4G)"
    return _success(
        "sigidwiki",
        None,
        mcc=mcc_code,
        mnc=mnc_code,
        lac=lac,
        cid=cid,
        country=lookup.get("country"),
        operator=lookup.get("operator"),
        operator_known=bool(lookup.get("found")),
        technology_hint=technology,
        cell_global_id=f"{mcc_code}-{mnc_code}-{lac}-{cid}",
    )


# ---------------------------------------------------------------------------
# RadioReference, beaconDB, CellMapper, radiocells.org


def elint_radioreference_frequency_search(
    term: str,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Frequências catalogadas por local/serviço (web)."""
    text = _require_text(term, "termo de busca")
    count = _validate_limit(limit, "limit", 500, 50)
    url = (
        f"{_RADIOREFERENCE_BASE}/db/search?"
        + urlencode({"query": text})
    )
    page, err = _fetch_text(
        "radioreference", url, _RADIOREFERENCE_HOSTS,
        max_bytes=_MAX_FEED_BYTES, fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    entries: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(page):
        if len(row) < 2:
            continue
        entries.append(
            {
                "frequency": row[0],
                "description": row[1],
                "service": row[2] if len(row) > 2 else "",
                "location": row[3] if len(row) > 3 else "",
            }
        )
    if not entries:
        return _fail(
            "radioreference",
            "a página do RadioReference não trouxe frequências no formato esperado",
        )
    return _success(
        "radioreference", None, term=text, entries=entries[:count],
        count=len(entries[:count]),
    )


_BSSID_RE = re.compile(
    r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"
)


def elint_beacondb_network_search(
    bssid: str | None = None,
    mcc: str | None = None,
    mnc: str | None = None,
    lac: int | None = None,
    cid: int | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Redes Wi-Fi/celular por BSSID/célula na base aberta beaconDB."""
    if bssid is None and (mcc is None or mnc is None or lac is None or cid is None):
        raise ValidationError(
            "informe bssid ou a célula completa (mcc, mnc, lac, cid)"
        )
    body: dict[str, Any] = {"considerIp": False}
    if bssid is not None:
        mac = _require_text(bssid, "BSSID").replace("-", ":").lower()
        if not _BSSID_RE.match(mac):
            raise ValidationError(f"BSSID inválido: {bssid!r}")
        body["wifiAccessPoints"] = [{"macAddress": mac}]
    if mcc is not None:
        mcc_code = _validate_mcc(mcc)
        mnc_code = _validate_mnc(mnc)
        if lac is None or cid is None:
            raise ValidationError("para célula, informe lac e cid")
        if isinstance(lac, bool) or not isinstance(lac, int) or lac < 0:
            raise ValidationError("LAC precisa ser um inteiro não negativo")
        if isinstance(cid, bool) or not isinstance(cid, int) or cid < 0:
            raise ValidationError("CID precisa ser um inteiro não negativo")
        body["cellTowers"] = [
            {
                "mobileCountryCode": int(mcc_code),
                "mobileNetworkCode": int(mnc_code),
                "locationAreaCode": lac,
                "cellId": cid,
            }
        ]
    data, err = _fetch_json(
        "beacondb",
        _BEACONDB_API,
        _BEACONDB_HOSTS,
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps(body).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("beacondb", "a fonte devolveu uma resposta inesperada")
    location = data.get("location") or {}
    accuracy = data.get("accuracy")
    if not location:
        return _success(
            "beacondb", None, found=False, bssid=bssid,
            cell={"mcc": mcc, "mnc": mnc, "lac": lac, "cid": cid},
        )
    return _success(
        "beacondb",
        None,
        found=True,
        bssid=bssid,
        cell={"mcc": mcc, "mnc": mnc, "lac": lac, "cid": cid},
        latitude=_as_float(location.get("lat")),
        longitude=_as_float(location.get("lng")),
        accuracy_m=_as_float(accuracy),
    )


def elint_cellmapper_tower_url(
    mcc: str,
    mnc: str,
    lac: int,
    cid: int,
    lat: float | None = None,
    lon: float | None = None,
    technology: str = "LTE",
) -> dict[str, Any]:
    """Monta URL do mapa CellMapper p/ uma célula/operadora."""
    mcc_code = _validate_mcc(mcc)
    mnc_code = _validate_mnc(mnc)
    if isinstance(lac, bool) or not isinstance(lac, int) or lac < 0 or lac > 65535:
        raise ValidationError("LAC precisa ser um inteiro de 0 a 65535")
    if isinstance(cid, bool) or not isinstance(cid, int) or cid < 0:
        raise ValidationError("CID precisa ser um inteiro não negativo")
    tech = _require_text(technology, "tecnologia").upper()
    if tech not in ("GSM", "UMTS", "LTE", "NR", "CDMA"):
        raise ValidationError(
            "tecnologia precisa ser GSM, UMTS, LTE, NR ou CDMA"
        )
    params: dict[str, str] = {
        "MCC": mcc_code,
        "MNC": mnc_code,
        "type": tech,
        "latitude": str(_validate_lat(lat)) if lat is not None else "0",
        "longitude": str(_validate_lon(lon)) if lon is not None else "0",
        "zoom": "12",
        "showTowers": "true",
        "showTowerLabels": "true",
    }
    url = "https://www.cellmapper.net/map?" + urlencode(params)
    return _success(
        "cellmapper", None, url=url, mcc=mcc_code, mnc=mnc_code, lac=lac,
        cid=cid, technology=tech,
    )


def elint_radiocells_cell_lookup(
    mcc: str,
    mnc: str,
    lac: int,
    cid: int,
    dataset: str | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Localização de célula no dataset radiocells.org (download local).

    ``dataset`` é o texto CSV do radiocells.org (``mcc,mnc,lac,cellid,
    lat,lon``) ou uma lista de dicts já carregada. Consulta local, sem
    rede: o dataset é baixado pelo operador em radiocells.org.
    """
    mcc_code = _validate_mcc(mcc)
    mnc_code = _validate_mnc(mnc)
    if isinstance(lac, bool) or not isinstance(lac, int) or lac < 0:
        raise ValidationError("LAC precisa ser um inteiro não negativo")
    if isinstance(cid, bool) or not isinstance(cid, int) or cid < 0:
        raise ValidationError("CID precisa ser um inteiro não negativo")
    if dataset is None:
        raise ValidationError(
            "informe o dataset radiocells.org (texto CSV ou lista de dicts)"
        )
    rows: list[dict[str, Any]] = []
    if isinstance(dataset, str):
        reader = csv.DictReader(io.StringIO(dataset))
        for row in reader:
            if row.get("mcc") is None:
                continue
            rows.append(row)
    elif isinstance(dataset, (list, tuple)):
        rows = [r for r in dataset if isinstance(r, dict)]
    else:
        raise ValidationError("dataset precisa ser texto CSV ou lista de dicts")
    for row in rows:
        row_mcc = str(row.get("mcc") or row.get("MCC") or "").strip()
        row_mnc = str(row.get("mnc") or row.get("MNC") or "").strip()
        row_lac = _as_int(row.get("lac") or row.get("LAC"))
        row_cid = _as_int(row.get("cellid") or row.get("CID") or row.get("cid"))
        if (
            row_mcc == mcc_code
            and row_mnc == mnc_code
            and row_lac == lac
            and row_cid == cid
        ):
            return _success(
                "radiocells",
                None,
                found=True,
                mcc=mcc_code,
                mnc=mnc_code,
                lac=lac,
                cid=cid,
                latitude=_as_float(row.get("lat") or row.get("latitude")),
                longitude=_as_float(row.get("lon") or row.get("longitude")),
                range_m=_as_int(row.get("range") or row.get("range_m")),
            )
    return _success(
        "radiocells", None, found=False, mcc=mcc_code, mnc=mnc_code,
        lac=lac, cid=cid,
    )


# ---------------------------------------------------------------------------
# Transponders de satélite — KingOfSat, LyngSat, SatBeams


def _parse_transponder_rows(text: str) -> list[dict[str, Any]]:
    """Parseia linhas de transponder de páginas KingOfSat/LyngSat."""
    entries: list[dict[str, Any]] = []
    for row in _parse_html_table_rows(text):
        if len(row) < 3:
            continue
        freq = _as_float(row[0])
        if freq is None:
            continue
        entries.append(
            {
                "frequency_ghz": freq,
                "polarization": row[1],
                "symbol_rate": row[2],
                "fec": row[3] if len(row) > 3 else "",
                "details": " | ".join(row[4:]) if len(row) > 4 else "",
            }
        )
    return entries


def elint_satellite_transponder_search(
    satellite: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Transponders de um satélite (frequência, polarização, SR/FEC)."""
    name = _require_text(satellite, "satélite")
    url = (
        f"{_KINGOFSAT_BASE}/find.php?"
        + urlencode({"question": name})
    )
    page, err = _fetch_text(
        "kingofsat", url, _KINGOFSAT_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    transponders = _parse_transponder_rows(page)
    if not transponders:
        return _fail(
            "kingofsat",
            "a página do KingOfSat não trouxe transponders no formato esperado",
        )
    return _success(
        "kingofsat", None, satellite=name, transponders=transponders,
        count=len(transponders),
    )


def elint_satellite_transponder_by_frequency(
    freq_ghz: float,
    band: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """O que transmite numa frequência de satélite (banda Ku/C/Ka)."""
    if isinstance(freq_ghz, bool) or not isinstance(freq_ghz, (int, float)):
        raise ValidationError("freq_ghz precisa ser um número")
    freq = float(freq_ghz)
    if not 1.0 <= freq <= 100.0:
        raise ValidationError("freq_ghz precisa estar entre 1 e 100 GHz")
    band_name = None
    if 3.4 <= freq <= 7.0:
        band_name = "C"
    elif 10.7 <= freq <= 14.5:
        band_name = "Ku"
    elif 17.3 <= freq <= 31.0:
        band_name = "Ka"
    elif 12.0 <= freq <= 18.0:
        band_name = "Ku/Ka"
    if band is not None:
        band_name = _require_text(band, "banda").upper()
    url = (
        f"{_KINGOFSAT_BASE}/find.php?"
        + urlencode({"question": f"{freq} GHz"})
    )
    page, err = _fetch_text(
        "kingofsat", url, _KINGOFSAT_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    transponders = _parse_transponder_rows(page)
    return _success(
        "kingofsat", None, frequency_ghz=freq, band=band_name,
        transponders=transponders, count=len(transponders),
    )


def elint_satbeams_footprint_url(
    satellite: str, beam: str | None = None
) -> dict[str, Any]:
    """Monta URL do mapa de cobertura (footprint) de um satélite/feixe."""
    name = _require_text(satellite, "satélite")
    params = {"sat": name}
    if beam is not None:
        params["beam"] = _require_text(beam, "feixe")
    url = f"{_SATBEAMS_BASE}/footprints?" + urlencode(params)
    return _success(
        "satbeams", None, url=url, satellite=name, beam=beam,
    )


def elint_lyngsat_satellite_search(
    name: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca satélite e transponders no LyngSat."""
    text = _require_text(name, "nome do satélite")
    url = (
        f"{_LYNGSAT_BASE}/search.php?"
        + urlencode({"ss": text})
    )
    page, err = _fetch_text(
        "lyngsat", url, _LYNGSAT_HOSTS, max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert page is not None
    transponders = _parse_transponder_rows(page)
    title_match = re.search(r"<title>([^<]+)</title>", page, re.IGNORECASE)
    return _success(
        "lyngsat",
        None,
        satellite=text,
        page_title=_strip_html(title_match.group(1)) if title_match else None,
        transponders=transponders,
        count=len(transponders),
        url=url,
    )
