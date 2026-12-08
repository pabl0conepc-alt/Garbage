"""Energia para OSINT (expansão *INT — módulo xint_osint_energy).

Conectores públicos de leitura para energia: PVGIS (Comissão Europeia), ONS
(Portal de Dados Abertos), ANEEL (dados abertos), CCEE (dados abertos), UK
National Grid ESO Carbon Intensity, Energy Charts (Fraunhofer ISE) e EIA-930
(arquivos públicos).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Ressalvas: os conjuntos do ONS, da ANEEL e da CCEE são descobertos no CKAN
do portal de cada fonte e o CSV é baixado e filtrado localmente — o recurso
exato pode mudar no portal; as funções devolvem erro claro quando o recurso
não é encontrado. O endpoint de download da CCEE está marcado como "a
confirmar" no relatório de pesquisa. A API v2 da EIA exige chave e fica
fora; aqui se usam só os arquivos CSV públicos do EIA-930.

Limitação LGPD: tudo aqui usa só dados públicos de energia (recurso solar,
carga, geração, continuidade, PLD, intensidade de carbono e balanço).
Nada aqui acessa dado restrito, burla autenticação ou identifica pessoas
fora do contexto público da fonte; trate qualquer dado pessoal que apareça
nos resultados como dado público sujeito à LGPD, sem enriquecimento com
outras bases e sem doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_energy_pvgis_monthly",
    "osint_energy_pvgis_hourly",
    "osint_energy_ons_carga",
    "osint_energy_ons_geracao_usina",
    "osint_energy_aneel_continuidade",
    "osint_energy_ccee_pld",
    "osint_energy_uk_carbon_intensity",
    "osint_energy_energy_charts_generation",
    "osint_energy_eia930_balance",
]

SOURCES: dict[str, dict[str, Any]] = {
    "pvgis": {
        "name": "PVGIS (Comissão Europeia)",
        "url": "https://re.jrc.ec.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_energy_pvgis_monthly",
            "osint_energy_pvgis_hourly",
        ],
    },
    "ons": {
        "name": "ONS — Portal de Dados Abertos",
        "url": "https://dados.ons.org.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_energy_ons_carga",
            "osint_energy_ons_geracao_usina",
        ],
    },
    "aneel": {
        "name": "ANEEL — dados abertos",
        "url": "https://dados.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (download via dados.gov.br)",
        "functions": ["osint_energy_aneel_continuidade"],
    },
    "ccee": {
        "name": "CCEE — dados abertos",
        "url": "https://ccee.org.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (endpoint a confirmar)",
        "functions": ["osint_energy_ccee_pld"],
    },
    "uk_carbon": {
        "name": "UK National Grid ESO Carbon Intensity",
        "url": "https://api.carbonintensity.org.uk",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_energy_uk_carbon_intensity"],
    },
    "energy_charts": {
        "name": "Energy Charts (Fraunhofer ISE)",
        "url": "https://api.energy-charts.info",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_energy_energy_charts_generation"],
    },
    "eia930": {
        "name": "EIA-930 (arquivos públicos)",
        "url": "https://eia.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (só os CSVs públicos; a API v2 fica fora)",
        "functions": ["osint_energy_eia930_balance"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_MAX_CSV_BYTES = 32 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

PVGIS_HOST = "re.jrc.ec.europa.eu"
ONS_HOST = "dados.ons.org.br"
DADOS_GOV_HOST = "dados.gov.br"
CCEE_HOST = "ccee.org.br"
UK_CARBON_HOST = "api.carbonintensity.org.uk"
ENERGY_CHARTS_HOST = "api.energy-charts.info"
EIA_HOST = "www.eia.gov"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_YEAR_MONTH_RE = re.compile(r"\A\d{4}-\d{2}\Z")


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


def _require_year(value: Any, nome: str) -> int:
    """Valida um ano (1900..2100); levanta ValidationError."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{nome} precisa ser um inteiro")
    if not 1900 <= value <= 2100:
        raise ValidationError(f"{nome} fora do intervalo 1900..2100")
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
# Auxiliares de CSV/CKAN (ONS, ANEEL, CCEE)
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


def _ckan_csv_resource(
    fetcher: Callable[..., FetchResult],
    ckan_host: str,
    source: str,
    query: str,
) -> tuple[str | None, dict[str, Any] | None]:
    """Descobre um recurso CSV no CKAN; devolve (url, erro)."""
    params = {"q": query, "rows": "5"}
    url = f"https://{ckan_host}/api/3/action/package_search?" + urlencode(params)
    data, _, error = _fetch_json(fetcher, url, source, ckan_host)
    if error is not None:
        return None, error
    if not isinstance(data, dict):
        return None, _fail(source, "o CKAN devolveu um JSON inesperado")
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    for package in _list(result.get("results")):
        if not isinstance(package, dict):
            continue
        for resource in _list(package.get("resources")):
            if not isinstance(resource, dict):
                continue
            fmt = (_str(resource.get("format")) or "").upper()
            link = _str(resource.get("url"))
            if link and fmt == "CSV":
                return link, None
    return None, _fail(source, f"nenhum recurso CSV encontrado no CKAN para {query!r}")


def _fetch_csv_dataset(
    fetcher: Callable[..., FetchResult],
    ckan_host: str,
    source: str,
    query: str,
) -> tuple[list[dict[str, Any]], FetchResult | None, dict[str, Any] | None]:
    """Descobre e baixa um CSV do CKAN; devolve (linhas, resultado, erro)."""
    resource_url, error = _ckan_csv_resource(fetcher, ckan_host, source, query)
    if error is not None or resource_url is None:
        return [], None, error
    host = urlsplit(resource_url).netloc
    result, fetch_error = _fetch(
        fetcher, resource_url, source, host,
        headers={"Accept": "text/csv, */*"},
        max_bytes=_MAX_CSV_BYTES,
    )
    if fetch_error is not None or result is None:
        return [], None, fetch_error
    rows, parse_error = _csv_rows(result.body, source)
    if parse_error is not None:
        return [], None, parse_error
    return rows, result, None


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


# ---------------------------------------------------------------------------
# 1. PVGIS — recurso solar e produção de FV (sem chave)
# ---------------------------------------------------------------------------

def osint_energy_pvgis_monthly(
    latitude: float,
    longitude: float,
    peak_power_kw: float = 1.0,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o recurso solar mensal e a produção estimada de FV.

    ``peak_power_kw`` é a potência de pico do sistema (kWp). Devolve
    ``{"source", "ok", "meses": [...]}`` com mês, irradiação e produção.
    """
    lat, lon = _require_latlon(latitude, longitude)
    if isinstance(peak_power_kw, bool) or not isinstance(peak_power_kw, (int, float)) or peak_power_kw <= 0:
        raise ValidationError("peak_power_kw precisa ser um número maior que zero")
    params = {
        "lat": str(lat),
        "lon": str(lon),
        "peakpower": str(peak_power_kw),
        "loss": "14",
        "outputformat": "json",
    }
    url = "https://re.jrc.ec.europa.eu/api/v5_2/PVcalc?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "pvgis", PVGIS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "pvgis", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("pvgis", "o PVGIS devolveu um JSON inesperado", result)
    outputs = data.get("outputs") if isinstance(data.get("outputs"), dict) else {}
    monthly = outputs.get("monthly") if isinstance(outputs.get("monthly"), dict) else {}
    fixed = _list(monthly.get("fixed"))
    meses = [
        {
            "mes": _int(m.get("month")),
            "irradiacao_kwh_m2": _float(m.get("H(i)_m")),
            "producao_kwh": _float(m.get("E_m")),
        }
        for m in fixed if isinstance(m, dict)
    ]
    out = {"source": "pvgis", "ok": True, "meses": meses}
    return _with_rate_limit(out, result)


def osint_energy_pvgis_hourly(
    latitude: float,
    longitude: float,
    mes: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a série horária de irradiância e produção de FV.

    ``mes`` é AAAA-MM. Devolve ``{"source", "ok", "horas": [...]}`` com hora,
    irradiância e produção.
    """
    lat, lon = _require_latlon(latitude, longitude)
    month = _require_text(mes, "mes", max_len=7)
    if not _YEAR_MONTH_RE.match(month):
        raise ValidationError("mes precisa estar no formato AAAA-MM")
    year = int(month[:4])
    params = {
        "lat": str(lat),
        "lon": str(lon),
        "startyear": str(year),
        "endyear": str(year),
        "peakpower": "1",
        "loss": "14",
        "outputformat": "json",
        "usehorizon": "1",
    }
    url = "https://re.jrc.ec.europa.eu/api/v5_2/seriescalc?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "pvgis", PVGIS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "pvgis", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("pvgis", "o PVGIS devolveu um JSON inesperado", result)
    outputs = data.get("outputs") if isinstance(data.get("outputs"), dict) else {}
    hourly = _list(outputs.get("hourly"))
    horas = []
    month_compact = month.replace("-", "")
    for entry in hourly:
        if not isinstance(entry, dict):
            continue
        time = _str(entry.get("time"))
        if time and not time.startswith(month) and not time.startswith(month_compact):
            continue
        horas.append({
            "hora": time,
            "irradiacao_w_m2": _float(entry.get("G(i)")),
            "producao_w": _float(entry.get("P")),
        })
    out = {"source": "pvgis", "ok": True, "horas": horas}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. ONS — carga e geração (CKAN; sem chave)
# ---------------------------------------------------------------------------

def osint_energy_ons_carga(
    subsistema: str,
    data: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a carga diária por subsistema do SIN (ONS).

    ``subsistema`` é um de ``SE``, ``S``, ``NE`` ou ``N``; ``data`` é
    AAAA-MM-DD. Devolve ``{"source", "ok", "carga": [...]}`` com data e
    carga em MW.
    """
    sub = _require_text(subsistema, "subsistema", max_len=10).upper()
    if sub not in ("SE", "S", "NE", "N"):
        raise ValidationError("subsistema precisa ser SE, S, NE ou N")
    day = _require_date(data, "data")
    count = _require_limit(limit)
    rows, result, error = _fetch_csv_dataset(
        _resolve_fetcher(fetcher), ONS_HOST, "ons", "carga",
    )
    if error is not None or result is None:
        return error or {"source": "ons", "ok": False, "error": "erro desconhecido"}
    carga = []
    for row in rows:
        row_sub = _pick(row, "subsistema", "submercado", "regiao", "região")
        row_date = _pick(row, "data", "dia", "referencia", "referência")
        if row_sub and row_sub.upper() != sub:
            continue
        if row_date and day not in row_date:
            continue
        value = _pick(row, "carga", "demanda", "mw")
        carga.append({"data": row_date, "subsistema": row_sub or sub, "carga_mw": _float(value)})
        if len(carga) >= count:
            break
    out = {"source": "ons", "ok": True, "carga": carga}
    return _with_rate_limit(out, result)


def osint_energy_ons_geracao_usina(
    usina: str,
    data: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a geração horária de uma usina (ONS).

    ``usina`` é o nome ou código da usina; ``data`` é AAAA-MM-DD. Devolve
    ``{"source", "ok", "geracao": [...]}`` com hora e geração em MW.
    """
    name = _require_text(usina, "usina")
    day = _require_date(data, "data")
    count = _require_limit(limit)
    rows, result, error = _fetch_csv_dataset(
        _resolve_fetcher(fetcher), ONS_HOST, "ons", "geracao usina",
    )
    if error is not None or result is None:
        return error or {"source": "ons", "ok": False, "error": "erro desconhecido"}
    needle = name.lower()
    geracao = []
    for row in rows:
        haystack = " ".join(str(v) for v in row.values() if v is not None).lower()
        if needle not in haystack:
            continue
        row_date = _pick(row, "data", "dia", "hora", "referencia", "referência")
        if row_date and day not in row_date:
            continue
        value = _pick(row, "geracao", "geração", "mw", "potencia", "potência")
        geracao.append({
            "hora": row_date,
            "usina": _pick(row, "usina", "nome"),
            "geracao_mw": _float(value),
        })
        if len(geracao) >= count:
            break
    out = {"source": "ons", "ok": True, "geracao": geracao}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. ANEEL — DEC/FEC por município e ano (CKAN; sem chave)
# ---------------------------------------------------------------------------

def osint_energy_aneel_continuidade(
    municipio: str,
    ano: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve DEC/FEC por município e ano (ANEEL).

    Devolve ``{"source", "ok", "continuidade": {"dec", "fec", "conjunto"}}``.
    """
    name = _require_text(municipio, "municipio")
    year = _require_year(ano, "ano")
    rows, result, error = _fetch_csv_dataset(
        _resolve_fetcher(fetcher), DADOS_GOV_HOST, "aneel", "ANEEL DEC FEC",
    )
    if error is not None or result is None:
        return error or {"source": "aneel", "ok": False, "error": "erro desconhecido"}
    needle = name.lower()
    for row in rows:
        haystack = " ".join(str(v) for v in row.values() if v is not None).lower()
        if needle not in haystack:
            continue
        row_year = _pick(row, "ano")
        if row_year and str(year) not in row_year:
            continue
        out = {
            "source": "aneel",
            "ok": True,
            "continuidade": {
                "dec": _float(_pick(row, "dec")),
                "fec": _float(_pick(row, "fec")),
                "conjunto": _pick(row, "conjunto", "distribuidora", "empresa"),
                "municipio": _pick(row, "municipio", "município"),
                "ano": _int(row_year) if row_year else year,
            },
        }
        return _with_rate_limit(out, result)
    return _fail("aneel", f"nenhum registro de continuidade para {name!r} em {year}", result)


# ---------------------------------------------------------------------------
# 4. CCEE — PLD por submercado e período (CKAN; endpoint a confirmar)
# ---------------------------------------------------------------------------

def osint_energy_ccee_pld(
    submercado: str,
    data_inicial: str,
    data_final: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o Preço de Liquidação das Diferenças (PLD) por submercado.

    ``submercado`` é um de ``SE``, ``S``, ``NE`` ou ``N``. O conjunto é
    descoberto no CKAN do dados.gov.br (o portal da CCEE não expõe CKAN;
    endpoint de download a confirmar no portal da CCEE).
    Devolve ``{"source", "ok", "pld": [...]}`` com data e PLD.
    """
    sub = _require_text(submercado, "submercado", max_len=10).upper()
    if sub not in ("SE", "S", "NE", "N"):
        raise ValidationError("submercado precisa ser SE, S, NE ou N")
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    count = _require_limit(limit)
    rows, result, error = _fetch_csv_dataset(
        _resolve_fetcher(fetcher), DADOS_GOV_HOST, "ccee", "CCEE PLD",
    )
    if error is not None or result is None:
        return error or {"source": "ccee", "ok": False, "error": "erro desconhecido"}
    pld = []
    for row in rows:
        row_sub = _pick(row, "submercado", "subsistema", "regiao", "região")
        if row_sub and row_sub.upper() != sub:
            continue
        row_date = _pick(row, "data", "dia", "referencia", "referência")
        if row_date and not (start <= row_date[:10] <= end):
            continue
        value = _pick(row, "pld", "preco", "preço", "valor")
        pld.append({"data": row_date, "submercado": row_sub or sub, "pld": _float(value)})
        if len(pld) >= count:
            break
    out = {"source": "ccee", "ok": True, "pld": pld}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. UK Carbon Intensity — intensidade de carbono da rede britânica
# ---------------------------------------------------------------------------

def osint_energy_uk_carbon_intensity(
    regiao: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a intensidade de carbono atual da rede britânica.

    Sem ``regiao``, devolve o índice nacional; com ``regiao`` (ex.:
    ``"London"``), o da região. Devolve ``{"source", "ok", "carbono":
    {"indice", "combustiveis"}}``.
    """
    fetch = _resolve_fetcher(fetcher)
    if regiao is None:
        url = "https://api.carbonintensity.org.uk/intensity"
    else:
        name = _require_text(regiao, "regiao", max_len=100)
        url = "https://api.carbonintensity.org.uk/regional"
    data, result, error = _fetch_json(
        fetch, url, "uk_carbon", UK_CARBON_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "uk_carbon", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("uk_carbon", "o Carbon Intensity devolveu um JSON inesperado", result)
    if regiao is None:
        payload = _list(data.get("data"))
        entry = payload[0] if payload and isinstance(payload[0], dict) else {}
        intensity = entry.get("intensity") if isinstance(entry.get("intensity"), dict) else {}
        mix = _list(entry.get("generationmix"))
        region_name = None
    else:
        regions = _list(data.get("data"))
        entry = None
        for region in regions:
            if not isinstance(region, dict):
                continue
            short = region.get("shortname")
            if isinstance(short, str) and short.lower() == name.lower():
                entry = region
                break
        if entry is None:
            return _fail("uk_carbon", f"região não encontrada: {name!r}", result)
        intensity = entry.get("intensity") if isinstance(entry.get("intensity"), dict) else {}
        mix = _list(entry.get("generationmix"))
        region_name = _str(entry.get("shortname"))
    combustiveis = {
        _str(m.get("fuel")): _float(m.get("perc"))
        for m in mix
        if isinstance(m, dict) and _str(m.get("fuel"))
    }
    out = {
        "source": "uk_carbon",
        "ok": True,
        "carbono": {
            "indice": _str(intensity.get("index")),
            "valor": _float(intensity.get("forecast")),
            "regiao": region_name,
            "combustiveis": combustiveis,
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. Energy Charts — geração por fonte e país europeu (sem chave)
# ---------------------------------------------------------------------------

def osint_energy_energy_charts_generation(
    pais: str,
    data_inicial: str,
    data_final: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a geração por fonte de um país europeu (Energy Charts).

    ``pais`` é o código ISO de 2 letras (ex.: ``"DE"``). Datas no formato
    AAAA-MM-DD. Devolve ``{"source", "ok", "geracao": [...]}`` com data,
    fonte e MW.
    """
    code = _require_text(pais, "pais", max_len=2).lower()
    if not re.match(r"\A[a-z]{2}\Z", code):
        raise ValidationError("pais precisa ser o código ISO de 2 letras")
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    params = {"country": code, "start": start, "end": end}
    url = "https://api.energy-charts.info/public_power?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "energy_charts", ENERGY_CHARTS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "energy_charts", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("energy_charts", "o Energy Charts devolveu um JSON inesperado", result)
    unix_seconds = _list(data.get("unix_seconds"))
    types = _list(data.get("production_types"))
    geracao = []
    for entry in types:
        if not isinstance(entry, dict):
            continue
        name = _str(entry.get("name"))
        values = _list(entry.get("data"))
        for pos, value in enumerate(values):
            if pos >= len(unix_seconds):
                break
            timestamp = _int(unix_seconds[pos])
            if timestamp is None:
                continue
            day = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
            geracao.append({"data": day, "fonte": name, "mw": _float(value)})
    out = {"source": "energy_charts", "ok": True, "geracao": geracao}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. EIA-930 — balanço horário por autoridade dos EUA (CSV público)
# ---------------------------------------------------------------------------


def osint_energy_eia930_balance(
    autoridade: str,
    mes: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o balanço horário de uma autoridade dos EUA (EIA-930).

    ``autoridade`` é o código da autoridade de balanceamento (ex.: ``"CISO"``);
    ``mes`` é AAAA-MM. O arquivo CSV semestral público é baixado e filtrado
    localmente. Devolve ``{"source", "ok", "balanco": [...]}`` com hora,
    geração e demanda.
    """
    code = _require_text(autoridade, "autoridade", max_len=20).upper()
    month = _require_text(mes, "mes", max_len=7)
    if not _YEAR_MONTH_RE.match(month):
        raise ValidationError("mes precisa estar no formato AAAA-MM")
    count = _require_limit(limit)
    year = int(month[:4])
    month_num = int(month[5:7])
    half = "Jan_Jun" if month_num <= 6 else "Jul_Dec"
    url = (
        f"https://www.eia.gov/electricity/gridmonitor/sixMonthFiles/"
        f"EIA930_BALANCE_{year}_{half}.csv"
    )
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "eia930", EIA_HOST,
        headers={"Accept": "text/csv, */*"},
        max_bytes=_MAX_CSV_BYTES,
    )
    if error is not None or result is None:
        return error or {"source": "eia930", "ok": False, "error": "erro desconhecido"}
    rows, parse_error = _csv_rows(result.body, "eia930")
    if parse_error is not None:
        return parse_error
    balanco = []
    for row in rows:
        authority = _pick(row, "balancing authority", "authority")
        if authority and authority.upper() != code:
            continue
        time_value = _pick(row, "utc time", "time", "data", "hour")
        if time_value and not time_value.startswith(month):
            continue
        geracao = _pick(row, "net generation", "generation")
        demanda = _pick(row, "demand")
        balanco.append({
            "hora": time_value,
            "autoridade": authority or code,
            "geracao_mw": _float(geracao),
            "demanda_mw": _float(demanda),
        })
        if len(balanco) >= count:
            break
    out = {"source": "eia930", "ok": True, "balanco": balanco}
    return _with_rate_limit(out, result)
