"""NUCINT — inteligência nuclear (área *INT).

Conectores públicos de leitura para fontes nucleares: IAEA INIS
(literatura nuclear), IAEA PRIS (reatores de potência) e Safecast
(medições cidadãs de radiação).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma fonte aqui exige chave. Erros
remotos (HTTP 429/403/404, JSON/HTML inválido, timeout) não levantam
exceção: a função devolve ``{"source": ..., "ok": False, "error": ...}``.
Só entrada local inválida levanta ``ValidationError``. Quando a fonte
devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit, quando
presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só literatura científica pública,
registros públicos de reatores e medições públicas de radiação
agregadas por local. Nenhum dado pessoal é acessado ou devolvido.

Notas de acesso (verificação ao vivo limitada nesta sessão):
- O PRIS não oferece API pública de dados (confirmado pela própria
  IAEA e por terceiros); ``nucint_pris_reactors`` lê a página pública
  de estatísticas por país do site PRIS e extrai a tabela de reatores.
  O site PRIS foi reformulado em 2026 (agora "PRIS Analytics"), então
  a rota e a estrutura da tabela precisam de confirmação ao vivo.
- A distância da API Safecast é informada em quilômetros.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "nucint_inis_search",
    "nucint_inis_record",
    "nucint_pris_reactors",
    "nucint_safecast_measurements",
    "nucint_safecast_near",
]

SOURCES: dict[str, dict[str, Any]] = {
    "iaea_inis": {
        "name": "IAEA INIS",
        "url": "https://inis.iaea.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "nucint_inis_search",
            "nucint_inis_record",
        ],
    },
    "iaea_pris": {
        "name": "IAEA PRIS",
        "url": "https://pris.iaea.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (página pública, sem API)",
        "functions": ["nucint_pris_reactors"],
    },
    "safecast": {
        "name": "Safecast",
        "url": "https://api.safecast.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "nucint_safecast_measurements",
            "nucint_safecast_near",
        ],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

INIS_HOST = "inis.iaea.org"
PRIS_HOST = "pris.iaea.org"
SAFECAST_HOST = "api.safecast.org"

_RECORD_ID_RE = re.compile(r"\A[a-z0-9]{5}-[a-z0-9]{5}\Z")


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


def _validate_lat_lon(lat: Any, lon: Any) -> tuple[float, float]:
    """Valida latitude/longitude e devolve o par como float."""
    try:
        lat_f = float(lat)
        lon_f = float(lon)
    except (TypeError, ValueError) as exc:
        raise ValidationError("latitude e longitude devem ser números") from exc
    if isinstance(lat, bool) or isinstance(lon, bool):
        raise ValidationError("latitude e longitude devem ser números")
    if not -90.0 <= lat_f <= 90.0:
        raise ValidationError(f"latitude fora do intervalo (-90 a 90): {lat!r}")
    if not -180.0 <= lon_f <= 180.0:
        raise ValidationError(f"longitude fora do intervalo (-180 a 180): {lon!r}")
    return lat_f, lon_f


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
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
    timeout: float = _TIMEOUT,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição GET; devolve (resultado, erro) — só um dos dois."""
    try:
        result = fetcher(
            url,
            headers=headers,
            allowed_hosts=(host,),
            max_bytes=max_bytes,
            timeout=timeout,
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
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
    timeout: float = _TIMEOUT,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET + parse JSON; devolve (dados, resultado, erro) — erro ou dados."""
    result, error = _fetch(
        fetcher, url, source, host,
        headers=headers, max_bytes=max_bytes, timeout=timeout,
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


def _pick(item: dict[str, Any], *keys: str) -> Any:
    """Primeiro valor presente entre as chaves candidatas."""
    for key in keys:
        if item.get(key) is not None:
            return item.get(key)
    return None


# ---------------------------------------------------------------------------
# 1. IAEA INIS — literatura nuclear (API InvenioRDM)
# ---------------------------------------------------------------------------

def _inis_record_summary(record: dict[str, Any]) -> dict[str, Any]:
    """Resume um registro INIS num dicionário estável."""
    metadata = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
    custom = metadata.get("custom_fields") if isinstance(metadata.get("custom_fields"), dict) else {}
    creators = metadata.get("creators") if isinstance(metadata.get("creators"), list) else []
    names: list[str] = []
    for creator in creators:
        if not isinstance(creator, dict):
            continue
        person = creator.get("person_or_org") if isinstance(creator.get("person_or_org"), dict) else {}
        name = _str(person.get("name"))
        if name:
            names.append(name)
    resource_type = metadata.get("resource_type") if isinstance(metadata.get("resource_type"), dict) else {}
    resource_title = resource_type.get("title") if isinstance(resource_type.get("title"), dict) else {}
    country = custom.get("iaea:country") if isinstance(custom.get("iaea:country"), dict) else {}
    country_title = country.get("title") if isinstance(country.get("title"), dict) else {}
    subjects = custom.get("iaea:subject_category")
    subject_list: list[str] = []
    if isinstance(subjects, list):
        for subject in subjects:
            if isinstance(subject, dict):
                title = subject.get("title")
                if isinstance(title, dict):
                    label = _str(title.get("en"))
                else:
                    label = _str(title)
                if label:
                    subject_list.append(label)
    files = record.get("files") if isinstance(record.get("files"), dict) else {}
    entries = files.get("entries") if isinstance(files.get("entries"), dict) else {}
    links = record.get("links") if isinstance(record.get("links"), dict) else {}
    return {
        "id": _str(record.get("id")),
        "title": _str(metadata.get("title")),
        "creators": names,
        "description": _str(metadata.get("description")),
        "publication_date": _str(metadata.get("publication_date")),
        "publisher": _str(metadata.get("publisher")),
        "resource_type": _str(resource_title.get("en")),
        "country": _str(country_title.get("en")),
        "subjects": subject_list,
        "report_number": _str(custom.get("iaea:report_number")),
        "inis_rn": _str(custom.get("iaea:rn")),
        "file_count": _int(files.get("count")),
        "files": [
            {"key": key, "size": _int(entry.get("size")) if isinstance(entry, dict) else None}
            for key, entry in entries.items()
        ],
        "url": _str(links.get("self_html")),
    }


def nucint_inis_search(
    term: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca na literatura nuclear da AIEA por termo (INIS).

    Devolve ``{"source", "ok", "total", "records": [...]}`` com título,
    autores, resumo, data, tipo de recurso, país e arquivos.
    """
    query = _require_text(term, "term")
    count = _require_limit(limit)
    params = {"q": query, "size": str(count), "sort": "newest"}
    url = "https://inis.iaea.org/api/records?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "iaea_inis", INIS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "iaea_inis", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("iaea_inis", "o INIS devolveu um JSON inesperado", result)
    hits = data.get("hits") if isinstance(data.get("hits"), dict) else {}
    records = hits.get("hits") if isinstance(hits.get("hits"), list) else []
    out = {
        "source": "iaea_inis",
        "ok": True,
        "total": _int(hits.get("total")),
        "records": [_inis_record_summary(r) for r in records if isinstance(r, dict)],
    }
    return _with_rate_limit(out, result)


def nucint_inis_record(
    record_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Registro INIS por ID (metadados e arquivos).

    ``record_id`` é o ID Invenio do registro (ex.:
    ``"9ste1-5bp20"``). Devolve ``{"source", "ok", "record": {...}}``.
    """
    ident = _require_text(record_id, "record_id", max_len=50).lower()
    if not _RECORD_ID_RE.match(ident):
        raise ValidationError("record_id inválido: esperado o formato aaaaa-aaaaa do INIS")
    url = "https://inis.iaea.org/api/records/" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "iaea_inis", INIS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "iaea_inis", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("iaea_inis", "o INIS devolveu um JSON inesperado", result)
    out = {"source": "iaea_inis", "ok": True, "record": _inis_record_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. IAEA PRIS — reatores de potência por país e status
# ---------------------------------------------------------------------------

def _pris_strip_tags(html: str) -> str:
    """Remove tags HTML e normaliza o espaço em branco."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = text.replace("&nbsp;", " ").replace("&amp;", "&")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    return text.strip()


def _pris_parse_table(html: str) -> tuple[list[str], list[list[str]]]:
    """Extrai (cabeçalho, linhas) da primeira tabela HTML com dados."""
    tables = re.findall(r"(?is)<table[^>]*>(.*?)</table>", html)
    for table in tables:
        rows = re.findall(r"(?is)<tr[^>]*>(.*?)</tr>", table)
        parsed: list[list[str]] = []
        for row in rows:
            cells = re.findall(r"(?is)<t[hd][^>]*>(.*?)</t[hd]>", row)
            cleaned = [_pris_strip_tags(cell) for cell in cells]
            if any(cleaned):
                parsed.append(cleaned)
        if len(parsed) >= 2 and len(parsed[0]) >= 3:
            return parsed[0], parsed[1:]
    return [], []


def _pris_column_index(headers: list[str], *needles: str) -> int | None:
    """Índice da primeira coluna cujo cabeçalho contenha um dos termos."""
    lowered = [h.lower() for h in headers]
    for needle in needles:
        for index, header in enumerate(lowered):
            if needle in header:
                return index
    return None


def nucint_pris_reactors(
    country: str,
    status: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Reatores de potência por país e status (IAEA PRIS).

    O PRIS não oferece API pública de dados; a função lê a página
    pública de estatísticas por país do site PRIS e extrai a tabela de
    reatores. ``country`` é o nome do país (ex.: ``"Brazil"``) ou o
    código (ex.: ``"BR"``); ``status`` filtra o status (ex.:
    ``"Operational"``). Devolve ``{"source", "ok", "country",
    "reactors": [...]}`` com nome, país, tipo, modelo, status e
    capacidade de referência.
    """
    country_v = _require_text(country, "country", max_len=100)
    status_v: str | None = None
    if status is not None:
        status_v = _require_text(status, "status", max_len=50)
    if limit is None or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValidationError("limit precisa ser um inteiro entre 1 e 100")
    url = "https://pris.iaea.org/PRIS/WorldStatistics/OperationalReactorsByCountry.aspx"
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "iaea_pris", PRIS_HOST,
        headers={"Accept": "text/html,application/xhtml+xml"},
        max_bytes=4 * 1024 * 1024,
        timeout=30.0,
    )
    if error is not None or result is None:
        return error or {"source": "iaea_pris", "ok": False, "error": "erro desconhecido"}
    try:
        html = result.body.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        return _fail("iaea_pris", "a página do PRIS não está em UTF-8", result)
    headers, rows = _pris_parse_table(html)
    if not rows:
        return _fail(
            "iaea_pris",
            "a página do PRIS não trouxe a tabela de reatores esperada "
            "(o site foi reformulado; confira a rota)",
            result,
        )
    idx_country = _pris_column_index(headers, "country", "país")
    idx_reactor = _pris_column_index(headers, "reactor", "unit", "plant")
    idx_type = _pris_column_index(headers, "type", "tipo")
    idx_model = _pris_column_index(headers, "model", "modelo")
    idx_status = _pris_column_index(headers, "status")
    idx_power = _pris_column_index(headers, "power", "capacity", "mwe", "mw(e)")
    needle = country_v.strip().lower()
    reactors: list[dict[str, Any]] = []
    for row in rows:
        country_cell = row[idx_country] if idx_country is not None and idx_country < len(row) else ""
        if needle not in country_cell.lower() and country_cell.lower() not in needle:
            continue
        status_cell = row[idx_status] if idx_status is not None and idx_status < len(row) else None
        if status_v is not None and status_cell is not None:
            if status_v.lower() not in status_cell.lower():
                continue
        reactors.append(
            {
                "reactor": row[idx_reactor] if idx_reactor is not None and idx_reactor < len(row) else None,
                "country": country_cell or None,
                "type": row[idx_type] if idx_type is not None and idx_type < len(row) else None,
                "model": row[idx_model] if idx_model is not None and idx_model < len(row) else None,
                "status": status_cell,
                "reference_power_mwe": (
                    _float((row[idx_power] or "").replace(",", "").replace(" ", ""))
                    if idx_power is not None and idx_power < len(row)
                    else None
                ),
            }
        )
    out = {
        "source": "iaea_pris",
        "ok": True,
        "country": country_v,
        "status": status_v,
        "reactors": reactors[:limit],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. Safecast — medições cidadãs de radiação
# ---------------------------------------------------------------------------

def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distância em km entre dois pontos (fórmula de Haversine)."""
    radius = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(math.sqrt(a))


def _safecast_measurement_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume uma medição do Safecast."""
    return {
        "id": _int(item.get("id")),
        "value": _float(item.get("value")),
        "unit": _str(item.get("unit")),
        "latitude": _float(item.get("latitude")),
        "longitude": _float(item.get("longitude")),
        "captured_at": _str(item.get("captured_at")),
        "device_id": _int(item.get("device_id")),
        "location_name": _str(item.get("location_name")),
        "height": _float(item.get("height")),
    }


def _safecast_fetch(
    fetcher: Callable[..., FetchResult],
    params: dict[str, str],
) -> tuple[list[dict[str, Any]], FetchResult | None, dict[str, Any] | None]:
    """GET na API de medições do Safecast; devolve (itens, res, erro)."""
    url = "https://api.safecast.org/measurements.json?" + urlencode(params)
    data, result, error = _fetch_json(
        fetcher, url, "safecast", SAFECAST_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return [], None, error
    items: list[Any] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("results", "measurements", "data"):
            value = data.get(key)
            if isinstance(value, list):
                items = value
                break
    if not isinstance(data, (list, dict)):
        return [], None, _fail("safecast", "o Safecast devolveu um JSON inesperado", result)
    return [i for i in items if isinstance(i, dict)], result, None


def nucint_safecast_measurements(
    latitude: Any,
    longitude: Any,
    distance_km: Any = 25,
    since: str | None = None,
    until: str | None = None,
    limit: int = 50,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Medições de radiação por área e período (rede cidadã Safecast).

    ``distance_km`` é o raio em quilômetros ao redor da coordenada;
    ``since``/``until`` usam ``AAAA-MM-DD``. Devolve ``{"source",
    "ok", "measurements": [...]}`` com valor, unidade, coordenada,
    data/hora e dispositivo de cada medição pública.
    """
    lat, lon = _validate_lat_lon(latitude, longitude)
    if isinstance(distance_km, bool) or not isinstance(distance_km, (int, float)):
        raise ValidationError("distance_km precisa ser um número")
    if not 0 < float(distance_km) <= 500:
        raise ValidationError("distance_km precisa estar entre 0 e 500")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "latitude": str(lat),
        "longitude": str(lon),
        "distance": str(float(distance_km)),
    }
    date_re = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
    if since is not None:
        value = _require_text(since, "since", max_len=10)
        if not date_re.match(value):
            raise ValidationError("since inválido: use AAAA-MM-DD")
        params["since"] = value
    if until is not None:
        value = _require_text(until, "until", max_len=10)
        if not date_re.match(value):
            raise ValidationError("until inválido: use AAAA-MM-DD")
        params["until"] = value
    items, result, error = _safecast_fetch(_resolve_fetcher(fetcher), params)
    if error is not None or result is None:
        return error or {"source": "safecast", "ok": False, "error": "erro desconhecido"}
    out = {
        "source": "safecast",
        "ok": True,
        "latitude": lat,
        "longitude": lon,
        "distance_km": float(distance_km),
        "measurements": [_safecast_measurement_summary(i) for i in items[:count]],
    }
    return _with_rate_limit(out, result)


def nucint_safecast_near(
    latitude: Any,
    longitude: Any,
    distance_km: Any = 5,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Medições mais próximas de uma coordenada (Safecast).

    Como ``nucint_safecast_measurements``, mas ordena as medições pela
    distância à coordenada e devolve a distância em km de cada uma.
    Devolve ``{"source", "ok", "nearest": [...]}``.
    """
    lat, lon = _validate_lat_lon(latitude, longitude)
    if isinstance(distance_km, bool) or not isinstance(distance_km, (int, float)):
        raise ValidationError("distance_km precisa ser um número")
    if not 0 < float(distance_km) <= 500:
        raise ValidationError("distance_km precisa estar entre 0 e 500")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "latitude": str(lat),
        "longitude": str(lon),
        "distance": str(float(distance_km)),
    }
    items, result, error = _safecast_fetch(_resolve_fetcher(fetcher), params)
    if error is not None or result is None:
        return error or {"source": "safecast", "ok": False, "error": "erro desconhecido"}
    nearest: list[dict[str, Any]] = []
    for item in items:
        summary = _safecast_measurement_summary(item)
        item_lat = summary["latitude"]
        item_lon = summary["longitude"]
        if item_lat is None or item_lon is None:
            continue
        summary["distance_km"] = round(_haversine_km(lat, lon, item_lat, item_lon), 3)
        nearest.append(summary)
    nearest.sort(key=lambda m: m["distance_km"])
    out = {
        "source": "safecast",
        "ok": True,
        "latitude": lat,
        "longitude": lon,
        "distance_km": float(distance_km),
        "nearest": nearest[:count],
    }
    return _with_rate_limit(out, result)
