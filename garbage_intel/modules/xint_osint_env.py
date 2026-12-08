"""Meio ambiente para OSINT (expansão *INT — módulo xint_osint_env).

Conectores públicos de leitura para biodiversidade e ambiente: GBIF,
iNaturalist, OBIS, WoRMS, ITIS, Catalogue of Life, NASA EONET, EPA ECHO,
IBAMA (dados abertos), INPE TerraBrasilis (PRODES/DETER) e INPE Queimadas.

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Ressalvas: as consultas ao TerraBrasilis usam o WFS público do GeoServer do
INPE (camadas DETER e PRODES da Amazônia) — camada e filtro CQL a confirmar
no provedor. Os focos de queimada usam o endpoint de dados abertos do INPE
(a confirmar no provedor). Os autos do IBAMA são descobertos no CKAN do
dados.gov.br e o CSV é baixado e filtrado localmente.

Limitação LGPD: tudo aqui usa só dados públicos de biodiversidade e ambiente
(ocorrências de espécies, táxons, eventos naturais, instalações reguladas,
autos de infração, desmatamento e focos de queimada). Nada aqui acessa dado
restrito, burla autenticação ou identifica pessoas fora do contexto público
da fonte; trate qualquer dado pessoal que apareça nos resultados como dado
público sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_env_gbif_species_match",
    "osint_env_gbif_occurrences",
    "osint_env_inat_observations",
    "osint_env_inat_taxa",
    "osint_env_obis_occurrences",
    "osint_env_worms_taxon",
    "osint_env_itis_taxon",
    "osint_env_col_search",
    "osint_env_eonet_events",
    "osint_env_epa_echo_facility",
    "osint_env_ibama_infracao_search",
    "osint_env_terrabrasilis_deter",
    "osint_env_terrabrasilis_prodes",
    "osint_env_queimadas_focos",
]

SOURCES: dict[str, dict[str, Any]] = {
    "gbif": {
        "name": "GBIF",
        "url": "https://api.gbif.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_env_gbif_species_match",
            "osint_env_gbif_occurrences",
        ],
    },
    "inat": {
        "name": "iNaturalist API v1",
        "url": "https://api.inaturalist.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_env_inat_observations",
            "osint_env_inat_taxa",
        ],
    },
    "obis": {
        "name": "OBIS",
        "url": "https://api.obis.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_env_obis_occurrences"],
    },
    "worms": {
        "name": "WoRMS",
        "url": "https://marinespecies.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_env_worms_taxon"],
    },
    "itis": {
        "name": "ITIS",
        "url": "https://itis.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_env_itis_taxon"],
    },
    "col": {
        "name": "Catalogue of Life",
        "url": "https://api.catalogueoflife.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_env_col_search"],
    },
    "eonet": {
        "name": "NASA EONET",
        "url": "https://eonet.gsfc.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_env_eonet_events"],
    },
    "epa_echo": {
        "name": "EPA ECHO Web Services",
        "url": "https://echodata.epa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_env_epa_echo_facility"],
    },
    "ibama": {
        "name": "IBAMA — dados abertos",
        "url": "https://dados.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (download via dados.gov.br)",
        "functions": ["osint_env_ibama_infracao_search"],
    },
    "terrabrasilis": {
        "name": "INPE TerraBrasilis (PRODES/DETER)",
        "url": "https://terrabrasilis.dpi.inpe.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (WFS público; camada a confirmar)",
        "functions": [
            "osint_env_terrabrasilis_deter",
            "osint_env_terrabrasilis_prodes",
        ],
    },
    "queimadas": {
        "name": "INPE Queimadas",
        "url": "https://queimadas.dgi.inpe.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (endpoint a confirmar)",
        "functions": ["osint_env_queimadas_focos"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_MAX_CSV_BYTES = 32 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

GBIF_HOST = "api.gbif.org"
INAT_HOST = "api.inaturalist.org"
OBIS_HOST = "api.obis.org"
WORMS_HOST = "www.marinespecies.org"
ITIS_HOST = "www.itis.gov"
COL_HOST = "api.catalogueoflife.org"
EONET_HOST = "eonet.gsfc.nasa.gov"
EPA_HOST = "echodata.epa.gov"
DADOS_GOV_HOST = "dados.gov.br"
TERRABRASILIS_HOST = "terrabrasilis.dpi.inpe.br"
QUEIMADAS_HOST = "queimadas.dgi.inpe.br"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_YEAR_RE = re.compile(r"\A\d{4}\Z")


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


# ---------------------------------------------------------------------------
# 1. GBIF — espécies e ocorrências (sem chave)
# ---------------------------------------------------------------------------

def osint_env_gbif_species_match(
    nome: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Resolve um nome científico para a chave GBIF (sinônimos e fuzzy).

    Devolve ``{"source", "ok", "especie": {"chave", "nome_canonico", "reino",
    "status"}}``.
    """
    term = _require_text(nome, "nome")
    params = {"name": term, "verbose": "true"}
    url = "https://api.gbif.org/v1/species/match?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "gbif", GBIF_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "gbif", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("gbif", "o GBIF devolveu um JSON inesperado", result)
    if data.get("matchType") in (None, "NONE"):
        return _fail("gbif", f"espécie não encontrada no GBIF: {term!r}", result)
    out = {
        "source": "gbif",
        "ok": True,
        "especie": {
            "chave": _int(data.get("usageKey")),
            "nome_canonico": _str(data.get("canonicalName")) or _str(data.get("scientificName")),
            "reino": _str(data.get("kingdom")),
            "status": _str(data.get("status")),
            "confianca": _int(data.get("confidence")),
        },
    }
    return _with_rate_limit(out, result)


def osint_env_gbif_occurrences(
    especie: str,
    pais: str | None = None,
    ano: int | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista ocorrências de uma espécie por país e ano (GBIF).

    Resolve o nome para a chave GBIF e depois busca as ocorrências
    georreferenciadas. Devolve ``{"source", "ok", "total", "ocorrencias":
    [...]}`` com lat, lon, data e base.
    """
    term = _require_text(especie, "especie")
    count = _require_limit(limit)
    code = None
    if pais is not None:
        code = _require_text(pais, "pais", max_len=2).upper()
        if not re.match(r"\A[A-Z]{2}\Z", code):
            raise ValidationError("pais precisa ser o código ISO de 2 letras")
    year = _require_year(ano, "ano") if ano is not None else None
    fetch = _resolve_fetcher(fetcher)
    match = osint_env_gbif_species_match(term, fetcher=fetch)
    if not match.get("ok"):
        return match
    key = match["especie"].get("chave")
    if key is None:
        return _fail("gbif", f"espécie sem chave no GBIF: {term!r}")
    params: dict[str, str] = {
        "taxonKey": str(key),
        "hasCoordinate": "true",
        "limit": str(count),
    }
    if code is not None:
        params["country"] = code
    if year is not None:
        params["year"] = str(year)
    url = "https://api.gbif.org/v1/occurrence/search?" + urlencode(params)
    data, result, error = _fetch_json(
        fetch, url, "gbif", GBIF_HOST, headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "gbif", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("gbif", "o GBIF devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    ocorrencias = [
        {
            "latitude": _float(i.get("decimalLatitude")),
            "longitude": _float(i.get("decimalLongitude")),
            "data": _str(i.get("eventDate")),
            "base": _str(i.get("datasetKey")),
            "pais": _str(i.get("countryCode")),
        }
        for i in items if isinstance(i, dict)
    ]
    out = {
        "source": "gbif",
        "ok": True,
        "total": _int(data.get("count")),
        "ocorrencias": ocorrencias,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. iNaturalist — observações e táxons (sem chave)
# ---------------------------------------------------------------------------

def osint_env_inat_observations(
    especie: str,
    lugar: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista observações de uma espécie por lugar e período (iNaturalist).

    ``lugar`` é o nome do lugar (ex.: ``"Rio de Janeiro"``). Devolve
    ``{"source", "ok", "total", "observacoes": [...]}`` com lat, lon, data,
    foto e grau.
    """
    term = _require_text(especie, "especie")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "taxon_name": term,
        "per_page": str(count),
        "order_by": "observed_on",
        "order": "desc",
    }
    if lugar is not None:
        params["place_name"] = _require_text(lugar, "lugar")
    url = "https://api.inaturalist.org/v1/observations?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "inat", INAT_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "inat", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("inat", "o iNaturalist devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    observacoes = []
    for item in items:
        if not isinstance(item, dict):
            continue
        geojson = item.get("geojson") if isinstance(item.get("geojson"), dict) else {}
        coords = _list(geojson.get("coordinates"))
        photos = _list(item.get("photos"))
        photo_url = None
        if photos and isinstance(photos[0], dict):
            photo_url = _str(photos[0].get("url"))
        observacoes.append({
            "latitude": _float(coords[1]) if len(coords) > 1 else None,
            "longitude": _float(coords[0]) if coords else None,
            "data": _str(item.get("observed_on")),
            "foto": photo_url,
            "grau": _str(item.get("quality_grade")),
        })
    out = {
        "source": "inat",
        "ok": True,
        "total": _int(data.get("total_results")),
        "observacoes": observacoes,
    }
    return _with_rate_limit(out, result)


def osint_env_inat_taxa(
    nome: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um táxon por nome (iNaturalist).

    Devolve ``{"source", "ok", "taxon": {...}}`` com id, nome, rank,
    ancestrais, nomes comuns e foto.
    """
    term = _require_text(nome, "nome")
    params = {"q": term, "per_page": "1"}
    url = "https://api.inaturalist.org/v1/taxa?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "inat", INAT_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "inat", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("inat", "o iNaturalist devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    if not items or not isinstance(items[0], dict):
        return _fail("inat", f"táxon não encontrado no iNaturalist: {term!r}", result)
    taxon = items[0]
    ancestors = _list(taxon.get("ancestors"))
    photo = taxon.get("default_photo") if isinstance(taxon.get("default_photo"), dict) else {}
    out = {
        "source": "inat",
        "ok": True,
        "taxon": {
            "id": _int(taxon.get("id")),
            "nome": _str(taxon.get("name")),
            "rank": _str(taxon.get("rank")),
            "ancestrais": [
                _str(a.get("name")) for a in ancestors
                if isinstance(a, dict) and _str(a.get("name"))
            ],
            "nomes_comuns": _str(taxon.get("preferred_common_name")),
            "foto": _str(photo.get("medium_url")) or _str(photo.get("url")),
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. OBIS — ocorrências marinhas (sem chave)
# ---------------------------------------------------------------------------

def osint_env_obis_occurrences(
    especie: str,
    latitude: float | None = None,
    longitude: float | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista ocorrências marinhas por espécie e área (OBIS).

    ``latitude``/``longitude`` restringem a busca a um raio de 1 grau ao
    redor do ponto. Devolve ``{"source", "ok", "total", "ocorrencias":
    [...]}`` com lat, lon, profundidade e data.
    """
    term = _require_text(especie, "especie")
    count = _require_limit(limit)
    params: dict[str, str] = {"scientificname": term, "size": str(count)}
    if latitude is not None and longitude is not None:
        lat, lon = _require_latlon(latitude, longitude)
        params["geometry"] = (
            f"POLYGON(({lon - 1} {lat - 1}, {lon + 1} {lat - 1}, "
            f"{lon + 1} {lat + 1}, {lon - 1} {lat + 1}, {lon - 1} {lat - 1}))"
        )
    elif latitude is not None or longitude is not None:
        raise ValidationError("latitude e longitude precisam ser informadas juntas")
    url = "https://api.obis.org/v3/occurrence?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "obis", OBIS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "obis", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("obis", "o OBIS devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    ocorrencias = [
        {
            "latitude": _float(i.get("decimalLatitude")),
            "longitude": _float(i.get("decimalLongitude")),
            "profundidade_m": _float(i.get("depth")),
            "data": _str(i.get("eventDate")),
        }
        for i in items if isinstance(i, dict)
    ]
    out = {
        "source": "obis",
        "ok": True,
        "total": _int(data.get("total")),
        "ocorrencias": ocorrencias,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. WoRMS — táxon marinho (sem chave)
# ---------------------------------------------------------------------------

def osint_env_worms_taxon(
    nome: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um táxon marinho por nome (WoRMS).

    Devolve ``{"source", "ok", "taxon": {...}}`` com AphiaID, nome, rank e
    sinônimos.
    """
    term = _require_text(nome, "nome")
    fetch = _resolve_fetcher(fetcher)
    params = {"like": "false", "marine_only": "false"}
    url = (
        "https://www.marinespecies.org/rest/AphiaRecordsByName/"
        + quote(term, safe="")
        + "?"
        + urlencode(params)
    )
    data, result, error = _fetch_json(
        fetch, url, "worms", WORMS_HOST, headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "worms", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return _fail("worms", f"táxon não encontrado no WoRMS: {term!r}", result)
    record = data[0]
    aphia_id = _int(record.get("AphiaID"))
    synonyms: list[str] = []
    if aphia_id is not None:
        syn_data, _, syn_error = _fetch_json(
            fetch,
            f"https://www.marinespecies.org/rest/AphiaSynonymsByAphiaID/{aphia_id}",
            "worms", WORMS_HOST, headers={"Accept": "application/json"},
        )
        if syn_error is None and isinstance(syn_data, list):
            synonyms = [
                _str(s.get("scientificname")) for s in syn_data
                if isinstance(s, dict) and _str(s.get("scientificname"))
            ]
    out = {
        "source": "worms",
        "ok": True,
        "taxon": {
            "aphia_id": aphia_id,
            "nome": _str(record.get("scientificname")),
            "rank": _str(record.get("rank")),
            "nome_valido": _str(record.get("valid_name")),
            "sinonimos": synonyms,
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. ITIS — táxon por nome científico (sem chave)
# ---------------------------------------------------------------------------

def osint_env_itis_taxon(
    nome: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um táxon por nome científico (ITIS).

    Devolve ``{"source", "ok", "taxon": {...}}`` com TSN, nome, reino e
    hierarquia.
    """
    term = _require_text(nome, "nome")
    fetch = _resolve_fetcher(fetcher)
    params = {"srchKey": term}
    url = "https://www.itis.gov/ITISWebService/jsonservice/searchByScientificName?" + urlencode(params)
    data, result, error = _fetch_json(
        fetch, url, "itis", ITIS_HOST, headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "itis", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("itis", "o ITIS devolveu um JSON inesperado", result)
    names = _list(data.get("scientificNames"))
    if not names or not isinstance(names[0], dict):
        return _fail("itis", f"táxon não encontrado no ITIS: {term!r}", result)
    first = names[0]
    tsn = _str(first.get("tsn"))
    hierarchy: list[str] = []
    if tsn:
        hier_data, _, hier_error = _fetch_json(
            fetch,
            "https://www.itis.gov/ITISWebService/jsonservice/getFullHierarchyFromTSN?tsn=" + quote(tsn, safe=""),
            "itis", ITIS_HOST, headers={"Accept": "application/json"},
        )
        if hier_error is None and isinstance(hier_data, dict):
            for entry in _list(hier_data.get("hierarchyList")):
                if isinstance(entry, dict) and _str(entry.get("taxonName")):
                    hierarchy.append(f"{entry.get('rankName')}: {entry.get('taxonName')}")
    out = {
        "source": "itis",
        "ok": True,
        "taxon": {
            "tsn": _int(tsn),
            "nome": _str(first.get("combinedName")),
            "reino": _str(first.get("kingdomName")),
            "hierarquia": hierarchy,
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. Catalogue of Life — busca por nome (sem chave)
# ---------------------------------------------------------------------------

def osint_env_col_search(
    nome: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca no Catálogo da Vida por nome (espécie, gênero, família).

    Devolve ``{"source", "ok", "total", "resultados": [...]}`` com id, nome,
    rank e status.
    """
    term = _require_text(nome, "nome")
    count = _require_limit(limit)
    params = {"q": term, "limit": str(count)}
    url = "https://api.catalogueoflife.org/nameusage/search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "col", COL_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "col", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("col", "o Catalogue of Life devolveu um JSON inesperado", result)
    items = _list(data.get("result"))
    resultados = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name") if isinstance(item.get("name"), dict) else {}
        resultados.append({
            "id": _str(item.get("id")),
            "nome": _str(name.get("scientificName")),
            "rank": _str(name.get("rank")),
            "status": _str(item.get("status")),
        })
    out = {
        "source": "col",
        "ok": True,
        "total": _int(data.get("total")),
        "resultados": resultados,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. NASA EONET — eventos naturais (sem chave)
# ---------------------------------------------------------------------------

_EONET_CATEGORIES = {
    "wildfires", "volcanoes", "severeStorms", "floods", "earthquakes",
    "drought", "dustHaze", "landslides", "manmade", "seaLakeIce",
    "snow", "tempExtremes", "waterColor",
}

def osint_env_eonet_events(
    categoria: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista eventos naturais ativos por categoria (NASA EONET).

    Categorias: ``wildfires``, ``volcanoes``, ``severeStorms``, ``floods``,
    ``earthquakes``, ``drought``, ``dustHaze``, ``landslides``, ``manmade``,
    ``seaLakeIce``, ``snow``, ``tempExtremes``, ``waterColor``. Sem categoria,
    lista todas. Devolve ``{"source", "ok", "eventos": [...]}`` com id,
    título, categoria e geometria.
    """
    count = _require_limit(limit)
    params: dict[str, str] = {"status": "open", "limit": str(count)}
    if categoria is not None:
        cat = _require_text(categoria, "categoria", max_len=50)
        if cat not in _EONET_CATEGORIES:
            raise ValidationError(f"categoria inválida: {cat!r}")
        params["category"] = cat
    url = "https://eonet.gsfc.nasa.gov/api/v3/events?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "eonet", EONET_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "eonet", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("eonet", "o EONET devolveu um JSON inesperado", result)
    items = _list(data.get("events"))
    eventos = []
    for item in items:
        if not isinstance(item, dict):
            continue
        categories = _list(item.get("categories"))
        geometry = _list(item.get("geometry"))
        eventos.append({
            "id": _str(item.get("id")),
            "titulo": _str(item.get("title")),
            "categoria": _str(categories[0].get("title")) if categories and isinstance(categories[0], dict) else None,
            "geometria": geometry[0] if geometry else None,
        })
    out = {"source": "eonet", "ok": True, "eventos": eventos}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 8. EPA ECHO — instalações reguladas nos EUA (sem chave)
# ---------------------------------------------------------------------------

def osint_env_epa_echo_facility(
    nome: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista instalações reguladas nos EUA por nome/local (EPA ECHO).

    Devolve ``{"source", "ok", "instalacoes": [...]}`` com nome, programa,
    violações e inspeções.
    """
    term = _require_text(nome, "nome")
    count = _require_limit(limit)
    params = {
        "output": "JSON",
        "p_fn": term,
        "p_limit": str(count),
    }
    url = "https://echodata.epa.gov/echo/cwa_rest_services.get_facilities?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "epa_echo", EPA_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "epa_echo", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("epa_echo", "o ECHO devolveu um JSON inesperado", result)
    results = data.get("Results") if isinstance(data.get("Results"), dict) else {}
    items = _list(results.get("Facilities"))
    instalacoes = []
    for item in items:
        if not isinstance(item, dict):
            continue
        instalacoes.append({
            "nome": _str(item.get("FacName")) or _str(item.get("CWAName")),
            "programa": _str(item.get("FacPrograms")) or _str(item.get("FacQtrsWithNC")),
            "violacoes": _int(item.get("FacQtrsWithNC")),
            "inspecoes": _int(item.get("FacInspections5Yrs")),
            "cidade": _str(item.get("FacCity")),
            "estado": _str(item.get("FacState")),
        })
    out = {"source": "epa_echo", "ok": True, "instalacoes": instalacoes}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 9. IBAMA — autos de infração (CKAN dados.gov.br; sem chave)
# ---------------------------------------------------------------------------

def osint_env_ibama_infracao_search(
    termo: str,
    uf: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca autos de infração do IBAMA por termo, UF e período.

    O conjunto é descoberto no CKAN do dados.gov.br (busca por "IBAMA auto
    infração") e o CSV é baixado e filtrado localmente. Devolve
    ``{"source", "ok", "total", "autos": [...]}`` com auto, infrator, data e
    valor.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    state = None
    if uf is not None:
        state = _require_text(uf, "uf", max_len=2).upper()
        if not re.match(r"\A[A-Z]{2}\Z", state):
            raise ValidationError("uf precisa ser a sigla de 2 letras")
    params = {"q": "IBAMA auto infração", "rows": "5"}
    url = "https://dados.gov.br/api/3/action/package_search?" + urlencode(params)
    data, _, error = _fetch_json(fetch, url, "ibama", DADOS_GOV_HOST)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("ibama", "o dados.gov.br devolveu um JSON inesperado")
    result = data.get("result") if isinstance(data.get("result"), dict) else {}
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
        return _fail("ibama", "nenhum recurso CSV de autos do IBAMA encontrado no dados.gov.br")
    host = urlsplit(resource_url).netloc
    csv_result, csv_error = _fetch(
        fetch, resource_url, "ibama", host,
        headers={"Accept": "text/csv, */*"},
        max_bytes=_MAX_CSV_BYTES,
    )
    if csv_error is not None or csv_result is None:
        return csv_error or {"source": "ibama", "ok": False, "error": "erro desconhecido"}
    rows, parse_error = _csv_rows(csv_result.body, "ibama")
    if parse_error is not None:
        return parse_error
    needle = term.lower()
    autos: list[dict[str, Any]] = []
    for row in rows:
        haystack = " ".join(str(v) for v in row.values() if v is not None).lower()
        if needle not in haystack:
            continue
        row_uf = _pick(row, "uf", "estado")
        if state and row_uf and row_uf.upper() != state:
            continue
        autos.append({
            "auto": _pick(row, "auto", "numero", "processo"),
            "infrator": _pick(row, "infrator", "autuado", "nome"),
            "data": _pick(row, "data", "data_auto", "data_infracao", "data_infração"),
            "valor": _float(_pick(row, "valor", "multa")),
            "uf": row_uf,
        })
        if len(autos) >= count:
            break
    out = {"source": "ibama", "ok": True, "total": len(autos), "autos": autos}
    return _with_rate_limit(out, csv_result)


# ---------------------------------------------------------------------------
# 10. TerraBrasilis — DETER e PRODES via WFS público (sem chave)
# ---------------------------------------------------------------------------

def _terrabrasilis_wfs(
    fetcher: Callable[..., FetchResult],
    type_name: str,
    cql_filter: str | None,
    count: int,
) -> tuple[list[dict[str, Any]], FetchResult | None, dict[str, Any] | None]:
    """Consulta WFS GeoJSON do TerraBrasilis; devolve (feições, resultado, erro)."""
    params: dict[str, str] = {
        "service": "WFS",
        "version": "1.0.0",
        "request": "GetFeature",
        "typeName": type_name,
        "outputFormat": "application/json",
        "maxFeatures": str(count),
    }
    if cql_filter:
        params["CQL_FILTER"] = cql_filter
    url = "https://terrabrasilis.dpi.inpe.br/geoserver/ows?" + urlencode(params)
    data, result, error = _fetch_json(
        fetcher, url, "terrabrasilis", TERRABRASILIS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return [], None, error
    if not isinstance(data, dict):
        return [], None, _fail("terrabrasilis", "o TerraBrasilis devolveu um JSON inesperado", result)
    features = _list(data.get("features"))
    return [f for f in features if isinstance(f, dict)], result, None


def osint_env_terrabrasilis_deter(
    data_inicial: str,
    data_final: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista alertas DETER de desmatamento por período (TerraBrasilis).

    Datas no formato AAAA-MM-DD. Devolve ``{"source", "ok", "alertas":
    [...]}`` com data, área em hectares e município. Camada e filtro CQL a
    confirmar no provedor.
    """
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    count = _require_limit(limit)
    cql = f"view_date BETWEEN '{start}' AND '{end}'"
    features, result, error = _terrabrasilis_wfs(
        _resolve_fetcher(fetcher), "deter:deter_amz", cql, count,
    )
    if error is not None or result is None:
        return error or {"source": "terrabrasilis", "ok": False, "error": "erro desconhecido"}
    alertas = []
    for feature in features:
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        alertas.append({
            "data": _str(props.get("view_date")),
            "area_ha": _float(props.get("area")),
            "municipio": _str(props.get("municipality")),
            "estado": _str(props.get("state")),
            "classe": _str(props.get("classname")),
        })
    out = {"source": "terrabrasilis", "ok": True, "alertas": alertas}
    return _with_rate_limit(out, result)


def osint_env_terrabrasilis_prodes(
    ano: int,
    estado: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve as taxas PRODES de desmatamento por ano e estado.

    Agrega as feições do ano por estado e soma a área em km². Devolve
    ``{"source", "ok", "taxas": [...]}`` com ano, estado e área em km².
    Camada e filtro CQL a confirmar no provedor.
    """
    year = _require_year(ano, "ano")
    count = _require_limit(limit)
    cql = f"year = {year}"
    if estado is not None:
        code = _require_text(estado, "estado", max_len=2).upper()
        if not re.match(r"\A[A-Z]{2}\Z", code):
            raise ValidationError("estado precisa ser a sigla de 2 letras")
        cql += f" AND state = '{code}'"
    features, result, error = _terrabrasilis_wfs(
        _resolve_fetcher(fetcher), "prodes:prodes_amz", cql, count * 10,
    )
    if error is not None or result is None:
        return error or {"source": "terrabrasilis", "ok": False, "error": "erro desconhecido"}
    totals: dict[str, float] = {}
    for feature in features:
        props = feature.get("properties") if isinstance(feature.get("properties"), dict) else {}
        state = _str(props.get("state")) or "?"
        area = _float(props.get("area_km")) or _float(props.get("area"))
        if area is None:
            continue
        totals[state] = totals.get(state, 0.0) + area
    taxas = [
        {"ano": year, "estado": state, "area_km2": round(total, 2)}
        for state, total in sorted(totals.items())
    ][:count]
    out = {"source": "terrabrasilis", "ok": True, "taxas": taxas}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 11. INPE Queimadas — focos de queimada (endpoint a confirmar)
# ---------------------------------------------------------------------------

def osint_env_queimadas_focos(
    uf: str,
    data_inicial: str,
    data_final: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista focos de queimada do INPE por UF e período.

    Endpoint de dados abertos do INPE Queimadas (a confirmar no provedor).
    Devolve ``{"source", "ok", "focos": [...]}`` com data, município e
    satélite.
    """
    state = _require_text(uf, "uf", max_len=2).upper()
    if not re.match(r"\A[A-Z]{2}\Z", state):
        raise ValidationError("uf precisa ser a sigla de 2 letras")
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    count = _require_limit(limit)
    params = {
        "ano": start[:4],
        "estado": state,
        "formato": "json",
        "inicio": start,
        "fim": end,
    }
    url = "https://queimadas.dgi.inpe.br/queimadas/bdqueimadas?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "queimadas", QUEIMADAS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "queimadas", "ok": False, "error": "erro desconhecido"}
    items: list[dict[str, Any]] = []
    if isinstance(data, dict):
        items = _list(data.get("focos")) or _list(data.get("results")) or _list(data.get("data"))
    elif isinstance(data, list):
        items = [i for i in data if isinstance(i, dict)]
    else:
        return _fail("queimadas", "o INPE Queimadas devolveu um JSON inesperado", result)
    focos = [
        {
            "data": _str(i.get("data")) or _str(i.get("date")),
            "municipio": _str(i.get("municipio")) or _str(i.get("municipality")),
            "satelite": _str(i.get("satelite")) or _str(i.get("satellite")),
            "uf": _str(i.get("uf")) or state,
        }
        for i in items[:count] if isinstance(i, dict)
    ]
    out = {"source": "queimadas", "ok": True, "focos": focos}
    return _with_rate_limit(out, result)
