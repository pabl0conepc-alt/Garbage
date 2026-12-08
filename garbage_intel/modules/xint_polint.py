"""POLINT — inteligência política e parlamentar (área *INT).

Conectores públicos de leitura para fontes parlamentares: Open
Parliament (Parlamento do Canadá — projetos de lei e parlamentares),
IPU Parline (câmaras nacionais do mundo) e V-Dem (indicadores de
democracia por país e ano).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma fonte aqui exige chave. Erros
remotos (HTTP 429/403/404, JSON inválido, timeout) não levantam exceção:
a função devolve ``{"source": ..., "ok": False, "error": ...}``. Só
entrada local inválida levanta ``ValidationError``. Quando a fonte
devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit, quando
presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa só registros públicos de parlamentos e
indicadores agregados de democracia (projetos de lei, mandatos,
composição de câmaras, índices por país). Nada aqui identifica pessoas
fora do contexto público do mandato; trate qualquer dado pessoal que
apareça nos resultados como dado público sujeito à LGPD, sem
enriquecimento com outras bases e sem doxxing.

Notas de acesso (verificação ao vivo limitada nesta sessão):
- A documentação da API Parline (``data.ipu.org/data-tools/api/``)
  descreve as entidades, mas a página rastreada não expõe a URL base
  da API e ``/api/chambers`` devolveu 404 na checagem; por isso
  ``polint_ipu_parline_chamber`` lê a página pública de perfil da
  câmara (``data.ipu.org/parliament/<país>/<código>/``) e extrai os
  campos por rótulo.
- O V-Dem exige baixar o ZIP do dataset Country-Year Core
  (``v-dem.net/media/datasets/V-Dem-CY-Core-v<versão>.zip``); o
  download é limitado a 48 MB por chamada e o CSV é filtrado em
  streaming, sem carregar o dataset inteiro em memória.
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "polint_openparliament_bill",
    "polint_openparliament_mp",
    "polint_ipu_parline_chamber",
    "polint_vdem_indicators",
]

SOURCES: dict[str, dict[str, Any]] = {
    "openparliament": {
        "name": "Open Parliament (Canadá)",
        "url": "https://openparliament.ca",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "polint_openparliament_bill",
            "polint_openparliament_mp",
        ],
    },
    "ipu_parline": {
        "name": "IPU Parline",
        "url": "https://data.ipu.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["polint_ipu_parline_chamber"],
    },
    "vdem": {
        "name": "V-Dem",
        "url": "https://v-dem.net",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (download do dataset)",
        "functions": ["polint_vdem_indicators"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50
_VDEM_MAX_BYTES = 48 * 1024 * 1024

OPENPARLIAMENT_HOST = "api.openparliament.ca"
PARLINE_HOST = "data.ipu.org"
VDEM_HOST = "v-dem.net"

_BILL_NUMBER_RE = re.compile(r"\A[A-Z][A-Z0-9]*-\d+[A-Z]?\Z")
_CHAMBER_CODE_RE = re.compile(r"\A[A-Z]{2}-[A-Z]{2}\d{2}\Z")
_SESSION_RE = re.compile(r"\A\d{2}-\d\Z")

_VDEM_DEFAULT_INDICATORS = (
    "v2x_polyarchy",
    "v2x_libdem",
    "v2x_partipdem",
    "v2x_delibdem",
    "v2x_egaldem",
)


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
# 1. Open Parliament (Canadá) — projetos de lei e parlamentares
# ---------------------------------------------------------------------------

_OPENPARLIAMENT_HEADERS = {
    "Accept": "application/json",
    "API-Version": "v1",
}


def _openparliament_bill_summary(bill: dict[str, Any]) -> dict[str, Any]:
    """Resume um projeto de lei do Open Parliament."""
    sponsor = bill.get("sponsor") if isinstance(bill.get("sponsor"), dict) else {}
    return {
        "number": _str(bill.get("number")),
        "session": _str(bill.get("session")),
        "name": _str(_pick(bill, "name", "short_title")),
        "short_title": _str(bill.get("short_title")),
        "sponsor": _str(sponsor.get("name")) or _str(bill.get("sponsor_name")),
        "sponsor_url": _str(sponsor.get("url")),
        "status": _str(bill.get("status")),
        "introduced": _str(bill.get("introduced")),
        "url": _str(bill.get("url")),
    }


def polint_openparliament_bill(
    term: str,
    session: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Projeto de lei do Parlamento do Canadá por número ou termo.

    Se ``term`` for um número de projeto (ex.: ``"C-6"``) e ``session``
    for informada (ex.: ``"44-1"``), busca o projeto direto. Senão,
    lista os projetos da sessão (ou da sessão atual) e filtra por
    número ou título contendo o termo. Devolve ``{"source", "ok",
    "bills": [...]}``.
    """
    query = _require_text(term, "term")
    count = _require_limit(limit)
    session_v: str | None = None
    if session is not None:
        session_v = _require_text(session, "session", max_len=10)
        if not _SESSION_RE.match(session_v):
            raise ValidationError("session inválida: esperado NN-N (ex.: 44-1)")
    resolved = _resolve_fetcher(fetcher)
    if _BILL_NUMBER_RE.match(query.upper()) and session_v is not None:
        url = (
            "https://api.openparliament.ca/bills/"
            + quote(session_v, safe="")
            + "/"
            + quote(query.upper(), safe="")
            + "/?format=json"
        )
        data, result, error = _fetch_json(
            resolved, url, "openparliament", OPENPARLIAMENT_HOST,
            headers=_OPENPARLIAMENT_HEADERS,
        )
        if error is not None or result is None:
            return error or {"source": "openparliament", "ok": False, "error": "erro desconhecido"}
        if not isinstance(data, dict):
            return _fail("openparliament", "o Open Parliament devolveu um JSON inesperado", result)
        out = {
            "source": "openparliament",
            "ok": True,
            "bills": [_openparliament_bill_summary(data)],
        }
        return _with_rate_limit(out, result)
    params: dict[str, str] = {"format": "json", "limit": "50", "offset": "0"}
    if session_v is not None:
        params["session"] = session_v
    url = "https://api.openparliament.ca/bills/?" + urlencode(params)
    data, result, error = _fetch_json(
        resolved, url, "openparliament", OPENPARLIAMENT_HOST,
        headers=_OPENPARLIAMENT_HEADERS,
    )
    if error is not None or result is None:
        return error or {"source": "openparliament", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openparliament", "o Open Parliament devolveu um JSON inesperado", result)
    objects = data.get("objects") if isinstance(data.get("objects"), list) else []
    needle = query.lower()
    bills = [
        _openparliament_bill_summary(b)
        for b in objects
        if isinstance(b, dict)
        and (
            needle in (_str(b.get("number")) or "").lower()
            or needle in (_str(_pick(b, "name", "short_title")) or "").lower()
        )
    ]
    out = {"source": "openparliament", "ok": True, "bills": bills[:count]}
    return _with_rate_limit(out, result)


def polint_openparliament_mp(
    name: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Parlamentar canadense por nome (mandatos, votos, discursos).

    Busca deputados por nome na API do Open Parliament. Devolve
    ``{"source", "ok", "politicians": [...]}`` com nome, partido,
    distrito (riding), província e links para o perfil (mandatos,
    votos e discursos ficam na página do parlamentar).
    """
    query = _require_text(name, "name")
    count = _require_limit(limit)
    params = {"name": query, "format": "json", "limit": str(count)}
    url = "https://api.openparliament.ca/politicians/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "openparliament", OPENPARLIAMENT_HOST,
        headers=_OPENPARLIAMENT_HEADERS,
    )
    if error is not None or result is None:
        return error or {"source": "openparliament", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openparliament", "o Open Parliament devolveu um JSON inesperado", result)
    objects = data.get("objects") if isinstance(data.get("objects"), list) else []
    politicians: list[dict[str, Any]] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        memberships = obj.get("memberships") if isinstance(obj.get("memberships"), list) else []
        politicians.append(
            {
                "name": _str(obj.get("name")),
                "slug": _str(obj.get("slug")),
                "party": _str(obj.get("party")),
                "riding": _str(obj.get("riding")),
                "province": _str(obj.get("province")),
                "url": _str(obj.get("url")),
                "current_member": obj.get("current_member"),
                "memberships": [
                    {
                        "label": _str(m.get("label")),
                        "start_date": _str(m.get("start_date")),
                        "end_date": _str(m.get("end_date")),
                    }
                    for m in memberships
                    if isinstance(m, dict)
                ],
            }
        )
    out = {"source": "openparliament", "ok": True, "politicians": politicians}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. IPU Parline — câmara de um país (página pública de perfil)
# ---------------------------------------------------------------------------

_PARLINE_LABELS: tuple[tuple[str, str], ...] = (
    ("parliament_name", "Parliament name"),
    ("chamber_name", "Chamber name"),
    ("structure", "Structure of parliament"),
    ("chamber_status", "Chamber status"),
    ("term_years", "Parliamentary term (years)"),
    ("statutory_members", "Statutory number of members"),
    ("current_members", "Current number of members"),
    ("women_percentage", "Percentage of women"),
    ("speaker", "Speaker"),
)


def _strip_html(html: str) -> str:
    """Remove tags e scripts de um HTML e normaliza o espaço em branco."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = text.replace("&nbsp;", " ").replace("&amp;", "&")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def _parline_extract(text: str) -> dict[str, Any]:
    """Extrai os campos da câmara do texto da página por rótulo."""
    found: list[tuple[int, str, str]] = []
    for key, label in _PARLINE_LABELS:
        pos = text.find(label)
        if pos >= 0:
            found.append((pos, key, label))
    found.sort()
    extracted: dict[str, Any] = {}
    for index, (pos, key, label) in enumerate(found):
        start = pos + len(label)
        end = found[index + 1][0] if index + 1 < len(found) else min(len(text), start + 300)
        raw = text[start:end].strip(" :\n\t")
        raw = re.sub(r"\s+", " ", raw).strip()
        extracted[key] = raw or None
    return extracted


def polint_ipu_parline_chamber(
    chamber_code: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Câmara de um país (composição, mandatos, última eleição) — IPU Parline.

    ``chamber_code`` é o código da câmara (ex.: ``"BR-LC01"`` para a
    Câmara dos Deputados do Brasil, ``"DE-LC01"`` para o Bundestag).
    Devolve ``{"source", "ok", "chamber_code", "chamber": {...}}`` com
    nome do parlamento e da câmara, estrutura, mandato, número de
    membros (estatutário e atual), percentual de mulheres e presidente
    da câmara.
    """
    code = _require_text(chamber_code, "chamber_code", max_len=20).upper()
    if not _CHAMBER_CODE_RE.match(code):
        raise ValidationError("chamber_code inválido: esperado CC-CC00 (ex.: BR-LC01)")
    country = code.split("-")[0]
    url = f"https://data.ipu.org/parliament/{country}/{code}/"
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "ipu_parline", PARLINE_HOST,
        headers={"Accept": "text/html,application/xhtml+xml"},
    )
    if error is not None or result is None:
        return error or {"source": "ipu_parline", "ok": False, "error": "erro desconhecido"}
    try:
        html = result.body.decode("utf-8")
    except UnicodeDecodeError:
        return _fail("ipu_parline", "a página do Parline não está em UTF-8", result)
    text = _strip_html(html)
    extracted = _parline_extract(text)
    if not extracted.get("chamber_name") and not extracted.get("parliament_name"):
        return _fail(
            "ipu_parline",
            f"câmara {code} não encontrada no Parline (página sem os campos esperados)",
            result,
        )
    chamber = {
        "parliament_name": extracted.get("parliament_name"),
        "chamber_name": extracted.get("chamber_name"),
        "structure": extracted.get("structure"),
        "chamber_status": extracted.get("chamber_status"),
        "term_years": _int(extracted.get("term_years")),
        "statutory_members": _int(extracted.get("statutory_members")),
        "current_members": _int(extracted.get("current_members")),
        "women_percentage": _float(
            (extracted.get("women_percentage") or "").replace("%", "").replace(",", ".")
        ),
        "speaker": extracted.get("speaker"),
        "page_url": url,
    }
    out = {"source": "ipu_parline", "ok": True, "chamber_code": code, "chamber": chamber}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. V-Dem — indicadores de democracia por país e ano (download)
# ---------------------------------------------------------------------------

def polint_vdem_indicators(
    country: str,
    year: int | None = None,
    indicators: list[str] | None = None,
    version: int = 16,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Indicadores de democracia V-Dem por país e ano (download).

    Baixa o ZIP do dataset Country-Year Core do V-Dem (versão
    ``version``, padrão 16) e filtra as linhas do país pedido
    (``country`` é o código de 3 letras, ex.: ``"BRA"``, ou o nome do
    país). ``indicators`` escolhe as variáveis; o padrão são os cinco
    índices de alto nível (poliarquia, democracia liberal,
    participativa, deliberativa e igualitária). ``year`` restringe a
    um ano; sem ele, devolve todos os anos disponíveis. Devolve
    ``{"source", "ok", "country", "version", "rows": [{"year",
    "indicators": {...}}]}``.
    """
    country_v = _require_text(country, "country", max_len=100)
    if version is None or isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValidationError("version precisa ser um inteiro maior que zero")
    if year is not None and (isinstance(year, bool) or not isinstance(year, int)):
        raise ValidationError("year precisa ser um inteiro")
    wanted: list[str] = list(indicators) if indicators else list(_VDEM_DEFAULT_INDICATORS)
    for name in wanted:
        if not isinstance(name, str) or not re.match(r"\A[a-z0-9_]+\Z", name):
            raise ValidationError(f"indicator inválido: {name!r}")
    url = f"https://v-dem.net/media/datasets/V-Dem-CY-Core-v{version}.zip"
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "vdem", VDEM_HOST,
        headers={"Accept": "application/zip"},
        max_bytes=_VDEM_MAX_BYTES,
        timeout=60.0,
    )
    if error is not None or result is None:
        return error or {"source": "vdem", "ok": False, "error": "erro desconhecido"}
    try:
        archive = zipfile.ZipFile(io.BytesIO(result.body))
    except zipfile.BadZipFile:
        return _fail("vdem", "o V-Dem devolveu um arquivo que não é um ZIP válido", result)
    csv_names = [name for name in archive.namelist() if name.lower().endswith(".csv")]
    if not csv_names:
        return _fail("vdem", "o ZIP do V-Dem não contém nenhum CSV", result)
    csv_name = max(csv_names, key=lambda n: archive.getinfo(n).file_size)
    try:
        with archive.open(csv_name) as handle:
            text_stream = io.TextIOWrapper(handle, encoding="utf-8-sig", errors="replace")
            reader = csv.DictReader(text_stream)
            headers = [h for h in (reader.fieldnames or []) if h]
            country_col = next(
                (h for h in ("country_text_id", "country_name") if h in headers), None
            )
            year_col = "year" if "year" in headers else None
            if country_col is None or year_col is None:
                return _fail("vdem", "o CSV do V-Dem não tem as colunas esperadas", result)
            missing = [name for name in wanted if name not in headers]
            rows: list[dict[str, Any]] = []
            needle = country_v.strip()
            for row in reader:
                if row.get(country_col) != needle and _str(row.get("country_name")) != needle:
                    continue
                row_year = _int(row.get(year_col))
                if row_year is None:
                    continue
                if year is not None and row_year != year:
                    continue
                values = {name: _float(row.get(name)) for name in wanted if name in headers}
                rows.append({"year": row_year, "indicators": values})
    except (csv.Error, OSError, EOFError) as exc:
        return _fail("vdem", f"falha ao ler o CSV do V-Dem: {exc}", result)
    rows.sort(key=lambda r: r["year"])
    out: dict[str, Any] = {
        "source": "vdem",
        "ok": True,
        "country": country_v,
        "year": year,
        "version": version,
        "indicators_requested": wanted,
        "rows": rows,
    }
    if missing:
        out["missing_indicators"] = missing
    return _with_rate_limit(out, result)
