"""Espaço para OSINT (expansão *INT — módulo xint_osint_space).

Conectores públicos de leitura para lançamentos, satélites e corpos menores:
Launch Library 2 (The Space Devs), SpaceX API, Open Notify (ISS), JPL SBDB
e SatNOGS.

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Nenhuma chave de API é usada aqui; nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Ressalva: o Open Notify não devolve altitude nem velocidade da ISS — a
função de posição devolve lat/lon/timestamp e ``None`` nesses dois campos.
A NASA Image and Video Library está no manifesto como fonte do módulo, mas
nenhuma função do manifesto a usa; ela não foi implementada aqui (nada além
do manifesto).

Limitação LGPD: tudo aqui usa só dados públicos de espaço (lançamentos,
foguetes, satélites, asteroides, posição da ISS, observações de rádio
amador). Nada aqui acessa dado restrito, burla autenticação ou identifica
pessoas fora do contexto público da fonte; trate qualquer dado pessoal que
apareça nos resultados como dado público sujeito à LGPD, sem enriquecimento
com outras bases e sem doxxing.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "osint_space_launch_library_upcoming",
    "osint_space_launch_library_detail",
    "osint_space_spacex_launches",
    "osint_space_spacex_rocket",
    "osint_space_spacex_starlink",
    "osint_space_iss_position",
    "osint_space_iss_people",
    "osint_space_asteroid_sbdb",
    "osint_space_asteroid_close_approach",
    "osint_space_satnogs_observations",
]

SOURCES: dict[str, dict[str, Any]] = {
    "launch_library": {
        "name": "Launch Library 2 (The Space Devs)",
        "url": "https://thespacedevs.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_space_launch_library_upcoming",
            "osint_space_launch_library_detail",
        ],
    },
    "spacex": {
        "name": "SpaceX API",
        "url": "https://api.spacexdata.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_space_spacex_launches",
            "osint_space_spacex_rocket",
            "osint_space_spacex_starlink",
        ],
    },
    "open_notify": {
        "name": "Open Notify",
        "url": "https://api.open-notify.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_space_iss_position",
            "osint_space_iss_people",
        ],
    },
    "sbdb": {
        "name": "JPL SBDB (Small-Body Database)",
        "url": "https://ssd-api.jpl.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_space_asteroid_sbdb",
            "osint_space_asteroid_close_approach",
        ],
    },
    "satnogs": {
        "name": "SatNOGS DB",
        "url": "https://network.satnogs.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_space_satnogs_observations"],
    },
    "nasa_images": {
        "name": "NASA Image and Video Library",
        "url": "https://images-api.nasa.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (sem função no manifesto)",
        "functions": [],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

LAUNCH_LIBRARY_HOST = "ll.thespacedevs.com"
SPACEX_HOST = "api.spacexdata.com"
OPEN_NOTIFY_HOST = "api.open-notify.org"
SBDB_HOST = "ssd-api.jpl.nasa.gov"
SATNOGS_HOST = "network.satnogs.org"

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
# 1. Launch Library 2 — lançamentos (sem chave)
# ---------------------------------------------------------------------------

def _launch_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um lançamento do Launch Library 2 num dicionário estável."""
    rocket = item.get("rocket") if isinstance(item.get("rocket"), dict) else {}
    config = rocket.get("configuration") if isinstance(rocket.get("configuration"), dict) else {}
    pad = item.get("pad") if isinstance(item.get("pad"), dict) else {}
    location = pad.get("location") if isinstance(pad.get("location"), dict) else {}
    provider = item.get("launch_service_provider") if isinstance(item.get("launch_service_provider"), dict) else {}
    mission = item.get("mission") if isinstance(item.get("mission"), dict) else {}
    orbit = mission.get("orbit") if isinstance(mission.get("orbit"), dict) else {}
    status = item.get("status") if isinstance(item.get("status"), dict) else {}
    return {
        "id": _str(item.get("id")),
        "nome": _str(item.get("name")),
        "data": _str(item.get("net")),
        "foguete": _str(config.get("full_name")) or _str(config.get("name")),
        "plataforma": _str(pad.get("name")),
        "local": _str(location.get("name")),
        "agencia": _str(provider.get("name")),
        "missao": _str(mission.get("name")),
        "orbita": _str(orbit.get("name")),
        "status": _str(status.get("name")),
    }


def osint_space_launch_library_upcoming(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os próximos lançamentos no mundo (Launch Library 2).

    Devolve ``{"source", "ok", "total", "lancamentos": [...]}`` com nome,
    data, foguete, plataforma e agência.
    """
    count = _require_limit(limit)
    params = {"limit": str(count), "ordering": "net"}
    url = "https://ll.thespacedevs.com/2.2.0/launch/upcoming/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "launch_library", LAUNCH_LIBRARY_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "launch_library", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("launch_library", "o Launch Library devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    out = {
        "source": "launch_library",
        "ok": True,
        "total": _int(data.get("count")),
        "lancamentos": [_launch_summary(i) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


def osint_space_launch_library_detail(
    launch_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um lançamento por ID (Launch Library 2).

    Devolve ``{"source", "ok", "lancamento": {...}}`` com missão, órbita e
    resultado.
    """
    ident = _require_text(launch_id, "launch_id", max_len=100)
    url = "https://ll.thespacedevs.com/2.2.0/launch/" + quote(ident, safe="") + "/"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "launch_library", LAUNCH_LIBRARY_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "launch_library", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("launch_library", "o Launch Library devolveu um JSON inesperado", result)
    out = {"source": "launch_library", "ok": True, "lancamento": _launch_summary(data)}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. SpaceX — lançamentos, foguetes e Starlink (sem chave)
# ---------------------------------------------------------------------------

def _spacex_launch_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um lançamento SpaceX num dicionário estável."""
    return {
        "id": _str(item.get("id")),
        "nome": _str(item.get("name")),
        "data": _str(item.get("date_utc")),
        "sucesso": bool(item.get("success")) if "success" in item else None,
        "foguete": _str(item.get("rocket")),
        "detalhes": _str(item.get("details")),
    }


def osint_space_spacex_launches(
    tipo: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista lançamentos SpaceX (passados ou futuros).

    ``tipo`` é ``"past"`` ou ``"upcoming"`` (padrão: ``"upcoming"``). Devolve
    ``{"source", "ok", "lancamentos": [...]}`` com nome, data, sucesso e
    foguete.
    """
    kind = "upcoming"
    if tipo is not None:
        kind = _require_text(tipo, "tipo", max_len=20).lower()
        if kind not in ("past", "upcoming"):
            raise ValidationError("tipo precisa ser 'past' ou 'upcoming'")
    count = _require_limit(limit)
    url = f"https://api.spacexdata.com/v4/launches/{kind}"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "spacex", SPACEX_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "spacex", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("spacex", "a SpaceX API devolveu um JSON inesperado", result)
    items = [i for i in data if isinstance(i, dict)][:count]
    out = {
        "source": "spacex",
        "ok": True,
        "lancamentos": [_spacex_launch_summary(i) for i in items],
    }
    return _with_rate_limit(out, result)


def osint_space_spacex_rocket(
    rocket_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um foguete SpaceX por ID.

    Devolve ``{"source", "ok", "foguete": {...}}`` com nome, altura, massa e
    motores.
    """
    ident = _require_text(rocket_id, "rocket_id", max_len=100)
    url = "https://api.spacexdata.com/v4/rockets/" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "spacex", SPACEX_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "spacex", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("spacex", "a SpaceX API devolveu um JSON inesperado", result)
    height = data.get("height") if isinstance(data.get("height"), dict) else {}
    mass = data.get("mass") if isinstance(data.get("mass"), dict) else {}
    engines = data.get("engines") if isinstance(data.get("engines"), dict) else {}
    out = {
        "source": "spacex",
        "ok": True,
        "foguete": {
            "id": _str(data.get("id")),
            "nome": _str(data.get("name")),
            "altura_m": _float(height.get("meters")),
            "massa_kg": _float(mass.get("kg")),
            "motores": _int(engines.get("number")),
            "tipo_motor": _str(engines.get("type")),
            "primeiro_voo": _str(data.get("first_flight")),
            "ativo": bool(data.get("active")) if "active" in data else None,
        },
    }
    return _with_rate_limit(out, result)


def osint_space_spacex_starlink(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista satélites Starlink (com contagem por versão).

    Devolve ``{"source", "ok", "total", "por_versao", "satelites": [...]}``
    com id, versão e lançamento.
    """
    count = _require_limit(limit)
    body = json.dumps({"query": {}, "options": {"limit": count}}).encode("utf-8")
    url = "https://api.spacexdata.com/v4/starlink/query"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "spacex", SPACEX_HOST,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if error is not None or result is None:
        return error or {"source": "spacex", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("spacex", "a SpaceX API devolveu um JSON inesperado", result)
    items = _list(data.get("docs"))
    satellites = []
    per_version: dict[str, int] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        version = _str(item.get("version")) or "desconhecida"
        per_version[version] = per_version.get(version, 0) + 1
        satellites.append({
            "id": _str(item.get("id")),
            "versao": version,
            "lancamento": _str(item.get("launch")),
            "altura_km": _float(item.get("height_km")),
            "velocidade_kms": _float(item.get("velocity_kms")),
        })
    out = {
        "source": "spacex",
        "ok": True,
        "total": _int(data.get("totalDocs")),
        "por_versao": per_version,
        "satelites": satellites,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. Open Notify — posição da ISS e pessoas no espaço (sem chave)
# ---------------------------------------------------------------------------

def osint_space_iss_position(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve a posição atual da ISS (lat, lon e timestamp).

    O Open Notify não informa altitude nem velocidade — esses campos voltam
    ``None``. Devolve ``{"source", "ok", "iss": {...}}``.
    """
    url = "https://api.open-notify.org/iss-now.json"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "open_notify", OPEN_NOTIFY_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "open_notify", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("open_notify", "o Open Notify devolveu um JSON inesperado", result)
    position = data.get("iss_position") if isinstance(data.get("iss_position"), dict) else {}
    out = {
        "source": "open_notify",
        "ok": True,
        "iss": {
            "latitude": _float(position.get("latitude")),
            "longitude": _float(position.get("longitude")),
            "altitude_km": None,
            "velocidade_kms": None,
            "timestamp": _int(data.get("timestamp")),
        },
    }
    return _with_rate_limit(out, result)


def osint_space_iss_people(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as pessoas no espaço agora, por nave (Open Notify).

    Devolve ``{"source", "ok", "total", "pessoas": [...]}`` com nome e nave.
    """
    url = "https://api.open-notify.org/astros.json"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "open_notify", OPEN_NOTIFY_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "open_notify", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("open_notify", "o Open Notify devolveu um JSON inesperado", result)
    people = [
        {"nome": _str(p.get("name")), "nave": _str(p.get("craft"))}
        for p in _list(data.get("people")) if isinstance(p, dict)
    ]
    out = {
        "source": "open_notify",
        "ok": True,
        "total": _int(data.get("number")),
        "pessoas": people,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. JPL SBDB — asteroides, cometas e aproximações (sem chave)
# ---------------------------------------------------------------------------

def osint_space_asteroid_sbdb(
    designacao: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um asteroide/cometa por designação (JPL SBDB).

    Devolve ``{"source", "ok", "objeto": {...}}`` com nome, órbita, diâmetro
    e risco (potencialmente perigoso).
    """
    name = _require_text(designacao, "designacao")
    params = {"sstr": name, "phys-par": "true"}
    url = "https://ssd-api.jpl.nasa.gov/sbdb.api?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "sbdb", SBDB_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "sbdb", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("sbdb", "o SBDB devolveu um JSON inesperado", result)
    obj = data.get("object") if isinstance(data.get("object"), dict) else {}
    orbit = obj.get("orbit") if isinstance(obj.get("orbit"), dict) else {}
    elements = _list(orbit.get("elements"))
    orbit_data = {}
    for element in elements:
        if not isinstance(element, dict):
            continue
        label = _str(element.get("label"))
        if label:
            orbit_data[label] = _str(element.get("value"))
    phys = _list(obj.get("phys_par"))
    diameter = None
    for entry in phys:
        if isinstance(entry, dict) and _str(entry.get("name")) == "diameter":
            diameter = _str(entry.get("value"))
            break
    out = {
        "source": "sbdb",
        "ok": True,
        "objeto": {
            "nome": _str(obj.get("fullname")),
            "designacao": _str(obj.get("des")),
            "orbita": orbit_data or None,
            "diametro_km": _float(diameter),
            "potencialmente_perigoso": _str(obj.get("pha")),
            "classe_orbita": _str(orbit.get("orbit_class", {}).get("name")) if isinstance(orbit.get("orbit_class"), dict) else None,
        },
    }
    return _with_rate_limit(out, result)


def osint_space_asteroid_close_approach(
    data_inicial: str,
    data_final: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista aproximações próximas à Terra por período (JPL SBDB).

    Datas no formato AAAA-MM-DD. Devolve ``{"source", "ok", "total",
    "aproximacoes": [...]}`` com nome, data, distância e velocidade.
    """
    start = _require_date(data_inicial, "data_inicial")
    end = _require_date(data_final, "data_final")
    if start > end:
        raise ValidationError("data_inicial precisa ser anterior ou igual a data_final")
    count = _require_limit(limit)
    params = {
        "date-min": start,
        "date-max": end,
        "dist-max": "0.05",
        "body": "Earth",
    }
    url = "https://ssd-api.jpl.nasa.gov/cad.api?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "sbdb", SBDB_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "sbdb", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("sbdb", "o SBDB devolveu um JSON inesperado", result)
    fields = [str(f) for f in _list(data.get("fields"))]
    idx = {name: pos for pos, name in enumerate(fields)}
    approaches = []
    for row in _list(data.get("data"))[:count]:
        if not isinstance(row, list):
            continue
        def _get(name: str) -> Any:
            pos = idx.get(name)
            return row[pos] if pos is not None and pos < len(row) else None
        approaches.append({
            "nome": _str(_get("des")),
            "data": _str(_get("cd")),
            "distancia_au": _float(_get("dist")),
            "velocidade_kms": _float(_get("v_rel")),
            "diametro_km": _float(_get("diameter")),
        })
    out = {
        "source": "sbdb",
        "ok": True,
        "total": _int(data.get("count")),
        "aproximacoes": approaches,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. SatNOGS — observações de satélites (sem chave)
# ---------------------------------------------------------------------------

def osint_space_satnogs_observations(
    norad_id: int,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as observações recentes de um satélite (NORAD ID, SatNOGS).

    Devolve ``{"source", "ok", "observacoes": [...]}`` com id, data, estação
    e URL.
    """
    nid = _require_id(norad_id, "norad_id")
    count = _require_limit(limit)
    params = {"satellite": str(nid), "format": "json", "page_size": str(count)}
    url = "https://network.satnogs.org/api/observations/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "satnogs", SATNOGS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "satnogs", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, list):
        return _fail("satnogs", "o SatNOGS devolveu um JSON inesperado", result)
    observations = [
        {
            "id": _int(o.get("id")),
            "data": _str(o.get("start")) or _str(o.get("created")),
            "estacao": _str(o.get("ground_station")),
            "url": _str(o.get("client_url")) or _str(o.get("url")),
        }
        for o in data if isinstance(o, dict)
    ]
    out = {"source": "satnogs", "ok": True, "observacoes": observations}
    return _with_rate_limit(out, result)
