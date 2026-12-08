"""Jurídico e legislação para OSINT (expansão *INT — módulo xint_osint_legal).

Conectores públicos de leitura para diários oficiais, processos, acórdãos e
legislação do Brasil, dos EUA, da UE e do Reino Unido: Querido Diário,
DataJud (CNJ), STJ, TST, TCU, normas.leg.br, CourtListener, EUR-Lex/CELLAR,
legislation.gov.uk, Federal Register e eCFR.

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Chaves de API só vêm de variáveis de ambiente
(``DATAJUD_API_KEY`` e, opcional, ``COURTLISTENER_API_TOKEN``); nenhuma chave
é fixada no código. Erros remotos (HTTP 429/403/404, JSON inválido, timeout)
não levantam exceção: a função devolve ``{"source": ..., "ok": False,
"error": ...}``. Só entrada local inválida levanta ``ValidationError``.
Quando a fonte devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit,
quando presentes) é registrado no retorno em ``rate_limit``.

Ressalvas: a API pública do DataJud exige chave gratuita obtida junto ao CNJ
(``DATAJUD_API_KEY``) — o manifesto a listava como sem chave, mas o cadastro
é obrigatório no provedor; sem a variável, as funções DataJud devolvem erro
explicando como obtê-la. Os endpoints do STJ, do TST e do TCU seguem a base
oficial listada no relatório de pesquisa e estão marcados como "a confirmar"
na documentação de cada função. CanLII foi excluído do manifesto (chave
obrigatória) e não está implementado aqui.

Limitação LGPD: tudo aqui usa só registros públicos (diários oficiais,
metadados de processos, acórdãos e normas publicados). O DataJud devolve só
metadados, sem o teor do processo. Nada aqui acessa dado restrito, burla
autenticação ou identifica pessoas fora do contexto público da fonte; trate
qualquer dado pessoal que apareça nos resultados como dado público sujeito à
LGPD, sem enriquecimento com outras bases e sem doxxing.
"""

from __future__ import annotations

import json
import os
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
    "osint_legal_querido_diario_search",
    "osint_legal_querido_diario_territory",
    "osint_legal_datajud_search",
    "osint_legal_datajud_process",
    "osint_legal_stj_acordao_search",
    "osint_legal_tst_acordao_search",
    "osint_legal_tcu_acordao_search",
    "osint_legal_normas_search",
    "osint_legal_norma_text",
    "osint_legal_cnj_number_validate",
    "osint_legal_cnj_number_parse",
    "osint_legal_courtlistener_search",
    "osint_legal_courtlistener_opinion",
    "osint_legal_eurlex_search",
    "osint_legal_uk_legislation_search",
    "osint_legal_federal_register_search",
    "osint_legal_ecfr_section",
]

SOURCES: dict[str, dict[str, Any]] = {
    "querido_diario": {
        "name": "Querido Diário (OKBR)",
        "url": "https://api.queridodiario.ok.org.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_legal_querido_diario_search",
            "osint_legal_querido_diario_territory",
        ],
    },
    "datajud": {
        "name": "DataJud CNJ (API pública)",
        "url": "https://api-publica.datajud.cnj.jus.br",
        "needs_key": True,
        "free_tier": "Grátis com chave via cadastro no CNJ (DATAJUD_API_KEY)",
        "functions": [
            "osint_legal_datajud_search",
            "osint_legal_datajud_process",
        ],
    },
    "stj": {
        "name": "STJ Dados Abertos",
        "url": "https://dadosabertos.web.stj.jus.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_stj_acordao_search"],
    },
    "tst": {
        "name": "TST Jurisprudência",
        "url": "https://jurisprudencia-backend2.tst.jus.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_tst_acordao_search"],
    },
    "tcu": {
        "name": "TCU Dados Abertos",
        "url": "https://contas.tcu.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_tcu_acordao_search"],
    },
    "normas_leg": {
        "name": "normas.leg.br (Senado)",
        "url": "https://normas.leg.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "osint_legal_normas_search",
            "osint_legal_norma_text",
        ],
    },
    "courtlistener": {
        "name": "CourtListener (Free Law Project)",
        "url": "https://courtlistener.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; token opcional (COURTLISTENER_API_TOKEN) aumenta o limite",
        "functions": [
            "osint_legal_courtlistener_search",
            "osint_legal_courtlistener_opinion",
        ],
    },
    "eurlex": {
        "name": "EUR-Lex / CELLAR",
        "url": "https://publications.europa.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_eurlex_search"],
    },
    "uk_legislation": {
        "name": "legislation.gov.uk",
        "url": "https://legislation.gov.uk",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_uk_legislation_search"],
    },
    "federal_register": {
        "name": "Federal Register (EUA)",
        "url": "https://federalregister.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_federal_register_search"],
    },
    "ecfr": {
        "name": "eCFR (EUA)",
        "url": "https://ecfr.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["osint_legal_ecfr_section"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

QUERIDO_DIARIO_HOST = "api.queridodiario.ok.org.br"
DATAJUD_HOST = "api-publica.datajud.cnj.jus.br"
STJ_HOST = "dadosabertos.web.stj.jus.br"
TST_HOST = "jurisprudencia-backend2.tst.jus.br"
TCU_HOST = "contas.tcu.gov.br"
NORMAS_HOST = "normas.leg.br"
COURTLISTENER_HOST = "www.courtlistener.com"
EURLEX_HOST = "publications.europa.eu"
UK_LEGISLATION_HOST = "www.legislation.gov.uk"
FEDERAL_REGISTER_HOST = "www.federalregister.gov"
ECFR_HOST = "www.ecfr.gov"

_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

_CNJ_SEGMENTS = {
    "1": "Supremo Tribunal Federal",
    "2": "Conselho Nacional de Justiça",
    "3": "Superior Tribunal de Justiça",
    "4": "Justiça Federal",
    "5": "Justiça do Trabalho",
    "6": "Justiça Eleitoral",
    "7": "Justiça Militar da União",
    "8": "Justiça dos Estados e do Distrito Federal",
    "9": "Justiça Militar Estadual",
}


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


def _require_key(env_name: str) -> str | None:
    """Lê uma chave de API do ambiente; None quando ausente ou vazia."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _missing_key(source: str, env_name: str, detalhe: str = "") -> dict[str, Any]:
    """Retorno de erro padrão para chave de API ausente."""
    msg = f"chave de API ausente: defina a variável de ambiente {env_name}"
    if detalhe:
        msg += f" ({detalhe})"
    return {"source": source, "ok": False, "error": msg}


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


def _list(value: Any) -> list[Any]:
    """Normaliza um valor para lista (vazia quando não for lista)."""
    return value if isinstance(value, list) else []


def _cnj_digits(numero: Any) -> str:
    """Normaliza um número CNJ para 20 dígitos; levanta ValidationError."""
    if not isinstance(numero, str):
        raise ValidationError("numero_cnj precisa ser uma string")
    digits = re.sub(r"\D", "", numero)
    if len(digits) != 20:
        raise ValidationError("numero_cnj precisa ter 20 dígitos (NNNNNNN-DD.AAAA.J.TR.OOOO)")
    return digits


# ---------------------------------------------------------------------------
# 1. Querido Diário — diários oficiais municipais (sem chave)
# ---------------------------------------------------------------------------

def _querido_diario_gazette(item: dict[str, Any]) -> dict[str, Any]:
    """Resume uma edição de diário do Querido Diário num dicionário estável."""
    urls = item.get("file_urls") if isinstance(item.get("file_urls"), list) else []
    excerpts = item.get("excerpts") if isinstance(item.get("excerpts"), list) else []
    trecho = None
    if excerpts and isinstance(excerpts[0], dict):
        trecho = _str(excerpts[0].get("excerpt")) or _str(excerpts[0].get("text"))
    elif excerpts and isinstance(excerpts[0], str):
        trecho = excerpts[0].strip() or None
    return {
        "territory_id": _str(item.get("territory_id")),
        "data": _str(item.get("date")),
        "edicao": _str(item.get("edition_number")),
        "extra": bool(item.get("is_extra_edition")) if "is_extra_edition" in item else None,
        "trecho": trecho,
        "url": _str(urls[0]) if urls else _str(item.get("file_url")),
    }


def _querido_diario_fetch(
    fetcher: Callable[..., FetchResult],
    params: dict[str, str],
) -> dict[str, Any]:
    """GET do endpoint de gazettes do Querido Diário; devolve o retorno padrão."""
    url = "https://api.queridodiario.ok.org.br/api/gazettes?" + urlencode(params)
    data, result, error = _fetch_json(
        fetcher, url, "querido_diario", QUERIDO_DIARIO_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "querido_diario", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("querido_diario", "o Querido Diário devolveu um JSON inesperado", result)
    gazettes = _list(data.get("gazettes"))
    out = {
        "source": "querido_diario",
        "ok": True,
        "total": _int(data.get("total_gazettes")),
        "gazettes": [_querido_diario_gazette(g) for g in gazettes if isinstance(g, dict)],
    }
    return _with_rate_limit(out, result)


def osint_legal_querido_diario_search(
    query: str,
    territory_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca textual em diários oficiais municipais por termo.

    ``territory_id`` é o código IBGE do município (7 dígitos); ``since`` e
    ``until`` são datas AAAA-MM-DD. Devolve
    ``{"source", "ok", "total", "gazettes": [...]}`` com município (código
    IBGE), data, edição, trecho e URL do arquivo.
    """
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params: dict[str, str] = {"querystring": term, "size": str(count), "page": "1"}
    if territory_id is not None:
        tid = _require_text(territory_id, "territory_id", max_len=20)
        if not re.match(r"\A\d{7}\Z", tid):
            raise ValidationError("territory_id precisa ser o código IBGE (7 dígitos)")
        params["territory_ids"] = tid
    if since is not None:
        params["since"] = _require_date(since, "since")
    if until is not None:
        params["until"] = _require_date(until, "until")
    return _querido_diario_fetch(_resolve_fetcher(fetcher), params)


def osint_legal_querido_diario_territory(
    territory_id: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista as edições recentes do diário de um município (código IBGE).

    Devolve ``{"source", "ok", "total", "gazettes": [...]}`` com data, edição
    e URL do arquivo.
    """
    tid = _require_text(territory_id, "territory_id", max_len=20)
    if not re.match(r"\A\d{7}\Z", tid):
        raise ValidationError("territory_id precisa ser o código IBGE (7 dígitos)")
    count = _require_limit(limit)
    params = {"territory_ids": tid, "size": str(count), "page": "1"}
    return _querido_diario_fetch(_resolve_fetcher(fetcher), params)


# ---------------------------------------------------------------------------
# 2. DataJud (CNJ) — metadados de processos (chave grátis: DATAJUD_API_KEY)
# ---------------------------------------------------------------------------

def _datajud_headers(key: str) -> dict[str, str]:
    """Cabeçalhos da API pública do DataJud."""
    return {"Accept": "application/json", "Authorization": f"APIKey {key}"}


def _datajud_hit_summary(hit: dict[str, Any]) -> dict[str, Any]:
    """Resume um processo do DataJud (só metadados, sem teor)."""
    src = hit.get("_source") if isinstance(hit.get("_source"), dict) else hit
    classe = src.get("classe") if isinstance(src.get("classe"), dict) else {}
    assuntos = _list(src.get("assuntos"))
    movimentos = _list(src.get("movimentos"))
    ultimo = movimentos[-1] if movimentos and isinstance(movimentos[-1], dict) else {}
    return {
        "numero": _str(src.get("numeroProcesso")),
        "tribunal": _str(src.get("tribunal")),
        "classe": _str(classe.get("nome")),
        "assuntos": [
            _str(a.get("nome")) for a in assuntos
            if isinstance(a, dict) and _str(a.get("nome"))
        ],
        "data_ajuizamento": _str(src.get("dataAjuizamento")),
        "ultima_movimentacao": _str(ultimo.get("nome")),
        "data_ultima_movimentacao": _str(ultimo.get("dataHora")),
    }


def osint_legal_datajud_search(
    tribunal: str,
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca metadados de processos por tribunal e termo (só metadados).

    Exige ``DATAJUD_API_KEY`` no ambiente (chave gratuita obtida junto ao
    CNJ). ``tribunal`` é a sigla (ex.: ``"TJSP"``, ``"TRF3"``, ``"TST"``).
    Devolve ``{"source", "ok", "total", "processos": [...]}`` com número,
    tribunal, classe, assuntos e última movimentação.
    """
    key = _require_key("DATAJUD_API_KEY")
    if key is None:
        return _missing_key(
            "datajud", "DATAJUD_API_KEY",
            "chave gratuita obtida junto ao CNJ para a API pública do DataJud",
        )
    trib = _require_text(tribunal, "tribunal", max_len=20).upper()
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    body = json.dumps({
        "size": count,
        "query": {
            "bool": {
                "must": [
                    {"match": {"tribunal": trib}},
                    {"query_string": {"query": term}},
                ],
            },
        },
    }).encode("utf-8")
    url = "https://api-publica.datajud.cnj.jus.br/api/v1/producao"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "datajud", DATAJUD_HOST,
        method="POST",
        headers={**_datajud_headers(key), "Content-Type": "application/json"},
        body=body,
    )
    if error is not None or result is None:
        return error or {"source": "datajud", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("datajud", "o DataJud devolveu um JSON inesperado", result)
    hits = data.get("hits") if isinstance(data.get("hits"), dict) else {}
    total = hits.get("total")
    total_value = _int(total.get("value")) if isinstance(total, dict) else _int(total)
    items = _list(hits.get("hits"))
    out = {
        "source": "datajud",
        "ok": True,
        "total": total_value,
        "processos": [_datajud_hit_summary(h) for h in items if isinstance(h, dict)],
    }
    return _with_rate_limit(out, result)


def osint_legal_datajud_process(
    numero_cnj: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha um processo por número CNJ (metadados e movimentações).

    Exige ``DATAJUD_API_KEY`` no ambiente. Devolve
    ``{"source", "ok", "processo": {...}}`` com número, tribunal, classe,
    assuntos, datas e a lista de movimentações (nome e data/hora).
    """
    key = _require_key("DATAJUD_API_KEY")
    if key is None:
        return _missing_key(
            "datajud", "DATAJUD_API_KEY",
            "chave gratuita obtida junto ao CNJ para a API pública do DataJud",
        )
    digits = _cnj_digits(numero_cnj)
    formatted = (
        f"{digits[:7]}-{digits[7:9]}.{digits[9:13]}.{digits[13]}.{digits[14:16]}.{digits[16:]}"
    )
    url = "https://api-publica.datajud.cnj.jus.br/api/v1/processo/" + quote(formatted, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "datajud", DATAJUD_HOST,
        headers=_datajud_headers(key),
    )
    if error is not None or result is None:
        return error or {"source": "datajud", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("datajud", "o DataJud devolveu um JSON inesperado", result)
    src = data.get("_source") if isinstance(data.get("_source"), dict) else data
    summary = _datajud_hit_summary({"_source": src})
    movimentos = _list(src.get("movimentos"))
    summary["movimentacoes"] = [
        {"nome": _str(m.get("nome")), "data_hora": _str(m.get("dataHora"))}
        for m in movimentos if isinstance(m, dict)
    ]
    out = {"source": "datajud", "ok": True, "processo": summary}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. STJ — acórdãos (sem chave; endpoint a confirmar no provedor)
# ---------------------------------------------------------------------------

def _acordao_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um acórdão (STJ/TST/TCU) num dicionário estável."""
    return {
        "processo": _str(item.get("processo")) or _str(item.get("numero_processo"))
        or _str(item.get("numeroProcesso")),
        "relator": _str(item.get("relator")) or _str(item.get("ministro_relator")),
        "data": _str(item.get("data")) or _str(item.get("data_julgamento"))
        or _str(item.get("dataJulgamento")),
        "ementa": _str(item.get("ementa")),
        "teor_url": _str(item.get("teor_url")) or _str(item.get("inteiro_teor_url"))
        or _str(item.get("url")),
    }


def _acordao_list(data: Any) -> list[dict[str, Any]]:
    """Extrai a lista de acórdãos de respostas com chaves variadas."""
    if isinstance(data, list):
        return [i for i in data if isinstance(i, dict)]
    if isinstance(data, dict):
        for key in ("data", "resultados", "acordaos", "decisoes", "items", "results"):
            items = _list(data.get(key))
            if items:
                return [i for i in items if isinstance(i, dict)]
    return []


def osint_legal_stj_acordao_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca acórdãos do STJ por termo, com ementa e inteiro teor.

    Endpoint da base oficial de dados abertos do STJ (a confirmar no
    provedor). Devolve ``{"source", "ok", "acordaos": [...]}`` com processo,
    relator, data, ementa e URL do inteiro teor.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"termo": term, "limite": str(count)}
    url = "https://dadosabertos.web.stj.jus.br/api/v1/acordaos?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "stj", STJ_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "stj", "ok": False, "error": "erro desconhecido"}
    out = {
        "source": "stj",
        "ok": True,
        "acordaos": [_acordao_summary(i) for i in _acordao_list(data)],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. TST — acórdãos (sem chave; endpoint a confirmar no provedor)
# ---------------------------------------------------------------------------

def osint_legal_tst_acordao_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca acórdãos do TST por termo, com ementa e inteiro teor.

    Endpoint do backend de jurisprudência do TST (a confirmar no provedor).
    Devolve ``{"source", "ok", "acordaos": [...]}`` com processo, relator,
    data, ementa e URL do inteiro teor.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    body = json.dumps({"texto": term, "quantidade": count}).encode("utf-8")
    url = "https://jurisprudencia-backend2.tst.jus.br/jurisprudencia/pesquisa"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tst", TST_HOST,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        body=body,
    )
    if error is not None or result is None:
        return error or {"source": "tst", "ok": False, "error": "erro desconhecido"}
    out = {
        "source": "tst",
        "ok": True,
        "acordaos": [_acordao_summary(i) for i in _acordao_list(data)],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. TCU — acórdãos e decisões (sem chave; endpoint a confirmar no provedor)
# ---------------------------------------------------------------------------

def osint_legal_tcu_acordao_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca acórdãos e decisões do TCU por termo.

    Endpoint ORDS do TCU (a confirmar no provedor). Devolve
    ``{"source", "ok", "acordaos": [...]}`` com processo, relator, data e
    ementa.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"termo": term, "limite": str(count)}
    url = "https://contas.tcu.gov.br/ords/tcu/acordaos?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "tcu", TCU_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "tcu", "ok": False, "error": "erro desconhecido"}
    out = {
        "source": "tcu",
        "ok": True,
        "acordaos": [_acordao_summary(i) for i in _acordao_list(data)],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. normas.leg.br (Senado) — legislação federal (sem chave)
# ---------------------------------------------------------------------------

def osint_legal_normas_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca normas federais por termo (lei, decreto, emenda).

    Devolve ``{"source", "ok", "normas": [...]}`` com URN Lex, tipo, número,
    ano e ementa.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"q": term, "limit": str(count)}
    url = "https://normas.leg.br/api/search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "normas_leg", NORMAS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "normas_leg", "ok": False, "error": "erro desconhecido"}
    items = _acordao_list(data)
    if not items and isinstance(data, dict):
        items = _list(data.get("normas"))
    normas = [
        {
            "urn": _str(i.get("urn")) or _str(i.get("urn_lex")),
            "tipo": _str(i.get("tipo")) or _str(i.get("type")),
            "numero": _str(i.get("numero")) or _str(i.get("number")),
            "ano": _int(i.get("ano")) or _int(i.get("year")),
            "ementa": _str(i.get("ementa")) or _str(i.get("summary")),
        }
        for i in items if isinstance(i, dict)
    ]
    out = {"source": "normas_leg", "ok": True, "normas": normas}
    return _with_rate_limit(out, result)


def osint_legal_norma_text(
    urn: str,
    artigo: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve o texto integral de uma norma por URN Lex.

    ``artigo`` restringe o retorno a um artigo (ex.: ``"1"``). Devolve
    ``{"source", "ok", "norma": {"urn", "texto", "artigos": [...]}}``.
    """
    ident = _require_text(urn, "urn", max_len=300)
    url = "https://normas.leg.br/api/norma/" + quote(ident, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "normas_leg", NORMAS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "normas_leg", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("normas_leg", "o normas.leg.br devolveu um JSON inesperado", result)
    artigos = _list(data.get("artigos"))
    parsed = [
        {"numero": _str(a.get("numero")), "texto": _str(a.get("texto"))}
        for a in artigos if isinstance(a, dict)
    ]
    if artigo is not None:
        num = _require_text(artigo, "artigo", max_len=20)
        parsed = [a for a in parsed if a.get("numero") == num]
        if not parsed:
            return _fail("normas_leg", f"artigo {num!r} não encontrado na norma", result)
    out = {
        "source": "normas_leg",
        "ok": True,
        "norma": {
            "urn": _str(data.get("urn")) or ident,
            "texto": _str(data.get("texto")),
            "artigos": parsed,
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. Número CNJ — validação e decomposição (offline)
# ---------------------------------------------------------------------------

def osint_legal_cnj_number_validate(numero_cnj: str) -> dict[str, Any]:
    """Valida um número CNJ (formato + dígitos verificadores), offline.

    Formato ``NNNNNNN-DD.AAAA.J.TR.OOOO`` (20 dígitos). O dígito verificador
    segue a regra do CNJ: ``DD = 98 - (base mod 97)``, onde a base são os 18
    dígitos sem o DV. Devolve ``{"source", "ok", "valid", "reasons": [...]}``.
    """
    reasons: list[str] = []
    try:
        digits = _cnj_digits(numero_cnj)
    except ValidationError as exc:
        return {
            "source": "cnj_number",
            "ok": True,
            "valid": False,
            "reasons": [str(exc)],
        }
    base = digits[:7] + digits[9:13] + digits[13] + digits[14:16] + digits[16:]
    expected = 98 - (int(base) % 97)
    actual = int(digits[7:9])
    if expected != actual:
        reasons.append(
            f"dígitos verificadores inválidos: esperado {expected:02d}, encontrado {actual:02d}"
        )
    year = int(digits[9:13])
    if not 1900 <= year <= date.today().year + 1:
        reasons.append(f"ano fora do intervalo plausível: {year}")
    return {
        "source": "cnj_number",
        "ok": True,
        "valid": not reasons,
        "reasons": reasons,
    }


def osint_legal_cnj_number_parse(numero_cnj: str) -> dict[str, Any]:
    """Decompõe um número CNJ (segmento, tribunal, origem, ano, vara).

    Devolve ``{"source", "ok", "numero", "sequencial", "digito_verificador",
    "ano", "segmento", "segmento_nome", "tribunal", "origem"}``. O número
    precisa ser válido no formato; os dígitos verificadores não são
    conferidos aqui (use ``osint_legal_cnj_number_validate``).
    """
    digits = _cnj_digits(numero_cnj)
    segment = digits[13]
    return {
        "source": "cnj_number",
        "ok": True,
        "numero": (
            f"{digits[:7]}-{digits[7:9]}.{digits[9:13]}.{digits[13]}."
            f"{digits[14:16]}.{digits[16:]}"
        ),
        "sequencial": digits[:7],
        "digito_verificador": digits[7:9],
        "ano": _int(digits[9:13]),
        "segmento": segment,
        "segmento_nome": _CNJ_SEGMENTS.get(segment),
        "tribunal": digits[14:16],
        "origem": digits[16:],
    }


# ---------------------------------------------------------------------------
# 8. CourtListener — jurisprudência dos EUA (token opcional)
# ---------------------------------------------------------------------------

def _courtlistener_headers() -> dict[str, str]:
    """Cabeçalhos do CourtListener; token opcional via ambiente."""
    headers = {"Accept": "application/json"}
    token = _require_key("COURTLISTENER_API_TOKEN")
    if token is not None:
        headers["Authorization"] = f"Token {token}"
    return headers


def osint_legal_courtlistener_search(
    query: str,
    court: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca opiniões judiciais dos EUA por termo, tribunal e data.

    ``court`` é o código do tribunal (ex.: ``"scotus"``, ``"ca9"``).
    Devolve ``{"source", "ok", "count", "opinions": [...]}`` com id, caso,
    tribunal, data e trecho.
    """
    term = _require_text(query, "query")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "q": term,
        "type": "o",
        "order_by": "score desc",
        "page_size": str(count),
    }
    if court is not None:
        params["court"] = _require_text(court, "court", max_len=50)
    url = "https://www.courtlistener.com/api/rest/v4/search/?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "courtlistener", COURTLISTENER_HOST,
        headers=_courtlistener_headers(),
    )
    if error is not None or result is None:
        return error or {"source": "courtlistener", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("courtlistener", "o CourtListener devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    opinions = [
        {
            "id": _int(i.get("id")),
            "caso": _str(i.get("caseName")),
            "tribunal": _str(i.get("court")),
            "data": _str(i.get("dateFiled")),
            "snippet": _str(i.get("snippet")),
            "url": _str(i.get("absolute_url")),
        }
        for i in items if isinstance(i, dict)
    ]
    out = {
        "source": "courtlistener",
        "ok": True,
        "count": _int(data.get("count")),
        "opinions": opinions,
    }
    return _with_rate_limit(out, result)


def osint_legal_courtlistener_opinion(
    opinion_id: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalha uma opinião do CourtListener por ID, com texto e citações.

    Devolve ``{"source", "ok", "opinion": {...}}`` com caso, tribunal, data,
    texto e citações.
    """
    if isinstance(opinion_id, bool) or not isinstance(opinion_id, int) or opinion_id <= 0:
        raise ValidationError("opinion_id precisa ser um inteiro maior que zero")
    fetch = _resolve_fetcher(fetcher)
    url = f"https://www.courtlistener.com/api/rest/v4/opinions/{opinion_id}/"
    data, result, error = _fetch_json(
        fetch, url, "courtlistener", COURTLISTENER_HOST,
        headers=_courtlistener_headers(),
    )
    if error is not None or result is None:
        return error or {"source": "courtlistener", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("courtlistener", "o CourtListener devolveu um JSON inesperado", result)
    cluster_url = _str(data.get("cluster"))
    case_name = None
    court = None
    date_filed = None
    citations: list[str] = []
    if cluster_url and cluster_url.startswith("https://www.courtlistener.com/api/rest/v4/clusters/"):
        cluster, _, cluster_error = _fetch_json(
            fetch, cluster_url, "courtlistener", COURTLISTENER_HOST,
            headers=_courtlistener_headers(),
        )
        if cluster_error is None and isinstance(cluster, dict):
            case_name = _str(cluster.get("case_name"))
            court = _str(cluster.get("court"))
            date_filed = _str(cluster.get("date_filed"))
            citations = [
                _str(c.get("cite")) for c in _list(cluster.get("citations"))
                if isinstance(c, dict) and _str(c.get("cite"))
            ]
    plain = _str(data.get("plain_text")) or ""
    out = {
        "source": "courtlistener",
        "ok": True,
        "opinion": {
            "id": opinion_id,
            "caso": case_name,
            "tribunal": court,
            "data": date_filed,
            "texto": plain[:20000] if plain else None,
            "citacoes": citations,
        },
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 9. EUR-Lex / CELLAR — legislação e jurisprudência da UE via SPARQL
# ---------------------------------------------------------------------------

def osint_legal_eurlex_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca legislação e jurisprudência da UE por termo (SPARQL/CELLAR).

    Devolve ``{"source", "ok", "results": [...]}`` com CELEX, título, tipo e
    data.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    escaped = term.replace("\\", "\\\\").replace('"', '\\"')
    sparql = (
        "PREFIX cdm: <http://publications.europa.eu/ontology/cdm#> "
        "SELECT ?work ?title ?type ?date WHERE { "
        "?work cdm:resource_legal_id_celex ?celex . "
        "?work cdm:work_has_expression ?expr . "
        "?expr cdm:expression_title ?title . "
        f'FILTER regex(?title, "{escaped}", "i") '
        "OPTIONAL { ?work cdm:work_has_resource-type ?type } "
        "OPTIONAL { ?work cdm:work_date_document ?date } "
        f"}} LIMIT {count}"
    )
    url = "https://publications.europa.eu/webapi/rdf/sparql"
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "eurlex", EURLEX_HOST,
        method="POST",
        headers={
            "Accept": "application/sparql-results+json",
            "Content-Type": "application/sparql-query",
        },
        body=sparql.encode("utf-8"),
    )
    if error is not None or result is None:
        return error or {"source": "eurlex", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("eurlex", "o CELLAR devolveu um JSON inesperado", result)
    results = data.get("results") if isinstance(data.get("results"), dict) else {}
    bindings = _list(results.get("bindings"))
    found: list[dict[str, Any]] = []
    for binding in bindings:
        if not isinstance(binding, dict):
            continue
        work = binding.get("work") if isinstance(binding.get("work"), dict) else {}
        title = binding.get("title") if isinstance(binding.get("title"), dict) else {}
        type_cell = binding.get("type") if isinstance(binding.get("type"), dict) else {}
        date_cell = binding.get("date") if isinstance(binding.get("date"), dict) else {}
        work_uri = _str(work.get("value")) or ""
        celex = work_uri.rsplit("/", 1)[-1] if work_uri else None
        found.append({
            "celex": celex,
            "titulo": _str(title.get("value")),
            "tipo": _str(type_cell.get("value")),
            "data": _str(date_cell.get("value")),
            "uri": work_uri or None,
        })
    out = {"source": "eurlex", "ok": True, "results": found}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 10. legislation.gov.uk — legislação do Reino Unido (Atom, sem chave)
# ---------------------------------------------------------------------------

def osint_legal_uk_legislation_search(
    termo: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca na legislação do Reino Unido (atos e instrumentos estatutários).

    Devolve ``{"source", "ok", "results": [...]}`` com id, título, tipo, ano
    e URL.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params = {"text": term, "page-size": str(count)}
    url = "https://www.legislation.gov.uk/search?" + urlencode(params)
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "uk_legislation", UK_LEGISLATION_HOST,
        headers={"Accept": "application/atom+xml"},
    )
    if error is not None or result is None:
        return error or {"source": "uk_legislation", "ok": False, "error": "erro desconhecido"}
    try:
        root = ET.fromstring(result.body)
    except ET.ParseError as exc:
        return _fail("uk_legislation", f"o legislation.gov.uk devolveu um XML inválido: {exc}", result)
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    found: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ns):
        title_el = entry.find("atom:title", ns)
        id_el = entry.find("atom:id", ns)
        updated_el = entry.find("atom:updated", ns)
        link = None
        for link_el in entry.findall("atom:link", ns):
            if link_el.get("rel") in (None, "alternate"):
                link = link_el.get("href")
                break
        title = title_el.text.strip() if title_el is not None and title_el.text else None
        ident = id_el.text.strip() if id_el is not None and id_el.text else None
        year = None
        if ident:
            match = re.search(r"/(\d{4})/", ident)
            year = _int(match.group(1)) if match else None
        found.append({
            "id": ident,
            "titulo": title,
            "tipo": None,
            "ano": year,
            "atualizado": updated_el.text.strip() if updated_el is not None and updated_el.text else None,
            "url": link,
        })
    out = {"source": "uk_legislation", "ok": True, "results": found}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 11. Federal Register (EUA) — regras e avisos federais (sem chave)
# ---------------------------------------------------------------------------

def osint_legal_federal_register_search(
    termo: str,
    agency: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca regras e avisos federais dos EUA por termo, agência e data.

    ``agency`` é o slug da agência (ex.: ``"environmental-protection-agency"``).
    Devolve ``{"source", "ok", "total", "documents": [...]}`` com id, título,
    agência, data e tipo.
    """
    term = _require_text(termo, "termo")
    count = _require_limit(limit)
    params: dict[str, str] = {
        "conditions[term]": term,
        "per_page": str(count),
        "order": "newest",
    }
    if agency is not None:
        params["conditions[agencies][]"] = _require_text(agency, "agency", max_len=100)
    url = "https://www.federalregister.gov/api/v1/documents.json?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "federal_register", FEDERAL_REGISTER_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "federal_register", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("federal_register", "o Federal Register devolveu um JSON inesperado", result)
    items = _list(data.get("results"))
    documents = [
        {
            "id": _str(i.get("document_number")),
            "titulo": _str(i.get("title")),
            "agencia": ", ".join(
                _str(a.get("name")) for a in _list(i.get("agencies"))
                if isinstance(a, dict) and _str(a.get("name"))
            ) or None,
            "data": _str(i.get("publication_date")),
            "tipo": _str(i.get("type")),
            "url": _str(i.get("html_url")),
        }
        for i in items if isinstance(i, dict)
    ]
    out = {
        "source": "federal_register",
        "ok": True,
        "total": _int(data.get("count")),
        "documents": documents,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 12. eCFR (EUA) — Código de Regulamentos Federais (sem chave)
# ---------------------------------------------------------------------------

def osint_legal_ecfr_section(
    title: int,
    part: int,
    section: int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Devolve uma seção do CFR por título/parte/seção, com o texto vigente.

    Devolve ``{"source", "ok", "section": {"titulo", "parte", "secao",
    "texto"}}``. O texto vem do XML integral do título na data de hoje.
    """
    for name, value in (("title", title), ("part", part), ("section", section)):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValidationError(f"{name} precisa ser um inteiro maior que zero")
    today = date.today().isoformat()
    params = {"part": str(part), "section": str(section)}
    url = (
        f"https://www.ecfr.gov/api/versioner/v1/full/{today}/title-{title}.xml?"
        + urlencode(params)
    )
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "ecfr", ECFR_HOST,
        headers={"Accept": "application/xml"},
    )
    if error is not None or result is None:
        return error or {"source": "ecfr", "ok": False, "error": "erro desconhecido"}
    try:
        root = ET.fromstring(result.body)
    except ET.ParseError as exc:
        return _fail("ecfr", f"o eCFR devolveu um XML inválido: {exc}", result)
    texts = [
        (el.text or "").strip()
        for el in root.iter()
        if el.text and el.text.strip()
    ]
    text = " ".join(texts) if texts else None
    if not text:
        return _fail("ecfr", "seção não encontrada no eCFR para os parâmetros informados", result)
    out = {
        "source": "ecfr",
        "ok": True,
        "section": {
            "titulo": title,
            "parte": part,
            "secao": section,
            "texto": text[:20000],
        },
    }
    return _with_rate_limit(out, result)
