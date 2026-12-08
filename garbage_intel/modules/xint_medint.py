"""MEDINT — inteligência médica e de saúde pública (área *INT).

Conectores públicos de leitura para fontes de saúde: OpenFDA (rótulos,
eventos adversos, recalls e dispositivos), RxNav/RxNorm (medicamentos e
interações), ClinicalTrials.gov (ensaios clínicos), OMS/GHO (indicadores
de saúde por país), CDC (catálogo de datasets), UKHSA (vigilância do
Reino Unido), OpenDataSUS (catálogo CKAN), InfoGripe/Fiocruz (SRAG por
UF), CNES (estabelecimentos de saúde), Outbreak.info (prevalência de
variantes), ProMED (alertas de surtos) e Our World in Data Grapher
(séries de indicadores).

Toda chamada HTTP passa por ``net.fetch`` (via o ``FETCH`` do módulo) com
``allowed_hosts`` explícito. Chaves de API só vêm de variáveis de ambiente
(``OPENFDA_API_KEY``, opcional); nenhuma chave é fixada no código. Erros
remotos (HTTP 429/403/404, JSON inválido, timeout) não levantam exceção:
a função devolve ``{"source": ..., "ok": False, "error": ...}``. Só
entrada local inválida levanta ``ValidationError``. Quando a fonte
devolve 429, o ``Retry-After`` (e os cabeçalhos de rate limit, quando
presentes) é registrado no retorno em ``rate_limit``.

Limitação LGPD: tudo aqui usa SÓ dados agregados de saúde pública
(contagens de eventos adversos, séries de indicadores, catálogos e
registros públicos de estabelecimentos). Nenhuma função acessa dado
individual de saúde, prontuário, paciente identificado ou qualquer dado
pessoal de saúde; os resultados são estatísticas e registros públicos.
Trate qualquer dado pessoal que apareça nos resultados como dado público
sujeito à LGPD, sem enriquecimento com outras bases e sem doxxing.

Notas de acesso (verificação ao vivo limitada nesta sessão):
- O endpoint do CNES usado aqui é a API de dados abertos do Ministério
  da Saúde (``apidadosabertos.saude.gov.br``); a checagem ao vivo falhou
  por erro de rede do rastreador, não por 404 — confirme ao usar.
- O InfoGripe não expõe API JSON documentada; a função lê os arquivos
  de dados publicados no repositório público MAVE/PROCC (GitLab) via
  API v4 do GitLab e baixa o CSV correspondente à UF pedida.
- O Our World in Data Grapher está registrado no manifesto sob o módulo
  ``xint_econint`` (duplicata removida de ``xint_medint``), mas é usado
  pela função ``medint_owid_grapher_series`` e por isso consta em
  ``SOURCES`` aqui também.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "medint_openfda_drug_label",
    "medint_openfda_drug_adverse_events",
    "medint_openfda_drug_recalls",
    "medint_openfda_device_events",
    "medint_rxnorm_drug_lookup",
    "medint_rxnorm_drug_interactions",
    "medint_clinicaltrials_search",
    "medint_clinicaltrials_study",
    "medint_clinicaltrials_by_sponsor",
    "medint_who_gho_indicator",
    "medint_cdc_dataset_search",
    "medint_ukhsa_indicator",
    "medint_opendatasus_catalog",
    "medint_infogripe_series",
    "medint_cnes_establishment_search",
    "medint_outbreak_info_variant",
    "medint_promed_rss",
    "medint_owid_grapher_series",
]

SOURCES: dict[str, dict[str, Any]] = {
    "openfda": {
        "name": "OpenFDA",
        "url": "https://api.fda.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; OPENFDA_API_KEY opcional aumenta o limite",
        "functions": [
            "medint_openfda_drug_label",
            "medint_openfda_drug_adverse_events",
            "medint_openfda_drug_recalls",
            "medint_openfda_device_events",
        ],
    },
    "rxnav": {
        "name": "RxNav (RxNorm)",
        "url": "https://rxnav.nlm.nih.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "medint_rxnorm_drug_lookup",
            "medint_rxnorm_drug_interactions",
        ],
    },
    "clinicaltrials": {
        "name": "ClinicalTrials.gov API v2",
        "url": "https://api.clinicaltrials.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": [
            "medint_clinicaltrials_search",
            "medint_clinicaltrials_study",
            "medint_clinicaltrials_by_sponsor",
        ],
    },
    "who_gho": {
        "name": "WHO GHO (OData)",
        "url": "https://ghoapi.azureedge.net",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["medint_who_gho_indicator"],
    },
    "cdc": {
        "name": "CDC Open Data (Socrata)",
        "url": "https://data.cdc.gov",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (token Socrata opcional)",
        "functions": ["medint_cdc_dataset_search"],
    },
    "ukhsa": {
        "name": "UKHSA Data Dashboard API",
        "url": "https://api.ukhsa-dashboard.data.gov.uk",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["medint_ukhsa_indicator"],
    },
    "opendatasus": {
        "name": "OpenDataSUS (CKAN)",
        "url": "https://opendatasus.saude.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["medint_opendatasus_catalog"],
    },
    "infogripe": {
        "name": "InfoGripe (Fiocruz)",
        "url": "https://info.gripe.fiocruz.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (dados via repositório público MAVE/PROCC)",
        "functions": ["medint_infogripe_series"],
    },
    "cnes": {
        "name": "CNES",
        "url": "https://cnes.datasus.gov.br",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (API de dados abertos do MS)",
        "functions": ["medint_cnes_establishment_search"],
    },
    "outbreak_info": {
        "name": "Outbreak.info",
        "url": "https://api.outbreak.info",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["medint_outbreak_info_variant"],
    },
    "promed": {
        "name": "ProMED (ISID)",
        "url": "https://promedmail.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (RSS)",
        "functions": ["medint_promed_rss"],
    },
    "owid": {
        "name": "Our World in Data — Grapher",
        "url": "https://ourworldindata.org/grapher",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (CSV público)",
        "functions": ["medint_owid_grapher_series"],
    },
}

_MAX_BYTES = 2 * 1024 * 1024
_TIMEOUT = 20.0
_MAX_TEXT_LEN = 500
_MAX_LIMIT = 50

OPENFDA_HOST = "api.fda.gov"
RXNAV_HOST = "rxnav.nlm.nih.gov"
CLINICALTRIALS_HOST = "clinicaltrials.gov"
WHO_GHO_HOST = "ghoapi.azureedge.net"
CDC_CATALOG_HOST = "api.us.socrata.com"
UKHSA_HOST = "api.ukhsa-dashboard.data.gov.uk"
OPENDATASUS_HOST = "opendatasus.saude.gov.br"
INFOGRIPE_GITLAB_HOST = "gitlab.procc.fiocruz.br"
CNES_HOST = "apidadosabertos.saude.gov.br"
OUTBREAK_HOST = "api.outbreak.info"
PROMED_HOST = "promedmail.org"
OWID_HOST = "ourworldindata.org"

_COUNTRY_RE = re.compile(r"\A[A-Z]{3}\Z")
_UF_RE = re.compile(r"\A[A-Z]{2}\Z")
_NCT_RE = re.compile(r"\ANCT\d{8}\Z")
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


def _require_code(value: Any, nome: str, pattern: re.Pattern[str]) -> str:
    """Valida um código (país, UF, ano); levanta ValidationError."""
    if not isinstance(value, str) or not pattern.match(value.strip()):
        raise ValidationError(f"{nome} inválido: {value!r}")
    return value.strip()


def _require_key(env_name: str) -> str | None:
    """Lê uma chave de API do ambiente; None quando ausente ou vazia."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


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


def _first_text(values: Any) -> str | None:
    """Primeiro item textual de uma lista (campo openFDA) ou None."""
    if isinstance(values, list) and values:
        return _str(values[0])
    return _str(values)


def _pick(item: dict[str, Any], *keys: str) -> Any:
    """Primeiro valor presente entre as chaves candidatas."""
    for key in keys:
        if item.get(key) is not None:
            return item.get(key)
    return None


# ---------------------------------------------------------------------------
# 1. OpenFDA — rótulos, eventos adversos, recalls e dispositivos
# ---------------------------------------------------------------------------

def _openfda_params(limit: int) -> dict[str, str]:
    """Parâmetros comuns do OpenFDA (limite + chave opcional)."""
    params: dict[str, str] = {"limit": str(limit)}
    key = _require_key("OPENFDA_API_KEY")
    if key is not None:
        params["api_key"] = key
    return params


def _openfda_label_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um rótulo de medicamento do OpenFDA."""
    openfda = item.get("openfda") if isinstance(item.get("openfda"), dict) else {}
    return {
        "brand_name": _first_text(openfda.get("brand_name")),
        "generic_name": _first_text(openfda.get("generic_name")),
        "manufacturer_name": _first_text(openfda.get("manufacturer_name")),
        "substance_name": _first_text(openfda.get("substance_name")),
        "product_type": _first_text(openfda.get("product_type")),
        "route": _first_text(openfda.get("route")),
        "indications_and_usage": _first_text(item.get("indications_and_usage")),
        "dosage_and_administration": _first_text(item.get("dosage_and_administration")),
        "warnings": _first_text(item.get("warnings")),
        "adverse_reactions": _first_text(item.get("adverse_reactions")),
        "contraindications": _first_text(item.get("contraindications")),
        "drug_interactions": _first_text(item.get("drug_interactions")),
        "effective_time": _str(item.get("effective_time")),
        "version": _str(item.get("version")),
    }


def medint_openfda_drug_label(
    drug: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Rótulo de medicamento no OpenFDA por nome (indicação, dose, avisos).

    Busca por nome de marca ou genérico. Devolve
    ``{"source", "ok", "total", "labels": [...]}`` com indicação, dose,
    avisos, reações adversas e contraindicações (quando disponíveis).
    """
    name = _require_text(drug, "drug")
    count = _require_limit(limit)
    quoted = '"' + name.replace('"', "") + '"'
    search = f'openfda.brand_name:{quoted} OR openfda.generic_name:{quoted}'
    params = _openfda_params(count)
    params["search"] = search
    url = "https://api.fda.gov/drug/label.json?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "openfda", OPENFDA_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "openfda", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openfda", "o OpenFDA devolveu um JSON inesperado", result)
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    results = meta.get("results") if isinstance(meta.get("results"), dict) else {}
    items = data.get("results") if isinstance(data.get("results"), list) else []
    out = {
        "source": "openfda",
        "ok": True,
        "total": _int(results.get("total")),
        "labels": [_openfda_label_summary(i) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


def medint_openfda_drug_adverse_events(
    drug: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Eventos adversos reportados por medicamento (contagens agregadas).

    Usa o endpoint de contagem do OpenFDA: devolve as reações adversas
    (termos MedDRA) mais reportadas para o medicamento, com contagem de
    relatos. São dados agregados — nenhum relato individual é devolvido.
    Devolve ``{"source", "ok", "total_reports", "reactions": [...]}``.
    """
    name = _require_text(drug, "drug")
    count = _require_limit(limit)
    quoted = '"' + name.replace('"', "") + '"'
    params = _openfda_params(count)
    params["search"] = f"patient.drug.medicinalproduct:{quoted}"
    params["count"] = "patient.reaction.reactionmeddrapt.exact"
    url = "https://api.fda.gov/drug/event.json?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "openfda", OPENFDA_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "openfda", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openfda", "o OpenFDA devolveu um JSON inesperado", result)
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    results = meta.get("results") if isinstance(meta.get("results"), dict) else {}
    items = data.get("results") if isinstance(data.get("results"), list) else []
    reactions = [
        {"reaction": _str(i.get("term")), "count": _int(i.get("count"))}
        for i in items
        if isinstance(i, dict)
    ]
    out = {
        "source": "openfda",
        "ok": True,
        "total_reports": _int(results.get("total")),
        "reactions": reactions,
    }
    return _with_rate_limit(out, result)


def _openfda_recall_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um recall de medicamento do OpenFDA."""
    openfda = item.get("openfda") if isinstance(item.get("openfda"), dict) else {}
    return {
        "recall_number": _str(item.get("recall_number")),
        "recalling_firm": _str(item.get("recalling_firm")),
        "brand_name": _first_text(openfda.get("brand_name")),
        "product_description": _str(item.get("product_description")),
        "reason_for_recall": _str(item.get("reason_for_recall")),
        "classification": _str(item.get("classification")),
        "status": _str(item.get("status")),
        "recall_initiation_date": _str(item.get("recall_initiation_date")),
        "center_classification_date": _str(item.get("center_classification_date")),
        "distribution_pattern": _str(item.get("distribution_pattern")),
        "code_info": _str(item.get("code_info")),
    }


def medint_openfda_drug_recalls(
    drug: str | None = None,
    firm: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Recalls de medicamentos no OpenFDA por produto ou empresa.

    Informe ``drug`` (nome do produto) e/ou ``firm`` (empresa que
    recolheu). Devolve ``{"source", "ok", "total", "recalls": [...]}``.
    """
    if drug is None and firm is None:
        raise ValidationError("informe drug e/ou firm")
    parts: list[str] = []
    if drug is not None:
        name = _require_text(drug, "drug")
        quoted = '"' + name.replace('"', "") + '"'
        parts.append(f"openfda.brand_name:{quoted}")
    if firm is not None:
        company = _require_text(firm, "firm")
        quoted = '"' + company.replace('"', "") + '"'
        parts.append(f'recalling_firm:{quoted}')
    count = _require_limit(limit)
    params = _openfda_params(count)
    params["search"] = " OR ".join(parts)
    url = "https://api.fda.gov/drug/enforcement.json?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "openfda", OPENFDA_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "openfda", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openfda", "o OpenFDA devolveu um JSON inesperado", result)
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    results = meta.get("results") if isinstance(meta.get("results"), dict) else {}
    items = data.get("results") if isinstance(data.get("results"), list) else []
    out = {
        "source": "openfda",
        "ok": True,
        "total": _int(results.get("total")),
        "recalls": [_openfda_recall_summary(i) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


def _openfda_device_event_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Resume um evento adverso de dispositivo médico do OpenFDA."""
    device = item.get("device") if isinstance(item.get("device"), dict) else {}
    if isinstance(device, list) and device:
        device = device[0] if isinstance(device[0], dict) else {}
    patient = item.get("patient") if isinstance(item.get("patient"), dict) else {}
    problems = item.get("product_problems") if isinstance(item.get("product_problems"), list) else []
    return {
        "event_type": _str(item.get("event_type")),
        "date_received": _str(item.get("date_received")),
        "report_number": _str(item.get("report_number")),
        "generic_name": _str(device.get("generic_name")),
        "brand_name": _str(device.get("brand_name")),
        "manufacturer_name": _str(device.get("manufacturer_d_name")),
        "model_number": _str(device.get("model_number")),
        "product_problems": [_str(p) for p in problems if _str(p)],
        "event_description": _first_text(item.get("event_description")),
        "patient_age": _str(patient.get("patient_age")),
        "patient_sex": _str(patient.get("patient_sex")),
    }


def medint_openfda_device_events(
    device: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Eventos adversos de dispositivos médicos por produto (OpenFDA).

    Busca por nome genérico ou de marca do dispositivo. Devolve
    ``{"source", "ok", "total", "events": [...]}`` com tipo de evento,
    dispositivo, fabricante e problemas relatados (agregados, sem
    identificar pacientes).
    """
    name = _require_text(device, "device")
    count = _require_limit(limit)
    quoted = '"' + name.replace('"', "") + '"'
    params = _openfda_params(count)
    params["search"] = f'device.generic_name:{quoted} OR device.brand_name:{quoted}'
    url = "https://api.fda.gov/device/event.json?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "openfda", OPENFDA_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "openfda", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("openfda", "o OpenFDA devolveu um JSON inesperado", result)
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    results = meta.get("results") if isinstance(meta.get("results"), dict) else {}
    items = data.get("results") if isinstance(data.get("results"), list) else []
    out = {
        "source": "openfda",
        "ok": True,
        "total": _int(results.get("total")),
        "events": [_openfda_device_event_summary(i) for i in items if isinstance(i, dict)],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 2. RxNav/RxNorm — medicamentos e interações
# ---------------------------------------------------------------------------

def medint_rxnorm_drug_lookup(
    name: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Medicamento por nome no RxNav (ingredientes, doses, marcas).

    Devolve ``{"source", "ok", "name", "concepts": [...]}`` com RxCUI,
    nome e tipo de termo (SCD, SBD, IN, BN etc.) de cada conceito.
    """
    term = _require_text(name, "name")
    count = _require_limit(limit)
    url = "https://rxnav.nlm.nih.gov/REST/drugs.json?" + urlencode({"name": term})
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "rxnav", RXNAV_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "rxnav", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("rxnav", "o RxNav devolveu um JSON inesperado", result)
    group = data.get("drugGroup") if isinstance(data.get("drugGroup"), dict) else {}
    concept_groups = group.get("conceptGroup") if isinstance(group.get("conceptGroup"), list) else []
    concepts: list[dict[str, Any]] = []
    for concept_group in concept_groups:
        if not isinstance(concept_group, dict):
            continue
        props = concept_group.get("conceptProperties")
        if isinstance(props, dict):
            props = [props]
        if not isinstance(props, list):
            continue
        for prop in props:
            if isinstance(prop, dict):
                concepts.append(
                    {
                        "rxcui": _str(prop.get("rxcui")),
                        "name": _str(prop.get("name")),
                        "tty": _str(prop.get("tty")),
                        "language": _str(prop.get("language")),
                    }
                )
    out = {
        "source": "rxnav",
        "ok": True,
        "name": term,
        "concepts": concepts[:count],
    }
    return _with_rate_limit(out, result)


def _rxnav_resolve_rxcui(
    fetcher: Callable[..., FetchResult], drug: str,
) -> tuple[str | None, dict[str, Any] | None]:
    """Resolve o nome de um medicamento para o RxCUI principal."""
    url = "https://rxnav.nlm.nih.gov/REST/rxcui.json?" + urlencode({"name": drug})
    data, result, error = _fetch_json(
        fetcher, url, "rxnav", RXNAV_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return None, error
    if not isinstance(data, dict):
        return None, _fail("rxnav", "o RxNav devolveu um JSON inesperado", result)
    group = data.get("idGroup") if isinstance(data.get("idGroup"), dict) else {}
    ids = group.get("rxnormId") if isinstance(group.get("rxnormId"), list) else []
    if not ids:
        return None, _fail("rxnav", f"medicamento não encontrado no RxNorm: {drug!r}", result)
    return _str(ids[0]), None


def medint_rxnorm_drug_interactions(
    rxcui: str | None = None,
    drug: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Interações conhecidas de um medicamento (lista RxNav).

    Informe o ``rxcui`` ou o nome do medicamento (``drug``); o nome é
    resolvido para RxCUI antes da consulta. Devolve
    ``{"source", "ok", "rxcui", "interactions": [...]}`` com o
    medicamento que interage e a descrição da interação.
    """
    if rxcui is None and drug is None:
        raise ValidationError("informe rxcui ou drug")
    resolved = _resolve_fetcher(fetcher)
    code: str | None = None
    if rxcui is not None:
        code = _require_text(rxcui, "rxcui", max_len=20)
        if not re.match(r"\A\d+\Z", code):
            raise ValidationError("rxcui inválido: esperado só dígitos")
    else:
        name = _require_text(drug, "drug")  # type: ignore[arg-type]
        code, error = _rxnav_resolve_rxcui(resolved, name)
        if error is not None or code is None:
            return error or {"source": "rxnav", "ok": False, "error": "erro desconhecido"}
    url = "https://rxnav.nlm.nih.gov/REST/interaction/interaction.json?" + urlencode(
        {"rxcui": code}
    )
    data, result, error = _fetch_json(
        resolved, url, "rxnav", RXNAV_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "rxnav", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("rxnav", "o RxNav devolveu um JSON inesperado", result)
    interactions: list[dict[str, Any]] = []
    groups = data.get("interactionTypeGroup")
    if isinstance(groups, dict):
        groups = [groups]
    if isinstance(groups, list):
        for group in groups:
            if not isinstance(group, dict):
                continue
            types = group.get("interactionType")
            if isinstance(types, dict):
                types = [types]
            if not isinstance(types, list):
                continue
            for itype in types:
                if not isinstance(itype, dict):
                    continue
                pairs = itype.get("interactionPair")
                if isinstance(pairs, dict):
                    pairs = [pairs]
                if not isinstance(pairs, list):
                    continue
                for pair in pairs:
                    if not isinstance(pair, dict):
                        continue
                    concepts = pair.get("interactionConcept")
                    if isinstance(concepts, dict):
                        concepts = [concepts]
                    others: list[dict[str, Any]] = []
                    if isinstance(concepts, list):
                        for concept in concepts:
                            if not isinstance(concept, dict):
                                continue
                            item = concept.get("minConceptItem")
                            if isinstance(item, dict):
                                others.append(
                                    {
                                        "rxcui": _str(item.get("rxcui")),
                                        "name": _str(item.get("name")),
                                        "tty": _str(item.get("tty")),
                                    }
                                )
                    interactions.append(
                        {
                            "type": _str(itype.get("name")),
                            "description": _str(pair.get("description")),
                            "severity": _str(pair.get("severity")),
                            "interacts_with": others,
                        }
                    )
    out = {"source": "rxnav", "ok": True, "rxcui": code, "interactions": interactions}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 3. ClinicalTrials.gov API v2 — ensaios clínicos
# ---------------------------------------------------------------------------

def _ct_study_summary(study: dict[str, Any]) -> dict[str, Any]:
    """Resume um estudo do ClinicalTrials.gov."""
    protocol = study.get("protocolSection") if isinstance(study.get("protocolSection"), dict) else {}
    ident = protocol.get("identificationModule") if isinstance(protocol.get("identificationModule"), dict) else {}
    status = protocol.get("statusModule") if isinstance(protocol.get("statusModule"), dict) else {}
    sponsor = protocol.get("sponsorCollaboratorsModule") if isinstance(protocol.get("sponsorCollaboratorsModule"), dict) else {}
    lead = sponsor.get("leadSponsor") if isinstance(sponsor.get("leadSponsor"), dict) else {}
    design = protocol.get("designModule") if isinstance(protocol.get("designModule"), dict) else {}
    start = status.get("startDateStruct") if isinstance(status.get("startDateStruct"), dict) else {}
    completion = status.get("completionDateStruct") if isinstance(status.get("completionDateStruct"), dict) else {}
    return {
        "nct_id": _str(ident.get("nctId")),
        "brief_title": _str(ident.get("briefTitle")),
        "official_title": _str(ident.get("officialTitle")),
        "acronym": _str(ident.get("acronym")),
        "overall_status": _str(status.get("overallStatus")),
        "phase": _str(design.get("phases")) if not isinstance(design.get("phases"), list) else design.get("phases"),
        "study_type": _str(design.get("studyType")),
        "lead_sponsor": _str(lead.get("name")),
        "sponsor_class": _str(lead.get("class")),
        "start_date": _str(start.get("date")),
        "completion_date": _str(completion.get("date")),
        "url": f"https://clinicaltrials.gov/study/{_str(ident.get('nctId'))}" if _str(ident.get("nctId")) else None,
    }


def medint_clinicaltrials_search(
    condition: str | None = None,
    intervention: str | None = None,
    location: str | None = None,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Ensaios clínicos por condição, intervenção ou local.

    Informe ao menos um dos filtros. Devolve
    ``{"source", "ok", "total_count", "studies": [...]}``.
    """
    if condition is None and intervention is None and location is None:
        raise ValidationError("informe condition, intervention e/ou location")
    count = _require_limit(limit)
    params: dict[str, str] = {"pageSize": str(count), "format": "json"}
    if condition is not None:
        params["query.cond"] = _require_text(condition, "condition")
    if intervention is not None:
        params["query.intr"] = _require_text(intervention, "intervention")
    if location is not None:
        params["query.locn"] = _require_text(location, "location")
    url = "https://clinicaltrials.gov/api/v2/studies?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "clinicaltrials", CLINICALTRIALS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "clinicaltrials", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("clinicaltrials", "o ClinicalTrials.gov devolveu um JSON inesperado", result)
    studies = data.get("studies") if isinstance(data.get("studies"), list) else []
    out = {
        "source": "clinicaltrials",
        "ok": True,
        "total_count": _int(data.get("totalCount")),
        "studies": [_ct_study_summary(s) for s in studies if isinstance(s, dict)],
    }
    return _with_rate_limit(out, result)


def medint_clinicaltrials_study(
    nct_id: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estudo completo por NCT (desenho, elegibilidade, locais, resultados).

    Devolve ``{"source", "ok", "study": {...}}`` com identificação,
    status, patrocinador, desenho, critérios de elegibilidade, locais e
    resultados (quando publicados).
    """
    nct = _require_text(nct_id, "nct_id", max_len=20).upper()
    if not _NCT_RE.match(nct):
        raise ValidationError("nct_id inválido: esperado NCT + 8 dígitos")
    url = "https://clinicaltrials.gov/api/v2/studies/" + quote(nct, safe="")
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "clinicaltrials", CLINICALTRIALS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "clinicaltrials", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("clinicaltrials", "o ClinicalTrials.gov devolveu um JSON inesperado", result)
    protocol = data.get("protocolSection") if isinstance(data.get("protocolSection"), dict) else {}
    summary = _ct_study_summary(data)
    eligibility = protocol.get("eligibilityModule") if isinstance(protocol.get("eligibilityModule"), dict) else {}
    contacts = protocol.get("contactsLocationsModule") if isinstance(protocol.get("contactsLocationsModule"), dict) else {}
    locations = contacts.get("locations") if isinstance(contacts.get("locations"), list) else []
    arms = protocol.get("armsInterventionsModule") if isinstance(protocol.get("armsInterventionsModule"), dict) else {}
    interventions = arms.get("interventions") if isinstance(arms.get("interventions"), list) else []
    outcomes = protocol.get("outcomesModule") if isinstance(protocol.get("outcomesModule"), dict) else {}
    primary_outcomes = outcomes.get("primaryOutcomes") if isinstance(outcomes.get("primaryOutcomes"), list) else []
    results_section = data.get("resultsSection") if isinstance(data.get("resultsSection"), dict) else {}
    summary.update(
        {
            "eligibility_criteria": _str(eligibility.get("eligibilityCriteria")),
            "minimum_age": _str(eligibility.get("minimumAge")),
            "maximum_age": _str(eligibility.get("maximumAge")),
            "sex": _str(eligibility.get("sex")),
            "healthy_volunteers": eligibility.get("healthyVolunteers"),
            "interventions": [
                {"type": _str(i.get("type")), "name": _str(i.get("name")), "description": _str(i.get("description"))}
                for i in interventions
                if isinstance(i, dict)
            ],
            "primary_outcomes": [
                _str(o.get("measure")) for o in primary_outcomes if isinstance(o, dict)
            ],
            "locations": [
                {
                    "facility": _str(loc.get("facility")),
                    "city": _str(loc.get("city")),
                    "state": _str(loc.get("state")),
                    "country": _str(loc.get("country")),
                    "status": _str(loc.get("status")),
                }
                for loc in locations
                if isinstance(loc, dict)
            ],
            "has_results": bool(results_section),
        }
    )
    out = {"source": "clinicaltrials", "ok": True, "study": summary}
    return _with_rate_limit(out, result)


def medint_clinicaltrials_by_sponsor(
    sponsor: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Ensaios de um patrocinador, com contagem por status.

    Devolve ``{"source", "ok", "sponsor", "total_count", "by_status",
    "studies": [...]}``.
    """
    name = _require_text(sponsor, "sponsor")
    count = _require_limit(limit)
    params = {
        "query.spons": name,
        "pageSize": str(count),
        "format": "json",
    }
    url = "https://clinicaltrials.gov/api/v2/studies?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "clinicaltrials", CLINICALTRIALS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "clinicaltrials", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("clinicaltrials", "o ClinicalTrials.gov devolveu um JSON inesperado", result)
    studies = data.get("studies") if isinstance(data.get("studies"), list) else []
    summaries = [_ct_study_summary(s) for s in studies if isinstance(s, dict)]
    by_status: dict[str, int] = {}
    for summary in summaries:
        status = summary.get("overall_status") or "desconhecido"
        by_status[status] = by_status.get(status, 0) + 1
    out = {
        "source": "clinicaltrials",
        "ok": True,
        "sponsor": name,
        "total_count": _int(data.get("totalCount")),
        "by_status": by_status,
        "studies": summaries,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 4. OMS/GHO — indicadores de saúde por país (OData)
# ---------------------------------------------------------------------------

def medint_who_gho_indicator(
    indicator: str,
    country: str = "BRA",
    year_from: int | None = None,
    year_to: int | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Série de um indicador OMS por país e período (GHO OData).

    ``indicator`` é o código do indicador (ex.: ``"LIFE_0000000029"`` para
    expectativa de vida ao nascer). ``country`` é o código ISO-3
    (padrão ``"BRA"``). Devolve ``{"source", "ok", "indicator",
    "country", "points": [{"year", "value"}]}`` ordenado por ano.
    """
    code = _require_text(indicator, "indicator", max_len=100)
    if not re.match(r"\A[A-Za-z0-9_]+\Z", code):
        raise ValidationError("indicator inválido: use o código do indicador GHO")
    country_code = _require_code(country, "country", _COUNTRY_RE)
    if year_from is not None and (isinstance(year_from, bool) or not isinstance(year_from, int)):
        raise ValidationError("year_from precisa ser um inteiro")
    if year_to is not None and (isinstance(year_to, bool) or not isinstance(year_to, int)):
        raise ValidationError("year_to precisa ser um inteiro")
    if year_from is not None and year_to is not None and year_from > year_to:
        raise ValidationError("year_from não pode ser maior que year_to")
    if limit is None or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValidationError("limit precisa ser um inteiro entre 1 e 1000")
    filters = [f"SpatialDim eq '{country_code}'"]
    if year_from is not None:
        filters.append(f"TimeDim ge {year_from}")
    if year_to is not None:
        filters.append(f"TimeDim le {year_to}")
    params = {"$filter": " and ".join(filters), "$top": str(limit)}
    url = (
        "https://ghoapi.azureedge.net/api/"
        + quote(code, safe="")
        + "?"
        + urlencode(params)
    )
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "who_gho", WHO_GHO_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "who_gho", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("who_gho", "a OMS/GHO devolveu um JSON inesperado", result)
    rows = data.get("value") if isinstance(data.get("value"), list) else []
    points: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        year = _int(row.get("TimeDim"))
        value = _float(row.get("Value"))
        if year is None or value is None:
            continue
        points.append({"year": year, "value": value})
    points.sort(key=lambda p: p["year"])
    out = {
        "source": "who_gho",
        "ok": True,
        "indicator": code,
        "country": country_code,
        "points": points,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 5. CDC — catálogo de datasets (Socrata)
# ---------------------------------------------------------------------------

def medint_cdc_dataset_search(
    term: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca de datasets do CDC por termo (catálogo Socrata).

    Devolve ``{"source", "ok", "total", "datasets": [...]}`` com nome,
    descrição, identificador do dataset e link.
    """
    query = _require_text(term, "term")
    count = _require_limit(limit)
    params = {"domains": "data.cdc.gov", "q": query, "limit": str(count)}
    url = "https://api.us.socrata.com/api/catalog/v1?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "cdc", CDC_CATALOG_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "cdc", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("cdc", "o catálogo Socrata devolveu um JSON inesperado", result)
    items = data.get("results") if isinstance(data.get("results"), list) else []
    datasets: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        resource = item.get("resource") if isinstance(item.get("resource"), dict) else {}
        datasets.append(
            {
                "name": _str(resource.get("name")),
                "description": _str(resource.get("description")),
                "dataset_id": _str(resource.get("id")),
                "type": _str(resource.get("type")),
                "updated_at": _str(resource.get("updatedAt")),
                "link": _str(item.get("link")),
                "permalink": _str(item.get("permalink")),
            }
        )
    out = {
        "source": "cdc",
        "ok": True,
        "total": _int(data.get("resultSetSize")),
        "datasets": datasets,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 6. UKHSA — indicadores de vigilância do Reino Unido
# ---------------------------------------------------------------------------

def medint_ukhsa_indicator(
    theme: str = "infectious_disease",
    sub_theme: str = "respiratory",
    topic: str = "COVID-19",
    geography_type: str = "Nation",
    geography: str = "England",
    metric: str = "COVID-19_cases_casesByDay",
    year: int | None = None,
    limit: int = 365,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Indicador de vigilância do Reino Unido por tema e data (UKHSA).

    A API é hierárquica: tema → subtema → tópico → tipo de geografia →
    geografia → métrica. Os padrões consultam casos de COVID-19 por dia
    na Inglaterra. ``year`` filtra o ano; ``limit`` é o tamanho da
    página (máx. 365). Devolve ``{"source", "ok", "count", "points":
    [{"date", "value"}]}``.
    """
    theme_v = _require_text(theme, "theme", max_len=100)
    sub_theme_v = _require_text(sub_theme, "sub_theme", max_len=100)
    topic_v = _require_text(topic, "topic", max_len=100)
    geo_type_v = _require_text(geography_type, "geography_type", max_len=100)
    geo_v = _require_text(geography, "geography", max_len=100)
    metric_v = _require_text(metric, "metric", max_len=200)
    if year is not None and (isinstance(year, bool) or not isinstance(year, int)):
        raise ValidationError("year precisa ser um inteiro")
    if limit is None or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 365:
        raise ValidationError("limit precisa ser um inteiro entre 1 e 365")
    path = "/".join(
        [
            "themes", quote(theme_v, safe=""),
            "sub_themes", quote(sub_theme_v, safe=""),
            "topics", quote(topic_v, safe=""),
            "geography_types", quote(geo_type_v, safe=""),
            "geographies", quote(geo_v, safe=""),
            "metrics", quote(metric_v, safe=""),
        ]
    )
    params: dict[str, str] = {"format": "json", "page_size": str(limit)}
    if year is not None:
        params["year"] = str(year)
    url = "https://api.ukhsa-dashboard.data.gov.uk/" + path + "?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "ukhsa", UKHSA_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "ukhsa", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("ukhsa", "a UKHSA devolveu um JSON inesperado", result)
    rows = data.get("results") if isinstance(data.get("results"), list) else []
    points: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        value = _float(row.get("metric_value"))
        if value is None:
            continue
        points.append(
            {
                "date": _str(row.get("date")),
                "value": value,
                "geography": _str(row.get("geography")),
                "metric": _str(row.get("metric")),
            }
        )
    points.sort(key=lambda p: p["date"] or "")
    out = {
        "source": "ukhsa",
        "ok": True,
        "theme": theme_v,
        "sub_theme": sub_theme_v,
        "topic": topic_v,
        "geography": geo_v,
        "metric": metric_v,
        "count": _int(data.get("count")),
        "points": points,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 7. OpenDataSUS — catálogo de conjuntos (CKAN)
# ---------------------------------------------------------------------------

def medint_opendatasus_catalog(
    term: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Catálogo de conjuntos do OpenDataSUS por tema (CKAN).

    Devolve ``{"source", "ok", "total", "datasets": [...]}`` com título,
    nome, descrição, data de modificação e recursos (nome, formato, URL).
    """
    query = _require_text(term, "term")
    count = _require_limit(limit)
    params = {"q": query, "rows": str(count)}
    url = "https://opendatasus.saude.gov.br/api/3/action/package_search?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "opendatasus", OPENDATASUS_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "opendatasus", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("opendatasus", "o OpenDataSUS devolveu um JSON inesperado", result)
    if data.get("success") is False:
        return _fail("opendatasus", "o OpenDataSUS devolveu success=false", result)
    payload = data.get("result") if isinstance(data.get("result"), dict) else {}
    items = payload.get("results") if isinstance(payload.get("results"), list) else []
    datasets: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        resources = item.get("resources") if isinstance(item.get("resources"), list) else []
        datasets.append(
            {
                "title": _str(item.get("title")),
                "name": _str(item.get("name")),
                "notes": _str(item.get("notes")),
                "metadata_modified": _str(item.get("metadata_modified")),
                "resources": [
                    {
                        "name": _str(r.get("name")),
                        "format": _str(r.get("format")),
                        "url": _str(r.get("url")),
                    }
                    for r in resources
                    if isinstance(r, dict)
                ],
            }
        )
    out = {
        "source": "opendatasus",
        "ok": True,
        "total": _int(payload.get("count")),
        "datasets": datasets,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 8. InfoGripe — série semanal de SRAG por UF (Fiocruz/PROCC)
# ---------------------------------------------------------------------------

_INFOGRIPE_GITLAB_PROJECT = "mave%2Frepo"
_INFOGRIPE_GITLAB_PATH = "Dados/InfoGripe"


def _infogripe_pick_column(headers: list[str], *needles: str) -> str | None:
    """Acha a primeira coluna cujo nome contenha um dos termos."""
    lowered = [h.lower() for h in headers]
    for needle in needles:
        for original, low in zip(headers, lowered):
            if needle in low:
                return original
    return None


def medint_infogripe_series(
    uf: str,
    year: int | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Série semanal de SRAG por UF, com nível de alerta (InfoGripe).

    Os dados do InfoGripe são publicados no repositório público MAVE/
    PROCC (GitLab da Fiocruz): a função lista os arquivos de
    ``Dados/InfoGripe``, escolhe o da UF (e do ano, quando informado) e
    baixa o CSV. Devolve ``{"source", "ok", "uf", "file", "series":
    [{"week", "year", "cases", "alert_level"}]}``. Os valores são
    agregados por semana epidemiológica — nenhum dado individual.
    """
    uf_code = _require_code(uf, "uf", _UF_RE)
    if year is not None and (isinstance(year, bool) or not isinstance(year, int)):
        raise ValidationError("year precisa ser um inteiro")
    resolved = _resolve_fetcher(fetcher)
    tree_params = {
        "path": _INFOGRIPE_GITLAB_PATH,
        "per_page": "100",
        "ref": "master",
    }
    tree_url = (
        "https://gitlab.procc.fiocruz.br/api/v4/projects/"
        + _INFOGRIPE_GITLAB_PROJECT
        + "/repository/tree?"
        + urlencode(tree_params)
    )
    tree, tree_result, tree_error = _fetch_json(
        resolved, tree_url, "infogripe", INFOGRIPE_GITLAB_HOST,
        headers={"Accept": "application/json"},
    )
    if tree_error is not None or tree_result is None:
        return tree_error or {"source": "infogripe", "ok": False, "error": "erro desconhecido"}
    if not isinstance(tree, list):
        return _fail("infogripe", "o repositório InfoGripe devolveu um JSON inesperado", tree_result)
    candidates = [
        item.get("name")
        for item in tree
        if isinstance(item, dict)
        and item.get("type") == "blob"
        and isinstance(item.get("name"), str)
        and uf_code.lower() in item["name"].lower()
        and (year is None or str(year) in item["name"])
    ]
    if not candidates:
        return _fail(
            "infogripe",
            f"nenhum arquivo de dados do InfoGripe encontrado para a UF {uf_code}"
            + (f" no ano {year}" if year is not None else ""),
            tree_result,
        )
    filename = sorted(candidates)[-1]
    raw_url = (
        "https://gitlab.procc.fiocruz.br/mave/repo/-/raw/master/"
        + _INFOGRIPE_GITLAB_PATH
        + "/"
        + quote(filename, safe="")
    )
    result, error = _fetch(
        resolved, raw_url, "infogripe", INFOGRIPE_GITLAB_HOST,
        headers={"Accept": "text/csv"},
    )
    if error is not None or result is None:
        return error or {"source": "infogripe", "ok": False, "error": "erro desconhecido"}
    try:
        text = result.body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _fail("infogripe", "o arquivo do InfoGripe não está em UTF-8", result)
    try:
        reader = csv.DictReader(io.StringIO(text))
        headers = [h for h in (reader.fieldnames or []) if h]
        week_col = _infogripe_pick_column(headers, "semana", "se", "epi")
        year_col = _infogripe_pick_column(headers, "ano")
        cases_col = _infogripe_pick_column(headers, "caso", "srag", "estimad")
        alert_col = _infogripe_pick_column(headers, "nivel", "nível", "alerta")
        rows = list(reader)
    except csv.Error as exc:
        return _fail("infogripe", f"o arquivo do InfoGripe não é um CSV válido: {exc}", result)
    series: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        week = _int(row.get(week_col)) if week_col else None
        row_year = _int(row.get(year_col)) if year_col else year
        cases = _float(row.get(cases_col)) if cases_col else None
        if week is None and cases is None:
            continue
        series.append(
            {
                "week": week,
                "year": row_year,
                "cases": cases,
                "alert_level": _str(row.get(alert_col)) if alert_col else None,
            }
        )
    series.sort(key=lambda s: (s["year"] or 0, s["week"] or 0))
    out = {
        "source": "infogripe",
        "ok": True,
        "uf": uf_code,
        "year": year,
        "file": filename,
        "series": series,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 9. CNES — estabelecimentos de saúde (API de dados abertos do MS)
# ---------------------------------------------------------------------------

def medint_cnes_establishment_search(
    codigo_municipio: str | None = None,
    codigo_uf: str | None = None,
    tipo: str | None = None,
    status: str | None = None,
    limit: int = 10,
    offset: int = 0,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estabelecimentos de saúde por município e tipo (CNES).

    Informe ``codigo_municipio`` (IBGE, 7 dígitos) e/ou ``codigo_uf``
    (2 dígitos). ``tipo`` filtra o tipo de estabelecimento e ``status``
    a situação. Devolve ``{"source", "ok", "total",
    "establishments": [...]}`` com CNES, nome, tipo, município, UF e
    endereço (quando a fonte informa).
    """
    if codigo_municipio is None and codigo_uf is None:
        raise ValidationError("informe codigo_municipio e/ou codigo_uf")
    if codigo_municipio is not None:
        mun = _require_text(codigo_municipio, "codigo_municipio", max_len=10)
        if not re.match(r"\A\d{7}\Z", mun):
            raise ValidationError("codigo_municipio inválido: esperado 7 dígitos (IBGE)")
    if codigo_uf is not None:
        uf_code = _require_text(codigo_uf, "codigo_uf", max_len=10)
        if not re.match(r"\A\d{2}\Z", uf_code):
            raise ValidationError("codigo_uf inválido: esperado 2 dígitos")
    count = _require_limit(limit)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValidationError("offset precisa ser um inteiro maior ou igual a zero")
    params: dict[str, str] = {"limit": str(count), "offset": str(offset)}
    if codigo_municipio is not None:
        params["codigo_municipio"] = codigo_municipio.strip()
    if codigo_uf is not None:
        params["codigo_uf"] = codigo_uf.strip()
    if tipo is not None:
        params["tipo"] = _require_text(tipo, "tipo", max_len=100)
    if status is not None:
        params["status"] = _require_text(status, "status", max_len=50)
    url = "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "cnes", CNES_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "cnes", "ok": False, "error": "erro desconhecido"}
    items: list[Any] = []
    total: int | None = None
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("results", "estabelecimentos", "data", "items"):
            value = data.get(key)
            if isinstance(value, list):
                items = value
                break
        total = _int(data.get("total")) or _int(data.get("count"))
    establishments: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        establishments.append(
            {
                "cnes": _str(_pick(item, "cnes", "co_cnes", "id_estabelecimento_cnes")),
                "nome": _str(_pick(item, "nome_fantasia", "no_fantasia", "nome", "razao_social", "no_razao_social")),
                "tipo": _str(_pick(item, "tipo", "tipo_estabelecimento", "ds_tipo_unidade")),
                "municipio": _str(_pick(item, "municipio", "no_municipio", "nome_municipio")),
                "codigo_municipio": _str(_pick(item, "codigo_municipio", "co_municipio", "id_municipio")),
                "uf": _str(_pick(item, "uf", "sg_uf", "sigla_uf")),
                "endereco": _str(_pick(item, "endereco", "no_logradouro", "logradouro")),
                "telefone": _str(_pick(item, "telefone", "nu_telefone")),
                "status": _str(_pick(item, "status", "situacao", "st_ativo")),
            }
        )
    out = {
        "source": "cnes",
        "ok": True,
        "total": total,
        "establishments": establishments,
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 10. Outbreak.info — prevalência de variante/linhagem
# ---------------------------------------------------------------------------

def medint_outbreak_info_variant(
    lineage: str,
    location: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Prevalência de variante/linhagem por local e período (Outbreak.info).

    ``lineage`` é a linhagem (ex.: ``"B.1.1.7"``); ``location`` é o local
    (ex.: ``"Brazil"``); as datas usam ``AAAA-MM-DD``. Devolve
    ``{"source", "ok", "lineage", "location", "points": [{"date",
    "proportion", "lineage_count", "total_count"}]}`` com proporções
    agregadas — nenhum genoma individual é devolvido.
    """
    lineage_v = _require_text(lineage, "lineage", max_len=100)
    if limit is None or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValidationError("limit precisa ser um inteiro entre 1 e 1000")
    params: dict[str, str] = {"lineage": lineage_v, "other_threshold": "0"}
    if location is not None:
        params["location"] = _require_text(location, "location", max_len=100)
    date_re = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
    if start_date is not None:
        start = _require_text(start_date, "start_date", max_len=10)
        if not date_re.match(start):
            raise ValidationError("start_date inválido: use AAAA-MM-DD")
        params["start_date"] = start
    if end_date is not None:
        end = _require_text(end_date, "end_date", max_len=10)
        if not date_re.match(end):
            raise ValidationError("end_date inválido: use AAAA-MM-DD")
        params["end_date"] = end
    url = "https://api.outbreak.info/genomics/prevalence-by-location?" + urlencode(params)
    data, result, error = _fetch_json(
        _resolve_fetcher(fetcher), url, "outbreak_info", OUTBREAK_HOST,
        headers={"Accept": "application/json"},
    )
    if error is not None or result is None:
        return error or {"source": "outbreak_info", "ok": False, "error": "erro desconhecido"}
    if not isinstance(data, dict):
        return _fail("outbreak_info", "o Outbreak.info devolveu um JSON inesperado", result)
    rows = data.get("results") if isinstance(data.get("results"), list) else []
    points: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        proportion = _float(row.get("proportion"))
        if proportion is None:
            continue
        points.append(
            {
                "date": _str(row.get("date")),
                "location": _str(row.get("location_id")),
                "proportion": proportion,
                "lineage_count": _int(row.get("lineage_count")),
                "total_count": _int(row.get("total_count")),
            }
        )
    points.sort(key=lambda p: p["date"] or "")
    out = {
        "source": "outbreak_info",
        "ok": True,
        "lineage": lineage_v,
        "location": location,
        "points": points[:limit],
    }
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 11. ProMED — alertas recentes de surtos (RSS)
# ---------------------------------------------------------------------------

def medint_promed_rss(
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Alertas recentes de surtos (feed RSS do ProMED).

    Devolve ``{"source", "ok", "alerts": [...]}`` com título, link, data
    e descrição de cada alerta publicado.
    """
    count = _require_limit(limit)
    url = "https://promedmail.org/feed/"
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "promed", PROMED_HOST,
        headers={"Accept": "application/rss+xml, application/xml"},
    )
    if error is not None or result is None:
        return error or {"source": "promed", "ok": False, "error": "erro desconhecido"}
    try:
        from xml.etree import ElementTree as ET

        root = ET.fromstring(result.body)
    except ET.ParseError as exc:
        return _fail("promed", f"feed RSS inválido: {exc}", result)
    alerts: list[dict[str, Any]] = []
    for item in root.iter("item"):
        title = None
        link = None
        pub_date = None
        description = None
        guid = None
        categories: list[str] = []
        for child in item:
            tag = child.tag.split("}")[-1]
            text = child.text.strip() if child.text and child.text.strip() else None
            if tag == "title":
                title = text
            elif tag == "link":
                link = text
            elif tag == "pubDate":
                pub_date = text
            elif tag == "description":
                description = text
            elif tag == "guid":
                guid = text
            elif tag == "category" and text:
                categories.append(text)
        if not title and not link:
            continue
        alerts.append(
            {
                "title": title,
                "link": link,
                "published_at": pub_date,
                "description": description,
                "guid": guid,
                "categories": categories,
            }
        )
    out = {"source": "promed", "ok": True, "alerts": alerts[:count]}
    return _with_rate_limit(out, result)


# ---------------------------------------------------------------------------
# 12. Our World in Data Grapher — séries de indicadores por país
# ---------------------------------------------------------------------------

def medint_owid_grapher_series(
    slug: str,
    country: str | None = None,
    year_from: int | None = None,
    year_to: int | None = None,
    limit: int = 1000,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Série de indicador do Our World in Data por país (Grapher CSV).

    ``slug`` é o identificador do gráfico (ex.: ``"life-expectancy"``).
    ``country`` filtra pelo código ISO ou nome da entidade. Devolve
    ``{"source", "ok", "slug", "points": [{"entity", "code", "year",
    "value"}]}``.
    """
    slug_v = _require_text(slug, "slug", max_len=200)
    if not re.match(r"\A[a-z0-9][a-z0-9\-_]*\Z", slug_v):
        raise ValidationError("slug inválido: use letras minúsculas, números, - e _")
    if year_from is not None and (isinstance(year_from, bool) or not isinstance(year_from, int)):
        raise ValidationError("year_from precisa ser um inteiro")
    if year_to is not None and (isinstance(year_to, bool) or not isinstance(year_to, int)):
        raise ValidationError("year_to precisa ser um inteiro")
    if year_from is not None and year_to is not None and year_from > year_to:
        raise ValidationError("year_from não pode ser maior que year_to")
    if limit is None or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
        raise ValidationError("limit precisa ser um inteiro entre 1 e 5000")
    params: dict[str, str] = {}
    if country is not None:
        params["country"] = _require_text(country, "country", max_len=100)
    url = "https://ourworldindata.org/grapher/" + quote(slug_v, safe="") + ".csv"
    if params:
        url += "?" + urlencode(params)
    result, error = _fetch(
        _resolve_fetcher(fetcher), url, "owid", OWID_HOST,
        headers={"Accept": "text/csv"},
        max_bytes=8 * 1024 * 1024,
        timeout=30.0,
    )
    if error is not None or result is None:
        return error or {"source": "owid", "ok": False, "error": "erro desconhecido"}
    try:
        text = result.body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _fail("owid", "o Grapher devolveu um CSV fora de UTF-8", result)
    try:
        reader = csv.DictReader(io.StringIO(text))
        headers = [h for h in (reader.fieldnames or []) if h]
        rows = list(reader)
    except csv.Error as exc:
        return _fail("owid", f"o Grapher devolveu um CSV inválido: {exc}", result)
    if len(headers) < 4:
        return _fail("owid", "o Grapher devolveu um CSV com formato inesperado", result)
    entity_col, code_col, year_col, value_col = headers[0], headers[1], headers[2], headers[3]
    points: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        year = _int(row.get(year_col))
        value = _float(row.get(value_col))
        if year is None or value is None:
            continue
        if year_from is not None and year < year_from:
            continue
        if year_to is not None and year > year_to:
            continue
        if country is not None:
            code = _str(row.get(code_col))
            entity = _str(row.get(entity_col))
            if code != country and entity != country:
                continue
        points.append(
            {
                "entity": _str(row.get(entity_col)),
                "code": _str(row.get(code_col)),
                "year": year,
                "value": value,
            }
        )
    points.sort(key=lambda p: (p["entity"] or "", p["year"]))
    out = {"source": "owid", "ok": True, "slug": slug_v, "points": points[:limit]}
    return _with_rate_limit(out, result)
