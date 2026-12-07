"""Hipóteses de threat hunting (grupo G, lote G02).

Estrutura hipóteses orientadas por técnica (MITRE ATT&CK), pontua
testabilidade, deriva perguntas, gerencia evidências, refutações e
desfechos — tudo offline, sobre registros fornecidos pelo operador.

Só biblioteca padrão. Nenhuma função faz requisição de rede. As hipóteses
descrevem técnicas de ataque em abstrato, para guiar a busca em logs do
próprio ambiente; nada aqui executa técnica alguma nem coleta dado novo.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "draft_hunt_hypothesis",
    "score_hypothesis_testability",
    "link_hypothesis_to_technique",
    "derive_hunt_questions",
    "rank_hypotheses_by_coverage",
    "attach_hypothesis_evidence",
    "refute_hypothesis_with_absence",
    "split_hypothesis_into_queries",
    "merge_duplicate_hypotheses",
    "expire_stale_hypotheses",
    "tag_hypothesis_outcome",
    "estimate_hypothesis_effort",
    "map_hypothesis_to_log_sources",
    "clone_hypothesis_for_variant",
    "review_hypothesis_bias",
    "chain_hypotheses_by_stage",
    "record_hypothesis_falsification",
    "suggest_hypothesis_from_anomaly",
    "validate_hypothesis_scope",
    "export_hypothesis_register",
]

_MAX_ITEMS = 10_000
_OUTCOMES = ("confirmed", "refuted", "inconclusive")
_KILL_CHAIN_STAGES = (
    "reconnaissance",
    "weaponization",
    "delivery",
    "exploitation",
    "installation",
    "command_and_control",
    "actions_on_objectives",
)

# Sugestão inicial de técnica a partir do tipo de anomalia observada.
_ANOMALY_TECHNIQUES = {
    "beaconing": ("T1071", "Application Layer Protocol", "command_and_control"),
    "dns_beaconing": ("T1071.004", "DNS", "command_and_control"),
    "volume_spike": ("T1041", "Exfiltration Over C2 Channel", "actions_on_objectives"),
    "volume_drop": ("T1070", "Indicator Removal", "actions_on_objectives"),
    "rare_value_surge": ("T1059", "Command and Scripting Interpreter", "execution"),
    "new_value": ("T1055", "Process Injection", "defense_evasion"),
    "slow_and_low": ("T1027", "Obfuscated Files or Information", "defense_evasion"),
    "weekend_anomaly": ("T1078", "Valid Accounts", "persistence"),
}


# ---------------------------------------------------------------------------
# Validação e utilitários
# ---------------------------------------------------------------------------

def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _hypothesis(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError("hypothesis must be a mapping")
    return dict(value)


def _hypotheses(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise ValidationError("hypotheses must be a sequence of mappings")
    out = [dict(item) for item in value]
    for item in out:
        if not isinstance(item, Mapping):
            raise ValidationError("each hypothesis must be a mapping")
    if len(out) > _MAX_ITEMS:
        raise ValidationError(f"hypotheses exceeds the {_MAX_ITEMS} item limit")
    return out


def _string_list(value: Any, field: str) -> list[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise ValidationError(f"{field} must be a sequence of strings")
    out = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ValidationError(f"{field} must contain non-empty strings")
        out.append(item)
    return out


def _stable_id(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False)
    return "hyp-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _timestamp(value: Any, field: str) -> float:
    if isinstance(value, bool):
        raise ValidationError(f"{field} must be an ISO 8601 string or epoch seconds")
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            raise ValidationError(f"{field} must be a finite number")
        return float(value)
    if isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"{field} must be ISO 8601") from exc
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    raise ValidationError(f"{field} must be an ISO 8601 string or epoch seconds")


def _sources_of(hypothesis: Mapping[str, Any]) -> list[str]:
    """Fontes de log que a hipótese precisa, vindas de log_sources ou expected_data."""
    raw = hypothesis.get("log_sources", hypothesis.get("sources"))
    if raw is not None:
        return _string_list(raw, "log_sources")
    expected = hypothesis.get("expected_data")
    if isinstance(expected, Mapping):
        return _string_list(expected.keys(), "expected_data")
    if isinstance(expected, (list, tuple)):
        sources = []
        for item in expected:
            if isinstance(item, str):
                sources.append(item)
            elif isinstance(item, Mapping) and isinstance(item.get("source"), str):
                sources.append(item["source"])
        return sources
    return []


# ---------------------------------------------------------------------------
# Criação e testabilidade
# ---------------------------------------------------------------------------

def draft_hunt_hypothesis(
    *,
    actor: str,
    technique: str,
    expected_data: Any,
    falsification_criterion: str,
    tactic: str | None = None,
    title: str | None = None,
) -> dict[str, Any]:
    """Rascunha hipótese de caça estruturada com ator, técnica, dado esperado e critério de refutação.

    ``expected_data`` é a lista de fontes de log (ou mapeamento fonte ->
    descrição) onde o dado esperado deveria aparecer.
    """
    actor = _text(actor, "actor")
    technique = _text(technique, "technique")
    falsification_criterion = _text(falsification_criterion, "falsification_criterion")
    if isinstance(expected_data, Mapping):
        expected = {str(k): str(v) for k, v in expected_data.items()}
        if not expected:
            raise ValidationError("expected_data must not be empty")
    elif isinstance(expected_data, (list, tuple)) and expected_data:
        expected = _string_list(expected_data, "expected_data")
    else:
        raise ValidationError("expected_data must be a non-empty mapping or list")
    hypothesis = {
        "id": _stable_id([actor, technique, expected, falsification_criterion]),
        "title": title.strip() if isinstance(title, str) and title.strip() else (
            f"{actor} usa {technique}"
        ),
        "actor": actor,
        "technique": technique,
        "tactic": tactic.strip() if isinstance(tactic, str) and tactic.strip() else None,
        "expected_data": expected,
        "falsification_criterion": falsification_criterion,
        "status": "draft",
        "evidence": [],
        "outcome": None,
    }
    return hypothesis


def score_hypothesis_testability(
    hypothesis: Any,
    available_sources: Any,
) -> dict[str, Any]:
    """Pontua se a hipótese é testável com os logs disponíveis antes de gastar esforço.

    O escore é a fração das fontes necessárias cobertas pelas fontes
    disponíveis, de 0 a 100. Sem fontes necessárias, a hipótese não é
    testável.
    """
    hyp = _hypothesis(hypothesis)
    available = _string_list(available_sources, "available_sources")
    needed = _sources_of(hyp)
    if not needed:
        return {
            "score": 0.0,
            "covered": [],
            "missing": [],
            "testable": False,
            "reason": "hypothesis declares no log sources",
        }
    available_set = set(available)
    covered = [source for source in needed if source in available_set]
    missing = [source for source in needed if source not in available_set]
    score = round(100.0 * len(covered) / len(needed), 2)
    return {
        "score": score,
        "covered": covered,
        "missing": missing,
        "testable": not missing,
        "reason": "" if not missing else f"missing sources: {', '.join(missing)}",
    }


def link_hypothesis_to_technique(
    hypothesis: Any,
    technique_catalog: Any,
) -> dict[str, Any]:
    """Liga hipótese a técnicas e táticas do ATT&CK para guiar a busca.

    ``technique_catalog`` é uma lista de mapeamentos com ``id`` (ex. T1071)
    e ``name``; a hipótese casa pelo id ou pelo nome da técnica.
    """
    hyp = _hypothesis(hypothesis)
    if isinstance(technique_catalog, (str, bytes, Mapping)) or not isinstance(technique_catalog, Iterable):
        raise ValidationError("technique_catalog must be a sequence of mappings")
    catalog = [dict(item) for item in technique_catalog]
    for item in catalog:
        if not isinstance(item, Mapping):
            raise ValidationError("each catalog entry must be a mapping")
    technique = _text(hyp.get("technique"), "hypothesis technique")
    matches = [
        entry for entry in catalog
        if str(entry.get("id", "")).upper() == technique.upper()
        or str(entry.get("name", "")).lower() == technique.lower()
    ]
    if not matches:
        raise ValidationError(f"technique not found in catalog: {technique}")
    hyp = dict(hyp)
    hyp["techniques"] = [
        {
            "id": str(entry.get("id", "")),
            "name": str(entry.get("name", "")),
            "tactic": str(entry.get("tactic", entry.get("tactics", ""))),
        }
        for entry in matches
    ]
    tactics = sorted({entry["tactic"] for entry in hyp["techniques"] if entry["tactic"]})
    hyp["tactics"] = tactics
    return hyp


def derive_hunt_questions(hypothesis: Any) -> list[str]:
    """Deriva perguntas investigáveis de uma hipótese em linguagem de consulta."""
    hyp = _hypothesis(hypothesis)
    technique = _text(hyp.get("technique"), "hypothesis technique")
    actor = _text(hyp.get("actor"), "hypothesis actor")
    sources = _sources_of(hyp)
    if not sources:
        raise ValidationError("hypothesis declares no log sources to question")
    questions = [
        f"Quais eventos em {source} mostram {actor} usando {technique}?"
        for source in sources
    ]
    criterion = hyp.get("falsification_criterion")
    if isinstance(criterion, str) and criterion:
        questions.append(
            f"O que deveria aparecer em {sources[0]} se {actor} usasse "
            f"{technique}, e está ausente? ({criterion})"
        )
    return questions


def rank_hypotheses_by_coverage(
    hypotheses: Any,
    available_sources: Any,
) -> list[dict[str, Any]]:
    """Ordena hipóteses por cobertura de dados e risco da técnica associada.

    A ordem é por escore de testabilidade e, em empate, pelo ``risk``
    declarado na hipótese (0-100, padrão 50).
    """
    items = _hypotheses(hypotheses)
    available = _string_list(available_sources, "available_sources")
    ranked: list[dict[str, Any]] = []
    for hyp in items:
        result = score_hypothesis_testability(hyp, available)
        risk = hyp.get("risk", 50)
        if isinstance(risk, bool) or not isinstance(risk, (int, float)) or not 0 <= risk <= 100:
            raise ValidationError("hypothesis risk must be a number between 0 and 100")
        ranked.append({
            "hypothesis": hyp,
            "score": result["score"],
            "risk": float(risk),
            "missing_sources": result["missing"],
        })
    ranked.sort(key=lambda item: (item["score"], item["risk"]), reverse=True)
    for position, item in enumerate(ranked, start=1):
        item["rank"] = position
    return ranked


# ---------------------------------------------------------------------------
# Evidência, refutação e desfecho
# ---------------------------------------------------------------------------

def attach_hypothesis_evidence(
    hypothesis: Any,
    evidence: Any,
    *,
    supports: bool = True,
) -> dict[str, Any]:
    """Anexa eventos e artefatos como evidência de apoio ou refutação da hipótese."""
    hyp = _hypothesis(hypothesis)
    if isinstance(evidence, (str, bytes, Mapping)) or not isinstance(evidence, Iterable):
        raise ValidationError("evidence must be a sequence of mappings")
    items = [dict(item) for item in evidence]
    for item in items:
        if not isinstance(item, Mapping):
            raise ValidationError("each evidence item must be a mapping")
        _text(item.get("id"), "evidence id")
    hyp = dict(hyp)
    current = list(hyp.get("evidence") or [])
    for item in items:
        entry = dict(item)
        entry["supports"] = supports
        current.append(entry)
    hyp["evidence"] = current
    return hyp


def refute_hypothesis_with_absence(
    hypothesis: Any,
    *,
    expected_data: str,
    searched_sources: Any,
) -> dict[str, Any]:
    """Registra refutação quando o dado esperado não aparece onde deveria aparecer.

    A ausência só refuta se as fontes foram de fato consultadas: por isso
    ``searched_sources`` é obrigatório e não pode ser vazio.
    """
    hyp = _hypothesis(hypothesis)
    expected_data = _text(expected_data, "expected_data")
    sources = _string_list(searched_sources, "searched_sources")
    if not sources:
        raise ValidationError("searched_sources must not be empty")
    hyp = dict(hyp)
    hyp["status"] = "refuted"
    hyp["outcome"] = "refuted"
    hyp["refutation"] = {
        "method": "absence",
        "expected_data": expected_data,
        "searched_sources": sources,
        "reason": (
            f"{expected_data} was not found in {', '.join(sources)} "
            "where it should appear"
        ),
    }
    return hyp


def split_hypothesis_into_queries(hypothesis: Any) -> list[dict[str, Any]]:
    """Divide hipótese ampla em consultas menores executáveis sobre os dados.

    Uma consulta por fonte de log necessária, com a pergunta correspondente.
    """
    hyp = _hypothesis(hypothesis)
    hyp_id = hyp.get("id", "unknown")
    sources = _sources_of(hyp)
    if not sources:
        raise ValidationError("hypothesis declares no log sources")
    technique = _text(hyp.get("technique"), "hypothesis technique")
    actor = _text(hyp.get("actor"), "hypothesis actor")
    return [
        {
            "id": f"{hyp_id}-q{index + 1}",
            "hypothesis_id": hyp_id,
            "source": source,
            "question": f"Quais eventos em {source} mostram {actor} usando {technique}?",
            "technique": technique,
        }
        for index, source in enumerate(sources)
    ]


def merge_duplicate_hypotheses(hypotheses: Any) -> list[dict[str, Any]]:
    """Funde hipóteses equivalentes propostas por analistas diferentes.

    Equivalência é (ator, técnica, dado esperado) iguais; as evidências
    são somadas e o primeiro id é mantido.
    """
    items = _hypotheses(hypotheses)
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for hyp in items:
        actor = _text(hyp.get("actor"), "hypothesis actor")
        technique = _text(hyp.get("technique"), "hypothesis technique")
        expected = hyp.get("expected_data")
        key = _stable_id([actor, technique, expected])
        if key not in merged:
            merged[key] = dict(hyp)
            merged[key]["evidence"] = list(hyp.get("evidence") or [])
            order.append(key)
        else:
            target = merged[key]
            target["evidence"] = list(target.get("evidence") or []) + list(hyp.get("evidence") or [])
            if target.get("status") == "draft" and hyp.get("status") not in (None, "draft"):
                target["status"] = hyp["status"]
    return [merged[key] for key in order]


def expire_stale_hypotheses(
    hypotheses: Any,
    *,
    max_age_days: float,
    reference: Any = None,
) -> list[dict[str, Any]]:
    """Marca hipóteses sem teste há muito tempo como expiradas para revisão.

    A idade é medida desde ``last_tested`` (ou ``created``) até ``reference``
    (padrão: agora). Hipóteses sem nenhum carimbo de tempo não são marcadas.
    """
    items = _hypotheses(hypotheses)
    if isinstance(max_age_days, bool) or not isinstance(max_age_days, (int, float)) or max_age_days <= 0:
        raise ValidationError("max_age_days must be a positive number")
    now = _timestamp(reference, "reference") if reference is not None else datetime.now(timezone.utc).timestamp()
    out: list[dict[str, Any]] = []
    for hyp in items:
        hyp = dict(hyp)
        stamp = hyp.get("last_tested", hyp.get("created"))
        expired = False
        if stamp is not None:
            age_days = (now - _timestamp(stamp, "last_tested")) / 86400.0
            expired = age_days > max_age_days
        hyp["expired"] = expired
        if expired and hyp.get("status") not in ("confirmed", "refuted"):
            hyp["status"] = "expired"
        out.append(hyp)
    return out


def tag_hypothesis_outcome(hypothesis: Any, outcome: str) -> dict[str, Any]:
    """Rotula o desfecho da hipótese (confirmada, refutada, inconclusiva)."""
    hyp = _hypothesis(hypothesis)
    if outcome not in _OUTCOMES:
        raise ValidationError(f"outcome must be one of {', '.join(_OUTCOMES)}")
    hyp = dict(hyp)
    hyp["outcome"] = outcome
    hyp["status"] = outcome
    return hyp


def estimate_hypothesis_effort(
    hypothesis: Any,
    *,
    volume_per_source: Any = None,
) -> dict[str, Any]:
    """Estima esforço de teste a partir de fontes de dados e volume envolvidos.

    Base de 1 hora por fonte e 0,5 hora por item de dado esperado, mais um
    fator de volume (log10 do volume por fonte, quando informado).
    """
    hyp = _hypothesis(hypothesis)
    sources = _sources_of(hyp)
    expected = hyp.get("expected_data")
    if isinstance(expected, Mapping):
        item_count = len(expected)
    elif isinstance(expected, (list, tuple)):
        item_count = len(expected)
    else:
        item_count = 0
    hours = 1.0 * len(sources) + 0.5 * item_count
    volume_factor = 0.0
    if volume_per_source is not None:
        if isinstance(volume_per_source, bool) or not isinstance(volume_per_source, (int, float)) or volume_per_source < 0:
            raise ValidationError("volume_per_source must be a non-negative number")
        if volume_per_source > 0:
            volume_factor = math.log10(volume_per_source)
            hours += volume_factor
    hours = round(max(0.5, hours), 2)
    level = "baixo" if hours <= 2 else ("medio" if hours <= 6 else "alto")
    return {
        "estimated_hours": hours,
        "level": level,
        "source_count": len(sources),
        "expected_item_count": item_count,
        "volume_factor_hours": round(volume_factor, 2),
    }


def map_hypothesis_to_log_sources(
    hypothesis: Any,
    source_inventory: Any,
) -> dict[str, Any]:
    """Indica quais fontes de log podem confirmar ou refutar cada hipótese.

    ``source_inventory`` é uma lista de mapeamentos com ``name`` e
    ``techniques`` (técnicas que a fonte cobre).
    """
    hyp = _hypothesis(hypothesis)
    if isinstance(source_inventory, (str, bytes, Mapping)) or not isinstance(source_inventory, Iterable):
        raise ValidationError("source_inventory must be a sequence of mappings")
    technique = _text(hyp.get("technique"), "hypothesis technique")
    sources: list[str] = []
    for entry in source_inventory:
        if not isinstance(entry, Mapping):
            raise ValidationError("each inventory entry must be a mapping")
        name = _text(entry.get("name"), "inventory source name")
        techniques = entry.get("techniques", entry.get("technique"))
        covered: list[str] = []
        if isinstance(techniques, (list, tuple)):
            covered = [str(t) for t in techniques]
        elif isinstance(techniques, str):
            covered = [techniques]
        if technique.upper() in [t.upper() for t in covered] or technique.lower() in [t.lower() for t in covered]:
            sources.append(name)
    return {
        "hypothesis_id": hyp.get("id"),
        "technique": technique,
        "sources": sources,
        "uncovered": not sources,
    }


def clone_hypothesis_for_variant(
    hypothesis: Any,
    *,
    technique: str,
    title: str | None = None,
) -> dict[str, Any]:
    """Clona hipótese para testar variante da técnica no mesmo ambiente."""
    hyp = _hypothesis(hypothesis)
    technique = _text(technique, "technique")
    original_id = hyp.get("id")
    clone = dict(hyp)
    clone["id"] = _stable_id([original_id, technique, "variant"])
    clone["technique"] = technique
    clone["status"] = "draft"
    clone["outcome"] = None
    clone["evidence"] = []
    clone["variant_of"] = original_id
    clone["title"] = (
        title.strip() if isinstance(title, str) and title.strip()
        else f"Variante ({technique}) de {hyp.get('title', original_id)}"
    )
    return clone


def review_hypothesis_bias(hypotheses: Any) -> list[dict[str, Any]]:
    """Sinaliza vieses comuns (foco só no último incidente, técnica da moda).

    Checa: concentração excessiva numa só técnica, hipóteses sem critério
    de refutação e concentração num só estágio/tática.
    """
    items = _hypotheses(hypotheses)
    if not items:
        return []
    techniques: dict[str, int] = {}
    tactics: dict[str, int] = {}
    for hyp in items:
        technique = str(hyp.get("technique", "")).strip()
        if technique:
            techniques[technique] = techniques.get(technique, 0) + 1
        tactic = str(hyp.get("tactic", hyp.get("tactics", ""))).strip()
        if tactic:
            tactics[tactic] = tactics.get(tactic, 0) + 1
    findings: list[dict[str, Any]] = []
    for hyp in items:
        biases: list[str] = []
        technique = str(hyp.get("technique", "")).strip()
        if technique and techniques.get(technique, 0) / len(items) > 0.5:
            biases.append("foco repetido numa só técnica")
        if not hyp.get("falsification_criterion"):
            biases.append("sem critério de refutação")
        tactic = str(hyp.get("tactic", hyp.get("tactics", ""))).strip()
        if tactic and tactics.get(tactic, 0) / len(items) > 0.5:
            biases.append("foco num só estágio/tática")
        findings.append({
            "hypothesis_id": hyp.get("id"),
            "biases": biases,
        })
    return findings


def chain_hypotheses_by_stage(hypotheses: Any) -> list[dict[str, Any]]:
    """Encadeia hipóteses por estágio da kill chain para caçar a campanha inteira.

    Estágios desconhecidos ou ausentes vão para o fim, no grupo "other".
    """
    items = _hypotheses(hypotheses)
    by_stage: dict[str, list[dict[str, Any]]] = {stage: [] for stage in _KILL_CHAIN_STAGES}
    other: list[dict[str, Any]] = []
    for hyp in items:
        stage = str(hyp.get("stage", hyp.get("tactic", ""))).strip().lower().replace(" ", "_").replace("-", "_")
        if stage in by_stage:
            by_stage[stage].append(hyp)
        else:
            other.append(hyp)
    chain = [
        {"stage": stage, "hypotheses": by_stage[stage]}
        for stage in _KILL_CHAIN_STAGES
        if by_stage[stage]
    ]
    if other:
        chain.append({"stage": "other", "hypotheses": other})
    return chain


def record_hypothesis_falsification(
    hypothesis: Any,
    *,
    refuting_evidence: Any,
    note: str | None = None,
) -> dict[str, Any]:
    """Registra formalmente a falsificação com o dado que a refutou."""
    hyp = _hypothesis(hypothesis)
    if isinstance(refuting_evidence, (str, bytes, Mapping)) or not isinstance(refuting_evidence, Iterable):
        raise ValidationError("refuting_evidence must be a sequence of mappings")
    items = [dict(item) for item in refuting_evidence]
    if not items:
        raise ValidationError("refuting_evidence must not be empty")
    for item in items:
        if not isinstance(item, Mapping):
            raise ValidationError("each refuting evidence item must be a mapping")
        _text(item.get("id"), "refuting evidence id")
    hyp = dict(hyp)
    hyp["status"] = "refuted"
    hyp["outcome"] = "refuted"
    hyp["falsification"] = {
        "refuting_evidence": items,
        "note": note.strip() if isinstance(note, str) and note.strip() else None,
    }
    return hyp


def suggest_hypothesis_from_anomaly(anomaly: Any) -> dict[str, Any]:
    """Sugere hipótese inicial a partir de uma anomalia detectada nas séries.

    Mapeia o tipo da anomalia (``type`` ou ``anomaly_type``) para uma
    técnica conhecida; tipos sem mapeamento geram uma hipótese genérica de
    investigação, sem inventar técnica.
    """
    if not isinstance(anomaly, Mapping):
        raise ValidationError("anomaly must be a mapping")
    anomaly_type = str(
        anomaly.get("type", anomaly.get("anomaly_type", "unknown"))
    ).strip().lower()
    mapping = _ANOMALY_TECHNIQUES.get(anomaly_type)
    if mapping:
        technique_id, technique_name, tactic = mapping
        technique = f"{technique_id} {technique_name}"
    else:
        technique = "Técnica a determinar"
        tactic = None
    detail = anomaly.get("value", anomaly.get("detail", anomaly_type))
    return draft_hunt_hypothesis(
        actor="Ator desconhecido",
        technique=technique,
        expected_data=["logs"],
        falsification_criterion=(
            f"Ausência de evidência de {technique} nos logs após busca "
            f"pela anomalia {anomaly_type} ({detail})"
        ),
        tactic=tactic,
        title=f"Investigar anomalia {anomaly_type}",
    )


def validate_hypothesis_scope(
    hypothesis: Any,
    *,
    available_sources: Any,
    max_sources: int = 5,
    max_days: int = 30,
) -> dict[str, Any]:
    """Verifica se o escopo da hipótese cabe nos dados e no tempo disponíveis."""
    hyp = _hypothesis(hypothesis)
    available = _string_list(available_sources, "available_sources")
    if max_sources < 1:
        raise ValidationError("max_sources must be at least 1")
    if max_days < 1:
        raise ValidationError("max_days must be at least 1")
    needed = _sources_of(hyp)
    issues: list[str] = []
    missing = [source for source in needed if source not in set(available)]
    if missing:
        issues.append(f"fontes indisponíveis: {', '.join(missing)}")
    if len(needed) > max_sources:
        issues.append(f"muitas fontes ({len(needed)} > {max_sources})")
    window = hyp.get("time_window_days", hyp.get("window_days"))
    if window is not None:
        if isinstance(window, bool) or not isinstance(window, (int, float)) or window <= 0:
            raise ValidationError("time_window_days must be a positive number")
        if window > max_days:
            issues.append(f"janela de {window} dias excede o máximo de {max_days}")
    if not needed:
        issues.append("hipótese sem fontes de log declaradas")
    return {
        "valid": not issues,
        "issues": issues,
        "needed_sources": needed,
        "missing_sources": missing,
    }


def export_hypothesis_register(
    hypotheses: Any,
    *,
    fmt: str = "json",
) -> str:
    """Exporta o registro de hipóteses com status e desfechos para revisão.

    ``fmt`` pode ser ``"json"`` (lista JSON) ou ``"markdown"`` (tabela).
    """
    items = _hypotheses(hypotheses)
    if fmt not in ("json", "markdown"):
        raise ValidationError("fmt must be 'json' or 'markdown'")
    rows = [
        {
            "id": hyp.get("id"),
            "title": hyp.get("title"),
            "actor": hyp.get("actor"),
            "technique": hyp.get("technique"),
            "status": hyp.get("status"),
            "outcome": hyp.get("outcome"),
        }
        for hyp in items
    ]
    if fmt == "json":
        return json.dumps(rows, ensure_ascii=False, indent=2, sort_keys=True)
    lines = ["| id | título | ator | técnica | status | desfecho |",
             "|---|---|---|---|---|---|"]
    for row in rows:
        cells = [str(row[key] if row[key] is not None else "") for key in
                 ("id", "title", "actor", "technique", "status", "outcome")]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"
