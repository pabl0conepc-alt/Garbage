"""Briefings e informes de situação (grupo J, lote J01).

Cria notas de briefing curtas para decisão rápida, agenda a entrega,
gera o briefing diário e o resumo semanal do caso, e monta informes
de situação (SITREP) e estimativas de inteligência com cenários e
probabilidades.

Tudo aqui é offline e só biblioteca padrão: os dados entram como
dicts já fornecidos pelo operador; nenhuma função faz requisição de
rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: os briefings reproduzem apenas os dados do caso
fornecidos pelo operador. Antes de circular um briefing fora da
equipe, remova dados pessoais; nenhuma função aqui resolve pessoas
nem busca dados pessoais.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_briefing_note",
    "schedule_briefing_delivery",
    "generate_daily_briefing",
    "generate_weekly_summary",
    "create_situation_report",
    "create_intelligence_estimate",
]


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    return copy.deepcopy(value)


def _clean(value: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def _now_iso() -> str:
    """Instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any, name: str) -> datetime:
    """Converte um timestamp ISO 8601 em datetime (ou levanta erro)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} must be an ISO 8601 timestamp string")
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ValidationError(f"{name} is not a valid ISO 8601 timestamp: {value!r}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _severity_rank(severity: Any) -> int:
    """Ordem numérica da severidade (menor = mais grave)."""
    return {"crítica": 0, "critical": 0, "alta": 1, "high": 1,
            "média": 2, "medium": 2, "baixa": 3, "low": 3}.get(
                str(severity).strip().lower(), 2)


def create_briefing_note(title: str, key_points: list[str],
                         case_id: str = "", decision_needed: str = "",
                         author: str = "") -> dict[str, Any]:
    """Cria uma nota de briefing curta para decisão rápida.

    Recebe o título, até dez pontos-chave, o caso, a decisão que se
    espera do destinatário e o autor. Devolve a nota pronta para
    entrega, com data de criação e contagem de pontos.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title must be a non-empty string")
    if not isinstance(key_points, list) or not key_points:
        raise ValidationError("key_points must be a non-empty list of strings")
    if len(key_points) > 10:
        raise ValidationError("key_points must have at most 10 items")
    if not all(isinstance(p, str) and p.strip() for p in key_points):
        raise ValidationError("each key point must be a non-empty string")
    return {"title": _clean(title, 300),
            "case_id": _clean(case_id, 100),
            "key_points": [_clean(p, 500) for p in key_points],
            "points_count": len(key_points),
            "decision_needed": _clean(decision_needed, 1000),
            "author": _clean(author, 200),
            "created_at": _now_iso()}


def schedule_briefing_delivery(briefing: dict[str, Any],
                               recipients: list[str],
                               deliver_at: str) -> dict[str, Any]:
    """Agenda a entrega de um briefing aos destinatários do caso.

    A data de entrega precisa ser um timestamp ISO 8601 no futuro.
    Devolve o agendamento com status ``scheduled``; destinatários
    duplicados são ignorados.
    """
    briefing = _require_mapping(briefing, "briefing")
    if not isinstance(recipients, list) or not recipients:
        raise ValidationError("recipients must be a non-empty list")
    seen: set[str] = set()
    clean_recipients = []
    for recipient in recipients:
        if not isinstance(recipient, str) or not recipient.strip():
            raise ValidationError("each recipient must be a non-empty string")
        name = recipient.strip()
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        clean_recipients.append(name)
    when = _parse_ts(deliver_at, "deliver_at")
    if when <= datetime.now(timezone.utc):
        raise ValidationError("deliver_at must be in the future")
    return {"briefing_title": _clean(briefing.get("title", ""), 300),
            "case_id": _clean(briefing.get("case_id", ""), 100),
            "recipients": clean_recipients,
            "deliver_at": _clean(deliver_at, 50),
            "status": "scheduled",
            "scheduled_at": _now_iso()}


def generate_daily_briefing(case: dict[str, Any], date: str,
                            events_since: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Gera o briefing diário com as novidades do caso.

    Resume os eventos novos desde o último briefing (ordenados no
    tempo), os achados mais graves do caso e as ações pendentes, num
    texto curto de leitura diária.
    """
    case = _require_mapping(case, "case")
    _parse_ts(date, "date")
    events = _require_list(events_since or [], "events_since")
    parsed = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("each event must be a dict")
        parsed.append((_parse_ts(event.get("timestamp"), "event.timestamp"), event))
    parsed.sort(key=lambda item: item[0])
    findings = case.get("findings") or []
    if not isinstance(findings, list):
        raise ValidationError("case.findings must be a list")
    top_findings = sorted(
        (f for f in findings if isinstance(f, dict)),
        key=lambda f: _severity_rank(f.get("severity")))[:3]
    lines = [f"Briefing diário — caso {_clean(case.get('case_id', ''), 100)} — {date}."]
    lines.append(f"{len(parsed)} evento(s) novo(s) desde o último briefing.")
    for _, event in parsed:
        lines.append(f"- {_clean(event.get('timestamp', ''), 50)}: "
                     f"{_clean(event.get('description', ''), 300)}")
    for finding in top_findings:
        lines.append(f"Achado ({str(finding.get('severity', '')).lower()}): "
                     f"{_clean(finding.get('title', ''), 300)}")
    gaps = [g for g in case.get("gaps", []) if isinstance(g, str)]
    if gaps:
        lines.append(f"Pendente: {_clean(gaps[0], 300)}")
    return {"case_id": _clean(case.get("case_id", ""), 100),
            "date": date,
            "new_events": [{"timestamp": _clean(e.get("timestamp"), 50),
                            "description": _clean(e.get("description", ""), 500)}
                           for _, e in parsed],
            "top_findings": [_clean(f.get("title", ""), 300) for f in top_findings],
            "pending_gaps": len(gaps),
            "text": " ".join(lines)}


def generate_weekly_summary(case: dict[str, Any], week_start: str,
                            activities: list[dict[str, Any]]) -> dict[str, Any]:
    """Gera o resumo semanal de atividades e achados.

    Agrupa as atividades da semana por tipo, conta achados por
    severidade e lista os marcos registrados, num resumo pronto para
    acompanhamento semanal do caso.
    """
    case = _require_mapping(case, "case")
    _parse_ts(week_start, "week_start")
    activities = _require_list(activities, "activities")
    by_type: dict[str, int] = {}
    milestones = []
    for activity in activities:
        if not isinstance(activity, dict):
            raise ValidationError("each activity must be a dict")
        kind = str(activity.get("type", "atividade")).strip() or "atividade"
        by_type[kind] = by_type.get(kind, 0) + 1
        if activity.get("milestone"):
            milestones.append(_clean(activity.get("description", ""), 500))
    findings = case.get("findings") or []
    if not isinstance(findings, list):
        raise ValidationError("case.findings must be a list")
    by_severity: dict[str, int] = {}
    for finding in findings:
        if isinstance(finding, dict):
            label = str(finding.get("severity", "média")).strip().lower()
            by_severity[label] = by_severity.get(label, 0) + 1
    return {"case_id": _clean(case.get("case_id", ""), 100),
            "week_start": week_start,
            "activities_total": len(activities),
            "activities_by_type": by_type,
            "milestones": milestones,
            "findings_by_severity": by_severity,
            "findings_total": len(findings)}


def create_situation_report(case_id: str, situation: str,
                            developments: list[str],
                            assessment: str,
                            next_update: str | None = None) -> dict[str, Any]:
    """Cria um informe de situação (SITREP) com formato fixo.

    O formato fixo tem os campos: situação atual, desenvolvimentos
    (lista ordenada), avaliação e próxima atualização. O número do
    informe é derivado do instante de criação.
    """
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValidationError("case_id must be a non-empty string")
    if not isinstance(situation, str) or not situation.strip():
        raise ValidationError("situation must be a non-empty string")
    if not isinstance(developments, list) or not developments or not all(
            isinstance(d, str) and d.strip() for d in developments):
        raise ValidationError("developments must be a non-empty list of strings")
    if not isinstance(assessment, str) or not assessment.strip():
        raise ValidationError("assessment must be a non-empty string")
    if next_update is not None:
        _parse_ts(next_update, "next_update")
    now = _now_iso()
    return {"format": "SITREP",
            "number": f"SITREP-{now[:10]}-{now[11:13]}{now[14:16]}",
            "case_id": _clean(case_id, 100),
            "situation": _clean(situation, 2000),
            "developments": [_clean(d, 500) for d in developments],
            "assessment": _clean(assessment, 2000),
            "next_update": next_update,
            "created_at": now}


def create_intelligence_estimate(title: str,
                                 scenarios: list[dict[str, Any]],
                                 case_id: str = "") -> dict[str, Any]:
    """Cria uma estimativa de inteligência com cenários e probabilidades.

    Cada cenário leva ``name``, ``probability`` (0 a 100) e
    ``indicators``. As probabilidades são normalizadas para somar 100
    e o cenário mais provável é destacado como cenário principal.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title must be a non-empty string")
    scenarios = _require_list(scenarios, "scenarios")
    if len(scenarios) < 2:
        raise ValidationError("at least two scenarios are required")
    total = 0.0
    normalized = []
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise ValidationError("each scenario must be a dict")
        if not str(scenario.get("name", "")).strip():
            raise ValidationError("each scenario needs a non-empty name")
        probability = scenario.get("probability")
        if isinstance(probability, bool) or not isinstance(probability, (int, float)) \
                or not 0 <= probability <= 100:
            raise ValidationError("scenario probability must be a number from 0 to 100")
        total += float(probability)
        indicators = scenario.get("indicators", [])
        if not isinstance(indicators, list) or not all(
                isinstance(i, str) for i in indicators):
            raise ValidationError("scenario indicators must be a list of strings")
        normalized.append({"name": _clean(scenario["name"], 300),
                           "probability": float(probability),
                           "indicators": [_clean(i, 300) for i in indicators],
                           "implication": _clean(scenario.get("implication", ""), 1000)})
    if total <= 0:
        raise ValidationError("scenario probabilities must sum to more than 0")
    for scenario in normalized:
        scenario["probability_normalized"] = round(
            scenario["probability"] / total * 100, 2)
    normalized.sort(key=lambda s: -s["probability_normalized"])
    return {"title": _clean(title, 300),
            "case_id": _clean(case_id, 100),
            "scenarios": normalized,
            "most_likely": normalized[0]["name"],
            "created_at": _now_iso()}
