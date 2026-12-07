"""Triagem de incidentes: severidade, impacto, urgência e abertura (grupo G, lote G04).

Classifica a severidade inicial do incidente por impacto e escopo,
pontua impacto (confidencialidade, integridade, disponibilidade) e
urgência (ritmo de propagação), registra o comandante do incidente e sua
cadeia de suplência, abre incidentes a partir de alertas triados, liga
alertas a incidentes abertos e redige o resumo inicial.

Tudo aqui é offline e só biblioteca padrão: incidentes e alertas entram
como dicts já fornecidos pelo operador; nenhuma função faz requisição de
rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com dados do incidente e do
alerta fornecidos pelo operador. Não resolve pessoas, não busca dados
pessoais e não faz doxxing; o comandante é registrado apenas pelo nome
e papel informados pelo operador.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "triage_incident_severity",
    "score_incident_impact",
    "score_incident_urgency",
    "assign_incident_commander",
    "open_incident_from_alert",
    "link_alerts_to_incident",
    "draft_incident_summary",
]

_SEVERITY_LABELS = ("P1", "P2", "P3", "P4")
_SENSITIVITY_SCORES = {
    "publico": 1, "público": 1, "public": 1,
    "interno": 2, "internal": 2,
    "confidencial": 4, "confidential": 4,
    "restrito": 5, "restricted": 5,
    "pessoal": 5, "personal": 5, "sensivel": 5, "sensível": 5,
}
_SCOPE_POINTS = {"isolado": 0, "isolated": 0, "host": 0,
                 "departamento": 2, "department": 2, "setor": 2,
                 "organizacao": 4, "organizacional": 4, "organization": 4,
                 "multiplo": 4, "multi-site": 4}
_MAX_ITEMS = 10_000


def _require_mapping(value: Any, name: str = "incident") -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many items in {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou devolve None."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _now_iso() -> str:
    """Timestamp UTC atual em ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clamp_score(value: Any, name: str) -> int:
    """Valida uma pontuação 0-5 e devolve o inteiro."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} must be a number between 0 and 5")
    if not 0 <= value <= 5:
        raise ValidationError(f"{name} must be between 0 and 5")
    return int(value)


def _impact_level(total: int) -> str:
    """Rótulo de impacto a partir do total CIA (0-15)."""
    if total >= 12:
        return "crítico"
    if total >= 8:
        return "alto"
    if total >= 4:
        return "moderado"
    return "baixo"


def score_incident_impact(incident: Any) -> dict[str, Any]:
    """Pontua o impacto do incidente em confidencialidade, integridade e disponibilidade.

    Aceita os três eixos explícitos (``confidentiality``/``integrity``/
    ``availability``, 0-5) ou os deriva dos campos: ``data_sensitivity``
    (público/interno/confidencial/restrito/pessoal), ``data_modified`` ou
    ``records_affected`` (integridade) e ``services_down`` ou
    ``downtime_hours`` (disponibilidade). Devolve os três eixos, o total
    (0-15) e o rótulo de impacto.
    """
    incident = _require_mapping(incident, "incident")
    if "confidentiality" in incident or "integrity" in incident or "availability" in incident:
        confidentiality = _clamp_score(incident.get("confidentiality", 0), "confidentiality")
        integrity = _clamp_score(incident.get("integrity", 0), "integrity")
        availability = _clamp_score(incident.get("availability", 0), "availability")
    else:
        sensitivity = str(incident.get("data_sensitivity") or "").strip().lower()
        if sensitivity and sensitivity not in _SENSITIVITY_SCORES:
            raise ValidationError(f"unsupported data_sensitivity: {sensitivity}")
        confidentiality = _SENSITIVITY_SCORES.get(sensitivity, 0)
        if incident.get("data_modified"):
            modified = incident["data_modified"]
            if isinstance(modified, bool):
                integrity = 4 if modified else 0
            elif isinstance(modified, (int, float)) and not isinstance(modified, bool):
                integrity = 5 if modified >= 1000 else 3 if modified >= 10 else 1
            else:
                raise ValidationError("data_modified must be a bool or a count")
        elif isinstance(incident.get("records_affected"), (int, float)) and not isinstance(incident.get("records_affected"), bool):
            records = incident["records_affected"]
            integrity = 5 if records >= 10000 else 4 if records >= 1000 else 2 if records >= 10 else 1
        else:
            integrity = 0
        services_down = incident.get("services_down", 0)
        downtime = incident.get("downtime_hours", 0)
        if not isinstance(services_down, (int, float)) or isinstance(services_down, bool):
            raise ValidationError("services_down must be a number")
        if not isinstance(downtime, (int, float)) or isinstance(downtime, bool):
            raise ValidationError("downtime_hours must be a number")
        availability = 0
        if services_down >= 3 or downtime >= 8:
            availability = 5
        elif services_down >= 1 or downtime >= 1:
            availability = 3
    total = confidentiality + integrity + availability
    return {"confidentiality": confidentiality, "integrity": integrity,
            "availability": availability, "total": total,
            "impact": _impact_level(total)}


def score_incident_urgency(incident: Any) -> dict[str, Any]:
    """Pontua a urgência do incidente pelo ritmo de propagação observado.

    Usa ``affected_assets`` e ``affected_assets_initial`` com
    ``hours_since_first_seen`` para calcular a taxa de propagação
    (ativos/hora), somada a ``spreading`` (propagação ativa) e
    ``active_exfiltration`` (exfiltração em curso). Devolve urgência
    0-5, a taxa e os fatores que pesaram.
    """
    incident = _require_mapping(incident, "incident")
    affected = incident.get("affected_assets", 0)
    initial = incident.get("affected_assets_initial", affected)
    hours = incident.get("hours_since_first_seen", 0)
    for name, value in (("affected_assets", affected),
                        ("affected_assets_initial", initial),
                        ("hours_since_first_seen", hours)):
        if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
            raise ValidationError(f"{name} must be a non-negative number")
    spreading = bool(incident.get("spreading", False))
    exfiltrating = bool(incident.get("active_exfiltration", False))
    rate = 0.0
    if hours > 0 and affected > initial:
        rate = (affected - initial) / hours
    urgency = 0
    factors: list[str] = []
    if rate >= 5:
        urgency += 3
        factors.append(f"propagação rápida ({rate:.1f} ativos/hora)")
    elif rate >= 1:
        urgency += 2
        factors.append(f"propagação moderada ({rate:.1f} ativos/hora)")
    elif rate > 0:
        urgency += 1
        factors.append(f"propagação lenta ({rate:.1f} ativos/hora)")
    if spreading:
        urgency += 1
        factors.append("propagação ativa confirmada")
    if exfiltrating:
        urgency += 1
        factors.append("exfiltração em curso")
    urgency = min(urgency, 5)
    if not factors:
        factors.append("sem sinais de propagação")
    return {"urgency": urgency, "spread_rate_per_hour": round(rate, 2),
            "affected_assets": affected, "factors": factors}


def triage_incident_severity(incident: Any) -> dict[str, Any]:
    """Classifica a severidade inicial do incidente por impacto e escopo.

    Combina o impacto CIA (:func:`score_incident_impact`), o escopo
    (``scope``: isolado/departamento/organização, ou o número de ativos
    afetados) e a urgência (:func:`score_incident_urgency`) numa
    pontuação: >= 13 ``P1`` (crítica), >= 10 ``P2`` (alta), >= 6 ``P3``
    (média), abaixo disso ``P4`` (baixa). Devolve severidade, pontuação
    e os fatores considerados.
    """
    incident = _require_mapping(incident, "incident")
    impact = score_incident_impact(incident)
    urgency = score_incident_urgency(incident)
    scope = str(incident.get("scope") or "").strip().lower()
    if scope and scope not in _SCOPE_POINTS:
        raise ValidationError(f"unsupported scope: {scope}")
    scope_points = _SCOPE_POINTS.get(scope, 0)
    affected = incident.get("affected_assets", 0)
    if not scope and isinstance(affected, (int, float)) and not isinstance(affected, bool):
        scope_points = 4 if affected >= 50 else 2 if affected >= 5 else 0
    ongoing = bool(incident.get("ongoing", False))
    score = impact["total"] + scope_points + urgency["urgency"] + (1 if ongoing else 0)
    if score >= 13:
        severity = "P1"
    elif score >= 10:
        severity = "P2"
    elif score >= 6:
        severity = "P3"
    else:
        severity = "P4"
    factors = [f"impacto {impact['impact']} ({impact['total']}/15)",
               f"urgência {urgency['urgency']}/5"]
    if scope:
        factors.append(f"escopo: {scope}")
    if ongoing:
        factors.append("incidente em curso")
    return {"severity": severity, "score": score,
            "impact": impact, "urgency": urgency,
            "scope_points": scope_points, "factors": factors}


def assign_incident_commander(incident: Any, commander: Any, alternates: Any = None) -> dict[str, Any]:
    """Registra o comandante do incidente e sua cadeia de suplência.

    ``commander`` traz ``name`` (obrigatório) e, quando houver, ``role``
    e ``contact``. ``alternates`` é a lista de suplentes no mesmo
    formato, em ordem de acionamento. Devolve o registro com a cadeia
    completa e a data de designação. O incidente não é alterado.
    """
    incident = _require_mapping(incident, "incident")
    incident_id = str(incident.get("id") or "").strip()
    if not incident_id:
        raise ValidationError("incident must have a non-empty 'id'")
    commander = _require_mapping(commander, "commander")
    name = str(commander.get("name") or "").strip()
    if not name:
        raise ValidationError("commander must have a non-empty 'name'")
    alternates = _require_list(alternates if alternates is not None else [], "alternates")
    chain = [{"name": name, "role": str(commander.get("role") or "incident commander"),
              "contact": str(commander.get("contact") or "")}]
    for alternate in alternates:
        if not isinstance(alternate, dict):
            raise ValidationError("alternates must be dicts with 'name'")
        alt_name = str(alternate.get("name") or "").strip()
        if not alt_name:
            raise ValidationError("alternate must have a non-empty 'name'")
        if alt_name.lower() == name.lower():
            raise ValidationError("alternate must differ from the commander")
        chain.append({"name": alt_name, "role": str(alternate.get("role") or "alternate commander"),
                      "contact": str(alternate.get("contact") or "")})
    return {"incident_id": incident_id, "commander": chain[0],
            "alternates": chain[1:], "chain": chain,
            "assigned_at": _now_iso()}


def open_incident_from_alert(alert: Any) -> dict[str, Any]:
    """Abre um incidente a partir de um alerta triado, herdando seus indicadores.

    ``alert`` traz ``id`` e ``title`` (obrigatórios) e, quando houver,
    ``severity``, ``timestamp``, ``rule_id``, ``asset``/``assets`` e
    ``indicators``/``iocs``. O incidente sai com status ``"open"``,
    referência ao alerta de origem e um primeiro evento na linha do
    tempo registrando a abertura.
    """
    alert = _require_mapping(alert, "alert")
    alert_id = str(alert.get("id") or "").strip()
    if not alert_id:
        raise ValidationError("alert must have a non-empty 'id'")
    title = str(alert.get("title") or "").strip()
    if not title:
        raise ValidationError("alert must have a non-empty 'title'")
    severity = str(alert.get("severity") or "P3").strip()
    if severity not in _SEVERITY_LABELS and severity.lower() not in (
            "critical", "high", "medium", "low", "crítica", "alta", "média", "baixa"):
        raise ValidationError(f"unsupported severity: {severity}")
    opened_at = alert.get("timestamp") or _now_iso()
    if _parse_time(opened_at) is None:
        raise ValidationError("alert 'timestamp' must be an ISO 8601 timestamp")
    indicators = alert.get("indicators") or alert.get("iocs") or []
    if not isinstance(indicators, list):
        raise ValidationError("alert 'indicators' must be a list")
    assets: list[str] = []
    for key in ("asset", "assets", "host", "hostname"):
        value = alert.get(key)
        if isinstance(value, str) and value.strip():
            assets.append(value.strip())
        elif isinstance(value, list):
            assets.extend(str(v).strip() for v in value if isinstance(v, str) and str(v).strip())
    incident_id = str(alert.get("incident_id") or f"INC-{alert_id}").strip()
    return {"id": incident_id, "title": title, "severity": severity,
            "status": "open", "source_alert": alert_id,
            "rule_id": str(alert.get("rule_id") or ""),
            "opened_at": _parse_time(opened_at).isoformat().replace("+00:00", "Z"),
            "iocs": copy.deepcopy(indicators),
            "assets": sorted(set(assets)),
            "linked_alerts": [alert_id],
            "timeline": [{"timestamp": _parse_time(opened_at).isoformat().replace("+00:00", "Z"),
                          "description": f"Incidente aberto a partir do alerta {alert_id}."}],
            "summary": str(alert.get("description") or alert.get("summary") or "")}


def link_alerts_to_incident(incident: Any, alerts: Any) -> dict[str, Any]:
    """Liga alertas relacionados a um incidente já aberto.

    ``alerts`` é a lista de alertas (dicts com ``id``) ou de ids em
    texto. Os ids são adicionados a ``linked_alerts`` sem duplicar os
    já ligados. Devolve um novo incidente com ``alert_count``
    atualizado; o original não é alterado.
    """
    incident = _require_mapping(incident, "incident")
    alerts = _require_list(alerts, "alerts")
    if not alerts:
        raise ValidationError("alerts must not be empty")
    linked = list(incident.get("linked_alerts", []) or [])
    seen = {str(a) for a in linked}
    for alert in alerts:
        if isinstance(alert, dict):
            alert_id = str(alert.get("id") or "").strip()
        elif isinstance(alert, str):
            alert_id = alert.strip()
        else:
            raise ValidationError("alerts must be dicts with 'id' or id strings")
        if not alert_id:
            raise ValidationError("alert must have a non-empty 'id'")
        if alert_id not in seen:
            linked.append(alert_id)
            seen.add(alert_id)
    incident["linked_alerts"] = linked
    incident["alert_count"] = len(linked)
    return incident


def draft_incident_summary(incident: Any) -> dict[str, Any]:
    """Redige o resumo inicial do incidente com o que se sabe e o que falta.

    Monta o texto a partir de id, título, severidade, status, ativos e
    IoCs conhecidos, e lista o que ainda falta apurar (causa raiz,
    escopo total, vetor de entrada, contenção) conforme os campos
    ausentes no incidente. Devolve ``summary``, ``known`` e ``unknown``.
    """
    incident = _require_mapping(incident, "incident")
    incident_id = str(incident.get("id") or "").strip()
    if not incident_id:
        raise ValidationError("incident must have a non-empty 'id'")
    title = str(incident.get("title") or "").strip()
    if not title:
        raise ValidationError("incident must have a non-empty 'title'")
    known: list[str] = [f"Incidente {incident_id}: {title}."]
    severity = str(incident.get("severity") or "")
    if severity:
        known.append(f"Severidade inicial: {severity}.")
    status = str(incident.get("status") or "")
    if status:
        known.append(f"Status: {status}.")
    assets = incident.get("assets", []) or []
    if assets:
        known.append(f"Ativos afetados conhecidos: {len(assets)}.")
    iocs = incident.get("iocs", []) or incident.get("indicators", []) or []
    if iocs:
        known.append(f"Indicadores herdados: {len(iocs)}.")
    opened_at = incident.get("opened_at") or incident.get("timestamp")
    if opened_at:
        known.append(f"Aberto em: {opened_at}.")
    unknown: list[str] = []
    if not incident.get("root_cause"):
        unknown.append("Causa raiz ainda desconhecida.")
    if not incident.get("scope") and not assets:
        unknown.append("Escopo total ainda não confirmado.")
    if not incident.get("entry_vector") and not incident.get("initial_access"):
        unknown.append("Vetor de entrada ainda não identificado.")
    if str(incident.get("status") or "").lower() not in ("contained", "contido", "closed", "fechado"):
        unknown.append("Contenção ainda não confirmada.")
    if not incident.get("commander") and not incident.get("incident_commander"):
        unknown.append("Comandante do incidente ainda não designado.")
    summary = " ".join(known)
    if unknown:
        summary += " Falta apurar: " + " ".join(unknown)
    return {"incident_id": incident_id, "summary": summary,
            "known": known, "unknown": unknown}
