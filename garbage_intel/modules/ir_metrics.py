"""Métricas de resposta a incidentes — lote G03 (grupo G).

MTTR, MTTD e MTTC, cobertura de detecção, taxa de acerto de
hunting, taxa de falsos positivos, tempo de triagem, painel de
KPIs, instantâneo de métricas, comparação entre períodos, idade
do backlog de hunting e resumo de campanha.

Tudo é offline e em memória: os dados chegam como dicts
entregues pelo operador (incidentes com timestamps, alertas com
vereditos, hipóteses de caça). Nada acessa rede ou disco.

Limitação LGPD: este módulo só agrega registros internos do
próprio operador sobre incidentes do seu ambiente. Nada aqui
busca dados de terceiros, nada sai do host e nada serve para
doxxing.
"""

from __future__ import annotations

import json
import statistics
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import clean_text

_MAX_ITEMS = 10_000


def _require_list(value: Any, what: str) -> list[Any]:
    """Valida uma lista (ou JSON) dentro do limite."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _parse_dt(value: Any, what: str) -> datetime:
    """Converte um valor para datetime UTC ou levanta ValidationError."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise ValidationError(f"{what} precisa ser um timestamp válido") from exc
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise ValidationError(f"{what} precisa ser um timestamp válido")


def _stats(values: list[float]) -> dict[str, Any]:
    """Estatísticas básicas de uma lista de durações em segundos."""
    if not values:
        return {"count": 0, "mean_seconds": None, "median_seconds": None,
                "min_seconds": None, "max_seconds": None,
                "mean_hours": None}
    return {
        "count": len(values),
        "mean_seconds": round(statistics.mean(values), 2),
        "median_seconds": round(statistics.median(values), 2),
        "min_seconds": round(min(values), 2),
        "max_seconds": round(max(values), 2),
        "mean_hours": round(statistics.mean(values) / 3600, 2),
    }


def compute_mttr_metrics(incidents: Any) -> dict[str, Any]:
    """Calcula tempo médio de resolução dos incidentes no período.

    Usa ``started``/``start`` até ``resolved``/``end``. Incidentes
    sem os dois timestamps são ignorados e contados em ``skipped``.
    """
    incident_list = _require_list(incidents, "incidents")
    values: list[float] = []
    skipped = 0
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        start = incident.get("started") or incident.get("start")
        end = incident.get("resolved") or incident.get("end")
        if start is None or end is None:
            skipped += 1
            continue
        try:
            delta = (_parse_dt(end, "resolved")
                     - _parse_dt(start, "started")).total_seconds()
        except ValidationError:
            skipped += 1
            continue
        if delta < 0:
            skipped += 1
            continue
        values.append(delta)
    result = _stats(values)
    result["incident_count"] = len(incident_list)
    result["skipped"] = skipped
    result["metric"] = "MTTR"
    return result


def compute_mttd_metrics(incidents: Any) -> dict[str, Any]:
    """Calcula tempo médio de detecção dos incidentes no período.

    Usa o acesso inicial (``first_seen``/``initial_access``) até
    a detecção (``detected``/``detection``). Incidentes sem os
    dois timestamps são ignorados e contados em ``skipped``.
    """
    incident_list = _require_list(incidents, "incidents")
    values: list[float] = []
    skipped = 0
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        start = (incident.get("first_seen") or incident.get("initial_access")
                 or incident.get("started") or incident.get("start"))
        end = incident.get("detected") or incident.get("detection")
        if start is None or end is None:
            skipped += 1
            continue
        try:
            delta = (_parse_dt(end, "detected")
                     - _parse_dt(start, "first_seen")).total_seconds()
        except ValidationError:
            skipped += 1
            continue
        if delta < 0:
            skipped += 1
            continue
        values.append(delta)
    result = _stats(values)
    result["incident_count"] = len(incident_list)
    result["skipped"] = skipped
    result["metric"] = "MTTD"
    return result


def compute_mttc_metrics(incidents: Any) -> dict[str, Any]:
    """Calcula tempo médio de contenção dos incidentes no período.

    Usa a detecção (``detected``/``detection``) até a contenção
    (``contained``/``containment``). Incidentes sem os dois
    timestamps são ignorados e contados em ``skipped``.
    """
    incident_list = _require_list(incidents, "incidents")
    values: list[float] = []
    skipped = 0
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        start = incident.get("detected") or incident.get("detection")
        end = incident.get("contained") or incident.get("containment")
        if start is None or end is None:
            skipped += 1
            continue
        try:
            delta = (_parse_dt(end, "contained")
                     - _parse_dt(start, "detected")).total_seconds()
        except ValidationError:
            skipped += 1
            continue
        if delta < 0:
            skipped += 1
            continue
        values.append(delta)
    result = _stats(values)
    result["incident_count"] = len(incident_list)
    result["skipped"] = skipped
    result["metric"] = "MTTC"
    return result


def compute_detection_coverage_rate(detections: Any,
                                    tactics: Any = None) -> dict[str, Any]:
    """Calcula a taxa de cobertura de detecção por tática no período.

    ``detections`` é a lista de ``{"tactic": ..., "detected":
    bool}`` (ou com ``coverage``). ``tactics`` é a lista de
    táticas esperadas; táticas sem registro contam como sem
    cobertura. Devolve a cobertura por tática e a geral.
    """
    detection_list = _require_list(detections, "detections")
    expected = (_require_list(tactics, "tactics")
                if tactics is not None else [])
    by_tactic: dict[str, dict[str, int]] = {}
    for detection in detection_list:
        if not isinstance(detection, dict):
            raise ValidationError("cada detecção precisa ser um dicionário")
        tactic = clean_text(str(detection.get("tactic") or "desconhecida"))
        entry = by_tactic.setdefault(tactic, {"total": 0, "detected": 0})
        entry["total"] += 1
        if detection.get("detected") is True:
            entry["detected"] += 1
    for tactic in expected:
        by_tactic.setdefault(clean_text(str(tactic)),
                             {"total": 0, "detected": 0})
    coverage: dict[str, dict[str, Any]] = {}
    total = 0
    detected_total = 0
    for tactic, counts in sorted(by_tactic.items()):
        total += counts["total"]
        detected_total += counts["detected"]
        coverage[tactic] = {
            "total": counts["total"],
            "detected": counts["detected"],
            "coverage_rate": round(counts["detected"] / counts["total"], 4)
            if counts["total"] else 0.0,
        }
    return {
        "coverage_by_tactic": coverage,
        "tactic_count": len(coverage),
        "overall_coverage_rate": round(detected_total / total, 4)
        if total else 0.0,
        "total_detections": total,
        "detected_count": detected_total,
    }


def compute_hunt_hit_rate(hunts: Any) -> dict[str, Any]:
    """Calcula a taxa de caças que confirmaram atividade real.

    Cada caça é ``{"hypothesis": ..., "outcome":
    "confirmed"|"not_found"|"inconclusive"}`` (ou ``hit`` bool).
    Devolve a taxa de acerto, por desfecho e o total de caças.
    """
    hunt_list = _require_list(hunts, "hunts")
    by_outcome: dict[str, int] = {}
    confirmed = 0
    for hunt in hunt_list:
        if not isinstance(hunt, dict):
            raise ValidationError("cada caça precisa ser um dicionário")
        if "hit" in hunt:
            outcome = "confirmed" if hunt.get("hit") else "not_found"
        else:
            outcome = str(hunt.get("outcome") or "inconclusive").strip().lower()
        if outcome not in ("confirmed", "not_found", "inconclusive"):
            raise ValidationError(f"outcome inválido: {outcome!r}")
        by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
        if outcome == "confirmed":
            confirmed += 1
    total = len(hunt_list)
    return {
        "hunt_count": total,
        "confirmed_count": confirmed,
        "hit_rate": round(confirmed / total, 4) if total else 0.0,
        "by_outcome": by_outcome,
    }


def compute_false_positive_rate(alerts: Any) -> dict[str, Any]:
    """Calcula a taxa de falsos positivos dos alertas no período.

    Cada alerta é ``{"verdict": "true_positive"|
    "false_positive"|"benign_true_positive"|"unknown"}`` (ou
    ``false_positive`` bool). Devolve a taxa de FP sobre os
    alertas com veredito e a contagem por veredito.
    """
    alert_list = _require_list(alerts, "alerts")
    by_verdict: dict[str, int] = {}
    false_positives = 0
    triaged = 0
    for alert in alert_list:
        if not isinstance(alert, dict):
            raise ValidationError("cada alerta precisa ser um dicionário")
        if "false_positive" in alert:
            verdict = ("false_positive" if alert.get("false_positive")
                       else "true_positive")
        else:
            verdict = str(alert.get("verdict") or "unknown").strip().lower()
        if verdict not in ("true_positive", "false_positive",
                           "benign_true_positive", "unknown"):
            raise ValidationError(f"verdict inválido: {verdict!r}")
        by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
        if verdict == "false_positive":
            false_positives += 1
        if verdict != "unknown":
            triaged += 1
    return {
        "alert_count": len(alert_list),
        "triaged_count": triaged,
        "false_positive_count": false_positives,
        "false_positive_rate": round(false_positives / triaged, 4)
        if triaged else 0.0,
        "by_verdict": by_verdict,
    }


def compute_alert_triage_time(alerts: Any) -> dict[str, Any]:
    """Calcula o tempo médio de triagem dos alertas recebidos.

    Usa ``received`` até ``triaged`` (ou ``received_at`` até
    ``triaged_at``). Alertas sem os dois timestamps são
    ignorados e contados em ``skipped``.
    """
    alert_list = _require_list(alerts, "alerts")
    values: list[float] = []
    skipped = 0
    for alert in alert_list:
        if not isinstance(alert, dict):
            raise ValidationError("cada alerta precisa ser um dicionário")
        received = alert.get("received") or alert.get("received_at")
        triaged = alert.get("triaged") or alert.get("triaged_at")
        if received is None or triaged is None:
            skipped += 1
            continue
        try:
            delta = (_parse_dt(triaged, "triaged")
                     - _parse_dt(received, "received")).total_seconds()
        except ValidationError:
            skipped += 1
            continue
        if delta < 0:
            skipped += 1
            continue
        values.append(delta)
    result = _stats(values)
    result["alert_count"] = len(alert_list)
    result["skipped"] = skipped
    result["metric"] = "alert_triage_time"
    return result


def build_ir_kpi_dashboard(incidents: Any, alerts: Any = None,
                           hunts: Any = None) -> dict[str, Any]:
    """Monta painel de KPIs de resposta a incidentes para o período.

    Combina MTTR, MTTD, MTTC, taxa de falsos positivos e taxa
    de acerto de hunting num único painel, com a contagem de
    incidentes por severidade.
    """
    incident_list = _require_list(incidents, "incidents")
    by_severity: dict[str, int] = {}
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        severity = str(incident.get("severity") or "desconhecida").lower()
        by_severity[severity] = by_severity.get(severity, 0) + 1
    dashboard: dict[str, Any] = {
        "incident_count": len(incident_list),
        "by_severity": by_severity,
        "mttr": compute_mttr_metrics(incident_list),
        "mttd": compute_mttd_metrics(incident_list),
        "mttc": compute_mttc_metrics(incident_list),
    }
    if alerts is not None:
        dashboard["false_positive_rate"] = compute_false_positive_rate(alerts)
        dashboard["alert_triage_time"] = compute_alert_triage_time(alerts)
    if hunts is not None:
        dashboard["hunt_hit_rate"] = compute_hunt_hit_rate(hunts)
    return dashboard


def export_metrics_snapshot(metrics: Any, period: Any = None) -> dict[str, Any]:
    """Exporta instantâneo das métricas de IR para comparação futura.

    ``metrics`` é o dicionário de métricas (ex.: o painel de
    :func:`build_ir_kpi_dashboard`) e ``period`` o rótulo do
    período (ex.: ``"2026-11"``). Devolve o instantâneo com
    JSON serializado e o horário da exportação.
    """
    if not isinstance(metrics, dict):
        raise ValidationError("metrics precisa ser um dicionário")
    label = clean_text(str(period)) if period else None
    snapshot = {
        "period": label,
        "exported_at": datetime.now(timezone.utc).isoformat().replace(
            "+00:00", "Z"),
        "metrics": metrics,
    }
    return {
        "snapshot": snapshot,
        "snapshot_json": json.dumps(snapshot, sort_keys=True,
                                    ensure_ascii=False),
    }


def compare_metrics_periods(metrics_a: Any, metrics_b: Any) -> dict[str, Any]:
    """Compara métricas de IR entre dois períodos e destaca variações.

    Cada entrada é um dicionário de métricas numéricas (ou um
    instantâneo de :func:`export_metrics_snapshot`). Devolve,
    por métrica, os valores dos dois períodos, a variação
    absoluta e percentual, e a lista das maiores variações.
    """
    def _flatten(data: Any, what: str) -> dict[str, float]:
        if not isinstance(data, dict):
            raise ValidationError(f"{what} precisa ser um dicionário")
        source = data.get("metrics", data)
        if not isinstance(source, dict):
            raise ValidationError(f"{what} precisa mapear métrica -> valor")
        flat: dict[str, float] = {}
        for key, value in source.items():
            if isinstance(value, dict):
                for subkey in ("mean_seconds", "mean_hours", "hit_rate",
                               "false_positive_rate", "overall_coverage_rate",
                               "completion_rate"):
                    if isinstance(value.get(subkey), (int, float)):
                        flat[f"{key}.{subkey}"] = float(value[subkey])
                        break
                else:
                    continue
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                flat[str(key)] = float(value)
        return flat

    flat_a = _flatten(metrics_a, "metrics_a")
    flat_b = _flatten(metrics_b, "metrics_b")
    comparison: dict[str, dict[str, Any]] = {}
    for key in sorted(set(flat_a) | set(flat_b)):
        value_a = flat_a.get(key)
        value_b = flat_b.get(key)
        if value_a is None or value_b is None:
            comparison[key] = {"a": value_a, "b": value_b,
                               "delta": None, "delta_percent": None}
            continue
        delta = value_b - value_a
        delta_percent = (delta / value_a * 100) if value_a != 0 else None
        comparison[key] = {
            "a": value_a,
            "b": value_b,
            "delta": round(delta, 4),
            "delta_percent": round(delta_percent, 2)
            if delta_percent is not None else None,
        }
    biggest = sorted(
        (item for item in comparison.items() if item[1]["delta_percent"] is not None),
        key=lambda kv: abs(kv[1]["delta_percent"]), reverse=True)[:5]
    return {
        "comparison": comparison,
        "metric_count": len(comparison),
        "biggest_changes": [{"metric": key, **value}
                            for key, value in biggest],
    }


def track_hunt_backlog_age(hypotheses: Any, reference: Any = None) -> dict[str, Any]:
    """Acompanha a idade do backlog de hipóteses de caça pendentes.

    Cada hipótese é ``{"hypothesis": ..., "created": ...,
    "status": "pendente"|"em_andamento"|"concluida"}``. Devolve
    a idade em dias de cada hipótese pendente, a mais antiga, a
    média e a contagem por faixa de idade.
    """
    hypothesis_list = _require_list(hypotheses, "hypotheses")
    now = _parse_dt(reference, "reference") if reference is not None \
        else datetime.now(timezone.utc)
    pending: list[dict[str, Any]] = []
    for hypothesis in hypothesis_list:
        if not isinstance(hypothesis, dict):
            raise ValidationError("cada hipótese precisa ser um dicionário")
        status = str(hypothesis.get("status") or "pendente").strip().lower()
        if status not in ("pendente", "em_andamento", "concluida", "concluída"):
            raise ValidationError(f"status inválido: {status!r}")
        if status in ("concluida", "concluída"):
            continue
        created = hypothesis.get("created") or hypothesis.get("created_at")
        if created is None:
            raise ValidationError("hipótese pendente precisa de 'created'")
        created_dt = _parse_dt(created, "created")
        age_days = (now - created_dt).total_seconds() / 86400
        if age_days < 0:
            raise ValidationError("created está no futuro")
        pending.append({
            "hypothesis": clean_text(str(hypothesis.get("hypothesis")
                                         or "sem texto")),
            "status": status,
            "age_days": round(age_days, 2),
            "created": created_dt.isoformat().replace("+00:00", "Z"),
        })
    ages = [item["age_days"] for item in pending]
    buckets = {"0-7 dias": 0, "8-30 dias": 0, "31-90 dias": 0, "mais de 90 dias": 0}
    for age in ages:
        if age <= 7:
            buckets["0-7 dias"] += 1
        elif age <= 30:
            buckets["8-30 dias"] += 1
        elif age <= 90:
            buckets["31-90 dias"] += 1
        else:
            buckets["mais de 90 dias"] += 1
    pending.sort(key=lambda item: item["age_days"], reverse=True)
    return {
        "pending": pending,
        "pending_count": len(pending),
        "oldest_age_days": round(max(ages), 2) if ages else None,
        "mean_age_days": round(statistics.mean(ages), 2) if ages else None,
        "by_age_bucket": buckets,
    }


def summarize_hunt_campaign(campaign: Any, hunts: Any = None) -> dict[str, Any]:
    """Resume uma campanha de hunting com alcance, achados e desfechos.

    ``campaign`` é o registro da campanha (dict com ``name`` e
    ``scope``) e ``hunts`` a lista de caças da campanha (ver
    :func:`compute_hunt_hit_rate`). Devolve alcance, achados,
    taxa de acerto e os desfechos.
    """
    if not isinstance(campaign, dict):
        raise ValidationError("campaign precisa ser um dicionário")
    hunt_list = (_require_list(hunts, "hunts")
                 if hunts is not None
                 else list(campaign.get("hunts") or []))
    hit_rate = compute_hunt_hit_rate(hunt_list)
    findings: list[str] = []
    for hunt in hunt_list:
        if isinstance(hunt, dict):
            for finding in hunt.get("findings", []) or []:
                findings.append(clean_text(str(finding)))
    scope = campaign.get("scope") or campaign.get("targets") or []
    return {
        "campaign": clean_text(str(campaign.get("name") or "sem nome")),
        "scope": [str(item) for item in scope] if isinstance(scope, list) else [str(scope)],
        "hunt_count": hit_rate["hunt_count"],
        "confirmed_count": hit_rate["confirmed_count"],
        "hit_rate": hit_rate["hit_rate"],
        "by_outcome": hit_rate["by_outcome"],
        "findings": findings,
        "finding_count": len(findings),
    }


__all__ = [
    "compute_mttr_metrics",
    "compute_mttd_metrics",
    "compute_mttc_metrics",
    "compute_detection_coverage_rate",
    "compute_hunt_hit_rate",
    "compute_false_positive_rate",
    "compute_alert_triage_time",
    "build_ir_kpi_dashboard",
    "export_metrics_snapshot",
    "compare_metrics_periods",
    "track_hunt_backlog_age",
    "summarize_hunt_campaign",
]
