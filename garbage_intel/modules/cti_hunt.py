"""Threat hunting: hipóteses, consultas, achados e retrospectivas.

Funções puras e offline para o ciclo de hunting: criar e pontuar hipóteses,
gerar consultas a partir do esquema de logs, registrar resultados, mapear
cobertura de dados, montar linhas do tempo, expandir pivôs, comparar com a
linha de base, sinalizar anomalias, ligar achados a campanhas conhecidas,
relatar lacunas de detecção, exportar o caderno de hunting e interpretar ou
simular playbooks declarativos. Nada aqui acessa a rede nem executa
conteúdo: os eventos entram como dicts já fornecidos pelo operador.

Limitação LGPD: as funções tratam apenas metadados de eventos e
indicadores fornecidos pelo operador ou de fontes públicas; nada aqui
identifica pessoas nem usa dados pessoais restritos.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "hunt_hypothesis_create",
    "hunt_hypothesis_score",
    "hunt_query_build",
    "hunt_result_record",
    "hunt_coverage_map",
    "hunt_timeline_build",
    "hunt_pivot_expand",
    "hunt_baseline_compare",
    "hunt_anomaly_flag",
    "hunt_campaign_link",
    "hunt_detection_gap_report",
    "hunt_notebook_export",
    "hunt_playbook_parse",
    "hunt_playbook_simulate",
    "hunt_evidence_link",
    "hunt_findings_summarize",
    "hunt_retrospective",
]

MAX_LIST = 10_000
_MAX_TEXT = 20_000

_SEVERITIES = ("info", "baixa", "media", "alta", "critica")
_STATUSES = ("aberta", "em_andamento", "confirmada", "refutada", "inconclusiva")
_HYPOTHESIS_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > MAX_LIST:
        raise ValidationError(f"{field} excede {MAX_LIST} itens", field=field)
    return value


def _require_text(value: Any, field: str, *, required: bool = True) -> str:
    """Valida um texto curto e devolve-o sem espaços nas bordas."""
    if value is None and not required:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser um texto não vazio", field=field)
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{field} excede {_MAX_TEXT} caracteres", field=field)
    return value.strip()


def _parse_time(value: Any) -> datetime | None:
    """Faz o parse de um timestamp ISO 8601; ``None`` quando inválido."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    """Limita um escore ao intervalo [low, high]."""
    return max(low, min(high, value))


def _severity(value: Any, field: str = "severidade") -> str:
    """Normaliza uma severidade para o vocabulário aceito."""
    if not isinstance(value, str):
        raise ValidationError(f"{field} deve ser um texto", field=field)
    norm = value.strip().lower()
    if norm not in _SEVERITIES:
        raise ValidationError(
            f"{field} deve ser uma de: {', '.join(_SEVERITIES)}", field=field
        )
    return norm


def hunt_hypothesis_create(
    title: str,
    premise: str,
    tactics: list[str],
    *,
    hypothesis_id: str | None = None,
    data_needed: list[str] | None = None,
    expected_evidence: list[str] | None = None,
    author: str | None = None,
) -> dict[str, Any]:
    """Cria uma hipótese de hunting com premissa, TTP alvo e dados necessários.

    Devolve um dict com identificação, premissa, táticas ATT&CK alvo, dados
    necessários, evidências esperadas e status inicial ``aberta``.
    """
    title = _require_text(title, "title")
    premise = _require_text(premise, "premise")
    tactics = _require_list(tactics, "tactics")
    if not tactics:
        raise ValidationError("tactics não pode ser vazia", field="tactics")
    tactics = [_require_text(t, "tactics") for t in tactics]
    if hypothesis_id is not None:
        hypothesis_id = _require_text(hypothesis_id, "hypothesis_id")
        if not _HYPOTHESIS_ID.match(hypothesis_id):
            raise ValidationError(
                "hypothesis_id deve usar apenas letras, números, '-' e '_'",
                field="hypothesis_id",
            )
    else:
        hypothesis_id = "HUNT-" + re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-").upper()[:32]
    data_needed = [_require_text(d, "data_needed") for d in _require_list(data_needed or [], "data_needed")]
    expected = [_require_text(e, "expected_evidence") for e in _require_list(expected_evidence or [], "expected_evidence")]
    return {
        "id": hypothesis_id,
        "title": title,
        "premise": premise,
        "tactics": sorted(set(tactics)),
        "data_needed": data_needed,
        "expected_evidence": expected,
        "author": _require_text(author, "author", required=False) or None,
        "status": "aberta",
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def hunt_hypothesis_score(hypothesis: dict[str, Any], evidence: list[dict[str, Any]], coverage: dict[str, Any]) -> dict[str, Any]:
    """Avalia a plausibilidade de uma hipótese por evidências e cobertura.

    Combina a fração de evidências esperadas encontradas, a fração de
    dados necessários cobertos e a força média das evidências. Devolve
    escore 0-100, classificação (``fraca``/``moderada``/``forte``) e o
    detalhamento dos componentes.
    """
    hypothesis = _require_dict(hypothesis, "hypothesis")
    evidence = _require_list(evidence, "evidence")
    coverage = _require_dict(coverage, "coverage")
    expected = hypothesis.get("expected_evidence") or []
    needed = hypothesis.get("data_needed") or []
    if not isinstance(expected, list):
        raise ValidationError("hypothesis.expected_evidence deve ser uma lista", field="hypothesis")
    if not isinstance(needed, list):
        raise ValidationError("hypothesis.data_needed deve ser uma lista", field="hypothesis")
    found_expected = 0
    strengths: list[float] = []
    for item in evidence:
        item = _require_dict(item, "evidence")
        name = str(item.get("name") or item.get("id") or "")
        if name and name in expected:
            found_expected += 1
        strength = item.get("strength", 50)
        if isinstance(strength, bool) or not isinstance(strength, (int, float)):
            raise ValidationError("evidence.strength deve ser um número", field="evidence")
        strengths.append(_clamp(float(strength)))
    evidence_ratio = (found_expected / len(expected)) if expected else (1.0 if evidence else 0.0)
    covered = 0
    for datum in needed:
        if coverage.get(datum):
            covered += 1
    coverage_ratio = (covered / len(needed)) if needed else 1.0
    avg_strength = (sum(strengths) / len(strengths)) if strengths else 0.0
    score = _clamp(0.45 * evidence_ratio * 100 + 0.30 * coverage_ratio * 100 + 0.25 * avg_strength)
    if score >= 70:
        rating = "forte"
    elif score >= 40:
        rating = "moderada"
    else:
        rating = "fraca"
    return {
        "hypothesis_id": hypothesis.get("id"),
        "score": round(score, 2),
        "rating": rating,
        "evidence_found": found_expected,
        "evidence_expected": len(expected),
        "evidence_ratio": round(evidence_ratio, 4),
        "coverage_ratio": round(coverage_ratio, 4),
        "avg_strength": round(avg_strength, 2),
        "data_covered": covered,
        "data_needed": len(needed),
    }


def hunt_query_build(hypothesis: dict[str, Any], log_schema: dict[str, Any], *, dialect: str = "generic") -> dict[str, Any]:
    """Gera a consulta de hunting a partir da hipótese e do esquema de logs.

    Verifica quais campos do esquema existem, monta predicados a partir das
    evidências esperadas (``campo=valor`` ou ``campo~substring``) e devolve
    a consulta no dialeto pedido (``generic``, ``splunk`` ou ``kql``) com a
    lista de campos ausentes no esquema.
    """
    hypothesis = _require_dict(hypothesis, "hypothesis")
    log_schema = _require_dict(log_schema, "log_schema")
    if dialect not in ("generic", "splunk", "kql"):
        raise ValidationError("dialect deve ser generic, splunk ou kql", field="dialect")
    fields = log_schema.get("fields")
    if not isinstance(fields, list) or not fields:
        raise ValidationError("log_schema.fields deve ser uma lista não vazia", field="log_schema")
    known = {str(f) for f in fields}
    source = str(log_schema.get("source") or log_schema.get("index") or "*")
    predicates: list[str] = []
    missing: list[str] = []
    for item in hypothesis.get("expected_evidence") or []:
        text = str(item)
        field = operator = value = None
        for op in ("~", "=", ":"):
            if op in text:
                field, _, value = text.partition(op)
                operator = op
                break
        if field is None:
            continue
        field = field.strip()
        value = (value or "").strip()
        if field not in known:
            missing.append(field)
            continue
        if operator == "~":
            predicates.append(f'{field} CONTAINS "{value}"')
        else:
            predicates.append(f'{field} = "{value}"')
    for tactic in hypothesis.get("tactics") or []:
        predicates.append(f'tactic = "{tactic}"')
    if dialect == "splunk":
        base = f"index={source}" if source != "*" else "index=*"
        query = base + (" " + " ".join(predicates) if predicates else "")
    elif dialect == "kql":
        query = source + ("\n| where " + " and ".join(predicates) if predicates else "")
    else:
        query = " AND ".join(predicates) if predicates else "*"
    return {
        "hypothesis_id": hypothesis.get("id"),
        "dialect": dialect,
        "source": source,
        "query": query,
        "predicates": predicates,
        "missing_fields": sorted(set(missing)),
        "fields_used": sorted({p.split(" ")[0] for p in predicates}),
    }


def hunt_result_record(hypothesis_id: str, findings: list[dict[str, Any]], *, false_positives: list[dict[str, Any]] | None = None, analyst: str | None = None, status: str = "confirmada") -> dict[str, Any]:
    """Registra o resultado de uma caçada com achados e falsos positivos.

    Resume os achados por severidade, conta falsos positivos e calcula a
    taxa de precisão (achados verdadeiros sobre o total avaliado).
    """
    hypothesis_id = _require_text(hypothesis_id, "hypothesis_id")
    findings = _require_list(findings, "findings")
    fps = _require_list(false_positives or [], "false_positives")
    if status not in _STATUSES:
        raise ValidationError(f"status deve ser um de: {', '.join(_STATUSES)}", field="status")
    by_severity: dict[str, int] = {s: 0 for s in _SEVERITIES}
    clean: list[dict[str, Any]] = []
    for item in findings:
        item = _require_dict(item, "findings")
        severity = _severity(item.get("severity", "media"))
        by_severity[severity] += 1
        clean.append({
            "title": _require_text(item.get("title", "achado"), "findings.title"),
            "severity": severity,
            "description": str(item.get("description") or ""),
            "indicators": list(item.get("indicators") or []),
        })
    clean_fps = [
        {"value": _require_text(fp.get("value", ""), "false_positives.value"),
         "reason": str(fp.get("reason") or "")}
        for fp in (_require_dict(fp, "false_positives") for fp in fps)
    ]
    total = len(clean) + len(clean_fps)
    precision = (len(clean) / total) if total else 0.0
    return {
        "hypothesis_id": hypothesis_id,
        "status": status,
        "analyst": _require_text(analyst, "analyst", required=False) or None,
        "findings": clean,
        "findings_count": len(clean),
        "by_severity": by_severity,
        "false_positives": clean_fps,
        "false_positive_count": len(clean_fps),
        "precision": round(precision, 4),
        "recorded_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def hunt_coverage_map(hypotheses: list[dict[str, Any]], data_sources: list[dict[str, Any]]) -> dict[str, Any]:
    """Mapeia hipóteses de hunting à cobertura de dados disponível.

    Para cada hipótese, verifica quais dados necessários existem nas fontes
    declaradas e devolve a cobertura por hipótese e o panorama geral.
    """
    hypotheses = _require_list(hypotheses, "hypotheses")
    data_sources = _require_list(data_sources, "data_sources")
    available: dict[str, list[str]] = {}
    for source in data_sources:
        source = _require_dict(source, "data_sources")
        name = _require_text(source.get("name", "fonte"), "data_sources.name")
        for datum in source.get("data_provided") or []:
            available.setdefault(str(datum), []).append(name)
    per_hypothesis: list[dict[str, Any]] = []
    total_needed = total_covered = 0
    uncovered: set[str] = set()
    for hyp in hypotheses:
        hyp = _require_dict(hyp, "hypotheses")
        needed = [str(d) for d in (hyp.get("data_needed") or [])]
        covered = [d for d in needed if d in available]
        missing = [d for d in needed if d not in available]
        uncovered.update(missing)
        total_needed += len(needed)
        total_covered += len(covered)
        per_hypothesis.append({
            "hypothesis_id": hyp.get("id"),
            "needed": needed,
            "covered": covered,
            "missing": missing,
            "coverage": round(len(covered) / len(needed), 4) if needed else 1.0,
            "sources": sorted({s for d in covered for s in available[d]}),
        })
    return {
        "per_hypothesis": per_hypothesis,
        "overall_coverage": round(total_covered / total_needed, 4) if total_needed else 1.0,
        "total_needed": total_needed,
        "total_covered": total_covered,
        "uncovered_data": sorted(uncovered),
        "sources": sorted({s for srcs in available.values() for s in srcs}),
    }


def hunt_timeline_build(events: list[dict[str, Any]], *, hypothesis_id: str | None = None) -> dict[str, Any]:
    """Monta a linha do tempo de eventos relevantes de uma caçada.

    Ordena os eventos por timestamp, descarta os sem timestamp válido e
    devolve o intervalo coberto e os eventos ordenados.
    """
    events = _require_list(events, "events")
    ordered: list[dict[str, Any]] = []
    dropped = 0
    for event in events:
        event = _require_dict(event, "events")
        when = _parse_time(event.get("timestamp") or event.get("time"))
        if when is None:
            dropped += 1
            continue
        ordered.append({
            "timestamp": when.isoformat().replace("+00:00", "Z"),
            "title": str(event.get("title") or event.get("event") or "evento"),
            "type": str(event.get("type") or ""),
            "source": str(event.get("source") or ""),
            "details": str(event.get("details") or event.get("description") or ""),
        })
    ordered.sort(key=lambda e: e["timestamp"])
    return {
        "hypothesis_id": hypothesis_id,
        "events": ordered,
        "event_count": len(ordered),
        "dropped_without_timestamp": dropped,
        "start": ordered[0]["timestamp"] if ordered else None,
        "end": ordered[-1]["timestamp"] if ordered else None,
    }


def hunt_pivot_expand(finding: dict[str, Any], known_indicators: list[dict[str, Any]], *, max_results: int = 50) -> dict[str, Any]:
    """Expande uma caçada a partir de um achado para indicadores relacionados.

    Relaciona indicadores que compartilham valor exato, fonte, campanha ou
    tática com os indicadores do achado e devolve os relacionados ordenados
    por número de elos.
    """
    finding = _require_dict(finding, "finding")
    known = _require_list(known_indicators, "known_indicators")
    if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
        raise ValidationError("max_results deve ser um inteiro >= 1", field="max_results")
    seed_values = {str(v) for v in (finding.get("indicators") or [])}
    seed_sources = {str(finding.get("source") or "")} - {""}
    seed_campaigns = {str(finding.get("campaign") or "")} - {""}
    seed_tactics = {str(t) for t in (finding.get("tactics") or [])}
    related: list[dict[str, Any]] = []
    for item in known:
        item = _require_dict(item, "known_indicators")
        value = str(item.get("value") or "")
        links: list[str] = []
        if value in seed_values:
            links.append("mesmo_valor")
        if str(item.get("source") or "") in seed_sources:
            links.append("mesma_fonte")
        if str(item.get("campaign") or "") in seed_campaigns:
            links.append("mesma_campanha")
        shared_tactics = seed_tactics & {str(t) for t in (item.get("tactics") or [])}
        if shared_tactics:
            links.append("mesma_tatica")
        if links:
            related.append({
                "value": value,
                "type": str(item.get("type") or ""),
                "links": sorted(set(links)),
                "link_count": len(set(links)),
                "shared_tactics": sorted(shared_tactics),
            })
    related.sort(key=lambda r: (-r["link_count"], r["value"]))
    return {
        "finding": finding.get("title") or finding.get("id"),
        "seed_indicators": sorted(seed_values),
        "related": related[:max_results],
        "related_count": len(related),
    }


def hunt_baseline_compare(events: list[dict[str, Any]], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compara eventos suspeitos com a linha de base de comportamento.

    Para cada evento numérico (contagem, volume, duração), calcula o
    desvio em relação à média e ao desvio padrão da base; eventos fora do
    limite (``threshold_z``) são marcados como desvios.
    """
    events = _require_list(events, "events")
    baseline = _require_dict(baseline, "baseline")
    threshold = baseline.get("threshold_z", 3.0)
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or float(threshold) <= 0:
        raise ValidationError("baseline.threshold_z deve ser um número positivo", field="baseline")
    threshold = float(threshold)
    metrics = baseline.get("metrics") or {}
    if not isinstance(metrics, dict) or not metrics:
        raise ValidationError("baseline.metrics deve ser um dict não vazio", field="baseline")
    deviations: list[dict[str, Any]] = []
    compared = 0
    for event in events:
        event = _require_dict(event, "events")
        for metric, stats in metrics.items():
            if not isinstance(stats, dict) or metric not in event:
                continue
            mean = stats.get("mean")
            std = stats.get("std")
            value = event.get(metric)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            if isinstance(mean, bool) or not isinstance(mean, (int, float)):
                continue
            if isinstance(std, bool) or not isinstance(std, (int, float)) or float(std) <= 0:
                continue
            z = (float(value) - float(mean)) / float(std)
            compared += 1
            if abs(z) >= threshold:
                deviations.append({
                    "event": str(event.get("title") or event.get("id") or "evento"),
                    "metric": metric,
                    "value": float(value),
                    "mean": float(mean),
                    "std": float(std),
                    "z_score": round(z, 2),
                    "direction": "acima" if z > 0 else "abaixo",
                })
    deviations.sort(key=lambda d: -abs(d["z_score"]))
    return {
        "compared": compared,
        "deviations": deviations,
        "deviation_count": len(deviations),
        "threshold_z": threshold,
    }


def hunt_anomaly_flag(event: dict[str, Any], *, severity: str = "media", reason: str = "", context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Sinaliza anomalias encontradas durante uma caçada com severidade.

    Devolve um registro de anomalia com severidade validada, motivo e o
    contexto do evento sinalizado.
    """
    event = _require_dict(event, "event")
    severity = _severity(severity)
    reason = _require_text(reason, "reason", required=False)
    return {
        "event_id": event.get("id"),
        "event_title": str(event.get("title") or event.get("event") or "evento"),
        "timestamp": event.get("timestamp"),
        "severity": severity,
        "reason": reason,
        "context": dict(context or {}),
        "flagged_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def hunt_campaign_link(findings: list[dict[str, Any]], campaigns: list[dict[str, Any]], *, min_shared_ttps: int = 1) -> dict[str, Any]:
    """Liga achados de hunting a campanhas conhecidas por TTPs.

    Calcula, para cada campanha, quantas TTPs ela compartilha com os
    achados e ordena as ligações por sobreposição.
    """
    findings = _require_list(findings, "findings")
    campaigns = _require_list(campaigns, "campaigns")
    if not isinstance(min_shared_ttps, int) or isinstance(min_shared_ttps, bool) or min_shared_ttps < 1:
        raise ValidationError("min_shared_ttps deve ser um inteiro >= 1", field="min_shared_ttps")
    found_ttps: set[str] = set()
    for item in findings:
        item = _require_dict(item, "findings")
        found_ttps.update(str(t) for t in (item.get("tactics") or item.get("ttps") or []))
    links: list[dict[str, Any]] = []
    for campaign in campaigns:
        campaign = _require_dict(campaign, "campaigns")
        campaign_ttps = {str(t) for t in (campaign.get("tactics") or campaign.get("ttps") or [])}
        shared = found_ttps & campaign_ttps
        if len(shared) >= min_shared_ttps:
            links.append({
                "campaign": _require_text(campaign.get("name", "campanha"), "campaigns.name"),
                "campaign_id": campaign.get("id"),
                "shared_ttps": sorted(shared),
                "shared_count": len(shared),
                "campaign_ttp_count": len(campaign_ttps),
                "overlap": round(len(shared) / len(campaign_ttps), 4) if campaign_ttps else 0.0,
            })
    links.sort(key=lambda l: (-l["shared_count"], -l["overlap"], l["campaign"]))
    return {
        "finding_ttps": sorted(found_ttps),
        "links": links,
        "linked_campaigns": len(links),
    }


def hunt_detection_gap_report(results: list[dict[str, Any]], coverage: dict[str, Any]) -> dict[str, Any]:
    """Gera relatório de lacunas de detecção reveladas pelas caçadas.

    Cruza hipóteses sem cobertura de dados e achados sem detecção
    correspondente, agrupando as lacunas por tática e por causa.
    """
    results = _require_list(results, "results")
    coverage = _require_dict(coverage, "coverage")
    gaps: list[dict[str, Any]] = []
    for item in results:
        item = _require_dict(item, "results")
        hyp_id = item.get("hypothesis_id")
        cov = coverage.get("per_hypothesis") or []
        missing: list[str] = []
        if isinstance(cov, list):
            for entry in cov:
                if isinstance(entry, dict) and entry.get("hypothesis_id") == hyp_id:
                    missing = list(entry.get("missing") or [])
        for finding in item.get("findings") or []:
            if isinstance(finding, dict) and not finding.get("detection_id"):
                gaps.append({
                    "hypothesis_id": hyp_id,
                    "finding": str(finding.get("title") or "achado"),
                    "cause": "sem_deteccao",
                    "tactics": list(item.get("tactics") or []),
                    "missing_data": missing,
                })
        if missing and not item.get("findings"):
            gaps.append({
                "hypothesis_id": hyp_id,
                "finding": None,
                "cause": "sem_dados",
                "tactics": list(item.get("tactics") or []),
                "missing_data": missing,
            })
    by_tactic: dict[str, int] = {}
    by_cause: dict[str, int] = {}
    for gap in gaps:
        by_cause[gap["cause"]] = by_cause.get(gap["cause"], 0) + 1
        for tactic in gap["tactics"]:
            by_tactic[str(tactic)] = by_tactic.get(str(tactic), 0) + 1
    return {
        "gaps": gaps,
        "gap_count": len(gaps),
        "by_tactic": dict(sorted(by_tactic.items())),
        "by_cause": dict(sorted(by_cause.items())),
        "overall_coverage": coverage.get("overall_coverage"),
    }


def hunt_notebook_export(hypotheses: list[dict[str, Any]], results: list[dict[str, Any]], *, title: str = "Caderno de hunting") -> dict[str, Any]:
    """Exporta o caderno de hunting com hipóteses, consultas e achados.

    Gera um documento Markdown com as hipóteses, os resultados e um
    resumo, devolvendo o texto e as contagens.
    """
    hypotheses = _require_list(hypotheses, "hypotheses")
    results = _require_list(results, "results")
    title = _require_text(title, "title")
    lines = [f"# {title}", "", f"Gerado em {datetime.now(timezone.utc).date().isoformat()}", ""]
    lines.append(f"## Hipóteses ({len(hypotheses)})")
    lines.append("")
    for hyp in hypotheses:
        hyp = _require_dict(hyp, "hypotheses")
        lines.append(f"### {hyp.get('id') or 'sem id'} — {hyp.get('title') or ''}")
        lines.append("")
        lines.append(f"- Premissa: {hyp.get('premise') or ''}")
        lines.append(f"- Táticas: {', '.join(str(t) for t in (hyp.get('tactics') or [])) or '—'}")
        lines.append(f"- Dados necessários: {', '.join(str(d) for d in (hyp.get('data_needed') or [])) or '—'}")
        lines.append(f"- Status: {hyp.get('status') or 'aberta'}")
        lines.append("")
    lines.append(f"## Resultados ({len(results)})")
    lines.append("")
    total_findings = 0
    for result in results:
        result = _require_dict(result, "results")
        findings = result.get("findings") or []
        total_findings += len(findings)
        lines.append(f"### {result.get('hypothesis_id') or 'sem id'} — {result.get('status') or ''}")
        lines.append("")
        for finding in findings:
            if isinstance(finding, dict):
                lines.append(f"- [{finding.get('severity') or 'media'}] {finding.get('title') or 'achado'}")
        lines.append(f"- Falsos positivos: {result.get('false_positive_count', 0)}")
        lines.append("")
    markdown = "\n".join(lines)
    return {
        "title": title,
        "markdown": markdown,
        "hypothesis_count": len(hypotheses),
        "result_count": len(results),
        "finding_count": total_findings,
    }


def hunt_playbook_parse(playbook: dict[str, Any]) -> dict[str, Any]:
    """Interpreta um playbook de hunting declarativo com passos e critérios.

    Valida a estrutura (nome, passos com ação e critério de sucesso),
    ordena os passos e devolve o playbook normalizado com o resumo.
    """
    playbook = _require_dict(playbook, "playbook")
    name = _require_text(playbook.get("name"), "playbook.name")
    steps = _require_list(playbook.get("steps"), "playbook.steps")
    if not steps:
        raise ValidationError("playbook.steps não pode ser vazio", field="playbook")
    parsed: list[dict[str, Any]] = []
    for index, step in enumerate(steps, start=1):
        step = _require_dict(step, "playbook.steps")
        action = _require_text(step.get("action"), "playbook.steps.action")
        parsed.append({
            "order": index,
            "id": str(step.get("id") or f"passo-{index}"),
            "action": action,
            "query": str(step.get("query") or ""),
            "success_criteria": str(step.get("success_criteria") or step.get("criteria") or ""),
            "on_success": str(step.get("on_success") or "continuar"),
            "on_failure": str(step.get("on_failure") or "parar"),
        })
    return {
        "name": name,
        "description": str(playbook.get("description") or ""),
        "steps": parsed,
        "step_count": len(parsed),
        "hypothesis_id": playbook.get("hypothesis_id"),
    }


def hunt_playbook_simulate(playbook: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    """Simula um playbook de hunting sobre eventos sintéticos offline.

    Executa cada passo como um filtro simples (``campo=valor`` ou
    ``campo~substring`` na consulta) sobre os eventos e registra quantos
    eventos passaram em cada passo, respeitando ``on_failure: parar``.
    """
    parsed = hunt_playbook_parse(playbook)
    events = _require_list(events, "events")
    current = [_require_dict(e, "events") for e in events]
    step_results: list[dict[str, Any]] = []
    stopped = False
    for step in parsed["steps"]:
        query = step["query"]
        matched: list[dict[str, Any]] = []
        if not query:
            matched = list(current)
        else:
            field = operator = value = None
            for op in ("~", "="):
                if op in query:
                    field, _, value = query.partition(op)
                    operator = op
                    break
            if field is None:
                matched = list(current)
            else:
                field = field.strip()
                value = (value or "").strip().lower()
                for event in current:
                    actual = str(event.get(field) or "").lower()
                    if operator == "~" and value in actual:
                        matched.append(event)
                    elif operator == "=" and actual == value:
                        matched.append(event)
        passed = bool(matched)
        step_results.append({
            "step": step["id"],
            "action": step["action"],
            "matched": len(matched),
            "passed": passed,
        })
        current = matched
        if not passed and step["on_failure"] == "parar":
            stopped = True
            break
    return {
        "playbook": parsed["name"],
        "steps": step_results,
        "steps_executed": len(step_results),
        "final_matches": len(current),
        "stopped_early": stopped,
        "success": bool(current) and not stopped,
    }


def hunt_evidence_link(findings: list[dict[str, Any]], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """Liga evidências coletadas na caçada aos achados correspondentes.

    Liga por referência explícita (``finding_id``) ou por indicador
    compartilhado e devolve as ligações e as evidências órfãs.
    """
    findings = _require_list(findings, "findings")
    evidence = _require_list(evidence, "evidence")
    by_id: dict[str, dict[str, Any]] = {}
    by_indicator: dict[str, list[str]] = {}
    for item in findings:
        item = _require_dict(item, "findings")
        fid = str(item.get("id") or item.get("title") or "")
        by_id[fid] = item
        for indicator in item.get("indicators") or []:
            by_indicator.setdefault(str(indicator), []).append(fid)
    links: list[dict[str, Any]] = []
    orphans: list[dict[str, Any]] = []
    for item in evidence:
        item = _require_dict(item, "evidence")
        target = str(item.get("finding_id") or "")
        matched: list[str] = []
        if target and target in by_id:
            matched = [target]
        else:
            for indicator in item.get("indicators") or []:
                matched.extend(by_indicator.get(str(indicator), []))
            matched = sorted(set(matched))
        if matched:
            links.append({
                "evidence_id": item.get("id"),
                "findings": matched,
                "type": str(item.get("type") or ""),
            })
        else:
            orphans.append({"id": item.get("id"), "type": str(item.get("type") or "")})
    return {
        "links": links,
        "linked_count": len(links),
        "orphans": orphans,
        "orphan_count": len(orphans),
    }


def hunt_findings_summarize(result: dict[str, Any], *, max_length: int = 2000) -> dict[str, Any]:
    """Resume os achados de uma caçada em texto estruturado para relatório.

    Gera um resumo em texto com contagens por severidade, os achados mais
    graves e a precisão, limitado a ``max_length`` caracteres.
    """
    result = _require_dict(result, "result")
    if not isinstance(max_length, int) or isinstance(max_length, bool) or max_length < 100:
        raise ValidationError("max_length deve ser um inteiro >= 100", field="max_length")
    findings = result.get("findings") or []
    by_severity: dict[str, int] = {}
    for item in findings:
        if isinstance(item, dict):
            severity = str(item.get("severity") or "media")
            by_severity[severity] = by_severity.get(severity, 0) + 1
    order = {"critica": 0, "alta": 1, "media": 2, "baixa": 3, "info": 4}
    top = sorted(
        (f for f in findings if isinstance(f, dict)),
        key=lambda f: order.get(str(f.get("severity") or "media"), 5),
    )[:5]
    parts = [
        f"Caçada {result.get('hypothesis_id') or 'sem id'} — status {result.get('status') or '—'}.",
        f"Achados: {len(findings)} ({', '.join(f'{s}: {n}' for s, n in sorted(by_severity.items())) or 'nenhum'}).",
        f"Falsos positivos: {result.get('false_positive_count', 0)}; precisão: {result.get('precision', 0)}.",
    ]
    for item in top:
        parts.append(f"- [{item.get('severity') or 'media'}] {item.get('title') or 'achado'}: {item.get('description') or ''}".strip())
    text = "\n".join(parts)
    truncated = len(text) > max_length
    if truncated:
        text = text[: max_length - 3].rstrip() + "..."
    return {
        "hypothesis_id": result.get("hypothesis_id"),
        "summary": text,
        "finding_count": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "truncated": truncated,
    }


def hunt_retrospective(results: list[dict[str, Any]], *, lessons: list[str] | None = None) -> dict[str, Any]:
    """Gera retrospectiva de uma caçada com lições e detecções propostas.

    Consolida achados, falsos positivos e precisão de várias caçadas,
    incorpora as lições do analista e propõe detecções para os achados
    sem detecção correspondente.
    """
    results = _require_list(results, "results")
    if not results:
        raise ValidationError("results não pode ser vazio", field="results")
    lessons = [_require_text(l, "lessons") for l in _require_list(lessons or [], "lessons")]
    total_findings = total_fps = 0
    precisions: list[float] = []
    proposed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for result in results:
        result = _require_dict(result, "results")
        findings = result.get("findings") or []
        total_findings += len(findings)
        total_fps += int(result.get("false_positive_count", 0) or 0)
        precision = result.get("precision")
        if isinstance(precision, (int, float)) and not isinstance(precision, bool):
            precisions.append(float(precision))
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            if finding.get("detection_id"):
                continue
            key = str(finding.get("title") or "")
            if key in seen:
                continue
            seen.add(key)
            proposed.append({
                "title": f"Detectar: {key}",
                "based_on": result.get("hypothesis_id"),
                "severity": str(finding.get("severity") or "media"),
            })
    avg_precision = round(sum(precisions) / len(precisions), 4) if precisions else 0.0
    return {
        "hunts": len(results),
        "total_findings": total_findings,
        "total_false_positives": total_fps,
        "avg_precision": avg_precision,
        "lessons": lessons,
        "proposed_detections": proposed,
        "proposed_count": len(proposed),
        "summary": (
            f"{len(results)} caçada(s), {total_findings} achado(s), "
            f"{total_fps} falso(s) positivo(s), precisão média {avg_precision}."
        ),
    }
