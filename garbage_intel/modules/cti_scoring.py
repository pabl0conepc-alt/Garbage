"""Scoring de inteligência de ameaças (CTI): confiança, severidade e priorização.

Funções puras e offline que calculam escores 0-100 (salvo indicação) a
partir de dados fornecidos pelo operador: confiança e severidade de
indicadores, risco de atores e campanhas, exposição de vulnerabilidades,
criticidade de ativos, prioridade de detecções, eficácia de regras,
confiabilidade de feeds, frescor de IoCs, filas priorizadas com SLA,
combinação ponderada/bayesiana/consenso, calibração e detecção de
outliers. Nenhuma função acessa a rede nem dados restritos.

Limitação LGPD: os escores tratam apenas metadados de inteligência
fornecidos pelo operador ou de fontes públicas; nada aqui identifica
pessoas nem usa dados pessoais restritos.
"""

from __future__ import annotations

import math
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from ..errors import ValidationError

MAX_LIST = 100_000


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    """Limita um escore ao intervalo [low, high]."""
    return max(low, min(high, value))


def _round(value: float) -> float:
    """Arredonda um escore para 2 casas decimais."""
    return round(float(value), 2)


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


def _number(value: Any, field: str, low: float = 0.0, high: float = 100.0) -> float:
    """Valida um número no intervalo [low, high] e devolve-o como float."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field} deve ser um número", field=field)
    if not low <= float(value) <= high:
        raise ValidationError(f"{field} deve estar entre {low} e {high}", field=field)
    return float(value)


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


def _now(now: datetime | None) -> datetime:
    """Momento de referência (agora em UTC quando não informado)."""
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _age_days(value: Any, now: datetime) -> float | None:
    """Idade em dias de um timestamp; ``None`` quando ausente/inválido."""
    parsed = _parse_time(value)
    if parsed is None:
        return None
    return max(0.0, (now - parsed).total_seconds() / 86400)


def _level(score: float) -> str:
    """Nível textual de um escore 0-100."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "minimal"


# ---------------------------------------------------------------------------
# Opiniões, KEV e idade de CVE


def opencti_opinion_score(opinions: Any) -> dict[str, Any]:
    """Agrega opiniões de analistas OpenCTI num escore de concordância.

    Cada opinião tem ``opinion`` (``agree``/``disagree``/``neutral``) e,
    opcionalmente, ``author``. Devolve as contagens, a fração de
    concordância e o escore 0-100 (100 = unanimidade a favor).
    """
    raw = _require_list(opinions, "opinions")
    if not raw:
        raise ValidationError("opinions não pode ser vazia", field="opinions")
    counts = {"agree": 0, "disagree": 0, "neutral": 0}
    for entry in raw:
        item = _require_dict(entry, "opinion")
        opinion = str(item.get("opinion") or "").strip().lower()
        if opinion not in counts:
            raise ValidationError(f"opinion inválida: {opinion!r} (agree/disagree/neutral)", field="opinions")
        counts[opinion] += 1
    total = len(raw)
    agreement = counts["agree"] / total
    disagreement = counts["disagree"] / total
    score = _round(100 * (agreement - disagreement * 0.5))
    score = _clamp(score)
    verdict = "consensus_agree" if agreement >= 0.66 else ("consensus_disagree" if disagreement >= 0.66 else "contested")
    return {"total": total, "agree": counts["agree"], "disagree": counts["disagree"],
            "neutral": counts["neutral"], "agreement_ratio": _round(agreement),
            "score": score, "verdict": verdict}


def cve_kev_priority_boost(cve: Any, *, base_score: float = 50.0) -> dict[str, Any]:
    """Eleva a prioridade de CVEs presentes no KEV no ranqueamento local.

    CVE no KEV (``in_kev`` verdadeiro, ou presente em ``kev_ids``)
    ganha +40 pontos (limitado a 100); com ``known_ransomware`` soma
    +10. Fora do KEV o escore base é mantido.
    """
    data = _require_dict(cve, "cve")
    base = _number(base_score, "base_score")
    in_kev = bool(data.get("in_kev"))
    kev_ids = data.get("kev_ids") or []
    cve_id = str(data.get("cve_id") or data.get("id") or "")
    if not in_kev and isinstance(kev_ids, list) and cve_id:
        in_kev = cve_id in [str(item) for item in kev_ids]
    boost = 0.0
    if in_kev:
        boost += 40
        if data.get("known_ransomware"):
            boost += 10
    boosted = _clamp(base + boost)
    return {"cve_id": cve_id, "base_score": _round(base), "in_kev": in_kev,
            "boost": _round(boost), "boosted_score": _round(boosted),
            "priority": "urgent" if boosted >= 90 else ("high" if boosted >= 70 else "normal")}


def cve_age_score(cve: Any, *, now: datetime | None = None) -> dict[str, Any]:
    """Calcula um fator de urgência pela idade de uma CVE sem correção.

    A urgência cresce com os dias desde a publicação (0 dias = 0, 180+
    dias = 100) e cai pela metade quando há correção disponível
    (``patched``). CVE rejeitada tem urgência 0.
    """
    data = _require_dict(cve, "cve")
    moment = _now(now)
    if str(data.get("state") or "").lower() in ("rejected", "rejeitada"):
        return {"cve_id": str(data.get("cve_id") or ""), "age_days": None,
                "urgency": 0.0, "patched": bool(data.get("patched")), "reason": "CVE rejeitada"}
    age = _age_days(data.get("published") or data.get("published_date"), moment)
    if age is None:
        raise ValidationError("cve precisa de published (ISO 8601) para o escore de idade", field="cve")
    urgency = _clamp(100 * age / 180)
    if data.get("patched"):
        urgency *= 0.5
    return {"cve_id": str(data.get("cve_id") or data.get("id") or ""),
            "age_days": round(age, 1), "urgency": _round(urgency),
            "patched": bool(data.get("patched")),
            "level": _level(urgency)}


# ---------------------------------------------------------------------------
# Fontes, itens e indicadores


def feed_source_trust_score(source: Any) -> dict[str, Any]:
    """Calcula a confiabilidade de uma fonte por acerto histórico e consistência.

    Entradas: ``accuracy`` (0-1, fração de itens confirmados),
    ``items_total``, ``false_positive_rate`` (0-1) e ``uptime`` (0-1).
    Fontes com poucas amostras (<10 itens) têm o escore penalizado
    pela incerteza (fator de confiança amostral).
    """
    data = _require_dict(source, "source")
    accuracy = _number(data.get("accuracy", 0.5), "accuracy", 0, 1)
    fp_rate = _number(data.get("false_positive_rate", 0.0), "false_positive_rate", 0, 1)
    uptime = _number(data.get("uptime", 1.0), "uptime", 0, 1)
    total = data.get("items_total", 0)
    if isinstance(total, bool) or not isinstance(total, (int, float)) or total < 0:
        raise ValidationError("items_total deve ser um número >= 0", field="items_total")
    sample_factor = min(1.0, total / 10) if total else 0.0
    raw_score = 100 * (0.5 * accuracy + 0.3 * (1 - fp_rate) + 0.2 * uptime)
    score = _round(raw_score * (0.5 + 0.5 * sample_factor))
    return {"score": score, "level": _level(score),
            "accuracy": accuracy, "false_positive_rate": fp_rate,
            "uptime": uptime, "items_total": int(total),
            "sample_factor": _round(sample_factor)}


def feed_item_priority(item: Any) -> dict[str, Any]:
    """Atribui prioridade a itens de feed por fonte, frescor e relevância.

    Combina confiança da fonte (0-100), frescor (idade em dias, 0 =
    novo) e relevância declarada (0-100) com pesos 40/30/30. Devolve o
    escore e a prioridade (P1 >= 80, P2 >= 60, P3 >= 40, P4 abaixo).
    """
    data = _require_dict(item, "item")
    source_trust = _number(data.get("source_trust", 50), "source_trust")
    relevance = _number(data.get("relevance", 50), "relevance")
    age = _age_days(data.get("first_seen") or data.get("published"), _now(None))
    freshness = 100.0 if age is None else _clamp(100 - age * 5)
    score = _round(0.4 * source_trust + 0.3 * freshness + 0.3 * relevance)
    priority = "P1" if score >= 80 else ("P2" if score >= 60 else ("P3" if score >= 40 else "P4"))
    return {"score": score, "priority": priority, "level": _level(score),
            "factors": {"source_trust": source_trust, "freshness": _round(freshness),
                        "relevance": relevance, "age_days": round(age, 1) if age is not None else None}}


def score_indicator_confidence(indicator: Any) -> dict[str, Any]:
    """Calcula a confiança de um indicador por fontes, corroboração e idade.

    Fontes distintas somam até 50 pontos (10 por fonte, teto 5),
    corroboração (``corroborations``) até 30 e frescor até 20 (idade
    0 dias = 20, 90+ dias = 0).
    """
    data = _require_dict(indicator, "indicator")
    sources = data.get("sources") or []
    if isinstance(sources, str):
        sources = [sources]
    if not isinstance(sources, list):
        raise ValidationError("sources deve ser uma lista", field="sources")
    corroborations = data.get("corroborations", 0)
    if isinstance(corroborations, bool) or not isinstance(corroborations, (int, float)) or corroborations < 0:
        raise ValidationError("corroborations deve ser um número >= 0", field="corroborations")
    age = _age_days(data.get("first_seen") or data.get("created"), _now(None))
    freshness = 20.0 if age is None else _clamp(20 - age * 20 / 90, 0, 20)
    score = _round(min(50, len({str(s) for s in sources}) * 10) + min(30, corroborations * 10) + freshness)
    return {"score": score, "level": _level(score),
            "factors": {"sources": len({str(s) for s in sources}),
                        "corroborations": int(corroborations),
                        "freshness": _round(freshness),
                        "age_days": round(age, 1) if age is not None else None}}


def score_indicator_severity(indicator: Any) -> dict[str, Any]:
    """Calcula a severidade de um indicador por tipo, contexto e impacto.

    Tipo pesa 40 (hash de malware/C2 = alto, domínio = médio, texto =
    baixo), contexto (``context``: produção, internet, interno) pesa
    30 e impacto declarado (``impact`` 0-100) pesa 30.
    """
    data = _require_dict(indicator, "indicator")
    type_weights = {"malware-hash": 90, "sha256": 90, "sha1": 85, "md5": 85,
                    "c2": 95, "ip": 70, "url": 75, "domain": 60,
                    "email": 55, "filename": 50, "cve": 80, "text": 30}
    item_type = str(data.get("type") or "text").lower()
    type_score = type_weights.get(item_type, 40)
    context_weights = {"production": 90, "produção": 90, "internet": 70,
                       "internal": 40, "interno": 40, "test": 10}
    context = str(data.get("context") or "internal").lower()
    context_score = context_weights.get(context, 40)
    impact = _number(data.get("impact", 50), "impact")
    score = _round(0.4 * type_score + 0.3 * context_score + 0.3 * impact)
    return {"score": score, "level": _level(score),
            "factors": {"type": item_type, "type_score": type_score,
                        "context": context, "context_score": context_score,
                        "impact": impact}}


def score_threat_actor(actor: Any) -> dict[str, Any]:
    """Ranqueia atores de ameaça por atividade, sofisticação e alvo.

    Atividade (``activity`` 0-100, campanhas recentes) pesa 40,
    sofisticação (``sophistication`` 0-100) pesa 35 e relevância do
    alvo (``target_relevance`` 0-100) pesa 25.
    """
    data = _require_dict(actor, "actor")
    activity = _number(data.get("activity", 0), "activity")
    sophistication = _number(data.get("sophistication", 0), "sophistication")
    target = _number(data.get("target_relevance", 0), "target_relevance")
    score = _round(0.4 * activity + 0.35 * sophistication + 0.25 * target)
    return {"score": score, "level": _level(score),
            "name": str(data.get("name") or ""),
            "factors": {"activity": activity, "sophistication": sophistication,
                        "target_relevance": target}}


def score_campaign_risk(campaign: Any) -> dict[str, Any]:
    """Calcula o risco de uma campanha por escopo, técnicas e alvos.

    Escopo (``scope`` 0-100: nº de vítimas/setores) pesa 35, nº de
    técnicas MITRE (``techniques``, até 20 = 100) pesa 35 e criticidade
    dos alvos (``target_criticality`` 0-100) pesa 30.
    """
    data = _require_dict(campaign, "campaign")
    scope = _number(data.get("scope", 0), "scope")
    techniques = data.get("techniques", 0)
    if isinstance(techniques, list):
        techniques = len(techniques)
    if isinstance(techniques, bool) or not isinstance(techniques, (int, float)) or techniques < 0:
        raise ValidationError("techniques deve ser um número >= 0 ou uma lista", field="techniques")
    technique_score = _clamp(techniques * 5)
    target = _number(data.get("target_criticality", 0), "target_criticality")
    score = _round(0.35 * scope + 0.35 * technique_score + 0.3 * target)
    return {"score": score, "level": _level(score),
            "name": str(data.get("name") or ""),
            "factors": {"scope": scope, "technique_count": int(techniques),
                        "technique_score": _round(technique_score),
                        "target_criticality": target}}


def score_vuln_exposure(vuln: Any) -> dict[str, Any]:
    """Calcula a exposição de uma vulnerabilidade por alcance e criticidade do ativo.

    Alcance (``exposure`` 0-100: ativos afetados/expostos) pesa 40,
    CVSS (``cvss`` 0-10, convertido para 0-100) pesa 40 e criticidade
    do ativo (``asset_criticality`` 0-100) pesa 20. Sem correção
    (``patched`` falso) soma 10 pontos.
    """
    data = _require_dict(vuln, "vuln")
    exposure = _number(data.get("exposure", 0), "exposure")
    cvss = _number(data.get("cvss", 0), "cvss", 0, 10)
    asset = _number(data.get("asset_criticality", 0), "asset_criticality")
    score = _round(0.4 * exposure + 0.4 * (cvss * 10) + 0.2 * asset)
    if not data.get("patched"):
        score = _clamp(score + 10)
    return {"score": _round(score), "level": _level(score),
            "cve_id": str(data.get("cve_id") or ""),
            "factors": {"exposure": exposure, "cvss": cvss,
                        "asset_criticality": asset, "patched": bool(data.get("patched"))}}


def score_asset_criticality(asset: Any) -> dict[str, Any]:
    """Atribui criticidade a ativos por função, dados e exposição.

    Função (``business_function`` 0-100) pesa 40, sensibilidade dos
    dados (``data_sensitivity`` 0-100) pesa 35 e exposição à internet
    (``internet_exposed``: 100 se exposto, 0 se não) pesa 25. Devolve
    também o tier (Tier 1 >= 80, Tier 2 >= 60, Tier 3 >= 40, Tier 4).
    """
    data = _require_dict(asset, "asset")
    function = _number(data.get("business_function", 0), "business_function")
    sensitivity = _number(data.get("data_sensitivity", 0), "data_sensitivity")
    exposed = 100.0 if data.get("internet_exposed") else 0.0
    score = _round(0.4 * function + 0.35 * sensitivity + 0.25 * exposed)
    tier = "Tier 1" if score >= 80 else ("Tier 2" if score >= 60 else ("Tier 3" if score >= 40 else "Tier 4"))
    return {"score": score, "level": _level(score), "tier": tier,
            "name": str(data.get("name") or ""),
            "factors": {"business_function": function, "data_sensitivity": sensitivity,
                        "internet_exposed": bool(data.get("internet_exposed"))}}


def score_detection_priority(detection: Any) -> dict[str, Any]:
    """Prioriza detecções a criar por lacuna de cobertura e risco da técnica.

    Lacuna (``coverage_gap`` 0-100) pesa 50, risco da técnica
    (``technique_risk`` 0-100) pesa 30 e frequência observada
    (``observed_frequency`` 0-100) pesa 20.
    """
    data = _require_dict(detection, "detection")
    gap = _number(data.get("coverage_gap", 0), "coverage_gap")
    risk = _number(data.get("technique_risk", 0), "technique_risk")
    frequency = _number(data.get("observed_frequency", 0), "observed_frequency")
    score = _round(0.5 * gap + 0.3 * risk + 0.2 * frequency)
    return {"score": score, "level": _level(score),
            "technique": str(data.get("technique") or ""),
            "factors": {"coverage_gap": gap, "technique_risk": risk,
                        "observed_frequency": frequency}}


def score_rule_effectiveness(rule: Any) -> dict[str, Any]:
    """Avalia a eficácia de uma regra por precisão, cobertura e falsos positivos.

    Precisão (``precision`` 0-1) pesa 50, cobertura (``coverage`` 0-1)
    pesa 30 e taxa de falsos positivos (``false_positive_rate`` 0-1)
    subtrai até 20 pontos. Escore 0-100.
    """
    data = _require_dict(rule, "rule")
    precision = _number(data.get("precision", 0), "precision", 0, 1)
    coverage = _number(data.get("coverage", 0), "coverage", 0, 1)
    fp_rate = _number(data.get("false_positive_rate", 0), "false_positive_rate", 0, 1)
    score = _round(100 * (0.5 * precision + 0.3 * coverage) - 20 * fp_rate)
    score = _clamp(score)
    return {"score": score, "level": _level(score),
            "name": str(data.get("name") or ""),
            "factors": {"precision": precision, "coverage": coverage,
                        "false_positive_rate": fp_rate}}


def score_feed_reliability(feed: Any) -> dict[str, Any]:
    """Avalia a confiabilidade de um feed por precisão histórica dos itens.

    Precisão histórica (``historical_accuracy`` 0-1) pesa 60, taxa de
    itens válidos (``valid_rate`` 0-1) pesa 25 e estabilidade de volume
    (``volume_stability`` 0-1) pesa 15.
    """
    data = _require_dict(feed, "feed")
    accuracy = _number(data.get("historical_accuracy", 0), "historical_accuracy", 0, 1)
    valid_rate = _number(data.get("valid_rate", 0), "valid_rate", 0, 1)
    stability = _number(data.get("volume_stability", 0), "volume_stability", 0, 1)
    score = _round(100 * (0.6 * accuracy + 0.25 * valid_rate + 0.15 * stability))
    return {"score": score, "level": _level(score),
            "name": str(data.get("name") or ""),
            "factors": {"historical_accuracy": accuracy, "valid_rate": valid_rate,
                        "volume_stability": stability}}


def score_ioc_freshness(ioc: Any, *, now: datetime | None = None,
                        half_life_days: float = 30) -> dict[str, Any]:
    """Calcula o frescor de um IoC pela idade e pela última observação.

    Decaimento exponencial com meia-vida configurável (padrão 30 dias)
    sobre a idade desde a última observação (``last_seen`` ou
    ``first_seen``). 100 = observado agora, 50 = uma meia-vida atrás.
    """
    data = _require_dict(ioc, "ioc")
    if isinstance(half_life_days, bool) or not isinstance(half_life_days, (int, float)) or half_life_days <= 0:
        raise ValidationError("half_life_days deve ser um número > 0", field="half_life_days")
    age = _age_days(data.get("last_seen") or data.get("first_seen"), _now(now))
    if age is None:
        raise ValidationError("ioc precisa de last_seen ou first_seen (ISO 8601)", field="ioc")
    score = _round(100 * (0.5 ** (age / half_life_days)))
    status = "fresh" if score >= 70 else ("aging" if score >= 30 else "stale")
    return {"score": score, "status": status,
            "value": str(data.get("value") or ""),
            "age_days": round(age, 1), "half_life_days": half_life_days}


# ---------------------------------------------------------------------------
# Filas, SLA e escalonamento


def priority_queue_build(items: Any) -> list[dict[str, Any]]:
    """Monta a fila de trabalho priorizada do analista com justificativa por item.

    Cada item traz ``score`` (0-100) e, opcionalmente, ``age_days`` e
    ``source_trust``. A fila é ordenada por escore decrescente (desempate
    por idade) e cada entrada ganha ``rank`` e ``justification``.
    """
    raw = _require_list(items, "items")
    scored: list[dict[str, Any]] = []
    for entry in raw:
        item = _require_dict(entry, "item")
        score = _number(item.get("score", 0), "score")
        age = item.get("age_days", 0)
        if isinstance(age, bool) or not isinstance(age, (int, float)) or age < 0:
            raise ValidationError("age_days deve ser um número >= 0", field="age_days")
        reasons = []
        if score >= 80:
            reasons.append(f"escore alto ({score:.0f})")
        elif score >= 50:
            reasons.append(f"escore moderado ({score:.0f})")
        else:
            reasons.append(f"escore baixo ({score:.0f})")
        if age >= 30:
            reasons.append(f"aguardando há {age:.0f} dias")
        if item.get("source_trust") is not None:
            reasons.append(f"confiança da fonte {item['source_trust']}")
        scored.append({"item": item, "score": score, "age_days": float(age),
                       "justification": "; ".join(reasons)})
    scored.sort(key=lambda entry: (-entry["score"], -entry["age_days"]))
    for index, entry in enumerate(scored, start=1):
        entry["rank"] = index
    return scored


def priority_sla_track(items: Any, *, now: datetime | None = None,
                       sla_hours_by_priority: dict[str, float] | None = None) -> list[dict[str, Any]]:
    """Acompanha o prazo de tratamento de cada item priorizado.

    SLA padrão (horas): P1=4, P2=24, P3=72, P4=168. Cada item tem
    ``priority`` e ``created_at``; devolve horas restantes (negativas
    quando vencido) e o status (``on_track``, ``at_risk`` ou
    ``breached``; em risco quando restam menos de 25% do prazo).
    """
    raw = _require_list(items, "items")
    sla = {"P1": 4.0, "P2": 24.0, "P3": 72.0, "P4": 168.0}
    if sla_hours_by_priority is not None:
        if not isinstance(sla_hours_by_priority, dict):
            raise ValidationError("sla_hours_by_priority deve ser um dict", field="sla_hours_by_priority")
        for key, value in sla_hours_by_priority.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValidationError("SLA deve ser um número > 0", field="sla_hours_by_priority")
            sla[str(key).upper()] = float(value)
    moment = _now(now)
    tracked: list[dict[str, Any]] = []
    for entry in raw:
        item = _require_dict(entry, "item")
        priority = str(item.get("priority") or "P3").upper()
        if priority not in sla:
            raise ValidationError(f"priority inválida: {priority!r} (P1-P4)", field="priority")
        created = _parse_time(item.get("created_at"))
        if created is None:
            raise ValidationError("item precisa de created_at (ISO 8601)", field="created_at")
        elapsed = (moment - created).total_seconds() / 3600
        remaining = sla[priority] - elapsed
        status = "breached" if remaining < 0 else ("at_risk" if remaining < 0.25 * sla[priority] else "on_track")
        tracked.append({"item": item, "priority": priority,
                        "sla_hours": sla[priority],
                        "elapsed_hours": round(elapsed, 2),
                        "remaining_hours": round(remaining, 2),
                        "status": status, "breached": remaining < 0})
    return tracked


def priority_escalate(items: Any, *, now: datetime | None = None,
                      sla_hours_by_priority: dict[str, float] | None = None) -> dict[str, Any]:
    """Escala itens que ultrapassam o SLA ou ganham novos sinais de risco.

    Escala itens com SLA vencido ou com ``new_risk_signal`` verdadeiro
    (novo sinal: exploit público, atividade do ator). Itens P1 já no
    topo não sobem mais; os demais sobem um nível (P4→P3→P2→P1).
    """
    tracked = priority_sla_track(items, now=now, sla_hours_by_priority=sla_hours_by_priority)
    order = ["P4", "P3", "P2", "P1"]
    escalated: list[dict[str, Any]] = []
    for entry in tracked:
        item = entry["item"]
        reason = ""
        if entry["breached"]:
            reason = "SLA vencido"
        elif item.get("new_risk_signal"):
            reason = "novo sinal de risco"
        if not reason:
            continue
        current = entry["priority"]
        new_priority = order[min(order.index(current) + 1, 3)] if current != "P1" else "P1"
        escalated.append({"item": item, "from_priority": current,
                          "to_priority": new_priority, "reason": reason,
                          "breached": entry["breached"]})
    return {"escalated": escalated, "escalated_count": len(escalated),
            "total": len(tracked)}


# ---------------------------------------------------------------------------
# Combinação, explicação e histórico


def score_weighted_combine(scores: Any, weights: Any = None) -> dict[str, Any]:
    """Combina vários escores num único valor com pesos configuráveis.

    ``scores`` é um dict nome→escore (0-100); ``weights`` é um dict
    nome→peso (padrão: pesos iguais). Pesos ausentes valem 1 e nomes
    fora de ``scores`` são ignorados. Devolve o combinado e os pesos
    normalizados usados.
    """
    data = _require_dict(scores, "scores")
    if not data:
        raise ValidationError("scores não pode ser vazio", field="scores")
    for key, value in data.items():
        _number(value, f"scores[{key}]")
    if weights is None:
        weights = {}
    weights = _require_dict(weights, "weights")
    normalized: dict[str, float] = {}
    total_weight = 0.0
    for key in data:
        weight = weights.get(key, 1.0)
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight < 0:
            raise ValidationError(f"peso de {key} deve ser um número >= 0", field="weights")
        normalized[key] = float(weight)
        total_weight += float(weight)
    if total_weight <= 0:
        raise ValidationError("a soma dos pesos deve ser > 0", field="weights")
    combined = sum(float(data[key]) * normalized[key] for key in data) / total_weight
    return {"combined": _round(combined), "level": _level(combined),
            "weights": {key: _round(weight / total_weight) for key, weight in normalized.items()},
            "components": {key: _round(float(value)) for key, value in data.items()}}


def score_explain(breakdown: Any) -> dict[str, Any]:
    """Gera explicação legível dos fatores que compuseram um escore.

    ``breakdown`` é um dict com ``score`` e ``factors`` (nome→valor
    0-100, opcionalmente com ``weight``). Devolve o texto explicativo
    ordenado pela contribuição de cada fator.
    """
    data = _require_dict(breakdown, "breakdown")
    score = _number(data.get("score", 0), "score")
    factors = data.get("factors") or {}
    if not isinstance(factors, dict):
        raise ValidationError("factors deve ser um dict", field="factors")
    lines: list[str] = [f"Escore total: {score:.1f}/100 ({_level(score)})."]
    contributions: list[tuple[str, float, float]] = []
    for name, value in factors.items():
        if isinstance(value, dict):
            amount = _number(value.get("value", 0), f"factors[{name}]")
            weight = value.get("weight", 1.0)
            if isinstance(weight, bool) or not isinstance(weight, (int, float)):
                raise ValidationError(f"peso de {name} inválido", field="factors")
            contributions.append((str(name), amount, float(weight)))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            contributions.append((str(name), float(value), 1.0))
    contributions.sort(key=lambda entry: -(entry[1] * entry[2]))
    for name, amount, weight in contributions:
        if weight != 1.0:
            lines.append(f"- {name}: {amount:.1f} (peso {weight:.2f}, contribuição {amount * weight:.1f})")
        else:
            lines.append(f"- {name}: {amount:.1f}")
    if not contributions:
        lines.append("Sem fatores informados.")
    return {"score": _round(score), "level": _level(score),
            "explanation": "\n".join(lines), "lines": lines,
            "top_factor": contributions[0][0] if contributions else None}


def score_history_track(history: Any, *, new_score: float | None = None,
                        label: str = "") -> dict[str, Any]:
    """Registra a evolução de um escore ao longo do tempo.

    ``history`` é uma lista de ``{"score": n, "at": "ISO"}`` (ou só
    números, assumindo ordem cronológica). Com ``new_score``, acrescenta
    o ponto atual. Devolve a série, a tendência (subindo/descendo/
    estável) e a variação entre o primeiro e o último ponto.
    """
    raw = _require_list(history, "history")
    points: list[dict[str, Any]] = []
    for entry in raw:
        if isinstance(entry, dict):
            points.append({"score": _round(_number(entry.get("score"), "score")),
                           "at": str(entry.get("at") or "")})
        elif isinstance(entry, (int, float)) and not isinstance(entry, bool):
            points.append({"score": _round(float(entry)), "at": ""})
        else:
            raise ValidationError("history deve ter dicts com score ou números", field="history")
    if new_score is not None:
        points.append({"score": _round(_number(new_score, "new_score")),
                       "at": datetime.now(timezone.utc).isoformat(), "label": label})
    if len(points) < 2:
        trend = "insufficient_data"
        delta = 0.0
    else:
        delta = _round(points[-1]["score"] - points[0]["score"])
        trend = "rising" if delta > 5 else ("falling" if delta < -5 else "stable")
    return {"points": points, "count": len(points), "trend": trend,
            "delta": delta, "first": points[0]["score"] if points else None,
            "last": points[-1]["score"] if points else None,
            "min": min((p["score"] for p in points), default=None),
            "max": max((p["score"] for p in points), default=None)}


def score_threshold_tune(scores: Any, *, target_action_rate: float = 0.2) -> dict[str, Any]:
    """Sugere limiares de ação com base na distribuição histórica de escores.

    Ordena os escores e escolhe limiares que deixam ``target_action_rate``
    dos itens acima do limiar de ação imediata e o dobro dessa fração
    acima do limiar de revisão. Ex.: com 100 escores e taxa 0,2, o
    limiar de ação é o 80º percentil.
    """
    raw = _require_list(scores, "scores")
    if not raw:
        raise ValidationError("scores não pode ser vazio", field="scores")
    values = sorted(_number(value, "score") for value in raw)
    rate = _number(target_action_rate, "target_action_rate", 0.01, 0.9)

    def percentile(fraction: float) -> float:
        index = min(len(values) - 1, max(0, int(math.ceil(fraction * len(values))) - 1))
        return _round(values[index])
    action = percentile(1 - rate)
    review = percentile(1 - min(0.9, rate * 2))
    return {"action_threshold": action, "review_threshold": review,
            "target_action_rate": rate, "count": len(values),
            "min": values[0], "max": values[-1],
            "median": _round(statistics.median(values))}


def score_model_compare(model_a: Any, model_b: Any, *,
                        ground_truth: Any = None) -> dict[str, Any]:
    """Compara dois modelos de scoring pelo ranqueamento que produzem.

    Recebe duas listas de escores (mesmo tamanho, mesma ordem de itens)
    e calcula a correlação de Spearman entre os ranqueamentos. Com
    ``ground_truth`` (lista de 0/1), calcula também a acurácia de cada
    modelo ao prever o desfecho com limiar 50.
    """
    list_a = [_number(value, "model_a") for value in _require_list(model_a, "model_a")]
    list_b = [_number(value, "model_b") for value in _require_list(model_b, "model_b")]
    if len(list_a) != len(list_b) or not list_a:
        raise ValidationError("model_a e model_b devem ter o mesmo tamanho não vazio", field="model_a")

    def ranks(values: list[float]) -> list[float]:
        order = sorted(range(len(values)), key=lambda i: values[i])
        result = [0.0] * len(values)
        index = 0
        while index < len(order):
            end = index
            while end + 1 < len(order) and values[order[end + 1]] == values[order[index]]:
                end += 1
            avg = (index + end) / 2 + 1
            for position in range(index, end + 1):
                result[order[position]] = avg
            index = end + 1
        return result
    rank_a, rank_b = ranks(list_a), ranks(list_b)
    n = len(list_a)
    mean_a = sum(rank_a) / n
    mean_b = sum(rank_b) / n
    numerator = sum((a - mean_a) * (b - mean_b) for a, b in zip(rank_a, rank_b))
    denominator = math.sqrt(sum((a - mean_a) ** 2 for a in rank_a) * sum((b - mean_b) ** 2 for b in rank_b))
    spearman = _round(numerator / denominator) if denominator else 0.0
    result: dict[str, Any] = {"spearman": spearman, "count": n,
                              "agreement": "high" if abs(spearman) >= 0.8 else ("moderate" if abs(spearman) >= 0.5 else "low"),
                              "mean_a": _round(sum(list_a) / n), "mean_b": _round(sum(list_b) / n)}
    if ground_truth is not None:
        truth = _require_list(ground_truth, "ground_truth")
        if len(truth) != n or any(value not in (0, 1, True, False) for value in truth):
            raise ValidationError("ground_truth deve ter o mesmo tamanho e valores 0/1", field="ground_truth")
        def accuracy(values: list[float]) -> float:
            correct = sum(1 for value, actual in zip(values, truth)
                          if (value >= 50) == bool(actual))
            return _round(100 * correct / n)
        result["accuracy_a"] = accuracy(list_a)
        result["accuracy_b"] = accuracy(list_b)
        result["better"] = "a" if result["accuracy_a"] > result["accuracy_b"] else (
            "b" if result["accuracy_b"] > result["accuracy_a"] else "tie")
    return result


def score_calibration_check(predictions: Any, outcomes: Any) -> dict[str, Any]:
    """Verifica se os escores calibrados correspondem aos desfechos observados.

    ``predictions`` são probabilidades 0-1 e ``outcomes`` são 0/1. Devolve
    o erro de calibração (ECE em 10 faixas), o Brier score e o viés
    médio (previsão média menos taxa observada).
    """
    preds = [_number(value, "prediction", 0, 1) for value in _require_list(predictions, "predictions")]
    outs = _require_list(outcomes, "outcomes")
    if len(preds) != len(outs) or not preds:
        raise ValidationError("predictions e outcomes devem ter o mesmo tamanho não vazio", field="predictions")
    if any(value not in (0, 1, True, False) for value in outs):
        raise ValidationError("outcomes devem ser 0 ou 1", field="outcomes")
    outs = [bool(value) for value in outs]
    n = len(preds)
    brier = _round(sum((p - (1 if o else 0)) ** 2 for p, o in zip(preds, outs)) / n, )
    bias = _round(sum(preds) / n - sum(outs) / n)
    ece = 0.0
    for bucket in range(10):
        low, high = bucket / 10, (bucket + 1) / 10
        members = [(p, o) for p, o in zip(preds, outs) if low <= p < high or (bucket == 9 and p == 1.0)]
        if members:
            ece += len(members) / n * abs(sum(p for p, _ in members) / len(members)
                                          - sum(1 for _, o in members if o) / len(members))
    calibrated = abs(bias) <= 0.1 and ece <= 0.15
    return {"ece": _round(ece), "brier": brier, "bias": bias,
            "mean_prediction": _round(sum(preds) / n),
            "observed_rate": _round(sum(outs) / n), "count": n,
            "calibrated": calibrated}


def score_outlier_detect(scores: Any, *, threshold: float = 2.0) -> dict[str, Any]:
    """Detecta itens com escore muito fora da distribuição esperada.

    Usa z-score (média e desvio-padrão da amostra): itens com |z| >=
    ``threshold`` são outliers. Precisa de ao menos 3 escores e de
    desvio-padrão maior que zero.
    """
    raw = _require_list(scores, "scores")
    if len(raw) < 3:
        raise ValidationError("scores precisa de ao menos 3 valores", field="scores")
    values = [_number(value, "score") for value in raw]
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or threshold <= 0:
        raise ValidationError("threshold deve ser um número > 0", field="threshold")
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values)
    if stdev == 0:
        return {"outliers": [], "outlier_count": 0, "mean": _round(mean),
                "stdev": 0.0, "threshold": threshold, "total": len(values)}
    outliers = [{"index": i, "score": value, "z": _round((value - mean) / stdev)}
                for i, value in enumerate(values)
                if abs((value - mean) / stdev) >= threshold]
    return {"outliers": outliers, "outlier_count": len(outliers),
            "mean": _round(mean), "stdev": _round(stdev),
            "threshold": threshold, "total": len(values)}


def score_bayesian_update(prior: Any, evidence: Any) -> dict[str, Any]:
    """Atualiza a confiança de um item com novas evidências por inferência bayesiana.

    ``prior`` é a probabilidade prévia (0-1); ``evidence`` é um dict
    com ``likelihood_true`` e ``likelihood_false`` (ou ``true_rate`` /
    ``false_rate``). Posterior = P(E|H)·P(H) / P(E).
    """
    prior_p = _number(prior, "prior", 0, 1)
    data = _require_dict(evidence, "evidence")
    likelihood_true = _number(data.get("likelihood_true", data.get("true_rate")), "likelihood_true", 0, 1)
    likelihood_false = _number(data.get("likelihood_false", data.get("false_rate")), "likelihood_false", 0, 1)
    evidence_p = likelihood_true * prior_p + likelihood_false * (1 - prior_p)
    if evidence_p == 0:
        raise ValidationError("evidência impossível: P(E) = 0", field="evidence")
    posterior = _round(likelihood_true * prior_p / evidence_p)
    return {"prior": prior_p, "posterior": posterior,
            "likelihood_true": likelihood_true, "likelihood_false": likelihood_false,
            "evidence_probability": _round(evidence_p),
            "direction": "increased" if posterior > prior_p else ("decreased" if posterior < prior_p else "unchanged")}


def score_consensus_combine(scores: Any, reliabilities: Any = None) -> dict[str, Any]:
    """Combina escores de várias fontes num consenso ponderado por confiabilidade.

    ``scores`` é um dict fonte→escore (0-100) e ``reliabilities`` é um
    dict fonte→confiabilidade (0-1, padrão 0,5). Devolve o consenso, o
    desvio entre as fontes e o grau de acordo (1 - desvio/100).
    """
    data = _require_dict(scores, "scores")
    if not data:
        raise ValidationError("scores não pode ser vazio", field="scores")
    for key, value in data.items():
        _number(value, f"scores[{key}]")
    rel = _require_dict(reliabilities, "reliabilities") if reliabilities is not None else {}
    weights: dict[str, float] = {}
    for key in data:
        weight = rel.get(key, 0.5)
        weights[key] = _number(weight, f"reliabilities[{key}]", 0, 1)
    total_weight = sum(weights.values())
    if total_weight <= 0:
        raise ValidationError("a soma das confiabilidades deve ser > 0", field="reliabilities")
    consensus = _round(sum(float(data[key]) * weights[key] for key in data) / total_weight)
    values = [float(value) for value in data.values()]
    spread = _round(max(values) - min(values))
    agreement = _round(1 - spread / 100)
    return {"consensus": consensus, "level": _level(consensus),
            "spread": spread, "agreement": agreement,
            "weights": {key: _round(weight / total_weight) for key, weight in weights.items()},
            "sources": len(data)}
