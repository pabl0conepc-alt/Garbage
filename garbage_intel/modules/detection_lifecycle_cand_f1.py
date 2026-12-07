"""Ciclo de vida de regras Sigma (grupo F, lote F04) — candidatas.

Similaridade entre regras, depreciação, substituição, análise de falsos
positivos, ajuste de limiares/filtros, geração de eventos sintéticos de
teste, promoção de rascunho para produção, changelog e deduplicação.

Tudo aqui é offline e só biblioteca padrão: as regras entram como dicts já
fornecidos pelo operador (formato Sigma em dict, não YAML cru); nenhuma
função faz requisição de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com regras de detecção e eventos
sintéticos ou anonimizados fornecidos pelo operador. Não resolve pessoas,
não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "sigma_rule_similarity",
    "sigma_rule_deprecate",
    "sigma_rule_supersede",
    "sigma_false_positive_analyze",
    "sigma_rule_tune",
    "sigma_rule_test_generate",
    "sigma_rule_promote",
    "sigma_rule_changelog",
    "sigma_rule_deduplicate",
]

_MAX_ITEMS = 10_000
_MAX_VERSIONS = 1_000

_LEVEL_WEIGHT = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_STATUS_RANK = {"deprecated": 0, "experimental": 1, "test": 2, "stable": 3, "production": 4}


def _require_mapping(value: Any, name: str = "rule") -> dict[str, Any]:
    """Valida que ``value`` é um dict (ou JSON dele) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str = "items") -> list[Any]:
    """Valida que ``value`` é uma lista (ou JSON dela) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list or JSON text")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _rule_id(rule: dict[str, Any]) -> str:
    """Identificador da regra (``id`` ou ``title``)."""
    rid = str(rule.get("id") or rule.get("title") or "").strip()
    if not rid:
        raise ValidationError("rule must have an 'id' or 'title'")
    return rid


def _flatten(value: Any, prefix: str = "") -> list[str]:
    """Achata um valor (dict/lista/escalar) em tokens ``chave=valor``."""
    tokens: list[str] = []
    if isinstance(value, dict):
        for key in sorted(value):
            tokens.extend(_flatten(value[key], f"{prefix}{key}." if prefix else f"{key}."))
    elif isinstance(value, (list, tuple)):
        for item in value:
            tokens.extend(_flatten(item, prefix))
    elif value is None:
        tokens.append(f"{prefix}<null>")
    elif isinstance(value, bool):
        tokens.append(f"{prefix}{str(value).lower()}")
    else:
        tokens.append(f"{prefix}{value}")
    return tokens


def _rule_tokens(rule: dict[str, Any]) -> set[str]:
    """Conjunto de tokens de uma regra para comparação de similaridade."""
    tokens: set[str] = set()
    detection = rule.get("detection", {})
    if isinstance(detection, dict):
        for key, value in detection.items():
            if key in ("condition",):
                continue
            for token in _flatten(value, key):
                tokens.add(token.lower())
    logsource = rule.get("logsource", {})
    if isinstance(logsource, dict):
        for key, value in logsource.items():
            tokens.add(f"logsource.{key}={str(value).lower()}")
    for tag in rule.get("tags", []) or []:
        tokens.add(f"tag:{str(tag).lower()}")
    title = str(rule.get("title", "")).strip().lower()
    if title:
        for word in re.split(r"\W+", title):
            if word:
                tokens.add(f"title:{word}")
    return tokens


def _jaccard(left: set[str], right: set[str]) -> float:
    """Similaridade de Jaccard entre dois conjuntos (0-1)."""
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou devolve None."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _now_iso() -> str:
    """Timestamp atual em UTC no formato ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sigma_rule_similarity(rule_a: Any, rule_b: Any) -> dict[str, Any]:
    """Mede similaridade entre regras Sigma para achar detecções duplicadas.

    Compara tokens da detecção (campos e valores), do logsource, das tags e
    do título com Jaccard. Devolve ``similarity`` (0-1), os tokens
    compartilhados e os exclusivos de cada regra, além de um veredito
    (``duplicate`` >= 0.8, ``related`` >= 0.5, ``different`` abaixo disso).
    """
    a = _require_mapping(rule_a, "rule_a")
    b = _require_mapping(rule_b, "rule_b")
    tokens_a = _rule_tokens(a)
    tokens_b = _rule_tokens(b)
    similarity = round(_jaccard(tokens_a, tokens_b), 4)
    if similarity >= 0.8:
        verdict = "duplicate"
    elif similarity >= 0.5:
        verdict = "related"
    else:
        verdict = "different"
    return {
        "rule_a": _rule_id(a), "rule_b": _rule_id(b),
        "similarity": similarity, "verdict": verdict,
        "shared_tokens": sorted(tokens_a & tokens_b),
        "only_a": sorted(tokens_a - tokens_b),
        "only_b": sorted(tokens_b - tokens_a),
        "token_count_a": len(tokens_a), "token_count_b": len(tokens_b),
    }


def sigma_rule_deprecate(rule: Any, reason: str, *, replaced_by: str | None = None,
                         when: str | None = None) -> dict[str, Any]:
    """Marca uma regra Sigma como depreciada com motivo e substituta.

    Devolve uma cópia da regra com ``status`` ``"deprecated"``, o motivo, a
    substituta (se indicada) e a data da depreciação. A regra original não
    é alterada.
    """
    data = _require_mapping(rule, "rule")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason must be a non-empty string")
    if replaced_by is not None and (not isinstance(replaced_by, str) or not replaced_by.strip()):
        raise ValidationError("replaced_by must be a non-empty string")
    moment = when or _now_iso()
    if _parse_time(moment) is None:
        raise ValidationError("when must be an ISO 8601 timestamp")
    data["status"] = "deprecated"
    data["deprecated"] = {
        "reason": reason.strip(), "replaced_by": replaced_by,
        "deprecated_at": moment,
    }
    return data


def sigma_rule_supersede(old_rule: Any, new_rule: Any, *, reason: str | None = None,
                         when: str | None = None) -> dict[str, Any]:
    """Registra que uma regra Sigma substitui outra mantendo o histórico.

    Devolve a regra antiga marcada como ``"superseded"`` (com referência à
    nova), a regra nova (com referência à antiga em ``supersedes``) e o
    ``record`` da substituição com motivo e data.
    """
    old = _require_mapping(old_rule, "old_rule")
    new = _require_mapping(new_rule, "new_rule")
    old_id, new_id = _rule_id(old), _rule_id(new)
    if old_id == new_id:
        raise ValidationError("a rule cannot supersede itself")
    moment = when or _now_iso()
    if _parse_time(moment) is None:
        raise ValidationError("when must be an ISO 8601 timestamp")
    old["status"] = "superseded"
    old["superseded_by"] = new_id
    old["superseded_at"] = moment
    if reason:
        old["superseded_reason"] = reason
    new.setdefault("supersedes", [])
    if old_id not in new["supersedes"]:
        new["supersedes"].append(old_id)
    record = {"old_rule": old_id, "new_rule": new_id, "superseded_at": moment,
              "reason": reason or ""}
    return {"old_rule": old, "new_rule": new, "record": record}


def sigma_false_positive_analyze(rule: Any, false_positives: Any) -> dict[str, Any]:
    """Analisa falsos positivos registrados de uma regra e sugere ajustes.

    ``false_positives`` é a lista de eventos que dispararam a regra sem ser
    ameaça (dicts com os campos do evento). Devolve a contagem, os valores
    mais frequentes por campo e sugestões de exclusão (filtros) para os
    valores dominantes.
    """
    data = _require_mapping(rule, "rule")
    fps = _require_list(false_positives, "false_positives")
    for event in fps:
        if not isinstance(event, dict):
            raise ValidationError("false positive events must be dicts")
    field_values: dict[str, Counter] = {}
    for event in fps:
        for key, value in event.items():
            field_values.setdefault(str(key), Counter())[str(value)] += 1
    dominant: list[dict[str, Any]] = []
    suggestions: list[str] = []
    for field in sorted(field_values):
        counter = field_values[field]
        value, count = counter.most_common(1)[0]
        share = count / len(fps) if fps else 0.0
        dominant.append({"field": field, "value": value, "count": count,
                         "share": round(share, 2)})
        if share >= 0.5 and len(fps) >= 2:
            suggestions.append(
                f"Excluir eventos com {field} = {value!r} ({count}/{len(fps)} falsos positivos, "
                f"{share:.0%} dos casos) via filtro na detecção.")
    if not fps:
        suggestions.append("Sem falsos positivos registrados; nada a ajustar.")
    elif not suggestions:
        suggestions.append("Falsos positivos dispersos sem campo dominante; revisar a seleção da regra.")
    return {
        "rule": _rule_id(data), "false_positive_count": len(fps),
        "dominant_values": dominant, "suggestions": suggestions,
    }


def sigma_rule_tune(rule: Any, alerts: Any) -> dict[str, Any]:
    """Sugere ajustes de limiar e filtros numa regra Sigma com base em alertas.

    ``alerts`` traz alertas da regra com ``outcome`` (``"true_positive"`` ou
    ``"false_positive"``) e os campos do evento. Devolve a taxa de falsos
    positivos e sugestões: subir limiar de agregação, filtrar valores
    dominantes de FP ou revisar a seleção quando a taxa for alta.
    """
    data = _require_mapping(rule, "rule")
    alert_list = _require_list(alerts, "alerts")
    tp = fp = 0
    fp_events: list[dict[str, Any]] = []
    for alert in alert_list:
        if not isinstance(alert, dict):
            raise ValidationError("alerts must be dicts")
        outcome = str(alert.get("outcome", "")).strip().lower()
        if outcome in ("true_positive", "true-positive", "tp"):
            tp += 1
        elif outcome in ("false_positive", "false-positive", "fp"):
            fp += 1
            fp_events.append(alert)
        else:
            raise ValidationError("alert outcome must be 'true_positive' or 'false_positive'")
    total = tp + fp
    fp_rate = round(fp / total, 4) if total else 0.0
    suggestions: list[str] = []
    condition = str(data.get("detection", {}).get("condition", "")) if isinstance(data.get("detection"), dict) else ""
    if total == 0:
        suggestions.append("Sem alertas registrados; não há base para ajuste.")
    elif fp_rate >= 0.5:
        suggestions.append(f"Taxa de falsos positivos alta ({fp_rate:.0%}): revisar a seleção da regra antes de ajustar limiar.")
        if "count(" in condition or ">" in condition:
            suggestions.append("Elevar o limiar da agregação (count) para reduzir o volume de alertas.")
    elif fp_rate >= 0.2:
        suggestions.append(f"Taxa de falsos positivos moderada ({fp_rate:.0%}): adicionar filtro para os valores dominantes de FP.")
    else:
        suggestions.append(f"Taxa de falsos positivos baixa ({fp_rate:.0%}): regra calibrada; monitorar.")
    if fp_events:
        fp_analysis = sigma_false_positive_analyze(data, fp_events)
        suggestions.extend(fp_analysis["suggestions"])
    return {
        "rule": _rule_id(data), "total_alerts": total,
        "true_positives": tp, "false_positives": fp,
        "false_positive_rate": fp_rate, "suggestions": suggestions,
    }


def _selection_fields(detection: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos literais das seleções de uma detecção Sigma."""
    fields: dict[str, Any] = {}
    for key, value in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(value, dict):
            for field, literal in value.items():
                fields[str(field)] = literal
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for field, literal in item.items():
                        fields[str(field)] = literal
    return fields


def _literal_value(literal: Any) -> Any:
    """Resolve um valor literal de seleção (lista vira o primeiro item)."""
    if isinstance(literal, list):
        return literal[0] if literal else ""
    return literal


def sigma_rule_test_generate(rule: Any, *, positives: int = 2, negatives: int = 2) -> dict[str, Any]:
    """Gera eventos sintéticos positivos e negativos para testar uma regra Sigma.

    Os positivos usam os valores literais das seleções da detecção; os
    negativos alteram um campo por vez para um valor benigno. Devolve os
    eventos com a expectativa (``should_match``) de cada um.
    """
    data = _require_mapping(rule, "rule")
    if isinstance(positives, bool) or not isinstance(positives, int) or positives < 0:
        raise ValidationError("positives must be a non-negative integer")
    if isinstance(negatives, bool) or not isinstance(negatives, int) or negatives < 0:
        raise ValidationError("negatives must be a non-negative integer")
    detection = data.get("detection", {})
    if not isinstance(detection, dict) or not detection:
        raise ValidationError("rule must have a non-empty 'detection'")
    fields = _selection_fields(detection)
    if not fields:
        raise ValidationError("rule detection has no selection fields to generate events from")
    base_event = {field: _literal_value(literal) for field, literal in fields.items()}
    positive_events: list[dict[str, Any]] = []
    for i in range(positives):
        event = dict(base_event)
        event["_test"] = f"positive-{i + 1}"
        positive_events.append({"event": event, "should_match": True})
    negative_events: list[dict[str, Any]] = []
    keys = sorted(base_event)
    for i in range(negatives):
        event = dict(base_event)
        field = keys[i % len(keys)]
        event[field] = "benign-value"
        event["_test"] = f"negative-{i + 1}"
        negative_events.append({"event": event, "should_match": False,
                                "changed_field": field})
    return {
        "rule": _rule_id(data),
        "positive": positive_events, "negative": negative_events,
        "fields_used": sorted(fields),
    }


def sigma_rule_promote(rule: Any, *, approver: str, comment: str | None = None,
                       when: str | None = None) -> dict[str, Any]:
    """Promove uma regra Sigma de rascunho para produção com registro de aprovação.

    Só promove regras com status ``"experimental"``, ``"test"`` ou sem
    status (rascunho). Devolve a cópia promovida com ``status`` ``"production"``
    e o registro de aprovação (aprovador, data, comentário).
    """
    data = _require_mapping(rule, "rule")
    if not isinstance(approver, str) or not approver.strip():
        raise ValidationError("approver must be a non-empty string")
    status = str(data.get("status", "experimental")).strip().lower()
    if status in ("production", "stable"):
        raise ValidationError(f"rule is already {status}; cannot promote")
    if status == "deprecated":
        raise ValidationError("deprecated rule cannot be promoted")
    moment = when or _now_iso()
    if _parse_time(moment) is None:
        raise ValidationError("when must be an ISO 8601 timestamp")
    data["status"] = "production"
    data["approval"] = {
        "approver": approver.strip(), "approved_at": moment,
        "previous_status": status, "comment": comment or "",
    }
    return data


def sigma_rule_changelog(versions: Any) -> list[dict[str, Any]]:
    """Gera o histórico de alterações de uma regra Sigma a partir das versões.

    ``versions`` é a lista de versões da regra (cada uma com ``version`` ou
    ``date``/``modified`` e os campos da regra). Devolve as entradas
    ordenadas por data/versão com as mudanças campo a campo entre versões
    consecutivas.
    """
    version_list = _require_list(versions, "versions")
    if len(version_list) > _MAX_VERSIONS:
        raise ValidationError(f"too many versions: max {_MAX_VERSIONS}")
    parsed: list[tuple[Any, dict[str, Any]]] = []
    for version in version_list:
        if not isinstance(version, dict):
            raise ValidationError("versions must be dicts")
        when = _parse_time(version.get("date") or version.get("modified"))
        key = when or datetime.min.replace(tzinfo=timezone.utc)
        parsed.append((key, version))
    parsed.sort(key=lambda item: item[0])
    changelog: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None
    for when, version in parsed:
        changes: list[dict[str, Any]] = []
        if previous is not None:
            keys = sorted(set(previous) | set(version))
            for key in keys:
                if key in ("date", "modified", "version"):
                    continue
                old_value, new_value = previous.get(key), version.get(key)
                if old_value != new_value:
                    changes.append({"field": key, "old": copy.deepcopy(old_value),
                                    "new": copy.deepcopy(new_value)})
        changelog.append({
            "version": str(version.get("version", "")),
            "date": version.get("date") or version.get("modified") or "",
            "status": str(version.get("status", "")),
            "level": str(version.get("level", "")),
            "changes": changes,
            "change_count": len(changes),
        })
        previous = version
    return changelog


def _rule_quality(rule: dict[str, Any]) -> float:
    """Escore de qualidade de uma regra (0-100) para escolher a melhor cópia."""
    score = 0.0
    if rule.get("id"):
        score += 15
    if rule.get("title"):
        score += 10
    if rule.get("description"):
        score += 10
    if rule.get("author"):
        score += 5
    if rule.get("date"):
        score += 5
    level = str(rule.get("level", "")).strip().lower()
    score += 4 * _LEVEL_WEIGHT.get(level, 0)
    status = str(rule.get("status", "")).strip().lower()
    score += 2 * _STATUS_RANK.get(status, 0)
    detection = rule.get("detection", {})
    if isinstance(detection, dict) and detection:
        score += 10
        score += min(10, 2 * len([k for k in detection if k != "condition"]))
    tags = rule.get("tags", [])
    if isinstance(tags, list):
        score += min(10, len(tags))
    if rule.get("logsource"):
        score += 5
    return round(min(score, 100.0), 2)


def sigma_rule_deduplicate(rules: Any, *, similarity_threshold: float = 0.8) -> dict[str, Any]:
    """Remove regras Sigma duplicadas mantendo a versão de maior qualidade.

    Agrupa por similaridade (Jaccard >= ``similarity_threshold``) ou por
    mesmo título+logsource. De cada grupo fica a regra de maior qualidade
    (:func:`_rule_quality`); as demais vão para ``removed`` com o motivo.
    """
    rule_list = _require_list(rules, "rules")
    if not isinstance(similarity_threshold, (int, float)) or not 0 < similarity_threshold <= 1:
        raise ValidationError("similarity_threshold must be between 0 (exclusive) and 1")
    for rule in rule_list:
        if not isinstance(rule, dict):
            raise ValidationError("rules must be dicts")
    kept: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    used: set[int] = set()
    for i, rule in enumerate(rule_list):
        if i in used:
            continue
        group = [i]
        for j in range(i + 1, len(rule_list)):
            if j in used:
                continue
            same_title_log = (
                str(rule.get("title", "")).strip().lower()
                == str(rule_list[j].get("title", "")).strip().lower()
                and rule.get("logsource") == rule_list[j].get("logsource")
                and rule.get("title")
            )
            similar = sigma_rule_similarity(rule, rule_list[j])["similarity"] >= similarity_threshold
            if same_title_log or similar:
                group.append(j)
                used.add(j)
        best = max(group, key=lambda idx: (_rule_quality(rule_list[idx]), -idx))
        kept.append(copy.deepcopy(rule_list[best]))
        for idx in group:
            if idx != best:
                removed.append({
                    "id": _rule_id(rule_list[idx]),
                    "kept_as": _rule_id(rule_list[best]),
                    "reason": "duplicate",
                    "similarity": sigma_rule_similarity(rule_list[idx], rule_list[best])["similarity"],
                })
    return {"rules": kept, "removed": removed,
            "kept_count": len(kept), "removed_count": len(removed)}
