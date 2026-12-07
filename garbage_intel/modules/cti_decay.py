"""Decaimento de confiança de CTI (grupo F, lote F02).

Modelo exponencial de decaimento aplicado a sightings e atributos MISP e
a indicadores OpenCTI, com cálculo de meia-vida a partir do histórico.

Tudo aqui é offline e só biblioteca padrão: as entradas são valores e
registros já fornecidos pelo operador; nenhuma função faz requisição de
rede. Confiança é sempre um número entre 0 e 100.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "misp_sighting_decay",
    "misp_attribute_decay",
    "opencti_decay_rule_apply",
    "decay_model_apply",
    "decay_half_life_compute",
]

_MAX_ITEMS = 10_000

# Meia-vida padrão (dias) por tipo de indicador, seguindo a prática de
# decay de feeds MISP/OpenCTI: indicadores voláteis decaem rápido.
_DEFAULT_HALF_LIFE_DAYS = {
    "ip": 7.0, "ipv4": 7.0, "ipv6": 7.0, "domain": 30.0, "hostname": 30.0,
    "url": 14.0, "hash": 180.0, "md5": 180.0, "sha1": 180.0, "sha256": 180.0,
    "email": 90.0, "filename": 90.0, "default": 30.0,
}


def _confidence(value: Any, name: str = "confidence") -> float:
    """Valida uma confiança entre 0 e 100."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} must be a number")
    if not 0 <= float(value) <= 100:
        raise ValidationError(f"{name} must be between 0 and 100")
    return float(value)


def _age_days(value: Any, reference: datetime | None = None) -> float:
    """Idade em dias de um timestamp ISO 8601 até ``reference`` (padrão: agora)."""
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        raise ValidationError("timestamp must be an ISO 8601 string or a number of days")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("timestamp must be ISO 8601") from exc
    ref = reference or datetime.now(timezone.utc)
    return max(0.0, (ref - moment).total_seconds() / 86400.0)


def _half_life_for(indicator_type: str | None) -> float:
    """Meia-vida padrão para um tipo de indicador."""
    if not indicator_type:
        return _DEFAULT_HALF_LIFE_DAYS["default"]
    return _DEFAULT_HALF_LIFE_DAYS.get(str(indicator_type).strip().lower(),
                                       _DEFAULT_HALF_LIFE_DAYS["default"])


def decay_model_apply(confidence: Any, age_days: Any, *, half_life_days: float = 30.0) -> dict[str, Any]:
    """Aplica um modelo de decaimento exponencial à confiança de um item.

    ``confidence`` é a confiança inicial (0-100), ``age_days`` a idade em
    dias e ``half_life_days`` a meia-vida. A confiança decai como
    ``C * 0.5 ** (idade / meia-vida)``. Devolve a confiança resultante,
    o fator de decaimento e se o item expirou (confiança < 1).
    """
    initial = _confidence(confidence)
    if isinstance(age_days, bool) or not isinstance(age_days, (int, float)):
        raise ValidationError("age_days must be a number")
    if age_days < 0:
        raise ValidationError("age_days must not be negative")
    if not isinstance(half_life_days, (int, float)) or isinstance(half_life_days, bool) or half_life_days <= 0:
        raise ValidationError("half_life_days must be a positive number")
    factor = 0.5 ** (float(age_days) / float(half_life_days))
    result = initial * factor
    return {"confidence": round(result, 4), "initial_confidence": initial,
            "age_days": float(age_days), "half_life_days": float(half_life_days),
            "decay_factor": round(factor, 4), "expired": result < 1.0}


def decay_half_life_compute(history: Any) -> dict[str, Any]:
    """Calcula a meia-vida de confiança de um tipo de indicador pelo histórico.

    ``history`` é uma lista de ``{"age_days", "confidence"}`` (confiança
    observada após a idade). Ajusta a meia-vida por regressão linear de
    ``log2(confiança/inicial)`` contra a idade; sem dados suficientes,
    devolve a meia-vida padrão de 30 dias. Devolve ``half_life_days``,
    ``samples`` e ``method``.
    """
    if not isinstance(history, list):
        raise ValidationError("history must be a list")
    if len(history) > _MAX_ITEMS:
        raise ValidationError(f"too many history entries: max {_MAX_ITEMS}")
    points: list[tuple[float, float]] = []
    initial: float | None = None
    for entry in history:
        if not isinstance(entry, dict):
            raise ValidationError("history entries must be dicts")
        age = entry.get("age_days")
        conf = entry.get("confidence")
        if isinstance(age, (int, float)) and not isinstance(age, bool) and age >= 0:
            conf = _confidence(conf)
            if initial is None:
                initial = conf
            points.append((float(age), conf))
    if len(points) < 2 or initial is None or initial <= 0:
        return {"half_life_days": 30.0, "samples": len(points), "method": "default"}
    # Regressão: log2(conf/initial) = -idade / meia-vida.
    xs = [age for age, _ in points]
    ys = [math.log2(conf / initial) if conf > 0 else -10.0 for _, conf in points]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom == 0:
        return {"half_life_days": 30.0, "samples": len(points), "method": "default"}
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denom
    if slope >= 0:
        return {"half_life_days": 30.0, "samples": len(points), "method": "default"}
    half_life = -1.0 / slope
    half_life = max(0.5, min(3650.0, half_life))
    return {"half_life_days": round(half_life, 2), "samples": len(points), "method": "regression"}


def misp_sighting_decay(sightings: Any, *, half_life_days: float | None = None,
                        reference: Any = None) -> list[dict[str, Any]]:
    """Aplica decaimento temporal a sightings MISP para reduzir confiança com a idade.

    ``sightings`` é uma lista de dicts com ``date_sighting`` (ou
    ``timestamp``) e ``confidence`` opcional (padrão 100). A meia-vida
    padrão é 30 dias. Devolve cada sighting com ``decayed_confidence``,
    ``age_days`` e ``expired``.
    """
    if not isinstance(sightings, list):
        raise ValidationError("sightings must be a list")
    if len(sightings) > _MAX_ITEMS:
        raise ValidationError(f"too many sightings: max {_MAX_ITEMS}")
    ref = None
    if reference is not None:
        if isinstance(reference, str):
            try:
                ref = datetime.fromisoformat(reference.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValidationError("reference must be ISO 8601") from exc
        elif isinstance(reference, datetime):
            ref = reference
        else:
            raise ValidationError("reference must be an ISO 8601 string or datetime")
    half_life = 30.0 if half_life_days is None else half_life_days
    result = []
    for sighting in sightings:
        if not isinstance(sighting, dict):
            raise ValidationError("sightings must be dicts")
        when = sighting.get("date_sighting") or sighting.get("timestamp") or sighting.get("date")
        if when is None:
            raise ValidationError("sighting must have 'date_sighting'")
        age = _age_days(when, ref)
        initial = _confidence(sighting.get("confidence", 100))
        decayed = decay_model_apply(initial, age, half_life_days=half_life)
        result.append({**sighting, "age_days": round(age, 2),
                       "decayed_confidence": decayed["confidence"],
                       "decay_factor": decayed["decay_factor"],
                       "expired": decayed["expired"]})
    return result


def misp_attribute_decay(attributes: Any, *, reference: Any = None) -> list[dict[str, Any]]:
    """Reduz a confiança de atributos MISP antigos segundo regras de expiração.

    ``attributes`` é uma lista de dicts com ``type``/``category``,
    ``timestamp`` (ou ``age_days``) e ``confidence`` opcional. A meia-vida
    segue o tipo do atributo (IP 7 dias, domínio 30, hash 180). Devolve
    cada atributo com ``decayed_confidence``, ``age_days``, ``half_life_days``
    e ``expired``.
    """
    if not isinstance(attributes, list):
        raise ValidationError("attributes must be a list")
    if len(attributes) > _MAX_ITEMS:
        raise ValidationError(f"too many attributes: max {_MAX_ITEMS}")
    ref = None
    if reference is not None:
        if isinstance(reference, str):
            try:
                ref = datetime.fromisoformat(reference.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValidationError("reference must be ISO 8601") from exc
        elif isinstance(reference, datetime):
            ref = reference
        else:
            raise ValidationError("reference must be an ISO 8601 string or datetime")
    result = []
    for attribute in attributes:
        if not isinstance(attribute, dict):
            raise ValidationError("attributes must be dicts")
        if "age_days" in attribute:
            age = attribute["age_days"]
            if isinstance(age, bool) or not isinstance(age, (int, float)) or age < 0:
                raise ValidationError("age_days must be a non-negative number")
            age = float(age)
        else:
            when = attribute.get("timestamp") or attribute.get("date")
            if when is None:
                raise ValidationError("attribute must have 'timestamp' or 'age_days'")
            age = _age_days(when, ref)
        half_life = _half_life_for(attribute.get("type") or attribute.get("category"))
        initial = _confidence(attribute.get("confidence", 100))
        decayed = decay_model_apply(initial, age, half_life_days=half_life)
        result.append({**attribute, "age_days": round(age, 2), "half_life_days": half_life,
                       "decayed_confidence": decayed["confidence"],
                       "decay_factor": decayed["decay_factor"],
                       "expired": decayed["expired"]})
    return result


def opencti_decay_rule_apply(indicators: Any, *, reference: Any = None,
                             half_life_days: float | None = None) -> list[dict[str, Any]]:
    """Aplica regras de decaimento OpenCTI a indicadores com base na idade e no tipo.

    ``indicators`` é uma lista de dicts com ``type``/``pattern_type``,
    ``valid_from`` (ou ``created``) e ``confidence`` opcional. A meia-vida
    segue o tipo do indicador, salvo ``half_life_days`` explícito. Devolve
    cada indicador com ``decayed_confidence``, ``age_days``, ``score`` e
    ``status`` (``active``/``decaying``/``expired``).
    """
    if not isinstance(indicators, list):
        raise ValidationError("indicators must be a list")
    if len(indicators) > _MAX_ITEMS:
        raise ValidationError(f"too many indicators: max {_MAX_ITEMS}")
    ref = None
    if reference is not None:
        if isinstance(reference, str):
            try:
                ref = datetime.fromisoformat(reference.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValidationError("reference must be ISO 8601") from exc
        elif isinstance(reference, datetime):
            ref = reference
        else:
            raise ValidationError("reference must be an ISO 8601 string or datetime")
    result = []
    for indicator in indicators:
        if not isinstance(indicator, dict):
            raise ValidationError("indicators must be dicts")
        when = indicator.get("valid_from") or indicator.get("created") or indicator.get("modified")
        if when is None:
            raise ValidationError("indicator must have 'valid_from' or 'created'")
        age = _age_days(when, ref)
        itype = str(indicator.get("pattern_type") or indicator.get("type") or "").lower()
        half_life = float(half_life_days) if half_life_days is not None else _half_life_for(itype)
        if half_life <= 0:
            raise ValidationError("half_life_days must be positive")
        initial = _confidence(indicator.get("confidence", 100))
        decayed = decay_model_apply(initial, age, half_life_days=half_life)
        conf = decayed["confidence"]
        status = "active" if conf >= 50 else "decaying" if conf >= 1 else "expired"
        result.append({**indicator, "age_days": round(age, 2), "half_life_days": half_life,
                       "decayed_confidence": conf, "score": conf, "status": status})
    return result
