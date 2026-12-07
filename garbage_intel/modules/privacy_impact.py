"""Relatório de Impacto à Proteção de Dados — RIPD/DPIA (lote J05, grupo J).

Apoio à LGPD art. 38: criação do RIPD, pontuação de risco por volume,
sensibilidade e exposição, recomendação de controles de mitigação e
revisão periódica ou quando o tratamento muda.

Limitação LGPD: o RIPD aqui registra riscos, medidas e decisões em
metadados; não armazena dados pessoais dos titulares. A decisão final
e a comunicação à ANPD cabem ao encarregado/DPO.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_privacy_impact_assessment",
    "score_privacy_risk",
    "recommend_privacy_controls",
    "review_privacy_impact",
]

_RISK_TYPES = {"volume", "sensibilidade", "exposicao", "retencao", "compartilhamento", "acesso_indevido"}

_CONTROLS: dict[str, list[str]] = {
    "volume": ["minimização de dados (art. 6º, III)", "anonimização ou pseudonimização"],
    "sensibilidade": ["consentimento específico ou base legal do art. 11", "criptografia em repouso e em trânsito", "acesso restrito por perfil"],
    "exposicao": ["controle de acesso e autenticação forte", "registro de acessos (logs)", "mascaramento em telas e relatórios"],
    "retencao": ["política de retenção e eliminação (arts. 15 e 16)", "expurgo automático de dados vencidos"],
    "compartilhamento": ["contrato com o operador/terceiro", "registro de compartilhamentos", "avaliação do destinatário"],
    "acesso_indevido": ["trilha de auditoria", "alertas de acesso anômalo", "revisão periódica de permissões"],
}


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def create_privacy_impact_assessment(
    title: str,
    purpose: str,
    data_categories: list[str],
    risks: list[dict[str, Any]] | None = None,
    controller: str = "",
) -> dict[str, Any]:
    """Cria um RIPD/DPIA com riscos, medidas e decisão."""
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title não pode ser vazio")
    if not isinstance(purpose, str) or not purpose.strip():
        raise ValidationError("purpose não pode ser vazio")
    if not isinstance(data_categories, list) or not data_categories or any(not isinstance(c, str) or not c.strip() for c in data_categories):
        raise ValidationError("data_categories precisa ser uma lista não vazia")
    validated_risks: list[dict[str, Any]] = []
    for index, risk in enumerate(risks or []):
        if not isinstance(risk, dict) or "type" not in risk or "description" not in risk:
            raise ValidationError(f"risco {index} inválido")
        if risk["type"] not in _RISK_TYPES:
            raise ValidationError(f"tipo de risco inválido: {risk['type']}")
        validated_risks.append({"type": risk["type"], "description": risk["description"], "mitigations": list(risk.get("mitigations") or [])})
    return {
        "id": str(uuid.uuid4()),
        "title": title.strip(),
        "purpose": purpose.strip(),
        "controller": controller,
        "data_categories": sorted(set(data_categories)),
        "risks": validated_risks,
        "decision": "pendente",
        "version": 1,
        "created_at": _iso_now(),
        "reviewed_at": None,
    }


def score_privacy_risk(
    volume: int,
    sensitivity: int,
    exposure: int,
) -> dict[str, Any]:
    """Pontua o risco de tratamento por volume, sensibilidade e exposição.

    Cada fator vai de 0 a 10; pesos: sensibilidade 50%, exposição 30%,
    volume 20%. Devolve score 0–100 e nível.
    """
    factors = {"volume": volume, "sensitivity": sensitivity, "exposure": exposure}
    for name, value in factors.items():
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10:
            raise ValidationError(f"{name} precisa ser um inteiro entre 0 e 10")
    score = round(10 * (0.2 * volume + 0.5 * sensitivity + 0.3 * exposure), 2)
    level = "critico" if score >= 70 else "alto" if score >= 45 else "medio" if score >= 20 else "baixo"
    return {"score": score, "level": level, "factors": factors}


def recommend_privacy_controls(risks: list[dict[str, Any]] | list[str]) -> dict[str, Any]:
    """Recomenda controles de mitigação para os riscos do RIPD.

    Aceita riscos como dicts com ``type`` ou strings com o tipo.
    """
    if not isinstance(risks, list):
        raise ValidationError("risks precisa ser uma lista")
    types: list[str] = []
    for risk in risks:
        kind = risk.get("type") if isinstance(risk, dict) else risk
        if kind not in _RISK_TYPES:
            raise ValidationError(f"tipo de risco inválido: {kind}")
        types.append(kind)
    recommendations: dict[str, list[str]] = {}
    for kind in sorted(set(types)):
        recommendations[kind] = list(_CONTROLS[kind])
    return {"recommendations": recommendations, "risk_types": sorted(set(types))}


def review_privacy_impact(
    ripd: dict,
    changes: list[str] | None = None,
    decision: str = "aprovado",
) -> dict[str, Any]:
    """Revisa o RIPD periodicamente ou quando o tratamento muda."""
    if not isinstance(ripd, dict) or "id" not in ripd:
        raise ValidationError("ripd inválido")
    if decision not in {"aprovado", "aprovado_com_ressalvas", "reprovado", "pendente"}:
        raise ValidationError(f"decision inválida: {decision}")
    if changes is not None and (not isinstance(changes, list) or any(not isinstance(c, str) for c in changes)):
        raise ValidationError("changes precisa ser uma lista de strings")
    out = dict(ripd)
    out["version"] = int(ripd.get("version", 1)) + 1
    out["decision"] = decision
    out["reviewed_at"] = _iso_now()
    out["review_changes"] = list(changes or [])
    out["review_history"] = list(ripd.get("review_history") or []) + [{
        "version": out["version"],
        "decision": decision,
        "changes": list(changes or []),
        "at": out["reviewed_at"],
    }]
    return out
