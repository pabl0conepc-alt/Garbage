"""Registro de incidentes de segurança com dados pessoais (lote J05, grupo J).

Apoio ao cumprimento da LGPD art. 48: registro do incidente,
classificação de severidade, rascunho de comunicação à ANPD e aos
titulares, e monitoramento do prazo de comunicação.

Limitação LGPD: este módulo registra metadados do incidente (categorias
de dados afetados, volumes, medidas adotadas) e NÃO armazena os dados
pessoais afetados em si. O prazo de comunicação é uma meta interna
configurável (a lei não fixa prazo em horas); a decisão final de
comunicar é do encarregado/DPO.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "register_data_breach",
    "assess_breach_severity",
    "draft_breach_notification",
    "track_breach_notification_deadline",
]

_CATEGORIES = {"identificacao", "contato", "financeiro", "saude", "biometria", "localizacao", "credencial", "outro"}
_SENSITIVE = {"saude", "biometria"}
_TYPES = {"acesso_nao_autorizado", "vazamento", "perda", "alteracao", "indisponibilidade", "outro"}


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: str, field: str) -> datetime:
    """Converte ISO 8601 em datetime ciente de fuso."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field} inválido: {value}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def register_data_breach(
    title: str,
    incident_type: str,
    categories: list[str],
    affected_count: int,
    detected_at: str | None = None,
    description: str = "",
    measures: list[str] | None = None,
) -> dict[str, Any]:
    """Registra um incidente de segurança com dados pessoais afetados."""
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title não pode ser vazio")
    if incident_type not in _TYPES:
        raise ValidationError(f"incident_type inválido: {incident_type}")
    if not isinstance(categories, list) or not categories or any(c not in _CATEGORIES for c in categories):
        raise ValidationError(f"categories inválidas: {categories}")
    if isinstance(affected_count, bool) or not isinstance(affected_count, int) or affected_count < 0:
        raise ValidationError("affected_count precisa ser um inteiro >= 0")
    detected = _parse_iso(detected_at, "detected_at") if detected_at else datetime.now(timezone.utc)
    return {
        "id": str(uuid.uuid4()),
        "title": title.strip(),
        "incident_type": incident_type,
        "categories": sorted(set(categories)),
        "affected_count": affected_count,
        "detected_at": detected.isoformat(),
        "description": description,
        "measures": list(measures or []),
        "status": "registrado",
        "registered_at": _iso_now(),
    }


def assess_breach_severity(breach: dict) -> dict[str, Any]:
    """Classifica a severidade do incidente e o risco aos titulares.

    Pontua volume de titulares, presença de dado sensível, categorias
    financeiras/credenciais e tipo do incidente.
    """
    if not isinstance(breach, dict) or "affected_count" not in breach:
        raise ValidationError("breach inválido")
    score = 0
    reasons: list[str] = []
    count = breach["affected_count"]
    if count >= 10000:
        score += 40
        reasons.append("volume muito alto de titulares")
    elif count >= 1000:
        score += 25
        reasons.append("volume alto de titulares")
    elif count >= 100:
        score += 10
        reasons.append("volume moderado de titulares")
    categories = set(breach.get("categories") or [])
    if categories & _SENSITIVE:
        score += 30
        reasons.append("dados sensíveis envolvidos (art. 11)")
    if "financeiro" in categories:
        score += 15
        reasons.append("dados financeiros envolvidos")
    if "credencial" in categories:
        score += 15
        reasons.append("credenciais envolvidas")
    if breach.get("incident_type") in {"vazamento", "acesso_nao_autorizado"}:
        score += 10
        reasons.append("exposição efetiva dos dados")
    score = min(score, 100)
    level = "critica" if score >= 70 else "alta" if score >= 45 else "media" if score >= 20 else "baixa"
    return {"breach_id": breach.get("id"), "score": score, "severity": level, "reasons": reasons}


def draft_breach_notification(
    breach: dict,
    audience: str,
    organization: str = "Controlador",
) -> dict[str, Any]:
    """Redige o comunicado à ANPD e aos titulares afetados.

    Gera um rascunho estruturado (nunca enviado por este módulo); o
    texto final precisa de revisão do encarregado antes de qualquer
    envio.
    """
    if not isinstance(breach, dict) or "title" not in breach:
        raise ValidationError("breach inválido")
    if audience not in {"anpd", "titulares"}:
        raise ValidationError("audience precisa ser 'anpd' ou 'titulares'")
    severity = assess_breach_severity(breach)
    categories = ", ".join(breach.get("categories") or [])
    body = (
        f"Comunicado de incidente de segurança — {breach['title']}.\n"
        f"Organização: {organization}.\n"
        f"Tipo: {breach.get('incident_type')}. "
        f"Categorias de dados afetados: {categories}. "
        f"Titulares afetados (estimativa): {breach.get('affected_count')}.\n"
        f"Detectado em: {breach.get('detected_at')}.\n"
        f"Severidade avaliada: {severity['severity']} (score {severity['score']}).\n"
        f"Medidas adotadas: {', '.join(breach.get('measures') or ['a definir'])}.\n"
    )
    if audience == "anpd":
        body += "Destinatário: Agência Nacional de Proteção de Dados (ANPD), nos termos do art. 48 da LGPD.\n"
    else:
        body += "Destinatário: titulares dos dados afetados, nos termos do art. 48, §1º, da LGPD.\n"
    body += "RASCUNHO — revisar com o encarregado antes de enviar."
    return {
        "breach_id": breach.get("id"),
        "audience": audience,
        "subject": f"Comunicado de incidente — {breach['title']}",
        "body": body,
        "drafted_at": _iso_now(),
    }


def track_breach_notification_deadline(
    breach: dict,
    deadline_hours: int = 72,
    now: datetime | str | None = None,
) -> dict[str, Any]:
    """Monitora o prazo de comunicação do incidente.

    O prazo é contado a partir de ``detected_at``; ``deadline_hours``
    é uma meta interna configurável (a LGPD não fixa prazo em horas).
    """
    if not isinstance(breach, dict) or "detected_at" not in breach:
        raise ValidationError("breach inválido")
    if isinstance(deadline_hours, bool) or not isinstance(deadline_hours, int) or deadline_hours < 1:
        raise ValidationError("deadline_hours precisa ser um inteiro >= 1")
    detected = _parse_iso(breach["detected_at"], "detected_at")
    deadline = detected + timedelta(hours=deadline_hours)
    if now is None:
        ref = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        ref = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    else:
        ref = _parse_iso(now, "now")
    remaining = deadline - ref
    overdue = remaining.total_seconds() < 0
    return {
        "breach_id": breach.get("id"),
        "detected_at": detected.isoformat(),
        "deadline": deadline.isoformat(),
        "deadline_hours": deadline_hours,
        "status": "atrasado" if overdue else "no_prazo",
        "remaining_hours": round(remaining.total_seconds() / 3600, 2),
        "checked_at": ref.isoformat(),
    }
