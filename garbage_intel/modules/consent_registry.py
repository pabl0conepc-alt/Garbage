"""Registro de consentimento do titular (LGPD, art. 8º).

Registra consentimentos com escopo, data e meio; revogação com
bloqueio de uso; consulta de validade por finalidade; lembrete de
renovação; evidência com hash e carimbo de tempo; e histórico por
titular.

Limitação LGPD: o registro guarda identificadores internos do titular
e o hash da evidência — nunca o conteúdo sensível da evidência em si.
O operador deve garantir base legal para cada registro.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "record_consent",
    "withdraw_consent",
    "check_consent_status",
    "renew_consent_reminder",
    "log_consent_evidence",
    "list_consent_history",
]

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _now() -> datetime:
    """Devolve o instante atual em UTC."""
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return _now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_date(value: str, field: str) -> datetime:
    """Converte data ISO (YYYY-MM-DD) ou datetime ISO em datetime UTC."""
    if not isinstance(value, str):
        raise ValidationError(f"{field} deve ser texto ISO", field=field)
    try:
        if _ISO_DATE_RE.match(value):
            return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValidationError(f"{field} inválido; use ISO 8601", field=field) from exc


def record_consent(
    subject_identifier: str,
    purpose: str,
    *,
    scope: list[str] | None = None,
    method: str = "formulario",
    granted_at: str | None = None,
    expires_at: str | None = None,
    store: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Registra o consentimento do titular com escopo, data e meio.

    ``purpose`` é a finalidade (ex.: ``"newsletter"``) e ``scope`` as
    categorias de dados cobertas. Sem ``expires_at``, o consentimento
    vale por 12 meses. O registro nasce ``ativo``.
    """
    if not isinstance(subject_identifier, str) or not subject_identifier.strip():
        raise ValidationError("subject_identifier é obrigatório", field="subject_identifier")
    if not isinstance(purpose, str) or not purpose.strip():
        raise ValidationError("purpose é obrigatório", field="purpose")
    granted = _parse_date(granted_at, "granted_at") if granted_at else _now()
    if expires_at:
        expires = _parse_date(expires_at, "expires_at")
        if expires <= granted:
            raise ValidationError("expires_at deve ser posterior a granted_at", field="expires_at")
    else:
        expires = granted + timedelta(days=365)
    record = {
        "id": f"cons-{uuid.uuid4().hex[:12]}",
        "subject_identifier": subject_identifier.strip(),
        "purpose": purpose.strip(),
        "scope": list(scope or []),
        "method": method,
        "status": "ativo",
        "granted_at": granted.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "evidence": [],
        "history": [{"status": "ativo", "at": _now_iso(), "note": "consentimento registrado"}],
    }
    if store is not None:
        store.setdefault("consents", []).append(record)
    return record


def withdraw_consent(
    consent: dict[str, Any], *, reason: str = "", blocked: bool = True
) -> dict[str, Any]:
    """Registra a revogação do consentimento e dispara o bloqueio de uso.

    O consentimento passa a ``revogado``; ``blocked=True`` (padrão)
    sinaliza que o tratamento com base nele deve cessar. A revogação
    não apaga o histórico (LGPD art. 8º, §5º).
    """
    if not isinstance(consent, dict) or not consent.get("id"):
        raise ValidationError("consent inválido", field="consent")
    if consent.get("status") == "revogado":
        raise ValidationError("consentimento já revogado")
    consent["status"] = "revogado"
    consent["withdrawn_at"] = _now_iso()
    consent["withdraw_reason"] = reason
    consent["use_blocked"] = blocked
    consent.setdefault("history", []).append(
        {"status": "revogado", "at": consent["withdrawn_at"], "note": reason or "revogação"}
    )
    return consent


def check_consent_status(
    consents: list[dict[str, Any]],
    subject_identifier: str,
    purpose: str,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Consulta se há consentimento válido para uma finalidade.

    Válido = status ``ativo``, finalidade igual e dentro do prazo de
    validade. Devolve também o consentimento mais recente encontrado.
    """
    if not isinstance(consents, list):
        raise ValidationError("consents deve ser uma lista", field="consents")
    moment = _parse_date(now, "now") if now else _now()
    candidates = [
        c for c in consents
        if isinstance(c, dict)
        and c.get("subject_identifier") == subject_identifier
        and c.get("purpose") == purpose
    ]
    if not candidates:
        return {"valid": False, "reason": "sem consentimento registrado", "consent": None}
    latest = max(candidates, key=lambda c: str(c.get("granted_at", "")))
    if latest.get("status") == "revogado":
        return {"valid": False, "reason": "consentimento revogado", "consent": latest}
    expires = _parse_date(str(latest.get("expires_at")), "expires_at")
    if moment > expires:
        return {"valid": False, "reason": "consentimento expirado", "consent": latest}
    return {"valid": True, "reason": "consentimento válido", "consent": latest}


def renew_consent_reminder(
    consent: dict[str, Any], *, days_before: int = 30
) -> dict[str, Any]:
    """Agenda o lembrete de renovação de um consentimento por expirar.

    O lembrete é agendado para ``days_before`` dias antes do vencimento;
    se o vencimento já estiver dentro desse prazo, o lembrete é para
    imediato. Consentimentos revogados não geram lembrete.
    """
    if not isinstance(consent, dict) or not consent.get("expires_at"):
        raise ValidationError("consent sem expires_at", field="consent")
    if not isinstance(days_before, int) or days_before < 0:
        raise ValidationError("days_before deve ser >= 0", field="days_before")
    if consent.get("status") == "revogado":
        raise ValidationError("consentimento revogado não precisa de renovação")
    expires = _parse_date(str(consent["expires_at"]), "expires_at")
    remind_at = expires - timedelta(days=days_before)
    now = _now()
    if remind_at <= now:
        remind_at = now
    reminder = {
        "consent_id": consent.get("id"),
        "subject_identifier": consent.get("subject_identifier"),
        "purpose": consent.get("purpose"),
        "expires_at": consent.get("expires_at"),
        "remind_at": remind_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days_before": days_before,
        "scheduled_at": _now_iso(),
    }
    consent.setdefault("reminders", []).append(reminder)
    return reminder


def log_consent_evidence(
    consent: dict[str, Any], evidence: str, *, source: str = "sistema"
) -> dict[str, Any]:
    """Guarda a evidência do consentimento com hash e carimbo de tempo.

    Guarda apenas o SHA-256 do conteúdo da evidência (e metadados),
    nunca o conteúdo em si, conforme LGPD art. 8º, §3º.
    """
    if not isinstance(consent, dict) or not consent.get("id"):
        raise ValidationError("consent inválido", field="consent")
    if not isinstance(evidence, str) or not evidence:
        raise ValidationError("evidence é obrigatória", field="evidence")
    entry = {
        "sha256": hashlib.sha256(evidence.encode("utf-8")).hexdigest(),
        "source": source,
        "logged_at": _now_iso(),
        "length": len(evidence),
    }
    consent.setdefault("evidence", []).append(entry)
    return entry


def list_consent_history(
    consents: list[dict[str, Any]], subject_identifier: str
) -> list[dict[str, Any]]:
    """Lista o histórico de consentimentos de um titular.

    Devolve os registros do titular ordenados do mais recente ao mais
    antigo, com resumo de status e validade.
    """
    if not isinstance(consents, list):
        raise ValidationError("consents deve ser uma lista", field="consents")
    mine = [
        c for c in consents
        if isinstance(c, dict) and c.get("subject_identifier") == subject_identifier
    ]
    mine.sort(key=lambda c: str(c.get("granted_at", "")), reverse=True)
    return [
        {
            "id": c.get("id"),
            "purpose": c.get("purpose"),
            "status": c.get("status"),
            "granted_at": c.get("granted_at"),
            "expires_at": c.get("expires_at"),
            "method": c.get("method"),
            "scope": c.get("scope"),
        }
        for c in mine
    ]
