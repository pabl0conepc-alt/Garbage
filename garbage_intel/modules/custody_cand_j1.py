"""Custódia física de evidências: lacres, armazenamento, descarte e preservação (grupo J, lote J03).

Registros em memória, offline, só biblioteca padrão. Lacres numerados
com hash de integridade, armazenamento offline com localização física,
agendamento e execução de descarte seguro com certificado, e ordens de
preservação legal (legal hold).

As evidências aqui são registros descritos pelo operador (id, hash,
localização); este módulo não acessa arquivos nem move dado algum — só
registra o que o operador declara. O descarte registrado aqui é
administrativo: a destruição física cabe ao operador.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "seal_evidence_container",
    "verify_evidence_seal",
    "break_evidence_seal",
    "store_evidence_offline",
    "retrieve_evidence_from_storage",
    "schedule_evidence_disposal",
    "dispose_evidence_securely",
    "create_legal_hold_order",
    "list_items_under_legal_hold",
]

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

DISPOSAL_METHODS = ("shred", "degauss", "incinerate", "wipe", "return_to_owner")
STORAGE_CONDITIONS = ("room_temperature", "cold", "dry", "secure_vault", "evidence_room")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _timestamp(value: Any, field: str = "timestamp") -> str:
    """Normaliza carimbo ISO 8601; sem valor, usa o instante atual (UTC)."""
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be an ISO 8601 string")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field} must be ISO 8601") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()


def _canonical_hash(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _new_id() -> str:
    return uuid.uuid4().hex


def seal_evidence_container(
    container_id: Any,
    *,
    sealed_by: Any,
    seal_number: Any = None,
    contents: Any = None,
) -> dict[str, Any]:
    """Sela contêiner de evidência com lacre numerado.

    Sem ``seal_number``, um número é gerado (``SEAL-`` + 8 hex). O selo
    carrega ``seal_hash``: SHA-256 do conteúdo canônico (contêiner,
    número, responsável e lista de itens), usado depois para verificar
    integridade. Devolve o selo com status ``sealed``.
    """
    container_id = _text(container_id, "container_id")
    sealed_by = _text(sealed_by, "sealed_by")
    if seal_number is None:
        seal_number = "SEAL-" + uuid.uuid4().hex[:8].upper()
    else:
        seal_number = _text(seal_number, "seal_number")
    items: list[str] = []
    if contents is not None:
        if isinstance(contents, (str, bytes, Mapping)) or not isinstance(contents, Iterable):
            raise ValidationError("contents must be a sequence of strings")
        items = [_text(item, "content item") for item in contents]
    seal = {
        "seal_id": _new_id(),
        "container_id": container_id,
        "seal_number": seal_number,
        "sealed_by": sealed_by,
        "contents": items,
        "status": "sealed",
        "sealed_at": datetime.now(timezone.utc).isoformat(),
        "broken_by": None,
        "break_reason": None,
        "broken_at": None,
    }
    seal["seal_hash"] = _canonical_hash({key: seal[key] for key in
                                         ("container_id", "seal_number", "sealed_by", "contents", "sealed_at")})
    return seal


def verify_evidence_seal(seal: Any) -> dict[str, Any]:
    """Verifica integridade do lacre de evidência.

    Recalcula o hash do selo e confere o status. Devolve ``{valid,
    reasons}``: válido só quando o hash confere e o status é
    ``sealed``. Um selo rompido ou adulterado devolve ``valid: False``
    com os motivos listados, sem levantar exceção.
    """
    if not isinstance(seal, Mapping):
        raise ValidationError("seal must be a mapping created by seal_evidence_container")
    reasons: list[str] = []
    expected = _canonical_hash({key: seal.get(key) for key in
                                ("container_id", "seal_number", "sealed_by", "contents", "sealed_at")})
    if seal.get("seal_hash") != expected:
        reasons.append("seal_hash mismatch")
    if seal.get("status") != "sealed":
        reasons.append(f"seal status is {seal.get('status')!r}, expected 'sealed'")
    for field in ("container_id", "seal_number", "sealed_by"):
        if not isinstance(seal.get(field), str) or not seal[field].strip():
            reasons.append(f"missing {field}")
    return {"valid": not reasons, "reasons": reasons,
            "seal_number": seal.get("seal_number"), "status": seal.get("status")}


def break_evidence_seal(seal: Any, *, broken_by: Any, reason: Any) -> dict[str, Any]:
    """Registra rompimento de lacre com motivo e responsável.

    Só selos com status ``sealed`` podem ser rompidos; o motivo é
    obrigatório. O hash original é preservado para auditoria e o status
    vira ``broken``. Devolve o selo atualizado.
    """
    if not isinstance(seal, Mapping) or "status" not in seal:
        raise ValidationError("seal must be a mapping created by seal_evidence_container")
    if seal["status"] != "sealed":
        raise ValidationError(f"only sealed seals can be broken (status is {seal['status']})")
    broken_by = _text(broken_by, "broken_by")
    reason = _text(reason, "reason")
    seal["status"] = "broken"
    seal["broken_by"] = broken_by
    seal["break_reason"] = reason
    seal["broken_at"] = datetime.now(timezone.utc).isoformat()
    return seal  # type: ignore[return-value]


def store_evidence_offline(
    evidence_id: Any,
    *,
    location: Any,
    stored_by: Any,
    conditions: Any = None,
) -> dict[str, Any]:
    """Registra armazenamento offline com localização física.

    Guarda onde a evidência física está (sala, prateleira, cofre) e em
    que condições. Devolve o registro de armazenamento com status
    ``stored``. Não move arquivo nenhum: é registro administrativo.
    """
    evidence_id = _text(evidence_id, "evidence_id")
    location = _text(location, "location")
    stored_by = _text(stored_by, "stored_by")
    if conditions is not None:
        conditions = _text(conditions, "conditions")
        if conditions not in STORAGE_CONDITIONS:
            raise ValidationError(f"unknown storage condition: {conditions}")
    return {
        "storage_id": _new_id(),
        "evidence_id": evidence_id,
        "location": location,
        "stored_by": stored_by,
        "conditions": conditions,
        "status": "stored",
        "stored_at": datetime.now(timezone.utc).isoformat(),
        "retrieved_by": None,
        "retrieved_at": None,
        "retrieval_purpose": None,
    }


def retrieve_evidence_from_storage(
    record: Any,
    *,
    retrieved_by: Any,
    purpose: Any,
) -> dict[str, Any]:
    """Registra retirada de evidência do armazenamento.

    Só registros com status ``stored`` podem ser retirados; o motivo
    (``purpose``) é obrigatório e fica na trilha. Devolve o registro
    com status ``retrieved``.
    """
    if not isinstance(record, Mapping) or "status" not in record:
        raise ValidationError("record must be a mapping created by store_evidence_offline")
    if record["status"] != "stored":
        raise ValidationError(f"only stored evidence can be retrieved (status is {record['status']})")
    retrieved_by = _text(retrieved_by, "retrieved_by")
    purpose = _text(purpose, "purpose")
    record["status"] = "retrieved"
    record["retrieved_by"] = retrieved_by
    record["retrieved_at"] = datetime.now(timezone.utc).isoformat()
    record["retrieval_purpose"] = purpose
    return record  # type: ignore[return-value]


def schedule_evidence_disposal(
    evidence_id: Any,
    *,
    method: Any,
    due_date: Any,
    scheduled_by: Any,
) -> dict[str, Any]:
    """Agenda descarte de evidência com prazo e método.

    ``method`` precisa ser um dos métodos conhecidos (shred, degauss,
    incinerate, wipe, return_to_owner) e ``due_date`` uma data ISO 8601
    futura. Devolve o agendamento com status ``scheduled``.
    """
    evidence_id = _text(evidence_id, "evidence_id")
    method = _text(method, "method")
    if method not in DISPOSAL_METHODS:
        raise ValidationError(f"unknown disposal method: {method}")
    scheduled_by = _text(scheduled_by, "scheduled_by")
    due = _timestamp(due_date, "due_date")
    if datetime.fromisoformat(due) <= datetime.now(timezone.utc):
        raise ValidationError("due_date must be in the future")
    return {
        "disposal_id": _new_id(),
        "evidence_id": evidence_id,
        "method": method,
        "due_date": due,
        "scheduled_by": scheduled_by,
        "status": "scheduled",
        "scheduled_at": datetime.now(timezone.utc).isoformat(),
        "disposed_by": None,
        "disposed_at": None,
        "certificate_id": None,
    }


def dispose_evidence_securely(
    schedule: Any,
    *,
    disposed_by: Any,
    certificate_id: Any = None,
) -> dict[str, Any]:
    """Executa descarte seguro com certificado de destruição.

    Só agendamentos com status ``scheduled`` podem ser executados.
    Devolve o certificado ``{certificate_id, evidence_id, method,
    disposed_by, disposed_at, destruction_hash}`` e marca o
    agendamento como ``disposed``. A destruição física cabe ao
    operador; aqui fica só o registro com hash de integridade.
    """
    if not isinstance(schedule, Mapping) or "status" not in schedule:
        raise ValidationError("schedule must be a mapping created by schedule_evidence_disposal")
    if schedule["status"] != "scheduled":
        raise ValidationError(f"only scheduled disposals can be executed (status is {schedule['status']})")
    disposed_by = _text(disposed_by, "disposed_by")
    if certificate_id is None:
        certificate_id = "CERT-" + uuid.uuid4().hex[:8].upper()
    else:
        certificate_id = _text(certificate_id, "certificate_id")
    schedule["status"] = "disposed"
    schedule["disposed_by"] = disposed_by
    schedule["disposed_at"] = datetime.now(timezone.utc).isoformat()
    schedule["certificate_id"] = certificate_id
    certificate = {
        "certificate_id": certificate_id,
        "evidence_id": schedule["evidence_id"],
        "method": schedule["method"],
        "disposed_by": disposed_by,
        "disposed_at": schedule["disposed_at"],
        "scheduled_by": schedule["scheduled_by"],
    }
    certificate["destruction_hash"] = _canonical_hash(certificate)
    return certificate


def create_legal_hold_order(
    case_id: Any,
    *,
    evidence_ids: Any,
    ordered_by: Any,
    reason: Any,
    expires_at: Any = None,
) -> dict[str, Any]:
    """Cria ordem de preservação legal sobre evidências.

    A ordem impede descarte dos itens listados enquanto ativa. Sem
    ``expires_at``, a ordem não tem prazo definido. Devolve a ordem com
    status ``active`` e a lista de itens preservados.
    """
    case_id = _text(case_id, "case_id")
    ordered_by = _text(ordered_by, "ordered_by")
    reason = _text(reason, "reason")
    if isinstance(evidence_ids, (str, bytes, Mapping)) or not isinstance(evidence_ids, Iterable):
        raise ValidationError("evidence_ids must be a sequence of strings")
    ids = [_text(item, "evidence id") for item in evidence_ids]
    if not ids:
        raise ValidationError("evidence_ids must not be empty")
    if len(set(ids)) != len(ids):
        raise ValidationError("evidence_ids has duplicate entries")
    expires = _timestamp(expires_at, "expires_at") if expires_at is not None else None
    return {
        "hold_id": _new_id(),
        "case_id": case_id,
        "evidence_ids": ids,
        "ordered_by": ordered_by,
        "reason": reason,
        "status": "active",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": expires,
    }


def list_items_under_legal_hold(
    holds: Any,
    *,
    case_id: Any = None,
    active_only: bool = True,
) -> dict[str, Any]:
    """Lista itens sob preservação legal.

    Recebe a lista de ordens e devolve os ids de evidência cobertos,
    opcionalmente filtrados por caso e só com ordens ativas (ordens
    expiradas — ``expires_at`` no passado — contam como inativas).
    """
    if isinstance(holds, (str, bytes, Mapping)) or not isinstance(holds, Iterable):
        raise ValidationError("holds must be a sequence of mappings")
    if case_id is not None:
        case_id = _text(case_id, "case_id")
    now = datetime.now(timezone.utc)
    items: set[str] = set()
    considered = 0
    for hold in holds:
        if not isinstance(hold, Mapping):
            raise ValidationError("each hold must be a mapping")
        if case_id is not None and hold.get("case_id") != case_id:
            continue
        active = hold.get("status") == "active"
        if active and hold.get("expires_at"):
            try:
                active = datetime.fromisoformat(str(hold["expires_at"]).replace("Z", "+00:00")) > now
            except ValueError:
                active = False
        if active_only and not active:
            continue
        considered += 1
        ids = hold.get("evidence_ids")
        if isinstance(ids, Iterable) and not isinstance(ids, (str, bytes)):
            items.update(str(item) for item in ids)
    return {
        "case_id": case_id,
        "active_only": active_only,
        "hold_count": considered,
        "item_count": len(items),
        "evidence_ids": sorted(items),
    }
