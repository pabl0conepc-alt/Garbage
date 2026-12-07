"""Transferência de custódia entre responsáveis (lote J05, grupo J).

Uma transferência é criada como pendente, e só o destinatário pode
aceitá-la (com assinatura) ou recusá-la (com motivo). Cada passo
registra instante e responsáveis, formando a cadeia de custódia.

Limitação LGPD: a cadeia guarda apenas identificadores de operadores
e hashes de assinatura; nunca o conteúdo custodiado nem dados de
titulares.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "transfer_custody",
    "accept_custody_transfer",
    "reject_custody_transfer",
]


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _check_transfer(transfer: Any) -> dict:
    """Valida uma transferência."""
    if not isinstance(transfer, dict) or "id" not in transfer or "status" not in transfer:
        raise ValidationError("transfer inválido")
    return transfer


def transfer_custody(
    item_id: str,
    from_operator: str,
    to_operator: str,
    signature_hash: str = "",
) -> dict[str, Any]:
    """Transfere a custódia entre responsáveis, com assinatura."""
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValidationError("item_id não pode ser vazio")
    if not isinstance(from_operator, str) or not from_operator.strip():
        raise ValidationError("from_operator não pode ser vazio")
    if not isinstance(to_operator, str) or not to_operator.strip():
        raise ValidationError("to_operator não pode ser vazio")
    if from_operator.strip() == to_operator.strip():
        raise ValidationError("origem e destino não podem ser o mesmo operador")
    return {
        "id": str(uuid.uuid4()),
        "item_id": item_id.strip(),
        "from_operator": from_operator.strip(),
        "to_operator": to_operator.strip(),
        "signature_hash": signature_hash,
        "status": "pendente",
        "created_at": _iso_now(),
        "decided_at": None,
        "decision_by": None,
        "reason": None,
    }


def accept_custody_transfer(
    transfer: dict,
    operator: str,
    signature_hash: str = "",
) -> dict[str, Any]:
    """Confirma o recebimento de uma custódia transferida."""
    _check_transfer(transfer)
    if transfer["status"] != "pendente":
        raise ValidationError(f"transferência já decidida: {transfer['status']}")
    if not isinstance(operator, str) or operator.strip() != transfer["to_operator"]:
        raise ValidationError("só o destinatário pode aceitar a transferência")
    transfer["status"] = "aceita"
    transfer["decided_at"] = _iso_now()
    transfer["decision_by"] = operator.strip()
    if signature_hash:
        transfer["signature_hash"] = signature_hash
    return dict(transfer)


def reject_custody_transfer(
    transfer: dict,
    operator: str,
    reason: str,
) -> dict[str, Any]:
    """Recusa uma transferência de custódia com motivo."""
    _check_transfer(transfer)
    if transfer["status"] != "pendente":
        raise ValidationError(f"transferência já decidida: {transfer['status']}")
    if not isinstance(operator, str) or operator.strip() != transfer["to_operator"]:
        raise ValidationError("só o destinatário pode recusar a transferência")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason não pode ser vazio")
    transfer["status"] = "recusada"
    transfer["decided_at"] = _iso_now()
    transfer["decision_by"] = operator.strip()
    transfer["reason"] = reason.strip()
    return dict(transfer)
