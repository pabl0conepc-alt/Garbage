"""Pedidos do titular de dados — DSAR (LGPD, arts. 18 e 19).

Gerencia o ciclo de vida de um pedido do titular: abertura, triagem,
atendimento (acesso, portabilidade, eliminação, retificação), controle
de prazo legal (15 dias) e verificação de identidade do solicitante.

Limitação LGPD: este módulo só organiza pedidos e pacotes de dados
fornecidos pelo operador; o operador deve ter base legal e verificar a
identidade do titular antes de entregar qualquer dado pessoal. Nenhuma
função coleta dados de terceiros nem devolve segredos (senhas, tokens):
valores sensíveis são mascarados nos pacotes de entrega.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "open_data_subject_request",
    "triage_data_subject_request",
    "fulfill_access_request",
    "fulfill_portability_request",
    "fulfill_erasure_request",
    "fulfill_rectification_request",
    "track_dsar_deadline",
    "verify_requester_identity",
]

REQUEST_TYPES = frozenset(
    {"acesso", "correcao", "eliminacao", "portabilidade", "oposicao", "anonimizacao"}
)

# Prazos legais de resposta em dias (LGPD art. 19: 15 dias).
LEGAL_DEADLINE_DAYS = 15

# Chaves que nunca saem em claro num pacote de entrega.
_SENSITIVE_KEYS = ("senha", "password", "token", "secret", "psk", "chave", "api_key")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str, field: str = "timestamp") -> datetime:
    """Converte ISO 8601 em datetime ou levanta ValidationError."""
    if not isinstance(value, str) or not _ISO_RE.match(value):
        raise ValidationError("timestamp inválido; use ISO 8601 UTC", field=field)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("timestamp inválido; use ISO 8601 UTC", field=field) from exc


def _mask_value(key: str, value: Any) -> Any:
    """Mascara valores de chaves sensíveis, mantendo só a presença."""
    lowered = key.lower()
    if any(token in lowered for token in _SENSITIVE_KEYS):
        return "***presente***" if value not in (None, "") else None
    return value


def open_data_subject_request(
    subject_identifier: str,
    request_type: str,
    *,
    channel: str = "email",
    description: str = "",
    received_at: str | None = None,
    contact: str | None = None,
) -> dict[str, Any]:
    """Abre um pedido do titular (acesso, correção, eliminação, portabilidade).

    ``subject_identifier`` é um identificador interno do titular (não
    armazene documento ou dado sensível aqui). O pedido nasce com
    status ``aberto`` e prazo legal de 15 dias a partir do recebimento.
    """
    if not isinstance(subject_identifier, str) or not subject_identifier.strip():
        raise ValidationError("subject_identifier é obrigatório", field="subject_identifier")
    if request_type not in REQUEST_TYPES:
        raise ValidationError(f"tipo de pedido inválido: {request_type!r}", field="request_type")
    if contact is not None and not _EMAIL_RE.match(contact):
        raise ValidationError("contact deve ser um e-mail válido", field="contact")
    received_at = received_at or _now_iso()
    received = _parse_iso(received_at, "received_at")
    deadline = received + timedelta(days=LEGAL_DEADLINE_DAYS)
    return {
        "id": f"dsar-{uuid.uuid4().hex[:12]}",
        "subject_identifier": subject_identifier.strip(),
        "type": request_type,
        "channel": channel,
        "description": description,
        "contact": contact,
        "status": "aberto",
        "received_at": received_at,
        "deadline": deadline.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "identity_verified": False,
        "history": [{"status": "aberto", "at": received_at, "note": "pedido aberto"}],
    }


def triage_data_subject_request(
    request: dict[str, Any], *, scope: list[str] | None = None
) -> dict[str, Any]:
    """Classifica o pedido do titular por tipo, prazo e escopo.

    Atribui prioridade (eliminação e acesso são altas), estima o esforço
    pelo escopo declarado e registra a triagem no histórico do pedido.
    """
    if not isinstance(request, dict) or request.get("type") not in REQUEST_TYPES:
        raise ValidationError("pedido inválido para triagem", field="request")
    priority = "alta" if request["type"] in ("eliminacao", "acesso") else "media"
    scope = list(scope or [])
    effort = "baixo"
    if len(scope) > 5:
        effort = "alto"
    elif len(scope) > 2:
        effort = "medio"
    triage = {
        "request_id": request.get("id"),
        "type": request["type"],
        "priority": priority,
        "scope": scope,
        "effort": effort,
        "deadline": request.get("deadline"),
        "triaged_at": _now_iso(),
    }
    request["triage"] = triage
    request["status"] = "em_triagem"
    request.setdefault("history", []).append(
        {"status": "em_triagem", "at": triage["triaged_at"], "note": f"prioridade {priority}"}
    )
    return triage


def fulfill_access_request(
    request: dict[str, Any], personal_data: dict[str, Any]
) -> dict[str, Any]:
    """Gera o pacote com os dados pessoais do titular para entrega.

    Copia as categorias de ``personal_data`` mascarando valores
    sensíveis (senhas, tokens). Exige identidade verificada; sem ela,
    levanta ValidationError. O pedido passa a ``atendido``.
    """
    if not isinstance(request, dict) or request.get("type") != "acesso":
        raise ValidationError("pedido não é do tipo acesso", field="request")
    if not request.get("identity_verified"):
        raise ValidationError("identidade do solicitante não verificada")
    if not isinstance(personal_data, dict):
        raise ValidationError("personal_data deve ser um dicionário", field="personal_data")
    package = {
        key: _mask_value(key, value) for key, value in personal_data.items()
    }
    result = {
        "request_id": request.get("id"),
        "subject_identifier": request.get("subject_identifier"),
        "type": "acesso",
        "delivered_at": _now_iso(),
        "categories": sorted(package.keys()),
        "data": package,
        "sensitive_masked": any(
            any(token in key.lower() for token in _SENSITIVE_KEYS)
            for key in personal_data
        ),
    }
    request["status"] = "atendido"
    request.setdefault("history", []).append(
        {"status": "atendido", "at": result["delivered_at"], "note": "pacote de acesso entregue"}
    )
    return result


def fulfill_portability_request(
    request: dict[str, Any],
    personal_data: dict[str, Any],
    *,
    fmt: str = "json",
) -> dict[str, Any]:
    """Exporta os dados do titular em formato estruturado interoperável.

    Suporta ``json`` (padrão) e ``csv`` (uma linha por categoria, com
    valores serializados). Valores sensíveis são mascarados. Exige
    identidade verificada.
    """
    if not isinstance(request, dict) or request.get("type") != "portabilidade":
        raise ValidationError("pedido não é do tipo portabilidade", field="request")
    if not request.get("identity_verified"):
        raise ValidationError("identidade do solicitante não verificada")
    if fmt not in ("json", "csv"):
        raise ValidationError("fmt deve ser 'json' ou 'csv'", field="fmt")
    masked = {key: _mask_value(key, value) for key, value in personal_data.items()}
    if fmt == "json":
        content = json.dumps(masked, ensure_ascii=False, sort_keys=True, indent=2)
    else:
        lines = ["categoria,valor"]
        for key in sorted(masked):
            value = json.dumps(masked[key], ensure_ascii=False)
            lines.append(f"{key},{value}")
        content = "\n".join(lines)
    result = {
        "request_id": request.get("id"),
        "subject_identifier": request.get("subject_identifier"),
        "type": "portabilidade",
        "format": fmt,
        "exported_at": _now_iso(),
        "content": content,
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
    }
    request["status"] = "atendido"
    request.setdefault("history", []).append(
        {"status": "atendido", "at": result["exported_at"], "note": f"exportação {fmt} entregue"}
    )
    return result


def fulfill_erasure_request(
    request: dict[str, Any],
    stored_categories: list[str],
    *,
    legal_retention: list[str] | None = None,
) -> dict[str, Any]:
    """Executa a eliminação de dados do titular com relatório de comprovação.

    Lista as categorias eliminadas e as mantidas por obrigação legal
    (``legal_retention``). Exige identidade verificada.
    """
    if not isinstance(request, dict) or request.get("type") != "eliminacao":
        raise ValidationError("pedido não é do tipo eliminacao", field="request")
    if not request.get("identity_verified"):
        raise ValidationError("identidade do solicitante não verificada")
    retained = set(legal_retention or [])
    erased = [cat for cat in stored_categories if cat not in retained]
    kept = [cat for cat in stored_categories if cat in retained]
    result = {
        "request_id": request.get("id"),
        "subject_identifier": request.get("subject_identifier"),
        "type": "eliminacao",
        "erased_at": _now_iso(),
        "erased_categories": erased,
        "retained_categories": kept,
        "retention_reason": "obrigação legal ou regulatória" if kept else None,
        "erased_count": len(erased),
    }
    request["status"] = "atendido"
    request.setdefault("history", []).append(
        {"status": "atendido", "at": result["erased_at"], "note": f"{len(erased)} categorias eliminadas"}
    )
    return result


def fulfill_rectification_request(
    request: dict[str, Any],
    corrections: dict[str, Any],
    *,
    current_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aplica a correção de dados inexatos e registra a alteração.

    Devolve a lista de campos alterados com valor antigo e novo (valores
    sensíveis mascarados) e atualiza ``current_data`` in place quando
    fornecido. Exige identidade verificada.
    """
    if not isinstance(request, dict) or request.get("type") != "correcao":
        raise ValidationError("pedido não é do tipo correcao", field="request")
    if not request.get("identity_verified"):
        raise ValidationError("identidade do solicitante não verificada")
    if not isinstance(corrections, dict) or not corrections:
        raise ValidationError("corrections não pode ser vazio", field="corrections")
    current = current_data if isinstance(current_data, dict) else {}
    changes: list[dict[str, Any]] = []
    for field, new_value in corrections.items():
        old_value = current.get(field)
        changes.append(
            {
                "field": field,
                "old": _mask_value(field, old_value),
                "new": _mask_value(field, new_value),
            }
        )
        current[field] = new_value
    result = {
        "request_id": request.get("id"),
        "subject_identifier": request.get("subject_identifier"),
        "type": "correcao",
        "corrected_at": _now_iso(),
        "changes": changes,
        "changed_count": len(changes),
    }
    request["status"] = "atendido"
    request.setdefault("history", []).append(
        {"status": "atendido", "at": result["corrected_at"], "note": f"{len(changes)} campos corrigidos"}
    )
    return result


def track_dsar_deadline(request: dict[str, Any], *, now: str | None = None) -> dict[str, Any]:
    """Monitora o prazo legal de resposta ao pedido do titular.

    Devolve dias restantes (negativo = atraso), status do prazo
    (``dentro_do_prazo``, ``proximo_do_vencimento`` ou ``vencido``) e
    se o pedido já foi atendido.
    """
    if not isinstance(request, dict) or not request.get("deadline"):
        raise ValidationError("pedido sem deadline", field="request")
    deadline = _parse_iso(request["deadline"], "deadline")
    moment = _parse_iso(now, "now") if now else datetime.now(timezone.utc)
    remaining = deadline - moment
    days_left = remaining.days if remaining.total_seconds() >= 0 else -((-remaining).days + 1)
    if request.get("status") == "atendido":
        status = "atendido"
    elif remaining.total_seconds() < 0:
        status = "vencido"
    elif remaining <= timedelta(days=3):
        status = "proximo_do_vencimento"
    else:
        status = "dentro_do_prazo"
    return {
        "request_id": request.get("id"),
        "deadline": request["deadline"],
        "days_left": days_left,
        "status": status,
        "overdue": remaining.total_seconds() < 0,
    }


def verify_requester_identity(
    request: dict[str, Any],
    *,
    method: str,
    evidence_hash: str | None = None,
    verified_by: str | None = None,
) -> dict[str, Any]:
    """Registra a verificação de identidade do solicitante antes de atender.

    ``method`` deve ser um dos métodos aceitos (documento, token enviado
    ao contato cadastrado, pergunta de segurança ou presencial). Guarda
    apenas o hash da evidência, nunca o documento em si. Marca o pedido
    como verificado.
    """
    methods = frozenset({"documento", "token_contato", "pergunta_seguranca", "presencial"})
    if not isinstance(request, dict):
        raise ValidationError("pedido inválido", field="request")
    if method not in methods:
        raise ValidationError(f"método de verificação inválido: {method!r}", field="method")
    if evidence_hash is not None and (
        not isinstance(evidence_hash, str) or len(evidence_hash) < 8
    ):
        raise ValidationError("evidence_hash inválido", field="evidence_hash")
    verification = {
        "method": method,
        "evidence_hash": evidence_hash,
        "verified_by": verified_by,
        "verified_at": _now_iso(),
        "result": "verificado",
    }
    request["identity_verified"] = True
    request["identity_verification"] = verification
    request.setdefault("history", []).append(
        {"status": request.get("status", "aberto"), "at": verification["verified_at"],
         "note": f"identidade verificada via {method}"}
    )
    return verification
