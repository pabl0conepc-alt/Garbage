"""Itens de evidência: foto, etiqueta, vínculo com caso e cópia de trabalho.

Registra a foto de um item (só metadados e hash, nunca o arquivo em
si), gera etiquetas com identificador único e dígito de verificação,
vincula/desvincula evidências a casos e cria cópias de trabalho cuja
integridade é verificável contra o hash do original.

Limitação LGPD: evidências podem conter dados pessoais; trate apenas
com base legal e não exponha conteúdo sensível nas saídas — aqui só
circulam identificadores, hashes e metadados.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "photograph_evidence_item",
    "label_evidence_item",
    "link_evidence_to_case",
    "unlink_evidence_from_case",
    "clone_evidence_for_analysis",
    "verify_working_copy",
]

_LABEL_RE = re.compile(r"^EV-[A-Z0-9]{4}-[A-Z0-9]{4}-\d{2}$")


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_hex(data: bytes) -> str:
    """Devolve o SHA-256 hexadecimal dos bytes dados."""
    return hashlib.sha256(data).hexdigest()


def photograph_evidence_item(
    item_id: str,
    photo_bytes: bytes,
    *,
    photographer: str,
    caption: str = "",
    taken_at: str | None = None,
) -> dict[str, Any]:
    """Registra a foto de um item de evidência com hash.

    Recebe os bytes da foto (o chamador lê o arquivo), calcula o
    SHA-256 e devolve só os metadados — os bytes não são guardados.
    """
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValidationError("item_id é obrigatório", field="item_id")
    if not isinstance(photo_bytes, (bytes, bytearray)) or not photo_bytes:
        raise ValidationError("photo_bytes não pode ser vazio", field="photo_bytes")
    if not isinstance(photographer, str) or not photographer.strip():
        raise ValidationError("photographer é obrigatório", field="photographer")
    return {
        "id": f"foto-{uuid.uuid4().hex[:12]}",
        "item_id": item_id.strip(),
        "sha256": _sha256_hex(bytes(photo_bytes)),
        "size_bytes": len(photo_bytes),
        "photographer": photographer.strip(),
        "caption": caption,
        "taken_at": taken_at or _now_iso(),
    }


def label_evidence_item(
    item_id: str, *, prefix: str = "EV", case_id: str | None = None
) -> dict[str, Any]:
    """Gera uma etiqueta com identificador único para o item.

    O rótulo segue o formato ``EV-XXXX-XXXX-CC`` (dois blocos
    alfanuméricos e dois dígitos de verificação derivados do hash do
    ``item_id``), o que permite detectar erro de digitação.
    """
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValidationError("item_id é obrigatório", field="item_id")
    if not re.fullmatch(r"[A-Z]{2,4}", prefix or ""):
        raise ValidationError("prefix deve ter 2 a 4 letras maiúsculas", field="prefix")
    digest = hashlib.sha256(item_id.strip().encode("utf-8")).hexdigest().upper()
    block_a, block_b = digest[:4], digest[4:8]
    check = int(digest[8:10], 16) % 100
    label = f"{prefix}-{block_a}-{block_b}-{check:02d}"
    return {
        "item_id": item_id.strip(),
        "label": label,
        "case_id": case_id,
        "created_at": _now_iso(),
        "format": "EV-XXXX-XXXX-CC",
    }


def link_evidence_to_case(
    evidence: dict[str, Any],
    case_id: str,
    *,
    role: str,
    linked_by: str,
) -> dict[str, Any]:
    """Vincula a evidência a um caso com papel declarado.

    O vínculo é registrado na lista ``cases`` da evidência; vincular
    duas vezes ao mesmo caso levanta erro.
    """
    if not isinstance(evidence, dict) or not evidence.get("id"):
        raise ValidationError("evidence inválida", field="evidence")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValidationError("case_id é obrigatório", field="case_id")
    if not isinstance(role, str) or not role.strip():
        raise ValidationError("role é obrigatório", field="role")
    if not isinstance(linked_by, str) or not linked_by.strip():
        raise ValidationError("linked_by é obrigatório", field="linked_by")
    links = evidence.setdefault("cases", [])
    if any(link.get("case_id") == case_id.strip() for link in links):
        raise ValidationError(f"evidência já vinculada ao caso {case_id!r}")
    link = {
        "case_id": case_id.strip(),
        "role": role.strip(),
        "linked_by": linked_by.strip(),
        "linked_at": _now_iso(),
    }
    links.append(link)
    return link


def unlink_evidence_from_case(
    evidence: dict[str, Any], case_id: str, *, reason: str
) -> dict[str, Any]:
    """Desvincula a evidência de um caso, com registro do motivo.

    O vínculo sai da lista ativa e vai para ``unlinked_cases`` com o
    motivo e a data; desvincular um caso não vinculado levanta erro.
    """
    if not isinstance(evidence, dict) or not evidence.get("id"):
        raise ValidationError("evidence inválida", field="evidence")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason é obrigatório", field="reason")
    links = evidence.get("cases", [])
    for index, link in enumerate(links):
        if link.get("case_id") == case_id:
            removed = links.pop(index)
            removed["unlinked_at"] = _now_iso()
            removed["unlink_reason"] = reason.strip()
            evidence.setdefault("unlinked_cases", []).append(removed)
            return removed
    raise ValidationError(f"evidência não vinculada ao caso {case_id!r}")


def clone_evidence_for_analysis(
    evidence: dict[str, Any],
    *,
    analyst: str,
    content_hash: str | None = None,
) -> dict[str, Any]:
    """Cria uma cópia de trabalho sem tocar no original.

    A cópia recebe novo id, herda o hash do conteúdo original e marca
    ``kind: "copia_trabalho"``; o original ganha o registro da cópia
    criada. Sem ``content_hash``, usa o ``sha256`` da evidência.
    """
    if not isinstance(evidence, dict) or not evidence.get("id"):
        raise ValidationError("evidence inválida", field="evidence")
    if not isinstance(analyst, str) or not analyst.strip():
        raise ValidationError("analyst é obrigatório", field="analyst")
    source_hash = content_hash or evidence.get("sha256")
    if not source_hash or not isinstance(source_hash, str):
        raise ValidationError("evidência sem hash de conteúdo para clonar", field="evidence")
    clone = {
        "id": f"ev-{uuid.uuid4().hex[:12]}",
        "kind": "copia_trabalho",
        "source_id": evidence["id"],
        "item_id": evidence.get("item_id"),
        "sha256": source_hash,
        "analyst": analyst.strip(),
        "created_at": _now_iso(),
        "cases": list(evidence.get("cases", [])),
    }
    evidence.setdefault("working_copies", []).append(
        {"copy_id": clone["id"], "analyst": analyst.strip(), "created_at": clone["created_at"]}
    )
    return clone


def verify_working_copy(
    original: dict[str, Any], working_copy: dict[str, Any]
) -> dict[str, Any]:
    """Verifica a cópia de trabalho contra o hash do original.

    Compara o hash da cópia com o hash do original e confere se a
    cópia declara o original como fonte. Devolve
    ``{"valid": bool, "problems": [...]}``.
    """
    problems: list[str] = []
    if not isinstance(original, dict) or not isinstance(working_copy, dict):
        return {"valid": False, "problems": ["original e cópia devem ser dicionários"]}
    if working_copy.get("source_id") != original.get("id"):
        problems.append("cópia não referencia este original")
    original_hash = original.get("sha256")
    copy_hash = working_copy.get("sha256")
    if not original_hash or not copy_hash:
        problems.append("hash ausente no original ou na cópia")
    elif original_hash != copy_hash:
        problems.append("hash da cópia difere do original")
    return {"valid": not problems, "problems": problems}
