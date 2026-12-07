"""Operações de aquisição: versões de ferramenta e recibos (lote J05, grupo J).

Registro da versão da ferramenta usada na aquisição e recibo de
aquisição com hashes e responsáveis, com verificação do recibo
contra os registros. O recibo guarda apenas hashes, nunca conteúdo.

Limitação LGPD: o recibo identifica a aquisição por hashes e
responsáveis (operadores); não inclui dados pessoais de titulares.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "log_acquisition_tool_version",
    "create_acquisition_receipt",
    "verify_acquisition_receipt",
]

_VERSION_RE = re.compile(r"^\d+\.\d+(\.\d+)?([+-][0-9A-Za-z.-]+)?$")


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _canonical_hash(payload: dict) -> str:
    """Hash SHA-256 do JSON canônico (chaves ordenadas) do payload."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def log_acquisition_tool_version(
    log: list[dict[str, Any]],
    tool: str,
    version: str,
    operator: str = "",
) -> dict[str, Any]:
    """Registra a versão da ferramenta usada na aquisição."""
    if not isinstance(log, list):
        raise ValidationError("log precisa ser uma lista")
    if not isinstance(tool, str) or not tool.strip():
        raise ValidationError("tool não pode ser vazio")
    if not isinstance(version, str) or not _VERSION_RE.match(version.strip()):
        raise ValidationError(f"version inválida (esperado semântico, ex. 1.2.3): {version}")
    entry = {
        "tool": tool.strip(),
        "version": version.strip(),
        "operator": operator,
        "logged_at": _iso_now(),
    }
    log.append(entry)
    return dict(entry)


def create_acquisition_receipt(
    acquisition: dict,
    operator: str,
    witnesses: list[str] | None = None,
) -> dict[str, Any]:
    """Gera um recibo de aquisição com hashes e responsáveis."""
    if not isinstance(acquisition, dict) or "id" not in acquisition:
        raise ValidationError("acquisition precisa ter id")
    if "sha256" not in acquisition and "hashes" not in acquisition:
        raise ValidationError("acquisition precisa ter sha256 ou hashes")
    if not isinstance(operator, str) or not operator.strip():
        raise ValidationError("operator não pode ser vazio")
    if witnesses is not None and (not isinstance(witnesses, list) or any(not isinstance(w, str) for w in witnesses)):
        raise ValidationError("witnesses precisa ser uma lista de strings")
    payload = {
        "acquisition_id": acquisition["id"],
        "sha256": acquisition.get("sha256"),
        "hashes": acquisition.get("hashes"),
        "operator": operator.strip(),
        "witnesses": sorted(witnesses or []),
    }
    return {
        "acquisition_id": acquisition["id"],
        "operator": operator.strip(),
        "witnesses": sorted(witnesses or []),
        "payload_hash": _canonical_hash(payload),
        "issued_at": _iso_now(),
    }


def verify_acquisition_receipt(receipt: dict, acquisition: dict) -> dict[str, Any]:
    """Verifica um recibo de aquisição contra os registros.

    Recalcula o hash do payload a partir da aquisição e dos
    responsáveis do recibo; divergência indica adulteração.
    """
    if not isinstance(receipt, dict) or "payload_hash" not in receipt:
        raise ValidationError("receipt inválido")
    if not isinstance(acquisition, dict) or "id" not in acquisition:
        raise ValidationError("acquisition inválida")
    if receipt.get("acquisition_id") != acquisition["id"]:
        return {"valid": False, "reason": "acquisition_id divergente"}
    payload = {
        "acquisition_id": acquisition["id"],
        "sha256": acquisition.get("sha256"),
        "hashes": acquisition.get("hashes"),
        "operator": receipt.get("operator"),
        "witnesses": sorted(receipt.get("witnesses") or []),
    }
    expected = _canonical_hash(payload)
    return {
        "valid": expected == receipt["payload_hash"],
        "reason": "ok" if expected == receipt["payload_hash"] else "hash do payload divergente",
        "expected_hash": expected,
        "receipt_hash": receipt["payload_hash"],
    }
