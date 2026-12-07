"""Cadeia de custódia de evidências (grupo G, lote G02).

Registra transferências de custódia com encadeamento por hash (cada
registro carrega o hash do anterior) e gera manifestos de evidência com
hash do conjunto — tudo offline, em memória, só biblioteca padrão.

As evidências aqui são registros descritos pelo operador (id, hash,
localização); este módulo não acessa arquivos nem coleta dado novo.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "record_chain_of_custody",
    "generate_evidence_manifest",
]

_MAX_ITEMS = 10_000
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _timestamp(value: Any, field: str = "timestamp") -> str:
    """Normaliza um carimbo ISO 8601; sem valor, usa o instante atual (UTC)."""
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


def record_chain_of_custody(
    evidence_id: Any,
    *,
    custodian: Any,
    action: Any,
    location: Any = None,
    note: Any = None,
    timestamp: Any = None,
    previous_hash: Any = None,
) -> dict[str, Any]:
    """Registra cada transferência de custódia de uma evidência.

    O registro carrega ``entry_hash``: SHA-256 do conteúdo canônico mais o
    ``previous_hash`` do registro anterior, formando a cadeia. Sem
    ``previous_hash``, o registro é a origem da cadeia (genesis).
    """
    evidence_id = _text(evidence_id, "evidence_id")
    custodian = _text(custodian, "custodian")
    action = _text(action, "action")
    if location is not None:
        location = _text(location, "location")
    if note is not None:
        note = _text(note, "note")
    stamp = _timestamp(timestamp)
    if previous_hash is not None:
        previous_hash = _text(previous_hash, "previous_hash")
        if not _SHA256_RE.match(previous_hash):
            raise ValidationError("previous_hash must be a SHA-256 hex digest")
    entry = {
        "evidence_id": evidence_id,
        "custodian": custodian,
        "action": action,
        "location": location,
        "note": note,
        "timestamp": stamp,
        "previous_hash": previous_hash,
    }
    entry["entry_hash"] = _canonical_hash([entry, previous_hash or "genesis"])
    return entry


def generate_evidence_manifest(
    evidences: Any,
    *,
    generated_at: Any = None,
) -> dict[str, Any]:
    """Gera manifesto com todas as evidências, hashes e localizações.

    Cada evidência precisa de ``evidence_id`` e ``sha256`` (hex de 64).
    O manifesto é ordenado por id e carrega ``manifest_hash``: SHA-256 do
    conjunto canônico, para detectar adulteração posterior.
    """
    if isinstance(evidences, (str, bytes, Mapping)) or not isinstance(evidences, Iterable):
        raise ValidationError("evidences must be a sequence of mappings")
    items = list(evidences)
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"evidences exceeds the {_MAX_ITEMS} item limit")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, Mapping):
            raise ValidationError("each evidence must be a mapping")
        evidence_id = _text(item.get("evidence_id"), "evidence_id")
        if evidence_id in seen:
            raise ValidationError(f"duplicate evidence_id: {evidence_id}")
        seen.add(evidence_id)
        sha256 = item.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
            raise ValidationError(f"evidence {evidence_id} needs a valid sha256")
        location = item.get("location")
        if location is not None:
            location = _text(location, "location")
        custodian = item.get("custodian")
        if custodian is not None:
            custodian = _text(custodian, "custodian")
        size = item.get("size_bytes")
        if size is not None:
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValidationError("size_bytes must be a non-negative integer")
        entries.append({
            "evidence_id": evidence_id,
            "sha256": sha256.lower(),
            "location": location,
            "custodian": custodian,
            "size_bytes": size,
        })
    entries.sort(key=lambda entry: entry["evidence_id"])
    stamp = _timestamp(generated_at, "generated_at")
    manifest_hash = _canonical_hash(entries)
    return {
        "generated_at": stamp,
        "evidence_count": len(entries),
        "items": entries,
        "manifest_hash": manifest_hash,
    }
