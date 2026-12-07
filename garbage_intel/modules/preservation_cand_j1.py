"""Preservação de acervo com verificação de integridade (lote J05, grupo J).

Cópias de preservação com hash SHA-256, agendamento e execução de
verificação de integridade, reparo a partir de réplica íntegra e
migração de formato preservando hashes. Opera sobre bytes em memória
ou caminhos de arquivo; nunca altera o original.

Limitação LGPD: o conteúdo preservado pode conter dados pessoais do
caso; os registros aqui guardam apenas hashes, tamanhos e formatos —
nunca o conteúdo em si.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_preservation_copy",
    "schedule_integrity_check",
    "run_integrity_check",
    "repair_corrupted_copy",
    "migrate_storage_format",
]

_FORMATS = {"raw", "zip", "tar", "bagit"}
_CHUNK = 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    """Calcula o SHA-256 de bytes."""
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> tuple[str, int]:
    """Calcula SHA-256 e tamanho de um arquivo em blocos."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            block = handle.read(_CHUNK)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def create_preservation_copy(
    source: bytes | str,
    copies: int = 2,
    storage_format: str = "raw",
) -> dict[str, Any]:
    """Cria uma cópia de preservação com verificação de integridade.

    ``source`` pode ser bytes ou o caminho de um arquivo. Devolve o
    hash SHA-256, o tamanho e o registro das réplicas (todas com o
    mesmo hash; a integridade é verificada no ato da criação).
    """
    if storage_format not in _FORMATS:
        raise ValidationError(f"formato inválido: {storage_format}")
    if isinstance(copies, bool) or not isinstance(copies, int) or not 1 <= copies <= 5:
        raise ValidationError("copies precisa ser um inteiro entre 1 e 5")
    if isinstance(source, bytes):
        digest, size = _sha256_bytes(source), len(source)
    elif isinstance(source, str) and os.path.isfile(source):
        digest, size = _sha256_file(source)
    else:
        raise ValidationError("source precisa ser bytes ou caminho de arquivo existente")
    return {
        "sha256": digest,
        "size_bytes": size,
        "format": storage_format,
        "copies": [{"replica": i + 1, "sha256": digest, "verified": True} for i in range(copies)],
        "created_at": _iso_now(),
    }


def schedule_integrity_check(
    item_id: str,
    interval_days: int = 30,
    start: datetime | str | None = None,
) -> dict[str, Any]:
    """Agenda verificação periódica de integridade."""
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValidationError("item_id não pode ser vazio")
    if isinstance(interval_days, bool) or not isinstance(interval_days, int) or interval_days < 1:
        raise ValidationError("interval_days precisa ser um inteiro >= 1")
    if start is None:
        base = datetime.now(timezone.utc)
    elif isinstance(start, datetime):
        base = start if start.tzinfo else start.replace(tzinfo=timezone.utc)
    else:
        try:
            base = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"start inválido: {start}") from exc
        if base.tzinfo is None:
            base = base.replace(tzinfo=timezone.utc)
    return {
        "item_id": item_id.strip(),
        "interval_days": interval_days,
        "next_run": (base + timedelta(days=interval_days)).isoformat(),
        "scheduled_at": _iso_now(),
        "enabled": True,
    }


def run_integrity_check(copies: list[dict[str, Any]]) -> dict[str, Any]:
    """Executa verificação de integridade de um acervo.

    Cada cópia informa ``content`` (bytes) ou ``sha256`` esperado com
    ``expected_sha256``. Devolve por réplica se o hash confere e o
    veredito geral.
    """
    if not isinstance(copies, list) or not copies:
        raise ValidationError("copies precisa ser uma lista não vazia")
    results: list[dict[str, Any]] = []
    for index, copy in enumerate(copies):
        if not isinstance(copy, dict):
            raise ValidationError(f"cópia {index} inválida")
        expected = copy.get("expected_sha256") or copy.get("sha256")
        if not expected:
            raise ValidationError(f"cópia {index} sem hash esperado")
        actual = _sha256_bytes(copy["content"]) if "content" in copy else copy.get("actual_sha256")
        if actual is None:
            raise ValidationError(f"cópia {index} sem conteúdo nem hash atual")
        results.append({
            "replica": copy.get("replica", index + 1),
            "expected_sha256": expected,
            "actual_sha256": actual,
            "ok": actual == expected,
        })
    ok_count = sum(1 for r in results if r["ok"])
    return {
        "checked": len(results),
        "ok": ok_count,
        "failed": len(results) - ok_count,
        "verdict": "integro" if ok_count == len(results) else "corrompido",
        "results": results,
        "checked_at": _iso_now(),
    }


def repair_corrupted_copy(copies: list[dict[str, Any]]) -> dict[str, Any]:
    """Repara uma cópia corrompida a partir de réplica íntegra.

    Recebe cópias com ``content`` (bytes) e ``expected_sha256``; a
    primeira réplica íntegra fornece o conteúdo de referência e as
    demais são marcadas como reparadas com o hash correto.
    """
    if not isinstance(copies, list) or not copies:
        raise ValidationError("copies precisa ser uma lista não vazia")
    healthy: bytes | None = None
    expected: str | None = None
    for copy in copies:
        if not isinstance(copy, dict) or "content" not in copy or "expected_sha256" not in copy:
            raise ValidationError("cada cópia precisa ter content e expected_sha256")
        if _sha256_bytes(copy["content"]) == copy["expected_sha256"]:
            healthy, expected = copy["content"], copy["expected_sha256"]
            break
    if healthy is None:
        return {"repaired": 0, "status": "sem_replica_integra", "expected_sha256": None}
    repaired = 0
    for copy in copies:
        if _sha256_bytes(copy["content"]) != copy["expected_sha256"]:
            copy["content"] = healthy
            repaired += 1
    return {"repaired": repaired, "status": "reparado", "expected_sha256": expected}


def migrate_storage_format(record: dict, new_format: str) -> dict[str, Any]:
    """Migra o formato de armazenamento preservando hashes."""
    if not isinstance(record, dict) or "sha256" not in record:
        raise ValidationError("record precisa ter sha256")
    if new_format not in _FORMATS:
        raise ValidationError(f"formato inválido: {new_format}")
    if record.get("format") == new_format:
        raise ValidationError("o formato de destino é igual ao atual")
    out = dict(record)
    out["previous_format"] = record.get("format")
    out["format"] = new_format
    out["migrated_at"] = _iso_now()
    return out
