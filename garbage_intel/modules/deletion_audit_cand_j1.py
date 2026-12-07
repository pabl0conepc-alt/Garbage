"""Eliminação de dados pessoais com retenção vencida (lote J05, grupo J).

Apoio à LGPD arts. 15 e 16: elimina da tabela ``personal_data``
os registros cuja retenção venceu e registra a prova da eliminação
(quantidade, ids eliminados e hash da prova). A eliminação é
definitiva; o chamador deve confirmar antes de invocar.

Limitação LGPD: a prova guarda apenas ids e um hash — nunca o
conteúdo eliminado. Registros sem ``collected_at`` válido não são
eliminados e são reportados.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = ["purge_expired_personal_data"]


def _parse_iso(value: str) -> datetime | None:
    """Converte ISO 8601 em datetime ciente de fuso; None se inválido."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def purge_expired_personal_data(
    conn: sqlite3.Connection,
    retention_days: int,
    now: datetime | None = None,
    table: str = "personal_data",
) -> dict[str, Any]:
    """Elimina dados pessoais com retenção vencida e registra prova."""
    if not isinstance(conn, sqlite3.Connection):
        raise ValidationError("conn precisa ser uma conexão sqlite3")
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 0:
        raise ValidationError("retention_days precisa ser um inteiro >= 0")
    if not table.isidentifier():
        raise ValidationError("table inválida")
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    cutoff = ref - timedelta(days=retention_days)
    rows = conn.execute(f"SELECT id, collected_at FROM {table}").fetchall()
    expired: list[Any] = []
    skipped: list[Any] = []
    for row_id, collected_at in rows:
        collected = _parse_iso(collected_at) if collected_at is not None else None
        if collected is None:
            skipped.append(row_id)
        elif collected < cutoff:
            expired.append(row_id)
    if expired:
        conn.executemany(f"DELETE FROM {table} WHERE id = ?", [(rid,) for rid in expired])
        conn.commit()
    proof = hashlib.sha256(",".join(str(r) for r in sorted(expired, key=str)).encode("utf-8")).hexdigest()
    return {
        "table": table,
        "cutoff": cutoff.isoformat(),
        "retention_days": retention_days,
        "purged": len(expired),
        "purged_ids": expired,
        "skipped_invalid_date": skipped,
        "proof_hash": proof,
        "purged_at": ref.isoformat(),
    }
