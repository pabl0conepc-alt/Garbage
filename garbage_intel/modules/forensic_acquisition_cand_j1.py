"""Aquisição forense: bloqueador de escrita e imagens (lote J05, grupo J).

Verificação do bloqueador de escrita antes da aquisição e criação
de imagens forenses de disco (raw/E01) e de memória volátil, com
hash SHA-256 por blocos e metadados de contexto. As imagens são
montadas a partir de bytes fornecidos pelo chamador; este módulo não
acessa dispositivos nem executa ferramentas externas.

Limitação LGPD: imagens forenses podem conter dados pessoais; os
registros aqui guardam apenas hashes, tamanhos e metadados — nunca o
conteúdo da imagem.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "check_write_blocker",
    "image_disk_to_file",
    "image_memory_to_file",
]

_DISK_FORMATS = {"raw", "e01"}
_CHUNK = 1024 * 1024


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _hash_chunks(data: bytes) -> tuple[str, list[str], int]:
    """Hash SHA-256 total e por bloco de 1 MiB, mais o tamanho."""
    digest = hashlib.sha256()
    chunk_hashes: list[str] = []
    for offset in range(0, len(data), _CHUNK):
        block = data[offset:offset + _CHUNK]
        chunk_hashes.append(hashlib.sha256(block).hexdigest())
        digest.update(block)
    return digest.hexdigest(), chunk_hashes, len(data)


def check_write_blocker(device: dict) -> dict[str, Any]:
    """Verifica o bloqueador de escrita antes da aquisição.

    ``device`` informa ``write_blocker`` (bool), ``mode`` e
    ``device_id``. A aquisição só é liberada com bloqueador ativo.
    """
    if not isinstance(device, dict):
        raise ValidationError("device precisa ser um dicionário")
    if "write_blocker" not in device:
        raise ValidationError("device precisa informar write_blocker")
    active = bool(device["write_blocker"])
    mode = str(device.get("mode", "desconhecido"))
    problems: list[str] = []
    if not active:
        problems.append("bloqueador de escrita inativo")
    if mode not in {"hardware", "software", "desconhecido"}:
        problems.append(f"modo de bloqueio desconhecido: {mode}")
    return {
        "device_id": device.get("device_id"),
        "write_blocker_active": active,
        "mode": mode,
        "safe_to_acquire": active and not problems,
        "problems": problems,
        "checked_at": _iso_now(),
    }


def image_disk_to_file(
    source: bytes,
    image_format: str = "raw",
    label: str = "",
) -> dict[str, Any]:
    """Cria uma imagem forense de disco em formato raw/E01."""
    if not isinstance(source, (bytes, bytearray)):
        raise ValidationError("source precisa ser bytes")
    if len(source) == 0:
        raise ValidationError("source não pode ser vazio")
    if image_format not in _DISK_FORMATS:
        raise ValidationError(f"formato inválido: {image_format}")
    digest, chunk_hashes, size = _hash_chunks(bytes(source))
    return {
        "format": image_format,
        "label": label,
        "size_bytes": size,
        "sha256": digest,
        "chunk_hashes": chunk_hashes,
        "chunks": len(chunk_hashes),
        "created_at": _iso_now(),
    }


def image_memory_to_file(
    memory: bytes,
    context: dict | None = None,
) -> dict[str, Any]:
    """Captura memória volátil com metadados de contexto."""
    if not isinstance(memory, (bytes, bytearray)):
        raise ValidationError("memory precisa ser bytes")
    if len(memory) == 0:
        raise ValidationError("memory não pode ser vazia")
    if context is not None and not isinstance(context, dict):
        raise ValidationError("context precisa ser um dicionário")
    digest, chunk_hashes, size = _hash_chunks(bytes(memory))
    return {
        "format": "memoria_volatil",
        "size_bytes": size,
        "sha256": digest,
        "chunk_hashes": chunk_hashes,
        "chunks": len(chunk_hashes),
        "context": dict(context or {}),
        "captured_at": _iso_now(),
    }
