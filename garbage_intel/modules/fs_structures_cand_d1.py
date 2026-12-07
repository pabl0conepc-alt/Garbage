"""Estruturas de sistema de arquivos — lote D02, grupo D (candidatas).

Parsers offline e somente leitura de cópias de sombra (VSS),
pontos de restauração, Lixeira ($Recycle.Bin, arquivos $I),
cache de miniaturas (thumbcache) e cache de ícones.

Tudo aqui trabalha sobre texto ou bytes já extraídos e
fornecidos pelo próprio operador. Nenhuma função acessa o
sistema, a rede ou dado restrito por conta própria, nada burla
autenticação e nenhum dado pessoal é coletado.

Limitação LGPD: nomes de arquivo e caminhos podem ser dados
pessoais. As funções tratam apenas o material que o operador
forneceu no âmbito de uma investigação legítima; nada aqui faz
doxxing e nenhum dado restrito é acessado. Os testes usam apenas
fixtures sintéticas inventadas.
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_volume_shadow_copies",
    "parse_restore_points",
    "parse_recycle_bin_items",
    "parse_thumbcache_entries",
    "parse_icon_cache_entries",
]

_FILETIME_EPOCH_DIFF = 11644473600  # segundos entre 1601-01-01 e 1970-01-01


def _require_records(value: Any, name: str) -> list[dict[str, Any]]:
    """Valida uma lista de registros (dicionários)."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de registros")
    records: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValidationError(f"{name} deve conter só dicionários")
        records.append(dict(item))
    return records


def _filetime_to_iso(value: int) -> str | None:
    """Converte um FILETIME (100 ns desde 1601) para ISO 8601 UTC."""
    if not value:
        return None
    seconds = value / 10_000_000 - _FILETIME_EPOCH_DIFF
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def parse_volume_shadow_copies(entries: Any) -> dict[str, Any]:
    """Inventaria cópias de sombra (VSS) com catálogo de arquivos.

    Aceita a saída de ``vssadmin list shadows`` (blocos
    ``Shadow Copy ID`` / ``Original Volume`` / ``Shadow Copy
    Volume`` / ``Creation Time``) ou lista de dicionários
    ``{shadow_id, volume, shadow_volume, created_at}``.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        current: dict[str, Any] = {}
        for line in entries.splitlines():
            stripped = line.strip()
            if not stripped:
                if current:
                    parsed.append(current)
                    current = {}
                continue
            if ":" not in stripped:
                continue
            key, _, value = stripped.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if key == "shadow copy id":
                current["shadow_id"] = value
            elif key == "original volume":
                current["volume"] = value
            elif key == "shadow copy volume":
                current["shadow_volume"] = value
            elif key == "creation time":
                current["created_at"] = value
            elif key == "provider":
                current["provider"] = value
        if current:
            parsed.append(current)
        entries = parsed
    items = _require_records(entries, "entries")
    copies: list[dict[str, Any]] = []
    for item in items:
        shadow_id = item.get("shadow_id") or item.get("id")
        if not shadow_id:
            raise ValidationError("cada cópia de sombra precisa de shadow_id")
        copies.append({
            "shadow_id": str(shadow_id),
            "volume": item.get("volume"),
            "shadow_volume": item.get("shadow_volume"),
            "created_at": item.get("created_at"),
            "provider": item.get("provider"),
            "files": list(item.get("files") or []),
            "file_count": len(item.get("files") or []),
        })
    return {"shadow_copies": copies, "count": len(copies)}


def parse_restore_points(entries: Any) -> dict[str, Any]:
    """Lista pontos de restauração do sistema.

    Aceita texto com um ponto por linha no formato
    ``número | descrição | data | tipo`` ou lista de
    dicionários ``{number, description, created_at, type}``.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        for line in entries.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 2 or not parts[0].isdigit():
                raise ValidationError(f"linha de ponto de restauração inválida: {line!r}")
            parsed.append({
                "number": int(parts[0]),
                "description": parts[1],
                "created_at": parts[2] if len(parts) > 2 else None,
                "type": parts[3] if len(parts) > 3 else None,
            })
        entries = parsed
    items = _require_records(entries, "entries")
    points: list[dict[str, Any]] = []
    for item in items:
        number = item.get("number")
        description = item.get("description")
        if number is None or not description:
            raise ValidationError("cada ponto de restauração precisa de number e description")
        points.append({
            "number": int(number),
            "description": str(description),
            "created_at": item.get("created_at"),
            "type": item.get("type"),
            "sequence": item.get("sequence"),
        })
    return {"restore_points": points, "count": len(points)}


def _parse_recycle_bin_i_file(data: bytes) -> dict[str, Any]:
    """Decodifica um arquivo $I da Lixeira ($Recycle.Bin).

    Formato: cabeçalho de 8 bytes, tamanho original (u64),
    data de exclusão (FILETIME u64) e caminho original em
    UTF-16LE até o fim do arquivo.
    """
    if len(data) < 24:
        raise ValidationError("arquivo $I precisa de ao menos 24 bytes")
    version, = struct.unpack_from("<Q", data, 0)
    size, deletion_time = struct.unpack_from("<QQ", data, 8)
    path_bytes = data[24:]
    try:
        path = path_bytes.decode("utf-16-le", errors="replace").rstrip("\x00")
    except UnicodeDecodeError:
        path = ""
    return {
        "version": version,
        "original_path": path,
        "original_size": size,
        "deleted_at": _filetime_to_iso(deletion_time),
        "deleted_at_raw": deletion_time,
    }


def parse_recycle_bin_items(items: Any) -> dict[str, Any]:
    """Reconstrói itens da Lixeira com nome original e data de exclusão.

    Aceita bytes de um arquivo $I, lista de bytes ($I) ou lista de
    dicionários ``{original_path, original_size, deleted_at}``.
    Devolve cada item com nome, tamanho e data de exclusão.
    """
    if isinstance(items, (bytes, bytearray)):
        parsed = [_parse_recycle_bin_i_file(bytes(items))]
        return {"items": parsed, "count": 1, "total_bytes": parsed[0]["original_size"]}
    records = _require_records(items, "items")
    parsed_items: list[dict[str, Any]] = []
    total = 0
    for item in records:
        if "data" in item and isinstance(item["data"], (bytes, bytearray)):
            entry = _parse_recycle_bin_i_file(bytes(item["data"]))
            entry["recycle_name"] = item.get("recycle_name") or item.get("name")
            parsed_items.append(entry)
            total += entry["original_size"]
            continue
        path = item.get("original_path") or item.get("path")
        size = item.get("original_size", item.get("size_bytes", 0))
        if not path:
            raise ValidationError("cada item da Lixeira precisa de original_path")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError("original_size deve ser inteiro >= 0")
        parsed_items.append({
            "original_path": str(path),
            "original_size": size,
            "deleted_at": item.get("deleted_at"),
            "recycle_name": item.get("recycle_name") or item.get("name"),
        })
        total += size
    return {"items": parsed_items, "count": len(parsed_items), "total_bytes": total}


def _parse_cmmm_entries(data: bytes, entry_size_min: int) -> dict[str, Any]:
    """Varre blocos CMMM (thumbcache/IconCache) e extrai entradas.

    Cada bloco começa com o magic ``CMMM`` seguido de tamanho do
    cabeçalho, hash de 64 bits e tamanho dos dados. Blocos
    truncados encerram a varredura.
    """
    entries: list[dict[str, Any]] = []
    pos = 0
    while True:
        offset = data.find(b"CMMM", pos)
        if offset < 0:
            break
        pos = offset + 4
        if offset + 24 > len(data):
            break
        header_size, entry_hash, data_size = struct.unpack_from("<IQQ", data, offset + 4)
        if header_size < 24 or data_size < 0 or offset + header_size + data_size > len(data):
            continue
        entries.append({
            "offset": offset,
            "header_size": header_size,
            "hash": f"0x{entry_hash:016X}",
            "data_size": data_size,
            "extension": None,
        })
        pos = offset + header_size + data_size
    return {"entries": entries, "count": len(entries)}


def parse_thumbcache_entries(data: bytes) -> dict[str, Any]:
    """Extrai entradas do cache de miniaturas com hashes.

    Varre um arquivo ``thumbcache_*.db`` à procura de blocos
    ``CMMM`` e devolve, por entrada, offset, hash, tamanho do
    cabeçalho e tamanho dos dados da miniatura.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValidationError("data deve ser bytes não vazios")
    blob = bytes(data)
    if b"CMMM" not in blob:
        raise ValidationError("nenhum bloco CMMM encontrado (não é um thumbcache)")
    result = _parse_cmmm_entries(blob, 24)
    total_data = sum(e["data_size"] for e in result["entries"])
    return {**result, "total_data_bytes": total_data}


def parse_icon_cache_entries(data: bytes) -> dict[str, Any]:
    """Lista entradas do cache de ícones.

    Varre um arquivo ``IconCache.db`` à procura de blocos ``CMMM``
    e devolve, por entrada, offset, hash e tamanho dos dados do
    ícone.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValidationError("data deve ser bytes não vazios")
    blob = bytes(data)
    if b"CMMM" not in blob:
        raise ValidationError("nenhum bloco CMMM encontrado (não é um IconCache)")
    result = _parse_cmmm_entries(blob, 24)
    total_data = sum(e["data_size"] for e in result["entries"])
    return {**result, "total_data_bytes": total_data}
