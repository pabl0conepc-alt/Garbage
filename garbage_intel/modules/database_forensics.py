"""Forense de bancos de dados — lote D03 (grupo D).

Parsers offline e somente leitura de estruturas de bancos e
aplicativos de mensagens, a partir de bytes fornecidos pelo
operador: freelist e registros excluídos do SQLite, frames WAL e
journal de rollback, SSTables LevelDB/RocksDB (com descompressão
Snappy pura), páginas LMDB, binlog MySQL, WAL do PostgreSQL
(CRC-32C), oplog do MongoDB (BSON), AOF do Redis (RESP), mbox do
Thunderbird, arquivos .msg do Outlook (Compound File Binary),
banco do Signal e banco do WhatsApp (SQLite, via arquivo
temporário somente leitura).

Nada aqui acessa rede ou disco do operador além do arquivo
temporário necessário para abrir um SQLite em bytes; esse arquivo
é apagado ao fim de cada chamada. Bancos de mensagens só devem
ser analisados com autorização do dono dos dados — as funções
``parse_signal_db`` e ``parse_whatsapp_db`` documentam essa
limitação e só leem o banco local entregue pelo operador.

Limitação LGPD: este módulo só processa bancos já coletados pelo
próprio operador em hosts sob sua responsabilidade. Os bancos
podem conter mensagens e dados pessoais do próprio host; nada
aqui busca dados de terceiros, nada sai do host e nada serve
para doxxing.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import struct
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from ..errors import ValidationError

_MAX_BYTES = 64 * 1024 * 1024
_MAX_PAGES = 1_000_000
_MAX_ENTRIES = 100_000
_MAX_FRAMES = 100_000

_SQLITE_SIG = b"SQLite format 3\x00"
_JOURNAL_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
_WAL_MAGIC_BE = 0x377F0682
_WAL_MAGIC_LE = 0x377F0683
_LEVELDB_MAGIC = 0xDB4775248B80FB57
_LMDB_MAGIC = 0xBEEFC0DE
_BINLOG_MAGIC = b"\xfeBin"
_CFB_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_BINLOG_TYPES = {
    0: "unknown", 1: "start_v3", 2: "query", 3: "stop", 4: "rotate",
    5: "intvar", 6: "load", 7: "slave", 8: "create_file",
    9: "append_block", 10: "exec_load", 11: "delete_file",
    12: "new_load", 13: "rand", 14: "user_var",
    15: "format_description", 16: "xid", 17: "begin_load_query",
    18: "execute_load_query", 19: "table_map", 20: "write_rows_v1",
    21: "update_rows_v1", 22: "delete_rows_v1", 23: "write_rows_v2",
    24: "update_rows_v2", 25: "delete_rows_v2", 26: "incident",
    27: "heartbeat", 28: "ignorable", 29: "rows_query",
    30: "write_rows", 31: "update_rows", 32: "delete_rows",
    33: "gtid", 34: "anonymous_gtid", 35: "previous_gtids",
    36: "transaction_context", 37: "view_change", 38: "xa_prepare",
}

_PG_RMGR = {
    0: "xlog", 1: "transaction", 2: "storage", 3: "clog",
    4: "database", 5: "tablespace", 6: "multixact", 7: "relmap",
    8: "standby", 9: "heap2", 10: "heap", 11: "btree", 12: "hash",
    13: "gin", 14: "gist", 15: "sequence", 16: "spgist", 17: "brin",
    18: "commit_ts", 19: "replication_origin", 20: "generic",
    21: "logical_message",
}

_ROCKSDB_VALUE_TYPES = {
    0: "deletion", 1: "value", 2: "merge", 3: "log_data",
    4: "column_family_deletion", 5: "column_family_value",
    6: "column_family_merge", 7: "single_deletion",
    8: "column_family_single_deletion", 9: "begin_prepare",
    10: "end_prepare", 11: "commit", 12: "rollback",
    13: "no_open", 14: "blob_index", 15: "wide_column_entity",
}


def _require_bytes(data: Any, what: str) -> bytes:
    """Valida que a entrada são bytes dentro do limite."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{what} precisa ser bytes")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"{what} excede o limite de {_MAX_BYTES} bytes")
    return data


def _u16be(data: bytes, offset: int) -> int:
    """Inteiro de 16 bits big-endian."""
    return int.from_bytes(data[offset:offset + 2], "big")


def _u32be(data: bytes, offset: int) -> int:
    """Inteiro de 32 bits big-endian."""
    return int.from_bytes(data[offset:offset + 4], "big")


def _u32le(data: bytes, offset: int) -> int:
    """Inteiro de 32 bits little-endian."""
    return int.from_bytes(data[offset:offset + 4], "little")


def _u64le(data: bytes, offset: int) -> int:
    """Inteiro de 64 bits little-endian."""
    return int.from_bytes(data[offset:offset + 8], "little")


def _iso_from_ms(milliseconds: int | None) -> str | None:
    """Epoch em milissegundos para ISO 8601 UTC."""
    if milliseconds is None:
        return None
    try:
        return datetime.fromtimestamp(milliseconds / 1000,
                                      timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _iso_from_seconds(seconds: int | None) -> str | None:
    """Epoch em segundos para ISO 8601 UTC."""
    if seconds is None:
        return None
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


@contextmanager
def _sqlite_bytes(data: bytes, what: str) -> Iterator[sqlite3.Connection]:
    """Abre bytes SQLite somente leitura via arquivo temporário.

    O arquivo é apagado ao sair do contexto. Conexão com
    ``PRAGMA query_only`` para garantir que nada é escrito.
    """
    data = _require_bytes(data, what)
    if len(data) < 100 or data[:16] != _SQLITE_SIG:
        raise ValidationError(f"{what} não é um banco SQLite válido")
    descriptor, path = tempfile.mkstemp(prefix="garbeige-db-",
                                        suffix=".sqlite")
    connection: sqlite3.Connection | None = None
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA query_only = ON")
        yield connection
    except sqlite3.Error as exc:
        raise ValidationError(f"{what} não pôde ser lido: {exc}") from exc
    finally:
        if connection is not None:
            connection.close()
        try:
            os.unlink(path)
        except OSError:
            pass


def _sqlite_tables(connection: sqlite3.Connection) -> dict[str, set[str]]:
    """Tabelas do banco com suas colunas."""
    tables: dict[str, set[str]] = {}
    for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"):
        name = row[0]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name or ""):
            continue
        columns = set()
        for col in connection.execute(f"PRAGMA table_info({name})"):
            columns.add(col[1])
        tables[name] = columns
    return tables


def _pick_columns(available: set[str], candidates: list[str]) -> list[str]:
    """Colunas candidatas que existem na tabela, na ordem dada."""
    return [c for c in candidates if c in available]


def _select_rows(connection: sqlite3.Connection, table: str,
                 columns: list[str], limit: int = 10_000,
                 order: str | None = None) -> list[dict[str, Any]]:
    """Seleciona linhas como dicts, com limite."""
    if not columns:
        return []
    query = f"SELECT {', '.join(columns)} FROM {table}"
    if order:
        query += f" ORDER BY {order}"
    query += " LIMIT ?"
    rows = []
    for row in connection.execute(query, (limit,)):
        rows.append(dict(zip(columns, row)))
    return rows


# ---------------------------------------------------------------------------
# SQLite: freelist, registros excluídos, WAL e journal


def _sqlite_page_size(data: bytes) -> int:
    """Tamanho da página do cabeçalho SQLite (offset 16)."""
    raw = _u16be(data, 16)
    return 65536 if raw == 1 else raw


def parse_sqlite_freelist(data: Any) -> dict[str, Any]:
    """Lê páginas freelist de bancos SQLite.

    O cabeçalho traz a página tronco da freelist (offset 32) e o
    total de páginas livres (offset 36). Cada página tronco
    aponta para a próxima tronco (4 bytes) e lista as páginas
    folha livres (4 bytes cada). Devolve troncos, folhas e o total
    de páginas livres encontradas.
    """
    data = _require_bytes(data, "o banco SQLite")
    if len(data) < 100 or data[:16] != _SQLITE_SIG:
        raise ValidationError("o banco SQLite é inválido")
    page_size = _sqlite_page_size(data)
    if page_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise ValidationError("tamanho de página SQLite inválido")
    trunk_page = _u32be(data, 32)
    total_free = _u32be(data, 36)
    trunk_pages: list[int] = []
    leaf_pages: list[int] = []
    current = trunk_page
    seen: set[int] = set()
    while current and current not in seen and len(trunk_pages) < _MAX_PAGES:
        seen.add(current)
        offset = (current - 1) * page_size
        if offset < 0 or offset + 8 > len(data):
            break
        trunk_pages.append(current)
        nxt = _u32be(data, offset)
        leaf_count = _u32be(data, offset + 4)
        for i in range(min(leaf_count, page_size // 4)):
            leaf = _u32be(data, offset + 8 + i * 4)
            if leaf:
                leaf_pages.append(leaf)
        current = nxt
    free_pages = trunk_pages + leaf_pages
    return {
        "page_size": page_size,
        "freelist_trunk_page": trunk_page,
        "freelist_total_pages": total_free,
        "trunk_pages": trunk_pages,
        "leaf_pages": leaf_pages,
        "free_pages": free_pages,
        "free_page_count": len(free_pages),
        "freelist_matches_header": len(free_pages) == total_free,
    }


def parse_sqlite_deleted_records(data: Any) -> dict[str, Any]:
    """Recupera registros excluídos de bancos SQLite.

    Varre as páginas b-tree (folha de tabela ``0x0D`` e demais
    páginas b-tree): segue a cadeia de freeblocks (cada um com
    próximo offset e tamanho) e lê a região não alocada entre o
    fim do vetor de ponteiros de célula e o início do conteúdo
    das células. Cada achado traz página, offset, tamanho, tipo
    (``freeblock`` ou ``unallocated``) e uma prévia hexadecimal
    do conteúdo.
    """
    data = _require_bytes(data, "o banco SQLite")
    if len(data) < 100 or data[:16] != _SQLITE_SIG:
        raise ValidationError("o banco SQLite é inválido")
    page_size = _sqlite_page_size(data)
    if page_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise ValidationError("tamanho de página SQLite inválido")
    records: list[dict[str, Any]] = []
    page_count = len(data) // page_size
    for page_number in range(1, min(page_count, _MAX_PAGES) + 1):
        base = (page_number - 1) * page_size
        header_base = base + (100 if page_number == 1 else 0)
        if header_base + 8 > len(data):
            break
        page_type = data[header_base]
        if page_type not in (0x02, 0x05, 0x0A, 0x0D):
            continue
        first_freeblock = int.from_bytes(
            data[header_base + 1:header_base + 3], "big")
        cell_count = int.from_bytes(
            data[header_base + 3:header_base + 5], "big")
        cell_start = int.from_bytes(
            data[header_base + 5:header_base + 7], "big")
        if cell_start == 0:
            cell_start = 65536
        freeblock = first_freeblock
        seen: set[int] = set()
        while freeblock and freeblock not in seen:
            seen.add(freeblock)
            block_off = header_base + freeblock
            if block_off + 4 > base + page_size:
                break
            nxt = int.from_bytes(data[block_off:block_off + 2], "big")
            size = int.from_bytes(data[block_off + 2:block_off + 4], "big")
            if size < 4:
                break
            content = data[block_off:block_off + min(size, 64)]
            records.append({
                "page": page_number,
                "offset_in_page": freeblock,
                "size_bytes": size,
                "kind": "freeblock",
                "content_preview_hex": content.hex(),
            })
            freeblock = nxt
            if len(records) >= _MAX_ENTRIES:
                break
        pointers_end = header_base + 8 + 2 * cell_count
        if pointers_end < header_base + cell_start:
            start = pointers_end
            end = header_base + cell_start
            size = end - start
            if size > 0:
                content = data[start:start + min(size, 64)]
                records.append({
                    "page": page_number,
                    "offset_in_page": start - base,
                    "size_bytes": size,
                    "kind": "unallocated",
                    "content_preview_hex": content.hex(),
                })
        if len(records) >= _MAX_ENTRIES:
            break
    return {"records": records, "record_count": len(records),
            "page_size": page_size}


def _wal_checksum(data: bytes, seed0: int, seed1: int,
                  native: bool) -> tuple[int, int]:
    """Checksum WAL: palavras de 32 bits na ordem nativa ou inversa.

    A ordem das palavras segue a magic: ``0x377f0682`` usa a
    ordem nativa da máquina; ``0x377f0683`` usa a inversa. Os
    campos de checksum no arquivo são sempre big-endian.
    """
    order = sys.byteorder if native else (
        "big" if sys.byteorder == "little" else "little")
    s0, s1 = seed0, seed1
    for i in range(0, len(data) - 7, 8):
        x = int.from_bytes(data[i:i + 4], order)
        y = int.from_bytes(data[i + 4:i + 8], order)
        s0 = (s0 + x + s1) & 0xFFFFFFFF
        s1 = (s1 + y + s0) & 0xFFFFFFFF
    return s0, s1


def parse_sqlite_wal_frames(data: Any) -> dict[str, Any]:
    """Decodifica frames WAL de bancos SQLite.

    Lê o cabeçalho de 32 bytes (magic, versão, tamanho da página,
    sequência de checkpoint, salts e checksum) e cada frame
    (cabeçalho de 24 bytes + página). Valida os salts contra o
    cabeçalho e o checksum acumulado de cada frame, marcando
    ``salt_ok`` e ``checksum_ok``. Frames de commit são os que
    trazem ``commit_size`` maior que zero.
    """
    data = _require_bytes(data, "o arquivo WAL")
    if len(data) < 32:
        raise ValidationError("o arquivo WAL é curto demais")
    magic = _u32be(data, 0)
    if magic not in (_WAL_MAGIC_BE, _WAL_MAGIC_LE):
        raise ValidationError("magic do WAL inválido")
    native = magic == _WAL_MAGIC_BE
    version = _u32be(data, 4)
    page_size = _u32be(data, 8)
    checkpoint = _u32be(data, 12)
    salt1 = _u32be(data, 16)
    salt2 = _u32be(data, 20)
    stored_ck = (_u32be(data, 24), _u32be(data, 28))
    header_ok = _wal_checksum(data[:24], 0, 0, native) == stored_ck
    if page_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise ValidationError("tamanho de página do WAL inválido")
    frames: list[dict[str, Any]] = []
    offset = 32
    s0, s1 = stored_ck
    while offset + 24 <= len(data) and len(frames) < _MAX_FRAMES:
        page_number = _u32be(data, offset)
        commit_size = _u32be(data, offset + 4)
        frame_salt1 = _u32be(data, offset + 8)
        frame_salt2 = _u32be(data, offset + 12)
        frame_ck = (_u32be(data, offset + 16), _u32be(data, offset + 20))
        if offset + 24 + page_size > len(data):
            frames.append({
                "offset": offset, "page_number": page_number,
                "commit_size": commit_size, "is_commit": commit_size > 0,
                "salt_ok": frame_salt1 == salt1 and frame_salt2 == salt2,
                "checksum_ok": False, "truncated": True,
            })
            break
        c0, c1 = _wal_checksum(data[offset:offset + 8], s0, s1, native)
        c0, c1 = _wal_checksum(data[offset + 24:offset + 24 + page_size],
                               c0, c1, native)
        frames.append({
            "offset": offset,
            "page_number": page_number,
            "commit_size": commit_size,
            "is_commit": commit_size > 0,
            "salt_ok": frame_salt1 == salt1 and frame_salt2 == salt2,
            "checksum_ok": (c0, c1) == frame_ck,
            "truncated": False,
        })
        s0, s1 = c0, c1
        offset += 24 + page_size
    return {
        "magic": hex(magic), "version": version, "page_size": page_size,
        "checkpoint_sequence": checkpoint,
        "salt1": salt1, "salt2": salt2,
        "header_checksum_ok": header_ok,
        "frames": frames, "frame_count": len(frames),
        "commit_frame_count": sum(1 for f in frames if f["is_commit"]),
        "trailing_bytes": len(data) - offset,
    }


def _journal_page_checksum(nonce: int, page: bytes) -> int:
    """Checksum de página do journal: nonce + bytes amostrados.

    Soma o byte em cada offset ``len-200, len-400, ...`` maior
    que zero, começando com o nonce como semente.
    """
    total = nonce
    i = len(page) - 200
    while i > 0:
        total = (total + page[i]) & 0xFFFFFFFF
        i -= 200
    return total


def parse_sqlite_journal(data: Any) -> dict[str, Any]:
    """Lê journal de bancos SQLite (rollback).

    O cabeçalho de 28 bytes traz a magic (só escrita no commit —
    journal de transação aberta tem os primeiros 12 bytes
    zerados), a contagem de páginas do segmento, o nonce, o
    tamanho inicial do banco, o tamanho do setor e o tamanho da
    página. O cabeçalho ocupa um setor inteiro; cada registro de
    página tem número da página (4 bytes), conteúdo original e
    checksum de 4 bytes (validado). Suporta vários segmentos.
    """
    data = _require_bytes(data, "o arquivo journal")
    if len(data) < 28:
        raise ValidationError("o arquivo journal é curto demais")
    magic = data[:8]
    if magic not in (_JOURNAL_MAGIC, b"\x00" * 8):
        raise ValidationError("magic do journal inválida")
    committed = magic == _JOURNAL_MAGIC
    page_count_field = struct.unpack(">i", data[8:12])[0]
    nonce = _u32be(data, 12)
    initial_db_pages = _u32be(data, 16)
    sector_size = _u32be(data, 20)
    page_size = _u32be(data, 24)
    if sector_size < 32 or sector_size > 65536 or sector_size & (sector_size - 1):
        raise ValidationError("tamanho de setor do journal inválido")
    if page_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise ValidationError("tamanho de página do journal inválido")
    segments: list[dict[str, Any]] = []
    frames: list[dict[str, Any]] = []
    offset = sector_size
    consumed = sector_size
    segment_index = 0
    while offset + 28 <= len(data) and segment_index < 100:
        segment_start = offset
        segment_frames: list[dict[str, Any]] = []
        # nRec 0 (transação aberta) ou -1 significam "até o fim".
        remaining = page_count_field if page_count_field > 0 else None
        while (remaining is None or len(segment_frames) < remaining):
            if offset + 4 + page_size + 4 > len(data):
                break
            page_number = _u32be(data, offset)
            if page_number == 0:
                break
            page = data[offset + 4:offset + 4 + page_size]
            stored = _u32be(data, offset + 4 + page_size)
            expected = _journal_page_checksum(nonce, page)
            frame = {
                "segment": segment_index,
                "offset": offset,
                "page_number": page_number,
                "checksum_ok": stored == expected,
                "page_preview_hex": page[:32].hex(),
            }
            segment_frames.append(frame)
            frames.append(frame)
            offset += 4 + page_size + 4
            consumed = offset
            if len(frames) >= _MAX_FRAMES:
                break
        segments.append({
            "segment": segment_index,
            "offset": segment_start,
            "frame_count": len(segment_frames),
            "page_count_field": page_count_field,
        })
        segment_index += 1
        if page_count_field == -1 or remaining is None:
            break
        # Próximo segmento começa no próximo limite de setor.
        offset = ((offset + sector_size - 1) // sector_size) * sector_size
        if offset + 28 > len(data):
            break
        if data[offset:offset + 8] not in (_JOURNAL_MAGIC, b"\x00" * 8):
            break
        page_count_field = struct.unpack(">i", data[offset + 8:offset + 12])[0]
        nonce = _u32be(data, offset + 12)
    return {
        "committed": committed,
        "page_count_field": page_count_field,
        "nonce": nonce,
        "initial_db_pages": initial_db_pages,
        "sector_size": sector_size,
        "page_size": page_size,
        "segments": segments,
        "frames": frames,
        "frame_count": len(frames),
        "trailing_bytes": max(0, len(data) - consumed),
    }


# ---------------------------------------------------------------------------
# LevelDB / RocksDB / LMDB


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Lê um varint (até 64 bits); devolve (valor, novo offset)."""
    result = 0
    shift = 0
    pos = offset
    while pos < len(data) and shift <= 63:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    raise ValidationError("varint inválido ou truncado")


def _snappy_decompress(data: bytes, max_output: int = 64 * 1024 * 1024) -> bytes:
    """Descomprime Snappy bruto (formato usado pelo LevelDB).

    Implementação do formato cru: varint com o tamanho
    descomprimido, depois elementos literal/cópia. Sem
    dependências externas.
    """
    expected, pos = _read_varint(data, 0)
    if expected > max_output:
        raise ValidationError("saída Snappy excede o limite")
    output = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind = tag & 0x03
        if kind == 0:
            length = tag >> 2
            if length < 60:
                length += 1
            else:
                extra = length - 59
                if pos + extra > len(data):
                    raise ValidationError("literal Snappy truncado")
                length = int.from_bytes(data[pos:pos + extra], "little") + 1
                pos += extra
            if pos + length > len(data):
                raise ValidationError("literal Snappy truncado")
            output += data[pos:pos + length]
            pos += length
        elif kind == 1:
            length = ((tag >> 2) & 0x07) + 4
            if pos >= len(data):
                raise ValidationError("cópia Snappy truncada")
            offset = ((tag >> 5) << 8) | data[pos]
            pos += 1
            if offset == 0 or offset > len(output):
                raise ValidationError("offset de cópia Snappy inválido")
            for _ in range(length):
                output.append(output[-offset])
        elif kind == 2:
            length = (tag >> 2) + 1
            if pos + 2 > len(data):
                raise ValidationError("cópia Snappy truncada")
            offset = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
            if offset == 0 or offset > len(output):
                raise ValidationError("offset de cópia Snappy inválido")
            for _ in range(length):
                output.append(output[-offset])
        else:
            length = (tag >> 2) + 1
            if pos + 4 > len(data):
                raise ValidationError("cópia Snappy truncada")
            offset = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
            if offset == 0 or offset > len(output):
                raise ValidationError("offset de cópia Snappy inválido")
            for _ in range(length):
                output.append(output[-offset])
        if len(output) > max_output:
            raise ValidationError("saída Snappy excede o limite")
    if len(output) != expected:
        raise ValidationError("tamanho descomprimido Snappy divergente")
    return bytes(output)


def _parse_table_footer(data: bytes) -> dict[str, Any]:
    """Lê o rodapé de 48 bytes de uma tabela LevelDB/RocksDB."""
    if len(data) < 48:
        raise ValidationError("tabela curta demais para ter rodapé")
    footer = data[-48:]
    magic = int.from_bytes(footer[40:48], "little")
    if magic != _LEVELDB_MAGIC:
        raise ValidationError(f"magic da tabela inválida: {hex(magic)}")
    meta_off, pos = _read_varint(footer, 0)
    meta_size, pos = _read_varint(footer, pos)
    index_off, pos = _read_varint(footer, pos)
    index_size, _ = _read_varint(footer, pos)
    return {"metaindex": (meta_off, meta_size),
            "index": (index_off, index_size), "magic": magic}


def _read_block(data: bytes, offset: int, size: int) -> tuple[bytes, int]:
    """Lê um bloco da tabela e trata o trailer (compressão + CRC).

    Devolve (conteúdo, tipo de compressão): 0 = nenhuma,
    1 = Snappy (descomprimido na hora).
    """
    if offset < 0 or offset + size + 5 > len(data):
        raise ValidationError("bloco da tabela fora dos bytes")
    raw = data[offset:offset + size]
    compression = data[offset + size]
    if compression == 0:
        return raw, 0
    if compression == 1:
        return _snappy_decompress(raw), 1
    raise ValidationError(f"compressão de bloco não suportada: {compression}")


def _parse_block_entries(block: bytes) -> list[tuple[bytes, bytes]]:
    """Decodifica as entradas de um bloco (compressão de prefixo)."""
    if len(block) < 4:
        raise ValidationError("bloco curto demais")
    num_restarts = int.from_bytes(block[-4:], "little")
    if num_restarts < 1 or len(block) < 4 + 4 * num_restarts:
        raise ValidationError("vetor de restarts do bloco inválido")
    entries_end = len(block) - 4 - 4 * num_restarts
    entries: list[tuple[bytes, bytes]] = []
    pos = 0
    last_key = b""
    while pos < entries_end:
        shared, pos = _read_varint(block, pos)
        non_shared, pos = _read_varint(block, pos)
        value_len, pos = _read_varint(block, pos)
        if shared > len(last_key) or pos + non_shared + value_len > entries_end:
            raise ValidationError("entrada de bloco inválida")
        key = last_key[:shared] + block[pos:pos + non_shared]
        pos += non_shared
        value = block[pos:pos + value_len]
        pos += value_len
        entries.append((key, value))
        last_key = key
    return entries


def _decode_block_handle(value: bytes) -> tuple[int, int]:
    """Decodifica um handle de bloco (offset, tamanho) em varints."""
    offset, pos = _read_varint(value, 0)
    size, _ = _read_varint(value, pos)
    return offset, size


def parse_leveldb_sstables(data: Any) -> dict[str, Any]:
    """Lê SSTables LevelDB com pares chave-valor.

    Decodifica o rodapé (magic ``0xdb4775248b80fb57``), o bloco de
    índice e cada bloco de dados, tratando a compressão de prefixo
    das chaves e a compressão Snappy. Devolve as entradas com
    chave e valor (texto UTF-8 quando possível, senão hex).
    """
    data = _require_bytes(data, "a SSTable LevelDB")
    footer = _parse_table_footer(data)
    index_off, index_size = footer["index"]
    index_block, _ = _read_block(data, index_off, index_size)
    entries: list[dict[str, Any]] = []
    block_count = 0
    for _sep_key, handle in _parse_block_entries(index_block):
        block_off, block_size = _decode_block_handle(handle)
        block, compression = _read_block(data, block_off, block_size)
        block_count += 1
        for key, value in _parse_block_entries(block):
            entries.append({
                "key": key.decode("utf-8", "replace"),
                "key_hex": key.hex(),
                "value": value.decode("utf-8", "replace"),
                "value_hex": value.hex(),
                "compressed": compression == 1,
            })
            if len(entries) >= _MAX_ENTRIES:
                break
        if len(entries) >= _MAX_ENTRIES:
            break
    return {"entries": entries, "entry_count": len(entries),
            "block_count": block_count,
            "format": "leveldb"}


def parse_rocksdb_sstables(data: Any) -> dict[str, Any]:
    """Lê SSTables RocksDB com pares chave-valor.

    Mesmo formato de blocos do LevelDB (rodapé com a mesma
    magic), mas as chaves internas trazem um trailer de 8 bytes:
    número de sequência (56 bits) e tipo de valor (8 bits).
    Devolve chave de usuário, sequência, tipo (``value``,
    ``deletion``, ``merge``...) e valor.
    """
    data = _require_bytes(data, "a SSTable RocksDB")
    footer = _parse_table_footer(data)
    index_off, index_size = footer["index"]
    index_block, _ = _read_block(data, index_off, index_size)
    entries: list[dict[str, Any]] = []
    block_count = 0
    for _sep_key, handle in _parse_block_entries(index_block):
        block_off, block_size = _decode_block_handle(handle)
        block, compression = _read_block(data, block_off, block_size)
        block_count += 1
        for key, value in _parse_block_entries(block):
            if len(key) < 8:
                continue
            user_key = key[:-8]
            trailer = int.from_bytes(key[-8:], "little")
            sequence = trailer >> 8
            value_type = trailer & 0xFF
            entries.append({
                "key": user_key.decode("utf-8", "replace"),
                "key_hex": user_key.hex(),
                "sequence": sequence,
                "value_type": _ROCKSDB_VALUE_TYPES.get(
                    value_type, f"tipo {value_type}"),
                "value": value.decode("utf-8", "replace"),
                "value_hex": value.hex(),
                "compressed": compression == 1,
            })
            if len(entries) >= _MAX_ENTRIES:
                break
        if len(entries) >= _MAX_ENTRIES:
            break
    return {"entries": entries, "entry_count": len(entries),
            "block_count": block_count,
            "format": "rocksdb"}


_LMDB_PAGE_FLAGS = {
    0x01: "branch", 0x02: "leaf", 0x04: "overflow", 0x08: "meta",
    0x10: "dirty", 0x20: "leaf2", 0x40: "subpage",
}


def parse_lmdb_pages(data: Any, page_size: int = 4096) -> dict[str, Any]:
    """Decodifica páginas LMDB.

    As páginas 0 e 1 são metapáginas (magic ``0xBEEFC0DE``,
    versão, tamanho do mapa, última página e ID da transação).
    Cada página tem cabeçalho de 16 bytes (número, flags,
    ``lower``/``upper``); páginas folha têm nós com chave e
    valor, páginas branch têm nós com chave e página filha.
    """
    data = _require_bytes(data, "o arquivo LMDB")
    if page_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise ValidationError("page_size inválido")
    if len(data) < page_size * 2:
        raise ValidationError("arquivo LMDB curto demais para ter metapáginas")
    meta: dict[str, Any] | None = None
    pages: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    page_count = len(data) // page_size
    for number in range(min(page_count, _MAX_PAGES)):
        base = number * page_size
        pgno = _u64le(data, base)
        flags = int.from_bytes(data[base + 8:base + 10], "little")
        lower = int.from_bytes(data[base + 10:base + 12], "little")
        upper = int.from_bytes(data[base + 12:base + 14], "little")
        kinds = [name for bit, name in _LMDB_PAGE_FLAGS.items()
                 if flags & bit]
        page_info: dict[str, Any] = {
            "page": number, "pgno": pgno,
            "flags": flags, "kind": kinds[0] if kinds else "unknown",
            "kinds": kinds, "lower": lower, "upper": upper,
            "node_count": 0,
        }
        if flags & 0x08:
            meta_base = base + 16
            magic = _u32le(data, meta_base)
            if magic != _LMDB_MAGIC:
                raise ValidationError(
                    f"magic LMDB inválida na metapágina {number}")
            version = _u32le(data, meta_base + 4)
            map_size = _u64le(data, meta_base + 16)
            last_pg = _u64le(data, meta_base + 120)
            txnid = _u64le(data, meta_base + 128)
            page_info["meta"] = {
                "magic": hex(magic), "version": version,
                "map_size": map_size, "last_pg": last_pg,
                "txnid": txnid,
            }
            if meta is None:
                meta = page_info["meta"]
        elif flags & 0x02:
            node_count = max(0, (lower - 16) // 2)
            page_info["node_count"] = node_count
            for i in range(node_count):
                ptr = int.from_bytes(
                    data[base + 16 + i * 2:base + 18 + i * 2], "little")
                node_off = base + ptr
                if node_off + 8 > base + page_size:
                    continue
                data_size = int.from_bytes(
                    data[node_off:node_off + 2], "little") | (
                        int.from_bytes(data[node_off + 2:node_off + 4],
                                       "little") << 16)
                node_flags = int.from_bytes(
                    data[node_off + 4:node_off + 6], "little")
                key_size = int.from_bytes(
                    data[node_off + 6:node_off + 8], "little")
                key_start = node_off + 8
                key = data[key_start:key_start + key_size]
                value = data[key_start + key_size:
                             key_start + key_size + data_size]
                entries.append({
                    "page": number,
                    "key": key.decode("utf-8", "replace"),
                    "key_hex": key.hex(),
                    "value": value.decode("utf-8", "replace"),
                    "value_hex": value.hex(),
                    "flags": node_flags,
                })
                if len(entries) >= _MAX_ENTRIES:
                    break
        elif flags & 0x01:
            node_count = max(0, (lower - 16) // 2)
            page_info["node_count"] = node_count
        pages.append(page_info)
        if len(entries) >= _MAX_ENTRIES:
            break
    return {"meta": meta, "pages": pages, "page_count": len(pages),
            "entries": entries, "entry_count": len(entries)}


# ---------------------------------------------------------------------------
# MySQL binlog e PostgreSQL WAL


def _mysql_lenenc(data: bytes, offset: int) -> tuple[int, int]:
    """Lê um inteiro length-encoded do MySQL."""
    if offset >= len(data):
        raise ValidationError("inteiro length-encoded truncado")
    first = data[offset]
    if first < 0xFB:
        return first, offset + 1
    if first == 0xFC:
        return int.from_bytes(data[offset + 1:offset + 3], "little"), offset + 3
    if first == 0xFD:
        return int.from_bytes(data[offset + 1:offset + 4], "little"), offset + 4
    if first == 0xFE:
        return int.from_bytes(data[offset + 1:offset + 9], "little"), offset + 9
    raise ValidationError("inteiro length-encoded inválido")


def parse_mysql_binlog(data: Any) -> dict[str, Any]:
    """Lê binlog MySQL com eventos de escrita.

    Valida a magic (``0xFE 'bin'``) e decodifica cada evento
    (cabeçalho de 19 bytes: timestamp, tipo, server_id, tamanho,
    posição no log e flags). Eventos ``query`` trazem o SQL, o
    schema e o tempo de execução; ``rotate`` traz o próximo
    arquivo; ``format_description`` traz a versão; ``table_map``
    traz tabela e colunas; eventos de linhas trazem a tabela e os
    bitmaps de colunas.
    """
    data = _require_bytes(data, "o binlog MySQL")
    if len(data) < 4 or data[:4] != _BINLOG_MAGIC:
        raise ValidationError("magic do binlog inválida")
    events: list[dict[str, Any]] = []
    offset = 4
    while offset + 19 <= len(data) and len(events) < _MAX_FRAMES:
        timestamp = _u32le(data, offset)
        event_type = data[offset + 4]
        server_id = _u32le(data, offset + 5)
        event_size = _u32le(data, offset + 9)
        log_pos = _u32le(data, offset + 13)
        flags = int.from_bytes(data[offset + 17:offset + 19], "little")
        if event_size < 19 or offset + event_size > len(data):
            break
        body = data[offset + 19:offset + event_size]
        event: dict[str, Any] = {
            "offset": offset,
            "timestamp": _iso_from_seconds(timestamp),
            "type": event_type,
            "type_name": _BINLOG_TYPES.get(event_type, f"tipo {event_type}"),
            "server_id": server_id,
            "size_bytes": event_size,
            "log_pos": log_pos,
            "flags": flags,
        }
        try:
            if event_type == 2 and len(body) >= 13:
                thread_id = _u32le(body, 0)
                exec_time = _u32le(body, 4)
                schema_len = body[8]
                status_len = int.from_bytes(body[11:13], "little")
                pos = 13 + status_len
                schema = body[pos:pos + schema_len].decode("utf-8", "replace")
                pos += schema_len + 1
                event.update({
                    "thread_id": thread_id, "exec_time": exec_time,
                    "schema": schema,
                    "query": body[pos:].decode("utf-8", "replace"),
                })
            elif event_type == 4 and len(body) >= 8:
                event.update({
                    "next_position": int.from_bytes(body[:8], "little"),
                    "next_file": body[8:].decode("utf-8", "replace").rstrip("\x00"),
                })
            elif event_type == 15 and len(body) >= 57:
                event.update({
                    "binlog_version": int.from_bytes(body[:2], "little"),
                    "server_version": body[2:52].decode("utf-8", "replace").rstrip("\x00"),
                    "header_length": body[56],
                })
            elif event_type == 16 and len(body) >= 8:
                event["xid"] = int.from_bytes(body[:8], "little")
            elif event_type == 19 and len(body) >= 9:
                table_id = int.from_bytes(body[:6], "little")
                table_flags = int.from_bytes(body[6:8], "little")
                pos = 8
                schema_len = body[pos]
                pos += 1
                schema = body[pos:pos + schema_len].decode("utf-8", "replace")
                pos += schema_len + 1
                table_len = body[pos]
                pos += 1
                table = body[pos:pos + table_len].decode("utf-8", "replace")
                pos += table_len + 1
                column_count, pos = _mysql_lenenc(body, pos)
                column_types = list(body[pos:pos + column_count])
                event.update({
                    "table_id": table_id, "table_flags": table_flags,
                    "schema": schema, "table": table,
                    "column_count": column_count,
                    "column_types": column_types,
                })
            elif event_type in (20, 21, 22, 23, 24, 25, 30, 31, 32) and len(body) >= 8:
                table_id = int.from_bytes(body[:6], "little")
                row_flags = int.from_bytes(body[6:8], "little")
                pos = 8
                extra_len = 0
                if event_type in (23, 24, 25, 30, 31, 32) and len(body) >= 10:
                    extra_len = int.from_bytes(body[8:10], "little")
                    pos += 2 + extra_len
                column_count, pos = _mysql_lenenc(body, pos)
                bitmap_len = (column_count + 7) // 8
                before = body[pos:pos + bitmap_len].hex()
                pos += bitmap_len
                after = ""
                if event_type in (21, 24, 31):
                    after = body[pos:pos + bitmap_len].hex()
                event.update({
                    "table_id": table_id, "row_flags": row_flags,
                    "column_count": column_count,
                    "columns_before_hex": before,
                    "columns_after_hex": after,
                })
        except (ValidationError, IndexError):
            pass
        events.append(event)
        offset += event_size
    return {"events": events, "event_count": len(events),
            "trailing_bytes": len(data) - offset}


def _make_crc32c_table() -> tuple[int, ...]:
    """Tabela do CRC-32C (polinômio refletido 0x82F63B78)."""
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE: tuple[int, ...] = _make_crc32c_table()


def _crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    """CRC-32C (Castagnoli), usado pelo WAL do PostgreSQL."""
    for byte in data:
        crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def parse_postgres_wal(data: Any) -> dict[str, Any]:
    """Decodifica WAL do PostgreSQL.

    Lê registros ``XLogRecord`` (24 bytes: tamanho total, XID,
    ponteiro anterior, info, gerenciador e CRC-32C), alinhados em
    8 bytes. O CRC é validado sobre os dados do registro e os
    primeiros 20 bytes do cabeçalho, como faz o PostgreSQL.
    Devolve offset, tamanho, XID, gerenciador e ``crc_ok``.
    """
    data = _require_bytes(data, "o WAL do PostgreSQL")
    records: list[dict[str, Any]] = []
    offset = 0
    while offset + 24 <= len(data) and len(records) < _MAX_FRAMES:
        total_len = _u32be(data, offset)
        xid = _u32be(data, offset + 4)
        prev = int.from_bytes(data[offset + 8:offset + 16], "big")
        info = data[offset + 16]
        rmid = data[offset + 17]
        stored_crc = _u32be(data, offset + 20)
        if total_len < 24 or total_len > len(data):
            break
        payload = data[offset + 24:offset + total_len]
        computed = _crc32c(payload, 0xFFFFFFFF)
        computed = _crc32c(data[offset:offset + 20], computed)
        computed ^= 0xFFFFFFFF
        records.append({
            "offset": offset,
            "total_length": total_len,
            "xid": xid,
            "prev_lsn": prev,
            "info": info,
            "rmgr_id": rmid,
            "rmgr": _PG_RMGR.get(rmid, f"rmgr {rmid}"),
            "crc_ok": computed == stored_crc,
            "payload_size": len(payload),
        })
        offset += (total_len + 7) & ~7
    return {"records": records, "record_count": len(records),
            "trailing_bytes": len(data) - offset}


# ---------------------------------------------------------------------------
# MongoDB oplog (BSON) e Redis AOF (RESP)


def _read_cstring(data: bytes, offset: int) -> tuple[str, int]:
    """Lê uma string terminada em NUL."""
    end = data.find(b"\x00", offset)
    if end < 0:
        raise ValidationError("cstring sem terminador")
    return data[offset:end].decode("utf-8", "replace"), end + 1


def _parse_bson(data: bytes, offset: int) -> tuple[dict[str, Any], int]:
    """Decodifica um documento BSON; devolve (dict, fim)."""
    if offset + 5 > len(data):
        raise ValidationError("documento BSON truncado")
    total = int.from_bytes(data[offset:offset + 4], "little")
    if total < 5 or offset + total > len(data):
        raise ValidationError("tamanho de documento BSON inválido")
    end = offset + total
    pos = offset + 4
    result: dict[str, Any] = {}
    while pos < end - 1:
        kind = data[pos]
        pos += 1
        name, pos = _read_cstring(data, pos)
        if kind == 0x01:
            value = struct.unpack_from("<d", data, pos)[0]
            pos += 8
        elif kind in (0x02, 0x0D, 0x0E):
            size = int.from_bytes(data[pos:pos + 4], "little")
            value = data[pos + 4:pos + 4 + size - 1].decode("utf-8", "replace")
            pos += 4 + size
        elif kind in (0x03, 0x04):
            value, pos = _parse_bson(data, pos)
            if kind == 0x04:
                value = [value[k] for k in sorted(
                    value, key=lambda k: int(k) if k.isdigit() else 0)]
        elif kind == 0x05:
            size = int.from_bytes(data[pos:pos + 4], "little")
            subtype = data[pos + 4]
            raw = data[pos + 5:pos + 5 + size]
            value = {"subtype": subtype, "data_hex": raw.hex()}
            pos += 5 + size
        elif kind == 0x06:
            value = None
        elif kind == 0x07:
            value = data[pos:pos + 12].hex()
            pos += 12
        elif kind == 0x08:
            value = data[pos] != 0
            pos += 1
        elif kind == 0x09:
            value = _iso_from_ms(int.from_bytes(data[pos:pos + 8], "little", signed=True))
            pos += 8
        elif kind == 0x0A:
            value = None
        elif kind == 0x0B:
            pattern, pos = _read_cstring(data, pos)
            options, pos = _read_cstring(data, pos)
            value = {"pattern": pattern, "options": options}
        elif kind == 0x0F:
            size = int.from_bytes(data[pos:pos + 4], "little")
            code_size = int.from_bytes(data[pos + 4:pos + 8], "little")
            value = data[pos + 8:pos + 8 + code_size - 1].decode("utf-8", "replace")
            pos += 4 + size
        elif kind == 0x10:
            value = int.from_bytes(data[pos:pos + 4], "little", signed=True)
            pos += 4
        elif kind == 0x11:
            raw = int.from_bytes(data[pos:pos + 8], "little")
            value = {"seconds": raw >> 32, "increment": raw & 0xFFFFFFFF}
            pos += 8
        elif kind == 0x12:
            value = int.from_bytes(data[pos:pos + 8], "little", signed=True)
            pos += 8
        elif kind == 0x13:
            value = data[pos:pos + 16].hex()
            pos += 16
        elif kind == 0xFF:
            value = "minkey"
        elif kind == 0x7F:
            value = "maxkey"
        else:
            raise ValidationError(f"tipo BSON não suportado: {hex(kind)}")
        result[name] = value
    if data[end - 1] != 0:
        raise ValidationError("documento BSON sem terminador")
    return result, end


def parse_mongo_oplog(data: Any) -> dict[str, Any]:
    """Lê oplog do MongoDB.

    Aceita bytes com documentos BSON concatenados (formato do
    ``local.oplog.rs``) ou JSON (lista ou JSON Lines). Cada
    entrada traz a operação (``i`` insert, ``u`` update, ``d``
    delete, ``c`` comando, ``n`` no-op), o namespace, o
    timestamp e o documento da operação.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise ValidationError("o oplog precisa ser bytes ou texto")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"o oplog excede o limite de {_MAX_BYTES} bytes")
    if not data.strip():
        raise ValidationError("o oplog está vazio")
    docs: list[dict[str, Any]] = []
    stripped = data.lstrip()
    if stripped[:1] in (b"{", b"["):
        try:
            parsed = json.loads(data.decode("utf-8"))
        except ValueError:
            parsed = None
        if parsed is None:
            docs = []
            for line in data.decode("utf-8", "replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError as exc:
                    raise ValidationError(
                        f"oplog JSON inválido: {exc}") from exc
                if isinstance(item, dict):
                    docs.append(item)
        elif isinstance(parsed, dict):
            docs = [parsed]
        elif isinstance(parsed, list):
            docs = [d for d in parsed if isinstance(d, dict)]
        else:
            raise ValidationError("oplog JSON precisa ser objeto ou lista")
    else:
        offset = 0
        while offset < len(data) and len(docs) < _MAX_ENTRIES:
            if len(data) - offset < 5:
                break
            doc, offset = _parse_bson(data, offset)
            docs.append(doc)
    ops: list[dict[str, Any]] = []
    for doc in docs:
        ts = doc.get("ts")
        seconds = None
        if isinstance(ts, dict):
            seconds = ts.get("seconds")
        elif isinstance(ts, int):
            seconds = ts
        wall = doc.get("wall")
        ops.append({
            "op": doc.get("op"),
            "ns": doc.get("ns"),
            "timestamp": _iso_from_seconds(seconds),
            "wall": wall,
            "doc": doc.get("o"),
            "doc2": doc.get("o2"),
        })
    return {"ops": ops, "op_count": len(ops),
            "by_op": {op: sum(1 for o in ops if o["op"] == op)
                      for op in sorted({o["op"] for o in ops if o["op"]})}}


def parse_redis_aof(data: Any) -> dict[str, Any]:
    """Lê AOF do Redis com comandos.

    Decodifica o protocolo RESP: arrays de bulk strings
    (``*<n>`` seguido de ``$<tamanho>`` por argumento) e, por
    compatibilidade com arquivos antigos, comandos inline (uma
    linha de texto). Cada comando traz nome, argumentos e offset.
    Truncamento no meio de um comando é relatado em
    ``truncated`` em vez de descartar o resto do arquivo.
    """
    data = _require_bytes(data, "o AOF do Redis")
    if not data.strip():
        raise ValidationError("o AOF do Redis está vazio")
    commands: list[dict[str, Any]] = []
    truncated = False
    pos = 0
    while pos < len(data) and len(commands) < _MAX_ENTRIES:
        start = pos
        if data[pos:pos + 1] == b"*":
            line_end = data.find(b"\r\n", pos)
            if line_end < 0:
                truncated = True
                break
            try:
                count = int(data[pos + 1:line_end])
            except ValueError as exc:
                raise ValidationError("cabeçalho RESP inválido") from exc
            if count < 0:
                raise ValidationError("contagem RESP negativa")
            pos = line_end + 2
            args: list[str] = []
            ok = True
            for _ in range(count):
                if data[pos:pos + 1] != b"$":
                    ok = False
                    break
                arg_end = data.find(b"\r\n", pos)
                if arg_end < 0:
                    ok = False
                    break
                try:
                    size = int(data[pos + 1:arg_end])
                except ValueError as exc:
                    raise ValidationError("bulk string RESP inválida") from exc
                arg_start = arg_end + 2
                if arg_start + size + 2 > len(data):
                    ok = False
                    break
                args.append(data[arg_start:arg_start + size].decode(
                    "utf-8", "replace"))
                pos = arg_start + size + 2
            if not ok:
                truncated = True
                break
            if args:
                commands.append({
                    "offset": start,
                    "command": args[0].upper(),
                    "args": args[1:],
                    "raw": args,
                })
        else:
            line_end = data.find(b"\n", pos)
            if line_end < 0:
                line_end = len(data)
            line = data[pos:line_end].strip()
            pos = line_end + 1
            if not line:
                continue
            parts = line.decode("utf-8", "replace").split()
            if parts:
                commands.append({
                    "offset": start,
                    "command": parts[0].upper(),
                    "args": parts[1:],
                    "raw": parts,
                })
    return {"commands": commands, "command_count": len(commands),
            "truncated": truncated,
            "by_command": {name: sum(1 for c in commands
                                      if c["command"] == name)
                           for name in sorted({c["command"]
                                              for c in commands})}}


# ---------------------------------------------------------------------------
# E-mail: mbox do Thunderbird e .msg do Outlook


_MBOX_HEADER_RE = re.compile(
    rb"^(From|To|Cc|Subject|Date|Message-ID|X-Mozilla-Status):[ \t]*(.*)$",
    re.IGNORECASE | re.MULTILINE,
)


def parse_thunderbird_mbox(data: Any) -> dict[str, Any]:
    """Extrai mensagens de mbox do Thunderbird.

    Divide o arquivo nos separadores ``From <remetente> <data>``
    e lê os cabeçalhos de cada mensagem (remetente, destinatário,
    assunto, data, Message-ID, status do Mozilla) mais uma prévia
    do corpo (até 500 caracteres).
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise ValidationError("o mbox precisa ser bytes ou texto")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"o mbox excede o limite de {_MAX_BYTES} bytes")
    if not data.strip():
        raise ValidationError("o mbox está vazio")
    separators = [m.start() for m in
                  re.finditer(rb"^From [^\n]+\n", data, re.MULTILINE)]
    if not separators:
        raise ValidationError("nenhum separador mbox 'From ' encontrado")
    messages: list[dict[str, Any]] = []
    for i, start in enumerate(separators):
        end = separators[i + 1] if i + 1 < len(separators) else len(data)
        chunk = data[start:end]
        first_nl = chunk.find(b"\n")
        separator_line = chunk[:first_nl].decode("utf-8", "replace") \
            if first_nl >= 0 else ""
        body_start = first_nl + 1 if first_nl >= 0 else len(chunk)
        rest = chunk[body_start:]
        blank = rest.find(b"\n\n")
        header_block = rest if blank < 0 else rest[:blank]
        headers: dict[str, str] = {}
        for match in _MBOX_HEADER_RE.finditer(header_block):
            key = match.group(1).decode("ascii", "replace").lower()
            if key not in headers:
                headers[key] = match.group(2).decode("utf-8", "replace").strip()
        body = rest[blank + 2:blank + 502] if blank >= 0 else b""
        messages.append({
            "offset": start,
            "separator": separator_line,
            "headers": headers,
            "from": headers.get("from"),
            "to": headers.get("to"),
            "subject": headers.get("subject"),
            "date": headers.get("date"),
            "message_id": headers.get("message-id"),
            "body_preview": body.decode("utf-8", "replace").strip(),
            "size_bytes": len(chunk),
        })
    return {"messages": messages, "message_count": len(messages)}


_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_FATSECT = 0xFFFFFFFD


class _CompoundFile:
    """Leitor mínimo de Compound File Binary (OLE/CFB)."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or data[:8] != _CFB_SIG:
            raise ValidationError("assinatura Compound File inválida")
        self.data = data
        self.major = int.from_bytes(data[26:28], "little")
        if self.major == 3:
            self.sector_size = 512
            self.size_field = 4
        elif self.major == 4:
            self.sector_size = 4096
            self.size_field = 8
        else:
            raise ValidationError(f"versão CFB não suportada: {self.major}")
        if int.from_bytes(data[28:30], "little") != 0xFFFE:
            raise ValidationError("ordem de bytes CFB inválida")
        self.mini_sector_size = 1 << int.from_bytes(data[32:34], "little")
        self.num_fat = _u32le(data, 44)
        self.first_dir = _u32le(data, 48)
        self.mini_cutoff = _u32le(data, 56)
        self.first_minifat = _u32le(data, 60)
        self.num_minifat = _u32le(data, 64)
        self.first_difat = _u32le(data, 68)
        self.num_difat = _u32le(data, 72)
        self.difat = [int.from_bytes(data[76 + i * 4:80 + i * 4], "little")
                      for i in range(109)]
        self.fat = self._read_fat()
        self.directory = self._read_directory()
        self.minifat = self._read_minifat()

    def _sector(self, number: int) -> bytes:
        offset = 512 + number * self.sector_size
        if offset < 0 or offset + self.sector_size > len(self.data):
            raise ValidationError("setor CFB fora do arquivo")
        return self.data[offset:offset + self.sector_size]

    def _chain(self, start: int, fat: list[int]) -> list[int]:
        sectors: list[int] = []
        current = start
        seen: set[int] = set()
        while current not in (_ENDOFCHAIN, _FREESECT) and current not in seen:
            seen.add(current)
            if current >= len(fat):
                raise ValidationError("cadeia CFB inválida")
            sectors.append(current)
            current = fat[current]
            if len(sectors) > _MAX_PAGES:
                raise ValidationError("cadeia CFB longa demais")
        return sectors

    def _read_fat(self) -> list[int]:
        fat: list[int] = []
        sectors = [s for s in self.difat if s != _FREESECT]
        current = self.first_difat
        seen: set[int] = set()
        while current not in (_ENDOFCHAIN, _FREESECT) and current not in seen:
            seen.add(current)
            sectors.append(current)
            if len(self.data) < 512 + (current + 1) * self.sector_size:
                break
            difat_sector = self._sector(current)
            for i in range(self.sector_size // 4 - 1):
                value = int.from_bytes(
                    difat_sector[i * 4:i * 4 + 4], "little")
                if value != _FREESECT:
                    sectors.append(value)
            current = int.from_bytes(difat_sector[-4:], "little")
        for number in sectors[:max(1, self.num_fat)]:
            sector = self._sector(number)
            for i in range(self.sector_size // 4):
                fat.append(int.from_bytes(sector[i * 4:i * 4 + 4], "little"))
        return fat

    def _read_stream_sectors(self, start: int) -> bytes:
        out = bytearray()
        for number in self._chain(start, self.fat):
            out += self._sector(number)
        return bytes(out)

    def _read_directory(self) -> list[dict[str, Any]]:
        raw = self._read_stream_sectors(self.first_dir)
        entries: list[dict[str, Any]] = []
        for i in range(len(raw) // 128):
            entry = raw[i * 128:(i + 1) * 128]
            name_len = int.from_bytes(entry[64:66], "little")
            if name_len < 2 or name_len > 64:
                name = ""
            else:
                name = entry[:name_len - 2].decode("utf-16-le", "replace")
            entries.append({
                "id": i,
                "name": name,
                "type": entry[66],
                "left": _u32le(entry, 68),
                "right": _u32le(entry, 72),
                "child": _u32le(entry, 76),
                "start": _u32le(entry, 116),
                "size": int.from_bytes(entry[120:120 + self.size_field],
                                       "little"),
            })
        return entries

    def _read_minifat(self) -> list[int]:
        if self.first_minifat in (_ENDOFCHAIN, _FREESECT):
            return []
        raw = self._read_stream_sectors(self.first_minifat)
        return [int.from_bytes(raw[i * 4:i * 4 + 4], "little")
                for i in range(len(raw) // 4)]

    def read_stream(self, entry: dict[str, Any]) -> bytes:
        """Lê um stream (regular ou mini, conforme o tamanho)."""
        if entry["size"] == 0:
            return b""
        if entry["size"] < self.mini_cutoff:
            root = self.directory[0] if self.directory else None
            if root is None:
                raise ValidationError("sem entrada raiz no CFB")
            ministream = self._read_stream_sectors(root["start"])
            out = bytearray()
            for number in self._chain(entry["start"], self.minifat):
                start = number * self.mini_sector_size
                out += ministream[start:start + self.mini_sector_size]
            return bytes(out[:entry["size"]])
        raw = self._read_stream_sectors(entry["start"])
        return raw[:entry["size"]]

    def streams_by_name(self) -> dict[str, bytes]:
        """Todos os streams (tipo 2) por nome."""
        result: dict[str, bytes] = {}
        for entry in self.directory:
            if entry["type"] == 2 and entry["name"]:
                result[entry["name"]] = self.read_stream(entry)
        return result


def _filetime_to_iso(value: int) -> str | None:
    """FILETIME (100 ns desde 1601) para ISO 8601 UTC."""
    if value <= 0:
        return None
    try:
        seconds = value / 10_000_000 - 11644473600
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


_MSG_TEXT_PROPS = {
    "0037": "subject",
    "0C1A": "sender_name",
    "0C1F": "sender_email",
    "0E04": "display_to",
    "0E03": "display_cc",
    "1000": "body",
    "0070": "conversation_topic",
    "003D": "subject_prefix",
    "3707": "attach_filename",
}

_MSG_TIME_PROPS = {
    "0E06": "delivery_time",
    "0039": "client_submit_time",
    "3008": "last_modification_time",
}


def parse_outlook_msg(data: Any) -> dict[str, Any]:
    """Extrai mensagens de arquivos .msg do Outlook.

    Decodifica o Compound File Binary: diretório de streams,
    mini stream e streams de propriedades ``__substg1.0_*``.
    Textos ``001F`` são UTF-16LE, ``001E`` são ASCII, ``0040``
    são FILETIME e ``0102`` é binário. Anexos (storages
    ``__attach_version1.0_#*``) são listados com nome e tamanho.
    """
    data = _require_bytes(data, "o arquivo .msg")
    compound = _CompoundFile(data)
    streams = compound.streams_by_name()
    message: dict[str, Any] = {
        "subject": None, "sender_name": None, "sender_email": None,
        "display_to": None, "display_cc": None, "body": None,
        "conversation_topic": None, "subject_prefix": None,
        "delivery_time": None, "client_submit_time": None,
        "last_modification_time": None,
        "attachments": [],
    }
    for name, content in streams.items():
        match = re.match(r"^__substg1\.0_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})$",
                         name)
        if not match:
            continue
        prop_id, prop_type = match.group(1).upper(), match.group(2).upper()
        if prop_type == "001F":
            value: Any = content.decode("utf-16-le", "replace").rstrip("\x00")
        elif prop_type == "001E":
            value = content.decode("utf-8", "replace").rstrip("\x00")
        elif prop_type == "0040" and len(content) >= 8:
            value = _filetime_to_iso(int.from_bytes(content[:8], "little"))
        elif prop_type == "0003" and len(content) >= 4:
            value = int.from_bytes(content[:4], "little", signed=True)
        elif prop_type == "000B":
            value = bool(content[:1] != b"\x00") if content else False
        elif prop_type == "0102":
            value = content.hex()
        else:
            value = content.decode("utf-8", "replace").rstrip("\x00")
        if prop_id in _MSG_TEXT_PROPS:
            message[_MSG_TEXT_PROPS[prop_id]] = value
        elif prop_id in _MSG_TIME_PROPS:
            message[_MSG_TIME_PROPS[prop_id]] = value
    for entry in compound.directory:
        if entry["type"] == 1 and entry["name"].startswith("__attach_version1.0_"):
            attach: dict[str, Any] = {"name": None, "size_bytes": 0,
                                      "filename": None}
            child = entry["child"]
            children: list[dict[str, Any]] = []
            if child != _FREESECT:
                stack = [child]
                seen: set[int] = set()
                while stack:
                    current = stack.pop()
                    if current in seen or current >= len(compound.directory):
                        continue
                    seen.add(current)
                    node = compound.directory[current]
                    children.append(node)
                    if node["left"] != _FREESECT:
                        stack.append(node["left"])
                    if node["right"] != _FREESECT:
                        stack.append(node["right"])
            for node in children:
                if node["type"] != 2:
                    continue
                content = compound.read_stream(node)
                if node["name"].upper().endswith("_3707001F"):
                    attach["filename"] = content.decode(
                        "utf-16-le", "replace").rstrip("\x00")
                elif node["name"].upper().endswith("_3701000D"):
                    attach["size_bytes"] = len(content)
                    attach["name"] = attach["filename"]
            if attach["filename"] is None:
                attach["name"] = entry["name"]
            message["attachments"].append(attach)
    return message


# ---------------------------------------------------------------------------
# Bancos de mensagens (com autorização do dono)


def parse_signal_db(data: Any) -> dict[str, Any]:
    """Lê banco de mensagens do Signal (com autorização do dono).

    Espera um SQLite com a tabela ``messages`` (colunas ``_id``/
    ``id``, ``thread_id``, ``date``/``date_sent``, ``type`` e
    ``body``). Só deve ser usado no banco local do próprio dono
    dos dados; nada aqui descriptografa, contorna proteção ou
    acessa dados de terceiros.
    """
    data = _require_bytes(data, "o banco do Signal")
    with _sqlite_bytes(data, "o banco do Signal") as connection:
        tables = _sqlite_tables(connection)
        if "messages" not in tables:
            raise ValidationError(
                "banco do Signal sem tabela messages")
        columns = tables["messages"]
        selected = _pick_columns(
            columns, ["_id", "id", "thread_id", "date", "date_sent",
                      "type", "body", "source", "sourceDevice"])
        rows = _select_rows(connection, "messages", selected,
                            order=selected[0] if selected else None)
    messages: list[dict[str, Any]] = []
    for row in rows:
        date_value = row.get("date", row.get("date_sent"))
        messages.append({
            "id": row.get("_id", row.get("id")),
            "thread_id": row.get("thread_id"),
            "timestamp": _iso_from_ms(date_value),
            "type": row.get("type"),
            "body": row.get("body"),
            "source": row.get("source"),
        })
    return {"messages": messages, "message_count": len(messages)}


def parse_whatsapp_db(data: Any) -> dict[str, Any]:
    """Lê banco de mensagens do WhatsApp (com autorização do dono).

    Espera um SQLite ``msgstore.db`` com a tabela ``messages``
    (``_id``, ``key_remote_jid``, ``key_from_me``, ``data``,
    ``timestamp`` em ms, ``media_mime_type``/``media_size``) e,
    quando presente, a tabela ``chat`` com o assunto da conversa.
    Só deve ser usado no banco local do próprio dono dos dados;
    nada aqui descriptografa backup, contorna proteção ou acessa
    dados de terceiros.
    """
    data = _require_bytes(data, "o banco do WhatsApp")
    with _sqlite_bytes(data, "o banco do WhatsApp") as connection:
        tables = _sqlite_tables(connection)
        if "messages" not in tables:
            raise ValidationError(
                "banco do WhatsApp sem tabela messages")
        columns = tables["messages"]
        selected = _pick_columns(
            columns, ["_id", "key_remote_jid", "key_from_me", "data",
                      "timestamp", "media_mime_type", "media_size",
                      "media_name", "status"])
        rows = _select_rows(connection, "messages", selected,
                            order="_id" if "_id" in columns else None)
        subjects: dict[str, str] = {}
        if "chat" in tables:
            chat_columns = tables["chat"]
            chat_selected = _pick_columns(chat_columns, ["jid", "subject"])
            if chat_selected:
                for chat_row in _select_rows(connection, "chat",
                                             chat_selected):
                    if chat_row.get("jid"):
                        subjects[chat_row["jid"]] = chat_row.get("subject")
    messages: list[dict[str, Any]] = []
    for row in rows:
        jid = row.get("key_remote_jid")
        messages.append({
            "id": row.get("_id"),
            "jid": jid,
            "chat_subject": subjects.get(jid) if jid else None,
            "from_me": bool(row.get("key_from_me")) if row.get("key_from_me") is not None else None,
            "text": row.get("data"),
            "timestamp": _iso_from_ms(row.get("timestamp")),
            "media_mime_type": row.get("media_mime_type"),
            "media_size": row.get("media_size"),
            "media_name": row.get("media_name"),
            "status": row.get("status"),
        })
    return {"messages": messages, "message_count": len(messages)}


__all__ = [
    "parse_sqlite_freelist",
    "parse_sqlite_deleted_records",
    "parse_sqlite_wal_frames",
    "parse_sqlite_journal",
    "parse_leveldb_sstables",
    "parse_rocksdb_sstables",
    "parse_lmdb_pages",
    "parse_mysql_binlog",
    "parse_postgres_wal",
    "parse_mongo_oplog",
    "parse_redis_aof",
    "parse_thunderbird_mbox",
    "parse_outlook_msg",
    "parse_signal_db",
    "parse_whatsapp_db",
]
