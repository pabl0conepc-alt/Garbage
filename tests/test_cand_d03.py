"""Testes do lote D03 (grupo D): forense de hosts e sistemas.

Fixtures sintéticas em memória; nenhuma requisição sai para a
rede e nenhum disco real é acessado, exceto arquivos SQLite
temporários criados pelos próprios testes para gerar bytes
válidos de bancos, WAL e journal.
"""

import io
import json
import os
import random
import sqlite3
import struct
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import carving_cand_d1 as carve
from garbage_intel.modules import database_forensics as dbf
from garbage_intel.modules import forensic_timeline as tl
from garbage_intel.modules import local_app_artifacts_cand_d1 as apps

FILETIME_2024 = 133485408000000000  # 2024-01-01 00:00:00 UTC em FILETIME


def filetime(dt):
    """Converte datetime UTC para FILETIME."""
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    delta = dt - epoch
    return int(delta.total_seconds() * 10_000_000)


# ---------------------------------------------------------------------------
# Fixtures binárias


def png_bytes():
    """PNG mínimo válido: assinatura + IHDR + IEND."""

    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + b"\x00\x00\x00\x00"

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", b"\x00" * 13)
            + chunk(b"IEND", b""))


def zip_bytes(first_name="[Content_Types].xml"):
    """ZIP real em memória com o primeiro arquivo dado."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(first_name, "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
    return buffer.getvalue()


def sqlite_db_bytes(page_size=1024, rows=20, delete_from=10):
    """Banco SQLite real com freelist (linhas apagadas)."""
    descriptor, path = tempfile.mkstemp(suffix=".db")
    os.close(descriptor)
    try:
        conn = sqlite3.connect(path)
        conn.execute(f"PRAGMA page_size={page_size}")
        conn.execute("CREATE TABLE t(a TEXT, b INT)")
        for i in range(rows):
            conn.execute("INSERT INTO t VALUES (?, ?)", ("x" * 100, i))
        conn.commit()
        conn.execute("DELETE FROM t WHERE b>=?", (delete_from,))
        conn.commit()
        conn.close()
        with open(path, "rb") as handle:
            return handle.read()
    finally:
        os.unlink(path)


def sqlite_wal_bytes():
    """Bytes do arquivo -wal de um banco real (conexão aberta)."""
    descriptor, path = tempfile.mkstemp(suffix=".db")
    os.close(descriptor)
    try:
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE t(a TEXT)")
        conn.execute("INSERT INTO t VALUES ('hello world')")
        conn.commit()
        with open(path + "-wal", "rb") as handle:
            data = handle.read()
        conn.close()
        return data
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(path + suffix)
            except OSError:
                pass


def sqlite_journal_bytes():
    """Bytes do arquivo -journal de transação aberta (não commitada)."""
    descriptor, path = tempfile.mkstemp(suffix=".db")
    os.close(descriptor)
    try:
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE t(a TEXT)")
        conn.execute("INSERT INTO t VALUES ('x')")
        conn.commit()
        conn.execute("BEGIN")
        conn.execute("INSERT INTO t VALUES ('y')")
        with open(path + "-journal", "rb") as handle:
            data = handle.read()
        conn.rollback()
        conn.close()
        return data
    finally:
        for suffix in ("", "-journal"):
            try:
                os.unlink(path + suffix)
            except OSError:
                pass


def journal_bytes(committed=True, page_size=512):
    """Journal sintético no formato documentado (1 frame)."""
    sector = 512
    nonce = 0x12345678
    page = bytearray(page_size)
    page[0] = 0x0D
    page[100] = 0x2A
    total = nonce
    i = page_size - 200
    while i > 0:
        total = (total + page[i]) & 0xFFFFFFFF
        i -= 200
    header = bytearray(sector)
    if committed:
        header[0:8] = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
    struct.pack_into(">i", header, 8, 1)
    struct.pack_into(">I", header, 12, nonce)
    struct.pack_into(">I", header, 16, 2)
    struct.pack_into(">I", header, 20, sector)
    struct.pack_into(">I", header, 24, page_size)
    frame = struct.pack(">I", 2) + bytes(page) + struct.pack(">I", total)
    return bytes(header) + frame


def _varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _block(entries):
    """Monta um bloco LevelDB/RocksDB com compressão de prefixo."""
    out = bytearray()
    restarts = [0]
    last_key = b""
    for key, value in entries:
        shared = 0
        while (shared < len(last_key) and shared < len(key)
               and last_key[shared] == key[shared]):
            shared += 1
        out += _varint(shared)
        out += _varint(len(key) - shared)
        out += _varint(len(value))
        out += key[shared:]
        out += value
        last_key = key
    out += struct.pack("<I", restarts[0])
    out += struct.pack("<I", len(restarts))
    return bytes(out)


def _snappy_literal(data):
    """Codificador Snappy mínimo (só literais) para fixtures."""
    out = bytearray(_varint(len(data)))
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + 60]
        out.append(((len(chunk) - 1) << 2) | 0)
        out += chunk
        pos += len(chunk)
    return bytes(out)


def table_bytes(entries, snappy=False, rocksdb=False):
    """SSTable LevelDB/RocksDB sintética com um bloco de dados."""
    raw_entries = []
    for key, value in entries:
        if rocksdb:
            internal = key + struct.pack("<Q", (7 << 8) | 1)
            raw_entries.append((internal, value))
        else:
            raw_entries.append((key, value))
    data_block = _block(raw_entries)
    if snappy:
        stored = _snappy_literal(data_block)
        compression = 1
    else:
        stored = data_block
        compression = 0
    data_off = 0
    # O handle do bloco de dados aponta para os bytes armazenados
    # (comprimidos, quando há compressão).
    index_block = _block([(b"\xff", _varint(data_off)
                           + _varint(len(stored)))])
    index_off = len(stored) + 5
    meta_block = _block([])
    meta_off = index_off + len(index_block) + 5
    body = (stored + bytes([compression]) + b"\x00\x00\x00\x00"
            + index_block + b"\x00\x00\x00\x00\x00"
            + meta_block + b"\x00\x00\x00\x00\x00")
    footer = (_varint(meta_off) + _varint(len(meta_block))
              + _varint(index_off) + _varint(len(index_block)))
    footer += b"\x00" * (40 - len(footer))
    footer += struct.pack("<Q", 0xDB4775248B80FB57)
    return body + footer


def lmdb_bytes():
    """Arquivo LMDB sintético: 2 metapáginas + 1 folha."""
    page_size = 4096
    out = bytearray(page_size * 3)
    for number in (0, 1):
        base = number * page_size
        struct.pack_into("<Q", out, base, number)
        struct.pack_into("<H", out, base + 8, 0x08)  # P_META
        struct.pack_into("<H", out, base + 10, 16)
        struct.pack_into("<H", out, base + 12, page_size)
        struct.pack_into("<I", out, base + 16, 0xBEEFC0DE)
        struct.pack_into("<I", out, base + 20, 2)
        struct.pack_into("<Q", out, base + 32, page_size * 3)
        struct.pack_into("<Q", out, base + 136, 2)
        struct.pack_into("<Q", out, base + 144, 42)
    base = 2 * page_size
    struct.pack_into("<Q", out, base, 2)
    struct.pack_into("<H", out, base + 8, 0x02)  # P_LEAF
    struct.pack_into("<H", out, base + 10, 18)
    struct.pack_into("<H", out, base + 12, 32)
    struct.pack_into("<H", out, base + 16, 32)  # ponteiro do nó
    node = base + 32
    struct.pack_into("<H", out, node, 5)      # tamanho do valor
    struct.pack_into("<H", out, node + 2, 0)
    struct.pack_into("<H", out, node + 4, 0)  # flags
    struct.pack_into("<H", out, node + 6, 5)  # tamanho da chave
    out[node + 8:node + 13] = b"chave"
    out[node + 13:node + 18] = b"valor"
    return bytes(out)


def binlog_bytes():
    """Binlog MySQL sintético: format_description + query + rotate."""
    out = bytearray(b"\xfeBin")

    def event(event_type, body, timestamp=1704067200, server_id=1):
        size = 19 + len(body)
        header = struct.pack("<IBIIIH", timestamp, event_type, server_id,
                             size, 0, 0)
        return header + body

    fmt_body = struct.pack("<H", 4) + b"8.0.0".ljust(50, b"\x00") + \
        struct.pack("<IH B", 1704067200, 19, 0)
    out += event(15, fmt_body)
    query = b"SELECT 1"
    schema = b"test"
    status = b""
    query_body = (struct.pack("<IIBH H", 10, 0, len(schema), 0, len(status))
                  + status + schema + b"\x00" + query)
    out += event(2, query_body)
    out += event(4, struct.pack("<Q", 100) + b"binlog.000002\x00")
    return bytes(out)


_CRC32C_TABLE = []
for _i in range(256):
    _crc = _i
    for _ in range(8):
        _crc = (_crc >> 1) ^ (0x82F63B78 if _crc & 1 else 0)
    _CRC32C_TABLE.append(_crc)


def crc32c(data, crc=0xFFFFFFFF):
    """CRC-32C independente, para montar fixtures de WAL do PG."""
    for byte in data:
        crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def pg_wal_bytes():
    """WAL do PostgreSQL sintético com 2 registros e CRC válido."""
    out = bytearray()
    for xid, rmid, payload in ((100, 10, b"heap-data"),
                               (101, 11, b"btree-data!!")):
        total = 24 + len(payload)
        # Cabeçalho XLogRecord de 24 bytes: 2 bytes de padding entre
        # rmid (offset 17) e crc (offset 20).
        header = struct.pack(">IIQBBxxI", total, xid, 0, 0, rmid, 0)
        crc = crc32c(payload)
        crc = crc32c(header[:20], crc) ^ 0xFFFFFFFF
        header = struct.pack(">IIQBBxxI", total, xid, 0, 0, rmid, crc)
        record = header + payload
        out += record
        out += b"\x00" * ((8 - len(record) % 8) % 8)
    return bytes(out)


def bson_doc(fields):
    """Monta um documento BSON a partir de (tipo, nome, valor)."""
    body = bytearray()
    for kind, name, value in fields:
        body.append(kind)
        body += name.encode("utf-8") + b"\x00"
        if kind == 0x02:
            encoded = value.encode("utf-8")
            body += struct.pack("<i", len(encoded) + 1) + encoded + b"\x00"
        elif kind == 0x03:
            body += value
        elif kind == 0x08:
            body.append(1 if value else 0)
        elif kind == 0x10:
            body += struct.pack("<i", value)
        elif kind == 0x11:
            body += struct.pack("<Q", (value[0] << 32) | value[1])
        elif kind == 0x12:
            body += struct.pack("<q", value)
    total = 4 + len(body) + 1
    return struct.pack("<i", total) + bytes(body) + b"\x00"


def msg_bytes():
    """Arquivo .msg sintético (CFB v3) com assunto, remetente e corpo."""
    sector = 512
    mini = 64

    def dir_entry(name, entry_type, start, size, child=0xFFFFFFFF):
        raw = bytearray(128)
        encoded = name.encode("utf-16-le")
        raw[0:len(encoded)] = encoded
        struct.pack_into("<H", raw, 64, len(encoded) + 2)
        raw[66] = entry_type
        raw[67] = 1
        struct.pack_into("<I", raw, 68, 0xFFFFFFFF)
        struct.pack_into("<I", raw, 72, 0xFFFFFFFF)
        struct.pack_into("<I", raw, 76, child)
        struct.pack_into("<I", raw, 116, start)
        struct.pack_into("<I", raw, 120, size)
        return bytes(raw)

    subject = "Assunto teste".encode("utf-16-le")
    sender = "Fulano".encode("utf-16-le")
    body = "Ola mundo".encode("utf-16-le")
    ministream = bytearray(sector)
    ministream[0:len(subject)] = subject
    ministream[64:64 + len(sender)] = sender
    ministream[128:128 + len(body)] = body
    minifat = bytearray(sector)
    for i in range(128):
        struct.pack_into("<I", minifat, i * 4, 0xFFFFFFFE)
    directory = bytearray(sector)
    directory[0:128] = dir_entry("Root Entry", 5, 2, sector, child=1)
    directory[128:256] = dir_entry("__substg1.0_0037001F", 2, 0, len(subject))
    directory[256:384] = dir_entry("__substg1.0_0C1A001F", 2, 1, len(sender))
    directory[384:512] = dir_entry("__substg1.0_1000001F", 2, 2, len(body))
    fat = bytearray(sector)
    for i, value in enumerate([0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFE, 0xFFFFFFFE]):
        struct.pack_into("<I", fat, i * 4, value)
    for i in range(4, 128):
        struct.pack_into("<I", fat, i * 4, 0xFFFFFFFF)
    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", header, 24, 0x003E)
    struct.pack_into("<H", header, 26, 3)
    struct.pack_into("<H", header, 28, 0xFFFE)
    struct.pack_into("<H", header, 30, 9)
    struct.pack_into("<H", header, 32, 6)
    struct.pack_into("<I", header, 44, 1)
    struct.pack_into("<I", header, 48, 1)
    struct.pack_into("<I", header, 56, 4096)
    struct.pack_into("<I", header, 60, 3)
    struct.pack_into("<I", header, 64, 1)
    struct.pack_into("<I", header, 68, 0xFFFFFFFE)
    struct.pack_into("<I", header, 72, 0)
    struct.pack_into("<I", header, 76, 0)
    for i in range(1, 109):
        struct.pack_into("<I", header, 76 + i * 4, 0xFFFFFFFF)
    return (bytes(header) + bytes(fat) + bytes(directory)
            + bytes(ministream) + bytes(minifat))


def sqlite_bytes_for(table_sql, rows, table="t"):
    """Banco SQLite em bytes com uma tabela e linhas dadas."""
    descriptor, path = tempfile.mkstemp(suffix=".db")
    os.close(descriptor)
    try:
        conn = sqlite3.connect(path)
        conn.execute(table_sql)
        for row in rows:
            placeholders = ", ".join("?" * len(row))
            conn.execute(f"INSERT INTO {table} VALUES ({placeholders})", row)
        conn.commit()
        conn.close()
        with open(path, "rb") as handle:
            return handle.read()
    finally:
        os.unlink(path)


def mft_record_bytes(number=5, in_use=True):
    """Registro MFT sintético com $SI e $FN."""
    raw = bytearray(1024)
    raw[0:4] = b"FILE"
    struct.pack_into("<H", raw, 4, 42)
    struct.pack_into("<H", raw, 6, 3)
    struct.pack_into("<H", raw, 20, 56)
    struct.pack_into("<H", raw, 22, 0x01 if in_use else 0x00)
    struct.pack_into("<I", raw, 24, 200)
    struct.pack_into("<I", raw, 28, 1024)
    struct.pack_into("<I", raw, 44, number)
    return bytes(raw)


def events_at(*iso_times, source="host", kind="evento"):
    """Lista de eventos sintéticos com timestamps ISO dados."""
    return [{"timestamp": t, "source": source, "kind": kind,
             "description": f"evento {i}"}
            for i, t in enumerate(iso_times)]


# ---------------------------------------------------------------------------
# Carving


class CarveJpegTests(unittest.TestCase):
    def test_carve_jpeg_completo_e_incompleto(self):
        data = (b"\x00" * 10 + b"\xff\xd8\xff\xe0" + b"IMGDATA" + b"\xff\xd9"
                + b"\x00" * 5 + b"\xff\xd8\xff\xe0" + b"SEM-FIM")
        result = carve.carve_jpeg_files(data)
        self.assertEqual(result["hit_count"], 2)
        first, second = result["hits"]
        self.assertEqual(first["offset"], 10)
        self.assertTrue(first["complete"])
        self.assertEqual(first["size_bytes"], 4 + 7 + 2)
        self.assertEqual(len(first["sha256"]), 64)
        self.assertFalse(second["complete"])
        self.assertEqual(second["end_offset"], len(data))

    def test_carve_jpeg_sem_assinatura_e_tipo_invalido(self):
        self.assertEqual(carve.carve_jpeg_files(b"sem nada aqui")["hit_count"], 0)
        with self.assertRaises(ValidationError):
            carve.carve_jpeg_files("texto")
        with self.assertRaises(ValidationError):
            carve.carve_jpeg_files(b"x", max_hits=0)


class CarvePngTests(unittest.TestCase):
    def test_carve_png_valido(self):
        data = b"lixo" + png_bytes() + b"lixo"
        result = carve.carve_png_files(data)
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertEqual(hit["offset"], 4)
        self.assertTrue(hit["complete"])
        self.assertEqual(hit["chunk_count"], 2)
        self.assertEqual(hit["size_bytes"], len(png_bytes()))

    def test_carve_png_truncado(self):
        result = carve.carve_png_files(png_bytes()[:20])
        self.assertEqual(result["hit_count"], 1)
        self.assertFalse(result["hits"][0]["complete"])

    def test_carve_png_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_png_files(None)


class CarvePdfTests(unittest.TestCase):
    def test_carve_pdf_com_versao(self):
        data = b"xx%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\nzz"
        result = carve.carve_pdf_files(data)
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertEqual(hit["offset"], 2)
        self.assertEqual(hit["version"], "1.7")
        self.assertTrue(hit["complete"])

    def test_carve_pdf_sem_eof(self):
        result = carve.carve_pdf_files(b"%PDF-2.0\nconteudo sem fim")
        self.assertFalse(result["hits"][0]["complete"])

    def test_carve_pdf_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            carve.carve_pdf_files(123)


class CarveZipTests(unittest.TestCase):
    def test_carve_zip_real(self):
        data = b"prefixo" + zip_bytes() + b"sufixo"
        result = carve.carve_zip_archives(data)
        # Um cabeçalho local por arquivo dentro do ZIP.
        self.assertEqual(result["hit_count"], 2)
        first, second = result["hits"]
        self.assertEqual(first["offset"], 7)
        self.assertEqual(first["first_file"], "[Content_Types].xml")
        self.assertTrue(first["complete"])
        self.assertEqual(first["size_bytes"], len(zip_bytes()))
        self.assertEqual(second["first_file"], "word/document.xml")
        self.assertTrue(second["complete"])

    def test_carve_zip_somente_cabecalho_local(self):
        local = (b"PK\x03\x04" + b"\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00"
                 + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                 + struct.pack("<H", 5) + struct.pack("<H", 0) + b"a.txt")
        result = carve.carve_zip_archives(local + b"conteudo")
        self.assertEqual(result["hit_count"], 1)
        self.assertFalse(result["hits"][0]["complete"])
        self.assertEqual(result["hits"][0]["first_file"], "a.txt")

    def test_carve_zip_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_zip_archives(123)
        with self.assertRaises(ValidationError):
            carve.carve_zip_archives(None)


class CarveSqliteTests(unittest.TestCase):
    def test_carve_sqlite_real(self):
        data = sqlite_db_bytes()
        result = carve.carve_sqlite_databases(b"xx" + data + b"yy")
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertEqual(hit["offset"], 2)
        self.assertEqual(hit["page_size"], 1024)
        self.assertTrue(hit["complete"])
        self.assertTrue(hit["header_valid"])

    def test_carve_sqlite_cabecalho_truncado(self):
        result = carve.carve_sqlite_databases(b"SQLite format 3\x00curto")
        self.assertEqual(result["hit_count"], 1)
        self.assertFalse(result["hits"][0]["complete"])

    def test_carve_sqlite_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            carve.carve_sqlite_databases("nao-bytes")


class CarveEvtxTests(unittest.TestCase):
    def test_carve_evtx_chunk_valido(self):
        chunk = bytearray(65536)
        chunk[0:8] = b"ElfChnk\x00"
        struct.pack_into("<I", chunk, 8, 65536)
        result = carve.carve_evtx_records(b"xx" + bytes(chunk))
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertTrue(hit["complete"])
        self.assertTrue(hit["chunk_valid"])
        self.assertEqual(hit["chunk_size"], 65536)

    def test_carve_evtx_tamanho_invalido(self):
        chunk = bytearray(1024)
        chunk[0:8] = b"ElfChnk\x00"
        struct.pack_into("<I", chunk, 8, 12345)
        result = carve.carve_evtx_records(bytes(chunk))
        self.assertFalse(result["hits"][0]["chunk_valid"])

    def test_carve_evtx_sem_assinatura(self):
        self.assertEqual(carve.carve_evtx_records(b"nada")["hit_count"], 0)


class CarveRegistryTests(unittest.TestCase):
    def test_carve_registry_hive_valido(self):
        data = bytearray(8192)
        data[0:4] = b"regf"
        struct.pack_into("<I", data, 4, 7)
        struct.pack_into("<I", data, 8, 7)
        data[0x1000:0x1004] = b"hbin"
        result = carve.carve_registry_hives(bytes(data))
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertTrue(hit["has_hbin"])
        self.assertTrue(hit["sequences_match"])
        self.assertEqual(hit["sequence_primary"], 7)

    def test_carve_registry_sem_hbin(self):
        data = bytearray(8192)
        data[0:4] = b"regf"
        result = carve.carve_registry_hives(bytes(data))
        self.assertFalse(result["hits"][0]["has_hbin"])
        self.assertFalse(result["hits"][0]["complete"])

    def test_carve_registry_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_registry_hives(42)


class CarveMftTests(unittest.TestCase):
    def test_carve_mft_valido(self):
        data = b"\x00" * 100 + mft_record_bytes(number=42)
        result = carve.carve_mft_records(data)
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertEqual(hit["record_number"], 42)
        self.assertTrue(hit["in_use"])
        self.assertTrue(hit["header_valid"])
        self.assertEqual(hit["size_bytes"], 1024)

    def test_carve_mft_invalido(self):
        raw = bytearray(mft_record_bytes())
        struct.pack_into("<I", raw, 28, 100)  # alocado não múltiplo de 512
        result = carve.carve_mft_records(bytes(raw))
        self.assertFalse(result["hits"][0]["header_valid"])

    def test_carve_mft_entrada_invalida(self):
        with self.assertRaises(ValidationError):
            carve.carve_mft_records(None)


class CarveEmailTests(unittest.TestCase):
    def test_carve_email_mbox(self):
        data = (b"From remetente@exemplo.com Sat Jan  1 00:00:00 2024\n"
                b"From: remetente@exemplo.com\nTo: destino@exemplo.com\n"
                b"Subject: Oi\nDate: Sat, 1 Jan 2024 00:00:00 +0000\n\n"
                b"corpo da mensagem\n"
                b"From outro@exemplo.com Sun Jan  2 00:00:00 2024\n"
                b"Subject: Segundo\n\nsegundo corpo\n")
        result = carve.carve_email_messages(data)
        self.assertEqual(result["hit_count"], 2)
        first = result["hits"][0]
        self.assertEqual(first["headers"]["subject"], "Oi")
        self.assertEqual(first["headers"]["from"], "remetente@exemplo.com")
        self.assertIn("corpo da mensagem", first["body_preview"])
        self.assertTrue(first["mbox_separator"])
        self.assertEqual(result["hits"][1]["headers"]["subject"], "Segundo")

    def test_carve_email_sem_mensagem(self):
        self.assertEqual(
            carve.carve_email_messages(b"texto sem cabecalhos")["hit_count"], 0)

    def test_carve_email_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_email_messages(3.14)


class CarveOfficeTests(unittest.TestCase):
    def test_carve_office_ooxml(self):
        data = b"xx" + zip_bytes() + b"yy"
        result = carve.carve_office_documents(data)
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertEqual(hit["format"], "ooxml")
        self.assertTrue(hit["complete"])

    def test_carve_office_ole(self):
        data = b"xx" + b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100
        result = carve.carve_office_documents(data)
        self.assertEqual(result["hit_count"], 1)
        self.assertEqual(result["hits"][0]["format"], "ole")

    def test_carve_office_zip_comum_nao_e_office(self):
        data = zip_bytes(first_name="planilha.txt")
        self.assertEqual(carve.carve_office_documents(data)["hit_count"], 0)

    def test_carve_office_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_office_documents("texto")


class CarveDeletedDirectoriesTests(unittest.TestCase):
    def _fat_entry(self, name11, attr=0x20, cluster=5, size=1234,
                   deleted=False):
        entry = bytearray(32)
        raw = bytearray(name11, "ascii")
        if deleted:
            raw[0] = 0xE5
        entry[0:11] = raw
        entry[11] = attr
        struct.pack_into("<H", entry, 26, cluster)
        struct.pack_into("<I", entry, 28, size)
        return bytes(entry)

    def test_carve_deleted_directory(self):
        data = b"\x00" * 64 + self._fat_entry("ARQUIVO TXT", deleted=True)
        result = carve.carve_deleted_directories(data)
        self.assertEqual(result["hit_count"], 1)
        hit = result["hits"][0]
        self.assertTrue(hit["deleted"])
        # O primeiro caractere se perde com o 0xE5 e vira "?".
        self.assertEqual(hit["name"], "?RQUIVO.TXT")
        self.assertEqual(hit["cluster"], 5)
        self.assertEqual(hit["file_size"], 1234)

    def test_carve_directory_ativa(self):
        data = self._fat_entry("PASTA      ", attr=0x10)
        result = carve.carve_deleted_directories(data)
        self.assertEqual(result["hit_count"], 1)
        self.assertFalse(result["hits"][0]["deleted"])
        self.assertEqual(result["hits"][0]["kind"], "directory")

    def test_carve_deleted_directories_zeros(self):
        self.assertEqual(
            carve.carve_deleted_directories(b"\x00" * 1024)["hit_count"], 0)

    def test_carve_deleted_directories_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_deleted_directories(None)


class CarveFragmentTests(unittest.TestCase):
    def test_carve_fragment_com_offsets_e_lacuna(self):
        result = carve.carve_fragment_reassembly([
            {"data": b"AAAA", "offset": 0},
            {"data": b"BBBB", "offset": 8},
        ])
        self.assertEqual(result["assembled"], b"AAAA\x00\x00\x00\x00BBBB")
        self.assertFalse(result["complete"])
        self.assertEqual(result["gaps"], [{"offset": 4, "size_bytes": 4}])

    def test_carve_fragment_sem_offsets_sobreposicao(self):
        result = carve.carve_fragment_reassembly(
            [b"abcdefgh", b"efghijkl", b"xyz"], min_overlap=4)
        self.assertEqual(result["assembled"], b"abcdefghijklxyz")
        self.assertFalse(result["complete"])  # sobrou fragmento sem encaixe

    def test_carve_fragment_sem_offsets_completo(self):
        result = carve.carve_fragment_reassembly(
            [b"abcdefgh", b"efghijkl"], min_overlap=4)
        self.assertEqual(result["assembled"], b"abcdefghijkl")
        self.assertTrue(result["complete"])

    def test_carve_fragment_vazio_e_invalido(self):
        result = carve.carve_fragment_reassembly([])
        self.assertEqual(result["assembled"], b"")
        self.assertTrue(result["complete"])
        with self.assertRaises(ValidationError):
            carve.carve_fragment_reassembly("nao-lista")
        with self.assertRaises(ValidationError):
            carve.carve_fragment_reassembly([123])
        with self.assertRaises(ValidationError):
            carve.carve_fragment_reassembly([b"abc"], min_overlap=0)


class CarveEntropyTests(unittest.TestCase):
    def test_carve_entropy_regioes(self):
        rng = random.Random(42)
        high = rng.randbytes(2048)
        low = b"A" * 1024
        data = low + high + low
        result = carve.carve_entropy_scan(data, window_size=512, step=512)
        self.assertEqual(result["region_count"], 1)
        region = result["regions"][0]
        self.assertEqual(region["offset"], 1024)
        self.assertEqual(region["size_bytes"], 2048)
        self.assertEqual(region["window_count"], 4)
        self.assertGreaterEqual(region["max_entropy"], 7.5)

    def test_carve_entropy_texto_baixo(self):
        result = carve.carve_entropy_scan(b"hello world " * 100)
        self.assertEqual(result["region_count"], 0)

    def test_carve_entropy_parametros_invalidos(self):
        with self.assertRaises(ValidationError):
            carve.carve_entropy_scan(b"x" * 100, window_size=8)
        with self.assertRaises(ValidationError):
            carve.carve_entropy_scan(b"x" * 100, threshold=9.0)
        with self.assertRaises(ValidationError):
            carve.carve_entropy_scan("texto")


class CarveDedupTests(unittest.TestCase):
    def test_carve_deduplicate_hits(self):
        hits = [
            {"type": "jpeg", "offset": 10, "size_bytes": 100,
             "sha256": "a" * 64},
            {"type": "jpeg", "offset": 10, "size_bytes": 100,
             "sha256": "a" * 64},
            {"type": "png", "offset": 200, "size_bytes": 50,
             "sha256": "b" * 64},
            {"type": "png", "offset": 300, "size_bytes": 50},
            {"type": "png", "offset": 300, "size_bytes": 50},
        ]
        result = carve.carve_deduplicate_hits(hits)
        self.assertEqual(result["hit_count"], 3)
        self.assertEqual(result["duplicates_removed"], 2)

    def test_carve_deduplicate_hits_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_deduplicate_hits("nao-lista")
        with self.assertRaises(ValidationError):
            carve.carve_deduplicate_hits([42])


class CarveConfidenceTests(unittest.TestCase):
    def test_carve_confidence_score_alta(self):
        hit = {"type": "jpeg", "offset": 10, "size_bytes": 100,
               "sha256": "a" * 64, "complete": True, "header_valid": True}
        result = carve.carve_confidence_score(hit)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["level"], "alta")
        self.assertIn("início e fim localizados", result["reasons"])

    def test_carve_confidence_score_baixa(self):
        result = carve.carve_confidence_score({"type": "desconhecido"})
        self.assertEqual(result["level"], "baixa")
        self.assertLess(result["score"], 50)

    def test_carve_confidence_score_invalido(self):
        with self.assertRaises(ValidationError):
            carve.carve_confidence_score(["nao-dict"])


# ---------------------------------------------------------------------------
# Forense de bancos de dados


class SqliteFreelistTests(unittest.TestCase):
    def test_parse_sqlite_freelist_real(self):
        data = sqlite_db_bytes()
        result = dbf.parse_sqlite_freelist(data)
        self.assertEqual(result["page_size"], 1024)
        self.assertEqual(result["freelist_total_pages"], 1)
        self.assertEqual(result["free_page_count"], 1)
        self.assertTrue(result["freelist_matches_header"])
        self.assertEqual(result["trunk_pages"], [5])

    def test_parse_sqlite_freelist_sem_freelist(self):
        data = sqlite_bytes_for(
            "CREATE TABLE t(a TEXT)", [("x",), ("y",)])
        result = dbf.parse_sqlite_freelist(data)
        self.assertEqual(result["freelist_total_pages"], 0)
        self.assertEqual(result["free_page_count"], 0)

    def test_parse_sqlite_freelist_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_freelist(b"nao-e-sqlite")
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_freelist(b"SQLite format 3\x00" + b"\x00" * 84)


class SqliteDeletedRecordsTests(unittest.TestCase):
    def test_parse_sqlite_deleted_records_freeblock_sintetico(self):
        data = bytearray(sqlite_db_bytes())
        page_size = 1024
        # Página 3 é folha de tabela: cria um freeblock artificial.
        base = 2 * page_size
        struct.pack_into(">H", data, base + 1, 100)  # primeiro freeblock
        struct.pack_into(">H", data, base + 100, 0)  # próximo = 0
        struct.pack_into(">H", data, base + 102, 40)  # tamanho = 40
        result = dbf.parse_sqlite_deleted_records(bytes(data))
        freeblocks = [r for r in result["records"]
                      if r["kind"] == "freeblock"]
        self.assertTrue(freeblocks)
        block = freeblocks[0]
        self.assertEqual(block["page"], 3)
        self.assertEqual(block["offset_in_page"], 100)
        self.assertEqual(block["size_bytes"], 40)

    def test_parse_sqlite_deleted_records_banco_real(self):
        result = dbf.parse_sqlite_deleted_records(sqlite_db_bytes())
        self.assertIn("records", result)
        self.assertEqual(result["page_size"], 1024)

    def test_parse_sqlite_deleted_records_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_deleted_records("texto")


class SqliteWalTests(unittest.TestCase):
    def test_parse_sqlite_wal_frames_real(self):
        data = sqlite_wal_bytes()
        result = dbf.parse_sqlite_wal_frames(data)
        self.assertEqual(result["page_size"], 4096)
        self.assertTrue(result["header_checksum_ok"])
        self.assertGreaterEqual(result["frame_count"], 1)
        self.assertGreaterEqual(result["commit_frame_count"], 1)
        for frame in result["frames"]:
            self.assertTrue(frame["salt_ok"])
            self.assertTrue(frame["checksum_ok"])
            self.assertFalse(frame["truncated"])

    def test_parse_sqlite_wal_frames_truncado(self):
        data = sqlite_wal_bytes()[:100]
        result = dbf.parse_sqlite_wal_frames(data)
        self.assertTrue(result["frames"][-1]["truncated"])

    def test_parse_sqlite_wal_frames_magic_invalida(self):
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_wal_frames(b"\x00" * 64)
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_wal_frames(b"curto")


class SqliteJournalTests(unittest.TestCase):
    def test_parse_sqlite_journal_real(self):
        data = sqlite_journal_bytes()
        result = dbf.parse_sqlite_journal(data)
        self.assertFalse(result["committed"])  # transação aberta
        self.assertEqual(result["page_size"], 4096)
        self.assertEqual(result["sector_size"], 512)
        self.assertGreaterEqual(result["frame_count"], 1)
        for frame in result["frames"]:
            self.assertTrue(frame["checksum_ok"])

    def test_parse_sqlite_journal_commitado_sintetico(self):
        data = journal_bytes(committed=True)
        result = dbf.parse_sqlite_journal(data)
        self.assertTrue(result["committed"])
        self.assertEqual(result["frame_count"], 1)
        self.assertEqual(result["frames"][0]["page_number"], 2)
        self.assertTrue(result["frames"][0]["checksum_ok"])
        self.assertEqual(result["trailing_bytes"], 0)

    def test_parse_sqlite_journal_magic_invalida(self):
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_journal(b"\x01" * 64)
        with self.assertRaises(ValidationError):
            dbf.parse_sqlite_journal(b"curto")


class LeveldbTests(unittest.TestCase):
    def test_parse_leveldb_sstables(self):
        data = table_bytes([(b"chave1", b"valor1"), (b"chave2", b"valor2")])
        result = dbf.parse_leveldb_sstables(data)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["block_count"], 1)
        self.assertEqual(result["entries"][0]["key"], "chave1")
        self.assertEqual(result["entries"][0]["value"], "valor1")
        self.assertEqual(result["entries"][1]["key"], "chave2")

    def test_parse_leveldb_sstables_snappy(self):
        data = table_bytes([(b"abc", b"defgh")], snappy=True)
        result = dbf.parse_leveldb_sstables(data)
        self.assertEqual(result["entry_count"], 1)
        self.assertEqual(result["entries"][0]["key"], "abc")
        self.assertEqual(result["entries"][0]["value"], "defgh")
        self.assertTrue(result["entries"][0]["compressed"])

    def test_parse_leveldb_sstables_prefixo(self):
        data = table_bytes([(b"usuario:1", b"a"), (b"usuario:2", b"b"),
                            (b"usuario:10", b"c")])
        result = dbf.parse_leveldb_sstables(data)
        keys = [e["key"] for e in result["entries"]]
        self.assertEqual(keys, ["usuario:1", "usuario:2", "usuario:10"])

    def test_parse_leveldb_sstables_magic_invalida(self):
        with self.assertRaises(ValidationError):
            dbf.parse_leveldb_sstables(b"\x00" * 100)
        with self.assertRaises(ValidationError):
            dbf.parse_leveldb_sstables(b"curto")


class RocksdbTests(unittest.TestCase):
    def test_parse_rocksdb_sstables(self):
        data = table_bytes([(b"chave", b"valor")], rocksdb=True)
        result = dbf.parse_rocksdb_sstables(data)
        self.assertEqual(result["entry_count"], 1)
        entry = result["entries"][0]
        self.assertEqual(entry["key"], "chave")
        self.assertEqual(entry["value"], "valor")
        self.assertEqual(entry["sequence"], 7)
        self.assertEqual(entry["value_type"], "value")
        self.assertEqual(result["format"], "rocksdb")

    def test_parse_rocksdb_sstables_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_rocksdb_sstables(b"\x00" * 100)


class LmdbTests(unittest.TestCase):
    def test_parse_lmdb_pages(self):
        result = dbf.parse_lmdb_pages(lmdb_bytes())
        self.assertIsNotNone(result["meta"])
        self.assertEqual(result["meta"]["version"], 2)
        self.assertEqual(result["meta"]["txnid"], 42)
        self.assertEqual(result["page_count"], 3)
        self.assertEqual(result["entry_count"], 1)
        entry = result["entries"][0]
        self.assertEqual(entry["key"], "chave")
        self.assertEqual(entry["value"], "valor")
        kinds = [p["kind"] for p in result["pages"]]
        self.assertEqual(kinds, ["meta", "meta", "leaf"])

    def test_parse_lmdb_pages_magic_invalida(self):
        data = bytearray(lmdb_bytes())
        struct.pack_into("<I", data, 16, 0xDEADBEEF)
        with self.assertRaises(ValidationError):
            dbf.parse_lmdb_pages(bytes(data))

    def test_parse_lmdb_pages_curto(self):
        with self.assertRaises(ValidationError):
            dbf.parse_lmdb_pages(b"\x00" * 100)


class MysqlBinlogTests(unittest.TestCase):
    def test_parse_mysql_binlog(self):
        result = dbf.parse_mysql_binlog(binlog_bytes())
        self.assertEqual(result["event_count"], 3)
        types = [e["type_name"] for e in result["events"]]
        self.assertEqual(types, ["format_description", "query", "rotate"])
        query = result["events"][1]
        self.assertEqual(query["query"], "SELECT 1")
        self.assertEqual(query["schema"], "test")
        self.assertEqual(query["thread_id"], 10)
        rotate = result["events"][2]
        self.assertEqual(rotate["next_file"], "binlog.000002")
        fmt = result["events"][0]
        self.assertEqual(fmt["server_version"], "8.0.0")

    def test_parse_mysql_binlog_magic_invalida(self):
        with self.assertRaises(ValidationError):
            dbf.parse_mysql_binlog(b"\x00\x00\x00\x00eventos")
        with self.assertRaises(ValidationError):
            dbf.parse_mysql_binlog(b"curto")


class PostgresWalTests(unittest.TestCase):
    def test_parse_postgres_wal(self):
        result = dbf.parse_postgres_wal(pg_wal_bytes())
        self.assertEqual(result["record_count"], 2)
        first, second = result["records"]
        self.assertEqual(first["xid"], 100)
        self.assertEqual(first["rmgr"], "heap")
        self.assertTrue(first["crc_ok"])
        self.assertEqual(second["xid"], 101)
        self.assertEqual(second["rmgr"], "btree")
        self.assertTrue(second["crc_ok"])

    def test_parse_postgres_wal_crc_invalido(self):
        data = bytearray(pg_wal_bytes())
        data[30] ^= 0xFF  # corrompe o payload do primeiro registro
        result = dbf.parse_postgres_wal(bytes(data))
        self.assertFalse(result["records"][0]["crc_ok"])

    def test_parse_postgres_wal_vazio(self):
        result = dbf.parse_postgres_wal(b"")
        self.assertEqual(result["record_count"], 0)


class MongoOplogTests(unittest.TestCase):
    def test_parse_mongo_oplog_bson(self):
        inner = bson_doc([(0x02, "_id", "abc"), (0x02, "nome", "teste")])
        doc = bson_doc([
            (0x11, "ts", (1704067200, 1)),
            (0x02, "op", "i"),
            (0x02, "ns", "db.colecao"),
            (0x03, "o", inner),
        ])
        result = dbf.parse_mongo_oplog(doc)
        self.assertEqual(result["op_count"], 1)
        op = result["ops"][0]
        self.assertEqual(op["op"], "i")
        self.assertEqual(op["ns"], "db.colecao")
        self.assertEqual(op["timestamp"], "2024-01-01T00:00:00Z")
        self.assertEqual(op["doc"]["nome"], "teste")
        self.assertEqual(result["by_op"], {"i": 1})

    def test_parse_mongo_oplog_json(self):
        data = json.dumps([{"op": "u", "ns": "db.c",
                            "ts": {"seconds": 1704067200},
                            "o": {"$set": {"x": 1}}}]).encode()
        result = dbf.parse_mongo_oplog(data)
        self.assertEqual(result["op_count"], 1)
        self.assertEqual(result["ops"][0]["op"], "u")

    def test_parse_mongo_oplog_jsonl(self):
        data = (b'{"op": "d", "ns": "db.c"}\n'
                b'{"op": "i", "ns": "db.c"}\n')
        result = dbf.parse_mongo_oplog(data)
        self.assertEqual(result["op_count"], 2)

    def test_parse_mongo_oplog_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_mongo_oplog(b"")
        with self.assertRaises(ValidationError):
            dbf.parse_mongo_oplog(b"\x05\x00\x00\x00\xff")
        with self.assertRaises(ValidationError):
            dbf.parse_mongo_oplog(123)


class RedisAofTests(unittest.TestCase):
    def test_parse_redis_aof_resp(self):
        data = (b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalor\r\n"
                b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"
                b"*1\r\n$4\r\nPING\r\n")
        result = dbf.parse_redis_aof(data)
        self.assertEqual(result["command_count"], 3)
        self.assertEqual(result["commands"][0]["command"], "SET")
        self.assertEqual(result["commands"][0]["args"], ["key", "valor"])
        self.assertEqual(result["commands"][1]["command"], "GET")
        self.assertEqual(result["by_command"], {"GET": 1, "PING": 1, "SET": 1})
        self.assertFalse(result["truncated"])

    def test_parse_redis_aof_inline_e_truncado(self):
        data = b"PING\r\n*2\r\n$3\r\nGET\r\n"
        result = dbf.parse_redis_aof(data)
        self.assertEqual(result["command_count"], 1)
        self.assertEqual(result["commands"][0]["command"], "PING")
        self.assertTrue(result["truncated"])

    def test_parse_redis_aof_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_redis_aof(b"   ")
        with self.assertRaises(ValidationError):
            dbf.parse_redis_aof(b"*x\r\n")


class ThunderbirdMboxTests(unittest.TestCase):
    def test_parse_thunderbird_mbox(self):
        data = (b"From a@exemplo.com Mon Jan  1 00:00:00 2024\n"
                b"From: a@exemplo.com\nTo: b@exemplo.com\n"
                b"Subject: Primeiro\nDate: Mon, 1 Jan 2024 00:00:00 +0000\n"
                b"Message-ID: <1@exemplo.com>\n\ncorpo um\n"
                b"From c@exemplo.com Tue Jan  2 00:00:00 2024\n"
                b"From: c@exemplo.com\nSubject: Segundo\n\ncorpo dois\n")
        result = dbf.parse_thunderbird_mbox(data)
        self.assertEqual(result["message_count"], 2)
        first = result["messages"][0]
        self.assertEqual(first["subject"], "Primeiro")
        self.assertEqual(first["from"], "a@exemplo.com")
        self.assertEqual(first["message_id"], "<1@exemplo.com>")
        self.assertEqual(first["body_preview"], "corpo um")
        self.assertEqual(result["messages"][1]["subject"], "Segundo")

    def test_parse_thunderbird_mbox_texto(self):
        data = ("From a@exemplo.com Mon Jan  1 00:00:00 2024\n"
                "Subject: Texto\n\ncorpo\n")
        result = dbf.parse_thunderbird_mbox(data)
        self.assertEqual(result["message_count"], 1)

    def test_parse_thunderbird_mbox_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_thunderbird_mbox(b"sem separadores")
        with self.assertRaises(ValidationError):
            dbf.parse_thunderbird_mbox(b"")


class OutlookMsgTests(unittest.TestCase):
    def test_parse_outlook_msg(self):
        result = dbf.parse_outlook_msg(msg_bytes())
        self.assertEqual(result["subject"], "Assunto teste")
        self.assertEqual(result["sender_name"], "Fulano")
        self.assertEqual(result["body"], "Ola mundo")
        self.assertEqual(result["attachments"], [])

    def test_parse_outlook_msg_assinatura_invalida(self):
        with self.assertRaises(ValidationError):
            dbf.parse_outlook_msg(b"\x00" * 1024)
        with self.assertRaises(ValidationError):
            dbf.parse_outlook_msg(b"curto")


class SignalDbTests(unittest.TestCase):
    def test_parse_signal_db(self):
        data = sqlite_bytes_for(
            "CREATE TABLE messages(_id INTEGER, thread_id INTEGER, "
            "date INTEGER, type INTEGER, body TEXT)",
            [(1, 10, 1704067200000, 1, "ola signal"),
             (2, 10, 1704067260000, 2, "resposta")],
            table="messages")
        result = dbf.parse_signal_db(data)
        self.assertEqual(result["message_count"], 2)
        first = result["messages"][0]
        self.assertEqual(first["body"], "ola signal")
        self.assertEqual(first["timestamp"], "2024-01-01T00:00:00Z")
        self.assertEqual(first["thread_id"], 10)

    def test_parse_signal_db_sem_tabela(self):
        data = sqlite_bytes_for("CREATE TABLE outra(a TEXT)", [("x",)],
                                table="outra")
        with self.assertRaises(ValidationError):
            dbf.parse_signal_db(data)

    def test_parse_signal_db_invalido(self):
        with self.assertRaises(ValidationError):
            dbf.parse_signal_db(b"nao-e-sqlite")


class WhatsappDbTests(unittest.TestCase):
    def test_parse_whatsapp_db(self):
        descriptor, path = tempfile.mkstemp(suffix=".db")
        os.close(descriptor)
        try:
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE messages(_id INTEGER, "
                         "key_remote_jid TEXT, key_from_me INTEGER, "
                         "data TEXT, timestamp INTEGER)")
            conn.execute("CREATE TABLE chat(jid TEXT, subject TEXT)")
            conn.execute("INSERT INTO messages VALUES (1, '5511999999999@s.whatsapp.net', 1, 'oi', 1704067200000)")
            conn.execute("INSERT INTO chat VALUES ('5511999999999@s.whatsapp.net', 'Maria')")
            conn.commit()
            conn.close()
            with open(path, "rb") as handle:
                data = handle.read()
        finally:
            os.unlink(path)
        result = dbf.parse_whatsapp_db(data)
        self.assertEqual(result["message_count"], 1)
        message = result["messages"][0]
        self.assertEqual(message["text"], "oi")
        self.assertTrue(message["from_me"])
        self.assertEqual(message["timestamp"], "2024-01-01T00:00:00Z")
        self.assertEqual(message["chat_subject"], "Maria")

    def test_parse_whatsapp_db_sem_tabela(self):
        data = sqlite_bytes_for("CREATE TABLE outra(a TEXT)", [("x",)],
                                table="outra")
        with self.assertRaises(ValidationError):
            dbf.parse_whatsapp_db(data)


# ---------------------------------------------------------------------------
# Linha do tempo forense


class SuperTimelineTests(unittest.TestCase):
    def test_build_super_timeline_ordena_e_dedup(self):
        sources = {
            "evtx": [{"timestamp": "2024-01-01T10:00:00Z", "kind": "logon",
                      "description": "logon"},
                     {"timestamp": "2024-01-01T09:00:00Z", "kind": "logon",
                      "description": "logon cedo"}],
            "mft": [{"timestamp": "2024-01-01T10:00:00Z", "kind": "logon",
                     "description": "logon"},
                    {"timestamp": "2024-01-01T10:00:00Z", "kind": "logon",
                     "description": "logon"}],
        }
        result = tl.build_super_timeline(sources)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["duplicates_removed"], 1)
        self.assertEqual(result["start"], "2024-01-01T09:00:00Z")
        self.assertEqual(result["end"], "2024-01-01T10:00:00Z")
        self.assertEqual(result["sources"], ["evtx", "mft"])

    def test_build_super_timeline_lista_e_epoch(self):
        events = [
            {"timestamp": 1704067200, "source": "a", "kind": "x",
             "description": "evento 0"},
            {"timestamp": "2024-01-01T00:00:00Z", "source": "a", "kind": "x",
             "description": "evento 0"},
        ]
        result = tl.build_super_timeline(events)
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["duplicates_removed"], 1)

    def test_build_super_timeline_sem_timestamp_descarta(self):
        result = tl.build_super_timeline(
            [{"source": "a", "kind": "x", "description": "sem tempo"}])
        self.assertEqual(result["event_count"], 0)

    def test_build_super_timeline_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            tl.build_super_timeline("nao-lista")
        with self.assertRaises(ValidationError):
            tl.build_super_timeline([42])


class MergeMftEvtxTests(unittest.TestCase):
    def test_merge_mft_evtx_timeline(self):
        mft = [{"record_number": 5, "file_name": "secreto.txt",
                "timestamps": {"created": "2024-01-01T09:00:00Z",
                               "modified": "2024-01-01T09:30:00Z"}}]
        evtx = [{"event_id": 4624, "time_created": "2024-01-01T09:15:00Z",
                 "channel": "Security"}]
        result = tl.merge_mft_evtx_timeline(mft, evtx)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["mft_event_count"], 2)
        self.assertEqual(result["evtx_event_count"], 1)
        kinds = [e["kind"] for e in result["events"]]
        self.assertEqual(kinds, ["mft_created", "evtx_4624",
                                 "mft_modified_content"])

    def test_merge_mft_evtx_filetime(self):
        mft = [{"record_number": 1, "file_name": "a.txt",
                "created": FILETIME_2024}]
        result = tl.merge_mft_evtx_timeline(mft, [])
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["events"][0]["timestamp"],
                         "2024-01-01T00:00:00Z")

    def test_merge_mft_evtx_vazio(self):
        result = tl.merge_mft_evtx_timeline([], [])
        self.assertEqual(result["event_count"], 0)
        self.assertIsNone(result["start"])


class MergeBrowserLogTests(unittest.TestCase):
    def test_merge_browser_log_timeline(self):
        browser = [{"timestamp": "2024-01-01T10:00:00Z",
                    "url": "https://exemplo.com", "title": "Exemplo"}]
        logs = [{"timestamp": "2024-01-01T09:00:00Z", "kind": "syslog",
                 "message": "boot"}]
        result = tl.merge_browser_log_timeline(browser, logs)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["browser_event_count"], 1)
        self.assertEqual(result["log_event_count"], 1)
        self.assertEqual(result["events"][0]["source"], "log")
        self.assertEqual(result["events"][1]["kind"], "browser_visit")

    def test_merge_browser_log_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            tl.merge_browser_log_timeline("x", [])


class TimestampGapsTests(unittest.TestCase):
    def test_detect_timestamp_gaps(self):
        events = events_at("2024-01-01T00:00:00Z", "2024-01-01T00:10:00Z",
                           "2024-01-01T05:00:00Z", "2024-01-01T05:05:00Z")
        result = tl.detect_timestamp_gaps(events, min_gap_seconds=3600)
        self.assertEqual(result["gap_count"], 1)
        gap = result["gaps"][0]
        self.assertEqual(gap["start"], "2024-01-01T00:10:00Z")
        self.assertEqual(gap["end"], "2024-01-01T05:00:00Z")
        self.assertEqual(gap["duration_seconds"], 17400)
        self.assertEqual(result["longest_gap_seconds"], 17400)

    def test_detect_timestamp_gaps_sem_lacuna(self):
        events = events_at("2024-01-01T00:00:00Z", "2024-01-01T00:10:00Z")
        self.assertEqual(
            tl.detect_timestamp_gaps(events)["gap_count"], 0)

    def test_detect_timestamp_gaps_parametro_invalido(self):
        with self.assertRaises(ValidationError):
            tl.detect_timestamp_gaps([], min_gap_seconds=-1)


class ClockSkewTests(unittest.TestCase):
    def test_detect_clock_skew_timeline(self):
        events = [
            {"timestamp": "2024-01-01T10:00:00Z", "source": "a"},
            {"timestamp": "2024-01-01T10:01:00Z", "source": "a"},
            {"timestamp": "2024-01-01T12:00:00Z", "source": "b"},
            {"timestamp": "2024-01-01T12:01:00Z", "source": "b"},
        ]
        result = tl.detect_clock_skew_timeline(events, threshold_seconds=300)
        self.assertEqual(result["suspect_sources"], ["a", "b"])
        offsets = {s["source"]: s["offset_seconds"] for s in result["sources"]}
        self.assertAlmostEqual(offsets["b"], 3600, delta=60)
        self.assertAlmostEqual(offsets["a"], -3600, delta=60)

    def test_detect_clock_skew_sem_suspeita(self):
        events = events_at("2024-01-01T10:00:00Z", "2024-01-01T10:01:00Z")
        result = tl.detect_clock_skew_timeline(events)
        self.assertEqual(result["suspect_sources"], [])

    def test_detect_clock_skew_vazio(self):
        self.assertEqual(tl.detect_clock_skew_timeline([]),
                         {"sources": [], "suspect_sources": []})


class TimezoneOffsetsTests(unittest.TestCase):
    def test_parse_timezone_offsets_fixo(self):
        events = [{"timestamp": "2024-01-01T10:00:00", "source": "sp",
                   "kind": "x"}]
        result = tl.parse_timezone_offsets(events, {"sp": "-03:00"})
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["events"][0]["timestamp_utc"],
                         "2024-01-01T13:00:00Z")
        self.assertEqual(result["events"][0]["original_timestamp"],
                         "2024-01-01T10:00:00Z")

    def test_parse_timezone_offsets_iana(self):
        events = [{"timestamp": "2024-01-01T10:00:00", "source": "sp",
                   "kind": "x"}]
        result = tl.parse_timezone_offsets(events, {"sp": "America/Sao_Paulo"})
        self.assertEqual(result["events"][0]["timestamp_utc"],
                         "2024-01-01T13:00:00Z")

    def test_parse_timezone_offsets_ja_com_fuso(self):
        events = [{"timestamp": "2024-01-01T10:00:00Z", "source": "sp",
                   "kind": "x"}]
        result = tl.parse_timezone_offsets(events, {"sp": "-03:00"})
        self.assertEqual(result["events"][0]["timestamp_utc"],
                         "2024-01-01T10:00:00Z")

    def test_parse_timezone_offsets_invalido(self):
        events = [{"timestamp": "2024-01-01T10:00:00", "source": "sp"}]
        with self.assertRaises(ValidationError):
            tl.parse_timezone_offsets(events, {"sp": "Fuso/Inexistente"})
        with self.assertRaises(ValidationError):
            tl.parse_timezone_offsets(events, "nao-dict")


class CorrelateUsbTests(unittest.TestCase):
    def test_correlate_usb_timeline(self):
        usb = [{"timestamp": "2024-01-01T10:00:00Z", "device_id": "USB\\VID_1234",
                "kind": "plug"}]
        registry = [{"timestamp": "2024-01-01T10:00:30Z",
                     "device_id": "usb\\vid_1234", "kind": "reg"}]
        evtx = [{"timestamp": "2024-01-01T10:00:10Z", "event_id": 20001,
                 "device_id": "USB\\VID_1234", "kind": "evtx"}]
        result = tl.correlate_usb_timeline(usb, registry, evtx)
        self.assertEqual(result["correlation_count"], 1)
        self.assertEqual(result["unmatched_usb_count"], 0)
        correlation = result["correlations"][0]
        self.assertIsNotNone(correlation["registry_event"])
        self.assertIsNotNone(correlation["evtx_event"])

    def test_correlate_usb_sem_par(self):
        usb = [{"timestamp": "2024-01-01T10:00:00Z", "device_id": "A"}]
        result = tl.correlate_usb_timeline(usb, [], [])
        self.assertEqual(result["correlation_count"], 0)
        self.assertEqual(result["unmatched_usb_count"], 1)

    def test_correlate_usb_janela_invalida(self):
        with self.assertRaises(ValidationError):
            tl.correlate_usb_timeline([], [], [], window_seconds=-1)


class CorrelateLogonTests(unittest.TestCase):
    def test_correlate_logon_execution(self):
        logons = [{"timestamp": "2024-01-01T09:00:00Z", "account": "Admin",
                   "event_id": 4624}]
        executions = [
            {"timestamp": "2024-01-01T09:05:00Z", "account": "admin",
             "process": "cmd.exe", "event_id": 4688},
            {"timestamp": "2024-01-01T09:10:00Z", "account": "outro",
             "process": "notepad.exe", "event_id": 4688},
            {"timestamp": "2024-01-01T12:00:00Z", "account": "Admin",
             "process": "tarde.exe", "event_id": 4688},
        ]
        result = tl.correlate_logon_execution(logons, executions,
                                              window_seconds=3600)
        self.assertEqual(result["pair_count"], 1)
        pair = result["pairs"][0]
        self.assertEqual(pair["delay_seconds"], 300)
        self.assertEqual(pair["execution"]["process"], "cmd.exe")

    def test_correlate_logon_execution_sem_par(self):
        logons = [{"timestamp": "2024-01-01T09:00:00Z", "account": "a"}]
        result = tl.correlate_logon_execution(logons, [])
        self.assertEqual(result["pair_count"], 0)


class CorrelateFileAccessTests(unittest.TestCase):
    def test_correlate_file_access_timeline(self):
        files = [{"timestamp": "2024-01-01T10:00:00Z",
                  "path": "C:\\Users\\a\\secreto.txt"}]
        logs = [{"timestamp": "2024-01-01T10:00:20Z",
                 "path": "c:/users/a/secreto.txt", "message": "leitura"},
                {"timestamp": "2024-01-01T10:00:20Z",
                 "path": "C:\\outro.txt", "message": "outro"}]
        result = tl.correlate_file_access_timeline(files, logs)
        self.assertEqual(result["pair_count"], 1)
        self.assertEqual(result["pairs"][0]["delta_seconds"], 20)

    def test_correlate_file_access_sem_caminho(self):
        files = [{"timestamp": "2024-01-01T10:00:00Z"}]
        result = tl.correlate_file_access_timeline(files, [])
        self.assertEqual(result["pair_count"], 0)


class CorrelateNetworkTests(unittest.TestCase):
    def test_correlate_network_timeline(self):
        network = [{"timestamp": "2024-01-01T10:00:00Z",
                    "remote_ip": "10.0.0.5", "kind": "conn"}]
        host = [{"timestamp": "2024-01-01T10:00:30Z",
                 "source_ip": "10.0.0.5", "kind": "logon"},
                {"timestamp": "2024-01-01T10:00:30Z",
                 "source_ip": "10.0.0.9", "kind": "logon"}]
        result = tl.correlate_network_timeline(network, host)
        self.assertEqual(result["pair_count"], 1)
        self.assertEqual(result["pairs"][0]["ip"], "10.0.0.5")

    def test_correlate_network_sem_ip(self):
        network = [{"timestamp": "2024-01-01T10:00:00Z"}]
        result = tl.correlate_network_timeline(network, [])
        self.assertEqual(result["pair_count"], 0)


class ExportTimelineTests(unittest.TestCase):
    def test_export_timeline_csv(self):
        events = events_at("2024-01-01T10:00:00Z", "2024-01-01T11:00:00Z")
        result = tl.export_timeline_csv(events)
        self.assertEqual(result["event_count"], 2)
        lines = result["csv"].splitlines()
        self.assertEqual(lines[0], "timestamp,source,kind,description,details")
        self.assertIn("2024-01-01T10:00:00Z,host,evento,evento 0,", lines[1])

    def test_export_timeline_csv_escapa_formula(self):
        events = [{"timestamp": "2024-01-01T10:00:00Z", "source": "h",
                   "kind": "k", "description": "=1+1"}]
        result = tl.export_timeline_csv(events)
        self.assertIn("'=1+1", result["csv"])

    def test_export_timeline_jsonl(self):
        events = events_at("2024-01-01T10:00:00Z", "2024-01-01T09:00:00Z")
        result = tl.export_timeline_jsonl(events)
        self.assertEqual(result["event_count"], 2)
        lines = result["jsonl"].splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        self.assertEqual(first["timestamp"], "2024-01-01T09:00:00Z")

    def test_export_timeline_vazio(self):
        self.assertEqual(tl.export_timeline_csv([])["csv"].splitlines()[0],
                         "timestamp,source,kind,description,details")
        self.assertEqual(tl.export_timeline_jsonl([])["jsonl"], "")


class SummarizeGapsTests(unittest.TestCase):
    def test_summarize_timeline_gaps(self):
        events = events_at("2024-01-01T00:00:00Z", "2024-01-01T01:00:00Z",
                           "2024-01-01T05:00:00Z")
        result = tl.summarize_timeline_gaps(events, min_gap_seconds=3600)
        self.assertEqual(result["span_seconds"], 18000)
        self.assertEqual(result["gap_count"], 1)
        self.assertEqual(result["total_gap_seconds"], 14400)
        self.assertEqual(result["coverage_percent"], 20.0)
        self.assertEqual(result["start"], "2024-01-01T00:00:00Z")
        self.assertEqual(result["end"], "2024-01-01T05:00:00Z")

    def test_summarize_timeline_gaps_vazio(self):
        result = tl.summarize_timeline_gaps([])
        self.assertEqual(result["event_count"], 0)
        self.assertEqual(result["coverage_percent"], 100.0)


class BurstActivityTests(unittest.TestCase):
    def test_detect_burst_activity(self):
        base = datetime(2024, 1, 1, 10, 0, tzinfo=timezone.utc)
        events = [{"timestamp": (base).isoformat().replace("+00:00", "Z"),
                   "source": "h"}]
        for i in range(12):
            moment = base.replace(minute=0, second=i * 4)
            events.append({"timestamp": moment.isoformat().replace("+00:00", "Z"),
                           "source": "h"})
        events.append({"timestamp": "2024-01-01T12:00:00Z", "source": "h"})
        result = tl.detect_burst_activity(events, window_seconds=60,
                                          min_events=10)
        self.assertEqual(result["burst_count"], 1)
        burst = result["bursts"][0]
        self.assertGreaterEqual(burst["event_count"], 10)
        self.assertGreater(burst["events_per_minute"], 0)

    def test_detect_burst_activity_sem_rajada(self):
        events = events_at("2024-01-01T00:00:00Z", "2024-01-01T01:00:00Z")
        result = tl.detect_burst_activity(events, window_seconds=60,
                                          min_events=10)
        self.assertEqual(result["burst_count"], 0)

    def test_detect_burst_activity_parametros_invalidos(self):
        with self.assertRaises(ValidationError):
            tl.detect_burst_activity([], window_seconds=0)
        with self.assertRaises(ValidationError):
            tl.detect_burst_activity([], min_events=1)


class OffHoursTests(unittest.TestCase):
    def test_detect_off_hours_activity(self):
        # 2024-01-01 é segunda-feira.
        events = events_at("2024-01-01T10:00:00Z", "2024-01-01T11:00:00Z",
                           "2024-01-01T23:30:00Z", "2024-01-06T10:00:00Z")
        result = tl.detect_off_hours_activity(events)
        self.assertEqual(result["off_hours_count"], 2)
        self.assertEqual(result["total_count"], 4)
        self.assertEqual(result["off_hours_percent"], 50.0)
        self.assertEqual(result["by_hour"]["23"], 1)
        self.assertEqual(result["by_hour"]["10"], 2)

    def test_detect_off_hours_sem_fim_de_semana(self):
        events = events_at("2024-01-06T10:00:00Z")  # sábado, 10h
        result = tl.detect_off_hours_activity(events, weekend_off=False)
        self.assertEqual(result["off_hours_count"], 0)

    def test_detect_off_hours_horas_invalidas(self):
        with self.assertRaises(ValidationError):
            tl.detect_off_hours_activity([], work_start_hour=18,
                                         work_end_hour=8)
        with self.assertRaises(ValidationError):
            tl.detect_off_hours_activity([], work_start_hour=25)


# ---------------------------------------------------------------------------
# Artefatos de aplicativos locais


class OnedriveLogsTests(unittest.TestCase):
    def test_parse_onedrive_logs(self):
        text = (
            "2024-01-01 10:00:00 INFO Uploaded C:\\Users\\a\\doc.txt\n"
            "2024-01-01 10:05:00 ERROR Failed to sync C:\\Users\\a\\foto.png\n"
            "2024-01-01 10:06:00 INFO Downloaded D:\\arquivo.pdf\n")
        result = apps.parse_onedrive_logs(text)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["events"][0]["kind"], "upload")
        self.assertEqual(result["events"][0]["path"],
                         "C:\\Users\\a\\doc.txt")
        self.assertEqual(result["events"][0]["timestamp"],
                         "2024-01-01T10:00:00Z")
        self.assertEqual(result["events"][1]["level"], "ERROR")
        self.assertEqual(result["by_kind"]["download"], 1)

    def test_parse_onedrive_logs_vazio_e_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_onedrive_logs("")
        with self.assertRaises(ValidationError):
            apps.parse_onedrive_logs(123)


class TeamsCacheTests(unittest.TestCase):
    def test_parse_teams_cache_json(self):
        data = [{"path": "C:\\cache\\foto.png", "size": 1024},
                {"path": "C:\\cache\\doc.pdf", "size": 2048}]
        result = apps.parse_teams_cache(data)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["name"], "foto.png")
        self.assertEqual(result["entries"][0]["kind"], "imagem")
        self.assertEqual(result["entries"][1]["size_bytes"], 2048)

    def test_parse_teams_cache_texto(self):
        result = apps.parse_teams_cache(
            "C:\\cache\\a.txt 100\nD:\\cache\\b.jpg 200\n")
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["size_bytes"], 100)
        self.assertEqual(result["entries"][1]["kind"], "imagem")

    def test_parse_teams_cache_vazio(self):
        with self.assertRaises(ValidationError):
            apps.parse_teams_cache("")


class OutlookProfilesTests(unittest.TestCase):
    def test_parse_outlook_profiles(self):
        text = (
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\"
            "Outlook\\Profiles\\Perfil1]\n"
            "\"Email\"=\"usuario@exemplo.com\"\n"
            "\"DisplayName\"=\"Usuario\"\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\"
            "Outlook\\Profiles\\Perfil2]\n"
            "\"Email\"=\"outro@exemplo.com\"\n")
        result = apps.parse_outlook_profiles(text)
        self.assertEqual(result["profile_count"], 2)
        self.assertEqual(result["profiles"][0]["profile"], "Perfil1")
        self.assertEqual(result["profiles"][0]["accounts"],
                         ["usuario@exemplo.com"])
        self.assertEqual(result["profiles"][1]["accounts"],
                         ["outro@exemplo.com"])

    def test_parse_outlook_profiles_sem_perfil(self):
        result = apps.parse_outlook_profiles(
            "[HKEY_CURRENT_USER\\Software\\Outra\\Coisa]\n\"A\"=\"b\"\n")
        self.assertEqual(result["profile_count"], 0)


class OfficeRecentTests(unittest.TestCase):
    def test_parse_office_recent_files(self):
        text = (
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\"
            "Word\\Recent]\n"
            "\"Item 1\"=\"C:\\Docs\\relatorio.docx\"\n"
            "\"Item 2\"=\"C:\\Docs\\ata.docx\"\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Office\\16.0\\"
            "Excel\\File MRU]\n"
            "\"Item 1\"=\"C:\\Docs\\planilha.xlsx\"\n")
        result = apps.parse_office_recent_files(text)
        self.assertEqual(result["file_count"], 3)
        self.assertEqual(result["files"][0]["app"], "Word")
        self.assertEqual(result["files"][0]["path"],
                         "C:\\Docs\\relatorio.docx")
        self.assertEqual(result["files"][0]["order"], 1)
        self.assertEqual(result["files"][1]["app"], "Excel")
        self.assertEqual(result["files"][2]["path"], "C:\\Docs\\ata.docx")

    def test_parse_office_recent_files_sem_mru(self):
        result = apps.parse_office_recent_files(
            "[HKEY_CURRENT_USER\\Software\\X]\n\"A\"=\"b\"\n")
        self.assertEqual(result["file_count"], 0)


class StickyNotesTests(unittest.TestCase):
    def test_parse_sticky_notes(self):
        data = sqlite_bytes_for(
            "CREATE TABLE Note(Id TEXT, Text TEXT, CreatedAt TEXT, "
            "UpdatedAt TEXT)",
            [("n1", "comprar leite", "2024-01-01T10:00:00",
              "2024-01-01T10:05:00")],
            table="Note")
        result = apps.parse_sticky_notes(data)
        self.assertEqual(result["note_count"], 1)
        note = result["notes"][0]
        self.assertEqual(note["text"], "comprar leite")
        self.assertEqual(note["created_at"], "2024-01-01T10:00:00Z")
        self.assertEqual(note["updated_at"], "2024-01-01T10:05:00Z")

    def test_parse_sticky_notes_sem_tabela(self):
        data = sqlite_bytes_for("CREATE TABLE outra(a TEXT)", [("x",)],
                                table="outra")
        with self.assertRaises(ValidationError):
            apps.parse_sticky_notes(data)

    def test_parse_sticky_notes_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_sticky_notes(b"nao-e-sqlite")


class WindowsSearchIndexTests(unittest.TestCase):
    def test_parse_windows_search_index_csv(self):
        text = ("System.ItemPathDisplay,System.DateModified,System.Title\n"
                "C:\\a.txt,2024-01-01T10:00:00Z,Arquivo A\n"
                "C:\\b.pdf,2024-01-02T10:00:00Z,Arquivo B\n")
        result = apps.parse_windows_search_index(text)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["path"], "C:\\a.txt")
        self.assertEqual(result["entries"][0]["title"], "Arquivo A")
        self.assertEqual(result["entries"][1]["modified"],
                         "2024-01-02T10:00:00Z")

    def test_parse_windows_search_index_blocos(self):
        text = ("System.ItemPathDisplay: C:\\a.txt\n"
                "System.DateModified: 2024-01-01T10:00:00Z\n\n"
                "System.ItemPathDisplay: C:\\b.txt\n")
        result = apps.parse_windows_search_index(text)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["path"], "C:\\a.txt")

    def test_parse_windows_search_index_vazio(self):
        with self.assertRaises(ValidationError):
            apps.parse_windows_search_index("")


class ActivitiesCacheTests(unittest.TestCase):
    def test_parse_activities_cache(self):
        payload = json.dumps({"displayText": "Documento aberto",
                              "activationUri": "ms-word:ofv|u|file.docx",
                              "appDisplayName": "Word"}).encode()
        data = sqlite_bytes_for(
            "CREATE TABLE Activity(Id TEXT, AppId TEXT, ActivityType "
            "INTEGER, StartTime INTEGER, EndTime INTEGER, Payload BLOB)",
            [("a1", "Microsoft.Word", 5, FILETIME_2024,
              FILETIME_2024 + 10_000_000 * 60, payload)],
            table="Activity")
        result = apps.parse_activities_cache(data)
        self.assertEqual(result["activity_count"], 1)
        activity = result["activities"][0]
        self.assertEqual(activity["app_id"], "Microsoft.Word")
        self.assertEqual(activity["start_time"], "2024-01-01T00:00:00Z")
        self.assertEqual(activity["end_time"], "2024-01-01T00:01:00Z")
        self.assertEqual(activity["payload"]["display_text"],
                         "Documento aberto")
        self.assertEqual(result["by_app"], {"Microsoft.Word": 1})

    def test_parse_activities_cache_sem_tabela(self):
        data = sqlite_bytes_for("CREATE TABLE outra(a TEXT)", [("x",)],
                                table="outra")
        with self.assertRaises(ValidationError):
            apps.parse_activities_cache(data)


class NotificationDbTests(unittest.TestCase):
    def test_parse_notification_db(self):
        descriptor, path = tempfile.mkstemp(suffix=".db")
        os.close(descriptor)
        try:
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE Notification(Id INTEGER, "
                         "Payload BLOB, ArrivalTime INTEGER, "
                         "ExpiryTime INTEGER, HandlerId INTEGER)")
            conn.execute("CREATE TABLE NotificationHandler(Id INTEGER, "
                         "DisplayName TEXT)")
            payload = ("<toast><visual><binding>"
                       "<text>Ola</text><text>Mundo</text>"
                       "</binding></visual></toast>").encode()
            conn.execute("INSERT INTO Notification VALUES (1, ?, ?, ?, 7)",
                         (payload, FILETIME_2024,
                          FILETIME_2024 + 10_000_000 * 60))
            conn.execute("INSERT INTO NotificationHandler VALUES (7, 'Mail')")
            conn.commit()
            conn.close()
            with open(path, "rb") as handle:
                data = handle.read()
        finally:
            os.unlink(path)
        result = apps.parse_notification_db(data)
        self.assertEqual(result["notification_count"], 1)
        note = result["notifications"][0]
        self.assertEqual(note["text"], "Ola | Mundo")
        self.assertEqual(note["arrival_time"], "2024-01-01T00:00:00Z")
        self.assertEqual(note["handler"], "Mail")

    def test_parse_notification_db_sem_tabela(self):
        data = sqlite_bytes_for("CREATE TABLE outra(a TEXT)", [("x",)],
                                table="outra")
        with self.assertRaises(ValidationError):
            apps.parse_notification_db(data)


class CortanaHistoryTests(unittest.TestCase):
    def test_parse_cortana_history_json(self):
        data = [{"query": "que horas sao", "timestamp": "2024-01-01T10:00:00Z",
                 "app": "Cortana"},
                {"query": "abrir calculadora"}]
        result = apps.parse_cortana_history(data)
        self.assertEqual(result["interaction_count"], 2)
        self.assertEqual(result["interactions"][0]["query"], "que horas sao")
        self.assertEqual(result["interactions"][0]["timestamp"],
                         "2024-01-01T10:00:00Z")
        self.assertIsNone(result["interactions"][1]["timestamp"])

    def test_parse_cortana_history_texto(self):
        result = apps.parse_cortana_history(
            "2024-01-01 10:00:00 - que horas sao\nabrir bloco de notas\n")
        self.assertEqual(result["interaction_count"], 2)
        self.assertEqual(result["interactions"][0]["query"], "que horas sao")

    def test_parse_cortana_history_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_cortana_history(42)


class PhotosMetadataTests(unittest.TestCase):
    def test_parse_photos_metadata(self):
        data = [{"path": "C:\\Fotos\\a.jpg", "date_taken": "2024-01-01T10:00:00Z",
                 "latitude": -22.9, "longitude": -43.1,
                 "tags": ["praia", "ferias"]},
                {"path": "C:\\Fotos\\b.jpg", "tags": "familia"}]
        result = apps.parse_photos_metadata(data)
        self.assertEqual(result["photo_count"], 2)
        photo = result["photos"][0]
        self.assertEqual(photo["latitude"], -22.9)
        self.assertEqual(photo["tags"], ["praia", "ferias"])
        self.assertEqual(result["photos"][1]["tags"], ["familia"])

    def test_parse_photos_metadata_json_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_photos_metadata("nao-json{")


class MapsHistoryTests(unittest.TestCase):
    def test_parse_maps_history(self):
        data = [{"query": "praia de itacoatiara",
                 "timestamp": "2024-01-01T10:00:00Z",
                 "latitude": -22.97, "longitude": -43.03}]
        result = apps.parse_maps_history(data)
        self.assertEqual(result["search_count"], 1)
        search = result["searches"][0]
        self.assertEqual(search["query"], "praia de itacoatiara")
        self.assertEqual(search["latitude"], -22.97)

    def test_parse_maps_history_vazio(self):
        result = apps.parse_maps_history([])
        self.assertEqual(result["search_count"], 0)


class MailAppAccountsTests(unittest.TestCase):
    def test_parse_mail_app_accounts_reg(self):
        text = (
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows Mail\\"
            "Accounts\\Conta1]\n"
            "\"DisplayName\"=\"Pessoal\"\n"
            "\"Email\"=\"eu@exemplo.com\"\n"
            "\"Server\"=\"imap.exemplo.com\"\n")
        result = apps.parse_mail_app_accounts(text)
        self.assertEqual(result["account_count"], 1)
        account = result["accounts"][0]
        self.assertEqual(account["name"], "Pessoal")
        self.assertEqual(account["email"], "eu@exemplo.com")
        self.assertEqual(account["server"], "imap.exemplo.com")

    def test_parse_mail_app_accounts_texto(self):
        result = apps.parse_mail_app_accounts(
            "Trabalho: trabalho@exemplo.com\n")
        self.assertEqual(result["account_count"], 1)
        self.assertEqual(result["accounts"][0]["email"],
                         "trabalho@exemplo.com")

    def test_parse_mail_app_accounts_sem_conta(self):
        result = apps.parse_mail_app_accounts("nada aqui\n")
        self.assertEqual(result["account_count"], 0)


class CalculatorHistoryTests(unittest.TestCase):
    def test_parse_calculator_history_json(self):
        data = [{"expression": "2 + 2", "result": "4",
                 "timestamp": "2024-01-01T10:00:00Z"}]
        result = apps.parse_calculator_history(data)
        self.assertEqual(result["entry_count"], 1)
        self.assertEqual(result["entries"][0]["expression"], "2 + 2")
        self.assertEqual(result["entries"][0]["result"], "4")

    def test_parse_calculator_history_texto(self):
        result = apps.parse_calculator_history("2 + 2 = 4\n10 * 3 = 30\n")
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][1]["expression"], "10 * 3")
        self.assertEqual(result["entries"][1]["result"], "30")

    def test_parse_calculator_history_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_calculator_history(3.5)


class ClipboardHistoryTests(unittest.TestCase):
    def test_parse_clipboard_history_json(self):
        data = [{"text": "texto copiado",
                 "timestamp": "2024-01-01T10:00:00Z", "format": "text"},
                {"text": "https://exemplo.com"}]
        result = apps.parse_clipboard_history(data)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["text"], "texto copiado")
        self.assertEqual(result["entries"][0]["format"], "text")

    def test_parse_clipboard_history_texto(self):
        result = apps.parse_clipboard_history("primeiro item\nsegundo item\n")
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["text"], "primeiro item")

    def test_parse_clipboard_history_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_clipboard_history(None)


class FocusAssistTests(unittest.TestCase):
    def test_parse_focus_assist_rules(self):
        text = (
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
            "CurrentVersion\\FocusAssist\\Rules\\Regra1]\n"
            "\"Name\"=\"Noite\"\n"
            "\"Type\"=\"AlarmsOnly\"\n"
            "\"StartTime\"=dword:00000438\n"
            "\"EndTime\"=dword:00000546\n"
            "\"Enabled\"=dword:00000001\n")
        result = apps.parse_focus_assist_rules(text)
        self.assertEqual(result["rule_count"], 1)
        rule = result["rules"][0]
        self.assertEqual(rule["name"], "Noite")
        self.assertEqual(rule["type"], "AlarmsOnly")
        self.assertEqual(rule["start_time"], "18:00")
        self.assertEqual(rule["end_time"], "22:30")
        self.assertTrue(rule["enabled"])

    def test_parse_focus_assist_rules_sem_regra(self):
        result = apps.parse_focus_assist_rules(
            "[HKEY_CURRENT_USER\\Software\\X]\n\"A\"=\"b\"\n")
        self.assertEqual(result["rule_count"], 0)

    def test_parse_focus_assist_rules_invalido(self):
        with self.assertRaises(ValidationError):
            apps.parse_focus_assist_rules("")


if __name__ == "__main__":
    unittest.main()
