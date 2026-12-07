"""Bancada do operador: notas fixadas, ligações e busca (lote J05, grupo J).

Notas em sqlite3 (tabela ``notes`` + FTS5 quando disponível, com
fallback para LIKE). Cada nota é fixada a uma entidade, evento ou
evidência por ``target_type``/``target_id``.

Limitação LGPD: notas podem conter dados pessoais do caso; a busca
devolve só trechos das notas do próprio caso e nunca cruza com
fontes externas.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_note_pin",
    "link_notes_together",
    "search_notes_fulltext",
]

_TARGET_TYPES = {"entidade", "evento", "evidencia", "caso", "outro"}


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_schema(conn: sqlite3.Connection) -> bool:
    """Cria as tabelas de notas; devolve True se o FTS5 funcionou."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes ("
        "id TEXT PRIMARY KEY, target_type TEXT, target_id TEXT, "
        "title TEXT, body TEXT, author TEXT, created_at TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS note_links ("
        "a TEXT, b TEXT, created_at TEXT, "
        "PRIMARY KEY (a, b))"
    )
    try:
        conn.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts "
            "USING fts5(title, body, content='notes', content_rowid='rowid')"
        )
        conn.execute(
            "CREATE TRIGGER IF NOT EXISTS notes_ai AFTER INSERT ON notes BEGIN "
            "INSERT INTO notes_fts(rowid, title, body) "
            "VALUES (new.rowid, new.title, new.body); END"
        )
        conn.commit()
        return True
    except sqlite3.Error:
        conn.rollback()
        return False


def _check_conn(conn: Any) -> sqlite3.Connection:
    """Valida a conexão sqlite3."""
    if not isinstance(conn, sqlite3.Connection):
        raise ValidationError("conn precisa ser uma conexão sqlite3")
    return conn


def create_note_pin(
    conn: sqlite3.Connection,
    target_type: str,
    target_id: str,
    title: str,
    body: str,
    author: str = "",
) -> dict[str, Any]:
    """Fixa uma nota a uma entidade, evento ou evidência."""
    _check_conn(conn)
    if target_type not in _TARGET_TYPES:
        raise ValidationError(f"target_type inválido: {target_type}")
    if not isinstance(target_id, str) or not target_id.strip():
        raise ValidationError("target_id não pode ser vazio")
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title não pode ser vazio")
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("body não pode ser vazio")
    _ensure_schema(conn)
    note = {
        "id": str(uuid.uuid4()),
        "target_type": target_type,
        "target_id": target_id.strip(),
        "title": title.strip(),
        "body": body,
        "author": author,
        "created_at": _iso_now(),
    }
    conn.execute(
        "INSERT INTO notes (id, target_type, target_id, title, body, author, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (note["id"], note["target_type"], note["target_id"], note["title"], note["body"], note["author"], note["created_at"]),
    )
    conn.commit()
    return note


def link_notes_together(conn: sqlite3.Connection, note_a: str, note_b: str) -> dict[str, Any]:
    """Liga duas notas relacionadas, formando a rede de anotações."""
    _check_conn(conn)
    if not isinstance(note_a, str) or not isinstance(note_b, str) or not note_a or not note_b:
        raise ValidationError("note_a e note_b precisam ser ids não vazios")
    if note_a == note_b:
        raise ValidationError("uma nota não pode ser ligada a si mesma")
    _ensure_schema(conn)
    for note_id in (note_a, note_b):
        row = conn.execute("SELECT 1 FROM notes WHERE id = ?", (note_id,)).fetchone()
        if row is None:
            raise ValidationError(f"nota não encontrada: {note_id}")
    first, second = sorted((note_a, note_b))
    conn.execute(
        "INSERT OR IGNORE INTO note_links (a, b, created_at) VALUES (?, ?, ?)",
        (first, second, _iso_now()),
    )
    conn.commit()
    return {"a": first, "b": second, "linked": True}


def search_notes_fulltext(conn: sqlite3.Connection, query: str, limit: int = 20) -> list[dict[str, Any]]:
    """Busca texto completo nas notas do operador."""
    _check_conn(conn)
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query não pode ser vazia")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValidationError("limit precisa ser um inteiro entre 1 e 100")
    use_fts = _ensure_schema(conn)
    rows: list[tuple] = []
    if use_fts:
        try:
            rows = conn.execute(
                "SELECT n.id, n.target_type, n.target_id, n.title, n.body, n.author, n.created_at "
                "FROM notes_fts f JOIN notes n ON n.rowid = f.rowid "
                "WHERE notes_fts MATCH ? LIMIT ?",
                (query.strip(), limit),
            ).fetchall()
        except sqlite3.Error:
            rows = []
    if not rows:
        like = f"%{query.strip()}%"
        rows = conn.execute(
            "SELECT id, target_type, target_id, title, body, author, created_at FROM notes "
            "WHERE title LIKE ? OR body LIKE ? LIMIT ?",
            (like, like, limit),
        ).fetchall()
    return [
        {"id": r[0], "target_type": r[1], "target_id": r[2], "title": r[3], "body": r[4], "author": r[5], "created_at": r[6]}
        for r in rows
    ]
