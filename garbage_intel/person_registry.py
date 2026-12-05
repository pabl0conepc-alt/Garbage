"""Authorized people registry.

Records what a person (or someone authorized to process their data) supplied,
for a stated purpose. It is deliberately isolated:

* it never searches anything: no CPF, phone or e-mail lookup, no residence,
  relatives or private contacts;
* its data never reaches connectors, correlation, the graph, the map or the
  global search index;
* every record needs a source, a purpose and the confirmation that processing
  is authorized; nothing is saved without the three;
* access is local and protected by a passphrase (scrypt hash, never stored in
  clear). The API checks a short-lived session token on every call, not only
  the interface;
* every change is in the history; deleting a record removes its personal
  content from the history too and leaves only an anonymous tombstone;
* revoking the authorization erases the personal fields at once and keeps the
  revocation (date and note) as proof.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from .db import _connection, new_id, record_activity, utc_now
from .errors import AppError, NotFoundError, ValidationError

FIELDS = ("name", "email", "phone", "organization", "notes")
FIELD_LABELS = {"name": "Nome informado", "email": "E-mail informado", "phone": "Telefone informado",
                "organization": "Organização ou vínculo", "notes": "Observações"}
FIELD_STATES = ("fornecido", "verificado", "inferido")
FIELD_LIMITS = {"name": 160, "email": 254, "phone": 32, "organization": 200, "notes": 2000}
MIN_PASSPHRASE = 10
SESSION_SECONDS = 15 * 60
MAX_FAILURES = 5
LOCK_SECONDS = 5 * 60
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
_EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,253}\.[A-Za-z]{2,63}")
_SESSIONS: dict[str, float] = {}
_LOCK = threading.Lock()


class RegistryLocked(AppError):
    status = 401
    code = "REGISTRY_LOCKED"


def _operator() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "local-operator"


# ---------------------------------------------------------------------------
# Passphrase and sessions


def _hash(passphrase: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, dklen=32, **SCRYPT)
    return "scrypt${n}${r}${p}${salt}${digest}".format(
        **SCRYPT, salt=base64.b64encode(salt).decode(), digest=base64.b64encode(digest).decode())


def _verify(passphrase: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, digest = stored.split("$")
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(passphrase.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def status(database: str, token: str | None = None) -> dict[str, Any]:
    with _connection(database) as connection:
        row = connection.execute("SELECT locked_until FROM registry_auth WHERE id = 1").fetchone()
    return {"configured": row is not None, "unlocked": _session_ok(token),
            "locked_until": row["locked_until"] if row else "", "session_minutes": SESSION_SECONDS // 60}


def setup(database: str, passphrase: object) -> dict[str, Any]:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise ValidationError(f"a senha precisa de pelo menos {MIN_PASSPHRASE} caracteres")
    now = utc_now()
    with _connection(database) as connection:
        if connection.execute("SELECT 1 FROM registry_auth WHERE id = 1").fetchone() is not None:
            raise ValidationError("a senha do cadastro já foi definida")
        connection.execute("INSERT INTO registry_auth (id, secret_hash, created_at, updated_at) VALUES (1, ?, ?, ?)",
                           (_hash(passphrase), now, now))
        record_activity(connection, action="registry-setup", target_type="person_registry", actor=_operator(),
                        summary="Authorized people registry passphrase set")
    return unlock(database, passphrase)


def unlock(database: str, passphrase: object) -> dict[str, Any]:
    if not isinstance(passphrase, str):
        raise ValidationError("senha obrigatória")
    now = datetime.now(timezone.utc)
    with _connection(database) as connection:
        row = connection.execute("SELECT * FROM registry_auth WHERE id = 1").fetchone()
        if row is None:
            raise ValidationError("defina a senha do cadastro primeiro")
        if row["locked_until"] and row["locked_until"] > utc_now():
            raise RegistryLocked("muitas tentativas erradas; aguarde alguns minutos")
        if not _verify(passphrase, row["secret_hash"]):
            failures = row["failed_attempts"] + 1
            locked = (now + timedelta(seconds=LOCK_SECONDS)).isoformat().replace("+00:00", "Z") if failures >= MAX_FAILURES else ""
            connection.execute("UPDATE registry_auth SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = 1",
                               (0 if locked else failures, locked, utc_now()))
            record_activity(connection, action="registry-unlock-failed", target_type="person_registry", actor=_operator(),
                            summary="Registry unlock failed")
            # Committed by the context manager before the error leaves it.
            failed = True
        else:
            connection.execute("UPDATE registry_auth SET failed_attempts = 0, locked_until = '', updated_at = ? WHERE id = 1", (utc_now(),))
            failed = False
    if failed:
        raise RegistryLocked("senha incorreta")
    token = secrets.token_urlsafe(32)
    with _LOCK:
        _SESSIONS[hashlib.sha256(token.encode()).hexdigest()] = time.monotonic() + SESSION_SECONDS
    return {"token": token, "expires_in": SESSION_SECONDS}


def lock(token: str | None) -> dict[str, Any]:
    if token:
        with _LOCK:
            _SESSIONS.pop(hashlib.sha256(token.encode()).hexdigest(), None)
    return {"unlocked": False}


def _session_ok(token: str | None) -> bool:
    if not token or len(token) > 200:
        return False
    key = hashlib.sha256(token.encode()).hexdigest()
    with _LOCK:
        expiry = _SESSIONS.get(key)
        if expiry is None:
            return False
        if expiry < time.monotonic():
            _SESSIONS.pop(key, None)
            return False
        _SESSIONS[key] = time.monotonic() + SESSION_SECONDS
    return True


def require(token: str | None) -> None:
    if not _session_ok(token):
        raise RegistryLocked("cadastro bloqueado: desbloqueie com a senha")


def reset_sessions() -> None:
    with _LOCK:
        _SESSIONS.clear()


# ---------------------------------------------------------------------------
# Records


def _clean_fields(payload: dict[str, Any], *, partial: bool) -> dict[str, str]:
    values: dict[str, str] = {}
    for field in FIELDS:
        if field not in payload:
            continue
        value = payload[field]
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise ValidationError(f"{FIELD_LABELS[field]} deve ser texto")
        text = " ".join(value.split()) if field != "notes" else value.strip()
        if len(text) > FIELD_LIMITS[field]:
            raise ValidationError(f"{FIELD_LABELS[field]}: limite de {FIELD_LIMITS[field]} caracteres")
        if field == "email" and text and not _EMAIL.fullmatch(text):
            raise ValidationError("e-mail informado em formato inválido")
        if field == "phone" and text and not re.fullmatch(r"[+()\d\s.-]{6,32}", text):
            raise ValidationError("telefone informado em formato inválido")
        values[field] = text
    if not partial and not any(values.get(field) for field in FIELDS if field != "notes"):
        raise ValidationError("informe ao menos um dado: nome, e-mail, telefone ou organização")
    return values


def _field_states(payload: object, present: dict[str, str], previous: dict[str, str] | None = None) -> dict[str, str]:
    states = dict(previous or {})
    if payload not in (None, {}):
        if not isinstance(payload, dict):
            raise ValidationError("field_status deve ser um objeto")
        for field, state in payload.items():
            if field not in FIELDS or state not in FIELD_STATES:
                raise ValidationError(f"situação inválida para {field}: use {', '.join(FIELD_STATES)}")
            states[field] = state
    for field, value in present.items():
        if value and field not in states:
            states[field] = "fornecido"
    return {field: state for field, state in states.items() if field in FIELDS}


def _date(value: object, label: str, *, required: bool) -> str:
    if value in (None, ""):
        if required:
            raise ValidationError(f"{label} obrigatória")
        return ""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValidationError(f"{label} deve estar no formato AAAA-MM-DD")
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise ValidationError(f"{label} inválida") from exc
    return value


def _public(row: Any) -> dict[str, Any]:
    item = dict(row)
    item["field_status"] = json.loads(item.pop("field_status_json") or "{}")
    item["authorized"] = bool(item["authorized"])
    item["unverified_fields"] = [field for field in FIELDS if item.get(field) and item["field_status"].get(field) != "verificado"]
    return item


def _history(connection: Any, person_id: str, action: str, changes: dict[str, Any]) -> None:
    connection.execute("INSERT INTO registry_history (person_id, action, changes_json, actor, at) VALUES (?, ?, ?, ?, ?)",
                       (person_id, action, json.dumps(changes, ensure_ascii=False), _operator(), utc_now()))


def purge_expired(database: str) -> int:
    """Delete records whose retention date passed (personal content included)."""
    today = datetime.now(timezone.utc).date().isoformat()
    with _connection(database) as connection:
        expired = [row["id"] for row in connection.execute(
            "SELECT id FROM registry_people WHERE retention_until <> '' AND retention_until < ?", (today,))]
    for person_id in expired:
        _delete(database, person_id, reason="prazo de retenção encerrado")
    return len(expired)


def create(database: str, token: str | None, payload: dict[str, Any]) -> dict[str, Any]:
    require(token)
    allowed = {*FIELDS, "field_status", "source", "obtained_at", "purpose", "authorized", "authorization_ref", "retention_until"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValidationError(f"campos desconhecidos: {', '.join(sorted(unknown))}")
    source = payload.get("source")
    purpose = payload.get("purpose")
    if not isinstance(source, str) or len(source.strip()) < 3:
        raise ValidationError("fonte ou documento de origem obrigatório")
    if not isinstance(purpose, str) or len(purpose.strip()) < 10:
        raise ValidationError("finalidade obrigatória (mínimo de 10 caracteres)")
    if payload.get("authorized") is not True:
        raise ValidationError("confirme que o tratamento desses dados está autorizado")
    reference = payload.get("authorization_ref", "")
    if not isinstance(reference, str):
        raise ValidationError("referência da autorização deve ser texto")
    values = _clean_fields(payload, partial=False)
    states = _field_states(payload.get("field_status"), values)
    obtained = _date(payload.get("obtained_at"), "data de obtenção", required=True)
    retention = _date(payload.get("retention_until"), "prazo de retenção", required=False)
    person_id = new_id()
    now = utc_now()
    with _connection(database) as connection:
        connection.execute(
            """INSERT INTO registry_people (id, name, email, phone, organization, notes, field_status_json, source,
                   obtained_at, purpose, authorization_ref, authorized, retention_until, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)""",
            (person_id, values.get("name", ""), values.get("email", ""), values.get("phone", ""), values.get("organization", ""),
             values.get("notes", ""), json.dumps(states), source.strip()[:300], obtained, purpose.strip()[:1000],
             reference.strip()[:300], retention, now, now))
        _history(connection, person_id, "criado", {"fields": {field: {"new": value} for field, value in values.items() if value},
                                                     "source": source.strip()[:300], "purpose": purpose.strip()[:1000]})
        # The activity log never holds personal data: only the record id.
        record_activity(connection, action="registry-create", target_type="person_record", target_id=person_id,
                        actor=_operator(), summary="Authorized registry record created")
        return _public(connection.execute("SELECT * FROM registry_people WHERE id = ?", (person_id,)).fetchone())


def list_people(database: str, token: str | None, *, query: str = "") -> dict[str, Any]:
    require(token)
    purge_expired(database)
    with _connection(database) as connection:
        if query:
            like = f"%{query.strip()[:100].lower()}%"
            rows = connection.execute(
                """SELECT * FROM registry_people WHERE lower(name) LIKE ? OR lower(email) LIKE ? OR phone LIKE ?
                   OR lower(organization) LIKE ? ORDER BY updated_at DESC LIMIT 500""", (like, like, like, like)).fetchall()
        else:
            rows = connection.execute("SELECT * FROM registry_people ORDER BY updated_at DESC LIMIT 500").fetchall()
    return {"items": [_public(row) for row in rows], "total": len(rows)}


def get_person(database: str, token: str | None, person_id: str) -> dict[str, Any]:
    require(token)
    with _connection(database) as connection:
        row = connection.execute("SELECT * FROM registry_people WHERE id = ?", (person_id,)).fetchone()
        if row is None:
            raise NotFoundError("registro não encontrado")
        history = [dict(item) for item in connection.execute(
            "SELECT action, changes_json, actor, at FROM registry_history WHERE person_id = ? ORDER BY id", (person_id,))]
    for item in history:
        item["changes"] = json.loads(item.pop("changes_json") or "{}")
    return {**_public(row), "history": history}


def update(database: str, token: str | None, person_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    require(token)
    allowed = {*FIELDS, "field_status", "purpose", "retention_until", "source"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValidationError(f"campos desconhecidos: {', '.join(sorted(unknown))}")
    values = _clean_fields(payload, partial=True)
    with _connection(database) as connection:
        row = connection.execute("SELECT * FROM registry_people WHERE id = ?", (person_id,)).fetchone()
        if row is None:
            raise NotFoundError("registro não encontrado")
        if row["revoked_at"]:
            raise ValidationError("autorização revogada: o registro não pode ser alterado")
        states = _field_states(payload.get("field_status"), values, json.loads(row["field_status_json"] or "{}"))
        changes: dict[str, Any] = {"fields": {}}
        for field, value in values.items():
            if value != row[field]:
                changes["fields"][field] = {"old": row[field], "new": value}
                if field not in (payload.get("field_status") or {}):
                    states[field] = "fornecido"
        updates = dict(values)
        if "purpose" in payload:
            purpose = payload["purpose"]
            if not isinstance(purpose, str) or len(purpose.strip()) < 10:
                raise ValidationError("finalidade obrigatória (mínimo de 10 caracteres)")
            updates["purpose"] = purpose.strip()[:1000]
            changes["purpose"] = {"old": row["purpose"], "new": updates["purpose"]}
        if "source" in payload:
            source = payload["source"]
            if not isinstance(source, str) or len(source.strip()) < 3:
                raise ValidationError("fonte obrigatória")
            updates["source"] = source.strip()[:300]
        if "retention_until" in payload:
            updates["retention_until"] = _date(payload["retention_until"], "prazo de retenção", required=False)
        if not any(updates.get(field, row[field]) for field in FIELDS if field != "notes"):
            raise ValidationError("o registro precisa manter ao menos um dado")
        if payload.get("field_status"):
            changes["field_status"] = payload["field_status"]
        assignments = ", ".join(f"{column} = ?" for column in updates)
        connection.execute(
            f"UPDATE registry_people SET {assignments}{', ' if assignments else ''}field_status_json = ?, updated_at = ? WHERE id = ?",
            (*updates.values(), json.dumps(states), utc_now(), person_id))
        _history(connection, person_id, "corrigido", changes)
        record_activity(connection, action="registry-update", target_type="person_record", target_id=person_id,
                        actor=_operator(), summary="Authorized registry record corrected")
    return get_person(database, token, person_id)


def revoke(database: str, token: str | None, person_id: str, note: object = "") -> dict[str, Any]:
    """Record the revocation and erase the personal fields at once."""
    require(token)
    if not isinstance(note, str):
        raise ValidationError("nota deve ser texto")
    with _connection(database) as connection:
        row = connection.execute("SELECT * FROM registry_people WHERE id = ?", (person_id,)).fetchone()
        if row is None:
            raise NotFoundError("registro não encontrado")
        connection.execute(
            """UPDATE registry_people SET name = '', email = '', phone = '', organization = '', notes = '',
                   field_status_json = '{}', revoked_at = ?, revocation_note = ?, updated_at = ? WHERE id = ?""",
            (utc_now(), note.strip()[:500], utc_now(), person_id))
        connection.execute("DELETE FROM registry_history WHERE person_id = ?", (person_id,))
        _history(connection, person_id, "autorização revogada", {"note": note.strip()[:500], "personal_data": "apagados"})
        record_activity(connection, action="registry-revoke", target_type="person_record", target_id=person_id,
                        actor=_operator(), summary="Authorization revoked; personal fields erased")
    return get_person(database, token, person_id)


def _delete(database: str, person_id: str, *, reason: str) -> dict[str, Any]:
    with _connection(database) as connection:
        if connection.execute("SELECT 1 FROM registry_people WHERE id = ?", (person_id,)).fetchone() is None:
            raise NotFoundError("registro não encontrado")
        connection.execute("DELETE FROM registry_people WHERE id = ?", (person_id,))
        # Old values live in the history; they go too. A tombstone without
        # personal data proves the deletion.
        connection.execute("DELETE FROM registry_history WHERE person_id = ?", (person_id,))
        _history(connection, person_id, "excluído", {"reason": reason[:200]})
        record_activity(connection, action="registry-delete", target_type="person_record", target_id=person_id,
                        actor=_operator(), summary="Authorized registry record deleted")
    return {"id": person_id, "deleted": True}


def delete(database: str, token: str | None, person_id: str) -> dict[str, Any]:
    require(token)
    return _delete(database, person_id, reason="exclusão a pedido")


def export_person(database: str, token: str | None, person_id: str) -> dict[str, Any]:
    """Everything held about one data subject (LGPD art. 18 access request)."""
    person = get_person(database, token, person_id)
    with _connection(database) as connection:
        record_activity(connection, action="registry-export", target_type="person_record", target_id=person_id,
                        actor=_operator(), summary="Authorized registry record exported")
    return {"exported_at": utc_now(), "record": person,
            "notice": "Dados fornecidos ao GARBAGE para a finalidade indicada. Nenhum dado foi pesquisado ou inferido automaticamente."}
