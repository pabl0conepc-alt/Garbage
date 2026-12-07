"""Registros de conformidade LGPD (grupo J — Plataforma, lote J02).

Inventário de tratamento (ROPA, art. 37), bases legais (arts. 7º e 11),
prazos de retenção (art. 15), retenção legal (art. 16), transferências
internacionais (arts. 33 e 34), dados de menores (art. 14) e encarregado
(DPO, art. 41). Tudo local, em SQLite; nenhuma rede.

Limitação LGPD: este módulo registra *metadados* de conformidade
(finalidade, base legal, prazos, responsáveis), nunca o conteúdo dos
dados pessoais tratados. Contatos de responsáveis por menores são
guardados apenas como presença (hash), nunca devolvidos em relatórios.
Os registros aqui não autorizam tratamento sem base legal: se a base
não existe, :func:`validate_legal_basis_coverage` sinaliza a pendência.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "register_processing_activity",
    "map_data_flows",
    "assign_legal_basis",
    "validate_legal_basis_coverage",
    "set_retention_schedule",
    "review_retention_schedule",
    "apply_legal_hold",
    "release_legal_hold",
    "register_transfer_abroad",
    "validate_transfer_mechanism",
    "register_minor_data_handling",
    "appoint_dpo_contact",
    "generate_lgpd_compliance_report",
]

#: Bases legais do art. 7º (dados comuns) com o artigo correspondente.
LEGAL_BASES_ART7 = (
    "consentimento",
    "cumprimento de obrigação legal",
    "execução de políticas públicas",
    "estudos por órgão de pesquisa",
    "execução de contrato",
    "exercício regular de direitos",
    "proteção da vida",
    "tutela da saúde",
    "legítimo interesse",
    "proteção do crédito",
)

#: Bases legais do art. 11 (dados sensíveis).
LEGAL_BASES_ART11 = (
    "consentimento específico",
    "cumprimento de obrigação legal",
    "execução de políticas públicas",
    "estudos por órgão de pesquisa",
    "exercício regular de direitos",
    "proteção da vida",
    "tutela da saúde",
    "garantia de prevenção à fraude",
)

#: Mecanismos de transferência internacional (arts. 33 e 34).
TRANSFER_MECHANISMS = (
    "decisão de adequação",
    "cláusulas-padrão",
    "normas corporativas globais",
    "consentimento específico",
    "outro",
)

#: Canais de contato do encarregado.
DPO_CHANNELS = ("email", "telefone", "formulário", "correio")

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS processing_activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL,
    legal_basis TEXT NOT NULL,
    categories TEXT NOT NULL DEFAULT '[]',
    controller TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS data_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    activity_id INTEGER NOT NULL REFERENCES processing_activities(id),
    source TEXT NOT NULL,
    destination TEXT NOT NULL,
    categories TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS legal_bases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    data_category TEXT NOT NULL UNIQUE,
    basis TEXT NOT NULL,
    article TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS retention_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    data_category TEXT NOT NULL UNIQUE,
    days INTEGER NOT NULL,
    legal_basis TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS legal_holds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    operator TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    released_at TEXT,
    released_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS transfers_abroad (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination_country TEXT NOT NULL,
    mechanism TEXT NOT NULL,
    categories TEXT NOT NULL DEFAULT '[]',
    recipient TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS minor_data_handling (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    data_category TEXT NOT NULL,
    guardian_name TEXT NOT NULL,
    guardian_contact_hash TEXT NOT NULL,
    consent INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dpo_contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    channel TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
"""


def _now() -> str:
    """Devolve o instante atual em ISO 8601 (UTC)."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Cria as tabelas de registros LGPD se ainda não existirem."""
    conn.executescript(_SCHEMA)
    conn.commit()


def _check_text(value: Any, campo: str) -> str:
    """Valida um texto obrigatório e devolve-o sem espaços nas pontas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{campo} é obrigatório", field=campo)
    return value.strip()


def _check_categories(categories: Any) -> list[str]:
    """Valida uma lista de categorias de dados."""
    if not isinstance(categories, list) or not categories:
        raise ValidationError("categories deve ser uma lista não vazia",
                              field="categories")
    out: list[str] = []
    for category in categories:
        if not isinstance(category, str) or not category.strip():
            raise ValidationError("categoria inválida", field="categories")
        out.append(category.strip())
    return out


def _check_basis(basis: Any, article: str) -> str:
    """Valida uma base legal para o artigo informado (7 ou 11)."""
    allowed = LEGAL_BASES_ART7 if article == "7" else LEGAL_BASES_ART11
    if basis not in allowed:
        raise ValidationError(
            f"base legal inválida para o art. {article}: {basis!r}",
            field="legal_basis")
    return basis


def register_processing_activity(
    conn: sqlite3.Connection,
    name: str,
    purpose: str,
    legal_basis: str,
    categories: list[str],
    controller: str,
) -> dict[str, Any]:
    """Registra uma atividade de tratamento no inventário (ROPA).

    Exige finalidade, base legal válida (art. 7º) e controlador
    identificados, conforme o art. 37 da LGPD.
    """
    _ensure_schema(conn)
    name = _check_text(name, "name")
    purpose = _check_text(purpose, "purpose")
    basis = _check_basis(legal_basis, "7")
    categories = _check_categories(categories)
    controller = _check_text(controller, "controller")
    cur = conn.execute(
        "INSERT INTO processing_activities"
        " (name, purpose, legal_basis, categories, controller, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (name, purpose, basis,
         json.dumps(categories, ensure_ascii=False),
         controller, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "name": name, "purpose": purpose,
            "legal_basis": basis, "categories": categories,
            "controller": controller}


def map_data_flows(
    conn: sqlite3.Connection,
    activity_id: int,
    source: str,
    destination: str,
    categories: list[str],
) -> dict[str, Any]:
    """Mapeia um fluxo de dados pessoais entre origem e destino.

    O fluxo pertence a uma atividade de tratamento já registrada; a
    origem e o destino são sistemas, casos ou exports do Garbeige.
    """
    _ensure_schema(conn)
    row = conn.execute(
        "SELECT id FROM processing_activities WHERE id = ?",
        (activity_id,)).fetchone()
    if row is None:
        raise ValidationError(f"atividade não encontrada: {activity_id}",
                              field="activity_id")
    source = _check_text(source, "source")
    destination = _check_text(destination, "destination")
    categories = _check_categories(categories)
    cur = conn.execute(
        "INSERT INTO data_flows"
        " (activity_id, source, destination, categories, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (activity_id, source, destination,
         json.dumps(categories, ensure_ascii=False), _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "activity_id": activity_id,
            "source": source, "destination": destination,
            "categories": categories}


def assign_legal_basis(
    conn: sqlite3.Connection,
    data_category: str,
    basis: str,
    article: str = "7",
) -> dict[str, Any]:
    """Atribui uma base legal (art. 7º ou 11) a uma categoria de dado.

    Uma categoria pode ter só uma base registrada; atribuir de novo
    substitui a anterior, com registro da data da troca.
    """
    _ensure_schema(conn)
    data_category = _check_text(data_category, "data_category")
    if article not in ("7", "11"):
        raise ValidationError("article deve ser '7' ou '11'", field="article")
    basis = _check_basis(basis, article)
    conn.execute(
        "INSERT INTO legal_bases (data_category, basis, article, created_at)"
        " VALUES (?, ?, ?, ?)"
        " ON CONFLICT(data_category) DO UPDATE SET basis=excluded.basis,"
        " article=excluded.article, created_at=excluded.created_at",
        (data_category, basis, article, _now()),
    )
    conn.commit()
    return {"data_category": data_category, "basis": basis,
            "article": article}


def validate_legal_basis_coverage(conn: sqlite3.Connection) -> dict[str, Any]:
    """Verifica se todo dado pessoal tratado tem base legal registrada.

    Cruza as categorias das atividades e dos fluxos com as bases
    atribuídas e devolve cobertas, descobertas e o veredito.
    """
    _ensure_schema(conn)
    used: set[str] = set()
    for (raw,) in conn.execute(
            "SELECT categories FROM processing_activities").fetchall():
        used.update(json.loads(raw))
    for (raw,) in conn.execute("SELECT categories FROM data_flows").fetchall():
        used.update(json.loads(raw))
    covered = {r[0] for r in conn.execute(
        "SELECT data_category FROM legal_bases").fetchall()}
    uncovered = sorted(used - covered)
    return {"covered": sorted(used & covered), "uncovered": uncovered,
            "total_categories": len(used), "ok": not uncovered}


def set_retention_schedule(
    conn: sqlite3.Connection,
    data_category: str,
    days: int,
    legal_basis: str,
) -> dict[str, Any]:
    """Define o prazo de retenção por categoria de dado e base legal.

    O prazo é contado a partir do registro; ``days`` deve ser positivo
    (art. 15: o término do tratamento exige eliminação, salvo as
    exceções do art. 16).
    """
    _ensure_schema(conn)
    data_category = _check_text(data_category, "data_category")
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValidationError("days deve ser inteiro positivo", field="days")
    basis = _check_text(legal_basis, "legal_basis")
    conn.execute(
        "INSERT INTO retention_schedules"
        " (data_category, days, legal_basis, created_at)"
        " VALUES (?, ?, ?, ?)"
        " ON CONFLICT(data_category) DO UPDATE SET days=excluded.days,"
        " legal_basis=excluded.legal_basis, created_at=excluded.created_at",
        (data_category, days, basis, _now()),
    )
    conn.commit()
    return {"data_category": data_category, "days": days,
            "legal_basis": basis}


def review_retention_schedule(
    conn: sqlite3.Connection,
    reference_date: str | date | None = None,
    warn_days: int = 30,
) -> list[dict[str, Any]]:
    """Revisa os prazos de retenção e sinaliza vencimentos próximos.

    Cada prazo recebe o estado ``ok``, ``vencendo`` (dentro de
    ``warn_days`` do vencimento) ou ``vencido``. A data de referência
    é hoje por padrão e pode ser informada (ISO ou ``date``).
    """
    _ensure_schema(conn)
    if reference_date is None:
        ref = date.today()
    elif isinstance(reference_date, date):
        ref = reference_date
    elif isinstance(reference_date, str):
        try:
            ref = date.fromisoformat(reference_date)
        except ValueError:
            raise ValidationError(
                f"reference_date inválida: {reference_date!r}",
                field="reference_date")
    else:
        raise ValidationError("reference_date inválida", field="reference_date")
    if isinstance(warn_days, bool) or not isinstance(warn_days, int) or warn_days < 0:
        raise ValidationError("warn_days deve ser inteiro não negativo",
                              field="warn_days")
    out: list[dict[str, Any]] = []
    for category, days, created_at in conn.execute(
            "SELECT data_category, days, created_at FROM retention_schedules"
            " ORDER BY data_category").fetchall():
        created = datetime.fromisoformat(created_at).date()
        expires = created + timedelta(days=days)
        remaining = (expires - ref).days
        if remaining < 0:
            status = "vencido"
        elif remaining <= warn_days:
            status = "vencendo"
        else:
            status = "ok"
        out.append({"data_category": category, "days": days,
                    "created_at": created_at, "expires_on": expires.isoformat(),
                    "days_remaining": remaining, "status": status})
    return out


def apply_legal_hold(
    conn: sqlite3.Connection,
    target_type: str,
    target_id: str,
    reason: str,
    operator: str,
) -> dict[str, Any]:
    """Suspende a eliminação de dados sob retenção legal ou litígio.

    Enquanto o hold estiver ativo, o prazo de retenção do alvo não pode
    levar à eliminação (art. 16, I). Um hold ativo duplicado é rejeitado.
    """
    _ensure_schema(conn)
    if target_type not in ("categoria", "atividade"):
        raise ValidationError(
            "target_type deve ser 'categoria' ou 'atividade'",
            field="target_type")
    target_id = _check_text(target_id, "target_id")
    reason = _check_text(reason, "reason")
    operator = _check_text(operator, "operator")
    existing = conn.execute(
        "SELECT id FROM legal_holds WHERE target_type = ? AND target_id = ?"
        " AND active = 1", (target_type, target_id)).fetchone()
    if existing is not None:
        raise ValidationError(
            f"já existe um hold ativo para {target_type} {target_id!r}",
            field="target_id")
    cur = conn.execute(
        "INSERT INTO legal_holds"
        " (target_type, target_id, reason, operator, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (target_type, target_id, reason, operator, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "target_type": target_type,
            "target_id": target_id, "reason": reason, "operator": operator,
            "active": True}


def release_legal_hold(
    conn: sqlite3.Connection,
    hold_id: int,
    operator: str,
) -> dict[str, Any]:
    """Libera a retenção legal e retoma o ciclo de eliminação."""
    _ensure_schema(conn)
    operator = _check_text(operator, "operator")
    row = conn.execute(
        "SELECT id, target_type, target_id, active FROM legal_holds"
        " WHERE id = ?", (hold_id,)).fetchone()
    if row is None:
        raise ValidationError(f"hold não encontrado: {hold_id}", field="hold_id")
    if not row[3]:
        raise ValidationError(f"hold {hold_id} já liberado", field="hold_id")
    conn.execute(
        "UPDATE legal_holds SET active = 0, released_at = ?, released_by = ?"
        " WHERE id = ?", (_now(), operator, hold_id),
    )
    conn.commit()
    return {"id": row[0], "target_type": row[1], "target_id": row[2],
            "active": False, "released_by": operator}


def register_transfer_abroad(
    conn: sqlite3.Connection,
    destination_country: str,
    mechanism: str,
    categories: list[str],
    recipient: str = "",
) -> dict[str, Any]:
    """Registra uma transferência internacional com mecanismo de garantia.

    O mecanismo segue o art. 33 (decisão de adequação, cláusulas-padrão,
    normas corporativas globais, consentimento específico ou outro).
    """
    _ensure_schema(conn)
    destination_country = _check_text(destination_country, "destination_country")
    if mechanism not in TRANSFER_MECHANISMS:
        raise ValidationError(
            f"mecanismo inválido: {mechanism!r}", field="mechanism")
    categories = _check_categories(categories)
    if recipient and not isinstance(recipient, str):
        raise ValidationError("recipient deve ser texto", field="recipient")
    cur = conn.execute(
        "INSERT INTO transfers_abroad"
        " (destination_country, mechanism, categories, recipient, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (destination_country, mechanism,
         json.dumps(categories, ensure_ascii=False), recipient.strip(), _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "destination_country": destination_country,
            "mechanism": mechanism, "categories": categories,
            "recipient": recipient.strip()}


def validate_transfer_mechanism(
    conn: sqlite3.Connection,
    transfer_id: int,
) -> dict[str, Any]:
    """Valida as cláusulas e garantias da transferência internacional.

    Confere mecanismo registrado, país e categorias, e sinaliza os
    casos que exigem revisão manual (mecanismo ``outro`` ou
    ``consentimento específico``).
    """
    _ensure_schema(conn)
    row = conn.execute(
        "SELECT id, destination_country, mechanism, categories FROM"
        " transfers_abroad WHERE id = ?", (transfer_id,)).fetchone()
    if row is None:
        raise ValidationError(f"transferência não encontrada: {transfer_id}",
                              field="transfer_id")
    issues: list[str] = []
    if row[2] == "outro":
        issues.append("mecanismo 'outro' exige justificativa documentada")
    if row[2] == "consentimento específico":
        issues.append("consentimento específico exige registro do consentimento")
    if not json.loads(row[3]):
        issues.append("transferência sem categorias de dados")
    return {"id": row[0], "destination_country": row[1],
            "mechanism": row[2], "categories": json.loads(row[3]),
            "valid": not issues, "issues": issues,
            "needs_manual_review": bool(issues)}


def register_minor_data_handling(
    conn: sqlite3.Connection,
    data_category: str,
    guardian_name: str,
    guardian_contact: str,
    consent: bool = True,
) -> dict[str, Any]:
    """Registra o tratamento de dado de criança/adolescente (art. 14).

    Exige o responsável identificado e o consentimento dele. O contato
    do responsável é guardado só como hash: o retorno informa apenas se
    o contato foi registrado, nunca o valor.
    """
    _ensure_schema(conn)
    data_category = _check_text(data_category, "data_category")
    guardian_name = _check_text(guardian_name, "guardian_name")
    if not isinstance(guardian_contact, str) or not guardian_contact.strip():
        raise ValidationError("guardian_contact é obrigatório",
                              field="guardian_contact")
    if not isinstance(consent, bool):
        raise ValidationError("consent deve ser booleano", field="consent")
    if not consent:
        raise ValidationError(
            "tratamento de dado de menor exige consentimento do responsável",
            field="consent")
    contact_hash = hashlib.sha256(
        guardian_contact.strip().encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO minor_data_handling"
        " (data_category, guardian_name, guardian_contact_hash, consent,"
        " created_at) VALUES (?, ?, ?, 1, ?)",
        (data_category, guardian_name, contact_hash, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "data_category": data_category,
            "guardian_name": guardian_name,
            "guardian_contact_registered": True, "consent": True}


def appoint_dpo_contact(
    conn: sqlite3.Connection,
    name: str,
    email: str,
    channel: str = "email",
) -> dict[str, Any]:
    """Registra o encarregado (DPO) e o canal de contato do caso.

    O contato do encarregado é público por definição (art. 41) e deve
    ser divulgado aos titulares. Registrar um novo encarregado desativa
    o anterior.
    """
    _ensure_schema(conn)
    name = _check_text(name, "name")
    if not isinstance(email, str) or not _EMAIL_RE.match(email.strip()):
        raise ValidationError(f"email inválido: {email!r}", field="email")
    if channel not in DPO_CHANNELS:
        raise ValidationError(f"canal inválido: {channel!r}", field="channel")
    conn.execute("UPDATE dpo_contacts SET active = 0 WHERE active = 1")
    cur = conn.execute(
        "INSERT INTO dpo_contacts (name, email, channel, created_at)"
        " VALUES (?, ?, ?, ?)",
        (name, email.strip(), channel, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "name": name, "email": email.strip(),
            "channel": channel, "active": True}


def generate_lgpd_compliance_report(conn: sqlite3.Connection) -> dict[str, Any]:
    """Gera o relatório de conformidade LGPD do caso ou da instância.

    Consolida atividades, cobertura de bases legais, retenções
    vencidas ou próximas, holds ativos, transferências, dados de
    menores e encarregado. O relatório traz só metadados e contagens,
    nunca conteúdo de dados pessoais.
    """
    _ensure_schema(conn)
    coverage = validate_legal_basis_coverage(conn)
    retention = review_retention_schedule(conn)
    expired = [r for r in retention if r["status"] == "vencido"]
    expiring = [r for r in retention if r["status"] == "vencendo"]
    holds = conn.execute(
        "SELECT COUNT(*) FROM legal_holds WHERE active = 1").fetchone()[0]
    transfers = conn.execute(
        "SELECT COUNT(*) FROM transfers_abroad").fetchone()[0]
    transfers_review = conn.execute(
        "SELECT COUNT(*) FROM transfers_abroad"
        " WHERE mechanism IN ('outro', 'consentimento específico')"
    ).fetchone()[0]
    minors = conn.execute(
        "SELECT COUNT(*) FROM minor_data_handling").fetchone()[0]
    activities = conn.execute(
        "SELECT COUNT(*) FROM processing_activities").fetchone()[0]
    dpo = conn.execute(
        "SELECT name, email, channel FROM dpo_contacts WHERE active = 1"
        " ORDER BY id DESC LIMIT 1").fetchone()
    pending: list[str] = []
    if coverage["uncovered"]:
        pending.append(
            f"categorias sem base legal: {', '.join(coverage['uncovered'])}")
    if expired:
        pending.append(
            f"retenções vencidas: {', '.join(r['data_category'] for r in expired)}")
    if expiring:
        pending.append(
            f"retenções vencendo: {', '.join(r['data_category'] for r in expiring)}")
    if transfers_review:
        pending.append(
            f"transferências aguardando revisão manual: {transfers_review}")
    if dpo is None:
        pending.append("encarregado (DPO) não registrado")
    return {
        "generated_at": _now(),
        "activities": activities,
        "categories_without_legal_basis": coverage["uncovered"],
        "retention_expired": [r["data_category"] for r in expired],
        "retention_expiring": [r["data_category"] for r in expiring],
        "active_legal_holds": holds,
        "transfers_abroad": transfers,
        "transfers_needing_review": transfers_review,
        "minor_data_records": minors,
        "dpo": {"name": dpo[0], "email": dpo[1], "channel": dpo[2]}
        if dpo else None,
        "pending_issues": pending,
        "status": "ok" if not pending else "pendencias",
    }
