"""Orquestração de automação (grupo J — Plataforma, lote J02).

Gatilhos de evento, fluxos em DAG com aprovação, limitação de taxa,
auditoria e compensação (rollback). Tudo local, em SQLite ou em memória;
nenhuma rede e nenhuma ação externa real — os passos executam
manipuladores registrados pelo chamador.

Limitação LGPD: os registros guardam apenas identificadores de operador
e descrições de ações. Nada aqui coleta dado pessoal de terceiros.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Callable
from xml.sax.saxutils import escape as _esc

from ..errors import ValidationError

__all__ = [
    "create_event_trigger",
    "list_event_triggers",
    "define_workflow_dag",
    "execute_workflow_step",
    "skip_workflow_step",
    "retry_workflow_step",
    "visualize_workflow_graph",
    "export_workflow_definition",
    "import_workflow_definition",
    "require_approval_gate",
    "approve_workflow_step",
    "reject_workflow_step",
    "notify_operator_on_event",
    "throttle_automation_actions",
    "audit_automation_run",
    "rollback_automation_effects",
]

#: Ações embutidas que um passo pode executar sem manipulador externo.
_BUILTIN_ACTIONS = ("log", "noop", "set")

#: Estados possíveis de um gate de aprovação.
_GATE_STATUSES = ("pending", "approved", "rejected")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS event_triggers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    action TEXT NOT NULL,
    condition TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    definition TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflow_step_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id INTEGER NOT NULL REFERENCES workflows(id),
    step_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    operator TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_gates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id INTEGER NOT NULL REFERENCES workflows(id),
    step_id TEXT NOT NULL,
    approver TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reason TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS automation_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    compensable INTEGER NOT NULL DEFAULT 0,
    undo TEXT NOT NULL DEFAULT '',
    rolled_back INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


def _now() -> str:
    """Devolve o instante atual em ISO 8601 (UTC)."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Cria as tabelas de orquestração se ainda não existirem."""
    conn.executescript(_SCHEMA)
    conn.commit()


def _check_text(value: Any, campo: str) -> str:
    """Valida um texto obrigatório e devolve-o sem espaços nas pontas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{campo} é obrigatório", field=campo)
    return value.strip()


def _get_workflow(conn: sqlite3.Connection, workflow_id: int) -> dict[str, Any]:
    """Busca um fluxo pelo id e devolve a definição decodificada."""
    _ensure_schema(conn)
    row = conn.execute(
        "SELECT id, name, definition, version FROM workflows WHERE id = ?",
        (workflow_id,)).fetchone()
    if row is None:
        raise ValidationError(f"fluxo não encontrado: {workflow_id}", field="workflow_id")
    definition = json.loads(row[2])
    definition["id"] = row[0]
    definition["name"] = row[1]
    definition["version"] = row[3]
    return definition


def _validate_steps(steps: Any) -> list[dict[str, Any]]:
    """Valida passos de fluxo: ids únicos, dependências existentes, sem ciclo."""
    if not isinstance(steps, list) or not steps:
        raise ValidationError("steps deve ser uma lista não vazia", field="steps")
    seen: set[str] = set()
    clean: list[dict[str, Any]] = []
    for step in steps:
        if not isinstance(step, dict):
            raise ValidationError("cada passo deve ser um objeto", field="steps")
        step_id = _check_text(step.get("id"), "id do passo")
        if step_id in seen:
            raise ValidationError(f"passo duplicado: {step_id!r}", field="steps")
        seen.add(step_id)
        action = _check_text(step.get("action"), "action do passo")
        depends = step.get("depends_on") or []
        if not isinstance(depends, list) or any(
                not isinstance(d, str) for d in depends):
            raise ValidationError("depends_on deve ser lista de textos", field="steps")
        clean.append({"id": step_id, "action": action,
                      "depends_on": list(depends),
                      "params": step.get("params") or {}})
    ids = {s["id"] for s in clean}
    for step in clean:
        for dep in step["depends_on"]:
            if dep not in ids:
                raise ValidationError(
                    f"passo {step['id']!r} depende de passo inexistente: {dep!r}",
                    field="steps")
            if dep == step["id"]:
                raise ValidationError(
                    f"passo {step['id']!r} depende de si mesmo", field="steps")
    # Ordenação topológica (Kahn) para detectar ciclo.
    remaining = {s["id"]: set(s["depends_on"]) for s in clean}
    order: list[str] = []
    while remaining:
        ready = sorted(sid for sid, deps in remaining.items() if not deps)
        if not ready:
            raise ValidationError("ciclo de dependências no fluxo", field="steps")
        for sid in ready:
            order.append(sid)
            del remaining[sid]
        for deps in remaining.values():
            deps.difference_update(ready)
    by_id = {s["id"]: s for s in clean}
    return [by_id[sid] for sid in order]


def create_event_trigger(
    conn: sqlite3.Connection,
    event: str,
    action: str,
    condition: str = "",
) -> dict[str, Any]:
    """Cria um gatilho que dispara uma ação quando um evento ocorre.

    O gatilho fica guardado e habilitado; a avaliação do ``condition``
    (expressão textual de referência) é feita pelo chamador no momento
    do evento — este módulo só registra e lista gatilhos.
    """
    _ensure_schema(conn)
    event = _check_text(event, "event")
    action = _check_text(action, "action")
    if condition and not isinstance(condition, str):
        raise ValidationError("condition deve ser texto", field="condition")
    cur = conn.execute(
        "INSERT INTO event_triggers (event, action, condition, created_at)"
        " VALUES (?, ?, ?, ?)",
        (event, action, condition or "", _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "event": event, "action": action,
            "condition": condition or "", "enabled": True}


def list_event_triggers(
    conn: sqlite3.Connection,
    event: str | None = None,
) -> list[dict[str, Any]]:
    """Lista os gatilhos, com evento e ação associada.

    Sem ``event``, lista todos; com ele, só os daquele evento.
    """
    _ensure_schema(conn)
    if event is None:
        rows = conn.execute(
            "SELECT id, event, action, condition, enabled FROM event_triggers"
            " ORDER BY event, id").fetchall()
    else:
        rows = conn.execute(
            "SELECT id, event, action, condition, enabled FROM event_triggers"
            " WHERE event = ? ORDER BY id",
            (_check_text(event, "event"),)).fetchall()
    return [{"id": r[0], "event": r[1], "action": r[2], "condition": r[3],
             "enabled": bool(r[4])} for r in rows]


def define_workflow_dag(
    conn: sqlite3.Connection,
    name: str,
    steps: list[dict[str, Any]],
) -> dict[str, Any]:
    """Define um fluxo com dependências entre passos (DAG).

    Valida ids únicos, dependências existentes e ausência de ciclo, e
    guarda a definição versionada (versão 1 na criação).
    """
    _ensure_schema(conn)
    name = _check_text(name, "name")
    ordered = _validate_steps(steps)
    definition = {"name": name, "steps": ordered}
    try:
        cur = conn.execute(
            "INSERT INTO workflows (name, definition, version, created_at)"
            " VALUES (?, ?, 1, ?)",
            (name, json.dumps(definition, ensure_ascii=False), _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(f"já existe um fluxo chamado {name!r}", field="name")
    conn.commit()
    return {"id": cur.lastrowid, "name": name, "steps": ordered, "version": 1}


def execute_workflow_step(
    workflow: dict[str, Any],
    step_id: str,
    context: dict[str, Any] | None = None,
    handlers: dict[str, Callable[..., Any]] | None = None,
) -> dict[str, Any]:
    """Executa um passo do fluxo com contexto compartilhado.

    O passo é resolvido na definição; a ação é executada por um
    manipulador registrado em ``handlers`` ou por uma ação embutida
    (``log``, ``noop``, ``set``). O contexto é copiado, atualizado e
    devolvido no resultado, junto com o status da execução.
    """
    if not isinstance(workflow, dict):
        raise ValidationError("workflow deve ser um dicionário", field="workflow")
    steps = workflow.get("steps")
    if not isinstance(steps, list):
        raise ValidationError("workflow sem steps", field="workflow")
    step = next((s for s in steps if s.get("id") == step_id), None)
    if step is None:
        raise ValidationError(f"passo não encontrado: {step_id!r}", field="step_id")
    ctx = dict(context or {})
    action = step.get("action", "")
    params = step.get("params") or {}
    handlers = handlers or {}
    if action in handlers:
        result = handlers[action](ctx, params)
    elif action == "noop":
        result = None
    elif action == "log":
        entry = str(params.get("message", step_id))
        ctx.setdefault("log", []).append(entry)
        result = entry
    elif action == "set":
        key = params.get("key")
        if not isinstance(key, str) or not key:
            raise ValidationError("ação 'set' exige params.key", field="params")
        ctx[key] = params.get("value")
        result = {key: ctx[key]}
    else:
        raise ValidationError(
            f"ação sem manipulador registrado: {action!r}", field="action")
    completed = list(ctx.get("completed", []))
    if step_id not in completed:
        completed.append(step_id)
    ctx["completed"] = completed
    return {"workflow": workflow.get("name"), "step_id": step_id,
            "action": action, "status": "ok", "result": result,
            "context": ctx}


def skip_workflow_step(
    conn: sqlite3.Connection,
    workflow_id: int,
    step_id: str,
    reason: str,
    operator: str = "",
) -> dict[str, Any]:
    """Pula um passo do fluxo com a justificativa registrada."""
    workflow = _get_workflow(conn, workflow_id)
    step_id = _check_text(step_id, "step_id")
    reason = _check_text(reason, "reason")
    if not any(s.get("id") == step_id for s in workflow["steps"]):
        raise ValidationError(f"passo não encontrado: {step_id!r}", field="step_id")
    cur = conn.execute(
        "INSERT INTO workflow_step_events"
        " (workflow_id, step_id, kind, operator, reason, created_at)"
        " VALUES (?, ?, 'skipped', ?, ?, ?)",
        (workflow_id, step_id, operator.strip(), reason, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "workflow_id": workflow_id,
            "step_id": step_id, "kind": "skipped", "operator": operator.strip(),
            "reason": reason}


def retry_workflow_step(
    conn: sqlite3.Connection,
    workflow_id: int,
    step_id: str,
    context: dict[str, Any] | None = None,
    handlers: dict[str, Callable[..., Any]] | None = None,
    operator: str = "",
) -> dict[str, Any]:
    """Reexecuta um passo falho sem reiniciar o fluxo.

    Executa o passo de novo e registra a tentativa como evento do fluxo.
    """
    workflow = _get_workflow(conn, workflow_id)
    result = execute_workflow_step(workflow, step_id, context, handlers)
    conn.execute(
        "INSERT INTO workflow_step_events"
        " (workflow_id, step_id, kind, operator, detail, created_at)"
        " VALUES (?, ?, 'retried', ?, ?, ?)",
        (workflow_id, step_id, operator.strip(),
         json.dumps({"status": result["status"]}, ensure_ascii=False), _now()),
    )
    conn.commit()
    return result


def visualize_workflow_graph(workflow: dict[str, Any]) -> str:
    """Gera um grafo SVG do fluxo, com o estado de cada passo.

    Os passos são dispostos em colunas por profundidade topológica e as
    dependências viram setas. O estado vem de ``workflow["state"]``
    (``ok``/``failed``/``skipped``/``pending``) quando presente.
    """
    if not isinstance(workflow, dict):
        raise ValidationError("workflow deve ser um dicionário", field="workflow")
    steps = workflow.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValidationError("workflow sem steps", field="workflow")
    ordered = _validate_steps(steps)
    depth: dict[str, int] = {}
    for step in ordered:
        deps = step.get("depends_on") or []
        depth[step["id"]] = 1 + max([depth[d] for d in deps], default=-1)
    columns: dict[int, list[str]] = {}
    for step in ordered:
        columns.setdefault(depth[step["id"]], []).append(step["id"])
    state = workflow.get("state") or {}
    fills = {"ok": "#000", "failed": "#666", "skipped": "#bbb",
             "pending": "#fff"}
    node_w, node_h, gap_x, gap_y = 150, 34, 60, 18
    width = max(columns) * (node_w + gap_x) + node_w + 40 if columns else 200
    rows = max(len(v) for v in columns.values())
    height = rows * (node_h + gap_y) + 60
    pos: dict[str, tuple[int, int]] = {}
    for col, ids in columns.items():
        for i, sid in enumerate(ids):
            pos[sid] = (20 + col * (node_w + gap_x),
                        40 + i * (node_h + gap_y))
    parts = [f"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\""
             f" height=\"{height}\" role=\"img\">",
             f"<title>{_esc(str(workflow.get('name', 'fluxo')))}</title>"]
    for step in ordered:
        for dep in step.get("depends_on") or []:
            x1, y1 = pos[dep]
            x2, y2 = pos[step["id"]]
            parts.append(
                f"<line x1=\"{x1 + node_w}\" y1=\"{y1 + node_h // 2}\""
                f" x2=\"{x2}\" y2=\"{y2 + node_h // 2}\" stroke=\"#000\""
                " stroke-width=\"1\" marker-end=\"url(#seta)\"/>")
    parts.append("<defs><marker id=\"seta\" markerWidth=\"8\" markerHeight=\"8\""
                 " refX=\"7\" refY=\"4\" orient=\"auto\">"
                 "<path d=\"M0,0 L8,4 L0,8 Z\" fill=\"#000\"/></marker></defs>")
    for step in ordered:
        x, y = pos[step["id"]]
        status = str(state.get(step["id"], "pending"))
        fill = fills.get(status, "#fff")
        text_fill = "#fff" if fill in ("#000", "#666") else "#000"
        parts.append(
            f"<rect x=\"{x}\" y=\"{y}\" width=\"{node_w}\" height=\"{node_h}\""
            f" fill=\"{fill}\" stroke=\"#000\"/>"
            f"<text x=\"{x + 8}\" y=\"{y + node_h // 2 + 4}\" fill=\"{text_fill}\""
            f" font-size=\"12\" font-family=\"sans-serif\">"
            f"{_esc(step['id'])} ({_esc(status)})</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def export_workflow_definition(
    conn: sqlite3.Connection,
    workflow_id: int,
) -> str:
    """Exporta a definição do fluxo em JSON versionado."""
    workflow = _get_workflow(conn, workflow_id)
    payload = {"format": "garbeige-workflow", "version": workflow["version"],
               "workflow": {"name": workflow["name"], "steps": workflow["steps"]}}
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)


def import_workflow_definition(
    conn: sqlite3.Connection,
    payload: str | dict[str, Any],
) -> dict[str, Any]:
    """Importa um fluxo validando o esquema e as dependências.

    Aceita o JSON exportado por :func:`export_workflow_definition` ou o
    dicionário equivalente. Fluxos com nome já existente são rejeitados.
    """
    _ensure_schema(conn)
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"JSON inválido: {exc}", field="payload")
    elif isinstance(payload, dict):
        data = payload
    else:
        raise ValidationError("payload deve ser texto JSON ou dicionário",
                              field="payload")
    if not isinstance(data, dict) or data.get("format") != "garbeige-workflow":
        raise ValidationError("formato desconhecido (esperado garbeige-workflow)",
                              field="payload")
    workflow = data.get("workflow")
    if not isinstance(workflow, dict):
        raise ValidationError("payload sem workflow", field="payload")
    name = _check_text(workflow.get("name"), "name")
    ordered = _validate_steps(workflow.get("steps"))
    version = data.get("version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValidationError("version inválida", field="version")
    definition = {"name": name, "steps": ordered}
    try:
        cur = conn.execute(
            "INSERT INTO workflows (name, definition, version, created_at)"
            " VALUES (?, ?, ?, ?)",
            (name, json.dumps(definition, ensure_ascii=False), version, _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(f"já existe um fluxo chamado {name!r}", field="name")
    conn.commit()
    return {"id": cur.lastrowid, "name": name, "steps": ordered,
            "version": version}


def require_approval_gate(
    conn: sqlite3.Connection,
    workflow_id: int,
    step_id: str,
    approver: str,
) -> dict[str, Any]:
    """Exige a aprovação do operador antes de um passo sensível.

    Cria um gate pendente; o passo só deve executar depois de
    :func:`approve_workflow_step`. Um gate pendente duplicado para o
    mesmo passo é rejeitado.
    """
    workflow = _get_workflow(conn, workflow_id)
    step_id = _check_text(step_id, "step_id")
    approver = _check_text(approver, "approver")
    if not any(s.get("id") == step_id for s in workflow["steps"]):
        raise ValidationError(f"passo não encontrado: {step_id!r}", field="step_id")
    existing = conn.execute(
        "SELECT id FROM approval_gates WHERE workflow_id = ? AND step_id = ?"
        " AND status = 'pending'",
        (workflow_id, step_id)).fetchone()
    if existing is not None:
        raise ValidationError(
            f"já existe um gate pendente para o passo {step_id!r}",
            field="step_id")
    cur = conn.execute(
        "INSERT INTO approval_gates"
        " (workflow_id, step_id, approver, status, created_at)"
        " VALUES (?, ?, ?, 'pending', ?)",
        (workflow_id, step_id, approver, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "workflow_id": workflow_id,
            "step_id": step_id, "approver": approver, "status": "pending"}


def _decide_gate(
    conn: sqlite3.Connection,
    gate_id: int,
    decided_by: str,
    status: str,
    reason: str = "",
) -> dict[str, Any]:
    """Decide um gate pendente (aprova ou rejeita) com registro."""
    _ensure_schema(conn)
    decided_by = _check_text(decided_by, "decided_by")
    row = conn.execute(
        "SELECT id, workflow_id, step_id, approver, status FROM approval_gates"
        " WHERE id = ?", (gate_id,)).fetchone()
    if row is None:
        raise ValidationError(f"gate não encontrado: {gate_id}", field="gate_id")
    if row[4] != "pending":
        raise ValidationError(
            f"gate {gate_id} já decidido ({row[4]})", field="gate_id")
    conn.execute(
        "UPDATE approval_gates SET status = ?, reason = ?, decided_by = ?,"
        " decided_at = ? WHERE id = ?",
        (status, reason, decided_by, _now(), gate_id),
    )
    conn.commit()
    return {"id": row[0], "workflow_id": row[1], "step_id": row[2],
            "approver": row[3], "status": status, "reason": reason,
            "decided_by": decided_by}


def approve_workflow_step(
    conn: sqlite3.Connection,
    gate_id: int,
    approver: str,
) -> dict[str, Any]:
    """Aprova um passo em espera, com registro de quem aprovou."""
    return _decide_gate(conn, gate_id, approver, "approved")


def reject_workflow_step(
    conn: sqlite3.Connection,
    gate_id: int,
    approver: str,
    reason: str,
) -> dict[str, Any]:
    """Rejeita um passo em espera, com o motivo registrado."""
    return _decide_gate(conn, gate_id, approver, "rejected",
                        _check_text(reason, "reason"))


def notify_operator_on_event(
    event: str,
    operator: str,
    message: str,
    sink: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, Any]:
    """Notifica o operador local quando um evento relevante ocorre.

    A notificação é só um registro local (sem envio externo). Se um
    ``sink`` for informado, ele recebe a notificação e o resultado da
    entrega fica registrado; sem ele, a notificação fica como
    ``queued`` para o operador ler depois.
    """
    event = _check_text(event, "event")
    operator = _check_text(operator, "operator")
    message = _check_text(message, "message")
    notification = {"event": event, "operator": operator, "message": message,
                    "created_at": _now(), "status": "queued", "delivered": False}
    if sink is not None:
        if not callable(sink):
            raise ValidationError("sink deve ser chamável", field="sink")
        try:
            sink(notification)
        except Exception as exc:
            notification["status"] = "failed"
            notification["error"] = str(exc)
            return notification
        notification["status"] = "delivered"
        notification["delivered"] = True
    return notification


def throttle_automation_actions(
    key: str,
    limit: int,
    window_seconds: float,
    now: float | None = None,
    state: dict[str, list[float]] | None = None,
) -> dict[str, Any]:
    """Limita a taxa de ações automáticas por janela de tempo.

    Janela deslizante em memória: ``state`` guarda os instantes das
    ações por chave (o chamador persiste o dicionário entre chamadas).
    Devolve se a ação é permitida, quantas restam e, se negada, em
    quanto tempo haverá vaga.
    """
    key = _check_text(key, "key")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit deve ser inteiro positivo", field="limit")
    if isinstance(window_seconds, bool) or not isinstance(
            window_seconds, (int, float)) or window_seconds <= 0:
        raise ValidationError("window_seconds deve ser positivo",
                              field="window_seconds")
    moment = time.time() if now is None else float(now)
    state = {} if state is None else state
    stamps = [t for t in state.get(key, []) if moment - t < window_seconds]
    if len(stamps) >= limit:
        retry_after = window_seconds - (moment - stamps[0])
        state[key] = stamps
        return {"key": key, "allowed": False, "remaining": 0,
                "retry_after": round(max(retry_after, 0.0), 3)}
    stamps.append(moment)
    state[key] = stamps
    return {"key": key, "allowed": True, "remaining": limit - len(stamps),
            "retry_after": None}


def audit_automation_run(
    conn: sqlite3.Connection,
    run_id: str,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Registra a trilha completa de uma execução automática.

    Cada evento tem ``action`` e ``status``; ``compensable`` indica se o
    efeito pode ser desfeito e ``undo`` descreve como (texto livre, sem
    segredos). Devolve o resumo da execução registrada.
    """
    _ensure_schema(conn)
    run_id = _check_text(run_id, "run_id")
    if not isinstance(events, list) or not events:
        raise ValidationError("events deve ser uma lista não vazia", field="events")
    inserted = 0
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um objeto", field="events")
        action = _check_text(event.get("action"), "action")
        status = _check_text(event.get("status"), "status")
        conn.execute(
            "INSERT INTO automation_audit"
            " (run_id, action, status, detail, compensable, undo, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run_id, action, status,
             str(event.get("detail", "")),
             1 if event.get("compensable") else 0,
             str(event.get("undo", "")), _now()),
        )
        inserted += 1
    conn.commit()
    return {"run_id": run_id, "events_recorded": inserted}


def rollback_automation_effects(
    conn: sqlite3.Connection,
    run_id: str,
) -> dict[str, Any]:
    """Desfaz os efeitos de uma execução automática quando possível.

    Marca como desfeitos os eventos compensáveis ainda não desfeitos e
    lista os que não podem ser desfeitos (sem efeito compensatório
    registrado). Não executa nenhuma ação externa: o ``undo`` é apenas
    a descrição do que o operador deve desfazer.
    """
    _ensure_schema(conn)
    run_id = _check_text(run_id, "run_id")
    rows = conn.execute(
        "SELECT id, action, compensable, undo FROM automation_audit"
        " WHERE run_id = ? AND rolled_back = 0 ORDER BY id",
        (run_id,)).fetchall()
    if not rows:
        raise ValidationError(f"nenhum evento registrado para {run_id!r}",
                              field="run_id")
    undone: list[dict[str, Any]] = []
    not_compensable: list[dict[str, Any]] = []
    for row in rows:
        entry = {"id": row[0], "action": row[1], "undo": row[3]}
        if row[2]:
            conn.execute(
                "UPDATE automation_audit SET rolled_back = 1 WHERE id = ?",
                (row[0],))
            undone.append(entry)
        else:
            not_compensable.append(entry)
    conn.commit()
    return {"run_id": run_id, "undone": undone,
            "not_compensable": not_compensable,
            "rolled_back_count": len(undone)}
