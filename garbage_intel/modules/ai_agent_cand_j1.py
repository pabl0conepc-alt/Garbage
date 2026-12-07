"""Agente de investigação (grupo J — Plataforma, lote J02).

Planejamento de investigação em passos, execução com retentativa,
checkpoints de sessão, limites de passos, resumo de raciocínio e
detecção de loop. Tudo local, em SQLite ou em memória; nenhuma rede e
nenhum modelo externo — os manipuladores de passo são registrados pelo
chamador.

Limitação LGPD: as sessões guardam apenas objetivos, ferramentas e
observações do operador. Nada aqui coleta dado pessoal de terceiros.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Callable

from ..errors import ValidationError

__all__ = [
    "plan_multi_step_investigation",
    "execute_agent_step_with_retry",
    "checkpoint_agent_session",
    "restore_agent_checkpoint",
    "list_agent_sessions",
    "pause_agent_session",
    "set_agent_step_limit",
    "summarize_agent_reasoning",
    "detect_agent_loop",
]

#: Estados possíveis de uma sessão do agente.
SESSION_STATUSES = ("planned", "running", "paused", "finished", "failed")

#: Limites de passos por sessão.
MIN_STEP_LIMIT = 1
MAX_STEP_LIMIT = 1000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    goal TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned',
    step_limit INTEGER NOT NULL DEFAULT 10,
    plan TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES agent_sessions(id),
    state TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _now() -> str:
    """Devolve o instante atual em ISO 8601 (UTC)."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Cria as tabelas de sessões do agente se ainda não existirem."""
    conn.executescript(_SCHEMA)
    conn.commit()


def _check_text(value: Any, campo: str) -> str:
    """Valida um texto obrigatório e devolve-o sem espaços nas pontas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{campo} é obrigatório", field=campo)
    return value.strip()


def _get_session(conn: sqlite3.Connection, session_id: int) -> dict[str, Any]:
    """Busca uma sessão pelo id ou levanta ValidationError."""
    _ensure_schema(conn)
    row = conn.execute(
        "SELECT id, goal, status, step_limit, plan FROM agent_sessions"
        " WHERE id = ?", (session_id,)).fetchone()
    if row is None:
        raise ValidationError(f"sessão não encontrada: {session_id}",
                              field="session_id")
    return {"id": row[0], "goal": row[1], "status": row[2],
            "step_limit": row[3], "plan": json.loads(row[4])}


def plan_multi_step_investigation(
    conn: sqlite3.Connection,
    goal: str,
    tools: list[str],
    criteria: list[str] | None = None,
    max_steps: int = 10,
) -> dict[str, Any]:
    """Planeja uma investigação em passos, com ferramentas e critérios.

    Cada ferramenta vira um passo numerado; os critérios de parada
    ficam anexados ao plano. O plano cria uma sessão em estado
    ``planned`` com o limite de passos informado.
    """
    _ensure_schema(conn)
    goal = _check_text(goal, "goal")
    if not isinstance(tools, list) or not tools:
        raise ValidationError("tools deve ser uma lista não vazia", field="tools")
    clean_tools: list[str] = []
    for tool in tools:
        clean_tools.append(_check_text(tool, "tools"))
    if isinstance(max_steps, bool) or not isinstance(max_steps, int):
        raise ValidationError("max_steps deve ser inteiro", field="max_steps")
    if not MIN_STEP_LIMIT <= max_steps <= 50:
        raise ValidationError("max_steps deve estar entre 1 e 50",
                              field="max_steps")
    if len(clean_tools) > max_steps:
        raise ValidationError(
            f"plano com {len(clean_tools)} passos excede max_steps={max_steps}",
            field="max_steps")
    criteria = criteria or []
    if not isinstance(criteria, list) or any(
            not isinstance(c, str) for c in criteria):
        raise ValidationError("criteria deve ser lista de textos",
                              field="criteria")
    steps = [{"n": i + 1, "tool": tool, "status": "pending",
              "criteria": list(criteria)}
             for i, tool in enumerate(clean_tools)]
    cur = conn.execute(
        "INSERT INTO agent_sessions (goal, status, step_limit, plan, created_at)"
        " VALUES (?, 'planned', ?, ?, ?)",
        (goal, max_steps, json.dumps(steps, ensure_ascii=False), _now()),
    )
    conn.commit()
    return {"session_id": cur.lastrowid, "goal": goal, "status": "planned",
            "step_limit": max_steps, "steps": steps,
            "criteria": list(criteria)}


def execute_agent_step_with_retry(
    step: dict[str, Any],
    handler: Callable[[dict[str, Any], int], Any],
    max_retries: int = 3,
) -> dict[str, Any]:
    """Executa um passo do agente com nova tentativa em falha.

    O ``handler`` recebe o passo e o número da tentativa (começando em
    1) e pode levantar exceção; cada falha é registrada e o passo é
    tentado de novo até ``max_retries``. Devolve o resultado com o
    número de tentativas e, em falha total, o último erro.
    """
    if not isinstance(step, dict) or not step:
        raise ValidationError("step deve ser um dicionário não vazio",
                              field="step")
    if not callable(handler):
        raise ValidationError("handler deve ser chamável", field="handler")
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) \
            or max_retries < 1:
        raise ValidationError("max_retries deve ser inteiro positivo",
                              field="max_retries")
    last_error: str | None = None
    attempts = 0
    for attempt in range(1, max_retries + 1):
        attempts = attempt
        try:
            result = handler(step, attempt)
        except Exception as exc:  # noqa: BLE001 - retentativa cobre qualquer falha
            last_error = str(exc)
            continue
        return {"step": step.get("id", step.get("n", "?")),
                "status": "ok", "attempts": attempts, "result": result,
                "error": None}
    return {"step": step.get("id", step.get("n", "?")),
            "status": "failed", "attempts": attempts, "result": None,
            "error": last_error}


def checkpoint_agent_session(
    conn: sqlite3.Connection,
    session_id: int,
    state: dict[str, Any],
) -> dict[str, Any]:
    """Salva um ponto de restauração da sessão do agente.

    O estado é guardado como JSON; checkpoints antigos são mantidos e
    o mais recente é o padrão de restauração.
    """
    _ensure_schema(conn)
    _get_session(conn, session_id)
    if not isinstance(state, dict):
        raise ValidationError("state deve ser um dicionário", field="state")
    try:
        payload = json.dumps(state, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"state não serializável: {exc}", field="state")
    cur = conn.execute(
        "INSERT INTO agent_checkpoints (session_id, state, created_at)"
        " VALUES (?, ?, ?)", (session_id, payload, _now()),
    )
    conn.commit()
    return {"id": cur.lastrowid, "session_id": session_id,
            "created_at": _now()}


def restore_agent_checkpoint(
    conn: sqlite3.Connection,
    session_id: int,
    checkpoint_id: int | None = None,
) -> dict[str, Any]:
    """Restaura uma sessão do agente a partir de um checkpoint.

    Sem ``checkpoint_id``, restaura o mais recente. Devolve o estado
    guardado e o id do checkpoint usado.
    """
    _ensure_schema(conn)
    _get_session(conn, session_id)
    if checkpoint_id is None:
        row = conn.execute(
            "SELECT id, state FROM agent_checkpoints WHERE session_id = ?"
            " ORDER BY id DESC LIMIT 1", (session_id,)).fetchone()
    else:
        row = conn.execute(
            "SELECT id, state FROM agent_checkpoints"
            " WHERE session_id = ? AND id = ?", (session_id, checkpoint_id)
        ).fetchone()
    if row is None:
        raise ValidationError(
            f"nenhum checkpoint encontrado para a sessão {session_id}",
            field="checkpoint_id")
    return {"session_id": session_id, "checkpoint_id": row[0],
            "state": json.loads(row[1])}


def list_agent_sessions(
    conn: sqlite3.Connection,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Lista as sessões do agente, com estado e progresso.

    Sem ``status``, lista todas; com ele, só as daquele estado. O
    progresso é o número de passos do plano com status ``done``.
    """
    _ensure_schema(conn)
    if status is not None and status not in SESSION_STATUSES:
        raise ValidationError(f"status inválido: {status!r}", field="status")
    if status is None:
        rows = conn.execute(
            "SELECT id, goal, status, step_limit, plan FROM agent_sessions"
            " ORDER BY id").fetchall()
    else:
        rows = conn.execute(
            "SELECT id, goal, status, step_limit, plan FROM agent_sessions"
            " WHERE status = ? ORDER BY id", (status,)).fetchall()
    out: list[dict[str, Any]] = []
    for row in rows:
        plan = json.loads(row[4])
        done = sum(1 for s in plan if s.get("status") == "done")
        out.append({"id": row[0], "goal": row[1], "status": row[2],
                    "step_limit": row[3], "steps_total": len(plan),
                    "steps_done": done})
    return out


def pause_agent_session(
    conn: sqlite3.Connection,
    session_id: int,
) -> dict[str, Any]:
    """Pausa uma sessão do agente mantendo o contexto.

    Só sessões em ``planned`` ou ``running`` podem ser pausadas; uma
    sessão pausada pode ser retomada pelo chamador (o contexto fica
    guardado nos checkpoints).
    """
    session = _get_session(conn, session_id)
    if session["status"] not in ("planned", "running"):
        raise ValidationError(
            f"sessão {session_id} em estado {session['status']!r} não pode"
            " ser pausada", field="session_id")
    conn.execute(
        "UPDATE agent_sessions SET status = 'paused' WHERE id = ?",
        (session_id,),
    )
    conn.commit()
    return {"id": session_id, "goal": session["goal"], "status": "paused"}


def set_agent_step_limit(
    conn: sqlite3.Connection,
    session_id: int,
    limit: int,
) -> dict[str, Any]:
    """Define o limite de passos por sessão do agente.

    O limite fica entre 1 e 1000 e vale para os próximos passos da
    sessão; passos já executados não são apagados.
    """
    session = _get_session(conn, session_id)
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit deve ser inteiro", field="limit")
    if not MIN_STEP_LIMIT <= limit <= MAX_STEP_LIMIT:
        raise ValidationError(
            f"limit deve estar entre {MIN_STEP_LIMIT} e {MAX_STEP_LIMIT}",
            field="limit")
    conn.execute(
        "UPDATE agent_sessions SET step_limit = ? WHERE id = ?",
        (limit, session_id),
    )
    conn.commit()
    return {"id": session_id, "goal": session["goal"],
            "step_limit": limit, "status": session["status"]}


def summarize_agent_reasoning(steps: list[dict[str, Any]]) -> str:
    """Resume o raciocínio do agente em passos legíveis.

    Cada passo tem ``step`` (ou ``n``), ``action`` e, quando houver,
    ``observation`` e ``conclusion``. O resumo é texto puro, um passo
    por linha numerada, pronto para exibir ou guardar em relatório.
    """
    if not isinstance(steps, list) or not steps:
        raise ValidationError("steps deve ser uma lista não vazia",
                              field="steps")
    lines: list[str] = []
    for i, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise ValidationError("cada passo deve ser um objeto",
                                  field="steps")
        label = step.get("step", step.get("n", i))
        action = step.get("action", step.get("tool", ""))
        if not action:
            raise ValidationError("cada passo precisa de action ou tool",
                                  field="steps")
        line = f"{i}. Passo {label}: {action}"
        observation = step.get("observation")
        if observation:
            line += f" — observado: {observation}"
        conclusion = step.get("conclusion")
        if conclusion:
            line += f" — conclusão: {conclusion}"
        lines.append(line)
    return "\n".join(lines)


def detect_agent_loop(
    steps: list[dict[str, Any]],
    window: int = 3,
    threshold: int = 3,
) -> dict[str, Any]:
    """Detecta repetição de passos e interrompe o agente.

    Procura sequências de ``window`` ações que se repetem
    ``threshold`` vezes (ou mais) na trilha do agente. Devolve se há
    loop, a sequência repetida e quantas vezes ela ocorreu.
    """
    if not isinstance(steps, list) or not steps:
        raise ValidationError("steps deve ser uma lista não vazia",
                              field="steps")
    if isinstance(window, bool) or not isinstance(window, int) or window < 1:
        raise ValidationError("window deve ser inteiro positivo",
                              field="window")
    if isinstance(threshold, bool) or not isinstance(threshold, int) \
            or threshold < 2:
        raise ValidationError("threshold deve ser inteiro >= 2",
                              field="threshold")
    actions: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            raise ValidationError("cada passo deve ser um objeto",
                                  field="steps")
        action = step.get("action", step.get("tool", ""))
        if not action:
            raise ValidationError("cada passo precisa de action ou tool",
                                  field="steps")
        actions.append(str(action))
    if len(actions) < window * threshold:
        return {"loop_detected": False, "repeated": [], "occurrences": 0,
                "window": window}
    seen: dict[tuple[str, ...], int] = {}
    for i in range(len(actions) - window + 1):
        seq = tuple(actions[i:i + window])
        seen[seq] = seen.get(seq, 0) + 1
    worst = max(seen.items(), key=lambda kv: kv[1])
    if worst[1] >= threshold:
        return {"loop_detected": True, "repeated": list(worst[0]),
                "occurrences": worst[1], "window": window}
    return {"loop_detected": False, "repeated": [], "occurrences": 0,
            "window": window}
