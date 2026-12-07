"""Fila de tarefas da workstation (grupo J, lote J03).

Fila em memória, offline, só biblioteca padrão: enfileiramento com
prioridade e dependências, retirada respeitando prioridade, cancelamento,
timeout, registro de resultado, re-tentativa com backoff exponencial,
encadeamento condicional, fan-out paralelo e agregação de resultados.

A fila é um dicionário ``{"tasks": [...]}`` criado por
:func:`enqueue_task` quando nenhum é passado; as funções mutam a fila
no lugar e devolvem o objeto criado ou alterado. Nada é executado aqui:
as tarefas são descrições; a execução cabe ao operador ou a outro
componente. Nenhuma entrada do operador é executada como código.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import NotFoundError, ValidationError

__all__ = [
    "retry_failed_job",
    "enqueue_task",
    "dequeue_task",
    "list_task_queue",
    "cancel_queued_task",
    "set_task_timeout",
    "record_task_result",
    "chain_tasks_conditionally",
    "fan_out_tasks",
    "aggregate_parallel_results",
]

_MAX_TASKS = 10_000
_MAX_FANOUT = 1_000

STATUSES = ("pending", "running", "done", "failed", "cancelled", "dead")
RESULT_STATUSES = ("done", "failed")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex


def _queue(value: Any) -> dict[str, Any]:
    if value is None:
        return {"tasks": [], "created_at": _now()}
    if not isinstance(value, Mapping) or "tasks" not in value:
        raise ValidationError("queue must be a mapping created by enqueue_task")
    if not isinstance(value["tasks"], list):
        raise ValidationError("queue tasks must be a list")
    return value  # type: ignore[return-value]


def _find_task(queue: dict[str, Any], task_id: str) -> dict[str, Any]:
    for task in queue["tasks"]:
        if task["id"] == task_id:
            return task
    raise NotFoundError(f"task not found: {task_id}")


def _positive_int(value: Any, field: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValidationError(f"{field} must be an integer >= {minimum}")
    return value


def enqueue_task(
    queue: Any = None,
    name: Any = None,
    *,
    priority: int = 0,
    depends_on: Any = None,
    payload: Any = None,
    timeout_seconds: Any = None,
) -> dict[str, Any]:
    """Enfileira tarefa com prioridade e dependências.

    ``priority`` maior é atendida primeiro; ``depends_on`` é a lista de
    ids de tarefas que precisam terminar como ``done`` antes desta ser
    retirada. Devolve a fila (criada quando ``queue`` é ``None``); a
    tarefa fica em ``fila["tasks"]``. Dependências precisam existir na
    fila.
    """
    q = _queue(queue)
    name = _text(name, "name")
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise ValidationError("priority must be an integer")
    if len(q["tasks"]) >= _MAX_TASKS:
        raise ValidationError(f"queue exceeds the {_MAX_TASKS} task limit")
    deps: list[str] = []
    if depends_on is not None:
        if isinstance(depends_on, str):
            depends_on = [depends_on]
        if isinstance(depends_on, (bytes, Mapping)) or not isinstance(depends_on, Iterable):
            raise ValidationError("depends_on must be a task id or a sequence of task ids")
        deps = [_text(item, "dependency id") for item in depends_on]
        known = {task["id"] for task in q["tasks"]}
        for dep in deps:
            if dep not in known:
                raise ValidationError(f"unknown dependency task: {dep}")
    if payload is not None and not isinstance(payload, Mapping):
        raise ValidationError("payload must be a mapping")
    if timeout_seconds is not None:
        timeout_seconds = _positive_int(timeout_seconds, "timeout_seconds")
    task = {
        "id": _new_id(),
        "name": name,
        "priority": priority,
        "depends_on": deps,
        "payload": dict(payload) if payload else {},
        "timeout_seconds": timeout_seconds,
        "status": "pending",
        "attempts": 0,
        "created_at": _now(),
        "started_at": None,
        "finished_at": None,
        "result": None,
        "error": None,
        "duration_seconds": None,
        "run_if": None,
        "parent_id": None,
    }
    q["tasks"].append(task)
    return q


def dequeue_task(queue: Any) -> dict[str, Any] | None:
    """Retira próxima tarefa da fila respeitando prioridade.

    Escolhe, entre as pendentes cujas dependências já terminaram como
    ``done``, a de maior prioridade (desempate: mais antiga primeiro),
    marca como ``running`` e a devolve. Devolve ``None`` quando não há
    tarefa pronta.
    """
    q = _queue(queue)
    done = {task["id"] for task in q["tasks"] if task["status"] == "done"}
    ready = [
        task for task in q["tasks"]
        if task["status"] == "pending"
        and all(dep in done for dep in task.get("depends_on", []))
    ]
    if not ready:
        return None
    ready.sort(key=lambda task: (-task["priority"], task["created_at"]))
    task = ready[0]
    task["status"] = "running"
    task["started_at"] = _now()
    task["attempts"] += 1
    return task


def list_task_queue(queue: Any, *, status: Any = None) -> dict[str, Any]:
    """Lista tarefas pendentes, em execução e falhas.

    Sem ``status``, devolve todas; com ``status``, só as daquele estado
    (pending, running, done, failed, cancelled, dead). Devolve também a
    contagem por estado e o total.
    """
    q = _queue(queue)
    if status is not None:
        status = _text(status, "status")
        if status not in STATUSES:
            raise ValidationError(f"unknown status: {status}")
    tasks = [task for task in q["tasks"] if status is None or task["status"] == status]
    counts = {state: 0 for state in STATUSES}
    for task in q["tasks"]:
        counts[task["status"]] = counts.get(task["status"], 0) + 1
    return {"tasks": tasks, "total": len(q["tasks"]), "counts": counts, "filter": status}


def cancel_queued_task(queue: Any, task_id: Any) -> dict[str, Any]:
    """Cancela tarefa ainda na fila.

    Só tarefas ``pending`` podem ser canceladas; tarefa em execução,
    concluída ou já cancelada levanta ``ValidationError``. Devolve a
    tarefa cancelada.
    """
    q = _queue(queue)
    task = _find_task(q, _text(task_id, "task_id"))
    if task["status"] != "pending":
        raise ValidationError(f"only pending tasks can be cancelled (status is {task['status']})")
    task["status"] = "cancelled"
    task["finished_at"] = _now()
    return task


def set_task_timeout(task: Any, timeout_seconds: Any) -> dict[str, Any]:
    """Define tempo máximo de execução por tarefa.

    ``timeout_seconds`` precisa ser inteiro positivo. Devolve a tarefa
    com o novo timeout. O timeout é só um registro: este módulo não
    interrompe execuções (não usa ``signal`` contra processos alheios).
    """
    if not isinstance(task, Mapping) or "id" not in task or "status" not in task:
        raise ValidationError("task must be a mapping created by enqueue_task")
    task["timeout_seconds"] = _positive_int(timeout_seconds, "timeout_seconds")
    return task  # type: ignore[return-value]


def record_task_result(
    queue: Any,
    task_id: Any,
    *,
    status: Any,
    output: Any = None,
    duration_seconds: Any = None,
    error: Any = None,
) -> dict[str, Any]:
    """Registra resultado, duração e saída da tarefa.

    ``status`` é ``done`` ou ``failed``. Tarefas ``failed`` sem
    ``error`` registrado ganham ``error`` vazio explícito. Devolve a
    tarefa atualizada, com ``finished_at`` preenchido.
    """
    q = _queue(queue)
    task = _find_task(q, _text(task_id, "task_id"))
    status = _text(status, "status")
    if status not in RESULT_STATUSES:
        raise ValidationError("status must be 'done' or 'failed'")
    if duration_seconds is not None:
        if isinstance(duration_seconds, bool) or not isinstance(duration_seconds, (int, float)) or duration_seconds < 0:
            raise ValidationError("duration_seconds must be a non-negative number")
    if error is not None:
        error = _text(error, "error")
    task["status"] = status
    task["result"] = output
    task["duration_seconds"] = duration_seconds
    task["error"] = error
    task["finished_at"] = _now()
    return task


def retry_failed_job(
    task: Any,
    *,
    max_retries: int = 3,
    base_delay_seconds: float = 60,
) -> dict[str, Any]:
    """Reagenda job falho com backoff exponencial.

    Só tarefas ``failed`` podem ser reagendadas. O atraso é
    ``base_delay_seconds * 2 ** attempts`` (attempts já feitos), e o
    status volta a ``pending`` com ``next_attempt_at`` e ``retry_delay``
    registrados. Quando ``attempts`` chega a ``max_retries``, a tarefa
    vira ``dead`` e não é reagendada.
    """
    if not isinstance(task, Mapping) or "id" not in task or "status" not in task:
        raise ValidationError("task must be a mapping created by enqueue_task")
    if task["status"] != "failed":
        raise ValidationError(f"only failed tasks can be retried (status is {task['status']})")
    max_retries = _positive_int(max_retries, "max_retries")
    if isinstance(base_delay_seconds, bool) or not isinstance(base_delay_seconds, (int, float)) or base_delay_seconds <= 0:
        raise ValidationError("base_delay_seconds must be a positive number")
    attempts = task.get("attempts", 0)
    if attempts >= max_retries:
        task["status"] = "dead"
        task["finished_at"] = _now()
        return task  # type: ignore[return-value]
    delay = base_delay_seconds * (2 ** attempts)
    task["status"] = "pending"
    task["retry_delay_seconds"] = delay
    task["next_attempt_at"] = _now()
    task["error"] = None
    return task  # type: ignore[return-value]


def chain_tasks_conditionally(
    queue: Any,
    tasks: Any,
    *,
    condition: Any,
) -> dict[str, Any]:
    """Encadeia tarefas com condição sobre o resultado anterior.

    ``tasks`` é a lista de nomes (ou mapeamentos com ``name`` e
    ``priority``) a enfileirar em ordem, cada uma dependendo da
    anterior. ``condition`` descreve quando a próxima roda, por
    exemplo ``{"on_status": "done"}`` ou ``{"on_status": "failed"}``,
    e é guardada em ``run_if`` de cada tarefa encadeada (exceto a
    primeira). Devolve a cadeia com os ids criados.
    """
    q = _queue(queue)
    if isinstance(tasks, (str, bytes, Mapping)) or not isinstance(tasks, Iterable):
        raise ValidationError("tasks must be a sequence of names or mappings")
    names = list(tasks)
    if not names:
        raise ValidationError("tasks must not be empty")
    if not isinstance(condition, Mapping):
        raise ValidationError("condition must be a mapping")
    on_status = condition.get("on_status", "done")
    if on_status not in RESULT_STATUSES:
        raise ValidationError("condition on_status must be 'done' or 'failed'")
    previous_id: str | None = None
    created: list[dict[str, Any]] = []
    for spec in names:
        if isinstance(spec, str):
            task_name, priority = spec, 0
        elif isinstance(spec, Mapping):
            task_name = spec.get("name")
            priority = spec.get("priority", 0)
        else:
            raise ValidationError("each task must be a name or a mapping")
        enqueue_task(q, task_name, priority=priority,
                     depends_on=[previous_id] if previous_id else None)
        task = q["tasks"][-1]
        if previous_id is not None:
            task["run_if"] = {"on_status": on_status, "after_task": previous_id}
        created.append(task)
        previous_id = task["id"]
    return {"chain": [task["id"] for task in created], "condition": {"on_status": on_status},
            "tasks": created}


def fan_out_tasks(
    queue: Any,
    name: Any,
    items: Any,
    *,
    priority: int = 0,
) -> dict[str, Any]:
    """Divide trabalho em tarefas paralelas com agregação.

    Cria uma tarefa por item (cada uma com ``payload={"item": ...}`` e
    ``parent_id`` comum), todas com o mesmo nome base. Devolve o id do
    pai e a lista de tarefas criadas. O limite é 1000 itens por chamada.
    """
    q = _queue(queue)
    name = _text(name, "name")
    if isinstance(items, (str, bytes, Mapping)) or not isinstance(items, Iterable):
        raise ValidationError("items must be a sequence")
    items = list(items)
    if not items:
        raise ValidationError("items must not be empty")
    if len(items) > _MAX_FANOUT:
        raise ValidationError(f"fan-out exceeds the {_MAX_FANOUT} item limit")
    parent_id = _new_id()
    created: list[dict[str, Any]] = []
    for item in items:
        enqueue_task(q, name, priority=priority, payload={"item": item})
        task = q["tasks"][-1]
        task["parent_id"] = parent_id
        created.append(task)
    return {"parent_id": parent_id, "name": name, "task_count": len(created), "tasks": created}


def aggregate_parallel_results(results: Any) -> dict[str, Any]:
    """Agrega resultados de tarefas paralelas em um resumo.

    Recebe a lista de resultados ``{task_id, status, output, error,
    duration_seconds}`` e devolve contagens por estado, taxa de
    sucesso, duração total e média, lista de falhas e lista de saídas
    das tarefas concluídas.
    """
    if isinstance(results, (str, bytes, Mapping)) or not isinstance(results, Iterable):
        raise ValidationError("results must be a sequence of mappings")
    items = list(results)
    counts = {state: 0 for state in RESULT_STATUSES}
    outputs: list[Any] = []
    failures: list[dict[str, Any]] = []
    durations: list[float] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValidationError(f"result {index} must be a mapping")
        status = _text(item.get("status"), "status")
        if status not in RESULT_STATUSES:
            raise ValidationError("result status must be 'done' or 'failed'")
        counts[status] += 1
        duration = item.get("duration_seconds")
        if duration is not None:
            if isinstance(duration, bool) or not isinstance(duration, (int, float)) or duration < 0:
                raise ValidationError("duration_seconds must be a non-negative number")
            durations.append(float(duration))
        if status == "done":
            outputs.append(item.get("output"))
        else:
            failures.append({"task_id": item.get("task_id"),
                             "error": item.get("error")})
    total = len(items)
    success_rate = (counts["done"] / total) if total else 0.0
    return {
        "total": total,
        "counts": counts,
        "success_rate": round(success_rate, 4),
        "total_duration_seconds": round(sum(durations), 3),
        "mean_duration_seconds": round(sum(durations) / len(durations), 3) if durations else None,
        "outputs": outputs,
        "failures": failures,
    }
