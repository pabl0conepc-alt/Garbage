"""Agendador local de jobs (lote J05, grupo J).

Registro em memória de jobs recorrentes (expressão cron de 5 campos)
e únicos. Nada é executado em segundo plano por este módulo: a
execução ocorre quando o chamador invoca ``run_job_now`` com um
``runner`` — o que mantém o comportamento determinístico e offline.

Limitação LGPD: jobs não devem carregar dados pessoais em nome ou
argumentos; use identificadores do caso.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from ..errors import ValidationError

__all__ = [
    "schedule_recurring_job",
    "schedule_one_time_job",
    "cancel_scheduled_job",
    "list_scheduled_jobs",
    "run_job_now",
]

_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def _parse_cron_field(field: str, low: int, high: int) -> set[int]:
    """Expande um campo cron (``*``, listas, intervalos, passos)."""
    values: set[int] = set()
    for part in field.split(","):
        part = part.strip()
        step = 1
        if "/" in part:
            part, step_text = part.split("/", 1)
            if not step_text.isdigit() or int(step_text) < 1:
                raise ValidationError(f"passo cron inválido: {field}")
            step = int(step_text)
        if part == "*":
            start, end = low, high
        elif "-" in part:
            start_text, end_text = part.split("-", 1)
            if not start_text.isdigit() or not end_text.isdigit():
                raise ValidationError(f"intervalo cron inválido: {field}")
            start, end = int(start_text), int(end_text)
        elif part.isdigit():
            start = end = int(part)
        else:
            raise ValidationError(f"campo cron inválido: {field}")
        if start < low or end > high or start > end:
            raise ValidationError(f"campo cron fora do intervalo: {field}")
        values.update(range(start, end + 1, step))
    return values


def _parse_cron(expr: str) -> list[set[int]]:
    """Valida e expande uma expressão cron de 5 campos."""
    if not isinstance(expr, str):
        raise ValidationError("cron precisa ser uma string")
    fields = expr.split()
    if len(fields) != 5:
        raise ValidationError("expressão cron precisa ter 5 campos")
    return [_parse_cron_field(f, low, high) for f, (low, high) in zip(fields, _CRON_RANGES)]


def _next_cron_run(parsed: list[set[int]], ref: datetime) -> datetime:
    """Calcula a próxima ocorrência (varredura minuto a minuto, até 1 ano)."""
    candidate = (ref + timedelta(minutes=1)).replace(second=0, microsecond=0)
    limit = ref + timedelta(days=366)
    while candidate <= limit:
        weekday = candidate.weekday()  # segunda=0; cron: domingo=0/7
        cron_weekday = (weekday + 1) % 7
        if (
            candidate.minute in parsed[0]
            and candidate.hour in parsed[1]
            and candidate.day in parsed[2]
            and candidate.month in parsed[3]
            and (cron_weekday in parsed[4] or (7 in parsed[4] and cron_weekday == 0))
        ):
            return candidate
        candidate += timedelta(minutes=1)
    raise ValidationError("nenhuma ocorrência nos próximos 366 dias")


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _check_registry(registry: Any) -> dict:
    """Valida o registro de jobs."""
    if not isinstance(registry, dict):
        raise ValidationError("registry precisa ser um dicionário")
    return registry


def schedule_recurring_job(
    registry: dict,
    name: str,
    cron_expr: str,
    handler: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Agenda um job recorrente com expressão cron local."""
    _check_registry(registry)
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name não pode ser vazio")
    if not isinstance(handler, str) or not handler.strip():
        raise ValidationError("handler não pode ser vazio")
    parsed = _parse_cron(cron_expr)
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    job = {
        "id": str(uuid.uuid4()),
        "name": name.strip(),
        "kind": "recorrente",
        "cron": cron_expr,
        "handler": handler.strip(),
        "next_run": _next_cron_run(parsed, ref).isoformat(),
        "status": "agendado",
        "created_at": _iso_now(),
        "runs": 0,
        "last_run": None,
        "last_result": None,
    }
    registry[job["id"]] = job
    return dict(job)


def schedule_one_time_job(
    registry: dict,
    name: str,
    run_at: str | datetime,
    handler: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Agenda um job único para data e hora definidas."""
    _check_registry(registry)
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name não pode ser vazio")
    if not isinstance(handler, str) or not handler.strip():
        raise ValidationError("handler não pode ser vazio")
    if isinstance(run_at, str):
        try:
            when = datetime.fromisoformat(run_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"run_at inválido: {run_at}") from exc
    elif isinstance(run_at, datetime):
        when = run_at
    else:
        raise ValidationError("run_at precisa ser ISO 8601 ou datetime")
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    if when <= ref:
        raise ValidationError("run_at precisa ser no futuro")
    job = {
        "id": str(uuid.uuid4()),
        "name": name.strip(),
        "kind": "unico",
        "cron": None,
        "handler": handler.strip(),
        "next_run": when.isoformat(),
        "status": "agendado",
        "created_at": _iso_now(),
        "runs": 0,
        "last_run": None,
        "last_result": None,
    }
    registry[job["id"]] = job
    return dict(job)


def cancel_scheduled_job(registry: dict, job_id: str) -> dict[str, Any]:
    """Cancela um job agendado antes da execução."""
    _check_registry(registry)
    job = registry.get(job_id)
    if job is None:
        raise ValidationError(f"job não encontrado: {job_id}")
    if job["status"] == "cancelado":
        raise ValidationError("job já está cancelado")
    if job["status"] == "concluido":
        raise ValidationError("job único já executado não pode ser cancelado")
    job["status"] = "cancelado"
    return dict(job)


def list_scheduled_jobs(registry: dict, status: str | None = None) -> list[dict[str, Any]]:
    """Lista jobs agendados com a próxima execução."""
    _check_registry(registry)
    jobs = [dict(j) for j in registry.values()]
    if status is not None:
        jobs = [j for j in jobs if j["status"] == status]
    return sorted(jobs, key=lambda j: (j["next_run"] or "", j["name"]))


def run_job_now(
    registry: dict,
    job_id: str,
    runner: Callable[[dict[str, Any]], Any],
) -> dict[str, Any]:
    """Executa um job agendado imediatamente, fora do horário."""
    _check_registry(registry)
    job = registry.get(job_id)
    if job is None:
        raise ValidationError(f"job não encontrado: {job_id}")
    if job["status"] == "cancelado":
        raise ValidationError("job cancelado não pode ser executado")
    if job["kind"] == "unico" and job["status"] == "concluido":
        raise ValidationError("job único já executado não pode ser executado novamente")
    if not callable(runner):
        raise ValidationError("runner precisa ser chamável")
    try:
        result = runner(dict(job))
        job["last_result"] = {"ok": True, "result": result}
    except Exception as exc:  # noqa: BLE001 - registrado no job
        job["last_result"] = {"ok": False, "error": str(exc)}
        job["runs"] += 1
        job["last_run"] = _iso_now()
        raise
    job["runs"] += 1
    job["last_run"] = _iso_now()
    if job["kind"] == "unico":
        job["status"] = "concluido"
    return dict(job)
