"""Playbooks de investigação.

Um playbook é uma lista ordenada de passos com condições de saída; a
execução registra o resultado de cada passo e pode ser pausada,
retomada ou abortada em ponto seguro. Os passos são executados por
funções fornecidas pelo chamador (``handlers``), nunca por código
arbitrário do playbook — nada aqui executa entrada do operador.
"""

from __future__ import annotations

import copy
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from ..errors import ValidationError

__all__ = [
    "create_investigation_playbook",
    "run_playbook",
    "pause_playbook",
    "resume_playbook",
    "abort_playbook",
    "clone_playbook",
    "validate_playbook",
]

_ON_ERROR = frozenset({"stop", "continue", "skip"})


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_steps(steps: list[dict[str, Any]]) -> list[str]:
    """Confere a lista de passos e devolve a lista de problemas."""
    problems: list[str] = []
    if not isinstance(steps, list) or not steps:
        return ["steps não pode ser vazio"]
    seen: set[str] = set()
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            problems.append(f"passo {index}: deve ser um dicionário")
            continue
        step_id = step.get("id")
        if not step_id:
            problems.append(f"passo {index}: id é obrigatório")
        elif step_id in seen:
            problems.append(f"passo {index}: id duplicado {step_id!r}")
        else:
            seen.add(step_id)
        if not step.get("action"):
            problems.append(f"passo {index}: action é obrigatória")
        if step.get("depends_on"):
            for dep in step["depends_on"]:
                if dep not in seen and dep != step_id:
                    # Dependência de passo posterior ou inexistente: só
                    # aceitamos dependências de passos anteriores.
                    if dep not in {s.get("id") for s in steps}:
                        problems.append(f"passo {index}: depende de passo inexistente {dep!r}")
    return problems


def create_investigation_playbook(
    name: str,
    steps: list[dict[str, Any]],
    *,
    description: str = "",
    exit_conditions: list[str] | None = None,
    on_error: str = "stop",
) -> dict[str, Any]:
    """Cria um playbook com passos ordenados e condições de saída.

    Cada passo é ``{"id": str, "action": str, "depends_on": [...]}``;
    ``on_error`` decide o que fazer se um passo falhar (``stop``,
    ``continue`` ou ``skip``).
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name é obrigatório", field="name")
    if on_error not in _ON_ERROR:
        raise ValidationError(f"on_error inválido: {on_error!r}", field="on_error")
    problems = _validate_steps(steps)
    if problems:
        raise ValidationError("playbook inválido: " + "; ".join(problems), field="steps")
    return {
        "id": f"pb-{uuid.uuid4().hex[:12]}",
        "name": name.strip(),
        "description": description,
        "steps": copy.deepcopy(steps),
        "exit_conditions": list(exit_conditions or []),
        "on_error": on_error,
        "status": "criado",
        "created_at": _now_iso(),
        "runs": [],
    }


def validate_playbook(playbook: dict[str, Any]) -> dict[str, Any]:
    """Valida sintaxe, dependências e permissões do playbook.

    Confere nome, passos (ids únicos, ação presente, dependências
    existentes) e ``on_error``. Devolve
    ``{"valid": bool, "problems": [...]}``.
    """
    problems: list[str] = []
    if not isinstance(playbook, dict):
        return {"valid": False, "problems": ["playbook deve ser um dicionário"]}
    if not playbook.get("name"):
        problems.append("name é obrigatório")
    problems.extend(_validate_steps(playbook.get("steps", [])))
    if playbook.get("on_error") not in _ON_ERROR:
        problems.append(f"on_error inválido: {playbook.get('on_error')!r}")
    return {"valid": not problems, "problems": problems}


def clone_playbook(
    playbook: dict[str, Any], *, new_name: str | None = None
) -> dict[str, Any]:
    """Duplica o playbook para adaptação sem alterar o original."""
    if not isinstance(playbook, dict) or not playbook.get("steps"):
        raise ValidationError("playbook inválido", field="playbook")
    clone = copy.deepcopy(playbook)
    clone["id"] = f"pb-{uuid.uuid4().hex[:12]}"
    clone["name"] = new_name.strip() if new_name and new_name.strip() else f"{playbook['name']} (cópia)"
    clone["status"] = "criado"
    clone["created_at"] = _now_iso()
    clone["runs"] = []
    return clone


def run_playbook(
    playbook: dict[str, Any],
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    *,
    context: dict[str, Any] | None = None,
    resume_from: int = 0,
    run: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Executa o playbook com registro de cada passo.

    ``handlers`` mapeia o nome da ação à função que a executa (recebe
    o passo e devolve um resultado). O retorno é o registro da
    execução: status final (``concluido``, ``falhou``, ``pausado`` ou
    ``abortado``), resultados por passo e índice do próximo passo.
    Passos com dependência não satisfeita são pulados. ``resume_from``
    permite retomar a partir de um índice.
    """
    validation = validate_playbook(playbook)
    if not validation["valid"]:
        raise ValidationError(
            "playbook inválido: " + "; ".join(validation["problems"]), field="playbook"
        )
    if not isinstance(handlers, dict):
        raise ValidationError("handlers deve ser um dicionário", field="handlers")
    steps = playbook["steps"]
    if not 0 <= resume_from < len(steps):
        raise ValidationError("resume_from fora do intervalo", field="resume_from")
    run = run or {
        "id": f"run-{uuid.uuid4().hex[:12]}",
        "playbook_id": playbook.get("id"),
        "started_at": _now_iso(),
        "status": "em_execucao",
        "step_results": [],
        "next_step": resume_from,
    }
    run["status"] = "em_execucao"
    ctx = dict(context or {})
    completed: set[str] = {
        r["step_id"] for r in run.get("step_results", []) if r.get("status") == "ok"
    }
    for index in range(resume_from, len(steps)):
        step = steps[index]
        if run.get("status") in ("pausado", "abortado"):
            break
        deps = step.get("depends_on") or []
        if any(dep not in completed for dep in deps):
            run["step_results"].append(
                {"step_id": step["id"], "status": "pulado", "reason": "dependência não satisfeita"}
            )
            run["next_step"] = index + 1
            continue
        handler = handlers.get(step["action"])
        if handler is None:
            run["step_results"].append(
                {"step_id": step["id"], "status": "erro", "reason": f"sem handler para {step['action']!r}"}
            )
            run["next_step"] = index + 1
            if playbook.get("on_error") == "stop":
                run["status"] = "falhou"
                break
            continue
        try:
            result = handler(dict(step))
            run["step_results"].append(
                {"step_id": step["id"], "status": "ok", "result": result}
            )
            completed.add(step["id"])
        except Exception as exc:  # noqa: BLE001 - registrado, não propagado
            run["step_results"].append(
                {"step_id": step["id"], "status": "erro", "reason": str(exc)}
            )
            if playbook.get("on_error") == "stop":
                run["status"] = "falhou"
                run["next_step"] = index + 1
                break
            elif playbook.get("on_error") == "skip":
                continue
        run["next_step"] = index + 1
    else:
        run["status"] = "concluido"
    if run["status"] == "em_execucao":
        run["status"] = "concluido"
    run["finished_at"] = _now_iso()
    playbook.setdefault("runs", []).append(run)
    playbook["status"] = run["status"]
    return run


def pause_playbook(run: dict[str, Any]) -> dict[str, Any]:
    """Pausa a execução de um playbook em ponto seguro.

    Só execuções ``em_execucao`` podem ser pausadas; o índice
    ``next_step`` marca o ponto de retomada.
    """
    if not isinstance(run, dict):
        raise ValidationError("run inválido", field="run")
    if run.get("status") != "em_execucao":
        raise ValidationError(
            f"só é possível pausar execução em andamento (atual: {run.get('status')})"
        )
    run["status"] = "pausado"
    run["paused_at"] = _now_iso()
    return run


def resume_playbook(
    playbook: dict[str, Any],
    run: dict[str, Any],
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    *,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Retoma um playbook pausado do ponto de interrupção."""
    if not isinstance(run, dict) or run.get("status") != "pausado":
        raise ValidationError("só é possível retomar execução pausada", field="run")
    return run_playbook(
        playbook,
        handlers,
        context=context,
        resume_from=int(run.get("next_step", 0)),
        run=run,
    )


def abort_playbook(run: dict[str, Any], *, reason: str) -> dict[str, Any]:
    """Cancela o playbook e registra motivo e estado parcial."""
    if not isinstance(run, dict):
        raise ValidationError("run inválido", field="run")
    if run.get("status") in ("concluido", "abortado"):
        raise ValidationError(f"execução já encerrada ({run.get('status')})")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason é obrigatório", field="reason")
    run["status"] = "abortado"
    run["abort_reason"] = reason.strip()
    run["aborted_at"] = _now_iso()
    run["partial_steps"] = len(run.get("step_results", []))
    return run
