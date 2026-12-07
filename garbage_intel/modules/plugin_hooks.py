"""Hooks de plugin do núcleo (lote J05, grupo J).

Registro em memória de funções de plugin por evento, com disparo
coletando resultados e erros por hook sem interromper os demais.
Os handlers são callables registrados pelo chamador; este módulo
nunca importa código nem executa entrada do operador.

Limitação LGPD: o payload de um evento não deve conter dados pessoais
de titulares; hooks só recebem o que o núcleo despachar.
"""

from __future__ import annotations

from typing import Any, Callable

from ..errors import ValidationError

__all__ = [
    "register_plugin_hook",
    "unregister_plugin_hook",
    "list_plugin_hooks",
    "dispatch_plugin_event",
]


def _check_registry(registry: Any) -> dict:
    """Valida o registro de hooks."""
    if not isinstance(registry, dict):
        raise ValidationError("registry precisa ser um dicionário")
    return registry


def _check_names(plugin: Any, event: Any) -> tuple[str, str]:
    """Valida e normaliza plugin e evento."""
    if not isinstance(plugin, str) or not plugin.strip():
        raise ValidationError("plugin não pode ser vazio")
    if not isinstance(event, str) or not event.strip():
        raise ValidationError("event não pode ser vazio")
    return plugin.strip(), event.strip()


def register_plugin_hook(
    registry: dict,
    plugin: str,
    event: str,
    handler: Callable[..., Any],
) -> dict[str, Any]:
    """Registra uma função de plugin em um evento do núcleo."""
    _check_registry(registry)
    plugin, event = _check_names(plugin, event)
    if not callable(handler):
        raise ValidationError("handler precisa ser chamável")
    hooks = registry.setdefault(event, [])
    for entry in hooks:
        if entry["plugin"] == plugin:
            raise ValidationError("hook já registrado para este plugin e evento")
    entry = {"plugin": plugin, "event": event, "handler": handler}
    hooks.append(entry)
    return {"plugin": plugin, "event": event, "registered": True, "total_for_event": len(hooks)}


def unregister_plugin_hook(registry: dict, plugin: str, event: str) -> dict[str, Any]:
    """Remove o registro de hook de um plugin em um evento."""
    _check_registry(registry)
    plugin, event = _check_names(plugin, event)
    hooks = registry.get(event) or []
    remaining = [h for h in hooks if h["plugin"] != plugin]
    if len(remaining) == len(hooks):
        raise ValidationError(f"hook não encontrado: {plugin} em {event}")
    if remaining:
        registry[event] = remaining
    else:
        registry.pop(event, None)
    return {"plugin": plugin, "event": event, "removed": True}


def list_plugin_hooks(registry: dict, event: str | None = None) -> list[dict[str, str]]:
    """Lista hooks registrados por plugin e evento."""
    _check_registry(registry)
    out: list[dict[str, str]] = []
    for evt in sorted(registry):
        if event is not None and evt != event:
            continue
        for entry in registry[evt]:
            out.append({"plugin": entry["plugin"], "event": evt})
    return out


def dispatch_plugin_event(
    registry: dict,
    event: str,
    payload: dict | None = None,
) -> dict[str, Any]:
    """Dispara um evento para os plugins inscritos.

    Cada handler recebe o payload; erros de um hook são registrados
    sem interromper os demais.
    """
    _check_registry(registry)
    if not isinstance(event, str) or not event.strip():
        raise ValidationError("event não pode ser vazio")
    if payload is not None and not isinstance(payload, dict):
        raise ValidationError("payload precisa ser um dicionário")
    data = dict(payload or {})
    results: list[dict[str, Any]] = []
    for entry in list(registry.get(event.strip(), [])):
        try:
            results.append({"plugin": entry["plugin"], "ok": True, "result": entry["handler"](data)})
        except Exception as exc:  # noqa: BLE001 - isolado por hook
            results.append({"plugin": entry["plugin"], "ok": False, "error": str(exc)})
    return {
        "event": event.strip(),
        "dispatched": len(results),
        "succeeded": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
        "results": results,
    }
