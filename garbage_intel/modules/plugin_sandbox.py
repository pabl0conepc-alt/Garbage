"""Sandbox de plugins da workstation.

Isola plugins com limites de CPU, RAM e disco, restringe o sistema de
arquivos a diretórios permitidos, bloqueia rede por padrão (salvo
exceções declaradas) e permite quarentena e encerramento de processos
que excedam os limites.

As funções aqui operam sobre registros em memória (dicionários) e
políticas declarativas; a aplicação efetiva dos limites ao processo do
plugin cabe ao supervisor que lança o plugin (por exemplo, via
``resource.setrlimit`` no preexec). Nenhuma função executa código do
plugin nem faz rede.
"""

from __future__ import annotations

import os
import signal
import uuid
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

from ..errors import ValidationError

__all__ = [
    "enable_plugin_sandbox",
    "set_plugin_resource_limits",
    "monitor_plugin_resources",
    "kill_plugin_process",
    "quarantine_plugin",
    "release_plugin_from_quarantine",
    "sandbox_plugin_filesystem",
    "limit_plugin_network_access",
]


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _require_plugin_id(plugin_id: str) -> str:
    """Valida e normaliza o identificador do plugin."""
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValidationError("plugin_id é obrigatório", field="plugin_id")
    return plugin_id.strip()


def enable_plugin_sandbox(
    plugin_id: str,
    *,
    cpu_seconds: int = 60,
    memory_mb: int = 256,
    disk_mb: int = 512,
    allow_network: bool = False,
) -> dict[str, Any]:
    """Ativa o isolamento do plugin com limites de CPU, RAM e disco.

    Devolve a política de sandbox criada (ainda não aplicada a nenhum
    processo: use o supervisor para aplicar os limites ao lançar o
    plugin). Todos os limites devem ser positivos.
    """
    plugin_id = _require_plugin_id(plugin_id)
    limits = set_plugin_resource_limits(
        plugin_id, cpu_seconds=cpu_seconds, memory_mb=memory_mb, disk_mb=disk_mb
    )
    return {
        "plugin_id": plugin_id,
        "enabled": True,
        "enabled_at": _now_iso(),
        "limits": limits,
        "filesystem": {"allowed_dirs": [], "read_only": True},
        "network": {"allowed": allow_network, "allowed_hosts": []},
        "status": "ativo",
    }


def set_plugin_resource_limits(
    plugin_id: str,
    *,
    cpu_seconds: int | None = None,
    memory_mb: int | None = None,
    disk_mb: int | None = None,
) -> dict[str, Any]:
    """Define limites de recursos por plugin.

    Valores ``None`` mantêm o padrão. Devolve o dicionário de limites
    (segundos de CPU, MB de RAM e MB de disco) pronto para o supervisor
    aplicar com ``resource.setrlimit``.
    """
    plugin_id = _require_plugin_id(plugin_id)
    limits: dict[str, Any] = {"plugin_id": plugin_id}
    for name, value, default in (
        ("cpu_seconds", cpu_seconds, 60),
        ("memory_mb", memory_mb, 256),
        ("disk_mb", disk_mb, 512),
    ):
        chosen = default if value is None else value
        if not isinstance(chosen, int) or isinstance(chosen, bool) or chosen <= 0:
            raise ValidationError(f"{name} deve ser um inteiro positivo", field=name)
        limits[name] = chosen
    return limits


def monitor_plugin_resources(
    plugin_id: str, usage: dict[str, Any], limits: dict[str, Any]
) -> dict[str, Any]:
    """Monitora o uso de recursos do plugin em execução.

    Compara ``usage`` (``cpu_seconds``, ``memory_mb``, ``disk_mb``)
    com ``limits`` e devolve o status (``ok``, ``alerta`` a 80% do
    limite ou ``excedido``) e a lista de violações.
    """
    plugin_id = _require_plugin_id(plugin_id)
    if not isinstance(usage, dict) or not isinstance(limits, dict):
        raise ValidationError("usage e limits devem ser dicionários")
    violations: list[dict[str, Any]] = []
    for key in ("cpu_seconds", "memory_mb", "disk_mb"):
        used = usage.get(key)
        limit = limits.get(key)
        if used is None or limit is None:
            continue
        if not isinstance(used, (int, float)) or not isinstance(limit, (int, float)):
            raise ValidationError(f"{key} deve ser numérico", field=key)
        ratio = used / limit if limit else 0.0
        if ratio >= 1.0:
            violations.append({"resource": key, "used": used, "limit": limit, "level": "excedido"})
        elif ratio >= 0.8:
            violations.append({"resource": key, "used": used, "limit": limit, "level": "alerta"})
    status = "ok"
    if any(v["level"] == "excedido" for v in violations):
        status = "excedido"
    elif violations:
        status = "alerta"
    return {
        "plugin_id": plugin_id,
        "checked_at": _now_iso(),
        "usage": dict(usage),
        "status": status,
        "violations": violations,
        "should_kill": status == "excedido",
    }


def kill_plugin_process(
    pid: int,
    processes: dict[int, dict[str, Any]] | None = None,
    *,
    sig: int = signal.SIGTERM,
) -> dict[str, Any]:
    """Encerra o processo de um plugin que excedeu os limites.

    Com ``processes`` (registro pid -> info), marca o processo como
    encerrado no registro sem tocar no sistema. Sem registro, envia o
    sinal de fato com ``os.kill`` (levanta ValidationError se o processo
    não existir). Nunca mata o próprio processo nem o PID 1.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        raise ValidationError("pid inválido", field="pid")
    if pid == os.getpid():
        raise ValidationError("não é permitido encerrar o próprio processo")
    if processes is not None:
        info = processes.get(pid)
        if info is None:
            raise ValidationError(f"pid {pid} não está no registro", field="pid")
        info["status"] = "encerrado"
        info["killed_at"] = _now_iso()
        info["signal"] = sig
        return {"pid": pid, "killed": True, "signal": sig, "via": "registro"}
    try:
        os.kill(pid, sig)
    except ProcessLookupError as exc:
        raise ValidationError(f"processo {pid} não existe") from exc
    except PermissionError as exc:
        raise ValidationError(f"sem permissão para encerrar o processo {pid}") from exc
    return {"pid": pid, "killed": True, "signal": sig, "via": "os.kill"}


def quarantine_plugin(
    plugin_id: str, *, reason: str, registry: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Isola um plugin suspeito sem desinstalá-lo.

    Marca o plugin como em quarentena (rede e execução bloqueadas) e,
    se um ``registry`` for dado, atualiza o registro do plugin in place.
    """
    plugin_id = _require_plugin_id(plugin_id)
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason é obrigatório", field="reason")
    record = {
        "plugin_id": plugin_id,
        "status": "quarentena",
        "reason": reason.strip(),
        "quarantined_at": _now_iso(),
        "quarantine_id": f"q-{uuid.uuid4().hex[:10]}",
    }
    if registry is not None:
        registry[plugin_id] = record
    return record


def release_plugin_from_quarantine(
    plugin_id: str,
    *,
    reviewed_by: str,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Libera o plugin da quarentena após revisão.

    Exige o nome do revisor. Se um ``registry`` for dado, o plugin
    precisa estar nele e em quarentena; caso contrário levanta erro.
    """
    plugin_id = _require_plugin_id(plugin_id)
    if not isinstance(reviewed_by, str) or not reviewed_by.strip():
        raise ValidationError("reviewed_by é obrigatório", field="reviewed_by")
    if registry is not None:
        record = registry.get(plugin_id)
        if record is None:
            raise ValidationError(f"plugin {plugin_id} não está no registro", field="plugin_id")
        if record.get("status") != "quarentena":
            raise ValidationError(f"plugin {plugin_id} não está em quarentena")
        record["status"] = "ativo"
        record["released_at"] = _now_iso()
        record["released_by"] = reviewed_by.strip()
        return record
    return {
        "plugin_id": plugin_id,
        "status": "ativo",
        "released_at": _now_iso(),
        "released_by": reviewed_by.strip(),
    }


def sandbox_plugin_filesystem(
    plugin_id: str,
    allowed_dirs: list[str],
    *,
    base_dir: str = "/srv/garbeige/plugins",
    read_only: bool = True,
) -> dict[str, Any]:
    """Restringe o acesso do plugin a diretórios permitidos.

    Todos os diretórios devem ser absolutos e estar dentro de
    ``base_dir``; caminhos fora da base ou com ``..`` que escapem dela
    são rejeitados. Devolve a política de filesystem do plugin.
    """
    plugin_id = _require_plugin_id(plugin_id)
    if not isinstance(allowed_dirs, list) or not allowed_dirs:
        raise ValidationError("allowed_dirs não pode ser vazio", field="allowed_dirs")
    base = PurePosixPath(base_dir)
    if not base.is_absolute():
        raise ValidationError("base_dir deve ser absoluto", field="base_dir")
    normalized: list[str] = []
    for raw in allowed_dirs:
        if not isinstance(raw, str) or not raw.startswith("/"):
            raise ValidationError(f"diretório deve ser absoluto: {raw!r}", field="allowed_dirs")
        path = PurePosixPath(raw)
        try:
            path.relative_to(base)
        except ValueError as exc:
            raise ValidationError(
                f"diretório fora da base permitida: {raw!r}", field="allowed_dirs"
            ) from exc
        normalized.append(str(path))
    return {
        "plugin_id": plugin_id,
        "base_dir": str(base),
        "allowed_dirs": sorted(set(normalized)),
        "read_only": read_only,
        "deny_dotdot_escape": True,
    }


def limit_plugin_network_access(
    plugin_id: str, allowed_hosts: list[str] | None = None
) -> dict[str, Any]:
    """Bloqueia a rede do plugin, salvo exceções declaradas.

    Por padrão a rede é totalmente negada; ``allowed_hosts`` lista os
    hosts explicitamente liberados. Hosts com esquema, porta ou curinga
    são rejeitados.
    """
    plugin_id = _require_plugin_id(plugin_id)
    hosts = list(allowed_hosts or [])
    for host in hosts:
        if (
            not isinstance(host, str)
            or not host.strip()
            or "://" in host
            or ":" in host
            or "*" in host
            or "/" in host
            or " " in host
        ):
            raise ValidationError(f"host inválido: {host!r}", field="allowed_hosts")
    return {
        "plugin_id": plugin_id,
        "network_allowed": bool(hosts),
        "allowed_hosts": sorted(set(hosts)),
        "default_policy": "deny",
    }
