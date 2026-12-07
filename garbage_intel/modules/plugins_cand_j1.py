"""Plugins da workstation: transforms, painéis, comandos e auditoria (grupo J, lote J03).

Registro em memória, offline, só biblioteca padrão. Transforms de
analista são metadados (nome, plugin, tipos de entrada/saída e código
fonte guardado como texto); o código de plugin **nunca é executado**
por este módulo — executar entrada do operador violaria a convenção
offline do projeto. O teste de transform é validação estrutural
(dry-run) da amostra contra o tipo de entrada declarado.

Comandos de plugin são registros (nome, plugin, descrição, uso); a
execução e a auditoria guardam só resumos e hashes, nunca conteúdo
completo nem segredos.

Limitação LGPD: plugins lidam só com dados do caso já coletados por
meios lícitos; a trilha de auditoria não deve conter dado pessoal.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import NotFoundError, ValidationError

__all__ = [
    "create_plugin_transform",
    "test_plugin_transform",
    "publish_plugin_transform",
    "version_plugin_transform",
    "create_plugin_ui_panel",
    "register_plugin_command",
    "list_plugin_commands",
    "audit_plugin_execution",
    "export_plugin_audit_log",
]

_MAX_REGISTRY_ITEMS = 1_000
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

PANEL_TYPES = ("table", "chart", "form", "detail", "list")
AUDIT_STATUSES = ("ok", "error", "skipped")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex


def _summary_hash(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _registry(value: Any) -> dict[str, Any]:
    if value is None:
        return {"transforms": {}, "commands": {}, "panels": [], "audit": []}
    if not isinstance(value, Mapping):
        raise ValidationError("registry must be a mapping")
    for key in ("transforms", "commands", "panels", "audit"):
        if key not in value:
            raise ValidationError(f"registry is missing {key!r}")
    return value  # type: ignore[return-value]


def create_plugin_transform(
    registry: Any,
    name: Any,
    *,
    plugin: Any,
    description: Any = None,
    input_type: Any = None,
    output_type: Any = None,
    code: Any = None,
) -> dict[str, Any]:
    """Cria transform de analista a partir de plugin.

    ``name`` precisa ser minúsculo, começando com letra
    (``[a-z][a-z0-9_-]{1,63}``) e único no registro. ``code`` é guardado
    como texto, **nunca executado**. Devolve o transform com status
    ``draft`` e versão inicial ``0.1.0``.
    """
    reg = _registry(registry)
    name = _text(name, "name")
    if not _NAME_RE.match(name):
        raise ValidationError("name must match [a-z][a-z0-9_-]{1,63}")
    plugin = _text(plugin, "plugin")
    if name in reg["transforms"]:
        raise ValidationError(f"transform already exists: {name}")
    if len(reg["transforms"]) >= _MAX_REGISTRY_ITEMS:
        raise ValidationError("transform registry is full")
    if description is not None:
        description = _text(description, "description")
    if input_type is not None:
        input_type = _text(input_type, "input_type")
    if output_type is not None:
        output_type = _text(output_type, "output_type")
    if code is not None and not isinstance(code, str):
        raise ValidationError("code must be a string")
    transform = {
        "id": _new_id(),
        "name": name,
        "plugin": plugin,
        "description": description,
        "input_type": input_type,
        "output_type": output_type,
        "code": code,
        "code_sha256": _summary_hash(code) if code is not None else None,
        "status": "draft",
        "version": "0.1.0",
        "created_at": _now(),
    }
    reg["transforms"][name] = transform
    return transform


def test_plugin_transform(transform: Any, sample_input: Any) -> dict[str, Any]:
    """Testa transform de plugin com dados de exemplo.

    Validação estrutural (dry-run), sem executar código: confere se a
    amostra é do tipo declarado (``dict``/``list``/``str``/``int``) e se
    as chaves obrigatórias — quando ``input_type`` é ``dict`` com
    ``required`` embutido no nome, ex. ``dict[name,age]`` — estão
    presentes. Devolve ``{passed, checks}`` com cada verificação.
    """
    if not isinstance(transform, Mapping) or "name" not in transform:
        raise ValidationError("transform must be a mapping created by create_plugin_transform")
    checks: list[dict[str, Any]] = []
    input_type = transform.get("input_type")
    if input_type is None:
        checks.append({"check": "input_type_declared", "passed": False,
                       "detail": "transform has no input_type"})
    else:
        kind = str(input_type).split("[", 1)[0].strip().lower()
        expected = {"dict": dict, "list": list, "str": str, "string": str,
                    "int": int, "float": (int, float), "bool": bool}.get(kind)
        if expected is None:
            checks.append({"check": "input_type_known", "passed": False,
                           "detail": f"unknown input_type: {input_type}"})
        else:
            ok = isinstance(sample_input, expected) and not (
                expected is int and isinstance(sample_input, bool))
            checks.append({"check": "sample_matches_input_type", "passed": bool(ok),
                           "detail": f"expected {kind}"})
        if kind == "dict" and "[" in str(input_type) and isinstance(sample_input, dict):
            required = str(input_type).split("[", 1)[1].rstrip("]").split(",")
            required = [item.strip() for item in required if item.strip()]
            missing = [key for key in required if key not in sample_input]
            checks.append({"check": "required_keys_present", "passed": not missing,
                           "detail": f"missing: {missing}" if missing else "all present"})
    if transform.get("code") is None:
        checks.append({"check": "code_present", "passed": False,
                       "detail": "transform has no code"})
    else:
        checks.append({"check": "code_present", "passed": True,
                       "detail": "code stored as text, never executed"})
    return {"transform": transform["name"], "passed": all(c["passed"] for c in checks),
            "checks": checks}


def publish_plugin_transform(registry: Any, name: Any, *, approved_by: Any) -> dict[str, Any]:
    """Publica transform aprovado para uso no caso.

    Só transforms em ``draft`` podem ser publicados; o aprovador fica
    registrado. Devolve o transform com status ``published``.
    """
    reg = _registry(registry)
    name = _text(name, "name")
    approved_by = _text(approved_by, "approved_by")
    transform = reg["transforms"].get(name)
    if transform is None:
        raise NotFoundError(f"transform not found: {name}")
    if transform["status"] != "draft":
        raise ValidationError(f"only draft transforms can be published (status is {transform['status']})")
    transform["status"] = "published"
    transform["approved_by"] = approved_by
    transform["published_at"] = _now()
    return transform


def version_plugin_transform(
    registry: Any,
    name: Any,
    *,
    version: Any = None,
    changelog: Any = None,
) -> dict[str, Any]:
    """Versiona transform de plugin.

    Sem ``version``, incrementa o patch (``0.1.0`` -> ``0.1.1``); com
    ``version``, ela precisa ser semântica (``X.Y.Z``) e maior que a
    atual. Devolve o transform com a nova versão e o changelog.
    """
    reg = _registry(registry)
    name = _text(name, "name")
    transform = reg["transforms"].get(name)
    if transform is None:
        raise NotFoundError(f"transform not found: {name}")
    current = transform["version"]
    if version is None:
        major, minor, patch = (int(part) for part in current.split("."))
        new_version = f"{major}.{minor}.{patch + 1}"
    else:
        new_version = _text(version, "version")
        if not _VERSION_RE.match(new_version):
            raise ValidationError("version must be semantic (X.Y.Z)")
        if tuple(int(p) for p in new_version.split(".")) <= tuple(int(p) for p in current.split(".")):
            raise ValidationError("new version must be greater than the current version")
    if changelog is not None:
        changelog = _text(changelog, "changelog")
    transform["version"] = new_version
    transform["changelog"] = changelog
    transform["versioned_at"] = _now()
    return transform


def create_plugin_ui_panel(
    registry: Any,
    plugin: Any,
    *,
    title: Any,
    panel_type: Any,
    config: Any = None,
) -> dict[str, Any]:
    """Cria painel de interface contribuído por plugin.

    ``panel_type`` precisa ser um dos tipos conhecidos (table, chart,
    form, detail, list). Devolve o painel criado, com id único.
    """
    reg = _registry(registry)
    plugin = _text(plugin, "plugin")
    title = _text(title, "title")
    panel_type = _text(panel_type, "panel_type")
    if panel_type not in PANEL_TYPES:
        raise ValidationError(f"unknown panel_type: {panel_type}")
    if config is not None and not isinstance(config, Mapping):
        raise ValidationError("config must be a mapping")
    if len(reg["panels"]) >= _MAX_REGISTRY_ITEMS:
        raise ValidationError("panel registry is full")
    panel = {
        "id": _new_id(),
        "plugin": plugin,
        "title": title,
        "panel_type": panel_type,
        "config": dict(config) if config else {},
        "created_at": _now(),
    }
    reg["panels"].append(panel)
    return panel


def register_plugin_command(
    registry: Any,
    name: Any,
    *,
    plugin: Any,
    description: Any = None,
    usage: Any = None,
) -> dict[str, Any]:
    """Registra comando de plugin na CLI da workstation.

    O nome segue a mesma regra dos transforms (minúsculo, começando com
    letra) e precisa ser único no registro. Devolve o comando criado.
    É só um registro: nada é executado por esta função.
    """
    reg = _registry(registry)
    name = _text(name, "name")
    if not _NAME_RE.match(name):
        raise ValidationError("name must match [a-z][a-z0-9_-]{1,63}")
    plugin = _text(plugin, "plugin")
    if name in reg["commands"]:
        raise ValidationError(f"command already registered: {name}")
    if len(reg["commands"]) >= _MAX_REGISTRY_ITEMS:
        raise ValidationError("command registry is full")
    if description is not None:
        description = _text(description, "description")
    if usage is not None:
        usage = _text(usage, "usage")
    command = {
        "id": _new_id(),
        "name": name,
        "plugin": plugin,
        "description": description,
        "usage": usage,
        "created_at": _now(),
    }
    reg["commands"][name] = command
    return command


def list_plugin_commands(registry: Any, *, plugin: Any = None) -> dict[str, Any]:
    """Lista comandos registrados por plugins.

    Sem filtro, devolve todos; com ``plugin``, só os daquele plugin.
    Ordenados por nome. Devolve também a contagem.
    """
    reg = _registry(registry)
    if plugin is not None:
        plugin = _text(plugin, "plugin")
    commands = [cmd for cmd in reg["commands"].values()
                if plugin is None or cmd["plugin"] == plugin]
    commands.sort(key=lambda cmd: cmd["name"])
    return {"count": len(commands), "plugin": plugin, "commands": commands}


def audit_plugin_execution(
    registry: Any,
    plugin: Any,
    *,
    transform: Any = None,
    input_summary: Any = None,
    output_summary: Any = None,
    status: str = "ok",
) -> dict[str, Any]:
    """Registra execução de plugin com entrada e saída.

    Guarda só resumos (contagens, tipos, hashes) — nunca o conteúdo
    completo nem segredos. ``status`` é ok, error ou skipped. Devolve a
    entrada de auditoria criada.
    """
    reg = _registry(registry)
    plugin = _text(plugin, "plugin")
    if transform is not None:
        transform = _text(transform, "transform")
    if status not in AUDIT_STATUSES:
        raise ValidationError(f"unknown audit status: {status}")
    entry = {
        "id": _new_id(),
        "plugin": plugin,
        "transform": transform,
        "status": status,
        "input_summary": input_summary if isinstance(input_summary, (str, int, float, bool)) or input_summary is None else str(input_summary),
        "output_summary": output_summary if isinstance(output_summary, (str, int, float, bool)) or output_summary is None else str(output_summary),
        "input_hash": _summary_hash(input_summary) if input_summary is not None else None,
        "output_hash": _summary_hash(output_summary) if output_summary is not None else None,
        "recorded_at": _now(),
    }
    reg["audit"].append(entry)
    return entry


def export_plugin_audit_log(registry: Any, *, plugin: Any = None) -> str:
    """Exporta trilha de auditoria de plugins.

    Devolve a string JSON canônica das entradas de auditoria,
    opcionalmente filtradas por plugin, ordenadas por data de registro.
    """
    reg = _registry(registry)
    if plugin is not None:
        plugin = _text(plugin, "plugin")
    entries = [entry for entry in reg["audit"] if plugin is None or entry["plugin"] == plugin]
    entries = sorted(entries, key=lambda entry: entry["recorded_at"])
    return json.dumps({"count": len(entries), "plugin": plugin, "entries": entries},
                      sort_keys=True, ensure_ascii=False)
