"""API de plugins: capacidades, permissões e documentação.

Declara o que cada plugin oferece ao núcleo (capacidades) e do que
precisa para rodar (permissões), com pedido de aprovação ao operador,
revogação, auditoria de uso e documentação gerada da API. Tudo em
memória, só biblioteca padrão.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "declare_plugin_capability",
    "declare_plugin_permission",
    "request_plugin_permission",
    "revoke_plugin_permission",
    "audit_plugin_permission_use",
    "document_plugin_api",
    "deprecate_plugin_api",
]

KNOWN_SCOPES = frozenset(
    {
        "leitura_casos",
        "escrita_casos",
        "leitura_evidencias",
        "rede",
        "filesystem",
        "execucao_comandos",
        "notificacoes",
        "configuracao",
    }
)

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _require_name(value: str, field: str) -> str:
    """Valida um nome de capacidade/permissão (snake_case, min. 3 chars)."""
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise ValidationError(
            f"{field} deve ser snake_case com 3 a 64 caracteres", field=field
        )
    return value


def declare_plugin_capability(
    plugin_id: str,
    name: str,
    *,
    version: str = "1.0",
    description: str = "",
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Declara uma capacidade que o plugin oferece ao núcleo.

    Se um ``registry`` for dado, a capacidade é registrada nele
    (duplicata do mesmo plugin levanta erro).
    """
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValidationError("plugin_id é obrigatório", field="plugin_id")
    name = _require_name(name, "name")
    capability = {
        "plugin_id": plugin_id.strip(),
        "name": name,
        "version": version,
        "description": description,
        "declared_at": _now_iso(),
        "status": "ativa",
    }
    if registry is not None:
        key = (plugin_id.strip(), name)
        caps = registry.setdefault("capabilities", {})
        if key in caps:
            raise ValidationError(f"capacidade já declarada: {name!r}", field="name")
        caps[key] = capability
    return capability


def declare_plugin_permission(
    plugin_id: str,
    scope: str,
    *,
    justification: str = "",
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Declara uma permissão que o plugin precisa para rodar.

    O escopo deve ser um dos escopos conhecidos da plataforma.
    Permissões nascem como ``declarada`` (ainda não concedidas).
    """
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValidationError("plugin_id é obrigatório", field="plugin_id")
    if scope not in KNOWN_SCOPES:
        raise ValidationError(
            f"escopo desconhecido: {scope!r}. Escopos: {sorted(KNOWN_SCOPES)}",
            field="scope",
        )
    if not justification or not str(justification).strip():
        raise ValidationError("justification é obrigatória", field="justification")
    permission = {
        "plugin_id": plugin_id.strip(),
        "scope": scope,
        "justification": justification.strip(),
        "status": "declarada",
        "declared_at": _now_iso(),
    }
    if registry is not None:
        key = (plugin_id.strip(), scope)
        perms = registry.setdefault("permissions", {})
        if key in perms:
            raise ValidationError(f"permissão já declarada: {scope!r}", field="scope")
        perms[key] = permission
    return permission


def request_plugin_permission(
    plugin_id: str,
    scope: str,
    *,
    requested_by: str,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pede a aprovação do operador para uma permissão do plugin.

    Cria um pedido ``pendente`` que o operador aprova ou nega fora
    deste módulo (o pedido guarda quem pediu e quando).
    """
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValidationError("plugin_id é obrigatório", field="plugin_id")
    if scope not in KNOWN_SCOPES:
        raise ValidationError(f"escopo desconhecido: {scope!r}", field="scope")
    if not isinstance(requested_by, str) or not requested_by.strip():
        raise ValidationError("requested_by é obrigatório", field="requested_by")
    request = {
        "id": f"perm-{uuid.uuid4().hex[:10]}",
        "plugin_id": plugin_id.strip(),
        "scope": scope,
        "requested_by": requested_by.strip(),
        "status": "pendente",
        "requested_at": _now_iso(),
    }
    if registry is not None:
        registry.setdefault("permission_requests", []).append(request)
    return request


def revoke_plugin_permission(
    plugin_id: str,
    scope: str,
    *,
    registry: dict[str, Any] | None = None,
    reason: str = "",
) -> dict[str, Any]:
    """Revoga uma permissão concedida a um plugin.

    Com ``registry``, a permissão precisa existir e estar concedida;
    sem registro, devolve o registro de revogação para o chamador
    aplicar.
    """
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValidationError("plugin_id é obrigatório", field="plugin_id")
    if scope not in KNOWN_SCOPES:
        raise ValidationError(f"escopo desconhecido: {scope!r}", field="scope")
    if registry is not None:
        permission = registry.get("permissions", {}).get((plugin_id.strip(), scope))
        if permission is None:
            raise ValidationError(f"permissão não declarada: {scope!r}", field="scope")
        if permission.get("status") != "concedida":
            raise ValidationError(f"permissão não está concedida: {scope!r}")
        permission["status"] = "revogada"
        permission["revoked_at"] = _now_iso()
        permission["revoke_reason"] = reason
        return permission
    return {
        "plugin_id": plugin_id.strip(),
        "scope": scope,
        "status": "revogada",
        "revoked_at": _now_iso(),
        "revoke_reason": reason,
    }


def audit_plugin_permission_use(
    plugin_id: str, usage_log: list[dict[str, Any]]
) -> dict[str, Any]:
    """Audita o uso de permissões por um plugin.

    A partir do ``usage_log`` (entradas ``{"plugin_id", "scope",
    "action", "at", "granted": bool}``), devolve o resumo por escopo:
    total de usos, negados e última utilização. Usos de escopo nunca
    concedido aparecem como ``sem_permissao``.
    """
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise ValidationError("plugin_id é obrigatório", field="plugin_id")
    if not isinstance(usage_log, list):
        raise ValidationError("usage_log deve ser uma lista", field="usage_log")
    plugin_id = plugin_id.strip()
    by_scope: dict[str, dict[str, Any]] = {}
    unauthorized: list[dict[str, Any]] = []
    for entry in usage_log:
        if not isinstance(entry, dict) or entry.get("plugin_id") != plugin_id:
            continue
        scope = entry.get("scope", "desconhecido")
        bucket = by_scope.setdefault(
            scope, {"scope": scope, "uses": 0, "denied": 0, "last_used": None}
        )
        bucket["uses"] += 1
        if not entry.get("granted", True):
            bucket["denied"] += 1
        when = entry.get("at")
        if when and (bucket["last_used"] is None or when > bucket["last_used"]):
            bucket["last_used"] = when
        if entry.get("granted") is False and entry.get("had_permission") is False:
            unauthorized.append(entry)
    return {
        "plugin_id": plugin_id,
        "audited_at": _now_iso(),
        "scopes": sorted(by_scope.values(), key=lambda item: item["scope"]),
        "total_uses": sum(b["uses"] for b in by_scope.values()),
        "unauthorized_uses": unauthorized,
    }


def document_plugin_api(registry: dict[str, Any]) -> str:
    """Gera a documentação da API disponível a plugins.

    Produz Markdown com as capacidades declaradas, os escopos de
    permissão conhecidos e as APIs marcadas como obsoletas.
    """
    if not isinstance(registry, dict):
        raise ValidationError("registry deve ser um dicionário", field="registry")
    lines = ["# API de plugins — Garbeige", ""]
    capabilities = registry.get("capabilities", {})
    lines.append("## Capacidades")
    lines.append("")
    if not capabilities:
        lines.append("_Nenhuma capacidade declarada._")
    else:
        for cap in sorted(capabilities.values(), key=lambda c: (c["plugin_id"], c["name"])):
            status = f" ({cap.get('status')})" if cap.get("status") != "ativa" else ""
            lines.append(
                f"- `{cap['name']}` v{cap.get('version', '?')} — {cap['plugin_id']}{status}"
            )
            if cap.get("description"):
                lines.append(f"  {cap['description']}")
    lines.append("")
    lines.append("## Escopos de permissão")
    lines.append("")
    for scope in sorted(KNOWN_SCOPES):
        lines.append(f"- `{scope}`")
    deprecated = registry.get("deprecated_apis", {})
    if deprecated:
        lines.append("")
        lines.append("## APIs obsoletas")
        lines.append("")
        for name, info in sorted(deprecated.items()):
            lines.append(
                f"- `{name}` — obsoleta desde {info.get('since')}; "
                f"use `{info.get('replacement')}`"
            )
    lines.append("")
    return "\n".join(lines)


def deprecate_plugin_api(
    api_name: str,
    *,
    replacement: str,
    since: str = "1.0",
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Marca uma API de plugin como obsoleta, indicando a substituta."""
    api_name = _require_name(api_name, "api_name")
    replacement = _require_name(replacement, "replacement")
    if api_name == replacement:
        raise ValidationError("replacement deve ser diferente da API obsoleta")
    record = {
        "api": api_name,
        "replacement": replacement,
        "since": since,
        "deprecated_at": _now_iso(),
        "status": "obsoleta",
    }
    if registry is not None:
        registry.setdefault("deprecated_apis", {})[api_name] = record
    return record
