"""Segurança do assistente de IA (lote J05, grupo J).

Modo offline (bloqueio de provedor remoto), redação de dados
sensíveis do prompt antes do envio ao modelo e auditoria de cada
chamada de ferramenta feita pelo assistente.

Limitação LGPD: prompts nunca devem conter dados pessoais além do
necessário; a redação aqui é por padrão (CPF, e-mail, chaves) e não
substitui a revisão do operador. Nenhuma chave ou segredo é devolvido
nas saídas — só flags de presença.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_guard import OfflineModeError, assert_network_allowed

__all__ = [
    "enforce_assistant_offline_mode",
    "redact_prompt_before_send",
    "audit_assistant_tool_call",
]

_SENSITIVE_PATTERNS = [
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[CPF]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    (re.compile(r"(?i)\b(?:api[_-]?key|token|senha|password)\s*[:=]\s*\S+"), "[SEGREDO]"),
    (re.compile(r"\b(?:sk|ghp|AKIA)[A-Za-z0-9_-]{8,}\b"), "[CHAVE]"),
    (re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"), "[CNPJ]"),
]

_SECRET_ARG_KEYS = {"api_key", "apikey", "token", "password", "senha", "secret", "psk", "private_key"}


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def enforce_assistant_offline_mode(offline: bool, provider: str) -> dict[str, Any]:
    """Bloqueia o provedor remoto quando o modo offline está ativo.

    Com ``offline=True`` e provedor remoto, levanta
    ``OfflineModeError``; provedores locais continuam permitidos.
    """
    if not isinstance(offline, bool):
        raise ValidationError("offline precisa ser booleano")
    if not isinstance(provider, str) or not provider.strip():
        raise ValidationError("provider não pode ser vazio")
    provider = provider.strip().lower()
    if provider not in {"local", "remoto", "remote"}:
        raise ValidationError(f"provider inválido: {provider}")
    if offline and provider in {"remoto", "remote"}:
        raise OfflineModeError("assistente remoto")
    if offline:
        assert_network_allowed("assistente local (modo offline)")
    return {"offline": offline, "provider": provider, "allowed": True}


def redact_prompt_before_send(prompt: str) -> dict[str, Any]:
    """Remove dados sensíveis do prompt antes de enviar ao modelo.

    Substitui CPF, e-mail, CNPJ, chaves e pares chave=valor por
    marcadores; devolve o prompt redigido e o que foi removido
    (só contagens e tipos, nunca os valores).
    """
    if not isinstance(prompt, str):
        raise ValidationError("prompt precisa ser uma string")
    if not prompt.strip():
        raise ValidationError("prompt não pode ser vazio")
    redacted = prompt
    removed: dict[str, int] = {}
    for pattern, marker in _SENSITIVE_PATTERNS:
        found = pattern.findall(redacted)
        if found:
            removed[marker] = removed.get(marker, 0) + len(found)
            redacted = pattern.sub(marker, redacted)
    return {"prompt": redacted, "redactions": removed, "redacted_count": sum(removed.values())}


def audit_assistant_tool_call(
    log: list[dict[str, Any]],
    tool: str,
    args: dict | None,
    operator: str,
) -> dict[str, Any]:
    """Registra cada chamada de ferramenta feita pelo assistente.

    Argumentos com chaves de segredo são substituídos por flag de
    presença (``<presente>``); nenhum valor secreto é registrado.
    """
    if not isinstance(log, list):
        raise ValidationError("log precisa ser uma lista")
    if not isinstance(tool, str) or not tool.strip():
        raise ValidationError("tool não pode ser vazio")
    if args is not None and not isinstance(args, dict):
        raise ValidationError("args precisa ser um dicionário")
    if not isinstance(operator, str) or not operator.strip():
        raise ValidationError("operator não pode ser vazio")
    safe_args: dict[str, Any] = {}
    for key, value in (args or {}).items():
        if str(key).lower() in _SECRET_ARG_KEYS:
            safe_args[key] = "<presente>" if value else "<ausente>"
        else:
            safe_args[key] = value
    entry = {
        "tool": tool.strip(),
        "args": safe_args,
        "operator": operator.strip(),
        "at": _iso_now(),
    }
    log.append(entry)
    return dict(entry)
