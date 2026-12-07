"""Vazamentos de credenciais — lote A01, grupo A (candidatas).

Checagem de username e de telefone apenas em corpus local fornecido pelo
próprio operador (por exemplo, uma combo list já parseada). Nenhuma função
aqui baixa, embute ou distribui dados reais de vazamento, nem consulta
serviço externo: tudo é comparação em memória contra o corpus dado.

Limitação LGPD: usernames e telefones são dados pessoais. As funções
deste módulo só tratam valores fornecidos pelo próprio operador no âmbito
de uma investigação legítima, contra um corpus também fornecido por ele;
nada aqui faz doxxing, nada burla autenticação e nenhum dado restrito é
acessado. Os testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "breach_username_check_local",
    "breach_phone_check_local",
]

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _require_text(value: Any, name: str) -> str:
    """Valida uma entrada de texto não vazia e devolve-a sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _require_corpus(corpus: Any) -> list[Any]:
    """Valida o corpus local (lista de dicionários ou de strings)."""
    if not isinstance(corpus, (list, tuple)):
        raise ValidationError("corpus deve ser uma lista")
    return list(corpus)


def _digits(value: str) -> str:
    """Só os dígitos de um telefone, sem espaços, ``+`` ou separadores."""
    return re.sub(r"\D", "", value)


def breach_username_check_local(username: str, corpus: list[Any]) -> dict[str, Any]:
    """Verifica um username em corpus local de vazamentos.

    Casa com o campo ``username`` do registro ou com o local-part do
    campo ``email`` (comparação insensível a maiúsculas/minúsculas).
    Devolve ``{found, entries, username}`` com as ocorrências encontradas.
    O corpus é fornecido pelo operador; nada é baixado nem consultado
    fora da máquina.
    """
    clean = _require_text(username, "username").lstrip("@")
    if not _USERNAME_RE.match(clean):
        raise ValidationError("username inválido: use só letras, dígitos, ponto, hífen e sublinhado (até 64 caracteres)")
    records = _require_corpus(corpus)
    wanted = clean.lower()
    entries: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        candidate = str(record.get("username") or "").strip().lower()
        if not candidate and "@" in str(record.get("email") or ""):
            candidate = str(record.get("email")).strip().lower().rsplit("@", 1)[0]
        if candidate and candidate == wanted:
            entries.append(dict(record))
    return {"found": bool(entries), "entries": entries, "username": clean}


def breach_phone_check_local(phone: str, corpus: list[Any]) -> dict[str, Any]:
    """Verifica um telefone em corpus local de vazamentos.

    Normaliza os dois lados para só dígitos e casa por igualdade ou por
    sufixo (para cobrir registros com ou sem DDI/DDD). Devolve
    ``{found, entries, phone}`` com as ocorrências encontradas. O corpus
    é fornecido pelo operador; nada é baixado nem consultado fora da
    máquina.
    """
    clean = _require_text(phone, "phone")
    digits = _digits(clean)
    if len(digits) < 8 or len(digits) > 15:
        raise ValidationError("telefone inválido: use de 8 a 15 dígitos")
    records = _require_corpus(corpus)
    entries: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        raw = str(record.get("phone") or record.get("telefone") or "").strip()
        if not raw:
            continue
        other = _digits(raw)
        if not other:
            continue
        if digits == other or (len(digits) >= 8 and len(other) >= 8 and (digits.endswith(other) or other.endswith(digits))):
            entries.append(dict(record))
    return {"found": bool(entries), "entries": entries, "phone": clean}
