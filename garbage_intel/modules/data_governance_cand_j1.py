"""Governança de dados: minimização e dados sensíveis (lote J05, grupo J).

Apoio à LGPD art. 6º, III (minimização) e art. 11 (dados sensíveis):
bloqueio de campos fora do escopo, sugestão de descarte por uso real
e sinalização de dado sensível com exigência de justificativa.

Limitação LGPD: a detecção aqui é por padrão/rótulo de campo, não
confirma o conteúdo; o operador decide o tratamento. Nenhum dado
pessoal é persistido por este módulo.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "enforce_data_minimization",
    "suggest_minimization",
    "flag_sensitive_personal_data",
    "require_sensitive_data_justification",
]

_SENSITIVE_FIELD_HINTS = {
    "saude": ["saude", "doenca", "diagnostico", "cid", "exame", "medicamento", "prontuario"],
    "biometria": ["biometria", "digital", "facial", "iris", "impressao_digital"],
    "religiao": ["religiao", "igreja", "crenca", "culto"],
    "opiniao_politica": ["partido", "politica", "voto", "candidato", "eleicao"],
    "origem_racial": ["raca", "etnia", "cor_pele", "origem_etnica"],
    "orientacao_sexual": ["orientacao_sexual", "genero_identidade"],
    "sindical": ["sindicato", "filiacao_sindical"],
    "genetico": ["dna", "genetico", "genoma"],
}

_SENSITIVE_VALUE_PATTERNS = {
    "cpf": re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
    "cns_saude": re.compile(r"\b\d{15}\b"),
}


def enforce_data_minimization(item: dict, allowed_fields: list[str]) -> dict[str, Any]:
    """Bloqueia a importação de campos fora do escopo declarado do caso.

    Devolve o item filtrado (só campos permitidos) e a lista de campos
    bloqueados.
    """
    if not isinstance(item, dict):
        raise ValidationError("item precisa ser um dicionário")
    if not isinstance(allowed_fields, list) or any(not isinstance(f, str) for f in allowed_fields):
        raise ValidationError("allowed_fields precisa ser uma lista de strings")
    allowed = set(allowed_fields)
    blocked = sorted(set(item) - allowed)
    kept = {key: value for key, value in item.items() if key in allowed}
    return {"item": kept, "blocked_fields": blocked, "kept_fields": sorted(kept)}


def suggest_minimization(
    field_usage: dict[str, int],
    min_uses: int = 1,
) -> dict[str, Any]:
    """Sugere campos descartáveis com base no uso real no caso.

    Campos com uso abaixo de ``min_uses`` (ou zerado) são sugeridos
    para descarte; campos muito usados são mantidos.
    """
    if not isinstance(field_usage, dict):
        raise ValidationError("field_usage precisa ser um dicionário")
    if isinstance(min_uses, bool) or not isinstance(min_uses, int) or min_uses < 0:
        raise ValidationError("min_uses precisa ser um inteiro >= 0")
    discard = sorted(f for f, uses in field_usage.items() if uses < min_uses)
    keep = sorted(f for f, uses in field_usage.items() if uses >= min_uses)
    return {
        "suggested_discard": discard,
        "suggested_keep": keep,
        "min_uses": min_uses,
        "total_fields": len(field_usage),
    }


def flag_sensitive_personal_data(record: dict) -> dict[str, Any]:
    """Sinaliza dados sensíveis (art. 11) em imports e entidades.

    Verifica nomes de campos contra um catálogo de indícios e valores
    contra padrões (ex.: CPF). Devolve as flags por categoria; é um
    indício, não uma classificação definitiva.
    """
    if not isinstance(record, dict):
        raise ValidationError("record precisa ser um dicionário")
    flags: dict[str, list[str]] = {}
    for field, value in record.items():
        lowered = str(field).lower()
        for category, hints in _SENSITIVE_FIELD_HINTS.items():
            if any(hint in lowered for hint in hints):
                flags.setdefault(category, []).append(field)
        text = str(value)
        for kind, pattern in _SENSITIVE_VALUE_PATTERNS.items():
            if pattern.search(text):
                flags.setdefault(kind, []).append(field)
    return {
        "has_sensitive_data": bool(flags),
        "flags": flags,
        "fields_flagged": sorted({f for fields in flags.values() for f in fields}),
    }


def require_sensitive_data_justification(
    flags: dict[str, Any],
    justifications: dict[str, str],
) -> dict[str, Any]:
    """Exige justificativa para tratar dado sensível.

    Cada categoria sinalizada precisa de uma justificativa não vazia
    (base legal do art. 11, II). Devolve o que falta justificar.
    """
    if not isinstance(flags, dict):
        raise ValidationError("flags precisa ser um dicionário")
    if not isinstance(justifications, dict):
        raise ValidationError("justifications precisa ser um dicionário")
    flagged = flags.get("flags") or {}
    if isinstance(flagged, dict):
        categories = sorted(flagged)
    elif isinstance(flagged, list):
        categories = sorted(flagged)
    else:
        raise ValidationError("flags precisa ter 'flags' como dict ou lista")
    missing = [c for c in categories if not str(justifications.get(c, "")).strip()]
    return {
        "categories": categories,
        "missing_justification": missing,
        "approved": not missing,
        "justified": [c for c in categories if c not in missing],
    }
