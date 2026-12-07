"""Validação de metadados de regras Sigma (grupo F, lote F05).

Valida os metadados obrigatórios de uma regra Sigma (autor, data, status,
nível) e os campos de apoio (título, id, logsource, tags, referências).

Tudo aqui é offline e só biblioteca padrão: a regra entra como dict, JSON
ou texto YAML já fornecido pelo operador; nenhuma função faz requisição de
rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só valida metadados de regras de detecção
fornecidas pelo operador. Não resolve pessoas, não busca dados pessoais e
não faz doxxing.
"""

from __future__ import annotations

import copy
import re
from datetime import date
from typing import Any
from urllib.parse import urlparse

from ..errors import ValidationError
from .modules_sigma import sigma_rule_parse

__all__ = [
    "sigma_rule_metadata_validate",
]

_KNOWN_STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}
_KNOWN_LEVELS = {"informational", "low", "medium", "high", "critical"}
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TAG_RE = re.compile(r"^attack\.[a-z0-9_.]+$")


def _valid_date(value: str) -> bool:
    """Confere data ISO ``AAAA-MM-DD`` com dia/mês reais."""
    if not _DATE_RE.match(value):
        return False
    try:
        year, month, day = (int(part) for part in value.split("-"))
        date(year, month, day)
    except ValueError:
        return False
    return True


def _valid_url(value: str) -> bool:
    """Confere URL http/https com host."""
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def _as_list(value: Any) -> list[Any]:
    """Normaliza um valor para lista (escalar vira lista de um item)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def sigma_rule_metadata_validate(rule: Any) -> dict[str, Any]:
    """Valida metadados obrigatórios de uma regra Sigma (autor, data, status, nível).

    Aceita a regra como dict, JSON ou YAML. Erros (invalidam a regra):
    título ausente, autor ausente, data ausente ou inválida (``AAAA-MM-DD``),
    status fora de ``experimental/test/stable/deprecated/unsupported``, nível
    fora de ``informational/low/medium/high/critical``, id presente mas fora
    do formato UUID e ``logsource`` ausente. Avisos (não invalidam): data de
    modificação inválida, tag fora do padrão ``attack.*`` e referência que
    não é URL http/https. Devolve ``valid``, ``errors``, ``warnings`` e
    ``metadata`` (os campos normalizados). Levanta :class:`ValidationError`
    se a entrada não for uma regra interpretável.
    """
    parsed = sigma_rule_parse(rule)
    raw = parsed["raw"]
    errors: list[str] = []
    warnings: list[str] = []

    if not parsed["title"]:
        errors.append("missing required metadata: title")
    author = parsed["author"]
    if not author:
        errors.append("missing required metadata: author")
    if not parsed["date"]:
        errors.append("missing required metadata: date")
    elif not _valid_date(parsed["date"]):
        errors.append(f"invalid date (expected YYYY-MM-DD): {parsed['date']}")
    if not parsed["status"]:
        errors.append("missing required metadata: status")
    elif parsed["status"] not in _KNOWN_STATUSES:
        errors.append(f"unknown status: {parsed['status']}")
    if not parsed["level"]:
        errors.append("missing required metadata: level")
    elif parsed["level"] not in _KNOWN_LEVELS:
        errors.append(f"unknown level: {parsed['level']}")
    rule_id = parsed["id"]
    if rule_id and not _UUID_RE.match(rule_id):
        errors.append(f"invalid id (expected UUID): {rule_id}")
    if not parsed["logsource"]:
        errors.append("missing required metadata: logsource")
    if parsed["modified"] and not _valid_date(parsed["modified"]):
        warnings.append(
            f"invalid modified date (expected YYYY-MM-DD): {parsed['modified']}")
    if parsed["modified"] and parsed["date"] and _valid_date(parsed["date"]) \
            and _valid_date(parsed["modified"]) and parsed["modified"] < parsed["date"]:
        warnings.append("modified date is earlier than date")
    for tag in parsed["tags"]:
        if not _TAG_RE.match(tag):
            warnings.append(f"tag outside the attack.* pattern: {tag}")
    for reference in parsed["references"]:
        if not _valid_url(reference):
            warnings.append(f"reference is not an http(s) URL: {reference}")
    if not parsed["description"]:
        warnings.append("missing description")

    metadata = {
        "title": parsed["title"],
        "id": rule_id,
        "status": parsed["status"],
        "level": parsed["level"],
        "author": author,
        "date": parsed["date"],
        "modified": parsed["modified"],
        "tags": copy.deepcopy(parsed["tags"]),
        "references": copy.deepcopy(parsed["references"]),
        "logsource": copy.deepcopy(parsed["logsource"]),
    }
    return {"valid": not errors, "errors": errors, "warnings": warnings,
            "metadata": metadata}
