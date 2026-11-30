"""Information policy: what Sniper keeps, what it suppresses and why.

Allowed: public, institutional and technical facts. Suppressed: personal
e-mail addresses, phone numbers and CPF numbers of third parties found inside
results. Every suppression is recorded with its reason and shown to the
analyst; nothing disappears silently. Values the analyst typed as the root of
the search are not suppressed (they already have them).
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..modules.intel_br_connectors import cpf_valid

ROLE_MAILBOXES = frozenset({
    "abuse", "security", "noc", "hostmaster", "postmaster", "webmaster", "admin", "info", "contact",
    "contato", "support", "suporte", "help", "privacy", "dpo", "legal", "press", "imprensa", "sales",
    "vendas", "ouvidoria", "sac", "atendimento", "registry", "domains", "dns", "cert", "csirt", "soc",
    "noreply", "no-reply", "hello", "office", "billing", "compliance", "ir", "investors", "ri",
})
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")
_PHONE = re.compile(r"(?<![\w/.:-])(?:\+?\d{1,3}[\s.-]?)?\(?\d{2,3}\)?[\s.-]?9?\d{4}[\s.-]?\d{4}(?![\w/.-])")
_CPF = re.compile(r"(?<!\d)(\d{3}\.\d{3}\.\d{3}-\d{2})(?!\d)")
# An unformatted CPF is any 11-digit run whose check digits are right; a
# random 11-digit number passes about once in a hundred, and is then redacted
# too (failing closed).
_BARE_CPF = re.compile(r"(?<![\d.\-/])(\d{11})(?![\d.\-/])")
# Keys whose values are phone numbers, and the vCard/URI forms RDAP uses.
_PHONE_KEY = re.compile(r"(phone|telefone|fone|celular|mobile|whatsapp|fax|(^|_)tel($|_))", re.IGNORECASE)
REDACTED = "[omitido: dado pessoal]"


def _role(local: str) -> bool:
    local = local.lower().split("+", 1)[0]
    return local in ROLE_MAILBOXES or any(local.startswith(f"{item}-") or local.startswith(f"{item}.") for item in ROLE_MAILBOXES)


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def classify_value(value: str, root_value: str) -> tuple[bool, str]:
    """(keep, reason) for a finding's main value."""
    text = str(value or "")
    if not text or text.strip().lower() == root_value.strip().lower():
        return True, ""
    match = _EMAIL.fullmatch(text.strip())
    if match and not _role(match.group(1)):
        return False, "e-mail de pessoa (não institucional) encontrado no resultado"
    if _CPF.search(text) or any(cpf_valid(match.group(1)) for match in _BARE_CPF.finditer(text)):
        return False, "CPF de terceiro encontrado no resultado"
    if _PHONE.fullmatch(text.strip()):
        return False, "telefone encontrado no resultado"
    return True, ""


def _digits(value: Any) -> str:
    return "".join(char for char in str(value) if char.isdigit())


def _redact_structure(value: Any, reasons: list[str], root_digits: str, key: str = "") -> Any:
    """Phone numbers (by field name, ``tel:`` URIs, vCard ``tel`` entries) and
    unformatted CPFs, walked value by value so the JSON stays valid."""

    def redact(item: Any) -> Any:
        if root_digits and _digits(item).endswith(root_digits[-8:]) and len(root_digits) >= 8:
            return item  # the analyst's own root value
        reasons.append("telefone omitido dos dados brutos")
        return REDACTED

    def bare_cpf(digits: str) -> str:
        if not cpf_valid(digits) or digits == root_digits:
            return digits
        reasons.append("CPF omitido dos dados brutos")
        return REDACTED

    if isinstance(value, dict):
        return {name: _redact_structure(item, reasons, root_digits, str(name)) for name, item in value.items()}
    if isinstance(value, list):
        if len(value) >= 2 and value[0] == "tel" and isinstance(value[-1], str) and value[-1].strip():
            return [*value[:-1], redact(value[-1])]
        return [_redact_structure(item, reasons, root_digits, key) for item in value]
    if isinstance(value, str):
        if value.strip().lower().startswith("tel:") or (key and _PHONE_KEY.search(key) and any(char.isdigit() for char in value)):
            return redact(value)
        return _BARE_CPF.sub(lambda match: bare_cpf(match.group(1)), value)
    if isinstance(value, int) and not isinstance(value, bool):
        if key and _PHONE_KEY.search(key):
            return redact(value)
        if len(str(value)) == 11 and bare_cpf(str(value)) == REDACTED:
            return REDACTED
    return value


def redact_data(data: dict[str, Any], root_value: str) -> tuple[dict[str, Any], list[str]]:
    """Copy of the raw data with personal e-mails, CPFs and phones replaced, and the reasons."""
    reasons: list[str] = []
    root = root_value.strip().lower()
    data = _redact_structure(data, reasons, _digits(root_value))

    def email(match: re.Match[str]) -> str:
        whole = match.group(0)
        if whole.lower() == root or _role(match.group(1)):
            return whole
        reasons.append("e-mail de pessoa omitido dos dados brutos")
        return REDACTED

    def cpf(match: re.Match[str]) -> str:
        if match.group(1) == root_value.strip():
            return match.group(1)
        reasons.append("CPF omitido dos dados brutos")
        return REDACTED

    text = json.dumps(data, ensure_ascii=False, sort_keys=True)
    cleaned = _CPF.sub(cpf, _EMAIL.sub(email, text))
    if cleaned == text:
        return data, sorted(set(reasons))
    try:
        return json.loads(cleaned), sorted(set(reasons))
    except ValueError:
        return {"redacted": True}, sorted(set(reasons)) or ["dados brutos omitidos"]
