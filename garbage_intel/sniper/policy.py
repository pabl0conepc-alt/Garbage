"""Information policy: what Sniper keeps, what it suppresses and why.

Allowed: public, institutional and technical facts. Suppressed: personal
e-mail addresses, phone numbers and CPF numbers of third parties found inside
results, both as a finding's main value and anywhere in its raw data. Every
suppression is recorded with its reason and shown to the analyst; nothing
disappears silently. Values the analyst typed as the root of the search (or
an institutional mailbox) are not suppressed: the analyst already has them.
"""

from __future__ import annotations

import json
import re
from typing import Any

ROLE_MAILBOXES = frozenset({
    "abuse", "security", "noc", "hostmaster", "postmaster", "webmaster", "admin", "info", "contact",
    "contato", "support", "suporte", "help", "privacy", "dpo", "legal", "press", "imprensa", "sales",
    "vendas", "ouvidoria", "sac", "atendimento", "registry", "domains", "dns", "cert", "csirt", "soc",
    "noreply", "no-reply", "hello", "office", "billing", "compliance", "ir", "investors", "ri",
})
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b")
_PHONE = re.compile(r"(?<![\w/.:-])(?:\+?\d{1,3}[\s.-]?)?\(?\d{2,3}\)?[\s.-]?9?\d{4}[\s.-]?\d{4}(?![\w/.-])")
_CPF = re.compile(r"(?<!\d)(\d{3}\.\d{3}\.\d{3}-\d{2})(?!\d)")
REDACTED = "[omitido: dado pessoal]"


def _role(local: str) -> bool:
    local = local.lower().split("+", 1)[0]
    return local in ROLE_MAILBOXES or any(local.startswith(f"{item}-") or local.startswith(f"{item}.") for item in ROLE_MAILBOXES)


def _digits(value: str) -> str:
    return re.sub(r"\D", "", str(value or ""))


def is_role_address(value: str) -> bool:
    """True for an institutional mailbox (abuse@, security@, contato@…)."""
    match = _EMAIL.fullmatch(str(value or "").strip())
    return bool(match and _role(match.group(1)))


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def classify_value(value: str, root_value: str) -> tuple[bool, str]:
    """(keep, reason) for a finding's main value."""
    text = str(value or "")
    if not text or text.strip().lower() == root_value.strip().lower():
        return True, ""
    if _EMAIL.fullmatch(text.strip()) and not is_role_address(text):
        return False, "e-mail de pessoa (não institucional) encontrado no resultado"
    if _CPF.search(text):
        if _digits(text) == _digits(root_value):
            return True, ""
        return False, "CPF de terceiro encontrado no resultado"
    if _PHONE.fullmatch(text.strip()):
        if _digits(text) == _digits(root_value):
            return True, ""
        return False, "telefone encontrado no resultado"
    return True, ""


def redact_data(data: dict[str, Any], root_value: str) -> tuple[dict[str, Any], list[str]]:
    """Copy of the raw data with personal e-mails, CPFs and phones replaced."""
    reasons: list[str] = []
    root = root_value.strip().lower()
    root_digits = _digits(root_value)

    def email(match: re.Match[str]) -> str:
        whole = match.group(0)
        if whole.lower() == root or _role(match.group(1)):
            return whole
        reasons.append("e-mail de pessoa omitido dos dados brutos")
        return REDACTED

    def cpf(match: re.Match[str]) -> str:
        if _digits(match.group(1)) == root_digits:
            return match.group(1)
        reasons.append("CPF omitido dos dados brutos")
        return REDACTED

    def phone(match: re.Match[str]) -> str:
        whole = match.group(0)
        if root_digits and _digits(whole) == root_digits:
            return whole
        reasons.append("telefone omitido dos dados brutos")
        return REDACTED

    def redact_strings(value: Any) -> Any:
        # Phones are redacted inside strings only: a numeric JSON field must
        # stay a number, otherwise the whole raw record would be unreadable.
        if isinstance(value, str):
            return _PHONE.sub(phone, value)
        if isinstance(value, dict):
            return {key: redact_strings(item) for key, item in value.items()}
        if isinstance(value, list):
            return [redact_strings(item) for item in value]
        return value

    original = json.dumps(data, ensure_ascii=False, sort_keys=True)
    text = json.dumps(redact_strings(data), ensure_ascii=False, sort_keys=True)
    text = _CPF.sub(cpf, _EMAIL.sub(email, text))
    if text == original:
        return data, []
    try:
        return json.loads(text), sorted(set(reasons))
    except ValueError:
        return {"redacted": True}, sorted(set(reasons)) or ["dados brutos omitidos"]
