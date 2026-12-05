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

from ..modules.intel_br_connectors import cpf_valid, parse_phone

ROLE_MAILBOXES = frozenset({
    "abuse", "security", "noc", "hostmaster", "postmaster", "webmaster", "admin", "info", "contact",
    "contato", "support", "suporte", "help", "privacy", "dpo", "legal", "press", "imprensa", "sales",
    "vendas", "ouvidoria", "sac", "atendimento", "registry", "domains", "dns", "cert", "csirt", "soc",
    "noreply", "no-reply", "hello", "office", "billing", "compliance", "ir", "investors", "ri",
    # Portuguese institutional mailboxes.
    "comercial", "privacidade", "seguranca", "faleconosco", "encarregado", "lgpd",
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


def _digits(value: str) -> str:
    return re.sub(r"\D", "", str(value or ""))


def is_role_address(value: str) -> bool:
    """True for an institutional mailbox (abuse@, security@, contato@…)."""
    match = _EMAIL.fullmatch(str(value or "").strip())
    return bool(match and _role(match.group(1)))


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


# Result types whose value is a phone the organisation itself publishes as a
# contact on its own official website (garbage_intel.modules.org_pages).
INSTITUTIONAL_PHONE_TYPES = frozenset({"published-phone"})


def institutional_phone(value: str, result_type: str = "") -> bool:
    """A company service number (0800, 0300, 4004…) or a phone published by
    the organisation on its official site; both are not personal data."""
    if result_type in INSTITUTIONAL_PHONE_TYPES:
        return True
    parsed = parse_phone(str(value or ""))
    return bool(parsed and parsed.get("service"))


def classify_value(value: str, root_value: str, result_type: str = "") -> tuple[bool, str]:
    """(keep, reason) for a finding's main value."""
    text = str(value or "")
    if not text or text.strip().lower() == root_value.strip().lower():
        return True, ""
    if _EMAIL.fullmatch(text.strip()) and not is_role_address(text):
        return False, "e-mail de pessoa (não institucional) encontrado no resultado"
    if _CPF.search(text) or any(cpf_valid(match.group(1)) for match in _BARE_CPF.finditer(text)):
        if _digits(text) == _digits(root_value):
            return True, ""
        return False, "CPF de terceiro encontrado no resultado"
    if _PHONE.fullmatch(text.strip()) or (result_type in INSTITUTIONAL_PHONE_TYPES):
        if _digits(text) == _digits(root_value) or institutional_phone(text.strip(), result_type):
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

    def keep_root(item: Any) -> bool:
        digits = _digits(str(item))
        return bool(root_digits) and len(root_digits) >= 8 and digits.endswith(root_digits[-8:])

    def whole_phone(item: Any) -> Any:
        if keep_root(item):
            return item
        reasons.append("telefone omitido dos dados brutos")
        return REDACTED

    def bare_cpf(digits: str) -> str:
        if not cpf_valid(digits) or digits == root_digits:
            return digits
        reasons.append("CPF omitido dos dados brutos")
        return REDACTED

    def redact_strings(value: Any, key: str = "") -> Any:
        # Walked value by value so the JSON stays valid: phone fields, tel:
        # URIs, vCard tel entries, phones inside text and unformatted CPFs.
        if isinstance(value, dict):
            return {name: redact_strings(item, str(name)) for name, item in value.items()}
        if isinstance(value, list):
            if len(value) >= 2 and value[0] == "tel" and isinstance(value[-1], str) and value[-1].strip():
                return [*value[:-1], whole_phone(value[-1])]
            return [redact_strings(item, key) for item in value]
        if isinstance(value, str):
            if value.strip().lower().startswith("tel:") or (key and _PHONE_KEY.search(key) and any(char.isdigit() for char in value)):
                return whole_phone(value)
            return _BARE_CPF.sub(lambda match: bare_cpf(match.group(1)), _PHONE.sub(phone, value))
        if isinstance(value, int) and not isinstance(value, bool):
            if key and _PHONE_KEY.search(key):
                return whole_phone(value)
            if len(str(value)) == 11 and bare_cpf(str(value)) == REDACTED:
                return REDACTED
        return value

    original = json.dumps(data, ensure_ascii=False, sort_keys=True)
    text = json.dumps(redact_strings(data), ensure_ascii=False, sort_keys=True)
    text = _CPF.sub(cpf, _EMAIL.sub(email, text))
    if text == original:
        return data, sorted(set(reasons))
    try:
        return json.loads(text), sorted(set(reasons))
    except ValueError:
        return {"redacted": True}, sorted(set(reasons)) or ["dados brutos omitidos"]
