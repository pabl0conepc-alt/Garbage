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
    if _CPF.search(text):
        return False, "CPF de terceiro encontrado no resultado"
    if _PHONE.fullmatch(text.strip()):
        return False, "telefone encontrado no resultado"
    return True, ""


def redact_data(data: dict[str, Any], root_value: str) -> tuple[dict[str, Any], list[str]]:
    """Copy of the raw data with personal e-mails and CPFs replaced, and the reasons."""
    reasons: list[str] = []
    root = root_value.strip().lower()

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
        return data, []
    try:
        return json.loads(cleaned), sorted(set(reasons))
    except ValueError:
        return {"redacted": True}, sorted(set(reasons)) or ["dados brutos omitidos"]
