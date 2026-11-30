"""Cascade discovery: which new indicators a finding points to, how relevant
each one is, and whether it stays inside the authorised scope.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..intel import PERSONAL_ARTIFACT_TYPES, ACCOUNT_TYPES
from ..modules.indicator_tools import inspect_value
from ..resolution import registrable_parts

# Types that identify or reach a person, or an account: recorded when found,
# never expanded by the cascade (catalogue §5.4). This is the single definition
# used both by the scope gate and by search admission in the engine.
PERSON_TYPES = frozenset(PERSONAL_ARTIFACT_TYPES) | frozenset(ACCOUNT_TYPES) | {"email"}
NEVER_EXPANDED = PERSON_TYPES


def is_personal(kind: str) -> bool:
    """True for an identifier that belongs to a person (never a search root)."""
    return kind in PERSON_TYPES

# result_type -> (child type, relation, base relevance)
RULES: dict[str, tuple[str, str, float]] = {
    "dns-a": ("ipv4", "resolves-to", 0.9),
    "dns-aaaa": ("ipv6", "resolves-to", 0.9),
    "dns-cname": ("domain", "alias-of", 0.8),
    "dns-mx": ("domain", "mail-handled-by", 0.6),
    "dns-ns": ("domain", "name-server", 0.55),
    "nameserver": ("domain", "name-server", 0.55),
    "subdomain": ("domain", "subdomain", 0.7),
    "ct-name": ("domain", "certificate-name", 0.7),
    "cert-san": ("domain", "certificate-name", 0.65),
    "host": ("domain", "subdomain", 0.65),
    "hostname": ("domain", "reverse-name", 0.5),
    "pdns-name": ("domain", "co-hosted", 0.35),
    "cohosted-domain": ("domain", "co-hosted", 0.3),
    "asn": ("asn", "announced-by", 0.6),
    "origin-asn": ("asn", "announced-by", 0.6),  # RIPEstat prefix-overview
    "cve": ("cve", "exposes", 0.5),
    "kev-entry": ("cve", "exposes", 0.6),
    "announced-prefix": ("cidr", "announces", 0.3),
    "company-domain": ("domain", "official-website", 0.75),
    "website": ("domain", "official-website", 0.6),
    "official-website": ("domain", "official-website", 0.6),
    "organization": ("organization", "registered-to", 0.45),
    "creator-address": ("eth-address", "created-by", 0.5),
    "malicious-url": ("url", "serves", 0.4),
    "observed-url": ("url", "serves", 0.35),
}


# Result types whose values are references, not indicators worth a query:
# archive snapshots, transactions (a txid looks like a SHA-256), search hits,
# news and filings.
NO_LEAD_TYPES = frozenset({
    "archive-capture", "archive-summary", "transaction", "feed-item", "feed", "web-result", "publication",
    "encyclopedia-article", "filing", "contract", "page-links", "sitemap", "sitemap-notable", "reference",
    "response-sha256", "page-text-hash", "cert-sha256", "cert-spki",
})


@dataclass(frozen=True)
class Lead:
    indicator_type: str
    value: str
    relation: str
    relevance: float
    reason: str


def registrable(domain: str) -> str:
    label, suffix = registrable_parts(domain)
    return f"{label}.{suffix}" if suffix else label


def domain_of(indicator_type: str, value: str) -> str:
    if indicator_type == "domain":
        return value.lower().rstrip(".")
    if indicator_type == "url":
        return (urlsplit(value).hostname or "").lower()
    if indicator_type == "email":
        return value.rsplit("@", 1)[-1].lower()
    return ""


# Underscores are allowed as DNS service labels (_acme-challenge, _sip._tcp).
_HOST_LABEL = re.compile(r"[a-z0-9_-]{1,63}\Z")


def valid_host(host: str) -> bool:
    """Syntactically safe host name (no credentials, spaces or empty labels)."""
    host = host.strip().lower().rstrip(".")
    if not host or len(host) > 253 or host.startswith(".") or ".." in host:
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in host.split("."))


def _clean_domain(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if "://" in value:
        value = urlsplit(value).hostname or ""
    if " " in value:  # "10 mx.example.com"
        value = value.split()[-1].rstrip(".")
    return value


def _normalise(indicator_type: str, raw: str) -> str | None:
    """Canonical value of a lead, or None when it is not a valid indicator."""
    raw = str(raw or "").strip()
    if not raw:
        return None
    if indicator_type == "domain":
        raw = _clean_domain(raw)
    if indicator_type == "asn":
        raw = raw.split()[0].upper()
        return raw if raw.startswith("AS") and raw[2:].isdigit() else None
    if indicator_type == "organization":
        return " ".join(raw.split())[:160] if len(raw) >= 2 else None
    if indicator_type == "eth-address":
        return raw.lower() if len(raw) == 42 and raw.startswith("0x") else None
    try:
        inspection = inspect_value(raw)
    except ValueError:
        return None
    if inspection.get("kind") != indicator_type:
        return None
    return str(inspection.get("canonical") or raw)


def leads_from(result_type: str, value: str, data: dict[str, Any]) -> list[Lead]:
    """New indicators one finding points to (before scope and relevance gates)."""
    leads: list[Lead] = []
    if result_type in NO_LEAD_TYPES:
        return leads
    rule = RULES.get(result_type)
    if rule:
        kind, relation, relevance = rule
        canonical = _normalise(kind, value)
        if canonical:
            leads.append(Lead(kind, canonical, relation, relevance, f"{result_type} → {kind}"))
    elif result_type == "lei-record" and data.get("legal_name"):
        leads.append(Lead("organization", " ".join(str(data["legal_name"]).split()), "has-lei", 0.4, "lei-record → organization"))
    else:
        # Any finding whose value is itself an indicator is a weak lead.
        try:
            inspection = inspect_value(value)
        except ValueError:
            inspection = {}
        kind = inspection.get("kind", "")
        if kind in {"domain", "ipv4", "ipv6", "url", "md5", "sha1", "sha256", "cve"} and inspection.get("canonical"):
            leads.append(Lead(kind, str(inspection["canonical"]), "mentions", 0.3, f"{result_type} value is a {kind}"))
    return leads


@dataclass
class Scope:
    """What the search may expand into when scope_lock is on."""

    locked: bool
    domains: set[str]

    def admits(self, lead_type: str, lead_value: str, parent_type: str, parent_in_scope: bool, parent_depth: int) -> tuple[bool, str]:
        if is_personal(lead_type):
            return False, "dado pessoal ou conta: registrado, nunca expandido"
        if not self.locked:
            return True, ""
        if lead_type in {"domain", "url"}:
            host = domain_of(lead_type, lead_value)
            if not host or not valid_host(host):
                return False, "fora do escopo: host inválido ou incompleto"
            if registrable(host) in self.domains:
                return True, ""
            return False, "fora do escopo: domínio de outra organização"
        if not parent_in_scope:
            return False, "fora do escopo: descoberto a partir de um nó fora do escopo"
        if lead_type in {"ipv4", "ipv6", "asn", "cve", "md5", "sha1", "sha256", "cidr"}:
            if parent_type in {"domain", "url", "ipv4", "ipv6", "cnpj", "organization", "btc-address", "eth-address", "md5", "sha1", "sha256", "cve"}:
                return True, ""
            return False, "fora do escopo: infraestrutura sem ligação direta com o alvo"
        if lead_type == "organization":
            return (parent_depth == 0, "" if parent_depth == 0 else "fora do escopo: organização de terceiro")
        if lead_type == "eth-address":
            return (parent_depth == 0, "" if parent_depth == 0 else "fora do escopo: outro endereço")
        return False, "fora do escopo"

    def adopt_official_domain(self, relation: str, lead_type: str, lead_value: str, parent_depth: int) -> None:
        """An organisation's own website (from its root record) joins the scope."""
        if self.locked and relation == "official-website" and parent_depth == 0 and lead_type in {"domain", "url"}:
            host = domain_of(lead_type, lead_value)
            if host and valid_host(host):
                self.domains.add(registrable(host))


def relevance(lead: Lead, root_domains: set[str], depth: int, corroborations: int) -> float:
    score = lead.relevance
    host = domain_of(lead.indicator_type, lead.value)
    if host and registrable(host) in root_domains:
        score += 0.15
    score -= 0.1 * max(0, depth - 1)
    score += min(0.2, 0.1 * max(0, corroborations - 1))
    return round(max(0.0, min(1.0, score)), 3)
