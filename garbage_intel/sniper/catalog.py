"""Sniper catalogue: connector categories, the indicator type to category map
and how much each source is trusted for the facts it returns.

Connectors live in the shared registry of :mod:`garbage_intel.intel`; this
module only classifies them, so the multi-source search and Sniper see the
same sources, keys, cache and rate limits.
"""

from __future__ import annotations

from typing import Any

CATEGORIES: dict[str, str] = {
    "web": "Pesquisa web e notícias",
    "username": "Usernames e presença pública",
    "email-domain": "E-mail e domínio",
    "phone": "Telefone (somente offline)",
    "infrastructure": "Infraestrutura e domínios",
    "ip-asn": "IP, ASN e redes",
    "cti": "Threat intelligence",
    "companies-intl": "Empresas (internacional)",
    "companies-br": "Empresas (Brasil)",
    "geoint": "GEOINT",
    "blockchain": "Blockchain",
    "archive": "Arquivamento",
    "local": "Workspace local",
    "other": "Outras",
}

CONNECTOR_CATEGORY: dict[str, str] = {
    # web search, news and research
    "gdelt-news": "web", "hackernews": "web", "wikipedia": "web", "crossref": "web",
    "openalex": "web", "rss-feed": "web", "brave-search": "web", "google-cse": "web",
    "tavily": "web", "exa": "web",
    # public presence
    "username-sites": "username", "username-variations": "username", "sherlock": "username",
    "maigret": "username", "discord-invite": "username", "discord-snowflake": "username",
    "discord-user": "username", "roblox-user": "username", "telegram": "username",
    "minecraft": "username", "steam": "username",
    # e-mail and domain
    "dns-doh": "email-domain", "email-posture": "email-domain", "rdap": "email-domain",
    "crtsh": "email-domain", "certspotter": "email-domain", "hibp": "email-domain",
    "hunter": "email-domain", "emailrep": "email-domain", "security-txt": "email-domain",
    "dns-common-names": "email-domain", "dns-hygiene": "email-domain",
    "gravatar": "email-domain", "hibp-breaches": "email-domain",
    # phone (offline only)
    "br-documents": "phone",
    # infrastructure
    "tls-certificate": "infrastructure", "web-fingerprint": "infrastructure",
    "web-surface": "infrastructure", "urlscan": "infrastructure",
    "hackertarget-hosts": "infrastructure", "subdomain-center": "infrastructure",
    "otx-hosts": "infrastructure", "mnemonic-pdns": "infrastructure",
    "reverse-ip": "infrastructure", "securitytrails": "infrastructure", "netlas": "infrastructure",
    "typosquat": "infrastructure", "shodan": "infrastructure", "shodan-internetdb": "infrastructure",
    "github": "infrastructure", "theharvester": "infrastructure", "org-pages": "infrastructure",
    # IP and routing
    "cymru-asn": "ip-asn", "ripestat": "ip-asn", "peeringdb": "ip-asn", "ipinfo": "ip-asn",
    "ip-lists": "ip-asn", "dnsbl": "ip-asn", "rpki": "ip-asn", "reverse-dns": "ip-asn", "ip-geo": "ip-asn",
    # threat intelligence
    "virustotal": "cti", "abuseipdb": "cti", "greynoise": "cti", "otx": "cti", "urlhaus": "cti",
    "threatfox": "cti", "malwarebazaar": "cti", "misp": "cti", "opencti": "cti",
    "phishing-lists": "cti", "circl-hashlookup": "cti", "ransomware-live": "cti", "nvd": "cti",
    "osv": "cti", "first-epss": "cti", "cisa-kev-local": "cti", "circl-vulnerability": "cti",
    # companies
    "gleif": "companies-intl", "sec-edgar": "companies-intl", "wikidata-org": "companies-intl",
    "icij-offshore": "companies-intl", "opencorporates": "companies-intl",
    "companieshouse": "companies-intl", "opensanctions": "companies-intl",
    "brasilapi-cnpj": "companies-br", "minhareceita-cnpj": "companies-br",
    "registrobr-cnpj": "companies-br", "contratos-cgu": "companies-br",
    "sancoes-cgu": "companies-br", "pncp-orgao": "companies-br",
    # geography, chains, archives, local
    "nominatim": "geoint",
    "mempool-space": "blockchain", "blockscout-eth": "blockchain", "blockchair": "blockchain",
    "etherscan": "blockchain",
    "wayback": "archive",
    "local-structure": "local", "local-workspace": "local",
}

# Which connector categories each indicator type reaches. The connector's own
# `accepts` still decides; this map is what the interface offers and what the
# cascade asks for by default.
TYPE_CATEGORIES: dict[str, tuple[str, ...]] = {
    "domain": ("email-domain", "infrastructure", "cti", "archive", "local"),
    "url": ("infrastructure", "cti", "archive", "email-domain", "local"),
    "ipv4": ("ip-asn", "infrastructure", "cti", "local"),
    "ipv6": ("ip-asn", "infrastructure", "cti", "local"),
    "cidr": ("ip-asn", "email-domain", "local"),
    "asn": ("ip-asn", "email-domain", "local"),
    "email": ("email-domain", "cti", "local"),
    "md5": ("cti", "local"),
    "sha1": ("cti", "local"),
    "sha256": ("cti", "infrastructure", "local"),
    "cve": ("cti", "local"),
    "cnpj": ("companies-br", "cti", "phone"),
    "cpf": ("phone",),
    "phone": ("phone",),
    "organization": ("companies-intl",),
    "btc-address": ("blockchain",),
    "eth-address": ("blockchain",),
    "username": ("username",),
    "discord-id": ("username",),
    "discord-invite": ("username",),
    "roblox-user": ("username",),
    "telegram": ("username",),
    "minecraft": ("username",),
    "steam": ("username",),
    "topic": ("web",),
    "location": ("geoint",),
}

# Sources that are the primary record for what they return (registries,
# DNS, CT logs, official catalogues, the chain itself).
PRIMARY_SOURCES = frozenset({
    "rdap", "dns-doh", "dns-common-names", "email-posture", "crtsh", "certspotter",
    "tls-certificate", "cymru-asn", "ripestat", "peeringdb", "brasilapi-cnpj",
    "minhareceita-cnpj", "registrobr-cnpj", "contratos-cgu", "sancoes-cgu", "pncp-orgao",
    "gleif", "sec-edgar", "companieshouse", "nvd", "cisa-kev-local", "circl-vulnerability",
    "osv", "first-epss", "mempool-space", "blockscout-eth", "etherscan", "blockchair",
    "local-structure", "wayback", "security-txt", "dns-hygiene", "rpki", "org-pages", "reverse-dns",
})

# Sources whose answers are leads: name matches, heuristics, search engines,
# passive observations that age, presence checks on third-party sites.
HEURISTIC_SOURCES = frozenset({
    "typosquat", "username-sites", "username-variations", "sherlock", "maigret",
    "mnemonic-pdns", "reverse-ip", "hackertarget-hosts", "subdomain-center", "otx-hosts",
    "gdelt-news", "hackernews", "brave-search", "google-cse", "tavily", "exa",
    "icij-offshore", "opensanctions", "wikidata-org", "theharvester", "opencorporates",
})

CLI_SOURCES = frozenset({"sherlock", "maigret", "theharvester"})
OFFLINE_SOURCES = frozenset({
    "local-structure", "local-workspace", "cisa-kev-local", "br-documents",
    "username-variations", "discord-snowflake",
})
SCRAPING_SOURCES = frozenset({"username-sites", "web-surface", "web-fingerprint", "telegram", "security-txt", "org-pages"})

# --- Gates and validation status -------------------------------------------
# The Sniper sources below read a key from the environment or need a local
# executable; the rest of the catalogue keeps its existing behaviour.
KEY_GATED_SOURCES = frozenset({
    "securitytrails", "netlas", "hunter", "emailrep", "brave-search", "google-cse",
    "tavily", "exa", "etherscan", "opencorporates", "companieshouse", "opensanctions",
})
TOOL_GATED_SOURCES = frozenset({"sherlock", "maigret", "theharvester"})

# Honest validation status: every connector declared in connectors_open.py,
# connectors_keyed.py and connectors_cli.py was exercised only against a
# stubbed transport or an injected runner in this repository. No live
# provider endpoint was contacted, so a successful recorded response is not
# proof that the provider still answers that way. This is separate from
# confidence: a source can be the primary registry for a fact and still be
# unvalidated against a live call. Details in
# docs/SNIPER_CONNECTORS_IMPROVEMENTS.md.
RECORDED_ONLY_SOURCES = frozenset({
    # connectors_open.py
    "mempool-space", "blockscout-eth", "blockchair", "gleif", "sec-edgar",
    "wikidata-org", "icij-offshore", "circl-vulnerability", "pncp-orgao",
    # connectors_keyed.py
    *KEY_GATED_SOURCES,
    # connectors_cli.py
    *TOOL_GATED_SOURCES,
})


def gate_type(connector_id: str) -> str:
    """How a source is gated before it may run: ``key``, ``tool`` or ``none``."""
    if connector_id in KEY_GATED_SOURCES:
        return "key"
    if connector_id in TOOL_GATED_SOURCES:
        return "tool"
    return "none"


def live_test_status(connector_id: str) -> str:
    """``recorded-only`` for sources never called against a live endpoint."""
    return "recorded-only" if connector_id in RECORDED_ONLY_SOURCES else "not-documented"


def category_of(connector_id: str) -> str:
    return CONNECTOR_CATEGORY.get(connector_id, "other")


def source_type(connector_id: str) -> str:
    """How the data was obtained: api, cli, scraping or database (offline)."""
    if connector_id in CLI_SOURCES:
        return "cli"
    if connector_id in OFFLINE_SOURCES:
        return "database"
    if connector_id in SCRAPING_SOURCES:
        return "scraping"
    return "api"


def base_confidence(connector_id: str, result_type: str, data: dict[str, Any]) -> str:
    """Confidence before corroboration and contradiction checks."""
    meaning = str(data.get("meaning", "")).lower()
    if result_type in {"notice", "warning"} or "not verified" in meaning or "unverified" in meaning:
        return "unverified"
    if connector_id in HEURISTIC_SOURCES:
        return "possible"
    if connector_id in PRIMARY_SOURCES:
        return "confirmed"
    return "probable"


def connectors_for(indicator_type: str, categories: list[str] | None = None) -> list[str]:
    """Registered connector ids that accept this type, limited to categories."""
    from ..intel import connectors

    wanted = set(categories or TYPE_CATEGORIES.get(indicator_type, ()))
    return [
        item.connector_id
        for item in connectors()
        if indicator_type in item.accepts and (not wanted or category_of(item.connector_id) in wanted)
    ]
