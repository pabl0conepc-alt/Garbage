"""The operator's own API keys: environment variables first, then local storage.

Every provider reads ``SNIPER_<PROVIDER>_API_KEY`` (or ``GARBAGE_<PROVIDER>_API_KEY``)
from the environment; a key set there wins over one stored in the workspace.
Providers marked ``env_only`` (the Sniper sources) are never stored in the
database. Stored keys stay in the workspace database on this machine. The API never returns a
stored key: listings show only whether one is configured and its last four
characters. Keys are sent only to the provider they belong to, in the header
or parameter that provider documents, and are scrubbed from error messages.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from .db import _connection, record_activity, utc_now
from .errors import NotFoundError, ValidationError


@dataclass(frozen=True)
class Provider:
    provider_id: str
    name: str
    signup_url: str
    note: str = ""
    # Read only from the environment; set_key refuses to store it.
    env_only: bool = False


PROVIDERS: dict[str, Provider] = {
    item.provider_id: item
    for item in (
        Provider("virustotal", "VirusTotal", "https://www.virustotal.com/gui/my-apikey", "Free keys allow 4 requests per minute and 500 per day."),
        Provider("abuseipdb", "AbuseIPDB", "https://www.abuseipdb.com/account/api", "Free keys allow 1,000 checks per day."),
        Provider("greynoise", "GreyNoise Community", "https://viz.greynoise.io/account/api-key", "Optional: lookups work without a key at a lower rate."),
        Provider("otx", "AlienVault OTX", "https://otx.alienvault.com/api", "Optional: indicator lookups work without a key."),
        Provider("shodan", "Shodan", "https://account.shodan.io/", "Optional: host lookups work without a key; with one they follow your plan's limits."),
        Provider("abusech", "abuse.ch (URLhaus, ThreatFox, MalwareBazaar)", "https://auth.abuse.ch/", "One Auth-Key serves the three abuse.ch services."),
        Provider("urlscan", "urlscan.io", "https://urlscan.io/user/profile/", "Optional: search works without a key at a lower rate."),
        Provider("nvd", "NVD (NIST)", "https://nvd.nist.gov/developers/request-an-api-key", "Optional: raises the rate limit from 5 to 50 requests per 30 s."),
        Provider("ipinfo", "IPinfo", "https://ipinfo.io/account/token", "Optional: the anonymous tier is rate limited."),
        Provider("discord", "Discord (bot token)", "https://discord.com/developers/applications", "A token of your own bot; needed only for user profile lookups by ID."),
        Provider("ai", "AI model", "https://openrouter.ai/keys", "Key for the AI investigator endpoint (OpenRouter, OpenAI, Anthropic, ...). Local servers such as Ollama need none."),
        Provider("openalex", "OpenAlex", "https://openalex.org/settings/api", "Optional: without a key, searches share a small free daily budget per IP."),
        Provider("hibp", "Have I Been Pwned", "https://haveibeenpwned.com/API/Key", "Paid key; returns only which breaches an address appeared in, never the leaked data."),
        Provider("portaltransparencia", "Portal da Transparência (CGU)", "https://portaldatransparencia.gov.br/api-de-dados/cadastrar-email", "Free key by e-mail; used for a CNPJ's federal sanctions (CEIS, CNEP, CEPIM, leniency), contracts and payments."),
        Provider("misp", "MISP (your server)", "https://www.misp-project.org/", "Automation key from your MISP profile; the server address is set in Feeds CTI."),
        Provider("opencti", "OpenCTI (your server)", "https://docs.opencti.io/", "API token from your OpenCTI profile; the server address is set in Feeds CTI."),
        # Sniper sources: keys only through environment variables.
        Provider("securitytrails", "SecurityTrails", "https://securitytrails.com/app/account/credentials", "Subdomains and DNS history of a domain.", env_only=True),
        Provider("netlas", "Netlas", "https://app.netlas.io/profile/", "Indexed hosts and responses for an IP or domain.", env_only=True),
        Provider("hunter", "Hunter.io", "https://hunter.io/api-keys", "Only the count of addresses Hunter indexed for a domain, by department; no names or addresses are returned.", env_only=True),
        Provider("emailrep", "EmailRep", "https://emailrep.io/key", "Reputation of a corporate e-mail address.", env_only=True),
        Provider("brave", "Brave Search", "https://api-dashboard.search.brave.com/app/keys", "Web search for topic: queries.", env_only=True),
        Provider("google-cse", "Google Programmable Search", "https://developers.google.com/custom-search/v1/introduction", "Needs SNIPER_GOOGLE_CSE_API_KEY and the engine id in SNIPER_GOOGLE_CSE_CX.", env_only=True),
        Provider("tavily", "Tavily", "https://app.tavily.com/", "Web search for topic: queries.", env_only=True),
        Provider("exa", "Exa", "https://dashboard.exa.ai/api-keys", "Web search for topic: queries.", env_only=True),
        Provider("etherscan", "Etherscan", "https://etherscan.io/myapikey", "Balance and recent transactions of an Ethereum address.", env_only=True),
        Provider("opencorporates", "OpenCorporates", "https://opencorporates.com/api_accounts/new", "Company registers of many countries.", env_only=True),
        Provider("companieshouse", "UK Companies House", "https://developer.company-information.service.gov.uk/", "UK company register search.", env_only=True),
        Provider("opensanctions", "OpenSanctions", "https://www.opensanctions.org/api/", "Sanctions and watch lists; companies only in Sniper.", env_only=True),
    )
}


def env_var_names(provider_id: str) -> tuple[str, str]:
    stem = re.sub(r"[^A-Z0-9]", "_", provider_id.upper())
    return (f"SNIPER_{stem}_API_KEY", f"GARBAGE_{stem}_API_KEY")


def env_secret(provider_id: str) -> str:
    """The key set in the environment for this provider, or ''."""
    for name in env_var_names(provider_id):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def env_value(name: str) -> str:
    """A non-secret companion setting (such as the Google engine id)."""
    return os.environ.get(name, "").strip()


def _provider(provider_id: str) -> Provider:
    provider = PROVIDERS.get(provider_id)
    if provider is None:
        raise NotFoundError(f"unknown key provider: {provider_id}")
    return provider


def _hint(secret: str) -> str:
    return f"…{secret[-4:]}" if len(secret) >= 8 else "…"


def list_keys(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        rows = {row["provider_id"]: row for row in connection.execute("SELECT * FROM intel_api_keys")}
    items = []
    for provider in PROVIDERS.values():
        row = rows.get(provider.provider_id)
        from_env = env_secret(provider.provider_id)
        items.append(
            {
                "provider_id": provider.provider_id,
                "name": provider.name,
                "signup_url": provider.signup_url,
                "note": provider.note,
                "configured": bool(from_env) or row is not None,
                "source": "environment" if from_env else ("database" if row else ""),
                "env_var": env_var_names(provider.provider_id)[0],
                "env_only": provider.env_only,
                "hint": _hint(from_env) if from_env else (_hint(row["secret"]) if row else ""),
                "updated_at": row["updated_at"] if row else None,
            }
        )
    return {
        "items": items,
        "total": len(items),
        "storage": "environment variables first, then the local workspace database; never returned by the API",
    }


def set_key(database: str, provider_id: str, secret: Any) -> dict[str, Any]:
    provider = _provider(provider_id)
    if provider.env_only:
        raise ValidationError(
            f"{provider.name} keys are read only from the environment; set {env_var_names(provider_id)[0]}"
        )
    if not isinstance(secret, str):
        raise ValidationError("key must be a string")
    secret = secret.strip()
    # Formats change between providers and over time, so only the shape of a
    # bearer token is checked; the provider itself rejects a wrong key.
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{8,512}", secret):
        raise ValidationError("key must be a single token of 8 to 512 letters, digits or - _ . :")
    now = utc_now()
    with _connection(database) as connection:
        connection.execute(
            """INSERT INTO intel_api_keys (provider_id, secret, created_at, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(provider_id) DO UPDATE SET secret = excluded.secret, updated_at = excluded.updated_at""",
            (provider_id, secret, now, now),
        )
        record_activity(
            connection, action="update", target_type="api-key", target_id=provider_id,
            investigation_id=None, summary=f"API key saved: {provider.name}",
        )
    return next(item for item in list_keys(database)["items"] if item["provider_id"] == provider_id)


def delete_key(database: str, provider_id: str) -> dict[str, Any]:
    provider = _provider(provider_id)
    with _connection(database) as connection:
        deleted = connection.execute("DELETE FROM intel_api_keys WHERE provider_id = ?", (provider_id,)).rowcount
        if deleted:
            record_activity(
                connection, action="delete", target_type="api-key", target_id=provider_id,
                investigation_id=None, summary=f"API key removed: {provider.name}",
            )
    return {"provider_id": provider_id, "deleted": bool(deleted)}


def get_secret(database: str, provider_id: str) -> str:
    """For connector use only; never expose the return value."""
    from_env = env_secret(provider_id)
    if from_env:
        return from_env
    if provider_id in PROVIDERS and PROVIDERS[provider_id].env_only:
        return ""
    with _connection(database) as connection:
        row = connection.execute("SELECT secret FROM intel_api_keys WHERE provider_id = ?", (provider_id,)).fetchone()
    return row["secret"] if row else ""


def configured_providers(database: str) -> set[str]:
    with _connection(database) as connection:
        stored = {row["provider_id"] for row in connection.execute("SELECT provider_id FROM intel_api_keys")}
    stored = {item for item in stored if not (item in PROVIDERS and PROVIDERS[item].env_only)}
    return stored | {item for item in PROVIDERS if env_secret(item)}
