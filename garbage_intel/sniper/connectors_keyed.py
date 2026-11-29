"""Sniper sources that need the operator's own key, read only from the
environment (``SNIPER_<PROVIDER>_API_KEY``).

Without the key a connector reports ``key-missing`` ("pendente de
configuração") and is never called. Every connector also guards itself: even
when called directly (bypassing the runtime gate), it refuses to send a
request without a key and masks credentials in the errors it raises.

**Validation status:** these sources were exercised only against recorded
responses in this repository (``tests/test_sniper_connectors.py``). None was
run against a live provider endpoint, because no operator keys are available
here. The documented request shapes follow provider documentation; treat them
as unverified until an operator confirms one live call. See
``docs/SNIPER_CONNECTORS_IMPROVEMENTS.md``.

Each request has an explicit, bounded timeout (``REQUEST_TIMEOUT_SECONDS``),
shorter than the connector's orchestration budget, so a slow provider cannot
outlive its own source row.
"""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import quote, urlencode

from ..intel import Connector, ConnectorContext, Finding, register_connector
from ..intel_keys import env_value, env_var_names
from ..modules import intel_open_connectors as shared
from ..net import NetworkError
from ..redaction import mask_secrets

# Two calls at most (Etherscan), each with one short retry inside request_json:
# 2 * (10 + 1.5 + 10) = 43 s, below Etherscan's 45 s orchestration budget.
REQUEST_TIMEOUT_SECONDS = 10.0
ETHERSCAN_TIMEOUT_SECONDS = 45


def _text(value: Any, limit: int = 300) -> str:
    return str(value).strip()[:limit] if value not in (None, "") else ""


def _require_key(context: ConnectorContext, key_id: str) -> None:
    """Fail before any network call when the operator's key is absent."""
    key = context.api_key
    if isinstance(key, str) and key.strip():
        return
    variable = env_var_names(key_id)[0] if key_id else "SNIPER_<PROVIDER>_API_KEY"
    raise NetworkError(mask_secrets(f"{key_id or 'provider'}: API key is not configured; set {variable}"))


def _gated(key_id: str, run: Any) -> Any:
    """Attach the key gate and error masking to a keyed connector function."""
    def wrapped(context: ConnectorContext) -> list[Finding]:
        _require_key(context, key_id)
        try:
            return run(context)
        except NetworkError as exc:
            # A provider may echo a header, query parameter or body in its
            # error; mask both the key and the Google engine id here, before
            # the runtime records the row (the runtime masks again).
            raise NetworkError(mask_secrets(exc, context.api_key, env_value("SNIPER_GOOGLE_CSE_CX"))) from exc

    return wrapped


def _domain(context: ConnectorContext) -> str:
    value = context.query_value
    if context.query_type == "url":
        from urllib.parse import urlsplit

        value = urlsplit(value).hostname or ""
    elif context.query_type == "email":
        value = value.rsplit("@", 1)[-1]
    return value.lower().rstrip(".")


# --- infrastructure ---------------------------------------------------------


def _securitytrails(context: ConnectorContext) -> list[Finding]:
    domain = _domain(context)
    data, result = shared.request_json(
        f"https://api.securitytrails.com/v1/domain/{quote(domain)}/subdomains?children_only=false",
        hosts=("api.securitytrails.com",),
        headers={"APIKEY": context.api_key},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    names = (data or {}).get("subdomains") or [] if isinstance(data, dict) else []
    return [
        Finding("subdomain", f"{_text(label, 200)}.{domain}", {"provider": "SecurityTrails"}, f"https://securitytrails.com/list/apex_domain/{domain}", result.sha256)
        for label in names[:200]
        if label
    ]


def _netlas(context: ConnectorContext) -> list[Finding]:
    target = _domain(context) if context.query_type in {"domain", "url"} else context.query_value
    data, result = shared.request_json(
        f"https://app.netlas.io/api/host/{quote(target)}/",
        hosts=("app.netlas.io",),
        headers={"X-API-Key": context.api_key},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(data, dict):
        return []
    source = (f"https://app.netlas.io/host/{target}/", result.sha256)
    findings: list[Finding] = []
    for port in (data.get("ports") or [])[:100]:
        if isinstance(port, dict) and port.get("port"):
            findings.append(Finding("open-port", str(port["port"]), {"protocol": _text(port.get("protocol"), 20), "source": "Netlas scan data"}, *source))
    for name in (data.get("ptr") or [])[:20]:
        findings.append(Finding("hostname", _text(name, 253).rstrip("."), {}, *source))
    for address in (data.get("a") or [])[:20] if context.query_type == "domain" else []:
        findings.append(Finding("dns-a", _text(address, 45), {"provider": "Netlas"}, *source))
    for software in (data.get("software") or [])[:30]:
        if isinstance(software, dict):
            label = " ".join(part for part in (_text(software.get("tag", {}).get("name") if isinstance(software.get("tag"), dict) else software.get("name"), 80), _text(software.get("version"), 40)) if part)
            if label:
                findings.append(Finding("technology", label, {}, *source))
    return findings


# --- e-mail and domain ------------------------------------------------------


def _hunter(context: ConnectorContext) -> list[Finding]:
    domain = _domain(context)
    data, result = shared.request_json(
        "https://api.hunter.io/v2/email-count?" + urlencode({"domain": domain, "api_key": context.api_key}),
        hosts=("api.hunter.io",),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    body = (data or {}).get("data") if isinstance(data, dict) else None
    if not isinstance(body, dict):
        return []
    source = (f"https://hunter.io/domain-search/{domain}", result.sha256)
    findings = [
        Finding("indexed-addresses", str(body.get("total", 0)), {
            "generic": body.get("generic_emails", 0),
            "personal": body.get("personal_emails", 0),
            "meaning": "counts only; Sniper never retrieves the addresses or names",
        }, *source)
    ]
    for department, count in (body.get("department") or {}).items():
        if count:
            findings.append(Finding("department-count", f"{department}: {count}", {}, *source))
    return findings


def _emailrep(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        f"https://emailrep.io/{quote(context.query_value)}", hosts=("emailrep.io",), headers={"Key": context.api_key},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(data, dict):
        return []
    source = (f"https://emailrep.io/{context.query_value}", result.sha256)
    details = data.get("details") or {}
    findings = [
        Finding("reputation", _text(data.get("reputation"), 20), {"suspicious": bool(data.get("suspicious")), "references": data.get("references", 0)}, *source)
    ]
    for key in ("blacklisted", "malicious_activity", "credentials_leaked", "spam", "free_provider", "disposable", "deliverable", "spf_strict", "dmarc_enforced"):
        if key in details:
            findings.append(Finding("email-flag", f"{key}: {str(details[key]).lower()}", {}, *source))
    return findings


# --- web search -------------------------------------------------------------


def _hit(title: Any, url: Any, snippet: Any, published: Any, source_sha: str, provider: str) -> Finding:
    return Finding(
        "web-result",
        _text(title, 300) or _text(url, 300),
        {"snippet": _text(snippet, 500), "published": _text(published, 40), "provider": provider, "meaning": "search engine result; read the page before relying on it"},
        _text(url, 2000),
        source_sha,
    )


def _brave(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        "https://api.search.brave.com/res/v1/web/search?" + urlencode({"q": context.query_value, "count": "20"}),
        hosts=("api.search.brave.com",),
        headers={"X-Subscription-Token": context.api_key},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = (((data or {}).get("web") or {}).get("results") or []) if isinstance(data, dict) else []
    return [_hit(row.get("title"), row.get("url"), row.get("description"), row.get("page_age"), result.sha256, "Brave") for row in rows[:20]]


def _google_cse(context: ConnectorContext) -> list[Finding]:
    engine = env_value("SNIPER_GOOGLE_CSE_CX")
    if not engine:
        raise NetworkError(mask_secrets("SNIPER_GOOGLE_CSE_CX (the search engine id) is not set", context.api_key))
    data, result = shared.request_json(
        "https://www.googleapis.com/customsearch/v1?" + urlencode({"key": context.api_key, "cx": engine, "q": context.query_value, "num": "10"}),
        hosts=("www.googleapis.com",),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = (data or {}).get("items") or [] if isinstance(data, dict) else []
    return [_hit(row.get("title"), row.get("link"), row.get("snippet"), "", result.sha256, "Google") for row in rows[:10]]


def _tavily(context: ConnectorContext) -> list[Finding]:
    body = json.dumps({"query": context.query_value, "max_results": 10, "search_depth": "basic"}).encode()
    data, result = shared.request_json(
        "https://api.tavily.com/search",
        hosts=("api.tavily.com",),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {context.api_key}"},
        body=body,
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = (data or {}).get("results") or [] if isinstance(data, dict) else []
    return [_hit(row.get("title"), row.get("url"), row.get("content"), row.get("published_date"), result.sha256, "Tavily") for row in rows[:10]]


def _exa(context: ConnectorContext) -> list[Finding]:
    body = json.dumps({"query": context.query_value, "numResults": 10}).encode()
    data, result = shared.request_json(
        "https://api.exa.ai/search",
        hosts=("api.exa.ai",),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": context.api_key},
        body=body,
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = (data or {}).get("results") or [] if isinstance(data, dict) else []
    return [_hit(row.get("title"), row.get("url"), row.get("text") or row.get("summary"), row.get("publishedDate"), result.sha256, "Exa") for row in rows[:10]]


# --- blockchain -------------------------------------------------------------


def _etherscan(context: ConnectorContext) -> list[Finding]:
    def call(**params: str) -> tuple[Any, Any]:
        query = {"chainid": "1", "module": "account", "address": context.query_value, "apikey": context.api_key, **params}
        return shared.request_json(
            "https://api.etherscan.io/v2/api?" + urlencode(query), hosts=("api.etherscan.io",), timeout=REQUEST_TIMEOUT_SECONDS
        )

    data, result = call(action="balance", tag="latest")
    if not isinstance(data, dict) or str(data.get("status")) != "1":
        message = mask_secrets(_text((data or {}).get("result") if isinstance(data, dict) else "", 200), context.api_key)
        raise NetworkError(f"Etherscan refused the request: {message or 'unknown error'}")
    source = (f"https://etherscan.io/address/{context.query_value}", result.sha256)
    findings = [Finding("balance", f"{int(data['result']) / 10**18:.6f} ETH", {"provider": "Etherscan"}, *source)]
    txs, tx_result = call(action="txlist", page="1", offset="10", sort="desc")
    for tx in ((txs or {}).get("result") or [])[:10] if isinstance(txs, dict) and isinstance(txs.get("result"), list) else []:
        findings.append(
            Finding(
                "transaction",
                _text(tx.get("hash"), 80),
                {"from": _text(tx.get("from"), 42), "to": _text(tx.get("to"), 42), "value_eth": int(tx.get("value") or 0) / 10**18,
                 "time": _text(tx.get("timeStamp"), 20), "meaning": "a transaction moving funds is not evidence of who controls either address"},
                f"https://etherscan.io/tx/{_text(tx.get('hash'), 80)}",
                tx_result.sha256,
            )
        )
    return findings


# --- companies --------------------------------------------------------------


def _opencorporates(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        "https://api.opencorporates.com/v0.4/companies/search?" + urlencode({"q": context.query_value, "api_token": context.api_key, "per_page": "10"}),
        hosts=("api.opencorporates.com",),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = ((((data or {}).get("results") or {}).get("companies")) or []) if isinstance(data, dict) else []
    findings: list[Finding] = []
    for row in rows[:10]:
        company = row.get("company") or {}
        findings.append(
            Finding(
                "company-record",
                _text(company.get("name"), 200),
                {"number": _text(company.get("company_number"), 40), "jurisdiction": _text(company.get("jurisdiction_code"), 10),
                 "status": _text(company.get("current_status"), 40), "incorporated": _text(company.get("incorporation_date"), 20),
                 "meaning": "name search candidate"},
                _text(company.get("opencorporates_url"), 300),
                result.sha256,
            )
        )
    return findings


def _companieshouse(context: ConnectorContext) -> list[Finding]:
    token = base64.b64encode(f"{context.api_key}:".encode()).decode()
    data, result = shared.request_json(
        "https://api.company-information.service.gov.uk/search/companies?" + urlencode({"q": context.query_value, "items_per_page": "10"}),
        hosts=("api.company-information.service.gov.uk",),
        headers={"Authorization": f"Basic {token}"},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = (data or {}).get("items") or [] if isinstance(data, dict) else []
    return [
        Finding(
            "company-record",
            _text(row.get("title"), 200),
            {"number": _text(row.get("company_number"), 20), "status": _text(row.get("company_status"), 30),
             "created": _text(row.get("date_of_creation"), 20), "registered_office": _text(row.get("address_snippet"), 300),
             "jurisdiction": "gb", "meaning": "name search candidate"},
            f"https://find-and-update.company-information.service.gov.uk/company/{_text(row.get('company_number'), 20)}",
            result.sha256,
        )
        for row in rows[:10]
    ]


def _opensanctions(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        "https://api.opensanctions.org/search/default?" + urlencode({"q": context.query_value, "schema": "Organization", "limit": "10"}),
        hosts=("api.opensanctions.org",),
        headers={"Authorization": f"ApiKey {context.api_key}"},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    rows = (data or {}).get("results") or [] if isinstance(data, dict) else []
    findings: list[Finding] = []
    for row in rows[:10]:
        if row.get("schema") == "Person":
            continue
        findings.append(
            Finding(
                "sanctions-match",
                _text(row.get("caption"), 200),
                {"entity_id": _text(row.get("id"), 80), "schema": _text(row.get("schema"), 40), "datasets": (row.get("datasets") or [])[:10],
                 "score": row.get("score"), "meaning": "name match on sanctions or watch lists; check identifiers before concluding"},
                f"https://www.opensanctions.org/entities/{_text(row.get('id'), 80)}/",
                result.sha256,
            )
        )
    return findings


def _keyed(connector_id: str, name: str, description: str, accepts: tuple[str, ...], run: Any, key_id: str,
           rate: int, ttl: int, url: str, timeout: int = 0) -> Connector:
    return Connector(connector_id, name, description, accepts, _gated(key_id, run), network=True,
                     requires_key=True, key_id=key_id, rate_per_minute=rate, ttl_seconds=ttl,
                     source_url=url, timeout_seconds=timeout)


for _connector in (
    _keyed("securitytrails", "SecurityTrails", "Subdomains SecurityTrails recorded for a domain.", ("domain", "url"), _securitytrails, "securitytrails", 10, 24 * 3600, "https://securitytrails.com/"),
    _keyed("netlas", "Netlas", "Ports, reverse names and software Netlas indexed for an IP or domain.", ("ipv4", "ipv6", "domain"), _netlas, "netlas", 10, 12 * 3600, "https://netlas.io/"),
    _keyed("hunter", "Hunter.io (contagem)", "How many addresses Hunter indexed for a domain, by department; no names or addresses.", ("domain", "email"), _hunter, "hunter", 10, 7 * 24 * 3600, "https://hunter.io/"),
    _keyed("emailrep", "EmailRep", "Reputation and flags of a corporate e-mail address.", ("email",), _emailrep, "emailrep", 10, 24 * 3600, "https://emailrep.io/"),
    _keyed("brave-search", "Brave Search", "Web search results for topic: terms.", ("topic",), _brave, "brave", 10, 3600, "https://search.brave.com/"),
    _keyed("google-cse", "Google Programmable Search", "Google web results for topic: terms (needs SNIPER_GOOGLE_CSE_CX too).", ("topic",), _google_cse, "google-cse", 10, 3600, "https://programmablesearchengine.google.com/"),
    _keyed("tavily", "Tavily", "Web search results for topic: terms.", ("topic",), _tavily, "tavily", 10, 3600, "https://tavily.com/"),
    _keyed("exa", "Exa", "Web search results for topic: terms.", ("topic",), _exa, "exa", 10, 3600, "https://exa.ai/"),
    _keyed("etherscan", "Etherscan", "Balance and latest transactions of an Ethereum address.", ("eth-address",), _etherscan, "etherscan", 5, 900, "https://etherscan.io/", timeout=ETHERSCAN_TIMEOUT_SECONDS),
    _keyed("opencorporates", "OpenCorporates", "Company register records matching a name, across jurisdictions.", ("organization",), _opencorporates, "opencorporates", 10, 7 * 24 * 3600, "https://opencorporates.com/"),
    _keyed("companieshouse", "UK Companies House", "UK companies matching a name.", ("organization",), _companieshouse, "companieshouse", 30, 7 * 24 * 3600, "https://find-and-update.company-information.service.gov.uk/"),
    _keyed("opensanctions", "OpenSanctions", "Organisations on sanctions and watch lists matching a name (people are skipped).", ("organization",), _opensanctions, "opensanctions", 10, 24 * 3600, "https://www.opensanctions.org/"),
):
    register_connector(_connector)
