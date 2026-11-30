"""Sniper sources that need no key: organisations, public chains, PNCP and
CIRCL vulnerability records.

Every connector is a passive lookup at a third-party registry or explorer;
none contacts the artifact's own servers. Name searches (GLEIF, SEC EDGAR,
Wikidata, ICIJ Offshore Leaks) return candidates, never an identification:
homonyms are common and the confidence layer marks them as leads.

**Validation status:** in this repository these connectors were exercised
only against recorded responses (``tests/test_sniper_connectors.py``), never
against a live endpoint. Their documented interfaces are a best effort; an
operator should validate a provider before relying on its output. Sources
that answer with names of private individuals (PNCP suppliers classified as
PF) are omitted at parse time. No person search was added. See
``docs/SNIPER_CONNECTORS_IMPROVEMENTS.md``.

Every request carries an explicit ``REQUEST_TIMEOUT_SECONDS`` budget. One
call with request_json's single retry can use at most
``10 + 1.5 + 10 = 21.5 s``, below the runtime's 30 s default. The two-call
connectors (mempool.space, SEC EDGAR, Wikidata) declare a 45 s orchestration
budget, above their worst case of ``2 * 21.5 = 43 s``. PNCP is the slow
exception: 55 s request timeout inside a 60 s orchestration budget.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, urlencode

from ..intel import Connector, ConnectorContext, Finding, register_connector
from ..modules import intel_open_connectors as shared

SATOSHI = 100_000_000
WEI = 10**18
REQUEST_TIMEOUT_SECONDS = 10.0
# Two calls, each with one retry: 2 * (10 + 1.5 + 10) = 43 s < 45 s.
TWO_CALL_TIMEOUT_SECONDS = 45
PNCP_TIMEOUT_SECONDS = 55.0


def _text(value: Any, limit: int = 300) -> str:
    return str(value).strip()[:limit] if value not in (None, "") else ""


def _digits(value: str) -> str:
    return "".join(char for char in value if char.isdigit())


# ---------------------------------------------------------------------------
# Bitcoin: mempool.space (Esplora API)


def _mempool(context: ConnectorContext) -> list[Finding]:
    address = context.query_value
    data, result = shared.request_json(
        f"https://mempool.space/api/address/{quote(address)}", hosts=("mempool.space",), not_found=(400, 404),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(data, dict):
        return []
    source = (result.final_url, result.sha256)
    chain = data.get("chain_stats") or {}
    pool = data.get("mempool_stats") or {}
    funded = int(chain.get("funded_txo_sum") or 0)
    spent = int(chain.get("spent_txo_sum") or 0)
    findings = [
        Finding("balance", f"{(funded - spent) / SATOSHI:.8f} BTC", {"confirmed_sats": funded - spent, "unconfirmed_sats": int(pool.get("funded_txo_sum") or 0) - int(pool.get("spent_txo_sum") or 0)}, *source),
        Finding("tx-count", str(int(chain.get("tx_count") or 0)), {"in_mempool": int(pool.get("tx_count") or 0)}, *source),
        Finding("total-received", f"{funded / SATOSHI:.8f} BTC", {"outputs": int(chain.get("funded_txo_count") or 0)}, *source),
        Finding("total-sent", f"{spent / SATOSHI:.8f} BTC", {"inputs": int(chain.get("spent_txo_count") or 0)}, *source),
    ]
    txs, tx_result = shared.request_json(
        f"https://mempool.space/api/address/{quote(address)}/txs", hosts=("mempool.space",), not_found=(400, 404),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if isinstance(txs, list):
        for tx in txs[:10]:
            status = tx.get("status") or {}
            when = status.get("block_time")
            findings.append(
                Finding(
                    "transaction",
                    _text(tx.get("txid"), 80),
                    {
                        "confirmed": bool(status.get("confirmed")),
                        "block_height": status.get("block_height"),
                        "time": datetime.fromtimestamp(when, timezone.utc).isoformat().replace("+00:00", "Z") if when else "",
                        "meaning": "a transaction moving funds is not evidence of who controls either address",
                    },
                    f"https://mempool.space/tx/{_text(tx.get('txid'), 80)}",
                    tx_result.sha256,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Ethereum: Blockscout explorer


def _blockscout(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        f"https://eth.blockscout.com/api/v2/addresses/{context.query_value}", hosts=("eth.blockscout.com",), not_found=(404, 422),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(data, dict):
        return []
    source = (result.final_url, result.sha256)
    findings: list[Finding] = []
    try:
        balance = int(data.get("coin_balance") or 0) / WEI
        findings.append(Finding("balance", f"{balance:.6f} ETH", {"block": data.get("block_number_balance_updated_at")}, *source))
    except (TypeError, ValueError):
        pass
    findings.append(Finding("address-kind", "contract" if data.get("is_contract") else "externally owned account",
                            {"verified_source": bool(data.get("is_verified")), "reputation": _text(data.get("reputation"), 40)}, *source))
    if data.get("is_scam"):
        findings.append(Finding("threat-label", "flagged as scam by Blockscout", {}, *source))
    if data.get("name"):
        findings.append(Finding("contract-name", _text(data.get("name"), 120), {}, *source))
    ens = data.get("ens_domain_name")
    if ens:
        findings.append(Finding("ens-name", _text(ens, 120), {"meaning": "ENS reverse record set by the address owner"}, *source))
    for tag in (data.get("public_tags") or [])[:10]:
        label = tag.get("display_name") if isinstance(tag, dict) else tag
        if label:
            findings.append(Finding("public-tag", _text(label, 120), {}, *source))
    creator = data.get("creator_address_hash")
    if creator:
        findings.append(Finding("creator-address", _text(creator, 42).lower(),
                                {"creation_tx": _text(data.get("creation_transaction_hash"), 80)}, *source))
    return findings


# ---------------------------------------------------------------------------
# Blockchair: second, independent explorer for Bitcoin and Ethereum


def _blockchair(context: ConnectorContext) -> list[Finding]:
    chain = "bitcoin" if context.query_type == "btc-address" else "ethereum"
    data, result = shared.request_json(
        f"https://api.blockchair.com/{chain}/dashboards/address/{quote(context.query_value)}?limit=0",
        hosts=("api.blockchair.com",),
        not_found=(400, 404),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return []
    entry = next(iter(data["data"].values()), None)
    address = (entry or {}).get("address") if isinstance(entry, dict) else None
    if not isinstance(address, dict):
        return []
    source = (f"https://blockchair.com/{chain}/address/{context.query_value}", result.sha256)
    unit, scale = ("BTC", SATOSHI) if chain == "bitcoin" else ("ETH", WEI)
    findings: list[Finding] = []
    try:
        findings.append(Finding("balance", f"{int(float(address.get('balance') or 0)) / scale:.8f} {unit}",
                                {"balance_usd": address.get("balance_usd")}, *source))
    except (TypeError, ValueError):
        pass
    count = address.get("transaction_count", address.get("call_count"))
    if count is not None:
        findings.append(Finding("tx-count", str(count), {}, *source))
    for key, label in (("first_seen_receiving", "first-seen"), ("last_seen_receiving", "last-seen-receiving"), ("last_seen_spending", "last-seen-spending")):
        if address.get(key):
            findings.append(Finding(label, _text(address[key], 40), {}, *source))
    if address.get("type"):
        findings.append(Finding("address-kind", _text(address["type"], 40), {}, *source))
    return findings


# ---------------------------------------------------------------------------
# GLEIF: Legal Entity Identifiers by name or by CNPJ


def _cnpj_mask(digits: str) -> str:
    return f"{digits[:2]}.{digits[2:5]}.{digits[5:8]}/{digits[8:12]}-{digits[12:]}"


def _gleif(context: ConnectorContext) -> list[Finding]:
    if context.query_type == "cnpj":
        query = {"filter[entity.registeredAs]": _cnpj_mask(_digits(context.query_value)), "page[size]": "5"}
    else:
        query = {"filter[fulltext]": context.query_value, "page[size]": "10"}
    data, result = shared.request_json(
        "https://api.gleif.org/api/v1/lei-records?" + urlencode(query), hosts=("api.gleif.org",),
        headers={"Accept": "application/vnd.api+json"}, timeout=REQUEST_TIMEOUT_SECONDS,
    )
    findings: list[Finding] = []
    for record in (data or {}).get("data", [])[:10] if isinstance(data, dict) else []:
        attributes = record.get("attributes") or {}
        entity = attributes.get("entity") or {}
        registration = attributes.get("registration") or {}
        legal_name = (entity.get("legalName") or {}).get("name", "")
        address = entity.get("legalAddress") or {}
        findings.append(
            Finding(
                "lei-record",
                f"{record.get('id', '')} — {_text(legal_name, 200)}",
                {
                    "lei": record.get("id", ""),
                    "legal_name": _text(legal_name, 200),
                    "registered_as": _text(entity.get("registeredAs"), 60),
                    "jurisdiction": _text(entity.get("jurisdiction"), 20),
                    "country": _text(address.get("country"), 4),
                    "city": _text(address.get("city"), 80),
                    "entity_status": _text(entity.get("status"), 20),
                    "registration_status": _text(registration.get("status"), 20),
                    "last_update": _text(registration.get("lastUpdateDate"), 30),
                    "meaning": "exact registry record" if context.query_type == "cnpj" else "name search: confirm the LEI before relying on it",
                },
                f"https://search.gleif.org/#/record/{record.get('id', '')}",
                result.sha256,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# SEC EDGAR: filer search and the best match's recent filings


def _sec_edgar(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        "https://efts.sec.gov/LATEST/search-index?" + urlencode({"keysTyped": context.query_value}),
        hosts=("efts.sec.gov",), timeout=REQUEST_TIMEOUT_SECONDS,
    )
    hits = (((data or {}).get("hits") or {}).get("hits") or []) if isinstance(data, dict) else []
    findings: list[Finding] = []
    for hit in hits[:8]:
        cik = _text(hit.get("_id"), 12)
        entity = (hit.get("_source") or {}).get("entity", "")
        if not cik or not entity:
            continue
        findings.append(
            Finding(
                "sec-filer",
                _text(entity, 200),
                {"cik": cik, "tickers": _text((hit.get("_source") or {}).get("tickers"), 60), "meaning": "name search candidate"},
                f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}",
                result.sha256,
            )
        )
    if not findings:
        return []
    top = findings[0].data["cik"]
    detail, detail_result = shared.request_json(
        f"https://data.sec.gov/submissions/CIK{int(top):010d}.json", hosts=("data.sec.gov",),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if isinstance(detail, dict):
        source = (f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={top}", detail_result.sha256)
        if detail.get("sicDescription"):
            findings.append(Finding("industry", _text(detail["sicDescription"], 120), {"cik": top, "sic": detail.get("sic", "")}, *source))
        if detail.get("website"):
            findings.append(Finding("website", _text(detail["website"], 200), {"cik": top}, *source))
        recent = ((detail.get("filings") or {}).get("recent") or {})
        forms, dates, numbers = recent.get("form") or [], recent.get("filingDate") or [], recent.get("accessionNumber") or []
        for form, date, number in list(zip(forms, dates, numbers))[:10]:
            findings.append(
                Finding(
                    "filing",
                    f"{form} {date}",
                    {"cik": top, "form": form, "date": date, "accession": number},
                    f"https://www.sec.gov/Archives/edgar/data/{int(top)}/{number.replace('-', '')}/",
                    detail_result.sha256,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Wikidata: organisation item, official website, country, LEI, inception

_WIKIDATA_PROPERTIES = {"P856": "official-website", "P1278": "lei", "P571": "inception", "P17": "country", "P159": "headquarters"}


def _claim(claims: dict[str, Any], prop: str) -> Any:
    try:
        return claims[prop][0]["mainsnak"]["datavalue"]["value"]
    except (KeyError, IndexError, TypeError):
        return None


def _wikidata_org(context: ConnectorContext) -> list[Finding]:
    hosts = ("www.wikidata.org",)
    search, result = shared.request_json(
        "https://www.wikidata.org/w/api.php?" + urlencode(
            {"action": "wbsearchentities", "search": context.query_value, "language": "pt", "uselang": "pt", "type": "item", "limit": "5", "format": "json"}
        ),
        hosts=hosts, timeout=REQUEST_TIMEOUT_SECONDS,
    )
    items = (search or {}).get("search") or [] if isinstance(search, dict) else []
    findings: list[Finding] = []
    for item in items[:5]:
        findings.append(
            Finding(
                "wikidata-entity",
                f"{item.get('id', '')} — {_text(item.get('label'), 120)}",
                {"description": _text(item.get("description"), 200), "match": (item.get("match") or {}).get("type", ""), "meaning": "name search candidate"},
                f"https://www.wikidata.org/wiki/{item.get('id', '')}",
                result.sha256,
            )
        )
    if not items:
        return []
    top = items[0].get("id", "")
    detail, detail_result = shared.request_json(
        "https://www.wikidata.org/w/api.php?" + urlencode({"action": "wbgetentities", "ids": top, "props": "claims", "format": "json"}),
        hosts=hosts, timeout=REQUEST_TIMEOUT_SECONDS,
    )
    claims = (((detail or {}).get("entities") or {}).get(top) or {}).get("claims") or {} if isinstance(detail, dict) else {}
    source = (f"https://www.wikidata.org/wiki/{top}", detail_result.sha256)
    for prop, label in _WIKIDATA_PROPERTIES.items():
        value = _claim(claims, prop)
        if value is None:
            continue
        if isinstance(value, dict) and "time" in value:
            value = str(value["time"]).lstrip("+")[:10]
        elif isinstance(value, dict) and "id" in value:
            value = value["id"]
        findings.append(Finding(label, _text(value, 200), {"item": top, "property": prop, "meaning": f"stated on the best name match {top}"}, *source))
    return findings


# ---------------------------------------------------------------------------
# ICIJ Offshore Leaks: entities only (never officers or addresses)

ICIJ_ENTITY = "https://offshoreleaks.icij.org/schema/oldb/entity"


def _icij(context: ConnectorContext) -> list[Finding]:
    body = json.dumps({"queries": {"q0": {"query": context.query_value, "type": ICIJ_ENTITY, "limit": 10}}}).encode()
    data, result = shared.request_json(
        "https://offshoreleaks.icij.org/api/v1/reconcile",
        hosts=("offshoreleaks.icij.org",),
        method="POST",
        headers={"Content-Type": "application/json"},
        body=body,
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    results = (((data or {}).get("q0") or {}).get("result") or []) if isinstance(data, dict) else []
    findings: list[Finding] = []
    for item in results[:10]:
        types = {entry.get("id") for entry in item.get("types") or [] if isinstance(entry, dict)}
        if ICIJ_ENTITY not in types:
            continue
        node = _text(item.get("id"), 20)
        findings.append(
            Finding(
                "offshore-entity",
                _text(item.get("name"), 200),
                {
                    "node_id": node,
                    "score": item.get("score"),
                    "exact": bool(item.get("match")),
                    "dataset": _text(item.get("description"), 200),
                    "meaning": "name match in leaked offshore records; presence is not proof of wrongdoing and homonyms are common",
                },
                f"https://offshoreleaks.icij.org/nodes/{node}",
                result.sha256,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# CIRCL Vulnerability-Lookup: CVE record (corroborates NVD)


def _circl_vulnerability(context: ConnectorContext) -> list[Finding]:
    data, result = shared.request_json(
        f"https://vulnerability.circl.lu/api/vulnerability/{quote(context.query_value)}", hosts=("vulnerability.circl.lu",),
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(data, dict) or "containers" not in data:
        return []
    source = (f"https://vulnerability.circl.lu/vuln/{context.query_value.lower()}", result.sha256)
    cna = (data.get("containers") or {}).get("cna") or {}
    metadata = data.get("cveMetadata") or {}
    findings: list[Finding] = []
    if cna.get("title"):
        findings.append(Finding("title", _text(cna["title"], 300), {}, *source))
    for description in (cna.get("descriptions") or [])[:1]:
        findings.append(Finding("description", _text(description.get("value"), 1500), {"lang": description.get("lang", "")}, *source))
    if metadata.get("datePublished"):
        findings.append(Finding("published", _text(metadata["datePublished"], 30), {"state": metadata.get("state", "")}, *source))
    for affected in (cna.get("affected") or [])[:10]:
        product = " ".join(part for part in (_text(affected.get("vendor"), 80), _text(affected.get("product"), 120)) if part)
        if product:
            findings.append(Finding("affected-product", product, {}, *source))
    for metric in (cna.get("metrics") or [])[:3]:
        for key, value in metric.items():
            if key.startswith("cvss") and isinstance(value, dict) and value.get("baseScore") is not None:
                findings.append(Finding("cvss", f"{value['baseScore']} {value.get('baseSeverity', '')}".strip(),
                                        {"version": key, "vector": _text(value.get("vectorString"), 200)}, *source))
    for problem in (cna.get("problemTypes") or [])[:3]:
        for entry in problem.get("descriptions") or []:
            if entry.get("cweId"):
                findings.append(Finding("cwe", _text(entry["cweId"], 20), {"name": _text(entry.get("description"), 200)}, *source))
    return findings


# ---------------------------------------------------------------------------
# PNCP: contracts published by a public body (CNPJ of the body), last 90 days

PNCP_DAYS = 90


def _pncp(context: ConnectorContext) -> list[Finding]:
    today = datetime.now(timezone.utc).date()
    query = {
        "dataInicial": (today - timedelta(days=PNCP_DAYS)).strftime("%Y%m%d"),
        "dataFinal": today.strftime("%Y%m%d"),
        "cnpjOrgao": _digits(context.query_value),
        "pagina": "1",
        "tamanhoPagina": "20",
    }
    data, result = shared.request_json(
        "https://pncp.gov.br/api/consulta/v1/contratos?" + urlencode(query),
        hosts=("pncp.gov.br",),
        not_found=(204, 404),
        timeout=PNCP_TIMEOUT_SECONDS,
    )
    rows = (data or {}).get("data") or [] if isinstance(data, dict) else []
    findings: list[Finding] = []
    for row in rows[:20]:
        supplier_kind = _text(row.get("tipoPessoa"), 4).upper()
        supplier_number = _digits(_text(row.get("niFornecedor"), 20))
        # Individuals (PF) who supply the State keep their name and CPF out of
        # Sniper; companies (PJ) are public suppliers. Anything not clearly a
        # company (foreign, unknown kind, an 11-digit CPF) is treated as a person.
        company = supplier_kind == "PJ" or (not supplier_kind and len(supplier_number) == 14)
        supplier = _text(row.get("nomeRazaoSocialFornecedor"), 200) if company else "pessoa física ou não identificada (omitido)"
        supplier_id = _text(row.get("niFornecedor"), 20) if company else ""
        number = _text(row.get("numeroControlePNCP"), 60)
        findings.append(
            Finding(
                "contract",
                _text(row.get("objetoContrato"), 300) or number,
                {
                    "pncp_id": number,
                    "signed": _text(row.get("dataAssinatura"), 20),
                    "value": row.get("valorGlobal"),
                    "supplier": supplier,
                    "supplier_cnpj": supplier_id,
                    "supplier_kind": supplier_kind,
                    "body": _text((row.get("orgaoEntidade") or {}).get("razaoSocial"), 200),
                    "window_days": PNCP_DAYS,
                },
                f"https://pncp.gov.br/app/contratos/{number.replace('/', '-')}" if number else "https://pncp.gov.br/",
                result.sha256,
            )
        )
    if not findings and isinstance(data, dict):
        findings.append(Finding("notice", f"no contracts published by this CNPJ as a public body in the last {PNCP_DAYS} days",
                                {"meaning": "PNCP lists contracts by the contracting body; a private company appears only as supplier"},
                                result.final_url, result.sha256))
    return findings


for _connector in (
    Connector("mempool-space", "mempool.space", "Balance, totals and latest transactions of a Bitcoin address.",
              ("btc-address",), _mempool, network=True, rate_per_minute=30, ttl_seconds=900,
              source_url="https://mempool.space/", timeout_seconds=TWO_CALL_TIMEOUT_SECONDS),
    Connector("blockscout-eth", "Blockscout (Ethereum)", "Balance, contract status, ENS name, public tags and creator of an Ethereum address.",
              ("eth-address",), _blockscout, network=True, rate_per_minute=30, ttl_seconds=900, source_url="https://eth.blockscout.com/"),
    Connector("blockchair", "Blockchair", "Second explorer for Bitcoin and Ethereum addresses: balance, transaction count, first and last activity.",
              ("btc-address", "eth-address"), _blockchair, network=True, rate_per_minute=10, ttl_seconds=900, source_url="https://blockchair.com/"),
    Connector("gleif", "GLEIF", "Legal Entity Identifier records by organisation name or CNPJ: legal name, status, country.",
              ("organization", "cnpj"), _gleif, network=True, rate_per_minute=30, ttl_seconds=7 * 24 * 3600, source_url="https://www.gleif.org/"),
    Connector("sec-edgar", "SEC EDGAR", "US SEC filers matching a name, with the best match's industry, website and latest filings.",
              ("organization",), _sec_edgar, network=True, rate_per_minute=10, ttl_seconds=24 * 3600,
              source_url="https://www.sec.gov/edgar/search/", timeout_seconds=TWO_CALL_TIMEOUT_SECONDS),
    Connector("wikidata-org", "Wikidata (organisations)", "Wikidata items matching a name and the best match's official website, country, LEI and inception.",
              ("organization",), _wikidata_org, network=True, rate_per_minute=30, ttl_seconds=7 * 24 * 3600,
              source_url="https://www.wikidata.org/", timeout_seconds=TWO_CALL_TIMEOUT_SECONDS),
    Connector("icij-offshore", "ICIJ Offshore Leaks", "Offshore entities with a matching name in the ICIJ databases (entities only).",
              ("organization",), _icij, network=True, rate_per_minute=10, ttl_seconds=7 * 24 * 3600, source_url="https://offshoreleaks.icij.org/"),
    Connector("circl-vulnerability", "CIRCL Vulnerability-Lookup", "CVE record from CIRCL: title, affected products, CVSS and CWE.",
              ("cve",), _circl_vulnerability, network=True, rate_per_minute=30, ttl_seconds=24 * 3600, source_url="https://vulnerability.circl.lu/"),
    Connector("pncp-orgao", "PNCP (contratos do órgão)", "Contracts a public body (by its CNPJ) published in the Portal Nacional de Contratações Públicas in the last 90 days.",
              ("cnpj",), _pncp, network=True, rate_per_minute=10, ttl_seconds=12 * 3600, source_url="https://pncp.gov.br/", timeout_seconds=60),
):
    register_connector(_connector)
