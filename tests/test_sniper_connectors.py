"""Sniper connectors against recorded responses (no network)."""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import intel, intel_keys
from garbage_intel.intel import ConnectorContext, _run_one, connectors, detect_artifact, query_form
from garbage_intel.modules import intel_open_connectors as shared
from garbage_intel.net import FetchResult
from garbage_intel.sniper import connectors_cli
from garbage_intel.store import initialize

BY_ID = {connector.connector_id: connector for connector in connectors()}


def reply(url, payload, status=200):
    body = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
    return FetchResult(url, url, status, {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


class Router:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, **options):
        self.calls.append((url, options))
        for needle, payload in self.routes.items():
            if needle in url:
                status, body = payload if isinstance(payload, tuple) else (200, payload)
                return reply(url, body, status)
        return reply(url, {"detail": "not found"}, 404)


def run(connector_id, kind, value, routes, api_key=""):
    router = Router(routes)
    with patch.object(shared, "FETCH", router):
        status, findings, error, _ = _run_one(BY_ID[connector_id], ConnectorContext("", kind, value, None, api_key))
    return status, findings, error, router.calls


def by_type(findings):
    result = {}
    for item in findings:
        result.setdefault(item.result_type, []).append(item)
    return result


BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
ETH = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"


class DetectionTests(unittest.TestCase):
    def test_new_types_and_checksums(self):
        self.assertEqual(detect_artifact(BTC)["type"], "btc-address")
        self.assertEqual(detect_artifact("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")["type"], "btc-address")
        self.assertEqual(detect_artifact(ETH.upper().replace("0X", "0x"))["value"], ETH)
        self.assertEqual(detect_artifact("org: Petróleo Brasileiro S.A.")["type"], "organization")
        # A 32-character hex hash that fits the base58 shape is still an MD5.
        self.assertEqual(detect_artifact("1a2b3c4d5e6f7a8b9c1d2e3f4a5b6c7d")["type"], "md5")
        # One wrong character breaks the checksum.
        self.assertNotEqual(detect_artifact("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")["type"], "btc-address")

    def test_query_form_round_trips(self):
        for raw in ("org: ACME Ltda", "user:alice", "topic:ransomware", "cnpj:33.000.167/0001-01", "tel:+5511987654321",
                    "https://discord.gg/abc", "-23.56,-46.65", "example.com", BTC, ETH):
            found = detect_artifact(raw)
            again = detect_artifact(query_form(found["type"], found["value"]))
            self.assertEqual((found["type"], found["value"]), (again["type"], again["value"]), raw)


class OpenConnectorTests(unittest.TestCase):
    def test_mempool(self):
        status, findings, _, calls = run("mempool-space", "btc-address", BTC, {
            "/txs": [{"txid": "ab" * 32, "status": {"confirmed": True, "block_height": 1, "block_time": 1231006505}}],
            "/api/address/": {"chain_stats": {"funded_txo_count": 2, "funded_txo_sum": 150_000_000, "spent_txo_count": 1, "spent_txo_sum": 50_000_000, "tx_count": 3},
                              "mempool_stats": {"funded_txo_sum": 0, "spent_txo_sum": 0, "tx_count": 0}},
        })
        found = by_type(findings)
        self.assertEqual(status, "ok")
        self.assertEqual(found["balance"][0].value, "1.00000000 BTC")
        self.assertEqual(found["tx-count"][0].value, "3")
        self.assertEqual(found["transaction"][0].data["time"], "2009-01-03T18:15:05Z")
        self.assertIn("not evidence", found["transaction"][0].data["meaning"])
        self.assertTrue(all("mempool.space" in options["allowed_hosts"] for _, options in calls))

    def test_blockscout(self):
        status, findings, _, _ = run("blockscout-eth", "eth-address", ETH, {"/addresses/": {
            "coin_balance": str(2 * 10**18), "is_contract": True, "is_verified": False, "is_scam": True, "ens_domain_name": "dao.eth",
            "public_tags": [{"display_name": "The DAO"}], "creator_address_hash": "0x" + "AB" * 20, "creation_transaction_hash": "0x1"}})
        found = by_type(findings)
        self.assertEqual(found["balance"][0].value, "2.000000 ETH")
        self.assertEqual(found["address-kind"][0].value, "contract")
        self.assertEqual(found["creator-address"][0].value, "0x" + "ab" * 20)
        self.assertIn("threat-label", found)
        self.assertEqual(found["public-tag"][0].value, "The DAO")

    def test_blockchair(self):
        status, findings, _, _ = run("blockchair", "btc-address", BTC, {"/bitcoin/dashboards/address/": {"data": {BTC: {"address": {
            "balance": 5_000_000_000, "transaction_count": 7, "first_seen_receiving": "2009-01-03 18:15:05", "type": "pubkey"}}}}})
        found = by_type(findings)
        self.assertEqual(found["balance"][0].value, "50.00000000 BTC")
        self.assertEqual(found["first-seen"][0].value, "2009-01-03 18:15:05")

    def test_gleif_by_name_and_cnpj(self):
        record = {"data": [{"id": "5493000J801JZRCMFE49", "attributes": {
            "entity": {"legalName": {"name": "PETROLEO BRASILEIRO S A PETROBRAS"}, "registeredAs": "33.000.167/0001-01", "jurisdiction": "BR",
                       "legalAddress": {"country": "BR", "city": "RIO DE JANEIRO"}, "status": "ACTIVE"},
            "registration": {"status": "ISSUED", "lastUpdateDate": "2026-01-01"}}}]}
        _, findings, _, calls = run("gleif", "cnpj", "33000167000101", {"lei-records": record})
        self.assertIn("filter%5Bentity.registeredAs%5D=33.000.167%2F0001-01", calls[0][0])
        self.assertEqual(findings[0].data["meaning"], "exact registry record")
        _, findings, _, calls = run("gleif", "organization", "Petrobras", {"lei-records": record})
        self.assertIn("filter%5Bfulltext%5D=Petrobras", calls[0][0])
        self.assertTrue(findings[0].value.startswith("5493000J801JZRCMFE49 — PETROLEO"))

    def test_sec_edgar(self):
        _, findings, _, _ = run("sec-edgar", "organization", "Petrobras", {
            "efts.sec.gov": {"hits": {"hits": [{"_id": "1119639", "_source": {"entity": "PETROBRAS - PETROLEO BRASILEIRO SA (PBR)", "tickers": "PBR"}}]}},
            "data.sec.gov": {"sicDescription": "Crude Petroleum & Natural Gas", "website": "", "filings": {"recent": {
                "form": ["6-K", "20-F"], "filingDate": ["2026-11-24", "2026-04-01"], "accessionNumber": ["0001-26-000001", "0001-26-000002"]}}},
        })
        found = by_type(findings)
        self.assertEqual(found["sec-filer"][0].data["cik"], "1119639")
        self.assertEqual(found["industry"][0].value, "Crude Petroleum & Natural Gas")
        self.assertEqual([item.value for item in found["filing"]], ["6-K 2026-11-24", "20-F 2026-04-01"])

    def test_wikidata_org(self):
        _, findings, _, _ = run("wikidata-org", "organization", "Petrobras", {
            "wbsearchentities": {"search": [{"id": "Q210047", "label": "Petrobras", "description": "oil company", "match": {"type": "label"}}]},
            "wbgetentities": {"entities": {"Q210047": {"claims": {
                "P856": [{"mainsnak": {"datavalue": {"value": "https://www.petrobras.com.br"}}}],
                "P571": [{"mainsnak": {"datavalue": {"value": {"time": "+1953-10-03T00:00:00Z"}}}}],
                "P17": [{"mainsnak": {"datavalue": {"value": {"id": "Q155"}}}}]}}}},
        })
        found = by_type(findings)
        self.assertEqual(found["official-website"][0].value, "https://www.petrobras.com.br")
        self.assertEqual(found["inception"][0].value, "1953-10-03")
        self.assertEqual(found["country"][0].value, "Q155")

    def test_icij_keeps_entities_only(self):
        entity = "https://offshoreleaks.icij.org/schema/oldb/entity"
        _, findings, _, calls = run("icij-offshore", "organization", "Acme", {"reconcile": {"q0": {"result": [
            {"id": "1", "name": "ACME HOLDINGS LTD", "score": 20, "match": False, "types": [{"id": entity}], "description": "Panama Papers"},
            {"id": "2", "name": "John Acme", "types": [{"id": "https://offshoreleaks.icij.org/schema/oldb/officer"}]},
            {"id": "3", "name": "Acme street 1", "types": [{"id": "https://offshoreleaks.icij.org/schema/oldb/address"}]},
        ]}}})
        self.assertEqual([item.value for item in findings], ["ACME HOLDINGS LTD"])
        self.assertEqual(json.loads(calls[0][1]["body"])["queries"]["q0"]["type"], entity)
        self.assertIn("not proof", findings[0].data["meaning"])

    def test_circl_vulnerability(self):
        _, findings, _, _ = run("circl-vulnerability", "cve", "CVE-2021-44228", {"vulnerability.circl.lu": {
            "cveMetadata": {"datePublished": "2021-12-10T00:00:00Z", "state": "PUBLISHED"},
            "containers": {"cna": {"title": "Log4Shell", "descriptions": [{"lang": "en", "value": "JNDI"}],
                                   "affected": [{"vendor": "Apache Software Foundation", "product": "Log4j2"}],
                                   "metrics": [{"cvssV3_1": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}],
                                   "problemTypes": [{"descriptions": [{"cweId": "CWE-502", "description": "Deserialization"}]}]}}}})
        found = by_type(findings)
        self.assertEqual(found["cvss"][0].value, "10.0 CRITICAL")
        self.assertEqual(found["affected-product"][0].value, "Apache Software Foundation Log4j2")
        self.assertEqual(found["cwe"][0].value, "CWE-502")

    def test_pncp_masks_individual_suppliers(self):
        _, findings, _, calls = run("pncp-orgao", "cnpj", "00394460000141", {"pncp.gov.br": {"data": [
            {"objetoContrato": "Serviço de limpeza", "numeroControlePNCP": "00394460000141-2-000001/2026", "tipoPessoa": "PJ",
             "nomeRazaoSocialFornecedor": "Limpa Tudo Ltda", "niFornecedor": "11222333000181", "valorGlobal": 1000.0, "dataAssinatura": "2026-10-01",
             "orgaoEntidade": {"razaoSocial": "MINISTERIO"}},
            {"objetoContrato": "Consultoria", "numeroControlePNCP": "x", "tipoPessoa": "PF", "nomeRazaoSocialFornecedor": "Fulano de Tal", "niFornecedor": "52998224725"},
        ]}})
        self.assertEqual(findings[0].data["supplier"], "Limpa Tudo Ltda")
        self.assertEqual((findings[1].data["supplier"], findings[1].data["supplier_cnpj"]), ("pessoa física ou não identificada (omitido)", ""))
        self.assertEqual(calls[0][1]["timeout"], 55.0)

    def test_pncp_fails_closed_when_supplier_kind_is_unclear(self):
        _, findings, _, _ = run("pncp-orgao", "cnpj", "00394460000141", {"pncp.gov.br": {"data": [
            {"objetoContrato": "A", "numeroControlePNCP": "a", "nomeRazaoSocialFornecedor": "Fulano", "niFornecedor": "52998224725"},
            {"objetoContrato": "B", "numeroControlePNCP": "b", "tipoPessoa": "PE", "nomeRazaoSocialFornecedor": "John Doe", "niFornecedor": "X1"},
            {"objetoContrato": "C", "numeroControlePNCP": "c", "nomeRazaoSocialFornecedor": "Limpa Tudo Ltda", "niFornecedor": "11.222.333/0001-81"},
        ]}})
        self.assertEqual([item.data["supplier_cnpj"] for item in findings], ["", "", "11.222.333/0001-81"])
        self.assertNotIn("Fulano", json.dumps([item.data for item in findings]))
        self.assertNotIn("John Doe", json.dumps([item.data for item in findings]))

    def test_pncp_empty_explains(self):
        _, findings, _, _ = run("pncp-orgao", "cnpj", "33000167000101", {"pncp.gov.br": {"data": []}})
        self.assertEqual(findings[0].result_type, "notice")

    def test_errors_are_reported_not_raised(self):
        with patch.object(intel, "SLEEP", lambda seconds: None), patch.object(shared, "SLEEP", lambda seconds: None):
            status, findings, error, _ = run("gleif", "organization", "x", {"lei-records": (503, {"error": "busy"})})
        self.assertEqual((status, findings), ("error", []))
        self.assertIn("503", error)
        with patch.object(shared, "FETCH", Router({"blockscout": b"<html>not json"})):
            status, _, error, _ = _run_one(BY_ID["blockscout-eth"], ConnectorContext("", "eth-address", ETH, None))
        self.assertEqual((status, error), ("error", "the source returned invalid JSON"))


class KeyedConnectorTests(unittest.TestCase):
    KEY = "test-key-1234567890"

    def test_securitytrails(self):
        _, findings, _, calls = run("securitytrails", "domain", "example.com", {"securitytrails": {"subdomains": ["www", "mail"]}}, self.KEY)
        self.assertEqual([item.value for item in findings], ["www.example.com", "mail.example.com"])
        self.assertEqual(calls[0][1]["headers"]["APIKEY"], self.KEY)

    def test_netlas(self):
        _, findings, _, calls = run("netlas", "ipv4", "192.0.2.10", {"netlas": {"ports": [{"port": 443, "protocol": "https"}], "ptr": ["host.example.com."],
                                                                             "software": [{"tag": {"name": "nginx"}, "version": "1.25"}]}}, self.KEY)
        found = by_type(findings)
        self.assertEqual(found["open-port"][0].value, "443")
        self.assertEqual(found["hostname"][0].value, "host.example.com")
        self.assertEqual(found["technology"][0].value, "nginx 1.25")
        self.assertEqual(calls[0][1]["headers"]["X-API-Key"], self.KEY)

    def test_hunter_returns_counts_only(self):
        _, findings, _, _ = run("hunter", "domain", "example.com", {"hunter.io": {"data": {"total": 12, "personal_emails": 9, "generic_emails": 3,
                                                                                       "department": {"it": 4, "sales": 0}}}}, self.KEY)
        values = [item.value for item in findings]
        self.assertEqual(values, ["12", "it: 4"])
        self.assertFalse(any("@" in value for value in values))

    def test_emailrep(self):
        _, findings, _, calls = run("emailrep", "email", "security@example.com", {"emailrep.io": {"reputation": "high", "suspicious": False, "references": 3,
                                                                                               "details": {"blacklisted": False, "spf_strict": True}}}, self.KEY)
        self.assertEqual(findings[0].value, "high")
        self.assertEqual(calls[0][1]["headers"]["Key"], self.KEY)

    def test_web_search_providers(self):
        _, brave, _, calls = run("brave-search", "topic", "log4shell", {"brave.com": {"web": {"results": [{"title": "Log4Shell", "url": "https://a.example/x", "description": "d"}]}}}, self.KEY)
        self.assertEqual((brave[0].value, brave[0].source_url), ("Log4Shell", "https://a.example/x"))
        self.assertEqual(calls[0][1]["headers"]["X-Subscription-Token"], self.KEY)
        _, tavily, _, calls = run("tavily", "topic", "log4shell", {"tavily": {"results": [{"title": "T", "url": "https://t.example", "content": "c"}]}}, self.KEY)
        self.assertEqual(calls[0][1]["headers"]["Authorization"], f"Bearer {self.KEY}")
        _, exa, _, calls = run("exa", "topic", "log4shell", {"exa.ai": {"results": [{"title": "E", "url": "https://e.example", "publishedDate": "2021-12-10"}]}}, self.KEY)
        self.assertEqual(exa[0].data["published"], "2021-12-10")
        with patch.dict(os.environ, {"SNIPER_GOOGLE_CSE_CX": "engine-1"}):
            _, google, _, calls = run("google-cse", "topic", "log4shell", {"googleapis": {"items": [{"title": "G", "link": "https://g.example", "snippet": "s"}]}}, self.KEY)
        self.assertIn("cx=engine-1", calls[0][0])
        self.assertEqual(google[0].source_url, "https://g.example")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SNIPER_GOOGLE_CSE_CX", None)
            status, _, error, _ = run("google-cse", "topic", "x", {}, self.KEY)
        self.assertEqual(status, "error")
        self.assertIn("SNIPER_GOOGLE_CSE_CX", error)

    def test_etherscan(self):
        _, findings, _, _ = run("etherscan", "eth-address", ETH, {
            "action=balance": {"status": "1", "result": str(3 * 10**18)},
            "action=txlist": {"status": "1", "result": [{"hash": "0x1", "from": ETH, "to": "0x2", "value": str(10**18), "timeStamp": "1"}]},
        }, self.KEY)
        found = by_type(findings)
        self.assertEqual(found["balance"][0].value, "3.000000 ETH")
        self.assertEqual(found["transaction"][0].data["value_eth"], 1.0)
        status, _, error, _ = run("etherscan", "eth-address", ETH, {"action=balance": {"status": "0", "result": "Invalid API Key"}}, self.KEY)
        self.assertEqual(status, "error")
        self.assertIn("Invalid API Key", error)

    def test_company_registers(self):
        _, oc, _, _ = run("opencorporates", "organization", "Acme", {"opencorporates": {"results": {"companies": [{"company": {
            "name": "ACME LTD", "company_number": "1", "jurisdiction_code": "gb", "opencorporates_url": "https://opencorporates.com/companies/gb/1"}}]}}}, self.KEY)
        self.assertEqual(oc[0].value, "ACME LTD")
        _, ch, _, calls = run("companieshouse", "organization", "Acme", {"company-information": {"items": [{"title": "ACME LIMITED", "company_number": "0001",
                                                                                                              "company_status": "active"}]}}, self.KEY)
        self.assertEqual(ch[0].data["number"], "0001")
        self.assertTrue(calls[0][1]["headers"]["Authorization"].startswith("Basic "))
        _, sanctions, _, calls = run("opensanctions", "organization", "Acme", {"opensanctions": {"results": [
            {"id": "a", "caption": "Acme Corp", "schema": "Company", "datasets": ["us_ofac_sdn"]},
            {"id": "b", "caption": "John Acme", "schema": "Person"}]}}, self.KEY)
        self.assertEqual([item.value for item in sanctions], ["Acme Corp"])
        self.assertIn("schema=Organization", calls[0][0])

    def test_key_is_scrubbed_from_errors(self):
        def leaky(url, **options):
            raise shared.NetworkError(f"failed for {url}")

        with patch.object(shared, "FETCH", leaky):
            _, _, error, _ = _run_one(BY_ID["hunter"], ConnectorContext("", "domain", "example.com", None, self.KEY))
        self.assertNotIn(self.KEY, error)
        # A key with reserved characters travels URL-encoded in the query string.
        key = "ab+c/d=e f"
        with patch.object(shared, "FETCH", leaky):
            _, _, error, _ = _run_one(BY_ID["hunter"], ConnectorContext("", "domain", "example.com", None, key))
        self.assertNotIn("ab%2Bc%2Fd%3De", error)
        self.assertNotIn("ab+c", error)


class EnvironmentKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "keys.sqlite3")
        initialize(self.database)

    def tearDown(self):
        self.temp.cleanup()

    def test_environment_wins_and_env_only_providers_refuse_storage(self):
        intel_keys.set_key(self.database, "virustotal", "stored-key-12345")
        self.assertEqual(intel_keys.get_secret(self.database, "virustotal"), "stored-key-12345")
        with patch.dict(os.environ, {"SNIPER_VIRUSTOTAL_API_KEY": "env-key-123456"}):
            self.assertEqual(intel_keys.get_secret(self.database, "virustotal"), "env-key-123456")
            row = next(item for item in intel_keys.list_keys(self.database)["items"] if item["provider_id"] == "virustotal")
            self.assertEqual((row["source"], row["hint"]), ("environment", "…3456"))
        with self.assertRaises(Exception) as caught:
            intel_keys.set_key(self.database, "securitytrails", "stored-key-12345")
        self.assertIn("SNIPER_SECURITYTRAILS_API_KEY", str(caught.exception))
        listing = {item["connector_id"]: item for item in intel.list_connectors(self.database)["items"]}
        self.assertEqual(listing["securitytrails"]["availability"], "key-missing")
        with patch.dict(os.environ, {"GARBAGE_SECURITYTRAILS_API_KEY": "env-key-123456"}):
            listing = {item["connector_id"]: item for item in intel.list_connectors(self.database)["items"]}
            self.assertEqual(listing["securitytrails"]["availability"], "ready")
        # Keys never appear in listings.
        self.assertNotIn("stored-key-12345", json.dumps(intel_keys.list_keys(self.database)))


class CliConnectorTests(unittest.TestCase):
    def fake_run(self, stdout="", files=None):
        def runner(arguments, cwd, **options):
            self.arguments = arguments
            self.options = options
            for name, content in (files or {}).items():
                Path(cwd, name).write_text(content)
            return subprocess.CompletedProcess(arguments, 0, stdout, "")
        return runner

    def call(self, connector_id, kind, value, runner):
        with patch.object(connectors_cli, "RUN", runner):
            return _run_one(BY_ID[connector_id], ConnectorContext("", kind, value, None))

    def test_sherlock(self):
        out = "[*] Checking username alice on:\n[+] GitHub: https://github.com/alice\n[+] Reddit: https://www.reddit.com/user/alice\n[*] Done\n"
        status, findings, _, _ = self.call("sherlock", "username", "alice", self.fake_run(out))
        self.assertEqual([(item.data["site"], item.value) for item in findings], [("GitHub", "https://github.com/alice"), ("Reddit", "https://www.reddit.com/user/alice")])
        self.assertEqual(self.arguments[:2], ["sherlock", "alice"])
        self.assertNotIn("shell", self.options)

    def test_maigret(self):
        report = {"GitHub": {"status": {"status": "Claimed", "url": "https://github.com/alice"}}, "Other": {"status": {"status": "Available"}}}
        _, findings, _, _ = self.call("maigret", "username", "alice", self.fake_run(files={"report_alice_simple.json": json.dumps(report)}))
        self.assertEqual([item.value for item in findings], ["https://github.com/alice"])

    def test_theharvester_discards_emails(self):
        report = {"hosts": ["www.example.com:192.0.2.1", "evil.other.net", "mail.example.com"], "ips": ["192.0.2.1"], "emails": ["john@example.com"]}
        _, findings, _, _ = self.call("theharvester", "domain", "example.com", self.fake_run(files={"out.json": json.dumps(report)}))
        values = [item.value for item in findings]
        self.assertEqual(values, ["www.example.com", "mail.example.com", "192.0.2.1"])
        self.assertFalse(any("@" in value for value in values))

    def test_bad_username_and_timeout(self):
        status, _, error, _ = self.call("sherlock", "username", "a b", self.fake_run())
        self.assertEqual(status, "error")

        def slow(arguments, cwd, **options):
            raise subprocess.TimeoutExpired(arguments, options["timeout"])

        status, _, error, _ = self.call("sherlock", "username", "alice", slow)
        self.assertIn("timed out", error)

    def test_tool_missing_status(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        database = str(Path(temp.name) / "tools.sqlite3")
        initialize(database)
        with patch("shutil.which", return_value=None):
            run = intel.run_query(database, value="user:alice", connector_ids=["sherlock", "maigret"])
            listing = {item["connector_id"]: item for item in intel.list_connectors(database)["items"]}
        self.assertEqual({item["status"] for item in run["sources"]}, {"tool-missing"})
        self.assertEqual(listing["sherlock"]["availability"], "tool-missing")


if __name__ == "__main__":
    unittest.main()
