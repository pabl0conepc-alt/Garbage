"""Regressions for the Sniper connector hardening (no network, no real tools).

Every transport here is a stub: ``shared.FETCH``, ``connectors_cli.RUN`` and
``TOOL_AVAILABLE`` are patched, sleeps are disabled and no executable is
installed. Nothing in this module opens a socket or searches for a person.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import unittest
from unittest.mock import patch

from garbage_intel import intel
from garbage_intel.intel import ConnectorContext, _run_one, connectors
from garbage_intel.modules import intel_open_connectors as shared
from garbage_intel.net import FetchResult, NetworkError
from garbage_intel.sniper import catalog, connectors_cli, connectors_keyed, connectors_open

BY_ID = {item.connector_id: item for item in connectors()}
BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
ETH = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
KEY = "test-key-1234567890"

KEYED_CASES = (
    ("securitytrails", "domain", "example.com"),
    ("netlas", "ipv4", "192.0.2.10"),
    ("hunter", "domain", "example.com"),
    ("emailrep", "email", "security@example.com"),
    ("brave-search", "topic", "log4shell"),
    ("google-cse", "topic", "log4shell"),
    ("tavily", "topic", "log4shell"),
    ("exa", "topic", "log4shell"),
    ("etherscan", "eth-address", ETH),
    ("opencorporates", "organization", "Acme"),
    ("companieshouse", "organization", "Acme"),
    ("opensanctions", "organization", "Acme"),
)


def reply(url: str, payload: object, status: int = 200) -> FetchResult:
    body = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
    return FetchResult(url, url, status, {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


class Router:
    """A read-only stand-in for net.fetch that records the options it got."""

    def __init__(self, routes: dict[str, object]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **options: object) -> FetchResult:
        self.calls.append((url, options))
        for needle, payload in self.routes.items():
            if needle in url:
                status, body = payload if isinstance(payload, tuple) else (200, payload)
                return reply(url, body, status)
        return reply(url, {"detail": "not found"}, 404)


def context(connector_id: str, kind: str, value: str, api_key: str = "") -> ConnectorContext:
    return ConnectorContext("", kind, value, None, api_key)


def call(connector_id: str, ctx: ConnectorContext, fetch: object) -> tuple[str, list, str]:
    with patch.object(shared, "FETCH", fetch), patch.object(shared, "SLEEP", lambda _: None), \
            patch.object(intel, "SLEEP", lambda _: None):
        return _run_one(BY_ID[connector_id], ctx)[:3]


class KeyGateTests(unittest.TestCase):
    def test_every_keyed_connector_refuses_without_a_key_and_sends_nothing(self):
        for connector_id, kind, value in KEYED_CASES:
            for empty in ("", "   "):
                with self.subTest(connector=connector_id, key=repr(empty)):
                    router = Router({})
                    status, findings, error = call(connector_id, context(connector_id, kind, value, empty), router)
                    self.assertEqual((status, findings), ("error", []))
                    self.assertIn("API key is not configured", error)
                    self.assertIn("SNIPER_", error)
                    self.assertEqual(router.calls, [], "a keyless connector must not reach the network")

    def test_echoed_key_is_masked_in_provider_and_fetch_errors(self):
        cases = (
            ("etherscan", context("etherscan", "eth-address", ETH, KEY),
             Router({"action=balance": {"status": "0", "result": f"Invalid API Key {KEY}"}})),
            ("hunter", context("hunter", "domain", "example.com", KEY),
             lambda url, **options: (_ for _ in ()).throw(NetworkError(f"failed for {url} with {KEY}"))),
        )
        for connector_id, ctx, fetch in cases:
            with self.subTest(connector=connector_id):
                status, findings, error = call(connector_id, ctx, fetch)
                self.assertEqual((status, findings), ("error", []))
                self.assertNotIn(KEY, error)
                self.assertIn("***", error)

    def test_google_engine_id_is_gated_and_masked(self):
        ctx = context("google-cse", "topic", "log4shell", KEY)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SNIPER_GOOGLE_CSE_CX", None)
            router = Router({})
            status, _, error = call("google-cse", ctx, router)
            self.assertEqual(status, "error")
            self.assertIn("SNIPER_GOOGLE_CSE_CX", error)
            self.assertEqual(router.calls, [])
        engine = "engine-secret-123456"
        with patch.dict(os.environ, {"SNIPER_GOOGLE_CSE_CX": engine}):
            status, _, error = call("google-cse", ctx, lambda url, **options: (_ for _ in ()).throw(NetworkError(f"cx refused {engine}")))
        self.assertEqual(status, "error")
        self.assertNotIn(engine, error)
        self.assertIn("***", error)


class TimeoutTests(unittest.TestCase):
    OPEN_CASES = (
        ("mempool-space", "btc-address", BTC, {
            "/txs": [{"txid": "ab" * 32, "status": {"confirmed": True}}],
            "/api/address/": {"chain_stats": {"funded_txo_sum": 1}, "mempool_stats": {}},
        }, 2),
        ("blockscout-eth", "eth-address", ETH, {"/addresses/": {}}, 1),
        ("blockchair", "btc-address", BTC, {"/dashboards/address/": {"data": {BTC: {"address": {"balance": 1}}}}}, 1),
        ("gleif", "organization", "Acme", {"lei-records": {"data": []}}, 1),
        ("sec-edgar", "organization", "Acme", {
            "efts.sec.gov": {"hits": {"hits": [{"_id": "1", "_source": {"entity": "ACME"}}]}},
            "data.sec.gov": {},
        }, 2),
        ("wikidata-org", "organization", "Acme", {
            "wbsearchentities": {"search": [{"id": "Q1", "label": "Acme"}]},
            "wbgetentities": {"entities": {"Q1": {"claims": {}}}},
        }, 2),
        ("icij-offshore", "organization", "Acme", {"reconcile": {"q0": {"result": []}}}, 1),
        ("circl-vulnerability", "cve", "CVE-2021-44228", {"vulnerability.circl.lu": {"containers": {"cna": {}}, "cveMetadata": {}}}, 1),
        ("pncp-orgao", "cnpj", "33000167000101", {"pncp.gov.br": {"data": []}}, 1),
    )

    KEYED_TIMEOUT_CASES = (
        ("securitytrails", "domain", "example.com", {"securitytrails": {"subdomains": []}}),
        ("netlas", "ipv4", "192.0.2.10", {"app.netlas.io": {}}),
        ("hunter", "domain", "example.com", {"hunter.io": {"data": {"total": 1}}}),
        ("emailrep", "email", "security@example.com", {"emailrep.io": {"reputation": "high"}}),
        ("brave-search", "topic", "log4shell", {"brave.com": {"web": {"results": []}}}),
        ("google-cse", "topic", "log4shell", {"googleapis": {"items": []}}),
        ("tavily", "topic", "log4shell", {"tavily": {"results": []}}),
        ("exa", "topic", "log4shell", {"exa.ai": {"results": []}}),
        ("etherscan", "eth-address", ETH, {
            "action=balance": {"status": "1", "result": str(10**18)},
            "action=txlist": {"status": "1", "result": []},
        }),
        ("opencorporates", "organization", "Acme", {"opencorporates": {"results": {"companies": []}}}),
        ("companieshouse", "organization", "Acme", {"company-information": {"items": []}}),
        ("opensanctions", "organization", "Acme", {"opensanctions": {"results": []}}),
    )

    def test_open_requests_have_explicit_bounded_timeouts(self):
        for connector_id, kind, value, routes, expected_calls in self.OPEN_CASES:
            with self.subTest(connector=connector_id):
                router = Router(routes)
                call(connector_id, context(connector_id, kind, value), router)
                self.assertEqual(len(router.calls), expected_calls)
                expected = (connectors_open.PNCP_TIMEOUT_SECONDS if connector_id == "pncp-orgao"
                            else connectors_open.REQUEST_TIMEOUT_SECONDS)
                self.assertTrue(router.calls)
                for _, options in router.calls:
                    self.assertEqual(options["timeout"], expected)
                    self.assertLessEqual(options["timeout"], BY_ID[connector_id].timeout_seconds or 30)

    def test_keyed_requests_have_explicit_bounded_timeouts(self):
        with patch.dict(os.environ, {"SNIPER_GOOGLE_CSE_CX": "engine-1"}):
            for connector_id, kind, value, routes in self.KEYED_TIMEOUT_CASES:
                with self.subTest(connector=connector_id):
                    router = Router(routes)
                    call(connector_id, context(connector_id, kind, value, KEY), router)
                    self.assertTrue(router.calls)
                    for _, options in router.calls:
                        self.assertEqual(options["timeout"], connectors_keyed.REQUEST_TIMEOUT_SECONDS)
                        self.assertLessEqual(options["timeout"], BY_ID[connector_id].timeout_seconds or 30)

    def test_timeouts_fit_the_orchestration_budgets(self):
        # Worst case for a two-call connector: two attempts plus one 1.5 s
        # retry inside request_json. Keep that under the source's own budget.
        worst = 2 * (connectors_keyed.REQUEST_TIMEOUT_SECONDS + 1.5 + connectors_keyed.REQUEST_TIMEOUT_SECONDS)
        for connector_id in ("mempool-space", "sec-edgar", "wikidata-org", "etherscan"):
            self.assertLess(worst, BY_ID[connector_id].timeout_seconds, connector_id)
        self.assertLess(connectors_open.REQUEST_TIMEOUT_SECONDS + 1.5 + connectors_open.REQUEST_TIMEOUT_SECONDS, 30)
        self.assertLess(connectors_open.PNCP_TIMEOUT_SECONDS, BY_ID["pncp-orgao"].timeout_seconds)
        self.assertLess(connectors_cli.TOOL_TIMEOUT_SECONDS, min(BY_ID[item].timeout_seconds for item in catalog.TOOL_GATED_SOURCES))


class CliGateTests(unittest.TestCase):
    def test_missing_tool_refuses_before_spawn(self):
        for connector_id, kind, value in (("sherlock", "username", "alice"),
                                          ("maigret", "username", "alice"),
                                          ("theharvester", "domain", "example.com")):
            with self.subTest(connector=connector_id):
                with patch.object(connectors_cli, "RUN", subprocess.run), \
                        patch.object(connectors_cli, "TOOL_AVAILABLE", return_value=None):
                    status, findings, error, _ = _run_one(BY_ID[connector_id], context(connector_id, kind, value))
                self.assertEqual((status, findings), ("error", []))
                self.assertIn("not installed on this machine", error)
                self.assertIn(connector_id if connector_id != "theharvester" else "theHarvester", error)

    def test_injected_runner_represents_the_tool(self):
        def runner(arguments, cwd, **options):
            return subprocess.CompletedProcess(arguments, 0, "[+] GitHub: https://github.com/alice\n", "")

        with patch.object(connectors_cli, "RUN", runner), \
                patch.object(connectors_cli, "TOOL_AVAILABLE", return_value=None):
            status, findings, error, _ = _run_one(BY_ID["sherlock"], context("sherlock", "username", "alice"))
        self.assertEqual((status, error), ("ok", ""))
        self.assertEqual([item.value for item in findings], ["https://github.com/alice"])

    def test_tool_timeout_is_passed_and_reported(self):
        seen = []

        def runner(arguments, cwd, **options):
            seen.append(options["timeout"])
            raise subprocess.TimeoutExpired(arguments, options["timeout"])

        with patch.object(connectors_cli, "RUN", runner):
            status, _, error, _ = _run_one(BY_ID["sherlock"], context("sherlock", "username", "alice"))
        self.assertEqual(status, "error")
        self.assertEqual(set(seen), {connectors_cli.TOOL_TIMEOUT_SECONDS})
        self.assertIn(f"timed out after {connectors_cli.TOOL_TIMEOUT_SECONDS} s", error)

    def test_theharvester_refuses_a_non_domain(self):
        def runner(arguments, cwd, **options):
            raise AssertionError("the tool must not be spawned")

        with patch.object(connectors_cli, "RUN", runner):
            status, _, error, _ = _run_one(BY_ID["theharvester"], context("theharvester", "domain", "example.com /bin/sh"))
        self.assertEqual(status, "error")
        self.assertIn("domain name", error)


class CatalogTests(unittest.TestCase):
    EXPECTED_OPEN = frozenset({
        "mempool-space", "blockscout-eth", "blockchair", "gleif", "sec-edgar",
        "wikidata-org", "icij-offshore", "circl-vulnerability", "pncp-orgao",
    })
    EXPECTED_TOOLS = frozenset({"sherlock", "maigret", "theharvester"})

    def test_gate_and_live_status_metadata(self):
        self.assertEqual(catalog.KEY_GATED_SOURCES, frozenset(item[0] for item in KEYED_CASES))
        self.assertEqual(catalog.TOOL_GATED_SOURCES, self.EXPECTED_TOOLS)
        self.assertEqual(catalog.gate_type("hunter"), "key")
        self.assertEqual(catalog.gate_type("maigret"), "tool")
        self.assertEqual(catalog.gate_type("rdap"), "none")
        self.assertEqual(catalog.live_test_status("gleif"), "recorded-only")
        self.assertEqual(catalog.live_test_status("etherscan"), "recorded-only")
        self.assertEqual(catalog.live_test_status("rdap"), "not-documented")

    def test_recorded_only_matches_the_registered_sniper_sources(self):
        expected = set(catalog.KEY_GATED_SOURCES) | self.EXPECTED_TOOLS | self.EXPECTED_OPEN
        self.assertEqual(set(catalog.RECORDED_ONLY_SOURCES), expected)
        self.assertTrue(expected <= set(BY_ID), "every recorded-only source must be registered")
        for connector_id in catalog.KEY_GATED_SOURCES:
            self.assertTrue(BY_ID[connector_id].requires_key)
            self.assertEqual(catalog.gate_type(connector_id), "key")
        for connector_id in catalog.TOOL_GATED_SOURCES:
            self.assertEqual(BY_ID[connector_id].requires_tool.lower(), connector_id.lower())
            self.assertEqual(catalog.gate_type(connector_id), "tool")

    def test_no_connector_adds_a_person_search(self):
        for item in connectors():
            if item.network:
                self.assertFalse(set(item.accepts) & {"cpf", "phone"}, item.connector_id)


if __name__ == "__main__":
    unittest.main()
