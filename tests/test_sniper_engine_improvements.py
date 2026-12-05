"""Offline regression tests for the Sniper engine hardening.

Every connector here is an in-process fake: no test performs a network call.
Only this module is meant to be run when validating this change set.
"""

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import intel
from garbage_intel.db import _connection
from garbage_intel.errors import ValidationError
from garbage_intel.intel import Connector, Finding, register_connector, unregister_connector
from garbage_intel.sniper import engine, policy
from garbage_intel.sniper.extract import Scope
from garbage_intel.store import initialize

try:
    from pool_drain import drain_quietly
except ModuleNotFoundError:  # ``python -m unittest tests.<module>``
    from tests.pool_drain import drain_quietly

PURPOSE = "Finalidade de teste do motor Sniper"
ALL_TYPES = tuple(intel.ARTIFACT_TYPES)


def dns(context):
    if context.query_value == "example.com":
        return [
            Finding("dns-a", "192.0.2.10", {"ttl": 300}),
            Finding("dns-a", "192.0.2.10", {"ttl": 300}),  # exact duplicate
            Finding("subdomain", "www.example.com", {}),
            Finding("dns-mx", "mx.mailhost.net.", {}),
            Finding("contact", "joao.silva@gmail.com", {}),
            Finding("abuse-contact", "abuse@example.com", {
                "note": "owner maria.souza@gmail.com, cpf 529.982.247-25",
                "phone": "+55 11 99999-8888",
            }),
        ]
    return [Finding("dns-a", "192.0.2.10", {})] if context.query_value == "www.example.com" else []


def dns_second(context):
    return [Finding("dns-a", "192.0.2.10", {"ttl": 300})] if context.query_value == "example.com" else []


def routing_first(context):
    return [Finding("asn", "AS64500", {})] if context.query_value == "192.0.2.10" else []


def routing_second(context):
    return [Finding("asn", "AS64501", {})] if context.query_value == "192.0.2.10" else []


def routing_lower(context):
    return [Finding("asn", "as64500", {})] if context.query_value == "192.0.2.10" else []


def casing(context):
    return [Finding("mx-host", "Example.COM.", {}), Finding("mx-host", "example.com", {})]


def noisy(context):
    return [Finding("subdomain", f"host-{index}.example.com", {}) for index in range(12)]


def duplicate_personal(context):
    return [
        Finding("contact", "joao.silva@gmail.com", {"n": 1}),
        Finding("contact", "joao.silva@gmail.com", {"n": 2}),
    ]


def empty(context):
    return []


FAKES = (
    Connector("t-dns", "DNS", "test", ("domain",), dns),
    Connector("t-dns2", "DNS 2", "test", ("domain",), dns_second),
    Connector("t-asn-1", "Routing 1", "test", ("ipv4",), routing_first),
    Connector("t-asn-2", "Routing 2", "test", ("ipv4",), routing_second),
    Connector("t-asn-lower", "Routing lower", "test", ("ipv4",), routing_lower),
    Connector("t-casing", "Casing", "test", ("domain",), casing),
    Connector("t-noisy", "Noisy", "test", ("domain",), noisy),
    Connector("t-personal", "Personal", "test", ("domain",), duplicate_personal),
    Connector("t-quiet", "Quiet", "test", ALL_TYPES, empty),
)


class Base(unittest.TestCase):
    def setUp(self):
        for connector in FAKES:
            register_connector(connector)
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "sniper.sqlite3")
        initialize(self.database)

    def tearDown(self):
        for connector in FAKES:
            unregister_connector(connector.connector_id)
        drain_quietly(engine._BACKGROUND, intel._BACKGROUND)
        self.temp.cleanup()

    def search(self, connectors=None, value="example.com", **options):
        options.setdefault("connectors", list(connectors or ["t-dns"]))
        return engine.start_search(self.database, value=value, purpose=PURPOSE, options=options, wait=True)

    @staticmethod
    def node(search, value):
        return next(item for item in search["nodes"] if item["value"] == value)


class LimitsTests(Base):
    def test_options_are_validated(self):
        for options in (["cascade"], {"max_depth": 9}, {"max_queries": 0}, {"min_relevance": 2},
                        {"connectors": "t-dns"}, {"scope_lock": "yes"}):
            with self.assertRaises(ValidationError, msg=options):
                engine.start_search(self.database, value="example.com", purpose=PURPOSE, options=options, wait=True)

    def test_repeated_connectors_are_deduplicated(self):
        search = self.search(connectors=["t-dns", "t-dns"], cascade=False)
        self.assertEqual(search["options"]["connectors"], ["t-dns"])
        self.assertEqual(search["status"], "completed")

    def test_noisy_source_is_capped_and_audited(self):
        with patch.object(engine, "MAX_RESULTS_PER_NODE", 3):
            search = self.search(connectors=["t-noisy"], cascade=False)
        self.assertEqual(search["finding_count"], 3)
        self.assertTrue(any("resultados cortados" in event["message"] and event["level"] == "warning"
                            for event in search["events"]))

    def test_query_budget_stops_the_cascade(self):
        search = self.search(connectors=["t-dns", "t-dns2", "t-asn-1"], max_depth=2, max_queries=2)
        self.assertLessEqual(search["query_count"], 2)
        self.assertEqual(self.node(search, "192.0.2.10")["status"], "budget-exhausted")


class ScopeAndPolicyTests(Base):
    def test_personal_roots_are_rejected(self):
        # CPF and phone roots are accepted but answered offline only
        # (test_cpf_and_phone_roots_stay_local); accounts and mailboxes are not.
        for value in ("user:alice", "joao.silva@gmail.com"):
            with self.assertRaises(ValidationError, msg=value) as caught:
                engine.start_search(self.database, value=value, purpose=PURPOSE, wait=True)
            self.assertIn("does not search people", str(caught.exception))
        with _connection(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM sniper_searches").fetchone()[0], 0)

    def test_cpf_and_phone_roots_stay_local(self):
        from garbage_intel import intel

        network = [item.connector_id for item in intel.connectors() if item.network and ("cpf" in item.accepts or "phone" in item.accepts)]
        self.assertEqual(network, [], "no network connector may accept CPF or phone numbers")
        for value in ("529.982.247-25", "+5511999999999"):
            search = engine.start_search(self.database, value=value, options={"connectors": ["br-documents"]}, wait=True)
            self.assertEqual(search["status"], "completed", value)
            self.assertEqual([node["status"] for node in search["nodes"]], ["queried"], value)
            self.assertEqual(search["purpose"], "não informada")

    def test_institutional_mailbox_can_be_a_root(self):
        search = engine.start_search(self.database, value="security@example.com", purpose=PURPOSE,
                                     options={"connectors": ["t-quiet"], "cascade": False}, wait=True)
        self.assertEqual(search["status"], "completed")
        self.assertEqual(search["root_type"], "email")

    def test_scope_gate(self):
        locked = Scope(True, {"example.com"})
        admitted, _ = locked.admits("domain", "www.example.com", "domain", True, 1)
        self.assertTrue(admitted)
        admitted, why = locked.admits("domain", "evil.other.org", "domain", True, 1)
        self.assertFalse(admitted)
        self.assertIn("fora do escopo", why)
        admitted, why = locked.admits("url", "https://user@example.com@evil.net/path", "domain", True, 1)
        self.assertFalse(admitted)
        admitted, why = locked.admits("domain", "bad..example.com", "domain", True, 1)
        self.assertFalse(admitted)
        self.assertIn("host inválido", why)
        unlocked = Scope(False, set())
        admitted, why = unlocked.admits("telegram", "alice", "domain", True, 1)
        self.assertFalse(admitted)
        self.assertIn("nunca expandido", why)
        adopted = Scope(True, set())
        adopted.adopt_official_domain("official-website", "domain", "example.org", 0)
        self.assertIn("example.org", adopted.domains)

    def test_raw_data_policy_redacts_phones_cpfs_and_personal_mail(self):
        data = {
            "phone": "+55 11 99999-8888",
            "note": "contato maria.souza@gmail.com, cpf 529.982.247-25",
            "role": "security@example.com",
            "count": 551199999888,
        }
        cleaned, reasons = policy.redact_data(data, "")
        serialised = json.dumps(cleaned)
        self.assertNotIn("99999-8888", serialised)
        self.assertNotIn("maria.souza", serialised)
        self.assertNotIn("529.982.247-25", serialised)
        self.assertIn("security@example.com", serialised)
        self.assertEqual(cleaned["count"], 551199999888)  # numeric fields stay numeric
        self.assertIn("telefone omitido dos dados brutos", reasons)
        self.assertIn("CPF omitido dos dados brutos", reasons)
        keep, _ = policy.classify_value("+55 11 99999-8888", "tel:+5511999998888")
        self.assertTrue(keep)

    def test_cascade_respects_scope_policy_and_suppressions(self):
        search = self.search(connectors=["t-dns", "t-dns2", "t-asn-1", "t-asn-2"], max_depth=2)
        self.assertEqual(search["status"], "completed")
        self.assertEqual(self.node(search, "example.com")["status"], "queried")
        self.assertEqual(self.node(search, "192.0.2.10")["status"], "queried")
        self.assertEqual(self.node(search, "www.example.com")["status"], "queried")
        self.assertEqual(self.node(search, "mx.mailhost.net")["status"], "out-of-scope")
        self.assertEqual(sum(1 for node in search["nodes"] if node["value"] == "192.0.2.10"), 1)
        values = {item["value"] for item in search["findings"]}
        self.assertNotIn("joao.silva@gmail.com", values)
        self.assertIn("abuse@example.com", values)
        reasons = {item["reason"] for item in search["suppressed"]}
        self.assertIn("e-mail de pessoa (não institucional) encontrado no resultado", reasons)
        self.assertIn("telefone omitido dos dados brutos", reasons)
        raw = engine.get_search(self.database, search["id"], include_raw=True)
        contact = next(item for item in raw["findings"] if item["value"] == "abuse@example.com")
        self.assertNotIn("maria.souza", json.dumps(contact["raw_data"]))
        self.assertNotIn("529.982.247-25", json.dumps(contact["raw_data"]))
        self.assertNotIn("99999-8888", json.dumps(contact["raw_data"]))


class DedupTests(Base):
    def test_case_and_punctuation_are_not_new_facts(self):
        search = self.search(connectors=["t-casing"], cascade=False)
        findings = [item for item in search["findings"] if item["result_type"] == "mx-host"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(search["finding_count"], 1)

    def test_suppression_is_recorded_once_per_search(self):
        search = self.search(connectors=["t-personal"], cascade=False)
        self.assertEqual(len(search["suppressed"]), 1)
        self.assertEqual(search["suppressed"][0]["value_hint"], "j***@gmail.com")


class ConfidenceTests(Base):
    def test_corroboration_is_idempotent(self):
        search = self.search(connectors=["t-asn-lower", "t-asn-1"], value="192.0.2.10", cascade=False)
        findings = search["findings"]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(item["confidence"] == "confirmed" for item in findings))
        engine._settle_confidence(self.database, search["id"])
        findings = engine.get_search(self.database, search["id"])["findings"]
        self.assertEqual(sum(item["confidence_reason"].count("corroborado por") for item in findings), 2)
        self.assertTrue(all("t-asn-lower" in item["confidence_reason"] and "t-asn-1" in item["confidence_reason"]
                            for item in findings))

    def test_contradiction_compares_normalised_answers_and_warns_once(self):
        search = self.search(connectors=["t-asn-1", "t-asn-2"], value="192.0.2.10", cascade=False)
        findings = search["findings"]
        self.assertEqual({item["confidence"] for item in findings}, {"contradictory"})
        self.assertTrue(all(not item["verified"] for item in findings))
        self.assertTrue(all("AS64500" in item["confidence_reason"] and "AS64501" in item["confidence_reason"]
                            for item in findings))
        engine._settle_confidence(self.database, search["id"])
        warnings = [event for event in engine.get_search(self.database, search["id"])["events"]
                    if "contradição em asn" in event["message"]]
        self.assertEqual(len(warnings), 1)


class RecoveryTests(Base):
    def test_live_worker_is_never_marked_interrupted(self):
        search = self.search(cascade=False)
        with _connection(self.database) as connection:
            connection.execute("UPDATE sniper_searches SET status = 'running' WHERE id = ?", (search["id"],))
        event = threading.Event()
        with engine._CANCEL_LOCK:
            engine._CANCEL[search["id"]] = event
        try:
            self.assertEqual(engine.recover_interrupted(self.database), 0)
            self.assertEqual(engine.get_search(self.database, search["id"])["status"], "running")
        finally:
            with engine._CANCEL_LOCK:
                engine._CANCEL.pop(search["id"], None)

    def test_recovery_preserves_results_and_audits_the_decision(self):
        search = self.search(connectors=["t-dns", "t-dns2"], cascade=False)
        with _connection(self.database) as connection:
            connection.execute("UPDATE sniper_searches SET status = 'running' WHERE id = ?", (search["id"],))
            connection.execute("UPDATE sniper_nodes SET status = 'queued' WHERE search_id = ? AND value = 'www.example.com'",
                               (search["id"],))
        self.assertEqual(engine.recover_interrupted(self.database), 1)
        recovered = engine.get_search(self.database, search["id"])
        self.assertEqual(recovered["status"], "interrupted")
        self.assertEqual(self.node(recovered, "www.example.com")["status"], "cancelled")
        self.assertGreater(recovered["finding_count"], 0)
        self.assertTrue(any("pesquisa interrompida" in event["message"] for event in recovered["events"]))
        with _connection(self.database) as connection:
            audits = connection.execute(
                "SELECT action, summary FROM activities WHERE target_id = ?", (search["id"],)).fetchall()
        self.assertIn("sniper-recover", {row["action"] for row in audits})
        self.assertEqual(engine.recover_interrupted(self.database), 0)

    def test_recovery_closes_open_multi_source_runs(self):
        search = self.search(connectors=["t-quiet"], cascade=False)
        run = intel.run_query(self.database, value="example.com", connector_ids=["t-quiet"], wait=True)
        with _connection(self.database) as connection:
            connection.execute("UPDATE intel_runs SET status = 'running', finished_at = '' WHERE id = ?", (run["id"],))
            connection.execute("UPDATE intel_results SET status = 'pending' WHERE run_id = ?", (run["id"],))
            connection.execute("UPDATE sniper_nodes SET run_id = ? WHERE search_id = ? AND value = 'example.com'",
                               (run["id"], search["id"]))
            connection.execute("UPDATE sniper_searches SET status = 'running' WHERE id = ?", (search["id"],))
        self.assertEqual(engine.recover_interrupted(self.database), 1)
        closed = intel.get_run(self.database, run["id"])
        self.assertEqual(closed["status"], "cancelled")
        self.assertTrue(all(item["status"] != "pending" for item in closed["sources"]))


if __name__ == "__main__":
    unittest.main()
