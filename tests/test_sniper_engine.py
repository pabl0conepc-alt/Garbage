"""Sniper engine, reports and API with local fake connectors (no network)."""

import csv
import http.client
import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from garbage_intel import intel
from garbage_intel.api import create_server
from garbage_intel.db import _connection
from garbage_intel.errors import NotFoundError, ValidationError
from garbage_intel.intel import Connector, Finding, register_connector, unregister_connector
from garbage_intel.sniper import engine, report
from garbage_intel.sniper.extract import Scope
from garbage_intel.store import create_investigation, initialize

try:
    from pool_drain import drain
except ModuleNotFoundError:  # ``python -m unittest tests.<module>``
    from tests.pool_drain import drain

RELEASE = threading.Event()


def dns(context):
    if context.query_value == "example.com":
        return [
            Finding("dns-a", "192.0.2.10", {"ttl": 300}, "https://dns.example/q"),
            Finding("dns-a", "192.0.2.10", {"ttl": 300}, "https://dns.example/q"),  # exact duplicate
            Finding("subdomain", "www.example.com", {}),
            Finding("dns-mx", "10 mx.mailhost.net.", {}),
            Finding("contact", "joao.silva@gmail.com", {}),
            Finding("abuse-contact", "abuse@example.com", {"note": "owner maria.souza@gmail.com, cpf 529.982.247-25"}),
        ]
    if context.query_value == "www.example.com":
        return [Finding("dns-a", "192.0.2.10", {})]
    return []


def second_dns(context):
    return [Finding("dns-a", "192.0.2.10", {"ttl": 300})] if context.query_value == "example.com" else []


def routing_a(context):
    return [Finding("asn", "AS64500", {"prefix": "192.0.2.0/24"})]


def routing_b(context):
    return [Finding("asn", "AS64501", {"prefix": "192.0.2.0/24"})]


def slow(context):
    RELEASE.wait(10)
    return [Finding("dns-a", "192.0.2.99", {})]


FAKES = (
    Connector("t-dns", "Test DNS", "test", ("domain",), dns),
    Connector("t-dns2", "Test DNS 2", "test", ("domain",), second_dns),
    Connector("t-asn-a", "Test routing A", "test", ("ipv4",), routing_a),
    Connector("t-asn-b", "Test routing B", "test", ("ipv4",), routing_b),
    Connector("t-slow", "Test slow", "test", ("domain",), slow),
)
ALL = ["t-dns", "t-dns2", "t-asn-a", "t-asn-b"]
PURPOSE = "Teste automatizado do motor Sniper"


class NeverStartsPool:
    """Stand-in for a saturated executor: records jobs but never runs them."""

    def __init__(self):
        self.jobs = []

    def submit(self, job, *args, **kwargs):
        self.jobs.append((job, args, kwargs))
        return None


class Base(unittest.TestCase):
    def setUp(self):
        for connector in FAKES:
            register_connector(connector)
        RELEASE.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "sniper.sqlite3")
        initialize(self.database)

    def tearDown(self):
        RELEASE.set()
        for connector in FAKES:
            unregister_connector(connector.connector_id)
        # A released job may still hold the database while it finishes; Windows
        # refuses to delete a file a worker has open, so drain the pool first.
        drain(engine._BACKGROUND)
        drain(intel._BACKGROUND)
        self.temp.cleanup()

    def search(self, value="example.com", **options):
        options.setdefault("connectors", ALL)
        return engine.start_search(self.database, value=value, purpose=PURPOSE, options=options, wait=True)

    @staticmethod
    def node(search, value):
        return next(item for item in search["nodes"] if item["value"] == value)


class CascadeTests(Base):
    def test_cascade_scope_dedup_policy_and_confidence(self):
        search = self.search(max_depth=2)
        self.assertEqual(search["status"], "completed")
        status = {item["value"]: item["status"] for item in search["nodes"]}
        self.assertEqual(status["example.com"], "queried")
        self.assertEqual(status["192.0.2.10"], "queried")
        self.assertEqual(status["www.example.com"], "queried")
        self.assertEqual(status["mailhost.net"] if "mailhost.net" in status else status["mx.mailhost.net"], "out-of-scope")
        self.assertEqual(self.node(search, "mx.mailhost.net")["reason"], "fora do escopo: domínio de outra organização")
        # ASNs found from the IP sit at depth 2 (= max_depth); none of the
        # selected sources accepts an ASN, so the node says so.
        self.assertEqual(status["AS64500"], "no-sources")
        self.assertEqual(self.node(search, "AS64500")["reason"], "nenhuma fonte selecionada aceita este tipo")
        # The IP is queried once although two names point to it.
        self.assertEqual(sum(1 for item in search["nodes"] if item["value"] == "192.0.2.10"), 1)

        findings = [item for item in search["findings"] if item["node_value"] == "example.com" and item["result_type"] == "dns-a"]
        self.assertEqual(len(findings), 2)  # one per source; the exact duplicate is dropped
        self.assertTrue(all(item["confidence"] == "confirmed" and item["verified"] for item in findings))
        self.assertIn("corroborado por 2 fontes", findings[0]["confidence_reason"])
        self.assertTrue(any("duplicados descartados" in event["message"] for event in search["events"]))

        asn = [item for item in search["findings"] if item["result_type"] == "asn"]
        self.assertEqual({item["confidence"] for item in asn}, {"contradictory"})
        self.assertIn("AS64500", asn[0]["confidence_reason"])
        self.assertIn("AS64501", asn[0]["confidence_reason"])

        values = {item["value"] for item in search["findings"]}
        self.assertNotIn("joao.silva@gmail.com", values)
        self.assertIn("abuse@example.com", values)
        reasons = {item["reason"] for item in search["suppressed"]}
        self.assertIn("e-mail de pessoa (não institucional) encontrado no resultado", reasons)
        self.assertIn("CPF omitido dos dados brutos", reasons)
        raw = engine.get_search(self.database, search["id"], include_raw=True)
        contact = next(item for item in raw["findings"] if item["value"] == "abuse@example.com")
        self.assertNotIn("maria.souza", json.dumps(contact["raw_data"]))
        self.assertNotIn("529.982.247-25", json.dumps(contact["raw_data"]))

        finding = findings[0]
        for key in ("source_name", "source_url", "collected_at", "source_type", "method", "content_hash", "related_indicators"):
            self.assertIn(key, finding)
        self.assertEqual(finding["source_type"], "api")
        self.assertIn("ipv4:192.0.2.10", finding["related_indicators"])
        edges = {(edge["source_value"], edge["relation"], edge["target_value"]) for edge in search["edges"]}
        self.assertIn(("example.com", "resolves-to", "192.0.2.10"), edges)
        self.assertIn(("192.0.2.10", "announced-by", "AS64500"), edges)

    def test_budgets_and_switches(self):
        no_cascade = self.search(cascade=False)
        self.assertEqual({item["status"] for item in no_cascade["nodes"] if item["depth"]}, {"not-expanded"})
        self.assertEqual(no_cascade["options"]["max_depth"], 0)

        one_per_level = self.search(max_depth=1, max_indicators=1)
        self.assertEqual(self.node(one_per_level, "192.0.2.10")["status"], "queried")  # an A record beats a subdomain
        self.assertEqual(self.node(one_per_level, "www.example.com")["status"], "limit")

        budget = self.search(max_depth=2, max_queries=3)
        self.assertLessEqual(budget["query_count"], 3)
        self.assertTrue(any(item["status"] == "budget-exhausted" for item in budget["nodes"]))

        strict = self.search(max_depth=1, min_relevance=0.95)
        self.assertEqual(self.node(strict, "www.example.com")["status"], "low-relevance")

        unlocked = self.search(max_depth=1, scope_lock=False)
        self.assertEqual(self.node(unlocked, "mx.mailhost.net")["status"], "queried")

    def test_person_types_never_expand(self):
        scope = Scope(False, set())
        for kind in ("email", "cpf", "phone", "username", "telegram"):
            admitted, reason = scope.admits(kind, "x", "domain", True, 0)
            self.assertFalse(admitted, kind)
            self.assertIn("nunca expandido", reason)

    def test_validation(self):
        # The purpose is optional; when given it must be text.
        with self.assertRaises(ValidationError):
            engine.start_search(self.database, value="example.com", purpose=42, wait=True)
        for bad in ({"max_depth": 9}, {"max_queries": 0}, {"min_relevance": 2}, {"categories": ["nope"]}, {"connectors": ["missing"]}, {"cascade": "yes"}):
            with self.assertRaises(ValidationError, msg=bad):
                engine.start_search(self.database, value="example.com", purpose=PURPOSE, options=bad, wait=True)
        with self.assertRaises(ValidationError):
            engine.start_search(self.database, value="example.com", purpose=PURPOSE, query_type="ipv4", wait=True)


class LifecycleTests(Base):
    def test_cancel(self):
        search = engine.start_search(self.database, value="example.com", purpose=PURPOSE, options={"connectors": ["t-slow"]})
        self.assertEqual(search["status"], "running")
        # The run row appears once the pool picks the node up; waiting for it
        # keeps the cancellation deterministic on slower hosts.
        deadline = time.monotonic() + 10
        while self.node(engine.get_search(self.database, search["id"]), "example.com")["run_id"] is None:
            if time.monotonic() > deadline:
                self.fail("the pool never started the run")
            time.sleep(0.02)
        cancelled = engine.cancel_search(self.database, search["id"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(self.node(cancelled, "example.com")["status"], "cancelled")
        run_id = self.node(cancelled, "example.com")["run_id"]
        self.assertEqual(intel.get_run(self.database, run_id)["status"], "cancelled")

    def test_delete_retention_and_audit(self):
        search = self.search(max_depth=1)
        run_ids = [item["run_id"] for item in search["nodes"] if item["run_id"]]
        with _connection(self.database) as connection:
            audit = connection.execute("SELECT summary FROM activities WHERE target_id = ? ORDER BY rowid", (search["id"],)).fetchall()
        self.assertIn(PURPOSE, audit[0]["summary"])
        self.assertEqual(search["requested_by"] != "", True)
        result = engine.delete_search(self.database, search["id"])
        self.assertEqual(result["runs_deleted"], len(run_ids))
        with self.assertRaises(NotFoundError):
            engine.get_search(self.database, search["id"])
        with _connection(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM intel_runs").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM sniper_findings").fetchone()[0], 0)

        old = self.search(cascade=False)
        with _connection(self.database) as connection:
            connection.execute("UPDATE sniper_searches SET retention_until = '2000-01-01T00:00:00Z' WHERE id = ?", (old["id"],))
        self.assertEqual(engine.purge_expired(self.database), 1)
        self.assertEqual(engine.list_searches(self.database)["total"], 0)

    def test_interrupted_searches_are_closed(self):
        search = self.search(cascade=False)
        with _connection(self.database) as connection:
            connection.execute("UPDATE sniper_searches SET status = 'running' WHERE id = ?", (search["id"],))
        self.assertEqual(engine.recover_interrupted(self.database), 1)
        self.assertEqual(engine.get_search(self.database, search["id"])["status"], "interrupted")

    def test_promote_to_case(self):
        case = create_investigation(self.database, name="Caso Sniper", description="")
        search = self.search(max_depth=1)
        result = engine.promote_to_case(self.database, search["id"], case["id"])
        self.assertEqual(result["entities"], 3)  # example.com, 192.0.2.10, www.example.com
        self.assertGreaterEqual(result["relationships"], 2)
        again = engine.promote_to_case(self.database, search["id"], case["id"])
        self.assertEqual((again["created"], again["relationships"]), (0, 0))


class RuntimeTests(Base):
    def test_timeout_and_operator_switch(self):
        register_connector(Connector("t-hang", "Hang", "test", ("domain",), slow, timeout_seconds=1))
        self.addCleanup(unregister_connector, "t-hang")
        started = time.monotonic()
        run = intel.run_query(self.database, value="example.com", connector_ids=["t-hang", "t-dns2"])
        self.assertLess(time.monotonic() - started, 5)
        sources = {item["connector_id"]: item["status"] for item in run["sources"]}
        self.assertEqual(sources, {"t-hang": "timeout", "t-dns2": "ok"})
        self.assertEqual(run["status"], "completed-with-errors")

        intel.set_connector_enabled(self.database, "t-dns2", False)
        run = intel.run_query(self.database, value="example.com", connector_ids=["t-dns2"])
        self.assertEqual(run["sources"][0]["status"], "disabled")
        listing = {item["connector_id"]: item for item in intel.list_connectors(self.database)["items"]}
        self.assertEqual((listing["t-dns2"]["availability"], listing["t-dns2"]["enabled"]), ("disabled", False))
        intel.set_connector_enabled(self.database, "t-dns2", True)
        self.assertEqual(intel.run_query(self.database, value="example.com", connector_ids=["t-dns2"])["sources"][0]["status"], "ok")
        with self.assertRaises(NotFoundError):
            intel.set_connector_enabled(self.database, "missing-one", False)

    def test_cancel_run(self):
        run = intel.run_query(self.database, value="example.com", connector_ids=["t-slow"], wait=False)
        self.assertEqual(run["status"], "running")
        cancelled = intel.cancel_run(self.database, run["id"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(cancelled["sources"][0]["status"], "cancelled")

    def test_cancel_run_when_background_pool_is_saturated(self):
        """Cancelling must be durable even if the queued job never starts."""
        pool = NeverStartsPool()
        # Keep the process-wide pool, cancel-event table and clock out of this
        # test. A fresh registry also lets us assert that cancel_run cleans up
        # the event instead of leaking it into the next test.
        ticks = iter((0.0, 10.0))
        clock = SimpleNamespace(
            monotonic=lambda: next(ticks, 10.0), sleep=lambda _seconds: None
        )
        with patch.object(intel, "_BACKGROUND", pool), patch.object(
            intel, "_CANCEL_EVENTS", {}
        ), patch.object(intel, "time", clock):
            run = intel.run_query(
                self.database, value="example.com", connector_ids=["t-slow"], wait=False
            )
            self.assertEqual(run["status"], "running")
            self.assertEqual(len(pool.jobs), 1, "the job must remain queued")
            cancelled = intel.cancel_run(self.database, run["id"])
            self.assertEqual(cancelled["status"], "cancelled")
            self.assertEqual(cancelled["sources"][0]["status"], "cancelled")
            self.assertEqual(intel._CANCEL_EVENTS, {}, "cancel event leaked")
            self.assertEqual(len(pool.jobs), 1, "the queued job must not be run")

    def test_cancel_waits_for_the_committed_final_state(self):
        """cancel_run must not return 'running' while _execute is finalizing."""
        entered, release = threading.Event(), threading.Event()
        original = intel._finish_run

        def gated(connection, *args, **kwargs):
            entered.set()
            release.wait(5)
            return original(connection, *args, **kwargs)

        intel._finish_run = gated
        self.addCleanup(lambda: (release.set(), setattr(intel, "_finish_run", original)))
        run = intel.run_query(self.database, value="example.com", connector_ids=["t-slow"], wait=False)
        time.sleep(0.3)
        result: dict[str, dict] = {}
        thread = threading.Thread(
            target=lambda: result.setdefault("run", intel.cancel_run(self.database, run["id"]))
        )
        thread.start()
        try:
            self.assertTrue(entered.wait(5))
            self.assertTrue(thread.is_alive())  # the cancel event is still registered
        finally:
            release.set()
            thread.join(5)
        self.assertEqual(result["run"]["status"], "cancelled")

    def test_queued_cancel_does_not_leave_duplicate_result_rows(self):
        """The late-starting job must replace, not append to, the cancelled row."""
        blocker = threading.Event()
        futures = [intel._BACKGROUND.submit(blocker.wait, 10) for _ in range(5)]
        try:
            run = intel.run_query(self.database, value="example.com", connector_ids=["t-slow"], wait=False)
            cancelled = intel.cancel_run(self.database, run["id"])
            self.assertEqual(cancelled["status"], "cancelled")
        finally:
            blocker.set()
            for future in futures:
                future.result(timeout=10)
        # The queued job starts after cancel_run closed the run; wait for its
        # own finalization so the check is not race-dependent.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with _connection(self.database) as connection:
                finished = connection.execute(
                    "SELECT 1 FROM activities WHERE target_id = ? AND action = 'intel-run'",
                    (run["id"],),
                ).fetchone()
            if finished:
                break
            time.sleep(0.05)
        # Same drain as above: the worker must close its handle before cleanup.
        drain(intel._BACKGROUND)
        with _connection(self.database) as connection:
            statuses = [
                row["status"]
                for row in connection.execute(
                    "SELECT status FROM intel_results WHERE run_id = ?", (run["id"],)
                ).fetchall()
            ]
        self.assertEqual(statuses, ["cancelled"])

    def test_cache_is_used(self):
        calls = []

        def counted(context):
            calls.append(1)
            return [Finding("dns-a", "192.0.2.10", {})]

        register_connector(Connector("t-cached", "Cached", "test", ("domain",), counted, ttl_seconds=600))
        self.addCleanup(unregister_connector, "t-cached")
        self.search(cascade=False, connectors=["t-cached"])
        second = self.search(cascade=False, connectors=["t-cached"])
        self.assertEqual(len(calls), 1)
        self.assertTrue(second["findings"][0]["cached"])
        self.assertIn("(do cache)", second["findings"][0]["method"])

    def test_rate_limit(self):
        register_connector(Connector("t-rare", "Rare", "test", ("domain",), second_dns, rate_per_minute=1))
        self.addCleanup(unregister_connector, "t-rare")
        intel.RATE_LIMITER.reset()
        first = intel.run_query(self.database, value="example.com", connector_ids=["t-rare"], use_cache=False)
        second = intel.run_query(self.database, value="example.com", connector_ids=["t-rare"], use_cache=False)
        self.assertEqual((first["sources"][0]["status"], second["sources"][0]["status"]), ("ok", "rate-limited"))


class ReportTests(Base):
    def test_all_formats(self):
        search = self.search(max_depth=2)
        built = report.build(self.database, search["id"])
        for key in ("search", "sources", "findings_by_category", "graph", "timeline", "suppressed", "errors", "limitations"):
            self.assertIn(key, built)
        self.assertEqual(built["search"]["purpose"], PURPOSE)

        data = json.loads(report.to_json(built))
        self.assertEqual(data["report"], "garbage-sniper")

        rows = list(csv.reader(io.StringIO(report.to_csv(built).decode("utf-8-sig"))))
        self.assertEqual(tuple(rows[0]), report.CSV_COLUMNS)
        self.assertEqual(len(rows) - 1, search["finding_count"])

        page = report.to_html(built).decode()
        self.assertIn("<svg id=\"graph\"", page)
        self.assertIn(PURPOSE, page)
        self.assertIn("Omissões", page)
        self.assertNotIn("joao.silva@gmail.com", page)

        pdf = report.to_pdf(built)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        offset = int(pdf.rsplit(b"startxref", 1)[1].split()[0])
        self.assertTrue(pdf[offset:].startswith(b"xref"))

    def test_csv_guards_formulas(self):
        self.assertEqual(report._cell("=cmd()"), "'=cmd()")
        self.assertEqual(report._cell("example.com"), "example.com")
        # Tab and carriage return lead to formulas in spreadsheet apps too.
        self.assertEqual(report._cell("\t=cmd()"), "'\t=cmd()")
        self.assertEqual(report._cell("\r=cmd()"), "'\r=cmd()")


class SniperApiTests(Base):
    def setUp(self):
        super().setUp()
        self.server = create_server(Path(self.database), port=0)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.port = self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        super().tearDown()

    def request(self, method, path, payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        body = json.dumps(payload).encode() if payload is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        kind = response.getheader("Content-Type", "")
        return response.status, (json.loads(raw) if "json" in kind and raw else raw), response

    def test_round_trip(self):
        status, catalog, _ = self.request("GET", "/api/sniper/catalog")
        self.assertEqual(status, 200)
        self.assertIn("companies-br", catalog["categories"])
        self.assertTrue(any(item["connector_id"] == "gleif" for item in catalog["connectors"]))

        status, error, _ = self.request("POST", "/api/sniper/searches", {"value": "example.com", "purpose": 42, "async": False})
        self.assertEqual(status, 400)
        status, error, _ = self.request("POST", "/api/sniper/searches", {"value": "example.com", "purpose": PURPOSE, "bogus": 1})
        self.assertEqual(status, 400)

        status, search, _ = self.request("POST", "/api/sniper/searches", {"value": "example.com", "purpose": PURPOSE, "async": False,
                                                                         "max_depth": 1, "connectors": ALL})
        self.assertEqual((status, search["status"]), (201, "completed"))
        status, listing, _ = self.request("GET", "/api/sniper/searches")
        self.assertEqual(listing["items"][0]["id"], search["id"])
        status, loaded, _ = self.request("GET", f"/api/sniper/searches/{search['id']}?raw=1")
        self.assertIsNotNone(loaded["findings"][0]["raw_data"])

        for file_format, kind in (("json", "application/json"), ("csv", "text/csv"), ("html", "text/html"), ("pdf", "application/pdf")):
            status, body, response = self.request("GET", f"/api/sniper/searches/{search['id']}/export?format={file_format}")
            self.assertEqual(status, 200, file_format)
            self.assertTrue(response.getheader("Content-Type").startswith(kind))
            self.assertIn("attachment", response.getheader("Content-Disposition"))
        status, _, _ = self.request("GET", f"/api/sniper/searches/{search['id']}/export?format=xls")
        self.assertEqual(status, 400)

        status, toggled, _ = self.request("PUT", "/api/intel/connectors/t-dns2", {"enabled": False})
        self.assertEqual((status, toggled["availability"]), (200, "disabled"))

        status, cancelled, _ = self.request("POST", f"/api/sniper/searches/{search['id']}/cancel", {})
        self.assertEqual((status, cancelled["status"]), (200, "completed"))
        status, deleted, _ = self.request("DELETE", f"/api/sniper/searches/{search['id']}")
        self.assertEqual((status, deleted["deleted"]), (200, True))
        status, _, _ = self.request("GET", f"/api/sniper/searches/{search['id']}")
        self.assertEqual(status, 404)

    def test_view_is_served(self):
        status, body, _ = self.request("GET", "/views-sniper.js")
        self.assertEqual(status, 200)
        self.assertIn(b"G.views.sniper", body)
        status, page, _ = self.request("GET", "/")
        self.assertIn(b"/views-sniper.js", page)


if __name__ == "__main__":
    unittest.main()


def origin_same(context):
    return [Finding("origin-asn", "AS64500", {"holder": "TEST"})]


def origin_other(context):
    return [Finding("origin-asn", "AS64501", {"holder": "OTHER"})]


def broken(context):
    return [Finding("dns-a", "192.0.2.10", {})]


class ReviewFixTests(Base):
    def test_origin_asn_is_a_lead_and_an_alias_of_asn(self):
        from garbage_intel.sniper.extract import leads_from

        self.assertEqual([(lead.indicator_type, lead.value) for lead in leads_from("origin-asn", "AS64500", {})], [("asn", "AS64500")])
        register_connector(Connector("t-origin", "Origin", "test", ("ipv4",), origin_same))
        register_connector(Connector("t-origin-x", "Origin X", "test", ("ipv4",), origin_other))
        self.addCleanup(unregister_connector, "t-origin")
        self.addCleanup(unregister_connector, "t-origin-x")
        agree = engine.start_search(self.database, value="192.0.2.10", purpose=PURPOSE,
                                    options={"connectors": ["t-asn-a", "t-origin"], "max_depth": 1}, wait=True)
        routing = [item for item in agree["findings"] if item["result_type"] in {"asn", "origin-asn"}]
        self.assertEqual(len(routing), 2)
        self.assertTrue(all("corroborado por 2 fontes" in item["confidence_reason"] for item in routing))
        self.assertNotIn("contradictory", {item["confidence"] for item in routing})
        self.assertIn("AS64500", {item["value"] for item in agree["nodes"]})
        differ = engine.start_search(self.database, value="192.0.2.10", purpose=PURPOSE,
                                     options={"connectors": ["t-asn-a", "t-origin-x"], "max_depth": 0}, wait=True)
        self.assertEqual({item["confidence"] for item in differ["findings"]}, {"contradictory"})

    def test_policy_redacts_bare_cpf_and_phones(self):
        from garbage_intel.sniper.policy import REDACTED, classify_value, redact_data

        self.assertFalse(classify_value("52998224725", "example.com")[0])
        data, reasons = redact_data({
            "doc": "CPF 52998224725 informado", "number": 52998224725, "other": "12345678900",
            "phone": "+55 11 99999-8888", "contact": {"telefone": "(11) 3333-4444"},
            "vcardArray": ["vcard", [["fn", {}, "text", "X"], ["tel", {"type": "voice"}, "uri", "tel:+55.1133334444"]]],
            "link": "tel:+5511988887777",
        }, "example.com")
        text = json.dumps(data)
        for value in ("52998224725", "99999-8888", "3333-4444", "1133334444", "5511988887777"):
            self.assertNotIn(value, text)
        self.assertEqual(data["other"], REDACTED)  # not a valid CPF, but shaped like a phone: fail closed
        self.assertEqual(data["number"], REDACTED)
        self.assertEqual(set(reasons), {"CPF omitido dos dados brutos", "telefone omitido dos dados brutos"})
        kept, none = redact_data({"phone": "+55 11 3333-4444", "doc": "52998224725"}, "+55 11 3333-4444")
        self.assertEqual(kept["phone"], "+55 11 3333-4444")  # the analyst's own root value
        self.assertEqual(redact_data({"doc": "52998224725"}, "529.982.247-25"), ({"doc": "52998224725"}, []))

    def test_promote_to_missing_case_creates_nothing(self):
        search = self.search(max_depth=1)
        with self.assertRaises(NotFoundError):
            engine.promote_to_case(self.database, search["id"], "00000000-0000-0000-0000-000000000000")
        with _connection(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM entities").fetchone()[0], 0)

    def test_expired_search_is_not_served_and_cache_is_deleted(self):
        register_connector(Connector("t-cache-dns", "Cached DNS", "test", ("domain",), second_dns, ttl_seconds=600))
        self.addCleanup(unregister_connector, "t-cache-dns")
        search = self.search(cascade=False, connectors=["t-cache-dns"])
        with _connection(self.database) as connection:
            self.assertGreater(connection.execute("SELECT COUNT(*) FROM intel_cache").fetchone()[0], 0)
            connection.execute("UPDATE sniper_searches SET retention_until = '2000-01-01T00:00:00Z' WHERE id = ?", (search["id"],))
        with self.assertRaises(NotFoundError):
            engine.get_search(self.database, search["id"])
        with _connection(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM sniper_searches").fetchone()[0], 0)
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM intel_cache WHERE query_value = 'example.com'").fetchone()[0], 0)
            connection.execute(
                """INSERT INTO intel_cache (connector_id, query_type, query_value, payload_json, fetched_at, expires_at)
                   VALUES ('t-dns', 'domain', 'old.example', '[]', '2000-01-01T00:00:00Z', '2000-01-02T00:00:00Z')""")
        engine.purge_expired(self.database)
        with _connection(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM intel_cache WHERE query_value = 'old.example'").fetchone()[0], 0)

    def test_search_closes_when_the_confidence_pass_fails(self):
        with patch.object(engine, "_settle_confidence", side_effect=RuntimeError("boom")):
            search = self.search(cascade=False)
        self.assertEqual(search["status"], "failed")
        self.assertIn("boom", search["error"])

    def test_html_note_is_outside_the_select(self):
        search = self.search(max_depth=2)
        page = report.to_html(report.build(self.database, search["id"])).decode()
        self.assertIn("nós fora do escopo", page)
        self.assertLess(page.index("</select>"), page.index("nós fora do escopo"))
