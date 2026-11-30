"""Offline tests for the MISP/OpenCTI integration hardening.

Every outbound call goes through a patched ``cti_platforms.FETCH``, so no test
opens a socket or resolves a name. Covers payload validation, bounded paging,
credential-safe errors and the offline guard.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import cti_platforms
from garbage_intel.cti_export import build_misp
from garbage_intel.db import initialize
from garbage_intel.entities import create_entity, link_entity_to_investigation
from garbage_intel.errors import ValidationError
from garbage_intel.intel import ConnectorContext
from garbage_intel.net import NetworkError, NetworkPolicyError
from garbage_intel.offline_guard import OfflineModeError, get_guard
from garbage_intel.store import create_investigation

from tests.test_intel_connectors import result

MISP_KEY = "A" * 40
OPENCTI_KEY = "1b2c3d4e-0000-4000-8000-000000000000"


class Recorder:
    """Answers a request from the first (matcher, status, payload) that fits."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, url, **options):
        body = json.loads(options["body"]) if options.get("body") else None
        self.calls.append({**options, "url": url, "body": body})
        for matcher, status, payload in self.answers:
            if matcher(url, body):
                return result(url, payload, status=status)
        return result(url, {}, status=404)


class PlatformImprovements(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = str(Path(self.directory.name) / "cti.sqlite3")
        initialize(self.database)
        self.case = create_investigation(self.database, "Phishing banco", objective="Mapear infraestrutura")
        for kind, value in (("domain", "bb-login.example"), ("ipv4", "203.0.113.7"), ("hash", "d41d8cd98f00b204e9800998ecf8427e")):
            entity = create_entity(self.database, entity_type=kind, name=value, identifier=value)
            link_entity_to_investigation(self.database, self.case["id"], entity["id"])
        cti_platforms.configure(self.database, "misp", url="https://misp.example.org", key=MISP_KEY)
        cti_platforms.configure(self.database, "opencti", url="http://10.0.0.5:8080", private=True, key=OPENCTI_KEY)
        self.guard = get_guard()
        self.guard.reset()
        self.addCleanup(self.guard.reset)

    def context(self, value="bb-login.example"):
        return ConnectorContext(self.database, "domain", value, None)

    # -- payload validation -------------------------------------------------

    def test_json_payload_rejects_unserializable_nan_and_oversize(self):
        for payload in ({"x": object()}, {"x": float("nan")}):
            with self.assertRaises(ValidationError):
                cti_platforms._json_payload(payload)
        with patch.object(cti_platforms, "MAX_OUTBOUND_BYTES", 4):
            with self.assertRaises(ValidationError):
                cti_platforms._json_payload({"x": "too long"})
        self.assertEqual(json.loads(cti_platforms._json_payload({"x": 1})), {"x": 1})

    def test_misp_event_validation(self):
        valid = cti_platforms._validate_misp_event(
            {"Event": {"uuid": "evt-1", "Attribute": [{"type": "domain", "value": "x.example"}]}}
        )
        self.assertEqual(valid["Event"]["uuid"], "evt-1")
        for event in (
            None,
            {"Event": "not an object"},
            {"Event": {"Attribute": []}},
            {"Event": {"uuid": "evt", "Attribute": "not a list"}},
            {"Event": {"uuid": "evt", "Attribute": [{"type": "domain"}]}},
        ):
            with self.assertRaises(ValidationError):
                cti_platforms._validate_misp_event(event)
        # A real case event passes the same check.
        self.assertTrue(cti_platforms._validate_misp_event(
            build_misp(self.database, self.case["id"])
        )["Event"]["Attribute"])

    def test_graphql_variables_validation(self):
        with self.assertRaises(ValidationError):
            cti_platforms._graphql(self.database, "query { about { version } }", None)
        with self.assertRaises(ValidationError):
            cti_platforms._validate_observable_variables({"description": "no type"})
        with self.assertRaises(ValidationError):
            cti_platforms._validate_report_input({"name": "", "stix_id": "report--x", "objects": []})
        with self.assertRaises(ValidationError):
            cti_platforms._validate_report_input({"name": "x", "stix_id": "bad", "objects": []})
        with self.assertRaises(ValidationError):
            cti_platforms._validate_report_input({"name": "x", "stix_id": "report--x", "objects": "bad"})
        self.assertTrue(cti_platforms._validate_observable_variables({"type": "Domain-Name"}))

    def test_invalid_payload_never_reaches_the_transport(self):
        web = Recorder([])
        with patch.object(cti_platforms, "FETCH", web):
            with self.assertRaises(ValidationError):
                cti_platforms._request(self.database, "misp", "/events/add", payload={"x": object()}, method="POST")
        self.assertEqual(web.calls, [])

    # -- pagination ---------------------------------------------------------

    def _misp_attributes(self, count, event_id):
        return {"response": {"Attribute": [
            {"event_id": event_id, "type": "domain", "value": f"host{i}.example"} for i in range(count)
        ]}}

    def test_misp_lookup_walks_all_bounded_pages(self):
        size = cti_platforms.MISP_PAGE_SIZE
        answers = [
            (lambda url, body, page=p: body["page"] == page, 200, self._misp_attributes(size, str(p)))
            for p in (1, 2)
        ]
        answers.append((lambda url, body: body["page"] == 3, 200, self._misp_attributes(1, "3")))
        web = Recorder(answers)
        with patch.object(cti_platforms, "FETCH", web):
            findings = cti_platforms._misp_lookup(self.context())
        self.assertEqual([item.data["event_id"] for item in findings], ["1", "2", "3"])
        self.assertEqual([call["body"]["page"] for call in web.calls], [1, 2, 3])

    def test_misp_lookup_stops_at_page_cap(self):
        size = cti_platforms.MISP_PAGE_SIZE
        web = Recorder([(lambda url, body: True, 200, self._misp_attributes(size, "7"))])
        with patch.object(cti_platforms, "FETCH", web):
            findings = cti_platforms._misp_lookup(self.context())
        self.assertEqual(len(web.calls), cti_platforms.MAX_PAGES)
        self.assertEqual(len(findings), 1)  # repeated event id is folded once

    def _opencti_node(self, identifier, value="bb-login.example"):
        return {"node": {
            "id": identifier, "entity_type": "Domain-Name", "observable_value": value,
            "objectLabel": [], "indicators": {"edges": []},
            "reports": {"edges": [{"node": {"id": f"r-{identifier}", "name": f"Relatorio {identifier}"}}]},
        }}

    def test_opencti_lookup_follows_cursors(self):
        first = {"data": {"stixCyberObservables": {
            "pageInfo": {"hasNextPage": True, "endCursor": "cur-1"}, "edges": [self._opencti_node("o1")],
        }}}
        second = {"data": {"stixCyberObservables": {
            "pageInfo": {"hasNextPage": False, "endCursor": "cur-2"}, "edges": [self._opencti_node("o2")],
        }}}
        web = Recorder([
            (lambda url, body: body["variables"]["after"] is None, 200, first),
            (lambda url, body: body["variables"]["after"] == "cur-1", 200, second),
        ])
        with patch.object(cti_platforms, "FETCH", web):
            findings = cti_platforms._opencti_lookup(self.context())
        self.assertEqual([item.result_type for item in findings], [
            "opencti-observable", "opencti-report", "opencti-observable", "opencti-report",
        ])
        self.assertEqual(web.calls[1]["body"]["variables"]["after"], "cur-1")
        self.assertEqual(web.calls[0]["body"]["variables"]["first"], cti_platforms.OPENCTI_PAGE_SIZE)

    def test_opencti_lookup_deduplicates_and_ignores_bad_connection(self):
        node = self._opencti_node("o1")
        second = {"data": {"stixCyberObservables": {
            "pageInfo": {"hasNextPage": True, "endCursor": "cur-1"}, "edges": [node],
        }}}
        web = Recorder([
            (lambda url, body: body["variables"]["after"] is None, 200, {"data": {"stixCyberObservables": {
                "pageInfo": {"hasNextPage": True, "endCursor": "cur-1"}, "edges": [node],
            }}}),
            (lambda url, body: body["variables"]["after"] == "cur-1", 200, second),
        ])
        with patch.object(cti_platforms, "FETCH", web):
            findings = cti_platforms._opencti_lookup(self.context())
        self.assertEqual(len(findings), 2)  # same node seen twice is reported once
        web = Recorder([(lambda url, body: True, 200, {"data": {"stixCyberObservables": "bad"}})])
        with patch.object(cti_platforms, "FETCH", web):
            self.assertEqual(cti_platforms._opencti_lookup(self.context()), [])

    # -- error handling -----------------------------------------------------

    def test_misp_http_error_is_masked_and_bounded(self):
        web = Recorder([(lambda url, body: True, 500, {"message": f"falha {MISP_KEY} " + "x" * 500})])
        with patch.object(cti_platforms, "FETCH", web):
            with self.assertRaises(NetworkError) as raised:
                cti_platforms.check(self.database, "misp")
        text = str(raised.exception)
        self.assertIn("HTTP 500", text)
        self.assertNotIn(MISP_KEY, text)
        self.assertLessEqual(len(text), 60 + cti_platforms.MAX_ERROR_CHARS)

    def test_graphql_errors_are_masked_and_shape_tolerant(self):
        for errors in (
            [{"message": f"token {OPENCTI_KEY} rejeitado"}],
            ["falha simples"],
            {"message": "falha em objeto"},
            [None],
        ):
            web = Recorder([(lambda url, body: True, 200, {"errors": errors})])
            with patch.object(cti_platforms, "FETCH", web):
                with self.assertRaises(NetworkError) as raised:
                    cti_platforms.check(self.database, "opencti")
            self.assertNotIn(OPENCTI_KEY, str(raised.exception))

    def test_transport_failures_are_converted_and_masked(self):
        def fails(url, **options):
            raise NetworkError(f"conexao falhou: Bearer {OPENCTI_KEY}")

        with patch.object(cti_platforms, "FETCH", fails):
            with self.assertRaises(NetworkError) as raised:
                cti_platforms.check(self.database, "opencti")
        self.assertNotIn(OPENCTI_KEY, str(raised.exception))

        def refuses(url, **options):
            raise NetworkPolicyError("host not allowed")

        with patch.object(cti_platforms, "FETCH", refuses):
            with self.assertRaises(ValidationError):
                cti_platforms.check(self.database, "opencti")

    def test_malformed_json_response_does_not_crash(self):
        web = Recorder([(lambda url, body: True, 200, b"\xff\xfe not json")])
        with patch.object(cti_platforms, "FETCH", web):
            with self.assertRaises(NetworkError) as raised:
                cti_platforms.check(self.database, "misp")
        self.assertIn("HTTP 200", str(raised.exception))

    # -- offline guard ------------------------------------------------------

    def test_offline_mode_blocks_push_before_the_transport(self):
        web = Recorder([(lambda url, body: True, 201, {"Event": {"id": "42"}})])
        self.guard.enable()
        with patch.object(cti_platforms, "FETCH", web):
            with self.assertRaises(OfflineModeError):
                cti_platforms.push_case(self.database, "misp", self.case["id"])
        self.assertEqual(web.calls, [])
        report = self.guard.egress_report()
        self.assertEqual(report["blocked_attempts"], 1)
        self.assertEqual(report["by_label"].get(cti_platforms.OFFLINE_LABEL), 1)

    def test_offline_mode_blocks_lookups_and_opencti(self):
        web = Recorder([])
        self.guard.enable()
        with patch.object(cti_platforms, "FETCH", web):
            with self.assertRaises(OfflineModeError):
                cti_platforms._misp_lookup(self.context())
            with self.assertRaises(OfflineModeError):
                cti_platforms._opencti_lookup(self.context())
        self.assertEqual(web.calls, [])
        self.assertEqual(self.guard.egress_report()["blocked_attempts"], 2)

    def test_online_egress_is_reported_by_capability_and_host(self):
        web = Recorder([(lambda url, body: True, 201, {"Event": {"id": "42"}})])
        with patch.object(cti_platforms, "FETCH", web):
            cti_platforms.push_case(self.database, "misp", self.case["id"])
        report = self.guard.egress_report()
        self.assertEqual(report["by_label"].get(cti_platforms.OFFLINE_LABEL), 1)
        self.assertIn("misp.example.org", report["by_host"])

    # -- compatibility with the existing integration ------------------------

    def test_push_misp_creates_then_updates(self):
        web = Recorder([(lambda url, body: True, 201, {"Event": {"id": "42"}})])
        with patch.object(cti_platforms, "FETCH", web):
            sent = cti_platforms.push_case(self.database, "misp", self.case["id"])
        self.assertEqual((sent["remote_id"], sent["objects"]), ("42", 3))
        again = Recorder([
            (lambda url, body: url.endswith("/events/add"), 403, {"message": "Event already exists"}),
            (lambda url, body: "/events/edit/" in url, 200, {"Event": {"id": "42"}}),
        ])
        with patch.object(cti_platforms, "FETCH", again):
            cti_platforms.push_case(self.database, "misp", self.case["id"])
        self.assertIn("/events/edit/", again.calls[1]["url"])

    def test_push_opencti_sends_observables_then_one_report(self):
        web = Recorder([
            (lambda url, body: "stixCyberObservableAdd" in body["query"], 200, {"data": {"stixCyberObservableAdd": {"id": "obs"}}}),
            (lambda url, body: "reportAdd" in body["query"], 200, {"data": {"reportAdd": {"id": "rep-1"}}}),
        ])
        with patch.object(cti_platforms, "FETCH", web):
            sent = cti_platforms.push_case(self.database, "opencti", self.case["id"])
        added = [call["body"]["variables"] for call in web.calls if "stixCyberObservableAdd" in call["body"]["query"]]
        self.assertEqual(sorted(item["type"] for item in added), ["Domain-Name", "IPv4-Addr", "StixFile"])
        self.assertEqual(sent["remote_id"], "rep-1")
        self.assertEqual(web.calls[-1]["body"]["variables"]["input"]["objects"], ["obs", "obs", "obs"])


if __name__ == "__main__":
    unittest.main()
