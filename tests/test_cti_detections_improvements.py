"""Offline CTI detections: validation, limits and the no-network guard.

Every fetcher/opener in this module is a local fake. No test opens a socket,
resolves a name or contacts a source; the recorded ATT&CK subset is read from
disk and all other payloads are built in memory.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from garbage_intel.db import initialize
from garbage_intel.errors import ValidationError
from garbage_intel.intel import ConnectorContext
from garbage_intel.modules import actors, attack, cisa_kev, sigma, taxii, typosquat
from garbage_intel.net import FetchResult
from garbage_intel.offline_guard import OfflineModeError, egress_report, get_guard
from garbage_intel.store import create_investigation

BUNDLE = json.loads(
    gzip.decompress(
        (Path(__file__).parent / "fixtures" / "attack-enterprise-20.1-subset.json.gz").read_bytes()
    )
)
INDEX = {
    "collections": [
        {
            "name": "Enterprise ATT&CK",
            "versions": [
                {
                    "version": "20.1",
                    "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json",
                }
            ],
        }
    ]
}
DISCOVERY = "https://attack-taxii.mitre.org/taxii2/"
ROOT = "https://attack-taxii.mitre.org/api/v21/"
NOW = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)

RULE = """title: Local test rule {number}
id: 11111111-2222-4333-8444-{number:012d}
status: test
description: A rule written only for this test.
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: ' -enc '
    condition: selection
level: high
"""


def reply(url, payload, status=200, redirects=None):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return FetchResult(url, url, status, {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, redirects or [])


def package(*texts):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for index, text in enumerate(texts):
            archive.writestr(f"rules/rule_{index}.yml", text)
    return buffer.getvalue()


def feed_document():
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.11.10",
        "dateReleased": "2026-11-10T10:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-12345",
                "vendorProject": "Example Vendor",
                "product": "Example Product",
                "vulnerabilityName": "Example vulnerability",
                "dateAdded": "2026-11-10",
                "shortDescription": "A concise public catalog description.",
                "requiredAction": "Apply the vendor's security update.",
                "dueDate": "2026-11-24",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }


class FakeResponse:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self.body = body
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def getcode(self):
        return self.status

    def read(self, limit=-1):
        return self.body[:limit]

    def close(self):
        pass


class FakeOpener:
    """Records requests; never opens a connection."""

    def __init__(self, response):
        self.calls = []
        self.response = response

    def open(self, request, timeout=None):
        self.calls.append(request.full_url)
        return self.response


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = str(Path(self.directory.name) / "cti.sqlite3")
        initialize(self.database)
        self.guard = get_guard()
        self.guard.reset()
        self.addCleanup(self.guard.reset)

    def load_attack(self):
        with patch.object(
            attack, "FETCH", lambda url, **options: reply(url, INDEX if url.endswith("index.json") else BUNDLE)
        ):
            return attack.refresh(self.database)

    def taxii_server(self):
        return taxii.add_server(self.database, name="Local feed", discovery_url=DISCOVERY)


class OfflineGuardTests(Base):
    """Offline mode must be enforced even when the transport is injected."""

    def test_attack_refresh_stops_before_an_injected_fetch(self):
        calls = []

        def fake(url, **options):
            calls.append(url)
            raise AssertionError("FETCH must not run while offline")

        self.guard.enable()
        with patch.object(attack, "FETCH", fake):
            with self.assertRaises(OfflineModeError):
                attack.refresh(self.database)
        self.assertEqual(calls, [])
        report = egress_report()
        self.assertEqual(report["by_label"], {"taxii_cti": 1})
        self.assertEqual(report["blocked_attempts"], 1)
        self.assertFalse(report["entries"][0]["allowed"])

    def test_taxii_discover_collections_and_pull_are_all_refused(self):
        server = self.taxii_server()
        calls = []

        def fake(url, **options):
            calls.append(url)
            return reply(url, {"api_roots": [ROOT], "default": ROOT, "collections": []})

        self.guard.enable()
        with patch.object(taxii, "FETCH", fake):
            with self.assertRaises(OfflineModeError):
                taxii.discover(self.database, server["id"])
            with self.assertRaises(OfflineModeError):
                taxii.collections(self.database, server["id"], ROOT)
            with self.assertRaises(OfflineModeError):
                taxii.pull(self.database, server["id"], api_root=ROOT, collection_id="feed-1")
        self.assertEqual(calls, [])
        self.assertEqual(egress_report()["blocked_attempts"], 3)

    def test_sigma_refresh_stops_before_an_injected_fetch(self):
        calls = []

        def fake(url, **options):
            calls.append(url)
            raise AssertionError("FETCH must not run while offline")

        self.guard.enable()
        with patch.object(sigma, "FETCH", fake):
            with self.assertRaises(OfflineModeError):
                sigma.refresh(self.database)
        self.assertEqual(calls, [])
        self.assertEqual(egress_report()["by_label"], {"taxii_cti": 1})

    def test_cisa_refresh_never_calls_an_injected_opener(self):
        opener = FakeOpener(FakeResponse(200, json.dumps(feed_document()).encode()))
        self.guard.enable()
        with self.assertRaises(OfflineModeError):
            cisa_kev.refresh_cisa_kev(self.database, opener=opener, now=NOW)
        self.assertEqual(opener.calls, [])
        report = egress_report()
        self.assertEqual(report["by_label"], {"taxii_cti": 1})
        self.assertEqual(report["blocked_attempts"], 1)
        self.assertFalse(report["entries"][0]["allowed"])

    def test_cisa_cached_data_remains_readable_offline(self):
        body = json.dumps(feed_document()).encode()
        opener = FakeOpener(FakeResponse(200, body, {"ETag": "local-etag"}))
        cisa_kev.refresh_cisa_kev(self.database, opener=opener, now=NOW)
        self.assertEqual(len(opener.calls), 1)
        self.assertEqual(egress_report()["by_host"], {"www.cisa.gov": 1})

        self.guard.enable()
        self.assertEqual(cisa_kev.cached_status(self.database)["refresh_status"], "cached")
        listing = cisa_kev.list_cached(self.database, search="example")
        self.assertEqual((listing["matched"], listing["count"]), (1, 1))
        self.assertEqual(egress_report()["blocked_attempts"], 0)

    def test_typosquat_connector_refuses_before_starting_workers(self):
        calls = []

        def fake(url, **options):
            calls.append(url)
            return {"Status": 3}, None

        with patch.object(typosquat.intel_connectors, "_get_json", fake):
            self.guard.enable()
            context = ConnectorContext(self.database, "domain", "example.com", None)
            with self.assertRaises(OfflineModeError):
                typosquat._connector(context)
        self.assertEqual(calls, [])
        self.assertEqual(egress_report()["by_label"], {"connectors": 1})


class AttackValidationTests(Base):
    def test_parse_bundle_validates_shape_and_identifiers(self):
        with self.assertRaises(attack.AttackError):
            attack.parse_bundle({"type": "bundle", "objects": {}})
        with patch.object(attack, "MAX_BUNDLE_OBJECTS", 2):
            with self.assertRaises(attack.AttackError):
                attack.parse_bundle(BUNDLE)
        bad = copy.deepcopy(BUNDLE)
        for item in bad["objects"]:
            if item.get("type") == "attack-pattern":
                item["external_references"] = [{"source_name": "mitre-attack", "external_id": "NOT-AN-ID"}]
        with self.assertRaises(attack.AttackError):
            attack.parse_bundle(bad)

    def test_store_rejects_bad_metadata(self):
        parsed = attack.parse_bundle(BUNDLE)
        with self.assertRaises(attack.AttackError):
            attack.store(self.database, parsed, source_url="https://example.org/x", sha256="bad")
        with self.assertRaises(attack.AttackError):
            attack.store(self.database, parsed, source_url="http://example.org/x", sha256="a" * 64)

    def test_refresh_rejects_malformed_index_without_a_second_fetch(self):
        calls = []

        def fake(url, **options):
            calls.append(url)
            return reply(url, {"collections": "not-a-list"})

        with patch.object(attack, "FETCH", fake):
            with self.assertRaises(attack.AttackError):
                attack.refresh(self.database)
        self.assertEqual(len(calls), 1)
        with patch.object(attack, "FETCH", lambda url, **options: reply(url, {}, 503)):
            with self.assertRaises(attack.AttackError):
                attack.refresh(self.database)

    def test_query_and_link_inputs_are_bounded(self):
        self.load_attack()
        with self.assertRaises(ValidationError):
            attack.search(self.database, "x", limit=True)
        with self.assertRaises(ValidationError):
            attack.search(self.database, "x", limit=101)
        with self.assertRaises(ValidationError):
            attack.technique(self.database, 123)
        with self.assertRaises(ValidationError):
            attack.link(self.database, 123, "T1059")
        with self.assertRaises(ValidationError):
            attack.unlink(self.database, "case-1", "not-a-technique")


class ActorValidationTests(Base):
    def test_group_and_overlap_inputs_are_bounded(self):
        self.load_attack()
        with self.assertRaises(ValidationError):
            actors.groups(self.database, limit=0)
        with self.assertRaises(ValidationError):
            actors.group(self.database, 123)
        with self.assertRaises(ValidationError):
            actors.case_overlap(self.database, 123)
        with self.assertRaises(ValidationError):
            actors.case_overlap(self.database, "case-1", limit=51)

    def test_case_overlap_rejects_too_many_linked_techniques(self):
        self.load_attack()
        case = create_investigation(self.database, "Caso")["id"]
        for technique in ("T1059", "T1027", "T1566", "T1204", "T1221"):
            attack.link(self.database, case, technique)
        with patch.object(actors, "MAX_CASE_TECHNIQUES", 3):
            with self.assertRaises(ValidationError):
                actors.case_overlap(self.database, case)

    def test_aliases_are_capped(self):
        with patch.object(actors, "MAX_ALIASES", 2):
            self.assertEqual(actors._aliases("a,b,c"), ["a", "b"])
        self.assertEqual(actors._aliases(None), [])


class TaxiiValidationTests(Base):
    def setUp(self):
        super().setUp()
        self.server = self.taxii_server()

    def test_discovery_ignores_roots_outside_the_server(self):
        document = {
            "api_roots": [ROOT, "https://elsewhere.example/api/"],
            "default": "https://elsewhere.example/api/",
        }
        with patch.object(taxii, "FETCH", lambda url, **options: reply(url, document)):
            result = taxii.discover(self.database, self.server["id"])
        self.assertEqual(result["api_roots"], [ROOT])
        self.assertEqual(result["default"], ROOT)

    def test_collections_are_capped(self):
        document = {"collections": [{"id": f"c-{index}", "title": "t"} for index in range(5)]}
        with patch.object(taxii, "FETCH", lambda url, **options: reply(url, document)), patch.object(taxii, "MAX_COLLECTIONS", 2):
            result = taxii.collections(self.database, self.server["id"], ROOT)
        self.assertEqual(len(result["items"]), 2)

    def test_pagination_is_bounded_and_bad_cursors_are_refused(self):
        envelope = {
            "objects": [{"type": "indicator", "id": "indicator--1", "pattern": "[domain-name:value = 'a.example']"}],
            "more": True,
            "next": "1",
        }
        with patch.object(taxii, "FETCH", lambda url, **options: reply(url, envelope)), patch.object(taxii, "MAX_PAGES", 2):
            result = taxii.pull(self.database, self.server["id"], api_root=ROOT, collection_id="feed-1", max_objects=100)
        self.assertEqual(result["page_count"], 2)
        bad = dict(envelope, next="x" * 1000)
        with patch.object(taxii, "FETCH", lambda url, **options: reply(url, bad)):
            result = taxii.pull(self.database, self.server["id"], api_root=ROOT, collection_id="feed-1", max_objects=100)
        self.assertEqual(result["status"], "partial")
        self.assertIn("continuation token", result["error"])

    def test_pattern_and_list_inputs_are_bounded(self):
        with patch.object(taxii, "MAX_PATTERN_BYTES", 5):
            self.assertEqual(taxii.pattern_values("[domain-name:value = 'a.example']"), [])
        with patch.object(taxii, "MAX_PATTERN_VALUES", 1):
            pattern = "[domain-name:value = 'a.example'] OR [ipv4-addr:value = '192.0.2.1']"
            self.assertEqual(len(taxii.pattern_values(pattern)), 1)
        self.assertEqual(taxii.pattern_values(None), [])
        with self.assertRaises(ValidationError):
            taxii.list_objects(self.database, limit=True)
        with self.assertRaises(ValidationError):
            taxii.list_objects(self.database, offset=-1)
        with self.assertRaises(ValidationError):
            taxii.list_objects(self.database, search="x" * 300)


class SigmaValidationTests(Base):
    def test_rule_text_is_bounded(self):
        with self.assertRaises(sigma.SigmaError):
            sigma.parse_rule(123)
        with patch.object(sigma, "MAX_RULE_BYTES", 5):
            with self.assertRaises(sigma.SigmaError):
                sigma.parse_rule(RULE.format(number=1))

    def test_package_import_is_bounded(self):
        data = package(RULE.format(number=1), RULE.format(number=2))
        with patch.object(sigma, "MAX_RULES", 1):
            status = sigma.load_package(self.database, data, version="v", source_url="x")
        self.assertEqual(status["rule_count"], 1)
        with patch.object(sigma, "MAX_ZIP_BYTES", 5):
            with self.assertRaises(sigma.SigmaError):
                sigma.load_package(self.database, data, version="v", source_url="x")

    def test_package_rejects_path_traversal_entries(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../outside.yml", RULE.format(number=1))
            archive.writestr("rules/ok.yml", RULE.format(number=2))
        status = sigma.load_package(self.database, buffer.getvalue(), version="v", source_url="x")
        self.assertEqual(status["rule_count"], 1)
        self.assertEqual([row["path"] for row in sigma.search(self.database)["items"]], ["rules/ok.yml"])

    def test_search_inputs_are_bounded(self):
        with self.assertRaises(ValidationError):
            sigma.search(self.database, technique="not-a-technique")
        with self.assertRaises(ValidationError):
            sigma.search(self.database, limit=True)


class CisaValidationTests(Base):
    def test_feed_body_must_be_bytes(self):
        with self.assertRaises(cisa_kev.CisaKevError):
            cisa_kev.parse_feed("{}")

    def test_search_is_validated_before_cache_access(self):
        with self.assertRaises(cisa_kev.CisaKevError):
            cisa_kev.list_cached(self.database, search=None)
        with self.assertRaises(cisa_kev.CisaKevError):
            cisa_kev.list_cached(self.database, search="x" * 300)

    def test_cache_must_be_a_regular_file(self):
        path = cisa_kev.cache_path(self.database)
        path.mkdir()
        with self.assertRaises(cisa_kev.CisaKevError):
            cisa_kev.read_cache(self.database)


class TyposquatValidationTests(Base):
    def test_generate_inputs_are_bounded(self):
        with self.assertRaises(ValidationError):
            typosquat.generate(None)
        with self.assertRaises(ValidationError):
            typosquat.generate("a" * 300 + ".com")

    def test_generated_candidates_are_capped(self):
        with patch.object(typosquat, "MAX_GENERATED", 10):
            plan = typosquat.generate("example.com")
        self.assertEqual(plan["total"], 10)
        self.assertEqual(len(plan["candidates"]), 10)

    def test_bad_names_are_not_sent_to_the_resolver(self):
        calls = []

        def fake(url, **options):
            calls.append(url)
            return {"Status": 3}, None

        with patch.object(typosquat.intel_connectors, "_get_json", fake):
            self.assertEqual(typosquat._exists(None), (False, []))
            self.assertEqual(typosquat._exists("x" * 300), (False, []))
        self.assertEqual(calls, [])

    def test_nameservers_are_capped(self):
        answer = [{"type": 2, "data": f"ns{index}.example."} for index in range(10)]
        fake = lambda url, **options: ({"Status": 0, "Answer": answer}, None)
        with patch.object(typosquat.intel_connectors, "_get_json", fake), patch.object(typosquat, "MAX_SERVERS", 2):
            exists, servers = typosquat._exists("example.com")
        self.assertTrue(exists)
        self.assertEqual(servers, ["ns0.example", "ns1.example"])


if __name__ == "__main__":
    unittest.main()
