"""Testes do lote F01 (CTI, detecção e vulnerabilidades) — fixtures sintéticas, sem rede."""

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import cti_cve_feed, cti_feeds, cti_scoring

NOW = "2026-12-06T12:00:00Z"
OLD = "2026-01-01T00:00:00Z"

ITEMS = [
    {"value": "1.2.3.4", "type": "ip", "source": "feed-a", "confidence": 80,
     "first_seen": "2026-12-05T00:00:00Z", "title": "C2 suspeito"},
    {"value": "evil.example.com", "type": "domain", "source": "feed-a", "confidence": 60,
     "first_seen": "2026-12-01T00:00:00Z"},
    {"value": "1.2.3.4", "type": "ip", "source": "feed-a", "confidence": 80,
     "first_seen": "2026-12-05T00:00:00Z"},
    {"value": "https://bad.example.com/x", "type": "url", "source": "feed-b", "confidence": 40,
     "first_seen": "2026-11-01T00:00:00Z", "description": "phishing bancário"},
]

CVE_RECORD = {
    "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED",
                    "assignerShortName": "Example CNA",
                    "datePublished": "2026-01-10T00:00:00Z",
                    "dateUpdated": "2026-02-01T00:00:00Z"},
    "containers": {"cna": {
        "title": "Falha de exemplo",
        "descriptions": [{"lang": "en", "value": "Example flaw allows RCE."},
                         {"lang": "pt", "value": "Falha de exemplo permite RCE."}],
        "problemTypes": [{"descriptions": [{"cweId": "CWE-79", "lang": "en"}]}],
        "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
                                  "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
        "affected": [{"vendor": "ExampleCorp", "product": "Widget",
                      "versions": [{"version": "1.0", "status": "affected", "lessThan": "2.0"},
                                   {"version": "2.0", "status": "unaffected"}]}],
        "references": [{"url": "https://example.com/advisory", "tags": ["vendor-advisory"]},
                       {"url": "https://example.com/patch", "tags": ["patch"]}]}},
}

MISP_FEED = {
    "name": "exemplo-misp",
    "manifest": [{"uuid": "a1", "sha256": "a" * 64, "date": "2026-12-01"},
                 {"uuid": "a2", "sha256": "b" * 64, "date": "2026-12-02"}],
    "events": [{"id": "1", "uuid": "a1", "info": "Campanha teste", "date": "2026-12-01",
                "threat_level_id": "2", "published": True,
                "Attribute": [{"type": "ip-src", "category": "Network activity",
                               "value": "1.2.3.4", "to_ids": True}],
                "Tag": [{"name": "tlp:green"}]}],
}

RSS = """<?xml version="1.0"?><rss version="2.0"><channel>
<title>Feed Teste</title><link>https://example.com</link>
<item><title>Alerta 1</title><link>https://example.com/1</link>
<description>Primeiro alerta</description><pubDate>Mon, 01 Dec 2026 00:00:00 GMT</pubDate>
<guid>g1</guid></item></channel></rss>"""

STIX_BUNDLE = {
    "type": "bundle", "spec_version": "2.1", "id": "bundle--00000000-0000-0000-0000-000000000000",
    "objects": [
        {"type": "identity", "spec_version": "2.1", "id": "identity--1", "name": "Teste",
         "created": "2026-12-01T00:00:00Z", "modified": "2026-12-01T00:00:00Z"},
        {"type": "indicator", "spec_version": "2.1", "id": "indicator--1",
         "created": "2026-12-01T00:00:00Z", "modified": "2026-12-01T00:00:00Z",
         "pattern": "[ipv4-addr:value = '1.2.3.4']", "pattern_type": "stix",
         "valid_from": "2026-12-01T00:00:00Z"},
    ],
}


class TestCtiFeeds(unittest.TestCase):
    def test_misp_feed_parse(self):
        result = cti_feeds.misp_feed_parse(MISP_FEED)
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["events"][0]["attributes"][0]["value"], "1.2.3.4")
        self.assertEqual(result["attributes_by_type"], {"ip-src": 1})

    def test_misp_feed_parse_invalid(self):
        with self.assertRaises(ValidationError):
            cti_feeds.misp_feed_parse("não json")
        with self.assertRaises(ValidationError):
            cti_feeds.misp_feed_parse({"events": "não lista"})

    def test_misp_feed_manifest_check(self):
        result = cti_feeds.misp_feed_manifest_check(MISP_FEED["manifest"])
        self.assertTrue(result["valid"])
        self.assertEqual(result["valid_count"], 2)
        bad = cti_feeds.misp_feed_manifest_check(
            [{"uuid": "a1", "sha256": "zz"}, {"uuid": "a1", "sha256": "a" * 64}])
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["error_count"], 2)

    def test_feed_register(self):
        result = cti_feeds.feed_register({"name": "Feed X", "url": "https://example.com/feed.json",
                                          "format": "json", "tlp": "TLP:GREEN", "interval_hours": 12})
        self.assertEqual(result["status"], "registered")
        self.assertEqual(result["tlp"], "TLP:GREEN")
        self.assertEqual(len(result["id"]), 16)

    def test_feed_register_invalid(self):
        with self.assertRaises(ValidationError):
            cti_feeds.feed_register({"name": "X", "url": "ftp://example.com"})
        with self.assertRaises(ValidationError):
            cti_feeds.feed_register({"name": "X", "url": "https://example.com", "format": "yaml"})
        with self.assertRaises(ValidationError):
            cti_feeds.feed_register({"name": "X", "url": "https://example.com", "tlp": "TLP:ROSA"})

    def test_feed_manifest_parse(self):
        manifest = {"feed": "x", "version": "1", "generated": NOW,
                    "files": [{"name": "a.json", "sha256": "a" * 64, "size": 10},
                              {"name": "b.json", "sha256": "zz", "size": 5}]}
        result = cti_feeds.feed_manifest_parse(manifest)
        self.assertEqual(result["total_size"], 15)
        self.assertFalse(result["hashes_valid"])
        self.assertEqual(result["invalid_hashes"], ["b.json"])

    def test_feed_format_detect(self):
        self.assertEqual(cti_feeds.feed_format_detect(RSS)["format"], "rss")
        self.assertEqual(cti_feeds.feed_format_detect(json.dumps(STIX_BUNDLE))["format"], "stix")
        self.assertEqual(cti_feeds.feed_format_detect(json.dumps(MISP_FEED))["format"], "misp")
        self.assertEqual(cti_feeds.feed_format_detect('{"items": []}')["format"], "json")
        self.assertEqual(cti_feeds.feed_format_detect("a,b\n1,2\n")["format"], "csv")
        self.assertEqual(cti_feeds.feed_format_detect("texto solto")["format"], "unknown")
        with self.assertRaises(ValidationError):
            cti_feeds.feed_format_detect("   ")

    def test_feed_parse_rss(self):
        result = cti_feeds.feed_parse_rss(RSS)
        self.assertEqual(result["title"], "Feed Teste")
        self.assertEqual(result["item_count"], 1)
        self.assertEqual(result["items"][0]["guid"], "g1")

    def test_feed_parse_rss_atom_and_invalid(self):
        atom = ('<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom</title>'
                '<entry><title>E1</title><link href="https://example.com/e1"/>'
                '<summary>resumo</summary><published>2026-12-01T00:00:00Z</published>'
                '<id>e1</id></entry></feed>')
        result = cti_feeds.feed_parse_rss(atom)
        self.assertEqual(result["format"], "atom")
        self.assertEqual(result["items"][0]["link"], "https://example.com/e1")
        with self.assertRaises(ValidationError):
            cti_feeds.feed_parse_rss("<rss><channel><unclosed>")

    def test_feed_parse_json(self):
        result = cti_feeds.feed_parse_json('{"items": [{"indicator": "1.2.3.4", "kind": "ip"}]}',
                                           mapping={"indicator": "value", "kind": "type"})
        self.assertEqual(result["items"][0], {"value": "1.2.3.4", "type": "ip"})
        result2 = cti_feeds.feed_parse_json([{"value": "x"}], items_key="")
        self.assertEqual(result2["item_count"], 1)
        with self.assertRaises(ValidationError):
            cti_feeds.feed_parse_json({"other": []})

    def test_feed_parse_csv(self):
        result = cti_feeds.feed_parse_csv("indicator,kind\n1.2.3.4,ip\nevil.example.com,domain\n",
                                          mapping={"indicator": "value", "kind": "type"})
        self.assertEqual(result["item_count"], 2)
        self.assertEqual(result["items"][1]["value"], "evil.example.com")
        with self.assertRaises(ValidationError):
            cti_feeds.feed_parse_csv("")

    def test_feed_parse_stix_feed(self):
        result = cti_feeds.feed_parse_stix_feed(STIX_BUNDLE)
        self.assertEqual(result["object_count"], 2)
        self.assertEqual(result["objects_by_type"], {"identity": 1, "indicator": 1})
        with self.assertRaises(ValidationError):
            cti_feeds.feed_parse_stix_feed({"type": "indicator", "objects": []})
        with self.assertRaises(ValidationError):
            cti_feeds.feed_parse_stix_feed({"type": "bundle", "objects": [{"type": "indicator"}]})

    def test_feed_normalize_items(self):
        result = cti_feeds.feed_normalize_items(ITEMS, source="feed-a")
        self.assertEqual(len(result), 4)
        self.assertEqual(result[0]["type"], "ip")
        self.assertEqual(result[3]["type"], "url")
        self.assertEqual(result[0]["tlp"], "TLP:CLEAR")
        # item sem valor é descartado
        self.assertEqual(len(cti_feeds.feed_normalize_items([{"type": "ip"}, {"value": "x"}])), 1)
        with self.assertRaises(ValidationError):
            cti_feeds.feed_normalize_items([{"value": "x", "confidence": 150}])

    def test_feed_deduplicate_items(self):
        result = cti_feeds.feed_deduplicate_items(ITEMS)
        self.assertEqual(result["item_count"], 3)
        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(result["duplicates"][0]["first_index"], 0)

    def test_feed_health_score(self):
        result = cti_feeds.feed_health_score({"last_fetch_age_hours": 0, "items_last_fetch": 50,
                                              "error_rate": 0, "consecutive_errors": 0})
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(result["score"], 100)
        bad = cti_feeds.feed_health_score({"last_fetch_age_hours": 100, "items_last_fetch": 0,
                                           "error_rate": 1, "consecutive_errors": 5})
        self.assertEqual(bad["status"], "unhealthy")
        with self.assertRaises(ValidationError):
            cti_feeds.feed_health_score({"error_rate": 2})

    def test_feed_freshness_check(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
        result = cti_feeds.feed_freshness_check(
            [{"name": "a", "last_item_at": "2026-12-06T10:00:00Z"},
             {"name": "b", "last_item_at": "2026-12-01T00:00:00Z"},
             {"name": "c", "last_item_at": None}], now=now)
        self.assertEqual(result["stale"], ["b", "c"])
        self.assertEqual(result["fresh_count"], 1)

    def test_feed_item_expire(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
        result = cti_feeds.feed_item_expire(
            [{"value": "a", "first_seen": "2026-12-01T00:00:00Z"},
             {"value": "b", "first_seen": "2026-01-01T00:00:00Z"},
             {"value": "c"}], retention_days=30, now=now)
        self.assertEqual(result["expired_count"], 1)
        self.assertEqual(result["no_date_count"], 1)
        with self.assertRaises(ValidationError):
            cti_feeds.feed_item_expire([], retention_days=0)

    def test_feed_diff_snapshot(self):
        old = [{"value": "a", "source": "s"}, {"value": "b", "source": "s"}]
        new = [{"value": "b", "source": "s", "confidence": 90}, {"value": "c", "source": "s"}]
        result = cti_feeds.feed_diff_snapshot(old, new)
        self.assertEqual(result["added_count"], 1)
        self.assertEqual(result["removed_count"], 1)
        self.assertEqual(result["changed_count"], 1)

    def test_feed_tlp_enforce(self):
        result = cti_feeds.feed_tlp_enforce(
            [{"value": "a", "tlp": "TLP:CLEAR"}, {"value": "b", "tlp": "TLP:RED"}],
            "TLP:AMBER")
        self.assertEqual(result["items"][0]["tlp"], "TLP:AMBER")
        self.assertEqual(result["items"][1]["tlp"], "TLP:RED")
        self.assertEqual(result["applied_count"], 1)
        with self.assertRaises(ValidationError):
            cti_feeds.feed_tlp_enforce([], "TLP:ROSA")

    def test_feed_overlap_analyze(self):
        result = cti_feeds.feed_overlap_analyze(
            [{"value": "a"}, {"value": "b"}], [{"value": "b"}, {"value": "c"}])
        self.assertEqual(result["common"], ["b"])
        self.assertAlmostEqual(result["jaccard"], 1 / 3, places=3)

    def test_feed_item_classify(self):
        self.assertEqual(cti_feeds.feed_item_classify({"value": "CVE-2026-12345"})["category"], "cve")
        self.assertEqual(cti_feeds.feed_item_classify({"value": "1.2.3.4"})["category"], "indicator")
        self.assertEqual(cti_feeds.feed_item_classify({"title": "Relatório mensal"})["category"], "report")
        with self.assertRaises(ValidationError):
            cti_feeds.feed_item_classify({})

    def test_feed_to_stix_convert(self):
        result = cti_feeds.feed_to_stix_convert(
            cti_feeds.feed_normalize_items(ITEMS))
        self.assertEqual(result["type"], "bundle")
        self.assertEqual(result["object_count"], 5)  # identity + 4 indicadores
        indicator = result["objects"][1]
        self.assertEqual(indicator["type"], "indicator")
        self.assertIn("1.2.3.4", indicator["pattern"])

    def test_feed_to_misp_convert(self):
        result = cti_feeds.feed_to_misp_convert(
            cti_feeds.feed_normalize_items(ITEMS), event_info="Teste")
        event = result["Event"]
        self.assertEqual(event["attribute_count"], 4)
        self.assertEqual(event["Attribute"][0]["type"], "ip-src")
        with self.assertRaises(ValidationError):
            cti_feeds.feed_to_misp_convert([], distribution=9)

    def test_feed_schedule_plan(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
        plan = cti_feeds.feed_schedule_plan(
            [{"name": "novo", "interval_hours": 24},
             {"name": "vencido", "interval_hours": 24, "last_fetch": "2026-12-01T00:00:00Z",
              "priority": 1},
             {"name": "off", "interval_hours": 24, "enabled": False}], now=now)
        self.assertEqual(plan[0]["name"], "vencido")
        self.assertTrue(plan[0]["due"])
        self.assertEqual(plan[-1]["name"], "off")
        self.assertEqual([entry["order"] for entry in plan], [1, 2, 3])

    def test_feed_error_log(self):
        entry = cti_feeds.feed_error_log("feed-a", "HTTP 500", item={"value": "x"})
        self.assertEqual(entry["feed"], "feed-a")
        self.assertEqual(entry["item"], {"value": "x"})
        self.assertIn("timestamp", entry)
        with self.assertRaises(ValidationError):
            cti_feeds.feed_error_log("feed-a", "  ")

    def test_feed_item_provenance(self):
        item = {"value": "1.2.3.4", "type": "ip"}
        result = cti_feeds.feed_item_provenance(item, feed="feed-a", source_file="a.json",
                                                fetched_at=NOW)
        self.assertEqual(result["feed"], "feed-a")
        self.assertEqual(result["sha256"], cti_feeds.feed_item_provenance(item, feed="feed-a",
                        fetched_at=NOW)["sha256"])
        self.assertEqual(len(result["sha256"]), 64)

    def test_feed_license_check(self):
        self.assertTrue(cti_feeds.feed_license_check({"license": "CC-BY-4.0"})["allowed"])
        self.assertTrue(cti_feeds.feed_license_check({"license": "CC-BY-4.0"})["requires_attribution"])
        self.assertFalse(cti_feeds.feed_license_check({"license": "proprietary"})["allowed"])
        self.assertFalse(cti_feeds.feed_license_check({"license": "unknown"})["allowed"])
        self.assertTrue(cti_feeds.feed_license_check({"license": "proprietary"},
                                                      intended_use="internal")["allowed"])
        with self.assertRaises(ValidationError):
            cti_feeds.feed_license_check({}, intended_use="vender")

    def test_feed_combine_sources(self):
        result = cti_feeds.feed_combine_sources([
            [{"value": "a", "confidence": 10, "source": "s1"}],
            {"source": "s2", "items": [{"value": "a", "confidence": 90, "source": "s1"},
                                       {"value": "b", "confidence": 50, "source": "s2"}]},
        ])
        self.assertEqual(result["item_count"], 2)
        # deduplicação mantém a primeira ocorrência de "a" (confiança 10),
        # então "b" (50) vem primeiro no ranqueamento
        self.assertEqual(result["items"][0]["value"], "b")
        self.assertEqual(result["removed_duplicates"], 1)

    def test_feed_keyword_watch(self):
        result = cti_feeds.feed_keyword_watch(ITEMS, ["phishing", "C2"])
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["matches"][0]["keywords"], ["c2"])
        with self.assertRaises(ValidationError):
            cti_feeds.feed_keyword_watch(ITEMS, [])

    def test_feed_alert_digest(self):
        result = cti_feeds.feed_alert_digest(ITEMS, date="2026-12-06", top_n=2)
        self.assertEqual(result["date"], "2026-12-06")
        self.assertEqual(result["top_count"], 2)
        self.assertEqual(result["top_items"][0]["confidence"], 80)
        self.assertEqual(result["by_type"]["ip"], 2)
        with self.assertRaises(ValidationError):
            cti_feeds.feed_alert_digest(ITEMS, date="ontem")

    def test_feed_quality_report(self):
        result = cti_feeds.feed_quality_report("feed-a", ITEMS, expected_types=["ip", "domain", "hash"])
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["coverage"], 1.0)
        self.assertEqual(result["missing_types"], ["hash"])
        self.assertGreater(result["quality_score"], 0)
        empty = cti_feeds.feed_quality_report("vazio", [])
        self.assertEqual(empty["coverage"], 0.0)

    def test_feed_source_verify(self):
        content = b'{"items": []}'
        digest = hashlib.sha256(content).hexdigest()
        result = cti_feeds.feed_source_verify(content, expected_sha256=digest, expected_size=len(content))
        self.assertTrue(result["verified"])
        self.assertTrue(result["hash_matches"])
        bad = cti_feeds.feed_source_verify(content, expected_sha256="0" * 64)
        self.assertFalse(bad["verified"])
        with self.assertRaises(ValidationError):
            cti_feeds.feed_source_verify(content, expected_sha256="zz")


class TestCtiScoring(unittest.TestCase):
    def test_opencti_opinion_score(self):
        result = cti_scoring.opencti_opinion_score(
            [{"opinion": "agree"}, {"opinion": "agree"}, {"opinion": "disagree"},
             {"opinion": "neutral"}])
        self.assertEqual(result["agreement_ratio"], 0.5)
        self.assertEqual(result["verdict"], "contested")
        unanimous = cti_scoring.opencti_opinion_score([{"opinion": "agree"}] * 3)
        self.assertEqual(unanimous["verdict"], "consensus_agree")
        with self.assertRaises(ValidationError):
            cti_scoring.opencti_opinion_score([])
        with self.assertRaises(ValidationError):
            cti_scoring.opencti_opinion_score([{"opinion": "talvez"}])

    def test_cve_kev_priority_boost(self):
        result = cti_scoring.cve_kev_priority_boost({"cve_id": "CVE-2026-1", "in_kev": True},
                                                    base_score=60)
        self.assertEqual(result["boosted_score"], 100)
        self.assertEqual(result["priority"], "urgent")
        plain = cti_scoring.cve_kev_priority_boost({"cve_id": "CVE-2026-2"}, base_score=50)
        self.assertEqual(plain["boosted_score"], 50)
        via_list = cti_scoring.cve_kev_priority_boost(
            {"cve_id": "CVE-2026-3", "kev_ids": ["CVE-2026-3"]}, base_score=50)
        self.assertTrue(via_list["in_kev"])

    def test_cve_age_score(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, tzinfo=timezone.utc)
        result = cti_scoring.cve_age_score({"cve_id": "CVE-2026-1", "published": "2026-06-01T00:00:00Z"},
                                           now=now)
        self.assertGreater(result["urgency"], 90)
        patched = cti_scoring.cve_age_score({"published": "2026-06-01T00:00:00Z", "patched": True}, now=now)
        self.assertAlmostEqual(patched["urgency"], result["urgency"] / 2)
        rejected = cti_scoring.cve_age_score({"state": "rejected", "published": "2026-06-01T00:00:00Z"})
        self.assertEqual(rejected["urgency"], 0.0)
        with self.assertRaises(ValidationError):
            cti_scoring.cve_age_score({})

    def test_feed_source_trust_score(self):
        result = cti_scoring.feed_source_trust_score(
            {"accuracy": 0.9, "false_positive_rate": 0.1, "uptime": 1.0, "items_total": 100})
        self.assertGreater(result["score"], 80)
        few = cti_scoring.feed_source_trust_score(
            {"accuracy": 1.0, "false_positive_rate": 0, "uptime": 1.0, "items_total": 1})
        self.assertLess(few["score"], 100)  # penalidade por poucas amostras
        with self.assertRaises(ValidationError):
            cti_scoring.feed_source_trust_score({"accuracy": 1.5})

    def test_feed_item_priority(self):
        result = cti_scoring.feed_item_priority({"source_trust": 90, "relevance": 90,
                                                 "first_seen": "2026-12-06T00:00:00Z"})
        self.assertEqual(result["priority"], "P1")
        low = cti_scoring.feed_item_priority({"source_trust": 0, "relevance": 0,
                                              "first_seen": "2020-01-01T00:00:00Z"})
        self.assertEqual(low["priority"], "P4")

    def test_score_indicator_confidence(self):
        result = cti_scoring.score_indicator_confidence(
            {"sources": ["a", "b", "c"], "corroborations": 2, "first_seen": "2026-12-06T00:00:00Z"})
        self.assertGreaterEqual(result["score"], 60)
        old = cti_scoring.score_indicator_confidence(
            {"sources": ["a"], "corroborations": 0, "first_seen": "2020-01-01T00:00:00Z"})
        self.assertLess(old["score"], result["score"])

    def test_score_indicator_severity(self):
        result = cti_scoring.score_indicator_severity(
            {"type": "c2", "context": "production", "impact": 90})
        self.assertEqual(result["level"], "critical")
        mild = cti_scoring.score_indicator_severity({"type": "text", "context": "test", "impact": 10})
        self.assertLess(mild["score"], result["score"])

    def test_score_threat_actor(self):
        result = cti_scoring.score_threat_actor(
            {"name": "APT-X", "activity": 90, "sophistication": 80, "target_relevance": 70})
        self.assertAlmostEqual(result["score"], 0.4 * 90 + 0.35 * 80 + 0.25 * 70)
        with self.assertRaises(ValidationError):
            cti_scoring.score_threat_actor({"activity": 101})

    def test_score_campaign_risk(self):
        result = cti_scoring.score_campaign_risk(
            {"name": "C1", "scope": 80, "techniques": ["T1", "T2"], "target_criticality": 90})
        self.assertGreater(result["score"], 50)
        self.assertEqual(result["factors"]["technique_count"], 2)

    def test_score_vuln_exposure(self):
        result = cti_scoring.score_vuln_exposure(
            {"cve_id": "CVE-2026-1", "exposure": 80, "cvss": 9.8, "asset_criticality": 90,
             "patched": False})
        self.assertGreater(result["score"], 80)
        patched = cti_scoring.score_vuln_exposure(
            {"exposure": 80, "cvss": 9.8, "asset_criticality": 90, "patched": True})
        self.assertLess(patched["score"], result["score"])

    def test_score_asset_criticality(self):
        result = cti_scoring.score_asset_criticality(
            {"name": "db-prod", "business_function": 100, "data_sensitivity": 100,
             "internet_exposed": True})
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["tier"], "Tier 1")
        low = cti_scoring.score_asset_criticality(
            {"business_function": 10, "data_sensitivity": 10, "internet_exposed": False})
        self.assertEqual(low["tier"], "Tier 4")

    def test_score_detection_priority(self):
        result = cti_scoring.score_detection_priority(
            {"technique": "T1059", "coverage_gap": 100, "technique_risk": 90,
             "observed_frequency": 80})
        self.assertAlmostEqual(result["score"], 0.5 * 100 + 0.3 * 90 + 0.2 * 80)

    def test_score_rule_effectiveness(self):
        result = cti_scoring.score_rule_effectiveness(
            {"name": "R1", "precision": 0.9, "coverage": 0.8, "false_positive_rate": 0.05})
        self.assertAlmostEqual(result["score"], 100 * (0.5 * 0.9 + 0.3 * 0.8) - 20 * 0.05)
        bad = cti_scoring.score_rule_effectiveness(
            {"precision": 0.1, "coverage": 0.1, "false_positive_rate": 1.0})
        self.assertLess(bad["score"], result["score"])

    def test_score_feed_reliability(self):
        result = cti_scoring.score_feed_reliability(
            {"name": "f", "historical_accuracy": 1.0, "valid_rate": 1.0, "volume_stability": 1.0})
        self.assertEqual(result["score"], 100)
        with self.assertRaises(ValidationError):
            cti_scoring.score_feed_reliability({"historical_accuracy": 2})

    def test_score_ioc_freshness(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, tzinfo=timezone.utc)
        fresh = cti_scoring.score_ioc_freshness({"value": "1.2.3.4", "last_seen": "2026-12-06T00:00:00Z"},
                                                now=now)
        self.assertEqual(fresh["status"], "fresh")
        stale = cti_scoring.score_ioc_freshness({"value": "1.2.3.4", "last_seen": "2026-01-01T00:00:00Z"},
                                                now=now)
        self.assertEqual(stale["status"], "stale")
        with self.assertRaises(ValidationError):
            cti_scoring.score_ioc_freshness({"value": "x"})

    def test_priority_queue_build(self):
        queue = cti_scoring.priority_queue_build(
            [{"score": 50, "age_days": 5, "id": "a"},
             {"score": 90, "age_days": 1, "id": "b"},
             {"score": 90, "age_days": 40, "id": "c"}])
        self.assertEqual(queue[0]["item"]["id"], "c")  # desempate por idade
        self.assertEqual(queue[0]["rank"], 1)
        self.assertIn("aguardando", queue[0]["justification"])

    def test_priority_sla_track(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
        tracked = cti_scoring.priority_sla_track(
            [{"priority": "P1", "created_at": "2026-12-06T00:00:00Z"},
             {"priority": "P1", "created_at": "2026-12-05T00:00:00Z"},
             {"priority": "P4", "created_at": "2026-12-06T00:00:00Z"}], now=now)
        self.assertEqual(tracked[0]["status"], "breached")
        self.assertEqual(tracked[1]["status"], "breached")
        self.assertEqual(tracked[2]["status"], "on_track")
        with self.assertRaises(ValidationError):
            cti_scoring.priority_sla_track([{"priority": "P9", "created_at": NOW}])
        with self.assertRaises(ValidationError):
            cti_scoring.priority_sla_track([{"priority": "P1"}])

    def test_priority_escalate(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 6, 12, tzinfo=timezone.utc)
        result = cti_scoring.priority_escalate(
            [{"priority": "P3", "created_at": "2026-12-01T00:00:00Z"},
             {"priority": "P2", "created_at": "2026-12-06T00:00:00Z", "new_risk_signal": True},
             {"priority": "P4", "created_at": "2026-12-06T00:00:00Z"}], now=now)
        self.assertEqual(result["escalated_count"], 2)
        by_from = {entry["from_priority"]: entry["to_priority"] for entry in result["escalated"]}
        self.assertEqual(by_from["P3"], "P2")
        self.assertEqual(by_from["P2"], "P1")

    def test_score_weighted_combine(self):
        result = cti_scoring.score_weighted_combine({"a": 100, "b": 0}, {"a": 3, "b": 1})
        self.assertEqual(result["combined"], 75.0)
        self.assertAlmostEqual(result["weights"]["a"], 0.75)
        equal = cti_scoring.score_weighted_combine({"a": 100, "b": 0})
        self.assertEqual(equal["combined"], 50.0)
        with self.assertRaises(ValidationError):
            cti_scoring.score_weighted_combine({})
        with self.assertRaises(ValidationError):
            cti_scoring.score_weighted_combine({"a": 50}, {"a": 0})

    def test_score_explain(self):
        result = cti_scoring.score_explain(
            {"score": 80, "factors": {"fontes": 90, "frescor": {"value": 70, "weight": 0.5}}})
        self.assertIn("80.0/100", result["explanation"])
        self.assertEqual(result["top_factor"], "fontes")
        empty = cti_scoring.score_explain({"score": 10, "factors": {}})
        self.assertIn("Sem fatores", empty["explanation"])

    def test_score_history_track(self):
        result = cti_scoring.score_history_track(
            [{"score": 40, "at": "2026-01-01"}, {"score": 60, "at": "2026-02-01"}], new_score=80)
        self.assertEqual(result["trend"], "rising")
        self.assertEqual(result["delta"], 40)
        self.assertEqual(result["count"], 3)
        single = cti_scoring.score_history_track([50])
        self.assertEqual(single["trend"], "insufficient_data")

    def test_score_threshold_tune(self):
        scores = list(range(0, 101, 10))  # 0..100, 11 valores
        result = cti_scoring.score_threshold_tune(scores, target_action_rate=0.2)
        self.assertGreater(result["action_threshold"], result["review_threshold"])
        self.assertEqual(result["median"], 50)
        with self.assertRaises(ValidationError):
            cti_scoring.score_threshold_tune([])

    def test_score_model_compare(self):
        result = cti_scoring.score_model_compare(
            [90, 70, 50, 30, 10], [10, 30, 50, 70, 90],
            ground_truth=[1, 1, 0, 0, 0])
        self.assertEqual(result["spearman"], -1.0)
        self.assertEqual(result["accuracy_a"], 80.0)  # 50 no limiar conta como positivo
        self.assertEqual(result["better"], "a")
        with self.assertRaises(ValidationError):
            cti_scoring.score_model_compare([1, 2], [1])

    def test_score_calibration_check(self):
        result = cti_scoring.score_calibration_check(
            [0.9, 0.8, 0.1, 0.2], [1, 1, 0, 0])
        self.assertLess(result["ece"], 0.2)
        self.assertTrue(result["calibrated"])
        biased = cti_scoring.score_calibration_check([0.9, 0.9, 0.9], [0, 0, 0])
        self.assertFalse(biased["calibrated"])
        with self.assertRaises(ValidationError):
            cti_scoring.score_calibration_check([0.5], [1, 0])

    def test_score_outlier_detect(self):
        result = cti_scoring.score_outlier_detect([50, 52, 48, 51, 49, 100], threshold=2.0)
        self.assertEqual(result["outlier_count"], 1)
        self.assertEqual(result["outliers"][0]["score"], 100)
        flat = cti_scoring.score_outlier_detect([50, 50, 50, 50])
        self.assertEqual(flat["outlier_count"], 0)
        with self.assertRaises(ValidationError):
            cti_scoring.score_outlier_detect([1, 2])

    def test_score_bayesian_update(self):
        result = cti_scoring.score_bayesian_update(
            0.1, {"likelihood_true": 0.9, "likelihood_false": 0.1})
        self.assertAlmostEqual(result["posterior"], 0.5)
        self.assertEqual(result["direction"], "increased")
        with self.assertRaises(ValidationError):
            cti_scoring.score_bayesian_update(0.5, {"likelihood_true": 0, "likelihood_false": 0})

    def test_score_consensus_combine(self):
        result = cti_scoring.score_consensus_combine(
            {"fonte_a": 80, "fonte_b": 60}, {"fonte_a": 0.9, "fonte_b": 0.3})
        self.assertAlmostEqual(result["consensus"], (80 * 0.9 + 60 * 0.3) / 1.2)
        self.assertEqual(result["spread"], 20)
        self.assertEqual(result["agreement"], 0.8)
        with self.assertRaises(ValidationError):
            cti_scoring.score_consensus_combine({})
        with self.assertRaises(ValidationError):
            cti_scoring.score_consensus_combine({"a": 50}, {"a": 0})


class TestCtiCveFeed(unittest.TestCase):
    def test_cve_json_parse(self):
        result = cti_cve_feed.cve_json_parse(CVE_RECORD)
        self.assertEqual(result["cve_id"], "CVE-2026-12345")
        self.assertEqual(result["cvss"]["base_score"], 9.8)
        self.assertEqual(result["cwes"], ["CWE-79"])
        self.assertEqual(result["affected"][0]["product"], "Widget")
        self.assertEqual(result["reference_count"], 2)
        self.assertEqual(result["description"], "Example flaw allows RCE.")

    def test_cve_json_parse_json_text_and_invalid(self):
        result = cti_cve_feed.cve_json_parse(json.dumps(CVE_RECORD))
        self.assertEqual(result["cve_id"], "CVE-2026-12345")
        with self.assertRaises(ValidationError):
            cti_cve_feed.cve_json_parse({"cveMetadata": {"cveId": "CVE-2026-1"}})
        with self.assertRaises(ValidationError):
            cti_cve_feed.cve_json_parse({"cveMetadata": {}})

    def test_cve_feed_ingest(self):
        result = cti_cve_feed.cve_feed_ingest(
            [CVE_RECORD, {"cveMetadata": {"cveId": "CVE-2026-99999", "state": "PUBLISHED"},
                          "containers": {"cna": {}}},
             {"cveMetadata": {"cveId": "ruim"}, "containers": {}}],
            existing=["CVE-2026-99999"])
        self.assertEqual(result["ingested_count"], 1)
        self.assertEqual(result["skipped"], ["CVE-2026-99999"])
        self.assertEqual(result["error_count"], 1)
        nvd = cti_cve_feed.cve_feed_ingest({"vulnerabilities": [{"cve": {
            "id": "CVE-2026-55555", "vulnStatus": "Analyzed",
            "published": "2026-01-01T00:00:00Z", "lastModified": "2026-01-02T00:00:00Z",
            "descriptions": [{"lang": "en", "value": "NVD flaw"}],
            "references": [{"url": "https://example.com", "tags": ["vendor-advisory"]}]}}]})
        self.assertEqual(nvd["ingested_count"], 1)
        self.assertEqual(nvd["ingested"][0]["cve_id"], "CVE-2026-55555")

    def test_cve_feed_diff(self):
        old = [cti_cve_feed.cve_json_parse(CVE_RECORD)]
        changed = json.loads(json.dumps(CVE_RECORD))
        changed["containers"]["cna"]["title"] = "Outro título"
        new = [cti_cve_feed.cve_json_parse(changed),
               cti_cve_feed.cve_json_parse({"cveMetadata": {"cveId": "CVE-2026-77777"},
                                            "containers": {"cna": {}}})]
        result = cti_cve_feed.cve_feed_diff(old, new)
        self.assertEqual(result["added_count"], 1)
        self.assertEqual(result["changed_count"], 1)
        self.assertEqual(result["removed_count"], 0)

    def test_epss_score_lookup(self):
        data = {"CVE-2026-12345": {"epss": 0.42, "percentile": 0.97}}
        result = cti_cve_feed.epss_score_lookup(data, "cve-2026-12345")
        self.assertTrue(result["found"])
        self.assertEqual(result["epss"], 0.42)
        missing = cti_cve_feed.epss_score_lookup(data, "CVE-2026-00000")
        self.assertFalse(missing["found"])
        list_result = cti_cve_feed.epss_score_lookup(
            [{"cve": "CVE-2026-12345", "epss": 0.1, "percentile": 0.5}], "CVE-2026-12345")
        self.assertEqual(list_result["epss"], 0.1)
        with self.assertRaises(ValidationError):
            cti_cve_feed.epss_score_lookup(data, "CVE-1")

    def test_epss_trend_analyze(self):
        snapshots = [
            {"date": "2026-01-01", "epss": {"CVE-2026-12345": {"epss": 0.1, "percentile": 0.5}}},
            {"date": "2026-02-01", "epss": {"CVE-2026-12345": {"epss": 0.4, "percentile": 0.9}}},
        ]
        result = cti_cve_feed.epss_trend_analyze(snapshots, "CVE-2026-12345")
        self.assertEqual(result["trend"], "rising")
        self.assertEqual(result["delta"], 0.3)
        single = cti_cve_feed.epss_trend_analyze(snapshots[:1], "CVE-2026-12345")
        self.assertEqual(single["trend"], "insufficient_data")

    def test_cwe_weakness_map(self):
        catalog = {"CWE-79": {"name": "XSS", "description": "Cross-site scripting"}}
        result = cti_cve_feed.cwe_weakness_map(CVE_RECORD, cwe_catalog=catalog)
        self.assertEqual(result["weaknesses"][0]["name"], "XSS")
        self.assertTrue(result["weaknesses"][0]["known"])
        no_catalog = cti_cve_feed.cwe_weakness_map(CVE_RECORD)
        self.assertFalse(no_catalog["weaknesses"][0]["known"])

    def test_cwe_category_tree(self):
        result = cti_cve_feed.cwe_category_tree([
            {"id": "CWE-707", "name": "Neutralização imprópria",
             "children": [{"id": "CWE-79", "name": "XSS", "children": []}, "CWE-89"]},
        ])
        self.assertEqual(result["total_nodes"], 3)
        self.assertEqual(result["tree"][0]["child_count"], 2)
        with self.assertRaises(ValidationError):
            cti_cve_feed.cwe_category_tree([{"id": "CWE-X"}])

    def test_cve_affected_versions(self):
        result = cti_cve_feed.cve_affected_versions(CVE_RECORD)
        self.assertEqual(result["product_count"], 1)
        self.assertEqual(result["products"][0]["affected_count"], 1)
        self.assertEqual(result["products"][0]["versions"][0]["lessThan"], "2.0")

    def test_cve_exploit_available_check(self):
        result = cti_cve_feed.cve_exploit_available_check(
            "CVE-2026-12345", exploit_index={"CVE-2026-12345": {"sources": ["exploit-db"]}})
        self.assertTrue(result["available"])
        self.assertEqual(result["sources"], ["exploit-db"])
        none = cti_cve_feed.cve_exploit_available_check("CVE-2026-12345")
        self.assertFalse(none["checked"])
        absent = cti_cve_feed.cve_exploit_available_check("CVE-2026-12345", exploit_index={})
        self.assertFalse(absent["available"])

    def test_cve_reference_classify(self):
        refs = [{"url": "https://example.com/advisory", "tags": ["vendor-advisory"]},
                {"url": "https://example.com/poc.py", "tags": ["exploit"]},
                {"url": "https://example.com/news"}]
        result = cti_cve_feed.cve_reference_classify(refs)
        self.assertEqual(result["by_type"], {"advisory": 1, "article": 1, "exploit": 1})
        with self.assertRaises(ValidationError):
            cti_cve_feed.cve_reference_classify([{"name": "sem url"}])

    def test_cve_description_language(self):
        result = cti_cve_feed.cve_description_language(CVE_RECORD, preferred="pt")
        self.assertEqual(result["lang"], "pt")
        self.assertFalse(result["fallback"])
        fallback = cti_cve_feed.cve_description_language(CVE_RECORD, preferred="fr")
        self.assertTrue(fallback["fallback"])
        self.assertEqual(fallback["lang"], "en")
        with self.assertRaises(ValidationError):
            cti_cve_feed.cve_description_language({"cve_id": "CVE-2026-1", "descriptions": []})

    def test_cve_state_track(self):
        result = cti_cve_feed.cve_state_track([
            {"state": "reserved", "at": "2026-01-01"},
            {"state": "published", "at": "2026-01-10"},
            {"state": "rejected", "at": "2026-02-01"},
        ])
        self.assertEqual(result["current_state"], "rejected")
        self.assertEqual(result["transition_count"], 2)
        self.assertTrue(result["ever_rejected"])
        with self.assertRaises(ValidationError):
            cti_cve_feed.cve_state_track([{"state": "desconhecido"}])
        with self.assertRaises(ValidationError):
            cti_cve_feed.cve_state_track([])

    def test_cve_assigner_trust(self):
        history = [{"assigner": "Example CNA", "accurate": True},
                   {"assigner": "Example CNA", "accurate": True},
                   {"assigner": "Example CNA", "accurate": False},
                   {"assigner": "Outro", "accurate": False}]
        result = cti_cve_feed.cve_assigner_trust("Example CNA", history=history)
        self.assertEqual(result["based_on"], 3)
        self.assertAlmostEqual(result["accuracy"], 2 / 3, places=3)
        neutral = cti_cve_feed.cve_assigner_trust("Ninguém")
        self.assertEqual(neutral["trust"], 50.0)

    def test_cve_vendor_product_index(self):
        other = json.loads(json.dumps(CVE_RECORD))
        other["cveMetadata"]["cveId"] = "CVE-2026-54321"
        result = cti_cve_feed.cve_vendor_product_index([CVE_RECORD, other])
        self.assertEqual(result["index"]["ExampleCorp"]["Widget"],
                         ["CVE-2026-12345", "CVE-2026-54321"])
        self.assertEqual(result["total_cves"], 2)
        self.assertEqual(result["counts_by_vendor"], {"ExampleCorp": 2})


if __name__ == "__main__":
    unittest.main()
