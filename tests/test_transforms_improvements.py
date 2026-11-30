"""Entity normalization, deduplication, provenance and limits in transforms.

The suite also pins the log shape used by the existing API and foundation
tests, so the improvements stay compatible with current callers. No records
about people are created or used.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import intel, transforms
from garbage_intel.db import initialize
from garbage_intel.entities import create_entity, get_entity
from garbage_intel.errors import ValidationError
from garbage_intel.intel import ARTIFACT_TYPES, Connector, Finding, register_connector, unregister_connector
from garbage_intel.store import create_investigation
from garbage_intel.transforms import (
    entity_artifact,
    entity_history,
    entity_key,
    imported_artifact,
    list_transforms,
    normalize_entity_value,
    origin_of,
    run_transforms,
    transforms_for_artifact,
)


def finding(result_type, value, *, source_url="https://source.example/findings", data=None):
    return Finding(result_type, value, data if data is not None else {"note": "internal note"}, source_url)


class NormalizationTests(unittest.TestCase):
    def test_importer_shapes(self):
        self.assertEqual(
            imported_artifact({"type": "domain", "value": " EXAMPLE.COM. "}),
            {"type": "domain", "value": "example.com"},
        )
        self.assertEqual(
            imported_artifact({"entity_type": "organization", "name": "Hosting  Alpha"}),
            {"type": "organization", "value": "Hosting Alpha"},
        )
        self.assertEqual(
            imported_artifact({"result_type": "dns-a", "value": "192.0.2.10"}),
            {"type": "ipv4", "value": "192.0.2.10"},
        )
        self.assertEqual(
            imported_artifact({"entity_type": "other", "identifier": "AS64500"}),
            {"type": "asn", "value": "AS64500"},
        )

    def test_personal_and_unsupported_records_are_refused(self):
        for record in (
            {"type": "person", "value": "Fulano"},
            {"entity_type": "username", "identifier": "fulano"},
            {"type": "profile", "value": "https://example.org/fulano"},
            {"type": "domain", "value": "not an artifact"},
            {"type": "domain", "value": 42},
            "not an object",
        ):
            with self.subTest(record=record), self.assertRaises(ValidationError):
                imported_artifact(record)

    def test_values_and_keys_are_stable(self):
        self.assertEqual(normalize_entity_value("domain", " EXAMPLE.COM. "), "example.com")
        self.assertEqual(normalize_entity_value("organization", "  ACME   Telecom "), "ACME Telecom")
        self.assertEqual(entity_key("domain", "EXAMPLE.COM."), entity_key("domain", "example.com"))
        self.assertNotEqual(entity_key("domain", "example.com"), entity_key("ipv4", "example.com"))
        self.assertEqual(
            entity_artifact({"entity_type": "domain", "identifier": "EXAMPLE.ORG."}),
            {"type": "domain", "value": "example.org"},
        )
        with self.assertRaises(ValidationError):
            normalize_entity_value("person", "Fulano")

    def test_origins(self):
        self.assertEqual(origin_of("misp"), "cti")
        self.assertEqual(origin_of("opencti"), "cti")
        self.assertEqual(origin_of("local-workspace"), "forensic")
        self.assertEqual(origin_of("plugin-idn-inspect"), "forensic")
        self.assertEqual(origin_of("test-dns"), "osint")


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = str(Path(self.directory.name) / "transforms.sqlite3")
        initialize(self.database)
        intel.RATE_LIMITER.reset()
        self.seed = create_entity(self.database, entity_type="domain", identifier="seed.example", name="seed.example")
        self.case = create_investigation(self.database, "Infra")["id"]

    def register(self, connector_id, findings, outputs):
        connector = Connector(
            connector_id, connector_id, "test", tuple(ARTIFACT_TYPES),
            lambda context: list(findings),
        )
        register_connector(connector)
        self.addCleanup(unregister_connector, connector_id)
        patcher = patch.dict(transforms.TRANSFORM_OUTPUTS, {connector_id: outputs})
        patcher.start()
        self.addCleanup(patcher.stop)
        return connector

    def execute(self, ids, parameters=None):
        return run_transforms(
            self.database,
            entity_id=self.seed["id"],
            transform_ids=ids,
            investigation_id=self.case,
            parameters=parameters,
        )


class DeduplicationTests(Base):
    def test_repeated_and_cross_connector_artifacts_are_linked_once(self):
        self.register("test-a", [
            finding("dns-cname", "EXAMPLE.ORG."),
            finding("dns-cname", "example.org"),
            finding("dns-cname", "www.example.org"),
        ], ("dns-cname",))
        self.register("test-b", [finding("dns-cname", "example.org")], ("dns-cname",))

        result = self.execute(["test-a", "test-b"])
        first, second = result["items"]
        self.assertEqual(first["created_count"], 2)
        self.assertEqual(first["relationship_count"], 2)
        self.assertEqual([event["event"] for event in first["log"]], [
            "input", "source", "deduplicated", "promoted",
        ])
        self.assertEqual(first["log"][2], {"event": "deduplicated", "kept": 2, "duplicates": 1})
        self.assertEqual(second["created_count"], 0)
        self.assertEqual(second["relationship_count"], 0)
        self.assertEqual(second["log"][2]["duplicates"], 1)
        self.assertEqual(result["created_count"], 2)

        provenance = first["provenance"]
        self.assertEqual(len(provenance), 3)
        self.assertEqual(
            [item["outcome"] for item in provenance],
            ["created", "created", "duplicate"],
        )
        duplicate = provenance[-1]
        self.assertEqual(duplicate["connector_id"], "test-a")
        self.assertEqual(duplicate["result_type"], "dns-cname")
        self.assertEqual(duplicate["value"], "example.org")
        self.assertEqual(duplicate["origin"], "osint")
        self.assertEqual(duplicate["source"], "https://source.example/findings")
        self.assertEqual(len(duplicate["content_hash"]), 16)
        self.assertEqual(duplicate["entity_id"], provenance[0]["entity_id"])
        self.assertNotIn("note", duplicate)
        self.assertNotIn("data", duplicate)
        # The cross-connector duplicate points at the entity kept by the first.
        self.assertEqual(second["provenance"][0]["outcome"], "duplicate")
        self.assertEqual(second["provenance"][0]["entity_id"], provenance[0]["entity_id"])

    def test_skipped_findings_do_not_consume_the_entity_budget(self):
        self.register("test-invalid", [finding("dns-cname", "bad_name.example")], ("dns-cname",))
        self.register("test-valid", [finding("dns-a", "192.0.2.10")], ("dns-a",))

        result = self.execute(["test-invalid", "test-valid"], {"max_new_entities": 1})
        first, second = result["items"]
        self.assertEqual(first["created_count"], 0)
        self.assertEqual(first["log"][-1]["skipped"], 1)
        self.assertEqual(first["provenance"][0]["outcome"], "skipped")
        self.assertEqual(second["created_count"], 1)
        self.assertEqual(second["provenance"][0]["outcome"], "created")


class ProvenanceTests(Base):
    def test_cti_and_forensic_origins_and_safe_references(self):
        with patch.object(transforms, "CTI_TRANSFORMS", frozenset({"test-cti"})), \
                patch.object(transforms, "FORENSIC_TRANSFORMS", frozenset({"test-forensic"})):
            self.register("test-cti", [
                finding("dns-cname", "cti.example", source_url="javascript:alert(1)",
                        data={"tags": ["Analyst: Fulano"], "person": "Fulano"}),
            ], ("dns-cname",))
            self.register("test-forensic", [finding("dns-cname", "forensic.example")], ("dns-cname",))
            result = self.execute(["test-cti", "test-forensic"])

        items = {item["transform_id"]: item for item in result["items"]}
        cti = items["test-cti"]["provenance"][0]
        self.assertEqual(cti["origin"], "cti")
        self.assertTrue(cti["source"].startswith(f"note://garbage/intel-run/{result['intel_run_id']}"))
        self.assertNotIn("Fulano", str(cti))
        self.assertEqual(items["test-forensic"]["provenance"][0]["origin"], "forensic")

    def test_personal_artifact_values_are_not_recorded(self):
        self.register("test-a", [finding("dns-cname", "user:fulano")], ("dns-cname",))
        result = self.execute(["test-a"])
        provenance = result["items"][0]["provenance"][0]
        self.assertEqual(provenance["value"], "[personal artifact omitted]")
        self.assertEqual(provenance["outcome"], "skipped")

    def test_provenance_is_persisted_in_the_history(self):
        self.register("test-a", [finding("dns-cname", "www.example.org")], ("dns-cname",))
        self.execute(["test-a"])
        history = entity_history(self.database, self.seed["id"])
        self.assertEqual(history["total"], 1)
        log = history["items"][0]["log"]
        self.assertEqual([event["event"] for event in log], ["input", "source", "promoted"])
        self.assertEqual(log[-1]["provenance"][0]["value"], "www.example.org")
        # A non-numeric limit falls back to the default instead of raising.
        self.assertEqual(entity_history(self.database, self.seed["id"], limit="many")["total"], 1)


class LimitsTests(Base):
    def test_candidate_cap_is_logged(self):
        with patch.object(transforms, "MAX_CANDIDATES", 2):
            self.register("test-a", [
                finding("dns-a", f"192.0.2.{index}") for index in range(1, 6)
            ], ("dns-a",))
            result = self.execute(["test-a"])
        item = result["items"][0]
        self.assertEqual([event["event"] for event in item["log"]], [
            "input", "source", "candidate-limit", "promoted",
        ])
        self.assertEqual(item["log"][2], {"event": "candidate-limit", "kept": 2, "found": 5})
        self.assertEqual(item["created_count"], 2)
        self.assertEqual(item["provenance_count"], 2)

    def test_provenance_cap_keeps_the_truncation_marker(self):
        with patch.object(transforms, "MAX_PROVENANCE", 2):
            self.register("test-a", [
                finding("dns-a", f"192.0.2.{index}") for index in range(1, 6)
            ], ("dns-a",))
            result = self.execute(["test-a"])
        item = result["items"][0]
        self.assertEqual(len(item["provenance"]), 2)
        self.assertEqual(item["provenance_count"], 5)
        self.assertTrue(item["log"][-1]["provenance_truncated"])
        self.assertEqual(len(item["log"][-1]["provenance"]), 2)


class CompatibilityTests(Base):
    def test_original_log_contract_is_unchanged(self):
        self.register("test-dns", [
            finding("dns-a", "192.0.2.10"),
            finding("dns-a", "192.0.2.11"),
            finding("dns-ns", "ns1.example.net."),
            finding("dns-txt", "v=spf1 -all"),
            finding("dns-cname", "bad_name.example"),
        ], ("dns-a", "dns-ns", "dns-cname"))
        result = self.execute(["test-dns"])
        item = result["items"][0]
        self.assertEqual(item["status"], "ok")
        self.assertEqual(item["result_count"], 5)
        self.assertEqual(item["created_count"], 3)
        self.assertEqual(item["relationship_count"], 3)
        self.assertEqual([event["event"] for event in item["log"]], ["input", "source", "promoted"])
        self.assertEqual(item["log"][-1]["skipped"], 1)
        detail = get_entity(self.database, self.seed["id"])
        kinds = sorted((edge["other_type"], edge["relationship_type"]) for edge in detail["relationships"])
        self.assertEqual(kinds, [("domain", "uses"), ("ipv4", "hosted-on"), ("ipv4", "hosted-on")])

        again = self.execute(["test-dns"])
        self.assertEqual(again["items"][0]["created_count"], 0)
        self.assertEqual(again["items"][0]["relationship_count"], 0)
        self.assertEqual(again["items"][0]["log"][-1]["reused"], 3)
        self.assertEqual(
            sum(item["outcome"] == "reused" for item in again["items"][0]["provenance"]),
            3,
        )

        limited = self.execute(["test-dns"], {"max_new_entities": 1})
        self.assertEqual(limited["items"][0]["log"][2], {"event": "limit", "kept": 1, "found": 4})
        quiet = self.execute(["test-dns"], {"promote": False})
        self.assertEqual(quiet["items"][0]["log"][-1], {"event": "not-promoted", "count": 4})
        self.assertEqual(quiet["items"][0]["parameters"], {
            "max_new_entities": 25, "promote": False, "use_cache": True,
        })

    def test_listing_still_matches_the_entity(self):
        self.register("test-dns", [], ("dns-a",))
        listing = list_transforms(self.database, entity_id=self.seed["id"])
        self.assertEqual(listing["artifact"], {"type": "domain", "value": "seed.example"})
        ids = {item["transform_id"]: item for item in listing["items"]}
        self.assertEqual(ids["test-dns"]["kind"], "pivot")
        self.assertEqual(
            ids["test-dns"]["outputs"][0],
            {"result_type": "dns-a", "entity_type": "ipv4", "relationship_type": "hosted-on"},
        )
        self.assertEqual(ids["local-structure"]["kind"], "enrichment")


class ImporterIntegrationTests(Base):
    def test_transforms_for_artifact(self):
        listing = transforms_for_artifact(self.database, {"type": "domain", "value": " EXAMPLE.ORG. "})
        self.assertEqual(listing["artifact"], {"type": "domain", "value": "example.org"})
        ids = {item["transform_id"] for item in listing["items"]}
        self.assertIn("local-structure", ids)
        self.assertIn("misp", ids)
        self.assertEqual(len(listing["parameters"]), 3)

    def test_transforms_for_personal_or_unsupported_record(self):
        with self.assertRaises(ValidationError):
            transforms_for_artifact(self.database, {"type": "person", "value": "Fulano"})
        with self.assertRaises(ValidationError):
            transforms_for_artifact(self.database, {"type": "domain", "value": "not an artifact"})


if __name__ == "__main__":
    unittest.main()
