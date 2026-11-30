"""W3-09C (catálogo G-0435 a G-0450): auditoria offline de exportações cloud.

Todos os dados são sintéticos: arquivos escritos pelo próprio teste em
TemporaryDirectory, nenhuma credencial, SDK, rede ou conta real.
"""

import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import cloud_posture as cp
from garbage_intel.errors import ValidationError


def write_json(path, payload, compressed=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload).encode("utf-8")
    path.write_bytes(gzip.compress(raw) if compressed else raw)
    return path


class LocalInputTests(unittest.TestCase):
    """Carregamento seguro de exportações locais (comum a vários IDs)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_json_gzip_and_in_memory_inputs(self):
        payload = {"events": [{"eventName": "CreateBucket", "time": "2026-11-27T10:00:00Z"}]}
        plain = write_json(self.root / "events.json", payload)
        packed = write_json(self.root / "events.json.gz", payload, compressed=True)
        self.assertEqual(cp.load_oci_audit(plain), payload["events"])
        self.assertEqual(cp.load_oci_audit(packed), payload["events"])
        self.assertEqual(cp.load_oci_audit(payload), payload["events"])

    def test_remote_symlink_missing_and_corrupt_files_rejected(self):
        for value in ("https://example.invalid/e.json", "s3://bucket/e.json", "//host/share/e.json"):
            with self.assertRaises(ValidationError):
                cp.load_oci_audit(value)
        with self.assertRaises(ValidationError):
            cp.load_oci_audit(self.root / "missing.json")
        link = self.root / "link.json"
        target = write_json(self.root / "target.json", [])
        link.symlink_to(target)
        with self.assertRaises(ValidationError):
            cp.load_oci_audit(link)
        broken = self.root / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValidationError):
            cp.load_oci_audit(broken)
        bad_gzip = self.root / "bad.json.gz"
        bad_gzip.write_bytes(b"\x1f\x8bnot-gzip")
        with self.assertRaises(ValidationError):
            cp.load_oci_audit(bad_gzip)


class G435GcpAuditLogTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "projectId": "demo-project",
            "auditConfigs": [
                {"service": "allServices",
                 "auditLogConfigs": [{"logType": "ADMIN_READ"}]},
                {"service": "storage.googleapis.com",
                 "auditLogConfigs": [{"logType": "DATA_READ"},
                                     {"logType": "CUSTOM_TYPE", "exemptions": ["user:demo@example.invalid"]}]},
            ],
        }

    def test_all_services_log_types_are_inherited_not_marked_explicit(self):
        result = cp.gcp_audit_log_coverage(self.policy, expected_services=["iam.googleapis.com"])
        project = result["projects"][0]
        by_service = {item["service"]: item for item in project["services"]}
        self.assertEqual(project["project"], "demo-project")
        self.assertEqual(by_service["storage.googleapis.com"]["effective_log_types"],
                         ["ADMIN_READ", "DATA_READ"])
        self.assertEqual(by_service["storage.googleapis.com"]["inherited_log_types"], ["ADMIN_READ"])
        self.assertTrue(by_service["storage.googleapis.com"]["enabled"])
        self.assertTrue(by_service["iam.googleapis.com"]["missing_explicit_config"])
        self.assertEqual(by_service["iam.googleapis.com"]["effective_log_types"], ["ADMIN_READ"])
        self.assertEqual(result["counts"]["enabled"], 3)

    def test_project_without_audit_configs_and_bad_entries_are_reported(self):
        result = cp.gcp_audit_log_coverage([
            {"projectId": "empty"},
            {"projectId": "bad", "auditConfigs": ["nope", {"service": "iam", "auditLogConfigs": [
                {"logType": "DATA_WRITE"}, {"logType": "MYSTERY"}, 42]}]},
        ])
        self.assertEqual(result["counts"]["projects"], 2)
        self.assertTrue(any("no auditConfigs" in p for p in result["problems"]))
        self.assertTrue(any("not an object" in p for p in result["problems"]))
        self.assertTrue(any("unrecognised logType" in p for p in result["problems"]))
        self.assertEqual(result["projects"][0]["counts"]["services"], 0)

    def test_invalid_project_export_raises(self):
        with self.assertRaises(ValidationError):
            cp.gcp_audit_log_coverage(42)


class G436OciAuditTests(unittest.TestCase):
    def test_group_by_compartment_id_and_name(self):
        events = cp.load_oci_audit([
            {"compartmentId": "ocid.demo.a", "compartmentName": "a", "action": "CREATE"},
            {"compartmentId": "ocid.demo.a", "compartmentName": "a", "action": "UPDATE"},
            {"compartmentName": "b", "eventName": "DeleteUser"},
            {"actorName": "demo", "eventName": "GetUser"},
            "not an object",
        ])
        groups = cp.group_by_compartment(events)
        self.assertEqual(list(groups), ["b", "ocid.demo.a", "unknown"])
        self.assertEqual(len(groups["ocid.demo.a"]), 2)
        summary = cp.summarize_compartments(groups)
        self.assertEqual(summary["counts"]["events"], 4)
        self.assertEqual(summary["compartments"][1]["actions"], {"CREATE": 1, "UPDATE": 1})
        self.assertEqual(summary["compartments"][1]["names"], ["a"])

    def test_events_are_deep_copied_and_non_events_ignored(self):
        source = {"metadata": {"compartmentId": "ocid.x"},
                  "events": [{"eventName": "X", "payload": {"k": [1]}}]}
        events = cp.load_oci_audit(source)
        self.assertEqual(events, [{"eventName": "X", "payload": {"k": [1]}}])
        events[0]["payload"]["k"].append(2)
        self.assertEqual(source["events"][0]["payload"]["k"], [1])


class G437OciPolicyTests(unittest.TestCase):
    def test_parse_verbs_resources_location_and_condition(self):
        result = cp.analyze_oci_policy([
            "Allow group readers to read buckets, objects in compartment demo where request.region = 'us-demo-1'",
            "Allow group admins to manage all-resources in tenancy",
        ])
        first, second = result["statements"]
        self.assertTrue(first["valid"])
        self.assertEqual(first["verbs"], ["read"])
        self.assertEqual(first["resources"], ["buckets", "objects"])
        self.assertEqual(first["location_type"], "compartment")
        self.assertEqual(first["conditions"][0]["key"], "request.region")
        self.assertEqual(first["conditions"][0]["value"], "us-demo-1")
        self.assertEqual(second["flags"], ["broad_manage_all_resources_in_tenancy"])
        self.assertEqual(result["counts"]["broad"], 1)
        self.assertEqual(result["counts"]["valid"], 2)

    def test_invalid_statement_and_custom_verb_universe(self):
        result = cp.analyze_oci_policy(["nonsense", "Allow group g to frobnicate buckets in tenancy"],
                                       known_verbs=["inspect", "read", "manage"])
        self.assertFalse(result["statements"][0]["valid"])
        self.assertTrue(any("unrecognised verb" in p for p in result["problems"]))
        self.assertEqual(result["counts"]["invalid"], 1)

    def test_wrapped_policy_export_keeps_policy_name(self):
        result = cp.analyze_oci_policy({"policies": [
            {"name": "demo-policy", "statements": ["Allow any-user to inspect instances in tenancy"]}]})
        self.assertEqual(result["statements"][0]["policy"], "demo-policy")
        self.assertEqual(result["statements"][0]["verbs"], ["inspect"])


class G438RegionCatalogueTests(unittest.TestCase):
    def test_catalogue_groups_regions_and_names_unspecified(self):
        result = cp.catalog_resources_by_region([
            {"provider": "aws", "region": "us-east-1", "id": "i-1", "type": "ec2"},
            {"provider": "aws", "region": "US-EAST-1", "id": "i-2", "type": "ec2"},
            {"provider": "gcp", "location": "us-central1", "id": "g-1", "type": "compute"},
            {"id": "no-region"},
        ])
        self.assertEqual([item["region"] for item in result["regions"]],
                         ["unknown", "us-central1", "us-east-1"])
        east = next(item for item in result["regions"] if item["region"] == "us-east-1")
        self.assertEqual(east["count"], 2)
        self.assertEqual(east["spellings"], ["US-EAST-1", "us-east-1"])
        self.assertEqual(east["by_type"], {"ec2": 2})
        self.assertEqual(result["counts"]["without_region"], 1)

    def test_provider_override_and_wrapper(self):
        result = cp.catalog_resources_by_region(
            {"resources": [{"region": "eu-west-1", "id": "x"}]}, provider="Azure")
        self.assertEqual(result["regions"][0]["by_provider"], {"azure": 1})


class G439InventoryComparisonTests(unittest.TestCase):
    def test_added_removed_changed_and_explanations(self):
        before = [
            {"provider": "aws", "accountId": "acc", "region": "us-east-1", "id": "a", "type": "s3"},
            {"provider": "aws", "accountId": "acc", "region": "us-east-1", "id": "b", "type": "ec2"},
        ]
        after = [
            dict(before[0], version=2),
            {"provider": "gcp", "projectId": "proj", "region": "us-central1", "id": "c", "type": "compute"},
        ]
        result = cp.compare_inventories(before, after)
        self.assertEqual(result["counts"], {"before": 2, "after": 2, "added": 1,
                                            "removed": 1, "changed": 1, "unchanged": 0})
        self.assertEqual(result["added"][0]["id"], "c")
        self.assertEqual(result["removed"][0]["id"], "b")
        self.assertEqual(result["changed"][0]["changed_fields"], ["version"])
        self.assertTrue(any(text.startswith("removed:") and "not proof of deletion" in text
                            for text in result["explanations"]))

    def test_duplicate_identity_and_content_fallback_are_problems(self):
        result = cp.compare_inventories(
            [{"id": "same"}, {"id": "same"}, {"k": 1}],
            [{"k": 2}],
        )
        self.assertTrue(any("duplicate identity" in p for p in result["problems"]))
        self.assertTrue(any("no identifier" in p for p in result["problems"]))

    def test_explicit_key_fields(self):
        result = cp.compare_inventories(
            [{"serial": "1", "region": "old"}], [{"serial": "1", "region": "new"}],
            key_fields="serial",
        )
        self.assertEqual(result["counts"]["changed"], 1)


class G440OrphanTests(unittest.TestCase):
    def test_dangling_dependencies_and_unreferenced_resources(self):
        records = [
            {"id": "vpc-1", "type": "vpc"},
            {"id": "sg-1", "type": "security_group", "vpcId": "vpc-1",
             "dependencies": ["subnet-missing", {"arn": "arn:aws:iam::demo:role/missing"}]},
            {"id": "i-1", "type": "ec2", "dependsOn": ["sg-1"]},
        ]
        result = cp.find_orphan_resources(records)
        self.assertEqual(result["counts"]["orphans"], 1)
        self.assertEqual([item["reference"] for item in result["orphans"][0]["missing"]],
                         ["subnet-missing", "arn:aws:iam::demo:role/missing"])
        self.assertEqual([item["resource"]["id"] for item in result["unreferenced"]], ["i-1"])
        self.assertEqual(result["counts"]["dangling_references"], 2)

    def test_custom_dependency_fields_and_skipped_items(self):
        result = cp.find_orphan_resources(
            [{"id": "a", "links": ["absent"]}], dependency_fields=["links"])
        self.assertEqual(result["dependency_fields"], ["links"])
        self.assertEqual(result["orphans"][0]["missing"][0]["field"], "links")


class G441EvidencePackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_original_bytes_hashes_and_manifest(self):
        first = self.root / "first.json"
        first.write_bytes(b'{"a": 1}\n')
        second = self.root / "second.json.gz"
        second.write_bytes(gzip.compress(b'{"b": 2}'))
        out = self.root / "package"
        manifest = cp.build_evidence_package([first, second], output_dir=out, package_name="demo")
        self.assertEqual(manifest["counts"]["files"], 2)
        by_source = {item["source"]: item for item in manifest["files"]}
        self.assertEqual(by_source[str(first)]["sha256"], hashlib.sha256(first.read_bytes()).hexdigest())
        self.assertEqual((out / by_source[str(first)]["stored_as"]).read_bytes(), first.read_bytes())
        self.assertEqual((out / by_source[str(second)]["stored_as"]).read_bytes(), second.read_bytes())
        written = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(written["package_sha256"], manifest["package_sha256"])
        self.assertEqual(written["files"], manifest["files"])

    def test_manifest_name_and_existing_files_are_reserved(self):
        # W4_AUDIT_04 A1: an export called manifest.json must not be replaced
        # by the generated manifest, and pre-existing files must not be
        # silently overwritten.
        source = self.root / "manifest.json"
        source.write_bytes(b"EVIDENCIA-ORIGINAL")
        other = self.root / "pre.json"
        other.write_bytes(b"PREEXISTENTE")
        out = self.root / "package"
        out.mkdir()
        (out / "manifest.json").write_bytes(b"OLD-MANIFEST")
        (out / "pre.json").write_bytes(b"OLD-PRE")

        manifest = cp.build_evidence_package([source, other], output_dir=out)
        stored = {item["source"]: item["stored_as"] for item in manifest["files"]}
        self.assertEqual(stored[str(source)], "manifest.json-2")
        self.assertEqual(stored[str(other)], "pre.json-2")
        self.assertEqual((out / "manifest.json-2").read_bytes(), b"EVIDENCIA-ORIGINAL")
        self.assertEqual((out / "pre.json-2").read_bytes(), b"PREEXISTENTE")
        written = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(written["files"], manifest["files"])
        for item in manifest["files"]:
            payload = (out / item["stored_as"]).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), item["sha256"])
            self.assertEqual(item["size"], len(payload))

    def test_directory_input_collisions_and_symlink_rejection(self):
        source_dir = self.root / "same"
        nested_a = source_dir / "a"
        nested_b = source_dir / "b"
        nested_a.mkdir(parents=True)
        nested_b.mkdir()
        (nested_a / "export.json").write_bytes(b"a")
        (nested_b / "export.json").write_bytes(b"b")
        out = self.root / "out"
        manifest = cp.build_evidence_package(source_dir, output_dir=out)
        names = sorted(item["stored_as"] for item in manifest["files"])
        self.assertEqual(names, ["export.json", "export.json-2"])
        self.assertEqual(sorted((out / name).read_bytes() for name in names), [b"a", b"b"])
        link = self.root / "link.json"
        link.symlink_to(nested_a / "export.json")
        with self.assertRaises(ValidationError):
            cp.build_evidence_package([link], output_dir=out)
        with self.assertRaises(ValidationError):
            cp.build_evidence_package(["https://example.invalid/e.json"], output_dir=out)


class G442CisMappingTests(unittest.TestCase):
    def test_mapping_matches_aws_specific_and_generic_controls(self):
        result = cp.map_cis_controls([
            {"id": "f1", "provider": "aws", "ruleId": "cloudtrail-disabled",
             "description": "CloudTrail is not enabled in all regions"},
            {"id": "f2", "provider": "aws", "title": "Unrelated finding"},
        ])
        first, second = result["statements"] if "statements" in result else result["findings"]
        controls = [item["control"] for item in first["controls"]]
        self.assertIn("2.1", controls)
        self.assertIn("8", controls)
        self.assertTrue(second["unmapped"])
        self.assertEqual(result["counts"], {"findings": 2, "mapped": 1, "unmapped": 1})
        self.assertTrue(all(item["benchmark"].startswith("CIS ") for item in first["controls"]))

    def test_profile_filter_and_note(self):
        result = cp.map_cis_controls(
            [{"provider": "gcp", "title": "Cloud Audit Logging disabled"}], profile="gcp")
        self.assertEqual(result["findings"][0]["controls"][0]["benchmark"],
                         cp._CIS_PROFILE_NAMES["gcp"])
        self.assertIn("Heuristic", result["note"])
        with self.assertRaises(ValidationError):
            cp.map_cis_controls([], profile="unknown-profile")


class G443CspmImportTests(unittest.TestCase):
    def test_sarif_results_and_properties(self):
        payload = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "demo-scanner", "rules": [{"id": "R1"}]}},
                "results": [
                    {"ruleId": "R1", "level": "error", "message": {"text": "Public bucket"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "arn:aws:s3:::demo"}}}],
                     "properties": {"provider": "aws", "region": "us-east-1"}},
                    "bad result",
                ],
            }],
        }
        result = cp.load_cspm_results(payload)
        self.assertEqual(result["format"], "sarif")
        self.assertEqual(result["counts"]["findings"], 1)
        finding = result["findings"][0]
        self.assertEqual(finding["ruleId"], "R1")
        self.assertEqual(finding["severity"], "error")
        self.assertEqual(finding["resource"], "arn:aws:s3:::demo")
        self.assertEqual(finding["properties"]["region"], "us-east-1")
        self.assertEqual(finding["raw"]["ruleId"], "R1")

    def test_json_list_and_wrapper(self):
        items = [{"id": "f1", "severity": "high"}]
        self.assertEqual(cp.load_cspm_results(items)["format"], "json")
        self.assertEqual(cp.load_cspm_results({"findings": items})["findings"][0]["raw"], items[0])

    def test_unknown_and_malformed_formats_rejected(self):
        for payload in ({"unknown": []}, {"version": "2.1.0"}, {"version": "1.0", "runs": []}, 42):
            with self.assertRaises(ValidationError):
                cp.load_cspm_results(payload)


class G444NormalizationTests(unittest.TestCase):
    def test_aliases_severity_and_raw_preservation(self):
        source = [{
            "findingId": "f-1", "name": "Open port", "risk": "HIGH", "provider": "aws",
            "accountId": "acc", "region": "us-east-1", "resourceId": "sg-1",
            "description": "Wide ingress", "status": "ACTIVE", "time": "2026-11-27T00:00:00Z",
            "customField": {"keep": True},
        }]
        result = cp.normalize_cloud_findings(source, source="demo-scanner")
        item = result["findings"][0]
        self.assertEqual((item["id"], item["title"], item["severity"]), ("f-1", "Open port", "high"))
        self.assertEqual((item["account"], item["region"], item["resource"]),
                         ("acc", "us-east-1", "sg-1"))
        self.assertEqual(item["source"], "demo-scanner")
        self.assertEqual(item["raw"]["customField"], {"keep": True})
        self.assertEqual(result["counts"]["by_severity"], {"high": 1})

    def test_unknown_severity_non_mapping_and_missing_fields(self):
        result = cp.normalize_cloud_findings([{"id": "x", "severity": "weird"}, "raw text"])
        self.assertEqual(result["findings"][0]["severity"], "unknown")
        self.assertEqual(result["findings"][0]["raw"]["severity"], "weird")
        self.assertIsNone(result["findings"][0]["region"])
        self.assertIsNone(result["findings"][1]["id"])
        self.assertEqual(result["findings"][1]["raw"], "raw text")

    def test_sarif_findings_normalize_without_losing_properties(self):
        imported = cp.load_cspm_results(cp.demo_exports()["cspm_sarif"])
        result = cp.normalize_cloud_findings(imported["findings"])
        item = result["findings"][0]
        self.assertEqual(item["severity"], "medium")
        self.assertEqual(item["provider"], "aws")
        self.assertEqual(item["region"], "us-east-1")
        self.assertEqual(item["raw"]["properties"]["accountId"], "demo-account-000")


class G445ProvenanceTests(unittest.TestCase):
    def test_source_account_project_region_display(self):
        described = cp.describe_cloud_records([
            {"source": "cloudtrail.json", "accountId": "acc", "projectId": "proj",
             "awsRegion": "us-east-1", "id": "r-1", "type": "ec2"},
            {"provider": "gcp", "location": "us-central1"},
        ])
        first = described["records"][0]
        self.assertEqual((first["source"], first["account"], first["project"], first["region"]),
                         ("cloudtrail.json", "acc", "proj", "us-east-1"))
        self.assertEqual(described["records"][1]["source"], "unknown")
        self.assertIn("source=cloudtrail.json", described["lines"][0])
        self.assertEqual(described["counts"]["with_account"], 1)

    def test_file_origin_used_when_record_has_no_source(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_json(Path(folder) / "inventory.json", [{"id": "r-1"}])
            described = cp.describe_cloud_records(path)
            self.assertEqual(described["records"][0]["source"], str(path))


class G446RegionConflictTests(unittest.TestCase):
    def test_configured_mapping_and_global_fallback(self):
        result = cp.detect_region_conflicts([
            {"provider": "aws", "region": "us-east-1", "id": "a"},
            {"provider": "aws", "region": "eu-west-1", "id": "b"},
            {"provider": "gcp", "region": "us-central1", "id": "c"},
        ], configured_regions={"aws": ["us-east-1"], "*": ["us-central1"]})
        self.assertEqual([item["resource"]["id"] for item in result["conflicts"]], ["b"])
        self.assertEqual(result["counts"]["clean"], 2)

    def test_embedded_config_and_disagreeing_fields(self):
        result = cp.detect_region_conflicts([
            {"region": "us-east-1", "configuredRegion": "eu-west-1", "id": "a"},
            {"region": "us-east-1", "location": "eu-west-1", "id": "b"},
        ])
        self.assertEqual(len(result["conflicts"]), 2)
        self.assertTrue(any(reason.startswith("region fields disagree")
                            for reason in result["conflicts"][1]["reasons"]))

    def test_config_object_and_non_records(self):
        result = cp.detect_region_conflicts(
            [{"provider": "aws", "region": "ap-south-1", "id": "x"}, 42],
            config={"provider": "aws", "region": "us-east-1"})
        self.assertEqual(result["counts"]["conflicts"], 1)
        self.assertTrue(result["problems"])


class G447CompletenessTests(unittest.TestCase):
    def test_missing_days_services_accounts_and_duplicates(self):
        result = cp.validate_audit_export_completeness(
            [
                {"time": "2026-11-27T01:00:00Z", "eventSource": "iam", "accountId": "acc", "id": "1"},
                {"time": "2026-11-27T02:00:00Z", "eventSource": "iam", "accountId": "acc", "id": "1"},
            ],
            expected_services=["iam", "s3"], expected_accounts=["acc", "other"],
            start="2026-11-27", end="2026-11-29",
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["checks"]["missing_buckets"], ["2026-11-28", "2026-11-29"])
        self.assertEqual(result["checks"]["missing_services"], ["s3"])
        self.assertEqual(result["checks"]["missing_accounts"], ["other"])
        self.assertEqual(result["checks"]["duplicate_event_ids"], ["1"])

    def test_hour_granularity_and_complete_export(self):
        result = cp.validate_audit_export_completeness(
            [{"timestamp": "2026-11-27T09:10:00Z", "serviceName": "iam"},
             {"timestamp": "2026-11-27T10:10:00Z", "serviceName": "iam"}],
            start="2026-11-27T09:00:00Z", end="2026-11-27T10:59:59Z", granularity="hour",
            expected_services=["iam"], required_fields=["timestamp"],
        )
        self.assertTrue(result["complete"])
        self.assertEqual(result["checks"]["observed_buckets"],
                         ["2026-11-27T09", "2026-11-27T10"])

    def test_offset_boundaries_use_utc_buckets(self):
        # W4_AUDIT_04 A6: 23:00-05:00 is 04:00Z on the next day. Building UTC
        # buckets from the local components used to discard a valid event.
        result = cp.validate_audit_export_completeness(
            [{"time": "2026-11-28T04:30:00Z", "eventSource": "iam"}],
            start="2026-11-27T23:00:00-05:00",
            end="2026-11-28T01:00:00-05:00",
            expected_services=["iam"],
        )
        self.assertTrue(result["complete"], result["problems"])
        self.assertEqual(result["checks"]["observed_buckets"], ["2026-11-28"])
        self.assertEqual(result["checks"]["missing_buckets"], [])

    def test_bad_granularity_period_and_wide_range(self):
        with self.assertRaises(ValidationError):
            cp.validate_audit_export_completeness([], granularity="week")
        with self.assertRaises(ValidationError):
            cp.validate_audit_export_completeness([], start="2026-11-30", end="2026-11-01")
        with self.assertRaises(ValidationError):
            cp.validate_audit_export_completeness([], start="2000-01-01", end="2026-01-01")


class G448AuditQueryTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            {"eventTime": "2026-11-27T09:00:00Z", "eventSource": "iam.amazonaws.com",
             "eventName": "CreateUser", "awsAccountId": "acc"},
            {"eventTime": "2026-11-27T10:00:00Z", "eventSource": "s3.amazonaws.com",
             "eventName": "GetObject", "readOnly": True, "awsAccountId": "acc"},
            {"eventTime": "2026-11-28T11:00:00Z", "eventSource": "iam.amazonaws.com",
             "eventName": "DeleteRole", "awsAccountId": "other"},
        ]

    def test_period_operation_and_type_filters(self):
        result = cp.query_audit_trail(
            self.events, start="2026-11-27", end="2026-11-27T23:59:59Z",
            operation="Create*", operation_types=["write"], service="iam.amazonaws.com",
            account="acc",
        )
        self.assertEqual([item["eventName"] for item in result["events"]], ["CreateUser"])
        self.assertEqual(result["by_operation"], {"CreateUser": 1})
        self.assertEqual(result["filters"]["operation"], "Create*")
        self.assertEqual(result["counts"]["matched"], 1)

    def test_read_only_type_account_filter_and_limit(self):
        result = cp.query_audit_trail(self.events, operation_types=["read"], limit=1)
        self.assertEqual([item["eventName"] for item in result["events"]], ["GetObject"])
        self.assertEqual(result["counts"]["matched"], 1)
        large = cp.query_audit_trail(self.events, limit=2)
        self.assertTrue(large["truncated"])
        self.assertEqual(large["counts"]["matched"], 3)
        self.assertEqual(len(large["events"]), 2)
        self.assertEqual(large["by_day"], {"2026-11-27": 2})

    def test_invalid_boundaries_and_limit(self):
        with self.assertRaises(ValidationError):
            cp.query_audit_trail([], start="yesterday")
        with self.assertRaises(ValidationError):
            cp.query_audit_trail([], limit=0)


class G449G450DemoAndDocumentationTests(unittest.TestCase):
    def test_demo_is_offline_credential_free_and_exercises_every_function(self):
        with mock.patch("socket.socket", side_effect=AssertionError("network used")), \
             mock.patch("subprocess.Popen", side_effect=AssertionError("subprocess used")):
            report = cp.run_demo()
        self.assertFalse(report["credentials_used"])
        self.assertFalse(report["network_used"])
        self.assertEqual(report["mode"], "synthetic-demo")
        for key in ("gcp_audit_log_coverage", "oci_audit_groups", "oci_policies",
                    "region_catalogue", "inventory_comparison", "orphans", "cis_mapping",
                    "normalized_findings", "record_provenance", "region_conflicts",
                    "completeness", "audit_queries", "required_apis"):
            self.assertIn(key, report)
        self.assertGreaterEqual(report["completeness"]["counts"]["records"], 1)

    def test_demo_exports_are_plain_data_only(self):
        data = cp.demo_exports()
        self.assertTrue(all(isinstance(value, (dict, list, str)) for value in data.values()))
        self.assertNotIn("credentials", str(data).lower())

    def test_required_apis_documentation(self):
        described = cp.describe_required_apis()
        self.assertFalse(described["live_integration_implemented"])
        self.assertEqual(set(described["providers"]), {"aws", "azure", "gcp", "oci"})
        self.assertTrue(all(item["access"] == "read-only" for item in described["apis"]))
        self.assertTrue(any("Cloud Audit" in item["api"] for item in described["apis"]))
        described["apis"].clear()
        self.assertTrue(cp.REQUIRED_CLOUD_APIS)


class W10GapRegressionTests(unittest.TestCase):
    """W10: lacunas do bloco G-0435..G-0450 fechadas neste commit."""

    def test_g0440_unreferenced_disclaimer_is_part_of_the_result(self):
        result = cp.find_orphan_resources([{"id": "a", "type": "ec2"}])
        self.assertEqual(result["counts"]["unreferenced"], 1)
        self.assertIn("note", result)
        self.assertIn("incomplete export", result["note"])
        self.assertIn("not proven orphaned", result["note"])

    def test_g0441_manifest_named_evidence_keeps_original_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "manifest.json"
            original = b'{"export": "original"}'
            source.write_bytes(original)
            out = root / "package"
            manifest = cp.build_evidence_package([source], output_dir=out)
            entry = manifest["files"][0]
            self.assertEqual(entry["stored_as"], "manifest.json-2")
            self.assertEqual((out / entry["stored_as"]).read_bytes(), original)
            self.assertEqual(entry["sha256"], hashlib.sha256(original).hexdigest())
            written = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(written["files"], manifest["files"])
            self.assertEqual(written["package_sha256"], manifest["package_sha256"])

    def test_g0442_generic_control_keeps_cis_controls_benchmark(self):
        finding = {"id": "f", "provider": "aws", "description": "MFA is not enabled"}
        for profile in ("auto", "gcp"):
            controls = cp.map_cis_controls([finding], profile=profile)["findings"][0]["controls"]
            generic = [item for item in controls if item["control"] == "5"]
            self.assertEqual(len(generic), 1)
            self.assertEqual(generic[0]["benchmark"], "CIS Controls v8")
        note = cp.map_cis_controls([])["note"]
        self.assertIn("not a claim of full coverage", note)
        self.assertIn("not confirmation", note)

    def test_g0448_filters_report_applied_limit(self):
        events = [{"eventName": "GetObject", "eventTime": "2026-11-27T10:00:00Z"}] * 3
        limited = cp.query_audit_trail(events, limit=2)
        self.assertEqual(limited["filters"]["limit"], 2)
        self.assertTrue(limited["truncated"])
        unlimited = cp.query_audit_trail([])
        self.assertEqual(unlimited["filters"]["limit"], cp._MAX_QUERY_RESULTS)

    def test_g0449_demo_exercises_oci_audit_loader_in_memory(self):
        with mock.patch("socket.socket", side_effect=AssertionError("network used")), \
             mock.patch("subprocess.Popen", side_effect=AssertionError("subprocess used")):
            report = cp.run_demo()
        self.assertEqual(report["oci_audit_loaded"], len(cp.demo_exports()["oci_audit_events"]))
        self.assertFalse(report["network_used"])

    def test_docs_cover_every_id_and_reference_gap_report(self):
        root = Path(__file__).resolve().parents[1]
        block_doc = (root / "docs" / "W3_09C.md").read_text(encoding="utf-8")
        gap_doc = (root / "docs" / "W10_GAP_09C.md").read_text(encoding="utf-8")
        for number in range(435, 451):
            identifier = f"G-{number:04d}"
            self.assertIn(identifier, block_doc, identifier)
            self.assertIn(identifier, gap_doc, identifier)


if __name__ == "__main__":
    unittest.main()
