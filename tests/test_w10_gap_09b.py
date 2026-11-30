"""Regression tests for the W10 gap closure of G-0418..G-0434.

All fixtures are synthetic and inline (or written to a temporary directory).
No cloud SDK, credential, socket, subprocess, real account or person is involved.
"""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel.cloud_posture import (
    assess_cloudwatch_retention,
    compare_azure_role_assignments,
    interpret_entra_signins,
    map_load_balancer_relations,
)
from garbage_intel.errors import ValidationError


class RoleAssignmentDiffTests(unittest.TestCase):
    """G-0425: every declared field of an assignment is part of the diff."""

    def test_g0425_condition_version_only_change_is_reported(self):
        before = [{
            "id": "a1", "principalId": "u1", "roleDefinitionId": "Reader",
            "scope": "/subs/s", "condition": "c", "conditionVersion": "1.0",
        }]
        after = [dict(before[0], conditionVersion="2.0")]
        result = compare_azure_role_assignments(before, after)
        self.assertEqual([item["id"] for item in result["changed"]], ["a1"])
        self.assertEqual(result["changed"][0]["fields"], ["condition_version"])
        self.assertEqual(result["changed"][0]["before"]["condition_version"], "1.0")
        self.assertEqual(result["changed"][0]["after"]["condition_version"], "2.0")
        self.assertEqual(result["summary"]["unchanged"], 0)
        # The operator's snapshots are never edited.
        self.assertEqual(before[0]["conditionVersion"], "1.0")
        self.assertEqual(after[0]["conditionVersion"], "2.0")

    def test_g0425_identical_snapshots_stay_unchanged(self):
        snapshot = [{
            "id": "a1", "principalId": "u1", "roleDefinitionId": "Reader",
            "scope": "/subs/s", "condition": "c", "conditionVersion": "1.0",
        }]
        result = compare_azure_role_assignments(snapshot, [dict(snapshot[0])])
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["summary"]["unchanged"], 1)


class SignInMaskingTests(unittest.TestCase):
    """G-0422: extra_mask_fields must mask emitted values, not just name them."""

    def setUp(self):
        self.record = {
            "id": "1", "createdDateTime": "2026-11-29T10:00:00Z",
            "appDisplayName": "Portal", "resourceDisplayName": "Graph",
            "clientAppUsed": "Mozilla/5.0 (secret-device)",
            "userPrincipalName": "alice@corp.example",
            "status": {"completionStatus": "success"},
        }

    def test_g0422_extra_mask_fields_are_applied_to_emitted_values(self):
        result = interpret_entra_signins([self.record], extra_mask_fields=[
            "appDisplayName", "resourceDisplayName", "clientAppUsed",
        ])
        serialised = json.dumps(result, ensure_ascii=False)
        for secret in ("Portal", "Graph", "Mozilla/5.0", "alice@corp.example"):
            self.assertNotIn(secret, serialised)
        for key in ("appDisplayName", "resourceDisplayName", "clientAppUsed"):
            self.assertIn(key, result["summary"]["masked_field_names"])
        self.assertEqual(result["by_application"], {"[REDACTED]": 1})

    def test_g0422_default_report_keeps_technical_aggregates(self):
        result = interpret_entra_signins([self.record])
        self.assertEqual(result["by_application"], {"Portal": 1})
        self.assertEqual(result["by_status"], {"success": 1})
        self.assertNotIn("alice@corp.example", json.dumps(result, ensure_ascii=False))


class ExportLoaderTests(unittest.TestCase):
    """The documented input formats and limits must not silently lose data."""

    def test_ndjson_export_with_multiple_lines_is_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "groups.ndjson"
            path.write_text(
                '{"logGroupName": "/a", "retentionInDays": 7}\n'
                '{"logGroupName": "/b", "retentionInDays": 0}\n',
                encoding="utf-8",
            )
            result = assess_cloudwatch_retention(path)
        self.assertEqual([item["log_group"] for item in result["log_groups"]], ["/a", "/b"])

    def test_gzipped_ndjson_export_is_accepted(self):
        payload = (
            '{"logGroupName": "/a", "retentionInDays": 7}\n'
            '{"logGroupName": "/b", "retentionInDays": 0}\n'
        ).encode("utf-8")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "groups.ndjson.gz"
            path.write_bytes(gzip.compress(payload))
            result = assess_cloudwatch_retention(path)
        self.assertEqual([item["log_group"] for item in result["log_groups"]], ["/a", "/b"])

    def test_deeply_nested_export_raises_validation_error(self):
        export = {"LoadBalancers": [{
            "LoadBalancerArn": "arn:lb/x", "LoadBalancerName": "x",
        }]}
        for _ in range(8):
            export = {"data": export}
        with self.assertRaises(ValidationError):
            map_load_balancer_relations(export)


if __name__ == "__main__":
    unittest.main()
