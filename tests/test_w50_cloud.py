"""w50-d: offline cloud-native, supply-chain and configuration helpers."""

import json
import unittest

from garbage_intel import cloud_posture as cp
from garbage_intel.errors import ValidationError


GCP_EXPORT = {
    "bindings": [
        {"role": "roles/viewer", "members": ["user:a@example.com", "user:b@example.com"]},
        {"role": "roles/editor", "members": ["serviceAccount:sa@p1.iam.gserviceaccount.com"]},
    ],
    "resources": [
        {"id": "vm-1", "provider": "gcp", "projectId": "p1", "region": "us-central1", "type": "compute"},
        {"id": "bucket-1", "provider": "gcp", "projectId": "p1", "region": "us-central1", "type": "storage"},
    ],
}

GCP_NEXT = {
    "bindings": [
        {"role": "roles/viewer", "members": ["user:a@example.com", "user:c@example.com"]},
        {"role": "roles/editor", "members": ["serviceAccount:sa@p1.iam.gserviceaccount.com"]},
        {"role": "roles/owner", "members": ["user:d@example.com"]},
    ],
    "resources": [
        {"id": "vm-1", "provider": "gcp", "projectId": "p1", "region": "us-east1", "type": "compute"},
        {"id": "bucket-1", "provider": "gcp", "projectId": "p1", "region": "us-central1", "type": "storage"},
        {"id": "disk-1", "provider": "gcp", "projectId": "p1", "region": "us-central1", "type": "compute"},
    ],
}


class GcpIamResourceTrackingTests(unittest.TestCase):
    def test_baseline_then_change_feed(self):
        baseline = cp.track_gcp_iam_resources(None, GCP_EXPORT)
        self.assertTrue(baseline["baseline"])
        self.assertEqual(baseline["changes"], [])
        self.assertEqual(baseline["counts"]["bindings"], 2)
        self.assertEqual(baseline["counts"]["resources"], 2)
        self.assertFalse(baseline["truncated"])

        result = cp.track_gcp_iam_resources(baseline["state"], GCP_NEXT)
        self.assertFalse(result["baseline"])
        changes = [(item["kind"], item["status"], item["key"]) for item in result["changes"]]
        self.assertIn(("binding", "added", changes[0][2]), [(k, s, key) for k, s, key in changes])
        kinds = sorted((item["kind"], item["status"]) for item in result["changes"])
        self.assertEqual(
            kinds,
            [
                ("binding", "added"),
                ("binding", "changed"),
                ("resource", "added"),
                ("resource", "changed"),
            ],
        )
        self.assertEqual(result["counts"]["unchanged"], 2)
        viewer = [
            item for item in result["changes"]
            if item["kind"] == "binding" and item["status"] == "changed"
        ][0]
        self.assertEqual(viewer["added_members"], ["user:c@example.com"])
        self.assertEqual(viewer["removed_members"], ["user:b@example.com"])
        self.assertEqual(result, cp.track_gcp_iam_resources(baseline["state"], GCP_NEXT))

    def test_max_changes_truncates(self):
        baseline = cp.track_gcp_iam_resources(None, GCP_EXPORT)
        result = cp.track_gcp_iam_resources(baseline["state"], GCP_NEXT, max_changes=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["changes"]), 1)
        self.assertEqual(result["counts"]["changes"], 4)

    def test_rejects_bad_input(self):
        with self.assertRaises(ValidationError):
            cp.track_gcp_iam_resources(None, None)
        with self.assertRaises(ValidationError):
            cp.track_gcp_iam_resources(None, GCP_EXPORT, max_changes=-1)


AWS_RECORDS = [
    {"id": "sg-1", "provider": "aws", "region": "us-east-1", "type": "security_group",
     "ingress": [{"port": 22, "cidr": "10.0.0.0/8"}]},
    {"id": "sg-2", "provider": "aws", "region": "us-east-1", "type": "security_group",
     "ingress": [{"port": 443, "cidr": "0.0.0.0/0"}]},
]


class CloudConfigIntegrityTests(unittest.TestCase):
    def test_manifest_then_match_and_tamper(self):
        baseline = cp.verify_cloud_config_integrity(AWS_RECORDS)
        self.assertFalse(baseline["verified"])
        self.assertEqual(baseline["counts"]["records"], 2)
        self.assertEqual(len(baseline["manifest"]), 2)

        clean = cp.verify_cloud_config_integrity(AWS_RECORDS, expected=baseline["manifest"])
        self.assertTrue(clean["verified"])
        self.assertTrue(clean["valid"])
        self.assertEqual(clean["counts"]["match"], 2)
        self.assertEqual(clean["counts"]["changed"], 0)

        tampered = [
            {"id": "sg-1", "provider": "aws", "region": "us-east-1", "type": "security_group",
             "ingress": [{"port": 22, "cidr": "0.0.0.0/0"}]},
            {"id": "sg-3", "provider": "aws", "region": "us-east-1", "type": "security_group"},
        ]
        result = cp.verify_cloud_config_integrity(tampered, expected=baseline["manifest"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["counts"]["changed"], 1)
        self.assertEqual(result["counts"]["missing"], 1)
        self.assertEqual(result["counts"]["unexpected"], 1)
        statuses = {item["key"]: item["status"] for item in result["items"]}
        self.assertEqual(sorted(statuses.values()), ["changed", "missing", "unexpected"])
        self.assertTrue(any("changed" in problem for problem in result["problems"]))

    def test_expected_list_form_and_duplicates(self):
        baseline = cp.verify_cloud_config_integrity(AWS_RECORDS)
        expected = [
            {"key": key, "sha256": value["sha256"]}
            for key, value in baseline["manifest"].items()
        ]
        self.assertTrue(cp.verify_cloud_config_integrity(AWS_RECORDS, expected=expected)["valid"])
        with self.assertRaises(ValidationError):
            cp.verify_cloud_config_integrity(AWS_RECORDS + AWS_RECORDS, expected=expected)

    def test_rejects_bad_input(self):
        with self.assertRaises(ValidationError):
            cp.verify_cloud_config_integrity([1, 2])
        with self.assertRaises(ValidationError):
            cp.verify_cloud_config_integrity(AWS_RECORDS, expected={"k": "not-a-digest"})
        with self.assertRaises(ValidationError):
            cp.verify_cloud_config_integrity(AWS_RECORDS, expected=42)


class SurrogateTests(unittest.TestCase):
    """Lone surrogates must raise ValidationError, never UnicodeEncodeError."""

    def test_tracking_and_integrity_reject_surrogates(self):
        export = json.loads(json.dumps(GCP_EXPORT))
        export["resources"][0]["project"] = "project\ud800"
        with self.assertRaises(ValidationError):
            cp.track_gcp_iam_resources(None, export)

        records = json.loads(json.dumps(AWS_RECORDS))
        records[0]["content"] = {"value": "x\ud800"}
        with self.assertRaises(ValidationError):
            cp.verify_cloud_config_integrity(records)


if __name__ == "__main__":
    unittest.main()
