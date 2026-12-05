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


if __name__ == "__main__":
    unittest.main()
