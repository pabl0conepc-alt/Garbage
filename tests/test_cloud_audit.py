"""G-0401/G-0402/G-0403: offline CloudTrail export audit (catalogue area 09).

All inputs are synthetic files written by the test itself: no AWS SDK,
credentials, network access or live account data is involved.
"""

import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel.cloud_audit import (
    expand_iam_policy,
    group_by_service,
    iam_change_sequence,
    load_cloudtrail,
)
from garbage_intel.errors import ValidationError


def event(source, name, time=None, **extra):
    record = {"eventSource": source, "eventName": name, "requestParameters": {"name": name}}
    if time is not None:
        record["eventTime"] = time
    record.update(extra)
    return record


def write_json(path, payload, compressed=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload).encode("utf-8")
    if compressed:
        path.write_bytes(gzip.compress(raw))
    else:
        path.write_bytes(raw)
    return path


class CloudTrailLoadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_load_plain_list_and_nested_records(self):
        first = event("iam.amazonaws.com", "CreateUser", "2026-11-29T10:00:00Z")
        second = event("s3.amazonaws.com", "PutObject", "2026-11-29T11:00:00Z")
        plain = write_json(self.root / "plain.json", [first, second])
        self.assertEqual(load_cloudtrail(plain), [first, second])

        nested = write_json(
            self.root / "nested.json",
            {"Records": [second], "trail_arn": "arn:aws:cloudtrail:us-east-1:123:trail/t"},
        )
        self.assertEqual(load_cloudtrail(nested), [second])

        wrapped = write_json(self.root / "wrapped.json", {"data": {"events": [first]}})
        self.assertEqual(load_cloudtrail(wrapped), [first])

    def test_load_gzip_by_suffix_and_by_magic_bytes(self):
        record = event("iam.amazonaws.com", "AttachRolePolicy", "2026-11-29T12:00:00Z")
        named = write_json(self.root / "CloudTrail.json.gz", {"Records": [record]}, compressed=True)
        magic = write_json(self.root / "unnamed-export.bin", [record], compressed=True)
        self.assertEqual(load_cloudtrail(named), [record])
        self.assertEqual(load_cloudtrail(magic), [record])

    def test_load_directory_recursively_and_skip_non_events(self):
        early = event("iam.amazonaws.com", "CreateRole", "2026-11-29T08:00:00Z")
        late = event("s3.amazonaws.com", "GetObject", "2026-11-29T09:00:00Z")
        base = self.root / "AWSLogs" / "123456789012" / "CloudTrail" / "us-east-1" / "2026" / "11" / "29"
        write_json(base / "a.json.gz", {"Records": [early]}, compressed=True)
        write_json(base / "b.json", [late])
        write_json(self.root / "digest.json", {"logFiles": [{"s3Key": "a.json.gz"}]})
        (self.root / "notes.txt").write_text("operator notes", encoding="utf-8")
        self.assertEqual(load_cloudtrail(self.root), [early, late])

    def test_load_rejects_remote_paths_and_bad_inputs(self):
        with self.assertRaises(ValidationError):
            load_cloudtrail("https://example.invalid/export.json")
        with self.assertRaises(ValidationError):
            load_cloudtrail("s3://bucket/export.json")
        with self.assertRaises(ValidationError):
            load_cloudtrail(self.root / "missing.json")

        broken = self.root / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValidationError):
            load_cloudtrail(broken)
        bad_gzip = self.root / "bad.json.gz"
        bad_gzip.write_bytes(b"\x1f\x8bnot-gzip")
        with self.assertRaises(ValidationError):
            load_cloudtrail(bad_gzip)

    def test_corrupt_deflate_stream_raises_validation_error(self):
        # Valid gzip header, invalid deflate block: zlib raises zlib.error,
        # which must be reported like any other corrupt export.
        corrupt = self.root / "corrupt.json.gz"
        corrupt.write_bytes(
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 30
        )
        with self.assertRaisesRegex(ValidationError, "cannot read"):
            load_cloudtrail(corrupt)

    def test_no_socket_is_opened(self):
        export = write_json(self.root / "export.json", [event("iam.amazonaws.com", "CreateUser")])
        with mock.patch("socket.socket", side_effect=AssertionError("network")):
            events = load_cloudtrail(export)
            group_by_service(events)
            iam_change_sequence(events)
            expand_iam_policy({"Statement": [{"Effect": "Allow", "Action": "iam:GetUser"}]})
        self.assertEqual(len(events), 1)

    def test_digest_only_file_returns_no_events(self):
        path = write_json(self.root / "digest.json", {"logFiles": [{"s3Key": "x"}]})
        self.assertEqual(load_cloudtrail(path), [])


class GroupingAndSequenceTests(unittest.TestCase):
    def test_group_by_service_normalises_source_and_sorts_keys(self):
        events = [
            event("iam.amazonaws.com", "CreateUser"),
            event("s3.amazonaws.com", "PutObject"),
            event("IAM.AMAZONAWS.COM.CN", "GetUser"),
            {"eventName": "UnknownCall"},
            "not a record",
        ]
        grouped = group_by_service(events)
        self.assertEqual(list(grouped), ["iam", "s3", "unknown"])
        self.assertEqual([item["eventName"] for item in grouped["iam"]], ["CreateUser", "GetUser"])
        self.assertEqual([item["eventName"] for item in grouped["s3"]], ["PutObject"])

    def test_iam_change_sequence_orders_and_filters_changes(self):
        events = [
            event("iam.amazonaws.com", "CreateUser", "2026-11-29T11:00:00Z", eventID="late"),
            event("s3.amazonaws.com", "PutObject", "2026-11-29T09:00:00Z"),
            event("iam.amazonaws.com", "GetUser", "2026-11-29T09:30:00Z"),
            event("iam.amazonaws.com", "CreateRole", "2026-11-29T10:00:00+00:00", eventID="first"),
            event("iam.amazonaws.com", "DeleteUser", "2026-11-29T10:30:00Z", readOnly=True),
            event("iam.amazonaws.com", "AttachRolePolicy", "2026-11-29T06:30:00-04:00", eventID="second"),
            event("iam.amazonaws.com", "UpdateUser"),
        ]
        changes = iam_change_sequence(events)
        self.assertEqual(
            [item["eventName"] for item in changes],
            ["CreateRole", "AttachRolePolicy", "CreateUser", "UpdateUser"],
        )
        self.assertEqual(changes[0]["requestParameters"], {"name": "CreateRole"})
        self.assertEqual(changes[0]["eventSource"], "iam.amazonaws.com")
        for item in changes:
            self.assertEqual(set(item), {"eventTime", "eventSource", "eventName", "requestParameters"})

        events[0]["requestParameters"]["name"] = "mutated-after-call"
        self.assertEqual(changes[2]["requestParameters"], {"name": "CreateUser"})

    def test_iam_change_sequence_empty_for_non_iam(self):
        self.assertEqual(iam_change_sequence([event("s3.amazonaws.com", "PutObject", "2026-11-29T10:00:00Z")]), [])
        self.assertEqual(iam_change_sequence([]), [])


class PolicyExpansionTests(unittest.TestCase):
    def test_expand_actions_with_supplied_catalogue(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": {
                "Sid": "Leitura",
                "Effect": "Allow",
                "Action": ["iam:Get*", "s3:PutObject"],
                "Resource": "*",
            },
        }
        result = expand_iam_policy(
            policy,
            known_actions=["iam:GetUser", "iam:GetRole", "iam:CreateUser", "s3:PutObject"],
        )
        statement = result["statements"][0]
        self.assertEqual(statement["sid"], "Leitura")
        self.assertEqual(statement["actions"], ["iam:GetRole", "iam:GetUser", "s3:PutObject"])
        self.assertEqual(result["actions"], statement["actions"])
        self.assertEqual(statement["resources"], [])
        self.assertEqual(statement["unresolved"]["resources"], ["*"])
        self.assertEqual(result["unresolved"]["resources"], ["*"])
        self.assertTrue(any("known_resources" in warning for warning in result["warnings"]))
        self.assertFalse(any("built-in catalogue" in warning for warning in result["warnings"]))

    def test_expand_actions_with_builtin_catalogue_and_flag_unknown(self):
        result = expand_iam_policy({
            "Statement": [{"Effect": "Allow", "Action": ["iam:CreateUser", "foo:Bar*"], "Resource": "arn:aws:iam::123:user/bob"}]
        })
        statement = result["statements"][0]
        self.assertIn("iam:CreateUser", statement["actions"])
        self.assertEqual(statement["resources"], ["arn:aws:iam::123:user/bob"])
        self.assertEqual(statement["unresolved"]["actions"], ["foo:Bar*"])
        self.assertTrue(any("built-in catalogue" in warning for warning in result["warnings"]))

    def test_action_matching_is_case_insensitive_but_keeps_catalogue_spelling(self):
        result = expand_iam_policy(
            {"Statement": [{"Effect": "Allow", "Action": "iam:getuser"}]},
            known_actions=["iam:GetUser", "iam:CreateUser"],
        )
        self.assertEqual(result["actions"], ["iam:GetUser"])

    def test_expand_resources_with_inventory(self):
        inventory = [
            "arn:aws:iam::123456789012:role/admin",
            "arn:aws:iam::123456789012:role/readonly",
            "arn:aws:iam::123456789012:user/alice",
        ]
        result = expand_iam_policy(
            {
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": ["arn:aws:iam::123456789012:role/*", "arn:aws:iam::123456789012:user/alice"],
                }]
            },
            known_resources=inventory,
        )
        self.assertEqual(result["resources"], [
            "arn:aws:iam::123456789012:role/admin",
            "arn:aws:iam::123456789012:role/readonly",
            "arn:aws:iam::123456789012:user/alice",
        ])
        self.assertEqual(result["statements"][0]["unresolved"]["resources"], [])

    def test_not_action_and_not_resource_expand_to_complement(self):
        result = expand_iam_policy(
            {
                "Statement": [{
                    "Effect": "Deny",
                    "NotAction": "iam:Get*",
                    "NotResource": "arn:aws:iam::123:role/*",
                }]
            },
            known_actions=["iam:GetUser", "iam:DeleteUser"],
            known_resources=["arn:aws:iam::123:role/admin", "arn:aws:iam::123:user/bob"],
        )
        statement = result["statements"][0]
        self.assertEqual(statement["actions"], ["iam:DeleteUser"])
        self.assertEqual(statement["resources"], ["arn:aws:iam::123:user/bob"])
        self.assertEqual(statement["not_action"], ["iam:Get*"])
        self.assertEqual(statement["not_resource"], ["arn:aws:iam::123:role/*"])

    def test_negation_without_inventory_stays_unresolved(self):
        result = expand_iam_policy({
            "Statement": [{"Effect": "Deny", "NotResource": "arn:aws:iam::123:role/*"}]
        })
        self.assertEqual(result["statements"][0]["unresolved"]["resources"], ["arn:aws:iam::123:role/*"])
        self.assertTrue(any("NotResource" in warning for warning in result["warnings"]))
        self.assertTrue(any("built-in catalogue" in warning for warning in result["warnings"]))

    def test_unmatched_negation_patterns_are_not_silently_dropped(self):
        result = expand_iam_policy(
            {
                "Statement": [{
                    "Effect": "Deny",
                    "NotAction": ["iam:Get*", "foo:Bar*"],
                    "NotResource": "arn:aws:s3:::unknown/*",
                }]
            },
            known_actions=["iam:GetUser", "iam:DeleteUser"],
            known_resources=["arn:aws:iam::123:role/admin"],
        )
        statement = result["statements"][0]
        self.assertEqual(statement["unresolved"]["actions"], ["foo:Bar*"])
        self.assertEqual(statement["unresolved"]["resources"], ["arn:aws:s3:::unknown/*"])
        self.assertEqual(result["unresolved"]["actions"], ["foo:Bar*"])
        self.assertEqual(result["unresolved"]["resources"], ["arn:aws:s3:::unknown/*"])
        self.assertTrue(any("NotAction patterns" in warning for warning in result["warnings"]))

    def test_principal_and_condition_are_preserved(self):
        result = expand_iam_policy({
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123:root"},
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                "Action": "iam:GetUser",
                "Resource": "*",
            }]
        })
        statement = result["statements"][0]
        self.assertEqual(statement["principal"], {"AWS": "arn:aws:iam::123:root"})
        self.assertEqual(statement["condition"], {"Bool": {"aws:MultiFactorAuthPresent": "true"}})

    def test_invalid_policy_inputs_raise_validation_error(self):
        for bad in (None, [], "policy", {"Version": "2012-10-17"}):
            with self.assertRaises(ValidationError):
                expand_iam_policy(bad)
        with self.assertRaises(ValidationError):
            expand_iam_policy({"Statement": [42]})
        with self.assertRaises(ValidationError):
            expand_iam_policy({"Statement": []}, known_actions="iam:GetUser")
        with self.assertRaises(ValidationError):
            expand_iam_policy({"Statement": []}, known_resources=123)


if __name__ == "__main__":
    unittest.main()
