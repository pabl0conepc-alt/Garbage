"""W3-09A: offline AWS audit ideas G-0404..G-0417 (catalogue area 09).

Every input is synthetic and local: parsed data, JSON/gzip files or text
lines. The tests also assert that no socket is opened by any public function.
G-0401..G-0403 are already covered by tests/test_cloud_audit.py and are not
reimplemented here.
"""

import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import cloud_posture as cp
from garbage_intel.errors import ValidationError


def codes(result):
    return [item["code"] for item in result["findings"]]


def write_json(path, payload, compressed=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload).encode("utf-8")
    path.write_bytes(gzip.compress(raw) if compressed else raw)
    return path


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()


class G0404WildcardTests(unittest.TestCase):
    def test_default_rules_flag_broad_actions_and_resources(self):
        result = cp.detect_broad_wildcards({
            "Statement": [
                {"Sid": "Wide", "Effect": "Allow", "Action": ["s3:*", "iam:Get*"], "Resource": "*"},
                {"Sid": "Guard", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::secret"},
            ]
        })
        self.assertEqual(result["counts"]["BROAD_ACTION"], 2)
        self.assertEqual(result["counts"]["BROAD_RESOURCE"], 1)
        guard = [item for item in result["findings"] if item["sid"] == "Guard"]
        self.assertEqual([item["severity"] for item in guard], ["INFORMATIONAL"])
        self.assertTrue(any(item["pattern"] == "iam:Get*" for item in result["findings"]))

    def test_rules_are_configurable(self):
        policy = {"Statement": [{
            "Effect": "Allow",
            "Action": ["foo:Get", "foo:List", "bar:*"],
            "Resource": ["arn:aws:s3:::a/*", "arn:aws:s3:::b/*", "arn:aws:s3:::c/*"],
        }]}
        result = cp.detect_broad_wildcards(policy, rules={
            "broad_actions": ["bar:*"],
            "broad_resources": ["arn:aws:s3:::a/*"],
            "max_actions": 2,
            "max_resources": 2,
            "ignore": ["iam:Get*"],
        })
        self.assertEqual(result["rules"]["max_actions"], 2)
        self.assertIn("BROAD_ACTION", codes(result))
        self.assertIn("BROAD_RESOURCE", codes(result))
        self.assertIn("MANY_ACTIONS", codes(result))
        self.assertIn("MANY_RESOURCES", codes(result))
        self.assertEqual(result["findings"][0]["statement"], 0)

    def test_invalid_rules_and_policy_raise(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "s3:*"}]}
        with self.assertRaises(ValidationError):
            cp.detect_broad_wildcards(policy, rules={"unknown": 1})
        with self.assertRaises(ValidationError):
            cp.detect_broad_wildcards(policy, rules={"max_actions": 0})
        with self.assertRaises(ValidationError):
            cp.detect_broad_wildcards("not a policy")


class G0405PolicyComparisonTests(unittest.TestCase):
    def test_added_removed_and_changed_statements(self):
        before = {"Version": "2012-10-17", "Statement": [
            {"Sid": "Read", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::old/*"},
            {"Sid": "Gone", "Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"},
        ]}
        after = {"Version": "2012-10-17", "Statement": [
            {"Sid": "Read", "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": "arn:aws:s3:::old/*"},
            {"Sid": "New", "Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
        ]}
        result = cp.compare_iam_policies(before, after)
        self.assertEqual([item["key"] for item in result["statements"]["added"]], ["New"])
        self.assertEqual([item["key"] for item in result["statements"]["removed"]], ["Gone"])
        self.assertEqual([item["key"] for item in result["statements"]["changed"]], ["Read"])
        changed = result["statements"]["changed"][0]
        self.assertEqual(changed["added_actions"], ["s3:PutObject"])
        self.assertEqual(changed["removed_actions"], [])
        self.assertIn("s3:DeleteBucket", result["added_actions"])
        self.assertIn("ec2:DescribeInstances", result["removed_actions"])
        self.assertFalse(result["version_changed"])
        self.assertEqual(result["summary"], {"added": 1, "removed": 1, "changed": 1})

    def test_supplied_catalogue_is_used_for_expansion(self):
        before = {"Statement": [{"Effect": "Allow", "Action": "foo:Get*", "Resource": "*"}]}
        after = {"Statement": [{"Effect": "Allow", "Action": ["foo:Get*", "foo:PutItem"], "Resource": "*"}]}
        result = cp.compare_iam_policies(
            before, after, known_actions=["foo:GetItem", "foo:PutItem"]
        )
        self.assertEqual(result["added_actions"], ["foo:PutItem"])
        self.assertEqual(result["statements"]["changed"][0]["added_actions"], ["foo:PutItem"])

    def test_invalid_policy_raises(self):
        with self.assertRaises(ValidationError):
            cp.compare_iam_policies({"Statement": []}, {"Statement": []})


class G0406S3PublicAccessTests(TempDirCase):
    def test_flags_missing_block_public_acl_and_policy(self):
        policy = {"Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open/*"
        }]}
        buckets = [
            {"Name": "open", "Grants": [{
                "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                "Permission": "READ",
            }], "BucketPolicy": policy, "WebsiteConfiguration": {}},
            {"Name": "safe", "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            }},
        ]
        result = cp.audit_s3_buckets(buckets)
        self.assertEqual(codes(result).count("NO_PUBLIC_ACCESS_BLOCK"), 1)
        self.assertEqual(codes(result).count("BLOCK_PUBLIC_ACLS_DISABLED"), 1)
        self.assertIn("PUBLIC_ACL", codes(result))
        self.assertIn("PUBLIC_BUCKET_POLICY", codes(result))
        self.assertIn("WEBSITE_ENABLED", codes(result))
        self.assertTrue(all(item["bucket"] != "safe" for item in result["findings"]))
        self.assertEqual(result["buckets"][0]["public_access_block"]["block_public_acls"], None)

    def test_loads_json_files_and_directories(self):
        base = self.root / "AWSLogs"
        write_json(base / "b.json", {"Buckets": [{"Name": "b"}]}, compressed=True)
        write_json(base / "a.json", [{"BucketName": "a"}])
        (base / "notes.txt").write_text("ignored", encoding="utf-8")
        result = cp.audit_s3_buckets(self.root)
        self.assertEqual([item["name"] for item in result["buckets"]], ["a", "b"])
        with self.assertRaises(ValidationError):
            cp.audit_s3_buckets("https://example.invalid/export.json")

    def test_malformed_bucket_policy_is_not_fatal(self):
        result = cp.audit_s3_buckets([{
            "Name": "b", "Policy": "{not json",
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            },
        }])
        self.assertEqual(result["findings"], [])


class G0407S3RetentionTests(unittest.TestCase):
    def test_versioning_and_retention_validation(self):
        buckets = [
            {"Name": "a", "VersioningConfiguration": {"Status": "Suspended"},
             "ObjectLockConfiguration": {
                 "ObjectLockEnabled": "Enabled",
                 "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 30}},
             }},
            {"Name": "b", "VersioningConfiguration": {"Status": "Enabled"}},
        ]
        result = cp.audit_s3_retention(buckets, expected_min_days=60)
        self.assertIn("VERSIONING_SUSPENDED", codes(result))
        self.assertIn("RETENTION_TOO_SHORT", codes(result))
        self.assertIn("OBJECT_LOCK_MISSING", codes(result))
        self.assertIn("RETENTION_NOT_CONFIGURED", codes(result))
        short = [item for item in result["findings"] if item["code"] == "RETENTION_TOO_SHORT"][0]
        self.assertEqual((short["days"], short["expected_days"]), (30, 60))
        self.assertEqual([item["name"] for item in result["buckets"]], ["a", "b"])

    def test_years_are_converted_to_days_and_minimum_is_validated(self):
        result = cp.audit_s3_retention([{
            "Name": "y", "VersioningConfiguration": {"Status": "Enabled"},
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": True,
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": 1}},
            },
        }], expected_min_days=400)
        self.assertEqual(result["buckets"][0]["retention_days"], 365)
        self.assertIn("RETENTION_TOO_SHORT", codes(result))
        with self.assertRaises(ValidationError):
            cp.audit_s3_retention([], expected_min_days=0)


class G0408LifecycleTests(unittest.TestCase):
    def test_expiry_before_declared_retention(self):
        buckets = [{
            "Name": "b", "IntendedRetentionDays": 90,
            "LifecycleConfiguration": {"Rules": [{
                "ID": "short", "Status": "Enabled",
                "Expiration": {"Days": 30},
                "NoncurrentVersionExpiration": {"NoncurrentDays": 10},
            }]},
        }]
        result = cp.check_lifecycle_retention(buckets)
        self.assertEqual(result["rules_checked"], 1)
        self.assertIn("EXPIRES_BEFORE_RETENTION", codes(result))
        self.assertIn("NONCURRENT_EXPIRES_BEFORE_RETENTION", codes(result))
        finding = [item for item in result["findings"] if item["code"] == "EXPIRES_BEFORE_RETENTION"][0]
        self.assertEqual(finding["gap_days"], 60)

    def test_expected_retention_can_be_a_mapping_and_unverifiable_rules_are_flagged(self):
        buckets = [{
            "Name": "b",
            "LifecycleConfiguration": {"Rules": [
                {"ID": "r1", "Expiration": {"Days": 7}},
                {"ID": "r2", "Expiration": {"ExpiredObjectDeleteMarker": True}},
            ]},
        }]
        result = cp.check_lifecycle_retention(buckets, expected_retention_days={"b": 30})
        self.assertIn("EXPIRES_BEFORE_RETENTION", codes(result))
        self.assertIn("DELETE_MARKER_EXPIRY", codes(result))
        unverified = cp.check_lifecycle_retention(buckets)
        self.assertEqual(codes(unverified), ["NO_EXPECTED_RETENTION", "DELETE_MARKER_EXPIRY"])
        with self.assertRaises(ValidationError):
            cp.check_lifecycle_retention(buckets, expected_retention_days={"b": -1})


class G0409ConfigBaselineTests(TempDirCase):
    def report(self):
        return [{
            "ResourceId": "i-1", "ResourceType": "AWS::EC2::Instance",
            "Configuration": json.dumps({"InstanceType": "t3.micro", "Root": True}),
            "SupplementaryConfiguration": {"Patch": {"State": "OK"}},
            "Tags": [{"Key": "Owner", "Value": "ops"}],
            "ConfigurationItemCaptureTime": "2026-11-29T10:00:00Z",
            "Compliance": {"ComplianceStatus": "COMPLIANT"},
        }]

    def test_normalisation_and_file_loading(self):
        path = write_json(self.root / "config.json.gz", {"ConfigurationItems": self.report()}, compressed=True)
        records = cp.load_config_report(path)
        self.assertEqual(records[0]["resource_id"], "i-1")
        self.assertEqual(records[0]["configuration"]["InstanceType"], "t3.micro")
        self.assertEqual(records[0]["tags"], {"Owner": "ops"})
        self.assertEqual(records[0]["compliance_status"], "COMPLIANT")
        self.assertEqual(cp.load_config_report(self.root), records)

    def test_baseline_drift_missing_and_unexpected(self):
        report = self.report() + [{
            "ResourceId": "i-2", "ResourceType": "AWS::S3::Bucket",
            "Configuration": {"Versioning": True},
            "ComplianceStatus": "NON_COMPLIANT",
        }]
        result = cp.compare_config_baseline(
            report,
            {"i-1": {"InstanceType": "t3.small", "Root": True, "Missing": "x"}, "i-3": {"A": 1}},
            required_fields=["Configuration.NotThere"],
        )
        self.assertIn("CONFIG_DRIFT", codes(result))
        self.assertIn("MISSING_FIELD", codes(result))
        self.assertIn("MISSING_REQUIRED_FIELD", codes(result))
        self.assertIn("MISSING_RESOURCE", codes(result))
        self.assertIn("UNEXPECTED_RESOURCE", codes(result))
        self.assertIn("NON_COMPLIANT", codes(result))
        self.assertEqual(result["resources"], {"expected": 2, "actual": 2, "matched": 1})

    def test_baseline_as_list_and_no_findings_when_equal(self):
        report = self.report()
        baseline = [{"resource_id": "i-1", "configuration": {"InstanceType": "t3.micro", "Root": True}}]
        self.assertEqual(cp.compare_config_baseline(report, baseline)["findings"], [])

    def test_drift_beyond_500_fields_is_not_silently_dropped(self):
        # W4_AUDIT_04 A7: _flatten used to stop at 500 paths, hiding a real
        # difference at k0550 and reporting an empty finding set.
        baseline_config = {f"k{i:04d}": i for i in range(600)}
        report_config = dict(baseline_config)
        report_config["k0550"] = 999
        report = [{"resource_id": "r1", "configuration": report_config}]
        result = cp.compare_config_baseline(report, {"r1": baseline_config})
        self.assertIn("CONFIG_DRIFT", codes(result))
        self.assertNotIn("BASELINE_TRUNCATED", codes(result))
        self.assertEqual(len(result["baseline_fields"]["r1"]), 600)
        drift = [item for item in result["findings"] if item["code"] == "CONFIG_DRIFT"]
        self.assertEqual(drift[0]["field"], "k0550")
        self.assertEqual(drift[0]["actual"], 999)

    def test_truncation_is_reported_when_limit_is_reached(self):
        baseline_config = {f"k{i:05d}": i for i in range(5001)}
        report = [{"resource_id": "r1", "configuration": baseline_config}]
        result = cp.compare_config_baseline(report, {"r1": baseline_config})
        self.assertIn("BASELINE_TRUNCATED", codes(result))


class G0410SecurityHubTests(unittest.TestCase):
    def findings(self):
        return {"Findings": [
            {"Id": "f-1", "Title": "critical", "Severity": {"Label": "CRITICAL", "Normalized": 95},
             "Resources": [{"Type": "AWS::EC2::Instance"}], "ProductFields": {"ProductName": "GuardDuty"}},
            {"Id": "f-2", "Title": "low", "Severity": {"Label": "LOW", "Normalized": 10},
             "Resources": [{"Type": "AWS::S3::Bucket"}], "ProductFields": {"ProductName": "Inspector"}},
            {"Id": "f-3", "Title": "archived", "Severity": {"Label": "HIGH", "Normalized": 80},
             "RecordState": "ARCHIVED", "Compliance": {"Status": "FAILED"}},
        ]}

    def test_summary_filters_archived_and_low_severity(self):
        result = cp.summarize_securityhub_findings(self.findings(), min_severity="HIGH")
        self.assertEqual([item["id"] for item in result["findings"]], ["f-1"])
        self.assertEqual(result["counts"]["by_product"], {"GuardDuty": 1})
        self.assertEqual(result["counts"]["by_resource_type"], {"AWS::EC2::Instance": 1})
        all_active = cp.summarize_securityhub_findings(self.findings())
        self.assertEqual(all_active["counts"]["total"], 2)
        with_archived = cp.summarize_securityhub_findings(self.findings(), include_archived=True)
        self.assertEqual(with_archived["counts"]["total"], 3)
        archived = [item for item in with_archived["findings"] if item["id"] == "f-3"][0]
        self.assertEqual(archived["compliance_status"], "FAILED")

    def test_score_threshold_and_invalid_input(self):
        scored = cp.summarize_securityhub_findings(self.findings(), min_severity=70, include_archived=True)
        self.assertEqual([item["id"] for item in scored["findings"]], ["f-1", "f-3"])
        with self.assertRaises(ValidationError):
            cp.summarize_securityhub_findings([], min_severity="BOGUS")
        with self.assertRaises(ValidationError):
            cp.summarize_securityhub_findings([], min_severity=101)


class G0411AccessAnalyzerTests(unittest.TestCase):
    def test_public_external_internal_and_service_scopes(self):
        findings = [
            {"Id": "a", "Status": "ACTIVE", "Resource": "arn:aws:s3:::public",
             "AccountId": "123456789012", "Principal": "*"},
            {"Id": "b", "Status": "ACTIVE", "Resource": "arn:aws:s3:::other",
             "AccountId": "123456789012", "Principal": {"AWS": "arn:aws:iam::999999999999:role/x"}},
            {"Id": "c", "Status": "ARCHIVED", "Resource": "arn:aws:s3:::internal",
             "AccountId": "123456789012", "Principal": {"AWS": "arn:aws:iam::123456789012:role/y"}},
            {"Id": "d", "Status": "ACTIVE", "Resource": "arn:aws:s3:::svc",
             "AccountId": "123456789012", "Principal": {"Service": "lambda.amazonaws.com"}},
        ]
        result = cp.analyze_access_findings({"findings": findings})
        scopes = {item["id"]: item["principal_scope"] for item in result["findings"]}
        self.assertEqual(scopes, {"a": "public", "b": "external", "c": "internal", "d": "service"})
        self.assertIn("PUBLIC_PRINCIPAL", [item["code"] for item in result["issues"]])
        self.assertIn("EXTERNAL_PRINCIPAL", [item["code"] for item in result["issues"]])
        self.assertEqual(result["counts"]["by_status"], {"ACTIVE": 3, "ARCHIVED": 1})

    def test_unknown_scope_is_reported_not_assumed_safe(self):
        result = cp.analyze_access_findings([{"Id": "u", "Status": "ACTIVE", "Resource": "arn:aws:s3:::x"}])
        self.assertEqual(result["findings"][0]["principal_scope"], "unknown")
        self.assertIn("UNKNOWN_PRINCIPAL_SCOPE", [item["code"] for item in result["issues"]])


class G0412KmsCatalogTests(unittest.TestCase):
    def key(self, principal, action="kms:*", account="123456789012"):
        return {
            "KeyId": "key-1", "KeyArn": f"arn:aws:kms:us-east-1:{account}:key/key-1",
            "KeyState": "Enabled", "Aliases": [{"AliasName": "alias/test"}],
            "Policy": {"Statement": [{
                "Sid": "Admin", "Effect": "Allow", "Principal": principal,
                "Action": action, "Resource": "*",
            }]},
        }

    def test_catalog_reports_wildcard_and_external_principals(self):
        result = cp.catalog_kms_keys([
            self.key("*"),
            self.key({"AWS": "arn:aws:iam::999999999999:root"}, action="kms:Decrypt"),
            self.key({"AWS": "arn:aws:iam::123456789012:root"}),
        ])
        self.assertEqual(result["counts"]["WILDCARD_PRINCIPAL"], 1)
        self.assertEqual(result["counts"]["EXTERNAL_PRINCIPAL"], 1)
        self.assertEqual(result["counts"]["NO_KEY_ADMINISTRATOR"], 1)
        self.assertEqual(result["keys"][0]["alias"], "alias/test")
        self.assertEqual(result["keys"][0]["policy_statements"][0]["actions"], ["kms:*"])
        self.assertEqual(len(result["keys"]), 3)

    def test_missing_and_malformed_policies_and_pending_deletion(self):
        keys = [{"KeyId": "n"}, {"KeyId": "m", "Policy": "{oops"},
                {**self.key({"AWS": "*"}), "KeyState": "PendingDeletion"}]
        result = cp.catalog_kms_keys(keys)
        self.assertIn("POLICY_MISSING", codes(result))
        self.assertIn("MALFORMED_KEY_POLICY", codes(result))
        self.assertIn("KEY_PENDING_DELETION", codes(result))


class G0413KeyRotationTests(unittest.TestCase):
    def test_rotation_states_and_aws_managed_keys(self):
        keys = [
            {"KeyId": "on", "KeyManager": "CUSTOMER", "KeyRotationStatus": True},
            {"KeyId": "off", "KeyManager": "CUSTOMER", "EnableKeyRotation": False},
            {"KeyId": "unknown", "KeyManager": "CUSTOMER"},
            {"KeyId": "aws", "KeyManager": "AWS", "KeyRotationStatus": False},
        ]
        result = cp.check_key_rotation(keys)
        self.assertEqual(result["rotation_states"], {"aws_managed": 1, "disabled": 1, "enabled": 1, "unknown": 1})
        self.assertIn("ROTATION_NOT_ENABLED", codes(result))
        self.assertIn("ROTATION_STATUS_UNKNOWN", codes(result))
        self.assertIn("ROTATION_MANAGED_BY_AWS", codes(result))

    def test_invalid_rotation_period_is_flagged(self):
        result = cp.check_key_rotation([{
            "KeyId": "k", "KeyManager": "CUSTOMER",
            "KeyRotationStatus": True, "RotationPeriodInDays": 4,
        }])
        self.assertIn("INVALID_ROTATION_PERIOD", codes(result))


class G0414SecurityGroupTests(unittest.TestCase):
    def test_world_wide_and_specific_sources(self):
        groups = [{"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "ssh"}]},
            {"IpProtocol": "6", "FromPort": 443, "ToPort": 443,
             "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
             "IpRanges": [{"CidrIp": "10.0.1.0/24"}]},
            {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "bad-cidr"}]},
        ]}]
        result = cp.audit_security_groups(groups)
        found = codes(result)
        self.assertEqual(found.count("OPEN_TO_WORLD"), 1)
        self.assertEqual(found.count("SENSITIVE_PORT_OPEN"), 1)
        self.assertIn("WIDE_IPV4_CIDR", found)
        self.assertIn("INVALID_CIDR", found)
        self.assertEqual(result["groups"][0]["ingress_rules"], 4)
        self.assertFalse(any(item["source"] == "10.0.1.0/24" for item in result["findings"]))

    def test_all_ports_and_configurable_thresholds(self):
        groups = [{"GroupId": "sg-2", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
             "IpRanges": [{"CidrIp": "10.0.0.0/16"}]},
        ]}]
        default = cp.audit_security_groups(groups)
        self.assertIn("ALL_PORTS", codes(default))
        tuned = cp.audit_security_groups(
            groups, wide_ipv4_prefix=8, sensitive_ports=[8080]
        )
        self.assertIn("SENSITIVE_PORT_OPEN", codes(tuned))
        self.assertNotIn("WIDE_IPV4_CIDR", codes(tuned))
        with self.assertRaises(ValidationError):
            cp.audit_security_groups(groups, wide_ipv4_prefix=0)


class G0415NetworkAclTests(unittest.TestCase):
    def before(self):
        return [{"NetworkAclId": "acl-1", "VpcId": "vpc-1", "Entries": [
            {"RuleNumber": 100, "Protocol": "6", "RuleAction": "deny", "Egress": False,
             "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 443, "To": 443}},
            {"RuleNumber": 110, "Protocol": "17", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "192.168.0.0/24"},
        ]}]

    def after(self):
        return [{"NetworkAclId": "acl-1", "VpcId": "vpc-1", "Entries": [
            {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 443, "To": 443}},
            {"RuleNumber": 120, "Protocol": "-1", "RuleAction": "allow", "Egress": False,
             "CidrBlock": "0.0.0.0/0"},
        ]}]

    def test_changed_action_removed_and_broad_allow(self):
        result = cp.compare_network_acls(self.before(), self.after())
        found = codes(result)
        self.assertIn("RULE_ACTION_CHANGED", found)
        self.assertIn("ENTRY_CHANGED", found)
        self.assertIn("ENTRY_REMOVED", found)
        self.assertIn("ENTRY_ADDED", found)
        self.assertIn("BROAD_ALLOW_ADDED", found)
        self.assertEqual(result["acls"]["compared"], ["acl-1"])

    def test_added_removed_acl_and_identical_snapshots(self):
        result = cp.compare_network_acls(self.before(), [])
        self.assertIn("ACL_REMOVED", codes(result))
        self.assertEqual(cp.compare_network_acls(self.before(), self.before())["findings"], [])
        added = cp.compare_network_acls([], self.after())
        self.assertIn("ACL_ADDED", codes(added))


class G0416Ec2TagTests(unittest.TestCase):
    def test_missing_empty_and_duplicate_tags(self):
        snapshot = {"Reservations": [{"Instances": [
            {"InstanceId": "i-1", "Tags": [
                {"Key": "Owner", "Value": "ops"}, {"Key": "Project", "Value": " "},
                {"Key": "Project", "Value": "x"},
            ]},
            {"InstanceId": "i-2", "Tags": []},
        ]}]}
        result = cp.audit_ec2_tags(snapshot)
        self.assertIn("MISSING_TAG", codes(result))
        self.assertIn("EMPTY_TAG", codes(result))
        self.assertIn("DUPLICATE_TAG", codes(result))
        self.assertEqual(result["total_resources"], 2)
        self.assertEqual(result["compliant"], 0)
        self.assertEqual(result["required_tags"], ["Environment", "Owner", "Project"])
        by_resource = {item["resource_id"]: item for item in result["resources"]}
        self.assertEqual(by_resource["i-2"]["missing_tags"], ["Environment", "Owner", "Project"])

    def test_custom_required_tags_and_validation(self):
        result = cp.audit_ec2_tags(
            [{"VolumeId": "vol-1", "Tags": [{"Key": "Env", "Value": "prod"}]}],
            required_tags=["Env"],
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["compliant"], 1)
        with self.assertRaises(ValidationError):
            cp.audit_ec2_tags([], required_tags=[])
        with self.assertRaises(ValidationError):
            cp.audit_ec2_tags([], required_tags=["A", "A"])


class G0417FlowLogTests(TempDirCase):
    LINES = [
        "2 10.0.0.1 10.0.0.2 1234 443 6 5 500 1700000000 1700000001 ACCEPT OK",
        "2 10.0.0.1 10.0.0.2 1235 443 6 3 300 1700000010 1700000011 ACCEPT OK",
        "2 10.0.0.3 10.0.0.4 5555 80 6 2 100 1700003600 1700003601 REJECT OK",
        "# comment",
        "broken line",
    ]

    def test_parse_default_fields_and_skip_bad_lines(self):
        records = cp.load_vpc_flow_logs(self.LINES)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["srcaddr"], "10.0.0.1")
        self.assertEqual(records[0]["bytes"], 500)
        with self.assertRaisesRegex(ValidationError, "line 5"):
            cp.load_vpc_flow_logs(self.LINES, strict=True)

    def test_custom_fields(self):
        fields = ["version", "srcaddr", "dstaddr", "bytes", "start", "action"]
        records = cp.load_vpc_flow_logs(["2 10.1.1.1 10.1.1.2 42 1700000000 ACCEPT"], fields=fields)
        self.assertEqual(records, [{
            "version": 2, "srcaddr": "10.1.1.1", "dstaddr": "10.1.1.2",
            "bytes": 42, "start": 1700000000, "action": "ACCEPT",
        }])
        with self.assertRaises(ValidationError):
            cp.load_vpc_flow_logs(self.LINES, fields=["srcaddr", "srcaddr"])

    def test_interval_summary(self):
        summary = cp.summarize_flows(cp.load_vpc_flow_logs(self.LINES), interval="hour", top_n=1)
        self.assertEqual(len(summary["intervals"]), 2)
        first, second = summary["intervals"]
        self.assertEqual((first["flows"], first["bytes"], first["accepted"]), (2, 800, 2))
        self.assertEqual((second["flows"], second["rejected"]), (1, 1))
        self.assertEqual(len(first["top_pairs"]), 1)
        self.assertEqual(first["top_pairs"][0]["srcaddr"], "10.0.0.1")
        self.assertEqual(first["top_ports"][0]["port"], "443")
        self.assertEqual(first["protocols"], {"6": 2})
        self.assertEqual(summary["counts"]["bytes"], 900)
        self.assertEqual(summary["status_counts"], {"OK": 3})
        self.assertEqual(summary["records_without_time"], 0)

    def test_undated_records_and_invalid_options(self):
        summary = cp.summarize_flows([{"srcaddr": "10.0.0.1", "bytes": 1}])
        self.assertEqual(summary["records_without_time"], 1)
        self.assertEqual(summary["intervals"], [])
        with self.assertRaises(ValidationError):
            cp.summarize_flows([], interval="week")
        with self.assertRaises(ValidationError):
            cp.summarize_flows([], top_n=0)

    def test_loads_gzip_file_and_directory(self):
        (self.root / "a.log").write_text(self.LINES[0] + "\n", encoding="utf-8")
        (self.root / "b.log.gz").write_bytes(gzip.compress((self.LINES[2] + "\n").encode("utf-8")))
        self.assertEqual(len(cp.load_vpc_flow_logs(self.root)), 2)
        compressed = gzip.compress((self.LINES[0] + "\n").encode("utf-8"))
        self.assertEqual(len(cp.load_vpc_flow_logs(compressed)), 1)
        with self.assertRaises(ValidationError):
            cp.load_vpc_flow_logs("s3://bucket/flow-logs")


class OfflineGuaranteeTests(unittest.TestCase):
    def test_no_socket_is_opened_by_any_public_function(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        calls = [
            lambda: cp.detect_broad_wildcards(policy),
            lambda: cp.compare_iam_policies(policy, policy),
            lambda: cp.audit_s3_buckets([{"Name": "b"}]),
            lambda: cp.audit_s3_retention([{"Name": "b"}]),
            lambda: cp.check_lifecycle_retention([{"Name": "b"}]),
            lambda: cp.load_config_report([{"ResourceId": "r"}]),
            lambda: cp.compare_config_baseline([{"resource_id": "r"}], {"r": {}}),
            lambda: cp.summarize_securityhub_findings([]),
            lambda: cp.analyze_access_findings([]),
            lambda: cp.catalog_kms_keys([]),
            lambda: cp.check_key_rotation([]),
            lambda: cp.audit_security_groups([]),
            lambda: cp.compare_network_acls([], []),
            lambda: cp.audit_ec2_tags([]),
            lambda: cp.summarize_flows(cp.load_vpc_flow_logs([])),
        ]
        with mock.patch("socket.socket", side_effect=AssertionError("network access")):
            for call in calls:
                call()
        self.assertEqual(len(calls), 15)

    def test_remote_sources_are_rejected(self):
        for call in (
            lambda: cp.load_config_report("https://example.invalid/report.json"),
            lambda: cp.audit_s3_buckets("s3://bucket/inventory.json"),
            lambda: cp.catalog_kms_keys("https://example.invalid/keys.json"),
            lambda: cp.load_vpc_flow_logs("https://example.invalid/flow.log"),
        ):
            with self.assertRaises(ValidationError):
                call()


if __name__ == "__main__":
    unittest.main()
