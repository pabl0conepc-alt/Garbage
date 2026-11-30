"""W10 gap-audit regressions for G-0401..G-0417 (W3-09A block).

The original suite exercised the parsers but did not assert the four audit
dimensions: documentation per ID, no duplicate implementation of G-0401..G-0403
(or of the G-0404..G-0417 functions), the offline/stdlib boundary and the
non-goals stated in docs/W3_09A.md. It also missed three concrete defects:
G-0409 hid a NON_COMPLIANT status, G-0416 silently truncated a flattened EC2
inventory, and G-0417 rejected a single flow-log line passed as text.

All fixtures are synthetic and in memory; no sample is executed and no test
writes to disk.
"""

import ast
import copy
import json
import pathlib
import unittest
from contextlib import ExitStack
from unittest import mock

from garbage_intel import cloud_audit as ca
from garbage_intel import cloud_posture as cp
from garbage_intel.errors import ValidationError

ROOT = pathlib.Path(__file__).resolve().parents[1]
W3_DOC = (ROOT / "docs" / "W3_09A.md").read_text(encoding="utf-8")
CLOUD_DOC = (ROOT / "docs" / "CLOUD_AUDIT.md").read_text(encoding="utf-8")
SOURCE = (ROOT / "garbage_intel" / "cloud_posture.py").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_09A.md"
# Only the W3-09A part of the merged module; 09b/09c start at this constant.
G0404_REGION = SOURCE.split("_MAX_ITEMS__w3_09b")[0]

IDS = [f"G-{number:04d}" for number in range(401, 418)]
SKIPPED_IDS = IDS[:3]
IMPLEMENTED_IDS = IDS[3:]

IMPLEMENTATIONS = {
    "G-0404": ("default_wildcard_rules", "detect_broad_wildcards"),
    "G-0405": ("compare_iam_policies",),
    "G-0406": ("audit_s3_buckets",),
    "G-0407": ("audit_s3_retention",),
    "G-0408": ("check_lifecycle_retention",),
    "G-0409": ("load_config_report", "compare_config_baseline"),
    "G-0410": ("summarize_securityhub_findings",),
    "G-0411": ("analyze_access_findings",),
    "G-0412": ("catalog_kms_keys",),
    "G-0413": ("check_key_rotation",),
    "G-0414": ("audit_security_groups",),
    "G-0415": ("compare_network_acls",),
    "G-0416": ("audit_ec2_tags",),
    "G-0417": ("load_vpc_flow_logs", "summarize_flows"),
}
SKIPPED_IMPLEMENTATIONS = (
    "load_cloudtrail", "group_by_service", "iam_change_sequence", "expand_iam_policy",
)


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented_in_the_block(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)

    def test_skipped_ids_point_to_cloud_audit(self):
        self.assertIn("**Pulados:**", W3_DOC)
        for identifier in SKIPPED_IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)
                self.assertIn(identifier, CLOUD_DOC)

    def test_audit_document_covers_every_id(self):
        self.assertTrue(AUDIT_DOC.is_file())
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)


class NoDuplicateModuleTests(unittest.TestCase):
    def test_skipped_ids_stay_in_cloud_audit(self):
        defined_here = {
            node.name for node in ast.walk(ast.parse(SOURCE)) if isinstance(node, ast.FunctionDef)
        }
        for name in SKIPPED_IMPLEMENTATIONS:
            with self.subTest(function=name):
                self.assertTrue(callable(getattr(ca, name)))
                self.assertNotIn(name, defined_here)
                if hasattr(cp, name):
                    # expand_iam_policy is imported, never reimplemented.
                    self.assertIs(getattr(cp, name), getattr(ca, name))

    def test_implemented_ids_stay_in_cloud_posture(self):
        for identifier, names in IMPLEMENTATIONS.items():
            for name in names:
                with self.subTest(identifier=identifier, function=name):
                    self.assertTrue(callable(getattr(cp, name)))
                    self.assertFalse(hasattr(ca, name))

    def test_no_second_module_was_created(self):
        for name in ("cloud_posture_09a.py", "cloud_posture_w3_09a.py", "aws_audit.py"):
            with self.subTest(name=name):
                self.assertFalse((ROOT / "garbage_intel" / name).exists())


class OfflineBoundaryTests(unittest.TestCase):
    def test_module_imports_are_stdlib_plus_local_errors(self):
        allowed = {
            "__future__", "cloud_audit", "collections", "collections.abc", "copy",
            "csv", "datetime", "errors", "fnmatch", "gzip", "hashlib", "io",
            "ipaddress", "json", "os", "pathlib", "re", "typing", "zlib",
        }
        imported = set()
        for node in ast.walk(ast.parse(SOURCE)):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_g0404_region_has_no_network_process_or_write_calls(self):
        forbidden_calls = {
            "urlopen", "request", "connect", "system", "popen", "Popen",
            "check_output", "write_text", "write_bytes", "mkdir", "unlink", "rmtree",
        }
        forbidden_names = {"socket", "subprocess", "urllib", "requests", "boto3", "botocore"}
        tree = ast.parse(G0404_REGION)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                self.assertNotIn(name, forbidden_calls, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden name at line {node.lineno}")

    def test_public_functions_open_no_socket_and_write_nothing(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        calls = [
            lambda: cp.default_wildcard_rules(),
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
            lambda: cp.load_vpc_flow_logs([]),
            lambda: cp.summarize_flows([]),
        ]
        guards = [
            mock.patch("socket.socket", side_effect=AssertionError("network access")),
            mock.patch("pathlib.Path.open", side_effect=AssertionError("file open")),
            mock.patch("pathlib.Path.write_text", side_effect=AssertionError("file write")),
            mock.patch("pathlib.Path.write_bytes", side_effect=AssertionError("file write")),
            mock.patch("pathlib.Path.mkdir", side_effect=AssertionError("dir write")),
        ]
        with ExitStack() as stack:
            for guard in guards:
                stack.enter_context(guard)
            for call in calls:
                call()
        self.assertEqual(len(calls), 17)

    def test_all_remote_sources_are_rejected(self):
        source = "https://example.invalid/export.json"
        calls = {
            "G-0404 policy": lambda: cp.detect_broad_wildcards(source),
            "G-0405 before": lambda: cp.compare_iam_policies(source, {"Statement": []}),
            "G-0406": lambda: cp.audit_s3_buckets(source),
            "G-0407": lambda: cp.audit_s3_retention(source),
            "G-0408": lambda: cp.check_lifecycle_retention(source),
            "G-0409 report": lambda: cp.load_config_report(source),
            "G-0409 baseline": lambda: cp.compare_config_baseline([], source),
            "G-0410": lambda: cp.summarize_securityhub_findings(source),
            "G-0411": lambda: cp.analyze_access_findings(source),
            "G-0412": lambda: cp.catalog_kms_keys(source),
            "G-0413": lambda: cp.check_key_rotation(source),
            "G-0414": lambda: cp.audit_security_groups(source),
            "G-0415": lambda: cp.compare_network_acls(source, []),
            "G-0416": lambda: cp.audit_ec2_tags(source),
            "G-0417": lambda: cp.load_vpc_flow_logs(source),
        }
        for label, call in calls.items():
            with self.subTest(source=label), self.assertRaises(ValidationError):
                call()


class NonGoalsTests(unittest.TestCase):
    def test_input_snapshots_are_never_mutated(self):
        policy = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        buckets = [{"Name": "b", "Tags": [{"Key": "Owner", "Value": "ops"}],
                    "VersioningConfiguration": {"Status": "Enabled"}}]
        items = [{"resource_id": "r", "configuration": {"A": 1}}]
        group = [{"GroupId": "sg", "IpPermissions": []}]
        calls = [
            (cp.detect_broad_wildcards, (policy,)),
            (cp.compare_iam_policies, (policy, policy)),
            (cp.audit_s3_buckets, (buckets,)),
            (cp.audit_s3_retention, (buckets,)),
            (cp.check_lifecycle_retention, (buckets,)),
            (cp.load_config_report, (items,)),
            (cp.compare_config_baseline, (items, {"r": {"A": 2}})),
            (cp.summarize_securityhub_findings, ({"Findings": []},)),
            (cp.analyze_access_findings, ([],)),
            (cp.catalog_kms_keys, ([],)),
            (cp.check_key_rotation, ([],)),
            (cp.audit_security_groups, (group,)),
            (cp.compare_network_acls, (group, group)),
            (cp.audit_ec2_tags, (buckets,)),
            (cp.load_vpc_flow_logs, ([],)),
        ]
        for function, arguments in calls:
            with self.subTest(function=function.__name__):
                before = copy.deepcopy(arguments)
                function(*arguments)
                self.assertEqual(arguments, before)

    def test_g0410_drops_free_form_details(self):
        result = cp.summarize_securityhub_findings({"Findings": [{
            "Id": "f", "Title": "t", "Severity": {"Label": "HIGH", "Normalized": 80},
            "Description": "SECRET-DETAIL", "ProductFields": {"SECRET": "SECRET-VALUE"},
            "Resources": [{"Id": "SECRET-ID", "Type": "AWS::EC2::Instance"}],
        }]})
        self.assertNotIn("SECRET", json.dumps(result))

    def test_g0412_does_not_copy_key_material(self):
        result = cp.catalog_kms_keys([{
            "KeyId": "k", "KeyMaterial": "SECRET-MATERIAL", "Secret": "SECRET-VALUE",
            "Policy": {"Statement": []},
        }])
        self.assertNotIn("SECRET", json.dumps(result))

    def test_g0414_ignores_egress_rules(self):
        result = cp.audit_security_groups([{
            "GroupId": "sg",
            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        }])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["groups"][0]["ingress_rules"], 0)

    def test_missing_values_stay_unknown_not_compliant(self):
        self.assertIn("NO_EXPECTED_RETENTION", [
            item["code"] for item in cp.check_lifecycle_retention([{
                "Name": "b", "LifecycleConfiguration": {"Rules": [{"Expiration": {"Days": 1}}]},
            }])["findings"]
        ])
        self.assertIn("ROTATION_STATUS_UNKNOWN", [
            item["code"] for item in cp.check_key_rotation([{"KeyId": "k"}])["findings"]
        ])
        self.assertEqual(
            cp.analyze_access_findings([{"Id": "u", "Status": "ACTIVE"}])["findings"][0]["principal_scope"],
            "unknown",
        )

    def test_non_goals_are_documented(self):
        flattened = " ".join(W3_DOC.split())
        for fragment in (
            "não importa SDK de nuvem", "não lê credenciais", "não abre socket",
            "sem material criptográfico", "Egress não é avaliado", "não altera conta alguma",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(" ".join(fragment.split()), flattened)


class RegressionTests(unittest.TestCase):
    def test_g0409_mixed_compliance_does_not_hide_non_compliant(self):
        report = [{
            "ResourceId": "i-1", "Configuration": {},
            "Compliance": [{"ComplianceType": "NON_COMPLIANT"}, {"ComplianceType": "COMPLIANT"}],
        }]
        self.assertEqual(cp.load_config_report(report)[0]["compliance_status"], "NON_COMPLIANT")
        self.assertIn("NON_COMPLIANT", [
            item["code"] for item in cp.compare_config_baseline(report, {})["findings"]
        ])

    def test_g0409_explicit_status_survives_a_compliance_list(self):
        report = [{
            "ResourceId": "i-1", "Configuration": {}, "ComplianceStatus": "NON_COMPLIANT",
            "Compliance": [{"ComplianceType": "COMPLIANT"}],
        }]
        self.assertEqual(cp.load_config_report(report)[0]["compliance_status"], "NON_COMPLIANT")

    def test_g0416_flattened_inventory_over_limit_raises(self):
        inventory = [{"Reservations": [{"Instances": [
            {"InstanceId": f"i-{index}-{position}", "Tags": []} for position in range(3)
        ]}]} for index in range(10_000)]
        with self.assertRaisesRegex(ValidationError, "too many EC2 resources"):
            cp.audit_ec2_tags(inventory)

    def test_g0417_single_inline_line_is_accepted(self):
        line = "2 10.0.0.1 10.0.0.2 1234 443 6 5 500 1700000000 1700000001 ACCEPT OK"
        records = cp.load_vpc_flow_logs(line)
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]["bytes"], records[0]["action"]), (500, "ACCEPT"))

    def test_g0417_text_with_comment_header_is_accepted(self):
        line = "2 10.0.0.1 10.0.0.2 1234 443 6 5 500 1700000000 1700000001 ACCEPT OK"
        self.assertEqual(len(cp.load_vpc_flow_logs("# header\n" + line)), 1)
        with self.assertRaises(ValidationError):
            cp.load_vpc_flow_logs("https://example.invalid/flow.log")


if __name__ == "__main__":
    unittest.main()
