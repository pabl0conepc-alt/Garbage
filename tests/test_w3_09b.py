"""G-0418..G-0434: offline cloud posture review (catalogue area 09).

All inputs are synthetic and inline, written by the test or passed as parsed
objects. No SDK, credential, socket, cloud account or person is involved.
"""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel.cloud_posture import (
    analyze_cloud_storage_iam,
    analyze_gcp_iam_bindings,
    analyze_nsg_rules,
    assess_cloudwatch_retention,
    catalog_service_principals,
    check_activity_log_retention,
    compare_azure_role_assignments,
    compare_org_policies,
    import_azure_activity_logs,
    import_gcp_audit_logs,
    import_resource_graph_csv,
    inactive_gcp_service_accounts,
    interpret_entra_signins,
    inventory_cloudfront,
    inventory_gcp_firewall,
    map_load_balancer_relations,
    mask_sensitive_fields,
    review_conditional_access,
)
from garbage_intel.errors import ValidationError


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, payload, compressed=False):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(payload).encode("utf-8")
        path.write_bytes(gzip.compress(raw) if compressed else raw)
        return path

    def test_loads_json_gzip_csv_and_directory(self):
        self.write("elb.json", {"LoadBalancers": [{"LoadBalancerName": "a"}]})
        self.write("nested/x.json.gz", {"value": [{"name": "x"}]}, compressed=True)
        (self.root / "rows.csv").write_text(
            "ResourceId,Name,Dependencies\n/subs/s/rg/g/r1,one,\"/subs/s/rg/g/r2\"\n",
            encoding="utf-8",
        )
        (self.root / "notes.txt").write_text("operator note", encoding="utf-8")
        report = map_load_balancer_relations(self.root)
        self.assertEqual(report["summary"]["load_balancers"], 1)
        rows = import_resource_graph_csv(self.root)
        self.assertEqual([item["name"] for item in rows["resources"]], ["one"])

    def test_rejects_remote_paths_bad_json_and_gzip(self):
        with self.assertRaises(ValidationError):
            assess_cloudwatch_retention("https://example.invalid/export.json")
        (self.root / "bad.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValidationError):
            assess_cloudwatch_retention(self.root / "bad.json")
        (self.root / "bad.json.gz").write_bytes(b"\x1f\x8bbroken")
        with self.assertRaises(ValidationError):
            assess_cloudwatch_retention(self.root / "bad.json.gz")

    def test_bare_list_of_parsed_records_is_accepted(self):
        report = assess_cloudwatch_retention([{"logGroupName": "/a", "retentionInDays": 7}])
        self.assertEqual(report["log_groups"][0]["status"], "defined")


class AwsPostureTests(unittest.TestCase):
    def test_g0418_maps_only_declared_relations(self):
        export = {
            "LoadBalancers": [{
                "LoadBalancerArn": "arn:lb/web", "LoadBalancerName": "web",
                "Type": "application", "DNSName": "web.example",
            }],
            "Listeners": [
                {"ListenerArn": "arn:listener/1", "LoadBalancerArn": "arn:lb/web",
                 "Port": 443, "Protocol": "HTTPS",
                 "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg/web"}]},
                {"ListenerArn": "arn:listener/2", "LoadBalancerArn": "arn:lb/ghost", "Port": 80},
            ],
            "TargetGroups": [
                {"TargetGroupArn": "arn:tg/web", "TargetGroupName": "web-tg",
                 "TargetType": "instance", "LoadBalancerArns": ["arn:lb/web"]},
                {"TargetGroupArn": "arn:tg/orphan", "TargetGroupName": "orphan",
                 "LoadBalancerArns": ["arn:lb/ghost"]},
            ],
        }
        result = map_load_balancer_relations(export)
        lb = result["load_balancers"][0]
        self.assertEqual(lb["listener_arns"], ["arn:listener/1"])
        self.assertEqual(lb["target_group_arns"], ["arn:tg/web"])
        self.assertEqual(result["unresolved"]["load_balancer_arns"], ["arn:lb/ghost"])
        self.assertEqual(result["unresolved"]["target_group_load_balancer_arns"], ["arn:lb/ghost"])
        self.assertEqual(result["unresolved"]["target_group_arns"], [])
        self.assertEqual(result["summary"], {"load_balancers": 1, "listeners": 2, "target_groups": 2})
        self.assertTrue(any("arn:lb/ghost" in line for line in result["findings"]))

    def test_g0418_does_not_mutate_input(self):
        export = {"Listeners": [{"ListenerArn": "l1", "DefaultActions": [{"TargetGroupArn": "t1"}]}]}
        map_load_balancer_relations(export)
        self.assertEqual(export["Listeners"][0]["DefaultActions"], [{"TargetGroupArn": "t1"}])

    def test_g0419_separates_distributions_from_cache_policies(self):
        export = {
            "DistributionList": {"Items": [
                {"Id": "D1", "ARN": "arn:d1", "DomainName": "d1.cloudfront.net", "Enabled": True,
                 "Origins": [{"Id": "o1", "DomainName": "origin.example"}],
                 "DefaultCacheBehavior": {"CachePolicyId": "P-MANAGED", "ViewerProtocolPolicy": "redirect"},
                 "CacheBehaviors": [{"PathPattern": "/api/*", "CachePolicyId": "P-CUSTOM"}]},
                {"Id": "D2", "DomainName": "d2.cloudfront.net", "Enabled": False,
                 "DefaultCacheBehavior": {}},
            ]},
            "CachePolicyList": {"Items": [
                {"Id": "P-CUSTOM", "Name": "Custom", "MinTTL": 0, "DefaultTTL": 60, "MaxTTL": 300},
            ]},
        }
        result = inventory_cloudfront(export)
        self.assertEqual([item["id"] for item in result["distributions"]], ["D1", "D2"])
        self.assertEqual([item["id"] for item in result["cache_policies"]], ["P-CUSTOM"])
        self.assertEqual(result["unresolved_cache_policy_ids"], ["P-MANAGED"])
        first = result["distributions"][0]
        self.assertEqual(first["cache_policy_ids"], ["P-CUSTOM", "P-MANAGED"])
        self.assertEqual(first["origins"][0]["domain_name"], "origin.example")
        self.assertTrue(any("P-MANAGED" in line for line in result["findings"]))

    def test_g0420_assesses_retention_states(self):
        export = {"logGroups": [
            {"logGroupName": "/aws/lambda/a"},
            {"logGroupName": "/aws/lambda/b", "retentionInDays": 7},
            {"logGroupName": "/aws/lambda/c", "retentionInDays": 730},
            {"logGroupName": "/aws/lambda/d", "retentionInDays": 0},
        ]}
        result = assess_cloudwatch_retention(export)
        self.assertEqual(
            {item["log_group"]: item["status"] for item in result["log_groups"]},
            {"/aws/lambda/a": "never_expires", "/aws/lambda/b": "defined",
             "/aws/lambda/c": "long_retention", "/aws/lambda/d": "invalid"},
        )
        self.assertEqual(result["summary"]["never_expires"], 1)
        self.assertEqual(len(result["findings"]), 3)


class AzurePostureTests(unittest.TestCase):
    def test_g0421_groups_activity_log_by_resource_and_provider(self):
        export = {"value": [
            {"eventTimestamp": "2026-11-29T10:00:00Z", "resourceProviderValue": "Microsoft.Compute",
             "resourceId": "/subs/s/rg/g/vm1", "operationName": {"value": "Microsoft.Compute/virtualMachines/write"},
             "category": {"value": "Write"}, "status": {"value": "Succeeded"}, "subscriptionId": "s"},
            {"eventTimestamp": "2026-11-29T11:00:00Z", "resourceProviderValue": "Microsoft.Compute",
             "resourceId": "/subs/s/rg/g/vm1", "operationName": {"value": "Microsoft.Compute/virtualMachines/delete"},
             "category": "Action", "caller": "operator-account"},
            {"eventTimestamp": "2026-11-29T12:00:00Z", "resourceProviderValue": "Microsoft.Network",
             "resourceId": "/subs/s/rg/g/nsg1", "operationName": "Microsoft.Network/networkSecurityGroups/write"},
        ]}
        result = import_azure_activity_logs(export)
        self.assertEqual(result["summary"]["total"], 3)
        self.assertEqual(result["by_provider"]["Microsoft.Compute"]["count"], 2)
        self.assertEqual(result["by_resource"]["/subs/s/rg/g/vm1"]["count"], 2)
        self.assertEqual(len(result["by_resource"]["/subs/s/rg/g/vm1"]["operations"]), 2)
        self.assertFalse(result["events"][0]["caller_present"])
        self.assertTrue(result["events"][1]["caller_present"])
        self.assertEqual(result["events"][0]["provider"], "Microsoft.Compute")

    def test_g0422_masks_personal_fields_and_never_emails_them(self):
        record = {
            "id": "1", "createdDateTime": "2026-11-29T10:00:00Z",
            "userPrincipalName": "alice@corp.example", "ipAddress": "203.0.113.7",
            "userAgent": "Mozilla/5.0 (secret-device)",
            "deviceDetail": {"deviceId": "dev-1", "displayName": "alice-laptop"},
            "appDisplayName": "Portal", "resourceDisplayName": "Graph",
            "clientAppUsed": "Browser", "status": {"errorCode": 0, "completionStatus": "success"},
            "riskState": "none", "isInteractive": True,
        }
        result = interpret_entra_signins([record])
        serialised = json.dumps(result, ensure_ascii=False)
        for secret in ("alice@corp.example", "203.0.113.7", "Mozilla/5.0", "alice-laptop", "dev-1"):
            self.assertNotIn(secret, serialised)
        self.assertEqual(result["by_application"], {"Portal": 1})
        self.assertEqual(result["by_status"], {"success": 1})
        self.assertIn("userPrincipalName", result["summary"]["masked_field_names"])
        masked = mask_sensitive_fields(record, extra_fields=["clientAppUsed"])
        self.assertEqual(masked["ipAddress"], "[REDACTED]")
        self.assertEqual(masked["deviceDetail"]["displayName"], "[REDACTED]")
        self.assertEqual(masked["clientAppUsed"], "[REDACTED]")
        self.assertEqual(masked["appDisplayName"], "Portal")

    def test_g0423_reviews_conditional_access_without_auth(self):
        export = {"value": [
            {"id": "p1", "displayName": "Block everything", "state": "enabled",
             "conditions": {"users": {"includeUsers": ["All"]},
                            "applications": {"includeApplications": ["All"]},
                            "locations": {"includeLocations": ["All"]}},
             "grantControls": {"builtInControls": ["block"], "operator": "OR"}},
            {"id": "p2", "displayName": "MFA audit", "state": "enabledForReportingButNotEnforced",
             "conditions": {"users": {"includeUsers": ["Group-A"]},
                            "applications": {"includeApplications": ["app-1"]}},
             "grantControls": {"builtInControls": ["mfa"]}},
            {"id": "p3", "displayName": "Old rule", "state": "disabled",
             "conditions": {}, "grantControls": {}},
        ]}
        result = review_conditional_access(export)
        by_name = {item["display_name"]: item for item in result["policies"]}
        self.assertIn("all_users_all_applications_without_exclusions", by_name["Block everything"]["review_flags"])
        self.assertIn("broad_block", by_name["Block everything"]["review_flags"])
        self.assertIn("report_only", by_name["MFA audit"]["review_flags"])
        self.assertIn("disabled", by_name["Old rule"]["review_flags"])
        self.assertIn("no_declared_grant_control", by_name["Old rule"]["review_flags"])
        self.assertEqual(result["summary"]["enabled"], 1)

    def test_g0424_catalogues_service_principals_and_permissions(self):
        export = {"servicePrincipals": [{
            "id": "sp-1", "appId": "app-1", "displayName": "Automation",
            "servicePrincipalType": "Application", "accountEnabled": True,
            "appRoles": [{"id": "r1", "value": "RoleManagement.ReadWrite.Directory",
                          "displayName": "Directory roles"}],
            "oauth2PermissionScopes": [{"id": "s1", "value": "User.Read"}],
            "requiredResourceAccess": [{"resourceAppId": "graph", "resourceAccess": [{"id": "r2"}]}],
            "appRoleAssignments": [{"principalId": "app-1", "appRoleId": "r3"}],
        }]}
        result = catalog_service_principals(export)
        principal = result["service_principals"][0]
        self.assertEqual(principal["assignment_count"], 1)
        self.assertEqual({item["kind"] for item in result["permissions"]}, {"application", "delegated", "required"})
        self.assertEqual(len(result["high_privilege_hints"]), 1)
        self.assertIn("RoleManagement.ReadWrite.Directory", result["high_privilege_hints"][0])

    def test_g0425_compares_role_assignment_snapshots(self):
        old = [
            {"id": "a1", "principalId": "u1", "roleDefinitionId": "Reader", "scope": "/subs/s"},
            {"id": "a2", "principalId": "u2", "roleDefinitionId": "Reader", "scope": "/subs/s"},
            {"id": "a3", "principalId": "u3", "roleDefinitionId": "Reader", "scope": "/subs/s",
             "condition": "old"},
        ]
        new = [
            {"id": "a1", "principalId": "u1", "roleDefinitionId": "Reader", "scope": "/subs/s"},
            {"id": "a3", "principalId": "u3", "roleDefinitionId": "Reader", "scope": "/subs/s",
             "condition": "new"},
            {"id": "a4", "principalId": "u4", "roleDefinitionId": "Owner", "scope": "/subs/s"},
        ]
        result = compare_azure_role_assignments(old, new)
        self.assertEqual([item["id"] for item in result["added"]], ["a4"])
        self.assertEqual([item["id"] for item in result["removed"]], ["a2"])
        self.assertEqual([item["id"] for item in result["changed"]], ["a3"])
        self.assertEqual(result["changed"][0]["fields"], ["condition"])
        self.assertEqual(result["summary"]["unchanged"], 1)
        self.assertEqual(old[2]["condition"], "old")
        self.assertEqual(new[1]["condition"], "new")

    def test_g0426_analyses_nsg_rules(self):
        export = {"networkSecurityGroups": [{
            "name": "nsg-web",
            "securityRules": [
                {"name": "allow-ssh", "priority": 100, "direction": "Inbound", "access": "Allow",
                 "protocol": "Tcp", "sourceAddressPrefix": "*", "destinationPortRange": "22"},
                {"name": "deny-all", "priority": 4096, "direction": "Inbound", "access": "Deny",
                 "protocol": "*", "sourceAddressPrefixes": ["VirtualNetwork"],
                 "destinationPortRanges": ["*"]},
            ],
        }]}
        result = analyze_nsg_rules(export)
        ssh, deny = result["rules"]
        self.assertEqual(ssh["priority"], 100)
        self.assertIn("broad_inbound_allow", ssh["review_flags"])
        self.assertIn("evaluated_early", ssh["review_flags"])
        self.assertNotIn("broad_inbound_allow", deny["review_flags"])
        self.assertEqual(result["summary"]["broad_inbound_allow"], 1)

    def test_g0427_rebuilds_resource_graph_dependencies_from_csv(self):
        csv_text = (
            "ResourceId,Name,Type,Location,SubscriptionId,ResourceGroup,Dependencies\n"
            "/s/rg/app,app,Microsoft.Web/sites,brazilsouth,s,rg,\"/s/rg/db;/s/rg/missing\"\n"
            "/s/rg/db,db,Microsoft.Sql/servers/databases,brazilsouth,s,rg,\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "graph.csv"
            path.write_text(csv_text, encoding="utf-8")
            result = import_resource_graph_csv(path)
        self.assertEqual(result["summary"]["resources"], 2)
        self.assertEqual(result["by_type"]["Microsoft.Web/sites"], 1)
        self.assertEqual(
            result["edges"],
            [{"from": "/s/rg/app", "to": "/s/rg/db"}, {"from": "/s/rg/app", "to": "/s/rg/missing"}],
        )
        self.assertEqual(result["missing_references"], ["/s/rg/missing"])

    def test_g0428_checks_activity_log_retention_and_diagnostics(self):
        export = {
            "diagnosticSettings": [{
                "name": "diag", "workspaceId": "/ws/1",
                "logs": [
                    {"category": "Administrative", "enabled": True,
                     "retentionPolicy": {"enabled": False, "days": 0}},
                    {"category": "Security", "enabled": True,
                     "retentionPolicy": {"enabled": True, "days": 30}},
                ],
            }],
            "logProfiles": [{"name": "profile", "categories": ["Write", "Delete"],
                             "locations": ["brazilsouth"],
                             "retentionPolicy": {"enabled": True, "days": 365}}],
        }
        result = check_activity_log_retention(export)
        setting = result["settings"][0]
        self.assertTrue(setting["has_administrative"])
        self.assertEqual(setting["categories"][0]["retention"], "indefinite")
        self.assertEqual(result["profiles"][0]["days"], 365)
        self.assertTrue(any("Administrative retention is indefinite" in line for line in result["findings"]))


class GcpPostureTests(unittest.TestCase):
    def test_g0429_groups_audit_logs_by_method_and_type(self):
        export = {"entries": [
            {"timestamp": "2026-11-29T10:00:00Z",
             "protoPayload": {"methodName": "google.cloud.resourcemanager.v3.Projects.GetProject",
                              "serviceName": "resourcemanager.googleapis.com", "resourceName": "projects/p",
                              "authenticationInfo": {"principalEmail": "someone@example.invalid"}}},
            {"timestamp": "2026-11-29T11:00:00Z",
             "protoPayload": {"methodName": "google.cloud.resourcemanager.v3.Projects.GetProject",
                              "serviceName": "resourcemanager.googleapis.com", "resourceName": "projects/q"}},
            {"timestamp": "2026-11-29T12:00:00Z",
             "protoPayload": {"methodName": "google.cloud.storage.v1.Buckets.CreateBucket",
                              "serviceName": "storage.googleapis.com", "resourceName": "projects/p"}},
        ]}
        result = import_gcp_audit_logs(export)
        self.assertEqual(result["by_method_type"], {"Create": 1, "Get": 2})
        self.assertEqual(result["by_method"]["google.cloud.resourcemanager.v3.Projects.GetProject"]["count"], 2)
        self.assertEqual(result["summary"]["principals_present"], 1)
        self.assertNotIn("someone@example.invalid", json.dumps(result))

    def test_g0430_expands_only_documented_role_inheritance(self):
        export = {"bindings": [
            {"role": "roles/owner", "members": ["group:admins"]},
            {"role": "roles/editor", "members": ["user:dev"]},
            {"role": "organizations/1/roles/customRole", "members": ["serviceAccount:sa@p.iam.gserviceaccount.com"]},
        ]}
        result = analyze_gcp_iam_bindings(export, scope="projects/p")
        by_member = result["by_member"]
        self.assertEqual(by_member["group:admins"]["roles"], ["roles/editor", "roles/owner", "roles/viewer"])
        self.assertEqual(by_member["user:dev"]["roles"], ["roles/editor", "roles/viewer"])
        self.assertEqual(
            by_member["serviceAccount:sa@p.iam.gserviceaccount.com"]["roles"],
            ["organizations/1/roles/customRole"],
        )
        self.assertTrue(all(item["scope"] == "projects/p" for item in result["bindings"]))

    def test_g0431_flags_only_accounts_with_a_recency_metric(self):
        export = {
            "serviceAccounts": [
                {"email": "old@p.iam.gserviceaccount.com", "uniqueId": "1", "disabled": False},
                {"email": "new@p.iam.gserviceaccount.com", "uniqueId": "2", "disabled": False},
                {"email": "unknown@p.iam.gserviceaccount.com", "uniqueId": "3", "disabled": False},
            ],
            "serviceAccountLastUsed": [
                {"serviceAccountEmail": "old@p.iam.gserviceaccount.com", "lastUsedTime": "2026-01-01T00:00:00Z"},
                {"serviceAccountEmail": "new@p.iam.gserviceaccount.com", "lastUsedTime": "2026-11-28T00:00:00Z"},
            ],
        }
        result = inactive_gcp_service_accounts(export, reference_date="2026-11-29", threshold_days=90)
        by_email = {item["email"]: item for item in result["accounts"]}
        self.assertEqual(by_email["old@p.iam.gserviceaccount.com"]["status"], "inactive")
        self.assertEqual(by_email["new@p.iam.gserviceaccount.com"]["status"], "active")
        self.assertEqual(by_email["unknown@p.iam.gserviceaccount.com"]["status"], "unknown")
        self.assertIsNone(by_email["unknown@p.iam.gserviceaccount.com"]["last_used"])
        self.assertEqual([item["email"] for item in result["inactive"]], ["old@p.iam.gserviceaccount.com"])
        self.assertEqual(result["summary"]["unknown"], 1)
        with self.assertRaises(ValidationError):
            inactive_gcp_service_accounts(export, threshold_days=-1)

    def test_g0432_compares_org_policies_between_scopes(self):
        export = [
            {"projectId": "proj-a", "policies": [
                {"constraint": "constraints/compute.disableSerialPortAccess",
                 "booleanPolicy": {"enforced": True}},
                {"constraint": "constraints/iam.allowedPolicyMemberDomains",
                 "listPolicy": {"allowedValues": ["C123"]}},
            ]},
            {"folderId": "folder-1", "policies": [
                {"constraint": "constraints/compute.disableSerialPortAccess",
                 "booleanPolicy": {"enforced": False}},
            ]},
        ]
        result = compare_org_policies(export)
        entry = result["by_constraint"]["constraints/compute.disableSerialPortAccess"]
        self.assertTrue(entry["divergent"])
        self.assertFalse(result["by_constraint"]["constraints/iam.allowedPolicyMemberDomains"]["divergent"])
        self.assertEqual(result["summary"]["divergent_constraints"], 1)
        self.assertEqual(len(result["differences"][0]["variants"]), 2)

    def test_g0433_inventories_firewall_rules(self):
        export = {"firewalls": [
            {"name": "ssh-world", "id": "1", "network": "https://x/networks/default",
             "direction": "INGRESS", "priority": 1000, "action": "allow",
             "sourceRanges": ["0.0.0.0/0"],
             "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
            {"name": "internal", "id": "2", "network": "https://x/networks/default",
             "direction": "INGRESS", "priority": 65534, "action": "allow",
             "sourceRanges": ["10.0.0.0/8"], "targetTags": ["web"],
             "allowed": [{"IPProtocol": "tcp", "ports": ["8080"]}]},
            {"name": "disabled", "id": "3", "network": "https://x/networks/default",
             "direction": "INGRESS", "priority": 500, "action": "deny", "disabled": True},
        ]}
        result = inventory_gcp_firewall(export)
        self.assertEqual([item["name"] for item in result["rules"]], ["disabled", "ssh-world", "internal"])
        first = result["rules"][0]
        self.assertEqual(first["network"], "default")
        self.assertIn("disabled", first["review_flags"])
        ssh = result["rules"][1]
        self.assertIn("broad_ingress_allow", ssh["review_flags"])
        self.assertNotIn("broad_ingress_allow", result["rules"][2]["review_flags"])
        self.assertEqual(result["summary"]["broad_ingress_allow"], 1)

    def test_g0434_analyses_bucket_iam_and_uniform_access(self):
        export = {"buckets": [
            {"name": "public-bucket", "location": "BR", "storageClass": "STANDARD",
             "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}},
             "acl": [{"entity": "allUsers", "role": "READER"}],
             "iamPolicy": {"bindings": [{"role": "roles/storage.objectViewer",
                                         "members": ["allUsers", "group:team@example.invalid"]}]}},
            {"name": "legacy-bucket", "location": "US",
             "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}},
             "acl": [{"entity": "user-a", "role": "OWNER"}],
             "bindings": [{"role": "roles/storage.admin", "members": ["serviceAccount:sa@p.iam.gserviceaccount.com"]}]},
        ]}
        result = analyze_cloud_storage_iam(export)
        by_name = {item["name"]: item for item in result["buckets"]}
        public = by_name["public-bucket"]
        legacy = by_name["legacy-bucket"]
        self.assertEqual(public["public_members"], ["allUsers"])
        self.assertIn("acl_present_but_ignored", public["review_flags"])
        self.assertIn("legacy_acl_entries", legacy["review_flags"])
        self.assertEqual(result["public_buckets"], ["public-bucket"])
        self.assertEqual(result["summary"], {"total": 2, "uniform_enabled": 1, "uniform_disabled": 1, "public": 1})


if __name__ == "__main__":
    unittest.main()
