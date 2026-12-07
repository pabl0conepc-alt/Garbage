"""Testes do lote I01 (grupo I): nuvem, containers, código e SBOM.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede
(todos os módulos do lote são offline, leem apenas exports).
"""

import json
import unittest
from datetime import datetime, timedelta, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import cloud_posture_cand_i1 as cp
from garbage_intel.modules import multi_cloud_audit as mc

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


def iso(days_from_now):
    """Data ISO a N dias de NOW."""
    return (NOW + timedelta(days=days_from_now)).isoformat().replace("+00:00", "Z")


class AwsStorageTest(unittest.TestCase):
    def test_ebs_unencrypted_flagged(self):
        out = cp.audit_ebs_encryption(
            {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False, "State": "in-use"},
                         {"VolumeId": "vol-2", "Encrypted": True}]}
        )
        self.assertEqual(out["checked"], 2)
        self.assertEqual([f["resource"] for f in out["findings"]], ["vol-1"])
        self.assertEqual(out["findings"][0]["severity"], "alta")

    def test_ebs_all_encrypted_clean(self):
        out = cp.audit_ebs_encryption([{"VolumeId": "vol-1", "Encrypted": True}])
        self.assertEqual(out["findings"], [])

    def test_ebs_invalid_export_raises(self):
        with self.assertRaises(ValidationError):
            cp.audit_ebs_encryption(123)

    def test_ebs_json_string_input(self):
        out = cp.audit_ebs_encryption(json.dumps([{"VolumeId": "vol-9", "Encrypted": False}]))
        self.assertEqual(len(out["findings"]), 1)

    def test_rds_public_flagged(self):
        out = cp.audit_rds_public_access(
            {"DBInstances": [{"DBInstanceIdentifier": "db-1", "PubliclyAccessible": True, "Engine": "postgres"},
                             {"DBInstanceIdentifier": "db-2", "PubliclyAccessible": False}]}
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["db-1"])

    def test_rds_encryption_flagged(self):
        out = cp.audit_rds_encryption(
            [{"DBInstanceIdentifier": "db-1", "StorageEncrypted": False}]
        )
        self.assertEqual(len(out["findings"]), 1)
        out2 = cp.audit_rds_encryption([{"DBInstanceIdentifier": "db-1", "StorageEncrypted": True}])
        self.assertEqual(out2["findings"], [])

    def test_rds_invalid_json_raises(self):
        with self.assertRaises(ValidationError):
            cp.audit_rds_public_access("{não json")

    def test_efs_unencrypted_flagged(self):
        out = cp.audit_efs_encryption({"FileSystems": [{"FileSystemId": "fs-1", "Encrypted": False}]})
        self.assertEqual(len(out["findings"]), 1)

    def test_fsx_no_kms_flagged(self):
        out = cp.audit_fsx_encryption([{"FileSystemId": "fsx-1", "FileSystemType": "LUSTRE"}])
        self.assertEqual(len(out["findings"]), 1)
        out2 = cp.audit_fsx_encryption([{"FileSystemId": "fsx-1", "KmsKeyId": "key-1"}])
        self.assertEqual(out2["findings"], [])


class AwsComputeTest(unittest.TestCase):
    def test_lambda_env_secret_by_name(self):
        out = cp.audit_lambda_env_secrets(
            {"Functions": [{"FunctionName": "fn-1", "Environment": {"Variables": {"DB_PASSWORD": "x", "REGION": "us-east-1"}}}]}
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["findings"][0]["detail"], "variable=DB_PASSWORD pattern=secret_name")
        self.assertNotIn("x", json.dumps(out["findings"]))

    def test_lambda_env_secret_by_value(self):
        out = cp.audit_lambda_env_secrets(
            [{"FunctionName": "fn-1", "Environment": {"Variables": {"KEY_ID": "AKIAIOSFODNN7EXAMPLE"}}}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertIn("aws_access_key_id", out["findings"][0]["detail"])

    def test_lambda_env_clean(self):
        out = cp.audit_lambda_env_secrets(
            [{"FunctionName": "fn-1", "Environment": {"Variables": {"REGION": "us-east-1"}}}]
        )
        self.assertEqual(out["findings"], [])

    def test_lambda_public_url_flagged(self):
        out = cp.audit_lambda_public_urls(
            [{"FunctionName": "fn-1", "FunctionUrlConfig": {"AuthType": "NONE", "FunctionUrl": "https://x.lambda-url.us-east-1.on.aws/"}},
             {"FunctionName": "fn-2", "FunctionUrlConfig": {"AuthType": "AWS_IAM"}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["fn-1"])

    def test_api_gateway_none_auth_flagged(self):
        out = cp.audit_api_gateway_auth(
            [{"RestApiId": "api-1", "Path": "/x", "ResourceMethods": {
                "GET": {"authorizationType": "NONE"},
                "OPTIONS": {"authorizationType": "NONE"},
                "POST": {"authorizationType": "AWS_IAM"}}}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertIn("GET", out["findings"][0]["resource"])

    def test_api_gateway_no_methods_clean(self):
        out = cp.audit_api_gateway_auth([{"RestApiId": "api-1", "Path": "/x"}])
        self.assertEqual(out["findings"], [])

    def test_ecs_privileged_flagged(self):
        out = cp.audit_ecs_task_privilege(
            [{"TaskDefinitionArn": "arn:task/1", "ContainerDefinitions": [
                {"Name": "app", "Privileged": False},
                {"Name": "side", "Privileged": True}]}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertIn("side", out["findings"][0]["detail"])

    def test_codebuild_privileged_flagged(self):
        out = cp.audit_codebuild_privilege(
            [{"Name": "build-1", "Environment": {"PrivilegedMode": True}},
             {"Name": "build-2", "Environment": {"PrivilegedMode": False}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["build-1"])

    def test_emr_master_public_flagged(self):
        out = cp.audit_emr_public(
            [{"Id": "j-1", "Name": "c1", "MasterPublicDnsName": "ec2-1.compute.amazonaws.com"},
             {"Id": "j-2", "Name": "c2", "MasterPublicDnsName": ""}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["j-1"])

    def test_workspaces_no_key_flagged(self):
        out = cp.audit_workspaces_encryption(
            [{"WorkspaceId": "ws-1"}, {"WorkspaceId": "ws-2", "VolumeEncryptionKey": "key-1", "RootVolumeEncryptionEnabled": True}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["ws-1"])


class AwsSecurityTest(unittest.TestCase):
    def test_waf_no_rules_flagged(self):
        out = cp.audit_waf_rule_coverage({"WebACLs": [{"Name": "acl-1", "Rules": []}]})
        self.assertEqual(len(out["findings"]), 1)

    def test_waf_managed_rule_clean(self):
        out = cp.audit_waf_rule_coverage(
            [{"Name": "acl-1", "Rules": [{"Name": "r", "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS"}}}]}]
        )
        self.assertEqual(out["findings"], [])

    def test_waf_custom_only_flagged(self):
        out = cp.audit_waf_rule_coverage(
            [{"Name": "acl-1", "Rules": [{"Name": "r", "Statement": {"ByteMatchStatement": {}}}]}]
        )
        self.assertIn("sem regra gerenciada", out["findings"][0]["issue"])

    def test_scp_wildcard_flagged(self):
        content = json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        out = cp.audit_organizations_scp([{"Name": "scp-1", "Content": content}])
        self.assertEqual(len(out["findings"]), 1)

    def test_scp_narrow_clean(self):
        content = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
        out = cp.audit_organizations_scp([{"Name": "scp-1", "Content": content}])
        self.assertEqual(out["findings"], [])

    def test_scp_invalid_content_skipped(self):
        out = cp.audit_organizations_scp([{"Name": "scp-1", "Content": "{inválido"}])
        self.assertEqual(out["findings"], [])

    def test_cloudtrail_gap_flagged(self):
        out = cp.audit_cloudtrail_gaps(
            {"Trails": [{"Name": "t1", "HomeRegion": "us-east-1", "IsLogging": True, "IsMultiRegionTrail": False},
                        {"Name": "t2", "HomeRegion": "eu-west-1", "IsLogging": False, "IsMultiRegionTrail": False}]}
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["eu-west-1"])

    def test_cloudtrail_multi_region_covers(self):
        out = cp.audit_cloudtrail_gaps(
            [{"Name": "t1", "HomeRegion": "us-east-1", "IsLogging": True, "IsMultiRegionTrail": True},
             {"Name": "t2", "HomeRegion": "eu-west-1", "IsLogging": False}]
        )
        self.assertEqual(out["findings"], [])

    def test_cloudtrail_empty_flagged(self):
        out = cp.audit_cloudtrail_gaps([])
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["findings"][0]["resource"], "conta")

    def test_guardduty_summary(self):
        out = cp.audit_guardduty_export_findings(
            {"Findings": [
                {"Id": "f1", "Severity": 8.5, "Title": "Trojan", "Type": "Trojan:EC2/X", "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-1"}}},
                {"Id": "f2", "Severity": 2.0, "Title": "Info", "Type": "Info:X", "Resource": {"ResourceType": "AccessKey"}},
                {"Id": "f3", "Severity": 9.5, "Title": "Crit", "Type": "Backdoor:X", "Resource": {"ResourceType": "Instance"}}]}
        )
        self.assertEqual(out["checked"], 3)
        self.assertEqual(out["summary"]["by_severity"], {"alta": 1, "baixa": 1, "crítica": 1})
        self.assertEqual(out["by_resource_type"], {"Instance": 2, "AccessKey": 1})

    def test_guardduty_empty_clean(self):
        out = cp.audit_guardduty_export_findings([])
        self.assertEqual(out["findings"], [])

    def test_vpc_endpoints_missing_flagged(self):
        out = cp.audit_vpc_endpoints(
            [{"ServiceName": "com.amazonaws.us-east-1.s3"}],
            required_services=["s3", "kms"],
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["kms"])

    def test_vpc_endpoints_all_present_clean(self):
        out = cp.audit_vpc_endpoints(
            [{"ServiceName": "com.amazonaws.us-east-1.s3"},
             {"ServiceName": "com.amazonaws.us-east-1.kms"}],
            required_services=["s3", "kms"],
        )
        self.assertEqual(out["findings"], [])

    def test_secrets_rotation_disabled_flagged(self):
        out = cp.audit_secrets_manager_rotation(
            [{"Name": "s1", "RotationEnabled": False}, {"Name": "s2", "RotationEnabled": True, "LastRotatedDate": iso(-10)}],
            now=NOW,
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["s1"])

    def test_secrets_rotation_stale_flagged(self):
        out = cp.audit_secrets_manager_rotation(
            [{"Name": "s1", "RotationEnabled": True, "LastRotatedDate": iso(-200)}],
            max_age_days=90, now=NOW,
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["findings"][0]["severity"], "média")

    def test_ssm_patch_flagged(self):
        out = cp.audit_ssm_patch_compliance(
            [{"InstanceId": "i-1", "MissingCount": 3, "FailedCount": 0},
             {"InstanceId": "i-2", "MissingCount": 0, "FailedCount": 0},
             {"InstanceId": "i-3", "MissingCount": "x", "FailedCount": 0}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["i-1"])

    def test_ecr_scan_flagged(self):
        out = cp.audit_ecr_image_scan(
            [{"RepositoryName": "r1", "ImageScanningConfiguration": {"ScanOnPush": False}},
             {"RepositoryName": "r2", "ImageScanningConfiguration": {"ScanOnPush": True}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["r1"])


class AwsDataTest(unittest.TestCase):
    def test_route53_txt_secret_flagged(self):
        out = cp.audit_route53_public_zones(
            [{"Name": "x.example.com.", "Type": "TXT", "ResourceRecords": [{"Value": "\"api_key=AKIAIOSFODNN7EXAMPLE\""}]},
             {"Name": "y.example.com.", "Type": "TXT", "ResourceRecords": [{"Value": "\"v=spf1 -all\""}]},
             {"Name": "z.example.com.", "Type": "A", "ResourceRecords": [{"Value": "1.2.3.4"}]}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(out["findings"]))

    def test_acm_expiring_flagged(self):
        out = cp.audit_acm_cert_expiry(
            [{"CertificateArn": "arn:cert/1", "DomainName": "a.com", "NotAfter": iso(10)},
             {"CertificateArn": "arn:cert/2", "DomainName": "b.com", "NotAfter": iso(400)}],
            days=30, now=NOW,
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["arn:cert/1"])

    def test_acm_expired_high_severity(self):
        out = cp.audit_acm_cert_expiry(
            [{"CertificateArn": "arn:cert/1", "NotAfter": iso(-5)}], now=NOW
        )
        self.assertEqual(out["findings"][0]["severity"], "alta")

    def test_acm_no_date_ignored(self):
        out = cp.audit_acm_cert_expiry([{"CertificateArn": "arn:cert/1"}], now=NOW)
        self.assertEqual(out["findings"], [])

    def test_sns_sqs_no_kms_flagged(self):
        out = cp.audit_sns_sqs_encryption(
            [{"TopicArn": "arn:sns:t1"}, {"QueueUrl": "https://q/q1", "KmsMasterKeyId": "k1"}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertIn("SNS", out["findings"][0]["issue"])

    def test_dynamodb_pitr_flagged(self):
        out = cp.audit_dynamodb_pitr(
            [{"TableName": "t1", "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}},
             {"TableName": "t2", "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED"}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["t1"])

    def test_elasticache_no_auth_flagged(self):
        out = cp.audit_elasticache_auth(
            [{"CacheClusterId": "c1", "AuthTokenEnabled": False, "TransitEncryptionEnabled": False},
             {"CacheClusterId": "c2", "AuthTokenEnabled": True, "TransitEncryptionEnabled": True}]
        )
        self.assertEqual(len(out["findings"]), 2)
        self.assertTrue(all(f["resource"] == "c1" for f in out["findings"]))

    def test_redshift_public_flagged(self):
        out = cp.audit_redshift_public(
            [{"ClusterIdentifier": "rs-1", "PubliclyAccessible": True}]
        )
        self.assertEqual(len(out["findings"]), 1)

    def test_kinesis_no_encryption_flagged(self):
        out = cp.audit_kinesis_encryption(
            [{"StreamName": "s1", "StreamDescription": {"EncryptionType": "NONE"}},
             {"StreamName": "s2", "EncryptionType": "KMS"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["s1"])

    def test_msk_public_flagged(self):
        out = cp.audit_msk_public(
            [{"ClusterName": "msk-1", "BrokerNodeGroupInfo": {"ConnectivityInfo": {"PublicAccess": {"Type": "SERVICE_PROVIDED_EIPS"}}}},
             {"ClusterName": "msk-2", "PublicAccess": False}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["msk-1"])

    def test_opensearch_open_policy_flagged(self):
        policy = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "es:*"}]})
        out = cp.audit_opensearch_access(
            [{"DomainName": "d1", "AccessPolicies": policy, "AdvancedSecurityOptions": {"Enabled": True}}]
        )
        self.assertEqual(len(out["findings"]), 1)

    def test_opensearch_no_fine_grained_flagged(self):
        out = cp.audit_opensearch_access(
            [{"DomainName": "d1", "AccessPolicies": "{}", "AdvancedSecurityOptions": {"Enabled": False}}]
        )
        self.assertEqual(len(out["findings"]), 1)

    def test_sagemaker_root_flagged(self):
        out = cp.audit_sagemaker_notebooks(
            [{"NotebookInstanceName": "nb-1", "RootAccess": "Enabled", "DirectInternetAccess": "Disabled"},
             {"NotebookInstanceName": "nb-2", "RootAccess": "Disabled", "DirectInternetAccess": "Disabled"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["nb-1"])

    def test_eventbridge_no_targets_flagged(self):
        out = cp.audit_eventbridge_rules(
            [{"Name": "r1", "State": "ENABLED", "Targets": []},
             {"Name": "r2", "State": "ENABLED", "Targets": [{"Id": "t1"}]}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["r1"])

    def test_cognito_no_mfa_flagged(self):
        out = cp.audit_cognito_user_pools(
            [{"Name": "p1", "MfaConfiguration": "OFF"}, {"Name": "p2", "MfaConfiguration": "ON"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["p1"])

    def test_appsync_no_expiry_flagged(self):
        out = cp.audit_appsync_api_keys([{"Id": "k1"}, {"Id": "k2", "Expires": iso(30)}], now=NOW)
        self.assertEqual([f["resource"] for f in out["findings"]], ["k1"])

    def test_appsync_expired_flagged(self):
        out = cp.audit_appsync_api_keys([{"Id": "k1", "Expires": iso(-1)}], now=NOW)
        self.assertIn("vencida", out["findings"][0]["issue"])

    def test_transfer_public_flagged(self):
        out = cp.audit_transfer_servers(
            [{"ServerId": "s-1", "EndpointType": "PUBLIC"}, {"ServerId": "s-2", "EndpointType": "VPC"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["s-1"])

    def test_direct_connect_no_redundancy_flagged(self):
        out = cp.audit_direct_connect_routes(
            [{"ConnectionId": "dx-1", "Location": "EqDC2"}, {"ConnectionId": "dx-2", "Location": "EqDC2"},
             {"ConnectionId": "dx-3", "Location": "EqSP1"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["EqSP1"])

    def test_transit_gateway_propagated_flagged(self):
        out = cp.audit_transit_gateway_routes(
            [{"TransitGatewayRouteTableId": "tgw-rtb-1", "DestinationCidrBlock": "0.0.0.0/0", "Type": "propagated"},
             {"TransitGatewayRouteTableId": "tgw-rtb-1", "DestinationCidrBlock": "0.0.0.0/0", "Type": "static"}]
        )
        self.assertEqual(len(out["findings"]), 1)

    def test_backup_uncovered_flagged(self):
        out = cp.audit_backup_vault_coverage(
            [{"ResourceArn": "arn:res/1"}, {"ResourceArn": "arn:res/2"}],
            [{"BackupPlanName": "p1", "Resources": ["arn:res/1"]}],
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["arn:res/2"])

    def test_backup_dict_form(self):
        out = cp.audit_backup_vault_coverage(
            {"Resources": [{"ResourceArn": "arn:res/1"}], "BackupPlans": [{"Selections": [{"Resources": ["arn:res/1"]}]}]}
        )
        self.assertEqual(out["findings"], [])

    def test_shield_unprotected_flagged(self):
        out = cp.audit_shield_protection(
            [{"ResourceArn": "arn:res/1"}, {"ResourceArn": "arn:res/2"}],
            [{"ResourceArn": "arn:res/1"}],
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["arn:res/2"])

    def test_glue_password_flagged_no_value(self):
        out = cp.audit_glue_connections(
            [{"Name": "c1", "ConnectionProperties": {"USERNAME": "u", "PASSWORD": "segredo123"}}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertNotIn("segredo123", json.dumps(out["findings"]))

    def test_glue_clean(self):
        out = cp.audit_glue_connections([{"Name": "c1", "ConnectionProperties": {"HOST": "db.internal"}}])
        self.assertEqual(out["findings"], [])

    def test_step_functions_no_logging_flagged(self):
        out = cp.audit_step_functions_logging(
            [{"Name": "sm-1"}, {"Name": "sm-2", "LoggingConfiguration": {"Level": "ALL"}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["sm-1"])

    def test_step_functions_logging_off_flagged(self):
        out = cp.audit_step_functions_logging(
            [{"Name": "sm-1", "LoggingConfiguration": {"Level": "OFF"}}]
        )
        self.assertEqual(len(out["findings"]), 1)


class AzureTest(unittest.TestCase):
    def test_key_vault_allow_flagged(self):
        out = cp.audit_azure_key_vault_access(
            [{"Name": "kv-1", "Properties": {"networkAcls": {"defaultAction": "Allow"}}},
             {"Name": "kv-2", "Properties": {"networkAcls": {"defaultAction": "Deny"}}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["kv-1"])

    def test_storage_public_flagged(self):
        out = cp.audit_azure_storage_public(
            [{"Name": "st-1", "Properties": {"allowBlobPublicAccess": True}}]
        )
        self.assertEqual(len(out["findings"]), 1)

    def test_sql_firewall_open_flagged(self):
        out = cp.audit_azure_sql_firewall(
            [{"Name": "fw-1", "Properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}},
             {"Name": "fw-2", "Properties": {"startIpAddress": "10.0.0.1", "endIpAddress": "10.0.0.5"}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["fw-1"])

    def test_aks_no_rbac_flagged(self):
        out = cp.audit_azure_aks_rbac(
            [{"Name": "aks-1", "Properties": {}},
             {"Name": "aks-2", "Properties": {"aadProfile": {"enableAzureRBAC": True}}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["aks-1"])

    def test_functions_no_auth_flagged(self):
        out = cp.audit_azure_functions_auth(
            [{"Name": "fa-1", "Properties": {"siteAuthEnabled": False}},
             {"Name": "fa-2", "Properties": {"siteAuthEnabled": True}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["fa-1"])

    def test_functions_anonymous_action_flagged(self):
        out = cp.audit_azure_functions_auth(
            [{"Name": "fa-1", "Properties": {"siteAuthEnabled": True, "unauthenticatedClientAction": "AllowAnonymous"}}]
        )
        self.assertEqual(len(out["findings"]), 1)

    def test_cosmos_local_auth_flagged(self):
        out = cp.audit_azure_cosmos_keys(
            [{"Name": "cos-1", "Properties": {"disableLocalAuth": False}},
             {"Name": "cos-2", "Properties": {"disableLocalAuth": True}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["cos-1"])

    def test_defender_free_flagged(self):
        out = cp.audit_azure_defender_coverage(
            [{"Name": "sub-1", "Properties": {"pricingTier": "Free"}},
             {"Name": "sub-2", "Properties": {"pricingTier": "Standard"}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["sub-1"])

    def test_monitor_critical_without_alert_flagged(self):
        out = cp.audit_azure_monitor_alerts(
            [{"Id": "/subs/1/kv-1", "Name": "kv-1", "Type": "Microsoft.KeyVault/vaults"},
             {"Id": "/subs/1/vm-1", "Name": "vm-1", "Type": "Microsoft.Compute/virtualMachines"}],
            [{"Scopes": ["/subs/1/vm-1"]}],
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["kv-1"])

    def test_monitor_alerted_clean(self):
        out = cp.audit_azure_monitor_alerts(
            [{"Id": "/subs/1/kv-1", "Name": "kv-1", "Type": "Microsoft.KeyVault/vaults"}],
            [{"Scopes": ["/subs/1/kv-1"]}],
        )
        self.assertEqual(out["findings"], [])

    def test_app_service_tls_flagged(self):
        out = cp.audit_azure_app_service_tls(
            [{"Name": "app-1", "Properties": {"minTlsVersion": "1.0"}},
             {"Name": "app-2", "Properties": {"minTlsVersion": "1.2"}},
             {"Name": "app-3", "Properties": {"minTlsVersion": "x"}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["app-1"])

    def test_vnet_peering_transit_flagged(self):
        out = cp.audit_azure_vnet_peering(
            [{"Name": "peer-1", "Properties": {"allowGatewayTransit": True}},
             {"Name": "peer-2", "Properties": {"allowGatewayTransit": False}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["peer-1"])


class GcpTest(unittest.TestCase):
    def test_cloud_run_public_flagged(self):
        out = cp.audit_gcp_cloud_run_public(
            [{"Name": "svc-1", "IamPolicy": {"Bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}},
             {"Name": "svc-2", "IamPolicy": {"Bindings": [{"role": "roles/run.invoker", "members": ["user:a@b.com"]}]}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["svc-1"])

    def test_gke_no_shielded_flagged(self):
        out = cp.audit_gcp_gke_shielded(
            [{"Name": "np-1", "Config": {"shieldedInstanceConfig": {"enableSecureBoot": False, "enableIntegrityMonitoring": True}}},
             {"Name": "np-2", "Config": {"shieldedInstanceConfig": {"enableSecureBoot": True, "enableIntegrityMonitoring": True}}}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["np-1"])

    def test_bigquery_public_flagged(self):
        out = cp.audit_gcp_bigquery_public(
            [{"DatasetId": "ds-1", "Access": [{"specialGroup": "allAuthenticatedUsers"}]},
             {"DatasetId": "ds-2", "Access": [{"role": "READER", "userByEmail": "a@b.com"}]}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["ds-1"])

    def test_pubsub_no_cmek_flagged(self):
        out = cp.audit_gcp_pubsub_encryption(
            [{"Name": "t1"}, {"Name": "t2", "KmsKeyName": "projects/p/k/cryptoKeys/k1"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["t1"])

    def test_cloud_functions_ingress_flagged(self):
        out = cp.audit_gcp_cloud_functions_ingress(
            [{"Name": "fn-1", "IngressSettings": "ALLOW_ALL"},
             {"Name": "fn-2", "IngressSettings": "ALLOW_INTERNAL_ONLY"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["fn-1"])

    def test_artifact_registry_no_scan_flagged(self):
        out = cp.audit_gcp_artifact_registry_scan(
            [{"Name": "repo-1"}, {"Name": "repo-2", "VulnerabilityScanningEnabled": True}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["repo-1"])

    def test_vpc_sc_outside_flagged(self):
        out = cp.audit_gcp_vpc_sc_perimeters(
            [{"ProjectId": "p-1"}, {"ProjectId": "p-2"}],
            [{"Name": "per-1", "Resources": ["projects/123", "projects/p-1"]}],
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["p-2"])

    def test_vpc_sc_dict_form(self):
        out = cp.audit_gcp_vpc_sc_perimeters(
            {"Projects": [{"ProjectId": "p-1"}], "Perimeters": [{"Status": {"Resources": ["projects/p-1"]}}]}
        )
        self.assertEqual(out["findings"], [])

    def test_kms_no_rotation_flagged(self):
        out = cp.audit_gcp_kms_rotation([{"Name": "k1"}, {"Name": "k2", "RotationPeriod": "7776000s"}])
        self.assertEqual([f["resource"] for f in out["findings"]], ["k1"])

    def test_kms_long_rotation_flagged(self):
        out = cp.audit_gcp_kms_rotation([{"Name": "k1", "RotationPeriod": "31536000s"}], max_rotation_days=90)
        self.assertEqual(len(out["findings"]), 1)

    def test_compute_external_ip_flagged(self):
        out = cp.audit_gcp_compute_external_ip(
            [{"Name": "vm-1", "NetworkInterfaces": [{"accessConfigs": [{"natIP": "34.1.2.3"}]}]},
             {"Name": "vm-2", "NetworkInterfaces": [{"accessConfigs": [{}]}]}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["vm-1"])

    def test_sql_public_ip_flagged(self):
        out = cp.audit_gcp_sql_public_ip(
            [{"Name": "sql-1", "Settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}},
             {"Name": "sql-2", "Settings": {"ipConfiguration": {"ipv4Enabled": False}}}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["findings"][0]["severity"], "alta")

    def test_sql_public_ip_no_open_network_medium(self):
        out = cp.audit_gcp_sql_public_ip(
            [{"Name": "sql-1", "Settings": {"ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "10.0.0.0/8"}]}}}]
        )
        self.assertEqual(out["findings"][0]["severity"], "média")


class OciTest(unittest.TestCase):
    def test_object_storage_public_flagged(self):
        out = cp.audit_oci_object_storage_public(
            [{"Name": "b1", "PublicAccessType": "ObjectRead"},
             {"Name": "b2", "PublicAccessType": "NoPublicAccess"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["b1"])

    def test_compute_public_ip_flagged(self):
        out = cp.audit_oci_compute_public_ip(
            [{"DisplayName": "vm-1", "PublicIp": "129.1.2.3"}, {"DisplayName": "vm-2"}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["vm-1"])

    def test_vcn_security_list_flagged(self):
        out = cp.audit_oci_vcn_security_lists(
            [{"DisplayName": "sl-1", "IngressSecurityRules": [
                {"Source": "0.0.0.0/0", "Protocol": "all"}]},
             {"DisplayName": "sl-2", "IngressSecurityRules": [
                {"Source": "10.0.0.0/8", "Protocol": "6", "TcpOptions": {"DestinationPortRange": {"min": 22, "max": 22}}}]}]
        )
        self.assertEqual([f["resource"] for f in out["findings"]], ["sl-1"])

    def test_iam_password_policy_weak_flagged(self):
        out = cp.audit_oci_iam_password_policy(
            [{"MinimumPasswordLength": 8, "IsLowercaseCharactersRequired": True,
              "IsUppercaseCharactersRequired": False, "IsNumericCharactersRequired": True,
              "IsSpecialCharactersRequired": False}]
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertIn("min_length=8", out["findings"][0]["detail"])

    def test_iam_password_policy_strong_clean(self):
        out = cp.audit_oci_iam_password_policy(
            [{"MinimumPasswordLength": 14, "IsLowercaseCharactersRequired": True,
              "IsUppercaseCharactersRequired": True, "IsNumericCharactersRequired": True,
              "IsSpecialCharactersRequired": True}]
        )
        self.assertEqual(out["findings"], [])

    def test_audit_retention_low_flagged(self):
        out = cp.audit_oci_audit_retention([{"CompartmentId": "ocid1.tenancy..x", "RetentionPeriodDays": 90}])
        self.assertEqual(len(out["findings"]), 1)

    def test_audit_retention_ok_clean(self):
        out = cp.audit_oci_audit_retention(
            [{"CompartmentId": "ocid1.tenancy..x", "RetentionPeriodDays": 365}], min_days=90
        )
        self.assertEqual(out["findings"], [])


class MultiCloudTest(unittest.TestCase):
    def test_compare_only_in_a(self):
        out = mc.compare_cross_cloud_inventories(
            {"provider": "aws", "resources": [
                {"Id": "i-1", "Name": "web", "Type": "EC2"},
                {"Id": "b-1", "Name": "data", "Type": "S3"}]},
            {"provider": "gcp", "resources": [
                {"Id": "g-1", "Name": "web", "Type": "compute"}]},
        )
        self.assertEqual(out["kinds_only_in_a"], ["storage"])
        self.assertEqual(out["kinds_common"], ["compute"])
        self.assertEqual([r["name"] for r in out["only_in_a"]], ["b-1"])
        self.assertEqual(out["only_in_b"], [])

    def test_compare_invalid_input_raises(self):
        with self.assertRaises(ValidationError):
            mc.compare_cross_cloud_inventories(42, [])

    def test_compare_lists_with_providers(self):
        out = mc.compare_cross_cloud_inventories(
            [{"Id": "i-1", "Name": "web", "Type": "EC2"}],
            [{"Id": "g-1", "Name": "web", "Type": "compute"}],
            provider_a="aws", provider_b="gcp",
        )
        self.assertEqual(out["summary"]["only_in_a"], 0)

    def test_ownership_mapping(self):
        out = mc.map_cloud_resource_ownership([
            {"provider": "aws", "resources": [
                {"Id": "i-1", "Tags": {"Owner": "time-a", "Environment": "prod"}},
                {"Id": "i-2", "Tags": {"Environment": "dev"}}]},
        ])
        self.assertEqual(out["summary"], {"checked": 2, "owned": 1, "unowned": 1})
        self.assertEqual(out["by_owner"], {"time-a": 1})
        self.assertEqual(out["unowned"], [{"resource": "i-2", "provider": "aws"}])

    def test_ownership_list_tags_form(self):
        out = mc.map_cloud_resource_ownership(
            [{"Id": "i-1", "Tags": [{"Key": "Owner", "Value": "time-b"}]}]
        )
        self.assertEqual(out["by_owner"], {"time-b": 1})

    def test_ownership_dict_form(self):
        out = mc.map_cloud_resource_ownership({"aws": [{"Id": "i-1", "Tags": {}}]})
        self.assertEqual(out["summary"]["unowned"], 1)

    def test_drift_added_removed_changed(self):
        old = [{"id": "r1", "size": "small", "region": "us-east-1"},
               {"id": "r2", "size": "small"}]
        new = [{"id": "r1", "size": "large", "region": "us-east-1"},
               {"id": "r3", "size": "small"}]
        out = mc.detect_cloud_drift(old, new)
        self.assertEqual([a["resource"] for a in out["added"]], ["r3"])
        self.assertEqual([r["resource"] for r in out["removed"]], ["r2"])
        self.assertEqual(len(out["changed"]), 1)
        self.assertEqual(out["changed"][0]["changes"]["size"], {"old": "small", "new": "large"})

    def test_drift_no_change(self):
        snap = [{"id": "r1", "size": "small"}]
        out = mc.detect_cloud_drift(snap, [dict(snap[0])])
        self.assertEqual(out["summary"], {"checked_old": 1, "checked_new": 1, "added": 0, "removed": 0, "changed": 0})

    def test_drift_ignores_volatile_fields(self):
        out = mc.detect_cloud_drift(
            [{"id": "r1", "size": "small", "updated_at": "2026-01-01"}],
            [{"id": "r1", "size": "small", "updated_at": "2026-12-01"}],
        )
        self.assertEqual(out["changed"], [])

    def test_cost_anomaly_flagged(self):
        rows = [
            {"service": "EC2", "period": f"2026-0{m}", "cost": 100.0} for m in range(1, 6)
        ] + [{"service": "EC2", "period": "2026-06", "cost": 900.0}]
        out = mc.audit_cloud_cost_anomalies(rows)
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["findings"][0]["resource"], "EC2")
        self.assertIn("2026-06", out["findings"][0]["detail"])

    def test_cost_anomaly_too_few_periods(self):
        out = mc.audit_cloud_cost_anomalies(
            [{"service": "EC2", "period": "2026-01", "cost": 100.0},
             {"service": "EC2", "period": "2026-02", "cost": 900.0}]
        )
        self.assertEqual(out["findings"], [])

    def test_cost_anomaly_flat_clean(self):
        rows = [{"service": "S3", "period": f"2026-0{m}", "cost": 50.0} for m in range(1, 6)]
        out = mc.audit_cloud_cost_anomalies(rows)
        self.assertEqual(out["findings"], [])

    def test_cost_anomaly_invalid_cost_skipped(self):
        rows = [{"service": "EC2", "period": "2026-01", "cost": "x"}]
        out = mc.audit_cloud_cost_anomalies(rows)
        self.assertEqual(out["findings"], [])

    def test_tag_policy_missing_flagged(self):
        out = mc.audit_cloud_tag_policy(
            [{"Id": "i-1", "Tags": {"Owner": "time-a"}},
             {"Id": "i-2", "Tags": {"Owner": "time-a", "Environment": "prod", "cost-center": "cc-1"}}]
        )
        self.assertEqual(len(out["findings"]), 2)
        self.assertTrue(all(f["resource"] == "i-1" for f in out["findings"]))

    def test_tag_policy_allowed_values(self):
        out = mc.audit_cloud_tag_policy(
            [{"Id": "i-1", "Tags": {"Owner": "time-a", "Environment": "staging", "cost-center": "cc-1"}}],
            allowed_values={"environment": {"prod", "dev"}},
        )
        self.assertEqual(len(out["findings"]), 1)
        self.assertIn("fora do permitido", out["findings"][0]["issue"])

    def test_tag_policy_all_ok_clean(self):
        out = mc.audit_cloud_tag_policy(
            [{"Id": "i-1", "Tags": {"Owner": "time-a", "Environment": "prod", "cost-center": "cc-1"}}]
        )
        self.assertEqual(out["findings"], [])


class CatalogCompletenessTest(unittest.TestCase):
    def test_all_70_functions_exist(self):
        """Confere que as 70 funções do lote I01 existem nos módulos."""
        import json as _json
        from pathlib import Path

        lote_path = (
            Path(__file__).resolve().parent.parent.parent
            / "garbeige-funcoes" / "lotes" / "lote_I01.json"
        )
        if not lote_path.exists():
            self.skipTest(f"lote não encontrado em {lote_path}")
        batch = _json.loads(lote_path.read_text())
        missing = []
        for module_spec in batch["modules"]:
            module = cp if "cloud_posture" in module_spec["outfile"] else mc
            for func in module_spec["funcs"]:
                if not callable(getattr(module, func["func"], None)):
                    missing.append(func["func"])
        self.assertEqual(missing, [])

    def test_all_exports_listed(self):
        self.assertEqual(len(cp.__all__), 65)
        self.assertEqual(len(mc.__all__), 5)


if __name__ == "__main__":
    unittest.main()
