"""Tests for ``garbage_intel.code_iac_audit`` (catalogue G-0704..G-0725).

Self-contained and stdlib only: every input is synthetic and no tool is run.
"""

import inspect
import unittest
from datetime import date

from garbage_intel.code_iac_audit import (
    analyze_ansible,
    analyze_cloudformation,
    apply_baseline,
    compare_findings,
    compare_terraform_plan,
    create_baseline,
    detect_moved_duplicates,
    import_bandit,
    import_cdk_template,
    import_cargo_audit,
    import_codeql_sarif,
    import_cpp_sarif,
    import_eslint,
    import_gosec,
    import_pulumi_manifest,
    import_semgrep,
    inventory_ansible_dependencies,
    missing_terraform_tags,
    summarize_terraform_plan,
    terraform_inventory,
    terraform_modules,
    validate_baseline,
    validate_provider_constraints,
)
from garbage_intel.errors import ValidationError


def sarif(tool="CodeQL", results=None, rules=None, **run_properties):
    run = {
        "tool": {"driver": {"name": tool, "rules": rules or []}},
        "results": results or [],
    }
    run.update(run_properties)
    return {"version": "2.1.0", "runs": [run]}


class SemgrepTests(unittest.TestCase):
    def test_preserves_rule_engine_version_and_drops_code(self):
        data = {
            "version": "1.61.0",
            "paths": {"scanned": ["src"]},
            "results": [
                {
                    "check_id": "python.lang.security.audit.eval",
                    "path": "src/app.py",
                    "start": {"line": 7, "col": 2},
                    "end": {"line": 7, "col": 20},
                    "extra": {
                        "message": "eval detectado",
                        "severity": "ERROR",
                        "lines": "eval(segredo)",
                        "metadata": {"cwe": ["CWE-94"], "severity": "ERROR"},
                    },
                }
            ],
        }
        report = import_semgrep(data)
        self.assertEqual(report["engine"], "semgrep")
        self.assertEqual(report["version"], "1.61.0")
        self.assertEqual(report["scanned_paths"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["rule_id"], "python.lang.security.audit.eval")
        self.assertEqual((finding["start_line"], finding["start_column"]), (7, 2))
        self.assertEqual(finding["severity"], "error")
        self.assertEqual(finding["cwe"], ["CWE-94"])
        self.assertNotIn("segredo", repr(report))

    def test_accepts_empty_results_and_rejects_bad_shapes(self):
        self.assertEqual(import_semgrep({"version": "1.0", "results": []})["finding_count"], 0)
        for data in (None, [], {"results": {}}, {"results": [None]}):
            with self.subTest(data=data), self.assertRaises(ValidationError):
                import_semgrep(data)


class CodeQlTests(unittest.TestCase):
    def test_query_and_database_references(self):
        data = sarif(
            results=[{"ruleId": "py/eval", "ruleIndex": 0, "level": "error",
                      "message": {"text": "unsafe eval"},
                      "locations": [{"physicalLocation": {
                          "artifactLocation": {"uri": "src/a.py"},
                          "region": {"startLine": 3}}}]}],
            rules=[{"id": "py/eval", "name": "Eval", "helpUri": "https://example.invalid/rule",
                    "properties": {"tags": ["security", "external/cwe/cwe-94"]}}],
            properties={"database": "/tmp/my-db"},
            invocations=[{"commandLine": "codeql database analyze -d /tmp/other-db /tmp/queries"}],
        )
        report = import_codeql_sarif(data)
        self.assertEqual(report["engine"], "codeql")
        self.assertEqual(report["databases"], ["my-db", "other-db"])
        self.assertEqual(report["queries"][0]["help_uri"], "https://example.invalid/rule")
        self.assertEqual(report["queries"][0]["cwe"][0]["id"], "CWE-94")
        row = report["findings"][0]
        self.assertEqual(row["query"]["id"], "py/eval")
        self.assertEqual((row["path"], row["line"]), ("src/a.py", 3))
        self.assertNotIn("/tmp", repr(report))

    def test_requires_valid_sarif(self):
        with self.assertRaises(ValidationError):
            import_codeql_sarif({"version": "1.0.0", "runs": []})


class BanditTests(unittest.TestCase):
    def test_groups_by_directory_and_keeps_metadata(self):
        data = {
            "generated_at": "2026-01-01T00:00:00Z",
            "errors": [],
            "results": [
                {"filename": "src/a.py", "line_number": 4, "test_id": "B301",
                 "test_name": "pickle", "issue_severity": "HIGH",
                 "issue_confidence": "MEDIUM", "issue_text": "pickle risco",
                 "code": "pickle.loads(x)"},
                {"filename": "src/sub/b.py", "line_number": 9, "test_id": "B301",
                 "issue_severity": "LOW", "issue_text": "segundo"},
                {"filename": "tools/c.py", "test_id": "B101", "issue_severity": "MEDIUM"},
            ],
        }
        report = import_bandit(data)
        self.assertEqual([group["directory"] for group in report["groups"]], ["src", "src/sub", "tools"])
        self.assertEqual(report["groups"][0]["count"], 1)
        self.assertEqual(report["groups"][1]["findings"][0]["severity"], "note")
        self.assertNotIn("pickle.loads", repr(report))

    def test_rejects_bad_document(self):
        with self.assertRaises(ValidationError):
            import_bandit({"results": "bad"})


class GosecTests(unittest.TestCase):
    def test_groups_by_go_package(self):
        data = {
            "Issues": [
                {"Issue": {"RuleID": "G201", "Severity": "HIGH", "Confidence": "HIGH",
                           "CWE": {"ID": "CWE-89"}, "File": "/repo/pkg/a.go", "Line": 12,
                           "Column": 3, "Message": "SQL string", "Code": "secret"}},
                {"Package": "cmd/api", "Issue": {"RuleID": "G104", "Severity": "LOW",
                                                    "File": "/repo/cmd/api/main.go", "Message": "err"}},
            ],
            "Stats": {"files": 2},
        }
        report = import_gosec(data)
        self.assertEqual(report["stats_fields"], ["files"])
        self.assertEqual(report["issue_count"], 2)
        self.assertEqual([group["package"] for group in report["groups"]], ["cmd/api", "pkg"])
        self.assertEqual(report["groups"][1]["findings"][0]["cwe"], "CWE-89")
        self.assertNotIn("secret", repr(report))


class CargoAuditTests(unittest.TestCase):
    def test_links_packages_to_advisories(self):
        data = {
            "advisories": {
                "RUSTSEC-2024-0001": {"id": "RUSTSEC-2024-0001", "package": "openssl",
                                      "title": "bug", "severity": "high",
                                      "url": "https://example.invalid/a",
                                      "affected": ["<0.10.0"]},
            },
            "vulnerabilities": {
                "openssl": [{"advisory": "RUSTSEC-2024-0001", "versions": ["0.9.9"]}],
                "other": ["RUSTSEC-2099-9999"],
            },
            "warnings": ["warn"],
        }
        report = import_cargo_audit(data)
        self.assertEqual(report["advisory_count"], 1)
        self.assertEqual(report["warning_count"], 1)
        self.assertEqual(report["finding_count"], 2)
        first = report["findings"][0]
        self.assertEqual(first["package"], "openssl")
        self.assertEqual(first["installed_versions"], ["0.9.9"])
        self.assertTrue(first["known_advisory"])
        self.assertFalse(report["findings"][1]["known_advisory"])

    def test_rejects_bad_vulnerabilities(self):
        with self.assertRaises(ValidationError):
            import_cargo_audit({"advisories": {}, "vulnerabilities": []})


class ESLintTests(unittest.TestCase):
    DATA = [
        {"filePath": "src/a.js", "messages": [
            {"ruleId": "security/detect-object-injection", "severity": 2,
             "message": "risco", "line": 4},
            {"ruleId": "no-console", "severity": 1, "message": "log", "line": 5},
        ]},
        {"filePath": "src/b.js", "messages": [
            {"ruleId": "no-eval", "severity": 2, "message": "eval", "line": 1},
        ]},
    ]

    def test_filters_security_rules_by_default(self):
        report = import_eslint(self.DATA)
        self.assertTrue(report["security_only"])
        self.assertEqual(report["file_count"], 2)
        self.assertEqual(report["finding_count"], 2)
        self.assertEqual([row["rule_id"] for row in report["findings"]],
                         ["security/detect-object-injection", "no-eval"])

    def test_can_include_all_rules(self):
        report = import_eslint(self.DATA, security_only=False)
        self.assertEqual(report["finding_count"], 3)
        self.assertEqual(report["findings"][1]["severity"], "warning")

    def test_rejects_non_list(self):
        with self.assertRaises(ValidationError):
            import_eslint({"messages": []})


class CppSarifTests(unittest.TestCase):
    def test_groups_cpp_findings_by_tool(self):
        data = {
            "version": "2.1.0",
            "runs": [
                {"tool": {"driver": {"name": "clang-tidy"}},
                 "results": [{"ruleId": "bugprone-use-after-move", "level": "error",
                              "message": {"text": "moved"}}]},
                {"tool": {"driver": {"name": "cppcheck"}},
                 "results": [{"ruleId": "uninitVar", "message": {"text": "uninit"}}]},
            ],
        }
        report = import_cpp_sarif(data)
        self.assertEqual(report["tools"], ["clang-tidy", "cppcheck"])
        self.assertEqual(report["known_cpp_tools"], ["clang-tidy", "cppcheck"])
        self.assertEqual([group["count"] for group in report["groups"]], [1, 1])
        self.assertEqual(report["finding_count"], 2)


class LifecycleTests(unittest.TestCase):
    def test_detects_moved_duplicate_and_ambiguous_candidates(self):
        before = [
            {"rule_id": "R1", "path": "a.py", "line": 2, "message": "Same issue."},
            {"rule_id": "R2", "path": "a.py", "line": 5, "message": "Twice."},
            {"rule_id": "R2", "path": "b.py", "line": 6, "message": "Twice."},
        ]
        after = [
            {"rule_id": "R1", "path": "a.py", "line": 9, "message": "same issue"},
            {"rule_id": "R2", "path": "c.py", "line": 1, "message": "Twice"},
        ]
        report = detect_moved_duplicates(before, after)
        self.assertEqual(report["counts"]["moved"], 1)
        self.assertEqual(report["moved"][0]["line_delta"], 7)
        self.assertEqual(report["counts"]["ambiguous"], 1)
        self.assertEqual(report["counts"]["introduced"], 0)

    def test_compare_findings_separates_states(self):
        before = [
            {"rule_id": "R1", "path": "a.py", "line": 1, "message": "x"},
            {"rule_id": "R2", "path": "a.py", "line": 2, "message": "y"},
        ]
        after = [
            {"rule_id": "R1", "path": "a.py", "line": 8, "message": "x"},
            {"rule_id": "R3", "path": "a.py", "line": 3, "message": "z"},
        ]
        report = compare_findings(before, after)
        self.assertEqual(report["counts"], {"new": 1, "resolved": 1, "persistent": 1})
        self.assertTrue(report["persistent"][0]["line_changed"])

    def test_baseline_requires_justification_and_review_date(self):
        findings = [
            {"rule_id": "R1", "path": "a.py", "line": 1, "message": "x"},
            {"rule_id": "R2", "path": "b.py", "line": 2, "message": "y"},
        ]
        baseline = create_baseline(
            findings,
            justifications={"R1:a.py": "aceito pelo time"},
            review_dates={"R1:a.py": "2026-01-10", "R2": "2026-02-01"},
            generated_on="2026-02-01",
        )
        first = baseline["entries"][0]
        self.assertEqual(len(first["identity"]), 16)
        self.assertTrue(first["has_justification"])
        self.assertEqual(first["reviewed_at"], "2026-01-10")
        report = validate_baseline(baseline, as_of=date(2026, 2, 1), max_age_days=40)
        self.assertFalse(report["valid"])
        self.assertEqual(report["problems"][0]["reasons"], ["missing_justification"])
        self.assertEqual(
            apply_baseline(findings, baseline)["counts"],
            {"accepted": 2, "outstanding": 0},
        )

    def test_baseline_rejects_future_and_stale_reviews(self):
        baseline = {
            "entries": [
                {"identity": "a", "rule_id": "R", "path": "a.py",
                 "justification": "ok", "has_justification": True,
                 "reviewed_at": "2026-06-01"},
                {"identity": "b", "rule_id": "R", "path": "b.py",
                 "justification": "ok", "has_justification": True,
                 "reviewed_at": "2020-01-01"},
            ]
        }
        report = validate_baseline(baseline, as_of="2026-02-01", max_age_days=30)
        self.assertEqual(report["problems"][0]["reasons"], ["future_review_date"])
        self.assertEqual(report["problems"][1]["reasons"], ["stale_review_date"])

    def test_baseline_rejects_invalid_input(self):
        with self.assertRaises(ValidationError):
            create_baseline([], generated_on="not-a-date")
        with self.assertRaises(ValidationError):
            validate_baseline({}, as_of="nope")


class TerraformInventoryTests(unittest.TestCase):
    SOURCE = """
    # comentario
    terraform {
      required_providers {
        aws = { source = "hashicorp/aws", version = "5.1.0" }
      }
    }
    variable "env" { default = "dev" }
    resource "aws_s3_bucket" "logs" {
      bucket = "logs"
      tags = { Name = "logs", Env = "dev" }
    }
    data "aws_ami" "ubuntu" { most_recent = true }
    module "vpc" {
      source = "terraform-aws-modules/vpc/aws"
      version = "5.0.0"
    }
    """

    def test_inventory_lists_blocks_and_tags(self):
        inventory = terraform_inventory({"main.tf": self.SOURCE})
        self.assertEqual(inventory["counts"]["resources"], 1)
        self.assertEqual(inventory["counts"]["data_sources"], 1)
        self.assertEqual(inventory["counts"]["modules"], 1)
        self.assertEqual(inventory["counts"]["variables"], 1)
        resource = inventory["resources"][0]
        self.assertEqual(resource["address"], "aws_s3_bucket.logs")
        self.assertEqual(resource["tags"]["Name"], "logs")
        # Nested attributes of required_providers must not leak into terraform.
        self.assertNotIn("aws", inventory["terraform"][0]["attributes"])

    def test_accepts_pairs_and_skips_large_files(self):
        inventory = terraform_inventory([("a.tf", b'resource "null_resource" "x" {}')])
        self.assertEqual(inventory["counts"]["resources"], 1)
        big = terraform_inventory({"big.tf": "x" * 1_000_001})
        self.assertEqual(big["skipped"][0]["reason"], "too_large")

    def test_rejects_bad_inputs(self):
        with self.assertRaises(ValidationError):
            terraform_inventory("not a mapping")
        with self.assertRaises(ValidationError):
            terraform_inventory({"a.tf": 42})

    def test_compare_plan_reports_added_removed_and_digests(self):
        inventory = terraform_inventory({"main.tf": self.SOURCE})
        plan = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket",
                         "name": "logs", "values": {"bucket": "changed"}},
                        {"address": "aws_s3_bucket.new", "type": "aws_s3_bucket",
                         "name": "new", "values": {}},
                    ]
                }
            }
        }
        report = compare_terraform_plan(inventory, plan)
        self.assertEqual([item["address"] for item in report["added"]], ["aws_s3_bucket.new"])
        self.assertEqual([item["address"] for item in report["removed"]], ["data.aws_ami.ubuntu"])
        self.assertEqual(report["attribute_changes"][0]["attribute"], "bucket")
        self.assertNotIn("'bucket': 'changed'", repr(report))

    def test_summarize_plan_actions(self):
        plan = {
            "format_version": "1.2",
            "resource_changes": [
                {"address": "a", "change": {"actions": ["create"]}},
                {"address": "b", "change": {"actions": ["delete", "create"]}},
                {"address": "c", "change": {"actions": ["no-op"]}},
            ],
            "output_changes": {"out": {"actions": ["update"]}},
        }
        report = summarize_terraform_plan(plan)
        self.assertEqual(report["by_action"], {"create": 1, "delete+create": 1, "no-op": 1})
        self.assertEqual(report["output_changes"][0]["name"], "out")
        with self.assertRaises(ValidationError):
            summarize_terraform_plan([])

    def test_missing_tags_by_type(self):
        inventory = terraform_inventory({"main.tf": self.SOURCE})
        findings = missing_terraform_tags(
            inventory, {"*": ["Owner"], "aws_s3_bucket": ["Name", "CostCenter"]}
        )
        self.assertEqual(findings[0]["missing"], ["Owner", "CostCenter"])
        self.assertEqual(missing_terraform_tags(inventory, []), [])

    def test_module_origins(self):
        files = {
            "m.tf": '''
            module "a" { source = "./modules/a" }
            module "b" { source = "git::https://example.invalid/b.git" }
            module "c" { source = "org/mod/aws" }
            module "d" { source = "https://example.invalid/d.zip" }
            ''',
        }
        report = terraform_modules(files)
        self.assertEqual(report["origins"], {"git": 1, "http": 1, "local": 1, "registry": 1})
        self.assertEqual(len(report["unpinned"]), 4)

    def test_provider_constraints(self):
        files = {
            "p.tf": '''
            terraform {
              required_providers {
                aws = { source = "hashicorp/aws", version = "~> 5.0" }
                random = { source = "hashicorp/random", version = "3.6.0" }
                null = { source = "hashicorp/null" }
              }
            }
            provider "archive" { version = "2.4.0" }
            ''',
        }
        report = validate_provider_constraints(files)
        states = {row["name"]: row["state"] for row in report["providers"]}
        self.assertEqual(states, {"aws": "floating", "random": "pinned",
                                  "null": "missing", "archive": "pinned"})
        self.assertEqual(len(report["floating"]), 2)


class PulumiCfnCdkTests(unittest.TestCase):
    def test_pulumi_maps_resources_by_type_without_values(self):
        data = {
            "version": 3,
            "deployment": {
                "resources": [
                    {"urn": "urn:pulumi:dev::proj::aws:s3:Bucket::b", "type": "aws:s3:Bucket",
                     "name": "b", "parent": "urn:pulumi:dev::proj::pulumi:pulumi:Stack::x",
                     "dependencies": ["urn:pulumi:dev::proj::aws:iam:Role::r"],
                     "inputs": {"secretish": {"secret": True}, "plain": "public"},
                     "outputs": {"token": {"fn::secret": "hidden"}}},
                    {"type": "aws:iam:Role", "name": "r"},
                ]
            },
        }
        report = import_pulumi_manifest(data)
        self.assertEqual(report["version"], 3)
        self.assertEqual(report["type_count"], 2)
        self.assertEqual(report["secret_fields"], {"inputs": 1, "outputs": 1})
        self.assertEqual(len(report["dependency_edges"]), 1)
        self.assertNotIn("hidden", repr(report))

    def test_cloudformation_json_references(self):
        template = {
            "Parameters": {"Env": {"Type": "String"}},
            "Resources": {
                "Bucket": {"Type": "AWS::S3::Bucket", "DependsOn": "Role",
                           "Properties": {"Name": {"Fn::Sub": "${Env}-${AWS::Region}"},
                                          "Arn": {"Fn::GetAtt": "Role.Arn"}}},
                "Role": {"Type": "AWS::IAM::Role"},
            },
            "Outputs": {"Missing": {"Value": {"Ref": "Nope"}}},
        }
        report = analyze_cloudformation(template)
        self.assertEqual(report["resource_count"], 2)
        self.assertEqual(report["counts"]["problems"], 1)
        self.assertEqual(report["problems"][0]["name"], "Nope")
        self.assertTrue(any(ref["kind"] == "Fn::GetAtt" for ref in report["references"]))

    def test_cloudformation_yaml_subset(self):
        text = """
        Resources:
          Bucket:
            Type: AWS::S3::Bucket
            DependsOn: [Role]
            Properties:
              Name: !Sub "${Env}-data"
              External: !ImportValue shared
          Role:
            Type: AWS::IAM::Role
        Parameters:
          Env:
            Type: String
        """
        report = analyze_cloudformation(text)
        self.assertEqual(set(report["sections"]), {"Parameters", "Resources"})
        self.assertEqual(report["counts"]["problems"], 0)
        self.assertEqual(report["counts"]["external_imports"], 1)
        with self.assertRaises(ValidationError):
            analyze_cloudformation("- just",)

    def test_cdk_assembly_without_executing_cdk(self):
        template = {
            "Resources": {
                "Bucket123": {"Type": "AWS::S3::Bucket",
                              "Metadata": {"aws:cdk:path": "Stack/Bucket/Resource"}}
            },
            "Parameters": {"Bootstrap": {}},
            "Outputs": {"Arn": {}},
        }
        assembly = {
            "version": "20.0.0",
            "artifacts": {
                "Stack": {"type": "aws:cloudformation:stack",
                          "properties": {"stackName": "Stack", "templateFile": "Stack.template.json"}}
            },
        }
        report = import_cdk_template(assembly, templates={"Stack.template.json": template})
        self.assertEqual(report["stack_count"], 1)
        self.assertEqual(report["resource_count"], 1)
        self.assertEqual(report["cdk_metadata_count"], 1)
        self.assertEqual(report["constructs_by_prefix"], {"Stack": 1})
        self.assertEqual(report["stacks"][0]["output_count"], 1)
        inline = import_cdk_template(template)
        self.assertEqual(inline["stack_count"], 1)
        with self.assertRaises(ValidationError):
            import_cdk_template({"artifacts": {}})


class AnsibleTests(unittest.TestCase):
    PLAYBOOK = """
    - name: Deploy
      hosts: all
      become: true
      tasks:
        - name: Copy file
          copy:
            src: a
            dest: b
        - name: Explicit no privilege
          become: false
          command: whoami
        - name: Delegated
          delegate_to: localhost
          debug:
            msg: hi
    """

    def test_detects_declared_privileges(self):
        report = analyze_ansible({"site.yml": self.PLAYBOOK})
        self.assertEqual(report["play_count"], 1)
        self.assertEqual(report["task_count"], 3)
        self.assertEqual(len(report["privileged_tasks"]), 2)
        self.assertEqual(report["counts"]["inherited"], 2)
        self.assertEqual(report["counts"]["delegated"], 1)
        self.assertEqual(report["privileged_tasks"][0]["module"], "copy")

    def test_task_level_become(self):
        text = """
        - name: P
          tasks:
            - name: T
              become: true
              become_user: root
              shell: id
        """
        report = analyze_ansible({"t.yml": text})
        self.assertEqual(len(report["privileged_tasks"]), 1)
        self.assertFalse(report["privileged_tasks"][0]["inherited"])
        self.assertEqual(report["privileged_tasks"][0]["become_user"], "root")

    def test_dependencies_from_requirements_and_galaxy(self):
        requirements = """
        roles:
          - name: geerlingguy.nginx
            version: 3.2.0
          - name: custom
            src: https://example.invalid/repo.git
        collections:
          - name: community.general
            version: 8.0.0
        """
        galaxy = "namespace: acme\nname: tools\nversion: 1.0.0\n"
        report = inventory_ansible_dependencies(
            {"requirements.yml": requirements, "galaxy.yml": galaxy}
        )
        self.assertEqual(report["role_count"], 2)
        self.assertEqual(report["collection_count"], 2)
        self.assertEqual(report["roles"][1]["origin"], "git")
        self.assertFalse(report["roles"][1]["pinned"])
        self.assertTrue(report["collections"][0]["pinned"])
        self.assertEqual(len(report["unpinned"]), 1)


class OfflineContractTests(unittest.TestCase):
    def test_module_uses_only_stdlib_and_performs_no_io(self):
        import garbage_intel.code_iac_audit as module

        source = inspect.getsource(module)
        for forbidden in ("import subprocess", "import socket", "urllib.request",
                          "requests", "open(", "subprocess.", "socket."):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)
        self.assertNotIn("boto3", source)


class GapClosureTests(unittest.TestCase):
    """Regression tests for the gaps closed in w10-w3-15a."""

    def test_eslint_keeps_namespaced_security_rules(self):
        data = [{"filePath": "src/a.js", "messages": [
            {"ruleId": "@typescript-eslint/no-eval", "severity": 2, "message": "eval"},
            {"ruleId": "react/no-danger", "severity": 2, "message": "html"},
            {"ruleId": "no-console", "severity": 1, "message": "log"},
        ]}]
        report = import_eslint(data)
        self.assertEqual(
            [row["rule_id"] for row in report["findings"]],
            ["@typescript-eslint/no-eval", "react/no-danger"],
        )

    def test_baseline_rejects_iso_week_dates(self):
        with self.assertRaises(ValidationError):
            create_baseline([], generated_on="2026-W05-1")
        with self.assertRaises(ValidationError):
            validate_baseline({"entries": []}, as_of="2026-W05-1")
        baseline = {"entries": [{
            "identity": "a", "rule_id": "R", "path": "a.py",
            "justification": "ok", "has_justification": True,
            "reviewed_at": "2026-W05-1",
        }]}
        report = validate_baseline(baseline, as_of="2026-02-01")
        self.assertEqual(report["problems"][0]["reasons"], ["invalid_review_date"])

    def test_missing_tags_treats_null_and_blank_as_absent(self):
        inventory = {"resources": [{
            "address": "aws_s3_bucket.x", "type": "aws_s3_bucket", "path": "main.tf",
            "tags": {"Owner": None, "Name": "   ", "CostCenter": "123"},
        }]}
        findings = missing_terraform_tags(
            inventory, {"*": ["Owner"], "aws_s3_bucket": ["Name", "CostCenter"]}
        )
        self.assertEqual(findings[0]["missing"], ["Owner", "Name"])

    def test_pulumi_counts_nested_secret_markers(self):
        data = {"deployment": {"resources": [{
            "type": "aws:s3:Bucket",
            "inputs": {"cfg": {"password": {"fn::secret": "hidden"}}, "plain": "public"},
            "outputs": {"nested": {"value": {"secret": True, "value": "token"}}},
        }]}}
        report = import_pulumi_manifest(data)
        self.assertEqual(report["secret_fields"], {"inputs": 1, "outputs": 1})
        self.assertNotIn("hidden", repr(report))
        self.assertNotIn("token", repr(report))

    def test_cloudformation_sub_variable_map_is_not_unresolved(self):
        template = {
            "Parameters": {"Env": {"Type": "String"}},
            "Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
                "Name": {"Fn::Sub": ["${Env}-${Suffix}", {"Suffix": "dev"}]},
            }}},
        }
        report = analyze_cloudformation(template)
        self.assertEqual(report["problems"], [])
        self.assertEqual([ref["name"] for ref in report["references"]], ["Env"])

    def test_cdk_accepts_yaml_template_text(self):
        template = (
            "Resources:\n"
            "  Bucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Metadata:\n"
            "      aws:cdk:path: Stack/Bucket/Resource\n"
        )
        by_file = {"artifacts": {
            "Stack": {
                "type": "aws:cloudformation:stack",
                "properties": {"templateFile": "Stack.template.json"},
            },
            "Asset": {"type": "aws:cdk:asset", "properties": {}},
        }}
        report = import_cdk_template(by_file, templates={"Stack.template.json": template})
        self.assertEqual(report["stack_count"], 1)
        self.assertEqual(report["resource_count"], 1)
        self.assertEqual(report["cdk_metadata_count"], 1)
        inline = {"artifacts": {"Stack": {
            "type": "aws:cloudformation:stack", "properties": {"template": template},
        }}}
        self.assertEqual(import_cdk_template(inline)["resource_count"], 1)

    def test_ansible_unfolds_blocks_and_honours_become_false(self):
        playbook = """
        - name: P
          hosts: all
          become: true
          tasks:
            - name: group
              block:
                - name: Inner
                  copy:
                    src: a
                    dest: b
            - name: No privilege
              become: false
              become_user: root
              command: id
        """
        report = analyze_ansible({"site.yml": playbook})
        self.assertEqual(report["task_count"], 2)
        self.assertEqual([task["task"] for task in report["privileged_tasks"]], ["Inner"])
        self.assertTrue(report["privileged_tasks"][0]["inherited"])
        self.assertEqual(report["privileged_tasks"][0]["module"], "copy")

    def test_requirements_accepts_string_entries(self):
        requirements = """
        roles:
          - geerlingguy.nginx
          - name: geerlingguy.postgresql
            version: 1.2.0
        collections:
          - community.general
        """
        report = inventory_ansible_dependencies({"requirements.yml": requirements})
        self.assertEqual(report["role_count"], 2)
        self.assertEqual(report["collection_count"], 1)
        self.assertEqual(report["roles"][0]["name"], "geerlingguy.nginx")
        self.assertEqual(report["collections"][0]["name"], "community.general")
        self.assertEqual(len(report["unpinned"]), 2)

    def test_sarif_core_ids_are_not_duplicated(self):
        import garbage_intel.code_iac_audit as module
        import garbage_intel.sarif_code as sarif_module

        for name in ("validate_sarif", "extract_regions", "map_cwe"):
            with self.subTest(name=name):
                self.assertTrue(hasattr(sarif_module, name))
                self.assertNotIn(name, module.__all__)
                if hasattr(module, name):
                    self.assertIs(getattr(module, name), getattr(sarif_module, name))


if __name__ == "__main__":
    unittest.main()
