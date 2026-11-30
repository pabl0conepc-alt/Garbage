"""Synthetic, offline tests for area 15 (G-0726..G-0750).

No tool is executed, no network is used and every credential below is an
invented value. The secret tests assert that the raw value never survives into
a finding or an exported report.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import iac_code_audit as mod
from garbage_intel.errors import ValidationError


class HelpersTests(unittest.TestCase):
    def test_mask_secret_never_returns_the_original(self):
        for value in ("", "abc", "SuperSecret123", "AKIA1234567890ABCDEF"):
            with self.subTest(value=value):
                masked = mod.mask_secret(value)
                self.assertNotEqual(masked, value)
                self.assertNotIn("SuperSecret123", masked)
        self.assertEqual(mod.mask_secret(None), mod.REDACTED)

    def test_redact_text_removes_secret_values(self):
        redacted = mod.redact_text('password = "SuperSecret123"')
        self.assertNotIn("SuperSecret123", redacted)
        self.assertIn("Su", redacted)

    def test_collect_files_reads_directory_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("token = 'inventedToken123'\n", encoding="utf-8")
            (root / "big.bin").write_bytes(b"x" * (mod.MAX_FILE_BYTES + 1))
            (root / "skip.txt").write_text("ignore", encoding="utf-8")
            files = mod.collect_files(root, extensions=(".py",))
            self.assertEqual([item.path for item in files], ["app.py"])
            self.assertEqual((root / "app.py").read_text(encoding="utf-8"), "token = 'inventedToken123'\n")

    def test_collect_files_rejects_missing_source(self):
        with self.assertRaises(ValidationError):
            mod.collect_files(Path("/does/not/exist/for/w3_15b"))

    def test_inline_mapping_source(self):
        files = mod.collect_files({"nested/a.yml": "key: value\n"})
        self.assertEqual(files[0].path, "nested/a.yml")


class ImportedAnalyserTests(unittest.TestCase):
    def test_g0726_ansible_lint_rule_file_line(self):
        report = mod.import_ansible_lint(
            [
                {
                    "rule": {"id": "fqcn[action-core]", "short_description": "Use FQCN"},
                    "file": "playbooks/site.yml",
                    "line": 12,
                },
                {"ruleid": "yaml[truthy]", "filename": "vars.yml", "line": 4, "severity": "info"},
            ]
        )
        first = report["findings"][0]
        self.assertEqual(first["rule_id"], "fqcn[action-core]")
        self.assertEqual(first["file"], "playbooks/site.yml")
        self.assertEqual(first["line"], 12)
        self.assertEqual(report["rules"]["yaml[truthy]"], 1)
        self.assertEqual(report["summary"]["total"], 2)

    def test_g0726_rejects_non_list(self):
        with self.assertRaises(ValidationError):
            mod.import_ansible_lint("not-json")

    def test_g0727_playbooks_are_parsed_without_execution(self):
        playbook = (
            "- hosts: web\n"
            "  become: true\n"
            "  tasks:\n"
            "    - name: fetch tool\n"
            "      get_url:\n"
            "        url: https://example.test/tool.sh\n"
            "    - name: nested\n"
            "      block:\n"
            "        - name: privileged child\n"
            "          become: true\n"
            "          command: whoami\n"
        )
        report = mod.analyze_playbooks({"site.yml": playbook})
        self.assertEqual(report["summary"]["play_count"], 1)
        self.assertEqual(report["summary"]["task_count"], 3)
        self.assertEqual(report["summary"]["privileged_count"], 2)
        self.assertEqual(report["summary"]["download_count"], 1)
        self.assertEqual(report["files"][0]["executor"], "none (static parse only)")

    def test_g0728_kubernetes_schema_by_declared_version(self):
        valid = {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web"},
            "spec": {
                "selector": {"matchLabels": {"app": "web"}},
                "template": {
                    "metadata": {"labels": {"app": "web"}},
                    "spec": {"containers": [{"name": "web", "image": "nginx:1.25"}]},
                },
            },
        }
        self.assertTrue(mod.validate_k8s_manifest(valid)["manifests"][0]["valid"])
        bad = json.loads(json.dumps(valid))
        bad["apiVersion"] = "extensions/v1beta1"
        bad["spec"]["selector"]["matchLabels"] = {"app": "other"}
        bad["spec"]["template"]["spec"]["containers"][0]["image"] = "nginx:latest"
        report = mod.validate_k8s_manifest([valid, bad], strict=True)["manifests"]
        self.assertTrue(report[0]["valid"])
        self.assertFalse(report[1]["valid"])
        self.assertTrue(any("apiVersion" in error for error in report[1]["errors"]))
        self.assertTrue(any("selector" in error for error in report[1]["errors"]))

    def test_g0728_rejects_scalar(self):
        with self.assertRaises(ValidationError):
            mod.validate_k8s_manifest("manifest")

    def test_g0729_helm_release_comparison(self):
        shared = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg"}, "data": {"a": "1"}}
        before = {"release": "staging", "manifests": [shared]}
        after_manifest = json.loads(json.dumps(shared))
        after_manifest["data"]["a"] = "2"
        added = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc"}}
        report = mod.compare_helm_releases(before, {"release": "prod", "manifests": [after_manifest, added]})
        self.assertEqual(report["summary"], {"added": 1, "removed": 0, "changed": 1, "unchanged": 0})
        self.assertEqual(report["changed"][0]["kind"], "ConfigMap")
        self.assertEqual(report["added"][0]["kind"], "Service")

    def test_g0730_rego_static_parser(self):
        policy = (
            "package authz\n"
            "import input.user\n"
            "default allow = false\n"
            "allow {\n"
            "  input.user.roles[_] == \"admin\"\n"
            "}\n"
        )
        report = mod.analyze_rego(policy)
        self.assertEqual(report["package"], "authz")
        self.assertEqual(report["imports"], ["input.user"])
        self.assertEqual(report["summary"]["rule_count"], 1)
        self.assertIn("input.user.roles", " ".join(report["input_references"]))
        permissive = mod.analyze_rego("package x\ndefault allow = true\nallow { true }\n")
        self.assertTrue(permissive["warnings"])

    def test_g0731_conftest_violations_by_file(self):
        report = mod.import_conftest(
            {
                "results": [
                    {
                        "filename": "deployment.yaml",
                        "namespace": "main",
                        "successes": [{"msg": "ok"}],
                        "failures": [{"line": "data.main.deny", "msg": "privileged container"}],
                        "warnings": [{"line": "data.main.warn", "msg": "no tag"}],
                    }
                ]
            }
        )
        self.assertEqual(report["success_count"], 1)
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(report["findings"][0]["file"], "deployment.yaml")
        self.assertEqual(report["findings"][0]["rule_id"], "data.main.deny")


class DockerAndInfraTests(unittest.TestCase):
    DOCKERFILE = (
        "FROM alpine:latest\n"
        "RUN apt-get upgrade -y\n"
        "ENV API_KEY=inventedValue123\n"
        "USER root\n"
        "RUN chmod 777 /app && --cap-add=SYS_ADMIN true\n"
    )

    def test_g0732_dockerfile_policies(self):
        report = mod.analyze_dockerfile_policies(self.DOCKERFILE)
        kinds = {item["kind"] for item in report["policy_findings"]}
        self.assertIn("unpinned_base", kinds)
        self.assertIn("upgrade_in_layer", kinds)
        self.assertIn("declared_secret", kinds)
        self.assertEqual(report["base_images"][0]["pinned"], False)

    def test_g0733_dockerfile_privilege_instructions(self):
        report = mod.detect_dockerfile_privilege(self.DOCKERFILE)
        kinds = {item["kind"] for item in report["findings"]}
        self.assertIn("root_user", kinds)
        self.assertIn("wide_permissions", kinds)
        for finding in report["findings"]:
            self.assertNotIn("inventedValue123", json.dumps(finding))

    def test_g0733_implicit_root_when_no_user(self):
        self.assertIn("implicit_root", mod.detect_dockerfile_privilege("FROM scratch\n")["summary"]["by_kind"])

    def test_g0734_hadolint_blocking_vs_recommendation(self):
        report = mod.import_hadolint(
            [
                {"file": "Dockerfile", "line": 1, "code": "DL3002", "level": "warning", "message": "root"},
                {"file": "Dockerfile", "line": 2, "code": "DL3059", "level": "info", "message": "hint"},
                {"file": "Dockerfile", "line": 3, "code": "DL4006", "level": "error", "message": "pipefail"},
            ]
        )
        self.assertEqual(report["summary"], {"blocking_count": 2, "recommendation_count": 1})
        self.assertEqual(report["blocking"][0]["code"], "DL3002")
        self.assertEqual(report["recommendations"][0]["code"], "DL3059")

    def test_g0735_compose_ports_and_volumes(self):
        compose = (
            "services:\n"
            "  web:\n"
            "    image: nginx\n"
            "    ports:\n"
            "      - '8080:80'\n"
            "      - target: 443\n"
            "        published: 8443\n"
            "        protocol: tcp\n"
            "    volumes:\n"
            "      - ../data:/data:ro\n"
            "      - cache:/cache\n"
        )
        report = mod.analyze_compose(compose)
        self.assertEqual(report["summary"]["published_port_count"], 2)
        self.assertEqual(report["summary"]["host_volume_count"], 1)
        self.assertEqual(report["published_ports"][0]["host_port"], "8080")
        self.assertEqual(report["host_volumes"][0]["writable"], False)

    def test_g0736_dependencies_by_environment(self):
        terraform = 'module "network" {\n  source = "git::https://example.test/network"\n  version = "%s"\n}\n'
        report = mod.inventory_iac_dependencies(
            {
                "prod/main.tf": terraform % "1.0.0",
                "dev/main.tf": terraform % "2.0.0",
                "dev/requirements.yml": "collections:\n  - name: community.general\n    version: 3.0.0\n",
            }
        )
        self.assertEqual(report["environments"], ["dev", "prod"])
        self.assertEqual(report["summary"]["terraform_module_count"], 2)
        self.assertEqual(report["summary"]["ansible_count"], 1)
        conflict = report["version_conflicts"][0]
        self.assertEqual(set(conflict["versions"]), {"1.0.0", "2.0.0"})

    def test_g0737_iac_drift_map(self):
        report = mod.iac_drift_map(
            {"env/main.tf": "a = 1\n", "env/old.tf": "gone\n"},
            {"env/main.tf": "a = 2\n", "env/new.tf": "fresh\n"},
        )
        self.assertEqual(report["summary"], {"added": 1, "removed": 1, "modified": 1,
                                             "source_a_files": 2, "source_b_files": 2})
        self.assertEqual(report["modified"][0]["path"], "env/main.tf")


class SecretTests(unittest.TestCase):
    def test_g0738_0739_scan_masks_every_value(self):
        report = mod.scan_secrets({"config.py": "password = 'SuperSecret123'\nAKIA1234567890ABCDEF\n"})
        dumped = json.dumps(report)
        self.assertNotIn("SuperSecret123", dumped)
        self.assertNotIn("AKIA1234567890ABCDEF", dumped)
        self.assertEqual(report["summary"]["total"], 2)
        self.assertTrue(all(item["masked"] != item.get("raw") for item in report["findings"]))

    def test_g0739_export_has_no_raw_fields(self):
        report = mod.export_secret_findings(
            {"findings": [{"file": "a.py", "line": 2, "masked": "AK********EF",
                           "fingerprint": "abc", "Raw": "AKIA1234567890ABCDEF",
                           "Secret": "SuperSecret123"}]}
        )
        dumped = json.dumps(report)
        self.assertNotIn("Raw", dumped)
        self.assertNotIn("Secret", dumped)
        self.assertNotIn("AKIA1234567890ABCDEF", dumped)
        self.assertEqual(report["findings"][0]["file"], "a.py")

    def test_g0740_gitleaks_import_without_execution(self):
        report = mod.import_secret_reports(
            [
                {
                    "Description": "AWS key", "RuleID": "aws-access-key",
                    "File": "src/app.py", "StartLine": 9,
                    "Secret": "AKIA1234567890ABCDEF", "Fingerprint": "fp1",
                    "Commit": "abc123",
                }
            ]
        )
        finding = report["findings"][0]
        self.assertEqual(report["tool"], "gitleaks")
        self.assertEqual(finding["rule_id"], "aws-access-key")
        self.assertEqual(finding["line"], 9)
        self.assertFalse(report["executed_tools"])
        self.assertNotIn("AKIA1234567890ABCDEF", json.dumps(report))

    def test_g0740_trufflehog_import_and_line_from_metadata(self):
        report = mod.import_secret_reports(
            [
                {
                    "DetectorName": "AWSKey", "Raw": "AKIA1234567890ABCDEF",
                    "Verified": True,
                    "SourceMetadata": {"Data": {"Filesystem": {"file": "cfg.env", "line": 4}}},
                }
            ]
        )
        finding = report["findings"][0]
        self.assertEqual(report["tool"], "trufflehog")
        self.assertEqual((finding["file"], finding["line"]), ("cfg.env", 4))
        self.assertTrue(finding["verified"])
        self.assertNotIn("AKIA1234567890ABCDEF", json.dumps(report))

    def test_g0740_rejects_unknown_tool(self):
        with self.assertRaises(ValidationError):
            mod.import_secret_reports([], tool="nmap")

    def test_g0741_first_commit_and_statuses(self):
        old = {"rule_id": "aws", "file": "a.py", "fingerprint": "fp1", "commit": "c1"}
        persistent = {"rule_id": "aws", "file": "a.py", "fingerprint": "fp2", "commit": "c2"}
        fresh = {"rule_id": "gh", "file": "b.py", "fingerprint": "fp3", "commit": "c3"}
        report = mod.compare_secret_findings([old, persistent], [persistent, fresh])
        self.assertEqual(report["new"][0]["first_commit"], "c3")
        self.assertEqual(report["persistent"][0]["first_commit"], "c2")
        self.assertEqual(report["resolved"][0]["status"], "resolved")
        self.assertEqual(report["first_seen"]["aws|a.py|fp2"], "c2")


class ConfigAndPipelineTests(unittest.TestCase):
    def test_g0742_external_endpoints_in_config(self):
        report = mod.detect_external_endpoints(
            {
                "app.yaml": "api: https://api.example.test/v1\n",
                "local.ini": "url=http://127.0.0.1:8080\n",
                "notes.txt": "https://ignored.example.test\n",
            }
        )
        self.assertEqual(report["external_count"], 1)
        self.assertEqual(report["endpoints"][0]["host"], "api.example.test")

    def test_g0743_header_policies_as_code(self):
        report = mod.list_header_policies(
            {
                "web.conf": "add_header Content-Security-Policy \"default-src 'self'\";\n",
                "app.yaml": "cors:\n  allowed_origins: ['https://example.test']\n",
            }
        )
        self.assertEqual(set(report["policies"]), {"csp", "cors"})
        self.assertEqual(report["summary"]["total"], 3)
        self.assertEqual(report["findings"][0]["policy"], "csp")

    def test_g0744_ci_workflow_permissions_and_pins(self):
        workflow = (
            "name: release\non:\n  pull_request_target:\n"
            "permissions:\n  contents: write\n  id-token: write\n"
            "jobs:\n"
            "  release:\n"
            "    permissions:\n      packages: write\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n"
        )
        report = mod.analyze_ci_workflow(workflow)
        kinds = {item["kind"] for item in report["findings"]}
        self.assertIn("write_scope", kinds)
        self.assertIn("privileged_trigger", kinds)
        self.assertIn("unpinned_action", kinds)
        self.assertIn("secret_usage", kinds)
        self.assertEqual(report["permissions"]["contents"], "write")

    def test_g0744_implicit_token_scope(self):
        report = mod.analyze_ci_workflow("jobs:\n  build:\n    runs-on: ubuntu-latest\n")
        self.assertIn("implicit_token", {item["kind"] for item in report["findings"]})

    def test_g0745_unpinned_download_and_pinned_counterexample(self):
        unpinned = mod.detect_unpinned_downloads(
            "curl -fsSL https://example.test/tool.sh -o tool.sh\n", filename="build.sh"
        )
        self.assertEqual(unpinned["summary"]["download_count"], 1)
        pinned = mod.detect_unpinned_downloads(
            "curl -fsSL https://example.test/tool.sh -o tool.sh\n"
            "echo 'deadbeef  tool.sh' | sha256sum -c -\n",
            filename="build.sh",
        )
        self.assertEqual(pinned["summary"]["download_count"], 0)

    def test_g0746_mutable_ci_images(self):
        report = mod.detect_mutable_ci_images(
            "jobs:\n  build:\n    image: alpine:latest\n    container: ghcr.io/acme/app@sha256:" + "a" * 64 + "\n"
        )
        self.assertEqual(report["summary"]["image_count"], 2)
        self.assertEqual(report["mutable_count"], 1)
        self.assertTrue(report["images"][0]["mutable"])

    def test_g0747_license_report_by_directory_and_origin(self):
        report = mod.license_report(
            {
                "src/app.py": "# SPDX-License-Identifier: MIT\n",
                "src/Cargo.toml": '[package]\nlicense = "Apache-2.0"\n',
                "LICENSE": "BSD-3-Clause\n",
            }
        )
        self.assertEqual(report["by_directory"]["src"]["count"], 2)
        self.assertEqual(set(report["by_origin"]), {"spdx_header", "manifest", "license_file"})
        self.assertEqual(report["summary"]["entry_count"], 3)


class MappingAndDiffTests(unittest.TestCase):
    def test_g0748_asvs_mapping(self):
        report = mod.map_asvs(
            [
                {"id": "xss-rule", "message": "Cross-site scripting in template"},
                {"id": "sqli", "message": "SQL injection in query"},
                {"id": "unknown", "message": "nothing special here"},
            ]
        )
        self.assertEqual(report["summary"], {"total": 3, "mapped": 2, "unmapped": 1})
        self.assertEqual(report["mapped"][0]["requirements"][0]["id"], "V5.3.3")
        self.assertIn("V5.3.4", [item["id"] for item in report["by_requirement"]])
        with self.assertRaises(ValidationError):
            mod.map_asvs([], profile="v5")

    def test_g0749_pull_request_security_view(self):
        report = mod.security_pr_view(
            {
                "number": 42, "title": "Update handler", "base": "main", "head": "fix",
                "changed_files": [
                    {"filename": "src/app.py", "status": "modified", "additions": 3, "deletions": 1},
                    {"filename": "README.md", "status": "modified", "additions": 1, "deletions": 0},
                ],
            },
            [
                {"rule_id": "r1", "file": "src/app.py", "line": 7, "message": "SQL injection"},
                {"rule_id": "r2", "file": "vendor/lib.py", "line": 2},
            ],
        )
        self.assertEqual(report["summary"]["in_change_count"], 1)
        self.assertTrue(report["findings"][0]["within_change"])
        self.assertFalse(report["findings"][1]["within_change"])
        self.assertEqual(report["pull_request"]["number"], 42)

    def test_g0750_git_diff_parser_and_context(self):
        diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -10,3 +10,3 @@ def handler():\n"
            " context = 1\n"
            "-old = 2\n"
            "+new = 2\n"
        )
        parsed = mod.parse_git_diff(diff)
        self.assertEqual(parsed["summary"]["added_lines"], 1)
        self.assertEqual(parsed["summary"]["removed_lines"], 1)
        hunk = parsed["files"][0]["hunks"][0]
        self.assertEqual(hunk["new_start"], 10)
        self.assertEqual(hunk["lines"][0]["new_line"], 10)
        matched = mod.findings_in_diff(
            parsed,
            [
                {"file": "src/app.py", "line": 11, "rule_id": "new-line"},
                {"file": "src/app.py", "line": 10, "rule_id": "context-line"},
                {"file": "src/app.py", "line": 99, "rule_id": "far"},
            ],
        )
        statuses = [item["status"] for item in matched["findings"]]
        self.assertEqual(statuses, ["changed_line", "context_line", "outside_diff"])


class OfflineTests(unittest.TestCase):
    def test_no_network_or_process_is_used(self):
        samples = [
            lambda: mod.scan_secrets({"a.py": "password = 'SuperSecret123'\n"}),
            lambda: mod.analyze_playbooks({"site.yml": "- hosts: all\n  tasks: []\n"}),
            lambda: mod.analyze_ci_workflow("on: push\npermissions: {}\njobs: {}\n"),
            lambda: mod.iac_drift_map({"a.tf": "x"}, {"a.tf": "y"}),
            lambda: mod.parse_git_diff("diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n"),
        ]
        with patch("socket.socket", side_effect=AssertionError("network used")), \
             patch("subprocess.Popen", side_effect=AssertionError("process used")), \
             patch("subprocess.run", side_effect=AssertionError("process used")), \
             patch("os.system", side_effect=AssertionError("shell used")):
            for call in samples:
                call()


class GapRegressionTests(unittest.TestCase):
    """Regressions for the W10 audit of G-0726..G-0750 (W10_GAP_15B)."""

    def test_g0729_helm_identity_uses_kubernetes_metadata(self):
        first = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg-a"},
                 "data": {"x": "1"}}
        unchanged = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg-b"},
                     "data": {"x": "1"}}
        changed = json.loads(json.dumps(first))
        changed["data"]["x"] = "2"
        report = mod.compare_helm_releases(
            {"manifests": [first, unchanged]},
            {"manifests": [changed, unchanged]},
        )
        self.assertEqual(report["summary"], {"added": 0, "removed": 0,
                                              "changed": 1, "unchanged": 1})
        self.assertEqual(report["changed"][0]["identity"], "v1/ConfigMap//cfg-a")
        self.assertEqual(report["unchanged"], ["v1/ConfigMap//cfg-b"])

    def test_g0730_rego_body_assignment_is_not_a_rule(self):
        report = mod.analyze_rego(
            'package x\nallow {\n  x = 1\n  input.user == "admin"\n}\n'
        )
        self.assertEqual([rule["name"] for rule in report["rules"]], ["allow"])
        self.assertEqual(report["summary"]["rule_count"], 1)

    def test_g0732_0733_dockerfile_echoes_are_masked(self):
        dockerfile = "FROM alpine:latest\nENV API_KEY=inventedValue123\n"
        policies = mod.analyze_dockerfile_policies(dockerfile)
        privilege = mod.detect_dockerfile_privilege(
            "FROM alpine\nRUN TOKEN=inventedValue123 chmod 777 /app\n"
        )
        for report in (policies, privilege):
            self.assertNotIn("inventedValue123", json.dumps(report))
        kinds = {item["kind"] for item in policies["policy_findings"]}
        self.assertIn("declared_secret", kinds)

    def test_g0733_standard_755_mode_is_not_wide_permission(self):
        restricted = mod.detect_dockerfile_privilege("FROM alpine\nRUN chmod 755 /app\n")
        self.assertNotIn("wide_permissions", restricted["summary"]["by_kind"])
        for mode, expected in (("0777", True), ("666", True), ("4755", True),
                               ("o+w", True), ("u+w", False)):
            with self.subTest(mode=mode):
                report = mod.detect_dockerfile_privilege(f"FROM alpine\nRUN chmod {mode} /app\n")
                self.assertEqual("wide_permissions" in report["summary"]["by_kind"], expected)

    def test_g0735_long_syntax_numeric_ports_are_reported(self):
        report = mod.analyze_compose(
            "services:\n  web:\n    ports:\n"
            "      - target: 443\n        published: 8443\n        protocol: tcp\n"
        )
        port = report["published_ports"][0]
        self.assertEqual((port["container_port"], port["host_port"]), ("443", "8443"))
        self.assertTrue(port["public"])

    def test_g0738_generic_token_assignment_is_detected_and_masked(self):
        report = mod.scan_secrets({"config.py": "TOKEN=inventedValue123\n"})
        self.assertEqual(report["summary"]["total"], 1)
        self.assertNotIn("inventedValue123", json.dumps(report))

    def test_g0739_mask_shaped_secret_is_still_redacted(self):
        self.assertEqual(mod.mask_secret("ab****cd"), mod.REDACTED)
        self.assertNotIn("ab****cd", mod.redact_text('password = "ab****cd"'))
        report = mod.scan_secrets({"config.py": 'password = "ab****cd"\n'})
        self.assertNotIn("ab****cd", json.dumps(report))

    def test_g0742_malformed_url_port_does_not_raise(self):
        report = mod.detect_external_endpoints(
            {
                "app.yaml": "api: https://api.example.test:abc/v1\n"
                            "other: https://api.example.test:99999/v2\n"
                            "good: https://api.example.test:8443/v3\n",
            }
        )
        self.assertEqual([row["port"] for row in report["endpoints"]], [None, None, 8443])
        self.assertEqual(report["external_count"], 3)


if __name__ == "__main__":
    unittest.main()
