"""Regression guard for the W3-10A gap closure (catalogue G-0451..G-0475).

This suite does not reimplement any feature. It checks that the wave-3 merge
still exposes the documented implementation, documentation and tests for every
ID, and that the offline/non-goal contract survives future merges. The guards
are deliberately static where possible so a dropped function, doc row or test
is caught immediately.

Only the two modules of this block are inspected; no other test module is
imported or executed here.
"""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import cloud_native_audit as audit
from garbage_intel import oci_inventory as oci
from garbage_intel.errors import ValidationError

ROOT = Path(__file__).resolve().parents[1]

# Per-ID mapping: ID -> (module, public function name(s)). G-0451..G-0453 stay
# in oci_inventory; audit must not duplicate them, and vice versa.
OCI_IDS = {
    "G-0451": ("validate_manifest",),
    "G-0452": ("compare_digests",),
    "G-0453": ("layer_report",),
}
AUDIT_IDS = {
    "G-0454": ("inspect_image_config",),
    "G-0455": ("detect_root_user",),
    "G-0456": ("label_inventory",),
    "G-0457": ("image_inventory",),
    "G-0458": ("mutable_tag_findings",),
    "G-0459": ("analyze_compose",),
    "G-0460": ("compare_compose",),
    "G-0461": ("normalize_docker_inspect",),
    "G-0462": ("group_docker_events",),
    "G-0463": ("volume_usage",),
    "G-0464": ("detect_host_mounts",),
    "G-0465": ("capability_report",),
    "G-0466": ("isolation_modes", "compare_isolation"),
    "G-0467": ("seccomp_report",),
    "G-0468": ("validate_apparmor",),
    "G-0469": ("load_kubernetes_audit", "group_audit_events"),
    "G-0470": ("rbac_changes",),
    "G-0471": ("broad_cluster_bindings",),
    "G-0472": ("compare_rbac",),
    "G-0473": ("network_policy_map",),
    "G-0474": ("namespaces_without_policy",),
    "G-0475": ("pod_security_admission",),
}
ALL_IDS = {**OCI_IDS, **AUDIT_IDS}

# Tests that cover G-0451..G-0453 predate the ID naming convention; map them
# explicitly instead of renaming existing tests.
OCI_TESTS = {
    "G-0451": "test_valid_manifest_with_exported_blobs",
    "G-0452": "test_manifest_shaped_inventory_matches",
    "G-0453": "test_sizes_from_exported_blobs",
}


def _methods(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _imports(path: Path) -> set[tuple[str, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    result: set[tuple[str, int]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update((alias.name.split(".")[0], 0) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.add((node.module.split(".")[0] if node.module else "", node.level))
    return result


class CoverageMatrixTests(unittest.TestCase):
    """Every ID keeps a doc row, an implementation and a test."""

    def test_all_twentyfive_ids_are_documented(self):
        oci_doc = (ROOT / "docs" / "OCI_INVENTORY.md").read_text(encoding="utf-8")
        audit_doc = (ROOT / "docs" / "W3_10A.md").read_text(encoding="utf-8")
        for ident, names in OCI_IDS.items():
            with self.subTest(id=ident):
                self.assertIn(ident, oci_doc)
                for name in names:
                    self.assertIn(name, oci_doc)
        for ident in AUDIT_IDS:
            with self.subTest(id=ident):
                self.assertIn(f"| {ident} |", audit_doc)

    def test_all_ids_have_callable_implementation(self):
        for ident, names in ALL_IDS.items():
            module = oci if ident in OCI_IDS else audit
            for name in names:
                with self.subTest(id=ident, function=name):
                    self.assertTrue(callable(getattr(module, name, None)))
                    if module is audit:
                        self.assertIn(name, audit.__all__)

    def test_all_ids_have_a_test(self):
        audit_methods = _methods(ROOT / "tests" / "test_w3_10a.py")
        oci_methods = _methods(ROOT / "tests" / "test_oci_inventory.py")
        for ident in AUDIT_IDS:
            with self.subTest(id=ident):
                self.assertTrue(any(
                    name.startswith("test_" + ident.lower().replace("-", ""))
                    for name in audit_methods
                ))
        for ident, method in OCI_TESTS.items():
            with self.subTest(id=ident):
                self.assertIn(method, oci_methods)

    def test_blocks_are_not_duplicated(self):
        audit_source = (ROOT / "garbage_intel" / "cloud_native_audit.py").read_text(encoding="utf-8")
        oci_source = (ROOT / "garbage_intel" / "oci_inventory.py").read_text(encoding="utf-8")
        for name in OCI_IDS.values():
            for function in name:
                self.assertNotIn(f"def {function}(", audit_source)
        for names in AUDIT_IDS.values():
            for function in names:
                self.assertNotIn(f"def {function}(", oci_source)

    def test_docs_state_the_skipped_ids_explicitly(self):
        audit_doc = (ROOT / "docs" / "W3_10A.md").read_text(encoding="utf-8")
        for ident in OCI_IDS:
            self.assertIn(ident, audit_doc)
        self.assertIn("Não foram duplicadas", audit_doc)


class OfflineContractTests(unittest.TestCase):
    """No network, no execution: enforced statically and behaviourally."""

    ALLOWED_IMPORTS = {
        "__future__", "collections", "copy", "datetime", "gzip", "hashlib",
        "json", "os", "pathlib", "re", "struct", "typing", "zlib", "errors",
    }
    FORBIDDEN_CALLS = {
        "urlopen", "urlretrieve", "create_connection", "socket", "system",
        "popen", "Popen", "check_output", "eval", "exec", "__import__",
    }

    def test_only_stdlib_and_validation_error_are_imported(self):
        for path in (ROOT / "garbage_intel" / "cloud_native_audit.py",
                     ROOT / "garbage_intel" / "oci_inventory.py"):
            for name, level in _imports(path):
                with self.subTest(path=path.name, module=name):
                    self.assertIn(name, self.ALLOWED_IMPORTS)
                    self.assertIn(level, (0, 1))

    def test_no_network_or_execution_calls_in_source(self):
        for path in (ROOT / "garbage_intel" / "cloud_native_audit.py",
                     ROOT / "garbage_intel" / "oci_inventory.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                with self.subTest(path=path.name, call=name):
                    self.assertNotIn(name, self.FORBIDDEN_CALLS)

    def test_every_public_function_is_offline_and_serializable(self):
        digest = "sha256:" + "a" * 64
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": digest, "size": 10},
            "layers": [],
        }
        blob = json.dumps({"config": {"Env": [], "Labels": {}}}).encode("utf-8")
        calls = {
            "yaml_documents": (("kind: Pod",), {}),
            "inspect_image_config": ((manifest, {digest: blob}), {}),
            "detect_root_user": (({},), {}),
            "label_inventory": (([],), {}),
            "image_inventory": (([],), {}),
            "mutable_tag_findings": (([],), {}),
            "analyze_compose": (({"services": {}},), {}),
            "compare_compose": (({"services": {}}, {"services": {}}), {}),
            "normalize_docker_inspect": (([],), {}),
            "group_docker_events": (([],), {}),
            "volume_usage": (([], []), {}),
            "detect_host_mounts": (([],), {}),
            "capability_report": (([],), {}),
            "isolation_modes": (([],), {}),
            "compare_isolation": (([], []), {}),
            "seccomp_report": (([],), {}),
            "validate_apparmor": (([],), {}),
            "load_kubernetes_audit": (([],), {}),
            "group_audit_events": (([],), {}),
            "rbac_changes": (([],), {}),
            "broad_cluster_bindings": (([],), {}),
            "compare_rbac": (([], []), {}),
            "network_policy_map": (([],), {}),
            "namespaces_without_policy": (([], []), {}),
            "pod_security_admission": (([],), {}),
        }
        oci_calls = {
            "sha256_digest": ((b"x",), {}),
            "validate_manifest": ((manifest,), {}),
            "compare_digests": ((manifest, {"config": digest, "layers": []}), {}),
            "layer_report": ((manifest,), {}),
        }
        with mock.patch("socket.socket", side_effect=AssertionError("network")), \
             mock.patch("socket.create_connection", side_effect=AssertionError("network")), \
             mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
            for name, (args, kwargs) in calls.items():
                with self.subTest(module="cloud_native_audit", function=name):
                    json.dumps(getattr(audit, name)(*args, **kwargs))
            for name, (args, kwargs) in oci_calls.items():
                with self.subTest(module="oci_inventory", function=name):
                    json.dumps(getattr(oci, name)(*args, **kwargs))

    def test_urls_and_unc_paths_are_refused(self):
        sources = (
            "https://example.invalid/manifest.yaml",
            "http://example.invalid/audit.json",
            "\\\\host\\share\\export.json",
        )
        with mock.patch("socket.socket", side_effect=AssertionError("network")), \
             mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
            for source in sources:
                for function in (audit.yaml_documents, audit.load_kubernetes_audit):
                    with self.subTest(source=source, function=function.__name__):
                        with self.assertRaises(ValidationError):
                            function(source)

    def test_local_exports_still_load_offline(self):
        payload = json.dumps([{"verb": "get", "objectRef": {"resource": "pods"}}])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.json"
            path.write_text(payload, encoding="utf-8")
            with mock.patch("socket.socket", side_effect=AssertionError("network")), \
                 mock.patch("socket.create_connection", side_effect=AssertionError("network")), \
                 mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
                self.assertEqual(len(audit.load_kubernetes_audit(path)), 1)
                self.assertEqual(len(audit.yaml_documents(path)), 1)

    def test_limits_match_documented_values(self):
        self.assertEqual(audit.MAX_TEXT_BYTES, 8 * 1024 * 1024)
        self.assertEqual(audit.MAX_ITEMS, 10_000)


class NonGoalsTests(unittest.TestCase):
    """Read-only, advisory and privacy-preserving behaviour stays intact."""

    def test_no_username_or_source_ip_in_reports(self):
        events = [{
            "verb": "patch", "objectRef": {"resource": "rolebindings", "name": "wide"},
            "requestReceivedTimestamp": "2026-11-29T10:00:00Z",
            "user": {"username": "alice"}, "sourceIPs": ["203.0.113.9"],
            "requestObject": {
                "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "User", "name": "alice"}],
                "rules": [{"verbs": ["*"], "resources": ["*"], "apiGroups": ["*"]}],
            },
        }]
        before, after = [], events
        reports = (
            audit.group_audit_events(events),
            audit.rbac_changes(events),
            audit.broad_cluster_bindings(events),
            audit.compare_rbac(before, after),
        )
        for report in reports:
            dump = json.dumps(report)
            with self.subTest(report=dump[:40]):
                self.assertNotIn("alice", dump)
                self.assertNotIn("203.0.113.9", dump)
        self.assertEqual(
            audit.rbac_changes(events)["changes"][0]["subjects"][0]["name"],
            "<redacted>",
        )

    def test_mutable_tags_remain_advisory(self):
        pod = {"kind": "Pod", "metadata": {"name": "web"},
               "spec": {"containers": [{"name": "app", "image": "nginx:latest"}]}}
        report = audit.mutable_tag_findings([pod])
        self.assertEqual(report["counts"]["mutable"], 1)
        self.assertEqual(set(report) - {"findings", "counts", "warnings"}, set())

    def test_yaml_guesswork_still_raises(self):
        for text in ("x: &a 1\n", "x: *a\n", "x: !!str 1\n", "x: 1\nx: 2\n"):
            with self.subTest(text=text), self.assertRaises(ValidationError):
                audit.yaml_documents(text)


if __name__ == "__main__":
    unittest.main()
