"""Catalogue area 10, wave 3 (G-0454..G-0475): offline container/Kubernetes audit.

All inputs are synthetic documents written here or inline JSON/YAML. No image
is pulled, no container runs, no cluster or registry is contacted and no
credentials are read. G-0451..G-0453 are covered by tests/test_oci_inventory.py.
"""

import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel.cloud_native_audit import (
    analyze_compose,
    broad_cluster_bindings,
    capability_report,
    compare_compose,
    compare_isolation,
    compare_rbac,
    detect_host_mounts,
    detect_root_user,
    group_audit_events,
    group_docker_events,
    image_inventory,
    inspect_image_config,
    isolation_modes,
    label_inventory,
    load_kubernetes_audit,
    mutable_tag_findings,
    namespaces_without_policy,
    network_policy_map,
    normalize_docker_inspect,
    pod_security_admission,
    rbac_changes,
    seccomp_report,
    validate_apparmor,
    volume_usage,
    yaml_documents,
)
from garbage_intel.errors import ValidationError

DIGEST = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def manifest(digest=DIGEST, *, annotations=None):
    doc = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest, "size": 10},
        "layers": [],
    }
    if annotations:
        doc["annotations"] = annotations
    return doc


def image_config_blob(**overrides):
    config = {
        "Env": ["APP=web", "TOKEN=a=b"],
        "Entrypoint": ["/bin/sh", "-c"],
        "Cmd": ["echo hi"],
        "User": "1000:1000",
        "WorkingDir": "/app",
        "Labels": {"org.opencontainers.image.title": "web"},
    }
    config.update(overrides)
    return json.dumps({"architecture": "amd64", "os": "linux", "config": config}).encode("utf-8")


class YamlReaderTests(unittest.TestCase):
    def test_json_yaml_multidoc_and_json_lines(self):
        self.assertEqual(yaml_documents('{"kind": "Pod"}'), [{"kind": "Pod"}])
        text = "name: web\nvalues: [a, b]\nlabels: {app: web, tier: front}\nenabled: true\n"
        self.assertEqual(yaml_documents(text), [{
            "name": "web", "values": ["a", "b"],
            "labels": {"app": "web", "tier": "front"}, "enabled": True,
        }])
        docs = yaml_documents("---\nkind: Pod\n---\nkind: Service\n")
        self.assertEqual([doc["kind"] for doc in docs if doc], ["Pod", "Service"])
        self.assertEqual(yaml_documents('{"a": 1}\n{"a": 2}\n'), [{"a": 1}, {"a": 2}])

    def test_nested_lists_and_block_scalars(self):
        text = "metadata:\n  name: web\ncommand:\n  - name: a\n    args:\n      - one\n      - two\nnote: |\n  line one\n  line two\n"
        parsed = yaml_documents(text)[0]
        self.assertEqual(parsed["metadata"]["name"], "web")
        self.assertEqual(parsed["command"], [{"name": "a", "args": ["one", "two"]}])
        self.assertEqual(parsed["note"], "line one\nline two")

    def test_rejects_unsafe_or_unsupported_yaml(self):
        for text in ("x: &anchor value\n", "x: *alias\n", "x: !!str 1\n", "x:\n\t- bad\n", "x: 1\nx: 2\n"):
            with self.subTest(text=text), self.assertRaises(ValidationError):
                yaml_documents(text)
        with self.assertRaises(ValidationError):
            yaml_documents("https://example.invalid/manifest.yaml")
        with self.assertRaises(ValidationError):
            yaml_documents(123)


class ImageTests(unittest.TestCase):
    def test_g0454_inspects_config_without_running_anything(self):
        blobs = {DIGEST: image_config_blob()}
        result = inspect_image_config(manifest(), blobs)
        self.assertEqual(result["env"], {"APP": "web", "TOKEN": "a=b"})
        self.assertEqual(result["entrypoint"], ["/bin/sh", "-c"])
        self.assertEqual(result["cmd"], ["echo hi"])
        self.assertEqual(result["working_dir"], "/app")
        self.assertEqual(result["labels"], {"org.opencontainers.image.title": "web"})
        self.assertEqual(result["digest"], DIGEST)
        with self.assertRaises(ValidationError):
            inspect_image_config(manifest(), {})

    def test_g0455_detects_only_explicit_root(self):
        blobs = {DIGEST: image_config_blob(User="root")}
        root = detect_root_user(inspect_image_config(manifest(), blobs))
        self.assertEqual((root["root"], root["status"]), (True, "root"))
        self.assertEqual(detect_root_user({"user": "0:0"})["root"], True)
        self.assertEqual(detect_root_user({"user": "1000"})["root"], False)
        unknown = detect_root_user(inspect_image_config(manifest(), {DIGEST: image_config_blob(User=None)}))
        self.assertIsNone(unknown["root"])
        self.assertEqual(unknown["status"], "unknown")

    def test_g0456_catalogues_labels_and_project_conventions(self):
        images = {
            "alpha/one": {"project": "alpha", "labels": {"team": "infra", "source": "git"}},
            "alpha/two": {"project": "alpha",
                          "manifest": manifest(annotations={"org.opencontainers.image.source": "git"})},
            "beta/one": {"project": "beta", "labels": {"team": "other"}},
            "beta/two": {"project": "beta", "labels": {"owner": "sre"}},
        }
        report = label_inventory(images)
        self.assertEqual(report["images"][0]["labels"]["team"], "infra")
        source = next(key for key in report["keys"] if key["key"] == "org.opencontainers.image.source")
        self.assertEqual(source["present_in"], ["alpha/two"])
        convention = next(item for item in report["conventions"]
                          if item["project"] == "alpha" and item["key"] == "team")
        self.assertEqual(convention["missing_in"], ["alpha/two"])
        beta = next(item for item in report["conventions"]
                    if item["project"] == "beta" and item["key"] == "owner")
        self.assertEqual(beta["missing_in"], ["beta/one"])

    def test_g0457_inventory_by_digest_tag_and_platform(self):
        images = [
            {"name": "registry:5000/team/app:v1.2.3", "manifest": manifest(
                annotations={"org.opencontainers.image.digest": DIGEST}), "platform": "linux/amd64"},
            {"name": "candidate", "tag": "candidate", "manifest": manifest(DIGEST_B),
             "blobs": {DIGEST_B: image_config_blob()}},
        ]
        report = image_inventory(images)
        self.assertEqual(report["by_tag"]["v1.2.3"], [DIGEST])
        candidate = next(entry for entry in report["entries"] if "candidate" in entry["tags"])
        self.assertTrue(candidate["digest"].startswith("sha256:"))
        self.assertEqual(candidate["platform"], "linux/amd64")
        self.assertEqual(report["counts"], {"images": 2, "tags": 2})

    def test_g0458_flags_mutable_tags_advisorily(self):
        text = "\n".join([
            "apiVersion: v1", "kind: Pod", "metadata:", "  name: web", "spec:", "  containers:",
            "    - name: a", "      image: nginx:latest",
            "    - name: b", "      image: app@sha256:" + "c" * 64,
            "    - name: c", "      image: app:v1.2.3",
            "    - name: d", "      image: alpine",
        ])
        report = mutable_tag_findings(text)
        self.assertEqual(report["counts"], {"pinned": 1, "mutable": 2, "unverifiable": 1})
        by_container = {item["container"]: item for item in report["findings"]}
        self.assertEqual(by_container["a"]["reason"], "tag 'latest' is a known mutable name")
        self.assertEqual(by_container["b"]["status"], "pinned")
        extra = mutable_tag_findings(text, extra_mutable_tags=["v1.2.3"])
        self.assertEqual(extra["counts"]["mutable"], 3)


class ComposeTests(unittest.TestCase):
    COMPOSE = """version: '3.9'
services:
  web:
    image: nginx:1.25
    depends_on:
      - db
    networks:
      - front
    volumes:
      - data:/data
      - ./local:/local
  db:
    image: postgres:16
    secrets:
      - dbpass
volumes:
  data: {}
networks:
  front: {}
secrets:
  dbpass:
    file: ./pass.txt
"""

    def test_g0459_validates_service_references(self):
        report = analyze_compose(self.COMPOSE)
        self.assertEqual(report["counts"]["services"], 2)
        self.assertEqual((report["problems"], report["counts"]["missing_service"]), ([], 0))
        broken = self.COMPOSE.replace("- db\n", "- missing\n").replace("data:/data", "lost:/data")
        problems = analyze_compose(broken)["problems"]
        kinds = {(item["type"], item["reference"]) for item in problems}
        self.assertIn(("missing_service", "missing"), kinds)
        self.assertIn(("missing_volume", "lost"), kinds)

    def test_g0460_highlights_security_changes(self):
        before = analyze_compose(self.COMPOSE)
        after = self.COMPOSE.replace("image: nginx:1.25", "image: nginx:1.26\n    privileged: true\n    cap_add:\n      - NET_ADMIN")
        report = compare_compose(self.COMPOSE, after)
        fields = {(item["service"], item["field"]): item for item in report["changes"]}
        self.assertTrue(fields[("web", "privileged")]["security"])
        self.assertTrue(fields[("web", "image")]["security"])
        self.assertEqual(fields[("web", "privileged")]["after"], "true")
        unchanged = compare_compose(self.COMPOSE, self.COMPOSE)
        self.assertEqual(unchanged["counts"]["changes"], 0)


class DockerTests(unittest.TestCase):
    INSPECT = [{
        "Id": "cid-1", "Name": "/web",
        "Config": {"Image": "nginx:1.2", "Env": ["APP=web", "BAD=a=b"], "Labels": {"tier": "front"},
                   "User": "root", "Entrypoint": ["/bin/sh"], "Cmd": ["-c"], "WorkingDir": "/app"},
        "HostConfig": {"Privileged": True, "NetworkMode": "bridge", "CapAdd": ["NET_ADMIN"],
                       "CapDrop": ["CHOWN"], "Binds": ["/etc:/host/etc:ro"],
                       "SecurityOpt": ["seccomp=unconfined"],
                       "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock",
                                   "Destination": "/docker.sock", "ReadOnly": False}]},
        "State": {"Status": "running"},
    }]

    def test_g0461_normalizes_inspect(self):
        report = normalize_docker_inspect(self.INSPECT)
        item = report["containers"][0]
        self.assertEqual((item["id"], item["name"], item["image"]), ("cid-1", "web", "nginx:1.2"))
        self.assertEqual(item["env"], {"APP": "web", "BAD": "a=b"})
        self.assertEqual(item["cap_add"], ["NET_ADMIN"])
        self.assertTrue(item["privileged"])
        self.assertEqual(item["status"], "running")
        self.assertEqual([mount["host_path"] if "host_path" in mount else mount["source"]
                          for mount in item["mounts"]], ["/var/run/docker.sock"])

    def test_g0462_groups_events_by_container(self):
        events = [
            {"status": "start", "time": 2, "Actor": {"ID": "aaa", "Attributes": {"image": "nginx"}}},
            {"status": "die", "id": "bbb", "time": 1},
            {"status": "stop", "id": "aaa", "timeNano": 3_000_000_000},
        ]
        report = group_docker_events(events)
        self.assertEqual(report["total"], 3)
        self.assertEqual([item["id"] for item in report["containers"]], ["aaa", "bbb"])
        first = report["containers"][0]
        self.assertEqual(first["statuses"], {"start": 1, "stop": 1})
        self.assertEqual(first["image"], "nginx")
        self.assertEqual(first["events"][0]["status"], "start")

    def test_g0463_maps_volumes_to_services(self):
        volumes = [{"Name": "data", "Driver": "local"}, {"Name": "orphan", "Driver": "local"}]
        services = {"services": {"web": {"image": "nginx", "volumes": ["data:/data", "./local:/local"]}}}
        report = volume_usage(volumes, services)
        by_name = {item["name"]: item for item in report["volumes"]}
        self.assertTrue(by_name["data"]["used"])
        self.assertEqual(by_name["data"]["used_by"], [{"service": "web", "target": "/data"}])
        self.assertFalse(by_name["orphan"]["used"])
        self.assertEqual(report["unresolved"], [])
        plain = volume_usage({"data": {"Driver": "local"}, "orphan": {"Driver": "local"}}, services)
        self.assertEqual([item["name"] for item in plain["volumes"]], ["data", "orphan"])

    def test_g0464_detects_sensitive_host_mounts(self):
        configs = [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod"}, "spec": {
                "volumes": [{"name": "etc", "hostPath": {"path": "/etc"}}],
                "containers": [{"name": "app", "image": "nginx", "volumeMounts": [
                    {"name": "etc", "mountPath": "/host/etc", "readOnly": True}]}]}},
            {"services": {"web": {"image": "nginx", "volumes": [
                "/var/run/docker.sock:/var/run/docker.sock", "/data:/data"]}}},
            {"process": {}, "linux": {"namespaces": [], "mounts": [
                {"type": "bind", "source": "/proc", "destination": "/host/proc"}]}},
        ]
        report = detect_host_mounts(configs)
        risks = {(item["workload"], item["host_path"]): item for item in report["findings"]}
        self.assertEqual(risks[("pod", "/etc")]["risk"], "medium")
        self.assertTrue(risks[("pod", "/etc")]["read_only"])
        self.assertEqual(risks[("web", "/var/run/docker.sock")]["risk"], "high")
        self.assertEqual(risks[("", "/proc")]["risk"], "high")
        self.assertEqual(risks[("web", "/data")]["risk"], "none")
        self.assertEqual(report["counts"]["high"], 2)


class RuntimeHardeningTests(unittest.TestCase):
    def test_g0465_lists_capabilities_and_dangerous_ones(self):
        configs = [
            {"process": {"capabilities": {"bounding": ["CAP_NET_ADMIN", "CHOWN"], "drop": ["CAP_CHOWN"]}},
             "linux": {}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"}, "spec": {"containers": [
                {"name": "app", "image": "nginx", "securityContext": {"capabilities": {"add": ["SYS_PTRACE"]}}}]}},
        ]
        report = capability_report(configs)
        self.assertEqual(report["workloads"][0]["effective"], ["CAP_NET_ADMIN"])
        self.assertEqual(report["workloads"][0]["drop"], ["CAP_CHOWN"])
        self.assertEqual(report["dangerous_capabilities"], ["CAP_NET_ADMIN", "CAP_SYS_PTRACE"])

    def test_g0466_compares_isolation_modes(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"}, "spec": {
            "hostNetwork": True, "hostPID": False, "containers": [
                {"name": "app", "image": "nginx", "securityContext": {"privileged": True}}]}}
        oci = {"process": {}, "linux": {"namespaces": [{"type": "network", "path": "/proc/1/ns/net"}]}}
        report = isolation_modes([pod, oci])
        self.assertEqual(report["counts"]["workloads"], 2)
        web = next(item for item in report["workloads"] if item["workload"] == "web")
        self.assertTrue(web["modes"]["host_network"])
        self.assertTrue(web["modes"]["privileged"])
        runtime = next(item for item in report["workloads"] if item["modes"]["namespaces"])
        self.assertEqual(runtime["modes"]["namespaces"][0]["type"], "network")
        changed = json.loads(json.dumps(pod))
        changed["spec"]["hostNetwork"] = False
        diff = compare_isolation([pod], [changed])
        self.assertEqual(diff["differences"][0]["field"], "host_network")
        self.assertFalse(diff["differences"][0]["after"])

    def test_g0467_interprets_seccomp_metadata(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web", "annotations": {
            "seccomp.security.alpha.kubernetes.io/pod": "runtime/default"}}, "spec": {
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "app", "image": "nginx", "securityContext": {
                "seccompProfile": {"type": "Localhost", "localhostProfile": "custom.json"}}}]}}
        inspect = self_docker_seccomp()
        oci = {"process": {}, "linux": {"seccomp": {
            "defaultAction": "SCMP_ACT_ERRNO", "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [{"names": ["open"], "action": "SCMP_ACT_ALLOW"}]}}}
        report = seccomp_report([pod, inspect, oci])
        levels = {item["level"] for item in report["references"]}
        self.assertIn("runtime-default", levels)
        self.assertIn("localhost", levels)
        self.assertIn("unconfined", levels)
        declared = next(item for item in report["references"] if item["origin"] == "linux.seccomp")
        self.assertEqual(declared["default_action"], "SCMP_ACT_ERRNO")
        self.assertEqual(declared["syscall_count"], 1)
        self.assertTrue(any(item["message"].startswith("seccomp is explicitly unconfined")
                            for item in report["findings"]))

    def test_g0468_validates_apparmor_profiles(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web", "annotations": {
            "container.apparmor.security.beta.kubernetes.io/app": "localhost/custom",
            "container.apparmor.security.beta.kubernetes.io/sidecar": "localhost/../bad"}},
            "spec": {"containers": [{"name": "app", "image": "nginx"}]}}
        report = validate_apparmor([pod, self_docker_seccomp()], known_profiles=["custom"])
        statuses = {item["profile"]: item["status"] for item in report["references"]}
        self.assertEqual(statuses["localhost/custom"], "localhost")
        self.assertEqual(statuses["localhost/../bad"], "invalid")
        self.assertEqual(statuses["unconfined"], "unconfined")
        self.assertFalse(report["valid"])
        self.assertEqual(validate_apparmor([pod], known_profiles=[])["counts"]["unknown"], 1)


def self_docker_seccomp():
    return {"Name": "/legacy", "Config": {"Image": "nginx"}, "HostConfig": {
        "SecurityOpt": ["seccomp=unconfined", "apparmor=unconfined"]}}


class KubernetesAuditRbacTests(unittest.TestCase):
    EVENTS = [
        {"verb": "get", "objectRef": {"resource": "pods", "namespace": "default"},
         "stage": "RequestReceived", "responseStatus": {"code": 200}, "user": {"username": "alice"}},
        {"verb": "create", "objectRef": {"resource": "pods", "namespace": "default"},
         "stage": "ResponseComplete", "responseStatus": {"code": 201}, "user": {"username": "bob"}},
        {"verb": "patch", "objectRef": {"resource": "rolebindings", "namespace": "kube-system",
                                        "name": "admins"},
         "stage": "ResponseComplete", "requestReceivedTimestamp": "2026-11-29T10:00:00Z",
         "requestObject": {"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                           "subjects": [{"kind": "User", "name": "alice"},
                                        {"kind": "ServiceAccount", "name": "deploy"}]},
         "user": {"username": "carol"}},
    ]

    def test_g0469_loads_and_groups_audit_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plain = root / "audit.json"
            plain.write_text(json.dumps(self.EVENTS), encoding="utf-8")
            zipped = root / "audit.json.gz"
            zipped.write_bytes(gzip.compress(json.dumps(self.EVENTS).encode("utf-8")))
            nested = root / "nested"
            nested.mkdir()
            (nested / "part.json").write_text(json.dumps({"items": self.EVENTS[:2]}), encoding="utf-8")
            self.assertEqual(len(load_kubernetes_audit(plain)), 3)
            self.assertEqual(len(load_kubernetes_audit(zipped)), 3)
            self.assertEqual(len(load_kubernetes_audit(nested)), 2)
        with self.assertRaises(ValidationError):
            load_kubernetes_audit("https://example.invalid/audit")
        report = group_audit_events(self.EVENTS)
        self.assertEqual(report["total"], 3)
        self.assertEqual([item["namespace"] for item in report["groups"]], ["default", "default", "kube-system"])
        created = next(item for item in report["groups"] if item["verb"] == "create")
        self.assertEqual(created["stages"], {"ResponseComplete": 1})
        self.assertNotIn("alice", json.dumps(report))

    def test_g0470_reconstructs_rbac_changes(self):
        report = rbac_changes(self.EVENTS)
        self.assertEqual(report["count"], 1)
        change = report["changes"][0]
        self.assertEqual(change["verb"], "patch")
        self.assertEqual(change["role_ref"], {"kind": "ClusterRole", "name": "cluster-admin"})
        self.assertEqual(change["subjects"], [
            {"kind": "ServiceAccount", "name": "deploy", "namespace": None},
            {"kind": "User", "name": "<redacted>", "namespace": None},
        ])
        self.assertEqual(change["time"], "2026-11-29T10:00:00Z")

    def test_g0471_lists_broad_cluster_bindings(self):
        snapshot = [
            {"kind": "ClusterRole", "metadata": {"name": "custom"}, "rules": [
                {"apiGroups": ["*"], "resources": ["pods"], "verbs": ["get"]}]},
            {"kind": "ClusterRoleBinding", "metadata": {"name": "wide"},
             "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
             "subjects": [{"kind": "User", "name": "alice"}, {"kind": "Group", "name": "ops"}]},
            {"kind": "ClusterRoleBinding", "metadata": {"name": "custom-bind"},
             "roleRef": {"kind": "ClusterRole", "name": "custom"},
             "subjects": [{"kind": "ServiceAccount", "name": "robot", "namespace": "default"}]},
            {"kind": "ClusterRoleBinding", "metadata": {"name": "narrow"},
             "roleRef": {"kind": "ClusterRole", "name": "reader"}, "subjects": []},
        ]
        report = broad_cluster_bindings(snapshot)
        self.assertEqual(report["bindings"], 3)
        self.assertEqual([item["binding"] for item in report["findings"]], ["custom-bind", "wide"])
        self.assertEqual(report["findings"][1]["subject_kinds"], ["Group", "User"])
        self.assertNotIn("alice", json.dumps(report))

    def test_g0472_compares_rbac_snapshots(self):
        def role(verbs):
            return [
                {"kind": "Role", "metadata": {"name": "reader", "namespace": "default"},
                 "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": verbs}]},
                {"kind": "RoleBinding", "metadata": {"name": "readers", "namespace": "default"},
                 "roleRef": {"kind": "Role", "name": "reader"},
                 "subjects": [{"kind": "ServiceAccount", "name": "app"}]},
            ]
        before, after = role(["get"]), role(["get", "list"])
        after[1]["roleRef"]["name"] = "editor"
        report = compare_rbac(before, after)
        self.assertEqual(report["counts"], {"added": 0, "removed": 0, "changed": 2})
        change = next(item for item in report["changes"] if item["category"] == "roles")
        self.assertIn("rules", change["details"])
        binding = next(item for item in report["changes"] if item["category"] == "rolebindings")
        self.assertEqual(binding["details"]["role_ref"]["after"]["name"], "editor")


class NetworkPsaTests(unittest.TestCase):
    POLICIES = """---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-web
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              team: front
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: prod
spec:
  podSelector: {}
  policyTypes:
    - Egress
"""

    def test_g0473_maps_policies_and_renders_coverage(self):
        report = network_policy_map(self.POLICIES)
        self.assertEqual(report["counts"], {"policies": 2, "namespaces": 2})
        first = report["policies"][0]
        self.assertEqual(first["pod_selector"], "app=web")
        self.assertEqual(first["policy_types"], ["Egress", "Ingress"])
        self.assertIn("namespaceSelector: team=front", first["ingress_peers"][0])
        self.assertIn("default (1 policy/policies)", report["diagram"])
        self.assertIn("podSelector: app=web", report["diagram"])

    def test_g0474_finds_namespaces_without_policy(self):
        namespaces = ["default", "prod", "kube-system"]
        report = namespaces_without_policy(namespaces, self.POLICIES)
        self.assertTrue(report["complete"])
        self.assertEqual(report["without_policy"], ["kube-system"])
        unknown = namespaces_without_policy(None, self.POLICIES)
        self.assertFalse(unknown["complete"])
        self.assertEqual(unknown["without_policy"], [])

    def test_g0475_interprets_psa_labels(self):
        resources = """---
apiVersion: v1
kind: Namespace
metadata:
  name: secure
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: baseline
    pod-security.kubernetes.io/warn: privileged
---
apiVersion: v1
kind: Namespace
metadata:
  name: legacy
  labels:
    pod-security.kubernetes.io/enforce: bogus
---
apiVersion: v1
kind: Namespace
metadata:
  name: plain
---
apiVersion: v1
kind: Pod
metadata:
  name: stray
  labels:
    pod-security.kubernetes.io/enforce: restricted
spec:
  containers:
    - name: app
      image: nginx
"""
        report = pod_security_admission(resources)
        self.assertEqual([item["name"] for item in report["namespaces"]], ["legacy", "plain", "secure"])
        secure = report["namespaces"][2]
        self.assertEqual(secure["enforce"], {"level": "restricted", "version": "v1.30", "declared": True})
        self.assertEqual(report["namespaces"][0]["enforce"]["level"], "bogus")
        self.assertFalse(report["namespaces"][1]["enforce"]["declared"])
        self.assertEqual(secure["audit"]["level"], "baseline")
        messages = [item["message"] for item in report["findings"]]
        self.assertTrue(any("invalid PSA enforce level" in item for item in messages))
        self.assertTrue(any("belong to Namespace objects" in item for item in messages))
        self.assertTrue(any("no enforce label declared" in item for item in messages))


class OfflineAndLimitsTests(unittest.TestCase):
    def test_no_socket_or_url_fetch_is_used(self):
        with mock.patch("socket.create_connection", side_effect=AssertionError("network")), \
             mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
            self.assertEqual(group_audit_events([])["total"], 0)
            self.assertEqual(detect_host_mounts([])["mounts"], 0)
            self.assertEqual(validate_apparmor([])["counts"]["references"], 0)
            self.assertEqual(image_inventory([])["counts"]["images"], 0)

    def test_bounded_inputs_and_bad_documents(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.json"
            path.write_bytes(b"x" * (8 * 1024 * 1024 + 1))
            with self.assertRaises(ValidationError):
                load_kubernetes_audit(path)
        with self.assertRaises(ValidationError):
            yaml_documents("flow: [" + ",".join("x" for _ in range(3000)) + "]")


if __name__ == "__main__":
    unittest.main()
