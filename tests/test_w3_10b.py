"""W3-10B: auditoria Kubernetes offline (catálogo G-0476 a G-0500)."""

import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import k8s_audit as k8s
from garbage_intel.errors import ValidationError


def deployment(**overrides):
    """Deployment mínimo com um container e pod spec customizáveis."""
    container = {
        "name": "app",
        "image": "registry.example/app:1.2.3",
        **overrides.pop("container", {}),
    }
    pod_spec = {"containers": [container], **overrides.pop("pod_spec", {})}
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "prod"},
        "spec": {
            "template": {
                "metadata": {"labels": {"app": "web"}},
                "spec": pod_spec,
            }
        },
    }
    doc["spec"].update(overrides)
    return doc


SERVICE = {
    "apiVersion": "v1",
    "kind": "Service",
    "metadata": {"name": "db", "namespace": "prod"},
    "spec": {"selector": {"app": "db"}, "ports": [{"port": 5432}]},
}

# G-0500: fixtures propositalmente malformados para validar o parser.
MALFORMED_FIXTURES = {
    "tab_indent": ("kind: Deployment\n\tspec: {}\n", "tabe"),
    "duplicate_key": ("kind: Pod\nkind: Service\n", "chave duplicada"),
    "duplicate_flow_key": ("metadata: {name: x, name: y}\n", "chave duplicada"),
    "unclosed_flow": ("kind: Pod\nmetadata: {name: x\n", "não fechada"),
    "bad_flow_map": ("metadata: {name x}\n", "':' esperado"),
    "missing_colon": ("kind Pod\n", "esperado 'chave: valor'"),
    "bad_utf8": (b"kind: \xff\n", "UTF-8"),
    "anchor": ("kind: Pod\nmetadata: &m {name: x}\n", "âncoras"),
    "alias": ("kind: Pod\nmetadata: *m\n", "âncoras"),
    "tag": ("kind: Pod\nspec: !!str 1\n", "tags"),
    "unterminated_quote": ("kind: Pod\nmetadata:\n  name: \"abc\n", "aspas duplas"),
    "unexpected_indent": ("kind: Pod\nmetadata:\n    name: x\n  namespace: p\n", "indentação"),
    "directive": ("%YAML 1.2\n---\nkind: Pod\n", "diretivas"),
}


class ParserTests(unittest.TestCase):
    def test_parse_yaml_documents_flow_and_scalars(self):
        text = """
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg, namespace: prod}
data:
  flag: true
  count: 3
  ratio: 1.5
  path: /bin/sh
  quoted: "a: b"
  single: 'it''s ok'
  list: [a, b, {key: value}]
  script: |
    line1
    line2
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Namespace
  metadata:
    name: ns1
"""
        docs = k8s.parse_manifests(text)
        self.assertEqual([doc["kind"] for doc in docs], ["ConfigMap", "Namespace"])
        data = docs[0]["data"]
        self.assertEqual(data["flag"], True)
        self.assertEqual(data["count"], 3)
        self.assertEqual(data["ratio"], 1.5)
        self.assertEqual(data["quoted"], "a: b")
        self.assertEqual(data["single"], "it's ok")
        self.assertEqual(data["list"], ["a", "b", {"key": "value"}])
        self.assertEqual(data["script"], "line1\nline2\n")
        self.assertEqual(docs[1]["metadata"]["name"], "ns1")

    def test_folded_block_scalar(self):
        docs = k8s.parse_manifests("script: >\n  line1\n  line2\n")
        self.assertEqual(docs[0]["script"], "line1 line2\n")

    def test_parse_json_bytes_and_mapping(self):
        doc = deployment()
        self.assertEqual(k8s.parse_manifests(json.dumps(doc).encode()), [doc])
        self.assertEqual(k8s.parse_manifests(doc), [doc])
        self.assertEqual(k8s.parse_manifests([doc, SERVICE])[1], SERVICE)

    def test_indentless_sequences_and_comments(self):
        text = """kind: Kustomization
resources:
- base
- overlay # comentário
patches:
- path: p.yaml
  target: {kind: Deployment, name: web}
"""
        parsed = k8s.parse_manifests(text)[0]
        self.assertEqual(parsed["resources"], ["base", "overlay"])
        self.assertEqual(parsed["patches"][0]["target"], {"kind": "Deployment", "name": "web"})

    def test_malformed_fixtures(self):
        for name, (payload, reason) in MALFORMED_FIXTURES.items():
            with self.subTest(fixture=name):
                with self.assertRaises(k8s.ManifestParseError) as caught:
                    k8s.parse_manifests(payload)
                self.assertIn(reason, str(caught.exception))
                self.assertGreaterEqual(caught.exception.line, 0)
                self.assertTrue(caught.exception.reason)

    def test_invalid_input_types(self):
        with self.assertRaises(ValidationError):
            k8s.parse_manifests(42)
        with self.assertRaises(ValidationError):
            k8s.parse_manifests([1, "scalar"])

    def test_quantities(self):
        self.assertEqual(k8s._cpu_millicores("100m"), 100)
        self.assertEqual(k8s._cpu_millicores("1.5"), 1500)
        self.assertEqual(k8s._cpu_millicores("250u"), 0.25)
        self.assertEqual(k8s._memory_bytes("512Mi"), 512 * 1024**2)
        self.assertEqual(k8s._memory_bytes("1Gi"), 1024**3)
        self.assertEqual(k8s._memory_bytes("1000"), 1000)
        self.assertIsNone(k8s._memory_bytes("oops"))
        self.assertIsNone(k8s._cpu_millicores(True))


class WorkloadTests(unittest.TestCase):
    def test_iter_workloads_includes_cronjob_and_init_containers(self):
        cron = {
            "kind": "CronJob",
            "metadata": {"name": "backup", "namespace": "prod"},
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "initContainers": [{"name": "init", "image": "busybox"}],
                                "containers": [{"name": "main", "image": "app:1"}],
                            }
                        }
                    }
                }
            },
        }
        workloads = k8s.iter_workloads([cron, SERVICE])
        self.assertEqual(len(workloads), 1)
        self.assertEqual([item["name"] for item in workloads[0]["containers"]], ["init", "main"])
        self.assertEqual(workloads[0]["containers"][0]["type"], "initContainers")
        self.assertEqual(workloads[0]["label"], "prod/cronjob/backup")


class SecurityTests(unittest.TestCase):
    def test_g476_security_context(self):
        doc = deployment(
            container={
                "securityContext": {
                    "privileged": True,
                    "runAsUser": 0,
                    "runAsNonRoot": False,
                    "allowPrivilegeEscalation": True,
                    "capabilities": {"add": ["NET_ADMIN"], "drop": ["CHOWN"]},
                    "readOnlyRootFilesystem": False,
                    "seccompProfile": {"type": "Unconfined"},
                }
            }
        )
        result = k8s.audit_security_context([doc])
        self.assertEqual(result["counts"]["workloads"], 1)
        self.assertEqual(result["counts"]["containers"], 1)
        fields = {finding["field"] for finding in result["findings"]}
        self.assertTrue(
            {
                "privileged",
                "runAsUser",
                "runAsNonRoot",
                "allowPrivilegeEscalation",
                "capabilities.add",
                "capabilities.drop",
                "readOnlyRootFilesystem",
                "seccompProfile",
            }.issubset(fields)
        )
        self.assertIn("high", result["counts"]["by_severity"])

    def test_g476_secure_container_has_no_issues(self):
        doc = deployment(
            pod_spec={"securityContext": {"runAsNonRoot": True}},
            container={
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"]},
                    "readOnlyRootFilesystem": True,
                }
            },
        )
        result = k8s.audit_security_context([doc])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["items"][0]["containers"][0]["status"], "ok")


class HostTests(unittest.TestCase):
    def test_g477_host_flags_paths_and_ports(self):
        doc = deployment(
            pod_spec={
                "hostNetwork": True,
                "hostPID": True,
                "hostIPC": True,
                "volumes": [{"name": "logs", "hostPath": {"path": "/var/log", "type": "Directory"}}],
            },
            container={"ports": [{"containerPort": 80, "hostPort": 8080}]},
        )
        result = k8s.find_host_usage([doc])
        self.assertEqual(result["counts"]["host_paths"], 1)
        self.assertEqual(result["counts"]["with_host_flags"], 1)
        item = result["items"][0]
        self.assertTrue(item["host_network"] and item["host_pid"] and item["host_ipc"])
        self.assertEqual(item["host_path"][0]["path"], "/var/log")
        self.assertEqual(item["host_ports"][0]["host_port"], 8080)
        self.assertEqual(len(result["findings"]), 5)


class ServiceAccountTests(unittest.TestCase):
    def test_g478_projected_token_scope(self):
        doc = deployment(
            pod_spec={
                "serviceAccountName": "builder",
                "automountServiceAccountToken": True,
                "volumes": [
                    {
                        "name": "token",
                        "projected": {
                            "sources": [
                                {
                                    "serviceAccountToken": {
                                        "path": "token",
                                        "audience": "api.example",
                                        "expirationSeconds": 172800,
                                    }
                                }
                            ]
                        },
                    }
                ],
            }
        )
        result = k8s.audit_service_account_tokens([doc])
        item = result["items"][0]
        scope = item["token_volumes"][0]["scope"]
        self.assertEqual(scope["service_account"], "builder")
        self.assertEqual(scope["audience"], "api.example")
        self.assertEqual(scope["expiration_seconds"], 172800)
        self.assertEqual(scope["path"], "token")
        self.assertTrue(any("24h" in finding["message"] for finding in result["findings"]))

    def test_g478_direct_service_account_token_volume(self):
        doc = deployment(
            pod_spec={
                "serviceAccountName": "builder",
                "volumes": [
                    {
                        "name": "token",
                        "serviceAccountToken": {"path": "token", "audience": "api"},
                    }
                ],
            }
        )
        result = k8s.audit_service_account_tokens([doc])
        scope = result["items"][0]["token_volumes"][0]["scope"]
        self.assertEqual(scope["source"], "serviceAccountToken")
        self.assertEqual(scope["audience"], "api")

    def test_g478_default_account_flagged(self):
        result = k8s.audit_service_account_tokens([deployment()])
        self.assertTrue(any("padrão" in item["message"] for item in result["findings"]))


class ResourceTests(unittest.TestCase):
    def test_g479_valid_and_invalid_quantities(self):
        good = deployment(
            container={
                "resources": {
                    "requests": {"cpu": "100m", "memory": "128Mi"},
                    "limits": {"cpu": "500m", "memory": "256Mi"},
                }
            }
        )
        result = k8s.validate_resources([good])
        self.assertEqual(result["counts"]["valid"], 1)
        self.assertEqual(result["items"][0]["normalized"]["requests"]["memory"]["normalized"], 128 * 1024**2)
        bad = deployment(
            container={
                "resources": {
                    "requests": {"cpu": "2", "memory": "1Gi"},
                    "limits": {"cpu": "500m", "memory": "garbage"},
                }
            }
        )
        problems = k8s.validate_resources([bad])["items"][0]["issues"]
        self.assertTrue(any("inválida" in issue["message"] for issue in problems))
        self.assertTrue(any("excede" in issue["message"] for issue in problems))

    def test_g479_missing_resources_reported(self):
        result = k8s.validate_resources([deployment()])
        self.assertEqual(len(result["findings"]), 4)

    def test_g480_compare_with_exported_metrics(self):
        doc = deployment(
            container={
                "resources": {
                    "requests": {"cpu": "100m", "memory": "64Mi"},
                    "limits": {"cpu": "200m", "memory": "128Mi"},
                }
            }
        )
        metrics = {
            "prod/web/app": {
                "samples": [
                    {"timestamp": "2026-01-01T00:00:00Z", "cpu": "150m", "memory": "100Mi"},
                    {"timestamp": "2026-01-01T00:01:00Z", "cpu": "210m", "memory": "120Mi"},
                ]
            }
        }
        result = k8s.compare_resources_with_metrics([doc], metrics)
        self.assertEqual(result["counts"]["with_metrics"], 1)
        item = result["items"][0]
        self.assertEqual(item["ratios"]["cpu_to_request"], 2.1)
        self.assertGreater(item["ratios"]["memory_to_limit"], 0.9)
        self.assertTrue(any("pico" in issue for issue in item["issues"]))

    def test_g480_prometheus_matrix(self):
        doc = deployment(
            container={
                "resources": {
                    "requests": {"cpu": "100m", "memory": "64Mi"},
                    "limits": {"cpu": "1", "memory": "1Gi"},
                }
            }
        )
        metrics = {
            "status": "success",
            "data": {
                "resultType": "matrix",
                "result": [
                    {
                        "metric": {"__name__": "container_cpu_usage", "pod": "web", "container": "app", "namespace": "prod"},
                        "values": [[1700000000, "0.4"]],
                    },
                    {
                        "metric": {"__name__": "container_memory_usage", "pod": "web", "container": "app", "namespace": "prod"},
                        "values": [[1700000000, "52428800"]],
                    },
                ],
            },
        }
        result = k8s.compare_resources_with_metrics([doc], metrics)
        self.assertEqual(result["counts"]["with_metrics"], 1)
        self.assertEqual(result["items"][0]["metrics"]["cpu_peak_millicores"], 400)
        self.assertEqual(result["items"][0]["metrics"]["memory_peak_bytes"], 52428800)

    def test_g480_no_metrics_is_a_finding(self):
        result = k8s.compare_resources_with_metrics([deployment()], {})
        self.assertTrue(any("sem métricas" in issue for issue in result["items"][0]["issues"]))


class ProbeTests(unittest.TestCase):
    def test_g481_probe_types_and_parameters(self):
        doc = deployment(
            container={
                "livenessProbe": {
                    "httpGet": {"path": "/health", "port": 8080},
                    "periodSeconds": 5,
                    "timeoutSeconds": 10,
                },
                "readinessProbe": {"exec": {"command": ["true"]}},
                "startupProbe": {"tcpSocket": {"port": 8080}},
            }
        )
        result = k8s.analyze_probes([doc])
        probes = result["items"][0]["probes"]
        self.assertEqual(probes["liveness"]["type"], "httpGet")
        self.assertEqual(probes["readiness"]["type"], "exec")
        self.assertEqual(probes["startup"]["type"], "tcpSocket")
        self.assertEqual(result["counts"]["readiness"], 1)
        self.assertTrue(any("timeoutSeconds" in item["message"] for item in result["findings"]))

    def test_g481_missing_readiness(self):
        result = k8s.analyze_probes([deployment()])
        self.assertTrue(any("readinessProbe ausente" in item["message"] for item in result["findings"]))


class ImageTests(unittest.TestCase):
    def test_g482_pinned_and_unpinned(self):
        pinned = deployment(container={"image": "registry.example/app@sha256:" + "a" * 64})
        unpinned = deployment(container={"image": "nginx:latest"})
        untagged = deployment(container={"image": "nginx"})
        result = k8s.find_unpinned_images([pinned, unpinned, untagged])
        self.assertEqual(result["counts"]["pinned"], 1)
        self.assertEqual(result["counts"]["unpinned"], 2)
        statuses = [item["status"] for item in result["items"]]
        self.assertEqual(statuses, ["pinned", "unpinned", "unpinned"])
        self.assertTrue(any("tag mutável" in item["message"] for item in result["findings"]))

    def test_g482_missing_image_is_invalid(self):
        result = k8s.find_unpinned_images([deployment(container={"image": None})])
        self.assertEqual(result["counts"]["invalid"], 1)
        self.assertEqual(result["items"][0]["status"], "invalid")


class HelmTests(unittest.TestCase):
    def test_g483_non_secret_values_and_references(self):
        export = {
            "name": "demo",
            "namespace": "apps",
            "chart": "web",
            "chart_version": "1.0.0",
            "values": {
                "replicas": 2,
                "image": "web:1",
                "password": "super-secret",
                "nested": {"apiToken": "abc", "enabled": True},
            },
            "manifest": "kind: ConfigMap\ndata:\n  r: '{{ .Values.replicas }}'\n  x: '{{ .Values.missing }}'\n",
        }
        result = k8s.helm_release_report(export)
        release = result["releases"][0]
        self.assertEqual(release["declared_values"], {"replicas": 2, "image": "web:1", "nested": {"enabled": True}})
        self.assertIn("password", release["redacted_keys"])
        self.assertIn("nested.apiToken", release["redacted_keys"])
        self.assertIn("missing", release["unresolved_values"])
        self.assertNotIn("super-secret", json.dumps(result))

    def test_g483_private_key_values_are_redacted(self):
        export = {
            "name": "demo",
            "values": {"tls.key": "PRIVATE-KEY-MATERIAL", "plain": "ok"},
        }
        result = k8s.helm_release_report(export)
        release = result["releases"][0]
        self.assertEqual(release["declared_values"], {"plain": "ok"})
        self.assertIn("tls.key", release["redacted_keys"])
        self.assertNotIn("PRIVATE-KEY-MATERIAL", json.dumps(result))

    def test_g484_chart_diff(self):
        old = {"name": "web", "version": "1.0.0", "templates": {"cm.yaml": "replicas: 1\n"}}
        new = {
            "name": "web",
            "version": "1.1.0",
            "templates": {"cm.yaml": "replicas: 2\n", "secret.yaml": "kind: Secret\n"},
        }
        result = k8s.compare_helm_charts(old, new)
        self.assertEqual(result["counts"]["added"], 1)
        self.assertEqual(result["counts"]["changed"], 1)
        self.assertTrue(any(change["type"] == "metadata" for change in result["changes"]))
        changed = next(change for change in result["changes"] if change["type"] == "changed")
        self.assertTrue(any(line.startswith("+") for line in changed["diff"]))

    def test_g484_value_changes(self):
        old = {"name": "web", "version": "1.0.0", "values": {"replicas": 1, "gone": True}}
        new = {"name": "web", "version": "1.0.0", "values": {"replicas": 2, "added": True}}
        types = [item["type"] for item in k8s.compare_helm_charts(old, new)["changes"]]
        self.assertIn("value_changed", types)
        self.assertIn("value_added", types)
        self.assertIn("value_removed", types)


class KustomizeTests(unittest.TestCase):
    def test_g485_patch_origin_and_target(self):
        project = {
            "overlay/kustomization.yaml": """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: prod
resources:
- ../base
patches:
- path: patch.yaml
  target: {kind: Deployment, name: web}
""",
            "overlay/patch.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
        }
        result = k8s.kustomize_report(project)
        overlay = result["overlays"][0]
        self.assertEqual(overlay["namespace"], "prod")
        self.assertEqual(overlay["resources"], ["../base"])
        patch = overlay["patches"][0]
        self.assertEqual(patch["target"], {"kind": "Deployment", "name": "web"})
        self.assertTrue(patch["content_supplied"])
        self.assertEqual(patch["resolved_path"], "overlay/patch.yaml")
        self.assertEqual(patch["origin"], "overlay/kustomization.yaml")

    def test_g485_missing_patch_content(self):
        result = k8s.kustomize_report(
            {"kustomization.yaml": "kind: Kustomization\npatches:\n- path: absent.yaml\n"}
        )
        self.assertEqual(result["counts"]["patches_without_content"], 1)


class ArgoTests(unittest.TestCase):
    def test_g486_apps_to_repositories(self):
        export = {
            "items": [
                {
                    "metadata": {"name": "api", "namespace": "argocd"},
                    "spec": {
                        "source": {"repoURL": "https://git.example/platform", "path": "api", "targetRevision": "main"},
                        "destination": {"namespace": "prod"},
                    },
                    "status": {"sync": {"status": "OutOfSync", "revision": "abc123"}},
                },
                {
                    "metadata": {"name": "web", "namespace": "argocd"},
                    "spec": {"source": {"repoURL": "https://git.example/platform", "path": "web"}},
                    "status": {"sync": {"status": "Synced"}},
                },
            ]
        }
        result = k8s.argo_inventory(export)
        self.assertEqual(result["counts"]["applications"], 2)
        self.assertEqual(result["repositories"][0]["count"], 2)
        self.assertTrue(any("sync status" in item["message"] for item in result["findings"]))

    def test_g487_sync_logs(self):
        logs = [
            '2026-01-01T10:00:00Z level=info msg="Sync operation succeeded" app=web',
            {"app": "api", "status": "Failed", "message": "sync error", "revision": "abc"},
        ]
        result = k8s.argo_sync_report(logs)
        self.assertEqual(result["counts"]["entries"], 2)
        self.assertEqual(result["counts"]["by_status"]["succeeded"], 1)
        self.assertIn("api", result["by_app"])
        self.assertTrue(any(item["severity"] == "high" for item in result["findings"]))


class FluxTests(unittest.TestCase):
    def test_g488_events_grouped_by_resource(self):
        events = {
            "items": [
                {
                    "involvedObject": {"kind": "Kustomization", "name": "apps", "namespace": "flux-system"},
                    "reason": "ReconciliationSucceeded",
                    "message": "reconciliation succeeded",
                    "type": "Normal",
                    "lastTimestamp": "2026-01-01T10:00:00Z",
                },
                {
                    "involvedObject": {"kind": "HelmRelease", "name": "api", "namespace": "flux-system"},
                    "reason": "ReconciliationFailed",
                    "message": "error applying chart",
                    "type": "Warning",
                },
            ]
        }
        result = k8s.flux_events_report(events)
        self.assertEqual(result["counts"]["resources"], 2)
        self.assertEqual(result["counts"]["failed"], 1)
        self.assertEqual(result["by_resource"]["flux-system/helmrelease/api"]["failed"], 1)
        self.assertTrue(result["findings"])


class GatekeeperTests(unittest.TestCase):
    def test_g489_evaluates_declarative_constraints(self):
        template = {
            "apiVersion": "templates.gatekeeper.sh/v1",
            "kind": "ConstraintTemplate",
            "metadata": {"name": "k8srequiredlabels"},
        }
        constraint = {
            "apiVersion": "constraints.gatekeeper.sh/v1beta1",
            "kind": "K8sRequiredLabels",
            "metadata": {"name": "need-owner", "namespace": "gatekeeper-system"},
            "spec": {
                "match": {"kinds": [{"kind": "Deployment"}], "namespaces": ["prod"]},
                "parameters": {"requiredLabels": {"owner": ["team-a"]}},
            },
        }
        target = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "prod", "labels": {"owner": "team-b"}},
        }
        other_ns = json.loads(json.dumps(target))
        other_ns["metadata"]["namespace"] = "dev"
        result = k8s.validate_gatekeeper([template, constraint], [target, other_ns])
        self.assertEqual(result["counts"]["constraints"], 1)
        self.assertEqual(result["counts"]["evaluated"], 1)
        self.assertEqual(result["counts"]["violations"], 1)
        self.assertIn("owner", result["violations"][0]["message"])

    def test_g489_unsupported_rules_are_listed(self):
        constraint = {
            "kind": "CustomPolicy",
            "metadata": {"name": "rego-only"},
            "spec": {"match": {"kinds": [{"kind": "Pod"}]}, "parameters": {"unknown": 1}},
        }
        result = k8s.validate_gatekeeper([constraint], [{"kind": "Pod", "metadata": {"name": "p"}}])
        self.assertEqual(result["counts"]["violations"], 0)
        self.assertTrue(result["unevaluated"])


class KyvernoTests(unittest.TestCase):
    def test_g490_groups_by_policy_and_namespace(self):
        results = {
            "policyName": "require-labels",
            "results": [
                {
                    "policy": "require-labels",
                    "namespace": "prod",
                    "result": "fail",
                    "rule": "owner",
                    "resource": {"kind": "Deployment", "name": "web", "namespace": "prod"},
                    "message": "label missing",
                },
                {"policy": "require-labels", "namespace": "prod", "result": "pass"},
                {"policy": "require-labels", "namespace": "dev", "result": "pass"},
            ],
        }
        result = k8s.kyverno_report(results)
        self.assertEqual(result["counts"]["results"], 3)
        groups = {(item["policy"], item["namespace"]): item for item in result["groups"]}
        self.assertEqual(groups[("require-labels", "prod")]["fail"], 1)
        self.assertEqual(result["counts"]["violations"], 1)
        self.assertTrue(any(item["severity"] == "high" for item in result["findings"]))

    def test_g490_error_results_are_highlighted(self):
        results = {
            "results": [
                {
                    "policy": "verify",
                    "namespace": "prod",
                    "result": "error",
                    "rule": "engine",
                    "message": "engine error",
                }
            ]
        }
        result = k8s.kyverno_report(results)
        self.assertEqual(result["groups"][0]["error"], 1)
        self.assertEqual(result["counts"]["violations"], 1)
        self.assertTrue(any(item["severity"] == "medium" for item in result["findings"]))


class CrdTests(unittest.TestCase):
    @staticmethod
    def crd(version="v1", *, served=True, storage=True, schema=None):
        return {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.com"},
            "spec": {
                "group": "example.com",
                "names": {"kind": "Widget", "plural": "widgets"},
                "versions": [
                    {
                        "name": version,
                        "served": served,
                        "storage": storage,
                        "schema": {"openAPIV3Schema": schema or {"type": "object"}},
                    }
                ],
            },
        }

    def test_g491_catalog_served_and_storage_versions(self):
        result = k8s.crd_catalog([self.crd()])
        entry = result["crds"][0]
        self.assertEqual(entry["served_versions"], ["v1"])
        self.assertEqual(entry["storage_version"], "v1")
        self.assertTrue(entry["versions"][0]["has_schema"])
        broken = k8s.crd_catalog([self.crd(served=False)])
        self.assertTrue(any("servida" in item["message"] for item in broken["findings"]))

    def test_g492_incompatible_schema_changes(self):
        old = self.crd(schema={"type": "object", "properties": {"size": {"type": "string"}}})
        new = self.crd(
            schema={
                "type": "object",
                "required": ["size"],
                "properties": {"size": {"type": "integer"}},
            }
        )
        result = k8s.compare_crds([old], [new])
        details = [item["detail"] for item in result["incompatible"]]
        self.assertTrue(any("obrigatório" in detail for detail in details))
        self.assertTrue(any("tipo alterado" in detail for detail in details))
        self.assertTrue(result["counts"]["incompatible"] >= 2)

    def test_g492_removed_property_and_enum_are_incompatible(self):
        old = self.crd(
            schema={
                "type": "object",
                "properties": {
                    "size": {"type": "string", "enum": ["s", "m"]},
                    "legacy": {"type": "string"},
                },
            }
        )
        new = self.crd(
            schema={"type": "object", "properties": {"size": {"type": "string", "enum": ["s"]}}}
        )
        details = [item["detail"] for item in k8s.compare_crds([old], [new])["incompatible"]]
        self.assertTrue(any("propriedade removida" in detail for detail in details))
        self.assertTrue(any("enum removidos" in detail for detail in details))

    def test_g492_removed_version_is_incompatible(self):
        old = self.crd("v1")
        new = self.crd("v2")
        result = k8s.compare_crds([old], [new])
        self.assertTrue(any("versão removida" in item["detail"] for item in result["incompatible"]))


class IngressTests(unittest.TestCase):
    def test_g493_ingress_and_gateway_api(self):
        ingress = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {
                "tls": [{"hosts": ["web.example.com"], "secretName": "web-tls"}],
                "rules": [
                    {
                        "host": "web.example.com",
                        "http": {
                            "paths": [
                                {
                                    "path": "/",
                                    "pathType": "Prefix",
                                    "backend": {"service": {"name": "web", "port": {"number": 80}}},
                                }
                            ]
                        },
                    }
                ],
            },
        }
        route = {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "hostnames": ["api.example.com"],
                "parentRefs": [{"name": "gw"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}],
            },
        }
        result = k8s.ingress_report([ingress, route])
        hosts = {item["host"]: item for item in result["hosts"]}
        self.assertTrue(hosts["web.example.com"]["tls"])
        self.assertEqual(hosts["web.example.com"]["services"], ["web"])
        self.assertEqual(hosts["api.example.com"]["services"], ["api"])
        self.assertEqual(result["counts"]["routes"], 1)

    def test_g493_missing_backend(self):
        ingress = {
            "kind": "Ingress",
            "metadata": {"name": "empty"},
            "spec": {"rules": [{"host": "x", "http": {"paths": [{"path": "/"}]}}]},
        }
        result = k8s.ingress_report([ingress])
        self.assertTrue(any("sem backend" in item["message"] for item in result["findings"]))


class SecretTests(unittest.TestCase):
    @staticmethod
    def tls_secret(**annotations):
        return {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "web-tls",
                "namespace": "prod",
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "annotations": annotations,
            },
            "type": "kubernetes.io/tls",
            "data": {"tls.crt": "Y2VydA==", "tls.key": "a2V5"},
        }

    def test_g494_tls_secret_without_values(self):
        ingress = {
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"tls": [{"hosts": ["web.example.com"], "secretName": "web-tls"}]},
        }
        secret = self.tls_secret(**{"cert-manager.io/certificate-expiry": "2030-01-01T00:00:00Z"})
        result = k8s.tls_secret_inventory([ingress, secret])
        entry = result["secrets"][0]
        self.assertEqual(entry["data_keys"], ["tls.crt", "tls.key"])
        self.assertEqual(entry["referenced_by"], ["prod/ingress/web"])
        self.assertTrue(entry["values_excluded"])
        self.assertNotIn("Y2VydA==", json.dumps(result))

    def test_g494_gateway_certificate_refs_without_values(self):
        gateway = {
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "prod"},
            "spec": {
                "listeners": [
                    {
                        "name": "https",
                        "hostname": "web.example.com",
                        "protocol": "HTTPS",
                        "tls": {"certificateRefs": [{"name": "gw-tls"}]},
                    }
                ]
            },
        }
        result = k8s.tls_secret_inventory([gateway])
        self.assertEqual(result["references"][0]["secret"], "gw-tls")
        self.assertTrue(any("não exportado" in item["message"] for item in result["findings"]))

    def test_g494_missing_referenced_secret(self):
        ingress = {
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"tls": [{"secretName": "absent"}]},
        }
        result = k8s.tls_secret_inventory([ingress])
        self.assertTrue(any("não exportado" in item["message"] for item in result["findings"]))

    def test_g495_rotation_metadata_only(self):
        secret = self.tls_secret(**{"rotation/last": "2026-01-01T00:00:00Z", "rotation/interval-days": "30"})
        result = k8s.secret_rotation_report([secret])
        item = result["items"][0]
        self.assertTrue(item["rotation_key"])
        self.assertTrue(item["values_excluded"])
        self.assertGreater(item["age_days"], 30)
        self.assertTrue(item["overdue"])
        self.assertTrue(any("atrasada" in finding["message"] for finding in result["findings"]))
        self.assertNotIn("a2V5", json.dumps(result))

    def test_g495_no_rotation_metadata(self):
        result = k8s.secret_rotation_report([self.tls_secret()])
        self.assertTrue(any("metadado de rotação" in item["message"] for item in result["findings"]))


class EtcdTests(unittest.TestCase):
    def test_g496_encryption_and_backup_declared(self):
        result = k8s.etcd_config_audit(
            {
                "args": ["--encryption-provider-config=/etc/enc.yaml"],
                "configmap": {"data": {"snapshot": "etcdctl snapshot save /backup/db"}},
            }
        )
        self.assertEqual(result["counts"]["declared"], 2)
        self.assertEqual(result["findings"], [])

    def test_g496_secret_data_values_are_not_read(self):
        export = {
            "kind": "Secret",
            "metadata": {"name": "etcd-secret"},
            "data": {"flags": "encryption-provider-config kms"},
        }
        result = k8s.etcd_config_audit(export)
        self.assertEqual(result["declared"]["encryption_flags"], [])
        self.assertEqual(result["declared"]["encryption_providers"], [])
        self.assertNotIn("encryption-provider-config kms", json.dumps(result))

    def test_g496_missing_checks(self):
        result = k8s.etcd_config_audit({"args": ["--listen-client-urls=http://0.0.0.0:2379"]})
        self.assertEqual(result["counts"]["findings"], 2)


class DependencyTests(unittest.TestCase):
    def test_g497_dependencies_from_env_selector_and_discovery(self):
        doc = deployment(
            container={
                "env": [{"name": "DB", "value": "postgres.db.svc.cluster.local"}],
                "args": ["--cache=redis.svc.cluster.local"],
            }
        )
        result = k8s.service_dependencies([doc, SERVICE], discovery=["redis.svc.cluster.local"])
        edges = {(item["source"], item["target"]): item for item in result["edges"]}
        self.assertIn(("prod/deployment/web", "prod/service/db"), edges)
        self.assertIn(("prod/deployment/web", "default/service/redis"), edges)
        self.assertTrue(
            any(evidence["field"] == "env/args" for evidence in edges[("prod/deployment/web", "prod/service/db")]["evidence"])
        )
        self.assertEqual(result["counts"]["services"], 2)


class CorrelationTests(unittest.TestCase):
    def test_g498_correlates_peak_with_change_event(self):
        metrics = {
            "web": [
                {"timestamp": "2026-01-01T10:00:00Z", "cpu": "100m", "memory": "50Mi"},
                {"timestamp": "2026-01-01T10:05:00Z", "cpu": "900m", "memory": "50Mi"},
            ]
        }
        events = [{"timestamp": "2026-01-01T10:04:00Z", "resource": "web", "action": "rollout"}]
        result = k8s.correlate_metrics_events(metrics, events)
        self.assertEqual(result["counts"]["correlated"], 1)
        item = result["correlations"][0]
        self.assertEqual(item["cpu_peak_millicores"], 900)
        self.assertEqual(item["cpu_baseline_millicores"], 100)
        self.assertEqual(item["cpu_ratio"], 9.0)
        self.assertTrue(item["correlated"])

    def test_g498_memory_ratio_in_window(self):
        metrics = {
            "web": [
                {"timestamp": "2026-01-01T10:00:00Z", "memory": "50Mi"},
                {"timestamp": "2026-01-01T10:05:00Z", "memory": "500Mi"},
            ]
        }
        events = [{"timestamp": "2026-01-01T10:04:00Z", "resource": "web", "action": "rollout"}]
        item = k8s.correlate_metrics_events(metrics, events)["correlations"][0]
        self.assertEqual(item["memory_ratio"], 10.0)
        self.assertTrue(item["correlated"])

    def test_g498_no_metrics_for_event(self):
        result = k8s.correlate_metrics_events({}, [{"timestamp": "2026-01-01T00:00:00Z", "name": "x"}])
        self.assertEqual(result["counts"]["correlated"], 0)
        self.assertFalse(result["correlations"][0]["correlated"])


class ChecklistTests(unittest.TestCase):
    def test_g499_checklist_core_items(self):
        result = k8s.collection_checklist(
            {
                "namespaces": ["prod"],
                "audit_logs": [{"verb": "create"}],
                "api_versions": ["apps/v1", "v1"],
                "manifests": [deployment()],
            }
        )
        items = {item["id"]: item for item in result["items"]}
        for key in ("namespaces", "audit_logs", "api_versions", "workloads"):
            self.assertEqual(items[key]["status"], "present", key)
        self.assertEqual(result["findings"], [])

    def test_g499_missing_core_items_are_findings(self):
        result = k8s.collection_checklist({})
        self.assertEqual(len(result["findings"]), 3)
        self.assertEqual(result["counts"]["missing"], len(result["items"]))


class OfflineTests(unittest.TestCase):
    def test_no_socket_and_no_secret_values(self):
        doc = deployment()
        secret = SecretTests.tls_secret()
        with patch("socket.socket", side_effect=AssertionError("rede não permitida")):
            k8s.audit_security_context([doc])
            k8s.find_host_usage([doc])
            k8s.audit_service_account_tokens([doc])
            k8s.validate_resources([doc])
            k8s.analyze_probes([doc])
            k8s.find_unpinned_images([doc])
            k8s.tls_secret_inventory([secret])
            k8s.secret_rotation_report([secret])
            k8s.ingress_report([doc])
            k8s.collection_checklist({"manifests": [doc]})
        payload = json.dumps(
            [k8s.tls_secret_inventory([secret]), k8s.secret_rotation_report([secret])]
        )
        self.assertNotIn("Y2VydA==", payload)
        self.assertNotIn("a2V5", payload)

    def test_all_public_functions_are_offline(self):
        args = {
            k8s.compare_resources_with_metrics: ([], {}),
            k8s.compare_helm_charts: ({}, {}),
            k8s.validate_gatekeeper: ([], []),
            k8s.compare_crds: ([], []),
            k8s.correlate_metrics_events: ({}, []),
            k8s.collection_checklist: ({},),
        }
        with patch("socket.socket", side_effect=AssertionError("rede não permitida")):
            for name in k8s.__all__:
                if name == "ManifestParseError":
                    continue
                function = getattr(k8s, name)
                with self.subTest(function=name):
                    function(*args.get(function, ([],)))

    def test_no_network_file_or_cloud_dependencies(self):
        source = Path(k8s.__file__).read_text(encoding="utf-8")
        forbidden = (
            r"^\s*(?:import|from)\s+(?:socket|subprocess|requests|urllib|http|yaml|kubernetes|httpx)\b",
            r"(?<![\w.])(?:open|urlopen|popen)\s*\(",
            r"\b(?:subprocess|requests|urllib|yaml|httpx)\.",
        )
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, source, re.M))


if __name__ == "__main__":
    unittest.main()
