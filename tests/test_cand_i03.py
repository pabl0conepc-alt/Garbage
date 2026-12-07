"""Testes do lote I03 (grupo I): nuvem, containers, código e SBOM.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede.
Cobre as 65 funções de ``k8s_audit_cand_i1``, ``supply_chain_cand_i1``
e ``cicd_audit_cand_i1`` (ao menos 1 teste por função, mais casos de
erro/limite).
"""

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import cicd_audit_cand_i1 as ci
from garbage_intel.modules import k8s_audit_cand_i1 as k8s
from garbage_intel.modules import supply_chain_cand_i1 as sc


# ---------------------------------------------------------------------------
# Fixtures K8s
# ---------------------------------------------------------------------------

DEPLOY_OK = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  labels:
    app: web
spec:
  replicas: 3
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.25.4
          imagePullPolicy: IfNotPresent
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
          startupProbe:
            httpGet:
              path: /healthz
              port: 80
      imagePullSecrets:
        - name: regcred
      dnsPolicy: ClusterFirst
      terminationGracePeriodSeconds: 30
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: topology.kubernetes.io/zone
          whenUnsatisfiable: DoNotSchedule
      affinity:
        podAntiAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            - labelSelector:
                matchLabels:
                  app: web
              topologyKey: kubernetes.io/hostname
      tolerations:
        - key: dedicated
          operator: Equal
          value: web
          effect: NoSchedule
"""

DEPLOY_BAD = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
  labels:
    app: api
spec:
  replicas: 3
  template:
    metadata:
      labels:
        app: api
        tier: critical
    spec:
      containers:
        - name: api
          image: registry.interno.exemplo.com/team/api:latest
          imagePullPolicy: IfNotPresent
      dnsPolicy: Default
      terminationGracePeriodSeconds: 600
      hostAliases:
        - ip: "127.0.0.1"
          hostnames:
            - localhost
      securityContext:
        sysctls:
          - name: net.ipv4.ip_forward
            value: "1"
"""

PDB = """
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: web-pdb
  namespace: prod
spec:
  minAvailable: 2
  selector:
    matchLabels:
      app: web
"""

NS_QUOTA = """
apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: v1
kind: ResourceQuota
metadata:
  name: quota
  namespace: prod
spec:
  hard:
    pods: "10"
---
apiVersion: v1
kind: LimitRange
metadata:
  name: limits
  namespace: prod
spec:
  limits:
    - default:
        memory: 512Mi
      type: Container
"""


def _sbom(components, dependencies=None):
    """Monta um SBOM CycloneDX mínimo em dict."""
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "components": components}
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


def _component(name, version, licenses=None, purl=None):
    item = {"name": name, "version": version, "type": "library"}
    if licenses:
        item["licenses"] = [{"license": {"id": lic}} for lic in licenses]
    if purl:
        item["purl"] = purl
    return item


# ---------------------------------------------------------------------------
# K8s audit
# ---------------------------------------------------------------------------


class K8sAvailabilityTest(unittest.TestCase):
    def test_pdb_covered(self):
        result = k8s.audit_pod_disruption_budgets(DEPLOY_OK + "---\n" + PDB)
        self.assertEqual(result["findings"], [])

    def test_pdb_missing(self):
        result = k8s.audit_pod_disruption_budgets(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("api", result["findings"][0]["resource"])

    def test_pdb_single_replica_not_critical(self):
        single = DEPLOY_BAD.replace("replicas: 3", "replicas: 1").replace("tier: critical", "tier: normal")
        result = k8s.audit_pod_disruption_budgets(single)
        self.assertEqual(result["findings"], [])

    def test_resource_quotas_missing(self):
        result = k8s.audit_resource_quotas(DEPLOY_BAD)
        self.assertTrue(any(f["resource"].startswith("prod/") for f in result["findings"]))

    def test_resource_quotas_present(self):
        result = k8s.audit_resource_quotas(NS_QUOTA)
        self.assertEqual(result["findings"], [])

    def test_limit_ranges_missing(self):
        result = k8s.audit_limit_ranges(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)

    def test_limit_ranges_present(self):
        result = k8s.audit_limit_ranges(NS_QUOTA)
        self.assertEqual(result["findings"], [])

    def test_priority_class_excessive(self):
        text = """
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: ultra
value: 2000000000
"""
        result = k8s.audit_priority_classes(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_priority_class_ok_and_invalid_threshold(self):
        text = """
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: normal
value: 100
"""
        self.assertEqual(k8s.audit_priority_classes(text)["findings"], [])
        with self.assertRaises(ValidationError):
            k8s.audit_priority_classes(text, max_value=-1)

    def test_hpa_missing_limits(self):
        text = """
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: web-hpa
  namespace: prod
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: web
"""
        result = k8s.audit_hpa_configuration(text)
        self.assertEqual(len(result["findings"]), 2)

    def test_hpa_ok_and_inverted(self):
        ok = """
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: web-hpa
  namespace: prod
spec:
  minReplicas: 2
  maxReplicas: 5
"""
        self.assertEqual(k8s.audit_hpa_configuration(ok)["findings"], [])
        bad = ok.replace("minReplicas: 2", "minReplicas: 8")
        result = k8s.audit_hpa_configuration(bad)
        self.assertEqual(len(result["findings"]), 1)


class K8sNetworkTest(unittest.TestCase):
    def test_ingress_missing_tls_and_annotations(self):
        text = """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ing
  namespace: prod
spec:
  rules:
    - host: exemplo.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"""
        result = k8s.audit_ingress_annotations(text)
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("tls", result["findings"][0]["missing"])

    def test_ingress_ok(self):
        text = """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ing
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
    cert-manager.io/cluster-issuer: letsencrypt
spec:
  tls:
    - hosts:
        - exemplo.com
      secretName: web-tls
"""
        self.assertEqual(k8s.audit_ingress_annotations(text)["findings"], [])

    def test_cert_manager_insecure(self):
        text = """
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: staging
spec:
  acme:
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    email: ops@exemplo.com
    privateKeySecretRef:
      name: staging-key
    solvers:
      - http01:
          ingress:
            class: nginx
"""
        result = k8s.audit_cert_manager_issuers(text)
        self.assertTrue(any("staging" in f["message"] for f in result["findings"]))
        self.assertTrue(any("HTTP-01" in f["message"] for f in result["findings"]))

    def test_cert_manager_no_acme(self):
        text = """
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: selfsigned
  namespace: prod
spec:
  selfSigned: {}
"""
        result = k8s.audit_cert_manager_issuers(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_external_dns_no_filter(self):
        text = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: external-dns
  namespace: kube-system
spec:
  replicas: 1
  template:
    metadata:
      labels:
        app: external-dns
    spec:
      containers:
        - name: external-dns
          image: registry.k8s.io/external-dns/external-dns:v0.14.0
          args:
            - --source=ingress
            - --provider=aws
"""
        result = k8s.audit_external_dns_records(text)
        self.assertTrue(any("--domain-filter" in f["message"] for f in result["findings"]))

    def test_sealed_secrets_no_controller(self):
        text = """
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: app-secret
  namespace: prod
spec:
  encryptedData:
    password: AgBxxx
"""
        result = k8s.audit_sealed_secrets(text)
        self.assertEqual(len(result["findings"]), 1)
        self.assertFalse(result["controller_present"])

    def test_sealed_secrets_with_controller(self):
        text = """
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: app-secret
  namespace: prod
spec:
  encryptedData:
    password: AgBxxx
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sealed-secrets-controller
  namespace: kube-system
spec:
  template:
    spec:
      containers:
        - name: controller
          image: bitnami/sealed-secrets-controller:v0.24.0
"""
        result = k8s.audit_sealed_secrets(text)
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["controller_present"])

    def test_image_pull_secrets_private(self):
        result = k8s.audit_image_pull_secrets(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("registry.interno.exemplo.com", result["findings"][0]["message"])

    def test_image_pull_secrets_public_ok(self):
        result = k8s.audit_image_pull_secrets(DEPLOY_OK)
        self.assertEqual(result["findings"], [])


class K8sSchedulingTest(unittest.TestCase):
    def test_node_affinity_missing(self):
        result = k8s.audit_node_affinity(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)

    def test_node_affinity_ok(self):
        self.assertEqual(k8s.audit_node_affinity(DEPLOY_OK)["findings"], [])

    def test_taints_broad_exists(self):
        text = """
apiVersion: v1
kind: Pod
metadata:
  name: worker
  namespace: prod
spec:
  containers:
    - name: worker
      image: busybox:1.36
  tolerations:
    - operator: Exists
"""
        result = k8s.audit_taints_tolerations(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_taints_security_key(self):
        text = """
apiVersion: v1
kind: Pod
metadata:
  name: worker
  namespace: prod
spec:
  containers:
    - name: worker
      image: busybox:1.36
  tolerations:
    - key: node-role.kubernetes.io/control-plane
      operator: Exists
      effect: NoSchedule
"""
        result = k8s.audit_taints_tolerations(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_runtime_class_missing_handler(self):
        text = """
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: sandboxed
"""
        result = k8s.audit_runtime_classes(text)
        self.assertEqual(len(result["findings"]), 2)

    def test_topology_spread_missing(self):
        result = k8s.audit_topology_spread(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)

    def test_topology_spread_ok(self):
        self.assertEqual(k8s.audit_topology_spread(DEPLOY_OK)["findings"], [])

    def test_pod_anti_affinity_missing(self):
        result = k8s.audit_pod_anti_affinity(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)

    def test_pod_anti_affinity_ok(self):
        self.assertEqual(k8s.audit_pod_anti_affinity(DEPLOY_OK)["findings"], [])


class K8sStorageTest(unittest.TestCase):
    def test_csi_driver_no_encryption(self):
        text = """
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata:
  name: ebs.csi.aws.com
spec:
  attachRequired: true
  podInfoOnMount: false
"""
        result = k8s.audit_csi_drivers(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_storage_class_unencrypted(self):
        text = """
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: padrao
provisioner: kubernetes.io/aws-ebs
parameters:
  type: gp3
"""
        result = k8s.audit_storage_classes(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_storage_class_encrypted(self):
        text = """
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: criptografada
provisioner: ebs.csi.aws.com
parameters:
  type: gp3
  encrypted: "true"
"""
        self.assertEqual(k8s.audit_storage_classes(text)["findings"], [])

    def test_persistent_volume_delete_sensitive(self):
        text = """
apiVersion: v1
kind: PersistentVolume
metadata:
  name: pv-db
  labels:
    data-classification: sensitive
spec:
  capacity:
    storage: 10Gi
  persistentVolumeReclaimPolicy: Delete
  storageClassName: padrao
"""
        result = k8s.audit_persistent_volumes(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_persistent_volume_retain_ok(self):
        text = """
apiVersion: v1
kind: PersistentVolume
metadata:
  name: pv-db
  labels:
    data-classification: sensitive
spec:
  capacity:
    storage: 10Gi
  persistentVolumeReclaimPolicy: Retain
  storageClassName: padrao
"""
        self.assertEqual(k8s.audit_persistent_volumes(text)["findings"], [])


class K8sWorkloadsTest(unittest.TestCase):
    def test_cronjob_history_missing(self):
        text = """
apiVersion: batch/v1
kind: CronJob
metadata:
  name: backup
  namespace: prod
spec:
  schedule: "0 3 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: backup
              image: busybox:1.36
          restartPolicy: OnFailure
"""
        result = k8s.audit_cronjob_history(text)
        self.assertEqual(len(result["findings"]), 2)

    def test_daemonset_no_limits(self):
        text = """
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: agente
  namespace: kube-system
spec:
  template:
    metadata:
      labels:
        app: agente
    spec:
      containers:
        - name: agente
          image: agente:1.0
"""
        result = k8s.audit_daemonset_resources(text)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["missing"], ["cpu", "memory"])

    def test_statefulset_storage_no_class(self):
        text = """
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
  namespace: prod
spec:
  serviceName: db
  replicas: 2
  volumeClaimTemplates:
    - metadata:
        name: dados
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 10Gi
  template:
    metadata:
      labels:
        app: db
    spec:
      containers:
        - name: db
          image: postgres:16
"""
        result = k8s.audit_statefulset_storage(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_statefulset_storage_allowed_class(self):
        text = """
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
  namespace: prod
spec:
  serviceName: db
  replicas: 2
  volumeClaimTemplates:
    - metadata:
        name: dados
      spec:
        storageClassName: criptografada
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 10Gi
  template:
    metadata:
      labels:
        app: db
    spec:
      containers:
        - name: db
          image: postgres:16
"""
        result = k8s.audit_statefulset_storage(text, encrypted_storage_classes=["criptografada"])
        self.assertEqual(result["findings"], [])

    def test_replicaset_unpinned(self):
        text = """
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-rs
  namespace: prod
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:latest
"""
        result = k8s.audit_replicaset_images(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_replicaset_pinned_digest_ok(self):
        text = """
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-rs
  namespace: prod
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"""
        self.assertEqual(k8s.audit_replicaset_images(text)["findings"], [])

    def test_configmap_secrets(self):
        text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
  namespace: prod
data:
  app_mode: production
  aws_key: AKIAIOSFODNN7EXAMPLE
  db_password: "password: hunter2seguro"
"""
        result = k8s.audit_configmap_secrets(text)
        self.assertEqual(len(result["findings"]), 2)
        keys = {f["key"] for f in result["findings"]}
        self.assertEqual(keys, {"aws_key", "db_password"})
        # nunca devolve o valor do segredo
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(result))

    def test_configmap_clean(self):
        text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
  namespace: prod
data:
  app_mode: production
  log_level: info
"""
        self.assertEqual(k8s.audit_configmap_secrets(text)["findings"], [])

    def test_env_from_unknown_source(self):
        text = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: api:1.0
          envFrom:
            - configMapRef:
                name: inexistente
            - secretRef:
                name: tambem-inexistente
"""
        result = k8s.audit_env_from_sources(text)
        self.assertEqual(len(result["findings"]), 2)

    def test_env_from_known_source_ok(self):
        text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
  namespace: prod
data:
  mode: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: api:1.0
          envFrom:
            - configMapRef:
                name: app-config
"""
        self.assertEqual(k8s.audit_env_from_sources(text)["findings"], [])

    def test_startup_probes(self):
        result = k8s.audit_startup_probes(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(k8s.audit_startup_probes(DEPLOY_OK)["findings"], [])

    def test_termination_grace_excessive(self):
        result = k8s.audit_termination_grace(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        with self.assertRaises(ValidationError):
            k8s.audit_termination_grace(DEPLOY_BAD, max_seconds=-5)

    def test_image_pull_policy_never(self):
        text = DEPLOY_BAD.replace("imagePullPolicy: IfNotPresent", "imagePullPolicy: Never")
        result = k8s.audit_image_pull_policy(text)
        self.assertEqual(len(result["findings"]), 1)

    def test_image_pull_policy_mutable(self):
        result = k8s.audit_image_pull_policy(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)

    def test_dns_policy_default(self):
        result = k8s.audit_dns_policy(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(k8s.audit_dns_policy(DEPLOY_OK)["findings"], [])

    def test_host_aliases_sensitive(self):
        result = k8s.audit_host_aliases(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["hostname"], "localhost")

    def test_sysctls_unsafe(self):
        result = k8s.audit_sysctls(DEPLOY_BAD)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["sysctl"], "net.ipv4.ip_forward")

    def test_invalid_input_type(self):
        with self.assertRaises(ValidationError):
            k8s.audit_pod_disruption_budgets(12345)


# ---------------------------------------------------------------------------
# Supply chain
# ---------------------------------------------------------------------------

SBOM_BASIC = _sbom([
    _component("lodash", "4.17.21", ["MIT"], "pkg:npm/lodash@4.17.21"),
    _component("openssl", "1.1.1w", ["Apache-2.0"], "pkg:generic/openssl@1.1.1w"),
    _component("leftpad", "1.3.0", ["GPL-2.0-only"], "pkg:npm/leftpad@1.3.0"),
    _component("leftpad", "1.3.1", ["GPL-2.0-only"], "pkg:npm/leftpad@1.3.1"),
    _component("apache-lib", "2.0.0", ["Apache-2.0"], "pkg:npm/apache-lib@2.0.0"),
])

SBOM_GRAPH = _sbom(
    [
        _component("app", "1.0.0", ["MIT"], "pkg:npm/app@1.0.0"),
        _component("lib-a", "2.0.0", ["MIT"], "pkg:npm/lib-a@2.0.0"),
        _component("lib-b", "3.0.0", ["MIT"], "pkg:npm/lib-b@3.0.0"),
    ],
    dependencies=[
        {"ref": "pkg:npm/app@1.0.0", "dependsOn": ["pkg:npm/lib-a@2.0.0"]},
        {"ref": "pkg:npm/lib-a@2.0.0", "dependsOn": ["pkg:npm/lib-b@3.0.0"]},
        {"ref": "pkg:npm/lib-b@3.0.0", "dependsOn": []},
    ],
)


class SupplyChainCorrelationTest(unittest.TestCase):
    def test_kev_correlation_by_cve(self):
        kev = [{"cveID": "CVE-2021-44228", "vendorProject": "Apache",
                "product": "Log4j", "dueDate": "2021-12-24"}]
        vulns = [{"cve": "CVE-2021-44228", "component": "log4j@2.14.0"}]
        result = sc.audit_kev_correlation(SBOM_BASIC, kev, vulns)
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["matches"][0]["match"], "cve")

    def test_kev_correlation_by_product(self):
        kev = [{"cveID": "CVE-2014-0160", "vendorProject": "OpenSSL",
                "product": "OpenSSL", "dueDate": "2014-04-08"}]
        result = sc.audit_kev_correlation(SBOM_BASIC, kev)
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["matches"][0]["match"], "product")

    def test_kev_no_match(self):
        kev = [{"cveID": "CVE-2021-44228", "vendorProject": "Apache",
                "product": "Log4j", "dueDate": "2021-12-24"}]
        result = sc.audit_kev_correlation(SBOM_BASIC, kev)
        self.assertEqual(result["matches"], [])

    def test_epss_scores(self):
        vulns = [{"cve": "CVE-2021-44228", "package": "log4j"},
                 {"cve": "CVE-2020-0001", "package": "x"}]
        epss = {"CVE-2021-44228": 0.97, "CVE-2020-0001": 0.01}
        result = sc.audit_epss_scores(vulns, epss)
        self.assertTrue(result["vulnerabilities"][0]["epss_flagged"])
        self.assertFalse(result["vulnerabilities"][1]["epss_flagged"])
        self.assertEqual(result["summary"]["flagged"], 1)

    def test_epss_csv_and_bad_threshold(self):
        vulns = [{"cve": "CVE-2021-44228"}]
        result = sc.audit_epss_scores(vulns, "cve,epss,percentile\nCVE-2021-44228,0.97,0.99")
        self.assertEqual(result["vulnerabilities"][0]["epss"], 0.97)
        with self.assertRaises(ValidationError):
            sc.audit_epss_scores(vulns, {}, threshold=1.5)

    def test_reachability(self):
        vulns = [{"cve": "CVE-2023-0001", "component": "lib-b", "function": "lib-b"},
                 {"cve": "CVE-2023-0002", "component": "lib-a", "function": "lib-a"}]
        graph = {"app": ["lib-a"], "lib-a": ["lib-b"], "lib-b": []}
        result = sc.audit_reachability(SBOM_GRAPH, graph, vulns, entry_points=["app"])
        self.assertTrue(all(item["reachable"] for item in result["vulnerabilities"]))
        self.assertEqual(result["summary"]["reachable"], 2)

    def test_reachability_unreachable(self):
        vulns = [{"cve": "CVE-2023-0001", "component": "lib-b", "function": "lib-b"}]
        graph = {"app": ["lib-a"], "lib-a": [], "lib-b": []}
        result = sc.audit_reachability(SBOM_GRAPH, graph, vulns, entry_points=["app"])
        self.assertFalse(result["vulnerabilities"][0]["reachable"])

    def test_license_compatibility(self):
        result = sc.audit_license_compatibility(SBOM_BASIC)
        pairs = [tuple(c["licenses"]) for c in result["conflicts"]]
        self.assertIn(("Apache-2.0", "GPL-2.0-only"), pairs)

    def test_license_compatibility_clean(self):
        sbom = _sbom([_component("a", "1.0", ["MIT"]), _component("b", "2.0", ["Apache-2.0"])])
        result = sc.audit_license_compatibility(sbom)
        self.assertEqual(result["conflicts"], [])


class SupplyChainImportersTest(unittest.TestCase):
    def test_npm_audit_v2(self):
        data = {"vulnerabilities": {
            "lodash": {"range": "<4.17.21", "severity": "high",
                       "via": [{"title": "Prototype Pollution",
                                "url": "https://github.com/advisories/GHSA-123",
                                "severity": "high"}]}}}
        result = sc.audit_npm_audit_results(data)
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertEqual(result["vulnerabilities"][0]["package"], "lodash")

    def test_npm_audit_v1(self):
        data = {"advisories": {
            "1": {"module_name": "lodash", "severity": "high", "title": "X",
                  "cves": ["CVE-2019-10744"], "patched_versions": ">=4.17.12",
                  "findings": [{"version": "4.17.11"}]}}}
        result = sc.audit_npm_audit_results(data)
        self.assertEqual(result["vulnerabilities"][0]["cve"], "CVE-2019-10744")

    def test_npm_audit_invalid(self):
        with self.assertRaises(ValidationError):
            sc.audit_npm_audit_results([1, 2, 3])

    def test_pip_audit(self):
        data = {"dependencies": [
            {"name": "requests", "version": "2.28.0",
             "vulns": [{"id": "CVE-2023-32681", "fix_versions": ["2.31.0"],
                        "description": "Unintended leak"}]}]}
        result = sc.audit_pip_audit_results(data)
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertEqual(result["vulnerabilities"][0]["fixed_in"], "2.31.0")

    def test_cargo_deny(self):
        data = {"advisories": {"vulnerabilities": {"list": [
            {"package": {"name": "time", "version": "0.1.43"},
             "advisory": {"id": "RUSTSEC-2020-0071", "title": "Segfault"}}]}},
                "licenses": {"list": [{"name": "x", "license": "GPL-3.0-only"}]}}
        result = sc.audit_cargo_deny_results(data)
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertEqual(len(result["licenses"]), 1)

    def test_go_vulncheck(self):
        data = {"vulns": [
            {"osv": {"id": "GO-2023-0001", "summary": "X"},
             "modules": [{"path": "golang.org/x/net", "found_version": "v0.1.0"}],
             "called": True, "fixed": {"fixed_version": "v0.2.0"}}]}
        result = sc.audit_go_vulncheck_results(data)
        self.assertTrue(result["vulnerabilities"][0]["called"])
        self.assertEqual(result["summary"]["called"], 1)

    def test_yarn_audit_lines(self):
        lines = '{"type": "auditAdvisory", "data": {"advisory": {"module_name": "lodash", "severity": "high", "title": "X", "cves": ["CVE-2019-10744"], "patched_versions": ">=4.17.12"}}}'
        result = sc.audit_yarn_audit_results(lines)
        self.assertEqual(len(result["vulnerabilities"]), 1)

    def test_bundler_audit(self):
        text = """
Name: rails
Version: 5.2.0
CVE-2019-5420: Possible Remote Code Execution
Criticality: High
URL: https://example.com
"""
        result = sc.audit_bundler_audit_results(text)
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertEqual(result["vulnerabilities"][0]["cve"], "CVE-2019-5420")
        self.assertEqual(result["vulnerabilities"][0]["severity"], "high")
        with self.assertRaises(ValidationError):
            sc.audit_bundler_audit_results({"not": "text"})

    def test_composer_audit(self):
        data = {"advisories": {
            "symfony/http-kernel": [
                {"advisoryId": "CVE-2022-0001", "title": "X", "severity": "high",
                 "affectedVersions": ">=4.0,<4.4.50"}]}}
        result = sc.audit_composer_audit_results(data)
        self.assertEqual(result["vulnerabilities"][0]["package"], "symfony/http-kernel")

    def test_maven_dependency_check(self):
        xml = """<analysis><dependencies><dependency>
<fileName>log4j-core-2.14.0.jar</fileName>
<vulnerabilities><vulnerability>
<name>CVE-2021-44228</name><severity>CRITICAL</severity>
<description>Log4Shell</description>
</vulnerability></vulnerabilities></dependency></dependencies></analysis>"""
        result = sc.audit_maven_dependency_results(xml)
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertEqual(result["vulnerabilities"][0]["severity"], "critical")
        self.assertEqual(result["vulnerabilities"][0]["package"], "log4j-core")

    def test_gradle_dependency_check(self):
        xml = """<analysis><dependencies><dependency>
<fileName>spring-core-5.3.0.jar</fileName>
<vulnerabilities><vulnerability>
<name>CVE-2022-22965</name><severity>HIGH</severity>
<description>Spring4Shell</description>
</vulnerability></vulnerabilities></dependency></dependencies></analysis>"""
        result = sc.audit_gradle_dependency_results(xml)
        self.assertEqual(result["vulnerabilities"][0]["source"], "dependency-check-gradle")

    def test_dependency_check_bad_xml(self):
        with self.assertRaises(ValidationError):
            sc.audit_maven_dependency_results("<analysis><unclosed>")

    def test_nuget_audit(self):
        data = {"projects": [{"path": "App.csproj", "frameworks": [{
            "framework": "net8.0",
            "topLevelPackages": [
                {"id": "Newtonsoft.Json", "requestedVersion": "12.0.0",
                 "resolvedVersion": "12.0.3", "severity": "High",
                 "advisoryUrl": "https://example.com/advisory"}],
            "transitivePackages": []}]}]}
        result = sc.audit_nuget_audit_results(data)
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertFalse(result["vulnerabilities"][0]["transitive"])

    def test_pnpm_audit(self):
        data = {"advisories": {
            "1": {"module_name": "lodash", "severity": "high", "title": "X",
                  "cves": ["CVE-2019-10744"], "patched_versions": ">=4.17.12"}}}
        result = sc.audit_pnpm_audit_results(data)
        self.assertEqual(result["vulnerabilities"][0]["source"], "pnpm-audit")

    def test_sbt_dependency_check(self):
        xml = """<analysis><dependencies><dependency>
<fileName>akka-actor-2.6.0.jar</fileName>
<vulnerabilities><vulnerability>
<name>CVE-2021-0001</name><severity>MEDIUM</severity>
<description>X</description>
</vulnerability></vulnerabilities></dependency></dependencies></analysis>"""
        result = sc.audit_sbt_dependency_results(xml)
        self.assertEqual(result["vulnerabilities"][0]["source"], "dependency-check-sbt")


class SupplyChainSbomTest(unittest.TestCase):
    def test_package_provenance(self):
        lockfiles = {"package-lock.json": {"dependencies": {
            "lodash": {"version": "4.17.21"},
            "leftpad": {"version": "1.3.0"}}}}
        attestations = [{"name": "lodash", "version": "4.17.21", "verified": True}]
        result = sc.audit_package_provenance(lockfiles, attestations)
        self.assertEqual(len(result["missing_provenance"]), 1)
        self.assertEqual(result["missing_provenance"][0]["name"], "leftpad")

    def test_package_provenance_unverified(self):
        lockfiles = {"package-lock.json": [{"name": "a", "version": "1.0"}]}
        attestations = [{"name": "a", "version": "1.0", "verified": False}]
        result = sc.audit_package_provenance(lockfiles, attestations)
        self.assertEqual(result["missing_provenance"][0]["reason"], "atestação não verificada")

    def test_registry_signatures(self):
        metadata = [
            {"name": "a", "version": "1.0", "signatures": [{"type": "sigstore", "verified": True}]},
            {"name": "b", "version": "2.0", "signatures": []},
        ]
        result = sc.audit_registry_signatures(metadata)
        self.assertEqual(len(result["unsigned"]), 1)
        self.assertEqual(result["unsigned"][0]["name"], "b")

    def test_lockfile_integrity(self):
        manifests = {"lodash": "4.17.21", "leftpad": "1.3.0"}
        lockfiles = {"lodash": {"version": "4.17.20", "integrity": "sha512-abc"},
                     "leftpad": {"version": "1.3.0"}}
        result = sc.audit_lockfile_integrity(manifests, lockfiles)
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(len(result["missing_hash"]), 1)

    def test_lockfile_integrity_ok(self):
        manifests = {"lodash": "4.17.21"}
        lockfiles = {"lodash": {"version": "4.17.21", "integrity": "sha512-abc"}}
        result = sc.audit_lockfile_integrity(manifests, lockfiles)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["missing_hash"], [])

    def test_transitive_vulnerabilities(self):
        vulns = [{"cve": "CVE-2023-0001", "component": "pkg:npm/lib-b@3.0.0"},
                 {"cve": "CVE-2023-0002", "component": "pkg:npm/app@1.0.0"},
                 {"cve": "CVE-2023-0003", "component": "inexistente"}]
        result = sc.audit_transitive_vulnerabilities(SBOM_GRAPH, vulns)
        by_cve = {item["cve"]: item for item in result["vulnerabilities"]}
        self.assertEqual(by_cve["CVE-2023-0001"]["status"], "transitive")
        self.assertEqual(by_cve["CVE-2023-0001"]["depth"], 2)
        self.assertEqual(by_cve["CVE-2023-0002"]["status"], "direct")
        self.assertEqual(by_cve["CVE-2023-0003"]["status"], "not_in_sbom")

    def test_end_of_life(self):
        catalog = {"openssl": {"eol_date": "2023-09-11"}, "lodash": {"eol_date": "2099-01-01"}}
        result = sc.audit_end_of_life_components(SBOM_BASIC, catalog, as_of="2024-01-01")
        self.assertEqual(len(result["end_of_life"]), 1)
        self.assertIn("openssl", result["end_of_life"][0]["component"])
        with self.assertRaises(ValidationError):
            sc.audit_end_of_life_components(SBOM_BASIC, catalog, as_of="não-data")

    def test_duplicate_components(self):
        result = sc.audit_duplicate_components(SBOM_BASIC)
        self.assertEqual(len(result["duplicates"]), 1)
        self.assertEqual(result["duplicates"][0]["versions"], ["1.3.0", "1.3.1"])

    def test_sbom_diff_trends(self):
        old = _sbom([_component("a", "1.0"), _component("b", "1.0"), _component("c", "1.0")])
        new = _sbom([_component("a", "1.1"), _component("b", "1.0"), _component("d", "1.0")])
        result = sc.audit_sbom_diff_trends([("v1", old), ("v2", new)])
        transition = result["transitions"][0]
        self.assertEqual(transition["added"], ["d"])
        self.assertEqual(transition["removed"], ["c"])
        self.assertEqual(transition["updated"], ["a"])
        self.assertEqual(result["trend"], "stable")

    def test_sbom_diff_trends_needs_two(self):
        with self.assertRaises(ValidationError):
            sc.audit_sbom_diff_trends([("v1", SBOM_BASIC)])

    def test_sbom_invalid(self):
        with self.assertRaises(ValidationError):
            sc.audit_duplicate_components({"não": "sbom"})


# ---------------------------------------------------------------------------
# CI/CD audit
# ---------------------------------------------------------------------------

GITLAB_CI = """
stages:
  - test
  - deploy
variables:
  APP_ENV: production
  SECRET_TOKEN: "glpat-abcdefghijklmnopqrst"
test:
  stage: test
  script:
    - pytest
deploy:
  stage: deploy
  allow_failure: true
  environment:
    name: production
  script:
    - ./deploy.sh
"""

AZURE_PIPELINES = """
trigger:
  - main
jobs:
  - job: build
    pool:
      name: self-hosted-pool
    steps:
      - checkout: self
        persistCredentials: true
      - script: echo ok
"""

CIRCLECI = """
version: 2.1
orbs:
  node: circleci/node@1
jobs:
  build:
    docker:
      - image: cimg/node:20
    context: shared-context
    steps:
      - checkout
workflows:
  main:
    jobs:
      - build
"""

BITBUCKET = """
image: node:20
pipelines:
  default:
    - step:
        name: build
        script:
          - echo $AWS_SECRET
          - npm test
  branches:
    main:
      - step:
          name: deploy
          deployment: production
          script:
            - ./deploy.sh
"""

DRONE = """
kind: pipeline
type: docker
name: default
steps:
  - name: build
    image: node:latest
    privileged: true
    environment:
      API_KEY: "sk-abcdefghijklmnopqrstuvwx"
    commands:
      - npm test
"""

BUILDKITE = """
steps:
  - label: "testes"
    command: pytest
  - label: "deploy"
    key: deploy
    command: ./deploy.sh
    plugins:
      - docker#v5.0.0:
          image: app
"""

TEKTON = """
apiVersion: tekton.dev/v1beta1
kind: Pipeline
metadata:
  name: build-pipeline
spec:
  workspaces:
    - name: shared
      emptyDir: {}
  tasks:
    - name: clone
      workspaces:
        - workspace: shared
    - name: build
      workspaces:
        - workspace: shared
"""

FLUX = """
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: app-repo
  namespace: flux-system
spec:
  url: https://github.com/exemplo/app
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: app
  namespace: flux-system
spec:
  sourceRef:
    kind: GitRepository
    name: app-repo
  path: ./k8s
"""

ARGOCD = """
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: amplo
spec:
  sourceRepos:
    - "*"
  destinations:
    - server: "*"
      namespace: "*"
"""


class CicdAuditTest(unittest.TestCase):
    def test_gitlab_permissions(self):
        result = ci.audit_gitlab_ci_permissions(GITLAB_CI)
        messages = [f["message"] for f in result["findings"]]
        self.assertTrue(any("sem restrição" in m for m in messages))
        self.assertTrue(any("allow_failure" in m for m in messages))

    def test_gitlab_secrets_yaml(self):
        result = ci.audit_gitlab_ci_secrets(GITLAB_CI)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["resource"], "variable:SECRET_TOKEN")
        self.assertNotIn("glpat-", json.dumps(result))

    def test_gitlab_secrets_export(self):
        variables = [
            {"key": "DB_PASS", "value": "x", "masked": False, "protected": True},
            {"key": "PROD_TOKEN", "value": "y", "masked": True, "protected": False},
        ]
        result = ci.audit_gitlab_ci_secrets(variables)
        self.assertEqual(len(result["findings"]), 2)

    def test_azure_devops(self):
        result = ci.audit_azure_devops_pipelines(AZURE_PIPELINES)
        messages = [f["message"] for f in result["findings"]]
        self.assertTrue(any("auto-hospedado" in m for m in messages))
        self.assertTrue(any("persistCredentials" in m for m in messages))

    def test_jenkins_plaintext(self):
        jenkinsfile = """
pipeline {
  agent any
  stages {
    stage('deploy') {
      steps {
        sh "curl -u admin:senha123 https://api.exemplo.com/deploy"
        sh "echo $PASSWORD"
      }
    }
  }
}
"""
        result = ci.audit_jenkins_pipelines(jenkinsfile)
        self.assertTrue(any(f["pattern"] == "curl_credentials" for f in result["findings"]))
        self.assertNotIn("senha123", json.dumps(result))

    def test_jenkins_clean(self):
        jenkinsfile = """
pipeline {
  agent any
  stages {
    stage('test') {
      steps {
        sh "pytest"
      }
    }
  }
}
"""
        self.assertEqual(ci.audit_jenkins_pipelines(jenkinsfile)["findings"], [])

    def test_circleci(self):
        result = ci.audit_circleci_configs(CIRCLECI)
        messages = [f["message"] for f in result["findings"]]
        self.assertTrue(any("contexto" in m for m in messages))
        self.assertTrue(any("sem filters" in m for m in messages))
        self.assertTrue(any("major" in m for m in messages))

    def test_bitbucket(self):
        result = ci.audit_bitbucket_pipelines(BITBUCKET)
        messages = [f["message"] for f in result["findings"]]
        self.assertTrue(any("echo" in m for m in messages))
        self.assertTrue(any("trigger: manual" in m for m in messages))

    def test_drone(self):
        result = ci.audit_drone_configs(DRONE)
        messages = [f["message"] for f in result["findings"]]
        self.assertTrue(any("environment" in m for m in messages))
        self.assertTrue(any("privileged" in m for m in messages))
        self.assertTrue(any("latest" in m for m in messages))
        self.assertNotIn("sk-abcdef", json.dumps(result))

    def test_buildkite(self):
        result = ci.audit_buildkite_pipelines(BUILDKITE)
        self.assertTrue(any("sem key" in f["message"] for f in result["findings"]))

    def test_tekton(self):
        result = ci.audit_tekton_pipelines(TEKTON)
        messages = [f["message"] for f in result["findings"]]
        self.assertTrue(any("compartilhado" in m for m in messages))
        self.assertTrue(any("emptyDir" in m for m in messages))

    def test_flux_kustomizations(self):
        result = ci.audit_flux_kustomizations(FLUX)
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("verificação de assinatura", result["findings"][0]["message"])

    def test_flux_verified_ok(self):
        verified = FLUX.replace(
            "  url: https://github.com/exemplo/app",
            "  url: https://github.com/exemplo/app\n  verify:\n    mode: head\n    provider: cosign",
        )
        self.assertEqual(ci.audit_flux_kustomizations(verified)["findings"], [])

    def test_argocd_projects(self):
        result = ci.audit_argocd_projects(ARGOCD)
        self.assertEqual(len(result["findings"]), 2)

    def test_argocd_restricted_ok(self):
        text = ARGOCD.replace('    - "*"\n', '    - "https://github.com/exemplo/app.git"\n')
        text = text.replace('    - server: "*"\n      namespace: "*"\n',
                            '    - server: "https://kubernetes.default.svc"\n      namespace: "prod"\n')
        self.assertEqual(ci.audit_argocd_projects(text)["findings"], [])

    def test_helm_chart_signatures(self):
        charts = [
            {"name": "app", "version": "1.0.0",
             "provenance": {"signed": True, "signer": "ops"}},
            {"name": "db", "version": "2.0.0"},
        ]
        result = ci.audit_helm_chart_signatures(charts)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["resource"], "chart:db")

    def test_helm_chart_prov_text(self):
        charts = [{"name": "app", "version": "1.0.0",
                   "provenance": "Signed by ops\nDigest: sha256:abc"}]
        self.assertEqual(ci.audit_helm_chart_signatures(charts)["findings"], [])

    def test_helm_invalid_input(self):
        with self.assertRaises(ValidationError):
            ci.audit_helm_chart_signatures(12345)

    def test_cicd_invalid_yaml_type(self):
        with self.assertRaises(ValidationError):
            ci.audit_gitlab_ci_permissions(12345)


if __name__ == "__main__":
    unittest.main()
