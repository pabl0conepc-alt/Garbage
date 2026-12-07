"""Auditoria de manifests Kubernetes — lote I03 (grupo I).

Análises passivas sobre manifests exportados (YAML multi-documento,
JSON ou objetos Python já carregados): PodDisruptionBudgets, quotas,
limites, PriorityClasses, HPA, Ingress, cert-manager, ExternalDNS,
SealedSecrets, imagePullSecrets, afinidade, taints, RuntimeClasses,
CSI/StorageClasses, volumes persistentes, CronJobs, DaemonSets,
StatefulSets, ReplicaSets, ConfigMaps, envFrom, probes, grace period,
pullPolicy, DNS, hostAliases, sysctls, topology spread e anti-afinidade.

Tudo é offline e somente leitura: os manifests são fornecidos pelo
operador (export de um cluster sob sua responsabilidade) e nada é
executado nem enviado à rede. O parse reutiliza
:func:`garbage_intel.k8s_audit.parse_manifests` (subconjunto YAML sem
PyYAML, sem execução de tags). Nenhuma saída devolve conteúdo de
segredo: quando um valor parece segredo, só o nome da chave e o padrão
detectado são relatados.

Limitação LGPD: os manifests podem conter nomes de serviços internos e
valores de configuração do próprio cluster do operador; nada aqui busca
dados pessoais de terceiros nem serve para doxxing.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from ..errors import ValidationError
from ..k8s_audit import iter_workloads, parse_manifests

__all__ = [
    "audit_pod_disruption_budgets",
    "audit_resource_quotas",
    "audit_limit_ranges",
    "audit_priority_classes",
    "audit_hpa_configuration",
    "audit_ingress_annotations",
    "audit_cert_manager_issuers",
    "audit_external_dns_records",
    "audit_sealed_secrets",
    "audit_image_pull_secrets",
    "audit_node_affinity",
    "audit_taints_tolerations",
    "audit_runtime_classes",
    "audit_csi_drivers",
    "audit_storage_classes",
    "audit_persistent_volumes",
    "audit_cronjob_history",
    "audit_daemonset_resources",
    "audit_statefulset_storage",
    "audit_replicaset_images",
    "audit_configmap_secrets",
    "audit_env_from_sources",
    "audit_startup_probes",
    "audit_termination_grace",
    "audit_image_pull_policy",
    "audit_dns_policy",
    "audit_host_aliases",
    "audit_sysctls",
    "audit_topology_spread",
    "audit_pod_anti_affinity",
]

_MAX_DOCS = 5000
_MAX_TEXT = 8 * 1024 * 1024

_PUBLIC_REGISTRIES = frozenset({
    "docker.io", "index.docker.io", "registry.k8s.io", "k8s.gcr.io",
    "gcr.io", "quay.io", "ghcr.io", "public.ecr.aws", "mcr.microsoft.com",
    "registry-1.docker.io",
})

_SENSITIVE_HOSTNAMES = frozenset({
    "localhost", "kubernetes.default.svc", "kubernetes.default",
    "kubernetes.default.svc.cluster.local", "metadata.google.internal",
    "metadata.google", "169.254.169.254",
})

_UNSAFE_SYSCTLS = {
    "net.ipv4.ip_forward": {"1", "true"},
    "net.ipv4.conf.all.accept_redirects": {"1", "true"},
    "net.ipv4.conf.all.send_redirects": {"1", "true"},
    "net.ipv4.conf.all.accept_source_route": {"1", "true"},
    "kernel.core_pattern": None,  # qualquer valor personalizado é suspeito
    "kernel.modules_disabled": {"0", "false"},
    "net.ipv4.ip_unprivileged_port_start": {"0"},
}

_SECURITY_TAINT_KEYS = frozenset({
    "node-role.kubernetes.io/master", "node-role.kubernetes.io/control-plane",
    "node.kubernetes.io/unschedulable", "dedicated", "security",
})

_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("password_assignment", re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*\S{4,}")),
    ("token_assignment", re.compile(r"(?i)(?:api[_-]?key|access[_-]?token|secret[_-]?token|auth[_-]?token)\s*[:=]\s*\S{8,}")),
    ("bearer_token", re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}")),
    ("jwt_like", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("hex_secret", re.compile(r"(?i)(?:secret|token|key)\s*[:=]\s*[\"']?[0-9a-f]{32,}[\"']?")),
)

_SECURITY_INGRESS_ANNOTATIONS = (
    "nginx.ingress.kubernetes.io/force-ssl-redirect",
    "nginx.ingress.kubernetes.io/ssl-redirect",
    "cert-manager.io/cluster-issuer",
    "cert-manager.io/issuer",
    "nginx.ingress.kubernetes.io/auth-type",
    "nginx.ingress.kubernetes.io/auth-url",
    "nginx.ingress.kubernetes.io/whitelist-source-range",
    "nginx.ingress.kubernetes.io/denylist-source-range",
    "nginx.ingress.kubernetes.io/limit-rps",
    "haproxy.org/allow-list",
    "traefik.ingress.kubernetes.io/router.middlewares",
)

_ENCRYPTED_STORAGE_HINTS = ("encrypt", "encrypted", "kms", "cmek", "sse")


# ---------------------------------------------------------------------------
# Base comum
# ---------------------------------------------------------------------------


def _docs(data: Any) -> list[dict[str, Any]]:
    """Normaliza a entrada para a lista de documentos de manifest."""
    if isinstance(data, (str, bytes, bytearray)) and len(data) > _MAX_TEXT:
        raise ValidationError("manifests excedem o limite de tamanho")
    docs = parse_manifests(data)
    if len(docs) > _MAX_DOCS:
        raise ValidationError(f"manifests excedem o limite de {_MAX_DOCS} documentos")
    return [doc for doc in docs if isinstance(doc, Mapping)]


def _by_kind(docs: Iterable[Mapping[str, Any]], kind: str) -> list[dict[str, Any]]:
    """Filtra os documentos por ``kind`` (comparação insensível a caixa)."""
    wanted = kind.lower()
    return [doc for doc in docs if str(doc.get("kind") or "").lower() == wanted]


def _dig(obj: Any, *keys: str) -> Any:
    """Navega por chaves aninhadas de mappings; devolve ``None`` se faltar."""
    current = obj
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def _lst(value: Any) -> list[Any]:
    """Normaliza um valor para lista (só lista/tupla; resto vira vazio)."""
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _name(doc: Mapping[str, Any]) -> str:
    """Nome do objeto a partir de ``metadata.name``."""
    meta = doc.get("metadata")
    if isinstance(meta, Mapping) and isinstance(meta.get("name"), str):
        return str(meta["name"])
    return ""


def _namespace(doc: Mapping[str, Any], default: str = "default") -> str:
    """Namespace do objeto a partir de ``metadata.namespace``."""
    meta = doc.get("metadata")
    if isinstance(meta, Mapping) and isinstance(meta.get("namespace"), str) and meta["namespace"]:
        return str(meta["namespace"])
    return default


def _labels(doc: Mapping[str, Any]) -> dict[str, str]:
    """Rótulos de ``metadata.labels`` como dict str -> str."""
    meta = doc.get("metadata")
    if not isinstance(meta, Mapping):
        return {}
    raw = meta.get("labels")
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): str(v) for k, v in raw.items()}


def _ident(doc: Mapping[str, Any]) -> str:
    """Identificador legível ``namespace/kind/nome`` (mesmo formato de ``k8s_audit``)."""
    kind = str(doc.get("kind") or "?")
    return f"{_namespace(doc)}/{kind.lower()}/{_name(doc)}"


def _finding(severity: str, resource: str, message: str, **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de um achado."""
    item: dict[str, Any] = {"severity": severity, "resource": resource, "message": message}
    item.update(extra)
    return item


def _result(findings: list[dict[str, Any]], checked: int, **extra: Any) -> dict[str, Any]:
    """Monta o resultado padrão de uma auditoria."""
    summary: dict[str, int] = {}
    for item in findings:
        summary[item["severity"]] = summary.get(item["severity"], 0) + 1
    out: dict[str, Any] = {"findings": findings, "checked": checked, "summary": summary}
    out.update(extra)
    return out


def _replicas(doc: Mapping[str, Any]) -> int:
    """Número de réplicas declarado em ``spec.replicas`` (padrão 1)."""
    spec = doc.get("spec")
    if isinstance(spec, Mapping):
        value = spec.get("replicas")
        if isinstance(value, bool):
            return 1
        if isinstance(value, (int, float)):
            return max(0, int(value))
    return 1


def _pod_template_labels(doc: Mapping[str, Any]) -> dict[str, str]:
    """Rótulos do template de pod de um workload."""
    labels = _dig(doc, "spec", "template", "metadata", "labels")
    if isinstance(labels, Mapping):
        return {str(k): str(v) for k, v in labels.items()}
    return {}


def _image_parts(image: Any) -> tuple[str, str, str | None, str | None]:
    """Divide uma imagem em (registry, repositório, tag, digest)."""
    text = str(image or "").strip()
    digest: str | None = None
    if "@" in text:
        text, digest = text.rsplit("@", 1)
    tag: str | None = None
    last_slash = text.rfind("/")
    last_colon = text.rfind(":")
    if last_colon > last_slash:
        tag = text[last_colon + 1:]
        text = text[:last_colon]
    parts = text.split("/")
    registry = ""
    repo = text
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts[0]
        repo = "/".join(parts[1:])
    elif len(parts) == 1:
        registry = "docker.io"
    return registry, repo, tag, digest


def _selector_matches(selector: Mapping[str, Any], labels: Mapping[str, str]) -> bool:
    """Verifica se um seletor (matchLabels) cobre os rótulos dados."""
    match = selector.get("matchLabels")
    if isinstance(match, Mapping):
        return all(str(labels.get(str(k))) == str(v) for k, v in match.items())
    return False


def _has_encryption_hint(value: Any) -> bool:
    """Verifica se um valor (ou estrutura) menciona criptografia."""
    if isinstance(value, str):
        lowered = value.lower()
        return any(hint in lowered for hint in _ENCRYPTED_STORAGE_HINTS)
    if isinstance(value, Mapping):
        return any(_has_encryption_hint(k) or _has_encryption_hint(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_encryption_hint(item) for item in value)
    return False


# ---------------------------------------------------------------------------
# Disponibilidade e quotas
# ---------------------------------------------------------------------------


def audit_pod_disruption_budgets(data: Any) -> dict[str, Any]:
    """Detecta workloads críticos sem PodDisruptionBudget.

    Um workload é crítico quando declara 2 ou mais réplicas (ou carrega
    o rótulo ``tier: critical``). Ele é considerado coberto quando existe
    um PodDisruptionBudget no mesmo namespace cujo seletor casa com os
    rótulos do template de pod.
    """
    docs = _docs(data)
    pdbs = _by_kind(docs, "PodDisruptionBudget")
    kinds = ("Deployment", "StatefulSet", "ReplicaSet", "ReplicationController")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        if str(doc.get("kind") or "") not in kinds:
            continue
        checked += 1
        replicas = _replicas(doc)
        labels = _pod_template_labels(doc)
        critical = replicas >= 2 or labels.get("tier") == "critical"
        if not critical:
            continue
        namespace = _namespace(doc)
        covered = False
        for pdb in pdbs:
            if _namespace(pdb) != namespace:
                continue
            selector = _dig(pdb, "spec", "selector")
            if isinstance(selector, Mapping) and _selector_matches(selector, labels):
                covered = True
                break
            if not isinstance(selector, Mapping):
                covered = True
                break
        if not covered:
            findings.append(_finding(
                "media", _ident(doc),
                "workload crítico sem PodDisruptionBudget cobrindo seus pods",
                replicas=replicas,
            ))
    return _result(findings, checked)


def audit_resource_quotas(data: Any) -> dict[str, Any]:
    """Sinaliza namespaces sem ResourceQuota.

    Lista todo namespace declarado (ou referenciado por workloads) que
    não possui nenhum ResourceQuota nos manifests.
    """
    docs = _docs(data)
    namespaces = {_namespace(doc) for doc in docs if _name(doc) and str(doc.get("kind") or "") != "Namespace"}
    namespaces |= {_name(doc) for doc in _by_kind(docs, "Namespace")}
    with_quota = {_namespace(doc) for doc in _by_kind(docs, "ResourceQuota")}
    findings = [
        _finding("media", f"{ns}/Namespace", "namespace sem ResourceQuota")
        for ns in sorted(namespaces - with_quota)
    ]
    return _result(findings, len(namespaces))


def audit_limit_ranges(data: Any) -> dict[str, Any]:
    """Detecta namespaces sem LimitRange.

    Lista todo namespace declarado (ou referenciado por workloads) que
    não possui nenhum LimitRange nos manifests.
    """
    docs = _docs(data)
    namespaces = {_namespace(doc) for doc in docs if _name(doc) and str(doc.get("kind") or "") != "Namespace"}
    namespaces |= {_name(doc) for doc in _by_kind(docs, "Namespace")}
    with_range = {_namespace(doc) for doc in _by_kind(docs, "LimitRange")}
    findings = [
        _finding("baixa", f"{ns}/Namespace", "namespace sem LimitRange")
        for ns in sorted(namespaces - with_range)
    ]
    return _result(findings, len(namespaces))


def audit_priority_classes(data: Any, max_value: int = 1_000_000) -> dict[str, Any]:
    """Sinaliza PriorityClasses com valor excessivo.

    ``max_value`` (padrão 1.000.000) é o teto aceitável para classes
    definidas pelo operador; valores acima dele (próximos aos das
    classes de sistema, 2 bilhões) permitem preempção agressiva.
    """
    if not isinstance(max_value, (int, float)) or isinstance(max_value, bool) or max_value < 0:
        raise ValidationError("max_value precisa ser um número não negativo")
    docs = _docs(data)
    classes = _by_kind(docs, "PriorityClass")
    findings: list[dict[str, Any]] = []
    for doc in classes:
        value = doc.get("value")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            findings.append(_finding(
                "baixa", _ident(doc),
                "PriorityClass sem valor numérico declarado", value=None,
            ))
            continue
        if value > max_value:
            findings.append(_finding(
                "baixa", _ident(doc),
                f"PriorityClass com valor excessivo ({value} > {max_value})",
                value=value,
            ))
        if value < 0:
            findings.append(_finding(
                "media", _ident(doc),
                "PriorityClass com valor negativo", value=value,
            ))
    return _result(findings, len(classes))


def audit_hpa_configuration(data: Any) -> dict[str, Any]:
    """Detecta HPAs sem limites mínimos e máximos.

    Sinaliza HorizontalPodAutoscaler sem ``minReplicas`` ou sem
    ``maxReplicas`` (ou com ``maxReplicas`` menor que ``minReplicas``).
    """
    docs = _docs(data)
    hpas = _by_kind(docs, "HorizontalPodAutoscaler")
    findings: list[dict[str, Any]] = []
    for doc in hpas:
        spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
        min_r = spec.get("minReplicas")
        max_r = spec.get("maxReplicas")
        if not isinstance(min_r, (int, float)) or isinstance(min_r, bool):
            findings.append(_finding(
                "baixa", _ident(doc), "HPA sem minReplicas declarado",
            ))
        if not isinstance(max_r, (int, float)) or isinstance(max_r, bool):
            findings.append(_finding(
                "baixa", _ident(doc), "HPA sem maxReplicas declarado",
            ))
        elif isinstance(min_r, (int, float)) and not isinstance(min_r, bool) and max_r < min_r:
            findings.append(_finding(
                "media", _ident(doc),
                f"HPA com maxReplicas ({max_r}) menor que minReplicas ({min_r})",
                min_replicas=min_r, max_replicas=max_r,
            ))
    return _result(findings, len(hpas))


# ---------------------------------------------------------------------------
# Rede, TLS e DNS
# ---------------------------------------------------------------------------


def audit_ingress_annotations(data: Any) -> dict[str, Any]:
    """Sinaliza Ingress sem anotações de segurança.

    Verifica se o Ingress tem TLS configurado e se carrega ao menos uma
    anotação conhecida de segurança (redirect forçado para HTTPS,
    emissor cert-manager, autenticação ou limitação de taxa/origem).
    """
    docs = _docs(data)
    ingresses = _by_kind(docs, "Ingress")
    findings: list[dict[str, Any]] = []
    for doc in ingresses:
        spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
        tls = _lst(spec.get("tls"))
        annotations: dict[str, Any] = {}
        meta = doc.get("metadata")
        if isinstance(meta, Mapping) and isinstance(meta.get("annotations"), Mapping):
            annotations = dict(meta["annotations"])
        missing: list[str] = []
        if not tls:
            missing.append("tls")
        if not any(key in annotations for key in _SECURITY_INGRESS_ANNOTATIONS):
            missing.append("security-annotations")
        if missing:
            findings.append(_finding(
                "media", _ident(doc),
                "Ingress sem " + " e ".join(missing),
                missing=missing,
            ))
    return _result(findings, len(ingresses))


def audit_cert_manager_issuers(data: Any) -> dict[str, Any]:
    """Detecta issuers cert-manager sem ACME seguro.

    Sinaliza Issuer/ClusterIssuer sem solver ACME, com solver HTTP-01
    (menos seguro que DNS-01), com servidor de staging ou com chave
    privada sem ``rotationPolicy: Always``.
    """
    docs = _docs(data)
    issuers = _by_kind(docs, "Issuer") + _by_kind(docs, "ClusterIssuer")
    findings: list[dict[str, Any]] = []
    for doc in issuers:
        spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
        acme = spec.get("acme")
        if not isinstance(acme, Mapping):
            findings.append(_finding(
                "media", _ident(doc), "issuer sem configuração ACME",
            ))
            continue
        server = str(acme.get("server") or "")
        if "staging" in server.lower():
            findings.append(_finding(
                "media", _ident(doc),
                "issuer apontando para servidor ACME de staging", server=server,
            ))
        solvers = _lst(acme.get("solvers"))
        if not solvers:
            findings.append(_finding(
                "media", _ident(doc), "issuer ACME sem solvers declarados",
            ))
        elif all(isinstance(s, Mapping) and "http01" in s for s in solvers):
            findings.append(_finding(
                "baixa", _ident(doc),
                "issuer ACME usando apenas solver HTTP-01 (prefira DNS-01)",
            ))
        private_key = acme.get("privateKeySecretRef")
        if isinstance(private_key, Mapping):
            rotation = _dig(doc, "spec", "acme", "privateKeySecretRef")
            if isinstance(rotation, Mapping) and rotation.get("rotationPolicy") not in (None, "Always"):
                findings.append(_finding(
                    "baixa", _ident(doc),
                    "issuer com rotationPolicy diferente de Always na chave privada",
                ))
    return _result(findings, len(issuers))


def audit_external_dns_records(data: Any) -> dict[str, Any]:
    """Sinaliza registros ExternalDNS sem filtro de domínio.

    Verifica o Deployment do ExternalDNS (argumentos ``--domain-filter``
    e ``--txt-owner-id``) e anotações ``external-dns.alpha.kubernetes.io``
    em Services/Ingress sem filtro de domínio correspondente.
    """
    docs = _docs(data)
    findings: list[dict[str, Any]] = []
    checked = 0
    for workload in iter_workloads(data):
        containers = workload.get("containers") or []
        for container in containers:
            spec = container.get("spec") or {}
            args = [str(a) for a in _lst(spec.get("args")) + _lst(spec.get("command"))]
            joined = " ".join(args)
            if "external-dns" not in str(spec.get("image") or "") and "external-dns" not in joined:
                continue
            checked += 1
            if "--domain-filter" not in joined:
                findings.append(_finding(
                    "media", workload["label"],
                    "ExternalDNS sem --domain-filter (pode gerenciar qualquer zona)",
                    container=container.get("name"),
                ))
            if "--txt-owner-id" not in joined:
                findings.append(_finding(
                    "baixa", workload["label"],
                    "ExternalDNS sem --txt-owner-id",
                    container=container.get("name"),
                ))
    for doc in docs:
        annotations: dict[str, Any] = {}
        meta = doc.get("metadata")
        if isinstance(meta, Mapping) and isinstance(meta.get("annotations"), Mapping):
            annotations = dict(meta["annotations"])
        if not any(str(k).startswith("external-dns.alpha.kubernetes.io/") for k in annotations):
            continue
        checked += 1
        if "external-dns.alpha.kubernetes.io/hostname" in annotations and not any(
            "domain-filter" in str(v) for v in annotations.values()
        ):
            findings.append(_finding(
                "baixa", _ident(doc),
                "objeto com anotação ExternalDNS sem filtro de domínio declarado",
            ))
    return _result(findings, checked)


def audit_sealed_secrets(data: Any) -> dict[str, Any]:
    """Detecta SealedSecrets sem controlador correspondente.

    Sinaliza cada SealedSecret quando nenhum Deployment, StatefulSet ou
    Service com nome contendo ``sealed-secrets`` existe nos manifests
    (o controlador é quem consegue descriptografar o segredo).
    """
    docs = _docs(data)
    sealed = _by_kind(docs, "SealedSecret")
    has_controller = any(
        "sealed-secrets" in _name(doc).lower()
        for doc in docs
        if str(doc.get("kind") or "") in {"Deployment", "StatefulSet", "Service", "DaemonSet"}
    )
    findings = [
        _finding(
            "media", _ident(doc),
            "SealedSecret sem controlador sealed-secrets nos manifests",
        )
        for doc in sealed if not has_controller
    ]
    return _result(findings, len(sealed), controller_present=has_controller)


def audit_image_pull_secrets(data: Any) -> dict[str, Any]:
    """Sinaliza workloads sem imagePullSecrets em registry privado.

    Um registry é considerado privado quando o host da imagem não está
    na lista de registros públicos conhecidos. O workload é sinalizado
    quando usa imagem desse registry sem ``imagePullSecrets`` no pod.
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        pod_spec = workload.get("pod_spec") or {}
        pull_secrets = _lst(pod_spec.get("imagePullSecrets"))
        for container in workload.get("containers") or []:
            spec = container.get("spec") or {}
            registry, _repo, _tag, _digest = _image_parts(spec.get("image"))
            if registry and registry.lower() not in _PUBLIC_REGISTRIES and not pull_secrets:
                findings.append(_finding(
                    "media", workload["label"],
                    f"workload usa registry privado ({registry}) sem imagePullSecrets",
                    container=container.get("name"), registry=registry,
                ))
    return _result(findings, len(workloads))


# ---------------------------------------------------------------------------
# Agendamento e isolamento
# ---------------------------------------------------------------------------


def audit_node_affinity(data: Any, multi_zone: bool = True) -> dict[str, Any]:
    """Detecta workloads sem afinidade de nó em clusters multi-zona.

    Com ``multi_zone`` ativo, workloads com 2 ou mais réplicas deveriam
    declarar ``nodeAffinity`` (ou ``topologySpreadConstraints``) para
    distribuir os pods entre zonas.
    """
    workloads = iter_workloads(data)
    docs = _docs(data)
    by_label = {_ident(doc): doc for doc in docs}
    findings: list[dict[str, Any]] = []
    checked = 0
    for workload in workloads:
        doc_kind = workload.get("kind") or ""
        if doc_kind not in {"Deployment", "StatefulSet", "ReplicaSet"}:
            continue
        checked += 1
        doc = by_label.get(workload["label"])
        replicas = _replicas(doc) if doc is not None else 1
        pod_spec = workload.get("pod_spec") or {}
        affinity = pod_spec.get("affinity")
        has_node_affinity = isinstance(affinity, Mapping) and "nodeAffinity" in affinity
        has_spread = bool(_lst(pod_spec.get("topologySpreadConstraints")))
        if multi_zone and replicas >= 2 and not has_node_affinity and not has_spread:
            findings.append(_finding(
                "baixa", workload["label"],
                "workload multi-réplica sem nodeAffinity nem topologySpreadConstraints",
                replicas=replicas,
            ))
    return _result(findings, checked)


def audit_taints_tolerations(data: Any) -> dict[str, Any]:
    """Sinaliza tolerations amplas que ignoram taints de segurança.

    Sinaliza toleration com ``operator: Exists`` sem chave (tolera
    qualquer taint), toleration sem efeito (tolera qualquer efeito) e
    toleration de chaves conhecidas de taint de segurança/controle.
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        pod_spec = workload.get("pod_spec") or {}
        for toleration in _lst(pod_spec.get("tolerations")):
            if not isinstance(toleration, Mapping):
                continue
            key = str(toleration.get("key") or "")
            operator = str(toleration.get("operator") or "Equal")
            effect = str(toleration.get("effect") or "")
            if operator == "Exists" and not key:
                findings.append(_finding(
                    "media", workload["label"],
                    "toleration Exists sem chave (ignora qualquer taint)",
                ))
            elif key in _SECURITY_TAINT_KEYS:
                findings.append(_finding(
                    "media", workload["label"],
                    f"toleration de taint de segurança/controle ({key})",
                    taint_key=key,
                ))
            elif not effect:
                findings.append(_finding(
                    "baixa", workload["label"],
                    f"toleration sem efeito declarado (key={key or '*'})",
                    taint_key=key,
                ))
    return _result(findings, len(workloads))


def audit_runtime_classes(data: Any) -> dict[str, Any]:
    """Detecta RuntimeClasses sem perfil de isolamento.

    Sinaliza RuntimeClass sem ``handler`` declarado (sem runtime
    definido, o isolamento depende do padrão do nó) e RuntimeClass
    sem ``scheduling`` (sem restrição de onde os pods podem rodar).
    """
    docs = _docs(data)
    classes = _by_kind(docs, "RuntimeClass")
    findings: list[dict[str, Any]] = []
    for doc in classes:
        handler = doc.get("handler")
        if not isinstance(handler, str) or not handler.strip():
            findings.append(_finding(
                "media", _ident(doc), "RuntimeClass sem handler declarado",
            ))
        if not isinstance(doc.get("scheduling"), Mapping):
            findings.append(_finding(
                "baixa", _ident(doc),
                "RuntimeClass sem seção scheduling (sem restrição de nós)",
            ))
    return _result(findings, len(classes))


def audit_topology_spread(data: Any) -> dict[str, Any]:
    """Detecta workloads sem topologySpreadConstraints.

    Workloads com 2 ou mais réplicas deveriam declarar
    ``topologySpreadConstraints`` para espalhar pods entre zonas/nós.
    """
    workloads = iter_workloads(data)
    docs = _docs(data)
    by_label = {_ident(doc): doc for doc in docs}
    findings: list[dict[str, Any]] = []
    checked = 0
    for workload in workloads:
        if workload.get("kind") not in {"Deployment", "StatefulSet", "ReplicaSet"}:
            continue
        checked += 1
        doc = by_label.get(workload["label"])
        replicas = _replicas(doc) if doc is not None else 1
        pod_spec = workload.get("pod_spec") or {}
        if replicas >= 2 and not _lst(pod_spec.get("topologySpreadConstraints")):
            findings.append(_finding(
                "baixa", workload["label"],
                "workload multi-réplica sem topologySpreadConstraints",
                replicas=replicas,
            ))
    return _result(findings, checked)


def audit_pod_anti_affinity(data: Any) -> dict[str, Any]:
    """Sinaliza workloads críticos sem anti-afinidade.

    Workloads com 3 ou mais réplicas (ou rótulo ``tier: critical``)
    deveriam declarar ``podAntiAffinity`` para não concentrar todos os
    pods no mesmo nó.
    """
    workloads = iter_workloads(data)
    docs = _docs(data)
    by_label = {_ident(doc): doc for doc in docs}
    findings: list[dict[str, Any]] = []
    checked = 0
    for workload in workloads:
        if workload.get("kind") not in {"Deployment", "StatefulSet", "ReplicaSet"}:
            continue
        checked += 1
        doc = by_label.get(workload["label"])
        replicas = _replicas(doc) if doc is not None else 1
        labels = _pod_template_labels(doc) if doc is not None else {}
        critical = replicas >= 3 or labels.get("tier") == "critical"
        if not critical:
            continue
        pod_spec = workload.get("pod_spec") or {}
        affinity = pod_spec.get("affinity")
        has_anti = (
            isinstance(affinity, Mapping)
            and isinstance(affinity.get("podAntiAffinity"), Mapping)
        )
        if not has_anti:
            findings.append(_finding(
                "media", workload["label"],
                "workload crítico sem podAntiAffinity",
                replicas=replicas,
            ))
    return _result(findings, checked)


# ---------------------------------------------------------------------------
# Armazenamento
# ---------------------------------------------------------------------------


def audit_csi_drivers(data: Any) -> dict[str, Any]:
    """Sinaliza drivers CSI sem criptografia de volume.

    Sinaliza CSIDriver sem nenhuma evidência de criptografia nas
    anotações ou no nome (a criptografia de volume depende do driver e
    da StorageClass; a ausência de qualquer menção é tratada como
    lacuna de auditoria, não como prova de ausência).
    """
    docs = _docs(data)
    drivers = _by_kind(docs, "CSIDriver")
    findings: list[dict[str, Any]] = []
    for doc in drivers:
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), Mapping) else {}
        annotations = meta.get("annotations") if isinstance(meta.get("annotations"), Mapping) else {}
        evidence = _has_encryption_hint(annotations) or _has_encryption_hint(_name(doc))
        if not evidence:
            findings.append(_finding(
                "media", _ident(doc),
                "CSIDriver sem evidência de criptografia de volume declarada",
            ))
    return _result(findings, len(drivers))


def audit_storage_classes(data: Any) -> dict[str, Any]:
    """Detecta StorageClasses sem provisionamento criptografado.

    Sinaliza StorageClass cujos parâmetros não mencionam criptografia
    (``encrypted``, ``kms``, ``sse`` etc.) e cujo provisionador não
    está na lista de provisionadores que criptografam por padrão.
    """
    docs = _docs(data)
    classes = _by_kind(docs, "StorageClass")
    findings: list[dict[str, Any]] = []
    for doc in classes:
        parameters = doc.get("parameters") if isinstance(doc.get("parameters"), Mapping) else {}
        provisioner = str(doc.get("provisioner") or "")
        if _has_encryption_hint(parameters):
            continue
        findings.append(_finding(
            "media", _ident(doc),
            "StorageClass sem parâmetro de criptografia no provisionamento",
            provisioner=provisioner,
        ))
    return _result(findings, len(classes))


def audit_persistent_volumes(data: Any) -> dict[str, Any]:
    """Sinaliza PVs com reclaim policy Delete em dados sensíveis.

    Sinaliza PersistentVolume com ``persistentVolumeReclaimPolicy:
    Delete`` quando rótulos/anotações/storageClass indicam dados
    sensíveis (``sensitive``, ``pii``, ``confidential`` ou classe de
    dados de banco).
    """
    docs = _docs(data)
    pvs = _by_kind(docs, "PersistentVolume")
    findings: list[dict[str, Any]] = []
    for doc in pvs:
        spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
        if str(spec.get("persistentVolumeReclaimPolicy") or "") != "Delete":
            continue
        haystack = " ".join([
            str(_labels(doc)), str(doc.get("metadata") or ""),
            str(spec.get("storageClassName") or ""),
        ]).lower()
        if any(word in haystack for word in ("sensitive", "pii", "confidential", "database", "db-", "postgres", "mysql")):
            findings.append(_finding(
                "media", _ident(doc),
                "PV com reclaimPolicy Delete em dados sensíveis",
                storage_class=str(spec.get("storageClassName") or ""),
            ))
    return _result(findings, len(pvs))


def audit_statefulset_storage(data: Any, encrypted_storage_classes: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta StatefulSets com volumes sem criptografia.

    Sinaliza StatefulSet cujos ``volumeClaimTemplates`` não declaram
    ``storageClassName`` ou usam uma classe fora da lista de classes
    criptografadas informada pelo operador, e aqueles com volumes
    ``hostPath`` ou ``emptyDir`` (sem criptografia em repouso).
    """
    allowed = {str(item).lower() for item in (encrypted_storage_classes or [])}
    docs = _docs(data)
    sets = _by_kind(docs, "StatefulSet")
    findings: list[dict[str, Any]] = []
    for doc in sets:
        templates = _lst(_dig(doc, "spec", "volumeClaimTemplates"))
        for template in templates:
            if not isinstance(template, Mapping):
                continue
            sc_name = str(_dig(template, "spec", "storageClassName") or "")
            if not sc_name:
                findings.append(_finding(
                    "media", _ident(doc),
                    "StatefulSet com volumeClaimTemplate sem storageClassName",
                ))
            elif allowed and sc_name.lower() not in allowed:
                findings.append(_finding(
                    "media", _ident(doc),
                    f"StatefulSet com storageClass fora da lista criptografada ({sc_name})",
                    storage_class=sc_name,
                ))
        pod_spec = _dig(doc, "spec", "template", "spec")
        if isinstance(pod_spec, Mapping):
            for volume in _lst(pod_spec.get("volumes")):
                if not isinstance(volume, Mapping):
                    continue
                if "hostPath" in volume or "emptyDir" in volume:
                    kind = "hostPath" if "hostPath" in volume else "emptyDir"
                    findings.append(_finding(
                        "baixa", _ident(doc),
                        f"StatefulSet com volume {kind} sem criptografia em repouso",
                        volume=str(volume.get("name") or ""),
                    ))
    return _result(findings, len(sets))


# ---------------------------------------------------------------------------
# Cargas de trabalho: ciclo de vida e imagens
# ---------------------------------------------------------------------------


def audit_cronjob_history(data: Any) -> dict[str, Any]:
    """Detecta CronJobs sem limite de histórico.

    Sinaliza CronJob sem ``successfulJobsHistoryLimit`` ou sem
    ``failedJobsHistoryLimit`` (o padrão retém poucos jobs, mas sem
    limite explícito o comportamento depende da versão do cluster).
    """
    docs = _docs(data)
    jobs = _by_kind(docs, "CronJob")
    findings: list[dict[str, Any]] = []
    for doc in jobs:
        spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
        if not isinstance(spec.get("successfulJobsHistoryLimit"), (int, float)) or isinstance(spec.get("successfulJobsHistoryLimit"), bool):
            findings.append(_finding(
                "baixa", _ident(doc), "CronJob sem successfulJobsHistoryLimit",
            ))
        if not isinstance(spec.get("failedJobsHistoryLimit"), (int, float)) or isinstance(spec.get("failedJobsHistoryLimit"), bool):
            findings.append(_finding(
                "baixa", _ident(doc), "CronJob sem failedJobsHistoryLimit",
            ))
    return _result(findings, len(jobs))


def audit_daemonset_resources(data: Any) -> dict[str, Any]:
    """Sinaliza DaemonSets sem limites de recursos.

    Sinaliza cada container de DaemonSet sem ``limits`` de CPU ou de
    memória em ``resources``.
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    checked = 0
    for workload in workloads:
        if workload.get("kind") != "DaemonSet":
            continue
        for container in workload.get("containers") or []:
            checked += 1
            spec = container.get("spec") or {}
            resources = spec.get("resources") if isinstance(spec.get("resources"), Mapping) else {}
            limits = resources.get("limits") if isinstance(resources.get("limits"), Mapping) else {}
            missing = [key for key in ("cpu", "memory") if key not in limits]
            if missing:
                findings.append(_finding(
                    "media", workload["label"],
                    "DaemonSet sem limite de recursos: " + ", ".join(missing),
                    container=container.get("name"), missing=missing,
                ))
    return _result(findings, checked)


def audit_replicaset_images(data: Any) -> dict[str, Any]:
    """Sinaliza ReplicaSets com imagens não fixadas.

    Sinaliza containers cuja imagem usa a tag ``latest``, não tem tag
    nem digest (imagem mutável) — o que impede saber qual versão está
    rodando.
    """
    docs = _docs(data)
    sets = _by_kind(docs, "ReplicaSet")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in sets:
        pod_spec = _dig(doc, "spec", "template", "spec")
        if not isinstance(pod_spec, Mapping):
            continue
        for container in _lst(pod_spec.get("containers")):
            if not isinstance(container, Mapping):
                continue
            checked += 1
            _registry, _repo, tag, digest = _image_parts(container.get("image"))
            if digest:
                continue
            if tag is None or tag == "latest":
                findings.append(_finding(
                    "media", _ident(doc),
                    f"ReplicaSet com imagem não fixada ({container.get('image')})",
                    container=str(container.get("name") or ""),
                    image=str(container.get("image") or ""),
                ))
    return _result(findings, checked)


def audit_configmap_secrets(data: Any) -> dict[str, Any]:
    """Detecta segredos aparentes dentro de ConfigMaps.

    Varre ``data`` e ``binaryData`` dos ConfigMaps com padrões de
    segredo (chave AWS, chave privada, atribuição de senha/token, JWT).
    A saída traz só o nome da chave e o padrão detectado — nunca o
    valor do segredo.
    """
    docs = _docs(data)
    maps = _by_kind(docs, "ConfigMap")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in maps:
        for section in ("data", "binaryData"):
            values = doc.get(section)
            if not isinstance(values, Mapping):
                continue
            for key, value in values.items():
                checked += 1
                text = value if isinstance(value, str) else str(value)
                for pattern_name, pattern in _SECRET_PATTERNS:
                    if pattern.search(text):
                        findings.append(_finding(
                            "alta", _ident(doc),
                            f"ConfigMap contém valor com aparência de segredo ({pattern_name})",
                            key=str(key), pattern=pattern_name, section=section,
                        ))
                        break
    return _result(findings, checked)


def audit_env_from_sources(data: Any) -> dict[str, Any]:
    """Sinaliza envFrom com fontes não auditadas.

    Sinaliza containers com ``envFrom`` referenciando ConfigMap ou
    Secret que não existe nos manifests exportados (fonte externa não
    auditada) ou cujo nome não foi declarado.
    """
    docs = _docs(data)
    known_configmaps = {_name(doc) for doc in _by_kind(docs, "ConfigMap")}
    known_secrets = {_name(doc) for doc in _by_kind(docs, "Secret")}
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        for container in workload.get("containers") or []:
            spec = container.get("spec") or {}
            for source in _lst(spec.get("envFrom")):
                if not isinstance(source, Mapping):
                    continue
                cm_ref = source.get("configMapRef")
                if isinstance(cm_ref, Mapping):
                    ref_name = str(cm_ref.get("name") or "")
                    if not ref_name or ref_name not in known_configmaps:
                        findings.append(_finding(
                            "media", workload["label"],
                            f"envFrom referencia ConfigMap não declarado nos manifests ({ref_name or 'sem nome'})",
                            container=container.get("name"), ref_name=ref_name,
                        ))
                secret_ref = source.get("secretRef")
                if isinstance(secret_ref, Mapping):
                    ref_name = str(secret_ref.get("name") or "")
                    if not ref_name or ref_name not in known_secrets:
                        findings.append(_finding(
                            "media", workload["label"],
                            f"envFrom referencia Secret não declarado nos manifests ({ref_name or 'sem nome'})",
                            container=container.get("name"), ref_name=ref_name,
                        ))
    return _result(findings, len(workloads))


def audit_startup_probes(data: Any) -> dict[str, Any]:
    """Detecta containers sem startup probe.

    Sinaliza containers (exceto initContainers) sem ``startupProbe``
    declarado — a falta dela atrasa a detecção de inicialização lenta.
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    checked = 0
    for workload in workloads:
        for container in workload.get("containers") or []:
            if container.get("type") != "containers":
                continue
            checked += 1
            spec = container.get("spec") or {}
            if "startupProbe" not in spec:
                findings.append(_finding(
                    "baixa", workload["label"],
                    "container sem startupProbe",
                    container=container.get("name"),
                ))
    return _result(findings, checked)


def audit_termination_grace(data: Any, max_seconds: int = 120) -> dict[str, Any]:
    """Sinaliza terminationGracePeriodSeconds excessivo.

    Sinaliza pods com ``terminationGracePeriodSeconds`` acima de
    ``max_seconds`` (padrão 120s) ou com valor inválido/negativo.
    """
    if not isinstance(max_seconds, (int, float)) or isinstance(max_seconds, bool) or max_seconds < 0:
        raise ValidationError("max_seconds precisa ser um número não negativo")
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        pod_spec = workload.get("pod_spec") or {}
        value = pod_spec.get("terminationGracePeriodSeconds")
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            findings.append(_finding(
                "baixa", workload["label"],
                "terminationGracePeriodSeconds com valor não numérico",
            ))
        elif value < 0:
            findings.append(_finding(
                "baixa", workload["label"],
                "terminationGracePeriodSeconds negativo", value=value,
            ))
        elif value > max_seconds:
            findings.append(_finding(
                "baixa", workload["label"],
                f"terminationGracePeriodSeconds excessivo ({value}s > {max_seconds}s)",
                value=value,
            ))
    return _result(findings, len(workloads))


def audit_image_pull_policy(data: Any) -> dict[str, Any]:
    """Detecta imagens com pullPolicy que impede atualização.

    Sinaliza ``imagePullPolicy: Never`` (nunca atualiza) e
    ``IfNotPresent`` combinado com tag ``latest`` ou sem tag (a imagem
    local pode ficar desatualizada para sempre).
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        for container in workload.get("containers") or []:
            spec = container.get("spec") or {}
            policy = str(spec.get("imagePullPolicy") or "")
            _registry, _repo, tag, digest = _image_parts(spec.get("image"))
            if policy == "Never":
                findings.append(_finding(
                    "baixa", workload["label"],
                    "container com imagePullPolicy Never (nunca atualiza a imagem)",
                    container=container.get("name"),
                ))
            elif policy == "IfNotPresent" and digest is None and (tag is None or tag == "latest"):
                findings.append(_finding(
                    "baixa", workload["label"],
                    "container com IfNotPresent e imagem mutável (latest/sem tag)",
                    container=container.get("name"),
                    image=str(spec.get("image") or ""),
                ))
    return _result(findings, len(workloads))


def audit_dns_policy(data: Any) -> dict[str, Any]:
    """Sinaliza pods com dnsPolicy fora do padrão do cluster.

    O padrão esperado é ``ClusterFirst`` (ou
    ``ClusterFirstWithHostNet`` com hostNetwork). ``Default`` herda o
    DNS do nó e ``None`` herda o padrão do kubelet, fugindo do controle
    do cluster.
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        pod_spec = workload.get("pod_spec") or {}
        policy = str(pod_spec.get("dnsPolicy") or "")
        host_network = bool(pod_spec.get("hostNetwork"))
        expected = {"ClusterFirst", "ClusterFirstWithHostNet"} if host_network else {"ClusterFirst"}
        if policy and policy not in expected:
            findings.append(_finding(
                "baixa", workload["label"],
                f"pod com dnsPolicy fora do padrão ({policy})",
                dns_policy=policy,
            ))
        elif not policy:
            findings.append(_finding(
                "baixa", workload["label"],
                "pod sem dnsPolicy declarado (herda o padrão do kubelet)",
            ))
    return _result(findings, len(workloads))


def audit_host_aliases(data: Any) -> dict[str, Any]:
    """Detecta hostAliases que sobrescrevem nomes sensíveis.

    Sinaliza entradas de ``hostAliases`` apontando para nomes como
    ``localhost``, ``kubernetes.default.svc`` ou o endpoint de
    metadados de nuvem (169.254.169.254).
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        pod_spec = workload.get("pod_spec") or {}
        for entry in _lst(pod_spec.get("hostAliases")):
            if not isinstance(entry, Mapping):
                continue
            for hostname in _lst(entry.get("hostnames")):
                if str(hostname).lower() in _SENSITIVE_HOSTNAMES:
                    findings.append(_finding(
                        "media", workload["label"],
                        f"hostAliases sobrescreve nome sensível ({hostname})",
                        hostname=str(hostname), ip=str(entry.get("ip") or ""),
                    ))
    return _result(findings, len(workloads))


def audit_sysctls(data: Any) -> dict[str, Any]:
    """Sinaliza sysctls inseguros em securityContext.

    Verifica ``securityContext.sysctls`` do pod e dos containers
    contra uma lista de sysctls sabidamente inseguros (encaminhamento
    de IP, redirects, source routing, desativação de módulos).
    """
    workloads = iter_workloads(data)
    findings: list[dict[str, Any]] = []
    for workload in workloads:
        contexts: list[tuple[str, Any]] = [("pod", workload.get("pod_security_context") or {})]
        for container in workload.get("containers") or []:
            spec = container.get("spec") or {}
            contexts.append((str(container.get("name") or "?"), spec.get("securityContext")))
        for scope, context in contexts:
            if not isinstance(context, Mapping):
                continue
            for entry in _lst(context.get("sysctls")):
                if not isinstance(entry, Mapping):
                    continue
                name = str(entry.get("name") or "")
                value = str(entry.get("value") or "")
                if name not in _UNSAFE_SYSCTLS:
                    continue
                allowed = _UNSAFE_SYSCTLS[name]
                if allowed is None or value.lower() in allowed:
                    findings.append(_finding(
                        "alta", workload["label"],
                        f"sysctl inseguro ({name}={value})",
                        sysctl=name, value=value, scope=scope,
                    ))
    return _result(findings, len(workloads))
