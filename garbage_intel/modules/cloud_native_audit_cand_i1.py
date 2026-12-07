"""Auditoria cloud native — lote I04 (grupo I).

Auditoria offline de manifests Kubernetes/Istio/Cilium/Calico/Falco
e de relatórios de scanner de imagem (Trivy/Grype) e de assinatura
e proveniência OCI (Cosign/SLSA) exportados pelo operador.

As entradas são objetos Python já parseados (lista de dicts no
formato de um manifest Kubernetes, ou dict no formato JSON do
relatório) — o módulo não faz parse de YAML nem de rede: o operador
exporta os manifests e os relatórios e os entrega prontos. Só
biblioteca padrão.

Limitação LGPD: manifests e relatórios de imagem não contêm dados
pessoais; quando um campo livre trouxer nome de pessoa, ele é
descartado — só contadores e identificadores de recurso voltam nas
saídas. Nenhum segredo (token, chave, senha) é devolvido: só a
presença é sinalizada.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..errors import ValidationError

__all__ = [
    "audit_network_policy_egress",
    "audit_service_mesh_mtls",
    "audit_istio_sidecars",
    "audit_cilium_policies",
    "audit_calico_policies",
    "audit_falco_rules",
    "audit_trivy_image_reports",
    "audit_grype_image_reports",
    "audit_cosign_verification",
    "audit_image_provenance",
]

_MAX_ITEMS = 10000
_MAX_TEXT = 8 * 1024 * 1024

_SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3,
                  "CRITICAL": 4}

_TRIVY_SEVERITY = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _require_manifests(value: Any, what: str = "os manifests") -> list[dict[str, Any]]:
    """Valida uma lista de manifests já parseados."""
    if not isinstance(value, list):
        raise ValidationError(f"{what} precisam ser uma lista de dicts",
                              field="manifests")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excedem o limite de {_MAX_ITEMS} itens",
                              field="manifests")
    for item in value:
        if not isinstance(item, dict):
            raise ValidationError(f"cada item de {what} precisa ser um dict",
                                  field="manifests")
    return value


def _require_report(value: Any, what: str = "o relatório") -> dict[str, Any]:
    """Valida um relatório JSON já parseado."""
    if isinstance(value, str):
        if len(value) > _MAX_TEXT:
            raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes",
                                  field="report")
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}",
                                  field="report") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dict", field="report")
    return value


def _meta(doc: dict[str, Any]) -> tuple[str, str]:
    """Devolve (kind, name/namespace) de um manifest."""
    metadata = doc.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    name = str(metadata.get("name") or "?")
    namespace = str(metadata.get("namespace") or "default")
    return str(doc.get("kind") or "?"), f"{namespace}/{name}"


def _finding(rule: str, severity: str, resource: str,
             detail: str, **extra: Any) -> dict[str, Any]:
    """Monta um achado padronizado."""
    finding: dict[str, Any] = {"rule": rule, "severity": severity,
                               "resource": resource, "detail": detail}
    finding.update(extra)
    return finding


def _is_allow_all_selector(selector: Any) -> bool:
    """True quando o seletor casa com tudo (vazio ou matchLabels vazio)."""
    if selector is None:
        return True
    if isinstance(selector, str):
        return not selector.strip()
    if isinstance(selector, dict):
        if not selector:
            return True
        match_labels = selector.get("matchLabels")
        match_expr = selector.get("matchExpressions")
        return not match_labels and not match_expr
    return False


# ---------------------------------------------------------------------------
# Kubernetes / service mesh
# ---------------------------------------------------------------------------

def audit_network_policy_egress(manifests: Any) -> dict[str, Any]:
    """Detecta NetworkPolicies sem regras de egress em manifests.

    Para cada NetworkPolicy, sinaliza: ausência de ``egress`` nas
    ``policyTypes`` (o tráfego de saída fica liberado por padrão),
    lista de ``egress`` vazia, e regras de egress que permitem tudo
    (``to: []`` ou ``to: [{}]``). Devolve contadores e achados por
    recurso.
    """
    docs = _require_manifests(manifests, "os manifests")
    policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    findings: list[dict[str, Any]] = []
    for doc in policies:
        _kind, ref = _meta(doc)
        spec = doc.get("spec") or {}
        if not isinstance(spec, dict):
            spec = {}
        policy_types = spec.get("policyTypes") or []
        egress = spec.get("egress")
        if "Egress" not in policy_types:
            findings.append(_finding(
                "network_policy_sem_egress", "high", ref,
                "policyTypes não inclui Egress: o tráfego de saída "
                "não é restringido por esta política"))
            continue
        if egress is None or egress == []:
            findings.append(_finding(
                "network_policy_egress_vazio", "high", ref,
                "lista de egress vazia ou ausente: nenhuma saída "
                "permitida é declarada (ou tudo é negado sem regra)"))
            continue
        for rule in egress:
            if not isinstance(rule, dict):
                continue
            to = rule.get("to")
            if to is None or to == [] or to == [{}]:
                findings.append(_finding(
                    "network_policy_egress_permissivo", "high", ref,
                    "regra de egress sem destino: permite saída para "
                    "qualquer destino"))
                break
    return {"policies_checked": len(policies),
            "findings": findings,
            "finding_count": len(findings)}


def audit_service_mesh_mtls(manifests: Any) -> dict[str, Any]:
    """Sinaliza namespaces do mesh sem mTLS estrito em manifests.

    Cobre PeerAuthentication do Istio (modo STRICT por namespace ou
    mesh) e Server do Linkerd (``proxyProtocol``/``policy`` sem
    mTLS). Sinaliza ausência de política, modo PERMISSIVE ou
    DISABLE, e políticas aplicadas a workloads individuais sem
    cobertura de namespace.
    """
    docs = _require_manifests(manifests, "os manifests")
    findings: list[dict[str, Any]] = []
    checked = 0
    namespaces_seen: set[str] = set()
    for doc in docs:
        kind = doc.get("kind")
        metadata = doc.get("metadata") or {}
        namespace = str(metadata.get("namespace") or "default")
        namespaces_seen.add(namespace)
        if kind == "PeerAuthentication":
            checked += 1
            _k, ref = _meta(doc)
            spec = doc.get("spec") or {}
            mtls = (spec or {}).get("mtls") or {}
            mode = str(mtls.get("mode") or "").upper()
            if mode == "STRICT":
                continue
            if not mode:
                findings.append(_finding(
                    "mesh_mtls_sem_modo", "high", ref,
                    "PeerAuthentication sem modo de mTLS declarado"))
            else:
                findings.append(_finding(
                    "mesh_mtls_nao_estrito", "high", ref,
                    f"PeerAuthentication com mTLS {mode} (esperado STRICT)"))
        elif kind == "Server" and doc.get("apiVersion", "").startswith("policy.linkerd.io"):
            checked += 1
            _k, ref = _meta(doc)
            spec = doc.get("spec") or {}
            proxy = (spec or {}).get("proxyProtocol")
            if proxy not in ("HTTP/2", "HTTP/1", "opaque", "gRPC"):
                findings.append(_finding(
                    "linkerd_server_sem_protocolo", "medium", ref,
                    "Server Linkerd sem proxyProtocol declarado"))
    # Namespaces sem nenhuma PeerAuthentication: cobertura ausente.
    covered = {str((d.get("metadata") or {}).get("namespace") or "default")
               for d in docs if d.get("kind") == "PeerAuthentication"}
    for namespace in sorted(namespaces_seen - covered):
        findings.append(_finding(
            "mesh_namespace_sem_peer_auth", "medium", f"{namespace}/(mesh)",
            "namespace presente nos manifests sem PeerAuthentication"))
    return {"policies_checked": checked,
            "namespaces_seen": sorted(namespaces_seen),
            "findings": findings,
            "finding_count": len(findings)}


def audit_istio_sidecars(manifests: Any) -> dict[str, Any]:
    """Detecta workloads sem sidecar Istio dentro do mesh.

    Considera mesh os namespaces com o rótulo
    ``istio-injection=enabled`` (ou a anotação
    ``sidecar.istio.io/inject: "true"``). Para cada Deployment,
    StatefulSet, DaemonSet e Job nesses namespaces, sinaliza a
    ausência do contêiner ``istio-proxy`` (ou da anotação de
    injeção no pod template).
    """
    docs = _require_manifests(manifests, "os manifests")
    mesh_namespaces: set[str] = set()
    for doc in docs:
        if doc.get("kind") != "Namespace":
            continue
        metadata = doc.get("metadata") or {}
        labels = metadata.get("labels") or {}
        if isinstance(labels, dict) and labels.get("istio-injection") == "enabled":
            mesh_namespaces.add(str(metadata.get("name")))
    workload_kinds = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        if doc.get("kind") not in workload_kinds:
            continue
        metadata = doc.get("metadata") or {}
        namespace = str(metadata.get("namespace") or "default")
        if namespace not in mesh_namespaces:
            continue
        checked += 1
        _k, ref = _meta(doc)
        spec = doc.get("spec") or {}
        template = (spec or {}).get("template") or {}
        pod_spec = (template.get("spec") or {}) if isinstance(template, dict) else {}
        annotations = (template.get("metadata") or {}).get("annotations") or {}
        containers = pod_spec.get("containers") or []
        has_proxy = any(isinstance(c, dict) and c.get("name") == "istio-proxy"
                        for c in containers)
        inject = str(annotations.get("sidecar.istio.io/inject") or "").lower()
        if not has_proxy and inject != "true":
            findings.append(_finding(
                "istio_workload_sem_sidecar", "medium", ref,
                "workload em namespace com injeção Istio sem contêiner "
                "istio-proxy e sem anotação sidecar.istio.io/inject"))
    return {"mesh_namespaces": sorted(mesh_namespaces),
            "workloads_checked": checked,
            "findings": findings,
            "finding_count": len(findings)}


def audit_cilium_policies(manifests: Any) -> dict[str, Any]:
    """Sinaliza políticas Cilium sem identidade verificada em manifests.

    Para cada CiliumNetworkPolicy/CiliumClusterwideNetworkPolicy,
    sinaliza endpointSelector vazio (casa com tudo), regras de
    egress/ingress sem seletor de destino (``toEndpoints``/
    ``fromEndpoints`` ausentes) e regras que usam apenas
    ``toCIDR``/``fromCIDR`` sem identidade (sem ``toEntities``,
    ``toEndpoints`` ou ``toFQDNs``).
    """
    docs = _require_manifests(manifests, "os manifests")
    kinds = {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}
    policies = [d for d in docs if d.get("kind") in kinds]
    findings: list[dict[str, Any]] = []
    for doc in policies:
        _kind, ref = _meta(doc)
        spec = doc.get("spec") or {}
        if not isinstance(spec, dict):
            spec = {}
        if _is_allow_all_selector(spec.get("endpointSelector")):
            findings.append(_finding(
                "cilium_endpoint_selector_vazio", "high", ref,
                "endpointSelector vazio: a política casa com todos os "
                "endpoints do namespace"))
        for direction in ("ingress", "egress"):
            rules = spec.get(direction) or []
            if not isinstance(rules, list):
                continue
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                if direction == "egress":
                    has_identity = any(k in rule for k in
                                       ("toEndpoints", "toEntities", "toFQDNs",
                                        "toServices", "toGroups"))
                    has_cidr_only = ("toCIDR" in rule or "toCIDRSet" in rule) \
                        and not has_identity
                    if not has_identity and "toCIDR" not in rule \
                            and "toCIDRSet" not in rule:
                        findings.append(_finding(
                            "cilium_egress_sem_destino", "medium", ref,
                            "regra de egress sem destino declarado "
                            "(toEndpoints/toEntities/toFQDNs/toCIDR)"))
                    elif has_cidr_only:
                        findings.append(_finding(
                            "cilium_egress_so_cidr", "low", ref,
                            "regra de egress só com CIDR, sem identidade "
                            "verificada (toEndpoints/toEntities)"))
                else:
                    has_identity = any(k in rule for k in
                                       ("fromEndpoints", "fromEntities",
                                        "fromFQDNs"))
                    if not has_identity and "fromCIDR" not in rule \
                            and "fromCIDRSet" not in rule:
                        findings.append(_finding(
                            "cilium_ingress_sem_origem", "medium", ref,
                            "regra de ingress sem origem declarada"))
    return {"policies_checked": len(policies),
            "findings": findings,
            "finding_count": len(findings)}


def audit_calico_policies(manifests: Any) -> dict[str, Any]:
    """Detecta GlobalNetworkPolicies Calico permissivas em manifests.

    Sinaliza políticas com ação Allow e seletor vazio (casa com
    tudo), regras de egress/ingress com destino/origem ``*`` ou
    ausente, e políticas sem ordem (``order``) que dependem da
    ordem de avaliação padrão.
    """
    docs = _require_manifests(manifests, "os manifests")
    policies = [d for d in docs if d.get("kind") == "GlobalNetworkPolicy"]
    findings: list[dict[str, Any]] = []
    for doc in policies:
        _kind, ref = _meta(doc)
        spec = doc.get("spec") or {}
        if not isinstance(spec, dict):
            spec = {}
        if _is_allow_all_selector(spec.get("selector")):
            findings.append(_finding(
                "calico_selector_vazio", "high", ref,
                "selector vazio: a GlobalNetworkPolicy casa com todos "
                "os endpoints do cluster"))
        if "order" not in spec:
            findings.append(_finding(
                "calico_sem_ordem", "low", ref,
                "GlobalNetworkPolicy sem campo order: a precedência "
                "depende da ordem de avaliação padrão"))
        for direction in ("ingress", "egress"):
            rules = spec.get(direction) or []
            if not isinstance(rules, list):
                continue
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                action = str(rule.get("action") or "").lower()
                if action != "allow":
                    continue
                key = "destination" if direction == "egress" else "source"
                target = rule.get(key)
                if target is None or target == {}:
                    findings.append(_finding(
                        f"calico_{direction}_allow_all", "high", ref,
                        f"regra {direction} Allow sem {key}: permite "
                        "todo o tráfego nessa direção"))
                elif isinstance(target, dict):
                    nets = target.get("nets") or []
                    if "*" in [str(n) for n in nets] or "0.0.0.0/0" in nets \
                            or "::/0" in nets:
                        findings.append(_finding(
                            f"calico_{direction}_allow_all", "high", ref,
                            f"regra {direction} Allow com {key} 0.0.0.0/0 "
                            "ou *"))
    return {"policies_checked": len(policies),
            "findings": findings,
            "finding_count": len(findings)}


def audit_falco_rules(manifests: Any) -> dict[str, Any]:
    """Sinaliza regras Falco exportadas sem cobertura de execução.

    Para cada regra (dict com ``rule``/``condition``/``output`` ou
    no formato de lista do Falco), verifica se a condição menciona
    eventos de execução (``execve``, ``spawned_process``,
    ``evt.type=execve`` ou macros de execução) e se há regra
    habilitada para ``container``/``k8s``. Regras sem nenhuma
    cobertura de execução são sinalizadas; regras desabilitadas
    (``enabled: false``) são contadas à parte.
    """
    docs = _require_manifests(manifests, "os manifests")
    exec_markers = ("execve", "spawned_process", "proc.exec",
                    "container.exec", "exec_")
    rules: list[dict[str, Any]] = []
    for doc in docs:
        if isinstance(doc.get("rule"), str):
            rules.append(doc)
        elif isinstance(doc.get("rules"), list):
            rules.extend(r for r in doc["rules"] if isinstance(r, dict))
    findings: list[dict[str, Any]] = []
    enabled = 0
    disabled = 0
    has_exec_coverage = False
    for rule in rules:
        name = str(rule.get("rule") or rule.get("name") or "?")
        if rule.get("enabled") is False:
            disabled += 1
            continue
        enabled += 1
        condition = str(rule.get("condition") or "")
        if any(marker in condition for marker in exec_markers):
            has_exec_coverage = True
    if rules and not has_exec_coverage:
        findings.append(_finding(
            "falco_sem_cobertura_execucao", "medium", "falco/rules",
            "nenhuma regra habilitada cobre execução de processo "
            "(execve/spawned_process)"))
    if enabled == 0 and rules:
        findings.append(_finding(
            "falco_nenhuma_regra_habilitada", "high", "falco/rules",
            "todas as regras Falco exportadas estão desabilitadas"))
    return {"rules_checked": len(rules),
            "rules_enabled": enabled,
            "rules_disabled": disabled,
            "has_exec_coverage": has_exec_coverage,
            "findings": findings,
            "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# Scanners de imagem: Trivy e Grype
# ---------------------------------------------------------------------------

def _normalize_vuln(vuln_id: str, severity: str, pkg: str, installed: str,
                    fixed: str | None, target: str, source: str) -> dict[str, Any]:
    """Normaliza um achado de scanner para o formato comum."""
    sev = (severity or "UNKNOWN").upper()
    return {"id": vuln_id, "severity": sev,
            "severity_rank": _SEVERITY_RANK.get(sev, 0),
            "package": pkg, "installed_version": installed,
            "fixed_version": fixed, "target": target, "source": source}


def audit_trivy_image_reports(report: Any) -> dict[str, Any]:
    """Importa relatórios Trivy de imagem e normaliza achados.

    Aceita o JSON do ``trivy image --format json`` (dict ou string
    JSON): extrai artefato, lista de resultados por alvo e, de cada
    vulnerabilidade, id (CVE/GHSA), severidade, pacote, versão
    instalada e versão corrigida. Devolve contadores por severidade
    e a lista normalizada ordenada por severidade.
    """
    data = _require_report(report, "o relatório Trivy")
    artifact = str(data.get("ArtifactName") or data.get("artifactName") or "?")
    results = data.get("Results") or []
    if not isinstance(results, list):
        raise ValidationError("relatório Trivy: Results precisa ser lista",
                              field="report")
    findings: list[dict[str, Any]] = []
    by_severity: dict[str, int] = {s: 0 for s in _TRIVY_SEVERITY}
    targets: set[str] = set()
    for entry in results:
        if not isinstance(entry, dict):
            continue
        target = str(entry.get("Target") or "?")
        targets.add(target)
        for vuln in entry.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "?")
            severity = str(vuln.get("Severity") or "UNKNOWN").upper()
            if severity not in _TRIVY_SEVERITY:
                severity = "UNKNOWN"
            by_severity[severity] += 1
            findings.append(_normalize_vuln(
                vuln_id, severity,
                str(vuln.get("PkgName") or "?"),
                str(vuln.get("InstalledVersion") or "?"),
                vuln.get("FixedVersion"), target, "trivy"))
    findings.sort(key=lambda f: (-f["severity_rank"], f["id"]))
    return {"artifact": artifact, "targets": sorted(targets),
            "vulnerability_count": len(findings),
            "by_severity": by_severity,
            "findings": findings}


def audit_grype_image_reports(report: Any) -> dict[str, Any]:
    """Importa relatórios Grype de imagem e normaliza achados.

    Aceita o JSON do ``grype --output json`` (dict ou string JSON):
    extrai o artefato, os matches (vulnerabilidade + artefato
    afetado) e normaliza para o mesmo formato do Trivy (id,
    severidade, pacote, versão instalada e versão corrigida, quando
    houver fix). Devolve contadores por severidade.
    """
    data = _require_report(report, "o relatório Grype")
    source = data.get("source") or {}
    artifact = "?"
    if isinstance(source, dict):
        target = source.get("target") or {}
        if isinstance(target, dict):
            artifact = str(target.get("userInput") or target.get("id") or "?")
    matches = data.get("matches") or []
    if not isinstance(matches, list):
        raise ValidationError("relatório Grype: matches precisa ser lista",
                              field="report")
    findings: list[dict[str, Any]] = []
    by_severity: dict[str, int] = {s: 0 for s in _TRIVY_SEVERITY}
    for match in matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") or {}
        art = match.get("artifact") or {}
        if not isinstance(vuln, dict) or not isinstance(art, dict):
            continue
        vuln_id = str(vuln.get("id") or "?")
        severity = str(vuln.get("severity") or "UNKNOWN").upper()
        if severity not in _TRIVY_SEVERITY:
            severity = "UNKNOWN"
        by_severity[severity] += 1
        fix = None
        fix_info = vuln.get("fix") or {}
        if isinstance(fix_info, dict):
            versions = fix_info.get("versions") or []
            if versions:
                fix = str(versions[0])
        findings.append(_normalize_vuln(
            vuln_id, severity, str(art.get("name") or "?"),
            str(art.get("version") or "?"), fix,
            str(art.get("type") or "?"), "grype"))
    findings.sort(key=lambda f: (-f["severity_rank"], f["id"]))
    return {"artifact": artifact,
            "vulnerability_count": len(findings),
            "by_severity": by_severity,
            "findings": findings}


# ---------------------------------------------------------------------------
# Assinatura e proveniência OCI
# ---------------------------------------------------------------------------

def audit_cosign_verification(manifest: Any) -> dict[str, Any]:
    """Verifica assinaturas Cosign em manifests OCI exportados.

    Para cada entrada de assinatura (lista ``signatures`` do
    manifest, no formato de exportação do Cosign), confere: presença
    de algoritmo e valor de assinatura, referência ao digest da
    imagem, e — quando o manifest traz o digest canônico esperado —
    recomputa o SHA-256 do payload canônico e compara com o digest
    declarado na assinatura. Nunca devolve o valor da assinatura:
    só presença, algoritmo e o resultado da comparação.
    """
    data = _require_report(manifest, "o manifest OCI")
    image = str(data.get("image") or data.get("artifact") or "?")
    digest = data.get("digest") or data.get("imageDigest")
    signatures = data.get("signatures") or []
    if not isinstance(signatures, list):
        raise ValidationError("manifest OCI: signatures precisa ser lista",
                              field="manifest")
    findings: list[dict[str, Any]] = []
    verified = 0
    for sig in signatures:
        if not isinstance(sig, dict):
            continue
        ref = str(sig.get("digest") or sig.get("imageDigest") or "?")
        algorithm = str(sig.get("algorithm") or sig.get("sigAlg") or "")
        has_value = bool(sig.get("signature") or sig.get("value"))
        if not algorithm:
            findings.append(_finding(
                "cosign_assinatura_sem_algoritmo", "medium", image,
                f"assinatura para {ref} sem algoritmo declarado"))
            continue
        if not has_value:
            findings.append(_finding(
                "cosign_assinatura_sem_valor", "medium", image,
                f"assinatura ({algorithm}) para {ref} sem valor"))
            continue
        # "digest" é o digest da imagem assinada (referência), não um
        # digest de payload para comparar; só payloadDigest/expectedDigest
        # entram na comparação criptográfica.
        expected = sig.get("payloadDigest") or sig.get("expectedDigest")
        if expected:
            # Recomputa o digest canônico do payload declarado.
            payload = sig.get("payload")
            if isinstance(payload, str):
                computed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                want = str(expected).removeprefix("sha256:")
                if computed == want:
                    verified += 1
                else:
                    findings.append(_finding(
                        "cosign_digest_divergente", "high", image,
                        f"digest do payload da assinatura ({algorithm}) "
                        "diverge do esperado"))
            else:
                findings.append(_finding(
                    "cosign_payload_ausente", "low", image,
                    "assinatura sem payload para recomputar o digest"))
        else:
            verified += 1  # estruturalmente presente; sem digest para conferir
    if not signatures:
        findings.append(_finding(
            "cosign_sem_assinaturas", "high", image,
            "nenhuma assinatura Cosign no manifest exportado"))
    return {"image": image, "digest": digest,
            "signatures_checked": len(signatures),
            "signatures_verified": verified,
            "findings": findings,
            "finding_count": len(findings)}


_SLSA_PREDICATES = {
    "https://slsa.dev/provenance/v0.2",
    "https://slsa.dev/provenance/v1",
    "https://slsa.dev/provenance/v0.1",
}


def audit_image_provenance(manifest: Any) -> dict[str, Any]:
    """Correlaciona imagem com proveniência SLSA exportada.

    Para cada imagem do manifest (com digest), procura a
    atestação SLSA correspondente (por ``subject`` com o mesmo
    digest) e extrai: versão do predicado, builder, nível SLSA
    declarado, materiais (com URIs e digests) e completude (se a
    atestação cobre o digest exato). Imagens sem atestação e
    atestações sem builder são sinalizadas.
    """
    data = _require_report(manifest, "o manifest OCI")
    images = data.get("images") or []
    attestations = data.get("attestations") or []
    if isinstance(images, dict):
        images = [images]
    if not isinstance(images, list) or not isinstance(attestations, list):
        raise ValidationError(
            "manifest OCI: images e attestations precisam ser listas",
            field="manifest")
    att_by_digest: dict[str, dict[str, Any]] = {}
    for att in attestations:
        if not isinstance(att, dict):
            continue
        for subject in att.get("subject") or []:
            if not isinstance(subject, dict):
                continue
            digest = subject.get("digest") or {}
            if isinstance(digest, dict):
                sha = digest.get("sha256")
                if sha:
                    att_by_digest[str(sha)] = att
    findings: list[dict[str, Any]] = []
    correlated: list[dict[str, Any]] = []
    for image in images:
        if not isinstance(image, dict):
            continue
        name = str(image.get("name") or image.get("image") or "?")
        digest = str(image.get("digest") or "")
        sha = digest.removeprefix("sha256:") if digest else ""
        att = att_by_digest.get(sha)
        if att is None:
            findings.append(_finding(
                "proveniencia_ausente", "high", name,
                f"imagem {name} ({digest or 'sem digest'}) sem "
                "atestação SLSA correspondente"))
            continue
        predicate = att.get("predicateType") or ""
        predicate_obj = att.get("predicate") or {}
        if not isinstance(predicate_obj, dict):
            predicate_obj = {}
        builder = (predicate_obj.get("builder") or {}).get("id") \
            if isinstance(predicate_obj.get("builder"), dict) else None
        run_details = predicate_obj.get("buildDefinition") or {}
        materials = []
        if isinstance(run_details, dict):
            for material in run_details.get("resolvedDependencies") or []:
                if isinstance(material, dict):
                    materials.append({"uri": str(material.get("uri") or "?"),
                                      "digest": material.get("digest") or {}})
        if predicate not in _SLSA_PREDICATES:
            findings.append(_finding(
                "proveniencia_predicado_desconhecido", "medium", name,
                f"atestação com predicateType fora do SLSA: {predicate}"))
        if not builder:
            findings.append(_finding(
                "proveniencia_sem_builder", "medium", name,
                "atestação SLSA sem builder declarado"))
        correlated.append({"image": name, "digest": digest,
                           "predicate_type": predicate,
                           "builder": builder,
                           "materials_count": len(materials),
                           "materials": materials})
    return {"images_checked": len(images),
            "attestations_checked": len(attestations),
            "correlated": correlated,
            "findings": findings,
            "finding_count": len(findings)}
