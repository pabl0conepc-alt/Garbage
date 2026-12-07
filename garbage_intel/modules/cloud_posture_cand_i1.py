"""Auditoria de postura em nuvem a partir de exports (lote I01, grupo I).

Auditorias offline de inventários já exportados pelo operador (AWS,
Azure, GCP e OCI): EBS, RDS, Lambda, API Gateway, WAF, Organizations,
CloudTrail, GuardDuty, VPC endpoints, Route 53, ACM, Secrets Manager,
SSM, ECR, ECS, Backup, SNS/SQS, DynamoDB, EFS, ElastiCache, Redshift,
EMR, Kinesis, MSK, OpenSearch, SageMaker, CodeBuild, EventBridge,
Cognito, AppSync, Transfer, Direct Connect, Transit Gateway, Shield,
WorkSpaces, FSx, Glue e Step Functions (AWS); Key Vault, Storage, SQL,
AKS, Functions, Cosmos DB, Defender, Monitor, App Service e VNet
peering (Azure); Cloud Run, GKE, BigQuery, Pub/Sub, Cloud Functions,
Artifact Registry, VPC SC, KMS, Compute e Cloud SQL (GCP); Object
Storage, Compute, VCN, IAM e Audit (OCI).

Nada aqui importa SDK de nuvem, lê credencial, abre socket ou chama API:
toda entrada é um export já em disco (dict/lista ou JSON) fornecido pelo
operador. As saídas são achados para revisão humana, nunca decisões
automáticas sobre uma conta. Nenhum segredo é devolvido nas saídas: no
máximo o nome da variável/campo e o padrão detectado.

Limitação LGPD: os exports podem conter identificadores de pessoas
(por exemplo, tags de dono ou contatos de abuse); esses valores não são
reproduzidos nos achados — só contagens e presença/ausência.
"""

from __future__ import annotations

import ipaddress
import json
import re
import statistics
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "audit_ebs_encryption",
    "audit_rds_public_access",
    "audit_rds_encryption",
    "audit_lambda_env_secrets",
    "audit_lambda_public_urls",
    "audit_api_gateway_auth",
    "audit_waf_rule_coverage",
    "audit_organizations_scp",
    "audit_cloudtrail_gaps",
    "audit_guardduty_export_findings",
    "audit_vpc_endpoints",
    "audit_route53_public_zones",
    "audit_acm_cert_expiry",
    "audit_secrets_manager_rotation",
    "audit_ssm_patch_compliance",
    "audit_ecr_image_scan",
    "audit_ecs_task_privilege",
    "audit_backup_vault_coverage",
    "audit_sns_sqs_encryption",
    "audit_dynamodb_pitr",
    "audit_efs_encryption",
    "audit_elasticache_auth",
    "audit_redshift_public",
    "audit_emr_public",
    "audit_kinesis_encryption",
    "audit_msk_public",
    "audit_opensearch_access",
    "audit_sagemaker_notebooks",
    "audit_codebuild_privilege",
    "audit_eventbridge_rules",
    "audit_cognito_user_pools",
    "audit_appsync_api_keys",
    "audit_transfer_servers",
    "audit_direct_connect_routes",
    "audit_transit_gateway_routes",
    "audit_shield_protection",
    "audit_workspaces_encryption",
    "audit_fsx_encryption",
    "audit_glue_connections",
    "audit_step_functions_logging",
    "audit_azure_key_vault_access",
    "audit_azure_storage_public",
    "audit_azure_sql_firewall",
    "audit_azure_aks_rbac",
    "audit_azure_functions_auth",
    "audit_azure_cosmos_keys",
    "audit_azure_defender_coverage",
    "audit_azure_monitor_alerts",
    "audit_azure_app_service_tls",
    "audit_azure_vnet_peering",
    "audit_gcp_cloud_run_public",
    "audit_gcp_gke_shielded",
    "audit_gcp_bigquery_public",
    "audit_gcp_pubsub_encryption",
    "audit_gcp_cloud_functions_ingress",
    "audit_gcp_artifact_registry_scan",
    "audit_gcp_vpc_sc_perimeters",
    "audit_gcp_kms_rotation",
    "audit_gcp_compute_external_ip",
    "audit_gcp_sql_public_ip",
    "audit_oci_object_storage_public",
    "audit_oci_compute_public_ip",
    "audit_oci_vcn_security_lists",
    "audit_oci_iam_password_policy",
    "audit_oci_audit_retention",
]

_MAX_ITEMS = 20_000
_MAX_JSON_BYTES = 8 * 1024 * 1024

# Padrões de nome de variável/campo que indicam segredo. Só o nome do
# campo e o rótulo do padrão voltam nas saídas; o valor nunca é copiado.
_SECRET_NAME_RE = re.compile(
    r"(passw|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key"
    r"|access[_-]?key|credential|auth[_-]?token|session[_-]?key"
    r"|client[_-]?secret|encryption[_-]?key)",
    re.IGNORECASE,
)
# Padrões de valor que indicam segredo (o valor nunca é devolvido).
_SECRET_VALUE_RES = (
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("aws_secret_access_key", re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("generic_api_key", re.compile(r"(?i)(?:api[_-]?key|secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
)


def _load(data: Any, *, field: str = "export") -> Any:
    """Normaliza um export: dict/lista ou JSON (str/bytes) -> objeto Python."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) > _MAX_JSON_BYTES:
            raise ValidationError("export JSON excede o limite de 8 MiB", field=field)
        try:
            data = json.loads(bytes(data).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("export JSON inválido", field=field) from exc
    elif isinstance(data, str):
        if len(data.encode("utf-8")) > _MAX_JSON_BYTES:
            raise ValidationError("export JSON excede o limite de 8 MiB", field=field)
        try:
            data = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ValidationError("export JSON inválido", field=field) from exc
    if isinstance(data, (dict, list)):
        return data
    raise ValidationError("export deve ser dict, lista ou JSON", field=field)


def _records(data: Any, *keys: str, field: str = "export") -> list[dict[str, Any]]:
    """Extrai a lista de registros de um export.

    Aceita uma lista direta, um dict com uma das ``keys`` apontando para
    uma lista, um dict com um único valor lista, ou um dict que já é um
    único registro. Itens que não são dicts são descartados.
    """
    obj = _load(data, field=field)
    if isinstance(obj, list):
        items: list[Any] = obj
    elif isinstance(obj, dict):
        items = []
        for key in keys:
            value = obj.get(key)
            if isinstance(value, list):
                items = value
                break
        else:
            lists = [v for k, v in obj.items() if isinstance(v, list) and str(k).lower() not in {"tags", "tag"}]
            if len(lists) == 1:
                items = lists[0]
            else:
                items = [obj]
    else:  # pragma: no cover - _load já garante dict/list
        items = []
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"export excede o limite de {_MAX_ITEMS} itens", field=field)
    return [item for item in items if isinstance(item, dict)]


def _field(rec: dict[str, Any], *names: str, default: Any = None) -> Any:
    """Devolve o primeiro campo presente entre ``names`` (insensível a caso)."""
    for name in names:
        if name in rec and rec[name] is not None:
            return rec[name]
    lowered = {str(key).lower(): value for key, value in rec.items()}
    for name in names:
        if name.lower() in lowered and lowered[name.lower()] is not None:
            return lowered[name.lower()]
    return default


def _resource_id(rec: dict[str, Any], *names: str) -> str:
    """Identificador do recurso para o achado (ou ``"?"`` se ausente)."""
    value = _field(rec, *names)
    return str(value) if value is not None else "?"


def _finding(resource: str, severity: str, issue: str, detail: str | None = None) -> dict[str, Any]:
    """Monta um achado no formato comum do módulo."""
    out: dict[str, Any] = {"resource": resource, "severity": severity, "issue": issue}
    if detail is not None:
        out["detail"] = detail
    return out


def _report(checked: int, findings: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    """Monta o relatório comum: contagem, achados e resumo por severidade."""
    by_severity: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    out: dict[str, Any] = {
        "checked": checked,
        "findings": findings,
        "summary": {
            "checked": checked,
            "findings": len(findings),
            "by_severity": by_severity,
        },
    }
    out.update(extra)
    return out


def _parse_dt(value: Any) -> datetime | None:
    """Converte ISO 8601 / epoch / datetime em datetime UTC, ou ``None``."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _is_truthy(value: Any) -> bool:
    """Verdadeiro para True/\"true\"/\"enabled\"/\"on\"/1 (insensível a caso)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "enabled", "enable", "on", "yes", "1"}
    return False


def _secret_patterns_in_mapping(mapping: Any) -> list[dict[str, str]]:
    """Detecta padrões de segredo num dict nome -> valor.

    Devolve ``[{"field": nome, "pattern": rótulo}]`` sem copiar valores.
    """
    hits: list[dict[str, str]] = []
    if not isinstance(mapping, dict):
        return hits
    for name, value in mapping.items():
        label = None
        if isinstance(name, str) and _SECRET_NAME_RE.search(name):
            label = "secret_name"
        elif isinstance(value, str):
            for pattern_label, pattern in _SECRET_VALUE_RES:
                if pattern.search(value):
                    label = pattern_label
                    break
        if label is not None:
            hits.append({"field": str(name), "pattern": label})
    return hits


def _is_public_ip(value: Any) -> bool:
    """Verdadeiro se ``value`` for um IP público (não privado/reservado)."""
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return addr.is_global


# ---------------------------------------------------------------------------
# AWS
# ---------------------------------------------------------------------------


def audit_ebs_encryption(export: Any) -> dict[str, Any]:
    """Detecta volumes EBS sem criptografia em export de inventário EC2.

    Entrada: lista de volumes (``DescribeVolumes``) ou dict com a chave
    ``Volumes``. Achado para cada volume com ``Encrypted`` falso/ausente.
    """
    volumes = _records(export, "Volumes")
    findings = [
        _finding(
            _resource_id(vol, "VolumeId"),
            "alta",
            "volume EBS sem criptografia",
            f"estado={_field(vol, 'State', default='?')}",
        )
        for vol in volumes
        if not _is_truthy(_field(vol, "Encrypted"))
    ]
    return _report(len(volumes), findings)


def audit_rds_public_access(export: Any) -> dict[str, Any]:
    """Sinaliza instâncias RDS publicamente acessíveis em export de inventário.

    Entrada: lista de instâncias (``DescribeDBInstances``) ou dict com a
    chave ``DBInstances``. Achado para ``PubliclyAccessible`` verdadeiro.
    """
    instances = _records(export, "DBInstances")
    findings = [
        _finding(
            _resource_id(inst, "DBInstanceIdentifier", "DBInstanceArn"),
            "alta",
            "instância RDS publicamente acessível",
            f"engine={_field(inst, 'Engine', default='?')}",
        )
        for inst in instances
        if _is_truthy(_field(inst, "PubliclyAccessible"))
    ]
    return _report(len(instances), findings)


def audit_rds_encryption(export: Any) -> dict[str, Any]:
    """Detecta RDS sem criptografia em repouso em export de inventário.

    Entrada: como :func:`audit_rds_public_access`. Achado para cada
    instância com ``StorageEncrypted`` falso/ausente.
    """
    instances = _records(export, "DBInstances")
    findings = [
        _finding(
            _resource_id(inst, "DBInstanceIdentifier", "DBInstanceArn"),
            "alta",
            "instância RDS sem criptografia em repouso",
            f"engine={_field(inst, 'Engine', default='?')}",
        )
        for inst in instances
        if not _is_truthy(_field(inst, "StorageEncrypted"))
    ]
    return _report(len(instances), findings)


def audit_lambda_env_secrets(export: Any) -> dict[str, Any]:
    """Varre variáveis de ambiente Lambda por padrão de segredo em export.

    Entrada: lista de funções (``ListFunctions``/``GetFunctionConfiguration``)
    ou dict com a chave ``Functions``. Cada variável cujo nome ou valor
    casa com um padrão de segredo gera um achado com o nome da variável
    e o rótulo do padrão — o valor nunca é devolvido.
    """
    functions = _records(export, "Functions")
    findings: list[dict[str, Any]] = []
    for func in functions:
        env = _field(func, "Environment", default={}) or {}
        variables = env.get("Variables") if isinstance(env, dict) else None
        for hit in _secret_patterns_in_mapping(variables):
            findings.append(
                _finding(
                    _resource_id(func, "FunctionName", "FunctionArn"),
                    "alta",
                    "variável de ambiente Lambda com padrão de segredo",
                    f"variable={hit['field']} pattern={hit['pattern']}",
                )
            )
    return _report(len(functions), findings)


def audit_lambda_public_urls(export: Any) -> dict[str, Any]:
    """Sinaliza Function URLs Lambda sem autenticação em export.

    Entrada: como :func:`audit_lambda_env_secrets`. Achado para cada
    função com ``FunctionUrlConfig.AuthType`` igual a ``NONE``.
    """
    functions = _records(export, "Functions")
    findings = []
    for func in functions:
        config = _field(func, "FunctionUrlConfig", default={}) or {}
        auth = _field(config, "AuthType", default="") if isinstance(config, dict) else ""
        if isinstance(auth, str) and auth.strip().upper() == "NONE":
            findings.append(
                _finding(
                    _resource_id(func, "FunctionName", "FunctionArn"),
                    "alta",
                    "Function URL Lambda sem autenticação",
                    f"url={_field(config, 'FunctionUrl', default='?')}",
                )
            )
    return _report(len(functions), findings)


def audit_api_gateway_auth(export: Any) -> dict[str, Any]:
    """Detecta APIs do API Gateway sem autenticação em export.

    Entrada: lista de recursos/métodos (``GetRestApis``/``GetResources``)
    ou dict com a chave ``Resources``. Cada método (exceto ``OPTIONS``)
    com ``authorizationType`` ``NONE`` gera um achado.
    """
    resources = _records(export, "Resources", "Items")
    findings: list[dict[str, Any]] = []
    for resource in resources:
        api = _resource_id(resource, "RestApiId", "ApiId", "Name", "Id")
        methods = _field(resource, "ResourceMethods", "Methods", default={}) or {}
        if isinstance(methods, list):
            pairs = [(str(m.get("HttpMethod", "?")), m) for m in methods if isinstance(m, dict)]
        elif isinstance(methods, dict):
            pairs = [(method, cfg) for method, cfg in methods.items()]
        else:
            pairs = []
        for method, cfg in pairs:
            if not isinstance(cfg, dict):
                continue
            if str(method).upper() == "OPTIONS":
                continue
            auth = _field(cfg, "AuthorizationType", "authorizationType", default="")
            if isinstance(auth, str) and auth.strip().upper() == "NONE":
                findings.append(
                    _finding(
                        f"{api}:{_field(resource, 'Path', 'PathPart', default='?')}:{method}",
                        "alta",
                        "método de API Gateway sem autenticação",
                        f"method={method}",
                    )
                )
    return _report(len(resources), findings)


def audit_waf_rule_coverage(export: Any) -> dict[str, Any]:
    """Sinaliza WebACLs WAF sem regras gerenciadas associadas em export.

    Entrada: lista de WebACLs (``WAFv2 ListWebACLs``) ou dict com a chave
    ``WebACLs``. Achado para WebACL sem regras ou sem nenhuma regra de
    grupo gerenciado (``ManagedRuleGroupStatement``).
    """
    acls = _records(export, "WebACLs")
    findings = []
    for acl in acls:
        rules = _field(acl, "Rules", default=[]) or []
        managed = any(
            isinstance(rule, dict)
            and isinstance(rule.get("Statement"), dict)
            and "ManagedRuleGroupStatement" in rule["Statement"]
            for rule in rules
        )
        if not rules:
            findings.append(
                _finding(_resource_id(acl, "Name", "ARN", "Id"), "média", "WebACL WAF sem nenhuma regra")
            )
        elif not managed:
            findings.append(
                _finding(
                    _resource_id(acl, "Name", "ARN", "Id"),
                    "média",
                    "WebACL WAF sem regra gerenciada",
                    f"rules={len(rules)}",
                )
            )
    return _report(len(acls), findings)


def audit_organizations_scp(export: Any) -> dict[str, Any]:
    """Sinaliza SCPs que permitem ações administrativas amplas em export.

    Entrada: lista de políticas (``Organizations ListPolicies``) ou dict
    com a chave ``Policies``; cada política traz ``Content`` (JSON str ou
    dict). Achado para ``Allow`` com ação ``*``/``*:*`` ou ação
    ``serviço:*`` combinada com recurso ``*``.
    """
    policies = _records(export, "Policies")
    findings = []
    for policy in policies:
        content = _field(policy, "Content", default=None)
        if isinstance(content, str):
            try:
                content = json.loads(content)
            except json.JSONDecodeError:
                continue
        if not isinstance(content, dict):
            continue
        statements = content.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).upper() != "ALLOW":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            broad = any(
                str(action).strip() in {"*", "*:*"}
                or (str(action).strip().endswith(":*") and "*" in resources)
                for action in actions
            )
            if broad:
                findings.append(
                    _finding(
                        _resource_id(policy, "Name", "Id", "Arn"),
                        "alta",
                        "SCP permite ações administrativas amplas",
                        f"actions={','.join(str(a) for a in actions[:5])}",
                    )
                )
                break
    return _report(len(policies), findings)


def audit_cloudtrail_gaps(export: Any) -> dict[str, Any]:
    """Detecta regiões sem trilha CloudTrail ativa em export.

    Entrada: lista de trilhas (``DescribeTrails``) ou dict com a chave
    ``Trails``. Uma região é coberta quando há trilha com ``IsLogging``
    verdadeiro que seja multi-região ou cuja ``HomeRegion`` seja a
    região. Regiões presentes no export sem cobertura geram achados;
    sem nenhuma trilha, um achado único para a conta.
    """
    trails = _records(export, "Trails")
    if not trails:
        return _report(0, [_finding("conta", "alta", "nenhuma trilha CloudTrail no export")])
    regions = {str(_field(t, "HomeRegion")) for t in trails if _field(t, "HomeRegion")}
    multi = any(
        _is_truthy(_field(t, "IsLogging")) and _is_truthy(_field(t, "IsMultiRegionTrail"))
        for t in trails
    )
    logging_regions = {
        str(_field(t, "HomeRegion"))
        for t in trails
        if _is_truthy(_field(t, "IsLogging")) and _field(t, "HomeRegion")
    }
    covered = set(regions) if multi else logging_regions
    findings = [
        _finding(region, "alta", "região sem trilha CloudTrail ativa")
        for region in sorted(regions - covered)
    ]
    return _report(len(trails), findings)


def audit_guardduty_export_findings(export: Any) -> dict[str, Any]:
    """Resume achados GuardDuty exportados por severidade e recurso.

    Entrada: lista de achados (``ListFindings``) ou dict com a chave
    ``Findings``. Severidade numérica 1-10 vira ``baixa`` (<4), ``média``
    (4-6.9), ``alta`` (7-8.9) ou ``crítica`` (>=9). A saída traz os
    achados normalizados e o resumo por severidade e tipo de recurso.
    """
    items = _records(export, "Findings")
    findings: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for item in items:
        severity = _field(item, "Severity", default=0)
        try:
            score = float(severity)
        except (TypeError, ValueError):
            score = 0.0
        label = "baixa" if score < 4 else "média" if score < 7 else "alta" if score < 9 else "crítica"
        resource = _field(item, "Resource", default={}) or {}
        rtype = _field(resource, "ResourceType", default="?") if isinstance(resource, dict) else "?"
        rid = (
            _field(resource, "InstanceDetails", default={}) or {}
        )
        rid_value = rid.get("InstanceId") if isinstance(rid, dict) else None
        by_type[str(rtype)] = by_type.get(str(rtype), 0) + 1
        findings.append(
            _finding(
                _resource_id(item, "Id", "Arn"),
                label,
                _field(item, "Title", "Type", default="achado GuardDuty") or "achado GuardDuty",
                f"score={score} resource_type={rtype} resource_id={rid_value or '?'}",
            )
        )
    findings.sort(key=lambda f: f["severity"], reverse=True)
    return _report(len(items), findings, by_resource_type=by_type)


def audit_vpc_endpoints(export: Any, required_services: Any = None) -> dict[str, Any]:
    """Sinaliza serviços sensíveis sem VPC endpoint privado em export.

    Entrada: lista de endpoints (``DescribeVpcEndpoints``) ou dict com a
    chave ``VpcEndpoints``. ``required_services`` (padrão: s3, kms,
    secretsmanager, ssm, ec2messages, ssmmessages, logs, monitoring)
    lista os serviços que deveriam ter endpoint; os ausentes geram
    achados.
    """
    endpoints = _records(export, "VpcEndpoints")
    required = (
        {"s3", "kms", "secretsmanager", "ssm", "ec2messages", "ssmmessages", "logs", "monitoring"}
        if required_services is None
        else {str(s).strip().lower() for s in required_services}
    )
    present: set[str] = set()
    for endpoint in endpoints:
        service = str(_field(endpoint, "ServiceName", default=""))
        if service:
            present.add(service.rsplit(".", 1)[-1].lower())
    findings = [
        _finding(service, "média", "serviço sensível sem VPC endpoint privado")
        for service in sorted(required - present)
    ]
    return _report(len(endpoints), findings)


def audit_route53_public_zones(export: Any) -> dict[str, Any]:
    """Detecta zonas hospedadas com registros sensíveis expostos em export.

    Entrada: lista de record sets (``Route53 ListResourceRecordSets``)
    ou dict com a chave ``ResourceRecordSets``. Achado para registro
    TXT cujo valor casa com padrão de segredo (só o nome do registro e
    o rótulo do padrão voltam; o valor nunca é copiado).
    """
    records = _records(export, "ResourceRecordSets", "RecordSets")
    findings = []
    for record in records:
        if str(_field(record, "Type", default="")).upper() != "TXT":
            continue
        values = _field(record, "ResourceRecords", default=[]) or []
        text = " ".join(
            str(item.get("Value", "")) for item in values if isinstance(item, dict)
        )
        for label, pattern in _SECRET_VALUE_RES:
            if pattern.search(text):
                findings.append(
                    _finding(
                        _resource_id(record, "Name"),
                        "média",
                        "registro TXT público com padrão de segredo",
                        f"pattern={label}",
                    )
                )
                break
        else:
            if _SECRET_NAME_RE.search(text):
                findings.append(
                    _finding(
                        _resource_id(record, "Name"),
                        "média",
                        "registro TXT público com padrão de segredo",
                        "pattern=secret_name",
                    )
                )
    return _report(len(records), findings)


def audit_acm_cert_expiry(
    export: Any, days: int = 30, now: datetime | None = None
) -> dict[str, Any]:
    """Lista certificados ACM próximos do vencimento em export.

    Entrada: lista de certificados (``ACM ListCertificates``) ou dict
    com a chave ``CertificateSummaryList``. Achado para certificado com
    ``NotAfter`` vencido ou a até ``days`` dias de ``now`` (padrão: hoje,
    UTC). Certificados sem data válida são ignorados.
    """
    certs = _records(export, "CertificateSummaryList", "Certificates")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    findings = []
    for cert in certs:
        expiry = _parse_dt(_field(cert, "NotAfter", "ExpiryDate", "NotAfterDate"))
        if expiry is None:
            continue
        delta = (expiry - reference).days
        if delta < 0:
            findings.append(
                _finding(
                    _resource_id(cert, "CertificateArn", "DomainName"),
                    "alta",
                    "certificado ACM vencido",
                    f"expired_days={-delta}",
                )
            )
        elif delta <= days:
            findings.append(
                _finding(
                    _resource_id(cert, "CertificateArn", "DomainName"),
                    "média",
                    "certificado ACM próximo do vencimento",
                    f"days_left={delta}",
                )
            )
    return _report(len(certs), findings)


def audit_secrets_manager_rotation(
    export: Any, max_age_days: int = 90, now: datetime | None = None
) -> dict[str, Any]:
    """Sinaliza segredos do Secrets Manager sem rotação configurada.

    Entrada: lista de segredos (``ListSecrets``) ou dict com a chave
    ``SecretList``. Achado para segredo com ``RotationEnabled`` falso ou
    com ``LastRotatedDate`` mais antiga que ``max_age_days`` dias.
    """
    secrets = _records(export, "SecretList", "Secrets")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    findings = []
    for secret in secrets:
        name = _resource_id(secret, "Name", "ARN")
        if not _is_truthy(_field(secret, "RotationEnabled")):
            findings.append(_finding(name, "alta", "segredo sem rotação configurada"))
            continue
        rotated = _parse_dt(_field(secret, "LastRotatedDate", "LastChangedDate"))
        if rotated is not None and (reference - rotated).days > max_age_days:
            findings.append(
                _finding(
                    name,
                    "média",
                    "segredo com rotação desatualizada",
                    f"days_since_rotation={(reference - rotated).days}",
                )
            )
    return _report(len(secrets), findings)


def audit_ssm_patch_compliance(export: Any) -> dict[str, Any]:
    """Lista instâncias fora de conformidade de patch no SSM em export.

    Entrada: lista de estados de patch (``DescribeInstancePatchStates``)
    ou dict com a chave ``InstancePatchStates``. Achado para instância
    com ``MissingCount`` ou ``FailedCount`` maior que zero.
    """
    states = _records(export, "InstancePatchStates")
    findings = []
    for state in states:
        missing = _field(state, "MissingCount", default=0) or 0
        failed = _field(state, "FailedCount", default=0) or 0
        try:
            missing_n, failed_n = int(missing), int(failed)
        except (TypeError, ValueError):
            continue
        if missing_n > 0 or failed_n > 0:
            findings.append(
                _finding(
                    _resource_id(state, "InstanceId"),
                    "alta",
                    "instância fora de conformidade de patch",
                    f"missing={missing_n} failed={failed_n}",
                )
            )
    return _report(len(states), findings)


def audit_ecr_image_scan(export: Any) -> dict[str, Any]:
    """Detecta repositórios ECR sem scan on-push habilitado em export.

    Entrada: lista de repositórios (``DescribeRepositories``) ou dict
    com a chave ``Repositories``. Achado para repositório com
    ``imageScanningConfiguration.scanOnPush`` falso/ausente.
    """
    repos = _records(export, "Repositories")
    findings = []
    for repo in repos:
        config = _field(repo, "ImageScanningConfiguration", default={}) or {}
        scan = _field(config, "ScanOnPush") if isinstance(config, dict) else None
        if not _is_truthy(scan):
            findings.append(
                _finding(
                    _resource_id(repo, "RepositoryName", "RepositoryArn"),
                    "média",
                    "repositório ECR sem scan on-push",
                )
            )
    return _report(len(repos), findings)

def audit_ecs_task_privilege(export: Any) -> dict[str, Any]:
    """Sinaliza tarefas ECS com modo privilegiado em export.

    Entrada: lista de task definitions (``DescribeTaskDefinitions``) ou
    dict com a chave ``TaskDefinitions``. Achado para cada container
    com ``privileged`` verdadeiro.
    """
    definitions = _records(export, "TaskDefinitions")
    findings = []
    for definition in definitions:
        containers = _field(definition, "ContainerDefinitions", default=[]) or []
        for container in containers:
            if not isinstance(container, dict):
                continue
            if _is_truthy(_field(container, "Privileged")):
                findings.append(
                    _finding(
                        _resource_id(definition, "TaskDefinitionArn", "Family"),
                        "alta",
                        "tarefa ECS com container privilegiado",
                        f"container={_field(container, 'Name', default='?')}",
                    )
                )
    return _report(len(definitions), findings)


def audit_backup_vault_coverage(export: Any, plans: Any = None) -> dict[str, Any]:
    """Lista recursos sem plano de backup associado em export.

    Entrada: lista de recursos (cada um com ``ResourceArn``/``Id``) e,
    em ``plans``, a lista de planos (``ListBackupPlans``) — cada plano
    com ``Resources`` ou ``Selections`` listando os recursos cobertos.
    Também aceita um único dict com as chaves ``Resources`` e
    ``BackupPlans``/``Plans``. Recurso fora de todo plano gera achado.
    """
    if plans is None and isinstance(_load(export), dict):
        obj = _load(export)
        resources = _records(obj, "Resources")
        plans = _records(obj, "BackupPlans", "Plans")
    else:
        resources = _records(export, "Resources")
        plans = _records(plans, "BackupPlans", "Plans") if plans is not None else []
    covered: set[str] = set()
    for plan in plans:
        for item in _field(plan, "Resources", default=[]) or []:
            covered.add(str(item))
        for selection in _field(plan, "Selections", default=[]) or []:
            if isinstance(selection, dict):
                for item in selection.get("Resources", []) or []:
                    covered.add(str(item))
    findings = [
        _finding(
            _resource_id(res, "ResourceArn", "Id", "Arn"),
            "média",
            "recurso sem plano de backup associado",
            f"type={_field(res, 'ResourceType', 'Type', default='?')}",
        )
        for res in resources
        if _resource_id(res, "ResourceArn", "Id", "Arn") not in covered
    ]
    return _report(len(resources), findings)


def audit_sns_sqs_encryption(export: Any) -> dict[str, Any]:
    """Detecta tópicos SNS e filas SQS sem criptografia SSE em export.

    Entrada: lista de tópicos/filas (``ListTopics``/``ListQueues`` com
    atributos) ou dict com a chave ``Resources``. Cada item sem
    ``KmsMasterKeyId`` (ou ``KmsKeyId``) gera um achado.
    """
    items = _records(export, "Topics", "Queues", "Resources")
    findings = []
    for item in items:
        key = _field(item, "KmsMasterKeyId", "KmsKeyId", "SqsManagedSseEnabled")
        kind = "tópico SNS" if _field(item, "TopicArn") else "fila SQS"
        if not key:
            findings.append(
                _finding(
                    _resource_id(item, "TopicArn", "QueueUrl", "QueueArn", "Name"),
                    "média",
                    f"{kind} sem criptografia SSE",
                )
            )
    return _report(len(items), findings)


def audit_dynamodb_pitr(export: Any) -> dict[str, Any]:
    """Sinaliza tabelas DynamoDB sem PITR habilitado em export.

    Entrada: lista de tabelas (``DescribeTable``) ou dict com a chave
    ``Tables``. Achado para tabela com
    ``PointInTimeRecoveryDescription.PointInTimeRecoveryStatus``
    diferente de ``ENABLED``.
    """
    tables = _records(export, "Tables")
    findings = []
    for table in tables:
        desc = _field(table, "PointInTimeRecoveryDescription", default={}) or {}
        status = _field(desc, "PointInTimeRecoveryStatus", default="") if isinstance(desc, dict) else ""
        if not (isinstance(status, str) and status.strip().upper() == "ENABLED"):
            findings.append(
                _finding(
                    _resource_id(table, "TableName", "TableArn"),
                    "média",
                    "tabela DynamoDB sem PITR habilitado",
                    f"status={status or '?'}",
                )
            )
    return _report(len(tables), findings)


def audit_efs_encryption(export: Any) -> dict[str, Any]:
    """Detecta sistemas EFS sem criptografia em export.

    Entrada: lista de file systems (``DescribeFileSystems``) ou dict
    com a chave ``FileSystems``. Achado para ``Encrypted`` falso/ausente.
    """
    systems = _records(export, "FileSystems")
    findings = [
        _finding(_resource_id(fs, "FileSystemId", "FileSystemArn"), "média", "sistema EFS sem criptografia")
        for fs in systems
        if not _is_truthy(_field(fs, "Encrypted"))
    ]
    return _report(len(systems), findings)


def audit_elasticache_auth(export: Any) -> dict[str, Any]:
    """Sinaliza clusters ElastiCache sem AUTH/token em export.

    Entrada: lista de clusters (``DescribeCacheClusters``) ou dict com
    a chave ``CacheClusters``. Achado para cluster com
    ``AuthTokenEnabled`` falso e outro para ``TransitEncryptionEnabled``
    falso (cada problema conta separadamente).
    """
    clusters = _records(export, "CacheClusters")
    findings = []
    for cluster in clusters:
        name = _resource_id(cluster, "CacheClusterId", "ARN")
        if not _is_truthy(_field(cluster, "AuthTokenEnabled")):
            findings.append(_finding(name, "média", "cluster ElastiCache sem AUTH/token"))
        if not _is_truthy(_field(cluster, "TransitEncryptionEnabled")):
            findings.append(
                _finding(name, "média", "cluster ElastiCache sem criptografia em trânsito")
            )
    return _report(len(clusters), findings)


def audit_redshift_public(export: Any) -> dict[str, Any]:
    """Detecta clusters Redshift publicamente acessíveis em export.

    Entrada: lista de clusters (``DescribeClusters``) ou dict com a
    chave ``Clusters``. Achado para ``PubliclyAccessible`` verdadeiro.
    """
    clusters = _records(export, "Clusters")
    findings = [
        _finding(_resource_id(c, "ClusterIdentifier", "ClusterArn"), "alta", "cluster Redshift publicamente acessível")
        for c in clusters
        if _is_truthy(_field(c, "PubliclyAccessible"))
    ]
    return _report(len(clusters), findings)


def audit_emr_public(export: Any) -> dict[str, Any]:
    """Sinaliza clusters EMR com nó master público em export.

    Entrada: lista de clusters (``EMR ListClusters``) ou dict com a
    chave ``Clusters``. Achado para cluster com ``MasterPublicDnsName``
    preenchido ou com instância master com IP público.
    """
    clusters = _records(export, "Clusters")
    findings = []
    for cluster in clusters:
        master_dns = _field(cluster, "MasterPublicDnsName", default="") or ""
        instances = _field(cluster, "Instances", default=[]) or []
        public_ip = any(
            isinstance(inst, dict) and _is_public_ip(_field(inst, "PublicIpAddress", "PublicDnsName"))
            for inst in instances
        )
        if (isinstance(master_dns, str) and master_dns.strip()) or public_ip:
            findings.append(
                _finding(
                    _resource_id(cluster, "Id", "Name", "ClusterArn"),
                    "média",
                    "cluster EMR com nó master público",
                    f"master_dns={master_dns or '?'}",
                )
            )
    return _report(len(clusters), findings)


def audit_kinesis_encryption(export: Any) -> dict[str, Any]:
    """Detecta streams Kinesis sem criptografia em export.

    Entrada: lista de streams (``DescribeStream``) ou dict com a chave
    ``Streams``. Achado para stream com ``EncryptionType`` ``NONE`` ou
    ausente (campo aninhado em ``StreamDescription`` também é lido).
    """
    streams = _records(export, "Streams")
    findings = []
    for stream in streams:
        desc = _field(stream, "StreamDescription", default={}) or {}
        enc = _field(stream, "EncryptionType")
        if enc is None and isinstance(desc, dict):
            enc = _field(desc, "EncryptionType")
        if not (isinstance(enc, str) and enc.strip().upper() not in {"", "NONE"}):
            findings.append(
                _finding(
                    _resource_id(stream, "StreamName", "StreamARN"),
                    "média",
                    "stream Kinesis sem criptografia",
                    f"encryption={enc or 'NONE'}",
                )
            )
    return _report(len(streams), findings)


def audit_msk_public(export: Any) -> dict[str, Any]:
    """Sinaliza clusters MSK com acesso público habilitado em export.

    Entrada: lista de clusters (``MSK ListClusters``) ou dict com a
    chave ``ClusterInfoList``. Achado para cluster com ``PublicAccess``
    verdadeiro ou com conectividade pública (``SERVICE_PROVIDED_EIPS``)
    em ``BrokerNodeGroupInfo.ConnectivityInfo.PublicAccess``.
    """
    clusters = _records(export, "ClusterInfoList", "Clusters")
    findings = []
    for cluster in clusters:
        public = _is_truthy(_field(cluster, "PublicAccess"))
        group = _field(cluster, "BrokerNodeGroupInfo", default={}) or {}
        if isinstance(group, dict):
            conn = group.get("ConnectivityInfo") or {}
            pub = conn.get("PublicAccess") if isinstance(conn, dict) else None
            if isinstance(pub, dict) and str(pub.get("Type", "")).upper() == "SERVICE_PROVIDED_EIPS":
                public = True
            elif isinstance(pub, str) and pub.strip().upper() in {"ENABLED", "SERVICE_PROVIDED_EIPS"}:
                public = True
        if public:
            findings.append(
                _finding(
                    _resource_id(cluster, "ClusterName", "ClusterArn"),
                    "alta",
                    "cluster MSK com acesso público habilitado",
                )
            )
    return _report(len(clusters), findings)


def audit_opensearch_access(export: Any) -> dict[str, Any]:
    """Detecta domínios OpenSearch sem política de acesso restritiva.

    Entrada: lista de domínios (``DescribeDomain``) ou dict com a chave
    ``DomainStatusList``. Achado para domínio cuja ``AccessPolicies``
    permite principal ``*`` ou sem controle de acesso fino
    (``AdvancedSecurityOptions.Enabled`` falso).
    """
    domains = _records(export, "DomainStatusList", "Domains")
    findings = []
    for domain in domains:
        name = _resource_id(domain, "DomainName", "ARN")
        policy = _field(domain, "AccessPolicies", default=None)
        if isinstance(policy, str):
            try:
                policy = json.loads(policy)
            except json.JSONDecodeError:
                policy = None
        open_policy = False
        if isinstance(policy, dict):
            statements = policy.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            for stmt in statements:
                if not isinstance(stmt, dict):
                    continue
                principal = stmt.get("Principal")
                if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                    if str(stmt.get("Effect", "")).upper() == "ALLOW":
                        open_policy = True
        if open_policy:
            findings.append(_finding(name, "alta", "domínio OpenSearch com política de acesso aberta"))
        options = _field(domain, "AdvancedSecurityOptions", default={}) or {}
        enabled = _field(options, "Enabled") if isinstance(options, dict) else None
        if not _is_truthy(enabled):
            findings.append(
                _finding(name, "alta", "domínio OpenSearch sem controle de acesso fino")
            )
    return _report(len(domains), findings)


def audit_sagemaker_notebooks(export: Any) -> dict[str, Any]:
    """Sinaliza notebooks SageMaker com acesso root direto em export.

    Entrada: lista de instâncias (``ListNotebookInstances``) ou dict com
    a chave ``NotebookInstances``. Achado para ``RootAccess`` igual a
    ``Enabled`` e outro para ``DirectInternetAccess`` igual a ``Enabled``.
    """
    instances = _records(export, "NotebookInstances")
    findings = []
    for inst in instances:
        name = _resource_id(inst, "NotebookInstanceName", "NotebookInstanceArn")
        if str(_field(inst, "RootAccess", default="")).strip().upper() == "ENABLED":
            findings.append(_finding(name, "média", "notebook SageMaker com acesso root direto"))
        if str(_field(inst, "DirectInternetAccess", default="")).strip().upper() == "ENABLED":
            findings.append(
                _finding(name, "média", "notebook SageMaker com acesso direto à internet")
            )
    return _report(len(instances), findings)


def audit_codebuild_privilege(export: Any) -> dict[str, Any]:
    """Detecta projetos CodeBuild com modo privilegiado em export.

    Entrada: lista de projetos (``ListProjects`` com detalhes) ou dict
    com a chave ``Projects``. Achado para projeto com
    ``Environment.PrivilegedMode`` verdadeiro.
    """
    projects = _records(export, "Projects")
    findings = []
    for project in projects:
        env = _field(project, "Environment", default={}) or {}
        privileged = _field(env, "PrivilegedMode") if isinstance(env, dict) else None
        if _is_truthy(privileged):
            findings.append(
                _finding(
                    _resource_id(project, "Name", "Arn"),
                    "média",
                    "projeto CodeBuild com modo privilegiado",
                )
            )
    return _report(len(projects), findings)


def audit_eventbridge_rules(export: Any) -> dict[str, Any]:
    """Lista regras EventBridge sem alvo de auditoria em export.

    Entrada: lista de regras (``ListRules`` com alvos) ou dict com a
    chave ``Rules``. Achado para regra sem nenhum alvo (``Targets``
    vazio/ausente) — sem destino, o evento não chega a nenhum log,
    fila ou função de auditoria.
    """
    rules = _records(export, "Rules")
    findings = [
        _finding(
            _resource_id(rule, "Name", "Arn"),
            "baixa",
            "regra EventBridge sem alvo",
            f"state={_field(rule, 'State', default='?')}",
        )
        for rule in rules
        if not (_field(rule, "Targets", default=[]) or [])
    ]
    return _report(len(rules), findings)


def audit_cognito_user_pools(export: Any) -> dict[str, Any]:
    """Sinaliza user pools Cognito sem MFA habilitado em export.

    Entrada: lista de user pools (``ListUserPools``) ou dict com a chave
    ``UserPools``. Achado para pool com ``MfaConfiguration`` ``OFF``
    ou ``NONE``.
    """
    pools = _records(export, "UserPools")
    findings = [
        _finding(
            _resource_id(pool, "Name", "Id"),
            "alta",
            "user pool Cognito sem MFA habilitado",
            f"mfa={_field(pool, 'MfaConfiguration', default='?')}",
        )
        for pool in pools
        if str(_field(pool, "MfaConfiguration", default="OFF")).strip().upper() in {"OFF", "NONE", ""}
    ]
    return _report(len(pools), findings)


def audit_appsync_api_keys(
    export: Any, now: datetime | None = None
) -> dict[str, Any]:
    """Detecta chaves de API AppSync sem data de expiração em export.

    Entrada: lista de chaves (``ListApiKeys``) ou dict com a chave
    ``ApiKeys``. Achado para chave sem ``Expires`` ou já vencida.
    """
    keys = _records(export, "ApiKeys")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    findings = []
    for key in keys:
        name = _resource_id(key, "Id", "ApiId")
        expiry = _parse_dt(_field(key, "Expires", "ExpiresAt"))
        if expiry is None:
            findings.append(_finding(name, "média", "chave de API AppSync sem data de expiração"))
        elif expiry < reference:
            findings.append(
                _finding(name, "média", "chave de API AppSync vencida", f"expired={expiry.date().isoformat()}")
            )
    return _report(len(keys), findings)


def audit_transfer_servers(export: Any) -> dict[str, Any]:
    """Sinaliza servidores Transfer com acesso público em export.

    Entrada: lista de servidores (``Transfer ListServers``) ou dict com
    a chave ``Servers``. Achado para servidor com ``EndpointType``
    ``PUBLIC``.
    """
    servers = _records(export, "Servers")
    findings = [
        _finding(
            _resource_id(srv, "ServerId", "Arn"),
            "média",
            "servidor Transfer com acesso público",
            f"endpoint={_field(srv, 'EndpointType', default='?')}",
        )
        for srv in servers
        if str(_field(srv, "EndpointType", default="")).strip().upper() == "PUBLIC"
    ]
    return _report(len(servers), findings)


def audit_direct_connect_routes(export: Any) -> dict[str, Any]:
    """Detecta conexões Direct Connect sem redundância em export.

    Entrada: lista de conexões (``DescribeConnections``) ou dict com a
    chave ``Connections``. Conexões são agrupadas por ``Location``; uma
    localização com uma única conexão gera um achado (sem redundância).
    """
    connections = _records(export, "Connections")
    by_location: dict[str, list[str]] = {}
    for conn in connections:
        location = str(_field(conn, "Location", default="?") or "?")
        by_location.setdefault(location, []).append(
            _resource_id(conn, "ConnectionId", "ConnectionName")
        )
    findings = [
        _finding(
            location,
            "baixa",
            "localização Direct Connect sem redundância",
            f"connections={','.join(ids)}",
        )
        for location, ids in sorted(by_location.items())
        if len(ids) == 1
    ]
    return _report(len(connections), findings)


def audit_transit_gateway_routes(export: Any) -> dict[str, Any]:
    """Sinaliza rotas Transit Gateway com propagação ampla em export.

    Entrada: lista de rotas (``DescribeTransitGatewayRoutes``) ou dict
    com a chave ``Routes``. Achado para rota propagada
    (``Type`` ``propagated``) com destino ``0.0.0.0/0``.
    """
    routes = _records(export, "Routes")
    findings = [
        _finding(
            _resource_id(route, "TransitGatewayRouteTableId", "DestinationCidrBlock"),
            "média",
            "rota Transit Gateway propagada para 0.0.0.0/0",
            f"destination={_field(route, 'DestinationCidrBlock', default='?')}",
        )
        for route in routes
        if str(_field(route, "DestinationCidrBlock", default="")).strip() == "0.0.0.0/0"
        and str(_field(route, "Type", default="")).strip().lower() == "propagated"
    ]
    return _report(len(routes), findings)


def audit_shield_protection(export: Any, protections: Any = None) -> dict[str, Any]:
    """Lista recursos sem proteção Shield Advanced em export.

    Entrada: lista de recursos (cada um com ``ResourceArn``/``Id``) e,
    em ``protections``, a lista de proteções (``Shield ListProtections``)
    — cada proteção com ``ResourceArn``/``ProtectedResourceArn``. Também
    aceita um único dict com ``Resources`` e ``Protections``. Recurso
    fora de toda proteção gera achado.
    """
    if protections is None and isinstance(_load(export), dict):
        obj = _load(export)
        resources = _records(obj, "Resources")
        protections = _records(obj, "Protections")
    else:
        resources = _records(export, "Resources")
        protections = _records(protections, "Protections") if protections is not None else []
    covered = {
        str(_field(p, "ResourceArn", "ProtectedResourceArn"))
        for p in protections
        if _field(p, "ResourceArn", "ProtectedResourceArn")
    }
    findings = [
        _finding(
            _resource_id(res, "ResourceArn", "Id", "Arn"),
            "baixa",
            "recurso sem proteção Shield Advanced",
            f"type={_field(res, 'ResourceType', 'Type', default='?')}",
        )
        for res in resources
        if _resource_id(res, "ResourceArn", "Id", "Arn") not in covered
    ]
    return _report(len(resources), findings)


def audit_workspaces_encryption(export: Any) -> dict[str, Any]:
    """Detecta WorkSpaces sem criptografia de volume em export.

    Entrada: lista de workspaces (``DescribeWorkspaces``) ou dict com a
    chave ``Workspaces``. Achado para workspace com
    ``VolumeEncryptionKey`` ausente ou ``RootVolumeEncryptionEnabled``
    falso.
    """
    spaces = _records(export, "Workspaces")
    findings = []
    for space in spaces:
        name = _resource_id(space, "WorkspaceId", "UserName")
        if not _field(space, "VolumeEncryptionKey"):
            findings.append(_finding(name, "média", "WorkSpace sem chave de criptografia de volume"))
        elif not _is_truthy(_field(space, "RootVolumeEncryptionEnabled")):
            findings.append(
                _finding(name, "média", "WorkSpace sem criptografia do volume raiz")
            )
    return _report(len(spaces), findings)


def audit_fsx_encryption(export: Any) -> dict[str, Any]:
    """Sinaliza sistemas FSx sem criptografia em export.

    Entrada: lista de file systems (``FSx DescribeFileSystems``) ou dict
    com a chave ``FileSystems``. Achado para sistema sem ``KmsKeyId``.
    """
    systems = _records(export, "FileSystems")
    findings = [
        _finding(
            _resource_id(fs, "FileSystemId", "ResourceARN"),
            "média",
            "sistema FSx sem criptografia (sem KmsKeyId)",
            f"type={_field(fs, 'FileSystemType', default='?')}",
        )
        for fs in systems
        if not _field(fs, "KmsKeyId")
    ]
    return _report(len(systems), findings)


def audit_glue_connections(export: Any) -> dict[str, Any]:
    """Detecta conexões Glue com credenciais em texto claro em export.

    Entrada: lista de conexões (``Glue GetConnections``) ou dict com a
    chave ``ConnectionList``. Achado para conexão cujas
    ``ConnectionProperties`` trazem campo ``PASSWORD``/``USER`` em texto
    claro — só o nome do campo volta; o valor nunca é copiado.
    """
    connections = _records(export, "ConnectionList", "Connections")
    findings = []
    for conn in connections:
        props = _field(conn, "ConnectionProperties", default={}) or {}
        if not isinstance(props, dict):
            continue
        for key in props:
            if str(key).strip().upper() in {"PASSWORD", "PASSWD", "PWD"}:
                findings.append(
                    _finding(
                        _resource_id(conn, "Name"),
                        "alta",
                        "conexão Glue com senha em texto claro nas propriedades",
                        f"field={key}",
                    )
                )
                break
    return _report(len(connections), findings)


def audit_step_functions_logging(export: Any) -> dict[str, Any]:
    """Sinaliza state machines sem logging habilitado em export.

    Entrada: lista de state machines (``ListStateMachines`` com
    detalhes) ou dict com a chave ``StateMachines``. Achado para
    máquina sem ``LoggingConfiguration`` ou com ``Level`` ``OFF``.
    """
    machines = _records(export, "StateMachines")
    findings = []
    for machine in machines:
        config = _field(machine, "LoggingConfiguration", default=None)
        level = _field(config, "Level", default="OFF") if isinstance(config, dict) else "OFF"
        if not isinstance(config, dict) or str(level).strip().upper() == "OFF":
            findings.append(
                _finding(
                    _resource_id(machine, "Name", "StateMachineArn"),
                    "baixa",
                    "state machine Step Functions sem logging habilitado",
                    f"level={level}",
                )
            )
    return _report(len(machines), findings)

# ---------------------------------------------------------------------------
# Azure
# ---------------------------------------------------------------------------


def audit_azure_key_vault_access(export: Any) -> dict[str, Any]:
    """Detecta Key Vaults com acesso de rede amplo em export Azure.

    Entrada: lista de vaults (``Azure Resource Graph``) ou dict com a
    chave ``Resources``/``Vaults``. Achado para vault com
    ``properties.networkAcls.defaultAction`` igual a ``Allow``.
    """
    vaults = _records(export, "Vaults", "Resources")
    findings = []
    for vault in vaults:
        props = _field(vault, "Properties", "properties", default={}) or {}
        acls = props.get("networkAcls") or props.get("network_acls") or {}
        action = _field(acls, "defaultAction", "DefaultAction", default="") if isinstance(acls, dict) else ""
        if isinstance(action, str) and action.strip().lower() == "allow":
            findings.append(
                _finding(
                    _resource_id(vault, "Name", "Id"),
                    "alta",
                    "Key Vault com acesso de rede amplo (defaultAction Allow)",
                )
            )
    return _report(len(vaults), findings)


def audit_azure_storage_public(export: Any) -> dict[str, Any]:
    """Sinaliza contas de Storage com blob público em export Azure.

    Entrada: lista de contas de storage (``Resource Graph``) ou dict com
    a chave ``Resources``/``StorageAccounts``. Achado para conta com
    ``allowBlobPublicAccess`` verdadeiro.
    """
    accounts = _records(export, "StorageAccounts", "Resources")
    findings = [
        _finding(
            _resource_id(acc, "Name", "Id"),
            "alta",
            "conta de Storage com blob público habilitado",
        )
        for acc in accounts
        if _is_truthy(_field(_field(acc, "Properties", "properties", default={}) or {}, "allowBlobPublicAccess"))
    ]
    return _report(len(accounts), findings)


def audit_azure_sql_firewall(export: Any) -> dict[str, Any]:
    """Detecta SQL com regra de firewall 0.0.0.0/0 em export Azure.

    Entrada: lista de regras de firewall (``Resource Graph``) ou dict com
    a chave ``FirewallRules``/``Resources``. Achado para regra com
    ``startIpAddress`` ``0.0.0.0`` (qualquer origem).
    """
    rules = _records(export, "FirewallRules", "Resources")
    findings = []
    for rule in rules:
        props = _field(rule, "Properties", "properties", default={}) or {}
        start = _field(props, "startIpAddress", "StartIpAddress") if isinstance(props, dict) else None
        end = _field(props, "endIpAddress", "EndIpAddress") if isinstance(props, dict) else None
        if start is None:
            start = _field(rule, "StartIpAddress", "startIpAddress")
            end = _field(rule, "EndIpAddress", "endIpAddress")
        if str(start or "").strip() == "0.0.0.0":
            findings.append(
                _finding(
                    _resource_id(rule, "Name", "Id"),
                    "alta",
                    "regra de firewall SQL aberta para 0.0.0.0",
                    f"range={start}-{end or '?'}",
                )
            )
    return _report(len(rules), findings)


def audit_azure_aks_rbac(export: Any) -> dict[str, Any]:
    """Sinaliza clusters AKS sem RBAC do Azure AD em export.

    Entrada: lista de clusters (``Resource Graph``) ou dict com a chave
    ``Resources``/``ManagedClusters``. Achado para cluster sem
    ``aadProfile`` ou com ``enableAzureRBAC`` falso.
    """
    clusters = _records(export, "ManagedClusters", "Resources")
    findings = []
    for cluster in clusters:
        props = _field(cluster, "Properties", "properties", default={}) or {}
        aad = props.get("aadProfile") or props.get("aad_profile") if isinstance(props, dict) else None
        rbac = _field(aad, "enableAzureRBAC", "EnableAzureRBAC") if isinstance(aad, dict) else None
        if not isinstance(aad, dict) or not _is_truthy(rbac):
            findings.append(
                _finding(
                    _resource_id(cluster, "Name", "Id"),
                    "alta",
                    "cluster AKS sem RBAC do Azure AD",
                    f"aad_profile={'presente' if isinstance(aad, dict) else 'ausente'}",
                )
            )
    return _report(len(clusters), findings)


def audit_azure_functions_auth(export: Any) -> dict[str, Any]:
    """Detecta Function Apps sem autenticação em export Azure.

    Entrada: lista de function apps (``Resource Graph``) ou dict com a
    chave ``Resources``/``FunctionApps``. Achado para app com
    autenticação desabilitada (``siteAuthEnabled`` falso) ou com ação
    para anônimo ``AllowAnonymous``.
    """
    apps = _records(export, "FunctionApps", "Resources")
    findings = []
    for app in apps:
        props = _field(app, "Properties", "properties", default={}) or {}
        site_auth = _field(app, "SiteAuthEnabled", "siteAuthEnabled")
        if site_auth is None and isinstance(props, dict):
            site_auth = _field(props, "siteAuthEnabled", "SiteAuthEnabled")
        unauth = None
        if isinstance(props, dict):
            unauth = _field(props, "unauthenticatedClientAction", "UnauthenticatedClientAction")
        if not _is_truthy(site_auth) or (
            isinstance(unauth, str) and unauth.strip().lower() == "allowanonymous"
        ):
            findings.append(
                _finding(
                    _resource_id(app, "Name", "Id"),
                    "alta",
                    "Function App sem autenticação",
                    f"site_auth_enabled={bool(_is_truthy(site_auth))}",
                )
            )
    return _report(len(apps), findings)


def audit_azure_cosmos_keys(export: Any) -> dict[str, Any]:
    """Sinaliza Cosmos DB com chaves primárias expostas em export.

    Entrada: lista de contas Cosmos DB (``Resource Graph``) ou dict com
    a chave ``Resources``/``DatabaseAccounts``. Achado para conta com
    autenticação local por chave habilitada (``disableLocalAuth``
    falso/ausente) — heurística de export: sem esse bloqueio, as chaves
    primárias seguem válidas para acesso.
    """
    accounts = _records(export, "DatabaseAccounts", "Resources")
    findings = [
        _finding(
            _resource_id(acc, "Name", "Id"),
            "alta",
            "conta Cosmos DB com autenticação local por chave habilitada",
        )
        for acc in accounts
        if not _is_truthy(
            _field(_field(acc, "Properties", "properties", default={}) or {}, "disableLocalAuth")
        )
    ]
    return _report(len(accounts), findings)


def audit_azure_defender_coverage(export: Any) -> dict[str, Any]:
    """Lista assinaturas sem Microsoft Defender habilitado em export.

    Entrada: lista de planos/pricings (``Security Center``) ou dict com
    a chave ``Pricings``/``Subscriptions``. Achado para assinatura com
    plano Defender em tier ``Free`` ou ausente.
    """
    pricings = _records(export, "Pricings", "Subscriptions")
    findings = []
    for pricing in pricings:
        props = _field(pricing, "Properties", "properties", default={}) or {}
        tier = _field(props, "pricingTier", "PricingTier")
        if tier is None:
            tier = _field(pricing, "PricingTier", "Tier")
        if not (isinstance(tier, str) and tier.strip().lower() == "standard"):
            findings.append(
                _finding(
                    _resource_id(pricing, "Name", "SubscriptionId", "Id"),
                    "alta",
                    "assinatura sem Microsoft Defender habilitado",
                    f"tier={tier or '?'}",
                )
            )
    return _report(len(pricings), findings)


def audit_azure_monitor_alerts(
    export: Any, alerts: Any = None, critical_types: Any = None
) -> dict[str, Any]:
    """Detecta recursos críticos sem alertas de atividade em export.

    Entrada: lista de recursos (cada um com ``Id``/``Type`` e tags) e,
    em ``alerts``, a lista de regras de alerta (``Azure Monitor``) —
    cada alerta com ``Scopes``/``TargetResourceId``. Também aceita um
    único dict com ``Resources`` e ``AlertRules``. Recurso crítico é o
    que tem tag de criticidade alta ou tipo em ``critical_types``
    (padrão: Key Vault, SQL e Storage). Recurso crítico sem alerta que
    o cubra gera achado.
    """
    if alerts is None and isinstance(_load(export), dict):
        obj = _load(export)
        resources = _records(obj, "Resources")
        alerts = _records(obj, "AlertRules", "Alerts")
    else:
        resources = _records(export, "Resources")
        alerts = _records(alerts, "AlertRules", "Alerts") if alerts is not None else []
    critical = (
        {
            "microsoft.keyvault/vaults",
            "microsoft.sql/servers",
            "microsoft.storage/storageaccounts",
        }
        if critical_types is None
        else {str(t).strip().lower() for t in critical_types}
    )
    covered: set[str] = set()
    for alert in alerts:
        scopes = _field(alert, "Scopes", "Scope", default=[]) or []
        if isinstance(scopes, str):
            scopes = [scopes]
        for scope in scopes:
            covered.add(str(scope).lower())
        target = _field(alert, "TargetResourceId", "ResourceId")
        if target:
            covered.add(str(target).lower())
    findings = []
    for resource in resources:
        rtype = str(_field(resource, "Type", default="") or "").lower()
        tags = _field(resource, "Tags", default={}) or {}
        criticality = ""
        if isinstance(tags, dict):
            criticality = str(
                tags.get("criticality") or tags.get("Criticality") or tags.get("criticidade") or ""
            ).lower()
        is_critical = rtype in critical or criticality in {"alta", "high", "critical", "critica"}
        if not is_critical:
            continue
        rid = str(_field(resource, "Id", default="") or "").lower()
        if rid and rid not in covered:
            findings.append(
                _finding(
                    _resource_id(resource, "Name", "Id"),
                    "média",
                    "recurso crítico sem alerta de atividade",
                    f"type={_field(resource, 'Type', default='?')}",
                )
            )
    return _report(len(resources), findings)


def audit_azure_app_service_tls(export: Any) -> dict[str, Any]:
    """Sinaliza App Services com TLS mínimo abaixo de 1.2 em export.

    Entrada: lista de sites (``Resource Graph``) ou dict com a chave
    ``Resources``/``Sites``. Achado para site com ``minTlsVersion``
    ``1.0`` ou ``1.1``.
    """
    sites = _records(export, "Sites", "Resources")
    findings = []
    for site in sites:
        props = _field(site, "Properties", "properties", default={}) or {}
        version = _field(props, "minTlsVersion", "MinTlsVersion")
        if version is None:
            version = _field(site, "MinTlsVersion", "minTlsVersion")
        try:
            numeric = float(str(version or "").strip())
        except (TypeError, ValueError):
            continue
        if numeric < 1.2:
            findings.append(
                _finding(
                    _resource_id(site, "Name", "Id"),
                    "média",
                    "App Service com TLS mínimo abaixo de 1.2",
                    f"min_tls={version}",
                )
            )
    return _report(len(sites), findings)


def audit_azure_vnet_peering(export: Any) -> dict[str, Any]:
    """Detecta peerings VNet sem isolamento de trânsito em export.

    Entrada: lista de peerings (``Resource Graph``) ou dict com a chave
    ``Peerings``/``Resources``. Achado para peering com
    ``allowGatewayTransit`` verdadeiro (o trânsito de gateway é
    repassado entre as VNets).
    """
    peerings = _records(export, "Peerings", "Resources")
    findings = []
    for peering in peerings:
        props = _field(peering, "Properties", "properties", default={}) or {}
        transit = _field(props, "allowGatewayTransit", "AllowGatewayTransit")
        if transit is None:
            transit = _field(peering, "AllowGatewayTransit", "allowGatewayTransit")
        if _is_truthy(transit):
            findings.append(
                _finding(
                    _resource_id(peering, "Name", "Id"),
                    "média",
                    "peering VNet sem isolamento de trânsito (allowGatewayTransit)",
                )
            )
    return _report(len(peerings), findings)

# ---------------------------------------------------------------------------
# GCP
# ---------------------------------------------------------------------------


def _gcp_iam_allows_public(bindings: Any, role: str) -> bool:
    """Verdadeiro se algum binding der ``role`` a allUsers/allAuthenticatedUsers."""
    if not isinstance(bindings, list):
        return False
    for binding in bindings:
        if not isinstance(binding, dict):
            continue
        if str(binding.get("role", "")).strip() != role:
            continue
        for member in binding.get("members", []) or []:
            if str(member).strip() in {"allUsers", "allAuthenticatedUsers"}:
                return True
    return False


def audit_gcp_cloud_run_public(export: Any) -> dict[str, Any]:
    """Sinaliza serviços Cloud Run com invocação pública em export GCP.

    Entrada: lista de serviços (``Cloud Asset Inventory``) ou dict com a
    chave ``Services``. Achado para serviço com binding IAM
    ``roles/run.invoker`` para ``allUsers``/``allAuthenticatedUsers``.
    """
    services = _records(export, "Services", "Resources")
    findings = []
    for svc in services:
        bindings: list[Any] = []
        policy = _field(svc, "IamPolicy", default={}) or {}
        if isinstance(policy, dict):
            bindings = policy.get("Bindings") or policy.get("bindings") or []
        if not bindings:
            bindings = _field(svc, "Bindings", "bindings", default=[]) or []
        if _gcp_iam_allows_public(bindings, "roles/run.invoker"):
            findings.append(
                _finding(
                    _resource_id(svc, "Name", "ServiceName", "Id"),
                    "alta",
                    "serviço Cloud Run com invocação pública",
                )
            )
    return _report(len(services), findings)


def audit_gcp_gke_shielded(export: Any) -> dict[str, Any]:
    """Detecta nós GKE sem Shielded Nodes em export GCP.

    Entrada: lista de node pools (``Cloud Asset Inventory``) ou dict com
    a chave ``NodePools``. Achado para pool com
    ``shieldedInstanceConfig.enableSecureBoot`` ou
    ``enableIntegrityMonitoring`` falso/ausente.
    """
    pools = _records(export, "NodePools", "Resources")
    findings = []
    for pool in pools:
        config = _field(pool, "Config", "ShieldedInstanceConfig", default={}) or {}
        shielded = config.get("shieldedInstanceConfig") if isinstance(config, dict) else None
        if isinstance(shielded, dict):
            config = shielded
        secure_boot = _field(config, "enableSecureBoot") if isinstance(config, dict) else None
        integrity = _field(config, "enableIntegrityMonitoring") if isinstance(config, dict) else None
        if not _is_truthy(secure_boot) or not _is_truthy(integrity):
            findings.append(
                _finding(
                    _resource_id(pool, "Name", "Id"),
                    "média",
                    "nó GKE sem Shielded Nodes completo",
                    f"secure_boot={bool(_is_truthy(secure_boot))} integrity={bool(_is_truthy(integrity))}",
                )
            )
    return _report(len(pools), findings)


def audit_gcp_bigquery_public(export: Any) -> dict[str, Any]:
    """Sinaliza datasets BigQuery com acesso público em export GCP.

    Entrada: lista de datasets (``Cloud Asset Inventory``) ou dict com a
    chave ``Datasets``. Achado para dataset com entrada de acesso para
    ``allUsers`` ou ``allAuthenticatedUsers``.
    """
    datasets = _records(export, "Datasets", "Resources")
    findings = []
    for dataset in datasets:
        access = _field(dataset, "Access", "access", default=[]) or []
        public = any(
            isinstance(entry, dict)
            and str(entry.get("specialGroup", "")).strip() in {"allUsers", "allAuthenticatedUsers"}
            for entry in access
        )
        if public:
            findings.append(
                _finding(
                    _resource_id(dataset, "DatasetId", "Id", "FriendlyName"),
                    "alta",
                    "dataset BigQuery com acesso público",
                )
            )
    return _report(len(datasets), findings)


def audit_gcp_pubsub_encryption(export: Any) -> dict[str, Any]:
    """Detecta tópicos Pub/Sub sem CMEK em export GCP.

    Entrada: lista de tópicos (``Cloud Asset Inventory``) ou dict com a
    chave ``Topics``. Achado para tópico sem ``kmsKeyName``.
    """
    topics = _records(export, "Topics", "Resources")
    findings = [
        _finding(
            _resource_id(topic, "Name", "Id"),
            "média",
            "tópico Pub/Sub sem CMEK",
        )
        for topic in topics
        if not _field(topic, "KmsKeyName", "kmsKeyName")
    ]
    return _report(len(topics), findings)


def audit_gcp_cloud_functions_ingress(export: Any) -> dict[str, Any]:
    """Sinaliza funções com ingress "all" em export GCP.

    Entrada: lista de funções (``Cloud Asset Inventory``) ou dict com a
    chave ``Functions``. Achado para função com ``ingressSettings``
    ``ALLOW_ALL``.
    """
    functions = _records(export, "Functions", "Resources")
    findings = [
        _finding(
            _resource_id(func, "Name", "Id"),
            "média",
            "função Cloud Functions com ingress ALLOW_ALL",
        )
        for func in functions
        if str(_field(func, "IngressSettings", "ingressSettings", default="")).strip().upper()
        == "ALLOW_ALL"
    ]
    return _report(len(functions), findings)


def audit_gcp_artifact_registry_scan(export: Any) -> dict[str, Any]:
    """Detecta repositórios Artifact Registry sem scan em export GCP.

    Entrada: lista de repositórios (``Artifact Registry``) ou dict com a
    chave ``Repositories``. Achado para repositório sem varredura de
    vulnerabilidades habilitada (``vulnerabilityScanningEnabled`` falso
    ou ``mode`` diferente de ``ENABLED``/``AUTOMATIC``).
    """
    repos = _records(export, "Repositories", "Resources")
    findings = []
    for repo in repos:
        scan = _field(repo, "VulnerabilityScanningEnabled", "vulnerabilityScanningEnabled")
        mode = _field(repo, "Mode", "mode", "ScanMode")
        enabled = _is_truthy(scan) or (
            isinstance(mode, str) and mode.strip().upper() in {"ENABLED", "AUTOMATIC"}
        )
        if not enabled:
            findings.append(
                _finding(
                    _resource_id(repo, "Name", "RepositoryId", "Id"),
                    "média",
                    "repositório Artifact Registry sem scan de vulnerabilidades",
                )
            )
    return _report(len(repos), findings)


def audit_gcp_vpc_sc_perimeters(export: Any, perimeters: Any = None) -> dict[str, Any]:
    """Lista projetos fora de perímetros VPC Service Controls em export.

    Entrada: lista de projetos (cada um com ``ProjectId``/``Name``) e,
    em ``perimeters``, a lista de perímetros (``Access Context Manager``)
    — cada perímetro com ``Resources`` ou ``Status.Resources``. Também
    aceita um único dict com ``Projects`` e ``Perimeters``. Projeto fora
    de todo perímetro gera achado.
    """
    if perimeters is None and isinstance(_load(export), dict):
        obj = _load(export)
        projects = _records(obj, "Projects")
        perimeters = _records(obj, "Perimeters", "AccessLevels")
    else:
        projects = _records(export, "Projects")
        perimeters = _records(perimeters, "Perimeters") if perimeters is not None else []
    covered: set[str] = set()
    for perimeter in perimeters:
        resources = _field(perimeter, "Resources", default=[]) or []
        status = _field(perimeter, "Status", default={}) or {}
        if isinstance(status, dict):
            resources = resources or status.get("Resources", []) or []
        for item in resources:
            covered.add(str(item).rsplit("/", 1)[-1])
    findings = [
        _finding(
            _resource_id(proj, "ProjectId", "Name", "ProjectNumber"),
            "média",
            "projeto fora de perímetros VPC Service Controls",
        )
        for proj in projects
        if _resource_id(proj, "ProjectId", "Name", "ProjectNumber") not in covered
    ]
    return _report(len(projects), findings)


def audit_gcp_kms_rotation(
    export: Any, max_rotation_days: int = 90
) -> dict[str, Any]:
    """Sinaliza chaves KMS sem rotação configurada em export GCP.

    Entrada: lista de chaves (``Cloud KMS``) ou dict com a chave
    ``CryptoKeys``. Achado para chave sem ``rotationPeriod`` ou com
    período maior que ``max_rotation_days`` dias (o período vem em
    segundos, ex.: ``7776000s``).
    """
    keys = _records(export, "CryptoKeys", "Keys")
    findings = []
    for key in keys:
        name = _resource_id(key, "Name", "Id")
        period = _field(key, "RotationPeriod", "rotationPeriod")
        seconds: float | None = None
        if isinstance(period, str):
            text = period.strip().rstrip("s")
            try:
                seconds = float(text)
            except ValueError:
                seconds = None
        elif isinstance(period, (int, float)):
            seconds = float(period)
        if seconds is None:
            findings.append(_finding(name, "média", "chave KMS sem rotação configurada"))
        elif seconds > max_rotation_days * 86400:
            findings.append(
                _finding(
                    name,
                    "média",
                    "chave KMS com rotação acima do máximo",
                    f"rotation_days={seconds / 86400:.1f}",
                )
            )
    return _report(len(keys), findings)


def audit_gcp_compute_external_ip(export: Any) -> dict[str, Any]:
    """Detecta VMs com IP externo desnecessário em export GCP.

    Entrada: lista de instâncias (``Cloud Asset Inventory``) ou dict com
    a chave ``Instances``. Achado para instância com alguma
    ``networkInterfaces[].accessConfigs[].natIP`` preenchida.
    """
    instances = _records(export, "Instances", "Resources")
    findings = []
    for inst in instances:
        external = False
        for iface in _field(inst, "NetworkInterfaces", "networkInterfaces", default=[]) or []:
            if not isinstance(iface, dict):
                continue
            for config in iface.get("accessConfigs", []) or []:
                if isinstance(config, dict) and config.get("natIP"):
                    external = True
        if external:
            findings.append(
                _finding(
                    _resource_id(inst, "Name", "Id"),
                    "média",
                    "VM Compute Engine com IP externo",
                )
            )
    return _report(len(instances), findings)


def audit_gcp_sql_public_ip(export: Any) -> dict[str, Any]:
    """Sinaliza instâncias Cloud SQL com IP público em export GCP.

    Entrada: lista de instâncias (``Cloud Asset Inventory``) ou dict com
    a chave ``Instances``. Achado para instância com
    ``settings.ipConfiguration.ipv4Enabled`` verdadeiro; severidade
    ``alta`` quando há rede autorizada ``0.0.0.0/0``.
    """
    instances = _records(export, "Instances", "Resources")
    findings = []
    for inst in instances:
        settings = _field(inst, "Settings", "settings", default={}) or {}
        ip_config = settings.get("ipConfiguration") if isinstance(settings, dict) else None
        if not isinstance(ip_config, dict):
            continue
        if not _is_truthy(ip_config.get("ipv4Enabled")):
            continue
        networks = ip_config.get("authorizedNetworks", []) or []
        open_all = any(
            isinstance(net, dict) and str(net.get("value", "")).strip() == "0.0.0.0/0"
            for net in networks
        )
        findings.append(
            _finding(
                _resource_id(inst, "Name", "Id"),
                "alta" if open_all else "média",
                "instância Cloud SQL com IP público"
                + (" e rede autorizada 0.0.0.0/0" if open_all else ""),
            )
        )
    return _report(len(instances), findings)


# ---------------------------------------------------------------------------
# OCI
# ---------------------------------------------------------------------------


def audit_oci_object_storage_public(export: Any) -> dict[str, Any]:
    """Detecta buckets OCI com acesso público em export.

    Entrada: lista de buckets (``OCI Object Storage``) ou dict com a
    chave ``Buckets``. Achado para bucket com ``publicAccessType``
    diferente de ``NoPublicAccess``.
    """
    buckets = _records(export, "Buckets")
    findings = [
        _finding(
            _resource_id(bucket, "Name", "Id"),
            "alta",
            "bucket OCI com acesso público",
            f"public_access={_field(bucket, 'PublicAccessType', 'publicAccessType', default='?')}",
        )
        for bucket in buckets
        if str(_field(bucket, "PublicAccessType", "publicAccessType", default="NoPublicAccess")).strip()
        != "NoPublicAccess"
    ]
    return _report(len(buckets), findings)


def audit_oci_compute_public_ip(export: Any) -> dict[str, Any]:
    """Sinaliza instâncias OCI com IP público em export.

    Entrada: lista de instâncias (``OCI Compute``) ou dict com a chave
    ``Instances``. Achado para instância com ``PublicIp`` preenchido.
    """
    instances = _records(export, "Instances")
    findings = [
        _finding(
            _resource_id(inst, "DisplayName", "Id"),
            "média",
            "instância OCI com IP público",
            f"ip={_field(inst, 'PublicIp', 'publicIp', default='?')}",
        )
        for inst in instances
        if _field(inst, "PublicIp", "publicIp")
    ]
    return _report(len(instances), findings)


def audit_oci_vcn_security_lists(export: Any) -> dict[str, Any]:
    """Detecta security lists VCN com regras amplas em export OCI.

    Entrada: lista de security lists (``OCI Networking``) ou dict com a
    chave ``SecurityLists``. Achado para regra de ingresso com origem
    ``0.0.0.0/0`` e protocolo ``all`` (ou sem restrição de porta).
    """
    lists = _records(export, "SecurityLists")
    findings = []
    for sec_list in lists:
        for rule in _field(sec_list, "IngressSecurityRules", "ingressSecurityRules", default=[]) or []:
            if not isinstance(rule, dict):
                continue
            source = str(_field(rule, "Source", "source", default="")).strip()
            protocol = str(_field(rule, "Protocol", "protocol", default="")).strip().lower()
            ports = rule.get("TcpOptions") or rule.get("tcpOptions") or {}
            dest_range = ports.get("DestinationPortRange") if isinstance(ports, dict) else None
            all_ports = dest_range is None or (
                isinstance(dest_range, dict)
                and str(dest_range.get("min", "")).strip() in {"0", "1"}
                and str(dest_range.get("max", "")).strip() == "65535"
            )
            if source == "0.0.0.0/0" and (protocol in {"all", "0", ""} or all_ports):
                findings.append(
                    _finding(
                        _resource_id(sec_list, "DisplayName", "Id"),
                        "média",
                        "security list VCN com regra ampla para 0.0.0.0/0",
                        f"protocol={protocol or '?'}",
                    )
                )
                break
    return _report(len(lists), findings)


def audit_oci_iam_password_policy(export: Any) -> dict[str, Any]:
    """Sinaliza política de senha OCI fraca em export.

    Entrada: dict de política (``OCI IAM``) ou lista com um item. Achado
    para tamanho mínimo menor que 12 ou ausência de exigência de
    minúscula, maiúscula, dígito ou símbolo.
    """
    policies = _records(export, "PasswordPolicy", "Policies")
    findings: list[dict[str, Any]] = []
    for policy in policies:
        name = _resource_id(policy, "Name", "Id")
        problems: list[str] = []
        min_length = _field(policy, "MinimumPasswordLength", "minimumPasswordLength")
        try:
            length = int(min_length) if min_length is not None else None
        except (TypeError, ValueError):
            length = None
        if length is None or length < 12:
            problems.append(f"min_length={length if length is not None else '?'}")
        for field_name, label in (
            ("IsLowercaseCharactersRequired", "lowercase"),
            ("IsUppercaseCharactersRequired", "uppercase"),
            ("IsNumericCharactersRequired", "numeric"),
            ("IsSpecialCharactersRequired", "special"),
        ):
            if not _is_truthy(_field(policy, field_name)):
                problems.append(f"sem {label}")
        if problems:
            findings.append(
                _finding(name, "média", "política de senha OCI fraca", detail=", ".join(problems))
            )
    return _report(len(policies), findings)


def audit_oci_audit_retention(export: Any, min_days: int = 365) -> dict[str, Any]:
    """Detecta retenção de audit log OCI abaixo do mínimo em export.

    Entrada: dict de configuração (``OCI Audit``) ou lista com um item.
    Achado para ``retentionPeriodDays`` menor que ``min_days``
    (padrão: 365 dias).
    """
    configs = _records(export, "AuditConfiguration", "Configurations")
    findings = []
    for config in configs:
        days = _field(config, "RetentionPeriodDays", "retentionPeriodDays")
        try:
            days_n = int(days) if days is not None else None
        except (TypeError, ValueError):
            days_n = None
        if days_n is None or days_n < min_days:
            findings.append(
                _finding(
                    _resource_id(config, "CompartmentId", "Id"),
                    "média",
                    "retenção de audit log OCI abaixo do mínimo",
                    f"retention_days={days_n if days_n is not None else '?'} min={min_days}",
                )
            )
    return _report(len(configs), findings)
