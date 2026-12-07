"""Importação de achados de scanners de código e IaC (grupo I, lote I02).

Importa e normaliza relatórios exportados de scanners de segurança de
código, dependências e infraestrutura como código (Checkov, tfsec,
Terrascan, KICS, Trivy, Sentinel, Snyk, Dependabot, Renovate, OSV,
SonarQube, secret scanning do GitHub, linters e SAST), além de detectar
dependency confusion, typosquatting e segredos no histórico Git.

Tudo aqui é offline e só biblioteca padrão: os relatórios entram como
estruturas ou texto já fornecidos pelo operador; nenhuma função faz
requisição de rede nem executa conteúdo de entrada. A entrada nunca é
mutada.

Limitação LGPD: este módulo só analisa relatórios e repositórios
fornecidos pelo operador. Não correlaciona pessoas, não busca dados
pessoais e não faz doxxing. Valores de segredos nunca são devolvidos:
no máximo o hash SHA-256 do valor, o tipo e a localização.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Iterable

from ..errors import ValidationError

__all__ = [
    "import_checkov_results",
    "import_tfsec_results",
    "import_terrascan_results",
    "import_kics_results",
    "import_trivy_config_results",
    "import_sentinel_results",
    "import_trivy_fs_results",
    "import_snyk_results",
    "import_dependabot_alerts",
    "import_renovate_reports",
    "import_osv_results",
    "import_sonarqube_issues",
    "import_github_secret_scanning",
    "import_pylint_results",
    "import_ruff_results",
    "import_mypy_results",
    "import_clippy_results",
    "import_golangci_results",
    "import_rubocop_results",
    "import_brakeman_results",
    "import_spotbugs_results",
    "import_pmd_results",
    "import_detekt_results",
    "import_phpstan_results",
    "import_psalm_results",
    "import_swiftlint_results",
    "import_coverity_results",
    "import_fortify_results",
    "import_veracode_results",
    "import_checkmarx_results",
    "detect_dependency_confusion",
    "detect_typosquat_packages",
    "audit_git_history_secrets",
    "import_gitleaks_results",
    "import_trufflehog_results",
    "import_detect_secrets_results",
]

_MAX_INPUT_BYTES = 32 * 1024 * 1024
_MAX_FINDINGS = 100_000
_MAX_TEXT = 4096

# Severidades canônicas: critical, high, medium, low, info, unknown.
_SEVERITY_ALIASES = {
    "critical": "critical", "crit": "critical", "blocker": "critical",
    "high": "high", "error": "high", "fatal": "high",
    "medium": "medium", "major": "medium", "warning": "medium",
    "warn": "medium", "moderate": "medium",
    "low": "low", "minor": "low",
    "info": "info", "informational": "info", "note": "info", "none": "info",
    "unknown": "unknown",
}
_NUMERIC_SEVERITY = ((4.5, "critical"), (3.5, "high"), (2.5, "medium"),
                     (1.5, "low"), (0.5, "info"))


def _clean(text: Any, limit: int = _MAX_TEXT) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text or ""))[:limit]


def _to_int(value: Any) -> int | None:
    """Inteiro de ``value`` ou None quando não for número."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_float(value: Any) -> float | None:
    """Float de ``value`` ou None quando não for número."""
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _as_text(data: Any) -> str:
    """Entrada de texto/bytes como str, com limite de tamanho."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if len(raw) > _MAX_INPUT_BYTES:
            raise ValidationError("entrada maior que o limite de 32 MiB")
        return raw.decode("utf-8", "replace")
    if isinstance(data, str):
        if len(data.encode("utf-8", "replace")) > _MAX_INPUT_BYTES:
            raise ValidationError("entrada maior que o limite de 32 MiB")
        return data
    raise ValidationError("entrada deve ser texto, bytes ou estrutura JSON")


def _load_json(data: Any) -> Any:
    """JSON aceito como dict/list, texto JSON ou bytes JSON."""
    if isinstance(data, (dict, list)):
        return data
    text = _as_text(data)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"JSON inválido: {exc}") from exc


def _load_xml(data: Any) -> ET.Element:
    """XML aceito como texto/bytes ou elemento já parseado."""
    if isinstance(data, ET.Element):
        return data
    text = _as_text(data)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"XML inválido: {exc}") from exc


def _normalize_severity(value: Any) -> str:
    """Normaliza severidades de várias ferramentas para o vocabulário canônico."""
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "unknown"
    if isinstance(value, (int, float)):
        for threshold, label in _NUMERIC_SEVERITY:
            if value >= threshold:
                return label
        return "info"
    text = str(value).strip().lower()
    if text in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[text]
    number = _to_float(text)
    if number is not None:
        return _normalize_severity(number)
    if text in ("1", "2", "3", "4", "5"):
        return _normalize_severity(int(text))
    return "unknown"


def _cvss_severity(score: Any) -> str:
    """Severidade canônica a partir de um escore CVSS 0-10."""
    value = _to_float(score)
    if value is None:
        return "unknown"
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0.0:
        return "low"
    return "info"


def _hash_secret(value: Any) -> str:
    """Hash SHA-256 de um valor sensível (o valor nunca é devolvido)."""
    if value is None:
        return ""
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()


def _finding(
    tool: str,
    rule_id: Any,
    severity: Any,
    title: Any,
    message: Any = "",
    *,
    resource: Any = "",
    file: Any = "",
    line: Any = None,
    package: Any = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Um achado normalizado, com as chaves sempre presentes."""
    out: dict[str, Any] = {
        "tool": tool,
        "rule_id": _clean(rule_id, 200),
        "severity": _normalize_severity(severity),
        "title": _clean(title, 500),
        "message": _clean(message),
        "resource": _clean(resource, 500),
        "file": _clean(file, 1000),
        "line": _to_int(line),
        "package": _clean(package, 300),
    }
    if extra:
        out["extra"] = extra
    return out


def _summarize(tool: str, findings: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    """Envelope padrão: total, contagem por severidade e achados."""
    counts = Counter(item["severity"] for item in findings)
    out: dict[str, Any] = {
        "tool": tool,
        "total": len(findings),
        "by_severity": {
            label: counts.get(label, 0)
            for label in ("critical", "high", "medium", "low", "info", "unknown")
        },
        "findings": findings,
    }
    out.update(extra)
    return out


def _as_list(data: Any, *keys: str) -> list[Any]:
    """Lista de itens: a própria lista, ou o conteúdo de uma das chaves."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def _iter_records(data: Any, *keys: str) -> Iterable[dict[str, Any]]:
    """Itens dict de uma lista, ignorando itens que não são dict."""
    items = _as_list(data, *keys)
    if len(items) > _MAX_FINDINGS:
        raise ValidationError(f"mais de {_MAX_FINDINGS} registros na entrada")
    for item in items:
        if isinstance(item, dict):
            yield item


def _line_range(value: Any) -> int | None:
    """Primeira linha de um intervalo [início, fim] ou de um número."""
    if isinstance(value, (list, tuple)) and value:
        return _to_int(value[0])
    return _to_int(value)


# ---------------------------------------------------------------------------
# Scanners de IaC


def import_checkov_results(data: Any) -> dict[str, Any]:
    """Importa achados Checkov e normaliza severidade e recurso.

    Aceita o JSON do Checkov (``results.failed_checks`` / ``passed_checks``)
    como dict, texto ou bytes. Cada achado traz check_id, nome, arquivo,
    linha, recurso e severidade (quando ausente, ``unknown``).
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Checkov deve ser um objeto JSON")
    results = parsed.get("results") if isinstance(parsed.get("results"), dict) else {}
    findings = []
    for check in _iter_records(results, "failed_checks"):
        line_range = check.get("file_line_range")
        findings.append(_finding(
            "checkov", check.get("check_id"), check.get("severity"),
            check.get("check_name") or check.get("check_id"),
            check.get("guideline") or "",
            resource=check.get("resource"),
            file=check.get("file_path"),
            line=_line_range(line_range),
            extra={"check_type": _clean(check.get("check_type"), 100),
                   "file_abs_path": _clean(check.get("file_abs_path"), 1000)},
        ))
    summary = parsed.get("summary") if isinstance(parsed.get("summary"), dict) else {}
    passed = _to_int(summary.get("passed")) if summary else None
    return _summarize("checkov", findings,
                      passed=passed if passed is not None else len(_as_list(results, "passed_checks")))


def import_tfsec_results(data: Any) -> dict[str, Any]:
    """Importa achados tfsec e normaliza severidade e recurso.

    Aceita o JSON do tfsec (``results``) como dict, texto ou bytes. Cada
    achado traz rule_id, descrição, arquivo, linha, recurso e severidade.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório tfsec deve ser um objeto JSON")
    findings = []
    for item in _iter_records(parsed, "results"):
        location = item.get("location") if isinstance(item.get("location"), dict) else {}
        findings.append(_finding(
            "tfsec", item.get("rule_id"), item.get("severity"),
            item.get("rule_description") or item.get("rule_id"),
            item.get("resolution") or item.get("impact") or "",
            resource=item.get("resource"),
            file=location.get("filename"),
            line=location.get("start_line"),
            extra={"provider": _clean(item.get("rule_provider"), 100),
                   "service": _clean(item.get("service"), 100),
                   "status": _clean(item.get("status"), 50),
                   "link": _clean(item.get("link"), 500)},
        ))
    return _summarize("tfsec", findings)


def import_terrascan_results(data: Any) -> dict[str, Any]:
    """Importa achados Terrascan e normaliza severidade e recurso.

    Aceita o JSON do Terrascan (``results.violations``) como dict, texto
    ou bytes. Cada achado traz rule_id, nome, arquivo, linha, recurso e
    severidade.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Terrascan deve ser um objeto JSON")
    results = parsed.get("results") if isinstance(parsed.get("results"), dict) else {}
    findings = []
    for item in _iter_records(results, "violations"):
        findings.append(_finding(
            "terrascan", item.get("rule_id"), item.get("severity"),
            item.get("rule_name") or item.get("rule_id"),
            item.get("description") or "",
            resource=item.get("resource_name"),
            file=item.get("file"),
            line=item.get("line"),
            extra={"resource_type": _clean(item.get("resource_type"), 200),
                   "category": _clean(item.get("category"), 100),
                   "module": _clean(item.get("module_name"), 200)},
        ))
    return _summarize("terrascan", findings)


def import_kics_results(data: Any) -> dict[str, Any]:
    """Importa achados KICS e normaliza severidade e recurso.

    Aceita o JSON do KICS (``queries`` com ``files``) como dict, texto ou
    bytes. Cada arquivo afetado vira um achado com query_id, severidade,
    arquivo e linha.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório KICS deve ser um objeto JSON")
    findings = []
    for query in _iter_records(parsed, "queries"):
        for affected in _iter_records(query, "files"):
            findings.append(_finding(
                "kics", query.get("query_id"), query.get("severity"),
                query.get("query_name") or query.get("query_id"),
                affected.get("issue_type") or "",
                resource=affected.get("resource") or affected.get("resource_name"),
                file=affected.get("file_name"),
                line=affected.get("line"),
                extra={"category": _clean(query.get("category"), 100),
                       "platform": _clean(query.get("platform"), 100),
                       "expected": _clean(affected.get("expected_value"), 500),
                       "actual": _clean(affected.get("actual_value"), 500)},
            ))
    return _summarize("kics", findings)


def _trivy_misconfig_finding(item: dict[str, Any], target: Any, tool: str) -> dict[str, Any]:
    """Um achado de misconfig do Trivy (config ou filesystem)."""
    cause = item.get("Cause") if isinstance(item.get("Cause"), dict) else {}
    return _finding(
        tool, item.get("ID"), item.get("Severity"),
        item.get("Title") or item.get("ID"),
        item.get("Message") or item.get("Description") or "",
        resource=cause.get("Resource"),
        file=cause.get("Metadata", {}).get("filepath") if isinstance(cause.get("Metadata"), dict) else target,
        line=(cause.get("Metadata", {}).get("startline") if isinstance(cause.get("Metadata"), dict) else None)
        or cause.get("StartLine"),
        extra={"type": _clean(item.get("Type"), 100),
               "provider": _clean(cause.get("Provider"), 100),
               "service": _clean(cause.get("Service"), 100),
               "status": _clean(item.get("Status"), 50),
               "target": _clean(target, 1000)},
    )


def import_trivy_config_results(data: Any) -> dict[str, Any]:
    """Importa achados Trivy config e normaliza severidade e recurso.

    Aceita o JSON do ``trivy config`` (``Results[].Misconfigurations``)
    como dict, texto ou bytes.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Trivy config deve ser um objeto JSON")
    findings = []
    for result in _iter_records(parsed, "Results"):
        target = result.get("Target")
        for item in _iter_records(result, "Misconfigurations"):
            findings.append(_trivy_misconfig_finding(item, target, "trivy-config"))
    return _summarize("trivy-config", findings,
                      artifact=_clean(parsed.get("ArtifactName"), 500))


def import_sentinel_results(data: Any) -> dict[str, Any]:
    """Importa achados HashiCorp Sentinel de policy-as-code.

    Aceita o JSON do ``sentinel apply`` (``policies`` com resultado e
    violações, ou ``results``/``violations``) como dict, texto ou bytes.
    Cada política reprovada vira um achado; políticas aprovadas são
    contadas em ``passed``.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Sentinel deve ser um objeto JSON")
    findings = []
    passed = 0
    for policy in _iter_records(parsed, "policies", "results"):
        name = policy.get("name") or policy.get("policy") or "policy"
        result = policy.get("result")
        if result is True or str(result).lower() in ("pass", "passed", "true"):
            passed += 1
            continue
        violations = _as_list(policy, "violations", "rules")
        if not violations:
            findings.append(_finding(
                "sentinel", name, "medium", f"política {name} reprovada",
                _clean(policy.get("message") or policy.get("error") or ""),
            ))
            continue
        for violation in violations:
            if isinstance(violation, dict):
                findings.append(_finding(
                    "sentinel", violation.get("rule") or name,
                    violation.get("severity") or "medium",
                    violation.get("message") or f"violação da política {name}",
                    _clean(violation.get("detail") or ""),
                    resource=violation.get("resource"),
                    extra={"policy": _clean(name, 200)},
                ))
            else:
                findings.append(_finding(
                    "sentinel", name, "medium",
                    f"violação da política {name}", _clean(violation),
                    extra={"policy": _clean(name, 200)},
                ))
    for violation in _iter_records(parsed, "violations"):
        findings.append(_finding(
            "sentinel", violation.get("rule") or violation.get("policy"),
            violation.get("severity") or "medium",
            violation.get("message") or "violação Sentinel",
            _clean(violation.get("detail") or ""),
            resource=violation.get("resource"),
        ))
    return _summarize("sentinel", findings, passed=passed)


def import_trivy_fs_results(data: Any) -> dict[str, Any]:
    """Importa achados Trivy filesystem e normaliza severidade.

    Aceita o JSON do ``trivy fs`` (``Results[]`` com ``Vulnerabilities``
    e/ou ``Misconfigurations``) como dict, texto ou bytes. Vulnerabilidades
    trazem pacote, versões instalada/corrigida e severidade.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Trivy fs deve ser um objeto JSON")
    findings = []
    for result in _iter_records(parsed, "Results"):
        target = result.get("Target")
        for vuln in _iter_records(result, "Vulnerabilities"):
            severity = vuln.get("Severity")
            cvss = vuln.get("CVSS") if isinstance(vuln.get("CVSS"), dict) else {}
            if not severity and cvss:
                for vendor in cvss.values():
                    if isinstance(vendor, dict) and vendor.get("V3Score") is not None:
                        severity = _cvss_severity(vendor.get("V3Score"))
                        break
            findings.append(_finding(
                "trivy-fs", vuln.get("VulnerabilityID"), severity,
                vuln.get("Title") or vuln.get("VulnerabilityID"),
                vuln.get("Description") or "",
                file=target,
                package=vuln.get("PkgName"),
                extra={"installed_version": _clean(vuln.get("InstalledVersion"), 100),
                       "fixed_version": _clean(vuln.get("FixedVersion"), 100),
                       "target": _clean(target, 1000),
                       "status": _clean(vuln.get("Status"), 50),
                       "primary_url": _clean(vuln.get("PrimaryURL"), 500)},
            ))
        for item in _iter_records(result, "Misconfigurations"):
            findings.append(_trivy_misconfig_finding(item, target, "trivy-fs"))
    return _summarize("trivy-fs", findings,
                      artifact=_clean(parsed.get("ArtifactName"), 500))


# ---------------------------------------------------------------------------
# Scanners de dependências e vulnerabilidades


def import_snyk_results(data: Any) -> dict[str, Any]:
    """Importa achados Snyk e normaliza severidade e pacote.

    Aceita o JSON do Snyk (``vulnerabilities``) como dict, texto ou bytes.
    Cada achado traz id, título, pacote, versão, correção disponível e
    severidade (ou derivada do CVSS).
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Snyk deve ser um objeto JSON")
    findings = []
    for vuln in _iter_records(parsed, "vulnerabilities", "issues"):
        severity = vuln.get("severity")
        cvss = vuln.get("cvssDetails") if isinstance(vuln.get("cvssDetails"), dict) else {}
        if not severity and cvss.get("cvssV3BaseScore") is not None:
            severity = _cvss_severity(cvss.get("cvssV3BaseScore"))
        identifiers = vuln.get("identifiers") if isinstance(vuln.get("identifiers"), dict) else {}
        cves = identifiers.get("CVE") or []
        findings.append(_finding(
            "snyk", vuln.get("id"), severity,
            vuln.get("title") or vuln.get("id"),
            _clean(vuln.get("description") or ""),
            package=vuln.get("packageName") or vuln.get("name"),
            extra={"version": _clean(vuln.get("version"), 100),
                   "fixed_in": [str(v) for v in (vuln.get("fixedIn") or [])][:10],
                   "cve": [str(c) for c in cves][:10] if isinstance(cves, list) else [],
                   "from": [str(p) for p in (vuln.get("from") or [])][:10],
                   "is_upgradable": bool(vuln.get("isUpgradable")),
                   "is_patchable": bool(vuln.get("isPatchable"))},
        ))
    return _summarize("snyk", findings,
                      project=_clean(parsed.get("projectName"), 300),
                      ok=bool(parsed.get("ok")) if "ok" in parsed else None)


def import_dependabot_alerts(data: Any) -> dict[str, Any]:
    """Importa alertas Dependabot exportados e normaliza severidade.

    Aceita a lista de alertas da API do GitHub (ou ``{"alerts": [...]}``)
    como list/dict, texto ou bytes. Cada alerta traz pacote, ecossistema,
    manifesto, estado e severidade (do advisory ou da vulnerabilidade).
    """
    parsed = _load_json(data)
    items = _as_list(parsed, "alerts")
    if not isinstance(parsed, (list, dict)) or (isinstance(parsed, dict) and not items and "alerts" not in parsed):
        raise ValidationError("alertas Dependabot devem ser uma lista ou objeto com 'alerts'")
    findings = []
    for alert in _iter_records(parsed, "alerts"):
        dependency = alert.get("dependency") if isinstance(alert.get("dependency"), dict) else {}
        package = dependency.get("package") if isinstance(dependency.get("package"), dict) else {}
        advisory = alert.get("security_advisory") if isinstance(alert.get("security_advisory"), dict) else {}
        vuln = alert.get("security_vulnerability") if isinstance(alert.get("security_vulnerability"), dict) else {}
        severity = advisory.get("severity") or vuln.get("severity")
        cve = advisory.get("cve_id") or ""
        if not cve:
            identifiers = advisory.get("identifiers") if isinstance(advisory.get("identifiers"), list) else []
            for ident in identifiers:
                if isinstance(ident, dict) and ident.get("type") == "CVE":
                    cve = ident.get("value") or ""
                    break
        findings.append(_finding(
            "dependabot", cve or advisory.get("ghsa_id") or str(alert.get("number") or ""),
            severity, advisory.get("summary") or f"alerta Dependabot #{alert.get('number')}",
            _clean(advisory.get("description") or ""),
            package=package.get("name"),
            extra={"number": _to_int(alert.get("number")),
                   "state": _clean(alert.get("state"), 50),
                   "ecosystem": _clean(package.get("ecosystem"), 100),
                   "manifest_path": _clean(dependency.get("manifest_path"), 500),
                   "scope": _clean(dependency.get("scope"), 50),
                   "vulnerable_range": _clean(vuln.get("vulnerable_version_range"), 200),
                   "first_patched": _clean(vuln.get("first_patched_version"), 100),
                   "created_at": _clean(alert.get("created_at"), 100),
                   "dismissed": bool(alert.get("dismissed_at"))},
        ))
    return _summarize("dependabot", findings)


def import_renovate_reports(data: Any) -> dict[str, Any]:
    """Importa relatórios Renovate e sinaliza dependências desatualizadas.

    Aceita a lista de dependências do Renovate (ou ``{"dependencies":
    [...]}``) com ``depName``, ``currentVersion``, ``newVersion`` e
    ``updateType``. Todas as dependências são listadas; as desatualizadas
    viram achado (``major`` severidade média, as demais baixa) e as
    atualizadas, severidade info.
    """
    parsed = _load_json(data)
    items = _as_list(parsed, "dependencies", "updates")
    if not isinstance(parsed, (list, dict)):
        raise ValidationError("relatório Renovate deve ser uma lista ou objeto JSON")
    findings = []
    for dep in _iter_records(parsed, "dependencies", "updates"):
        current = dep.get("currentVersion")
        new = dep.get("newVersion")
        if current is None and new is None:
            continue
        outdated = new is not None and str(new) != str(current)
        update_type = str(dep.get("updateType") or "").lower()
        severity = "medium" if update_type == "major" else ("low" if outdated else "info")
        findings.append(_finding(
            "renovate", dep.get("depName"), severity,
            f"{dep.get('depName')}: {current} -> {new}" if outdated else f"{dep.get('depName')} atualizado",
            _clean(dep.get("updateType") or ""),
            package=dep.get("depName"),
            extra={"current_version": _clean(current, 100),
                   "new_version": _clean(new, 100),
                   "update_type": _clean(dep.get("updateType"), 50),
                   "datasource": _clean(dep.get("datasource"), 100),
                   "package_file": _clean(dep.get("packageFile"), 500),
                   "outdated": outdated},
        ))
    return _summarize("renovate", findings)


def import_osv_results(data: Any) -> dict[str, Any]:
    """Importa achados OSV-Scanner e normaliza vulnerabilidades.

    Aceita o JSON do OSV-Scanner (``results[].packages[].vulnerabilities``)
    como dict, texto ou bytes. Cada vulnerabilidade traz id (OSV/CVE),
    pacote, ecossistema e severidade (de ``database_specific`` ou CVSS).
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório OSV-Scanner deve ser um objeto JSON")
    findings = []
    for result in _iter_records(parsed, "results"):
        for package in _iter_records(result, "packages"):
            info = package.get("package") if isinstance(package.get("package"), dict) else {}
            for vuln in _iter_records(package, "vulnerabilities"):
                severity = None
                specific = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
                if specific.get("severity"):
                    severity = specific.get("severity")
                if not severity:
                    for entry in vuln.get("severity") or []:
                        if isinstance(entry, dict) and entry.get("type", "").startswith("CVSS"):
                            severity = _cvss_severity(entry.get("score"))
                            break
                findings.append(_finding(
                    "osv", vuln.get("id"), severity,
                    vuln.get("summary") or vuln.get("id"),
                    vuln.get("details") or "",
                    package=info.get("name"),
                    extra={"ecosystem": _clean(info.get("ecosystem"), 100),
                           "version": _clean(info.get("version"), 100),
                           "aliases": [str(a) for a in (vuln.get("aliases") or [])][:10],
                           "published": _clean(vuln.get("published"), 100),
                           "modified": _clean(vuln.get("modified"), 100)},
                ))
    return _summarize("osv", findings)


def import_sonarqube_issues(data: Any) -> dict[str, Any]:
    """Importa issues SonarQube exportadas e normaliza severidade.

    Aceita o JSON da API ``/api/issues/search`` (``issues``) como dict,
    texto ou bytes. Severidades SonarQube: BLOCKER→critical,
    CRITICAL→high, MAJOR→medium, MINOR→low, INFO→info.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("issues SonarQube devem ser um objeto JSON")
    _SONAR = {"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium",
              "MINOR": "low", "INFO": "info"}
    findings = []
    for issue in _iter_records(parsed, "issues"):
        component = issue.get("component") if isinstance(issue.get("component"), dict) else {}
        path = component.get("path") or component.get("key") or ""
        severity = _SONAR.get(str(issue.get("severity") or "").upper(),
                              _normalize_severity(issue.get("severity")))
        findings.append(_finding(
            "sonarqube", issue.get("rule"), severity,
            issue.get("message") or issue.get("rule"),
            _clean(issue.get("message") or ""),
            file=path,
            line=issue.get("line"),
            extra={"key": _clean(issue.get("key"), 200),
                   "type": _clean(issue.get("type"), 100),
                   "status": _clean(issue.get("status"), 50),
                   "project": _clean(issue.get("project"), 300),
                   "effort": _clean(issue.get("effort"), 50),
                   "tags": [str(t) for t in (issue.get("tags") or [])][:20]},
        ))
    return _summarize("sonarqube", findings)


def import_github_secret_scanning(data: Any) -> dict[str, Any]:
    """Importa alertas de secret scanning do GitHub exportados.

    Aceita a lista de alertas da API (ou ``{"alerts": [...]}``) como
    list/dict, texto ou bytes. O valor do segredo nunca é devolvido: só
    tipo, validade, estado, resolução e localização. Se o export trouxer
    um campo com o segredo, só o hash SHA-256 é registrado.
    """
    parsed = _load_json(data)
    items = _as_list(parsed, "alerts")
    if not isinstance(parsed, (list, dict)):
        raise ValidationError("alertas de secret scanning devem ser uma lista ou objeto JSON")
    findings = []
    for alert in _iter_records(parsed, "alerts"):
        locations = alert.get("locations") if isinstance(alert.get("locations"), list) else []
        first = locations[0] if locations and isinstance(locations[0], dict) else {}
        details = first.get("details") if isinstance(first.get("details"), dict) else {}
        secret_value = alert.get("secret")
        findings.append(_finding(
            "github-secret-scanning", alert.get("secret_type"), "high",
            f"segredo {alert.get('secret_type_display_name') or alert.get('secret_type')} detectado",
            _clean(alert.get("resolution") or ""),
            file=details.get("path"),
            line=details.get("start_line"),
            extra={"number": _to_int(alert.get("number")),
                   "state": _clean(alert.get("state"), 50),
                   "validity": _clean(alert.get("validity"), 50),
                   "secret_type": _clean(alert.get("secret_type"), 200),
                   "secret_hash": _hash_secret(secret_value) if secret_value else "",
                   "repository": _clean((alert.get("repository") or {}).get("full_name")
                                        if isinstance(alert.get("repository"), dict) else "", 300),
                   "created_at": _clean(alert.get("created_at"), 100),
                   "locations": len(locations)},
        ))
    return _summarize("github-secret-scanning", findings)


# ---------------------------------------------------------------------------
# Linters


_PYLINT_TEXT_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s*(?P<code>[A-Z]\d+)"
    r"(?:\s*\((?P<symbol>[^)]+)\))?:\s*(?P<message>.*)$"
)
_PYLINT_SEVERITY = {"E": "high", "F": "high", "W": "medium", "R": "low", "C": "low", "I": "info"}


def import_pylint_results(data: Any) -> dict[str, Any]:
    """Importa achados Pylint e normaliza severidade e arquivo.

    Aceita JSON (lista de achados) ou texto no formato
    ``arquivo:linha:coluna: CÓDIGO (símbolo): mensagem``. Erros e fatais
    viram severidade alta; warnings, média; o resto, baixa.
    """
    if isinstance(data, (dict, list)):
        parsed = data
    else:
        text = _as_text(data).strip()
        if text.startswith(("[", "{")):
            parsed = _load_json(text)
        else:
            findings = []
            for line in text.splitlines():
                match = _PYLINT_TEXT_RE.match(line.strip())
                if not match:
                    continue
                code = match.group("code")
                findings.append(_finding(
                    "pylint", code,
                    _PYLINT_SEVERITY.get(code[:1], "low"),
                    f"{code} ({match.group('symbol') or code})",
                    match.group("message"),
                    file=match.group("file"),
                    line=match.group("line"),
                    extra={"column": _to_int(match.group("col")),
                           "symbol": _clean(match.group("symbol"), 200)},
                ))
            return _summarize("pylint", findings)
    findings = []
    for item in _iter_records(parsed, "results"):
        code = str(item.get("message-id") or item.get("code") or "")
        kind = str(item.get("type") or "").lower()
        severity = {"error": "high", "fatal": "high", "warning": "medium"}.get(kind)
        if severity is None:
            severity = _PYLINT_SEVERITY.get(code[:1], "low")
        findings.append(_finding(
            "pylint", code, severity,
            f"{code} ({item.get('symbol') or code})",
            item.get("message") or "",
            file=item.get("path"),
            line=item.get("line"),
            extra={"symbol": _clean(item.get("symbol"), 200),
                   "module": _clean(item.get("module"), 200),
                   "column": _to_int(item.get("column")),
                   "obj": _clean(item.get("obj"), 200)},
        ))
    return _summarize("pylint", findings)


_RUFF_SEVERITY = {"S": "high", "B": "medium", "F": "medium", "E": "low",
                  "W": "low", "A": "low", "C": "low", "N": "low", "D": "info",
                  "I": "info", "T": "medium", "UP": "low", "RUF": "low"}


def import_ruff_results(data: Any) -> dict[str, Any]:
    """Importa achados Ruff e normaliza severidade e arquivo.

    Aceita o JSON do Ruff (lista de achados com ``code``, ``filename`` e
    ``location``) como list/dict, texto ou bytes. Códigos de segurança
    (S) viram severidade alta.
    """
    parsed = _load_json(data)
    findings = []
    for item in _iter_records(parsed, "results"):
        code = str(item.get("code") or "")
        location = item.get("location") if isinstance(item.get("location"), dict) else {}
        prefix = re.split(r"\d", code, maxsplit=1)[0] if code else ""
        severity = item.get("severity") or _RUFF_SEVERITY.get(prefix, "low")
        findings.append(_finding(
            "ruff", code, severity,
            f"{code}: {item.get('message') or code}",
            item.get("message") or "",
            file=item.get("filename"),
            line=location.get("row"),
            extra={"column": _to_int(location.get("column")),
                   "url": _clean(item.get("url"), 500),
                   "fixable": bool((item.get("fix") or {}).get("applicability"))
                   if isinstance(item.get("fix"), dict) else False},
        ))
    return _summarize("ruff", findings)


_MYPY_TEXT_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+)(?::(?P<col>\d+))?:\s*"
    r"(?P<level>error|warning|note):\s*(?P<message>.*?)(?:\s*\[(?P<code>[^\]]+)\])?\s*$"
)


def import_mypy_results(data: Any) -> dict[str, Any]:
    """Importa achados mypy e normaliza erro e arquivo.

    Aceita texto (``arquivo:linha: error: mensagem [código]``), JSONL ou
    JSON (lista de achados). Erros viram severidade alta; warnings,
    média; notes, info.
    """
    if isinstance(data, (dict, list)):
        parsed = data
    else:
        text = _as_text(data).strip()
        if text.startswith(("[", "{")):
            parsed = _load_json(text)
        else:
            findings = []
            for line in text.splitlines():
                match = _MYPY_TEXT_RE.match(line.strip())
                if not match:
                    continue
                level = match.group("level")
                severity = {"error": "high", "warning": "medium", "note": "info"}[level]
                findings.append(_finding(
                    "mypy", match.group("code") or level, severity,
                    match.group("message"),
                    match.group("message"),
                    file=match.group("file"),
                    line=match.group("line"),
                    extra={"column": _to_int(match.group("col")), "level": level},
                ))
            return _summarize("mypy", findings)
    findings = []
    for item in _iter_records(parsed, "results"):
        if isinstance(item, dict) and "message" in item and "file" in item:
            level = str(item.get("severity") or "error").lower()
            severity = {"error": "high", "warning": "medium", "note": "info"}.get(level, "medium")
            findings.append(_finding(
                "mypy", item.get("code") or level, severity,
                item.get("message") or "",
                item.get("message") or "",
                file=item.get("file"),
                line=item.get("line"),
                extra={"column": _to_int(item.get("column")), "level": level},
            ))
    return _summarize("mypy", findings)


def import_clippy_results(data: Any) -> dict[str, Any]:
    """Importa achados Clippy e normaliza severidade e arquivo.

    Aceita o JSON do ``cargo clippy --message-format=json`` (linhas JSON
    com ``reason == "compiler-message"``) como texto JSONL, lista ou
    dict. Warnings viram severidade média; erros, alta.
    """
    if isinstance(data, (dict, list)):
        parsed: Any = data
    else:
        text = _as_text(data).strip()
        if text.startswith("["):
            parsed = _load_json(text)
        else:
            # JSONL: cada linha é um objeto JSON (um único objeto também vale).
            parsed = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValidationError(f"linha JSONL do Clippy inválida: {exc}") from exc
    items: list[Any] = []
    if isinstance(parsed, dict):
        items = _as_list(parsed, "results", "messages")
    elif isinstance(parsed, list):
        items = parsed
    findings = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("reason") not in (None, "compiler-message"):
            continue
        message = item.get("message") if isinstance(item.get("message"), dict) else {}
        if not message:
            continue
        level = str(message.get("level") or "").lower()
        if level not in ("warning", "error", "note", "help"):
            continue
        spans = message.get("spans") if isinstance(message.get("spans"), list) else []
        primary = next((s for s in spans if isinstance(s, dict) and s.get("is_primary")), None)
        span = primary or (spans[0] if spans and isinstance(spans[0], dict) else {})
        code = message.get("code") if isinstance(message.get("code"), dict) else {}
        severity = {"error": "high", "warning": "medium", "note": "info"}.get(level, "low")
        findings.append(_finding(
            "clippy", code.get("code") or level, severity,
            message.get("message") or "",
            message.get("message") or "",
            file=span.get("file_name"),
            line=span.get("line_start"),
            extra={"rendered": _clean(message.get("rendered"), 1000)[:200] if message.get("rendered") else "",
                   "column": _to_int(span.get("column_start"))},
        ))
    return _summarize("clippy", findings)


def import_golangci_results(data: Any) -> dict[str, Any]:
    """Importa achados golangci-lint e normaliza severidade e arquivo.

    Aceita o JSON do golangci-lint (``Issues`` com ``FromLinter``,
    ``Text``, ``Severity`` e ``Pos``) como dict, texto ou bytes.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório golangci-lint deve ser um objeto JSON")
    findings = []
    for issue in _iter_records(parsed, "Issues"):
        pos = issue.get("Pos") if isinstance(issue.get("Pos"), dict) else {}
        severity = issue.get("Severity")
        if not severity:
            severity = "high" if str(issue.get("FromLinter") or "").lower() in ("govet", "staticcheck") else "medium"
        findings.append(_finding(
            "golangci-lint", issue.get("FromLinter"), severity,
            issue.get("Text") or issue.get("FromLinter"),
            issue.get("Text") or "",
            file=pos.get("Filename"),
            line=pos.get("Line"),
            extra={"column": _to_int(pos.get("Column")),
                   "source_lines": [_clean(s, 500) for s in (issue.get("SourceLines") or [])][:3]},
        ))
    return _summarize("golangci-lint", findings)


_RUBOCOP_SEVERITY = {"fatal": "high", "error": "high", "warning": "medium",
                     "convention": "low", "refactor": "low", "info": "info"}


def import_rubocop_results(data: Any) -> dict[str, Any]:
    """Importa achados RuboCop e normaliza severidade e arquivo.

    Aceita o JSON do RuboCop (``files[].offenses``) como dict, texto ou
    bytes. Cada ofensa traz cop, severidade, arquivo e linha.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório RuboCop deve ser um objeto JSON")
    findings = []
    for entry in _iter_records(parsed, "files"):
        for offense in _iter_records(entry, "offenses"):
            location = offense.get("location") if isinstance(offense.get("location"), dict) else {}
            findings.append(_finding(
                "rubocop", offense.get("cop_name"), _RUBOCOP_SEVERITY.get(
                    str(offense.get("severity") or "").lower(), "low"),
                offense.get("message") or offense.get("cop_name"),
                offense.get("message") or "",
                file=entry.get("path"),
                line=location.get("start_line"),
                extra={"column": _to_int(location.get("start_column")),
                       "correctable": bool(offense.get("correctable"))},
            ))
    summary = parsed.get("summary") if isinstance(parsed.get("summary"), dict) else {}
    return _summarize("rubocop", findings,
                      offense_count=_to_int(summary.get("offense_count")))


# ---------------------------------------------------------------------------
# SAST


def import_brakeman_results(data: Any) -> dict[str, Any]:
    """Importa achados Brakeman e normaliza severidade e arquivo.

    Aceita o JSON do Brakeman (``warnings``) como dict, texto ou bytes.
    A confiança vira severidade: High→high, Medium→medium, Weak→low.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Brakeman deve ser um objeto JSON")
    _CONFIDENCE = {"high": "high", "medium": "medium", "weak": "low"}
    findings = []
    for warning in _iter_records(parsed, "warnings"):
        location = warning.get("location") if isinstance(warning.get("location"), dict) else {}
        findings.append(_finding(
            "brakeman", warning.get("warning_code") or warning.get("warning_type"),
            _CONFIDENCE.get(str(warning.get("confidence") or "").lower(), "medium"),
            warning.get("message") or warning.get("warning_type"),
            warning.get("message") or "",
            file=warning.get("file"),
            line=warning.get("line"),
            extra={"warning_type": _clean(warning.get("warning_type"), 200),
                   "confidence": _clean(warning.get("confidence"), 50),
                   "code": _clean(warning.get("code"), 500),
                   "link": _clean(warning.get("link"), 500),
                   "location_type": _clean(location.get("type"), 100)},
        ))
    return _summarize("brakeman", findings)


def _xml_attr(element: ET.Element, *names: str) -> str:
    """Primeiro atributo presente entre ``names``."""
    for name in names:
        value = element.get(name)
        if value:
            return value
    return ""


def _xml_child_text(element: ET.Element, *tags: str) -> str:
    """Texto do primeiro filho com uma das tags, ou ''."""
    for tag in tags:
        child = element.find(tag)
        if child is not None and child.text:
            return child.text.strip()
    return ""


def import_spotbugs_results(data: Any) -> dict[str, Any]:
    """Importa achados SpotBugs e normaliza severidade e classe.

    Aceita o XML do SpotBugs (``BugCollection/BugInstance``) como texto,
    bytes ou elemento. Prioridade 1→high, 2→medium, 3→low, resto info.
    """
    root = _load_xml(data)
    _PRIORITY = {"1": "high", "2": "medium", "3": "low"}
    findings = []
    for bug in root.iter("BugInstance"):
        class_elem = bug.find("Class")
        source = bug.find("SourceLine")
        findings.append(_finding(
            "spotbugs", bug.get("type"), _PRIORITY.get(bug.get("priority") or "", "info"),
            _xml_child_text(bug, "ShortMessage", "LongMessage") or bug.get("type"),
            _xml_child_text(bug, "LongMessage"),
            resource=_xml_attr(class_elem, "classname") if class_elem is not None else "",
            file=_xml_attr(source, "sourcepath") if source is not None else "",
            line=_xml_attr(source, "start") if source is not None else None,
            extra={"category": _clean(bug.get("category"), 100),
                   "rank": _to_int(bug.get("rank")),
                   "method": _clean(_xml_attr(bug.find("Method"), "name") if bug.find("Method") is not None else "", 200)},
        ))
    return _summarize("spotbugs", findings)


def import_pmd_results(data: Any) -> dict[str, Any]:
    """Importa achados PMD e normaliza severidade e arquivo.

    Aceita o XML do PMD (``pmd/file/violation``) como texto, bytes ou
    elemento. Prioridade 1→high, 2→medium, 3→low, 4/5→info.
    """
    root = _load_xml(data)
    _PRIORITY = {"1": "high", "2": "medium", "3": "low", "4": "info", "5": "info"}
    findings = []
    for file_elem in root.iter("file"):
        for violation in file_elem.iter("violation"):
            findings.append(_finding(
                "pmd", violation.get("rule"), _PRIORITY.get(violation.get("priority") or "", "low"),
                (violation.text or "").strip(),
                (violation.text or "").strip(),
                file=file_elem.get("name"),
                line=violation.get("beginline"),
                extra={"ruleset": _clean(violation.get("ruleset"), 200),
                       "end_line": _to_int(violation.get("endline")),
                       "url": _clean(violation.get("externalInfoUrl"), 500)},
            ))
    return _summarize("pmd", findings)


def import_detekt_results(data: Any) -> dict[str, Any]:
    """Importa achados Detekt e normaliza severidade e arquivo.

    Aceita o XML checkstyle do Detekt (``checkstyle/file/error``) como
    texto, bytes ou elemento. Severidades checkstyle: error→high,
    warning→medium, info→info.
    """
    root = _load_xml(data)
    _SEV = {"error": "high", "warning": "medium", "info": "info"}
    findings = []
    for file_elem in root.iter("file"):
        for error in file_elem.iter("error"):
            findings.append(_finding(
                "detekt", error.get("source"), _SEV.get(
                    str(error.get("severity") or "").lower(), "medium"),
                error.get("message") or error.get("source"),
                error.get("message") or "",
                file=file_elem.get("name"),
                line=error.get("line"),
                extra={"column": _to_int(error.get("column"))},
            ))
    return _summarize("detekt", findings)


def import_phpstan_results(data: Any) -> dict[str, Any]:
    """Importa achados PHPStan e normaliza erro e arquivo.

    Aceita o JSON do PHPStan (``files`` com ``errors``/``messages``) como
    dict, texto ou bytes. Erros sem identificador de severidade viram
    severidade média.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório PHPStan deve ser um objeto JSON")
    findings = []
    files = parsed.get("files") if isinstance(parsed.get("files"), dict) else {}
    for path, entry in files.items():
        if not isinstance(entry, dict):
            continue
        for error in entry.get("errors") or entry.get("messages") or []:
            if not isinstance(error, dict):
                continue
            findings.append(_finding(
                "phpstan", error.get("identifier"), "medium",
                error.get("message") or error.get("identifier"),
                error.get("message") or "",
                file=path,
                line=error.get("line"),
                extra={"tip": _clean(error.get("tip"), 500)},
            ))
    for error in _iter_records(parsed, "errors"):
        message = error if isinstance(error, str) else (error.get("message") if isinstance(error, dict) else "")
        findings.append(_finding("phpstan", "phpstan", "medium", message, message))
    totals = parsed.get("totals") if isinstance(parsed.get("totals"), dict) else {}
    return _summarize("phpstan", findings,
                      errors=_to_int(totals.get("errors")))


def import_psalm_results(data: Any) -> dict[str, Any]:
    """Importa achados Psalm e normaliza erro e arquivo.

    Aceita o JSON do Psalm (lista de issues com ``severity``, ``type`` e
    ``file_path``) como list/dict, texto ou bytes.
    """
    parsed = _load_json(data)
    findings = []
    for issue in _iter_records(parsed, "issues"):
        severity = str(issue.get("severity") or "").lower()
        findings.append(_finding(
            "psalm", issue.get("type") or issue.get("shortcode"),
            {"error": "high", "info": "info"}.get(severity, "medium"),
            issue.get("message") or issue.get("type"),
            issue.get("message") or "",
            file=issue.get("file_path") or issue.get("file_name"),
            line=issue.get("line_from"),
            extra={"shortcode": _clean(issue.get("shortcode"), 200),
                   "error_code": _to_int(issue.get("error_code")),
                   "snippet": _clean(issue.get("snippet"), 500)},
        ))
    return _summarize("psalm", findings)


def import_swiftlint_results(data: Any) -> dict[str, Any]:
    """Importa achados SwiftLint e normaliza severidade e arquivo.

    Aceita o JSON do SwiftLint (lista com ``rule_id``, ``severity``,
    ``file`` e ``line``) como list/dict, texto ou bytes.
    """
    parsed = _load_json(data)
    findings = []
    for item in _iter_records(parsed, "results"):
        severity = str(item.get("severity") or "").lower()
        findings.append(_finding(
            "swiftlint", item.get("rule_id"),
            {"error": "high", "warning": "medium"}.get(severity, "low"),
            item.get("reason") or item.get("rule_id"),
            item.get("reason") or "",
            file=item.get("file"),
            line=item.get("line"),
            extra={"type": _clean(item.get("type"), 100),
                   "character": _to_int(item.get("character"))},
        ))
    return _summarize("swiftlint", findings)


def import_coverity_results(data: Any) -> dict[str, Any]:
    """Importa achados Coverity e normaliza severidade e componente.

    Aceita o JSON do Coverity (``issues`` com ``checker``, ``component``,
    ``file``, ``line`` e ``severity``) como dict, texto ou bytes.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório Coverity deve ser um objeto JSON")
    findings = []
    for issue in _iter_records(parsed, "issues"):
        findings.append(_finding(
            "coverity", issue.get("checker") or issue.get("checkerName"),
            issue.get("severity"),
            issue.get("mainEventDescription") or issue.get("checker"),
            issue.get("mainEventDescription") or "",
            resource=issue.get("component") or issue.get("componentName"),
            file=issue.get("file") or issue.get("filePathname"),
            line=issue.get("line") or issue.get("lineNumber"),
            extra={"cid": _to_int(issue.get("cid")),
                   "function": _clean(issue.get("function") or issue.get("functionDisplayName"), 300),
                   "status": _clean(issue.get("status"), 100),
                   "merge_key": _clean(issue.get("mergeKey"), 200)},
        ))
    return _summarize("coverity", findings)


def import_fortify_results(data: Any) -> dict[str, Any]:
    """Importa achados Fortify SSC e normaliza severidade e categoria.

    Aceita o XML FVDL do Fortify (``Vulnerabilities/Vulnerability``)
    como texto, bytes ou elemento. ``InstanceSeverity`` 0-5 vira a
    severidade canônica (5→critical, 4→high, 3→medium, 2→low).
    """
    root = _load_xml(data)
    findings = []
    for vuln in root.iter("Vulnerability"):
        class_info = vuln.find("ClassInfo")
        instance = vuln.find("InstanceInfo")
        analysis = vuln.find("AnalysisInfo")
        context = analysis.find(".//Context") if analysis is not None else None
        location = context.find("FunctionDeclarationSourceLocation") if context is not None else None
        function = context.find("Function") if context is not None else None
        severity_value = _xml_child_text(instance, "InstanceSeverity") if instance is not None else ""
        category = ""
        subtype = ""
        if class_info is not None:
            category = _xml_child_text(class_info, "Type")
            subtype = _xml_child_text(class_info, "Subtype")
        findings.append(_finding(
            "fortify", _xml_child_text(class_info, "ClassID") if class_info is not None else "",
            _normalize_severity(_to_float(severity_value)),
            f"{category}: {subtype}".strip(": "),
            _clean(_xml_child_text(class_info, "Type") or ""),
            file=_xml_attr(location, "path") if location is not None else "",
            line=_xml_attr(location, "line") if location is not None else None,
            extra={"kingdom": _clean(_xml_child_text(class_info, "Kingdom"), 200),
                   "category": _clean(category, 200),
                   "subtype": _clean(subtype, 200),
                   "confidence": _to_int(_xml_child_text(instance, "Confidence")) if instance is not None else None,
                   "instance_id": _clean(_xml_child_text(instance, "InstanceID"), 200) if instance is not None else "",
                   "function": _clean(function.get("name"), 300) if function is not None else ""},
        ))
    return _summarize("fortify", findings)


def import_veracode_results(data: Any) -> dict[str, Any]:
    """Importa achados Veracode e normaliza severidade e categoria.

    Aceita o XML de relatório detalhado do Veracode (``flaw`` dentro de
    ``staticflaws``) como texto, bytes ou elemento. Severidade 5→critical,
    4→high, 3→medium, 2→low, 1→info.
    """
    root = _load_xml(data)
    findings = []
    for flaw in root.iter("flaw"):
        findings.append(_finding(
            "veracode", flaw.get("cweid"), _normalize_severity(_to_int(flaw.get("severity"))),
            flaw.get("categoryname") or flaw.get("cweid"),
            _clean(flaw.get("description") or flaw.get("categoryname") or ""),
            resource=flaw.get("module"),
            file=flaw.get("sourcefilepath") or flaw.get("sourcefile"),
            line=flaw.get("line"),
            extra={"category": _clean(flaw.get("categoryname"), 200),
                   "cwe": _clean(flaw.get("cweid"), 50),
                   "issue_id": _clean(flaw.get("issueid"), 100),
                   "exploit_level": _to_int(flaw.get("exploit_level")),
                   "remediation_status": _clean(flaw.get("remediationstatus"), 100)},
        ))
    return _summarize("veracode", findings)


def import_checkmarx_results(data: Any) -> dict[str, Any]:
    """Importa achados Checkmarx e normaliza severidade e consulta.

    Aceita o XML do Checkmarx (``CxXMLResults/Query/Result``) como texto,
    bytes ou elemento. Cada resultado traz a consulta, arquivo, linha e
    severidade da consulta.
    """
    root = _load_xml(data)
    findings = []
    for query in root.iter("Query"):
        for result in query.iter("Result"):
            findings.append(_finding(
                "checkmarx", query.get("name"),
                query.get("severity"),
                f"{query.get('name')}: {result.get('FileName')}",
                _clean(result.get("Status") or ""),
                resource=query.get("name"),
                file=result.get("FileName"),
                line=result.get("Line"),
                extra={"query_id": _clean(query.get("id"), 100),
                       "cwe": _clean(query.get("cweId"), 50),
                       "node_id": _clean(result.get("NodeId"), 100),
                       "column": _to_int(result.get("Column")),
                       "state": _clean(result.get("state"), 100)},
            ))
    return _summarize("checkmarx", findings)


# ---------------------------------------------------------------------------
# Dependências e segredos


def _manifest_entries(manifests: Any) -> list[dict[str, Any]]:
    """Entradas de pacotes a partir de manifests/lockfiles fornecidos.

    Aceita lista de dicts (``name``, ``version``, ``ecosystem``, ``file``)
    ou dict ``{nome: versão}``. Entradas sem nome são ignoradas.
    """
    entries: list[dict[str, Any]] = []
    if isinstance(manifests, dict):
        for name, version in manifests.items():
            if isinstance(version, dict):
                entries.append({"name": name, "version": version.get("version"),
                                "ecosystem": version.get("ecosystem"), "file": version.get("file")})
            else:
                entries.append({"name": name, "version": version})
        return entries
    if isinstance(manifests, (list, tuple)):
        for item in manifests:
            if isinstance(item, dict) and item.get("name"):
                entries.append(item)
            elif isinstance(item, str) and item:
                entries.append({"name": item})
        return entries
    raise ValidationError("manifests devem ser lista de dicts ou dict {nome: versão}")


def _parse_version(value: Any) -> tuple[int, ...] | None:
    """Versão semântica como tupla de inteiros, ou None se inválida."""
    if value is None:
        return None
    text = str(value).strip().lstrip("vV")
    parts = text.split(".")
    numbers: list[int] = []
    for part in parts[:4]:
        match = re.match(r"^(\d+)", part)
        if not match:
            return None
        numbers.append(int(match.group(1)))
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def detect_dependency_confusion(manifests: Any, public_versions: Any) -> dict[str, Any]:
    """Detecta pacotes internos com versão pública maior em manifests.

    Compara as versões dos pacotes declarados nos manifests do operador
    com as versões públicas fornecidas pelo operador (``{nome: versão}``
    ou lista de dicts). Quando a versão pública é maior, um atacante
    poderia publicar um pacote com o mesmo nome e sequestrar a
    instalação: o achado é severidade alta.
    """
    entries = _manifest_entries(manifests)
    public: dict[str, Any] = {}
    for entry in _manifest_entries(public_versions):
        public[str(entry["name"]).lower()] = entry.get("version")
    findings = []
    for entry in entries:
        name = str(entry.get("name") or "")
        internal = _parse_version(entry.get("version"))
        external = _parse_version(public.get(name.lower()))
        if internal is None or external is None:
            continue
        if external > internal:
            findings.append(_finding(
                "dependency-confusion", name, "high",
                f"pacote interno {name} tem versão pública maior",
                f"interna {entry.get('version')} < pública {public.get(name.lower())}",
                package=name,
                file=entry.get("file"),
                extra={"ecosystem": _clean(entry.get("ecosystem"), 100),
                       "internal_version": _clean(entry.get("version"), 100),
                       "public_version": _clean(public.get(name.lower()), 100)},
            ))
    return _summarize("dependency-confusion", findings,
                      checked=len(entries))


def _levenshtein(left: str, right: str) -> int:
    """Distância de edição de Levenshtein entre duas strings."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, 1):
        current = [i]
        for j, char_right in enumerate(right, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (0 if char_left == char_right else 1),
            ))
        previous = current
    return previous[-1]


_POPULAR_PACKAGES = (
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "pytest",
    "tensorflow", "torch", "scikit-learn", "matplotlib", "beautifulsoup4",
    "sqlalchemy", "celery", "redis", "boto3", "click", "pydantic", "httpx",
    "aiohttp", "tornado", "scipy", "pillow", "lxml", "pyyaml", "cryptography",
    "paramiko", "ansible", "docker", "kubernetes", "openai", "langchain",
    "express", "react", "lodash", "axios", "chalk", "typescript", "webpack",
    "vue", "angular", "jquery", "moment", "commander", "debug", "eslint",
    "body-parser", "cors", "mongoose", "nodemon", "socket.io", "semver",
    "rails", "sinatra", "nokogiri", "devise", "rspec", "sidekiq", "puma",
    "activesupport", "rake", "bundler", "thor", "faraday", "httparty",
    "serde", "tokio", "clap", "rand", "regex", "log", "anyhow", "thiserror",
    "reqwest", "hyper", "chrono", "itertools", "futures", "async-trait",
)


def detect_typosquat_packages(packages: Any, popular: Any = None) -> dict[str, Any]:
    """Detecta pacotes com nomes próximos de pacotes populares.

    Compara os pacotes declarados nos manifests do operador com uma lista
    de pacotes populares (padrão embutido, ou lista fornecida). Sinaliza
    nomes a distância de edição 1-2, com troca de ``-``/``_``, letra
    trocada ou sufixo/prefixo suspeito (``py``, ``python``, ``js``).
    """
    entries = _manifest_entries(packages)
    if popular is None:
        reference = list(_POPULAR_PACKAGES)
    elif isinstance(popular, (list, tuple, set)):
        reference = [str(item) for item in popular if item]
    elif isinstance(popular, dict):
        reference = [str(item) for item in popular]
    else:
        raise ValidationError("popular deve ser lista de nomes ou None")
    reference_lower = {name.lower(): name for name in reference}
    findings = []
    for entry in entries:
        name = str(entry.get("name") or "")
        lower = name.lower()
        if lower in reference_lower:
            continue
        candidates: list[tuple[int, str, str]] = []
        for ref_lower, ref in reference_lower.items():
            distance = _levenshtein(lower, ref_lower)
            if 1 <= distance <= 2:
                candidates.append((distance, ref, "distância de edição"))
            elif lower.replace("-", "_") == ref_lower.replace("-", "_"):
                candidates.append((0, ref, "troca de hífen/underscore"))
            elif lower.replace("py", "") == ref_lower or lower.replace("python", "") == ref_lower:
                candidates.append((1, ref, "sufixo py/python suspeito"))
            elif lower.replace("js", "") == ref_lower:
                candidates.append((1, ref, "sufixo js suspeito"))
        if not candidates:
            continue
        candidates.sort()
        distance, ref, reason = candidates[0]
        findings.append(_finding(
            "typosquat", name, "high" if distance <= 1 else "medium",
            f"pacote {name} é parecido com o popular {ref}",
            reason,
            package=name,
            file=entry.get("file"),
            extra={"popular": ref, "distance": distance, "reason": reason,
                   "ecosystem": _clean(entry.get("ecosystem"), 100)},
        ))
    return _summarize("typosquat", findings, checked=len(entries))


# Padrões de segredos em texto fornecido pelo operador. O valor nunca é
# devolvido: só o tipo, a localização e o hash do valor.
_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("aws_secret_key", r"(?i)aws_secret_access_key['\"\s:=]+([A-Za-z0-9/+=]{40})"),
    ("github_token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    ("github_pat", r"github_pat_[A-Za-z0-9_]{20,}"),
    ("gitlab_token", r"glpat-[A-Za-z0-9_-]{20}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{35}"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("stripe_key", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("password_assignment", r"(?i)(?:password|passwd|pwd|senha)['\"\s:=]+([^\s'\";]{8,64})"),
    ("generic_api_key", r"(?i)(?:api[_-]?key|apikey|access[_-]?token)['\"\s:=]+([A-Za-z0-9_\-]{20,64})"),
    ("database_url", r"(?i)(?:postgres|mysql|mongodb|redis)://[^\s'\";]+:[^\s'\";@]+@[^\s'\";]+"),
)


def _scan_text_secrets(text: str, file: Any = "", line_offset: int = 0,
                      commit: Any = "") -> list[dict[str, Any]]:
    """Achados de segredos em um texto, sem devolver os valores."""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for kind, pattern in _SECRET_PATTERNS:
        for match in re.finditer(pattern, text):
            value = match.group(1) if match.lastindex else match.group(0)
            key = (kind, _hash_secret(value))
            if key in seen:
                continue
            seen.add(key)
            line_no = text.count("\n", 0, match.start()) + 1 + line_offset
            findings.append(_finding(
                "secret-scan", kind, "high",
                f"segredo do tipo {kind} encontrado",
                "valor omitido por segurança; só o hash é registrado",
                file=file,
                line=line_no,
                extra={"secret_type": kind,
                       "secret_hash": _hash_secret(value),
                       "commit": _clean(commit, 100)},
            ))
    return findings


def audit_git_history_secrets(commits: Any) -> dict[str, Any]:
    """Varre histórico Git exportado por segredos em commits antigos.

    Aceita a lista de commits exportados (``sha``, ``author``, ``date``,
    ``message`` e ``diff``/``patch``) como list/dict, texto ou bytes.
    Cada segredo encontrado vira um achado com o commit, o tipo e o
    hash do valor — o valor nunca é devolvido.
    """
    parsed = _load_json(commits)
    findings = []
    checked = 0
    for commit in _iter_records(parsed, "commits"):
        checked += 1
        sha = commit.get("sha") or commit.get("commit") or commit.get("id") or ""
        text_parts = [str(commit.get("message") or "")]
        for field in ("diff", "patch", "content"):
            value = commit.get(field)
            if isinstance(value, str):
                text_parts.append(value)
            elif isinstance(value, list):
                text_parts.extend(str(item) for item in value if isinstance(item, str))
        findings.extend(_scan_text_secrets("\n".join(text_parts), commit=sha))
    return _summarize("git-history-secrets", findings, commits_checked=checked)


def import_gitleaks_results(data: Any) -> dict[str, Any]:
    """Importa achados Gitleaks e normaliza segredo e commit.

    Aceita o JSON do Gitleaks (lista de achados com ``RuleID``,
    ``Secret``, ``File``, ``Commit`` e ``Entropy``) como list/dict, texto
    ou bytes. O valor do segredo nunca é devolvido: só o hash SHA-256.
    """
    parsed = _load_json(data)
    findings = []
    for item in _iter_records(parsed, "results", "findings"):
        secret = item.get("Secret")
        findings.append(_finding(
            "gitleaks", item.get("RuleID"), "high",
            item.get("Description") or f"segredo {item.get('RuleID')}",
            "valor omitido por segurança; só o hash é registrado",
            file=item.get("File"),
            line=item.get("StartLine"),
            extra={"secret_hash": _hash_secret(secret) if secret else "",
                   "commit": _clean(item.get("Commit"), 100),
                   "author": _clean(item.get("Author"), 200),
                   "date": _clean(item.get("Date"), 100),
                   "entropy": _to_float(item.get("Entropy")),
                   "tags": [str(t) for t in (item.get("Tags") or [])][:10],
                   "fingerprint": _clean(item.get("Fingerprint"), 200)},
        ))
    return _summarize("gitleaks", findings)


def import_trufflehog_results(data: Any) -> dict[str, Any]:
    """Importa achados TruffleHog e normaliza segredo e origem.

    Aceita o JSON do TruffleHog (lista ou JSONL, com ``DetectorName``,
    ``Raw``/``RawV2`` e ``SourceMetadata``) como list/dict, texto ou
    bytes. Os valores brutos nunca são devolvidos: só o hash SHA-256.
    """
    if isinstance(data, (dict, list)):
        parsed: Any = data
    else:
        text = _as_text(data).strip()
        if text.startswith("["):
            parsed = _load_json(text)
        elif text.startswith("{"):
            parsed = _load_json(text)
        else:
            parsed = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValidationError(f"linha JSONL do TruffleHog inválida: {exc}") from exc
    if isinstance(parsed, dict) and (parsed.get("DetectorName") or parsed.get("DetectorType")):
        parsed = [parsed]
    findings = []
    for item in _iter_records(parsed, "results", "findings"):
        metadata = item.get("SourceMetadata") if isinstance(item.get("SourceMetadata"), dict) else {}
        source_file = ""
        source_type = ""
        for key, value in metadata.items():
            if isinstance(value, dict):
                source_type = key
                nested = value
                for sub in ("Filesystem", "Git", "Github", "GitHub"):
                    if isinstance(value.get(sub), dict):
                        nested = value[sub]
                        source_type = sub
                        break
                if isinstance(nested.get("file"), str):
                    source_file = nested["file"]
                elif isinstance(nested.get("repository"), str):
                    source_file = nested["repository"]
                break
        raw = item.get("Raw") or item.get("RawV2") or ""
        if isinstance(raw, str) and raw:
            try:
                import base64
                decoded = base64.b64decode(raw, validate=False).decode("utf-8", "replace")
                secret_hash = _hash_secret(decoded)
            except Exception:
                secret_hash = _hash_secret(raw)
        else:
            secret_hash = ""
        findings.append(_finding(
            "trufflehog", item.get("DetectorName") or item.get("DetectorType"),
            "high" if item.get("Verified") else "medium",
            f"segredo {item.get('DetectorName') or 'desconhecido'} detectado",
            "valor omitido por segurança; só o hash é registrado",
            file=source_file,
            extra={"detector": _clean(item.get("DetectorName"), 200),
                   "verified": bool(item.get("Verified")),
                   "source_type": _clean(item.get("SourceType"), 100),
                   "source_name": _clean(item.get("SourceName"), 300),
                   "source_kind": _clean(source_type, 100),
                   "secret_hash": secret_hash,
                   "redacted": _clean(item.get("Redacted"), 500)},
        ))
    return _summarize("trufflehog", findings)


def import_detect_secrets_results(data: Any) -> dict[str, Any]:
    """Importa achados detect-secrets e normaliza segredo e arquivo.

    Aceita o JSON do detect-secrets (``results`` mapeando arquivo para
    lista de achados com ``type`` e ``hashed_secret``) como dict, texto
    ou bytes. O detect-secrets já devolve só o hash do segredo.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("relatório detect-secrets deve ser um objeto JSON")
    results = parsed.get("results") if isinstance(parsed.get("results"), dict) else {}
    findings = []
    for path, items in results.items():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            findings.append(_finding(
                "detect-secrets", item.get("type"), "high",
                f"segredo do tipo {item.get('type')} em {path}",
                "valor omitido por segurança; só o hash é registrado",
                file=path,
                line=item.get("line_number"),
                extra={"secret_hash": _clean(item.get("hashed_secret"), 200),
                       "is_verified": bool(item.get("is_verified")),
                       "is_secret": item.get("is_secret")},
            ))
    return _summarize("detect-secrets", findings,
                      version=_clean(parsed.get("version"), 50))


# Reexportado para uso interno de outros módulos de auditoria.
def _entropy_bits(text: str) -> float:
    """Entropia de Shannon (bits por caractere) de ``text``."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())
