"""Auditoria de cadeia de suprimentos e SBOM — lote I03 (grupo I).

Correlação com CISA KEV e EPSS, alcançabilidade de vulnerabilidades,
compatibilidade de licenças, importação normalizada de resultados de
``npm audit``, ``pip-audit``, ``cargo-deny``, ``govulncheck``, ``yarn
audit``, ``bundler-audit``, ``composer audit``, OWASP Dependency-Check
(Maven/Gradle/sbt), ``dotnet list package --vulnerable`` e ``pnpm
audit``, além de proveniência, assinaturas de registro, integridade de
lockfile, vulnerabilidades transitivas, fim de vida, duplicatas e
tendências entre SBOMs.

Tudo é offline e somente leitura: as entradas são documentos exportados
(SBOM CycloneDX/SPDX, JSON/XML/texto de ferramentas) fornecidos pelo
operador. Nada é executado, nada sai para a rede e nenhuma saída devolve
segredos — só nomes de pacotes, versões, CVEs e contagens.

Limitação LGPD: este módulo só processa inventários de software do
próprio operador; nada aqui identifica pessoas nem serve para doxxing.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import date
from typing import Any, Iterable, Mapping

from ..errors import ValidationError
from ..supply_chain import (
    as_sbom_document,
    build_dependency_graph,
    component_identity,
    component_label,
    license_ids,
    parse_license_expression,
)

__all__ = [
    "audit_kev_correlation",
    "audit_epss_scores",
    "audit_reachability",
    "audit_license_compatibility",
    "audit_npm_audit_results",
    "audit_pip_audit_results",
    "audit_cargo_deny_results",
    "audit_go_vulncheck_results",
    "audit_yarn_audit_results",
    "audit_bundler_audit_results",
    "audit_composer_audit_results",
    "audit_maven_dependency_results",
    "audit_gradle_dependency_results",
    "audit_nuget_audit_results",
    "audit_pnpm_audit_results",
    "audit_sbt_dependency_results",
    "audit_package_provenance",
    "audit_registry_signatures",
    "audit_lockfile_integrity",
    "audit_transitive_vulnerabilities",
    "audit_end_of_life_components",
    "audit_duplicate_components",
    "audit_sbom_diff_trends",
]

_MAX_ITEMS = 5000
_MAX_TEXT = 8 * 1024 * 1024

# Pares de licenças sabidamente incompatíveis quando combinadas na mesma
# distribuição (resumo local, não é parecer jurídico).
_INCOMPATIBLE_PAIRS: frozenset[frozenset[str]] = frozenset({
    frozenset({"GPL-2.0-only", "Apache-2.0"}),
    frozenset({"GPL-2.0-only", "CDDL-1.0"}),
    frozenset({"GPL-2.0-only", "MPL-2.0"}),
    frozenset({"GPL-2.0-only", "EPL-2.0"}),
    frozenset({"GPL-2.0-only", "EUPL-1.2"}),
    frozenset({"GPL-2.0-only", "CC-BY-SA-4.0"}),
    frozenset({"GPL-2.0-or-later", "CDDL-1.0"}),
    frozenset({"AGPL-3.0-only", "Apache-2.0"}),
    frozenset({"GPL-3.0-only", "CDDL-1.0"}),
    frozenset({"GPL-3.0-only", "EPL-1.0"}),
    frozenset({"GPL-3.0-only", "EUPL-1.1"}),
})

_COPYLEFT_IDS = frozenset({
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-1.0-only",
})

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "info": 0, "unknown": 0}


# ---------------------------------------------------------------------------
# Base comum
# ---------------------------------------------------------------------------


def _text(value: Any) -> str:
    """Converte um valor para texto (vazio quando ausente)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _require_items(value: Any, label: str) -> list[Any]:
    """Valida que a entrada é uma lista com tamanho limitado."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{label} precisa ser uma lista")
    items = list(value)
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"{label} excede o limite de {_MAX_ITEMS} itens")
    return items


def _load_json(data: Any, label: str) -> Any:
    """Carrega JSON de texto/bytes/dict, com limite de tamanho."""
    if isinstance(data, (str, bytes, bytearray)):
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{label} excede o limite de tamanho")
        text = data.decode("utf-8-sig") if isinstance(data, (bytes, bytearray)) else data
        try:
            return json.loads(text)
        except ValueError as exc:
            raise ValidationError(f"{label} não é JSON válido: {exc}") from exc
    return data


def _load_json_lines(data: Any, label: str) -> list[Any]:
    """Carrega JSON-lines (um objeto por linha) ou um único JSON."""
    if isinstance(data, (list, tuple)):
        return list(data)
    if isinstance(data, Mapping):
        return [data]
    if isinstance(data, (str, bytes, bytearray)):
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{label} excede o limite de tamanho")
        text = data.decode("utf-8-sig") if isinstance(data, (bytes, bytearray)) else data
        records: list[Any] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError as exc:
                raise ValidationError(f"{label} tem linha JSON inválida: {exc}") from exc
        return records
    raise ValidationError(f"{label} precisa ser JSON, JSON-lines ou lista")


def _parse_xml(data: Any, label: str) -> ET.Element:
    """Faz parse de XML exportado (sem resolução de entidades externas)."""
    if isinstance(data, (str, bytes, bytearray)):
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{label} excede o limite de tamanho")
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    elif isinstance(data, ET.Element):
        return data
    else:
        raise ValidationError(f"{label} precisa ser texto XML ou Element")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValidationError(f"{label} não é XML válido: {exc}") from exc


def _vuln(package: str, version: str = "", cve: str = "", severity: str = "unknown",
          title: str = "", fixed_in: str = "", source: str = "", **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de uma vulnerabilidade normalizada."""
    item: dict[str, Any] = {
        "package": _text(package),
        "version": _text(version),
        "cve": _text(cve),
        "severity": _text(severity).lower() or "unknown",
        "title": _text(title),
        "fixed_in": _text(fixed_in),
        "source": _text(source),
    }
    item.update(extra)
    return item


def _severity(value: Any) -> str:
    """Normaliza severidade para minúsculas dentro do vocabulário conhecido."""
    text = _text(value).lower().strip()
    return text if text in _SEVERITY_RANK else "unknown"


def _summary_vulns(vulns: list[dict[str, Any]]) -> dict[str, Any]:
    """Resumo de contagens por severidade e total."""
    counts: dict[str, int] = {}
    for item in vulns:
        severity = str(item.get("severity") or "unknown")
        counts[severity] = counts.get(severity, 0) + 1
    return {"total": len(vulns), "by_severity": counts}


def _sbom_components(sbom: Any) -> list[Any]:
    """Normaliza um SBOM para a lista de componentes."""
    doc = as_sbom_document(sbom)
    return list(doc.components)


def _component_licenses(component: Any) -> tuple[str, ...]:
    """Licenças declaradas de um componente (expressões resolvidas)."""
    licenses = getattr(component, "licenses", ()) or ()
    found: list[str] = []
    for item in licenses:
        text = _text(item).strip()
        if not text:
            continue
        try:
            found.extend(license_ids(parse_license_expression(text)))
        except ValidationError:
            found.append(text)
    return tuple(dict.fromkeys(found))


# ---------------------------------------------------------------------------
# Correlação com KEV, EPSS e alcançabilidade
# ---------------------------------------------------------------------------


def audit_kev_correlation(sbom: Any, kev: Any,
                          vulnerabilities: Iterable[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Correlaciona componentes com CISA KEV exportado.

    ``kev`` é a lista exportada do catálogo KEV (dicts com ``cveID``,
    ``vendorProject``/``product`` e ``dueDate``, ou JSON). A correlação
    acontece de duas formas: por CVE, quando ``vulnerabilities`` traz
    pares ``{cve, component}``; e por nome de produto, quando o nome do
    componente do SBOM casa com o produto do KEV.
    """
    components = _sbom_components(sbom)
    kev_items = _require_items(_load_json(kev, "KEV"), "KEV")
    by_cve: dict[str, dict[str, Any]] = {}
    by_product: dict[str, dict[str, Any]] = {}
    for entry in kev_items:
        if not isinstance(entry, Mapping):
            continue
        cve = _text(entry.get("cveID") or entry.get("cve") or "").upper()
        product = _text(entry.get("product") or entry.get("vendorProject") or "").lower()
        if cve:
            by_cve[cve] = dict(entry)
        if product:
            by_product[product] = dict(entry)
    matches: list[dict[str, Any]] = []
    for vuln in vulnerabilities or []:
        if not isinstance(vuln, Mapping):
            continue
        cve = _text(vuln.get("cve") or vuln.get("id") or "").upper()
        entry = by_cve.get(cve)
        if entry is not None:
            matches.append({
                "component": _text(vuln.get("component") or vuln.get("package") or ""),
                "cve": cve,
                "match": "cve",
                "due_date": _text(entry.get("dueDate") or ""),
                "product": _text(entry.get("product") or entry.get("vendorProject") or ""),
                "severity": "alta",
            })
    for component in components:
        label = component_label(component)
        name = _text(getattr(component, "name", "")).lower()
        for product, entry in by_product.items():
            if product and (product == name or product in name or name in product):
                cve = _text(entry.get("cveID") or entry.get("cve") or "").upper()
                if not any(m["cve"] == cve and m["component"] == label for m in matches):
                    matches.append({
                        "component": label,
                        "cve": cve,
                        "match": "product",
                        "due_date": _text(entry.get("dueDate") or ""),
                        "product": _text(entry.get("product") or entry.get("vendorProject") or ""),
                        "severity": "alta",
                    })
    return {"matches": matches, "checked_components": len(components),
            "kev_entries": len(kev_items), "summary": {"total": len(matches)}}


def audit_epss_scores(vulnerabilities: Any, epss: Any,
                      threshold: float = 0.5) -> dict[str, Any]:
    """Enriquece vulnerabilidades com scores EPSS exportados.

    ``epss`` aceita dict ``{cve: score}``, lista de dicts com
    ``cve``/``epss``/``percentile`` ou CSV ``cve,epss,percentile``.
    Vulnerabilidades com EPSS acima de ``threshold`` são sinalizadas.
    """
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or not 0 <= threshold <= 1:
        raise ValidationError("threshold precisa estar entre 0 e 1")
    vulns = _require_items(vulnerabilities, "vulnerabilities")
    scores: dict[str, dict[str, Any]] = {}
    if isinstance(epss, Mapping):
        for key, value in epss.items():
            scores[_text(key).upper()] = {"epss": value}
    elif isinstance(epss, (str, bytes, bytearray)):
        text = epss.decode("utf-8-sig") if isinstance(epss, (bytes, bytearray)) else epss
        if len(text) > _MAX_TEXT:
            raise ValidationError("EPSS excede o limite de tamanho")
        for line in text.splitlines():
            parts = [part.strip() for part in line.split(",")]
            if len(parts) < 2 or parts[0].lower() in {"cve", "cve_id"}:
                continue
            record: dict[str, Any] = {"epss": parts[1]}
            if len(parts) > 2:
                record["percentile"] = parts[2]
            scores[parts[0].upper()] = record
    else:
        for entry in _require_items(epss, "epss"):
            if not isinstance(entry, Mapping):
                continue
            cve = _text(entry.get("cve") or entry.get("cveID") or "").upper()
            if cve:
                scores[cve] = dict(entry)
    enriched: list[dict[str, Any]] = []
    for vuln in vulns:
        if not isinstance(vuln, Mapping):
            continue
        record = dict(vuln)
        cve = _text(vuln.get("cve") or vuln.get("id") or "").upper()
        entry = scores.get(cve)
        if entry is None:
            record["epss"] = None
            record["epss_percentile"] = None
            record["epss_flagged"] = False
        else:
            try:
                score = float(entry.get("epss"))
            except (TypeError, ValueError):
                score = None
            percentile = entry.get("percentile")
            try:
                percentile_value = float(percentile) if percentile is not None else None
            except (TypeError, ValueError):
                percentile_value = None
            record["epss"] = score
            record["epss_percentile"] = percentile_value
            record["epss_flagged"] = score is not None and score >= threshold
        enriched.append(record)
    flagged = sum(1 for item in enriched if item.get("epss_flagged"))
    return {"vulnerabilities": enriched, "checked": len(enriched),
            "summary": {"total": len(enriched), "flagged": flagged, "threshold": threshold}}


def audit_reachability(sbom: Any, call_graph: Any,
                       vulnerabilities: Iterable[Mapping[str, Any]] | None = None,
                       entry_points: Iterable[str] | None = None) -> dict[str, Any]:
    """Marca vulnerabilidades alcançáveis por análise de uso do código.

    ``call_graph`` é um grafo de chamadas exportado: dict
    ``{função: [funções chamadas]}`` ou lista de pares
    ``[origem, destino]``. Uma vulnerabilidade é alcançável quando a
    função/componente vulnerável está no fecho transitivo a partir dos
    ``entry_points`` (ou de todas as raízes, quando não informados).
    """
    components = _sbom_components(sbom)
    labels = {component_label(c) for c in components}
    edges: dict[str, set[str]] = {}
    if isinstance(call_graph, Mapping):
        for key, value in call_graph.items():
            targets = value if isinstance(value, (list, tuple, set)) else [value]
            edges.setdefault(_text(key), set()).update(_text(t) for t in targets)
    elif isinstance(call_graph, (list, tuple)):
        for edge in _require_items(call_graph, "call_graph"):
            if isinstance(edge, (list, tuple)) and len(edge) == 2:
                edges.setdefault(_text(edge[0]), set()).add(_text(edge[1]))
    else:
        raise ValidationError("call_graph precisa ser dict ou lista de pares")
    roots = [_text(item) for item in (entry_points or [])]
    if not roots:
        called = {target for targets in edges.values() for target in targets}
        roots = sorted(set(edges) - called)
    reachable: set[str] = set()
    pending = list(roots)
    while pending:
        node = pending.pop()
        if node in reachable:
            continue
        reachable.add(node)
        pending.extend(edges.get(node, ()))
    results: list[dict[str, Any]] = []
    for vuln in vulnerabilities or []:
        if not isinstance(vuln, Mapping):
            continue
        target = _text(vuln.get("function") or vuln.get("component") or vuln.get("package") or "")
        is_reachable = target in reachable
        results.append({
            "cve": _text(vuln.get("cve") or vuln.get("id") or ""),
            "component": _text(vuln.get("component") or vuln.get("package") or ""),
            "function": target,
            "reachable": is_reachable,
            "in_sbom": _text(vuln.get("component") or vuln.get("package") or "") in labels,
        })
    flagged = sum(1 for item in results if item["reachable"])
    return {"vulnerabilities": results, "checked": len(results),
            "summary": {"total": len(results), "reachable": flagged, "unreachable": len(results) - flagged}}


def audit_license_compatibility(sbom: Any) -> dict[str, Any]:
    """Detecta licenças incompatíveis entre dependências do SBOM.

    Resolve as expressões SPDX de cada componente e sinaliza pares de
    licenças sabidamente incompatíveis (ex.: GPL-2.0-only com
    Apache-2.0), tanto dentro da expressão de um componente quanto
    entre componentes distintos da mesma distribuição.
    """
    components = _sbom_components(sbom)
    per_component: list[dict[str, Any]] = []
    all_ids: dict[str, list[str]] = {}
    for component in components:
        ids = _component_licenses(component)
        label = component_label(component)
        per_component.append({"component": label, "licenses": list(ids)})
        for license_id in ids:
            all_ids.setdefault(license_id, []).append(label)
    conflicts: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for pair in _INCOMPATIBLE_PAIRS:
        left, right = sorted(pair)
        if left in all_ids and right in all_ids:
            key = (left, right)
            if key in seen:
                continue
            seen.add(key)
            conflicts.append({
                "licenses": [left, right],
                "components_left": sorted(all_ids[left]),
                "components_right": sorted(all_ids[right]),
                "severity": "media",
            })
    copyleft = sorted(license_id for license_id in all_ids if license_id in _COPYLEFT_IDS)
    return {"conflicts": conflicts, "components": per_component,
            "copyleft_licenses": copyleft,
            "summary": {"total": len(conflicts), "components": len(per_component)}}


# ---------------------------------------------------------------------------
# Importadores de ferramentas de auditoria
# ---------------------------------------------------------------------------


def audit_npm_audit_results(data: Any) -> dict[str, Any]:
    """Importa npm audit e normaliza vulnerabilidades por pacote.

    Aceita o formato v2 (``vulnerabilities`` com ``via``) e o formato
    v1 (``advisories``). Devolve vulnerabilidades normalizadas com
    pacote, versão, severidade, CVE/título e versão corrigida.
    """
    parsed = _load_json(data, "npm audit")
    if not isinstance(parsed, Mapping):
        raise ValidationError("npm audit precisa ser um objeto JSON")
    vulns: list[dict[str, Any]] = []
    advisories = parsed.get("advisories")
    if isinstance(advisories, Mapping):
        for advisory in advisories.values():
            if not isinstance(advisory, Mapping):
                continue
            findings = advisory.get("findings") or []
            version = ""
            if isinstance(findings, list) and findings and isinstance(findings[0], Mapping):
                version = _text(findings[0].get("version"))
            cves = advisory.get("cves") or []
            cve = _text(cves[0]) if isinstance(cves, list) and cves else ""
            vulns.append(_vuln(
                advisory.get("module_name"), version, cve,
                _severity(advisory.get("severity")),
                _text(advisory.get("title")), _text(advisory.get("patched_versions")),
                source="npm-audit",
            ))
    vulnerabilities = parsed.get("vulnerabilities")
    if isinstance(vulnerabilities, Mapping):
        for name, entry in vulnerabilities.items():
            if not isinstance(entry, Mapping):
                continue
            via = entry.get("via") or []
            if isinstance(via, list):
                for item in via:
                    if isinstance(item, Mapping):
                        cve = ""
                        url = _text(item.get("url") or "")
                        match = re.search(r"(CVE-\d{4}-\d{4,})", url)
                        if match:
                            cve = match.group(1)
                        vulns.append(_vuln(
                            name, _text(entry.get("range")), cve,
                            _severity(item.get("severity")),
                            _text(item.get("title")), _text(item.get("fixAvailable")),
                            source="npm-audit",
                        ))
                    elif isinstance(item, str):
                        vulns.append(_vuln(
                            name, _text(entry.get("range")), "",
                            _severity(entry.get("severity")), f"via {item}",
                            source="npm-audit",
                        ))
            elif isinstance(via, str):
                vulns.append(_vuln(
                    name, _text(entry.get("range")), "",
                    _severity(entry.get("severity")), f"via {via}",
                    source="npm-audit",
                ))
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_pip_audit_results(data: Any) -> dict[str, Any]:
    """Importa pip-audit e normaliza vulnerabilidades por pacote.

    Aceita o formato JSON do pip-audit: lista de dependências com
    ``name``, ``version`` e ``vulns`` (``id``, ``fix_versions``,
    ``description``).
    """
    parsed = _load_json(data, "pip-audit")
    items = _require_items(parsed.get("dependencies") if isinstance(parsed, Mapping) else parsed, "pip-audit")
    vulns: list[dict[str, Any]] = []
    for dep in items:
        if not isinstance(dep, Mapping):
            continue
        name = _text(dep.get("name"))
        version = _text(dep.get("version"))
        for entry in dep.get("vulns") or []:
            if not isinstance(entry, Mapping):
                continue
            fixes = entry.get("fix_versions") or []
            fixed = ", ".join(_text(item) for item in fixes) if isinstance(fixes, list) else _text(fixes)
            vulns.append(_vuln(
                name, version, _text(entry.get("id")), "unknown",
                _text(entry.get("description")), fixed, source="pip-audit",
            ))
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_cargo_deny_results(data: Any) -> dict[str, Any]:
    """Importa cargo-deny e normaliza licenças e advisories.

    Aceita o JSON do cargo-deny (``advisories`` e/ou ``licenses``) e
    devolve vulnerabilidades e licenças sinalizadas normalizadas.
    """
    parsed = _load_json(data, "cargo-deny")
    if not isinstance(parsed, Mapping):
        raise ValidationError("cargo-deny precisa ser um objeto JSON")
    vulns: list[dict[str, Any]] = []
    advisories = parsed.get("advisories")
    entries: list[Any] = []
    if isinstance(advisories, Mapping):
        for key in ("vulnerabilities", "unmaintained", "yanked", "unsound", "notice"):
            block = advisories.get(key)
            if isinstance(block, Mapping):
                entries.extend(block.get("list") or [])
            elif isinstance(block, list):
                entries.extend(block)
    elif isinstance(advisories, list):
        entries.extend(advisories)
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        package = entry.get("package") or {}
        name = _text(package.get("name") if isinstance(package, Mapping) else entry.get("package"))
        version = _text(package.get("version") if isinstance(package, Mapping) else entry.get("version"))
        advisory = entry.get("advisory") or {}
        cve = ""
        title = ""
        if isinstance(advisory, Mapping):
            cve = _text(advisory.get("id") or advisory.get("cve") or "")
            title = _text(advisory.get("title") or advisory.get("description") or "")
        vulns.append(_vuln(
            name, version, cve, _severity(entry.get("severity") or advisory.get("severity") if isinstance(advisory, Mapping) else ""),
            title or _text(entry.get("title")), source="cargo-deny",
            kind=_text(entry.get("kind") or "advisory"),
        ))
    licenses: list[dict[str, Any]] = []
    license_block = parsed.get("licenses")
    if isinstance(license_block, Mapping):
        for entry in license_block.get("list") or license_block.get("unlicensed") or []:
            if not isinstance(entry, Mapping):
                continue
            licenses.append({
                "package": _text(entry.get("name") or entry.get("package")),
                "license": _text(entry.get("license") or entry.get("expression")),
                "status": _text(entry.get("status") or "unlicensed"),
            })
    elif isinstance(license_block, list):
        for entry in license_block:
            if isinstance(entry, Mapping):
                licenses.append({
                    "package": _text(entry.get("name")),
                    "license": _text(entry.get("license")),
                    "status": _text(entry.get("status") or "flagged"),
                })
    return {"vulnerabilities": vulns, "licenses": licenses,
            "summary": {**_summary_vulns(vulns), "licenses_flagged": len(licenses)}}


def audit_go_vulncheck_results(data: Any) -> dict[str, Any]:
    """Importa govulncheck e normaliza vulnerabilidades em Go.

    Aceita o JSON do govulncheck (``vulns`` com ``osv``, ``modules``,
    ``called`` e ``fixed``) e marca se a vulnerabilidade é chamada
    pelo código (``called``).
    """
    parsed = _load_json(data, "govulncheck")
    if not isinstance(parsed, Mapping):
        raise ValidationError("govulncheck precisa ser um objeto JSON")
    vulns: list[dict[str, Any]] = []
    for entry in parsed.get("vulns") or []:
        if not isinstance(entry, Mapping):
            continue
        osv = entry.get("osv") if isinstance(entry.get("osv"), Mapping) else {}
        modules = entry.get("modules") or []
        package = ""
        version = ""
        if isinstance(modules, list) and modules and isinstance(modules[0], Mapping):
            package = _text(modules[0].get("path"))
            version = _text(modules[0].get("found_version"))
        fixed = entry.get("fixed") or {}
        fixed_version = _text(fixed.get("fixed_version")) if isinstance(fixed, Mapping) else ""
        vulns.append(_vuln(
            package, version, _text(osv.get("id")), "unknown",
            _text(osv.get("summary") or osv.get("details")), fixed_version,
            source="govulncheck", called=bool(entry.get("called")),
        ))
    return {"vulnerabilities": vulns, "summary": {**_summary_vulns(vulns),
            "called": sum(1 for item in vulns if item.get("called"))}}


def audit_yarn_audit_results(data: Any) -> dict[str, Any]:
    """Importa yarn audit e normaliza vulnerabilidades por pacote.

    Aceita JSON-lines do yarn v1 (linhas ``auditAdvisory``) ou um
    objeto com ``data.advisories``/``advisories``.
    """
    records = _load_json_lines(data, "yarn audit")
    vulns: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        payload = record.get("data")
        if isinstance(record.get("type"), str) and record.get("type") == "auditAdvisory" and isinstance(payload, Mapping):
            advisory = payload.get("advisory") or payload
            if isinstance(advisory, Mapping):
                vulns.append(_vuln(
                    advisory.get("module_name"), "",
                    _text((advisory.get("cves") or [""])[0]) if isinstance(advisory.get("cves"), list) else "",
                    _severity(advisory.get("severity")),
                    _text(advisory.get("title")), _text(advisory.get("patched_versions")),
                    source="yarn-audit",
                ))
            continue
        advisories = payload.get("advisories") if isinstance(payload, Mapping) else record.get("advisories")
        if isinstance(advisories, Mapping):
            for advisory in advisories.values():
                if not isinstance(advisory, Mapping):
                    continue
                vulns.append(_vuln(
                    advisory.get("module_name"), "",
                    _text((advisory.get("cves") or [""])[0]) if isinstance(advisory.get("cves"), list) else "",
                    _severity(advisory.get("severity")),
                    _text(advisory.get("title")), _text(advisory.get("patched_versions")),
                    source="yarn-audit",
                ))
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_bundler_audit_results(data: Any) -> dict[str, Any]:
    """Importa bundler-audit e normaliza vulnerabilidades em gems.

    Faz parse do texto do bundler-audit (blocos ``Name:``,
    ``Version:``, ``CVE-...:``/``GHSA-...:`` e ``Criticality:``).
    """
    if isinstance(data, (bytes, bytearray)):
        text = data.decode("utf-8-sig")
    elif isinstance(data, str):
        text = data
    else:
        raise ValidationError("bundler-audit precisa ser texto")
    if len(text) > _MAX_TEXT:
        raise ValidationError("bundler-audit excede o limite de tamanho")
    vulns: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        match = re.match(r"^(Name|Version|CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9-]+|Criticality|URL|Title):\s*(.*)$", line.strip())
        if match is None:
            continue
        key, value = match.group(1), match.group(2).strip()
        if key == "Name":
            if current is not None:
                vulns.append(current)
            current = _vuln(value, source="bundler-audit")
        elif current is None:
            continue
        elif key == "Version":
            current["version"] = value
        elif key in ("Criticality",):
            current["severity"] = _severity(value)
        elif key == "Title":
            current["title"] = value
        else:
            current["cve"] = key if key.startswith(("CVE-", "GHSA-")) else current.get("cve", "")
            if value:
                current["title"] = value
    if current is not None:
        vulns.append(current)
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_composer_audit_results(data: Any) -> dict[str, Any]:
    """Importa composer audit e normaliza vulnerabilidades em PHP.

    Aceita o JSON do composer audit (``advisories`` por pacote, com
    ``advisoryId``/``cve``, ``title``, ``severity`` e
    ``affectedVersions``).
    """
    parsed = _load_json(data, "composer audit")
    if not isinstance(parsed, Mapping):
        raise ValidationError("composer audit precisa ser um objeto JSON")
    advisories = parsed.get("advisories")
    vulns: list[dict[str, Any]] = []
    if isinstance(advisories, Mapping):
        for package, entries in advisories.items():
            for entry in entries if isinstance(entries, list) else []:
                if not isinstance(entry, Mapping):
                    continue
                vulns.append(_vuln(
                    package, _text(entry.get("affectedVersions")), _text(entry.get("cve") or entry.get("advisoryId")),
                    _severity(entry.get("severity")), _text(entry.get("title")),
                    source="composer-audit",
                ))
    elif isinstance(advisories, list):
        for entry in advisories:
            if isinstance(entry, Mapping):
                vulns.append(_vuln(
                    entry.get("package"), _text(entry.get("affectedVersions")),
                    _text(entry.get("cve") or entry.get("advisoryId")),
                    _severity(entry.get("severity")), _text(entry.get("title")),
                    source="composer-audit",
                ))
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def _dependency_check_vulns(root: ET.Element, source: str) -> list[dict[str, Any]]:
    """Extrai vulnerabilidades do XML do OWASP Dependency-Check."""
    vulns: list[dict[str, Any]] = []
    for dependency in root.iter("dependency"):
        file_name = ""
        package = ""
        version = ""
        for child in dependency:
            if child.tag == "fileName":
                file_name = _text(child.text)
            elif child.tag == "packagePath":
                package = _text(child.text)
        match = re.match(r"^(.*?)-(\d[\w.+-]*)\.(?:jar|war|ear|zip|dll|exe|nupkg|gem|whl)$", file_name)
        if match:
            package = package or match.group(1)
            version = match.group(2)
        for vuln in dependency.iter("vulnerability"):
            name = ""
            severity = "unknown"
            description = ""
            for child in vuln:
                if child.tag == "name":
                    name = _text(child.text)
                elif child.tag == "severity":
                    severity = _severity(child.text)
                elif child.tag == "description":
                    description = _text(child.text)
            vulns.append(_vuln(
                package or file_name, version, name, severity,
                description, source=source, file=file_name,
            ))
    return vulns


def audit_maven_dependency_results(data: Any) -> dict[str, Any]:
    """Importa OWASP Dependency-Check de Maven e normaliza achados."""
    root = _parse_xml(data, "Dependency-Check (Maven)")
    vulns = _dependency_check_vulns(root, "dependency-check-maven")
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_gradle_dependency_results(data: Any) -> dict[str, Any]:
    """Importa OWASP Dependency-Check de Gradle e normaliza achados."""
    root = _parse_xml(data, "Dependency-Check (Gradle)")
    vulns = _dependency_check_vulns(root, "dependency-check-gradle")
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_nuget_audit_results(data: Any) -> dict[str, Any]:
    """Importa dotnet list package --vulnerable e normaliza achados.

    Aceita o JSON do ``dotnet list package --vulnerable --format json``
    (``projects`` > ``frameworks`` > ``topLevelPackages`` /
    ``transitivePackages``).
    """
    parsed = _load_json(data, "dotnet list package")
    if not isinstance(parsed, Mapping):
        raise ValidationError("dotnet list package precisa ser um objeto JSON")
    vulns: list[dict[str, Any]] = []
    for project in parsed.get("projects") or []:
        if not isinstance(project, Mapping):
            continue
        for framework in project.get("frameworks") or []:
            if not isinstance(framework, Mapping):
                continue
            for section in ("topLevelPackages", "transitivePackages"):
                for package in framework.get(section) or []:
                    if not isinstance(package, Mapping):
                        continue
                    if not package.get("severity") and not package.get("advisoryUrl"):
                        continue
                    vulns.append(_vuln(
                        package.get("id"), _text(package.get("resolvedVersion")),
                        "", _severity(package.get("severity")),
                        _text(package.get("advisoryUrl")), source="dotnet-list-package",
                        project=_text(project.get("path")),
                        transitive=section == "transitivePackages",
                    ))
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_pnpm_audit_results(data: Any) -> dict[str, Any]:
    """Importa pnpm audit e normaliza vulnerabilidades por pacote.

    Aceita o JSON do pnpm audit (``advisories`` no formato npm v1 ou
    ``vulnerabilities`` no formato npm v2).
    """
    parsed = _load_json(data, "pnpm audit")
    if not isinstance(parsed, Mapping):
        raise ValidationError("pnpm audit precisa ser um objeto JSON")
    vulns: list[dict[str, Any]] = []
    advisories = parsed.get("advisories")
    if isinstance(advisories, Mapping):
        for advisory in advisories.values():
            if not isinstance(advisory, Mapping):
                continue
            cves = advisory.get("cves") or []
            vulns.append(_vuln(
                advisory.get("module_name"), "",
                _text(cves[0]) if isinstance(cves, list) and cves else "",
                _severity(advisory.get("severity")), _text(advisory.get("title")),
                _text(advisory.get("patched_versions")), source="pnpm-audit",
            ))
    vulnerabilities = parsed.get("vulnerabilities")
    if isinstance(vulnerabilities, Mapping):
        for name, entry in vulnerabilities.items():
            if not isinstance(entry, Mapping):
                continue
            for item in entry.get("via") or []:
                if isinstance(item, Mapping):
                    match = re.search(r"(CVE-\d{4}-\d{4,})", _text(item.get("url") or ""))
                    vulns.append(_vuln(
                        name, _text(entry.get("range")),
                        match.group(1) if match else "",
                        _severity(item.get("severity")), _text(item.get("title")),
                        source="pnpm-audit",
                    ))
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


def audit_sbt_dependency_results(data: Any) -> dict[str, Any]:
    """Importa sbt-dependency-check e normaliza achados.

    O sbt-dependency-check emite o mesmo XML do OWASP
    Dependency-Check; o parse é o mesmo usado para Maven/Gradle.
    """
    root = _parse_xml(data, "sbt-dependency-check")
    vulns = _dependency_check_vulns(root, "dependency-check-sbt")
    return {"vulnerabilities": vulns, "summary": _summary_vulns(vulns)}


# ---------------------------------------------------------------------------
# Proveniência, assinaturas e lockfiles
# ---------------------------------------------------------------------------


def _package_list(value: Any, label: str) -> list[dict[str, str]]:
    """Normaliza listas de pacotes ``{name, version}`` de vários formatos."""
    parsed = _load_json(value, label) if isinstance(value, (str, bytes, bytearray)) else value
    packages: list[dict[str, str]] = []
    if isinstance(parsed, Mapping):
        dependencies = parsed.get("dependencies") or parsed.get("packages") or {}
        if isinstance(dependencies, Mapping):
            for name, entry in dependencies.items():
                if isinstance(entry, Mapping):
                    packages.append({"name": _text(name), "version": _text(entry.get("version") or entry.get("resolved") or "")})
                else:
                    packages.append({"name": _text(name), "version": _text(entry)})
        elif isinstance(dependencies, list):
            for entry in dependencies:
                if isinstance(entry, Mapping):
                    packages.append({"name": _text(entry.get("name")), "version": _text(entry.get("version"))})
    elif isinstance(parsed, (list, tuple)):
        for entry in parsed:
            if isinstance(entry, Mapping):
                packages.append({"name": _text(entry.get("name")), "version": _text(entry.get("version"))})
    else:
        raise ValidationError(f"{label} precisa ser lista ou objeto de pacotes")
    if len(packages) > _MAX_ITEMS:
        raise ValidationError(f"{label} excede o limite de {_MAX_ITEMS} pacotes")
    return packages


def audit_package_provenance(lockfiles: Any, attestations: Any) -> dict[str, Any]:
    """Verifica proveniência de pacotes declarados em lockfiles.

    ``lockfiles`` é um dict ``{nome: conteúdo}`` (JSON de lockfile ou
    lista de pacotes) e ``attestations`` é a lista de atestações
    exportadas (``{name, version, verified}``). Pacotes sem atestação
    — ou com atestação não verificada — são sinalizados.
    """
    if not isinstance(lockfiles, Mapping):
        raise ValidationError("lockfiles precisa ser um dict {nome: conteúdo}")
    attested: dict[tuple[str, str], bool] = {}
    for entry in _require_items(attestations, "attestations"):
        if not isinstance(entry, Mapping):
            continue
        attested[(_text(entry.get("name")), _text(entry.get("version")))] = bool(entry.get("verified"))
    missing: list[dict[str, Any]] = []
    checked = 0
    for lockfile_name, content in lockfiles.items():
        for package in _package_list(content, f"lockfile {lockfile_name}"):
            checked += 1
            key = (package["name"], package["version"])
            if key not in attested:
                missing.append({**package, "lockfile": _text(lockfile_name), "reason": "sem atestação"})
            elif not attested[key]:
                missing.append({**package, "lockfile": _text(lockfile_name), "reason": "atestação não verificada"})
    return {"missing_provenance": missing, "checked": checked,
            "summary": {"total": len(missing), "checked": checked}}


def audit_registry_signatures(registry_metadata: Any) -> dict[str, Any]:
    """Verifica assinaturas de pacotes em registros exportados.

    ``registry_metadata`` é a lista exportada de pacotes com
    ``signatures`` (``{type, verified, signer}``). Pacotes sem
    assinatura verificada são sinalizados. Presença de assinatura não
    implica confiança: só confere o metadado declarado.
    """
    items = _require_items(registry_metadata, "registry_metadata")
    unsigned: list[dict[str, Any]] = []
    for entry in items:
        if not isinstance(entry, Mapping):
            continue
        signatures = entry.get("signatures") or []
        verified = any(
            isinstance(sig, Mapping) and bool(sig.get("verified"))
            for sig in signatures
        ) if isinstance(signatures, list) else False
        if not verified:
            unsigned.append({
                "name": _text(entry.get("name")),
                "version": _text(entry.get("version")),
                "registry": _text(entry.get("registry")),
                "signatures": len(signatures) if isinstance(signatures, list) else 0,
            })
    return {"unsigned": unsigned, "checked": len(items),
            "summary": {"total": len(unsigned), "checked": len(items)}}


def audit_lockfile_integrity(manifests: Any, lockfiles: Any) -> dict[str, Any]:
    """Detecta hashes de lockfile divergentes do manifesto.

    Compara versões declaradas no manifesto (``{nome: versão}`` ou
    ``package.json``) com o lockfile (``{nome: {version, integrity}}``)
    e sinaliza divergência de versão e entradas sem hash de
    integridade. O hash nunca é comparado com conteúdo externo.
    """
    if isinstance(manifests, Mapping) and "dependencies" in manifests:
        declared: dict[str, str] = {}
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            entries = manifests.get(section)
            if isinstance(entries, Mapping):
                declared.update({str(k): _text(v) for k, v in entries.items()})
    elif isinstance(manifests, Mapping):
        declared = {str(k): _text(v) for k, v in manifests.items()}
    elif isinstance(manifests, (list, tuple)):
        declared = {}
        for entry in manifests:
            if isinstance(entry, Mapping):
                declared[_text(entry.get("name"))] = _text(entry.get("version"))
    else:
        raise ValidationError("manifests precisa ser dict, package.json ou lista de pacotes")
    if isinstance(lockfiles, Mapping) and "dependencies" in lockfiles:
        locked = _package_list(lockfiles, "lockfile")
        locked_map: dict[str, dict[str, str]] = {}
        for package in locked:
            locked_map[package["name"]] = {"version": package["version"], "integrity": ""}
        raw_deps = lockfiles.get("dependencies")
        if isinstance(raw_deps, Mapping):
            for name, entry in raw_deps.items():
                if isinstance(entry, Mapping):
                    locked_map.setdefault(_text(name), {})["integrity"] = _text(entry.get("integrity") or "")
    elif isinstance(lockfiles, Mapping):
        locked_map = {}
        for name, entry in lockfiles.items():
            if isinstance(entry, Mapping):
                locked_map[_text(name)] = {
                    "version": _text(entry.get("version")),
                    "integrity": _text(entry.get("integrity") or entry.get("hash") or ""),
                }
            else:
                locked_map[_text(name)] = {"version": _text(entry), "integrity": ""}
    else:
        raise ValidationError("lockfiles precisa ser dict de pacotes")
    mismatches: list[dict[str, Any]] = []
    missing_hash: list[dict[str, Any]] = []
    for name, version in declared.items():
        entry = locked_map.get(name)
        if entry is None:
            mismatches.append({"name": name, "declared": version, "locked": None, "reason": "ausente no lockfile"})
            continue
        if entry["version"] and entry["version"] != version:
            mismatches.append({"name": name, "declared": version, "locked": entry["version"], "reason": "versão divergente"})
        if not entry.get("integrity"):
            missing_hash.append({"name": name, "version": entry["version"], "reason": "sem hash de integridade"})
    return {"mismatches": mismatches, "missing_hash": missing_hash,
            "checked": len(declared),
            "summary": {"mismatches": len(mismatches), "missing_hash": len(missing_hash)}}


# ---------------------------------------------------------------------------
# SBOM: transitivas, EOL, duplicatas e tendências
# ---------------------------------------------------------------------------


def audit_transitive_vulnerabilities(sbom: Any, vulnerabilities: Any) -> dict[str, Any]:
    """Sinaliza vulnerabilidades em dependências transitivas do SBOM.

    Reconstrói o grafo de dependências do SBOM e classifica cada
    vulnerabilidade informada como direta (raiz do grafo) ou transitiva
    (alcançada por outra dependência), com a profundidade no grafo.
    """
    doc = as_sbom_document(sbom)
    graph = build_dependency_graph(doc)
    # Referências conhecidas de cada componente -> ref do nó no grafo.
    ref_of: dict[str, str] = {}
    for component in doc.components:
        candidates = [
            _text(getattr(component, "purl", "")),
            component_label(component),
            _text(getattr(component, "name", "")),
        ]
        extra = getattr(component, "extra", {}) or {}
        if isinstance(extra, Mapping):
            for key in ("bom-ref", "SPDXID", "spdxId", "id"):
                if _text(extra.get(key)):
                    candidates.append(_text(extra[key]))
        candidates = [item for item in candidates if item]
        primary = next((item for item in candidates if item in graph.nodes), None)
        primary = primary or (candidates[0] if candidates else "")
        for item in candidates:
            ref_of.setdefault(item, primary)
    # Profundidade de cada nó a partir das raízes (0 = direta).
    depths: dict[str, int] = {}
    frontier = list(graph.roots)
    depth = 0
    while frontier:
        nxt: list[str] = []
        for item in frontier:
            if item in depths:
                continue
            depths[item] = depth
            node = graph.nodes.get(item)
            if node is not None:
                nxt.extend(node.children)
        frontier = nxt
        depth += 1
        if depth > 64:
            break
    results: list[dict[str, Any]] = []
    for vuln in _require_items(vulnerabilities, "vulnerabilities"):
        if not isinstance(vuln, Mapping):
            continue
        target = _text(vuln.get("component") or vuln.get("package") or "")
        node = ref_of.get(target)
        if node is None:
            results.append({
                "cve": _text(vuln.get("cve") or vuln.get("id") or ""),
                "component": target, "status": "not_in_sbom",
                "depth": None, "transitive": None,
            })
            continue
        found_depth = depths.get(node, 0)
        direct = found_depth == 0
        results.append({
            "cve": _text(vuln.get("cve") or vuln.get("id") or ""),
            "component": target,
            "status": "transitive" if not direct else "direct",
            "depth": found_depth, "transitive": not direct,
        })
    transitive = sum(1 for item in results if item.get("transitive"))
    return {"vulnerabilities": results, "checked": len(results),
            "summary": {"total": len(results), "transitive": transitive,
                        "direct": sum(1 for item in results if item.get("transitive") is False)}}


def audit_end_of_life_components(sbom: Any, eol_catalog: Any,
                                 as_of: str | date | None = None) -> dict[str, Any]:
    """Lista componentes com versão em fim de vida em SBOMs.

    ``eol_catalog`` é o catálogo EOL exportado: dict
    ``{produto: {eol_date: "AAAA-MM-DD"}}`` ou lista de
    ``{product, eol_date, cycle}``. Um componente é EOL quando a data
    de fim de vida do produto é anterior a ``as_of`` (padrão: hoje).
    """
    components = _sbom_components(sbom)
    if as_of is None:
        ref_date = date.today()
    elif isinstance(as_of, date):
        ref_date = as_of
    else:
        try:
            ref_date = date.fromisoformat(_text(as_of))
        except ValueError as exc:
            raise ValidationError(f"as_of inválido: {as_of}") from exc
    catalog: dict[str, date] = {}
    if isinstance(eol_catalog, Mapping):
        for product, entry in eol_catalog.items():
            raw = entry.get("eol_date") if isinstance(entry, Mapping) else entry
            try:
                catalog[_text(product).lower()] = date.fromisoformat(_text(raw))
            except ValueError:
                continue
    else:
        for entry in _require_items(eol_catalog, "eol_catalog"):
            if not isinstance(entry, Mapping):
                continue
            try:
                catalog[_text(entry.get("product")).lower()] = date.fromisoformat(_text(entry.get("eol_date")))
            except ValueError:
                continue
    eol: list[dict[str, Any]] = []
    for component in components:
        name = _text(getattr(component, "name", "")).lower()
        eol_date = catalog.get(name)
        if eol_date is not None and eol_date < ref_date:
            eol.append({
                "component": component_label(component),
                "eol_date": eol_date.isoformat(),
                "as_of": ref_date.isoformat(),
            })
    return {"end_of_life": eol, "checked": len(components),
            "summary": {"total": len(eol), "checked": len(components)}}


def audit_duplicate_components(sbom: Any) -> dict[str, Any]:
    """Detecta componentes duplicados com versões distintas no SBOM.

    Agrupa por identidade sem versão (purl base ou nome) e sinaliza
    os grupos com mais de uma versão distinta.
    """
    components = _sbom_components(sbom)
    groups: dict[str, dict[str, Any]] = {}
    for component in components:
        identity = component_identity(component)
        entry = groups.setdefault(identity, {"versions": set(), "labels": []})
        entry["versions"].add(_text(getattr(component, "version", "")))
        entry["labels"].append(component_label(component))
    duplicates: list[dict[str, Any]] = []
    for identity, entry in sorted(groups.items()):
        versions = sorted(entry["versions"])
        if len(versions) > 1:
            duplicates.append({
                "identity": identity,
                "versions": versions,
                "components": sorted(set(entry["labels"])),
            })
    return {"duplicates": duplicates, "checked": len(components),
            "summary": {"total": len(duplicates), "checked": len(components)}}


def audit_sbom_diff_trends(sboms: Any) -> dict[str, Any]:
    """Analisa tendências de mudança entre SBOMs ao longo do tempo.

    ``sboms`` é uma lista de pares ``(rótulo, sbom)`` ou de SBOMs
    (o rótulo vira o índice). Devolve, por snapshot, contagem de
    componentes e, entre snapshots consecutivos, adicionados, removidos
    e atualizados (mesma identidade, versão diferente).
    """
    items = _require_items(sboms, "sboms")
    if len(items) < 2:
        raise ValidationError("sbom_diff_trends precisa de ao menos 2 SBOMs")
    snapshots: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if isinstance(item, (list, tuple)) and len(item) == 2:
            label, raw = _text(item[0]) or f"snapshot-{index}", item[1]
        else:
            label, raw = f"snapshot-{index}", item
        doc = as_sbom_document(raw)
        identities: dict[str, str] = {}
        for component in doc.components:
            identities[component_identity(component)] = _text(getattr(component, "version", ""))
        snapshots.append({"label": label, "components": len(doc.components),
                          "identities": identities})
    transitions: list[dict[str, Any]] = []
    for previous, current in zip(snapshots, snapshots[1:]):
        prev_ids = previous["identities"]
        curr_ids = current["identities"]
        added = sorted(set(curr_ids) - set(prev_ids))
        removed = sorted(set(prev_ids) - set(curr_ids))
        updated = sorted(name for name in set(prev_ids) & set(curr_ids)
                         if prev_ids[name] != curr_ids[name])
        transitions.append({
            "from": previous["label"], "to": current["label"],
            "added": added, "removed": removed, "updated": updated,
            "counts": {"added": len(added), "removed": len(removed), "updated": len(updated)},
        })
    totals = [snap["components"] for snap in snapshots]
    trend = "stable"
    if len(totals) >= 2:
        if totals[-1] > totals[0]:
            trend = "growing"
        elif totals[-1] < totals[0]:
            trend = "shrinking"
    return {
        "snapshots": [{"label": snap["label"], "components": snap["components"]} for snap in snapshots],
        "transitions": transitions,
        "trend": trend,
        "summary": {
            "snapshots": len(snapshots),
            "total_added": sum(t["counts"]["added"] for t in transitions),
            "total_removed": sum(t["counts"]["removed"] for t in transitions),
            "total_updated": sum(t["counts"]["updated"] for t in transitions),
        },
    }
