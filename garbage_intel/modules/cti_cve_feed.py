"""Feed de CVEs: parse CVE JSON 5.0, EPSS, CWE e índices locais.

Funções passivas e offline sobre dados de CVE fornecidos pelo operador
(feeds NVD/CVE.org, snapshots EPSS e catálogos CWE): parse e
normalização de registros CVE JSON 5.0, ingestão em lote, diff de
snapshots, consulta e tendência de EPSS, mapeamento CWE, versões
afetadas, verificação de exploit público conhecido em índice local,
classificação de referências, estado e confiança do atribuidor.

Só são tratados dados de fontes públicas de vulnerabilidades; nada
aqui acessa dado restrito, burla autenticação ou identifica pessoas.
Limitação LGPD: descrições e referências de CVE são públicas por
natureza; nenhum dado pessoal é coletado ou correlacionado.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable

from ..errors import ValidationError
from ..offline_common import canonical, stable_id

MAX_ITEMS = 100_000
MAX_TEXT = 1_000_000
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}\Z", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+\Z", re.IGNORECASE)
_CVSS_SEVERITIES = ("none", "low", "medium", "high", "critical")
_REFERENCE_TYPES = {
    "advisory": ("advisory", "vendor-advisory", "vendor advisory", "security-advisory"),
    "patch": ("patch", "fix", "update"),
    "exploit": ("exploit", "exploit-db", "poc", "proof-of-concept"),
    "article": ("article", "blog", "news", "press-release"),
    "reference": ("reference", "info", "third-party-advisory"),
}


def _text(value: Any, field: str, max_len: int = 10_000) -> str:
    """Valida uma string não vazia e devolve-a sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia", field=field)
    if len(value) > max_len:
        raise ValidationError(f"{field} excede o tamanho máximo", field=field)
    return value.strip()


def _opt_text(value: Any, field: str, max_len: int = 10_000) -> str:
    """Texto opcional: ``""`` quando ausente, validado quando presente."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} deve ser uma string", field=field)
    if len(value) > max_len:
        raise ValidationError(f"{field} excede o tamanho máximo", field=field)
    return value.strip()


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > MAX_ITEMS:
        raise ValidationError(f"{field} excede {MAX_ITEMS} itens", field=field)
    return value


def _load_json(value: Any, field: str) -> Any:
    """Aceita dict/list já carregados ou texto/bytes JSON."""
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{field} não é UTF-8 válido", field=field) from exc
    if isinstance(value, str):
        if len(value) > MAX_TEXT:
            raise ValidationError(f"{field} excede o tamanho máximo", field=field)
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{field} não é JSON válido: {exc}", field=field) from exc
    raise ValidationError(f"{field} deve ser dict, lista, texto ou bytes JSON", field=field)


def _validate_cve_id(value: Any, field: str = "cve_id") -> str:
    """Valida um identificador CVE (``CVE-AAAA-NNNN``)."""
    text = _text(value, field, 32)
    if not _CVE_RE.match(text.upper()):
        raise ValidationError(f"{field} inválido: {value!r}", field=field)
    return text.upper()


def _parse_time(value: Any) -> datetime | None:
    """Faz o parse de um timestamp ISO 8601; ``None`` quando inválido."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _descriptions(container: Any) -> list[dict[str, str]]:
    """Extrai descrições ``[{lang, value}]`` de um contêiner CVE JSON 5.0."""
    result: list[dict[str, str]] = []
    if isinstance(container, dict):
        items = container.get("descriptions") or []
    elif isinstance(container, list):
        items = container
    else:
        return result
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("value"), str):
            result.append({"lang": str(item.get("lang") or "en"),
                           "value": item["value"]})
    return result


def _cvss_from_metrics(metrics: Any) -> dict[str, Any]:
    """Extrai o melhor CVSS (maior baseScore) das métricas CVE JSON 5.0."""
    best: dict[str, Any] = {"version": "", "base_score": None, "severity": "",
                            "vector": ""}
    if not isinstance(metrics, list):
        return best
    for entry in metrics:
        if not isinstance(entry, dict):
            continue
        for key in ("cvssV3_1", "cvssV3_0", "cvssV2_0"):
            metric = entry.get(key)
            if not isinstance(metric, dict):
                continue
            score = metric.get("baseScore")
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                if best["base_score"] is None or score > best["base_score"]:
                    best = {"version": key, "base_score": float(score),
                            "severity": str(metric.get("baseSeverity") or "").lower(),
                            "vector": str(metric.get("vectorString") or "")}
    return best


# ---------------------------------------------------------------------------
# Parse e ingestão


def cve_json_parse(record: Any) -> dict[str, Any]:
    """Interpreta um registro CVE no formato CVE JSON 5.0 e normaliza os campos.

    Aceita dict ou JSON (registro raiz ou ``{"cveMetadata": ...,
    "containers": {"cna": ...}}``). Devolve id, estado, atribuidor,
    datas, descrições, CVSS (melhor baseScore), CWEs, produtos afetados
    e referências.
    """
    data = _require_dict(_load_json(record, "record"), "record")
    metadata = data.get("cveMetadata") or {}
    if not isinstance(metadata, dict):
        raise ValidationError("cveMetadata deve ser um objeto", field="record")
    cve_id = _validate_cve_id(metadata.get("cveId") or data.get("id") or data.get("cve_id"))
    containers = data.get("containers") or {}
    if not isinstance(containers, dict):
        raise ValidationError("containers deve ser um objeto", field="record")
    cna = containers.get("cna") or {}
    if not isinstance(cna, dict):
        raise ValidationError("containers.cna deve ser um objeto", field="record")
    affected: list[dict[str, Any]] = []
    for entry in cna.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        versions: list[dict[str, str]] = []
        for version in entry.get("versions") or []:
            if isinstance(version, dict):
                versions.append({
                    "version": str(version.get("version") or ""),
                    "status": str(version.get("status") or ""),
                    "lessThan": str(version.get("lessThan") or ""),
                    "lessThanOrEqual": str(version.get("lessThanOrEqual") or ""),
                })
        affected.append({
            "vendor": str(entry.get("vendor") or ""),
            "product": str(entry.get("product") or ""),
            "versions": versions,
        })
    references: list[dict[str, str]] = []
    for ref in cna.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            references.append({"url": str(ref["url"]),
                               "name": str(ref.get("name") or ""),
                               "tags": [str(tag) for tag in ref.get("tags") or [] if isinstance(tag, str)]})
    cwes: list[str] = []
    for weakness in cna.get("problemTypes") or []:
        if not isinstance(weakness, dict):
            continue
        for item in weakness.get("descriptions") or []:
            if isinstance(item, dict):
                cwe = str(item.get("cweId") or "")
                if _CWE_RE.match(cwe) and cwe.upper() not in cwes:
                    cwes.append(cwe.upper())
    descriptions = _descriptions(cna)
    if not descriptions:
        descriptions = _descriptions(data.get("descriptions"))
    cvss = _cvss_from_metrics(cna.get("metrics"))
    return {
        "cve_id": cve_id,
        "state": str(metadata.get("state") or data.get("state") or "PUBLISHED"),
        "assigner": str(metadata.get("assignerShortName") or metadata.get("assignerOrgId") or ""),
        "date_published": str(metadata.get("datePublished") or ""),
        "date_updated": str(metadata.get("dateUpdated") or ""),
        "title": str(cna.get("title") or ""),
        "descriptions": descriptions,
        "description": descriptions[0]["value"] if descriptions else "",
        "cvss": cvss,
        "cwes": cwes,
        "affected": affected,
        "references": references,
        "reference_count": len(references),
    }


def cve_feed_ingest(feed_data: Any, *, existing: Any = None) -> dict[str, Any]:
    """Ingere um arquivo de feed CVE (NVD ou CVE.org) em lote para o banco local.

    Aceita uma lista de registros, um dict com ``vulnerabilities`` (NVD)
    ou ``cves`` (CVE.org), ou JSON equivalente. Cada registro é
    normalizado com :func:`cve_json_parse` (registros NVD com
    ``{"cve": {...}}`` são adaptados). Registros já presentes em
    ``existing`` (lista de ids) são pulados; inválidos vão para
    ``errors`` sem abortar o lote.
    """
    data = _load_json(feed_data, "feed")
    if isinstance(data, dict):
        raw_records = data.get("vulnerabilities") or data.get("cves") or data.get("items") or []
    elif isinstance(data, list):
        raw_records = data
    else:
        raise ValidationError("feed CVE deve ser dict ou lista", field="feed")
    records = _require_list(raw_records, "records")
    seen_ids: set[str] = set()
    if existing is not None:
        for item in _require_list(existing, "existing"):
            seen_ids.add(str(item).upper())
    ingested: list[dict[str, Any]] = []
    skipped: list[str] = []
    errors: list[str] = []
    for index, raw in enumerate(records):
        try:
            if isinstance(raw, dict) and isinstance(raw.get("cve"), dict):
                cve = raw["cve"]
                adapted = {
                    "cveMetadata": {
                        "cveId": cve.get("id"),
                        "state": cve.get("vulnStatus", "PUBLISHED"),
                        "datePublished": cve.get("published"),
                        "dateUpdated": cve.get("lastModified"),
                    },
                    "containers": {"cna": {
                        "descriptions": cve.get("descriptions") or [],
                        "metrics": [{"cvssV3_1": metric} for metric in [cve.get("metrics", {}).get("cvssMetricV31", [{}])[0].get("cvssData")] if metric] if isinstance(cve.get("metrics"), dict) else [],
                        "references": [{"url": ref.get("url"), "tags": ref.get("tags") or []} for ref in cve.get("references") or []],
                    }},
                }
                parsed = cve_json_parse(adapted)
            else:
                parsed = cve_json_parse(raw)
        except (ValidationError, KeyError, IndexError, TypeError) as exc:
            errors.append(f"registro {index}: {exc}")
            continue
        if parsed["cve_id"] in seen_ids:
            skipped.append(parsed["cve_id"])
            continue
        seen_ids.add(parsed["cve_id"])
        ingested.append(parsed)
    return {"ingested": ingested, "ingested_count": len(ingested),
            "skipped": skipped, "skipped_count": len(skipped),
            "errors": errors, "error_count": len(errors),
            "total": len(records)}


def cve_feed_diff(old: Any, new: Any) -> dict[str, Any]:
    """Compara dois snapshots de feed CVE e lista CVEs novas, alteradas e removidas.

    Cada snapshot é uma lista de registros normalizados (ou brutos, que
    são normalizados aqui). A comparação usa o hash canônico do registro:
    mesmo id com conteúdo diferente é ``changed``.
    """
    def index(snapshot: Any, field: str) -> dict[str, dict[str, Any]]:
        data = _load_json(snapshot, field)
        if isinstance(data, dict):
            records = data.get("vulnerabilities") or data.get("cves") or []
        elif isinstance(data, list):
            records = data
        else:
            raise ValidationError(f"{field} deve ser dict ou lista", field=field)
        result: dict[str, dict[str, Any]] = {}
        for raw in _require_list(records, field):
            if isinstance(raw, dict) and "cve_id" in raw:
                parsed = raw
            else:
                parsed = cve_json_parse(raw)
            result[parsed["cve_id"]] = parsed
        return result
    old_map = index(old, "old")
    new_map = index(new, "new")
    added = [item for cve_id, item in new_map.items() if cve_id not in old_map]
    removed = [item for cve_id, item in old_map.items() if cve_id not in new_map]
    changed = [new_map[cve_id] for cve_id in new_map
               if cve_id in old_map and canonical(new_map[cve_id]) != canonical(old_map[cve_id])]
    unchanged = [item for cve_id, item in new_map.items()
                 if cve_id in old_map and canonical(item) == canonical(old_map[cve_id])]
    return {"added": added, "removed": removed, "changed": changed,
            "unchanged": unchanged, "added_count": len(added),
            "removed_count": len(removed), "changed_count": len(changed),
            "unchanged_count": len(unchanged)}


# ---------------------------------------------------------------------------
# EPSS


def epss_score_lookup(epss_data: Any, cve_id: str) -> dict[str, Any]:
    """Consulta o escore EPSS local de uma CVE e o percentil correspondente.

    ``epss_data`` é um dict ``cve_id -> {"epss": n, "percentile": n}``
    ou uma lista de dicts com ``cve``/``cve_id``, ``epss`` e
    ``percentile``. Devolve ``found`` falso quando a CVE não está no
    conjunto local (sem acesso à rede).
    """
    target = _validate_cve_id(cve_id)
    entry: dict[str, Any] | None = None
    if isinstance(epss_data, dict):
        raw = epss_data.get(target) or epss_data.get(target.lower())
        if isinstance(raw, dict):
            entry = raw
        elif isinstance(raw, (int, float)):
            entry = {"epss": raw}
    elif isinstance(epss_data, list):
        for item in epss_data:
            if isinstance(item, dict) and str(item.get("cve") or item.get("cve_id") or "").upper() == target:
                entry = item
                break
    else:
        raise ValidationError("epss_data deve ser dict ou lista", field="epss_data")
    if entry is None:
        return {"cve_id": target, "found": False, "epss": None, "percentile": None}
    epss = entry.get("epss")
    if isinstance(epss, bool) or not isinstance(epss, (int, float)) or not 0 <= epss <= 1:
        raise ValidationError("epss deve ser um número entre 0 e 1", field="epss_data")
    percentile = entry.get("percentile")
    if percentile is not None and (isinstance(percentile, bool) or not isinstance(percentile, (int, float)) or not 0 <= percentile <= 1):
        raise ValidationError("percentile deve ser um número entre 0 e 1", field="epss_data")
    return {"cve_id": target, "found": True, "epss": round(float(epss), 5),
            "percentile": round(float(percentile), 5) if percentile is not None else None,
            "date": str(entry.get("date") or "")}


def epss_trend_analyze(snapshots: Any, cve_id: str) -> dict[str, Any]:
    """Analisa a tendência do EPSS de uma CVE ao longo de snapshots.

    ``snapshots`` é uma lista de ``{"date": "ISO", "epss": {...}}`` no
    formato aceito por :func:`epss_score_lookup`. Devolve a série, a
    variação total e a tendência (``rising``/``falling``/``stable``).
    """
    target = _validate_cve_id(cve_id)
    raw = _require_list(snapshots, "snapshots")
    series: list[dict[str, Any]] = []
    for entry in raw:
        item = _require_dict(entry, "snapshot")
        lookup = epss_score_lookup(item.get("epss") or item.get("data") or {}, target)
        if lookup["found"]:
            series.append({"date": str(item.get("date") or ""),
                           "epss": lookup["epss"],
                           "percentile": lookup["percentile"]})
    series.sort(key=lambda point: point["date"])
    if len(series) < 2:
        return {"cve_id": target, "series": series, "points": len(series),
                "trend": "insufficient_data", "delta": 0.0,
                "first": series[0]["epss"] if series else None,
                "last": series[-1]["epss"] if series else None}
    delta = round(series[-1]["epss"] - series[0]["epss"], 5)
    trend = "rising" if delta > 0.01 else ("falling" if delta < -0.01 else "stable")
    return {"cve_id": target, "series": series, "points": len(series),
            "trend": trend, "delta": delta,
            "first": series[0]["epss"], "last": series[-1]["epss"],
            "max": max(point["epss"] for point in series),
            "min": min(point["epss"] for point in series)}


# ---------------------------------------------------------------------------
# CWE


def cwe_weakness_map(cve_record: Any, *, cwe_catalog: Any = None) -> dict[str, Any]:
    """Mapeia uma CVE às fraquezas CWE associadas com descrições.

    Extrai os CWEs do registro (normalizado ou CVE JSON 5.0) e, quando
    ``cwe_catalog`` (dict ``CWE-n -> {"name": ..., "description": ...}``)
    é informado, anexa nome e descrição de cada fraqueza.
    """
    if isinstance(cve_record, dict) and "cwes" in cve_record:
        cwes = [str(item).upper() for item in cve_record.get("cwes") or []]
        cve_id = str(cve_record.get("cve_id") or "")
    else:
        parsed = cve_json_parse(cve_record)
        cwes = parsed["cwes"]
        cve_id = parsed["cve_id"]
    catalog: dict[str, Any] = {}
    if cwe_catalog is not None:
        catalog = _require_dict(cwe_catalog, "cwe_catalog")
    weaknesses: list[dict[str, Any]] = []
    for cwe in cwes:
        if not _CWE_RE.match(cwe):
            raise ValidationError(f"CWE inválida: {cwe!r}", field="cve_record")
        info = catalog.get(cwe) or catalog.get(cwe.lower()) or {}
        if not isinstance(info, dict):
            raise ValidationError("cwe_catalog deve mapear CWE -> dict", field="cwe_catalog")
        weaknesses.append({
            "cwe": cwe,
            "name": str(info.get("name") or ""),
            "description": str(info.get("description") or ""),
            "known": bool(info),
        })
    return {"cve_id": cve_id, "cwes": cwes, "weaknesses": weaknesses,
            "count": len(weaknesses)}


def cwe_category_tree(categories: Any) -> dict[str, Any]:
    """Expõe a árvore de categorias CWE com fraquezas filhas.

    ``categories`` é uma lista de dicts com ``id`` (ex.: ``CWE-119`` ou
    ``CWE-707``), ``name`` e ``children`` (ids de CWEs filhas, ou dicts
    aninhados). Devolve a árvore normalizada e a contagem de nós.
    """
    raw = _require_list(categories, "categories")

    def normalize(node: Any, depth: int = 0) -> dict[str, Any]:
        if depth > 10:
            raise ValidationError("árvore CWE profunda demais", field="categories")
        item = _require_dict(node, "category")
        node_id = str(item.get("id") or item.get("cwe") or "")
        if not _CWE_RE.match(node_id.upper()):
            raise ValidationError(f"id CWE inválido: {node_id!r}", field="categories")
        children: list[dict[str, Any]] = []
        for child in item.get("children") or []:
            if isinstance(child, str):
                if not _CWE_RE.match(child.upper()):
                    raise ValidationError(f"id CWE inválido: {child!r}", field="categories")
                children.append({"id": child.upper(), "name": "", "children": []})
            else:
                children.append(normalize(child, depth + 1))
        return {"id": node_id.upper(), "name": str(item.get("name") or ""),
                "children": children, "child_count": len(children)}
    tree = [normalize(node) for node in raw]

    def count(nodes: list[dict[str, Any]]) -> int:
        return sum(1 + count(node["children"]) for node in nodes)
    return {"tree": tree, "root_count": len(tree), "total_nodes": count(tree)}


# ---------------------------------------------------------------------------
# Versões, exploits, referências e idioma


def cve_affected_versions(cve_record: Any) -> dict[str, Any]:
    """Lista as faixas de versões afetadas de uma CVE por produto.

    A partir do registro normalizado (ou CVE JSON 5.0), devolve por
    produto/fornecedor as versões afetadas com status e limites
    (``lessThan``/``lessThanOrEqual``).
    """
    if isinstance(cve_record, dict) and "affected" in cve_record:
        affected = cve_record["affected"]
        cve_id = str(cve_record.get("cve_id") or "")
    else:
        parsed = cve_json_parse(cve_record)
        affected = parsed["affected"]
        cve_id = parsed["cve_id"]
    products: list[dict[str, Any]] = []
    for entry in _require_list(affected, "affected"):
        item = _require_dict(entry, "affected")
        versions = []
        for version in item.get("versions") or []:
            if isinstance(version, dict):
                versions.append({
                    "version": str(version.get("version") or ""),
                    "status": str(version.get("status") or ""),
                    "lessThan": str(version.get("lessThan") or ""),
                    "lessThanOrEqual": str(version.get("lessThanOrEqual") or ""),
                })
        products.append({"vendor": str(item.get("vendor") or ""),
                         "product": str(item.get("product") or ""),
                         "versions": versions,
                         "affected_count": len([v for v in versions if v["status"] == "affected"])})
    return {"cve_id": cve_id, "products": products,
            "product_count": len(products)}


def cve_exploit_available_check(cve_id: str, *, exploit_index: Any = None) -> dict[str, Any]:
    """Indica se há exploit público conhecido para uma CVE em fontes locais.

    ``exploit_index`` é um dict ``cve_id -> info`` ou uma lista de ids/
    dicts com ``cve``. Sem índice local, devolve ``available`` falso e
    ``checked`` falso (nada foi consultado). Nunca busca exploit na
    rede nem baixa código de exploit.
    """
    target = _validate_cve_id(cve_id)
    if exploit_index is None:
        return {"cve_id": target, "available": False, "checked": False,
                "sources": [], "note": "sem índice local de exploits"}
    sources: list[str] = []
    if isinstance(exploit_index, dict):
        raw = exploit_index.get(target) or exploit_index.get(target.lower())
        if isinstance(raw, dict):
            sources = [str(item) for item in raw.get("sources") or [] if isinstance(item, str)]
            if raw.get("source"):
                sources.append(str(raw["source"]))
        elif raw is not None:
            sources = ["local-index"]
    elif isinstance(exploit_index, list):
        for item in exploit_index:
            if isinstance(item, str) and item.upper() == target:
                sources = ["local-index"]
            elif isinstance(item, dict) and str(item.get("cve") or item.get("cve_id") or "").upper() == target:
                sources = [str(s) for s in item.get("sources") or [] if isinstance(s, str)] or ["local-index"]
    else:
        raise ValidationError("exploit_index deve ser dict, lista ou None", field="exploit_index")
    return {"cve_id": target, "available": bool(sources), "checked": True,
            "sources": sorted(set(sources))}


def cve_reference_classify(references: Any) -> dict[str, Any]:
    """Classifica referências de uma CVE por tipo (advisory, patch, exploit, artigo).

    Usa as tags da referência (quando presentes) e palavras-chave da
    URL. Referências sem pista caem em ``reference``.
    """
    raw = _require_list(references, "references")
    classified: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for ref in raw:
        if isinstance(ref, str):
            item = {"url": ref, "tags": []}
        else:
            item = _require_dict(ref, "reference")
        url = str(item.get("url") or "")
        if not url:
            raise ValidationError("referência sem url", field="references")
        tags = [str(tag).lower() for tag in item.get("tags") or [] if isinstance(tag, str)]
        haystack = " ".join(tags + [url.lower()])
        category = "reference"
        for kind, markers in _REFERENCE_TYPES.items():
            if any(marker in haystack for marker in markers):
                category = kind
                break
        by_type[category] = by_type.get(category, 0) + 1
        classified.append({"url": url, "name": str(item.get("name") or ""),
                           "type": category, "tags": tags})
    return {"references": classified, "count": len(classified),
            "by_type": dict(sorted(by_type.items()))}


def cve_description_language(record: Any, *, preferred: str = "en") -> dict[str, Any]:
    """Extrai a descrição de uma CVE no idioma preferido quando disponível.

    Procura a descrição em ``preferred`` (padrão ``en``) e cai para a
    primeira disponível quando não há. Devolve a descrição, o idioma
    usado e os idiomas disponíveis.
    """
    lang = _text(preferred, "preferred", 10).lower()
    if isinstance(record, dict) and "descriptions" in record:
        descriptions = _descriptions(record)
        cve_id = str(record.get("cve_id") or "")
    else:
        parsed = cve_json_parse(record)
        descriptions = parsed["descriptions"]
        cve_id = parsed["cve_id"]
    if not descriptions:
        raise ValidationError("registro sem descrições", field="record")
    available = [item["lang"] for item in descriptions]
    chosen = next((item for item in descriptions if item["lang"].lower() == lang), None)
    fallback = chosen is None
    chosen = chosen or descriptions[0]
    return {"cve_id": cve_id, "description": chosen["value"],
            "lang": chosen["lang"], "preferred": lang,
            "fallback": fallback, "available_langs": available}


# ---------------------------------------------------------------------------
# Estado, atribuidor e índice


def cve_state_track(history: Any) -> dict[str, Any]:
    """Acompanha o estado de uma CVE (publicada, rejeitada, reservada) ao longo do tempo.

    ``history`` é uma lista de ``{"state": ..., "at": "ISO"}`` (ou de
    estados simples, em ordem). Devolve o estado atual, as transições
    e se a CVE foi rejeitada em algum momento.
    """
    raw = _require_list(history, "history")
    if not raw:
        raise ValidationError("history não pode ser vazio", field="history")
    valid_states = {"published", "rejected", "reserved", "publicada", "rejeitada", "reservada"}
    transitions: list[dict[str, str]] = []
    previous: str | None = None
    for entry in raw:
        if isinstance(entry, dict):
            state = str(entry.get("state") or "").strip().lower()
            at = str(entry.get("at") or entry.get("date") or "")
        elif isinstance(entry, str):
            state, at = entry.strip().lower(), ""
        else:
            raise ValidationError("history deve ter dicts ou strings", field="history")
        if state not in valid_states:
            raise ValidationError(f"estado inválido: {state!r}", field="history")
        if previous is not None and state != previous:
            transitions.append({"from": previous, "to": state, "at": at})
        previous = state
    current = previous or ""
    return {"current_state": current, "transitions": transitions,
            "transition_count": len(transitions),
            "ever_rejected": any(t["to"] in ("rejected", "rejeitada") for t in transitions)
            or current in ("rejected", "rejeitada"),
            "history_count": len(raw)}


def cve_assigner_trust(assigner: str, *, history: Any = None) -> dict[str, Any]:
    """Avalia a confiabilidade do atribuidor de uma CVE pelo histórico local.

    ``history`` é uma lista de dicts com ``assigner`` e ``accurate``
    (bool, se a CVE atribuída se confirmou). Sem histórico, devolve o
    escore neutro 50 com ``based_on`` 0. O escore é a fração de acertos
    ponderada pelo volume (poucas amostras puxam para 50).
    """
    name = _text(assigner, "assigner", 200)
    if history is None:
        return {"assigner": name, "trust": 50.0, "based_on": 0,
                "accurate": 0, "total": 0, "note": "sem histórico local"}
    raw = _require_list(history, "history")
    relevant = [item for item in raw
                if isinstance(item, dict) and str(item.get("assigner") or "").strip().lower() == name.lower()]
    if not relevant:
        return {"assigner": name, "trust": 50.0, "based_on": 0,
                "accurate": 0, "total": 0, "note": "atribuidor sem histórico local"}
    accurate = sum(1 for item in relevant if item.get("accurate"))
    total = len(relevant)
    trust = round(100 * (accurate + 1) / (total + 2), 2)  # suavização de Laplace
    return {"assigner": name, "trust": trust, "based_on": total,
            "accurate": accurate, "total": total,
            "accuracy": round(accurate / total, 4)}


def cve_vendor_product_index(records: Any) -> dict[str, Any]:
    """Indexa CVEs por fornecedor e produto para consulta rápida.

    A partir de registros normalizados (ou CVE JSON 5.0), constrói
    ``{vendor: {product: [cve_ids]}}`` com ids ordenados e sem
    duplicatas, mais as contagens por fornecedor.
    """
    raw = _require_list(records, "records")
    index: dict[str, dict[str, list[str]]] = {}
    for entry in raw:
        if isinstance(entry, dict) and "affected" in entry:
            parsed = entry
        else:
            parsed = cve_json_parse(entry)
        cve_id = parsed["cve_id"]
        for product in parsed["affected"]:
            vendor = str(product.get("vendor") or "unknown").strip() or "unknown"
            name = str(product.get("product") or "unknown").strip() or "unknown"
            bucket = index.setdefault(vendor, {}).setdefault(name, [])
            if cve_id not in bucket:
                bucket.append(cve_id)
    for vendor in index:
        for product in index[vendor]:
            index[vendor][product] = sorted(index[vendor][product])
    counts = {vendor: sum(len(products) for products in prods.values())
              for vendor, prods in index.items()}
    return {"index": index, "vendors": sorted(index),
            "vendor_count": len(index),
            "counts_by_vendor": dict(sorted(counts.items())),
            "total_cves": len({cve_id for prods in index.values()
                               for ids in prods.values() for cve_id in ids})}
