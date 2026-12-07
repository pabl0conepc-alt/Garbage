"""Ciclo de vida de vulnerabilidades: acompanhamento de correção de CVE (grupo F, lote F05).

Acompanha o status de correção de uma CVE por produto e versão, comparando
a versão instalada com a versão corrigida declarada.

Tudo aqui é offline e só biblioteca padrão: a CVE e os produtos entram como
dicts já fornecidos pelo operador; nenhuma função faz requisição de rede nem
executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só acompanha vulnerabilidades públicas (CVEs)
e versões de produtos declaradas pelo operador. Não resolve pessoas, não
busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "cve_patch_track",
]

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_VERSION_PART_RE = re.compile(r"\d+|[A-Za-z]+")


def _version_key(version: str) -> tuple[Any, ...]:
    """Chave comparável de versão: números como int, texto como str minúscula.

    Partes não numéricas (``rc1``, ``beta``) ordenam antes da versão final
    correspondente, porque ficam como tuplas ``(0, texto)`` antes de
    ``(1,)`` da parte numérica seguinte.
    """
    key: list[tuple[int, Any]] = []
    for part in _VERSION_PART_RE.findall(version):
        if part.isdigit():
            key.append((1, int(part)))
        else:
            key.append((0, part.lower()))
    return tuple(key)


def _compare_versions(left: str, right: str) -> int:
    """Compara duas versões: -1 se ``left < right``, 0 se iguais, 1 se maior."""
    left_key, right_key = _version_key(left), _version_key(right)
    if left_key == right_key:
        return 0
    return -1 if left_key < right_key else 1


def _parse_cve(cve: Any) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Extrai id, patches e dados extras de uma CVE (str ou dict)."""
    if isinstance(cve, str):
        cve_id = cve.strip().upper()
        return cve_id, [], {}
    if not isinstance(cve, dict):
        raise ValidationError("cve must be a CVE id string or a dict")
    cve_id = str(cve.get("id", cve.get("cve_id", "")) or "").strip().upper()
    patches = cve.get("patches", cve.get("fixed", []))
    if patches is None:
        patches = []
    if not isinstance(patches, list):
        raise ValidationError("cve patches must be a list")
    for patch in patches:
        if not isinstance(patch, dict):
            raise ValidationError("cve patches must be dicts")
    return cve_id, copy.deepcopy(patches), copy.deepcopy(cve)


def _normalize_products(products: Any) -> list[dict[str, Any]]:
    """Normaliza a lista de produtos para ``{product, version, fixed_in?, status?}``."""
    if products is None:
        return []
    if not isinstance(products, list):
        raise ValidationError("products must be a list")
    normalized: list[dict[str, Any]] = []
    for item in products:
        if not isinstance(item, dict):
            raise ValidationError("products must be dicts")
        product = str(item.get("product", "") or "").strip()
        version = str(item.get("version", "") or "").strip()
        if not product:
            raise ValidationError("product entries must have a non-empty 'product'")
        if not version:
            raise ValidationError(
                f"product {product!r} must have a non-empty 'version'")
        normalized.append({
            "product": product,
            "version": version,
            "fixed_in": str(item.get("fixed_in", item.get("fixed_version", "")) or "").strip(),
            "status": str(item.get("status", "") or "").strip().lower(),
            "date": str(item.get("date", item.get("patch_date", "")) or "").strip(),
        })
    return normalized


def _patch_for_product(patches: list[dict[str, Any]], product: str) -> dict[str, Any] | None:
    """Encontra o patch declarado para um produto (por nome exato, sem case)."""
    for patch in patches:
        if str(patch.get("product", "") or "").strip().lower() == product.lower():
            return patch
    return None


def cve_patch_track(cve: Any, products: Any = None) -> dict[str, Any]:
    """Acompanha o status de correção de uma CVE por produto e versão.

    ``cve`` é o id (``CVE-AAAA-NNNN``) ou um dict com ``id`` e ``patches``
    (``[{product, fixed_in, status, date}]``); ``products`` é a lista de
    ``{product, version, fixed_in?, status?}`` instalados. Status por
    produto: ``patched`` (versão >= versão corrigida ou status declarado
    ``patched``/``fixed``), ``vulnerable`` (versão < versão corrigida ou
    status declarado ``vulnerable``/``affected``), ``not-affected`` (produto
    fora da lista de afetados da CVE ou status declarado) e ``unknown`` (sem
    versão corrigida declarada). Devolve ``cve``, ``products`` (com status
    e ``fixed_in`` resolvidos), ``summary`` (contagens) e ``overall``
    (``patched``/``partially-patched``/``vulnerable``/``unknown``/
    ``not-affected``). Levanta :class:`ValidationError` para id de CVE
    inválido ou entradas malformadas.
    """
    cve_id, patches, cve_data = _parse_cve(cve)
    if not _CVE_RE.match(cve_id):
        raise ValidationError(f"invalid CVE id: {cve_id!r}")
    installed = _normalize_products(products)
    if not installed and patches:
        installed = _normalize_products([
            {"product": str(p.get("product", "")),
             "version": str(p.get("version", p.get("affected_version", "")) or ""),
             "fixed_in": str(p.get("fixed_in", p.get("fixed_version", "")) or ""),
             "status": str(p.get("status", "") or "")}
            for p in patches
            if str(p.get("product", "")).strip()
            and str(p.get("version", p.get("affected_version", "")) or "").strip()
        ])
    affected = cve_data.get("affected", cve_data.get("affected_products"))
    affected_set: set[str] | None = None
    if isinstance(affected, list):
        affected_set = {str(item).strip().lower()
                        for item in affected if str(item).strip()}
    results: list[dict[str, Any]] = []
    for item in installed:
        patch = _patch_for_product(patches, item["product"])
        fixed_in = item["fixed_in"]
        if not fixed_in and patch is not None:
            fixed_in = str(patch.get("fixed_in", patch.get("fixed_version", "")) or "").strip()
        declared = item["status"]
        if not declared and patch is not None:
            declared = str(patch.get("status", "") or "").strip().lower()
        patch_date = item["date"]
        if not patch_date and patch is not None:
            patch_date = str(patch.get("date", patch.get("patch_date", "")) or "").strip()
        if declared in ("patched", "fixed"):
            status = "patched"
        elif declared in ("vulnerable", "affected", "unpatched"):
            status = "vulnerable"
        elif declared in ("not-affected", "not_affected", "unaffected"):
            status = "not-affected"
        elif fixed_in:
            status = "patched" if _compare_versions(item["version"], fixed_in) >= 0 else "vulnerable"
        elif affected_set is not None and item["product"].lower() not in affected_set:
            status = "not-affected"
        else:
            status = "unknown"
        results.append({"product": item["product"], "version": item["version"],
                        "fixed_in": fixed_in, "status": status,
                        "patched": status == "patched",
                        "patch_date": patch_date})
    summary = {"patched": 0, "vulnerable": 0, "not-affected": 0, "unknown": 0,
               "total": len(results)}
    for entry in results:
        summary[entry["status"]] += 1
    if not results:
        overall = "unknown"
    elif summary["vulnerable"] > 0 and summary["patched"] > 0:
        overall = "partially-patched"
    elif summary["vulnerable"] > 0:
        overall = "vulnerable"
    elif summary["patched"] == summary["total"]:
        overall = "patched"
    elif summary["not-affected"] == summary["total"]:
        overall = "not-affected"
    else:
        overall = "unknown"
    return {"cve": cve_id, "products": results, "summary": summary,
            "overall": overall}
