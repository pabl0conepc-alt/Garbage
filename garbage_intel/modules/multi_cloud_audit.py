"""Auditoria multi-nuvem a partir de exports normalizados (lote I01, grupo I).

Comparação de inventários entre provedores, mapeamento de donos por
tags, detecção de drift entre snapshots, anomalias de custo em exports
de billing e conformidade com a política de tags corporativa.

Nada aqui importa SDK de nuvem, lê credencial, abre socket ou chama API:
toda entrada é um export já fornecido pelo operador (dict/lista ou
JSON). As saídas são relatórios para revisão humana.

Limitação LGPD: o mapeamento de donos usa tags do export; valores de
tag que identifiquem pessoas são reproduzidos apenas como rótulo de
dono no relatório interno do operador — nada é enriquecido com dado
externo nem correlacionado com outras fontes.
"""

from __future__ import annotations

import json
import statistics
from typing import Any

from ..errors import ValidationError

__all__ = [
    "compare_cross_cloud_inventories",
    "map_cloud_resource_ownership",
    "detect_cloud_drift",
    "audit_cloud_cost_anomalies",
    "audit_cloud_tag_policy",
]

_MAX_ITEMS = 20_000
_MAX_JSON_BYTES = 8 * 1024 * 1024

# Tipo canônico -> {provedor: {nomes de tipo nesse provedor}}.
_TYPE_ALIASES: dict[str, dict[str, set[str]]] = {
    "compute": {
        "aws": {"ec2", "instance"},
        "gcp": {"compute", "gce", "instance"},
        "azure": {"vm", "virtualmachine", "virtual_machine"},
        "oci": {"compute", "instance"},
    },
    "storage": {
        "aws": {"s3", "bucket"},
        "gcp": {"gcs", "bucket", "storage"},
        "azure": {"blob", "storage", "storageaccount"},
        "oci": {"objectstorage", "bucket", "object_storage"},
    },
    "database": {
        "aws": {"rds", "dynamodb", "aurora"},
        "gcp": {"cloudsql", "sql", "bigtable", "firestore"},
        "azure": {"sql", "cosmosdb", "database"},
        "oci": {"autonomousdatabase", "database", "adb"},
    },
    "functions": {
        "aws": {"lambda"},
        "gcp": {"cloudfunctions", "functions"},
        "azure": {"functions", "functionapp"},
        "oci": {"functions"},
    },
    "kubernetes": {
        "aws": {"eks"},
        "gcp": {"gke"},
        "azure": {"aks"},
        "oci": {"oke"},
    },
    "network": {
        "aws": {"vpc"},
        "gcp": {"vpc"},
        "azure": {"vnet", "virtualnetwork"},
        "oci": {"vcn"},
    },
}

_OWNER_TAGS = ("owner", "responsible", "dono", "responsavel", "owner_email")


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


def _resources(data: Any, *, field: str = "export") -> tuple[str, list[dict[str, Any]]]:
    """Extrai ``(provedor, [recursos])`` de um inventário.

    Aceita lista direta, dict com ``provider``/``resources`` (ou
    ``Resources``/``items``) ou dict ``provedor -> lista`` com um único
    provedor.
    """
    obj = _load(data, field=field)
    provider = ""
    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict):
        provider = str(obj.get("provider") or obj.get("Provider") or "")
        items = []
        for key in ("resources", "Resources", "items", "Items"):
            if isinstance(obj.get(key), list):
                items = obj[key]
                break
        else:
            lists = [(k, v) for k, v in obj.items() if isinstance(v, list) and str(k).lower() not in {"tags", "tag"}]
            if len(lists) == 1 and not provider:
                provider, items = lists[0]
            elif lists:
                items = [v for _, v in lists for v in v]
            else:
                items = [obj]
    else:  # pragma: no cover - _load já garante dict/list
        items = []
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"export excede o limite de {_MAX_ITEMS} itens", field=field)
    return provider, [item for item in items if isinstance(item, dict)]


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


def _resource_id(rec: dict[str, Any]) -> str:
    """Identificador do recurso (id/arn/nome) ou ``"?"`` se ausente."""
    value = _field(rec, "Id", "Arn", "Name", "ResourceId", "DisplayName")
    return str(value) if value is not None else "?"


def _canonical_kind(raw_type: Any, provider: str) -> str:
    """Normaliza o tipo do recurso para um tipo canônico multi-nuvem."""
    text = str(raw_type or "").strip().lower().replace("-", "").replace("_", "").replace(" ", "")
    text = text.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    for canonical, by_provider in _TYPE_ALIASES.items():
        for prov, names in by_provider.items():
            if prov == provider.lower() and text in names:
                return canonical
    for canonical, by_provider in _TYPE_ALIASES.items():
        if any(text in names for names in by_provider.values()):
            return canonical
    return text or "unknown"


def _tags(rec: dict[str, Any]) -> dict[str, str]:
    """Normaliza as tags do recurso para dict str -> str."""
    raw = _field(rec, "Tags", "tags", default={}) or {}
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    if isinstance(raw, list):
        out: dict[str, str] = {}
        for item in raw:
            if isinstance(item, dict):
                key = item.get("Key") or item.get("key")
                value = item.get("Value") or item.get("value")
                if key is not None:
                    out[str(key)] = "" if value is None else str(value)
        return out
    return {}


def compare_cross_cloud_inventories(
    inventory_a: Any,
    inventory_b: Any,
    provider_a: str = "aws",
    provider_b: str = "gcp",
) -> dict[str, Any]:
    """Compara inventários entre provedores e aponta recursos sem equivalente.

    Cada inventário é uma lista de recursos ou um dict com ``provider`` e
    ``resources``. Tipos são normalizados (compute, storage, database,
    functions, kubernetes, network). A saída lista os tipos presentes
    só num dos lados e os recursos sem equivalente de mesmo tipo e nome
    no outro inventário.
    """
    prov_a, resources_a = _resources(inventory_a, field="inventory_a")
    prov_b, resources_b = _resources(inventory_b, field="inventory_b")
    prov_a = prov_a or provider_a
    prov_b = prov_b or provider_b

    def _index(resources: list[dict[str, Any]], provider: str) -> dict[str, dict[str, Any]]:
        index: dict[str, dict[str, Any]] = {}
        for rec in resources:
            kind = _canonical_kind(_field(rec, "Type", "ResourceType"), provider)
            name = str(_field(rec, "Name", "DisplayName", "Id") or "?").strip().lower()
            index[f"{kind}:{name}"] = {"kind": kind, "name": _resource_id(rec), "provider": provider}
        return index

    index_a = _index(resources_a, prov_a)
    index_b = _index(resources_b, prov_b)
    kinds_a = {entry["kind"] for entry in index_a.values()}
    kinds_b = {entry["kind"] for entry in index_b.values()}
    only_a = [
        {"kind": entry["kind"], "name": entry["name"], "provider": prov_a}
        for key, entry in sorted(index_a.items())
        if key not in index_b
    ]
    only_b = [
        {"kind": entry["kind"], "name": entry["name"], "provider": prov_b}
        for key, entry in sorted(index_b.items())
        if key not in index_a
    ]
    return {
        "provider_a": prov_a,
        "provider_b": prov_b,
        "checked_a": len(resources_a),
        "checked_b": len(resources_b),
        "kinds_only_in_a": sorted(kinds_a - kinds_b),
        "kinds_only_in_b": sorted(kinds_b - kinds_a),
        "kinds_common": sorted(kinds_a & kinds_b),
        "only_in_a": only_a,
        "only_in_b": only_b,
        "summary": {
            "checked_a": len(resources_a),
            "checked_b": len(resources_b),
            "only_in_a": len(only_a),
            "only_in_b": len(only_b),
        },
    }


def map_cloud_resource_ownership(
    inventories: Any, owner_tags: Any = None
) -> dict[str, Any]:
    """Mapeia dono e responsável por recurso em exports multi-nuvem.

    Entrada: lista de inventários (cada um lista ou dict com ``provider``
    e ``resources``) ou um único inventário. O dono é lido das tags
    (padrão: owner, responsible, dono, responsavel, owner_email). A
    saída traz cada recurso com seu dono (ou ``None``), a lista de
    recursos sem dono e a contagem por dono.
    """
    tags_wanted = (
        _OWNER_TAGS if owner_tags is None else tuple(str(t) for t in owner_tags)
    )
    wanted_lower = {t.lower() for t in tags_wanted}
    if isinstance(inventories, dict) and "resources" not in inventories and "Resources" not in inventories:
        # dict provedor -> lista de recursos
        flat: list[tuple[str, dict[str, Any]]] = []
        for provider, items in inventories.items():
            if isinstance(items, list):
                flat.extend((str(provider), item) for item in items if isinstance(item, dict))
        parsed = flat
    else:
        items_in = inventories if isinstance(inventories, list) else [inventories]
        parsed = []
        for inventory in items_in:
            provider, resources = _resources(inventory)
            parsed.extend((provider or "?", rec) for rec in resources)
    resources: list[dict[str, Any]] = []
    by_owner: dict[str, int] = {}
    unowned: list[dict[str, str]] = []
    for provider, rec in parsed:
        tags = _tags(rec)
        owner = None
        for key, value in tags.items():
            if key.lower() in wanted_lower and value.strip():
                owner = value.strip()
                break
        rid = _resource_id(rec)
        resources.append({"resource": rid, "provider": provider, "owner": owner})
        if owner is None:
            unowned.append({"resource": rid, "provider": provider})
        else:
            by_owner[owner] = by_owner.get(owner, 0) + 1
    return {
        "checked": len(resources),
        "resources": resources,
        "unowned": unowned,
        "by_owner": by_owner,
        "summary": {
            "checked": len(resources),
            "owned": len(resources) - len(unowned),
            "unowned": len(unowned),
        },
    }


def detect_cloud_drift(
    old_snapshot: Any,
    new_snapshot: Any,
    key: str = "id",
    ignore_fields: Any = None,
) -> dict[str, Any]:
    """Detecta divergência entre inventários de datas diferentes.

    Cada snapshot é uma lista de recursos (ou dict com ``resources``).
    Recursos são casados por ``key`` (padrão: campo ``id`` — também
    tenta ``Id``/``Arn``/``Name``). A saída lista recursos adicionados,
    removidos e alterados (com os campos que mudaram e os valores
    antigo/novo); campos em ``ignore_fields`` são ignorados.
    """
    ignored = {"updated_at", "last_modified", "etag"} if ignore_fields is None else {
        str(f).lower() for f in ignore_fields
    }
    _, old_items = _resources(old_snapshot, field="old_snapshot")
    _, new_items = _resources(new_snapshot, field="new_snapshot")

    def _key_of(rec: dict[str, Any]) -> str:
        value = _field(rec, key, "Id", "Arn", "Name", "ResourceId")
        return str(value) if value is not None else "?"

    def _normalized(rec: dict[str, Any]) -> dict[str, Any]:
        return {
            str(k): v
            for k, v in rec.items()
            if str(k).lower() not in ignored and str(k).lower() != key.lower()
        }

    old_index = {_key_of(rec): rec for rec in old_items}
    new_index = {_key_of(rec): rec for rec in new_items}
    added = [
        {"resource": rid, "record": new_index[rid]}
        for rid in sorted(set(new_index) - set(old_index))
    ]
    removed = [
        {"resource": rid, "record": old_index[rid]}
        for rid in sorted(set(old_index) - set(new_index))
    ]
    changed = []
    for rid in sorted(set(old_index) & set(new_index)):
        before = _normalized(old_index[rid])
        after = _normalized(new_index[rid])
        diffs: dict[str, dict[str, Any]] = {}
        for field_name in sorted(set(before) | set(after)):
            if before.get(field_name) != after.get(field_name):
                diffs[field_name] = {"old": before.get(field_name), "new": after.get(field_name)}
        if diffs:
            changed.append({"resource": rid, "changes": diffs})
    return {
        "checked_old": len(old_items),
        "checked_new": len(new_items),
        "added": added,
        "removed": removed,
        "changed": changed,
        "summary": {
            "checked_old": len(old_items),
            "checked_new": len(new_items),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
        },
    }


def audit_cloud_cost_anomalies(
    billing: Any, threshold_z: float = 2.0, min_periods: int = 3
) -> dict[str, Any]:
    """Sinaliza anomalias de custo em exports de billing como sinal de abuso.

    Entrada: lista de linhas de billing (``service``, ``period``/``date``
    e ``cost``) ou dict com a chave ``Rows``/``Billing``. Para cada
    serviço com ao menos ``min_periods`` períodos, calcula média e
    desvio padrão; períodos com custo acima de média + ``threshold_z``
    desvios geram achados (com z-score). Serviços com desvio zero
    sinalizam custo acima de 2x a média.
    """
    obj = _load(billing, field="billing")
    if isinstance(obj, dict):
        rows: list[Any] = []
        for key in ("Rows", "Billing", "rows", "items"):
            if isinstance(obj.get(key), list):
                rows = obj[key]
                break
        else:
            rows = [obj]
    else:
        rows = obj
    rows = [row for row in rows if isinstance(row, dict)]
    if len(rows) > _MAX_ITEMS:
        raise ValidationError(f"export excede o limite de {_MAX_ITEMS} itens", field="billing")
    by_service: dict[str, list[tuple[str, float]]] = {}
    for row in rows:
        service = str(_field(row, "Service", "service", default="?") or "?")
        period = str(_field(row, "Period", "Date", "date", default="?") or "?")
        try:
            cost = float(_field(row, "Cost", "cost", default=0) or 0)
        except (TypeError, ValueError):
            continue
        by_service.setdefault(service, []).append((period, cost))
    findings: list[dict[str, Any]] = []
    for service in sorted(by_service):
        entries = by_service[service]
        if len(entries) < min_periods:
            continue
        costs = [cost for _, cost in entries]
        mean = statistics.fmean(costs)
        stdev = statistics.pstdev(costs) if len(costs) > 1 else 0.0
        for period, cost in entries:
            if stdev > 0:
                z = (cost - mean) / stdev
                if z > threshold_z:
                    findings.append(
                        {
                            "resource": service,
                            "severity": "média",
                            "issue": "anomalia de custo (acima da média histórica)",
                            "detail": f"period={period} cost={cost} mean={mean:.2f} z={z:.2f}",
                        }
                    )
            elif cost > 2 * mean and mean > 0:
                findings.append(
                    {
                        "resource": service,
                        "severity": "média",
                        "issue": "anomalia de custo (acima de 2x a média histórica)",
                        "detail": f"period={period} cost={cost} mean={mean:.2f}",
                    }
                )
    return {
        "checked": len(rows),
        "findings": findings,
        "summary": {
            "checked": len(rows),
            "findings": len(findings),
            "services": len(by_service),
        },
    }


def audit_cloud_tag_policy(
    resources: Any,
    required_tags: Any = None,
    allowed_values: Any = None,
) -> dict[str, Any]:
    """Lista recursos fora da política de tags corporativa em exports.

    Entrada: lista de recursos (cada um com tags) ou dict com a chave
    ``Resources``. ``required_tags`` (padrão: owner, environment,
    cost-center) lista as tags obrigatórias; ``allowed_values`` é um
    dict tag -> valores permitidos. Cada tag ausente ou com valor fora
    do permitido gera um achado.
    """
    required = (
        ("owner", "environment", "cost-center")
        if required_tags is None
        else tuple(str(t) for t in required_tags)
    )
    allowed: dict[str, set[str]] = {}
    if allowed_values:
        for tag, values in allowed_values.items():
            allowed[str(tag).lower()] = {str(v) for v in values}
    _, items = _resources(resources, field="resources")
    findings: list[dict[str, Any]] = []
    for rec in items:
        rid = _resource_id(rec)
        tags = {k.lower(): v for k, v in _tags(rec).items()}
        for tag in required:
            if tag.lower() not in tags or not tags[tag.lower()].strip():
                findings.append(
                    {
                        "resource": rid,
                        "severity": "baixa",
                        "issue": "recurso sem tag obrigatória",
                        "detail": f"tag={tag}",
                    }
                )
            elif tag.lower() in allowed and tags[tag.lower()] not in allowed[tag.lower()]:
                findings.append(
                    {
                        "resource": rid,
                        "severity": "baixa",
                        "issue": "recurso com valor de tag fora do permitido",
                        "detail": f"tag={tag} value={tags[tag.lower()]}",
                    }
                )
    return {
        "checked": len(items),
        "findings": findings,
        "summary": {
            "checked": len(items),
            "findings": len(findings),
        },
    }
