"""Modelo de bundle STIX 2.1 para CTI (grupo F, lote F02) — candidatas.

Versionamento de objetos, grafo de relacionamentos, sightings, marcações
TLP, divisão/fusão/deduplicação de bundles, extensões, objetos customizados,
conteúdo multilíngue, resolução de identidades e localizações, cadeias de
infraestrutura, famílias de malware, linha do tempo de campanha, perfil de
intrusion-set, capacidades de ferramentas, ligação com vulnerabilidades,
dereferência de observáveis e sightings MISP.

Tudo aqui é offline e só biblioteca padrão: os bundles entram como dicts
(ou JSON) já fornecidos pelo operador; nenhuma função faz requisição de
rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só correlaciona objetos CTI de fontes públicas
já fornecidos pelo operador. Não resolve pessoas, não busca dados pessoais
e não faz doxxing; identidades aqui são organizações/atores de ameaça
declarados nos próprios objetos STIX.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "stix_object_versioning",
    "stix_relationship_graph",
    "stix_graph_shortest_path",
    "stix_sighting_summary",
    "stix_marking_apply",
    "stix_marking_filter",
    "stix_bundle_split",
    "stix_bundle_merge",
    "stix_bundle_deduplicate",
    "stix_extension_register",
    "stix_extension_validate",
    "stix_custom_object_parse",
    "stix_language_content",
    "stix_identity_resolve",
    "stix_location_resolve",
    "stix_infrastructure_chain",
    "stix_malware_family_group",
    "stix_campaign_timeline",
    "stix_intrusion_set_profile",
    "stix_tool_capability_map",
    "stix_vulnerability_link",
    "stix_observable_deref",
    "misp_sighting_record",
]

_MAX_OBJECTS = 20_000
_MAX_BUNDLES = 100
_TLP_ORDER = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 3, "TLP:RED": 4}
_TLP_NAMES = {"clear": "TLP:CLEAR", "green": "TLP:GREEN", "amber": "TLP:AMBER",
              "amber+strict": "TLP:AMBER+STRICT", "red": "TLP:RED"}

# Registro de extensões conhecidas: {nome: {campo: tipo}}.
_EXTENSION_REGISTRY: dict[str, dict[str, str]] = {}


def _require_mapping(value: Any, name: str = "bundle") -> dict[str, Any]:
    """Valida que ``value`` é um dict (ou JSON dele) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _objects(bundle: Any) -> list[dict[str, Any]]:
    """Extrai a lista de objetos de um bundle (dict ou JSON)."""
    data = _require_mapping(bundle)
    objects = data.get("objects", [])
    if not isinstance(objects, list):
        raise ValidationError("bundle 'objects' must be a list")
    if len(objects) > _MAX_OBJECTS:
        raise ValidationError(f"too many objects: max {_MAX_OBJECTS}")
    for obj in objects:
        if not isinstance(obj, dict):
            raise ValidationError("bundle objects must be dicts")
    return objects


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou devolve None."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _object_id(obj: dict[str, Any]) -> str:
    """Identificador STIX de um objeto (``type--uuid``)."""
    return str(obj.get("id", ""))


def _index(objects: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Índice id -> objeto (última ocorrência vence)."""
    return {_object_id(obj): obj for obj in objects if _object_id(obj)}


def _tlp_of(obj: dict[str, Any], markings: dict[str, dict[str, Any]]) -> str:
    """Nível TLP efetivo de um objeto a partir das suas marcações."""
    level = "TLP:CLEAR"
    if obj.get("type") == "marking-definition":
        name = str(obj.get("name", "")).upper()
        definition = obj.get("definition", {})
        tlp = str(definition.get("tlp", "")).upper() if isinstance(definition, dict) else ""
        candidate = tlp or (name if name.startswith("TLP:") else "")
        if candidate in _TLP_ORDER:
            level = candidate
        return level
    for ref in obj.get("object_marking_refs", []) or []:
        marking = markings.get(str(ref), {})
        name = str(marking.get("name", "")).upper()
        definition = marking.get("definition", {})
        tlp = ""
        if isinstance(definition, dict):
            tlp = str(definition.get("tlp", "")).upper()
        candidate = tlp or (name if name.startswith("TLP:") else "")
        if candidate in _TLP_ORDER and _TLP_ORDER[candidate] > _TLP_ORDER[level]:
            level = candidate
    return level


def stix_object_versioning(obj: Any, versions: Any = None) -> dict[str, Any]:
    """Registra o histórico de versões de um objeto STIX e resolve a versão vigente.

    ``obj`` é o objeto atual e ``versions`` a lista de versões anteriores
    (cada uma com ``modified``). A vigente é a de ``modified`` mais recente
    (``created`` desempata). Devolve ``current``, ``history`` ordenado e
    ``version_count``.
    """
    current = _require_mapping(obj, "object")
    if versions is None:
        versions = []
    if not isinstance(versions, list):
        raise ValidationError("versions must be a list")
    history = [_require_mapping(v, "version") for v in versions]
    all_versions = history + [current]
    key = lambda o: (_parse_time(o.get("modified")) or _parse_time(o.get("created")) or datetime.min.replace(tzinfo=timezone.utc))
    ordered = sorted(all_versions, key=key)
    return {"current": copy.deepcopy(ordered[-1]), "history": copy.deepcopy(ordered),
            "version_count": len(ordered)}


def stix_relationship_graph(bundle: Any) -> dict[str, Any]:
    """Constrói o grafo de relacionamentos entre objetos de um bundle STIX.

    Nós são os ids dos objetos; arestas vêm dos objetos ``relationship``
    (``source_ref`` -> ``target_ref`` com ``relationship_type``). Devolve
    ``nodes``, ``edges`` e ``adjacency`` (id -> [vizinhos]).
    """
    objects = _objects(bundle)
    nodes = sorted({_object_id(o) for o in objects if _object_id(o)})
    edges: list[dict[str, Any]] = []
    adjacency: dict[str, list[str]] = {node: [] for node in nodes}
    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        source, target = str(obj.get("source_ref", "")), str(obj.get("target_ref", ""))
        if not source or not target:
            continue
        edges.append({"source": source, "target": target,
                      "type": str(obj.get("relationship_type", "")),
                      "id": _object_id(obj)})
        adjacency.setdefault(source, []).append(target)
        adjacency.setdefault(target, [])
    return {"nodes": nodes, "edges": edges, "adjacency": adjacency,
            "node_count": len(nodes), "edge_count": len(edges)}


def stix_graph_shortest_path(bundle: Any, start: str, end: str) -> dict[str, Any]:
    """Encontra o caminho mais curto entre dois objetos no grafo de relacionamentos STIX.

    Busca em largura sobre o grafo não direcionado de relacionamentos.
    Devolve ``path`` (lista de ids), ``length`` e ``found``.
    """
    if not isinstance(start, str) or not start:
        raise ValidationError("start must be a non-empty string")
    if not isinstance(end, str) or not end:
        raise ValidationError("end must be a non-empty string")
    graph = stix_relationship_graph(bundle)
    adjacency: dict[str, set[str]] = {n: set() for n in graph["nodes"]}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["source"], set()).add(edge["target"])
        adjacency.setdefault(edge["target"], set()).add(edge["source"])
    if start not in adjacency or end not in adjacency:
        return {"path": [], "length": -1, "found": False}
    if start == end:
        return {"path": [start], "length": 0, "found": True}
    queue: deque[list[str]] = deque([[start]])
    seen = {start}
    while queue:
        path = queue.popleft()
        for neighbor in sorted(adjacency.get(path[-1], set())):
            if neighbor in seen:
                continue
            new_path = path + [neighbor]
            if neighbor == end:
                return {"path": new_path, "length": len(new_path) - 1, "found": True}
            seen.add(neighbor)
            queue.append(new_path)
    return {"path": [], "length": -1, "found": False}


def stix_sighting_summary(bundle: Any) -> dict[str, Any]:
    """Agrega sightings por indicador com primeira e última observação e contagem.

    Devolve ``{sighting_of_ref: {"count", "first_seen", "last_seen", "sighting_ids"}}``.
    """
    objects = _objects(bundle)
    summary: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj.get("type") != "sighting":
            continue
        ref = str(obj.get("sighting_of_ref", ""))
        if not ref:
            continue
        entry = summary.setdefault(ref, {"count": 0, "first_seen": None, "last_seen": None, "sighting_ids": []})
        entry["count"] += 1
        entry["sighting_ids"].append(_object_id(obj))
        for field in ("first_seen", "last_seen"):
            seen = _parse_time(obj.get(field))
            if seen is None:
                continue
            current = _parse_time(entry[field])
            if current is None or (field == "first_seen" and seen < current) or (field == "last_seen" and seen > current):
                entry[field] = seen.isoformat().replace("+00:00", "Z")
    return summary


def stix_marking_apply(bundle: Any, marking: Any) -> dict[str, Any]:
    """Aplica definições de marcação (TLP e granular) aos objetos de um bundle.

    ``marking`` é um objeto ``marking-definition`` (dict) ou um nome TLP
    (``"TLP:AMBER"``). A marcação é adicionada a ``object_marking_refs`` de
    todos os objetos que ainda não a têm; a definição é incluída no bundle.
    Devolve o bundle resultante (cópia; a entrada não é mutada).
    """
    data = _require_mapping(bundle)
    objects = data.get("objects", [])
    if not isinstance(objects, list):
        raise ValidationError("bundle 'objects' must be a list")
    if isinstance(marking, str):
        tlp = _TLP_NAMES.get(marking.strip().lower())
        if tlp is None and marking.strip().upper() in _TLP_ORDER:
            tlp = marking.strip().upper()
        if tlp is None:
            raise ValidationError(f"unknown TLP marking: {marking}")
        marking_obj = {"type": "marking-definition", "id": f"marking-definition--{tlp.lower().replace(':', '-')}",
                       "created": "2020-01-01T00:00:00Z", "definition_type": "tlp",
                       "definition": {"tlp": tlp}, "name": tlp}
    elif isinstance(marking, dict):
        marking_obj = copy.deepcopy(marking)
        if marking_obj.get("type") != "marking-definition":
            raise ValidationError("marking must be a marking-definition object")
        if not marking_obj.get("id"):
            raise ValidationError("marking-definition must have an id")
    else:
        raise ValidationError("marking must be a marking-definition dict or a TLP name")
    marking_id = str(marking_obj["id"])
    if not any(_object_id(o) == marking_id for o in objects):
        objects = objects + [marking_obj]
    new_objects = []
    for obj in objects:
        obj = copy.deepcopy(obj)
        refs = list(obj.get("object_marking_refs", []) or [])
        if marking_id not in refs and obj.get("type") != "marking-definition":
            refs.append(marking_id)
            obj["object_marking_refs"] = refs
        new_objects.append(obj)
    data["objects"] = new_objects
    return data


def stix_marking_filter(bundle: Any, allowed: Any) -> dict[str, Any]:
    """Filtra objetos de um bundle conforme as marcações que o analista pode ver.

    ``allowed`` é a lista de níveis TLP permitidos (ex.: ``["TLP:GREEN"]``)
    ou de ids de marking-definition. Objetos sem marcação são visíveis;
    objetos com TLP acima do maior nível permitido são removidos.
    """
    objects = _objects(bundle)
    if isinstance(allowed, str):
        allowed = [allowed]
    if not isinstance(allowed, (list, tuple)):
        raise ValidationError("allowed must be a TLP name or a list")
    allowed_tlp = {a.strip().upper() for a in allowed if isinstance(a, str) and a.strip().upper() in _TLP_ORDER}
    allowed_ids = {str(a) for a in allowed if isinstance(a, str) and a.startswith("marking-definition--")}
    if not allowed_tlp and not allowed_ids:
        raise ValidationError("allowed must contain at least one TLP level or marking id")
    max_level = max((_TLP_ORDER[t] for t in allowed_tlp), default=4)
    markings = {o["id"]: o for o in objects if o.get("type") == "marking-definition"}
    kept = []
    for obj in objects:
        refs = obj.get("object_marking_refs", []) or []
        if any(str(r) in allowed_ids for r in refs):
            kept.append(obj)
            continue
        level = _tlp_of(obj, markings)
        if _TLP_ORDER[level] <= max_level:
            kept.append(obj)
    data = _require_mapping(bundle)
    data["objects"] = kept
    return data


def stix_bundle_split(bundle: Any, by: str = "type") -> dict[str, Any]:
    """Divide um bundle STIX em vários por tipo de objeto ou por marcação.

    ``by`` é ``"type"`` ou ``"marking"``. Devolve ``{chave: bundle}``.
    """
    if by not in ("type", "marking"):
        raise ValidationError("by must be 'type' or 'marking'")
    objects = _objects(bundle)
    groups: dict[str, list[dict[str, Any]]] = {}
    if by == "type":
        for obj in objects:
            groups.setdefault(str(obj.get("type", "unknown")), []).append(obj)
    else:
        markings = {o["id"]: o for o in objects if o.get("type") == "marking-definition"}
        for obj in objects:
            level = _tlp_of(obj, markings)
            groups.setdefault(level, []).append(obj)
    return {key: {"type": "bundle", "id": f"bundle--split-{key.lower().replace(':', '-')}",
                  "objects": group} for key, group in sorted(groups.items())}


def stix_bundle_merge(bundles: Any) -> dict[str, Any]:
    """Funde vários bundles STIX deduplicando objetos por id e versão.

    Para ids repetidos fica a versão de ``modified`` mais recente.
    Devolve um bundle com ``objects`` fundidos e ``merged_from`` (contagem).
    """
    if not isinstance(bundles, (list, tuple)) or not bundles:
        raise ValidationError("bundles must be a non-empty list")
    if len(bundles) > _MAX_BUNDLES:
        raise ValidationError(f"too many bundles: max {_MAX_BUNDLES}")
    merged: dict[str, dict[str, Any]] = {}
    for bundle in bundles:
        for obj in _objects(bundle):
            oid = _object_id(obj)
            if not oid:
                continue
            current = merged.get(oid)
            if current is None:
                merged[oid] = copy.deepcopy(obj)
                continue
            new_time = _parse_time(obj.get("modified")) or _parse_time(obj.get("created"))
            old_time = _parse_time(current.get("modified")) or _parse_time(current.get("created"))
            if new_time is not None and (old_time is None or new_time > old_time):
                merged[oid] = copy.deepcopy(obj)
    objects = sorted(merged.values(), key=lambda o: (_object_id(o)))
    return {"type": "bundle", "id": "bundle--merged",
            "objects": objects, "merged_from": len(bundles)}


def stix_bundle_deduplicate(bundle: Any) -> dict[str, Any]:
    """Remove objetos duplicados de um bundle mantendo a versão mais recente.

    Devolve o bundle deduplicado e ``removed`` (quantidade removida).
    """
    objects = _objects(bundle)
    best: dict[str, dict[str, Any]] = {}
    removed = 0
    for obj in objects:
        oid = _object_id(obj)
        if not oid:
            continue
        current = best.get(oid)
        if current is None:
            best[oid] = obj
            continue
        removed += 1
        new_time = _parse_time(obj.get("modified")) or _parse_time(obj.get("created"))
        old_time = _parse_time(current.get("modified")) or _parse_time(current.get("created"))
        if new_time is not None and (old_time is None or new_time > old_time):
            best[oid] = obj
    data = _require_mapping(bundle)
    data["objects"] = sorted(best.values(), key=lambda o: _object_id(o))
    return {"bundle": data, "removed": removed, "count": len(best)}


def stix_extension_register(name: str, fields: Any) -> dict[str, Any]:
    """Registra extensões STIX conhecidas e seus campos para validação posterior.

    ``fields`` é ``{campo: tipo}`` (ex.: ``{"score": "integer"}``). Devolve
    o registro. O registro é global do módulo (intencional: catálogo local).
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("extension name must be a non-empty string")
    if not isinstance(fields, dict) or not fields:
        raise ValidationError("fields must be a non-empty dict")
    for field, ftype in fields.items():
        if not isinstance(field, str) or not field:
            raise ValidationError("field names must be non-empty strings")
        if ftype not in ("string", "integer", "number", "boolean", "list", "dict"):
            raise ValidationError(f"unsupported field type for {field}: {ftype}")
    _EXTENSION_REGISTRY[name] = dict(fields)
    return {"name": name, "fields": dict(fields)}


def stix_extension_validate(obj: Any, extension_name: str | None = None) -> dict[str, Any]:
    """Valida campos de extensão de um objeto STIX contra a extensão registrada.

    Confere os campos de ``obj["extensions"]`` (ou da extensão indicada)
    contra o registro de :func:`stix_extension_register`. Devolve ``valid``,
    ``errors`` e ``unknown_fields``.
    """
    obj = _require_mapping(obj, "object")
    extensions = obj.get("extensions", {})
    if not isinstance(extensions, dict):
        raise ValidationError("object 'extensions' must be a dict")
    errors: list[str] = []
    unknown: list[str] = []
    _TYPE_CHECK = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "list": list, "dict": dict}
    names = [extension_name] if extension_name else list(extensions)
    for name in names:
        if name not in _EXTENSION_REGISTRY:
            unknown.append(str(name))
            continue
        fields = extensions.get(name, {})
        if not isinstance(fields, dict):
            errors.append(f"extension {name} must be a dict")
            continue
        for field, value in fields.items():
            expected = _EXTENSION_REGISTRY[name].get(field)
            if expected is None:
                unknown.append(f"{name}.{field}")
            elif not isinstance(value, _TYPE_CHECK[expected]) or (expected == "integer" and isinstance(value, bool)):
                errors.append(f"{name}.{field} should be {expected}")
    return {"valid": not errors and not unknown, "errors": errors, "unknown_fields": unknown}


def stix_custom_object_parse(obj: Any) -> dict[str, Any]:
    """Interpreta objetos STIX de tipo customizado preservando campos desconhecidos.

    Devolve ``type``, ``id``, ``known_fields`` (os campos padrão STIX) e
    ``custom_fields`` (todo o resto, preservado). Levanta
    :class:`ValidationError` se faltar ``type`` ou ``id``.
    """
    obj = _require_mapping(obj, "object")
    if not obj.get("type") or not obj.get("id"):
        raise ValidationError("custom object must have 'type' and 'id'")
    known = {"type", "spec_version", "id", "created", "modified", "created_by_ref",
             "revoked", "labels", "confidence", "lang", "object_marking_refs",
             "external_references", "extensions"}
    return {"type": str(obj["type"]), "id": str(obj["id"]),
            "known_fields": {k: copy.deepcopy(obj[k]) for k in sorted(known & set(obj))},
            "custom_fields": {k: copy.deepcopy(v) for k, v in obj.items() if k not in known}}

def stix_language_content(obj: Any, preferred: str = "pt-BR") -> dict[str, Any]:
    """Extrai conteúdos multilíngues de um objeto STIX e escolhe o idioma preferido.

    Lê ``lang``/``langs`` do objeto (dict ``{idioma: {campo: texto}}``) e
    devolve ``language`` (o preferido, ou o primeiro disponível) e
    ``content``. Sem conteúdo multilíngue, devolve os campos textuais do
    próprio objeto no idioma ``"und"``.
    """
    obj = _require_mapping(obj, "object")
    if not isinstance(preferred, str) or not preferred:
        raise ValidationError("preferred must be a non-empty string")
    langs = obj.get("langs", {})
    if not isinstance(langs, dict):
        raise ValidationError("object 'langs' must be a dict")
    if langs:
        language = preferred if preferred in langs else sorted(langs)[0]
        return {"language": language, "content": copy.deepcopy(langs[language]),
                "available": sorted(langs)}
    content = {k: v for k, v in obj.items() if isinstance(v, str) and k in ("name", "description")}
    return {"language": "und", "content": content, "available": []}


def stix_identity_resolve(bundle: Any) -> dict[str, Any]:
    """Resolve identidades duplicadas em bundles e aponta a canônica.

    Agrupa objetos ``identity`` por nome normalizado (minúsculas, sem
    espaços extras); a canônica é a de ``created`` mais antigo. Devolve
    ``canonical`` (nome -> id canônico) e ``duplicates`` (id -> id canônico).
    """
    objects = _objects(bundle)
    groups: dict[str, list[dict[str, Any]]] = {}
    for obj in objects:
        if obj.get("type") != "identity":
            continue
        name = re.sub(r"\s+", " ", str(obj.get("name", ""))).strip().lower()
        if name:
            groups.setdefault(name, []).append(obj)
    canonical: dict[str, str] = {}
    duplicates: dict[str, str] = {}
    for name, members in groups.items():
        members.sort(key=lambda o: _parse_time(o.get("created")) or datetime.min.replace(tzinfo=timezone.utc))
        canonical[name] = _object_id(members[0])
        for member in members[1:]:
            duplicates[_object_id(member)] = _object_id(members[0])
    return {"canonical": canonical, "duplicates": duplicates}


def stix_location_resolve(obj: Any) -> dict[str, Any]:
    """Normaliza objetos de localização STIX para país, região e coordenadas.

    Aceita objeto ``location`` (com ``country``, ``region``, ``latitude``/
    ``longitude``) ou um nome de país. Devolve ``country``, ``region``,
    ``latitude``, ``longitude`` e ``valid`` (coordenadas dentro dos limites).
    """
    if isinstance(obj, str):
        obj = {"type": "location", "name": obj}
    obj = _require_mapping(obj, "location")
    if obj.get("type") not in (None, "location"):
        raise ValidationError("object must be a location")
    lat, lon = obj.get("latitude"), obj.get("longitude")
    valid = True
    if lat is not None and (not isinstance(lat, (int, float)) or not -90 <= lat <= 90):
        valid = False
    if lon is not None and (not isinstance(lon, (int, float)) or not -180 <= lon <= 180):
        valid = False
    return {"name": str(obj.get("name", "")), "country": str(obj.get("country", "")),
            "region": str(obj.get("region", "")),
            "latitude": lat if isinstance(lat, (int, float)) else None,
            "longitude": lon if isinstance(lon, (int, float)) else None,
            "valid": valid}


def stix_infrastructure_chain(bundle: Any, start_id: str) -> dict[str, Any]:
    """Reconstrói cadeias de infraestrutura ligadas por relacionamentos STIX.

    Segue relacionamentos a partir de ``start_id`` (qualquer tipo de
    relação) em largura, devolvendo a ordem de visitação e os objetos
    ``infrastructure`` encontrados na cadeia.
    """
    if not isinstance(start_id, str) or not start_id:
        raise ValidationError("start_id must be a non-empty string")
    graph = stix_relationship_graph(bundle)
    index = _index(_objects(bundle))
    if start_id not in index:
        raise ValidationError(f"object not found: {start_id}")
    adjacency: dict[str, set[str]] = {n: set() for n in graph["nodes"]}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["source"], set()).add(edge["target"])
        adjacency.setdefault(edge["target"], set()).add(edge["source"])
    order: list[str] = []
    seen = {start_id}
    queue: deque[str] = deque([start_id])
    while queue:
        current = queue.popleft()
        order.append(current)
        for neighbor in sorted(adjacency.get(current, set())):
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append(neighbor)
    infra = [oid for oid in order if index.get(oid, {}).get("type") == "infrastructure"]
    return {"start": start_id, "chain": order, "infrastructure": infra,
            "length": len(order)}


def stix_malware_family_group(bundle: Any) -> dict[str, list[str]]:
    """Agrupa objetos de malware por família usando nomes e aliases.

    A família é o nome do objeto ``malware`` (normalizado); aliases que
    repetem um nome conhecido juntam-se ao mesmo grupo. Devolve
    ``{família: [ids]}``.
    """
    objects = _objects(bundle)
    names = set()
    for obj in objects:
        if obj.get("type") == "malware":
            names.add(re.sub(r"\s+", " ", str(obj.get("name", ""))).strip().lower())
    groups: dict[str, list[str]] = {}
    for obj in objects:
        if obj.get("type") != "malware":
            continue
        own = re.sub(r"\s+", " ", str(obj.get("name", ""))).strip().lower() or "unknown"
        candidates = {own}
        for alias in obj.get("aliases", []) or []:
            alias_norm = str(alias).strip().lower()
            if alias_norm in names:
                candidates.add(alias_norm)
        family = min(candidates)
        groups.setdefault(family, []).append(_object_id(obj))
    return {family: sorted(ids) for family, ids in sorted(groups.items())}


def stix_campaign_timeline(bundle: Any) -> dict[str, Any]:
    """Monta a linha do tempo de uma campanha a partir de objetos STIX datados.

    Ordena os objetos por ``first_seen``/``created`` e agrupa eventos por
    campanha (``campaign`` ou ``belongs_to_refs``). Devolve ``events`` e
    ``campaigns`` (campanha -> [eventos]).
    """
    objects = _objects(bundle)
    events = []
    for obj in objects:
        when = _parse_time(obj.get("first_seen")) or _parse_time(obj.get("created"))
        if when is None:
            continue
        events.append({"id": _object_id(obj), "type": str(obj.get("type", "")),
                       "name": str(obj.get("name", "")), "when": when.isoformat()})
    events.sort(key=lambda e: e["when"])
    campaigns: dict[str, list[dict[str, Any]]] = {}
    index = _index(objects)
    for event in events:
        obj = index.get(event["id"], {})
        refs = obj.get("belongs_to_refs", []) or []
        names = [index.get(str(r), {}).get("name", "") for r in refs if index.get(str(r), {}).get("type") == "campaign"]
        key = names[0] if names else (str(obj.get("name", "")) if obj.get("type") == "campaign" else "unassigned")
        campaigns.setdefault(key, []).append(event)
    return {"events": events, "campaigns": campaigns, "event_count": len(events)}


def stix_intrusion_set_profile(bundle: Any, intrusion_set_id: str) -> dict[str, Any]:
    """Resume um intrusion-set com motivações, alvos, aliases e técnicas ligadas.

    Segue relacionamentos ``uses``/``targets``/``attributed-to`` a partir do
    intrusion-set indicado. Devolve o perfil com listas ordenadas.
    """
    if not isinstance(intrusion_set_id, str) or not intrusion_set_id:
        raise ValidationError("intrusion_set_id must be a non-empty string")
    objects = _objects(bundle)
    index = _index(objects)
    target = index.get(intrusion_set_id)
    if target is None or target.get("type") != "intrusion-set":
        raise ValidationError(f"intrusion-set not found: {intrusion_set_id}")
    graph = stix_relationship_graph(bundle)
    techniques: set[str] = set()
    tools: set[str] = set()
    targets: set[str] = set()
    # Segue transitivamente as relações "uses" a partir do intrusion-set,
    # para alcançar técnicas usadas via malware/ferramentas intermediárias.
    seen = {intrusion_set_id}
    queue: deque[str] = deque([intrusion_set_id])
    while queue:
        current = queue.popleft()
        for edge in graph["edges"]:
            if edge["source"] != current:
                continue
            other = index.get(edge["target"], {})
            if edge["type"] == "uses" and other.get("type") == "attack-pattern":
                techniques.add(str(other.get("name", edge["target"])))
            elif edge["type"] == "uses":
                tools.add(str(other.get("name", edge["target"])))
            elif edge["type"] == "targets":
                targets.add(str(other.get("name", edge["target"])))
            if edge["target"] not in seen:
                seen.add(edge["target"])
                queue.append(edge["target"])
    return {"id": intrusion_set_id, "name": str(target.get("name", "")),
            "aliases": sorted(str(a) for a in target.get("aliases", []) or []),
            "primary_motivation": str(target.get("primary_motivation", "")),
            "secondary_motivations": sorted(str(m) for m in target.get("secondary_motivations", []) or []),
            "goals": sorted(str(g) for g in target.get("goals", []) or []),
            "techniques": sorted(techniques), "tools": sorted(tools),
            "targets": sorted(targets)}


def stix_tool_capability_map(bundle: Any) -> dict[str, list[str]]:
    """Mapeia ferramentas STIX às técnicas ATT&CK que elas viabilizam.

    Segue relacionamentos ``tool --uses--> attack-pattern``. Devolve
    ``{ferramenta: [técnicas]}``.
    """
    objects = _objects(bundle)
    index = _index(objects)
    graph = stix_relationship_graph(bundle)
    mapping: dict[str, set[str]] = {}
    for edge in graph["edges"]:
        if edge["type"] != "uses":
            continue
        source, target = index.get(edge["source"], {}), index.get(edge["target"], {})
        if source.get("type") == "tool" and target.get("type") == "attack-pattern":
            mapping.setdefault(str(source.get("name", edge["source"])), set()).add(
                str(target.get("name", edge["target"])))
    return {tool: sorted(techs) for tool, techs in sorted(mapping.items())}


def stix_vulnerability_link(bundle: Any) -> dict[str, Any]:
    """Liga objetos de vulnerabilidade STIX a CVEs e a produtos afetados.

    Devolve por vulnerabilidade ``cves`` (de ``name`` e ``external_references``)
    e ``products`` (de relacionamentos ``affects``/``targets``).
    """
    objects = _objects(bundle)
    index = _index(objects)
    graph = stix_relationship_graph(bundle)
    result: dict[str, Any] = {}
    cve_re = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
    for obj in objects:
        if obj.get("type") != "vulnerability":
            continue
        cves: set[str] = set()
        cves.update(cve_re.findall(str(obj.get("name", ""))))
        for ref in obj.get("external_references", []) or []:
            cves.update(cve_re.findall(str(ref.get("external_id", ""))))
            cves.update(cve_re.findall(str(ref.get("url", ""))))
        products: set[str] = set()
        for edge in graph["edges"]:
            if edge["source"] == _object_id(obj) and edge["type"] in ("affects", "targets"):
                other = index.get(edge["target"], {})
                products.add(str(other.get("name", edge["target"])))
        result[_object_id(obj)] = {"name": str(obj.get("name", "")), "cves": sorted(c.upper() for c in cves),
                                   "products": sorted(products)}
    return result


def stix_observable_deref(bundle: Any, observable_id: str, max_depth: int = 10) -> dict[str, Any]:
    """Resolve referências entre observáveis STIX aninhados até o valor concreto.

    Segue ``*_ref``/``*_refs`` dentro de ``objects`` de um
    ``observed-data`` até valores escalares. Devolve ``value`` (o valor
    concreto), ``path`` (ids visitados) e ``resolved``.
    """
    if not isinstance(observable_id, str) or not observable_id:
        raise ValidationError("observable_id must be a non-empty string")
    if not isinstance(max_depth, int) or max_depth < 1:
        raise ValidationError("max_depth must be a positive integer")
    objects = _objects(bundle)
    index = _index(objects)
    current = index.get(observable_id)
    if current is None:
        raise ValidationError(f"object not found: {observable_id}")
    path = [observable_id]
    depth = 0
    while depth < max_depth:
        refs: list[str] = []
        for key, value in current.items():
            if key.endswith("_ref") and isinstance(value, str):
                refs.append(value)
            elif key.endswith("_refs") and isinstance(value, list):
                refs.extend(str(v) for v in value if isinstance(v, str))
        if not refs:
            break
        nxt = index.get(refs[0])
        if nxt is None:
            return {"value": refs[0], "path": path, "resolved": False,
                    "reason": f"unresolved reference: {refs[0]}"}
        current = nxt
        path.append(refs[0])
        depth += 1
    scalars = {k: v for k, v in current.items() if isinstance(v, (str, int, float, bool))}
    value = scalars.get("value") or scalars.get("name") or scalars.get("pattern") or current
    return {"value": value, "path": path, "resolved": True, "depth": depth}


def misp_sighting_record(attribute: Any, *, source: str = "local", when: str | None = None,
                         sighting_type: int = 0) -> dict[str, Any]:
    """Registra um sighting local de um atributo MISP com data e fonte.

    ``attribute`` é o id/uuid do atributo (ou dict com ``id``/``uuid``).
    ``sighting_type``: 0 = visto, 1 = falso positivo, 2 = expiração.
    Devolve o registro do sighting.
    """
    if isinstance(attribute, dict):
        attr_id = str(attribute.get("uuid") or attribute.get("id") or "")
    elif isinstance(attribute, str):
        attr_id = attribute.strip()
    else:
        raise ValidationError("attribute must be a string or a dict with 'id'/'uuid'")
    if not attr_id:
        raise ValidationError("attribute id must not be empty")
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("source must be a non-empty string")
    if sighting_type not in (0, 1, 2):
        raise ValidationError("sighting_type must be 0 (seen), 1 (false positive) or 2 (expiration)")
    moment = when or datetime.now(timezone.utc).isoformat()
    if when is not None and _parse_time(when) is None:
        raise ValidationError("when must be an ISO 8601 timestamp")
    return {"attribute": attr_id, "source": source, "date_sighting": moment,
            "type": sighting_type, "type_label": {0: "seen", 1: "false-positive", 2: "expiration"}[sighting_type]}
