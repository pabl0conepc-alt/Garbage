"""Comparação de eventos MISP: correlação, diff e fusão (grupo F, lote F05).

Aplica regras de correlação entre atributos de eventos distintos, compara
duas versões de um evento (atributos adicionados/removidos/alterados e tags)
e funde dois eventos preservando atributos, tags e sightings.

Tudo aqui é offline e só biblioteca padrão: os eventos entram como dicts
já fornecidos pelo operador; nenhuma função faz requisição de rede nem
executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só correlaciona atributos de CTI de fontes
públicas já fornecidos pelo operador. Não resolve pessoas, não busca dados
pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
from typing import Any

from ..errors import ValidationError

__all__ = [
    "misp_correlation_rules",
    "misp_event_diff",
    "misp_event_merge",
]

_MAX_ATTRIBUTES = 50_000
_MAX_EVENTS = 1_000

_DEFAULT_RULES: list[dict[str, Any]] = [
    {"name": "exact-match", "match": "exact", "score": 1.0,
     "description": "Mesmo tipo e mesmo valor"},
    {"name": "value-match", "match": "value", "score": 0.7,
     "description": "Mesmo valor com tipo diferente"},
    {"name": "type-match", "match": "type", "score": 0.2,
     "description": "Mesmo tipo com valor diferente"},
]


def _require_event(event: Any, name: str = "event") -> dict[str, Any]:
    """Valida que ``event`` é um dict MISP e devolve uma cópia."""
    if not isinstance(event, dict):
        raise ValidationError(f"{name} must be a MISP event dict")
    return copy.deepcopy(event)


def _event_id(event: dict[str, Any]) -> str:
    """Identificador legível de um evento (uuid, id ou info)."""
    return str(event.get("uuid") or event.get("id") or event.get("info") or "")


def _attributes(event: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai a lista de atributos de um evento (``Attribute`` ou ``attributes``)."""
    raw = event.get("Attribute", event.get("attributes", []))
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValidationError("event attributes must be a list")
    if len(raw) > _MAX_ATTRIBUTES:
        raise ValidationError(f"too many attributes: max {_MAX_ATTRIBUTES}")
    attributes: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValidationError("event attributes must be dicts")
        attributes.append(item)
    return attributes


def _attr_key(attr: dict[str, Any]) -> str:
    """Chave de identidade de um atributo (uuid, senão tipo+valor)."""
    uuid = str(attr.get("uuid") or "").strip()
    if uuid:
        return f"uuid:{uuid}"
    return f"{str(attr.get('type', '')).strip()}|{str(attr.get('value', '')).strip()}"


def _attr_value(attr: dict[str, Any]) -> str:
    """Valor normalizado de um atributo para comparação."""
    return str(attr.get("value", "")).strip()


def _attr_type(attr: dict[str, Any]) -> str:
    """Tipo normalizado de um atributo."""
    return str(attr.get("type", "")).strip().lower()


def _tags(event: dict[str, Any]) -> list[str]:
    """Extrai os nomes das tags de um evento (dicts ``{name}`` ou strings)."""
    raw = event.get("Tag", event.get("tags", [])) or []
    if not isinstance(raw, list):
        raise ValidationError("event tags must be a list")
    names: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            name = str(item.get("name", "")).strip()
        elif isinstance(item, str):
            name = item.strip()
        else:
            raise ValidationError("event tags must be strings or dicts with 'name'")
        if name and name not in names:
            names.append(name)
    return names


def _validate_rules(rules: Any) -> list[dict[str, Any]]:
    """Valida a lista de regras de correlação e devolve uma cópia normalizada."""
    if rules is None:
        rules = copy.deepcopy(_DEFAULT_RULES)
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValidationError("rules must be a non-empty list")
    validated: list[dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValidationError("correlation rules must be dicts")
        name = str(rule.get("name", "")).strip()
        match = str(rule.get("match", "")).strip().lower()
        if not name:
            raise ValidationError("correlation rule must have a 'name'")
        if match not in ("exact", "value", "type"):
            raise ValidationError(
                f"unknown correlation match {match!r} for rule {name!r}")
        try:
            score = float(rule.get("score", 0.5))
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                f"correlation rule {name!r} has an invalid score") from exc
        if not 0.0 <= score <= 1.0:
            raise ValidationError(f"correlation rule {name!r} score must be 0..1")
        types = rule.get("types")
        if types is not None:
            if not isinstance(types, (list, tuple)) or not all(
                    isinstance(t, str) for t in types):
                raise ValidationError(
                    f"correlation rule {name!r} 'types' must be a list of strings")
            types = [t.strip().lower() for t in types]
        validated.append({"name": name, "match": match, "score": score,
                          "types": types,
                          "description": str(rule.get("description", "") or "")})
    return validated


def misp_correlation_rules(event_a: Any, event_b: Any,
                           rules: Any = None) -> dict[str, Any]:
    """Aplica regras de correlação entre atributos MISP de eventos distintos.

    Regras padrão: ``exact-match`` (mesmo tipo e valor, peso 1.0),
    ``value-match`` (mesmo valor, tipo diferente, peso 0.7) e ``type-match``
    (mesmo tipo, valor diferente, peso 0.2). ``rules`` pode substituir a
    lista por regras próprias ``{name, match, score, types?}`` onde ``match``
    é ``exact``/``value``/``type`` e ``types`` restringe os tipos cobertos.
    Devolve ``correlations`` (ordenadas por peso), ``count`` e ``score``
    (maior peso encontrado, 0 sem correlação).
    """
    event_a = _require_event(event_a, "event_a")
    event_b = _require_event(event_b, "event_b")
    rules = _validate_rules(rules)
    attrs_a = _attributes(event_a)
    attrs_b = _attributes(event_b)
    correlations: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for attr_a in attrs_a:
        value_a, type_a = _attr_value(attr_a), _attr_type(attr_a)
        if not value_a or not type_a:
            continue
        for attr_b in attrs_b:
            value_b, type_b = _attr_value(attr_b), _attr_type(attr_b)
            if not value_b or not type_b:
                continue
            for rule in rules:
                if rule["types"] is not None and type_a not in rule["types"] \
                        and type_b not in rule["types"]:
                    continue
                if rule["match"] == "exact":
                    matched = type_a == type_b and value_a == value_b
                elif rule["match"] == "value":
                    matched = value_a == value_b and type_a != type_b
                else:
                    matched = type_a == type_b and value_a != value_b
                if not matched:
                    continue
                key = (rule["name"], _attr_key(attr_a), _attr_key(attr_b))
                if key in seen:
                    continue
                seen.add(key)
                correlations.append({
                    "rule": rule["name"],
                    "score": rule["score"],
                    "value": value_a,
                    "type_a": type_a,
                    "type_b": type_b,
                    "attribute_a": _attr_key(attr_a),
                    "attribute_b": _attr_key(attr_b),
                })
    correlations.sort(key=lambda c: (-c["score"], c["rule"], c["value"]))
    return {"events": [_event_id(event_a), _event_id(event_b)],
            "correlations": correlations,
            "count": len(correlations),
            "score": max((c["score"] for c in correlations), default=0.0)}


def misp_event_diff(old: Any, new: Any) -> dict[str, Any]:
    """Compara duas versões de um evento MISP e lista atributos adicionados e removidos.

    Atributos são identificados por uuid (senão tipo+valor). Devolve
    ``added``, ``removed`` e ``changed`` (mesmo uuid com campos diferentes,
    com ``fields`` alterados), ``tags_added``/``tags_removed``,
    ``metadata_changed`` (campos de topo como ``info`` ou ``threat_level_id``)
    e ``summary`` com as contagens.
    """
    old = _require_event(old, "old event")
    new = _require_event(new, "new event")
    old_attrs = {_attr_key(a): a for a in _attributes(old)}
    new_attrs = {_attr_key(a): a for a in _attributes(new)}
    added = [copy.deepcopy(new_attrs[k]) for k in new_attrs if k not in old_attrs]
    removed = [copy.deepcopy(old_attrs[k]) for k in old_attrs if k not in new_attrs]
    changed: list[dict[str, Any]] = []
    for key in old_attrs:
        if key not in new_attrs:
            continue
        before, after = old_attrs[key], new_attrs[key]
        fields = sorted({k for k in set(before) | set(after)
                         if before.get(k) != after.get(k)})
        if fields:
            changed.append({"key": key, "fields": fields,
                            "before": copy.deepcopy(before),
                            "after": copy.deepcopy(after)})
    old_tags, new_tags = set(_tags(old)), set(_tags(new))
    metadata_changed: dict[str, list[Any]] = {}
    for field in ("info", "threat_level_id", "analysis", "distribution",
                  "published", "publish_timestamp", "date"):
        if old.get(field) != new.get(field):
            metadata_changed[field] = [old.get(field), new.get(field)]
    return {"added": added, "removed": removed, "changed": changed,
            "tags_added": sorted(new_tags - old_tags),
            "tags_removed": sorted(old_tags - new_tags),
            "metadata_changed": metadata_changed,
            "summary": {"added": len(added), "removed": len(removed),
                        "changed": len(changed),
                        "tags_added": len(new_tags - old_tags),
                        "tags_removed": len(old_tags - new_tags),
                        "metadata_changed": len(metadata_changed)}}


def _merge_tags(event_a: dict[str, Any], event_b: dict[str, Any]) -> list[Any]:
    """Une as tags de dois eventos sem duplicar nomes."""
    merged: list[Any] = copy.deepcopy(event_a.get("Tag", []))
    seen = {str(t.get("name", "")) if isinstance(t, dict) else str(t)
            for t in merged}
    for tag in event_b.get("Tag", []) or []:
        name = str(tag.get("name", "")) if isinstance(tag, dict) else str(tag)
        if name not in seen:
            seen.add(name)
            merged.append(copy.deepcopy(tag))
    return merged


def _merge_sightings(event_a: dict[str, Any], event_b: dict[str, Any]) -> list[Any]:
    """Une os sightings de dois eventos sem duplicar (atributo, fonte, data)."""
    merged: list[Any] = copy.deepcopy(event_a.get("Sighting", []))
    seen: set[tuple[str, str, str]] = set()
    for sighting in merged:
        if isinstance(sighting, dict):
            seen.add((str(sighting.get("attribute_uuid", sighting.get("attribute_id", ""))),
                      str(sighting.get("source", "")),
                      str(sighting.get("date_sighting", ""))))
    for sighting in event_b.get("Sighting", []) or []:
        if not isinstance(sighting, dict):
            continue
        key = (str(sighting.get("attribute_uuid", sighting.get("attribute_id", ""))),
               str(sighting.get("source", "")),
               str(sighting.get("date_sighting", "")))
        if key not in seen:
            seen.add(key)
            merged.append(copy.deepcopy(sighting))
    return merged


def misp_event_merge(event_a: Any, event_b: Any) -> dict[str, Any]:
    """Funde dois eventos MISP preservando atributos, tags e sightings.

    O evento resultante parte de ``event_a`` e incorpora o que só existe em
    ``event_b``: atributos (por uuid, senão tipo+valor), tags (por nome) e
    sightings (por atributo+fonte+data). Campos de topo ausentes em ``a``
    são preenchidos com os de ``b``. Atributos com o mesmo uuid mas conteúdo
    diferente vão para ``conflicts`` (vence o de ``a``). Devolve ``event``
    (o fundido), ``added_attributes``, ``added_tags`` e ``conflicts``.
    """
    event_a = _require_event(event_a, "event_a")
    event_b = _require_event(event_b, "event_b")
    merged = copy.deepcopy(event_a)
    attrs_a = {_attr_key(a): a for a in _attributes(event_a)}
    added_attributes = 0
    conflicts: list[dict[str, Any]] = []
    merged_attrs = copy.deepcopy(_attributes(event_a))
    for attr_b in _attributes(event_b):
        key = _attr_key(attr_b)
        if key not in attrs_a:
            merged_attrs.append(copy.deepcopy(attr_b))
            added_attributes += 1
        elif attrs_a[key] != attr_b:
            conflicts.append({"key": key, "kept": copy.deepcopy(attrs_a[key]),
                              "discarded": copy.deepcopy(attr_b)})
    if merged_attrs:
        merged["Attribute"] = merged_attrs
    elif "Attribute" in merged:
        del merged["Attribute"]
    before_tags = len(_tags(merged))
    if event_b.get("Tag"):
        merged["Tag"] = _merge_tags(event_a, event_b)
    if event_b.get("Sighting"):
        merged["Sighting"] = _merge_sightings(event_a, event_b)
    for field in ("info", "threat_level_id", "analysis", "distribution",
                  "date", "published", "publish_timestamp", "uuid"):
        if merged.get(field) in (None, "") and event_b.get(field) not in (None, ""):
            merged[field] = copy.deepcopy(event_b[field])
    objects_a = {str(o.get("uuid", o.get("name", ""))): o
                 for o in merged.get("Object", []) if isinstance(o, dict)}
    added_objects = 0
    merged_objects = copy.deepcopy(merged.get("Object", []))
    for obj in event_b.get("Object", []) or []:
        if not isinstance(obj, dict):
            continue
        key = str(obj.get("uuid", obj.get("name", "")))
        if key and key not in objects_a:
            merged_objects.append(copy.deepcopy(obj))
            added_objects += 1
    if merged_objects:
        merged["Object"] = merged_objects
    return {"event": merged, "added_attributes": added_attributes,
            "added_tags": len(_tags(merged)) - before_tags,
            "added_objects": added_objects, "conflicts": conflicts}
