"""Galáxias, taxonomias e warninglists MISP (grupo F, lote F04) — candidatas.

Interpretação de galáxias MISP (clusters, valores e metadados), busca em
clusters, interpretação e normalização de tags/taxonomias, verificação e
atualização de warninglists locais e mapeamento de relacionamentos entre
clusters de galáxias distintas.

Tudo aqui é offline e só biblioteca padrão: galáxias, taxonomias e
warninglists entram como dicts/listas já fornecidos pelo operador; nenhuma
função faz requisição de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com taxonomias, clusters e listas
de indicadores públicos fornecidos pelo operador. Não resolve pessoas, não
busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import fnmatch
import ipaddress
import json
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_misp_galaxy",
    "misp_galaxy_cluster_search",
    "misp_tag_taxonomy_parse",
    "misp_tag_normalize",
    "misp_warninglist_match",
    "misp_warninglist_update",
    "misp_galaxy_relationship_map",
]

_MAX_ITEMS = 10_000


def _require_mapping(value: Any, name: str = "item") -> dict[str, Any]:
    """Valida que ``value`` é um dict (ou JSON dele) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str = "items") -> list[Any]:
    """Valida que ``value`` é uma lista (ou JSON dela) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list or JSON text")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _clusters_of(galaxy: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai a lista de clusters de uma galáxia (dict ou JSON)."""
    clusters = galaxy.get("clusters", galaxy.get("Cluster", []))
    if not isinstance(clusters, list):
        raise ValidationError("galaxy 'clusters' must be a list")
    for cluster in clusters:
        if not isinstance(cluster, dict):
            raise ValidationError("galaxy clusters must be dicts")
    return clusters


def parse_misp_galaxy(data: Any) -> dict[str, Any]:
    """Interpreta um arquivo de galáxia MISP com clusters, valores e metadados.

    Aceita o JSON de galáxia (``name``, ``type``, ``description``,
    ``clusters`` com ``value``, ``description`` e ``meta``). Devolve a
    galáxia normalizada com contagem de clusters e índice por valor.
    """
    galaxy = _require_mapping(data, "galaxy")
    name = str(galaxy.get("name", "")).strip()
    if not name:
        raise ValidationError("galaxy must have a 'name'")
    clusters = _clusters_of(galaxy)
    parsed: list[dict[str, Any]] = []
    index: dict[str, dict[str, Any]] = {}
    for cluster in clusters:
        value = str(cluster.get("value", "")).strip()
        if not value:
            raise ValidationError("galaxy cluster must have a 'value'")
        meta = cluster.get("meta", {}) or {}
        if not isinstance(meta, dict):
            raise ValidationError("cluster 'meta' must be a dict")
        entry = {
            "value": value,
            "description": str(cluster.get("description", "")),
            "uuid": str(cluster.get("uuid", "")),
            "meta": copy.deepcopy(meta),
            "synonyms": [str(s) for s in meta.get("synonyms", []) or []],
            "refs": [str(r) for r in meta.get("refs", []) or []],
            "tag_name": str(cluster.get("tag_name", "")),
        }
        parsed.append(entry)
        index[value.lower()] = entry
    relationships = galaxy.get("relationships", [])
    if not isinstance(relationships, list):
        raise ValidationError("galaxy 'relationships' must be a list")
    return {
        "name": name, "type": str(galaxy.get("type", "")),
        "description": str(galaxy.get("description", "")),
        "version": str(galaxy.get("version", "")),
        "clusters": parsed, "cluster_count": len(parsed),
        "relationships": copy.deepcopy(relationships),
        "index": index,
    }


def misp_galaxy_cluster_search(galaxy: Any, query: str) -> list[dict[str, Any]]:
    """Busca clusters de galáxia por valor, sinônimo ou tag associada.

    A busca é por substring insensível a maiúsculas/minúsculas sobre o
    valor, os sinônimos, a descrição e a tag. Devolve os clusters
    correspondentes com o campo que casou.
    """
    parsed = parse_misp_galaxy(galaxy)
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query must be a non-empty string")
    needle = query.strip().lower()
    matches: list[dict[str, Any]] = []
    for cluster in parsed["clusters"]:
        matched_on: list[str] = []
        if needle in cluster["value"].lower():
            matched_on.append("value")
        if any(needle in s.lower() for s in cluster["synonyms"]):
            matched_on.append("synonym")
        if needle in cluster["description"].lower():
            matched_on.append("description")
        if cluster["tag_name"] and needle in cluster["tag_name"].lower():
            matched_on.append("tag")
        if matched_on:
            matches.append({"value": cluster["value"],
                            "description": cluster["description"],
                            "matched_on": matched_on,
                            "synonyms": cluster["synonyms"]})
    return matches


def misp_tag_taxonomy_parse(taxonomy: Any) -> dict[str, Any]:
    """Interpreta uma taxonomia MISP e expõe predicados, valores e cores.

    Aceita o JSON de taxonomia (``namespace``, ``description``,
    ``predicates`` com ``predicate`` e ``values``). Devolve o namespace, os
    predicados com seus valores (e cores) e a contagem total.
    """
    data = _require_mapping(taxonomy, "taxonomy")
    namespace = str(data.get("namespace", "")).strip()
    if not namespace:
        raise ValidationError("taxonomy must have a 'namespace'")
    predicates = data.get("predicates", data.get("Predicate", []))
    if not isinstance(predicates, list):
        raise ValidationError("taxonomy 'predicates' must be a list")
    parsed: dict[str, dict[str, Any]] = {}
    total_values = 0
    for predicate in predicates:
        if not isinstance(predicate, dict):
            raise ValidationError("predicates must be dicts")
        name = str(predicate.get("predicate", "")).strip()
        if not name:
            raise ValidationError("predicate must have a 'predicate' name")
        values = predicate.get("values", predicate.get("entry", []))
        if not isinstance(values, list):
            raise ValidationError("predicate values must be a list")
        entries: list[dict[str, str]] = []
        for value in values:
            if isinstance(value, str):
                entries.append({"value": value, "colour": "", "description": ""})
            elif isinstance(value, dict):
                entries.append({
                    "value": str(value.get("value", value.get("entry", ""))),
                    "colour": str(value.get("colour", value.get("color", ""))),
                    "description": str(value.get("description", "")),
                })
            else:
                raise ValidationError("predicate values must be strings or dicts")
        total_values += len(entries)
        parsed[name] = {"values": entries,
                        "expanded": str(predicate.get("expanded", "")),
                        "colour": str(predicate.get("colour", predicate.get("color", "")))}
    return {"namespace": namespace,
            "description": str(data.get("description", "")),
            "version": str(data.get("version", "")),
            "predicates": parsed, "predicate_count": len(parsed),
            "value_count": total_values}


_TAG_RE = re.compile(
    r"""^\s*(?P<namespace>[A-Za-z0-9_.-]+)\s*:\s*(?P<predicate>[A-Za-z0-9_.-]+)\s*=\s*"(?P<value>[^"]*)"\s*$"""
)
_TAG_RE_BARE = re.compile(
    r"""^\s*(?P<namespace>[A-Za-z0-9_.-]+)\s*:\s*(?P<predicate>[A-Za-z0-9_.-]+)\s*=\s*(?P<value>.+?)\s*$"""
)
_TAG_RE_SIMPLE = re.compile(r"""^\s*(?P<namespace>[A-Za-z0-9_.-]+)\s*:\s*(?P<predicate>[A-Za-z0-9_.-]+)\s*$""")


def misp_tag_normalize(tag: Any) -> dict[str, Any]:
    """Normaliza tags MISP para o formato namespace:predicado="valor".

    Aceita ``tlp:amber``, ``tlp:amber="AMBER"``, dicts
    (``{"namespace": ..., "predicate": ..., "value": ...}``) e tags simples
    ``namespace:predicado``. Devolve os componentes e a tag canônica.
    """
    if isinstance(tag, dict):
        namespace = str(tag.get("namespace", "")).strip()
        predicate = str(tag.get("predicate", "")).strip()
        value = str(tag.get("value", "")).strip()
        if not namespace or not predicate:
            raise ValidationError("tag dict must have 'namespace' and 'predicate'")
    elif isinstance(tag, str):
        text = tag.strip()
        match = _TAG_RE.match(text) or _TAG_RE_BARE.match(text)
        if match:
            namespace, predicate, value = (match.group("namespace"),
                                           match.group("predicate"),
                                           match.group("value").strip().strip('"'))
        else:
            simple = _TAG_RE_SIMPLE.match(text)
            if not simple:
                raise ValidationError(f"cannot normalize tag: {tag!r}")
            namespace, predicate, value = (simple.group("namespace"),
                                           simple.group("predicate"), "")
    else:
        raise ValidationError("tag must be a string or a dict")
    canonical = f'{namespace}:{predicate}="{value}"' if value else f"{namespace}:{predicate}"
    return {"namespace": namespace, "predicate": predicate, "value": value,
            "tag": canonical}


def _warninglist_match_one(list_type: str, entries: list[str], value: str) -> str | None:
    """Casa um valor contra as entradas de uma warninglist; devolve o padrão ou None."""
    lowered = value.lower()
    for entry in entries:
        pattern = entry.lower()
        if list_type in ("string", "hostname"):
            if lowered == pattern:
                return entry
        elif list_type == "substring":
            if pattern in lowered:
                return entry
        elif list_type == "cidr":
            try:
                network = ipaddress.ip_network(pattern, strict=False)
                address = ipaddress.ip_address(value)
                if address in network:
                    return entry
            except ValueError:
                continue
        elif list_type == "regex":
            try:
                if re.search(pattern, value):
                    return entry
            except re.error:
                continue
        elif list_type == "glob":
            if fnmatch.fnmatchcase(lowered, pattern):
                return entry
        else:
            if lowered == pattern:
                return entry
    return None


def misp_warninglist_match(value: Any, warninglists: Any) -> dict[str, Any]:
    """Verifica se um valor aparece numa warninglist MISP local (falso positivo conhecido).

    ``warninglists`` é a lista de warninglists (``{"name": ..., "type": ...,
    "values": [...]}``) ou um dict ``{nome: {"type": ..., "values": [...]}}``.
    Tipos: ``string``, ``substring``, ``hostname``, ``cidr``, ``regex`` e
    ``glob``. Devolve as listas que casaram e o padrão correspondente.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("value must be a non-empty string")
    value = value.strip()
    if isinstance(warninglists, dict):
        lists = [{"name": name, **entry} if isinstance(entry, dict) else
                 {"name": name, "values": entry}
                 for name, entry in warninglists.items()]
    else:
        lists = _require_list(warninglists, "warninglists")
    matches: list[dict[str, str]] = []
    for warninglist in lists:
        if not isinstance(warninglist, dict):
            raise ValidationError("warninglists must be dicts")
        name = str(warninglist.get("name", "")).strip()
        if not name:
            raise ValidationError("warninglist must have a 'name'")
        list_type = str(warninglist.get("type", "string")).strip().lower()
        entries = warninglist.get("values", warninglist.get("list", []))
        if not isinstance(entries, (list, tuple)):
            raise ValidationError(f"warninglist {name} values must be a list")
        matched = _warninglist_match_one(list_type, [str(e) for e in entries], value)
        if matched is not None:
            matches.append({"list": name, "type": list_type, "matched": matched})
    return {"value": value, "match": bool(matches), "matches": matches,
            "lists_checked": len(lists)}


def misp_warninglist_update(warninglist: Any, export: Any) -> dict[str, Any]:
    """Atualiza uma warninglist local a partir de um arquivo exportado.

    ``warninglist`` é a lista atual e ``export`` a nova (dicts com
    ``name``/``type``/``values`` ou listas de valores). Devolve a lista
    atualizada com os valores adicionados e removidos.
    """
    current = _require_mapping(warninglist, "warninglist")
    new = _require_mapping(export, "export")
    current_values = current.get("values", current.get("list", []))
    new_values = new.get("values", new.get("list", []))
    if not isinstance(current_values, list) or not isinstance(new_values, list):
        raise ValidationError("warninglist values must be lists")
    current_set = {str(v) for v in current_values}
    new_set = {str(v) for v in new_values}
    added = sorted(new_set - current_set)
    removed = sorted(current_set - new_set)
    updated = dict(current)
    updated["values"] = sorted(new_set)
    if new.get("type"):
        updated["type"] = str(new["type"])
    if new.get("name"):
        updated["name"] = str(new["name"])
    return {"warninglist": updated, "added": added, "removed": removed,
            "added_count": len(added), "removed_count": len(removed),
            "total": len(new_set)}


def misp_galaxy_relationship_map(galaxies: Any) -> dict[str, Any]:
    """Mapeia relacionamentos entre clusters de galáxias MISP distintas.

    ``galaxies`` é a lista de galáxias (cada uma com ``name`` e ``clusters``;
    os clusters podem trazer ``meta.related`` ou ``relationships`` com
    ``{"target": ..., "type": ...}``). Devolve por cluster de origem os
    relacionamentos para clusters de outras galáxias.
    """
    galaxy_list = _require_list(galaxies, "galaxies")
    parsed = [parse_misp_galaxy(g) for g in galaxy_list]
    known: set[str] = set()
    for galaxy in parsed:
        for cluster in galaxy["clusters"]:
            known.add(cluster["value"].lower())
    mapping: dict[str, list[dict[str, str]]] = {}
    for galaxy in parsed:
        for cluster in galaxy["clusters"]:
            relations: list[dict[str, str]] = []
            meta = cluster["meta"]
            related = meta.get("related", []) or []
            if isinstance(related, str):
                related = [related]
            for target in related:
                relations.append({"target": str(target), "type": "related",
                                  "target_galaxy": ""})
            for rel in cluster["meta"].get("relationships", []) or []:
                if isinstance(rel, dict):
                    relations.append({"target": str(rel.get("target", "")),
                                      "type": str(rel.get("type", "related")),
                                      "target_galaxy": str(rel.get("galaxy", ""))})
                elif isinstance(rel, str):
                    relations.append({"target": rel, "type": "related",
                                      "target_galaxy": ""})
            # Relacionamentos declarados no nível da galáxia.
            for rel in galaxy.get("relationships", []) or []:
                if isinstance(rel, dict) and str(rel.get("source", "")) == cluster["value"]:
                    relations.append({"target": str(rel.get("target", "")),
                                      "type": str(rel.get("type", "related")),
                                      "target_galaxy": str(rel.get("target_galaxy", ""))})
            if relations:
                key = f"{galaxy['name']}:{cluster['value']}"
                seen: set[tuple[str, str]] = set()
                unique: list[dict[str, str]] = []
                for rel in relations:
                    marker = (rel["target"].lower(), rel["type"])
                    if marker not in seen:
                        seen.add(marker)
                        unique.append(rel)
                mapping[key] = unique
    return {"relationships": mapping,
            "relationship_count": sum(len(v) for v in mapping.values()),
            "galaxy_count": len(parsed)}
