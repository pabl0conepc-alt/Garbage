"""Entidades OpenCTI para CTI (grupo F, lote F02) — análise offline.

Interpretação e classificação de entidades e observáveis exportados em
STIX, validação de relações, rótulos, marcações, exportação de workspace,
manifesto de conector, mapeamento STIX -> OpenCTI, relatórios, notas, casos,
agrupamentos, kill chain, Diamond Model, padrões de ataque, referências
externas, fusão de identidades e componentes de dados.

Tudo aqui é offline e só biblioteca padrão: as entidades entram como dicts
STIX já exportados pelo operador; nenhuma função faz requisição de rede.
A exportação de workspace escreve apenas no caminho indicado pelo operador.

Limitação LGPD: este módulo só trata de entidades CTI de fontes públicas
já fornecidas pelo operador. Não resolve pessoas, não busca dados pessoais
e não faz doxxing; identidades aqui são organizações/atores de ameaça
declarados nos próprios objetos.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "opencti_entity_parse",
    "opencti_observable_classify",
    "opencti_relation_validate",
    "opencti_label_apply",
    "opencti_marking_resolve",
    "opencti_workspace_export",
    "opencti_connector_manifest",
    "opencti_stix_import_map",
    "opencti_report_parse",
    "opencti_note_link",
    "opencti_case_incident_link",
    "opencti_grouping_create",
    "opencti_kill_chain_map",
    "opencti_diamond_model_map",
    "opencti_attack_pattern_link",
    "opencti_external_reference_check",
    "opencti_identity_merge",
    "opencti_data_component_map",
]

_MAX_OBJECTS = 20_000
_MAX_TEXT = 1_048_576

_TLP_ORDER = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 3, "TLP:RED": 4}

_ENTITY_TYPES = {
    "attack-pattern", "campaign", "course-of-action", "grouping", "identity",
    "incident", "indicator", "infrastructure", "intrusion-set", "location",
    "malware", "malware-analysis", "note", "observed-data", "opinion",
    "report", "threat-actor", "tool", "vulnerability", "sighting",
    "relationship", "marking-definition", "language-content",
    "data-component", "data-source",
}

_OBSERVABLE_PATTERNS = {
    "IPv4-Addr": re.compile(r"^(\d{1,3}\.){3}\d{1,3}$"),
    "IPv6-Addr": re.compile(r"^([0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}$"),
    "Domain-Name": re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"),
    "URL": re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE),
    "Email-Addr": re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$"),
    "MD5": re.compile(r"^[0-9a-fA-F]{32}$"),
    "SHA-1": re.compile(r"^[0-9a-fA-F]{40}$"),
    "SHA-256": re.compile(r"^[0-9a-fA-F]{64}$"),
    "SHA-512": re.compile(r"^[0-9a-fA-F]{128}$"),
    "File": re.compile(r"^.+$"),
}

# Relações permitidas pelo modelo OpenCTI (fonte, relação, alvo).
_ALLOWED_RELATIONS: dict[tuple[str, str, str], bool] = {}
for _rel in [
    ("intrusion-set", "uses", "malware"), ("intrusion-set", "uses", "tool"),
    ("intrusion-set", "uses", "attack-pattern"), ("intrusion-set", "targets", "identity"),
    ("intrusion-set", "targets", "location"), ("intrusion-set", "attributed-to", "threat-actor"),
    ("threat-actor", "uses", "malware"), ("threat-actor", "uses", "tool"),
    ("threat-actor", "uses", "attack-pattern"), ("threat-actor", "targets", "identity"),
    ("threat-actor", "targets", "location"), ("campaign", "uses", "malware"),
    ("campaign", "uses", "tool"), ("campaign", "uses", "attack-pattern"),
    ("campaign", "targets", "identity"), ("campaign", "targets", "location"),
    ("campaign", "attributed-to", "intrusion-set"), ("campaign", "attributed-to", "threat-actor"),
    ("malware", "uses", "attack-pattern"), ("malware", "variant-of", "malware"),
    ("malware", "targets", "identity"), ("malware", "targets", "location"),
    ("tool", "uses", "attack-pattern"), ("indicator", "indicates", "malware"),
    ("indicator", "indicates", "intrusion-set"), ("indicator", "indicates", "campaign"),
    ("indicator", "indicates", "threat-actor"), ("indicator", "based-on", "observed-data"),
    ("vulnerability", "affects", "identity"), ("vulnerability", "targets", "identity"),
    ("attack-pattern", "uses", "attack-pattern"), ("attack-pattern", "mitigates", "vulnerability"),
    ("course-of-action", "mitigates", "attack-pattern"),
    ("course-of-action", "mitigates", "vulnerability"),
    ("course-of-action", "mitigates", "malware"),
    ("infrastructure", "uses", "infrastructure"), ("infrastructure", "hosts", "malware"),
    ("infrastructure", "communicates-with", "infrastructure"),
    ("identity", "located-at", "location"), ("identity", "part-of", "identity"),
    ("incident", "uses", "attack-pattern"), ("incident", "targets", "identity"),
    ("report", "describes", "malware"), ("report", "describes", "intrusion-set"),
    ("report", "describes", "campaign"), ("report", "describes", "threat-actor"),
    ("note", "describes", "malware"), ("note", "describes", "indicator"),
    ("sighting", "sighting-of", "indicator"), ("observed-data", "based-on", "indicator"),
]:
    _ALLOWED_RELATIONS[_rel] = True

_KILL_CHAIN_PHASES = {
    "reconnaissance": "Reconhecimento", "weaponization": "Armamento",
    "delivery": "Entrega", "exploitation": "Exploração",
    "installation": "Instalação", "command-and-control": "Comando e controle",
    "actions-on-objectives": "Ações sobre objetivos",
}

_DIAMOND_VERTICES = ("adversary", "capability", "infrastructure", "victim")
_DIAMOND_MAP = {
    "intrusion-set": "adversary", "threat-actor": "adversary",
    "malware": "capability", "tool": "capability", "attack-pattern": "capability",
    "infrastructure": "infrastructure", "indicator": "infrastructure",
    "identity": "victim", "location": "victim",
}

_DATA_COMPONENT_SOURCES = {
    "process-creation": ["processo criado", "execução de processo"],
    "network-traffic": ["tráfego de rede", "conexão"],
    "file-creation": ["arquivo criado", "escrita em disco"],
    "registry": ["chave de registro", "registro do Windows"],
    "authentication": ["logon", "autenticação"],
    "dns": ["consulta DNS", "resolução de nome"],
    "web": ["requisição HTTP", "acesso web"],
}


def _require_mapping(value: Any, name: str = "entity") -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _require_str(value: Any, name: str) -> str:
    """Valida string não vazia."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} must be a non-empty string")
    return value


def _objects(bundle: Any) -> list[dict[str, Any]]:
    """Extrai objetos de um bundle ou de uma lista de entidades."""
    if isinstance(bundle, list):
        objects = bundle
    else:
        data = _require_mapping(bundle, "bundle")
        objects = data.get("objects", [])
    if not isinstance(objects, list):
        raise ValidationError("'objects' must be a list")
    if len(objects) > _MAX_OBJECTS:
        raise ValidationError(f"too many objects: max {_MAX_OBJECTS}")
    for obj in objects:
        if not isinstance(obj, dict):
            raise ValidationError("objects must be dicts")
    return copy.deepcopy(objects)


def _index(objects: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Índice id -> objeto."""
    return {str(o.get("id", "")): o for o in objects if o.get("id")}


def _tlp_level(obj: dict[str, Any], markings: dict[str, dict[str, Any]]) -> str:
    """Nível TLP efetivo de um objeto."""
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
        tlp = str(definition.get("tlp", "")).upper() if isinstance(definition, dict) else ""
        candidate = tlp or (name if name.startswith("TLP:") else "")
        if candidate in _TLP_ORDER and _TLP_ORDER[candidate] > _TLP_ORDER[level]:
            level = candidate
    return level


def opencti_entity_parse(entity: Any) -> dict[str, Any]:
    """Interpreta entidades OpenCTI exportadas em STIX e classifica por tipo.

    Devolve ``id``, ``type``, ``category`` (``threat``/``observable``/
    ``context``/``container``/``other``), ``name`` e os campos principais.
    Levanta :class:`ValidationError` sem ``type`` ou ``id``.
    """
    obj = _require_mapping(entity)
    entity_type = str(obj.get("type", ""))
    if not entity_type or not obj.get("id"):
        raise ValidationError("entity must have 'type' and 'id'")
    if entity_type == "relationship":
        category = "relationship"
    elif entity_type in ("indicator", "observed-data"):
        category = "observable"
    elif entity_type in ("malware", "intrusion-set", "threat-actor", "campaign", "tool", "attack-pattern"):
        category = "threat"
    elif entity_type in ("report", "note", "grouping", "opinion", "course-of-action"):
        category = "container"
    elif entity_type in ("identity", "location", "vulnerability", "infrastructure", "marking-definition"):
        category = "context"
    else:
        category = "other"
    return {"id": str(obj["id"]), "type": entity_type, "category": category,
            "name": str(obj.get("name", "")), "description": str(obj.get("description", "")),
            "labels": list(obj.get("labels", []) or []),
            "created": str(obj.get("created", "")), "modified": str(obj.get("modified", "")),
            "known_type": entity_type in _ENTITY_TYPES,
            "fields": sorted(obj.keys())}


def opencti_observable_classify(observable: Any) -> dict[str, Any]:
    """Classifica observáveis OpenCTI por tipo e valida o valor associado.

    ``observable`` é um dict ``{"type", "value"}`` (ex.: ``IPv4-Addr``) ou
    um objeto STIX com ``type`` e campo de valor. Devolve ``type``,
    ``value``, ``valid`` e ``reason``.
    """
    obj = _require_mapping(observable, "observable")
    obs_type = str(obj.get("type", ""))
    value = str(obj.get("value", "") or obj.get("name", "") or "")
    if not obs_type:
        raise ValidationError("observable must have a 'type'")
    pattern = _OBSERVABLE_PATTERNS.get(obs_type)
    if pattern is None:
        return {"type": obs_type, "value": value, "valid": False,
                "reason": f"tipo de observável desconhecido: {obs_type}"}
    if not value:
        return {"type": obs_type, "value": value, "valid": False, "reason": "valor vazio"}
    valid = bool(pattern.match(value))
    reason = ""
    if not valid:
        reason = f"valor não confere com o formato de {obs_type}"
    elif obs_type == "IPv4-Addr":
        octets = [int(p) for p in value.split(".")]
        if any(o > 255 for o in octets):
            valid, reason = False, "octeto IPv4 maior que 255"
    elif obs_type in ("MD5", "SHA-1", "SHA-256", "SHA-512"):
        reason = ""
    return {"type": obs_type, "value": value, "valid": valid, "reason": reason}


def opencti_relation_validate(source: Any, relationship: str, target: Any) -> dict[str, Any]:
    """Valida se uma relação entre duas entidades OpenCTI é permitida pelo modelo.

    ``source``/``target`` são dicts de entidade (ou tipos em string).
    Devolve ``valid``, ``source_type``, ``target_type`` e ``reason``.
    """
    def _type(value: Any) -> str:
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            return str(value.get("type", ""))
        raise ValidationError("source/target must be an entity dict or a type string")

    source_type, target_type = _type(source), _type(target)
    relationship = _require_str(relationship, "relationship")
    if not source_type or not target_type:
        raise ValidationError("source and target must have a type")
    valid = _ALLOWED_RELATIONS.get((source_type, relationship, target_type), False)
    return {"valid": valid, "source_type": source_type, "target_type": target_type,
            "relationship": relationship,
            "reason": "" if valid else f"relação não permitida: {source_type} --{relationship}--> {target_type}"}


def opencti_label_apply(entity: Any, rules: Any) -> dict[str, Any]:
    """Aplica rótulos OpenCTI a entidades segundo regras de classificação local.

    ``rules`` é uma lista de ``{"label", "field", "pattern"}``: quando o
    campo da entidade casa com o padrão (regex), o rótulo é aplicado.
    Devolve a entidade (cópia) com ``labels`` atualizados e ``applied``.
    """
    obj = _require_mapping(entity)
    if not isinstance(rules, list):
        raise ValidationError("rules must be a list")
    labels = list(obj.get("labels", []) or [])
    applied: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("label"):
            raise ValidationError("each rule must be a dict with 'label'")
        field = str(rule.get("field", "name"))
        pattern = str(rule.get("pattern", ""))
        if not pattern:
            continue
        value = obj.get(field, "")
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        try:
            matched = re.search(pattern, text, re.IGNORECASE) is not None
        except re.error as exc:
            raise ValidationError(f"invalid rule pattern: {exc}") from exc
        if matched and rule["label"] not in labels:
            labels.append(str(rule["label"]))
            applied.append(str(rule["label"]))
    obj["labels"] = labels
    return {"entity": obj, "applied": applied, "labels": labels}


def opencti_marking_resolve(entities: Any) -> dict[str, Any]:
    """Resolve marcações OpenCTI conflitantes entre entidades relacionadas.

    Para cada entidade, o nível efetivo é o mais restritivo entre a sua
    marcação e as das entidades que ela referencia. Devolve
    ``{id: {"marking", "inherited_from"}}``.
    """
    objects = _objects(entities)
    index = _index(objects)
    markings = {o["id"]: o for o in objects if o.get("type") == "marking-definition"}
    result: dict[str, Any] = {}
    for obj in objects:
        if obj.get("type") == "marking-definition":
            continue
        level = _tlp_level(obj, markings)
        inherited_from: list[str] = []
        for edge in objects:
            if edge.get("type") != "relationship":
                continue
            if edge.get("source_ref") == obj.get("id") or edge.get("target_ref") == obj.get("id"):
                other_id = edge.get("target_ref") if edge.get("source_ref") == obj.get("id") else edge.get("source_ref")
                other = index.get(str(other_id), {})
                other_level = _tlp_level(other, markings)
                if _TLP_ORDER[other_level] > _TLP_ORDER[level]:
                    level = other_level
                    inherited_from.append(str(other_id))
        result[str(obj["id"])] = {"marking": level, "inherited_from": inherited_from}
    return result


def opencti_workspace_export(workspace: Any, path: str) -> dict[str, Any]:
    """Exporta um workspace de investigação OpenCTI para arquivo local.

    ``workspace`` é um dict com ``name`` e ``entities`` (lista de dicts).
    Escreve JSON no ``path`` indicado e devolve ``path``, ``entities`` e
    ``sha256`` do arquivo. Só escreve dentro de caminho informado pelo
    operador; não cria diretórios.
    """
    data = _require_mapping(workspace, "workspace")
    if not isinstance(path, str) or not path.strip():
        raise ValidationError("path must be a non-empty string")
    entities = data.get("entities", [])
    if not isinstance(entities, list):
        raise ValidationError("workspace 'entities' must be a list")
    payload = {"type": "opencti-workspace", "name": str(data.get("name", "workspace")),
               "exported_at": datetime.now(timezone.utc).isoformat(),
               "entities": entities}
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {"path": path, "entities": len(entities), "sha256": digest,
            "name": payload["name"]}


def opencti_connector_manifest(manifest: Any) -> dict[str, Any]:
    """Interpreta o manifesto de um conector OpenCTI e lista tipos que ele produz.

    ``manifest`` é um dict (ou JSON) com ``name`` e ``types``/``produces``.
    Devolve ``name``, ``types`` produzidos, ``version`` e ``valid``.
    """
    data = _require_mapping(manifest, "manifest")
    name = str(data.get("name", ""))
    types = data.get("types") or data.get("produces") or []
    if not isinstance(types, list):
        raise ValidationError("manifest 'types' must be a list")
    types = [str(t) for t in types]
    return {"name": name, "types": sorted(types), "version": str(data.get("version", "")),
            "valid": bool(name) and bool(types),
            "unknown_types": sorted(t for t in types if t not in _ENTITY_TYPES)}


def opencti_stix_import_map(bundle: Any) -> dict[str, Any]:
    """Mapeia objetos STIX importados para o modelo de entidades OpenCTI.

    Devolve por id STIX o ``opencti_type`` correspondente (os tipos STIX
    já são os do OpenCTI) e a lista de objetos sem tipo conhecido.
    """
    objects = _objects(bundle)
    mapping: dict[str, str] = {}
    unknown: list[str] = []
    for obj in objects:
        oid, otype = str(obj.get("id", "")), str(obj.get("type", ""))
        if not oid:
            continue
        if otype in _ENTITY_TYPES:
            mapping[oid] = otype
        else:
            mapping[oid] = "unknown"
            unknown.append(oid)
    return {"mapping": mapping, "unknown": unknown,
            "mapped": len(mapping) - len(unknown), "total": len(mapping)}


def opencti_report_parse(report: Any) -> dict[str, Any]:
    """Extrai entidades, observáveis e relações citadas num relatório OpenCTI.

    ``report`` é um dict ``report`` com ``content``/``description`` e/ou
    listas ``entities``/``object_refs``. Extrai do texto CVEs, hashes,
    IPv4 e domínios citados. Devolve as entidades referenciadas e os
    indicadores extraídos do texto.
    """
    data = _require_mapping(report, "report")
    text = str(data.get("content", "") or data.get("description", "") or "")
    if len(text) > _MAX_TEXT:
        raise ValidationError("report text exceeds size limit")
    entities = list(data.get("entities", []) or data.get("object_refs", []) or [])
    if not isinstance(entities, list):
        raise ValidationError("report 'entities' must be a list")
    indicators = {
        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, flags=re.IGNORECASE))),
        "ipv4": sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))),
        "domains": sorted(set(re.findall(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b", text))),
        "sha256": sorted(set(re.findall(r"\b[0-9a-fA-F]{64}\b", text))),
        "md5": sorted(set(re.findall(r"\b[0-9a-fA-F]{32}\b", text))),
    }
    return {"id": str(data.get("id", "")), "name": str(data.get("name", "")),
            "entities": [str(e) if not isinstance(e, dict) else str(e.get("id", "")) for e in entities],
            "entity_count": len(entities), "indicators": indicators,
            "text_length": len(text)}

def opencti_note_link(note: Any, entities: Any) -> dict[str, Any]:
    """Liga notas de análise OpenCTI às entidades que elas referenciam.

    ``note`` é um dict com ``content`` e/ou ``object_refs``; ``entities`` é
    a lista de entidades candidatas. Liga por referência explícita e por
    menção do nome da entidade no texto. Devolve ``note_id`` e ``linked``.
    """
    note_obj = _require_mapping(note, "note")
    objects = _objects(entities)
    text = str(note_obj.get("content", "") or note_obj.get("abstract", "") or "")
    refs = {str(r) for r in note_obj.get("object_refs", []) or []}
    linked: list[str] = []
    for obj in objects:
        oid = str(obj.get("id", ""))
        name = str(obj.get("name", ""))
        if oid in refs or (name and name.lower() in text.lower()):
            linked.append(oid)
    return {"note_id": str(note_obj.get("id", "")), "linked": sorted(set(linked)),
            "link_count": len(set(linked))}


def opencti_case_incident_link(case: Any, incidents: Any) -> dict[str, Any]:
    """Liga um caso OpenCTI aos incidentes e observáveis da investigação.

    ``case`` é um dict com ``name`` e ``object_refs``; ``incidents`` é a
    lista de objetos candidatos. Devolve os incidentes e observáveis
    ligados ao caso.
    """
    case_obj = _require_mapping(case, "case")
    objects = _objects(incidents)
    refs = {str(r) for r in case_obj.get("object_refs", []) or []}
    case_name = str(case_obj.get("name", "")).lower()
    linked_incidents: list[str] = []
    linked_observables: list[str] = []
    for obj in objects:
        oid = str(obj.get("id", ""))
        otype = str(obj.get("type", ""))
        name = str(obj.get("name", "")).lower()
        if oid in refs or (case_name and case_name in name):
            if otype == "incident":
                linked_incidents.append(oid)
            elif otype in ("indicator", "observed-data"):
                linked_observables.append(oid)
    return {"case_id": str(case_obj.get("id", "")), "case": str(case_obj.get("name", "")),
            "incidents": sorted(linked_incidents), "observables": sorted(linked_observables)}


def opencti_grouping_create(entities: Any, *, name: str, context: str = "") -> dict[str, Any]:
    """Agrupa entidades OpenCTI relacionadas num agrupamento contextual.

    Devolve o objeto ``grouping`` STIX com ``object_refs`` para as
    entidades informadas e um resumo por tipo.
    """
    name = _require_str(name, "name")
    objects = _objects(entities)
    if not objects:
        raise ValidationError("entities must not be empty")
    refs = [str(o.get("id", "")) for o in objects if o.get("id")]
    by_type = Counter(str(o.get("type", "unknown")) for o in objects)
    return {"type": "grouping", "id": "grouping--" + hashlib.sha256(name.encode()).hexdigest()[:36],
            "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "name": name, "context": context, "object_refs": refs,
            "entity_count": len(refs), "by_type": dict(sorted(by_type.items()))}


def opencti_kill_chain_map(entities: Any) -> dict[str, Any]:
    """Mapeia entidades OpenCTI às fases da kill chain.

    Usa ``kill_chain_phases`` dos attack-patterns e o tipo da entidade.
    Devolve ``{fase: [ids]}`` e as entidades sem fase.
    """
    objects = _objects(entities)
    mapping: dict[str, list[str]] = {}
    unmapped: list[str] = []
    for obj in objects:
        phases = [str(p.get("phase_name", "")) for p in obj.get("kill_chain_phases", []) or []
                  if isinstance(p, dict)]
        placed = False
        for phase in phases:
            if phase:
                mapping.setdefault(phase, []).append(str(obj.get("id", "")))
                placed = True
        if not placed:
            unmapped.append(str(obj.get("id", "")))
    return {"phases": {phase: sorted(ids) for phase, ids in sorted(mapping.items())},
            "phase_names": {k: v for k, v in _KILL_CHAIN_PHASES.items() if k in mapping},
            "unmapped": sorted(unmapped)}


def opencti_diamond_model_map(entities: Any) -> dict[str, Any]:
    """Mapeia entidades OpenCTI aos vértices do Diamond Model.

    Vértices: adversary, capability, infrastructure, victim. Devolve
    ``{vértice: [ids]}`` e os não mapeados.
    """
    objects = _objects(entities)
    mapping: dict[str, list[str]] = {v: [] for v in _DIAMOND_VERTICES}
    unmapped: list[str] = []
    for obj in objects:
        vertex = _DIAMOND_MAP.get(str(obj.get("type", "")))
        if vertex:
            mapping[vertex].append(str(obj.get("id", "")))
        else:
            unmapped.append(str(obj.get("id", "")))
    return {"vertices": {v: sorted(ids) for v, ids in mapping.items() if ids},
            "unmapped": sorted(unmapped)}


def opencti_attack_pattern_link(entities: Any) -> dict[str, Any]:
    """Liga padrões de ataque OpenCTI a técnicas MITRE ATT&CK.

    Extrai ids ``T####`` de ``external_references`` e do nome do
    attack-pattern. Devolve ``{id do padrão: [técnicas]}``.
    """
    objects = _objects(entities)
    tech_re = re.compile(r"T\d{4}(?:\.\d{3})?")
    result: dict[str, list[str]] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        techniques: set[str] = set()
        techniques.update(tech_re.findall(str(obj.get("name", ""))))
        for ref in obj.get("external_references", []) or []:
            techniques.update(tech_re.findall(str(ref.get("external_id", ""))))
            techniques.update(tech_re.findall(str(ref.get("url", ""))))
        result[str(obj.get("id", ""))] = sorted(techniques)
    return result


def opencti_external_reference_check(entities: Any) -> dict[str, Any]:
    """Verifica referências externas de entidades OpenCTI quanto a origem e validade.

    Confere se cada ``external_references`` tem ``source_name`` e ``url``
    (quando presente) com esquema http/https. Devolve por entidade
    ``valid`` e ``issues``.
    """
    objects = _objects(entities)
    result: dict[str, Any] = {}
    for obj in objects:
        issues: list[str] = []
        refs = obj.get("external_references", []) or []
        if not isinstance(refs, list):
            issues.append("external_references não é lista")
            refs = []
        for ref in refs:
            if not isinstance(ref, dict):
                issues.append("referência externa inválida (não é objeto)")
                continue
            if not ref.get("source_name"):
                issues.append("referência sem source_name")
            url = str(ref.get("url", ""))
            if url and not re.match(r"^https?://", url, re.IGNORECASE):
                issues.append(f"url com esquema inválido: {url}")
        result[str(obj.get("id", ""))] = {"valid": not issues, "issues": issues,
                                          "reference_count": len(refs)}
    return result


def opencti_identity_merge(identities: Any) -> dict[str, Any]:
    """Funde identidades duplicadas exportadas do OpenCTI.

    Agrupa por nome normalizado; a canônica é a mais antiga. Devolve
    ``canonical`` (nome -> id), ``merged`` (id duplicado -> id canônico)
    e ``groups``.
    """
    objects = _objects(identities)
    groups: dict[str, list[dict[str, Any]]] = {}
    for obj in objects:
        if obj.get("type") != "identity":
            continue
        name = re.sub(r"\s+", " ", str(obj.get("name", ""))).strip().lower()
        if name:
            groups.setdefault(name, []).append(obj)
    canonical: dict[str, str] = {}
    merged: dict[str, str] = {}
    for name, members in groups.items():
        members.sort(key=lambda o: str(o.get("created", "")))
        canonical[name] = str(members[0].get("id", ""))
        for member in members[1:]:
            merged[str(member.get("id", ""))] = str(members[0].get("id", ""))
    return {"canonical": canonical, "merged": merged,
            "groups": {name: [str(m.get("id", "")) for m in members] for name, members in sorted(groups.items())}}


def opencti_data_component_map(entities: Any, sources: Any = None) -> dict[str, Any]:
    """Mapeia componentes de dados OpenCTI a fontes de detecção locais.

    ``entities`` inclui objetos ``data-component``; ``sources`` é a lista
    de fontes locais (nomes ou dicts com ``name``/``type``) a casar por
    tipo de dado. Devolve por componente as fontes compatíveis.
    """
    objects = _objects(entities)
    local: list[str] = []
    if sources:
        if not isinstance(sources, list):
            raise ValidationError("sources must be a list")
        for source in sources:
            if isinstance(source, str):
                local.append(source)
            elif isinstance(source, dict) and source.get("name"):
                local.append(str(source["name"]))
            else:
                raise ValidationError("sources must be strings or dicts with 'name'")
    result: dict[str, Any] = {}
    for obj in objects:
        if obj.get("type") != "data-component":
            continue
        data_type = str(obj.get("name", "")).lower()
        hints = _DATA_COMPONENT_SOURCES.get(data_type, [])
        matched = [s for s in local if any(h.lower() in s.lower() or s.lower() in h.lower() for h in hints)]
        result[str(obj.get("id", ""))] = {"component": str(obj.get("name", "")),
                                          "data_source": str(obj.get("data_source_ref", "")),
                                          "detection_hints": hints, "local_sources": matched}
    return result
