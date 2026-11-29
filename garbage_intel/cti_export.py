"""Investigation export in CTI exchange formats (plan phase 8): STIX 2.1
bundles, MISP events and a CSV of indicators.

Every package carries a TLP label and is checked against the audience it is
meant for. Internal classification labels are mapped to STIX
``marking-definition`` objects, and records classified as restricted are left
out unless the caller explicitly authorises their release.

Exports carry what the case records, with its uncertainty: verification
status and confidence travel in descriptions and comments, indicators are
typed "unknown" rather than "malicious", and MISP's to_ids flag is set only
for verified records. Entities about people (person, username, profile) are
left out by default; the export says so.
"""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .db import _connection
from .errors import ValidationError
from .store import build_report

STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # STIX 2.1 section 2.9
GARBAGE_NAMESPACE = uuid.UUID("6d1c2f43-7d1e-5f9a-9e53-3f0a52f1c7a1")


class TlpLevel(str, Enum):
    """The four TLP 1.0 levels carried by STIX 2.1 marking definitions."""

    WHITE = "white"
    GREEN = "green"
    AMBER = "amber"
    RED = "red"


# Standard TLP 1.0 marking definitions from the STIX 2.1 specification.
# Keyed by plain strings (and, thanks to str+Enum, by TlpLevel as well) for
# compatibility with existing callers.
TLP = {
    "white": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "2017-01-20T00:00:00.000Z"),
    "green": ("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "2017-01-20T00:00:00.000Z"),
    "amber": ("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "2017-01-20T00:00:00.000Z"),
    "red": ("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "2017-01-20T00:00:00.000Z"),
}

# Internal classification labels -> TLP. Labels not listed here are treated
# as restricted when they appear as an explicit classification (fail closed).
INTERNAL_CLASSIFICATIONS: dict[str, TlpLevel] = {
    "public": TlpLevel.WHITE,
    "public-domain": TlpLevel.WHITE,
    "open": TlpLevel.WHITE,
    "internal": TlpLevel.GREEN,
    "internal-only": TlpLevel.GREEN,
    "partner": TlpLevel.GREEN,
    "confidential": TlpLevel.AMBER,
    "confidencial": TlpLevel.AMBER,
    "user-provided": TlpLevel.AMBER,
    "restricted": TlpLevel.RED,
    "restrito": TlpLevel.RED,
    "secret": TlpLevel.RED,
    "segredo": TlpLevel.RED,
    "amber+strict": TlpLevel.RED,  # TLP 2.0 -> fail closed as TLP:RED
}
CLASSIFICATION_KEYS = (
    "classification", "classificacao", "tlp", "sensitivity", "sensibilidade", "handling",
)
COLLECTION_KEYS = ("collection_basis",)

# Audience of an exported package, from narrowest to broadest.
DISTRIBUTIONS = ("none", "organization", "community", "public")
_TLP_MAX_DISTRIBUTION = {
    TlpLevel.WHITE: "public",
    TlpLevel.GREEN: "community",
    TlpLevel.AMBER: "organization",
    TlpLevel.RED: "none",
}
# MISP distribution codes: 0 = own organisation, 1 = this community,
# 3 = all communities. TLP:RED stays at 0 even when explicitly authorised.
_MISP_DISTRIBUTION = {"none": "0", "organization": "0", "community": "1", "public": "3"}

PERSONAL_TYPES = {"person", "username", "profile"}
_HASH_NAMES = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}


def _stix_time(value: str | None) -> str:
    if not value:
        value = datetime.now(timezone.utc).isoformat()
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _sco_id(kind: str, contributing: dict[str, Any]) -> str:
    canonical = json.dumps(contributing, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(STIX_NAMESPACE, canonical)}"


def _sdo_id(kind: str, key: str) -> str:
    """Stable across exports (so re-imports deduplicate) but shaped as the
    UUIDv4 the specification recommends for domain and relationship objects."""
    digest = uuid.uuid5(GARBAGE_NAMESPACE, f"{kind}:{key}")
    return f"{kind}--{uuid.UUID(bytes=digest.bytes, version=4)}"


def _escape_pattern(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _hash_name(value: str) -> str | None:
    return _HASH_NAMES.get(len(value)) if re.fullmatch(r"[0-9a-fA-F]+", value or "") else None


# ---------------------------------------------------------------------------
# TLP policy: levels, internal classification mapping, distribution and filtering


def _label(value: object) -> str:
    if isinstance(value, TlpLevel):
        return value.value
    if isinstance(value, str):
        return value.strip().lower().replace("_", "-")
    return ""


def normalize_tlp(value: object, *, allow_none: bool = False) -> TlpLevel | None:
    """Accept a ``TlpLevel``, ``"tlp:amber"``, ``"amber"`` or a record with a
    classification field; reject anything else with ``ValidationError``."""
    if value is None:
        if allow_none:
            return None
        raise ValidationError("tlp must be white, green, amber or red")
    if isinstance(value, TlpLevel):
        return value
    if isinstance(value, dict):
        for key in CLASSIFICATION_KEYS:
            if key in value and value[key] not in (None, ""):
                return normalize_tlp(value[key])
        if allow_none:
            return None
        raise ValidationError("tlp must be white, green, amber or red")
    label = _label(value)
    if label in ("amber+strict", "amber strict", "amberstrict"):
        return TlpLevel.RED
    if label.startswith("tlp:"):
        label = label[4:].strip()
    elif label.startswith("tlp "):
        label = label[4:].strip()
    return TlpLevel(label) if label in TLP else _invalid_tlp()


def _invalid_tlp() -> TlpLevel:
    raise ValidationError("tlp must be white, green, amber or red")


def classification_to_tlp(value: object) -> TlpLevel:
    """Map an internal classification label to a TLP level.

    Unknown explicit classifications fail closed as TLP:RED; a mapping is
    also accepted so callers can pass a whole record.
    """
    label = _label(value)
    if label in INTERNAL_CLASSIFICATIONS:
        return INTERNAL_CLASSIFICATIONS[label]
    if isinstance(value, dict):
        for key in CLASSIFICATION_KEYS:
            if key in value and value[key] not in (None, ""):
                return classification_to_tlp(value[key])
    try:
        return normalize_tlp(value)
    except ValidationError:
        return TlpLevel.RED


def _restricted_collection_label(value: object) -> bool:
    """Whether a free-form ``collection_basis`` explicitly means TLP:RED.

    Only recognised labels count: ``collection_basis`` also holds descriptions
    such as ``"user-provided"``, so an unknown value must stay neutral (see
    :func:`is_restricted`). TLP-prefixed spellings are recognised as well —
    ``"TLP:RED"`` is an explicit restriction just like ``"restricted"``.
    """
    label = _label(value)
    if label.startswith("tlp:"):
        label = label[4:].strip()
    elif label.startswith("tlp "):
        label = label[4:].strip()
    elif label.startswith("tlp-"):
        # ``_label`` already normalises underscores: TLP_RED -> tlp-red.
        label = label[4:].strip()
    if label in ("amber+strict", "amber strict", "amberstrict"):
        return True
    if label in TLP and TlpLevel(label) is TlpLevel.RED:
        return True
    return (
        label in INTERNAL_CLASSIFICATIONS
        and INTERNAL_CLASSIFICATIONS[label] is TlpLevel.RED
    )


def is_restricted(item: object) -> bool:
    """Whether a record carries an explicit restricted classification.

    Records without a classification are kept: the ``collection_basis``
    values used by the database are free-form, so only the labels explicitly
    mapped to TLP:RED there count as restricted.

    Self-declared ``allow_export``/``export_allowed`` flags carry no authority:
    a record cannot authorise its own release, including when the flag sits in
    ``metadata`` or inside the ``analysis_json`` payload.
    """
    if item is None:
        return False
    if isinstance(item, dict):
        for key in CLASSIFICATION_KEYS:
            if key in item and classification_to_tlp(item[key]) is TlpLevel.RED:
                return True
        for key in COLLECTION_KEYS:
            if _restricted_collection_label(item.get(key)):
                return True
        metadata = item.get("metadata")
        if isinstance(metadata, dict) and is_restricted(metadata):
            return True
        payload = item.get("analysis_json")
        if isinstance(payload, str):
            try:
                return is_restricted(json.loads(payload))
            except (ValueError, TypeError):
                return False
        return False
    return classification_to_tlp(item) is TlpLevel.RED


def _skip_label(item: object) -> str:
    if isinstance(item, dict):
        kind = item.get("entity_type") or item.get("evidence_type") or item.get("type") or "record"
        return f"restricted:{kind}"
    return "restricted:record"


def _partition_restricted(
    items: Any, *, allow_restricted: bool = False
) -> tuple[list[Any], list[str]]:
    kept: list[Any] = []
    skipped: list[str] = []
    for item in items:
        if is_restricted(item) and not allow_restricted:
            skipped.append(_skip_label(item))
        else:
            kept.append(item)
    return kept, skipped


def filter_restricted(items: Any, *, allow_restricted: bool = False) -> list[Any]:
    """Drop records classified as restricted unless explicitly authorised."""
    return _partition_restricted(items, allow_restricted=allow_restricted)[0]


def marking_definition(tlp: object) -> dict[str, Any]:
    """STIX 2.1 ``marking-definition`` for a TLP level."""
    level = normalize_tlp(tlp)
    marking_id, created = TLP[level.value]
    return {
        "type": "marking-definition", "spec_version": "2.1", "id": marking_id,
        "created": created, "definition_type": "tlp",
        "name": f"TLP:{level.value.upper()}", "definition": {"tlp": level.value},
    }


def validate_distribution(
    tlp: object, *, distribution: str | None = None, allow_restricted: bool = False
) -> tuple[TlpLevel, str]:
    """Validate export labelling and audience.

    TLP:RED is only exportable with ``allow_restricted=True`` and never beyond
    the ``none`` audience; broader audiences than the TLP level allows are
    rejected. Returns the normalised level and audience.
    """
    level = normalize_tlp(tlp)
    audience_raw = distribution if distribution is not None else _TLP_MAX_DISTRIBUTION[level]
    audience = _label(audience_raw)
    if audience not in DISTRIBUTIONS:
        raise ValidationError("distribution must be none, organization, community or public")
    if level is TlpLevel.RED:
        if not allow_restricted:
            raise ValidationError("TLP:RED exports require allow_restricted=True")
        if audience != "none":
            raise ValidationError("TLP:RED cannot be distributed beyond 'none'")
    elif DISTRIBUTIONS.index(audience) > DISTRIBUTIONS.index(_TLP_MAX_DISTRIBUTION[level]):
        raise ValidationError(f"{level.value} does not allow distribution='{audience}'")
    return level, audience


def _package_level(
    tlp: object,
    groups: list[list[Any]],
    *,
    distribution: str | None,
    allow_restricted: bool,
) -> tuple[TlpLevel, str]:
    """Label a package containing the records that will actually be exported.

    Including a TLP:RED record with ``allow_restricted=True`` must never
    re-label that content as GREEN/AMBER: the package inherits the strictest
    level and its audience is narrowed accordingly. A caller that asks for a
    broader audience explicitly gets a ``ValidationError`` (fail closed).
    """
    level = normalize_tlp(tlp)
    if any(is_restricted(item) for group in groups for item in group):
        level = TlpLevel.RED
    return validate_distribution(
        level, distribution=distribution, allow_restricted=allow_restricted
    )


def _misp_distribution(audience: str) -> str:
    return _MISP_DISTRIBUTION.get(audience, "0")


def _observable(entity_type: str, value: str) -> tuple[dict[str, Any], str] | None:
    """STIX cyber-observable for an entity, plus its indicator pattern."""
    value = (value or "").strip()
    if not value:
        return None
    if entity_type == "domain":
        sco = {"type": "domain-name", "value": value.lower()}
        return sco, f"[domain-name:value = '{_escape_pattern(sco['value'])}']"
    if entity_type in ("ipv4", "ipv6"):
        kind = f"{entity_type}-addr"
        return {"type": kind, "value": value}, f"[{kind}:value = '{_escape_pattern(value)}']"
    if entity_type == "url":
        return {"type": "url", "value": value}, f"[url:value = '{_escape_pattern(value)}']"
    if entity_type == "email":
        return {"type": "email-addr", "value": value.lower()}, f"[email-addr:value = '{_escape_pattern(value.lower())}']"
    if entity_type in ("hash", "file") and _hash_name(value):
        algorithm = _hash_name(value)
        return {"type": "file", "hashes": {algorithm: value.lower()}}, f"[file:hashes.'{algorithm}' = '{value.lower()}']"
    return None


def _case_extras(database: str, investigation_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    with _connection(database) as connection:
        files = [dict(row) for row in connection.execute(
            "SELECT id, file_name, format, sha256, tlsh, ssdeep, analysis_json, created_at FROM file_analyses WHERE investigation_id = ?",
            (investigation_id,),
        )]
        try:
            techniques = [dict(row) for row in connection.execute(
                """SELECT c.technique_id, c.note, c.created_at, t.name, t.url FROM case_techniques c
                   LEFT JOIN attack_techniques t ON t.id = c.technique_id WHERE c.investigation_id = ?""",
                (investigation_id,),
            )]
        except Exception:  # noqa: BLE001 - ATT&CK tables are optional
            techniques = []
    return files, techniques


def build_stix(
    database: str, investigation_id: str, *, tlp: str = "amber", include_personal: bool = False,
    distribution: str | None = None, allow_restricted: bool = False,
) -> dict[str, Any]:
    report = build_report(database, investigation_id)
    files, techniques = _case_extras(database, investigation_id)
    entities, skipped_entities = _partition_restricted(report["entities"], allow_restricted=allow_restricted)
    observations, skipped_observations = _partition_restricted(report["observations"], allow_restricted=allow_restricted)
    files, skipped_files = _partition_restricted(files, allow_restricted=allow_restricted)
    level, audience = _package_level(
        tlp, [entities, observations, files],
        distribution=distribution, allow_restricted=allow_restricted,
    )
    case = report["investigation"]
    now = _stix_time(None)
    marking_id, _ = TLP[level.value]
    identity_id = _sdo_id("identity", "garbage-workstation")
    common = {"spec_version": "2.1", "created_by_ref": identity_id, "object_marking_refs": [marking_id]}
    objects: dict[str, dict[str, Any]] = {}
    entity_refs: dict[str, str] = {}
    skipped: list[str] = skipped_entities + skipped_observations + skipped_files

    def add(item: dict[str, Any]) -> str:
        objects.setdefault(item["id"], item)
        return item["id"]

    add(marking_definition(level))
    add({"type": "identity", "spec_version": "2.1", "id": identity_id, "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z", "name": "GARBAGE workstation export", "identity_class": "system"})

    for entity in entities:
        kind = entity["entity_type"]
        if kind in PERSONAL_TYPES and not include_personal:
            skipped.append(kind)
            continue
        created = _stix_time(entity.get("created_at"))
        description = f"Verification: {entity.get('verification_status')}; confidence: {entity.get('confidence')}."
        found = _observable(kind, entity.get("identifier") or entity.get("name"))
        if found:
            sco, pattern = found
            contributing = {key: value for key, value in sco.items() if key != "type"}
            sco_id = _sco_id(sco["type"], contributing)
            add({**sco, "spec_version": "2.1", "id": sco_id, "object_marking_refs": [marking_id]})
            entity_refs[entity["id"]] = sco_id
            indicator_id = _sdo_id("indicator", f"{investigation_id}:{sco_id}")
            add({
                **common, "type": "indicator", "id": indicator_id, "created": created, "modified": created,
                "name": entity.get("name") or entity.get("identifier"), "description": description,
                "indicator_types": ["unknown"], "pattern": pattern, "pattern_type": "stix", "valid_from": created,
            })
            add({
                **common, "type": "relationship", "id": _sdo_id("relationship", f"{indicator_id}:based-on:{sco_id}"),
                "created": created, "modified": created, "relationship_type": "based-on", "source_ref": indicator_id, "target_ref": sco_id,
            })
        elif kind == "organization":
            org_id = _sdo_id("identity", f"org:{entity['id']}")
            add({**common, "type": "identity", "id": org_id, "created": created, "modified": created, "name": entity.get("name") or entity.get("identifier"), "identity_class": "organization", "description": description})
            entity_refs[entity["id"]] = org_id
        else:
            skipped.append(kind)

    for relationship in report["relationships"]:
        source = entity_refs.get(relationship["source_entity_id"])
        target = entity_refs.get(relationship["target_entity_id"])
        if not source or not target:
            continue
        created = _stix_time(relationship.get("created_at"))
        add({
            **common, "type": "relationship", "id": _sdo_id("relationship", relationship["id"]), "created": created, "modified": created,
            "relationship_type": relationship["relationship_type"], "source_ref": source, "target_ref": target,
            "description": f"Analyst-recorded association. Verification: {relationship.get('verification_status')}; confidence: {relationship.get('confidence')}. "
            + (relationship.get("description") or ""),
        })

    for analysis in files:
        hashes = {"SHA-256": analysis["sha256"]}
        try:
            payload = json.loads(analysis["analysis_json"])
            hashes.update({"MD5": payload["hashes"]["md5"], "SHA-1": payload["hashes"]["sha1"]})
        except (ValueError, KeyError, TypeError):
            pass
        if analysis.get("tlsh"):
            hashes["TLSH"] = analysis["tlsh"][2:] if analysis["tlsh"].startswith("T1") else analysis["tlsh"]
        if analysis.get("ssdeep"):
            hashes["SSDEEP"] = analysis["ssdeep"]
        file_id = _sco_id("file", {"hashes": hashes, "name": analysis["file_name"]})
        add({"type": "file", "spec_version": "2.1", "id": file_id, "name": analysis["file_name"], "hashes": hashes, "object_marking_refs": [marking_id]})

    for technique in techniques:
        created = _stix_time(technique.get("created_at"))
        pattern_id = _sdo_id("attack-pattern", technique["technique_id"])
        add({
            **common, "type": "attack-pattern", "id": pattern_id, "created": created, "modified": created,
            "name": technique.get("name") or technique["technique_id"], "description": technique.get("note") or "Linked by the analyst to this investigation.",
            "external_references": [{"source_name": "mitre-attack", "external_id": technique["technique_id"], **({"url": technique["url"]} if technique.get("url") else {})}],
        })

    report_id = _sdo_id("report", investigation_id)
    content_refs = [item_id for item_id, item in objects.items() if item["type"] not in ("marking-definition",) and item_id != identity_id]
    for observation in observations:
        created = _stix_time(observation.get("recorded_at"))
        add({
            **common, "type": "note", "id": _sdo_id("note", observation["id"]), "created": created, "modified": created,
            "abstract": observation.get("title") or "Observation", "content": observation.get("content") or "",
            "object_refs": [report_id],
        })
    note_refs = [item_id for item_id, item in objects.items() if item["type"] == "note"]
    add({
        **common, "type": "report", "id": report_id, "created": _stix_time(case.get("created_at")), "modified": now,
        "name": case["name"], "description": (case.get("description") or "")
        + " Exported from GARBAGE. Associations are analyst assessments with their recorded verification status, not attribution.",
        "report_types": ["threat-report"], "published": now, "object_refs": (content_refs + note_refs) or [identity_id],
    })
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}
    return {
        "bundle": bundle, "skipped": sorted(set(skipped)),
        "tlp": level.value, "distribution": audience,
    }


# ---------------------------------------------------------------------------
# MISP

_MISP_TYPES = {
    "domain": ("domain", "Network activity"),
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "url": ("url", "Network activity"),
    "email": ("email", "Payload delivery"),
}


def build_misp(
    database: str, investigation_id: str, *, tlp: str = "amber", include_personal: bool = False,
    distribution: str | None = None, allow_restricted: bool = False,
) -> dict[str, Any]:
    report = build_report(database, investigation_id)
    files, techniques = _case_extras(database, investigation_id)
    entities = filter_restricted(report["entities"], allow_restricted=allow_restricted)
    files = filter_restricted(files, allow_restricted=allow_restricted)
    level, audience = _package_level(
        tlp, [entities, files],
        distribution=distribution, allow_restricted=allow_restricted,
    )
    case = report["investigation"]
    attributes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def attribute(kind: str, category: str, value: str, comment: str, verified: bool) -> None:
        if not value or (kind, value) in seen:
            return
        seen.add((kind, value))
        attributes.append({
            "uuid": str(uuid.uuid5(GARBAGE_NAMESPACE, f"misp:{investigation_id}:{kind}:{value}")),
            "type": kind, "category": category, "value": value, "to_ids": verified, "comment": comment[:250],
            "distribution": "5",
        })

    for entity in entities:
        kind = entity["entity_type"]
        if kind in PERSONAL_TYPES and not include_personal:
            continue
        value = (entity.get("identifier") or entity.get("name") or "").strip()
        comment = f"verification: {entity.get('verification_status')}; confidence: {entity.get('confidence')}"
        verified = entity.get("verification_status") == "verified"
        if kind in _MISP_TYPES:
            misp_type, category = _MISP_TYPES[kind]
            attribute(misp_type, category, value.lower() if kind in ("domain", "email") else value, comment, verified)
        elif kind in ("hash", "file") and _hash_name(value):
            attribute(_hash_name(value).lower().replace("-", ""), "Payload delivery", value.lower(), comment, verified)
        elif kind == "organization":
            attribute("text", "Other", value, f"organization; {comment}", False)
    for analysis in files:
        attribute("filename|sha256", "Payload delivery", f"{analysis['file_name']}|{analysis['sha256']}", "file analysed statically in GARBAGE", False)
        if analysis.get("ssdeep"):
            attribute("ssdeep", "Payload delivery", analysis["ssdeep"], f"similarity digest of {analysis['file_name']}", False)
        if analysis.get("tlsh"):
            attribute("tlsh", "Payload delivery", analysis["tlsh"], f"similarity digest of {analysis['file_name']}", False)
    tags = [{"name": f"tlp:{level.value}"}]
    for technique in techniques:
        if technique.get("name"):
            tags.append({"name": f'misp-galaxy:mitre-attack-pattern="{technique["name"]} - {technique["technique_id"]}"'})
    return {
        "Event": {
            "uuid": str(uuid.uuid5(GARBAGE_NAMESPACE, f"misp-event:{investigation_id}")),
            "info": case["name"],
            "date": (case.get("created_at") or datetime.now(timezone.utc).isoformat())[:10],
            "threat_level_id": "4",
            "analysis": "2" if case.get("status") == "closed" else "1",
            "distribution": _misp_distribution(audience),
            "published": False,
            "Tag": tags,
            "Attribute": attributes,
        }
    }


# ---------------------------------------------------------------------------
# CSV of indicators

def _cell(value: Any) -> str:
    text = str(value if value is not None else "")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def build_ioc_csv(
    database: str, investigation_id: str, *, include_personal: bool = False, tlp: str = "amber",
    distribution: str | None = None, allow_restricted: bool = False,
) -> str:
    report = build_report(database, investigation_id)
    files, _ = _case_extras(database, investigation_id)
    entities = filter_restricted(report["entities"], allow_restricted=allow_restricted)
    indicators = filter_restricted(report["indicators"], allow_restricted=allow_restricted)
    files = filter_restricted(files, allow_restricted=allow_restricted)
    level, audience = _package_level(
        tlp, [entities, indicators, files],
        distribution=distribution, allow_restricted=allow_restricted,
    )
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["type", "value", "origin", "verification", "confidence", "recorded_at", "context", "tlp", "distribution"])
    seen: set[tuple[str, str]] = set()

    def row(kind: str, value: str, origin: str, verification: str, confidence: str, recorded: str, context: str) -> None:
        if not value or (kind, value) in seen:
            return
        seen.add((kind, value))
        writer.writerow([_cell(item) for item in (kind, value, origin, verification, confidence, recorded, context)] + [level.value, audience])

    for entity in entities:
        if entity["entity_type"] in PERSONAL_TYPES and not include_personal:
            continue
        if entity["entity_type"] in ("domain", "ipv4", "ipv6", "url", "email", "hash", "file"):
            row(entity["entity_type"], entity.get("identifier") or entity.get("name"), "entity", entity.get("verification_status", ""), entity.get("confidence", ""), entity.get("created_at", ""), entity.get("name", ""))
    for indicator in indicators:
        row(indicator["type"], indicator["value"], "observation", indicator.get("verification_status", ""), "", indicator.get("recorded_at", ""), (indicator.get("context") or "")[:200])
    for analysis in files:
        row("sha256", analysis["sha256"], "file-analysis", "", "", analysis.get("created_at", ""), analysis["file_name"])
    return buffer.getvalue()
